//! Explicit, bounded download/upload throughput tasks for CLI and API callers.

use crate::profile::{
    MAX_THROUGHPUT_CONCURRENCY, MAX_THROUGHPUT_DURATION, MAX_THROUGHPUT_TRANSFER_BYTES,
    TestingConfig,
};
use crate::runtime::dns::DnsResolver;
use crate::runtime::group::{HttpForwardMetadata, PolicyEngine, PolicyTestKind};
use crate::runtime::observability::events::RuntimeEventLog;
use crate::runtime::outbound::ResolvedAddresses;
use crate::runtime::{
    CONTROL_THROUGHPUT_TEST_SCHEMA_VERSION, ControlThroughputDirection,
    ControlThroughputTestRequest, ControlThroughputTestStatus, ControlThroughputTestTask,
    ControlThroughputTestTasks,
};
use anyhow::{Context, Result, ensure};
use base64::Engine as _;
use bytes::Bytes;
use futures_util::stream;
use http::header::{
    CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, HOST, PROXY_AUTHORIZATION, USER_AGENT,
};
use http::{HeaderName, HeaderValue, Method, Request};
use http_body_util::{BodyExt, Empty, StreamBody, combinators::UnsyncBoxBody};
use hyper::body::Frame;
use std::collections::{BTreeMap, VecDeque};
use std::convert::Infallible;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;

const MAX_ACTIVE_TESTS: usize = 2;
const MAX_PENDING_TESTS: usize = 8;
const MAX_RETAINED_TESTS: usize = 64;
const PROGRESS_INTERVAL: Duration = Duration::from_millis(250);
const TRANSFER_CHUNK_BYTES: usize = 64 * 1024;
const MAX_ERROR_CHARS: usize = 512;

struct TaskEntry {
    task: ControlThroughputTestTask,
    cancel: watch::Sender<bool>,
}

#[derive(Default)]
struct TaskState {
    tasks: BTreeMap<u64, TaskEntry>,
    order: VecDeque<u64>,
}

struct ThroughputRun {
    engine: Arc<PolicyEngine>,
    resolver: Arc<DnsResolver>,
    url: String,
    direction: ControlThroughputDirection,
    policy: String,
    concurrency: usize,
    duration: Duration,
    byte_limit: u64,
    cancellation: watch::Receiver<bool>,
}

struct ThroughputTransfer {
    engine: Arc<PolicyEngine>,
    resolver: Arc<DnsResolver>,
    url: String,
    policy: String,
    direction: ControlThroughputDirection,
    byte_limit: u64,
    bytes: Arc<AtomicU64>,
    cancellation: watch::Receiver<bool>,
}

pub(crate) struct ThroughputTaskManager {
    next_id: AtomicU64,
    state: Mutex<TaskState>,
    active: Arc<Semaphore>,
    events: Arc<RuntimeEventLog>,
}

impl ThroughputTaskManager {
    pub(crate) fn new(events: Arc<RuntimeEventLog>) -> Arc<Self> {
        Arc::new(Self {
            next_id: AtomicU64::new(1),
            state: Mutex::new(TaskState::default()),
            active: Arc::new(Semaphore::new(MAX_ACTIVE_TESTS)),
            events,
        })
    }

    pub(crate) fn start(
        self: &Arc<Self>,
        engine: Arc<PolicyEngine>,
        resolver: Arc<DnsResolver>,
        revision: u64,
        config: &TestingConfig,
        request: ControlThroughputTestRequest,
    ) -> Result<ControlThroughputTestTask> {
        let policy = request.policy.trim().to_string();
        ensure!(
            !policy.is_empty(),
            "throughput test policy must not be empty"
        );
        ensure!(
            engine.has_policy(&policy),
            "unknown throughput test policy `{policy}`"
        );
        engine.ensure_leaf_test_supported(&policy, PolicyTestKind::Throughput)?;
        let upload = request.direction == ControlThroughputDirection::Upload;
        let url = request
            .url
            .as_deref()
            .map(str::trim)
            .filter(|url| !url.is_empty())
            .or_else(|| config.configured_url(upload, &policy))
            .context("throughput test requires an explicit URL or a configured [Testing] URL")?;
        let parsed = parse_transfer_url(url)?;
        let concurrency = request.concurrency.unwrap_or(if upload {
            config.upload_concurrency
        } else {
            config.download_concurrency
        });
        ensure!(
            (1..=MAX_THROUGHPUT_CONCURRENCY).contains(&concurrency),
            "throughput concurrency must be between 1 and {MAX_THROUGHPUT_CONCURRENCY}"
        );
        let duration = request
            .duration_ms
            .map(Duration::from_millis)
            .unwrap_or(if upload {
                config.upload_duration_limit
            } else {
                config.download_duration_limit
            });
        ensure!(
            !duration.is_zero(),
            "throughput duration must be greater than zero"
        );
        ensure!(
            duration <= MAX_THROUGHPUT_DURATION,
            "throughput duration exceeds {} seconds",
            MAX_THROUGHPUT_DURATION.as_secs()
        );
        let byte_limit = request.byte_limit.unwrap_or(if upload {
            config.upload_size_limit
        } else {
            MAX_THROUGHPUT_TRANSFER_BYTES
        });
        ensure!(
            byte_limit > 0,
            "throughput byte limit must be greater than zero"
        );
        ensure!(
            byte_limit <= MAX_THROUGHPUT_TRANSFER_BYTES,
            "throughput byte limit exceeds {MAX_THROUGHPUT_TRANSFER_BYTES} bytes"
        );

        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let now = unix_time_ms();
        let (cancel, cancellation) = watch::channel(false);
        let task = ControlThroughputTestTask {
            schema_version: CONTROL_THROUGHPUT_TEST_SCHEMA_VERSION,
            id,
            revision,
            direction: request.direction,
            policy: policy.clone(),
            url: crate::runtime::redact_remote_url(parsed.as_str()),
            concurrency,
            duration_ms: duration.as_millis().min(u128::from(u64::MAX)) as u64,
            byte_limit,
            status: ControlThroughputTestStatus::Queued,
            cancel_requested: false,
            created_at_unix_ms: now,
            started_at_unix_ms: None,
            completed_at_unix_ms: None,
            bytes: 0,
            bytes_per_second: 0,
            error: None,
            error_code: None,
        };
        {
            let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
            prune_completed(&mut state);
            let pending = state
                .tasks
                .values()
                .filter(|entry| {
                    matches!(
                        entry.task.status,
                        ControlThroughputTestStatus::Queued | ControlThroughputTestStatus::Running
                    )
                })
                .count();
            ensure!(
                pending < MAX_PENDING_TESTS,
                "throughput test queue is full ({MAX_PENDING_TESTS} tasks)"
            );
            state.order.push_back(id);
            state.tasks.insert(
                id,
                TaskEntry {
                    task: task.clone(),
                    cancel,
                },
            );
        }
        self.events.publish("throughput-test.queued", &task);
        let manager = Arc::clone(self);
        tokio::spawn(async move {
            manager
                .run(
                    id,
                    ThroughputRun {
                        engine,
                        resolver,
                        url: parsed.to_string(),
                        direction: request.direction,
                        policy,
                        concurrency,
                        duration,
                        byte_limit,
                        cancellation,
                    },
                )
                .await;
        });
        Ok(task)
    }

    pub(crate) fn get(&self, id: u64) -> Option<ControlThroughputTestTask> {
        self.state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .tasks
            .get(&id)
            .map(|entry| entry.task.clone())
    }

    pub(crate) fn list(&self, limit: usize) -> ControlThroughputTestTasks {
        let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let tasks = state
            .order
            .iter()
            .rev()
            .filter_map(|id| state.tasks.get(id).map(|entry| entry.task.clone()))
            .take(limit.clamp(1, MAX_RETAINED_TESTS))
            .collect();
        ControlThroughputTestTasks {
            schema_version: CONTROL_THROUGHPUT_TEST_SCHEMA_VERSION,
            ok: true,
            tasks,
        }
    }

    pub(crate) fn cancel(&self, id: u64) -> Option<ControlThroughputTestTask> {
        let (task, changed) = {
            let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
            let entry = state.tasks.get_mut(&id)?;
            let changed = !entry.task.status.is_terminal() && !entry.task.cancel_requested;
            if changed {
                entry.task.cancel_requested = true;
                entry.cancel.send_replace(true);
            }
            (entry.task.clone(), changed)
        };
        if changed {
            self.events
                .publish("throughput-test.cancel-requested", &task);
        }
        Some(task)
    }

    async fn run(self: Arc<Self>, id: u64, mut run: ThroughputRun) {
        let permit = tokio::select! {
            permit = Arc::clone(&self.active).acquire_owned() => match permit {
                Ok(permit) => permit,
                Err(_) => {
                    self.fail(id, "throughput test scheduler stopped", 0, Duration::ZERO);
                    return;
                }
            },
            _ = wait_for_cancellation(&mut run.cancellation) => {
                self.cancelled(id, 0, Duration::ZERO);
                return;
            }
        };
        // A group is checked against the leaf it selects when the test runs.
        if let Err(error) = run
            .engine
            .ensure_policy_test_supported(&run.policy, PolicyTestKind::Throughput)
            .await
        {
            drop(permit);
            self.fail_with_code(
                id,
                &format!("{error:#}"),
                crate::runtime::user_error::status_error_code(&error),
                0,
                Duration::ZERO,
            );
            return;
        }
        let started = Instant::now();
        if let Some(task) = self.update(id, |task| {
            task.status = ControlThroughputTestStatus::Running;
            task.started_at_unix_ms = Some(unix_time_ms());
        }) {
            self.events.publish("throughput-test.started", &task);
        }

        let bytes = Arc::new(AtomicU64::new(0));
        let workers = run
            .concurrency
            .min(usize::try_from(run.byte_limit).unwrap_or(usize::MAX))
            .max(1);
        let mut set = JoinSet::new();
        for worker in 0..workers {
            let share = split_byte_limit(run.byte_limit, workers, worker);
            let worker_limit = if run.direction == ControlThroughputDirection::Upload {
                share
            } else {
                run.byte_limit
            };
            let engine = Arc::clone(&run.engine);
            let resolver = Arc::clone(&run.resolver);
            let url = run.url.clone();
            let policy = run.policy.clone();
            let direction = run.direction;
            let bytes = Arc::clone(&bytes);
            let cancellation = run.cancellation.clone();
            set.spawn(async move {
                run_transfer(ThroughputTransfer {
                    engine,
                    resolver,
                    url,
                    policy,
                    direction,
                    byte_limit: worker_limit,
                    bytes,
                    cancellation,
                })
                .await
            });
        }

        let mut progress = tokio::time::interval(PROGRESS_INTERVAL);
        progress.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        progress.tick().await;
        let deadline = tokio::time::sleep(run.duration);
        tokio::pin!(deadline);
        let mut errors = Vec::new();
        let mut deadline_reached = false;
        let mut cancelled = false;
        let mut byte_limit_reached = false;
        while !set.is_empty() {
            tokio::select! {
                biased;
                _ = wait_for_cancellation(&mut run.cancellation) => {
                    cancelled = true;
                    set.abort_all();
                }
                _ = &mut deadline => {
                    deadline_reached = true;
                    set.abort_all();
                }
                _ = progress.tick() => {
                    self.progress(id, bytes.load(Ordering::Relaxed), started.elapsed());
                }
                joined = set.join_next() => match joined {
                    Some(Ok(Ok(()))) => {}
                    Some(Err(error)) if error.is_cancelled() => {}
                    Some(Ok(Err(error))) => errors.push(bounded_error(&error)),
                    Some(Err(error)) => errors.push(bounded_text(format!("throughput worker failed: {error}"))),
                    None => break,
                }
            }
            if run.direction == ControlThroughputDirection::Download
                && bytes.load(Ordering::Relaxed) >= run.byte_limit
            {
                byte_limit_reached = true;
                set.abort_all();
            }
            if cancelled || deadline_reached || byte_limit_reached {
                while set.join_next().await.is_some() {}
                break;
            }
        }
        drop(permit);
        let transferred = bytes.load(Ordering::Relaxed).min(run.byte_limit);
        let elapsed = started.elapsed();
        if cancelled || *run.cancellation.borrow() {
            self.cancelled(id, transferred, elapsed);
        } else if !errors.is_empty() {
            self.fail(id, &errors.join("; "), transferred, elapsed);
        } else if deadline_reached && transferred == 0 {
            self.fail(
                id,
                "throughput duration elapsed before any data was transferred",
                transferred,
                elapsed,
            );
        } else {
            self.complete(id, transferred, elapsed);
        }
    }

    fn progress(&self, id: u64, bytes: u64, elapsed: Duration) {
        if let Some(task) = self.update_transfer(id, bytes, elapsed) {
            self.events.publish("throughput-test.progress", &task);
        }
    }

    fn complete(&self, id: u64, bytes: u64, elapsed: Duration) {
        let completed = self.update_transfer(id, bytes, elapsed).and_then(|_| {
            self.update(id, |task| {
                task.status = ControlThroughputTestStatus::Completed;
                task.completed_at_unix_ms = Some(unix_time_ms());
            })
        });
        if let Some(completed) = completed {
            self.events.publish("throughput-test.completed", &completed);
        }
    }

    fn cancelled(&self, id: u64, bytes: u64, elapsed: Duration) {
        let cancelled = self.update_transfer(id, bytes, elapsed).and_then(|_| {
            self.update(id, |task| {
                task.status = ControlThroughputTestStatus::Cancelled;
                task.cancel_requested = true;
                task.completed_at_unix_ms = Some(unix_time_ms());
            })
        });
        if let Some(cancelled) = cancelled {
            self.events.publish("throughput-test.cancelled", &cancelled);
        }
    }

    fn fail(&self, id: u64, error: &str, bytes: u64, elapsed: Duration) {
        self.fail_with_code(id, error, None, bytes, elapsed);
    }

    fn fail_with_code(
        &self,
        id: u64,
        error: &str,
        error_code: Option<String>,
        bytes: u64,
        elapsed: Duration,
    ) {
        let error = bounded_text(error);
        let failed = self.update_transfer(id, bytes, elapsed).and_then(|_| {
            self.update(id, |task| {
                task.status = ControlThroughputTestStatus::Failed;
                task.completed_at_unix_ms = Some(unix_time_ms());
                task.error_code =
                    error_code.or_else(|| crate::runtime::user_error::status_message_code(&error));
                task.error = Some(error);
            })
        });
        if let Some(failed) = failed {
            self.events.publish("throughput-test.failed", &failed);
        }
    }

    fn update_transfer(
        &self,
        id: u64,
        bytes: u64,
        elapsed: Duration,
    ) -> Option<ControlThroughputTestTask> {
        self.update(id, |task| {
            task.bytes = bytes.min(task.byte_limit);
            task.bytes_per_second = transfer_rate(task.bytes, elapsed);
        })
    }

    fn update(
        &self,
        id: u64,
        update: impl FnOnce(&mut ControlThroughputTestTask),
    ) -> Option<ControlThroughputTestTask> {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let entry = state.tasks.get_mut(&id)?;
        update(&mut entry.task);
        Some(entry.task.clone())
    }
}

async fn run_transfer(transfer: ThroughputTransfer) -> Result<()> {
    let ThroughputTransfer {
        engine,
        resolver,
        url,
        policy,
        direction,
        byte_limit,
        bytes,
        cancellation,
    } = transfer;
    let parsed = parse_transfer_url(&url)?;
    let host = parsed.host_str().context("throughput URL has no host")?;
    let port = parsed
        .port_or_known_default()
        .context("throughput URL has no port")?;
    let https = parsed.scheme() == "https";
    let resolved = ResolvedAddresses::deferred(Arc::clone(&resolver));
    let (stream, forward) = if https {
        let stream = engine
            .dial_with_resolution(
                &policy,
                host,
                port,
                resolved,
                Some(Arc::clone(&resolver)),
                None,
            )
            .await
            .with_context(|| format!("dial throughput policy `{policy}`"))?;
        let stream = crate::runtime::transport::tls::wrap_tls_stream_proxy_configured(
            stream,
            host,
            None,
            false,
            None,
            &["http/1.1".into()],
            None,
        )
        .await?;
        (stream, None)
    } else {
        let dial = engine
            .dial_http_with_resolution(
                &policy,
                host,
                port,
                resolved,
                Some(Arc::clone(&resolver)),
                None,
            )
            .await
            .with_context(|| format!("dial throughput policy `{policy}`"))?;
        (dial.stream, dial.forward)
    };
    let io = hyper_util::rt::TokioIo::new(stream);
    let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
        .handshake(io)
        .await
        .context("throughput HTTP handshake")?;
    let _connection = AbortOnDrop(tokio::spawn(async move {
        let _ = connection.await;
    }));
    let request = build_request(
        &parsed,
        direction,
        byte_limit,
        forward.as_ref(),
        Arc::clone(&bytes),
        cancellation.clone(),
    )?;
    let mut response = tokio::select! {
        response = sender.send_request(request) => response.context("throughput HTTP request")?,
        _ = wait_for_cancellation_owned(cancellation.clone()) => return Ok(()),
    };
    ensure!(
        response.status().is_success(),
        "throughput endpoint returned HTTP {}",
        response.status()
    );
    if direction == ControlThroughputDirection::Download {
        while let Some(frame) = tokio::select! {
            frame = response.body_mut().frame() => frame,
            _ = wait_for_cancellation_owned(cancellation.clone()) => None,
        } {
            let frame = frame.context("throughput response body")?;
            if let Some(data) = frame.data_ref() {
                let accepted = add_bounded(&bytes, data.len() as u64, byte_limit);
                if accepted < data.len() as u64 || bytes.load(Ordering::Relaxed) >= byte_limit {
                    break;
                }
            }
        }
    } else {
        while let Some(frame) = response.body_mut().frame().await {
            let _ = frame.context("throughput upload response body")?;
        }
    }
    Ok(())
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn build_request(
    url: &reqwest::Url,
    direction: ControlThroughputDirection,
    byte_limit: u64,
    forward: Option<&HttpForwardMetadata>,
    bytes: Arc<AtomicU64>,
    cancellation: watch::Receiver<bool>,
) -> Result<Request<UnsyncBoxBody<Bytes, Infallible>>> {
    let target = if forward.is_some() {
        url.as_str().to_string()
    } else {
        let mut target = url.path().to_string();
        if target.is_empty() {
            target.push('/');
        }
        if let Some(query) = url.query() {
            target.push('?');
            target.push_str(query);
        }
        target
    };
    let body = match direction {
        ControlThroughputDirection::Download => Empty::<Bytes>::new().boxed_unsync(),
        ControlThroughputDirection::Upload => {
            let stream = stream::unfold(
                (byte_limit, bytes, cancellation),
                |(remaining, bytes, cancellation)| async move {
                    if remaining == 0 || *cancellation.borrow() {
                        return None;
                    }
                    let size = remaining.min(TRANSFER_CHUNK_BYTES as u64) as usize;
                    bytes.fetch_add(size as u64, Ordering::Relaxed);
                    Some((
                        Ok::<_, Infallible>(Frame::data(Bytes::from(vec![0_u8; size]))),
                        (remaining - size as u64, bytes, cancellation),
                    ))
                },
            );
            StreamBody::new(stream).boxed_unsync()
        }
    };
    let method = match direction {
        ControlThroughputDirection::Download => Method::GET,
        ControlThroughputDirection::Upload => Method::POST,
    };
    let mut request = Request::builder().method(method).uri(target).body(body)?;
    let authority = url_authority(url)?;
    request.headers_mut().insert(HOST, authority.parse()?);
    request
        .headers_mut()
        .insert(USER_AGENT, HeaderValue::from_static("spike-throughput/1"));
    request
        .headers_mut()
        .insert(CONNECTION, HeaderValue::from_static("close"));
    if direction == ControlThroughputDirection::Upload {
        request
            .headers_mut()
            .insert(CONTENT_LENGTH, byte_limit.into());
        request.headers_mut().insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
    }
    if let Some(forward) = forward {
        if let (Some(username), Some(password)) =
            (forward.username.as_deref(), forward.password.as_deref())
        {
            let token =
                base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}"));
            request.headers_mut().insert(
                PROXY_AUTHORIZATION,
                HeaderValue::from_str(&format!("Basic {token}"))?,
            );
        }
        for header in &forward.headers {
            let name = HeaderName::from_bytes(header.name.as_bytes())?;
            if matches!(
                name,
                HOST | CONTENT_LENGTH | CONTENT_TYPE | CONNECTION | PROXY_AUTHORIZATION
            ) {
                continue;
            }
            request
                .headers_mut()
                .insert(name, HeaderValue::from_str(&header.value)?);
        }
    }
    Ok(request)
}

fn parse_transfer_url(value: &str) -> Result<reqwest::Url> {
    let parsed = reqwest::Url::parse(value).context("invalid throughput URL")?;
    ensure!(
        matches!(parsed.scheme(), "http" | "https"),
        "throughput URL scheme must be http or https"
    );
    ensure!(
        parsed.host_str().is_some(),
        "throughput URL must include a host"
    );
    ensure!(
        parsed.username().is_empty() && parsed.password().is_none(),
        "throughput URL credentials are not allowed"
    );
    ensure!(
        parsed.fragment().is_none(),
        "throughput URL must not include a fragment"
    );
    Ok(parsed)
}

fn url_authority(url: &reqwest::Url) -> Result<String> {
    let host = url.host_str().context("throughput URL has no host")?;
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    let port = url.port();
    Ok(port.map_or(host.clone(), |port| format!("{host}:{port}")))
}

fn split_byte_limit(total: u64, workers: usize, worker: usize) -> u64 {
    let base = total / workers as u64;
    base + u64::from((worker as u64) < total % workers as u64)
}

fn add_bounded(counter: &AtomicU64, amount: u64, limit: u64) -> u64 {
    let mut current = counter.load(Ordering::Relaxed);
    loop {
        if current >= limit {
            return 0;
        }
        let accepted = amount.min(limit - current);
        match counter.compare_exchange_weak(
            current,
            current + accepted,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => return accepted,
            Err(actual) => current = actual,
        }
    }
}

fn transfer_rate(bytes: u64, elapsed: Duration) -> u64 {
    let millis = elapsed.as_millis().max(1);
    (u128::from(bytes) * 1_000 / millis).min(u128::from(u64::MAX)) as u64
}

fn bounded_error(error: &anyhow::Error) -> String {
    bounded_text(format!("{error:#}"))
}

fn bounded_text(value: impl AsRef<str>) -> String {
    value.as_ref().chars().take(MAX_ERROR_CHARS).collect()
}

fn unix_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}

async fn wait_for_cancellation(cancellation: &mut watch::Receiver<bool>) {
    if *cancellation.borrow() {
        return;
    }
    while cancellation.changed().await.is_ok() {
        if *cancellation.borrow() {
            return;
        }
    }
}

async fn wait_for_cancellation_owned(mut cancellation: watch::Receiver<bool>) {
    wait_for_cancellation(&mut cancellation).await;
}

fn prune_completed(state: &mut TaskState) {
    while state.tasks.len() >= MAX_RETAINED_TESTS {
        let Some(index) = state.order.iter().position(|id| {
            state
                .tasks
                .get(id)
                .is_some_and(|entry| entry.task.status.is_terminal())
        }) else {
            break;
        };
        if let Some(id) = state.order.remove(index) {
            state.tasks.remove(&id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_limits_are_split_and_counted_without_overshoot() {
        let shares = (0..3)
            .map(|worker| split_byte_limit(10, 3, worker))
            .collect::<Vec<_>>();
        assert_eq!(shares, vec![4, 3, 3]);

        let counter = AtomicU64::new(0);
        assert_eq!(add_bounded(&counter, 8, 10), 8);
        assert_eq!(add_bounded(&counter, 8, 10), 2);
        assert_eq!(add_bounded(&counter, 1, 10), 0);
        assert_eq!(counter.load(Ordering::Relaxed), 10);
    }

    #[test]
    fn transfer_urls_are_http_only_and_do_not_accept_credentials() {
        assert!(parse_transfer_url("https://download.example.test/data").is_ok());
        assert!(parse_transfer_url("file:///tmp/data").is_err());
        assert!(parse_transfer_url("http://mock-user:mock-pass@example.test/").is_err());
        assert!(parse_transfer_url("http://example.test/#fragment").is_err());
    }

    #[tokio::test]
    async fn private_only_policy_throughput_tasks_fail_with_structured_policy_codes() {
        let profile = crate::profile::parse_str(
            "\
[Proxy]
WG = wireguard, section-name=wg-private
TS = tailscale, section-name=ts-private
[Proxy Group]
SelectWG = select, WG
SelectTS = select, TS
[WireGuard wg-private]
private-key = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=
self-ip = 192.0.2.2
peer = (public-key = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=, allowed-ips = 192.0.2.0/24, endpoint = 203.0.113.2:51820)
[Tailscale ts-private]
auth-key = mock-secret
",
            &Default::default(),
        )
        .unwrap();
        let engine = Arc::new(PolicyEngine::new(
            crate::runtime::policy::PolicyTable::from_profile(&profile).unwrap(),
        ));
        let resolver = DnsResolver::new(crate::runtime::dns::DnsConfig::default());
        let events = RuntimeEventLog::new(16);
        let mut published = events.subscribe();
        let manager = ThroughputTaskManager::new(events);
        let testing = TestingConfig::default();
        for (policy, expected_code) in [
            ("SelectWG", "policy.wireguard_private_only"),
            ("SelectTS", "policy.tailscale_private_only"),
        ] {
            let started = manager
                .start(
                    Arc::clone(&engine),
                    Arc::clone(&resolver),
                    1,
                    &testing,
                    ControlThroughputTestRequest {
                        policy: policy.into(),
                        direction: ControlThroughputDirection::Download,
                        url: Some("https://download.example.test/data".into()),
                        duration_ms: Some(1_000),
                        byte_limit: Some(1024),
                        concurrency: Some(1),
                    },
                )
                .unwrap();
            tokio::time::timeout(
                Duration::from_secs(5),
                RuntimeEventLog::next_task_event(
                    &mut published,
                    started.id,
                    &[
                        "throughput-test.completed",
                        "throughput-test.cancelled",
                        "throughput-test.failed",
                    ],
                ),
            )
            .await
            .expect("the throughput task never finished");
            let finished = manager.get(started.id).unwrap();
            assert_eq!(finished.status, ControlThroughputTestStatus::Failed);
            assert_eq!(finished.error_code.as_deref(), Some(expected_code));
        }
    }
}
