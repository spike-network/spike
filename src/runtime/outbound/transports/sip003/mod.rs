//! SIP003 external transport plugins for Shadowsocks.
//!
//! A plugin is started on demand, receives the standard `SS_*` environment,
//! and exposes a loopback TCP listener. Concurrent connections for the same
//! policy/configuration share the child process. When an `underlying-proxy`
//! supplied a preconnected stream, a loopback bridge preserves that policy
//! path instead of allowing the child to dial the server directly.
//!
//! Concurrent bridged plugin instances are bounded per plugin key and globally;
//! operators may tune those caps with `SPIKE_SIP003_MAX_BRIDGES_PER_KEY`
//! (default `128`) and `SPIKE_SIP003_MAX_BRIDGES` (default `256`).

use super::child_lifecycle::ManagedChild;
use anyhow::{Context, Result, bail};
use spike_transport::AnyStream;
use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::process::Stdio;
use std::sync::{Arc, LazyLock, Mutex as StdMutex, Weak};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::Command;
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

const START_RETRY_INTERVAL: Duration = Duration::from_millis(10);
const BRIDGE_QUEUE_CAPACITY: usize = 128;
const MAX_BRIDGED_PLUGIN_INSTANCES_PER_KEY: usize = 128;
const MAX_BRIDGED_PLUGIN_INSTANCES_GLOBAL: usize = 256;
const ENV_MAX_BRIDGES_PER_KEY: &str = "SPIKE_SIP003_MAX_BRIDGES_PER_KEY";
const ENV_MAX_BRIDGES_GLOBAL: &str = "SPIKE_SIP003_MAX_BRIDGES";
const SATURATION_WARN_INTERVAL: Duration = Duration::from_secs(60);

#[cfg(all(test, target_os = "macos"))]
mod traffic_tests;

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
struct PluginKey {
    scope: String,
    executable: String,
    options: Option<String>,
    remote_host: String,
    remote_port: u16,
    bridged: bool,
}

struct BridgedStream {
    stream: AnyStream,
    owner: Weak<()>,
}

struct BridgedPluginPermit {
    // Drop global before per-key (reverse of acquisition order) so waiters
    // already holding a per-key slot can advance immediately.
    _global: OwnedSemaphorePermit,
    _per_key: OwnedSemaphorePermit,
}

struct PluginBridge {
    streams: mpsc::Sender<BridgedStream>,
    task: JoinHandle<()>,
    _permit: BridgedPluginPermit,
}

struct PluginInstance {
    local_addr: SocketAddr,
    child: StdMutex<Option<ManagedChild>>,
    bridge: Option<PluginBridge>,
}

impl PluginInstance {
    fn exited(&self) -> Result<Option<std::process::ExitStatus>> {
        self.child
            .lock()
            .map_err(|_| anyhow::anyhow!("SIP003 child lock poisoned"))?
            .as_mut()
            .context("SIP003 child is shutting down")?
            .try_wait()
            .context("query SIP003 plugin status")
    }
}

impl Drop for PluginInstance {
    fn drop(&mut self) {
        if let Some(bridge) = &self.bridge {
            bridge.task.abort();
        }
        if let Ok(child) = self.child.get_mut()
            && let Some(child) = child.take()
        {
            drop(child);
        }
    }
}

struct PluginStream {
    stream: spike_transport::MeteredStream<TcpStream>,
    _instance: Arc<PluginInstance>,
    _bridge_owner: Option<Arc<()>>,
}

impl AsyncRead for PluginStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for PluginStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[derive(Clone, Copy)]
enum SaturationScope {
    PerKey,
    Global,
}

struct SaturationWarnState {
    last_warned: Instant,
    suppressed: usize,
}

impl SaturationWarnState {
    fn new(now: Instant) -> Self {
        Self {
            last_warned: now,
            suppressed: 0,
        }
    }

    fn record(&mut self, now: Instant) -> Option<usize> {
        if now.saturating_duration_since(self.last_warned) < SATURATION_WARN_INTERVAL {
            self.suppressed = self.suppressed.saturating_add(1);
            None
        } else {
            let suppressed = std::mem::replace(&mut self.suppressed, 0);
            self.last_warned = now;
            Some(suppressed)
        }
    }
}

#[derive(Default)]
struct SaturationWarnTracker {
    global: Option<SaturationWarnState>,
    per_key: HashMap<PluginKey, SaturationWarnState>,
}

impl SaturationWarnTracker {
    fn record(&mut self, scope: SaturationScope, key: &PluginKey, now: Instant) -> Option<usize> {
        match scope {
            SaturationScope::Global => match &mut self.global {
                Some(state) => state.record(now),
                None => {
                    self.global = Some(SaturationWarnState::new(now));
                    Some(0)
                }
            },
            SaturationScope::PerKey => {
                let stale_ttl = SATURATION_WARN_INTERVAL.saturating_mul(10);
                self.per_key.retain(|existing, state| {
                    let elapsed = now.saturating_duration_since(state.last_warned);
                    existing == key
                        || elapsed < SATURATION_WARN_INTERVAL
                        || (state.suppressed > 0 && elapsed < stale_ttl)
                });
                match self.per_key.get_mut(key) {
                    Some(state) => state.record(now),
                    None => {
                        self.per_key
                            .insert(key.clone(), SaturationWarnState::new(now));
                        Some(0)
                    }
                }
            }
        }
    }
}

fn parse_positive_usize(raw: &str) -> Option<usize> {
    raw.trim()
        .parse::<usize>()
        .ok()
        .filter(|&parsed| parsed > 0)
        .map(|parsed| parsed.min(Semaphore::MAX_PERMITS))
}

fn resolve_env_limit(name: &str, value: Option<&str>, fallback: usize) -> (usize, bool) {
    let Some(raw) = value else {
        return (fallback, false);
    };
    if let Some(parsed) = parse_positive_usize(raw) {
        return (parsed, true);
    }
    warn!(
        env = name,
        value = raw,
        default = fallback,
        "ignoring invalid SIP003 bridged plugin concurrency limit env var; expected a positive integer, falling back to default"
    );
    (fallback, false)
}

fn resolve_bridged_limits(per_key_env: Option<&str>, global_env: Option<&str>) -> (usize, usize) {
    let (max_per_key, per_key_valid) = resolve_env_limit(
        ENV_MAX_BRIDGES_PER_KEY,
        per_key_env,
        MAX_BRIDGED_PLUGIN_INSTANCES_PER_KEY,
    );
    let global_fallback = MAX_BRIDGED_PLUGIN_INSTANCES_GLOBAL.max(max_per_key);
    let (max_global, global_valid) =
        resolve_env_limit(ENV_MAX_BRIDGES_GLOBAL, global_env, global_fallback);

    if per_key_valid || global_valid {
        if !global_valid && max_global > MAX_BRIDGED_PLUGIN_INSTANCES_GLOBAL {
            info!(
                max_per_key,
                max_global,
                default_global = MAX_BRIDGED_PLUGIN_INSTANCES_GLOBAL,
                "configured SIP003 bridged plugin concurrency limits from environment; raised global limit to match per-key limit"
            );
        } else {
            info!(
                max_per_key,
                max_global, "configured SIP003 bridged plugin concurrency limits from environment"
            );
        }
    }

    (max_per_key, max_global)
}

struct BridgedPluginLimiter {
    max_per_key: usize,
    max_global: usize,
    global: Arc<Semaphore>,
    limits: StdMutex<HashMap<PluginKey, Arc<Semaphore>>>,
    warn_tracker: StdMutex<SaturationWarnTracker>,
}

impl BridgedPluginLimiter {
    fn from_env() -> Self {
        let per_key_env = std::env::var_os(ENV_MAX_BRIDGES_PER_KEY)
            .map(|value| value.to_string_lossy().into_owned());
        let global_env = std::env::var_os(ENV_MAX_BRIDGES_GLOBAL)
            .map(|value| value.to_string_lossy().into_owned());
        let (max_per_key, max_global) =
            resolve_bridged_limits(per_key_env.as_deref(), global_env.as_deref());
        Self::new(max_per_key, max_global)
    }

    fn new(max_per_key: usize, max_global: usize) -> Self {
        let max_per_key = max_per_key.clamp(1, Semaphore::MAX_PERMITS);
        let max_global = max_global.clamp(1, Semaphore::MAX_PERMITS);
        Self {
            max_per_key,
            max_global,
            global: Arc::new(Semaphore::new(max_global)),
            limits: StdMutex::new(HashMap::new()),
            warn_tracker: StdMutex::new(SaturationWarnTracker::default()),
        }
    }

    fn semaphore_for(&self, key: &PluginKey) -> Arc<Semaphore> {
        let mut limits = self
            .limits
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // Entries with strong_count == 1 are referenced solely by this map (zero active
        // permits and zero waiters), so pruning them keeps the map bounded without races.
        limits.retain(|_, semaphore| Arc::strong_count(semaphore) > 1);
        Arc::clone(
            limits
                .entry(key.clone())
                .or_insert_with(|| Arc::new(Semaphore::new(self.max_per_key))),
        )
    }

    fn record_saturation_warn(
        &self,
        scope: SaturationScope,
        key: &PluginKey,
        now: Instant,
    ) -> Option<usize> {
        self.warn_tracker
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .record(scope, key, now)
    }

    #[cfg(test)]
    fn prune(&self) {
        let mut limits = self
            .limits
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        limits.retain(|_, semaphore| Arc::strong_count(semaphore) > 1);
    }

    #[cfg(test)]
    fn entry_count(&self) -> usize {
        self.limits
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }
}

static PLUGINS: LazyLock<Mutex<HashMap<PluginKey, Weak<PluginInstance>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static BRIDGED_PLUGIN_LIMITS: LazyLock<BridgedPluginLimiter> =
    LazyLock::new(BridgedPluginLimiter::from_env);

/// Open one Shadowsocks byte stream through a SIP003 plugin.
pub(crate) async fn connect(
    executable: &str,
    options: Option<&str>,
    remote_host: &str,
    remote_port: u16,
    mut underlying: Option<AnyStream>,
    timeout: Duration,
    scope: &str,
) -> Result<AnyStream> {
    if executable.trim().is_empty() {
        bail!("SIP003 plugin executable is empty");
    }
    let key = PluginKey {
        scope: scope.to_string(),
        executable: executable.to_string(),
        options: options.map(str::to_string),
        remote_host: remote_host.to_string(),
        remote_port,
        bridged: underlying.is_some(),
    };
    let deadline = Instant::now() + timeout;
    let mut last_error = None;

    // A child may have exited between the weak-cache lookup and the local
    // connect. Evict and restart once before surfacing the failure.
    for _ in 0..2 {
        let instance = plugin_instance(&key, deadline).await?;
        match connect_local(&instance, deadline).await {
            Ok(stream) => {
                let mut bridge_owner = None;
                if let Some(remote) = underlying.take() {
                    let bridge = instance
                        .bridge
                        .as_ref()
                        .context("SIP003 chained plugin has no stream bridge")?;
                    let owner = Arc::new(());
                    match send_bridged_stream(
                        &bridge.streams,
                        remote,
                        Arc::downgrade(&owner),
                        deadline,
                    )
                    .await
                    {
                        Ok(()) => {
                            bridge_owner = Some(owner);
                        }
                        Err(BridgedSendError::Closed(remote)) => {
                            underlying = Some(remote);
                            last_error = Some(anyhow::anyhow!("SIP003 stream bridge stopped"));
                            evict(&key, &instance).await;
                            drop(stream);
                            continue;
                        }
                        Err(BridgedSendError::TimedOut) => {
                            evict(&key, &instance).await;
                            drop(stream);
                            bail!("SIP003 stream bridge send timed out");
                        }
                    }
                }
                return Ok(AnyStream::new(PluginStream {
                    stream: spike_transport::TcpTrafficContext::capture().meter(stream),
                    _instance: instance,
                    _bridge_owner: bridge_owner,
                }));
            }
            Err(error) => {
                last_error = Some(error);
                evict(&key, &instance).await;
            }
        }
    }

    Err(last_error.unwrap_or_else(|| anyhow::anyhow!("SIP003 plugin startup failed")))
}

enum BridgedSendError {
    Closed(AnyStream),
    TimedOut,
}

async fn send_bridged_stream(
    sender: &mpsc::Sender<BridgedStream>,
    stream: AnyStream,
    owner: Weak<()>,
    deadline: Instant,
) -> std::result::Result<(), BridgedSendError> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    match tokio::time::timeout(remaining, sender.send(BridgedStream { stream, owner })).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => Err(BridgedSendError::Closed(error.0.stream)),
        Err(_) => Err(BridgedSendError::TimedOut),
    }
}

impl BridgedPluginLimiter {
    async fn acquire_scoped_permit(
        &self,
        semaphore: Arc<Semaphore>,
        limit: usize,
        scope: SaturationScope,
        key: &PluginKey,
        deadline: Instant,
    ) -> Result<OwnedSemaphorePermit> {
        if let Ok(permit) = Arc::clone(&semaphore).try_acquire_owned() {
            return Ok(permit);
        }
        let now = Instant::now();
        let remaining = deadline.saturating_duration_since(now);
        let label = match scope {
            SaturationScope::PerKey => "per-key",
            SaturationScope::Global => "global",
        };
        if remaining.is_zero() {
            if let Some(suppressed) = self.record_saturation_warn(scope, key, now) {
                warn!(
                    scope = %key.scope,
                    plugin = %key.executable,
                    remote_host = %key.remote_host,
                    remote_port = key.remote_port,
                    limit_scope = label,
                    limit,
                    suppressed,
                    "SIP003 bridged plugin concurrency limit saturated with no time remaining to wait"
                );
            }
            bail!("SIP003 bridged plugin {label} concurrency limit ({limit}) reached");
        }
        if let Some(suppressed) = self.record_saturation_warn(scope, key, now) {
            warn!(
                scope = %key.scope,
                plugin = %key.executable,
                remote_host = %key.remote_host,
                remote_port = key.remote_port,
                limit_scope = label,
                limit,
                suppressed,
                wait_ms = remaining.as_millis() as u64,
                "SIP003 bridged plugin concurrency limit saturated; waiting for an active bridged stream to close"
            );
        }
        match tokio::time::timeout(remaining, semaphore.acquire_owned()).await {
            Ok(Ok(permit)) => Ok(permit),
            Ok(Err(_)) => bail!("SIP003 bridged plugin {label} concurrency limiter closed"),
            Err(_) => {
                bail!(
                    "SIP003 bridged plugin {label} concurrency limit ({limit}) reached before timeout"
                )
            }
        }
    }

    async fn acquire_permit(
        &self,
        key: &PluginKey,
        deadline: Instant,
    ) -> Result<BridgedPluginPermit> {
        // Acquire strictly in per-key -> global order so deadlock across the two
        // semaphores is impossible. If global acquisition fails, times out, or is
        // cancelled, `per_key` drops automatically and releases the per-key slot.
        let per_key = self
            .acquire_scoped_permit(
                self.semaphore_for(key),
                self.max_per_key,
                SaturationScope::PerKey,
                key,
                deadline,
            )
            .await?;
        let global = self
            .acquire_scoped_permit(
                Arc::clone(&self.global),
                self.max_global,
                SaturationScope::Global,
                key,
                deadline,
            )
            .await?;
        Ok(BridgedPluginPermit {
            _global: global,
            _per_key: per_key,
        })
    }
}

async fn acquire_bridged_permit(
    key: &PluginKey,
    limiter: &BridgedPluginLimiter,
    deadline: Instant,
) -> Result<BridgedPluginPermit> {
    limiter.acquire_permit(key, deadline).await
}

async fn plugin_instance(key: &PluginKey, deadline: Instant) -> Result<Arc<PluginInstance>> {
    plugin_instance_with_limiter(key, deadline, &BRIDGED_PLUGIN_LIMITS).await
}

async fn plugin_instance_with_limiter(
    key: &PluginKey,
    deadline: Instant,
    bridged_limiter: &BridgedPluginLimiter,
) -> Result<Arc<PluginInstance>> {
    if key.bridged {
        // Isolate bridged (underlying-proxy) requests in a dedicated plugin
        // instance so concurrent or dropped requests can never cross-pair
        // preconnected underlying streams on a shared bridge port, while
        // bounding concurrent bridged processes both per PluginKey and globally
        // so bursts cannot exhaust PIDs/FDs or starve other nodes.
        let permit = acquire_bridged_permit(key, bridged_limiter, deadline).await?;
        return Ok(Arc::new(start_plugin(key, Some(permit)).await?));
    }
    let mut plugins = PLUGINS.lock().await;
    plugins.retain(|_, instance| instance.strong_count() > 0);
    if let Some(instance) = plugins.get(key).and_then(Weak::upgrade) {
        return Ok(instance);
    }
    let instance = Arc::new(start_plugin(key, None).await?);
    plugins.insert(key.clone(), Arc::downgrade(&instance));
    Ok(instance)
}

async fn evict(key: &PluginKey, instance: &Arc<PluginInstance>) {
    let mut plugins = PLUGINS.lock().await;
    if plugins
        .get(key)
        .and_then(Weak::upgrade)
        .is_some_and(|cached| Arc::ptr_eq(&cached, instance))
    {
        plugins.remove(key);
    }
}

async fn start_plugin(
    key: &PluginKey,
    bridged_permit: Option<BridgedPluginPermit>,
) -> Result<PluginInstance> {
    let local_port = reserve_loopback_port()?;
    let local_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, local_port));

    let (plugin_remote_host, plugin_remote_port, bridge) = if key.bridged {
        let permit = bridged_permit.context("missing SIP003 bridged plugin permit")?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .context("bind SIP003 underlying bridge")?;
        let bridge_port = listener.local_addr()?.port();
        let (streams, receiver) = mpsc::channel(BRIDGE_QUEUE_CAPACITY);
        let task = crate::runtime::dns::spawn_connector_task(run_bridge(listener, receiver));
        (
            Ipv4Addr::LOCALHOST.to_string(),
            bridge_port,
            Some(PluginBridge {
                streams,
                task,
                _permit: permit,
            }),
        )
    } else {
        (key.remote_host.clone(), key.remote_port, None)
    };

    let mut command = Command::new(&key.executable);
    command
        .kill_on_drop(true)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .env_remove("SS_REMOTE_HOST")
        .env_remove("SS_REMOTE_PORT")
        .env_remove("SS_LOCAL_HOST")
        .env_remove("SS_LOCAL_PORT")
        .env_remove("SS_PLUGIN_OPTIONS")
        .env("SS_REMOTE_HOST", plugin_remote_host)
        .env("SS_REMOTE_PORT", plugin_remote_port.to_string())
        .env("SS_LOCAL_HOST", Ipv4Addr::LOCALHOST.to_string())
        .env("SS_LOCAL_PORT", local_port.to_string());
    if let Some(options) = key.options.as_deref() {
        command.env("SS_PLUGIN_OPTIONS", options);
    }
    let child = ManagedChild::spawn(&mut command, false)
        .with_context(|| format!("start SIP003 plugin `{}`", key.executable))?;
    debug!(plugin = %key.executable, local = %local_addr, bridged = key.bridged, "started SIP003 plugin");

    Ok(PluginInstance {
        local_addr,
        child: StdMutex::new(Some(child)),
        bridge,
    })
}

fn reserve_loopback_port() -> Result<u16> {
    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .context("reserve SIP003 plugin port")?;
    Ok(listener.local_addr()?.port())
}

fn configure_loopback_socket(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
}

async fn connect_local(instance: &PluginInstance, deadline: Instant) -> Result<TcpStream> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let connected = tokio::time::timeout(remaining, TcpStream::connect(instance.local_addr))
            .await
            .map_err(|_| anyhow::anyhow!("SIP003 plugin listener startup timed out"))?;
        match connected {
            Ok(stream) => {
                if let Some(status) = instance.exited()? {
                    bail!("SIP003 plugin exited before accepting connections: {status}");
                }
                configure_loopback_socket(&stream);
                return Ok(stream);
            }
            Err(error) => {
                if let Some(status) = instance.exited()? {
                    bail!("SIP003 plugin exited before accepting connections: {status}");
                }
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(error).context("SIP003 plugin listener startup timed out");
                }
                tokio::time::sleep(START_RETRY_INTERVAL.min(remaining)).await;
            }
        }
    }
}

async fn run_bridge(listener: TcpListener, mut streams: mpsc::Receiver<BridgedStream>) {
    loop {
        let (plugin, _) = match listener.accept().await {
            Ok(connection) => connection,
            Err(error) => {
                warn!(%error, "SIP003 underlying bridge accept failed");
                return;
            }
        };
        configure_loopback_socket(&plugin);
        let Some(mut underlying) = recv_live_bridged_stream(&mut streams).await else {
            return;
        };
        let mut plugin = spike_transport::TcpTrafficContext::capture().meter(plugin);
        crate::runtime::dns::spawn_connector_task(async move {
            if let Err(error) = tokio::io::copy_bidirectional(&mut plugin, &mut underlying).await {
                debug!(%error, "SIP003 underlying bridge closed");
            }
        });
    }
}

async fn recv_live_bridged_stream(
    streams: &mut mpsc::Receiver<BridgedStream>,
) -> Option<AnyStream> {
    while let Some(entry) = streams.recv().await {
        if entry.owner.strong_count() > 0 {
            return Some(entry.stream);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn editor_retirement_closes_bridge_and_its_established_relays() {
        let context = crate::runtime::dns::ConnectorDnsContext::new(None);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let (streams, receiver) = mpsc::channel(BRIDGE_QUEUE_CAPACITY);
        let mut worker = None;
        context
            .scope(async {
                worker = Some(crate::runtime::dns::spawn_connector_task(run_bridge(
                    listener, receiver,
                )));
            })
            .await;
        let (underlying, mut peer) = tokio::io::duplex(4096);
        let owner = Arc::new(());
        streams
            .send(BridgedStream {
                stream: AnyStream::new(underlying),
                owner: Arc::downgrade(&owner),
            })
            .await
            .unwrap();
        let mut plugin = TcpStream::connect(address).await.unwrap();
        plugin.write_all(b"mock").await.unwrap();
        let mut received = [0_u8; 4];
        tokio::time::timeout(Duration::from_secs(1), peer.read_exact(&mut received))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&received, b"mock");
        context.retire_tasks(Duration::from_secs(1)).await.unwrap();
        assert!(worker.unwrap().await.unwrap_err().is_cancelled());
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), peer.read(&mut [0]))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), plugin.read(&mut [0]))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        assert!(streams.is_closed());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn connect_local_rejects_exited_plugin_even_when_port_accepts() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let unrelated_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let addr = unrelated_listener.local_addr().unwrap();
            let mut command = Command::new("true");
            command
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .kill_on_drop(true);
            let mut child = ManagedChild::spawn(&mut command, false).unwrap();
            // Wait until the child has definitely exited before calling connect_local.
            let _ = child.wait().await.unwrap();
            let instance = PluginInstance {
                local_addr: addr,
                child: StdMutex::new(Some(child)),
                bridge: None,
            };
            let err = connect_local(&instance, Instant::now() + Duration::from_secs(1))
                .await
                .unwrap_err();
            assert!(
                err.to_string().contains("exited before accepting"),
                "{err:#}"
            );
        })
        .await
        .expect("connect_local exited-child test timed out");
    }

    #[tokio::test]
    async fn run_bridge_skips_dropped_stale_requests_and_pairs_live_stream() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let address = listener.local_addr().unwrap();
            let (streams, receiver) = mpsc::channel(BRIDGE_QUEUE_CAPACITY);
            let worker = tokio::spawn(run_bridge(listener, receiver));

            // Queue a stale request whose owner has already been dropped.
            let (stale_underlying, _stale_peer) = tokio::io::duplex(4096);
            let stale_owner = Arc::new(());
            let stale_weak = Arc::downgrade(&stale_owner);
            drop(stale_owner);
            streams
                .send(BridgedStream {
                    stream: AnyStream::new(stale_underlying),
                    owner: stale_weak,
                })
                .await
                .unwrap();

            // Queue a live request.
            let (live_underlying, mut live_peer) = tokio::io::duplex(4096);
            let live_owner = Arc::new(());
            streams
                .send(BridgedStream {
                    stream: AnyStream::new(live_underlying),
                    owner: Arc::downgrade(&live_owner),
                })
                .await
                .unwrap();

            let mut plugin = TcpStream::connect(address).await.unwrap();
            plugin.write_all(b"live").await.unwrap();
            let mut received = [0u8; 4];
            live_peer.read_exact(&mut received).await.unwrap();
            assert_eq!(&received, b"live");

            worker.abort();
            let _ = worker.await;
        })
        .await
        .expect("stale bridge skip test timed out");
    }

    #[tokio::test]
    async fn send_bridged_stream_times_out_when_queue_is_full() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (tx, _rx) = mpsc::channel(1);
            let owner1 = Arc::new(());
            let (s1, _p1) = tokio::io::duplex(64);
            send_bridged_stream(
                &tx,
                AnyStream::new(s1),
                Arc::downgrade(&owner1),
                Instant::now() + Duration::from_secs(1),
            )
            .await
            .ok()
            .unwrap();

            let owner2 = Arc::new(());
            let (s2, _p2) = tokio::io::duplex(64);
            let res = send_bridged_stream(
                &tx,
                AnyStream::new(s2),
                Arc::downgrade(&owner2),
                Instant::now() + Duration::from_millis(25),
            )
            .await;
            assert!(matches!(res, Err(BridgedSendError::TimedOut)));
        })
        .await
        .expect("bounded bridge send test timed out");
    }

    #[tokio::test]
    async fn bridged_plugin_concurrency_limit_is_per_key_releases_on_drop_and_prunes() {
        tokio::time::timeout(Duration::from_secs(5), async {
            assert_eq!(MAX_BRIDGED_PLUGIN_INSTANCES_PER_KEY, 128);
            assert_eq!(MAX_BRIDGED_PLUGIN_INSTANCES_GLOBAL, 256);
            let limiter = BridgedPluginLimiter::new(2, 4);
            let key_a = PluginKey {
                scope: "mock-sip003-limit".into(),
                executable: "/nonexistent-mock-sip003-plugin-binary".into(),
                options: None,
                remote_host: "node-a.example.test".into(),
                remote_port: 8388,
                bridged: true,
            };
            let key_b = PluginKey {
                remote_host: "node-b.example.test".into(),
                ..key_a.clone()
            };

            // A failed bridged plugin spawn must release its permit immediately, leaving
            // the key unreferenced so subsequent pruning removes it.
            assert!(
                plugin_instance_with_limiter(
                    &key_a,
                    Instant::now() + Duration::from_secs(1),
                    &limiter,
                )
                .await
                .is_err()
            );
            limiter.prune();
            assert_eq!(limiter.entry_count(), 0);

            // Two active bridged PluginInstances saturate key_a's semaphore.
            let p1 =
                acquire_bridged_permit(&key_a, &limiter, Instant::now() + Duration::from_secs(1))
                    .await
                    .unwrap();
            let p2 =
                acquire_bridged_permit(&key_a, &limiter, Instant::now() + Duration::from_secs(1))
                    .await
                    .unwrap();
            let (tx1, _rx1) = mpsc::channel(1);
            let (tx2, _rx2) = mpsc::channel(1);
            let inst1 = Arc::new(PluginInstance {
                local_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 1)),
                child: StdMutex::new(None),
                bridge: Some(PluginBridge {
                    streams: tx1,
                    task: tokio::spawn(std::future::pending()),
                    _permit: p1,
                }),
            });
            let inst2 = Arc::new(PluginInstance {
                local_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 2)),
                child: StdMutex::new(None),
                bridge: Some(PluginBridge {
                    streams: tx2,
                    task: tokio::spawn(std::future::pending()),
                    _permit: p2,
                }),
            });
            assert_eq!(limiter.semaphore_for(&key_a).available_permits(), 0);

            // Saturating key_a must not starve key_b (different node gets its own semaphore).
            let pb1 =
                acquire_bridged_permit(&key_b, &limiter, Instant::now() + Duration::from_secs(1))
                    .await
                    .unwrap();
            let pb2 =
                acquire_bridged_permit(&key_b, &limiter, Instant::now() + Duration::from_secs(1))
                    .await
                    .unwrap();
            assert_eq!(limiter.entry_count(), 2);

            // A third bridged request on key_a blocks, warns, and fails with concurrency-limit
            // timeout without attempting to spawn a process.
            let err = plugin_instance_with_limiter(
                &key_a,
                Instant::now() + Duration::from_millis(30),
                &limiter,
            )
            .await
            .err()
            .expect("saturated bridged plugin limiter must reject third spawn on key_a");
            assert!(err.to_string().contains("concurrency limit"), "{err:#}");

            // Dropping one PluginInstance on key_a releases its permit cleanly.
            drop(inst1);
            assert_eq!(limiter.semaphore_for(&key_a).available_permits(), 1);
            let p3 =
                acquire_bridged_permit(&key_a, &limiter, Instant::now() + Duration::from_secs(1))
                    .await
                    .unwrap();
            drop(p3);
            drop(inst2);

            // Once all permits for key_a are dropped, accessing key_b automatically prunes key_a.
            let _sem_b = limiter.semaphore_for(&key_b);
            assert_eq!(limiter.entry_count(), 1);
            drop(_sem_b);
            drop(pb1);
            drop(pb2);

            // Once all permits across all keys are dropped, pruning leaves the map empty.
            limiter.prune();
            assert_eq!(limiter.entry_count(), 0);
        })
        .await
        .expect("bridged plugin concurrency limit test timed out");
    }

    #[test]
    fn bridged_plugin_limit_env_resolution_defaults_overrides_and_clamps() {
        assert_eq!(MAX_BRIDGED_PLUGIN_INSTANCES_PER_KEY, 128);
        assert_eq!(MAX_BRIDGED_PLUGIN_INSTANCES_GLOBAL, 256);
        assert_eq!(resolve_bridged_limits(None, None), (128, 256));
        assert_eq!(resolve_bridged_limits(Some("64"), Some("192")), (64, 192));
        assert_eq!(resolve_bridged_limits(Some(" 32 "), None), (32, 256));
        assert_eq!(resolve_bridged_limits(Some("512"), None), (512, 512));
        assert_eq!(resolve_bridged_limits(None, Some("64")), (128, 64));
        assert_eq!(resolve_bridged_limits(Some("32"), Some("16")), (32, 16));
        assert_eq!(resolve_bridged_limits(Some("0"), Some("0")), (128, 256));
        assert_eq!(
            resolve_bridged_limits(Some("-5"), Some("invalid")),
            (128, 256)
        );
        assert_eq!(resolve_bridged_limits(Some(""), Some("   ")), (128, 256));
    }

    #[tokio::test]
    async fn bridged_plugin_global_cap_bounds_across_keys_and_releases_per_key_on_timeout() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let limiter = Arc::new(BridgedPluginLimiter::new(2, 3));
            let key_a = PluginKey {
                scope: "mock-sip003-global".into(),
                executable: "/nonexistent-mock-sip003-plugin-binary".into(),
                options: None,
                remote_host: "node-a.example.test".into(),
                remote_port: 8388,
                bridged: true,
            };
            let key_b = PluginKey {
                remote_host: "node-b.example.test".into(),
                ..key_a.clone()
            };
            let key_c = PluginKey {
                remote_host: "node-c.example.test".into(),
                ..key_a.clone()
            };

            // Fill global cap (3) across two keys: 2 on key_a + 1 on key_b.
            let pa1 =
                acquire_bridged_permit(&key_a, &limiter, Instant::now() + Duration::from_secs(1))
                    .await
                    .unwrap();
            let pa2 =
                acquire_bridged_permit(&key_a, &limiter, Instant::now() + Duration::from_secs(1))
                    .await
                    .unwrap();
            let pb1 =
                acquire_bridged_permit(&key_b, &limiter, Instant::now() + Duration::from_secs(1))
                    .await
                    .unwrap();
            assert_eq!(limiter.semaphore_for(&key_a).available_permits(), 0);
            assert_eq!(limiter.semaphore_for(&key_b).available_permits(), 1);
            assert_eq!(limiter.global.available_permits(), 0);

            // key_b still has 1 per-key slot available, so acquiring per-key succeeds first
            // and then global acquisition times out. That timeout must release key_b's
            // per-key slot without leaking it.
            let err = plugin_instance_with_limiter(
                &key_b,
                Instant::now() + Duration::from_millis(30),
                &limiter,
            )
            .await
            .err()
            .expect("global cap must reject fourth concurrent bridged plugin");
            assert!(
                err.to_string().contains("global concurrency limit"),
                "{err:#}"
            );
            assert_eq!(limiter.semaphore_for(&key_b).available_permits(), 1);
            assert_eq!(limiter.global.available_permits(), 0);

            // Immediate timeout on a third key must also reject on global cap and leave
            // no leaked per-key permit so pruning removes key_c.
            let err = acquire_bridged_permit(&key_c, &limiter, Instant::now())
                .await
                .err()
                .expect("zero-remaining global saturation must fail immediately");
            assert!(
                err.to_string().contains("global concurrency limit"),
                "{err:#}"
            );
            assert_eq!(limiter.semaphore_for(&key_c).available_permits(), 2);
            limiter.prune();
            assert_eq!(limiter.entry_count(), 2);

            // A waiter on key_c holding its per-key slot must unblock once key_a drops
            // one permit (no deadlock across per-key -> global ordering).
            let waiter_limiter = Arc::clone(&limiter);
            let waiter_key = key_c.clone();
            let waiter = tokio::spawn(async move {
                acquire_bridged_permit(
                    &waiter_key,
                    &waiter_limiter,
                    Instant::now() + Duration::from_secs(2),
                )
                .await
            });
            while limiter.semaphore_for(&key_c).available_permits() == 2 {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            drop(pa1);
            let pc1 = waiter.await.unwrap().unwrap();
            assert_eq!(limiter.semaphore_for(&key_a).available_permits(), 1);
            assert_eq!(limiter.semaphore_for(&key_c).available_permits(), 1);
            assert_eq!(limiter.global.available_permits(), 0);

            // Cancelling a task blocked on global must also release its per-key slot.
            let cancel_limiter = Arc::clone(&limiter);
            let cancel_key = key_b.clone();
            let cancelled = tokio::spawn(async move {
                let _ = acquire_bridged_permit(
                    &cancel_key,
                    &cancel_limiter,
                    Instant::now() + Duration::from_secs(2),
                )
                .await;
            });
            while limiter.semaphore_for(&key_b).available_permits() == 1 {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            cancelled.abort();
            let _ = cancelled.await;
            assert_eq!(limiter.semaphore_for(&key_b).available_permits(), 1);

            drop(pa2);
            drop(pb1);
            drop(pc1);
            assert_eq!(limiter.global.available_permits(), 3);
            limiter.prune();
            assert_eq!(limiter.entry_count(), 0);
        })
        .await
        .expect("bridged plugin global cap test timed out");
    }

    #[test]
    fn bridged_plugin_saturation_warning_rate_limiter_suppresses_and_reports_count() {
        assert_eq!(SATURATION_WARN_INTERVAL, Duration::from_secs(60));
        let limiter = BridgedPluginLimiter::new(1, 2);
        let key_a = PluginKey {
            scope: "mock-sip003-warn".into(),
            executable: "/nonexistent-mock-sip003-plugin-binary".into(),
            options: None,
            remote_host: "node-a.example.test".into(),
            remote_port: 8388,
            bridged: true,
        };
        let key_b = PluginKey {
            remote_host: "node-b.example.test".into(),
            ..key_a.clone()
        };

        let t0 = Instant::now();
        // First per-key saturation emits immediately with 0 suppressed.
        assert_eq!(
            limiter.record_saturation_warn(SaturationScope::PerKey, &key_a, t0),
            Some(0)
        );
        // Rapid repeats within the 60s window are suppressed and counted.
        assert_eq!(
            limiter.record_saturation_warn(
                SaturationScope::PerKey,
                &key_a,
                t0 + Duration::from_millis(1),
            ),
            None
        );
        assert_eq!(
            limiter.record_saturation_warn(
                SaturationScope::PerKey,
                &key_a,
                t0 + Duration::from_secs(30),
            ),
            None
        );
        assert_eq!(
            limiter.record_saturation_warn(
                SaturationScope::PerKey,
                &key_a,
                t0 + Duration::from_secs(59),
            ),
            None
        );

        // Other keys and global saturation have independent windows.
        assert_eq!(
            limiter.record_saturation_warn(
                SaturationScope::PerKey,
                &key_b,
                t0 + Duration::from_secs(10),
            ),
            Some(0)
        );
        assert_eq!(
            limiter.record_saturation_warn(
                SaturationScope::PerKey,
                &key_b,
                t0 + Duration::from_secs(20),
            ),
            None
        );
        assert_eq!(
            limiter.record_saturation_warn(
                SaturationScope::Global,
                &key_a,
                t0 + Duration::from_secs(5),
            ),
            Some(0)
        );
        assert_eq!(
            limiter.record_saturation_warn(
                SaturationScope::Global,
                &key_b,
                t0 + Duration::from_secs(15),
            ),
            None
        );
        assert_eq!(
            limiter.record_saturation_warn(
                SaturationScope::Global,
                &key_a,
                t0 + Duration::from_secs(50),
            ),
            None
        );

        // Once 60s elapse, the next saturation emits and reports accumulated suppressed count.
        assert_eq!(
            limiter.record_saturation_warn(
                SaturationScope::PerKey,
                &key_a,
                t0 + Duration::from_secs(60),
            ),
            Some(3)
        );
        // Subsequent repeat in the new window suppresses again, then reports on next window.
        assert_eq!(
            limiter.record_saturation_warn(
                SaturationScope::PerKey,
                &key_a,
                t0 + Duration::from_secs(61),
            ),
            None
        );
        assert_eq!(
            limiter.record_saturation_warn(
                SaturationScope::PerKey,
                &key_a,
                t0 + Duration::from_secs(120),
            ),
            Some(1)
        );
        // A quiet window reports 0 suppressed.
        assert_eq!(
            limiter.record_saturation_warn(
                SaturationScope::PerKey,
                &key_a,
                t0 + Duration::from_secs(180),
            ),
            Some(0)
        );

        // Global window elapses 60s after its first emission at t0 + 5s.
        assert_eq!(
            limiter.record_saturation_warn(
                SaturationScope::Global,
                &key_b,
                t0 + Duration::from_secs(65),
            ),
            Some(2)
        );
        assert_eq!(
            limiter.record_saturation_warn(
                SaturationScope::Global,
                &key_a,
                t0 + Duration::from_secs(125),
            ),
            Some(0)
        );
    }

    struct CapturedEvent {
        level: tracing::Level,
        fields: HashMap<String, String>,
    }

    #[derive(Default)]
    struct FieldRecorder(HashMap<String, String>);

    impl tracing::field::Visit for FieldRecorder {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            self.0
                .insert(field.name().to_string(), format!("{value:?}"));
        }

        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            self.0.insert(field.name().to_string(), value.to_string());
        }

        fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
            self.0.insert(field.name().to_string(), value.to_string());
        }
    }

    struct EventCapture(Arc<StdMutex<Vec<CapturedEvent>>>);

    impl<S: tracing::Subscriber> tracing_subscriber::layer::Layer<S> for EventCapture {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _ctx: tracing_subscriber::layer::Context<'_, S>,
        ) {
            let mut recorder = FieldRecorder::default();
            event.record(&mut recorder);
            self.0.lock().unwrap().push(CapturedEvent {
                level: *event.metadata().level(),
                fields: recorder.0,
            });
        }
    }

    #[test]
    fn bridged_plugin_limit_env_warns_on_invalid_and_logs_valid_overrides() {
        use tracing_subscriber::layer::SubscriberExt;

        let capture = |per_key: Option<&str>, global: Option<&str>| {
            let events = Arc::new(StdMutex::new(Vec::new()));
            let subscriber =
                tracing_subscriber::Registry::default().with(EventCapture(Arc::clone(&events)));
            let limits = tracing::subscriber::with_default(subscriber, || {
                resolve_bridged_limits(per_key, global)
            });
            let recorded = std::mem::take(&mut *events.lock().unwrap());
            (limits, recorded)
        };

        // Unset env vars stay silent.
        let (limits, events) = capture(None, None);
        assert_eq!(limits, (128, 256));
        assert!(events.is_empty());

        // Invalid global value (`0`) emits a visible WARN naming env var, raw value, and default.
        let (limits, events) = capture(None, Some("0"));
        assert_eq!(limits, (128, 256));
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].level, tracing::Level::WARN);
        assert_eq!(
            events[0].fields.get("env").map(String::as_str),
            Some(ENV_MAX_BRIDGES_GLOBAL)
        );
        assert_eq!(events[0].fields.get("value").map(String::as_str), Some("0"));
        assert_eq!(
            events[0].fields.get("default").map(String::as_str),
            Some("256")
        );

        // Empty and non-numeric values each emit a visible WARN with their fallback defaults.
        let (limits, events) = capture(Some(""), Some("typo"));
        assert_eq!(limits, (128, 256));
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].level, tracing::Level::WARN);
        assert_eq!(
            events[0].fields.get("env").map(String::as_str),
            Some(ENV_MAX_BRIDGES_PER_KEY)
        );
        assert_eq!(events[0].fields.get("value").map(String::as_str), Some(""));
        assert_eq!(
            events[0].fields.get("default").map(String::as_str),
            Some("128")
        );
        assert_eq!(events[1].level, tracing::Level::WARN);
        assert_eq!(
            events[1].fields.get("env").map(String::as_str),
            Some(ENV_MAX_BRIDGES_GLOBAL)
        );
        assert_eq!(
            events[1].fields.get("value").map(String::as_str),
            Some("typo")
        );
        assert_eq!(
            events[1].fields.get("default").map(String::as_str),
            Some("256")
        );

        // Valid env overrides emit INFO with the resolved limits.
        let (limits, events) = capture(Some("64"), Some("192"));
        assert_eq!(limits, (64, 192));
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].level, tracing::Level::INFO);
        assert_eq!(
            events[0].fields.get("max_per_key").map(String::as_str),
            Some("64")
        );
        assert_eq!(
            events[0].fields.get("max_global").map(String::as_str),
            Some("192")
        );

        // Per-key override above default global raises global limit and notes that at INFO.
        let (limits, events) = capture(Some("512"), None);
        assert_eq!(limits, (512, 512));
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].level, tracing::Level::INFO);
        assert_eq!(
            events[0].fields.get("max_per_key").map(String::as_str),
            Some("512")
        );
        assert_eq!(
            events[0].fields.get("max_global").map(String::as_str),
            Some("512")
        );
        assert_eq!(
            events[0].fields.get("default_global").map(String::as_str),
            Some("256")
        );
        assert!(
            events[0]
                .fields
                .get("message")
                .is_some_and(|message| message.contains("raised global limit")),
            "expected raised-global note in INFO message: {:?}",
            events[0].fields
        );

        // Valid per-key > 256 paired with an invalid global emits WARN (with raised fallback) + INFO.
        let (limits, events) = capture(Some("512"), Some("0"));
        assert_eq!(limits, (512, 512));
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].level, tracing::Level::WARN);
        assert_eq!(
            events[0].fields.get("env").map(String::as_str),
            Some(ENV_MAX_BRIDGES_GLOBAL)
        );
        assert_eq!(
            events[0].fields.get("default").map(String::as_str),
            Some("512")
        );
        assert_eq!(events[1].level, tracing::Level::INFO);
        assert_eq!(
            events[1].fields.get("max_global").map(String::as_str),
            Some("512")
        );
    }

    #[tokio::test]
    async fn bridged_plugin_saturation_burst_emits_single_warning_per_window() {
        use tracing::instrument::WithSubscriber;
        use tracing_subscriber::layer::SubscriberExt;

        tokio::time::timeout(Duration::from_secs(5), async {
            let events = Arc::new(StdMutex::new(Vec::new()));
            let subscriber =
                tracing_subscriber::Registry::default().with(EventCapture(Arc::clone(&events)));
            let warn_count = || {
                events
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|event| event.level == tracing::Level::WARN)
                    .count()
            };
            let limiter = BridgedPluginLimiter::new(1, 1);
            let key_a = PluginKey {
                scope: "mock-sip003-burst".into(),
                executable: "/nonexistent-mock-sip003-plugin-binary".into(),
                options: None,
                remote_host: "node-a.example.test".into(),
                remote_port: 8388,
                bridged: true,
            };
            let key_b = PluginKey {
                remote_host: "node-b.example.test".into(),
                ..key_a.clone()
            };

            async {
                let _held = acquire_bridged_permit(
                    &key_a,
                    &limiter,
                    Instant::now() + Duration::from_secs(1),
                )
                .await
                .unwrap();

                // 5 saturated attempts on key_a should emit only 1 per-key warning.
                for _ in 0..5 {
                    assert!(
                        acquire_bridged_permit(&key_a, &limiter, Instant::now())
                            .await
                            .is_err()
                    );
                }
                assert_eq!(warn_count(), 1);
                assert_eq!(
                    limiter.record_saturation_warn(
                        SaturationScope::PerKey,
                        &key_a,
                        Instant::now() + SATURATION_WARN_INTERVAL,
                    ),
                    Some(4)
                );

                // 4 saturated attempts on key_b hit global saturation and emit only 1 global warning.
                for _ in 0..4 {
                    assert!(
                        acquire_bridged_permit(&key_b, &limiter, Instant::now())
                            .await
                            .is_err()
                    );
                }
                assert_eq!(warn_count(), 2);
                assert_eq!(
                    limiter.record_saturation_warn(
                        SaturationScope::Global,
                        &key_b,
                        Instant::now() + SATURATION_WARN_INTERVAL,
                    ),
                    Some(3)
                );
            }
            .with_subscriber(subscriber)
            .await;
        })
        .await
        .expect("bridged plugin saturation burst warning test timed out");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn loopback_client_socket_enables_nodelay_and_plugin_stream_forwards_vectored_writes() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let addr = listener.local_addr().unwrap();
            let mut command = Command::new("/bin/sleep");
            command
                .arg("60")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .kill_on_drop(true);
            let instance = Arc::new(PluginInstance {
                local_addr: addr,
                child: StdMutex::new(Some(ManagedChild::spawn(&mut command, false).unwrap())),
                bridge: None,
            });

            let accept = tokio::spawn(async move {
                let (mut accepted, _) = listener.accept().await.unwrap();
                configure_loopback_socket(&accepted);
                assert!(accepted.nodelay().unwrap());
                let mut received = Vec::new();
                accepted.read_to_end(&mut received).await.unwrap();
                received
            });

            let tcp = connect_local(&instance, Instant::now() + Duration::from_secs(1))
                .await
                .unwrap();
            assert!(tcp.nodelay().unwrap());

            let mut plugin_stream = PluginStream {
                stream: spike_transport::TcpTrafficContext::capture().meter(tcp),
                _instance: Arc::clone(&instance),
                _bridge_owner: None,
            };
            assert!(plugin_stream.is_write_vectored());

            let mut parts: [&[u8]; 3] = [b"hello-", b"vectored-", b"sip003"];
            let mut offset = 0usize;
            let total_len: usize = parts.iter().map(|s| s.len()).sum();
            while offset < total_len {
                let slices = [
                    io::IoSlice::new(parts[0]),
                    io::IoSlice::new(parts[1]),
                    io::IoSlice::new(parts[2]),
                ];
                let mut written = std::future::poll_fn(|cx| {
                    Pin::new(&mut plugin_stream).poll_write_vectored(cx, &slices)
                })
                .await
                .unwrap();
                assert!(written > 0);
                offset += written;
                for part in &mut parts {
                    let consume = written.min(part.len());
                    *part = &part[consume..];
                    written -= consume;
                }
            }
            plugin_stream.shutdown().await.unwrap();

            let received = accept.await.unwrap();
            assert_eq!(received, b"hello-vectored-sip003");
            drop(plugin_stream);
            let mut child = instance.child.lock().unwrap().take().unwrap();
            child.kill().await.unwrap();
            child.wait().await.unwrap();
        })
        .await
        .expect("sip003 nodelay and vectored write test timed out");
    }
}
