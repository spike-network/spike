//! Per-node ECH retry state and bounded sequential v4 connection reuse.

use crate::runtime::outbound::PhysicalDialIdentity;
use crate::runtime::probe_timing;
use anyhow::{Context as _, Result};
use sha2::{Digest, Sha256};
use spike_snell::ech::EchConn;
use spike_transport::{AnyStream, ech::EchClient};
use std::{
    collections::HashMap,
    future::Future,
    io,
    pin::Pin,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    time::Instant,
};
use tracing::instrument::WithSubscriber;

const MAX_NODES: usize = 128;
const MAX_IDLE: usize = 8;
const MAX_USES: usize = 32;
const IDLE_TIMEOUT: Duration = Duration::from_secs(90);

#[derive(Clone, Debug, serde::Serialize)]
pub struct Config {
    pub encoded: String,
    pub skip_verify: bool,
    pub fingerprint: Option<[u8; 32]>,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct Key {
    scope: String,
    identity: [u8; 32],
    physical: PhysicalDialIdentity,
}
struct Idle {
    conn: EchConn,
    uses: usize,
    since: Instant,
    route: Vec<String>,
}
struct Node {
    ech: EchClient,
    idle: Mutex<Vec<Idle>>,
    retired: AtomicBool,
}
type Nodes = HashMap<Key, Arc<Node>>;
fn nodes() -> &'static Mutex<Nodes> {
    static NODES: OnceLock<Mutex<Nodes>> = OnceLock::new();
    NODES.get_or_init(Default::default)
}

impl Node {
    fn retire(&self) {
        self.retired.store(true, Ordering::Release);
        let old = std::mem::take(&mut *self.idle.lock().unwrap());
        drop(old);
    }
    fn store(&self, idle: Idle) -> bool {
        let mut list = self.idle.lock().unwrap();
        if !self.retired.load(Ordering::Acquire) && list.len() < MAX_IDLE && idle.uses < MAX_USES {
            list.push(idle);
            return true;
        }
        drop(list);
        drop(idle);
        false
    }
    fn take(&self) -> Option<Idle> {
        let mut expired = vec![];
        let mut list = self.idle.lock().unwrap();
        let result = loop {
            let Some(idle) = list.pop() else {
                break None;
            };
            if !self.retired.load(Ordering::Acquire) && idle.since.elapsed() < IDLE_TIMEOUT {
                break Some(idle);
            }
            expired.push(idle);
        };
        drop(list);
        drop(expired);
        result
    }
}

fn node(key: Key, config: &Config) -> Result<Arc<Node>> {
    let mut all = nodes().lock().unwrap();
    if let Some(node) = all.get(&key) {
        return Ok(Arc::clone(node));
    }
    let node = Arc::new(Node {
        ech: EchClient::new(&config.encoded)?,
        idle: Mutex::new(vec![]),
        retired: false.into(),
    });
    let victim = if all.len() >= MAX_NODES {
        all.keys().next().cloned().and_then(|key| all.remove(&key))
    } else {
        None
    };
    all.insert(key, Arc::clone(&node));
    drop(all);
    if let Some(victim) = victim {
        victim.retire();
    }
    let weak = Arc::downgrade(&node);
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(30)).await;
            let Some(node) = weak.upgrade() else {
                break;
            };
            let mut list = node.idle.lock().unwrap();
            let (expired, live): (Vec<_>, Vec<_>) = std::mem::take(&mut *list)
                .into_iter()
                .partition(|idle| idle.since.elapsed() >= IDLE_TIMEOUT);
            *list = live;
            drop(list);
            drop(expired);
        }
    });
    Ok(node)
}

pub(crate) fn clear_scope(prefix: &str) {
    let mut all = nodes().lock().unwrap();
    let keys: Vec<_> = all
        .keys()
        .filter(|key| key.scope.starts_with(prefix))
        .cloned()
        .collect();
    let removed: Vec<_> = keys.iter().filter_map(|key| all.remove(key)).collect();
    drop(all);
    for node in removed {
        node.retire();
    }
}

#[derive(Clone)]
pub(crate) struct Options<'a> {
    pub scope: &'a str,
    pub server: &'a str,
    pub port: u16,
    pub psk: &'a str,
    pub sni: &'a str,
    pub config: &'a Config,
    pub reuse: bool,
    pub physical: PhysicalDialIdentity,
    pub timeout: Duration,
}

impl Options<'_> {
    fn key(&self) -> Key {
        let mut digest = Sha256::new();
        for field in [self.server, self.psk, self.sni, &self.config.encoded] {
            digest.update((field.len() as u64).to_be_bytes());
            digest.update(field.as_bytes());
        }
        digest.update(self.port.to_be_bytes());
        digest.update([u8::from(self.reuse)]);
        digest.update([u8::from(self.config.skip_verify)]);
        digest.update(self.config.fingerprint.unwrap_or_default());
        digest.update([u8::from(self.config.fingerprint.is_some())]);
        Key {
            scope: self.scope.into(),
            identity: digest.finalize().into(),
            physical: self.physical,
        }
    }
}

fn stream(idle: Idle, node: Arc<Node>, reusable: bool, trace: Option<tracing::Span>) -> AnyStream {
    let route = idle.route.clone();
    let mut stream = AnyStream::new(Connection {
        idle: Some(idle),
        node,
        reusable,
        trace,
        shutdown_completed: false,
    });
    if let Some(name) = route.last() {
        stream.set_outbound_route(route.clone(), name.clone());
    }
    stream
}

/// Consult the pool before invoking the factory; retry TLS only through that
/// same factory, preserving binding and underlying routes on every attempt.
pub(crate) async fn dial<F, Fut, S>(
    options: Options<'_>,
    host: &str,
    port: u16,
    store_scope: S,
    mut connect: F,
) -> Result<AnyStream>
where
    F: FnMut() -> Fut + Send,
    Fut: Future<Output = Result<AnyStream>> + Send,
    S: FnOnce(&[String]) -> Option<String> + Send,
{
    let trace = probe_timing::current();
    let key = options.key();
    let lookup = node(key.clone(), options.config)?;
    let mut stale = 0;
    if options.reuse {
        while let Some(mut idle) = lookup.take() {
            if tokio::time::timeout(options.timeout, idle.conn.begin_reuse(host, port))
                .await
                .is_ok_and(|result| result.is_ok())
            {
                idle.uses += 1;
                if let Some(span) = &trace {
                    tracing::info!(target: probe_timing::TARGET, parent: span,
                        pool_hit = true, stale_discards = stale, uses = idle.uses,
                        reuse_enabled = true, "ECH probe pool lookup");
                }
                return Ok(stream(idle, lookup, true, trace));
            }
            stale += 1;
        }
    }
    if let Some(span) = &trace {
        tracing::info!(target: probe_timing::TARGET, parent: span,
            pool_hit = false, stale_discards = stale, uses = 0,
            reuse_enabled = options.reuse, "ECH probe pool lookup");
    }
    let route = Arc::new(Mutex::new(vec![]));
    let mut attempts = 0_u64;
    let started = Instant::now();
    let handshake = lookup.ech.connect(
        options.sni,
        options.config.skip_verify,
        options.config.fingerprint,
        || {
            attempts += 1;
            let future = connect();
            let route = Arc::clone(&route);
            async move {
                let started = Instant::now();
                let result = future.await;
                probe_timing::stage("ech_transport", started.elapsed(), result.is_ok());
                let stream = result?;
                *route.lock().unwrap() = stream
                    .outbound_route()
                    .map(|route| route.policy_chain().to_vec())
                    .unwrap_or_default();
                Ok(stream)
            }
        },
    );
    let result = tokio::time::timeout(options.timeout, handshake)
        .await
        .context("Snell ECH-TLS handshake timed out")
        .and_then(|result| result);
    if let Some(span) = &trace {
        tracing::info!(target: probe_timing::TARGET, parent: span,
            stage = "ech_handshake", elapsed_ms = probe_timing::millis(started.elapsed()),
            attempts, ok = result.is_ok(), "probe stage");
    }
    let (raw, exporter) = result?;
    let route = route.lock().unwrap().clone();
    let started = Instant::now();
    let conn = tokio::time::timeout(
        options.timeout,
        EchConn::connect(
            raw,
            options.psk.as_bytes(),
            &exporter,
            host,
            port,
            options.reuse,
        ),
    )
    .await
    .context("Snell ECH first flight timed out")
    .and_then(|result| result);
    probe_timing::stage("snell_first_flight", started.elapsed(), conn.is_ok());
    let conn = conn?;
    let current = if let Some(scope) = store_scope(&route) {
        node(Key { scope, ..key }, options.config)?
    } else {
        Arc::clone(&lookup)
    };
    let reusable = options.reuse && !lookup.retired.load(Ordering::Acquire);
    Ok(stream(
        Idle {
            conn,
            uses: 1,
            since: Instant::now(),
            route,
        },
        current,
        reusable,
        trace,
    ))
}

pub(crate) async fn udp<F, Fut>(options: Options<'_>, connect: F) -> Result<AnyStream>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<AnyStream>>,
{
    let node = node(options.key(), options.config)?;
    let (raw, exporter) = tokio::time::timeout(
        options.timeout,
        node.ech.connect(
            options.sni,
            options.config.skip_verify,
            options.config.fingerprint,
            connect,
        ),
    )
    .await
    .context("Snell ECH UDP handshake timed out")??;
    let conn = tokio::time::timeout(
        options.timeout,
        EchConn::udp(raw, options.psk.as_bytes(), &exporter),
    )
    .await
    .context("Snell ECH UDP first flight timed out")??;
    Ok(AnyStream::new(conn))
}

struct Connection {
    idle: Option<Idle>,
    node: Arc<Node>,
    reusable: bool,
    trace: Option<tracing::Span>,
    shutdown_completed: bool,
}
impl AsyncRead for Connection {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.idle.as_mut().unwrap().conn).poll_read(cx, buf);
        if matches!(result, Poll::Ready(Err(_))) {
            self.reusable = false;
        }
        result
    }
}
impl AsyncWrite for Connection {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.idle.as_mut().unwrap().conn).poll_write(cx, buf);
        if matches!(result, Poll::Ready(Err(_))) {
            self.reusable = false;
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.idle.as_mut().unwrap().conn).poll_flush(cx);
        if matches!(result, Poll::Ready(Err(_))) {
            self.reusable = false;
        }
        result
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.idle.as_mut().unwrap().conn).poll_shutdown(cx);
        if matches!(result, Poll::Ready(Ok(()))) {
            self.shutdown_completed = true;
        }
        if matches!(result, Poll::Ready(Err(_))) {
            self.reusable = false;
        }
        result
    }
}
impl Drop for Connection {
    fn drop(&mut self) {
        if !self.reusable || self.node.retired.load(Ordering::Acquire) {
            if let Some(span) = &self.trace {
                tracing::info!(target: probe_timing::TARGET, parent: span,
                    stored = false, reason = "not_eligible", "ECH probe pool return");
            }
            return;
        }
        let Some(mut idle) = self.idle.take() else {
            return;
        };
        let node = Arc::clone(&self.node);
        let trace = self.trace.clone();
        let shutdown_completed = self.shutdown_completed;
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                let started = Instant::now();
                let closed = idle.conn.finish_reuse().await.is_ok();
                let stored = if closed {
                    idle.since = Instant::now();
                    node.store(idle)
                } else { false };
                if let Some(span) = &trace {
                    let reason = if stored { "stored" } else if !shutdown_completed {
                        "write_shutdown_missing"
                    } else if !closed { "close_handshake_failed" } else { "pool_rejected" };
                    tracing::info!(target: probe_timing::TARGET, parent: span,
                        stored, reason, close_ok = closed, write_shutdown = shutdown_completed,
                        elapsed_ms = probe_timing::millis(started.elapsed()), "ECH probe pool return");
                }
            }.with_current_subscriber());
        }
    }
}

#[cfg(test)]
mod tests;
