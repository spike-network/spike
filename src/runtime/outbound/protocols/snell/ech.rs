//! Per-node ECH retry state and bounded sequential v4 connection reuse.

use crate::runtime::outbound::PhysicalDialIdentity;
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
    time::{Duration, Instant},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const MAX_NODES: usize = 128;
const MAX_CLIENTS: usize = 128;
const MAX_IDLE: usize = 8;
const MAX_USES: usize = 32;
const IDLE_TIMEOUT: Duration = Duration::from_secs(90);
const CLIENT_TTL: Duration = Duration::from_secs(3600);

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
#[derive(Clone, PartialEq, Eq, Hash)]
struct ClientKey {
    scope: String,
    identity: [u8; 32],
    physical: PhysicalDialIdentity,
}
struct CachedClient {
    ech: Arc<EchClient>,
    last_used: Instant,
}
struct Idle {
    conn: EchConn,
    uses: usize,
    since: Instant,
    route: Vec<String>,
}
struct Node {
    ech: Arc<EchClient>,
    idle: Mutex<Vec<Idle>>,
    retired: AtomicBool,
    reaper_running: AtomicBool,
}
type Nodes = HashMap<Key, Arc<Node>>;
type Clients = HashMap<ClientKey, CachedClient>;
fn nodes() -> &'static Mutex<Nodes> {
    static NODES: OnceLock<Mutex<Nodes>> = OnceLock::new();
    NODES.get_or_init(Default::default)
}
fn clients() -> &'static Mutex<Clients> {
    static CLIENTS: OnceLock<Mutex<Clients>> = OnceLock::new();
    CLIENTS.get_or_init(Default::default)
}

impl Node {
    fn retire(&self) {
        self.retired.store(true, Ordering::Release);
        let old = std::mem::take(&mut *self.idle.lock().unwrap());
        drop(old);
    }
    fn store(self: &Arc<Self>, idle: Idle) {
        let runtime = {
            let mut list = self.idle.lock().unwrap();
            if self.retired.load(Ordering::Acquire)
                || list.len() >= MAX_IDLE
                || idle.uses >= MAX_USES
            {
                drop(list);
                drop(idle);
                return;
            }
            list.push(idle);
            if !self.reaper_running.load(Ordering::Acquire) {
                match tokio::runtime::Handle::try_current() {
                    Ok(runtime) => {
                        self.reaper_running.store(true, Ordering::Release);
                        Some(runtime)
                    }
                    Err(_) => None,
                }
            } else {
                None
            }
        };
        if let Some(runtime) = runtime {
            let weak = Arc::downgrade(self);
            runtime.spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    let Some(node) = weak.upgrade() else {
                        break;
                    };
                    let (expired, stop) = {
                        let mut list = node.idle.lock().unwrap();
                        let retired = node.retired.load(Ordering::Acquire);
                        let (expired, live): (Vec<_>, Vec<_>) = std::mem::take(&mut *list)
                            .into_iter()
                            .partition(|idle| retired || idle.since.elapsed() >= IDLE_TIMEOUT);
                        *list = live;
                        let stop = list.is_empty() || retired;
                        if stop {
                            node.reaper_running.store(false, Ordering::Release);
                        }
                        (expired, stop)
                    };
                    drop(expired);
                    if stop {
                        break;
                    }
                }
            });
        }
    }
    fn take(&self) -> Option<Idle> {
        self.take_at(Instant::now())
    }
    fn take_at(&self, now: Instant) -> Option<Idle> {
        let mut expired = vec![];
        let mut list = self.idle.lock().unwrap();
        let result = loop {
            let Some(idle) = list.pop() else {
                break None;
            };
            if !self.retired.load(Ordering::Acquire)
                && now.saturating_duration_since(idle.since) < IDLE_TIMEOUT
            {
                break Some(idle);
            }
            expired.push(idle);
        };
        drop(list);
        drop(expired);
        result
    }
}

fn ech_client(key: ClientKey, config: &Config) -> Result<Arc<EchClient>> {
    ech_client_at(key, config, Instant::now())
}

fn ech_client_at(key: ClientKey, config: &Config, now: Instant) -> Result<Arc<EchClient>> {
    let mut all = clients().lock().unwrap();
    all.retain(|_, entry| now.saturating_duration_since(entry.last_used) < CLIENT_TTL);
    if let Some(entry) = all.get_mut(&key) {
        entry.last_used = now;
        return Ok(Arc::clone(&entry.ech));
    }
    let ech = Arc::new(EchClient::new(&config.encoded)?);
    if all.len() >= MAX_CLIENTS
        && let Some(oldest_key) = all
            .iter()
            .min_by_key(|(_, entry)| entry.last_used)
            .map(|(key, _)| key.clone())
    {
        all.remove(&oldest_key);
    }
    all.insert(
        key,
        CachedClient {
            ech: Arc::clone(&ech),
            last_used: now,
        },
    );
    Ok(ech)
}

fn node_with_ech(key: Key, ech: Arc<EchClient>) -> Arc<Node> {
    let mut all = nodes().lock().unwrap();
    if let Some(node) = all.get(&key) {
        return Arc::clone(node);
    }
    let node = Arc::new(Node {
        ech,
        idle: Mutex::new(vec![]),
        retired: false.into(),
        reaper_running: false.into(),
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
    node
}

#[cfg(test)]
fn node(key: Key, config: &Config) -> Result<Arc<Node>> {
    let ech = ech_client(
        ClientKey {
            scope: key.scope.clone(),
            identity: key.identity,
            physical: key.physical,
        },
        config,
    )?;
    Ok(node_with_ech(key, ech))
}

fn node_for_stored_scope(
    lookup: &Arc<Node>,
    key: Key,
    _config: &Config,
) -> Result<Option<Arc<Node>>> {
    let mut all = nodes().lock().unwrap();
    if lookup.retired.load(Ordering::Acquire) {
        return Ok(None);
    }
    if let Some(existing) = all.get(&key) {
        return Ok(Some(Arc::clone(existing)));
    }
    let created = Arc::new(Node {
        ech: Arc::clone(&lookup.ech),
        idle: Mutex::new(vec![]),
        retired: false.into(),
        reaper_running: false.into(),
    });
    let victim = if all.len() >= MAX_NODES {
        all.keys().next().cloned().and_then(|key| all.remove(&key))
    } else {
        None
    };
    all.insert(key, Arc::clone(&created));
    drop(all);
    if let Some(victim) = victim {
        victim.retire();
    }
    Ok(Some(created))
}

pub(crate) fn clear_scope(prefix: &str) {
    let removed = {
        let mut all = nodes().lock().unwrap();
        let keys: Vec<_> = all
            .keys()
            .filter(|key| key.scope.starts_with(prefix))
            .cloned()
            .collect();
        let removed: Vec<_> = keys.iter().filter_map(|key| all.remove(key)).collect();
        for node in &removed {
            node.retired.store(true, Ordering::Release);
        }
        removed
    };
    {
        let mut cached = clients().lock().unwrap();
        cached.retain(|key, _| !key.scope.starts_with(prefix));
    }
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

    fn client_key(&self) -> ClientKey {
        let mut digest = Sha256::new();
        for field in [self.server, self.sni, &self.config.encoded] {
            digest.update((field.len() as u64).to_be_bytes());
            digest.update(field.as_bytes());
        }
        digest.update(self.port.to_be_bytes());
        digest.update([u8::from(self.config.skip_verify)]);
        digest.update(self.config.fingerprint.unwrap_or_default());
        digest.update([u8::from(self.config.fingerprint.is_some())]);
        ClientKey {
            scope: self.scope.into(),
            identity: digest.finalize().into(),
            physical: self.physical,
        }
    }
}

fn stream(idle: Idle, node: Arc<Node>, reusable: bool) -> AnyStream {
    let route = idle.route.clone();
    let mut stream = AnyStream::new(Connection {
        idle: Some(idle),
        node,
        reusable,
    });
    if let Some(name) = route.last() {
        stream.set_outbound_route(route.clone(), name.clone());
    }
    stream
}

async fn ech_handshake<F, Fut>(
    ech: &EchClient,
    options: &Options<'_>,
    mut connect: F,
) -> Result<(AnyStream, [u8; 32], Vec<String>)>
where
    F: FnMut() -> Fut + Send,
    Fut: Future<Output = Result<AnyStream>> + Send,
{
    let route = Arc::new(Mutex::new(vec![]));
    let handshake = ech.connect(
        options.sni,
        options.config.skip_verify,
        options.config.fingerprint,
        || {
            let future = connect();
            let route = Arc::clone(&route);
            async move {
                let stream = future.await?;
                *route.lock().unwrap() = stream.outbound_policy_chain();
                Ok(stream)
            }
        },
    );
    let (raw, exporter) = tokio::time::timeout(options.timeout, handshake)
        .await
        .context("Snell ECH-TLS handshake timed out")??;
    let route = route.lock().unwrap().clone();
    Ok((raw, exporter, route))
}

/// Consult the pool before invoking the factory; retry TLS only through that
/// same factory, preserving binding and underlying routes on every attempt.
pub(crate) async fn dial<F, Fut, S>(
    options: Options<'_>,
    host: &str,
    port: u16,
    store_scope: S,
    connect: F,
) -> Result<AnyStream>
where
    F: FnMut() -> Fut + Send,
    Fut: Future<Output = Result<AnyStream>> + Send,
    S: FnOnce(&[String]) -> Option<String> + Send,
{
    if !options.reuse {
        let ech = ech_client(options.client_key(), options.config)?;
        let (raw, exporter, route) = ech_handshake(&ech, &options, connect).await?;
        let conn = tokio::time::timeout(
            options.timeout,
            EchConn::connect(raw, options.psk.as_bytes(), &exporter, host, port, false),
        )
        .await
        .context("Snell ECH first flight timed out")??;
        let mut stream = AnyStream::new(conn);
        if let Some(name) = route.last() {
            stream.set_outbound_route(route.clone(), name.clone());
        }
        return Ok(stream);
    }
    let key = options.key();
    let ech = ech_client(options.client_key(), options.config)?;
    let lookup = node_with_ech(key.clone(), ech);
    while let Some(mut idle) = lookup.take() {
        if tokio::time::timeout(options.timeout, idle.conn.begin_reuse(host, port))
            .await
            .is_ok_and(|result| result.is_ok())
        {
            idle.uses += 1;
            return Ok(stream(idle, lookup, true));
        }
    }
    let (raw, exporter, route) = ech_handshake(&lookup.ech, &options, connect).await?;
    let conn = tokio::time::timeout(
        options.timeout,
        EchConn::connect(raw, options.psk.as_bytes(), &exporter, host, port, true),
    )
    .await
    .context("Snell ECH first flight timed out")??;
    let (current, reusable) = if lookup.retired.load(Ordering::Acquire) {
        (Arc::clone(&lookup), false)
    } else if let Some(scope) = store_scope(&route) {
        if scope == key.scope {
            (Arc::clone(&lookup), !lookup.retired.load(Ordering::Acquire))
        } else {
            match node_for_stored_scope(&lookup, Key { scope, ..key }, options.config)? {
                Some(stored) => (stored, true),
                None => (Arc::clone(&lookup), false),
            }
        }
    } else {
        (Arc::clone(&lookup), !lookup.retired.load(Ordering::Acquire))
    };
    Ok(stream(
        Idle {
            conn,
            uses: 1,
            since: Instant::now(),
            route,
        },
        current,
        reusable,
    ))
}

pub(crate) async fn udp<F, Fut>(options: Options<'_>, connect: F) -> Result<AnyStream>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<AnyStream>>,
{
    let ech = ech_client(options.client_key(), options.config)?;
    let (raw, exporter) = tokio::time::timeout(
        options.timeout,
        ech.connect(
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
        if matches!(result, Poll::Ready(Err(_))) {
            self.reusable = false;
        }
        result
    }
}
impl Drop for Connection {
    fn drop(&mut self) {
        if !self.reusable || self.node.retired.load(Ordering::Acquire) {
            return;
        }
        let Some(mut idle) = self.idle.take() else {
            return;
        };
        match idle.conn.try_finish_reuse_now() {
            Some(Ok(())) => {
                idle.since = Instant::now();
                self.node.store(idle);
            }
            Some(Err(_)) => {}
            None => {
                let node = Arc::clone(&self.node);
                if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                    runtime.spawn(async move {
                        if idle.conn.finish_reuse().await.is_ok() {
                            idle.since = Instant::now();
                            node.store(idle);
                        }
                    });
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
