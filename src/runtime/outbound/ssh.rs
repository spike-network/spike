//! Surge-compatible SSH proxy policy.
//!
//! A policy owns one authenticated SSH connection and opens an RFC 4254
//! `direct-tcpip` channel for each proxied TCP connection. Sessions are reused
//! until the configured idle timeout and may themselves be established over
//! an arbitrary Spike byte-stream `underlying-proxy`.

use crate::runtime::stream::AnyStream;
use anyhow::{Context, Result, bail};
use russh::client;
use russh::keys::{PrivateKey, PrivateKeyWithHashAlg, PublicKeyBase64};
use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tracing::warn;

const MAX_POOLED_SESSIONS: usize = 256;
const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(180);
const SURGE_KEX: &[russh::kex::Name] = &[
    russh::kex::CURVE25519,
    russh::kex::EXTENSION_SUPPORT_AS_CLIENT,
    russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
];
const SURGE_CIPHERS: &[russh::cipher::Name] = &[russh::cipher::AES_128_GCM];

#[derive(Clone)]
pub enum SshAuth {
    Password(String),
    PrivateKey(Arc<PrivateKey>),
}

impl fmt::Debug for SshAuth {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Password(_) => formatter.write_str("Password(<redacted>)"),
            Self::PrivateKey(key) => formatter
                .debug_tuple("PrivateKey")
                .field(&key.algorithm().as_str())
                .finish(),
        }
    }
}

#[derive(Clone)]
pub struct SshConfig {
    pub server: String,
    pub port: u16,
    pub username: String,
    pub auth: SshAuth,
    pub idle_timeout: Duration,
    pub server_fingerprints: Vec<String>,
}

impl fmt::Debug for SshConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SshConfig")
            .field("server", &self.server)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("auth", &self.auth)
            .field("idle_timeout", &self.idle_timeout)
            .field("server_fingerprints", &self.server_fingerprints)
            .finish()
    }
}

impl SshConfig {
    pub(crate) fn idle_timeout(value: Option<&str>) -> Result<Duration> {
        let timeout = match value {
            Some(value) => crate::runtime::general::parse_duration_secs(value)
                .with_context(|| format!("invalid SSH idle-timeout `{value}`"))?,
            None => DEFAULT_IDLE_TIMEOUT,
        };
        if timeout.is_zero() {
            bail!("SSH idle-timeout must be greater than zero");
        }
        Ok(timeout)
    }
}

pub(crate) fn parse_server_fingerprints(value: Option<&str>) -> Result<Vec<String>> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let mut fingerprints = Vec::new();
    for candidate in value.split(',') {
        let mut fields = candidate.split_whitespace();
        let algorithm = fields
            .next()
            .context("SSH server-fingerprint is missing its key algorithm")?;
        let encoded = fields
            .next()
            .context("SSH server-fingerprint is missing its public key")?;
        if fields.next().is_some() {
            bail!("SSH server-fingerprint must contain exactly an algorithm and public key");
        }
        let key = russh::keys::parse_public_key_base64(encoded)
            .context("SSH server-fingerprint contains an invalid public key")?;
        if key.algorithm().as_str() != algorithm {
            bail!(
                "SSH server-fingerprint algorithm `{algorithm}` does not match `{}`",
                key.algorithm().as_str()
            );
        }
        fingerprints.push(canonical_public_key(&key));
    }
    fingerprints.sort();
    fingerprints.dedup();
    if fingerprints.is_empty() {
        bail!("SSH server-fingerprint must not be empty");
    }
    Ok(fingerprints)
}

fn canonical_public_key(key: &russh::keys::PublicKey) -> String {
    format!("{} {}", key.algorithm().as_str(), key.public_key_base64())
}

struct HostKeyVerifier {
    server: String,
    allowed: Vec<String>,
    warned_unpinned: bool,
}

impl client::Handler for HostKeyVerifier {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &russh::keys::PublicKey,
    ) -> std::result::Result<bool, Self::Error> {
        if self.allowed.is_empty() {
            if !self.warned_unpinned {
                warn!(
                    server = %self.server,
                    algorithm = %server_public_key.algorithm().as_str(),
                    "SSH server host key is not pinned; configure server-fingerprint"
                );
                self.warned_unpinned = true;
            }
            return Ok(true);
        }
        Ok(self
            .allowed
            .binary_search(&canonical_public_key(server_public_key))
            .is_ok())
    }
}

struct SshSession {
    handle: client::Handle<HostKeyVerifier>,
    active_channels: AtomicUsize,
    idle_since: Mutex<Instant>,
}

impl SshSession {
    async fn connect(
        stream: AnyStream,
        config: &SshConfig,
        timeout: Duration,
    ) -> Result<Arc<Self>> {
        let connect = async {
            let client_config = client::Config {
                preferred: russh::Preferred {
                    kex: Cow::Borrowed(SURGE_KEX),
                    cipher: Cow::Borrowed(SURGE_CIPHERS),
                    ..Default::default()
                },
                nodelay: true,
                ..Default::default()
            };
            let verifier = HostKeyVerifier {
                server: config.server.clone(),
                allowed: config.server_fingerprints.clone(),
                warned_unpinned: false,
            };
            let mut handle = client::connect_stream(Arc::new(client_config), stream, verifier)
                .await
                .with_context(|| format!("SSH handshake with {}:{}", config.server, config.port))?;
            let authenticated = match &config.auth {
                SshAuth::Password(password) => handle
                    .authenticate_password(&config.username, password)
                    .await
                    .context("SSH password authentication")?,
                SshAuth::PrivateKey(key) => {
                    let hash = handle
                        .best_supported_rsa_hash()
                        .await
                        .context("negotiate SSH RSA signature hash")?
                        .flatten();
                    handle
                        .authenticate_publickey(
                            &config.username,
                            PrivateKeyWithHashAlg::new(Arc::clone(key), hash),
                        )
                        .await
                        .context("SSH public-key authentication")?
                }
            };
            if !authenticated.success() {
                bail!("SSH authentication failed for user `{}`", config.username);
            }
            Ok(Arc::new(Self {
                handle,
                active_channels: AtomicUsize::new(0),
                idle_since: Mutex::new(Instant::now()),
            }))
        };
        tokio::time::timeout(timeout, connect)
            .await
            .with_context(|| {
                format!(
                    "SSH handshake with {}:{} timed out after {timeout:?}",
                    config.server, config.port
                )
            })?
    }

    fn is_closed(&self) -> bool {
        self.handle.is_closed()
    }

    fn is_idle_for(&self, duration: Duration) -> bool {
        self.active_channels.load(Ordering::Acquire) == 0
            && self.idle_since.lock().unwrap().elapsed() >= duration
    }

    async fn open_channel(
        self: &Arc<Self>,
        target_host: &str,
        target_port: u16,
        timeout: Duration,
    ) -> Result<AnyStream> {
        let channel = tokio::time::timeout(
            timeout,
            self.handle.channel_open_direct_tcpip(
                target_host,
                u32::from(target_port),
                "127.0.0.1",
                0,
            ),
        )
        .await
        .with_context(|| {
            format!("SSH direct-tcpip channel to {target_host}:{target_port} timed out")
        })?
        .with_context(|| format!("SSH direct-tcpip channel to {target_host}:{target_port}"))?;
        self.active_channels.fetch_add(1, Ordering::AcqRel);
        Ok(AnyStream::new(OwnedSshChannel {
            inner: AnyStream::new(channel.into_stream()),
            session: Arc::clone(self),
        }))
    }
}

struct OwnedSshChannel {
    inner: AnyStream,
    session: Arc<SshSession>,
}

impl Drop for OwnedSshChannel {
    fn drop(&mut self) {
        if self.session.active_channels.fetch_sub(1, Ordering::AcqRel) == 1 {
            *self.session.idle_since.lock().unwrap() = Instant::now();
        }
    }
}

impl AsyncRead for OwnedSshChannel {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buffer)
    }
}

impl AsyncWrite for OwnedSshChannel {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buffer)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
struct PoolKey {
    transport_scope: String,
    server: String,
    port: u16,
    username: String,
    auth_digest: [u8; 32],
    idle_timeout: Duration,
    server_fingerprints: Vec<String>,
}

impl PoolKey {
    fn new(transport_scope: String, config: &SshConfig) -> Self {
        let mut auth = blake3::Hasher::new();
        match &config.auth {
            SshAuth::Password(password) => {
                auth.update(b"password\0");
                auth.update(password.as_bytes());
            }
            SshAuth::PrivateKey(key) => {
                auth.update(b"private-key\0");
                auth.update(&key.public_key().public_key_bytes());
            }
        }
        Self {
            transport_scope,
            server: config.server.clone(),
            port: config.port,
            username: config.username.clone(),
            auth_digest: *auth.finalize().as_bytes(),
            idle_timeout: config.idle_timeout,
            server_fingerprints: config.server_fingerprints.clone(),
        }
    }
}

static SESSION_POOL: OnceLock<Mutex<HashMap<PoolKey, Arc<SshSession>>>> = OnceLock::new();
static SESSION_CONNECT_LOCKS: OnceLock<Mutex<HashMap<PoolKey, Weak<tokio::sync::Mutex<()>>>>> =
    OnceLock::new();

fn session_pool() -> &'static Mutex<HashMap<PoolKey, Arc<SshSession>>> {
    SESSION_POOL.get_or_init(|| Mutex::new(HashMap::new()))
}

fn session_connect_lock(key: &PoolKey) -> Arc<tokio::sync::Mutex<()>> {
    let mut locks = SESSION_CONNECT_LOCKS
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap();
    locks.retain(|_, lock| lock.strong_count() > 0);
    if let Some(lock) = locks.get(key).and_then(Weak::upgrade) {
        return lock;
    }
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    locks.insert(key.clone(), Arc::downgrade(&lock));
    lock
}

fn cached_session(key: &PoolKey) -> Option<Arc<SshSession>> {
    let mut pool = session_pool().lock().unwrap();
    if pool.get(key).is_some_and(|session| session.is_closed()) {
        pool.remove(key);
        super::pool_metrics::telemetry("ssh").record_rebuild();
    }
    let session = pool.get(key).cloned();
    sync_pool_metrics(&pool);
    if session.is_some() {
        super::pool_metrics::telemetry("ssh").record_reuse();
    }
    session
}

fn sync_pool_metrics(pool: &HashMap<PoolKey, Arc<SshSession>>) {
    let active = pool
        .values()
        .filter(|session| session.active_channels.load(Ordering::Acquire) > 0)
        .count();
    super::pool_metrics::telemetry("ssh").set_current(pool.len(), pool.len(), active);
}

fn invalidate_session(key: &PoolKey, session: &Arc<SshSession>) {
    let mut pool = session_pool().lock().unwrap();
    if pool
        .get(key)
        .is_some_and(|current| Arc::ptr_eq(current, session))
    {
        pool.remove(key);
        super::pool_metrics::telemetry("ssh").record_rebuild();
        sync_pool_metrics(&pool);
    }
}

fn store_session(key: PoolKey, session: Arc<SshSession>) {
    {
        let mut pool = session_pool().lock().unwrap();
        pool.retain(|_, candidate| !candidate.is_closed());
        if !pool.contains_key(&key) && pool.len() >= MAX_POOLED_SESSIONS {
            let evicted = pool
                .iter()
                .find(|(_, candidate)| candidate.active_channels.load(Ordering::Acquire) == 0)
                .map(|(key, _)| key.clone())
                .or_else(|| pool.keys().next().cloned());
            if let Some(evicted) = evicted {
                pool.remove(&evicted);
                super::pool_metrics::telemetry("ssh").record_eviction();
            }
        }
        pool.insert(key.clone(), Arc::clone(&session));
        sync_pool_metrics(&pool);
    }
    let session = Arc::downgrade(&session);
    crate::runtime::dns::spawn_connector_task(async move {
        loop {
            tokio::time::sleep(key.idle_timeout).await;
            let Some(session) = session.upgrade() else {
                return;
            };
            if session.is_closed() || session.is_idle_for(key.idle_timeout) {
                invalidate_session(&key, &session);
                return;
            }
        }
    });
}

pub(crate) fn clear_session_scopes(prefix: &str) {
    let mut pool = session_pool().lock().unwrap();
    pool.retain(|key, _| !key.transport_scope.starts_with(prefix));
    sync_pool_metrics(&pool);
    drop(pool);
    if let Some(locks) = SESSION_CONNECT_LOCKS.get() {
        locks
            .lock()
            .unwrap()
            .retain(|key, _| !key.transport_scope.starts_with(prefix));
    }
}

/// Open one target channel, reusing an authenticated SSH session scoped to
/// the current policy-engine snapshot. The transport factory is called only
/// when no usable session exists, so an underlying chain is not redialed for
/// every target connection.
pub(crate) async fn dial_ssh_reused<F, Fut>(
    transport_scope: String,
    config: &SshConfig,
    target_host: &str,
    target_port: u16,
    timeout: Duration,
    connect: F,
) -> Result<AnyStream>
where
    F: FnOnce() -> Fut + Send,
    Fut: Future<Output = Result<AnyStream>> + Send,
{
    let key = PoolKey::new(transport_scope, config);
    if let Some(session) = cached_session(&key) {
        match session
            .open_channel(target_host, target_port, timeout)
            .await
        {
            Ok(stream) => return Ok(stream),
            Err(_) if session.is_closed() => invalidate_session(&key, &session),
            Err(error) => return Err(error),
        }
    }

    // Concurrent first dials for one policy must create one authenticated
    // transport, then open independent direct-tcpip channels on it.
    let connect_lock = session_connect_lock(&key);
    let _connect_guard = connect_lock.lock().await;
    if let Some(session) = cached_session(&key) {
        match session
            .open_channel(target_host, target_port, timeout)
            .await
        {
            Ok(stream) => return Ok(stream),
            Err(_) if session.is_closed() => invalidate_session(&key, &session),
            Err(error) => return Err(error),
        }
    }

    let telemetry = super::pool_metrics::telemetry("ssh");
    telemetry.record_miss();
    let transport = connect()
        .await
        .inspect_err(|_| telemetry.record_failure(super::pool_metrics::PoolFailure::Connect))?;
    let session = SshSession::connect(transport, config, timeout)
        .await
        .inspect_err(|_| telemetry.record_failure(super::pool_metrics::PoolFailure::Protocol))?;
    let stream = session
        .open_channel(target_host, target_port, timeout)
        .await
        .inspect_err(|_| telemetry.record_failure(super::pool_metrics::PoolFailure::Protocol))?;
    store_session(key, session);
    telemetry.record_created();
    Ok(stream)
}

/// Non-pooled helper used by the generic outbound dispatcher and unit tests.
pub(crate) async fn dial_ssh_over(
    stream: AnyStream,
    config: &SshConfig,
    target_host: &str,
    target_port: u16,
    timeout: Duration,
) -> Result<AnyStream> {
    SshSession::connect(stream, config, timeout)
        .await?
        .open_channel(target_host, target_port, timeout)
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprints_are_canonicalized_and_deduplicated() {
        let key = PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519).unwrap();
        let fingerprint = canonical_public_key(key.public_key());
        let parsed =
            parse_server_fingerprints(Some(&format!("{fingerprint}, {fingerprint}"))).unwrap();
        assert_eq!(parsed, vec![fingerprint]);
    }

    #[test]
    fn credentials_are_redacted_from_debug_output() {
        let config = SshConfig {
            server: "proxy.example.test".into(),
            port: 22,
            username: "mock-user".into(),
            auth: SshAuth::Password("mock-pass".into()),
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
            server_fingerprints: Vec::new(),
        };
        let debug = format!("{config:?}");
        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains("mock-pass"));
    }
}
