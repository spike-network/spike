//! Surge-compatible SSH proxy policy.
//!
//! A policy owns one authenticated SSH connection and opens an RFC 4254
//! `direct-tcpip` channel for each proxied TCP connection. Sessions are reused
//! until the configured idle timeout and may themselves be established over
//! an arbitrary Spike byte-stream `underlying-proxy`.

use anyhow::{Context, Result, bail};
use russh::client;
use russh::keys::{PrivateKey, PrivateKeyWithHashAlg, PublicKeyBase64};
use spike_transport::AnyStream;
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
const SSH_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(20);
const SSH_KEEPALIVE_MAX: usize = 2;
const SSH_WINDOW_SIZE: u32 = 4 * 1024 * 1024;
const LIVENESS_PROBE_TIMEOUT: Duration = Duration::from_secs(2);
/// Post-quantum hybrid first, as OpenSSH 10 does; servers without it fall
/// back to Curve25519.
const SSH_KEX: &[russh::kex::Name] = &[
    russh::kex::MLKEM768X25519_SHA256,
    russh::kex::CURVE25519,
    russh::kex::EXTENSION_SUPPORT_AS_CLIENT,
    russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
];
const SSH_CIPHERS: &[russh::cipher::Name] = &[
    russh::cipher::AES_128_GCM,
    russh::cipher::AES_256_GCM,
    russh::cipher::CHACHA20_POLY1305,
    russh::cipher::AES_128_CTR,
    russh::cipher::AES_256_CTR,
];

fn ssh_client_config() -> client::Config {
    client::Config {
        preferred: russh::Preferred {
            kex: Cow::Borrowed(SSH_KEX),
            cipher: Cow::Borrowed(SSH_CIPHERS),
            ..Default::default()
        },
        window_size: SSH_WINDOW_SIZE,
        keepalive_interval: Some(SSH_KEEPALIVE_INTERVAL),
        keepalive_max: SSH_KEEPALIVE_MAX,
        nodelay: true,
        ..Default::default()
    }
}

fn strip_ipv6_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(host)
}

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
        server_key: &russh::keys::PublicKeyOrCertificate,
    ) -> std::result::Result<bool, Self::Error> {
        // Certificate host key algorithms are never advertised, so a
        // certificate here is unexpected and has no trusted authority.
        let russh::keys::PublicKeyOrCertificate::PublicKey {
            key: server_public_key,
            ..
        } = server_key
        else {
            return Ok(false);
        };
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

enum ChannelOpenError {
    /// The remote server explicitly rejected the channel open request; the SSH
    /// session transport itself remains healthy.
    Refused(anyhow::Error),
    /// Channel open timed out; liveness must be checked to distinguish a dead
    /// transport from an unresponsive target.
    TimedOut(anyhow::Error),
    /// Transport or protocol failure on the underlying SSH session.
    Transport(anyhow::Error),
}

impl ChannelOpenError {
    fn into_error(self) -> anyhow::Error {
        match self {
            Self::Refused(error) | Self::TimedOut(error) | Self::Transport(error) => error,
        }
    }
}

impl SshSession {
    async fn connect(
        stream: AnyStream,
        config: &SshConfig,
        timeout: Duration,
    ) -> Result<Arc<Self>> {
        let connect = async {
            let client_config = ssh_client_config();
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
                    let hash = if key.algorithm().is_rsa() {
                        handle
                            .best_supported_rsa_hash()
                            .await
                            .context("negotiate SSH RSA signature hash")?
                            .flatten()
                    } else {
                        None
                    };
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

    async fn is_alive(&self, timeout: Duration) -> bool {
        if self.is_closed() {
            return false;
        }
        matches!(
            tokio::time::timeout(timeout, self.handle.send_ping()).await,
            Ok(Ok(())) if !self.is_closed()
        )
    }

    fn next_idle_reap_delay(&self, idle_timeout: Duration) -> Option<Duration> {
        if self.is_closed() {
            return None;
        }
        if self.active_channels.load(Ordering::Acquire) > 0 {
            return Some(idle_timeout);
        }
        let elapsed = self.idle_since.lock().unwrap().elapsed();
        let remaining = idle_timeout.saturating_sub(elapsed);
        (!remaining.is_zero()).then_some(remaining)
    }

    async fn open_channel_classified(
        self: &Arc<Self>,
        target_host: &str,
        target_port: u16,
        timeout: Duration,
    ) -> std::result::Result<AnyStream, ChannelOpenError> {
        let guard = ActiveChannelGuard::acquire(self);
        let host = strip_ipv6_brackets(target_host);
        let channel = match tokio::time::timeout(
            timeout,
            self.handle
                .channel_open_direct_tcpip(host, u32::from(target_port), "127.0.0.1", 0),
        )
        .await
        {
            Ok(Ok(channel)) => channel,
            Ok(Err(russh::Error::ChannelOpenFailure(reason))) => {
                return Err(ChannelOpenError::Refused(
                    anyhow::Error::new(russh::Error::ChannelOpenFailure(reason))
                        .context(format!("SSH direct-tcpip channel to {host}:{target_port}")),
                ));
            }
            Ok(Err(error)) => {
                return Err(ChannelOpenError::Transport(
                    anyhow::Error::new(error)
                        .context(format!("SSH direct-tcpip channel to {host}:{target_port}")),
                ));
            }
            Err(elapsed) => {
                return Err(ChannelOpenError::TimedOut(
                    anyhow::Error::new(elapsed).context(format!(
                        "SSH direct-tcpip channel to {host}:{target_port} timed out"
                    )),
                ));
            }
        };
        Ok(AnyStream::new(OwnedSshChannel {
            inner: channel.into_stream(),
            _guard: guard,
        }))
    }

    async fn open_channel(
        self: &Arc<Self>,
        target_host: &str,
        target_port: u16,
        timeout: Duration,
    ) -> Result<AnyStream> {
        self.open_channel_classified(target_host, target_port, timeout)
            .await
            .map_err(ChannelOpenError::into_error)
    }
}

struct ActiveChannelGuard {
    session: Arc<SshSession>,
}

impl ActiveChannelGuard {
    fn acquire(session: &Arc<SshSession>) -> Self {
        session.active_channels.fetch_add(1, Ordering::AcqRel);
        Self {
            session: Arc::clone(session),
        }
    }
}

impl Drop for ActiveChannelGuard {
    fn drop(&mut self) {
        if self.session.active_channels.fetch_sub(1, Ordering::AcqRel) == 1 {
            *self.session.idle_since.lock().unwrap() = Instant::now();
        }
    }
}

struct OwnedSshChannel {
    inner: russh::ChannelStream<client::Msg>,
    _guard: ActiveChannelGuard,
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
        if buffer.is_empty() {
            return Poll::Ready(Ok(0));
        }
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
    super::pool_metrics::telemetry("ssh").sync_from_pool_iter(
        pool.values().map(|_| 1),
        pool.values()
            .map(|session| usize::from(session.active_channels.load(Ordering::Acquire) > 0)),
    );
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
        let mut delay = key.idle_timeout;
        loop {
            tokio::time::sleep(delay).await;
            let Some(session) = session.upgrade() else {
                return;
            };
            match session.next_idle_reap_delay(key.idle_timeout) {
                None => {
                    invalidate_session(&key, &session);
                    return;
                }
                Some(remaining) => delay = remaining,
            }
        }
    });
}

enum PooledOpenError {
    SessionDead(anyhow::Error),
    TargetFailed(anyhow::Error),
}

async fn open_pooled_channel(
    key: &PoolKey,
    session: &Arc<SshSession>,
    target_host: &str,
    target_port: u16,
    timeout: Duration,
) -> std::result::Result<AnyStream, PooledOpenError> {
    match session
        .open_channel_classified(target_host, target_port, timeout)
        .await
    {
        Ok(stream) => Ok(stream),
        Err(ChannelOpenError::Refused(error)) => Err(PooledOpenError::TargetFailed(error)),
        Err(ChannelOpenError::Transport(error)) => {
            invalidate_session(key, session);
            Err(PooledOpenError::SessionDead(error))
        }
        Err(ChannelOpenError::TimedOut(error)) => {
            let probe_timeout = LIVENESS_PROBE_TIMEOUT.min(timeout);
            if session.is_alive(probe_timeout).await {
                Err(PooledOpenError::TargetFailed(error))
            } else {
                invalidate_session(key, session);
                Err(PooledOpenError::SessionDead(error))
            }
        }
    }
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
        match open_pooled_channel(&key, &session, target_host, target_port, timeout).await {
            Ok(stream) => return Ok(stream),
            Err(PooledOpenError::SessionDead(_)) => {}
            Err(PooledOpenError::TargetFailed(error)) => return Err(error),
        }
    }

    // Concurrent first dials for one policy must create one authenticated
    // transport, store it immediately, and release the connect lock before
    // opening independent direct-tcpip channels on it.
    let connect_lock = session_connect_lock(&key);
    let session = loop {
        let connect_guard = connect_lock.lock().await;
        if let Some(session) = cached_session(&key) {
            drop(connect_guard);
            match open_pooled_channel(&key, &session, target_host, target_port, timeout).await {
                Ok(stream) => return Ok(stream),
                Err(PooledOpenError::SessionDead(_)) => continue,
                Err(PooledOpenError::TargetFailed(error)) => return Err(error),
            }
        }

        let telemetry = super::pool_metrics::telemetry("ssh");
        telemetry.record_miss();
        let transport = connect()
            .await
            .inspect_err(|_| telemetry.record_failure(super::pool_metrics::PoolFailure::Connect))?;
        let session = SshSession::connect(transport, config, timeout)
            .await
            .inspect_err(|_| {
                telemetry.record_failure(super::pool_metrics::PoolFailure::Protocol)
            })?;
        store_session(key.clone(), Arc::clone(&session));
        telemetry.record_created();
        drop(connect_guard);
        break session;
    };

    match open_pooled_channel(&key, &session, target_host, target_port, timeout).await {
        Ok(stream) => Ok(stream),
        Err(PooledOpenError::SessionDead(error)) => {
            super::pool_metrics::telemetry("ssh")
                .record_failure(super::pool_metrics::PoolFailure::Protocol);
            Err(error)
        }
        Err(PooledOpenError::TargetFailed(error)) => Err(error),
    }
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
    use crate::runtime::dns::ConnectorDnsContext;
    #[cfg(unix)]
    use crate::runtime::outbound::DialOptions;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};

    struct ObservedStream {
        inner: tokio::io::DuplexStream,
        _ownership: Arc<()>,
    }

    impl AsyncRead for ObservedStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buffer)
        }
    }

    impl AsyncWrite for ObservedStream {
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

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    fn observed_pair() -> (AnyStream, tokio::io::DuplexStream, Weak<()>) {
        let (inner, peer) = tokio::io::duplex(65536);
        let ownership = Arc::new(());
        let weak = Arc::downgrade(&ownership);
        (
            AnyStream::new(ObservedStream {
                inner,
                _ownership: ownership,
            }),
            peer,
            weak,
        )
    }

    fn mock_config() -> SshConfig {
        SshConfig {
            server: "ssh.example.test".into(),
            port: 22,
            username: "mock-user".into(),
            auth: SshAuth::Password("mock-pass".into()),
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
            server_fingerprints: Vec::new(),
        }
    }

    #[test]
    fn editor_idle_timeout_hint_matches_runtime_default() {
        let definition = crate::profile::ProxyDefinition {
            protocol: "SSH".into(),
            server: None,
            port: None,
            positional: Vec::new(),
            parameters: Vec::new(),
        };
        let presentation = crate::profile::proxy_editor_presentation(&definition).unwrap();
        assert_eq!(
            presentation.default_values["idle-timeout"],
            SshConfig::idle_timeout(None).unwrap().as_secs().to_string()
        );
        assert!(definition.parameters.is_empty());
    }

    #[derive(Default)]
    struct MockServer {
        channels: Vec<russh::Channel<russh::server::Msg>>,
    }

    impl russh::server::Handler for MockServer {
        type Error = russh::Error;

        async fn auth_password(
            &mut self,
            user: &str,
            password: &str,
        ) -> std::result::Result<russh::server::Auth, Self::Error> {
            assert_eq!(user, "mock-user");
            assert_eq!(password, "mock-pass");
            Ok(russh::server::Auth::Accept)
        }

        async fn channel_open_direct_tcpip(
            &mut self,
            channel: russh::Channel<russh::server::Msg>,
            host: &str,
            port: u32,
            _originator_address: &str,
            _originator_port: u32,
            reply: russh::server::ChannelOpenHandle,
            _session: &mut russh::server::Session,
        ) -> std::result::Result<(), Self::Error> {
            assert_eq!(host, "target.example.test");
            assert_eq!(port, 443);
            self.channels.push(channel);
            reply.accept().await;
            Ok(())
        }

        async fn data(
            &mut self,
            channel: russh::ChannelId,
            data: &[u8],
            session: &mut russh::server::Session,
        ) -> std::result::Result<(), Self::Error> {
            session.data(channel, data.to_vec())?;
            Ok(())
        }
    }

    fn start_mock_server(
        peer: tokio::io::DuplexStream,
    ) -> (
        SshConfig,
        tokio::task::JoinHandle<std::result::Result<(), russh::Error>>,
    ) {
        start_mock_server_with_kex(peer, russh::Preferred::DEFAULT.kex)
    }

    fn start_mock_server_with_kex(
        peer: tokio::io::DuplexStream,
        kex: Cow<'static, [russh::kex::Name]>,
    ) -> (
        SshConfig,
        tokio::task::JoinHandle<std::result::Result<(), russh::Error>>,
    ) {
        let key = PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519).unwrap();
        let mut config = mock_config();
        config.server_fingerprints = vec![canonical_public_key(key.public_key())];
        let server_config = Arc::new(russh::server::Config {
            keys: vec![key],
            preferred: russh::Preferred {
                kex,
                cipher: Cow::Borrowed(SSH_CIPHERS),
                ..Default::default()
            },
            ..Default::default()
        });
        let server = tokio::spawn(async move {
            russh::server::run_stream(server_config, peer, MockServer::default())
                .await
                .unwrap()
                .await
        });
        (config, server)
    }

    async fn echo_mock_payload(stream: &mut AnyStream) {
        tokio::time::timeout(Duration::from_secs(1), async {
            stream.write_all(b"mock-payload").await.unwrap();
            let mut echoed = [0; 12];
            stream.read_exact(&mut echoed).await.unwrap();
            assert_eq!(&echoed, b"mock-payload");
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn key_exchange_prefers_mlkem_and_falls_back_to_curve25519() {
        assert_eq!(SSH_KEX[0], russh::kex::MLKEM768X25519_SHA256);
        for only in [russh::kex::MLKEM768X25519_SHA256, russh::kex::CURVE25519] {
            let context = ConnectorDnsContext::new(None);
            let (stream, peer, _) = observed_pair();
            let (config, server) = start_mock_server_with_kex(
                peer,
                Cow::Owned(vec![
                    only,
                    russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
                ]),
            );
            let session = context
                .scope(SshSession::connect(stream, &config, Duration::from_secs(5)))
                .await
                .unwrap_or_else(|error| panic!("{} handshake: {error:#}", only.as_ref()));
            let mut channel = session
                .open_channel("target.example.test", 443, Duration::from_secs(1))
                .await
                .unwrap();
            echo_mock_payload(&mut channel).await;
            context.retire_tasks(Duration::from_secs(1)).await.unwrap();
            let _ = tokio::time::timeout(Duration::from_secs(1), server).await;
        }
    }

    #[tokio::test]
    async fn editor_ssh_worker_retires_with_authenticated_session_retained() {
        let context = ConnectorDnsContext::new(None);
        let (stream, peer, weak) = observed_pair();
        let (config, server) = start_mock_server(peer);
        let session = context
            .scope(SshSession::connect(stream, &config, Duration::from_secs(5)))
            .await
            .unwrap();
        assert!(!session.is_closed());
        assert!(weak.upgrade().is_some());
        let mut channel = session
            .open_channel("target.example.test", 443, Duration::from_secs(1))
            .await
            .unwrap();
        echo_mock_payload(&mut channel).await;
        context.retire_tasks(Duration::from_secs(1)).await.unwrap();
        assert!(weak.upgrade().is_none());
        assert!(session.is_closed());
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), channel.read(&mut [0]))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        assert!(
            session
                .open_channel("target.example.test", 443, Duration::from_secs(1))
                .await
                .is_err()
        );
        let _ = tokio::time::timeout(Duration::from_secs(1), server)
            .await
            .unwrap()
            .unwrap();
        drop(session);
    }

    #[tokio::test]
    async fn editor_ssh_retirement_preserves_unscoped_traffic() {
        let context = ConnectorDnsContext::new(None);
        let (draft_stream, draft_peer, draft_weak) = observed_pair();
        let (draft_config, draft_server) = start_mock_server(draft_peer);
        let draft = context
            .scope(SshSession::connect(
                draft_stream,
                &draft_config,
                Duration::from_secs(5),
            ))
            .await
            .unwrap();
        let (active_stream, active_peer, active_weak) = observed_pair();
        let (active_config, active_server) = start_mock_server(active_peer);
        let active = SshSession::connect(active_stream, &active_config, Duration::from_secs(5))
            .await
            .unwrap();
        context.retire_tasks(Duration::from_secs(1)).await.unwrap();
        assert!(draft_weak.upgrade().is_none());
        assert!(active_weak.upgrade().is_some());
        assert!(!active.is_closed());
        let mut channel = active
            .open_channel("target.example.test", 443, Duration::from_secs(1))
            .await
            .unwrap();
        echo_mock_payload(&mut channel).await;
        active
            .handle
            .disconnect(russh::Disconnect::ByApplication, "mock shutdown", "en")
            .await
            .unwrap();
        for server in [draft_server, active_server] {
            let _ = tokio::time::timeout(Duration::from_secs(1), server)
                .await
                .unwrap()
                .unwrap();
        }
        tokio::time::timeout(Duration::from_secs(1), async {
            while active_weak.upgrade().is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        drop(channel);
        drop(active);
        drop(draft);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_context_retirement_clears_only_its_pooled_ssh_sessions() {
        use crate::runtime::{
            ProxyEditorStorage, dns::DnsConfig, geoip::GeoDb, group::PolicyEngine,
            policy::PolicyTable, router::Router, stats::RuntimeMetrics,
        };
        let fixture = crate::runtime::editor_storage::tests::Fixture::new();
        let profile = crate::profile::parse_str(
            "[Proxy]\nSaved=direct\n[Rule]\nFINAL,DIRECT\n",
            &Default::default(),
        )
        .unwrap();
        let active_engine = PolicyEngine::with_runtime_context(
            PolicyTable::from_profile(&profile).unwrap(),
            DialOptions::default(),
            RuntimeMetrics::new(),
            fixture.active.clone(),
        );
        let source = crate::runtime::snapshot::new_dns_with_outbound(
            DnsConfig {
                use_system_resolvers: false,
                read_etc_hosts: false,
                ..Default::default()
            },
            Arc::new(Router::from_profile(&profile, fixture.parent.clone())),
            Arc::clone(&active_engine),
            GeoDb::empty(),
        );
        let mut owner = ProxyEditorStorage::create(&fixture.parent, &fixture.active).unwrap();
        let lease = owner.lease().unwrap();
        let root = lease
            .directories()
            .cache_dir
            .parent()
            .unwrap()
            .to_path_buf();
        let (engine, _) = active_engine
            .fork_proxy_editor_draft_with_storage(
                &crate::profile::parse_proxy_definition("direct").unwrap(),
                &profile,
                lease,
            )
            .await
            .unwrap();
        let (router, resolver) =
            crate::runtime::snapshot::fork_proxy_editor_dns_context(&source, Arc::clone(&engine))
                .unwrap();
        let draft_scope = format!("{:p}:mock-ssh:DIRECT", &*engine);
        let active_scope = format!("{:p}:mock-ssh:DIRECT", &*active_engine);
        let (draft_stream, draft_peer, draft_io) = observed_pair();
        let (draft_config, draft_server) = start_mock_server(draft_peer);
        let draft_key = PoolKey::new(draft_scope.clone(), &draft_config);
        let mut draft_channel = resolver
            .scope_proxy_editor_connectors(dial_ssh_reused(
                draft_scope,
                &draft_config,
                "target.example.test",
                443,
                Duration::from_secs(5),
                || async { Ok(draft_stream) },
            ))
            .await
            .unwrap()
            .unwrap();
        echo_mock_payload(&mut draft_channel).await;
        assert!(session_pool().lock().unwrap().contains_key(&draft_key));
        let (active_stream, active_peer, active_io) = observed_pair();
        let (active_config, active_server) = start_mock_server(active_peer);
        let active_key = PoolKey::new(active_scope.clone(), &active_config);
        let mut active_channel = dial_ssh_reused(
            active_scope.clone(),
            &active_config,
            "target.example.test",
            443,
            Duration::from_secs(5),
            || async { Ok(active_stream) },
        )
        .await
        .unwrap();
        resolver
            .retire_proxy_editor_context(Duration::from_secs(2))
            .await
            .unwrap();
        assert!(!session_pool().lock().unwrap().contains_key(&draft_key));
        assert!(session_pool().lock().unwrap().contains_key(&active_key));
        assert!(draft_io.upgrade().is_none());
        assert!(active_io.upgrade().is_some());
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), draft_channel.read(&mut [0]))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        echo_mock_payload(&mut active_channel).await;
        let mut entered = false;
        assert!(
            resolver
                .scope_proxy_editor_connectors(async { entered = true })
                .await
                .is_err()
        );
        assert!(!entered);
        resolver
            .retire_proxy_editor_context(Duration::from_secs(2))
            .await
            .unwrap();
        assert!(owner.cleanup().is_err());
        drop(draft_channel);
        drop(engine);
        drop(router);
        drop(resolver);
        owner.cleanup().unwrap();
        assert!(!root.exists());
        assert!(active_io.upgrade().is_some());
        let active = session_pool()
            .lock()
            .unwrap()
            .get(&active_key)
            .cloned()
            .unwrap();
        active
            .handle
            .disconnect(russh::Disconnect::ByApplication, "mock shutdown", "en")
            .await
            .unwrap();
        clear_session_scopes(&active_scope);
        drop(active_channel);
        drop(active);
        for server in [draft_server, active_server] {
            let _ = tokio::time::timeout(Duration::from_secs(2), server)
                .await
                .unwrap()
                .unwrap();
        }
    }

    async fn abandoned_handshake_retires(timeout: bool) {
        let context = ConnectorDnsContext::new(None);
        let (stream, peer, weak) = observed_pair();
        let (started, wait) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let mut peer = tokio::io::BufReader::new(peer);
            let mut banner = String::new();
            peer.read_line(&mut banner).await.unwrap();
            assert!(banner.starts_with("SSH-2.0-"));
            let mut peer = peer.into_inner();
            peer.write_all(b"SSH-2.0-mock-server\r\n").await.unwrap();
            // Receiving KEX bytes proves connect_stream has spawned its worker.
            assert!(peer.read(&mut [0; 1024]).await.unwrap() > 0);
            started.send(()).unwrap();
            let mut rest = Vec::new();
            peer.read_to_end(&mut rest).await.unwrap();
        });
        let config = mock_config();
        let mut connect =
            Box::pin(context.scope(SshSession::connect(stream, &config, Duration::from_secs(5))));
        tokio::select! {
            result = &mut connect => panic!("stalled handshake completed: {}", result.is_ok()),
            ready = wait => ready.unwrap(),
            _ = tokio::time::sleep(Duration::from_secs(5)) => panic!("KEX worker did not start"),
        }
        if timeout {
            assert!(
                tokio::time::timeout(Duration::from_millis(1), connect)
                    .await
                    .is_err()
            );
        } else {
            drop(connect);
        }
        // The handle was never returned; the library still owns physical I/O.
        assert!(weak.upgrade().is_some());
        context.retire_tasks(Duration::from_secs(1)).await.unwrap();
        assert!(weak.upgrade().is_none());
        tokio::time::timeout(Duration::from_secs(1), server)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn editor_ssh_cancelled_handshake_worker_is_acknowledged() {
        abandoned_handshake_retires(false).await;
    }

    #[tokio::test]
    async fn editor_ssh_timed_out_handshake_worker_is_acknowledged() {
        abandoned_handshake_retires(true).await;
    }

    #[tokio::test]
    async fn editor_ssh_closed_scope_rejects_internal_handshake_worker() {
        let context = ConnectorDnsContext::new(None);
        context.retire_tasks(Duration::from_secs(1)).await.unwrap();
        let (stream, mut peer, weak) = observed_pair();
        let server = tokio::spawn(async move {
            peer.write_all(b"SSH-2.0-mock-server\r\n").await.unwrap();
            let mut data = Vec::new();
            peer.read_to_end(&mut data).await.unwrap();
            assert!(data.starts_with(b"SSH-2.0-"));
        });
        assert!(
            context
                .scope(SshSession::connect(
                    stream,
                    &mock_config(),
                    Duration::from_secs(1),
                ))
                .await
                .is_err()
        );
        assert!(weak.upgrade().is_none());
        context.retire_tasks(Duration::from_secs(1)).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), server)
            .await
            .unwrap()
            .unwrap();
    }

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

    #[test]
    fn ssh_client_config_enables_keepalive_window_and_standard_ciphers() {
        let cfg = ssh_client_config();
        assert_eq!(cfg.keepalive_interval, Some(Duration::from_secs(20)));
        assert_eq!(cfg.keepalive_max, 2);
        assert_eq!(cfg.window_size, 4 * 1024 * 1024);
        assert!(cfg.nodelay);
        assert_eq!(
            cfg.preferred.cipher.as_ref(),
            &[
                russh::cipher::AES_128_GCM,
                russh::cipher::AES_256_GCM,
                russh::cipher::CHACHA20_POLY1305,
                russh::cipher::AES_128_CTR,
                russh::cipher::AES_256_CTR,
            ]
        );
        assert_eq!(strip_ipv6_brackets("[2001:db8::1]"), "2001:db8::1");
        assert_eq!(
            strip_ipv6_brackets("target.example.test"),
            "target.example.test"
        );
    }

    struct FlexibleMockServer {
        channels: Vec<russh::Channel<russh::server::Msg>>,
        slow_gate: Arc<tokio::sync::Notify>,
        slow_started: Arc<tokio::sync::Notify>,
        seen_hosts: Arc<Mutex<Vec<String>>>,
        accept_publickey: bool,
    }

    impl russh::server::Handler for FlexibleMockServer {
        type Error = russh::Error;

        async fn auth_password(
            &mut self,
            user: &str,
            password: &str,
        ) -> std::result::Result<russh::server::Auth, Self::Error> {
            if user == "mock-user" && password == "mock-pass" {
                Ok(russh::server::Auth::Accept)
            } else {
                Ok(russh::server::Auth::Reject {
                    proceed_with_methods: None,
                    partial_success: false,
                })
            }
        }

        async fn auth_publickey(
            &mut self,
            user: &str,
            _public_key: russh::server::VerifiedPublicKey<'_>,
        ) -> std::result::Result<russh::server::Auth, Self::Error> {
            if self.accept_publickey && user == "mock-user" {
                Ok(russh::server::Auth::Accept)
            } else {
                Ok(russh::server::Auth::Reject {
                    proceed_with_methods: None,
                    partial_success: false,
                })
            }
        }

        async fn channel_open_direct_tcpip(
            &mut self,
            channel: russh::Channel<russh::server::Msg>,
            host: &str,
            _port: u32,
            _originator_address: &str,
            _originator_port: u32,
            reply: russh::server::ChannelOpenHandle,
            _session: &mut russh::server::Session,
        ) -> std::result::Result<(), Self::Error> {
            self.seen_hosts.lock().unwrap().push(host.to_string());
            if host == "refused.example.test" {
                // Dropping the handle rejects with ChannelOpenFailure.
                drop(reply);
                return Ok(());
            }
            self.channels.push(channel);
            if host == "slow.example.test" {
                let gate = Arc::clone(&self.slow_gate);
                let started = Arc::clone(&self.slow_started);
                tokio::spawn(async move {
                    started.notify_one();
                    gate.notified().await;
                    reply.accept().await;
                });
                return Ok(());
            }
            reply.accept().await;
            Ok(())
        }

        async fn data(
            &mut self,
            channel: russh::ChannelId,
            data: &[u8],
            session: &mut russh::server::Session,
        ) -> std::result::Result<(), Self::Error> {
            session.data(channel, data.to_vec())?;
            Ok(())
        }
    }

    #[tokio::test]
    async fn refusal_keeps_session_pooled_slow_target_does_not_block_lock_and_ipv6_is_unbracketed()
    {
        let (client_io, server_io) = tokio::io::duplex(65536);
        let server_key =
            PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519).unwrap();
        let mut config = mock_config();
        config.server_fingerprints = vec![canonical_public_key(server_key.public_key())];
        let slow_gate = Arc::new(tokio::sync::Notify::new());
        let slow_started = Arc::new(tokio::sync::Notify::new());
        let seen_hosts = Arc::new(Mutex::new(Vec::new()));
        let server_config = Arc::new(russh::server::Config {
            keys: vec![server_key],
            preferred: russh::Preferred {
                cipher: Cow::Borrowed(SSH_CIPHERS),
                ..Default::default()
            },
            ..Default::default()
        });
        let handler = FlexibleMockServer {
            channels: Vec::new(),
            slow_gate: Arc::clone(&slow_gate),
            slow_started: Arc::clone(&slow_started),
            seen_hosts: Arc::clone(&seen_hosts),
            accept_publickey: false,
        };
        let server = tokio::spawn(async move {
            russh::server::run_stream(server_config, server_io, handler)
                .await
                .unwrap()
                .await
        });

        let scope = format!("mock-ssh-refusal-lock-{:?}", Instant::now());
        let connect_calls = Arc::new(AtomicUsize::new(0));
        let client_slot = Arc::new(Mutex::new(Some(AnyStream::new(client_io))));

        // 1. First dial opens the session, stores it, releases the connect lock,
        //    and then hits a remote ChannelOpenFailure refusal. The authenticated
        //    session must remain cached.
        let calls_a = Arc::clone(&connect_calls);
        let slot_a = Arc::clone(&client_slot);
        let refused = dial_ssh_reused(
            scope.clone(),
            &config,
            "refused.example.test",
            443,
            Duration::from_secs(2),
            move || {
                calls_a.fetch_add(1, Ordering::SeqCst);
                let io = slot_a.lock().unwrap().take().unwrap();
                async move { Ok(io) }
            },
        )
        .await;
        assert!(refused.is_err());
        assert_eq!(connect_calls.load(Ordering::SeqCst), 1);

        let key = PoolKey::new(scope.clone(), &config);
        let pooled = session_pool().lock().unwrap().get(&key).cloned().unwrap();

        // 2. A slow target on the same session holds active_channels > 0 while
        //    in flight and does not block a concurrent bracketed IPv6 dial.
        let slow_scope = scope.clone();
        let slow_config = config.clone();
        let slow_task = tokio::spawn(async move {
            dial_ssh_reused(
                slow_scope,
                &slow_config,
                "slow.example.test",
                443,
                Duration::from_secs(2),
                || async { unreachable!("session must be reused") },
            )
            .await
        });
        tokio::time::timeout(Duration::from_secs(1), slow_started.notified())
            .await
            .unwrap();
        assert_eq!(pooled.active_channels.load(Ordering::Acquire), 1);
        assert_eq!(
            pooled.next_idle_reap_delay(Duration::from_secs(10)),
            Some(Duration::from_secs(10))
        );

        let mut v6_channel = tokio::time::timeout(
            Duration::from_secs(1),
            dial_ssh_reused(
                scope.clone(),
                &config,
                "[2001:db8::1]",
                443,
                Duration::from_secs(2),
                || async { unreachable!("session must be reused") },
            ),
        )
        .await
        .expect("fast target was blocked behind slow target")
        .unwrap();

        // Zero-byte write returns Ok(0) immediately and normal echo works.
        assert_eq!(v6_channel.write(&[]).await.unwrap(), 0);
        echo_mock_payload(&mut v6_channel).await;

        slow_gate.notify_one();
        let slow_channel = slow_task.await.unwrap().unwrap();
        drop(slow_channel);
        drop(v6_channel);

        let hosts = seen_hosts.lock().unwrap().clone();
        assert!(hosts.iter().any(|host| host == "2001:db8::1"), "{hosts:?}");

        // Reaper sleeps only the remaining idle duration once channels are closed.
        *pooled.idle_since.lock().unwrap() = Instant::now() - Duration::from_secs(4);
        let remaining = pooled
            .next_idle_reap_delay(Duration::from_secs(10))
            .expect("session not yet idle for full timeout");
        assert!(remaining <= Duration::from_secs(6), "{remaining:?}");
        *pooled.idle_since.lock().unwrap() = Instant::now() - Duration::from_secs(11);
        assert!(
            pooled
                .next_idle_reap_delay(Duration::from_secs(10))
                .is_none()
        );

        pooled
            .handle
            .disconnect(russh::Disconnect::ByApplication, "mock shutdown", "en")
            .await
            .unwrap();
        clear_session_scopes(&scope);
        let _ = tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn stalled_session_timeout_evicts_dead_session_and_redials() {
        struct PauseableIo {
            inner: tokio::io::DuplexStream,
            stalled: Arc<std::sync::atomic::AtomicBool>,
        }

        impl AsyncRead for PauseableIo {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut TaskContext<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                if self.stalled.load(Ordering::Acquire) {
                    return Poll::Pending;
                }
                Pin::new(&mut self.inner).poll_read(cx, buf)
            }
        }

        impl AsyncWrite for PauseableIo {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut TaskContext<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                if self.stalled.load(Ordering::Acquire) {
                    return Poll::Pending;
                }
                Pin::new(&mut self.inner).poll_write(cx, buf)
            }

            fn poll_flush(
                mut self: Pin<&mut Self>,
                cx: &mut TaskContext<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_flush(cx)
            }

            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut TaskContext<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }

        let (client1, peer1) = tokio::io::duplex(65536);
        let stalled = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (config1, server1) = start_mock_server(peer1);

        let (client2, peer2) = tokio::io::duplex(65536);
        let key2 = PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519).unwrap();
        let mut config = config1.clone();
        config
            .server_fingerprints
            .push(canonical_public_key(key2.public_key()));
        config.server_fingerprints.sort();
        let server2_config = Arc::new(russh::server::Config {
            keys: vec![key2],
            preferred: russh::Preferred {
                cipher: Cow::Borrowed(SSH_CIPHERS),
                ..Default::default()
            },
            ..Default::default()
        });
        let server2 = tokio::spawn(async move {
            russh::server::run_stream(server2_config, peer2, MockServer::default())
                .await
                .unwrap()
                .await
        });

        let scope = format!("mock-ssh-stalled-{:?}", Instant::now());
        let first_io = AnyStream::new(PauseableIo {
            inner: client1,
            stalled: Arc::clone(&stalled),
        });
        let first_channel = dial_ssh_reused(
            scope.clone(),
            &config,
            "target.example.test",
            443,
            Duration::from_secs(2),
            move || async move { Ok(first_io) },
        )
        .await
        .unwrap();
        drop(first_channel);

        // Blackhole the first SSH transport while keeping handle.is_closed() == false.
        stalled.store(true, Ordering::Release);
        let key = PoolKey::new(scope.clone(), &config);
        let old_session = session_pool().lock().unwrap().get(&key).cloned().unwrap();
        assert!(!old_session.is_closed());

        // Next dial times out on the blackholed session, fails liveness probe,
        // evicts old_session, and succeeds on the fresh second transport.
        let mut recovered = dial_ssh_reused(
            scope.clone(),
            &config,
            "target.example.test",
            443,
            Duration::from_millis(80),
            move || async move { Ok(AnyStream::new(client2)) },
        )
        .await
        .unwrap();
        echo_mock_payload(&mut recovered).await;
        let new_session = session_pool().lock().unwrap().get(&key).cloned().unwrap();
        assert!(!Arc::ptr_eq(&old_session, &new_session));

        new_session
            .handle
            .disconnect(russh::Disconnect::ByApplication, "mock shutdown", "en")
            .await
            .unwrap();
        clear_session_scopes(&scope);
        drop(recovered);
        drop(old_session);
        drop(new_session);
        server1.abort();
        let _ = tokio::time::timeout(Duration::from_secs(2), server2)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn ed25519_public_key_auth_succeeds_without_rsa_hash_probe() {
        let (client_io, server_io) = tokio::io::duplex(65536);
        let server_key =
            PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519).unwrap();
        let client_key =
            PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519).unwrap();
        assert!(!client_key.algorithm().is_rsa());
        let mut config = mock_config();
        config.auth = SshAuth::PrivateKey(Arc::new(client_key));
        config.server_fingerprints = vec![canonical_public_key(server_key.public_key())];

        let server_config = Arc::new(russh::server::Config {
            keys: vec![server_key],
            preferred: russh::Preferred {
                cipher: Cow::Borrowed(SSH_CIPHERS),
                ..Default::default()
            },
            ..Default::default()
        });
        let handler = FlexibleMockServer {
            channels: Vec::new(),
            slow_gate: Arc::new(tokio::sync::Notify::new()),
            slow_started: Arc::new(tokio::sync::Notify::new()),
            seen_hosts: Arc::new(Mutex::new(Vec::new())),
            accept_publickey: true,
        };
        let server = tokio::spawn(async move {
            russh::server::run_stream(server_config, server_io, handler)
                .await
                .unwrap()
                .await
        });

        let mut channel = dial_ssh_over(
            AnyStream::new(client_io),
            &config,
            "target.example.test",
            443,
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        echo_mock_payload(&mut channel).await;
        drop(channel);
        let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
    }
}
