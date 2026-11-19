//! AnyTLS client wrappers and the core-owned session pool.

use crate::runtime::transport::tls::TlsClientIdentity;
use anyhow::{Context, Result};
use spike_anytls::{Session, StreamReservation};
pub use spike_anytls::{encode_uot_datagram, read_uot_datagram};
use spike_transport::AnyStream;
use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;
use tokio::sync::Mutex as AsyncMutex;

const MAX_POOL_KEYS: usize = 128;
const MAX_SESSIONS_PER_KEY: usize = 16;
const SESSION_IDLE_TTL: Duration = Duration::from_secs(300);

/// Apply the same carrier to physical dials and arbitrary underlying streams.
/// Outer TLS always verifies the CDN host, without inheriting inner TLS options.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn wrap_carrier(
    stream: AnyStream,
    server: &str,
    port: u16,
    cdn: Option<&crate::profile::AnyTlsCdn>,
    sni: Option<&str>,
    skip_cert_verify: bool,
    fingerprint: Option<[u8; 32]>,
    alpn: &[String],
    verify_name: Option<&str>,
    identity: Option<&TlsClientIdentity>,
    timeout: Duration,
) -> Result<AnyStream> {
    tokio::time::timeout(
        timeout,
        wrap_carrier_using(stream, port, cdn, |stream, outer| async move {
            if outer {
                let cdn = cdn.context("AnyTLS missing CDN carrier")?;
                crate::runtime::transport::tls::wrap_tls_stream_proxy_configured_with_identity(
                    stream,
                    &cdn.host,
                    crate::runtime::transport::tls::TlsSettings {
                        sni: Some(&cdn.host),
                        skip_cert_verify: false,
                        fingerprint: None,
                        alpn: &["http/1.1".into()],
                        verify_name: None,
                        client_identity: None,
                    },
                )
                .await
            } else {
                crate::runtime::transport::tls::wrap_tls_stream_proxy_configured_with_identity(
                    stream,
                    server,
                    crate::runtime::transport::tls::TlsSettings {
                        sni,
                        skip_cert_verify,
                        fingerprint,
                        alpn,
                        verify_name,
                        client_identity: identity,
                    },
                )
                .await
            }
        }),
    )
    .await
    .context("AnyTLS carrier handshake timed out")?
}

async fn wrap_carrier_using<F, Fut>(
    mut stream: AnyStream,
    port: u16,
    cdn: Option<&crate::profile::AnyTlsCdn>,
    mut tls: F,
) -> Result<AnyStream>
where
    F: FnMut(AnyStream, bool) -> Fut,
    Fut: Future<Output = Result<AnyStream>>,
{
    if let Some(cdn) = cdn {
        stream = tls(stream, true).await.context("AnyTLS CDN outer TLS")?;
        // Host is exactly the original CDN hostname, even on a non-default port.
        stream = super::ws::upgrade_websocket(
            stream,
            &cdn.host,
            port,
            &cdn.path,
            &[["Host".into(), cdn.host.clone()]],
        )
        .await
        .context("AnyTLS CDN WebSocket upgrade")?;
    }
    tls(stream, false).await.context("AnyTLS inner TLS")
}

/// Dial AnyTLS and open a tunnel to `target_host:target_port`.
///
/// When `reuse` is true, multiplexed sessions are pooled so concurrent dials
/// share TLS connections. Core owns the physical dial, TLS configuration, and
/// pool key; the protocol crate owns the authenticated session.
#[allow(clippy::too_many_arguments)] // dial params mirror the Surge AnyTLS schema
pub async fn dial_anytls(
    server: &str,
    port: u16,
    password: &str,
    cdn: Option<&crate::profile::AnyTlsCdn>,
    sni: Option<&str>,
    skip_cert_verify: bool,
    server_cert_fingerprint_sha256: Option<[u8; 32]>,
    alpn: &[String],
    verify_name: Option<&str>,
    client_identity: Option<&TlsClientIdentity>,
    transport_scope: &str,
    reuse: bool,
    target_host: &str,
    target_port: u16,
    opts: crate::runtime::outbound::DialOptions,
) -> Result<AnyStream> {
    let key = PoolKey {
        transport_scope: transport_scope.to_string(),
        server: server.to_string(),
        port,
        password: password.to_string(),
        cdn: cdn.cloned(),
        sni: sni.map(str::to_string),
        skip_cert_verify,
        server_cert_fingerprint_sha256,
        alpn: alpn.to_vec(),
        verify_name: verify_name.map(str::to_string),
        client_identity: client_identity.cloned().map(Arc::new),
        physical_dial: Some(opts.physical_identity()),
    };

    let (session, reservation) = if reuse {
        get_or_create_session(&key, opts).await?
    } else {
        let session = connect_anytls(
            &key.server,
            key.port,
            &key.password,
            key.cdn.as_ref(),
            key.sni.as_deref(),
            key.skip_cert_verify,
            key.server_cert_fingerprint_sha256,
            &key.alpn,
            key.verify_name.as_deref(),
            key.client_identity.as_deref(),
            opts,
        )
        .await?;
        let reservation = session
            .try_reserve_stream()
            .context("reserve AnyTLS stream capacity")?;
        (session, reservation)
    };

    let stream = session
        .open_stream(target_host, target_port, opts.timeout, reservation)
        .await?;
    Ok(AnyStream::new(stream))
}

/// Dial AnyTLS and open a sing-box UDP-over-TCP v2 packet stream.
///
/// The UoT request is sent together with the logical stream destination.
/// anytls-go waits for that request before reporting handshake success, so
/// sending it as early data avoids the TCP-oriented SYNACK wait timing out.
#[allow(clippy::too_many_arguments)] // dial params mirror the Surge AnyTLS schema
pub(crate) async fn dial_anytls_udp(
    server: &str,
    port: u16,
    password: &str,
    cdn: Option<&crate::profile::AnyTlsCdn>,
    sni: Option<&str>,
    skip_cert_verify: bool,
    server_cert_fingerprint_sha256: Option<[u8; 32]>,
    alpn: &[String],
    verify_name: Option<&str>,
    client_identity: Option<&TlsClientIdentity>,
    transport_scope: &str,
    reuse: bool,
    opts: crate::runtime::outbound::DialOptions,
) -> Result<AnyStream> {
    let key = PoolKey {
        transport_scope: transport_scope.to_string(),
        server: server.to_string(),
        port,
        password: password.to_string(),
        cdn: cdn.cloned(),
        sni: sni.map(str::to_string),
        skip_cert_verify,
        server_cert_fingerprint_sha256,
        alpn: alpn.to_vec(),
        verify_name: verify_name.map(str::to_string),
        client_identity: client_identity.cloned().map(Arc::new),
        physical_dial: Some(opts.physical_identity()),
    };

    let (session, reservation) = if reuse {
        get_or_create_session(&key, opts).await?
    } else {
        let session = connect_anytls(
            &key.server,
            key.port,
            &key.password,
            key.cdn.as_ref(),
            key.sni.as_deref(),
            key.skip_cert_verify,
            key.server_cert_fingerprint_sha256,
            &key.alpn,
            key.verify_name.as_deref(),
            key.client_identity.as_deref(),
            opts,
        )
        .await?;
        let reservation = session
            .try_reserve_stream()
            .context("reserve AnyTLS UoT stream capacity")?;
        (session, reservation)
    };

    Ok(AnyStream::new(
        session.open_uot_stream(opts.timeout, reservation).await?,
    ))
}

/// Dial over an already-connected transport (underlying-proxy). No pooling.
pub async fn dial_anytls_over(
    stream: AnyStream,
    password: &str,
    target_host: &str,
    target_port: u16,
    open_timeout: Duration,
) -> Result<AnyStream> {
    let session = Session::from_raw(stream, password).await?;
    let reservation = session
        .try_reserve_stream()
        .context("reserve AnyTLS stream capacity")?;
    let s = session
        .open_stream(target_host, target_port, open_timeout, reservation)
        .await?;
    Ok(AnyStream::new(s))
}

/// Open a UoT v2 packet stream over an already TLS-wrapped transport.
pub(crate) async fn dial_anytls_udp_over(
    stream: AnyStream,
    password: &str,
    open_timeout: Duration,
) -> Result<AnyStream> {
    let session = Session::from_raw(stream, password).await?;
    let reservation = session
        .try_reserve_stream()
        .context("reserve AnyTLS UoT stream capacity")?;
    Ok(AnyStream::new(
        session.open_uot_stream(open_timeout, reservation).await?,
    ))
}

/// Reuse an AnyTLS session established through an arbitrary underlying
/// transport. The factory is invoked only when the scoped pool has no live
/// session with capacity.
#[allow(clippy::too_many_arguments)] // common TLS settings form the safe pool key
pub(crate) async fn dial_anytls_over_reused<F, Fut>(
    transport_scope: String,
    server: &str,
    port: u16,
    password: &str,
    cdn: Option<&crate::profile::AnyTlsCdn>,
    sni: Option<&str>,
    skip_cert_verify: bool,
    server_cert_fingerprint_sha256: Option<[u8; 32]>,
    alpn: &[String],
    verify_name: Option<&str>,
    client_identity: Option<&TlsClientIdentity>,
    target_host: &str,
    target_port: u16,
    open_timeout: Duration,
    connect: F,
) -> Result<AnyStream>
where
    F: FnOnce() -> Fut + Send,
    Fut: Future<Output = Result<AnyStream>> + Send,
{
    let key = PoolKey {
        transport_scope,
        server: server.to_string(),
        port,
        password: password.to_string(),
        cdn: cdn.cloned(),
        sni: sni.map(str::to_string),
        skip_cert_verify,
        server_cert_fingerprint_sha256,
        alpn: alpn.to_vec(),
        verify_name: verify_name.map(str::to_string),
        client_identity: client_identity.cloned().map(Arc::new),
        physical_dial: None,
    };
    let (session, reservation) = get_or_create_raw_session(key, password, connect).await?;
    Ok(AnyStream::new(
        session
            .open_stream(target_host, target_port, open_timeout, reservation)
            .await?,
    ))
}

/// Reuse an AnyTLS session over an arbitrary underlying transport and open a
/// UoT v2 packet stream on it.
#[allow(clippy::too_many_arguments)] // common TLS settings form the safe pool key
pub(crate) async fn dial_anytls_udp_over_reused<F, Fut>(
    transport_scope: String,
    server: &str,
    port: u16,
    password: &str,
    cdn: Option<&crate::profile::AnyTlsCdn>,
    sni: Option<&str>,
    skip_cert_verify: bool,
    server_cert_fingerprint_sha256: Option<[u8; 32]>,
    alpn: &[String],
    verify_name: Option<&str>,
    client_identity: Option<&TlsClientIdentity>,
    open_timeout: Duration,
    connect: F,
) -> Result<AnyStream>
where
    F: FnOnce() -> Fut + Send,
    Fut: Future<Output = Result<AnyStream>> + Send,
{
    let key = PoolKey {
        transport_scope,
        server: server.to_string(),
        port,
        password: password.to_string(),
        cdn: cdn.cloned(),
        sni: sni.map(str::to_string),
        skip_cert_verify,
        server_cert_fingerprint_sha256,
        alpn: alpn.to_vec(),
        verify_name: verify_name.map(str::to_string),
        client_identity: client_identity.cloned().map(Arc::new),
        physical_dial: None,
    };
    let (session, reservation) = get_or_create_raw_session(key, password, connect).await?;
    Ok(AnyStream::new(
        session.open_uot_stream(open_timeout, reservation).await?,
    ))
}

#[allow(clippy::too_many_arguments)] // connection parameters mirror common TLS settings
async fn connect_anytls(
    server: &str,
    port: u16,
    password: &str,
    cdn: Option<&crate::profile::AnyTlsCdn>,
    sni: Option<&str>,
    skip_cert_verify: bool,
    server_cert_fingerprint_sha256: Option<[u8; 32]>,
    alpn: &[String],
    verify_name: Option<&str>,
    client_identity: Option<&TlsClientIdentity>,
    opts: crate::runtime::outbound::DialOptions,
) -> Result<Arc<Session>> {
    let tcp = crate::runtime::outbound::tcp_connect(server, port, opts)
        .await
        .with_context(|| format!("anytls connect {server}:{port}"))?;
    let tls = wrap_carrier(
        AnyStream::new(tcp),
        server,
        port,
        cdn,
        sni,
        skip_cert_verify,
        server_cert_fingerprint_sha256,
        alpn,
        verify_name,
        client_identity,
        opts.timeout,
    )
    .await?;
    Session::from_raw(tls, password).await
}

#[derive(Clone, Hash, Eq, PartialEq, Debug)]
struct PoolKey {
    transport_scope: String,
    server: String,
    port: u16,
    password: String,
    cdn: Option<crate::profile::AnyTlsCdn>,
    sni: Option<String>,
    skip_cert_verify: bool,
    server_cert_fingerprint_sha256: Option<[u8; 32]>,
    alpn: Vec<String>,
    verify_name: Option<String>,
    client_identity: Option<Arc<TlsClientIdentity>>,
    physical_dial: Option<crate::runtime::outbound::PhysicalDialIdentity>,
}

struct PooledSession {
    session: Arc<Session>,
}

static SESSION_POOL: std::sync::OnceLock<Mutex<HashMap<PoolKey, Vec<PooledSession>>>> =
    std::sync::OnceLock::new();
static SESSION_CREATION_GATES: std::sync::OnceLock<Mutex<HashMap<PoolKey, Weak<AsyncMutex<()>>>>> =
    std::sync::OnceLock::new();

fn session_pool() -> &'static Mutex<HashMap<PoolKey, Vec<PooledSession>>> {
    SESSION_POOL.get_or_init(|| Mutex::new(HashMap::new()))
}

fn session_creation_gate(key: &PoolKey) -> Arc<AsyncMutex<()>> {
    let gates = SESSION_CREATION_GATES.get_or_init(|| Mutex::new(HashMap::new()));
    let mut gates = gates.lock().unwrap();
    gates.retain(|_, gate| gate.strong_count() > 0);
    if let Some(gate) = gates.get(key).and_then(Weak::upgrade) {
        return gate;
    }
    let gate = Arc::new(AsyncMutex::new(()));
    gates.insert(key.clone(), Arc::downgrade(&gate));
    gate
}

async fn get_or_create_session(
    key: &PoolKey,
    opts: crate::runtime::outbound::DialOptions,
) -> Result<(Arc<Session>, StreamReservation)> {
    if let Some(session) = find_reusable_session(key) {
        return Ok(session);
    }
    let gate = session_creation_gate(key);
    let _guard = gate.lock().await;
    if let Some(session) = find_reusable_session(key) {
        return Ok(session);
    }
    let telemetry = super::pool_metrics::telemetry("anytls");
    telemetry.record_miss();
    let session = connect_anytls(
        &key.server,
        key.port,
        &key.password,
        key.cdn.as_ref(),
        key.sni.as_deref(),
        key.skip_cert_verify,
        key.server_cert_fingerprint_sha256,
        &key.alpn,
        key.verify_name.as_deref(),
        key.client_identity.as_deref(),
        opts,
    )
    .await
    .inspect_err(|_| telemetry.record_failure(super::pool_metrics::PoolFailure::Connect))?;
    let reservation = session
        .try_reserve_stream()
        .context("reserve new AnyTLS session capacity")
        .inspect_err(|_| telemetry.record_failure(super::pool_metrics::PoolFailure::Capacity))?;
    store_session(key.clone(), &session);
    telemetry.record_created();
    Ok((session, reservation))
}

async fn get_or_create_raw_session<F, Fut>(
    key: PoolKey,
    password: &str,
    connect: F,
) -> Result<(Arc<Session>, StreamReservation)>
where
    F: FnOnce() -> Fut + Send,
    Fut: Future<Output = Result<AnyStream>> + Send,
{
    if let Some(session) = find_reusable_session(&key) {
        return Ok(session);
    }
    let gate = session_creation_gate(&key);
    let _guard = gate.lock().await;
    if let Some(session) = find_reusable_session(&key) {
        return Ok(session);
    }
    let telemetry = super::pool_metrics::telemetry("anytls");
    telemetry.record_miss();
    let transport = connect()
        .await
        .inspect_err(|_| telemetry.record_failure(super::pool_metrics::PoolFailure::Connect))?;
    let session = Session::from_raw(transport, password)
        .await
        .inspect_err(|_| telemetry.record_failure(super::pool_metrics::PoolFailure::Protocol))?;
    let reservation = session
        .try_reserve_stream()
        .context("reserve new chained AnyTLS session capacity")
        .inspect_err(|_| telemetry.record_failure(super::pool_metrics::PoolFailure::Capacity))?;
    store_session(key, &session);
    telemetry.record_created();
    Ok((session, reservation))
}

fn find_reusable_session(key: &PoolKey) -> Option<(Arc<Session>, StreamReservation)> {
    let mut map = session_pool().lock().unwrap();
    map.retain(|_, sessions| {
        sessions.retain(|pooled| {
            pooled.session.alive()
                && (pooled.session.stream_count() > 0
                    || pooled.session.idle_for().unwrap_or(SESSION_IDLE_TTL) <= SESSION_IDLE_TTL)
        });
        !sessions.is_empty()
    });
    let list = map.entry(key.clone()).or_default();
    for pooled in list.iter_mut().rev() {
        if let Some(reservation) = pooled.session.try_reserve_stream() {
            let session = Arc::clone(&pooled.session);
            super::pool_metrics::telemetry("anytls").record_reuse();
            sync_pool_metrics(&map);
            return Some((session, reservation));
        }
    }
    sync_pool_metrics(&map);
    None
}

fn store_session(key: PoolKey, session: &Arc<Session>) {
    let telemetry = super::pool_metrics::telemetry("anytls");
    let mut map = session_pool().lock().unwrap();
    if !map.contains_key(&key)
        && map.len() >= MAX_POOL_KEYS
        && let Some(evicted) = map
            .iter()
            .max_by_key(|(_, sessions)| {
                let all_idle = sessions
                    .iter()
                    .all(|pooled| pooled.session.stream_count() == 0);
                let key_idle = sessions
                    .iter()
                    .map(|pooled| pooled.session.idle_for().unwrap_or(SESSION_IDLE_TTL))
                    .min()
                    .unwrap_or(SESSION_IDLE_TTL);
                (all_idle, key_idle)
            })
            .map(|(candidate, _)| candidate.clone())
    {
        map.remove(&evicted);
        telemetry.record_eviction();
    }
    let sessions = map.entry(key).or_default();
    while sessions.len() >= MAX_SESSIONS_PER_KEY {
        sessions.remove(0);
        telemetry.record_eviction();
    }
    sessions.push(PooledSession {
        session: Arc::clone(session),
    });
    sync_pool_metrics(&map);
}

fn sync_pool_metrics(map: &HashMap<PoolKey, Vec<PooledSession>>) {
    let sessions = map.values().map(Vec::len).sum();
    let active = map
        .values()
        .flatten()
        .filter(|pooled| pooled.session.stream_count() > 0)
        .count();
    super::pool_metrics::telemetry("anytls").set_current(map.len(), sessions, active);
}

pub(crate) fn clear_reused_transport_scopes(prefix: &str) {
    let mut map = session_pool().lock().unwrap();
    map.retain(|key, _| !key.transport_scope.starts_with(prefix));
    sync_pool_metrics(&map);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    pub(super) fn direct_pool_key(
        transport_scope: &str,
        options: crate::runtime::outbound::DialOptions,
    ) -> PoolKey {
        PoolKey {
            transport_scope: transport_scope.into(),
            server: "proxy.example.test".into(),
            port: 443,
            password: "mock-secret".into(),
            cdn: None,
            sni: None,
            skip_cert_verify: false,
            server_cert_fingerprint_sha256: None,
            alpn: vec!["h2".into()],
            verify_name: Some("proxy.example.test".into()),
            client_identity: None,
            physical_dial: Some(options.physical_identity()),
        }
    }

    #[test]
    fn direct_pool_identity_includes_scope_and_physical_dial() {
        let options = crate::runtime::outbound::DialOptions::default();
        let base = direct_pool_key("engine-a:generation-1", options);
        assert_ne!(base, direct_pool_key("engine-a:generation-2", options));
        let mut different_dial = options;
        different_dial.tfo = true;
        assert_ne!(
            base,
            direct_pool_key("engine-a:generation-1", different_dial)
        );
    }

    #[test]
    fn cdn_pool_keys_isolate_carrier_inner_tls_and_transport() {
        let plain = direct_pool_key("mock-generation", Default::default());
        let mut cdn = plain.clone();
        cdn.cdn = Some(crate::profile::AnyTlsCdn {
            host: "cdn.example.test".into(),
            path: "/carrier?route=1".into(),
        });
        assert_ne!(plain, cdn);
        let mut variants = vec![cdn.clone(); 8];
        variants[0].cdn.as_mut().unwrap().host = "other.example.test".into();
        variants[1].cdn.as_mut().unwrap().path = "/carrier?route=2".into();
        variants[2].sni = Some("origin.example.test".into());
        variants[3].skip_cert_verify = true;
        variants[4].server_cert_fingerprint_sha256 = Some([1; 32]);
        variants[5].alpn = vec![];
        variants[6].verify_name = Some("other.example.test".into());
        variants[7].transport_scope = "mock-next-generation-or-underlying".into();
        for variant in variants {
            assert_ne!(cdn, variant);
        }
    }

    #[tokio::test]
    async fn chained_reuse_keeps_an_idle_session() {
        let connects = Arc::new(AtomicUsize::new(0));
        let scope = format!("test-{}", rand::random::<u64>());
        let first_connects = Arc::clone(&connects);
        let first = dial_anytls_over_reused(
            scope.clone(),
            "proxy.test",
            443,
            "secret",
            None,
            None,
            true,
            None,
            &[],
            None,
            None,
            "first.test",
            80,
            Duration::from_secs(1),
            move || async move {
                first_connects.fetch_add(1, Ordering::Relaxed);
                let (client, server) = tokio::io::duplex(4096);
                tokio::spawn(spike_anytls::test_support::run_fake_anytls_server(server));
                Ok(AnyStream::new(client))
            },
        )
        .await
        .unwrap();
        drop(first);
        tokio::task::yield_now().await;

        let second_connects = Arc::clone(&connects);
        let second = dial_anytls_over_reused(
            scope,
            "proxy.test",
            443,
            "secret",
            None,
            None,
            true,
            None,
            &[],
            None,
            None,
            "second.test",
            443,
            Duration::from_secs(1),
            move || async move {
                second_connects.fetch_add(1, Ordering::Relaxed);
                let (client, server) = tokio::io::duplex(4096);
                tokio::spawn(spike_anytls::test_support::run_fake_anytls_server(server));
                Ok(AnyStream::new(client))
            },
        )
        .await
        .unwrap();

        assert_eq!(connects.load(Ordering::Relaxed), 1);
        drop(second);
    }

    #[tokio::test]
    async fn system_wake_scope_isolates_late_old_insertions_and_new_sessions() {
        let connects = Arc::new(AtomicUsize::new(0));
        let prefix = format!("wake-test-{}:", rand::random::<u64>());
        let old = format!("{prefix}wake=0:policy");
        let new = format!("{prefix}wake=1:policy");
        let dial = |scope: String| {
            let connects = Arc::clone(&connects);
            async move {
                dial_anytls_over_reused(
                    scope,
                    "proxy.example.test",
                    443,
                    "mock-secret",
                    None,
                    None,
                    true,
                    None,
                    &[],
                    None,
                    None,
                    "example.test",
                    443,
                    Duration::from_secs(1),
                    move || async move {
                        connects.fetch_add(1, Ordering::Relaxed);
                        let (client, server) = tokio::io::duplex(4096);
                        tokio::spawn(spike_anytls::test_support::run_fake_anytls_server(server));
                        Ok(AnyStream::new(client))
                    },
                )
                .await
                .unwrap()
            }
        };
        let first = dial(old.clone()).await;
        let fresh = dial(new.clone()).await;
        clear_reused_transport_scopes(&format!("{prefix}wake=0:"));
        let fresh_second = dial(new.clone()).await;
        assert_eq!(connects.load(Ordering::Relaxed), 2);
        // A dial started before retirement may insert into the old key late.
        let late_old = dial(old).await;
        let fresh_third = dial(new).await;
        assert_eq!(connects.load(Ordering::Relaxed), 3);
        drop((first, fresh, fresh_second, late_old, fresh_third));
        clear_reused_transport_scopes(&prefix);
    }
}

#[cfg(test)]
mod cdn_tests;
