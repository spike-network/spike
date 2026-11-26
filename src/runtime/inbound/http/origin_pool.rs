use super::{InspectOriginKey, OriginRequestBody};
use crate::runtime::group::PolicyEngine;
use crate::runtime::inbound::{ActivityStream, InboundCtx};
use crate::runtime::outbound::ResolvedAddresses;
use anyhow::{Context, Result};
use hyper_util::rt::{TokioExecutor, TokioIo};
use spike_transport::AnyStream;
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore, watch};

const MAX_MITM_ORIGIN_CONNECTIONS: usize = 16;
const MITM_ORIGIN_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

pub(super) struct MitmOriginPool {
    state: Mutex<PoolState>,
    capacity: Arc<Semaphore>,
}

#[derive(Default)]
struct PoolState {
    sequence: u64,
    entries: HashMap<InspectOriginKey, PoolEntry>,
}

enum PoolEntry {
    Connecting {
        completion: watch::Receiver<bool>,
    },
    Ready {
        connection: Arc<OriginConnection>,
        last_used: u64,
        used_at: Instant,
    },
}

struct OriginConnection {
    sender: Mutex<OriginSender>,
    /// Detached Hyper connection driver; exits naturally once all `SendRequest`
    /// and streaming `Incoming` response body handles have been dropped.
    driver: tokio::task::JoinHandle<()>,
    _permit: OwnedSemaphorePermit,
}

enum OriginSender {
    Http1(hyper::client::conn::http1::SendRequest<OriginRequestBody>),
    Http2(hyper::client::conn::http2::SendRequest<OriginRequestBody>),
}

type OriginResponse = http::Response<hyper::body::Incoming>;
type OriginResponseFuture = Pin<Box<dyn Future<Output = Result<OriginResponse>> + Send + 'static>>;

enum PoolAction {
    Ready(Arc<OriginConnection>),
    Wait(watch::Receiver<bool>),
    Connect(watch::Sender<bool>),
}

impl MitmOriginPool {
    pub(super) fn new() -> Self {
        Self {
            state: Mutex::new(PoolState::default()),
            capacity: Arc::new(Semaphore::new(MAX_MITM_ORIGIN_CONNECTIONS)),
        }
    }

    pub(super) async fn send(
        &self,
        ctx: &InboundCtx,
        engine: &Arc<PolicyEngine>,
        key: InspectOriginKey,
        resolved_addresses: ResolvedAddresses,
        request: http::Request<OriginRequestBody>,
    ) -> Result<OriginResponse> {
        let mut request = Some(request);
        for readiness_attempt in 0..=1 {
            let connection = self
                .get_or_connect(ctx, engine, &key, resolved_addresses.clone())
                .await?;
            let mut sender = connection.sender.lock().await;
            if let Err(error) = sender.ready().await {
                drop(sender);
                self.invalidate(&key, &connection).await;
                if readiness_attempt == 0 {
                    continue;
                }
                return Err(error);
            }
            let h2_sender = sender.h2_handle();
            let response =
                sender.start_request(request.take().expect("origin request is sent once"))?;
            drop(sender);
            let response = response.await;
            if response.is_err() {
                let connection_closed = connection.driver.is_finished()
                    || h2_sender.is_none_or(|sender| sender.is_closed());
                if connection_closed {
                    self.invalidate(&key, &connection).await;
                }
            }
            return response;
        }
        unreachable!("origin readiness attempts are bounded")
    }

    async fn get_or_connect(
        &self,
        ctx: &InboundCtx,
        engine: &Arc<PolicyEngine>,
        key: &InspectOriginKey,
        resolved_addresses: ResolvedAddresses,
    ) -> Result<Arc<OriginConnection>> {
        loop {
            let action = {
                let mut state = self.state.lock().await;
                let now = Instant::now();
                state.entries.retain(|_, entry| match entry {
                    // A connecting task that was cancelled drops its sender without
                    // publishing completion; drop the entry so waiters retry.
                    PoolEntry::Connecting { completion } => completion.has_changed().is_ok(),
                    PoolEntry::Ready {
                        connection,
                        used_at,
                        ..
                    } => {
                        !connection.driver.is_finished()
                            && now.duration_since(*used_at) < MITM_ORIGIN_IDLE_TIMEOUT
                    }
                });
                state.sequence = state.sequence.saturating_add(1);
                let sequence = state.sequence;
                if let Some(entry) = state.entries.get_mut(key) {
                    match entry {
                        PoolEntry::Connecting { completion } => {
                            PoolAction::Wait(completion.clone())
                        }
                        PoolEntry::Ready {
                            connection,
                            last_used,
                            used_at,
                        } => {
                            *last_used = sequence;
                            *used_at = now;
                            PoolAction::Ready(Arc::clone(connection))
                        }
                    }
                } else if state.entries.len() >= MAX_MITM_ORIGIN_CONNECTIONS {
                    if let Some(oldest) = state
                        .entries
                        .iter()
                        .filter_map(|(key, entry)| match entry {
                            PoolEntry::Ready { last_used, .. } => Some((key.clone(), *last_used)),
                            PoolEntry::Connecting { .. } => None,
                        })
                        .min_by_key(|(_, last_used)| *last_used)
                        .map(|(key, _)| key)
                    {
                        state.entries.remove(&oldest);
                        let (completion, receiver) = watch::channel(false);
                        state.entries.insert(
                            key.clone(),
                            PoolEntry::Connecting {
                                completion: receiver,
                            },
                        );
                        PoolAction::Connect(completion)
                    } else {
                        let receiver = state
                            .entries
                            .values()
                            .find_map(|entry| match entry {
                                PoolEntry::Connecting { completion } => Some(completion.clone()),
                                PoolEntry::Ready { .. } => None,
                            })
                            .expect("a full pool without ready entries is connecting");
                        PoolAction::Wait(receiver)
                    }
                } else {
                    let (completion, receiver) = watch::channel(false);
                    state.entries.insert(
                        key.clone(),
                        PoolEntry::Connecting {
                            completion: receiver,
                        },
                    );
                    PoolAction::Connect(completion)
                }
            };

            match action {
                PoolAction::Ready(connection) => return Ok(connection),
                PoolAction::Wait(mut completion) => {
                    if !*completion.borrow() {
                        let _ = completion.changed().await;
                    }
                }
                PoolAction::Connect(completion) => {
                    let result = self.connect(ctx, engine, key, resolved_addresses).await;
                    let mut state = self.state.lock().await;
                    match result {
                        Ok(connection) => {
                            state.sequence = state.sequence.saturating_add(1);
                            let sequence = state.sequence;
                            state.entries.insert(
                                key.clone(),
                                PoolEntry::Ready {
                                    connection: Arc::clone(&connection),
                                    last_used: sequence,
                                    used_at: Instant::now(),
                                },
                            );
                            let _ = completion.send(true);
                            return Ok(connection);
                        }
                        Err(error) => {
                            state.entries.remove(key);
                            let _ = completion.send(true);
                            return Err(error);
                        }
                    }
                }
            }
        }
    }

    async fn connect(
        &self,
        ctx: &InboundCtx,
        engine: &Arc<PolicyEngine>,
        key: &InspectOriginKey,
        resolved_addresses: ResolvedAddresses,
    ) -> Result<Arc<OriginConnection>> {
        let permit = Arc::clone(&self.capacity)
            .acquire_owned()
            .await
            .context("MITM origin pool is closed")?;
        let stream = engine
            .dial_with_resolution(
                &key.policy,
                &key.host,
                key.port,
                resolved_addresses,
                Some(Arc::clone(&ctx.dns)),
                key.proxy_target.clone(),
            )
            .await?;
        let setup_timeout = engine.dial_options().timeout;
        let (sender, driver) =
            tokio::time::timeout(setup_timeout, Self::handshake(ctx, key, stream))
                .await
                .map_err(|_| {
                    anyhow::anyhow!(
                        "MITM origin {}:{} setup timed out after {setup_timeout:?}",
                        key.host,
                        key.port
                    )
                })??;
        Ok(Arc::new(OriginConnection {
            sender: Mutex::new(sender),
            driver,
            _permit: permit,
        }))
    }

    async fn handshake(
        ctx: &InboundCtx,
        key: &InspectOriginKey,
        stream: AnyStream,
    ) -> Result<(OriginSender, tokio::task::JoinHandle<()>)> {
        let (stream, negotiated) = crate::runtime::transport::tls::wrap_tls_stream_negotiated(
            stream,
            &key.host,
            Some(&key.host),
            key.skip_cert_verify,
            &["h2".into(), "http/1.1".into()],
        )
        .await?;
        let stream = ActivityStream::remote(stream, ctx.activity.clone());
        let (sender, driver) = if negotiated.as_deref() == Some(b"h2") {
            let (sender, connection) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
                    .await
                    .context("MITM origin HTTP/2 handshake")?;
            let driver = tokio::spawn(async move {
                if let Err(error) = connection.await {
                    tracing::debug!(%error, "MITM origin HTTP/2 connection ended");
                }
            });
            (OriginSender::Http2(sender), driver)
        } else {
            let (sender, connection) = hyper::client::conn::http1::Builder::new()
                .handshake(TokioIo::new(stream))
                .await
                .context("MITM origin HTTP/1.1 handshake")?;
            let driver = tokio::spawn(async move {
                if let Err(error) = connection.await {
                    tracing::debug!(%error, "MITM origin HTTP/1.1 connection ended");
                }
            });
            (OriginSender::Http1(sender), driver)
        };
        Ok((sender, driver))
    }

    async fn invalidate(&self, key: &InspectOriginKey, failed: &Arc<OriginConnection>) {
        let mut state = self.state.lock().await;
        if matches!(
            state.entries.get(key),
            Some(PoolEntry::Ready { connection, .. }) if Arc::ptr_eq(connection, failed)
        ) {
            state.entries.remove(key);
        }
    }
}

impl OriginSender {
    fn h2_handle(&self) -> Option<hyper::client::conn::http2::SendRequest<OriginRequestBody>> {
        match self {
            Self::Http1(_) => None,
            Self::Http2(sender) => Some(sender.clone()),
        }
    }

    async fn ready(&mut self) -> Result<()> {
        match self {
            Self::Http1(sender) => sender
                .ready()
                .await
                .map(|_| ())
                .context("MITM origin HTTP/1.1 connection is not ready"),
            Self::Http2(sender) => sender
                .ready()
                .await
                .map(|_| ())
                .context("MITM origin HTTP/2 connection is not ready"),
        }
    }

    fn start_request(
        &mut self,
        mut request: http::Request<OriginRequestBody>,
    ) -> Result<OriginResponseFuture> {
        match self {
            Self::Http1(sender) => {
                let authority = request
                    .uri()
                    .authority()
                    .context("MITM origin HTTP/1.1 request URI has no authority")?
                    .as_str()
                    .to_string();
                let path = request
                    .uri()
                    .path_and_query()
                    .map(|path| path.as_str())
                    .unwrap_or("/")
                    .parse()
                    .context("MITM origin HTTP/1.1 path is invalid")?;
                *request.uri_mut() = path;
                request.headers_mut().insert(
                    http::header::HOST,
                    http::HeaderValue::from_str(&authority)
                        .context("MITM origin HTTP/1.1 authority is invalid")?,
                );
                let response = sender.send_request(request);
                Ok(Box::pin(async move {
                    response.await.context("MITM origin HTTP/1.1 request")
                }))
            }
            Self::Http2(sender) => {
                let response = sender.send_request(request);
                Ok(Box::pin(async move {
                    response.await.context("MITM origin HTTP/2 request")
                }))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{ParseOptions, parse_str};
    use crate::runtime::dns::{DnsConfig, DnsResolver};
    use crate::runtime::general::GeneralSettings;
    use crate::runtime::geoip::GeoDb;
    use crate::runtime::http_capture::HttpCaptureStore;
    use crate::runtime::http_inspect::HttpInspectConfig;
    use crate::runtime::inbound::ConnectionActivity;
    use crate::runtime::inbound::http::{InspectResolvedAddressesKey, full_origin_body};
    use crate::runtime::policy::PolicyTable;
    use crate::runtime::process::ProcessMetadata;
    use crate::runtime::router::Router;
    use bytes::Bytes;
    use http_body_util::BodyExt;
    use std::path::PathBuf;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::Notify;

    fn test_pool_deps() -> (InboundCtx, Arc<PolicyEngine>) {
        let profile = parse_str("[Rule]\nFINAL,DIRECT\n", &ParseOptions::default()).unwrap();
        let general = Arc::new(GeneralSettings::from_profile(&profile));
        let dns = DnsResolver::new(DnsConfig::from_general(&profile, &general));
        let router = Arc::new(Router::from_profile(&profile, PathBuf::from(".")));
        let engine = PolicyEngine::new(PolicyTable::from_profile(&profile).unwrap());
        let ctx = InboundCtx {
            router,
            general,
            dns,
            geoip: GeoDb::empty(),
            proxy_auth: None,
            in_port: 0,
            activity: ConnectionActivity::channel().0,
            udp_session_idle_timeout: Duration::from_secs(30),
            http_inspect: Arc::new(HttpInspectConfig::default()),
            http_capture: Arc::new(HttpCaptureStore::new(std::env::temp_dir().join(format!(
                "spike-origin-pool-test-{:032x}",
                rand::random::<u128>()
            )))),
            process: ProcessMetadata::default(),
        };
        (ctx, engine)
    }

    fn test_key(host: &str) -> InspectOriginKey {
        InspectOriginKey {
            host: host.into(),
            port: 443,
            policy: "DIRECT".into(),
            resolved_addresses: InspectResolvedAddressesKey::Unresolved,
            proxy_target: None,
            tls: true,
            skip_cert_verify: true,
        }
    }

    #[tokio::test]
    async fn evicting_pool_entry_preserves_active_streaming_h2_and_h1_bodies() {
        let (ctx, engine) = test_pool_deps();

        // HTTP/2 streaming body survives pool eviction and pool drop.
        {
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let release = Arc::new(Notify::new());
            let server_release = Arc::clone(&release);
            let server = tokio::spawn(async move {
                let mut conn = h2::server::handshake(server_io).await.unwrap();
                let mut held = None;
                while let Some(Ok((_req, mut respond))) = conn.accept().await {
                    let mut send = respond
                        .send_response(http::Response::new(()), false)
                        .unwrap();
                    send.send_data(Bytes::from_static(b"mock-h2-part1-"), false)
                        .unwrap();
                    let release = Arc::clone(&server_release);
                    held = Some(tokio::spawn(async move {
                        release.notified().await;
                        send.send_data(Bytes::from_static(b"part2"), true).unwrap();
                    }));
                }
                if let Some(task) = held {
                    let _ = task.await;
                }
            });

            let (sender, connection) = hyper::client::conn::http2::handshake(
                TokioExecutor::new(),
                TokioIo::new(client_io),
            )
            .await
            .unwrap();
            let driver_done = Arc::new(Notify::new());
            let driver_done_tx = Arc::clone(&driver_done);
            let driver = tokio::spawn(async move {
                let _ = connection.await;
                driver_done_tx.notify_one();
            });

            let pool = MitmOriginPool::new();
            let permit = Arc::clone(&pool.capacity).acquire_owned().await.unwrap();
            let key = test_key("stream-h2.example.test");
            let origin_conn = Arc::new(OriginConnection {
                sender: Mutex::new(OriginSender::Http2(sender)),
                driver,
                _permit: permit,
            });
            pool.state.lock().await.entries.insert(
                key.clone(),
                PoolEntry::Ready {
                    connection: origin_conn,
                    last_used: 1,
                    used_at: Instant::now(),
                },
            );

            let request = http::Request::builder()
                .uri("https://stream-h2.example.test/events")
                .body(full_origin_body(Vec::new()))
                .unwrap();
            let response = tokio::time::timeout(
                Duration::from_secs(2),
                pool.send(
                    &ctx,
                    &engine,
                    key.clone(),
                    ResolvedAddresses::Unresolved,
                    request,
                ),
            )
            .await
            .unwrap()
            .unwrap();

            // Simulate idle eviction / LRU eviction / pool drop while body is still open.
            pool.state.lock().await.entries.remove(&key);
            drop(pool);
            tokio::task::yield_now().await;

            release.notify_one();
            let body = tokio::time::timeout(Duration::from_secs(2), response.into_body().collect())
                .await
                .expect("evicted H2 streaming body should finish")
                .unwrap()
                .to_bytes();
            assert_eq!(body.as_ref(), b"mock-h2-part1-part2");

            tokio::time::timeout(Duration::from_secs(2), driver_done.notified())
                .await
                .expect("H2 driver should exit naturally once body and sender drop");
            let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
        }

        // HTTP/1.1 streaming body also survives pool eviction.
        {
            let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
            let release = Arc::new(Notify::new());
            let server_release = Arc::clone(&release);
            let server = tokio::spawn(async move {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(server_io.read_u8().await.unwrap());
                }
                server_io
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\ne\r\nmock-h1-part1-\r\n",
                    )
                    .await
                    .unwrap();
                server_release.notified().await;
                server_io
                    .write_all(b"5\r\npart2\r\n0\r\n\r\n")
                    .await
                    .unwrap();
            });

            let (sender, connection) = hyper::client::conn::http1::Builder::new()
                .handshake(TokioIo::new(client_io))
                .await
                .unwrap();
            let driver_done = Arc::new(Notify::new());
            let driver_done_tx = Arc::clone(&driver_done);
            let driver = tokio::spawn(async move {
                let _ = connection.await;
                driver_done_tx.notify_one();
            });

            let pool = MitmOriginPool::new();
            let permit = Arc::clone(&pool.capacity).acquire_owned().await.unwrap();
            let key = test_key("stream-h1.example.test");
            let origin_conn = Arc::new(OriginConnection {
                sender: Mutex::new(OriginSender::Http1(sender)),
                driver,
                _permit: permit,
            });
            pool.state.lock().await.entries.insert(
                key.clone(),
                PoolEntry::Ready {
                    connection: origin_conn,
                    last_used: 1,
                    used_at: Instant::now(),
                },
            );

            let request = http::Request::builder()
                .uri("https://stream-h1.example.test/events")
                .body(full_origin_body(Vec::new()))
                .unwrap();
            let response = tokio::time::timeout(
                Duration::from_secs(2),
                pool.send(
                    &ctx,
                    &engine,
                    key.clone(),
                    ResolvedAddresses::Unresolved,
                    request,
                ),
            )
            .await
            .unwrap()
            .unwrap();

            pool.state.lock().await.entries.remove(&key);
            drop(pool);
            tokio::task::yield_now().await;

            release.notify_one();
            let body = tokio::time::timeout(Duration::from_secs(2), response.into_body().collect())
                .await
                .expect("evicted H1 streaming body should finish")
                .unwrap()
                .to_bytes();
            assert_eq!(body.as_ref(), b"mock-h1-part1-part2");

            tokio::time::timeout(Duration::from_secs(2), driver_done.notified())
                .await
                .expect("H1 driver should exit naturally once body and sender drop");
            let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
        }
    }

    #[tokio::test]
    async fn h2_stream_reset_keeps_healthy_pooled_connection_while_closed_connection_invalidates() {
        let (ctx, engine) = test_pool_deps();
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let release_stream = Arc::new(Notify::new());
        let server_release = Arc::clone(&release_stream);
        let drop_conn = Arc::new(Notify::new());
        let server_drop = Arc::clone(&drop_conn);

        let server = tokio::spawn(async move {
            let mut conn = h2::server::handshake(server_io).await.unwrap();
            let mut held_send = None;
            loop {
                tokio::select! {
                    _ = server_drop.notified() => break,
                    next = conn.accept() => {
                        let Some(Ok((req, mut respond))) = next else { break; };
                        match req.uri().path() {
                            "/stream" => {
                                let mut send = respond
                                    .send_response(http::Response::new(()), false)
                                    .unwrap();
                                send.send_data(Bytes::from_static(b"mock-live-"), false).unwrap();
                                let release = Arc::clone(&server_release);
                                held_send = Some(tokio::spawn(async move {
                                    release.notified().await;
                                    send.send_data(Bytes::from_static(b"done"), true).unwrap();
                                }));
                            }
                            "/reset" => {
                                respond.send_reset(h2::Reason::REFUSED_STREAM);
                            }
                            "/after" => {
                                let mut send = respond
                                    .send_response(http::Response::new(()), false)
                                    .unwrap();
                                send.send_data(Bytes::from_static(b"mock-reused"), true).unwrap();
                            }
                            _ => unreachable!(),
                        }
                    }
                }
            }
            if let Some(task) = held_send {
                let _ = task.await;
            }
        });

        let (sender, connection) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(client_io))
                .await
                .unwrap();
        let driver = tokio::spawn(async move {
            let _ = connection.await;
        });

        let pool = MitmOriginPool::new();
        let permit = Arc::clone(&pool.capacity).acquire_owned().await.unwrap();
        let key = test_key("h2-mux.example.test");
        let original = Arc::new(OriginConnection {
            sender: Mutex::new(OriginSender::Http2(sender)),
            driver,
            _permit: permit,
        });
        pool.state.lock().await.entries.insert(
            key.clone(),
            PoolEntry::Ready {
                connection: Arc::clone(&original),
                last_used: 1,
                used_at: Instant::now(),
            },
        );

        let build_req = |path: &str| {
            http::Request::builder()
                .uri(format!("https://h2-mux.example.test{path}"))
                .body(full_origin_body(Vec::new()))
                .unwrap()
        };

        let live_response = tokio::time::timeout(
            Duration::from_secs(2),
            pool.send(
                &ctx,
                &engine,
                key.clone(),
                ResolvedAddresses::Unresolved,
                build_req("/stream"),
            ),
        )
        .await
        .unwrap()
        .unwrap();

        let reset_err = tokio::time::timeout(
            Duration::from_secs(2),
            pool.send(
                &ctx,
                &engine,
                key.clone(),
                ResolvedAddresses::Unresolved,
                build_req("/reset"),
            ),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert!(format!("{reset_err:#}").contains("HTTP/2"), "{reset_err:#}");

        // The healthy H2 connection must remain pooled after a stream-level reset.
        {
            let state = pool.state.lock().await;
            match state.entries.get(&key) {
                Some(PoolEntry::Ready { connection, .. }) => {
                    assert!(Arc::ptr_eq(connection, &original));
                }
                _ => panic!("healthy HTTP/2 connection was evicted on stream-scoped error"),
            }
        }

        let after_response = tokio::time::timeout(
            Duration::from_secs(2),
            pool.send(
                &ctx,
                &engine,
                key.clone(),
                ResolvedAddresses::Unresolved,
                build_req("/after"),
            ),
        )
        .await
        .unwrap()
        .unwrap();
        let after_body =
            tokio::time::timeout(Duration::from_secs(2), after_response.into_body().collect())
                .await
                .unwrap()
                .unwrap()
                .to_bytes();
        assert_eq!(after_body.as_ref(), b"mock-reused");

        release_stream.notify_one();
        let live_body =
            tokio::time::timeout(Duration::from_secs(2), live_response.into_body().collect())
                .await
                .unwrap()
                .unwrap()
                .to_bytes();
        assert_eq!(live_body.as_ref(), b"mock-live-done");

        // Now close the server connection and confirm a closed H2 connection IS invalidated.
        drop_conn.notify_one();
        let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
        // Wait briefly for the client driver to observe EOF.
        tokio::time::timeout(Duration::from_secs(2), async {
            while !original.driver.is_finished() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        // Manually check that `invalidate` triggers when the connection is closed.
        let closed = original
            .sender
            .lock()
            .await
            .h2_handle()
            .unwrap()
            .is_closed();
        assert!(closed || original.driver.is_finished());
        pool.invalidate(&key, &original).await;
        assert!(!pool.state.lock().await.entries.contains_key(&key));
    }
}
