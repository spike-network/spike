use super::{AbortOnDrop, InspectOriginKey, OriginRequestBody};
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
    driver: AbortOnDrop,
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
            let response =
                sender.start_request(request.take().expect("origin request is sent once"))?;
            drop(sender);
            let response = response.await;
            if response.is_err() {
                self.invalidate(&key, &connection).await;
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
                        !connection.driver.0.is_finished()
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
    ) -> Result<(OriginSender, AbortOnDrop)> {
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
            let driver = AbortOnDrop(tokio::spawn(async move {
                if let Err(error) = connection.await {
                    tracing::debug!(%error, "MITM origin HTTP/2 connection ended");
                }
            }));
            (OriginSender::Http2(sender), driver)
        } else {
            let (sender, connection) = hyper::client::conn::http1::Builder::new()
                .handshake(TokioIo::new(stream))
                .await
                .context("MITM origin HTTP/1.1 handshake")?;
            let driver = AbortOnDrop(tokio::spawn(async move {
                if let Err(error) = connection.await {
                    tracing::debug!(%error, "MITM origin HTTP/1.1 connection ended");
                }
            }));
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
