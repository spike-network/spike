//! Shared HTTP/3 CONNECT transport and pooled QUIC/H3 sessions.
//!
//! TrustTunnel and MASQUE both need a long-lived HTTP/3 control connection
//! with independent request streams. This module owns QUIC/TLS setup, the H3
//! driver lifecycle, bounded session reuse, and a byte-stream adapter for an
//! accepted CONNECT response body.

use crate::runtime::outbound::port_hopping::PortHoppingConfig;
use crate::runtime::outbound::proxy_headers::{self, ProxyHeader};
use crate::runtime::outbound::quic_session::SessionCache;
use crate::runtime::stream::AnyStream;
use anyhow::{Context, Result};
use base64::Engine as _;
use bytes::{Buf, Bytes};
use http::Request;
use quinn::crypto::rustls::QuicClientConfig;
use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Mutex as AsyncMutex, OwnedSemaphorePermit, Semaphore, mpsc, oneshot};
use tokio_util::sync::PollSender;
use tracing::debug;

type H3Sender = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;
type H3RequestStream = h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;
type H3SendStream = h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>;
type H3RecvStream = h3::client::RequestStream<h3_quinn::RecvStream, Bytes>;

const MAX_CACHED_SESSIONS: usize = 128;
const STREAM_CHANNEL_CAPACITY: usize = 32;
const MAX_STREAM_WRITE_CHUNK: usize = 64 * 1024;
const SESSION_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(10);
const SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, thiserror::Error)]
#[error("HTTP/3 CONNECT failed: {0}")]
struct ConnectStatusError(http::StatusCode);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct H3ConnectConfig {
    pub server: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    pub sni: Option<String>,
    pub skip_cert_verify: bool,
    pub server_cert_fingerprint_sha256: Option<[u8; 32]>,
    pub client_identity: Option<Arc<crate::runtime::outbound::trojan::TlsClientIdentity>>,
    pub server_cert_verify_name: Option<String>,
    pub headers: Option<String>,
    pub max_streams: usize,
    pub alpn: Vec<String>,
    pub port_hopping: Option<PortHoppingConfig>,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct H3SessionKey {
    scope: String,
    config: H3ConnectConfig,
    ipv6: bool,
}

pub(crate) struct H3Session {
    sender: H3Sender,
    connection: quinn::Connection,
    _endpoint: quinn::Endpoint,
    driver: tokio::task::JoinHandle<()>,
    dead: Arc<AtomicBool>,
    streams: Arc<Semaphore>,
    headers: Vec<ProxyHeader>,
    authorization: Option<http::HeaderValue>,
}

impl Drop for H3Session {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

#[derive(Default)]
struct H3SessionPool {
    sessions: AsyncMutex<VecDeque<Arc<H3Session>>>,
    creation: AsyncMutex<()>,
}

static SESSION_CACHE: OnceLock<SessionCache<H3SessionKey, H3SessionPool>> = OnceLock::new();

fn session_cache() -> &'static SessionCache<H3SessionKey, H3SessionPool> {
    SESSION_CACHE.get_or_init(|| SessionCache::new(MAX_CACHED_SESSIONS))
}

pub(crate) fn clear_session_scopes(prefix: &str) {
    session_cache().retain(|key| !key.scope.starts_with(prefix));
}

pub(crate) fn tcp_connect_request(
    target_host: &str,
    target_port: u16,
    user_agent: Option<&str>,
) -> Result<Request<()>> {
    let host = target_host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(target_host);
    let authority = if host.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{host}]:{target_port}")
    } else {
        format!("{host}:{target_port}")
    };
    let mut request = Request::builder()
        .method(http::Method::CONNECT)
        .uri(format!("https://{authority}/"));
    if let Some(user_agent) = user_agent {
        request = request.header(http::header::USER_AGENT, user_agent);
    }
    request.body(()).context("build HTTP/3 CONNECT request")
}

pub(crate) async fn open_stream(
    config: &H3ConnectConfig,
    scope: &str,
    request: Request<()>,
    opts: crate::runtime::outbound::DialOptions,
) -> Result<AnyStream> {
    let key = H3SessionKey {
        scope: scope.to_string(),
        config: config.clone(),
        ipv6: opts.ipv6,
    };
    let (_, pool) = session_cache()
        .get_or_try_init(key, || async {
            Ok::<_, anyhow::Error>(Arc::new(H3SessionPool::default()))
        })
        .await?;
    pool.open_stream(config, request, opts)
        .await
        .map(AnyStream::new)
}

impl H3SessionPool {
    async fn open_stream(
        &self,
        config: &H3ConnectConfig,
        request: Request<()>,
        opts: crate::runtime::outbound::DialOptions,
    ) -> Result<H3ConnectStream> {
        let retry_request = clone_request(&request)?;
        let (session, permit) = self.reserve_or_connect(config, opts).await?;
        match session.open_stream(request, permit).await {
            Ok(stream) => Ok(stream),
            Err(error) if error.downcast_ref::<ConnectStatusError>().is_some() => {
                if !session.alive() {
                    self.remove(&session).await;
                }
                Err(error)
            }
            Err(error) if !session.alive() => {
                self.remove(&session).await;
                let (replacement, permit) = self.reserve_or_connect(config, opts).await?;
                replacement
                    .open_stream(retry_request, permit)
                    .await
                    .with_context(|| format!("HTTP/3 replacement after: {error:#}"))
            }
            Err(error) => Err(error),
        }
    }

    async fn reserve_or_connect(
        &self,
        config: &H3ConnectConfig,
        opts: crate::runtime::outbound::DialOptions,
    ) -> Result<(Arc<H3Session>, OwnedSemaphorePermit)> {
        if let Some(reservation) = self.reserve_existing().await {
            return Ok(reservation);
        }

        let _creation = self.creation.lock().await;
        if let Some(reservation) = self.reserve_existing().await {
            return Ok(reservation);
        }

        let session = Arc::new(H3Session::connect(config, opts).await?);
        let permit = Arc::clone(&session.streams)
            .try_acquire_owned()
            .context("reserve new HTTP/3 stream capacity")?;
        self.sessions.lock().await.push_back(Arc::clone(&session));
        Ok((session, permit))
    }

    async fn reserve_existing(&self) -> Option<(Arc<H3Session>, OwnedSemaphorePermit)> {
        let mut sessions = self.sessions.lock().await;
        let count = sessions.len();
        for _ in 0..count {
            let session = sessions.pop_front()?;
            if !session.alive() {
                continue;
            }
            let permit = Arc::clone(&session.streams).try_acquire_owned().ok();
            let selected = Arc::clone(&session);
            sessions.push_back(session);
            if let Some(permit) = permit {
                return Some((selected, permit));
            }
        }
        None
    }

    async fn remove(&self, target: &Arc<H3Session>) {
        self.sessions
            .lock()
            .await
            .retain(|session| !Arc::ptr_eq(session, target));
    }
}

fn clone_request(request: &Request<()>) -> Result<Request<()>> {
    let mut clone = Request::builder()
        .method(request.method())
        .version(request.version())
        .uri(request.uri())
        .body(())
        .context("clone HTTP/3 request")?;
    *clone.headers_mut() = request.headers().clone();
    if let Some(protocol) = request.extensions().get::<h3::ext::Protocol>().copied() {
        clone.extensions_mut().insert(protocol);
    }
    Ok(clone)
}

impl H3Session {
    async fn connect(
        config: &H3ConnectConfig,
        opts: crate::runtime::outbound::DialOptions,
    ) -> Result<Self> {
        let hopping = config
            .port_hopping
            .as_ref()
            .map(PortHoppingConfig::schedule);
        let port = hopping
            .as_ref()
            .map(|schedule| schedule.current_port())
            .unwrap_or(config.port);
        let peer = resolve_addr(&config.server, port, opts).await?;
        let (server_name, disable_sni) =
            crate::runtime::outbound::trojan::resolve_sni(&config.server, config.sni.as_deref());
        let mut endpoint = make_endpoint(peer, hopping)?;
        endpoint.set_default_client_config(make_client_config(config, disable_sni)?);
        let connection = endpoint
            .connect(peer, server_name)
            .with_context(|| format!("set up HTTP/3 connection to {peer}"))?
            .await
            .with_context(|| format!("HTTP/3 QUIC handshake with {server_name} at {peer}"))?;

        let mut builder = h3::client::builder();
        builder.enable_extended_connect(true).enable_datagram(true);
        let (mut driver, sender) = builder
            .build(h3_quinn::Connection::new(connection.clone()))
            .await
            .context("initialize HTTP/3 client")?;
        let dead = Arc::new(AtomicBool::new(false));
        let driver_dead = Arc::clone(&dead);
        let driver = tokio::spawn(async move {
            let error = std::future::poll_fn(|context| driver.poll_close(context)).await;
            driver_dead.store(true, Ordering::Release);
            debug!(%error, "HTTP/3 CONNECT driver stopped");
        });
        Ok(Self {
            sender,
            connection,
            _endpoint: endpoint,
            driver,
            dead,
            streams: Arc::new(Semaphore::new(if config.max_streams == 0 {
                Semaphore::MAX_PERMITS
            } else {
                config.max_streams
            })),
            headers: proxy_headers::parse_and_expand(config.headers.as_deref())?,
            authorization: config.username.as_deref().map(|username| {
                let credentials =
                    format!("{username}:{}", config.password.as_deref().unwrap_or(""));
                let encoded = base64::engine::general_purpose::STANDARD.encode(credentials);
                http::HeaderValue::from_str(&format!("Basic {encoded}"))
                    .expect("base64 credentials always form a valid header")
            }),
        })
    }

    fn alive(&self) -> bool {
        !self.dead.load(Ordering::Acquire) && self.connection.close_reason().is_none()
    }

    async fn open_stream(
        self: &Arc<Self>,
        mut request: Request<()>,
        permit: OwnedSemaphorePermit,
    ) -> Result<H3ConnectStream> {
        if let Some(authorization) = &self.authorization {
            request
                .headers_mut()
                .insert(http::header::PROXY_AUTHORIZATION, authorization.clone());
        }
        for header in &self.headers {
            let name = http::header::HeaderName::from_bytes(header.name.as_bytes())
                .context("invalid configured HTTP/3 header name")?;
            let value = http::header::HeaderValue::from_str(&header.value)
                .context("invalid configured HTTP/3 header value")?;
            request.headers_mut().insert(name, value);
        }
        let mut sender = self.sender.clone();
        let mut request_stream = sender
            .send_request(request)
            .await
            .context("send HTTP/3 CONNECT request")?;
        let response = request_stream
            .recv_response()
            .await
            .context("receive HTTP/3 CONNECT response")?;
        if response.status() == http::StatusCode::PROXY_AUTHENTICATION_REQUIRED {
            self.dead.store(true, Ordering::Release);
            self.connection.close(
                quinn::VarInt::from_u32(0x10c),
                b"proxy authentication rejected",
            );
        }
        if !response.status().is_success() {
            return Err(ConnectStatusError(response.status()).into());
        }
        Ok(H3ConnectStream::new(
            request_stream,
            permit,
            Arc::clone(self),
        ))
    }
}

fn make_endpoint(
    peer: SocketAddr,
    hopping: Option<crate::runtime::outbound::port_hopping::PortHoppingSchedule>,
) -> Result<quinn::Endpoint> {
    let runtime = quinn::default_runtime().context("no async runtime for HTTP/3")?;
    let bind = if peer.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = std::net::UdpSocket::bind(bind).context("bind UDP socket for HTTP/3")?;
    socket.set_nonblocking(true)?;
    let socket = runtime
        .wrap_udp_socket(socket)
        .context("wrap HTTP/3 UDP socket")?;
    let socket =
        crate::runtime::outbound::port_hopping::PortHoppingUdp::wrap(socket, peer, hopping);
    quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        socket,
        runtime,
    )
    .context("create HTTP/3 endpoint")
}

fn make_client_config(config: &H3ConnectConfig, disable_sni: bool) -> Result<quinn::ClientConfig> {
    let alpn = if config.alpn.is_empty() {
        vec![b"h3".to_vec()]
    } else {
        config
            .alpn
            .iter()
            .map(|protocol| protocol.as_bytes().to_vec())
            .collect()
    };
    let tls = crate::runtime::outbound::trojan::cached_tls_config_alpn_with_identity(
        config.skip_cert_verify,
        config.server_cert_fingerprint_sha256,
        &alpn,
        config.server_cert_verify_name.as_deref(),
        disable_sni,
        config.client_identity.as_deref(),
    )?;
    let quic_tls = QuicClientConfig::try_from((*tls).clone())
        .map_err(|error| anyhow::anyhow!("HTTP/3 TLS config: {error}"))?;
    let mut client = quinn::ClientConfig::new(Arc::new(quic_tls));
    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(SESSION_KEEP_ALIVE_INTERVAL));
    transport.max_idle_timeout(Some(
        SESSION_IDLE_TIMEOUT
            .try_into()
            .context("HTTP/3 session idle timeout is out of range")?,
    ));
    client.transport_config(Arc::new(transport));
    Ok(client)
}

async fn resolve_addr(
    host: &str,
    port: u16,
    opts: crate::runtime::outbound::DialOptions,
) -> Result<SocketAddr> {
    let addresses = crate::runtime::outbound::resolve_addresses(host, port, opts).await?;
    addresses
        .into_iter()
        .next()
        .with_context(|| format!("no address for {host}:{port}"))
}

enum WriteMessage {
    Data(Bytes),
    Flush(oneshot::Sender<Result<(), String>>),
    Finish(oneshot::Sender<Result<(), String>>),
}

pub(crate) struct H3ConnectStream {
    writer: PollSender<WriteMessage>,
    reader: mpsc::Receiver<Result<Bytes, String>>,
    read_buffer: Bytes,
    write_task: tokio::task::JoinHandle<()>,
    read_task: tokio::task::JoinHandle<()>,
    flush_ack: Option<oneshot::Receiver<Result<(), String>>>,
    shutdown_ack: Option<oneshot::Receiver<Result<(), String>>>,
    shutdown_complete: bool,
    _permit: OwnedSemaphorePermit,
    _session: Arc<H3Session>,
}

impl H3ConnectStream {
    fn new(stream: H3RequestStream, permit: OwnedSemaphorePermit, session: Arc<H3Session>) -> Self {
        let (mut send, mut recv): (H3SendStream, H3RecvStream) = stream.split();
        let (write_tx, mut write_rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);
        let write_task = tokio::spawn(async move {
            while let Some(message) = write_rx.recv().await {
                match message {
                    WriteMessage::Data(data) => {
                        if send.send_data(data).await.is_err() {
                            return;
                        }
                    }
                    WriteMessage::Flush(acknowledge) => {
                        let _ = acknowledge.send(Ok(()));
                    }
                    WriteMessage::Finish(acknowledge) => {
                        let result = send.finish().await.map_err(|error| error.to_string());
                        let _ = acknowledge.send(result);
                        return;
                    }
                }
            }
            let _ = send.finish().await;
        });
        let (read_tx, read_rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);
        let read_task = tokio::spawn(async move {
            loop {
                match recv.recv_data().await {
                    Ok(Some(mut data)) => {
                        while data.has_remaining() {
                            let chunk = Bytes::copy_from_slice(data.chunk());
                            let length = chunk.len();
                            data.advance(length);
                            if read_tx.send(Ok(chunk)).await.is_err() {
                                return;
                            }
                        }
                    }
                    Ok(None) => return,
                    Err(error) => {
                        let _ = read_tx.send(Err(error.to_string())).await;
                        return;
                    }
                }
            }
        });
        Self {
            writer: PollSender::new(write_tx),
            reader: read_rx,
            read_buffer: Bytes::new(),
            write_task,
            read_task,
            flush_ack: None,
            shutdown_ack: None,
            shutdown_complete: false,
            _permit: permit,
            _session: session,
        }
    }
}

fn poll_write_ack(
    acknowledge: &mut Option<oneshot::Receiver<Result<(), String>>>,
    cx: &mut TaskContext<'_>,
) -> Poll<io::Result<()>> {
    let Some(receiver) = acknowledge.as_mut() else {
        return Poll::Ready(Ok(()));
    };
    match Pin::new(receiver).poll(cx) {
        Poll::Ready(Ok(Ok(()))) => {
            *acknowledge = None;
            Poll::Ready(Ok(()))
        }
        Poll::Ready(Ok(Err(error))) => {
            *acknowledge = None;
            Poll::Ready(Err(io::Error::other(error)))
        }
        Poll::Ready(Err(_)) => {
            *acknowledge = None;
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "HTTP/3 CONNECT writer stopped",
            )))
        }
        Poll::Pending => Poll::Pending,
    }
}

impl Drop for H3ConnectStream {
    fn drop(&mut self) {
        self.write_task.abort();
        self.read_task.abort();
    }
}

impl AsyncRead for H3ConnectStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.read_buffer.is_empty() {
                let length = buffer.remaining().min(self.read_buffer.len());
                buffer.put_slice(&self.read_buffer.split_to(length));
                return Poll::Ready(Ok(()));
            }
            match self.reader.poll_recv(cx) {
                Poll::Ready(Some(Ok(data))) => self.read_buffer = data,
                Poll::Ready(Some(Err(error))) => {
                    return Poll::Ready(Err(io::Error::other(error)));
                }
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for H3ConnectStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buffer.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.shutdown_ack.is_some() || self.shutdown_complete {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "HTTP/3 CONNECT stream is shut down",
            )));
        }
        let length = buffer.len().min(MAX_STREAM_WRITE_CHUNK);
        match self.writer.poll_reserve(cx) {
            Poll::Ready(Ok(())) => {
                match self
                    .writer
                    .send_item(WriteMessage::Data(Bytes::copy_from_slice(
                        &buffer[..length],
                    ))) {
                    Ok(()) => Poll::Ready(Ok(length)),
                    Err(_) => Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "HTTP/3 CONNECT writer stopped",
                    ))),
                }
            }
            Poll::Ready(Err(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "HTTP/3 CONNECT writer stopped",
            ))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        if self.shutdown_complete {
            return Poll::Ready(Ok(()));
        }
        if self.shutdown_ack.is_some() {
            let result = poll_write_ack(&mut self.shutdown_ack, cx);
            if matches!(&result, Poll::Ready(Ok(()))) {
                self.shutdown_complete = true;
            }
            return result;
        }
        loop {
            if self.flush_ack.is_some() {
                return poll_write_ack(&mut self.flush_ack, cx);
            }
            match self.writer.poll_reserve(cx) {
                Poll::Ready(Ok(())) => {
                    let (send, receive) = oneshot::channel();
                    if self.writer.send_item(WriteMessage::Flush(send)).is_err() {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "HTTP/3 CONNECT writer stopped",
                        )));
                    }
                    self.flush_ack = Some(receive);
                }
                Poll::Ready(Err(_)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "HTTP/3 CONNECT writer stopped",
                    )));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        if self.shutdown_complete {
            return Poll::Ready(Ok(()));
        }
        if self.shutdown_ack.is_some() {
            let result = poll_write_ack(&mut self.shutdown_ack, cx);
            if matches!(&result, Poll::Ready(Ok(()))) {
                self.shutdown_complete = true;
            }
            return result;
        }
        match self.writer.poll_reserve(cx) {
            Poll::Ready(Ok(())) => {
                let (send, receive) = oneshot::channel();
                if self.writer.send_item(WriteMessage::Finish(send)).is_err() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "HTTP/3 CONNECT writer stopped",
                    )));
                }
                self.shutdown_ack = Some(receive);
                self.writer.close();
                self.poll_shutdown(cx)
            }
            Poll::Ready(Err(_)) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "HTTP/3 CONNECT writer stopped",
            ))),
            Poll::Pending => Poll::Pending,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::{Method, Response, StatusCode};
    use quinn::crypto::rustls::QuicServerConfig;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn test_endpoint() -> quinn::Endpoint {
        let certified =
            rcgen::generate_simple_self_signed(vec!["proxy.example.test".into()]).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![certified.cert.der().clone()],
                rustls_pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der())
                    .into(),
            )
            .unwrap();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let server =
            quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls).unwrap()));
        quinn::Endpoint::server(server, "127.0.0.1:0".parse().unwrap()).unwrap()
    }

    #[tokio::test]
    async fn reuses_one_h3_session_and_relays_connect_streams() {
        tokio::time::timeout(Duration::from_secs(8), async {
            let endpoint = test_endpoint();
            let address = endpoint.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let incoming = endpoint.accept().await.expect("client did not connect");
                let connection = incoming.await.expect("QUIC handshake failed");
                let connection_guard = connection.clone();
                let mut h3 = h3::server::Connection::new(h3_quinn::Connection::new(connection))
                    .await
                    .unwrap();
                for expected in [b"first".as_slice(), b"second".as_slice()] {
                    let resolver = h3.accept().await.unwrap().expect("missing CONNECT request");
                    let (request, mut stream) = resolver.resolve_request().await.unwrap();
                    assert_eq!(request.method(), Method::CONNECT);
                    assert_eq!(
                        request.uri().authority().unwrap(),
                        "target.example.test:443"
                    );
                    assert_eq!(
                        request.headers()[http::header::USER_AGENT],
                        "spike trust-tunnel"
                    );
                    assert_eq!(request.headers()["x-spike-test"], "reusable");
                    assert_eq!(
                        request.headers()[http::header::PROXY_AUTHORIZATION],
                        "Basic bW9jay11c2VyOm1vY2stcGFzcw=="
                    );
                    stream
                        .send_response(Response::builder().status(StatusCode::OK).body(()).unwrap())
                        .await
                        .unwrap();
                    let mut received = Vec::new();
                    while let Some(mut data) = stream.recv_data().await.unwrap() {
                        while data.has_remaining() {
                            let chunk = data.chunk();
                            received.extend_from_slice(chunk);
                            let length = chunk.len();
                            data.advance(length);
                        }
                    }
                    assert_eq!(received, expected);
                    stream.send_data(Bytes::from(received)).await.unwrap();
                    stream.finish().await.unwrap();
                }
                (endpoint, connection_guard, h3)
            });

            let config = H3ConnectConfig {
                server: "127.0.0.1".into(),
                port: address.port(),
                username: Some("mock-user".into()),
                password: Some("mock-pass".into()),
                sni: Some("proxy.example.test".into()),
                skip_cert_verify: true,
                server_cert_fingerprint_sha256: None,
                client_identity: None,
                server_cert_verify_name: None,
                headers: Some("X-Spike-Test: reusable".into()),
                max_streams: 2,
                alpn: Vec::new(),
                port_hopping: None,
            };
            for payload in [b"first".as_slice(), b"second".as_slice()] {
                let request =
                    tcp_connect_request("target.example.test", 443, Some("spike trust-tunnel"))
                        .unwrap();
                let mut stream = open_stream(
                    &config,
                    "h3-connect-test",
                    request,
                    crate::runtime::outbound::DialOptions::default(),
                )
                .await
                .unwrap();
                stream.write_all(payload).await.unwrap();
                stream.flush().await.unwrap();
                stream.shutdown().await.unwrap();
                let mut echoed = Vec::new();
                stream.read_to_end(&mut echoed).await.unwrap();
                assert_eq!(echoed, payload);
            }
            server.await.unwrap();
        })
        .await
        .expect("HTTP/3 CONNECT reuse test timed out");
    }

    #[test]
    fn connect_request_brackets_ipv6_authority() {
        let request = tcp_connect_request("[2001:db8::1]", 443, None).unwrap();
        assert_eq!(request.uri().authority().unwrap(), "[2001:db8::1]:443");
    }
}
