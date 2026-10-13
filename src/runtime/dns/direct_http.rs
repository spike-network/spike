//! Direct DoH HTTP semantics over the resolver's owned physical TCP sockets.

use super::*;
use hyper::Uri;
use hyper_util::client::legacy::{
    Client,
    connect::{Connected, Connection},
};
use std::future::Future;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use tokio::io::ReadBuf;
use tower::{Service, ServiceExt};
use tower_http::decompression::Decompression;
use tower_http::follow_redirect::{
    FollowRedirect,
    policy::{Action, Attempt, Policy},
};

pub(super) struct DirectDohClient {
    request_factory: reqwest::Client,
    transport: Client<DirectConnector, Full<Bytes>>,
}

impl DirectDohClient {
    pub(super) fn new(resolver: Weak<DnsResolver>, skip_cert_verify: bool) -> Self {
        let transport = Client::builder(RequestExecutor)
            .pool_max_idle_per_host(4)
            .pool_idle_timeout(Duration::from_secs(90))
            .build(DirectConnector(resolver));
        Self {
            request_factory: dns_http_client(skip_cert_verify, None),
            transport,
        }
    }

    pub(super) async fn exchange(&self, url: &str, query: &[u8]) -> Result<Vec<u8>> {
        let exchange = async {
            // Reuse request construction (including percent-decoded URL auth),
            // but never let reqwest create the connection.
            let mut request = self
                .request_factory
                .post(url)
                .header(hyper::header::CONTENT_TYPE, "application/dns-message")
                .header(hyper::header::ACCEPT, "application/dns-message")
                .body(query.to_vec())
                .build()
                .context("build direct DoH request")?;
            request.url_mut().set_fragment(None);
            let request: Request<reqwest::Body> =
                request.try_into().context("convert direct DoH request")?;
            let request = request.map(|_| Full::new(Bytes::copy_from_slice(query)));
            let service = self.transport.clone().map_err(anyhow::Error::new);
            let service = FollowRedirect::with_policy(service, RedirectPolicy::default());
            let service = Decompression::new(service).gzip(true);
            let response = service.oneshot(request).await?;
            parse_doh_body(response).await
        };
        tokio::time::timeout(QUERY_TIMEOUT, exchange)
            .await
            .context("direct DoH exchange timed out")?
    }
}

#[derive(Clone)]
struct DirectConnector(Weak<DnsResolver>);

impl Service<Uri> for DirectConnector {
    type Response = TokioIo<HttpConnection>;
    type Error = anyhow::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response>> + Send>>;

    fn poll_ready(&mut self, _: &mut TaskContext<'_>) -> Poll<Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let resolver = self.0.clone();
        Box::pin(async move {
            let resolver = resolver.upgrade().context("direct DoH resolver retired")?;
            let traffic = resolver.physical_traffic_context();
            traffic
                .scope(async {
                    let scheme = uri.scheme_str().context("DoH URI has no scheme")?;
                    anyhow::ensure!(
                        matches!(scheme, "http" | "https"),
                        "unsupported DoH URI scheme"
                    );
                    let host = uri
                        .host()
                        .context("DoH URI has no host")?
                        .trim_start_matches('[')
                        .trim_end_matches(']');
                    let port = uri
                        .port_u16()
                        .unwrap_or(if scheme == "https" { 443 } else { 80 });
                    let candidates = if resolver.cfg.diagnostic_interface.is_some() {
                        let resolved = resolver.bootstrap_endpoint_addresses(host, port).await;
                        resolved
                            .addresses()
                            .filter(|addresses| !addresses.is_empty())
                            .context("DoH endpoint has no addresses on the requested interface")?
                            .iter()
                            .map(|address| SocketAddr::new(*address, port))
                            .collect()
                    } else {
                        // The previous direct client used OS resolution, not Host
                        // mappings or the active encrypted-DNS/policy graph.
                        tokio::net::lookup_host((host, port))
                            .await
                            .context("resolve direct DoH endpoint")?
                            .collect()
                    };
                    let options = resolver.capture_direct_options(host)?;
                    let socket =
                        spike_transport::connect_candidates(host, port, candidates, options)
                            .await?;
                    let stream = AnyStream::new(
                        spike_transport::TcpTrafficContext::capture().meter_connection(socket),
                    );
                    let (stream, protocol) = if scheme == "https" {
                        wrap_doh_tls(stream, host, resolver.cfg.skip_cert_verify).await?
                    } else {
                        (stream, DohHttpProtocol::Http1)
                    };
                    Ok(TokioIo::new(HttpConnection {
                        stream,
                        http2: protocol == DohHttpProtocol::Http2,
                    }))
                })
                .await
        })
    }
}

// A pooled client outlives the request scope. Capture worker admission when
// each connection driver is spawned, not when the idle client is constructed.
#[derive(Clone, Copy)]
struct RequestExecutor;

impl<F> hyper::rt::Executor<F> for RequestExecutor
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    fn execute(&self, future: F) {
        ConnectorExecutor::new().execute(future);
    }
}

struct HttpConnection {
    stream: AnyStream,
    http2: bool,
}

impl Connection for HttpConnection {
    fn connected(&self) -> Connected {
        if self.http2 {
            Connected::new().negotiated_h2()
        } else {
            Connected::new()
        }
    }
}

impl AsyncRead for HttpConnection {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_read(cx, buffer)
    }
}

impl AsyncWrite for HttpConnection {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buffer: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_write(cx, buffer)
    }
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buffers: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_write_vectored(cx, buffers)
    }
    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}

#[derive(Clone)]
struct RedirectPolicy {
    remaining: usize,
    previous: Option<reqwest::Url>,
}

impl Default for RedirectPolicy {
    fn default() -> Self {
        Self {
            remaining: 10,
            previous: None,
        }
    }
}

impl Policy<Full<Bytes>, anyhow::Error> for RedirectPolicy {
    fn redirect(&mut self, attempt: &Attempt<'_>) -> Result<Action> {
        anyhow::ensure!(self.remaining > 0, "DoH redirect limit exceeded");
        let next = reqwest::Url::parse(&attempt.location().to_string())?;
        anyhow::ensure!(
            matches!(next.scheme(), "http" | "https"),
            "unsupported DoH redirect scheme"
        );
        self.remaining -= 1;
        self.previous = Some(reqwest::Url::parse(&attempt.previous().to_string())?);
        Ok(Action::Follow)
    }

    fn on_request(&mut self, request: &mut Request<Full<Bytes>>) {
        let Some(previous) = &self.previous else {
            return;
        };
        let Ok(next) = reqwest::Url::parse(&request.uri().to_string()) else {
            return;
        };
        if previous.origin() != next.origin() {
            for header in [
                "authorization",
                "cookie",
                "cookie2",
                "proxy-authorization",
                "www-authenticate",
            ] {
                request.headers_mut().remove(header);
            }
        }
        if previous.scheme() == "https" && next.scheme() == "http" {
            return;
        }
        let mut referer = previous.clone();
        let _ = referer.set_username("");
        let _ = referer.set_password(None);
        referer.set_fragment(None);
        if let Ok(value) = hyper::header::HeaderValue::from_str(referer.as_str()) {
            request.headers_mut().insert(hyper::header::REFERER, value);
        }
    }

    fn clone_body(&self, body: &Full<Bytes>) -> Option<Full<Bytes>> {
        Some(body.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::Response;
    use std::convert::Infallible;
    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

    fn response(query: &[u8]) -> Vec<u8> {
        super::super::tests::a_response_with_ttl(query, Ipv4Addr::new(203, 0, 113, 53), 60)
    }

    fn resolver(url: String) -> Arc<DnsResolver> {
        DnsResolver::new(DnsConfig {
            read_etc_hosts: false,
            encrypted: vec![EncryptedUpstream::Doh { url }],
            encrypted_configured: true,
            ..Default::default()
        })
    }

    #[tokio::test]
    async fn direct_http_idle_workers_retire_with_the_request_scope() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let service =
                hyper::service::service_fn(|request: Request<hyper::body::Incoming>| async move {
                    let query = request.into_body().collect().await.unwrap().to_bytes();
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(response(&query)))))
                });
            hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await
                .unwrap();
        });
        let client = resolver(format!("http://{address}/dns-query"));
        let context = ConnectorDnsContext::new(None);
        let unrelated = crate::runtime::stats::RuntimeMetrics::new();
        let query = super::super::build_query("answer.example.test", 1).unwrap();
        unrelated
            .outbound_traffic_context()
            .scope(context.scope(client.exchange_validated(&client.cfg.encrypted[0], &query, 1)))
            .await
            .unwrap();
        context
            .tasks
            .close_and_wait(Duration::from_secs(1))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), server)
            .await
            .unwrap()
            .unwrap();
        // Keeping the resolver alive must not keep this scoped socket alive.
        assert_eq!(Arc::strong_count(&client), 1);
        assert_eq!(unrelated.interface_traffic_snapshot(), Default::default());
    }

    #[tokio::test]
    async fn direct_http_network_invalidation_retires_the_pool_and_reconnects() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (stream, _) = listener.accept().await.unwrap();
                let service = hyper::service::service_fn(
                    |request: Request<hyper::body::Incoming>| async move {
                        let query = request.into_body().collect().await.unwrap().to_bytes();
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(response(&query)))))
                    },
                );
                hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await
                    .unwrap();
            }
        });
        tokio::time::timeout(Duration::from_secs(3), async {
            let client = resolver(format!("http://{address}/dns-query"));
            let query = super::super::build_query("answer.example.test", 1).unwrap();
            for index in 0..2 {
                let answer = client
                    .exchange_validated(&client.cfg.encrypted[0], &query, 1)
                    .await
                    .unwrap();
                assert_eq!(answer.ips, vec![IpAddr::from([203, 0, 113, 53])]);
                if index == 0 {
                    client.invalidate_network_state().await;
                }
            }
            drop(client);
            server.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn direct_http_rejects_untrusted_tls_without_the_explicit_skip_option() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let certified =
            rcgen::generate_simple_self_signed(vec!["doh.example.test".into()]).unwrap();
        let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![certified.cert.der().clone()],
            rustls_pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der())
                .into(),
        )
        .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            assert!(acceptor.accept(stream).await.is_err());
        });
        let client = resolver(format!("https://{address}/dns-query"));
        let query = super::super::build_query("answer.example.test", 1).unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            assert!(
                client
                    .exchange_validated(&client.cfg.encrypted[0], &query, 1)
                    .await
                    .is_err()
            );
            server.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn direct_http_tls_http2_is_reused_and_multiplexed() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let certified =
            rcgen::generate_simple_self_signed(vec!["doh.example.test".into()]).unwrap();
        let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![certified.cert.der().clone()],
            rustls_pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der())
                .into(),
        )
        .unwrap();
        tls.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
        let requests = Arc::new(AtomicUsize::new(0));
        let seen = requests.clone();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let stream = acceptor.accept(stream).await.unwrap();
            let service =
                hyper::service::service_fn(move |request: Request<hyper::body::Incoming>| {
                    let seen = seen.clone();
                    async move {
                        assert_eq!(request.version(), hyper::Version::HTTP_2);
                        let query = request.into_body().collect().await.unwrap().to_bytes();
                        seen.fetch_add(1, AtomicOrdering::Relaxed);
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(response(&query)))))
                    }
                });
            hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                .serve_connection(TokioIo::new(stream), service)
                .await
                .unwrap();
        });
        let client = DnsResolver::new(DnsConfig {
            encrypted: vec![EncryptedUpstream::Doh {
                url: format!("https://{address}/dns-query"),
            }],
            encrypted_configured: true,
            skip_cert_verify: true,
            ..Default::default()
        });
        let query = super::super::build_query("answer.example.test", 1).unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            client
                .exchange_validated(&client.cfg.encrypted[0], &query, 1)
                .await
                .unwrap();
            let (first, second) = tokio::join!(
                client.exchange_validated(&client.cfg.encrypted[0], &query, 1),
                client.exchange_validated(&client.cfg.encrypted[0], &query, 1)
            );
            first.unwrap();
            second.unwrap();
            drop(client);
            server.await.unwrap();
        })
        .await
        .unwrap();
        assert_eq!(requests.load(AtomicOrdering::Relaxed), 3);
    }

    #[tokio::test]
    async fn direct_http_keeps_reusable_post_redirects_and_filters_cross_origin_auth() {
        let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let first_address = first.local_addr().unwrap();
        let second = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let second_address = second.local_addr().unwrap();
        let query = super::super::build_query("answer.example.test", 1).unwrap();
        let expected = query.clone();
        let first_server = tokio::spawn(async move {
            let (stream, _) = first.accept().await.unwrap();
            let service =
                hyper::service::service_fn(move |request: Request<hyper::body::Incoming>| {
                    let expected = expected.clone();
                    async move {
                        let path = request.uri().path().to_owned();
                        assert_eq!(request.method(), hyper::Method::POST);
                        assert_eq!(
                            request.headers()["authorization"],
                            "Basic bW9jay11c2VyOm1vY2stcGFzcw=="
                        );
                        assert_eq!(
                            request.into_body().collect().await.unwrap().to_bytes(),
                            expected
                        );
                        let next = if path == "/first" {
                            "/same".into()
                        } else {
                            format!("http://{second_address}/final")
                        };
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(if path == "/first" { 307 } else { 303 })
                                .header(hyper::header::LOCATION, next)
                                .body(Full::new(Bytes::new()))
                                .unwrap(),
                        )
                    }
                });
            hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await
                .unwrap();
        });
        let original_query = query.clone();
        let second_server = tokio::spawn(async move {
            let (stream, _) = second.accept().await.unwrap();
            let service =
                hyper::service::service_fn(move |request: Request<hyper::body::Incoming>| {
                    let query = original_query.clone();
                    async move {
                        assert_eq!(request.method(), hyper::Method::GET);
                        assert!(!request.headers().contains_key("authorization"));
                        let referer = request.headers()["referer"].to_str().unwrap();
                        assert!(!referer.contains("mock-user"));
                        assert!(!referer.contains("mock-pass"));
                        assert_eq!(referer, format!("http://{first_address}/same"));
                        assert!(
                            request
                                .into_body()
                                .collect()
                                .await
                                .unwrap()
                                .to_bytes()
                                .is_empty()
                        );
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(response(&query)))))
                    }
                });
            hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await
                .unwrap();
        });
        tokio::time::timeout(Duration::from_secs(3), async {
            let client = resolver(format!(
                "http://mock-user:mock-pass@{first_address}/first#not-sent"
            ));
            let answer = client
                .exchange_validated(&client.cfg.encrypted[0], &query, 1)
                .await
                .unwrap();
            assert_eq!(answer.ips, vec![IpAddr::from([203, 0, 113, 53])]);
            drop(client);
            first_server.await.unwrap();
            second_server.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn direct_http_redirect_limit_and_compressed_wire_limit_are_enforced() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let requests = Arc::new(AtomicUsize::new(0));
        let seen = requests.clone();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let service =
                hyper::service::service_fn(move |request: Request<hyper::body::Incoming>| {
                    let seen = seen.clone();
                    async move {
                        let oversized = request.uri().path() == "/large";
                        request.into_body().collect().await.unwrap();
                        if oversized {
                            use std::io::Write;
                            let mut encoder = flate2::write::GzEncoder::new(
                                Vec::new(),
                                flate2::Compression::default(),
                            );
                            encoder
                                .write_all(&vec![0; MAX_DNS_MESSAGE_SIZE + 1])
                                .unwrap();
                            return Ok::<_, Infallible>(
                                Response::builder()
                                    .header("content-encoding", "gzip")
                                    .body(Full::new(Bytes::from(encoder.finish().unwrap())))
                                    .unwrap(),
                            );
                        }
                        seen.fetch_add(1, AtomicOrdering::Relaxed);
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(307)
                                .header("location", "/loop")
                                .body(Full::new(Bytes::new()))
                                .unwrap(),
                        )
                    }
                });
            hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await
                .unwrap();
        });
        tokio::time::timeout(Duration::from_secs(3), async {
            let client = resolver(format!("http://{address}/loop"));
            let query = super::super::build_query("answer.example.test", 1).unwrap();
            let error = client
                .exchange_validated(&client.cfg.encrypted[0], &query, 1)
                .await
                .unwrap_err();
            assert!(format!("{error:#}").contains("redirect limit"));
            assert_eq!(requests.load(AtomicOrdering::Relaxed), 11);
            let oversized = EncryptedUpstream::Doh {
                url: format!("http://{address}/large"),
            };
            let error = client
                .exchange_validated(&oversized, &query, 1)
                .await
                .unwrap_err();
            assert!(format!("{error:#}").contains("wire message limit"));
            drop(client);
            server.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn direct_http_gzip_reuse_tfo_and_wire_bytes_belong_only_to_its_engine() {
        use std::io::Write;
        let listener = TcpListener::bind("[::1]:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let peer_bytes = Arc::new(spike_transport::PhysicalTrafficCounters::default());
        let observed_peer = peer_bytes.clone();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let stream = spike_transport::MeteredStream::new(stream, observed_peer);
            let service =
                hyper::service::service_fn(|request: Request<hyper::body::Incoming>| async move {
                    assert_eq!(request.headers()["host"], address.to_string());
                    assert!(
                        request.headers()["accept-encoding"]
                            .to_str()
                            .unwrap()
                            .contains("gzip")
                    );
                    let query = request.into_body().collect().await.unwrap().to_bytes();
                    let mut answer = response(&query);
                    let record = answer[query.len()..].to_vec();
                    answer[6..8].copy_from_slice(&400_u16.to_be_bytes());
                    for _ in 1..400 {
                        answer.extend_from_slice(&record);
                    }
                    let mut encoder =
                        flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
                    encoder.write_all(&answer).unwrap();
                    let gzip = encoder.finish().unwrap();
                    Ok::<_, Infallible>(
                        Response::builder()
                            .header("content-encoding", "gzip")
                            .body(Full::new(Bytes::from(gzip)))
                            .unwrap(),
                    )
                });
            hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await
                .unwrap();
        });
        let profile =
            crate::profile::parse_str("[Rule]\nFINAL,REJECT\n", &Default::default()).unwrap();
        let engine =
            PolicyEngine::new(crate::runtime::policy::PolicyTable::from_profile(&profile).unwrap());
        let owner = engine.runtime_metrics();
        let other = crate::runtime::stats::RuntimeMetrics::new();
        let client = DnsResolver::new_with_outbound(
            DnsConfig {
                encrypted: vec![EncryptedUpstream::Doh {
                    url: format!("http://{address}/dns-query"),
                }],
                encrypted_configured: true,
                ipv6: false,
                tfo_override: Some(true),
                ..Default::default()
            },
            Arc::new(Router::from_profile(&profile, ".".into())),
            engine,
            GeoDb::empty(),
        );
        tokio::time::timeout(Duration::from_secs(3), async {
            other
                .outbound_traffic_context()
                .scope(async {
                    for name in ["one.example.test", "two.example.test"] {
                        let query = super::super::build_query(name, 1).unwrap();
                        let answer = client
                            .exchange_validated(&client.cfg.encrypted[0], &query, 1)
                            .await
                            .unwrap();
                        assert!(answer.ips.contains(&IpAddr::from([203, 0, 113, 53])));
                    }
                })
                .await;
            drop(client);
            server.await.unwrap();
        })
        .await
        .unwrap();
        let actual = owner.interface_traffic_snapshot();
        let wire = peer_bytes.snapshot();
        assert_eq!(
            actual.interfaces,
            vec![(
                "lo0".into(),
                spike_transport::PhysicalTrafficSnapshot {
                    sent_bytes: wire.received_bytes,
                    received_bytes: wire.sent_bytes
                }
            )]
        );
        assert!(wire.sent_bytes < 2000);
        assert_eq!(actual.unattributed, Default::default());
        assert_eq!(other.interface_traffic_snapshot(), Default::default());
    }
}
