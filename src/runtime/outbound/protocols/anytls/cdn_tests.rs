//! Local wire peer: real verified TLS on both sides of RFC 6455 framing.
use super::*;
use base64::Engine;
use rustls::pki_types::{PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use sha1::{Digest, Sha1};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinSet;
use tokio_rustls::{TlsAcceptor, TlsConnector};

const HOST: &str = "cdn.example.test";
const ORIGIN: &str = "origin.example.test";
const PATH: &str = "/carrier?route=1&mode=tls";

struct Layer {
    fingerprint: [u8; 32],
    server: Arc<ServerConfig>,
    client: Arc<ClientConfig>,
}

fn layer(host: &str, alpn: &[&[u8]]) -> Layer {
    crate::runtime::ensure_rustls_provider();
    let cert = rcgen::generate_simple_self_signed(vec![host.into()]).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let mut client = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.alpn_protocols = alpn.iter().map(|value| value.to_vec()).collect();
    let mut server = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
        )
        .unwrap();
    server.alpn_protocols = alpn.iter().map(|value| value.to_vec()).collect();
    Layer {
        fingerprint: sha2::Sha256::digest(cert.cert.der()).into(),
        client: Arc::new(client),
        server: Arc::new(server),
    }
}

async fn connect_verified(
    stream: AnyStream,
    outer: bool,
    configs: [Arc<ClientConfig>; 2],
    wrong_inner: bool,
) -> Result<AnyStream> {
    let name = if outer {
        HOST
    } else if wrong_inner {
        "wrong.example.test"
    } else {
        ORIGIN
    };
    let config = configs[usize::from(!outer)].clone();
    Ok(AnyStream::new(
        TlsConnector::from(config)
            .connect(ServerName::try_from(name).unwrap(), stream)
            .await?,
    ))
}

async fn ws_upgrade(stream: &mut AnyStream) {
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") {
        request.push(stream.read_u8().await.unwrap());
        assert!(request.len() <= 16384);
    }
    let text = String::from_utf8(request).unwrap();
    assert!(text.starts_with(&format!("GET {PATH} HTTP/1.1\r\n")));
    assert!(text.contains(&format!("\r\nHost: {HOST}\r\n")));
    assert!(!text.contains(ORIGIN));
    let key = text
        .lines()
        .find_map(|line| line.strip_prefix("Sec-WebSocket-Key: "))
        .unwrap();
    let mut hash = Sha1::new();
    hash.update(key.as_bytes());
    hash.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let accept = base64::engine::general_purpose::STANDARD.encode(hash.finalize());
    stream.write_all(format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n").as_bytes()).await.unwrap();
    stream.flush().await.unwrap();
}

/// Independent server-side framing into a bounded duplex pipe for inner TLS.
fn ws_bridge(stream: AnyStream, jobs: &mut JoinSet<()>) -> AnyStream {
    let (inner, wire) = tokio::io::duplex(4096);
    let (mut input, mut output) = tokio::io::split(stream);
    let (mut plain_in, mut plain_out) = tokio::io::split(wire);
    jobs.spawn(async move {
        loop {
            let Ok(opcode) = input.read_u8().await else {
                return;
            };
            let length = input.read_u8().await.unwrap();
            assert_ne!(length & 0x80, 0);
            let length = match length & 0x7f {
                126 => input.read_u16().await.unwrap() as usize,
                127 => usize::try_from(input.read_u64().await.unwrap()).unwrap(),
                value => value as usize,
            };
            assert!(length <= 65536);
            let mut mask = [0; 4];
            input.read_exact(&mut mask).await.unwrap();
            let mut data = vec![0; length];
            input.read_exact(&mut data).await.unwrap();
            for (i, b) in data.iter_mut().enumerate() {
                *b ^= mask[i % 4];
            }
            if opcode & 15 == 8 {
                return;
            }
            assert_eq!(opcode, 0x82);
            if plain_out.write_all(&data).await.is_err() {
                return;
            }
        }
    });
    jobs.spawn(async move {
        let mut data = [0; 1024];
        loop {
            let n = plain_in.read(&mut data).await.unwrap();
            if n == 0 {
                return;
            }
            let mut header = vec![0x82];
            if n < 126 {
                header.push(n as u8);
            } else {
                header.push(126);
                header.extend_from_slice(&(n as u16).to_be_bytes());
            }
            if output.write_all(&header).await.is_err()
                || output.write_all(&data[..n]).await.is_err()
                || output.flush().await.is_err()
            {
                return;
            }
        }
    });
    AnyStream::new(inner)
}

async fn read_frame(stream: &mut AnyStream) -> std::io::Result<(u8, u32, Vec<u8>)> {
    let cmd = stream.read_u8().await?;
    let sid = stream.read_u32().await?;
    let len = stream.read_u16().await?;
    let mut body = vec![0; len as usize];
    stream.read_exact(&mut body).await?;
    Ok((cmd, sid, body))
}

async fn frame(stream: &mut AnyStream, cmd: u8, sid: u32, body: &[u8]) {
    let mut data = vec![cmd];
    data.extend_from_slice(&sid.to_be_bytes());
    data.extend_from_slice(&(body.len() as u16).to_be_bytes());
    data.extend_from_slice(body);
    stream.write_all(&data).await.unwrap();
    stream.flush().await.unwrap();
}

async fn serve(
    mut transport: AnyStream,
    outer: Arc<ServerConfig>,
    inner: Arc<ServerConfig>,
    udp: bool,
    underlying: bool,
) {
    if underlying {
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            request.push(transport.read_u8().await.unwrap());
        }
        assert!(request.starts_with(b"CONNECT 192.0.2.1:443 HTTP/1.1\r\n"));
        transport
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .unwrap();
        transport.flush().await.unwrap();
    }
    let stream = TlsAcceptor::from(outer).accept(transport).await.unwrap();
    assert_eq!(stream.get_ref().1.server_name(), Some(HOST));
    assert_eq!(
        stream.get_ref().1.alpn_protocol(),
        Some(b"http/1.1".as_slice())
    );
    let mut stream = AnyStream::new(stream);
    ws_upgrade(&mut stream).await;
    let mut jobs = JoinSet::new();
    let stream = ws_bridge(stream, &mut jobs);
    let Ok(stream) = TlsAcceptor::from(inner).accept(stream).await else {
        return;
    };
    assert_eq!(stream.get_ref().1.server_name(), Some(ORIGIN));
    assert_eq!(stream.get_ref().1.alpn_protocol(), None);
    let mut stream = AnyStream::new(stream);
    let mut auth = [0; 64];
    stream.read_exact(&mut auth).await.unwrap();
    use sha2::Digest as _;
    assert_eq!(&auth[..32], sha2::Sha256::digest(b"mock-secret").as_slice());
    assert_eq!(read_frame(&mut stream).await.unwrap().0, 4);
    let mut unopened = std::collections::HashSet::new();
    while let Ok((cmd, sid, body)) = read_frame(&mut stream).await {
        match cmd {
            1 => {
                unopened.insert(sid);
            }
            2 if unopened.remove(&sid) => {
                if udp {
                    // The final false byte is the UoT v2 request, before SYNACK.
                    assert!(
                        body.windows(b"sp.v2.udp-over-tcp.arpa".len())
                            .any(|s| s == b"sp.v2.udp-over-tcp.arpa")
                    );
                    assert_eq!(body.last(), Some(&0));
                }
                frame(&mut stream, 7, sid, &[]).await;
            }
            2 if body.starts_with(b"CONNECT ") => {
                frame(
                    &mut stream,
                    2,
                    sid,
                    b"HTTP/1.1 200 Connection Established\r\n\r\n",
                )
                .await
            }
            2 => frame(&mut stream, 2, sid, &body).await,
            _ => {}
        }
    }
    jobs.abort_all();
}

#[tokio::test]
async fn cdn_tcp_and_uot_traverse_verified_nested_tls_and_reuse() {
    for (udp, underlying) in [(false, false), (false, true), (true, false), (true, true)] {
        let outer = layer(HOST, &[b"http/1.1"]);
        let inner = layer(ORIGIN, &[]);
        let (client, server) = if underlying {
            let (client, server) = tokio::io::duplex(4096);
            (AnyStream::new(client), AnyStream::new(server))
        } else {
            let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                .await
                .unwrap();
            let address = listener.local_addr().unwrap();
            let client = crate::runtime::outbound::tcp_connect(
                "127.0.0.1",
                address.port(),
                Default::default(),
            )
            .await
            .unwrap();
            let (server, _) = listener.accept().await.unwrap();
            (AnyStream::new(client), AnyStream::new(server))
        };
        let mut jobs = JoinSet::new();
        jobs.spawn(serve(server, outer.server, inner.server, udp, underlying));
        let mut client = client;
        if underlying {
            crate::runtime::outbound::http_connect_handshake(
                &mut client,
                "192.0.2.1",
                443,
                None,
                None,
                None,
            )
            .await
            .unwrap();
        }
        let configs = [outer.client, inner.client];
        let cdn = crate::profile::AnyTlsCdn {
            host: HOST.into(),
            path: PATH.into(),
        };
        let carrier = wrap_carrier_using(client, 9443, Some(&cdn), |stream, outer| {
            connect_verified(stream, outer, configs.clone(), false)
        });
        let scope = format!("mock-cdn-{}", rand::random::<u64>());
        let transport = tokio::time::timeout(Duration::from_secs(3), carrier)
            .await
            .unwrap()
            .unwrap();
        // Both logical streams must use the same already established carrier.
        let key = PoolKey {
            cdn: Some(cdn),
            server: "192.0.2.1".into(),
            tls: TlsConfig {
                sni: Some(ORIGIN.into()),
                ..TlsConfig::default()
            },
            physical_dial: None,
            ..tests::direct_pool_key(&scope, Default::default())
        };
        let (session, reservation) =
            get_or_create_raw_session(key.clone(), "mock-secret", || async { Ok(transport) })
                .await
                .unwrap();
        let (same, second_reservation) = get_or_create_raw_session(key, "mock-secret", || async {
            anyhow::bail!("must reuse CDN session")
        })
        .await
        .unwrap();
        assert!(Arc::ptr_eq(&session, &same));
        let mut first = if udp {
            session
                .open_uot_stream(Duration::from_secs(2), reservation)
                .await
                .unwrap()
        } else {
            session
                .open_stream(
                    "target.example.test",
                    443,
                    Duration::from_secs(2),
                    reservation,
                )
                .await
                .unwrap()
        };
        let mut second = if udp {
            same.open_uot_stream(Duration::from_secs(2), second_reservation)
                .await
                .unwrap()
        } else {
            same.open_stream(
                "next.example.test",
                443,
                Duration::from_secs(2),
                second_reservation,
            )
            .await
            .unwrap()
        };
        if !udp {
            // An HTTP policy can in turn use the established AnyTLS stream.
            crate::runtime::outbound::http_connect_handshake(
                &mut second,
                "target.example.test",
                443,
                None,
                None,
                None,
            )
            .await
            .unwrap();
        }
        let payload = if udp {
            encode_uot_datagram("192.0.2.1", 443, b"mock-datagram").unwrap()
        } else {
            vec![b'x'; 65536]
        };
        let exchange = async {
            let (mut reader, mut writer) = tokio::io::split(&mut first);
            let received = async {
                let mut output = vec![0; payload.len()];
                reader.read_exact(&mut output).await.unwrap();
                output
            };
            let sent = async {
                writer.write_all(&payload).await.unwrap();
                writer.flush().await.unwrap();
            };
            let (output, ()) = tokio::join!(received, sent);
            assert_eq!(output, payload);
        };
        tokio::time::timeout(Duration::from_secs(3), exchange)
            .await
            .unwrap();
        drop((first, second, same, session));
        clear_reused_transport_scopes(&scope);
        jobs.abort_all();
    }
}

#[tokio::test]
async fn cdn_inner_certificate_name_is_verified_independently() {
    let outer = layer(HOST, &[b"http/1.1"]);
    let inner = layer(ORIGIN, &[]);
    let (client, server) = tokio::io::duplex(4096);
    let mut jobs = JoinSet::new();
    jobs.spawn(serve(
        AnyStream::new(server),
        outer.server,
        inner.server,
        false,
        false,
    ));
    let configs = [outer.client, inner.client];
    let cdn = crate::profile::AnyTlsCdn {
        host: HOST.into(),
        path: PATH.into(),
    };
    let result = wrap_carrier_using(AnyStream::new(client), 443, Some(&cdn), |stream, outer| {
        connect_verified(stream, outer, configs.clone(), true)
    })
    .await;
    assert!(format!("{:#}", result.err().unwrap()).contains("AnyTLS inner TLS"));
    jobs.abort_all();
}

#[tokio::test]
async fn cdn_outer_does_not_inherit_inner_skip_or_pin() {
    for pinned in [false, true] {
        let outer = layer(HOST, &[b"http/1.1"]);
        let pin = pinned.then_some(outer.fingerprint);
        let (client, server) = tokio::io::duplex(4096);
        let mut jobs = JoinSet::new();
        jobs.spawn(async move {
            let _ = TlsAcceptor::from(outer.server).accept(server).await;
        });
        let cdn = crate::profile::AnyTlsCdn {
            host: HOST.into(),
            path: PATH.into(),
        };
        let result = wrap_carrier(
            AnyStream::new(client),
            &AnyTlsEndpoint {
                server: "192.0.2.1",
                port: 443,
                password: "mock-secret",
                cdn: Some(&cdn),
                tls: TlsSettings {
                    sni: Some(ORIGIN),
                    skip_cert_verify: !pinned,
                    fingerprint: pin,
                    ..TlsSettings::default()
                },
            },
            Duration::from_secs(2),
        )
        .await;
        let error = format!("{:#}", result.err().unwrap());
        assert!(error.contains("AnyTLS CDN outer TLS"), "{error}");
        jobs.abort_all();
    }
}

#[tokio::test]
async fn cdn_handshake_timeout_releases_transport() {
    let (client, mut server) = tokio::io::duplex(4096);
    let cdn = crate::profile::AnyTlsCdn {
        host: HOST.into(),
        path: PATH.into(),
    };
    let result = wrap_carrier(
        AnyStream::new(client),
        &AnyTlsEndpoint {
            server: "192.0.2.1",
            port: 443,
            password: "mock-secret",
            cdn: Some(&cdn),
            tls: TlsSettings {
                sni: Some(ORIGIN),
                skip_cert_verify: false,
                fingerprint: None,
                ..TlsSettings::default()
            },
        },
        Duration::from_millis(10),
    )
    .await;
    assert!(result.err().unwrap().to_string().contains("timed out"));
    tokio::time::timeout(Duration::from_secs(1), server.read_to_end(&mut Vec::new()))
        .await
        .unwrap()
        .unwrap();
}
