//! Trojan TCP client (TLS + Trojan CONNECT header).
//!
//! ```text
//! hex(SHA224(password)) CRLF
//! CMD(1) ATYP DST.ADDR DST.PORT CRLF
//! [payload...]
//! ```

use crate::runtime::stream::AnyStream;
use anyhow::{Context, Result, bail};
use rustls::ClientConfig;
use rustls_pki_types::ServerName;
use sha2::{Digest, Sha224};
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const CONNECT: u8 = 0x01;
const UDP_ASSOCIATE: u8 = 0x03;

/// Shared TLS client wrap (also used by HTTPS proxy outbound).
pub async fn wrap_tls(
    tcp: TcpStream,
    server_name: &str,
    skip_cert_verify: bool,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>> {
    wrap_tls_alpn(tcp, server_name, skip_cert_verify, &[]).await
}

/// TLS wrap with optional ALPN protocols (e.g. `h2` for HTTP/2 CONNECT).
pub async fn wrap_tls_alpn(
    tcp: TcpStream,
    server_name: &str,
    skip_cert_verify: bool,
    alpn: &[Vec<u8>],
) -> Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let config = build_tls_config_alpn(skip_cert_verify, alpn)?;
    let connector = TlsConnector::from(config);
    let name = ServerName::try_from(server_name.to_string())
        .map_err(|e| anyhow::anyhow!("invalid SNI `{server_name}`: {e}"))?;
    connector
        .connect(name, tcp)
        .await
        .with_context(|| format!("TLS handshake to {server_name}"))
}

/// Wrap an arbitrary connected byte stream in TLS.
///
/// Unlike [`wrap_tls`], this accepts a stream produced by another outbound and
/// is therefore the primitive used to stack TLS-based protocols on top of an
/// `underlying-proxy` chain.
pub async fn wrap_tls_stream(
    stream: AnyStream,
    server_name: &str,
    skip_cert_verify: bool,
) -> Result<AnyStream> {
    wrap_tls_stream_alpn(stream, server_name, skip_cert_verify, &[]).await
}

/// Wrap an arbitrary connected byte stream in TLS with explicit ALPN values.
pub async fn wrap_tls_stream_alpn(
    stream: AnyStream,
    server_name: &str,
    skip_cert_verify: bool,
    alpn: &[Vec<u8>],
) -> Result<AnyStream> {
    let config = build_tls_config_alpn(skip_cert_verify, alpn)?;
    let connector = TlsConnector::from(config);
    let name = ServerName::try_from(server_name.to_string())
        .map_err(|e| anyhow::anyhow!("invalid SNI `{server_name}`: {e}"))?;
    let tls = connector
        .connect(name, stream)
        .await
        .with_context(|| format!("TLS handshake to {server_name}"))?;
    Ok(AnyStream::new(tls))
}

/// Dial a Trojan server and open a CONNECT tunnel to target.
#[allow(clippy::too_many_arguments)] // dial params mirror the Surge Trojan schema
pub async fn dial_trojan(
    server: &str,
    port: u16,
    password: &str,
    sni: Option<&str>,
    skip_cert_verify: bool,
    ws: bool,
    ws_path: Option<&str>,
    ws_headers: Option<&str>,
    target_host: &str,
    target_port: u16,
    opts: crate::runtime::outbound::DialOptions,
) -> Result<AnyStream> {
    let tcp = crate::runtime::outbound::tcp_connect(server, port, opts)
        .await
        .with_context(|| format!("trojan connect {server}:{port}"))?;

    let server_name = sni.unwrap_or(server);
    let tls = wrap_tls(tcp, server_name, skip_cert_verify).await?;
    let mut stream = AnyStream::new(tls);
    if ws {
        let path = ws_path.unwrap_or("/");
        let headers = crate::runtime::ws::parse_ws_headers(ws_headers);
        stream = crate::runtime::ws::upgrade_websocket(stream, server_name, port, path, &headers)
            .await
            .context("trojan websocket upgrade")?;
    }
    dial_trojan_over(stream, password, target_host, target_port).await
}

/// Write Trojan CONNECT header over an already TLS (or tunnel) stream.
pub async fn dial_trojan_over(
    mut stream: AnyStream,
    password: &str,
    target_host: &str,
    target_port: u16,
) -> Result<AnyStream> {
    let header = request_header(password, CONNECT, target_host, target_port)?;
    stream.write_all(&header).await?;
    Ok(stream)
}

/// Open a Trojan UDP ASSOCIATE tunnel (TLS, optional WebSocket).
#[allow(clippy::too_many_arguments)] // dial params mirror the Surge Trojan schema
pub async fn open_udp_tunnel(
    server: &str,
    port: u16,
    password: &str,
    sni: Option<&str>,
    skip_cert_verify: bool,
    ws: bool,
    ws_path: Option<&str>,
    ws_headers: Option<&str>,
    opts: crate::runtime::outbound::DialOptions,
) -> Result<AnyStream> {
    let tcp = crate::runtime::outbound::tcp_connect(server, port, opts)
        .await
        .with_context(|| format!("trojan-udp connect {server}:{port}"))?;
    open_udp_tunnel_over(
        AnyStream::new(tcp),
        server,
        port,
        password,
        sni,
        skip_cert_verify,
        ws,
        ws_path,
        ws_headers,
    )
    .await
}

/// Open a Trojan UDP ASSOCIATE tunnel over an already-connected transport.
///
/// The supplied stream reaches the Trojan server through an arbitrary TCP
/// policy chain. Trojan's own TLS and optional WebSocket layers are applied on
/// top of that stream before the UDP association header is written.
#[allow(clippy::too_many_arguments)] // dial params mirror the Surge Trojan schema
pub async fn open_udp_tunnel_over(
    stream: AnyStream,
    server: &str,
    port: u16,
    password: &str,
    sni: Option<&str>,
    skip_cert_verify: bool,
    ws: bool,
    ws_path: Option<&str>,
    ws_headers: Option<&str>,
) -> Result<AnyStream> {
    let server_name = sni.unwrap_or(server);
    let mut stream = wrap_tls_stream(stream, server_name, skip_cert_verify).await?;
    if ws {
        let path = ws_path.unwrap_or("/");
        let headers = crate::runtime::ws::parse_ws_headers(ws_headers);
        stream = crate::runtime::ws::upgrade_websocket(stream, server_name, port, path, &headers)
            .await
            .context("trojan-udp websocket upgrade")?;
    }

    let header = request_header(password, UDP_ASSOCIATE, "0.0.0.0", 0)?;
    stream.write_all(&header).await?;
    Ok(stream)
}

fn request_header(password: &str, command: u8, host: &str, port: u16) -> Result<Vec<u8>> {
    let mut header = Vec::with_capacity(128);
    let hash = Sha224::digest(password.as_bytes());
    header.extend_from_slice(hex::encode(hash).as_bytes());
    header.extend_from_slice(b"\r\n");
    header.push(command);
    append_socks_addr(&mut header, host, port)?;
    header.extend_from_slice(b"\r\n");
    Ok(header)
}

/// Write one Trojan UDP frame.
pub async fn write_udp_packet(
    stream: &mut (impl AsyncWriteExt + Unpin),
    host: &str,
    port: u16,
    payload: &[u8],
) -> Result<()> {
    let mut pkt = Vec::with_capacity(64 + payload.len());
    append_socks_addr(&mut pkt, host, port)?;
    pkt.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    pkt.extend_from_slice(b"\r\n");
    pkt.extend_from_slice(payload);
    stream.write_all(&pkt).await?;
    Ok(())
}

/// Read one Trojan UDP frame → (host, port, payload).
pub async fn read_udp_packet(
    stream: &mut (impl tokio::io::AsyncReadExt + Unpin),
) -> Result<(String, u16, Vec<u8>)> {
    let atyp = {
        let mut b = [0u8; 1];
        stream.read_exact(&mut b).await.context("trojan-udp atyp")?;
        b[0]
    };
    let (host, port) = read_socks_addr_body(stream, atyp).await?;
    let mut len_b = [0u8; 2];
    stream
        .read_exact(&mut len_b)
        .await
        .context("trojan-udp len")?;
    let plen = u16::from_be_bytes(len_b) as usize;
    let mut crlf = [0u8; 2];
    stream
        .read_exact(&mut crlf)
        .await
        .context("trojan-udp crlf")?;
    if &crlf != b"\r\n" {
        bail!("trojan-udp bad crlf");
    }
    if plen > 65535 {
        bail!("trojan-udp payload too large");
    }
    let mut data = vec![0u8; plen];
    if plen > 0 {
        stream
            .read_exact(&mut data)
            .await
            .context("trojan-udp payload")?;
    }
    Ok((host, port, data))
}

/// One-shot Trojan UDP exchange (opens tunnel, one packet, one reply).
#[allow(clippy::too_many_arguments)] // dial params mirror the Surge Trojan schema
#[allow(dead_code)] // kept for the UDP relay path (not yet wired)
pub async fn udp_exchange(
    server: &str,
    port: u16,
    password: &str,
    sni: Option<&str>,
    skip_cert_verify: bool,
    ws: bool,
    ws_path: Option<&str>,
    ws_headers: Option<&str>,
    target_host: &str,
    target_port: u16,
    payload: &[u8],
    opts: crate::runtime::outbound::DialOptions,
) -> Result<Vec<u8>> {
    let mut stream = open_udp_tunnel(
        server,
        port,
        password,
        sni,
        skip_cert_verify,
        ws,
        ws_path,
        ws_headers,
        opts,
    )
    .await?;
    write_udp_packet(&mut stream, target_host, target_port, payload).await?;
    let (_h, _p, data) = read_udp_packet(&mut stream).await?;
    Ok(data)
}

async fn read_socks_addr_body(
    stream: &mut (impl tokio::io::AsyncReadExt + Unpin),
    atyp: u8,
) -> Result<(String, u16)> {
    match atyp {
        0x01 => {
            let mut b = [0u8; 4];
            stream.read_exact(&mut b).await?;
            let mut p = [0u8; 2];
            stream.read_exact(&mut p).await?;
            Ok((
                format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]),
                u16::from_be_bytes(p),
            ))
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut name = vec![0u8; len[0] as usize];
            stream.read_exact(&mut name).await?;
            let mut p = [0u8; 2];
            stream.read_exact(&mut p).await?;
            Ok((
                String::from_utf8_lossy(&name).into_owned(),
                u16::from_be_bytes(p),
            ))
        }
        0x04 => {
            let mut b = [0u8; 16];
            stream.read_exact(&mut b).await?;
            let mut p = [0u8; 2];
            stream.read_exact(&mut p).await?;
            Ok((
                std::net::Ipv6Addr::from(b).to_string(),
                u16::from_be_bytes(p),
            ))
        }
        _ => bail!("trojan-udp bad atyp {atyp}"),
    }
}

fn append_socks_addr(out: &mut Vec<u8>, host: &str, port: u16) -> Result<()> {
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        out.push(0x01);
        out.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
        out.push(0x04);
        out.extend_from_slice(&ip.octets());
    } else {
        let hb = host.as_bytes();
        if hb.len() > 255 {
            bail!("hostname too long");
        }
        out.push(0x03);
        out.push(hb.len() as u8);
        out.extend_from_slice(hb);
    }
    out.extend_from_slice(&port.to_be_bytes());
    Ok(())
}

fn build_tls_config_alpn(skip_cert_verify: bool, alpn: &[Vec<u8>]) -> Result<Arc<ClientConfig>> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());

    let mut config = if skip_cert_verify {
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| anyhow::anyhow!("tls versions: {e}"))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth()
    } else {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| anyhow::anyhow!("tls versions: {e}"))?
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    if !alpn.is_empty() {
        config.alpn_protocols = alpn.to_vec();
    }
    Ok(Arc::new(config))
}

#[derive(Debug)]
struct NoVerifier;

impl rustls::client::danger::ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls_pki_types::CertificateDer<'_>,
        _intermediates: &[rustls_pki_types::CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls_pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_hash_length() {
        let hash = Sha224::digest(b"password");
        assert_eq!(hex::encode(hash).len(), 56);
    }

    #[test]
    fn request_headers_use_trojan_command_codes() {
        let connect = request_header("password", CONNECT, "origin.test", 80).unwrap();
        let udp = request_header("password", UDP_ASSOCIATE, "0.0.0.0", 0).unwrap();

        assert_eq!(&connect[56..59], b"\r\n\x01");
        assert_eq!(&udp[56..59], b"\r\n\x03");
        assert!(connect.ends_with(b"\x00P\r\n"));
        assert!(udp.ends_with(b"\x00\x00\r\n"));
    }
}
