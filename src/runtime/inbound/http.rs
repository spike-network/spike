//! HTTP proxy (CONNECT + absolute-form requests).

use crate::runtime::group::PolicyEngine;
use crate::runtime::inbound::{base_meta, resolve_policy_meta, InboundCtx};
use crate::runtime::stats::ConnectionLog;
use anyhow::{bail, Context, Result};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::{debug, info, warn};

pub async fn handle_http(
    mut client: TcpStream,
    peer: SocketAddr,
    first: &[u8],
    ctx: InboundCtx,
    engine: Arc<PolicyEngine>,
    conn_log: Arc<ConnectionLog>,
) -> Result<()> {
    let mut buf = first.to_vec();
    while find_header_end(&buf).is_none() {
        let mut tmp = [0u8; 4096];
        let n = client.read(&mut tmp).await?;
        if n == 0 {
            bail!("client closed before HTTP headers complete");
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.len() > 64 * 1024 {
            bail!("HTTP headers too large");
        }
    }
    let header_end = find_header_end(&buf).unwrap();
    let header_bytes = &buf[..header_end];
    let rest = buf[header_end..].to_vec();

    let header_text = std::str::from_utf8(header_bytes).context("HTTP headers not utf-8")?;
    let mut lines = header_text.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_ascii_uppercase();
    let target = parts.next().unwrap_or("").to_string();
    let version = parts.next().unwrap_or("HTTP/1.1");

    // Collect remaining header lines (need auth check before consuming).
    let header_lines: Vec<&str> = lines.collect();
    if let Some((user, pass)) = &ctx.http_proxy_auth {
        if !proxy_basic_ok(&header_lines, user, pass) {
            client
                .write_all(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\n\
Proxy-Authenticate: Basic realm=\"spike\"\r\n\
Content-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await?;
            return Ok(());
        }
    }
    if method == "CONNECT" {
        let (host, port) = split_host_port(&target, 443)?;
        let mut meta = base_meta(peer, &host, port, "HTTPS");
        for line in &header_lines {
            if let Some(rest) = line.split_once(':') {
                if rest.0.eq_ignore_ascii_case("user-agent") {
                    meta.user_agent = Some(rest.1.trim().to_string());
                }
            }
        }
        let policy_name = resolve_policy_meta(
            &ctx.general,
            &ctx.router,
            &ctx.dns,
            &ctx.geoip,
            meta,
        )
        .await;
        let cid = conn_log
            .start(
                peer.to_string(),
                host.clone(),
                port,
                policy_name.clone(),
                "connect",
            )
            .await;
        info!(%peer, %host, port, %policy_name, id = cid, "HTTP CONNECT");
        if crate::runtime::general::GeneralSettings::is_reject_policy(&policy_name) {
            // CONNECT cannot deliver an HTML body after tunnel setup; close with 403.
            let _ = client
                .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
            conn_log
                .finish(cid, false, Some("rejected by policy".into()))
                .await;
            return Ok(());
        }
        match engine.dial(&policy_name, &host, port).await {
            Ok(remote) => {
                client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await?;
                let _ = rest;
                let r = relay(client, remote).await;
                conn_log
                    .finish(
                        cid,
                        r.is_ok(),
                        r.as_ref().err().map(|e| e.to_string()),
                    )
                    .await;
                r?;
            }
            Err(e) => {
                warn!(error = %e, %policy_name, id = cid, "CONNECT dial failed");
                write_error_response(
                    &mut client,
                    502,
                    "Bad Gateway",
                    ctx.general.show_error_page,
                    &host,
                    &policy_name,
                    &e.to_string(),
                )
                .await?;
                conn_log.finish(cid, false, Some(e.to_string())).await;
            }
        }
        return Ok(());
    }

    let (host, port, path) = parse_absolute_url(&target)?;
    let mut meta = base_meta(peer, &host, port, if port == 443 { "HTTPS" } else { "HTTP" });
    meta.url = Some(target.clone());
    for line in header_text.split("\r\n").skip(1) {
        if let Some(rest) = line.split_once(':') {
            if rest.0.eq_ignore_ascii_case("user-agent") {
                meta.user_agent = Some(rest.1.trim().to_string());
            }
        }
    }
    let policy_name = resolve_policy_meta(
        &ctx.general,
        &ctx.router,
        &ctx.dns,
        &ctx.geoip,
        meta,
    )
    .await;
    let cid = conn_log
        .start(
            peer.to_string(),
            host.clone(),
            port,
            policy_name.clone(),
            "http",
        )
        .await;
    info!(%peer, %method, %host, port, %policy_name, id = cid, "HTTP request");
    if crate::runtime::general::GeneralSettings::is_reject_policy(&policy_name) {
        write_reject_response(
            &mut client,
            ctx.general.show_error_page_for_reject,
            &host,
            &policy_name,
        )
        .await?;
        conn_log
            .finish(cid, false, Some("rejected by policy".into()))
            .await;
        return Ok(());
    }
    match engine.dial(&policy_name, &host, port).await {
        Ok(mut remote) => {
            let mut out = format!("{method} {path} {version}\r\n");
            let mut has_host = false;
            let full_headers = ctx.general.preserve_http_headers(&host, port);
            for line in &header_lines {
                if line.is_empty() {
                    continue;
                }
                let lower = line.to_ascii_lowercase();
                // Hop-by-hop headers stripped unless full-header-mode.
                if !full_headers
                    && (lower.starts_with("proxy-connection:")
                        || lower.starts_with("proxy-authorization:")
                        || lower.starts_with("connection:")
                        || lower.starts_with("keep-alive:")
                        || lower.starts_with("transfer-encoding:")
                        || lower.starts_with("te:")
                        || lower.starts_with("trailer:")
                        || lower.starts_with("upgrade:"))
                {
                    continue;
                }
                if lower.starts_with("host:") {
                    has_host = true;
                }
                out.push_str(line);
                out.push_str("\r\n");
            }
            if !has_host {
                if port == 80 {
                    out.push_str(&format!("Host: {host}\r\n"));
                } else {
                    out.push_str(&format!("Host: {host}:{port}\r\n"));
                }
            }
            out.push_str("\r\n");
            if let Err(e) = remote.write_all(out.as_bytes()).await {
                conn_log.finish(cid, false, Some(e.to_string())).await;
                return Err(e.into());
            }
            if !rest.is_empty() {
                let _ = remote.write_all(&rest).await;
            }
            let r = relay(client, remote).await;
            conn_log
                .finish(
                    cid,
                    r.is_ok(),
                    r.as_ref().err().map(|e| e.to_string()),
                )
                .await;
            r?;
        }
        Err(e) => {
            warn!(error = %e, %policy_name, id = cid, "HTTP dial failed");
            write_error_response(
                &mut client,
                502,
                "Bad Gateway",
                ctx.general.show_error_page,
                &host,
                &policy_name,
                &e.to_string(),
            )
            .await?;
            conn_log.finish(cid, false, Some(e.to_string())).await;
        }
    }
    Ok(())
}

async fn write_reject_response(
    client: &mut TcpStream,
    show_page: bool,
    host: &str,
    policy: &str,
) -> Result<()> {
    write_error_response(
        client,
        403,
        "Forbidden",
        show_page,
        host,
        policy,
        "rejected by policy",
    )
    .await
}

fn proxy_basic_ok(headers: &[&str], user: &str, pass: &str) -> bool {
    for line in headers {
        let lower = line.to_ascii_lowercase();
        if !lower.starts_with("proxy-authorization:") {
            continue;
        }
        let Some((_, orig)) = line.split_once(':') else {
            continue;
        };
        let orig = orig.trim();
        let Some(b64) = orig
            .strip_prefix("Basic ")
            .or_else(|| orig.strip_prefix("basic "))
        else {
            continue;
        };
        if let Ok(decoded) = b64_decode_std(b64.trim()) {
            if let Some((u, p)) = decoded.split_once(':') {
                return u == user && p == pass;
            }
        }
    }
    false
}

fn b64_decode_std(input: &str) -> Result<String, ()> {
    const T: &[u8] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut bytes = Vec::new();
    let mut buf = 0u32;
    let mut bits = 0u32;
    for c in input.bytes() {
        if c == b'=' {
            break;
        }
        let v = T.iter().position(|&x| x == c).ok_or(())? as u32;
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            bytes.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    String::from_utf8(bytes).map_err(|_| ())
}

async fn write_error_response(
    client: &mut TcpStream,
    status: u16,
    reason: &str,
    show_page: bool,
    host: &str,
    policy: &str,
    detail: &str,
) -> Result<()> {
    if show_page {
        let title = if status == 403 {
            "Request rejected"
        } else {
            "Proxy error"
        };
        let body = format!(
            "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>{title}</title></head>\
<body style=\"font-family:system-ui;padding:2rem\">\
<h1>{title}</h1>\
<p>Host <code>{host}</code> · policy <code>{policy}</code></p>\
<p style=\"color:#666\"><code>{detail}</code></p>\
<p style=\"color:#999\">spike</p></body></html>"
        );
        let resp = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        client.write_all(resp.as_bytes()).await?;
    } else {
        let resp = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        client.write_all(resp.as_bytes()).await?;
    }
    Ok(())
}

pub async fn relay<A, B>(mut a: A, mut b: B) -> Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let result = tokio::io::copy_bidirectional(&mut a, &mut b).await;
    if let Err(e) = result {
        debug!(error = %e, "relay closed");
    }
    Ok(())
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

fn split_host_port(target: &str, default_port: u16) -> Result<(String, u16)> {
    if let Some(rest) = target.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            let host = rest[..end].to_string();
            let port = if rest[end + 1..].starts_with(':') {
                rest[end + 2..].parse().unwrap_or(default_port)
            } else {
                default_port
            };
            return Ok((host, port));
        }
    }
    if let Some((h, p)) = target.rsplit_once(':') {
        if !h.is_empty() && p.chars().all(|c| c.is_ascii_digit()) {
            return Ok((h.to_string(), p.parse().unwrap_or(default_port)));
        }
    }
    Ok((target.to_string(), default_port))
}

fn parse_absolute_url(url: &str) -> Result<(String, u16, String)> {
    let url = url.trim();
    let (scheme, rest) = if let Some(r) = url.strip_prefix("http://") {
        ("http", r)
    } else if let Some(r) = url.strip_prefix("https://") {
        ("https", r)
    } else {
        bail!("non-absolute HTTP URL not supported without Host parsing: {url}");
    };
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let default_port = if scheme == "https" { 443 } else { 80 };
    let (host, port) = split_host_port(hostport, default_port)?;
    Ok((host, port, path.to_string()))
}
