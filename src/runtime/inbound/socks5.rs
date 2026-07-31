//! SOCKS5 inbound (no-auth CONNECT).

use crate::runtime::inbound::http::relay;
use crate::runtime::outbound::{self, Outbound};
use crate::runtime::router::{RequestMeta, Router};
use anyhow::{bail, Result};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::{debug, warn};

pub async fn handle_socks5(
    mut client: TcpStream,
    first: &[u8],
    router: Arc<Router>,
    policies: Arc<HashMap<String, Outbound>>,
) -> Result<()> {
    let mut buf = first.to_vec();
    // Need at least 2 bytes for ver/nmethods
    while buf.len() < 2 {
        let mut t = [0u8; 32];
        let n = client.read(&mut t).await?;
        if n == 0 {
            bail!("EOF in SOCKS greeting");
        }
        buf.extend_from_slice(&t[..n]);
    }
    if buf[0] != 0x05 {
        bail!("not SOCKS5");
    }
    let nmethods = buf[1] as usize;
    while buf.len() < 2 + nmethods {
        let mut t = [0u8; 32];
        let n = client.read(&mut t).await?;
        if n == 0 {
            bail!("EOF in SOCKS methods");
        }
        buf.extend_from_slice(&t[..n]);
    }
    // no-auth only
    client.write_all(&[0x05, 0x00]).await?;

    // request
    let mut req = [0u8; 4];
    client.read_exact(&mut req).await?;
    if req[0] != 0x05 || req[1] != 0x01 {
        // only CONNECT
        let _ = client
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        bail!("SOCKS5 command not supported");
    }
    let (host, port) = read_socks_addr(&mut client, req[3]).await?;
    debug!(%host, port, "SOCKS5 CONNECT");

    let policy_name = router.match_policy(&RequestMeta {
        host: host.clone(),
        port,
        ip: host.parse().ok(),
    });
    let outbound = policies
        .get(&policy_name)
        .cloned()
        .or_else(|| {
            policies
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(&policy_name))
                .map(|(_, v)| v.clone())
        })
        .or_else(|| {
            if policy_name.eq_ignore_ascii_case("DIRECT") {
                Some(Outbound::Direct)
            } else if policy_name.to_ascii_uppercase().starts_with("REJECT") {
                Some(Outbound::Reject)
            } else {
                None
            }
        });

    let Some(ob) = outbound else {
        socks_reply(&mut client, 0x01).await?;
        bail!("unknown policy {policy_name}");
    };

    match outbound::dial(&ob, &host, port).await {
        Ok(remote) => {
            socks_reply(&mut client, 0x00).await?;
            relay(client, remote).await?;
        }
        Err(e) => {
            warn!(error = %e, %policy_name, "SOCKS5 dial failed");
            socks_reply(&mut client, 0x05).await?;
        }
    }
    Ok(())
}

async fn read_socks_addr(client: &mut TcpStream, atyp: u8) -> Result<(String, u16)> {
    match atyp {
        0x01 => {
            let mut b = [0u8; 4];
            client.read_exact(&mut b).await?;
            let mut p = [0u8; 2];
            client.read_exact(&mut p).await?;
            let host = format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]);
            let port = u16::from_be_bytes(p);
            Ok((host, port))
        }
        0x03 => {
            let mut len = [0u8; 1];
            client.read_exact(&mut len).await?;
            let mut name = vec![0u8; len[0] as usize];
            client.read_exact(&mut name).await?;
            let mut p = [0u8; 2];
            client.read_exact(&mut p).await?;
            Ok((
                String::from_utf8_lossy(&name).into_owned(),
                u16::from_be_bytes(p),
            ))
        }
        0x04 => {
            let mut b = [0u8; 16];
            client.read_exact(&mut b).await?;
            let mut p = [0u8; 2];
            client.read_exact(&mut p).await?;
            let ip = std::net::Ipv6Addr::from(b);
            Ok((ip.to_string(), u16::from_be_bytes(p)))
        }
        _ => bail!("unsupported SOCKS atyp {atyp}"),
    }
}

async fn socks_reply(client: &mut TcpStream, rep: u8) -> Result<()> {
    // ver rep rsv atyp bnd.addr bnd.port
    client
        .write_all(&[0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;
    Ok(())
}
