//! Mixed inbound: sniff first byte to choose HTTP vs SOCKS5.

use crate::runtime::outbound::Outbound;
use crate::runtime::router::Router;
use anyhow::Result;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tracing::debug;

use super::http;
use super::socks5;

pub async fn handle_connection(
    mut client: TcpStream,
    router: Arc<Router>,
    policies: Arc<HashMap<String, Outbound>>,
) -> Result<()> {
    let mut first = [0u8; 1];
    let n = client.read(&mut first).await?;
    if n == 0 {
        return Ok(());
    }

    if first[0] == 0x05 {
        debug!("mixed: SOCKS5");
        socks5::handle_socks5(client, &first[..n], router, policies).await
    } else {
        debug!("mixed: HTTP");
        http::handle_http(client, &first[..n], router, policies).await
    }
}
