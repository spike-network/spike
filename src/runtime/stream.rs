//! Type-erased duplex stream for plain and encrypted outbounds.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Object-safe async read + write.
pub trait AsyncRw: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncRw for T {}

/// Outbound (or relay) stream that may be TCP, TLS, or AEAD-wrapped.
pub struct AnyStream {
    inner: Box<dyn AsyncRw>,
    route: Option<OutboundRoute>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OutboundRoute {
    pub policy_chain: Vec<String>,
    pub node: String,
}

/// Format a dial path as `A -> B -> Leaf (via U1::U2::U3)`.
///
/// `policy_chain` is the flat hop list recorded during dial (entry groups,
/// selected members, exit leaf, then any `underlying-proxy` hops). `node` is
/// the outer exit leaf that dials the target; hops after it become the `via`
/// segment joined with `::`.
///
/// Used by unit tests and as the shared formatter for dial-time chains.
/// Pre-dial logging uses [`format_route_chain_from_parts`] from explain.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn format_route_chain(policy_chain: &[String], node: &str) -> String {
    if policy_chain.is_empty() {
        return node.to_string();
    }
    let node_idx = policy_chain
        .iter()
        .rposition(|hop| hop.eq_ignore_ascii_case(node));
    match node_idx {
        Some(idx) if idx + 1 < policy_chain.len() => {
            let primary = policy_chain[..=idx].join(" -> ");
            let via = policy_chain[idx + 1..].join("::");
            format!("{primary} (via {via})")
        }
        _ => policy_chain.join(" -> "),
    }
}

/// Preview chain from explain-resolution (groups + leaf + underlying_chain).
pub(crate) fn format_route_chain_from_parts(
    policy_chain: &[String],
    final_node: Option<&str>,
    underlying_chain: &[String],
) -> String {
    if policy_chain.is_empty() {
        return String::new();
    }
    if let Some(node) = final_node {
        let mut primary = Vec::new();
        for hop in policy_chain {
            primary.push(hop.as_str());
            if hop.eq_ignore_ascii_case(node) {
                break;
            }
        }
        if !underlying_chain.is_empty() {
            return format!(
                "{} (via {})",
                primary.join(" -> "),
                underlying_chain.join("::")
            );
        }
        return primary.join(" -> ");
    }
    policy_chain.join(" -> ")
}

impl AnyStream {
    pub fn new<T: AsyncRw + 'static>(inner: T) -> Self {
        Self {
            inner: Box::new(inner),
            route: None,
        }
    }

    pub(crate) fn set_outbound_route(&mut self, policy_chain: Vec<String>, node: String) {
        self.route = Some(OutboundRoute { policy_chain, node });
    }

    pub(crate) fn outbound_route(&self) -> Option<&OutboundRoute> {
        self.route.as_ref()
    }
}

impl AsyncRead for AnyStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for AnyStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_route_chain_splits_underlying_with_via() {
        let chain = vec![
            "🔍 Google".into(),
            "🌐 Proxy".into(),
            "🇸🇬 Neo".into(),
            "🚅 Relay".into(),
            "🇭🇰 HK".into(),
            "🇭🇰 香港高级 IEPL 专线 3".into(),
        ];
        assert_eq!(
            format_route_chain(&chain, "🇸🇬 Neo"),
            "🔍 Google -> 🌐 Proxy -> 🇸🇬 Neo (via 🚅 Relay::🇭🇰 HK::🇭🇰 香港高级 IEPL 专线 3)"
        );
    }

    #[test]
    fn format_route_chain_without_underlying_is_arrows_only() {
        let chain = vec!["▶️ YouTube".into(), "DIRECT".into()];
        assert_eq!(format_route_chain(&chain, "DIRECT"), "▶️ YouTube -> DIRECT");
    }

    #[test]
    fn format_route_chain_from_parts_uses_underlying_chain() {
        let policy = vec![
            "Outer".into(),
            "Inner".into(),
            "Exit".into(),
            "Transport".into(),
            "Foundation".into(),
        ];
        let underlying = vec!["Transport".into(), "Foundation".into()];
        assert_eq!(
            format_route_chain_from_parts(&policy, Some("Exit"), &underlying),
            "Outer -> Inner -> Exit (via Transport::Foundation)"
        );
    }
}
