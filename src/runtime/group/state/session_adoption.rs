//! Tunnel sessions carried across a profile reload.
//!
//! A WireGuard or Tailscale session holds a handshake, a daemon and a login.
//! When a reload leaves a tunnel policy's line, its own section and its
//! underlying chain unchanged, the replacement engine shares the running
//! session instead of starting another. The session is pooled under the new
//! engine's scope while the new snapshot is prepared; its policy-routed
//! transports move to the new engine when that snapshot becomes active.

use crate::runtime::outbound::{self, tailscale, wireguard};
use std::sync::Arc;

pub(in crate::runtime::group) enum AdoptedSession {
    WireGuard {
        policy: String,
        underlying: Option<String>,
        config: Arc<wireguard::WireGuardConfig>,
        dial_options: outbound::DialOptions,
        adoption: wireguard::SessionAdoption,
    },
    Tailscale {
        policy: String,
        underlying: Option<String>,
        /// Pooled under the scope traffic dials use, not the warm-up scope.
        dialed: bool,
        rebinding: tailscale::SessionRebinding,
    },
}
