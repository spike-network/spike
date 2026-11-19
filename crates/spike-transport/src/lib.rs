//! Shared transport mechanics used by Spike's runtime.
//!
//! This crate deliberately contains no policy resolution, routing state, or
//! concrete proxy protocol.  Routing and policy stay in `spike-core`, while
//! protocol implementations may live in core or a dedicated protocol crate.

mod datagram;
pub mod ech;
mod hpke;
pub mod reality;
#[cfg(any(target_os = "linux", windows, test))]
mod route_cache;
#[cfg(target_os = "linux")]
mod route_interface;
mod socket;
#[cfg(any(unix, windows))]
mod socket_interface;
mod stream;
pub mod tasks;
mod tcp_connection;
mod tcp_retransmission;
mod tls;
mod traffic;
#[cfg(unix)]
mod udp_interface;
#[cfg(windows)]
#[path = "udp_interface_windows.rs"]
mod udp_interface;
mod udp_traffic;
#[cfg(any(windows, test))]
mod windows_interface_policy;
#[cfg(any(windows, test))]
mod windows_packet_info;
#[cfg(windows)]
mod windows_route_interface;

pub use datagram::{DatagramFeedback, DatagramObserver, PolicyDatagram, UdpSessionPacket};
#[cfg(target_os = "linux")]
pub use route_interface::routed_interface;
pub use socket::{
    DialOptions, EcnMode, InterfaceBinding, IpVersion, MAX_TCP_DIAL_CANDIDATES,
    PhysicalDialIdentity, bind_udp_socket, bind_udp_socket_std,
    bind_udp_socket_with_preferred_address, connect_candidates, interface_index_by_name,
    interleave_address_families, interleave_families_limited, order_dial_candidates,
};
#[cfg(any(unix, windows))]
pub use socket_interface::SocketInterface;
#[cfg(unix)]
pub use socket_interface::last_outbound_interface;
pub use stream::{AnyStream, AsyncRw, OutboundRoute, finish_pending_write, format_route_chain};
pub use tcp_connection::TcpConnection;
pub use tcp_retransmission::{
    TcpRetransmissionObservation, TcpRetransmissionSample, TcpRetransmissionSource,
    TcpRetransmissionTelemetry, collect,
};
pub use tls::{
    TlsClientIdentity, TlsSettings, cached_tls_config_alpn, cached_tls_config_alpn_with_identity,
    resolve_sni, wrap_tls_stream_negotiated, wrap_tls_stream_proxy_configured,
    wrap_tls_stream_proxy_configured_with_identity,
};
pub use traffic::{
    MeteredStream, PhysicalTrafficCounters, PhysicalTrafficSnapshot, StreamTrafficObserver,
    TcpTrafficContext,
};
#[cfg(any(unix, windows))]
pub use udp_interface::{ReceivedUdpPacket, UdpInterfaceReceiver};
pub use udp_traffic::{MeteredUdpSocket, UdpTrafficContext, UdpTrafficObserver};
#[cfg(windows)]
pub use windows_route_interface::routed_interface;
