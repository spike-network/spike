//! Shared transport mechanics used by Spike's runtime.
//!
//! This crate deliberately contains no policy resolution, routing state, or
//! concrete proxy protocol.  Routing and policy stay in `spike-core`, while
//! protocol implementations may live in core or a dedicated protocol crate.

#[path = "crypto/client_random.rs"]
mod client_random;
#[path = "stream/datagram.rs"]
mod datagram;
#[path = "crypto/ech/mod.rs"]
pub mod ech;
#[path = "crypto/fingerprint/mod.rs"]
mod fingerprint;
#[path = "crypto/hpke/mod.rs"]
mod hpke;
#[cfg(target_os = "linux")]
#[path = "crypto/ktls.rs"]
mod ktls;
#[path = "crypto/reality/mod.rs"]
pub mod reality;
#[cfg(any(target_os = "linux", windows, test))]
#[path = "route/route_cache.rs"]
mod route_cache;
#[cfg(target_os = "linux")]
#[path = "route/route_interface.rs"]
mod route_interface;
pub mod simd;
#[path = "socket/socket.rs"]
mod socket;
#[cfg(any(unix, windows))]
#[path = "socket/socket_interface.rs"]
mod socket_interface;
#[path = "stream/stream.rs"]
mod stream;
#[path = "socket/tasks.rs"]
pub mod tasks;
#[path = "stream/tcp_connection.rs"]
mod tcp_connection;
#[path = "stream/tcp_retransmission.rs"]
mod tcp_retransmission;
#[cfg(any(test, feature = "test-support"))]
pub mod test_clock;
#[path = "crypto/tls.rs"]
mod tls;
#[path = "stream/traffic.rs"]
mod traffic;
#[cfg(unix)]
#[path = "socket/udp_interface.rs"]
mod udp_interface;
#[cfg(windows)]
#[path = "socket/udp_interface_windows.rs"]
mod udp_interface;
#[path = "stream/udp_traffic.rs"]
mod udp_traffic;
#[cfg(any(windows, test))]
#[path = "route/windows_interface_policy.rs"]
mod windows_interface_policy;
#[cfg(any(windows, test))]
#[path = "route/windows_packet_info.rs"]
mod windows_packet_info;
#[cfg(windows)]
#[path = "route/windows_route_interface.rs"]
mod windows_route_interface;

pub use client_random::ClientRandomRule;
pub use datagram::{
    DatagramFeedback, DatagramObserver, PolicyDatagram, PolicyDatagramReceiver,
    PolicyDatagramSender, UdpSessionPacket,
};
pub use fingerprint::ClientFingerprint;
#[cfg(target_os = "linux")]
pub use ktls::{KtlsSocket, KtlsStream};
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
pub use stream::{
    AnyStream, AsyncRw, GuardedStream, OutboundRoute, finish_pending_write, format_route_chain,
};
pub use tcp_connection::TcpConnection;
pub use tcp_retransmission::{
    TcpRetransmissionObservation, TcpRetransmissionSample, TcpRetransmissionSource,
    TcpRetransmissionTelemetry, collect,
};
pub use tls::{
    TlsClientIdentity, TlsConfig, TlsSettings, cached_tls_config_alpn,
    cached_tls_config_alpn_with_identity, resolve_sni, stream_tls_provider,
    wrap_tls_stream_negotiated, wrap_tls_stream_proxy_configured,
    wrap_tls_stream_proxy_configured_with_identity,
};
pub use traffic::{
    CounterResolution, MeteredStream, PhysicalTrafficCounters, PhysicalTrafficSnapshot,
    StreamTrafficObserver, TcpTrafficContext,
};
#[cfg(any(unix, windows))]
pub use udp_interface::{ReceivedUdpPacket, UdpInterfaceReceiver};
pub use udp_traffic::{MeteredUdpSocket, UdpTrafficContext, UdpTrafficObserver};
#[cfg(windows)]
pub use windows_route_interface::routed_interface;
