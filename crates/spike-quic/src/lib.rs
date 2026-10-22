//! Shared QUIC session, datagram, obfuscation, and HTTP capsule helpers.

pub mod brutal;
pub mod connect_udp;
pub mod ecn_udp;
pub mod gecko;
pub mod h3_connect;
pub mod hysteria2;
#[cfg(any(target_os = "macos", windows))]
mod physical_udp;
pub mod port_hopping;
pub mod proxy_headers;
pub mod quinn_datagram;
pub mod resolver;
pub mod runtime;
pub mod salamander;
pub mod session;
pub mod tuic;
mod udp_fragment;
