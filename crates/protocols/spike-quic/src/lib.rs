//! Shared QUIC session, datagram, obfuscation, and HTTP capsule helpers.

#[path = "obfs/brutal.rs"]
pub mod brutal;
#[path = "session/common.rs"]
pub(crate) mod common;
#[path = "protocol/connect_udp.rs"]
pub mod connect_udp;
#[path = "socket/ecn_udp.rs"]
pub mod ecn_udp;
#[path = "obfs/gecko.rs"]
pub mod gecko;
pub mod h3_connect;
#[path = "protocol/hysteria2.rs"]
pub mod hysteria2;
#[cfg(any(target_os = "macos", windows))]
#[path = "socket/physical_udp.rs"]
mod physical_udp;
#[path = "socket/port_hopping.rs"]
pub mod port_hopping;
#[path = "session/proxy_headers.rs"]
pub mod proxy_headers;
#[path = "socket/quinn_datagram.rs"]
pub mod quinn_datagram;
#[path = "socket/resolver.rs"]
pub mod resolver;
#[path = "session/runtime.rs"]
pub mod runtime;
#[path = "obfs/salamander.rs"]
pub mod salamander;
#[path = "session/session.rs"]
pub mod session;
#[path = "protocol/tuic.rs"]
pub mod tuic;
#[path = "socket/udp_fragment.rs"]
mod udp_fragment;

#[cfg(feature = "bench-internals")]
#[doc(hidden)]
pub mod bench {
    pub fn salamander_obfuscate_into(psk: &[u8], plaintext: &[u8], out: &mut Vec<u8>) -> usize {
        crate::hysteria2::obfs_udp::bench_salamander_obfuscate_into(psk, plaintext, out).unwrap();
        out.len()
    }

    pub fn salamander_deobfuscate(psk: &[u8], packet: &[u8], out: &mut [u8]) -> usize {
        crate::salamander::deobfuscate(psk, packet, out).unwrap()
    }

    pub fn salamander_sample_packet(psk: &[u8], plaintext: &[u8]) -> Vec<u8> {
        crate::salamander::obfuscate(psk, plaintext).unwrap()
    }
}
