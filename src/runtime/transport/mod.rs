//! Compatibility paths for shared transport mechanics.
//!
//! Implementations live in `spike-transport`; routing, resolution and policy
//! state stay in core. These modules preserve the existing crate-local paths
//! while keeping the transport crate independent from core.

pub(crate) mod datagram {
    pub(crate) use spike_transport::UdpSessionPacket;
    pub(crate) use spike_transport::{DatagramFeedback, DatagramObserver, PolicyDatagram};
}

pub(crate) mod socket {
    #[allow(unused_imports)]
    pub(crate) use crate::runtime::outbound::EcnUdpSocket;
    #[cfg(test)]
    pub(crate) use spike_transport::interleave_address_families;
    #[allow(unused_imports)]
    pub use spike_transport::{DialOptions, EcnMode, InterfaceBinding, IpVersion};
    pub(crate) use spike_transport::{
        MAX_TCP_DIAL_CANDIDATES, PhysicalDialIdentity, bind_udp_socket, bind_udp_socket_std,
        connect_candidates, interleave_families_limited, order_dial_candidates,
    };
}

pub(crate) mod stream {
    pub(crate) use spike_transport::finish_pending_write;
    #[allow(unused_imports)]
    pub use spike_transport::{AnyStream, AsyncRw, OutboundRoute, format_route_chain};
}

pub(crate) mod tcp_retransmission {
    pub(crate) use spike_transport::{
        TcpRetransmissionObservation, TcpRetransmissionSample, TcpRetransmissionSource,
        TcpRetransmissionTelemetry, collect,
    };
}

pub(crate) mod tls {
    pub(crate) use spike_transport::{
        TlsClientIdentity, cached_tls_config_alpn, cached_tls_config_alpn_with_identity,
        resolve_sni, wrap_tls_stream_negotiated, wrap_tls_stream_proxy_configured,
        wrap_tls_stream_proxy_configured_with_identity,
    };
}

pub(crate) use datagram::PolicyDatagram;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compatibility_paths_keep_shared_type_identity() {
        let options: socket::DialOptions = spike_transport::DialOptions::default();
        let _: spike_transport::PhysicalDialIdentity = options.physical_identity();
        let (inner, _) = tokio::io::duplex(1);
        let mut wrapped: stream::AnyStream = spike_transport::AnyStream::new(inner);
        wrapped.set_outbound_route(vec!["Entry".into(), "DIRECT".into()], "DIRECT".into());
        let route: &stream::OutboundRoute = wrapped.outbound_route().unwrap();
        assert_eq!(route.node(), "DIRECT");
        assert_eq!(route.policy_chain(), ["Entry", "DIRECT"]);
    }
}
