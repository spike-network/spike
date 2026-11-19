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
    #[cfg(test)]
    pub(crate) use spike_transport::interleave_address_families;
    pub(crate) use spike_transport::{
        MAX_TCP_DIAL_CANDIDATES, PhysicalDialIdentity, bind_udp_socket, connect_candidates,
        interface_index_by_name, interleave_families_limited, order_dial_candidates,
    };
}

pub(crate) mod tcp_retransmission {
    pub(crate) use spike_transport::{
        TcpRetransmissionObservation, TcpRetransmissionSample, TcpRetransmissionSource,
        TcpRetransmissionTelemetry, collect,
    };
}

pub(crate) mod tls {
    #[cfg(test)]
    pub(crate) use spike_transport::cached_tls_config_alpn_with_identity;
    pub(crate) use spike_transport::{
        TlsClientIdentity, TlsSettings, cached_tls_config_alpn, resolve_sni,
        wrap_tls_stream_negotiated, wrap_tls_stream_proxy_configured,
        wrap_tls_stream_proxy_configured_with_identity,
    };
}

pub(crate) use datagram::PolicyDatagram;
