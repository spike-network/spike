#[test]
fn shared_transport_has_no_runtime_policy_or_protocol_dependencies() {
    for (name, source) in [
        (
            "lib",
            include_str!("../../crates/spike-transport/src/lib.rs"),
        ),
        (
            "stream",
            include_str!("../../crates/spike-transport/src/stream/stream.rs"),
        ),
        (
            "datagram",
            include_str!("../../crates/spike-transport/src/stream/datagram.rs"),
        ),
        (
            "socket",
            include_str!("../../crates/spike-transport/src/socket/socket.rs"),
        ),
        (
            "tls",
            include_str!("../../crates/spike-transport/src/crypto/tls.rs"),
        ),
        (
            "tcp_retransmission",
            include_str!("../../crates/spike-transport/src/stream/tcp_retransmission.rs"),
        ),
    ] {
        // Keep policy/protocol imports out even if dependencies are added later.
        assert!(
            !source.contains("crate::runtime::"),
            "{name} imports the parent runtime"
        );
        assert!(
            !source.contains("super::super::"),
            "{name} bypasses the transport boundary"
        );
        assert!(
            !source.contains("quinn::"),
            "{name} imports the QUIC adapter"
        );
    }
}
