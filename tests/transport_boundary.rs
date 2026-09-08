#[test]
fn shared_transport_has_no_runtime_policy_or_protocol_dependencies() {
    for (name, source) in [
        ("mod", include_str!("../src/runtime/transport/mod.rs")),
        ("stream", include_str!("../src/runtime/transport/stream.rs")),
        (
            "datagram",
            include_str!("../src/runtime/transport/datagram.rs"),
        ),
        ("socket", include_str!("../src/runtime/transport/socket.rs")),
        ("tls", include_str!("../src/runtime/transport/tls.rs")),
        (
            "tcp_retransmission",
            include_str!("../src/runtime/transport/tcp_retransmission.rs"),
        ),
    ] {
        // A lightweight guard until the compiler enforces this as a crate boundary.
        assert!(
            !source.contains("crate::runtime::"),
            "{name} imports the parent runtime"
        );
        assert!(
            !source.contains("super::super::"),
            "{name} bypasses the transport boundary"
        );
    }
}
