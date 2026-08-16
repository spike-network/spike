//! Static guard for the isolated privileged TUN CI layer.

const WORKFLOW: &str = include_str!("../.github/workflows/ci.yml");

#[test]
fn ci_runs_only_when_manually_dispatched() {
    assert!(WORKFLOW.contains("on:\n  workflow_dispatch:\n"));
    assert!(!WORKFLOW.contains("\n  push:"));
    assert!(!WORKFLOW.contains("\n  pull_request:"));
}

#[test]
fn ci_runs_tun_lifecycle_only_in_a_disposable_network_namespace() {
    for required in [
        "tun-device:",
        "test -c /dev/net/tun",
        "cargo test --locked --test tun_device_linux --no-run",
        "cargo test --locked --test tun_tcp_linux --no-run",
        "cargo test --locked --test tun_udp_linux --no-run",
        "cargo test --locked --test tun_dns_linux --no-run",
        "cargo test --locked --test tun_route_linux --no-run",
        "cargo test --locked --test tun_loop_linux --no-run",
        "cargo test --locked --test tproxy_linux --no-run",
        "sudo apt-get install --yes nftables",
        "command -v nft",
        "sudo ip netns add",
        "sudo ip -n \"${namespace}\" link set lo up",
        "sudo ip netns exec",
        "SPIKE_PRIVILEGED_TESTS=1",
        "privileged_tun_device_lifecycle",
        "privileged_tun_tcp_roundtrip_half_close_backpressure_and_cancellation",
        "privileged_tun_udp_datagram_dns_and_idle_recovery",
        "privileged_tun_dns_udp_tcp_real_fake_and_truncation",
        "privileged_tun_routes_reload_rollback_and_crash_recovery",
        "privileged_loop_peer_services",
        "privileged_tun_outbound_loop_exclusion",
        "privileged_tproxy_peer_service",
        "privileged_tproxy_tcp_udp_managed_manual_and_recovery",
        "SPIKE_TPROXY_PEER_ADDRESS",
        "SPIKE_TPROXY_CLIENT_INTERFACE",
        "SPIKE_TPROXY_GATEWAY_INTERFACE",
        "SPIKE_TPROXY_GATEWAY_CLIENT_NAMESPACE",
        "SPIKE_TPROXY_GATEWAY_CLIENT_MAC",
        "SPIKE_TPROXY_READY_FILE",
        "type veth peer",
        "client_address_v6=\"2001:db8:200::1/64\"",
        "peer_address_v6=\"2001:db8:200::2/64\"",
        "gateway_address_v6=\"2001:db8:201::1/64\"",
        "gateway_peer_address_v6=\"2001:db8:201::2/64\"",
        "-6 route add \"${gateway_peer_address_v6%/*}\"",
        "SPIKE_LOOP_PEER_INTERFACE",
        "SPIKE_LOOP_PEER_ADDRESS_V6",
        "SPIKE_LOOP_GATEWAY_INTERFACE",
        "SPIKE_LOOP_GATEWAY_CLIENT_NAMESPACE",
        "gateway_namespace=",
        "route add \"${gateway_peer_address%/*}\"",
        "net.ipv4.ip_forward=1",
        "net.ipv6.conf.all.forwarding=1",
        "net.ipv4.ping_group_range",
        "trap cleanup EXIT",
        "sudo ip netns delete",
        "endurance_rounds=3",
        "for endurance_round in $(seq 1 \"${endurance_rounds}\")",
        "capture interface leaked after endurance round",
        "Spike process leaked after endurance round",
    ] {
        assert!(WORKFLOW.contains(required), "missing `{required}`");
    }

    assert!(!WORKFLOW.contains("cargo test --test tun_device_linux -- --ignored"));
    assert!(!WORKFLOW.contains("cargo test --test tun_tcp_linux -- --ignored"));
    assert!(!WORKFLOW.contains("cargo test --test tun_udp_linux -- --ignored"));
    assert!(!WORKFLOW.contains("cargo test --test tun_dns_linux -- --ignored"));
    assert!(!WORKFLOW.contains("cargo test --test tun_route_linux -- --ignored"));
    assert!(!WORKFLOW.contains("cargo test --test tun_loop_linux -- --ignored"));
    assert!(!WORKFLOW.contains("cargo test --test tproxy_linux -- --ignored"));
}
