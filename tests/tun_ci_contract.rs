//! Static guard for the isolated privileged TUN CI layer.

const WORKFLOW: &str = include_str!("../.github/workflows/ci.yml");
const ENDURANCE_SCRIPT: &str = include_str!("../scripts/privileged-capture-endurance.sh");

#[test]
fn ci_runs_only_when_manually_dispatched() {
    assert!(WORKFLOW.contains("on:\n  workflow_dispatch:\n"));
    assert!(!WORKFLOW.contains("\n  push:"));
    assert!(!WORKFLOW.contains("\n  pull_request:"));
}

#[test]
fn ci_runs_tun_lifecycle_only_in_a_disposable_network_namespace() {
    for required in [
        "  capture:",
        "name: Privileged Linux capture (${{ matrix.capture }})",
        "capture: [tun, tproxy]",
        "CAPTURE_CASE: ${{ matrix.capture }}",
        "test -c /dev/net/tun",
        "DEBIAN_FRONTEND=noninteractive",
        "NEEDRESTART_MODE=a",
        "apt-get install --yes nftables iputils-ping",
        "cache-bin: \"false\"",
        ". scripts/ci-ensure-rustup.sh",
        "runs-on: [self-hosted, Linux, X64, groot]",
        "command -v nft",
        "command -v ping",
        "cargo build --locked --package spike-app --bin spike",
        "cargo test --locked --package spike-app --no-run --message-format=json",
        "--test tun_device_linux",
        "--test tun_tcp_linux",
        "--test tun_udp_linux",
        "--test tun_dns_linux",
        "--test tun_route_linux",
        "--test tun_loop_linux",
        "--test tproxy_linux",
        "export_test_binary TEST_BINARY tun_device_linux",
        "export_test_binary TPROXY_TEST_BINARY tproxy_linux",
        "SPIKE_CAPTURE_CASES=${CAPTURE_CASE}",
        "SPIKE_CAPTURE_ENDURANCE_ROUNDS=3",
        "scripts/privileged-capture-endurance.sh",
        "name: privileged-capture-${{ matrix.capture }}-${{ github.run_id }}-${{ github.run_attempt }}",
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

#[test]
fn privileged_capture_endurance_is_bounded_and_cleans_owned_resources() {
    for required in [
        "[[ \"${EUID}\" == 0 ]]",
        "[[ -c /dev/net/tun ]]",
        "SPIKE_TEST_SPIKE_BINARY",
        "SPIKE_CAPTURE_ENDURANCE_ROUNDS",
        "SPIKE_CAPTURE_ENDURANCE_DURATION_SECONDS",
        "SPIKE_CAPTURE_SAMPLE_INTERVAL_SECONDS",
        "SPIKE_CAPTURE_CASES",
        "ip netns add \"${namespace}\"",
        "type veth peer",
        "net.ipv4.ip_forward=1",
        "net.ipv4.conf.all.src_valid_mark=0",
        "net.ipv6.conf.all.forwarding=1",
        "net.ipv4.conf.all.rp_filter=0",
        "net.ipv4.conf.default.rp_filter=0",
        "privileged_tun_device_lifecycle",
        "privileged_tun_tcp_roundtrip_half_close_backpressure_and_cancellation",
        "privileged_tun_udp_datagram_dns_and_idle_recovery",
        "privileged_tun_dns_udp_tcp_real_fake_and_truncation",
        "privileged_tun_routes_reload_rollback_and_crash_recovery",
        "privileged_tun_outbound_loop_exclusion",
        "privileged_tproxy_tcp_udp_managed_manual_and_recovery",
        "capture interface leaked after endurance round",
        "nftables resources leaked after endurance round",
        "Spike processes leaked after endurance round",
        "process_count_before_cleanup=",
        "trap on_exit EXIT INT TERM",
        "ip netns delete",
    ] {
        assert!(ENDURANCE_SCRIPT.contains(required), "missing `{required}`");
    }
}
