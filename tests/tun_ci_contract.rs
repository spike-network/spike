//! Static guard for the isolated privileged TUN CI layer.

const WORKFLOW: &str = include_str!("../.github/workflows/ci.yml");

#[test]
fn ci_runs_tun_lifecycle_only_in_a_disposable_network_namespace() {
    for required in [
        "tun-device:",
        "test -c /dev/net/tun",
        "cargo test --locked --test tun_device_linux --no-run",
        "sudo ip netns add",
        "sudo ip netns exec",
        "SPIKE_PRIVILEGED_TESTS=1",
        "privileged_tun_device_lifecycle",
        "trap cleanup EXIT",
        "sudo ip netns delete",
    ] {
        assert!(WORKFLOW.contains(required), "missing `{required}`");
    }

    assert!(!WORKFLOW.contains("cargo test --test tun_device_linux -- --ignored"));
}
