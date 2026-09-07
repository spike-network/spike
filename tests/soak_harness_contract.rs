use std::collections::BTreeMap;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

const HARNESS: &str = include_str!("../scripts/interop-soak.sh");
const BUNDLE_BUILDER: &str = include_str!("../scripts/build-interop-soak-bundle.sh");
const CAPTURE_HARNESS: &str = include_str!("../scripts/privileged-capture-endurance.sh");
const CI_WORKFLOW: &str = include_str!("../.github/workflows/ci.yml");
const H2_CONNECT_TESTS: &str = include_str!("../crates/spike-app/tests/interop_h2_connect.rs");
const H2_CONNECT_UDP_TESTS: &str =
    include_str!("../crates/spike-app/tests/interop_h2_connect_udp.rs");
const TRUST_TUNNEL_TESTS: &str = include_str!("../crates/spike-app/tests/interop_trust_tunnel.rs");
const MASQUE_TESTS: &str = include_str!("../crates/spike-app/tests/interop_masque.rs");
const STANDARD_PROXY_TESTS: &str =
    include_str!("../crates/spike-app/tests/interop_standard_proxy.rs");
const SHADOWSOCKS_TESTS: &str = include_str!("../crates/spike-app/tests/interop_shadowsocks.rs");
const EXTERNAL_TESTS: &str = include_str!("../crates/spike-app/tests/interop_external.rs");

fn async_test_body<'a>(source: &'a str, name: &str) -> &'a str {
    let signature = format!("async fn {name}()");
    source
        .split_once(&signature)
        .unwrap_or_else(|| panic!("missing test `{name}`"))
        .1
        .split("#[tokio::test")
        .next()
        .expect("test body")
}

fn readonly_value(name: &str) -> String {
    let double_prefix = format!("readonly {name}=\"");
    let ansi_prefix = format!("readonly {name}=$'");
    let line = HARNESS
        .lines()
        .find(|line| line.starts_with(&double_prefix) || line.starts_with(&ansi_prefix))
        .unwrap_or_else(|| panic!("missing readonly value `{name}`"));
    line.strip_prefix(&double_prefix)
        .and_then(|value| value.strip_suffix('"'))
        .or_else(|| {
            line.strip_prefix(&ansi_prefix)
                .and_then(|value| value.strip_suffix('\''))
        })
        .unwrap_or_else(|| panic!("invalid readonly value `{name}`"))
        .replace("\\t", "\t")
}

#[test]
fn soak_result_schema_is_versioned_and_stable() {
    assert_eq!(readonly_value("schema_version"), "6");
    assert_eq!(
        readonly_value("campaign_header"),
        [
            "schema_version",
            "campaign_id",
            "started_at_utc",
            "rounds",
            "duration_seconds",
            "runner_concurrency",
            "workload_concurrency",
            "workload_iterations",
            "case_duration_seconds",
            "long_connection_seconds",
            "restart_interval_seconds",
            "restart_every",
            "sample_interval_seconds",
            "settle_seconds",
            "warmup_seconds",
            "cargo_profile",
            "execution_mode",
            "netem_delay_ms",
            "netem_loss_percent",
            "protocols",
            "stability_gate",
            "max_final_fd_growth",
            "max_final_rss_growth_kib",
            "max_final_task_growth",
        ]
        .join("\t")
    );
    assert_eq!(
        readonly_value("result_header"),
        [
            "schema_version",
            "campaign_id",
            "round",
            "suite",
            "family",
            "workloads",
            "status",
            "exit_code",
            "started_at_utc",
            "finished_at_utc",
            "duration_seconds",
            "sample_count",
            "baseline_sample_count",
            "final_sample_count",
            "process_count",
            "initial_fd_count",
            "final_fd_count",
            "peak_fd_count",
            "initial_rss_kib",
            "final_rss_kib",
            "peak_rss_kib",
            "max_process_rss_growth_kib",
            "initial_os_task_count",
            "final_os_task_count",
            "peak_os_task_count",
            "log_path",
        ]
        .join("\t")
    );
    assert_eq!(
        readonly_value("sample_header"),
        [
            "schema_version",
            "campaign_id",
            "round",
            "suite",
            "observed_at_utc",
            "pid",
            "fd_count",
            "rss_kib",
            "os_task_count",
            "phase",
        ]
        .join("\t")
    );
}

#[test]
fn soak_harness_exposes_required_endurance_controls() {
    for variable in [
        "SPIKE_SOAK_DURATION_SECONDS",
        "SPIKE_SOAK_CASE_DURATION_SECONDS",
        "SPIKE_SOAK_RUNNER_CONCURRENCY",
        "SPIKE_SOAK_WORKLOAD_CONCURRENCY",
        "SPIKE_SOAK_WORKLOAD_ITERATIONS",
        "SPIKE_SOAK_LONG_CONNECTION_SECONDS",
        "SPIKE_SOAK_RESTART_INTERVAL_SECONDS",
        "SPIKE_SOAK_RESTART_EVERY",
        "SPIKE_SOAK_SAMPLE_INTERVAL_SECONDS",
        "SPIKE_SOAK_SETTLE_SECONDS",
        "SPIKE_SOAK_WARMUP_SECONDS",
        "SPIKE_SOAK_NETEM_DELAY_MS",
        "SPIKE_SOAK_NETEM_LOSS_PERCENT",
        "SPIKE_SOAK_STABILITY_GATE",
        "SPIKE_SOAK_MAX_FINAL_FD_GROWTH",
        "SPIKE_SOAK_MAX_FINAL_RSS_GROWTH_KIB",
        "SPIKE_SOAK_MAX_FINAL_TASK_GROWTH",
    ] {
        assert!(HARNESS.contains(variable), "missing {variable}");
    }
    for behavior in [
        "sample_processes()",
        "netem_controller()",
        "cleanup_case()",
        "cleanup_campaign()",
        "timeout --signal=TERM --kill-after=30s",
        "trap cleanup_campaign EXIT",
    ] {
        assert!(HARNESS.contains(behavior), "missing {behavior}");
    }
    assert!(HARNESS.contains("if ((warmup_seconds > 0)); then"));
    assert!(HARNESS.contains("unset SPIKE_INTEROP_SOAK_WARMUP_SECONDS"));
    assert!(HARNESS.contains("[[ \",${workloads},\" == *\",netem,\"* ]]"));
    assert_eq!(
        HARNESS.matches("if ((netem_enabled == 1)); then").count(),
        2
    );
}

#[test]
fn netem_controller_tolerates_disappearing_owned_networks() {
    let (_, suffix) = HARNESS.split_once("netem_controller() {").unwrap();
    let (body, _) = suffix.split_once("\n}\n\ncleanup_netem() {").unwrap();

    assert_eq!(body.matches("docker network inspect").count(), 1);
    assert!(body.contains("network_metadata"));
    assert!(body.contains("2>/dev/null"));
    assert!(body.contains("IFS='|' read -r actual_run_id driver bridge_id"));
}

#[test]
fn soak_harness_stops_after_a_failed_round() {
    assert!(HARNESS.contains("round_has_failures()"));
    assert!(
        HARNESS
            .contains("if ((runner_failure_count != 0)) || round_has_failures \"${round}\"; then")
    );
    assert!(HARNESS.contains("NR > 1 && $7 != \"passed\" { failed = 1 }"));
}

#[test]
fn short_negative_cases_skip_the_resource_sample_gate() {
    assert!(HARNESS.contains("case_requires_resource_samples()"));
    assert!(HARNESS.contains("external-port-conflict)"));
    assert!(HARNESS.contains(
        "if ((stability_gate == 1 && status == 0)) && case_requires_resource_samples \"${suite}\"; then"
    ));
}

#[test]
fn bundle_builder_pins_and_exports_h2_udp_reference() {
    assert!(BUNDLE_BUILDER.contains(
        "golang:1.26.5-bookworm@sha256:0d327c83532d3cdeeeebab56ce85962bf09cb89545355b10207c7771b0c3713f"
    ));
    assert!(BUNDLE_BUILDER.contains("CGO_ENABLED=0 /usr/local/go/bin/go build -trimpath"));
    assert!(BUNDLE_BUILDER.contains("artifacts.tsv"));
    assert!(HARNESS.contains("SPIKE_INTEROP_H2_CONNECT_UDP_REFERENCE"));
}

#[test]
fn bundle_builder_exports_shadowsocks_sip003_fixture() {
    assert!(BUNDLE_BUILDER.contains("crates/spike-app/tests/support/sip003_passthrough.rs"));
    assert!(BUNDLE_BUILDER.contains("testdata/interop/bin/sip003-passthrough"));
    assert!(SHADOWSOCKS_TESTS.contains("testdata/interop/bin/sip003-passthrough"));
}

#[test]
fn bundle_builder_pins_and_exports_trust_tunnel_reference() {
    assert!(
        BUNDLE_BUILDER.contains("48802662bc745aed60207c6ed6465d9fed428b1e53532045689d89bcad19bdd9")
    );
    assert!(
        BUNDLE_BUILDER.contains(
            "TrustTunnel/releases/download/v1.0.33/trusttunnel-v1.0.33-linux-x86_64.tar.gz"
        )
    );
    assert!(HARNESS.contains("SPIKE_INTEROP_TRUST_TUNNEL_ENDPOINT"));
}

#[test]
fn bundle_builder_pins_and_exports_masque_references() {
    for value in [
        "github.com/quic-go/masque-go/cmd/proxy@v0.4.0",
        "h1:7elD7yLRK2+84IUWtrfxqzJVu3o+6wNQzpOpBjlCGcU=",
        "SPIKE_INTEROP_MASQUE_PROXY",
        "SPIKE_INTEROP_MASQUE_MATRIX_REFERENCE",
        "SPIKE_INTEROP_MASQUE_MATRIX_REFERENCE_LINUX_AMD64",
    ] {
        assert!(
            BUNDLE_BUILDER.contains(value) || HARNESS.contains(value),
            "missing {value}"
        );
    }
}

#[test]
fn bundle_builder_pins_and_exports_tailscale_reference() {
    for value in [
        "tailscale.com/cmd/derper@v1.102.2",
        "h1:K0TJMOFv0F9aJDSjM/C2uVtrwnLn+ek22c42x61FXeA=",
        "SPIKE_INTEROP_TAILSCALE_DERPER",
        "testdata/interop/bin/derper",
    ] {
        assert!(
            BUNDLE_BUILDER.contains(value) || HARNESS.contains(value),
            "missing {value}"
        );
    }
}

#[test]
fn bundled_endurance_fixtures_resolve_manifest_at_runtime() {
    for source in [
        H2_CONNECT_TESTS,
        H2_CONNECT_UDP_TESTS,
        TRUST_TUNNEL_TESTS,
        MASQUE_TESTS,
        STANDARD_PROXY_TESTS,
        SHADOWSOCKS_TESTS,
        EXTERNAL_TESTS,
        include_str!("../crates/spike-app/tests/interop_tailscale.rs"),
        include_str!("../crates/spike-app/tests/interop_ssh.rs"),
        include_str!("../crates/spike-app/tests/interop_wireguard.rs"),
    ] {
        assert!(!source.contains("env!(\"CARGO_MANIFEST_DIR\")"));
    }
    for (source, test) in [
        (H2_CONNECT_TESTS, "h2_connect_mux_endurance"),
        (TRUST_TUNNEL_TESTS, "trust_tunnel_h2_endurance"),
        (STANDARD_PROXY_TESTS, "standard_proxy_chain_endurance"),
        (SHADOWSOCKS_TESTS, "shadowsocks_chain_endurance"),
    ] {
        let body = async_test_body(source, test);
        assert!(body.contains("interop::manifest_dir()"), "{test}");
        assert!(!body.contains("env!(\"CARGO_MANIFEST_DIR\")"), "{test}");
    }
}

#[test]
fn bundled_endurance_uses_runtime_spike_binary() {
    for source in [
        H2_CONNECT_TESTS,
        H2_CONNECT_UDP_TESTS,
        TRUST_TUNNEL_TESTS,
        MASQUE_TESTS,
        STANDARD_PROXY_TESTS,
        SHADOWSOCKS_TESTS,
        EXTERNAL_TESTS,
        include_str!("../crates/spike-app/tests/interop_tailscale.rs"),
        include_str!("../crates/spike-app/tests/interop_ssh.rs"),
        include_str!("../crates/spike-app/tests/interop_wireguard.rs"),
    ] {
        assert!(source.contains("interop::spike_binary()"));
        assert!(!source.contains("env!(\"CARGO_BIN_EXE_spike\")"));
    }
}

#[test]
fn privileged_linux_tests_use_runtime_spike_binary() {
    for source in [
        include_str!("../crates/spike-app/tests/tun_device_linux.rs"),
        include_str!("../crates/spike-app/tests/tun_tcp_linux.rs"),
        include_str!("../crates/spike-app/tests/tun_udp_linux.rs"),
        include_str!("../crates/spike-app/tests/tun_dns_linux.rs"),
        include_str!("../crates/spike-app/tests/tun_route_linux.rs"),
        include_str!("../crates/spike-app/tests/tun_loop_linux.rs"),
        include_str!("../crates/spike-app/tests/tproxy_linux.rs"),
    ] {
        assert!(source.contains("test_binary::spike_binary()"));
        assert!(!source.contains("env!(\"CARGO_BIN_EXE_spike\")"));
    }
}

#[test]
fn privileged_capture_ci_uses_the_shared_mode_matrix() {
    for value in [
        "capture: [tun, tproxy]",
        "SPIKE_CAPTURE_CASES",
        "scripts/privileged-capture-endurance.sh",
        "privileged-capture-${{ matrix.capture }}",
    ] {
        assert!(CI_WORKFLOW.contains(value), "missing {value}");
    }
    assert_eq!(
        CI_WORKFLOW
            .matches("scripts/privileged-capture-endurance.sh")
            .count(),
        1
    );
    assert!(!CI_WORKFLOW.contains("privileged_tun_device_lifecycle"));
}

#[test]
fn privileged_capture_harness_requires_only_selected_mode_binaries() {
    for value in [
        "if [[ \"${capture_cases}\" != tproxy ]]",
        "if [[ \"${capture_cases}\" != tun ]]",
        "require_binary TEST_BINARY",
        "require_binary TPROXY_TEST_BINARY",
    ] {
        assert!(CAPTURE_HARNESS.contains(value), "missing {value}");
    }
}

#[test]
fn direct_udp_endurance_uses_duration_schedule_and_session_churn() {
    let body = async_test_body(STANDARD_PROXY_TESTS, "direct_udp_endurance");
    for value in [
        "interop::SoakSchedule::start().await",
        "schedule.should_run()",
        "schedule.begin_measurement_if_ready().await",
        "schedule.finish().await",
        "assert_udp_round_trip",
        "drop(process)",
    ] {
        assert!(body.contains(value), "missing {value}");
    }
    assert!(HARNESS.contains("direct_udp_endurance"));
}

#[test]
fn explicit_inbound_endurance_covers_protocol_dispatch_and_authentication() {
    let body = async_test_body(STANDARD_PROXY_TESTS, "explicit_proxy_inbound_endurance");
    for value in [
        "interop::SoakSchedule::start().await",
        "schedule.should_run()",
        "schedule.begin_measurement_if_ready().await",
        "schedule.finish().await",
        "assert_authenticated_http_echo",
        "assert_absolute_http_round_trip",
        "assert_socks5_tcp_round_trip",
        "assert_udp_round_trip_with_credentials",
        "assert_socks5_auth_rejected",
        "process.mixed_port",
    ] {
        assert!(body.contains(value), "missing {value}");
    }
    assert!(HARNESS.contains("explicit_proxy_inbound_endurance"));
}

#[test]
fn dns_hijack_endurance_covers_dual_stack_fakes_and_persistence() {
    let body = async_test_body(
        include_str!("../crates/spike-app/tests/interop_dns.rs"),
        "dns_hijack_listener_endurance",
    );
    for value in [
        "interop::SoakSchedule::start().await",
        "schedule.should_run()",
        "schedule.begin_measurement_if_ready().await",
        "schedule.finish().await",
        "assert_hijack_listener_operation",
        "persistent_ipv4",
        "persistent_ipv6",
        "assert_eq!(persisted_after, persisted_before)",
    ] {
        assert!(body.contains(value), "missing {value}");
    }
    assert!(HARNESS.contains("dns_hijack_listener_endurance"));
}

#[test]
fn ssh_endurance_uses_duration_schedule_and_resource_markers() {
    let body = async_test_body(
        include_str!("../crates/spike-app/tests/interop_ssh.rs"),
        "ssh_channel_endurance",
    );
    for value in [
        "interop::SoakSchedule::start().await",
        "schedule.should_run()",
        "schedule.begin_measurement_if_ready().await",
        "schedule.finish().await",
    ] {
        assert!(body.contains(value), "missing {value}");
    }
    assert!(!body.contains("interop::soak_iterations()"));
}

#[test]
fn wireguard_endurance_uses_one_duration_and_resource_window() {
    let body = async_test_body(
        include_str!("../crates/spike-app/tests/interop_wireguard.rs"),
        "wireguard_l3_endurance",
    );
    for value in [
        "interop::SoakSchedule::start().await",
        "schedule.should_run()",
        "schedule.begin_measurement_if_ready().await",
        "schedule.finish().await",
        "drop(direct)",
        "drop(chained)",
        "let chained_client = KeyPair::generate()",
        "Some(endpoint_dns.address)",
    ] {
        assert!(body.contains(value), "missing {value}");
    }
    assert!(!body.contains("interop::soak_iterations()"));
    assert!(
        include_str!("../crates/spike-app/tests/interop_wireguard.rs")
            .contains("testdata/interop/shadowsocks-rust-aes128.json")
    );
    let final_marker = body.find("schedule.finish().await").unwrap();
    for process_drop in ["drop(direct)", "drop(chained)"] {
        assert!(
            body.find(process_drop).unwrap() > final_marker,
            "{process_drop} precedes final resource marker"
        );
    }
}

#[test]
fn resource_stats_ignore_partial_final_process_batches() {
    let path = std::env::temp_dir().join(format!(
        "spike-soak-resource-stats-{}-{}.tsv",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let header = readonly_value("sample_header");
    let rows = [
        "6\tc\t1\ts\t2026-01-01T00:00:00Z\t100\t10\t100\t1\tbaseline",
        "6\tc\t1\ts\t2026-01-01T00:00:00Z\t200\t20\t200\t2\tbaseline",
        "6\tc\t1\ts\t2026-01-01T00:00:01Z\t100\t11\t110\t2\tbaseline",
        "6\tc\t1\ts\t2026-01-01T00:00:01Z\t200\t21\t210\t3\tbaseline",
        "6\tc\t1\ts\t2026-01-01T00:00:02Z\t100\t12\t120\t3\tfinal",
        "6\tc\t1\ts\t2026-01-01T00:00:02Z\t200\t22\t220\t4\tfinal",
        "6\tc\t1\ts\t2026-01-01T00:00:03Z\t100\t13\t130\t4\tfinal",
        "6\tc\t1\ts\t2026-01-01T00:00:03Z\t200\t23\t230\t5\tfinal",
        // Cleanup raced the sampler after it recorded only one process. This
        // incomplete batch must not replace the preceding complete snapshot.
        "6\tc\t1\ts\t2026-01-01T00:00:04Z\t100\t100\t1000\t100\tfinal",
    ];
    std::fs::write(&path, format!("{header}\n{}\n", rows.join("\n"))).unwrap();
    let program = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/scripts/interop-soak-resource-stats.awk"
    );
    let output = Command::new("awk")
        .args(["-f", program])
        .arg(&path)
        .output()
        .unwrap();
    std::fs::remove_file(path).unwrap();
    assert!(output.status.success(), "{:?}", output.stderr);
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        "4 2 2 2 0 32 36 36 320 360 360 20 5 9 9"
    );
}

#[test]
fn soak_case_registry_has_unique_names_and_declared_workloads() {
    let registry = HARNESS
        .split("readonly cases=(")
        .nth(1)
        .and_then(|body| body.split_once("\n)"))
        .map(|(body, _)| body)
        .expect("case registry");
    let mut cases = BTreeMap::new();
    for line in registry.lines() {
        let line = line.trim();
        let Some(entry) = line
            .strip_prefix('"')
            .and_then(|line| line.strip_suffix('"'))
        else {
            continue;
        };
        let fields = entry.split('|').collect::<Vec<_>>();
        assert_eq!(fields.len(), 6, "invalid case: {entry}");
        assert!(!fields.iter().any(|field| field.is_empty()), "{entry}");
        assert!(cases.insert(fields[0], fields[5]).is_none(), "{entry}");
    }
    assert!(cases.len() >= 20, "unexpectedly small case registry");
    assert!(cases.values().any(|workloads| workloads.contains("tcp")));
    assert!(cases.values().any(|workloads| workloads.contains("udp")));
    assert!(
        cases
            .values()
            .any(|workloads| workloads.contains("long-connection"))
    );
    assert!(
        cases
            .values()
            .any(|workloads| workloads.contains("restart"))
    );
    assert_eq!(
        cases.get("external").copied(),
        Some("tcp,udp,concurrency,restart,process-group,fd,log,cleanup")
    );
    assert_eq!(
        cases.get("external-port-conflict").copied(),
        Some("port-conflict,cleanup")
    );
}
