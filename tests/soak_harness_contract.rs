use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

const HARNESS: &str = include_str!("../scripts/interop-soak.sh");
const BUNDLE_BUILDER: &str = include_str!("../scripts/build-interop-soak-bundle.sh");
const SHADOWSOCKS_TESTS: &str = include_str!("../crates/spike-app/tests/interop_shadowsocks.rs");

/// `suite|family|feature|test_target|test_name|workloads` entries.
fn case_registry() -> Vec<Vec<&'static str>> {
    let registry = HARNESS
        .split("readonly cases=(")
        .nth(1)
        .and_then(|body| body.split_once("\n)"))
        .map(|(body, _)| body)
        .expect("case registry");
    registry
        .lines()
        .filter_map(|line| line.trim().strip_prefix('"')?.strip_suffix('"'))
        .map(|entry| {
            let fields = entry.split('|').collect::<Vec<_>>();
            assert_eq!(fields.len(), 6, "invalid case: {entry}");
            assert!(!fields.iter().any(|field| field.is_empty()), "{entry}");
            fields
        })
        .collect()
}

fn app_test_source(target: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("crates/spike-app/tests")
        .join(format!("{target}.rs"));
    std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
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
    // Every case is time-bounded and the campaign always cleans up after itself.
    assert!(HARNESS.contains("timeout --signal=TERM --kill-after=30s"));
    assert!(HARNESS.contains("trap cleanup_campaign EXIT"));
}

#[test]
fn bundle_builder_exports_shadowsocks_sip003_fixture() {
    assert!(BUNDLE_BUILDER.contains("crates/spike-app/tests/support/sip003_passthrough.rs"));
    assert!(BUNDLE_BUILDER.contains("testdata/interop/bin/sip003-passthrough"));
    assert!(SHADOWSOCKS_TESTS.contains("testdata/interop/bin/sip003-passthrough"));
}

#[test]
fn soak_cases_name_existing_endurance_tests() {
    // libtest exits successfully when `--exact` matches nothing, so a renamed
    // test would otherwise silently drop out of the soak campaign.
    for fields in case_registry() {
        let (target, test) = (fields[3], fields[4]);
        assert!(
            app_test_source(target).contains(&format!("fn {test}(")),
            "soak case {} runs missing test {target}::{test}",
            fields[0]
        );
    }
}

#[test]
fn bundled_tests_resolve_paths_at_runtime() {
    // Bundled test binaries run on another host, where compile-time paths from
    // the build machine do not exist.
    let mut targets: Vec<_> = case_registry()
        .into_iter()
        .map(|fields| fields[3])
        .collect();
    targets.sort_unstable();
    targets.dedup();
    let privileged =
        std::fs::read_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("crates/spike-app/tests"))
            .unwrap()
            .filter_map(|entry| {
                let name = entry.unwrap().file_name().into_string().unwrap();
                name.strip_suffix("_linux.rs")
                    .map(|stem| format!("{stem}_linux"))
            })
            .collect::<Vec<_>>();
    assert!(
        !privileged.is_empty(),
        "no privileged Linux test targets found"
    );
    for target in targets
        .iter()
        .copied()
        .chain(privileged.iter().map(String::as_str))
    {
        let source = app_test_source(target);
        for forbidden in [
            "env!(\"CARGO_MANIFEST_DIR\")",
            "env!(\"CARGO_BIN_EXE_spike\")",
        ] {
            assert!(!source.contains(forbidden), "{target} uses {forbidden}");
        }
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
    let mut cases = BTreeMap::new();
    for fields in case_registry() {
        assert!(cases.insert(fields[0], fields[5]).is_none(), "{fields:?}");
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
