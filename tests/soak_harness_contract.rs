use std::collections::BTreeMap;

const HARNESS: &str = include_str!("../scripts/interop-soak.sh");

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
    assert_eq!(readonly_value("schema_version"), "5");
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
