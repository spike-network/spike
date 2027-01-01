#![cfg(feature = "bench-internals")]

use serde_json::{Value, json};
use spike_core::runtime::bench::router::{
    GatewayMatchCase, gateway_table, gateway_table_stats, match_gateway,
};
use std::hint::black_box;
use std::process::Command;
use std::time::Instant;

const WORKER_ENV: &str = "SPIKE_ROUTER_BENCH_RULE_COUNT";
const RESULT_PREFIX: &str = "ROUTER_BASELINE ";

fn percentile(sorted: &[u64], numerator: usize, denominator: usize) -> u64 {
    let index = sorted
        .len()
        .saturating_mul(numerator)
        .div_ceil(denominator)
        .saturating_sub(1)
        .min(sorted.len().saturating_sub(1));
    sorted[index]
}

fn measure(
    table: &spike_core::runtime::bench::router::GatewayTable,
    case: GatewayMatchCase,
    samples: usize,
) -> Value {
    for _ in 0..8 {
        black_box(match_gateway(black_box(table), case));
    }
    let started = Instant::now();
    let mut timings = Vec::with_capacity(samples);
    for _ in 0..samples {
        let sample_started = Instant::now();
        black_box(match_gateway(black_box(table), case));
        timings.push(sample_started.elapsed().as_nanos() as u64);
    }
    let elapsed_ns = started.elapsed().as_nanos().max(1) as u64;
    timings.sort_unstable();
    json!({
        "samples": samples,
        "requests_per_second": (samples as u64).saturating_mul(1_000_000_000) / elapsed_ns,
        "p50_ns": percentile(&timings, 50, 100),
        "p99_ns": percentile(&timings, 99, 100),
    })
}

#[cfg(target_os = "linux")]
fn resident_bytes() -> u64 {
    let pages = std::fs::read_to_string("/proc/self/statm")
        .ok()
        .and_then(|contents| contents.split_whitespace().nth(1)?.parse::<u64>().ok())
        .unwrap_or(0);
    // SAFETY: sysconf has no pointer arguments and only queries process state.
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    pages.saturating_mul(u64::try_from(page_size).unwrap_or(0))
}

#[cfg(not(target_os = "linux"))]
fn resident_bytes() -> u64 {
    #[cfg(target_os = "macos")]
    {
        let mut usage = std::mem::MaybeUninit::<libc::rusage>::zeroed();
        // SAFETY: usage points to writable storage for getrusage to initialize.
        if unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) } == 0 {
            // macOS reports ru_maxrss in bytes.
            return unsafe { usage.assume_init() }
                .ru_maxrss
                .try_into()
                .unwrap_or(0);
        }
    }
    0
}

#[test]
#[ignore = "invoked by router_performance_baseline in an isolated child process"]
fn router_performance_measurement_worker() {
    let rule_count = std::env::var(WORKER_ENV)
        .expect("worker rule count")
        .parse::<usize>()
        .expect("numeric worker rule count");
    let build_started = Instant::now();
    let table = gateway_table(rule_count);
    let build_ms = build_started.elapsed().as_millis() as u64;
    let stats = gateway_table_stats(&table);
    assert_eq!(
        match_gateway(&table, GatewayMatchCase::DomainLateHit),
        "PROXY"
    );
    assert_eq!(
        match_gateway(&table, GatewayMatchCase::CidrLateHit),
        "PROXY"
    );
    assert_eq!(
        match_gateway(&table, GatewayMatchCase::MissToFinal),
        "DIRECT"
    );
    assert_eq!(
        match_gateway(&table, GatewayMatchCase::DnsFailure),
        "DIRECT"
    );
    let samples = (2_000_000usize / rule_count).clamp(64, 2_000);
    let report = json!({
        "requested_rules": rule_count,
        "expanded_rules": stats.expanded_rules,
        "source_bytes": stats.source_bytes,
        "resident_bytes": resident_bytes(),
        "build_ms": build_ms,
        "domain_late_hit": measure(&table, GatewayMatchCase::DomainLateHit, samples),
        "cidr_late_hit": measure(&table, GatewayMatchCase::CidrLateHit, samples),
        "miss_to_final": measure(&table, GatewayMatchCase::MissToFinal, samples),
        "dns_failure": measure(&table, GatewayMatchCase::DnsFailure, samples),
    });
    println!("{RESULT_PREFIX}{report}");
}

fn metric(report: &Value, path: &[&str]) -> u64 {
    let mut value = report;
    for component in path {
        value = &value[*component];
    }
    value.as_u64().unwrap()
}

#[test]
#[ignore = "release-only large-rule baseline with intentionally wide CI guardrails"]
fn router_performance_baseline() {
    for rule_count in [1_000usize, 10_000, 100_000] {
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "router_performance_measurement_worker",
                "--nocapture",
            ])
            .env(WORKER_ENV, rule_count.to_string())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "router benchmark worker failed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout).unwrap();
        let line = stdout
            .lines()
            .find_map(|line| line.strip_prefix(RESULT_PREFIX))
            .expect("worker JSON report");
        let report: Value = serde_json::from_str(line).unwrap();
        println!("{RESULT_PREFIX}{report}");

        assert_eq!(metric(&report, &["expanded_rules"]), rule_count as u64 + 2);
        assert!(metric(&report, &["build_ms"]) < 120_000);
        assert!(metric(&report, &["resident_bytes"]) < 2 * 1024 * 1024 * 1024);
        assert!(metric(&report, &["domain_late_hit", "p99_ns"]) < 10_000_000);
        for case in ["cidr_late_hit", "miss_to_final", "dns_failure"] {
            assert!(metric(&report, &[case, "p99_ns"]) < 500_000_000);
            assert!(metric(&report, &[case, "requests_per_second"]) >= 2);
        }
    }
}
