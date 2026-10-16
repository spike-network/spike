//! Standalone TUN packet driver benchmark.
//!
//! Run with `cargo bench --features bench-internals --bench tun_driver`,
//! optionally followed by `-- <scenario>...` to select scenarios by name.

#[cfg(any(target_os = "linux", target_os = "macos"))]
use spike_core::runtime::bench::tun::driver;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::time::Duration;

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn main() {
    eprintln!("the TUN driver benchmark needs Linux or macOS");
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    // Only `cargo bench` passes `--bench`; under `cargo test`, each scenario
    // gets a short smoke run instead of a measurement.
    let (idle_flow_counts, duration): (&[usize], _) =
        if arguments.iter().any(|argument| argument == "--bench") {
            (&[0, 1_024, 4_096], Duration::from_secs(2))
        } else {
            (&[0], Duration::from_millis(100))
        };
    let filters: Vec<&str> = arguments
        .iter()
        .filter(|argument| !argument.starts_with('-'))
        .map(String::as_str)
        .collect();
    for scenario in driver::Scenario::ALL {
        let name = serde_json::to_value(scenario).unwrap();
        let name = name.as_str().unwrap();
        if !filters.is_empty() && !filters.iter().any(|filter| name.contains(filter)) {
            continue;
        }
        for &idle_flows in idle_flow_counts {
            let report = driver::run(scenario, idle_flows, duration);
            println!("{}", serde_json::to_string(&report).unwrap());
        }
    }
}
