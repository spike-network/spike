//! Standalone connection snapshot contention benchmark.
//!
//! Run with `cargo bench --features bench-internals --bench connection_contention`.

fn main() {
    for live_count in [10_000, 50_000] {
        for readers in [0, 1, 3, 10] {
            let report = spike_core::runtime::bench::connection_log::contention::run(
                live_count, readers, 256,
            );
            println!("{}", serde_json::to_string(&report).unwrap());
        }
    }
}
