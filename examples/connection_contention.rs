//! Run with `cargo run --release --features bench-internals --example connection_contention`.

#[cfg(feature = "bench-internals")]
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

#[cfg(not(feature = "bench-internals"))]
fn main() {
    eprintln!("enable bench-internals to run this benchmark");
    std::process::exit(2);
}
