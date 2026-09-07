use std::path::PathBuf;

pub fn spike_binary() -> PathBuf {
    std::env::var_os("SPIKE_TEST_SPIKE_BINARY")
        .or_else(|| std::env::var_os("SPIKE_INTEROP_SPIKE_BINARY"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_spike")))
}
