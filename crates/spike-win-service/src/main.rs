#[cfg(windows)]
fn main() -> std::process::ExitCode {
    spike_win_service::windows::main()
}

#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    eprintln!("spike-service only runs on Windows");
    std::process::ExitCode::FAILURE
}
