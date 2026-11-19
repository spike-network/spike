#[cfg(unix)]
mod lease;
#[cfg(unix)]
mod operation;

#[cfg(unix)]
fn main() -> std::process::ExitCode {
    let mut args = std::env::args().skip(1);
    let paths = operation::Paths::from_env();
    let reply = match args.next().as_deref() {
        Some("status") => paths.status(args.next().as_deref()),
        Some("history") => paths.history(args.next().as_deref()),
        _ => {
            eprintln!("usage: spike-apply status [operation-id] | history [limit]");
            return std::process::ExitCode::from(2);
        }
    };
    reply.print()
}

#[cfg(not(unix))]
fn main() -> std::process::ExitCode {
    eprintln!("spike-apply requires a Unix host");
    std::process::ExitCode::from(2)
}
