#[cfg(unix)]
mod lease;
#[cfg(unix)]
mod operation;
#[cfg(unix)]
mod private_file;
#[cfg(unix)]
mod proof;
#[cfg(unix)]
mod snapshot;
#[cfg(unix)]
mod source;
#[cfg(unix)]
mod worker;

#[cfg(unix)]
fn main() -> std::process::ExitCode {
    let mut args = std::env::args().skip(1);
    let paths = operation::Paths::from_env();
    let reply = match args.next().as_deref() {
        Some("submit") => {
            let action = args.next().filter(|action| !action.is_empty());
            worker::submit(
                &paths,
                action.as_deref().unwrap_or("apply"),
                &args.next().unwrap_or_default(),
            )
        }
        Some("confirm") => worker::confirm(&paths, &args.next().unwrap_or_default()),
        Some("_run") => {
            let id = args.next().unwrap_or_default();
            let action = args.next().unwrap_or_default();
            return worker::run(&paths, &id, &action).into();
        }
        Some("snapshot-read") => {
            let target = args.next().unwrap_or_default();
            return if snapshot::read(&paths, std::path::Path::new(&target)).is_ok() {
                0
            } else {
                1
            }
            .into();
        }
        Some("source-fingerprint") => {
            let Ok(digest) = source::fingerprint(&paths, None) else {
                return 1.into();
            };
            println!("{digest}");
            return 0.into();
        }
        Some("status") => paths.status(args.next().as_deref()),
        Some("history") => paths.history(args.next().as_deref()),
        _ => {
            eprintln!(
                "usage: spike-apply submit [action] [arg] | status [operation-id] | history [limit] | confirm operation-id"
            );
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
