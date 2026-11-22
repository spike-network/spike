#[cfg(unix)]
mod activation;
#[cfg(unix)]
mod configuration;
#[cfg(unix)]
mod core_journal;
#[cfg(unix)]
mod core_transition;
#[cfg(unix)]
mod digest;
#[cfg(unix)]
mod journal;
#[cfg(unix)]
mod lease;
#[cfg(unix)]
mod operation;
#[cfg(unix)]
mod outcome;
#[cfg(unix)]
mod private_file;
#[cfg(unix)]
mod profile;
#[cfg(unix)]
mod proof;
#[cfg(unix)]
mod publication;
#[cfg(unix)]
mod query;
#[cfg(unix)]
mod release;
#[cfg(unix)]
mod signal;
#[cfg(unix)]
mod snapshot;
#[cfg(unix)]
mod source;
#[cfg(unix)]
mod subscription;
#[cfg(unix)]
mod system;
#[cfg(unix)]
mod worker;

#[cfg(unix)]
fn main() -> std::process::ExitCode {
    let mut args = std::env::args().skip(1);
    let paths = operation::Paths::from_env();
    let reply = match args.next().as_deref() {
        Some("activate-coordinator") => {
            let destination = args.next().unwrap_or_default();
            activation::activate(&paths, std::path::Path::new(&destination))
        }
        Some("submit") => {
            let action = args.next().filter(|action| !action.is_empty());
            worker::submit(
                &paths,
                action.as_deref().unwrap_or("apply"),
                &args.next().unwrap_or_default(),
            )
        }
        Some("confirm") => worker::confirm(&paths, &args.next().unwrap_or_default()),
        Some("_supervise") => {
            return match lease::supervise(&paths.run, std::env::args_os().skip(2)) {
                Ok(code) => code.into(),
                Err(error) => {
                    eprintln!("could not supervise apply helper: {error}");
                    1.into()
                }
            };
        }
        Some("_run") => {
            let id = args.next().unwrap_or_default();
            let action = args.next().unwrap_or_default();
            return worker::run(&paths, &id, &action, &args.next().unwrap_or_default()).into();
        }
        Some("client-policy-version") => {
            println!("{}", u8::from(publication::supports_leases(&paths)));
            return 0.into();
        }
        Some("client-policy-publish") => {
            let args: Vec<_> = args.collect();
            let version = match args.get(2).map(String::as_str) {
                None | Some("0") => 0,
                Some("1") => 1,
                _ => return 1.into(),
            };
            if !(2..=3).contains(&args.len()) {
                return 2.into();
            }
            use std::path::Path;
            let Ok(digest) =
                publication::publish(Path::new(&args[0]), Path::new(&args[1]), version)
            else {
                return 1.into();
            };
            println!("{digest}");
            return 0.into();
        }
        Some("client-policy-activate") => {
            let args: Vec<_> = args.collect();
            if args.len() != 2 {
                return 2.into();
            }
            use std::path::Path;
            return if publication::activate(&paths, Some(Path::new(&args[0])), Path::new(&args[1])).is_ok() { 0 } else { 1 }.into();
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
        Some("preflight") => system::preflight(&paths),
        Some("status") => query::status(&paths, args.next().as_deref()),
        Some("history") => query::history(&paths, args.next().as_deref()),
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
