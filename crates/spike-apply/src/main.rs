#[cfg(unix)]
#[path = "runtime/activation.rs"]
mod activation;
#[cfg(unix)]
#[path = "config/check_root.rs"]
mod check_root;
#[cfg(unix)]
#[path = "config/configuration.rs"]
mod configuration;
#[cfg(unix)]
#[path = "publish/coordinator.rs"]
mod coordinator;
#[cfg(unix)]
#[path = "journal/core_journal.rs"]
mod core_journal;
#[cfg(unix)]
#[path = "journal/core_transition.rs"]
mod core_transition;
#[cfg(unix)]
#[path = "config/digest.rs"]
mod digest;
#[cfg(unix)]
#[path = "journal/journal.rs"]
mod journal;
#[cfg(unix)]
#[path = "runtime/lease.rs"]
mod lease;
#[cfg(unix)]
#[path = "runtime/listener.rs"]
mod listener;
#[cfg(unix)]
#[path = "publish/luci.rs"]
mod luci;
#[cfg(unix)]
#[path = "runtime/operation.rs"]
mod operation;
#[cfg(unix)]
#[path = "runtime/outcome.rs"]
mod outcome;
#[cfg(unix)]
#[path = "publish/prepared.rs"]
mod prepared;
#[cfg(unix)]
#[path = "journal/private_file.rs"]
mod private_file;
#[cfg(unix)]
#[path = "publish/probe.rs"]
mod probe;
#[cfg(unix)]
#[path = "publish/product.rs"]
mod product;
#[cfg(unix)]
#[path = "config/profile.rs"]
mod profile;
#[cfg(unix)]
#[path = "journal/proof.rs"]
mod proof;
#[cfg(unix)]
#[path = "publish/publication.rs"]
mod publication;
#[cfg(unix)]
#[path = "publish/query.rs"]
mod query;
#[cfg(unix)]
#[path = "publish/release.rs"]
mod release;
#[cfg(unix)]
#[path = "runtime/signal.rs"]
mod signal;
#[cfg(unix)]
#[path = "config/snapshot.rs"]
mod snapshot;
#[cfg(unix)]
#[path = "config/source.rs"]
mod source;
#[cfg(unix)]
#[path = "config/subscription.rs"]
mod subscription;
#[cfg(unix)]
#[path = "publish/system.rs"]
mod system;
#[cfg(unix)]
#[path = "publish/update_proxy.rs"]
mod update_proxy;
#[cfg(unix)]
#[path = "publish/updates.rs"]
mod updates;
#[cfg(unix)]
#[path = "runtime/worker.rs"]
mod worker;

#[cfg(unix)]
const VERSION: &str = match option_env!("SPIKE_RELEASE_VERSION") {
    Some(version) => version,
    None => env!("CARGO_PKG_VERSION"),
};

#[cfg(unix)]
fn main() -> std::process::ExitCode {
    let mut args = std::env::args().skip(1);
    let paths = operation::Paths::from_env();
    let reply = match args.next().as_deref() {
        Some("--version" | "-V") => {
            println!("spike-apply {VERSION} ({})", env!("SPIKE_APPLY_REVISION"));
            return std::process::ExitCode::SUCCESS;
        }
        Some("coordinator-info") => coordinator::info(),
        Some("update-status") => updates::status(&paths),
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
        Some("profile-text") => {
            let (Some(input), Some(output), None) = (args.next(), args.next(), args.next()) else {
                return 2.into();
            };
            return if source::profile_text(input.as_ref(), output.as_ref()).is_ok() {
                0
            } else {
                eprintln!("could not prepare the runtime profile");
                1
            }
            .into();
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
            let Ok(sources) = source::fingerprint(&paths, None) else {
                return 1.into();
            };
            println!("{}", sources.digest);
            return 0.into();
        }
        Some("doctor") => system::doctor(&paths, args.next().as_deref() == Some("--gateway")),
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
