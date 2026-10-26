//! `cargo bench -p spike-core --features bench-internals --bench direct_relay -- --copy-only`
#[cfg(target_os = "linux")]
fn main() -> anyhow::Result<()> {
    use spike_core::runtime::bench::direct_relay::transfer;
    use std::time::Instant;
    let args: Vec<_> = std::env::args().collect();
    let value = |flag: &str, default: u64| -> anyhow::Result<u64> {
        args.iter()
            .position(|arg| arg == flag)
            .map(|index| {
                args.get(index + 1)
                    .ok_or_else(|| anyhow::anyhow!("missing benchmark argument"))?
                    .parse()
                    .map_err(anyhow::Error::from)
            })
            .unwrap_or(Ok(default))
    };
    let bytes = value("--bytes", 2 * 1024 * 1024 * 1024)?;
    let rounds = value("--rounds", 5)?;
    let copy_only = args.iter().any(|arg| arg == "--copy-only");
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    for round in 0..rounds {
        let modes: &[bool] = if copy_only {
            &[true]
        } else if round % 2 == 0 {
            &[true, false]
        } else {
            &[false, true]
        };
        for &force_copy in modes {
            let before = usage()?;
            let started = Instant::now();
            runtime.block_on(transfer(bytes, force_copy))?;
            let elapsed = started.elapsed().as_secs_f64();
            let after = usage()?;
            println!(
                "{}",
                serde_json::json!({
                    "mode": if force_copy { "copy" } else { "selected" }, "round": round,
                    "bytes": bytes, "seconds": elapsed,
                    "gib_per_second": bytes as f64 / (1024. * 1024. * 1024.) / elapsed,
                    "user_seconds": after.0 - before.0, "sys_seconds": after.1 - before.1,
                })
            );
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn usage() -> std::io::Result<(f64, f64)> {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::uninit();
    // SAFETY: getrusage initializes this correctly sized out parameter on success.
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: the successful syscall initialized the structure.
    let usage = unsafe { usage.assume_init() };
    let seconds = |time: libc::timeval| time.tv_sec as f64 + time.tv_usec as f64 / 1_000_000.;
    Ok((seconds(usage.ru_utime), seconds(usage.ru_stime)))
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("direct_relay requires native Linux; no measurement was performed");
}
