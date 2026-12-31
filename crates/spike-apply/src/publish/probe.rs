//! Short, read-only release probes must not hold the lifecycle lease indefinitely.
use std::io::{self, Read};
use std::os::fd::OwnedFd;
use std::os::unix::{net::UnixStream, process::CommandExt};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

const TICK: Duration = Duration::from_millis(25);

pub(crate) fn output(program: &Path, arg: &str) -> io::Result<Vec<u8>> {
    let mut command = Command::new(program);
    command.arg(arg);
    if arg == "update-status" {
        // Probe the coordinator's schema without starting an unrelated engine
        // version probe in a nested process group outside this deadline.
        command.env("SPIKE_BINARY", "/dev/null");
    }
    run(
        command,
        Duration::from_secs(10),
        if arg == "--version" { 1025 } else { 65536 },
    )
}

fn run(mut command: Command, timeout: Duration, limit: usize) -> io::Result<Vec<u8>> {
    // Bound reads even when the program hands stdout to a descendant and exits.
    let (reader, writer) = UnixStream::pair()?;
    reader.set_read_timeout(Some(TICK))?;
    let mut child = command
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(OwnedFd::from(writer))
        .stderr(Stdio::null())
        .spawn()?;
    drop(command);
    match collect(&mut child, reader, Instant::now() + timeout, limit) {
        Ok((status, bytes)) if status.success() => Ok(bytes),
        Ok(_) => Err(io::ErrorKind::InvalidData.into()),
        Err(error) => {
            // SAFETY: process_group(0) made this unreaped child the group
            // leader. Its PID cannot be reused until wait completes.
            unsafe { libc::kill(-(child.id() as libc::pid_t), libc::SIGKILL) };
            let _ = child.wait();
            Err(error)
        }
    }
}

fn collect(
    child: &mut Child,
    mut reader: UnixStream,
    deadline: Instant,
    limit: usize,
) -> io::Result<(ExitStatus, Vec<u8>)> {
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut eof = false;
    loop {
        if crate::signal::interrupted() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        if eof {
            if let Some(status) = child.try_wait()? {
                return Ok((status, bytes));
            }
            std::thread::sleep(TICK);
            continue;
        }
        match reader.read(&mut chunk) {
            Ok(0) => eof = true,
            Ok(n) if bytes.len() + n > limit => return Err(io::ErrorKind::InvalidData.into()),
            Ok(n) => bytes.extend_from_slice(&chunk[..n]),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(e) => return Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn probe(script: &str, timeout: Duration) -> io::Result<Vec<u8>> {
        let mut command = Command::new("sh");
        command.args(["-c", script]);
        run(command, timeout, 16)
    }

    #[test]
    fn bounded_output_requires_success_and_never_accepts_a_truncated_reply() {
        let timeout = Duration::from_secs(3);
        assert_eq!(
            probe("printf mock-result", timeout).unwrap(),
            b"mock-result"
        );
        for script in [
            "printf mock-result; exit 1",
            "while :; do printf mock-output; done",
        ] {
            assert_eq!(
                probe(script, timeout).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
    }

    #[test]
    fn stalled_closed_and_inherited_stdout_all_obey_the_deadline() {
        for script in [
            "exec sleep 30",
            "exec 1>&-; exec sleep 30",
            "sleep 30 & exit 0",
        ] {
            // Bound the wait even if a regression leaves the probe blocked on stdout.
            let (done, result) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let _ = done.send(probe(script, Duration::from_millis(150)));
            });
            let reply = result
                .recv_timeout(Duration::from_secs(5))
                .unwrap_or_else(|err| panic!("probe did not finish for {script}: {err}"));
            assert_eq!(reply.unwrap_err().kind(), io::ErrorKind::TimedOut);
        }
    }
}
