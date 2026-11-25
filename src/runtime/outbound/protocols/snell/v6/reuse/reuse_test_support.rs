//! Process isolation for regressions that share the global reuse pool.
//!
//! A synchronous mutex deadlock cannot be interrupted by a Tokio timeout.
//! Run the exact libtest case in a child so it can be killed and reaped, and
//! so unrelated parallel tests cannot make a drop probe observe contention.

use std::io::Read;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const CHILD_TEST_ENV: &str = "SPIKE_SNELL_REUSE_CHILD_TEST";
const CHILD_TIMEOUT: Duration = Duration::from_secs(30);

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        // Also clean up if a parent-side assertion or wait fails.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Return true only in the isolated child. The parent runs and checks the
/// child, then returns false so the caller skips its in-process fixture.
pub(super) fn in_isolated_process(module: &str, name: &str) -> bool {
    // module_path! includes the crate name; libtest's exact filter does not.
    let (_, module) = module.split_once("::").expect("test module includes crate");
    let test_name = format!("{module}::{name}");
    if std::env::var(CHILD_TEST_ENV).as_deref() == Ok(test_name.as_str()) {
        return true;
    }

    let mut child = ChildGuard(
        Command::new(std::env::current_exe().expect("locate test executable"))
            .args([
                "--exact",
                &test_name,
                "--test-threads=1",
                "--format=pretty",
                "--color=never",
            ])
            .env(CHILD_TEST_ENV, &test_name)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn isolated reuse test"),
    );
    let mut stdout = child.0.stdout.take().expect("capture child output");
    // Drain concurrently so a failure with verbose output cannot fill the
    // pipe and look like a pool deadlock.
    let output = std::thread::spawn(move || {
        let mut text = String::new();
        stdout.read_to_string(&mut text).map(|_| text)
    });
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.0.try_wait().expect("poll isolated reuse test") {
            break status;
        }
        if started.elapsed() >= CHILD_TIMEOUT {
            drop(child);
            let output = output
                .join()
                .expect("join child output reader")
                .expect("read child output");
            panic!("isolated test {test_name} timed out after {CHILD_TIMEOUT:?}\n{output}");
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let output = output
        .join()
        .expect("join child output reader")
        .expect("read child output");
    assert!(
        status.success(),
        "isolated test {test_name} failed\n{output}"
    );
    assert!(
        output
            .lines()
            .any(|line| line.starts_with("test result: ok. 1 passed;")),
        "exact filter must run one test, not silently skip it\n{output}"
    );
    false
}
