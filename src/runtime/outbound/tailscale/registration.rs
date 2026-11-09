//! Incremental `up --json` output from the official v1.102.2 CLI.
//! Its output consists of consecutive pretty-printed objects, not JSON lines.

use super::{ChildExitCleanup, ManagedChild};
use anyhow::{Result, anyhow, ensure};
use reqwest::Url;
use serde::Deserialize;
use std::fmt;
use std::process::{ExitStatus, Stdio};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;

const MAX_EVENT_BYTES: usize = 64 * 1024;
const MAX_STDOUT_BYTES: usize = 1024 * 1024;
const MAX_STDERR_BYTES: usize = 64 * 1024;

// Neither raw messages nor authorization addresses implement Debug. Consumers
// must keep the address in the private editor channel, never in task history.
pub(super) struct Progress {
    pub(super) auth_url: Option<Url>,
    pub(super) state: BackendState,
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
pub(super) enum BackendState {
    NoState,
    InUseOtherUser,
    NeedsLogin,
    NeedsMachineAuth,
    Stopped,
    Starting,
    Running,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct Output {
    #[serde(default, rename = "AuthURL")]
    auth_url: String,
    #[serde(default, rename = "QR")]
    _qr: String,
    backend_state: BackendState,
    #[serde(default)]
    error: String,
}

/// The control server's verdict on a configured auth key. Only the verdict
/// is kept; the CLI text that carried it may echo key material.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AuthKeyProblem {
    Rejected,
    Expired,
}

impl AuthKeyProblem {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Rejected => "rejected",
            Self::Expired => "expired",
        }
    }

    /// Classify one backend error message from `up`.
    fn classify(message: &str) -> Option<Self> {
        let message = message.to_ascii_lowercase();
        if !message.contains("key") {
            return None;
        }
        if message.contains("expired") {
            return Some(Self::Expired);
        }
        [
            "invalid",
            "not valid",
            "not found",
            "does not exist",
            "revoked",
            "already used",
        ]
        .iter()
        .any(|reason| message.contains(reason))
        .then_some(Self::Rejected)
    }
}

impl fmt::Display for AuthKeyProblem {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Rejected => "Tailscale auth key was rejected",
            Self::Expired => "Tailscale auth key has expired",
        })
    }
}

impl std::error::Error for AuthKeyProblem {}

fn progress(output: Output) -> Result<Progress> {
    if !output.error.is_empty() {
        return Err(match AuthKeyProblem::classify(&output.error) {
            Some(problem) => {
                anyhow::Error::new(problem).context("Tailscale registration backend failed")
            }
            None => anyhow!("Tailscale registration backend failed"),
        });
    }
    let auth_url = if output.auth_url.is_empty() {
        None
    } else {
        ensure!(
            output.auth_url.len() <= 8192
                && output
                    .auth_url
                    .get(..8)
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
                && !output.auth_url.contains('\\')
                && !output.auth_url.chars().any(char::is_control)
                && output.auth_url.trim() == output.auth_url,
            "Invalid Tailscale authorization address"
        );
        let url = Url::parse(&output.auth_url)
            .map_err(|_| anyhow!("Invalid Tailscale authorization address"))?;
        ensure!(
            url.scheme() == "https"
                && url.host_str().is_some()
                && url.username().is_empty()
                && url.password().is_none(),
            "Invalid Tailscale authorization address"
        );
        Some(url)
    };
    Ok(Progress {
        auth_url,
        state: output.backend_state,
    })
}

fn is_cli_diagnostic(line: &[u8]) -> bool {
    let Ok(line) = std::str::from_utf8(line) else {
        return false;
    };
    // v1.102.2 warnf/checkUpWarnings also write text to stdout with --json.
    [
        "Warning: ",
        "# Health check warnings:",
        "#     - ",
        "Some peers are advertising routes but --accept-routes is false",
        "Tailscale SSH enabled, but ",
        "this node is locked out;",
        "Tailnet Lock state is only being stored in-memory.",
    ]
    .iter()
    .any(|prefix| line.starts_with(prefix))
        || line.to_ascii_lowercase().contains("update available: ")
}

async fn read_progress(
    mut reader: impl AsyncRead + Unpin,
    mut observe: impl FnMut(Progress) -> Result<()>,
) -> Result<()> {
    let mut pending = Vec::new();
    let mut chunk = [0_u8; 4096];
    let mut total = 0;
    loop {
        let read = reader
            .read(&mut chunk)
            .await
            .map_err(|_| anyhow!("Read Tailscale registration progress failed"))?;
        total += read;
        ensure!(
            total <= MAX_STDOUT_BYTES,
            "Tailscale registration output exceeds its limit"
        );
        pending.extend_from_slice(&chunk[..read]);
        loop {
            let whitespace = pending
                .iter()
                .take_while(|byte| byte.is_ascii_whitespace())
                .count();
            pending.drain(..whitespace);
            if pending.is_empty() {
                break;
            }
            if pending[0] != b'{' {
                let length = match pending.iter().position(|byte| *byte == b'\n') {
                    Some(offset) => offset + 1,
                    None if read == 0 => pending.len(),
                    None => {
                        ensure!(
                            pending.len() <= MAX_EVENT_BYTES,
                            "Tailscale registration diagnostic exceeds its limit"
                        );
                        break;
                    }
                };
                ensure!(
                    length <= MAX_EVENT_BYTES && is_cli_diagnostic(&pending[..length]),
                    "Invalid Tailscale registration progress"
                );
                pending.drain(..length);
                continue;
            }
            let mut stream = serde_json::Deserializer::from_slice(&pending).into_iter::<Output>();
            match stream.next().expect("nonempty JSON input") {
                Ok(output) => {
                    let consumed = stream.byte_offset();
                    ensure!(
                        consumed <= MAX_EVENT_BYTES,
                        "Tailscale registration event exceeds its limit"
                    );
                    let event = progress(output)?;
                    pending.drain(..consumed);
                    observe(event)?;
                }
                Err(error) if error.is_eof() && read != 0 => {
                    ensure!(
                        pending.len() <= MAX_EVENT_BYTES,
                        "Tailscale registration event exceeds its limit"
                    );
                    break;
                }
                Err(_) => return Err(anyhow!("Invalid Tailscale registration progress")),
            }
        }
        if read == 0 {
            return Ok(());
        }
    }
}

/// Drain stderr, keeping only whether a backend error judged the auth key.
/// v1.102.2 reports control-server errors as `backend error: ...` before exit.
async fn scan_stderr(mut reader: impl AsyncRead + Unpin) -> Result<Option<AuthKeyProblem>> {
    let mut output = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        let read = reader
            .read(&mut chunk)
            .await
            .map_err(|_| anyhow!("Read Tailscale registration diagnostics failed"))?;
        ensure!(
            output.len() + read <= MAX_STDERR_BYTES,
            "Tailscale registration diagnostics exceed their limit"
        );
        output.extend_from_slice(&chunk[..read]);
        if read == 0 {
            break;
        }
    }
    Ok(output.split(|byte| *byte == b'\n').find_map(|line| {
        let line = String::from_utf8_lossy(line);
        AuthKeyProblem::classify(line.trim().strip_prefix("backend error:")?)
    }))
}

pub(super) async fn run(
    command: &mut Command,
    cleanups: Vec<ChildExitCleanup>,
    observe: impl FnMut(Progress) -> Result<()>,
) -> Result<(ExitStatus, Option<AuthKeyProblem>)> {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = ManagedChild::spawn_with_cleanup(command, false, cleanups)?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow!("Missing Tailscale registration stdout"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| anyhow!("Missing Tailscale registration stderr"))?;
    let (status, (), auth_key_problem) = tokio::try_join!(
        child.wait(),
        async {
            read_progress(stdout, observe)
                .await
                .map_err(std::io::Error::other)
        },
        async { scan_stderr(stderr).await.map_err(std::io::Error::other) },
    )?;
    Ok((status, auth_key_problem))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    const WAITING: &str = "{\n\t\"AuthURL\": \"https://login.example.test/a/mock-secret\",\n\t\"QR\": \"data:image/png;base64,mock\",\n\t\"BackendState\": \"NeedsLogin\"\n}\n";
    const RUNNING: &str = "{\n\t\"BackendState\": \"Running\"\n}\n";

    #[tokio::test]
    async fn authorization_event_arrives_before_output_closes() {
        let (mut writer, reader) = tokio::io::duplex(4096);
        let (sent, received) = tokio::sync::oneshot::channel();
        let mut sent = Some(sent);
        let parser = tokio::spawn(async move {
            let mut events = Vec::new();
            read_progress(reader, |event| {
                if let Some(sent) = sent.take() {
                    sent.send(()).unwrap();
                }
                events.push(event);
                Ok(())
            })
            .await
            .unwrap();
            events
        });
        // Split both JSON framing and URL text across reads.
        for chunk in WAITING.as_bytes().chunks(7) {
            writer.write_all(chunk).await.unwrap();
            tokio::task::yield_now().await;
        }
        tokio::time::timeout(std::time::Duration::from_secs(2), received)
            .await
            .unwrap()
            .unwrap();
        assert!(!parser.is_finished());
        writer.write_all(RUNNING.as_bytes()).await.unwrap();
        writer.shutdown().await.unwrap();
        let events = parser.await.unwrap();
        assert_eq!(events.len(), 2);
        assert!(events[0].state == BackendState::NeedsLogin);
        assert_eq!(
            events[0].auth_url.as_ref().unwrap().host_str(),
            Some("login.example.test")
        );
        assert!(events[1].state == BackendState::Running);
        assert!(events[1].auth_url.is_none());
    }

    #[tokio::test]
    async fn rejects_invalid_events_without_echoing_private_output() {
        for input in [
            "{\"BackendState\":\"Running\",\"Error\":\"mock-secret\"}",
            "{\"BackendState\":\"mock-secret\"}",
            "{\"BackendState\":\"Running\",\"Unexpected\":\"mock-secret\"}",
            "{\"BackendState\":\"NeedsLogin\",\"AuthURL\":\"https://mock-secret:mock-pass@login.example.test/\"}",
            "{\"BackendState\":\"NeedsLogin\",\"AuthURL\":\"javascript:mock-secret\"}",
            "{\"BackendState\":\"NeedsLogin\",\"AuthURL\":\"http://login.example.test/mock-secret\"}",
            "{\"BackendState\":\"NeedsLogin\",\"AuthURL\":\"https:login.example.test/mock-secret\"}",
            "{\"BackendState\":\"NeedsLogin\",\"AuthURL\":\"https://login.example.test/mock-secret\\n\"}",
            "{\"BackendState\":\"mock-secret",
            "mock-secret\n",
            "[\"mock-secret\"]\n",
        ] {
            let error = read_progress(input.as_bytes(), |_| Ok(()))
                .await
                .err()
                .unwrap();
            assert!(!format!("{error:#}").contains("mock-secret"));
        }
    }

    #[tokio::test]
    async fn classifies_auth_key_backend_errors_without_keeping_their_text() {
        let stderr =
            "Warning: mock-secret\nbackend error: invalid key: API key mock-secret not valid\n";
        assert_eq!(
            scan_stderr(stderr.as_bytes()).await.unwrap(),
            Some(AuthKeyProblem::Rejected)
        );
        for (message, expected) in [
            (
                "backend error: authkey expired",
                Some(AuthKeyProblem::Expired),
            ),
            (
                "backend error: AuthKey not found",
                Some(AuthKeyProblem::Rejected),
            ),
            (
                "backend error: authkey already used",
                Some(AuthKeyProblem::Rejected),
            ),
            ("backend error: register request: http 500", None),
            ("invalid key: mock-secret", None),
        ] {
            assert_eq!(scan_stderr(message.as_bytes()).await.unwrap(), expected);
        }

        let error = read_progress(
            &b"{\"BackendState\":\"NeedsLogin\",\"Error\":\"invalid key: mock-secret\"}"[..],
            |_| Ok(()),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(
            error.downcast_ref::<AuthKeyProblem>(),
            Some(&AuthKeyProblem::Rejected)
        );
        assert!(!format!("{error:#}").contains("mock-secret"));
    }

    #[tokio::test]
    async fn authorization_address_survives_running_initial_snapshot() {
        // Official up.go uses the pre-login status for BrowseToURL events.
        let input = WAITING.replace("NeedsLogin", "Running");
        let mut received = None;
        read_progress(input.as_bytes(), |event| {
            received = Some(event);
            Ok(())
        })
        .await
        .unwrap();
        let event = received.unwrap();
        assert!(event.state == BackendState::Running);
        assert!(event.auth_url.is_some());
    }

    #[tokio::test]
    async fn accepts_official_stdout_diagnostics_without_publishing_them() {
        let input = format!(
            "Warning: netfilter=off; configure iptables yourself.\n{WAITING}{RUNNING}# Health check warnings:\n#     - mock-secret\nUpdate available: mock-version\n"
        );
        let mut states = Vec::new();
        read_progress(input.as_bytes(), |event| {
            states.push(event.state);
            Ok(())
        })
        .await
        .unwrap();
        assert!(states == [BackendState::NeedsLogin, BackendState::Running]);
    }

    #[tokio::test]
    async fn bounds_events_total_output_and_diagnostics() {
        let oversized = format!(
            "{{\"QR\":\"{}\",\"BackendState\":\"Running\"}}",
            "x".repeat(MAX_EVENT_BYTES)
        );
        assert!(
            read_progress(oversized.as_bytes(), |_| Ok(()))
                .await
                .is_err()
        );
        let incomplete = format!("{{\"QR\":\"{}", "x".repeat(MAX_EVENT_BYTES));
        assert!(
            read_progress(incomplete.as_bytes(), |_| Ok(()))
                .await
                .is_err()
        );
        let repeated = RUNNING.repeat(MAX_STDOUT_BYTES / RUNNING.len() + 1);
        assert!(
            read_progress(repeated.as_bytes(), |_| Ok(()))
                .await
                .is_err()
        );
        assert!(
            scan_stderr(&vec![b'x'; MAX_STDERR_BYTES + 1][..])
                .await
                .is_err()
        );
        assert!(read_progress(&b" \n\t"[..], |_| Ok(())).await.is_ok());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn managed_command_streams_progress_and_drains_both_pipes() {
        let context = crate::runtime::dns::ConnectorDnsContext::new(None);
        context.scope(async {
            let mut command = Command::new("sh");
            command.args(["-c", "printf '%s' \"$SPIKE_MOCK_PROGRESS\"; head -c 32768 /dev/zero >&2; printf '%s' \"$SPIKE_MOCK_DONE\""])
                .env("SPIKE_MOCK_PROGRESS", WAITING)
                .env("SPIKE_MOCK_DONE", RUNNING);
            let mut states = Vec::new();
            let (status, auth_key_problem) = run(&mut command, Vec::new(), |event| {
                states.push(event.state);
                Ok(())
            }).await.unwrap();
            assert!(status.success());
            assert_eq!(auth_key_problem, None);
            assert!(states == [BackendState::NeedsLogin, BackendState::Running]);
        }).await;
        context
            .children
            .close_and_wait(std::time::Duration::from_secs(2))
            .await
            .unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn rejected_progress_retires_child_and_preserves_cleanup_authority() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        let context = crate::runtime::dns::ConnectorDnsContext::new(None);
        let cleaned = Arc::new(AtomicBool::new(false));
        let cleanup_observed = Arc::clone(&cleaned);
        context
            .scope(async {
                let mut command = Command::new("sh");
                command
                    .args(["-c", "printf '%s' \"$SPIKE_MOCK_PROGRESS\"; exec sleep 10"])
                    .env("SPIKE_MOCK_PROGRESS", "{\"BackendState\":\"mock-secret\"}");
                let cleanup = ChildExitCleanup::new(move || {
                    cleanup_observed.store(true, Ordering::SeqCst);
                    Ok(())
                });
                let error = tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    run(&mut command, vec![cleanup], |_| Ok(())),
                )
                .await
                .unwrap()
                .err()
                .unwrap();
                assert!(!format!("{error:#}").contains("mock-secret"));
            })
            .await;
        context
            .children
            .close_and_wait(std::time::Duration::from_secs(2))
            .await
            .unwrap();
        assert!(cleaned.load(Ordering::SeqCst));
    }
}
