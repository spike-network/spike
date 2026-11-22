//! Bounded, private daemon-state confirmation, independent of CLI up events.

use super::{Binaries, ManagedChild, registration::BackendState};
use anyhow::{Result, anyhow, ensure};
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;

const MAX_STATUS_BYTES: usize = 1024 * 1024;
const MAX_DIAGNOSTIC_BYTES: usize = 64 * 1024;

async fn read_bounded(mut reader: impl AsyncRead + Unpin, limit: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut chunk = [0; 4096];
    loop {
        let read = reader
            .read(&mut chunk)
            .await
            .map_err(|_| anyhow!("Read Tailscale status failed"))?;
        ensure!(
            bytes.len() + read <= limit,
            "Tailscale status output exceeds its limit"
        );
        if read == 0 {
            return Ok(bytes);
        }
        bytes.extend_from_slice(&chunk[..read]);
    }
}

async fn run(command: &mut Command) -> Result<serde_json::Value> {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let mut child = ManagedChild::spawn(command, false)
        .map_err(|_| anyhow!("Start Tailscale status query failed"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow!("Missing Tailscale status stdout"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| anyhow!("Missing Tailscale status stderr"))?;
    let (exit, stdout, _) = tokio::try_join!(
        async {
            child
                .wait()
                .await
                .map_err(|_| anyhow!("Wait for Tailscale status failed"))
        },
        read_bounded(stdout, MAX_STATUS_BYTES),
        read_bounded(stderr, MAX_DIAGNOSTIC_BYTES),
    )?;
    ensure!(exit.success(), "Tailscale status query failed");
    serde_json::from_slice(&stdout).map_err(|_| anyhow!("Invalid Tailscale status JSON"))
}

pub(super) async fn query(binaries: &Binaries, socket: &Path) -> Result<serde_json::Value> {
    run(Command::new(&binaries.tailscale)
        .arg(format!("--socket={}", socket.display()))
        .arg("status")
        .arg("--json"))
    .await
}

/// Tailnet DNS configuration, including split DNS routes. Older daemons may
/// not support it, so callers treat failure as "unknown".
pub(super) async fn query_dns(binaries: &Binaries, socket: &Path) -> Result<serde_json::Value> {
    run(Command::new(&binaries.tailscale)
        .arg(format!("--socket={}", socket.display()))
        .arg("dns")
        .arg("status")
        .arg("--json"))
    .await
}

pub(super) fn backend_state(value: &serde_json::Value) -> Result<BackendState> {
    serde_json::from_value(value.get("BackendState").cloned().unwrap_or_default())
        .map_err(|_| anyhow!("Invalid Tailscale daemon authorization state"))
}

pub(super) async fn wait_for_running(
    binaries: &Binaries,
    socket: &Path,
    timeout: Duration,
) -> Result<()> {
    tokio::time::timeout(timeout, async {
        loop {
            match backend_state(&query(binaries, socket).await?)? {
                BackendState::Running => return Ok(()),
                BackendState::NoState | BackendState::Starting => {}
                BackendState::NeedsLogin
                | BackendState::NeedsMachineAuth
                | BackendState::Stopped
                | BackendState::InUseOtherUser => {
                    return Err(anyhow!("Tailscale daemon is not authorized and running"));
                }
            }
            tokio::time::sleep(super::DAEMON_POLL_INTERVAL).await;
        }
    })
    .await
    .map_err(|_| anyhow!("Tailscale daemon authorization confirmation timed out"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use crate::runtime::outbound::tailscale::{
        config_from_profile, configure_daemon, registration,
    };

    #[tokio::test]
    async fn exact_output_limit_and_fragmented_input() {
        use tokio::io::AsyncWriteExt;
        let (mut writer, reader) = tokio::io::duplex(7);
        let producer = tokio::spawn(async move {
            writer.write_all(b"mock-status").await.unwrap();
        });
        assert_eq!(read_bounded(reader, 11).await.unwrap(), b"mock-status");
        producer.await.unwrap();
        let error = read_bounded(&b"mock-secret"[..], 10).await.unwrap_err();
        assert!(!format!("{error:#}").contains("mock-secret"));
    }

    #[test]
    fn only_actual_running_state_confirms_authorization() {
        for name in [
            "NoState",
            "Starting",
            "NeedsLogin",
            "NeedsMachineAuth",
            "Stopped",
            "InUseOtherUser",
        ] {
            let value = serde_json::json!({"BackendState": name, "AuthURL": "https://login.example.test/mock-secret"});
            assert!(backend_state(&value).unwrap() != BackendState::Running);
        }
        assert!(
            backend_state(&serde_json::json!({"BackendState": "Running"})).unwrap()
                == BackendState::Running
        );
        for value in [
            serde_json::json!({}),
            serde_json::json!({"BackendState": "mock-secret"}),
            serde_json::json!({"BackendState": 1}),
        ] {
            let error = backend_state(&value).err().unwrap();
            assert!(!format!("{error:#}").contains("mock-secret"));
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn status_query_drains_both_pipes_and_hides_malformed_output() {
        let context = crate::runtime::dns::ConnectorDnsContext::new(None);
        context
            .scope(async {
                let value = run(Command::new("sh").args([
                    "-c",
                    "head -c 32768 /dev/zero >&2; printf '%s' '{\"BackendState\":\"Running\"}'",
                ]))
                .await
                .unwrap();
                assert!(backend_state(&value).unwrap() == BackendState::Running);
                for script in [
                    "printf '%s' 'mock-secret'",
                    "printf '%s' 'mock-secret' >&2; exit 1",
                    "head -c 1048577 /dev/zero",
                    "head -c 65537 /dev/zero >&2; exec sleep 10",
                ] {
                    let error = tokio::time::timeout(
                        Duration::from_secs(2),
                        run(Command::new("sh").args(["-c", script])),
                    )
                    .await
                    .unwrap()
                    .unwrap_err();
                    assert!(!format!("{error:#}").contains("mock-secret"));
                }
            })
            .await;
        context
            .children
            .close_and_wait(Duration::from_secs(2))
            .await
            .unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn silent_successful_up_requires_an_independent_running_confirmation() {
        use crate::runtime::editor_storage::tests::Fixture;
        use std::os::unix::fs::PermissionsExt;
        let fixture = Fixture::new();
        let cli = fixture.parent.join("mock-cli");
        let profile = crate::profile::parse_str(
            "[Tailscale mock]\ninteractive-login = true\ncontrol-url = https://control.example.test\n",
            &Default::default(),
        ).unwrap();
        let config = config_from_profile(&profile, "mock").unwrap();
        let binaries = Binaries {
            tailscale: cli.clone().into_os_string(),
            tailscaled: fixture.parent.join("unused-daemon").into_os_string(),
        };
        let context = crate::runtime::dns::ConnectorDnsContext::new(None);
        context.scope(async {
            for state in ["Running", "NeedsLogin", "NeedsMachineAuth", "Stopped", "mock-secret", "Starting"] {
                std::fs::write(&cli, format!("#!/bin/sh\ncase \"$2\" in\nup) exit 0 ;;\nstatus) printf '%s' '{{\"BackendState\":\"{state}\"}}' ;;\n*) exit 19 ;;\nesac\n")).unwrap();
                std::fs::set_permissions(&cli, std::fs::Permissions::from_mode(0o700)).unwrap();
                let result = configure_daemon(&binaries, &config, &fixture.parent.join("mock.sock"), &fixture.active.state_dir, Duration::from_millis(50), |_| panic!("silent up has no event")).await;
                assert_eq!(result.is_ok(), state == "Running");
                if let Err(error) = result {
                    assert!(!format!("{error:#}").contains("mock-secret"));
                }
            }
            std::fs::write(&cli, "#!/bin/sh\ncase \"$2\" in\nup) exit 0 ;;\nstatus) if test -f \"$0.ready\"; then printf '%s' '{\"BackendState\":\"Running\"}'; else touch \"$0.ready\"; printf '%s' '{\"BackendState\":\"Starting\"}'; fi ;;\n*) exit 19 ;;\nesac\n").unwrap();
            configure_daemon(
                &binaries, &config, &fixture.parent.join("mock.sock"),
                &fixture.active.state_dir, Duration::from_secs(2), |_| Ok(()),
            ).await.unwrap();
        }).await;
        context
            .children
            .close_and_wait(Duration::from_secs(2))
            .await
            .unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn rejected_auth_key_is_reported_without_the_cli_text() {
        use crate::runtime::editor_storage::tests::Fixture;
        use std::os::unix::fs::PermissionsExt;
        let fixture = Fixture::new();
        let cli = fixture.parent.join("mock-cli");
        let profile = crate::profile::parse_str(
            "[Tailscale mock]\nauth-key = mock-secret\ncontrol-url = https://control.example.test\n",
            &Default::default(),
        )
        .unwrap();
        let config = config_from_profile(&profile, "mock").unwrap();
        let binaries = Binaries {
            tailscale: cli.clone().into_os_string(),
            tailscaled: fixture.parent.join("unused-daemon").into_os_string(),
        };
        let context = crate::runtime::dns::ConnectorDnsContext::new(None);
        context
            .scope(async {
                for (message, expected) in [
                    (
                        "invalid key: API key mock-secret not valid",
                        Some(registration::AuthKeyProblem::Rejected),
                    ),
                    (
                        "authkey expired",
                        Some(registration::AuthKeyProblem::Expired),
                    ),
                    ("register request: http 500: mock-secret", None),
                ] {
                    std::fs::write(
                        &cli,
                        format!("#!/bin/sh\necho 'backend error: {message}' >&2\nexit 1\n"),
                    )
                    .unwrap();
                    std::fs::set_permissions(&cli, std::fs::Permissions::from_mode(0o700)).unwrap();
                    let error = configure_daemon(
                        &binaries,
                        &config,
                        &fixture.parent.join("mock.sock"),
                        &fixture.active.state_dir,
                        Duration::from_secs(2),
                        |_| Ok(()),
                    )
                    .await
                    .unwrap_err();
                    assert_eq!(
                        error.downcast_ref::<registration::AuthKeyProblem>(),
                        expected.as_ref()
                    );
                    assert!(!format!("{error:#}").contains("mock-secret"));
                }
            })
            .await;
        context
            .children
            .close_and_wait(Duration::from_secs(2))
            .await
            .unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn pending_query_cancellation_acknowledges_child_exit() {
        let context = crate::runtime::dns::ConnectorDnsContext::new(None);
        context
            .scope(async {
                let mut command = Command::new("sh");
                command.args(["-c", "printf '%s' '{'; exec sleep 10"]);
                assert!(
                    tokio::time::timeout(Duration::from_millis(50), run(&mut command))
                        .await
                        .is_err()
                );
            })
            .await;
        context
            .children
            .close_and_wait(Duration::from_secs(2))
            .await
            .unwrap();
    }
}
