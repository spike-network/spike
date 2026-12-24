//! Owned userspace daemon before registration or transfer to a policy session.
use crate::runtime::outbound::{DialOptions, configure_child_parent_death_signal};

#[cfg(all(test, unix))]
use super::hex_prefix;
use super::{
    Binaries, ManagedChild, PolicyHttpProxy, PolicyTransportDials, RuntimeDirectories,
    RuntimeSocket, TailscaleConfig, allocate_socket_path, direct_transport_dial,
    ensure_private_directory,
};
use anyhow::{Context, Result};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use tokio::process::Command;

// The child retains deferred socket cleanup. Keeping the complete owner alive
// also keeps the control/DERP policy bridge alive while login is pending.
pub(super) struct StartedDaemon {
    pub(super) child: ManagedChild,
    pub(super) runtime_socket: RuntimeSocket,
    pub(super) policy_proxy: Option<PolicyHttpProxy>,
    pub(super) socks_address: SocketAddr,
    pub(super) state_directory: PathBuf,
}

impl StartedDaemon {
    pub(super) async fn start(
        config: &TailscaleConfig,
        binaries: &Binaries,
        directories: &RuntimeDirectories,
        socket_id: &str,
        dial_options: DialOptions,
        transport_dials: PolicyTransportDials,
    ) -> Result<Self> {
        let state_directory = config.state_directory(directories)?;
        // Temporary editor drafts are never resumed, so their orphans are
        // abandoned.
        super::orphan::reclaim(&binaries.tailscaled, |directory| {
            directory == state_directory
                || crate::runtime::ProxyEditorStorage::is_temporary_path(directory)
        })
        .await;
        let writer = config
            .registered_identity
            .as_ref()
            .map(|identity| identity.acquire_writer())
            .transpose()?;
        ensure_private_directory(&directories.runtime_dir)?;
        let mut runtime_socket = allocate_socket_path(&directories.runtime_dir, socket_id)?;
        let socket_path = runtime_socket.path.clone();

        let control_host = config
            .control_url
            .parse::<http::Uri>()
            .context("re-parse validated Tailscale control URL")?
            .authority()
            .context("validated Tailscale control URL has no authority")?
            .host()
            .to_string();
        let direct_dial = direct_transport_dial(dial_options);
        let policy_proxy = PolicyHttpProxy::for_transport(
            transport_dials,
            direct_dial,
            control_host,
            config.bound_interface,
        )
        .await?;
        let state_path = state_directory.join("tailscaled.state");
        let mut command = Command::new(&binaries.tailscaled);
        command
            .arg("--tun=userspace-networking")
            .arg("--socks5-server=127.0.0.1:0")
            .arg(format!("--socket={}", socket_path.display()))
            .arg(format!("--state={}", state_path.display()))
            .arg(format!("--statedir={}", state_directory.display()))
            .arg("--port=0")
            .arg("--no-logs-no-support")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        for variable in [
            "HTTP_PROXY",
            "http_proxy",
            "HTTPS_PROXY",
            "https_proxy",
            "ALL_PROXY",
            "all_proxy",
            "NO_PROXY",
            "no_proxy",
        ] {
            command.env_remove(variable);
        }
        command.env("TS_DEBUG_MTU", config.mtu.to_string());
        if config.derp_only || policy_proxy.is_some() {
            command.env("TS_DEBUG_ALWAYS_USE_DERP", "1");
        }
        #[cfg(feature = "interop-tailscale")]
        if std::env::var_os("SPIKE_INTEROP_TAILSCALE_INSECURE_DERP").is_some() {
            command.env("TS_DEBUG_USE_DERP_HTTP", "1");
        }
        if let Some(proxy) = policy_proxy.as_ref() {
            let value = proxy.proxy_url();
            command
                .env("HTTP_PROXY", &value)
                .env("http_proxy", &value)
                .env("HTTPS_PROXY", &value)
                .env("https_proxy", &value);
        }
        configure_child_parent_death_signal(&mut command);
        let mut cleanups = vec![runtime_socket.defer_cleanup()];
        if let Some(writer) = writer {
            writer.inherit_in(&mut command);
            cleanups.push(writer.into_cleanup());
        }
        let mut child = ManagedChild::spawn_with_cleanup(&mut command, false, cleanups)
        .with_context(|| {
            format!(
                "start official Tailscale daemon `{}`; install tailscale or set SPIKE_TAILSCALED",
                Path::new(&binaries.tailscaled).display()
            )
        })?;
        if let Some(stdout) = child.stdout.take() {
            crate::runtime::dns::spawn_connector_task(async move {
                let _ = super::daemon_output::drain(stdout).await;
            });
        }
        let stderr = child.stderr.take().context("capture tailscaled stderr")?;
        let socks_address =
            super::daemon_output::wait_for_socks_listener(&mut child, stderr, dial_options.timeout)
                .await?;
        Ok(Self {
            child,
            runtime_socket,
            policy_proxy,
            socks_address,
            state_directory,
        })
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::profile::{ParseOptions, parse_str};
    use crate::runtime::ProxyEditorStorage;
    use crate::runtime::dns::ConnectorDnsContext;
    use crate::runtime::editor_storage::tests::Fixture;
    use crate::runtime::outbound::tailscale::registry::tests::released_writer;
    use crate::runtime::outbound::tailscale::tests::child_signal;
    use crate::runtime::outbound::tailscale::{
        UnderlyingDial, config_from_profile, configure_daemon, registry,
    };
    use std::os::unix::fs::PermissionsExt;
    use std::time::Duration;

    fn script(path: &Path, body: &str) {
        std::fs::write(path, format!("#!/bin/sh\nset -eu\n{body}\n")).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    fn config() -> std::sync::Arc<TailscaleConfig> {
        let profile = parse_str(
            "[Tailscale mock-tunnel]\ninteractive-login = true\ncontrol-url = https://control.example.test\n",
            &ParseOptions::default(),
        ).unwrap();
        config_from_profile(&profile, "mock-tunnel").unwrap()
    }

    fn mock_binaries(fixture: &Fixture, body: &str) -> Binaries {
        let path = fixture.parent.join("mock-daemon");
        script(&path, body);
        Binaries {
            tailscaled: path.into_os_string(),
            tailscale: fixture.parent.join("uninvoked-cli").into_os_string(),
        }
    }

    async fn acknowledge(context: std::sync::Arc<ConnectorDnsContext>) {
        context
            .children
            .close_and_wait(Duration::from_secs(2))
            .await
            .unwrap();
        context.retire_tasks(Duration::from_secs(2)).await.unwrap();
    }

    #[tokio::test]
    async fn registered_identity_daemon_uses_published_state_without_touching_legacy_storage() {
        let fixture = Fixture::new();
        let owner = fixture.parent.join("Owner.conf");
        std::fs::write(&owner, "mock-profile").unwrap();
        let config = config();
        let (_, identity) = registry::tests::install_fixture(
            &owner,
            &config,
            &fixture.active.state_dir,
            "11111111111111111111111111111111",
        );
        let bound = config
            .with_registered_identity(&owner, &fixture.active.state_dir)
            .unwrap();
        let arguments = fixture.parent.join("mock-arguments");
        let binaries = mock_binaries(
            &fixture,
            &format!(
                "printf '%s\\n' \"$@\" > '{}'\nprintf '%s\\n' 'SOCKS5 listening on 127.0.0.1:43123' >&2\nexec sleep 10",
                arguments.display(),
            ),
        );
        let context = ConnectorDnsContext::new_with_storage(None, None);
        context
            .scope(async {
                let mut daemon = StartedDaemon::start(
                    &bound,
                    &binaries,
                    &fixture.active,
                    "mock-registered",
                    Default::default(),
                    PolicyTransportDials {
                        derp: None,
                        control: None,
                    },
                )
                .await
                .unwrap();
                assert_eq!(daemon.state_directory, identity);
                let fresh = config
                    .with_registered_identity(&owner, &fixture.active.state_dir)
                    .unwrap();
                assert!(
                    fresh
                        .registered_identity
                        .as_ref()
                        .unwrap()
                        .acquire_writer()
                        .is_err()
                );
                let captured = std::fs::read_to_string(&arguments).unwrap();
                assert!(captured.contains(&format!(
                    "--state={}\n",
                    identity.join("tailscaled.state").display()
                )));
                assert!(
                    !fixture
                        .active
                        .state_dir
                        .join("tailscale")
                        .join(hex_prefix(&config.identity_digest, 32))
                        .exists()
                );
                assert!(!std::path::Path::new(&binaries.tailscale).exists());
                daemon.child.kill().await.unwrap();
                daemon.child.wait().await.unwrap();
            })
            .await;
        acknowledge(context).await;
        drop(released_writer(bound.registered_identity.as_ref().unwrap()));
        assert_eq!(
            std::fs::read(identity.join("tailscaled.state")).unwrap(),
            b"mock-official-state"
        );
        let missing = Binaries {
            tailscaled: fixture.parent.join("missing-daemon").into_os_string(),
            tailscale: fixture.parent.join("missing-cli").into_os_string(),
        };
        assert!(
            StartedDaemon::start(
                &bound,
                &missing,
                &fixture.active,
                "mock-failed",
                Default::default(),
                PolicyTransportDials {
                    derp: None,
                    control: None
                },
            )
            .await
            .is_err()
        );
        drop(released_writer(bound.registered_identity.as_ref().unwrap()));
    }

    #[tokio::test]
    async fn pending_daemon_keeps_private_identity_socket_and_policy_bridge_owned() {
        let fixture = Fixture::new();
        let config = config();
        let existing = fixture
            .active
            .state_dir
            .join("tailscale")
            .join(hex_prefix(&config.identity_digest, 32));
        ensure_private_directory(&existing).unwrap();
        let active_state = existing.join("tailscaled.state");
        std::fs::write(&active_state, "mock-existing-state").unwrap();
        let arguments = fixture.parent.join("mock-arguments");
        let binaries = mock_binaries(
            &fixture,
            &format!(
                "case \"$HTTP_PROXY\" in http://spike:*@127.0.0.1:*) ;; *) exit 19 ;; esac\ntest \"$HTTPS_PROXY\" = \"$HTTP_PROXY\"\ntest \"$http_proxy\" = \"$HTTP_PROXY\"\ntest \"$https_proxy\" = \"$HTTP_PROXY\"\nprintf '%s\\n' \"$@\" > '{}'\nprintf '%s\\n' 'SOCKS5 listening on 127.0.0.1:43123' >&2\nexec sleep 10",
                arguments.display(),
            ),
        );
        let mut storage = ProxyEditorStorage::create(&fixture.parent, &fixture.active).unwrap();
        let lease = storage.lease().unwrap();
        let context = ConnectorDnsContext::new_with_storage(None, Some(lease.clone()));
        let mut socket = None;
        let mut bridge = None;
        context
            .scope(async {
                let fail_dial: UnderlyingDial = std::sync::Arc::new(|_, _| {
                    Box::pin(async { anyhow::bail!("mock bridge does not dial during startup") })
                });
                let mut daemon = StartedDaemon::start(
                    &config,
                    &binaries,
                    lease.directories(),
                    "mock",
                    Default::default(),
                    PolicyTransportDials {
                        derp: None,
                        control: Some(fail_dial),
                    },
                )
                .await
                .unwrap();
                assert!(daemon.child.try_wait().unwrap().is_none());
                assert_ne!(daemon.state_directory, existing);
                assert!(
                    daemon
                        .state_directory
                        .starts_with(&lease.directories().state_dir)
                );
                assert_eq!(
                    std::fs::read_to_string(&active_state).unwrap(),
                    "mock-existing-state"
                );
                let captured = std::fs::read_to_string(&arguments).unwrap();
                assert!(captured.contains("--tun=userspace-networking\n"));
                assert!(captured.contains(&format!(
                    "--state={}\n",
                    daemon.state_directory.join("tailscaled.state").display()
                )));
                assert!(captured.contains("--port=0\n"));
                assert!(!std::path::Path::new(&binaries.tailscale).exists());
                let listener =
                    std::os::unix::net::UnixListener::bind(&daemon.runtime_socket.path).unwrap();
                socket = Some(daemon.runtime_socket.path.clone());
                let address = daemon.policy_proxy.as_ref().unwrap().address;
                bridge = Some(address);
                assert!(tokio::net::TcpStream::connect(address).await.is_ok());
                // Timeout does not release the owner or pretend the daemon exited.
                assert!(
                    context
                        .children
                        .close_and_wait(Duration::from_millis(20))
                        .await
                        .is_err()
                );
                assert!(daemon.child.try_wait().unwrap().is_none());
                assert!(daemon.runtime_socket.path.exists());
                drop(listener);
                drop(daemon);
            })
            .await;
        acknowledge(std::sync::Arc::clone(&context)).await;
        assert!(!socket.unwrap().exists());
        assert!(
            tokio::net::TcpStream::connect(bridge.unwrap())
                .await
                .is_err()
        );
        drop(context);
        drop(lease);
        storage.cleanup().unwrap();
        assert_eq!(
            std::fs::read_to_string(&active_state).unwrap(),
            "mock-existing-state"
        );
    }

    #[tokio::test]
    async fn registration_progress_does_not_transfer_or_retire_pending_daemon() {
        let fixture = Fixture::new();
        let config = config();
        let mut binaries = mock_binaries(
            &fixture,
            "test -z \"${HTTP_PROXY+x}\"\nprintf '%s\\n' 'SOCKS5 listening on 127.0.0.1:43123' >&2\nexec sleep 10",
        );
        let cli = fixture.parent.join("mock-cli");
        script(
            &cli,
            "printf '%s\\n' '{\"AuthURL\":\"https://login.example.test/mock-secret\",\"BackendState\":\"NeedsLogin\"}'\nexec sleep 10",
        );
        binaries.tailscale = cli.into_os_string();
        let mut storage = ProxyEditorStorage::create(&fixture.parent, &fixture.active).unwrap();
        let lease = storage.lease().unwrap();
        let context = ConnectorDnsContext::new_with_storage(None, Some(lease.clone()));
        context.scope(async {
            let mut daemon = StartedDaemon::start(
                &config, &binaries, lease.directories(), "mock", Default::default(),
                PolicyTransportDials { derp: None, control: None },
            ).await.unwrap();
            let (sent, received) = tokio::sync::oneshot::channel();
            let mut sent = Some(sent);
            let mut registration = Box::pin(configure_daemon(
                &binaries, &config, &daemon.runtime_socket.path, &daemon.state_directory,
                Duration::from_secs(20), |event| {
                    assert!(event.auth_url.is_some());
                    if let Some(sent) = sent.take() { let _ = sent.send(()); }
                    Ok(())
                },
            ));
            tokio::select! {
                result = &mut registration => panic!("mock registration exited before authorization: {result:?}"),
                result = tokio::time::timeout(Duration::from_secs(2), received) => result.unwrap().unwrap(),
            }
            // Cancelling the CLI root leaves the daemon with its explicit owner.
            drop(registration);
            assert!(daemon.child.try_wait().unwrap().is_none());
            assert!(context.children.close_and_wait(Duration::from_millis(20)).await.is_err());
            drop(daemon);
        }).await;
        acknowledge(std::sync::Arc::clone(&context)).await;
        drop(context);
        drop(lease);
        storage.cleanup().unwrap();
    }

    #[tokio::test]
    async fn startup_failure_and_cancellation_keep_acknowledged_cleanup() {
        for cancel in [false, true] {
            let fixture = Fixture::new();
            let config = config();
            let signal = fixture.parent.join("mock-daemon-started");
            let binaries = mock_binaries(
                &fixture,
                &if cancel {
                    format!("printf started > '{}'\nexec sleep 10", signal.display())
                } else {
                    "exit 17".to_owned()
                },
            );
            let mut storage = ProxyEditorStorage::create(&fixture.parent, &fixture.active).unwrap();
            let lease = storage.lease().unwrap();
            let context = ConnectorDnsContext::new_with_storage(None, Some(lease.clone()));
            context.scope(async {
                let mut start = Box::pin(StartedDaemon::start(
                    &config, &binaries, lease.directories(), "mock", Default::default(),
                    PolicyTransportDials { derp: None, control: None },
                ));
                if cancel {
                    let started = child_signal(&signal);
                    tokio::select! {
                        result = &mut start => assert!(result.is_err(), "mock daemon must wait for a listener"),
                        started = tokio::time::timeout(Duration::from_secs(5), started) => {
                            started.expect("mock daemon did not start").unwrap();
                        }
                    }
                } else {
                    assert!(start.as_mut().await.is_err());
                }
                drop(start);
            }).await;
            acknowledge(std::sync::Arc::clone(&context)).await;
            drop(context);
            drop(lease);
            storage.cleanup().unwrap();
        }
    }

    #[tokio::test]
    async fn daemon_startup_does_not_trace_raw_authorization_output() {
        use std::io::Write;
        use std::sync::{Arc, Mutex};
        use tracing::instrument::WithSubscriber;

        struct TraceBuffer(Arc<Mutex<Vec<u8>>>);
        impl Write for TraceBuffer {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let output = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&output);
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .without_time()
            .with_writer(move || TraceBuffer(Arc::clone(&captured)))
            .finish();
        let fixture = Fixture::new();
        let config = config();
        let binaries = mock_binaries(
            &fixture,
            "printf '%s\\n' 'https://login.example.test/mock-secret'\nprintf '%s\\n' 'https://login.example.test/mock-secret' >&2\nprintf '%s\\n' 'SOCKS5 listening on 127.0.0.1:43123' >&2\nexec sleep 10",
        );
        let mut storage = ProxyEditorStorage::create(&fixture.parent, &fixture.active).unwrap();
        let lease = storage.lease().unwrap();
        let context = ConnectorDnsContext::new_with_storage(None, Some(lease.clone()));
        context
            .scope(async {
                let daemon = StartedDaemon::start(
                    &config,
                    &binaries,
                    lease.directories(),
                    "mock",
                    Default::default(),
                    PolicyTransportDials {
                        derp: None,
                        control: None,
                    },
                )
                .await
                .unwrap();
                tracing::debug!("mock startup complete");
                drop(daemon);
            })
            .with_subscriber(subscriber)
            .await;
        acknowledge(Arc::clone(&context)).await;
        let logs = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        assert!(logs.contains("mock startup complete"));
        assert!(!logs.contains("mock-secret"));
        drop(context);
        drop(lease);
        storage.cleanup().unwrap();
    }
}
