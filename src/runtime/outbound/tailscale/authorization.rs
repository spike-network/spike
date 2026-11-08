//! Private draft login, without policy-session or probe publication.

use super::{
    Binaries, PolicyTransportDials, RegistrationPurpose, TailscaleConfig, UnderlyingDial,
    daemon::StartedDaemon, registration::BackendState,
};
use crate::runtime::RuntimeDirectories;
use anyhow::{Result, anyhow, ensure};
use std::sync::Arc;
use std::time::Duration;

#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EditorTailscaleAuthorizationStage {
    Starting,
    WaitingForUser,
    Authorizing,
    Retiring,
}

/// The address is private and deliberately has no Debug or Serialize view.
#[doc(hidden)]
pub struct EditorTailscaleAuthorizationProgress {
    pub stage: EditorTailscaleAuthorizationStage,
    pub auth_url: Option<reqwest::Url>,
}

pub(crate) struct DraftAuthorization {
    config: Arc<TailscaleConfig>,
    binaries: Binaries,
    directories: RuntimeDirectories,
    dial_options: super::super::DialOptions,
    transport: Option<PolicyTransportDials>,
    daemon: Option<StartedDaemon>,
}

impl DraftAuthorization {
    pub(crate) fn prepare_runtime_binding(
        &self,
        registration: &super::publication::registration::Registration,
        owner: &std::path::Path,
        state_root: &std::path::Path,
    ) -> Result<super::publication::registration::PreparedIdentityBinding> {
        registration.prepare_runtime_binding(owner, &self.config, state_root)
    }

    pub(crate) fn verify_save_identity(
        &self,
        owner: &std::path::Path,
        candidate: &crate::profile::Profile,
        section: &str,
        identity: &super::identity::AuthorizedIdentity,
    ) -> Result<()> {
        ensure!(
            section == self.config.section_name,
            "Identity save tunnel changed"
        );
        let config = super::config_from_profile(candidate, section)?;
        ensure!(
            config.interactive_login && config.auth_key.is_none(),
            "Identity save requires interactive login without an auth key"
        );
        identity.verify(owner, &config)
    }

    pub(crate) fn capture_identity(
        &self,
        owner: &std::path::Path,
        storage: crate::runtime::ProxyEditorStorageLease,
    ) -> Result<super::identity::AuthorizedIdentity> {
        ensure!(self.daemon.is_none(), "Draft daemon has not retired");
        super::identity::AuthorizedIdentity::capture(owner, &self.config, storage)
    }

    pub(crate) fn verify_identity(
        &self,
        owner: &std::path::Path,
        identity: &super::identity::AuthorizedIdentity,
    ) -> Result<()> {
        identity.verify(owner, &self.config)
    }

    pub(crate) fn new(
        config: Arc<TailscaleConfig>,
        directories: RuntimeDirectories,
        dial_options: super::super::DialOptions,
        derp: Option<UnderlyingDial>,
        control: Option<UnderlyingDial>,
    ) -> Result<Self> {
        ensure!(
            config.interactive_login && config.auth_key.is_none(),
            "Draft authorization requires interactive login"
        );
        ensure!(
            config.registered_identity.is_none(),
            "Draft authorization cannot borrow a registered identity"
        );
        Ok(Self {
            config,
            directories,
            dial_options,
            binaries: Binaries::resolve()?,
            transport: Some(PolicyTransportDials { derp, control }),
            daemon: None,
        })
    }

    pub(crate) async fn authorize(
        &mut self,
        deadline: tokio::time::Instant,
        mut observe: impl FnMut(EditorTailscaleAuthorizationProgress) -> Result<()>,
    ) -> Result<()> {
        let transport = self
            .transport
            .take()
            .ok_or_else(|| anyhow!("Draft authorization already started"))?;
        let identity = self
            .directories
            .state_dir
            .join("tailscale")
            .join(super::hex_prefix(&self.config.identity_digest, 32));
        ensure!(
            matches!(std::fs::symlink_metadata(identity), Err(error) if error.kind() == std::io::ErrorKind::NotFound),
            "Draft authorization requires an unused private identity"
        );
        observe(EditorTailscaleAuthorizationProgress {
            stage: EditorTailscaleAuthorizationStage::Starting,
            auth_url: None,
        })?;
        self.daemon = Some(
            StartedDaemon::start(
                &self.config,
                &self.binaries,
                &self.directories,
                &format!("auth-{:016x}", rand::random::<u64>()),
                self.dial_options,
                transport,
            )
            .await?,
        );
        let daemon = self.daemon.as_ref().expect("owned authorization daemon");
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        ensure!(!remaining.is_zero(), "Draft authorization timed out");
        super::register_daemon(
            &self.binaries,
            &self.config,
            &daemon.runtime_socket.path,
            &daemon.state_directory,
            remaining,
            RegistrationPurpose::Authorization,
            |progress| {
                let waiting =
                    progress.auth_url.is_some() || progress.state == BackendState::NeedsMachineAuth;
                observe(EditorTailscaleAuthorizationProgress {
                    stage: if waiting {
                        EditorTailscaleAuthorizationStage::WaitingForUser
                    } else {
                        EditorTailscaleAuthorizationStage::Authorizing
                    },
                    auth_url: progress.auth_url,
                })
            },
        )
        .await?;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            ensure!(!remaining.is_zero(), "Draft authorization timed out");
            let value = super::query_daemon_status(
                &self.binaries,
                &daemon.runtime_socket.path,
                remaining.min(Duration::from_secs(3)),
                "draft authorization",
            )
            .await?;
            match super::status::backend_state(&value)? {
                BackendState::Running => return Ok(()),
                BackendState::NeedsMachineAuth => observe(EditorTailscaleAuthorizationProgress {
                    stage: EditorTailscaleAuthorizationStage::WaitingForUser,
                    auth_url: None,
                })?,
                BackendState::NoState | BackendState::Starting => {
                    observe(EditorTailscaleAuthorizationProgress {
                        stage: EditorTailscaleAuthorizationStage::Authorizing,
                        auth_url: None,
                    })?
                }
                _ => return Err(anyhow!("Draft daemon authorization failed")),
            }
            tokio::time::sleep(super::DAEMON_POLL_INTERVAL.min(remaining)).await;
        }
    }

    /// Interrupted retirement retains the daemon and can be retried.
    pub(crate) async fn retire(&mut self, timeout: Duration) -> Result<()> {
        if let Some(daemon) = self.daemon.as_mut() {
            tokio::time::timeout(timeout, async {
                if daemon.child.try_wait()?.is_none() {
                    daemon.child.start_kill()?;
                }
                daemon.child.wait().await?;
                Ok::<_, anyhow::Error>(())
            })
            .await
            .map_err(|_| anyhow!("Draft daemon exit was not acknowledged"))??;
            self.daemon.take();
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn set_test_binaries(&mut self, daemon: &std::path::Path, cli: &std::path::Path) {
        self.binaries = Binaries {
            tailscaled: daemon.into(),
            tailscale: cli.into(),
        };
    }
}

#[cfg(all(test, unix))]
mod save_tests {
    use super::*;
    use crate::runtime::{ProxyEditorStorage, editor::editor_storage::tests::Fixture};
    use std::os::unix::fs::OpenOptionsExt;

    #[tokio::test]
    async fn tailscale_identity_matches_frozen_copy_candidate_not_original_section() {
        use crate::runtime::editor::named_tunnel_proxy_editor::ProxyDraftMutation;
        use crate::runtime::editor::named_tunnel_proxy_sources::BoundNamedTunnelProxyDraft;
        let fixture = Fixture::new();
        let owner = fixture.parent.join("Owner.conf");
        let leaf = fixture.parent.join("Tunnel.conf");
        let cache = fixture.parent.join("cache");
        let text = "[Proxy]\nOriginal = tailscale,section-name=Original\n[Tailscale Original]\n#!include Tunnel.conf #!MACOS-ONLY\n[Rule]\nFINAL,DIRECT\n";
        std::fs::write(&owner, text).unwrap();
        std::fs::write(&leaf, "[Tailscale Original]\ninteractive-login=true\ncontrol-url=https://control.example.test/service\n").unwrap();
        let entry = crate::profile::proxy_profile_entries(text)
            .unwrap()
            .remove(0);
        let prepared =
            crate::runtime::editor::profile_unlink_transaction::prepare_copied_named_tunnel_proxy_graph(
                &owner,
                &owner,
                &cache,
                None,
                entry.definition.unwrap(),
            )
            .await
            .unwrap();
        let save = Arc::new(prepared.graph)
            .prepare_node_save(BoundNamedTunnelProxyDraft {
                profile_path: owner.clone(),
                proxy_path: owner.clone(),
                installed_dir: None,
                expected_binding: prepared.sources.sources.binding,
                mutation: ProxyDraftMutation::Duplicate {
                    line: entry.line,
                    expected_raw_line: entry.raw_line,
                    name: "Copy".into(),
                    definition: prepared.definition,
                },
                tunnel_sources: Vec::new(),
                acknowledge_shared_references: false,
            })
            .await
            .unwrap();
        let section = &save.plan().edit.name;
        let config = super::super::config_from_profile(save.candidate_profile(), section).unwrap();
        let mut storage = ProxyEditorStorage::create(&fixture.parent, &fixture.active).unwrap();
        let lease = storage.lease().unwrap();
        let directory = lease
            .directories()
            .state_dir
            .join("tailscale")
            .join(super::super::hex_prefix(&config.identity_digest, 32));
        crate::runtime::directories::ensure_private_directory(&directory).unwrap();
        let path = directory.join("tailscaled.state");
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        std::io::Write::write_all(&mut file, b"mock-copy-identity").unwrap();
        drop(file);
        let identity =
            super::super::identity::AuthorizedIdentity::capture(&owner, &config, lease).unwrap();
        let login = DraftAuthorization {
            config,
            binaries: Binaries {
                tailscaled: "mock-daemon".into(),
                tailscale: "mock-cli".into(),
            },
            directories: fixture.active.clone(),
            dial_options: super::super::super::DialOptions::default(),
            transport: None,
            daemon: None,
        };
        login
            .verify_save_identity(&owner, save.candidate_profile(), section, &identity)
            .unwrap();
        assert!(
            login
                .verify_save_identity(&owner, save.candidate_profile(), "Original", &identity)
                .is_err()
        );
        let mut foreign = save.candidate_profile().clone();
        for block in &mut foreign.sections {
            if block.name == "Tailscale" && block.arg.as_deref() == Some(section) {
                for entry in &mut block.entries {
                    if let crate::profile::Entry::KeyValue { key, value, .. } = entry
                        && key == "control-url"
                    {
                        *value = "https://other.example.test/service".into();
                    }
                }
            }
        }
        assert!(
            login
                .verify_save_identity(&owner, &foreign, section, &identity)
                .is_err()
        );
        assert!(
            save.plan()
                .new_documents
                .iter()
                .all(|document| !document.path.exists())
        );
        assert_eq!(std::fs::read_to_string(&owner).unwrap(), text);
        drop(identity);
        storage.cleanup().unwrap();
    }

    #[test]
    fn tailscale_save_identity_rejects_final_scope_or_login_substitution() {
        let fixture = Fixture::new();
        let owner = fixture.parent.join("Owner.conf");
        let other = fixture.parent.join("Other.conf");
        let text = "[Tailscale mock-tunnel]\ninteractive-login=true\ncontrol-url=https://control.example.test/service\n";
        std::fs::write(&owner, text).unwrap();
        std::fs::write(&other, text).unwrap();
        let parse = |text: &str| {
            crate::profile::parse_str(text, &crate::profile::ParseOptions::default()).unwrap()
        };
        let candidate = parse(text);
        let config = super::super::config_from_profile(&candidate, "mock-tunnel").unwrap();
        let mut storage = ProxyEditorStorage::create(&fixture.parent, &fixture.active).unwrap();
        let lease = storage.lease().unwrap();
        let directory = lease
            .directories()
            .state_dir
            .join("tailscale")
            .join(super::super::hex_prefix(&config.identity_digest, 32));
        crate::runtime::directories::ensure_private_directory(&directory).unwrap();
        let path = directory.join("tailscaled.state");
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        std::io::Write::write_all(&mut file, b"mock-private-identity").unwrap();
        drop(file);
        let identity =
            super::super::identity::AuthorizedIdentity::capture(&owner, &config, lease).unwrap();
        let login = DraftAuthorization {
            config,
            binaries: Binaries {
                tailscaled: "mock-daemon".into(),
                tailscale: "mock-cli".into(),
            },
            directories: fixture.active.clone(),
            dial_options: super::super::super::DialOptions::default(),
            transport: None,
            daemon: None,
        };
        login
            .verify_save_identity(&owner, &candidate, "mock-tunnel", &identity)
            .unwrap();
        assert!(
            login
                .verify_save_identity(&other, &candidate, "mock-tunnel", &identity)
                .is_err()
        );
        let extra = parse(&format!(
            "{text}[Tailscale other-tunnel]\ninteractive-login=true\ncontrol-url=https://control.example.test/service\n"
        ));
        assert!(
            login
                .verify_save_identity(&owner, &extra, "other-tunnel", &identity)
                .is_err()
        );
        for changed in [
            text.replace("/service", "/other"),
            text.replace("interactive-login=true", "interactive-login=false"),
            format!("{text}auth-key=mock-secret\n"),
        ] {
            assert!(
                login
                    .verify_save_identity(&owner, &parse(&changed), "mock-tunnel", &identity)
                    .is_err()
            );
        }
        let non_identity_change = parse(&format!("{text}hostname=mock-after\n"));
        login
            .verify_save_identity(&owner, &non_identity_change, "mock-tunnel", &identity)
            .unwrap();
        std::fs::write(&path, b"mock-external-identity").unwrap();
        assert!(
            login
                .verify_save_identity(&owner, &candidate, "mock-tunnel", &identity)
                .is_err()
        );
        drop(identity);
        drop(login);
        storage.cleanup().unwrap();
    }
}
