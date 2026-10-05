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
