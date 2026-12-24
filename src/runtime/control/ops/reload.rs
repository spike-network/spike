use super::{ListenPlan, ReloadRuntimeConfig, RuntimeSnapshot, StartupSettings};
use anyhow::{Context, Result, ensure};

pub struct SnapshotActivationPlan {
    original_revision: u64,
    original_profile: std::path::PathBuf,
    original_startup: StartupSettings,
    pub reload: crate::runtime::ControlReload,
    current_plan: ListenPlan,
    pub candidate_plan: ListenPlan,
    current_mtproto_listen: Option<std::net::SocketAddr>,
    candidate_mtproto_listen: Option<std::net::SocketAddr>,
    candidate_startup: StartupSettings,
}

impl SnapshotActivationPlan {
    pub fn new(
        current: &RuntimeSnapshot,
        candidate: &RuntimeSnapshot,
        config: &ReloadRuntimeConfig,
    ) -> Result<Self> {
        ensure!(
            current.revision.checked_add(1) == Some(candidate.revision),
            "Snapshot activation revision changed"
        );
        let original_startup = config
            .startup
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        let changes = reload_changes_with_startup(current, candidate, config, &original_startup)?;
        let (groups, leaves) = candidate.engine.policy_counts();
        let reload = crate::runtime::ControlReload {
            schema_version: crate::runtime::CONTROL_RELOAD_SCHEMA_VERSION,
            ok: true,
            message: format!(
                "reloaded {} groups={} leaves={} rules={}",
                candidate.profile_path.display(),
                groups,
                leaves,
                candidate.router.rule_count(),
            ),
            revision: candidate.revision,
            profile: candidate.profile_path.display().to_string(),
            loaded_at_unix: candidate.loaded_at_unix,
            groups,
            leaves,
            rules: candidate.router.rule_count(),
            classification: changes.classification(),
            hot_applied: changes.hot_applied,
            restart_required: changes.restart_required,
        };
        Ok(Self {
            original_revision: current.revision,
            original_profile: current.profile_path.clone(),
            original_startup,
            reload,
            current_plan: config.candidate_listener_security.plan(&current.profile),
            candidate_plan: config.candidate_listener_security.plan(&candidate.profile),
            current_mtproto_listen: current
                .mtproto
                .as_ref()
                .map(|runtime| runtime.listen_addr())
                .transpose()
                .context("current MTProto listen address")?,
            candidate_mtproto_listen: candidate
                .mtproto
                .as_ref()
                .map(|runtime| runtime.listen_addr())
                .transpose()
                .context("candidate MTProto listen address")?,
            candidate_startup: config.candidate_startup(&candidate.profile)?,
        })
    }

    pub fn verify(
        &self,
        current: &RuntimeSnapshot,
        candidate: &RuntimeSnapshot,
        config: &ReloadRuntimeConfig,
    ) -> Result<()> {
        let observed = Self::new(current, candidate, config)?;
        ensure!(
            self.original_revision == observed.original_revision
                && self.original_profile == observed.original_profile
                && self.original_startup == observed.original_startup
                && self.reload == observed.reload
                && self.current_plan.data_addrs() == observed.current_plan.data_addrs()
                && self.candidate_plan.data_addrs() == observed.candidate_plan.data_addrs()
                && self.current_mtproto_listen == observed.current_mtproto_listen
                && self.candidate_mtproto_listen == observed.candidate_mtproto_listen
                && self.candidate_startup == observed.candidate_startup,
            "Snapshot activation plan changed"
        );
        Ok(())
    }

    /// Move the reusable listeners to the candidate's addresses.
    pub(in crate::runtime::control) async fn migrate_listeners(
        &self,
        listeners: &mut crate::runtime::live_listeners::LiveListenerSet,
        forwards: Vec<crate::profile::PortForwardingConfig>,
    ) -> Result<()> {
        listeners
            .reconcile_with_http_auth(
                self.candidate_plan.data_addrs(),
                self.candidate_mtproto_listen,
                forwards,
                self.candidate_plan.http_listener_authentication(),
            )
            .await
            .context("migrate reusable listeners")
    }

    /// Put the listeners back on the current snapshot's addresses.
    pub(in crate::runtime::control) async fn restore_listeners(
        &self,
        listeners: &mut crate::runtime::live_listeners::LiveListenerSet,
        forwards: Vec<crate::profile::PortForwardingConfig>,
    ) -> Result<()> {
        listeners
            .reconcile_with_http_auth(
                self.current_plan.data_addrs(),
                self.current_mtproto_listen,
                forwards,
                self.current_plan.http_listener_authentication(),
            )
            .await
            .context("restore previous listeners")
    }

    /// Record the candidate's listeners as the running startup settings.
    pub(in crate::runtime::control) fn apply_hot_listeners(&self, config: &ReloadRuntimeConfig) {
        config.apply_hot_listeners(&self.candidate_startup);
    }
}

#[derive(Debug)]
pub struct ReloadChanges {
    pub hot_applied: Vec<crate::runtime::ControlReloadChange>,
    pub restart_required: Vec<crate::runtime::ControlReloadChange>,
}

impl ReloadChanges {
    test_support_fn! {
        pub(super) fn classification(&self) -> crate::runtime::ControlReloadClassification {
            use crate::runtime::ControlReloadClassification::{
                HotApply, Mixed, NoChange, RestartRequired,
            };
            match (
                self.hot_applied.is_empty(),
                self.restart_required.is_empty(),
            ) {
                (true, true) => NoChange,
                (false, true) => HotApply,
                (true, false) => RestartRequired,
                (false, false) => Mixed,
            }
        }
    }
}

/// An invalid preview. The issue carries the innermost user error's code,
/// args and template message when there is one (never the English detail
/// chain, which can contain parser lines), else the generic `code`.
pub(super) fn invalid_reload_preview(
    current_revision: u64,
    code: &str,
    error: Option<&anyhow::Error>,
) -> crate::runtime::ControlReloadPreview {
    let issue = match error.and_then(crate::runtime::user_error::user_error) {
        Some(user) => crate::runtime::ControlReloadIssue {
            code: user.code().into(),
            message: user.message(),
            args: user.detail().args,
        },
        None => crate::runtime::ControlReloadIssue {
            code: code.into(),
            message: "candidate profile could not be compiled; active runtime is unchanged".into(),
            args: Default::default(),
        },
    };
    crate::runtime::ControlReloadPreview {
        schema_version: crate::runtime::CONTROL_RELOAD_PREVIEW_SCHEMA_VERSION,
        ok: false,
        classification: crate::runtime::ControlReloadClassification::Invalid,
        current_revision,
        candidate_revision: None,
        hot_applied: Vec::new(),
        restart_required: Vec::new(),
        errors: vec![issue],
    }
}

pub fn reload_changes(
    current: &RuntimeSnapshot,
    candidate: &RuntimeSnapshot,
    config: &ReloadRuntimeConfig,
) -> Result<ReloadChanges> {
    let startup = config
        .startup
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    reload_changes_with_startup(current, candidate, config, &startup)
}

fn reload_changes_with_startup(
    current: &RuntimeSnapshot,
    candidate: &RuntimeSnapshot,
    config: &ReloadRuntimeConfig,
    startup: &StartupSettings,
) -> Result<ReloadChanges> {
    let current_facts = current.reload_facts(&config.effective)?;
    let candidate_facts = candidate.reload_facts(&config.effective)?;
    let mut hot_applied = Vec::new();
    for (before, after) in current_facts
        .categories
        .iter()
        .zip(&candidate_facts.categories)
    {
        debug_assert_eq!(before.field, after.field);
        if before.semantic != after.semantic || before.raw != after.raw {
            hot_applied.push(crate::runtime::ControlReloadChange {
                field: before.field.into(),
                before: before.summary.clone(),
                after: after.summary.clone(),
            });
        }
    }

    let candidate_startup = config.candidate_startup(&candidate.profile)?;
    push_startup_change(
        &mut hot_applied,
        "listeners.http_authentication",
        &startup.http_listener_auth,
        &candidate_startup.http_listener_auth,
        |value| format!("{} configured", value.len()),
    );
    push_startup_change(
        &mut hot_applied,
        "listeners.data",
        &startup.data_listeners,
        &candidate_startup.data_listeners,
        |value| {
            if value.is_empty() {
                "disabled".into()
            } else {
                value.join(",")
            }
        },
    );
    push_startup_change(
        &mut hot_applied,
        "listeners.mtproto",
        &startup.mtproto_listener,
        &candidate_startup.mtproto_listener,
        |value| value.clone().unwrap_or_else(|| "disabled".into()),
    );
    push_startup_change(
        &mut hot_applied,
        "listeners.port_forwarding",
        &startup.port_forwarding,
        &candidate_startup.port_forwarding,
        |value| {
            if value.is_empty() {
                "disabled".into()
            } else {
                format!("{} configured", value.len())
            }
        },
    );
    let mut restart_required = Vec::new();
    push_startup_change(
        &mut restart_required,
        "listeners.control_tcp",
        &startup.control_tcp,
        &candidate_startup.control_tcp,
        |value| value.clone().unwrap_or_else(|| "disabled".into()),
    );
    push_startup_change(
        &mut restart_required,
        "control.authentication",
        &startup.control_auth,
        &candidate_startup.control_auth,
        |value| {
            if value.is_some() {
                "configured".into()
            } else {
                "disabled".into()
            }
        },
    );
    push_startup_change(
        &mut restart_required,
        "control.tls",
        &startup.control_tls,
        &candidate_startup.control_tls,
        |value| {
            if value.is_some() {
                "enabled".into()
            } else {
                "disabled".into()
            }
        },
    );
    push_startup_change(
        &mut restart_required,
        "control.dashboard",
        &startup.control_dashboard,
        &candidate_startup.control_dashboard,
        |value| value.to_string(),
    );
    push_startup_change(
        &mut restart_required,
        "listeners.wifi_http_authentication",
        &startup.wifi_http_auth,
        &candidate_startup.wifi_http_auth,
        |value| {
            if value.is_some() {
                "configured".into()
            } else {
                "disabled".into()
            }
        },
    );

    if candidate.capture_restart_required() {
        // The host restarts Enhanced Mode to rebuild routes from this profile.
        restart_required.push(crate::runtime::ControlReloadChange {
            field: "capture.tun_plan".into(),
            before: "attached".into(),
            after: "changed".into(),
        });
    }

    Ok(ReloadChanges {
        hot_applied,
        restart_required,
    })
}

fn push_startup_change<T: PartialEq, F: Fn(&T) -> String>(
    changes: &mut Vec<crate::runtime::ControlReloadChange>,
    field: &str,
    before: &T,
    after: &T,
    summary: F,
) {
    if before != after {
        changes.push(crate::runtime::ControlReloadChange {
            field: field.into(),
            before: summary(before),
            after: summary(after),
        });
    }
}
