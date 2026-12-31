//! Auth-key warnings that outlive a failed session start.
//!
//! Sessions start lazily, so a rejected or expired key would otherwise leave
//! only a per-attempt log line. A warning stays recorded for its node identity
//! until that node registers again, and every change is broadcast so the
//! runtime that owns the state directory can publish it as an event.

use super::TailscaleConfig;
use super::registration::AuthKeyProblem;
use crate::runtime::RuntimeDirectories;
use crate::runtime::observability::events::RuntimeEventLog;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use tokio::sync::broadcast;
use tracing::{info, warn};

const MAX_WARNINGS: usize = 64;
const CHANGE_CAPACITY: usize = 32;

type WarningKey = (PathBuf, [u8; 32]);

struct Warning {
    section: String,
    problem: AuthKeyProblem,
}

/// A warning set (`problem` present) or cleared for one node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AuthWarningChange {
    pub state_dir: PathBuf,
    pub section: String,
    pub problem: Option<AuthKeyProblem>,
}

fn warnings() -> &'static Mutex<HashMap<WarningKey, Warning>> {
    static WARNINGS: OnceLock<Mutex<HashMap<WarningKey, Warning>>> = OnceLock::new();
    WARNINGS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn changes() -> &'static broadcast::Sender<AuthWarningChange> {
    static CHANGES: OnceLock<broadcast::Sender<AuthWarningChange>> = OnceLock::new();
    CHANGES.get_or_init(|| broadcast::channel(CHANGE_CAPACITY).0)
}

fn subscribe() -> broadcast::Receiver<AuthWarningChange> {
    changes().subscribe()
}

fn publish_change(events: &RuntimeEventLog, change: AuthWarningChange) {
    match change.problem {
        Some(problem) => events.publish(
            "tailscale.auth-warning",
            serde_json::json!({ "section": change.section, "problem": problem.as_str() }),
        ),
        None => events.publish(
            "tailscale.authorized",
            serde_json::json!({ "section": change.section }),
        ),
    };
}

/// Publish this runtime's warnings as `tailscale.auth-warning` and
/// `tailscale.authorized` events, starting with those already recorded.
/// Other runtimes in the process use other state directories and are ignored.
pub(crate) async fn publish_events(state_dir: PathBuf, events: Arc<RuntimeEventLog>) {
    let mut changes = subscribe();
    let mut existing = warnings()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .iter()
        .filter(|((directory, _), _)| *directory == state_dir)
        .map(|(_, warning)| AuthWarningChange {
            state_dir: state_dir.clone(),
            section: warning.section.clone(),
            problem: Some(warning.problem),
        })
        .collect::<Vec<_>>();
    existing.sort_by(|left, right| left.section.cmp(&right.section));
    for change in existing {
        publish_change(&events, change);
    }
    loop {
        let change = match changes.recv().await {
            Ok(change) => change,
            Err(broadcast::error::RecvError::Lagged(_)) => continue,
            Err(broadcast::error::RecvError::Closed) => return,
        };
        if change.state_dir == state_dir {
            publish_change(&events, change);
        }
    }
}

fn key(directories: &RuntimeDirectories, config: &TailscaleConfig) -> WarningKey {
    (directories.state_dir.clone(), config.identity_digest)
}

/// Record a failed registration. Repeated attempts with the same verdict
/// neither log nor broadcast again.
pub(super) fn record(
    directories: &RuntimeDirectories,
    config: &TailscaleConfig,
    problem: AuthKeyProblem,
) {
    let key = key(directories, config);
    {
        let mut warnings = warnings()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if warnings
            .get(&key)
            .is_some_and(|warning| warning.problem == problem)
        {
            return;
        }
        if warnings.len() >= MAX_WARNINGS
            && !warnings.contains_key(&key)
            && let Some(evicted) = warnings.keys().next().cloned()
        {
            warnings.remove(&evicted);
        }
        warnings.insert(
            key.clone(),
            Warning {
                section: config.section_name.clone(),
                problem,
            },
        );
    }
    warn!(
        section = %config.section_name,
        problem = problem.as_str(),
        "{problem}; the node stays unauthorized until it registers again"
    );
    let _ = changes().send(AuthWarningChange {
        state_dir: key.0,
        section: config.section_name.clone(),
        problem: Some(problem),
    });
}

/// Clear the warning once the node registers and reaches Running.
pub(super) fn clear(directories: &RuntimeDirectories, config: &TailscaleConfig) {
    let key = key(directories, config);
    let removed = warnings()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .remove(&key);
    let Some(warning) = removed else {
        return;
    };
    info!(
        section = %warning.section,
        "Tailscale node authorized; auth key warning cleared"
    );
    let _ = changes().send(AuthWarningChange {
        state_dir: key.0,
        section: warning.section,
        problem: None,
    });
}

pub(super) fn current(
    directories: &RuntimeDirectories,
    config: &TailscaleConfig,
) -> Option<AuthKeyProblem> {
    warnings()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(&key(directories, config))
        .map(|warning| warning.problem)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{ParseOptions, parse_str};
    use crate::runtime::outbound::tailscale::config_from_profile;
    use std::time::Duration;

    fn config(auth_key: &str) -> Arc<TailscaleConfig> {
        let profile = parse_str(
            &format!(
                "[Tailscale mock-tailnet]\nauth-key = {auth_key}\ncontrol-url = https://control.example.test\n"
            ),
            &ParseOptions::default(),
        )
        .unwrap();
        config_from_profile(&profile, "mock-tailnet").unwrap()
    }

    fn directories(name: &str) -> RuntimeDirectories {
        let root =
            std::env::temp_dir().join(format!("spike-auth-warning-{}-{name}", std::process::id()));
        RuntimeDirectories {
            cache_dir: root.join("cache"),
            state_dir: root.join("state"),
            runtime_dir: root.join("runtime"),
        }
    }

    #[tokio::test]
    async fn warning_persists_until_the_same_node_registers_again() {
        let directories = directories("persist");
        let other = self::directories("persist-other");
        let config = config("mock-secret");
        let events = RuntimeEventLog::new(16);
        let mut received = events.subscribe();

        // A warning recorded before the forwarder starts is still published.
        record(&directories, &config, AuthKeyProblem::Rejected);
        let task = tokio::spawn(publish_events(
            directories.state_dir.clone(),
            Arc::clone(&events),
        ));
        let mut next = async || {
            tokio::time::timeout(Duration::from_secs(2), received.recv())
                .await
                .unwrap()
                .unwrap()
                .control()
                .into_owned()
        };
        let event = next().await;
        assert_eq!(event.kind, "tailscale.auth-warning");
        assert_eq!(event.severity, "warning");
        assert_eq!(
            event.data,
            serde_json::json!({ "section": "mock-tailnet", "problem": "rejected" })
        );

        // A repeated verdict and another runtime's node publish nothing here.
        record(&directories, &config, AuthKeyProblem::Rejected);
        record(&other, &config, AuthKeyProblem::Expired);
        assert_eq!(current(&other, &config), Some(AuthKeyProblem::Expired));
        record(&directories, &config, AuthKeyProblem::Expired);
        assert_eq!(next().await.data["problem"], "expired");
        assert_eq!(current(&directories, &self::config("mock-key")), None);

        clear(&directories, &config);
        let event = next().await;
        assert_eq!(event.kind, "tailscale.authorized");
        assert_eq!(current(&directories, &config), None);
        clear(&directories, &config);
        clear(&other, &config);
        task.abort();
        assert!(received.try_recv().is_err());
        assert!(!format!("{:?}", events.snapshot(0, 16, None)).contains("mock-secret"));
    }
}
