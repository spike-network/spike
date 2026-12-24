//! Snapshot-bound, on-demand information panels. No background timer.

use super::script::{ScriptInput, ScriptKind, ScriptRuntime};
use crate::profile::{PanelContent, PanelDefinition, Profile};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
// Refresh attempts are timed on the runtime clock.
use tokio::time::Instant;

#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize)]
pub enum PanelTrigger {
    #[default]
    #[serde(rename = "button")]
    Button,
    #[serde(rename = "auto-interval")]
    AutoInterval,
}

impl PanelTrigger {
    fn as_str(self) -> &'static str {
        match self {
            Self::Button => "button",
            Self::AutoInterval => "auto-interval",
        }
    }
}

#[derive(Serialize)]
pub struct PanelView {
    name: String,
    #[serde(flatten)]
    content: PanelContent,
    script_name: Option<String>,
    update_interval: Option<u64>,
    refresh_due: bool,
    refreshing: bool,
    last_updated_at_unix: Option<u64>,
    pub(crate) error: Option<String>,
}

#[derive(Clone)]
struct PanelState {
    content: PanelContent,
    last_attempt: Option<Instant>,
    last_updated_at_unix: Option<u64>,
    error: Option<String>,
}

struct Panel {
    definition: PanelDefinition,
    state: Mutex<PanelState>,
    refresh: tokio::sync::Mutex<()>,
}

impl Panel {
    fn state(&self) -> std::sync::MutexGuard<'_, PanelState> {
        self.state.lock().unwrap_or_else(|error| error.into_inner())
    }

    fn due(&self, state: &PanelState) -> bool {
        self.definition.script_name.is_some()
            && self.definition.update_interval.is_some_and(|seconds| {
                state
                    .last_attempt
                    .is_none_or(|at| at.elapsed() >= Duration::from_secs(seconds))
            })
    }

    fn view(&self) -> PanelView {
        let state = self.state();
        PanelView {
            name: self.definition.name.clone(),
            content: state.content.clone(),
            script_name: self.definition.script_name.clone(),
            update_interval: self.definition.update_interval,
            refresh_due: self.due(&state),
            refreshing: self.refresh.try_lock().is_err(),
            last_updated_at_unix: state.last_updated_at_unix,
            error: state.error.clone(),
        }
    }
}

pub struct Panels {
    entries: Vec<Panel>,
    script_binding: blake3::Hash,
}

impl Panels {
    pub(crate) fn from_profile(
        profile: &Profile,
        scripts: &ScriptRuntime,
        previous: Option<&Self>,
    ) -> Result<Self> {
        let definitions = PanelDefinition::from_profile(profile).map_err(anyhow::Error::msg)?;
        for definition in &definitions {
            if let Some(name) = &definition.script_name {
                let script = scripts.find(name).with_context(|| {
                    format!("panel `{}` refers to an undefined script", definition.name)
                })?;
                ensure!(
                    script.kind == ScriptKind::Generic,
                    "panel `{}` requires a generic script",
                    definition.name
                );
            }
        }
        let mut hash = blake3::Hasher::new();
        hash.update(scripts.source_content_binding().as_bytes());
        for section in profile.sections.iter().filter(|s| {
            s.name.eq_ignore_ascii_case("Script") || s.name.eq_ignore_ascii_case("Scripting")
        }) {
            for entry in &section.entries {
                if let crate::profile::Entry::Named { name, body, .. } = entry {
                    for field in [name, body] {
                        hash.update(&(field.len() as u64).to_le_bytes());
                        hash.update(field.as_bytes());
                    }
                }
            }
        }
        let script_binding = hash.finalize();
        let previous = previous.filter(|p| p.script_binding == script_binding);
        let entries = definitions
            .into_iter()
            .map(|definition| {
                // Copy only completed content, never an in-flight task or lock
                // from an older snapshot into the candidate revision.
                let state = previous
                    .and_then(|previous| {
                        previous.entries.iter().find(|p| p.definition == definition)
                    })
                    .map(|p| p.state().clone())
                    .unwrap_or_else(|| PanelState {
                        content: definition.content.clone(),
                        last_attempt: None,
                        last_updated_at_unix: None,
                        error: None,
                    });
                Panel {
                    definition,
                    state: Mutex::new(state),
                    refresh: tokio::sync::Mutex::new(()),
                }
            })
            .collect();
        Ok(Self {
            entries,
            script_binding,
        })
    }

    pub fn views(&self) -> Vec<PanelView> {
        self.entries.iter().map(Panel::view).collect()
    }

    pub(crate) fn configuration_binding(&self) -> Result<blake3::Hash> {
        let mut hash = blake3::Hasher::new();
        if self
            .entries
            .iter()
            .any(|panel| panel.definition.script_name.is_some())
        {
            hash.update(self.script_binding.as_bytes());
        }
        for panel in &self.entries {
            let bytes = serde_json::to_vec(&panel.definition)?;
            hash.update(&(bytes.len() as u64).to_le_bytes());
            hash.update(&bytes);
        }
        Ok(hash.finalize())
    }

    pub(crate) async fn refresh(
        &self,
        name: &str,
        trigger: PanelTrigger,
        scripts: &ScriptRuntime,
    ) -> Result<PanelView> {
        let panel = self
            .entries
            .iter()
            .find(|p| p.definition.name == name)
            .context("panel is not defined")?;
        let Some(script_name) = &panel.definition.script_name else {
            return Ok(panel.view());
        };
        let Ok(guard) = panel.refresh.try_lock() else {
            return Ok(panel.view());
        };
        {
            let mut state = panel.state();
            if matches!(trigger, PanelTrigger::AutoInterval) && !panel.due(&state) {
                drop(state);
                drop(guard);
                return Ok(panel.view());
            }
            state.last_attempt = Some(Instant::now());
        }
        let output = scripts
            .run_named(
                script_name,
                Some(trigger.as_str()),
                ScriptInput {
                    input: Some(serde_json::json!({
                        "purpose": "panel",
                        "position": "policy-selection",
                        "panelName": panel.definition.name,
                    })),
                    ..ScriptInput::default()
                },
            )
            .await;
        let result = output.and_then(|output| {
            let content: PanelContent =
                serde_json::from_value(output.value).context("invalid panel script result")?;
            content.validate().map_err(anyhow::Error::msg)?;
            Ok(content)
        });
        {
            let mut state = panel.state();
            match result {
                Ok(content) => {
                    state.content = content;
                    state.error = None;
                    state.last_updated_at_unix = Some(
                        SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs(),
                    );
                }
                Err(error) => state.error = Some(error.to_string()),
            }
        }
        drop(guard);
        Ok(panel.view())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn panel(body: &str) -> Panel {
        let definition = PanelDefinition::parse("Status", body).unwrap();
        Panel {
            state: Mutex::new(PanelState {
                content: definition.content.clone(),
                last_attempt: None,
                last_updated_at_unix: None,
                error: None,
            }),
            definition,
            refresh: tokio::sync::Mutex::new(()),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn automatic_refresh_is_on_demand_and_uses_monotonic_attempt_time() {
        for body in ["title=Static,update-interval=1", "script-name=report"] {
            assert!(!panel(body).view().refresh_due);
        }
        let automatic = panel("script-name=report,update-interval=60");
        assert!(automatic.view().refresh_due);
        automatic.state().last_attempt = Some(Instant::now());
        assert!(!automatic.view().refresh_due);
        tokio::time::advance(Duration::from_secs(61)).await;
        assert!(automatic.view().refresh_due);
        let zero = panel("script-name=report,update-interval=0");
        zero.state().last_attempt = Some(Instant::now());
        assert!(zero.view().refresh_due);
    }

    #[test]
    fn cached_content_remains_readable_while_a_refresh_is_in_flight() {
        let panel = panel("title=Initial,script-name=report,update-interval=60");
        let guard = panel.refresh.try_lock().unwrap();
        let view = panel.view();
        assert!(view.refreshing);
        assert_eq!(view.content.title, "Initial");
        assert!(panel.refresh.try_lock().is_err());
        drop(guard);
        assert!(!panel.view().refreshing);
    }

    #[test]
    fn script_result_requires_title_and_accepts_the_public_color_key() {
        assert!(
            serde_json::from_value::<PanelContent>(serde_json::json!({"content":"text"})).is_err()
        );
        let content: PanelContent =
            serde_json::from_value(serde_json::json!({"title":"Result","icon-color":"FF00AA"}))
                .unwrap();
        assert!(content.validate().is_ok());
        assert_eq!(content.content, "");
        assert_eq!(content.icon_color.as_deref(), Some("FF00AA"));
        assert!(
            serde_json::from_value::<PanelContent>(
                serde_json::json!({"title":"Result","style":"unknown"})
            )
            .is_err()
        );
    }
}
