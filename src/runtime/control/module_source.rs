use super::ControlPlane;
use crate::runtime::modules::{
    LocalModuleSourceStage, module_source_digest, read_module_text, resolve_local_module_file,
};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::path::Path;

impl ControlPlane {
    fn local_module_source_path(&self, body: &Value) -> Result<std::path::PathBuf> {
        let profile = body
            .get("profile_path")
            .and_then(Value::as_str)
            .context("profile_path is required for module source access")?;
        ensure!(
            self.active_profile_path() == Path::new(profile),
            "active profile changed before module source access"
        );
        let file = body
            .get("file")
            .and_then(Value::as_str)
            .context("file is required for module source access")?;
        let path = resolve_local_module_file(&self.active_profile_path(), file)?;
        let catalog = self.module_catalog()?;
        ensure!(
            !path.starts_with(catalog.root().canonicalize()?),
            "installed sources cannot be edited as local modules"
        );
        Ok(path)
    }

    pub async fn read_local_module_source(&self, body: &Value) -> Result<Value> {
        let _guard = self.reload_lock.lock().await;
        let path = self.local_module_source_path(body)?;
        let content = read_module_text(&path, 1024 * 1024)?;
        Ok(
            json!({"ok":true,"file":body["file"],"profile_path":self.active_profile_path(),"source_path":path,"sha256":module_source_digest(&content),"content":content}),
        )
    }

    pub(super) async fn update_local_module_source(
        &self,
        body: &Value,
        expected_profile: Option<&Path>,
    ) -> Result<Value> {
        let _guard = self.reload_lock.lock().await;
        let profile = self.active_profile_path();
        ensure!(
            expected_profile.is_none_or(|expected| expected == profile),
            "active profile changed during module source update"
        );
        let path = self.local_module_source_path(body)?;
        ensure!(
            body.get("enabled").is_none() && body.get("arguments").is_none(),
            "source edits cannot also change module instance state"
        );
        let content = body
            .get("content")
            .and_then(Value::as_str)
            .context("module content must be text")?;
        let create = body
            .get("create")
            .map(|value| value.as_bool().context("module create must be a boolean"))
            .transpose()?
            .unwrap_or(false);
        let expected = body
            .get("expected_sha256")
            .map(|value| {
                value
                    .as_str()
                    .context("module expected_sha256 must be text")
            })
            .transpose()?;
        let mut stage = LocalModuleSourceStage::prepare(&path, content, expected, create)?;
        let catalog = self.module_catalog()?;
        let sources = std::collections::BTreeMap::from([(path.clone(), content.to_owned())]);
        let inventory =
            self.list_modules_with_import_candidate(create.then_some(path.as_path()))?;
        ensure!(
            inventory["declarations_inspected"] == true,
            "module declarations cannot be resolved"
        );
        let active = inventory["modules"]
            .as_array()
            .context("module inventory is unavailable")?
            .iter()
            .any(|entry| entry["source_path"] == json!(path) && entry["effective_enabled"] == true);
        if !active {
            let arguments = catalog.local_arguments()?.remove(&path).unwrap_or_default();
            crate::profile::parse_module_source_with_arguments(
                content,
                &path,
                &crate::profile::ParseOptions {
                    expand_includes: true,
                    ..Default::default()
                },
                &arguments,
            )?;
        }
        self.validate_profile_module_candidate_locked(&profile, None, Some(&sources))
            .await?;
        // Re-resolve after asynchronous validation so a replaced symlink cannot redirect the write.
        ensure!(
            self.local_module_source_path(body)? == path,
            "module source path changed during validation"
        );
        stage.commit()?;
        stage.validate_updated()?;
        let reload = match self.reload_snapshot_locked(false, false, false).await {
            Ok(reload) => reload,
            Err(error) => {
                if let Err(rollback) = stage.rollback() {
                    bail!("module source reload failed; source rollback failed: {rollback:#}");
                }
                return Err(error);
            }
        };
        stage.validate_updated()?;
        stage.finish();
        self.provider_refresh_notify.notify_one();
        self.events.publish("runtime.reloaded", &reload);
        Ok(json!({"ok":true,"file":body["file"],"profile_path":profile}))
    }
}
