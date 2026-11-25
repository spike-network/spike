use super::super::ControlPlane;
use crate::runtime::modules::{
    LocalModuleSourceStage, module_source_digest, read_module_text, resolve_local_module_file,
};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

impl ControlPlane {
    fn installed_module_source_path(
        &self,
        body: &Value,
    ) -> Result<(PathBuf, crate::runtime::modules::InstalledModule)> {
        let profile = body
            .get("profile_path")
            .and_then(Value::as_str)
            .context("profile_path is required for module source access")?;
        ensure!(
            self.active_profile_path() == Path::new(profile),
            "active profile changed before module source access"
        );
        let name = body
            .get("name")
            .and_then(Value::as_str)
            .context("module name is required")?;
        let catalog = self.module_catalog()?;
        let mut matches = catalog
            .list()?
            .into_iter()
            .filter(|module| module.name == name);
        let module = matches.next().context("installed module is unavailable")?;
        ensure!(
            matches.next().is_none(),
            "installed module name is ambiguous"
        );
        let file = Path::new(&module.file);
        ensure!(
            file.components().count() == 1
                && matches!(
                    file.components().next(),
                    Some(std::path::Component::Normal(_))
                )
                && file
                    .extension()
                    .is_some_and(|extension| extension == "sgmodule"),
            "installed module source path is invalid"
        );
        let path = catalog.root().join(file);
        ensure!(
            std::fs::symlink_metadata(&path)?.file_type().is_file(),
            "installed module source must be a regular file"
        );
        let root = catalog.root().canonicalize()?;
        let path = path.canonicalize()?;
        ensure!(
            path.parent() == Some(root.as_path()),
            "installed module source escapes its catalog"
        );
        Ok((path, module))
    }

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

    pub async fn read_module_source(&self, body: &Value) -> Result<Value> {
        let _guard = self.reload_lock.lock().await;
        let installed = body.get("source").and_then(Value::as_str) == Some("installed");
        let (path, module) = if installed {
            let (path, module) = self.installed_module_source_path(body)?;
            (path, Some(module))
        } else {
            ensure!(
                body.get("source").is_none_or(|source| source == "local"),
                "unsupported module source"
            );
            (self.local_module_source_path(body)?, None)
        };
        let content = read_module_text(&path, 1024 * 1024)?;
        Ok(
            json!({"ok":true,"file":module.as_ref().map_or_else(|| body["file"].clone(), |module| json!(module.file)),"name":module.as_ref().map(|module| &module.name),"source":if installed {"installed"} else {"local"},"profile_path":self.active_profile_path(),"source_path":path,"sha256":module_source_digest(&content),"content":content}),
        )
    }

    pub(in crate::runtime::control) async fn update_module_source(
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
        let installed = body.get("source").and_then(Value::as_str) == Some("installed");
        let (path, module) = if installed {
            let (path, module) = self.installed_module_source_path(body)?;
            ensure!(
                body.get("expected_source_path")
                    .and_then(Value::as_str)
                    .map(Path::new)
                    == Some(path.as_path()),
                "installed module source changed before editing"
            );
            ensure!(
                body.get("create").is_none()
                    && body.get("url").is_none()
                    && body.get("uninstall").is_none()
                    && body.get("file").is_none(),
                "installed source edits cannot change catalog identity"
            );
            (path, Some(module))
        } else {
            ensure!(
                body.get("source").and_then(Value::as_str) == Some("local"),
                "unsupported module source"
            );
            (self.local_module_source_path(body)?, None)
        };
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
            .any(|entry| {
                let same_source = module.as_ref().map_or_else(
                    || entry["source_path"] == json!(path),
                    |module| entry["source"] == "installed" && entry["name"] == module.name,
                );
                same_source && entry["effective_enabled"] == true
            });
        if !active {
            let arguments = if let Some(module) = &module {
                module.arguments.clone()
            } else {
                catalog.local_arguments()?.remove(&path).unwrap_or_default()
            };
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
            if let Some(module) = &module {
                let (current_path, current_module) = self.installed_module_source_path(body)?;
                current_path == path && current_module == *module
            } else {
                self.local_module_source_path(body)? == path
            },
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
        Ok(
            json!({"ok":true,"file":module.as_ref().map_or_else(|| body["file"].clone(), |module| json!(module.file)),"profile_path":profile}),
        )
    }
}
