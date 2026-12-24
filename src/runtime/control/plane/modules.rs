//! Profile module inspection and update orchestration.

use super::*;
use crate::runtime::modules::{
    LocalModuleSourceStage, module_source_digest, read_module_text, resolve_local_module_file,
};
use serde_json::json;

impl ControlPlane {
    pub(in crate::runtime::control) fn module_catalog(
        &self,
    ) -> Result<crate::runtime::modules::ModuleCatalog> {
        crate::runtime::modules::ModuleCatalog::open(&self.directories.state_dir)
    }

    pub(in crate::runtime::control) fn listed_profile_modules(&self) -> Result<Vec<String>> {
        let path = self.active_profile_path();
        let profile = crate::profile::parse_file(
            &path,
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .with_context(|| format!("parse {}", path.display()))?;
        crate::profile::profile_module_names(&profile).map_err(|error| anyhow::anyhow!("{error}"))
    }

    pub fn list_modules(&self) -> Result<Value> {
        self.list_modules_with_import_candidate(None)
    }

    /// One module's inventory entry plus its source text. `source` selects
    /// `installed` or `local` when both kinds share the name.
    pub fn module_detail(&self, name: &str, source: Option<&str>) -> Result<Value> {
        let listing = self.list_modules()?;
        let entry = listing["modules"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|module| {
                module["name"] == name && source.is_none_or(|source| module["source"] == source)
            })
            .cloned()
            .with_context(|| format!("module `{name}` was not found"))?;
        let path = match entry["source"].as_str() {
            Some("installed") => entry["file"]
                .as_str()
                .map(|file| {
                    self.module_catalog()
                        .map(|catalog| catalog.root().join(file))
                })
                .transpose()?,
            _ => entry["source_path"].as_str().map(PathBuf::from),
        }
        .context("module source is unavailable")?;
        let text = crate::runtime::modules::read_module_text(
            &path,
            crate::runtime::modules::MAX_MODULE_BYTES,
        )
        .ok();
        let mut entry = entry;
        entry["text"] = text.into();
        Ok(serde_json::json!({ "ok": true, "module": entry }))
    }

    pub(in crate::runtime::control) fn list_modules_with_import_candidate(
        &self,
        import_candidate: Option<&Path>,
    ) -> Result<Value> {
        let catalog = self.module_catalog()?;
        let installed = catalog.list()?;
        let profile_names = self.listed_profile_modules().unwrap_or_default();
        let profile_path = self.active_profile_path();
        let declarations = crate::profile::parse_file(
            &profile_path,
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .and_then(|profile| {
            crate::profile::resolve_profile_module_sources_with_arguments(
                &profile,
                &profile_path,
                &Default::default(),
                Some(catalog.root()),
            )
        });
        let declarations_inspected = declarations.is_ok();
        let declarations = declarations.unwrap_or_default();
        let declared_sources = declarations
            .iter()
            .map(|declaration| declaration.source.clone())
            .collect::<Vec<_>>();
        let declared_arguments = |name: Option<&str>, path: &Path| {
            let canonical = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
            declarations
                .iter()
                .find(|declaration| {
                    name.is_none_or(|name| declaration.source.name == name)
                        && declaration
                            .source
                            .path
                            .canonicalize()
                            .unwrap_or_else(|_| declaration.source.path.clone())
                            == canonical
                })
                .map(|declaration| declaration.arguments.clone())
                .unwrap_or_default()
        };
        let mut local = crate::runtime::modules::local_module_inventory(
            &profile_path,
            &catalog,
            &declared_sources,
            import_candidate,
        )?;
        for module in &mut local {
            let Some(path) = module["source_path"].as_str().map(PathBuf::from) else {
                continue;
            };
            let mut arguments =
                serde_json::from_value::<std::collections::BTreeMap<String, String>>(
                    module["arguments"].clone(),
                )
                .unwrap_or_default();
            arguments.extend(declared_arguments(None, &path));
            if let Some(object) = module.as_object_mut() {
                object.extend(crate::runtime::modules::module_details(&path, &arguments));
            }
        }
        let profile_declared = profile_names
            .iter()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>();
        let mut available = profile_names.clone();
        for module in &installed {
            if !available.iter().any(|name| name == &module.name) {
                available.push(module.name.clone());
            }
        }
        available.sort();
        let mut enabled = profile_names;
        for module in &installed {
            if module.enabled && !enabled.iter().any(|name| name == &module.name) {
                enabled.push(module.name.clone());
            }
        }
        enabled.sort();
        let mut modules = installed
            .into_iter()
            .map(|module| -> Result<Value> {
                let info = catalog.source_info_for(&module)?;
                let path = catalog.root().join(&module.file);
                let declared_installed = declarations.iter().any(|declaration| {
                    declaration.source.name == module.name && declaration.source.path == path
                });
                let mut arguments = module.arguments.clone();
                arguments.extend(declared_arguments(Some(&module.name), &path));
                let shadowed = profile_declared.contains(&module.name) && !declared_installed;
                let mut entry = serde_json::json!({
                    "name": module.name,
                    "file": module.file,
                    "url": module.url,
                    "enabled": module.enabled,
                    "source": "installed",
                    "type": "remote",
                    "profile_declared": declared_installed,
                    "shadowed": shadowed,
                    "effective_enabled": !shadowed && (module.enabled || declared_installed),
                    "display_name": info.name,
                    "description": info.description,
                    "arguments_description": info.arguments_description,
                    "system": info.system,
                    "requirement": info.requirement,
                    "argument_defaults": info.arguments,
                    "argument_names": info.argument_names,
                    "headers": info.headers,
                    "arguments": module.arguments,
                });
                if let Some(object) = entry.as_object_mut() {
                    object.extend(crate::runtime::modules::module_details(&path, &arguments));
                }
                Ok(entry)
            })
            .collect::<Result<Vec<_>>>()?;
        for module in &local {
            if let Some(name) = module["name"].as_str() {
                if !available.iter().any(|value| value == name) {
                    available.push(name.to_owned());
                }
                if module["effective_enabled"] == true && !enabled.iter().any(|value| value == name)
                {
                    enabled.push(name.to_owned());
                }
            }
        }
        available.sort();
        enabled.sort();
        modules.extend(local);
        Ok(serde_json::json!({
            "ok": true,
            "enabled": enabled,
            "available": available,
            "modules": modules,
            "declarations_inspected": declarations_inspected,
            "profile_path": profile_path,
        }))
    }

    pub(in crate::runtime::control) async fn update_modules(
        self: &Arc<Self>,
        body: &Value,
        expected_profile: Option<&Path>,
    ) -> Result<Value> {
        if body.get("content").is_some() {
            return self.update_module_source(body, expected_profile).await;
        }
        if body.get("source").and_then(Value::as_str) == Some("local") {
            let profile_path = body
                .get("profile_path")
                .map(|value| {
                    value
                        .as_str()
                        .context("local module profile_path must be text")
                })
                .transpose()?
                .map(PathBuf::from);
            let file = body
                .get("file")
                .and_then(Value::as_str)
                .context("file is required for a local module")?
                .to_owned();
            let enabled = body
                .get("enabled")
                .map(|value| {
                    value
                        .as_bool()
                        .context("local module enabled must be a boolean")
                })
                .transpose()?;
            let arguments = body
                .get("arguments")
                .map(|value| {
                    serde_json::from_value::<std::collections::BTreeMap<String, String>>(
                        value.clone(),
                    )
                })
                .transpose()
                .context("local module arguments must be a string map")?;
            ensure!(
                enabled.is_some() || arguments.is_some(),
                "local module update requires enabled or arguments"
            );
            return self
                .commit_module_update(expected_profile, move |catalog| {
                    if let Some(profile_path) = profile_path {
                        ensure!(
                            self.active_profile_path() == profile_path,
                            "active profile changed before local module update"
                        );
                    }
                    let path = crate::runtime::modules::resolve_local_module_file(
                        &self.active_profile_path(),
                        &file,
                    )?;
                    ensure!(
                        !path.starts_with(
                            self.directories.state_dir.join("modules").canonicalize()?
                        ),
                        "installed module sources cannot be configured as local modules"
                    );
                    if enabled != Some(false) || arguments.is_some() {
                        let text = crate::runtime::modules::read_module_text(&path, 1024 * 1024)?;
                        crate::profile::inspect_module_source(&text)?;
                    }
                    catalog.set_local_instance(&path, enabled, arguments)
                })
                .await;
        }
        if let Some(name) = body.get("uninstall").and_then(Value::as_str) {
            let name = name.to_owned();
            return self
                .commit_module_update(expected_profile, move |catalog| catalog.uninstall(&name))
                .await;
        }
        if let Some(names) = body.get("uninstall").and_then(Value::as_array) {
            let mut uninstall = Vec::with_capacity(names.len());
            for value in names {
                let Some(name) = value.as_str() else {
                    return Ok(control_error_value("uninstall names must be strings"));
                };
                uninstall.push(name.to_owned());
            }
            return self
                .commit_module_update(expected_profile, move |catalog| {
                    for name in uninstall {
                        catalog.uninstall(&name)?;
                    }
                    Ok(())
                })
                .await;
        }
        if let Some(url) = body.get("url").and_then(Value::as_str) {
            let Some(name) = body.get("name").and_then(Value::as_str) else {
                return Ok(control_error_value("name is required to install a module"));
            };
            let name = name.to_owned();
            let url = url.to_owned();
            let enabled = body.get("enabled").and_then(Value::as_bool).unwrap_or(true);
            let arguments = body
                .get("arguments")
                .map(|value| {
                    serde_json::from_value::<std::collections::BTreeMap<String, String>>(
                        value.clone(),
                    )
                })
                .transpose()
                .context("module arguments must be a string map")?;
            if let Some(arguments) = &arguments {
                crate::profile::validate_module_argument_overrides(arguments)
                    .map_err(|error| anyhow::anyhow!(error))?;
            }
            let text = self.fetch_module_text(&url).await?;
            let started = unix_time_millis() / 1000;
            let mut installed = None;
            let result = self
                .commit_module_update(expected_profile, |catalog| {
                    installed = Some(catalog.install(&name, &url, text.as_bytes())?.name);
                    if let Some(arguments) = arguments {
                        catalog.set_arguments(&name, arguments)?;
                    }
                    catalog.set_enabled(&name, enabled)?;
                    Ok(())
                })
                .await?;
            if result.get("error").is_none()
                && let Some(installed) = installed
            {
                self.refresh_module_resources(&installed, started);
            }
            return Ok(result);
        }
        if let Some(arguments) = body.get("arguments") {
            let name = body
                .get("name")
                .and_then(Value::as_str)
                .context("name is required to set module arguments")?
                .to_owned();
            let arguments = serde_json::from_value::<std::collections::BTreeMap<String, String>>(
                arguments.clone(),
            )
            .context("module arguments must be a string map")?;
            return self
                .commit_module_update(expected_profile, move |catalog| {
                    catalog.set_arguments(&name, arguments)?;
                    if let Some(enabled) = body.get("enabled").and_then(Value::as_bool) {
                        catalog.set_enabled(&name, enabled)?;
                    }
                    Ok(())
                })
                .await;
        }
        if let Some(name) = body.get("name").and_then(Value::as_str)
            && let Some(enabled) = body.get("enabled").and_then(Value::as_bool)
        {
            let name = name.to_owned();
            return self
                .commit_module_update(expected_profile, move |catalog| {
                    catalog.set_enabled(&name, enabled)?;
                    Ok(())
                })
                .await;
        }
        let mut toggles = Vec::new();
        if let Some(object) = body.as_object() {
            for (name, value) in object {
                if matches!(
                    name.as_str(),
                    "url" | "name" | "enabled" | "uninstall" | "ok"
                ) {
                    continue;
                }
                let Some(enabled) = value.as_bool() else {
                    return Ok(control_error_value(format!(
                        "module `{name}` toggle must be a boolean"
                    )));
                };
                toggles.push((name.clone(), enabled));
            }
        }
        if toggles.is_empty() {
            return Ok(control_error_value(
                "module update requires url+name, uninstall, or name toggles",
            ));
        }
        self.commit_module_update(expected_profile, move |catalog| {
            for (name, enabled) in toggles {
                catalog.set_enabled(&name, enabled)?;
            }
            Ok(())
        })
        .await
    }

    pub(in crate::runtime::control) async fn commit_module_update<F>(
        &self,
        expected_profile: Option<&Path>,
        mutate: F,
    ) -> Result<Value>
    where
        F: FnOnce(&crate::runtime::modules::ModuleCatalogStage) -> Result<()>,
    {
        let _reload_guard = self.reload_lock.lock().await;
        if let Some(expected) = expected_profile {
            ensure!(
                self.active_profile_path() == expected,
                "active profile changed during module update"
            );
        }
        let catalog = self.module_catalog()?;
        let stage = catalog.stage()?;
        mutate(&stage)?;
        let profile_path = self.active_profile_path();
        self.validate_profile_candidate_locked(&profile_path, Some(stage.staged_root()))
            .await?;
        let commit = stage.commit()?;
        let reload = match self.reload_snapshot_locked(false, false, false).await {
            Ok(reload) => reload,
            Err(error) => {
                let message = format!("{error:#}");
                if let Err(rollback) = commit.rollback() {
                    self.events.publish(
                        "runtime.reload-failed",
                        serde_json::json!({ "error": message }),
                    );
                    bail!("module reload failed: {message}; catalog rollback failed: {rollback:#}");
                }
                self.events.publish(
                    "runtime.reload-failed",
                    serde_json::json!({ "error": message }),
                );
                return Ok(control_error_value(message));
            }
        };
        commit.finish();
        self.provider_refresh_notify.notify_one();
        self.events.publish("runtime.reloaded", &reload);
        self.list_modules()
    }

    pub(in crate::runtime::control) async fn fetch_module_text(&self, url: &str) -> Result<String> {
        // Loopback installs are a control-plane action and must not depend on
        // the current group selection. Public HTTPS still follows runtime policy.
        let fetch_policy = if url.starts_with("http://127.0.0.1")
            || url.starts_with("http://localhost")
            || url.starts_with("http://[::1]")
        {
            crate::runtime::provider::remote_cache::RemoteFetchPolicy::bootstrap(
                self.current().engine.runtime_metrics(),
            )
        } else {
            let snap = self.current();
            crate::runtime::snapshot::active_remote_fetch_policy(
                Arc::clone(&snap.router),
                Arc::clone(&snap.engine),
                Arc::clone(&snap.geoip),
            )
        };
        let (text, _) = crate::runtime::provider::remote_cache::load_text_with_policy(
            url,
            Path::new("."),
            "modules",
            "module",
            Duration::ZERO,
            &crate::runtime::provider::remote_cache::RemoteCacheOptions {
                cache_writes: false,
                force_refresh: true,
                allow_stale_on_error: false,
                max_bytes: 1024 * 1024,
                ..crate::runtime::provider::remote_cache::RemoteCacheOptions::default()
            },
            &fetch_policy,
        )
        .await
        .with_context(|| {
            format!(
                "fetch module {}",
                crate::runtime::provider::remote_cache::display_remote_resource(url)
            )
        })?;
        Ok(text)
    }
}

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
                catalog
                    .local_instances()?
                    .remove(&path)
                    .map(|instance| instance.arguments)
                    .unwrap_or_default()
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
