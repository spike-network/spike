//! Installed `.sgmodule` catalog stored outside the Profile directory.

mod local;
mod source;
pub(crate) use local::{local_module_inventory, resolve_local_module_file};
pub(crate) use source::{LocalModuleSourceStage, module_source_digest};

use crate::profile::{Entry, Profile, Section, classify_section};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};

const INDEX_NAME: &str = "index.json";
pub(crate) const MAX_MODULE_BYTES: usize = 1024 * 1024;
const MAX_LOCAL_INSTANCES: usize = 256;
const MAX_INDEX_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct LocalModuleInstance {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub arguments: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InstalledModule {
    pub name: String,
    pub url: String,
    pub file: String,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub arguments: BTreeMap<String, String>,
}

fn default_enabled() -> bool {
    true
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
struct ModuleIndex {
    modules: Vec<InstalledModule>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    local_instances: BTreeMap<PathBuf, LocalModuleInstance>,
}

#[derive(Debug, Clone)]
pub struct ModuleCatalog {
    root: PathBuf,
}

pub(crate) struct ModuleCatalogStage {
    target: ModuleCatalog,
    candidate: ModuleCatalog,
}

pub(crate) struct ModuleCatalogCommit {
    target: ModuleCatalog,
    previous: ModuleIndex,
    candidate: ModuleIndex,
    previous_bodies: BTreeMap<String, Vec<u8>>,
    active: bool,
}

impl ModuleCatalog {
    pub fn open(state_root: &Path) -> Result<Self> {
        let root = state_root.join("modules");
        crate::runtime::directories::ensure_private_directory(&root)
            .with_context(|| format!("create module catalog {}", root.display()))?;
        Ok(Self { root })
    }

    pub fn at(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub(crate) fn root(&self) -> &Path {
        &self.root
    }

    pub(crate) fn stage(&self) -> Result<ModuleCatalogStage> {
        let parent = self
            .root
            .parent()
            .context("module catalog has no parent directory")?;
        let stage_root = parent.join(format!(
            ".modules-stage-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        crate::runtime::directories::ensure_private_directory(&stage_root)
            .with_context(|| format!("create staged module catalog {}", stage_root.display()))?;
        let candidate = Self::at(stage_root.clone());
        let result = (|| -> Result<()> {
            let index = self.load_index()?;
            for module in &index.modules {
                std::fs::copy(
                    self.root.join(&module.file),
                    candidate.root.join(&module.file),
                )
                .with_context(|| format!("stage module `{}`", module.name))?;
            }
            candidate.store_index(&index)
        })();
        if let Err(error) = result {
            let _ = std::fs::remove_dir_all(stage_root);
            return Err(error);
        }
        Ok(ModuleCatalogStage {
            target: self.clone(),
            candidate,
        })
    }

    pub fn list(&self) -> Result<Vec<InstalledModule>> {
        Ok(self.load_index()?.modules)
    }

    pub fn local_instances(&self) -> Result<BTreeMap<PathBuf, LocalModuleInstance>> {
        Ok(self.load_index()?.local_instances)
    }

    pub fn set_local_instance(
        &self,
        path: &Path,
        enabled: Option<bool>,
        arguments: Option<BTreeMap<String, String>>,
    ) -> Result<()> {
        let path = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
        if let Some(arguments) = &arguments {
            crate::profile::validate_module_argument_overrides(arguments)
                .map_err(|error| anyhow::anyhow!(error))?;
        }
        let mut index = self.load_index()?;
        let instance = index.local_instances.entry(path.clone()).or_default();
        if let Some(enabled) = enabled {
            instance.enabled = enabled;
        }
        if let Some(arguments) = arguments {
            instance.arguments = arguments;
        }
        if !instance.enabled && instance.arguments.is_empty() {
            index.local_instances.remove(&path);
        }
        ensure!(
            index.local_instances.len() <= MAX_LOCAL_INSTANCES,
            "local module instance limit exceeded"
        );
        self.store_index(&index)
    }

    /// Add the catalog's enabled installed modules and the enabled local
    /// module files beside `profile_path` to `profile`.
    pub fn merge_enabled_into_profile(
        &self,
        profile: &mut Profile,
        profile_path: &Path,
    ) -> Result<()> {
        self.merge_enabled_installed(profile)?;
        self.merge_enabled_local(profile, profile_path)
    }

    /// The argument overrides kept for installed modules, by name, and for
    /// local module files, by path.
    pub fn arguments(
        &self,
    ) -> Result<(
        crate::profile::ModuleInstanceArguments,
        crate::profile::ModuleSourceArguments,
    )> {
        Ok((self.instance_arguments()?, self.local_arguments()?))
    }

    fn merge_enabled_local(&self, profile: &mut Profile, profile_path: &Path) -> Result<()> {
        let root = profile_path
            .parent()
            .context("profile directory is unavailable")?
            .canonicalize()?;
        let declared = crate::profile::resolve_profile_module_sources(
            profile,
            profile_path,
            &Default::default(),
            Some(&self.root),
        )?;
        let paths = declared
            .iter()
            .filter_map(|source| source.path.canonicalize().ok())
            .collect::<BTreeSet<_>>();
        let mut names = declared
            .into_iter()
            .map(|source| source.name)
            .collect::<BTreeSet<_>>();
        let mut entries = Vec::new();
        for (path, instance) in self.local_instances()? {
            if !instance.enabled || !path.starts_with(&root) || paths.contains(&path) {
                continue;
            }
            // A vanished enabled source must fail loading rather than silently removing its patch.
            ensure!(path.is_file(), "enabled local module source is missing");
            ensure!(
                path.canonicalize()?.starts_with(&root),
                "enabled local module source escapes its directory"
            );
            let relative = path.strip_prefix(&root)?;
            let name = path
                .file_stem()
                .and_then(|value| value.to_str())
                .context("local module name is invalid")?
                .to_owned();
            ensure!(
                names.insert(name.clone()),
                "local module name conflicts with another enabled module"
            );
            let body = crate::profile::encode_profile_csv_token(&relative.to_string_lossy())
                .map_err(anyhow::Error::msg)?;
            entries.push(Entry::Named {
                module: None,
                raw: format!("{name} = {body}"),
                name,
                body,
                requirement: None,
                line: 0,
                file: None,
            });
        }
        if entries.is_empty() {
            return Ok(());
        }
        if let Some(section) = profile
            .sections
            .iter_mut()
            .find(|section| section.name.eq_ignore_ascii_case("Module"))
        {
            section.entries.extend(entries);
        } else {
            profile.sections.push(Section {
                raw_name: "Module".into(),
                name: "Module".into(),
                arg: None,
                kind: classify_section("Module"),
                entries,
                line: 0,
                file: None,
            });
        }
        Ok(())
    }

    fn local_arguments(&self) -> Result<crate::profile::ModuleSourceArguments> {
        Ok(self
            .local_instances()?
            .into_iter()
            .map(|(path, instance)| (path, instance.arguments))
            .collect())
    }

    pub fn install(&self, name: &str, url: &str, body: &[u8]) -> Result<InstalledModule> {
        let name = sanitize_module_name(name)?;
        ensure!(!body.is_empty(), "module `{name}` is empty");
        ensure!(
            body.len() <= MAX_MODULE_BYTES,
            "module `{name}` exceeds {MAX_MODULE_BYTES} bytes"
        );
        ensure!(
            url.starts_with("https://")
                || url.starts_with("http://127.0.0.1")
                || url.starts_with("http://localhost")
                || url.starts_with("http://[::1]"),
            "module URL must be HTTPS or loopback HTTP"
        );
        crate::profile::inspect_module_source(std::str::from_utf8(body)?)
            .with_context(|| format!("parse module `{name}`"))?;
        let file = format!("{name}.sgmodule");
        let dest = self.root.join(&file);
        atomic_write(&dest, body).with_context(|| format!("install module {file}"))?;
        let mut index = self.load_index()?;
        let enabled = index
            .modules
            .iter()
            .find(|module| module.name == name)
            .map(|module| module.enabled)
            .unwrap_or(true);
        let arguments = index
            .modules
            .iter()
            .find(|module| module.name == name)
            .map(|module| module.arguments.clone())
            .unwrap_or_default();
        index.modules.retain(|module| module.name != name);
        let installed = InstalledModule {
            name,
            url: crate::runtime::url_pattern::display_remote_resource(url),
            file,
            enabled,
            arguments,
        };
        index.modules.push(installed.clone());
        index
            .modules
            .sort_by(|left, right| left.name.cmp(&right.name));
        self.store_index(&index)?;
        Ok(installed)
    }

    pub fn uninstall(&self, name: &str) -> Result<()> {
        let name = sanitize_module_name(name)?;
        let mut index = self.load_index()?;
        let Some(installed) = index
            .modules
            .iter()
            .find(|module| module.name == name)
            .cloned()
        else {
            bail!("installed module `{name}` was not found");
        };
        let _ = std::fs::remove_file(self.root.join(&installed.file));
        index.modules.retain(|module| module.name != name);
        self.store_index(&index)
    }

    pub fn set_enabled(&self, name: &str, enabled: bool) -> Result<InstalledModule> {
        let name = sanitize_module_name(name)?;
        let mut index = self.load_index()?;
        let Some(installed) = index.modules.iter_mut().find(|module| module.name == name) else {
            bail!("installed module `{name}` was not found");
        };
        installed.enabled = enabled;
        let updated = installed.clone();
        self.store_index(&index)?;
        Ok(updated)
    }

    pub fn set_arguments(
        &self,
        name: &str,
        arguments: BTreeMap<String, String>,
    ) -> Result<InstalledModule> {
        let name = sanitize_module_name(name)?;
        crate::profile::validate_module_argument_overrides(&arguments)
            .map_err(|error| anyhow::anyhow!(error))?;
        let mut index = self.load_index()?;
        let installed = index
            .modules
            .iter_mut()
            .find(|module| module.name == name)
            .with_context(|| format!("installed module `{name}` was not found"))?;
        installed.arguments = arguments;
        let updated = installed.clone();
        self.store_index(&index)?;
        Ok(updated)
    }

    pub(crate) fn source_info_for(
        &self,
        installed: &InstalledModule,
    ) -> Result<crate::profile::ModuleSourceInfo> {
        let file = std::fs::File::open(self.root.join(&installed.file))?;
        let mut text = String::new();
        std::io::Read::read_to_string(
            &mut std::io::Read::take(file, MAX_MODULE_BYTES as u64 + 1),
            &mut text,
        )?;
        crate::profile::inspect_module_source(&text).map_err(|error| anyhow::anyhow!(error))
    }

    fn instance_arguments(&self) -> Result<crate::profile::ModuleInstanceArguments> {
        let mut arguments = BTreeMap::new();
        for module in self.list()? {
            crate::profile::validate_module_argument_overrides(&module.arguments)
                .map_err(|error| anyhow::anyhow!(error))?;
            arguments.insert(module.name, module.arguments);
        }
        Ok(arguments)
    }

    fn merge_enabled_installed(&self, profile: &mut Profile) -> Result<()> {
        if !self.root.join(INDEX_NAME).is_file() {
            return Ok(());
        }
        let existing = crate::profile::profile_module_names(profile)
            .map_err(|error| anyhow::anyhow!("{error}"))?;
        let existing = existing.into_iter().collect::<BTreeSet<_>>();
        let extras = self
            .list()?
            .into_iter()
            .filter(|module| module.enabled && !existing.contains(&module.name))
            .collect::<Vec<_>>();
        if extras.is_empty() {
            return Ok(());
        }
        let entries = extras
            .into_iter()
            .map(|module| -> Result<Entry> {
                // Catalog enables refer to the installed source, even when a local file has the same name.
                let body = crate::profile::encode_profile_csv_token(&module.url)
                    .map_err(anyhow::Error::msg)?;
                Ok(Entry::Named {
                    module: None,
                    name: module.name.clone(),
                    body: body.clone(),
                    requirement: None,
                    line: 0,
                    file: None,
                    raw: format!("{} = {body}", module.name),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        if let Some(section) = profile
            .sections
            .iter_mut()
            .find(|section| section.name.eq_ignore_ascii_case("Module"))
        {
            section.entries.extend(entries);
            return Ok(());
        }
        profile.sections.push(Section {
            raw_name: "Module".into(),
            name: "Module".into(),
            arg: None,
            kind: classify_section("Module"),
            entries,
            line: 0,
            file: None,
        });
        Ok(())
    }

    fn load_index(&self) -> Result<ModuleIndex> {
        let path = self.root.join(INDEX_NAME);
        if !path.exists() {
            return Ok(ModuleIndex::default());
        }
        let text = read_module_text(&path, MAX_INDEX_BYTES)?;
        let index: ModuleIndex =
            serde_json::from_str(&text).with_context(|| format!("parse {}", path.display()))?;
        ensure!(
            index.local_instances.len() <= MAX_LOCAL_INSTANCES,
            "local module instance limit exceeded"
        );
        for (path, instance) in &index.local_instances {
            ensure!(
                path.is_absolute()
                    && path
                        .extension()
                        .is_some_and(|extension| extension == "sgmodule")
                    && !path
                        .components()
                        .any(|part| matches!(part, std::path::Component::ParentDir))
                    && path.to_str().is_some_and(
                        |value| value.len() <= 4096 && !value.contains(['\r', '\n', '\0'])
                    ),
                "local module instance path is invalid"
            );
            crate::profile::validate_module_argument_overrides(&instance.arguments)
                .map_err(|error| anyhow::anyhow!(error))?;
        }
        Ok(index)
    }

    fn store_index(&self, index: &ModuleIndex) -> Result<()> {
        let path = self.root.join(INDEX_NAME);
        let text = serde_json::to_string_pretty(index)?;
        ensure!(
            text.len() <= MAX_INDEX_BYTES,
            "module catalog exceeds the size limit"
        );
        atomic_write(&path, text.as_bytes()).with_context(|| format!("write {}", path.display()))
    }
}

pub(crate) fn read_module_text(path: &Path, max_bytes: usize) -> Result<String> {
    ensure!(
        std::fs::metadata(path)?.is_file(),
        "module source must be a regular file"
    );
    let file = std::fs::File::open(path)?;
    ensure!(
        file.metadata()?.is_file(),
        "module source must be a regular file"
    );
    let mut text = String::new();
    std::io::Read::read_to_string(
        &mut std::io::Read::take(file, max_bytes as u64 + 1),
        &mut text,
    )?;
    ensure!(
        text.len() <= max_bytes,
        "module source exceeds the size limit"
    );
    Ok(text)
}

/// Load-time details of one module source: its modification time and the
/// lines each section contributes once expanded with `arguments`, or the load
/// error.
pub(crate) fn module_details(
    path: &Path,
    arguments: &BTreeMap<String, String>,
) -> serde_json::Map<String, serde_json::Value> {
    let mut details = serde_json::Map::new();
    let modified = std::fs::metadata(path)
        .and_then(|metadata| metadata.modified())
        .ok()
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|elapsed| elapsed.as_secs());
    details.insert("modified_unix".into(), serde_json::json!(modified));
    let text = read_module_text(path, MAX_MODULE_BYTES);
    let loaded = text
        .as_ref()
        .map_err(|error| format!("{error:#}"))
        .and_then(|text| {
            crate::profile::parse_module_source_with_arguments(
                text,
                path,
                &Default::default(),
                arguments,
            )
            .map_err(|error| error.to_string())
        });
    match loaded {
        Ok(module) => {
            let sections = module
                .sections
                .iter()
                .map(|section| {
                    let lines = section
                        .entries
                        .iter()
                        .filter_map(|entry| match entry {
                            Entry::KeyValue { raw, .. }
                            | Entry::Named { raw, .. }
                            | Entry::List { raw, .. }
                            | Entry::Include { raw, .. } => Some(raw.as_str()),
                            Entry::Comment { .. } => None,
                        })
                        .collect::<Vec<_>>();
                    serde_json::json!({ "name": section.raw_name, "lines": lines })
                })
                .collect::<Vec<_>>();
            details.insert("sections".into(), sections.into());
        }
        Err(error) => {
            details.insert("load_error".into(), error.into());
        }
    }
    details
}

impl ModuleCatalogStage {
    #[cfg(test)]
    pub(crate) fn catalog(&self) -> &ModuleCatalog {
        &self.candidate
    }

    pub(crate) fn staged_root(&self) -> &Path {
        self.candidate.root()
    }

    pub(crate) fn install(&self, name: &str, url: &str, body: &[u8]) -> Result<InstalledModule> {
        self.candidate.install(name, url, body)
    }

    pub(crate) fn uninstall(&self, name: &str) -> Result<()> {
        self.candidate.uninstall(name)
    }

    pub(crate) fn set_enabled(&self, name: &str, enabled: bool) -> Result<InstalledModule> {
        self.candidate.set_enabled(name, enabled)
    }

    pub(crate) fn set_arguments(
        &self,
        name: &str,
        arguments: BTreeMap<String, String>,
    ) -> Result<InstalledModule> {
        self.candidate.set_arguments(name, arguments)
    }

    pub(crate) fn set_local_instance(
        &self,
        path: &Path,
        enabled: Option<bool>,
        arguments: Option<BTreeMap<String, String>>,
    ) -> Result<()> {
        self.candidate.set_local_instance(path, enabled, arguments)
    }

    pub(crate) fn commit(self) -> Result<ModuleCatalogCommit> {
        let previous = self.target.load_index()?;
        let candidate = self.candidate.load_index()?;
        let previous_bodies = previous
            .modules
            .iter()
            .map(|module| {
                let body = std::fs::read(self.target.root.join(&module.file))
                    .with_context(|| format!("backup module `{}`", module.name))?;
                Ok((module.file.clone(), body))
            })
            .collect::<Result<BTreeMap<_, _>>>()?;
        let commit = ModuleCatalogCommit {
            target: self.target.clone(),
            previous,
            candidate,
            previous_bodies,
            active: true,
        };
        let result = (|| -> Result<()> {
            for module in &commit.candidate.modules {
                let source = self.candidate.root.join(&module.file);
                let destination = commit.target.root.join(&module.file);
                let bytes = std::fs::read(&source)
                    .with_context(|| format!("read staged module `{}`", module.name))?;
                atomic_write(&destination, &bytes)
                    .with_context(|| format!("commit module `{}`", module.name))?;
            }
            commit.target.store_index(&commit.candidate)
        })();
        if let Err(error) = result {
            let message = format!("{error:#}");
            if let Err(rollback) = commit.rollback() {
                bail!("module catalog commit failed: {message}; rollback failed: {rollback:#}");
            }
            return Err(error);
        }
        Ok(commit)
    }
}

impl Drop for ModuleCatalogStage {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.candidate.root);
    }
}

impl ModuleCatalogCommit {
    pub(crate) fn rollback(mut self) -> Result<()> {
        restore_catalog(
            &self.target,
            &self.previous,
            &self.candidate,
            &self.previous_bodies,
        )?;
        self.active = false;
        Ok(())
    }

    pub(crate) fn finish(mut self) {
        remove_unreferenced_files(&self.target, &self.previous, &self.candidate);
        self.active = false;
    }
}

impl Drop for ModuleCatalogCommit {
    fn drop(&mut self) {
        if self.active {
            let _ = restore_catalog(
                &self.target,
                &self.previous,
                &self.candidate,
                &self.previous_bodies,
            );
        }
    }
}

fn restore_catalog(
    catalog: &ModuleCatalog,
    previous: &ModuleIndex,
    candidate: &ModuleIndex,
    previous_bodies: &BTreeMap<String, Vec<u8>>,
) -> Result<()> {
    for (file, body) in previous_bodies {
        atomic_write(&catalog.root.join(file), body)
            .with_context(|| format!("restore module file `{file}`"))?;
    }
    catalog.store_index(previous)?;
    remove_unreferenced_files(catalog, candidate, previous);
    Ok(())
}

fn remove_unreferenced_files(
    catalog: &ModuleCatalog,
    remove_from: &ModuleIndex,
    keep_from: &ModuleIndex,
) {
    let keep = keep_from
        .modules
        .iter()
        .map(|module| module.file.as_str())
        .collect::<BTreeSet<_>>();
    for module in &remove_from.modules {
        if !keep.contains(module.file.as_str()) {
            let _ = std::fs::remove_file(catalog.root.join(&module.file));
        }
    }
}

#[cfg(test)]
std::thread_local! {
    static ATOMIC_WRITE_FAILURE: std::cell::Cell<Option<usize>> = const {
        std::cell::Cell::new(None)
    };
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    #[cfg(test)]
    ATOMIC_WRITE_FAILURE.with(|failure| -> Result<()> {
        let Some(remaining) = failure.get() else {
            return Ok(());
        };
        if remaining == 0 {
            failure.set(None);
            bail!("injected module atomic write failure");
        }
        failure.set(Some(remaining - 1));
        Ok(())
    })?;
    let parent = path
        .parent()
        .context("module path has no parent directory")?;
    std::fs::create_dir_all(parent)?;
    let filename = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("module");
    let temp_prefix = format!(".{filename}.tmp-");
    let _ = crate::atomic_file::cleanup_stale_temps(parent, &temp_prefix, "");
    let temp = parent.join(format!(
        "{temp_prefix}{}-{:016x}",
        std::process::id(),
        rand::random::<u64>()
    ));
    let result = (|| -> Result<()> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        std::fs::rename(&temp, path)?;
        #[cfg(unix)]
        std::fs::File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result
}

fn sanitize_module_name(name: &str) -> Result<String> {
    let name = name.trim();
    ensure!(!name.is_empty(), "module name is required");
    ensure!(
        name.chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.'),
        "module name `{name}` contains unsupported characters"
    );
    ensure!(!name.contains(".."), "module name must be a basename");
    Ok(name.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{ParseOptions, parse_str};

    #[test]
    fn details_report_expanded_section_lines_or_the_load_error() {
        let directory = std::env::temp_dir().join(format!(
            "spike-module-details-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("Example.sgmodule");
        std::fs::write(
            &path,
            "#!name=Example\n#!arguments=host:default.example.test\n[Rule]\n# note\nDOMAIN,{{{host}}},REJECT\n[General]\nloglevel = info\n",
        )
        .unwrap();
        let arguments = BTreeMap::from([("host".into(), "mock.example.test".into())]);
        let details = module_details(&path, &arguments);
        assert!(details["modified_unix"].as_u64().is_some());
        assert_eq!(
            details["sections"],
            serde_json::json!([
                {"name": "Rule", "lines": ["DOMAIN,mock.example.test,REJECT"]},
                {"name": "General", "lines": ["loglevel = info"]},
            ])
        );
        assert!(!details.contains_key("load_error"));
        std::fs::write(&path, "[Rule\n").unwrap();
        let details = module_details(&path, &BTreeMap::new());
        assert!(details["load_error"].as_str().is_some());
        assert!(!details.contains_key("sections"));
        let details = module_details(&directory.join("Missing.sgmodule"), &BTreeMap::new());
        assert_eq!(details["modified_unix"], serde_json::Value::Null);
        assert!(details["load_error"].as_str().is_some());
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn argument_overrides_persist_across_updates_and_rollback_with_catalog_state() {
        let directory = std::env::temp_dir().join(format!(
            "spike-module-arguments-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let catalog = ModuleCatalog::open(&directory).unwrap();
        let source =
            b"#!name=Example\n#!arguments=host=ads.example.test\n[Rule]\nDOMAIN,%host%,REJECT\n";
        catalog
            .install(
                "Example",
                "https://modules.example.test/example.sgmodule",
                source,
            )
            .unwrap();
        let overrides = BTreeMap::from([("host".into(), "updated.example.test".into())]);
        catalog.set_arguments("Example", overrides.clone()).unwrap();
        let reopened = ModuleCatalog::open(&directory).unwrap();
        assert_eq!(reopened.list().unwrap()[0].arguments, overrides);
        assert_eq!(
            reopened
                .source_info_for(&reopened.list().unwrap()[0])
                .unwrap()
                .arguments["host"],
            "ads.example.test"
        );
        reopened
            .install(
                "Example",
                "https://modules.example.test/replacement.sgmodule",
                source,
            )
            .unwrap();
        assert_eq!(reopened.list().unwrap()[0].arguments, overrides);
        let previous = reopened.list().unwrap();
        let stage = reopened.stage().unwrap();
        stage
            .catalog()
            .set_arguments("Example", BTreeMap::new())
            .unwrap();
        assert_eq!(reopened.list().unwrap(), previous);
        let commit = stage.commit().unwrap();
        assert!(reopened.list().unwrap()[0].arguments.is_empty());
        commit.rollback().unwrap();
        assert_eq!(reopened.list().unwrap(), previous);
        assert!(
            reopened
                .set_arguments("Example", BTreeMap::from([("APPEND".into(), "bad".into())]))
                .is_err()
        );
        assert_eq!(reopened.list().unwrap(), previous);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn installs_toggles_and_uninstalls_a_module() {
        let dir = std::env::temp_dir().join(format!(
            "spike-modules-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let catalog = ModuleCatalog::open(&dir).unwrap();
        let installed = catalog
            .install(
                "Router",
                "https://modules.example.test/a.sgmodule?token=secret",
                b"#!name=Router\n[General]\nskip-proxy = %APPEND% .example.test\n",
            )
            .unwrap();
        assert_eq!(installed.name, "Router");
        assert_eq!(
            installed.url,
            "https://modules.example.test/a.sgmodule?token=secret"
        );
        assert!(installed.enabled);
        assert!(dir.join("modules").join(&installed.file).is_file());
        catalog.set_enabled("Router", false).unwrap();
        assert!(!catalog.list().unwrap()[0].enabled);
        catalog.uninstall("Router").unwrap();
        assert!(catalog.list().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn enabled_catalog_modules_are_injected_into_the_profile() {
        let dir = std::env::temp_dir().join(format!(
            "spike-modules-inject-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let catalog = ModuleCatalog::open(&dir).unwrap();
        catalog
            .install(
                "Ads",
                "https://modules.example.test/ads.sgmodule",
                b"[Rule]\nDOMAIN,ads.example.test,REJECT\n",
            )
            .unwrap();
        let mut profile = parse_str("[Rule]\nFINAL,DIRECT\n", &ParseOptions::default()).unwrap();
        catalog.merge_enabled_installed(&mut profile).unwrap();
        let names = crate::profile::profile_module_names(&profile).unwrap();
        assert_eq!(names, vec!["Ads".to_string()]);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn staged_catalog_is_invisible_and_rollback_restores_previous_content() {
        let dir = std::env::temp_dir().join(format!(
            "spike-modules-transaction-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let catalog = ModuleCatalog::open(&dir).unwrap();
        let original = catalog
            .install(
                "Router",
                "https://modules.example.test/original.sgmodule",
                b"[Rule]\nDOMAIN,original.example.test,REJECT\n",
            )
            .unwrap();
        let stage = catalog.stage().unwrap();
        let replacement = stage
            .catalog()
            .install(
                "Router",
                "https://modules.example.test/replacement.sgmodule",
                b"[Rule]\nDOMAIN,replacement.example.test,REJECT\n",
            )
            .unwrap();
        assert_eq!(catalog.list().unwrap()[0], original);
        assert_eq!(replacement.file, original.file);
        assert_eq!(
            std::fs::read(catalog.root().join(&original.file)).unwrap(),
            b"[Rule]\nDOMAIN,original.example.test,REJECT\n"
        );

        let commit = stage.commit().unwrap();
        assert_eq!(catalog.list().unwrap()[0], replacement);
        assert_eq!(
            std::fs::read(catalog.root().join(&original.file)).unwrap(),
            b"[Rule]\nDOMAIN,replacement.example.test,REJECT\n"
        );
        commit.rollback().unwrap();
        assert_eq!(catalog.list().unwrap()[0], original);
        assert_eq!(
            std::fs::read(catalog.root().join(&original.file)).unwrap(),
            b"[Rule]\nDOMAIN,original.example.test,REJECT\n"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn staged_commit_failure_restores_every_previous_body() {
        let dir = std::env::temp_dir().join(format!(
            "spike-modules-partial-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let catalog = ModuleCatalog::open(&dir).unwrap();
        for name in ["First", "Second"] {
            catalog
                .install(
                    name,
                    &format!("https://modules.example.test/{name}.sgmodule"),
                    format!("[Rule]\nDOMAIN,{name}.old.example.test,REJECT\n").as_bytes(),
                )
                .unwrap();
        }
        let previous = catalog.list().unwrap();
        let previous_bodies = previous
            .iter()
            .map(|module| {
                (
                    module.file.clone(),
                    std::fs::read(catalog.root().join(&module.file)).unwrap(),
                )
            })
            .collect::<BTreeMap<_, _>>();
        let stage = catalog.stage().unwrap();
        for name in ["First", "Second"] {
            stage
                .catalog()
                .install(
                    name,
                    &format!("https://modules.example.test/{name}-new.sgmodule"),
                    format!("[Rule]\nDOMAIN,{name}.new.example.test,REJECT\n").as_bytes(),
                )
                .unwrap();
        }

        ATOMIC_WRITE_FAILURE.with(|failure| failure.set(Some(1)));
        assert!(stage.commit().is_err());

        assert_eq!(catalog.list().unwrap(), previous);
        for (file, body) in previous_bodies {
            assert_eq!(std::fs::read(catalog.root().join(file)).unwrap(), body);
        }
        let _ = std::fs::remove_dir_all(dir);
    }
}
