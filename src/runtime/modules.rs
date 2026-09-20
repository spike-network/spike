//! Installed `.sgmodule` catalog stored outside the Profile directory.

use crate::profile::{Entry, Profile, Section, classify_section};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};

const INDEX_NAME: &str = "index.json";
const MAX_MODULE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InstalledModule {
    pub name: String,
    pub url: String,
    pub file: String,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
}

fn default_enabled() -> bool {
    true
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
struct ModuleIndex {
    modules: Vec<InstalledModule>,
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
        crate::profile::parse_str(
            std::str::from_utf8(body)?,
            &crate::profile::ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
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
        index.modules.retain(|module| module.name != name);
        let installed = InstalledModule {
            name,
            url: crate::runtime::provider::remote_cache::display_remote_resource(url),
            file,
            enabled,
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

    pub fn merge_enabled_into_profile(&self, profile: &mut Profile) -> Result<()> {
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
        let entries = extras.into_iter().map(|module| {
            let body = module.file.clone();
            Entry::Named {
                name: module.name.clone(),
                body: body.clone(),
                requirement: None,
                line: 0,
                file: None,
                raw: format!("{} = {body}", module.name),
            }
        });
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
            entries: entries.collect(),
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
        let text =
            std::fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
        serde_json::from_str(&text).with_context(|| format!("parse {}", path.display()))
    }

    fn store_index(&self, index: &ModuleIndex) -> Result<()> {
        let path = self.root.join(INDEX_NAME);
        let text = serde_json::to_string_pretty(index)?;
        atomic_write(&path, text.as_bytes()).with_context(|| format!("write {}", path.display()))
    }
}

impl ModuleCatalogStage {
    pub(crate) fn catalog(&self) -> &ModuleCatalog {
        &self.candidate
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
        catalog.merge_enabled_into_profile(&mut profile).unwrap();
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
