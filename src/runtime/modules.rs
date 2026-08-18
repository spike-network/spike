//! Installed `.sgmodule` catalog stored outside the Profile directory.

use crate::profile::{Entry, Profile, Section, classify_section};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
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
        let staging = self.root.join(format!("{file}.tmp"));
        std::fs::write(&staging, body).with_context(|| format!("write staged module {file}"))?;
        std::fs::rename(&staging, &dest).with_context(|| format!("install module {file}"))?;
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
            url: crate::runtime::provider::remote_cache::redact_remote_url(url),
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
            let body = format!("{}.sgmodule", module.name);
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
        std::fs::write(&path, text).with_context(|| format!("write {}", path.display()))
    }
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
        assert!(!installed.url.contains("secret"));
        assert!(installed.enabled);
        assert!(dir.join("modules/Router.sgmodule").is_file());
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
}
