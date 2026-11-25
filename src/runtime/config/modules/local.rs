use super::{LocalModuleInstance, ModuleCatalog, read_module_text};
use crate::profile::ModuleResolvedSource;
use anyhow::{Context, Result, ensure};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

const MAX_DISCOVERY_ENTRIES: usize = 1024;
const MAX_LOCAL_SOURCES: usize = 256;

pub(crate) fn resolve_local_module_file(profile_path: &Path, file: &str) -> Result<PathBuf> {
    ensure!(
        file.len() <= 4096 && !file.contains(['\r', '\n', '\0']),
        "invalid local module file"
    );
    let relative = Path::new(file);
    ensure!(
        !relative.is_absolute()
            && relative
                .extension()
                .is_some_and(|extension| extension == "sgmodule"),
        "local module file must be a relative .sgmodule path"
    );
    ensure!(
        relative
            .components()
            .all(|part| matches!(part, Component::Normal(_))),
        "local module file cannot escape its directory"
    );
    let root = profile_path
        .parent()
        .context("profile directory is unavailable")?
        .canonicalize()?;
    let path = root.join(relative);
    let resolved = if path.exists() {
        path.canonicalize()?
    } else {
        path.parent()
            .context("module directory is unavailable")?
            .canonicalize()?
            .join(path.file_name().context("module name is unavailable")?)
    };
    ensure!(
        resolved.starts_with(&root),
        "local module file escapes the profile directory"
    );
    ensure!(
        resolved
            .extension()
            .is_some_and(|extension| extension == "sgmodule"),
        "local module source must resolve to a .sgmodule file"
    );
    ensure!(!resolved.is_dir(), "local module source is a directory");
    Ok(resolved)
}

pub(crate) fn local_module_inventory(
    profile_path: &Path,
    catalog: &ModuleCatalog,
    declared: &[ModuleResolvedSource],
    candidate: Option<&Path>,
) -> Result<Vec<Value>> {
    let root = profile_path
        .parent()
        .context("profile directory is unavailable")?
        .canonicalize()?;
    let instances = catalog.local_instances()?;
    let catalog_root = catalog
        .root()
        .canonicalize()
        .unwrap_or_else(|_| catalog.root().to_path_buf());
    let mut candidates = BTreeMap::<String, PathBuf>::new();
    for (index, entry) in std::fs::read_dir(&root)?.enumerate() {
        ensure!(
            index < MAX_DISCOVERY_ENTRIES,
            "profile directory exceeds the module discovery limit"
        );
        let entry = entry?;
        if entry
            .path()
            .extension()
            .is_none_or(|extension| extension != "sgmodule")
        {
            continue;
        }
        let file = entry
            .file_name()
            .into_string()
            .map_err(|_| anyhow::anyhow!("local module file name is not UTF-8"))?;
        candidates.insert(file, entry.path());
    }
    for path in declared
        .iter()
        .map(|source| &source.path)
        .chain(instances.keys())
    {
        let canonical = path.canonicalize().unwrap_or_else(|_| path.clone());
        if canonical.starts_with(&catalog_root) {
            continue;
        }
        if let Ok(relative) = canonical.strip_prefix(&root) {
            let file = relative
                .to_str()
                .context("local module path is not UTF-8")?
                .to_owned();
            candidates.entry(file).or_insert(canonical);
        }
    }
    ensure!(
        candidates.len() <= MAX_LOCAL_SOURCES,
        "local module discovery limit exceeded"
    );
    if let Some(path) = candidate {
        let file = path
            .strip_prefix(&root)?
            .to_str()
            .context("local module path is not UTF-8")?
            .to_owned();
        ensure!(
            candidates.contains_key(&file) || candidates.len() < MAX_LOCAL_SOURCES,
            "local module discovery limit exceeded by import"
        );
    }
    let declared_paths = declared
        .iter()
        .map(|source| {
            source
                .path
                .canonicalize()
                .unwrap_or_else(|_| source.path.clone())
        })
        .collect::<BTreeSet<_>>();
    let mut seen = BTreeSet::new();
    let mut result = Vec::new();
    for (file, candidate) in candidates {
        let resolved = resolve_local_module_file(profile_path, &file);
        let path = resolved.as_ref().unwrap_or(&candidate).clone();
        if !seen.insert(path.clone()) {
            continue;
        }
        let instance = instances
            .get(&path)
            .cloned()
            .unwrap_or_else(LocalModuleInstance::default);
        let info = resolved
            .and_then(|path| read_module_text(&path, super::MAX_MODULE_BYTES))
            .and_then(|text| {
                crate::profile::inspect_module_source(&text).map_err(anyhow::Error::new)
            });
        let declared = declared_paths.contains(&path);
        let name = Path::new(&file)
            .file_stem()
            .and_then(|stem| stem.to_str())
            .unwrap_or(&file);
        result.push(serde_json::json!({
            "name": name, "file": file, "source_path": path, "url": "", "source": "local", "type": "local",
            "enabled": instance.enabled, "effective_enabled": instance.enabled || declared,
            "profile_declared": declared, "source_error": info.is_err(),
            "display_name": info.as_ref().ok().and_then(|info| info.name.as_ref()),
            "description": info.as_ref().ok().and_then(|info| info.description.as_ref()),
            "arguments_description": info.as_ref().ok().and_then(|info| info.arguments_description.as_ref()),
            "system": info.as_ref().ok().and_then(|info| info.system.as_ref()),
            "requirement": info.as_ref().ok().and_then(|info| info.requirement.as_ref()),
            "argument_defaults": info.as_ref().ok().map(|info| &info.arguments).cloned().unwrap_or_default(),
            "argument_names": info.as_ref().ok().map(|info| &info.argument_names).cloned().unwrap_or_default(),
            "headers": info.as_ref().ok().map(|info| &info.headers).cloned().unwrap_or_default(),
            "arguments": instance.arguments,
        }));
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (PathBuf, ModuleCatalog, PathBuf) {
        let root = std::env::temp_dir().join(format!(
            "spike-local-module-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let profile = root.join("profile.conf");
        std::fs::write(&profile, "[Rule]\nFINAL,DIRECT\n").unwrap();
        let catalog = ModuleCatalog::open(&root.join("state")).unwrap();
        (root, catalog, profile)
    }

    #[test]
    fn discovery_preserves_frozen_metadata_and_reports_uninspectable_sources() {
        let (root, catalog, profile) = fixture();
        std::fs::write(root.join("Example.sgmodule"), "#!name=Example Module\n#!system=ios\n#!requirement=CORE_VERSION>=99999\n#!arguments=host:default.example.test\n#!arguments-desc=Choose a hostname\n[Rule]\nDOMAIN,{{{host}}},REJECT\n").unwrap();
        std::fs::write(root.join("Broken.sgmodule"), "[Rule\n").unwrap();
        let modules = local_module_inventory(&profile, &catalog, &[], None).unwrap();
        assert_eq!(modules.len(), 2);
        assert_eq!(modules[0]["source_error"], true);
        assert_eq!(modules[1]["system"], "ios");
        assert_eq!(modules[1]["requirement"], "CORE_VERSION>=99999");
        assert_eq!(modules[1]["arguments_description"], "Choose a hostname");
        assert_eq!(modules[1]["effective_enabled"], false);
        assert_eq!(
            modules[1]["argument_defaults"]["host"],
            "default.example.test"
        );
        assert_eq!(modules[1]["type"], "local");
        assert_eq!(modules[1]["argument_names"], serde_json::json!(["host"]));
        assert_eq!(
            modules[1]["headers"][0],
            serde_json::json!({"key": "name", "value": "Example Module"})
        );
        assert_eq!(modules[0]["headers"], serde_json::json!([]));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn import_capacity_counts_declared_nested_sources_before_publication() {
        let (root, catalog, profile) = fixture();
        for index in 0..MAX_LOCAL_SOURCES - 1 {
            std::fs::write(
                root.join(format!("Module{index}.sgmodule")),
                "[Rule]\nDOMAIN,example.test,REJECT\n",
            )
            .unwrap();
        }
        let nested = root.join("nested");
        std::fs::create_dir(&nested).unwrap();
        let path = nested.join("Declared.sgmodule");
        std::fs::write(&path, "[Rule]\nDOMAIN,example.test,REJECT\n").unwrap();
        let declared = [ModuleResolvedSource {
            name: "Declared".into(),
            path,
        }];
        let imported = root.join("Imported.sgmodule");
        assert_eq!(
            local_module_inventory(&profile, &catalog, &declared, None)
                .unwrap()
                .len(),
            MAX_LOCAL_SOURCES
        );
        assert!(local_module_inventory(&profile, &catalog, &declared, Some(&imported)).is_err());
        assert!(!imported.exists());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn instances_and_staged_rollback_are_scoped_to_canonical_sources() {
        let (root, catalog, profile) = fixture();
        let path = root.join("Example.sgmodule");
        std::fs::write(&path, "[Rule]\nDOMAIN,example.test,REJECT\n").unwrap();
        let arguments = BTreeMap::from([("host".into(), "updated.example.test".into())]);
        catalog
            .set_local_instance(&path, Some(true), Some(arguments.clone()))
            .unwrap();
        let original = catalog.local_instances().unwrap();
        assert_eq!(original[&path.canonicalize().unwrap()].arguments, arguments);
        let stage = catalog.stage().unwrap();
        stage
            .catalog()
            .set_local_instance(&path, Some(false), Some(BTreeMap::new()))
            .unwrap();
        assert_eq!(catalog.local_instances().unwrap(), original);
        let commit = stage.commit().unwrap();
        assert!(catalog.local_instances().unwrap().is_empty());
        commit.rollback().unwrap();
        assert_eq!(catalog.local_instances().unwrap(), original);
        let nested = root.join("other");
        std::fs::create_dir(&nested).unwrap();
        let other_profile = nested.join("profile.conf");
        std::fs::write(&other_profile, "[Rule]\nFINAL,DIRECT\n").unwrap();
        std::fs::write(
            nested.join("Example.sgmodule"),
            "[Rule]\nDOMAIN,other.example.test,REJECT\n",
        )
        .unwrap();
        let other = local_module_inventory(&other_profile, &catalog, &[], None).unwrap();
        assert_eq!(other[0]["arguments"], serde_json::json!({}));
        assert_eq!(other[0]["effective_enabled"], false);
        std::fs::remove_file(&path).unwrap();
        assert_eq!(
            local_module_inventory(&profile, &catalog, &[], None).unwrap()[0]["source_error"],
            true
        );
        catalog
            .set_local_instance(&path, Some(false), None)
            .unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn injected_references_quote_file_names_without_changing_their_paths() {
        let (root, catalog, profile_path) = fixture();
        for file in [
            "'Feature.sgmodule",
            "Feature,One.sgmodule",
            // Windows file names cannot contain `"`.
            if cfg!(windows) {
                "Feature;Two.sgmodule"
            } else {
                "Feature\"Two.sgmodule"
            },
        ] {
            let path = root.join(file);
            std::fs::write(&path, "[Rule]\nDOMAIN,example.test,REJECT\n").unwrap();
            catalog.set_local_instance(&path, Some(true), None).unwrap();
        }
        let mut profile =
            crate::profile::parse_str("[Rule]\nFINAL,DIRECT\n", &Default::default()).unwrap();
        catalog
            .merge_enabled_local_into_profile(&mut profile, &profile_path)
            .unwrap();
        let sources = crate::profile::resolve_profile_module_sources(
            &profile,
            &profile_path,
            &Default::default(),
            None,
        )
        .unwrap();
        assert_eq!(sources.len(), 3);
        assert!(sources.iter().all(|source| source.path.is_file()));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn traversal_and_external_symlinks_are_rejected_without_reading_metadata() {
        let (root, catalog, profile) = fixture();
        for file in [
            "../Outside.sgmodule",
            "/Outside.sgmodule",
            "Example.conf",
            "./Example.sgmodule",
            "bad\nname.sgmodule",
        ] {
            assert!(resolve_local_module_file(&profile, file).is_err());
        }
        std::os::unix::fs::symlink(&profile, root.join("ProfileAlias.sgmodule")).unwrap();
        assert!(resolve_local_module_file(&profile, "ProfileAlias.sgmodule").is_err());
        std::fs::remove_file(root.join("ProfileAlias.sgmodule")).unwrap();
        let outside = std::env::temp_dir().join(format!(
            "spike-external-module-{:016x}.sgmodule",
            rand::random::<u64>()
        ));
        std::fs::write(&outside, "#!name=Outside metadata\n[Rule]\nFINAL,DIRECT\n").unwrap();
        std::os::unix::fs::symlink(&outside, root.join("Linked.sgmodule")).unwrap();
        assert!(resolve_local_module_file(&profile, "Linked.sgmodule").is_err());
        let modules = local_module_inventory(&profile, &catalog, &[], None).unwrap();
        assert_eq!(modules[0]["source_error"], true);
        assert_eq!(modules[0]["display_name"], Value::Null);
        std::fs::remove_file(outside).unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }
}
