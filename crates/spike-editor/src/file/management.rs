//! Guard native file operations with offline configuration dependency snapshots.

use anyhow::{Context, Result, anyhow, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use spike_fs::identity::path_identity;
pub use spike_profile_files::fingerprint::ProfileFileFingerprint;
pub(crate) use spike_profile_files::fingerprint::{fingerprint, roots};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Classify the editor namespace without fetching or resolving module bodies.
/// This is a routing hint; a save must still validate its actual namespace.
pub fn file_editor_namespace_info(
    path: &Path,
    installed_dir: Option<&Path>,
) -> Result<serde_json::Value> {
    let inspect = || -> Result<bool> {
        let options = crate::profile::ParseOptions {
            yaml_config: true,
            ..crate::profile::ParseOptions::default()
        };
        let profile = crate::profile::parse_file(path, &options)?;
        if profile.sections.iter().any(|section| {
            (section.name == "Module" && !section.entries.is_empty())
                || section.entries.iter().any(|entry| match entry {
                    crate::profile::Entry::Include { paths, .. } => paths
                        .iter()
                        .any(|path| crate::runtime::provider::remote_cache::looks_like_url(path)),
                    _ => false,
                })
        }) {
            return Ok(true);
        }
        if let Some(dir) = installed_dir {
            let catalog = crate::runtime::modules::ModuleCatalog::at(dir);
            if catalog.list()?.iter().any(|module| module.enabled) {
                return Ok(true);
            }
            let root = path
                .canonicalize()?
                .parent()
                .context("Configuration has no folder")?
                .to_path_buf();
            return Ok(catalog
                .local_instances()?
                .iter()
                .any(|(path, instance)| instance.enabled && path.starts_with(&root)));
        }
        Ok(false)
    };
    let requires_cached_validation = inspect().map_err(|_| {
        anyhow::anyhow!("Configuration namespace is unavailable; reload the sources")
    })?;
    Ok(serde_json::json!({"requires_cached_validation": requires_cached_validation}))
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileTrashPlan {
    pub directory: PathBuf,
    pub path: PathBuf,
    pub protected: bool,
    pub references: Vec<String>,
    pub profiles: Vec<PathBuf>,
    pub documents: Vec<ProfileFileFingerprint>,
}

pub fn plan_profile_trash(
    directory: &Path,
    path: &Path,
    protected_paths: &[PathBuf],
) -> Result<ProfileTrashPlan> {
    ensure!(
        protected_paths.len() <= 128,
        "Too many protected configuration paths"
    );
    let directory = directory
        .canonicalize()
        .map_err(|_| anyhow!("Configuration directory is unreadable"))?;
    let selected = path
        .canonicalize()
        .map_err(|_| anyhow!("Selected configuration is unreadable"))?;
    ensure!(
        selected.parent() == Some(directory.as_path())
            && path
                .file_name()
                .is_some_and(|name| !name.to_string_lossy().starts_with('.'))
            && std::fs::symlink_metadata(path)?.file_type().is_file(),
        "Select a regular configuration in the profiles folder"
    );
    let profiles = roots(&directory)?;
    ensure!(
        profiles.contains(&selected),
        "Selected configuration is not in the profiles folder"
    );
    let selected_fingerprint = fingerprint(&selected, None)?;
    let protected = protected_paths.iter().any(|path| {
        path.canonicalize().is_ok_and(|path| path == selected)
            || selected_fingerprint.identity.is_some_and(|identity| {
                path_identity(path).is_ok_and(|current| current == Some(identity))
            })
    });
    let mut documents = BTreeMap::new();
    documents.insert(selected.clone(), selected_fingerprint);
    let mut references = Vec::new();
    let mut total = 0usize;
    let mut dependency_roots: BTreeSet<_> = profiles.iter().cloned().collect();
    for path in protected_paths {
        ensure!(
            std::fs::metadata(path).is_ok_and(|metadata| metadata.is_file()),
            "Cannot verify active or startup configuration sources; select a valid configuration first"
        );
        dependency_roots.insert(path.clone());
    }
    for root in &dependency_roots {
        if root.canonicalize().is_ok_and(|path| path == selected) {
            continue;
        }
        let discovery = spike_core::runtime::profile_import::local_profile_dependencies(root)
            .map_err(|_| anyhow!("Could not verify local configuration references; repair the other profiles before moving this file"))?;
        if discovery
            .paths
            .iter()
            .any(|dependency| dependency.canonicalize().is_ok_and(|path| path == selected))
        {
            references.push(root.file_name().unwrap().to_string_lossy().into_owned());
        }
        for (path, bytes) in discovery.documents {
            if let Some(previous) = documents.get(&path) {
                ensure!(
                    previous.sha256 == hex::encode(Sha256::digest(&bytes)),
                    "Configuration sources changed; reopen the file action"
                );
            } else {
                total = total
                    .checked_add(bytes.len())
                    .filter(|size| *size <= 32 * 1024 * 1024)
                    .ok_or_else(|| {
                        anyhow!("Configuration reference snapshots exceed the size limit")
                    })?;
                ensure!(
                    documents.len() < 128,
                    "Configuration reference snapshots exceed the file limit"
                );
                documents.insert(path.clone(), fingerprint(&path, Some(&bytes))?);
            }
        }
    }
    references.sort();
    references.dedup();
    ensure!(
        roots(&directory)? == profiles,
        "Configuration list changed; reopen the file action"
    );
    for expected in documents.values() {
        ensure!(
            fingerprint(&expected.path, None)? == *expected,
            "Configuration sources changed; reopen the file action"
        );
    }
    Ok(ProfileTrashPlan {
        directory,
        path: selected,
        protected,
        references,
        profiles,
        documents: documents.into_values().collect(),
    })
}

pub fn validate_profile_trash_plan(
    plan: &ProfileTrashPlan,
    protected_paths: &[PathBuf],
) -> Result<()> {
    let current = plan_profile_trash(&plan.directory, &plan.path, protected_paths)?;
    ensure!(
        !current.protected,
        "Active and startup configurations cannot be moved to Trash; select another configuration first"
    );
    ensure!(
        current.references.is_empty(),
        "This configuration is referenced by other profiles and cannot be moved to Trash"
    );
    ensure!(
        current == *plan,
        "Configuration sources changed; reopen the file action"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Fixture(crate::TestDir);
    impl Fixture {
        fn new() -> Self {
            Self(crate::TestDir::new("spike-profile-trash"))
        }
        fn write(&self, name: &str, text: &str) -> PathBuf {
            let path = self.0.join(name);
            std::fs::write(&path, text).unwrap();
            path
        }
    }

    #[test]
    fn unused_and_malformed_selected_profiles_can_be_trashed_without_touching_dependencies() {
        let fixture = Fixture::new();
        let selected = fixture.write("Selected.conf", "malformed selected profile\n");
        fixture.write("Other.conf", "[Host]\n#!include Shared.dconf\n");
        let shared = fixture.write("Shared.dconf", "[Host]\nlocal.example.test = 127.0.0.1\n");
        let plan = plan_profile_trash(&fixture.0, &selected, &[]).unwrap();
        assert!(
            plan_profile_trash(&fixture.0, &selected, &[fixture.0.join("Missing.conf")]).is_err()
        );
        assert!(plan.references.is_empty());
        assert!(!plan.protected);
        validate_profile_trash_plan(&plan, &[]).unwrap();
        assert_eq!(plan.documents.len(), 3);
        assert!(shared.exists() && selected.exists());
    }

    #[test]
    fn yaml_profiles_are_checked_for_their_references() {
        let fixture = Fixture::new();
        let other = fixture.write("Other.conf", "[Rule]\nFINAL,DIRECT\n");
        let referenced = fixture.write("Referenced.conf", "[Rule]\nFINAL,DIRECT\n");
        let yaml = fixture.write(
            "Config.conf",
            "mixed-port: 7890\nproxy-providers:\n  nodes: {type: file, path: Referenced.conf}\nproxy-groups:\n  - {name: Proxy, type: select, use: [nodes]}\nrules:\n  - MATCH,Proxy\n",
        );
        let plan = plan_profile_trash(&fixture.0, &other, &[]).unwrap();
        assert!(plan.references.is_empty());
        validate_profile_trash_plan(&plan, &[]).unwrap();
        let plan = plan_profile_trash(&fixture.0, &yaml, &[]).unwrap();
        assert!(plan.references.is_empty());
        let plan = plan_profile_trash(&fixture.0, &referenced, &[]).unwrap();
        assert_eq!(plan.references, ["Config.conf"]);
    }

    #[test]
    fn include_module_script_and_resource_references_protect_the_selected_file() {
        for source in [
            "[Host]\n#!include Selected.conf\n",
            "[Host]\n#!include Shared.dconf\n",
            "[Script]\nCheck = type=generic,script-path=Selected.conf\n",
            "[Scripting]\nCheck = http-request ^https://example.test script-path=Selected.conf\n",
            "[Proxy Group]\nGroup = select,DIRECT,policy-path=Selected.conf\n",
            "[Map Local]\n^https://example.test/ data=Selected.conf\n",
            "[Module]\nExample = Feature.sgmodule\n",
        ] {
            let fixture = Fixture::new();
            let selected =
                fixture.write("Selected.conf", "[Host]\nlocal.example.test = 127.0.0.1\n");
            fixture.write("Other.conf", source);
            fixture.write("Shared.dconf", "[Host]\n#!include Selected.conf\n");
            fixture.write(
                "Feature.sgmodule",
                "[Script]\nCheck = type=generic,script-path=Selected.conf\n",
            );
            let plan = plan_profile_trash(&fixture.0, &selected, &[]).unwrap();
            assert_eq!(plan.references, ["Other.conf"], "{source}");
            assert!(validate_profile_trash_plan(&plan, &[]).is_err());
        }
    }

    #[test]
    fn nested_rulesets_host_sets_and_absolute_resource_paths_are_checked() {
        for source in [
            "[Rule]\nRULE-SET,Selected.conf,DIRECT\n",
            "[Rule]\nRULE-SET,Nested.list,DIRECT\n",
            "[Host]\nDOMAIN-SET:Selected.conf = 127.0.0.1\n",
        ] {
            let fixture = Fixture::new();
            let selected = fixture.write("Selected.conf", "DOMAIN,example.test,DIRECT\n");
            fixture.write("Other.conf", source);
            fixture.write("Nested.list", "RULE-SET,Selected.conf,DIRECT\n");
            let plan = plan_profile_trash(&fixture.0, &selected, &[]).unwrap();
            assert_eq!(plan.references, ["Other.conf"]);
        }
        let fixture = Fixture::new();
        let selected = fixture.write("Selected.conf", "[Rule]\nFINAL,DIRECT\n");
        fixture.write(
            "Other.conf",
            &format!(
                "[Script]\nCheck = type=generic,script-path={}\n",
                selected.display()
            ),
        );
        assert_eq!(
            plan_profile_trash(&fixture.0, &selected, &[])
                .unwrap()
                .references,
            ["Other.conf"]
        );
    }

    #[test]
    fn active_profiles_outside_the_folder_also_protect_their_local_dependencies() {
        let fixture = Fixture::new();
        let directory = fixture.0.join("profiles");
        std::fs::create_dir(&directory).unwrap();
        let selected = fixture.write(
            "profiles/Selected.conf",
            "[Host]\nlocal.example.test = 127.0.0.1\n",
        );
        let active = fixture.write("Active.conf", "[Host]\n#!include profiles/Selected.conf\n");
        let plan =
            plan_profile_trash(&directory, &selected, std::slice::from_ref(&active)).unwrap();
        assert_eq!(plan.references, ["Active.conf"]);
        assert!(validate_profile_trash_plan(&plan, std::slice::from_ref(&active)).is_err());
    }

    #[test]
    fn changed_contents_inventory_and_protected_bindings_invalidate_confirmation() {
        let fixture = Fixture::new();
        let selected = fixture.write("Selected.conf", "[Rule]\nFINAL,DIRECT\n");
        let other = fixture.write("Other.conf", "[Host]\nlocal.example.test = 127.0.0.1\n");
        let plan = plan_profile_trash(&fixture.0, &selected, &[]).unwrap();
        assert!(validate_profile_trash_plan(&plan, std::slice::from_ref(&selected)).is_err());
        assert!(
            plan_profile_trash(&fixture.0, &selected, std::slice::from_ref(&selected))
                .unwrap()
                .protected
        );
        std::fs::write(
            &other,
            "[Script]\nCheck = type=generic,script-path=Selected.conf\n",
        )
        .unwrap();
        assert!(validate_profile_trash_plan(&plan, &[]).is_err());
        std::fs::write(&other, "[Host]\nlocal.example.test = 127.0.0.1\n").unwrap();
        fixture.write("New.conf", "[Rule]\nFINAL,DIRECT\n");
        assert!(validate_profile_trash_plan(&plan, &[]).is_err());
        assert!(selected.exists());
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_outside_files_and_uncertain_dependency_graphs_fail_closed() {
        let fixture = Fixture::new();
        let external = Fixture::new();
        let selected = fixture.write("Selected.conf", "[Rule]\nFINAL,DIRECT\n");
        let outside = external.write("Outside.conf", "[Rule]\nFINAL,DIRECT\n");
        assert!(plan_profile_trash(&fixture.0, &outside, &[]).is_err());
        let alias = fixture.0.join("Alias.conf");
        std::os::unix::fs::symlink(&selected, &alias).unwrap();
        assert!(plan_profile_trash(&fixture.0, &alias, &[]).is_err());
        std::fs::remove_file(&alias).unwrap();
        std::fs::hard_link(&selected, &alias).unwrap();
        assert!(
            plan_profile_trash(&fixture.0, &selected, std::slice::from_ref(&alias))
                .unwrap()
                .protected
        );
        std::fs::remove_file(&alias).unwrap();
        fixture.write("Other.conf", "[Host]\n#!include Missing.dconf\n");
        assert!(plan_profile_trash(&fixture.0, &selected, &[]).is_err());
    }
}
