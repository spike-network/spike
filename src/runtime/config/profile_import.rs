//! Offline import snapshots. Path semantics stay in Core; native clients only
//! install the returned files without overwriting existing content.

use crate::profile::{self, Entry, ParseOptions, Profile};
use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::Engine as _;
use serde::Serialize;
use spike_profile_files::read::{MAX_FILE_BYTES, read_file};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

const MAX_TOTAL_BYTES: usize = 32 * 1024 * 1024;
const MAX_FILES: usize = 128;

#[derive(Serialize)]
pub struct ProfileImportFile {
    pub relative_path: PathBuf,
    pub data_base64: String,
}

#[derive(Serialize)]
pub struct ProfileImportPlan {
    pub main_file: PathBuf,
    pub files: Vec<ProfileImportFile>,
}

/// Options for a document installed as a named profile: the runtime reads a
/// YAML configuration as the profile it converts to.
pub(crate) fn installed_profile_options() -> ParseOptions {
    ParseOptions {
        yaml_config: true,
        ..ParseOptions::default()
    }
}

/// Names of a profile's own file: the `.conf` name it is installed under, and
/// the extensions an imported file may carry.
const PROFILE_EXTENSION: &str = "conf";
const YAML_EXTENSIONS: [&str; 2] = ["yaml", "yml"];

pub fn plan_profile_import(path: &Path) -> Result<ProfileImportPlan> {
    let path = path
        .canonicalize()
        .context("profile source is unreadable")?;
    let base = path.parent().context("profile has no parent directory")?;
    let source_name = PathBuf::from(path.file_name().context("profile has no file name")?);
    let extension = path.extension().and_then(|ext| ext.to_str()).unwrap_or("");
    let yaml_file = YAML_EXTENSIONS
        .iter()
        .any(|yaml| extension.eq_ignore_ascii_case(yaml));
    ensure!(
        yaml_file || extension.eq_ignore_ascii_case(PROFILE_EXTENSION),
        "import requires a .conf profile or a .yaml / .yml configuration"
    );
    // Named profiles are `.conf` files; a YAML file installs under that name.
    let main_file = if yaml_file {
        source_name.with_extension(PROFILE_EXTENSION)
    } else {
        source_name.clone()
    };
    let mut snapshots = BTreeMap::new();
    let options = installed_profile_options();
    let first = profile::parse_file(&path, &options)?;
    let (module_profile, module_sources) =
        profile::profile_local_module_import(first.clone(), &path, &options)?;
    let mut paths: BTreeSet<_> = first.expanded_includes.iter().cloned().collect();
    paths.extend(module_sources);
    let mut sets = Vec::new();
    collect_resources(
        &module_profile,
        &module_profile,
        base,
        &mut paths,
        &mut sets,
        true,
    )?;
    let mut total = 0usize;
    let mut inspected_sets = BTreeSet::new();
    while let Some(set) = sets.pop() {
        if !inspected_sets.insert(set.clone()) {
            continue;
        }
        ensure!(
            inspected_sets.len() <= MAX_FILES,
            "profile import exceeds the file limit"
        );
        let relative = portable_path(base, &set)?;
        let bytes = read_file(&set)?;
        collect_nested_sets(
            &module_profile,
            base,
            &set,
            &bytes,
            (&mut paths, &mut sets),
            true,
        )?;
        insert_snapshot(&mut snapshots, relative, bytes, &mut total)?;
    }
    for file in paths {
        let relative = portable_path(base, &file)?;
        let bytes = read_file(&file)?;
        insert_snapshot(&mut snapshots, relative, bytes, &mut total)?;
    }
    ensure!(
        main_file == source_name || !snapshots.contains_key(&main_file),
        "the configuration uses `{}`, the name it would be installed under; rename one of them before importing",
        main_file.display()
    );
    // Count both names against the limits when a provider reads the YAML
    // source and the same bytes must also be installed as a .conf profile.
    insert_snapshot(
        &mut snapshots,
        main_file.clone(),
        read_file(&path)?,
        &mut total,
    )?;
    // Detect source and include-graph changes before handing a snapshot to UI.
    let second = profile::parse_file(&path, &options)?;
    let (second_module_profile, second_module_sources) =
        profile::profile_local_module_import(second.clone(), &path, &options)?;
    ensure!(
        serde_json::to_vec(&first)? == serde_json::to_vec(&second)?,
        "profile sources changed during import planning"
    );
    ensure!(
        serde_json::to_vec(&module_profile)? == serde_json::to_vec(&second_module_profile)?
            && second_module_sources
                .iter()
                .all(|file| portable_path(base, file)
                    .is_ok_and(|relative| snapshots.contains_key(&relative))),
        "module sources changed during import planning"
    );
    for (relative, expected) in &snapshots {
        let source = if relative == &main_file {
            &path
        } else {
            &base.join(relative)
        };
        ensure!(
            read_file(source)? == *expected,
            "profile sources changed during import planning"
        );
    }
    Ok(ProfileImportPlan {
        main_file,
        files: snapshots
            .into_iter()
            .map(|(relative_path, bytes)| ProfileImportFile {
                relative_path,
                data_base64: base64::engine::general_purpose::STANDARD.encode(bytes),
            })
            .collect(),
    })
}

/// Single-file plan for a downloaded profile, named after the URL's last path
/// segment and suffixed until it does not collide with an existing file.
pub fn plan_downloaded_profile(
    url: &str,
    text: &str,
    directory: &Path,
) -> Result<ProfileImportPlan> {
    ensure!(!text.trim().is_empty(), "downloaded profile is empty");
    ensure!(
        text.len() as u64 <= MAX_FILE_BYTES,
        "downloaded profile exceeds 8 MiB"
    );
    profile::ManagedConfig::validate_downloaded_text(text)?;
    // Includes resolve against the profile folder, or are fetched, once the
    // installed profile is loaded; only the downloaded document is checked here.
    profile::parse_str(
        text,
        &ParseOptions {
            expand_includes: false,
            ..installed_profile_options()
        },
    )
    .context("downloaded profile is invalid")?;
    let segment = url
        .split(['?', '#'])
        .next()
        .and_then(|path| path.split_once("://"))
        .and_then(|(_, rest)| rest.split_once('/'))
        .and_then(|(_, path)| path.rsplit('/').next())
        .unwrap_or("");
    let stem = std::iter::once(PROFILE_EXTENSION)
        .chain(YAML_EXTENSIONS)
        .find_map(|extension| {
            let (stem, ext) = segment.rsplit_once('.')?;
            ext.eq_ignore_ascii_case(extension).then_some(stem)
        })
        .unwrap_or(segment);
    let stem: String = stem
        .chars()
        .filter(|ch| !ch.is_control() && !matches!(ch, '/' | '\\' | ':'))
        .collect();
    let stem = match stem.trim().trim_start_matches('.') {
        "" => "Profile",
        stem => stem,
    };
    let main_file = (1..=MAX_FILES)
        .map(|index| match index {
            1 => PathBuf::from(format!("{stem}.conf")),
            index => PathBuf::from(format!("{stem} {index}.conf")),
        })
        .find(|name| !directory.join(name).exists())
        .context("no free profile name for the download")?;
    Ok(ProfileImportPlan {
        files: vec![ProfileImportFile {
            relative_path: main_file.clone(),
            data_base64: base64::engine::general_purpose::STANDARD.encode(text),
        }],
        main_file,
    })
}

fn collect_resources(
    profile: &Profile,
    namespace: &Profile,
    base: &Path,
    paths: &mut BTreeSet<PathBuf>,
    sets: &mut Vec<PathBuf>,
    relocating: bool,
) -> Result<()> {
    for section in &profile.sections {
        for entry in &section.entries {
            match (section.name.as_str(), entry) {
                ("Rule" | "Sub Rule" | "Ruleset", Entry::List { value, file, .. }) => {
                    let rule = profile::parse_rule_line(value).map_err(|error| anyhow!(error))?;
                    if matches!(
                        rule.rtype.to_ascii_uppercase().as_str(),
                        "RULE-SET" | "DOMAIN-SET"
                    ) && let Some(reference) = rule.value.as_deref()
                    {
                        add_set(
                            namespace,
                            base,
                            file.as_deref(),
                            reference,
                            rule.rtype.eq_ignore_ascii_case("RULE-SET")
                                && !rule.declares_payload_text(),
                            (paths, sets),
                            relocating,
                        )?;
                    }
                }
                ("Host", Entry::Named { name, file, .. }) => {
                    if let Some((kind, reference)) = profile::host_set_reference(name) {
                        add_set(
                            namespace,
                            base,
                            file.as_deref(),
                            reference,
                            kind == "RULE-SET",
                            (paths, sets),
                            relocating,
                        )?;
                    }
                }
                ("Proxy Group", Entry::Named { body, .. }) => {
                    for (key, value) in profile::parse_group_definition(body)
                        .map_err(|error| anyhow!(error))?
                        .parameters
                    {
                        if key.eq_ignore_ascii_case("policy-path") {
                            add_root_resource(base, &value, paths, relocating)?;
                        }
                    }
                }
                ("Script" | "Scripting", Entry::Named { body, .. }) => {
                    if let Some(source) = crate::runtime::inspect_script_declaration(body)?.source {
                        add_root_resource(base, &source, paths, relocating)?;
                    }
                }
                _ => {}
            }
        }
    }
    for path in crate::runtime::http_inspect::map_local::MapLocalRules::local_files(
        profile, base, relocating,
    )? {
        ensure!(
            !relocating || !path.is_absolute() || path.starts_with(base),
            "Map Local resource is outside the profile directory"
        );
        paths.insert(path);
    }
    Ok(())
}

fn collect_nested_sets(
    namespace: &Profile,
    base: &Path,
    set: &Path,
    bytes: &[u8],
    (paths, sets): (&mut BTreeSet<PathBuf>, &mut Vec<PathBuf>),
    relocating: bool,
) -> Result<()> {
    let text = std::str::from_utf8(bytes).context("ruleset is not UTF-8")?;
    if profile::is_payload_list(text) {
        return Ok(());
    }
    for line in text.lines() {
        let line = profile::strip_inline_comment(line.trim()).0;
        if line.is_empty() || profile::is_full_line_comment(line) {
            continue;
        }
        if let Ok(rule) = profile::parse_rule_line(line)
            && rule.rtype.eq_ignore_ascii_case("RULE-SET")
            && let Some(reference) = rule.value.as_deref()
        {
            add_set(
                namespace,
                base,
                Some(set),
                reference,
                !rule.declares_payload_text(),
                (paths, sets),
                relocating,
            )?;
        }
    }
    Ok(())
}

fn add_set(
    profile: &Profile,
    base: &Path,
    parent: Option<&Path>,
    reference: &str,
    nested: bool,
    output: (&mut BTreeSet<PathBuf>, &mut Vec<PathBuf>),
    relocating: bool,
) -> Result<()> {
    let (paths, sets) = output;
    if crate::runtime::provider::remote_cache::looks_like_url(reference)
        || profile::BUILTIN_RULESETS
            .iter()
            .any(|builtin| builtin.eq_ignore_ascii_case(reference))
        || profile.sections.iter().any(|section| {
            section.name == "Ruleset"
                && section
                    .arg
                    .as_deref()
                    .is_some_and(|name| name.eq_ignore_ascii_case(reference))
        })
    {
        return Ok(());
    }
    ensure!(
        !relocating || !Path::new(reference).is_absolute(),
        "absolute ruleset paths cannot be relocated during import"
    );
    let from_parent = parent.and_then(Path::parent).map(|dir| dir.join(reference));
    let path = from_parent
        .filter(|path| path.exists())
        .unwrap_or_else(|| base.join(reference));
    paths.insert(path.clone());
    if nested {
        sets.push(path);
    }
    Ok(())
}

fn add_root_resource(
    base: &Path,
    reference: &str,
    paths: &mut BTreeSet<PathBuf>,
    relocating: bool,
) -> Result<()> {
    if crate::runtime::provider::remote_cache::looks_like_url(reference) {
        return Ok(());
    }
    ensure!(
        !relocating || !Path::new(reference).is_absolute(),
        "absolute resource paths cannot be relocated during import"
    );
    paths.insert(base.join(reference));
    Ok(())
}

pub struct LocalProfileDependencies {
    pub paths: BTreeSet<PathBuf>,
    pub documents: BTreeMap<PathBuf, Vec<u8>>,
    pub configurations: BTreeSet<PathBuf>,
}

/// Discover local dependencies without relocation restrictions or remote reads.
/// Binary assets are referenced by path; only configuration and nested rulesets
/// need content snapshots because changing them can change the dependency graph.
pub fn local_profile_dependencies(path: &Path) -> Result<LocalProfileDependencies> {
    let options = ParseOptions {
        yaml_config: true,
        ..ParseOptions::default()
    };
    let first = profile::parse_file(path, &options)?;
    let (merged, modules) = profile::profile_local_module_import(first.clone(), path, &options)?;
    let mut paths: BTreeSet<_> = first.expanded_includes.iter().cloned().collect();
    paths.extend(modules.iter().cloned());
    paths.insert(path.to_path_buf());
    let mut snapshots = BTreeMap::new();
    let mut total = 0;
    for path in paths {
        let bytes = read_file(&path)?;
        insert_snapshot(&mut snapshots, path, bytes, &mut total)?;
    }
    let dependencies = resolved_local_profile_dependencies(path, &merged, &merged, snapshots)?;
    let second = profile::parse_file(path, &options)?;
    let (second_merged, second_modules) =
        profile::profile_local_module_import(second.clone(), path, &options)?;
    ensure!(
        serde_json::to_vec(&first)? == serde_json::to_vec(&second)?
            && serde_json::to_vec(&merged)? == serde_json::to_vec(&second_merged)?
            && modules == second_modules,
        "profile dependencies changed during discovery"
    );
    for (document, bytes) in &dependencies.documents {
        ensure!(
            read_file(document)? == *bytes,
            "profile dependencies changed during discovery"
        );
    }
    Ok(dependencies)
}

/// Discover local resources using a caller-bound complete namespace. Only the
/// supplied local projection contributes resources; remote entries must not be
/// included in that projection. Named resources use the complete namespace.
/// The caller must bind both profiles to the snapshots and recheck dependencies.
pub fn resolved_local_profile_dependencies(
    path: &Path,
    namespace: &Profile,
    local_projection: &Profile,
    snapshots: BTreeMap<PathBuf, Vec<u8>>,
) -> Result<LocalProfileDependencies> {
    let base = path.parent().context("profile has no parent directory")?;
    ensure!(
        snapshots.len() <= MAX_FILES
            && snapshots
                .values()
                .try_fold(0usize, |total, bytes| total.checked_add(bytes.len()))
                .is_some_and(|total| total <= MAX_TOTAL_BYTES),
        "profile dependencies exceed the snapshot limit"
    );
    ensure!(
        snapshots.contains_key(path),
        "profile source snapshot is missing"
    );
    let configurations: BTreeSet<_> = snapshots.keys().cloned().collect();
    let mut paths = configurations.clone();
    let mut documents = BTreeMap::new();
    let mut total = 0;
    for (document, bytes) in snapshots {
        ensure!(
            read_file(&document)? == bytes,
            "profile dependencies changed during discovery"
        );
        insert_snapshot(&mut documents, document, bytes, &mut total)?;
    }
    let mut sets = Vec::new();
    collect_resources(
        local_projection,
        namespace,
        base,
        &mut paths,
        &mut sets,
        false,
    )?;
    let mut inspected = BTreeSet::new();
    while let Some(set) = sets.pop() {
        if !inspected.insert(set.clone()) {
            continue;
        }
        ensure!(
            inspected.len() <= MAX_FILES,
            "profile dependencies exceed the file limit"
        );
        let bytes = read_file(&set)?;
        collect_nested_sets(
            namespace,
            base,
            &set,
            &bytes,
            (&mut paths, &mut sets),
            false,
        )?;
        insert_snapshot(&mut documents, set, bytes, &mut total)?;
    }
    ensure!(
        paths.len() <= MAX_FILES,
        "profile dependencies exceed the file limit"
    );
    for (document, bytes) in &documents {
        ensure!(
            read_file(document)? == *bytes,
            "profile dependencies changed during discovery"
        );
    }
    Ok(LocalProfileDependencies {
        paths,
        documents,
        configurations,
    })
}

fn portable_path(base: &Path, path: &Path) -> Result<PathBuf> {
    let relative = path
        .strip_prefix(base)
        .context("import resource is outside the profile directory")?;
    let mut normalized = PathBuf::new();
    for component in relative.components() {
        match component {
            Component::Normal(part) => normalized.push(part),
            Component::CurDir => {}
            Component::ParentDir if normalized.pop() => {}
            _ => bail!("import resource escapes the profile directory"),
        }
    }
    ensure!(
        path.canonicalize()?.starts_with(base),
        "import resource symlink escapes the profile directory"
    );
    Ok(normalized)
}

fn insert_snapshot(
    snapshots: &mut BTreeMap<PathBuf, Vec<u8>>,
    relative: PathBuf,
    bytes: Vec<u8>,
    total: &mut usize,
) -> Result<()> {
    if let Some(previous) = snapshots.get(&relative) {
        ensure!(
            previous == &bytes,
            "import source changed while reading dependencies"
        );
        return Ok(());
    }
    *total += bytes.len();
    ensure!(
        *total <= MAX_TOTAL_BYTES && snapshots.len() < MAX_FILES,
        "profile import exceeds the total size or file limit"
    );
    snapshots.insert(relative, bytes);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let directory =
                std::env::temp_dir().join(format!("spike-import-{}", rand::random::<u64>()));
            std::fs::create_dir(&directory).unwrap();
            Self(directory)
        }
        fn write(&self, name: &str, bytes: &[u8]) -> PathBuf {
            let path = self.0.join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, bytes).unwrap();
            path
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn downloaded_profile_names_follow_the_url_without_query_or_separators() {
        let fixture = Fixture::new();
        fixture.write("Taken.conf", b"[Rule]\nFINAL,DIRECT\n");
        let text = "[Rule]\nFINAL,DIRECT\n";
        for (url, expected) in [
            (
                "https://profiles.example.test/a/Home.CONF?token=mock-secret#x",
                "Home.conf",
            ),
            (
                "https://profiles.example.test/subscribe?token=mock-secret",
                "subscribe.conf",
            ),
            ("https://profiles.example.test/", "Profile.conf"),
            (
                "https://profiles.example.test/..%2F.hidden:name",
                "%2F.hiddenname.conf",
            ),
            ("http://127.0.0.1:9/Taken.conf", "Taken 2.conf"),
        ] {
            let plan = plan_downloaded_profile(url, text, &fixture.0).unwrap();
            assert_eq!(plan.main_file, PathBuf::from(expected), "{url}");
            assert_eq!(plan.files[0].relative_path, plan.main_file);
        }
        assert!(
            plan_downloaded_profile("https://profiles.example.test/x", "\n", &fixture.0).is_err()
        );
    }

    #[test]
    fn resolved_dependencies_use_remote_names_without_collecting_remote_local_paths() {
        let fixture = Fixture::new();
        let url = "https://profiles.example.test/readonly";
        let source = format!(
            "[Rule]\r\nRULE-SET,Outer.list,DIRECT\r\n[Ruleset RemoteNamed]\r\n#!include {url}\r\n[Script]\r\n#!include {url}\r\n"
        );
        let root = fixture.write("Example.conf", source.as_bytes());
        let outer = fixture.write("Outer.list", b"# keep\r\nRULE-SET,RemoteNamed\r\n");
        let shadow = fixture.write("RemoteNamed", b"RULE-SET,missing.list\n");
        let local = profile::parse_file(&root, &ParseOptions::default()).unwrap();
        let namespace = profile::parse_file_with_remote_includes(&root, &ParseOptions::default(),
            std::collections::HashMap::from([(url.into(), profile::RemoteIncludeDocument {
                source: PathBuf::from(url),
                text: "[Ruleset RemoteNamed]\nDOMAIN,example.test\n[Script]\nRemote = type=generic,script-path=missing.js\n".into(),
            })])).unwrap();
        let discovery = resolved_local_profile_dependencies(
            &root,
            &namespace,
            &local,
            BTreeMap::from([(root.clone(), source.as_bytes().to_vec())]),
        )
        .unwrap();
        assert_eq!(discovery.configurations, BTreeSet::from([root.clone()]));
        assert_eq!(
            discovery.paths,
            BTreeSet::from([root.clone(), outer.clone()])
        );
        assert_eq!(discovery.documents.len(), 2);
        assert!(!discovery.documents.contains_key(&shadow));
        assert_eq!(std::fs::read_to_string(&root).unwrap(), source);
        assert_eq!(
            std::fs::read(&outer).unwrap(),
            b"# keep\r\nRULE-SET,RemoteNamed\r\n"
        );
    }

    #[test]
    fn resolved_dependencies_preserve_local_parameterized_module_resources() {
        let fixture = Fixture::new();
        let root = fixture.write(
            "Example.conf",
            b"[Module]\nLocal = Feature.sgmodule,asset=chosen.js\n",
        );
        let module = fixture.write(
            "Feature.sgmodule",
            b"#!arguments=asset=default.js\n[Script]\nCheck = type=generic,script-path=%asset%\n",
        );
        let chosen = fixture.write("chosen.js", b"$done(true);\n");
        let discovery = local_profile_dependencies(&root).unwrap();
        assert!(discovery.paths.contains(&chosen));
        assert!(discovery.documents.contains_key(&root));
        assert!(discovery.documents.contains_key(&module));
        assert!(!discovery.paths.contains(&fixture.0.join("default.js")));
    }

    #[test]
    fn resolved_dependencies_reject_stale_missing_and_excessive_snapshots() {
        let fixture = Fixture::new();
        let source = b"[Rule]\nFINAL,DIRECT\n";
        let root = fixture.write("Example.conf", source);
        let namespace = profile::parse_file(&root, &ParseOptions::default()).unwrap();
        assert!(
            resolved_local_profile_dependencies(&root, &namespace, &namespace, BTreeMap::new())
                .is_err()
        );
        assert!(
            resolved_local_profile_dependencies(
                &root,
                &namespace,
                &namespace,
                BTreeMap::from([(root.clone(), b"stale".to_vec())])
            )
            .is_err()
        );
        let mut excessive = BTreeMap::from([(root.clone(), source.to_vec())]);
        for index in 0..MAX_FILES {
            excessive.insert(fixture.0.join(format!("Extra-{index}.conf")), Vec::new());
        }
        assert!(
            resolved_local_profile_dependencies(&root, &namespace, &namespace, excessive)
                .err()
                .unwrap()
                .to_string()
                .contains("snapshot limit")
        );
        #[cfg(unix)]
        {
            let alias = fixture.0.join("Alias.conf");
            std::os::unix::fs::symlink(&root, &alias).unwrap();
            let discovery = resolved_local_profile_dependencies(
                &root,
                &namespace,
                &namespace,
                BTreeMap::from([
                    (root.clone(), source.to_vec()),
                    (alias.clone(), source.to_vec()),
                ]),
            )
            .unwrap();
            assert!(discovery.documents.contains_key(&alias));
        }
        assert_eq!(std::fs::read(&root).unwrap(), source);
    }

    #[test]
    fn import_collects_parameterized_local_modules_and_retains_remote_enable_entries() {
        let fixture = Fixture::new();
        let source = b"[Module]\r\nLocal = /modules/Feature.sgmodule, asset=chosen.js\r\nRemote = https://config.example.test/remote.sgmodule\r\n[Rule]\r\nFINAL,DIRECT\r\n";
        let root = fixture.write("Example.conf", source);
        let module = b"#!arguments=fragment=parts/Rules.dconf&asset=default.js\r\n[Rule]\r\n#!include %fragment%\r\n[Script]\r\nCheck = type=generic,script-path=%asset%\r\n";
        fixture.write("modules/Feature.sgmodule", module);
        fixture.write("modules/parts/Rules.dconf", b"[Rule]\nRULE-SET,local.list,REJECT #!MACOS-ONLY\n[Script]\nUnused = type=generic,script-path=missing.js\n");
        fixture.write("modules/parts/local.list", b"DOMAIN,example.test\n");
        fixture.write("chosen.js", b"$done(true);\n");
        let plan = plan_profile_import(&root).unwrap();
        let files: BTreeMap<_, _> = plan
            .files
            .into_iter()
            .map(|file| {
                (
                    file.relative_path,
                    base64::engine::general_purpose::STANDARD
                        .decode(file.data_base64)
                        .unwrap(),
                )
            })
            .collect();
        assert_eq!(files.len(), 5);
        assert_eq!(files[Path::new("Example.conf")], source);
        assert_eq!(files[Path::new("modules/Feature.sgmodule")], module);
        assert!(files.contains_key(Path::new("modules/parts/local.list")));
        assert!(files.contains_key(Path::new("chosen.js")));
        assert!(!files.contains_key(Path::new("default.js")));
    }

    #[test]
    fn import_keeps_remote_includes_for_the_runtime_to_fetch() {
        let fixture = Fixture::new();
        let source = b"[Proxy]\n#!include https://config.example.test/proxies.dconf\n[Proxy Group]\nAuto = select, DIRECT\n#!include https://config.example.test/groups.dconf\n[Rule]\nFINAL,DIRECT\n";
        let root = fixture.write("Example.conf", source);
        let plan = plan_profile_import(&root).unwrap();
        assert_eq!(plan.files.len(), 1);
        assert_eq!(plan.files[0].relative_path, Path::new("Example.conf"));
    }

    #[test]
    fn downloaded_profile_keeps_remote_includes_for_the_runtime_to_fetch() {
        let fixture = Fixture::new();
        let text = "[Proxy]\n#!include https://config.example.test/proxies.dconf\n[Proxy Group]\nAuto = select, DIRECT\n[Rule]\nFINAL,DIRECT\n";
        let plan =
            plan_downloaded_profile("https://config.example.test/Main.conf", text, &fixture.0)
                .unwrap();
        assert_eq!(plan.main_file, Path::new("Main.conf"));
    }

    #[test]
    fn downloaded_profile_may_reference_policies_its_includes_define() {
        let fixture = Fixture::new();
        for text in [
            "[Proxy]\n#!include https://config.example.test/proxies.dconf\n[Proxy Group]\nAuto = select, Node-A\n[Rule]\nFINAL,Auto\n",
            "[Proxy]\n#!include proxies.dconf\n[Proxy Group]\nAuto = select, Node-A\n[Rule]\nFINAL,Auto\n",
            "[Proxy Group]\n#!include https://config.example.test/groups.dconf\n[Rule]\nFINAL,Auto\n",
        ] {
            let plan =
                plan_downloaded_profile("https://config.example.test/Main.conf", text, &fixture.0);
            if let Err(error) = plan {
                panic!("{text}: {error:#}");
            }
        }
    }

    #[test]
    fn import_collects_legacy_script_paths_using_the_runtime_declaration_parser() {
        let fixture = Fixture::new();
        let root = fixture.write(
            "Example.conf",
            b"[Scripting]\nCheck = http-request ^https://example.test script-path=legacy.js\n",
        );
        fixture.write("legacy.js", b"$done({});\n");
        let plan = plan_profile_import(&root).unwrap();
        assert!(
            plan.files
                .iter()
                .any(|file| file.relative_path == Path::new("legacy.js"))
        );
    }

    #[test]
    fn import_rejects_module_argument_dependencies_that_are_missing_or_escape() {
        let fixture = Fixture::new();
        fixture.write(
            "Feature.sgmodule",
            b"#!arguments=asset=missing.js\n[Script]\nCheck = type=generic,script-path=%asset%\n",
        );
        for argument in ["missing.js", "../outside.js", "/absolute.js"] {
            let source = format!(
                "[Module]\nLocal = Feature.sgmodule,asset={argument}\n[Rule]\nFINAL,DIRECT\n"
            );
            let root = fixture.write("Example.conf", source.as_bytes());
            assert!(plan_profile_import(&root).is_err());
        }
    }

    #[test]
    fn import_preserves_used_local_sources_and_binary_resources_without_fetching_urls() {
        let fixture = Fixture::new();
        let source = b"#!MANAGED-CONFIG https://config.example.test/profile\r\n[Proxy]\r\n#!include parts/Nodes.dconf\r\n[Proxy Group]\r\nGroup = select,Leaf,policy-path=nodes.list\r\n[Rule]\r\nRULE-SET,parts/rules.list,DIRECT\r\nRULE-SET,SYSTEM,DIRECT\r\nDOMAIN-SET,https://config.example.test/domains,DIRECT\r\nFINAL,Group\r\n[Script]\r\nCheck = type=generic,script-path=check.js\r\n[Map Local]\r\n^https://mock.example.test/ data=body.bin\r\n";
        let root = fixture.write("Example.conf", source);
        fixture.write("parts/Nodes.dconf", b"[Proxy]\nLeaf = direct #!MACOS-ONLY\n[Script]\nUnused = type=generic,script-path=missing.js\n");
        fixture.write(
            "parts/rules.list",
            b"RULE-SET,nested.list\nDOMAIN,example.test\n",
        );
        fixture.write("parts/nested.list", b"DOMAIN-SUFFIX,example.test\n");
        fixture.write("nodes.list", b"Other = direct\n");
        fixture.write("check.js", b"$done(true);\n");
        fixture.write("body.bin", &[0, 255, 1]);
        let plan = plan_profile_import(&root).unwrap();
        assert_eq!(plan.main_file, Path::new("Example.conf"));
        let files: BTreeMap<_, _> = plan
            .files
            .into_iter()
            .map(|file| {
                (
                    file.relative_path,
                    base64::engine::general_purpose::STANDARD
                        .decode(file.data_base64)
                        .unwrap(),
                )
            })
            .collect();
        assert_eq!(files.len(), 7);
        assert_eq!(files[Path::new("Example.conf")], source);
        assert_eq!(files[Path::new("body.bin")], [0, 255, 1]);
        assert!(files.contains_key(Path::new("parts/nested.list")));
    }

    fn decoded(plan: ProfileImportPlan) -> BTreeMap<PathBuf, Vec<u8>> {
        plan.files
            .into_iter()
            .map(|file| {
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(file.data_base64)
                    .unwrap();
                (file.relative_path, bytes)
            })
            .collect()
    }

    const YAML_CONFIG: &[u8] = b"mixed-port: 7890\nproxy-providers:\n  nodes: {type: file, path: nodes.yaml}\n  remote: {type: http, url: 'https://config.example.test/nodes', path: cache/remote.yaml}\nproxy-groups:\n  - {name: Proxy, type: select, use: [nodes]}\nrule-providers:\n  blocked: {type: file, behavior: domain, path: rules/blocked.yaml}\n  online: {type: http, behavior: domain, url: 'https://config.example.test/rules', path: cache/rules.yaml}\nrules:\n  - RULE-SET,blocked,REJECT\n  - RULE-SET,online,REJECT\n  - MATCH,Proxy\n";

    #[test]
    fn import_installs_yaml_configurations_as_conf_profiles() {
        let fixture = Fixture::new();
        fixture.write("nodes.yaml", b"proxies: []\n");
        fixture.write("rules/blocked.yaml", b"payload:\n  - '+.example.test'\n");
        for name in ["config.yaml", "Other.YML"] {
            let root = fixture.write(name, YAML_CONFIG);
            let plan = plan_profile_import(&root).unwrap();
            let main = Path::new(name).with_extension("conf");
            assert_eq!(plan.main_file, main);
            let files = decoded(plan);
            assert_eq!(
                files.keys().map(PathBuf::as_path).collect::<Vec<_>>(),
                [
                    main.as_path(),
                    Path::new("nodes.yaml"),
                    Path::new("rules/blocked.yaml")
                ]
                .into_iter()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>()
            );
            assert_eq!(files[&main], YAML_CONFIG);
        }
        for name in ["Example.conf", "Upper.CONF"] {
            let root = fixture.write(name, YAML_CONFIG);
            assert_eq!(
                plan_profile_import(&root).unwrap().main_file,
                Path::new(name)
            );
        }
        let root = fixture.write("notes.txt", YAML_CONFIG);
        assert!(plan_profile_import(&root).is_err());
        let root = fixture.write("broken.yaml", b"mixed-port: [\n");
        assert!(plan_profile_import(&root).is_err());
    }

    #[test]
    fn sub_rules_collect_provider_files_without_following_payload_items() {
        let fixture = Fixture::new();
        let root = fixture.write(
            "config.yaml",
            br#"rule-providers:
  local: {type: file, behavior: classical, format: text, path: rules.txt}
sub-rules:
  secure:
    - RULE-SET,local,REJECT
rules:
  - SUB-RULE,(DST-PORT,443),secure
  - MATCH,DIRECT
"#,
        );
        // A text payload cannot recursively include another rule set.
        let payload = b"DOMAIN,example.test\nRULE-SET,missing.list\n";
        let resource = fixture.write("rules.txt", payload);
        let files = decoded(plan_profile_import(&root).unwrap());
        assert_eq!(files[Path::new("rules.txt")], payload);
        let dependencies = local_profile_dependencies(&root).unwrap();
        assert!(dependencies.paths.contains(&resource));
        assert!(!dependencies.documents.contains_key(&resource));
    }

    #[test]
    fn yaml_install_counts_the_profile_and_its_original_provider_file() {
        let fixture = Fixture::new();
        let mut source = "proxy-providers:\n  nodes: {type: file, path: self.yaml}\n".to_owned();
        for index in 1..MAX_FILES {
            let name = format!("mock-{index}.yaml");
            fixture.write(&name, b"proxies: []\n");
            source.push_str(&format!("  p{index}: {{type: file, path: {name}}}\n"));
        }
        source.push_str("rules: [\"MATCH,DIRECT\"]\n");
        let root = fixture.write("self.yaml", source.as_bytes());
        let error = plan_profile_import(&root).err().unwrap().to_string();
        assert!(error.contains("file limit"), "{error}");
    }

    #[test]
    fn yaml_imports_keep_files_that_share_the_installed_name() {
        let fixture = Fixture::new();
        let source = b"rule-providers:\n  local: {type: file, behavior: classical, path: config.conf}\nrules:\n  - RULE-SET,local,DIRECT\n  - MATCH,DIRECT\n";
        fixture.write("config.conf", b"payload:\n  - DOMAIN,example.test\n");
        let root = fixture.write("config.yaml", source);
        let error = plan_profile_import(&root).err().unwrap().to_string();
        assert!(error.contains("config.conf"), "{error}");
        let source = b"rule-providers:\n  local: {type: file, behavior: classical, path: self.yaml}\nrules:\n  - RULE-SET,local,DIRECT\n  - MATCH,DIRECT\n";
        let root = fixture.write("self.yaml", source);
        let files = decoded(plan_profile_import(&root).unwrap());
        assert_eq!(files[Path::new("self.conf")], source);
        assert_eq!(files[Path::new("self.yaml")], source);
    }

    #[test]
    fn downloaded_yaml_configurations_install_as_conf_profiles() {
        let fixture = Fixture::new();
        let text = std::str::from_utf8(YAML_CONFIG).unwrap();
        for (url, expected) in [
            (
                "https://config.example.test/sub/Clash.YAML?token=mock-secret",
                "Clash.conf",
            ),
            ("https://config.example.test/home.yml", "home.conf"),
            (
                "https://config.example.test/subscribe?target=yaml",
                "subscribe.conf",
            ),
        ] {
            let plan = plan_downloaded_profile(url, text, &fixture.0).unwrap();
            assert_eq!(plan.main_file, Path::new(expected), "{url}");
            assert_eq!(decoded(plan)[Path::new(expected)], YAML_CONFIG);
        }
        assert!(
            plan_downloaded_profile(
                "https://config.example.test/a.yaml",
                "mixed-port: [\n",
                &fixture.0
            )
            .is_err()
        );
    }

    #[test]
    fn subscription_errors_do_not_install_as_direct_profiles() {
        let fixture = Fixture::new();
        let error = plan_downloaded_profile(
            "https://config.example.test/mock.yaml",
            "error: mock-secret\n",
            &fixture.0,
        )
        .err()
        .unwrap();
        let message = format!("{error:#}");
        assert!(message.contains("no recognized configuration"), "{message}");
        assert!(!message.contains("mock-secret"));
    }

    #[test]
    fn installed_yaml_profiles_have_no_includes_to_prefetch() {
        let fixture = Fixture::new();
        let has_remote_includes = |path: &Path| {
            crate::runtime::provider::remote_include::has_remote_includes(
                path,
                &installed_profile_options(),
            )
            .unwrap()
        };
        assert!(!has_remote_includes(
            &fixture.write("Config.conf", YAML_CONFIG)
        ));
        assert!(has_remote_includes(&fixture.write(
            "Example.conf",
            b"[Proxy]\n#!include https://config.example.test/proxies.dconf\n",
        )));
    }

    #[test]
    fn import_rejects_missing_escaping_and_unportable_dependencies_before_writes() {
        let fixture = Fixture::new();
        for source in [
            "[Proxy]\n#!include missing.dconf\n",
            "[Script]\nCheck = type=generic,script-path=missing.js\n",
            "[Script]\nCheck = type=generic,script-path=../outside.js\n",
            "[Rule]\nRULE-SET,/absolute.list,DIRECT\n",
            "[Map Local]\n^https://mock.example.test/ data=/absolute.bin\n",
            "[Module]\nExample = missing.sgmodule\n",
        ] {
            let root = fixture.write("Example.conf", source.as_bytes());
            assert!(plan_profile_import(&root).is_err(), "accepted {source}");
            assert_eq!(std::fs::read_to_string(root).unwrap(), source);
        }
        fixture.write("large.bin", &vec![0; MAX_FILE_BYTES as usize + 1]);
        let root = fixture.write(
            "Example.conf",
            b"[Map Local]\n^https://mock.example.test/ data=large.bin\n",
        );
        assert!(plan_profile_import(&root).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn import_keeps_logical_symlink_paths_but_rejects_outside_targets() {
        let fixture = Fixture::new();
        fixture.write("physical/Nodes.dconf", b"[Proxy]\n#!include Leaf.dconf\n");
        fixture.write("Leaf.dconf", b"[Proxy]\nLeaf = direct\n");
        std::os::unix::fs::symlink(
            fixture.0.join("physical/Nodes.dconf"),
            fixture.0.join("Alias.dconf"),
        )
        .unwrap();
        let root = fixture.write("Example.conf", b"[Proxy]\n#!include Alias.dconf\n");
        let plan = plan_profile_import(&root).unwrap();
        assert!(
            plan.files
                .iter()
                .any(|file| file.relative_path == Path::new("Alias.dconf"))
        );
        assert!(
            plan.files
                .iter()
                .any(|file| file.relative_path == Path::new("Leaf.dconf"))
        );
        let outside = Fixture::new();
        outside.write("outside.js", b"$done(true);\n");
        std::os::unix::fs::symlink(outside.0.join("outside.js"), fixture.0.join("link.js"))
            .unwrap();
        let root = fixture.write(
            "Example.conf",
            b"[Script]\nCheck = type=generic,script-path=link.js\n",
        );
        assert!(plan_profile_import(&root).is_err());
    }
}
