//! Offline rename plans. Native clients execute guarded file operations and
//! migrate runtime/startup bindings; file-reference semantics stay in Core.

use crate::file::management::{ProfileFileFingerprint, fingerprint, roots};
use crate::file::references::{self as editor, FileProfileReference, FileReferenceKind};
use crate::profile;
use anyhow::{Result, anyhow, ensure};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileRenameDocument {
    pub fingerprint: ProfileFileFingerprint,
    pub original: String,
    pub source: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileRenamePlan {
    pub directory: PathBuf,
    pub path: PathBuf,
    pub destination: PathBuf,
    pub profiles: Vec<PathBuf>,
    pub protected_paths: Vec<PathBuf>,
    pub documents: Vec<ProfileRenameDocument>,
    pub affected_profiles: Vec<PathBuf>,
}

/// Caller-bound namespace for one root. Remote documents and protected local
/// sources participate in reference checks without becoming writable.
pub(crate) struct ResolvedRenameNamespace {
    pub discovery: spike_core::runtime::profile_import::LocalProfileDependencies,
    pub profile: profile::Profile,
    pub module_sources: Vec<profile::ModuleResolvedDeclaration>,
    pub readonly_paths: BTreeSet<PathBuf>,
    pub readonly_documents: BTreeMap<PathBuf, String>,
}

fn local_rename_namespace(root: &Path) -> Result<ResolvedRenameNamespace> {
    let discovery = spike_core::runtime::profile_import::local_profile_dependencies(root).map_err(|_| {
        anyhow!(
            "Could not verify local configuration references; repair the profiles before renaming"
        )
    })?;
    let options = profile::ParseOptions {
        yaml_config: true,
        ..profile::ParseOptions::default()
    };
    let parsed = profile::parse_file(root, &options)
        .map_err(|_| anyhow!("Could not verify local configuration references"))?;
    ensure!(
        !profile::profile_has_remote_modules(&parsed)
            .map_err(|_| anyhow!("Could not verify module sources"))?,
        "Remote module sources must be resolved before renaming configuration files"
    );
    let module_sources =
        profile::resolve_profile_module_sources_with_arguments(&parsed, root, &options, None)
            .map_err(|_| anyhow!("Could not verify module sources"))?;
    let (parsed, _) = profile::profile_local_module_import(parsed, root, &options)
        .map_err(|_| anyhow!("Could not verify local module references"))?;
    ensure!(
        !parsed
            .sections
            .iter()
            .flat_map(|section| &section.entries)
            .any(
                |entry| matches!(entry, profile::Entry::Include { paths, .. }
            if paths.iter().any(|path| crate::runtime::provider::remote_cache::looks_like_url(path)))
            ),
        "Remote include sources must be resolved before renaming configuration files"
    );
    Ok(ResolvedRenameNamespace {
        discovery,
        profile: parsed,
        module_sources,
        readonly_paths: BTreeSet::new(),
        readonly_documents: BTreeMap::new(),
    })
}

fn checked_namespace(
    root: &Path,
    mut namespace: ResolvedRenameNamespace,
) -> Result<ResolvedRenameNamespace> {
    ensure!(
        namespace.discovery.documents.contains_key(root),
        "Configuration root snapshot is missing"
    );
    ensure!(
        namespace.readonly_paths.len() <= 128,
        "Read-only rename sources exceed the file limit"
    );
    namespace.readonly_paths = namespace
        .readonly_paths
        .into_iter()
        .map(|path| path.canonicalize())
        .collect::<std::io::Result<_>>()?;
    Ok(namespace)
}

fn verify_readonly_references(
    namespace: &ResolvedRenameNamespace,
    root: &Path,
    selected: &Path,
    destination: &Path,
) -> Result<()> {
    ensure!(
        !namespace.readonly_paths.contains(selected),
        "Selected configuration is read-only"
    );
    ensure!(
        namespace.readonly_documents.len() <= 128
            && namespace
                .readonly_documents
                .values()
                .all(|source| source.len() <= 8 * 1024 * 1024)
            && namespace
                .readonly_documents
                .values()
                .try_fold(0usize, |total, source| total.checked_add(source.len()))
                .is_some_and(|bytes| bytes <= 32 * 1024 * 1024),
        "Read-only rename sources exceed the size limit"
    );
    for (document, source) in &namespace.readonly_documents {
        ensure!(
            rewrite_document(
                source,
                root,
                document,
                selected,
                destination,
                (&namespace.profile, true)
            )? == *source,
            "Renaming would modify a read-only file reference; create a local copy first"
        );
    }
    Ok(())
}

fn destination(directory: &Path, selected: &Path, name: &str) -> Result<PathBuf> {
    ensure!(
        !name.is_empty()
            && name.trim() == name
            && !name.starts_with('.')
            && !name.contains(['/', '\\', ':'])
            && !name.contains("..")
            && !name.chars().any(char::is_control),
        "Configuration name must be a visible file name without path separators"
    );
    let name = if name.ends_with(".conf") {
        name.to_string()
    } else {
        format!("{name}.conf")
    };
    ensure!(
        name.len() <= 255,
        "Configuration file name exceeds the size limit"
    );
    let destination = directory.join(&name);
    ensure!(
        destination != selected,
        "Configuration already has this name"
    );
    match std::fs::symlink_metadata(&destination) {
        Ok(metadata) => {
            // On a case-insensitive volume, the new spelling can resolve to
            // the original file. A hardlink or symlink is still a collision.
            ensure!(
                metadata.is_file()
                    && destination
                        .canonicalize()
                        .is_ok_and(|path| path == selected)
                    && selected
                        .file_name()
                        .is_some_and(|old| old.to_string_lossy().eq_ignore_ascii_case(&name)),
                "A file with this configuration name already exists"
            );
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(anyhow!("Cannot verify the new configuration path")),
    }
    Ok(destination)
}

fn resolve_reference(
    reference: &FileProfileReference,
    root: &Path,
    document: &Path,
    profile: &profile::Profile,
) -> Option<PathBuf> {
    let base = root.parent()?;
    let value = &reference.value;
    match reference.kind {
        FileReferenceKind::Include => {
            if crate::runtime::provider::remote_cache::looks_like_url(&document.to_string_lossy()) {
                return None;
            }
            Some(profile::resolve_include_path(base, document, value))
        }
        FileReferenceKind::RuleSet | FileReferenceKind::DomainSet => {
            if profile::BUILTIN_RULESETS
                .iter()
                .any(|builtin| builtin.eq_ignore_ascii_case(value))
                || profile.sections.iter().any(|section| {
                    section.name == "Ruleset"
                        && section
                            .arg
                            .as_deref()
                            .is_some_and(|name| name.eq_ignore_ascii_case(value))
                })
            {
                return None;
            }
            let candidate = document.parent()?.join(value);
            Some(if candidate.exists() {
                candidate
            } else {
                base.join(value)
            })
        }
        FileReferenceKind::PolicyPath
        | FileReferenceKind::ScriptPath
        | FileReferenceKind::MapLocalData => Some(base.join(value)),
    }
}

/// Swaps only the file name, keeping the reference's own separators;
/// rebuilding it as a path would write `\` into a portable profile on Windows.
fn renamed_reference(value: &str, destination: &Path) -> Result<String> {
    let file_name = destination
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| anyhow!("File reference cannot be represented as text"))?;
    Ok(match value.rfind(['/', std::path::MAIN_SEPARATOR]) {
        Some(index) => format!("{}{file_name}", &value[..=index]),
        None => file_name.to_owned(),
    })
}

fn rewrite_document(
    source: &str,
    root: &Path,
    document: &Path,
    selected: &Path,
    destination: &Path,
    context: (&profile::Profile, bool),
) -> Result<String> {
    let (profile, configuration) = context;
    let references = if configuration {
        editor::file_profile_references(source)?
    } else {
        editor::ruleset_file_references(source)?
    };
    let mut updated = source.to_string();
    for reference in references {
        if !resolve_reference(&reference, root, document, profile)
            .is_some_and(|path| path.canonicalize().is_ok_and(|path| path == selected))
        {
            continue;
        }
        let replacement = renamed_reference(&reference.value, destination)?;
        let replacement = replacement.as_str();
        let raw = updated
            .split_inclusive('\n')
            .nth(reference.line - 1)
            .ok_or_else(|| anyhow!("File reference moved; reopen the file action"))?;
        updated = if configuration {
            editor::update_file_profile_reference(&updated, &reference, raw, replacement)?
        } else {
            editor::update_ruleset_file_reference(&updated, &reference, raw, replacement)?
        };
    }
    Ok(updated)
}

fn without_argument_metadata(source: &str) -> Result<String> {
    let parsed = profile::parse_physical_str(source)
        .map_err(|_| anyhow!("Could not verify expanded module fields"))?;
    let lines: BTreeSet<_> = parsed
        .meta
        .iter()
        .filter(|meta| meta.key.eq_ignore_ascii_case("arguments"))
        .map(|meta| meta.line)
        .collect();
    Ok(source
        .split_inclusive('\n')
        .enumerate()
        .filter(|(index, _)| !lines.contains(&(index + 1)))
        .map(|(_, line)| line)
        .collect())
}

fn plan_module_argument_sources(
    discovery: &spike_core::runtime::profile_import::LocalProfileDependencies,
    declarations: &[profile::ModuleResolvedDeclaration],
    root: &Path,
    selected: &Path,
    destination: &Path,
    namespace: &profile::Profile,
) -> Result<BTreeMap<PathBuf, String>> {
    let options = profile::ParseOptions::default();
    let mut sources = BTreeMap::new();
    let mut overrides: BTreeMap<usize, BTreeMap<String, String>> = BTreeMap::new();
    let read = |path: &Path| -> Result<String> {
        let bytes = discovery
            .documents
            .get(path)
            .ok_or_else(|| anyhow!("Module source changed; reopen the file action"))?;
        Ok(std::str::from_utf8(bytes)
            .map_err(|_| anyhow!("Configuration source is not UTF-8"))?
            .to_string())
    };
    for (index, declaration) in declarations.iter().enumerate() {
        let document = &declaration.source.path;
        let source = read(document)?;
        let physical = editor::file_profile_references(&source)?;
        let expanded = profile::expand_module_source_arguments(
            &source,
            document,
            &options,
            &declaration.arguments,
        )
        .map_err(|_| anyhow!("Could not verify module arguments"))?;
        let mut arguments = profile::inspect_module_source(&source)
            .map_err(|_| anyhow!("Could not verify module arguments"))?
            .arguments;
        arguments.extend(declaration.arguments.clone());
        for reference in editor::file_profile_references(&expanded)? {
            if !resolve_reference(&reference, root, document, namespace)
                .is_some_and(|path| path.canonicalize().is_ok_and(|path| path == selected))
                || physical.contains(&reference)
            {
                continue;
            }
            let template = physical.iter().find(|field| field.line == reference.line && field.kind == reference.kind && field.field == reference.field)
                .ok_or_else(|| anyhow!("A file reference is generated by module arguments and cannot be edited safely"))?;
            let keys: Vec<_> = arguments
                .iter()
                .filter(|(key, _)| {
                    profile::module_argument_placeholders(key)
                        .iter()
                        .any(|placeholder| template.value.contains(placeholder))
                })
                .collect();
            ensure!(
                keys.len() == 1,
                "A file reference is generated by multiple module arguments; update that source before renaming"
            );
            let (key, old) = keys[0];
            ensure!(
                !old.contains('%') && !old.contains("{{{"),
                "A file reference is generated by chained module arguments; update that source before renaming"
            );
            let desired = renamed_reference(&reference.value, destination)?;
            let desired = desired.as_str();
            let placeholders = profile::module_argument_placeholders(key);
            let (prefix, suffix) = placeholders.iter().find_map(|placeholder| template.value.split_once(placeholder))
                .ok_or_else(|| anyhow!("A file reference is generated by module arguments and cannot be edited safely"))?;
            let replacement = desired.strip_prefix(prefix).and_then(|value| value.strip_suffix(suffix))
                .ok_or_else(|| anyhow!("A file reference is generated by module arguments and cannot be edited safely"))?
                .to_string();
            if declaration.arguments.contains_key(key) {
                let path = declaration.file.as_deref().unwrap_or(root);
                let candidate = sources
                    .get(path)
                    .cloned()
                    .map(Ok)
                    .unwrap_or_else(|| read(path))?;
                let candidate = profile::update_module_declaration_argument(
                    &candidate,
                    declaration.line,
                    key,
                    &replacement,
                )
                .map_err(|_| anyhow!("Module argument assignment could not be edited safely"))?;
                sources.insert(path.to_path_buf(), candidate);
                overrides
                    .entry(index)
                    .or_insert_with(|| declaration.arguments.clone())
                    .insert(key.clone(), replacement);
            } else {
                let candidate = sources
                    .get(document)
                    .cloned()
                    .unwrap_or_else(|| source.clone());
                let candidate =
                    profile::update_module_default_argument(&candidate, key, &replacement)
                        .map_err(|_| {
                            anyhow!("Module argument default could not be edited safely")
                        })?;
                sources.insert(document.clone(), candidate);
            }
        }
    }
    // Check every declaration, including instances whose defaults are shadowed.
    // An argument used in another field must not acquire new semantics.
    for (index, declaration) in declarations.iter().enumerate() {
        let document = &declaration.source.path;
        let source = read(document)?;
        let before = profile::expand_module_source_arguments(
            &source,
            document,
            &options,
            &declaration.arguments,
        )
        .map_err(|_| anyhow!("Could not verify module arguments"))?;
        let expected = rewrite_document(
            &before,
            root,
            document,
            selected,
            destination,
            (namespace, true),
        )?;
        let candidate = sources.get(document).unwrap_or(&source);
        let candidate = rewrite_document(
            candidate,
            root,
            document,
            selected,
            destination,
            (namespace, true),
        )?;
        let after = profile::expand_module_source_arguments(
            &candidate,
            document,
            &options,
            overrides.get(&index).unwrap_or(&declaration.arguments),
        )
        .map_err(|_| anyhow!("Could not verify module argument changes"))?;
        ensure!(
            without_argument_metadata(&expected)? == without_argument_metadata(&after)?,
            "Module argument changes would modify unrelated configuration fields; update that source before renaming"
        );
        if candidate != source {
            sources.insert(document.clone(), candidate);
        }
    }
    Ok(sources)
}

fn merge_shared_argument_line(original: &str, current: &str, incoming: &str) -> Result<String> {
    let conflict = "Shared module argument defaults conflict; rename them manually";
    let original_arguments = profile::inspect_module_source(original)?.arguments;
    ensure!(!original_arguments.is_empty(), conflict);
    let mut merged = original.to_string();
    let mut changes = BTreeMap::new();
    for proposal in [current, incoming] {
        let arguments = profile::inspect_module_source(proposal)?.arguments;
        ensure!(original_arguments.keys().eq(arguments.keys()), conflict);
        let mut reconstructed = original.to_string();
        for (key, value) in arguments {
            if original_arguments.get(&key) == Some(&value) {
                continue;
            }
            reconstructed = profile::update_module_default_argument(&reconstructed, &key, &value)?;
            if let Some(previous) = changes.get(&key) {
                ensure!(previous == &value, conflict);
            } else {
                merged = profile::update_module_default_argument(&merged, &key, &value)?;
                changes.insert(key, value);
            }
        }
        // Only accept proposals reproduced exactly by the existing bound editor.
        ensure!(reconstructed == proposal, conflict);
    }
    Ok(merged)
}

fn merge_shared_source(original: &str, current: &str, incoming: &str) -> Result<String> {
    if current == incoming || incoming == original {
        return Ok(current.to_string());
    }
    if current == original {
        return Ok(incoming.to_string());
    }
    let original: Vec<_> = original.split_inclusive('\n').collect();
    let current: Vec<_> = current.split_inclusive('\n').collect();
    let incoming: Vec<_> = incoming.split_inclusive('\n').collect();
    let conflict =
        "Shared configuration sources resolve file references differently; rename them manually";
    ensure!(
        original.len() == current.len() && original.len() == incoming.len(),
        conflict
    );
    let mut merged = String::new();
    for ((original, current), incoming) in original.into_iter().zip(current).zip(incoming) {
        if current == incoming || incoming == original {
            merged.push_str(current);
        } else if current == original {
            merged.push_str(incoming);
        } else {
            merged.push_str(
                &merge_shared_argument_line(original, current, incoming)
                    .map_err(|_| anyhow!(conflict))?,
            );
        }
    }
    Ok(merged)
}

fn verify_shared_rename_sources(
    root: &Path,
    selected: &Path,
    destination: &Path,
    documents: &BTreeMap<PathBuf, ProfileRenameDocument>,
    context: &ResolvedRenameNamespace,
) -> Result<bool> {
    let options = profile::ParseOptions::default();
    let discovery = &context.discovery;
    let namespace = &context.profile;
    verify_readonly_references(context, root, selected, destination)?;
    let snapshot = |path: &Path| -> Result<&ProfileRenameDocument> {
        let canonical = path
            .canonicalize()
            .map_err(|_| anyhow!("Configuration source path changed"))?;
        documents
            .get(&canonical)
            .ok_or_else(|| anyhow!("Configuration sources changed; reopen the file action"))
    };
    let mut changed = false;
    let mut managed = false;
    for (logical, bytes) in &discovery.documents {
        let document = snapshot(logical)?;
        ensure!(
            document.original.as_bytes() == bytes,
            "Configuration sources changed; reopen the file action"
        );
        changed |= document.original != document.source;
        ensure!(
            !context.readonly_paths.contains(&document.fingerprint.path)
                || document.original == document.source,
            "Renaming would modify a read-only configuration source"
        );
        let configuration = discovery.configurations.contains(logical);
        let expected = rewrite_document(
            &document.original,
            root,
            logical,
            selected,
            destination,
            (namespace, configuration),
        )?;
        if configuration {
            managed |= profile::profile_source_metadata(&document.original)
                .map_err(|_| anyhow!("Cannot inspect configuration source metadata"))?
                .iter()
                .any(|meta| meta.key.eq_ignore_ascii_case("MANAGED-CONFIG"));
            ensure!(
                editor::rename_configuration_shape(&expected)?
                    == editor::rename_configuration_shape(&document.source)?,
                "Shared configuration sources resolve file references differently; rename them manually"
            );
        } else {
            ensure!(
                expected == document.source,
                "Shared configuration sources resolve file references differently; rename them manually"
            );
        }
    }
    for declaration in &context.module_sources {
        let module = &declaration.source.path;
        let document = snapshot(module)?;
        let before = profile::expand_module_source_arguments(
            &document.original,
            module,
            &options,
            &declaration.arguments,
        )
        .map_err(|_| anyhow!("Could not verify module arguments"))?;
        let expected = rewrite_document(
            &before,
            root,
            module,
            selected,
            destination,
            (namespace, true),
        )?;
        let owner = declaration.file.as_deref().unwrap_or(root);
        let mut arguments = declaration.arguments.clone();
        if declaration.line > 0 {
            arguments.extend(
                profile::read_module_declaration_arguments(
                    &snapshot(owner)?.source,
                    declaration.line,
                )
                .map_err(|_| anyhow!("Could not verify module argument changes"))?,
            );
        }
        let after =
            profile::expand_module_source_arguments(&document.source, module, &options, &arguments)
                .map_err(|_| anyhow!("Could not verify module argument changes"))?;
        ensure!(
            without_argument_metadata(&expected)? == without_argument_metadata(&after)?,
            "Module argument changes would modify unrelated configuration fields; update that source before renaming"
        );
    }
    ensure!(
        !managed || !changed,
        "Renaming would modify a managed configuration or its sources; create a local copy first"
    );
    Ok(changed)
}

/// Plans local, parser-known references without moving files or downloading
/// remote content. Argument-generated references that cannot be tied to a
/// physical field fail visibly instead of being left broken after a rename.
pub fn plan_profile_rename(
    directory: &Path,
    path: &Path,
    name: &str,
    protected_paths: &[PathBuf],
) -> Result<ProfileRenamePlan> {
    plan_resolved_profile_rename(
        directory,
        path,
        name,
        protected_paths,
        local_rename_namespace,
    )
}

/// Shared planner for caller-bound namespaces. The caller supplies every profile
/// root and protected binding on both passes and must recheck external dependencies
/// before applying the result. This planner never fetches or writes.
pub(crate) fn plan_resolved_profile_rename(
    directory: &Path,
    path: &Path,
    name: &str,
    protected_paths: &[PathBuf],
    mut load: impl FnMut(&Path) -> Result<ResolvedRenameNamespace>,
) -> Result<ProfileRenamePlan> {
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
    let destination = destination(&directory, &selected, name)?;
    let mut bindings = BTreeSet::new();
    for path in protected_paths {
        ensure!(
            std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_file()),
            "Cannot verify active or startup configuration sources; select a valid configuration first"
        );
        bindings.insert(
            path.canonicalize()
                .map_err(|_| anyhow!("Cannot verify active or startup configuration sources"))?,
        );
    }
    let mut documents: BTreeMap<PathBuf, ProfileRenameDocument> = BTreeMap::new();
    let mut affected = BTreeSet::new();
    let mut total_bytes = 0usize;
    let dependency_roots: BTreeSet<_> = profiles.iter().chain(&bindings).cloned().collect();
    for root in &dependency_roots {
        let context = checked_namespace(root, load(root)?)?;
        let discovery = &context.discovery;
        let parsed = &context.profile;
        verify_readonly_references(&context, root, &selected, &destination)?;
        let mut changed = false;
        let mut managed = false;
        let argument_sources = plan_module_argument_sources(
            discovery,
            &context.module_sources,
            root,
            &selected,
            &destination,
            parsed,
        )?;
        for (logical, bytes) in &discovery.documents {
            ensure!(
                std::fs::symlink_metadata(logical)?.file_type().is_file(),
                "Renaming requires regular configuration sources without symlinks"
            );
            let document = logical
                .canonicalize()
                .map_err(|_| anyhow!("Configuration source path changed"))?;
            let source = std::str::from_utf8(bytes)
                .map_err(|_| anyhow!("Configuration source is not UTF-8"))?;
            let configuration = discovery.configurations.contains(logical);
            if configuration {
                managed |= profile::profile_source_metadata(source)
                    .map_err(|_| anyhow!("Cannot inspect configuration source metadata"))?
                    .iter()
                    .any(|meta| meta.key.eq_ignore_ascii_case("MANAGED-CONFIG"));
            }
            let updated = rewrite_document(
                argument_sources
                    .get(logical)
                    .map(String::as_str)
                    .unwrap_or(source),
                root,
                logical,
                &selected,
                &destination,
                (parsed, configuration),
            )?;
            ensure!(
                !context.readonly_paths.contains(&document) || updated == source,
                "Renaming would modify a read-only configuration source"
            );
            changed |= updated != source;
            let fingerprint = fingerprint(&document, Some(bytes))?;
            if let Some(previous) = documents.get_mut(&document) {
                ensure!(
                    previous.fingerprint == fingerprint && previous.original == source,
                    "Configuration sources changed; reopen the file action"
                );
                let merged = merge_shared_source(source, &previous.source, &updated)?;
                total_bytes = total_bytes
                    .checked_sub(previous.source.len())
                    .and_then(|size| size.checked_add(merged.len()))
                    .filter(|size| *size <= 64 * 1024 * 1024)
                    .ok_or_else(|| {
                        anyhow!("Configuration rename snapshots exceed the size limit")
                    })?;
                previous.source = merged;
            } else {
                total_bytes = total_bytes
                    .checked_add(source.len() + updated.len())
                    .filter(|size| *size <= 64 * 1024 * 1024)
                    .ok_or_else(|| {
                        anyhow!("Configuration rename snapshots exceed the size limit")
                    })?;
                ensure!(
                    documents.len() < 128,
                    "Configuration rename snapshots exceed the file limit"
                );
                documents.insert(
                    document,
                    ProfileRenameDocument {
                        fingerprint,
                        original: source.to_string(),
                        source: updated,
                    },
                );
            }
        }
        let depends_on_selected = root != &selected
            && discovery
                .paths
                .iter()
                .any(|path| path.canonicalize().is_ok_and(|path| path == selected));
        ensure!(
            !depends_on_selected
                || !discovery.documents.get(root).is_some_and(|bytes| {
                    std::str::from_utf8(bytes).is_ok_and(profile::is_yaml_config)
                }),
            "A YAML configuration refers to this file and cannot be rewritten; update its reference before renaming"
        );
        ensure!(
            !depends_on_selected || changed,
            "A file reference is generated by module arguments or cannot be edited safely; update that source before renaming"
        );
        ensure!(
            !managed || !changed,
            "Renaming would modify a managed configuration or its sources; create a local copy first"
        );
        if changed || root == &selected {
            affected.insert(root.clone());
        }
    }
    for root in &dependency_roots {
        if verify_shared_rename_sources(
            root,
            &selected,
            &destination,
            &documents,
            &checked_namespace(root, load(root)?)?,
        )? || root == &selected
        {
            affected.insert(root.clone());
        }
    }
    ensure!(
        roots(&directory)? == profiles,
        "Configuration list changed; reopen the file action"
    );
    for document in documents.values() {
        ensure!(
            fingerprint(&document.fingerprint.path, None)? == document.fingerprint,
            "Configuration sources changed; reopen the file action"
        );
    }
    ensure!(
        self::destination(&directory, &selected, name)? == destination,
        "New configuration path changed; reopen the file action"
    );
    let plan = ProfileRenamePlan {
        directory,
        path: selected,
        destination,
        profiles,
        protected_paths: bindings.into_iter().collect(),
        documents: documents.into_values().collect(),
        affected_profiles: affected.into_iter().collect(),
    };
    // Reserve space for the command envelope and fresh protected paths. A
    // preview that cannot be sent back through the bounded FFI is unusable.
    ensure!(
        serde_json::to_vec(&plan)?.len() <= 60 * 1024 * 1024,
        "Encoded configuration rename plan exceeds the size limit"
    );
    Ok(plan)
}

pub fn validate_profile_rename_plan(
    plan: &ProfileRenamePlan,
    protected_paths: &[PathBuf],
) -> Result<()> {
    let name = plan
        .destination
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| anyhow!("Invalid new configuration name"))?;
    let current = plan_profile_rename(&plan.directory, &plan.path, name, protected_paths)?;
    ensure!(
        current == *plan,
        "Configuration sources or bindings changed; reopen the file action"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixture(crate::TestDir);
    impl Fixture {
        fn new() -> Self {
            Self(crate::TestDir::canonical("spike-file-rename"))
        }
        fn write(&self, name: &str, source: &str) -> PathBuf {
            let path = self.0.join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, source).unwrap();
            path
        }
    }

    #[test]
    fn resolved_plans_use_complete_named_priority_and_preserve_readonly_documents() {
        let f = Fixture::new();
        let selected = f.write("Old.conf", "[General]\r\nloglevel = info\r\n");
        let root_source = "[Rule]\r\nRULE-SET,Old.conf,DIRECT # keep\r\n[Script]\r\nLocal = type=generic,script-path=Old.conf\r\n";
        let root = f.write("Root.conf", root_source);
        let remote = "[Ruleset Old.conf]\nDOMAIN,example.test\n";
        let plan = plan_resolved_profile_rename(&f.0, &selected, "New", &[], |root| {
            resolved_test_namespace(root, remote)
        })
        .unwrap();
        let updated = &plan
            .documents
            .iter()
            .find(|document| document.fingerprint.path == root)
            .unwrap()
            .source;
        assert!(updated.contains("RULE-SET,Old.conf,DIRECT # keep\r\n"));
        assert!(updated.contains("script-path=New.conf\r\n"));
        assert_eq!(std::fs::read_to_string(&root).unwrap(), root_source);
        assert!(!plan.destination.exists());
    }

    fn resolved_test_namespace(root: &Path, remote: &str) -> Result<ResolvedRenameNamespace> {
        let local = local_rename_namespace(root)?;
        let mut namespace = local.profile.clone();
        namespace
            .sections
            .extend(profile::parse_str(remote, &profile::ParseOptions::default())?.sections);
        let snapshots = local
            .discovery
            .documents
            .iter()
            .filter(|(path, _)| local.discovery.configurations.contains(*path))
            .map(|(path, bytes)| (path.clone(), bytes.clone()))
            .collect();
        let discovery = spike_core::runtime::profile_import::resolved_local_profile_dependencies(
            root,
            &namespace,
            &local.profile,
            snapshots,
        )?;
        Ok(ResolvedRenameNamespace {
            discovery,
            profile: namespace,
            module_sources: local.module_sources,
            readonly_paths: BTreeSet::new(),
            readonly_documents: BTreeMap::from([(
                PathBuf::from("https://profiles.example.test/readonly"),
                remote.into(),
            )]),
        })
    }

    #[test]
    fn resolved_plans_reject_readonly_path_references_without_writes() {
        let f = Fixture::new();
        let selected = f.write("Old.conf", "[General]\nloglevel = info\n");
        for remote in [
            "[Script]\nRemote = type=generic,script-path=Old.conf\n",
            "[Rule]\nRULE-SET,Old.conf,DIRECT\n",
            "[Proxy Group]\nRemote = select,policy-path=Old.conf\n",
        ] {
            assert!(
                plan_resolved_profile_rename(&f.0, &selected, "New", &[], |root| {
                    resolved_test_namespace(root, remote)
                })
                .is_err()
            );
        }
        assert!(!f.0.join("New.conf").exists());
        let plan = plan_resolved_profile_rename(&f.0, &selected, "New", &[], |root| {
            let mut context = local_rename_namespace(root)?;
            context.readonly_documents.insert(
                PathBuf::from("https://profiles.example.test/readonly"),
                "[Rule]\n#!include /Old.conf\n".into(),
            );
            Ok(context)
        })
        .unwrap();
        assert!(!plan.destination.exists());
        assert_eq!(
            std::fs::read_to_string(&selected).unwrap(),
            "[General]\nloglevel = info\n"
        );
    }

    #[test]
    fn resolved_plans_recheck_readonly_sources_after_shared_source_merges() {
        let f = Fixture::new();
        let selected = f.write("Old.conf", "[Host]\nexample.test = 203.0.113.1\n");
        let root = f.write("Root.conf", "[Host]\n#!include Old.conf\n");
        let mut visits = BTreeMap::<PathBuf, usize>::new();
        let result = plan_resolved_profile_rename(&f.0, &selected, "New", &[], |path| {
            let mut context = local_rename_namespace(path)?;
            let visit = visits.entry(path.to_path_buf()).or_default();
            *visit += 1;
            if path == root && *visit > 1 {
                context.readonly_paths.insert(root.clone());
            }
            Ok(context)
        });
        assert!(result.err().unwrap().to_string().contains("read-only"));
        let mut visits = 0;
        assert!(
            plan_resolved_profile_rename(&f.0, &selected, "New", &[], |path| {
                let mut context = local_rename_namespace(path)?;
                if path == selected {
                    visits += 1;
                    if visits > 1 {
                        context.readonly_paths.insert(selected.clone());
                    }
                }
                Ok(context)
            })
            .is_err()
        );
        #[cfg(unix)]
        {
            let alias = f.0.join("Alias.txt");
            std::os::unix::fs::symlink(&root, &alias).unwrap();
            assert!(
                plan_resolved_profile_rename(&f.0, &selected, "New", &[], |path| {
                    let mut context = local_rename_namespace(path)?;
                    if path == root {
                        context.readonly_paths.insert(alias.clone());
                    }
                    Ok(context)
                })
                .is_err()
            );
        }
        assert!(!f.0.join("New.conf").exists());
    }

    #[test]
    fn resolved_plans_migrate_explicit_overrides_without_writing_readonly_modules() {
        let f = Fixture::new();
        let selected = f.write("Old.conf", "[General]\nloglevel = info\n");
        let root = f.write(
            "Root.conf",
            "[Module]\nLocal = Feature.sgmodule,asset=Old.conf\n",
        );
        let module_source =
            "#!arguments=asset=Old.conf\n[Script]\nLocal = type=generic,script-path=%asset%\n";
        let module = f.write("Feature.sgmodule", module_source);
        let load = |path: &Path| -> Result<ResolvedRenameNamespace> {
            let mut context = local_rename_namespace(path)?;
            context.readonly_paths.insert(module.clone());
            Ok(context)
        };
        let plan = plan_resolved_profile_rename(&f.0, &selected, "New", &[], load).unwrap();
        assert!(
            plan.documents
                .iter()
                .find(|document| document.fingerprint.path == root)
                .unwrap()
                .source
                .contains("asset=New.conf")
        );
        let unchanged = plan
            .documents
            .iter()
            .find(|document| document.fingerprint.path == module)
            .unwrap();
        assert_eq!(unchanged.original, unchanged.source);
        f.write("Root.conf", "[Module]\nLocal = Feature.sgmodule\n");
        assert!(
            plan_resolved_profile_rename(&f.0, &selected, "New", &[], load)
                .err()
                .unwrap()
                .to_string()
                .contains("read-only")
        );
        f.write(
            "Feature.sgmodule",
            "[Script]\nLocal = type=generic,script-path=Old.conf\n",
        );
        assert!(
            plan_resolved_profile_rename(&f.0, &selected, "New", &[], load)
                .err()
                .unwrap()
                .to_string()
                .contains("read-only")
        );
        assert!(!f.0.join("New.conf").exists());
    }

    #[test]
    fn plans_root_include_rename_without_writes_and_validates_full_snapshots() {
        let f = Fixture::new();
        let selected = f.write("Old.conf", "[Host]\nexample.test = 203.0.113.1\n");
        let root = f.write(
            "Root.conf",
            "[Host]\n#!include Old.conf # Old.conf\n[Rule]\nFINAL,DIRECT\n",
        );
        let plan =
            plan_profile_rename(&f.0, &selected, "New", std::slice::from_ref(&selected)).unwrap();
        assert_eq!(plan.destination, f.0.join("New.conf"));
        assert_eq!(plan.affected_profiles, vec![selected.clone(), root.clone()]);
        assert_eq!(
            std::fs::read_to_string(&root).unwrap(),
            "[Host]\n#!include Old.conf # Old.conf\n[Rule]\nFINAL,DIRECT\n"
        );
        assert!(!plan.destination.exists());
        assert!(
            plan.documents
                .iter()
                .any(|doc| doc.source.contains("#!include New.conf # Old.conf"))
        );
        validate_profile_rename_plan(&plan, std::slice::from_ref(&selected)).unwrap();
        f.write(
            "Root.conf",
            "[Host]\n#!include Old.conf\n[Rule]\nFINAL,REJECT\n",
        );
        assert!(validate_profile_rename_plan(&plan, &[selected]).is_err());
    }

    #[test]
    fn rewrites_rules_hosts_groups_scripts_and_nested_resources() {
        let f = Fixture::new();
        let selected = f.write("Old.conf", "[Rule]\nDOMAIN,example.test,DIRECT\n");
        f.write("nested.rules", "RULE-SET,Old.conf,DIRECT # Old.conf\n");
        f.write("Root.conf", "[Rule]\nRULE-SET,nested.rules,DIRECT\nDOMAIN-SET,Old.conf,DIRECT\n[Host]\nRULE-SET:Old.conf = server:system\n[Proxy Group]\nChoice = select,DIRECT,policy-path=Old.conf\n[Script]\nMock = type=rule,script-path=Old.conf\n");
        let plan = plan_profile_rename(&f.0, &selected, "New.conf", &[]).unwrap();
        let root = plan
            .documents
            .iter()
            .find(|doc| doc.fingerprint.path.ends_with("Root.conf"))
            .unwrap();
        for token in [
            "DOMAIN-SET,New.conf",
            "RULE-SET:New.conf",
            "policy-path=New.conf",
            "script-path=New.conf",
        ] {
            assert!(root.source.contains(token));
        }
        let nested = plan
            .documents
            .iter()
            .find(|doc| doc.fingerprint.path.ends_with("nested.rules"))
            .unwrap();
        assert_eq!(nested.source, "RULE-SET,New.conf,DIRECT # Old.conf\n");
    }

    #[test]
    fn yaml_profiles_rename_and_protect_what_they_refer_to() {
        let f = Fixture::new();
        let other = f.write("Other.conf", "[Rule]\nFINAL,DIRECT\n");
        let referenced = f.write("Referenced.conf", "[Rule]\nFINAL,DIRECT\n");
        let yaml = f.write(
            "Config.conf",
            "mixed-port: 7890\nrule-providers:\n  local: {type: file, behavior: classical, path: Referenced.conf}\nrules:\n  - RULE-SET,local,DIRECT\n",
        );
        let plan = plan_profile_rename(&f.0, &other, "Renamed.conf", &[]).unwrap();
        assert!(plan.documents.iter().all(|doc| doc.source == doc.original));
        let plan = plan_profile_rename(&f.0, &yaml, "Home.conf", &[]).unwrap();
        assert!(plan.destination.ends_with("Home.conf"));
        assert!(plan.documents.iter().all(|doc| doc.source == doc.original));
        let error = plan_profile_rename(&f.0, &referenced, "Moved.conf", &[])
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("YAML configuration"), "{error}");
    }

    #[test]
    fn renamed_references_keep_their_separators() {
        let destination = Path::new("New.conf");
        assert_eq!(
            renamed_reference("sub/Old.conf", destination).unwrap(),
            "sub/New.conf"
        );
        assert_eq!(
            renamed_reference("Old.conf", destination).unwrap(),
            "New.conf"
        );
    }

    #[test]
    fn map_local_paths_are_rewritten_but_absolute_import_remains_rejected() {
        let f = Fixture::new();
        // Quoted Map Local values treat a backslash as an escape.
        let quoted = |path: &Path| path.display().to_string().replace('\\', "\\\\");
        let selected = f.write("Old.conf", "[Rule]\nDOMAIN,example.test,DIRECT\n");
        let root = f.write(
            "Root.conf",
            &format!(
                "[Map Local]\n^https://example.test/file data=\"{}\"\n",
                quoted(&selected)
            ),
        );
        assert!(spike_core::runtime::profile_import::plan_profile_import(&root).is_err());
        let plan = plan_profile_rename(&f.0, &selected, "New", &[]).unwrap();
        let document = plan
            .documents
            .iter()
            .find(|doc| doc.fingerprint.path == root)
            .unwrap();
        assert!(
            document
                .source
                .contains(&format!("data=\"{}\"", quoted(&f.0.join("New.conf"))))
        );
    }

    #[test]
    fn migrates_current_module_argument_templates_without_flattening_them() {
        let f = Fixture::new();
        let selected = f.write("Old.conf", "[Rule]\nDOMAIN,example.test,DIRECT\n");
        f.write(
            "Rules.sgmodule",
            "#!arguments=path:Old.conf\n[Rule]\nRULE-SET,{{{path}}},DIRECT\n",
        );
        f.write("Root.conf", "[Module]\nRules = Rules.sgmodule\n");
        let plan = plan_profile_rename(&f.0, &selected, "New", &[]).unwrap();
        let module = plan
            .documents
            .iter()
            .find(|doc| doc.fingerprint.path.ends_with("Rules.sgmodule"))
            .unwrap();
        assert_eq!(
            module.source,
            "#!arguments=path:New.conf\n[Rule]\nRULE-SET,{{{path}}},DIRECT\n"
        );
        validate_profile_rename_plan(&plan, &[]).unwrap();
    }

    #[test]
    fn migrates_default_arguments_and_direct_references_without_flattening_templates() {
        let f = Fixture::new();
        let selected = f.write("Old.conf", "[Rule]\nDOMAIN,example.test,DIRECT\n");
        f.write(
            "Rules.sgmodule",
            "#!arguments=path=Old.conf\n[Rule]\nRULE-SET,%path%,DIRECT\n",
        );
        f.write(
            "Root.conf",
            "[Module]\nRules = Rules.sgmodule\n[Rule]\nRULE-SET,Old.conf,DIRECT\n",
        );
        let plan = plan_profile_rename(&f.0, &selected, "New", &[]).unwrap();
        let module = plan
            .documents
            .iter()
            .find(|doc| doc.fingerprint.path.ends_with("Rules.sgmodule"))
            .unwrap();
        assert_eq!(
            module.source,
            "#!arguments=path=New.conf\n[Rule]\nRULE-SET,%path%,DIRECT\n"
        );
        let root = plan
            .documents
            .iter()
            .find(|doc| doc.fingerprint.path.ends_with("Root.conf"))
            .unwrap();
        assert!(root.source.contains("RULE-SET,New.conf,DIRECT"));
        validate_profile_rename_plan(&plan, &[]).unwrap();
        assert!(selected.exists());
        assert!(!f.0.join("New.conf").exists());
    }

    #[test]
    fn unrelated_module_arguments_do_not_block_direct_reference_rename() {
        let f = Fixture::new();
        let selected = f.write("Old.conf", "[Rule]\nDOMAIN,example.test,DIRECT\n");
        f.write("Other.rules", "DOMAIN,other.example.test\n");
        f.write(
            "Rules.sgmodule",
            "#!arguments=path=Old.conf\n[Rule]\nRULE-SET,%path%,DIRECT\n",
        );
        let root = f.write("Root.conf", "[Module]\nRules = Rules.sgmodule, path=Other.rules\n[Rule]\nRULE-SET,Old.conf,DIRECT\n");
        let plan = plan_profile_rename(&f.0, &selected, "New", &[]).unwrap();
        let document = plan
            .documents
            .iter()
            .find(|doc| doc.fingerprint.path == root)
            .unwrap();
        assert_eq!(
            document.source,
            "[Module]\nRules = Rules.sgmodule, path=Other.rules\n[Rule]\nRULE-SET,New.conf,DIRECT\n"
        );
        assert!(
            plan.documents
                .iter()
                .filter(|doc| doc.fingerprint.path.ends_with("Rules.sgmodule"))
                .all(|doc| doc.source == doc.original)
        );
        validate_profile_rename_plan(&plan, &[]).unwrap();
        for document in &plan.documents {
            if document.source != document.original {
                std::fs::write(&document.fingerprint.path, &document.source).unwrap();
            }
        }
        std::fs::rename(&plan.path, &plan.destination).unwrap();
        let discovery =
            spike_core::runtime::profile_import::local_profile_dependencies(&root).unwrap();
        assert!(discovery.paths.contains(&plan.destination));
        assert!(discovery.paths.contains(&f.0.join("Other.rules")));
        assert!(!discovery.paths.contains(&selected));
    }

    #[test]
    fn generated_named_ruleset_tokens_are_not_physical_file_dependencies() {
        let f = Fixture::new();
        let selected = f.write("Old.conf", "[Rule]\nFINAL,DIRECT\n");
        f.write("Rules.sgmodule", "#!arguments=path=Old.conf\n[Ruleset OLD.CONF]\nDOMAIN,example.test\n[Rule]\nRULE-SET,%path%,DIRECT\n");
        let root = f.write("Root.conf", "[Module]\nRules = Rules.sgmodule\n[Map Local]\n^https://example.test/file data=Old.conf\n");
        let plan = plan_profile_rename(&f.0, &selected, "New", &[]).unwrap();
        let document = plan
            .documents
            .iter()
            .find(|doc| doc.fingerprint.path == root)
            .unwrap();
        assert!(document.source.contains("data=New.conf"));
    }

    #[test]
    fn migrates_explicit_override_and_self_references_generated_by_arguments() {
        let f = Fixture::new();
        let selected = f.write("Old.conf", "[Rule]\nDOMAIN,example.test,DIRECT\n");
        f.write("Other.rules", "DOMAIN,other.example.test\n");
        f.write(
            "Rules.sgmodule",
            "#!arguments=path=Other.rules\n[Rule]\nRULE-SET,%path%,DIRECT\n",
        );
        for name in ["Root.conf", "Old.conf"] {
            let root = f.write(name, "[Module]\nRules = Rules.sgmodule, path=Old.conf\n[Rule]\nDOMAIN,example.test,DIRECT\n");
            let plan = plan_profile_rename(&f.0, &selected, "New", &[]).unwrap();
            let document = plan
                .documents
                .iter()
                .find(|doc| doc.fingerprint.path == root)
                .unwrap();
            assert!(
                document
                    .source
                    .contains("Rules = Rules.sgmodule, path=New.conf")
            );
            let module = plan
                .documents
                .iter()
                .find(|doc| doc.fingerprint.path.ends_with("Rules.sgmodule"))
                .unwrap();
            assert_eq!(module.original, module.source);
            assert!(selected.exists());
            assert!(!f.0.join("New.conf").exists());
            if root != selected {
                std::fs::remove_file(root).unwrap();
            }
        }
    }

    #[test]
    fn refuses_argument_edits_that_change_unrelated_fields_or_chained_parameters() {
        let f = Fixture::new();
        let selected = f.write("Old.conf", "[Rule]\nDOMAIN,example.test,DIRECT\n");
        f.write(
            "Root.conf",
            "[Module]\nRules = Rules.sgmodule\n[Rule]\nFINAL,DIRECT\n",
        );
        for module in [
            "#!arguments=path=Old.conf\n[Rule]\nRULE-SET,%path%,DIRECT\nDOMAIN,%path%,REJECT\n",
            "#!arguments=a=Old&b=.conf\n[Rule]\nRULE-SET,%a%%b%,DIRECT\n",
            "#!arguments=a=%25b%25&b=Old.conf\n[Rule]\nRULE-SET,%a%,DIRECT\n",
        ] {
            f.write("Rules.sgmodule", module);
            assert!(plan_profile_rename(&f.0, &selected, "New", &[]).is_err());
            assert_eq!(
                std::fs::read_to_string(f.0.join("Rules.sgmodule")).unwrap(),
                module
            );
            assert!(selected.exists());
            assert!(!f.0.join("New.conf").exists());
        }
    }

    #[test]
    fn edits_encoded_last_defaults_and_suffix_templates_then_loads_moved_sources() {
        let f = Fixture::new();
        let selected = f.write("Old.conf", "[Rule]\nDOMAIN,example.test,DIRECT\n");
        f.write("Rules.sgmodule", "#!arguments=path=Unused\r\n#!arguments=%70ath=Old&other=keep%2Bvalue\r\n[Rule]\r\nRULE-SET,%path%.conf,DIRECT # retain\r\n");
        let root = f.write(
            "Root.conf",
            "[Module]\nRules = Rules.sgmodule\n[Rule]\nFINAL,DIRECT\n",
        );
        let plan = plan_profile_rename(&f.0, &selected, "New", &[]).unwrap();
        let module = plan
            .documents
            .iter()
            .find(|doc| doc.fingerprint.path.ends_with("Rules.sgmodule"))
            .unwrap();
        assert_eq!(
            module.source,
            "#!arguments=path=Unused\r\n#!arguments=%70ath=New&other=keep%2Bvalue\r\n[Rule]\r\nRULE-SET,%path%.conf,DIRECT # retain\r\n"
        );
        for document in &plan.documents {
            if document.source != document.original {
                std::fs::write(&document.fingerprint.path, &document.source).unwrap();
            }
        }
        std::fs::rename(&plan.path, &plan.destination).unwrap();
        let discovery =
            spike_core::runtime::profile_import::local_profile_dependencies(&root).unwrap();
        assert!(discovery.paths.contains(&plan.destination));
        assert!(!discovery.paths.contains(&selected));
    }

    #[test]
    fn consolidates_shared_defaults_even_when_another_root_shadows_them() {
        for order in [false, true] {
            let f = Fixture::new();
            let selected = f.write("Old.conf", "[Rule]\nFINAL,DIRECT\n");
            f.write("Other.conf", "[Rule]\nFINAL,DIRECT\n");
            let module = f.write(
                "Shared.sgmodule",
                "#!arguments=path=Old.conf\n[Script]\nMock = type=rule,script-path=%path%\n",
            );
            let default = if order { "A.conf" } else { "B.conf" };
            let shadow = if order { "B.conf" } else { "A.conf" };
            let default = f.write(
                default,
                "[Module]\nShared = Shared.sgmodule\n[Rule]\nFINAL,DIRECT\n",
            );
            let shadow = f.write(
                shadow,
                "[Module]\nShared = Shared.sgmodule, path=Other.conf\n[Rule]\nFINAL,DIRECT\n",
            );
            let plan = plan_profile_rename(&f.0, &selected, "New", &[]).unwrap();
            let document = plan
                .documents
                .iter()
                .find(|doc| doc.fingerprint.path == module)
                .unwrap();
            assert!(document.source.contains("#!arguments=path=New.conf"));
            assert!(plan.affected_profiles.contains(&default));
            assert!(plan.affected_profiles.contains(&shadow));
            let document = plan
                .documents
                .iter()
                .find(|doc| doc.fingerprint.path == shadow)
                .unwrap();
            assert_eq!(document.original, document.source);
            validate_profile_rename_plan(&plan, &[]).unwrap();
        }
    }

    #[test]
    fn merges_independent_shared_default_lines_and_verifies_every_instance() {
        let f = Fixture::new();
        let selected = f.write("Old.conf", "[Rule]\nFINAL,DIRECT\n");
        f.write("Other.conf", "[Rule]\nFINAL,DIRECT\n");
        let module = f.write("Shared.sgmodule", "#!arguments=first=Old.conf\r\n#!arguments=second=Old.conf\r\n[Script]\r\nOne = type=rule,script-path=%first%\r\nTwo = type=rule,script-path=%second%\r\n");
        let first = f.write(
            "A.conf",
            "[Module]\nShared = Shared.sgmodule, second=Other.conf\n[Rule]\nFINAL,DIRECT\n",
        );
        let second = f.write(
            "B.conf",
            "[Module]\nShared = Shared.sgmodule, first=Other.conf\n[Rule]\nFINAL,DIRECT\n",
        );
        let plan = plan_profile_rename(&f.0, &selected, "New", &[]).unwrap();
        let document = plan
            .documents
            .iter()
            .find(|doc| doc.fingerprint.path == module)
            .unwrap();
        assert_eq!(
            document.source,
            "#!arguments=first=New.conf\r\n#!arguments=second=New.conf\r\n[Script]\r\nOne = type=rule,script-path=%first%\r\nTwo = type=rule,script-path=%second%\r\n"
        );
        for document in &plan.documents {
            if document.source != document.original {
                std::fs::write(&document.fingerprint.path, &document.source).unwrap();
            }
        }
        std::fs::rename(&plan.path, &plan.destination).unwrap();
        for root in [first, second] {
            let dependencies =
                spike_core::runtime::profile_import::local_profile_dependencies(&root).unwrap();
            assert!(dependencies.paths.contains(&plan.destination));
            assert!(dependencies.paths.contains(&f.0.join("Other.conf")));
            assert!(!dependencies.paths.contains(&selected));
        }
    }

    #[test]
    fn merges_independent_defaults_on_one_line_without_reformatting() {
        let original =
            "#!arguments=first=Old.conf&f%69rst=Old.conf&second=Old.conf&note=keep+space\r\n";
        let current =
            profile::update_module_default_argument(original, "first", "New.conf").unwrap();
        let incoming =
            profile::update_module_default_argument(original, "second", "New.conf").unwrap();
        let expected =
            "#!arguments=first=Old.conf&f%69rst=New.conf&second=New.conf&note=keep+space\r\n";
        assert_eq!(
            merge_shared_source(original, &current, &incoming).unwrap(),
            expected
        );
        assert_eq!(
            merge_shared_source(original, &incoming, &current).unwrap(),
            expected
        );
        let conflicting =
            profile::update_module_default_argument(original, "first", "Other.conf").unwrap();
        assert!(merge_shared_source(original, &current, &conflicting).is_err());
        assert!(
            merge_shared_source(
                original,
                &current,
                &incoming.replace("keep+space", "keep%20space")
            )
            .is_err()
        );
        assert!(merge_shared_source(original, &current, &format!("{incoming}# extra\n")).is_err());
    }

    #[test]
    fn merges_shared_default_pairs_and_checks_expanded_roots() {
        let f = Fixture::new();
        let selected = f.write("Old.conf", "[Rule]\nFINAL,DIRECT\n");
        f.write("Other.conf", "[Rule]\nFINAL,DIRECT\n");
        let module = f.write("Shared.sgmodule", "#!arguments=first=Old.conf&second=Old.conf\r\n[Script]\r\nOne = type=rule,script-path=%first%\r\nTwo = type=rule,script-path=%second%\r\n");
        for (name, override_key) in [("A.conf", "second"), ("B.conf", "first")] {
            f.write(name, &format!("[Module]\nShared = Shared.sgmodule, {override_key}=Other.conf\n[Rule]\nFINAL,DIRECT\n"));
        }
        let plan = plan_profile_rename(&f.0, &selected, "New", &[]).unwrap();
        let document = plan
            .documents
            .iter()
            .find(|doc| doc.fingerprint.path == module)
            .unwrap();
        assert!(
            document
                .source
                .starts_with("#!arguments=first=New.conf&second=New.conf\r\n")
        );
        validate_profile_rename_plan(&plan, &[]).unwrap();
        for document in &plan.documents {
            if document.source != document.original {
                std::fs::write(&document.fingerprint.path, &document.source).unwrap();
            }
        }
        std::fs::rename(&plan.path, &plan.destination).unwrap();
        for name in ["A.conf", "B.conf"] {
            let dependencies =
                spike_core::runtime::profile_import::local_profile_dependencies(&f.0.join(name))
                    .unwrap();
            assert!(dependencies.paths.contains(&plan.destination));
            assert!(dependencies.paths.contains(&f.0.join("Other.conf")));
            assert!(!dependencies.paths.contains(&selected));
        }
    }

    #[test]
    fn shared_changes_cannot_rebind_named_rulesets_or_modify_managed_ancestors() {
        let f = Fixture::new();
        let selected = f.write("Old.conf", "[Rule]\nDOMAIN,example.test,DIRECT\n");
        let module = f.write(
            "Shared.sgmodule",
            "#!arguments=path=Old.conf\n[Rule]\nRULE-SET,%path%,DIRECT\n",
        );
        f.write(
            "A.conf",
            "[Module]\nShared = Shared.sgmodule\n[Rule]\nFINAL,DIRECT\n",
        );
        f.write("B.conf", "[Module]\nShared = Shared.sgmodule\n[Ruleset Old.conf]\nDOMAIN,other.example.test\n[Rule]\nFINAL,DIRECT\n");
        assert!(plan_profile_rename(&f.0, &selected, "New", &[]).is_err());
        f.write("Other.conf", "[Rule]\nDOMAIN,other.example.test,DIRECT\n");
        f.write("B.conf", "#!MANAGED-CONFIG https://config.example.test/profile?token=mock-secret\n[Module]\nShared = Shared.sgmodule, path=Other.conf\n[Rule]\nFINAL,DIRECT\n");
        let error = plan_profile_rename(&f.0, &selected, "New", &[])
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("managed"));
        assert!(!error.contains("mock-secret"));
        assert!(
            std::fs::read_to_string(module)
                .unwrap()
                .contains("path=Old.conf")
        );
        assert!(!f.0.join("New.conf").exists());
    }

    #[test]
    fn preserves_module_list_includes_while_editing_a_physical_declaration() {
        let f = Fixture::new();
        let selected = f.write("Old.conf", "[Rule]\nFINAL,DIRECT\n");
        f.write("Other.conf", "[Rule]\nFINAL,DIRECT\n");
        f.write(
            "Here.sgmodule",
            "#!arguments=path=Other.conf\n[Script]\nOne = type=rule,script-path=%path%\n",
        );
        f.write(
            "Extra.sgmodule",
            "[Script]\nTwo = type=rule,script-path=Other.conf\n",
        );
        f.write(
            "List.conf",
            "[Module]\nExtra = Extra.sgmodule\n[Rule]\nFINAL,DIRECT\n",
        );
        let root = f.write("Root.conf", "[Module]\n#!include List.conf\nHere = Here.sgmodule, path=Old.conf\n[Rule]\nFINAL,DIRECT\n");
        let plan = plan_profile_rename(&f.0, &selected, "New", &[]).unwrap();
        let document = plan
            .documents
            .iter()
            .find(|doc| doc.fingerprint.path == root)
            .unwrap();
        assert_eq!(
            document.source,
            "[Module]\n#!include List.conf\nHere = Here.sgmodule, path=New.conf\n[Rule]\nFINAL,DIRECT\n"
        );
        validate_profile_rename_plan(&plan, &[]).unwrap();
    }

    #[test]
    fn module_defined_ruleset_names_are_not_paths_even_when_matching_files_exist() {
        let f = Fixture::new();
        let selected = f.write("Old.conf", "[Rule]\nFINAL,DIRECT\n");
        f.write(
            "Named.sgmodule",
            "[Ruleset OLD.CONF]\nDOMAIN,example.test\n",
        );
        let root = f.write("Root.conf", "[Module]\nNamed = Named.sgmodule\n[Rule]\nRULE-SET,Old.conf,DIRECT\n[Host]\nRULE-SET:Old.conf = server:system\n");
        let plan = plan_profile_rename(&f.0, &selected, "New", &[]).unwrap();
        let document = plan
            .documents
            .iter()
            .find(|doc| doc.fingerprint.path == root)
            .unwrap();
        assert_eq!(document.original, document.source);
        assert!(!plan.affected_profiles.contains(&root));
        let discovery =
            spike_core::runtime::profile_import::local_profile_dependencies(&root).unwrap();
        assert!(!discovery.paths.contains(&selected));
        let imported = spike_core::runtime::profile_import::plan_profile_import(&root).unwrap();
        assert!(
            !imported
                .files
                .iter()
                .any(|file| file.relative_path == Path::new("Old.conf"))
        );
    }

    #[test]
    fn unresolved_remote_namespaces_are_rejected_without_fetching_or_exposing_urls() {
        let f = Fixture::new();
        let selected = f.write("Old.conf", "[Rule]\nFINAL,DIRECT\n");
        for source in [
            "[Module]\nRemote = https://config.example.test/module?token=mock-secret\n[Rule]\nRULE-SET,Old.conf,DIRECT\n",
            "[Rule]\n#!include https://config.example.test/section?token=mock-secret\nRULE-SET,Old.conf,DIRECT\n",
        ] {
            f.write("Root.conf", source);
            let error = plan_profile_rename(&f.0, &selected, "New", &[])
                .err()
                .unwrap()
                .to_string();
            assert!(error.contains("Remote"));
            assert!(!error.contains("mock-secret"));
            assert!(!error.contains("example.test"));
            assert!(selected.exists());
            assert!(!f.0.join("New.conf").exists());
        }
    }

    #[test]
    fn executing_owned_fixture_plan_keeps_expanded_include_configuration_valid() {
        let f = Fixture::new();
        let selected = f.write("Old.conf", "[Host]\nexample.test = 203.0.113.1\n");
        let root = f.write(
            "Root.conf",
            "[Host]\n#!include Old.conf\n[Rule]\nFINAL,DIRECT\n",
        );
        let before = profile::parse_file(&root, &profile::ParseOptions::default()).unwrap();
        let plan = plan_profile_rename(&f.0, &selected, "New", &[]).unwrap();
        validate_profile_rename_plan(&plan, &[]).unwrap();
        for document in &plan.documents {
            if document.original != document.source {
                std::fs::write(&document.fingerprint.path, &document.source).unwrap();
            }
        }
        std::fs::rename(&plan.path, &plan.destination).unwrap();
        let after = profile::parse_file(&root, &profile::ParseOptions::default()).unwrap();
        assert_eq!(before.sections.len(), after.sections.len());
        assert_eq!(
            before.sections[0].entries.len(),
            after.sections[0].entries.len()
        );
        assert!(profile::validate(&after, &profile::ValidateOptions::default()).ok());
    }

    #[test]
    fn checks_collisions_inventory_bindings_and_managed_ancestors() {
        let f = Fixture::new();
        let selected = f.write("Old.conf", "[Rule]\nFINAL,DIRECT\n");
        for name in [
            "", ".hidden", "../New", "a/b", "a:b", "a..b", " New ", "Old.conf",
        ] {
            assert!(
                plan_profile_rename(&f.0, &selected, name, &[]).is_err(),
                "{name}"
            );
        }
        let plan = plan_profile_rename(&f.0, &selected, "New", &[]).unwrap();
        assert!(validate_profile_rename_plan(&plan, std::slice::from_ref(&selected)).is_err());
        f.write("New.conf", "[Rule]\nFINAL,DIRECT\n");
        assert!(validate_profile_rename_plan(&plan, &[]).is_err());
        std::fs::remove_file(f.0.join("New.conf")).unwrap();
        f.write("Managed.conf", "#!MANAGED-CONFIG https://config.example.test/profile?token=mock-secret\n[Rule]\n#!include Old.conf\n");
        let error = plan_profile_rename(&f.0, &selected, "New", &[])
            .err()
            .unwrap()
            .to_string();
        assert!(error.to_ascii_lowercase().contains("managed"));
        assert!(!error.contains("mock-secret"));
    }

    #[test]
    fn handles_case_only_rename_and_protected_roots_outside_folder() {
        let f = Fixture::new();
        let selected = f.write("Old.conf", "[Rule]\nDOMAIN,example.test,DIRECT\n");
        let plan = plan_profile_rename(&f.0, &selected, "OLD.conf", &[]).unwrap();
        assert_eq!(plan.destination.file_name().unwrap(), "OLD.conf");
        let outside = Fixture::new();
        let root = outside.write(
            "Active.conf",
            &format!("[Rule]\nRULE-SET,{},DIRECT\n", selected.display()),
        );
        let plan =
            plan_profile_rename(&f.0, &selected, "New", std::slice::from_ref(&root)).unwrap();
        assert!(plan.affected_profiles.contains(&root));
        assert!(
            plan.documents
                .iter()
                .any(|doc| doc.fingerprint.path == root && doc.source.contains("New.conf"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_and_hardlink_destinations_and_source_replacement() {
        let f = Fixture::new();
        let selected = f.write("Old.conf", "[Rule]\nFINAL,DIRECT\n");
        std::os::unix::fs::symlink(&selected, f.0.join("New.conf")).unwrap();
        assert!(plan_profile_rename(&f.0, &selected, "New", &[]).is_err());
        std::fs::remove_file(f.0.join("New.conf")).unwrap();
        std::fs::hard_link(&selected, f.0.join("New.conf")).unwrap();
        assert!(plan_profile_rename(&f.0, &selected, "New", &[]).is_err());
        std::fs::remove_file(f.0.join("New.conf")).unwrap();
        let plan = plan_profile_rename(&f.0, &selected, "New", &[]).unwrap();
        std::fs::rename(&selected, f.0.join("Original.conf")).unwrap();
        f.write("Old.conf", "[Rule]\nFINAL,DIRECT\n");
        assert!(validate_profile_rename_plan(&plan, &[]).is_err());
    }
}
