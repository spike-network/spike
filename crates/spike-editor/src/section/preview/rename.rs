use super::core::*;
use crate::profile::ParseOptions;
use crate::runtime::provider::remote_cache;
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[derive(serde::Deserialize)]
pub struct CachedProfileRenameRequest {
    pub directory: PathBuf,
    pub path: PathBuf,
    pub name: String,
    pub protected_paths: Vec<PathBuf>,
    pub expected_bindings: Option<BTreeMap<PathBuf, String>>,
}

#[derive(serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CachedProfileRenamePlan {
    pub plan: crate::file::rename::ProfileRenamePlan,
    pub namespace_bindings: BTreeMap<PathBuf, String>,
    pub directory_identity: Option<[u64; 2]>,
    pub namespace_guards: BTreeMap<PathBuf, CachedRenameNamespaceGuard>,
}

#[derive(serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CachedRenameNamespaceGuard {
    pub binding: String,
    pub error_ids: BTreeSet<String>,
}

fn collect_rename_roots(
    directory: &Path,
    protected_paths: &[PathBuf],
    expected_bindings: Option<&BTreeMap<PathBuf, String>>,
) -> Result<BTreeSet<PathBuf>> {
    ensure!(
        protected_paths.len() <= 128,
        "Too many protected configuration paths"
    );
    let mut roots: BTreeSet<_> = crate::file::management::roots(directory)?
        .into_iter()
        .collect();
    for path in protected_paths {
        roots.insert(path.canonicalize()?);
    }
    if let Some(expected) = expected_bindings {
        ensure!(
            expected.keys().cloned().collect::<BTreeSet<_>>() == roots,
            "Cached rename roots changed; reopen the file action"
        );
    }
    Ok(roots)
}

/// Renames read every profile in the folder, YAML configurations included:
/// a YAML profile is never rewritten, but the files it names stay protected.
fn rename_options() -> ParseOptions {
    ParseOptions {
        yaml_config: true,
        ..ParseOptions::default()
    }
}

async fn load_rename_namespaces(
    roots: BTreeSet<PathBuf>,
    cache_root: &Path,
    installed_dir: Option<&Path>,
    expected_bindings: Option<&BTreeMap<PathBuf, String>>,
) -> Result<BTreeMap<PathBuf, CachedSources>> {
    let mut namespaces = BTreeMap::new();
    let mut total = 0usize;
    for root in roots {
        let cached = load_cached_sources_with(
            &root,
            cache_root,
            installed_dir,
            expected_bindings
                .and_then(|bindings| bindings.get(&root))
                .map(String::as_str),
            &rename_options(),
        )
        .await?;
        total = total
            .checked_add(serde_json::to_vec(&cached.loaded.profile)?.len())
            .and_then(|bytes| {
                cached
                    .loaded
                    .remote_documents
                    .values()
                    .try_fold(bytes, |total, document| {
                        total.checked_add(document.text.len())
                    })
            })
            .context("Cached rename namespace size overflow")?;
        ensure!(
            total <= 64 * 1024 * 1024,
            "Cached rename namespaces exceed the size limit"
        );
        namespaces.insert(root, cached);
    }
    Ok(namespaces)
}

/// Plan a file rename against every root's pinned namespace, without writes or fetches.
pub async fn plan_cached_profile_rename(
    cache_root: &Path,
    installed_dir: Option<&Path>,
    request: &CachedProfileRenameRequest,
) -> Result<CachedProfileRenamePlan> {
    let directory = request.directory.canonicalize()?;
    let directory_identity = spike_fs::identity::path_identity(&directory)?;
    let roots = collect_rename_roots(
        &directory,
        &request.protected_paths,
        request.expected_bindings.as_ref(),
    )?;
    let namespaces = load_rename_namespaces(
        roots,
        cache_root,
        installed_dir,
        request.expected_bindings.as_ref(),
    )
    .await?;
    let plan = crate::file::rename::plan_resolved_profile_rename(
        &directory, &request.path, &request.name, &request.protected_paths,
        |root| cached_rename_namespace(namespaces.get(root).context("Cached rename root is unavailable")?, cache_root, installed_dir),
    ).map_err(|_| anyhow::anyhow!("Rename is unavailable: check file references, source permissions, and module arguments; reload the sources"))?;
    let mut namespace_bindings = BTreeMap::new();
    let mut namespace_guards = BTreeMap::new();
    for (root, cached) in &namespaces {
        namespace_guards.insert(
            root.clone(),
            cached_rename_guard(cached, installed_dir, &plan, false)?,
        );
        load_cached_sources_with(
            root,
            cache_root,
            installed_dir,
            Some(&cached.binding),
            &rename_options(),
        )
        .await?;
        namespace_bindings.insert(root.clone(), cached.binding.clone());
    }
    ensure!(
        crate::file::management::roots(&directory)? == plan.profiles
            && spike_fs::identity::path_identity(&directory)? == directory_identity,
        "Cached rename roots changed; reopen the file action"
    );
    let result = CachedProfileRenamePlan {
        plan,
        namespace_bindings,
        directory_identity,
        namespace_guards,
    };
    ensure!(
        serde_json::to_vec(&result)?.len() <= 60 * 1024 * 1024,
        "Cached rename plan exceeds the size limit"
    );
    Ok(result)
}

pub async fn validate_cached_profile_rename_plan(
    cache_root: &Path,
    installed_dir: Option<&Path>,
    plan: &CachedProfileRenamePlan,
    protected_paths: &[PathBuf],
) -> Result<()> {
    let name = plan
        .plan
        .destination
        .file_name()
        .and_then(|name| name.to_str())
        .context("Invalid cached rename destination")?;
    let request = CachedProfileRenameRequest {
        directory: plan.plan.directory.clone(),
        path: plan.plan.path.clone(),
        name: name.into(),
        protected_paths: protected_paths.into(),
        expected_bindings: Some(plan.namespace_bindings.clone()),
    };
    let current = plan_cached_profile_rename(cache_root, installed_dir, &request).await?;
    ensure!(
        current == *plan,
        "Cached rename sources or bindings changed; reopen the file action"
    );
    Ok(())
}

pub(super) fn rename_path(path: &Path, plan: &crate::file::rename::ProfileRenamePlan) -> PathBuf {
    if path == plan.path {
        plan.destination.clone()
    } else {
        path.to_path_buf()
    }
}

fn cached_rename_guard(
    cached: &CachedSources,
    installed_dir: Option<&Path>,
    plan: &crate::file::rename::ProfileRenamePlan,
    moved: bool,
) -> Result<CachedRenameNamespaceGuard> {
    let changed: BTreeSet<_> = plan
        .documents
        .iter()
        .filter(|document| {
            document.original != document.source || document.fingerprint.path == plan.path
        })
        .map(|document| document.fingerprint.path.clone())
        .collect();
    let normalize = |path: &Path| {
        if moved && path == plan.destination {
            plan.path.clone()
        } else {
            path.to_path_buf()
        }
    };
    let inputs = input_fingerprints(
        &cached.loaded.profile,
        &cached.root,
        &cached.lease.root,
        installed_dir,
    )?;
    let mut guarded = BTreeMap::new();
    for (origin, fingerprint) in inputs {
        let local = !remote_cache::looks_like_url(&origin.to_string_lossy())
            && !origin.to_string_lossy().starts_with("ruleset:");
        let origin = if local {
            origin.canonicalize()?
        } else {
            origin
        };
        let origin = normalize(&origin);
        ensure!(
            guarded
                .insert(
                    origin.clone(),
                    (!changed.contains(&origin)).then_some(fingerprint)
                )
                .is_none(),
            "Cached rename input paths overlap"
        );
    }
    let mut digest = Sha256::new();
    digest.update(b"cached-file-rename-v1");
    digest.update(normalize(&cached.root).as_os_str().as_encoded_bytes());
    digest.update(cached.environment_binding().as_bytes());
    digest.update(serde_json::to_vec(plan)?);
    digest.update(serde_json::to_vec(&guarded)?);
    let error_ids = document_errors(&cached.loaded.profile)
        .into_iter()
        .map(|error| {
            // Error messages may contain file paths. Compare both sides using the
            // destination spelling, while retaining every other diagnostic detail.
            let error = if moved {
                error
            } else {
                error.replace(
                    plan.path.to_string_lossy().as_ref(),
                    plan.destination.to_string_lossy().as_ref(),
                )
            };
            hex::encode(Sha256::digest(error.as_bytes()))
        })
        .collect();
    Ok(CachedRenameNamespaceGuard {
        binding: hex::encode(digest.finalize()),
        error_ids,
    })
}

fn verify_renamed_files(
    envelope: &CachedProfileRenamePlan,
    identities: &BTreeMap<PathBuf, Option<[u64; 2]>>,
) -> Result<()> {
    let plan = &envelope.plan;
    let metadata = std::fs::symlink_metadata(&plan.directory)?;
    ensure!(
        metadata.is_dir()
            && plan.directory.canonicalize()? == plan.directory
            && spike_fs::identity::path_identity(&plan.directory)? == envelope.directory_identity,
        "Configuration directory changed"
    );
    let mut expected_roots: Vec<_> = plan
        .profiles
        .iter()
        .map(|path| rename_path(path, plan))
        .collect();
    expected_roots.sort();
    ensure!(
        crate::file::management::roots(&plan.directory)? == expected_roots,
        "Configuration roots changed"
    );
    ensure!(
        plan.destination.canonicalize()? == plan.destination,
        "Rename destination changed"
    );
    // A case-only rename can still resolve through the old spelling on
    // a case-insensitive volume; the directory listing above is exact.
    match std::fs::symlink_metadata(&plan.path) {
        Ok(_) => ensure!(
            plan.path.canonicalize()? == plan.destination
                && plan
                    .path
                    .file_name()
                    .zip(plan.destination.file_name())
                    .is_some_and(|(old, new)| old
                        .to_string_lossy()
                        .eq_ignore_ascii_case(&new.to_string_lossy())),
            "Original rename path still exists"
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    for document in &plan.documents {
        let path = rename_path(&document.fingerprint.path, plan);
        ensure!(
            std::fs::symlink_metadata(&path)?.is_file() && path.canonicalize()? == path,
            "Rename sources must be regular files"
        );
        let current =
            crate::file::management::fingerprint(&path, Some(document.source.as_bytes()))?;
        ensure!(
            identities.get(&path) == Some(&current.identity)
                && (document.original != document.source
                    || current.identity == document.fingerprint.identity),
            "Rename source identity changed"
        );
    }
    Ok(())
}

async fn verify_renamed_namespaces(
    cache_root: &Path,
    installed_dir: Option<&Path>,
    envelope: &CachedProfileRenamePlan,
) -> Result<()> {
    let plan = &envelope.plan;
    ensure!(
        envelope
            .namespace_guards
            .keys()
            .eq(envelope.namespace_bindings.keys()),
        "Cached rename guard roots changed"
    );
    let expected_roots: BTreeSet<_> = plan
        .profiles
        .iter()
        .chain(&plan.protected_paths)
        .cloned()
        .collect();
    ensure!(
        envelope
            .namespace_guards
            .keys()
            .cloned()
            .collect::<BTreeSet<_>>()
            == expected_roots,
        "Cached rename guard roots changed"
    );
    let mut bindings = BTreeMap::new();
    for (original, previous) in &envelope.namespace_guards {
        let root = rename_path(original, plan);
        let cached =
            load_cached_sources_with(&root, cache_root, installed_dir, None, &rename_options())
                .await?;
        let current = cached_rename_guard(&cached, installed_dir, plan, true)?;
        ensure!(
            current.binding == previous.binding,
            "Cached rename dependencies changed"
        );
        ensure!(
            current.error_ids.is_subset(&previous.error_ids),
            "Cached rename introduces invalid declarations or references"
        );
        bindings.insert(root, cached.binding);
    }
    for (root, binding) in bindings {
        load_cached_sources_with(
            &root,
            cache_root,
            installed_dir,
            Some(&binding),
            &rename_options(),
        )
        .await?;
    }
    Ok(())
}

/// Verify a native rename before publishing runtime or startup bindings.
/// Identities for replaced documents are supplied by the native transaction;
/// unchanged documents must retain the identities bound in the original plan.
pub async fn validate_cached_profile_rename_result(
    cache_root: &Path,
    installed_dir: Option<&Path>,
    envelope: &CachedProfileRenamePlan,
    identities: &BTreeMap<PathBuf, Option<[u64; 2]>>,
) -> Result<()> {
    let checked = async {
        let plan = &envelope.plan;
        let expected_documents: BTreeSet<_> = plan
            .documents
            .iter()
            .map(|document| rename_path(&document.fingerprint.path, plan))
            .collect();
        ensure!(
            identities.keys().cloned().collect::<BTreeSet<_>>() == expected_documents,
            "Native rename identities do not cover the planned sources"
        );
        verify_renamed_files(envelope, identities)?;
        verify_renamed_namespaces(cache_root, installed_dir, envelope).await?;
        verify_renamed_files(envelope, identities)?;
        Ok(())
    }
    .await;
    checked.map_err(|_: anyhow::Error| anyhow::anyhow!("Renamed configuration or cached dependencies changed; restore the files and reopen the file action"))
}

fn snapshot_rename_sources(
    cached: &CachedSources,
    local: &crate::profile::Profile,
    module_sources: &[crate::profile::ModuleResolvedDeclaration],
) -> Result<BTreeMap<PathBuf, Vec<u8>>> {
    let mut paths = BTreeSet::from([cached.root.clone()]);
    paths.extend(
        local
            .expanded_includes
            .iter()
            .filter(|path| !remote_cache::looks_like_url(&path.to_string_lossy()))
            .cloned(),
    );
    paths.extend(
        module_sources
            .iter()
            .map(|declaration| declaration.source.path.clone()),
    );
    ensure!(
        paths.len() <= 128,
        "Cached rename sources exceed the file limit"
    );
    let mut snapshots = BTreeMap::new();
    let mut total = 0usize;
    for path in paths {
        let bytes = spike_profile_files::read::read_file(&path)?;
        total = total
            .checked_add(bytes.len())
            .context("Cached rename source size overflow")?;
        ensure!(
            total <= 32 * 1024 * 1024,
            "Cached rename sources exceed the size limit"
        );
        snapshots.insert(path, bytes);
    }
    Ok(snapshots)
}

fn cached_rename_namespace(
    cached: &CachedSources,
    cache_root: &Path,
    installed_dir: Option<&Path>,
) -> Result<crate::file::rename::ResolvedRenameNamespace> {
    let options = rename_options();
    let (parsed, instance_arguments, source_arguments, module_sources) =
        prepare_cached_editor_modules_with(&cached.root, installed_dir, &options)?.into_parts();
    let local = crate::profile::apply_profile_modules_with_source_arguments(
        parsed,
        &cached.root,
        &options,
        installed_dir,
        &instance_arguments,
        &source_arguments,
    )?;
    let snapshots = snapshot_rename_sources(cached, &local, &module_sources)?;
    let discovery = spike_core::runtime::profile_import::resolved_local_profile_dependencies(
        &cached.root,
        &cached.loaded.profile,
        &local,
        snapshots,
    )?;
    let protected: Vec<_> = [
        Some(cache_root),
        Some(cached.lease.root.as_path()),
        installed_dir,
    ]
    .into_iter()
    .flatten()
    .filter_map(|path| path.canonicalize().ok())
    .collect();
    let readonly_paths = discovery
        .documents
        .keys()
        .filter(|path| {
            path.canonicalize().is_ok_and(|path| {
                protected
                    .iter()
                    .any(|directory| path.starts_with(directory))
            })
        })
        .cloned()
        .collect();
    let readonly_documents = cached
        .loaded
        .remote_documents
        .iter()
        .map(|(url, document)| (PathBuf::from(url), document.text.to_string()))
        .collect();
    Ok(crate::file::rename::ResolvedRenameNamespace {
        discovery,
        profile: cached.loaded.profile.clone(),
        module_sources,
        readonly_paths,
        readonly_documents,
    })
}
