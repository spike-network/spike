use crate::profile::{self, LinkedProfileSection, ParseOptions, PolicyFileEdit, Profile};
use crate::runtime::provider::{remote_cache, remote_include};
use crate::section::preview;
use anyhow::{Result, anyhow, ensure};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

pub(super) fn include_conditions_digest(profile: &Profile) -> Result<String> {
    let conditions: Vec<_> = profile
        .include_requirements
        .iter()
        .map(|scope| {
            (
                &scope.requirement,
                &scope.section,
                &scope.section_arg,
                scope.parent,
                scope.entries.len(),
            )
        })
        .collect();
    Ok(hex::encode(Sha256::digest(serde_json::to_vec(
        &conditions,
    )?)))
}

pub(super) fn restore_section_graph_diagnostic_origins(
    candidate: &mut Profile,
    sources: &[PolicyFileEdit],
    graph: &profile::LinkedSectionGraphPlan,
) -> Result<()> {
    let options = ParseOptions {
        expand_includes: false,
        keep_comments: true,
        ..Default::default()
    };
    let mut origins = BTreeMap::new();
    for document in &graph.new_documents {
        let origin = if remote_cache::looks_like_url(&document.origin.to_string_lossy()) {
            PathBuf::from(remote_cache::display_remote_resource(
                &document.origin.to_string_lossy(),
            ))
        } else {
            document.origin.clone()
        };
        let before = sources
            .iter()
            .find(|source| source.path == document.origin)
            .ok_or_else(|| anyhow!("Section graph diagnostic origin is unavailable"))?;
        let original = profile::parse_str(&before.original, &options)?;
        let copied = profile::parse_str(&document.source, &options)?;
        let blocks: Vec<_> = original
            .sections
            .iter()
            .filter(|block| {
                copied
                    .sections
                    .iter()
                    .any(|copy| copy.name == block.name && copy.arg == block.arg)
            })
            .collect();
        ensure!(
            blocks.len() == copied.sections.len(),
            "Section graph diagnostic blocks changed"
        );
        for (before, after) in blocks.iter().zip(&copied.sections) {
            ensure!(
                before.entries.len() == after.entries.len(),
                "Section graph diagnostic rows changed"
            );
            origins.insert(
                (document.path.clone(), after.line),
                (origin.clone(), before.line),
            );
            for (before, after) in before.entries.iter().zip(&after.entries) {
                origins.insert(
                    (document.path.clone(), after.line()),
                    (origin.clone(), before.line()),
                );
            }
        }
    }
    for block in &mut candidate.sections {
        remap_graph_location(&mut block.file, &mut block.line, &origins);
        for entry in &mut block.entries {
            let (file, line) = match entry {
                profile::Entry::Named { file, line, .. }
                | profile::Entry::List { file, line, .. }
                | profile::Entry::KeyValue { file, line, .. }
                | profile::Entry::Include { file, line, .. }
                | profile::Entry::Comment { file, line, .. } => (file, line),
            };
            remap_graph_location(file, line, &origins);
        }
    }
    Ok(())
}

pub(super) fn remap_graph_location(
    file: &mut Option<PathBuf>,
    line: &mut usize,
    origins: &BTreeMap<(PathBuf, usize), (PathBuf, usize)>,
) {
    if let Some(path) = file.as_ref()
        && let Some((original, original_line)) = origins.get(&(path.clone(), *line))
    {
        *file = Some(original.clone());
        *line = *original_line;
    }
}

pub(super) fn verify_cache_dependency_successor(
    dependencies: &BTreeMap<PathBuf, Option<String>>,
    previous: &Path,
    current: &Path,
) -> Result<()> {
    if current == previous {
        return Ok(());
    }
    let mut total = 0usize;
    for path in dependencies.keys() {
        let Ok(relative) = path.strip_prefix(previous) else {
            continue;
        };
        let previous = spike_profile_files::read::read_rule_resource_file(path)?;
        let successor =
            spike_profile_files::read::read_rule_resource_file(&current.join(relative))?;
        total = total
            .saturating_add(previous.len())
            .saturating_add(successor.len());
        ensure!(
            total <= 2 * profile::DEFAULT_MAX_TOTAL_RULESET_SOURCE_BYTES,
            "Unlink cache sources exceed the size limit"
        );
        ensure!(
            previous == successor,
            "Cached source contents changed during runtime reload"
        );
    }
    Ok(())
}

pub(super) fn dependency_path(path: &Path, generation: &Path) -> PathBuf {
    let value = path.to_string_lossy();
    if let Some(url) = value.strip_prefix("ruleset:") {
        remote_cache::cache_file(generation, "ruleset", url)
    } else if remote_cache::looks_like_url(&value) {
        remote_cache::cache_file(generation, "include", &value)
    } else {
        path.into()
    }
}

pub(super) fn dependency_fingerprints(
    paths: &BTreeSet<PathBuf>,
) -> Result<BTreeMap<PathBuf, Option<String>>> {
    ensure!(
        paths.len() <= 1024,
        "Unlink dependencies exceed the source limit"
    );
    let mut total = 0usize;
    paths
        .iter()
        .map(|path| {
            let value = match std::fs::symlink_metadata(path) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => return Err(error.into()),
                Ok(_) => {
                    let bytes = spike_profile_files::read::read_rule_resource_file(path)?;
                    total = total.saturating_add(bytes.len());
                    ensure!(
                        total <= profile::DEFAULT_MAX_TOTAL_RULESET_SOURCE_BYTES,
                        "Unlink dependencies exceed the size limit"
                    );
                    Some(preview::fingerprint_bytes(path, &bytes)?)
                }
            };
            Ok((path.clone(), value))
        })
        .collect()
}

pub(super) fn parse_snapshot(
    root: &Path,
    documents: &[PolicyFileEdit],
    source: &str,
    comments: bool,
) -> Result<Profile> {
    let mut local = HashMap::new();
    let mut remote = HashMap::new();
    for document in documents {
        if remote_cache::looks_like_url(&document.path.to_string_lossy()) {
            remote.insert(
                document.path.to_string_lossy().into_owned(),
                profile::RemoteIncludeDocument {
                    source: document.path.clone(),
                    text: document.original.clone(),
                },
            );
        } else {
            let text = if document.path == root {
                source
            } else {
                &document.original
            };
            let previous = local.insert(document.path.canonicalize()?, text.to_string());
            ensure!(
                previous.is_none_or(|previous| previous == text),
                "Unlink source aliases have inconsistent contents"
            );
        }
    }
    profile::parse_file_with_bound_sources(
        root,
        &ParseOptions {
            keep_comments: comments,
            ..Default::default()
        },
        local,
        remote,
    )
    .map_err(|_| anyhow!("Bound unlink source graph is invalid"))
}

pub(super) fn candidate_profile(
    root: &Path,
    documents: &[PolicyFileEdit],
    source: &str,
    installed: Option<&Path>,
) -> Result<Profile> {
    let parsed = parse_snapshot(root, documents, source, false)?;
    remote_include::apply_loaded_modules(parsed, root, &ParseOptions::default(), installed, None)
        .map_err(|_| anyhow!("Unlink module namespace is unavailable"))
}

pub(super) fn validate_unlink_root(
    root: &Path,
    cache_dir: &Path,
    generation: &Path,
    installed_dir: Option<&Path>,
) -> Result<()> {
    ensure!(
        std::fs::symlink_metadata(root)?.is_file(),
        "Unlinking requires a regular local configuration"
    );
    for protected in [Some(cache_dir), Some(generation), installed_dir]
        .into_iter()
        .flatten()
    {
        if let Ok(protected) = protected.canonicalize() {
            ensure!(
                !root.starts_with(protected),
                "Cached and installed source documents cannot be unlinked in place"
            );
        }
    }
    Ok(())
}

pub(super) fn build_source(
    original: &Profile,
    documents: &[PolicyFileEdit],
    section: &LinkedProfileSection,
    root: &Path,
    source: &str,
) -> Result<String> {
    let fragment = crate::unlink::materialize::materialize_unlinked_section(
        original, documents, section, root,
    )?;
    profile::unlink_materialized_profile_section(source, section, &fragment)
        .map_err(anyhow::Error::msg)
}

pub(super) fn check_document_errors(original: &Profile, candidate: &Profile) -> Result<()> {
    let original = preview::document_errors(original);
    ensure!(
        preview::document_errors(candidate)
            .iter()
            .all(|error| original.contains(error)),
        "Unlinking introduced invalid configuration declarations"
    );
    Ok(())
}

pub(super) fn profile_digest(profile: &Profile) -> Result<String> {
    fn strip_origins(value: &mut serde_json::Value) {
        match value {
            serde_json::Value::Object(fields) => {
                fields.remove("file");
                fields.remove("line");
                for value in fields.values_mut() {
                    strip_origins(value);
                }
            }
            serde_json::Value::Array(values) => {
                for value in values {
                    strip_origins(value);
                }
            }
            _ => {}
        }
    }
    let mut value = serde_json::to_value(profile)?;
    strip_origins(&mut value);
    Ok(hex::encode(Sha256::digest(serde_json::to_vec(&value)?)))
}

pub(super) fn rule_digest(
    profile: &Profile,
    root: &Path,
    options: &mut profile::ExpandOptions,
    paths: &mut BTreeSet<PathBuf>,
) -> Result<String> {
    let expansion_options = options.clone();
    let mut digest = Sha256::new();
    let mut bytes = 0usize;
    for report in preview::resource_expansions(profile, root, &expansion_options) {
        ensure!(
            !report
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.severity == profile::Severity::Error)
                && report
                    .remote_refs
                    .iter()
                    .all(|url| options.remote_texts.contains_key(url)),
            "Unlink rule resources are unavailable or invalid"
        );
        digest.update(report.rules.len().to_le_bytes());
        paths.extend(report.loaded_files);
        for (path, text) in report.loaded_local_texts {
            let actual = spike_profile_files::read::read_rule_resource_file(&path)?;
            ensure!(
                actual == text.as_bytes(),
                "Local rule resource changed during unlinking"
            );
            let previous = options.local_texts.insert(path, text.to_string());
            ensure!(
                previous.is_none_or(|previous| previous == text.as_ref()),
                "Local rule resource changed during unlinking"
            );
        }
        for entry in report.rules {
            let rule = entry.rule;
            let value = serde_json::to_vec(&(
                rule.rtype,
                rule.value,
                rule.policy,
                rule.flags,
                rule.params,
            ))?;
            bytes = bytes.saturating_add(value.len());
            ensure!(
                bytes <= profile::DEFAULT_MAX_EXPANDED_RULE_BYTES,
                "Unlink expanded rules exceed the size limit"
            );
            digest.update(value.len().to_le_bytes());
            digest.update(value);
        }
    }
    Ok(hex::encode(digest.finalize()))
}
