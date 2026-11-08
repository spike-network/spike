//! Local DOMAIN-SET resource plans bound to physical declarations and source snapshots.

use crate::profile::{self, PolicyFileEdit};
use anyhow::{Result, anyhow, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::PathBuf;

pub(crate) struct BoundResourceNamespace {
    pub profile: profile::Profile,
    pub remote_includes: std::collections::HashMap<String, profile::RemoteIncludeDocument>,
    pub documents: Vec<PolicyFileEdit>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DomainSetReadRequest {
    pub path: PathBuf,
    pub source_path: PathBuf,
    pub section: String,
    pub arg: Option<String>,
    pub line: usize,
    pub expected_raw_line: String,
    pub installed_dir: Option<PathBuf>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DomainSetEditRequest {
    pub declaration: DomainSetReadRequest,
    pub expected_resource_path: PathBuf,
    pub expected_binding: String,
    pub content: String,
}

#[derive(Serialize)]
pub struct RuleResourceDocument {
    pub path: PathBuf,
    pub content: String,
    pub binding: String,
    pub read_only: bool,
    pub entries: Vec<profile::DomainSetEntry>,
    pub resource_type: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ruleset_name: Option<String>,
}

pub type DomainSetDocument = RuleResourceDocument;
pub type RuleResourceReadRequest = DomainSetReadRequest;
pub type RuleResourceEditRequest = DomainSetEditRequest;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RuleResourceSelection {
    pub expected_path: PathBuf,
    pub expected_binding: String,
    pub line: usize,
    pub expected_raw_line: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_path: Option<PathBuf>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NestedRuleResourceReadRequest {
    pub declaration: DomainSetReadRequest,
    pub selections: Vec<RuleResourceSelection>,
    #[serde(default)]
    pub refresh: bool,
}

#[derive(Serialize)]
pub struct NestedRuleResourceDocument {
    pub document: RuleResourceDocument,
    pub selections: Vec<RuleResourceSelection>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NestedRuleResourceEditRequest {
    pub navigation: NestedRuleResourceReadRequest,
    pub expected_resource_path: PathBuf,
    pub expected_binding: String,
    pub content: String,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleResourceSourceRequest {
    pub declaration: DomainSetReadRequest,
    #[serde(default)]
    pub selections: Vec<RuleResourceSelection>,
    pub expected_resource_path: PathBuf,
    pub expected_binding: String,
    pub source_path: Option<PathBuf>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleResourceSourceEditRequest {
    pub resource: RuleResourceSourceRequest,
    pub expected_source_binding: String,
    pub content: String,
}

#[derive(Serialize)]
pub struct RuleResourceSources {
    pub document: RuleResourceDocument,
    pub sources: Vec<profile::ProfileSectionPhysicalSource>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RuleResourceViewRequest {
    pub section: String,
    pub arg: Option<String>,
    pub source_id: Option<String>,
    pub source_path: Option<PathBuf>,
    pub line: usize,
    pub expected_raw_line: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub selections: Vec<RuleResourceSelection>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalRuleResourceSnapshotRequest {
    pub navigation: NestedRuleResourceReadRequest,
    #[serde(default)]
    pub selections: Vec<RuleResourceSelection>,
}

impl std::fmt::Debug for LocalRuleResourceSnapshotRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("LocalRuleResourceSnapshotRequest")
            .finish_non_exhaustive()
    }
}

#[derive(Serialize)]
pub struct LocalRuleResourceSnapshotDocument {
    pub document: RuleResourceDocument,
    pub binding: String,
    pub local_selections: Vec<RuleResourceSelection>,
}

pub(crate) fn retain_remote_rule_documents(
    documents: std::collections::HashMap<String, String>,
) -> Option<std::collections::HashMap<String, String>> {
    let total = documents.values().try_fold(0usize, |total, text| {
        if text.len() > profile::DEFAULT_MAX_RULESET_SOURCE_BYTES {
            return None;
        }
        total
            .checked_add(text.len())
            .filter(|total| *total <= profile::DEFAULT_MAX_TOTAL_RULESET_SOURCE_BYTES)
    });
    total.map(|_| documents)
}

/// Follow only the bound namespace and owned remote documents. Local files are
/// deliberately excluded from snapshot navigation.
pub(crate) async fn read_snapshot_rule_resource<F, Fut>(
    profile: &profile::Profile,
    request: &RuleResourceViewRequest,
    remote: F,
) -> Result<RuleResourceDocument>
where
    F: FnMut(String) -> Fut,
    Fut: std::future::Future<Output = Result<String>>,
{
    ensure!(
        request.selections.len() <= 16,
        "rule resource navigation requires between 1 and 16 selections"
    );
    let mut root = request.clone();
    root.selections.clear();
    let reference = rule_resource_view_reference(profile, &root)?;
    follow_snapshot_rule_resource(profile, request, reference, None, remote).await
}

pub(crate) async fn follow_snapshot_rule_resource<F, Fut>(
    profile: &profile::Profile,
    request: &RuleResourceViewRequest,
    reference: (&'static str, String),
    initial_binding: Option<&str>,
    mut remote: F,
) -> Result<RuleResourceDocument>
where
    F: FnMut(String) -> Fut,
    Fut: std::future::Future<Output = Result<String>>,
{
    ensure!(
        request.selections.len() <= 16,
        "rule resource navigation requires between 1 and 16 selections"
    );
    let mut root = request.clone();
    root.selections.clear();
    let (mut kind, mut value) = reference;
    let mut visited = std::collections::BTreeSet::new();
    let mut parent_binding = None::<String>;
    let mut total = 0usize;
    for index in 0..=request.selections.len() {
        let mut document = if let Some(content) = builtin_resource_content(&value) {
            read_only_rule_resource_document(&root, "RULE-SET", &value, content)?
        } else if let Some(document) = read_only_named_resource_document(profile, &root, &value)? {
            document
        } else {
            ensure!(
                crate::runtime::provider::remote_cache::looks_like_url(&value),
                "Local rule resources require a physical source selection"
            );
            let content = remote(value.clone()).await?;
            read_only_rule_resource_document(&root, kind, &value, content)?
        };
        total = total
            .checked_add(document.content.len())
            .ok_or_else(|| anyhow!("rule resource exceeds the size limit"))?;
        ensure!(
            total <= profile::DEFAULT_MAX_TOTAL_RULESET_SOURCE_BYTES,
            "rule resource exceeds the size limit"
        );
        if index == 0
            && let Some(binding) = initial_binding
        {
            let mut digest = Sha256::new();
            digest.update(binding.as_bytes());
            digest.update(document.binding.as_bytes());
            document.binding = hex::encode(digest.finalize());
        }
        if let Some(parent) = &parent_binding {
            let mut digest = Sha256::new();
            digest.update(parent.as_bytes());
            digest.update(serde_json::to_vec(&request.selections[index - 1])?);
            digest.update(document.binding.as_bytes());
            document.binding = hex::encode(digest.finalize());
        }
        ensure!(
            visited.insert((document.path.clone(), document.ruleset_name.clone())),
            "cyclic rule resource navigation"
        );
        let Some(selection) = request.selections.get(index) else {
            return Ok(document);
        };
        ensure!(
            selection.source_path.is_none(),
            "Local rule resources require a physical source selection"
        );
        ensure!(
            document.path == selection.expected_path
                && document.binding == selection.expected_binding,
            "parent rule resource changed; reopen the editor"
        );
        ensure!(
            document.resource_type == "RULE-SET"
                && !document.path.to_string_lossy().starts_with("builtin:"),
            "selected resource has no nested rule declarations"
        );
        let entries = if document.ruleset_name.is_some() {
            document.entries
        } else {
            resource_entries(&document.content, "RULE-SET")?
        };
        let entry = entries
            .iter()
            .find(|entry| entry.line == selection.line)
            .ok_or_else(|| anyhow!("nested rule resource declaration moved or was removed"))?;
        ensure!(
            entry.raw_line == selection.expected_raw_line,
            "nested rule resource declaration changed; reopen the editor"
        );
        let definition = entry
            .definition
            .as_ref()
            .ok_or_else(|| anyhow!("invalid nested rule resource declaration"))?;
        kind = match definition.rule_type.as_str() {
            "RULE-SET" => "RULE-SET",
            "DOMAIN-SET" => "DOMAIN-SET",
            _ => {
                return Err(anyhow!(
                    "selected declaration does not reference a rule resource"
                ));
            }
        };
        value = definition
            .value
            .clone()
            .ok_or_else(|| anyhow!("rule resource path is missing"))?;
        parent_binding = Some(document.binding);
    }
    unreachable!("bounded navigation always returns its final document")
}

pub(crate) fn rule_resource_view_reference(
    profile: &profile::Profile,
    request: &RuleResourceViewRequest,
) -> Result<(&'static str, String)> {
    ensure!(
        matches!(request.section.as_str(), "Rule" | "Ruleset" | "Host"),
        "rule resource declaration must be in Rule, Ruleset, or Host"
    );
    let origin = if let Some(id) = &request.source_id {
        profile
            .sections_named(&request.section)
            .filter(|section| section.arg == request.arg)
            .flat_map(|section| section.entries.iter().filter_map(|entry| entry.file()))
            .find(|path| {
                let origin = path.to_string_lossy();
                crate::runtime::provider::remote_cache::looks_like_url(&origin)
                    && hex::encode(Sha256::digest(origin.as_bytes())) == *id
            })
            .cloned()
            .ok_or_else(|| anyhow!("Remote source document is unavailable; reload the sources"))?
            .into()
    } else {
        None
    };
    let source = if let Some(path) = &request.source_path {
        ensure!(
            request.source_id.is_none(),
            "invalid rule resource declaration"
        );
        let path = path.canonicalize()?;
        let root = profile
            .path
            .as_deref()
            .and_then(|root| root.canonicalize().ok());
        ensure!(
            root.as_ref() == Some(&path)
                || profile
                    .sections_named(&request.section)
                    .filter(|section| section.arg == request.arg)
                    .flat_map(|section| section.entries.iter().filter_map(|entry| entry.file()))
                    .any(|source| source.canonicalize().is_ok_and(|source| source == path)),
            "rule resource declaration is not part of this profile"
        );
        read_text(&path)?
    } else {
        profile::profile_section_view_source(
            profile,
            &request.section,
            request.arg.as_deref(),
            origin.as_deref(),
        )
        .map_err(anyhow::Error::msg)?
    };
    let (raw, resource_type, value) = if request.section == "Host" {
        let entry = profile::host_profile_entries(&source)
            .map_err(anyhow::Error::msg)?
            .into_iter()
            .find(|entry| entry.line == request.line)
            .ok_or_else(|| anyhow!("rule resource declaration moved or was removed"))?;
        let (kind, value) = profile::host_set_reference(&entry.definition.name)
            .ok_or_else(|| anyhow!("selected declaration does not reference a rule resource"))?;
        (entry.raw_line, kind.to_owned(), value.to_owned())
    } else if request.section == "Ruleset" {
        let entry = profile::ruleset_profile_entries(
            &source,
            request
                .arg
                .as_deref()
                .ok_or_else(|| anyhow!("ruleset name is required"))?,
        )
        .map_err(anyhow::Error::msg)?;
        let entry = entry
            .into_iter()
            .find(|entry| entry.line == request.line)
            .ok_or_else(|| anyhow!("rule resource declaration moved or was removed"))?;
        let definition = entry
            .definition
            .ok_or_else(|| anyhow!("invalid rule resource declaration"))?;
        (
            entry.raw_line,
            definition.rule_type,
            definition
                .value
                .ok_or_else(|| anyhow!("rule resource path is missing"))?,
        )
    } else {
        let entry = profile::rule_profile_entries(&source)
            .map_err(anyhow::Error::msg)?
            .into_iter()
            .find(|entry| entry.line == request.line)
            .ok_or_else(|| anyhow!("rule resource declaration moved or was removed"))?;
        let definition = entry
            .definition
            .ok_or_else(|| anyhow!("invalid rule resource declaration"))?;
        (
            entry.raw_line,
            definition.rule_type,
            definition
                .value
                .ok_or_else(|| anyhow!("rule resource path is missing"))?,
        )
    };
    ensure!(
        raw == request.expected_raw_line,
        "rule resource declaration changed; reopen the editor"
    );
    let resource_type = match resource_type.to_ascii_uppercase().as_str() {
        "RULE-SET" => "RULE-SET",
        "DOMAIN-SET" => "DOMAIN-SET",
        _ => {
            return Err(anyhow!(
                "selected declaration does not reference the requested rule resource type"
            ));
        }
    };
    if profile::builtin_ruleset(&value).is_none() && named_ruleset_name(profile, &value)?.is_none()
    {
        ensure!(
            crate::runtime::provider::remote_cache::looks_like_url(&value),
            "Local rule resources require a physical source selection"
        );
    }
    Ok((resource_type, value))
}

pub(crate) fn read_only_rule_resource_document(
    request: &RuleResourceViewRequest,
    resource_type: &'static str,
    value: &str,
    content: String,
) -> Result<RuleResourceDocument> {
    ensure!(
        content.len() <= profile::DEFAULT_MAX_RULESET_SOURCE_BYTES,
        "rule resource exceeds the size limit"
    );
    let path = PathBuf::from(if let Some((name, _)) = profile::builtin_ruleset(value) {
        format!("builtin:{name}")
    } else {
        format!("remote:{}", hex::encode(Sha256::digest(value.as_bytes())))
    });
    let mut digest = Sha256::new();
    digest.update(serde_json::to_vec(request)?);
    digest.update(path.as_os_str().as_encoded_bytes());
    digest.update(content.as_bytes());
    Ok(RuleResourceDocument {
        path,
        entries: if profile::builtin_ruleset(value).is_some() {
            resource_entries(&content, resource_type)?
        } else {
            Vec::new()
        },
        content,
        binding: hex::encode(digest.finalize()),
        read_only: true,
        resource_type,
        ruleset_name: None,
    })
}

fn named_ruleset_name(profile: &profile::Profile, value: &str) -> Result<Option<String>> {
    let matching: Vec<_> = profile
        .sections_named("Ruleset")
        .filter(|section| {
            section
                .arg
                .as_deref()
                .is_some_and(|name| name.eq_ignore_ascii_case(value))
        })
        .collect();
    ensure!(
        matching.len() <= 1,
        "ruleset names collide; edit the configuration text"
    );
    Ok(matching.first().and_then(|section| section.arg.clone()))
}

fn named_entries(content: &str, name: &str) -> Result<Vec<profile::DomainSetEntry>> {
    Ok(profile::ruleset_profile_entries(content, name)
        .map_err(anyhow::Error::msg)?
        .into_iter()
        .map(|entry| profile::DomainSetEntry {
            line: entry.line,
            raw_line: entry.raw_line,
            value: entry.body,
            rule_type: entry
                .definition
                .as_ref()
                .map(|definition| definition.rule_type.clone()),
            error: entry.error,
            definition: entry.definition,
        })
        .collect())
}

pub(crate) fn read_only_named_resource_document(
    profile: &profile::Profile,
    request: &RuleResourceViewRequest,
    value: &str,
) -> Result<Option<RuleResourceDocument>> {
    if profile::builtin_ruleset(value).is_some() {
        return Ok(None);
    }
    let Some(name) = named_ruleset_name(profile, value)? else {
        return Ok(None);
    };
    let content = profile::profile_section_view_source(profile, "Ruleset", Some(&name), None)
        .map_err(anyhow::Error::msg)?;
    ensure!(
        content.len() <= profile::DEFAULT_MAX_RULESET_SOURCE_BYTES,
        "rule resource exceeds the size limit"
    );
    let path = PathBuf::from(format!(
        "named:{}",
        hex::encode(Sha256::digest(name.as_bytes()))
    ));
    let mut digest = Sha256::new();
    digest.update(serde_json::to_vec(request)?);
    digest.update(path.as_os_str().as_encoded_bytes());
    digest.update(content.as_bytes());
    Ok(Some(RuleResourceDocument {
        path,
        entries: named_entries(&content, &name)?,
        content,
        binding: hex::encode(digest.finalize()),
        read_only: true,
        resource_type: "RULE-SET",
        ruleset_name: Some(name),
    }))
}

fn named_resource_document(
    profile: &profile::Profile,
    request: &DomainSetReadRequest,
    name: &str,
    documents: &mut Vec<PolicyFileEdit>,
    ancestor_read_only: bool,
    parent_binding: &str,
    bound: Option<&BoundResourceNamespace>,
) -> Result<RuleResourceDocument> {
    let catalog = profile::profile_section_source_catalog(&request.path, "Ruleset", Some(name))
        .map_err(anyhow::Error::msg)?;
    ensure!(
        !catalog.has_remote_sources || bound.is_some(),
        "named rule resource requires a resolved configuration namespace"
    );
    for source in &catalog.documents {
        if let Some(existing) = documents
            .iter()
            .find(|document| document.path == source.path)
        {
            ensure!(
                existing.original == source.original,
                "profile sources changed; reopen the editor"
            );
        } else {
            documents.push(source.clone());
        }
    }
    let section = profile
        .sections_named("Ruleset")
        .find(|section| section.arg.as_deref() == Some(name))
        .ok_or_else(|| anyhow!("named ruleset was removed"))?;
    let mut origins: std::collections::BTreeSet<_> = section
        .entries
        .iter()
        .filter_map(|entry| entry.file().cloned())
        .collect();
    if origins.is_empty()
        && let Some(path) = &section.file
    {
        origins.insert(path.clone());
    }
    let mut path = PathBuf::from(format!(
        "named:{}",
        hex::encode(Sha256::digest(name.as_bytes()))
    ));
    let mut content = profile::profile_section_view_source(profile, "Ruleset", Some(name), None)
        .map_err(anyhow::Error::msg)?;
    let mut read_only = true;
    if origins.len() == 1
        && let Some(origin) = origins.first()
        && origin != std::path::Path::new("<string>")
        && !crate::runtime::provider::remote_cache::looks_like_url(&origin.to_string_lossy())
    {
        let canonical = origin.canonicalize()?;
        if let Some(source) = catalog
            .sources
            .iter()
            .find(|source| source.path == canonical)
            && let Some(snapshot) = documents.iter().find(|document| document.path == canonical)
        {
            let parsed = profile::parse_str(
                &snapshot.original,
                &profile::ParseOptions {
                    expand_includes: false,
                    ..Default::default()
                },
            )?;
            if let Ok(physical) =
                profile::profile_section_view_source(&parsed, "Ruleset", Some(name), None)
            {
                let effective = profile::profile_section_view_source(
                    profile,
                    "Ruleset",
                    Some(name),
                    Some(origin),
                )
                .map_err(anyhow::Error::msg)?;
                ensure!(
                    physical == effective,
                    "named ruleset sources changed; reopen the editor"
                );
                path = canonical;
                content.clone_from(&snapshot.original);
                read_only = ancestor_read_only || source.read_only;
            }
        }
    }
    let declarations: Vec<_> = origins
        .into_iter()
        .filter(|origin| {
            !crate::runtime::provider::remote_cache::looks_like_url(&origin.to_string_lossy())
        })
        .collect();
    let declarations = if declarations.is_empty() {
        vec![request.path.clone()]
    } else {
        declarations
    };
    let dependencies = snapshot_dependencies(
        profile,
        request,
        &declarations,
        name,
        &path,
        &content,
        false,
    )?;
    merge_dependencies(documents, dependencies)?;
    let mut digest = Sha256::new();
    digest.update(parent_binding.as_bytes());
    digest.update(name.as_bytes());
    for source in documents.iter() {
        ensure!(
            read_text(&source.path)? == source.original,
            "profile sources changed; reopen the editor"
        );
        digest.update(source.path.as_os_str().as_encoded_bytes());
        digest.update(Sha256::digest(source.original.as_bytes()));
    }
    digest.update(path.as_os_str().as_encoded_bytes());
    digest.update(content.as_bytes());
    Ok(RuleResourceDocument {
        path,
        entries: named_entries(&content, name)?,
        content,
        binding: hex::encode(digest.finalize()),
        read_only,
        resource_type: "RULE-SET",
        ruleset_name: Some(name.to_string()),
    })
}

fn merge_dependencies(
    documents: &mut Vec<PolicyFileEdit>,
    dependencies: Vec<PolicyFileEdit>,
) -> Result<()> {
    for dependency in dependencies {
        if let Some(existing) = documents
            .iter()
            .find(|source| source.path == dependency.path)
        {
            ensure!(
                existing.original == dependency.original,
                "rule resource dependencies changed; reopen the editor"
            );
        } else {
            documents.push(dependency);
        }
    }
    Ok(())
}

fn named_candidate_dependencies(
    _profile: &profile::Profile,
    request: &DomainSetReadRequest,
    document: &RuleResourceDocument,
    documents: &mut Vec<PolicyFileEdit>,
    content: &str,
    bound: Option<&BoundResourceNamespace>,
) -> Result<()> {
    let name = document
        .ruleset_name
        .as_deref()
        .ok_or_else(|| anyhow!("named ruleset is missing"))?;
    ensure!(!document.read_only, "managed rule resources are read-only");
    profile::validate_ruleset_source_edit(&document.content, content, name)
        .map_err(anyhow::Error::msg)?;
    let expanded = guarded_candidate_namespace(request, documents, &document.path, content, bound)?;
    ensure!(
        named_ruleset_name(&expanded, name)?.as_deref() == Some(name),
        "referenced ruleset cannot be removed"
    );
    let dependencies = snapshot_dependencies(
        &expanded,
        request,
        std::slice::from_ref(&document.path),
        name,
        &document.path,
        content,
        true,
    )?;
    merge_dependencies(documents, dependencies)
}

pub(crate) fn builtin_resource_content(value: &str) -> Option<String> {
    profile::builtin_ruleset(value).map(|(_, members)| format!("{}\n", members.join("\n")))
}

#[derive(Serialize)]
pub struct DomainSetEditPlan {
    pub documents: Vec<PolicyFileEdit>,
}

fn read_text(path: &std::path::Path) -> Result<String> {
    let file = std::fs::File::open(path)?;
    ensure!(
        file.metadata()?.is_file(),
        "rule resource must be a regular file"
    );
    let mut bytes = Vec::new();
    file.take(profile::DEFAULT_MAX_RULESET_SOURCE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= profile::DEFAULT_MAX_RULESET_SOURCE_BYTES,
        "rule resource exceeds the size limit"
    );
    String::from_utf8(bytes).map_err(|_| anyhow!("rule resource must be UTF-8 text"))
}

#[allow(clippy::too_many_arguments)]
fn snapshot_dependencies(
    profile: &profile::Profile,
    request: &DomainSetReadRequest,
    declarations: &[PathBuf],
    value: &str,
    resource: &std::path::Path,
    content: &str,
    validate: bool,
) -> Result<Vec<PolicyFileEdit>> {
    let mut options = profile::ExpandOptions {
        base_dir: request
            .path
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .to_path_buf(),
        ..Default::default()
    };
    options
        .local_texts
        .insert(resource.to_path_buf(), content.to_owned());
    let expand = |options: &profile::ExpandOptions, file: &std::path::Path| {
        profile::expand_set_reference(
            profile,
            "RULE-SET",
            value,
            request.line,
            Some(file),
            options,
        )
    };
    let paths = |report: &profile::ExpandReport| -> Result<std::collections::BTreeSet<PathBuf>> {
        report
            .loaded_files
            .iter()
            .map(|path| path.canonicalize().map_err(Into::into))
            .collect()
    };
    let expected = paths(&expand(&options, &declarations[0]))?;
    let mut documents = Vec::new();
    for path in &expected {
        if path == resource {
            continue;
        }
        let original = read_text(path)?;
        options.local_texts.insert(path.clone(), original.clone());
        documents.push(PolicyFileEdit {
            path: path.clone(),
            source: original.clone(),
            original,
        });
    }
    // A second expansion uses the exact snapshots that will enter the transaction.
    for file in declarations {
        let report = expand(&options, file);
        ensure!(
            paths(&report)? == expected,
            "rule resource has ambiguous or changed dependency paths"
        );
        if validate {
            ensure!(
                !report
                    .diagnostics
                    .iter()
                    .any(|diagnostic| diagnostic.severity == profile::Severity::Error),
                "ruleset expansion failed; check references, cycles, and source limits"
            );
        }
    }
    for document in &documents {
        ensure!(
            read_text(&document.path)? == document.original,
            "rule resource dependencies changed; reopen the editor"
        );
    }
    Ok(documents)
}

struct ResourceNamespace {
    profile: profile::Profile,
    protected_paths: std::collections::BTreeSet<PathBuf>,
    source_read_only: bool,
}

fn load(
    request: &DomainSetReadRequest,
    expected_type: Option<&str>,
    candidate: Option<&str>,
) -> Result<(RuleResourceDocument, Vec<PolicyFileEdit>, ResourceNamespace)> {
    load_with_namespace(request, expected_type, candidate, None)
}

fn load_with_namespace(
    request: &DomainSetReadRequest,
    expected_type: Option<&str>,
    candidate: Option<&str>,
    bound: Option<&BoundResourceNamespace>,
) -> Result<(RuleResourceDocument, Vec<PolicyFileEdit>, ResourceNamespace)> {
    ensure!(
        matches!(request.section.as_str(), "Rule" | "Ruleset" | "Host"),
        "rule resource declaration must be in Rule, Ruleset, or Host"
    );
    ensure!(
        request.line > 0,
        "rule resource declaration line must be positive"
    );
    let catalog = profile::profile_section_source_catalog(
        &request.path,
        &request.section,
        request.arg.as_deref(),
    )
    .map_err(|error| anyhow!(error))?;
    ensure!(
        !catalog.has_remote_sources || bound.is_some(),
        "rule resource editing requires a resolved local configuration namespace"
    );
    let selected = request.source_path.canonicalize()?;
    let physical = catalog
        .sources
        .iter()
        .find(|source| source.path == selected)
        .ok_or_else(|| anyhow!("rule resource declaration is not part of this profile"))?;
    let source = &catalog
        .documents
        .iter()
        .find(|document| document.path == selected)
        .ok_or_else(|| anyhow!("rule resource declaration source is missing"))?
        .original;
    let (raw_line, rule_type, value) = if request.section == "Ruleset" {
        let name = request
            .arg
            .as_deref()
            .ok_or_else(|| anyhow!("ruleset name is required"))?;
        let entry = profile::ruleset_profile_entries(source, name)
            .map_err(|error| anyhow!(error))?
            .into_iter()
            .find(|entry| entry.line == request.line)
            .ok_or_else(|| anyhow!("rule resource declaration moved or was removed"))?;
        let definition = entry
            .definition
            .ok_or_else(|| anyhow!("invalid rule resource declaration"))?;
        (entry.raw_line, definition.rule_type, definition.value)
    } else if request.section == "Host" {
        let entry = profile::host_profile_entries(source)
            .map_err(|error| anyhow!(error))?
            .into_iter()
            .find(|entry| entry.line == request.line)
            .ok_or_else(|| anyhow!("rule resource declaration moved or was removed"))?;
        let (set_type, reference) = profile::host_set_reference(&entry.definition.name)
            .ok_or_else(|| anyhow!("selected declaration does not reference a rule resource"))?;
        (
            entry.raw_line,
            set_type.to_owned(),
            Some(reference.to_owned()),
        )
    } else {
        let entry = profile::rule_profile_entries(source)
            .map_err(|error| anyhow!(error))?
            .into_iter()
            .find(|entry| entry.line == request.line)
            .ok_or_else(|| anyhow!("rule resource declaration moved or was removed"))?;
        let definition = entry
            .definition
            .ok_or_else(|| anyhow!("invalid rule resource declaration"))?;
        (entry.raw_line, definition.rule_type, definition.value)
    };
    ensure!(
        raw_line == request.expected_raw_line,
        "rule resource declaration changed; reopen the editor"
    );
    ensure!(
        matches!(
            rule_type.to_ascii_uppercase().as_str(),
            "DOMAIN-SET" | "RULE-SET"
        ) && expected_type.is_none_or(|expected| rule_type.eq_ignore_ascii_case(expected)),
        "selected declaration does not reference the requested rule resource type"
    );
    let resource_type = if rule_type.eq_ignore_ascii_case("DOMAIN-SET") {
        "DOMAIN-SET"
    } else {
        "RULE-SET"
    };
    let value = value.ok_or_else(|| anyhow!("rule resource path is missing"))?;
    ensure!(
        !crate::runtime::provider::remote_cache::looks_like_url(&value),
        "remote rule resources cannot be edited as local files"
    );
    let base = request
        .path
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."));
    let expanded = if let Some(bound) = bound {
        bound.profile.clone()
    } else {
        profile::parse_file(&request.path, &profile::ParseOptions::default())?
    };
    ensure!(
        bound.is_some()
            || !expanded
                .sections
                .iter()
                .flat_map(|section| &section.entries)
                .any(|entry| matches!(entry, profile::Entry::Include { .. })),
        "rule resource editing requires a resolved local configuration namespace"
    );
    let module_sources = if bound.is_some() {
        Vec::new()
    } else {
        profile::resolve_profile_module_sources(
            &expanded,
            &request.path,
            &profile::ParseOptions::default(),
            request.installed_dir.as_deref(),
        )?
    };
    let mut module_documents = Vec::new();
    if let Some(bound) = bound {
        merge_dependencies(&mut module_documents, bound.documents.clone())?;
    }
    let mut module_bytes = 0usize;
    for module in &module_sources {
        let path = module.path.canonicalize()?;
        let original = read_text(&path)?;
        module_bytes = module_bytes.saturating_add(original.len());
        ensure!(
            original.len() <= 1024 * 1024 && module_bytes <= 8 * 1024 * 1024,
            "rule resource module sources exceed the size limit"
        );
        module_documents.push(PolicyFileEdit {
            path,
            source: original.clone(),
            original,
        });
    }
    let expanded = if bound.is_some() {
        expanded
    } else {
        profile::apply_profile_modules_with_sources(
            expanded,
            &request.path,
            &profile::ParseOptions::default(),
            request.installed_dir.as_deref(),
            &Default::default(),
            &Default::default(),
            &Default::default(),
        )?
    };
    let mut protected_paths: std::collections::BTreeSet<PathBuf> = catalog
        .documents
        .iter()
        .chain(&module_documents)
        .map(|document| document.path.clone())
        .collect();
    for source in expanded.sections.iter().flat_map(|section| {
        section
            .file
            .iter()
            .chain(section.entries.iter().filter_map(|entry| entry.file()))
    }) {
        if source != std::path::Path::new("<string>")
            && !crate::runtime::provider::remote_cache::looks_like_url(&source.to_string_lossy())
        {
            protected_paths.insert(source.canonicalize()?);
        }
    }
    if let Some((name, members)) = profile::builtin_ruleset(&value) {
        let content = format!("{}\n", members.join("\n"));
        let current = profile::profile_section_source_catalog(
            &request.path,
            &request.section,
            request.arg.as_deref(),
        )
        .map_err(|error| anyhow!(error))?;
        ensure!(
            catalog.documents.len() == current.documents.len()
                && catalog
                    .documents
                    .iter()
                    .zip(&current.documents)
                    .all(|(before, after)| before.path == after.path
                        && before.original == after.original),
            "profile sources changed; reopen the editor"
        );
        let path = PathBuf::from(format!("builtin:{name}"));
        let mut digest = Sha256::new();
        for document in catalog.documents.iter().chain(&module_documents) {
            ensure!(
                read_text(&document.path)? == document.original,
                "profile sources changed; reopen the editor"
            );
            digest.update(document.path.as_os_str().as_encoded_bytes());
            digest.update([0]);
            digest.update(Sha256::digest(document.original.as_bytes()));
        }
        digest.update(path.as_os_str().as_encoded_bytes());
        digest.update([0]);
        digest.update(Sha256::digest(content.as_bytes()));
        return Ok((
            RuleResourceDocument {
                path,
                entries: resource_entries(&content, "RULE-SET")?,
                content,
                binding: hex::encode(digest.finalize()),
                read_only: true,
                resource_type: "RULE-SET",
                ruleset_name: None,
            },
            Vec::new(),
            ResourceNamespace {
                profile: expanded,
                protected_paths,
                source_read_only: physical.read_only,
            },
        ));
    }
    if let Some(name) = named_ruleset_name(&expanded, &value)? {
        ensure!(
            expected_type != Some("DOMAIN-SET"),
            "this reference resolves to a named ruleset; use the ruleset editor"
        );
        let ancestor_read_only = physical.read_only;
        let mut documents = catalog.documents;
        merge_dependencies(&mut documents, module_documents)?;
        let document = named_resource_document(
            &expanded,
            request,
            &name,
            &mut documents,
            ancestor_read_only,
            "",
            bound,
        )?;
        if let Some(candidate) = candidate {
            named_candidate_dependencies(
                &expanded,
                request,
                &document,
                &mut documents,
                candidate,
                bound,
            )?;
        }
        return Ok((
            document,
            documents,
            ResourceNamespace {
                profile: expanded,
                protected_paths,
                source_read_only: physical.read_only,
            },
        ));
    }
    let mut logical_resources = Vec::new();
    let mut declarations = Vec::new();
    for section in expanded
        .sections
        .iter()
        .filter(|section| section.name == request.section && section.arg == request.arg)
    {
        for entry in &section.entries {
            if entry.line() == request.line
                && let Some(file) = entry.file()
                && !crate::runtime::provider::remote_cache::looks_like_url(&file.to_string_lossy())
                && file.canonicalize()? == selected
            {
                logical_resources.push(profile::resolve_ruleset_local_path(
                    base,
                    Some(file),
                    &value,
                ));
                declarations.push(file.to_path_buf());
            }
        }
    }
    ensure!(
        !logical_resources.is_empty(),
        "rule resource declaration moved or was removed"
    );
    let path = logical_resources[0].canonicalize()?;
    ensure!(
        !module_documents
            .iter()
            .any(|document| document.path == path),
        "a profile document cannot be edited as a rule resource"
    );
    for logical in &logical_resources {
        ensure!(
            logical.canonicalize()? == path,
            "rule resource has ambiguous source paths"
        );
    }
    ensure!(
        !catalog
            .documents
            .iter()
            .any(|document| document.path == path),
        "a profile document cannot be edited as a rule resource"
    );
    let content = read_text(&path)?;
    let entries = resource_entries(&content, resource_type)?;
    if resource_type == "RULE-SET" {
        module_documents.extend(snapshot_dependencies(
            &expanded,
            request,
            &declarations,
            &value,
            &path,
            &content,
            false,
        )?);
    }
    let current = profile::profile_section_source_catalog(
        &request.path,
        &request.section,
        request.arg.as_deref(),
    )
    .map_err(|error| anyhow!(error))?;
    ensure!(
        catalog.documents.len() == current.documents.len()
            && catalog
                .documents
                .iter()
                .zip(&current.documents)
                .all(|(before, after)| before.path == after.path
                    && before.original == after.original),
        "profile sources changed; reopen the editor"
    );
    let mut digest = Sha256::new();
    ensure!(
        logical_resources
            .iter()
            .all(|logical| logical.canonicalize().is_ok_and(|current| current == path))
            && read_text(&path)? == content,
        "rule resource changed; reopen the editor"
    );
    for document in &catalog.documents {
        digest.update(document.path.as_os_str().as_encoded_bytes());
        digest.update([0]);
        digest.update(Sha256::digest(document.original.as_bytes()));
    }
    for document in &module_documents {
        ensure!(
            read_text(&document.path)? == document.original,
            "profile sources changed; reopen the editor"
        );
        digest.update(document.path.as_os_str().as_encoded_bytes());
        digest.update([0]);
        digest.update(Sha256::digest(document.original.as_bytes()));
    }
    digest.update(path.as_os_str().as_encoded_bytes());
    digest.update([0]);
    digest.update(Sha256::digest(content.as_bytes()));
    let read_only = physical.read_only || profile::ManagedConfig::still_managed(&content);
    let mut documents = catalog.documents;
    for document in module_documents {
        if !documents
            .iter()
            .any(|existing| existing.path == document.path)
        {
            documents.push(document);
        }
    }
    if resource_type == "RULE-SET"
        && let Some(candidate) = candidate
    {
        for dependency in snapshot_dependencies(
            &expanded,
            request,
            &declarations,
            &value,
            &path,
            candidate,
            true,
        )? {
            if let Some(existing) = documents
                .iter()
                .find(|document| document.path == dependency.path)
            {
                ensure!(
                    existing.original == dependency.original,
                    "profile sources changed; reopen the editor"
                );
            } else {
                documents.push(dependency);
            }
        }
    }
    Ok((
        RuleResourceDocument {
            path,
            content,
            binding: hex::encode(digest.finalize()),
            read_only,
            entries,
            resource_type,
            ruleset_name: None,
        },
        documents,
        ResourceNamespace {
            profile: expanded,
            protected_paths,
            source_read_only: physical.read_only,
        },
    ))
}

pub(crate) struct BoundLocalRemoteReference {
    pub view: RuleResourceViewRequest,
    pub reference: (&'static str, String),
    pub binding: String,
    pub local_selections: Vec<RuleResourceSelection>,
}

pub(crate) fn bound_local_remote_reference(
    request: &LocalRuleResourceSnapshotRequest,
) -> Result<BoundLocalRemoteReference> {
    local_remote_reference_with_namespace(request, None)
}

pub(crate) fn local_remote_reference_with_namespace(
    request: &LocalRuleResourceSnapshotRequest,
    bound: Option<&BoundResourceNamespace>,
) -> Result<BoundLocalRemoteReference> {
    ensure!(
        !request.navigation.selections.is_empty()
            && request.navigation.selections.len() + request.selections.len() <= 16,
        "rule resource navigation requires between 1 and 16 selections"
    );
    ensure!(
        !request.navigation.refresh || request.selections.is_empty(),
        "parent rule resource changed; reopen the editor"
    );
    let mut prefix = request.navigation.clone();
    let mut selected = prefix.selections.pop().expect("nonempty selection chain");
    let (document, namespace, mut selections) = if prefix.selections.is_empty() {
        let (document, _, namespace) = load_with_namespace(&prefix.declaration, None, None, bound)?;
        (document, namespace, Vec::new())
    } else {
        let (nested, _, namespace) = load_nested_with_namespace(&prefix, None, bound)?;
        (nested.document, namespace, nested.selections)
    };
    ensure!(
        selected.source_path.is_none()
            && document.path == selected.expected_path
            && (prefix.refresh || document.binding == selected.expected_binding),
        "parent rule resource changed; reopen the editor"
    );
    ensure!(
        document.resource_type == "RULE-SET"
            && !document.path.to_string_lossy().starts_with("builtin:"),
        "selected resource has no nested rule declarations"
    );
    let entry = document
        .entries
        .iter()
        .find(|entry| entry.line == selected.line)
        .ok_or_else(|| anyhow!("nested rule resource declaration moved or was removed"))?;
    ensure!(
        entry.raw_line == selected.expected_raw_line,
        "nested rule resource declaration changed; reopen the editor"
    );
    let definition = entry
        .definition
        .as_ref()
        .ok_or_else(|| anyhow!("invalid nested rule resource declaration"))?;
    let kind = match definition.rule_type.as_str() {
        "RULE-SET" => "RULE-SET",
        "DOMAIN-SET" => "DOMAIN-SET",
        _ => {
            return Err(anyhow!(
                "selected declaration does not reference a rule resource"
            ));
        }
    };
    let value = definition
        .value
        .as_ref()
        .ok_or_else(|| anyhow!("rule resource path is missing"))?;
    ensure!(
        crate::runtime::provider::remote_cache::looks_like_url(value)
            && profile::builtin_ruleset(value).is_none()
            && named_ruleset_name(&namespace.profile, value)?.is_none(),
        "selected declaration does not reference a remote rule resource"
    );
    selected.expected_binding.clone_from(&document.binding);
    selections.push(selected);
    let mut digest = Sha256::new();
    digest.update(document.binding.as_bytes());
    digest.update(serde_json::to_vec(&selections)?);
    Ok(BoundLocalRemoteReference {
        view: RuleResourceViewRequest {
            section: prefix.declaration.section,
            arg: prefix.declaration.arg,
            source_id: None,
            source_path: Some(prefix.declaration.source_path),
            line: prefix.declaration.line,
            expected_raw_line: prefix.declaration.expected_raw_line,
            selections: request.selections.clone(),
        },
        reference: (kind, value.clone()),
        binding: hex::encode(digest.finalize()),
        local_selections: selections,
    })
}

fn load_nested(
    request: &NestedRuleResourceReadRequest,
    candidate: Option<&str>,
) -> Result<(
    NestedRuleResourceDocument,
    Vec<PolicyFileEdit>,
    ResourceNamespace,
)> {
    load_nested_with_namespace(request, candidate, None)
}

fn load_nested_with_namespace(
    request: &NestedRuleResourceReadRequest,
    candidate: Option<&str>,
    bound: Option<&BoundResourceNamespace>,
) -> Result<(
    NestedRuleResourceDocument,
    Vec<PolicyFileEdit>,
    ResourceNamespace,
)> {
    ensure!(
        !request.selections.is_empty() && request.selections.len() <= 16,
        "rule resource navigation requires between 1 and 16 selections"
    );
    let (mut document, mut documents, namespace) =
        load_with_namespace(&request.declaration, None, None, bound)?;
    let expanded = &namespace.profile;
    let mut source_read_only = namespace.source_read_only;
    let mut visited = std::collections::BTreeSet::new();
    let mut selections = Vec::new();
    for selection in &request.selections {
        ensure!(
            document.path == selection.expected_path
                && (request.refresh && candidate.is_none()
                    || document.binding == selection.expected_binding),
            "parent rule resource changed; reopen the editor"
        );
        if let Some(path) = &selection.source_path {
            ensure!(
                selection.line == 0 && selection.expected_raw_line.is_empty(),
                "invalid named ruleset source selection"
            );
            let sources = named_source_catalog(
                &document,
                &request.declaration,
                &mut documents,
                &namespace.protected_paths,
                source_read_only,
                bound.is_some(),
            )?;
            let mut refreshed = selection.clone();
            refreshed.expected_binding.clone_from(&document.binding);
            selections.push(refreshed);
            document = selected_named_source(&document, path, &documents, &sources)?;
            continue;
        }
        source_read_only |= document.read_only;
        ensure!(
            document.resource_type == "RULE-SET"
                && !document.path.to_string_lossy().starts_with("builtin:"),
            "selected resource has no nested rule declarations"
        );
        ensure!(
            visited.insert((document.path.clone(), document.ruleset_name.clone())),
            "cyclic rule resource navigation"
        );
        let entry = document
            .entries
            .iter()
            .find(|entry| entry.line == selection.line)
            .ok_or_else(|| anyhow!("nested rule resource declaration moved or was removed"))?;
        ensure!(
            entry.raw_line == selection.expected_raw_line,
            "nested rule resource declaration changed; reopen the editor"
        );
        let definition = entry
            .definition
            .as_ref()
            .ok_or_else(|| anyhow!("invalid nested rule resource declaration"))?;
        let mut kind = match definition.rule_type.as_str() {
            "RULE-SET" => "RULE-SET",
            "DOMAIN-SET" => "DOMAIN-SET",
            _ => {
                return Err(anyhow!(
                    "selected declaration does not reference a rule resource"
                ));
            }
        };
        let value = definition
            .value
            .as_deref()
            .ok_or_else(|| anyhow!("rule resource path is missing"))?;
        let parent_binding = document.binding.clone();
        let mut refreshed_selection = selection.clone();
        refreshed_selection
            .expected_binding
            .clone_from(&parent_binding);
        selections.push(refreshed_selection);
        let ancestor_read_only = document.read_only;
        let origin = if let Some(name) = document
            .ruleset_name
            .as_deref()
            .filter(|_| document.path.to_string_lossy().starts_with("named:"))
        {
            let index = document
                .entries
                .iter()
                .position(|candidate| candidate.line == entry.line)
                .ok_or_else(|| anyhow!("named ruleset declaration moved"))?;
            expanded
                .sections_named("Ruleset")
                .filter(|section| section.arg.as_deref() == Some(name))
                .flat_map(|section| &section.entries)
                .filter(|entry| matches!(entry, profile::Entry::List { .. }))
                .nth(index)
                .and_then(|entry| entry.file().cloned())
                .ok_or_else(|| anyhow!("named ruleset declaration source is unavailable"))?
        } else if let Some(name) = document.ruleset_name.as_deref() {
            let origins: std::collections::BTreeSet<_> = expanded
                .sections_named("Ruleset")
                .filter(|section| section.arg.as_deref() == Some(name))
                .flat_map(|section| &section.entries)
                .filter(|candidate| candidate.line() == entry.line)
                .filter_map(|candidate| candidate.file())
                .filter(|path| path.canonicalize().is_ok_and(|path| path == document.path))
                .cloned()
                .collect();
            let origin = origins
                .first()
                .cloned()
                .ok_or_else(|| anyhow!("named ruleset declaration source is unavailable"))?;
            if profile::builtin_ruleset(value).is_none()
                && named_ruleset_name(expanded, value)?.is_none()
                && !crate::runtime::provider::remote_cache::looks_like_url(value)
            {
                let paths: std::collections::BTreeSet<_> = origins
                    .iter()
                    .map(|origin| {
                        profile::resolve_ruleset_local_path(
                            request
                                .declaration
                                .path
                                .parent()
                                .unwrap_or(std::path::Path::new(".")),
                            Some(origin),
                            value,
                        )
                        .canonicalize()
                        .map_err(Into::into)
                    })
                    .collect::<Result<_>>()?;
                ensure!(
                    paths.len() == 1,
                    "rule resource has ambiguous or changed dependency paths"
                );
            }
            origin
        } else {
            document.path.clone()
        };
        if document.ruleset_name.is_none()
            && !documents.iter().any(|source| source.path == document.path)
        {
            documents.push(PolicyFileEdit {
                path: document.path.clone(),
                original: document.content.clone(),
                source: document.content.clone(),
            });
        }
        if profile::builtin_ruleset(value).is_none()
            && let Some(name) = named_ruleset_name(expanded, value)?
        {
            document = named_resource_document(
                expanded,
                &request.declaration,
                &name,
                &mut documents,
                ancestor_read_only,
                &parent_binding,
                bound,
            )?;
            continue;
        }
        let (path, content, read_only) = if let Some((name, members)) =
            profile::builtin_ruleset(value)
        {
            kind = "RULE-SET";
            (
                PathBuf::from(format!("builtin:{name}")),
                format!("{}\n", members.join("\n")),
                true,
            )
        } else {
            ensure!(
                !crate::runtime::provider::remote_cache::looks_like_url(value),
                "nested remote rule resources require a bound runtime or cached view"
            );
            let logical = profile::resolve_ruleset_local_path(
                request
                    .declaration
                    .path
                    .parent()
                    .unwrap_or_else(|| std::path::Path::new(".")),
                Some(&origin),
                value,
            );
            let path = logical.canonicalize()?;
            ensure!(
                !visited.contains(&(path.clone(), None)),
                "cyclic rule resource navigation"
            );
            ensure!(
                !namespace.protected_paths.contains(&path),
                "a profile document cannot be edited as a rule resource"
            );
            let content = read_text(&path)?;
            if let Some(snapshot) = documents.iter().find(|source| source.path == path) {
                ensure!(
                    snapshot.original == content,
                    "rule resource dependencies changed; reopen the editor"
                );
            }
            ensure!(
                logical.canonicalize()? == path,
                "rule resource path changed; reopen the editor"
            );
            let read_only = ancestor_read_only || profile::ManagedConfig::still_managed(&content);
            (path, content, read_only)
        };
        let mut digest = Sha256::new();
        digest.update(parent_binding.as_bytes());
        digest.update(path.as_os_str().as_encoded_bytes());
        digest.update(Sha256::digest(content.as_bytes()));
        document = RuleResourceDocument {
            path,
            entries: resource_entries(&content, kind)?,
            content,
            binding: hex::encode(digest.finalize()),
            read_only,
            resource_type: kind,
            ruleset_name: None,
        };
    }
    if document.ruleset_name.is_none()
        && !document.path.to_string_lossy().starts_with("builtin:")
        && !documents.iter().any(|source| source.path == document.path)
    {
        documents.push(PolicyFileEdit {
            path: document.path.clone(),
            original: document.content.clone(),
            source: document.content.clone(),
        });
    }
    if let Some(candidate) = candidate {
        ensure!(!document.read_only, "managed rule resources are read-only");
        if document.ruleset_name.is_some() {
            named_candidate_dependencies(
                expanded,
                &request.declaration,
                &document,
                &mut documents,
                candidate,
                bound,
            )?;
        } else if document.resource_type == "RULE-SET" {
            let dependencies = snapshot_dependencies(
                expanded,
                &request.declaration,
                std::slice::from_ref(&document.path),
                &document.path.to_string_lossy(),
                &document.path,
                candidate,
                true,
            )?;
            for dependency in dependencies {
                if let Some(existing) = documents
                    .iter()
                    .find(|source| source.path == dependency.path)
                {
                    ensure!(
                        existing.original == dependency.original,
                        "rule resource dependencies changed; reopen the editor"
                    );
                } else {
                    documents.push(dependency);
                }
            }
        }
    }
    for source in &documents {
        ensure!(
            read_text(&source.path)? == source.original,
            "rule resource or profile sources changed; reopen the editor"
        );
    }
    Ok((
        NestedRuleResourceDocument {
            document,
            selections,
        },
        documents,
        ResourceNamespace {
            source_read_only,
            ..namespace
        },
    ))
}

pub fn read_nested_rule_resource(
    request: NestedRuleResourceReadRequest,
) -> Result<NestedRuleResourceDocument> {
    Ok(load_nested(&request, None)?.0)
}

pub fn plan_nested_rule_resource_edit(
    request: NestedRuleResourceEditRequest,
) -> Result<DomainSetEditPlan> {
    let (document, documents, _) = load_nested(&request.navigation, Some(&request.content))?;
    finish_resource_plan(
        document.document,
        documents,
        request.expected_resource_path,
        request.expected_binding,
        request.content,
    )
}

pub fn read_domain_set_resource(request: DomainSetReadRequest) -> Result<DomainSetDocument> {
    Ok(load(&request, Some("DOMAIN-SET"), None)?.0)
}

pub fn plan_domain_set_resource_edit(request: DomainSetEditRequest) -> Result<DomainSetEditPlan> {
    plan_resource_edit(request, Some("DOMAIN-SET"))
}

pub fn read_rule_resource(request: RuleResourceReadRequest) -> Result<RuleResourceDocument> {
    Ok(load(&request, None, None)?.0)
}

pub fn plan_rule_resource_edit(request: RuleResourceEditRequest) -> Result<DomainSetEditPlan> {
    plan_resource_edit(request, None)
}

fn load_rule_resource_sources(
    request: &RuleResourceSourceRequest,
) -> Result<(RuleResourceSources, Vec<PolicyFileEdit>, ResourceNamespace)> {
    load_rule_resource_sources_with_namespace(request, None)
}

fn load_rule_resource_sources_with_namespace(
    request: &RuleResourceSourceRequest,
    bound: Option<&BoundResourceNamespace>,
) -> Result<(RuleResourceSources, Vec<PolicyFileEdit>, ResourceNamespace)> {
    let (document, mut documents, namespace) = if request.selections.is_empty() {
        load_with_namespace(&request.declaration, None, None, bound)?
    } else {
        let (nested, documents, namespace) = load_nested_with_namespace(
            &NestedRuleResourceReadRequest {
                declaration: request.declaration.clone(),
                selections: request.selections.clone(),
                refresh: false,
            },
            None,
            bound,
        )?;
        (nested.document, documents, namespace)
    };
    ensure!(
        document.path == request.expected_resource_path
            && document.binding == request.expected_binding,
        "rule resource or profile sources changed; reopen the editor"
    );
    let sources = named_source_catalog(
        &document,
        &request.declaration,
        &mut documents,
        &namespace.protected_paths,
        namespace.source_read_only,
        bound.is_some(),
    )?;
    let document = if let Some(path) = &request.source_path {
        selected_named_source(&document, path, &documents, &sources)?
    } else {
        document
    };
    for source in &documents {
        ensure!(
            read_text(&source.path)? == source.original,
            "profile sources changed; reopen the editor"
        );
    }
    Ok((
        RuleResourceSources { document, sources },
        documents,
        namespace,
    ))
}

fn named_source_catalog(
    document: &RuleResourceDocument,
    declaration: &DomainSetReadRequest,
    documents: &mut Vec<PolicyFileEdit>,
    protected_paths: &std::collections::BTreeSet<PathBuf>,
    source_read_only: bool,
    resolved: bool,
) -> Result<Vec<profile::ProfileSectionPhysicalSource>> {
    let name = document
        .ruleset_name
        .as_deref()
        .ok_or_else(|| anyhow!("selected resource is not a named ruleset"))?;
    let mut catalog =
        profile::profile_section_source_catalog(&declaration.path, "Ruleset", Some(name))
            .map_err(anyhow::Error::msg)?;
    ensure!(
        !catalog.has_remote_sources || resolved,
        "named rule resource requires a resolved configuration namespace"
    );
    merge_dependencies(documents, catalog.documents)?;
    for path in protected_paths {
        if !documents.iter().any(|document| &document.path == path) {
            let original = read_text(path)?;
            documents.push(PolicyFileEdit {
                path: path.clone(),
                source: original.clone(),
                original,
            });
        }
    }
    for source in &mut catalog.sources {
        source.read_only |= source_read_only;
    }
    Ok(catalog.sources)
}

fn selected_named_source(
    document: &RuleResourceDocument,
    path: &std::path::Path,
    documents: &[PolicyFileEdit],
    sources: &[profile::ProfileSectionPhysicalSource],
) -> Result<RuleResourceDocument> {
    let name = document
        .ruleset_name
        .as_deref()
        .ok_or_else(|| anyhow!("selected resource is not a named ruleset"))?;
    let path = path.canonicalize()?;
    let source = sources
        .iter()
        .find(|source| source.path == path)
        .ok_or_else(|| anyhow!("named ruleset source is not part of this resource"))?;
    let content = documents
        .iter()
        .find(|document| document.path == path)
        .ok_or_else(|| anyhow!("named ruleset declaration source is unavailable"))?
        .original
        .clone();
    let mut digest = Sha256::new();
    digest.update(document.binding.as_bytes());
    digest.update(path.as_os_str().as_encoded_bytes());
    for source in documents {
        digest.update(source.path.as_os_str().as_encoded_bytes());
        digest.update(Sha256::digest(source.original.as_bytes()));
    }
    Ok(RuleResourceDocument {
        path,
        entries: named_entries(&content, name)?,
        content,
        binding: hex::encode(digest.finalize()),
        read_only: source.read_only,
        resource_type: "RULE-SET",
        ruleset_name: Some(name.to_owned()),
    })
}

pub fn read_rule_resource_sources(
    request: RuleResourceSourceRequest,
) -> Result<RuleResourceSources> {
    Ok(load_rule_resource_sources(&request)?.0)
}

pub(crate) fn read_bound_rule_resource(
    bound: &BoundResourceNamespace,
    request: &NestedRuleResourceReadRequest,
) -> Result<NestedRuleResourceDocument> {
    if request.selections.is_empty() {
        let (document, _, _) = load_with_namespace(&request.declaration, None, None, Some(bound))?;
        Ok(NestedRuleResourceDocument {
            document,
            selections: Vec::new(),
        })
    } else {
        Ok(load_nested_with_namespace(request, None, Some(bound))?.0)
    }
}

pub(crate) fn read_bound_rule_resource_sources(
    bound: &BoundResourceNamespace,
    request: &RuleResourceSourceRequest,
) -> Result<RuleResourceSources> {
    Ok(load_rule_resource_sources_with_namespace(request, Some(bound))?.0)
}

pub(crate) fn plan_bound_rule_resource_edit(
    bound: &BoundResourceNamespace,
    request: &NestedRuleResourceEditRequest,
) -> Result<DomainSetEditPlan> {
    let (document, documents) = if request.navigation.selections.is_empty() {
        let (document, documents, _) = load_with_namespace(
            &request.navigation.declaration,
            None,
            Some(&request.content),
            Some(bound),
        )?;
        (document, documents)
    } else {
        let (nested, documents, _) =
            load_nested_with_namespace(&request.navigation, Some(&request.content), Some(bound))?;
        (nested.document, documents)
    };
    finish_resource_plan(
        document,
        documents,
        request.expected_resource_path.clone(),
        request.expected_binding.clone(),
        request.content.clone(),
    )
}

pub(crate) fn bound_resource_candidate(
    bound: &BoundResourceNamespace,
    declaration: &DomainSetReadRequest,
    documents: &[PolicyFileEdit],
) -> Result<profile::Profile> {
    let sources = documents
        .iter()
        .map(|document| (document.path.clone(), document.source.clone()))
        .collect();
    let parsed = profile::parse_file_with_bound_sources(
        &declaration.path,
        &Default::default(),
        sources,
        bound.remote_includes.clone(),
    )
    .map_err(|_| anyhow!("cannot resolve ruleset configuration sources"))?;
    let overrides = documents
        .iter()
        .map(|document| (document.path.clone(), document.source.clone()))
        .collect();
    crate::runtime::provider::remote_include::apply_loaded_modules(
        parsed,
        &declaration.path,
        &Default::default(),
        declaration.installed_dir.as_deref(),
        Some(&overrides),
    )
    .map_err(|_| anyhow!("cannot resolve ruleset module sources"))
}

fn candidate_source_namespace(
    declaration: &DomainSetReadRequest,
    documents: &[PolicyFileEdit],
    path: &std::path::Path,
    content: &str,
    bound: Option<&BoundResourceNamespace>,
) -> Result<profile::Profile> {
    let mut sources: std::collections::HashMap<_, _> = documents
        .iter()
        .map(|document| (document.path.clone(), document.original.clone()))
        .collect();
    sources.insert(path.to_path_buf(), content.to_owned());
    let parsed = if let Some(bound) = bound {
        profile::parse_file_with_bound_sources(
            &declaration.path,
            &Default::default(),
            sources,
            bound.remote_includes.clone(),
        )
    } else {
        profile::parse_file_with_local_sources(&declaration.path, &Default::default(), sources)
    }
    .map_err(|_| anyhow!("cannot resolve ruleset configuration sources"))?;
    if bound.is_some() {
        let overrides = documents
            .iter()
            .map(|document| (document.path.clone(), document.original.clone()))
            .collect();
        return crate::runtime::provider::remote_include::apply_loaded_modules(
            parsed,
            &declaration.path,
            &Default::default(),
            declaration.installed_dir.as_deref(),
            Some(&overrides),
        )
        .map_err(|_| anyhow!("cannot resolve ruleset module sources"));
    }
    profile::apply_profile_modules_with_sources(
        parsed,
        &declaration.path,
        &Default::default(),
        declaration.installed_dir.as_deref(),
        &Default::default(),
        &Default::default(),
        &Default::default(),
    )
    .map_err(|_| anyhow!("cannot resolve ruleset module sources"))
}

fn guarded_candidate_namespace(
    declaration: &DomainSetReadRequest,
    documents: &mut Vec<PolicyFileEdit>,
    path: &std::path::Path,
    content: &str,
    bound: Option<&BoundResourceNamespace>,
) -> Result<profile::Profile> {
    let candidate = candidate_source_namespace(declaration, documents, path, content, bound)?;
    let origins: std::collections::BTreeSet<_> = candidate
        .expanded_includes
        .iter()
        .chain(candidate.sections.iter().flat_map(|section| {
            section
                .file
                .iter()
                .chain(section.entries.iter().filter_map(|entry| entry.file()))
        }))
        .filter(|path| path.as_path() != std::path::Path::new("<string>"))
        .filter(|path| {
            !crate::runtime::provider::remote_cache::looks_like_url(&path.to_string_lossy())
        })
        .map(|path| path.canonicalize().map_err(Into::into))
        .collect::<Result<_>>()?;
    for path in origins {
        if !documents.iter().any(|document| document.path == path) {
            let original = read_text(&path)?;
            documents.push(PolicyFileEdit {
                path,
                source: original.clone(),
                original,
            });
        }
    }
    let verified = candidate_source_namespace(declaration, documents, path, content, bound)?;
    ensure!(
        serde_json::to_value(&candidate)? == serde_json::to_value(&verified)?,
        "profile sources changed; reopen the editor"
    );
    for source in documents {
        ensure!(
            read_text(&source.path)? == source.original,
            "profile sources changed; reopen the editor"
        );
    }
    Ok(verified)
}

pub fn plan_rule_resource_source_edit(
    request: RuleResourceSourceEditRequest,
) -> Result<DomainSetEditPlan> {
    let path = request
        .resource
        .source_path
        .ok_or_else(|| anyhow!("named ruleset editing requires a physical source selection"))?;
    let mut selections = request.resource.selections;
    selections.push(RuleResourceSelection {
        expected_path: request.resource.expected_resource_path,
        expected_binding: request.resource.expected_binding,
        line: 0,
        expected_raw_line: String::new(),
        source_path: Some(path.clone()),
    });
    plan_nested_rule_resource_edit(NestedRuleResourceEditRequest {
        navigation: NestedRuleResourceReadRequest {
            declaration: request.resource.declaration,
            selections,
            refresh: false,
        },
        expected_resource_path: path.canonicalize()?,
        expected_binding: request.expected_source_binding,
        content: request.content,
    })
}

fn resource_entries(source: &str, resource_type: &str) -> Result<Vec<profile::DomainSetEntry>> {
    match resource_type {
        "DOMAIN-SET" => profile::domain_set_entries(source),
        "RULE-SET" => profile::ruleset_resource_entries(source),
        _ => return Err(anyhow!("unsupported rule resource type")),
    }
    .map_err(|error| anyhow!(error))
}

fn plan_resource_edit(
    request: DomainSetEditRequest,
    expected_type: Option<&str>,
) -> Result<DomainSetEditPlan> {
    let (document, documents, _) =
        load(&request.declaration, expected_type, Some(&request.content))?;
    finish_resource_plan(
        document,
        documents,
        request.expected_resource_path,
        request.expected_binding,
        request.content,
    )
}

fn finish_resource_plan(
    document: RuleResourceDocument,
    mut documents: Vec<PolicyFileEdit>,
    expected_resource_path: PathBuf,
    expected_binding: String,
    content: String,
) -> Result<DomainSetEditPlan> {
    ensure!(!document.read_only, "managed rule resources are read-only");
    ensure!(
        document.path == expected_resource_path && document.binding == expected_binding,
        "rule resource or profile sources changed; reopen the editor"
    );
    if let Some(name) = document.ruleset_name.as_deref() {
        profile::validate_ruleset_source_edit(&document.content, &content, name)
            .map_err(anyhow::Error::msg)?;
    } else {
        let original_entries = resource_entries(&document.content, document.resource_type)?;
        let mut invalid = std::collections::BTreeMap::<&str, usize>::new();
        for entry in original_entries
            .iter()
            .filter(|entry| entry.error.is_some())
        {
            *invalid.entry(&entry.value).or_default() += 1;
        }
        for entry in resource_entries(&content, document.resource_type)? {
            if entry.error.is_some() {
                let count = invalid
                    .get_mut(entry.value.as_str())
                    .filter(|count| **count > 0)
                    .ok_or_else(|| anyhow!("rule resource edit introduces an invalid entry"))?;
                *count -= 1;
            }
        }
    }
    if let Some(existing) = documents
        .iter_mut()
        .find(|source| source.path == document.path)
    {
        ensure!(
            existing.original == document.content,
            "rule resource dependencies changed; reopen the editor"
        );
        existing.source = content;
    } else {
        documents.push(PolicyFileEdit {
            path: document.path,
            original: document.content,
            source: content,
        });
    }
    Ok(DomainSetEditPlan { documents })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retained_remote_rule_documents_are_bounded_without_changing_routing() {
        assert!(
            retain_remote_rule_documents(std::collections::HashMap::from([(
                "https://resource.example.test/rules".into(),
                "DOMAIN,example.test\n".into()
            )]))
            .is_some()
        );
        assert!(
            retain_remote_rule_documents(std::collections::HashMap::from([(
                "https://resource.example.test/rules".into(),
                "x".repeat(profile::DEFAULT_MAX_RULESET_SOURCE_BYTES + 1)
            )]))
            .is_none()
        );
    }

    #[test]
    fn builtin_resources_show_runtime_members_and_cannot_be_saved() {
        let temp = Fixture::new();
        let root = temp.path().join("Example.conf");
        std::fs::write(temp.path().join("lan"), "DOMAIN,file.example.test\n").unwrap();
        for (section, arg, header, raw) in [
            ("Rule", None, "[Rule]", "RULE-SET,lan,DIRECT\n"),
            (
                "Ruleset",
                Some("Outer"),
                "[Ruleset Outer]",
                "RULE-SET,lan\n",
            ),
            ("Host", None, "[Host]", "rule-set:lan = server:system\n"),
            ("Host", None, "[Host]", "domain-set:lan = server:system\n"),
        ] {
            let source = format!("{header}\n{raw}[Ruleset lan]\nDOMAIN,named.example.test\n");
            std::fs::write(&root, &source).unwrap();
            let request = RuleResourceReadRequest {
                path: root.clone(),
                source_path: root.clone(),
                section: section.into(),
                arg: arg.map(str::to_owned),
                line: 2,
                expected_raw_line: raw.into(),
                installed_dir: None,
            };
            let document = read_rule_resource(request.clone()).unwrap();
            let (_, members) = profile::builtin_ruleset("LAN").unwrap();
            assert_eq!(document.path, PathBuf::from("builtin:LAN"));
            assert!(document.read_only);
            assert_eq!(document.resource_type, "RULE-SET");
            assert_eq!(document.entries.len(), members.len());
            assert_eq!(document.content, format!("{}\n", members.join("\n")));
            assert!(document.entries.iter().all(|entry| entry.error.is_none()));
            assert!(
                plan_rule_resource_edit(RuleResourceEditRequest {
                    declaration: request.clone(),
                    expected_resource_path: document.path,
                    expected_binding: document.binding.clone(),
                    content: "DOMAIN,new.example.test\n".into(),
                })
                .is_err()
            );
            assert_eq!(std::fs::read_to_string(&root).unwrap(), source);
            std::fs::write(&root, format!("{source}# changed\n")).unwrap();
            assert_ne!(
                read_rule_resource(request.clone()).unwrap().binding,
                document.binding
            );
            let mut stale = request;
            stale.expected_raw_line = "RULE-SET,SYSTEM,DIRECT\n".into();
            assert!(read_rule_resource(stale).is_err());
        }
        assert!(profile::builtin_ruleset("SYSTEM").is_some());
        assert!(profile::builtin_ruleset("unknown").is_none());
    }

    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "spike-domain-set-editor-{}-{}",
                std::process::id(),
                rand::random::<u64>()
            ));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }
        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn named_resource_source_plans_preserve_split_sections_and_bind_dependencies() {
        let fixture = Fixture::new();
        let root = fixture.path().join("Example.conf");
        let first_dir = fixture.path().join("first");
        let second_dir = fixture.path().join("second");
        std::fs::create_dir(&first_dir).unwrap();
        std::fs::create_dir(&second_dir).unwrap();
        let first = first_dir.join("Part.conf");
        let second = second_dir.join("Part.conf");
        let source = "[Rule]\nRULE-SET,Shared,DIRECT\nFINAL,DIRECT\n[Ruleset Shared]\n#!include first/Part.conf\n#!include second/Part.conf\n";
        let first_content = "# retained\r\n[Ruleset Shared]\r\nDOMAIN,one.example.test #!MACOS-ONLY\r\n[Ruleset Other]\r\nDOMAIN,other.example.test\r\n";
        let second_content = "[Ruleset Shared]\nRULE-SET,Sibling.list\n";
        std::fs::write(&root, source).unwrap();
        std::fs::write(&first, first_content).unwrap();
        std::fs::write(&second, second_content).unwrap();
        let sibling = second_dir.join("Sibling.list");
        let added = first_dir.join("Added.list");
        std::fs::write(&sibling, "DOMAIN,sibling.example.test\n").unwrap();
        std::fs::write(&added, "DOMAIN,added.example.test\n").unwrap();
        let declaration = DomainSetReadRequest {
            path: root.clone(),
            source_path: root.clone(),
            section: "Rule".into(),
            arg: None,
            line: 2,
            expected_raw_line: "RULE-SET,Shared,DIRECT\n".into(),
            installed_dir: None,
        };
        let merged = read_rule_resource(declaration.clone()).unwrap();
        assert!(merged.read_only);
        let mut request = RuleResourceSourceRequest {
            declaration: declaration.clone(),
            selections: Vec::new(),
            expected_resource_path: merged.path.clone(),
            expected_binding: merged.binding.clone(),
            source_path: None,
        };
        let catalog = read_rule_resource_sources(request.clone()).unwrap();
        assert_eq!(catalog.sources.len(), 3);
        assert!(catalog.sources.iter().all(|source| !source.read_only));
        request.source_path = Some(first.clone());
        let selected = read_rule_resource_sources(request.clone())
            .unwrap()
            .document;
        assert!(!selected.read_only);
        assert_eq!(selected.content, first_content);
        let candidate = first_content.replace("DOMAIN,one.example.test", "RULE-SET,Added.list");
        let plan = plan_rule_resource_source_edit(RuleResourceSourceEditRequest {
            resource: request.clone(),
            expected_source_binding: selected.binding.clone(),
            content: candidate.clone(),
        })
        .unwrap();
        assert!(
            plan.documents
                .iter()
                .any(|document| document.path == added.canonicalize().unwrap())
        );
        assert!(
            plan.documents
                .iter()
                .any(|document| document.path == sibling.canonicalize().unwrap())
        );
        assert_eq!(
            plan.documents
                .iter()
                .filter(|document| document.original != document.source)
                .count(),
            1
        );
        assert_eq!(
            plan.documents
                .iter()
                .find(|document| document.path == first.canonicalize().unwrap())
                .unwrap()
                .source,
            candidate
        );
        assert_eq!(std::fs::read_to_string(&first).unwrap(), first_content);
        let source_choice = RuleResourceSelection {
            expected_path: merged.path.clone(),
            expected_binding: merged.binding.clone(),
            line: 0,
            expected_raw_line: String::new(),
            source_path: Some(second.clone()),
        };
        let mut chain = vec![source_choice];
        let physical = read_nested_rule_resource(NestedRuleResourceReadRequest {
            declaration: declaration.clone(),
            selections: chain.clone(),
            refresh: false,
        })
        .unwrap()
        .document;
        let member = &physical.entries[0];
        chain.push(RuleResourceSelection {
            expected_path: physical.path,
            expected_binding: physical.binding,
            line: member.line,
            expected_raw_line: member.raw_line.clone(),
            source_path: None,
        });
        let child = read_nested_rule_resource(NestedRuleResourceReadRequest {
            declaration: declaration.clone(),
            selections: chain.clone(),
            refresh: false,
        })
        .unwrap()
        .document;
        assert_eq!(child.path, sibling.canonicalize().unwrap());
        let child_plan = plan_nested_rule_resource_edit(NestedRuleResourceEditRequest {
            navigation: NestedRuleResourceReadRequest {
                declaration: declaration.clone(),
                selections: chain,
                refresh: false,
            },
            expected_resource_path: child.path,
            expected_binding: child.binding,
            content: "DOMAIN,changed.example.test\n".into(),
        })
        .unwrap();
        assert_eq!(
            child_plan
                .documents
                .iter()
                .filter(|document| document.original != document.source)
                .count(),
            1
        );
        let included = first_dir.join("Extra.conf");
        std::fs::write(&included, "[Ruleset Shared]\nDOMAIN,extra.example.test\n").unwrap();
        let include_candidate =
            first_content.replace("[Ruleset Other]", "#!include Extra.conf\r\n[Ruleset Other]");
        let include_plan = plan_rule_resource_source_edit(RuleResourceSourceEditRequest {
            resource: request.clone(),
            expected_source_binding: selected.binding.clone(),
            content: include_candidate,
        })
        .unwrap();
        assert!(
            include_plan
                .documents
                .iter()
                .any(|document| document.path == included.canonicalize().unwrap())
        );
        for candidate in [
            first_content.replace("DOMAIN,one.example.test", "RULE-SET,Shared"),
            first_content.replace("DOMAIN,one.example.test", "RULE-SET,Missing.list"),
            first_content.replace("other.example.test", "changed.example.test"),
        ] {
            assert!(
                plan_rule_resource_source_edit(RuleResourceSourceEditRequest {
                    resource: request.clone(),
                    expected_source_binding: selected.binding.clone(),
                    content: candidate
                })
                .is_err()
            );
        }
        let unrelated = fixture.path().join("Other.conf");
        std::fs::write(&unrelated, first_content).unwrap();
        let mut invalid = request.clone();
        invalid.source_path = Some(unrelated);
        assert!(read_rule_resource_sources(invalid).is_err());
        let mut invalid = request.clone();
        invalid.expected_binding = "stale".into();
        assert!(read_rule_resource_sources(invalid).is_err());
        assert!(
            plan_rule_resource_source_edit(RuleResourceSourceEditRequest {
                resource: request.clone(),
                expected_source_binding: "stale".into(),
                content: first_content.into()
            })
            .is_err()
        );
        std::fs::write(&second, second_content.replace("Sibling", "Changed")).unwrap();
        assert!(read_rule_resource_sources(request).is_err());
        assert_eq!(std::fs::read_to_string(&root).unwrap(), source);
    }

    #[test]
    fn named_resource_source_choices_preserve_managed_ancestors() {
        let fixture = Fixture::new();
        let root = fixture.path().join("Example.conf");
        std::fs::write(&root, "#!MANAGED-CONFIG https://config.example.test/profile\n[Rule]\nRULE-SET,First,DIRECT\nFINAL,DIRECT\n[Ruleset First]\nRULE-SET,Second\n[Ruleset Second]\nDOMAIN,example.test\n").unwrap();
        let declaration = DomainSetReadRequest {
            path: root.clone(),
            source_path: root.clone(),
            section: "Rule".into(),
            arg: None,
            line: 3,
            expected_raw_line: "RULE-SET,First,DIRECT\n".into(),
            installed_dir: None,
        };
        let first = read_rule_resource(declaration.clone()).unwrap();
        let member = &first.entries[0];
        let selections = vec![RuleResourceSelection {
            expected_path: first.path.clone(),
            source_path: None,
            expected_binding: first.binding.clone(),
            line: member.line,
            expected_raw_line: member.raw_line.clone(),
        }];
        let second = read_nested_rule_resource(NestedRuleResourceReadRequest {
            declaration: declaration.clone(),
            selections: selections.clone(),
            refresh: false,
        })
        .unwrap()
        .document;
        let request = RuleResourceSourceRequest {
            declaration,
            selections,
            expected_resource_path: second.path,
            expected_binding: second.binding,
            source_path: Some(root.clone()),
        };
        let sources = read_rule_resource_sources(request.clone()).unwrap();
        assert!(sources.sources.iter().all(|source| source.read_only));
        assert!(sources.document.read_only);
        assert!(
            plan_rule_resource_source_edit(RuleResourceSourceEditRequest {
                resource: request,
                expected_source_binding: sources.document.binding,
                content: sources.document.content
            })
            .is_err()
        );
    }

    #[test]
    fn nested_resource_navigation_binds_ancestors_and_child_plans() {
        let fixture = Fixture::new();
        let root = fixture.path().join("Example.conf");
        let directory = fixture.path().join("lists");
        std::fs::create_dir(&directory).unwrap();
        let outer = directory.join("Outer.list");
        let inner = directory.join("Inner.list");
        let domains = directory.join("Domains.list");
        std::fs::write(
            &root,
            "[Rule]\nRULE-SET,lists/Outer.list,DIRECT\nFINAL,DIRECT\n",
        )
        .unwrap();
        std::fs::write(
            &outer,
            "# retained\r\nRULE-SET,Inner.list\r\nRULE-SET,LAN\r\n",
        )
        .unwrap();
        std::fs::write(&inner, "DOMAIN-SET,Domains.list\nDOMAIN,example.test\n").unwrap();
        std::fs::write(&domains, ".example.test\r\n").unwrap();
        let declaration = DomainSetReadRequest {
            path: root.clone(),
            source_path: root.clone(),
            section: "Rule".into(),
            arg: None,
            line: 2,
            expected_raw_line: "RULE-SET,lists/Outer.list,DIRECT\n".into(),
            installed_dir: None,
        };
        let parent = read_rule_resource(declaration.clone()).unwrap();
        let select = |document: &RuleResourceDocument, line| RuleResourceSelection {
            source_path: None,
            expected_path: document.path.clone(),
            expected_binding: document.binding.clone(),
            line,
            expected_raw_line: document
                .entries
                .iter()
                .find(|entry| entry.line == line)
                .unwrap()
                .raw_line
                .clone(),
        };
        let selections = vec![select(&parent, 2)];
        let child = read_nested_rule_resource(NestedRuleResourceReadRequest {
            declaration: declaration.clone(),
            selections: selections.clone(),
            refresh: false,
        })
        .unwrap()
        .document;
        assert_eq!(child.path, inner.canonicalize().unwrap());
        let mut deep = selections.clone();
        deep.push(select(&child, 1));
        let leaf = read_nested_rule_resource(NestedRuleResourceReadRequest {
            declaration: declaration.clone(),
            selections: deep.clone(),
            refresh: false,
        })
        .unwrap()
        .document;
        assert_eq!(leaf.path, domains.canonicalize().unwrap());
        assert_eq!(leaf.resource_type, "DOMAIN-SET");
        let plan = plan_nested_rule_resource_edit(NestedRuleResourceEditRequest {
            navigation: NestedRuleResourceReadRequest {
                declaration: declaration.clone(),
                selections: deep.clone(),
                refresh: false,
            },
            expected_resource_path: leaf.path.clone(),
            expected_binding: leaf.binding.clone(),
            content: ".new.example.test\r\n".into(),
        })
        .unwrap();
        assert_eq!(
            plan.documents
                .iter()
                .filter(|document| document.original != document.source)
                .count(),
            1
        );
        assert!(
            plan.documents
                .iter()
                .any(|document| document.path == outer.canonicalize().unwrap())
        );
        assert!(
            plan.documents
                .iter()
                .any(|document| document.path == inner.canonicalize().unwrap())
        );
        let builtin = read_nested_rule_resource(NestedRuleResourceReadRequest {
            declaration: declaration.clone(),
            selections: vec![select(&parent, 3)],
            refresh: false,
        })
        .unwrap()
        .document;
        assert_eq!(builtin.path, PathBuf::from("builtin:LAN"));
        assert!(builtin.read_only);
        let mut stale = selections.clone();
        stale[0].expected_raw_line = "RULE-SET,Other.list\r\n".into();
        assert!(
            read_nested_rule_resource(NestedRuleResourceReadRequest {
                declaration: declaration.clone(),
                selections: stale,
                refresh: true,
            })
            .is_err()
        );
        std::fs::write(&inner, "DOMAIN,external.example.test\n").unwrap();
        assert!(
            read_nested_rule_resource(NestedRuleResourceReadRequest {
                declaration: declaration.clone(),
                selections: selections.clone(),
                refresh: false,
            })
            .is_err()
        );
        assert!(
            read_nested_rule_resource(NestedRuleResourceReadRequest {
                declaration,
                selections,
                refresh: true,
            })
            .is_ok()
        );
        assert_eq!(
            std::fs::read_to_string(domains).unwrap(),
            ".example.test\r\n"
        );
    }

    #[test]
    fn named_resources_navigate_same_file_sections_and_scope_bound_plans() {
        let fixture = Fixture::new();
        let root = fixture.path().join("Example.conf");
        let domains = fixture.path().join("Domains.list");
        let source = "# retained\r\n[Rule]\r\nRULE-SET,First,DIRECT\r\nFINAL,DIRECT\r\n[Ruleset First]\r\nRULE-SET,Second\r\n[Ruleset Second]\r\nDOMAIN-SET,Domains.list\r\nDOMAIN,example.test #!MACOS-ONLY\r\n";
        std::fs::write(&root, source).unwrap();
        std::fs::write(&domains, ".example.test\n").unwrap();
        for name in ["First", "Second"] {
            std::fs::write(fixture.path().join(name), "DOMAIN,file.example.test\n").unwrap();
        }
        let declaration = DomainSetReadRequest {
            path: root.clone(),
            source_path: root.clone(),
            section: "Rule".into(),
            arg: None,
            line: 3,
            expected_raw_line: "RULE-SET,First,DIRECT\r\n".into(),
            installed_dir: None,
        };
        let parent = read_rule_resource(declaration.clone()).unwrap();
        assert_eq!(parent.ruleset_name.as_deref(), Some("First"));
        assert!(!parent.read_only);
        assert_eq!(parent.entries.len(), 1);
        let selections = vec![RuleResourceSelection {
            expected_path: parent.path.clone(),
            source_path: None,
            expected_binding: parent.binding.clone(),
            line: 6,
            expected_raw_line: "RULE-SET,Second\r\n".into(),
        }];
        let child = read_nested_rule_resource(NestedRuleResourceReadRequest {
            declaration: declaration.clone(),
            selections: selections.clone(),
            refresh: false,
        })
        .unwrap()
        .document;
        assert_eq!(child.ruleset_name.as_deref(), Some("Second"));
        assert_eq!(child.path, parent.path);
        assert!(!child.read_only);
        let candidate = source.replace("DOMAIN,example.test", "DOMAIN,new.example.test");
        let plan = |content: &str| {
            plan_nested_rule_resource_edit(NestedRuleResourceEditRequest {
                navigation: NestedRuleResourceReadRequest {
                    declaration: declaration.clone(),
                    selections: selections.clone(),
                    refresh: false,
                },
                expected_resource_path: child.path.clone(),
                expected_binding: child.binding.clone(),
                content: content.into(),
            })
        };
        assert_eq!(
            plan(&candidate)
                .unwrap()
                .documents
                .iter()
                .find(|document| document.path == parent.path)
                .unwrap()
                .source,
            candidate
        );
        assert!(plan(&candidate.replace("FINAL,DIRECT", "FINAL,REJECT")).is_err());
        assert!(
            plan(&candidate.replace("DOMAIN-SET,Domains.list", "RULE-SET,Missing.list")).is_err()
        );
        assert_eq!(std::fs::read_to_string(&root).unwrap(), source);
        std::fs::write(&domains, ".external.example.test\n").unwrap();
        assert!(plan(&candidate).is_err());
    }

    #[test]
    fn named_module_and_snapshot_resources_are_read_only_and_never_choose_files() {
        let fixture = Fixture::new();
        let root = fixture.path().join("Example.conf");
        let module = fixture.path().join("feature.sgmodule");
        let source =
            "[Rule]\nRULE-SET,Feature,DIRECT\nFINAL,DIRECT\n[Module]\nExample = feature.sgmodule\n";
        std::fs::write(&root, source).unwrap();
        std::fs::write(&module, "[Ruleset Feature]\nDOMAIN,module.example.test\n").unwrap();
        std::fs::write(fixture.path().join("Feature"), "DOMAIN,file.example.test\n").unwrap();
        let declaration = DomainSetReadRequest {
            path: root.clone(),
            source_path: root.clone(),
            section: "Rule".into(),
            arg: None,
            line: 2,
            expected_raw_line: "RULE-SET,Feature,DIRECT\n".into(),
            installed_dir: None,
        };
        let document = read_rule_resource(declaration.clone()).unwrap();
        assert!(document.read_only);
        assert_eq!(document.ruleset_name.as_deref(), Some("Feature"));
        assert!(document.path.to_string_lossy().starts_with("named:"));
        assert!(document.content.contains("module.example.test"));
        assert!(!document.content.contains("file.example.test"));
        assert!(
            plan_rule_resource_edit(DomainSetEditRequest {
                declaration,
                expected_resource_path: document.path,
                expected_binding: document.binding,
                content: "[Ruleset Feature]\nDOMAIN,new.example.test\n".into()
            })
            .is_err()
        );
        let parsed = profile::parse_str(
            "[Rule]\nRULE-SET,First,DIRECT\n[Ruleset First]\nDOMAIN,snapshot.example.test\n",
            &Default::default(),
        )
        .unwrap();
        let request = RuleResourceViewRequest {
            section: "Rule".into(),
            arg: None,
            source_id: None,
            source_path: None,
            line: 2,
            expected_raw_line: "RULE-SET,First,DIRECT\n".into(),
            selections: Vec::new(),
        };
        let (_, value) = rule_resource_view_reference(&parsed, &request).unwrap();
        let snapshot = read_only_named_resource_document(&parsed, &request, &value)
            .unwrap()
            .unwrap();
        assert_eq!(snapshot.ruleset_name.as_deref(), Some("First"));
        assert!(snapshot.read_only);
        assert!(snapshot.content.contains("snapshot.example.test"));
    }

    #[tokio::test]
    async fn snapshot_navigation_binds_named_remote_and_builtin_descendants() {
        let remote = "https://rules.example.test/outer";
        let domains = "https://rules.example.test/domains";
        let parsed = profile::parse_str(&format!("[Rule]\nRULE-SET,First,DIRECT\n[Ruleset First]\nRULE-SET,Second\n[Ruleset Second]\nRULE-SET,{remote}\n"), &Default::default()).unwrap();
        let texts = std::collections::HashMap::from([
            (
                remote.to_owned(),
                format!(
                    "# retained\r\nDOMAIN-SET,{domains}\r\nRULE-SET,LAN\r\nRULE-SET,First\r\nRULE-SET,missing.list\r\n"
                ),
            ),
            (domains.to_owned(), ".example.test\r\n".to_owned()),
        ]);
        let read = |value: String| {
            std::future::ready(
                texts
                    .get(&value)
                    .cloned()
                    .ok_or_else(|| anyhow!("missing mock resource")),
            )
        };
        let mut request = RuleResourceViewRequest {
            section: "Rule".into(),
            arg: None,
            source_id: None,
            source_path: None,
            line: 2,
            expected_raw_line: "RULE-SET,First,DIRECT\n".into(),
            selections: Vec::new(),
        };
        let select = |document: &RuleResourceDocument, index: usize| {
            let entries = if document.ruleset_name.is_some() {
                named_entries(&document.content, document.ruleset_name.as_deref().unwrap()).unwrap()
            } else {
                resource_entries(&document.content, "RULE-SET").unwrap()
            };
            let entry = &entries[index];
            RuleResourceSelection {
                expected_path: document.path.clone(),
                source_path: None,
                expected_binding: document.binding.clone(),
                line: entry.line,
                expected_raw_line: entry.raw_line.clone(),
            }
        };
        let first = read_snapshot_rule_resource(&parsed, &request, read)
            .await
            .unwrap();
        request.selections.push(select(&first, 0));
        let second = read_snapshot_rule_resource(&parsed, &request, read)
            .await
            .unwrap();
        assert_eq!(second.ruleset_name.as_deref(), Some("Second"));
        request.selections.push(select(&second, 0));
        let outer = read_snapshot_rule_resource(&parsed, &request, read)
            .await
            .unwrap();
        let branch = request.clone();
        request.selections.push(select(&outer, 0));
        let leaf = read_snapshot_rule_resource(&parsed, &request, read)
            .await
            .unwrap();
        assert_eq!(leaf.resource_type, "DOMAIN-SET");
        assert_eq!(leaf.content, ".example.test\r\n");
        assert!(leaf.read_only);
        request = branch.clone();
        request.selections.push(select(&outer, 1));
        assert!(
            read_snapshot_rule_resource(&parsed, &request, read)
                .await
                .unwrap()
                .path
                .to_string_lossy()
                .starts_with("builtin:")
        );
        for index in [2, 3] {
            request = branch.clone();
            request.selections.push(select(&outer, index));
            assert!(
                read_snapshot_rule_resource(&parsed, &request, read)
                    .await
                    .is_err()
            );
        }
        request = branch.clone();
        request.selections[0].expected_binding = "stale".into();
        assert!(
            read_snapshot_rule_resource(&parsed, &request, read)
                .await
                .is_err()
        );
        request = branch.clone();
        request.selections[0].expected_raw_line = "stale".into();
        assert!(
            read_snapshot_rule_resource(&parsed, &request, read)
                .await
                .is_err()
        );
        request = branch;
        request.selections = vec![select(&first, 0); 17];
        assert!(
            read_snapshot_rule_resource(&parsed, &request, read)
                .await
                .is_err()
        );
    }

    #[test]
    fn nested_resources_preserve_namespace_and_ancestor_protection() {
        let fixture = Fixture::new();
        let root = fixture.path().join("Example.conf");
        let outer = fixture.path().join("Outer.list");
        std::fs::write(&root, "[Rule]\nRULE-SET,Outer.list,DIRECT\nFINAL,DIRECT\n[Ruleset Named]\nDOMAIN,named.example.test\n").unwrap();
        std::fs::write(fixture.path().join("Named"), "DOMAIN,file.example.test\n").unwrap();
        let declaration = DomainSetReadRequest {
            path: root.clone(),
            source_path: root.clone(),
            section: "Rule".into(),
            arg: None,
            line: 2,
            expected_raw_line: "RULE-SET,Outer.list,DIRECT\n".into(),
            installed_dir: None,
        };
        for value in [
            "Outer.list",
            "Example.conf",
            "https://resource.example.test/rules",
        ] {
            std::fs::write(&outer, format!("RULE-SET,{value}\n")).unwrap();
            let parent = read_rule_resource(declaration.clone()).unwrap();
            assert!(
                read_nested_rule_resource(NestedRuleResourceReadRequest {
                    declaration: declaration.clone(),
                    selections: vec![RuleResourceSelection {
                        source_path: None,
                        expected_path: parent.path,
                        expected_binding: parent.binding,
                        line: 1,
                        expected_raw_line: format!("RULE-SET,{value}\n"),
                    }],
                    refresh: false
                })
                .is_err()
            );
        }
        let nested = fixture.path().join("Child.list");
        std::fs::write(&nested, "DOMAIN,example.test\n").unwrap();
        std::fs::write(
            &outer,
            "#!MANAGED-CONFIG https://resource.example.test/rules\nRULE-SET,Child.list\n",
        )
        .unwrap();
        let parent = read_rule_resource(declaration.clone()).unwrap();
        let selections = vec![RuleResourceSelection {
            expected_path: parent.path,
            source_path: None,
            expected_binding: parent.binding,
            line: 2,
            expected_raw_line: "RULE-SET,Child.list\n".into(),
        }];
        let child = read_nested_rule_resource(NestedRuleResourceReadRequest {
            declaration: declaration.clone(),
            selections: selections.clone(),
            refresh: false,
        })
        .unwrap()
        .document;
        assert!(child.read_only);
        assert!(
            plan_nested_rule_resource_edit(NestedRuleResourceEditRequest {
                navigation: NestedRuleResourceReadRequest {
                    declaration,
                    selections,
                    refresh: true
                },
                expected_resource_path: child.path,
                expected_binding: child.binding,
                content: "DOMAIN,new.example.test\n".into()
            })
            .is_err()
        );
        assert_eq!(
            std::fs::read_to_string(nested).unwrap(),
            "DOMAIN,example.test\n"
        );
    }

    #[test]
    #[cfg(unix)]
    fn ruleset_aliases_reject_ambiguous_nested_dependency_paths() {
        let temp = Fixture::new();
        let actual = temp.path().join("actual");
        let first = temp.path().join("first");
        let second = temp.path().join("second");
        for directory in [&actual, &first, &second] {
            std::fs::create_dir(directory).unwrap();
        }
        let selected = actual.join("Rules.conf");
        let resource = actual.join("Main.list");
        let raw = "RULE-SET,Main.list,DIRECT\n";
        std::fs::write(&selected, format!("[Rule]\n{raw}")).unwrap();
        std::fs::write(&resource, "RULE-SET,Nested.list\n").unwrap();
        for directory in [&first, &second] {
            std::os::unix::fs::symlink(&selected, directory.join("Rules.conf")).unwrap();
            std::os::unix::fs::symlink(&resource, directory.join("Main.list")).unwrap();
            std::fs::write(directory.join("Nested.list"), "DOMAIN,example.test\n").unwrap();
        }
        let root = temp.path().join("Example.conf");
        std::fs::write(&root, "[Rule]\n#!include first/Rules.conf\nFINAL,DIRECT\n").unwrap();
        let request = DomainSetReadRequest {
            path: root.clone(),
            source_path: selected,
            section: "Rule".into(),
            arg: None,
            line: 2,
            expected_raw_line: raw.into(),
            installed_dir: None,
        };
        assert!(read_rule_resource(request.clone()).is_ok());
        std::fs::write(
            &root,
            "[Rule]\n#!include first/Rules.conf,second/Rules.conf\nFINAL,DIRECT\n",
        )
        .unwrap();
        assert!(read_rule_resource(request).is_err());
    }

    #[test]
    fn ruleset_plans_bind_existing_and_new_nested_local_dependencies() {
        let temp = Fixture::new();
        let child = temp.path().join("child");
        std::fs::create_dir(&child).unwrap();
        let root = temp.path().join("Example.conf");
        let selected = child.join("Rules.conf");
        let resource = child.join("Main.list");
        let nested = child.join("Nested.list");
        let added = child.join("Added.list");
        std::fs::write(&root, "[Rule]\n#!include child/Rules.conf\nFINAL,DIRECT\n").unwrap();
        let raw = "RULE-SET,Main.list,DIRECT\n";
        std::fs::write(&selected, format!("[Rule]\n{raw}")).unwrap();
        std::fs::write(
            &resource,
            "# retained\r\nRULE-SET,Nested.list\r\nDOMAIN,example.test,extended-matching\r\n",
        )
        .unwrap();
        std::fs::write(&nested, "DOMAIN,nested.example.test\n").unwrap();
        std::fs::write(&added, "DOMAIN,added.example.test\n").unwrap();
        let request = DomainSetReadRequest {
            path: root,
            source_path: selected,
            section: "Rule".into(),
            arg: None,
            line: 2,
            expected_raw_line: raw.into(),
            installed_dir: None,
        };
        let document = read_rule_resource(request.clone()).unwrap();
        assert_eq!(document.resource_type, "RULE-SET");
        assert_eq!(
            document.entries[1].definition.as_ref().unwrap().modifiers,
            ["extended-matching"]
        );
        assert!(read_domain_set_resource(request.clone()).is_err());
        let edit = |content: &str| DomainSetEditRequest {
            declaration: request.clone(),
            expected_resource_path: document.path.clone(),
            expected_binding: document.binding.clone(),
            content: content.into(),
        };
        let plan =
            plan_rule_resource_edit(edit("RULE-SET,Nested.list\nRULE-SET,Added.list\n")).unwrap();
        assert_eq!(plan.documents.len(), 5);
        for path in [&nested, &added] {
            let entry = plan
                .documents
                .iter()
                .find(|entry| entry.path == path.canonicalize().unwrap())
                .unwrap();
            assert_eq!(entry.original, entry.source);
            assert_eq!(entry.original, std::fs::read_to_string(path).unwrap());
        }
        assert_eq!(
            std::fs::read_to_string(&resource).unwrap(),
            document.content
        );
        assert!(plan_rule_resource_edit(edit("RULE-SET,Main.list\n")).is_err());
        assert!(plan_rule_resource_edit(edit("RULE-SET,Missing.list\n")).is_err());
        std::fs::write(&nested, "DOMAIN,changed.example.test\n").unwrap();
        assert!(plan_rule_resource_edit(edit("DOMAIN,new.example.test\n")).is_err());
    }

    #[test]
    fn ruleset_resource_declarations_use_rule_named_and_host_bindings() {
        let temp = Fixture::new();
        let path = temp.path().join("Example.conf");
        let resource = temp.path().join("Rules.list");
        std::fs::write(
            &resource,
            "DOMAIN,example.test\nIP-CIDR,192.0.2.0/24,no-resolve\n",
        )
        .unwrap();
        for (section, arg, header, raw) in [
            ("Rule", None, "[Rule]", "RULE-SET,Rules.list,DIRECT\n"),
            (
                "Ruleset",
                Some("Outer"),
                "[Ruleset Outer]",
                "RULE-SET,Rules.list\n",
            ),
            (
                "Host",
                None,
                "[Host]",
                "rule-set:Rules.list = server:system #!MACOS-ONLY\n",
            ),
        ] {
            let original = format!("{header}\n{raw}[Rule]\nFINAL,DIRECT\n");
            std::fs::write(&path, &original).unwrap();
            let request = DomainSetReadRequest {
                path: path.clone(),
                source_path: path.clone(),
                section: section.into(),
                arg: arg.map(str::to_owned),
                line: 2,
                expected_raw_line: raw.into(),
                installed_dir: None,
            };
            let document = read_rule_resource(request.clone()).unwrap();
            let plan = plan_rule_resource_edit(DomainSetEditRequest {
                declaration: request.clone(),
                expected_resource_path: document.path,
                expected_binding: document.binding,
                content: "DOMAIN,new.example.test\n".into(),
            })
            .unwrap();
            assert_eq!(plan.documents[0].source, original);
            std::fs::write(
                &path,
                format!("{original}[Ruleset Rules.list]\nDOMAIN,shadow.example.test\n"),
            )
            .unwrap();
            assert_eq!(
                read_rule_resource(request.clone())
                    .unwrap()
                    .ruleset_name
                    .as_deref(),
                Some("Rules.list")
            );
            std::fs::write(
                &path,
                format!("#!MANAGED-CONFIG https://config.example.test/main.conf\n{original}"),
            )
            .unwrap();
            let managed = DomainSetReadRequest { line: 3, ..request };
            assert!(read_rule_resource(managed).unwrap().read_only);
        }
    }

    #[test]
    fn host_resources_bind_mapping_actions_and_include_relative_paths() {
        let temp = Fixture::new();
        let child = temp.path().join("child");
        std::fs::create_dir(&child).unwrap();
        let path = temp.path().join("Example.conf");
        let selected = child.join("Hosts.conf");
        let resource = child.join("Domains.list");
        std::fs::write(
            &path,
            "[Host]\n#!include child/Hosts.conf\n[Rule]\nFINAL,DIRECT\n",
        )
        .unwrap();
        std::fs::write(&resource, "# retained\r\n.example.test\r\n").unwrap();
        for action in [
            "192.0.2.1, 2001:db8::1",
            "server:system",
            "script:MockResolver",
            "alias.example.test",
        ] {
            let raw = format!("  domain-set:Domains.list = {action} #!MACOS-ONLY\r\n");
            let original = format!("[Host]\r\n{raw}");
            std::fs::write(&selected, &original).unwrap();
            let request = DomainSetReadRequest {
                path: path.clone(),
                source_path: selected.clone(),
                section: "Host".into(),
                arg: None,
                line: 2,
                expected_raw_line: raw,
                installed_dir: None,
            };
            let document = read_domain_set_resource(request.clone()).unwrap();
            assert_eq!(document.path, resource.canonicalize().unwrap());
            let edit = || DomainSetEditRequest {
                declaration: request.clone(),
                expected_resource_path: document.path.clone(),
                expected_binding: document.binding.clone(),
                content: "# retained\r\n.new.example.test\r\n".into(),
            };
            let plan = plan_domain_set_resource_edit(edit()).unwrap();
            assert_eq!(plan.documents.len(), 3);
            assert!(plan.documents.iter().any(|file| {
                file.path == selected.canonicalize().unwrap()
                    && file.original == original
                    && file.source == original
            }));
            assert_eq!(
                std::fs::read_to_string(&resource).unwrap(),
                document.content
            );
            std::fs::write(
                &selected,
                "[Host]\r\n  domain-set:Domains.list = server:force-syslib #!MACOS-ONLY\r\n",
            )
            .unwrap();
            assert!(plan_domain_set_resource_edit(edit()).is_err());
        }
    }

    #[test]
    fn host_declarations_keep_named_remote_and_managed_boundaries() {
        let temp = Fixture::new();
        let path = temp.path().join("Example.conf");
        let resource = temp.path().join("Domains.list");
        std::fs::write(&resource, "example.test\n").unwrap();
        let request = |raw: &str, line| DomainSetReadRequest {
            path: path.clone(),
            source_path: path.clone(),
            section: "Host".into(),
            arg: None,
            line,
            expected_raw_line: raw.into(),
            installed_dir: None,
        };
        let raw = "DOMAIN-SET:Domains.list = server:system\n";
        std::fs::write(
            &path,
            format!("[Host]\n{raw}[Ruleset Domains.list]\nDOMAIN,shadow.example.test\n"),
        )
        .unwrap();
        assert!(read_domain_set_resource(request(raw, 2)).is_err());
        for raw in [
            "RULE-SET:Domains.list = 192.0.2.1\n",
            "example.test = 192.0.2.1\n",
            "DOMAIN-SET:https://sets.example.test/domains.list = script:MockResolver\n",
        ] {
            std::fs::write(&path, format!("[Host]\n{raw}")).unwrap();
            assert!(read_domain_set_resource(request(raw, 2)).is_err());
        }
        std::fs::write(
            &path,
            format!("#!MANAGED-CONFIG https://config.example.test/a.conf\n[Host]\n{raw}"),
        )
        .unwrap();
        let managed = request(raw, 3);
        let document = read_domain_set_resource(managed.clone()).unwrap();
        assert!(document.read_only);
        assert!(
            plan_domain_set_resource_edit(DomainSetEditRequest {
                declaration: managed,
                expected_resource_path: document.path,
                expected_binding: document.binding,
                content: "new.example.test\n".into(),
            })
            .is_err()
        );
        std::fs::write(&path, format!("[Host]\n{raw}")).unwrap();
        std::fs::write(
            &resource,
            "#!MANAGED-CONFIG https://sets.example.test/domains.list\nexample.test\n",
        )
        .unwrap();
        assert!(read_domain_set_resource(request(raw, 2)).unwrap().read_only);
    }

    #[test]
    fn binds_include_relative_resource_and_rejects_changed_context() {
        let temp = Fixture::new();
        let child = temp.path().join("child");
        std::fs::create_dir(&child).unwrap();
        let path = temp.path().join("Example.conf");
        let selected = child.join("Rules.conf");
        let resource = child.join("Domains.list");
        std::fs::write(&path, "[Rule]\n#!include child/Rules.conf\nFINAL,DIRECT\n").unwrap();
        let raw = "DOMAIN-SET,Domains.list,DIRECT\n";
        std::fs::write(&selected, format!("[Rule]\n{raw}")).unwrap();
        std::fs::write(&resource, "# comment\n.example.test\n").unwrap();
        let request = DomainSetReadRequest {
            path: path.clone(),
            source_path: selected,
            section: "Rule".into(),
            arg: None,
            line: 2,
            expected_raw_line: raw.into(),
            installed_dir: None,
        };
        let document = read_domain_set_resource(request.clone()).unwrap();
        assert_eq!(document.path, resource.canonicalize().unwrap());
        let plan_request = || DomainSetEditRequest {
            declaration: request.clone(),
            expected_resource_path: document.path.clone(),
            expected_binding: document.binding.clone(),
            content: "# comment\n.new.example.test\n".into(),
        };
        let plan = plan_domain_set_resource_edit(plan_request()).unwrap();
        assert_eq!(plan.documents.len(), 3);
        assert_eq!(
            std::fs::read_to_string(&resource).unwrap(),
            document.content
        );
        std::fs::write(
            &path,
            "# external change\n[Rule]\n#!include child/Rules.conf\nFINAL,DIRECT\n",
        )
        .unwrap();
        assert!(plan_domain_set_resource_edit(plan_request()).is_err());
        std::fs::write(&resource, "external.example.test\n").unwrap();
        assert!(plan_domain_set_resource_edit(plan_request()).is_err());
    }

    #[test]
    fn managed_named_and_remote_declarations_keep_their_boundaries() {
        let temp = Fixture::new();
        let path = temp.path().join("Example.conf");
        let resource = temp.path().join("Domains.list");
        std::fs::write(&resource, "example.test\ninvalid,old\n").unwrap();
        let raw = "DOMAIN-SET,Domains.list\r\n";
        std::fs::write(
            &path,
            format!("[Ruleset First]\r\n{raw}[Rule]\r\nFINAL,DIRECT\r\n"),
        )
        .unwrap();
        let request = DomainSetReadRequest {
            path: path.clone(),
            source_path: path.clone(),
            section: "Ruleset".into(),
            arg: Some("First".into()),
            line: 2,
            expected_raw_line: raw.into(),
            installed_dir: None,
        };
        let document = read_domain_set_resource(request.clone()).unwrap();
        let edit = |content| DomainSetEditRequest {
            declaration: request.clone(),
            expected_resource_path: document.path.clone(),
            expected_binding: document.binding.clone(),
            content,
        };
        assert!(
            plan_domain_set_resource_edit(edit("changed.example.test\ninvalid,old\n".into()))
                .is_ok()
        );
        assert!(plan_domain_set_resource_edit(edit("invalid,new\n".into())).is_err());
        std::fs::write(
            &path,
            format!(
                "[Ruleset First]\r\n{raw}[Ruleset Domains.list]\r\nDOMAIN,shadow.example.test\r\n"
            ),
        )
        .unwrap();
        assert!(read_domain_set_resource(request.clone()).is_err());
        std::fs::write(
            &path,
            format!("[Ruleset First]\r\n{raw}[Rule]\r\nFINAL,DIRECT\r\n"),
        )
        .unwrap();
        let mut stale = request.clone();
        stale.expected_raw_line = raw.trim().into();
        assert!(read_domain_set_resource(stale).is_err());
        std::fs::write(
            &path,
            format!(
                "#!MANAGED-CONFIG https://config.example.test/a.conf\r\n[Ruleset First]\r\n{raw}"
            ),
        )
        .unwrap();
        let mut managed = request.clone();
        managed.line = 3;
        let doc = read_domain_set_resource(managed.clone()).unwrap();
        assert!(doc.read_only);
        assert!(
            plan_domain_set_resource_edit(DomainSetEditRequest {
                declaration: managed,
                expected_resource_path: doc.path,
                expected_binding: doc.binding,
                content: "new.example.test\n".into()
            })
            .is_err()
        );
        let remote = "DOMAIN-SET,https://sets.example.test/domains.list\n";
        std::fs::write(&path, format!("[Ruleset First]\n{remote}")).unwrap();
        let mut remote_request = request;
        remote_request.expected_raw_line = remote.into();
        assert!(
            read_domain_set_resource(remote_request)
                .err()
                .unwrap()
                .to_string()
                .contains("remote rule resources cannot be edited as local files")
        );
    }

    #[test]
    #[cfg(unix)]
    fn symlinked_declarations_keep_runtime_relative_path_resolution() {
        let temp = Fixture::new();
        let actual = temp.path().join("actual");
        let alias = temp.path().join("alias");
        std::fs::create_dir(&actual).unwrap();
        std::fs::create_dir(&alias).unwrap();
        let source = actual.join("Rules.conf");
        let raw = "DOMAIN-SET,Domains.list,DIRECT\n";
        std::fs::write(&source, format!("[Rule]\n{raw}")).unwrap();
        std::os::unix::fs::symlink(&source, alias.join("Rules.conf")).unwrap();
        std::fs::write(actual.join("Domains.list"), "wrong.example.test\n").unwrap();
        std::fs::write(alias.join("Domains.list"), "right.example.test\n").unwrap();
        let root = temp.path().join("Example.conf");
        std::fs::write(&root, "[Rule]\n#!include alias/Rules.conf\nFINAL,DIRECT\n").unwrap();
        let request = DomainSetReadRequest {
            path: root.clone(),
            source_path: source,
            section: "Rule".into(),
            arg: None,
            line: 2,
            expected_raw_line: raw.into(),
            installed_dir: None,
        };
        let document = read_domain_set_resource(request.clone()).unwrap();
        assert_eq!(document.content, "right.example.test\n");
        std::fs::write(
            &root,
            "[Rule]\n#!include alias/Rules.conf,actual/Rules.conf\nFINAL,DIRECT\n",
        )
        .unwrap();
        assert!(read_domain_set_resource(request).is_err());
    }

    #[test]
    fn module_names_and_content_are_part_of_the_resource_binding() {
        let temp = Fixture::new();
        let path = temp.path().join("Example.conf");
        let resource = temp.path().join("Domains.list");
        let module = temp.path().join("feature.sgmodule");
        let raw = "DOMAIN-SET,Domains.list,DIRECT\n";
        std::fs::write(
            &path,
            format!("[Rule]\n{raw}FINAL,DIRECT\n[Module]\nFeature = feature.sgmodule\n"),
        )
        .unwrap();
        std::fs::write(&resource, "example.test\n").unwrap();
        std::fs::write(&module, "[Ruleset Other]\nDOMAIN,other.example.test\n").unwrap();
        let request = DomainSetReadRequest {
            path: path.clone(),
            source_path: path,
            section: "Rule".into(),
            arg: None,
            line: 2,
            expected_raw_line: raw.into(),
            installed_dir: None,
        };
        let doc = read_domain_set_resource(request.clone()).unwrap();
        let edit = || DomainSetEditRequest {
            declaration: request.clone(),
            expected_resource_path: doc.path.clone(),
            expected_binding: doc.binding.clone(),
            content: "new.example.test\n".into(),
        };
        assert_eq!(
            plan_domain_set_resource_edit(edit())
                .unwrap()
                .documents
                .len(),
            3
        );
        std::fs::write(
            &module,
            "# changed\n[Ruleset Other]\nDOMAIN,other.example.test\n",
        )
        .unwrap();
        assert!(plan_domain_set_resource_edit(edit()).is_err());
        std::fs::write(
            &module,
            "[Ruleset Domains.list]\nDOMAIN,shadow.example.test\n",
        )
        .unwrap();
        assert!(read_domain_set_resource(request).is_err());
    }
}
