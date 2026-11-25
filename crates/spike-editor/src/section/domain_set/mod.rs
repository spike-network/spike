//! Local DOMAIN-SET resource plans bound to physical declarations and source snapshots.

use crate::profile::{self, PolicyFileEdit};
use anyhow::{Result, anyhow, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::PathBuf;

mod snapshot;
pub(crate) use snapshot::*;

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

#[derive(Deserialize, Serialize)]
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

#[derive(Serialize)]
pub struct DomainSetEditPlan {
    pub documents: Vec<PolicyFileEdit>,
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
mod tests;
