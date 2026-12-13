//! Local DOMAIN-SET resource plans bound to physical declarations and source snapshots.

use crate::profile::{self, PolicyFileEdit};
use anyhow::{Result, anyhow, ensure};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::PathBuf;

use super::*;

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
        let (next_kind, next_value) = extract_nested_resource_ref(&entries, selection)?;
        kind = next_kind;
        value = next_value.to_owned();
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
    let (resource_type, value) = extract_rule_resource_declaration(
        &source,
        &request.section,
        request.arg.as_deref(),
        request.line,
        &request.expected_raw_line,
        None,
    )?;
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

pub(super) fn named_ruleset_name(
    profile: &profile::Profile,
    value: &str,
) -> Result<Option<String>> {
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

pub(super) fn named_entries(content: &str, name: &str) -> Result<Vec<profile::DomainSetEntry>> {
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
            comment: entry.comment,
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

pub(super) fn named_resource_document(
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
    merge_documents(
        documents,
        catalog.documents,
        "profile sources changed; reopen the editor",
    )?;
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

pub(super) fn extract_rule_resource_declaration(
    source: &str,
    section: &str,
    arg: Option<&str>,
    line: usize,
    expected_raw_line: &str,
    expected_type: Option<&str>,
) -> Result<(&'static str, String)> {
    let (raw_line, rule_type, value) = if section == "Ruleset" {
        let name = arg.ok_or_else(|| anyhow!("ruleset name is required"))?;
        let entry = profile::ruleset_profile_entries(source, name)
            .map_err(anyhow::Error::msg)?
            .into_iter()
            .find(|entry| entry.line == line)
            .ok_or_else(|| anyhow!("rule resource declaration moved or was removed"))?;
        let definition = entry
            .definition
            .ok_or_else(|| anyhow!("invalid rule resource declaration"))?;
        (entry.raw_line, definition.rule_type, definition.value)
    } else if section == "Host" {
        let entry = profile::host_profile_entries(source)
            .map_err(anyhow::Error::msg)?
            .into_iter()
            .find(|entry| entry.line == line)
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
            .map_err(anyhow::Error::msg)?
            .into_iter()
            .find(|entry| entry.line == line)
            .ok_or_else(|| anyhow!("rule resource declaration moved or was removed"))?;
        let definition = entry
            .definition
            .ok_or_else(|| anyhow!("invalid rule resource declaration"))?;
        (entry.raw_line, definition.rule_type, definition.value)
    };
    ensure!(
        raw_line == expected_raw_line,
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
    Ok((resource_type, value))
}

pub(super) fn extract_nested_resource_ref<'a>(
    entries: &'a [profile::DomainSetEntry],
    selection: &RuleResourceSelection,
) -> Result<(&'static str, &'a str)> {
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
        .as_deref()
        .ok_or_else(|| anyhow!("rule resource path is missing"))?;
    Ok((kind, value))
}

pub(super) fn verify_catalog_and_digest(
    request: &DomainSetReadRequest,
    catalog_documents: &[PolicyFileEdit],
    module_documents: &[PolicyFileEdit],
    logical_resources: Option<&[PathBuf]>,
    path: &std::path::Path,
    content: &str,
) -> Result<String> {
    let current = profile::profile_section_source_catalog(
        &request.path,
        &request.section,
        request.arg.as_deref(),
    )
    .map_err(|error| anyhow!(error))?;
    ensure!(
        catalog_documents.len() == current.documents.len()
            && catalog_documents
                .iter()
                .zip(&current.documents)
                .all(|(before, after)| before.path == after.path
                    && before.original == after.original),
        "profile sources changed; reopen the editor"
    );
    if let Some(logical_resources) = logical_resources {
        ensure!(
            logical_resources
                .iter()
                .all(|logical| logical.canonicalize().is_ok_and(|current| current == path))
                && read_text(path)? == content,
            "rule resource changed; reopen the editor"
        );
    }
    let mut digest = Sha256::new();
    for document in catalog_documents {
        if logical_resources.is_none() {
            ensure!(
                read_text(&document.path)? == document.original,
                "profile sources changed; reopen the editor"
            );
        }
        digest.update(document.path.as_os_str().as_encoded_bytes());
        digest.update([0]);
        digest.update(Sha256::digest(document.original.as_bytes()));
    }
    for document in module_documents {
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
    Ok(hex::encode(digest.finalize()))
}

pub(super) fn merge_documents(
    documents: &mut Vec<PolicyFileEdit>,
    dependencies: Vec<PolicyFileEdit>,
    error: &str,
) -> Result<()> {
    for dependency in dependencies {
        if let Some(existing) = documents
            .iter()
            .find(|source| source.path == dependency.path)
        {
            ensure!(existing.original == dependency.original, "{error}");
        } else {
            documents.push(dependency);
        }
    }
    Ok(())
}

pub(super) fn merge_dependencies(
    documents: &mut Vec<PolicyFileEdit>,
    dependencies: Vec<PolicyFileEdit>,
) -> Result<()> {
    merge_documents(
        documents,
        dependencies,
        "rule resource dependencies changed; reopen the editor",
    )
}

pub(super) fn named_candidate_dependencies(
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

pub(super) fn read_text(path: &std::path::Path) -> Result<String> {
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

pub(super) fn snapshot_dependencies(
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
