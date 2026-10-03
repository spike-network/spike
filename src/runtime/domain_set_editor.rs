//! Local DOMAIN-SET resource plans bound to physical declarations and source snapshots.

use crate::profile::{self, PolicyFileEdit};
use anyhow::{Result, anyhow, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::PathBuf;

#[derive(Clone, Deserialize)]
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
pub struct DomainSetDocument {
    pub path: PathBuf,
    pub content: String,
    pub binding: String,
    pub read_only: bool,
    pub entries: Vec<profile::DomainSetEntry>,
}

#[derive(Serialize)]
pub struct DomainSetEditPlan {
    pub documents: Vec<PolicyFileEdit>,
}

fn read_text(path: &std::path::Path) -> Result<String> {
    let file = std::fs::File::open(path)?;
    ensure!(
        file.metadata()?.is_file(),
        "domain set resource must be a regular file"
    );
    let mut bytes = Vec::new();
    file.take(8 * 1024 * 1024 + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= 8 * 1024 * 1024,
        "domain set resource exceeds the size limit"
    );
    String::from_utf8(bytes).map_err(|_| anyhow!("domain set resource must be UTF-8 text"))
}

fn load(request: &DomainSetReadRequest) -> Result<(DomainSetDocument, Vec<PolicyFileEdit>)> {
    ensure!(
        matches!(request.section.as_str(), "Rule" | "Ruleset" | "Host"),
        "domain set declaration must be in Rule, Ruleset, or Host"
    );
    ensure!(
        request.line > 0,
        "domain set declaration line must be positive"
    );
    let catalog = profile::profile_section_source_catalog(
        &request.path,
        &request.section,
        request.arg.as_deref(),
    )
    .map_err(|error| anyhow!(error))?;
    ensure!(
        !catalog.has_remote_sources,
        "domain set editing requires a resolved local configuration namespace"
    );
    let selected = request.source_path.canonicalize()?;
    let physical = catalog
        .sources
        .iter()
        .find(|source| source.path == selected)
        .ok_or_else(|| anyhow!("domain set declaration is not part of this profile"))?;
    let source = &catalog
        .documents
        .iter()
        .find(|document| document.path == selected)
        .ok_or_else(|| anyhow!("domain set declaration source is missing"))?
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
            .ok_or_else(|| anyhow!("domain set declaration moved or was removed"))?;
        let definition = entry
            .definition
            .ok_or_else(|| anyhow!("invalid domain set declaration"))?;
        (entry.raw_line, definition.rule_type, definition.value)
    } else if request.section == "Host" {
        let entry = profile::host_profile_entries(source)
            .map_err(|error| anyhow!(error))?
            .into_iter()
            .find(|entry| entry.line == request.line)
            .ok_or_else(|| anyhow!("domain set declaration moved or was removed"))?;
        let (set_type, reference) = profile::host_set_reference(&entry.definition.name)
            .ok_or_else(|| anyhow!("selected declaration does not reference a domain set"))?;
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
            .ok_or_else(|| anyhow!("domain set declaration moved or was removed"))?;
        let definition = entry
            .definition
            .ok_or_else(|| anyhow!("invalid domain set declaration"))?;
        (entry.raw_line, definition.rule_type, definition.value)
    };
    ensure!(
        raw_line == request.expected_raw_line,
        "domain set declaration changed; reopen the editor"
    );
    ensure!(
        rule_type.eq_ignore_ascii_case("DOMAIN-SET"),
        "selected declaration does not reference a domain set"
    );
    let value = value.ok_or_else(|| anyhow!("domain set resource path is missing"))?;
    ensure!(
        !super::provider::remote_cache::looks_like_url(&value),
        "remote domain sets cannot be edited as local files"
    );
    let base = request
        .path
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."));
    let expanded = profile::parse_file(&request.path, &profile::ParseOptions::default())?;
    let module_sources = profile::resolve_profile_module_sources(
        &expanded,
        &request.path,
        &profile::ParseOptions::default(),
        request.installed_dir.as_deref(),
    )?;
    let mut module_documents = Vec::new();
    let mut module_bytes = 0usize;
    for module in &module_sources {
        let path = module.path.canonicalize()?;
        let original = read_text(&path)?;
        module_bytes = module_bytes.saturating_add(original.len());
        ensure!(
            original.len() <= 1024 * 1024 && module_bytes <= 8 * 1024 * 1024,
            "domain set module sources exceed the size limit"
        );
        module_documents.push(PolicyFileEdit {
            path,
            source: original.clone(),
            original,
        });
    }
    let expanded = profile::apply_profile_modules_with_sources(
        expanded,
        &request.path,
        &profile::ParseOptions::default(),
        request.installed_dir.as_deref(),
        &Default::default(),
        &Default::default(),
        &Default::default(),
    )?;
    ensure!(
        !profile::BUILTIN_RULESETS
            .iter()
            .any(|name| name.eq_ignore_ascii_case(&value))
            && !expanded.sections_named("Ruleset").any(|section| section
                .arg
                .as_deref()
                .is_some_and(|name| name.eq_ignore_ascii_case(&value))),
        "this domain set reference resolves to a named ruleset; use the ruleset editor"
    );
    let mut logical_resources = Vec::new();
    for section in expanded
        .sections
        .iter()
        .filter(|section| section.name == request.section && section.arg == request.arg)
    {
        for entry in &section.entries {
            if entry.line() == request.line
                && let Some(file) = entry.file()
                && file.canonicalize()? == selected
            {
                logical_resources.push(profile::resolve_ruleset_local_path(
                    base,
                    Some(file),
                    &value,
                ));
            }
        }
    }
    ensure!(
        !logical_resources.is_empty(),
        "domain set declaration moved or was removed"
    );
    let path = logical_resources[0].canonicalize()?;
    ensure!(
        !module_documents
            .iter()
            .any(|document| document.path == path),
        "a profile document cannot be edited as a domain set"
    );
    for logical in &logical_resources {
        ensure!(
            logical.canonicalize()? == path,
            "domain set resource has ambiguous source paths"
        );
    }
    ensure!(
        !catalog
            .documents
            .iter()
            .any(|document| document.path == path),
        "a profile document cannot be edited as a domain set"
    );
    let content = read_text(&path)?;
    let entries = profile::domain_set_entries(&content).map_err(|error| anyhow!(error))?;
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
        "domain set resource changed; reopen the editor"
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
    Ok((
        DomainSetDocument {
            path,
            content,
            binding: hex::encode(digest.finalize()),
            read_only,
            entries,
        },
        documents,
    ))
}

pub fn read_domain_set_resource(request: DomainSetReadRequest) -> Result<DomainSetDocument> {
    Ok(load(&request)?.0)
}

pub fn plan_domain_set_resource_edit(request: DomainSetEditRequest) -> Result<DomainSetEditPlan> {
    let (document, mut documents) = load(&request.declaration)?;
    ensure!(
        !document.read_only,
        "managed domain set sources are read-only"
    );
    ensure!(
        document.path == request.expected_resource_path
            && document.binding == request.expected_binding,
        "domain set or profile sources changed; reopen the editor"
    );
    let original_entries =
        profile::domain_set_entries(&document.content).map_err(|error| anyhow!(error))?;
    let mut invalid = std::collections::BTreeMap::<&str, usize>::new();
    for entry in original_entries
        .iter()
        .filter(|entry| entry.error.is_some())
    {
        *invalid.entry(&entry.value).or_default() += 1;
    }
    for entry in profile::domain_set_entries(&request.content).map_err(|error| anyhow!(error))? {
        if entry.error.is_some() {
            let count = invalid
                .get_mut(entry.value.as_str())
                .filter(|count| **count > 0)
                .ok_or_else(|| anyhow!("domain set edit introduces an invalid entry"))?;
            *count -= 1;
        }
    }
    documents.push(PolicyFileEdit {
        path: document.path,
        original: document.content,
        source: request.content,
    });
    Ok(DomainSetEditPlan { documents })
}

#[cfg(test)]
mod tests {
    use super::*;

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
                .contains("remote domain sets cannot be edited as local files")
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
