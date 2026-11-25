use super::*;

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
    assert!(plan(&candidate.replace("DOMAIN-SET,Domains.list", "RULE-SET,Missing.list")).is_err());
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
        plan_domain_set_resource_edit(edit("changed.example.test\ninvalid,old\n".into())).is_ok()
    );
    assert!(plan_domain_set_resource_edit(edit("invalid,new\n".into())).is_err());
    std::fs::write(
        &path,
        format!("[Ruleset First]\r\n{raw}[Ruleset Domains.list]\r\nDOMAIN,shadow.example.test\r\n"),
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
        format!("#!MANAGED-CONFIG https://config.example.test/a.conf\r\n[Ruleset First]\r\n{raw}"),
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
