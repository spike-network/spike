use super::*;

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "spike-wildcard-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn write(&self, name: &str, source: &str) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, source).unwrap();
        path
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn imports_named_sections_in_order_with_physical_origins() {
    let f = Fixture::new();
    for section in ["Ruleset", "WireGuard", "Tailscale"] {
        let child = f.write(
            "child.dconf",
            &format!(
                "[{section} Alpha]\nkey=first\n[General]\n#!include missing.conf\n\
                 [{section} Beta]\nkey=second\n"
            ),
        );
        let root = f.write(
            "root.conf",
            &format!(
                "[{section} Before]\n[{section} *]\n#!include child.dconf\n[{section} After]\n"
            ),
        );
        let p = parse_file(&root, &ParseOptions::default()).unwrap();
        assert_eq!(
            p.sections
                .iter()
                .filter_map(|s| s.arg.as_deref())
                .collect::<Vec<_>>(),
            ["Before", "Alpha", "Beta", "After"]
        );
        assert_eq!(p.sections[1].file.as_ref(), Some(&child));
        assert_eq!(p.sections[1].entries[0].file(), Some(&child));
        assert_eq!(p.sections[1].line, 1);
        assert_eq!(p.sections[2].line, 5);
    }
}

#[test]
fn wildcard_comments_remain_available_when_requested() {
    let f = Fixture::new();
    f.write(
        "child.dconf",
        "[Ruleset Alpha]\n# child comment\nDOMAIN,alpha.example.test\n",
    );
    let root = f.write(
        "root.conf",
        "[Ruleset *]\n# root comment\n#!include child.dconf # include comment\n",
    );
    let p = parse_file(
        root,
        &ParseOptions {
            keep_comments: true,
            ..Default::default()
        },
    )
    .unwrap();
    let comments: Vec<_> = p
        .sections
        .iter()
        .flat_map(|section| &section.entries)
        .filter_map(|entry| match entry {
            Entry::Comment { text, .. } => Some(text.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(
        comments,
        ["# root comment", "# include comment", "# child comment"]
    );
    assert_eq!(
        crate::profile::profile_named_section_names(&p, "Ruleset").unwrap(),
        ["Alpha"]
    );
}

#[test]
fn nested_wildcards_and_exact_includes_preserve_conditions_without_evaluation() {
    let f = Fixture::new();
    let leaf = f.write("leaf.dconf", "[Ruleset Alpha]\nDOMAIN,alpha.example.test\n");
    f.write(
        "child.dconf",
        "[Ruleset *]\n#!include leaf.dconf #!MACOS-ONLY\n\
         [Ruleset Beta]\n#!include beta.dconf\n",
    );
    f.write("beta.dconf", "[Ruleset Beta]\nDOMAIN,beta.example.test\n");
    let root = f.write(
        "root.conf",
        "[Ruleset *]\n#!include child.dconf #!REQUIREMENT mock-feature\n",
    );
    let p = parse_file(&root, &ParseOptions::default()).unwrap();
    assert_eq!(p.sections.len(), 2);
    assert_eq!(p.sections[0].arg.as_deref(), Some("Alpha"));
    assert_eq!(p.sections[1].arg.as_deref(), Some("Beta"));
    assert_eq!(p.include_requirements.len(), 2);
    assert_eq!(p.include_requirements[1].parent, Some(0));
    assert!(
        p.include_requirements[0]
            .entries
            .contains(&(leaf.clone(), 2))
    );
    assert!(p.include_requirements[1].entries.contains(&(leaf, 2)));
}

#[test]
fn wildcard_conflicts_fail_without_changing_ordinary_repeated_blocks() {
    let f = Fixture::new();
    f.write(
        "child.dconf",
        "[Ruleset Alpha]\nDOMAIN,alpha.example.test\n",
    );
    for source in [
        "[Ruleset Alpha]\n[Ruleset *]\n#!include child.dconf\n",
        "[Ruleset *]\n#!include child.dconf\n[Ruleset Alpha]\n",
        "[Ruleset *]\n#!include child.dconf\n[Ruleset alpha]\n",
        "[Ruleset *]\n#!include child.dconf, child.dconf\n",
    ] {
        let root = f.write("root.conf", source);
        assert!(
            parse_file(root, &ParseOptions::default())
                .unwrap_err()
                .to_string()
                .contains("duplicate wildcard-imported section")
        );
    }
    let root = f.write("root.conf", "[Ruleset Alpha]\n[Ruleset Alpha]\n");
    assert_eq!(
        parse_file(root, &ParseOptions::default())
            .unwrap()
            .sections
            .len(),
        2
    );
}

#[test]
fn wildcard_bodies_are_include_only_and_unexpanded_links_remain_visible() {
    for section in ["Ruleset", "WireGuard", "Tailscale"] {
        assert!(
            parse_str(
                &format!("[{section} *]\nkey=value\n"),
                &ParseOptions::default()
            )
            .is_err()
        );
        let p = parse_str(
            &format!("[{section} *]\n#!include https://source.example.test/shared.conf\n"),
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(matches!(p.sections[0].entries[0], Entry::Include { .. }));
        assert!(
            crate::profile::profile_named_section_names(&p, section)
                .unwrap()
                .is_empty()
        );
    }
    // Asterisk has no special meaning in other section types.
    assert!(parse_str("[Unknown *]\nkey=value\n", &ParseOptions::default()).is_ok());
}

#[test]
fn remote_wildcard_uses_bound_documents_and_nested_exact_selectors() {
    let f = Fixture::new();
    let root = f.write(
        "root.conf",
        "[Ruleset *]\n#!include https://source.example.test/shared.conf\n",
    );
    let docs = HashMap::from([
        ("https://source.example.test/shared.conf".into(), RemoteIncludeDocument {
            source: PathBuf::from("https://source.example.test/shared.conf"),
            text: "[Ruleset Alpha]\n#!include alpha.conf\n[General]\n#!include unused.conf\n[Ruleset Beta]\nDOMAIN,beta.example.test\n".into(),
        }),
        ("https://source.example.test/alpha.conf".into(), RemoteIncludeDocument {
            source: PathBuf::from("https://source.example.test/alpha.conf"),
            text: "[Ruleset Alpha]\nDOMAIN,alpha.example.test\n[Ruleset Unused]\n#!include unused.conf\n".into(),
        }),
    ]);
    let p = parse_file_with_remote_includes(&root, &ParseOptions::default(), docs).unwrap();
    assert_eq!(
        p.sections
            .iter()
            .filter_map(|s| s.arg.as_deref())
            .collect::<Vec<_>>(),
        ["Alpha", "Beta"]
    );
    assert_eq!(
        p.sections[0].entries[0].file().unwrap().to_str(),
        Some("https://source.example.test/alpha.conf")
    );
}

#[test]
fn wildcard_includes_keep_cycle_depth_and_missing_section_checks() {
    let f = Fixture::new();
    let root = f.write("root.conf", "[Ruleset *]\n#!include child.dconf\n");
    f.write("child.dconf", "[Ruleset *]\n#!include root.conf\n");
    assert!(
        parse_file(&root, &ParseOptions::default())
            .unwrap_err()
            .to_string()
            .contains("The include creates a cycle")
    );
    f.write("child.dconf", "[Ruleset Alpha]\n");
    assert!(
        parse_file(
            &root,
            &ParseOptions {
                max_include_depth: 0,
                ..Default::default()
            }
        )
        .is_err()
    );
    f.write("child.dconf", "[General]\nloglevel=debug\n");
    let p = parse_file(&root, &ParseOptions::default()).unwrap();
    assert!(p.sections[0].entries[0].include_has_no_matching_section());
    f.write(
        "child.dconf",
        "[Ruleset *]\n#!include https://source.example.test/shared.conf\n",
    );
    let p = parse_file(&root, &ParseOptions::default()).unwrap();
    assert!(matches!(p.sections[0].entries[0], Entry::Include { .. }));
}

#[test]
fn concrete_source_catalog_follows_wildcards_and_keeps_managed_sources_read_only() {
    let f = Fixture::new();
    let root = f.write(
        "root.conf",
        "[Ruleset *]\n#!include unrelated.dconf, child.dconf\n",
    );
    f.write(
        "unrelated.dconf",
        "[Ruleset Beta]\nDOMAIN,beta.example.test\n",
    );
    let child = f.write("child.dconf", "#!MANAGED-CONFIG https://source.example.test/shared.conf\n[Ruleset Alpha]\nDOMAIN,alpha.example.test\n");
    let catalog =
        crate::profile::profile_section_source_catalog(&root, "Ruleset", Some("Alpha")).unwrap();
    assert_eq!(catalog.sources.len(), 2);
    assert_eq!(catalog.sources[0].local_declarations, 0);
    assert!(!catalog.sources[0].has_section);
    assert!(!catalog.sources[0].read_only);
    assert!(!catalog.can_unlink);
    assert_eq!(catalog.sources[1].path, child.canonicalize().unwrap());
    assert!(catalog.sources[1].read_only);
    assert_eq!(catalog.sources[1].local_declarations, 1);
    assert!(catalog.sources[1].has_section);
    assert_eq!(catalog.documents.len(), 3);
}

#[test]
fn exact_source_catalog_does_not_follow_unselected_wildcards() {
    let f = Fixture::new();
    let root = f.write("root.conf", "[Ruleset Alpha]\n#!include child.dconf\n");
    f.write(
        "child.dconf",
        "[Ruleset Alpha]\nDOMAIN,alpha.example.test\n[Ruleset *]\n#!include missing.dconf\n",
    );
    let p = parse_file(&root, &ParseOptions::default()).unwrap();
    assert_eq!(p.sections.len(), 1);
    let catalog =
        crate::profile::profile_section_source_catalog(&root, "Ruleset", Some("Alpha")).unwrap();
    assert_eq!(catalog.sources.len(), 2);
    assert_eq!(catalog.documents.len(), 2);
}
