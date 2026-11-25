use super::*;
use crate::profile::{PolicyFileEdit, materialize_wireguard_profile_fragment};

#[test]
fn planned_module_expands_nested_sources_without_files() {
    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let dir = Cleanup(temp_dir("planned-includes").canonicalize().unwrap());
    let module = dir.0.join("Copy.sgmodule");
    let child = dir.0.join("child.conf");
    let leaf = dir.0.join("leaf.conf");
    let text = "#!arguments=mtu=1280\n[WireGuard Copy]\nmtu = %mtu% #!MACOS-ONLY\n#!include child.conf #!IOS-ONLY\n";
    let child_text =
        "[WireGuard Copy]\ndns-server = %APPEND% 192.0.2.1\n#!include leaf.conf #!TVOS-ONLY\n";
    let leaf_text = "[WireGuard Copy]\ndns-server = %INSERT% 192.0.2.2\n";
    let sources = std::collections::HashMap::from([
        (child.clone(), child_text.to_string()),
        (leaf.clone(), leaf_text.to_string()),
    ]);
    let arguments = BTreeMap::from([("mtu".to_string(), "1300".to_string())]);
    let options = ParseOptions {
        keep_comments: true,
        ..Default::default()
    };
    let planned = parse_planned_module_source_with_arguments(
        text,
        &module,
        &options,
        &arguments,
        sources.clone(),
    )
    .unwrap();
    assert!(!module.exists() && !child.exists() && !leaf.exists());
    assert_eq!(planned.include_requirements[1].parent, Some(0));
    assert_eq!(planned.include_requirements[0].requirement, "#!IOS-ONLY");
    assert_eq!(planned.include_requirements[1].requirement, "#!TVOS-ONLY");
    assert_eq!(
        planned.sections[0].file.as_ref(),
        Some(&module_editor_source_origin(
            &module,
            &expand_module_source_arguments(text, &module, &options, &arguments).unwrap()
        ))
    );
    let values = |profile: &Profile| {
        profile
            .sections
            .iter()
            .flat_map(|section| &section.entries)
            .filter_map(|entry| match entry {
                Entry::KeyValue {
                    key,
                    value,
                    requirement,
                    ..
                } => Some((key.clone(), value.clone(), requirement.clone())),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    assert!(
        values(&planned)
            .iter()
            .any(|(key, value, _)| key == "mtu" && value == "1300")
    );
    let mut missing = sources.clone();
    missing.remove(&leaf);
    assert!(
        parse_planned_module_source_with_arguments(text, &module, &options, &arguments, missing)
            .is_err()
    );
    assert!(
        parse_planned_module_source_with_arguments(
            "[Tailscale Copy]\nmtu = 1280\n",
            &module,
            &options,
            &BTreeMap::new(),
            sources.clone()
        )
        .is_err()
    );
    let mut cycle = sources;
    cycle.insert(
        leaf.clone(),
        "[WireGuard Copy]\n#!include child.conf\n".into(),
    );
    assert!(
        parse_planned_module_source_with_arguments(text, &module, &options, &arguments, cycle)
            .is_err()
    );
    fs::write(&module, text).unwrap();
    fs::write(&child, child_text).unwrap();
    fs::write(&leaf, leaf_text).unwrap();
    let ordinary = parse_module_source_with_arguments(text, &module, &options, &arguments).unwrap();
    assert_eq!(format!("{planned:?}"), format!("{ordinary:?}"));
    assert_eq!(values(&planned), values(&ordinary));
    assert_eq!(
        planned
            .include_requirements
            .iter()
            .map(|scope| (&scope.requirement, scope.parent))
            .collect::<Vec<_>>(),
        ordinary
            .include_requirements
            .iter()
            .map(|scope| (&scope.requirement, scope.parent))
            .collect::<Vec<_>>()
    );
    let options = ParseOptions::default();
    let planned = parse_planned_module_source_with_arguments(
        text,
        &module,
        &options,
        &arguments,
        std::collections::HashMap::from([
            (child, child_text.to_string()),
            (leaf, leaf_text.to_string()),
        ]),
    )
    .unwrap();
    let ordinary = parse_module_source_with_arguments(text, &module, &options, &arguments).unwrap();
    assert_eq!(format!("{planned:?}"), format!("{ordinary:?}"));
}

#[test]
fn module_merge_retains_include_condition_diagnostics() {
    let options = ParseOptions {
        expand_includes: false,
        ..Default::default()
    };
    let mut profile = parse_str("[Rule]\n#!include root.conf #!MACOS-ONLY\n", &options).unwrap();
    let module = parse_str("[Rule]\n#!include module.conf #!IOS-ONLY\n", &options).unwrap();
    merge_module(&mut profile, module).unwrap();
    assert_eq!(
        profile
            .include_requirements
            .iter()
            .map(|r| r.requirement.as_str())
            .collect::<Vec<_>>(),
        ["#!MACOS-ONLY", "#!IOS-ONLY"]
    );
}

#[test]
fn module_merge_rebases_nested_include_condition_parents() {
    let dir = temp_dir("include-scope");
    let root = dir.join("root.conf");
    let module = dir.join("module.conf");
    let child = dir.join("child.conf");
    let leaf = dir.join("leaf.conf");
    fs::write(&root, "[Rule]\n#!include leaf.conf #!MACOS-ONLY\n").unwrap();
    fs::write(&module, "[Rule]\n#!include child.conf #!IOS-ONLY\n").unwrap();
    fs::write(&child, "[Rule]\n#!include leaf.conf #!TVOS-ONLY\n").unwrap();
    fs::write(&leaf, "[Rule]\nFINAL,DIRECT\n").unwrap();
    let options = ParseOptions::default();
    let mut profile = parse_file(&root, &options).unwrap();
    let module = parse_file(&module, &options).unwrap();
    assert_eq!(module.include_requirements[1].parent, Some(0));
    merge_module(&mut profile, module).unwrap();
    assert_eq!(
        profile
            .include_requirements
            .iter()
            .map(|r| r.parent)
            .collect::<Vec<_>>(),
        [None, None, Some(1)]
    );
    for scope in &profile.include_requirements {
        assert_eq!(scope.entries, [(leaf.clone(), 2)]);
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn source_info_preserves_conditions_and_decodes_parameter_defaults_without_expansion() {
    let info = inspect_module_source("#!name=Example\n#!desc=Mock module\n#!system=ios\n#!requirement=CORE_VERSION>=99999\n#!arguments=host=ads.example.test&value=one%2Ctwo%3Dthree&empty=\n[Script]\n#!include missing.dconf\n").unwrap();
    assert_eq!(info.name.as_deref(), Some("Example"));
    assert_eq!(info.system.as_deref(), Some("ios"));
    assert_eq!(info.requirement.as_deref(), Some("CORE_VERSION>=99999"));
    assert_eq!(info.arguments["value"], "one,two=three");
    assert_eq!(info.arguments["empty"], "");
    assert_eq!(info.argument_names, ["host", "value", "empty"]);
    assert_eq!(
        info.headers
            .iter()
            .map(|field| (field.key.as_str(), field.value.as_str()))
            .collect::<Vec<_>>(),
        [
            ("name", "Example"),
            ("desc", "Mock module"),
            ("system", "ios"),
            ("requirement", "CORE_VERSION>=99999"),
            (
                "arguments",
                "host=ads.example.test&value=one%2Ctwo%3Dthree&empty="
            ),
        ]
    );
    let conditional = "#!requirement = CORE_VERSION>=99999\n#!REQUIREMENT CORE_VERSION>=1\n[Script]\n#!REQUIREMENT CORE_VERSION>=99999 Example = true\n";
    let parsed = parse_str(conditional, &ParseOptions::default()).unwrap();
    assert_eq!(parsed.meta.len(), 1);
    assert_eq!(
        inspect_module_source(conditional)
            .unwrap()
            .requirement
            .as_deref(),
        Some("CORE_VERSION>=99999")
    );
    assert!(
        matches!(&parsed.first_section("Script").unwrap().entries[0], Entry::Named{requirement:Some(condition),..} if condition == "#!REQUIREMENT CORE_VERSION>=99999")
    );
    for arguments in [
        BTreeMap::from([("APPEND".into(), "value".into())]),
        BTreeMap::from([("bad-key".into(), "value".into())]),
        BTreeMap::from([("value".into(), "\0".into())]),
        BTreeMap::from([("value".into(), "x".repeat(64 * 1024))]),
    ] {
        assert!(validate_module_argument_overrides(&arguments).is_err());
    }
}
use crate::profile::{Entry, ParseOptions, parse_file};

#[test]
fn current_arguments_preserve_literal_values_and_replace_only_declared_names() {
    let source = "#!arguments= host : default.example.test , url:https://assets.example.test:8443/%E4%B8%AD,empty\n#!arguments-desc=Choose a host\n[Host]\n{{{host}}} = 192.0.2.1\n%host% = 192.0.2.2\n[Script]\nMock = type=generic,script-path={{{url}}},argument=\"{{{empty}}} {{{missing}}} %missing% {{{HOST}}}\"\n";
    let info = inspect_module_source(source).unwrap();
    assert_eq!(info.arguments_description.as_deref(), Some("Choose a host"));
    assert_eq!(info.arguments["host"], "default.example.test");
    assert_eq!(
        info.arguments["url"],
        "https://assets.example.test:8443/%E4%B8%AD"
    );
    assert_eq!(info.arguments["empty"], "");
    let expanded = expand_module_source_arguments(
        source,
        Path::new("Module.sgmodule"),
        &ParseOptions::default(),
        &BTreeMap::from([
            ("host".into(), "override.example.test".into()),
            ("missing".into(), "ignored".into()),
        ]),
    )
    .unwrap();
    assert!(expanded.contains("override.example.test = 192.0.2.1"));
    assert!(expanded.contains("override.example.test = 192.0.2.2"));
    assert!(expanded.contains("script-path=https://assets.example.test:8443/%E4%B8%AD"));
    assert!(expanded.contains("argument=\" {{{missing}}} %missing% {{{HOST}}}\""));
    parse_module_source_with_arguments(
        source,
        Path::new("Module.sgmodule"),
        &ParseOptions::default(),
        &BTreeMap::new(),
    )
    .unwrap();
    assert_eq!(
        module_argument_placeholders("host"),
        ["{{{host}}}", "%host%"]
    );
}

#[test]
fn current_argument_edits_preserve_other_defaults_and_line_endings() {
    let source = "#!arguments=path:Shadow.conf\r\n#!arguments=path:Old.conf, url:https://assets.example.test:8443/%E4%B8%AD,empty\r\n[Rule]\r\nRULE-SET,{{{path}}},DIRECT\r\n";
    let updated = update_module_default_argument(source, "path", "New.conf").unwrap();
    assert_eq!(
        updated,
        source.replacen("path:Old.conf", "path:New.conf", 1)
    );
    assert_eq!(
        inspect_module_source(&updated).unwrap().arguments["path"],
        "New.conf"
    );
    assert_eq!(
        update_module_default_argument(source, "empty", "https://a.example.test:8443/x").unwrap(),
        source.replacen(",empty\r\n", ",empty:https://a.example.test:8443/x\r\n", 1)
    );
    for value in ["one,two", "one\ntwo", "one\rtwo", " leading", "trailing "] {
        assert!(
            update_module_default_argument(source, "path", value).is_err(),
            "{value}"
        );
    }
}

#[test]
fn argument_syntax_detection_retains_legacy_query_decoding() {
    for source in [
        "#!arguments=url=https://a.example.test:8443/x\n",
        "#!arguments=url=https%3A%2F%2Fa.example.test%3A8443%2Fx&empty=\n",
    ] {
        assert_eq!(
            inspect_module_source(source).unwrap().arguments["url"],
            "https://a.example.test:8443/x"
        );
    }
    let info =
        inspect_module_source("#!arguments=url:https://a.example.test/x?q=value,empty\n").unwrap();
    assert_eq!(info.arguments["url"], "https://a.example.test/x?q=value");
}

#[test]
fn argument_source_updates_preserve_duplicate_defaults_and_encoded_pairs() {
    let source = "#!arguments=path=Shadow.conf\r\n#!arguments=%70ath=Old+Name.conf&other=keep%2Bvalue\r\n[Rule]\r\nRULE-SET,%path%,DIRECT # keep\r\n";
    let updated = update_module_default_argument(source, "path", "New Name.conf").unwrap();
    assert_eq!(
        updated,
        "#!arguments=path=Shadow.conf\r\n#!arguments=%70ath=New+Name.conf&other=keep%2Bvalue\r\n[Rule]\r\nRULE-SET,%path%,DIRECT # keep\r\n"
    );
    assert_eq!(
        inspect_module_source(&updated).unwrap().arguments["path"],
        "New Name.conf"
    );
    assert_eq!(
        update_module_default_argument("#!arguments=empty\n", "empty", "new").unwrap(),
        "#!arguments=empty:new\n"
    );
    assert!(update_module_default_argument(source, "missing", "new").is_err());
}

#[test]
fn declaration_argument_updates_target_last_assignment_and_keep_other_tokens() {
    let source = "[Module]\r\nOld.conf = Rules.sgmodule, path=Shadow.conf, path = Old.conf, other=Old.conf # Old.conf\r\nOther = Other.sgmodule, path=Old.conf\r\n";
    let updated = update_module_declaration_argument(source, 2, "path", "New.conf").unwrap();
    assert_eq!(
        updated,
        "[Module]\r\nOld.conf = Rules.sgmodule, path=Shadow.conf, path = New.conf, other=Old.conf # Old.conf\r\nOther = Other.sgmodule, path=Old.conf\r\n"
    );
    for value in [
        "New.conf,extra=value",
        "New.conf # hidden",
        "New.conf\n[Rule]",
    ] {
        assert!(
            update_module_declaration_argument(source, 2, "path", value).is_err(),
            "{value}"
        );
    }
    assert!(update_module_declaration_argument(source, 1, "path", "New.conf").is_err());
}

#[test]
fn physical_declaration_access_does_not_resolve_sibling_includes() {
    let source = "[Module]\n#!include missing.conf\nHere = Local.sgmodule, path=Old.conf # keep\n";
    assert_eq!(
        read_module_declaration_arguments(source, 3).unwrap()["path"],
        "Old.conf"
    );
    let updated = update_module_declaration_argument(source, 3, "path", "New.conf").unwrap();
    assert_eq!(
        updated,
        "[Module]\n#!include missing.conf\nHere = Local.sgmodule, path=New.conf # keep\n"
    );
    assert_eq!(
        read_module_declaration_arguments(&updated, 3).unwrap()["path"],
        "New.conf"
    );
    assert!(read_module_declaration_arguments(source, 2).is_err());
}
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(name: &str) -> PathBuf {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("spike-module-{name}-{unique}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn key_value<'a>(profile: &'a Profile, section: &str, key: &str) -> &'a str {
    profile
        .first_section(section)
        .unwrap_or_else(|| panic!("missing section {section}"))
        .entries
        .iter()
        .find_map(|entry| match entry {
            Entry::KeyValue {
                key: existing,
                value,
                ..
            } if existing.eq_ignore_ascii_case(key) => Some(value.as_str()),
            _ => None,
        })
        .unwrap_or_else(|| panic!("missing key {key}"))
}

fn list_values<'a>(profile: &'a Profile, section: &str) -> Vec<&'a str> {
    profile
        .first_section(section)
        .unwrap_or_else(|| panic!("missing section {section}"))
        .entries
        .iter()
        .filter_map(|entry| match entry {
            Entry::List { value, .. } => Some(value.as_str()),
            _ => None,
        })
        .collect()
}

#[test]
fn editor_module_origins_distinguish_equal_values_with_different_annotations() {
    let path = Path::new("Feature.sgmodule");
    let text = "#!arguments=label=default\r\n[WireGuard shared]\r\nmtu = 1340 # %label%\r\n";
    let options = ParseOptions {
        keep_comments: true,
        expand_includes: false,
        ..Default::default()
    };
    let mut origins = Vec::new();
    let mut documents = Vec::new();
    let mut merged = parse_str("[WireGuard shared]\r\nmtu = 1280\r\n", &options).unwrap();
    for label in ["first", "second"] {
        let arguments = BTreeMap::from([("label".into(), label.into())]);
        let expanded = expand_module_source_arguments(text, path, &options, &arguments).unwrap();
        let parsed = parse_module_source_with_arguments(text, path, &options, &arguments).unwrap();
        let origin = module_editor_source_origin(path, &expanded);
        let section = parsed.first_section("WireGuard").unwrap();
        assert_eq!(section.file.as_ref(), Some(&origin));
        assert!(
            section
                .entries
                .iter()
                .all(|entry| entry.file() == Some(&origin))
        );
        let runtime =
            parse_module_source_with_arguments(text, path, &ParseOptions::default(), &arguments)
                .unwrap();
        assert_eq!(
            runtime.first_section("WireGuard").unwrap().file.as_deref(),
            Some(Path::new("<string>"))
        );
        origins.push(origin.clone());
        documents.push(PolicyFileEdit {
            path: origin,
            original: expanded.clone(),
            source: expanded,
        });
        merge_module(&mut merged, parsed).unwrap();
    }
    assert_ne!(origins[0], origins[1]);
    let copy = materialize_wireguard_profile_fragment(&merged, &documents, "shared", "Independent")
        .unwrap();
    assert!(copy.contains("mtu = 1340 # second\r\n"));
    assert!(!copy.contains("# first"));
}

#[test]
fn comment_preserving_key_value_modules_match_runtime_values() {
    let base = "[WireGuard shared]\n# root\nmtu = 1280\ndns-server = 192.0.2.1\n[General]\nloglevel = notify\n[MITM]\nhostname = api.example.test\n";
    let overlay = "[WireGuard shared]\n# module\nmtu = 1300 # override\ndns-server = %APPEND% 192.0.2.2\n[General]\n# general\nloglevel = debug\n[MITM]\n# mitm\nhostname = %INSERT% ads.example.test\n";
    let mut outputs = Vec::new();
    for keep_comments in [false, true] {
        let options = ParseOptions {
            keep_comments,
            expand_includes: false,
            ..Default::default()
        };
        let mut profile = parse_str(base, &options).unwrap();
        merge_module(&mut profile, parse_str(overlay, &options).unwrap()).unwrap();
        if keep_comments {
            assert!(profile.sections.iter().all(|section| {
                section
                    .entries
                    .iter()
                    .any(|entry| matches!(entry, Entry::Comment { .. }))
            }));
            for section in &mut profile.sections {
                section
                    .entries
                    .retain(|entry| !matches!(entry, Entry::Comment { .. }));
            }
        }
        outputs.push(format!("{profile:?}"));
    }
    assert_eq!(outputs[0], outputs[1]);
}

#[test]
fn key_value_module_sections_reject_bare_entries() {
    let options = ParseOptions {
        expand_includes: false,
        ..Default::default()
    };
    let mut profile = parse_str("[General]\nloglevel = notify\n", &options).unwrap();
    let module = parse_str("[General]\nunsupported bare entry\n", &options).unwrap();

    let error = merge_module(&mut profile, module).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("[General] module entries must use `key = value` syntax")
    );
}

#[test]
fn loaded_entries_keep_module_instance_ownership_across_shared_includes_and_overrides() {
    let dir = temp_dir("entry-provenance");
    let profile_path = dir.join("profile.conf");
    let shared = dir.join("shared.inc");
    fs::write(
        &shared,
        "[Rule]\nRULE-SET,https://sets.example.test/shared.list,DIRECT\n",
    )
    .unwrap();
    fs::write(
        dir.join("feature.sgmodule"),
        "#!name=Display title\n#!arguments=scope:default\n#!MACOS-ONLY\n\
         [General]\ngeoip-maxmind-url=https://geo.example.test/{{{scope}}}.mmdb\n\
         [Script]\n{{{scope}}}=generic,script-path=https://scripts.example.test/shared.js\n\
         [Rule]\n#!include shared.inc\n",
    )
    .unwrap();
    fs::write(
        &profile_path,
        "[General]\ngeoip-maxmind-url=https://geo.example.test/base.mmdb\nskip-proxy=local.example.test\n\
         [Module]\nAlpha=feature.sgmodule,scope=alpha\nBeta=feature.sgmodule,scope=beta\n\
         [Rule]\n#!include shared.inc\nFINAL,DIRECT\n",
    ).unwrap();
    let options = ParseOptions::default();
    let parsed = parse_file(&profile_path, &options).unwrap();
    assert!(
        parsed
            .sections
            .iter()
            .flat_map(|s| &s.entries)
            .all(|entry| entry.module().is_none())
    );
    let applied =
        apply_profile_modules_with_installs(parsed, &profile_path, &options, None).unwrap();
    let rules = &applied.first_section("Rule").unwrap().entries;
    assert_eq!(
        rules.iter().map(Entry::module).collect::<Vec<_>>(),
        [Some("Alpha"), Some("Beta"), None, None]
    );
    for entry in &rules[..3] {
        assert_eq!(entry.file(), Some(&shared));
        assert_eq!(entry.line(), 2);
    }
    let general = &applied.first_section("General").unwrap().entries;
    assert_eq!(general[0].module(), Some("Beta"));
    assert_eq!(
        key_value(&applied, "General", "geoip-maxmind-url"),
        "https://geo.example.test/beta.mmdb"
    );
    assert_eq!(general[1].module(), None);
    let scripts = &applied.first_section("Script").unwrap().entries;
    assert_eq!(
        scripts.iter().map(Entry::module).collect::<Vec<_>>(),
        [Some("Alpha"), Some("Beta")]
    );
    let clone = applied.clone();
    assert_eq!(
        clone.first_section("Rule").unwrap().entries[0].module(),
        Some("Alpha")
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn planned_module_sources_keep_instance_ownership_without_rewriting_files() {
    let dir = temp_dir("planned-entry-provenance").canonicalize().unwrap();
    let profile_path = dir.join("profile.conf");
    let module_path = dir.join("feature.sgmodule");
    let original = "[General]\nloglevel=warn\n[Rule]\nDOMAIN,old.example.test,DIRECT\n";
    fs::write(&module_path, original).unwrap();
    fs::write(
        &profile_path,
        "[Module]\nAlias=feature.sgmodule\n[Rule]\nFINAL,DIRECT\n",
    )
    .unwrap();
    let options = ParseOptions {
        keep_comments: true,
        ..Default::default()
    };
    let parsed = parse_file(&profile_path, &options).unwrap();
    let include = dir.join("planned.inc");
    let sources = BTreeMap::from([
        (
            module_path.canonicalize().unwrap(),
            "#!REQUIREMENT IOS\n[General]\nloglevel=debug\n[Rule]\n#!include planned.inc\n".into(),
        ),
        (
            include.clone(),
            "[Rule]\nDOMAIN,planned.example.test,DIRECT\n".into(),
        ),
    ]);
    let applied = apply_profile_modules_with_planned_sources(
        parsed,
        &profile_path,
        &options,
        None,
        &BTreeMap::new(),
        &BTreeMap::new(),
        &sources,
    )
    .unwrap();
    assert_eq!(
        applied.first_section("General").unwrap().entries[0].module(),
        Some("Alias")
    );
    let rules = &applied.first_section("Rule").unwrap().entries;
    assert_eq!(rules[0].module(), Some("Alias"));
    assert_eq!(rules[0].file(), Some(&include));
    assert_eq!(rules[1].module(), None);
    assert_eq!(key_value(&applied, "General", "loglevel"), "debug");
    assert_eq!(fs::read_to_string(&module_path).unwrap(), original);
    assert!(!include.exists());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn local_module_overlays_key_values_and_prepends_rules() {
    let dir = temp_dir("overlay");
    let profile_path = dir.join("profile.conf");
    fs::write(
        dir.join("feature.sgmodule"),
        "#!name=Feature\n\
         #!arguments=host=ads.example.test\n\
         [General]\n\
         always-real-ip = %APPEND% %host%\n\
         [MITM]\n\
         hostname = %INSERT% %host%\n\
         [Rule]\n\
         DOMAIN,%host%,REJECT\n",
    )
    .unwrap();
    fs::write(
        &profile_path,
        "[General]\n\
         always-real-ip = api.example.test\n\
         [MITM]\n\
         hostname = base.example.test\n\
         [Module]\n\
         Feature = feature.sgmodule, host=blocked.example.test\n\
         [Rule]\n\
         FINAL,DIRECT\n",
    )
    .unwrap();

    let parsed = parse_file(&profile_path, &ParseOptions::default()).unwrap();
    let applied =
        apply_profile_modules_with_installs(parsed, &profile_path, &ParseOptions::default(), None)
            .unwrap();

    assert!(applied.first_section("Module").is_none());
    assert_eq!(
        key_value(&applied, "General", "always-real-ip"),
        "api.example.test, blocked.example.test"
    );
    assert_eq!(
        key_value(&applied, "MITM", "hostname"),
        "blocked.example.test, base.example.test"
    );
    assert_eq!(
        list_values(&applied, "Rule"),
        vec!["DOMAIN,blocked.example.test,REJECT", "FINAL,DIRECT"]
    );
}

#[test]
fn module_system_matches_only_the_build_platform() {
    let mac = cfg!(target_os = "macos");
    assert_eq!(module_system_excludes_current_platform("mac"), !mac);
    assert_eq!(module_system_excludes_current_platform("macOS, ios"), !mac);
    assert!(module_system_excludes_current_platform("ios"));
    assert!(module_system_excludes_current_platform("tvos"));
    assert!(!module_system_excludes_current_platform(" "));
}

#[test]
fn runtime_loads_skip_modules_for_other_systems() {
    let dir = temp_dir("system");
    let profile_path = dir.join("profile.conf");
    fs::write(
        dir.join("ios.sgmodule"),
        "#!system=ios\n[Rule]\nDOMAIN,ios.example.test,REJECT\n[Unsupported]\nkey = value\n",
    )
    .unwrap();
    fs::write(
        dir.join("mac.sgmodule"),
        "#!system=mac\n[Rule]\nDOMAIN,mac.example.test,REJECT\n",
    )
    .unwrap();
    fs::write(
        dir.join("any.sgmodule"),
        "[Rule]\nDOMAIN,any.example.test,REJECT\n",
    )
    .unwrap();
    fs::write(
        &profile_path,
        "[Module]\nIOS = ios.sgmodule\nMac = mac.sgmodule\nAny = any.sgmodule\n\
         [Rule]\nFINAL,DIRECT\n",
    )
    .unwrap();
    let options = ParseOptions {
        current_platform_only: true,
        ..Default::default()
    };

    let parsed = parse_file(&profile_path, &options).unwrap();
    let applied =
        apply_profile_modules_with_installs(parsed, &profile_path, &options, None).unwrap();
    let mut expected = Vec::new();
    if cfg!(target_os = "macos") {
        expected.push("DOMAIN,mac.example.test,REJECT");
    }
    expected.extend(["DOMAIN,any.example.test,REJECT", "FINAL,DIRECT"]);
    assert_eq!(list_values(&applied, "Rule"), expected);

    // Editors keep every module, so the invalid iOS module still fails.
    let parsed = parse_file(&profile_path, &ParseOptions::default()).unwrap();
    assert!(
        apply_profile_modules_with_installs(parsed, &profile_path, &ParseOptions::default(), None)
            .is_err()
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn multiple_modules_prepend_in_declaration_order() {
    let options = ParseOptions {
        expand_includes: false,
        ..Default::default()
    };
    let mut profile = parse_str(
        "[General]\nloglevel = notify\n[Rule]\nFINAL,DIRECT\n",
        &options,
    )
    .unwrap();
    let first = parse_str(
        "[General]\nloglevel = info\n[Rule]\nDOMAIN,first.example.test,REJECT\n",
        &options,
    )
    .unwrap();
    let second = parse_str(
        "[General]\nloglevel = debug\n[Rule]\nDOMAIN,second.example.test,REJECT\n",
        &options,
    )
    .unwrap();
    let mut prepend_offsets = BTreeMap::new();

    merge_module_with_offsets(&mut profile, first, &mut prepend_offsets).unwrap();
    merge_module_with_offsets(&mut profile, second, &mut prepend_offsets).unwrap();

    assert_eq!(key_value(&profile, "General", "loglevel"), "debug");
    assert_eq!(
        list_values(&profile, "Rule"),
        vec![
            "DOMAIN,first.example.test,REJECT",
            "DOMAIN,second.example.test,REJECT",
            "FINAL,DIRECT"
        ]
    );
}

#[test]
fn ip_rewrite_modules_prepend_in_declaration_order_and_preserve_ownership() {
    let options = ParseOptions::default();
    let mut profile = parse_str(
        "[IP Rewrite]\n203.0.113.0/24 = drop\n[Rule]\nFINAL,DIRECT\n",
        &options,
    )
    .unwrap();
    let mut first =
        parse_str("[IP Rewrite]\n203.0.113.1 = reflect #!IOS-ONLY\n", &options).unwrap();
    let mut second = parse_str("[IP Rewrite]\n203.0.113.1 = reject\n", &options).unwrap();
    for entry in first.sections.iter_mut().flat_map(|s| &mut s.entries) {
        entry.set_module("First");
    }
    for entry in second.sections.iter_mut().flat_map(|s| &mut s.entries) {
        entry.set_module("Second");
    }
    validate_module_sections(&first, false).unwrap();
    validate_module_sections(&second, false).unwrap();
    let mut offsets = BTreeMap::new();
    merge_module_with_offsets(&mut profile, first, &mut offsets).unwrap();
    merge_module_with_offsets(&mut profile, second, &mut offsets).unwrap();
    assert_eq!(
        list_values(&profile, "IP Rewrite"),
        vec![
            "203.0.113.1 = reflect",
            "203.0.113.1 = reject",
            "203.0.113.0/24 = drop"
        ]
    );
    let entries = &profile.first_section("IP Rewrite").unwrap().entries;
    assert_eq!(entries[0].module(), Some("First"));
    assert_eq!(entries[0].requirement(), Some("#!IOS-ONLY"));
    assert_eq!(entries[1].module(), Some("Second"));
    assert_eq!(entries[2].module(), None);
    let rules = crate::profile::IpRewriteRules::from_profile(&profile).unwrap();
    assert_eq!(
        rules.action_for("203.0.113.1".parse().unwrap()),
        Some(crate::profile::IpRewriteAction::Reflect)
    );
    assert_eq!(
        rules.action_for("203.0.113.2".parse().unwrap()),
        Some(crate::profile::IpRewriteAction::Drop)
    );
}

#[test]
fn panel_modules_prepend_with_their_scripts() {
    let options = ParseOptions::default();
    let mut profile = parse_str(
        "[Panel]\nprofile-panel = title=Profile, content=Static\n[Rule]\nFINAL,DIRECT\n",
        &options,
    )
    .unwrap();
    let mut module = parse_str(
        "[Panel]\nmodule-panel = script-name=module-script, update-interval=60\n\
         [Script]\nmodule-script = type=generic,script-path=module.js\n",
        &options,
    )
    .unwrap();
    for entry in module.sections.iter_mut().flat_map(|s| &mut s.entries) {
        entry.set_module("Panels");
    }
    validate_module_sections(&module, false).unwrap();
    merge_module_with_offsets(&mut profile, module, &mut BTreeMap::new()).unwrap();
    let panels = crate::profile::PanelDefinition::from_profile(&profile).unwrap();
    let names: Vec<_> = panels.iter().map(|panel| panel.name.as_str()).collect();
    assert_eq!(names, ["module-panel", "profile-panel"]);
    assert_eq!(panels[0].script_name.as_deref(), Some("module-script"));
    let entries = &profile.first_section("Panel").unwrap().entries;
    assert_eq!(entries[0].module(), Some("Panels"));
    assert!(profile.first_section("Script").is_some());
}

#[test]
fn server_module_sections_replace_earlier_layers_without_inheriting_keys() {
    let options = ParseOptions::default();
    let base = parse_str(
        "[General]\nloglevel = error\n[MTProto]\ninterface = 127.0.0.1\nport = 1083\nsecret = mock-secret\n[Snell Server]\nport = 6160\npsk = mock-psk\nversion = 1\n[Rule]\nFINAL,DIRECT\n",
        &options,
    ).unwrap();
    let first = parse_str(
        "[MTProto]\nport = 1084\n[Snell Server]\nversion = 6\nmode = unshaped\n",
        &options,
    )
    .unwrap();
    let applied = apply_module_layer(base, first).unwrap();
    for name in ["MTProto", "Snell Server"] {
        assert_eq!(
            applied.sections.iter().filter(|s| s.name == name).count(),
            1
        );
        assert!(applied.first_section(name).unwrap().entries.iter().all(|entry| {
            !matches!(entry, Entry::KeyValue {key, ..} if key == "secret" || key == "psk" || key == "interface")
                && !matches!(entry, Entry::Named {name, ..} if name == "psk" || name == "port")
        }));
    }
    assert_eq!(key_value(&applied, "MTProto", "port"), "1084");
    let snell_fields = |profile: &Profile| {
        profile
            .first_section("Snell Server")
            .unwrap()
            .entries
            .iter()
            .filter_map(|entry| match entry {
                Entry::Named { name, body, .. } => Some((name.clone(), body.clone())),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(
        snell_fields(&applied),
        vec![
            ("version".into(), "6".into()),
            ("mode".into(), "unshaped".into())
        ]
    );
    assert_eq!(key_value(&applied, "General", "loglevel"), "error");
    assert_eq!(list_values(&applied, "Rule"), vec!["FINAL,DIRECT"]);

    let second = parse_str("[mtproto]\n[Snell Server]\nport = 6161\n", &options).unwrap();
    let replaced = apply_module_layer(applied, second).unwrap();
    assert!(
        replaced
            .first_section("MTProto")
            .unwrap()
            .entries
            .is_empty()
    );
    assert_eq!(
        snell_fields(&replaced),
        vec![("port".into(), "6161".into())]
    );
    assert_eq!(
        replaced
            .first_section("Snell Server")
            .unwrap()
            .entries
            .len(),
        1
    );
}

#[test]
fn server_module_replacement_retains_repeated_blocks_and_annotations() {
    let options = ParseOptions {
        keep_comments: true,
        ..Default::default()
    };
    let base = parse_str(
        "[MTProto]\nport = 1083\n[MTProto]\nsecret = mock-old\n",
        &options,
    )
    .unwrap();
    let module = parse_str(
        "[MTProto]\n# retained comment\ninterface = 127.0.0.1 #!MACOS-ONLY\n[MTProto]\nport = 1084 #!REQUIREMENT CORE_VERSION>=99999\nsecret = mock-new\n",
        &options,
    ).unwrap();
    let expected = module.sections.clone();
    let applied = apply_module_layer(base, module).unwrap();
    assert_eq!(applied.sections.len(), expected.len());
    for (actual, expected) in applied.sections.iter().zip(expected) {
        assert_eq!(actual.raw_name, expected.raw_name);
        assert_eq!(actual.line, expected.line);
        assert_eq!(actual.file, expected.file);
        assert_eq!(actual.entries.len(), expected.entries.len());
        for (actual, expected) in actual.entries.iter().zip(&expected.entries) {
            assert_eq!(actual.file(), expected.file());
            assert_eq!(actual.line(), expected.line());
            assert_eq!(actual.requirement(), expected.requirement());
            match (actual, expected) {
                (
                    Entry::KeyValue {
                        key, value, raw, ..
                    },
                    Entry::KeyValue {
                        key: expected_key,
                        value: expected_value,
                        raw: expected_raw,
                        ..
                    },
                ) => {
                    assert_eq!(
                        (key, value, raw),
                        (expected_key, expected_value, expected_raw)
                    );
                }
                (
                    Entry::Comment { text, .. },
                    Entry::Comment {
                        text: expected_text,
                        ..
                    },
                ) => assert_eq!(text, expected_text),
                _ => panic!("unexpected replacement entry"),
            }
        }
    }
}

#[test]
fn managed_client_policy_module_can_reference_profile_policies() {
    let dir = temp_dir("managed-client-policy");
    let profile_path = dir.join("profile.conf");
    fs::write(
        dir.join("Spike-LAN-Client-Policies.sgmodule"),
        "#!spike-managed-client-policy=true\n[Rule]\nSRC-IP,192.0.2.8/32,Proxy\n",
    )
    .unwrap();
    fs::write(
        &profile_path,
        "[Proxy]\nEdge = direct\n[Proxy Group]\nProxy = select, Edge\n[Module]\nSpike-LAN-Client-Policies = Spike-LAN-Client-Policies.sgmodule\n[Rule]\nFINAL,DIRECT\n",
    )
    .unwrap();

    let parsed = parse_file(&profile_path, &ParseOptions::default()).unwrap();
    let applied =
        apply_profile_modules_with_installs(parsed, &profile_path, &ParseOptions::default(), None)
            .unwrap();
    assert_eq!(
        list_values(&applied, "Rule"),
        vec!["SRC-IP,192.0.2.8/32,Proxy", "FINAL,DIRECT"]
    );
}

#[test]
fn rejects_proxy_sections_and_non_internal_rule_policies() {
    let dir = temp_dir("reject");
    let profile_path = dir.join("profile.conf");
    fs::write(
        &profile_path,
        "[Module]\nBad = bad.sgmodule\nBadRule = bad-rule.sgmodule\n[Rule]\nFINAL,DIRECT\n",
    )
    .unwrap();
    fs::write(
        dir.join("bad.sgmodule"),
        "[Proxy]\nA = http, proxy.example.test, 8080\n",
    )
    .unwrap();
    fs::write(
        dir.join("bad-rule.sgmodule"),
        "[Rule]\nDOMAIN,ads.example.test,Proxy\n",
    )
    .unwrap();
    let parsed = parse_file(&profile_path, &ParseOptions::default()).unwrap();
    let error =
        apply_profile_modules_with_installs(parsed, &profile_path, &ParseOptions::default(), None)
            .unwrap_err()
            .to_string();
    assert!(
        error.contains("modules cannot adjust [Proxy]"),
        "unexpected error: {error}"
    );

    fs::write(
        &profile_path,
        "[Module]\nBadRule = bad-rule.sgmodule\n[Rule]\nFINAL,DIRECT\n",
    )
    .unwrap();
    let parsed = parse_file(&profile_path, &ParseOptions::default()).unwrap();
    let error =
        apply_profile_modules_with_installs(parsed, &profile_path, &ParseOptions::default(), None)
            .unwrap_err()
            .to_string();
    assert!(
        error.contains("module rule policy `Proxy` is not allowed"),
        "unexpected error: {error}"
    );
}

#[test]
fn rejects_remote_and_escaping_modules() {
    let dir = temp_dir("path");
    let profile_path = dir.join("profile.conf");
    fs::write(
        &profile_path,
        "[Module]\nRemote = https://modules.example.test/a.sgmodule\n[Rule]\nFINAL,DIRECT\n",
    )
    .unwrap();
    let parsed = parse_file(&profile_path, &ParseOptions::default()).unwrap();
    let error =
        apply_profile_modules_with_installs(parsed, &profile_path, &ParseOptions::default(), None)
            .unwrap_err()
            .to_string();
    assert!(error.contains("remote URL"), "unexpected error: {error}");

    fs::write(
        &profile_path,
        "[Module]\nEscape = ../outside.sgmodule\n[Rule]\nFINAL,DIRECT\n",
    )
    .unwrap();
    let parsed = parse_file(&profile_path, &ParseOptions::default()).unwrap();
    let error =
        apply_profile_modules_with_installs(parsed, &profile_path, &ParseOptions::default(), None)
            .unwrap_err()
            .to_string();
    assert!(
        error.contains("escapes profile directory"),
        "unexpected error: {error}"
    );
}

#[cfg(unix)]
#[test]
fn missing_module_in_a_linked_profile_directory_is_not_an_escape() {
    let dir = temp_dir("linked");
    fs::create_dir(dir.join("real")).unwrap();
    std::os::unix::fs::symlink(dir.join("real"), dir.join("link")).unwrap();
    let profile_path = dir.join("link").join("profile.conf");
    fs::write(
        &profile_path,
        "[Module]\nMissing = missing.sgmodule\n[Rule]\nFINAL,DIRECT\n",
    )
    .unwrap();
    let parsed = parse_file(&profile_path, &ParseOptions::default()).unwrap();
    let error =
        apply_profile_modules_with_installs(parsed, &profile_path, &ParseOptions::default(), None)
            .unwrap_err()
            .to_string();
    fs::remove_dir_all(&dir).unwrap();
    assert!(
        error.contains("failed to read module"),
        "unexpected error: {error}"
    );
}

#[test]
fn installed_remote_module_overlays_from_state_dir() {
    let dir = temp_dir("installed");
    let installed = dir.join("state");
    fs::create_dir_all(&installed).unwrap();
    let profile_path = dir.join("profile.conf");
    fs::write(
        &profile_path,
        "[Module]\nRemote = https://modules.example.test/a.sgmodule\n[Rule]\nFINAL,DIRECT\n",
    )
    .unwrap();
    fs::write(
        installed.join("Remote.sgmodule"),
        "[Rule]\nDOMAIN,ads.example.test,REJECT\n",
    )
    .unwrap();

    let parsed = parse_file(&profile_path, &ParseOptions::default()).unwrap();
    let applied = apply_profile_modules_with_installs(
        parsed,
        &profile_path,
        &ParseOptions::default(),
        Some(installed.as_path()),
    )
    .unwrap();
    assert_eq!(
        list_values(&applied, "Rule"),
        vec!["DOMAIN,ads.example.test,REJECT", "FINAL,DIRECT"]
    );
    assert_eq!(
        applied
            .first_section("Rule")
            .unwrap()
            .entries
            .iter()
            .map(Entry::module)
            .collect::<Vec<_>>(),
        [Some("Remote"), None]
    );
    fs::remove_dir_all(dir).unwrap();
}
