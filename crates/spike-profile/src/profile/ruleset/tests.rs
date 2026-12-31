use super::*;
use crate::profile::parse::{ParseOptions, parse_file};
use crate::profile::validate_ruleset_file;
use std::fs;
use std::io::Write;

#[test]
fn failed_sources_keep_local_and_remote_resource_identities() {
    let root = crate::profile::TestDir::new("mock-ruleset");
    let url = "https://example.test/mock-rules";
    let profile = crate::profile::parse_str(
        &format!("[Rule]\nRULE-SET,mock-missing.list,DIRECT\nRULE-SET,{url},DIRECT\n"),
        &ParseOptions::default(),
    )
    .unwrap();
    let report = expand_profile_rules(
        &profile,
        &ExpandOptions {
            base_dir: root.0.clone(),
            remote_texts: HashMap::from([(url.into(), format!("RULE-SET,{url}"))]),
            ..Default::default()
        },
    );
    let missing = root
        .path()
        .canonicalize()
        .unwrap()
        .join("mock-missing.list")
        .to_string_lossy()
        .into_owned();
    assert!(report.source_references.contains_key(&missing));
    assert!(report.failed_sources.contains(&missing));
    assert!(report.failed_sources.contains(url));
    assert!(report.loaded_files.is_empty());
}

#[test]
fn set_members_take_the_reference_policy_before_their_own_parameters() {
    let url = "https://sets.example.test/members.list";
    let profile = crate::profile::parse_str(
        &format!("[Rule]\nRULE-SET,{url},Proxy,no-resolve\n"),
        &ParseOptions::default(),
    )
    .unwrap();
    let report = expand_profile_rules(
        &profile,
        &ExpandOptions {
            remote_texts: HashMap::from([(
                url.into(),
                "DOMAIN,a.example.test,mock-unknown\n\
                 IP-CIDR,192.0.2.0/24,no-resolve\n\
                 DOMAIN-SUFFIX,b.example.test,Other\n"
                    .into(),
            )]),
            ..Default::default()
        },
    );
    let members: Vec<_> = report
        .rules
        .iter()
        .map(|entry| {
            (
                entry.rule.value.as_deref().unwrap(),
                entry.rule.policy.as_deref().unwrap(),
                entry.rule.flags.clone(),
            )
        })
        .collect();
    assert_eq!(
        members,
        [
            (
                "a.example.test",
                "Proxy",
                vec!["mock-unknown".to_string(), "no-resolve".to_string()]
            ),
            ("192.0.2.0/24", "Proxy", vec!["no-resolve".to_string()]),
            (
                "b.example.test",
                "Proxy",
                vec!["Other".to_string(), "no-resolve".to_string()]
            ),
        ]
    );
}

#[test]
fn resource_references_pair_module_ownership_with_format_through_nested_sources() {
    let parent = "https://sets.example.test/parent.list";
    let shared = "https://sets.example.test/shared.list";
    let mut profile = crate::profile::parse_str(
        &format!("[Rule]\nRULE-SET,{parent},DIRECT\nDOMAIN-SET,{shared},DIRECT\nRULE-SET,{shared},DIRECT\n"),
        &ParseOptions::default(),
    ).unwrap();
    profile.sections[0].entries[0].set_module("Alpha");
    profile.sections[0].entries[1].set_module("Beta");
    let report = expand_profile_rules(
        &profile,
        &ExpandOptions {
            remote_texts: HashMap::from([
                (parent.into(), format!("DOMAIN-SET,{shared}\n")),
                (shared.into(), String::new()),
            ]),
            ..Default::default()
        },
    );
    assert!(
        !report
            .diagnostics
            .iter()
            .any(|d| d.severity == Severity::Error)
    );
    let reference = |rtype: &str, module: Option<&str>| RulesetSourceReference {
        rtype: rtype.into(),
        module: module.map(str::to_owned),
    };
    assert_eq!(
        report.source_references,
        BTreeMap::from([
            (
                parent.into(),
                BTreeSet::from([reference("RULE-SET", Some("Alpha"))])
            ),
            (
                shared.into(),
                BTreeSet::from([
                    reference("DOMAIN-SET", Some("Alpha")),
                    reference("DOMAIN-SET", Some("Beta")),
                    reference("RULE-SET", None),
                ])
            ),
        ])
    );
    assert_eq!(report.remote_rulesets.len(), 2);
}

#[test]
fn inline_resource_ownership_comes_from_its_definition_not_its_caller() {
    let dir = tempfile_dir();
    fs::write(dir.join("parent.list"), "DOMAIN-SET,child.list\n").unwrap();
    fs::write(dir.join("child.list"), "nested.example.test\n").unwrap();
    let remote = "https://sets.example.test/module.list";
    let mut profile = crate::profile::parse_str(
        &format!("[Ruleset Main]\nRULE-SET,parent.list\n[Ruleset Module]\nDOMAIN-SET,{remote}\n[Rule]\nRULE-SET,Main,DIRECT\nRULE-SET,Module,DIRECT\nFINAL,DIRECT\n"),
        &ParseOptions::default(),
    ).unwrap();
    profile.sections[1].entries[0].set_module("Definition");
    profile.sections[2].entries[0].set_module("Caller");
    let report = expand_profile_rules(
        &profile,
        &ExpandOptions {
            base_dir: dir.to_path_buf(),
            remote_texts: HashMap::from([(remote.into(), String::new())]),
            ..Default::default()
        },
    );
    assert!(
        !report
            .diagnostics
            .iter()
            .any(|d| d.severity == Severity::Error)
    );
    for name in ["parent.list", "child.list"] {
        let path = dir
            .join(name)
            .canonicalize()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert_eq!(report.source_references[&path].len(), 1);
        assert!(
            report.source_references[&path]
                .iter()
                .all(|r| r.module.is_none())
        );
    }
    assert_eq!(
        report.source_references[remote],
        BTreeSet::from([RulesetSourceReference {
            rtype: "DOMAIN-SET".into(),
            module: Some("Definition".into()),
        }])
    );
    assert_eq!(report.loaded_files.len(), 2);
}

#[test]
fn source_types_follow_actual_nested_expansion() {
    let dir = tempfile_dir();
    fs::write(
        dir.join("rules.list"),
        "DOMAIN,blocked.example.test\nDOMAIN-SET,domains.list\n",
    )
    .unwrap();
    fs::write(dir.join("domains.list"), "domain.example.test\n").unwrap();
    let remote = "https://sets.example.test/shared.list";
    let profile = crate::profile::parse_str(
        &format!("[Ruleset Inline]\nRULE-SET,rules.list\n[Ruleset Unused]\nRULE-SET,unused.list\n[Rule]\nRULE-SET,Inline,REJECT\nRULE-SET,rules.list,DIRECT\nRULE-SET,LAN,DIRECT\nRULE-SET,{remote},DIRECT\nDOMAIN-SET,{remote},DIRECT\nFINAL,DIRECT\n"),
        &ParseOptions::default(),
    ).unwrap();
    let report = expand_profile_rules(
        &profile,
        &ExpandOptions {
            base_dir: dir.to_path_buf(),
            remote_texts: HashMap::from([(remote.into(), String::new())]),
            ..Default::default()
        },
    );
    assert!(
        !report
            .diagnostics
            .iter()
            .any(|d| d.severity == Severity::Error)
    );
    let path = |name: &str| {
        dir.join(name)
            .canonicalize()
            .unwrap()
            .to_string_lossy()
            .into_owned()
    };
    assert_eq!(
        report.source_types,
        BTreeMap::from([
            (path("rules.list"), BTreeSet::from(["RULE-SET".into()])),
            (path("domains.list"), BTreeSet::from(["DOMAIN-SET".into()])),
            (
                remote.into(),
                BTreeSet::from(["RULE-SET".into(), "DOMAIN-SET".into()])
            ),
        ])
    );
    assert_eq!(report.remote_rulesets.len(), 1);
    assert_eq!(report.loaded_files.len(), 2);
}

#[test]
fn expand_remote_ruleset_from_map() {
    let profile = crate::profile::parse_physical_str(
        "[Rule]\nRULE-SET,https://rules.example.test/ads.list,REJECT\nFINAL,DIRECT\n",
    )
    .unwrap();
    let mut remote = std::collections::HashMap::new();
    remote.insert(
        "https://rules.example.test/ads.list".into(),
        "DOMAIN-SUFFIX,ads.example.test\nDOMAIN,tracker.example.test\n".into(),
    );
    let report = expand_profile_rules(
        &profile,
        &ExpandOptions {
            expand_local: true,
            remote_texts: remote,
            ..Default::default()
        },
    );
    assert!(report.rules.iter().any(|r| {
        r.rule.rtype == "DOMAIN-SUFFIX"
            && r.rule.value.as_deref() == Some("ads.example.test")
            && r.rule.policy.as_deref() == Some("REJECT")
    }));
    assert!(
        report
            .diagnostics
            .iter()
            .any(|d| d.message.contains("remote expanded"))
    );
}

#[test]
fn nested_remote_refresh_metadata_tracks_reachable_named_sets() {
    let parent = "https://sets.example.test/parent.list";
    let child = "https://sets.example.test/child.list";
    let disabled = "https://sets.example.test/disabled.list";
    let profile = crate::profile::parse_str(
        &format!("[Ruleset Unused]\nRULE-SET,https://sets.example.test/unused.list\n[Ruleset Used]\nRULE-SET,{parent},update-interval=-1\n[Rule]\nRULE-SET,Used,REJECT\nFINAL,DIRECT\n"),
        &ParseOptions::default(),
    ).unwrap();
    let report = expand_profile_rules(
        &profile,
        &ExpandOptions {
            remote_update_interval: Duration::from_secs(300),
            remote_texts: HashMap::from([(
                parent.into(),
                format!(
                    "DOMAIN-SET,{child},update-interval=120\nDOMAIN-SET,{child},update-interval=-1\nDOMAIN-SET,{child},update-interval=60\nDOMAIN-SET,{disabled},update-interval=-1\n"
                ),
            )]),
            ..Default::default()
        },
    );
    assert_eq!(
        report.remote_rulesets,
        vec![
            RemoteRuleset {
                url: parent.into(),
                update_interval: None
            },
            RemoteRuleset {
                url: child.into(),
                update_interval: Some(Duration::from_secs(60))
            },
            RemoteRuleset {
                url: disabled.into(),
                update_interval: None
            },
        ]
    );
    assert!(
        !report
            .diagnostics
            .iter()
            .any(|d| d.severity == Severity::Error)
    );
}

#[test]
fn wildcard_rules_inherit_policy_and_flags() {
    let profile = crate::profile::parse_physical_str(
        "[Ruleset Wildcards]\n\
         DOMAIN-WILDCARD,cdn[1-3]-*.example.test\n\
         [Rule]\n\
         RULE-SET,Wildcards,REJECT,extended-matching\n",
    )
    .unwrap();
    let report = expand_profile_rules(
        &profile,
        &ExpandOptions {
            expand_local: true,
            ..Default::default()
        },
    );
    let wildcard = report
        .rules
        .iter()
        .find(|expanded| expanded.rule.rtype == "DOMAIN-WILDCARD")
        .expect("wildcard rule should expand");
    assert_eq!(wildcard.rule.policy.as_deref(), Some("REJECT"));
    assert!(
        wildcard
            .rule
            .flags
            .iter()
            .any(|flag| flag == "extended-matching")
    );
}

#[test]
fn set_items_with_invalid_domain_patterns_are_left_out() {
    let profile = crate::profile::parse_physical_str(
        "[Ruleset Patterns]\n\
         DOMAIN-REGEX,'^(www|api)\\.example\\.test$'\n\
         DOMAIN-REGEX,(?=x)\n\
         NOT,((DOMAIN-REGEX,^[unclosed))\n\
         [Rule]\n\
         RULE-SET,Patterns,REJECT,extended-matching\n",
    )
    .unwrap();
    let report = expand_profile_rules(
        &profile,
        &ExpandOptions {
            expand_local: true,
            ..Default::default()
        },
    );
    let kept: Vec<_> = report
        .rules
        .iter()
        .map(|expanded| (expanded.rule.rtype.as_str(), expanded.rule.value.as_deref()))
        .collect();
    assert_eq!(
        kept,
        [("DOMAIN-REGEX", Some(r"^(www|api)\.example\.test$"))]
    );
    assert!(
        report.rules[0]
            .rule
            .flags
            .iter()
            .any(|flag| flag == "extended-matching")
    );
    let warnings: Vec<_> = report
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.severity == Severity::Warning)
        .map(|diagnostic| (diagnostic.line, diagnostic.message.as_str()))
        .collect();
    assert_eq!(warnings.len(), 2, "{warnings:?}");
    assert!(warnings[0].1.starts_with("DOMAIN-REGEX pattern `(?=x)`"));
    assert!(
        warnings[1]
            .1
            .starts_with("DOMAIN-REGEX pattern `^[unclosed`")
    );
    assert!(
        warnings
            .iter()
            .all(|(_, message)| message.ends_with("; the set item is left out"))
    );
}

#[test]
fn one_extended_domain_entry_enables_matching_for_the_whole_set() {
    let profile = crate::profile::parse_physical_str(
        "[Ruleset Domains]\n\
         DOMAIN,first.example.test\n\
         IP-CIDR,192.0.2.0/24\n\
         DOMAIN-KEYWORD,trigger,extended-matching\n\
         [Rule]\n\
         RULE-SET,Domains,DIRECT\n",
    )
    .unwrap();
    let report = expand_profile_rules(
        &profile,
        &ExpandOptions {
            expand_local: true,
            ..Default::default()
        },
    );

    let first = report
        .rules
        .iter()
        .find(|expanded| expanded.rule.value.as_deref() == Some("first.example.test"))
        .expect("first domain should expand");
    assert!(
        first
            .rule
            .flags
            .iter()
            .any(|flag| flag.eq_ignore_ascii_case("extended-matching"))
    );
    let cidr = report
        .rules
        .iter()
        .find(|expanded| expanded.rule.rtype == "IP-CIDR")
        .expect("CIDR should expand");
    assert!(
        !cidr
            .rule
            .flags
            .iter()
            .any(|flag| flag.eq_ignore_ascii_case("extended-matching")),
        "the domain-only modifier must not leak to incompatible entries"
    );
}

#[test]
fn remote_inventory_includes_host_set_bindings_once() {
    let profile = crate::profile::parse_physical_str(
        "[Host]\n\
         DOMAIN-SET:https://sets.example.test/domains.list = 192.0.2.10\n\
         RULE-SET:https://sets.example.test/rules.list = server:192.0.2.53\n\
         [Rule]\n\
         RULE-SET,https://sets.example.test/rules.list,DIRECT\n\
         FINAL,DIRECT\n",
    )
    .unwrap();

    assert_eq!(
        collect_remote_ruleset_urls(&profile),
        [
            "https://sets.example.test/rules.list".to_string(),
            "https://sets.example.test/domains.list".to_string(),
        ]
    );
}

#[test]
fn remote_inventory_merges_effective_update_intervals() {
    let profile = crate::profile::parse_physical_str(
        "[Host]\n\
         DOMAIN-SET:https://sets.example.test/hosts.list = 192.0.2.10\n\
         [Rule]\n\
         RULE-SET,https://sets.example.test/shared.list,DIRECT,update-interval=-1\n\
         DOMAIN-SET,https://sets.example.test/shared.list,DIRECT,update-interval=120\n\
         RULE-SET,https://sets.example.test/shared.list,DIRECT,update-interval=60\n\
         RULE-SET,https://sets.example.test/disabled.list,DIRECT,update-interval=-1\n\
         DOMAIN-SET,https://sets.example.test/zero.list,DIRECT,update-interval=0\n\
         FINAL,DIRECT\n",
    )
    .unwrap();

    assert_eq!(
        collect_remote_rulesets(&profile, Duration::from_secs(300)),
        [
            RemoteRuleset {
                url: "https://sets.example.test/shared.list".into(),
                update_interval: Some(Duration::from_secs(60)),
            },
            RemoteRuleset {
                url: "https://sets.example.test/disabled.list".into(),
                update_interval: None,
            },
            RemoteRuleset {
                url: "https://sets.example.test/zero.list".into(),
                update_interval: Some(Duration::from_secs(300)),
            },
            RemoteRuleset {
                url: "https://sets.example.test/hosts.list".into(),
                update_interval: Some(Duration::from_secs(300)),
            },
        ]
    );
}

#[test]
fn inline_members_keep_their_physical_source_for_local_references() {
    let dir = tempfile_dir();
    let child = dir.join("child");
    fs::create_dir(&child).unwrap();
    let root = dir.join("Example.conf");
    fs::write(&root, "[Ruleset Outer]\n#!include child/Inline.conf\n[Rule]\nRULE-SET,Outer,REJECT\nFINAL,DIRECT\n").unwrap();
    fs::write(
        child.join("Inline.conf"),
        "[Ruleset Outer]\nRULE-SET,Rules.list\n",
    )
    .unwrap();
    fs::write(child.join("Rules.list"), "DOMAIN,correct.example.test\n").unwrap();
    fs::write(dir.join("Rules.list"), "DOMAIN,wrong.example.test\n").unwrap();
    let profile = parse_file(&root, &ParseOptions::default()).unwrap();
    let report = expand_profile_rules(
        &profile,
        &ExpandOptions {
            base_dir: dir.to_path_buf(),
            ..Default::default()
        },
    );
    assert!(
        !report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.severity == Severity::Error)
    );
    assert!(report.rules.iter().any(|entry| entry.rule.value.as_deref()
        == Some("correct.example.test")
        && entry.rule.policy.as_deref() == Some("REJECT")));
    assert!(
        !report
            .rules
            .iter()
            .any(|entry| entry.rule.value.as_deref() == Some("wrong.example.test"))
    );
    validate_ruleset_file(&root, "Outer", None).unwrap();
}

#[test]
fn ruleset_file_members_drop_inline_comments() {
    let text = "DOMAIN,one.example.test // one\r\nIP-CIDR,192.0.2.0/24,no-resolve\t# two\r\nURL-REGEX,^http://three.example.test/a ; three\nAND,((DOMAIN,four.example.test),(DST-PORT,443)) // four\n";
    let url = "https://rules.example.test/notes.list";
    let dir = tempfile_dir();
    fs::write(dir.join("notes.list"), text).unwrap();
    for reference in [url, "notes.list"] {
        let profile = crate::profile::parse_physical_str(&format!(
            "[Rule]\nRULE-SET,{reference},REJECT\nFINAL,DIRECT\n"
        ))
        .unwrap();
        let report = expand_profile_rules(
            &profile,
            &ExpandOptions {
                base_dir: dir.to_path_buf(),
                remote_texts: HashMap::from([(url.into(), text.into())]),
                ..Default::default()
            },
        );
        assert!(
            report
                .diagnostics
                .iter()
                .all(|d| d.severity != Severity::Error),
            "{:?}",
            report.diagnostics
        );
        let members: Vec<_> = report
            .rules
            .iter()
            .filter(|r| r.rule.policy.as_deref() == Some("REJECT"))
            .map(|r| {
                (
                    r.rule.rtype.as_str(),
                    r.rule.value.as_deref(),
                    r.rule.flags.clone(),
                )
            })
            .collect();
        assert_eq!(
            members,
            [
                ("DOMAIN", Some("one.example.test"), vec![]),
                (
                    "IP-CIDR",
                    Some("192.0.2.0/24"),
                    vec!["no-resolve".to_string()]
                ),
                ("URL-REGEX", Some("^http://three.example.test/a"), vec![]),
                (
                    "AND",
                    Some("((DOMAIN,four.example.test),(DST-PORT,443))"),
                    vec![]
                ),
            ],
            "{reference}"
        );
    }
}

#[test]
fn expand_local_ruleset() {
    let dir = tempfile_dir();
    let set_path = dir.join("ads.list");
    fs::write(
        &set_path,
        "DOMAIN-SUFFIX,ads.example\nDOMAIN,tracker.test\n",
    )
    .unwrap();

    let conf = dir.join("main.conf");
    let mut f = fs::File::create(&conf).unwrap();
    writeln!(
        f,
        "[Proxy]\nA = http, 1.1.1.1, 80\n[Rule]\nRULE-SET,ads.list,REJECT\nFINAL,A\n"
    )
    .unwrap();

    let profile = parse_file(&conf, &ParseOptions::physical()).unwrap();
    let report = expand_profile_rules(
        &profile,
        &ExpandOptions {
            base_dir: dir.to_path_buf(),
            ..Default::default()
        },
    );
    assert!(
        report
            .diagnostics
            .iter()
            .all(|d| d.severity != Severity::Error),
        "{:?}",
        report.diagnostics
    );
    assert!(report.rules.iter().any(|r| {
        r.rule.rtype == "DOMAIN-SUFFIX"
            && r.rule.value.as_deref() == Some("ads.example")
            && r.rule.policy.as_deref() == Some("REJECT")
    }));
    assert!(report.rules.iter().any(|r| r.rule.rtype == "FINAL"));
}

#[test]
fn pre_matching_ruleset_rejects_unsupported_child_types() {
    let dir = tempfile_dir();
    let set_path = dir.join("invalid-pre-match.list");
    fs::write(
        &set_path,
        "DOMAIN,blocked.example.test\n\
         AND,((DEST-PORT,443),(PROTOCOL,TCP))\n",
    )
    .unwrap();
    let profile = crate::profile::parse_physical_str(
        "[Rule]\nRULE-SET,invalid-pre-match.list,REJECT,pre-matching\nFINAL,DIRECT\n",
    )
    .unwrap();
    let diagnostics = validate_rulesets(
        &profile,
        &ExpandOptions {
            base_dir: dir.to_path_buf(),
            ..Default::default()
        },
    );
    assert!(diagnostics.iter().any(|diagnostic| {
        diagnostic.severity == Severity::Error
            && diagnostic
                .message
                .contains("unsupported rule type `PROTOCOL`")
    }));
}

#[test]
fn expand_domain_set_dot_suffix() {
    let dir = tempfile_dir();
    let set_path = dir.join("dom.txt");
    fs::write(&set_path, ".google.com\nexample.com\n").unwrap();
    let conf = dir.join("main.conf");
    fs::write(&conf, "[Rule]\nDOMAIN-SET,dom.txt,DIRECT\nFINAL,DIRECT\n").unwrap();
    let profile = parse_file(&conf, &ParseOptions::default()).unwrap();
    let report = expand_profile_rules(
        &profile,
        &ExpandOptions {
            base_dir: dir.to_path_buf(),
            ..Default::default()
        },
    );
    assert!(report.rules.iter().any(|r| {
        r.rule.rtype == "DOMAIN-SUFFIX" && r.rule.value.as_deref() == Some("google.com")
    }));
    assert!(
        report.rules.iter().any(|r| {
            r.rule.rtype == "DOMAIN" && r.rule.value.as_deref() == Some("example.com")
        })
    );
}

#[test]
fn expansion_stops_at_the_configured_byte_budget() {
    let profile = crate::profile::parse_str(
        "[Ruleset Many]\n\
         DOMAIN,one.example.test\n\
         DOMAIN,two.example.test\n\
         DOMAIN,three.example.test\n\
         [Rule]\n\
         RULE-SET,Many,REJECT\n\
         FINAL,DIRECT\n",
        &ParseOptions::default(),
    )
    .unwrap();
    let baseline = expand_profile_rules(&profile, &ExpandOptions::default());
    let budget = baseline.rules.iter().take(2).map(expanded_rule_bytes).sum();
    let report = expand_profile_rules(
        &profile,
        &ExpandOptions {
            max_expanded_rule_bytes: budget,
            ..Default::default()
        },
    );

    assert_eq!(report.rules.len(), 2);
    assert_eq!(
        report
            .diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.message.contains("expansion budget exceeded"))
            .count(),
        1
    );
    assert!(
        report
            .rules
            .iter()
            .all(|expanded| expanded.rule.rtype == "DOMAIN")
    );
}

#[test]
#[ignore = "release-only million-entry resource regression"]
fn large_resources_have_no_entry_count_limit() {
    const COUNT: usize = 1_000_001;
    for (kind, line) in [
        ("DOMAIN-SET", "example.test\n"),
        ("RULE-SET", "DOMAIN,example.test\n"),
    ] {
        let source = line.repeat(COUNT);
        let entries = if kind == "DOMAIN-SET" {
            crate::profile::domain_set_entries(&source)
        } else {
            crate::profile::ruleset_resource_entries(&source)
        }
        .unwrap();
        assert_eq!(entries.len(), COUNT);
        assert!(entries.iter().all(|entry| entry.error.is_none()));
        drop(entries);
        let profile = crate::profile::parse_str(
            &format!("[Rule]\n{kind},https://sets.example.test/mock-list,DIRECT\n"),
            &ParseOptions::default(),
        )
        .unwrap();
        let report = expand_profile_rules(
            &profile,
            &ExpandOptions {
                remote_texts: HashMap::from([(
                    "https://sets.example.test/mock-list".into(),
                    source,
                )]),
                ..Default::default()
            },
        );
        assert!(
            report
                .diagnostics
                .iter()
                .all(|diagnostic| diagnostic.severity != Severity::Error),
            "{:?}",
            report.diagnostics
        );
        assert_eq!(report.rules.len(), COUNT);
    }
}

#[test]
fn repeated_local_set_reuses_the_canonical_source() {
    let dir = tempfile_dir();
    fs::write(dir.join("shared.list"), "DOMAIN,shared.example.test\n").unwrap();
    let profile = crate::profile::parse_str(
        "[Rule]\n\
         RULE-SET,shared.list,REJECT\n\
         RULE-SET,shared.list,DIRECT\n",
        &ParseOptions::default(),
    )
    .unwrap();
    let report = expand_profile_rules(
        &profile,
        &ExpandOptions {
            base_dir: dir.to_path_buf(),
            ..Default::default()
        },
    );

    assert_eq!(report.loaded_files.len(), 1);
    assert!(report.rules.iter().any(|expanded| {
        expanded.rule.value.as_deref() == Some("shared.example.test")
            && expanded.rule.policy.as_deref() == Some("REJECT")
    }));
    assert!(report.rules.iter().any(|expanded| {
        expanded.rule.value.as_deref() == Some("shared.example.test")
            && expanded.rule.policy.as_deref() == Some("DIRECT")
    }));
}

#[test]
fn expand_builtin_rulesets_into_runtime_rules() {
    let profile = crate::profile::parse_str(
        "[Rule]\nRULE-SET,lan,Private,no-resolve\nRULE-SET,SYSTEM,System\nFINAL,DIRECT\n",
        &ParseOptions::default(),
    )
    .unwrap();
    let report = expand_profile_rules(&profile, &ExpandOptions::default());

    assert!(
        report
            .diagnostics
            .iter()
            .all(|diagnostic| diagnostic.severity != Severity::Error),
        "{:?}",
        report.diagnostics
    );
    assert!(
        report
            .rules
            .iter()
            .all(|expanded| !expanded.rule.rtype.eq_ignore_ascii_case("RULE-SET"))
    );
    let local = report
        .rules
        .iter()
        .find(|expanded| {
            expanded.rule.rtype == "DOMAIN-SUFFIX"
                && expanded.rule.value.as_deref() == Some("local")
        })
        .unwrap();
    assert_eq!(local.rule.policy.as_deref(), Some("Private"));
    assert_eq!(local.origin, "builtin:LAN");
    assert!(
        local
            .rule
            .flags
            .iter()
            .any(|flag| flag.eq_ignore_ascii_case("no-resolve"))
    );

    let captive = report
        .rules
        .iter()
        .find(|expanded| expanded.rule.value.as_deref() == Some("captive.apple.com"))
        .unwrap();
    assert_eq!(captive.rule.policy.as_deref(), Some("System"));
    assert_eq!(captive.origin, "builtin:SYSTEM");
    assert!(report.rules.iter().any(|expanded| {
        expanded.rule.rtype == "PROCESS-NAME" && expanded.rule.value.as_deref() == Some("trustd")
    }));
    assert!(report.rules.iter().any(|expanded| {
        expanded.rule.rtype == "PROCESS-NAME" && expanded.rule.value.as_deref() == Some("netbiosd")
    }));
    assert!(report.rules.iter().all(|expanded| {
        expanded.origin != "builtin:SYSTEM" || expanded.rule.rtype != "USER-AGENT"
    }));
    assert_eq!(
        report
            .rules
            .iter()
            .filter(|expanded| expanded.origin == "builtin:LAN")
            .count(),
        LAN_RULESET.len()
    );
    assert_eq!(
        report
            .rules
            .iter()
            .filter(|expanded| expanded.origin == "builtin:SYSTEM")
            .count(),
        SYSTEM_RULESET.len()
    );
}

#[test]
fn missing_file_errors() {
    let profile =
        crate::profile::parse_physical_str("[Rule]\nRULE-SET,nope.list,DIRECT\nFINAL,DIRECT\n")
            .unwrap();
    let diags = validate_rulesets(&profile, &ExpandOptions::default());
    assert!(diags.iter().any(|d| d.message.contains("not found")));
}

fn tempfile_dir() -> crate::profile::TestDir {
    crate::profile::TestDir::new("ruleset")
}

#[test]
fn remote_payload_lists_expand_item_by_item() {
    let profile = crate::profile::parse_physical_str(
        "[Rule]\nRULE-SET,https://rules.example.test/mock.yaml,REJECT,no-resolve\nFINAL,DIRECT\n",
    )
    .unwrap();
    let mut remote = std::collections::HashMap::new();
    remote.insert(
        "https://rules.example.test/mock.yaml".into(),
        "# mock rule provider\npayload:\n\
         \x20 - '+.ads.example.test'\n\
         \x20 - tracker.example.test\n\
         \x20 - '*.one.example.test'\n\
         \x20 - 192.0.2.0/24\n\
         \x20 - GEOSITE,mock\n"
            .into(),
    );
    let report = expand_profile_rules(
        &profile,
        &ExpandOptions {
            expand_local: true,
            remote_texts: remote,
            ..Default::default()
        },
    );
    let rules: Vec<_> = report
        .rules
        .iter()
        .map(|rule| {
            (
                rule.rule.rtype.as_str(),
                rule.rule.value.as_deref().unwrap_or_default(),
                rule.rule.policy.as_deref().unwrap_or_default(),
                rule.line,
            )
        })
        .collect();
    assert_eq!(
        rules[..3],
        [
            ("DOMAIN-SUFFIX", "ads.example.test", "REJECT", Some(3)),
            ("DOMAIN", "tracker.example.test", "REJECT", Some(4)),
            ("IP-CIDR", "192.0.2.0/24", "REJECT", Some(6)),
        ]
    );
    assert!(
        report.rules[2]
            .rule
            .flags
            .iter()
            .any(|flag| flag == "no-resolve")
    );
    assert!(
        report
            .diagnostics
            .iter()
            .all(|diagnostic| diagnostic.severity != Severity::Error),
        "{:?}",
        report.diagnostics
    );
    let warnings: Vec<_> = report
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.severity == Severity::Warning)
        .map(|diagnostic| (diagnostic.line, diagnostic.message.as_str()))
        .collect();
    assert_eq!(warnings.len(), 2, "{warnings:?}");
    assert_eq!(warnings[0].0, Some(5));
    assert!(
        warnings[0]
            .1
            .contains("https://rules.example.test/mock.yaml")
    );
    assert!(warnings[0].1.contains("*.one.example.test"));
    assert_eq!(warnings[1].0, Some(7));
    assert!(warnings[1].1.contains("GEOSITE"));
}

#[test]
fn local_payload_lists_read_rules_without_targets() {
    let dir = tempfile_dir();
    fs::write(
        dir.join("mock.yaml"),
        "payload:\n\
         \x20 - DOMAIN-KEYWORD,mock\n\
         \x20 - DST-PORT,8080-8081\n\
         \x20 - IP-CIDR6,2001:db8::/32,no-resolve\n\
         \x20 - PROCESS-NAME,mock-app\n",
    )
    .unwrap();
    let conf = dir.join("main.conf");
    fs::write(&conf, "[Rule]\nRULE-SET,mock.yaml,DIRECT\nFINAL,REJECT\n").unwrap();
    let profile = parse_file(&conf, &ParseOptions::physical()).unwrap();
    let report = expand_profile_rules(
        &profile,
        &ExpandOptions {
            base_dir: dir.to_path_buf(),
            ..Default::default()
        },
    );
    assert!(
        report
            .diagnostics
            .iter()
            .all(|diagnostic| diagnostic.severity == Severity::Info),
        "{:?}",
        report.diagnostics
    );
    let rules: Vec<_> = report
        .rules
        .iter()
        .map(|rule| {
            (
                rule.rule.rtype.as_str(),
                rule.rule.value.as_deref().unwrap_or_default(),
                rule.line,
                rule.file.as_deref() == Some(dir.join("mock.yaml").as_path()),
            )
        })
        .collect();
    assert_eq!(
        rules,
        [
            ("DOMAIN-KEYWORD", "mock", Some(2), true),
            ("DEST-PORT", "8080-8081", Some(3), true),
            ("IP-CIDR6", "2001:db8::/32", Some(4), true),
            ("PROCESS-NAME", "mock-app", Some(5), true),
            ("FINAL", "", Some(3), false),
        ]
    );
    assert!(
        report.rules[2]
            .rule
            .flags
            .iter()
            .any(|flag| flag == "no-resolve")
    );
}

#[test]
fn unreadable_payload_lists_fail_the_rule_set() {
    let dir = tempfile_dir();
    fs::write(dir.join("broken.yaml"), "payload: example.test\n").unwrap();
    let profile =
        crate::profile::parse_physical_str("[Rule]\nRULE-SET,broken.yaml,DIRECT\nFINAL,REJECT\n")
            .unwrap();
    let diagnostics = validate_rulesets(
        &profile,
        &ExpandOptions {
            base_dir: dir.to_path_buf(),
            ..Default::default()
        },
    );
    assert!(diagnostics.iter().any(|diagnostic| {
        diagnostic.severity == Severity::Error
            && diagnostic
                .message
                .contains("invalid RULE-SET payload list `broken.yaml`")
    }));
}

#[test]
fn text_payload_lists_expand_one_item_per_line() {
    let dir = tempfile_dir();
    // Without the parameter the same lines read as rule lines.
    let lines = "# mock rule provider\n\
                 +.ads.example.test\n\
                 DOMAIN-KEYWORD,mock\n\
                 DST-PORT,8080\n\
                 // comment\n\
                 '*.one.example.test'\n\
                 192.0.2.0/24\n";
    fs::write(dir.join("mock.list"), lines).unwrap();
    let conf = dir.join("main.conf");
    fs::write(
        &conf,
        "[Rule]\n\
         RULE-SET,mock.list,DIRECT,payload-format=text\n\
         RULE-SET,https://rules.example.test/mock.txt,REJECT,update-interval=60,payload-format=TEXT,no-resolve\n\
         FINAL,REJECT\n",
    )
    .unwrap();
    let profile = parse_file(&conf, &ParseOptions::physical()).unwrap();
    let mut remote = std::collections::HashMap::new();
    remote.insert(
        "https://rules.example.test/mock.txt".into(),
        "payload:\n203.0.113.0/24\n".into(),
    );
    let report = expand_profile_rules(
        &profile,
        &ExpandOptions {
            base_dir: dir.to_path_buf(),
            remote_texts: remote,
            ..Default::default()
        },
    );
    let rules: Vec<_> = report
        .rules
        .iter()
        .map(|rule| {
            (
                rule.rule.rtype.as_str(),
                rule.rule.value.as_deref().unwrap_or_default(),
                rule.rule.policy.as_deref().unwrap_or_default(),
                rule.line,
            )
        })
        .collect();
    assert_eq!(
        rules,
        [
            ("DOMAIN-SUFFIX", "ads.example.test", "DIRECT", Some(2)),
            ("DOMAIN-KEYWORD", "mock", "DIRECT", Some(3)),
            ("DEST-PORT", "8080", "DIRECT", Some(4)),
            ("IP-CIDR", "192.0.2.0/24", "DIRECT", Some(7)),
            ("IP-CIDR", "203.0.113.0/24", "REJECT", Some(2)),
            ("FINAL", "", "REJECT", Some(4)),
        ]
    );
    assert!(
        report.rules[4]
            .rule
            .flags
            .iter()
            .any(|flag| flag == "no-resolve")
    );
    let warnings: Vec<_> = report
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.severity != Severity::Info)
        .map(|diagnostic| {
            (
                diagnostic.severity,
                diagnostic.line,
                diagnostic.message.as_str(),
            )
        })
        .collect();
    assert_eq!(
        warnings,
        [
            (
                Severity::Warning,
                Some(6),
                "RULE-SET `mock.list` line 6: the item is left out: \
                 `'*.one.example.test'` is not supported"
            ),
            // A declared text list is not read by its first line.
            (
                Severity::Warning,
                Some(1),
                "RULE-SET `https://rules.example.test/mock.txt` line 1: the item is left out: \
                 `payload:` is not a domain"
            ),
        ]
    );
    assert_eq!(
        report
            .diagnostics
            .iter()
            .find(|d| d.line == Some(6))
            .unwrap()
            .file
            .as_deref(),
        Some(dir.join("mock.list").as_path())
    );
}

#[test]
fn payload_format_applies_to_files_and_downloads_alone() {
    let profile = crate::profile::parse_physical_str(
        "[Rule]\n\
         RULE-SET,LAN,DIRECT,payload-format=text\n\
         RULE-SET,Mock,DIRECT,payload-format=text\n\
         FINAL,REJECT\n\
         [Ruleset Mock]\n\
         DOMAIN,example.test\n",
    )
    .unwrap();
    let report = expand_profile_rules(&profile, &ExpandOptions::default());
    let warnings: Vec<_> = report
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.severity == Severity::Warning)
        .map(|diagnostic| (diagnostic.line, diagnostic.message.as_str()))
        .collect();
    assert_eq!(
        warnings,
        [
            (
                Some(2),
                "RULE-SET `LAN` is not a file or a download; payload-format is ignored"
            ),
            (
                Some(3),
                "RULE-SET `Mock` is not a file or a download; payload-format is ignored"
            ),
        ]
    );
    assert!(
        report
            .rules
            .iter()
            .any(|rule| rule.rule.value.as_deref() == Some("example.test"))
    );
}

fn guarded_rules(report: &ExpandReport) -> Vec<(String, Vec<String>)> {
    report
        .rules
        .iter()
        .map(|expanded| {
            (
                expanded.rule.raw.clone(),
                expanded
                    .guard
                    .as_ref()
                    .map(|guard| guard.conditions.clone())
                    .unwrap_or_default(),
            )
        })
        .collect()
}

#[test]
fn sub_rule_lists_expand_in_place_under_their_conditions() {
    let profile = crate::profile::parse_physical_str(
        "[Ruleset Video]\n\
         DOMAIN-SUFFIX,video.example.test\n\
         [Sub Rule media]\n\
         RULE-SET,Video,Proxy\n\
         SUB-RULE,(DEST-PORT,443),secure\n\
         DOMAIN,plain.example.test,DIRECT\n\
         [sub rule SECURE]\n\
         IP-CIDR,192.0.2.0/24,Proxy,no-resolve\n\
         FINAL,REJECT\n\
         [Rule]\n\
         DOMAIN,first.example.test,DIRECT\n\
         SUB-RULE,(DOMAIN-SUFFIX,example.test),media\n\
         FINAL,DIRECT\n",
    )
    .unwrap();
    let report = expand_profile_rules(&profile, &ExpandOptions::default());
    assert!(report.diagnostics.is_empty(), "{:?}", report.diagnostics);
    let media = "(DOMAIN-SUFFIX,example.test)".to_string();
    let secure = "(DEST-PORT,443)".to_string();
    assert_eq!(
        guarded_rules(&report),
        [
            ("DOMAIN,first.example.test,DIRECT".to_string(), vec![]),
            (
                "DOMAIN-SUFFIX,video.example.test,Proxy".to_string(),
                vec![media.clone()]
            ),
            (
                "IP-CIDR,192.0.2.0/24,Proxy,no-resolve".to_string(),
                vec![media.clone(), secure.clone()]
            ),
            (
                "FINAL,REJECT".to_string(),
                vec![media.clone(), secure.clone()]
            ),
            // A matching nested condition ends the outer list as well.
            (
                "DOMAIN,plain.example.test,DIRECT".to_string(),
                vec![media, "(NOT,((DEST-PORT,443)))".to_string()]
            ),
            ("FINAL,DIRECT".to_string(), vec![]),
        ]
    );
    assert_eq!(report.rules[4].guard.as_ref().unwrap().list, "media");
    assert_eq!(report.rules[2].guard.as_ref().unwrap().list, "secure");
    // The declaration owns everything its list produced.
    assert_eq!(report.declarations[1].rules, 1..5);
}

#[test]
fn sub_rule_depth_is_bounded_independently_of_rule_set_depth() {
    let profile = crate::profile::parse_physical_str(
        "[Rule]\n\
         SUB-RULE,(PROTOCOL,TCP),outer\n\
         [Sub Rule outer]\n\
         RULE-SET,child,DIRECT\n\
         SUB-RULE,(DEST-PORT,443),inner\n\
         [Sub Rule inner]\n\
         FINAL,REJECT\n\
         [Ruleset child]\n\
         DOMAIN,example.test\n",
    )
    .unwrap();
    let report = expand_profile_rules(
        &profile,
        &ExpandOptions {
            max_depth: 1,
            ..Default::default()
        },
    );
    assert_eq!(report.rules.len(), 1);
    assert_eq!(report.rules[0].rule.rtype, "DOMAIN");
    assert_eq!(report.diagnostics.len(), 1);
    let error = &report.diagnostics[0];
    assert_eq!(error.severity, Severity::Error);
    assert_eq!(error.line, Some(5));
    assert!(error.message.contains("SUB-RULE expansion depth exceeded"));
}

#[test]
fn empty_sub_rule_branches_also_consume_the_expansion_budget() {
    let profile = crate::profile::parse_physical_str(
        "[Rule]\n\
         SUB-RULE,(PROTOCOL,TCP),outer\n\
         [Sub Rule outer]\n\
         SUB-RULE,(DEST-PORT,443),empty\n\
         SUB-RULE,(DEST-PORT,80),empty\n\
         [Sub Rule empty]\n",
    )
    .unwrap();
    let baseline = expand_profile_rules(&profile, &ExpandOptions::default());
    assert!(baseline.rules.is_empty() && baseline.diagnostics.is_empty());
    let report = expand_profile_rules(
        &profile,
        &ExpandOptions {
            max_expanded_rule_bytes: 128,
            ..Default::default()
        },
    );
    assert!(report.rules.is_empty());
    assert_eq!(report.diagnostics.len(), 1);
    let error = &report.diagnostics[0];
    assert_eq!(error.severity, Severity::Error);
    assert_eq!(error.line, Some(5));
    assert!(error.message.contains("expansion budget exceeded"));
}

#[test]
fn sub_rule_references_that_cannot_be_entered_are_errors() {
    let profile = crate::profile::parse_physical_str(
        "[Sub Rule loop-a]\n\
         SUB-RULE,(DOMAIN,a.example.test),loop-b\n\
         DOMAIN,kept.example.test,DIRECT\n\
         [Sub Rule loop-b]\n\
         SUB-RULE,(DOMAIN,b.example.test),loop-a\n\
         [Ruleset Members]\n\
         SUB-RULE,(DOMAIN,c.example.test),loop-a\n\
         [Rule]\n\
         SUB-RULE,(DOMAIN-SUFFIX,example.test),loop-a\n\
         SUB-RULE,(DOMAIN-SUFFIX,example.test),missing\n\
         SUB-RULE,DOMAIN-SUFFIX,example.test\n\
         SUB-RULE,(RULE-SET,Members),loop-a\n\
         RULE-SET,Members,DIRECT\n",
    )
    .unwrap();
    let report = expand_profile_rules(
        &profile,
        &ExpandOptions {
            expand_local: true,
            ..Default::default()
        },
    );
    let messages: Vec<_> = report
        .diagnostics
        .iter()
        .map(|diagnostic| {
            (
                diagnostic.severity,
                diagnostic.line,
                diagnostic.message.as_str(),
            )
        })
        .collect();
    assert_eq!(messages.len(), 5, "{messages:?}");
    assert_eq!(
        messages[0],
        (
            Severity::Error,
            Some(5),
            "sub-rule list `loop-a` enters itself through SUB-RULE"
        )
    );
    assert_eq!(
        messages[1],
        (
            Severity::Error,
            Some(10),
            "sub-rule list `missing` is not defined"
        )
    );
    assert!(messages[2].2.contains("must be one rule in parentheses"));
    assert_eq!(
        messages[3].2,
        "SUB-RULE condition cannot be a RULE-SET rule"
    );
    assert_eq!(
        messages[4],
        (
            Severity::Warning,
            Some(7),
            "SUB-RULE is not supported in a rule set; the set item is left out"
        )
    );
    assert_eq!(
        guarded_rules(&report),
        [(
            "DOMAIN,kept.example.test,DIRECT".to_string(),
            vec![
                "(DOMAIN-SUFFIX,example.test)".to_string(),
                "(NOT,((DOMAIN,a.example.test)))".to_string()
            ]
        )]
    );
}

#[test]
fn remote_inventory_includes_sets_in_sub_rule_lists() {
    let profile = crate::profile::parse_physical_str(
        "[Sub Rule media]\n\
         RULE-SET,https://example.test/media.list,Proxy\n\
         [Rule]\n\
         SUB-RULE,(DOMAIN-SUFFIX,example.test),media\n",
    )
    .unwrap();
    let resources = collect_remote_rulesets(&profile, DEFAULT_RULESET_UPDATE_INTERVAL);
    assert_eq!(resources.len(), 1);
    assert_eq!(resources[0].url, "https://example.test/media.list");
}

const GEOSITE_URL: &str = "https://geo.example.test/geosite.dat";

fn geosite_database() -> GeoSiteDatabase {
    GeoSiteDatabase::decode(encode_geosite_list(&[
        (
            "MOCK",
            &[
                (GeoSiteKind::Full, "a.example.test", &[]),
                (GeoSiteKind::Suffix, "example.test", &["ads"]),
                (GeoSiteKind::Keyword, "mock", &["ads", "cn"]),
                (GeoSiteKind::Regex, r"^ad\d{1,3}\.example\.test$", &[]),
                (GeoSiteKind::Regex, "(?=lookahead)", &[]),
            ],
        ),
        ("empty", &[]),
    ]))
    .unwrap()
}

fn geosite_options() -> ExpandOptions {
    ExpandOptions {
        geosite: HashMap::from([(GEOSITE_URL.to_string(), geosite_database())]),
        ..Default::default()
    }
}

fn diagnostic_messages(report: &ExpandReport) -> Vec<(Severity, Option<usize>, &str)> {
    report
        .diagnostics
        .iter()
        .map(|diagnostic| {
            (
                diagnostic.severity,
                diagnostic.line,
                diagnostic.message.as_str(),
            )
        })
        .collect()
}

#[test]
fn geosite_categories_expand_into_domain_rules_in_place() {
    let profile = crate::profile::parse_physical_str(&format!(
        "[General]\ngeosite-url = {GEOSITE_URL}\n\
         [Rule]\n\
         DOMAIN,first.example.test,DIRECT\n\
         GEOSITE,Mock,Proxy,extended-matching\n\
         GEOSITE,mock@ADS@cn,REJECT\n\
         FINAL,DIRECT\n"
    ))
    .unwrap();
    let report = expand_profile_rules(&profile, &geosite_options());
    let rules: Vec<_> = report
        .rules
        .iter()
        .map(|rule| (rule.line, rule.origin.as_str(), rule.rule.raw.as_str()))
        .collect();
    assert_eq!(
        rules,
        [
            (Some(4), "<string>", "DOMAIN,first.example.test,DIRECT"),
            (Some(5), "geosite:mock", "DOMAIN,a.example.test,Proxy"),
            (Some(5), "geosite:mock", "DOMAIN-SUFFIX,example.test,Proxy"),
            (Some(5), "geosite:mock", "DOMAIN-KEYWORD,mock,Proxy"),
            (
                Some(5),
                "geosite:mock",
                r"DOMAIN-REGEX,'^ad\d{1,3}\.example\.test$',Proxy"
            ),
            (Some(6), "geosite:mock", "DOMAIN-KEYWORD,mock,REJECT"),
            (Some(7), "<string>", "FINAL,DIRECT"),
        ]
    );
    let regex = &report.rules[4].rule;
    assert_eq!(regex.value.as_deref(), Some(r"^ad\d{1,3}\.example\.test$"));
    assert_eq!(regex.policy.as_deref(), Some("Proxy"));
    assert_eq!(regex.flags, ["extended-matching"]);
    assert!(report.rules[5].rule.flags.is_empty());
    // The entry a domain rule cannot hold is left out with a warning.
    assert_eq!(
        diagnostic_messages(&report)
            .into_iter()
            .filter(|(severity, ..)| *severity != Severity::Info)
            .collect::<Vec<_>>(),
        [(
            Severity::Warning,
            Some(5),
            "GEOSITE `Mock`: DOMAIN-REGEX pattern `(?=lookahead)` is not a valid regular \
             expression: look-around, including look-ahead and look-behind, is not supported; the entry is left out"
        )]
    );
    let scopes: Vec<_> = report
        .set_scopes
        .iter()
        .map(|scope| {
            (
                scope.rtype.as_str(),
                scope.source.as_str(),
                scope.line,
                scope.rules.clone(),
            )
        })
        .collect();
    assert_eq!(
        scopes,
        [
            ("GEOSITE", "Mock", 5, 1..5),
            ("GEOSITE", "mock@ADS@cn", 6, 5..6)
        ]
    );
    assert_eq!(report.geosite_sources, BTreeSet::from([GEOSITE_URL.into()]));
    assert_eq!(report.remote_rulesets.len(), 1);
    assert_eq!(report.remote_rulesets[0].url, GEOSITE_URL);
    assert!(report.remote_refs.is_empty());
    assert!(report.source_references.contains_key(GEOSITE_URL));
}

#[test]
fn geosite_rules_wait_for_the_database_like_unfetched_sets() {
    let profile = crate::profile::parse_physical_str(&format!(
        "[General]\ngeosite-url = {GEOSITE_URL}\n[Rule]\nGEOSITE,mock,Proxy\nFINAL,DIRECT\n"
    ))
    .unwrap();
    let report = expand_profile_rules(&profile, &ExpandOptions::default());
    assert_eq!(
        diagnostic_messages(&report),
        [(
            Severity::Info,
            Some(4),
            "GEOSITE database not loaded: https://geo.example.test/geosite.dat"
        )]
    );
    let raws: Vec<_> = report
        .rules
        .iter()
        .map(|rule| rule.rule.raw.as_str())
        .collect();
    assert_eq!(raws, ["GEOSITE,mock,Proxy", "FINAL,DIRECT"]);
    assert_eq!(
        collect_remote_rulesets(&profile, Duration::from_secs(300)),
        [RemoteRuleset {
            url: GEOSITE_URL.into(),
            update_interval: Some(Duration::from_secs(300)),
        }]
    );
    // A database that no rule uses is not downloaded.
    let unused = crate::profile::parse_physical_str(&format!(
        "[General]\ngeosite-url = {GEOSITE_URL}\n[Rule]\nFINAL,DIRECT\n"
    ))
    .unwrap();
    assert!(collect_remote_rulesets(&unused, Duration::from_secs(300)).is_empty());
}

#[test]
fn geosite_problems_are_errors_in_the_profile_and_warnings_in_sets() {
    let profile = crate::profile::parse_physical_str(&format!(
        "[General]\ngeosite-url = {GEOSITE_URL}\n\
         [Ruleset Members]\n\
         GEOSITE,missing\n\
         GEOSITE,!mock\n\
         GEOSITE,mock\n\
         [Rule]\n\
         GEOSITE,missing,Proxy\n\
         GEOSITE,mock@nothing,Proxy\n\
         RULE-SET,Members,DIRECT\n"
    ))
    .unwrap();
    let report = expand_profile_rules(
        &profile,
        &ExpandOptions {
            expand_local: true,
            ..geosite_options()
        },
    );
    let messages: Vec<_> = diagnostic_messages(&report)
        .into_iter()
        .filter(|(severity, ..)| *severity != Severity::Info)
        .filter(|(.., message)| !message.contains("look-around"))
        .collect();
    assert_eq!(
        messages,
        [
            (
                Severity::Error,
                Some(8),
                "GEOSITE category `missing` is not in the database"
            ),
            (
                Severity::Warning,
                Some(9),
                "GEOSITE `mock@nothing` matches no database entries"
            ),
            (
                Severity::Warning,
                Some(4),
                "GEOSITE category `missing` is not in the database; the set item is left out"
            ),
            (
                Severity::Warning,
                Some(5),
                "GEOSITE `!mock`: negated categories are not supported; the set item is left out"
            ),
        ]
    );
    // The set's usable category still expands, with the set's policy.
    assert_eq!(
        report
            .rules
            .iter()
            .map(|rule| rule.rule.raw.as_str())
            .collect::<Vec<_>>(),
        [
            "DOMAIN,a.example.test,DIRECT",
            "DOMAIN-SUFFIX,example.test,DIRECT",
            "DOMAIN-KEYWORD,mock,DIRECT",
            r"DOMAIN-REGEX,'^ad\d{1,3}\.example\.test$',DIRECT",
        ]
    );

    let without_database = crate::profile::parse_physical_str(
        "[Ruleset Members]\nGEOSITE,mock\n[Rule]\nGEOSITE,mock,Proxy\nRULE-SET,Members,DIRECT\n",
    )
    .unwrap();
    let report = expand_profile_rules(
        &without_database,
        &ExpandOptions {
            expand_local: true,
            ..Default::default()
        },
    );
    assert_eq!(
        diagnostic_messages(&report),
        [
            (
                Severity::Error,
                Some(4),
                "GEOSITE `mock` needs a `geosite-url` database in [General]"
            ),
            (
                Severity::Warning,
                Some(2),
                "GEOSITE `mock` needs a `geosite-url` database in [General]; the set item is left out"
            ),
        ]
    );
    assert!(report.rules.is_empty());
}

#[test]
fn geosite_rules_cannot_be_negated_nested_or_used_as_conditions() {
    let profile = crate::profile::parse_physical_str(&format!(
        "[General]\ngeosite-url = {GEOSITE_URL}\n\
         [Sub Rule media]\n\
         GEOSITE,mock,Proxy\n\
         [Rule]\n\
         GEOSITE,!mock,Proxy\n\
         GEOSITE,@ads,Proxy\n\
         AND,((GEOSITE,mock),(PROTOCOL,UDP)),REJECT\n\
         SUB-RULE,(GEOSITE,mock),media\n\
         SUB-RULE,(PROTOCOL,TCP),media\n\
         FINAL,DIRECT\n"
    ))
    .unwrap();
    let validation = crate::profile::validate(&profile, &Default::default());
    let errors: Vec<_> = validation
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.severity == Severity::Error)
        .map(|diagnostic| (diagnostic.line, diagnostic.message.as_str()))
        .collect();
    assert!(
        errors.contains(&(
            Some(6),
            "GEOSITE `!mock`: negated categories are not supported"
        )),
        "{errors:?}"
    );
    assert!(
        errors.contains(&(Some(7), "GEOSITE `@ads` has no category")),
        "{errors:?}"
    );
    assert!(
        errors.iter().any(|(line, message)| *line == Some(8)
            && message.contains("GEOSITE cannot be used inside AND, OR or NOT")),
        "{errors:?}"
    );

    let report = expand_profile_rules(&profile, &geosite_options());
    assert!(
        diagnostic_messages(&report).contains(&(
            Severity::Error,
            Some(9),
            "SUB-RULE condition cannot be a GEOSITE rule"
        )),
        "{:?}",
        report.diagnostics
    );
    // The categories in a sub-rule list expand under its condition; the
    // invalid rules stay for validation to reject.
    assert_eq!(
        guarded_rules(&report)
            .into_iter()
            .map(|(raw, guards)| (raw, guards.len()))
            .collect::<Vec<_>>(),
        [
            ("AND,((GEOSITE,mock),(PROTOCOL,UDP)),REJECT".to_string(), 0),
            ("DOMAIN,a.example.test,Proxy".to_string(), 1),
            ("DOMAIN-SUFFIX,example.test,Proxy".to_string(), 1),
            ("DOMAIN-KEYWORD,mock,Proxy".to_string(), 1),
            (
                r"DOMAIN-REGEX,'^ad\d{1,3}\.example\.test$',Proxy".to_string(),
                1
            ),
            ("FINAL,DIRECT".to_string(), 0),
        ]
    );
}

#[test]
fn geosite_url_can_name_a_local_database() {
    let root = crate::profile::TestDir::new("mock-geosite");
    fs::write(root.path().join("geosite.dat"), b"").unwrap();
    let profile = crate::profile::parse_physical_str(
        "[General]\ngeosite-url = geosite.dat\n[Rule]\nGEOSITE,mock,Proxy\n",
    )
    .unwrap();
    let path = root
        .path()
        .canonicalize()
        .unwrap()
        .join("geosite.dat")
        .to_string_lossy()
        .into_owned();
    let report = expand_profile_rules(
        &profile,
        &ExpandOptions {
            base_dir: root.path().to_path_buf(),
            geosite: HashMap::from([(path.clone(), geosite_database())]),
            ..Default::default()
        },
    );
    assert_eq!(report.geosite_sources, BTreeSet::from([path]));
    assert!(report.remote_rulesets.is_empty());
    assert_eq!(report.rules.len(), 4);
    assert!(collect_remote_rulesets(&profile, Duration::from_secs(300)).is_empty());
}

#[test]
fn set_members_take_the_policy_unless_they_are_final_rules() {
    for (body, expected) in [
        ("DOMAIN,mock.example.test", "DOMAIN,mock.example.test,Proxy"),
        (
            "IP-CIDR,192.0.2.0/24,no-resolve",
            "IP-CIDR,192.0.2.0/24,Proxy,no-resolve",
        ),
        ("FINAL,DIRECT", "FINAL,DIRECT"),
        (" final", "final"),
        ("FINA", "FINA,Proxy"),
        ("ééé", "ééé,Proxy"),
    ] {
        assert_eq!(format_set_body_line(body, "Proxy"), expected);
    }
}
