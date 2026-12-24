use super::*;

#[tokio::test]
async fn snapshot_network_identity_is_used_by_sync_async_logical_and_early_rules() {
    let profile = crate::profile::parse_str(
        "[Rule]\nAND,((SUBNET,SSID:Mock-A),(PROTOCOL,TCP)),REJECT,pre-matching\nSUBNET,SSID:Mock-A,DIRECT\nFINAL,REJECT\n",
        &Default::default(),
    ).unwrap();
    let mut first = Router::from_profile(&profile, Default::default());
    first.bind_network(Some(Arc::new(crate::profile::SubnetNetwork {
        ssid: Some("Mock-A".into()),
        network_type: Some(crate::profile::SubnetNetworkType::Wifi),
        ..Default::default()
    })));
    let mut second = Router::from_profile(&profile, Default::default());
    second.bind_network(Some(Arc::new(crate::profile::SubnetNetwork {
        ssid: Some("Mock-B".into()),
        ..Default::default()
    })));
    let request = RequestMeta {
        host: "target.example.test".into(),
        protocol: Some("TCP".into()),
        ..Default::default()
    };
    assert_eq!(first.match_policy(&request), "DIRECT");
    assert_eq!(second.match_policy(&request), "REJECT");
    assert!(first.match_pre_matching(&request, None).is_some());
    assert!(second.match_pre_matching(&request, None).is_none());
    let mut request = request.clone();
    assert_eq!(
        first
            .match_detail_async(&mut request, None, None)
            .await
            .policy,
        "DIRECT"
    );
    assert_eq!(
        second
            .match_detail_async(&mut request, None, None)
            .await
            .policy,
        "REJECT"
    );
    request.network = Some(crate::profile::SubnetNetwork {
        ssid: Some("Mock-B".into()),
        ..Default::default()
    });
    assert_eq!(first.match_policy(&request), "REJECT");
}

#[test]
fn temporary_rules_and_editor_forks_keep_the_bound_network_identity() {
    let profile = crate::profile::parse_str("[Rule]\nFINAL,DIRECT\n", &Default::default()).unwrap();
    let mut router = Router::from_profile(&profile, Default::default());
    router.bind_network(Some(Arc::new(crate::profile::SubnetNetwork {
        ssid: Some("Mock-A".into()),
        ..Default::default()
    })));
    router
        .replace_temporary_rules(
            vec![TemporaryRuleEntry {
                id: 1,
                rule: "SUBNET,SSID:Mock-A,REJECT".into(),
            }],
            2,
            &profile,
        )
        .unwrap();
    let request = RequestMeta {
        host: "target.example.test".into(),
        ..Default::default()
    };
    assert_eq!(router.match_policy(&request), "REJECT");
    assert_eq!(
        router.fork_proxy_editor_context().match_policy(&request),
        "REJECT"
    );
    assert_eq!(router.network_ssid().as_deref(), Some("Mock-A"));
    let mut disconnected = Router::from_profile(&profile, Default::default());
    disconnected.bind_network(Some(Arc::new(Default::default())));
    assert_eq!(disconnected.network_ssid(), None);
}
use crate::profile::{ParseOptions, parse_str};
use crate::runtime::dns::DnsResolver;
use crate::runtime::geoip::GeoDb;
use std::path::Path;

#[test]
fn routing_policy_references_match_policy_names_exactly() {
    for (rule, ok) in [
        ("FINAL,direct", false),
        ("FINAL,reject", false),
        ("FINAL,node", false),
        ("FINAL,DIRECT", true),
        ("FINAL,Node", true),
    ] {
        let profile = parse_str(
            &format!("[Proxy]\nNode = http, 127.0.0.1, 8000\n[Rule]\n{rule}\n"),
            &ParseOptions::default(),
        )
        .unwrap();
        let table = crate::runtime::policy::PolicyTable::from_profile(&profile).unwrap();
        let router = Router::from_profile(&profile, PathBuf::from("."));
        let result = router.validate_policy_references(&table);
        assert_eq!(result.is_ok(), ok, "{rule}: {result:?}");
    }
}

#[test]
fn routing_policy_references_require_loaded_targets() {
    for rule in [
        "FINAL,Missing",
        "DOMAIN,blocked.example.test,Missing",
        "AND,((DOMAIN,blocked.example.test),(DEST-PORT,443)),Missing",
        "RULE-SET,Local,Missing",
    ] {
        let profile = parse_str(
            &format!("[Rule]\n{rule}\n[Ruleset Local]\nDOMAIN,blocked.example.test\n"),
            &ParseOptions::default(),
        )
        .unwrap();
        let table = crate::runtime::policy::PolicyTable::from_profile(&profile).unwrap();
        let router = Router::from_profile(&profile, PathBuf::from("."));
        let error = router.validate_policy_references(&table).unwrap_err();
        assert!(error.to_string().contains("unavailable policy"), "{rule}");
        assert!(!error.to_string().contains("Missing"));
        assert!(!error.to_string().contains("blocked.example.test"));
    }
    let profile = parse_str(
        "[Proxy]\nOne = direct\n[Proxy Group]\nChoice = select,One\n[Rule]\nDOMAIN,local.example.test,One\nDOMAIN-SUFFIX,group.example.test,Choice\nFINAL,DIRECT\n",
        &ParseOptions::default(),
    )
    .unwrap();
    let table = crate::runtime::policy::PolicyTable::from_profile(&profile).unwrap();
    Router::from_profile(&profile, PathBuf::from("."))
        .validate_policy_references(&table)
        .unwrap();
}

#[test]
fn editor_router_fork_keeps_loaded_rules_and_isolates_mutable_state() {
    let root = std::env::temp_dir().join(format!(
        "spike-editor-router-{}-{:016x}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir(&root).unwrap();
    std::fs::write(root.join("rules.list"), "DOMAIN,loaded.example.test\n").unwrap();
    let profile = parse_str(
        "[Rule]\nRULE-SET,rules.list,REJECT\nFINAL,DIRECT\n",
        &ParseOptions::default(),
    )
    .unwrap();
    let source = Router::from_profile(&profile, root.clone());
    std::fs::remove_dir_all(root).unwrap();
    let request = |host: &str| RequestMeta {
        host: host.into(),
        port: 443,
        ..Default::default()
    };
    source.record_rule_use(&source.match_detail(&request("loaded.example.test"), None));
    source
        .replace_temporary_rules(
            vec![TemporaryRuleEntry {
                id: 9,
                rule: "DOMAIN,temporary.example.test,REJECT".into(),
            }],
            12,
            &profile,
        )
        .unwrap();
    source.record_rule_use(&source.match_detail(&request("temporary.example.test"), None));
    source.replace_dynamic_policy_routes(
        "Tailnet",
        7,
        DynamicPolicyRoutes {
            domain_suffixes: vec!["tailnet.example.test".into()],
            addresses: vec!["192.0.2.9".parse().unwrap()],
            ..Default::default()
        },
    );
    source.set_outbound_mode(OutboundMode::Global, Some("Tailnet".into()));
    let fork = source.fork_proxy_editor_context();
    assert_eq!(fork.outbound_mode(), source.outbound_mode());
    assert_eq!(fork.last_temporary_rule_id(), 12);
    assert_eq!(
        fork.rule_usage_page(0, 10).1,
        source.rule_usage_page(0, 10).1
    );
    assert!(fork.rule_usage().iter().all(|entry| entry.hits == 0));
    assert_eq!(source.rule_usage()[0].hits, 1);
    assert_eq!(source.rule_usage()[1].hits, 1);

    fork.set_outbound_mode(OutboundMode::Rule, None);
    assert_eq!(source.outbound_mode().0, OutboundMode::Global);
    for host in ["peer.tailnet.example.test", "192.0.2.9"] {
        assert_eq!(fork.match_policy(&request(host)), "Tailnet");
    }
    fork.clear_dynamic_policy_routes("Tailnet", 6);
    assert_eq!(fork.match_policy(&request("192.0.2.9")), "Tailnet");
    fork.clear_dynamic_policy_routes("Tailnet", 7);
    assert_eq!(fork.match_policy(&request("192.0.2.9")), "DIRECT");
    let detail = fork.match_detail(&request("temporary.example.test"), None);
    fork.record_rule_use(&detail);
    fork.record_rule_use(&detail);
    assert_eq!(fork.rule_usage()[0].hits, 2);
    assert_eq!(source.rule_usage()[0].hits, 1);
    fork.replace_temporary_rules(vec![], 12, &profile).unwrap();
    assert_eq!(
        fork.match_policy(&request("temporary.example.test")),
        "DIRECT"
    );
    assert_eq!(source.temporary_rule_count(), 1);
    let detail = fork.match_detail(&request("loaded.example.test"), None);
    assert_eq!(detail.policy, "REJECT");
    fork.record_rule_use(&detail);
    fork.record_rule_use(&detail);
    assert_eq!(fork.rule_usage()[0].hits, 2);
    assert_eq!(source.rule_usage()[1].hits, 1);

    source.set_outbound_mode(OutboundMode::Rule, None);
    assert_eq!(source.match_policy(&request("192.0.2.9")), "Tailnet");
    assert_eq!(
        source.match_policy(&request("temporary.example.test")),
        "REJECT"
    );
    source.set_outbound_mode(OutboundMode::Direct, None);
    assert_eq!(fork.outbound_mode().0, OutboundMode::Rule);
}

#[tokio::test]
async fn temporary_rules_precede_profile_rules_and_survive_router_replacement() {
    let profile = parse_str(
        "[Rule]\nDOMAIN,example.test,REJECT\nFINAL,DIRECT\n",
        &ParseOptions::default(),
    )
    .unwrap();
    let first = Router::from_profile(&profile, PathBuf::from("."));
    let request = RequestMeta {
        host: "example.test".into(),
        port: 443,
        ..Default::default()
    };
    assert_eq!(first.match_detail(&request, None).policy, "REJECT");
    first
        .replace_temporary_rules(
            vec![TemporaryRuleEntry {
                id: 1,
                rule: "DOMAIN,example.test,DIRECT".into(),
            }],
            1,
            &profile,
        )
        .unwrap();
    let detail = first.match_detail(&request, None);
    assert_eq!(detail.policy, "DIRECT");
    assert_eq!(detail.rule_type, "TEMP-DOMAIN");
    let mut async_request = request.clone();
    let detail = first
        .match_detail_async(&mut async_request, None, None)
        .await;
    assert_eq!(detail.policy, "DIRECT");
    assert_eq!(detail.rule_type, "TEMP-DOMAIN");

    let second = Router::from_profile(&profile, PathBuf::from("."));
    second.inherit_temporary_rules(&first, &profile).unwrap();
    assert_eq!(second.match_detail(&request, None).policy, "DIRECT");
    assert_eq!(second.temporary_rules()[0].id, 1);
    second.replace_temporary_rules(vec![], 1, &profile).unwrap();
    assert_eq!(second.match_detail(&request, None).policy, "REJECT");
    assert_eq!(first.match_detail(&request, None).policy, "DIRECT");
}

#[cfg(feature = "scripting")]
#[tokio::test(flavor = "multi_thread")]
async fn editor_router_fork_uses_independent_scripts_for_temporary_rules() {
    use crate::runtime::script::{ScriptDefinition, ScriptKind, ScriptRuntime, ScriptStore};

    let root = std::env::temp_dir().join(format!(
        "spike-editor-router-script-{}-{:016x}",
        std::process::id(),
        rand::random::<u64>()
    ));
    let profile = parse_str(
        "[Script]\nGate = false\n[Rule]\nFINAL,DIRECT\n",
        &ParseOptions::default(),
    )
    .unwrap();
    let source = Router::from_profile(&profile, root.clone());
    let mut definition = ScriptDefinition::temporary(
        "$done({matched: true});".into(),
        ScriptKind::Rule,
        Duration::from_secs(2),
    )
    .unwrap();
    definition.name = "Gate".into();
    let runtime = Arc::new(ScriptRuntime::new(
        vec![definition],
        ScriptStore::open(&root).unwrap(),
        1,
    ));
    source.attach_scripts(
        Arc::clone(&runtime) as Arc<dyn crate::runtime::router::RuleScriptEvaluator>
    );
    source
        .replace_temporary_rules(
            vec![TemporaryRuleEntry {
                id: 1,
                rule: "SCRIPT,Gate,REJECT".into(),
            }],
            1,
            &profile,
        )
        .unwrap();
    let fork = source.fork_proxy_editor_context();
    let fork_runtime = fork
        .current_script_runtime()
        .unwrap()
        .as_any_arc()
        .downcast::<ScriptRuntime>()
        .unwrap();
    assert!(!Arc::ptr_eq(&runtime, &fork_runtime));
    let request = RequestMeta {
        host: "scripts.example.test".into(),
        port: 443,
        ..Default::default()
    };
    runtime.set_enabled(false);
    assert_eq!(source.match_policy(&request), "DIRECT");
    assert_eq!(fork.match_policy(&request), "REJECT");
    fork_runtime.set_enabled(false);
    runtime.set_enabled(true);
    assert_eq!(fork.match_policy(&request), "DIRECT");
    assert_eq!(source.match_policy(&request), "REJECT");
    assert!(!root.exists());
}

#[test]
fn rule_usage_counts_only_recorded_decisions_and_tracks_temporary_rule_identity() {
    let profile = parse_str(
        "[Rule]\nDOMAIN,example.test,REJECT\nFINAL,DIRECT\n",
        &ParseOptions::default(),
    )
    .unwrap();
    let router = Router::from_profile(&profile, PathBuf::from("."));
    let request = RequestMeta {
        host: "example.test".into(),
        port: 443,
        ..Default::default()
    };
    let detail = router.match_detail(&request, None);
    assert_eq!(router.rule_usage()[0].hits, 0);
    router.record_rule_use(&detail);
    assert_eq!(router.rule_usage()[0].id, "DOMAIN#0");
    assert_eq!(router.rule_usage()[0].hits, 1);
    assert_eq!(router.rule_usage()[1].hits, 0);

    let temporary = vec![TemporaryRuleEntry {
        id: 7,
        rule: "DOMAIN,example.test,DIRECT".into(),
    }];
    router
        .replace_temporary_rules(temporary.clone(), 7, &profile)
        .unwrap();
    let detail = router.match_detail(&request, None);
    router.record_rule_use(&detail);
    router
        .replace_temporary_rules(temporary, 7, &profile)
        .unwrap();
    let usage = router.rule_usage();
    assert_eq!(usage[0].id, "TEMP-DOMAIN#7");
    assert_eq!(usage[0].temporary_rule_id, Some(7));
    assert_eq!(usage[0].hits, 1);
    assert_eq!(usage[1].hits, 1);

    let in_flight = router.match_detail(&request, None);
    router
        .replace_temporary_rules(
            vec![TemporaryRuleEntry {
                id: 7,
                rule: "DOMAIN,other.test,DIRECT".into(),
            }],
            7,
            &profile,
        )
        .unwrap();
    router.record_rule_use(&in_flight);
    assert_eq!(router.rule_usage()[0].hits, 0);

    let temporary = router.match_detail(&request, None);
    router.record_rule_use(&temporary);
    assert!(router.rule_usage().iter().any(|usage| usage.hits > 0));
    router.reset_rule_hits();
    assert!(router.rule_usage().iter().all(|usage| usage.hits == 0));
}

#[test]
fn compiled_rules_keep_no_growth_slack() {
    let mut text = String::from("[Rule]\n");
    for index in 0..1_000 {
        text.push_str(&format!("DOMAIN-SUFFIX,mock-{index}.example.test,DIRECT\n"));
    }
    text.push_str("FINAL,DIRECT\n");
    let profile = parse_str(&text, &ParseOptions::default()).unwrap();
    let router = Router::from_profile(&profile, PathBuf::from("."));
    let compiled = &router.compiled;
    assert_eq!(compiled.rule_count(), 1_001);
    assert_eq!(compiled.rules_capacity(), compiled.rule_count());
    assert_eq!(compiled.declarations().len(), 1_001);
    assert_eq!(
        compiled.declarations_capacity(),
        compiled.declarations().len()
    );
    assert_eq!(
        compiled.declarations()[3].rule().unwrap().value.as_deref(),
        Some("mock-3.example.test")
    );
}

#[test]
fn rule_declaration_usage_sums_hits_across_expanded_sets() {
    let profile = parse_str(
        "[Rule]\nDOMAIN,a.example.test,REJECT\nRULE-SET,Local,DIRECT\nFINAL,DIRECT\n[Ruleset Local]\nDOMAIN,b.example.test\nDOMAIN,c.example.test\n",
        &ParseOptions::default(),
    )
    .unwrap();
    let router = Router::from_profile(&profile, PathBuf::from("."));
    for host in [
        "b.example.test",
        "c.example.test",
        "c.example.test",
        "d.example.test",
    ] {
        let detail = router.match_detail(
            &RequestMeta {
                host: host.into(),
                port: 443,
                ..Default::default()
            },
            None,
        );
        router.record_rule_use(&detail);
    }
    let usage: Vec<_> = router
        .rule_declaration_usage()
        .map(|(declaration, hits)| {
            (
                declaration.rule().unwrap().rtype,
                declaration.line,
                declaration.rules.len(),
                hits,
            )
        })
        .collect();
    assert_eq!(
        usage,
        [
            ("DOMAIN".to_string(), 2, 1, 0),
            ("RULE-SET".to_string(), 3, 2, 3),
            ("FINAL".to_string(), 4, 1, 1),
        ]
    );
}

#[test]
fn temporary_rules_reject_undefined_policies_and_unexpanded_sets() {
    let profile = parse_str("[Rule]\nFINAL,DIRECT\n", &ParseOptions::default()).unwrap();
    let router = Router::from_profile(&profile, PathBuf::from("."));
    for rule in [
        "DOMAIN,example.test,Missing",
        "RULE-SET,missing.list,DIRECT",
        "DOMAIN-SET,missing.list,DIRECT",
        "URL-REGEX,(,DIRECT",
    ] {
        assert!(
            router
                .replace_temporary_rules(
                    vec![TemporaryRuleEntry {
                        id: 1,
                        rule: rule.into(),
                    }],
                    1,
                    &profile,
                )
                .is_err(),
            "{rule}"
        );
    }
    assert!(router.temporary_rules().is_empty());
}

#[test]
fn compilation_preserves_expanded_indices_without_runtime_services() {
    use crate::profile::{ExpandedRule, parse_rule_line};

    let expanded = [
        "FINAL,OLD",
        "DOMAIN,blocked.example.test,REJECT,pre-matching",
        "DOMAIN,hit.example.test,DOMAIN_POLICY",
        "IP-CIDR,203.0.113.0/24,NO_RESOLVE,no-resolve",
        "IP-CIDR,203.0.113.0/24,RESOLVING",
        "FINAL,FALLBACK",
    ]
    .into_iter()
    .enumerate()
    .map(|(index, text)| ExpandedRule {
        rule: parse_rule_line(text).unwrap(),
        origin: "prepared fixture".into(),
        line: Some(100 + index),
        file: Some(PathBuf::from("unavailable-source.list")),
        guard: None,
    })
    .collect();
    let compiled = CompiledRules::from_expanded_rules(expanded, HashMap::new());

    assert_eq!(compiled.rule_count(), 6);
    assert_eq!(compiled.pre_matching_rules, [1]);
    assert_eq!(compiled.unindexed_rules(), [0, 5]);
    assert_eq!(compiled.first_resolving_cidr_rule, Some(4));
    assert_eq!(compiled.domain_index_hit("blocked.example.test"), None);
    assert_eq!(compiled.domain_index_hit("hit.example.test"), Some(2));
    let ip = Some("203.0.113.7".parse().unwrap());
    assert_eq!(compiled.indexed_hit("miss.example.test", ip, 0), Some(3));
    assert_eq!(compiled.indexed_hit("miss.example.test", ip, 4), Some(4));

    let first = Router::from_compiled(compiled.clone());
    let second = Router::from_compiled(compiled);
    first.set_outbound_mode(OutboundMode::Direct, None);
    let detail = second.match_detail(&RequestMeta::default(), None);
    assert_eq!(detail.rule_index, Some(5));
    assert_eq!(detail.policy, "FALLBACK");
    assert_eq!(first.outbound_mode().0, OutboundMode::Direct);
    assert_eq!(second.outbound_mode().0, OutboundMode::Rule);
}

#[tokio::test]
async fn prepared_resources_survive_source_removal_before_compilation() {
    let root = std::env::temp_dir().join(format!(
        "spike-router-prepared-{}-{:016x}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir(&root).unwrap();
    std::fs::write(root.join("rules.list"), "DOMAIN,prepared.example.test\n").unwrap();
    let profile = parse_str(
        "[Rule]\nRULE-SET,rules.list,REJECT\nFINAL,DIRECT\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let result = resources::load(
        &profile,
        root.clone(),
        RemoteCacheOptions::default(),
        Duration::from_secs(60),
        &remote_cache::RemoteFetchPolicy::default(),
        None,
    )
    .await;
    std::fs::remove_dir_all(root).unwrap();
    let (report, remote_texts, loaded) = result.unwrap();
    assert!(remote_texts.texts.is_empty());
    assert_eq!(loaded, 0);
    let router = Router::from_expand_report(report, &profile);
    let detail = router.match_detail(
        &RequestMeta {
            host: "prepared.example.test".into(),
            ..Default::default()
        },
        None,
    );
    assert_eq!(detail.policy, "REJECT");
    assert_eq!(detail.rule_index, Some(0));
}

#[tokio::test]
async fn resource_preparation_rejects_invalid_expanded_early_rules() {
    let profile = parse_str(
        "[Ruleset Early]\nPROTOCOL,TCP\n[Rule]\nRULE-SET,Early,REJECT,pre-matching\nFINAL,DIRECT\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let error = resources::load(
        &profile,
        PathBuf::from("."),
        RemoteCacheOptions::default(),
        Duration::from_secs(60),
        &remote_cache::RemoteFetchPolicy::default(),
        None,
    )
    .await
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("invalid expanded pre-matching rules")
    );
    assert!(error.to_string().contains("PROTOCOL"));
}
fn router(conf: &str) -> Router {
    let profile = parse_str(
        conf,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    Router::from_profile(&profile, PathBuf::from("."))
}

async fn unknown_rule_database(country: bool, asn: bool) -> Arc<GeoDb> {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/fixtures");
    let cache = std::env::temp_dir().join(format!(
        "spike-unknown-rule-geodata-{:032x}",
        rand::random::<u128>()
    ));
    let database = crate::runtime::geoip::load_editor_geoip(
        &cache,
        &crate::runtime::geoip::BundledGeodata {
            country: country.then(|| fixtures.join("GeoLite2-Country-Test.mmdb")),
            asn: asn.then(|| fixtures.join("GeoLite2-ASN-Test.mmdb")),
        },
    )
    .await
    .unwrap();
    assert!(!cache.exists());
    database
}

#[tokio::test]
async fn unknown_database_rules_match_only_empty_results_from_loaded_databases() {
    let database = unknown_rule_database(true, true).await;
    for (kind, known_ip, known_value) in [
        ("GEOIP", "2.125.160.216", "GB"),
        ("IP-ASN", "1.0.0.1", "AS15169"),
    ] {
        for value in ["UNKNOWN", "unknown", "UnKnOwN"] {
            let router = router(&format!(
                "[Rule]\n{kind},{value},REJECT\n{kind},{known_value},DIRECT\nFINAL,REJECT-DROP\n"
            ));
            let unknown = router.match_detail(
                &RequestMeta {
                    host: "203.0.113.9".into(),
                    port: 443,
                    ..Default::default()
                },
                Some(&database),
            );
            assert_eq!(unknown.policy, "REJECT", "{kind},{value}");
            assert_eq!(unknown.rule_type, kind);
            assert_eq!(unknown.rule_value.as_deref(), Some(value));
            assert_eq!(unknown.rule_index, Some(0));
            let known = router.match_detail(
                &RequestMeta {
                    host: known_ip.into(),
                    port: 443,
                    ..Default::default()
                },
                Some(&database),
            );
            assert_eq!(known.policy, "DIRECT", "{kind},{value}");
            assert_eq!(known.rule_index, Some(1));
        }
    }
}

#[tokio::test]
async fn unknown_database_rules_do_not_match_missing_or_unrelated_databases() {
    let country = unknown_rule_database(true, false).await;
    let asn = unknown_rule_database(false, true).await;
    let asn_fallback = GeoDb::open(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/fixtures/GeoLite2-ASN-Test.mmdb"),
    )
    .unwrap();
    let empty = GeoDb::empty();
    let meta = RequestMeta {
        host: "203.0.113.9".into(),
        port: 443,
        ..Default::default()
    };
    for (kind, unrelated) in [("GEOIP", &asn), ("IP-ASN", &country)] {
        let router = router(&format!("[Rule]\n{kind},UNKNOWN,REJECT\nFINAL,DIRECT\n"));
        for database in [None, Some(empty.as_ref()), Some(unrelated.as_ref())] {
            assert_eq!(
                router.match_detail(&meta, database).policy,
                "DIRECT",
                "{kind}"
            );
        }
    }
    assert_eq!(
        router("[Rule]\nGEOIP,UNKNOWN,REJECT\nFINAL,DIRECT\n")
            .match_detail(&meta, Some(&asn_fallback))
            .policy,
        "DIRECT"
    );
    for database in [&asn, &asn_fallback] {
        assert_eq!(
            router("[Rule]\nIP-ASN,UNKNOWN,REJECT\nFINAL,DIRECT\n")
                .match_detail(&meta, Some(database))
                .policy,
            "REJECT"
        );
    }
}

#[tokio::test]
async fn unknown_database_rules_respect_dns_resolution_and_rule_order() {
    let database = unknown_rule_database(true, true).await;
    let mut config = crate::runtime::dns::DnsConfig {
        read_etc_hosts: false,
        ..Default::default()
    };
    config.static_hosts.insert(
        "target.example.test".into(),
        vec!["203.0.113.9".parse().unwrap()],
    );
    let dns = DnsResolver::new(config);
    for kind in ["GEOIP", "IP-ASN"] {
        let meta = RequestMeta {
            host: "target.example.test".into(),
            port: 443,
            ..Default::default()
        };
        let no_resolve = router(&format!(
            "[Rule]\n{kind},UNKNOWN,REJECT,no-resolve\nFINAL,DIRECT\n"
        ));
        let detail = no_resolve
            .match_meta_async(meta.clone(), Some(&dns), Some(&database))
            .await;
        assert_eq!(detail.policy, "DIRECT");
        assert!(detail.resolved_addresses.is_unresolved());
        let literal = RequestMeta {
            host: "203.0.113.9".into(),
            ..meta.clone()
        };
        assert_eq!(
            no_resolve.match_detail(&literal, Some(&database)).policy,
            "REJECT"
        );
        let failed = RequestMeta {
            dns_failed: true,
            ..meta.clone()
        };
        assert_eq!(
            router(&format!(
                "[Rule]\n{kind},UNKNOWN,REJECT\nFINAL,DIRECT,dns-failed\n"
            ))
            .match_detail(&failed, Some(&database))
            .policy,
            "DIRECT"
        );
        let detail = router(&format!(
            "[Rule]\n{kind},UNKNOWN,REJECT-DROP,no-resolve\n{kind},UNKNOWN,REJECT\nFINAL,DIRECT\n"
        ))
        .match_meta_async(meta.clone(), Some(&dns), Some(&database))
        .await;
        assert_eq!(detail.policy, "REJECT");
        assert_eq!(detail.rule_index, Some(1));
        assert_eq!(detail.resolved_ip.as_deref(), Some("203.0.113.9"));
        let detail = router(&format!(
            "[Rule]\nDOMAIN,target.example.test,DIRECT\n{kind},UNKNOWN,REJECT\nFINAL,REJECT-DROP\n"
        ))
        .match_meta_async(meta, Some(&dns), Some(&database))
        .await;
        assert_eq!(detail.policy, "DIRECT");
        assert!(detail.resolved_addresses.is_unresolved());
    }
}

#[tokio::test]
async fn unknown_database_rules_work_in_rulesets_and_logical_conditions() {
    let database = unknown_rule_database(true, true).await;
    for kind in ["GEOIP", "IP-ASN"] {
        for condition in [
            format!("{kind},UNKNOWN"),
            format!("AND,(({kind},UNKNOWN),(DEST-PORT,443))"),
            format!("OR,((DOMAIN,other.example.test),({kind},UNKNOWN))"),
            format!("NOT,((NOT,(({kind},UNKNOWN))))"),
        ] {
            let conf = format!(
                "[Ruleset Unknown]\n{condition}\n[Rule]\nRULE-SET,Unknown,REJECT,no-resolve\nFINAL,DIRECT\n"
            );
            let router = router(&conf);
            let literal = RequestMeta {
                host: "203.0.113.9".into(),
                port: 443,
                ..Default::default()
            };
            assert_eq!(
                router.match_detail(&literal, Some(&database)).policy,
                "REJECT",
                "{condition}"
            );
            let unresolved = RequestMeta {
                host: "target.example.test".into(),
                ..literal.clone()
            };
            assert_eq!(
                router.match_detail(&unresolved, Some(&database)).policy,
                "DIRECT",
                "{condition}"
            );
        }
    }
}

#[tokio::test]
async fn unknown_database_rules_filter_resolved_addresses_in_logical_conditions() {
    let database = unknown_rule_database(true, true).await;
    for (kind, known_ip) in [("GEOIP", "2.125.160.216"), ("IP-ASN", "1.0.0.1")] {
        let mut config = crate::runtime::dns::DnsConfig {
            read_etc_hosts: false,
            ..Default::default()
        };
        config.static_hosts.insert(
            "target.example.test".into(),
            vec![
                "203.0.113.9".parse().unwrap(),
                known_ip.parse().unwrap(),
                "192.0.2.9".parse().unwrap(),
            ],
        );
        let dns = DnsResolver::new(config);
        for condition in [
            format!("{kind},UNKNOWN"),
            format!("AND,(({kind},UNKNOWN),(DEST-PORT,443))"),
            format!("OR,((DOMAIN,other.example.test),({kind},UNKNOWN))"),
        ] {
            let detail = router(&format!("[Rule]\n{condition},DIRECT\nFINAL,REJECT\n"))
                .match_meta_async(
                    RequestMeta {
                        host: "target.example.test".into(),
                        port: 443,
                        ..Default::default()
                    },
                    Some(&dns),
                    Some(&database),
                )
                .await;
            assert_eq!(detail.policy, "DIRECT", "{condition}");
            assert_eq!(detail.rule_index, Some(0));
            assert_eq!(
                detail.resolved_addresses.addresses(),
                Some(["203.0.113.9".parse().unwrap(), "192.0.2.9".parse().unwrap()].as_slice()),
                "{condition}"
            );
        }
    }
}

#[test]
fn unknown_database_rules_validate_policy_references() {
    for kind in ["GEOIP", "IP-ASN"] {
        let profile = parse_str(
            &format!("[Rule]\n{kind},UNKNOWN,Missing\nFINAL,DIRECT\n"),
            &ParseOptions::default(),
        )
        .unwrap();
        let table = crate::runtime::policy::PolicyTable::from_profile(&profile).unwrap();
        assert!(
            Router::from_profile(&profile, PathBuf::from("."))
                .validate_policy_references(&table)
                .is_err()
        );
    }
}

#[test]
fn outbound_mode_bypasses_pre_matching_and_normal_rules() {
    let router =
        router("[Rule]\nDOMAIN,blocked.example.test,REJECT-DROP,pre-matching\nFINAL,REJECT\n");
    let meta = RequestMeta {
        host: "blocked.example.test".into(),
        port: 443,
        protocol: Some("TCP".into()),
        ..Default::default()
    };

    router.set_outbound_mode(OutboundMode::Direct, None);
    assert!(router.match_pre_matching(&meta, None).is_none());
    let direct = router.match_detail(&meta, None);
    assert_eq!(direct.policy, "DIRECT");
    assert_eq!(direct.rule_type, "OUTBOUND-MODE");
    assert_eq!(direct.rule_value.as_deref(), Some("direct"));

    router.set_outbound_mode(OutboundMode::Global, Some("Preferred".into()));
    assert!(router.match_pre_matching(&meta, None).is_none());
    let global = router.match_detail(&meta, None);
    assert_eq!(global.policy, "Preferred");
    assert_eq!(global.rule_value.as_deref(), Some("global"));

    router.set_outbound_mode(OutboundMode::Rule, Some("Preferred".into()));
    assert_eq!(
        router.match_pre_matching(&meta, None).unwrap().policy,
        "REJECT-DROP"
    );
    assert_eq!(router.match_policy(&meta), "REJECT");
}

#[test]
fn logical_pre_matching_uses_available_branches_without_dns() {
    let router = router(
        "[Rule]\n\
             OR,((DOMAIN,blocked.example.test),(IP-CIDR,203.0.113.0/24)),REJECT,pre-matching\n\
             FINAL,DIRECT\n",
    );

    let matched = router
        .match_pre_matching(
            &RequestMeta {
                host: "blocked.example.test".into(),
                port: 443,
                ..Default::default()
            },
            None,
        )
        .expect("the domain branch should decide the OR expression");
    assert_eq!(matched.policy, "REJECT");
    assert!(matched.resolved_addresses.is_unresolved());

    assert!(
        router
            .match_pre_matching(
                &RequestMeta {
                    host: "allowed.example.test".into(),
                    port: 443,
                    ..Default::default()
                },
                None,
            )
            .is_none(),
        "an unavailable IP branch must not match by itself"
    );
}

#[tokio::test]
async fn logical_rules_resolve_only_when_short_circuiting_cannot_decide() {
    let mut config = crate::runtime::dns::DnsConfig {
        read_etc_hosts: false,
        ..Default::default()
    };
    config.static_hosts.insert(
        "target.example.test".into(),
        vec!["203.0.113.9".parse().unwrap()],
    );
    let dns = DnsResolver::new(config);
    let meta = RequestMeta {
        host: "target.example.test".into(),
        port: 443,
        ..Default::default()
    };

    let domain_or_ip = router(
        "[Rule]\n\
             OR,((DOMAIN,target.example.test),(IP-CIDR,203.0.113.0/24)),MATCH\n\
             FINAL,DIRECT\n",
    )
    .match_meta_async(meta.clone(), Some(dns.as_ref()), None)
    .await;
    assert_eq!(domain_or_ip.policy, "MATCH");
    assert!(domain_or_ip.resolved_addresses.is_unresolved());

    let domain_and_ip = router(
        "[Rule]\n\
             AND,((DOMAIN,other.example.test),(IP-CIDR,203.0.113.0/24)),MATCH\n\
             FINAL,DIRECT\n",
    )
    .match_meta_async(meta.clone(), Some(dns.as_ref()), None)
    .await;
    assert_eq!(domain_and_ip.policy, "DIRECT");
    assert!(domain_and_ip.resolved_addresses.is_unresolved());

    let unresolved_or_ip = router(
        "[Rule]\n\
             OR,((DOMAIN,other.example.test),(IP-CIDR,203.0.113.0/24)),MATCH\n\
             FINAL,DIRECT\n",
    )
    .match_meta_async(meta, Some(dns.as_ref()), None)
    .await;
    assert_eq!(unresolved_or_ip.policy, "MATCH");
    assert_eq!(unresolved_or_ip.resolved_ip.as_deref(), Some("203.0.113.9"));
}

#[tokio::test]
async fn ruleset_no_resolve_reaches_nested_logical_ip_conditions() {
    let mut config = crate::runtime::dns::DnsConfig {
        read_etc_hosts: false,
        ..Default::default()
    };
    config.static_hosts.insert(
        "target.example.test".into(),
        vec!["203.0.113.9".parse().unwrap()],
    );
    let dns = DnsResolver::new(config);
    let detail = router(
        "[Ruleset Nested]\n\
             OR,((DOMAIN,other.example.test),(IP-CIDR,203.0.113.0/24))\n\
             [Rule]\n\
             RULE-SET,Nested,MATCH,no-resolve\n\
             FINAL,DIRECT\n",
    )
    .match_meta_async(
        RequestMeta {
            host: "target.example.test".into(),
            port: 443,
            ..Default::default()
        },
        Some(dns.as_ref()),
        None,
    )
    .await;

    assert_eq!(detail.policy, "DIRECT");
    assert!(detail.resolved_addresses.is_unresolved());
}

#[test]
fn outbound_mode_reload_inheritance_drops_missing_global_policy() {
    let old_profile = parse_str(
        "[Proxy]\nPreferred = direct\n[Rule]\nFINAL,DIRECT\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let old = Router::from_profile(&old_profile, PathBuf::from("."));
    old.set_outbound_mode(OutboundMode::Global, Some("Preferred".into()));

    let retained = Router::from_profile(&old_profile, PathBuf::from("."));
    let old_table = crate::runtime::policy::PolicyTable::from_profile(&old_profile).unwrap();
    assert_eq!(retained.inherit_outbound_mode(&old, &old_table), None);
    assert_eq!(
        retained.outbound_mode(),
        (OutboundMode::Global, Some("Preferred".into()))
    );

    let new_profile = parse_str(
        "[Rule]\nFINAL,DIRECT\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let dropped = Router::from_profile(&new_profile, PathBuf::from("."));
    let new_table = crate::runtime::policy::PolicyTable::from_profile(&new_profile).unwrap();
    assert_eq!(
        dropped.inherit_outbound_mode(&old, &new_table).as_deref(),
        Some("Preferred")
    );
    assert_eq!(dropped.outbound_mode(), (OutboundMode::Rule, None));
}

#[test]
fn dynamic_policy_routes_precede_profile_rules_but_follow_outbound_mode() {
    let router = router("[Rule]\nFINAL,REJECT\n");
    let routes = DynamicPolicyRoutes {
        domain_suffixes: vec!["tailnet.example.test".into()],
        domains: vec!["mock-peer".into()],
        addresses: vec![
            "100.64.0.9".parse().unwrap(),
            "fd7a:115c:a1e0::9".parse().unwrap(),
        ],
    };
    router.replace_dynamic_policy_routes("Tailnet", 7, routes);
    // Exact names match without their subdomains.
    for (host, policy) in [
        ("mock-peer", "Tailnet"),
        ("MOCK-PEER.", "Tailnet"),
        ("www.mock-peer", "REJECT"),
        ("mock-peer2", "REJECT"),
    ] {
        assert_eq!(
            router.match_policy(&RequestMeta {
                host: host.into(),
                port: 443,
                ..Default::default()
            }),
            policy,
            "{host}"
        );
    }

    let domain = router.match_detail(
        &RequestMeta {
            host: "peer.tailnet.example.test".into(),
            port: 443,
            ..Default::default()
        },
        None,
    );
    assert_eq!(domain.policy, "Tailnet");
    assert_eq!(domain.rule_type, "DYNAMIC-POLICY");
    for host in ["100.64.0.9", "fd7a:115c:a1e0::9"] {
        assert_eq!(
            router.match_policy(&RequestMeta {
                host: host.into(),
                port: 443,
                ..Default::default()
            }),
            "Tailnet"
        );
    }

    router.set_outbound_mode(OutboundMode::Direct, None);
    assert_eq!(
        router.match_policy(&RequestMeta {
            host: "peer.tailnet.example.test".into(),
            port: 443,
            ..Default::default()
        }),
        "DIRECT"
    );

    router.clear_dynamic_policy_routes("Tailnet", 6);
    router.set_outbound_mode(OutboundMode::Rule, None);
    assert_eq!(
        router.match_policy(&RequestMeta {
            host: "100.64.0.9".into(),
            port: 443,
            ..Default::default()
        }),
        "Tailnet"
    );
    router.clear_dynamic_policy_routes("Tailnet", 7);
    assert_eq!(
        router.match_policy(&RequestMeta {
            host: "100.64.0.9".into(),
            port: 443,
            ..Default::default()
        }),
        "REJECT"
    );
}

#[test]
fn pre_matching_is_extracted_in_order_and_skipped_by_normal_matching() {
    let router = router(
        "[Rule]\nDOMAIN-SUFFIX,example.test,REJECT-DROP,pre-matching\nDOMAIN,blocked.example.test,DIRECT\nFINAL,REJECT\n",
    );
    let meta = RequestMeta {
        host: "blocked.example.test".into(),
        port: 443,
        protocol: Some("TCP".into()),
        ..Default::default()
    };

    let early = router.match_pre_matching(&meta, None).unwrap();
    assert_eq!(early.policy, "REJECT-DROP");
    assert_eq!(early.rule_index, Some(0));
    let normal = router.match_policy(&meta);
    assert_eq!(normal, "DIRECT");
}

#[test]
fn pre_matching_uses_only_metadata_available_at_the_early_stage() {
    let router = router(
        "[Rule]\nIP-CIDR,203.0.113.0/24,REJECT,pre-matching\nDEST-PORT,443,REJECT-NO-DROP,pre-matching\nFINAL,DIRECT\n",
    );
    let unresolved = RequestMeta {
        host: "service.example.test".into(),
        port: 443,
        protocol: Some("TCP".into()),
        ..Default::default()
    };
    assert_eq!(
        router.match_pre_matching(&unresolved, None).unwrap().policy,
        "REJECT-NO-DROP"
    );
    let resolved = RequestMeta {
        ip: Some("203.0.113.7".parse().unwrap()),
        ..unresolved
    };
    assert_eq!(
        router.match_pre_matching(&resolved, None).unwrap().policy,
        "REJECT"
    );
}

#[tokio::test]
async fn skip_proxy_precedes_pre_matching_rules() {
    let profile = parse_str(
        "[Rule]\nDOMAIN,blocked.example.test,REJECT,pre-matching\nFINAL,DIRECT\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let router = Router::from_profile(&profile, PathBuf::from("."));
    let resolver = DnsResolver::new(crate::runtime::dns::DnsConfig {
        encrypted_configured: true,
        read_etc_hosts: false,
        ..Default::default()
    });
    let general = crate::runtime::general::GeneralSettings {
        skip_proxy: vec![crate::runtime::general::SkipPattern::Exact(
            "blocked.example.test".into(),
        )],
        ..Default::default()
    };
    let route = crate::runtime::inbound::resolve_policy_meta(
        &general,
        &router,
        &resolver,
        &GeoDb::empty(),
        RequestMeta {
            host: "blocked.example.test".into(),
            port: 443,
            protocol: Some("TCP".into()),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(route.policy, "DIRECT");
    assert_eq!(route.rule, "SKIP-PROXY");
}

#[tokio::test]
async fn skip_proxy_bypasses_rules_but_simple_hostnames_do_not() {
    let profile = parse_str(
            "[General]\nskip-proxy = *.example.test\nexclude-simple-hostnames = true\n[Rule]\nFINAL,REJECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
    let router = Router::from_profile(&profile, PathBuf::from("."));
    let resolver = DnsResolver::new(crate::runtime::dns::DnsConfig {
        encrypted_configured: true,
        read_etc_hosts: false,
        ..Default::default()
    });
    let general = crate::runtime::general::GeneralSettings::from_profile(&profile);

    for (host, policy, rule) in [
        ("service.example.test", "DIRECT", "SKIP-PROXY"),
        ("router", "REJECT", "FINAL#0"),
    ] {
        let route = crate::runtime::inbound::resolve_policy_meta(
            &general,
            &router,
            &resolver,
            &GeoDb::empty(),
            RequestMeta {
                host: host.into(),
                port: 443,
                protocol: Some("TCP".into()),
                ..Default::default()
            },
        )
        .await;
        assert_eq!(route.policy, policy, "{host}");
        assert_eq!(route.rule, rule, "{host}");
    }
}

#[tokio::test]
async fn disabled_skip_proxy_preserves_ordered_rules() {
    let profile = parse_str(
        "[General]\nskip-proxy = *.example.test\n[Rule]\nFINAL,REJECT\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let router = Router::from_profile(&profile, PathBuf::from("."));
    let resolver = DnsResolver::new(crate::runtime::dns::DnsConfig {
        encrypted_configured: true,
        read_etc_hosts: false,
        ..Default::default()
    });
    let mut general = crate::runtime::general::GeneralSettings::from_profile(&profile);
    general.skip_proxy_enabled = false;

    let route = crate::runtime::inbound::resolve_policy_meta(
        &general,
        &router,
        &resolver,
        &GeoDb::empty(),
        RequestMeta {
            host: "service.example.test".into(),
            port: 443,
            protocol: Some("TCP".into()),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(route.policy, "REJECT");
    assert_eq!(route.rule, "FINAL#0");
}

mod domain_matching;
mod extra;
mod geosite;
mod sub_rule;
