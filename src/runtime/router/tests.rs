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
    assert_eq!(compiled.rules.len(), 1_001);
    assert_eq!(compiled.rules.capacity(), compiled.rules.len());
    assert_eq!(compiled.declarations.len(), 1_001);
    assert_eq!(
        compiled.declarations.capacity(),
        compiled.declarations.len()
    );
    assert_eq!(
        compiled.declarations[3].rule().unwrap().value.as_deref(),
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
    })
    .collect();
    let compiled = CompiledRules::from_expanded_rules(expanded, HashMap::new());

    assert_eq!(compiled.rules.len(), 6);
    assert_eq!(compiled.pre_matching_rules, [1]);
    assert_eq!(compiled.unindexed_rules, [0, 5]);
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
        addresses: vec![
            "100.64.0.9".parse().unwrap(),
            "fd7a:115c:a1e0::9".parse().unwrap(),
        ],
    };
    router.replace_dynamic_policy_routes("Tailnet", 7, routes);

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

#[test]
fn domain_suffix_and_final() {
    let r = router(
        r#"
[Rule]
DOMAIN-SUFFIX,example.com,REJECT
FINAL,DIRECT
"#,
    );
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "www.example.com".into(),
            port: 443,
            ..Default::default()
        }),
        "REJECT"
    );
    let detail = r.match_detail(
        &RequestMeta {
            host: "www.example.com".into(),
            port: 443,
            ..Default::default()
        },
        None,
    );
    assert_eq!(detail.rule_index, Some(0));
    assert_eq!(detail.rule_type, "DOMAIN-SUFFIX");
    assert_eq!(detail.rule_value.as_deref(), Some("example.com"));
}

#[test]
fn domain_wildcard_matches_full_hostname() {
    let r = router(
        "[Rule]\n\
             DOMAIN-WILDCARD,api-*.example.test,STAR\n\
             DOMAIN-WILDCARD,cdn?.example.test,QUESTION\n\
             DOMAIN-WILDCARD,img[1-3].example.test,CLASS\n\
             FINAL,DIRECT\n",
    );

    for (host, policy) in [
        ("API-v2.Example.Test.", "STAR"),
        ("cdn7.example.test", "QUESTION"),
        ("img2.example.test", "CLASS"),
    ] {
        assert_eq!(
            r.match_policy(&RequestMeta {
                host: host.into(),
                port: 443,
                ..Default::default()
            }),
            policy
        );
    }
    for host in [
        "prefix-api-v2.example.test",
        "cdn12.example.test",
        "img4.example.test",
    ] {
        assert_eq!(
            r.match_policy(&RequestMeta {
                host: host.into(),
                port: 443,
                ..Default::default()
            }),
            "DIRECT"
        );
    }
}

#[test]
fn domain_wildcard_preserves_order_with_indexed_rules() {
    let wildcard_first = router(
        "[Rule]\n\
             DOMAIN-WILDCARD,api-*.example.test,WILDCARD\n\
             DOMAIN,api-v1.example.test,EXACT\n\
             FINAL,DIRECT\n",
    );
    assert_eq!(
        wildcard_first.match_policy(&RequestMeta {
            host: "api-v1.example.test".into(),
            port: 443,
            ..Default::default()
        }),
        "WILDCARD"
    );

    let exact_first = router(
        "[Rule]\n\
             DOMAIN,api-v1.example.test,EXACT\n\
             DOMAIN-WILDCARD,api-*.example.test,WILDCARD\n\
             FINAL,DIRECT\n",
    );
    assert_eq!(
        exact_first.match_policy(&RequestMeta {
            host: "api-v1.example.test".into(),
            port: 443,
            ..Default::default()
        }),
        "EXACT"
    );
}

#[test]
fn domain_wildcard_works_in_logical_rules_and_inline_sets() {
    let r = router(
        "[Ruleset Media]\n\
             DOMAIN-WILDCARD,media[1-4].example.test\n\
             [Rule]\n\
             AND,((DOMAIN-WILDCARD,api-*.example.test),(DEST-PORT,443)),LOGICAL\n\
             RULE-SET,Media,SET\n\
             FINAL,DIRECT\n",
    );
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "api-v3.example.test".into(),
            port: 443,
            ..Default::default()
        }),
        "LOGICAL"
    );
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "media2.example.test".into(),
            port: 80,
            ..Default::default()
        }),
        "SET"
    );
}

#[test]
fn domain_wildcard_supports_pre_matching() {
    let r = router(
        "[Rule]\n\
             DOMAIN-WILDCARD,blocked-*.example.test,REJECT,pre-matching\n\
             FINAL,DIRECT\n",
    );
    let detail = r
        .match_pre_matching(
            &RequestMeta {
                host: "blocked-api.example.test".into(),
                port: 443,
                ..Default::default()
            },
            None,
        )
        .expect("wildcard pre-matching rule should match");
    assert_eq!(detail.policy, "REJECT");
    assert_eq!(detail.rule_type, "DOMAIN-WILDCARD");
}

#[test]
fn extended_domain_wildcard_considers_available_alternate_hosts() {
    let r = router(
        "[Rule]\n\
             DOMAIN-WILDCARD,secure-*.example.test,EXTENDED,extended-matching\n\
             FINAL,DIRECT\n",
    );
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "192.0.2.10".into(),
            port: 443,
            tls_sni: Some("SECURE-api.example.test.".into()),
            ..Default::default()
        }),
        "EXTENDED"
    );
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "192.0.2.10".into(),
            port: 80,
            http_host: Some("secure-web.example.test".into()),
            ..Default::default()
        }),
        "EXTENDED"
    );

    let plain = router(
        "[Rule]\n\
             DOMAIN-WILDCARD,secure-*.example.test,PLAIN\n\
             FINAL,DIRECT\n",
    );
    assert_eq!(
        plain.match_policy(&RequestMeta {
            host: "192.0.2.10".into(),
            port: 443,
            tls_sni: Some("secure-api.example.test".into()),
            ..Default::default()
        }),
        "DIRECT"
    );

    let logical = router(
        "[Rule]\n\
             AND,((DOMAIN-WILDCARD,secure-*.example.test,extended-matching),(DEST-PORT,443)),LOGICAL\n\
             FINAL,DIRECT\n",
    );
    assert_eq!(
        logical.match_policy(&RequestMeta {
            host: "192.0.2.10".into(),
            port: 443,
            http_host: Some("secure-api.example.test".into()),
            ..Default::default()
        }),
        "LOGICAL"
    );
}

#[test]
fn extended_domain_rules_match_alternate_hosts_without_changing_rule_semantics() {
    let exact = router(
        "[Rule]\n\
             DOMAIN,exact.example.test,EXACT,extended-matching\n\
             FINAL,DIRECT\n",
    );
    assert_eq!(
        exact.match_policy(&RequestMeta {
            host: "192.0.2.10".into(),
            port: 443,
            tls_sni: Some("EXACT.EXAMPLE.TEST.".into()),
            ..Default::default()
        }),
        "EXACT"
    );
    assert_eq!(
        exact.match_policy(&RequestMeta {
            host: "not-exact.example.test".into(),
            port: 443,
            ..Default::default()
        }),
        "DIRECT",
        "extended matching must not turn DOMAIN into a substring rule"
    );

    let suffix = router(
        "[Rule]\n\
             DOMAIN-SUFFIX,suffix.example.test,SUFFIX,extended-matching\n\
             FINAL,DIRECT\n",
    );
    assert_eq!(
        suffix.match_policy(&RequestMeta {
            host: "192.0.2.10".into(),
            port: 443,
            http_host: Some("api.suffix.example.test".into()),
            ..Default::default()
        }),
        "SUFFIX"
    );
    assert_eq!(
        suffix.match_policy(&RequestMeta {
            host: "not-suffix.example.test".into(),
            port: 443,
            ..Default::default()
        }),
        "DIRECT",
        "DOMAIN-SUFFIX must retain its label boundary"
    );

    let keyword = router(
        "[Rule]\n\
             DOMAIN-KEYWORD,needle,KEYWORD,extended-matching\n\
             FINAL,DIRECT\n",
    );
    assert_eq!(
        keyword.match_policy(&RequestMeta {
            host: "192.0.2.10".into(),
            port: 443,
            tls_sni: Some("cdn-needle-edge.example.test".into()),
            ..Default::default()
        }),
        "KEYWORD"
    );
    assert_eq!(
        keyword.match_policy(&RequestMeta {
            host: "192.0.2.10".into(),
            port: 443,
            ..Default::default()
        }),
        "DIRECT"
    );
}

#[test]
fn extended_url_regex_replaces_only_the_url_host() {
    let r = router(
        r#"[Rule]
URL-REGEX,^https://alternate\.example\.test:8443/path\?q=1$,EXTENDED,extended-matching
FINAL,DIRECT
"#,
    );
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "192.0.2.10".into(),
            port: 8443,
            url: Some("https://192.0.2.10:8443/path?q=1".into()),
            http_host: Some("ALTERNATE.EXAMPLE.TEST.".into()),
            ..Default::default()
        }),
        "EXTENDED"
    );
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "alternate.example.test".into(),
            port: 8443,
            http_host: Some("alternate.example.test".into()),
            ..Default::default()
        }),
        "DIRECT",
        "URL-REGEX must not fabricate a URL when none was observed"
    );

    let original = router(
        r#"[Rule]
URL-REGEX,^http://original\.example\.test/resource$,ORIGINAL
FINAL,DIRECT
"#,
    );
    assert_eq!(
        original.match_policy(&RequestMeta {
            host: "original.example.test".into(),
            port: 80,
            url: Some("http://original.example.test/resource".into()),
            ..Default::default()
        }),
        "ORIGINAL"
    );
}

#[test]
fn alternate_hostname_matches_preserve_first_rule_order() {
    let alternate_first = router(
        "[Rule]\n\
             DOMAIN-KEYWORD,video,FIRST,extended-matching\n\
             DOMAIN,video.example.test,SECOND,extended-matching\n\
             FINAL,DIRECT\n",
    );
    assert_eq!(
        alternate_first.match_policy(&RequestMeta {
            host: "192.0.2.10".into(),
            port: 443,
            http_host: Some("video.example.test".into()),
            ..Default::default()
        }),
        "FIRST"
    );

    let indexed_first = router(
        "[Rule]\n\
             DOMAIN,requested.example.test,FIRST\n\
             DOMAIN,alternate.example.test,SECOND,extended-matching\n\
             FINAL,DIRECT\n",
    );
    assert_eq!(
        indexed_first.match_policy(&RequestMeta {
            host: "requested.example.test".into(),
            port: 443,
            tls_sni: Some("alternate.example.test".into()),
            ..Default::default()
        }),
        "FIRST"
    );
}

#[test]
fn logical_and_set_rules_propagate_extended_matching() {
    let logical = router(
        "[Rule]\n\
             AND,((DOMAIN-KEYWORD,needle,extended-matching),(DEST-PORT,443)),LOGICAL\n\
             FINAL,DIRECT\n",
    );
    assert_eq!(
        logical.match_policy(&RequestMeta {
            host: "192.0.2.10".into(),
            port: 443,
            tls_sni: Some("needle.example.test".into()),
            ..Default::default()
        }),
        "LOGICAL"
    );

    let rule_set = router(
        "[Ruleset Alternate]\n\
             DOMAIN,first.example.test\n\
             DOMAIN-KEYWORD,trigger,extended-matching\n\
             [Rule]\n\
             RULE-SET,Alternate,SET\n\
             FINAL,DIRECT\n",
    );
    assert_eq!(
        rule_set.match_policy(&RequestMeta {
            host: "192.0.2.10".into(),
            port: 443,
            http_host: Some("first.example.test".into()),
            ..Default::default()
        }),
        "SET",
        "one flagged domain rule must enable alternate matching for the set"
    );

    let domain_set = router(
        "[Ruleset Domains]\n\
             first.example.test\n\
             [Rule]\n\
             DOMAIN-SET,Domains,SET,extended-matching\n\
             FINAL,DIRECT\n",
    );
    assert_eq!(
        domain_set.match_policy(&RequestMeta {
            host: "192.0.2.10".into(),
            port: 443,
            tls_sni: Some("first.example.test".into()),
            ..Default::default()
        }),
        "SET"
    );
}

#[test]
fn builtin_lan_ruleset_matches_local_names_and_addresses() {
    let r = router("[Rule]\nRULE-SET,LAN,PRIVATE\nFINAL,PROXY\n");

    for host in [
        "printer.local",
        "0.0.0.1",
        "192.168.1.10",
        "10.42.0.1",
        "172.31.255.254",
        "127.0.0.1",
        "100.127.0.1",
        "169.254.20.10",
        "192.0.0.42",
        "192.0.2.42",
        "224.0.0.251",
        "::1",
        "fc00::1",
        "fe80::1",
    ] {
        assert_eq!(
            r.match_policy(&RequestMeta {
                host: host.into(),
                port: 443,
                ..Default::default()
            }),
            "PRIVATE",
            "built-in LAN ruleset did not match {host}"
        );
    }
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "example.com".into(),
            port: 443,
            ..Default::default()
        }),
        "PROXY"
    );
}

#[tokio::test]
async fn builtin_lan_ruleset_resolves_domains_unless_disabled() {
    let mut config = crate::runtime::dns::DnsConfig {
        read_etc_hosts: false,
        ..Default::default()
    };
    config.static_hosts.insert(
        "router.example".into(),
        vec!["192.168.50.1".parse().unwrap(), "10.0.0.2".parse().unwrap()],
    );
    let dns = DnsResolver::new(config);

    let resolved = router("[Rule]\nRULE-SET,LAN,PRIVATE\nFINAL,PROXY\n")
        .match_meta_async(
            RequestMeta {
                host: "router.example".into(),
                port: 443,
                ..Default::default()
            },
            Some(dns.as_ref()),
            None,
        )
        .await;
    assert_eq!(resolved.policy, "PRIVATE");
    assert_eq!(resolved.rule_type, "IP-CIDR");
    assert_eq!(resolved.resolved_ip.as_deref(), Some("192.168.50.1"));
    assert_eq!(
        resolved.resolved_addresses.addresses(),
        Some(["192.168.50.1".parse().unwrap(), "10.0.0.2".parse().unwrap(),].as_slice())
    );

    let not_resolved = router("[Rule]\nRULE-SET,LAN,PRIVATE,no-resolve\nFINAL,PROXY\n")
        .match_meta_async(
            RequestMeta {
                host: "router.example".into(),
                port: 443,
                ..Default::default()
            },
            Some(dns.as_ref()),
            None,
        )
        .await;
    assert_eq!(not_resolved.policy, "PROXY");
    assert_eq!(not_resolved.resolved_ip, None);
    assert!(not_resolved.resolved_addresses.is_unresolved());
}

#[tokio::test]
async fn failed_configured_resolution_is_not_unresolved() {
    let dns = DnsResolver::new(crate::runtime::dns::DnsConfig {
        encrypted_configured: true,
        read_etc_hosts: false,
        ..Default::default()
    });
    let detail = router("[Rule]\nIP-CIDR,10.0.0.0/8,DIRECT\nFINAL,PROXY,dns-failed\n")
        .match_meta_async(
            RequestMeta {
                host: "must-not-leak.invalid".into(),
                port: 443,
                ..Default::default()
            },
            Some(dns.as_ref()),
            None,
        )
        .await;

    assert_eq!(detail.policy, "PROXY");
    assert_eq!(detail.resolved_addresses.addresses(), Some([].as_slice()));
}

#[tokio::test]
async fn failed_resolution_stops_before_later_non_final_rules() {
    let dns = DnsResolver::new(crate::runtime::dns::DnsConfig {
        encrypted_configured: true,
        read_etc_hosts: false,
        ..Default::default()
    });
    let detail = router(
        "[Rule]\n\
             IP-CIDR,203.0.113.0/24,IP\n\
             DOMAIN,must-not-leak.invalid,LATE-DOMAIN\n\
             DEST-PORT,443,LATE-PORT\n\
             FINAL,LATE-FINAL\n",
    )
    .match_meta_async(
        RequestMeta {
            host: "must-not-leak.invalid".into(),
            port: 443,
            ..Default::default()
        },
        Some(dns.as_ref()),
        None,
    )
    .await;

    assert_eq!(detail.policy, "DIRECT");
    assert_eq!(detail.rule_type, "DEFAULT");
    assert_eq!(detail.resolved_addresses.addresses(), Some([].as_slice()));
}

#[tokio::test]
async fn carried_addresses_cannot_change_the_selected_ip_policy() {
    let mut config = crate::runtime::dns::DnsConfig {
        read_etc_hosts: false,
        ..Default::default()
    };
    config.static_hosts.insert(
        "mixed.example".into(),
        vec!["10.0.0.1".parse().unwrap(), "192.0.2.1".parse().unwrap()],
    );
    let dns = DnsResolver::new(config);
    let detail = router("[Rule]\nIP-CIDR,10.0.0.0/8,DIRECT\nFINAL,PROXY\n")
        .match_meta_async(
            RequestMeta {
                host: "mixed.example".into(),
                port: 443,
                ..Default::default()
            },
            Some(dns.as_ref()),
            None,
        )
        .await;

    assert_eq!(detail.policy, "DIRECT");
    assert_eq!(
        detail.resolved_addresses.addresses(),
        Some(["10.0.0.1".parse().unwrap()].as_slice())
    );
}

#[tokio::test]
async fn compatibility_scan_does_not_revisit_no_resolve_rules() {
    let mut config = crate::runtime::dns::DnsConfig {
        read_etc_hosts: false,
        ..Default::default()
    };
    config.static_hosts.insert(
        "mixed.example".into(),
        vec!["10.0.0.1".parse().unwrap(), "192.0.2.1".parse().unwrap()],
    );
    let dns = DnsResolver::new(config);
    let detail = router(
        "[Rule]\nIP-CIDR,192.0.2.0/24,DIRECT,no-resolve\n\
             IP-CIDR,10.0.0.0/8,DIRECT\nFINAL,PROXY\n",
    )
    .match_meta_async(
        RequestMeta {
            host: "mixed.example".into(),
            port: 443,
            ..Default::default()
        },
        Some(dns.as_ref()),
        None,
    )
    .await;

    assert_eq!(detail.policy, "DIRECT");
    assert_eq!(detail.rule_index, Some(1));
    assert_eq!(
        detail.resolved_addresses.addresses(),
        Some(["10.0.0.1".parse().unwrap()].as_slice())
    );
}

#[tokio::test]
async fn compatibility_scan_always_retains_the_selected_first_address() {
    let mut config = crate::runtime::dns::DnsConfig {
        read_etc_hosts: false,
        ..Default::default()
    };
    config.static_hosts.insert(
        "first.example".into(),
        vec!["10.0.0.1".parse().unwrap(), "192.0.2.1".parse().unwrap()],
    );
    let dns = DnsResolver::new(config);
    let detail = router(
        "[Rule]\nIP-CIDR,10.0.0.0/8,PROXY,no-resolve\n\
             IP-CIDR,10.0.0.0/8,DIRECT\nFINAL,PROXY\n",
    )
    .match_meta_async(
        RequestMeta {
            host: "first.example".into(),
            port: 443,
            ..Default::default()
        },
        Some(dns.as_ref()),
        None,
    )
    .await;

    assert_eq!(detail.policy, "DIRECT");
    assert_eq!(detail.rule_index, Some(1));
    assert_eq!(
        detail.resolved_addresses.addresses(),
        Some(["10.0.0.1".parse().unwrap()].as_slice())
    );
}

#[test]
fn compatibility_plan_bounds_borrowed_policy_rule_evaluations() {
    let r = router(
        r#"[Rule]
URL-REGEX,^http://,URL_MISS
IP-CIDR,10.0.0.0/8,PRE_RESOLVE,no-resolve
IP-CIDR,192.0.2.0/24,RESOLVED
DEST-PORT,80,PORT_MISS
AND,((DOMAIN,scan.example),(IP-CIDR,10.0.0.0/8)),AND_MISS
OR,((DOMAIN,nope.example),(IP-CIDR,10.0.0.0/8)),OR_MISS
NOT,((IP-CIDR,0.0.0.0/0)),NOT_MISS
DOMAIN,scan.example,FALLBACK
IP-CIDR,203.0.113.0/24,AFTER_CUTOFF
FINAL,DIRECT
"#,
    );
    let meta = RequestMeta {
        host: "scan.example".into(),
        port: 443,
        ip: Some("203.0.113.1".parse().unwrap()),
        url: Some("https://scan.example/path".into()),
        ..Default::default()
    };
    let host = normalize_host(&meta.host);
    let ctx = MatchCtx::new(
        &meta,
        None,
        &r.compiled.scripts,
        r.current_script_runtime(),
        meta.ip,
        &host,
        None,
    );
    let plan = r.address_compatibility_plan(&ctx, 2);

    // Index 1 is before resolution, index 8 is after the invariant cutoff,
    // the indexed CIDR at index 2 is kept out of the linear scan, and
    // AND/OR/NOT remain dependent when any child uses destination IP.
    assert_eq!(plan.start_idx, 2);
    assert_eq!(plan.cutoff_idx, 7);
    assert_eq!(plan.dependent_unindexed_rule_indices, &[4, 5, 6]);
    assert_eq!(plan.fallback_policy, "FALLBACK");
    assert_eq!(
        r.match_address_policy(&ctx, &plan, meta.ip.unwrap()),
        "FALLBACK"
    );
    assert_eq!(
        r.match_address_policy(
            &ctx.with_ip("192.0.2.1".parse().unwrap()),
            &plan,
            "192.0.2.1".parse().unwrap(),
        ),
        "RESOLVED"
    );
}

#[tokio::test]
async fn route_compatibility_scan_is_bounded() {
    let mut config = crate::runtime::dns::DnsConfig {
        read_etc_hosts: false,
        ..Default::default()
    };
    config.static_hosts.insert(
        "many.example".into(),
        (1..=64)
            .map(|suffix| std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, suffix)))
            .collect(),
    );
    let dns = DnsResolver::new(config);
    let detail = router("[Rule]\nIP-CIDR,192.0.2.0/24,DIRECT\nFINAL,PROXY\n")
        .match_meta_async(
            RequestMeta {
                host: "many.example".into(),
                port: 443,
                ..Default::default()
            },
            Some(dns.as_ref()),
            None,
        )
        .await;

    assert_eq!(detail.policy, "DIRECT");
    assert_eq!(
        detail.resolved_addresses.addresses().unwrap().len(),
        crate::runtime::transport::socket::MAX_TCP_DIAL_CANDIDATES
    );
}

#[test]
fn builtin_system_ruleset_matches_published_entries() {
    let r = router("[Rule]\nRULE-SET,SYSTEM,SYSTEM_DIRECT\nFINAL,PROXY\n");

    for meta in [
        RequestMeta {
            host: "captive.apple.com".into(),
            port: 443,
            ..Default::default()
        },
        RequestMeta {
            host: "courier.push.apple.com".into(),
            port: 5223,
            ..Default::default()
        },
        RequestMeta {
            host: "unrelated.example".into(),
            port: 443,
            process_name: Some("trustd".into()),
            ..Default::default()
        },
        RequestMeta {
            host: "unrelated.example".into(),
            port: 445,
            process_name: Some("netbiosd".into()),
            ..Default::default()
        },
    ] {
        assert_eq!(r.match_policy(&meta), "SYSTEM_DIRECT");
    }

    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "unrelated.example".into(),
            port: 80,
            user_agent: Some("WeatherFoundation/1.0".into()),
            ..Default::default()
        }),
        "PROXY"
    );
}

#[test]
fn unmatched_route_reports_the_default_action() {
    let r = router(
        r#"
[Rule]
DOMAIN,only.example,REJECT
"#,
    );
    let detail = r.match_detail(
        &RequestMeta {
            host: "other.example".into(),
            port: 443,
            protocol: Some("TCP".into()),
            ..Default::default()
        },
        None,
    );
    assert_eq!(detail.policy, "DIRECT");
    assert_eq!(detail.rule_index, None);
    assert_eq!(detail.rule_type, "DEFAULT");
    assert_eq!(detail.rule_value, None);
}

#[test]
fn dest_port() {
    let r = router("[Rule]\nDEST-PORT,443,PROXY\nFINAL,DIRECT\n");
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "x.com".into(),
            port: 443,
            ..Default::default()
        }),
        "PROXY"
    );
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "x.com".into(),
            port: 80,
            ..Default::default()
        }),
        "DIRECT"
    );
}

#[test]
fn protocol_tcp_covers_https() {
    let r = router("[Rule]\nPROTOCOL,TCP,PROXY\nFINAL,DIRECT\n");
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "a.com".into(),
            port: 443,
            protocol: Some("HTTPS".into()),
            ..Default::default()
        }),
        "PROXY"
    );
}

#[test]
fn udp_protocol_classifier_identifies_stun_and_quic_conservatively() {
    let mut stun = vec![0u8; 20];
    stun[0..2].copy_from_slice(&0x0001u16.to_be_bytes());
    stun[4..8].copy_from_slice(&[0x21, 0x12, 0xA4, 0x42]);
    assert_eq!(classify_udp_protocol(&stun, 3478), "STUN");
    stun[2..4].copy_from_slice(&4u16.to_be_bytes());
    assert_eq!(classify_udp_protocol(&stun, 3478), "UDP");

    let quic_long = [0xc0, 0x00, 0x00, 0x00, 0x01, 0x04, 1, 2, 3, 4, 0x02, 5, 6];
    assert_eq!(classify_udp_protocol(&quic_long, 8443), "QUIC");
    let version_negotiation = [0xc0, 0, 0, 0, 0, 0, 0];
    assert_eq!(classify_udp_protocol(&version_negotiation, 443), "UDP");

    assert_eq!(classify_udp_protocol(&[0x41, 0x01], 443), "QUIC");
    assert_eq!(classify_udp_protocol(&[0x41, 0x01], 8443), "UDP");
    assert_eq!(classify_udp_protocol(&[0x00; 32], 443), "UDP");
}

#[test]
fn non_quic_udp_on_port_443_is_not_classified_as_quic() {
    let mut dtls = vec![0x16, 0xfe, 0xfd, 0x00, 0x00];
    dtls.resize(64, 0x00);
    assert_eq!(classify_udp_protocol(&dtls, 443), "UDP");

    for message_type in 1..=4 {
        let mut wireguard = vec![message_type, 0x00, 0x00, 0x00];
        wireguard.resize(148, 0x5a);
        assert_eq!(classify_udp_protocol(&wireguard, 443), "UDP");
    }

    let mut stun = vec![0u8; 20];
    stun[0..2].copy_from_slice(&0x0001u16.to_be_bytes());
    stun[4..8].copy_from_slice(&[0x21, 0x12, 0xA4, 0x42]);
    assert_eq!(classify_udp_protocol(&stun, 443), "STUN");
}

#[test]
fn udp_rule_covers_classified_quic_and_stun() {
    let r = router(
        "[Rule]\n\
             PROTOCOL,STUN,STUN\n\
             PROTOCOL,QUIC,QUIC\n\
             PROTOCOL,UDP,UDP\n\
             FINAL,DIRECT\n",
    );
    for (protocol, expected) in [("STUN", "STUN"), ("QUIC", "QUIC"), ("UDP", "UDP")] {
        assert_eq!(
            r.match_policy(&RequestMeta {
                host: "example.test".into(),
                port: 443,
                protocol: Some(protocol.into()),
                ..Default::default()
            }),
            expected
        );
    }

    let umbrella = router("[Rule]\nPROTOCOL,UDP,UDP\nFINAL,DIRECT\n");
    for protocol in ["UDP", "QUIC", "STUN"] {
        assert_eq!(
            umbrella.match_policy(&RequestMeta {
                host: "example.test".into(),
                port: 443,
                protocol: Some(protocol.into()),
                ..Default::default()
            }),
            "UDP"
        );
    }
}

#[test]
fn user_agent_glob() {
    let r = router("[Rule]\nUSER-AGENT,*Chrome*,REJECT\nFINAL,DIRECT\n");
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "a.com".into(),
            port: 80,
            user_agent: Some("Mozilla Chrome/120".into()),
            ..Default::default()
        }),
        "REJECT"
    );
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "a.com".into(),
            port: 80,
            user_agent: Some("Mozilla chrome/120".into()),
            ..Default::default()
        }),
        "DIRECT"
    );
}

#[test]
fn and_or_not() {
    let r = router(
        r#"
[Rule]
AND,((DOMAIN-SUFFIX,example.com),(DEST-PORT,443)),SPECIAL
OR,((DOMAIN,a.test),(DOMAIN,b.test)),ORHIT
AND,((DOMAIN-KEYWORD,media),(NOT, (DOMAIN-SUFFIX,video.example.test))),MEDIA
DOMAIN-SUFFIX,video.example.test,VIDEO
NOT,((DOMAIN-SUFFIX,blocked.com)),OK
FINAL,DIRECT
"#,
    );
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "www.example.com".into(),
            port: 443,
            ..Default::default()
        }),
        "SPECIAL"
    );
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "b.test".into(),
            port: 80,
            ..Default::default()
        }),
        "ORHIT"
    );
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "media.example.test".into(),
            port: 80,
            ..Default::default()
        }),
        "MEDIA"
    );
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "media.video.example.test".into(),
            port: 80,
            ..Default::default()
        }),
        "VIDEO"
    );
    // NOT matches when domain is NOT blocked.com
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "ok.com".into(),
            port: 80,
            ..Default::default()
        }),
        "OK"
    );
}

#[test]
fn src_ip() {
    let r = router("[Rule]\nSRC-IP,10.0.0.0/8,LAN\nFINAL,DIRECT\n");
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "x.com".into(),
            port: 80,
            src_ip: Some("10.1.2.3".parse().unwrap()),
            ..Default::default()
        }),
        "LAN"
    );
}

#[test]
fn mac_address_matches_only_canonical_client_metadata() {
    let r = router("[Rule]\nMAC-ADDRESS,02:00:00:00:00:10,DEVICE\nFINAL,DIRECT\n");
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "example.test".into(),
            port: 443,
            source_mac: Some("02:00:00:00:00:10".into()),
            ..Default::default()
        }),
        "DEVICE"
    );
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "example.test".into(),
            port: 443,
            ..Default::default()
        }),
        "DIRECT"
    );
}

#[test]
fn logical_mac_address_condition_uses_gateway_metadata() {
    let r = router(
        "[Rule]\nAND,((MAC-ADDRESS,02:00:00:00:00:10),(DEST-PORT,443)),MATCH\nFINAL,DIRECT\n",
    );
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "example.test".into(),
            port: 443,
            source_mac: Some("02:00:00:00:00:10".into()),
            ..Default::default()
        }),
        "MATCH"
    );
}

#[test]
fn device_name_matches_case_sensitive_globs() {
    let r = router("[Rule]\nDEVICE-NAME,Living *,DEVICE\nFINAL,DIRECT\n");
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "example.test".into(),
            port: 443,
            source_device: Some("Living Room".into()),
            ..Default::default()
        }),
        "DEVICE"
    );
    for source_device in [None, Some("living room".into())] {
        assert_eq!(
            r.match_policy(&RequestMeta {
                host: "example.test".into(),
                port: 443,
                source_device,
                ..Default::default()
            }),
            "DIRECT"
        );
    }
}

#[test]
fn logical_device_name_condition_uses_gateway_metadata() {
    let r = router("[Rule]\nAND,((DEVICE-NAME,Living *),(DEST-PORT,443)),MATCH\nFINAL,DIRECT\n");
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "example.test".into(),
            port: 443,
            source_device: Some("Living Room".into()),
            ..Default::default()
        }),
        "MATCH"
    );
}

#[test]
fn source_port_matches_all_supported_expressions() {
    for (expression, source_port, expected) in [
        ("50000", Some(50000), true),
        ("49152-65535", Some(50000), true),
        (">50000", Some(50001), true),
        (">=50000", Some(50000), true),
        ("<1024", Some(443), true),
        ("<=443", Some(443), true),
        (">50000", Some(50000), false),
        ("<443", Some(443), false),
        (">=1", None, false),
    ] {
        let r = router(&format!(
            "[Rule]\nSRC-PORT,{expression},MATCH\nFINAL,DIRECT\n"
        ));
        assert_eq!(
            r.match_policy(&RequestMeta {
                host: "example.test".into(),
                port: 443,
                src_port: source_port,
                ..Default::default()
            }),
            if expected { "MATCH" } else { "DIRECT" },
            "expression {expression} with source port {source_port:?}"
        );
    }
}

#[test]
fn source_port_works_in_logical_and_pre_matching_rules() {
    let logical = router(
        "[Rule]\n\
             AND,((SRC-PORT,>=50000),(DEST-PORT,443)),MATCH\n\
             FINAL,DIRECT\n",
    );
    assert_eq!(
        logical.match_policy(&RequestMeta {
            host: "example.test".into(),
            port: 443,
            src_port: Some(50000),
            ..Default::default()
        }),
        "MATCH"
    );

    let early = router(
        "[Rule]\n\
             SRC-PORT,>=50000,REJECT,pre-matching\n\
             FINAL,DIRECT\n",
    );
    assert_eq!(
        early
            .match_pre_matching(
                &RequestMeta {
                    host: "example.test".into(),
                    port: 443,
                    src_port: Some(50000),
                    ..Default::default()
                },
                None,
            )
            .expect("source-port pre-matching rule should match")
            .rule_type,
        "SRC-PORT"
    );
}

#[test]
fn hostname_type_distinguishes_literals_domains_and_simple_names() {
    for (value, host) in [
        ("IPv4", "192.0.2.1"),
        ("IPv6", "[2001:db8::1]"),
        ("DOMAIN", "service.example.test."),
        ("SIMPLE", "localhost"),
    ] {
        let r = router(&format!(
            "[Rule]\nHOSTNAME-TYPE,{value},MATCH\nFINAL,DIRECT\n"
        ));
        assert_eq!(
            r.match_policy(&RequestMeta {
                host: host.into(),
                port: 443,
                ..Default::default()
            }),
            "MATCH",
            "{value} did not match {host}"
        );
    }
}

#[test]
fn hostname_type_uses_recovered_fake_ip_hostname() {
    let r = router(
        "[Rule]\n\
             HOSTNAME-TYPE,IPv4,IP\n\
             HOSTNAME-TYPE,DOMAIN,NAME\n\
             FINAL,DIRECT\n",
    );
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "restored.example.test".into(),
            port: 443,
            // Transparent capture keeps the original destination address
            // out of `ip` once fake-IP recovery supplies a hostname.
            ip: None,
            ..Default::default()
        }),
        "NAME"
    );
}

#[test]
fn hostname_type_works_in_logical_rules() {
    let r = router(
        "[Rule]\n\
             AND,((HOSTNAME-TYPE,SIMPLE),(DEST-PORT,80)),MATCH\n\
             FINAL,DIRECT\n",
    );
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "localhost".into(),
            port: 80,
            ..Default::default()
        }),
        "MATCH"
    );
}

#[test]
fn windows_process_names_and_paths_ignore_case_and_separator_style() {
    use crate::runtime::process_path::PathStyle;
    let matches = |pattern: &str| {
        super::evaluate::process_name_match_in(
            PathStyle::Windows,
            pattern,
            &RequestMeta {
                host: "example.test".into(),
                port: 443,
                process_name: Some("Mock.exe".into()),
                process_path: Some(r"C:\Program Files\Mock\Mock.exe".into()),
                ..Default::default()
            },
        )
    };
    assert!(matches("mock.EXE"));
    assert!(matches("m?ck.*"));
    assert!(matches(r"c:\program files\"));
    assert!(matches("C:/Program Files/Mock/"));
    assert!(matches(r"C:\Program Files\*\mock.exe"));
    assert!(!matches(r"C:\Program Files\Mock Other\"));
    assert!(!matches(r"D:\"));
    assert!(!matches("mock"));
}

#[cfg(unix)]
#[test]
fn process_name_supports_filename_path_and_bundle_modes() {
    let meta = RequestMeta {
        host: "example.test".into(),
        port: 80,
        process_name: Some("curl".into()),
        process_path: Some("/usr/bin/curl".into()),
        ..Default::default()
    };
    let r = router(
        "[Rule]\nPROCESS-NAME,/opt/*,WRONG_PATH\nPROCESS-NAME,/USR/BIN/,PREFIX\nFINAL,DIRECT\n",
    );
    assert_eq!(r.match_policy(&meta), "PREFIX");

    let name_case = router("[Rule]\nPROCESS-NAME,CU?l*,NAME\nFINAL,DIRECT\n");
    assert_eq!(name_case.match_policy(&meta), "NAME");

    let exact_path = router("[Rule]\nPROCESS-NAME,/USR/*/CURL,PATH\nFINAL,DIRECT\n");
    assert_eq!(exact_path.match_policy(&meta), "PATH");

    let filename = router("[Rule]\nPROCESS-NAME,cu?l,NAME\nFINAL,DIRECT\n");
    assert_eq!(filename.match_policy(&meta), "NAME");
}

#[cfg(unix)]
#[test]
fn include_children_matches_the_processes_a_flow_works_for() {
    let service = RequestMeta {
        host: "example.test".into(),
        port: 443,
        process_name: Some("Mock Networking".into()),
        process_path: Some("/System/Library/Mock/Mock Networking".into()),
        process_origins: vec![crate::runtime::network::ProcessIdentity {
            name: Some("MockBrowser".into()),
            path: Some("/Applications/MockBrowser.app/Contents/MacOS/MockBrowser".into()),
        }],
        ..Default::default()
    };
    for rule in [
        "PROCESS-NAME,MockBrowser,PROXY,include-children",
        "PROCESS-NAME,mock*,PROXY,INCLUDE-CHILDREN",
        "PROCESS-NAME,/Applications/MockBrowser.app/,PROXY,include-children",
        "AND,((PROCESS-NAME,MockBrowser,include-children),(DOMAIN,example.test)),PROXY",
    ] {
        assert_eq!(
            router(&format!("[Rule]\n{rule}\nFINAL,DIRECT\n")).match_policy(&service),
            "PROXY",
            "{rule}"
        );
    }
    for rule in [
        "PROCESS-NAME,MockBrowser,PROXY",
        "PROCESS-NAME,/Applications/MockBrowser.app/,PROXY",
        "PROCESS-NAME,OtherApp,PROXY,include-children",
    ] {
        assert_eq!(
            router(&format!("[Rule]\n{rule}\nFINAL,DIRECT\n")).match_policy(&service),
            "DIRECT",
            "{rule}"
        );
    }
    let shared_daemon = RequestMeta {
        process_origins: Vec::new(),
        ..service
    };
    assert_eq!(
        router("[Rule]\nPROCESS-NAME,MockBrowser,PROXY,include-children\nFINAL,DIRECT\n")
            .match_policy(&shared_daemon),
        "DIRECT"
    );
}

#[cfg(unix)]
#[test]
fn process_paths_ignore_case_without_accepting_posix_backslash_separators() {
    let meta = RequestMeta {
        host: "example.test".into(),
        port: 443,
        process_name: Some("Mock".into()),
        process_path: Some("/opt/Mock/bin/Mock".into()),
        ..Default::default()
    };
    for rule in [
        "PROCESS-PATH,/OPT/MOCK/B?N/MOCK,PROXY",
        "PROCESS-PATH,/OPT/MOCK/*,PROXY",
        "PROCESS-NAME,/OPT/MOCK/,PROXY",
        "PROCESS-NAME,/OPT/MOCK/B?N/MOCK,PROXY",
        "AND,((PROCESS-PATH,/OPT/MOCK/*),(DOMAIN,example.test)),PROXY",
    ] {
        assert_eq!(
            router(&format!("[Rule]\n{rule}\nFINAL,DIRECT\n")).match_policy(&meta),
            "PROXY",
            "{rule}"
        );
    }
    for rule in [
        r"PROCESS-PATH,/OPT\MOCK\*,PROXY",
        r"PROCESS-NAME,/OPT\MOCK\,PROXY",
        r"PROCESS-NAME,C:\OPT\MOCK\,PROXY",
    ] {
        assert_eq!(
            router(&format!("[Rule]\n{rule}\nFINAL,DIRECT\n")).match_policy(&meta),
            "DIRECT",
            "{rule}"
        );
    }
}

#[test]
fn process_cgroup_extension() {
    let r = router("[Rule]\nPROCESS-CGROUP,/workloads/mock*.scope,PROXY\nFINAL,DIRECT\n");
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "example.test".into(),
            port: 443,
            process_cgroup: Some("/workloads/mock.scope".into()),
            ..Default::default()
        }),
        "PROXY"
    );
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "example.test".into(),
            port: 443,
            process_cgroup: Some("/workloads/Mock.scope".into()),
            ..Default::default()
        }),
        "DIRECT"
    );
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "example.test".into(),
            port: 443,
            ..Default::default()
        }),
        "DIRECT"
    );
}

#[test]
fn url_regex() {
    let r = router(
        r#"[Rule]
URL-REGEX,^https?://evil\.,REJECT
FINAL,DIRECT
"#,
    );
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "evil.example".into(),
            port: 80,
            url: Some("http://evil.example/x".into()),
            ..Default::default()
        }),
        "REJECT"
    );
}

#[test]
fn final_dns_failed_option_does_not_restrict_normal_final_match() {
    let r = router("[Rule]\nGEOIP,CN,DIRECT\nFINAL, 🌐 Proxy, dns-failed\n");
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "bbc.com".into(),
            port: 80,
            dns_failed: false,
            ..Default::default()
        }),
        "🌐 Proxy"
    );
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "bbc.com".into(),
            port: 80,
            dns_failed: true,
            ..Default::default()
        }),
        "🌐 Proxy"
    );
}

#[test]
fn last_final_rule_is_the_effective_fallback() {
    let r = router(
        "[Rule]\n\
             FINAL,FIRST\n\
             DOMAIN,between.example.test,BETWEEN\n\
             FINAL,LAST\n",
    );
    let between = r.match_detail(
        &RequestMeta {
            host: "between.example.test".into(),
            port: 443,
            ..Default::default()
        },
        None,
    );
    assert_eq!(between.policy, "BETWEEN");
    assert_eq!(between.rule_index, Some(1));

    let fallback = r.match_detail(
        &RequestMeta {
            host: "unmatched.example.test".into(),
            port: 443,
            ..Default::default()
        },
        None,
    );
    assert_eq!(fallback.policy, "LAST");
    assert_eq!(fallback.rule_index, Some(2));
}

#[test]
fn script_spike_eval() {
    let r = router(
        r#"
[Script]
hit = spike-eval:host=*.example.com
[Rule]
SCRIPT,hit,PROXY
FINAL,DIRECT
"#,
    );
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "a.example.com".into(),
            port: 80,
            ..Default::default()
        }),
        "PROXY"
    );
}

#[tokio::test]
async fn script_requires_resolve_populates_dns_result() {
    let mut config = crate::runtime::dns::DnsConfig {
        read_etc_hosts: false,
        ..Default::default()
    };
    config.static_hosts.insert(
        "script-target.example.test".into(),
        vec!["203.0.113.19".parse().unwrap()],
    );
    let dns = DnsResolver::new(config);
    let detail = router(
            "[Script]\nroute-check = true\n[Rule]\nSCRIPT,route-check,PROXY,requires-resolve\nFINAL,DIRECT\n",
        )
        .match_meta_async(
            RequestMeta {
                host: "script-target.example.test".into(),
                port: 443,
                ..Default::default()
            },
            Some(dns.as_ref()),
            None,
        )
        .await;

    assert_eq!(detail.policy, "PROXY");
    assert_eq!(detail.rule_type, "SCRIPT");
    assert_eq!(detail.resolved_ip.as_deref(), Some("203.0.113.19"));
}

#[test]
fn quoted_url_regex_with_comma_matches_request_url() {
    let r = router(
        r#"[Rule]
URL-REGEX,"^http://example\.test/(a|b),?c$",PROXY
FINAL,DIRECT
"#,
    );
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "example.test".into(),
            port: 80,
            url: Some("http://example.test/a,c".into()),
            ..Default::default()
        }),
        "PROXY"
    );
}

#[test]
fn cellular_rules_match_injected_network_metadata() {
    let network = crate::runtime::network::NetworkSnapshot {
        network_type: Some(crate::runtime::network::NetworkType::Cellular),
        mccmnc: Some("310260".into()),
        cellular_radio: Some("LTE".into()),
        ..Default::default()
    };
    let meta = RequestMeta {
        host: "service.example.test".into(),
        port: 443,
        network: Some(network.clone()),
        ..Default::default()
    };

    let carrier =
        router("[Rule]\nCELLULAR-CARRIER,310260,CARRIER\nCELLULAR-RADIO,LTE,RADIO\nFINAL,DIRECT\n");
    assert_eq!(carrier.match_policy(&meta), "CARRIER");

    let radio = router("[Rule]\nCELLULAR-RADIO,LTE,RADIO\nFINAL,DIRECT\n");
    assert_eq!(radio.match_policy(&meta), "RADIO");

    let logical =
        router("[Rule]\nAND,((CELLULAR-RADIO,LTE),(CELLULAR-CARRIER,310260)),BOTH\nFINAL,DIRECT\n");
    assert_eq!(logical.match_policy(&meta), "BOTH");

    let early = router("[Rule]\nCELLULAR-CARRIER,310260,REJECT,pre-matching\nFINAL,DIRECT\n");
    assert_eq!(
        early.match_pre_matching(&meta, None).unwrap().rule_type,
        "CELLULAR-CARRIER"
    );

    let wifi = RequestMeta {
        network: Some(crate::runtime::network::NetworkSnapshot {
            network_type: Some(crate::runtime::network::NetworkType::Wifi),
            ..network
        }),
        ..meta
    };
    assert_eq!(carrier.match_policy(&wifi), "DIRECT");
}

#[test]
fn port_range() {
    let r = router("[Rule]\nDEST-PORT,8000-9000,P\nFINAL,DIRECT\n");
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "x".into(),
            port: 8080,
            ..Default::default()
        }),
        "P"
    );
}

#[tokio::test]
async fn async_router_rejects_missing_local_ruleset() {
    let profile = parse_str(
        "[Rule]\nRULE-SET,missing.list,REJECT\nFINAL,DIRECT\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();

    let result = Router::from_profile_async(
        &profile,
        std::env::temp_dir().join("spike-router-missing-ruleset"),
        RemoteCacheOptions::default(),
        Duration::from_secs(60),
    )
    .await;
    let err = match result {
        Ok(_) => panic!("router accepted a missing ruleset"),
        Err(err) => err,
    };
    assert!(format!("{err:#}").contains("local path not found"));
}

#[tokio::test]
async fn async_router_rejects_remote_fetch_failure() {
    let profile = parse_str(
        "[Rule]\nDOMAIN-SET,http://,REJECT\nFINAL,DIRECT\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let opts = RemoteCacheOptions {
        cache_dir: std::env::temp_dir().join("spike-router-remote-cache-test"),
        timeout: Duration::from_millis(100),
        ..Default::default()
    };

    let result =
        Router::from_profile_async(&profile, PathBuf::from("."), opts, Duration::from_secs(60))
            .await;
    let err = match result {
        Ok(_) => panic!("router accepted an unfetched remote domain set"),
        Err(err) => err,
    };
    assert!(
        err.to_string()
            .contains("1 remote rule set(s) could not be loaded")
    );
    let detail = crate::runtime::user_error::error_detail(&err).unwrap();
    assert_eq!(detail.code, "profile.ruleset_load_failed");
    assert_eq!(detail.args["count"], "1");
}

#[tokio::test]
async fn async_router_loads_remote_rulesets_concurrently() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::Notify;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let arrived = Arc::new(AtomicUsize::new(0));
    let notify = Arc::new(Notify::new());
    tokio::spawn({
        let arrived = arrived.clone();
        let notify = notify.clone();
        async move {
            for index in 0..2 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let arrived = arrived.clone();
                let notify = notify.clone();
                tokio::spawn(async move {
                    let mut request = [0u8; 1024];
                    assert!(socket.read(&mut request).await.unwrap() > 0);
                    arrived.fetch_add(1, Ordering::SeqCst);
                    notify.notify_waiters();
                    loop {
                        let notified = notify.notified();
                        if arrived.load(Ordering::SeqCst) == 2 {
                            break;
                        }
                        notified.await;
                    }
                    let body = format!("DOMAIN,source-{index}.example.test\n");
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    socket.write_all(response.as_bytes()).await.unwrap();
                });
            }
        }
    });

    let profile = parse_str(
        &format!(
            "[Rule]\nRULE-SET,http://{address}/one.list,REJECT\n\
                 RULE-SET,http://{address}/two.list,DIRECT\nFINAL,DIRECT\n"
        ),
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let opts = RemoteCacheOptions {
        cache_dir: std::env::temp_dir().join("spike-router-parallel-rulesets"),
        force_refresh: true,
        cache_writes: false,
        allow_stale_on_error: false,
        timeout: Duration::from_secs(2),
        ..Default::default()
    };

    let (_, loaded) = tokio::time::timeout(
        Duration::from_secs(3),
        Router::from_profile_async(&profile, PathBuf::from("."), opts, Duration::ZERO),
    )
    .await
    .expect("parallel ruleset loading stalled")
    .unwrap();
    assert_eq!(loaded, 2);
    assert_eq!(arrived.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn local_named_and_host_lists_discover_nested_remote_dependencies() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let parent = format!("http://{address}/parent.list");
    let child = format!("http://{address}/child.list");
    let child_ref = child.clone();
    let server = tokio::spawn(async move {
        let mut paths = Vec::new();
        for _ in 0..2 {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 4096];
            let size = socket.read(&mut request).await.unwrap();
            let request = std::str::from_utf8(&request[..size]).unwrap();
            let path = request.split_whitespace().nth(1).unwrap().to_string();
            let body = match path.as_str() {
                "/parent.list" => format!(
                    "DOMAIN,parent.example.test\nDOMAIN-SET,{child_ref},update-interval=20\nDOMAIN-SET,{child_ref},update-interval=-1\n"
                ),
                "/child.list" => ".nested.example.test\n".into(),
                _ => panic!("unexpected fixture request"),
            };
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            socket.write_all(response.as_bytes()).await.unwrap();
            paths.push(path);
        }
        paths
    });
    let root = std::env::temp_dir().join(format!(
        "spike-nested-resources-{:016x}",
        rand::random::<u64>()
    ));
    std::fs::create_dir(&root).unwrap();
    std::fs::write(
        root.join("local.list"),
        "DOMAIN,local.example.test\nRULE-SET,Named\n",
    )
    .unwrap();
    std::fs::write(root.join("Named"), "invalid shadow file\n").unwrap();
    let profile = parse_str(
        &format!("[Ruleset Named]\nRULE-SET,{parent}\n[Host]\nRULE-SET:local.list = 192.0.2.53\n[Rule]\nRULE-SET,local.list,REJECT\nDOMAIN,local.example.test,DIRECT\nFINAL,DIRECT\n"),
        &ParseOptions::default(),
    ).unwrap();
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        resources::load(
            &profile,
            root.clone(),
            RemoteCacheOptions {
                cache_dir: root.join("cache"),
                cache_writes: false,
                force_refresh: true,
                allow_stale_on_error: false,
                timeout: Duration::from_secs(2),
                ..Default::default()
            },
            Duration::from_secs(60),
            &remote_cache::RemoteFetchPolicy::default(),
            None,
        ),
    )
    .await;
    server.abort();
    std::fs::remove_dir_all(root).unwrap();
    let (report, sources, loaded) = result.unwrap().unwrap();
    assert_eq!(loaded, 2);
    assert_eq!(sources.texts.len(), 2);
    assert_eq!(sources.resources.len(), 2);
    assert_eq!(
        sources
            .resources
            .iter()
            .find(|r| r.url == child)
            .unwrap()
            .update_interval,
        Some(Duration::from_secs(20))
    );
    let table = crate::runtime::policy::PolicyTable::from_profile(&profile).unwrap();
    let cache_root =
        std::env::temp_dir().join(format!("spike-nested-plan-{:016x}", rand::random::<u64>()));
    let plan = crate::runtime::provider::refresh::ProviderRefreshPlan::from_resources(
        &sources.resources,
        &table.refresh_specs(),
        &cache_root,
        &cache_root,
        (None, false),
        (None, false),
        false,
    );
    assert_eq!(plan.ruleset_providers, 2);
    assert_eq!(plan.interval, Some(Duration::from_secs(20)));
    let inventory = crate::runtime::provider::refresh::list_external_providers(
        &sources.resources,
        &table.refresh_specs(),
        &cache_root,
        Path::new("."),
        &[],
        &[],
        &sources.source_references,
    );
    assert_eq!(inventory.len(), 3);
    let local = inventory.iter().find(|p| p.source_kind == "local").unwrap();
    assert!(Path::new(&local.source).ends_with("local.list"));
    assert_eq!(local.ruleset_types, ["RULE-SET"]);
    assert!(inventory.iter().any(|p| p.source == child
        && p.update_interval_seconds == 20
        && p.ruleset_types == ["DOMAIN-SET"]));
    let router = Router::from_expand_report(report, &profile);
    for host in [
        "local.example.test",
        "parent.example.test",
        "www.nested.example.test",
    ] {
        assert_eq!(
            router
                .match_detail(
                    &RequestMeta {
                        host: host.into(),
                        ..Default::default()
                    },
                    None
                )
                .policy,
            "REJECT"
        );
    }
}

#[tokio::test]
async fn nested_remote_cycle_fails_after_one_fetch() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let url = format!("http://{address}/cycle.list");
    let body = format!("RULE-SET,{url}\n");
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = [0u8; 4096];
        assert!(socket.read(&mut request).await.unwrap() > 0);
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        socket.write_all(response.as_bytes()).await.unwrap();
    });
    let profile = parse_str(
        &format!("[Ruleset Named]\nRULE-SET,{url}\n[Rule]\nRULE-SET,Named,REJECT\nFINAL,DIRECT\n"),
        &ParseOptions::default(),
    )
    .unwrap();
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        resources::load(
            &profile,
            PathBuf::from("."),
            RemoteCacheOptions {
                cache_dir: std::env::temp_dir()
                    .join(format!("spike-nested-cycle-{:016x}", rand::random::<u64>())),
                cache_writes: false,
                force_refresh: true,
                allow_stale_on_error: false,
                timeout: Duration::from_secs(2),
                ..Default::default()
            },
            Duration::from_secs(60),
            &remote_cache::RemoteFetchPolicy::default(),
            None,
        ),
    )
    .await;
    server.abort();
    assert!(format!("{:#}", result.unwrap().unwrap_err()).contains("cyclic remote ruleset"));
}

#[tokio::test]
async fn remote_ruleset_discovery_rejects_document_limit_before_fetching() {
    let rules = (0..129)
        .map(|index| format!("DOMAIN-SET,http://127.0.0.1:9/{index}.list,REJECT\n"))
        .collect::<String>();
    let profile = parse_str(
        &format!("[Rule]\n{rules}FINAL,DIRECT\n"),
        &ParseOptions::default(),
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
            .contains("remote ruleset document limit exceeded")
    );
}

#[tokio::test]
async fn indexed_domain_hit_keeps_first_match_ordering() {
    let mut config = crate::runtime::dns::DnsConfig {
        read_etc_hosts: false,
        ..Default::default()
    };
    config.static_hosts.insert(
        "api.example.com".into(),
        vec!["203.0.113.9".parse().unwrap()],
    );
    let dns = DnsResolver::new(config);

    let r = router(
        r#"
[Rule]
IP-CIDR,203.0.113.0/24,BLOCKED
DOMAIN-SUFFIX,example.com,PROXY
FINAL,DIRECT
"#,
    );
    // The resolved address hits the earlier IP rule, so the indexed
    // suffix hit at index 1 must not shadow it.
    let detail = r
        .match_meta_async(
            RequestMeta {
                host: "api.example.com".into(),
                port: 443,
                ..Default::default()
            },
            Some(dns.as_ref()),
            None,
        )
        .await;
    assert_eq!(detail.policy, "BLOCKED");
    assert_eq!(detail.rule_type, "IP-CIDR");
    assert_eq!(detail.rule_index, Some(0));
}

#[test]
fn indexed_cidr_hit_keeps_first_match_ordering() {
    let cidr_first = router(
        r#"
[Rule]
IP-CIDR,203.0.113.0/24,CIDR,no-resolve
DOMAIN,api.example.com,DOMAIN
FINAL,DIRECT
"#,
    );
    let meta = RequestMeta {
        host: "api.example.com".into(),
        port: 443,
        ip: Some("203.0.113.9".parse().unwrap()),
        ..Default::default()
    };
    let detail = cidr_first.match_detail(&meta, None);
    assert_eq!(detail.policy, "CIDR");
    assert_eq!(detail.rule_index, Some(0));

    let domain_first = router(
        r#"
[Rule]
DOMAIN,api.example.com,DOMAIN
IP-CIDR,203.0.113.0/24,CIDR,no-resolve
FINAL,DIRECT
"#,
    );
    let detail = domain_first.match_detail(&meta, None);
    assert_eq!(detail.policy, "DOMAIN");
    assert_eq!(detail.rule_index, Some(0));
}

#[tokio::test]
async fn cidr_index_does_not_retroactively_match_no_resolve_rules() {
    let mut config = crate::runtime::dns::DnsConfig {
        read_etc_hosts: false,
        ..Default::default()
    };
    config.static_hosts.insert(
        "api.example.com".into(),
        vec!["203.0.113.9".parse().unwrap()],
    );
    let dns = DnsResolver::new(config);
    let r = router(
        r#"
[Rule]
IP-CIDR,203.0.113.0/24,NO-RESOLVE,no-resolve
IP-CIDR,203.0.113.0/24,RESOLVED
FINAL,DIRECT
"#,
    );
    let detail = r
        .match_meta_async(
            RequestMeta {
                host: "api.example.com".into(),
                port: 443,
                ..Default::default()
            },
            Some(dns.as_ref()),
            None,
        )
        .await;
    assert_eq!(detail.policy, "RESOLVED");
    assert_eq!(detail.rule_index, Some(1));
}

#[test]
fn large_cidr_table_skips_nonmatching_exact_rules() {
    let cidr_count = 10_000;
    let mut config = String::from("[Rule]\nDEST-PORT,8443,EARLY\n");
    for index in 0..cidr_count {
        let high = index >> 16;
        let low = index & 0xffff;
        config.push_str(&format!(
            "IP-CIDR6,2001:db8:{high:x}:{low:x}::1/128,CIDR-{index},no-resolve\n"
        ));
    }
    config.push_str("FINAL,FALLBACK\n");
    let router = router(&config);

    assert_eq!(router.compiled.rules.len(), cidr_count + 2);
    assert_eq!(router.compiled.unindexed_rules, [0, cidr_count + 1]);
    let address = format!("2001:db8:0:{:x}::1", cidr_count - 1)
        .parse::<IpAddr>()
        .unwrap();
    let detail = router.match_detail(
        &RequestMeta {
            host: address.to_string(),
            port: 443,
            ip: Some(address),
            ..Default::default()
        },
        None,
    );
    assert_eq!(detail.policy, format!("CIDR-{}", cidr_count - 1));
    assert_eq!(detail.rule_index, Some(cidr_count));
}

#[tokio::test]
async fn indexed_domain_hit_skips_resolution() {
    let dns = DnsResolver::new(crate::runtime::dns::DnsConfig {
        read_etc_hosts: false,
        ..Default::default()
    });
    let r = router(
        r#"
[Rule]
DOMAIN-SUFFIX,example.com,PROXY
IP-CIDR,203.0.113.0/24,BLOCKED
FINAL,DIRECT
"#,
    );
    let detail = r
        .match_meta_async(
            RequestMeta {
                host: "no-such-host.example.com".into(),
                port: 443,
                ..Default::default()
            },
            Some(dns.as_ref()),
            None,
        )
        .await;
    assert_eq!(detail.policy, "PROXY");
    assert_eq!(detail.rule_index, Some(0));
    // The domain hit must short-circuit before the IP rule triggers DNS.
    assert!(detail.resolved_addresses.is_unresolved());
    assert!(detail.resolved_ip.is_none());
}

#[test]
fn indexed_domain_hit_picks_lowest_rule_index() {
    let r = router(
        r#"
[Rule]
DOMAIN,api.example.com,EXACT-POLICY
DOMAIN-SUFFIX,example.com,SUFFIX-POLICY
FINAL,DIRECT
"#,
    );
    // Both indexed rules match; the earlier exact rule must win.
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "api.example.com".into(),
            port: 443,
            ..Default::default()
        }),
        "EXACT-POLICY"
    );
    // Only the suffix rule matches this host.
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "other.example.com".into(),
            port: 443,
            ..Default::default()
        }),
        "SUFFIX-POLICY"
    );
}

#[test]
fn large_domain_table_scans_only_non_indexed_candidates() {
    let domain_count = 10_000;
    let mut config = String::from("[Rule]\nDEST-PORT,8443,EARLY\n");
    for index in 0..domain_count {
        config.push_str(&format!(
            "DOMAIN,host-{index}.example.test,DOMAIN-{index}\n"
        ));
    }
    config.push_str("FINAL,FALLBACK\n");
    let router = router(&config);

    assert_eq!(router.compiled.rules.len(), domain_count + 2);
    assert_eq!(router.compiled.unindexed_rules, [0, domain_count + 1]);
    let early = router.match_detail(
        &RequestMeta {
            host: format!("host-{}.example.test", domain_count - 1),
            port: 8443,
            ..Default::default()
        },
        None,
    );
    assert_eq!(early.policy, "EARLY");
    assert_eq!(early.rule_index, Some(0));

    let indexed = router.match_detail(
        &RequestMeta {
            host: format!("host-{}.example.test", domain_count - 1),
            port: 443,
            ..Default::default()
        },
        None,
    );
    assert_eq!(indexed.policy, format!("DOMAIN-{}", domain_count - 1));
    assert_eq!(indexed.rule_index, Some(domain_count));

    let fallback = router.match_detail(
        &RequestMeta {
            host: "missing.example.test".into(),
            port: 443,
            ..Default::default()
        },
        None,
    );
    assert_eq!(fallback.policy, "FALLBACK");
    assert_eq!(fallback.rule_index, Some(domain_count + 1));
}

#[test]
fn dotted_suffix_rule_falls_through_to_final() {
    let r = router(
        r#"
[Rule]
DOMAIN-SUFFIX,.example.com,BLOCKED
FINAL,PROXY
"#,
    );
    // ".example.com" does not literally match a normal subdomain; the
    // index must not shadow the FINAL rule.
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "www.example.com".into(),
            port: 443,
            ..Default::default()
        }),
        "PROXY"
    );
    // A host with an empty label matches the literal suffix.
    assert_eq!(
        r.match_policy(&RequestMeta {
            host: "www..example.com".into(),
            port: 443,
            ..Default::default()
        }),
        "BLOCKED"
    );
}

#[tokio::test]
async fn async_match_resumes_past_a_failed_index_hit() {
    let r = router(
        r#"
[Rule]
DOMAIN-SUFFIX,.example.com,BLOCKED
FINAL,PROXY
"#,
    );
    let detail = r
        .match_meta_async(
            RequestMeta {
                host: "www.example.com".into(),
                port: 443,
                ..Default::default()
            },
            None,
            None,
        )
        .await;
    assert_eq!(detail.policy, "PROXY");
    let detail = r
        .match_meta_async(
            RequestMeta {
                host: "www..example.com".into(),
                port: 443,
                ..Default::default()
            },
            None,
            None,
        )
        .await;
    assert_eq!(detail.policy, "BLOCKED");
}

#[test]
fn subnet_rule_uses_network_expression_semantics() {
    let router = router(
        "[Rule]\nSUBNET,SSID:Office-*,Proxy\nSUBNET,ROUTER:not-an-ip,REJECT\nFINAL,DIRECT\n",
    );
    assert_eq!(
        router.match_policy(&RequestMeta {
            host: "example.test".into(),
            network_ssid: Some("Office-WiFi".into()),
            ..Default::default()
        }),
        "Proxy"
    );
    assert_eq!(
        router.match_policy(&RequestMeta {
            host: "example.test".into(),
            network_ssid: Some("office-WiFi".into()),
            ..Default::default()
        }),
        "DIRECT"
    );
}

#[test]
fn always_capture_session_is_attached_to_the_matching_rule_detail() {
    let router = router(
        "[Rule]\nDOMAIN,debug.example.test,Proxy,always-capture=diagnostics\nFINAL,DIRECT\n",
    );
    let captured = router.match_detail(
        &RequestMeta {
            host: "debug.example.test".into(),
            ..Default::default()
        },
        None,
    );
    assert_eq!(captured.policy, "Proxy");
    assert_eq!(captured.always_capture.as_deref(), Some("diagnostics"));

    let ordinary = router.match_detail(
        &RequestMeta {
            host: "ordinary.example.test".into(),
            ..Default::default()
        },
        None,
    );
    assert_eq!(ordinary.always_capture, None);
}

#[test]
fn process_observation_covers_nested_script_and_temporary_rules() {
    assert!(!router("[Rule]\nDOMAIN,example.test,REJECT\nFINAL,DIRECT\n").observes_process());
    for rule in [
        "PROCESS-NAME,curl,REJECT",
        "PROCESS-PATH,/usr/bin/curl,REJECT",
        "AND,((DOMAIN,example.test),(NOT,((PROCESS-NAME,curl)))),REJECT",
        "SCRIPT,classify,REJECT",
    ] {
        assert!(
            router(&format!("[Rule]\n{rule}\nFINAL,DIRECT\n")).observes_process(),
            "{rule}"
        );
    }

    let profile = parse_str(
        "[Rule]\nDOMAIN,example.test,REJECT\nFINAL,DIRECT\n",
        &ParseOptions::default(),
    )
    .unwrap();
    let router = Router::from_profile(&profile, PathBuf::from("."));
    router
        .replace_temporary_rules(
            vec![TemporaryRuleEntry {
                id: 1,
                rule: "PROCESS-NAME,curl,DIRECT".into(),
            }],
            1,
            &profile,
        )
        .unwrap();
    assert!(router.observes_process());
    router.replace_temporary_rules(vec![], 1, &profile).unwrap();
    assert!(!router.observes_process());
}

#[test]
fn glob_matching_agrees_with_the_character_vector_reference() {
    fn reference(pattern: &str, text: &str, ascii_case_insensitive: bool) -> bool {
        let p: Vec<char> = pattern.chars().collect();
        let t: Vec<char> = text.chars().collect();
        let (mut i, mut j, mut star, mut match_i) = (0, 0, None, 0);
        while j < t.len() {
            let equal = i < p.len()
                && (p[i] == t[j] || (ascii_case_insensitive && p[i].eq_ignore_ascii_case(&t[j])));
            if i < p.len() && (p[i] == '?' || equal) {
                i += 1;
                j += 1;
            } else if i < p.len() && p[i] == '*' {
                star = Some(i);
                match_i = j;
                i += 1;
            } else if let Some(si) = star {
                i = si + 1;
                match_i += 1;
                j = match_i;
            } else {
                return false;
            }
        }
        while i < p.len() && p[i] == '*' {
            i += 1;
        }
        i == p.len()
    }

    let alphabet = ["a", "B", "é", "字", "*", "?"];
    let mut words = vec![String::new()];
    for _ in 0..3 {
        let longer: Vec<String> = words
            .iter()
            .filter(|word| word.chars().count() == words.last().unwrap().chars().count())
            .flat_map(|word| alphabet.iter().map(move |c| format!("{word}{c}")))
            .collect();
        words.extend(longer);
    }
    for pattern in &words {
        for text in &words {
            for ascii_case_insensitive in [false, true] {
                assert_eq!(
                    evaluate::glob_match_with_case(pattern, text, ascii_case_insensitive),
                    reference(pattern, text, ascii_case_insensitive),
                    "pattern {pattern:?} text {text:?} insensitive {ascii_case_insensitive}"
                );
            }
        }
    }
}

#[test]
fn logical_rules_report_only_sub_rules_of_the_matching_branch() {
    let profile = crate::profile::parse_str(
        "[Rule]\n\
         AND,((DOMAIN-SUFFIX,example.test),(NOT,((PROTOCOL,UDP))),(OR,((DOMAIN,miss.example.test),(DOMAIN-KEYWORD,hit)))),REJECT\n\
         OR,((DOMAIN,first.example.test),(AND,((DOMAIN,second.example.test),(PROTOCOL,TCP)))),DIRECT\n\
         NOT,((DOMAIN,other.example.test)),DIRECT\n\
         FINAL,DIRECT\n",
        &Default::default(),
    )
    .unwrap();
    let router = Router::from_profile(&profile, Default::default());
    let matched = |host: &str| {
        let detail = router.match_detail(
            &RequestMeta {
                host: host.into(),
                protocol: Some("TCP".into()),
                ..Default::default()
            },
            None,
        );
        (detail.rule_type, detail.matched_sub_rules)
    };
    assert_eq!(
        matched("hit.example.test"),
        (
            "AND".into(),
            vec![
                "DOMAIN-SUFFIX,example.test".to_owned(),
                "NOT,((PROTOCOL,UDP))".into(),
                "DOMAIN-KEYWORD,hit".into(),
            ]
        )
    );
    assert_eq!(
        matched("second.example.test"),
        (
            "OR".into(),
            vec![
                "DOMAIN,second.example.test".to_owned(),
                "PROTOCOL,TCP".into()
            ]
        )
    );
    assert_eq!(matched("plain.example.test"), ("NOT".into(), Vec::new()));
}
