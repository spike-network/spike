use super::*;

fn meta(host: &str, port: u16) -> RequestMeta {
    RequestMeta {
        host: host.into(),
        port,
        ..Default::default()
    }
}

#[test]
fn sub_rule_lists_fall_through_and_end_at_their_final() {
    let r = router(
        "[Ruleset Video]\n\
         DOMAIN-SUFFIX,video.example.test\n\
         [Sub Rule media]\n\
         RULE-SET,Video,VIDEO\n\
         SUB-RULE,(DEST-PORT,443),secure\n\
         DOMAIN,plain.example.test,PLAIN\n\
         [Sub Rule secure]\n\
         DOMAIN,api.example.test,SECURE\n\
         [Sub Rule closed]\n\
         DOMAIN,first.closed.test,CLOSED\n\
         FINAL,CLOSED-FINAL\n\
         [Rule]\n\
         SUB-RULE,(DOMAIN-SUFFIX,example.test),media\n\
         DOMAIN,plain.example.test,TOP-PLAIN\n\
         DOMAIN,api.example.test,TOP-API\n\
         SUB-RULE,(DOMAIN-SUFFIX,closed.test),closed\n\
         DOMAIN,x.closed.test,UNREACHED\n\
         FINAL,DIRECT\n",
    );
    for (host, port, policy) in [
        ("video.example.test", 80, "VIDEO"),
        ("plain.example.test", 80, "PLAIN"),
        // The nested condition matches but its list does not, which ends
        // the outer list too; matching continues after the SUB-RULE.
        ("plain.example.test", 443, "TOP-PLAIN"),
        ("api.example.test", 443, "SECURE"),
        ("api.example.test", 80, "TOP-API"),
        ("other.example.test", 80, "DIRECT"),
        ("first.closed.test", 80, "CLOSED"),
        ("x.closed.test", 80, "CLOSED-FINAL"),
        ("unrelated.example.invalid", 80, "DIRECT"),
    ] {
        assert_eq!(r.match_policy(&meta(host, port)), policy, "{host}:{port}");
    }
    let detail = r.match_detail(&meta("api.example.test", 443), None);
    assert_eq!(detail.rule_index, Some(1));
    assert_eq!(detail.rule_type, "DOMAIN");
    assert_eq!(detail.rule_value.as_deref(), Some("api.example.test"));
    let detail = r.match_detail(&meta("x.closed.test", 80), None);
    assert_eq!(detail.rule_type, "FINAL");
    assert_eq!(detail.rule_index, Some(6));
    // A FINAL inside a list leaves the profile's own FINAL in effect.
    assert!(r.compiled.all_matchable());
}

#[test]
fn sub_rule_logical_rules_report_their_matched_children() {
    let r = router(
        "[Sub Rule media]\n\
         AND,((DOMAIN-SUFFIX,example.test),(DEST-PORT,443)),BOTH\n\
         [Rule]\n\
         SUB-RULE,(OR,((DEST-PORT,443),(DEST-PORT,8443))),media\n\
         FINAL,DIRECT\n",
    );
    let detail = r.match_detail(&meta("api.example.test", 443), None);
    assert_eq!(detail.policy, "BOTH");
    assert_eq!(detail.rule_type, "AND");
    assert_eq!(
        detail.matched_sub_rules,
        ["DOMAIN-SUFFIX,example.test", "DEST-PORT,443"]
    );
}

#[tokio::test]
async fn sub_rule_guards_resolve_only_when_they_must() {
    let mut config = crate::runtime::dns::DnsConfig {
        read_etc_hosts: false,
        ..Default::default()
    };
    config.static_hosts.insert(
        "target.example.test".into(),
        vec!["203.0.113.9".parse().unwrap()],
    );
    let dns = DnsResolver::new(config);
    let target = meta("target.example.test", 443);
    let decide = |conf: &str| {
        let r = router(conf);
        let meta = target.clone();
        let dns = Arc::clone(&dns);
        async move { r.match_meta_async(meta, Some(dns.as_ref()), None).await }
    };

    // A failed condition decides the rule before its IP rule asks for DNS.
    let detail = decide(
        "[Sub Rule ip]\n\
         IP-CIDR,203.0.113.0/24,IP\n\
         [Rule]\n\
         SUB-RULE,(DOMAIN,other.example.test),ip\n\
         FINAL,DIRECT\n",
    )
    .await;
    assert_eq!(detail.policy, "DIRECT");
    assert!(detail.resolved_addresses.is_unresolved());

    let detail = decide(
        "[Sub Rule ip]\n\
         IP-CIDR,203.0.113.0/24,IP\n\
         [Rule]\n\
         SUB-RULE,(DOMAIN-SUFFIX,example.test),ip\n\
         FINAL,DIRECT\n",
    )
    .await;
    assert_eq!(detail.policy, "IP");
    assert_eq!(detail.resolved_ip.as_deref(), Some("203.0.113.9"));

    // A failed rule decides before its IP condition asks for DNS.
    let detail = decide(
        "[Sub Rule names]\n\
         DOMAIN,other.example.test,NAME\n\
         [Rule]\n\
         SUB-RULE,(IP-CIDR,203.0.113.0/24),names\n\
         FINAL,DIRECT\n",
    )
    .await;
    assert_eq!(detail.policy, "DIRECT");
    assert!(detail.resolved_addresses.is_unresolved());

    let detail = decide(
        "[Sub Rule names]\n\
         DOMAIN,target.example.test,NAME\n\
         [Rule]\n\
         SUB-RULE,(IP-CIDR,203.0.113.0/24),names\n\
         FINAL,DIRECT\n",
    )
    .await;
    assert_eq!(detail.policy, "NAME");
    assert_eq!(detail.resolved_ip.as_deref(), Some("203.0.113.9"));

    let detail = decide(
        "[Sub Rule names]\n\
         DOMAIN,target.example.test,NAME\n\
         [Rule]\n\
         SUB-RULE,(IP-CIDR,203.0.113.0/24,no-resolve),names\n\
         FINAL,DIRECT\n",
    )
    .await;
    assert_eq!(detail.policy, "DIRECT");
    assert!(detail.resolved_addresses.is_unresolved());
}

#[test]
fn sub_rule_conditions_count_toward_rule_dependencies() {
    let r = router(
        "[Sub Rule apps]\n\
         DOMAIN,example.test,APP\n\
         [Rule]\n\
         SUB-RULE,(PROCESS-NAME,MockApp),apps\n\
         FINAL,DIRECT\n",
    );
    assert!(r.observes_process());
    let plain = router("[Rule]\nDOMAIN,example.test,APP\nFINAL,DIRECT\n");
    assert!(!plain.observes_process());

    let profile = parse_str("[Rule]\nFINAL,DIRECT\n", &ParseOptions::default()).unwrap();
    let error = plain
        .replace_temporary_rules(
            vec![TemporaryRuleEntry {
                id: 1,
                rule: "SUB-RULE,(DOMAIN,example.test),apps".into(),
            }],
            1,
            &profile,
        )
        .unwrap_err();
    assert!(error.to_string().contains("temporary SUB-RULE"), "{error}");
}

#[test]
fn sub_rule_declarations_sum_hits_over_their_lists() {
    let r = router(
        "[Sub Rule media]\n\
         DOMAIN,a.example.test,A\n\
         DOMAIN,b.example.test,B\n\
         [Rule]\n\
         SUB-RULE,(DOMAIN-SUFFIX,example.test),media\n\
         FINAL,DIRECT\n",
    );
    for host in ["a.example.test", "b.example.test", "b.example.test"] {
        r.record_rule_use(&r.match_detail(&meta(host, 80), None));
    }
    let usage: Vec<_> = r
        .rule_declaration_usage()
        .map(|(declaration, hits)| {
            (
                declaration.rule().unwrap().rtype,
                declaration.rules.clone(),
                hits,
            )
        })
        .collect();
    assert_eq!(
        usage,
        [
            ("SUB-RULE".to_string(), 0..2, 3),
            ("FINAL".to_string(), 2..3, 0)
        ]
    );
}
