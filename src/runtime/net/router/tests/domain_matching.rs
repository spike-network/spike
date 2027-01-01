use super::*;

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
fn domain_regex_matches_the_normalized_hostname_in_order() {
    let r = router(
        "[Ruleset Media]\n\
             DOMAIN-REGEX,^media[0-9]+\\.example\\.test$\n\
             [Rule]\n\
             DOMAIN,api.example.test,EXACT\n\
             DOMAIN-REGEX,'^(www|api)\\.example\\.test$',REGEX\n\
             DOMAIN-REGEX,ads,UNANCHORED\n\
             AND,((DOMAIN-REGEX,^cdn\\.),(DEST-PORT,443)),LOGICAL\n\
             NOT,((DOMAIN-REGEX,\\.test$)),NOT-TEST\n\
             RULE-SET,Media,SET\n\
             FINAL,DIRECT\n",
    );
    for (host, port, policy) in [
        ("api.example.test", 443, "EXACT"),
        ("WWW.Example.Test.", 443, "REGEX"),
        ("my-ads-host.example.test", 443, "UNANCHORED"),
        ("cdn.example.test", 443, "LOGICAL"),
        ("cdn.example.test", 80, "DIRECT"),
        ("media7.example.test", 80, "SET"),
        ("www.example.invalid", 443, "NOT-TEST"),
    ] {
        let meta = RequestMeta {
            host: host.into(),
            port,
            ..Default::default()
        };
        assert_eq!(r.match_policy(&meta), policy, "{host}:{port}");
    }
    let detail = r.match_detail(
        &RequestMeta {
            host: "www.example.test".into(),
            port: 443,
            ..Default::default()
        },
        None,
    );
    assert_eq!(detail.rule_index, Some(1));
    assert_eq!(detail.rule_type, "DOMAIN-REGEX");
    assert_eq!(
        detail.rule_value.as_deref(),
        Some(r"^(www|api)\.example\.test$")
    );
}

#[test]
fn domain_regex_supports_pre_matching_and_extended_matching() {
    let r = router(
        "[Rule]\n\
             DOMAIN-REGEX,^blocked-[a-z]+\\.example\\.test$,REJECT,pre-matching\n\
             DOMAIN-REGEX,^secure-,EXTENDED,extended-matching\n\
             DOMAIN-REGEX,^plain-,PLAIN\n\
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
        .expect("regex pre-matching rule should match");
    assert_eq!(detail.policy, "REJECT");
    assert_eq!(detail.rule_type, "DOMAIN-REGEX");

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
            port: 443,
            tls_sni: Some("plain-api.example.test".into()),
            ..Default::default()
        }),
        "DIRECT"
    );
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

fn reference_domain_candidates(meta: &RequestMeta, host: &str, extended: bool) -> Vec<String> {
    let mut candidates = vec![host.to_string()];
    if extended {
        for raw in [meta.tls_sni.as_deref(), meta.http_host.as_deref()]
            .into_iter()
            .flatten()
        {
            let normalized = normalize_host(raw);
            if !normalized.is_empty() && normalized.as_ref() != host {
                candidates.push(normalized.into_owned());
            }
        }
    }
    candidates
}

fn reference_cond_matches(
    cond: &compiled::MatchCond,
    meta: &RequestMeta,
    host: &str,
    ip: Option<IpAddr>,
) -> bool {
    match cond {
        compiled::MatchCond::Domain {
            host: expected,
            extended,
        } => reference_domain_candidates(meta, host, *extended)
            .iter()
            .any(|candidate| candidate == expected),
        compiled::MatchCond::DomainSuffix { suffix, extended } => {
            reference_domain_candidates(meta, host, *extended)
                .iter()
                .any(|candidate| domain_suffix_match(candidate, suffix))
        }
        compiled::MatchCond::DomainKeyword { keyword, extended } => {
            reference_domain_candidates(meta, host, *extended)
                .iter()
                .any(|candidate| candidate.contains(keyword))
        }
        compiled::MatchCond::IpCidr { net, .. } => ip.is_some_and(|addr| net.contains(addr)),
        compiled::MatchCond::DestPort { ports } => ports.contains(meta.port),
        compiled::MatchCond::And { children } => children
            .iter()
            .all(|child| reference_cond_matches(child, meta, host, ip)),
        compiled::MatchCond::Or { children } => children
            .iter()
            .any(|child| reference_cond_matches(child, meta, host, ip)),
        compiled::MatchCond::Not { child } => !reference_cond_matches(child, meta, host, ip),
        compiled::MatchCond::Never => false,
        other => panic!("unexpected condition in reference matcher: {other:?}"),
    }
}

fn reference_linear_match(router: &Router, meta: &RequestMeta) -> (Option<usize>, String, String) {
    let host = normalize_host(&meta.host);
    let ip = meta.ip.or_else(|| host.parse().ok());
    for (idx, compiled) in router.compiled.iter_rules() {
        if compiled.pre_matching {
            continue;
        }
        let matched = match &compiled.matcher {
            compiled::MatchRule::Domain {
                host: expected,
                extended,
                ..
            } => reference_domain_candidates(meta, &host, *extended)
                .iter()
                .any(|candidate| candidate == expected),
            compiled::MatchRule::DomainSuffix {
                suffix, extended, ..
            } => reference_domain_candidates(meta, &host, *extended)
                .iter()
                .any(|candidate| domain_suffix_match(candidate, suffix)),
            compiled::MatchRule::DomainKeyword {
                keyword, extended, ..
            } => reference_domain_candidates(meta, &host, *extended)
                .iter()
                .any(|candidate| candidate.contains(keyword)),
            compiled::MatchRule::DomainWildcard {
                pattern, extended, ..
            } => reference_domain_candidates(meta, &host, *extended)
                .iter()
                .any(|candidate| pattern.is_match(candidate)),
            compiled::MatchRule::IpCidr { net, .. } => ip.is_some_and(|addr| net.contains(addr)),
            compiled::MatchRule::DestPort { ports, .. } => ports.contains(meta.port),
            compiled::MatchRule::And { children, .. } => children
                .iter()
                .all(|child| reference_cond_matches(child, meta, &host, ip)),
            compiled::MatchRule::Or { children, .. } => children
                .iter()
                .any(|child| reference_cond_matches(child, meta, &host, ip)),
            compiled::MatchRule::Not { child, .. } => {
                !reference_cond_matches(child, meta, &host, ip)
            }
            compiled::MatchRule::Final {
                accepts_dns_failure,
                ..
            } => !meta.dns_failed || *accepts_dns_failure,
            compiled::MatchRule::Skip => false,
            other => panic!("unexpected rule in reference matcher: {other:?}"),
        };
        if matched {
            let policy = compiled::rule_policy(&compiled.matcher)
                .expect("matching rule has policy")
                .to_owned();
            let rule_type = compiled::rule_type_name(&compiled.matcher).to_owned();
            return (Some(idx), policy, rule_type);
        }
    }
    (None, "DIRECT".into(), "DEFAULT".into())
}

fn assert_matches_linear(router: &Router, meta: &RequestMeta) {
    let detail = router.match_detail(meta, None);
    let expected = reference_linear_match(router, meta);
    assert_eq!(
        (detail.rule_index, detail.policy, detail.rule_type),
        expected,
        "mismatch for meta={meta:?}"
    );
}

#[test]
fn wildcard_candidates_merge_with_other_rules_in_declaration_order() {
    let r = router(
        "[Rule]\n\
         DOMAIN-WILDCARD,*.early.example.test,REJECT,pre-matching\n\
         DOMAIN-WILDCARD,*.sni.example.test,SNI,extended-matching\n\
         DOMAIN-WILDCARD,app-?.zone.example.test,GLOB\n\
         DOMAIN,first.zone.example.test,EXACT\n\
         DOMAIN-KEYWORD,needle,KEYWORD\n\
         DOMAIN-WILDCARD,*.zone.example.test,CHILD\n\
         DOMAIN-SUFFIX,zone.example.test,APEX\n\
         DOMAIN-WILDCARD,*.nested.zone.example.test,LATER\n\
         DOMAIN-WILDCARD,PLAIN.example.test.,LITERAL\n\
         DOMAIN-WILDCARD,*.early.example.test,OTHER\n\
         FINAL,DIRECT\n",
    );
    assert_eq!(r.compiled.pre_matching_rules, [0]);
    assert_eq!(r.compiled.unindexed_rules(), [1, 2, 10]);
    for host in [
        "app-a.zone.example.test",
        "first.zone.example.test",
        "needle.zone.example.test",
        "zone.example.test",
        "x.nested.zone.example.test",
        "notzone.example.test",
        "zone.example.test.extra",
        ".zone.example.test",
        "a..zone.example.test",
        "x.early.example.test",
        "PLAIN.EXAMPLE.TEST.",
        "missing.example.test",
    ] {
        for sni in [None, Some("app.sni.example.test")] {
            assert_matches_linear(
                &r,
                &RequestMeta {
                    host: host.into(),
                    tls_sni: sni.map(str::to_owned),
                    port: 443,
                    ..Default::default()
                },
            );
        }
    }
}

#[tokio::test]
async fn wildcard_routing_keeps_dns_boundaries_and_address_filtering() {
    let profile = parse_str(
        "[Host]\n\
         *.early.example.test = 192.0.2.1\n\
         *.late.example.test = 192.0.2.2, 198.51.100.1\n\
         [Rule]\n\
         DOMAIN-WILDCARD,*.early.example.test,EARLY\n\
         IP-CIDR,192.0.2.0/24,SKIP,no-resolve\n\
         IP-CIDR,198.51.100.0/24,OTHER\n\
         DOMAIN-WILDCARD,*.late.example.test,LATE\n\
         FINAL,REJECT\n",
        &ParseOptions::default(),
    )
    .unwrap();
    let dns = DnsResolver::new(crate::runtime::dns::DnsConfig::from_profile(
        &profile, false, false, None,
    ));
    let router = Router::from_profile(&profile, PathBuf::from("."));
    let meta = |host: &str| RequestMeta {
        host: host.into(),
        port: 443,
        ..Default::default()
    };
    let early = router
        .match_meta_async(meta("a.early.example.test"), Some(&dns), None)
        .await;
    assert_eq!(early.policy, "EARLY");
    assert!(early.resolved_addresses.is_unresolved());
    let late = router
        .match_meta_async(meta("a.late.example.test"), Some(&dns), None)
        .await;
    assert_eq!(late.policy, "LATE");
    assert_eq!(late.rule_type, "DOMAIN-WILDCARD");
    assert_eq!(
        late.resolved_addresses.addresses(),
        Some(["192.0.2.2".parse().unwrap()].as_slice())
    );
}

#[test]
fn domain_keyword_index_preserves_declaration_order_for_overlapping_keywords() {
    let later_start_earlier_rule = router(
        "[Rule]\n\
         DOMAIN-KEYWORD,bar,PROXY_A\n\
         DOMAIN-KEYWORD,foobar,PROXY_B\n\
         FINAL,DIRECT\n",
    );
    assert_eq!(later_start_earlier_rule.compiled.unindexed_rules(), [2]);
    let foobar = RequestMeta {
        host: "foobar.example.test".into(),
        port: 443,
        ..Default::default()
    };
    let detail = later_start_earlier_rule.match_detail(&foobar, None);
    assert_eq!(detail.rule_index, Some(0));
    assert_eq!(detail.policy, "PROXY_A");
    assert_matches_linear(&later_start_earlier_rule, &foobar);

    let longer_earlier_rule = router(
        "[Rule]\n\
         DOMAIN-KEYWORD,foobar,PROXY_A\n\
         DOMAIN-KEYWORD,foo,PROXY_B\n\
         FINAL,DIRECT\n",
    );
    let detail = longer_earlier_rule.match_detail(&foobar, None);
    assert_eq!(detail.rule_index, Some(0));
    assert_eq!(detail.policy, "PROXY_A");
    assert_matches_linear(&longer_earlier_rule, &foobar);

    let complex = router(
        "[Rule]\n\
         DOMAIN-KEYWORD,zzz,P_ZZZ\n\
         DOMAIN-KEYWORD,bar,P_BAR\n\
         DOMAIN-KEYWORD,foobar,P_FOOBAR\n\
         DOMAIN-KEYWORD,foo,P_FOO\n\
         DOMAIN-KEYWORD,bc,P_BC\n\
         DOMAIN-KEYWORD,abc,P_ABC\n\
         DOMAIN-KEYWORD,ab,P_AB\n\
         DOMAIN-KEYWORD,a,P_A\n\
         FINAL,DIRECT\n",
    );
    assert_eq!(complex.compiled.unindexed_rules(), [8]);
    for host in [
        "foobar.example.test",
        "foo.example.test",
        "bar.example.test",
        "FOOBAR.EXAMPLE.TEST.",
        "xx-abc-yy.example.test",
        "xx-ab-yy.example.test",
        "xx-bc-yy.example.test",
        "xx-a-yy.example.test",
        "zzz-foobar.example.test",
        "unmatched.example.test",
    ] {
        assert_matches_linear(
            &complex,
            &RequestMeta {
                host: host.into(),
                port: 443,
                ..Default::default()
            },
        );
    }
}

#[test]
fn domain_keyword_index_deduplicates_keywords_keeping_lowest_index() {
    let r = router(
        "[Rule]\n\
         DEST-PORT,8443,PORT_EARLY\n\
         DOMAIN-KEYWORD,CDN,FIRST_CDN\n\
         DOMAIN-KEYWORD,media,MEDIA\n\
         DOMAIN-KEYWORD,cdn,SECOND_CDN\n\
         DOMAIN-KEYWORD,Cdn,THIRD_CDN\n\
         FINAL,DIRECT\n",
    );
    assert!(r.compiled.has_domain_keyword_index());
    assert_eq!(r.compiled.unindexed_rules(), [0, 5]);
    for host in [
        "edge.cdn.example.test",
        "EDGE.CDN.EXAMPLE.TEST",
        "media.cdn.example.test",
        "media.example.test",
        "other.example.test",
    ] {
        assert_matches_linear(
            &r,
            &RequestMeta {
                host: host.into(),
                port: 443,
                ..Default::default()
            },
        );
    }
}

#[test]
fn domain_keyword_index_handles_empty_keywords() {
    use crate::profile::{ExpandedRule, ParsedRule};

    let make_keyword = |keyword: &str, policy: &str| ExpandedRule {
        rule: ParsedRule {
            rtype: "DOMAIN-KEYWORD".into(),
            value: Some(keyword.into()),
            policy: Some(policy.into()),
            flags: Vec::new(),
            params: Vec::new(),
            raw: format!("DOMAIN-KEYWORD,{keyword},{policy}"),
        },
        origin: "test".into(),
        line: None,
        file: None,
        guard: None,
    };
    let make_final = |policy: &str| ExpandedRule {
        rule: ParsedRule {
            rtype: "FINAL".into(),
            value: None,
            policy: Some(policy.into()),
            flags: Vec::new(),
            params: Vec::new(),
            raw: format!("FINAL,{policy}"),
        },
        origin: "test".into(),
        line: None,
        file: None,
        guard: None,
    };

    // Only empty keyword rules (including duplicate empty keyword).
    let only_empty = Router::from_compiled(CompiledRules::from_expanded_rules(
        vec![
            make_keyword("", "EMPTY_FIRST"),
            make_keyword("", "EMPTY_SECOND"),
            make_final("DIRECT"),
        ],
        HashMap::new(),
    ));
    assert!(only_empty.compiled.has_domain_keyword_index());
    assert_eq!(only_empty.compiled.unindexed_rules(), [2]);
    for host in ["", "any.example.test"] {
        assert_matches_linear(
            &only_empty,
            &RequestMeta {
                host: host.into(),
                port: 443,
                ..Default::default()
            },
        );
    }

    // Non-empty keyword before empty keyword.
    let nonempty_before_empty = Router::from_compiled(CompiledRules::from_expanded_rules(
        vec![
            make_keyword("alpha", "ALPHA"),
            make_keyword("", "EMPTY_CATCH"),
            make_keyword("beta", "BETA"),
            make_final("DIRECT"),
        ],
        HashMap::new(),
    ));
    assert_eq!(nonempty_before_empty.compiled.unindexed_rules(), [3]);
    for host in [
        "",
        "alpha.example.test",
        "beta.example.test",
        "other.example.test",
    ] {
        assert_matches_linear(
            &nonempty_before_empty,
            &RequestMeta {
                host: host.into(),
                port: 443,
                ..Default::default()
            },
        );
    }

    // Empty keyword before non-empty keyword.
    let empty_before_nonempty = Router::from_compiled(CompiledRules::from_expanded_rules(
        vec![
            make_keyword("", "EMPTY_WIN"),
            make_keyword("alpha", "ALPHA"),
            make_final("DIRECT"),
        ],
        HashMap::new(),
    ));
    assert_eq!(empty_before_nonempty.compiled.unindexed_rules(), [2]);
    for host in ["", "alpha.example.test", "other.example.test"] {
        assert_matches_linear(
            &empty_before_nonempty,
            &RequestMeta {
                host: host.into(),
                port: 443,
                ..Default::default()
            },
        );
    }
}

#[test]
fn domain_keyword_index_matches_linear_scan_with_mixed_rules() {
    let r = router(
        "[Rule]\n\
         DOMAIN-KEYWORD,early-pre,PRE_KW,pre-matching\n\
         DOMAIN-KEYWORD,ext-only,EXT_KW,extended-matching\n\
         DOMAIN,exact.example.test,EXACT\n\
         DOMAIN-SUFFIX,suffix.example.test,SUFFIX\n\
         DOMAIN-KEYWORD,shared,KW_SHARED\n\
         IP-CIDR,203.0.113.0/24,CIDR_NO_RESOLVE,no-resolve\n\
         AND,((DOMAIN-KEYWORD,combo),(DEST-PORT,8443)),AND_COMBO\n\
         OR,((DOMAIN-KEYWORD,or-hit),(DEST-PORT,9443)),OR_HIT\n\
         IP-CIDR,198.51.100.0/24,CIDR_RESOLVE\n\
         DOMAIN-KEYWORD,late-kw,KW_LATE\n\
         AND,((DEST-PORT,7443),(NOT,((DOMAIN-KEYWORD,skip-not)))),NOT_GATE\n\
         NOT,((DOMAIN-KEYWORD,allow-final)),TOP_NOT\n\
         FINAL,FALLBACK\n",
    );

    assert!(r.compiled.has_domain_keyword_index());
    assert_eq!(r.compiled.pre_matching_rules, [0]);
    // Plain DOMAIN(2), DOMAIN-SUFFIX(3), DOMAIN-KEYWORD(4, 9), IP-CIDR(5, 8) are indexed;
    // pre-matching(0) is extracted separately.
    assert_eq!(r.compiled.unindexed_rules(), [1, 6, 7, 10, 11, 12]);

    // Pre-matching keyword matches in match_pre_matching, not in match_detail.
    let pre_meta = RequestMeta {
        host: "early-pre.allow-final.example.test".into(),
        port: 443,
        ..Default::default()
    };
    let pre = r
        .match_pre_matching(&pre_meta, None)
        .expect("pre-matching keyword must hit");
    assert_eq!(pre.policy, "PRE_KW");
    assert_eq!(pre.rule_index, Some(0));
    assert_matches_linear(&r, &pre_meta);

    let cases = [
        RequestMeta {
            host: "exact.example.test".into(),
            port: 443,
            ..Default::default()
        },
        RequestMeta {
            host: "shared.suffix.example.test".into(),
            port: 443,
            ..Default::default()
        },
        RequestMeta {
            host: "shared.example.test".into(),
            port: 443,
            ..Default::default()
        },
        RequestMeta {
            host: "plain.example.test".into(),
            port: 443,
            tls_sni: Some("EXT-ONLY.example.test".into()),
            ..Default::default()
        },
        RequestMeta {
            host: "shared.example.test".into(),
            port: 443,
            http_host: Some("ext-only.example.test".into()),
            ..Default::default()
        },
        RequestMeta {
            host: "late-kw.example.test".into(),
            port: 443,
            ip: Some("203.0.113.5".parse().unwrap()),
            ..Default::default()
        },
        RequestMeta {
            host: "combo.late-kw.example.test".into(),
            port: 8443,
            ..Default::default()
        },
        RequestMeta {
            host: "combo.late-kw.example.test".into(),
            port: 443,
            ..Default::default()
        },
        RequestMeta {
            host: "or-hit.late-kw.example.test".into(),
            port: 443,
            ..Default::default()
        },
        RequestMeta {
            host: "late-kw.example.test".into(),
            port: 9443,
            ..Default::default()
        },
        RequestMeta {
            host: "late-kw.example.test".into(),
            port: 443,
            ip: Some("198.51.100.9".parse().unwrap()),
            ..Default::default()
        },
        RequestMeta {
            host: "late-kw.example.test".into(),
            port: 7443,
            ..Default::default()
        },
        RequestMeta {
            host: "allow-final.example.test".into(),
            port: 7443,
            ..Default::default()
        },
        RequestMeta {
            host: "skip-not.allow-final.example.test".into(),
            port: 7443,
            ..Default::default()
        },
        RequestMeta {
            host: "unmatched.example.test".into(),
            port: 443,
            ..Default::default()
        },
    ];
    for meta in &cases {
        assert_matches_linear(&r, meta);
    }
}

#[tokio::test]
async fn domain_keyword_index_preserves_lazy_dns_order_and_address_compatibility() {
    let mut dns_cfg = crate::runtime::dns::DnsConfig {
        read_etc_hosts: false,
        ..Default::default()
    };
    dns_cfg.static_hosts.insert(
        "early-kw.example.test".into(),
        vec!["203.0.113.10".parse().unwrap()],
    );
    dns_cfg.static_hosts.insert(
        "late-kw-mixed.example.test".into(),
        vec![
            "198.51.100.10".parse().unwrap(),
            "203.0.113.10".parse().unwrap(),
        ],
    );
    dns_cfg.static_hosts.insert(
        "late-kw-cidr.example.test".into(),
        vec![
            "203.0.113.20".parse().unwrap(),
            "198.51.100.20".parse().unwrap(),
        ],
    );
    let dns = DnsResolver::new(dns_cfg);

    let r = router(
        "[Rule]\n\
         DOMAIN-KEYWORD,early-kw,EARLY_KW\n\
         IP-CIDR,203.0.113.0/24,CIDR_PROXY\n\
         DOMAIN-KEYWORD,late-kw,LATE_KW\n\
         FINAL,DIRECT\n",
    );

    // Keyword before resolving CIDR must short-circuit without DNS lookup.
    let early = r
        .match_meta_async(
            RequestMeta {
                host: "early-kw.example.test".into(),
                port: 443,
                ..Default::default()
            },
            Some(dns.as_ref()),
            None,
        )
        .await;
    assert_eq!(early.policy, "EARLY_KW");
    assert_eq!(early.rule_index, Some(0));
    assert!(early.resolved_addresses.is_unresolved());

    // Resolving CIDR before keyword: first IP misses CIDR -> LATE_KW wins,
    // and the second IP (which would hit CIDR_PROXY) is filtered out.
    let late_miss_cidr = r
        .match_meta_async(
            RequestMeta {
                host: "late-kw-mixed.example.test".into(),
                port: 443,
                ..Default::default()
            },
            Some(dns.as_ref()),
            None,
        )
        .await;
    assert_eq!(late_miss_cidr.policy, "LATE_KW");
    assert_eq!(late_miss_cidr.rule_index, Some(2));
    assert_eq!(
        late_miss_cidr.resolved_addresses.addresses(),
        Some(["198.51.100.10".parse().unwrap()].as_slice())
    );

    // Resolving CIDR before keyword: first IP hits CIDR -> CIDR_PROXY wins,
    // and the second IP (which would fall through to LATE_KW) is filtered out.
    let late_hit_cidr = r
        .match_meta_async(
            RequestMeta {
                host: "late-kw-cidr.example.test".into(),
                port: 443,
                ..Default::default()
            },
            Some(dns.as_ref()),
            None,
        )
        .await;
    assert_eq!(late_hit_cidr.policy, "CIDR_PROXY");
    assert_eq!(late_hit_cidr.rule_index, Some(1));
    assert_eq!(
        late_hit_cidr.resolved_addresses.addresses(),
        Some(["203.0.113.20".parse().unwrap()].as_slice())
    );
}

#[test]
fn domain_keyword_index_zero_200_and_1000_keyword_tables() {
    let no_plain_keywords = router(
        "[Rule]\n\
         DOMAIN,only.example.test,EXACT\n\
         DOMAIN-SUFFIX,zone.example.test,SUFFIX\n\
         DOMAIN-KEYWORD,ext,EXT,extended-matching\n\
         DOMAIN-KEYWORD,pre,PRE,pre-matching\n\
         FINAL,DIRECT\n",
    );
    assert!(!no_plain_keywords.compiled.has_domain_keyword_index());
    assert_eq!(no_plain_keywords.compiled.unindexed_rules(), [2, 4]);

    for count in [200usize, 1000] {
        let mut config = String::from("[Rule]\nDEST-PORT,8443,EARLY\n");
        for index in 0..count {
            config.push_str(&format!("DOMAIN-KEYWORD,kw-token-{index:04},KW-{index}\n"));
        }
        config.push_str("FINAL,FALLBACK\n");
        let r = router(&config);

        assert!(r.compiled.has_domain_keyword_index());
        assert_eq!(r.compiled.unindexed_rules(), [0, count + 1]);

        let probes = [
            RequestMeta {
                host: "edge.kw-token-0000.example.test".into(),
                port: 443,
                ..Default::default()
            },
            RequestMeta {
                host: format!("edge.kw-token-{:04}.example.test", count / 2),
                port: 443,
                ..Default::default()
            },
            RequestMeta {
                host: format!("EDGE.KW-TOKEN-{:04}.EXAMPLE.TEST", count - 1),
                port: 443,
                ..Default::default()
            },
            // Contains both a later and an earlier keyword; earlier index must win.
            RequestMeta {
                host: format!(
                    "kw-token-{:04}.kw-token-{:04}.example.test",
                    count - 1,
                    count / 3
                ),
                port: 443,
                ..Default::default()
            },
            // Unindexed earlier DEST-PORT wins over indexed keyword.
            RequestMeta {
                host: "edge.kw-token-0000.example.test".into(),
                port: 8443,
                ..Default::default()
            },
            RequestMeta {
                host: "unmatched.assets.example.test".into(),
                port: 443,
                ..Default::default()
            },
        ];
        for meta in &probes {
            assert_matches_linear(&r, meta);
        }
    }
}
