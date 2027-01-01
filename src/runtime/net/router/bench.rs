use super::*;
use crate::profile::{ParseOptions, parse_str};
use std::net::Ipv6Addr;

#[test]
#[ignore = "release-only two-million-entry local-file measurement; select SPIKE_SET_BENCH_KIND"]
fn large_set_file_measurement() {
    use std::io::Write;
    use std::time::Instant;
    const COUNT: usize = 2_000_000;
    let kind = std::env::var("SPIKE_SET_BENCH_KIND").expect("DOMAIN-SET or RULE-SET");
    assert!(matches!(kind.as_str(), "DOMAIN-SET" | "RULE-SET"));
    let dir = std::env::temp_dir().join(format!("spike-large-set-{:x}", rand::random::<u64>()));
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("mock-list.txt");
    let mut output = std::io::BufWriter::new(std::fs::File::create(&path).unwrap());
    for index in 0..COUNT {
        let prefix = if kind == "RULE-SET" { "DOMAIN," } else { "" };
        writeln!(output, "{prefix}mock-{index:08}.example.test").unwrap();
    }
    output.flush().unwrap();
    drop(output);
    let source_bytes = std::fs::metadata(&path).unwrap().len();
    let profile = parse_str(
        &format!("[Rule]\n{kind},mock-list.txt,REJECT\nFINAL,DIRECT\n"),
        &ParseOptions::default(),
    )
    .unwrap();
    let started = Instant::now();
    let report = crate::profile::expand_profile_rules(
        &profile,
        &crate::profile::ExpandOptions {
            base_dir: dir.clone(),
            ..Default::default()
        },
    );
    let expand_ms = started.elapsed().as_millis();
    assert!(
        report
            .diagnostics
            .iter()
            .all(|diagnostic| diagnostic.severity != crate::profile::Severity::Error),
        "{:?}",
        report.diagnostics
    );
    assert_eq!(report.rules.len(), COUNT + 1);
    let text_bytes: usize = report
        .rules
        .iter()
        .map(|entry| {
            entry.rule.rtype.len()
                + entry.rule.value.as_ref().map_or(0, String::len)
                + entry.rule.policy.as_ref().map_or(0, String::len)
                + entry.rule.raw.len()
                + entry.origin.len()
                + entry
                    .file
                    .as_ref()
                    .map_or(0, |file| file.as_os_str().as_encoded_bytes().len())
        })
        .sum();
    let expanded_struct_bytes = COUNT * std::mem::size_of::<crate::profile::ExpandedRule>();
    let router = Router::from_expand_report(report, &profile);
    let load_ms = started.elapsed().as_millis();
    let mut latencies = Vec::new();
    for (host, expected) in [
        ("mock-01999999.example.test", "REJECT"),
        ("missing.example.test", "DIRECT"),
    ] {
        let meta = RequestMeta {
            host: host.into(),
            port: 443,
            ..Default::default()
        };
        let mut samples = Vec::new();
        for _ in 0..10_000 {
            let now = Instant::now();
            let policy = std::hint::black_box(&router).match_policy(std::hint::black_box(&meta));
            samples.push(now.elapsed().as_nanos());
            assert_eq!(policy, expected);
        }
        samples.sort_unstable();
        latencies.push(
            serde_json::json!({"host": host, "p50_ns": samples[4999], "p99_ns": samples[9899]}),
        );
    }
    #[cfg(unix)]
    let peak_rss_bytes = {
        let mut usage = std::mem::MaybeUninit::<libc::rusage>::zeroed();
        // SAFETY: the output pointer is writable and getrusage only reads process counters.
        assert_eq!(
            unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) },
            0
        );
        // SAFETY: the successful call initialized usage.
        let value = unsafe { usage.assume_init() }.ru_maxrss as u64;
        if cfg!(target_os = "macos") {
            value
        } else {
            value * 1024
        }
    };
    #[cfg(not(unix))]
    let peak_rss_bytes = 0u64;
    println!(
        "SET_BASELINE {}",
        serde_json::json!({"kind":kind, "entries":COUNT,
        "source_bytes":source_bytes, "expanded_text_bytes":text_bytes, "expanded_struct_bytes":expanded_struct_bytes,
        "expand_ms":expand_ms, "load_ms":load_ms, "peak_rss_bytes":peak_rss_bytes, "matching":latencies})
    );
    std::fs::remove_dir_all(dir).unwrap();
}

/// Matches a `*`/`?` glob as process-name and user-agent rules do.
pub fn glob_match(pattern: &str, text: &str, ascii_case_insensitive: bool) -> bool {
    evaluate::glob_match_with_case(pattern, text, ascii_case_insensitive)
}

#[derive(Debug, Clone, Copy)]
pub enum GatewayMatchCase {
    DomainLateHit,
    CidrLateHit,
    MissToFinal,
    DnsFailure,
}

pub struct GatewayTable {
    router: Router,
    domain_late_hit: String,
    cidr_late_hit: IpAddr,
    source_bytes: usize,
}

#[derive(Debug, Clone, Copy)]
pub struct GatewayTableStats {
    pub expanded_rules: usize,
    pub source_bytes: usize,
}

pub fn match_gateway_multi_address_miss(table: &GatewayTable, address_count: usize) -> usize {
    let addresses = (0..address_count)
        .map(|index| {
            IpAddr::V6(Ipv6Addr::new(
                0x2001,
                0x0db8,
                0xffff,
                0,
                0,
                0,
                0,
                u16::try_from(index).unwrap_or(u16::MAX),
            ))
        })
        .collect::<Vec<_>>();
    let meta = RequestMeta {
        host: "multi-address-miss.example.test".into(),
        ip: addresses.first().copied(),
        ..RequestMeta::default()
    };
    let detail = table.router.match_detail(&meta, None);
    let detail = table.router.retain_compatible_addresses(
        &meta,
        None,
        &normalize_host(&meta.host),
        0,
        detail,
        ResolvedAddresses::resolved(addresses),
    );
    detail
        .resolved_addresses
        .addresses()
        .map_or(0, <[IpAddr]>::len)
}

pub struct DomainTable {
    router: Router,
    late_hit: String,
}

pub fn domain_table(rule_count: usize) -> DomainTable {
    let mut config = String::from("[Rule]\n");
    for index in 0..rule_count {
        config.push_str(&format!("DOMAIN,host-{index}.example.test,PROXY\n"));
    }
    config.push_str("FINAL,DIRECT\n");
    let profile = parse_str(
        &config,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .expect("benchmark profile");
    DomainTable {
        router: Router::from_profile(&profile, PathBuf::from(".")),
        late_hit: format!("host-{}.example.test", rule_count.saturating_sub(1)),
    }
}

pub fn match_late(table: &DomainTable) -> String {
    table.router.match_policy(&RequestMeta {
        host: table.late_hit.clone(),
        port: 443,
        ..Default::default()
    })
}

pub fn match_miss(table: &DomainTable) -> String {
    table.router.match_policy(&RequestMeta {
        host: "missing.example.test".into(),
        port: 443,
        ..Default::default()
    })
}

/// Exercise the public routing and DNS entry points without upstream traffic.
pub struct WildcardTable {
    router: Router,
    dns: Arc<crate::runtime::dns::DnsResolver>,
    runtime: tokio::runtime::Runtime,
    rule_hit: RequestMeta,
    local: RequestMeta,
}

impl WildcardTable {
    pub fn new(count: usize) -> Self {
        use crate::runtime::dns::{DnsConfig, DnsResolver};
        use std::fmt::Write;

        let mut text = String::from("[Host]\n");
        for i in 0..count {
            let prefix = if i % 2 == 0 { "" } else { "*." };
            writeln!(text, "{prefix}local-{i}.example.test = 192.0.2.1").unwrap();
        }
        text.push_str("[Rule]\n");
        for i in 0..count {
            writeln!(text, "DOMAIN-WILDCARD,*.zone-{i}.example.test,REJECT").unwrap();
        }
        text.push_str("IP-CIDR,192.0.2.0/24,DIRECT\nFINAL,REJECT\n");
        let profile = parse_str(&text, &ParseOptions::default()).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let dns = DnsResolver::new(DnsConfig::from_general(
            &profile,
            &crate::runtime::general::GeneralSettings {
                read_etc_hosts: false,
                ..Default::default()
            },
        ));
        let request = |host| RequestMeta {
            host,
            port: 443,
            ..Default::default()
        };
        let table = Self {
            router: Router::from_profile(&profile, PathBuf::from(".")),
            dns,
            runtime,
            rule_hit: request(format!("app.zone-{}.example.test", count - 1)),
            local: request(format!("app.local-{}.example.test", count - 1)),
        };
        assert_eq!(table.router.rule_count(), count + 2);
        assert!(table.host_hit());
        assert!(!table.host_miss());
        assert_eq!(table.rule_hit(), Some(count - 1));
        assert_eq!(table.route_with_dns(), Some(count));
        table
    }

    pub fn host_hit(&self) -> bool {
        self.dns.must_real_ip(&self.local.host, self.local.port)
    }

    pub fn host_miss(&self) -> bool {
        self.dns
            .must_real_ip(&self.rule_hit.host, self.rule_hit.port)
    }

    pub fn rule_hit(&self) -> Option<usize> {
        self.router.match_detail(&self.rule_hit, None).rule_index
    }

    pub fn route_with_dns(&self) -> Option<usize> {
        let mut meta = self.local.clone();
        self.runtime
            .block_on(
                self.router
                    .match_detail_async(&mut meta, Some(&self.dns), None),
            )
            .rule_index
    }
}

pub fn gateway_table(rule_count: usize) -> GatewayTable {
    let mut config = String::from("[Ruleset Large]\n");
    let mut domain_late_hit = String::new();
    let mut cidr_late_hit = IpAddr::V6(Ipv6Addr::LOCALHOST);
    for index in 0..rule_count {
        match index % 4 {
            0 => {
                domain_late_hit = format!("host-{index}.example.test");
                config.push_str(&format!("DOMAIN,{domain_late_hit}\n"));
            }
            1 => {
                config.push_str(&format!("DOMAIN-SUFFIX,zone-{index}.example.test\n"));
            }
            2 => {
                let octet = index % 256;
                config.push_str(&format!("IP-CIDR,203.0.113.{octet}/32,no-resolve\n"));
            }
            _ => {
                let high = index >> 16;
                let low = index & 0xffff;
                cidr_late_hit = format!("2001:db8:{high:x}:{low:x}::1")
                    .parse()
                    .expect("synthetic benchmark IPv6 address");
                config.push_str(&format!("IP-CIDR6,{cidr_late_hit}/128,no-resolve\n"));
            }
        }
    }
    config.push_str("[Rule]\nDEST-PORT,8443,EARLY\nRULE-SET,Large,PROXY\nFINAL,DIRECT\n");
    let source_bytes = config.len();
    let profile = parse_str(
        &config,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .expect("gateway benchmark profile");
    GatewayTable {
        router: Router::from_profile(&profile, PathBuf::from(".")),
        domain_late_hit,
        cidr_late_hit,
        source_bytes,
    }
}

pub fn gateway_table_stats(table: &GatewayTable) -> GatewayTableStats {
    GatewayTableStats {
        expanded_rules: table.router.rule_count(),
        source_bytes: table.source_bytes,
    }
}

pub fn match_gateway(table: &GatewayTable, case: GatewayMatchCase) -> String {
    match case {
        GatewayMatchCase::DomainLateHit => table.router.match_policy(&RequestMeta {
            host: table.domain_late_hit.clone(),
            port: 443,
            ..Default::default()
        }),
        GatewayMatchCase::CidrLateHit => table.router.match_policy(&RequestMeta {
            host: table.cidr_late_hit.to_string(),
            port: 443,
            ip: Some(table.cidr_late_hit),
            ..Default::default()
        }),
        GatewayMatchCase::MissToFinal => table.router.match_policy(&RequestMeta {
            host: "2001:db8:ffff:ffff::1".into(),
            port: 443,
            ip: Some("2001:db8:ffff:ffff::1".parse().unwrap()),
            ..Default::default()
        }),
        GatewayMatchCase::DnsFailure => table.router.match_policy(&RequestMeta {
            host: table.domain_late_hit.clone(),
            port: 443,
            dns_failed: true,
            ..Default::default()
        }),
    }
}

pub struct KeywordTable {
    router: Router,
    late_hit: String,
}

pub fn keyword_table(keyword_count: usize) -> KeywordTable {
    let mut config = String::from("[Rule]\n");
    for index in 0..keyword_count {
        config.push_str(&format!("DOMAIN-KEYWORD,kw-token-{index:04},PROXY\n"));
    }
    config.push_str("FINAL,DIRECT\n");
    let profile = parse_str(
        &config,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .expect("keyword benchmark profile");
    KeywordTable {
        router: Router::from_profile(&profile, PathBuf::from(".")),
        late_hit: format!(
            "edge.cdn.kw-token-{:04}.assets.example.test",
            keyword_count.saturating_sub(1)
        ),
    }
}

pub fn match_keyword_late(table: &KeywordTable) -> String {
    table.router.match_policy(&RequestMeta {
        host: table.late_hit.clone(),
        port: 443,
        ..Default::default()
    })
}

pub fn match_keyword_miss(table: &KeywordTable) -> String {
    table.router.match_policy(&RequestMeta {
        host: "edge.cdn.unmatched-service.assets.example.test".into(),
        port: 443,
        ..Default::default()
    })
}
