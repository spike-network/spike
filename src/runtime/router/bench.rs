use super::*;
use crate::profile::{ParseOptions, parse_str};
use std::net::Ipv6Addr;

/// Matches a `*`/`?` glob as process-name and user-agent rules do.
pub fn glob_match(pattern: &str, text: &str, ascii_case_insensitive: bool) -> bool {
    evaluate::glob_match_with_case(pattern, text, ascii_case_insensitive)
}

#[derive(Debug, Clone, Copy)]
pub enum GatewayMatchCase {
    DomainLateHit,
    CidrLateHit,
    MissToFinal,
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
    }
}
