//! Rule matching with DNS resolve and GEOIP.

use crate::profile::{
    collect_remote_ruleset_urls, expand_profile_rules, ExpandOptions, ExpandedRule, Profile,
};
use crate::runtime::dns::DnsResolver;
use crate::runtime::geoip::GeoDb;
use crate::runtime::remote_cache::{self, RemoteCacheOptions};
use anyhow::Result;
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tracing::info;

/// Compiled matcher over expanded rules.
#[derive(Debug, Clone)]
pub struct Router {
    rules: Vec<MatchRule>,
}

#[derive(Debug, Clone)]
enum MatchRule {
    Domain {
        host: String,
        policy: String,
    },
    DomainSuffix {
        suffix: String,
        policy: String,
    },
    DomainKeyword {
        keyword: String,
        policy: String,
    },
    IpCidr {
        net: IpNet,
        policy: String,
        no_resolve: bool,
    },
    GeoIp {
        /// Country code e.g. CN
        code: String,
        policy: String,
        no_resolve: bool,
    },
    Final {
        policy: String,
    },
    /// Unsupported types kept so FINAL still works; never match.
    Skip,
}

#[derive(Debug, Clone)]
struct IpNet {
    addr: IpAddr,
    prefix: u8,
}

impl IpNet {
    fn parse(s: &str) -> Option<Self> {
        let (ip, pref) = s.split_once('/')?;
        let addr: IpAddr = ip.parse().ok()?;
        let prefix: u8 = pref.parse().ok()?;
        Some(Self { addr, prefix })
    }

    fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                let mask = if self.prefix >= 32 {
                    u32::MAX
                } else if self.prefix == 0 {
                    0
                } else {
                    !((1u32 << (32 - self.prefix)) - 1)
                };
                (u32::from(a) & mask) == (u32::from(b) & mask)
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                let a = u128::from(a);
                let b = u128::from(b);
                let mask = if self.prefix >= 128 {
                    u128::MAX
                } else if self.prefix == 0 {
                    0
                } else {
                    !((1u128 << (128 - self.prefix)) - 1)
                };
                (a & mask) == (b & mask)
            }
            _ => false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RequestMeta {
    pub host: String,
    pub port: u16,
    pub ip: Option<IpAddr>,
}

/// Detailed match result for API / diagnostics.
#[derive(Debug, Clone, serde::Serialize)]
pub struct MatchDetail {
    pub policy: String,
    pub rule_index: Option<usize>,
    pub rule_type: String,
    pub rule_value: Option<String>,
    pub resolved_ip: Option<String>,
}

impl Router {
    pub fn from_profile(profile: &Profile, base_dir: PathBuf) -> Self {
        Self::from_expand_report(expand_profile_rules(
            profile,
            &ExpandOptions {
                base_dir,
                expand_local: true,
                max_depth: 16,
                remote_texts: HashMap::new(),
            },
        ))
    }

    pub async fn from_profile_async(
        profile: &Profile,
        base_dir: PathBuf,
        remote_opts: RemoteCacheOptions,
        update_interval: Duration,
    ) -> Result<(Self, usize)> {
        let urls = collect_remote_ruleset_urls(profile);
        let mut remote_texts = HashMap::new();
        let mut loaded = 0usize;
        for url in urls {
            match remote_cache::load_text(
                &url,
                &base_dir,
                "ruleset",
                update_interval,
                &remote_opts,
            )
            .await
            {
                Ok((text, path)) => {
                    info!(%url, path = %path.display(), "ruleset loaded");
                    remote_texts.insert(url, text);
                    loaded += 1;
                }
                Err(e) => {
                    tracing::error!(%url, error = %e, "ruleset load failed");
                }
            }
        }
        let report = expand_profile_rules(
            profile,
            &ExpandOptions {
                base_dir,
                expand_local: true,
                max_depth: 16,
                remote_texts,
            },
        );
        Ok((Self::from_expand_report(report), loaded))
    }

    fn from_expand_report(report: crate::profile::ExpandReport) -> Self {
        let mut rules = Vec::new();
        for ExpandedRule { rule, .. } in report.rules {
            let policy = rule.policy.clone().unwrap_or_else(|| "DIRECT".into());
            let rtype = rule.rtype.to_ascii_uppercase();
            let no_resolve = rule
                .flags
                .iter()
                .any(|f| f.eq_ignore_ascii_case("no-resolve"));
            let m = match rtype.as_str() {
                "DOMAIN" => MatchRule::Domain {
                    host: rule.value.unwrap_or_default().to_ascii_lowercase(),
                    policy,
                },
                "DOMAIN-SUFFIX" => MatchRule::DomainSuffix {
                    suffix: rule.value.unwrap_or_default().to_ascii_lowercase(),
                    policy,
                },
                "DOMAIN-KEYWORD" => MatchRule::DomainKeyword {
                    keyword: rule.value.unwrap_or_default().to_ascii_lowercase(),
                    policy,
                },
                "IP-CIDR" | "IP-CIDR6" => {
                    if let Some(net) = rule.value.as_deref().and_then(IpNet::parse) {
                        MatchRule::IpCidr {
                            net,
                            policy,
                            no_resolve,
                        }
                    } else {
                        MatchRule::Skip
                    }
                }
                "GEOIP" => MatchRule::GeoIp {
                    code: rule
                        .value
                        .unwrap_or_default()
                        .trim()
                        .to_ascii_uppercase(),
                    policy,
                    no_resolve,
                },
                "FINAL" => MatchRule::Final { policy },
                _ => MatchRule::Skip,
            };
            rules.push(m);
        }
        Self { rules }
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Sync match (no DNS). Prefer [`match_policy_async`] for IP/GEOIP accuracy.
    pub fn match_policy(&self, req: &RequestMeta) -> String {
        self.match_detail(req, None, None).policy
    }

    /// Async match: resolve domain when IP-CIDR/GEOIP needs an address.
    pub async fn match_policy_async(
        &self,
        host: &str,
        port: u16,
        dns: Option<&DnsResolver>,
        geoip: Option<&GeoDb>,
    ) -> String {
        self.match_detail_async(host, port, dns, geoip)
            .await
            .policy
    }

    pub async fn match_detail_async(
        &self,
        host: &str,
        port: u16,
        dns: Option<&DnsResolver>,
        geoip: Option<&GeoDb>,
    ) -> MatchDetail {
        let host_cmp = host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();

        let mut ip = host_cmp.parse::<IpAddr>().ok();
        let needs_resolve = self.rules.iter().any(|r| match r {
            MatchRule::IpCidr { no_resolve, .. } => !no_resolve && ip.is_none(),
            MatchRule::GeoIp { no_resolve, .. } => !no_resolve && ip.is_none(),
            _ => false,
        });
        if ip.is_none() && needs_resolve {
            if let Some(dns) = dns {
                ip = dns.resolve_one(&host_cmp).await;
            }
        }

        let req = RequestMeta {
            host: host_cmp,
            port,
            ip,
        };
        self.match_detail(&req, geoip, ip)
    }

    fn match_detail(
        &self,
        req: &RequestMeta,
        geoip: Option<&GeoDb>,
        resolved: Option<IpAddr>,
    ) -> MatchDetail {
        let host_cmp = req.host.to_ascii_lowercase();
        let host_cmp = host_cmp
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        let ip = req.ip.or(resolved).or_else(|| host_cmp.parse().ok());

        for (idx, rule) in self.rules.iter().enumerate() {
            match rule {
                MatchRule::Domain { host: h, policy } => {
                    if host_cmp == *h {
                        return detail(policy, idx, "DOMAIN", Some(h.clone()), ip);
                    }
                }
                MatchRule::DomainSuffix { suffix, policy } => {
                    if host_cmp == *suffix || host_cmp.ends_with(&format!(".{suffix}")) {
                        return detail(policy, idx, "DOMAIN-SUFFIX", Some(suffix.clone()), ip);
                    }
                }
                MatchRule::DomainKeyword { keyword, policy } => {
                    if host_cmp.contains(keyword) {
                        return detail(policy, idx, "DOMAIN-KEYWORD", Some(keyword.clone()), ip);
                    }
                }
                MatchRule::IpCidr {
                    net,
                    policy,
                    no_resolve,
                } => {
                    if let Some(ip) = ip {
                        if net.contains(ip) {
                            return detail(
                                policy,
                                idx,
                                "IP-CIDR",
                                Some(format!("{}/{}", net.addr, net.prefix)),
                                Some(ip),
                            );
                        }
                    } else if *no_resolve {
                        // skip
                    }
                }
                MatchRule::GeoIp {
                    code,
                    policy,
                    no_resolve,
                } => {
                    if let (Some(ip), Some(geo)) = (ip, geoip) {
                        if geo.matches_rule(ip, code) {
                            return detail(policy, idx, "GEOIP", Some(code.clone()), Some(ip));
                        }
                    } else if *no_resolve {
                        // skip without resolve
                    }
                }
                MatchRule::Final { policy } => {
                    return detail(policy, idx, "FINAL", None, ip);
                }
                MatchRule::Skip => {}
            }
        }
        MatchDetail {
            policy: "DIRECT".into(),
            rule_index: None,
            rule_type: "DEFAULT".into(),
            rule_value: None,
            resolved_ip: ip.map(|i| i.to_string()),
        }
    }
}

fn detail(
    policy: &str,
    idx: usize,
    rtype: &str,
    value: Option<String>,
    ip: Option<IpAddr>,
) -> MatchDetail {
    MatchDetail {
        policy: policy.to_string(),
        rule_index: Some(idx),
        rule_type: rtype.into(),
        rule_value: value,
        resolved_ip: ip.map(|i| i.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{parse_str, ParseOptions};

    #[test]
    fn domain_suffix_and_final() {
        let profile = parse_str(
            r#"
[Rule]
DOMAIN-SUFFIX,example.com,REJECT
DOMAIN,localhost,DIRECT
FINAL,DIRECT
"#,
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let r = Router::from_profile(&profile, PathBuf::from("."));
        assert_eq!(
            r.match_policy(&RequestMeta {
                host: "www.example.com".into(),
                port: 443,
                ip: None,
            }),
            "REJECT"
        );
    }

    #[test]
    fn ip_cidr() {
        let profile = parse_str(
            "[Rule]\nIP-CIDR,10.0.0.0/8,REJECT,no-resolve\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let r = Router::from_profile(&profile, PathBuf::from("."));
        assert_eq!(
            r.match_policy(&RequestMeta {
                host: "10.1.2.3".into(),
                port: 80,
                ip: Some("10.1.2.3".parse().unwrap()),
            }),
            "REJECT"
        );
    }

    #[test]
    fn geoip_rule_parses() {
        let profile = parse_str(
            "[Rule]\nGEOIP,CN,DIRECT\nFINAL,PROXY\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let r = Router::from_profile(&profile, PathBuf::from("."));
        // without mmdb, GEOIP won't match → FINAL
        assert_eq!(
            r.match_policy(&RequestMeta {
                host: "1.1.1.1".into(),
                port: 80,
                ip: Some("1.1.1.1".parse().unwrap()),
            }),
            "PROXY"
        );
    }
}
