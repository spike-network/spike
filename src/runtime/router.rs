//! Domain-oriented rule matching for the MVP data plane.

use crate::profile::{
    collect_remote_ruleset_urls, expand_profile_rules, ExpandOptions, ExpandedRule, Profile,
};
use crate::runtime::remote_cache::{self, RemoteCacheOptions};
use anyhow::Result;
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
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
        net: ipnet::IpNetPlaceholder,
        policy: String,
        no_resolve: bool,
    },
    Final {
        policy: String,
    },
    /// Unsupported types kept so FINAL still works; never match.
    Skip,
}

// Avoid extra dependency for MVP CIDR: simple IPv4 prefix check.
mod ipnet {
    use std::net::IpAddr;

    #[derive(Debug, Clone)]
    pub struct IpNetPlaceholder {
        pub addr: IpAddr,
        pub prefix: u8,
    }

    impl IpNetPlaceholder {
        pub fn parse(s: &str) -> Option<Self> {
            let (ip, pref) = s.split_once('/')?;
            let addr: IpAddr = ip.parse().ok()?;
            let prefix: u8 = pref.parse().ok()?;
            Some(Self { addr, prefix })
        }

        pub fn contains(&self, ip: IpAddr) -> bool {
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
}

#[derive(Debug, Clone)]
pub struct RequestMeta {
    pub host: String,
    /// Destination port (reserved for DEST-PORT rules later).
    #[allow(dead_code)]
    pub port: u16,
    pub ip: Option<IpAddr>,
}

impl Router {
    /// Expand local rules only (no network).
    #[allow(dead_code)]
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

    /// Expand local + remote RULE-SET / DOMAIN-SET (cached fetch).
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
                    if let Some(net) = rule
                        .value
                        .as_deref()
                        .and_then(ipnet::IpNetPlaceholder::parse)
                    {
                        MatchRule::IpCidr {
                            net,
                            policy,
                            no_resolve,
                        }
                    } else {
                        MatchRule::Skip
                    }
                }
                "FINAL" => MatchRule::Final { policy },
                // GEOIP / PROCESS / RULE-SET builtins etc. — skip in MVP matcher
                _ => MatchRule::Skip,
            };
            rules.push(m);
        }
        Self { rules }
    }

    /// First-match-wins policy name.
    pub fn match_policy(&self, req: &RequestMeta) -> String {
        let host = req.host.to_ascii_lowercase();
        // strip brackets from IPv6 literals
        let host_cmp = host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();

        for rule in &self.rules {
            match rule {
                MatchRule::Domain { host: h, policy } => {
                    if host_cmp == *h {
                        return policy.clone();
                    }
                }
                MatchRule::DomainSuffix { suffix, policy } => {
                    if host_cmp == *suffix
                        || host_cmp.ends_with(&format!(".{suffix}"))
                    {
                        return policy.clone();
                    }
                }
                MatchRule::DomainKeyword { keyword, policy } => {
                    if host_cmp.contains(keyword) {
                        return policy.clone();
                    }
                }
                MatchRule::IpCidr {
                    net,
                    policy,
                    no_resolve,
                } => {
                    let ip = req.ip.or_else(|| host_cmp.parse().ok());
                    if let Some(ip) = ip {
                        if net.contains(ip) {
                            return policy.clone();
                        }
                    } else if !*no_resolve {
                        // MVP: no DNS resolve for IP rules when host is a name
                    }
                }
                MatchRule::Final { policy } => return policy.clone(),
                MatchRule::Skip => {}
            }
        }
        "DIRECT".into()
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
        assert_eq!(
            r.match_policy(&RequestMeta {
                host: "localhost".into(),
                port: 80,
                ip: None,
            }),
            "DIRECT"
        );
        assert_eq!(
            r.match_policy(&RequestMeta {
                host: "other.test".into(),
                port: 80,
                ip: None,
            }),
            "DIRECT"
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
}
