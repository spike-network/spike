//! Runtime policy table: leaf outbounds + proxy groups.

use crate::profile::{
    parse_group_body, parse_proxy_body, Entry, Profile,
};
use crate::runtime::outbound::Outbound;
use crate::runtime::ss::SsMethod;
use anyhow::{bail, Context, Result};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupKind {
    Select,
    UrlTest,
    Fallback,
    LoadBalance,
    /// subnet / ssid / smart / unknown -- MVP uses default or first member
    Other,
}

#[derive(Debug, Clone)]
pub struct GroupDef {
    pub name: String,
    pub kind: GroupKind,
    pub members: Vec<String>,
    pub interval: Duration,
    pub timeout: Duration,
    pub tolerance_ms: u64,
    pub evaluate_before_use: bool,
    pub persistent: bool,
    pub default_member: Option<String>,
    /// Optional per-group test URL (`url=` legacy).
    pub test_url: Option<String>,
}

/// Compiled policy universe for the data plane.
#[derive(Debug, Clone)]
pub struct PolicyTable {
    pub leaves: HashMap<String, Outbound>,
    pub groups: HashMap<String, GroupDef>,
    /// From `[General] proxy-test-url` / `internet-test-url`.
    pub proxy_test_url: String,
    pub test_timeout: Duration,
}

impl PolicyTable {
    pub fn from_profile(profile: &Profile) -> Result<Self> {
        let mut leaves: HashMap<String, Outbound> = HashMap::new();
        leaves.insert("DIRECT".into(), Outbound::Direct);
        leaves.insert("REJECT".into(), Outbound::Reject);
        leaves.insert("REJECT-DROP".into(), Outbound::Reject);
        leaves.insert("REJECT-TINYGIF".into(), Outbound::Reject);

        for section in profile.sections_named("Proxy") {
            for entry in &section.entries {
                if let Entry::Named { name, body, .. } = entry {
                    let ob = outbound_from_proxy_body(body)
                        .with_context(|| format!("proxy `{name}`"))?;
                    leaves.insert(name.clone(), ob);
                }
            }
        }

        // Expand include-all-proxies etc. when building groups
        let leaf_names: Vec<String> = leaves
            .keys()
            .filter(|k| {
                !k.eq_ignore_ascii_case("DIRECT") && !k.to_ascii_uppercase().starts_with("REJECT")
            })
            .cloned()
            .collect();

        let mut groups: HashMap<String, GroupDef> = HashMap::new();
        for section in profile.sections_named("Proxy Group") {
            for entry in &section.entries {
                if let Entry::Named { name, body, .. } = entry {
                    let g = parse_group_body(body).map_err(|e| anyhow::anyhow!(e))?;
                    let def = group_def_from_parsed(name, &g, &leaf_names, &groups)?;
                    groups.insert(name.clone(), def);
                }
            }
        }

        let (proxy_test_url, test_timeout) = general_test_settings(profile);

        Ok(Self {
            leaves,
            groups,
            proxy_test_url,
            test_timeout,
        })
    }

    pub fn has_policy(&self, name: &str) -> bool {
        self.find_leaf(name).is_some() || self.find_group(name).is_some()
    }

    pub fn find_leaf(&self, name: &str) -> Option<&Outbound> {
        self.leaves
            .get(name)
            .or_else(|| {
                self.leaves
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(name))
                    .map(|(_, v)| v)
            })
    }

    pub fn find_group(&self, name: &str) -> Option<&GroupDef> {
        self.groups.get(name).or_else(|| {
            self.groups
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v)
        })
    }

    /// All leaf policy names (for include-all-proxies expansion helpers).
    pub fn leaf_names(&self) -> impl Iterator<Item = &String> {
        self.leaves.keys()
    }
}

fn group_def_from_parsed(
    name: &str,
    g: &crate::profile::ParsedGroup,
    leaf_names: &[String],
    existing_groups: &HashMap<String, GroupDef>,
) -> Result<GroupDef> {
    let kind = match g.type_name.to_ascii_lowercase().as_str() {
        "select" => GroupKind::Select,
        "url-test" | "url" => GroupKind::UrlTest,
        "fallback" => GroupKind::Fallback,
        "load-balance" => GroupKind::LoadBalance,
        "smart" | "subnet" | "ssid" => GroupKind::Other,
        other => {
            tracing::warn!(group = %name, %other, "unknown group type; using Other");
            GroupKind::Other
        }
    };

    let mut members = g.members.clone();

    // include-all-proxies=true
    if param_true(&g.params, "include-all-proxies") {
        let filter = param(&g.params, "policy-regex-filter");
        for ln in leaf_names {
            if members.iter().any(|m| m.eq_ignore_ascii_case(ln)) {
                continue;
            }
            if let Some(re) = filter {
                if !simple_regex_match(re, ln) {
                    continue;
                }
            }
            members.push(ln.clone());
        }
    }

    // include-other-group="A,B"
    if let Some(raw) = param(&g.params, "include-other-group") {
        let raw = raw.trim().trim_matches('"');
        for gname in raw.split(',') {
            let gname = gname.trim().trim_matches('"').trim();
            if gname.is_empty() {
                continue;
            }
            if let Some(other) = existing_groups
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(gname))
                .map(|(_, v)| v)
            {
                if other.members.is_empty() {
                    // Nested group with remote policy-path only: keep group name
                    if !members.iter().any(|x| x.eq_ignore_ascii_case(gname)) {
                        members.push(other.name.clone());
                    }
                } else {
                    for m in &other.members {
                        if !members.iter().any(|x| x.eq_ignore_ascii_case(m)) {
                            members.push(m.clone());
                        }
                    }
                }
            } else {
                // forward reference: keep group name as member (nested dial)
                if !members.iter().any(|x| x.eq_ignore_ascii_case(gname)) {
                    members.push(gname.to_string());
                }
            }
        }
    }

    let interval = param(&g.params, "interval")
        .and_then(|s| s.parse::<u64>().ok())
        .map(Duration::from_secs)
        .unwrap_or(Duration::from_secs(600));
    let timeout = param(&g.params, "timeout")
        .and_then(|s| s.parse::<u64>().ok())
        .map(Duration::from_secs)
        .unwrap_or(Duration::from_secs(5));
    let tolerance_ms = param(&g.params, "tolerance")
        .and_then(|s| s.parse().ok())
        .unwrap_or(100);
    let evaluate_before_use = param_true(&g.params, "evaluate-before-use");
    let persistent = param_true(&g.params, "persistent");
    let default_member = param(&g.params, "default").map(|s| s.to_string());
    let test_url = param(&g.params, "url").map(|s| s.to_string());

    // policy-path / include-* may leave members empty until remote load — OK for MVP
    let has_external = param(&g.params, "policy-path").is_some()
        || param_true(&g.params, "include-all-proxies")
        || param(&g.params, "include-other-group").is_some();
    if members.is_empty() && default_member.is_none() && !has_external {
        bail!("proxy group `{name}` has no members");
    }

    Ok(GroupDef {
        name: name.to_string(),
        kind,
        members,
        interval,
        timeout,
        tolerance_ms,
        evaluate_before_use,
        persistent,
        default_member,
        test_url,
    })
}

fn general_test_settings(profile: &Profile) -> (String, Duration) {
    let mut proxy_test_url = "http://www.gstatic.com/generate_204".to_string();
    let mut test_timeout = Duration::from_secs(5);
    if let Some(section) = profile.first_section("General") {
        for entry in &section.entries {
            if let Entry::KeyValue { key, value, .. } = entry {
                if key.eq_ignore_ascii_case("proxy-test-url")
                    || key.eq_ignore_ascii_case("internet-test-url")
                {
                    if key.eq_ignore_ascii_case("proxy-test-url") || proxy_test_url.contains("gstatic")
                    {
                        proxy_test_url = value.trim().to_string();
                    }
                }
                if key.eq_ignore_ascii_case("test-timeout") {
                    if let Ok(s) = value.trim().parse::<u64>() {
                        test_timeout = Duration::from_secs(s);
                    }
                }
            }
        }
    }
    (proxy_test_url, test_timeout)
}

fn param<'a>(params: &'a BTreeMap<String, String>, key: &str) -> Option<&'a str> {
    params
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.as_str())
}

fn param_true(params: &BTreeMap<String, String>, key: &str) -> bool {
    param(params, key).is_some_and(|v| {
        matches!(
            v.to_ascii_lowercase().as_str(),
            "true" | "yes" | "on" | "1"
        )
    })
}

/// Extremely small subset: `^...` prefix / contains / full match without a regex crate.
fn simple_regex_match(pattern: &str, text: &str) -> bool {
    let p = pattern.trim();
    if p == ".*" || p == "*" {
        return true;
    }
    // treat as substring if no anchors
    if let Some(inner) = p.strip_prefix('^').and_then(|s| s.strip_suffix('$')) {
        return text.eq_ignore_ascii_case(inner);
    }
    if let Some(inner) = p.strip_prefix('^') {
        return text.to_ascii_lowercase().starts_with(&inner.to_ascii_lowercase());
    }
    if let Some(inner) = p.strip_suffix('$') {
        return text.to_ascii_lowercase().ends_with(&inner.to_ascii_lowercase());
    }
    text.to_ascii_lowercase()
        .contains(&p.to_ascii_lowercase())
}

pub fn outbound_from_proxy_body(body: &str) -> Result<Outbound> {
    let p = parse_proxy_body(body).map_err(|e| anyhow::anyhow!(e))?;
    let t = p.type_name.to_ascii_lowercase();
    match t.as_str() {
        "direct" => Ok(Outbound::Direct),
        "http" | "https" => Ok(Outbound::Http {
            server: p
                .server
                .ok_or_else(|| anyhow::anyhow!("missing server"))?,
            port: p.port.ok_or_else(|| anyhow::anyhow!("missing port"))?,
            username: p
                .params
                .get("username")
                .cloned()
                .or_else(|| p.positional.first().cloned()),
            password: p
                .params
                .get("password")
                .cloned()
                .or_else(|| p.positional.get(1).cloned()),
        }),
        "socks5" | "socks5-tls" => Ok(Outbound::Socks5 {
            server: p
                .server
                .ok_or_else(|| anyhow::anyhow!("missing server"))?,
            port: p.port.ok_or_else(|| anyhow::anyhow!("missing port"))?,
            username: p
                .params
                .get("username")
                .cloned()
                .or_else(|| p.positional.first().cloned()),
            password: p
                .params
                .get("password")
                .cloned()
                .or_else(|| p.positional.get(1).cloned()),
        }),
        "ss" => {
            let method = p
                .params
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("encrypt-method"))
                .map(|(_, v)| v.as_str())
                .ok_or_else(|| anyhow::anyhow!("ss missing encrypt-method"))?;
            let password = p
                .params
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("password"))
                .map(|(_, v)| v.clone())
                .ok_or_else(|| anyhow::anyhow!("ss missing password"))?;
            Ok(Outbound::Shadowsocks {
                server: p
                    .server
                    .ok_or_else(|| anyhow::anyhow!("missing server"))?,
                port: p.port.ok_or_else(|| anyhow::anyhow!("missing port"))?,
                method: SsMethod::parse(method)?,
                password,
            })
        }
        "trojan" => {
            let password = p
                .params
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("password"))
                .map(|(_, v)| v.clone())
                .ok_or_else(|| anyhow::anyhow!("trojan missing password"))?;
            let sni = p
                .params
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("sni"))
                .map(|(_, v)| v.clone());
            let skip_cert_verify = p
                .params
                .iter()
                .find(|(k, _)| {
                    k.eq_ignore_ascii_case("skip-cert-verify")
                        || k.eq_ignore_ascii_case("skip-server-cert-verify")
                })
                .map(|(_, v)| {
                    matches!(
                        v.to_ascii_lowercase().as_str(),
                        "true" | "1" | "yes" | "on"
                    )
                })
                .unwrap_or(false);
            Ok(Outbound::Trojan {
                server: p
                    .server
                    .ok_or_else(|| anyhow::anyhow!("missing server"))?,
                port: p.port.ok_or_else(|| anyhow::anyhow!("missing port"))?,
                password,
                sni,
                skip_cert_verify,
            })
        }
        other => bail!("runtime does not support proxy type `{other}` yet"),
    }
}

/// Dedup helper for tests.
#[allow(dead_code)]
pub fn unique_members(members: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for m in members {
        if seen.insert(m.to_ascii_lowercase()) {
            out.push(m.clone());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{parse_str, ParseOptions};

    #[test]
    fn compile_select_group() {
        let p = parse_str(
            r#"
[Proxy]
A = http, 1.1.1.1, 80
B = socks5, 1.1.1.1, 1080
[Proxy Group]
G = select, A, B
[Rule]
FINAL,G
"#,
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let table = PolicyTable::from_profile(&p).unwrap();
        let g = table.find_group("G").unwrap();
        assert_eq!(g.kind, GroupKind::Select);
        assert_eq!(g.members, vec!["A", "B"]);
    }

    #[test]
    fn include_all_proxies() {
        let p = parse_str(
            r#"
[Proxy]
HK = http, 1.1.1.1, 80
US = http, 1.1.1.1, 81
[Proxy Group]
Auto = url-test, include-all-proxies=true, interval=60, tolerance=50
[Rule]
FINAL,Auto
"#,
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let table = PolicyTable::from_profile(&p).unwrap();
        let g = table.find_group("Auto").unwrap();
        assert_eq!(g.kind, GroupKind::UrlTest);
        assert!(g.members.iter().any(|m| m == "HK"));
        assert!(g.members.iter().any(|m| m == "US"));
        assert_eq!(g.interval, Duration::from_secs(60));
        assert_eq!(g.tolerance_ms, 50);
    }
}
