//! Full rule matching for types recognized in `rule_schema`.
//!
//! Implements DOMAIN*, IP-CIDR(6), GEOIP, IP-ASN, USER-AGENT, URL-REGEX,
//! PROCESS-NAME/PATH, MAC-ADDRESS, SRC-IP, IN-PORT, DEST-PORT, PROTOCOL, SUBNET, SCRIPT,
//! AND/OR/NOT, FINAL (+ dns-failed), with DNS resolve and no-resolve.

use crate::profile::{
    ExpandOptions, ExpandedRule, Profile, Severity, collect_remote_rulesets, expand_profile_rules,
};
use crate::profile::{ParsedRule, parse_rule_line, split_rule_csv};
use crate::runtime::dns::DnsResolver;
use crate::runtime::domain_pattern::DomainWildcardPattern;
use crate::runtime::geoip::GeoDb;
use crate::runtime::network::NetworkExpression;
use crate::runtime::outbound::ResolvedAddresses;
use crate::runtime::provider::remote_cache::{self, RemoteCacheOptions};
use anyhow::{Result, bail};
use futures_util::stream::{self, StreamExt};
use regex::Regex;
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tracing::{debug, info};

const REMOTE_RULESET_LOAD_CONCURRENCY: usize = 8;

/// Compiled matcher over expanded rules.
#[derive(Debug, Clone)]
pub struct Router {
    rules: Vec<CompiledMatchRule>,
    /// Extracted `pre-matching` rules, kept in original declaration order.
    pre_matching_rules: Vec<usize>,
    /// Sorted indices of rules whose result can vary by destination address.
    address_dependent_rules: Vec<usize>,
    /// Named scripts from `[Script]` (name → body) for SCRIPT rules.
    scripts: HashMap<String, String>,
    /// Optional JavaScript runtime used by SCRIPT rules.
    script_runtime: Arc<std::sync::RwLock<Option<Arc<crate::runtime::script::ScriptRuntime>>>>,
    /// Plain (non-extended) DOMAIN rules by host → lowest rule index.
    domain_exact: HashMap<String, usize>,
    /// Plain (non-extended) DOMAIN-SUFFIX rules in a reversed-label trie.
    domain_suffix: DomainSuffixTrie,
    /// Plain IP-CIDR/IP-CIDR6 rules indexed by family, prefix, and network.
    cidr: IpCidrIndex,
    /// First indexed CIDR rule which may initiate lazy DNS resolution.
    first_resolving_cidr_rule: Option<usize>,
    /// Sorted indices of rules that cannot be decided by the domain/CIDR
    /// indexes. Matching merges these with the lowest indexed hit, preserving
    /// first-rule ordering without scanning irrelevant exact matchers.
    unindexed_rules: Vec<usize>,
    /// Process-local routing mode. This is deliberately outside the profile
    /// AST and copied into replacement snapshots during a hot reload.
    outbound: Arc<RwLock<OutboundState>>,
    dynamic_routes: Arc<RwLock<BTreeMap<String, OwnedDynamicPolicyRoutes>>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct DynamicPolicyRoutes {
    pub domain_suffixes: Vec<String>,
    pub addresses: Vec<IpAddr>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct OwnedDynamicPolicyRoutes {
    owner: u64,
    routes: DynamicPolicyRoutes,
}

/// Process-wide rule evaluation mode controlled through the runtime API.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutboundMode {
    Direct,
    Global,
    Rule,
}

impl OutboundMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Global => "global",
            Self::Rule => "rule",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct OutboundState {
    mode: OutboundMode,
    global_policy: Option<String>,
}

impl Default for OutboundState {
    fn default() -> Self {
        Self {
            mode: OutboundMode::Rule,
            global_policy: None,
        }
    }
}

/// Reversed-label trie mapping hosts to the lowest-index matching
/// DOMAIN-SUFFIX rule. Splitting on dots gives the label-boundary semantics
/// of `domain_suffix_match` for free.
#[derive(Debug, Clone, Default)]
struct DomainSuffixTrie {
    children: HashMap<String, DomainSuffixTrie>,
    rule: Option<usize>,
}

impl DomainSuffixTrie {
    fn insert(&mut self, suffix: &str, idx: usize) {
        let mut node = self;
        for label in suffix.rsplit('.') {
            // Keep empty labels: the literal suffix match evaluates them too
            // (".example.com", "a..b"), so the index must not normalize.
            node = node.children.entry(label.to_string()).or_default();
        }
        node.rule = Some(node.rule.map_or(idx, |existing| existing.min(idx)));
    }

    /// Lowest rule index among all suffixes of `host`, if any match.
    fn lowest_match(&self, host: &str) -> Option<usize> {
        let mut node = self;
        let mut best: Option<usize> = None;
        for label in host.rsplit('.') {
            let Some(next) = node.children.get(label) else {
                break;
            };
            node = next;
            if let Some(idx) = node.rule {
                best = Some(best.map_or(idx, |existing| existing.min(idx)));
            }
        }
        best
    }
}

/// Prefix-indexed CIDR rules. Each network retains declaration indices so an
/// async match can resume at the exact rule which first triggered resolution;
/// an earlier `no-resolve` rule must not become retroactively eligible.
#[derive(Debug, Clone, Default)]
struct IpCidrIndex {
    ipv4: Vec<HashMap<u32, Vec<usize>>>,
    ipv6: Vec<HashMap<u128, Vec<usize>>>,
}

impl IpCidrIndex {
    fn insert(&mut self, net: &IpNet, idx: usize) {
        match net.addr {
            IpAddr::V4(address) => {
                if self.ipv4.is_empty() {
                    self.ipv4.resize_with(33, HashMap::new);
                }
                self.ipv4[usize::from(net.prefix)]
                    .entry(mask_ipv4(address, net.prefix))
                    .or_default()
                    .push(idx);
            }
            IpAddr::V6(address) => {
                if self.ipv6.is_empty() {
                    self.ipv6.resize_with(129, HashMap::new);
                }
                self.ipv6[usize::from(net.prefix)]
                    .entry(mask_ipv6(address, net.prefix))
                    .or_default()
                    .push(idx);
            }
        }
    }

    fn lowest_match_at_or_after(&self, ip: IpAddr, start_idx: usize) -> Option<usize> {
        let mut best = None;
        match ip {
            IpAddr::V4(address) => {
                for (prefix, networks) in self.ipv4.iter().enumerate() {
                    let key = mask_ipv4(address, prefix as u8);
                    if let Some(indices) = networks.get(&key)
                        && let Some(&idx) =
                            indices.get(indices.partition_point(|idx| *idx < start_idx))
                    {
                        best = Some(best.map_or(idx, |current: usize| current.min(idx)));
                    }
                }
            }
            IpAddr::V6(address) => {
                for (prefix, networks) in self.ipv6.iter().enumerate() {
                    let key = mask_ipv6(address, prefix as u8);
                    if let Some(indices) = networks.get(&key)
                        && let Some(&idx) =
                            indices.get(indices.partition_point(|idx| *idx < start_idx))
                    {
                        best = Some(best.map_or(idx, |current: usize| current.min(idx)));
                    }
                }
            }
        }
        best
    }
}

fn mask_ipv4(address: Ipv4Addr, prefix: u8) -> u32 {
    let mask = match prefix {
        0 => 0,
        32.. => u32::MAX,
        _ => u32::MAX << (32 - prefix),
    };
    u32::from(address) & mask
}

fn mask_ipv6(address: Ipv6Addr, prefix: u8) -> u128 {
    let mask = match prefix {
        0 => 0,
        128.. => u128::MAX,
        _ => u128::MAX << (128 - prefix),
    };
    u128::from(address) & mask
}

/// Per-request context for matching.
#[derive(Debug, Clone, Default)]
pub struct RequestMeta {
    pub host: String,
    pub port: u16,
    pub ip: Option<IpAddr>,
    pub src_ip: Option<IpAddr>,
    pub src_port: Option<u16>,
    pub in_port: Option<u16>,
    /// Uppercase protocol tag: TCP, UDP, HTTP, HTTPS, QUIC, …
    pub protocol: Option<String>,
    pub user_agent: Option<String>,
    /// Full URL for absolute-form HTTP (URL-REGEX).
    pub url: Option<String>,
    /// TLS SNI observed by an inbound that can inspect the ClientHello.
    pub tls_sni: Option<String>,
    /// HTTP Host header or HTTP/2+ `:authority`, without its port.
    pub http_host: Option<String>,
    pub process_name: Option<String>,
    pub process_path: Option<String>,
    /// Linux cgroup path for locally captured transparent traffic.
    pub process_cgroup: Option<String>,
    /// Canonical uppercase colon-separated MAC for a same-L2 gateway client.
    pub source_mac: Option<String>,
    /// Stable gateway device name resolved from the effective MAC registry.
    pub source_device: Option<String>,
    /// True when DNS lookup was attempted and failed.
    pub dns_failed: bool,
    /// Optional Wi-Fi SSID (SUBNET,SSID:…); may come from env SPIKE_SSID.
    pub network_ssid: Option<String>,
    /// Optional per-request network snapshot. Normal inbounds use the cached
    /// host snapshot; tests and future gateway metadata sources can override it.
    pub(crate) network: Option<crate::runtime::network::NetworkSnapshot>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct MatchDetail {
    pub policy: String,
    pub rule_index: Option<usize>,
    pub rule_type: String,
    pub rule_value: Option<String>,
    pub resolved_ip: Option<String>,
    /// Full authoritative result used internally by DIRECT dialing. The
    /// public control schema retains `resolved_ip` for compatibility.
    #[serde(skip)]
    pub(crate) resolved_addresses: ResolvedAddresses,
}

#[derive(Debug, Clone)]
struct CompiledMatchRule {
    matcher: MatchRule,
    value: Option<String>,
    pre_matching: bool,
}

// --- compiled rules ---

#[derive(Debug, Clone)]
enum MatchRule {
    Domain {
        host: String,
        policy: String,
        extended: bool,
    },
    DomainSuffix {
        suffix: String,
        policy: String,
        extended: bool,
    },
    DomainKeyword {
        keyword: String,
        policy: String,
        extended: bool,
    },
    DomainWildcard {
        pattern: DomainWildcardPattern,
        policy: String,
        extended: bool,
    },
    IpCidr {
        net: IpNet,
        policy: String,
        no_resolve: bool,
    },
    GeoIp {
        code: String,
        policy: String,
        no_resolve: bool,
    },
    IpAsn {
        asn: u32,
        policy: String,
        no_resolve: bool,
    },
    UserAgent {
        pattern: String,
        policy: String,
    },
    UrlRegex {
        re: Regex,
        policy: String,
        extended: bool,
    },
    ProcessName {
        pattern: String,
        policy: String,
    },
    ProcessPath {
        pattern: String,
        policy: String,
    },
    ProcessCgroup {
        pattern: String,
        policy: String,
    },
    MacAddress {
        address: String,
        policy: String,
    },
    DeviceName {
        pattern: String,
        policy: String,
    },
    SrcIp {
        net: IpNet,
        policy: String,
    },
    SrcPort {
        ports: PortSet,
        policy: String,
    },
    InPort {
        ports: PortSet,
        policy: String,
    },
    DestPort {
        ports: PortSet,
        policy: String,
    },
    Protocol {
        proto: String,
        policy: String,
    },
    HostnameType {
        kind: HostnameType,
        policy: String,
    },
    CellularRadio {
        radio: String,
        policy: String,
    },
    CellularCarrier {
        carrier: String,
        policy: String,
    },
    Subnet {
        expr: Option<NetworkExpression>,
        policy: String,
    },
    Script {
        name: String,
        policy: String,
        requires_resolve: bool,
    },
    And {
        children: Vec<MatchCond>,
        policy: String,
    },
    Or {
        children: Vec<MatchCond>,
        policy: String,
    },
    Not {
        child: Box<MatchCond>,
        policy: String,
    },
    Final {
        policy: String,
        accepts_dns_failure: bool,
    },
    Skip,
}

/// Condition without policy (logical sub-rules).
#[derive(Debug, Clone)]
enum MatchCond {
    Domain {
        host: String,
        extended: bool,
    },
    DomainSuffix {
        suffix: String,
        extended: bool,
    },
    DomainKeyword {
        keyword: String,
        extended: bool,
    },
    DomainWildcard {
        pattern: DomainWildcardPattern,
        extended: bool,
    },
    IpCidr {
        net: IpNet,
        no_resolve: bool,
    },
    GeoIp {
        code: String,
        no_resolve: bool,
    },
    IpAsn {
        asn: u32,
        no_resolve: bool,
    },
    UserAgent {
        pattern: String,
    },
    UrlRegex {
        re: Regex,
        extended: bool,
    },
    ProcessName {
        pattern: String,
    },
    ProcessPath {
        pattern: String,
    },
    ProcessCgroup {
        pattern: String,
    },
    MacAddress {
        address: String,
    },
    DeviceName {
        pattern: String,
    },
    SrcIp {
        net: IpNet,
    },
    SrcPort {
        ports: PortSet,
    },
    InPort {
        ports: PortSet,
    },
    DestPort {
        ports: PortSet,
    },
    Protocol {
        proto: String,
    },
    HostnameType {
        kind: HostnameType,
    },
    CellularRadio {
        radio: String,
    },
    CellularCarrier {
        carrier: String,
    },
    Subnet {
        expr: Option<NetworkExpression>,
    },
    Script {
        name: String,
        requires_resolve: bool,
    },
    And {
        children: Vec<MatchCond>,
    },
    Or {
        children: Vec<MatchCond>,
    },
    Not {
        child: Box<MatchCond>,
    },
    /// Always false (parse failure)
    Never,
}

#[derive(Debug, Clone)]
struct IpNet {
    addr: IpAddr,
    prefix: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MatchState {
    Matched,
    NotMatched,
    NeedsResolve,
}

impl MatchState {
    const fn from_bool(matched: bool) -> Self {
        if matched {
            Self::Matched
        } else {
            Self::NotMatched
        }
    }
}

impl IpNet {
    fn parse(s: &str) -> Option<Self> {
        if let Some((ip, pref)) = s.split_once('/') {
            let addr: IpAddr = ip.parse().ok()?;
            let prefix: u8 = pref.parse().ok()?;
            let max = if addr.is_ipv4() { 32 } else { 128 };
            if prefix > max {
                return None;
            }
            Some(Self { addr, prefix })
        } else {
            let addr: IpAddr = s.parse().ok()?;
            let prefix = if addr.is_ipv4() { 32 } else { 128 };
            Some(Self { addr, prefix })
        }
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
struct PortSet {
    /// Inclusive ranges
    ranges: Vec<(u16, u16)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HostnameType {
    Ipv4,
    Ipv6,
    Domain,
    Simple,
}

impl HostnameType {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "IPv4" => Some(Self::Ipv4),
            "IPv6" => Some(Self::Ipv6),
            "DOMAIN" => Some(Self::Domain),
            "SIMPLE" => Some(Self::Simple),
            _ => None,
        }
    }

    fn matches(self, host: &str) -> bool {
        match (self, host.parse::<IpAddr>()) {
            (Self::Ipv4, Ok(IpAddr::V4(_))) => true,
            (Self::Ipv6, Ok(IpAddr::V6(_))) => true,
            (Self::Domain, Err(_)) => host.contains('.'),
            (Self::Simple, Err(_)) => !host.contains('.'),
            _ => false,
        }
    }
}

impl PortSet {
    fn parse(s: &str) -> Option<Self> {
        let value = s.trim();
        for operator in [">=", "<=", ">", "<"] {
            if let Some(bound) = value.strip_prefix(operator) {
                let bound = bound.trim().parse::<u16>().ok()?;
                let range = match operator {
                    ">=" => (bound, u16::MAX),
                    "<=" => (0, bound),
                    ">" => (bound.checked_add(1)?, u16::MAX),
                    "<" => (0, bound.checked_sub(1)?),
                    _ => unreachable!("known port operator"),
                };
                return Some(Self {
                    ranges: vec![range],
                });
            }
        }
        let mut ranges = Vec::new();
        for part in s.split([',', '/', ' ']) {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            if let Some((a, b)) = part.split_once('-').or_else(|| part.split_once(':')) {
                let lo: u16 = a.trim().parse().ok()?;
                let hi: u16 = b.trim().parse().ok()?;
                ranges.push((lo.min(hi), lo.max(hi)));
            } else {
                let p: u16 = part.parse().ok()?;
                ranges.push((p, p));
            }
        }
        if ranges.is_empty() {
            None
        } else {
            Some(Self { ranges })
        }
    }

    fn contains(&self, port: u16) -> bool {
        self.ranges
            .iter()
            .any(|(lo, hi)| port >= *lo && port <= *hi)
    }
}

// --- compile ---

fn has_flag(flags: &[String], name: &str) -> bool {
    flags.iter().any(|f| f.eq_ignore_ascii_case(name))
}

fn compile_rule(rule: &ParsedRule) -> MatchRule {
    compile_rule_with_modifiers(rule, InheritedModifiers::default())
}

#[derive(Debug, Clone, Copy, Default)]
struct InheritedModifiers {
    no_resolve: bool,
    extended: bool,
}

fn compile_rule_with_modifiers(rule: &ParsedRule, inherited: InheritedModifiers) -> MatchRule {
    let policy = rule.policy.clone().unwrap_or_else(|| "DIRECT".into());
    let value = rule.value.as_deref().unwrap_or("").trim();
    let no_resolve = inherited.no_resolve || has_flag(&rule.flags, "no-resolve");
    let extended = inherited.extended || has_flag(&rule.flags, "extended-matching");
    let child_modifiers = InheritedModifiers {
        no_resolve,
        extended,
    };
    let rtype = rule.rtype.to_ascii_uppercase();

    match rtype.as_str() {
        "DOMAIN" => MatchRule::Domain {
            host: value.to_ascii_lowercase(),
            policy,
            extended,
        },
        "DOMAIN-SUFFIX" => MatchRule::DomainSuffix {
            suffix: value.to_ascii_lowercase(),
            policy,
            extended,
        },
        "DOMAIN-KEYWORD" => MatchRule::DomainKeyword {
            keyword: value.to_ascii_lowercase(),
            policy,
            extended,
        },
        "DOMAIN-WILDCARD" => MatchRule::DomainWildcard {
            pattern: DomainWildcardPattern::new(value.trim_end_matches('.')),
            policy,
            extended,
        },
        "IP-CIDR" | "IP-CIDR6" => {
            if let Some(net) = IpNet::parse(value) {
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
            code: value.to_ascii_uppercase(),
            policy,
            no_resolve,
        },
        "IP-ASN" => {
            let asn = value
                .trim_start_matches("AS")
                .trim_start_matches("as")
                .parse()
                .unwrap_or(0);
            if asn == 0 {
                MatchRule::Skip
            } else {
                MatchRule::IpAsn {
                    asn,
                    policy,
                    no_resolve,
                }
            }
        }
        "USER-AGENT" => MatchRule::UserAgent {
            pattern: value.to_string(),
            policy,
        },
        "URL-REGEX" => match Regex::new(value) {
            Ok(re) => MatchRule::UrlRegex {
                re,
                policy,
                extended,
            },
            Err(e) => {
                debug!(error = %e, pattern = %value, "bad URL-REGEX");
                MatchRule::Skip
            }
        },
        "PROCESS-NAME" => MatchRule::ProcessName {
            pattern: value.to_string(),
            policy,
        },
        "PROCESS-PATH" => MatchRule::ProcessPath {
            pattern: value.to_string(),
            policy,
        },
        "PROCESS-CGROUP" => MatchRule::ProcessCgroup {
            pattern: value.to_string(),
            policy,
        },
        "MAC-ADDRESS" => {
            crate::profile::normalize_mac_address(value).map_or(MatchRule::Skip, |address| {
                MatchRule::MacAddress { address, policy }
            })
        }
        "DEVICE-NAME" => MatchRule::DeviceName {
            pattern: value.to_string(),
            policy,
        },
        "SRC-IP" => {
            if let Some(net) = IpNet::parse(value) {
                MatchRule::SrcIp { net, policy }
            } else {
                MatchRule::Skip
            }
        }
        "SRC-PORT" => {
            if let Some(ports) = PortSet::parse(value) {
                MatchRule::SrcPort { ports, policy }
            } else {
                MatchRule::Skip
            }
        }
        "IN-PORT" => {
            if let Some(ports) = PortSet::parse(value) {
                MatchRule::InPort { ports, policy }
            } else {
                MatchRule::Skip
            }
        }
        "DEST-PORT" => {
            if let Some(ports) = PortSet::parse(value) {
                MatchRule::DestPort { ports, policy }
            } else {
                MatchRule::Skip
            }
        }
        "PROTOCOL" => MatchRule::Protocol {
            proto: value.to_ascii_uppercase(),
            policy,
        },
        "HOSTNAME-TYPE" => HostnameType::parse(value).map_or(MatchRule::Skip, |kind| {
            MatchRule::HostnameType { kind, policy }
        }),
        "CELLULAR-RADIO" => MatchRule::CellularRadio {
            radio: value.to_string(),
            policy,
        },
        "CELLULAR-CARRIER" => MatchRule::CellularCarrier {
            carrier: value.to_string(),
            policy,
        },
        "SUBNET" => MatchRule::Subnet {
            expr: NetworkExpression::parse(value).ok(),
            policy,
        },
        "SCRIPT" => MatchRule::Script {
            name: value.to_string(),
            policy,
            requires_resolve: has_flag(&rule.flags, "requires-resolve"),
        },
        "AND" => MatchRule::And {
            children: parse_logical_list(value, child_modifiers),
            policy,
        },
        "OR" => MatchRule::Or {
            children: parse_logical_list(value, child_modifiers),
            policy,
        },
        "NOT" => {
            let children = parse_logical_list(value, child_modifiers);
            let child = children.into_iter().next().unwrap_or(MatchCond::Never);
            MatchRule::Not {
                child: Box::new(child),
                policy,
            }
        }
        "FINAL" => MatchRule::Final {
            policy,
            accepts_dns_failure: has_flag(&rule.flags, "dns-failed"),
        },
        _ => MatchRule::Skip,
    }
}

/// Parse `((TYPE,val),(TYPE,val),…)` or `(TYPE,val)` into conditions.
fn parse_logical_list(value: &str, inherited: InheritedModifiers) -> Vec<MatchCond> {
    let s = value.trim();
    // Strip one layer of surrounding parentheses
    let s = strip_outer_parens(s);
    // A single condition such as `(NOT, (DOMAIN-SUFFIX, example.test))`
    // reaches the nested NOT compiler as `DOMAIN-SUFFIX, example.test` after
    // its only pair of parentheses is removed. Keep that CSV tuple intact;
    // splitting it at the comma would compile the NOT child as `Never`, making
    // the negation match every request. Lists retain parentheses around each
    // child and are still split at their depth-zero commas.
    let items = if s.starts_with('(') {
        split_paren_groups(s)
    } else {
        vec![s.to_string()]
    };
    items
        .into_iter()
        .map(|item| compile_cond_from_text(&item, inherited))
        .collect()
}

fn strip_outer_parens(s: &str) -> &str {
    let t = s.trim();
    if t.starts_with('(') && t.ends_with(')') {
        // only strip if matching outer pair
        let inner = &t[1..t.len() - 1];
        if balanced(inner) {
            return inner.trim();
        }
    }
    t
}

fn balanced(s: &str) -> bool {
    let mut d = 0i32;
    for b in s.bytes() {
        match b {
            b'(' => d += 1,
            b')' => {
                d -= 1;
                if d < 0 {
                    return false;
                }
            }
            _ => {}
        }
    }
    d == 0
}

/// Split ` (a),(b),(c) ` at depth 0 commas.
fn split_paren_groups(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut depth = 0i32;
    let bytes = s.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'(' => depth += 1,
            b')' => depth -= 1,
            b',' if depth == 0 => {
                let part = s[start..i].trim();
                if !part.is_empty() {
                    out.push(part.to_string());
                }
                start = i + 1;
            }
            _ => {}
        }
    }
    let part = s[start..].trim();
    if !part.is_empty() {
        out.push(part.to_string());
    }
    out
}

fn compile_cond_from_text(text: &str, inherited: InheritedModifiers) -> MatchCond {
    let t = strip_outer_parens(text.trim());
    // Logical nested: AND,((...)) without policy
    let Ok(parts) = split_rule_csv(t) else {
        return MatchCond::Never;
    };
    if parts.is_empty() {
        return MatchCond::Never;
    }
    let rtype = parts[0].to_ascii_uppercase();
    // Reconstruct a fake rule line for reuse of parse_rule_line
    // TYPE,value  — no policy; parse_rule_line may put value only
    let fake = if parts.len() == 1 {
        format!("{rtype},PLACEHOLDER")
    } else {
        // value is rest joined; add dummy policy
        let value = parts[1..].join(",");
        format!("{rtype},{value},_COND_")
    };
    let parsed = match parse_rule_line(&fake) {
        Ok(p) => p,
        Err(_) => return MatchCond::Never,
    };
    // For nested AND/OR/NOT the value still holds the expression
    match compile_rule_with_modifiers(
        &ParsedRule {
            policy: None,
            ..parsed
        },
        inherited,
    ) {
        MatchRule::Domain { host, extended, .. } => MatchCond::Domain { host, extended },
        MatchRule::DomainSuffix {
            suffix, extended, ..
        } => MatchCond::DomainSuffix { suffix, extended },
        MatchRule::DomainKeyword {
            keyword, extended, ..
        } => MatchCond::DomainKeyword { keyword, extended },
        MatchRule::DomainWildcard {
            pattern, extended, ..
        } => MatchCond::DomainWildcard { pattern, extended },
        MatchRule::IpCidr {
            net, no_resolve, ..
        } => MatchCond::IpCidr { net, no_resolve },
        MatchRule::GeoIp {
            code, no_resolve, ..
        } => MatchCond::GeoIp { code, no_resolve },
        MatchRule::IpAsn {
            asn, no_resolve, ..
        } => MatchCond::IpAsn { asn, no_resolve },
        MatchRule::UserAgent { pattern, .. } => MatchCond::UserAgent { pattern },
        MatchRule::UrlRegex { re, extended, .. } => MatchCond::UrlRegex { re, extended },
        MatchRule::ProcessName { pattern, .. } => MatchCond::ProcessName { pattern },
        MatchRule::ProcessPath { pattern, .. } => MatchCond::ProcessPath { pattern },
        MatchRule::ProcessCgroup { pattern, .. } => MatchCond::ProcessCgroup { pattern },
        MatchRule::MacAddress { address, .. } => MatchCond::MacAddress { address },
        MatchRule::DeviceName { pattern, .. } => MatchCond::DeviceName { pattern },
        MatchRule::SrcIp { net, .. } => MatchCond::SrcIp { net },
        MatchRule::SrcPort { ports, .. } => MatchCond::SrcPort { ports },
        MatchRule::InPort { ports, .. } => MatchCond::InPort { ports },
        MatchRule::DestPort { ports, .. } => MatchCond::DestPort { ports },
        MatchRule::Protocol { proto, .. } => MatchCond::Protocol { proto },
        MatchRule::HostnameType { kind, .. } => MatchCond::HostnameType { kind },
        MatchRule::CellularRadio { radio, .. } => MatchCond::CellularRadio { radio },
        MatchRule::CellularCarrier { carrier, .. } => MatchCond::CellularCarrier { carrier },
        MatchRule::Subnet { expr, .. } => MatchCond::Subnet { expr },
        MatchRule::Script {
            name,
            requires_resolve,
            ..
        } => MatchCond::Script {
            name,
            requires_resolve,
        },
        MatchRule::And { children, .. } => MatchCond::And { children },
        MatchRule::Or { children, .. } => MatchCond::Or { children },
        MatchRule::Not { child, .. } => MatchCond::Not { child },
        _ => MatchCond::Never,
    }
}

fn collect_scripts(profile: &Profile) -> HashMap<String, String> {
    use crate::profile::Entry;
    let mut map = HashMap::new();
    for section in profile.sections.iter().filter(|s| {
        s.name.eq_ignore_ascii_case("Script") || s.name.eq_ignore_ascii_case("Scripting")
    }) {
        for entry in &section.entries {
            if let Entry::Named { name, body, .. } = entry {
                // body may be `type=http-request,script-path=...` or inline
                map.insert(name.clone(), body.clone());
            }
        }
    }
    map
}

// --- matching ---

fn glob_match_with_case(pattern: &str, text: &str, ascii_case_insensitive: bool) -> bool {
    // Simple * and ? glob.
    let pat: Vec<char> = pattern.chars().collect();
    let txt: Vec<char> = text.chars().collect();
    fn rec(p: &[char], t: &[char], ascii_case_insensitive: bool) -> bool {
        let mut i = 0;
        let mut j = 0;
        let mut star = None;
        let mut match_i = 0;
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
    rec(&pat, &txt, ascii_case_insensitive)
}

fn glob_match(pattern: &str, text: &str) -> bool {
    glob_match_with_case(pattern, text, true)
}

fn case_sensitive_glob_match(pattern: &str, text: &str) -> bool {
    glob_match_with_case(pattern, text, false)
}

fn process_name_match(pattern: &str, meta: &RequestMeta) -> bool {
    if pattern.starts_with('/') {
        return meta.process_path.as_deref().is_some_and(|path| {
            if pattern.ends_with('/') {
                path.starts_with(pattern)
            } else {
                case_sensitive_glob_match(pattern, path)
            }
        });
    }
    meta.process_name
        .as_deref()
        .is_some_and(|name| case_sensitive_glob_match(pattern, name))
}

fn domain_match(host: &str, rule: &str) -> bool {
    host == rule
}

fn domain_suffix_match(host: &str, suffix: &str) -> bool {
    if host == suffix {
        return true;
    }
    // `.suffix` without allocating: suffix match with a dot boundary before it.
    host.len() > suffix.len()
        && host.ends_with(suffix)
        && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
}

fn protocol_match(req_proto: Option<&str>, rule: &str) -> bool {
    let Some(rp) = req_proto.map(|value| value.to_ascii_uppercase()) else {
        return false;
    };
    let rule = rule.to_ascii_uppercase();
    if rp == rule {
        return true;
    }
    // Surge: PROTOCOL,TCP covers HTTP/HTTPS
    if rule == "TCP" && matches!(rp.as_str(), "TCP" | "HTTP" | "HTTPS") {
        return true;
    }
    // UDP is the umbrella for classified datagram protocols.
    if rule == "UDP" && matches!(rp.as_str(), "UDP" | "QUIC" | "STUN") {
        return true;
    }
    // Surge: PROTOCOL,MTProto for MTProxy inbound DC dials
    if rule == "MTPROTO" && matches!(rp.as_str(), "MTPROTO" | "MTPROTO-PROXY") {
        return true;
    }
    if rule == "HTTP" && rp == "HTTP" {
        return true;
    }
    if rule == "HTTPS" && rp == "HTTPS" {
        return true;
    }
    false
}

/// Classify a UDP flow from its first application datagram. Unknown and
/// ambiguous payloads stay UDP; callers keep the result for the flow lifetime.
pub(crate) fn classify_udp_protocol(payload: &[u8], destination_port: u16) -> &'static str {
    if is_stun_message(payload) {
        "STUN"
    } else if is_quic_packet(payload, destination_port) {
        "QUIC"
    } else {
        "UDP"
    }
}

fn is_stun_message(payload: &[u8]) -> bool {
    if payload.len() < 20 || payload[0] & 0b1100_0000 != 0 {
        return false;
    }
    let declared = usize::from(u16::from_be_bytes([payload[2], payload[3]]));
    declared.is_multiple_of(4)
        && declared.checked_add(20) == Some(payload.len())
        && payload[4..8] == [0x21, 0x12, 0xA4, 0x42]
}

fn is_quic_packet(payload: &[u8], destination_port: u16) -> bool {
    let Some(&first) = payload.first() else {
        return false;
    };
    if first & 0x40 == 0 {
        return false;
    }
    if first & 0x80 != 0 {
        if payload.len() < 7 {
            return false;
        }
        let version = u32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]]);
        let dcid_len = usize::from(payload[5]);
        let scid_len_offset = match 6usize.checked_add(dcid_len) {
            Some(offset) if offset < payload.len() => offset,
            _ => return false,
        };
        let scid_len = usize::from(payload[scid_len_offset]);
        version != 0
            && scid_len_offset
                .checked_add(1 + scid_len)
                .is_some_and(|header_len| header_len <= payload.len())
    } else {
        // A short header has no self-describing connection-ID length. Limit
        // heuristic classification to the standard HTTPS/HTTP3 port.
        destination_port == 443 && payload.len() >= 2
    }
}

fn request_network(meta: &RequestMeta) -> crate::runtime::network::NetworkSnapshot {
    let mut network = meta
        .network
        .clone()
        .unwrap_or_else(crate::runtime::network::current);
    if let Some(ssid) = meta.network_ssid.as_deref().filter(|ssid| !ssid.is_empty()) {
        network.ssid = Some(ssid.to_string());
        network.network_type = Some(crate::runtime::network::NetworkType::Wifi);
    }
    network
}

fn subnet_match(expr: &Option<NetworkExpression>, meta: &RequestMeta) -> bool {
    let Some(expr) = expr else {
        return false;
    };
    let network = request_network(meta);
    expr.matches(&network)
}

fn cellular_radio_match(expected: &str, meta: &RequestMeta) -> bool {
    let network = request_network(meta);
    network.network_type != Some(crate::runtime::network::NetworkType::Wifi)
        && network.cellular_radio.as_deref() == Some(expected)
}

fn cellular_carrier_match(expected: &str, meta: &RequestMeta) -> bool {
    let network = request_network(meta);
    network.network_type != Some(crate::runtime::network::NetworkType::Wifi)
        && network.mccmnc.as_deref() == Some(expected)
}

fn script_match(
    runtime: Option<&crate::runtime::script::ScriptRuntime>,
    scripts: &HashMap<String, String>,
    name: &str,
    meta: &RequestMeta,
) -> bool {
    if let Some(runtime) = runtime
        && let Some(matched) = runtime.evaluate_rule_blocking(name, meta)
    {
        return matched;
    }
    let Some(body) = scripts.get(name).or_else(|| {
        scripts
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v)
    }) else {
        debug!(%name, "SCRIPT rule: script not found");
        return false;
    };
    // Minimal evaluator: constant true/false bodies and $done(true/false)
    let b = body.to_ascii_lowercase();
    if b.contains("$done(true)") || b.contains("return true") || b.trim() == "true" {
        return true;
    }
    if b.contains("$done(false)") || b.contains("return false") || b.trim() == "false" {
        return false;
    }
    // spike-eval:host=example.com
    if let Some(rest) = body.strip_prefix("spike-eval:") {
        for part in rest.split(';') {
            if let Some((k, v)) = part.split_once('=') {
                match k.trim() {
                    "host" if glob_match(v.trim(), &meta.host) => return true,
                    "port" => {
                        if let Ok(p) = v.trim().parse::<u16>()
                            && p == meta.port
                        {
                            return true;
                        }
                    }
                    _ => {}
                }
            }
        }
        return false;
    }
    debug!(%name, "SCRIPT rule: no evaluator for body; non-match");
    false
}

struct MatchCtx<'a> {
    meta: &'a RequestMeta,
    geoip: Option<&'a GeoDb>,
    scripts: &'a HashMap<String, String>,
    script_runtime: Option<Arc<crate::runtime::script::ScriptRuntime>>,
    ip: Option<IpAddr>,
    /// Normalized (lowercased, bracket-stripped) `meta.host`, computed once.
    host: &'a str,
    /// Memoized GEOIP/IP-ASN results for `ip`; MMDB lookups are relatively
    /// expensive and several rules may probe the same address per match.
    geo_country: std::cell::RefCell<Option<Option<String>>>,
    geo_asn: std::cell::RefCell<Option<Option<u32>>>,
}

impl<'a> MatchCtx<'a> {
    fn new(
        meta: &'a RequestMeta,
        geoip: Option<&'a GeoDb>,
        scripts: &'a HashMap<String, String>,
        script_runtime: Option<Arc<crate::runtime::script::ScriptRuntime>>,
        ip: Option<IpAddr>,
        host: &'a str,
    ) -> Self {
        Self {
            meta,
            geoip,
            scripts,
            script_runtime,
            ip,
            host,
            geo_country: std::cell::RefCell::new(None),
            geo_asn: std::cell::RefCell::new(None),
        }
    }

    fn with_ip(&self, ip: IpAddr) -> MatchCtx<'_> {
        MatchCtx {
            meta: self.meta,
            geoip: self.geoip,
            scripts: self.scripts,
            script_runtime: self.script_runtime.clone(),
            ip: Some(ip),
            host: self.host,
            // Different address: cached lookups no longer apply.
            geo_country: std::cell::RefCell::new(None),
            geo_asn: std::cell::RefCell::new(None),
        }
    }

    fn effective_ip(&self) -> Option<IpAddr> {
        self.ip.or(self.meta.ip)
    }

    fn country_code(&self) -> Option<String> {
        let mut cache = self.geo_country.borrow_mut();
        if let Some(cached) = cache.as_ref() {
            return cached.clone();
        }
        let result = self
            .effective_ip()
            .zip(self.geoip)
            .and_then(|(ip, geo)| geo.country_code(ip));
        *cache = Some(result.clone());
        result
    }

    fn asn(&self) -> Option<u32> {
        let mut cache = self.geo_asn.borrow_mut();
        if let Some(cached) = *cache {
            return cached;
        }
        let result = self
            .effective_ip()
            .zip(self.geoip)
            .and_then(|(ip, geo)| geo.asn(ip));
        *cache = Some(result);
        result
    }

    fn cond_state(&self, c: &MatchCond) -> MatchState {
        let host = self.host;
        match c {
            MatchCond::Domain { host: h, extended } => MatchState::from_bool(
                self.domain_candidate_match(*extended, |candidate| domain_match(candidate, h)),
            ),
            MatchCond::DomainSuffix { suffix, extended } => {
                MatchState::from_bool(self.domain_candidate_match(*extended, |candidate| {
                    domain_suffix_match(candidate, suffix)
                }))
            }
            MatchCond::DomainKeyword { keyword, extended } => MatchState::from_bool(
                self.domain_candidate_match(*extended, |candidate| candidate.contains(keyword)),
            ),
            MatchCond::DomainWildcard { pattern, extended } => MatchState::from_bool(
                self.domain_candidate_match(*extended, |candidate| pattern.is_match(candidate)),
            ),
            MatchCond::IpCidr { net, no_resolve } => {
                self.ip_match_state(*no_resolve, |ip| net.contains(ip))
            }
            MatchCond::GeoIp { code, no_resolve } => self.ip_match_state(*no_resolve, |_| {
                self.country_code()
                    .is_some_and(|country| country == code.trim().to_ascii_uppercase())
            }),
            MatchCond::IpAsn { asn, no_resolve } => {
                self.ip_match_state(*no_resolve, |_| self.asn() == Some(*asn))
            }
            MatchCond::UserAgent { pattern } => MatchState::from_bool(
                self.meta
                    .user_agent
                    .as_ref()
                    .map(|ua| case_sensitive_glob_match(pattern, ua))
                    .unwrap_or(false),
            ),
            MatchCond::UrlRegex { re, extended } => {
                MatchState::from_bool(self.url_regex_match(re, *extended))
            }
            MatchCond::ProcessName { pattern } => {
                MatchState::from_bool(process_name_match(pattern, self.meta))
            }
            MatchCond::ProcessPath { pattern } => MatchState::from_bool(
                self.meta
                    .process_path
                    .as_ref()
                    .map(|n| case_sensitive_glob_match(pattern, n))
                    .unwrap_or(false),
            ),
            MatchCond::ProcessCgroup { pattern } => MatchState::from_bool(
                self.meta
                    .process_cgroup
                    .as_ref()
                    .map(|cgroup| case_sensitive_glob_match(pattern, cgroup))
                    .unwrap_or(false),
            ),
            MatchCond::MacAddress { address } => {
                MatchState::from_bool(self.meta.source_mac.as_deref() == Some(address.as_str()))
            }
            MatchCond::DeviceName { pattern } => MatchState::from_bool(
                self.meta
                    .source_device
                    .as_ref()
                    .is_some_and(|name| case_sensitive_glob_match(pattern, name)),
            ),
            MatchCond::SrcIp { net } => {
                MatchState::from_bool(self.meta.src_ip.map(|ip| net.contains(ip)).unwrap_or(false))
            }
            MatchCond::SrcPort { ports } => {
                MatchState::from_bool(self.meta.src_port.is_some_and(|port| ports.contains(port)))
            }
            MatchCond::InPort { ports } => {
                MatchState::from_bool(self.meta.in_port.is_some_and(|port| ports.contains(port)))
            }
            MatchCond::DestPort { ports } => MatchState::from_bool(ports.contains(self.meta.port)),
            MatchCond::Protocol { proto } => {
                MatchState::from_bool(protocol_match(self.meta.protocol.as_deref(), proto))
            }
            MatchCond::HostnameType { kind } => MatchState::from_bool(kind.matches(host)),
            MatchCond::CellularRadio { radio } => {
                MatchState::from_bool(cellular_radio_match(radio, self.meta))
            }
            MatchCond::CellularCarrier { carrier } => {
                MatchState::from_bool(cellular_carrier_match(carrier, self.meta))
            }
            MatchCond::Subnet { expr } => MatchState::from_bool(subnet_match(expr, self.meta)),
            MatchCond::Script {
                name,
                requires_resolve,
            } => {
                if *requires_resolve && self.effective_ip().is_none() && !self.meta.dns_failed {
                    MatchState::NeedsResolve
                } else {
                    MatchState::from_bool(script_match(
                        self.script_runtime.as_deref(),
                        self.scripts,
                        name,
                        self.meta,
                    ))
                }
            }
            MatchCond::And { children } => self.and_state(children),
            MatchCond::Or { children } => self.or_state(children),
            MatchCond::Not { child } => match self.cond_state(child) {
                MatchState::Matched => MatchState::NotMatched,
                MatchState::NotMatched => MatchState::Matched,
                MatchState::NeedsResolve => MatchState::NeedsResolve,
            },
            MatchCond::Never => MatchState::NotMatched,
        }
    }

    fn ip_match_state(&self, no_resolve: bool, matches: impl FnOnce(IpAddr) -> bool) -> MatchState {
        match self.effective_ip() {
            Some(ip) => MatchState::from_bool(matches(ip)),
            None if !no_resolve && !self.meta.dns_failed => MatchState::NeedsResolve,
            None => MatchState::NotMatched,
        }
    }

    fn and_state(&self, children: &[MatchCond]) -> MatchState {
        let mut needs_resolve = false;
        for child in children {
            match self.cond_state(child) {
                MatchState::Matched => {}
                MatchState::NotMatched => return MatchState::NotMatched,
                MatchState::NeedsResolve => needs_resolve = true,
            }
        }
        if needs_resolve {
            MatchState::NeedsResolve
        } else {
            MatchState::Matched
        }
    }

    fn or_state(&self, children: &[MatchCond]) -> MatchState {
        let mut needs_resolve = false;
        for child in children {
            match self.cond_state(child) {
                MatchState::Matched => return MatchState::Matched,
                MatchState::NotMatched => {}
                MatchState::NeedsResolve => needs_resolve = true,
            }
        }
        if needs_resolve {
            MatchState::NeedsResolve
        } else {
            MatchState::NotMatched
        }
    }

    fn rule_state(&self, r: &MatchRule) -> MatchState {
        match r {
            MatchRule::IpCidr {
                net, no_resolve, ..
            } => self.ip_match_state(*no_resolve, |ip| net.contains(ip)),
            MatchRule::GeoIp {
                code, no_resolve, ..
            } => self.ip_match_state(*no_resolve, |_| {
                self.country_code()
                    .is_some_and(|country| country == code.trim().to_ascii_uppercase())
            }),
            MatchRule::IpAsn {
                asn, no_resolve, ..
            } => self.ip_match_state(*no_resolve, |_| self.asn() == Some(*asn)),
            MatchRule::Script {
                name,
                requires_resolve,
                ..
            } => {
                if *requires_resolve && self.effective_ip().is_none() && !self.meta.dns_failed {
                    MatchState::NeedsResolve
                } else {
                    MatchState::from_bool(script_match(
                        self.script_runtime.as_deref(),
                        self.scripts,
                        name,
                        self.meta,
                    ))
                }
            }
            MatchRule::And { children, .. } => self.and_state(children),
            MatchRule::Or { children, .. } => self.or_state(children),
            MatchRule::Not { child, .. } => match self.cond_state(child) {
                MatchState::Matched => MatchState::NotMatched,
                MatchState::NotMatched => MatchState::Matched,
                MatchState::NeedsResolve => MatchState::NeedsResolve,
            },
            _ => MatchState::from_bool(self.rule_without_deferred_resolution(r)),
        }
    }

    fn rule(&self, r: &MatchRule) -> bool {
        self.rule_state(r) == MatchState::Matched
    }

    fn rule_without_deferred_resolution(&self, r: &MatchRule) -> bool {
        match r {
            MatchRule::Domain {
                host: h, extended, ..
            } => self.domain_candidate_match(*extended, |candidate| domain_match(candidate, h)),
            MatchRule::DomainSuffix {
                suffix, extended, ..
            } => self.domain_candidate_match(*extended, |candidate| {
                domain_suffix_match(candidate, suffix)
            }),
            MatchRule::DomainKeyword {
                keyword, extended, ..
            } => self.domain_candidate_match(*extended, |candidate| candidate.contains(keyword)),
            MatchRule::DomainWildcard {
                pattern, extended, ..
            } => self.domain_candidate_match(*extended, |candidate| pattern.is_match(candidate)),
            MatchRule::IpCidr { net, .. } => self
                .effective_ip()
                .map(|ip| net.contains(ip))
                .unwrap_or(false),
            MatchRule::GeoIp { code, .. } => self
                .country_code()
                .is_some_and(|country| country == code.trim().to_ascii_uppercase()),
            MatchRule::IpAsn { asn, .. } => self.asn() == Some(*asn),
            MatchRule::UserAgent { pattern, .. } => self
                .meta
                .user_agent
                .as_ref()
                .map(|ua| case_sensitive_glob_match(pattern, ua))
                .unwrap_or(false),
            MatchRule::UrlRegex { re, extended, .. } => self.url_regex_match(re, *extended),
            MatchRule::ProcessName { pattern, .. } => process_name_match(pattern, self.meta),
            MatchRule::ProcessPath { pattern, .. } => self
                .meta
                .process_path
                .as_ref()
                .map(|n| case_sensitive_glob_match(pattern, n))
                .unwrap_or(false),
            MatchRule::ProcessCgroup { pattern, .. } => self
                .meta
                .process_cgroup
                .as_ref()
                .map(|cgroup| case_sensitive_glob_match(pattern, cgroup))
                .unwrap_or(false),
            MatchRule::MacAddress { address, .. } => {
                self.meta.source_mac.as_deref() == Some(address.as_str())
            }
            MatchRule::DeviceName { pattern, .. } => self
                .meta
                .source_device
                .as_ref()
                .is_some_and(|name| case_sensitive_glob_match(pattern, name)),
            MatchRule::SrcIp { net, .. } => {
                self.meta.src_ip.map(|ip| net.contains(ip)).unwrap_or(false)
            }
            MatchRule::SrcPort { ports, .. } => {
                self.meta.src_port.is_some_and(|port| ports.contains(port))
            }
            MatchRule::InPort { ports, .. } => self
                .meta
                .in_port
                .map(|p| ports.contains(p))
                .unwrap_or(false),
            MatchRule::DestPort { ports, .. } => ports.contains(self.meta.port),
            MatchRule::Protocol { proto, .. } => {
                protocol_match(self.meta.protocol.as_deref(), proto)
            }
            MatchRule::HostnameType { kind, .. } => kind.matches(self.host),
            MatchRule::CellularRadio { radio, .. } => cellular_radio_match(radio, self.meta),
            MatchRule::CellularCarrier { carrier, .. } => {
                cellular_carrier_match(carrier, self.meta)
            }
            MatchRule::Subnet { expr, .. } => subnet_match(expr, self.meta),
            MatchRule::Script { name, .. } => script_match(
                self.script_runtime.as_deref(),
                self.scripts,
                name,
                self.meta,
            ),
            MatchRule::And { .. } | MatchRule::Or { .. } | MatchRule::Not { .. } => {
                unreachable!("logical rules are evaluated by rule_state")
            }
            MatchRule::Final {
                accepts_dns_failure,
                ..
            } => !self.meta.dns_failed || *accepts_dns_failure,
            MatchRule::Skip => false,
        }
    }

    fn domain_candidate_match(&self, extended: bool, matches: impl Fn(&str) -> bool) -> bool {
        matches(self.host)
            || (extended
                && [self.meta.tls_sni.as_deref(), self.meta.http_host.as_deref()]
                    .into_iter()
                    .flatten()
                    .map(normalize_host)
                    .filter(|host| !host.is_empty() && host != self.host)
                    .any(|host| matches(&host)))
    }

    fn url_regex_match(&self, re: &Regex, extended: bool) -> bool {
        let Some(url) = self.meta.url.as_deref() else {
            return false;
        };
        let original_matches = re.is_match(url);
        if original_matches || !extended {
            return original_matches;
        }
        let Ok(parsed) = reqwest::Url::parse(url) else {
            return false;
        };
        [self.meta.tls_sni.as_deref(), self.meta.http_host.as_deref()]
            .into_iter()
            .flatten()
            .map(normalize_host)
            .filter(|host| !host.is_empty())
            .any(|host| {
                let mut alternate = parsed.clone();
                alternate.set_host(Some(&host)).is_ok() && re.is_match(alternate.as_str())
            })
    }
}

fn normalize_host(host: &str) -> String {
    host.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn is_indexed_domain_rule(rule: &MatchRule) -> bool {
    matches!(
        rule,
        MatchRule::Domain {
            extended: false,
            ..
        } | MatchRule::DomainSuffix {
            extended: false,
            ..
        }
    )
}

fn is_indexed_rule(rule: &MatchRule) -> bool {
    is_indexed_domain_rule(rule) || matches!(rule, MatchRule::IpCidr { .. })
}

fn rule_depends_on_destination_ip(rule: &MatchRule) -> bool {
    match rule {
        MatchRule::IpCidr { .. } | MatchRule::GeoIp { .. } | MatchRule::IpAsn { .. } => true,
        MatchRule::And { children, .. } | MatchRule::Or { children, .. } => {
            children.iter().any(cond_depends_on_destination_ip)
        }
        MatchRule::Not { child, .. } => cond_depends_on_destination_ip(child),
        _ => false,
    }
}

fn cond_depends_on_destination_ip(cond: &MatchCond) -> bool {
    match cond {
        MatchCond::IpCidr { .. } | MatchCond::GeoIp { .. } | MatchCond::IpAsn { .. } => true,
        MatchCond::And { children } | MatchCond::Or { children } => {
            children.iter().any(cond_depends_on_destination_ip)
        }
        MatchCond::Not { child } => cond_depends_on_destination_ip(child),
        _ => false,
    }
}

fn rule_policy(rule: &MatchRule) -> Option<&str> {
    match rule {
        MatchRule::Domain { policy, .. }
        | MatchRule::DomainSuffix { policy, .. }
        | MatchRule::DomainKeyword { policy, .. }
        | MatchRule::DomainWildcard { policy, .. }
        | MatchRule::IpCidr { policy, .. }
        | MatchRule::GeoIp { policy, .. }
        | MatchRule::IpAsn { policy, .. }
        | MatchRule::UserAgent { policy, .. }
        | MatchRule::UrlRegex { policy, .. }
        | MatchRule::ProcessName { policy, .. }
        | MatchRule::ProcessPath { policy, .. }
        | MatchRule::ProcessCgroup { policy, .. }
        | MatchRule::MacAddress { policy, .. }
        | MatchRule::DeviceName { policy, .. }
        | MatchRule::SrcIp { policy, .. }
        | MatchRule::SrcPort { policy, .. }
        | MatchRule::InPort { policy, .. }
        | MatchRule::DestPort { policy, .. }
        | MatchRule::Protocol { policy, .. }
        | MatchRule::HostnameType { policy, .. }
        | MatchRule::CellularRadio { policy, .. }
        | MatchRule::CellularCarrier { policy, .. }
        | MatchRule::Subnet { policy, .. }
        | MatchRule::Script { policy, .. }
        | MatchRule::And { policy, .. }
        | MatchRule::Or { policy, .. }
        | MatchRule::Not { policy, .. }
        | MatchRule::Final { policy, .. } => Some(policy),
        MatchRule::Skip => None,
    }
}

fn rule_type_name(r: &MatchRule) -> &'static str {
    match r {
        MatchRule::Domain { .. } => "DOMAIN",
        MatchRule::DomainSuffix { .. } => "DOMAIN-SUFFIX",
        MatchRule::DomainKeyword { .. } => "DOMAIN-KEYWORD",
        MatchRule::DomainWildcard { .. } => "DOMAIN-WILDCARD",
        MatchRule::IpCidr { .. } => "IP-CIDR",
        MatchRule::GeoIp { .. } => "GEOIP",
        MatchRule::IpAsn { .. } => "IP-ASN",
        MatchRule::UserAgent { .. } => "USER-AGENT",
        MatchRule::UrlRegex { .. } => "URL-REGEX",
        MatchRule::ProcessName { .. } => "PROCESS-NAME",
        MatchRule::ProcessPath { .. } => "PROCESS-PATH",
        MatchRule::ProcessCgroup { .. } => "PROCESS-CGROUP",
        MatchRule::MacAddress { .. } => "MAC-ADDRESS",
        MatchRule::DeviceName { .. } => "DEVICE-NAME",
        MatchRule::SrcIp { .. } => "SRC-IP",
        MatchRule::SrcPort { .. } => "SRC-PORT",
        MatchRule::InPort { .. } => "IN-PORT",
        MatchRule::DestPort { .. } => "DEST-PORT",
        MatchRule::Protocol { .. } => "PROTOCOL",
        MatchRule::HostnameType { .. } => "HOSTNAME-TYPE",
        MatchRule::CellularRadio { .. } => "CELLULAR-RADIO",
        MatchRule::CellularCarrier { .. } => "CELLULAR-CARRIER",
        MatchRule::Subnet { .. } => "SUBNET",
        MatchRule::Script { .. } => "SCRIPT",
        MatchRule::And { .. } => "AND",
        MatchRule::Or { .. } => "OR",
        MatchRule::Not { .. } => "NOT",
        MatchRule::Final { .. } => "FINAL",
        MatchRule::Skip => "SKIP",
    }
}

impl Router {
    #[allow(dead_code)] // used by unit tests
    pub fn from_profile(profile: &Profile, base_dir: PathBuf) -> Self {
        Self::from_expand_report(
            expand_profile_rules(
                profile,
                &ExpandOptions {
                    base_dir,
                    expand_local: true,
                    max_depth: 16,
                    remote_texts: HashMap::new(),
                },
            ),
            profile,
        )
    }

    #[cfg(test)]
    pub async fn from_profile_async(
        profile: &Profile,
        base_dir: PathBuf,
        remote_opts: RemoteCacheOptions,
        update_interval: Duration,
    ) -> Result<(Self, usize)> {
        let (router, _, loaded) = Self::from_profile_async_with_resources(
            profile,
            base_dir,
            remote_opts,
            update_interval,
            &remote_cache::RemoteFetchPolicy::default(),
        )
        .await?;
        Ok((router, loaded))
    }

    pub(crate) async fn from_profile_async_with_resources(
        profile: &Profile,
        base_dir: PathBuf,
        remote_opts: RemoteCacheOptions,
        update_interval: Duration,
        fetch_policy: &remote_cache::RemoteFetchPolicy,
    ) -> Result<(Self, HashMap<String, String>, usize)> {
        let resources = collect_remote_rulesets(profile, update_interval);
        let mut remote_texts = HashMap::new();
        let mut load_errors = Vec::new();
        let mut loaded = 0usize;
        let loads = stream::iter(resources.into_iter().map(|resource| {
            let base_dir = &base_dir;
            let remote_opts = &remote_opts;
            async move {
                let url = resource.url;
                let safe_url = remote_cache::redact_remote_url(&url);
                let result = remote_cache::load_text_with_policy(
                    &url,
                    base_dir,
                    "ruleset",
                    "ruleset",
                    resource.update_interval.unwrap_or(Duration::MAX),
                    remote_opts,
                    fetch_policy,
                )
                .await;
                (url, safe_url, result)
            }
        }))
        .buffered(REMOTE_RULESET_LOAD_CONCURRENCY)
        .collect::<Vec<_>>()
        .await;
        for (url, safe_url, result) in loads {
            match result {
                Ok((text, path)) => {
                    info!(url = %safe_url, path = %path.display(), "ruleset loaded");
                    remote_texts.insert(url, text);
                    loaded += 1;
                }
                Err(e) => {
                    tracing::error!(url = %safe_url, error = %e, "ruleset load failed");
                    load_errors.push(format!("{safe_url}: {e:#}"));
                }
            }
        }
        if !load_errors.is_empty() {
            bail!(
                "failed to load {} remote ruleset(s): {}",
                load_errors.len(),
                load_errors.join("; ")
            );
        }

        let loaded_urls: std::collections::HashSet<String> = remote_texts.keys().cloned().collect();
        let report = expand_profile_rules(
            profile,
            &ExpandOptions {
                base_dir,
                expand_local: true,
                max_depth: 16,
                remote_texts: remote_texts.clone(),
            },
        );

        let missing_remote: Vec<String> = report
            .remote_refs
            .iter()
            .map(String::as_str)
            .filter(|url| !loaded_urls.contains(*url))
            .map(remote_cache::redact_remote_url)
            .collect();
        if !missing_remote.is_empty() {
            bail!(
                "ruleset expansion referenced {} unfetched remote source(s): {}",
                missing_remote.len(),
                missing_remote.join(", ")
            );
        }

        let remote_redactions: Vec<(String, String)> = report
            .remote_refs
            .iter()
            .map(|url| (url.clone(), remote_cache::redact_remote_url(url)))
            .collect();
        let expansion_errors: Vec<String> = report
            .diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.severity == Severity::Error)
            .map(|diagnostic| {
                let location = match (&diagnostic.file, diagnostic.line) {
                    (Some(file), Some(line)) => format!("{}:{line}: ", file.display()),
                    (Some(file), None) => format!("{}: ", file.display()),
                    (None, Some(line)) => format!("line {line}: "),
                    (None, None) => String::new(),
                };
                let mut message = diagnostic.message.clone();
                for (raw, redacted) in &remote_redactions {
                    message = message.replace(raw, redacted);
                }
                format!("{location}{message}")
            })
            .collect();
        if !expansion_errors.is_empty() {
            bail!(
                "ruleset expansion failed with {} error(s): {}",
                expansion_errors.len(),
                expansion_errors.join("; ")
            );
        }

        let pre_matching_errors: Vec<String> = report
            .rules
            .iter()
            .flat_map(|expanded| {
                crate::profile::validate_expanded_pre_matching_rule(
                    &expanded.rule,
                    expanded.line,
                    expanded.file.clone(),
                )
            })
            .map(|diagnostic| diagnostic.message)
            .collect();
        if !pre_matching_errors.is_empty() {
            bail!(
                "invalid expanded pre-matching rules: {}",
                pre_matching_errors.join("; ")
            );
        }

        Ok((
            Self::from_expand_report(report, profile),
            remote_texts,
            loaded,
        ))
    }

    fn from_expand_report(report: crate::profile::ExpandReport, profile: &Profile) -> Self {
        let scripts = collect_scripts(profile);
        let effective_final = report
            .rules
            .iter()
            .rposition(|expanded| expanded.rule.rtype.eq_ignore_ascii_case("FINAL"));
        let rules: Vec<_> = report
            .rules
            .into_iter()
            .enumerate()
            .map(|(idx, ExpandedRule { rule, .. })| CompiledMatchRule {
                value: rule.value.clone(),
                pre_matching: has_flag(&rule.flags, "pre-matching"),
                matcher: if rule.rtype.eq_ignore_ascii_case("FINAL") && Some(idx) != effective_final
                {
                    MatchRule::Skip
                } else {
                    compile_rule(&rule)
                },
            })
            .collect();
        let pre_matching_rules = rules
            .iter()
            .enumerate()
            .filter_map(|(idx, compiled)| compiled.pre_matching.then_some(idx))
            .collect();
        let address_dependent_rules = rules
            .iter()
            .enumerate()
            .filter_map(|(idx, compiled)| {
                (!compiled.pre_matching && rule_depends_on_destination_ip(&compiled.matcher))
                    .then_some(idx)
            })
            .collect();
        let mut domain_exact = HashMap::new();
        let mut domain_suffix = DomainSuffixTrie::default();
        let mut cidr = IpCidrIndex::default();
        let mut first_resolving_cidr_rule = None;
        for (idx, compiled) in rules.iter().enumerate() {
            match &compiled.matcher {
                MatchRule::Domain {
                    host,
                    extended: false,
                    ..
                } if !compiled.pre_matching => {
                    domain_exact
                        .entry(host.clone())
                        .and_modify(|existing: &mut usize| *existing = (*existing).min(idx))
                        .or_insert(idx);
                }
                MatchRule::DomainSuffix {
                    suffix,
                    extended: false,
                    ..
                } if !compiled.pre_matching => domain_suffix.insert(suffix, idx),
                MatchRule::IpCidr {
                    net, no_resolve, ..
                } if !compiled.pre_matching => {
                    cidr.insert(net, idx);
                    if !no_resolve && first_resolving_cidr_rule.is_none() {
                        first_resolving_cidr_rule = Some(idx);
                    }
                }
                _ => {}
            }
        }
        let unindexed_rules = rules
            .iter()
            .enumerate()
            .filter_map(|(idx, compiled)| {
                (!compiled.pre_matching && !is_indexed_rule(&compiled.matcher)).then_some(idx)
            })
            .collect();
        Self {
            rules,
            pre_matching_rules,
            address_dependent_rules,
            scripts,
            script_runtime: Arc::new(std::sync::RwLock::new(None)),
            domain_exact,
            domain_suffix,
            cidr,
            first_resolving_cidr_rule,
            unindexed_rules,
            outbound: Arc::new(RwLock::new(OutboundState::default())),
            dynamic_routes: Arc::new(RwLock::new(BTreeMap::new())),
        }
    }

    pub(crate) fn replace_dynamic_policy_routes(
        &self,
        policy: &str,
        owner: u64,
        mut routes: DynamicPolicyRoutes,
    ) {
        routes.domain_suffixes.sort();
        routes.domain_suffixes.dedup();
        routes.addresses.sort();
        routes.addresses.dedup();
        let mut dynamic = self
            .dynamic_routes
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if routes.domain_suffixes.is_empty() && routes.addresses.is_empty() {
            if dynamic
                .get(policy)
                .is_some_and(|routes| routes.owner == owner)
            {
                dynamic.remove(policy);
            }
        } else {
            dynamic.insert(
                policy.to_string(),
                OwnedDynamicPolicyRoutes { owner, routes },
            );
        }
    }

    pub(crate) fn clear_dynamic_policy_routes(&self, policy: &str, owner: u64) {
        let mut dynamic = self
            .dynamic_routes
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if dynamic
            .get(policy)
            .is_some_and(|routes| routes.owner == owner)
        {
            dynamic.remove(policy);
        }
    }

    fn dynamic_policy(&self, host: &str, ip: Option<IpAddr>) -> Option<String> {
        let routes = self
            .dynamic_routes
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        routes.iter().find_map(|(policy, owned)| {
            (ip.is_some_and(|ip| owned.routes.addresses.binary_search(&ip).is_ok())
                || owned
                    .routes
                    .domain_suffixes
                    .iter()
                    .any(|suffix| domain_suffix_match(host, suffix)))
            .then(|| policy.clone())
        })
    }

    fn dynamic_override(
        &self,
        host: &str,
        ip: Option<IpAddr>,
        resolved_addresses: ResolvedAddresses,
    ) -> Option<MatchDetail> {
        let policy = self.dynamic_policy(host, ip)?;
        Some(MatchDetail {
            policy,
            rule_index: None,
            rule_type: "DYNAMIC-POLICY".into(),
            rule_value: None,
            resolved_ip: ip.map(|address| address.to_string()),
            resolved_addresses,
        })
    }

    /// Return the active process-wide outbound mode and remembered global
    /// policy. A poisoned lock is recovered because routing must remain
    /// available after an unrelated controller panic.
    pub(crate) fn attach_scripts(&self, runtime: Arc<crate::runtime::script::ScriptRuntime>) {
        *self
            .script_runtime
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(runtime);
    }

    pub(crate) fn current_script_runtime(
        &self,
    ) -> Option<Arc<crate::runtime::script::ScriptRuntime>> {
        self.script_runtime
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    pub fn outbound_mode(&self) -> (OutboundMode, Option<String>) {
        let state = self
            .outbound
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        (state.mode, state.global_policy.clone())
    }

    /// Atomically replace the process-wide outbound mode.
    pub(crate) fn set_outbound_mode(&self, mode: OutboundMode, global_policy: Option<String>) {
        *self
            .outbound
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = OutboundState {
            mode,
            global_policy,
        };
    }

    /// Copy runtime mode into a newly compiled snapshot. An absent global
    /// policy cannot be carried into the new policy table, so the replacement
    /// safely resumes rule evaluation and reports the dropped name.
    pub(crate) fn inherit_outbound_mode(
        &self,
        previous: &Self,
        policies: &crate::runtime::policy::PolicyTable,
    ) -> Option<String> {
        let (mode, global_policy) = previous.outbound_mode();
        if mode == OutboundMode::Global
            && global_policy
                .as_deref()
                .is_none_or(|policy| !policies.has_policy(policy))
        {
            self.set_outbound_mode(OutboundMode::Rule, None);
            tracing::warn!(
                policy = global_policy.as_deref().unwrap_or(""),
                "global outbound policy disappeared during reload; resumed rule mode"
            );
            return global_policy;
        }
        self.set_outbound_mode(mode, global_policy);
        None
    }

    fn outbound_override(
        &self,
        ip: Option<IpAddr>,
        resolved_addresses: ResolvedAddresses,
    ) -> Option<MatchDetail> {
        let state = self
            .outbound
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let policy = match state.mode {
            OutboundMode::Rule => return None,
            OutboundMode::Direct => "DIRECT".to_string(),
            OutboundMode::Global => state.global_policy.clone()?,
        };
        Some(MatchDetail {
            policy,
            rule_index: None,
            rule_type: "OUTBOUND-MODE".into(),
            rule_value: Some(state.mode.as_str().into()),
            resolved_ip: ip.map(|address| address.to_string()),
            resolved_addresses,
        })
    }

    /// Lowest-index indexed domain rule (exact or suffix) matching `host`.
    fn domain_index_hit(&self, host: &str) -> Option<usize> {
        let exact = self.domain_exact.get(host).copied();
        let suffix = self.domain_suffix.lowest_match(host);
        match (exact, suffix) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    fn indexed_hit(&self, host: &str, ip: Option<IpAddr>, cidr_start_idx: usize) -> Option<usize> {
        let domain = self.domain_index_hit(host);
        let cidr = ip.and_then(|ip| self.cidr.lowest_match_at_or_after(ip, cidr_start_idx));
        match (domain, cidr) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Evaluate only extracted early-rejection rules using metadata already
    /// known at DNS/TCP-handshake time. This method never performs DNS
    /// resolution and never evaluates the normal rule list a second time.
    pub fn match_pre_matching(
        &self,
        meta: &RequestMeta,
        geoip: Option<&GeoDb>,
    ) -> Option<MatchDetail> {
        if self.outbound_mode().0 != OutboundMode::Rule {
            return None;
        }
        let host = normalize_host(&meta.host);
        let ip = meta.ip.or_else(|| host.parse().ok());
        let resolved_addresses = ip.map_or_else(
            || ResolvedAddresses::Unresolved,
            |address| ResolvedAddresses::resolved([address]),
        );
        let ctx = MatchCtx::new(
            meta,
            geoip,
            &self.scripts,
            self.current_script_runtime(),
            ip,
            &host,
        );
        for &idx in &self.pre_matching_rules {
            let compiled = &self.rules[idx];
            if let Some(detail) = Self::eval_rule(&ctx, idx, compiled, &resolved_addresses) {
                return Some(detail);
            }
        }
        None
    }

    #[allow(dead_code)] // used by unit tests
    pub fn match_policy(&self, req: &RequestMeta) -> String {
        self.match_detail(req, None).policy
    }

    pub async fn match_detail_async(
        &self,
        meta: &mut RequestMeta,
        dns: Option<&DnsResolver>,
        geoip: Option<&GeoDb>,
    ) -> MatchDetail {
        let host_cmp = normalize_host(&meta.host);
        if meta.ip.is_none() {
            meta.ip = host_cmp.parse().ok();
        }
        let mut resolved_addresses = if meta.dns_failed {
            ResolvedAddresses::resolved([])
        } else {
            meta.ip.map_or_else(
                || ResolvedAddresses::Unresolved,
                |ip| ResolvedAddresses::resolved([ip]),
            )
        };
        if let Some(detail) = self.outbound_override(meta.ip, resolved_addresses.clone()) {
            return detail;
        }
        if let Some(detail) = self.dynamic_override(&host_cmp, meta.ip, resolved_addresses.clone())
        {
            return detail;
        }
        if meta.dns_failed {
            return self.dns_failure_detail(meta, geoip, &host_cmp, resolved_addresses);
        }

        // Exact domain and CIDR misses are ruled out by indexes. Merge their
        // lowest matching declaration with unindexed rules, and treat the
        // first resolving CIDR as an ordered event so DNS stays lazy.
        let mut resolve_attempted = meta.ip.is_some();
        let mut resolution_start_idx = 0;
        let mut cidr_start_idx = 0;
        let mut scan_start_idx = 0;
        let mut ctx = MatchCtx::new(
            meta,
            geoip,
            &self.scripts,
            self.current_script_runtime(),
            meta.ip,
            &host_cmp,
        );
        loop {
            let indexed_hit = self.indexed_hit(&host_cmp, meta.ip, cidr_start_idx);
            let resolve_cidr = (!resolve_attempted)
                .then_some(self.first_resolving_cidr_rule)
                .flatten()
                .filter(|idx| *idx >= scan_start_idx);
            let boundary = match (indexed_hit, resolve_cidr) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            let unindexed_start = self
                .unindexed_rules
                .partition_point(|idx| *idx < scan_start_idx);
            let unindexed_end = boundary.map_or(self.unindexed_rules.len(), |hit| {
                self.unindexed_rules.partition_point(|idx| *idx < hit)
            });
            let mut restart = false;
            for &idx in &self.unindexed_rules[unindexed_start..unindexed_end] {
                let compiled = &self.rules[idx];
                if !resolve_attempted
                    && ctx.rule_state(&compiled.matcher) == MatchState::NeedsResolve
                {
                    resolve_attempted = true;
                    resolution_start_idx = idx;
                    cidr_start_idx = idx;
                    drop(ctx);
                    if let Some(dns) = dns {
                        let addresses = dns.resolve(&host_cmp).await;
                        if let Some(detail) = self.apply_dns_result(
                            meta,
                            geoip,
                            &host_cmp,
                            addresses,
                            &mut resolved_addresses,
                        ) {
                            return detail;
                        }
                    }
                    ctx = MatchCtx::new(
                        meta,
                        geoip,
                        &self.scripts,
                        self.current_script_runtime(),
                        meta.ip,
                        &host_cmp,
                    );
                    if let Some(detail) = Self::eval_rule(&ctx, idx, compiled, &resolved_addresses)
                    {
                        return self.retain_compatible_addresses(
                            meta,
                            geoip,
                            &host_cmp,
                            resolution_start_idx,
                            detail,
                            resolved_addresses,
                        );
                    }
                    scan_start_idx = idx + 1;
                    restart = true;
                    break;
                }
                if let Some(detail) = Self::eval_rule(&ctx, idx, compiled, &resolved_addresses) {
                    return self.retain_compatible_addresses(
                        meta,
                        geoip,
                        &host_cmp,
                        resolution_start_idx,
                        detail,
                        resolved_addresses,
                    );
                }
            }
            if restart {
                continue;
            }

            if resolve_cidr.is_some_and(|idx| Some(idx) == boundary) {
                let idx = resolve_cidr.expect("checked above");
                resolve_attempted = true;
                resolution_start_idx = idx;
                cidr_start_idx = idx;
                scan_start_idx = idx;
                drop(ctx);
                if let Some(dns) = dns {
                    let addresses = dns.resolve(&host_cmp).await;
                    if let Some(detail) = self.apply_dns_result(
                        meta,
                        geoip,
                        &host_cmp,
                        addresses,
                        &mut resolved_addresses,
                    ) {
                        return detail;
                    }
                }
                ctx = MatchCtx::new(
                    meta,
                    geoip,
                    &self.scripts,
                    self.current_script_runtime(),
                    meta.ip,
                    &host_cmp,
                );
                continue;
            }

            let Some(hit) = indexed_hit else {
                break;
            };
            if let Some(detail) = Self::eval_rule(&ctx, hit, &self.rules[hit], &resolved_addresses)
            {
                return self.retain_compatible_addresses(
                    meta,
                    geoip,
                    &host_cmp,
                    resolution_start_idx,
                    detail,
                    resolved_addresses,
                );
            }

            // Defensive fallback for unusual literal suffix shapes: if an
            // index candidate does not satisfy the matcher, resume the full
            // ordered scan so a later indexed rule can still win.
            for (idx, compiled) in self.rules.iter().enumerate().skip(hit + 1) {
                if !resolve_attempted
                    && ctx.rule_state(&compiled.matcher) == MatchState::NeedsResolve
                {
                    resolve_attempted = true;
                    resolution_start_idx = idx;
                    drop(ctx);
                    if let Some(dns) = dns {
                        let addresses = dns.resolve(&host_cmp).await;
                        if let Some(detail) = self.apply_dns_result(
                            meta,
                            geoip,
                            &host_cmp,
                            addresses,
                            &mut resolved_addresses,
                        ) {
                            return detail;
                        }
                    }
                    ctx = MatchCtx::new(
                        meta,
                        geoip,
                        &self.scripts,
                        self.current_script_runtime(),
                        meta.ip,
                        &host_cmp,
                    );
                }
                if let Some(detail) = Self::eval_rule(&ctx, idx, compiled, &resolved_addresses) {
                    return self.retain_compatible_addresses(
                        meta,
                        geoip,
                        &host_cmp,
                        resolution_start_idx,
                        detail,
                        resolved_addresses,
                    );
                }
            }
            break;
        }
        let detail = Self::default_detail(meta.ip, resolved_addresses.clone());
        self.retain_compatible_addresses(
            meta,
            geoip,
            &host_cmp,
            resolution_start_idx,
            detail,
            resolved_addresses,
        )
    }

    fn apply_dns_result(
        &self,
        meta: &mut RequestMeta,
        geoip: Option<&GeoDb>,
        host: &str,
        addresses: Vec<IpAddr>,
        resolved_addresses: &mut ResolvedAddresses,
    ) -> Option<MatchDetail> {
        meta.ip = addresses.first().copied();
        meta.dns_failed = addresses.is_empty();
        *resolved_addresses = ResolvedAddresses::resolved(addresses);
        meta.dns_failed
            .then(|| self.dns_failure_detail(meta, geoip, host, resolved_addresses.clone()))
    }

    fn dns_failure_detail(
        &self,
        meta: &RequestMeta,
        geoip: Option<&GeoDb>,
        host: &str,
        resolved_addresses: ResolvedAddresses,
    ) -> MatchDetail {
        let ctx = MatchCtx::new(
            meta,
            geoip,
            &self.scripts,
            self.current_script_runtime(),
            None,
            host,
        );
        self.rules
            .iter()
            .enumerate()
            .find_map(|(idx, compiled)| {
                matches!(
                    compiled.matcher,
                    MatchRule::Final {
                        accepts_dns_failure: true,
                        ..
                    }
                )
                .then(|| Self::eval_rule(&ctx, idx, compiled, &resolved_addresses))
                .flatten()
            })
            .unwrap_or_else(|| Self::default_detail(None, resolved_addresses))
    }

    /// Full match with pre-built meta (preferred by inbound).
    pub async fn match_meta_async(
        &self,
        mut meta: RequestMeta,
        dns: Option<&DnsResolver>,
        geoip: Option<&GeoDb>,
    ) -> MatchDetail {
        self.match_detail_async(&mut meta, dns, geoip).await
    }

    /// Match using only metadata that the caller already resolved.
    ///
    /// Encrypted-DNS endpoint routing uses this entry point after its isolated
    /// bootstrap lookup so an IP rule cannot recurse into encrypted DNS again.
    pub(crate) fn match_meta_without_resolve(
        &self,
        meta: &RequestMeta,
        geoip: Option<&GeoDb>,
    ) -> MatchDetail {
        self.match_detail(meta, geoip)
    }

    /// Match metadata against an isolated, caller-provided DNS result.
    ///
    /// Internal HTTP fetches use system DNS for bootstrap but retain all
    /// same-policy addresses for Happy Eyeballs without recursing into the
    /// profile DNS resolver.
    pub(crate) fn match_meta_with_resolved_addresses(
        &self,
        meta: &RequestMeta,
        geoip: Option<&GeoDb>,
        resolved_addresses: ResolvedAddresses,
    ) -> MatchDetail {
        let host_cmp = normalize_host(&meta.host);
        let ip = meta.ip.or_else(|| host_cmp.parse().ok());
        if let Some(detail) = self.outbound_override(ip, resolved_addresses.clone()) {
            return detail;
        }
        if let Some(detail) = self.dynamic_override(&host_cmp, ip, resolved_addresses.clone()) {
            return detail;
        }
        if meta.dns_failed {
            return self.dns_failure_detail(meta, geoip, &host_cmp, resolved_addresses);
        }
        let indexed_hit = self.indexed_hit(&host_cmp, ip, 0);
        let ctx = MatchCtx::new(
            meta,
            geoip,
            &self.scripts,
            self.current_script_runtime(),
            ip,
            &host_cmp,
        );
        let detail = self
            .match_indexed_candidates(&ctx, indexed_hit, &resolved_addresses)
            .unwrap_or_else(|| Self::default_detail(ip, resolved_addresses.clone()));
        self.retain_compatible_addresses(meta, geoip, &host_cmp, 0, detail, resolved_addresses)
    }

    fn match_detail(&self, meta: &RequestMeta, geoip: Option<&GeoDb>) -> MatchDetail {
        let host_cmp = normalize_host(&meta.host);
        let ip = meta.ip.or_else(|| host_cmp.parse().ok());
        let resolved_addresses = if meta.dns_failed {
            ResolvedAddresses::resolved([])
        } else {
            ip.map_or_else(
                || ResolvedAddresses::Unresolved,
                |ip| ResolvedAddresses::resolved([ip]),
            )
        };
        if let Some(detail) = self.outbound_override(ip, resolved_addresses.clone()) {
            return detail;
        }
        if let Some(detail) = self.dynamic_override(&host_cmp, ip, resolved_addresses.clone()) {
            return detail;
        }
        if meta.dns_failed {
            return self.dns_failure_detail(meta, geoip, &host_cmp, resolved_addresses);
        }
        let indexed_hit = self.indexed_hit(&host_cmp, ip, 0);
        let ctx = MatchCtx::new(
            meta,
            geoip,
            &self.scripts,
            self.current_script_runtime(),
            ip,
            &host_cmp,
        );
        self.match_indexed_candidates(&ctx, indexed_hit, &resolved_addresses)
            .unwrap_or_else(|| Self::default_detail(ip, resolved_addresses))
    }

    fn match_indexed_candidates(
        &self,
        ctx: &MatchCtx<'_>,
        indexed_hit: Option<usize>,
        resolved_addresses: &ResolvedAddresses,
    ) -> Option<MatchDetail> {
        let unindexed_end = indexed_hit.map_or(self.unindexed_rules.len(), |hit| {
            self.unindexed_rules.partition_point(|idx| *idx < hit)
        });
        for &idx in &self.unindexed_rules[..unindexed_end] {
            if let Some(detail) = Self::eval_rule(ctx, idx, &self.rules[idx], resolved_addresses) {
                return Some(detail);
            }
        }
        let hit = indexed_hit?;
        if let Some(detail) = Self::eval_rule(ctx, hit, &self.rules[hit], resolved_addresses) {
            return Some(detail);
        }
        self.rules
            .iter()
            .enumerate()
            .skip(hit + 1)
            .find_map(|(idx, compiled)| Self::eval_rule(ctx, idx, compiled, resolved_addresses))
    }

    fn eval_rule(
        ctx: &MatchCtx,
        idx: usize,
        compiled: &CompiledMatchRule,
        resolved_addresses: &ResolvedAddresses,
    ) -> Option<MatchDetail> {
        let rule = &compiled.matcher;
        if !ctx.rule(rule) {
            return None;
        }
        let policy = rule_policy(rule)?.to_owned();
        Some(MatchDetail {
            policy,
            rule_index: Some(idx),
            rule_type: rule_type_name(rule).into(),
            rule_value: compiled.value.clone(),
            resolved_ip: ctx.ip.map(|i| i.to_string()),
            resolved_addresses: resolved_addresses.clone(),
        })
    }

    fn default_detail(ip: Option<IpAddr>, resolved_addresses: ResolvedAddresses) -> MatchDetail {
        MatchDetail {
            policy: "DIRECT".into(),
            rule_index: None,
            rule_type: "DEFAULT".into(),
            rule_value: None,
            resolved_ip: ip.map(|i| i.to_string()),
            resolved_addresses,
        }
    }

    fn retain_compatible_addresses(
        &self,
        meta: &RequestMeta,
        geoip: Option<&GeoDb>,
        host: &str,
        resolution_start_idx: usize,
        mut detail: MatchDetail,
        resolved_addresses: ResolvedAddresses,
    ) -> MatchDetail {
        let Some(addresses) = resolved_addresses.addresses() else {
            detail.resolved_addresses = resolved_addresses;
            return detail;
        };
        if addresses.len() <= 1 {
            detail.resolved_addresses = resolved_addresses;
            return detail;
        }

        let ctx = MatchCtx::new(
            meta,
            geoip,
            &self.scripts,
            self.current_script_runtime(),
            meta.ip,
            host,
        );
        let plan = self.address_compatibility_plan(&ctx, resolution_start_idx);

        // The first address produced the selected detail and is therefore
        // compatible by construction. For the rest, only destination-IP rules
        // before the first matching address-invariant rule can change policy.
        let compatible =
            std::iter::once(addresses[0]).chain(addresses[1..].iter().copied().filter(|address| {
                let candidate_ctx = ctx.with_ip(*address);
                self.match_policy_borrowed(
                    &candidate_ctx,
                    plan.dependent_rule_indices.iter().copied(),
                    plan.fallback_policy,
                ) == detail.policy
            }));
        detail.resolved_addresses = ResolvedAddresses::resolved(compatible);
        detail
    }

    fn address_compatibility_plan<'a>(
        &'a self,
        ctx: &MatchCtx<'_>,
        start_idx: usize,
    ) -> AddressCompatibilityPlan<'a> {
        let invariant_match = self.first_address_invariant_match(ctx, start_idx);
        let (cutoff_idx, fallback_policy) =
            invariant_match.map_or((self.rules.len(), "DIRECT"), |(idx, compiled)| {
                (
                    idx,
                    rule_policy(&compiled.matcher).expect("a matching rule has a policy"),
                )
            });

        let dependent_start = self
            .address_dependent_rules
            .partition_point(|idx| *idx < start_idx);
        let dependent_end = self
            .address_dependent_rules
            .partition_point(|idx| *idx < cutoff_idx);
        AddressCompatibilityPlan {
            dependent_rule_indices: &self.address_dependent_rules[dependent_start..dependent_end],
            fallback_policy,
        }
    }

    fn first_address_invariant_match<'a>(
        &'a self,
        ctx: &MatchCtx<'_>,
        start_idx: usize,
    ) -> Option<(usize, &'a CompiledMatchRule)> {
        let domain_hit = self.domain_index_hit(ctx.host);
        if domain_hit.is_some_and(|hit| hit < start_idx) {
            return self.rules[start_idx..]
                .iter()
                .enumerate()
                .find(|(_, compiled)| {
                    !rule_depends_on_destination_ip(&compiled.matcher)
                        && ctx.rule(&compiled.matcher)
                })
                .map(|(relative, compiled)| (start_idx + relative, compiled));
        }

        let unindexed_start = self.unindexed_rules.partition_point(|idx| *idx < start_idx);
        let unindexed_end = domain_hit.map_or(self.unindexed_rules.len(), |hit| {
            self.unindexed_rules.partition_point(|idx| *idx < hit)
        });
        for &idx in &self.unindexed_rules[unindexed_start..unindexed_end] {
            let compiled = &self.rules[idx];
            if !rule_depends_on_destination_ip(&compiled.matcher) && ctx.rule(&compiled.matcher) {
                return Some((idx, compiled));
            }
        }

        let hit = domain_hit?;
        let compiled = &self.rules[hit];
        if ctx.rule(&compiled.matcher) {
            return Some((hit, compiled));
        }
        self.rules[hit + 1..]
            .iter()
            .enumerate()
            .find(|(_, compiled)| {
                !rule_depends_on_destination_ip(&compiled.matcher) && ctx.rule(&compiled.matcher)
            })
            .map(|(relative, compiled)| (hit + 1 + relative, compiled))
    }

    /// Match only the supplied rules and return a policy borrowed from the
    /// compiled router, avoiding request metadata and match-detail allocation.
    fn match_policy_borrowed<'a>(
        &'a self,
        ctx: &MatchCtx<'_>,
        rule_indices: impl IntoIterator<Item = usize>,
        fallback_policy: &'a str,
    ) -> &'a str {
        for idx in rule_indices {
            let rule = &self.rules[idx].matcher;
            if ctx.rule(rule) {
                return rule_policy(rule).expect("a matching rule has a policy");
            }
        }
        fallback_policy
    }
}

struct AddressCompatibilityPlan<'a> {
    dependent_rule_indices: &'a [usize],
    fallback_policy: &'a str,
}

#[cfg(feature = "bench-internals")]
#[doc(hidden)]
pub mod bench {
    use super::*;
    use crate::profile::{ParseOptions, parse_str};
    use std::net::Ipv6Addr;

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
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{ParseOptions, parse_str};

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
            &r.scripts,
            r.current_script_runtime(),
            meta.ip,
            &host,
        );
        let plan = r.address_compatibility_plan(&ctx, 2);

        // Index 1 is before resolution, index 8 is after the invariant cutoff,
        // and AND/OR/NOT remain dependent when any child uses destination IP.
        assert_eq!(plan.dependent_rule_indices, &[2, 4, 5, 6]);
        assert_eq!(plan.fallback_policy, "FALLBACK");

        let mut evaluations = 0;
        let policy = r.match_policy_borrowed(
            &ctx,
            plan.dependent_rule_indices
                .iter()
                .copied()
                .inspect(|_| evaluations += 1),
            plan.fallback_policy,
        );
        assert_eq!(policy, "FALLBACK");
        assert_eq!(evaluations, 4);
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
            crate::runtime::outbound::MAX_TCP_DIAL_CANDIDATES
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
        let r =
            router("[Rule]\nAND,((DEVICE-NAME,Living *),(DEST-PORT,443)),MATCH\nFINAL,DIRECT\n");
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
    fn process_name_supports_filename_path_and_bundle_modes() {
        let meta = RequestMeta {
            host: "x.com".into(),
            port: 80,
            process_name: Some("curl".into()),
            process_path: Some("/usr/bin/curl".into()),
            ..Default::default()
        };
        let r = router(
            "[Rule]\nPROCESS-NAME,Curl*,WRONG_CASE\nPROCESS-NAME,/opt/*,WRONG_PATH\nPROCESS-NAME,/usr/bin/,PREFIX\nFINAL,DIRECT\n",
        );
        assert_eq!(r.match_policy(&meta), "PREFIX");

        let exact_path = router("[Rule]\nPROCESS-NAME,/usr/*/curl,PATH\nFINAL,DIRECT\n");
        assert_eq!(exact_path.match_policy(&meta), "PATH");

        let filename = router("[Rule]\nPROCESS-NAME,cu?l,NAME\nFINAL,DIRECT\n");
        assert_eq!(filename.match_policy(&meta), "NAME");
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

        let carrier = router(
            "[Rule]\nCELLULAR-CARRIER,310260,CARRIER\nCELLULAR-RADIO,LTE,RADIO\nFINAL,DIRECT\n",
        );
        assert_eq!(carrier.match_policy(&meta), "CARRIER");

        let radio = router("[Rule]\nCELLULAR-RADIO,LTE,RADIO\nFINAL,DIRECT\n");
        assert_eq!(radio.match_policy(&meta), "RADIO");

        let logical = router(
            "[Rule]\nAND,((CELLULAR-RADIO,LTE),(CELLULAR-CARRIER,310260)),BOTH\nFINAL,DIRECT\n",
        );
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
        assert!(err.to_string().contains("failed to load 1 remote ruleset"));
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

        assert_eq!(router.rules.len(), cidr_count + 2);
        assert_eq!(router.unindexed_rules, [0, cidr_count + 1]);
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

        assert_eq!(router.rules.len(), domain_count + 2);
        assert_eq!(router.unindexed_rules, [0, domain_count + 1]);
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
}
