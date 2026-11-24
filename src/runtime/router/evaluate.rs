//! Ordered rule evaluation, including lazy DNS and script coordination.

use super::compiled::{
    CompiledMatchRule, MatchCond, MatchRule, logical_child_texts, rule_depends_on_destination_ip,
    rule_policy, rule_type_name,
};
use super::{MatchDetail, OutboundMode, RequestMeta, Router, TemporaryRuleState};
use crate::runtime::dns::DnsResolver;
use crate::runtime::geoip::GeoDb;
use crate::runtime::network::NetworkExpression;
use crate::runtime::outbound::ResolvedAddresses;
use crate::runtime::process_path::{HOST_PATHS, PathStyle};
use regex::Regex;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use tracing::debug;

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

pub(super) fn glob_match_with_case(
    pattern: &str,
    text: &str,
    ascii_case_insensitive: bool,
) -> bool {
    // Simple * and ? glob. ASCII input, the common case, is matched on bytes
    // without allocating.
    if pattern.is_ascii() && text.is_ascii() {
        return glob_match_units(pattern.as_bytes(), text.as_bytes(), b'*', b'?', |p, t| {
            p == t || (ascii_case_insensitive && p.eq_ignore_ascii_case(&t))
        });
    }
    let pattern: Vec<char> = pattern.chars().collect();
    let text: Vec<char> = text.chars().collect();
    glob_match_units(&pattern, &text, '*', '?', |p, t| {
        p == t || (ascii_case_insensitive && p.eq_ignore_ascii_case(&t))
    })
}

fn glob_match_units<T: Copy + Eq>(
    p: &[T],
    t: &[T],
    any: T,
    one: T,
    equal: impl Fn(T, T) -> bool,
) -> bool {
    let mut i = 0;
    let mut j = 0;
    let mut star = None;
    let mut match_i = 0;
    while j < t.len() {
        if i < p.len() && (p[i] == one || equal(p[i], t[j])) {
            i += 1;
            j += 1;
        } else if i < p.len() && p[i] == any {
            if i + 1 == p.len() {
                // A trailing `*` matches whatever text remains.
                return true;
            }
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
    p[i..].iter().all(|&unit| unit == any)
}

fn glob_match(pattern: &str, text: &str) -> bool {
    glob_match_with_case(pattern, text, true)
}

fn case_sensitive_glob_match(pattern: &str, text: &str) -> bool {
    glob_match_with_case(pattern, text, false)
}

fn process_name_match(pattern: &str, include_children: bool, meta: &RequestMeta) -> bool {
    process_name_match_in(HOST_PATHS, pattern, meta)
        || include_children
            && meta.process_origins.iter().any(|origin| {
                identity_name_match(
                    HOST_PATHS,
                    pattern,
                    origin.name.as_deref(),
                    origin.path.as_deref(),
                )
            })
}

/// An absolute pattern matches the executable path, as a prefix when it ends
/// with a separator; any other pattern matches the executable name. Both forms
/// ignore case on every platform while retaining host separator semantics.
pub(super) fn process_name_match_in(style: PathStyle, pattern: &str, meta: &RequestMeta) -> bool {
    identity_name_match(
        style,
        pattern,
        meta.process_name.as_deref(),
        meta.process_path.as_deref(),
    )
}

fn identity_name_match(
    style: PathStyle,
    pattern: &str,
    name: Option<&str>,
    path: Option<&str>,
) -> bool {
    if style.is_absolute(pattern) {
        return path.is_some_and(|path| {
            if pattern.ends_with(|character| style.is_separator(character)) {
                style.starts_with(path, pattern)
            } else {
                process_glob_match(style, pattern, path)
            }
        });
    }
    name.is_some_and(|name| process_glob_match(PathStyle::Windows, pattern, name))
}

fn process_glob_match(style: PathStyle, pattern: &str, text: &str) -> bool {
    match style {
        PathStyle::Posix => glob_match(pattern, text),
        PathStyle::Windows => {
            let pattern: Vec<char> = pattern.chars().collect();
            let text: Vec<char> = text.chars().collect();
            glob_match_units(&pattern, &text, '*', '?', |first, second| {
                style.same(first, second)
            })
        }
    }
}

fn domain_match(host: &str, rule: &str) -> bool {
    host == rule
}

pub(super) fn domain_suffix_match(host: &str, suffix: &str) -> bool {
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

fn request_network(
    meta: &RequestMeta,
    fallback: Option<&crate::profile::SubnetNetwork>,
) -> crate::runtime::network::NetworkSnapshot {
    let mut network = meta
        .network
        .clone()
        .or_else(|| fallback.cloned())
        .unwrap_or_else(crate::runtime::network::current);
    if let Some(ssid) = meta.network_ssid.as_deref().filter(|ssid| !ssid.is_empty()) {
        network.ssid = Some(ssid.to_string());
        network.network_type = Some(crate::runtime::network::NetworkType::Wifi);
    }
    network
}

fn subnet_match(
    expr: &Option<NetworkExpression>,
    meta: &RequestMeta,
    network: Option<&crate::profile::SubnetNetwork>,
) -> bool {
    let Some(expr) = expr else {
        return false;
    };
    let network = request_network(meta, network);
    expr.matches(&network)
}

fn cellular_radio_match(
    expected: &str,
    meta: &RequestMeta,
    network: Option<&crate::profile::SubnetNetwork>,
) -> bool {
    let network = request_network(meta, network);
    network.network_type != Some(crate::runtime::network::NetworkType::Wifi)
        && network.cellular_radio.as_deref() == Some(expected)
}

fn cellular_carrier_match(
    expected: &str,
    meta: &RequestMeta,
    network: Option<&crate::profile::SubnetNetwork>,
) -> bool {
    let network = request_network(meta, network);
    network.network_type != Some(crate::runtime::network::NetworkType::Wifi)
        && network.mccmnc.as_deref() == Some(expected)
}

/// The verdict of a body that is a single constant statement. Any other body
/// needs a script engine, so text that merely contains such a statement is
/// not a constant.
fn constant_script_body(body: &str) -> Option<bool> {
    let body = body.trim().to_ascii_lowercase();
    match body.as_str() {
        "true" | "$done(true)" | "$done(true);" | "return true" | "return true;" => Some(true),
        "false" | "$done(false)" | "$done(false);" | "return false" | "return false;" => {
            Some(false)
        }
        _ => None,
    }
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
    if let Some(matched) = constant_script_body(body) {
        return matched;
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

pub(super) struct MatchCtx<'a> {
    meta: &'a RequestMeta,
    network: Option<&'a crate::profile::SubnetNetwork>,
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
    /// OR conditions that matched, keyed by their children's address, with
    /// the index of the child that matched. Empty unless an OR matches.
    or_choices: std::cell::RefCell<Vec<(usize, usize)>>,
}

impl<'a> MatchCtx<'a> {
    pub(super) fn new(
        meta: &'a RequestMeta,
        geoip: Option<&'a GeoDb>,
        scripts: &'a HashMap<String, String>,
        script_runtime: Option<Arc<crate::runtime::script::ScriptRuntime>>,
        ip: Option<IpAddr>,
        host: &'a str,
        network: Option<&'a crate::profile::SubnetNetwork>,
    ) -> Self {
        Self {
            meta,
            network,
            geoip,
            scripts,
            script_runtime,
            ip,
            host,
            geo_country: std::cell::RefCell::new(None),
            geo_asn: std::cell::RefCell::new(None),
            or_choices: std::cell::RefCell::new(Vec::new()),
        }
    }

    pub(super) fn with_ip(&self, ip: IpAddr) -> MatchCtx<'_> {
        MatchCtx {
            meta: self.meta,
            network: self.network,
            geoip: self.geoip,
            scripts: self.scripts,
            script_runtime: self.script_runtime.clone(),
            ip: Some(ip),
            host: self.host,
            // Different address: cached lookups no longer apply.
            geo_country: std::cell::RefCell::new(None),
            geo_asn: std::cell::RefCell::new(None),
            or_choices: std::cell::RefCell::new(Vec::new()),
        }
    }

    fn effective_ip(&self) -> Option<IpAddr> {
        self.ip.or(self.meta.ip)
    }

    fn country_matches(&self, matches: impl FnOnce(Option<&str>) -> bool) -> bool {
        let mut cache = self.geo_country.borrow_mut();
        if cache.is_none() {
            *cache = Some(
                self.effective_ip()
                    .zip(self.geoip)
                    .and_then(|(ip, geo)| geo.country_code(ip)),
            );
        }
        matches(cache.as_ref().and_then(|country| country.as_deref()))
    }

    fn country_is(&self, expected: &str) -> bool {
        self.country_matches(|country| country == Some(expected))
    }

    fn country_unknown(&self) -> bool {
        self.effective_ip().is_some()
            && self.geoip.is_some_and(GeoDb::country_loaded)
            && self.country_matches(|country| country.is_none())
    }

    fn asn_unknown(&self) -> bool {
        self.effective_ip().is_some()
            && self.geoip.is_some_and(GeoDb::asn_loaded)
            && self.asn().is_none()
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
            MatchCond::GeoIp { code, no_resolve } => {
                self.ip_match_state(*no_resolve, |_| self.country_is(code))
            }
            MatchCond::GeoIpUnknown { no_resolve } => {
                self.ip_match_state(*no_resolve, |_| self.country_unknown())
            }
            MatchCond::IpAsn { asn, no_resolve } => {
                self.ip_match_state(*no_resolve, |_| self.asn() == Some(*asn))
            }
            MatchCond::IpAsnUnknown { no_resolve } => {
                self.ip_match_state(*no_resolve, |_| self.asn_unknown())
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
            MatchCond::ProcessName {
                pattern,
                include_children,
            } => MatchState::from_bool(process_name_match(pattern, *include_children, self.meta)),
            MatchCond::ProcessPath { pattern } => MatchState::from_bool(
                self.meta
                    .process_path
                    .as_ref()
                    .is_some_and(|path| process_glob_match(HOST_PATHS, pattern, path)),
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
                MatchState::from_bool(cellular_radio_match(radio, self.meta, self.network))
            }
            MatchCond::CellularCarrier { carrier } => {
                MatchState::from_bool(cellular_carrier_match(carrier, self.meta, self.network))
            }
            MatchCond::Subnet { expr } => {
                MatchState::from_bool(subnet_match(expr, self.meta, self.network))
            }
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
        for (index, child) in children.iter().enumerate() {
            match self.cond_state(child) {
                MatchState::Matched => {
                    self.or_choices
                        .borrow_mut()
                        .push((children.as_ptr() as usize, index));
                    return MatchState::Matched;
                }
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
            } => self.ip_match_state(*no_resolve, |_| self.country_is(code)),
            MatchRule::GeoIpUnknown { no_resolve, .. } => {
                self.ip_match_state(*no_resolve, |_| self.country_unknown())
            }
            MatchRule::IpAsn {
                asn, no_resolve, ..
            } => self.ip_match_state(*no_resolve, |_| self.asn() == Some(*asn)),
            MatchRule::IpAsnUnknown { no_resolve, .. } => {
                self.ip_match_state(*no_resolve, |_| self.asn_unknown())
            }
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

    /// Sub-rules of a matched logical rule that took part in the match:
    /// every AND child and the OR child that matched, expanded through nested
    /// AND/OR. A NOT is listed as itself, never the branch it negates.
    fn matched_sub_rules(&self, r: &MatchRule, value: &str) -> Vec<String> {
        let mut matched = Vec::new();
        match r {
            MatchRule::And { children, .. } => {
                self.matched_children(children, value, false, &mut matched)
            }
            MatchRule::Or { children, .. } => {
                self.matched_children(children, value, true, &mut matched)
            }
            _ => {}
        }
        matched
    }

    fn matched_children(
        &self,
        children: &[MatchCond],
        value: &str,
        any: bool,
        matched: &mut Vec<String>,
    ) {
        let texts = logical_child_texts(value);
        if !any {
            for (child, text) in children.iter().zip(&texts) {
                self.matched_cond(child, text, matched);
            }
            return;
        }
        let key = children.as_ptr() as usize;
        let chosen = self
            .or_choices
            .borrow()
            .iter()
            .rev()
            .find(|(choice, _)| *choice == key)
            .map(|(_, index)| *index);
        if let Some((child, text)) =
            chosen.and_then(|index| children.get(index).zip(texts.get(index)))
        {
            self.matched_cond(child, text, matched);
        }
    }

    fn matched_cond(&self, cond: &MatchCond, text: &str, matched: &mut Vec<String>) {
        let value = || text.split_once(',').map_or("", |(_, value)| value.trim());
        match cond {
            MatchCond::And { children } => self.matched_children(children, value(), false, matched),
            MatchCond::Or { children } => self.matched_children(children, value(), true, matched),
            _ => matched.push(text.to_owned()),
        }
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
            MatchRule::GeoIp { code, .. } => self.country_is(code),
            MatchRule::GeoIpUnknown { .. } => self.country_unknown(),
            MatchRule::IpAsn { asn, .. } => self.asn() == Some(*asn),
            MatchRule::IpAsnUnknown { .. } => self.asn_unknown(),
            MatchRule::UserAgent { pattern, .. } => self
                .meta
                .user_agent
                .as_ref()
                .map(|ua| case_sensitive_glob_match(pattern, ua))
                .unwrap_or(false),
            MatchRule::UrlRegex { re, extended, .. } => self.url_regex_match(re, *extended),
            MatchRule::ProcessName {
                pattern,
                include_children,
                ..
            } => process_name_match(pattern, *include_children, self.meta),
            MatchRule::ProcessPath { pattern, .. } => self
                .meta
                .process_path
                .as_ref()
                .is_some_and(|path| process_glob_match(HOST_PATHS, pattern, path)),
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
            MatchRule::CellularRadio { radio, .. } => {
                cellular_radio_match(radio, self.meta, self.network)
            }
            MatchRule::CellularCarrier { carrier, .. } => {
                cellular_carrier_match(carrier, self.meta, self.network)
            }
            MatchRule::Subnet { expr, .. } => subnet_match(expr, self.meta, self.network),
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

/// Borrows when the trimmed host is already lowercase, the common case.
pub(super) fn normalize_host(host: &str) -> std::borrow::Cow<'_, str> {
    let trimmed = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    if trimmed.bytes().any(|byte| byte.is_ascii_uppercase()) {
        trimmed.to_ascii_lowercase().into()
    } else {
        trimmed.into()
    }
}

impl Router {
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
        if let Some((temporary, rules)) = self.temporary_matcher()
            && let Some(detail) = temporary.match_pre_matching(meta, geoip)
        {
            return Some(Self::temporary_detail(detail, &rules));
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
            &self.compiled.scripts,
            self.current_script_runtime(),
            ip,
            &host,
            self.network_context.as_deref(),
        );
        for &idx in &self.compiled.pre_matching_rules {
            let compiled = &self.compiled.rules[idx];
            if let Some(detail) = Self::eval_rule(&ctx, idx, compiled, &resolved_addresses) {
                return Some(detail);
            }
        }
        None
    }

    #[cfg(any(test, feature = "test-support", feature = "bench-internals"))]
    pub fn match_policy(&self, req: &RequestMeta) -> String {
        self.match_detail(req, None).policy
    }

    pub async fn match_detail_async(
        &self,
        meta: &mut RequestMeta,
        dns: Option<&DnsResolver>,
        geoip: Option<&GeoDb>,
    ) -> MatchDetail {
        // `meta` is rewritten below, so the comparison host cannot borrow it.
        let host_cmp = normalize_host(&meta.host).into_owned();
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
        if let Some((temporary, rules)) = self.temporary_matcher() {
            let mut candidate = meta.clone();
            let detail = Box::pin(temporary.match_detail_async(&mut candidate, dns, geoip)).await;
            *meta = candidate;
            if detail.rule_index.is_some() {
                return Self::temporary_detail(detail, &rules);
            }
            resolved_addresses = detail.resolved_addresses;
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
            &self.compiled.scripts,
            self.current_script_runtime(),
            meta.ip,
            &host_cmp,
            self.network_context.as_deref(),
        );
        loop {
            let indexed_hit = self
                .compiled
                .indexed_hit(&host_cmp, meta.ip, cidr_start_idx);
            let resolve_cidr = (!resolve_attempted)
                .then_some(self.compiled.first_resolving_cidr_rule)
                .flatten()
                .filter(|idx| *idx >= scan_start_idx);
            let boundary = match (indexed_hit, resolve_cidr) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            let unindexed_start = self
                .compiled
                .unindexed_rules
                .partition_point(|idx| *idx < scan_start_idx);
            let unindexed_end = boundary.map_or(self.compiled.unindexed_rules.len(), |hit| {
                self.compiled
                    .unindexed_rules
                    .partition_point(|idx| *idx < hit)
            });
            let mut restart = false;
            for &idx in &self.compiled.unindexed_rules[unindexed_start..unindexed_end] {
                let compiled = &self.compiled.rules[idx];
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
                        &self.compiled.scripts,
                        self.current_script_runtime(),
                        meta.ip,
                        &host_cmp,
                        self.network_context.as_deref(),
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
                    &self.compiled.scripts,
                    self.current_script_runtime(),
                    meta.ip,
                    &host_cmp,
                    self.network_context.as_deref(),
                );
                continue;
            }

            let Some(hit) = indexed_hit else {
                break;
            };
            if let Some(detail) =
                Self::eval_rule(&ctx, hit, &self.compiled.rules[hit], &resolved_addresses)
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
            for (idx, compiled) in self.compiled.rules.iter().enumerate().skip(hit + 1) {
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
                        &self.compiled.scripts,
                        self.current_script_runtime(),
                        meta.ip,
                        &host_cmp,
                        self.network_context.as_deref(),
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
            &self.compiled.scripts,
            self.current_script_runtime(),
            None,
            host,
            self.network_context.as_deref(),
        );
        self.compiled
            .rules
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
        if let Some((temporary, rules)) = self.temporary_matcher() {
            let detail = temporary.match_meta_with_resolved_addresses(
                meta,
                geoip,
                resolved_addresses.clone(),
            );
            if detail.rule_index.is_some() {
                return Self::temporary_detail(detail, &rules);
            }
        }
        if let Some(detail) = self.dynamic_override(&host_cmp, ip, resolved_addresses.clone()) {
            return detail;
        }
        if meta.dns_failed {
            return self.dns_failure_detail(meta, geoip, &host_cmp, resolved_addresses);
        }
        let indexed_hit = self.compiled.indexed_hit(&host_cmp, ip, 0);
        let ctx = MatchCtx::new(
            meta,
            geoip,
            &self.compiled.scripts,
            self.current_script_runtime(),
            ip,
            &host_cmp,
            self.network_context.as_deref(),
        );
        let detail = self
            .match_indexed_candidates(&ctx, indexed_hit, &resolved_addresses)
            .unwrap_or_else(|| Self::default_detail(ip, resolved_addresses.clone()));
        self.retain_compatible_addresses(meta, geoip, &host_cmp, 0, detail, resolved_addresses)
    }

    pub fn match_detail(&self, meta: &RequestMeta, geoip: Option<&GeoDb>) -> MatchDetail {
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
        if let Some((temporary, rules)) = self.temporary_matcher() {
            let detail = temporary.match_detail(meta, geoip);
            if detail.rule_index.is_some() {
                return Self::temporary_detail(detail, &rules);
            }
        }
        if let Some(detail) = self.dynamic_override(&host_cmp, ip, resolved_addresses.clone()) {
            return detail;
        }
        if meta.dns_failed {
            return self.dns_failure_detail(meta, geoip, &host_cmp, resolved_addresses);
        }
        let indexed_hit = self.compiled.indexed_hit(&host_cmp, ip, 0);
        let ctx = MatchCtx::new(
            meta,
            geoip,
            &self.compiled.scripts,
            self.current_script_runtime(),
            ip,
            &host_cmp,
            self.network_context.as_deref(),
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
        let unindexed_end = indexed_hit.map_or(self.compiled.unindexed_rules.len(), |hit| {
            self.compiled
                .unindexed_rules
                .partition_point(|idx| *idx < hit)
        });
        for &idx in &self.compiled.unindexed_rules[..unindexed_end] {
            if let Some(detail) =
                Self::eval_rule(ctx, idx, &self.compiled.rules[idx], resolved_addresses)
            {
                return Some(detail);
            }
        }
        let hit = indexed_hit?;
        if let Some(detail) =
            Self::eval_rule(ctx, hit, &self.compiled.rules[hit], resolved_addresses)
        {
            return Some(detail);
        }
        self.compiled
            .rules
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
        let matched_sub_rules = match (rule, compiled.value.as_deref()) {
            (MatchRule::And { .. } | MatchRule::Or { .. }, Some(value)) => {
                ctx.matched_sub_rules(rule, value)
            }
            _ => Vec::new(),
        };
        Some(MatchDetail {
            policy,
            always_capture: compiled.always_capture.clone(),
            rule_index: Some(idx),
            temporary_rule_id: None,
            temporary_rule_hits: None,
            notification: compiled.notification.clone(),
            rule_type: rule_type_name(rule).into(),
            rule_value: compiled.value.clone(),
            matched_sub_rules,
            resolved_ip: ctx.ip.map(|i| i.to_string()),
            resolved_addresses: resolved_addresses.clone(),
        })
    }

    fn default_detail(ip: Option<IpAddr>, resolved_addresses: ResolvedAddresses) -> MatchDetail {
        MatchDetail {
            policy: "DIRECT".into(),
            always_capture: None,
            rule_index: None,
            temporary_rule_id: None,
            temporary_rule_hits: None,
            notification: None,
            rule_type: "DEFAULT".into(),
            rule_value: None,
            matched_sub_rules: Vec::new(),
            resolved_ip: ip.map(|i| i.to_string()),
            resolved_addresses,
        }
    }

    fn temporary_detail(mut detail: MatchDetail, rules: &TemporaryRuleState) -> MatchDetail {
        detail.temporary_rule_id = detail
            .rule_index
            .and_then(|index| rules.entries.get(index).map(|entry| entry.id));
        detail.temporary_rule_hits = detail
            .temporary_rule_id
            .and_then(|id| rules.hits.get(&id).cloned());
        detail.rule_type = format!("TEMP-{}", detail.rule_type);
        if let Some(first) = detail
            .resolved_addresses
            .addresses()
            .and_then(|addresses| addresses.first())
            .copied()
        {
            detail.resolved_addresses = ResolvedAddresses::resolved([first]);
        }
        detail
    }

    pub(super) fn retain_compatible_addresses(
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
            &self.compiled.scripts,
            self.current_script_runtime(),
            meta.ip,
            host,
            self.network_context.as_deref(),
        );
        let plan = self.address_compatibility_plan(&ctx, resolution_start_idx);

        // The first address produced the selected detail and is therefore
        // compatible by construction. For the rest, only destination-IP rules
        // before the first matching address-invariant rule can change policy.
        let compatible =
            std::iter::once(addresses[0]).chain(addresses[1..].iter().copied().filter(|address| {
                let candidate_ctx = ctx.with_ip(*address);
                self.match_address_policy(&candidate_ctx, &plan, *address) == detail.policy
            }));
        detail.resolved_addresses = ResolvedAddresses::resolved(compatible);
        detail
    }

    pub(super) fn address_compatibility_plan<'a>(
        &'a self,
        ctx: &MatchCtx<'_>,
        start_idx: usize,
    ) -> AddressCompatibilityPlan<'a> {
        let invariant_match = self.first_address_invariant_match(ctx, start_idx);
        let (cutoff_idx, fallback_policy) =
            invariant_match.map_or((self.compiled.rules.len(), "DIRECT"), |(idx, compiled)| {
                (
                    idx,
                    rule_policy(&compiled.matcher).expect("a matching rule has a policy"),
                )
            });

        let dependent_start = self
            .compiled
            .address_dependent_unindexed_rules
            .partition_point(|idx| *idx < start_idx);
        let dependent_end = self
            .compiled
            .address_dependent_unindexed_rules
            .partition_point(|idx| *idx < cutoff_idx);
        AddressCompatibilityPlan {
            start_idx,
            cutoff_idx,
            dependent_unindexed_rule_indices: &self.compiled.address_dependent_unindexed_rules
                [dependent_start..dependent_end],
            fallback_policy,
        }
    }

    pub(super) fn match_address_policy<'a>(
        &'a self,
        ctx: &MatchCtx<'_>,
        plan: &AddressCompatibilityPlan<'a>,
        address: IpAddr,
    ) -> &'a str {
        let cidr_hit = self
            .compiled
            .cidr
            .lowest_match_at_or_after(address, plan.start_idx)
            .filter(|idx| *idx < plan.cutoff_idx);
        let unindexed_end = cidr_hit.map_or(plan.dependent_unindexed_rule_indices.len(), |hit| {
            plan.dependent_unindexed_rule_indices
                .partition_point(|idx| *idx < hit)
        });
        if let Some(policy) = self.match_policy_borrowed(
            ctx,
            plan.dependent_unindexed_rule_indices[..unindexed_end]
                .iter()
                .copied(),
        ) {
            return policy;
        }
        if let Some(hit) = cidr_hit {
            let rule = &self.compiled.rules[hit].matcher;
            if ctx.rule(rule) {
                return rule_policy(rule).expect("an indexed CIDR rule has a policy");
            }
        }
        plan.fallback_policy
    }

    fn first_address_invariant_match<'a>(
        &'a self,
        ctx: &MatchCtx<'_>,
        start_idx: usize,
    ) -> Option<(usize, &'a CompiledMatchRule)> {
        let domain_hit = self.compiled.domain_index_hit(ctx.host);
        if domain_hit.is_some_and(|hit| hit < start_idx) {
            return self.compiled.rules[start_idx..]
                .iter()
                .enumerate()
                .find(|(_, compiled)| {
                    !rule_depends_on_destination_ip(&compiled.matcher)
                        && ctx.rule(&compiled.matcher)
                })
                .map(|(relative, compiled)| (start_idx + relative, compiled));
        }

        let unindexed_start = self
            .compiled
            .unindexed_rules
            .partition_point(|idx| *idx < start_idx);
        let unindexed_end = domain_hit.map_or(self.compiled.unindexed_rules.len(), |hit| {
            self.compiled
                .unindexed_rules
                .partition_point(|idx| *idx < hit)
        });
        for &idx in &self.compiled.unindexed_rules[unindexed_start..unindexed_end] {
            let compiled = &self.compiled.rules[idx];
            if !rule_depends_on_destination_ip(&compiled.matcher) && ctx.rule(&compiled.matcher) {
                return Some((idx, compiled));
            }
        }

        let hit = domain_hit?;
        let compiled = &self.compiled.rules[hit];
        if ctx.rule(&compiled.matcher) {
            return Some((hit, compiled));
        }
        self.compiled.rules[hit + 1..]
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
    ) -> Option<&'a str> {
        for idx in rule_indices {
            let rule = &self.compiled.rules[idx].matcher;
            if ctx.rule(rule) {
                return Some(rule_policy(rule).expect("a matching rule has a policy"));
            }
        }
        None
    }
}

pub(super) struct AddressCompatibilityPlan<'a> {
    pub(super) start_idx: usize,
    pub(super) cutoff_idx: usize,
    pub(super) dependent_unindexed_rule_indices: &'a [usize],
    pub(super) fallback_policy: &'a str,
}

#[cfg(test)]
mod constant_script_tests {
    use super::*;

    fn fallback(body: &str) -> bool {
        let scripts = HashMap::from([("gate".to_string(), body.to_string())]);
        let meta = RequestMeta {
            host: "example.test".into(),
            port: 443,
            ..RequestMeta::default()
        };
        script_match(None, &scripts, "gate", &meta)
    }

    #[test]
    fn constant_statements_decide_without_an_engine() {
        for body in ["true", " $done(true); ", "RETURN TRUE", "return true;"] {
            assert!(fallback(body), "{body}");
        }
        for body in ["false", "$done(false)", "return false;"] {
            assert!(!fallback(body), "{body}");
        }
    }

    #[test]
    fn a_body_that_only_contains_a_constant_statement_does_not_match() {
        for body in [
            "if ($request.hostname === 'example.test') { $done(false) } else { $done(true) }",
            "// return true\n$done({ matched: false })",
            "function check() { return true }",
        ] {
            assert_eq!(constant_script_body(body), None, "{body}");
            assert!(!fallback(body), "{body}");
        }
    }
}
