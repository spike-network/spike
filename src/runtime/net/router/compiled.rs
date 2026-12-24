//! Rule compilation and immutable indexes over already-expanded input.
//! No resource loading, DNS lookup, or script execution happens here.

use crate::profile::{
    ExpandedRule, ExpandedRuleDeclaration, ExpandedSetScope, ParsedRule, RuleGuard,
    parse_rule_line, split_rule_csv,
};
use crate::runtime::domain_pattern::DomainWildcardPattern;
use crate::runtime::network::NetworkExpression;
use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::Range;
use std::path::Path;
use std::sync::Arc;
use tracing::debug;

/// Ordered rules and indexes built together before a router becomes visible.
#[derive(Debug, Clone)]
pub(super) struct CompiledRules {
    rules: Vec<CompiledMatchRule>,
    /// Profile `[Rule]` declarations spanning contiguous ranges of `rules`.
    declarations: Vec<RuleDeclaration>,
    /// Expanded set references spanning contiguous ranges of `rules`.
    set_scopes: Vec<ExpandedSetScope>,
    /// Extracted `pre-matching` rules, kept in original declaration order.
    pub(super) pre_matching_rules: Vec<usize>,
    /// Address-dependent rules that cannot use the plain CIDR index.
    address_dependent_unindexed_rules: Vec<usize>,
    /// Named scripts from `[Script]` (name → body) for SCRIPT rules.
    scripts: HashMap<String, String>,
    /// Plain (non-extended) DOMAIN rules by host → lowest rule index.
    domain_exact: HashMap<String, usize>,
    /// Plain (non-extended) DOMAIN-SUFFIX rules in a reversed-label trie.
    domain_suffix: DomainSuffixTrie,
    /// Plain (non-extended) DOMAIN-KEYWORD rules in an Aho-Corasick index.
    domain_keyword: Option<DomainKeywordIndex>,
    /// Plain IP-CIDR/IP-CIDR6 rules indexed by family, prefix, and network.
    cidr: IpCidrIndex,
    /// First indexed CIDR rule which may initiate lazy DNS resolution.
    pub(super) first_resolving_cidr_rule: Option<usize>,
    /// Sorted indices of rules that cannot be decided by the domain/CIDR
    /// indexes. Matching merges these with the lowest indexed hit, preserving
    /// first-rule ordering without scanning irrelevant exact matchers.
    unindexed_rules: Vec<usize>,
    /// Whether any rule can observe process metadata while matching.
    pub(super) observes_process: bool,
}

/// A `[Rule]` declaration kept for diagnostics after compilation.
///
/// Only the source line is retained and parsed again on demand, and file and
/// module names are shared between declarations, so a large inline rule list
/// is not held a second time next to its compiled rules.
#[derive(Debug, Clone)]
pub struct RuleDeclaration {
    pub(crate) raw: Box<str>,
    pub(crate) line: usize,
    pub(crate) file: Option<Arc<Path>>,
    pub(crate) module: Option<Arc<str>>,
    pub(crate) rules: Range<usize>,
}

impl RuleDeclaration {
    /// Compact every declaration, sharing repeated file and module names.
    pub(super) fn compact_all(declarations: Vec<ExpandedRuleDeclaration>) -> Vec<Self> {
        let mut files: HashMap<std::path::PathBuf, Arc<Path>> = HashMap::new();
        let mut modules: HashMap<String, Arc<str>> = HashMap::new();
        let mut compact = declarations
            .into_iter()
            .map(|declaration| Self {
                raw: declaration.rule.raw.into_boxed_str(),
                line: declaration.line,
                file: declaration.file.map(|file| {
                    Arc::clone(
                        files
                            .entry(file)
                            .or_insert_with_key(|file| Arc::from(file.as_path())),
                    )
                }),
                module: declaration.module.map(|module| {
                    Arc::clone(
                        modules
                            .entry(module)
                            .or_insert_with_key(|module| Arc::from(module.as_str())),
                    )
                }),
                rules: declaration.rules,
            })
            .collect::<Vec<_>>();
        // The in-place collect keeps the larger source allocation.
        compact.shrink_to_fit();
        compact
    }

    /// The declaration's rule, parsed again from its source line.
    pub(crate) fn rule(&self) -> Option<ParsedRule> {
        parse_rule_line(&self.raw).ok()
    }
}

impl CompiledRules {
    pub(super) fn from_expanded_rules(
        expanded: Vec<ExpandedRule>,
        scripts: HashMap<String, String>,
    ) -> Self {
        // A FINAL in a sub-rule list only ends that list.
        let effective_final = expanded.iter().rposition(|expanded| {
            expanded.guard.is_none() && expanded.rule.rtype.eq_ignore_ascii_case("FINAL")
        });
        let mut guards = GuardCache::default();
        let rules: Vec<_> = expanded
            .into_iter()
            .enumerate()
            .map(
                |(
                    idx,
                    ExpandedRule {
                        rule,
                        origin,
                        line,
                        guard,
                        ..
                    },
                )| {
                    let matcher = if guard.is_none()
                        && rule.rtype.eq_ignore_ascii_case("FINAL")
                        && Some(idx) != effective_final
                    {
                        MatchRule::Skip
                    } else {
                        compile_rule(&rule)
                    };
                    CompiledMatchRule {
                        rule_type: rule.rtype.clone(),
                        raw: rule.raw.clone(),
                        origin,
                        line: line.and_then(|line| u32::try_from(line).ok()),
                        value: rule.value.clone(),
                        // Validation rejects `pre-matching` in sub-rule lists.
                        pre_matching: guard.is_none() && has_flag(&rule.flags, "pre-matching"),
                        always_capture: rule
                            .params
                            .iter()
                            .find(|(name, value)| {
                                name.eq_ignore_ascii_case("always-capture")
                                    && !value.trim().is_empty()
                            })
                            .map(|(_, value)| value.trim().to_string()),
                        notification: super::notification::RuleNotification::from_rule(&rule),
                        matcher: match guard {
                            Some(guard) => guards.wrap(matcher, guard),
                            None => matcher,
                        },
                    }
                },
            )
            .collect();
        // The in-place collect keeps the larger source allocation.
        let mut rules = rules;
        rules.shrink_to_fit();
        let pre_matching_rules = rules
            .iter()
            .enumerate()
            .filter_map(|(idx, compiled)| compiled.pre_matching.then_some(idx))
            .collect();
        let (domain_keyword, keywords_indexed) = match DomainKeywordIndex::build(&rules) {
            Ok(index) => (index, true),
            Err(error) => {
                debug!(
                    error = %error,
                    "failed to compile DOMAIN-KEYWORD index; falling back to linear scan"
                );
                (None, false)
            }
        };
        let address_dependent_unindexed_rules = rules
            .iter()
            .enumerate()
            .filter_map(|(idx, compiled)| {
                (!compiled.pre_matching
                    && rule_depends_on_destination_ip(&compiled.matcher)
                    && !is_indexed_rule(&compiled.matcher, keywords_indexed))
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
        domain_exact.shrink_to_fit();
        let unindexed_rules = rules
            .iter()
            .enumerate()
            .filter_map(|(idx, compiled)| {
                (!compiled.pre_matching && !is_indexed_rule(&compiled.matcher, keywords_indexed))
                    .then_some(idx)
            })
            .collect();
        let observes_process = rules
            .iter()
            .any(|compiled| rule_observes_process(&compiled.matcher));
        Self {
            rules,
            declarations: Vec::new(),
            set_scopes: Vec::new(),
            pre_matching_rules,
            address_dependent_unindexed_rules,
            scripts,
            domain_exact,
            domain_suffix,
            domain_keyword,
            cidr,
            first_resolving_cidr_rule,
            unindexed_rules,
            observes_process,
        }
    }

    /// Lowest-index indexed domain rule (exact, suffix, or keyword) matching `host`.
    pub(super) fn domain_index_hit(&self, host: &str) -> Option<usize> {
        let exact = self.domain_exact.get(host).copied();
        let suffix = self.domain_suffix.lowest_match(host);
        let best = match (exact, suffix) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        let keyword = self
            .domain_keyword
            .as_ref()
            .filter(|index| best.is_none_or(|current| index.min_rule_index < current))
            .and_then(|index| index.lowest_match(host));
        match (best, keyword) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    pub(super) fn from_expand_report(
        report: crate::profile::ExpandReport,
        scripts: HashMap<String, String>,
    ) -> Self {
        let mut compiled = Self::from_expanded_rules(report.rules, scripts);
        for declaration in &report.declarations {
            if let Some(notification) =
                super::notification::RuleNotification::from_rule(&declaration.rule)
            {
                for rule in &mut compiled.rules[declaration.rules.clone()] {
                    rule.notification = Some(Arc::clone(&notification));
                }
            }
        }
        compiled.declarations = RuleDeclaration::compact_all(report.declarations);
        compiled.set_scopes = report.set_scopes;
        compiled.set_scopes.shrink_to_fit();
        compiled
    }

    pub(super) fn compile_temporary_rules(&self, expanded: Vec<ExpandedRule>) -> Self {
        Self::from_expanded_rules(expanded, self.scripts.clone())
    }

    pub(super) fn rule_count(&self) -> usize {
        self.rules.len()
    }

    pub(super) fn rule(&self, index: usize) -> Option<&CompiledMatchRule> {
        self.rules.get(index)
    }

    pub(super) fn rule_at(&self, index: usize) -> &CompiledMatchRule {
        &self.rules[index]
    }

    pub(super) fn iter_rules(&self) -> impl Iterator<Item = (usize, &CompiledMatchRule)> {
        self.rules.iter().enumerate()
    }

    pub(super) fn rules_from(
        &self,
        start: usize,
    ) -> impl Iterator<Item = (usize, &CompiledMatchRule)> {
        self.rules
            .get(start..)
            .unwrap_or(&[])
            .iter()
            .enumerate()
            .map(move |(offset, rule)| (start + offset, rule))
    }

    pub(super) fn all_matchable(&self) -> bool {
        self.rules
            .iter()
            .all(|rule| !matches!(rule.matcher, MatchRule::Skip))
    }

    pub(super) fn declaration_for(&self, index: usize) -> Option<&RuleDeclaration> {
        self.declarations
            .iter()
            .find(|declaration| declaration.rules.contains(&index))
    }

    pub(super) fn iter_declarations(&self) -> impl Iterator<Item = &RuleDeclaration> {
        self.declarations.iter()
    }

    pub(super) fn set_scopes_for(&self, index: usize) -> Vec<&ExpandedSetScope> {
        let mut scopes = self
            .set_scopes
            .iter()
            .filter(|scope| scope.rules.contains(&index))
            .collect::<Vec<_>>();
        scopes.sort_by_key(|scope| std::cmp::Reverse(scope.depth));
        scopes
    }

    pub(super) fn script_body(&self, name: &str) -> Option<&str> {
        self.scripts
            .get(name)
            .or_else(|| {
                self.scripts
                    .iter()
                    .find(|(key, _)| key.eq_ignore_ascii_case(name))
                    .map(|(_, value)| value)
            })
            .map(String::as_str)
    }

    pub(super) fn unindexed_in_range(&self, start: usize, end: Option<usize>) -> &[usize] {
        let start_pos = self.unindexed_rules.partition_point(|idx| *idx < start);
        let end_pos = end.map_or(self.unindexed_rules.len(), |hit| {
            self.unindexed_rules.partition_point(|idx| *idx < hit)
        });
        &self.unindexed_rules[start_pos..end_pos]
    }

    pub(super) fn address_dependent_unindexed_in_range(
        &self,
        start: usize,
        cutoff: usize,
    ) -> &[usize] {
        let start_pos = self
            .address_dependent_unindexed_rules
            .partition_point(|idx| *idx < start);
        let end_pos = self
            .address_dependent_unindexed_rules
            .partition_point(|idx| *idx < cutoff);
        &self.address_dependent_unindexed_rules[start_pos..end_pos]
    }

    pub(super) fn cidr_hit_before(
        &self,
        address: IpAddr,
        start_idx: usize,
        cutoff_idx: usize,
    ) -> Option<usize> {
        self.cidr
            .lowest_match_at_or_after(address, start_idx)
            .filter(|idx| *idx < cutoff_idx)
    }

    #[cfg(test)]
    pub(super) fn rules_capacity(&self) -> usize {
        self.rules.capacity()
    }

    #[cfg(test)]
    pub(super) fn declarations(&self) -> &[RuleDeclaration] {
        &self.declarations
    }

    #[cfg(test)]
    pub(super) fn declarations_capacity(&self) -> usize {
        self.declarations.capacity()
    }

    #[cfg(test)]
    pub(super) fn unindexed_rules(&self) -> &[usize] {
        &self.unindexed_rules
    }

    #[cfg(test)]
    pub(super) fn has_domain_keyword_index(&self) -> bool {
        self.domain_keyword.is_some()
    }

    pub(super) fn indexed_hit(
        &self,
        host: &str,
        ip: Option<IpAddr>,
        cidr_start_idx: usize,
    ) -> Option<usize> {
        let domain = self.domain_index_hit(host);
        let cidr = ip.and_then(|ip| self.cidr.lowest_match_at_or_after(ip, cidr_start_idx));
        match (domain, cidr) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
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

/// Multi-pattern substring index mapping hosts to the lowest-index matching
/// plain `DOMAIN-KEYWORD` rule.
///
/// Empty keywords match every host (matching `str::contains("")`) and are
/// tracked separately so the Aho-Corasick automaton only compiles non-empty
/// patterns.
#[derive(Debug, Clone)]
struct DomainKeywordIndex {
    matcher: Option<AhoCorasick>,
    /// Pattern ID -> lowest declaration index for that non-empty keyword.
    rule_indices: Vec<usize>,
    /// Lowest declaration index of any plain `DOMAIN-KEYWORD` with an empty
    /// keyword, which matches every host unconditionally.
    empty_keyword_rule: Option<usize>,
    /// Minimum rule index stored anywhere in this index, enabling early exit.
    min_rule_index: usize,
}

impl DomainKeywordIndex {
    fn build(rules: &[CompiledMatchRule]) -> Result<Option<Self>, aho_corasick::BuildError> {
        let mut seen: HashSet<&str> = HashSet::new();
        let mut patterns: Vec<&str> = Vec::new();
        let mut rule_indices: Vec<usize> = Vec::new();
        let mut empty_keyword_rule: Option<usize> = None;

        for (idx, compiled) in rules.iter().enumerate() {
            if compiled.pre_matching {
                continue;
            }
            if let MatchRule::DomainKeyword {
                keyword,
                extended: false,
                ..
            } = &compiled.matcher
            {
                if keyword.is_empty() {
                    empty_keyword_rule.get_or_insert(idx);
                } else if seen.insert(keyword.as_str()) {
                    patterns.push(keyword.as_str());
                    rule_indices.push(idx);
                }
            }
        }

        if patterns.is_empty() && empty_keyword_rule.is_none() {
            return Ok(None);
        }

        let matcher = if patterns.is_empty() {
            None
        } else {
            Some(
                AhoCorasickBuilder::new()
                    .match_kind(MatchKind::Standard)
                    .build(&patterns)?,
            )
        };
        rule_indices.shrink_to_fit();
        let min_rule_index = [empty_keyword_rule, rule_indices.first().copied()]
            .into_iter()
            .flatten()
            .min()
            .expect("non-empty keyword index has at least one rule");

        Ok(Some(Self {
            matcher,
            rule_indices,
            empty_keyword_rule,
            min_rule_index,
        }))
    }

    /// Lowest rule index among all plain `DOMAIN-KEYWORD` rules matching `host`.
    fn lowest_match(&self, host: &str) -> Option<usize> {
        let mut best = self.empty_keyword_rule;
        if best == Some(self.min_rule_index) {
            return best;
        }
        if let Some(matcher) = &self.matcher {
            for matched in matcher.find_overlapping_iter(host) {
                let idx = self.rule_indices[matched.pattern().as_usize()];
                best = Some(best.map_or(idx, |current| current.min(idx)));
                if idx == self.min_rule_index {
                    break;
                }
            }
        }
        best
    }
}

/// Prefix-indexed CIDR rules. Each network retains declaration indices so an
/// async match can resume at the exact rule which first triggered resolution;
/// an earlier `no-resolve` rule must not become retroactively eligible.
#[derive(Debug, Clone, Default)]
pub(super) struct IpCidrIndex {
    ipv4: Vec<HashMap<u32, Vec<usize>>>,
    ipv6: Vec<HashMap<u128, Vec<usize>>>,
    ipv4_prefixes: Vec<u8>,
    ipv6_prefixes: Vec<u8>,
}

impl IpCidrIndex {
    fn insert(&mut self, net: &IpNet, idx: usize) {
        match net.addr {
            IpAddr::V4(address) => {
                if self.ipv4.is_empty() {
                    self.ipv4.resize_with(33, HashMap::new);
                }
                let networks = &mut self.ipv4[usize::from(net.prefix)];
                if networks.is_empty() {
                    self.ipv4_prefixes.push(net.prefix);
                }
                networks
                    .entry(mask_ipv4(address, net.prefix))
                    .or_default()
                    .push(idx);
            }
            IpAddr::V6(address) => {
                if self.ipv6.is_empty() {
                    self.ipv6.resize_with(129, HashMap::new);
                }
                let networks = &mut self.ipv6[usize::from(net.prefix)];
                if networks.is_empty() {
                    self.ipv6_prefixes.push(net.prefix);
                }
                networks
                    .entry(mask_ipv6(address, net.prefix))
                    .or_default()
                    .push(idx);
            }
        }
    }

    pub(super) fn lowest_match_at_or_after(&self, ip: IpAddr, start_idx: usize) -> Option<usize> {
        let mut best = None;
        match ip {
            IpAddr::V4(address) => {
                for &prefix in &self.ipv4_prefixes {
                    let networks = &self.ipv4[usize::from(prefix)];
                    let key = mask_ipv4(address, prefix);
                    if let Some(indices) = networks.get(&key)
                        && let Some(&idx) =
                            indices.get(indices.partition_point(|idx| *idx < start_idx))
                    {
                        best = Some(best.map_or(idx, |current: usize| current.min(idx)));
                    }
                }
            }
            IpAddr::V6(address) => {
                for &prefix in &self.ipv6_prefixes {
                    let networks = &self.ipv6[usize::from(prefix)];
                    let key = mask_ipv6(address, prefix);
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

#[derive(Debug, Clone)]
pub(super) struct CompiledMatchRule {
    pub(super) matcher: MatchRule,
    pub(super) rule_type: String,
    pub(super) raw: String,
    pub(super) origin: String,
    /// Source line: in the innermost set for set members, else in the profile.
    pub(super) line: Option<u32>,
    pub(super) value: Option<String>,
    pub(super) pre_matching: bool,
    pub(super) always_capture: Option<String>,
    pub(super) notification: Option<std::sync::Arc<super::notification::RuleNotification>>,
}

// --- compiled rules ---

#[derive(Debug, Clone)]
pub(super) enum MatchRule {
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
    DomainRegex {
        re: Regex,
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
    GeoIpUnknown {
        policy: String,
        no_resolve: bool,
    },
    IpAsn {
        asn: u32,
        policy: String,
        no_resolve: bool,
    },
    IpAsnUnknown {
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
        include_children: bool,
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
    /// A rule from a sub-rule list, which matches only while every
    /// condition leading to it matches too.
    Guarded {
        guards: Arc<[MatchCond]>,
        inner: Box<MatchRule>,
    },
    Skip,
}

/// Compiles each sub-rule guard once. Rules sharing a guard are expanded
/// together, so the last guard is the only one worth remembering.
#[derive(Default)]
struct GuardCache {
    last: Option<(Arc<RuleGuard>, Arc<[MatchCond]>)>,
}

impl GuardCache {
    fn wrap(&mut self, inner: MatchRule, guard: Arc<RuleGuard>) -> MatchRule {
        if matches!(inner, MatchRule::Skip) {
            return MatchRule::Skip;
        }
        let guards = match &self.last {
            Some((last, guards)) if Arc::ptr_eq(last, &guard) => Arc::clone(guards),
            _ => {
                let guards: Arc<[MatchCond]> = guard
                    .conditions
                    .iter()
                    .map(|condition| {
                        compile_cond_from_text(condition, InheritedModifiers::default())
                    })
                    .collect();
                self.last = Some((guard, Arc::clone(&guards)));
                guards
            }
        };
        MatchRule::Guarded {
            guards,
            inner: Box::new(inner),
        }
    }
}

/// The rule a sub-rule guard wraps, or the rule itself.
pub(super) fn unguarded(rule: &MatchRule) -> &MatchRule {
    match rule {
        MatchRule::Guarded { inner, .. } => inner,
        rule => rule,
    }
}

/// Condition without policy (logical sub-rules).
#[derive(Debug, Clone)]
pub(super) enum MatchCond {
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
    DomainRegex {
        re: Regex,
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
    GeoIpUnknown {
        no_resolve: bool,
    },
    IpAsn {
        asn: u32,
        no_resolve: bool,
    },
    IpAsnUnknown {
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
        include_children: bool,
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
pub(super) struct IpNet {
    addr: IpAddr,
    prefix: u8,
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

    pub(super) fn contains(&self, ip: IpAddr) -> bool {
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
pub(super) struct PortSet {
    /// Inclusive ranges
    ranges: Vec<(u16, u16)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HostnameType {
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

    pub(super) fn matches(self, host: &str) -> bool {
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

    pub(super) fn contains(&self, port: u16) -> bool {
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
        "DOMAIN-REGEX" => match Regex::new(value) {
            Ok(re) => MatchRule::DomainRegex {
                re,
                policy,
                extended,
            },
            Err(e) => {
                debug!(error = %e, pattern = %value, "bad DOMAIN-REGEX");
                MatchRule::Skip
            }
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
        "GEOIP" if value.trim().eq_ignore_ascii_case("UNKNOWN") => {
            MatchRule::GeoIpUnknown { policy, no_resolve }
        }
        "GEOIP" => MatchRule::GeoIp {
            code: value.trim().to_ascii_uppercase(),
            policy,
            no_resolve,
        },
        "IP-ASN" if value.trim().eq_ignore_ascii_case("UNKNOWN") => {
            MatchRule::IpAsnUnknown { policy, no_resolve }
        }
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
            include_children: has_flag(&rule.flags, "include-children"),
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

/// Source text of each condition `parse_logical_list` compiles from `value`,
/// in the same order and without its surrounding parentheses.
pub(super) fn logical_child_texts(value: &str) -> Vec<String> {
    let s = strip_outer_parens(value.trim());
    if s.starts_with('(') {
        split_paren_groups(s)
            .iter()
            .map(|item| strip_outer_parens(item).to_owned())
            .collect()
    } else {
        vec![s.to_string()]
    }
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
        MatchRule::DomainRegex { re, extended, .. } => MatchCond::DomainRegex { re, extended },
        MatchRule::IpCidr {
            net, no_resolve, ..
        } => MatchCond::IpCidr { net, no_resolve },
        MatchRule::GeoIp {
            code, no_resolve, ..
        } => MatchCond::GeoIp { code, no_resolve },
        MatchRule::GeoIpUnknown { no_resolve, .. } => MatchCond::GeoIpUnknown { no_resolve },
        MatchRule::IpAsn {
            asn, no_resolve, ..
        } => MatchCond::IpAsn { asn, no_resolve },
        MatchRule::IpAsnUnknown { no_resolve, .. } => MatchCond::IpAsnUnknown { no_resolve },
        MatchRule::UserAgent { pattern, .. } => MatchCond::UserAgent { pattern },
        MatchRule::UrlRegex { re, extended, .. } => MatchCond::UrlRegex { re, extended },
        MatchRule::ProcessName {
            pattern,
            include_children,
            ..
        } => MatchCond::ProcessName {
            pattern,
            include_children,
        },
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

fn is_indexed_domain_rule(rule: &MatchRule, keywords_indexed: bool) -> bool {
    matches!(
        rule,
        MatchRule::Domain {
            extended: false,
            ..
        } | MatchRule::DomainSuffix {
            extended: false,
            ..
        }
    ) || (keywords_indexed
        && matches!(
            rule,
            MatchRule::DomainKeyword {
                extended: false,
                ..
            }
        ))
}

fn is_indexed_rule(rule: &MatchRule, keywords_indexed: bool) -> bool {
    is_indexed_domain_rule(rule, keywords_indexed) || matches!(rule, MatchRule::IpCidr { .. })
}

pub(super) fn rule_depends_on_destination_ip(rule: &MatchRule) -> bool {
    match rule {
        MatchRule::IpCidr { .. }
        | MatchRule::GeoIp { .. }
        | MatchRule::GeoIpUnknown { .. }
        | MatchRule::IpAsn { .. }
        | MatchRule::IpAsnUnknown { .. } => true,
        MatchRule::And { children, .. } | MatchRule::Or { children, .. } => {
            children.iter().any(cond_depends_on_destination_ip)
        }
        MatchRule::Not { child, .. } => cond_depends_on_destination_ip(child),
        MatchRule::Guarded { guards, inner } => {
            rule_depends_on_destination_ip(inner)
                || guards.iter().any(cond_depends_on_destination_ip)
        }
        _ => false,
    }
}

fn cond_depends_on_destination_ip(cond: &MatchCond) -> bool {
    match cond {
        MatchCond::IpCidr { .. }
        | MatchCond::GeoIp { .. }
        | MatchCond::GeoIpUnknown { .. }
        | MatchCond::IpAsn { .. }
        | MatchCond::IpAsnUnknown { .. } => true,
        MatchCond::And { children } | MatchCond::Or { children } => {
            children.iter().any(cond_depends_on_destination_ip)
        }
        MatchCond::Not { child } => cond_depends_on_destination_ip(child),
        _ => false,
    }
}

/// SCRIPT rules receive `processPath`, so they count as process consumers.
fn rule_observes_process(rule: &MatchRule) -> bool {
    match rule {
        MatchRule::ProcessName { .. }
        | MatchRule::ProcessPath { .. }
        | MatchRule::ProcessCgroup { .. }
        | MatchRule::Script { .. } => true,
        MatchRule::And { children, .. } | MatchRule::Or { children, .. } => {
            children.iter().any(cond_observes_process)
        }
        MatchRule::Not { child, .. } => cond_observes_process(child),
        MatchRule::Guarded { guards, inner } => {
            rule_observes_process(inner) || guards.iter().any(cond_observes_process)
        }
        _ => false,
    }
}

fn cond_observes_process(cond: &MatchCond) -> bool {
    match cond {
        MatchCond::ProcessName { .. }
        | MatchCond::ProcessPath { .. }
        | MatchCond::ProcessCgroup { .. }
        | MatchCond::Script { .. } => true,
        MatchCond::And { children } | MatchCond::Or { children } => {
            children.iter().any(cond_observes_process)
        }
        MatchCond::Not { child } => cond_observes_process(child),
        _ => false,
    }
}

pub(super) fn rule_script_names(rule: &MatchRule) -> Vec<&str> {
    let mut names = Vec::new();
    let mut pending = Vec::new();
    if let MatchRule::Guarded { guards, .. } = rule {
        pending.extend(guards.iter());
    }
    match unguarded(rule) {
        MatchRule::Script { name, .. } => names.push(name.as_str()),
        MatchRule::And { children, .. } | MatchRule::Or { children, .. } => {
            pending.extend(children)
        }
        MatchRule::Not { child, .. } => pending.push(child.as_ref()),
        _ => {}
    }
    while let Some(condition) = pending.pop() {
        match condition {
            MatchCond::Script { name, .. } => names.push(name.as_str()),
            MatchCond::And { children } | MatchCond::Or { children } => pending.extend(children),
            MatchCond::Not { child } => pending.push(child.as_ref()),
            _ => {}
        }
    }
    names
}

pub(super) fn rule_policy(rule: &MatchRule) -> Option<&str> {
    match rule {
        MatchRule::Domain { policy, .. }
        | MatchRule::DomainSuffix { policy, .. }
        | MatchRule::DomainKeyword { policy, .. }
        | MatchRule::DomainWildcard { policy, .. }
        | MatchRule::DomainRegex { policy, .. }
        | MatchRule::IpCidr { policy, .. }
        | MatchRule::GeoIp { policy, .. }
        | MatchRule::GeoIpUnknown { policy, .. }
        | MatchRule::IpAsn { policy, .. }
        | MatchRule::IpAsnUnknown { policy, .. }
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
        MatchRule::Guarded { inner, .. } => rule_policy(inner),
        MatchRule::Skip => None,
    }
}

pub(super) fn rule_type_name(r: &MatchRule) -> &'static str {
    match r {
        MatchRule::Domain { .. } => "DOMAIN",
        MatchRule::DomainSuffix { .. } => "DOMAIN-SUFFIX",
        MatchRule::DomainKeyword { .. } => "DOMAIN-KEYWORD",
        MatchRule::DomainWildcard { .. } => "DOMAIN-WILDCARD",
        MatchRule::DomainRegex { .. } => "DOMAIN-REGEX",
        MatchRule::IpCidr { .. } => "IP-CIDR",
        MatchRule::GeoIp { .. } | MatchRule::GeoIpUnknown { .. } => "GEOIP",
        MatchRule::IpAsn { .. } | MatchRule::IpAsnUnknown { .. } => "IP-ASN",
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
        MatchRule::Guarded { inner, .. } => rule_type_name(inner),
        MatchRule::Skip => "SKIP",
    }
}
