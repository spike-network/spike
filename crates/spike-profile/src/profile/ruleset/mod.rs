//! RULE-SET / DOMAIN-SET loading and expansion.
//!
//! - RULE-SET file: one rule per line **without** policy (`DOMAIN,example.com`)
//! - DOMAIN-SET file: one domain/IP per line; leading `.` ⇒ suffix match
//! - Inline: `[Ruleset Name]` referenced as `RULE-SET,Name,POLICY`
//! - Built-ins: `SYSTEM`, `LAN` (not expanded from disk)
//! - Remote `http(s)://` URLs: fetched when `remote_texts` is provided (runtime)
//! - `GEOSITE,CATEGORY,POLICY`: the category's domains in the `geosite-url`
//!   database, when the runtime provides it in `geosite`

use crate::profile::ast::{Entry, Profile};
use crate::profile::diag::{Diagnostic, Severity};
use crate::profile::document::looks_like_url;
use crate::profile::parse::{host_set_reference, read_bounded_text};
use crate::profile::rule_schema::{
    ParsedRule, geosite_category, invalid_patterns, parse_rule_line, quote_rule_value,
    split_rule_csv, sub_rule_condition, validate_expanded_pre_matching_rule,
};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

mod geosite;
pub use geosite::{GeoSiteDatabase, GeoSiteDomain, GeoSiteEntry, GeoSiteKind, encode_geosite_list};

/// Built-in ruleset names that do not map to files.
pub const BUILTIN_RULESETS: &[&str] = &["SYSTEM", "LAN"];
pub const DEFAULT_RULESET_UPDATE_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
pub const DEFAULT_MAX_RULESET_SOURCE_BYTES: usize = 128 * 1024 * 1024;
pub const DEFAULT_MAX_TOTAL_RULESET_SOURCE_BYTES: usize = 512 * 1024 * 1024;
pub const DEFAULT_MAX_EXPANDED_RULE_BYTES: usize = 1024 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteRuleset {
    pub url: String,
    /// `None` means automatic refresh is disabled for every reference to URL.
    pub update_interval: Option<Duration>,
}

/// Actual external sources and their RULE-SET / DOMAIN-SET reference types.
/// Local paths are canonical; inline and built-in sets are not resources.
pub type RulesetSourceTypes = BTreeMap<String, BTreeSet<String>>;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct RulesetSourceReference {
    pub rtype: String,
    /// Enabled module instance, or the main profile when absent.
    pub module: Option<String>,
}

/// Format and ownership are paired because one source can have several references.
pub type RulesetSourceReferences = BTreeMap<String, BTreeSet<RulesetSourceReference>>;

// Surge's published built-in ruleset snapshots. Keep these entries policy-free:
// expansion attaches the policy and modifiers from the referencing RULE-SET.
// Source: https://manual.nssurge.com/rule/ruleset.html
const SYSTEM_RULESET: &[&str] = &[
    "DOMAIN,api.smoot.apple.com",
    "DOMAIN,captive.apple.com",
    "DOMAIN,xp.apple.com",
    "DOMAIN,configuration.apple.com",
    "DOMAIN,guzzoni.apple.com",
    "DOMAIN,smp-device-content.apple.com",
    "DOMAIN,aod.itunes.apple.com",
    "DOMAIN,mesu.apple.com",
    "DOMAIN,api.smoot.apple.cn",
    "DOMAIN,gs-loc.apple.com",
    "DOMAIN,mvod.itunes.apple.com",
    "DOMAIN,streamingaudio.itunes.apple.com",
    "DOMAIN-SUFFIX,ess.apple.com",
    "DOMAIN-SUFFIX,push-apple.com.akadns.net",
    "DOMAIN-SUFFIX,push.apple.com",
    "DOMAIN-SUFFIX,lcdn-locator.apple.com",
    "DOMAIN-SUFFIX,lcdn-registration.apple.com",
    "DOMAIN-SUFFIX,ls.apple.com",
    "PROCESS-NAME,trustd",
    "PROCESS-NAME,netbiosd",
];

const LAN_RULESET: &[&str] = &[
    "DOMAIN-SUFFIX,local",
    "IP-CIDR,0.0.0.0/8",
    "IP-CIDR,10.0.0.0/8",
    "IP-CIDR,100.64.0.0/10",
    "IP-CIDR,127.0.0.0/8",
    "IP-CIDR,169.254.0.0/16",
    "IP-CIDR,172.16.0.0/12",
    "IP-CIDR,192.0.0.0/24",
    "IP-CIDR,192.0.2.0/24",
    "IP-CIDR,192.168.0.0/16",
    "IP-CIDR,224.0.0.0/4",
    "IP-CIDR6,::1/128",
    "IP-CIDR6,fc00::/7",
    "IP-CIDR6,fe80::/10",
];

/// Returns the policy-free members used by runtime expansion, without reading files.
pub fn builtin_ruleset(name: &str) -> Option<(&'static str, &'static [&'static str])> {
    if name.eq_ignore_ascii_case("SYSTEM") {
        Some(("SYSTEM", SYSTEM_RULESET))
    } else if name.eq_ignore_ascii_case("LAN") {
        Some(("LAN", LAN_RULESET))
    } else {
        None
    }
}

#[derive(Debug, Clone)]
pub struct ExpandOptions {
    /// Base directory for relative paths (profile parent by default).
    pub base_dir: PathBuf,
    /// Expand local files (default true).
    pub expand_local: bool,
    /// Max nesting depth for rule sets and, independently, sub-rule lists.
    pub max_depth: usize,
    /// Pre-fetched remote URL → body text (from runtime remote_cache).
    pub remote_texts: HashMap<String, String>,
    /// Default refresh interval for remote references discovered during expansion.
    pub remote_update_interval: Duration,
    /// Read-only candidate contents keyed by canonical local file path.
    pub local_texts: HashMap<PathBuf, String>,
    /// Refuse filesystem reads not represented in the supplied candidate map.
    pub local_texts_only: bool,
    /// Keep actual loaded local source contents in the expansion report.
    pub retain_local_texts: bool,
    /// Maximum bytes accepted from one local or pre-fetched remote set.
    pub max_source_bytes: usize,
    /// Maximum aggregate bytes accepted from unique set sources.
    pub max_total_source_bytes: usize,
    /// Maximum aggregate bytes of emitted rules, origins and sub-rule guards.
    pub max_expanded_rule_bytes: usize,
    /// Loaded `geosite-url` databases keyed by source: the URL as written or
    /// the canonical local path.
    pub geosite: HashMap<String, GeoSiteDatabase>,
}

impl Default for ExpandOptions {
    fn default() -> Self {
        Self {
            base_dir: PathBuf::from("."),
            expand_local: true,
            max_depth: 16,
            remote_texts: HashMap::new(),
            remote_update_interval: DEFAULT_RULESET_UPDATE_INTERVAL,
            local_texts: HashMap::new(),
            local_texts_only: false,
            retain_local_texts: false,
            max_source_bytes: DEFAULT_MAX_RULESET_SOURCE_BYTES,
            max_total_source_bytes: DEFAULT_MAX_TOTAL_RULESET_SOURCE_BYTES,
            max_expanded_rule_bytes: DEFAULT_MAX_EXPANDED_RULE_BYTES,
            geosite: HashMap::new(),
        }
    }
}

/// One fully-resolved rule ready for matching/validation.
#[derive(Debug, Clone)]
pub struct ExpandedRule {
    pub rule: ParsedRule,
    /// Origin description for diagnostics.
    pub origin: String,
    pub line: Option<usize>,
    pub file: Option<PathBuf>,
    /// Conditions the rule matches under when it comes from a sub-rule list;
    /// rules expanded together share one guard.
    pub guard: Option<Arc<RuleGuard>>,
}

/// The `SUB-RULE` conditions that lead to a rule in a `[Sub Rule NAME]` list,
/// outermost first. The rule applies only while all of them match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleGuard {
    /// The list the rule is written in.
    pub list: String,
    /// Rule expressions in parentheses, such as `(DOMAIN-SUFFIX,example.test)`.
    pub conditions: Vec<String>,
}

/// One `[Rule]` declaration and the contiguous concrete rules it produced.
#[derive(Debug, Clone)]
pub struct ExpandedRuleDeclaration {
    pub rule: ParsedRule,
    pub line: usize,
    pub file: Option<PathBuf>,
    /// Module instance that added the declaration.
    pub module: Option<String>,
    pub rules: std::ops::Range<usize>,
}

/// One expanded RULE-SET / DOMAIN-SET / GEOSITE reference and the contiguous
/// concrete rules it produced, nested references included.
#[derive(Debug, Clone)]
pub struct ExpandedSetScope {
    /// `RULE-SET` or `DOMAIN-SET` as written, or `GEOSITE`.
    pub rtype: String,
    /// Reference value: built-in name, URL, inline name, local path, or
    /// GEOSITE category as written.
    pub source: String,
    /// Line of the reference: in the profile for top-level references,
    /// otherwise inside the enclosing set.
    pub line: usize,
    /// Nesting depth; top-level references are 0.
    pub depth: usize,
    pub rules: std::ops::Range<usize>,
}

#[derive(Debug, Clone, Default)]
pub struct ExpandReport {
    pub rules: Vec<ExpandedRule>,
    /// Parsed `[Rule]` declarations in order; empty for single set references.
    pub declarations: Vec<ExpandedRuleDeclaration>,
    /// Expanded set references, inner references before the set containing them.
    pub set_scopes: Vec<ExpandedSetScope>,
    pub diagnostics: Vec<Diagnostic>,
    /// Remote set refs not fetched.
    pub remote_refs: Vec<String>,
    /// Unique remote dependencies, including nested references and their refresh policy.
    pub remote_rulesets: Vec<RemoteRuleset>,
    pub source_types: RulesetSourceTypes,
    pub source_references: RulesetSourceReferences,
    /// Source identities whose read or expansion failed.
    pub failed_sources: BTreeSet<String>,
    /// Local files successfully loaded.
    pub loaded_files: Vec<PathBuf>,
    /// Actual local UTF-8 contents read during this expansion, keyed by canonical path.
    pub loaded_local_texts: HashMap<PathBuf, Arc<str>>,
    /// `geosite-url` databases GEOSITE rules need, keyed like
    /// [`ExpandOptions::geosite`]. Remote ones are also in `remote_rulesets`.
    pub geosite_sources: BTreeSet<String>,
}

#[derive(Default)]
struct ExpansionState {
    /// Set keys on the current expansion path, for cycle detection.
    stack: HashSet<String>,
    /// Lowercase list name to section index, built on the first SUB-RULE.
    sub_rules: Option<HashMap<String, usize>>,
    local_sources: HashMap<PathBuf, Arc<str>>,
    remote_sources: HashSet<String>,
    source_bytes: usize,
    expanded_rule_bytes: usize,
    budget_exhausted: bool,
    /// Guard for rules expanded from the sub-rule list being entered.
    guard: Option<Arc<RuleGuard>>,
    /// The `geosite-url` source, once looked up.
    geosite_source: Option<Option<String>>,
}

/// Expand one RULE-SET / DOMAIN-SET reference outside `[Rule]` while reusing
/// the same inline, local-file, remote-cache, nesting, and validation rules.
/// The synthetic policy is only needed by the shared expansion machinery;
/// callers decide which expanded rule types are meaningful in their context.
pub fn expand_set_reference(
    profile: &Profile,
    set_type: &str,
    reference: &str,
    line: usize,
    file: Option<&Path>,
    options: &ExpandOptions,
) -> ExpandReport {
    expand_set_reference_with_module(profile, set_type, reference, line, file, None, options)
}

/// Expand a set using the actual contributing declaration's physical and module origin.
pub fn expand_set_reference_from_entry(
    profile: &Profile,
    set_type: &str,
    reference: &str,
    entry: &Entry,
    options: &ExpandOptions,
) -> ExpandReport {
    expand_set_reference_with_module(
        profile,
        set_type,
        reference,
        entry.line(),
        entry.file().map(PathBuf::as_path),
        entry.module(),
        options,
    )
}

fn expand_set_reference_with_module(
    profile: &Profile,
    set_type: &str,
    reference: &str,
    line: usize,
    file: Option<&Path>,
    module: Option<&str>,
    options: &ExpandOptions,
) -> ExpandReport {
    let mut report = ExpandReport::default();
    let mut state = ExpansionState::default();
    let rule = ParsedRule {
        rtype: set_type.to_ascii_uppercase(),
        value: Some(reference.to_string()),
        policy: Some("DIRECT".to_string()),
        flags: Vec::new(),
        params: Vec::new(),
        raw: format!("{set_type},{reference},DIRECT"),
    };
    expand_one(
        profile,
        &rule,
        RuleSite { line, file, module },
        options,
        0,
        &mut report,
        &mut state,
    );
    if options.retain_local_texts {
        report.loaded_local_texts = state.local_sources;
    }
    report
}

/// Expand all `[Rule]` lines, inlining local RULE-SET / DOMAIN-SET content.
pub fn expand_profile_rules(profile: &Profile, options: &ExpandOptions) -> ExpandReport {
    let mut report = ExpandReport::default();
    let mut state = ExpansionState::default();

    for section in profile.sections_named("Rule") {
        for entry in &section.entries {
            if state.budget_exhausted {
                break;
            }
            let Entry::List {
                value, line, file, ..
            } = entry
            else {
                continue;
            };
            let parsed = match parse_rule_line(value) {
                Ok(r) => r,
                Err(msg) => {
                    report.diagnostics.push(Diagnostic {
                        severity: Severity::Error,
                        message: format!("invalid rule: {msg}"),
                        line: Some(*line),
                        file: file.clone(),
                        section: Some("Rule".into()),
                    });
                    continue;
                }
            };

            let start = report.rules.len();
            expand_one(
                profile,
                &parsed,
                RuleSite {
                    line: *line,
                    file: file.as_deref(),
                    module: entry.module(),
                },
                options,
                0,
                &mut report,
                &mut state,
            );
            report.declarations.push(ExpandedRuleDeclaration {
                rule: parsed,
                line: *line,
                file: file.clone(),
                module: entry.module().map(str::to_owned),
                rules: start..report.rules.len(),
            });
        }
    }

    if options.retain_local_texts {
        report.loaded_local_texts = state.local_sources;
    }
    report
}

/// Where a rule line came from.
#[derive(Clone, Copy)]
struct RuleSite<'a> {
    line: usize,
    file: Option<&'a Path>,
    module: Option<&'a str>,
}

/// The RULE-SET / DOMAIN-SET line whose body is being expanded.
#[derive(Clone, Copy)]
struct SetFrame<'a> {
    set_type: &'a str,
    policy: &'a str,
    flags: &'a [String],
    depth: usize,
    allow_local_references: bool,
}

fn expand_one(
    profile: &Profile,
    rule: &ParsedRule,
    site: RuleSite<'_>,
    options: &ExpandOptions,
    depth: usize,
    report: &mut ExpandReport,
    state: &mut ExpansionState,
) {
    if state.budget_exhausted {
        return;
    }
    if rule.rtype.eq_ignore_ascii_case("SUB-RULE") {
        expand_sub_rule(profile, rule, site, options, depth, report, state);
        return;
    }
    if rule.rtype.eq_ignore_ascii_case("GEOSITE") {
        expand_geosite(profile, rule, site, options, depth, report, state);
        return;
    }
    let RuleSite { line, file, module } = site;
    let rule = rule.clone();

    let is_set = rule.rtype.eq_ignore_ascii_case("RULE-SET")
        || rule.rtype.eq_ignore_ascii_case("DOMAIN-SET");

    if !is_set {
        // Profile rules report invalid patterns as errors when validated;
        // a set item that would never match is left out with a warning.
        let invalid = if depth > 0 {
            invalid_patterns(&rule)
        } else {
            Vec::new()
        };
        if !invalid.is_empty() {
            for message in invalid {
                report.diagnostics.push(Diagnostic {
                    severity: Severity::Warning,
                    message: format!("{message}; the set item is left out"),
                    line: Some(line),
                    file: file.map(|p| p.to_path_buf()),
                    section: Some("Rule".into()),
                });
            }
            return;
        }
        push_expanded_rule(
            report,
            state,
            options,
            ExpandedRule {
                rule,
                origin: file
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "<profile>".into()),
                line: Some(line),
                file: file.map(|p| p.to_path_buf()),
                guard: None,
            },
        );
        return;
    }

    // Set reference
    let Some(ref_name) = rule.value.clone() else {
        report.diagnostics.push(Diagnostic {
            severity: Severity::Error,
            message: format!("{} missing path/name", rule.rtype),
            line: Some(line),
            file: file.map(|p| p.to_path_buf()),
            section: Some("Rule".into()),
        });
        return;
    };

    let Some(policy) = rule.policy.as_deref() else {
        report.diagnostics.push(Diagnostic {
            severity: Severity::Error,
            message: format!("{} `{}` missing policy", rule.rtype, ref_name),
            line: Some(line),
            file: file.map(|p| p.to_path_buf()),
            section: Some("Rule".into()),
        });
        return;
    };
    let policy = quote_rule_value(policy);
    let expanded_start = report.rules.len();

    // Built-ins
    if let Some((builtin_name, entries)) = builtin_ruleset(&ref_name) {
        note_unread_payload_format(&rule, &ref_name, line, file, report);
        let origin = format!("builtin:{builtin_name}");
        for (index, body) in entries.iter().enumerate() {
            if state.budget_exhausted {
                break;
            }
            let full = format_set_body_line(body, &policy);
            match parse_rule_line(&full) {
                Ok(mut sub) => {
                    for flag in &rule.flags {
                        if !sub.flags.iter().any(|item| item.eq_ignore_ascii_case(flag)) {
                            sub.flags.push(flag.clone());
                        }
                    }
                    push_expanded_rule(
                        report,
                        state,
                        options,
                        ExpandedRule {
                            rule: sub,
                            origin: origin.clone(),
                            line: Some(index + 1),
                            file: None,
                            guard: None,
                        },
                    );
                }
                Err(message) => report.diagnostics.push(Diagnostic {
                    severity: Severity::Error,
                    message: format!(
                        "invalid built-in RULE-SET {builtin_name} entry: {message} ({body})"
                    ),
                    line: Some(line),
                    file: file.map(|path| path.to_path_buf()),
                    section: Some("Rule".into()),
                }),
            }
        }
        propagate_set_extended_matching(&mut report.rules[expanded_start..]);
        record_set_scope(report, &rule.rtype, &ref_name, line, depth, expanded_start);
        return;
    }

    // Remote URL
    if looks_like_url(&ref_name) {
        record_source_reference(report, ref_name.clone(), &rule.rtype, module);
        report.remote_refs.push(ref_name.clone());
        merge_remote_ruleset(
            &mut report.remote_rulesets,
            &ref_name,
            remote_rule_interval(&rule, options.remote_update_interval),
        );
        if let Some(text) = options.remote_texts.get(&ref_name) {
            if text.len() > options.max_source_bytes {
                report.failed_sources.insert(ref_name.clone());
                report.diagnostics.push(Diagnostic {
                    severity: Severity::Error,
                    message: format!(
                        "{} remote source exceeds {} bytes",
                        rule.rtype, options.max_source_bytes
                    ),
                    line: Some(line),
                    file: file.map(|path| path.to_path_buf()),
                    section: Some("Rule".into()),
                });
                return;
            }
            if !state.remote_sources.contains(&ref_name)
                && !reserve_source_bytes(
                    report,
                    state,
                    options,
                    text.len(),
                    line,
                    file,
                    &rule.rtype,
                )
            {
                report.failed_sources.insert(ref_name.clone());
                return;
            }
            state.remote_sources.insert(ref_name.clone());
            if depth >= options.max_depth {
                report.failed_sources.insert(ref_name.clone());
                report.diagnostics.push(Diagnostic {
                    severity: Severity::Error,
                    message: format!("{} expansion depth exceeded for `{ref_name}`", rule.rtype),
                    line: Some(line),
                    file: file.map(|p| p.to_path_buf()),
                    section: Some("Rule".into()),
                });
                return;
            }
            let key = format!("remote:{}", ref_name.to_ascii_lowercase());
            if !state.stack.insert(key.clone()) {
                report.failed_sources.insert(ref_name.clone());
                report.diagnostics.push(Diagnostic {
                    severity: Severity::Error,
                    message: format!("cyclic remote ruleset: {ref_name}"),
                    line: Some(line),
                    file: file.map(|p| p.to_path_buf()),
                    section: Some("Rule".into()),
                });
                return;
            }
            let diagnostic_start = report.diagnostics.len();
            let frame = SetFrame {
                set_type: &rule.rtype,
                policy: &policy,
                flags: &rule.flags,
                depth,
                allow_local_references: false,
            };
            if let Some(form) = payload_form(&rule, text) {
                let source = PayloadSource {
                    form,
                    text,
                    name: &ref_name,
                    file: None,
                    module,
                };
                expand_payload(profile, source, frame, options, report, state);
            } else {
                for (idx, raw_line) in text.lines().enumerate() {
                    if state.budget_exhausted {
                        break;
                    }
                    if is_comment_or_empty(raw_line) {
                        continue;
                    }
                    let body = if rule.rtype.eq_ignore_ascii_case("DOMAIN-SET") {
                        domain_set_line_to_rule(raw_line.trim())
                    } else {
                        ruleset_file_member(raw_line)
                    };
                    expand_set_body_line(
                        profile,
                        &body,
                        frame,
                        RuleSite {
                            line: idx + 1,
                            file: None,
                            module,
                        },
                        options,
                        report,
                        state,
                    );
                }
            }
            if report.diagnostics[diagnostic_start..]
                .iter()
                .any(|diagnostic| diagnostic.severity == Severity::Error)
            {
                report.failed_sources.insert(ref_name.clone());
            }
            state.stack.remove(&key);
            propagate_set_extended_matching(&mut report.rules[expanded_start..]);
            record_set_scope(report, &rule.rtype, &ref_name, line, depth, expanded_start);
            report.diagnostics.push(Diagnostic {
                severity: Severity::Info,
                message: format!("{} remote expanded: {ref_name}", rule.rtype),
                line: Some(line),
                file: file.map(|p| p.to_path_buf()),
                section: Some("Rule".into()),
            });
            return;
        }
        report.diagnostics.push(Diagnostic {
            severity: Severity::Info,
            message: format!("{} remote ref not fetched: {ref_name}", rule.rtype),
            line: Some(line),
            file: file.map(|p| p.to_path_buf()),
            section: Some("Rule".into()),
        });
        push_expanded_rule(
            report,
            state,
            options,
            ExpandedRule {
                rule,
                origin: format!("remote:{ref_name}"),
                line: Some(line),
                file: file.map(|p| p.to_path_buf()),
                guard: None,
            },
        );
        return;
    }

    if !options.expand_local {
        push_expanded_rule(
            report,
            state,
            options,
            ExpandedRule {
                rule,
                origin: ref_name,
                line: Some(line),
                file: file.map(|p| p.to_path_buf()),
                guard: None,
            },
        );
        return;
    }

    if depth >= options.max_depth {
        report.diagnostics.push(Diagnostic {
            severity: Severity::Error,
            message: format!("{} expansion depth exceeded for `{ref_name}`", rule.rtype),
            line: Some(line),
            file: file.map(|p| p.to_path_buf()),
            section: Some("Rule".into()),
        });
        return;
    }

    // Inline [Ruleset Name]
    if let Some(inline) = find_inline_ruleset(profile, &ref_name) {
        note_unread_payload_format(&rule, &ref_name, line, file, report);
        let key = format!("inline:{}", ref_name.to_ascii_lowercase());
        if !state.stack.insert(key.clone()) {
            report.diagnostics.push(Diagnostic {
                severity: Severity::Error,
                message: format!("cyclic RULE-SET include: {ref_name}"),
                line: Some(line),
                file: file.map(|p| p.to_path_buf()),
                section: Some("Rule".into()),
            });
            return;
        }
        for entry in inline {
            if state.budget_exhausted {
                break;
            }
            let text = if let Some((left, right)) = entry.kv_or_named() {
                format!("{left} = {right}")
            } else if let Entry::List { value, .. } = entry {
                value.clone()
            } else {
                continue;
            };
            if is_comment_or_empty(&text) {
                continue;
            }
            let body_line = if rule.rtype.eq_ignore_ascii_case("DOMAIN-SET") {
                domain_set_line_to_rule(&text)
            } else {
                text.clone()
            };
            expand_set_body_line(
                profile,
                &body_line,
                SetFrame {
                    set_type: &rule.rtype,
                    policy: &policy,
                    flags: &rule.flags,
                    depth,
                    allow_local_references: true,
                },
                RuleSite {
                    line: entry.line(),
                    file: entry.file().map(PathBuf::as_path).or(file),
                    module: entry.module(),
                },
                options,
                report,
                state,
            );
        }
        state.stack.remove(&key);
        propagate_set_extended_matching(&mut report.rules[expanded_start..]);
        record_set_scope(report, &rule.rtype, &ref_name, line, depth, expanded_start);
        return;
    }

    // Local file
    let path = resolve_path(&options.base_dir, file, &ref_name);
    let canonical_path = path.canonicalize().unwrap_or_else(|_| {
        path.parent()
            .and_then(|parent| parent.canonicalize().ok())
            .zip(path.file_name())
            .map(|(parent, name)| parent.join(name))
            .unwrap_or_else(|| path.clone())
    });
    let canon_key = canonical_path.to_string_lossy().to_string();
    record_source_reference(report, canon_key.clone(), &rule.rtype, module);
    if !state.stack.insert(canon_key.clone()) {
        report.failed_sources.insert(canon_key.clone());
        report.diagnostics.push(Diagnostic {
            severity: Severity::Error,
            message: format!("cyclic ruleset include: {}", path.display()),
            line: Some(line),
            file: file.map(|p| p.to_path_buf()),
            section: Some("Rule".into()),
        });
        return;
    }

    if !path.is_file() {
        report.failed_sources.insert(canon_key.clone());
        report.diagnostics.push(Diagnostic {
            severity: Severity::Error,
            message: format!(
                "{} local path not found: {ref_name} (resolved {})",
                rule.rtype,
                path.display()
            ),
            line: Some(line),
            file: file.map(|p| p.to_path_buf()),
            section: Some("Rule".into()),
        });
        state.stack.remove(&canon_key);
        return;
    }

    let text = if let Some(text) = state.local_sources.get(&canonical_path) {
        Arc::clone(text)
    } else {
        let loaded = match options.local_texts.get(&canonical_path) {
            Some(text) if text.len() <= options.max_source_bytes => Ok(text.clone()),
            Some(_) => Err(std::io::Error::other(
                "local candidate exceeds source size limit",
            )),
            None if options.local_texts_only => Err(std::io::Error::other(
                "local source is absent from the loaded candidate contents",
            )),
            None => read_bounded_text(&path, options.max_source_bytes),
        };
        let loaded = match loaded {
            Ok(text) => text,
            Err(e) => {
                report.failed_sources.insert(canon_key.clone());
                report.diagnostics.push(Diagnostic {
                    severity: Severity::Error,
                    message: format!("failed to read {}: {e}", path.display()),
                    line: Some(line),
                    file: file.map(|p| p.to_path_buf()),
                    section: Some("Rule".into()),
                });
                state.stack.remove(&canon_key);
                return;
            }
        };
        if !reserve_source_bytes(
            report,
            state,
            options,
            loaded.len(),
            line,
            file,
            &rule.rtype,
        ) {
            report.failed_sources.insert(canon_key.clone());
            state.stack.remove(&canon_key);
            return;
        }
        let loaded: Arc<str> = Arc::from(loaded);
        state
            .local_sources
            .insert(canonical_path.clone(), Arc::clone(&loaded));
        report.loaded_files.push(path.clone());
        loaded
    };

    let diagnostic_start = report.diagnostics.len();
    let frame = SetFrame {
        set_type: &rule.rtype,
        policy: &policy,
        flags: &rule.flags,
        depth,
        allow_local_references: true,
    };
    if let Some(form) = payload_form(&rule, &text) {
        let source = PayloadSource {
            form,
            text: &text,
            name: &ref_name,
            file: Some(path.as_path()),
            module,
        };
        expand_payload(profile, source, frame, options, report, state);
    } else {
        for (idx, raw_line) in text.lines().enumerate() {
            if state.budget_exhausted {
                break;
            }
            let line_no = idx + 1;
            if is_comment_or_empty(raw_line) {
                continue;
            }
            let body = if rule.rtype.eq_ignore_ascii_case("DOMAIN-SET") {
                domain_set_line_to_rule(raw_line.trim())
            } else {
                ruleset_file_member(raw_line)
            };
            expand_set_body_line(
                profile,
                &body,
                frame,
                RuleSite {
                    line: line_no,
                    file: Some(path.as_path()),
                    module,
                },
                options,
                report,
                state,
            );
        }
    }

    if report.diagnostics[diagnostic_start..]
        .iter()
        .any(|diagnostic| diagnostic.severity == Severity::Error)
    {
        report.failed_sources.insert(canon_key.clone());
    }
    state.stack.remove(&canon_key);
    propagate_set_extended_matching(&mut report.rules[expanded_start..]);
    record_set_scope(report, &rule.rtype, &ref_name, line, depth, expanded_start);
}

fn record_set_scope(
    report: &mut ExpandReport,
    rtype: &str,
    source: &str,
    line: usize,
    depth: usize,
    start: usize,
) {
    if start < report.rules.len() {
        report.set_scopes.push(ExpandedSetScope {
            rtype: rtype.to_owned(),
            source: source.to_owned(),
            line,
            depth,
            rules: start..report.rules.len(),
        });
    }
}

fn record_source_reference(
    report: &mut ExpandReport,
    source: String,
    rtype: &str,
    module: Option<&str>,
) {
    let rtype = rtype.to_ascii_uppercase();
    report
        .source_types
        .entry(source.clone())
        .or_default()
        .insert(rtype.clone());
    report
        .source_references
        .entry(source)
        .or_default()
        .insert(RulesetSourceReference {
            rtype,
            module: module.map(str::to_owned),
        });
}

fn propagate_set_extended_matching(rules: &mut [ExpandedRule]) {
    let any_child_enables_it = rules.iter().any(|expanded| {
        expanded
            .rule
            .flags
            .iter()
            .any(|flag| flag.eq_ignore_ascii_case("extended-matching"))
            && supports_extended_matching(&expanded.rule)
    });
    if !any_child_enables_it {
        return;
    }
    for expanded in rules
        .iter_mut()
        .filter(|expanded| supports_extended_matching(&expanded.rule))
    {
        if !expanded
            .rule
            .flags
            .iter()
            .any(|flag| flag.eq_ignore_ascii_case("extended-matching"))
        {
            expanded.rule.flags.push("extended-matching".into());
        }
    }
}

fn push_expanded_rule(
    report: &mut ExpandReport,
    state: &mut ExpansionState,
    options: &ExpandOptions,
    mut expanded: ExpandedRule,
) {
    if state.budget_exhausted {
        return;
    }
    expanded.guard.clone_from(&state.guard);
    if reserve_expansion(
        report,
        state,
        options,
        expanded_rule_bytes(&expanded),
        expanded.line,
        expanded.file.as_deref(),
    ) {
        report.rules.push(expanded);
    }
}

fn reserve_expansion(
    report: &mut ExpandReport,
    state: &mut ExpansionState,
    options: &ExpandOptions,
    bytes: usize,
    line: Option<usize>,
    file: Option<&Path>,
) -> bool {
    let next_bytes = state.expanded_rule_bytes.saturating_add(bytes);
    if next_bytes > options.max_expanded_rule_bytes {
        state.budget_exhausted = true;
        report.diagnostics.push(Diagnostic {
            severity: Severity::Error,
            message: format!(
                "ruleset expansion budget exceeded (max {} bytes)",
                options.max_expanded_rule_bytes
            ),
            line,
            file: file.map(Path::to_path_buf),
            section: Some("Rule".into()),
        });
        return false;
    }
    state.expanded_rule_bytes = next_bytes;
    true
}

fn expanded_rule_bytes(expanded: &ExpandedRule) -> usize {
    let rule = &expanded.rule;
    rule.rtype
        .len()
        .saturating_add(rule.value.as_ref().map_or(0, String::len))
        .saturating_add(rule.policy.as_ref().map_or(0, String::len))
        .saturating_add(rule.flags.iter().map(String::len).sum::<usize>())
        .saturating_add(
            rule.params
                .iter()
                .map(|(key, value)| key.len().saturating_add(value.len()))
                .sum::<usize>(),
        )
        .saturating_add(rule.raw.len())
        .saturating_add(expanded.origin.len())
        .saturating_add(
            expanded
                .file
                .as_ref()
                .map_or(0, |path| path.as_os_str().as_encoded_bytes().len()),
        )
}

fn reserve_source_bytes(
    report: &mut ExpandReport,
    state: &mut ExpansionState,
    options: &ExpandOptions,
    bytes: usize,
    line: usize,
    file: Option<&Path>,
    set_type: &str,
) -> bool {
    let next_bytes = state.source_bytes.saturating_add(bytes);
    if next_bytes > options.max_total_source_bytes {
        state.budget_exhausted = true;
        report.diagnostics.push(Diagnostic {
            severity: Severity::Error,
            message: format!(
                "{set_type} source budget exceeded (max {} bytes)",
                options.max_total_source_bytes
            ),
            line: Some(line),
            file: file.map(Path::to_path_buf),
            section: Some("Rule".into()),
        });
        return false;
    }
    state.source_bytes = next_bytes;
    true
}

fn supports_extended_matching(rule: &ParsedRule) -> bool {
    matches!(
        rule.rtype.to_ascii_uppercase().as_str(),
        "DOMAIN"
            | "DOMAIN-SUFFIX"
            | "DOMAIN-KEYWORD"
            | "DOMAIN-WILDCARD"
            | "DOMAIN-REGEX"
            | "URL-REGEX"
    )
}

fn expand_set_body_line(
    profile: &Profile,
    body: &str,
    frame: SetFrame<'_>,
    site: RuleSite<'_>,
    options: &ExpandOptions,
    report: &mut ExpandReport,
    state: &mut ExpansionState,
) {
    let SetFrame {
        set_type,
        policy,
        flags,
        depth,
        allow_local_references,
    } = frame;
    let RuleSite { line, file, .. } = site;
    // Body for RULE-SET is TYPE,VALUE — attach policy
    let full = format_set_body_line(body, policy);
    match parse_rule_line(&full) {
        Ok(mut sub) => {
            // Body lines inherit the set line's policy and merge its flags.
            if sub.policy.is_none() {
                sub.policy = Some(crate::profile::rule_schema::unquote_token(policy));
            }
            for flag in flags {
                if !sub.flags.iter().any(|x| x.eq_ignore_ascii_case(flag)) {
                    sub.flags.push(flag.clone());
                }
            }
            let is_set_reference = sub.rtype.eq_ignore_ascii_case("RULE-SET")
                || sub.rtype.eq_ignore_ascii_case("DOMAIN-SET");
            if !allow_local_references
                && is_set_reference
                && sub
                    .value
                    .as_deref()
                    .is_some_and(|value| !looks_like_url(value))
            {
                report.diagnostics.push(Diagnostic {
                    severity: Severity::Error,
                    message: format!(
                        "remote {set_type} cannot reference local set `{}`",
                        sub.value.as_deref().unwrap_or_default()
                    ),
                    line: Some(line),
                    file: None,
                    section: Some("Rule".into()),
                });
                return;
            }
            expand_one(profile, &sub, site, options, depth + 1, report, state);
        }
        Err(msg) => {
            report.diagnostics.push(Diagnostic {
                severity: Severity::Error,
                message: format!("invalid {set_type} body line: {msg} ({body})"),
                line: Some(line),
                file: file.map(|p| p.to_path_buf()),
                section: Some("Rule".into()),
            });
        }
    }
}

/// The `geosite-url` database GEOSITE rules read: the last `[General]`
/// setting, as a URL or a canonical local path.
fn geosite_source(profile: &Profile, base_dir: &Path) -> Option<String> {
    let entry = profile
        .sections_named("General")
        .flat_map(|section| &section.entries)
        .filter(|entry| {
            entry.kv_or_named().is_some_and(|(key, value)| {
                key.trim().eq_ignore_ascii_case("geosite-url") && !value.trim().is_empty()
            })
        })
        .last()?;
    let (_, value) = entry.kv_or_named()?;
    let value = value.trim();
    let source = if looks_like_url(value) {
        value.to_owned()
    } else {
        let path = resolve_path(base_dir, entry.file().map(PathBuf::as_path), value);
        path.canonicalize()
            .unwrap_or(path)
            .to_string_lossy()
            .into_owned()
    };
    Some(source)
}

/// Expand `GEOSITE,CATEGORY[@ATTRIBUTE...],POLICY` into the domain rules of
/// the category: exact names become `DOMAIN`, domains `DOMAIN-SUFFIX`,
/// keywords `DOMAIN-KEYWORD` and patterns `DOMAIN-REGEX`. Until the runtime
/// provides the database the rule is kept as written.
fn expand_geosite(
    profile: &Profile,
    rule: &ParsedRule,
    site: RuleSite<'_>,
    options: &ExpandOptions,
    depth: usize,
    report: &mut ExpandReport,
    state: &mut ExpansionState,
) {
    let RuleSite { line, file, module } = site;
    let diagnostic = |severity, message: String| Diagnostic {
        severity,
        message,
        line: Some(line),
        file: file.map(Path::to_path_buf),
        section: Some("Rule".into()),
    };
    // Profile rules report problems as errors; a set item that cannot be
    // expanded is left out with a warning.
    let fail = |report: &mut ExpandReport, message: String| {
        report.diagnostics.push(if depth > 0 {
            diagnostic(
                Severity::Warning,
                format!("{message}; the set item is left out"),
            )
        } else {
            diagnostic(Severity::Error, message)
        });
    };
    let spec = rule.value.as_deref().unwrap_or_default();
    let (category, attributes) = match geosite_category(spec) {
        Ok(parsed) => parsed,
        // Rule validation reports a profile rule's invalid value.
        Err(message) if depth > 0 => return fail(report, message),
        Err(_) => return,
    };
    let Some(policy) = rule.policy.clone() else {
        return fail(report, format!("GEOSITE `{spec}` missing policy"));
    };
    let source = state
        .geosite_source
        .get_or_insert_with(|| geosite_source(profile, &options.base_dir))
        .clone();
    let Some(source) = source else {
        return fail(
            report,
            format!("GEOSITE `{spec}` needs a `geosite-url` database in [General]"),
        );
    };
    record_source_reference(report, source.clone(), "GEOSITE", module);
    report.geosite_sources.insert(source.clone());
    if looks_like_url(&source) {
        merge_remote_ruleset(
            &mut report.remote_rulesets,
            &source,
            Some(options.remote_update_interval),
        );
    }
    let Some(database) = options.geosite.get(&source) else {
        report.diagnostics.push(diagnostic(
            Severity::Info,
            format!("GEOSITE database not loaded: {source}"),
        ));
        push_expanded_rule(
            report,
            state,
            options,
            ExpandedRule {
                rule: rule.clone(),
                origin: format!("geosite:{category}"),
                line: Some(line),
                file: file.map(Path::to_path_buf),
                guard: None,
            },
        );
        return;
    };
    let domains = match database.domains(&category, &attributes) {
        None => {
            return fail(
                report,
                format!("GEOSITE category `{category}` is not in the database"),
            );
        }
        Some(Err(message)) => {
            report.failed_sources.insert(source);
            report.diagnostics.push(diagnostic(
                Severity::Error,
                format!("GEOSITE database cannot be read: {message}"),
            ));
            return;
        }
        Some(Ok(domains)) => domains,
    };
    if domains.is_empty() {
        report.diagnostics.push(diagnostic(
            Severity::Warning,
            format!("GEOSITE `{spec}` matches no database entries"),
        ));
    }
    let start = report.rules.len();
    let origin = format!("geosite:{category}");
    let target = quote_rule_value(&policy);
    for domain in domains {
        if state.budget_exhausted {
            break;
        }
        let rtype = domain.kind.rule_type();
        let child = ParsedRule {
            rtype: rtype.to_owned(),
            raw: format!("{rtype},{},{target}", quote_rule_value(&domain.value)),
            value: Some(domain.value),
            policy: Some(policy.clone()),
            flags: rule.flags.clone(),
            params: Vec::new(),
        };
        if let Some(message) = invalid_patterns(&child).into_iter().next() {
            report.diagnostics.push(diagnostic(
                Severity::Warning,
                format!("GEOSITE `{spec}`: {message}; the entry is left out"),
            ));
            continue;
        }
        push_expanded_rule(
            report,
            state,
            options,
            ExpandedRule {
                rule: child,
                origin: origin.clone(),
                line: Some(line),
                file: file.map(Path::to_path_buf),
                guard: None,
            },
        );
    }
    record_set_scope(report, "GEOSITE", spec, line, depth, start);
}

/// Expand the list a `SUB-RULE` enters, in place, with each rule guarded by
/// the conditions that lead to it. A list whose rules all fail to match lets
/// matching continue after the `SUB-RULE`.
fn expand_sub_rule(
    profile: &Profile,
    rule: &ParsedRule,
    site: RuleSite<'_>,
    options: &ExpandOptions,
    depth: usize,
    report: &mut ExpandReport,
    state: &mut ExpansionState,
) {
    let RuleSite { line, file, .. } = site;
    let section = if state.guard.is_some() {
        "Sub Rule"
    } else {
        "Rule"
    };
    let diagnostic = |severity, message| Diagnostic {
        severity,
        message,
        line: Some(line),
        file: file.map(Path::to_path_buf),
        section: Some(section.into()),
    };
    if depth > 0 {
        report.diagnostics.push(diagnostic(
            Severity::Warning,
            "SUB-RULE is not supported in a rule set; the set item is left out".into(),
        ));
        return;
    }
    if let Err(message) = sub_rule_condition(rule) {
        report
            .diagnostics
            .push(diagnostic(Severity::Error, message));
        return;
    }
    let condition = rule.value.as_deref().unwrap_or_default().trim();
    let Some(name) = rule
        .policy
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty())
    else {
        report.diagnostics.push(diagnostic(
            Severity::Error,
            "SUB-RULE requires the name of a [Sub Rule NAME] list".into(),
        ));
        return;
    };
    // Set members cannot enter a sub-rule list, so only sub-rule names
    // can be on the expansion stack here. Keep set depth independent.
    if state.stack.len() >= options.max_depth {
        state.budget_exhausted = true;
        report.diagnostics.push(diagnostic(
            Severity::Error,
            format!("SUB-RULE expansion depth exceeded for `{name}`"),
        ));
        return;
    }
    let lists = state
        .sub_rules
        .get_or_insert_with(|| sub_rule_index(profile));
    let lower = name.to_ascii_lowercase();
    let Some(&index) = lists.get(&lower) else {
        report.diagnostics.push(diagnostic(
            Severity::Error,
            format!("sub-rule list `{name}` is not defined"),
        ));
        return;
    };
    let entries = &profile.sections[index].entries;
    let key = format!("sub-rule:{lower}");
    if !state.stack.insert(key.clone()) {
        report.diagnostics.push(diagnostic(
            Severity::Error,
            format!("sub-rule list `{name}` enters itself through SUB-RULE"),
        ));
        return;
    }

    // Even a tree of empty lists can fan out without emitting a single
    // rule. Charge each guard once, before copying its condition strings.
    let mut guard_bytes = name.len()
        + condition.len()
        + state.guard.as_ref().map_or(0, |guard| {
            guard.conditions.iter().map(String::len).sum::<usize>()
        });
    if !reserve_expansion(report, state, options, guard_bytes, Some(line), file) {
        state.stack.remove(&key);
        return;
    }
    let outer = state.guard.take();
    let mut conditions = outer
        .as_ref()
        .map(|guard| guard.conditions.clone())
        .unwrap_or_default();
    conditions.push(condition.to_string());
    let mut guard = Arc::new(RuleGuard {
        list: name.to_string(),
        conditions,
    });
    for entry in entries {
        if state.budget_exhausted {
            break;
        }
        let Entry::List {
            value,
            line: item_line,
            file: item_file,
            ..
        } = entry
        else {
            continue;
        };
        let item = match parse_rule_line(value) {
            Ok(item) => item,
            Err(message) => {
                report.diagnostics.push(Diagnostic {
                    severity: Severity::Error,
                    message: format!("invalid rule: {message}"),
                    line: Some(*item_line),
                    file: item_file.clone(),
                    section: Some("Sub Rule".into()),
                });
                continue;
            }
        };
        state.guard = Some(Arc::clone(&guard));
        expand_one(
            profile,
            &item,
            RuleSite {
                line: *item_line,
                file: item_file.as_deref(),
                module: entry.module(),
            },
            options,
            0,
            report,
            state,
        );
        if state.budget_exhausted {
            break;
        }
        // Once a nested condition matches, its list decides: when none of its
        // rules match, the rest of this list is skipped as well.
        if item.rtype.eq_ignore_ascii_case("SUB-RULE")
            && sub_rule_condition(&item).is_ok()
            && let Some(nested) = item.value.as_deref()
        {
            let excluded = format!("(NOT,({}))", nested.trim());
            guard_bytes += excluded.len();
            if !reserve_expansion(
                report,
                state,
                options,
                guard_bytes,
                Some(*item_line),
                item_file.as_deref(),
            ) {
                break;
            }
            let mut conditions = guard.conditions.clone();
            conditions.push(excluded);
            guard = Arc::new(RuleGuard {
                list: guard.list.clone(),
                conditions,
            });
        }
    }
    state.guard = outer;
    state.stack.remove(&key);
}

fn sub_rule_index(profile: &Profile) -> HashMap<String, usize> {
    let mut lists = HashMap::new();
    for (index, section) in profile.sections.iter().enumerate() {
        if section.name.eq_ignore_ascii_case("Sub Rule")
            && let Some(name) = &section.arg
        {
            lists
                .entry(name.trim().to_ascii_lowercase())
                .or_insert(index);
        }
    }
    lists
}

/// How a `RULE-SET` source is written as a payload list.
#[derive(Clone, Copy)]
enum PayloadForm {
    /// A YAML document with a `payload` list.
    Yaml,
    /// One item per line, as `payload-format=text` declares.
    Text,
}

impl ParsedRule {
    /// Whether this rule declares a text payload list. Its items cannot
    /// introduce nested rule-set dependencies.
    pub fn declares_payload_text(&self) -> bool {
        self.rtype.eq_ignore_ascii_case("RULE-SET")
            && self.params.iter().any(|(key, value)| {
                key.eq_ignore_ascii_case("payload-format")
                    && value.trim().eq_ignore_ascii_case("text")
            })
    }
}

/// How a `RULE-SET` source is a payload list rather than rule lines: as its
/// rule declares, or as YAML when the first line that is not blank or a
/// comment is `payload:`.
fn payload_form(rule: &ParsedRule, text: &str) -> Option<PayloadForm> {
    if rule.declares_payload_text() {
        Some(PayloadForm::Text)
    } else if rule.rtype.eq_ignore_ascii_case("RULE-SET") && crate::profile::clash::is_payload(text)
    {
        Some(PayloadForm::Yaml)
    } else {
        None
    }
}

/// `payload-format` describes a file or a download; the items of a built-in
/// or `[Ruleset]` set are read as they are.
fn note_unread_payload_format(
    rule: &ParsedRule,
    name: &str,
    line: usize,
    file: Option<&Path>,
    report: &mut ExpandReport,
) {
    if rule.declares_payload_text() {
        report.diagnostics.push(Diagnostic {
            severity: Severity::Warning,
            message: format!(
                "RULE-SET `{name}` is not a file or a download; payload-format is ignored"
            ),
            line: Some(line),
            file: file.map(Path::to_path_buf),
            section: Some("Rule".into()),
        });
    }
}

/// A `RULE-SET` source written as a payload list.
struct PayloadSource<'a> {
    form: PayloadForm,
    text: &'a str,
    /// The reference: a URL or a path.
    name: &'a str,
    /// The file of a local source; lines of a remote source have none.
    file: Option<&'a Path>,
    module: Option<&'a str>,
}

/// Expands a payload list item by item. An item without a profile rule is
/// left out with a warning; a list that cannot be read fails like an invalid
/// line.
fn expand_payload(
    profile: &Profile,
    source: PayloadSource<'_>,
    frame: SetFrame<'_>,
    options: &ExpandOptions,
    report: &mut ExpandReport,
    state: &mut ExpansionState,
) {
    let PayloadSource {
        form,
        text,
        name,
        file,
        module,
    } = source;
    let set_type = frame.set_type;
    let members = match form {
        PayloadForm::Text => Ok(crate::profile::clash::payload_text_members(text)),
        PayloadForm::Yaml => crate::profile::clash::payload_members(text),
    };
    let members = match members {
        Ok(members) => members,
        Err(error) => {
            report.diagnostics.push(Diagnostic {
                severity: Severity::Error,
                message: format!(
                    "invalid {set_type} payload list `{name}`: {}",
                    error.message
                ),
                line: Some(error.line),
                file: file.map(Path::to_path_buf),
                section: Some("Rule".into()),
            });
            return;
        }
    };
    for member in members {
        if state.budget_exhausted {
            break;
        }
        match member.body {
            Ok(body) => expand_set_body_line(
                profile,
                &body,
                frame,
                RuleSite {
                    line: member.line,
                    file,
                    module,
                },
                options,
                report,
                state,
            ),
            Err(reason) => report.diagnostics.push(Diagnostic {
                severity: Severity::Warning,
                message: format!(
                    "{set_type} `{name}` line {}: the item is left out: {reason}",
                    member.line
                ),
                line: Some(member.line),
                file: file.map(Path::to_path_buf),
                section: Some("Rule".into()),
            }),
        }
    }
}

/// Builds a member rule from a `TYPE,VALUE[,parameters…]` set line. The set's policy takes the
/// POLICY position, so every later field of the member stays a parameter.
fn format_set_body_line(body: &str, policy: &str) -> String {
    let body = body.trim();
    if body
        .as_bytes()
        .get(..5)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"FINAL"))
    {
        return body.to_string();
    }
    match split_rule_csv(body) {
        Ok(fields) if fields.len() > 2 => {
            let mut line = fields[..2].to_vec();
            line.push(policy);
            line.extend_from_slice(&fields[2..]);
            line.join(",")
        }
        _ => format!("{body},{policy}"),
    }
}

/// RULE-SET file line without its inline comment. Members of inline sets are
/// already stripped by the profile parser.
fn ruleset_file_member(raw_line: &str) -> String {
    crate::profile::strip_inline_comment(raw_line.trim())
        .0
        .to_string()
}

/// DOMAIN-SET line → rule TYPE,VALUE (without policy).
pub(super) fn domain_set_line_to_rule(line: &str) -> String {
    let line = line.trim();
    if let Some(rest) = line.strip_prefix('.') {
        format!("DOMAIN-SUFFIX,{rest}")
    } else if line.contains('/') {
        // IP CIDR
        if line.contains(':') {
            format!("IP-CIDR6,{line}")
        } else {
            format!("IP-CIDR,{line}")
        }
    } else {
        format!("DOMAIN,{line}")
    }
}

fn find_inline_ruleset<'a>(profile: &'a Profile, name: &str) -> Option<&'a [Entry]> {
    for section in profile.sections_named("Ruleset") {
        let arg = section.arg.as_deref().unwrap_or("");
        if arg.eq_ignore_ascii_case(name) {
            return Some(&section.entries);
        }
    }
    None
}

pub fn resolve_ruleset_local_path(
    base_dir: &Path,
    parent_file: Option<&Path>,
    ref_name: &str,
) -> PathBuf {
    resolve_path(base_dir, parent_file, ref_name)
}

fn resolve_path(base_dir: &Path, parent_file: Option<&Path>, ref_name: &str) -> PathBuf {
    let p = Path::new(ref_name);
    if p.is_absolute() {
        return p.to_path_buf();
    }
    if let Some(parent) = parent_file.and_then(|f| f.parent()) {
        let c = parent.join(p);
        if c.exists() {
            return c;
        }
    }
    base_dir.join(p)
}

fn is_comment_or_empty(s: &str) -> bool {
    let t = s.trim();
    t.is_empty() || t.starts_with('#') || t.starts_with(';') || t.starts_with("//")
}

/// Validate rulesets: expand and surface load errors.
pub fn validate_rulesets(profile: &Profile, options: &ExpandOptions) -> Vec<Diagnostic> {
    let report = expand_profile_rules(profile, options);
    let mut diagnostics = report.diagnostics;
    for expanded in report.rules {
        diagnostics.extend(validate_expanded_pre_matching_rule(
            &expanded.rule,
            expanded.line,
            expanded.file,
        ));
    }
    for section in profile.sections_named("Host") {
        for entry in &section.entries {
            let Some((name, _)) = entry.kv_or_named() else {
                continue;
            };
            let Some((set_type, reference)) = host_set_reference(name) else {
                continue;
            };
            let report = expand_set_reference(
                profile,
                set_type,
                reference,
                entry.line(),
                entry.file().map(PathBuf::as_path),
                options,
            );
            diagnostics.extend(report.diagnostics);
        }
    }
    diagnostics
}

/// Collect remote RULE-SET / DOMAIN-SET resources and their effective refresh
/// interval, and the remote `geosite-url` database when a rule uses GEOSITE.
pub fn collect_remote_rulesets(
    profile: &Profile,
    default_interval: Duration,
) -> Vec<RemoteRuleset> {
    let mut resources = Vec::new();
    let mut uses_geosite = false;
    let rule_sections = profile
        .sections_named("Rule")
        .chain(profile.sections_named("Sub Rule"));
    for section in rule_sections {
        for entry in &section.entries {
            let Entry::List { value, .. } = entry else {
                continue;
            };
            let Ok(parsed) = parse_rule_line(value) else {
                continue;
            };
            if parsed.rtype.eq_ignore_ascii_case("GEOSITE") && !uses_geosite {
                uses_geosite = true;
                if let Some(url) =
                    geosite_source(profile, Path::new(".")).filter(|source| looks_like_url(source))
                {
                    merge_remote_ruleset(&mut resources, &url, Some(default_interval));
                }
            }
            if !parsed.rtype.eq_ignore_ascii_case("RULE-SET")
                && !parsed.rtype.eq_ignore_ascii_case("DOMAIN-SET")
            {
                continue;
            }
            if let Some(url) = &parsed.value
                && looks_like_url(url)
            {
                let interval = remote_rule_interval(&parsed, default_interval);
                merge_remote_ruleset(&mut resources, url, interval);
            }
        }
    }
    for section in profile.sections_named("Host") {
        for entry in &section.entries {
            let Some((name, _)) = entry.kv_or_named() else {
                continue;
            };
            let Some((_, reference)) = host_set_reference(name) else {
                continue;
            };
            if looks_like_url(reference) {
                merge_remote_ruleset(&mut resources, reference, Some(default_interval));
            }
        }
    }
    resources
}

fn remote_rule_interval(rule: &ParsedRule, default_interval: Duration) -> Option<Duration> {
    rule.params
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case("update-interval"))
        .and_then(|(_, value)| value.trim().parse::<i64>().ok())
        .map_or(Some(default_interval), |seconds| match seconds {
            // Zero means "not set" and uses the default; negative stops automatic refresh.
            0 => Some(default_interval),
            1.. => Some(Duration::from_secs(seconds.unsigned_abs())),
            _ => None,
        })
}

pub fn merge_remote_ruleset(
    resources: &mut Vec<RemoteRuleset>,
    url: &str,
    interval: Option<Duration>,
) {
    if let Some(existing) = resources.iter_mut().find(|resource| resource.url == url) {
        existing.update_interval = match (existing.update_interval, interval) {
            (Some(left), Some(right)) => Some(left.min(right)),
            (Some(enabled), None) | (None, Some(enabled)) => Some(enabled),
            (None, None) => None,
        };
    } else {
        resources.push(RemoteRuleset {
            url: url.to_string(),
            update_interval: interval,
        });
    }
}

/// Collect only the remote URLs for callers that do not schedule refreshes.
pub fn collect_remote_ruleset_urls(profile: &Profile) -> Vec<String> {
    collect_remote_rulesets(profile, DEFAULT_RULESET_UPDATE_INTERVAL)
        .into_iter()
        .map(|resource| resource.url)
        .collect()
}

#[cfg(test)]
mod tests;
