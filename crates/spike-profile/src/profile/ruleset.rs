//! RULE-SET / DOMAIN-SET loading and expansion.
//!
//! - RULE-SET file: one rule per line **without** policy (`DOMAIN,example.com`)
//! - DOMAIN-SET file: one domain/IP per line; leading `.` ⇒ suffix match
//! - Inline: `[Ruleset Name]` referenced as `RULE-SET,Name,POLICY`
//! - Built-ins: `SYSTEM`, `LAN` (not expanded from disk)
//! - Remote `http(s)://` URLs: fetched when `remote_texts` is provided (runtime)

use crate::profile::ast::{Entry, Profile};
use crate::profile::diag::{Diagnostic, Severity};
use crate::profile::parse::read_bounded_text;
use crate::profile::rule_schema::{
    ParsedRule, parse_rule_line, validate_expanded_pre_matching_rule,
};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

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
    /// Max nesting depth for RULE-SET including RULE-SET.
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
    /// Maximum aggregate bytes retained in emitted rule text and origins.
    pub max_expanded_rule_bytes: usize,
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

/// One expanded RULE-SET / DOMAIN-SET reference and the contiguous concrete
/// rules it produced, nested references included.
#[derive(Debug, Clone)]
pub struct ExpandedSetScope {
    /// `RULE-SET` or `DOMAIN-SET`, as written.
    pub rtype: String,
    /// Reference value: built-in name, URL, inline name, or local path.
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
}

#[derive(Default)]
struct ExpansionState {
    /// Set keys on the current expansion path, for cycle detection.
    stack: HashSet<String>,
    local_sources: HashMap<PathBuf, Arc<str>>,
    remote_sources: HashSet<String>,
    source_bytes: usize,
    expanded_rule_bytes: usize,
    budget_exhausted: bool,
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

/// Parse a `[Host]` key such as `RULE-SET:path` or `DOMAIN-SET:https://...`.
pub fn host_set_reference(name: &str) -> Option<(&'static str, &str)> {
    let name = name.trim();
    for set_type in ["RULE-SET", "DOMAIN-SET"] {
        let Some((prefix, reference)) = name.split_once(':') else {
            continue;
        };
        if prefix.eq_ignore_ascii_case(set_type) {
            return Some((set_type, reference.trim()));
        }
    }
    None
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
    let RuleSite { line, file, module } = site;
    let rule = rule.clone();

    let is_set = rule.rtype.eq_ignore_ascii_case("RULE-SET")
        || rule.rtype.eq_ignore_ascii_case("DOMAIN-SET");

    if !is_set {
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

    let policy = rule.policy.clone();
    if policy.is_none() {
        report.diagnostics.push(Diagnostic {
            severity: Severity::Error,
            message: format!("{} `{}` missing policy", rule.rtype, ref_name),
            line: Some(line),
            file: file.map(|p| p.to_path_buf()),
            section: Some("Rule".into()),
        });
        return;
    }
    let policy = policy.unwrap();
    let expanded_start = report.rules.len();

    // Built-ins
    if let Some((builtin_name, entries)) = builtin_ruleset(&ref_name) {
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
                    raw_line.trim().to_string()
                };
                expand_set_body_line(
                    profile,
                    &body,
                    SetFrame {
                        set_type: &rule.rtype,
                        policy: &policy,
                        flags: &rule.flags,
                        depth,
                        allow_local_references: false,
                    },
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
            let text = match entry {
                Entry::List { value, .. } => value.clone(),
                Entry::KeyValue { key, value, .. } => format!("{key} = {value}"),
                Entry::Named { name, body, .. } => format!("{name} = {body}"),
                _ => continue,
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
            raw_line.trim().to_string()
        };
        expand_set_body_line(
            profile,
            &body,
            SetFrame {
                set_type: &rule.rtype,
                policy: &policy,
                flags: &rule.flags,
                depth,
                allow_local_references: true,
            },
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
        supports_extended_matching(&expanded.rule)
            && expanded
                .rule
                .flags
                .iter()
                .any(|flag| flag.eq_ignore_ascii_case("extended-matching"))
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
    expanded: ExpandedRule,
) {
    if state.budget_exhausted {
        return;
    }
    let bytes = expanded_rule_bytes(&expanded);
    let next_bytes = state.expanded_rule_bytes.saturating_add(bytes);
    if next_bytes > options.max_expanded_rule_bytes {
        state.budget_exhausted = true;
        report.diagnostics.push(Diagnostic {
            severity: Severity::Error,
            message: format!(
                "ruleset expansion budget exceeded (max {} bytes)",
                options.max_expanded_rule_bytes
            ),
            line: expanded.line,
            file: expanded.file,
            section: Some("Rule".into()),
        });
        return;
    }
    state.expanded_rule_bytes = next_bytes;
    report.rules.push(expanded);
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
        "DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-KEYWORD" | "DOMAIN-WILDCARD" | "URL-REGEX"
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
                sub.policy = Some(policy.to_string());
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

fn format_set_body_line(body: &str, policy: &str) -> String {
    let body = body.trim();
    // If the body already looks like it has a policy (3+ CSV parts for simple rules),
    // still append only when it's clearly TYPE,VALUE form.
    // Heuristic: if parse succeeds with policy missing, we already attach.
    // Always append policy as last segment if not present.
    if body.to_ascii_uppercase().starts_with("FINAL") {
        return body.to_string();
    }
    // Don't double-append if body already ends with same policy — rare in set files.
    format!("{body},{policy}")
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

fn looks_like_url(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    l.starts_with("http://") || l.starts_with("https://")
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
            let (name, line, file) = match entry {
                Entry::Named {
                    name, line, file, ..
                }
                | Entry::KeyValue {
                    key: name,
                    line,
                    file,
                    ..
                } => (name.as_str(), *line, file.as_deref()),
                _ => continue,
            };
            let Some((set_type, reference)) = host_set_reference(name) else {
                continue;
            };
            let report = expand_set_reference(profile, set_type, reference, line, file, options);
            diagnostics.extend(report.diagnostics);
        }
    }
    diagnostics
}

/// Collect remote RULE-SET / DOMAIN-SET resources and their effective refresh interval.
pub fn collect_remote_rulesets(
    profile: &Profile,
    default_interval: Duration,
) -> Vec<RemoteRuleset> {
    let mut resources = Vec::new();
    for section in profile.sections_named("Rule") {
        for entry in &section.entries {
            let Entry::List { value, .. } = entry else {
                continue;
            };
            let Ok(parsed) = parse_rule_line(value) else {
                continue;
            };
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
            let name = match entry {
                Entry::Named { name, .. } | Entry::KeyValue { key: name, .. } => name,
                _ => continue,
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
mod tests {
    use super::*;
    use crate::profile::parse::{ParseOptions, parse_file};
    use crate::profile::validate_ruleset_file;
    use std::fs;
    use std::io::Write;

    #[test]
    fn failed_sources_keep_local_and_remote_resource_identities() {
        let root = std::env::temp_dir().join(format!(
            "spike-mock-ruleset-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        let url = "https://example.test/mock-rules";
        let profile = crate::profile::parse_str(
            &format!("[Rule]\nRULE-SET,mock-missing.list,DIRECT\nRULE-SET,{url},DIRECT\n"),
            &ParseOptions::default(),
        )
        .unwrap();
        let report = expand_profile_rules(
            &profile,
            &ExpandOptions {
                base_dir: root.clone(),
                remote_texts: HashMap::from([(url.into(), format!("RULE-SET,{url}"))]),
                ..Default::default()
            },
        );
        let missing = root
            .canonicalize()
            .unwrap()
            .join("mock-missing.list")
            .to_string_lossy()
            .into_owned();
        assert!(report.source_references.contains_key(&missing));
        assert!(report.failed_sources.contains(&missing));
        assert!(report.failed_sources.contains(url));
        assert!(report.loaded_files.is_empty());
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn resource_references_pair_module_ownership_with_format_through_nested_sources() {
        let parent = "https://sets.example.test/parent.list";
        let shared = "https://sets.example.test/shared.list";
        let mut profile = crate::profile::parse_str(
            &format!("[Rule]\nRULE-SET,{parent},DIRECT\nDOMAIN-SET,{shared},DIRECT\nRULE-SET,{shared},DIRECT\n"),
            &ParseOptions::default(),
        ).unwrap();
        profile.sections[0].entries[0].set_module("Alpha");
        profile.sections[0].entries[1].set_module("Beta");
        let report = expand_profile_rules(
            &profile,
            &ExpandOptions {
                remote_texts: HashMap::from([
                    (parent.into(), format!("DOMAIN-SET,{shared}\n")),
                    (shared.into(), String::new()),
                ]),
                ..Default::default()
            },
        );
        assert!(
            !report
                .diagnostics
                .iter()
                .any(|d| d.severity == Severity::Error)
        );
        let reference = |rtype: &str, module: Option<&str>| RulesetSourceReference {
            rtype: rtype.into(),
            module: module.map(str::to_owned),
        };
        assert_eq!(
            report.source_references,
            BTreeMap::from([
                (
                    parent.into(),
                    BTreeSet::from([reference("RULE-SET", Some("Alpha"))])
                ),
                (
                    shared.into(),
                    BTreeSet::from([
                        reference("DOMAIN-SET", Some("Alpha")),
                        reference("DOMAIN-SET", Some("Beta")),
                        reference("RULE-SET", None),
                    ])
                ),
            ])
        );
        assert_eq!(report.remote_rulesets.len(), 2);
    }

    #[test]
    fn inline_resource_ownership_comes_from_its_definition_not_its_caller() {
        let dir = tempfile_dir();
        fs::write(dir.join("parent.list"), "DOMAIN-SET,child.list\n").unwrap();
        fs::write(dir.join("child.list"), "nested.example.test\n").unwrap();
        let remote = "https://sets.example.test/module.list";
        let mut profile = crate::profile::parse_str(
            &format!("[Ruleset Main]\nRULE-SET,parent.list\n[Ruleset Module]\nDOMAIN-SET,{remote}\n[Rule]\nRULE-SET,Main,DIRECT\nRULE-SET,Module,DIRECT\nFINAL,DIRECT\n"),
            &ParseOptions::default(),
        ).unwrap();
        profile.sections[1].entries[0].set_module("Definition");
        profile.sections[2].entries[0].set_module("Caller");
        let report = expand_profile_rules(
            &profile,
            &ExpandOptions {
                base_dir: dir.clone(),
                remote_texts: HashMap::from([(remote.into(), String::new())]),
                ..Default::default()
            },
        );
        assert!(
            !report
                .diagnostics
                .iter()
                .any(|d| d.severity == Severity::Error)
        );
        for name in ["parent.list", "child.list"] {
            let path = dir
                .join(name)
                .canonicalize()
                .unwrap()
                .to_string_lossy()
                .into_owned();
            assert_eq!(report.source_references[&path].len(), 1);
            assert!(
                report.source_references[&path]
                    .iter()
                    .all(|r| r.module.is_none())
            );
        }
        assert_eq!(
            report.source_references[remote],
            BTreeSet::from([RulesetSourceReference {
                rtype: "DOMAIN-SET".into(),
                module: Some("Definition".into()),
            }])
        );
        assert_eq!(report.loaded_files.len(), 2);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn source_types_follow_actual_nested_expansion() {
        let dir = tempfile_dir();
        fs::write(
            dir.join("rules.list"),
            "DOMAIN,blocked.example.test\nDOMAIN-SET,domains.list\n",
        )
        .unwrap();
        fs::write(dir.join("domains.list"), "domain.example.test\n").unwrap();
        let remote = "https://sets.example.test/shared.list";
        let profile = crate::profile::parse_str(
            &format!("[Ruleset Inline]\nRULE-SET,rules.list\n[Ruleset Unused]\nRULE-SET,unused.list\n[Rule]\nRULE-SET,Inline,REJECT\nRULE-SET,rules.list,DIRECT\nRULE-SET,LAN,DIRECT\nRULE-SET,{remote},DIRECT\nDOMAIN-SET,{remote},DIRECT\nFINAL,DIRECT\n"),
            &ParseOptions::default(),
        ).unwrap();
        let report = expand_profile_rules(
            &profile,
            &ExpandOptions {
                base_dir: dir.clone(),
                remote_texts: HashMap::from([(remote.into(), String::new())]),
                ..Default::default()
            },
        );
        assert!(
            !report
                .diagnostics
                .iter()
                .any(|d| d.severity == Severity::Error)
        );
        let path = |name: &str| {
            dir.join(name)
                .canonicalize()
                .unwrap()
                .to_string_lossy()
                .into_owned()
        };
        assert_eq!(
            report.source_types,
            BTreeMap::from([
                (path("rules.list"), BTreeSet::from(["RULE-SET".into()])),
                (path("domains.list"), BTreeSet::from(["DOMAIN-SET".into()])),
                (
                    remote.into(),
                    BTreeSet::from(["RULE-SET".into(), "DOMAIN-SET".into()])
                ),
            ])
        );
        assert_eq!(report.remote_rulesets.len(), 1);
        assert_eq!(report.loaded_files.len(), 2);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn expand_remote_ruleset_from_map() {
        let profile = crate::profile::parse_str(
            "[Rule]\nRULE-SET,https://rules.example.test/ads.list,REJECT\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let mut remote = std::collections::HashMap::new();
        remote.insert(
            "https://rules.example.test/ads.list".into(),
            "DOMAIN-SUFFIX,ads.example.test\nDOMAIN,tracker.example.test\n".into(),
        );
        let report = expand_profile_rules(
            &profile,
            &ExpandOptions {
                expand_local: true,
                remote_texts: remote,
                ..Default::default()
            },
        );
        assert!(report.rules.iter().any(|r| {
            r.rule.rtype == "DOMAIN-SUFFIX"
                && r.rule.value.as_deref() == Some("ads.example.test")
                && r.rule.policy.as_deref() == Some("REJECT")
        }));
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.message.contains("remote expanded"))
        );
    }

    #[test]
    fn nested_remote_refresh_metadata_tracks_reachable_named_sets() {
        let parent = "https://sets.example.test/parent.list";
        let child = "https://sets.example.test/child.list";
        let disabled = "https://sets.example.test/disabled.list";
        let profile = crate::profile::parse_str(
            &format!("[Ruleset Unused]\nRULE-SET,https://sets.example.test/unused.list\n[Ruleset Used]\nRULE-SET,{parent},update-interval=-1\n[Rule]\nRULE-SET,Used,REJECT\nFINAL,DIRECT\n"),
            &ParseOptions::default(),
        ).unwrap();
        let report = expand_profile_rules(
            &profile,
            &ExpandOptions {
                remote_update_interval: Duration::from_secs(300),
                remote_texts: HashMap::from([(
                    parent.into(),
                    format!(
                        "DOMAIN-SET,{child},update-interval=120\nDOMAIN-SET,{child},update-interval=-1\nDOMAIN-SET,{child},update-interval=60\nDOMAIN-SET,{disabled},update-interval=-1\n"
                    ),
                )]),
                ..Default::default()
            },
        );
        assert_eq!(
            report.remote_rulesets,
            vec![
                RemoteRuleset {
                    url: parent.into(),
                    update_interval: None
                },
                RemoteRuleset {
                    url: child.into(),
                    update_interval: Some(Duration::from_secs(60))
                },
                RemoteRuleset {
                    url: disabled.into(),
                    update_interval: None
                },
            ]
        );
        assert!(
            !report
                .diagnostics
                .iter()
                .any(|d| d.severity == Severity::Error)
        );
    }

    #[test]
    fn wildcard_rules_inherit_policy_and_flags() {
        let profile = crate::profile::parse_str(
            "[Ruleset Wildcards]\n\
             DOMAIN-WILDCARD,cdn[1-3]-*.example.test\n\
             [Rule]\n\
             RULE-SET,Wildcards,REJECT,extended-matching\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let report = expand_profile_rules(
            &profile,
            &ExpandOptions {
                expand_local: true,
                ..Default::default()
            },
        );
        let wildcard = report
            .rules
            .iter()
            .find(|expanded| expanded.rule.rtype == "DOMAIN-WILDCARD")
            .expect("wildcard rule should expand");
        assert_eq!(wildcard.rule.policy.as_deref(), Some("REJECT"));
        assert!(
            wildcard
                .rule
                .flags
                .iter()
                .any(|flag| flag == "extended-matching")
        );
    }

    #[test]
    fn one_extended_domain_entry_enables_matching_for_the_whole_set() {
        let profile = crate::profile::parse_str(
            "[Ruleset Domains]\n\
             DOMAIN,first.example.test\n\
             IP-CIDR,192.0.2.0/24\n\
             DOMAIN-KEYWORD,trigger,extended-matching\n\
             [Rule]\n\
             RULE-SET,Domains,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let report = expand_profile_rules(
            &profile,
            &ExpandOptions {
                expand_local: true,
                ..Default::default()
            },
        );

        let first = report
            .rules
            .iter()
            .find(|expanded| expanded.rule.value.as_deref() == Some("first.example.test"))
            .expect("first domain should expand");
        assert!(
            first
                .rule
                .flags
                .iter()
                .any(|flag| flag.eq_ignore_ascii_case("extended-matching"))
        );
        let cidr = report
            .rules
            .iter()
            .find(|expanded| expanded.rule.rtype == "IP-CIDR")
            .expect("CIDR should expand");
        assert!(
            !cidr
                .rule
                .flags
                .iter()
                .any(|flag| flag.eq_ignore_ascii_case("extended-matching")),
            "the domain-only modifier must not leak to incompatible entries"
        );
    }

    #[test]
    fn remote_inventory_includes_host_set_bindings_once() {
        let profile = crate::profile::parse_str(
            "[Host]\n\
             DOMAIN-SET:https://sets.example.test/domains.list = 192.0.2.10\n\
             RULE-SET:https://sets.example.test/rules.list = server:192.0.2.53\n\
             [Rule]\n\
             RULE-SET,https://sets.example.test/rules.list,DIRECT\n\
             FINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();

        assert_eq!(
            collect_remote_ruleset_urls(&profile),
            [
                "https://sets.example.test/rules.list".to_string(),
                "https://sets.example.test/domains.list".to_string(),
            ]
        );
    }

    #[test]
    fn remote_inventory_merges_effective_update_intervals() {
        let profile = crate::profile::parse_str(
            "[Host]\n\
             DOMAIN-SET:https://sets.example.test/hosts.list = 192.0.2.10\n\
             [Rule]\n\
             RULE-SET,https://sets.example.test/shared.list,DIRECT,update-interval=-1\n\
             DOMAIN-SET,https://sets.example.test/shared.list,DIRECT,update-interval=120\n\
             RULE-SET,https://sets.example.test/shared.list,DIRECT,update-interval=60\n\
             RULE-SET,https://sets.example.test/disabled.list,DIRECT,update-interval=-1\n\
             DOMAIN-SET,https://sets.example.test/zero.list,DIRECT,update-interval=0\n\
             FINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();

        assert_eq!(
            collect_remote_rulesets(&profile, Duration::from_secs(300)),
            [
                RemoteRuleset {
                    url: "https://sets.example.test/shared.list".into(),
                    update_interval: Some(Duration::from_secs(60)),
                },
                RemoteRuleset {
                    url: "https://sets.example.test/disabled.list".into(),
                    update_interval: None,
                },
                RemoteRuleset {
                    url: "https://sets.example.test/zero.list".into(),
                    update_interval: Some(Duration::from_secs(300)),
                },
                RemoteRuleset {
                    url: "https://sets.example.test/hosts.list".into(),
                    update_interval: Some(Duration::from_secs(300)),
                },
            ]
        );
    }

    #[test]
    fn inline_members_keep_their_physical_source_for_local_references() {
        let dir = tempfile_dir();
        let child = dir.join("child");
        fs::create_dir(&child).unwrap();
        let root = dir.join("Example.conf");
        fs::write(&root, "[Ruleset Outer]\n#!include child/Inline.conf\n[Rule]\nRULE-SET,Outer,REJECT\nFINAL,DIRECT\n").unwrap();
        fs::write(
            child.join("Inline.conf"),
            "[Ruleset Outer]\nRULE-SET,Rules.list\n",
        )
        .unwrap();
        fs::write(child.join("Rules.list"), "DOMAIN,correct.example.test\n").unwrap();
        fs::write(dir.join("Rules.list"), "DOMAIN,wrong.example.test\n").unwrap();
        let profile = parse_file(&root, &ParseOptions::default()).unwrap();
        let report = expand_profile_rules(
            &profile,
            &ExpandOptions {
                base_dir: dir.clone(),
                ..Default::default()
            },
        );
        assert!(
            !report
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.severity == Severity::Error)
        );
        assert!(report.rules.iter().any(|entry| entry.rule.value.as_deref()
            == Some("correct.example.test")
            && entry.rule.policy.as_deref() == Some("REJECT")));
        assert!(
            !report
                .rules
                .iter()
                .any(|entry| entry.rule.value.as_deref() == Some("wrong.example.test"))
        );
        validate_ruleset_file(&root, "Outer", None).unwrap();
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn expand_local_ruleset() {
        let dir = tempfile_dir();
        let set_path = dir.join("ads.list");
        fs::write(
            &set_path,
            "DOMAIN-SUFFIX,ads.example\nDOMAIN,tracker.test\n",
        )
        .unwrap();

        let conf = dir.join("main.conf");
        let mut f = fs::File::create(&conf).unwrap();
        writeln!(
            f,
            "[Proxy]\nA = http, 1.1.1.1, 80\n[Rule]\nRULE-SET,ads.list,REJECT\nFINAL,A\n"
        )
        .unwrap();

        let profile = parse_file(
            &conf,
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let report = expand_profile_rules(
            &profile,
            &ExpandOptions {
                base_dir: dir.clone(),
                ..Default::default()
            },
        );
        assert!(
            report
                .diagnostics
                .iter()
                .all(|d| d.severity != Severity::Error),
            "{:?}",
            report.diagnostics
        );
        assert!(report.rules.iter().any(|r| {
            r.rule.rtype == "DOMAIN-SUFFIX"
                && r.rule.value.as_deref() == Some("ads.example")
                && r.rule.policy.as_deref() == Some("REJECT")
        }));
        assert!(report.rules.iter().any(|r| r.rule.rtype == "FINAL"));
    }

    #[test]
    fn pre_matching_ruleset_rejects_unsupported_child_types() {
        let dir = tempfile_dir();
        let set_path = dir.join("invalid-pre-match.list");
        fs::write(
            &set_path,
            "DOMAIN,blocked.example.test\n\
             AND,((DEST-PORT,443),(PROTOCOL,TCP))\n",
        )
        .unwrap();
        let profile = crate::profile::parse_str(
            "[Rule]\nRULE-SET,invalid-pre-match.list,REJECT,pre-matching\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let diagnostics = validate_rulesets(
            &profile,
            &ExpandOptions {
                base_dir: dir,
                ..Default::default()
            },
        );
        assert!(diagnostics.iter().any(|diagnostic| {
            diagnostic.severity == Severity::Error
                && diagnostic
                    .message
                    .contains("unsupported rule type `PROTOCOL`")
        }));
    }

    #[test]
    fn expand_domain_set_dot_suffix() {
        let dir = tempfile_dir();
        let set_path = dir.join("dom.txt");
        fs::write(&set_path, ".google.com\nexample.com\n").unwrap();
        let conf = dir.join("main.conf");
        fs::write(&conf, "[Rule]\nDOMAIN-SET,dom.txt,DIRECT\nFINAL,DIRECT\n").unwrap();
        let profile = parse_file(&conf, &ParseOptions::default()).unwrap();
        let report = expand_profile_rules(
            &profile,
            &ExpandOptions {
                base_dir: dir,
                ..Default::default()
            },
        );
        assert!(report.rules.iter().any(|r| {
            r.rule.rtype == "DOMAIN-SUFFIX" && r.rule.value.as_deref() == Some("google.com")
        }));
        assert!(report.rules.iter().any(|r| {
            r.rule.rtype == "DOMAIN" && r.rule.value.as_deref() == Some("example.com")
        }));
    }

    #[test]
    fn expansion_stops_at_the_configured_byte_budget() {
        let profile = crate::profile::parse_str(
            "[Ruleset Many]\n\
             DOMAIN,one.example.test\n\
             DOMAIN,two.example.test\n\
             DOMAIN,three.example.test\n\
             [Rule]\n\
             RULE-SET,Many,REJECT\n\
             FINAL,DIRECT\n",
            &ParseOptions::default(),
        )
        .unwrap();
        let baseline = expand_profile_rules(&profile, &ExpandOptions::default());
        let budget = baseline.rules.iter().take(2).map(expanded_rule_bytes).sum();
        let report = expand_profile_rules(
            &profile,
            &ExpandOptions {
                max_expanded_rule_bytes: budget,
                ..Default::default()
            },
        );

        assert_eq!(report.rules.len(), 2);
        assert_eq!(
            report
                .diagnostics
                .iter()
                .filter(|diagnostic| diagnostic.message.contains("expansion budget exceeded"))
                .count(),
            1
        );
        assert!(
            report
                .rules
                .iter()
                .all(|expanded| expanded.rule.rtype == "DOMAIN")
        );
    }

    #[test]
    #[ignore = "release-only million-entry resource regression"]
    fn large_resources_have_no_entry_count_limit() {
        const COUNT: usize = 1_000_001;
        for (kind, line) in [
            ("DOMAIN-SET", "example.test\n"),
            ("RULE-SET", "DOMAIN,example.test\n"),
        ] {
            let source = line.repeat(COUNT);
            let entries = if kind == "DOMAIN-SET" {
                crate::profile::domain_set_entries(&source)
            } else {
                crate::profile::ruleset_resource_entries(&source)
            }
            .unwrap();
            assert_eq!(entries.len(), COUNT);
            assert!(entries.iter().all(|entry| entry.error.is_none()));
            drop(entries);
            let profile = crate::profile::parse_str(
                &format!("[Rule]\n{kind},https://sets.example.test/mock-list,DIRECT\n"),
                &ParseOptions::default(),
            )
            .unwrap();
            let report = expand_profile_rules(
                &profile,
                &ExpandOptions {
                    remote_texts: HashMap::from([(
                        "https://sets.example.test/mock-list".into(),
                        source,
                    )]),
                    ..Default::default()
                },
            );
            assert!(
                report
                    .diagnostics
                    .iter()
                    .all(|diagnostic| diagnostic.severity != Severity::Error),
                "{:?}",
                report.diagnostics
            );
            assert_eq!(report.rules.len(), COUNT);
        }
    }

    #[test]
    fn repeated_local_set_reuses_the_canonical_source() {
        let dir = tempfile_dir();
        fs::write(dir.join("shared.list"), "DOMAIN,shared.example.test\n").unwrap();
        let profile = crate::profile::parse_str(
            "[Rule]\n\
             RULE-SET,shared.list,REJECT\n\
             RULE-SET,shared.list,DIRECT\n",
            &ParseOptions::default(),
        )
        .unwrap();
        let report = expand_profile_rules(
            &profile,
            &ExpandOptions {
                base_dir: dir,
                ..Default::default()
            },
        );

        assert_eq!(report.loaded_files.len(), 1);
        assert!(report.rules.iter().any(|expanded| {
            expanded.rule.value.as_deref() == Some("shared.example.test")
                && expanded.rule.policy.as_deref() == Some("REJECT")
        }));
        assert!(report.rules.iter().any(|expanded| {
            expanded.rule.value.as_deref() == Some("shared.example.test")
                && expanded.rule.policy.as_deref() == Some("DIRECT")
        }));
    }

    #[test]
    fn expand_builtin_rulesets_into_runtime_rules() {
        let profile = crate::profile::parse_str(
            "[Rule]\nRULE-SET,lan,Private,no-resolve\nRULE-SET,SYSTEM,System\nFINAL,DIRECT\n",
            &ParseOptions::default(),
        )
        .unwrap();
        let report = expand_profile_rules(&profile, &ExpandOptions::default());

        assert!(
            report
                .diagnostics
                .iter()
                .all(|diagnostic| diagnostic.severity != Severity::Error),
            "{:?}",
            report.diagnostics
        );
        assert!(
            report
                .rules
                .iter()
                .all(|expanded| !expanded.rule.rtype.eq_ignore_ascii_case("RULE-SET"))
        );
        let local = report
            .rules
            .iter()
            .find(|expanded| {
                expanded.rule.rtype == "DOMAIN-SUFFIX"
                    && expanded.rule.value.as_deref() == Some("local")
            })
            .unwrap();
        assert_eq!(local.rule.policy.as_deref(), Some("Private"));
        assert_eq!(local.origin, "builtin:LAN");
        assert!(
            local
                .rule
                .flags
                .iter()
                .any(|flag| flag.eq_ignore_ascii_case("no-resolve"))
        );

        let captive = report
            .rules
            .iter()
            .find(|expanded| expanded.rule.value.as_deref() == Some("captive.apple.com"))
            .unwrap();
        assert_eq!(captive.rule.policy.as_deref(), Some("System"));
        assert_eq!(captive.origin, "builtin:SYSTEM");
        assert!(report.rules.iter().any(|expanded| {
            expanded.rule.rtype == "PROCESS-NAME"
                && expanded.rule.value.as_deref() == Some("trustd")
        }));
        assert!(report.rules.iter().any(|expanded| {
            expanded.rule.rtype == "PROCESS-NAME"
                && expanded.rule.value.as_deref() == Some("netbiosd")
        }));
        assert!(report.rules.iter().all(|expanded| {
            expanded.origin != "builtin:SYSTEM" || expanded.rule.rtype != "USER-AGENT"
        }));
        assert_eq!(
            report
                .rules
                .iter()
                .filter(|expanded| expanded.origin == "builtin:LAN")
                .count(),
            LAN_RULESET.len()
        );
        assert_eq!(
            report
                .rules
                .iter()
                .filter(|expanded| expanded.origin == "builtin:SYSTEM")
                .count(),
            SYSTEM_RULESET.len()
        );
    }

    #[test]
    fn missing_file_errors() {
        let profile = crate::profile::parse_str(
            "[Rule]\nRULE-SET,nope.list,DIRECT\nFINAL,DIRECT\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let diags = validate_rulesets(&profile, &ExpandOptions::default());
        assert!(diags.iter().any(|d| d.message.contains("not found")));
    }

    fn tempfile_dir() -> PathBuf {
        // Parallel tests can read the same clock value.
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let mut d = std::env::temp_dir();
        d.push(format!(
            "spike-ruleset-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }
}
