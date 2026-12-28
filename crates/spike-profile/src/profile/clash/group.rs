//! Converts the proxies, proxy providers and proxy groups of a YAML
//! configuration, and names them in the profile.

use super::fields::Fields;
use super::output::{GROUP, Output, PROXY, fits_line};
use super::proxy;
use super::yaml::{Kind, Node, YamlError};
use crate::profile::BUILTIN_POLICIES;
use crate::profile::definition::clean_name;
use crate::profile::document::MAX_PROFILE_DOCUMENT_BYTES;
use fancy_regex::{Expander, Regex};
use std::collections::{HashMap, HashSet};
use std::io::{self, Write};

/// Names the configuration reserves for built-in policies.
const RESERVED: &[&str] = &["DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE"];

/// What a policy name of the configuration refers to in the profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Target {
    Policy(String),
    /// `PASS`: matching goes on with the next rule.
    Pass,
    /// A policy that was left out or never defined.
    Missing,
}

/// Profile names of the configuration's policies.
#[derive(Default)]
pub(super) struct Names {
    /// YAML name → profile name, or `None` for a policy that was left out.
    policies: HashMap<String, Option<String>>,
    /// Provider name → hidden group name, in the same way.
    providers: HashMap<String, Option<String>>,
    taken: HashSet<String>,
    next_suffix: HashMap<String, usize>,
    /// Profile names of the configuration's own proxies, in order.
    proxies: Vec<String>,
    /// Whether the profile also lists the proxies of inline providers.
    provider_proxies: bool,
}

impl Names {
    fn new() -> Self {
        Self {
            taken: BUILTIN_POLICIES
                .iter()
                .map(|name| name.to_string())
                .collect(),
            ..Self::default()
        }
    }

    /// A profile name for `name`, unique among the profile's policies.
    fn claim(&mut self, name: &str) -> String {
        let base = profile_name(name);
        let base = if base.is_empty() {
            "Policy".to_string()
        } else {
            base
        };
        if self.taken.insert(base.clone()) {
            return base;
        }
        let next = self.next_suffix.entry(base.clone()).or_insert(2);
        loop {
            let candidate = format!("{base} {next}");
            *next += 1;
            if self.taken.insert(candidate.clone()) {
                return candidate;
            }
        }
    }

    pub(super) fn target(&self, name: &str) -> Target {
        let name = name.trim();
        match name {
            "DIRECT" | "REJECT" | "REJECT-DROP" => Target::Policy(name.into()),
            // The configuration's placeholder for a group without members.
            "COMPATIBLE" => Target::Policy("REJECT".into()),
            "PASS" => Target::Pass,
            _ => match self.policies.get(name) {
                Some(Some(profile)) => Target::Policy(profile.clone()),
                _ => Target::Missing,
            },
        }
    }

    fn provider(&self, name: &str) -> Option<&str> {
        self.providers.get(name.trim())?.as_deref()
    }

    /// Whether the configuration already defines a policy named `name`.
    fn defines(&self, name: &str) -> bool {
        self.policies.contains_key(name)
    }

    /// Whether the policy `name` is in the profile rather than left out.
    fn keeps(&self, name: &str) -> bool {
        matches!(self.policies.get(name), Some(Some(_)))
    }

    /// Whether the configuration already defines a provider named `name`.
    fn defines_provider(&self, name: &str) -> bool {
        self.providers.contains_key(name)
    }

    /// Records the profile name of a policy, or `None` when it is left out.
    fn set_policy(&mut self, name: &str, profile: Option<String>) {
        self.policies.insert(name.to_string(), profile);
    }

    /// Records the hidden group of a provider, or `None` when it is left out.
    fn set_provider(&mut self, name: &str, group: Option<String>) {
        self.providers.insert(name.to_string(), group);
    }

    /// Records a proxy written to the profile: one of the configuration's
    /// own, or one of an inline provider.
    fn add_proxy(&mut self, name: &str, own: bool) {
        if own {
            self.proxies.push(name.to_string());
        } else {
            self.provider_proxies = true;
        }
    }

    /// The configuration's own proxies, when groups must list them so as to
    /// leave out those of inline providers.
    fn listed_proxies(&self) -> Option<&[String]> {
        self.provider_proxies.then_some(self.proxies.as_slice())
    }

    /// Whether `profile` names one of the configuration's own proxies.
    fn is_proxy(&self, profile: &str) -> bool {
        self.proxies.iter().any(|proxy| proxy == profile)
    }

    /// The hidden groups of every provider that was converted, sorted.
    fn provider_groups(&self) -> Vec<String> {
        let mut groups: Vec<_> = self.providers.values().flatten().cloned().collect();
        groups.sort();
        groups
    }
}

/// A name as a profile can hold it: no character that separates fields or
/// starts a comment.
fn profile_name(name: &str) -> String {
    let name: String = clean_name(name)
        .chars()
        .map(|c| match c {
            ',' => '，',
            '"' => '＂',
            '\'' => '＇',
            other => other,
        })
        .collect();
    let mut out = String::with_capacity(name.len());
    let mut chars = name.chars().peekable();
    let mut after_space = true;
    while let Some(c) = chars.next() {
        let comment = match c {
            '#' => Some('＃'),
            ';' => Some('；'),
            '/' if chars.peek() == Some(&'/') => Some('／'),
            _ => None,
        };
        match comment {
            Some(replacement) if after_space => out.push(replacement),
            _ => out.push(c),
        }
        after_space = c == ' ';
    }
    out
}

/// A proxy waiting for its `dialer-proxy` to resolve.
struct Pending {
    line: usize,
    yaml_name: String,
    name: String,
    kind: PendingKind,
    dialer: Option<String>,
}

enum PendingKind {
    Proxy(String),
    WireGuard(Vec<String>),
}

/// A `key=value` group parameter, quoted when the value needs it.
fn param(key: &str, value: &str) -> Result<String, String> {
    if value.contains('"') {
        return Err(format!("the `{key}` value cannot hold `\"`"));
    }
    if value.contains(',') || value.trim() != value || value.is_empty() {
        Ok(format!("{key}=\"{value}\""))
    } else {
        Ok(format!("{key}={value}"))
    }
}

/// A `policy-regex-filter` keeping names that match `filter` and not
/// `exclude`; each holds alternatives separated by a backtick.
fn regex_filter(filter: Option<&str>, exclude: Option<&str>) -> Option<String> {
    let alternatives = |patterns: &str| {
        patterns
            .split('`')
            .filter(|pattern| !pattern.is_empty())
            .map(|pattern| format!("(?:{pattern})"))
            .collect::<Vec<_>>()
            .join("|")
    };
    let filter = filter.map(alternatives).filter(|filter| !filter.is_empty());
    let exclude = exclude
        .map(alternatives)
        .filter(|exclude| !exclude.is_empty());
    match (filter, exclude) {
        (None, None) => None,
        (Some(filter), None) => Some(filter),
        (None, Some(exclude)) => Some(format!("^(?!.*(?:{exclude}))")),
        (Some(filter), Some(exclude)) => Some(format!("^(?!.*(?:{exclude}))(?=.*(?:{filter}))")),
    }
}

/// Converts proxies, providers and groups, and returns their profile names.
pub(super) fn convert(top: &mut Fields<'_>, out: &mut Output) -> Result<Names, YamlError> {
    let mut names = Names::new();
    let proxies = list(top.get("proxies"), "proxies")?;
    let groups = list(top.get("proxy-groups"), "proxy-groups")?;
    let providers = match top.get("proxy-providers") {
        None => &[][..],
        Some(node) => node.entries().ok_or_else(|| YamlError {
            line: node.line,
            message: format!(
                "`proxy-providers` must be a mapping, not {}",
                node.kind_name()
            ),
        })?,
    };

    let mut pending = Vec::new();
    for item in proxies.iter().filter(|item| !item.is_null()) {
        if let Some(proxy) = read_proxy(item, &mut names, out) {
            pending.push(proxy);
        }
    }
    // Groups share the namespace of proxies.
    let mut group_names = Vec::new();
    for item in groups.iter().filter(|item| !item.is_null()) {
        let name = item
            .get("name")
            .and_then(Node::text)
            .map(str::trim)
            .unwrap_or_default();
        let claimed = if name.is_empty() {
            out.note(item.line, GROUP, "a proxy group without a name is left out");
            None
        } else if RESERVED.contains(&name) {
            out.note(
                item.line,
                GROUP,
                format!("the proxy group `{name}` uses a reserved name and is left out"),
            );
            None
        } else if names.defines(name) {
            out.note(
                item.line,
                GROUP,
                format!("the name `{name}` is used twice; the proxy group is left out"),
            );
            None
        } else {
            let claimed = names.claim(name);
            if claimed != name {
                out.note(
                    item.line,
                    GROUP,
                    format!("the proxy group `{name}` is named `{claimed}` in the profile"),
                );
            }
            names.set_policy(name, Some(claimed.clone()));
            Some(claimed)
        };
        group_names.push(claimed);
    }
    let mut sources = Vec::with_capacity(providers.len());
    for (key, spec) in providers {
        let Some(name) = key.text().map(str::trim).filter(|name| !name.is_empty()) else {
            out.note(
                key.line,
                GROUP,
                "a proxy provider without a name is left out",
            );
            continue;
        };
        if names.defines_provider(name) {
            out.note(
                key.line,
                GROUP,
                format!("the proxy provider `{name}` is defined twice; the second is left out"),
            );
            continue;
        }
        let claimed = names.claim(name);
        names.set_provider(name, Some(claimed));
        sources.push((key.line, name, spec));
    }

    resolve_dialers(&mut pending, &mut names, out);
    let mut sections = HashSet::new();
    for proxy in pending {
        let underlying = match proxy.dialer.as_deref().map(|dialer| names.target(dialer)) {
            Some(Target::Policy(underlying)) => Some(underlying),
            _ => None,
        };
        names.add_proxy(&proxy.name, true);
        write_proxy(
            out,
            &mut sections,
            ProxyLine {
                line: proxy.line,
                name: proxy.name,
                kind: proxy.kind,
                underlying,
            },
        );
    }

    let mut hidden = Vec::new();
    for (source_line, name, spec) in sources {
        out.check()?;
        match provider(name, spec, &mut names, &mut sections, out) {
            Ok(line) => hidden.push((source_line, line)),
            Err(reason) => {
                out.note(
                    source_line,
                    GROUP,
                    format!("the proxy provider `{name}` is left out: {reason}"),
                );
                names.set_provider(name, None);
            }
        }
    }
    for (item, name) in groups
        .iter()
        .filter(|item| !item.is_null())
        .zip(group_names)
    {
        out.check()?;
        let Some(name) = name else { continue };
        let yaml_name = item
            .get("name")
            .and_then(Node::text)
            .map(str::trim)
            .unwrap_or_default();
        let (body, hops) = proxy_group(yaml_name, &name, item, &mut names, out);
        let entry = format!("{name} = {body}");
        if fits_line(&entry) && hops.iter().all(|hop| fits_line(hop)) {
            out.push(GROUP, item.line, entry);
            for hop in hops {
                out.push(GROUP, item.line, hop);
            }
        } else {
            out.note(
                item.line,
                GROUP,
                format!(
                    "the proxy group `{yaml_name}` cannot be written to a profile line and rejects"
                ),
            );
            out.push(GROUP, item.line, format!("{name} = select, REJECT"));
        }
    }
    for (line, entry) in hidden {
        out.push(GROUP, line, entry);
    }
    Ok(names)
}

/// A converted proxy ready to be written.
struct ProxyLine {
    line: usize,
    name: String,
    kind: PendingKind,
    underlying: Option<String>,
}

/// Writes a proxy line, and the section of a WireGuard proxy.
fn write_proxy(out: &mut Output, sections: &mut HashSet<String>, proxy: ProxyLine) {
    let mut entry = match proxy.kind {
        PendingKind::Proxy(body) => format!("{} = {body}", proxy.name),
        PendingKind::WireGuard(section) => {
            let section_name = wireguard_section_name(&proxy.name, sections);
            for entry in section {
                out.push(&format!("WireGuard {section_name}"), proxy.line, entry);
            }
            format!("{} = wireguard, section-name={section_name}", proxy.name)
        }
    };
    if let Some(underlying) = proxy.underlying {
        entry.push_str(&format!(", underlying-proxy={underlying}"));
    }
    out.push(PROXY, proxy.line, entry);
}

/// A `[WireGuard]` section name for a proxy: its own name when that is plain
/// text, unique regardless of case.
fn wireguard_section_name(name: &str, taken: &mut HashSet<String>) -> String {
    let plain = name
        .chars()
        .all(|c| c.is_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.'));
    let mut candidate = if plain {
        name.to_string()
    } else {
        "wireguard".to_string()
    };
    let mut count = 2;
    while !taken.insert(candidate.to_lowercase()) {
        candidate = format!("{} {count}", if plain { name } else { "wireguard" });
        count += 1;
    }
    candidate
}

fn list<'a>(node: Option<&'a Node>, key: &str) -> Result<&'a [Node], YamlError> {
    match node {
        None => Ok(&[]),
        Some(node) => node.items().ok_or_else(|| YamlError {
            line: node.line,
            message: format!("`{key}` must be a list, not {}", node.kind_name()),
        }),
    }
}

fn read_proxy(item: &Node, names: &mut Names, out: &mut Output) -> Option<Pending> {
    let Some(yaml_name) = proxy::proxy_name(item) else {
        out.note(item.line, PROXY, "a proxy without a name is left out");
        return None;
    };
    if RESERVED.contains(&yaml_name) {
        out.note(
            item.line,
            PROXY,
            format!("the proxy `{yaml_name}` uses a reserved name and is left out"),
        );
        return None;
    }
    if names.defines(yaml_name) {
        out.note(
            item.line,
            PROXY,
            format!("the name `{yaml_name}` is used twice; the proxy is left out"),
        );
        return None;
    }
    match convert_proxy(item) {
        Ok((kind, dialer, notes)) => {
            for note in notes {
                out.note(item.line, PROXY, format!("proxy `{yaml_name}`: {note}"));
            }
            let name = names.claim(yaml_name);
            if name != yaml_name {
                out.note(
                    item.line,
                    PROXY,
                    format!("the proxy `{yaml_name}` is named `{name}` in the profile"),
                );
            }
            names.set_policy(yaml_name, Some(name.clone()));
            Some(Pending {
                line: item.line,
                yaml_name: yaml_name.to_string(),
                name,
                kind,
                dialer: dialer.map(|dialer| dialer.trim().to_string()),
            })
        }
        Err(reason) => {
            out.note(
                item.line,
                PROXY,
                format!("the proxy `{yaml_name}` is left out: {reason}"),
            );
            names.set_policy(yaml_name, None);
            None
        }
    }
}

/// A proxy's profile definition, its `dialer-proxy` as written, and the
/// options it ignores.
type ConvertedProxy = (PendingKind, Option<String>, Vec<String>);

fn convert_proxy(item: &Node) -> Result<ConvertedProxy, String> {
    let is_wireguard = item
        .get("type")
        .and_then(Node::text)
        .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("wireguard"));
    if is_wireguard {
        let wireguard = proxy::wireguard(item)?;
        if wireguard.section.iter().all(|line| fits_line(line)) {
            Ok((
                PendingKind::WireGuard(wireguard.section),
                wireguard.dialer,
                wireguard.notes,
            ))
        } else {
            Err("a value cannot be written to a profile line".into())
        }
    } else {
        let proxy = proxy::convert(item)?;
        let body = proxy.definition.body();
        if fits_line(&body) {
            Ok((PendingKind::Proxy(body), proxy.dialer, proxy.notes))
        } else {
            Err("a value cannot be written to a profile line".into())
        }
    }
}

/// Leaves out proxies whose `dialer-proxy` is not available, until every
/// remaining one names an available policy.
fn resolve_dialers(pending: &mut Vec<Pending>, names: &mut Names, out: &mut Output) {
    // Propagate a missing hop to its dependents once. Removing one proxy
    // and rescanning the list is quadratic for a forward chain.
    let mut dependents: HashMap<&str, Vec<&Pending>> = HashMap::new();
    let mut missing = Vec::new();
    for proxy in pending.iter() {
        if let Some(dialer) = proxy.dialer.as_deref() {
            if matches!(names.target(dialer), Target::Policy(_)) {
                dependents.entry(dialer).or_default().push(proxy);
            } else {
                missing.push(proxy);
            }
        }
    }
    if missing.is_empty() {
        return;
    }
    while let Some(proxy) = missing.pop() {
        out.note(
            proxy.line,
            PROXY,
            format!(
                "the proxy `{}` is left out: its `dialer-proxy` `{}` is not available",
                proxy.yaml_name,
                proxy.dialer.as_deref().unwrap_or_default()
            ),
        );
        names.set_policy(&proxy.yaml_name, None);
        if let Some(children) = dependents.remove(proxy.yaml_name.as_str()) {
            missing.extend(children);
        }
    }
    pending.retain(|proxy| names.keeps(&proxy.yaml_name));
}

/// A hidden group with a provider's proxies: one that loads them from a list,
/// or one listing the proxies of an inline provider, which are written to
/// the profile.
fn provider(
    name: &str,
    spec: &Node,
    names: &mut Names,
    sections: &mut HashSet<String>,
    out: &mut Output,
) -> Result<String, String> {
    let mut fields = Fields::new(spec, "")?;
    let kind = fields.require("type")?.trim().to_ascii_lowercase();
    let mut params = vec!["select".to_string()];
    let mut proxies = Vec::new();
    match kind.as_str() {
        "http" => {
            params.push(param("policy-path", fields.provider_url()?)?);
            // The cache file of the download.
            fields.ignore(["path"]);
            if let Some(interval) = fields.number("interval")?.filter(|interval| *interval > 0) {
                params.push(format!("update-interval={interval}"));
            }
            list_options(name, &mut fields, names, &mut params, out)?;
        }
        "file" => {
            params.push(param("policy-path", fields.provider_path()?)?);
            list_options(name, &mut fields, names, &mut params, out)?;
        }
        "inline" => {
            proxies = inline_proxies(name, &mut fields, names, out)?;
            params.extend(proxies.iter().map(|proxy| proxy.name.clone()));
        }
        other => return Err(format!("the `{other}` type is not supported")),
    }
    // Groups that use the provider test their members themselves.
    fields.ignore(["health-check"]);
    params.push("hidden=true".into());
    for (line, message) in fields.unread() {
        out.note(line, GROUP, format!("proxy provider `{name}`: {message}"));
    }
    let entry = format!(
        "{} = {}",
        names.provider(name).unwrap_or(name),
        params.join(", ")
    );
    if !fits_line(&entry) {
        return Err("a value cannot be written to a profile line".into());
    }
    for proxy in proxies {
        names.add_proxy(&proxy.name, false);
        write_proxy(out, sections, proxy);
    }
    Ok(entry)
}

/// The options of a provider that loads its proxies from a list, as
/// parameters of its group.
fn list_options(
    name: &str,
    fields: &mut Fields<'_>,
    names: &Names,
    params: &mut Vec<String>,
    out: &mut Output,
) -> Result<(), String> {
    let filter = fields.nonempty("filter")?;
    let exclude = fields.nonempty("exclude-filter")?;
    if let Some(filter) = regex_filter(filter, exclude) {
        params.push(param("policy-regex-filter", &filter)?);
    }
    if let Some(mut overrides) = fields.map("override", "override.")? {
        if let Some(prefix) = overrides
            .str("additional-prefix")?
            .filter(|prefix| !prefix.is_empty())
        {
            params.push(param("external-policy-name-prefix", &name_affix(prefix))?);
        }
        if let Some(dialer) = overrides.nonempty("dialer-proxy")? {
            let Target::Policy(dialer) = names.target(dialer) else {
                return Err(format!(
                    "its `dialer-proxy` `{}` is not available",
                    dialer.trim()
                ));
            };
            params.push(param(
                "external-policy-modifier",
                &format!("underlying-proxy={dialer}"),
            )?);
        }
        for (line, message) in overrides.unread() {
            out.note(line, GROUP, format!("proxy provider `{name}`: {message}"));
        }
    }
    Ok(())
}

/// Text added to proxy names; spaces are kept, as a prefix usually ends with
/// one.
fn name_affix(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// `override` options that an inline provider sets on each of its proxies.
const OVERRIDDEN: &[&str] = &[
    "tfo",
    "mptcp",
    "udp",
    "udp-over-tcp",
    "up",
    "down",
    "dialer-proxy",
    "skip-cert-verify",
    "interface-name",
    "routing-mark",
    "ip-version",
];

/// How an inline provider renames its proxies.
#[derive(Default)]
struct Rename {
    /// `override.proxy-name` replacements, applied in order.
    patterns: Vec<(Regex, String)>,
    prefix: String,
    suffix: String,
}

/// Regex expansion can repeat a capture many times per match. Enforce the
/// limit during expansion, before an intermediate name is allocated in full.
struct NameBuffer {
    bytes: Vec<u8>,
    limit: usize,
}

impl Write for NameBuffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.limit - self.bytes.len() {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Rename {
    fn read(overrides: &mut Fields<'_>) -> Result<Self, String> {
        let mut rename = Self::default();
        if let Some(node) = overrides.get("proxy-name") {
            let items = node
                .items()
                .ok_or_else(|| "`override.proxy-name` must be a list".to_string())?;
            for item in items.iter().filter(|item| !item.is_null()) {
                let mut fields = Fields::new(item, "override.proxy-name.")?;
                let pattern = fields.require("pattern")?;
                let pattern = Regex::new(pattern).map_err(|_| {
                    format!("the `override.proxy-name` pattern `{pattern}` is not valid")
                })?;
                let target = fields.str("target")?.unwrap_or_default().to_string();
                rename.patterns.push((pattern, target));
            }
        }
        rename.prefix = name_affix(overrides.str("additional-prefix")?.unwrap_or_default());
        rename.suffix = name_affix(overrides.str("additional-suffix")?.unwrap_or_default());
        Ok(rename)
    }

    fn apply(&self, name: &str, limit: usize) -> Result<String, String> {
        let too_long = || "expanded proxy names exceed the profile size limit".to_string();
        let limit = limit
            .checked_sub(self.prefix.len() + self.suffix.len())
            .ok_or_else(too_long)?;
        let mut name = name.to_string();
        for (pattern, target) in &self.patterns {
            let mut output = NameBuffer {
                bytes: Vec::new(),
                limit,
            };
            let mut last = 0;
            for captures in pattern.captures_iter(name.as_str()) {
                let captures =
                    captures.map_err(|_| "the proxy name pattern could not be evaluated")?;
                let found = captures.get(0).expect("the whole match");
                output
                    .write_all(&name.as_bytes()[last..found.start()])
                    .map_err(|_| too_long())?;
                Expander::default()
                    .write_expansion(&mut output, target, &captures)
                    .map_err(|_| too_long())?;
                last = found.end();
            }
            output
                .write_all(&name.as_bytes()[last..])
                .map_err(|_| too_long())?;
            name = String::from_utf8(output.bytes).expect("matches and replacements are UTF-8");
        }
        if name.len() > limit {
            return Err(too_long());
        }
        Ok(format!("{}{name}{}", self.prefix, self.suffix))
    }
}

/// Whether a provider filter matches a name; a pattern that cannot finish
/// matching does not match.
fn matches(pattern: &Regex, name: &str) -> bool {
    pattern.is_match(name).unwrap_or(false)
}

/// Patterns separated by a backtick.
fn patterns(key: &str, text: Option<&str>) -> Result<Vec<Regex>, String> {
    text.unwrap_or_default()
        .split('`')
        .filter(|pattern| !pattern.is_empty())
        .map(|pattern| {
            Regex::new(pattern).map_err(|_| format!("the `{key}` pattern `{pattern}` is not valid"))
        })
        .collect()
}

/// Sets a field of a mapping, replacing the value it had.
fn set_field(node: &mut Node, key: &str, value: &Node) {
    let Kind::Map(entries) = &mut node.kind else {
        return;
    };
    match entries
        .iter_mut()
        .find(|(name, _)| name.scalar() == Some(key))
    {
        Some(entry) => entry.1 = value.clone(),
        None => entries.push((
            Node {
                line: value.line,
                kind: Kind::Scalar {
                    text: key.into(),
                    plain: true,
                },
            },
            value.clone(),
        )),
    }
}

/// The proxies of an inline provider, filtered, overridden and named in the
/// order the configuration applies them: each `filter` pattern in turn picks
/// the proxies it matches, and a name already picked is not picked again.
fn inline_proxies(
    provider: &str,
    fields: &mut Fields<'_>,
    names: &mut Names,
    out: &mut Output,
) -> Result<Vec<ProxyLine>, String> {
    let payload = match fields.get("payload") {
        None => &[][..],
        Some(node) => node
            .items()
            .ok_or_else(|| format!("`payload` must be a list, not {}", node.kind_name()))?,
    };
    let filters = patterns("filter", fields.nonempty("filter")?)?;
    let excludes = patterns("exclude-filter", fields.nonempty("exclude-filter")?)?;
    let excluded_types: Vec<String> = fields
        .nonempty("exclude-type")?
        .unwrap_or_default()
        .split('|')
        .map(|kind| kind.trim().to_ascii_lowercase())
        .filter(|kind| !kind.is_empty())
        .collect();
    let mut overridden: Vec<(&str, &Node)> = Vec::new();
    if let Some(dialer) = fields.get("dialer-proxy") {
        overridden.push(("dialer-proxy", dialer));
    }
    let mut rename = Rename::default();
    if let Some(mut overrides) = fields.map("override", "override.")? {
        for &key in OVERRIDDEN {
            if let Some(value) = overrides.get(key) {
                overridden.retain(|(set, _)| *set != key);
                overridden.push((key, value));
            }
        }
        rename = Rename::read(&mut overrides)?;
        for (line, message) in overrides.unread() {
            out.note(
                line,
                GROUP,
                format!("proxy provider `{provider}`: {message}"),
            );
        }
    }

    let note = |out: &mut Output, line: usize, message: String| {
        out.note(
            line,
            PROXY,
            format!("proxy provider `{provider}`: {message}"),
        );
    };
    let passes: Vec<Option<&Regex>> = if filters.is_empty() {
        vec![None]
    } else {
        filters.iter().map(Some).collect()
    };
    let mut picked: HashMap<&str, usize> = HashMap::new();
    let mut order = Vec::new();
    let mut noted = HashSet::new();
    for filter in passes {
        for (index, item) in payload.iter().enumerate() {
            if item.is_null() {
                continue;
            }
            if let Some(kind) = item.get("type").and_then(Node::text)
                && excluded_types.contains(&kind.trim().to_ascii_lowercase())
            {
                continue;
            }
            let Some(name) = proxy::proxy_name(item) else {
                if noted.insert(index) {
                    note(out, item.line, "a proxy without a name is left out".into());
                }
                continue;
            };
            if excludes.iter().any(|exclude| matches(exclude, name))
                || filter.is_some_and(|filter| !matches(filter, name))
            {
                continue;
            }
            match picked.get(name) {
                Some(&first) if first == index => {}
                Some(_) => {
                    if noted.insert(index) {
                        note(
                            out,
                            item.line,
                            format!("the name `{name}` is used twice; the proxy is left out"),
                        );
                    }
                }
                None => {
                    picked.insert(name, index);
                    order.push(index);
                }
            }
        }
    }

    // Notes that only the overridden options cause, reported once.
    let mut shared: Vec<(usize, String)> = Vec::new();
    let mut proxies = Vec::new();
    // The provider is staged before its group can be emitted. Bound the
    // staging area as well as the final profile.
    let mut remaining = MAX_PROFILE_DOCUMENT_BYTES;
    for index in order {
        if out.check().is_err() {
            break;
        }
        let item = &payload[index];
        let yaml_name = proxy::proxy_name(item).unwrap_or_default();
        let converted = if overridden.is_empty() {
            convert_proxy(item)
        } else {
            let mut node = item.clone();
            for (key, value) in &overridden {
                set_field(&mut node, key, value);
            }
            convert_proxy(&node)
        };
        let (kind, dialer, notes) = match converted {
            Ok(converted) => converted,
            Err(reason) => {
                note(
                    out,
                    item.line,
                    format!("the proxy `{yaml_name}` is left out: {reason}"),
                );
                continue;
            }
        };
        let own_notes = (!overridden.is_empty())
            .then(|| convert_proxy(item).ok().map(|(_, _, notes)| notes))
            .flatten();
        for message in notes {
            if own_notes
                .as_ref()
                .is_some_and(|own| !own.contains(&message))
            {
                if !shared.iter().any(|(_, known)| *known == message) {
                    shared.push((item.line, message));
                }
            } else {
                note(out, item.line, format!("proxy `{yaml_name}`: {message}"));
            }
        }
        let underlying = match dialer
            .as_deref()
            .map(|dialer| (dialer, names.target(dialer)))
        {
            None => None,
            Some((_, Target::Policy(policy))) => Some(policy),
            Some((dialer, _)) => {
                note(
                    out,
                    item.line,
                    format!(
                        "the proxy `{yaml_name}` is left out: its `dialer-proxy` `{}` is not available",
                        dialer.trim()
                    ),
                );
                continue;
            }
        };
        let body_bytes = match &kind {
            PendingKind::Proxy(body) => body.len(),
            PendingKind::WireGuard(lines) => lines.iter().map(String::len).sum(),
        };
        remaining = remaining
            .checked_sub(body_bytes + underlying.as_ref().map_or(0, String::len))
            .ok_or("the inline provider exceeds the profile size limit")?;
        let renamed = rename.apply(yaml_name, remaining)?;
        let name = names.claim(&renamed);
        remaining = remaining
            .checked_sub(name.len())
            .ok_or("the inline provider exceeds the profile size limit")?;
        if name != renamed {
            note(
                out,
                item.line,
                format!("the proxy `{renamed}` is named `{name}` in the profile"),
            );
        }
        proxies.push(ProxyLine {
            line: item.line,
            name,
            kind,
            underlying,
        });
    }
    for (line, message) in shared {
        note(out, line, message);
    }
    if proxies.is_empty() {
        return Err("no proxy is available".into());
    }
    Ok(proxies)
}

/// The parameters of a group line, and the lines of the hidden groups the
/// group needs.
type GroupLines = (Vec<String>, Vec<String>);

/// The body of the line of the group named `profile` in the profile, and the
/// lines of its hidden groups; a group that cannot be converted rejects.
fn proxy_group(
    name: &str,
    profile: &str,
    item: &Node,
    names: &mut Names,
    out: &mut Output,
) -> (String, Vec<String>) {
    match proxy_group_params(name, profile, item, names, out) {
        Ok((params, hops)) => (params.join(", "), hops),
        Err(reason) => {
            out.note(
                item.line,
                GROUP,
                format!("the proxy group `{name}` rejects: {reason}"),
            );
            ("select, REJECT".into(), Vec::new())
        }
    }
}

fn proxy_group_params(
    name: &str,
    profile: &str,
    item: &Node,
    names: &mut Names,
    out: &mut Output,
) -> Result<GroupLines, String> {
    let mut fields = Fields::new(item, "")?;
    fields.ignore(["name"]);
    let kind = fields.require("type")?.trim().to_ascii_lowercase();
    let kind = match kind.as_str() {
        "select" | "url-test" | "fallback" | "load-balance" => kind,
        "relay" => return relay(name, profile, fields, names, out),
        other => return Err(format!("the `{other}` type is not supported")),
    };
    let note = |out: &mut Output, message: String| {
        out.note(item.line, GROUP, format!("proxy group `{name}`: {message}"));
    };
    let mut params = vec![kind.clone()];
    let mut seen = HashSet::new();
    let mut listed = 0;
    for member in fields.list("proxies")? {
        listed += 1;
        match names.target(member) {
            Target::Policy(policy) => {
                if seen.insert(policy.clone()) {
                    params.push(policy);
                }
            }
            Target::Pass => note(
                out,
                "`PASS` is not supported in a group and is left out".into(),
            ),
            Target::Missing => note(
                out,
                format!("the member `{member}` is not available and is left out"),
            ),
        }
    }
    let include_all = fields.flag("include-all")?;
    let all_proxies = include_all || fields.flag("include-all-proxies")?;
    let all_providers = include_all || fields.flag("include-all-providers")?;
    let mut providers = Vec::new();
    if all_providers {
        providers.extend(names.provider_groups());
    }
    let mut seen_providers: HashSet<_> = providers.iter().cloned().collect();
    for provider in fields.list("use")? {
        listed += 1;
        match names.provider(provider) {
            Some(group) => {
                if seen_providers.insert(group.to_string()) {
                    providers.push(group.to_string());
                }
            }
            None => note(
                out,
                format!("the proxy provider `{provider}` is not available and is left out"),
            ),
        }
    }
    let filter = fields.nonempty("filter")?;
    let exclude = fields.nonempty("exclude-filter")?;
    let filter = regex_filter(filter, exclude);
    // `include-all-proxies` would also take the proxies of inline providers,
    // which the configuration leaves out, so the group lists its proxies,
    // filtered the same way.
    let listed_proxies = names.listed_proxies().filter(|_| all_proxies);
    let list_proxies = listed_proxies.is_some();
    if let Some(proxies) = listed_proxies {
        listed += 1;
        let pattern = filter.as_deref().map(|filter| Regex::new(filter).ok());
        for proxy in proxies {
            let kept = match &pattern {
                None => true,
                Some(pattern) => pattern
                    .as_ref()
                    .is_some_and(|pattern| matches(pattern, proxy)),
            };
            if kept && seen.insert(proxy.clone()) {
                params.push(proxy.clone());
            }
        }
    }
    let members = params.len() - 1;
    let all_proxies = all_proxies && !list_proxies;
    if members == 0 && !all_proxies && providers.is_empty() {
        if listed > 0 {
            note(out, "no member is available; the group rejects".into());
        } else {
            note(out, "the group has no members and rejects".into());
        }
        params.push("REJECT".into());
    }
    if all_proxies {
        params.push("include-all-proxies=true".into());
    }
    if !providers.is_empty() {
        params.push(param("include-other-group", &providers.join(", "))?);
    }
    if let Some(filter) = filter
        && (!list_proxies || !providers.is_empty())
    {
        params.push(param("policy-regex-filter", &filter)?);
    }
    if let Some(url) = fields.nonempty("url")? {
        params.push(param("url", url.trim())?);
    }
    if let Some(interval) = fields.number("interval")?.filter(|interval| *interval > 0) {
        params.push(format!("interval={interval}"));
    }
    if let Some(timeout) = fields.number("timeout")?.filter(|timeout| *timeout > 0) {
        // Milliseconds in the configuration, seconds in the profile.
        params.push(format!("timeout={}", timeout.div_ceil(1000)));
    }
    if kind == "url-test"
        && let Some(tolerance) = fields.number("tolerance")?
    {
        params.push(format!("tolerance={tolerance}"));
    }
    if kind == "load-balance" {
        let strategy = fields
            .nonempty("strategy")?
            .map(str::trim)
            .unwrap_or("consistent-hashing");
        match strategy {
            "consistent-hashing" | "sticky-sessions" => params.push("persistent=true".into()),
            "round-robin" => {}
            other => note(
                out,
                format!("the `{other}` strategy is not supported; round-robin is used"),
            ),
        }
    }
    if fields.flag("hidden")? {
        params.push("hidden=true".into());
    }
    if let Some(icon) = fields.nonempty("icon")? {
        params.push(param("icon-url", icon.trim())?);
    }
    // Groups always test lazily and keep the members' order.
    fields.ignore(["lazy"]);
    for (line, message) in fields.unread() {
        out.note(line, GROUP, format!("proxy group `{name}`: {message}"));
    }
    Ok((params, Vec::new()))
}

/// A `relay` group connects through its members in turn, the first one
/// closest to the client. The profile chains them with `underlying-proxy`:
/// the group selects the last member over a hidden group per earlier hop,
/// each selecting its member over the hop before it.
fn relay(
    name: &str,
    profile: &str,
    mut fields: Fields<'_>,
    names: &mut Names,
    out: &mut Output,
) -> Result<GroupLines, String> {
    // Other members would be dialed in an order the configuration does not
    // state.
    for key in [
        "include-all",
        "include-all-proxies",
        "include-all-providers",
    ] {
        if fields.flag(key)? {
            return Err(format!("`{key}` is not supported in a `relay` group"));
        }
    }
    if !fields.list("use")?.is_empty() {
        return Err("`use` is not supported in a `relay` group".into());
    }
    for key in ["filter", "exclude-filter", "exclude-type"] {
        if fields.nonempty(key)?.is_some() {
            return Err(format!("`{key}` is not supported in a `relay` group"));
        }
    }
    let listed = fields.list("proxies")?;
    if listed.is_empty() {
        return Err("the group has no members".into());
    }
    let mut chain: Vec<String> = Vec::new();
    let mut seen = HashSet::new();
    for member in listed {
        let member = member.trim();
        // The configuration dials these members as no hop at all.
        if matches!(member, "DIRECT" | "COMPATIBLE") {
            continue;
        }
        let policy = match names.target(member) {
            Target::Policy(policy) => policy,
            Target::Pass => return Err("`PASS` cannot be a hop of a `relay` group".into()),
            Target::Missing => return Err(format!("the member `{member}` is not available")),
        };
        if matches!(policy.as_str(), "REJECT" | "REJECT-DROP") {
            return Err(format!("the member `{member}` rejects every connection"));
        }
        if !seen.insert(policy.clone()) {
            return Err(format!("the member `{member}` is listed twice"));
        }
        // A group's `underlying-proxy` applies to its proxies only, so a
        // hop over another one must be a proxy.
        if !chain.is_empty() && !names.is_proxy(&policy) {
            return Err(format!(
                "the member `{member}` is a group; only the first hop of a `relay` group can be one"
            ));
        }
        chain.push(policy);
    }
    let mut hops = Vec::new();
    let mut last = chain.pop().unwrap_or_else(|| "DIRECT".into());
    if let Some((first, middle)) = chain.split_first() {
        let mut under = first.clone();
        for (index, member) in middle.iter().enumerate() {
            let hop = names.claim(&format!("{profile} hop {}", index + 2));
            hops.push(format!(
                "{hop} = select, {member}, underlying-proxy={under}, hidden=true"
            ));
            under = hop;
        }
        last = format!("{last}, underlying-proxy={under}");
    }
    let mut params = vec!["select".to_string(), last];
    if fields.flag("hidden")? {
        params.push("hidden=true".into());
    }
    if let Some(icon) = fields.nonempty("icon")? {
        params.push(param("icon-url", icon.trim())?);
    }
    // Health checks do not apply to a chain.
    fields.ignore(["url", "interval", "timeout", "lazy"]);
    for (line, message) in fields.unread() {
        out.note(line, GROUP, format!("proxy group `{name}`: {message}"));
    }
    Ok((params, hops))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_names_cannot_split_fields_or_start_comments() {
        assert_eq!(
            profile_name("HK, \"Fast\" #1 ;x //y"),
            "HK， ＂Fast＂ ＃1 ；x ／/y"
        );
        assert_eq!(profile_name("#1 a#b a;b http://x"), "＃1 a#b a;b http://x");
        assert_eq!(profile_name("a = b"), "a b");
    }

    #[test]
    fn claims_unique_names() {
        let mut names = Names::new();
        assert_eq!(names.claim("A"), "A");
        assert_eq!(names.claim("A"), "A 2");
        assert_eq!(names.claim("A 3"), "A 3");
        assert_eq!(names.claim("A"), "A 4");
        assert_eq!(names.claim("a"), "a");
        assert_eq!(names.claim("REJECT-TINYGIF"), "REJECT-TINYGIF 2");
        assert_eq!(names.claim("="), "Policy");
    }

    #[test]
    fn unavailable_dialers_propagate_without_reordering_survivors() {
        let converted = super::super::convert_config(
            r#"proxies:
  - {name: first, type: http, server: 192.0.2.1, port: 80, dialer-proxy: middle}
  - {name: kept, type: http, server: 192.0.2.2, port: 80}
  - {name: middle, type: http, server: 192.0.2.3, port: 80, dialer-proxy: gone}
  - {name: branch, type: http, server: 192.0.2.4, port: 80, dialer-proxy: middle}
  - {name: last, type: http, server: 192.0.2.5, port: 80, dialer-proxy: kept}
proxy-groups:
  - {name: Pick, type: select, proxies: [last, kept, last, first]}
rules: ["MATCH,branch"]
"#,
        )
        .unwrap();
        assert_eq!(
            converted.text,
            "[Proxy]\nkept = http, 192.0.2.2, 80\nlast = http, 192.0.2.5, 80, underlying-proxy=kept\n[Proxy Group]\nPick = select, last, kept\n[Rule]\nFINAL,REJECT\n"
        );
        assert_eq!(
            converted
                .notes
                .iter()
                .map(|note| note.line)
                .collect::<Vec<_>>(),
            [2, 4, 5, 8, 9]
        );
    }

    #[test]
    fn providers_preserve_transport_and_use_the_first_normalized_name() {
        let converted = super::super::convert_config(
            r#"proxy-providers:
  remote: {type: http, url: mock.yaml}
  local: {type: file, path: 'HTTPS://example.test/mock-secret'}
  empty: {type: http, url: 'https://'}
  ok: {type: file, path: mock.yaml}
  ' ok ': {type: file, path: other.yaml}
proxy-groups:
  - {name: Pick, type: select, use: [remote, local, empty]}
  - {name: Valid, type: select, use: [ok]}
"#,
        )
        .unwrap();
        assert!(converted.text.contains("Pick = select, REJECT"));
        assert!(
            converted
                .text
                .contains("Valid = select, include-other-group=ok")
        );
        assert!(
            converted
                .text
                .contains("ok = select, policy-path=mock.yaml, hidden=true")
        );
        assert_eq!(converted.text.matches("policy-path=").count(), 1);
        assert!(
            converted
                .notes
                .iter()
                .all(|note| !note.message.contains("mock-secret"))
        );
        assert!(
            converted
                .notes
                .iter()
                .any(|note| note.message.contains("defined twice"))
        );
    }

    #[test]
    fn provider_renames_bound_capture_expansion_and_affixes() {
        let mut rename = Rename {
            prefix: "p-".into(),
            suffix: "-s".into(),
            patterns: vec![(Regex::new("(ab)").unwrap(), "$1$1".into())],
        };
        assert_eq!(rename.apply("abab", 12).unwrap(), "p-abababab-s");
        assert!(rename.apply("abab", 11).is_err());
        assert!(rename.apply("ab", 3).is_err());
        rename
            .patterns
            .push((Regex::new("a").unwrap(), "mock".into()));
        assert!(rename.apply("abab", 16).is_err());
    }

    #[test]
    fn combines_filters() {
        assert_eq!(
            regex_filter(Some("HK`TW"), None).as_deref(),
            Some("(?:HK)|(?:TW)")
        );
        assert_eq!(
            regex_filter(None, Some("x")).as_deref(),
            Some("^(?!.*(?:(?:x)))")
        );
        assert_eq!(
            regex_filter(Some("a"), Some("b")).as_deref(),
            Some("^(?!.*(?:(?:b)))(?=.*(?:(?:a)))")
        );
        assert_eq!(regex_filter(Some("``"), None), None);
    }
}
