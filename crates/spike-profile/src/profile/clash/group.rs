//! Converts the proxies, proxy providers and proxy groups of a YAML
//! configuration, and names them in the profile.

use super::fields::Fields;
use super::output::{GROUP, Output, PROXY, fits_line};
use super::proxy;
use super::yaml::{Node, YamlError};
use crate::profile::BUILTIN_POLICIES;
use crate::profile::definition::clean_name;
use std::collections::{HashMap, HashSet};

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
        let mut candidate = base.clone();
        let mut count = 2;
        while self.taken.contains(&candidate) {
            candidate = format!("{base} {count}");
            count += 1;
        }
        self.taken.insert(candidate.clone());
        candidate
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

    /// Records the profile name of a policy, or `None` when it is left out.
    fn set_policy(&mut self, name: &str, profile: Option<String>) {
        self.policies.insert(name.to_string(), profile);
    }

    /// Records the hidden group of a provider, or `None` when it is left out.
    fn set_provider(&mut self, name: &str, group: Option<String>) {
        self.providers.insert(name.to_string(), group);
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
    for (key, _) in providers {
        let Some(name) = key.text().map(str::trim) else {
            continue;
        };
        let claimed = names.claim(name);
        names.set_provider(name, Some(claimed));
    }

    resolve_dialers(&mut pending, &mut names, out);
    let mut sections = HashSet::new();
    for proxy in pending {
        let mut line = match proxy.kind {
            PendingKind::Proxy(body) => format!("{} = {body}", proxy.name),
            PendingKind::WireGuard(section) => {
                let section_name = wireguard_section_name(&proxy.name, &mut sections);
                for entry in section {
                    out.push(&format!("WireGuard {section_name}"), proxy.line, entry);
                }
                format!("{} = wireguard, section-name={section_name}", proxy.name)
            }
        };
        if let Some(Target::Policy(underlying)) =
            proxy.dialer.as_deref().map(|dialer| names.target(dialer))
        {
            line.push_str(&format!(", underlying-proxy={underlying}"));
        }
        out.push(PROXY, proxy.line, line);
    }

    let mut hidden = Vec::new();
    for (key, spec) in providers {
        let Some(name) = key.text().map(str::trim) else {
            continue;
        };
        match provider(name, spec, &names, out) {
            Ok(line) => hidden.push((key.line, line)),
            Err(reason) => {
                out.note(
                    key.line,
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
        let Some(name) = name else { continue };
        let yaml_name = item
            .get("name")
            .and_then(Node::text)
            .map(str::trim)
            .unwrap_or_default();
        let body = proxy_group(yaml_name, item, &names, out);
        let entry = format!("{name} = {body}");
        if fits_line(&entry) {
            out.push(GROUP, item.line, entry);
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
    let is_wireguard = item
        .get("type")
        .and_then(Node::text)
        .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("wireguard"));
    let converted = if is_wireguard {
        proxy::wireguard(item).and_then(|wireguard| {
            if wireguard.section.iter().all(|line| fits_line(line)) {
                Ok((
                    PendingKind::WireGuard(wireguard.section),
                    wireguard.dialer,
                    wireguard.notes,
                ))
            } else {
                Err("a value cannot be written to a profile line".into())
            }
        })
    } else {
        proxy::convert(item).and_then(|proxy| {
            let body = proxy.definition.body();
            if fits_line(&body) {
                Ok((PendingKind::Proxy(body), proxy.dialer, proxy.notes))
            } else {
                Err("a value cannot be written to a profile line".into())
            }
        })
    };
    match converted {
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

/// Leaves out proxies whose `dialer-proxy` is not available, until every
/// remaining one names an available policy.
fn resolve_dialers(pending: &mut Vec<Pending>, names: &mut Names, out: &mut Output) {
    loop {
        let missing = pending.iter().position(|proxy| {
            proxy
                .dialer
                .as_deref()
                .is_some_and(|dialer| !matches!(names.target(dialer), Target::Policy(_)))
        });
        let Some(index) = missing else { return };
        let proxy = pending.remove(index);
        out.note(
            proxy.line,
            PROXY,
            format!(
                "the proxy `{}` is left out: its `dialer-proxy` `{}` is not available",
                proxy.yaml_name,
                proxy.dialer.unwrap_or_default()
            ),
        );
        names.set_policy(&proxy.yaml_name, None);
    }
}

/// A hidden group that loads a provider's proxies.
fn provider(name: &str, spec: &Node, names: &Names, out: &mut Output) -> Result<String, String> {
    let mut fields = Fields::new(spec, "")?;
    let kind = fields.require("type")?.trim().to_ascii_lowercase();
    let mut params = vec!["select".to_string()];
    match kind.as_str() {
        "http" => {
            params.push(param("policy-path", fields.require("url")?.trim())?);
            // The cache file of the download.
            fields.ignore(["path"]);
            if let Some(interval) = fields.number("interval")?.filter(|interval| *interval > 0) {
                params.push(format!("update-interval={interval}"));
            }
        }
        "file" => params.push(param("policy-path", fields.require("path")?.trim())?),
        other => return Err(format!("the `{other}` type is not supported")),
    }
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
            // Spaces are kept: a prefix usually ends with one.
            let prefix: String = prefix
                .chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .collect();
            params.push(param("external-policy-name-prefix", &prefix)?);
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
    if fits_line(&entry) {
        Ok(entry)
    } else {
        Err("a value cannot be written to a profile line".into())
    }
}

/// The body of a proxy group line; a group that cannot be converted rejects.
fn proxy_group(name: &str, item: &Node, names: &Names, out: &mut Output) -> String {
    match proxy_group_params(name, item, names, out) {
        Ok(params) => params.join(", "),
        Err(reason) => {
            out.note(
                item.line,
                GROUP,
                format!("the proxy group `{name}` rejects: {reason}"),
            );
            "select, REJECT".into()
        }
    }
}

fn proxy_group_params(
    name: &str,
    item: &Node,
    names: &Names,
    out: &mut Output,
) -> Result<Vec<String>, String> {
    let mut fields = Fields::new(item, "")?;
    fields.ignore(["name"]);
    let kind = fields.require("type")?.trim().to_ascii_lowercase();
    let kind = match kind.as_str() {
        "select" | "url-test" | "fallback" | "load-balance" => kind,
        "relay" => {
            return Err("`relay` groups are not supported; use `dialer-proxy` instead".into());
        }
        other => return Err(format!("the `{other}` type is not supported")),
    };
    let note = |out: &mut Output, message: String| {
        out.note(item.line, GROUP, format!("proxy group `{name}`: {message}"));
    };
    let mut params = vec![kind.clone()];
    let mut listed = 0;
    for member in fields.list("proxies")? {
        listed += 1;
        match names.target(member) {
            Target::Policy(policy) => {
                if !params[1..].contains(&policy) {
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
    let members = params.len() - 1;
    let include_all = fields.flag("include-all")?;
    let all_proxies = include_all || fields.flag("include-all-proxies")?;
    let all_providers = include_all || fields.flag("include-all-providers")?;
    let mut providers = Vec::new();
    if all_providers {
        providers.extend(names.provider_groups());
    }
    for provider in fields.list("use")? {
        listed += 1;
        match names.provider(provider) {
            Some(group) => {
                if !providers.iter().any(|known| known == group) {
                    providers.push(group.to_string());
                }
            }
            None => note(
                out,
                format!("the proxy provider `{provider}` is not available and is left out"),
            ),
        }
    }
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
    let filter = fields.nonempty("filter")?;
    let exclude = fields.nonempty("exclude-filter")?;
    if let Some(filter) = regex_filter(filter, exclude) {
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
    Ok(params)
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
        assert_eq!(names.claim("REJECT-TINYGIF"), "REJECT-TINYGIF 2");
        assert_eq!(names.claim("="), "Policy");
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
