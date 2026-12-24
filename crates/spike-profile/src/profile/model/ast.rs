//! Abstract syntax tree for a Surge profile.

use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

/// How a section's lines should be interpreted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SectionKind {
    /// Unordered `key = value` (e.g. `[General]`, `[MITM]`).
    KeyValue,
    /// Named definitions `name = body` (e.g. `[Proxy]`, `[Script]`).
    Named,
    /// Ordered list lines (e.g. `[Rule]`, `[URL Rewrite]`).
    Ordered,
    /// Unknown section; entries kept as best-effort named/list.
    Unknown,
}

/// Parsed Surge profile (or `.sgmodule`).
#[derive(Debug, Clone, Serialize)]
pub struct Profile {
    /// Primary source path, if loaded from disk.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<PathBuf>,
    /// Module metadata such as `#!name=` / `#!desc=`.
    pub meta: Vec<Meta>,
    /// Sections in document order.
    pub sections: Vec<Section>,
    /// Include paths that were expanded during parse.
    pub expanded_includes: Vec<PathBuf>,
    /// Diagnostic provenance for include conditions, including expanded directives.
    #[doc(hidden)]
    #[serde(skip)]
    pub include_requirements: Vec<IncludeRequirement>,
    /// What reading a YAML configuration as this profile left out or changed.
    #[doc(hidden)]
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub conversion_notes: Vec<crate::profile::Diagnostic>,
}

#[doc(hidden)]
#[derive(Debug, Clone)]
pub struct IncludeRequirement {
    pub requirement: String,
    pub line: usize,
    pub file: PathBuf,
    pub section: String,
    pub section_arg: Option<String>,
    /// Index in the owning profile's include_requirements, not a physical line.
    pub parent: Option<usize>,
    /// Expanded physical rows in merge order; repeated includes retain duplicates.
    /// Empty for unresolved or unexpanded directives.
    pub entries: Vec<(PathBuf, usize)>,
}

/// Editor-only policy categories; names and routing semantics remain unchanged.
#[derive(Debug, Clone, Serialize)]
pub struct PolicyEditorChoice {
    pub name: String,
    pub kind: &'static str,
}

/// Module-style metadata directive.
#[derive(Debug, Clone, Serialize)]
pub struct Meta {
    pub key: String,
    pub value: String,
    pub line: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<PathBuf>,
}

/// One `[Section]` or `[Section arg]` block.
#[derive(Debug, Clone, Serialize)]
pub struct Section {
    /// Full text inside brackets, e.g. `WireGuard office-wg`.
    pub raw_name: String,
    /// Section type, canonical casing when known (`Proxy`, `WireGuard`, …).
    pub name: String,
    /// Optional argument (`office-wg` for `[WireGuard office-wg]`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arg: Option<String>,
    pub kind: SectionKind,
    pub entries: Vec<Entry>,
    /// 1-based line of the header in its source file.
    pub line: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<PathBuf>,
}

impl Section {
    pub fn is_named_wildcard(&self) -> bool {
        self.arg.as_deref() == Some("*")
            && matches!(self.name.as_str(), "Ruleset" | "WireGuard" | "Tailscale")
    }
}

/// A single logical line inside a section.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum Entry {
    KeyValue {
        key: String,
        value: String,
        #[doc(hidden)]
        #[serde(skip)]
        module: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        requirement: Option<String>,
        line: usize,
        #[serde(skip_serializing_if = "Option::is_none")]
        file: Option<PathBuf>,
        raw: String,
    },
    Named {
        name: String,
        body: String,
        #[doc(hidden)]
        #[serde(skip)]
        module: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        requirement: Option<String>,
        line: usize,
        #[serde(skip_serializing_if = "Option::is_none")]
        file: Option<PathBuf>,
        raw: String,
    },
    List {
        value: String,
        #[doc(hidden)]
        #[serde(skip)]
        module: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        requirement: Option<String>,
        line: usize,
        #[serde(skip_serializing_if = "Option::is_none")]
        file: Option<PathBuf>,
        raw: String,
    },
    Include {
        paths: Vec<String>,
        #[doc(hidden)]
        #[serde(skip)]
        module: Option<String>,
        line: usize,
        #[serde(skip_serializing_if = "Option::is_none")]
        file: Option<PathBuf>,
        raw: String,
    },
    /// Only present when `ParseOptions.keep_comments` is true.
    Comment {
        text: String,
        line: usize,
        #[serde(skip_serializing_if = "Option::is_none")]
        file: Option<PathBuf>,
    },
}

impl Entry {
    /// Enabled module instance that contributed this entry, including its includes.
    pub fn module(&self) -> Option<&str> {
        match self {
            Self::KeyValue { module, .. }
            | Self::Named { module, .. }
            | Self::List { module, .. }
            | Self::Include { module, .. } => module.as_deref(),
            Self::Comment { .. } => None,
        }
    }

    pub(crate) fn set_module(&mut self, name: &str) {
        match self {
            Self::KeyValue { module, .. }
            | Self::Named { module, .. }
            | Self::List { module, .. }
            | Self::Include { module, .. } => *module = Some(name.to_owned()),
            Self::Comment { .. } => {}
        }
    }

    pub fn include_has_no_matching_section(&self) -> bool {
        matches!(
            self,
            Entry::Include { raw, .. }
                if raw.contains("# warning: no matching [")
                    && raw.contains("] section in included document")
        )
    }

    pub fn line(&self) -> usize {
        match self {
            Entry::KeyValue { line, .. }
            | Entry::Named { line, .. }
            | Entry::List { line, .. }
            | Entry::Include { line, .. }
            | Entry::Comment { line, .. } => *line,
        }
    }

    pub(crate) fn set_line(&mut self, value: usize) {
        match self {
            Entry::KeyValue { line, .. }
            | Entry::Named { line, .. }
            | Entry::List { line, .. }
            | Entry::Include { line, .. }
            | Entry::Comment { line, .. } => *line = value,
        }
    }

    pub fn file(&self) -> Option<&PathBuf> {
        match self {
            Entry::KeyValue { file, .. }
            | Entry::Named { file, .. }
            | Entry::List { file, .. }
            | Entry::Include { file, .. }
            | Entry::Comment { file, .. } => file.as_ref(),
        }
    }

    pub fn requirement(&self) -> Option<&str> {
        match self {
            Entry::KeyValue { requirement, .. }
            | Entry::Named { requirement, .. }
            | Entry::List { requirement, .. } => requirement.as_deref(),
            _ => None,
        }
    }

    /// Key/name and value/body for `KeyValue` and `Named` entries.
    pub fn kv_or_named(&self) -> Option<(&str, &str)> {
        match self {
            Self::KeyValue { key, value, .. } => Some((key.as_str(), value.as_str())),
            Self::Named { name, body, .. } => Some((name.as_str(), body.as_str())),
            _ => None,
        }
    }
}

/// Built-in policy names that are always valid rule/group targets.
pub const BUILTIN_REJECT_POLICIES: &[&str] = &[
    "REJECT",
    "REJECT-DROP",
    "REJECT-NO-DROP",
    "REJECT-TINYGIF",
    "REJECT-IMG",
    "REJECT-DICT",
    "REJECT-ARRAY",
    "REJECT-VIDEO",
    "REJECT-NOVIDEO",
];

pub const BUILTIN_POLICIES: &[&str] = &[
    "DIRECT",
    "REJECT",
    "REJECT-DROP",
    "REJECT-NO-DROP",
    "REJECT-TINYGIF",
    "REJECT-IMG",
    "REJECT-DICT",
    "REJECT-ARRAY",
    "REJECT-VIDEO",
    "REJECT-NOVIDEO",
];

pub fn is_builtin_reject_policy(name: &str) -> bool {
    BUILTIN_REJECT_POLICIES.contains(&name)
}

impl Profile {
    pub fn sections_named(&self, name: &str) -> impl Iterator<Item = &Section> {
        let want = name.to_ascii_lowercase();
        self.sections
            .iter()
            .filter(move |s| s.name.eq_ignore_ascii_case(&want))
    }

    /// Drops entries whose platform-only marker excludes the running platform.
    pub fn retain_current_platform(&mut self) {
        for section in &mut self.sections {
            section.entries.retain(|entry| {
                !entry
                    .requirement()
                    .is_some_and(crate::profile::comment::requirement_excludes_current_platform)
            });
        }
    }

    pub fn first_section(&self, name: &str) -> Option<&Section> {
        self.sections_named(name).next()
    }

    /// Proxy policy names from all `[Proxy]` sections.
    pub fn proxy_names(&self) -> BTreeMap<String, &Entry> {
        let mut out = BTreeMap::new();
        for section in self.sections_named("Proxy") {
            for entry in &section.entries {
                if let Entry::Named { name, .. } = entry {
                    out.insert(name.clone(), entry);
                }
            }
        }
        out
    }

    /// Proxy group names from all `[Proxy Group]` sections.
    pub fn group_names(&self) -> BTreeMap<String, &Entry> {
        let mut out = BTreeMap::new();
        for section in self.sections_named("Proxy Group") {
            for entry in &section.entries {
                if let Entry::Named { name, .. } = entry {
                    out.insert(name.clone(), entry);
                }
            }
        }
        out
    }

    /// Builtin + proxy + group policy names.
    pub fn all_policy_names(&self) -> BTreeSet<String> {
        let mut out: BTreeSet<String> = BUILTIN_POLICIES.iter().map(|s| (*s).to_string()).collect();
        out.extend(self.proxy_names().into_keys());
        out.extend(self.group_names().into_keys());
        out
    }

    /// Editor candidates retain expanded declaration order; routing names remain a set.
    pub fn policy_editor_choices(&self) -> Vec<PolicyEditorChoice> {
        let proxies = self.proxy_names();
        let groups = self.group_names();
        let declarations = self
            .sections
            .iter()
            .filter(|section| {
                section.name.eq_ignore_ascii_case("Proxy")
                    || section.name.eq_ignore_ascii_case("Proxy Group")
            })
            .flat_map(|section| &section.entries)
            .filter_map(|entry| match entry {
                Entry::Named { name, .. } => Some(name.as_str()),
                _ => None,
            });
        let mut seen = BTreeSet::new();
        BUILTIN_POLICIES
            .iter()
            .copied()
            .chain(declarations)
            .filter(|name| seen.insert(*name))
            .map(|name| {
                let kind = if BUILTIN_POLICIES.contains(&name) {
                    "builtin"
                } else {
                    match (proxies.contains_key(name), groups.contains_key(name)) {
                        (true, false) => "proxy",
                        (false, true) => "group",
                        _ => "ambiguous",
                    }
                };
                PolicyEditorChoice {
                    name: name.to_string(),
                    kind,
                }
            })
            .collect()
    }
}

/// Classify a section name (case-insensitive).
pub fn classify_section(name: &str) -> SectionKind {
    match name.to_ascii_lowercase().as_str() {
        "general" | "replica" | "mitm" | "mtproto" | "testing" => SectionKind::KeyValue,
        "proxy" | "proxy group" | "host" | "script" | "scripting" | "panel" | "keystore"
        | "device" | "module" => SectionKind::Named,
        "rule" | "url rewrite" | "header rewrite" | "body rewrite" | "map local"
        | "ssid setting" | "ruleset" | "sub rule" | "port forwarding" | "ip rewrite" => {
            SectionKind::Ordered
        }
        "wireguard" | "tailscale" => SectionKind::KeyValue,
        _ => SectionKind::Unknown,
    }
}

/// Canonical display casing for known sections.
pub fn normalize_section_name(name: &str) -> String {
    match name.to_ascii_lowercase().as_str() {
        "general" => "General".into(),
        "replica" => "Replica".into(),
        "panel" => "Panel".into(),
        "proxy" => "Proxy".into(),
        "proxy group" => "Proxy Group".into(),
        "module" => "Module".into(),
        "rule" => "Rule".into(),
        "host" => "Host".into(),
        "device" => "Device".into(),
        "ssid setting" => "SSID Setting".into(),
        "port forwarding" => "Port Forwarding".into(),
        "snell server" => "Snell Server".into(),
        "ponte" => "Ponte".into(),
        "url rewrite" => "URL Rewrite".into(),
        "ip rewrite" => "IP Rewrite".into(),
        "header rewrite" => "Header Rewrite".into(),
        "body rewrite" => "Body Rewrite".into(),
        "map local" => "Map Local".into(),
        "mitm" => "MITM".into(),
        "script" => "Script".into(),
        "scripting" => "Scripting".into(),
        "keystore" => "Keystore".into(),
        "wireguard" => "WireGuard".into(),
        "tailscale" => "Tailscale".into(),
        "testing" => "Testing".into(),
        "dhcp" => "DHCP".into(),
        "ruleset" => "Ruleset".into(),
        "sub rule" => "Sub Rule".into(),
        _ => name.trim().to_string(),
    }
}

/// Split `[WireGuard office-wg]` style headers into (name, arg).
pub fn split_section_header(raw: &str) -> (String, Option<String>) {
    let raw = raw.trim();
    // Known multi-word section names first.
    let multi = [
        "Proxy Group",
        "URL Rewrite",
        "IP Rewrite",
        "Header Rewrite",
        "Body Rewrite",
        "Map Local",
        "SSID Setting",
        "Port Forwarding",
        "Snell Server",
        "Sub Rule",
    ];
    for m in multi {
        if raw.eq_ignore_ascii_case(m) {
            return (normalize_section_name(m), None);
        }
        let prefix = format!("{m} ");
        if let Some((head, tail)) = raw.split_at_checked(prefix.len())
            && !tail.is_empty()
            && head.eq_ignore_ascii_case(&prefix)
        {
            let arg = tail.trim();
            return (
                normalize_section_name(m),
                if arg.is_empty() {
                    None
                } else {
                    Some(arg.to_string())
                },
            );
        }
    }

    if let Some((name, arg)) = raw.split_once(char::is_whitespace) {
        let arg = arg.trim();
        (
            normalize_section_name(name),
            if arg.is_empty() {
                None
            } else {
                Some(arg.to_string())
            },
        )
    } else {
        (normalize_section_name(raw), None)
    }
}

#[cfg(test)]
mod split_section_header_tests {
    use super::split_section_header;

    #[test]
    fn policy_editor_choices_keep_declaration_order_and_deduplicate_names() {
        let profile = crate::profile::parse_str(
            "[Proxy Group]\nGroup Z = select,DIRECT\nGroup A = select,DIRECT\n[Proxy]\nLeaf Z = direct\nLeaf A = direct\nShared = direct\nDIRECT = direct\n[Proxy Group]\nShared = select,DIRECT\nGroup Z = select,REJECT\n[Proxy]\nLeaf Z = direct\nLeaf B = direct\n",
            &crate::profile::ParseOptions::default(),
        ).unwrap();
        let choices = profile.policy_editor_choices();
        let names = |kind| {
            choices
                .iter()
                .filter(|choice| choice.kind == kind)
                .map(|choice| choice.name.as_str())
                .collect::<Vec<_>>()
        };
        assert_eq!(names("proxy"), ["Leaf Z", "Leaf A", "Leaf B"]);
        assert_eq!(names("group"), ["Group Z", "Group A"]);
        assert_eq!(names("ambiguous"), ["Shared"]);
        assert_eq!(&names("builtin")[..2], ["DIRECT", "REJECT"]);
        assert_eq!(
            choices
                .iter()
                .map(|choice| choice.name.clone())
                .collect::<std::collections::BTreeSet<_>>(),
            profile.all_policy_names()
        );
        assert_eq!(choices.len(), profile.all_policy_names().len());
    }

    #[test]
    fn policy_editor_choices_preserve_names_and_expose_ambiguous_declarations() {
        let profile = crate::profile::parse_str(
            "[Proxy]\nLeaf = direct\nShared = direct\n[Proxy Group]\nGroup = select,Leaf\nShared = select,Leaf\n",
            &crate::profile::ParseOptions::default(),
        ).unwrap();
        let choices = profile.policy_editor_choices();
        assert_eq!(
            choices
                .iter()
                .map(|choice| choice.name.clone())
                .collect::<std::collections::BTreeSet<_>>(),
            profile.all_policy_names()
        );
        for (name, kind) in [
            ("Leaf", "proxy"),
            ("Group", "group"),
            ("DIRECT", "builtin"),
            ("Shared", "ambiguous"),
        ] {
            assert_eq!(
                choices
                    .iter()
                    .find(|choice| choice.name == name)
                    .unwrap()
                    .kind,
                kind
            );
        }
    }

    #[test]
    fn non_ascii_header_does_not_split_at_an_invalid_utf8_boundary() {
        let raw = "自定义章节";
        let (name, argument) = split_section_header(raw);

        assert_eq!(name, raw);
        assert_eq!(argument, None);
    }

    #[test]
    fn sub_rule_headers_keep_the_list_name() {
        assert_eq!(
            split_section_header("sub rule  streaming "),
            ("Sub Rule".to_string(), Some("streaming".to_string()))
        );
        assert_eq!(
            super::classify_section("Sub Rule"),
            super::SectionKind::Ordered
        );
    }
}
