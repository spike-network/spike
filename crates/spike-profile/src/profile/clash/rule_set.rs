//! Converts the `rule-providers` of a YAML configuration into the rule sets
//! its `RULE-SET` rules use: a download, a local file, or a `[Ruleset]`
//! section for the items written inline.

use super::fields::Fields;
use super::output::{self, Output, RULE, fits_line};
use super::payload;
use super::rule::SetUse;
use super::yaml::{Node, YamlError};
use crate::profile::definition::encode_token;
use crate::profile::parse::looks_like_url;
use crate::profile::rule_schema::quote_rule_value;
use std::collections::{HashMap, HashSet};

/// Rule set names the profile resolves before its own sections.
const BUILTIN: &[&str] = &["SYSTEM", "LAN"];

/// The rule sets of a configuration's rule providers, by provider name.
#[derive(Default)]
pub(super) struct RuleSets {
    sets: HashMap<String, Set>,
    /// Inline set names, lowercased: a file reference must not read as one.
    inline: HashSet<String>,
}

enum Set {
    /// The `RULE-SET` reference and the parameters that follow the policy.
    Source { reference: Source, params: String },
    /// An inline set without items, which no connection matches.
    Empty,
    /// A provider that was left out.
    LeftOut,
}

enum Source {
    Url(String),
    File(String),
    Inline(String),
}

impl RuleSets {
    /// The rule a `RULE-SET` rule naming provider `name` converts to.
    pub(super) fn rule(&self, name: &str) -> Result<SetUse, String> {
        let name = name.trim();
        match self.sets.get(name) {
            None => Err(format!("the rule provider `{name}` is not defined")),
            Some(Set::LeftOut) => Err(format!("the rule provider `{name}` is left out")),
            Some(Set::Empty) => Ok(SetUse::Never),
            Some(Set::Source { reference, params }) => {
                let reference = match reference {
                    Source::Url(url) => url.clone(),
                    Source::Inline(name) => name.clone(),
                    Source::File(path) => {
                        // A bare name could read as a built-in or inline set.
                        let lower = path.to_ascii_lowercase();
                        if self.inline.contains(&lower)
                            || BUILTIN.iter().any(|set| set.eq_ignore_ascii_case(path))
                        {
                            format!("./{path}")
                        } else {
                            path.clone()
                        }
                    }
                };
                let encoded = encode_token(&reference)?;
                let reference = if encoded == reference {
                    quote_rule_value(&reference)
                } else {
                    encoded.into()
                };
                Ok(SetUse::Rule {
                    condition: format!("RULE-SET,{reference}"),
                    params: params.clone(),
                })
            }
        }
    }
}

pub(super) fn convert(top: &mut Fields<'_>, out: &mut Output) -> Result<RuleSets, YamlError> {
    let providers = match top.get("rule-providers") {
        None => &[][..],
        Some(node) => node.entries().ok_or_else(|| YamlError {
            line: node.line,
            message: format!(
                "`rule-providers` must be a mapping, not {}",
                node.kind_name()
            ),
        })?,
    };
    let mut sets = RuleSets::default();
    for (key, spec) in providers {
        let Some(name) = key.text().map(str::trim).filter(|name| !name.is_empty()) else {
            out.note(key.line, RULE, "a rule provider without a name is left out");
            continue;
        };
        if sets.sets.contains_key(name) {
            out.note(
                key.line,
                RULE,
                format!("the rule provider `{name}` is defined twice; the second is left out"),
            );
            continue;
        }
        let set = match provider(name, spec, &mut sets.inline, out) {
            Ok(set) => set,
            Err(reason) => {
                out.note(
                    key.line,
                    RULE,
                    format!("the rule provider `{name}` is left out: {reason}"),
                );
                Set::LeftOut
            }
        };
        sets.sets.insert(name.to_string(), set);
    }
    Ok(sets)
}

fn provider(
    name: &str,
    spec: &Node,
    inline: &mut HashSet<String>,
    out: &mut Output,
) -> Result<Set, String> {
    let mut fields = Fields::new(spec, "")?;
    let kind = fields.require("type")?.trim().to_ascii_lowercase();
    // Each item is read by its own form, which tells the behavior.
    match fields
        .require("behavior")?
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "domain" | "ipcidr" | "classical" => {}
        other => return Err(format!("the `{other}` behavior is not supported")),
    }
    // A text list holds one item per line; `payload-format=text` says so to
    // the rule set, which otherwise reads rule lines or a YAML list.
    let format = if kind == "inline" {
        ""
    } else {
        match fields
            .str("format")?
            .map(|format| format.trim().to_ascii_lowercase())
            .as_deref()
        {
            None | Some("yaml") => "",
            Some("text") => ",payload-format=text",
            Some(other) => return Err(format!("the `{other}` format is not supported")),
        }
    };
    let set = match kind.as_str() {
        "http" => {
            let url = fields.require("url")?.trim();
            if !(url.starts_with("http://") || url.starts_with("https://")) {
                return Err("the `url` must be an HTTP or HTTPS address".into());
            }
            // The cache file of the download.
            fields.ignore(["path"]);
            let params = match fields.number("interval")?.filter(|interval| *interval > 0) {
                Some(interval) => format!(",update-interval={interval}{format}"),
                None => format.to_string(),
            };
            Set::Source {
                reference: Source::Url(url.to_string()),
                params,
            }
        }
        "file" => {
            let path = fields.require("path")?.trim();
            // A RULE-SET reference chooses its transport by the reference
            // alone. Never promote a file provider to a remote download.
            if looks_like_url(path) {
                return Err("the `path` must be a local file".into());
            }
            Set::Source {
                reference: Source::File(path.to_string()),
                params: format.to_string(),
            }
        }
        "inline" => {
            let items = fields.get("payload").map_or(Ok(Vec::new()), |node| {
                payload::items(node).map_err(|error| error.message)
            })?;
            let mut lines = Vec::new();
            for item in items {
                match item.body {
                    Ok(body) if fits_line(&body) => lines.push((item.line, body)),
                    Ok(_) => out.note(
                        item.line,
                        RULE,
                        format!(
                            "rule provider `{name}`: the item cannot be written to a profile \
                             line and is left out"
                        ),
                    ),
                    Err(reason) => out.note(
                        item.line,
                        RULE,
                        format!("rule provider `{name}`: the item is left out: {reason}"),
                    ),
                }
            }
            if lines.is_empty() {
                Set::Empty
            } else {
                let section = section_name(name, inline);
                for (line, body) in lines {
                    out.push(&format!("Ruleset {section}"), line, body);
                }
                Set::Source {
                    reference: Source::Inline(section),
                    params: String::new(),
                }
            }
        }
        other => return Err(format!("the `{other}` type is not supported")),
    };
    for (line, message) in fields.unread() {
        out.note(line, RULE, format!("rule provider `{name}`: {message}"));
    }
    Ok(set)
}

/// A `[Ruleset]` name for an inline provider, distinct from the built-in
/// sets and the other inline ones.
fn section_name(name: &str, taken: &mut HashSet<String>) -> String {
    output::section_name(name, "ruleset", BUILTIN, taken)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_providers_cannot_become_remote_downloads() {
        for scheme in ["http", "HTTPS"] {
            let yaml = format!(
                "rule-providers:\n  mock: {{type: file, behavior: domain, path: '{scheme}://example.test/mock.yaml'}}\n\
                 rules:\n  - RULE-SET,mock,REJECT\n  - MATCH,DIRECT\n"
            );
            let converted = super::super::convert_config(&yaml).unwrap();
            assert_eq!(converted.text, "[Rule]\nFINAL,DIRECT\n");
            assert_eq!(converted.notes.len(), 2);
            assert!(converted.notes[0].message.contains("must be a local file"));
            assert!(converted.notes[1].message.contains("is left out"));
        }
    }

    #[test]
    fn modifier_names_remain_positional_fields_through_set_expansion() {
        let yaml = "proxies:\n  - {name: no-resolve, type: http, server: 192.0.2.1, port: 80}\n\
                    rule-providers:\n  dns-failed: {type: inline, behavior: domain, payload: [pre-matching]}\n\
                    sub-rules:\n  include-children: [\"RULE-SET,dns-failed,no-resolve\"]\n\
                    rules:\n  - SUB-RULE,(DOMAIN,extended-matching),include-children\n  - MATCH,no-resolve\n";
        let profile = crate::profile::parse_str(
            yaml,
            &crate::profile::ParseOptions {
                yaml_config: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(
            profile.conversion_notes.is_empty(),
            "{:?}",
            profile.conversion_notes
        );
        let report = crate::profile::expand_profile_rules(&profile, &Default::default());
        assert!(report.diagnostics.is_empty(), "{:?}", report.diagnostics);
        assert_eq!(report.rules.len(), 2);
        let first = &report.rules[0];
        assert_eq!(first.rule.value.as_deref(), Some("pre-matching"));
        let guard = first.guard.as_ref().unwrap();
        assert_eq!(guard.list, "include-children");
        assert_eq!(guard.conditions, ["(DOMAIN,'extended-matching')"]);
        for rule in &report.rules {
            assert_eq!(rule.rule.policy.as_deref(), Some("no-resolve"));
            assert!(rule.rule.flags.is_empty());
        }
    }

    #[test]
    fn inline_names_stay_apart_from_built_in_sets() {
        let mut taken = HashSet::new();
        assert_eq!(section_name("ads list", &mut taken), "ads-list");
        assert_eq!(section_name("ads/list", &mut taken), "ads-list-2");
        assert_eq!(section_name("lan", &mut taken), "lan-2");
        assert_eq!(section_name("[]", &mut taken), "ruleset");
        assert_eq!(section_name("广告", &mut taken), "广告");
    }
}
