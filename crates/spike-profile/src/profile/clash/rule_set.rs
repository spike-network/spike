//! Converts the `rule-providers` of a YAML configuration into the rule sets
//! its `RULE-SET` rules use: a download, a local file, or a `[Ruleset]`
//! section for the items written inline.

use super::fields::Fields;
use super::output::{Output, RULE, fits_line};
use super::payload;
use super::rule::SetUse;
use super::yaml::{Node, YamlError};
use crate::profile::definition::encode_token;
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
                Ok(SetUse::Rule {
                    condition: format!("RULE-SET,{}", encode_token(&reference)?),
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
        "file" => Set::Source {
            reference: Source::File(fields.require("path")?.trim().to_string()),
            params: format.to_string(),
        },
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

/// A `[Ruleset]` name for an inline provider: letters, digits, `-` and `_`,
/// distinct from the built-in sets and the other inline ones.
fn section_name(name: &str, taken: &mut HashSet<String>) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let base = match cleaned.trim_matches('-') {
        "" => "ruleset".to_string(),
        base => base.to_string(),
    };
    let mut candidate = base.clone();
    let mut count = 2;
    while taken.contains(&candidate.to_lowercase())
        || BUILTIN
            .iter()
            .any(|set| set.eq_ignore_ascii_case(&candidate))
    {
        candidate = format!("{base}-{count}");
        count += 1;
    }
    taken.insert(candidate.to_lowercase());
    candidate
}

#[cfg(test)]
mod tests {
    use super::*;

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
