//! `[Proxy Group]` type and parameter schema.
//!
//! Sources:
//! - https://manual.nssurge.com/policy-group/url-test.html
//! - https://manual.nssurge.com/policy-group/fallback.html
//! - https://manual.nssurge.com/policy-group/load-balance.html
//! - https://manual.nssurge.com/policy-group/policy-including.html

use crate::profile::ast::{Entry, Profile};
use crate::profile::diag::{Diagnostic, Severity};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

/// Schema for one proxy-group type.
#[derive(Debug, Clone, Copy)]
pub struct GroupTypeSchema {
    pub name: &'static str,
    /// Parameters meaningful for this type (plus common params).
    pub params: &'static [&'static str],
    /// Whether the group needs at least one member policy (after includes).
    pub requires_member: bool,
}

/// Parameters allowed on most groups.
pub const COMMON_GROUP_PARAMS: &[&str] = &[
    "include-all-proxies",
    "include-other-group",
    "policy-regex-filter",
    "policy-path",
    "hidden",
    "no-alert",
    "icon-url",
    // testing URL override (legacy / occasional)
    "url",
    "interval",
    "timeout",
    "evaluate-before-use",
];

pub static GROUP_TYPES: &[GroupTypeSchema] = &[
    GroupTypeSchema {
        name: "select",
        params: &[],
        requires_member: true,
    },
    GroupTypeSchema {
        name: "url-test",
        params: &["tolerance"],
        requires_member: true,
    },
    GroupTypeSchema {
        name: "fallback",
        params: &[],
        requires_member: true,
    },
    GroupTypeSchema {
        name: "load-balance",
        params: &["persistent"],
        requires_member: true,
    },
    GroupTypeSchema {
        name: "subnet",
        // default= required conceptually; SSID/TYPE expressions as bare or kv
        params: &["default"],
        requires_member: false, // uses default= and condition mappings
    },
    GroupTypeSchema {
        name: "ssid", // legacy alias of subnet
        params: &["default", "cellular"],
        requires_member: false,
    },
    GroupTypeSchema {
        name: "smart",
        params: &["tolerance"],
        requires_member: true,
    },
    GroupTypeSchema {
        name: "url", // legacy alias used in requirement docs for url-test-like
        params: &["tolerance"],
        requires_member: true,
    },
];

/// Parsed proxy group definition.
#[derive(Debug, Clone)]
pub struct ParsedGroup {
    pub type_name: String,
    pub members: Vec<String>,
    pub params: BTreeMap<String, String>,
}

pub fn lookup_group_type(name: &str) -> Option<&'static GroupTypeSchema> {
    GROUP_TYPES
        .iter()
        .find(|s| s.name.eq_ignore_ascii_case(name))
}

pub fn parse_group_body(body: &str) -> Result<ParsedGroup, String> {
    let parts: Vec<String> = body
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if parts.is_empty() {
        return Err("empty proxy group definition".into());
    }
    let type_name = parts[0].clone();
    let mut members = Vec::new();
    let mut params = BTreeMap::new();

    for part in parts.into_iter().skip(1) {
        if let Some((k, v)) = part.split_once('=') {
            let key = k.trim().to_string();
            let val = v.trim().to_string();
            if key.is_empty() {
                return Err(format!("empty parameter name in `{part}`"));
            }
            // include-other-group="a,b" may already be split poorly if quoted with commas;
            // best-effort: store as-is for this part only.
            params.insert(key, val);
        } else {
            members.push(part);
        }
    }

    Ok(ParsedGroup {
        type_name,
        members,
        params,
    })
}

fn allowed_params(schema: &GroupTypeSchema) -> BTreeSet<String> {
    let mut set: BTreeSet<String> = COMMON_GROUP_PARAMS.iter().map(|s| (*s).to_string()).collect();
    for p in schema.params {
        set.insert((*p).to_string());
    }
    // subnet conditions often look like TYPE:WIFI=Policy — keys with ':'
    // allow any key containing ':' as environment mapping without listing them.
    set
}

fn is_boolish(v: &str) -> bool {
    matches!(
        v.to_ascii_lowercase().as_str(),
        "true" | "false" | "yes" | "no" | "on" | "off" | "1" | "0"
    )
}

fn policy_exists(policies: &BTreeSet<String>, name: &str) -> bool {
    policies.iter().any(|p| p.eq_ignore_ascii_case(name))
}

/// Validate all `[Proxy Group]` entries.
pub fn validate_groups(
    profile: &Profile,
    policies: &BTreeSet<String>,
    unknown_type_as_error: bool,
    schema_as_error: bool,
    check_members: bool,
) -> Vec<Diagnostic> {
    let mut diags = Vec::new();

    for section in profile.sections_named("Proxy Group") {
        for entry in &section.entries {
            match entry {
                Entry::Named {
                    name,
                    body,
                    line,
                    file,
                    ..
                } => validate_one_group(
                    name,
                    body,
                    *line,
                    file,
                    policies,
                    unknown_type_as_error,
                    schema_as_error,
                    check_members,
                    &mut diags,
                ),
                Entry::List {
                    value,
                    line,
                    file,
                    ..
                } => {
                    diags.push(Diagnostic {
                        severity: Severity::Warning,
                        message: format!(
                            "[Proxy Group] unexpected bare line (expected name = definition): {value}"
                        ),
                        line: Some(*line),
                        file: file.clone(),
                        section: Some("Proxy Group".into()),
                    });
                }
                _ => {}
            }
        }
    }
    diags
}

#[allow(clippy::too_many_arguments)]
fn validate_one_group(
    name: &str,
    body: &str,
    line: usize,
    file: &Option<PathBuf>,
    policies: &BTreeSet<String>,
    unknown_type_as_error: bool,
    schema_as_error: bool,
    check_members: bool,
    diags: &mut Vec<Diagnostic>,
) {
    let parsed = match parse_group_body(body) {
        Ok(p) => p,
        Err(msg) => {
            diags.push(Diagnostic {
                severity: Severity::Error,
                message: format!("proxy group `{name}`: {msg}"),
                line: Some(line),
                file: file.clone(),
                section: Some("Proxy Group".into()),
            });
            return;
        }
    };

    let sev = |is_err: bool| {
        if is_err {
            Severity::Error
        } else {
            Severity::Warning
        }
    };

    let Some(schema) = lookup_group_type(&parsed.type_name) else {
        diags.push(Diagnostic {
            severity: sev(unknown_type_as_error),
            message: format!(
                "proxy group `{name}` has unknown type `{}`",
                parsed.type_name
            ),
            line: Some(line),
            file: file.clone(),
            section: Some("Proxy Group".into()),
        });
        // still check members if possible
        if check_members {
            for m in &parsed.members {
                if !policy_exists(policies, m) {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        message: format!(
                            "proxy group `{name}` references undefined policy `{m}`"
                        ),
                        line: Some(line),
                        file: file.clone(),
                        section: Some("Proxy Group".into()),
                    });
                }
            }
        }
        return;
    };

    let allowed = allowed_params(schema);
    for (key, val) in &parsed.params {
        // subnet-style TYPE:WIFI=Policy keys
        if key.contains(':') {
            if check_members && !policy_exists(policies, val) {
                diags.push(Diagnostic {
                    severity: Severity::Error,
                    message: format!(
                        "proxy group `{name}` condition `{key}` references undefined policy `{val}`"
                    ),
                    line: Some(line),
                    file: file.clone(),
                    section: Some("Proxy Group".into()),
                });
            }
            continue;
        }

        if !allowed.iter().any(|a| a.eq_ignore_ascii_case(key)) {
            diags.push(Diagnostic {
                severity: sev(schema_as_error),
                message: format!(
                    "proxy group `{name}` ({}): unknown parameter `{key}`",
                    schema.name
                ),
                line: Some(line),
                file: file.clone(),
                section: Some("Proxy Group".into()),
            });
            continue;
        }

        // value shape
        let kl = key.to_ascii_lowercase();
        match kl.as_str() {
            "interval" | "timeout" | "tolerance" => {
                if val.parse::<u64>().is_err() {
                    diags.push(Diagnostic {
                        severity: sev(schema_as_error),
                        message: format!(
                            "proxy group `{name}`: parameter `{key}` expects integer, got `{val}`"
                        ),
                        line: Some(line),
                        file: file.clone(),
                        section: Some("Proxy Group".into()),
                    });
                }
            }
            "evaluate-before-use" | "persistent" | "include-all-proxies" | "hidden"
            | "no-alert" => {
                if !is_boolish(val) {
                    diags.push(Diagnostic {
                        severity: sev(schema_as_error),
                        message: format!(
                            "proxy group `{name}`: parameter `{key}` expects boolean, got `{val}`"
                        ),
                        line: Some(line),
                        file: file.clone(),
                        section: Some("Proxy Group".into()),
                    });
                }
            }
            "default" => {
                if check_members && !policy_exists(policies, val) {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        message: format!(
                            "proxy group `{name}` default references undefined policy `{val}`"
                        ),
                        line: Some(line),
                        file: file.clone(),
                        section: Some("Proxy Group".into()),
                    });
                }
            }
            "include-other-group" => {
                // may be quoted list "A,B"
                let raw = val.trim().trim_matches('"');
                for g in raw.split(',') {
                    let g = g.trim();
                    if g.is_empty() {
                        continue;
                    }
                    if check_members && !policy_exists(policies, g) {
                        diags.push(Diagnostic {
                            severity: Severity::Error,
                            message: format!(
                                "proxy group `{name}` include-other-group references undefined `{g}`"
                            ),
                            line: Some(line),
                            file: file.clone(),
                            section: Some("Proxy Group".into()),
                        });
                    }
                }
            }
            _ => {}
        }
    }

    // url-test should not be confused: tolerance only on url-test/smart/url
    if parsed.params.keys().any(|k| k.eq_ignore_ascii_case("tolerance"))
        && !matches!(
            schema.name,
            "url-test" | "smart" | "url"
        )
    {
        diags.push(Diagnostic {
            severity: Severity::Warning,
            message: format!(
                "proxy group `{name}` ({}): `tolerance` is typically for url-test/smart",
                schema.name
            ),
            line: Some(line),
            file: file.clone(),
            section: Some("Proxy Group".into()),
        });
    }

    if parsed
        .params
        .keys()
        .any(|k| k.eq_ignore_ascii_case("persistent"))
        && schema.name != "load-balance"
    {
        diags.push(Diagnostic {
            severity: Severity::Warning,
            message: format!(
                "proxy group `{name}` ({}): `persistent` is typically for load-balance",
                schema.name
            ),
            line: Some(line),
            file: file.clone(),
            section: Some("Proxy Group".into()),
        });
    }

    // Members
    if check_members {
        for m in &parsed.members {
            if !policy_exists(policies, m) {
                diags.push(Diagnostic {
                    severity: Severity::Error,
                    message: format!(
                        "proxy group `{name}` references undefined policy `{m}`"
                    ),
                    line: Some(line),
                    file: file.clone(),
                    section: Some("Proxy Group".into()),
                });
            }
        }
    }

    if schema.requires_member {
        let has_include = parsed.params.keys().any(|k| {
            k.eq_ignore_ascii_case("include-all-proxies")
                || k.eq_ignore_ascii_case("include-other-group")
                || k.eq_ignore_ascii_case("policy-path")
        });
        if parsed.members.is_empty() && !has_include {
            diags.push(Diagnostic {
                severity: sev(schema_as_error),
                message: format!(
                    "proxy group `{name}` ({}): no member policies listed",
                    schema.name
                ),
                line: Some(line),
                file: file.clone(),
                section: Some("Proxy Group".into()),
            });
        }
    }

    // subnet needs default=
    if matches!(schema.name, "subnet" | "ssid")
        && !parsed
            .params
            .keys()
            .any(|k| k.eq_ignore_ascii_case("default"))
    {
        diags.push(Diagnostic {
            severity: sev(schema_as_error),
            message: format!(
                "proxy group `{name}` ({}): missing required parameter `default`",
                schema.name
            ),
            line: Some(line),
            file: file.clone(),
            section: Some("Proxy Group".into()),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::parse::{parse_str, ParseOptions};

    fn policies_from(profile: &Profile) -> BTreeSet<String> {
        profile.all_policy_names()
    }

    #[test]
    fn parse_url_test() {
        let g = parse_group_body(
            "url-test, ProxyA, ProxyB, interval=600, tolerance=100, timeout=5",
        )
        .unwrap();
        assert_eq!(g.type_name, "url-test");
        assert_eq!(g.members, vec!["ProxyA", "ProxyB"]);
        assert_eq!(g.params.get("tolerance").map(String::as_str), Some("100"));
    }

    #[test]
    fn unknown_param() {
        let profile = parse_str(
            "[Proxy]\nA = http, 1.1.1.1, 80\n[Proxy Group]\nG = select, A, not-real-param=1\n[Rule]\nFINAL,G\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let diags = validate_groups(
            &profile,
            &policies_from(&profile),
            false,
            true,
            true,
        );
        assert!(diags.iter().any(|d| d.message.contains("not-real-param")));
    }

    #[test]
    fn missing_member() {
        let profile = parse_str(
            "[Proxy]\nA = http, 1.1.1.1, 80\n[Proxy Group]\nG = select, Missing\n[Rule]\nFINAL,G\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let diags = validate_groups(
            &profile,
            &policies_from(&profile),
            false,
            true,
            true,
        );
        assert!(diags.iter().any(|d| d.message.contains("Missing")));
    }
}
