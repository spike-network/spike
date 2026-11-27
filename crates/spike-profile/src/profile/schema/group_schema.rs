//! `[Proxy Group]` type and parameter schema.
//!
//! Sources:
//! - https://manual.nssurge.com/policy-group/url-test.html
//! - https://manual.nssurge.com/policy-group/fallback.html
//! - https://manual.nssurge.com/policy-group/load-balance.html
//! - https://manual.nssurge.com/policy-group/policy-including.html

use crate::profile::ast::{Entry, Profile};
use crate::profile::diag::{Diagnostic, DiagnosticSite, SchemaStrictness, Severity};
use std::collections::{BTreeMap, BTreeSet};

/// Default refresh interval for remote policy-path resources, in seconds.
pub const DEFAULT_POLICY_PATH_UPDATE_INTERVAL_SECONDS: u64 = 86400;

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
    "policy-path-regex-filter",
    "external-policy-modifier", // apply params to each policy-path entry
    "external-policy-name-prefix",
    "update-interval",
    "hidden",
    "category",
    "no-alert",
    "icon-url",
    // testing URL override (legacy / occasional)
    "url",
    "interval",
    "timeout",
    "evaluate-before-use",
    "underlying-proxy",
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
        params: &["default", "cellular"],
        requires_member: false, // uses default= and condition mappings
    },
    GroupTypeSchema {
        name: "ssid", // legacy alias of subnet
        params: &["default", "cellular"],
        requires_member: false,
    },
    GroupTypeSchema {
        name: "smart",
        params: &["tolerance", "policy-priority"],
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
    /// Key/value components in declaration order. Subnet groups use this to
    /// preserve first-match condition semantics.
    pub ordered_params: Vec<(String, String)>,
}

pub fn lookup_group_type(name: &str) -> Option<&'static GroupTypeSchema> {
    GROUP_TYPES
        .iter()
        .find(|s| s.name.eq_ignore_ascii_case(name))
}

pub fn parse_group_body(body: &str) -> Result<ParsedGroup, String> {
    let parts = split_group_csv(body);
    if parts.is_empty() {
        return Err("empty proxy group definition".into());
    }
    let type_name = parts[0].clone();
    let mut members = Vec::new();
    let mut params = BTreeMap::new();
    let mut ordered_params = Vec::new();

    for part in parts.into_iter().skip(1) {
        let trimmed = part.trim();
        if trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2 {
            let member = trimmed[1..trimmed.len() - 1].trim().to_string();
            if !member.is_empty() {
                members.push(member);
            }
        } else if let Some((k, v)) = part.split_once('=') {
            let key = k.trim().to_string();
            let val = group_param_value(v);
            if key.is_empty() {
                return Err(format!("empty parameter name in `{part}`"));
            }
            params.insert(key.clone(), val.clone());
            ordered_params.push((key, val));
        } else {
            // Member names may be quoted: `"🎞 Media"`
            let m = part.trim().trim_matches('"').trim().to_string();
            if !m.is_empty() {
                members.push(m);
            }
        }
    }

    Ok(ParsedGroup {
        type_name,
        members,
        params,
        ordered_params,
    })
}

/// Normalize a group parameter value.
///
/// Whitespace around the value is insignificant, but a value wrapped in one
/// pair of double quotes keeps its inner content verbatim so that
/// `external-policy-name-prefix="[Remote] "` retains the trailing space.
/// Unbalanced quotes keep the legacy lenient behaviour.
fn group_param_value(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        return trimmed[1..trimmed.len() - 1].to_string();
    }
    trimmed.trim_matches('"').trim().to_string()
}

/// Split group body on commas, respecting double-quoted segments.
///
/// Needed for `include-other-group="A, B, C"` and `url = http://…` style values.
pub fn split_group_csv(body: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for ch in body.chars() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
                cur.push(ch);
            }
            ',' if !in_quotes => {
                let t = cur.trim().to_string();
                if !t.is_empty() {
                    out.push(t);
                }
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    let t = cur.trim().to_string();
    if !t.is_empty() {
        out.push(t);
    }
    out
}

fn allowed_params(schema: &GroupTypeSchema) -> BTreeSet<String> {
    let mut set: BTreeSet<String> = COMMON_GROUP_PARAMS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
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
    policies.contains(name)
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
                    DiagnosticSite { line: *line, file },
                    policies,
                    SchemaStrictness {
                        unknown_type_as_error,
                        schema_as_error,
                    },
                    check_members,
                    &mut diags,
                ),
                Entry::List {
                    value, line, file, ..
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

fn validate_one_group(
    name: &str,
    body: &str,
    site: DiagnosticSite<'_>,
    policies: &BTreeSet<String>,
    strictness: SchemaStrictness,
    check_members: bool,
    diags: &mut Vec<Diagnostic>,
) {
    let DiagnosticSite { line, file } = site;
    let SchemaStrictness {
        unknown_type_as_error,
        schema_as_error,
    } = strictness;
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
                        message: format!("proxy group `{name}` references undefined policy `{m}`"),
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
        // subnet expressions are policy mappings rather than ordinary params.
        if matches!(schema.name, "subnet" | "ssid") && is_subnet_condition_parameter(key) {
            if !valid_subnet_expression(key) {
                diags.push(Diagnostic {
                    severity: sev(schema_as_error),
                    message: format!(
                        "proxy group `{name}` contains invalid subnet expression `{key}`"
                    ),
                    line: Some(line),
                    file: file.clone(),
                    section: Some("Proxy Group".into()),
                });
                continue;
            }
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
            "evaluate-before-use"
            | "persistent"
            | "include-all-proxies"
            | "hidden"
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
            "default" | "cellular" => {
                if check_members && !policy_exists(policies, val) {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        message: format!(
                            "proxy group `{name}` {key} references undefined policy `{val}`"
                        ),
                        line: Some(line),
                        file: file.clone(),
                        section: Some("Proxy Group".into()),
                    });
                }
            }
            "underlying-proxy" => {
                if matches!(schema.name, "subnet" | "ssid") {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        message: format!(
                            "subnet policy group `{name}` does not support underlying-proxy"
                        ),
                        line: Some(line),
                        file: file.clone(),
                        section: Some("Proxy Group".into()),
                    });
                } else if val.trim().eq(name) {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        message: format!(
                            "proxy group `{name}` cannot use itself as underlying-proxy"
                        ),
                        line: Some(line),
                        file: file.clone(),
                        section: Some("Proxy Group".into()),
                    });
                } else if val.trim().is_empty() {
                    diags.push(Diagnostic {
                        severity: sev(schema_as_error),
                        message: format!(
                            "proxy group `{name}`: parameter `{key}` expects a policy name"
                        ),
                        line: Some(line),
                        file: file.clone(),
                        section: Some("Proxy Group".into()),
                    });
                } else if check_members && !policy_exists(policies, val) {
                    diags.push(Diagnostic {
                        severity: Severity::Error,
                        message: format!(
                            "proxy group `{name}` underlying-proxy references undefined policy `{val}`"
                        ),
                        line: Some(line),
                        file: file.clone(),
                        section: Some("Proxy Group".into()),
                    });
                }
            }
            "include-other-group" => {
                let raw = val.trim().trim_matches('"');
                for g in raw.split(',') {
                    let g = g.trim().trim_matches('"').trim();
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
            "policy-priority" => {
                if let Err(error) = crate::profile::policy_priority::compile_policy_priority(val) {
                    diags.push(Diagnostic {
                        severity: sev(schema_as_error),
                        message: format!(
                            "proxy group `{name}`: invalid policy-priority value ({error})"
                        ),
                        line: Some(line),
                        file: file.clone(),
                        section: Some("Proxy Group".into()),
                    });
                }
            }
            "policy-path" => {
                // Loaded at runtime by PolicyTable::load_policy_paths.
                diags.push(Diagnostic {
                    severity: Severity::Info,
                    message: format!(
                        "proxy group `{name}` declares policy-path (loaded on run/group list): {val}"
                    ),
                    line: Some(line),
                    file: file.clone(),
                    section: Some("Proxy Group".into()),
                });
            }
            _ => {}
        }
    }

    // url-test should not be confused: tolerance only on url-test/smart/url
    if parsed
        .params
        .keys()
        .any(|k| k.eq_ignore_ascii_case("tolerance"))
        && !matches!(schema.name, "url-test" | "smart" | "url")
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
                    message: format!("proxy group `{name}` references undefined policy `{m}`"),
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
                severity: Severity::Warning,
                message: format!(
                    "proxy group `{name}` ({}): no member policies listed; runtime will substitute DIRECT",
                    schema.name
                ),
                line: Some(line),
                file: file.clone(),
                section: Some("Proxy Group".into()),
            });
        }
        // policy-path-only groups are valid in Surge (external node list); warn only.
        if parsed.members.is_empty()
            && parsed
                .params
                .keys()
                .any(|k| k.eq_ignore_ascii_case("policy-path"))
            && !parsed.params.keys().any(|k| {
                k.eq_ignore_ascii_case("include-all-proxies")
                    || k.eq_ignore_ascii_case("include-other-group")
            })
        {
            // already emitted policy-path info above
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

pub fn is_subnet_condition_parameter(key: &str) -> bool {
    !matches!(
        key.to_ascii_lowercase().as_str(),
        "default" | "hidden" | "icon-url" | "cellular" | "underlying-proxy"
    )
}

pub(in crate::profile) fn valid_subnet_expression(value: &str) -> bool {
    let value = value.trim();
    if value.is_empty() {
        return false;
    }
    let Some((kind, argument)) = value.split_once(':') else {
        return true;
    };
    let argument = argument.trim();
    match kind.trim().to_ascii_uppercase().as_str() {
        "SSID" | "BSSID" => !argument.is_empty(),
        "ROUTER" => argument.parse::<std::net::IpAddr>().is_ok(),
        "TYPE" => matches!(
            argument.to_ascii_uppercase().as_str(),
            "WIFI" | "WIRED" | "CELLULAR"
        ),
        "MCCMNC" => !argument.is_empty() && argument.bytes().all(|byte| byte.is_ascii_digit()),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::parse::{ParseOptions, parse_str};

    fn policies_from(profile: &Profile) -> BTreeSet<String> {
        profile.all_policy_names()
    }

    #[test]
    fn parse_url_test() {
        let g =
            parse_group_body("url-test, ProxyA, ProxyB, interval=600, tolerance=100, timeout=5")
                .unwrap();
        assert_eq!(g.type_name, "url-test");
        assert_eq!(g.members, vec!["ProxyA", "ProxyB"]);
        assert_eq!(g.params.get("tolerance").map(String::as_str), Some("100"));
    }

    #[test]
    fn group_underlying_proxy_is_parsed_and_validated() {
        let profile = parse_str(
            "[Proxy]\nLeaf = http, proxy.example.test, 8080\nEntry = socks5, entry.example.test, 1080\n[Proxy Group]\nG = select, Leaf, underlying-proxy=Entry\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let group = profile
            .sections_named("Proxy Group")
            .next()
            .and_then(|section| section.entries.first())
            .and_then(|entry| match entry {
                Entry::Named { body, .. } => parse_group_body(body).ok(),
                _ => None,
            })
            .unwrap();
        assert_eq!(
            group.params.get("underlying-proxy").map(String::as_str),
            Some("Entry")
        );
        let diagnostics = validate_groups(&profile, &policies_from(&profile), false, true, true);
        assert!(diagnostics.is_empty(), "{diagnostics:?}");
    }

    #[test]
    fn group_underlying_proxy_rejects_subnet_groups_and_itself() {
        let profile = parse_str(
            "[Proxy]\nLeaf = http, proxy.example.test, 8080\nEntry = socks5, entry.example.test, 1080\n[Proxy Group]\nNet = subnet, default=Leaf, underlying-proxy=Entry\nSelf = select, Leaf, underlying-proxy=Self\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let diagnostics = validate_groups(&profile, &policies_from(&profile), false, true, true);
        let messages: Vec<_> = diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.severity == Severity::Error)
            .map(|diagnostic| diagnostic.message.as_str())
            .collect();
        assert!(
            messages.contains(&"subnet policy group `Net` does not support underlying-proxy"),
            "{diagnostics:?}"
        );
        assert!(
            messages.contains(&"proxy group `Self` cannot use itself as underlying-proxy"),
            "{diagnostics:?}"
        );
    }

    #[test]
    fn quoted_group_parameter_values_keep_inner_whitespace() {
        let g = parse_group_body(
            r#"select, policy-path=https://provider.example.test/list, external-policy-name-prefix="[Remote] " , policy-regex-filter=" HK", hidden = true , icon-url=  "  ""#,
        )
        .unwrap();
        assert_eq!(
            g.params
                .get("external-policy-name-prefix")
                .map(String::as_str),
            Some("[Remote] ")
        );
        assert_eq!(
            g.params.get("policy-regex-filter").map(String::as_str),
            Some(" HK")
        );
        assert_eq!(g.params.get("hidden").map(String::as_str), Some("true"));
        assert_eq!(g.params.get("icon-url").map(String::as_str), Some("  "));
        let unbalanced =
            parse_group_body(r#"select, DIRECT, external-policy-name-prefix="Edge "#).unwrap();
        assert_eq!(
            unbalanced
                .params
                .get("external-policy-name-prefix")
                .map(String::as_str),
            Some("Edge")
        );
    }

    #[test]
    fn parse_quoted_include_other_group() {
        let g = parse_group_body(
            r#"url-test, include-other-group="A 组,B 组,C 组 ", url = http://probe.example.test/generate_204"#,
        )
        .unwrap();
        assert_eq!(g.type_name, "url-test");
        assert!(g.members.is_empty());
        assert_eq!(
            g.params.get("include-other-group").map(String::as_str),
            Some("A 组,B 组,C 组 ")
        );
        assert_eq!(
            g.params.get("url").map(String::as_str),
            Some("http://probe.example.test/generate_204")
        );
    }

    #[test]
    fn subnet_condition_order_is_retained() {
        let group =
            parse_group_body("subnet, default=Fallback, TYPE:WIFI=Wifi, SSID:Office-*=Office")
                .unwrap();
        assert_eq!(
            group.ordered_params,
            [
                ("default".into(), "Fallback".into()),
                ("TYPE:WIFI".into(), "Wifi".into()),
                ("SSID:Office-*".into(), "Office".into()),
            ]
        );
    }

    #[test]
    fn subnet_cellular_fallback_is_validated_as_a_policy() {
        let profile = parse_str(
            "[Proxy]\nFallback = direct\nMobile = direct\nWifi = direct\n[Proxy Group]\nNetwork = subnet, default=Fallback, cellular=Mobile, TYPE:WIFI=Wifi\n",
            &ParseOptions::default(),
        )
        .unwrap();
        let diagnostics = validate_groups(&profile, &policies_from(&profile), false, true, true);
        assert!(diagnostics.is_empty(), "{diagnostics:?}");

        let missing = parse_str(
            "[Proxy]\nFallback = direct\n[Proxy Group]\nNetwork = subnet, default=Fallback, cellular=Missing\n",
            &ParseOptions::default(),
        )
        .unwrap();
        let diagnostics = validate_groups(&missing, &policies_from(&missing), false, true, true);
        assert!(diagnostics.iter().any(|diagnostic| {
            diagnostic
                .message
                .contains("cellular references undefined policy `Missing`")
        }));
    }

    #[test]
    fn parse_quoted_member_name() {
        let g = parse_group_body(r#"select, "🎞 Media", include-other-group="🎞 Media""#).unwrap();
        assert_eq!(g.members, vec!["🎞 Media"]);
        assert_eq!(
            g.params.get("include-other-group").map(String::as_str),
            Some("🎞 Media")
        );

        let group = parse_group_body(r#"select, "Primary=HK", interval=60"#).unwrap();
        assert_eq!(group.members, ["Primary=HK"]);
        assert_eq!(group.params.get("interval").map(String::as_str), Some("60"));
    }

    #[test]
    fn external_policy_modifier_allowed() {
        let profile = parse_str(
            r#"[Proxy]
A = http, 1.1.1.1, 80
[Proxy Group]
G = select, policy-path=https://example.test/list.spp, external-policy-modifier="underlying-proxy=A"
[Rule]
FINAL,G
"#,
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let diags = validate_groups(&profile, &policies_from(&profile), false, true, true);
        assert!(
            !diags
                .iter()
                .any(|d| d.message.contains("external-policy-modifier")),
            "unexpected diags: {diags:?}"
        );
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
        let diags = validate_groups(&profile, &policies_from(&profile), false, true, true);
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
        let diags = validate_groups(&profile, &policies_from(&profile), false, true, true);
        assert!(diags.iter().any(|d| d.message.contains("Missing")));
    }

    #[test]
    fn smart_policy_priority_is_validated() {
        let valid = parse_str(
            "[Proxy]\nA = http, 1.1.1.1, 80\n[Proxy Group]\nG = smart, A, policy-priority=\"^(?!Backup).*:0.5;\\x{1F1ED}\\x{1F1F0}:1.2\"\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let diagnostics = validate_groups(&valid, &policies_from(&valid), false, true, true);
        assert!(
            !diagnostics
                .iter()
                .any(|diagnostic| diagnostic.message.contains("policy-priority")),
            "unexpected diagnostics: {diagnostics:?}"
        );

        for value in ["missing-factor", "[broken:1", "A:0", "A:-1", "A:NaN"] {
            let profile = parse_str(
                &format!(
                    "[Proxy]\nA = http, 1.1.1.1, 80\n[Proxy Group]\nG = smart, A, policy-priority=\"{value}\"\n"
                ),
                &ParseOptions {
                    expand_includes: false,
                    ..Default::default()
                },
            )
            .unwrap();
            let diagnostics =
                validate_groups(&profile, &policies_from(&profile), false, true, true);
            assert!(
                diagnostics
                    .iter()
                    .any(|diagnostic| diagnostic.message.contains("policy-priority")),
                "missing diagnostic for {value}: {diagnostics:?}"
            );
        }
    }
}
