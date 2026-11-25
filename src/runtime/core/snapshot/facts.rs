//! Cached, redacted facts used to compare snapshot revisions.

use super::RuntimeSnapshot;
use anyhow::Result;

#[derive(Debug)]
pub(in crate::runtime) struct ReloadFacts {
    pub(in crate::runtime) categories: Vec<ReloadCategoryFacts>,
}

#[derive(Debug)]
pub(in crate::runtime) struct ReloadCategoryFacts {
    pub(in crate::runtime) field: &'static str,
    pub(in crate::runtime) semantic: blake3::Hash,
    pub(in crate::runtime) raw: Option<blake3::Hash>,
    pub(in crate::runtime) summary: String,
}

pub(super) fn reload_facts<'a>(
    snapshot: &'a RuntimeSnapshot,
    options: &crate::runtime::EffectiveConfigOptions,
) -> Result<&'a ReloadFacts> {
    if let Some(facts) = snapshot.reload_facts.get() {
        return Ok(facts);
    }
    let effective = serde_json::to_value(crate::runtime::effective_config(
        &snapshot.profile,
        &snapshot.profile_path,
        options,
    )?)?;
    let mut categories = Vec::with_capacity(8);
    for (field, key) in [
        ("snapshot.dns", "dns"),
        ("snapshot.outbounds", "outbounds"),
        ("snapshot.groups", "groups"),
        ("snapshot.rules", "rules"),
        ("snapshot.providers", "providers"),
        ("snapshot.runtime", "runtime"),
    ] {
        let value = normalize_reload_value(key, &effective[key]);
        let mut semantic = blake3::Hasher::new();
        semantic.update(&serde_json::to_vec(&value)?);
        // Set and policy-path contents are read from files the profile only
        // references, so they are not part of the effective configuration.
        match field {
            "snapshot.rules" => {
                semantic.update(snapshot.router.rules_content_binding().as_bytes());
            }
            "snapshot.groups" => {
                semantic.update(
                    snapshot
                        .engine
                        .table()
                        .policy_path_content_binding()
                        .as_bytes(),
                );
            }
            _ => {}
        }
        categories.push(ReloadCategoryFacts {
            field,
            semantic: semantic.finalize(),
            raw: raw_reload_category_fingerprint(field, &snapshot.profile),
            summary: reload_value_summary(&value),
        });
    }
    let mut ip_rewrite = blake3::Hasher::new();
    for rule in snapshot.ip_rewrite.iter() {
        ip_rewrite.update(rule.destination.trunc().to_string().as_bytes());
        ip_rewrite.update(&[0]);
        ip_rewrite.update(rule.action.as_str().as_bytes());
        ip_rewrite.update(&[0xff]);
    }
    categories.push(ReloadCategoryFacts {
        field: "snapshot.ip_rewrite",
        semantic: ip_rewrite.finalize(),
        raw: None,
        summary: format!("{} rules", snapshot.ip_rewrite.iter().count()),
    });
    categories.push(ReloadCategoryFacts {
        field: "snapshot.panels",
        semantic: snapshot.panels.configuration_binding()?,
        raw: Some(reload_category_fingerprint(&snapshot.profile, &["Panel"])),
        summary: "information panels".into(),
    });
    categories.push(ReloadCategoryFacts {
        field: "snapshot.network_settings",
        semantic: snapshot
            .network_setting
            .as_ref()
            .map(crate::runtime::ssid_setting::ResolvedNetworkSetting::fingerprint)
            .transpose()?
            .unwrap_or_else(|| blake3::hash(b"no matching network setting")),
        raw: Some(reload_category_fingerprint(
            &snapshot.profile,
            &["SSID Setting"],
        )),
        summary: "per-network settings".into(),
    });
    categories.push(ReloadCategoryFacts {
        field: "snapshot.network_context",
        semantic: blake3::hash(&serde_json::to_vec(&snapshot.network_context.as_deref())?),
        raw: None,
        summary: "network identity".into(),
    });
    let _ = snapshot.reload_facts.set(ReloadFacts { categories });
    Ok(snapshot
        .reload_facts
        .get()
        .expect("reload facts initialized by this call or a concurrent caller"))
}

fn raw_reload_category_fingerprint(
    field: &str,
    profile: &crate::profile::Profile,
) -> Option<blake3::Hash> {
    let names: &[&str] = match field {
        "snapshot.outbounds" => &["Proxy"],
        "snapshot.groups" => &["Proxy Group"],
        "snapshot.rules" => &["Rule", "Ruleset"],
        "snapshot.runtime" => &["General"],
        _ => return None,
    };
    Some(reload_category_fingerprint(profile, names))
}

fn reload_category_fingerprint(
    profile: &crate::profile::Profile,
    section_names: &[&str],
) -> blake3::Hash {
    use crate::profile::Entry;

    let mut hasher = blake3::Hasher::new();
    for section in &profile.sections {
        if !section_names
            .iter()
            .any(|name| section.name.eq_ignore_ascii_case(name))
        {
            continue;
        }
        hasher.update(section.name.to_ascii_lowercase().as_bytes());
        hasher.update(&[0]);
        if let Some(argument) = section.arg.as_deref() {
            hasher.update(argument.as_bytes());
        }
        hasher.update(&[0]);
        for entry in &section.entries {
            match entry {
                Entry::KeyValue { key, value, .. } => {
                    if section.name.eq_ignore_ascii_case("General")
                        && (startup_only_general_key(key) || !sensitive_general_reload_key(key))
                    {
                        continue;
                    }
                    hasher.update(b"key\0");
                    hasher.update(key.to_ascii_lowercase().as_bytes());
                    hasher.update(&[0]);
                    hasher.update(value.trim().as_bytes());
                }
                Entry::Named { name, body, .. } => {
                    hasher.update(b"named\0");
                    hasher.update(name.as_bytes());
                    hasher.update(&[0]);
                    hasher.update(body.trim().as_bytes());
                }
                Entry::List { value, .. } => {
                    hasher.update(b"list\0");
                    hasher.update(value.trim().as_bytes());
                }
                Entry::Include { .. } | Entry::Comment { .. } => continue,
            }
            hasher.update(&[0xff]);
        }
    }
    hasher.finalize()
}

fn sensitive_general_reload_key(key: &str) -> bool {
    matches!(
        key.trim().to_ascii_lowercase().as_str(),
        "encrypted-dns-server"
            | "geoip-maxmind-url"
            | "asn-maxmind-url"
            | "proxy-test-url"
            | "internet-test-url"
    )
}

fn startup_only_general_key(key: &str) -> bool {
    matches!(
        key.trim().to_ascii_lowercase().as_str(),
        "mixed-port"
            | "port"
            | "http-port"
            | "http-listen"
            | "http-listen-port"
            | "socks-port"
            | "socks5-port"
            | "socks-listen-port"
            | "socks5-listen"
            | "http-api"
            | "external-controller-access"
            | "http-api-web-dashboard"
            | "allow-wifi-access"
            | "wifi-access-http-port"
            | "wifi-access-socks5-port"
            | "wifi-access-http-auth"
    )
}

fn normalize_reload_value(key: &str, value: &serde_json::Value) -> serde_json::Value {
    let mut value = value.clone();
    if key == "rules"
        && let Some(rules) = value.as_array_mut()
    {
        for rule in rules {
            if let Some(rule) = rule.as_object_mut() {
                rule.remove("origin");
                rule.remove("source");
                rule.remove("line");
            }
        }
    }
    value
}

fn reload_value_summary(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Array(values) => format!("{} entries", values.len()),
        serde_json::Value::Object(values) => format!("{} fields", values.len()),
        _ => "changed".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{ParseOptions, parse_str};
    use serde_json::json;

    #[test]
    fn rule_facts_ignore_source_locations_but_preserve_order_and_policy() {
        let rules = json!([
            {"type": "DOMAIN", "policy": "REJECT", "origin": "local", "source": "a.conf", "line": 1},
            {"type": "FINAL", "policy": "DIRECT", "source": "a.conf", "line": 2}
        ]);
        let expected = json!([
            {"type": "DOMAIN", "policy": "REJECT"},
            {"type": "FINAL", "policy": "DIRECT"}
        ]);
        let normalized = normalize_reload_value("rules", &rules);
        assert_eq!(normalized, expected);
        assert_eq!(normalize_reload_value("groups", &rules), rules);
        let mut reversed = expected.as_array().unwrap().clone();
        reversed.reverse();
        assert_ne!(
            normalized,
            normalize_reload_value("rules", &json!(reversed))
        );
        let changed = json!([
            {"type": "DOMAIN", "policy": "DIRECT"},
            {"type": "FINAL", "policy": "DIRECT"}
        ]);
        assert_ne!(normalized, normalize_reload_value("rules", &changed));
    }

    #[test]
    fn raw_runtime_facts_detect_sensitive_changes_without_startup_noise() {
        let fingerprint = |text: &str| {
            let profile = parse_str(text, &ParseOptions::default()).unwrap();
            raw_reload_category_fingerprint("snapshot.runtime", &profile).unwrap()
        };
        let original = fingerprint(
            "[General]\nhttp-port = 8080\nproxy-test-url = https://probe.example.test/mock-one\n",
        );
        let listener_only = fingerprint(
            "[General]\n# a comment\nhttp-port = 8081\nproxy-test-url = https://probe.example.test/mock-one\n",
        );
        let changed = fingerprint(
            "[General]\nhttp-port = 8080\nproxy-test-url = https://probe.example.test/mock-two\n",
        );
        assert_eq!(original, listener_only);
        assert_ne!(original, changed);
    }
}
