use super::{ReloadRuntimeConfig, RuntimeSnapshot};
use anyhow::Result;

#[derive(Debug)]
pub(super) struct ReloadChanges {
    pub(super) hot_applied: Vec<crate::runtime::ControlReloadChange>,
    pub(super) restart_required: Vec<crate::runtime::ControlReloadChange>,
}

#[derive(Debug)]
pub(super) struct ReloadFacts {
    categories: Vec<ReloadCategoryFacts>,
}

#[derive(Debug)]
struct ReloadCategoryFacts {
    field: &'static str,
    semantic: blake3::Hash,
    raw: Option<blake3::Hash>,
    summary: String,
}

impl ReloadChanges {
    pub(super) fn classification(&self) -> crate::runtime::ControlReloadClassification {
        use crate::runtime::ControlReloadClassification::{
            HotApply, Mixed, NoChange, RestartRequired,
        };
        match (
            self.hot_applied.is_empty(),
            self.restart_required.is_empty(),
        ) {
            (true, true) => NoChange,
            (false, true) => HotApply,
            (true, false) => RestartRequired,
            (false, false) => Mixed,
        }
    }
}

pub(super) fn invalid_reload_preview(
    current_revision: u64,
    code: &str,
) -> crate::runtime::ControlReloadPreview {
    crate::runtime::ControlReloadPreview {
        schema_version: crate::runtime::CONTROL_RELOAD_PREVIEW_SCHEMA_VERSION,
        ok: false,
        classification: crate::runtime::ControlReloadClassification::Invalid,
        current_revision,
        candidate_revision: None,
        hot_applied: Vec::new(),
        restart_required: Vec::new(),
        errors: vec![crate::runtime::ControlReloadIssue {
            code: code.into(),
            message: "candidate profile could not be compiled; active runtime is unchanged".into(),
        }],
    }
}

pub(super) fn reload_changes(
    current: &RuntimeSnapshot,
    candidate: &RuntimeSnapshot,
    config: &ReloadRuntimeConfig,
) -> Result<ReloadChanges> {
    let current_facts = reload_facts(current, &config.effective)?;
    let candidate_facts = reload_facts(candidate, &config.effective)?;
    let mut hot_applied = Vec::new();
    for (before, after) in current_facts
        .categories
        .iter()
        .zip(&candidate_facts.categories)
    {
        debug_assert_eq!(before.field, after.field);
        if before.semantic != after.semantic || before.raw != after.raw {
            hot_applied.push(crate::runtime::ControlReloadChange {
                field: before.field.into(),
                before: before.summary.clone(),
                after: after.summary.clone(),
            });
        }
    }

    let candidate_startup = config.candidate_startup(&candidate.profile)?;
    let startup = config
        .startup
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    push_startup_change(
        &mut hot_applied,
        "listeners.data",
        &startup.data_listeners,
        &candidate_startup.data_listeners,
        |value| {
            if value.is_empty() {
                "disabled".into()
            } else {
                value.join(",")
            }
        },
    );
    push_startup_change(
        &mut hot_applied,
        "listeners.mtproto",
        &startup.mtproto_listener,
        &candidate_startup.mtproto_listener,
        |value| value.clone().unwrap_or_else(|| "disabled".into()),
    );
    push_startup_change(
        &mut hot_applied,
        "listeners.port_forwarding",
        &startup.port_forwarding,
        &candidate_startup.port_forwarding,
        |value| {
            if value.is_empty() {
                "disabled".into()
            } else {
                format!("{} configured", value.len())
            }
        },
    );
    let mut restart_required = Vec::new();
    push_startup_change(
        &mut restart_required,
        "listeners.control_tcp",
        &startup.control_tcp,
        &candidate_startup.control_tcp,
        |value| value.clone().unwrap_or_else(|| "disabled".into()),
    );
    push_startup_change(
        &mut restart_required,
        "control.authentication",
        &startup.control_auth,
        &candidate_startup.control_auth,
        |value| {
            if value.is_some() {
                "configured".into()
            } else {
                "disabled".into()
            }
        },
    );
    push_startup_change(
        &mut restart_required,
        "control.tls",
        &startup.control_tls,
        &candidate_startup.control_tls,
        |value| {
            if value.is_some() {
                "enabled".into()
            } else {
                "disabled".into()
            }
        },
    );
    push_startup_change(
        &mut restart_required,
        "control.dashboard",
        &startup.control_dashboard,
        &candidate_startup.control_dashboard,
        |value| value.to_string(),
    );
    push_startup_change(
        &mut restart_required,
        "listeners.wifi_http_authentication",
        &startup.wifi_http_auth,
        &candidate_startup.wifi_http_auth,
        |value| {
            if value.is_some() {
                "configured".into()
            } else {
                "disabled".into()
            }
        },
    );

    Ok(ReloadChanges {
        hot_applied,
        restart_required,
    })
}

fn reload_facts<'a>(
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
    let mut categories = Vec::with_capacity(6);
    for (field, key) in [
        ("snapshot.dns", "dns"),
        ("snapshot.outbounds", "outbounds"),
        ("snapshot.groups", "groups"),
        ("snapshot.rules", "rules"),
        ("snapshot.providers", "providers"),
        ("snapshot.runtime", "runtime"),
    ] {
        let value = normalize_reload_value(key, &effective[key]);
        categories.push(ReloadCategoryFacts {
            field,
            semantic: blake3::hash(&serde_json::to_vec(&value)?),
            raw: raw_reload_category_fingerprint(field, &snapshot.profile),
            summary: reload_value_summary(&value),
        });
    }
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
        "encrypted-dns-server" | "geoip-maxmind-url" | "proxy-test-url" | "internet-test-url"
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

fn push_startup_change<T: PartialEq, F: Fn(&T) -> String>(
    changes: &mut Vec<crate::runtime::ControlReloadChange>,
    field: &str,
    before: &T,
    after: &T,
    summary: F,
) {
    if before != after {
        changes.push(crate::runtime::ControlReloadChange {
            field: field.into(),
            before: summary(before),
            after: summary(after),
        });
    }
}
