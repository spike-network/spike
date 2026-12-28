//! Rename Keystore declarations and their static references. Private material is
//! preserved byte-for-byte; no key import, file writes or condition evaluation.

use crate::profile::{Entry, Profile, parse_proxy_body};
use std::collections::BTreeSet;

pub(in crate::profile) fn rename_keystore_source(
    source: &str,
    profile: &Profile,
    old: &str,
    name: &str,
    selected_lines: &BTreeSet<usize>,
) -> Result<crate::profile::policy_rename::PolicyRenameResult, String> {
    let mut result = crate::profile::policy_rename::PolicyRenameResult {
        source: source.into(),
        external_references: crate::profile::policy_rename::has_external_references(profile),
        declarations_changed: 0,
        references_changed: 0,
    };
    if old == name {
        return Ok(result);
    }
    let mut lines: Vec<String> = source.split_inclusive('\n').map(str::to_string).collect();
    let mut bytes = source.len();
    for section in &profile.sections {
        for entry in &section.entries {
            if !selected_lines.contains(&entry.line()) {
                continue;
            }
            let raw = lines
                .get(entry.line() - 1)
                .ok_or("Keystore source line is missing")?;
            let updated = match entry {
                Entry::Named {
                    name: declaration,
                    body,
                    requirement,
                    ..
                } if section.name == "Keystore" && declaration.eq_ignore_ascii_case(old) => {
                    result.declarations_changed += 1;
                    crate::profile::policy_rename::renamed_line(
                        "Keystore",
                        raw,
                        declaration,
                        body,
                        requirement.as_deref(),
                        name,
                    )
                    .map_err(|_| "Keystore rename would change its annotations")?
                }
                Entry::Named {
                    name: owner,
                    body,
                    requirement,
                    ..
                } if section.name == "Proxy" => {
                    let parsed = parse_proxy_body(body)
                        .map_err(|_| "unable to inspect proxy Keystore references")?;
                    let mut parameters = parsed.ordered_params;
                    let mut changed = false;
                    for (key, value) in &mut parameters {
                        if (key.eq_ignore_ascii_case("client-cert")
                            || parsed.type_name.eq_ignore_ascii_case("ssh")
                                && key.eq_ignore_ascii_case("private-key"))
                            && value.trim().eq_ignore_ascii_case(old)
                        {
                            *value = name.into();
                            changed = true;
                        }
                    }
                    if changed {
                        let definition = crate::profile::ProxyDefinition {
                            protocol: parsed.type_name,
                            server: parsed.server,
                            port: parsed.port,
                            positional: parsed.positional,
                            parameters,
                        };
                        let body_update = crate::profile::serialize_proxy_definition(&definition)
                            .map_err(|_| "Keystore reference cannot be represented without changing its meaning")?;
                        result.references_changed += 1;
                        crate::profile::line_ops::replace_line_value(
                            "Proxy",
                            raw,
                            body,
                            &body_update,
                            Some(owner),
                            requirement.as_deref(),
                        )
                        .map_err(|_| "Keystore reference edit would change proxy annotations")?
                    } else {
                        raw.clone()
                    }
                }
                Entry::KeyValue {
                    key,
                    value,
                    requirement,
                    ..
                } if section.name == "WireGuard"
                    && key.eq_ignore_ascii_case("private-key-keystore-name")
                    && value.trim().eq_ignore_ascii_case(old) =>
                {
                    result.references_changed += 1;
                    crate::profile::line_ops::replace_line_value(
                        &format!("WireGuard {}", section.arg.as_deref().unwrap_or_default()),
                        raw,
                        value,
                        name,
                        Some(key),
                        requirement.as_deref(),
                    )
                    .map_err(|_| "Keystore reference edit would change WireGuard annotations")?
                }
                Entry::KeyValue {
                    key,
                    value,
                    requirement,
                    ..
                } if section.name == "MITM"
                    && key.eq_ignore_ascii_case("ca-keystore-name")
                    && value.trim().eq_ignore_ascii_case(old) =>
                {
                    result.references_changed += 1;
                    crate::profile::line_ops::replace_line_value(
                        "MITM",
                        raw,
                        value,
                        name,
                        Some(key),
                        requirement.as_deref(),
                    )
                    .map_err(|_| "Keystore reference edit would change MITM annotations")?
                }
                Entry::KeyValue {
                    key,
                    value,
                    requirement,
                    ..
                } if section.name == "MITM" && key.eq_ignore_ascii_case("server-certificates") => {
                    let entries = crate::profile::parse_mitm_server_certificates(value)
                        .map_err(|_| "unable to inspect MITM Keystore references")?;
                    if entries
                        .iter()
                        .any(|entry| entry.item.eq_ignore_ascii_case(old))
                    {
                        if name.contains(',') {
                            return Err(
                                "Keystore name cannot be used in server-certificates".into()
                            );
                        }
                        let updated = value
                            .split(',')
                            .map(|token| match token.split_once(':') {
                                Some((hostname, item)) if item.trim().eq_ignore_ascii_case(old) => {
                                    let leading = &item[..item.len() - item.trim_start().len()];
                                    let trailing = &item[item.trim_end().len()..];
                                    format!("{hostname}:{leading}{name}{trailing}")
                                }
                                _ => token.to_string(),
                            })
                            .collect::<Vec<_>>()
                            .join(",");
                        result.references_changed += 1;
                        crate::profile::line_ops::replace_line_value(
                            "MITM",
                            raw,
                            value,
                            &updated,
                            Some(key),
                            requirement.as_deref(),
                        )
                        .map_err(|_| "Keystore reference edit would change MITM annotations")?
                    } else {
                        raw.clone()
                    }
                }
                _ => raw.clone(),
            };
            bytes = bytes
                .checked_sub(raw.len())
                .and_then(|size| size.checked_add(updated.len()))
                .filter(|size| *size <= crate::profile::document::MAX_PROFILE_DOCUMENT_BYTES)
                .ok_or("renamed profile exceeds the document size limit")?;
            lines[entry.line() - 1] = updated;
        }
    }
    result.source = lines.concat();
    Ok(result)
}
