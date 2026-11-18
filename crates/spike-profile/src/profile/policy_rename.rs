//! Rename a local policy and its structured references without reading other files.

use super::{Entry, ParseOptions, Profile, parse_str};
use serde::Serialize;

#[derive(Clone, Serialize)]
pub struct PolicyRenameResult {
    pub source: String,
    /// Other documents and scripts can contain references not inspected here.
    pub external_references: bool,
    pub declarations_changed: usize,
    pub references_changed: usize,
}

impl std::fmt::Debug for PolicyRenameResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PolicyRenameResult")
            .field("source_bytes", &self.source.len())
            .field("external_references", &self.external_references)
            .field("declarations_changed", &self.declarations_changed)
            .field("references_changed", &self.references_changed)
            .finish()
    }
}

/// Rename all local conditional declarations of a policy and static references
/// in this source. Never rewrite unrelated values, comments or external files.
pub fn rename_policy_profile_entries(
    source: &str,
    line: usize,
    expected_raw_line: &str,
    name: &str,
) -> Result<PolicyRenameResult, String> {
    let options = ParseOptions {
        expand_includes: false,
        ..Default::default()
    };
    let original = parse_str(source, &options).map_err(|error| error.to_string())?;
    let lines: Vec<_> = source.split_inclusive('\n').collect();
    let (selected_section, old) = original
        .sections
        .iter()
        .filter(|section| matches!(section.name.as_str(), "Proxy" | "Proxy Group"))
        .find_map(|section| {
            section.entries.iter().find_map(|entry| match entry {
                Entry::Named {
                    name,
                    line: entry_line,
                    ..
                } if *entry_line == line => Some((section.name.as_str(), name.as_str())),
                _ => None,
            })
        })
        .ok_or("policy declaration moved or was removed; reopen the editor")?;
    if lines.get(line - 1).copied() != Some(expected_raw_line) {
        return Err("policy declaration changed outside the editor; reopen the editor".into());
    }
    super::editor::validate_policy_name(&original, name, Some(old))?;
    let result = rename_policy_source(source, &original, selected_section, old, name, None)?;
    let candidate = parse_str(&result.source, &options).map_err(|error| error.to_string())?;
    super::editor::validate_local_edit(&original, &candidate)?;
    if super::parse_port_forwarding(&original).is_ok() {
        super::parse_port_forwarding(&candidate).map_err(|error| error.to_string())?;
    }
    Ok(result)
}

pub(super) fn rename_policy_source(
    source: &str,
    original: &Profile,
    selected_section: &str,
    old: &str,
    name: &str,
    selected_lines: Option<&std::collections::BTreeSet<usize>>,
) -> Result<PolicyRenameResult, String> {
    let mut lines: Vec<String> = source.split_inclusive('\n').map(str::to_string).collect();
    let mut result_bytes = source.len();
    let external_references = has_external_references(original);
    let mut result = PolicyRenameResult {
        source: source.to_string(),
        external_references,
        declarations_changed: 0,
        references_changed: 0,
    };
    if old == name {
        return Ok(result);
    }
    for section in &original.sections {
        for entry in &section.entries {
            if selected_lines.is_some_and(|selected| !selected.contains(&entry.line())) {
                continue;
            }
            let index = entry.line() - 1;
            let raw = lines
                .get(index)
                .ok_or("policy source line is missing")?
                .clone();
            let updated = match entry {
                Entry::Named {
                    name: declaration,
                    body,
                    requirement,
                    ..
                } if matches!(section.name.as_str(), "Proxy" | "Proxy Group") => {
                    let renamed = if declaration == old {
                        if section.name != selected_section {
                            return Err(
                                "policy name is ambiguous across node and group declarations"
                                    .into(),
                            );
                        }
                        result.declarations_changed += 1;
                        renamed_line(
                            &section.name,
                            &raw,
                            declaration,
                            body,
                            requirement.as_deref(),
                            name,
                        )?
                    } else {
                        raw.clone()
                    };
                    let body_update = match section.name.as_str() {
                        "Proxy" => rename_proxy_references(body, old, name)?,
                        _ => rename_group_references(body, old, name)?,
                    };
                    if let Some(body_update) = body_update {
                        result.references_changed += 1;
                        replace_line_value(
                            &section.name,
                            &renamed,
                            body,
                            &body_update,
                            Some(if declaration == old {
                                name
                            } else {
                                declaration
                            }),
                            requirement.as_deref(),
                        )?
                    } else {
                        renamed
                    }
                }
                Entry::Named {
                    name: key,
                    body,
                    requirement,
                    ..
                } if section.name.eq_ignore_ascii_case("Ponte") => {
                    if let Some(value_update) = rename_ponte_reference(key, body, old, name)? {
                        result.references_changed += 1;
                        replace_line_value(
                            &section.name,
                            &raw,
                            body,
                            &value_update,
                            Some(key),
                            requirement.as_deref(),
                        )?
                    } else {
                        raw.clone()
                    }
                }
                Entry::List {
                    value, requirement, ..
                } if section.name == "Rule" => {
                    if let Some(value_update) = rename_rule_reference(value, old, name)? {
                        result.references_changed += 1;
                        replace_line_value(
                            "Rule",
                            &raw,
                            value,
                            &value_update,
                            None,
                            requirement.as_deref(),
                        )?
                    } else {
                        raw.clone()
                    }
                }
                Entry::List {
                    value, requirement, ..
                } if section.name == "Port Forwarding" => {
                    if let Some(value_update) = rename_forwarding_reference(value, old, name)? {
                        result.references_changed += 1;
                        replace_line_value(
                            "Port Forwarding",
                            &raw,
                            value,
                            &value_update,
                            None,
                            requirement.as_deref(),
                        )?
                    } else {
                        raw.clone()
                    }
                }
                _ => raw.clone(),
            };
            result_bytes = result_bytes
                .checked_sub(raw.len())
                .and_then(|bytes| bytes.checked_add(updated.len()))
                .filter(|bytes| *bytes <= super::parse::MAX_PROFILE_DOCUMENT_BYTES)
                .ok_or("renamed profile exceeds the document size limit")?;
            lines[index] = updated;
        }
    }
    result.source = lines.concat();
    Ok(result)
}

pub(super) fn has_external_references(profile: &Profile) -> bool {
    profile.sections.iter().any(|section| {
        matches!(section.name.as_str(), "Module" | "Script") && !section.entries.is_empty()
            || section.entries.iter().any(|entry| match entry {
                Entry::Include { .. } => true,
                Entry::Named { body, .. } if section.name == "Proxy Group" => {
                    super::parse_group_body(body).is_ok_and(|group| {
                        group
                            .params
                            .keys()
                            .any(|key| key.eq_ignore_ascii_case("policy-path"))
                    })
                }
                Entry::List { value, .. } if section.name == "Rule" => {
                    super::parse_rule_line(value).is_ok_and(|rule| {
                        matches!(
                            rule.rtype.to_ascii_uppercase().as_str(),
                            "RULE-SET" | "DOMAIN-SET" | "SCRIPT"
                        )
                    })
                }
                _ => false,
            })
    })
}

fn line_matches(
    section: &str,
    raw: &str,
    name: Option<&str>,
    value: &str,
    requirement: Option<&str>,
) -> bool {
    let Ok(profile) = parse_str(
        &format!("[{section}]\n{raw}"),
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    ) else {
        return false;
    };
    let entries: Vec<_> = profile
        .sections
        .iter()
        .flat_map(|section| &section.entries)
        .collect();
    if entries.len() != 1 {
        return false;
    }
    match entries[0] {
        Entry::Named {
            name: actual_name,
            body,
            requirement: actual_requirement,
            ..
        } => {
            Some(actual_name.as_str()) == name
                && body == value
                && actual_requirement.as_deref() == requirement
        }
        Entry::KeyValue {
            key,
            value: actual_value,
            requirement: actual_requirement,
            ..
        } => {
            Some(key.as_str()) == name
                && actual_value == value
                && actual_requirement.as_deref() == requirement
        }
        Entry::List {
            value: actual_value,
            requirement: actual_requirement,
            ..
        } => {
            name.is_none() && actual_value == value && actual_requirement.as_deref() == requirement
        }
        _ => false,
    }
}

pub(super) fn renamed_line(
    section: &str,
    raw: &str,
    old: &str,
    body: &str,
    requirement: Option<&str>,
    name: &str,
) -> Result<String, String> {
    super::editor::renamed_declaration_candidates(raw, old, body, requirement, name)
        .find(|candidate| line_matches(section, candidate, Some(name), body, requirement))
        .ok_or("policy cannot be renamed without changing its annotations".into())
}

pub(super) fn replace_line_value(
    section: &str,
    raw: &str,
    old: &str,
    value: &str,
    name: Option<&str>,
    requirement: Option<&str>,
) -> Result<String, String> {
    for (start, _) in raw.match_indices(old) {
        let mut candidate = raw.to_string();
        candidate.replace_range(start..start + old.len(), value);
        if line_matches(section, &candidate, name, value, requirement) {
            return Ok(candidate);
        }
    }
    Err("policy reference cannot be updated without changing its annotations".into())
}

fn rename_proxy_references(body: &str, old: &str, name: &str) -> Result<Option<String>, String> {
    let mut definition = super::parse_proxy_definition(body)?;
    let mut changed = false;
    let mut bytes = body.len();
    for (key, value) in &mut definition.parameters {
        if key.eq_ignore_ascii_case("underlying-proxy") && *value == old {
            reserve_replacement(&mut bytes, value.len(), name.len())?;
            *value = name.to_string();
            changed = true;
        }
    }
    changed
        .then(|| super::serialize_proxy_definition(&definition))
        .transpose()
}

fn rename_group_references(body: &str, old: &str, name: &str) -> Result<Option<String>, String> {
    let mut definition = super::parse_group_definition(body)?;
    let mut changed = false;
    let mut bytes = body.len();
    for member in &mut definition.members {
        if *member == old {
            reserve_replacement(&mut bytes, member.len(), name.len())?;
            *member = name.to_string();
            changed = true;
        }
    }
    let subnet = matches!(
        definition.group_type.to_ascii_lowercase().as_str(),
        "subnet" | "ssid"
    );
    for (key, value) in &mut definition.parameters {
        let key = key.to_ascii_lowercase();
        if (subnet && !matches!(key.as_str(), "hidden" | "icon-url") || key == "underlying-proxy")
            && *value == old
        {
            reserve_replacement(&mut bytes, value.len(), name.len())?;
            *value = name.to_string();
            changed = true;
        } else if key == "include-other-group" && !subnet {
            let mut names: Vec<_> = value
                .split(',')
                .map(|value| value.trim().trim_matches('"').trim().to_string())
                .collect();
            let mut list_changed = false;
            for member in &mut names {
                if *member == old {
                    if name.contains(',') {
                        return Err(
                            "group name containing a comma cannot be used by include-other-group"
                                .into(),
                        );
                    }
                    reserve_replacement(&mut bytes, member.len(), name.len())?;
                    *member = name.to_string();
                    list_changed = true;
                }
            }
            if list_changed {
                *value = names.join(", ");
                changed = true;
            }
        } else if key == "external-policy-modifier" && !subnet {
            let dummy = format!("direct, {value}");
            let mut modifier = super::parse_proxy_definition(&dummy)?;
            let mut modifier_changed = false;
            for (key, value) in &mut modifier.parameters {
                if key.eq_ignore_ascii_case("underlying-proxy") && *value == old {
                    reserve_replacement(&mut bytes, value.len(), name.len())?;
                    *value = name.to_string();
                    modifier_changed = true;
                }
            }
            if modifier_changed {
                let serialized = super::serialize_proxy_definition(&modifier)?;
                *value = serialized
                    .strip_prefix("direct, ")
                    .ok_or("external modifier cannot be represented without changing its meaning")?
                    .to_string();
                changed = true;
            }
        }
    }
    changed
        .then(|| super::serialize_group_definition(&definition))
        .transpose()
}

fn reserve_replacement(bytes: &mut usize, old: usize, new: usize) -> Result<(), String> {
    *bytes = bytes
        .checked_sub(old)
        .and_then(|bytes| bytes.checked_add(new))
        .filter(|bytes| *bytes <= super::parse::MAX_PROFILE_DOCUMENT_BYTES)
        .ok_or("renamed policy references exceed the document size limit")?;
    Ok(())
}

fn rename_rule_reference(value: &str, old: &str, name: &str) -> Result<Option<String>, String> {
    let parsed = super::parse_rule_line(value)?;
    if !parsed.policy.as_deref().is_some_and(|policy| policy == old) {
        return Ok(None);
    }
    let encoded = format!("\"{}\"", name.replace('\\', "\\\\").replace('"', "\\\""));
    for token in super::rule_schema::split_rule_csv(value)? {
        if !super::rule_schema::unquote_token(token).eq(old) {
            continue;
        }
        let start = token.as_ptr() as usize - value.as_ptr() as usize;
        let mut candidate = value.to_string();
        candidate.replace_range(start..start + token.len(), &encoded);
        if let Ok(updated) = super::parse_rule_line(&candidate)
            && updated.policy.as_deref() == Some(name)
            && updated.rtype == parsed.rtype
            && updated.value == parsed.value
            && updated.flags == parsed.flags
            && updated.params == parsed.params
        {
            return Ok(Some(candidate));
        }
    }
    Err("rule policy cannot be renamed without changing the rule expression".into())
}

fn rename_ponte_reference(
    key: &str,
    value: &str,
    old: &str,
    name: &str,
) -> Result<Option<String>, String> {
    if key.eq_ignore_ascii_case("client-proxy-name") {
        if super::rule_schema::unquote_token(value).eq(old) {
            return Ok(Some(super::editor::encode_token(name)?));
        }
        return Ok(None);
    }
    if !key.eq_ignore_ascii_case("server-proxy-name") {
        return Ok(None);
    }
    let tokens = super::rule_schema::split_rule_csv(value)
        .map_err(|_| "Ponte server policy list cannot be parsed safely")?;
    let encoded = super::editor::encode_token(name)?;
    let mut candidate = value.to_string();
    let mut bytes = value.len();
    let mut changed = false;
    // Replace from the end so earlier token offsets remain valid.
    for token in tokens.into_iter().rev() {
        if super::rule_schema::unquote_token(token).eq(old) {
            reserve_replacement(&mut bytes, token.len(), encoded.len())?;
            let start = token.as_ptr() as usize - value.as_ptr() as usize;
            candidate.replace_range(start..start + token.len(), &encoded);
            changed = true;
        }
    }
    Ok(changed.then_some(candidate))
}

fn rename_forwarding_reference(
    value: &str,
    old: &str,
    name: &str,
) -> Result<Option<String>, String> {
    let mut parsed =
        super::port_forwarding::parse_line(value).map_err(|error| error.to_string())?;
    if !parsed.policy.as_deref().is_some_and(|policy| policy == old) {
        return Ok(None);
    }
    if name.chars().any(char::is_whitespace) {
        return Err("port forwarding requires a policy name without whitespace".into());
    }
    let token = value
        .split_whitespace()
        .nth(2)
        .ok_or("port forwarding policy is missing")?;
    let start = token.as_ptr() as usize - value.as_ptr() as usize;
    let mut candidate = value.to_string();
    candidate.replace_range(start..start + token.len(), &format!("policy={name}"));
    parsed.policy = Some(name.to_string());
    if super::port_forwarding::parse_line(&candidate).map_err(|error| error.to_string())? != parsed
    {
        return Err(
            "port forwarding policy cannot be renamed without changing the listener".into(),
        );
    }
    Ok(Some(candidate))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rename_updates_ponte_policy_references_without_touching_other_fields() {
        let source = "[Proxy]\r\nOld = direct\r\n[PONTE]\r\nclient-proxy-name = Old #!MACOS-ONLY # keep Old\r\nserver-proxy-name = DIRECT, Old, \"Old\", old # keep\r\nunknown = Old\r\n";
        let result =
            rename_policy_profile_entries(source, 2, "Old = direct\r\n", "New, Name").unwrap();
        assert_eq!(result.references_changed, 2);
        assert!(
            result
                .source
                .contains("client-proxy-name = \"New, Name\" #!MACOS-ONLY # keep Old\r\n")
        );
        assert!(
            result.source.contains(
                "server-proxy-name = DIRECT, \"New, Name\", \"New, Name\", old # keep\r\n"
            )
        );
        assert!(result.source.contains("unknown = Old\r\n"));
    }

    #[test]
    fn ponte_client_policy_is_not_split_at_commas() {
        let source = "[Proxy]\nOld = direct\n[Ponte]\nclient-proxy-name = Old, Other\nserver-proxy-name = Old, DIRECT\n";
        let result = rename_policy_profile_entries(source, 2, "Old = direct\n", "New").unwrap();
        assert_eq!(result.references_changed, 1);
        assert!(result.source.contains("client-proxy-name = Old, Other\n"));
        assert!(result.source.contains("server-proxy-name = New, DIRECT\n"));
    }

    #[test]
    fn malformed_ponte_list_prevents_partial_rename() {
        let source = "[Proxy]\nOld = direct\n[Ponte]\nserver-proxy-name = \"Old\n";
        assert!(rename_policy_profile_entries(source, 2, "Old = direct\n", "New").is_err());
    }

    #[test]
    fn ponte_list_rename_checks_expansion_before_allocating_replacements() {
        let value = vec!["Old"; 16].join(", ");
        let name = "N".repeat(1024 * 1024);
        assert!(rename_ponte_reference("server-proxy-name", &value, "Old", &name).is_err());
    }

    #[test]
    fn node_rename_updates_conditional_declarations_and_only_structured_references() {
        let source = "[Proxy]\r\nLeaf = http, leaf.example.test, 8080, username=Leaf #!IOS-ONLY # Leaf comment\r\nLeaf = direct #!MACOS-ONLY\r\nChain = socks5, proxy.example.test, 1080, underlying-proxy=Leaf\r\n[Proxy Group]\r\nGroup = select, Leaf, DIRECT\r\nSubnet = subnet, default=Leaf, SSID:Leaf=Leaf\r\nRemote = select, DIRECT, policy-path=https://resources.example.test/policies, external-policy-modifier=underlying-proxy=Leaf\r\n[Rule]\r\nDOMAIN,Leaf,Leaf # keep Leaf\r\nAND,((DOMAIN,leaf.example.test),(PROTOCOL,TCP)),Leaf\r\nFINAL,Group\r\n[Port Forwarding]\r\n127.0.0.1:8081 example.test:80 policy=Leaf\r\n";
        let raw = source.split_inclusive('\n').nth(1).unwrap();
        let result = rename_policy_profile_entries(source, 2, raw, "Renamed").unwrap();
        assert_eq!(result.declarations_changed, 2);
        assert_eq!(result.references_changed, 7);
        assert!(result.external_references);
        assert!(result.source.contains(
            "Renamed = http, leaf.example.test, 8080, username=Leaf #!IOS-ONLY # Leaf comment\r\n"
        ));
        assert!(result.source.contains("Renamed = direct #!MACOS-ONLY\r\n"));
        assert!(result.source.contains("underlying-proxy=Renamed"));
        assert!(result.source.contains("SSID:Leaf=Renamed"));
        assert!(
            result
                .source
                .contains("DOMAIN,Leaf,\"Renamed\" # keep Leaf\r\n")
        );
        assert!(
            result
                .source
                .contains("((DOMAIN,leaf.example.test),(PROTOCOL,TCP)),\"Renamed\"")
        );
        assert!(result.source.contains("policy=Renamed\r\n"));
    }

    #[test]
    fn group_rename_updates_imports_conditions_and_retains_leading_requirements() {
        let source = "[Proxy Group]\n#!REQUIREMENT CORE_VERSION>=22 Old = select, DIRECT # keep\nOther = select, include-other-group=\"Old,Third\", underlying-proxy=Old\nThird = select,DIRECT\n[Rule]\nFINAL,Old\n";
        let raw = source.split_inclusive('\n').nth(1).unwrap();
        let result = rename_policy_profile_entries(source, 2, raw, "New Group").unwrap();
        assert!(
            result
                .source
                .contains("New Group = select, DIRECT #!REQUIREMENT CORE_VERSION>=22 # keep\n")
        );
        assert!(
            result
                .source
                .contains("include-other-group=\"New Group, Third\"")
        );
        assert!(result.source.contains("underlying-proxy=New Group"));
        assert!(result.source.contains("FINAL,\"New Group\""));
        assert!(!result.external_references);
    }

    #[test]
    fn rename_rejects_conflicts_and_external_documents_are_reported_without_access() {
        let source = "[Proxy]\nOld = direct\nExisting = reject\n[Rule]\n#!include missing.example.test\nFINAL,Old\n";
        assert!(rename_policy_profile_entries(source, 2, "changed", "New").is_err());
        for name in ["Existing", "DIRECT", "bad\nname", "# bad", ""] {
            assert!(
                rename_policy_profile_entries(source, 2, "Old = direct\n", name).is_err(),
                "accepted {name}"
            );
        }
        // Names that differ only in case are distinct policies.
        for name in ["existing", "direct", "old"] {
            let result = rename_policy_profile_entries(source, 2, "Old = direct\n", name).unwrap();
            assert!(
                result.source.contains(&format!("{name} = direct\n")),
                "{name}"
            );
            assert!(result.source.contains("Existing = reject\n"));
        }
        let result = rename_policy_profile_entries(source, 2, "Old = direct\n", "New").unwrap();
        assert!(result.external_references);
        assert!(result.source.contains("#!include missing.example.test\n"));
        let same = rename_policy_profile_entries(source, 2, "Old = direct\n", "Old").unwrap();
        assert_eq!(same.source, source);
        let case = rename_policy_profile_entries(source, 2, "Old = direct\n", "OLD").unwrap();
        assert!(case.source.contains("OLD = direct\n"));
    }

    #[test]
    fn rename_rejects_expansion_beyond_the_profile_budget() {
        let source = format!(
            "[Proxy]\nOld = direct\n[Proxy Group]\nGroup = select, {}\n",
            vec!["Old"; 16].join(", ")
        );
        let name = "N".repeat(1024 * 1024);
        assert!(rename_policy_profile_entries(&source, 2, "Old = direct\n", &name).is_err());
    }

    #[test]
    fn unsafe_reference_encodings_are_rejected_before_any_source_is_returned() {
        let source =
            "[Proxy]\nOld = direct\n[Port Forwarding]\n127.0.0.1:8081 example.test:80 policy=Old\n";
        assert!(rename_policy_profile_entries(source, 2, "Old = direct\n", "New Name").is_err());
        let source =
            "[Proxy Group]\nOld = select,DIRECT\nOther = select, include-other-group=Old\n";
        assert!(
            rename_policy_profile_entries(source, 2, "Old = select,DIRECT\n", "New,Name").is_err()
        );
    }
}
