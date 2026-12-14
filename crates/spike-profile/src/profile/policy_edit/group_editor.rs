//! Offline, annotation-preserving policy group editing for native clients.

use crate::profile::base::{NamedPolicySpec, PROXY_POLICY_SPEC};
use crate::profile::parse_group_body;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupDefinition {
    pub group_type: String,
    pub members: Vec<String>,
    pub parameters: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GroupNetworkConditions {
    pub supported: bool,
    pub parameter_indices: Vec<usize>,
    pub conditions: Vec<(String, String)>,
}

pub fn group_network_conditions(definition: &GroupDefinition) -> GroupNetworkConditions {
    let supported = crate::profile::lookup_group_type(&definition.group_type)
        .is_some_and(|schema| matches!(schema.name, "subnet" | "ssid"));
    let parameter_indices: Vec<_> = definition
        .parameters
        .iter()
        .enumerate()
        .filter(|(_, (key, _))| supported && crate::profile::is_subnet_condition_parameter(key))
        .map(|(index, _)| index)
        .collect();
    let conditions = parameter_indices
        .iter()
        .map(|&index| definition.parameters[index].clone())
        .collect();
    GroupNetworkConditions {
        supported,
        parameter_indices,
        conditions,
    }
}

pub fn replace_group_network_conditions(
    definition: &GroupDefinition,
    conditions: &[(String, String)],
) -> Result<GroupDefinition, String> {
    if !group_network_conditions(definition).supported {
        return Err("group type does not support network conditions".into());
    }
    for (expression, policy) in conditions {
        if !crate::profile::is_subnet_condition_parameter(expression)
            || !crate::profile::group_schema::valid_subnet_expression(expression)
        {
            return Err("group network expression is invalid".into());
        }
        if policy.trim().is_empty() {
            return Err("group network condition policy must not be empty".into());
        }
    }
    let mut result = definition.clone();
    let mut remaining = conditions.iter();
    // Reuse condition slots; keep ordinary declarations in their original order.
    result.parameters = definition
        .parameters
        .iter()
        .filter_map(|parameter| {
            if crate::profile::is_subnet_condition_parameter(&parameter.0) {
                remaining.next().cloned()
            } else {
                Some(parameter.clone())
            }
        })
        .collect();
    result.parameters.extend(remaining.cloned());
    serialize_group_definition(&result)?;
    Ok(result)
}

const GROUP_POLICY_SPEC: NamedPolicySpec<GroupDefinition> = NamedPolicySpec {
    section: "Proxy Group",
    label: "group",
    validate_mutations: true,
    underlying_proxy_delete_error: "cannot delete group: a proxy uses it as underlying-proxy",
    parse: parse_group_definition,
    serialize: serialize_group_definition,
};

fn remove_ponte_policy_references(source: &str, name: &str) -> Result<String, String> {
    crate::profile::ponte_editor::remove_policy_references(source, name, None)
        .map(|(updated, _)| updated)
}

/// Remove only the selected proxy declaration, rejecting newly invalid local references.
/// Includes and external resources are never opened by this offline editor.
pub fn delete_proxy_profile_entry(
    source: &str,
    line: usize,
    expected_raw_line: &str,
) -> Result<String, String> {
    PROXY_POLICY_SPEC.delete(
        source,
        line,
        expected_raw_line,
        remove_ponte_policy_references,
    )
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GroupProfileEntry {
    pub line: usize,
    pub name: String,
    pub body: String,
    pub raw_line: String,
    pub requirement: Option<String>,
    pub definition: Option<GroupDefinition>,
    pub error: Option<String>,
}

pub fn parse_group_definition(body: &str) -> Result<GroupDefinition, String> {
    let parsed = parse_group_body(body)?;
    Ok(GroupDefinition {
        group_type: parsed.type_name,
        members: parsed.members,
        parameters: parsed.ordered_params,
    })
}

pub fn group_profile_entries(source: &str) -> Result<Vec<GroupProfileEntry>, String> {
    Ok(GROUP_POLICY_SPEC
        .entries(source)?
        .into_iter()
        .map(|entry| GroupProfileEntry {
            line: entry.line,
            name: entry.name,
            body: entry.body,
            raw_line: entry.raw_line,
            requirement: entry.requirement,
            definition: entry.definition,
            error: entry.error,
        })
        .collect())
}

pub fn serialize_group_definition(definition: &GroupDefinition) -> Result<String, String> {
    fn token(value: &str) -> Result<String, String> {
        if value.contains(['\r', '\n', '\0', '"']) {
            return Err("group fields cannot contain line breaks, NUL bytes or quotes".into());
        }
        if value.is_empty() || value.trim() != value || value.contains([',', '=', '#', ';']) {
            Ok(format!("\"{value}\""))
        } else {
            Ok(value.to_string())
        }
    }
    if definition.group_type.trim().is_empty() {
        return Err("group type must not be empty".into());
    }
    let mut parts = vec![token(&definition.group_type)?];
    for member in &definition.members {
        if member.trim().is_empty() {
            return Err("group member must not be empty".into());
        }
        parts.push(token(member)?);
    }
    for (key, value) in &definition.parameters {
        if key.is_empty()
            || key.trim() != key
            || key.contains([',', '=', '#', ';', '"', '\r', '\n', '\0'])
        {
            return Err("group parameter name is invalid".into());
        }
        parts.push(format!("{key}={}", token(value)?));
    }
    let body = parts.join(", ");
    if parse_group_definition(&body)? != *definition {
        return Err("group fields cannot be represented without changing their meaning".into());
    }
    // Check the full profile parser too, since it handles inline comments.
    let rows = group_profile_entries(&format!("[Proxy Group]\nExample = {body}\n"))?;
    if rows.len() != 1 || rows[0].definition.as_ref() != Some(definition) {
        return Err("group fields cannot be represented without changing their annotations".into());
    }
    Ok(body)
}

pub fn update_group_profile_entry(
    source: &str,
    line: usize,
    expected_raw_line: &str,
    definition: &GroupDefinition,
) -> Result<String, String> {
    GROUP_POLICY_SPEC.update(source, line, expected_raw_line, definition)
}

pub fn add_group_profile_entry(
    source: &str,
    name: &str,
    definition: &GroupDefinition,
) -> Result<String, String> {
    GROUP_POLICY_SPEC.add(source, name, definition)
}

pub fn duplicate_group_profile_entry(
    source: &str,
    line: usize,
    expected_raw_line: &str,
    name: &str,
    definition: &GroupDefinition,
) -> Result<String, String> {
    GROUP_POLICY_SPEC.duplicate(source, line, expected_raw_line, name, definition)
}

pub fn delete_group_profile_entry(
    source: &str,
    line: usize,
    expected_raw_line: &str,
) -> Result<String, String> {
    GROUP_POLICY_SPEC.delete(
        source,
        line,
        expected_raw_line,
        remove_ponte_policy_references,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::is_subnet_condition_parameter;

    #[test]
    fn network_condition_edits_preserve_duplicates_and_ordinary_declarations() {
        for kind in ["subnet", "ssid", "SUBNET", "SsId"] {
            let original = parse_group_definition(&format!(
                "{kind},DEFAULT=DIRECT,SSID:Example=DIRECT,hidden=true,SSID:Example=REJECT,cellular=REJECT,policy-path=DIRECT,icon-url="
            )).unwrap();
            let state = group_network_conditions(&original);
            assert!(state.supported);
            assert_eq!(state.parameter_indices, [1, 3, 5]);
            assert_eq!(state.conditions[0].0, state.conditions[1].0);
            assert_eq!(
                replace_group_network_conditions(&original, &state.conditions).unwrap(),
                original
            );
            let mut reordered = state.conditions.clone();
            reordered.swap(0, 1);
            reordered.push(("TYPE:WIRED".into(), "DIRECT".into()));
            let updated = replace_group_network_conditions(&original, &reordered).unwrap();
            assert_eq!(updated.group_type, kind);
            assert_eq!(updated.members, original.members);
            assert_eq!(group_network_conditions(&updated).conditions, reordered);
            let ordinary = |definition: &GroupDefinition| {
                definition
                    .parameters
                    .iter()
                    .filter(|(key, _)| !is_subnet_condition_parameter(key))
                    .cloned()
                    .collect::<Vec<_>>()
            };
            assert_eq!(ordinary(&updated), ordinary(&original));
            let removed = replace_group_network_conditions(&original, &[]).unwrap();
            assert_eq!(removed.parameters, ordinary(&original));
            let added = replace_group_network_conditions(&removed, &reordered).unwrap();
            assert_eq!(group_network_conditions(&added).conditions, reordered);
            assert_eq!(original.parameters.len(), 7);
        }
    }

    #[test]
    fn network_condition_edits_reuse_expression_and_codec_validation() {
        let original = parse_group_definition("subnet,default=DIRECT").unwrap();
        for expression in [
            "SSID:Example*",
            "BSSID:*",
            "ROUTER:192.0.2.1",
            "TYPE:wifi",
            "TYPE:WIRED",
            "TYPE:CELLULAR",
            "MCCMNC:00101",
            "Legacy",
        ] {
            assert!(
                replace_group_network_conditions(
                    &original,
                    &[(expression.into(), "DIRECT".into())]
                )
                .is_ok(),
                "{expression}"
            );
        }
        for (expression, policy) in [
            ("default", "DIRECT"),
            ("HIDDEN", "DIRECT"),
            ("cellular", "DIRECT"),
            ("icon-url", "DIRECT"),
            ("SSID:", "DIRECT"),
            ("ROUTER:invalid", "DIRECT"),
            ("TYPE:invalid", "DIRECT"),
            ("MCCMNC:abc", "DIRECT"),
            ("UNKNOWN:x", "DIRECT"),
            ("Legacy,Other", "DIRECT"),
            ("SSID:Example", ""),
            ("SSID:Example", " \t"),
            ("SSID:Example", "DIRECT\nREJECT"),
        ] {
            assert!(
                replace_group_network_conditions(&original, &[(expression.into(), policy.into())])
                    .is_err()
            );
        }
        for kind in ["select", "smart", "unknown"] {
            let definition = parse_group_definition(&format!("{kind},DIRECT,hidden=true")).unwrap();
            let state = group_network_conditions(&definition);
            assert!(!state.supported);
            assert!(state.conditions.is_empty());
            assert!(state.parameter_indices.is_empty());
            assert!(replace_group_network_conditions(&definition, &[]).is_err());
        }
    }

    #[test]
    fn network_condition_source_save_preserves_annotations_and_validates_policies() {
        let source = "[Proxy Group]\r\n#!REQUIREMENT CORE_VERSION>=22 Example = subnet,default=DIRECT,SSID:Example=DIRECT,hidden=true,TYPE:WIFI=REJECT # keep\r\n[Rule]\r\nFINAL,Example\r\n";
        let row = group_profile_entries(source).unwrap().remove(0);
        let original = row.definition.as_ref().unwrap();
        let mut conditions = group_network_conditions(original).conditions;
        conditions.reverse();
        let updated = replace_group_network_conditions(original, &conditions).unwrap();
        let saved = update_group_profile_entry(source, row.line, &row.raw_line, &updated).unwrap();
        let new_row = group_profile_entries(&saved).unwrap().remove(0);
        assert_eq!(new_row.requirement, row.requirement);
        assert!(new_row.raw_line.ends_with(" # keep\r\n"));
        assert_eq!(new_row.definition, Some(updated));
        let missing =
            replace_group_network_conditions(original, &[("TYPE:WIFI".into(), "Missing".into())])
                .unwrap();
        assert!(update_group_profile_entry(source, row.line, &row.raw_line, &missing).is_err());
        assert!(update_group_profile_entry(source, row.line, "changed", original).is_err());
    }

    #[test]
    fn group_mutations_preserve_lines_annotations_and_name_namespace() {
        let source = "[Proxy Group]\r\n#!REQUIREMENT CORE_VERSION>=22 Example = select, DIRECT # keep\r\n[Rule]\r\nFINAL,Example\r\n";
        let row = group_profile_entries(source).unwrap().remove(0);
        let definition = row.definition.clone().unwrap();
        let copied = duplicate_group_profile_entry(
            source,
            row.line,
            &row.raw_line,
            "Example Copy",
            &definition,
        )
        .unwrap();
        let copies = group_profile_entries(&copied).unwrap();
        assert_eq!(copies.len(), 2);
        assert_eq!(copies[0].raw_line, row.raw_line);
        assert_eq!(copies[1].name, "Example Copy");
        assert_eq!(copies[1].requirement, row.requirement);
        assert!(copies[1].raw_line.ends_with(" # keep\r\n"));
        let deleted =
            delete_group_profile_entry(&copied, copies[1].line, &copies[1].raw_line).unwrap();
        assert_eq!(deleted, source);
        let added = add_group_profile_entry(source, "New", &definition).unwrap();
        assert!(added.starts_with(source.split("[Rule]").next().unwrap()));
        assert!(added.contains("New = select, DIRECT\r\n[Rule]"));
        assert!(add_group_profile_entry(source, "Example", &definition).is_err());
        assert!(add_group_profile_entry("[Proxy]\nLeaf = direct\n", "Leaf", &definition).is_err());
        assert!(add_group_profile_entry(source, "DIRECT", &definition).is_err());
        assert!(add_group_profile_entry(source, "example", &definition).is_ok());
        assert!(add_group_profile_entry("[Proxy]\nLeaf = direct\n", "leaf", &definition).is_ok());
        assert!(add_group_profile_entry(source, "direct", &definition).is_ok());
        assert!(
            duplicate_group_profile_entry(source, row.line, "changed", "Copy", &definition)
                .is_err()
        );
    }

    #[test]
    fn group_creation_handles_missing_section_eof_and_rejects_invalid_members() {
        let definition = parse_group_definition("select, DIRECT").unwrap();
        assert_eq!(
            add_group_profile_entry("", "New", &definition).unwrap(),
            "[Proxy Group]\nNew = select, DIRECT\n"
        );
        let source = "[Proxy Group]\nOld = select,DIRECT";
        let added = add_group_profile_entry(source, "New", &definition).unwrap();
        assert_eq!(added, format!("{source}\nNew = select, DIRECT\n"));
        let invalid = parse_group_definition("select, Missing").unwrap();
        assert!(add_group_profile_entry("", "New", &invalid).is_err());
        let row = group_profile_entries(source).unwrap().remove(0);
        assert!(
            duplicate_group_profile_entry(source, row.line, &row.raw_line, "Copy", &invalid)
                .is_err()
        );
    }

    #[test]
    fn group_deletion_rejects_dependencies_and_targets_one_physical_declaration() {
        for dependency in [
            "[Rule]\nFINAL,Example\n",
            "[Proxy Group]\nOther = select, Example\n",
            "[Proxy Group]\nOther = select, include-other-group=Example\n",
            "[Proxy Group]\nOther = subnet, default=Example\n",
            "[Proxy]\nLeaf = http, proxy.example.test, 8080, underlying-proxy=Example\n",
        ] {
            let source = format!("[Proxy Group]\nExample = select,DIRECT\n{dependency}");
            assert!(
                delete_group_profile_entry(&source, 2, "Example = select,DIRECT\n").is_err(),
                "accepted {dependency}"
            );
        }
        let source = "[Proxy Group]\nExample = select,DIRECT\nExample = fallback,DIRECT #!MACOS-ONLY\n[Rule]\nFINAL,Example\n";
        let row = group_profile_entries(source).unwrap().remove(1);
        assert_eq!(
            delete_group_profile_entry(source, row.line, &row.raw_line).unwrap(),
            source.replace(&row.raw_line, "")
        );
        assert!(delete_group_profile_entry(source, row.line, "changed").is_err());
    }

    #[test]
    fn codec_preserves_order_repeated_parameters_and_quoted_members() {
        let definition = parse_group_definition(r#"subnet, "A=B", default=DIRECT, SSID:Office=Primary, SSID:Office=Backup, include-other-group="One,Two""#).unwrap();
        assert_eq!(definition.members, ["A=B"]);
        assert_eq!(definition.parameters[1].1, "Primary");
        assert_eq!(definition.parameters[2].1, "Backup");
        let body = serialize_group_definition(&definition).unwrap();
        assert_eq!(parse_group_definition(&body).unwrap(), definition);
    }

    #[test]
    fn codec_round_trips_quoted_parameter_whitespace() {
        let definition = parse_group_definition(
            r#"select, DIRECT, external-policy-name-prefix="[Remote] ", policy-regex-filter=" HK""#,
        )
        .unwrap();
        assert_eq!(
            definition.parameters,
            [
                (
                    "external-policy-name-prefix".to_string(),
                    "[Remote] ".to_string()
                ),
                ("policy-regex-filter".to_string(), " HK".to_string()),
            ]
        );
        let body = serialize_group_definition(&definition).unwrap();
        assert_eq!(
            body,
            r#"select, DIRECT, external-policy-name-prefix="[Remote] ", policy-regex-filter=" HK""#
        );
        assert_eq!(parse_group_definition(&body).unwrap(), definition);
    }

    #[test]
    fn source_updates_preserve_conditions_comments_and_physical_duplicates() {
        let source = "[Proxy Group]\r\nGroup = select, DIRECT # keep\r\nGroup = fallback, DIRECT #!MACOS-ONLY\r\n#!REQUIREMENT CORE_VERSION>=22 Other = select, DIRECT\r\n[Rule]\r\nFINAL,Group\r\n";
        let rows = group_profile_entries(source).unwrap();
        let mut definition = rows[1].definition.clone().unwrap();
        definition.members.push("REJECT".into());
        let updated =
            update_group_profile_entry(source, rows[1].line, &rows[1].raw_line, &definition)
                .unwrap();
        assert_eq!(
            updated,
            source.replace("fallback, DIRECT", "fallback, DIRECT, REJECT")
        );
        assert!(update_group_profile_entry(source, rows[1].line, "changed", &definition).is_err());
    }

    #[test]
    fn invalid_members_are_rejected_before_source_is_updated() {
        let source = "[Proxy Group]\nGroup = select, DIRECT\n[Rule]\nFINAL,Group\n";
        let row = group_profile_entries(source).unwrap().remove(0);
        let mut definition = row.definition.clone().unwrap();
        definition.members.push("Missing".into());
        assert!(update_group_profile_entry(source, row.line, &row.raw_line, &definition).is_err());
    }

    #[test]
    fn includes_are_not_opened_and_unsafe_serialization_fails_visibly() {
        let source = "[Proxy Group]\n#!include missing.example.test\nGroup = select, DIRECT\n";
        assert_eq!(group_profile_entries(source).unwrap().len(), 1);
        let mut definition = parse_group_definition("select, DIRECT").unwrap();
        for member in ["bad\nname", "bad\0name", "bad\"name", "", " padded "] {
            definition.members = vec![member.into()];
            assert!(serialize_group_definition(&definition).is_err());
        }
    }

    #[test]
    fn proxy_deletion_rejects_new_broken_references_without_rejecting_existing_errors() {
        for reference in [
            "[Proxy Group]\nGroup = select, Example\n",
            "[Rule]\nFINAL,Example\n",
            "[Proxy]\nOther = http, proxy.example.test, 8080, underlying-proxy=Example\n",
        ] {
            let source = format!("[Proxy]\nExample = direct\n{reference}");
            let row = crate::profile::proxy_profile_entries(&source)
                .unwrap()
                .remove(0);
            assert!(
                delete_proxy_profile_entry(&source, row.line, &row.raw_line).is_err(),
                "accepted deletion with reference: {reference}"
            );
        }
        let source = "[Proxy]\nUnused = direct\n[Proxy Group]\nGroup = select, Missing\n";
        let row = crate::profile::proxy_profile_entries(source)
            .unwrap()
            .remove(0);
        assert!(delete_proxy_profile_entry(source, row.line, &row.raw_line).is_ok());
    }

    #[test]
    fn proxy_deletion_targets_one_conditional_declaration_and_retains_other_lines() {
        let source = "[Proxy]\n# note\nExample = direct\nExample = reject #!MACOS-ONLY\n[Rule]\nFINAL,Example\n";
        let row = crate::profile::proxy_profile_entries(source)
            .unwrap()
            .remove(1);
        let deleted = delete_proxy_profile_entry(source, row.line, &row.raw_line).unwrap();
        assert_eq!(
            deleted,
            source.replace("Example = reject #!MACOS-ONLY\n", "")
        );
        assert!(delete_proxy_profile_entry(source, row.line, "changed").is_err());
        let eof = "[Proxy]\nExample = direct";
        assert_eq!(
            delete_proxy_profile_entry(eof, 2, "Example = direct").unwrap(),
            "[Proxy]\n"
        );
    }
}
