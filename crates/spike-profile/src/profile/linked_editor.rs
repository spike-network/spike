//! Section-scoped linked copy preparation. File binding and installation are
//! separate transactions; these functions never read or write external sources.

use super::{Entry, ManagedConfig, ParseOptions, local_profile_copy, parse_str};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinkedProfileSection {
    pub name: String,
    pub arg: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct LinkedProfileEditPlan {
    pub sections: Vec<LinkedProfileSection>,
    pub synchronized_sections: Vec<LinkedProfileSection>,
    pub editable_sections: Vec<LinkedProfileSection>,
}

/// Prepare the managed-profile conversion choice without reading dependencies.
pub fn linked_profile_edit_plan(
    source: &str,
    editable: &[LinkedProfileSection],
) -> Result<LinkedProfileEditPlan, String> {
    let parsed = parse_str(source, &options())
        .map_err(|_| "Cannot inspect sections for a linked configuration")?;
    if ManagedConfig::from_profile(&parsed)
        .ok()
        .flatten()
        .is_none()
    {
        return Err("Linked editing requires a valid managed original configuration".into());
    }
    if editable.is_empty()
        || editable.iter().cloned().collect::<BTreeSet<_>>().len() != editable.len()
    {
        return Err("Editable section selection changed; reopen the configuration action".into());
    }
    for identity in editable {
        let header = identity.arg.as_ref().map_or_else(
            || format!("[{}]\n", identity.name),
            |arg| format!("[{} {arg}]\n", identity.name),
        );
        if linked_profile_sections(&header)? != [identity.clone()] {
            return Err(
                "Editable section selection changed; reopen the configuration action".into(),
            );
        }
    }
    linked_profile_copy(source, "Original.conf", &[])?;
    let sections = linked_profile_sections(source)?;
    let synchronized_sections = sections
        .iter()
        .filter(|section| {
            section.arg.is_none()
                && matches!(section.name.as_str(), "Proxy" | "Rule" | "Proxy Group")
        })
        .cloned()
        .collect();
    Ok(LinkedProfileEditPlan {
        sections,
        synchronized_sections,
        editable_sections: editable.to_vec(),
    })
}

pub fn linked_profile_edit_copy(
    source: &str,
    reference: &str,
    selected: &[LinkedProfileSection],
    editable: &[LinkedProfileSection],
) -> Result<String, String> {
    let plan = linked_profile_edit_plan(source, editable)?;
    if selected
        .iter()
        .any(|section| plan.editable_sections.contains(section))
    {
        return Err("The section being edited must not remain synchronized".into());
    }
    linked_profile_copy(source, reference, selected)
}

fn options() -> ParseOptions {
    ParseOptions {
        expand_includes: false,
        ..Default::default()
    }
}

/// List physical section identities in source order, without expanding includes.
pub fn linked_profile_sections(source: &str) -> Result<Vec<LinkedProfileSection>, String> {
    let parsed = parse_str(source, &options())
        .map_err(|_| "Cannot inspect sections for a linked configuration")?;
    let mut seen = BTreeSet::new();
    Ok(parsed
        .sections
        .into_iter()
        .map(|section| LinkedProfileSection {
            name: section.name,
            arg: section.arg,
        })
        .filter(|section| seen.insert(section.clone()))
        .collect())
}

/// Retain selected sections as references and copy other sections independently.
/// The caller must bind the original file and keep the copy in the same folder
/// so copied relative resource paths retain their meaning.
pub fn linked_profile_copy(
    source: &str,
    reference: &str,
    selected: &[LinkedProfileSection],
) -> Result<String, String> {
    if reference.is_empty()
        || reference.trim() != reference
        || reference.chars().any(char::is_control)
        || reference.contains(['/', '\\'])
        || !std::path::Path::new(reference)
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("conf"))
    {
        return Err("Linked configuration requires an original file in the same folder".into());
    }
    let probe = parse_str(&format!("[Rule]\n#!include {reference}\n"), &options())
        .map_err(|_| "Original configuration name cannot be represented as a section reference")?;
    if !matches!(probe.sections[0].entries.as_slice(), [Entry::Include { paths, .. }] if paths == &[reference])
    {
        return Err(
            "Original configuration name cannot be represented as a section reference".into(),
        );
    }
    let local =
        local_profile_copy(source).map_err(|_| "Cannot prepare a local linked configuration")?;
    let parsed = parse_str(&local, &options())
        .map_err(|_| "Cannot inspect sections for a linked configuration")?;
    if parsed
        .sections
        .iter()
        .flat_map(|section| &section.entries)
        .any(|entry| matches!(entry, Entry::Include { .. }))
    {
        return Err("Original configuration already uses detached section references".into());
    }
    let available: BTreeSet<_> = linked_profile_sections(&local)?.into_iter().collect();
    let selected_set: BTreeSet<_> = selected.iter().cloned().collect();
    if selected_set.len() != selected.len() || !selected_set.is_subset(&available) {
        return Err("Linked section selection changed; reopen the configuration action".into());
    }
    let lines: Vec<_> = local.split_inclusive('\n').collect();
    let ending = if local.contains("\r\n") { "\r\n" } else { "\n" };
    let mut result = String::new();
    let mut emitted = BTreeSet::new();
    let mut cursor = 0;
    for (index, section) in parsed.sections.iter().enumerate() {
        let start = section.line - 1;
        let end = parsed
            .sections
            .get(index + 1)
            .map_or(lines.len(), |next| next.line - 1);
        result.extend(lines[cursor..start].iter().copied());
        let identity = LinkedProfileSection {
            name: section.name.clone(),
            arg: section.arg.clone(),
        };
        if selected_set.contains(&identity) {
            result.push_str(lines[start]);
            if !lines[start].ends_with('\n') {
                result.push_str(ending);
            }
            if emitted.insert(identity) {
                result.push_str(&format!("#!include {reference}{ending}"));
            }
            // Keep annotations and comments; referenced declarations stay in
            // the original file rather than becoming duplicate local entries.
            for raw in &lines[start + 1..end] {
                if raw.trim().is_empty() || super::is_full_line_comment(raw.trim()) {
                    result.push_str(raw);
                }
            }
        } else {
            result.extend(lines[start..end].iter().copied());
        }
        cursor = end;
    }
    result.extend(lines[cursor..].iter().copied());
    parse_str(&result, &options())
        .map_err(|_| "Linked configuration source could not be serialized safely")?;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn section(name: &str, arg: Option<&str>) -> LinkedProfileSection {
        LinkedProfileSection {
            name: name.into(),
            arg: arg.map(str::to_string),
        }
    }

    #[test]
    fn managed_edit_plan_defaults_and_guard_keep_target_independent() {
        let source = "#!MANAGED-CONFIG https://config.example.test/profile\r\n[General]\r\nloglevel = info\r\n[Proxy]\r\nOne = direct\r\n[Proxy Group]\r\nGroup = select,One\r\n[Rule]\r\nFINAL,Group\r\n";
        let target = [section("Proxy", None)];
        let plan = linked_profile_edit_plan(source, &target).unwrap();
        assert_eq!(
            plan.synchronized_sections,
            vec![
                section("Proxy", None),
                section("Proxy Group", None),
                section("Rule", None)
            ]
        );
        assert!(
            linked_profile_edit_copy(
                source,
                "Original.conf",
                &plan.synchronized_sections,
                &target
            )
            .is_err()
        );
        let selected: Vec<_> = plan
            .synchronized_sections
            .into_iter()
            .filter(|item| !target.contains(item))
            .collect();
        let copy = linked_profile_edit_copy(source, "Original.conf", &selected, &target).unwrap();
        assert!(copy.contains("[Proxy]\r\nOne = direct\r\n"));
        assert!(copy.contains("[Rule]\r\n#!include Original.conf\r\n"));
        assert!(!copy.contains("MANAGED-CONFIG"));
    }

    #[test]
    fn managed_conversion_handles_named_and_new_sections_without_loading_sources() {
        let source = "#!MANAGED-CONFIG https://config.example.test/profile\n[WireGuard First]\nprivate-key = mock\n[WireGuard Second]\nprivate-key = mock\n[Rule]\nFINAL,DIRECT\n";
        let target = [section("WireGuard", Some("First"))];
        let plan = linked_profile_edit_plan(source, &target).unwrap();
        assert_eq!(plan.synchronized_sections, vec![section("Rule", None)]);
        assert!(
            linked_profile_edit_copy(
                source,
                "Original.conf",
                &[section("WireGuard", Some("Second"))],
                &target
            )
            .is_ok()
        );
        assert!(linked_profile_edit_plan(source, &[section("Host", None)]).is_ok());
        assert!(linked_profile_edit_plan(source, &[]).is_err());
        assert!(
            linked_profile_edit_plan(source, &[section("Rule", None), section("Rule", None)])
                .is_err()
        );
        assert!(
            linked_profile_edit_plan(source, &[section("WireGuard", Some("First]\n[Rule"))])
                .is_err()
        );
        assert!(linked_profile_edit_plan("[Rule]\nFINAL,DIRECT\n", &target).is_err());
        assert!(
            linked_profile_edit_plan("#!MANAGED-CONFIG invalid\n[Rule]\nFINAL,DIRECT\n", &target)
                .is_err()
        );
        assert!(linked_profile_edit_plan("#!MANAGED-CONFIG https://config.example.test/profile\n[Rule]\n#!include Child.conf\n", &target).is_err());
    }

    #[test]
    fn copies_unselected_source_and_references_selected_sections_once() {
        let source = "#!MANAGED-CONFIG https://config.example.test/profile?token=mock-secret\r\n# keep\r\n[General]\r\nloglevel = info # note\r\n[Proxy]\r\n# proxy note\r\nOne = direct #!MACOS-ONLY\r\n[Proxy]\r\nTwo = direct\r\n[Rule]\r\nFINAL,One";
        let copy = linked_profile_copy(source, "Original.conf", &[section("Proxy", None)]).unwrap();
        assert_eq!(
            copy,
            "# keep\r\n[General]\r\nloglevel = info # note\r\n[Proxy]\r\n#!include Original.conf\r\n# proxy note\r\n[Proxy]\r\n[Rule]\r\nFINAL,One"
        );
        assert!(!copy.contains("mock-secret"));
        assert_eq!(
            linked_profile_sections(source).unwrap(),
            vec![
                section("General", None),
                section("Proxy", None),
                section("Rule", None)
            ]
        );
        assert_eq!(
            linked_profile_copy(source, "Original.conf", &[]).unwrap(),
            local_profile_copy(source).unwrap()
        );
    }

    #[test]
    fn keeps_named_sections_distinct_and_supports_missing_final_newline() {
        let source = "[Ruleset First]\nDOMAIN,one.example.test\n[Ruleset Second]\nDOMAIN,two.example.test\n[Host]";
        let selected = [section("Ruleset", Some("First")), section("Host", None)];
        let copy = linked_profile_copy(source, "Original.conf", &selected).unwrap();
        assert_eq!(
            copy,
            "[Ruleset First]\n#!include Original.conf\n[Ruleset Second]\nDOMAIN,two.example.test\n[Host]\n#!include Original.conf\n"
        );
        assert!(linked_profile_copy(source, "Original.CONF", &selected).is_ok());
    }

    #[test]
    fn refuses_chained_references_stale_selections_and_filename_injection() {
        let source = "[Rule]\nFINAL,DIRECT\n";
        for reference in [
            "",
            "../Original.conf",
            "Original.conf\n[Proxy]",
            "First.conf, Second.conf",
            "Original # note.conf",
            "https://config.example.test/profile.conf",
        ] {
            assert!(linked_profile_copy(source, reference, &[section("Rule", None)]).is_err());
        }
        assert!(
            linked_profile_copy("[Rule]\n#!include Child.conf\n", "Original.conf", &[]).is_err()
        );
        assert!(linked_profile_copy(source, "Original.conf", &[section("Proxy", None)]).is_err());
        assert!(
            linked_profile_copy(
                source,
                "Original.conf",
                &[section("Rule", None), section("Rule", None)]
            )
            .is_err()
        );
    }

    #[test]
    fn original_updates_reach_only_linked_sections_in_real_local_files() {
        let dir = std::env::temp_dir().join(format!(
            "spike-linked-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&dir).unwrap();
        let original = dir.join("Original.conf");
        let copy = dir.join("Linked.conf");
        let source = "[General]\nloglevel = info\n[Proxy]\nOne = direct\n[Rule]\nFINAL,One\n";
        std::fs::write(&original, source).unwrap();
        std::fs::write(
            &copy,
            linked_profile_copy(source, "Original.conf", &[section("Proxy", None)])
                .unwrap()
                .replace("loglevel = info", "loglevel = debug"),
        )
        .unwrap();
        let parsed = super::super::parse_file(&copy, &ParseOptions::default()).unwrap();
        assert_eq!(
            parsed
                .all_policy_names()
                .iter()
                .filter(|name| *name == "One")
                .count(),
            1
        );
        std::fs::write(
            &original,
            source
                .replace("One = direct", "One = reject\nTwo = direct")
                .replace("loglevel = info", "loglevel = warning"),
        )
        .unwrap();
        let parsed = super::super::parse_file(&copy, &ParseOptions::default()).unwrap();
        assert!(parsed.all_policy_names().iter().any(|name| name == "Two"));
        let general = parsed
            .sections
            .iter()
            .find(|section| section.name == "General")
            .unwrap();
        assert!(matches!(&general.entries[0], Entry::KeyValue { value, .. } if value == "debug"));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
