//! Section-scoped linked copy preparation. File binding and installation are
//! separate transactions; these functions never read or write external sources.

use crate::profile::{Entry, ManagedConfig, ParseOptions, local_profile_copy, parse_str};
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
    let sections = linked_profile_sections(source)?;
    let synchronized_sections = sections
        .iter()
        .filter(|section| {
            section.arg.is_none()
                && !editable.contains(section)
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

/// Generate a managed editing layer using its upstream URL as the source.
/// The caller must validate and bind the expanded cached namespace before
/// publishing this document; generation does not fetch or trust the upstream.
pub fn linked_managed_profile_edit_copy(
    source: &str,
    selected: &[LinkedProfileSection],
    editable: &[LinkedProfileSection],
) -> Result<String, String> {
    linked_managed_profile_edit_copy_kind(source, selected, editable, false)
}

/// Generate a managed editing layer from an already prepared independent graph.
/// The caller must bind the graph and upstream cache seed before publication.
#[doc(hidden)]
pub fn linked_managed_profile_graph_copy(
    source: &str,
    selected: &[LinkedProfileSection],
    editable: &[LinkedProfileSection],
) -> Result<String, String> {
    linked_managed_profile_edit_copy_kind(source, selected, editable, true)
}

fn linked_managed_profile_edit_copy_kind(
    source: &str,
    selected: &[LinkedProfileSection],
    editable: &[LinkedProfileSection],
    allow_detached: bool,
) -> Result<String, String> {
    let plan = linked_profile_edit_plan(source, editable)?;
    if selected
        .iter()
        .any(|section| plan.editable_sections.contains(section))
    {
        return Err("The section being edited must not remain synchronized".into());
    }
    let parsed = parse_str(source, &options())
        .map_err(|_| "Cannot inspect sections for a linked configuration")?;
    let managed = ManagedConfig::from_profile(&parsed)
        .ok()
        .flatten()
        .ok_or("Linked editing requires a valid managed original configuration")?;
    crate::profile::resolve_remote_include_url(None, &managed.url)
        .map_err(|_| "Managed upstream cannot be represented as a section reference")?;
    linked_profile_copy_source_with_detached(source, &managed.url, selected, allow_detached)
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

/// Replace one synchronized section with its complete bound materialization.
/// This source-only step performs no I/O and must not be published until the
/// caller verifies dependency identities, resource paths and runtime semantics.
/// The fragment must include local declarations and annotations, not just the
/// inherited declarations. Other physical sections remain byte-for-byte intact.
pub fn unlink_materialized_profile_section(
    source: &str,
    target: &LinkedProfileSection,
    fragment: &str,
) -> Result<String, String> {
    const LIMIT: usize = 8 * 1024 * 1024;
    if source.len().saturating_add(fragment.len()) > LIMIT {
        return Err("Unlinked configuration exceeds the size limit".into());
    }
    let parsed =
        parse_str(source, &options()).map_err(|_| "Cannot inspect the linked configuration")?;
    if parsed.meta.iter().any(|meta| meta.key == "MANAGED-CONFIG") {
        return Err("Convert the managed configuration before unlinking a section".into());
    }
    let materialized =
        parse_str(fragment, &options()).map_err(|_| "Cannot inspect the materialized section")?;
    let matches =
        |block: &crate::profile::Section| block.name == target.name && block.arg == target.arg;
    if !materialized.meta.is_empty()
        || materialized.sections.is_empty()
        || materialized.sections.iter().any(|block| {
            !matches(block)
                || block
                    .entries
                    .iter()
                    .any(|entry| matches!(entry, Entry::Include { .. }))
        })
    {
        return Err("Materialization must contain only the complete unlinked section".into());
    }
    if !parsed
        .sections
        .iter()
        .filter(|block| matches(block))
        .any(|block| {
            block
                .entries
                .iter()
                .any(|entry| matches!(entry, Entry::Include { .. }))
        })
    {
        return Err("The selected section is no longer synchronized".into());
    }
    let lines: Vec<_> = source.split_inclusive('\n').collect();
    let ending = if source.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let mut result = String::new();
    let mut cursor = 0;
    let mut inserted = false;
    for (index, block) in parsed.sections.iter().enumerate() {
        let start = block.line - 1;
        let end = parsed
            .sections
            .get(index + 1)
            .map_or(lines.len(), |next| next.line - 1);
        result.extend(lines[cursor..start].iter().copied());
        if matches(block) {
            if !inserted {
                result.push_str(fragment);
                if !result.ends_with('\n') && end < lines.len() {
                    result.push_str(ending);
                }
                inserted = true;
            }
        } else {
            result.extend(lines[start..end].iter().copied());
        }
        cursor = end;
    }
    result.extend(lines[cursor..].iter().copied());
    parse_str(&result, &options())
        .map_err(|_| "Unlinked configuration could not be serialized safely")?;
    Ok(result)
}

/// Retain selected sections as references and copy other sections independently.
/// The caller must bind the original file and keep the copy in the same folder
/// so copied relative resource paths retain their meaning. Detached references
/// are allowed only in sections that remain synchronized with the original.
pub fn linked_profile_copy(
    source: &str,
    reference: &str,
    selected: &[LinkedProfileSection],
) -> Result<String, String> {
    linked_profile_copy_kind(source, reference, selected, false)
}

/// Retain prepared detached copies in independent sections. The runtime caller
/// must bind and validate the complete source graph before publishing it.
#[doc(hidden)]
pub fn linked_profile_graph_copy(
    source: &str,
    reference: &str,
    selected: &[LinkedProfileSection],
) -> Result<String, String> {
    linked_profile_copy_kind(source, reference, selected, true)
}

fn linked_profile_copy_kind(
    source: &str,
    reference: &str,
    selected: &[LinkedProfileSection],
    allow_detached: bool,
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
    linked_profile_copy_source_with_detached(source, reference, selected, allow_detached)
}

fn linked_profile_copy_source_with_detached(
    source: &str,
    reference: &str,
    selected: &[LinkedProfileSection],
    allow_detached: bool,
) -> Result<String, String> {
    let probe = parse_str(&format!("[Rule]\n#!include {reference}\n"), &options()).map_err(
        |_| "Original configuration reference cannot be represented as a section reference",
    )?;
    if !matches!(probe.sections[0].entries.as_slice(), [Entry::Include { paths, .. }] if paths == &[reference])
    {
        return Err(
            "Original configuration reference cannot be represented as a section reference".into(),
        );
    }
    let local =
        local_profile_copy(source).map_err(|_| "Cannot prepare a local linked configuration")?;
    let parsed = parse_str(&local, &options())
        .map_err(|_| "Cannot inspect sections for a linked configuration")?;
    let available: BTreeSet<_> = linked_profile_sections(&local)?.into_iter().collect();
    let selected_set: BTreeSet<_> = selected.iter().cloned().collect();
    if selected_set.len() != selected.len() || !selected_set.is_subset(&available) {
        return Err("Linked section selection changed; reopen the configuration action".into());
    }
    if !allow_detached
        && parsed
            .sections
            .iter()
            .filter(|section| {
                !selected_set.contains(&LinkedProfileSection {
                    name: section.name.clone(),
                    arg: section.arg.clone(),
                })
            })
            .flat_map(|section| &section.entries)
            .any(|entry| matches!(entry, Entry::Include { .. }))
    {
        return Err("Original configuration already uses detached section references".into());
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
                if raw.trim().is_empty() || crate::profile::is_full_line_comment(raw.trim()) {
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
    use crate::profile::{RemoteIncludeDocument, parse_file, parse_file_with_remote_includes};

    fn section(name: &str, arg: Option<&str>) -> LinkedProfileSection {
        LinkedProfileSection {
            name: name.into(),
            arg: arg.map(str::to_string),
        }
    }

    #[test]
    fn graph_copy_retains_independent_includes_and_links_selected_sections() {
        let source = "# keep\r\n[Proxy]\r\nOne = direct\r\n[Rule]\r\n#!include Independent.dconf //!REQUIREMENT CORE_VERSION<0\r\n";
        let selected = [section("Proxy", None)];
        assert!(linked_profile_copy(source, "Original.conf", &selected).is_err());
        let copy = linked_profile_graph_copy(source, "Original.conf", &selected).unwrap();
        assert_eq!(
            copy,
            "# keep\r\n[Proxy]\r\n#!include Original.conf\r\n[Rule]\r\n#!include Independent.dconf //!REQUIREMENT CORE_VERSION<0\r\n"
        );
        assert!(
            linked_profile_graph_copy(source, "Original.conf", &[section("Host", None)]).is_err()
        );
        assert!(linked_profile_graph_copy(source, "../Original.conf", &selected).is_err());
        assert!(
            linked_profile_graph_copy(
                source,
                "Original.conf",
                &[selected[0].clone(), selected[0].clone()]
            )
            .is_err()
        );
    }

    #[test]
    fn unlink_preserves_other_sections_and_complete_materialized_order() {
        let source = "# profile\r\n[General]\r\nloglevel = info\r\n[Rule]\r\n#!include Original.conf\r\n[Proxy]\r\nOne = direct\r\n[Rule]\r\nFINAL,One\r\n[Host]\r\nmock.example.test = 127.0.0.1";
        let fragment = "[Rule]\r\n# inherited annotation\r\nDOMAIN,mock.example.test,One #!MACOS-ONLY\r\n[Rule]\r\nFINAL,One";
        let result =
            unlink_materialized_profile_section(source, &section("Rule", None), fragment).unwrap();
        assert_eq!(
            result,
            format!(
                "# profile\r\n[General]\r\nloglevel = info\r\n{fragment}\r\n[Proxy]\r\nOne = direct\r\n[Host]\r\nmock.example.test = 127.0.0.1"
            )
        );
        assert!(!result.contains("#!include"));
    }

    #[test]
    fn unlink_named_section_keeps_other_named_sources_synchronized() {
        let source = "[WireGuard first]\n#!include Original.conf\n[WireGuard second]\n#!include Original.conf\n";
        let fragment = "[WireGuard first]\n# empty bound section\n";
        assert_eq!(
            unlink_materialized_profile_section(
                source,
                &section("WireGuard", Some("first")),
                fragment
            )
            .unwrap(),
            format!("{fragment}[WireGuard second]\n#!include Original.conf\n")
        );
    }

    #[test]
    fn unlink_rejects_incomplete_or_foreign_materialization_without_values_in_errors() {
        let source = "[Rule]\n#!include Original.conf\n";
        for fragment in [
            "",
            "[Proxy]\nmock-secret = direct\n",
            "[Rule]\n#!include https://config.example.test/mock-secret\n",
            "[Rule]\n#!include Original.conf #!MACOS-ONLY\n",
            "#!MANAGED-CONFIG https://config.example.test/mock-secret\n[Rule]\nFINAL,DIRECT\n",
            "[Rule]\nFINAL,DIRECT\n[General]\nloglevel = info\n",
        ] {
            let error =
                unlink_materialized_profile_section(source, &section("Rule", None), fragment)
                    .unwrap_err();
            assert!(!error.contains("mock-secret"));
        }
        for source in [
            "[Rule]\nFINAL,DIRECT\n",
            "[Proxy]\n#!include Original.conf\n",
            "#!MANAGED-CONFIG https://config.example.test/mock-secret\n[Rule]\n#!include Original.conf\n",
        ] {
            assert!(
                unlink_materialized_profile_section(
                    source,
                    &section("Rule", None),
                    "[Rule]\nFINAL,DIRECT\n"
                )
                .is_err()
            );
        }
    }

    #[test]
    fn managed_graph_layer_preserves_independent_conditions_and_upstream_selection() {
        let url = "https://profiles.example.test/managed";
        let source = format!(
            "#!MANAGED-CONFIG {url}\r\n#!REQUIREMENT mock-condition\r\n[General]\r\n#!include General.dconf #!IOS-ONLY\r\n[Proxy]\r\nOne = direct\r\n[Rule]\r\nFINAL,One\r\n"
        );
        let selected = [section("Proxy", None)];
        let editable = [section("General", None)];
        assert!(linked_managed_profile_edit_copy(&source, &selected, &editable).is_err());
        let copy = linked_managed_profile_graph_copy(&source, &selected, &editable).unwrap();
        assert!(copy.contains("#!REQUIREMENT mock-condition\r\n"));
        assert!(copy.contains("#!include General.dconf #!IOS-ONLY\r\n"));
        assert!(copy.contains(&format!("[Proxy]\r\n#!include {url}\r\n")));
        assert!(!copy.contains("MANAGED-CONFIG"));
        let root =
            std::env::temp_dir().join(format!("spike-managed-graph-{:x}", rand::random::<u64>()));
        std::fs::create_dir(&root).unwrap();
        let path = root.join("Linked.conf");
        std::fs::write(&path, &copy).unwrap();
        let child = "[General]\r\nloglevel = info #!TVOS-ONLY\r\n";
        std::fs::write(root.join("General.dconf"), child).unwrap();
        for kind in ["direct", "reject"] {
            let profile = parse_file_with_remote_includes(
                &path,
                &ParseOptions::default(),
                std::collections::HashMap::from([(
                    url.into(),
                    RemoteIncludeDocument {
                        source: "upstream.conf".into(),
                        text: format!("[General]\nloglevel = error\n[Proxy]\nOne = {kind}\n"),
                    },
                )]),
            )
            .unwrap();
            assert!(matches!(
                &profile.sections_named("General").next().unwrap().entries[0],
                Entry::KeyValue { value, .. } if value == "info"
            ));
            assert!(matches!(
                &profile.sections_named("Proxy").next().unwrap().entries[0],
                Entry::Named { name, body, .. } if name == "One" && body == kind
            ));
            assert_eq!(profile.include_requirements.len(), 1);
            assert_eq!(std::fs::read_to_string(&path).unwrap(), copy);
            assert_eq!(
                std::fs::read_to_string(root.join("General.dconf")).unwrap(),
                child
            );
        }
        assert!(linked_managed_profile_graph_copy(&source, &editable, &editable).is_err());
        assert!(
            linked_managed_profile_graph_copy(&source, &[section("Missing", None)], &editable)
                .is_err()
        );
        assert!(linked_managed_profile_graph_copy(&source, &selected, &[]).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn managed_upstream_layer_preserves_local_content_across_upstream_changes() {
        let url = "https://config.example.test/profile?token=mock-secret";
        let source = format!(
            "#!MANAGED-CONFIG {url}\r\n[General]\r\nloglevel = debug # local\r\n[Proxy]\r\nOne = direct #!MACOS-ONLY\r\n[Rule]\r\nFINAL,One\r\n"
        );
        let copy = linked_managed_profile_edit_copy(
            &source,
            &[section("Rule", None)],
            &[section("General", None)],
        )
        .unwrap();
        assert!(copy.contains(&format!("[Rule]\r\n#!include {url}\r\n")));
        assert!(copy.contains("loglevel = debug # local\r\n"));
        assert!(copy.contains("One = direct #!MACOS-ONLY\r\n"));
        assert!(!copy.contains("MANAGED-CONFIG"));
        let root =
            std::env::temp_dir().join(format!("spike-upstream-layer-{:x}", rand::random::<u64>()));
        std::fs::create_dir(&root).unwrap();
        let path = root.join("Linked.conf");
        std::fs::write(&path, &copy).unwrap();
        for policy in ["DIRECT", "REJECT"] {
            let profile = parse_file_with_remote_includes(
                &path, &ParseOptions::default(),
                std::collections::HashMap::from([(url.into(), RemoteIncludeDocument {
                    source: "upstream.conf".into(),
                    text: format!("[General]\nloglevel = error\n[Proxy]\nDifferent = reject\n[Rule]\nFINAL,{policy}\n"),
                })]),
            ).unwrap();
            let local = profile.sections_named("General").next().unwrap();
            assert!(matches!(&local.entries[0], Entry::KeyValue { value, .. } if value == "debug"));
            let rules = profile.sections_named("Rule").next().unwrap();
            assert!(
                matches!(&rules.entries[0], Entry::List { value, .. } if value == &format!("FINAL,{policy}"))
            );
            assert_eq!(std::fs::read_to_string(&path).unwrap(), copy);
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn managed_upstream_layer_rejects_unsafe_references_and_selected_edit_targets() {
        let target = [section("Proxy", None)];
        for url in [
            "https://[invalid?token=mock-secret",
            "https://config.example.test/a,https://other.example.test/b",
            "file:///tmp/source",
            "http://config.example.test/profile",
        ] {
            let source =
                format!("#!MANAGED-CONFIG {url}\n[Proxy]\nOne = direct\n[Rule]\nFINAL,One\n");
            let error =
                linked_managed_profile_edit_copy(&source, &[section("Rule", None)], &target)
                    .unwrap_err();
            assert!(!error.contains(url));
            assert!(!error.contains("mock-secret"));
        }
        let source = "#!MANAGED-CONFIG https://config.example.test/profile\n[Proxy]\nOne = direct\n[Rule]\nFINAL,One\n";
        assert!(linked_managed_profile_edit_copy(source, &target, &target).is_err());
        assert!(
            linked_managed_profile_edit_copy(source, &[section("Host", None)], &target).is_err()
        );
        assert!(
            linked_managed_profile_edit_copy(
                source,
                &[section("Rule", None), section("Rule", None)],
                &target
            )
            .is_err()
        );
        assert!(linked_managed_profile_edit_copy("[Proxy]\nOne = direct\n", &[], &target).is_err());
        let copy = linked_managed_profile_edit_copy(source, &[], &target).unwrap();
        assert!(!copy.contains("#!include"));
        assert_eq!(copy, local_profile_copy(source).unwrap());
    }

    #[test]
    fn managed_edit_plan_defaults_and_guard_keep_target_independent() {
        let source = "#!MANAGED-CONFIG https://config.example.test/profile\r\n[General]\r\nloglevel = info\r\n[Proxy]\r\nOne = direct\r\n[Proxy Group]\r\nGroup = select,One\r\n[Rule]\r\nFINAL,Group\r\n";
        let target = [section("Proxy", None)];
        let plan = linked_profile_edit_plan(source, &target).unwrap();
        assert_eq!(
            plan.synchronized_sections,
            vec![section("Proxy Group", None), section("Rule", None)]
        );
        assert!(linked_profile_edit_copy(source, "Original.conf", &target, &target).is_err());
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
        let detached =
            "#!MANAGED-CONFIG https://config.example.test/profile\n[Rule]\n#!include Child.conf\n";
        assert!(linked_profile_edit_plan(detached, &target).is_ok());
        assert!(linked_managed_profile_edit_copy(detached, &[], &target).is_err());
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
    fn selected_detached_sections_reference_the_original_without_flattening() {
        let source = "[General]\r\nloglevel = info\r\n[Proxy]\r\n#!include Child.conf #!MACOS-ONLY\r\n# keep\r\n[WireGuard First]\r\n#!include Tunnel.dconf\r\n";
        let selected = [section("Proxy", None), section("WireGuard", Some("First"))];
        let copy = linked_profile_copy(source, "Original.conf", &selected).unwrap();
        assert!(copy.contains("[Proxy]\r\n#!include Original.conf\r\n# keep\r\n"));
        assert!(copy.contains("[WireGuard First]\r\n#!include Original.conf\r\n"));
        assert!(copy.contains("loglevel = info\r\n"));
        assert!(!copy.contains("Child.conf"));
        assert!(!copy.contains("Tunnel.dconf"));
        assert!(linked_profile_copy(source, "Original.conf", &selected[..1]).is_err());
        assert!(linked_profile_copy(source, "Original.conf", &[]).is_err());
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
        let parsed = parse_file(&copy, &ParseOptions::default()).unwrap();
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
        let parsed = parse_file(&copy, &ParseOptions::default()).unwrap();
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
