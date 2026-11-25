//! Physical named-section removal; callers validate the complete namespace before publication.

use crate::profile::{ParseOptions, parse_str};

/// Remove the target's physical blocks without opening includes or changing
/// other sections. This does not delete files, references, or tunnel identities.
pub fn delete_named_profile_section(
    source: &str,
    section: &str,
    name: &str,
) -> Result<String, String> {
    if !matches!(section, "Ruleset" | "WireGuard" | "Tailscale") || name == "*" {
        return Err("unsupported named section deletion".into());
    }
    crate::profile::section_keys::check_named_editor_target("", section, name, true)?;
    let options = ParseOptions {
        expand_includes: false,
        ..Default::default()
    };
    let profile = parse_str(source, &options).map_err(|_| "invalid named section source syntax")?;
    if profile
        .meta
        .iter()
        .any(|meta| meta.key.eq_ignore_ascii_case("MANAGED-CONFIG"))
    {
        return Err("managed profiles are read-only; create a local copy first".into());
    }
    let matches = |block: &crate::profile::Section| {
        block.name == section && block.arg.as_deref() == Some(name)
    };
    if !profile.sections.iter().any(matches) {
        return Err("named section was removed or renamed; reload sources".into());
    }
    if profile.sections_named(section).any(|block| {
        block
            .arg
            .as_deref()
            .is_some_and(|arg| arg != name && arg.eq_ignore_ascii_case(name))
    }) {
        return Err(
            "named section names collide ignoring case; edit the configuration text".into(),
        );
    }
    let lines: Vec<_> = source.split_inclusive('\n').collect();
    let mut result = String::with_capacity(source.len());
    let first = profile
        .sections
        .first()
        .map_or(lines.len(), |block| block.line - 1);
    result.extend(lines[..first].iter().copied());
    for (index, block) in profile.sections.iter().enumerate() {
        if matches(block) {
            continue;
        }
        let end = profile
            .sections
            .get(index + 1)
            .map_or(lines.len(), |next| next.line - 1);
        result.extend(lines[block.line - 1..end].iter().copied());
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deletion_preserves_other_sections_metadata_and_line_endings() {
        for section in ["Ruleset", "WireGuard", "Tailscale"] {
            let prefix = "#!name=Example\r\n# original\r\n";
            let other = format!("[{section} Other]\r\n# keep\r\n");
            let source = format!(
                "{prefix}[{section} Selected]\r\n#!include missing.conf #!IOS-ONLY\r\n# remove\r\n{other}[Rule]\r\nFINAL,DIRECT"
            );
            let result = delete_named_profile_section(&source, section, "Selected").unwrap();
            assert_eq!(result, format!("{prefix}{other}[Rule]\r\nFINAL,DIRECT"));
        }
    }

    #[test]
    fn deletion_removes_repeated_physical_blocks_and_empty_sections() {
        for section in ["Ruleset", "WireGuard", "Tailscale"] {
            let source = format!(
                "[{section} Selected]\n# first\n[General]\nloglevel=info\n[{section} Selected]"
            );
            assert_eq!(
                delete_named_profile_section(&source, section, "Selected").unwrap(),
                "[General]\nloglevel=info\n"
            );
            assert_eq!(
                delete_named_profile_section(
                    &format!("[{section} Selected]\n"),
                    section,
                    "Selected"
                )
                .unwrap(),
                ""
            );
        }
    }

    #[test]
    fn deletion_rejects_managed_missing_ambiguous_and_wildcard_targets() {
        let source = "[Ruleset Selected]\nDOMAIN,selected.example.test\n";
        let managed = format!("#!MANAGED-CONFIG https://config.example.test/profile\n{source}");
        assert!(delete_named_profile_section(&managed, "Ruleset", "Selected").is_err());
        assert!(delete_named_profile_section(source, "Ruleset", "Missing").is_err());
        assert!(
            delete_named_profile_section(
                &format!("{source}[Ruleset selected]\n"),
                "Ruleset",
                "Selected"
            )
            .is_err()
        );
        assert!(
            delete_named_profile_section("[Ruleset *]\n#!include missing.conf\n", "Ruleset", "*")
                .is_err()
        );
        assert!(delete_named_profile_section(source, "Rule", "Selected").is_err());
        assert!(delete_named_profile_section(source, "Ruleset", "Selected]\n[Rule").is_err());
    }
}
