//! Source-only editing of one named WireGuard section. Runtime validation is
//! performed by the runtime editor before publishing a complete configuration.

use super::{Entry, ParseOptions, parse_str};
use serde::Serialize;

#[derive(Clone, Copy, Serialize)]
pub struct WireGuardEditorKeySpec {
    pub key: &'static str,
    pub kind: &'static str,
    pub sensitive: bool,
    pub default_value: &'static str,
}

pub const WIREGUARD_EDITOR_KEYS: &[WireGuardEditorKeySpec] = &[
    WireGuardEditorKeySpec {
        key: "private-key",
        kind: "string",
        sensitive: true,
        default_value: "",
    },
    WireGuardEditorKeySpec {
        key: "self-ip",
        kind: "string",
        sensitive: false,
        default_value: "",
    },
    WireGuardEditorKeySpec {
        key: "self-ip-v6",
        kind: "string",
        sensitive: false,
        default_value: "",
    },
    WireGuardEditorKeySpec {
        key: "dns-server",
        kind: "string",
        sensitive: false,
        default_value: "",
    },
    WireGuardEditorKeySpec {
        key: "prefer-ipv6",
        kind: "bool",
        sensitive: false,
        default_value: "false",
    },
    WireGuardEditorKeySpec {
        key: "mtu",
        kind: "integer",
        sensitive: false,
        default_value: "1280",
    },
    WireGuardEditorKeySpec {
        key: "peer",
        kind: "peers",
        sensitive: true,
        default_value: "",
    },
];

/// Copy physical declarations into a standalone draft, changing only their
/// header identities. Detached content must be materialized by the caller from
/// a bound complete namespace before it can become an independent tunnel.
pub fn copy_wireguard_profile_fragment(
    source: &str,
    original_name: &str,
    new_name: &str,
) -> Result<String, String> {
    const LIMIT: usize = 8 * 1024 * 1024;
    if source.len() > LIMIT || original_name.len() > LIMIT || new_name.len() > LIMIT {
        return Err("WireGuard copy source exceeds the size limit".into());
    }
    check_named_editor_target("", "WireGuard", original_name, true)?;
    check_named_editor_target("", "WireGuard", new_name, true)?;
    if original_name.eq_ignore_ascii_case(new_name) {
        return Err("WireGuard copy requires an independent section name".into());
    }
    let options = ParseOptions {
        expand_includes: false,
        ..Default::default()
    };
    let parsed =
        parse_str(source, &options).map_err(|_| "Cannot inspect the WireGuard copy source")?;
    if parsed.sections_named("WireGuard").any(|section| {
        section
            .arg
            .as_ref()
            .is_some_and(|name| name.eq_ignore_ascii_case(new_name))
    }) {
        return Err("WireGuard copy section name is already in use".into());
    }
    let lines: Vec<_> = source.split_inclusive('\n').collect();
    let mut result = String::new();
    for (index, section) in parsed.sections.iter().enumerate() {
        if section.name != "WireGuard" || section.arg.as_deref() != Some(original_name) {
            continue;
        }
        if section
            .entries
            .iter()
            .any(|entry| matches!(entry, Entry::Include { .. }))
        {
            return Err("WireGuard copy requires materialized detached content".into());
        }
        let start = section.line - 1;
        let end = parsed
            .sections
            .get(index + 1)
            .map_or(lines.len(), |next| next.line - 1);
        let header = lines.get(start).ok_or("WireGuard copy header is missing")?;
        let header_start = header.find('[').ok_or("WireGuard copy header is missing")?;
        let header_end = header[header_start..]
            .find(']')
            .ok_or("WireGuard copy header is missing")?
            + header_start;
        let mut copied_header = header.to_string();
        copied_header.replace_range(
            header_start + 1..header_end,
            &format!("WireGuard {new_name}"),
        );
        let probe = parse_str(&copied_header, &options)
            .map_err(|_| "Cannot preserve the WireGuard copy header")?;
        if probe.sections.len() != 1
            || probe.sections[0].name != "WireGuard"
            || probe.sections[0].arg.as_deref() != Some(new_name)
            || !probe.sections[0].entries.is_empty()
        {
            return Err("Cannot preserve the WireGuard copy header".into());
        }
        if !result.is_empty() && !result.ends_with('\n') {
            result.push('\n');
        }
        let body_bytes: usize = lines[start + 1..end].iter().map(|line| line.len()).sum();
        if result
            .len()
            .saturating_add(copied_header.len())
            .saturating_add(body_bytes)
            > LIMIT
        {
            return Err("WireGuard copy draft exceeds the size limit".into());
        }
        result.push_str(&copied_header);
        result.extend(lines[start + 1..end].iter().copied());
    }
    if result.is_empty() {
        return Err("WireGuard copy section is missing".into());
    }
    Ok(result)
}

pub(super) fn check_wireguard_editor_target(source: &str, name: &str) -> Result<(), String> {
    check_named_editor_target(source, "WireGuard", name, false)
}

pub(super) fn check_named_editor_target(
    source: &str,
    section: &str,
    name: &str,
    allow_includes: bool,
) -> Result<(), String> {
    let options = ParseOptions {
        expand_includes: false,
        ..Default::default()
    };
    let header = parse_str(&format!("[{section} {name}]\n"), &options)
        .map_err(|_| format!("invalid {section} section name"))?;
    if name.is_empty()
        || name.contains(['\r', '\n', '\0', '[', ']'])
        || header.sections.len() != 1
        || header.sections[0].name != section
        || header.sections[0].arg.as_deref() != Some(name)
        || !header.sections[0].entries.is_empty()
    {
        return Err(format!("invalid {section} section name"));
    }
    let profile =
        parse_str(source, &options).map_err(|_| format!("invalid {section} source syntax"))?;
    let sections: Vec<_> = profile
        .sections_named(section)
        .filter(|section| section.arg.as_deref() == Some(name))
        .collect();
    if sections.len() > 1 {
        return Err(format!(
            "{section} section has repeated headers; edit the configuration text"
        ));
    }
    if !allow_includes
        && sections.iter().any(|section| {
            section
                .entries
                .iter()
                .any(|entry| matches!(entry, Entry::Include { .. }))
        })
    {
        return Err(format!(
            "{section} section has detached content; edit its source file"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::*;

    #[test]
    fn independent_copy_preserves_all_declarations_and_raw_body() {
        let source = "# original profile\r\n[WireGuard Original] # header note\r\nprivate-key = mock-secret\r\n  MTU\t= 1280 # keep\r\nmtu = 1300 #!REQUIREMENT mock-condition\r\npeer = (public-key=mock-key, endpoint=peer.example.test:51820, custom=)\r\npeer = (public-key=mock-other, preshared-key=mock-secret) #!MACOS-ONLY\r\nunknown = \r\n# trailing comment\r\n[Rule]\r\nFINAL,DIRECT";
        let copied = copy_wireguard_profile_fragment(source, "Original", "Independent").unwrap();
        let body = source
            .split_once("[WireGuard Original]")
            .unwrap()
            .1
            .split_once("[Rule]")
            .unwrap()
            .0;
        assert_eq!(copied, format!("[WireGuard Independent]{body}"));
        let old = wireguard_profile_entries(source, "Original").unwrap();
        let new = wireguard_profile_entries(&copied, "Independent").unwrap();
        assert_eq!(old.len(), new.len());
        for (old, new) in old.iter().zip(&new) {
            assert_eq!(old.key, new.key);
            assert_eq!(old.value, new.value);
            assert_eq!(old.requirement, new.requirement);
            assert_eq!(old.raw_line, new.raw_line);
        }
        assert!(copied.ends_with("# trailing comment\r\n"));
        assert!(!copied.contains("FINAL"));
        assert_eq!(
            wireguard_profile_entries(source, "Original").unwrap().len(),
            old.len()
        );
        let combined = format!("{source}\r\n{copied}");
        let independent_entries = wireguard_profile_entries(&combined, "Independent").unwrap();
        let changed = update_wireguard_profile_entry_values(
            &combined,
            "Independent",
            &[ProfileEntryValueChange {
                line: independent_entries[1].line,
                expected_raw_line: independent_entries[1].raw_line.clone(),
                value: "1420".into(),
            }],
        )
        .unwrap();
        assert!(changed.starts_with(source));
        assert_eq!(
            wireguard_profile_entries(&changed, "Original")
                .unwrap()
                .iter()
                .map(|entry| &entry.raw_line)
                .collect::<Vec<_>>(),
            old.iter().map(|entry| &entry.raw_line).collect::<Vec<_>>()
        );
        assert_eq!(
            wireguard_profile_entries(&changed, "Independent").unwrap()[1].value,
            "1420"
        );
    }

    #[test]
    fn independent_copy_keeps_repeated_blocks_and_missing_final_newline() {
        let source = "[WireGuard Original]\nmtu = 1280\n[Host]\nexample.test = 203.0.113.1\n[WireGuard Other]\nmtu = 1400\n[WireGuard Original]\npeer = (public-key=mock-key)";
        let copied = copy_wireguard_profile_fragment(source, "Original", "Independent").unwrap();
        assert_eq!(
            copied,
            "[WireGuard Independent]\nmtu = 1280\n[WireGuard Independent]\npeer = (public-key=mock-key)"
        );
        let parsed = parse_str(&copied, &ParseOptions::default()).unwrap();
        assert_eq!(parsed.sections.len(), 2);
        assert!(
            parsed
                .sections
                .iter()
                .all(|section| section.arg.as_deref() == Some("Independent"))
        );
    }

    #[test]
    fn independent_copy_rejects_shared_names_injection_and_detached_content() {
        let source = "[WireGuard Original]\nmtu = 1280\n[WireGuard independent]\nmtu = 1300\n";
        for name in [
            "original",
            "Independent",
            "",
            "Bad]\n[Rule",
            " bad",
            "bad\0name",
        ] {
            assert!(copy_wireguard_profile_fragment(source, "Original", name).is_err());
        }
        assert!(copy_wireguard_profile_fragment(source, "Missing", "New").is_err());
        let detached = "[WireGuard Original]\n#!include Missing.dconf\n";
        assert!(
            copy_wireguard_profile_fragment(detached, "Original", "New")
                .unwrap_err()
                .contains("materialized")
        );
        let oversized = " ".repeat(8 * 1024 * 1024 + 1);
        assert!(
            copy_wireguard_profile_fragment(&oversized, "Original", "New")
                .unwrap_err()
                .contains("size limit")
        );
        let repeated = "[WireGuard Original]\nmtu = 1280\n[WireGuard Original]\nmtu = 1300\n";
        let long_name = "a".repeat(4 * 1024 * 1024);
        assert!(
            copy_wireguard_profile_fragment(repeated, "Original", &long_name)
                .unwrap_err()
                .contains("draft exceeds the size limit")
        );
    }

    #[test]
    fn named_edits_preserve_other_sections_peers_and_annotations() {
        let source = "# keep\r\n[WireGuard first]\r\nmtu = 1200\r\n[WireGuard second]\r\n  MTU\t= 1280 # note\r\npeer = (public-key=mock-key) #!MACOS-ONLY\r\npeer = (public-key=mock-other)\r\n[Rule]\r\nFINAL,DIRECT";
        let updated = update_wireguard_profile_values(
            source,
            "second",
            &[ProfileValueChange {
                key: "mtu".into(),
                expected_value: "1280".into(),
                value: Some("1300".into()),
            }],
        )
        .unwrap();
        assert_eq!(updated, source.replacen("1280", "1300", 1));
        let entries = wireguard_profile_entries(source, "second").unwrap();
        assert_eq!(entries.len(), 3);
        let updated = update_wireguard_profile_entry_values(
            source,
            "second",
            &[ProfileEntryValueChange {
                line: entries[1].line,
                expected_raw_line: entries[1].raw_line.clone(),
                value: "(public-key=mock-updated)".into(),
            }],
        )
        .unwrap();
        assert_eq!(updated, source.replacen("mock-key", "mock-updated", 1));
        assert!(
            update_wireguard_profile_values(
                source,
                "second",
                &[ProfileValueChange {
                    key: "peer".into(),
                    expected_value: entries[1].value.clone(),
                    value: Some("(public-key=mock-updated)".into()),
                }]
            )
            .is_err()
        );
    }

    #[test]
    fn inserts_into_exact_named_section_and_can_create_a_new_section() {
        let source = "[WireGuard first]\nmtu = 1200\n[WireGuard second]\nself-ip = 192.0.2.2\n[Rule]\nFINAL,DIRECT";
        let changes = [ProfileValueChange {
            key: "mtu".into(),
            expected_value: "".into(),
            value: Some("1280".into()),
        }];
        let updated = update_wireguard_profile_values(source, "second", &changes).unwrap();
        assert_eq!(updated, source.replace("[Rule]", "mtu = 1280\n[Rule]"));
        let new = update_wireguard_profile_values(source, "third", &changes).unwrap();
        assert_eq!(new, format!("[WireGuard third]\nmtu = 1280\n\n{source}"));
    }

    #[test]
    fn rejects_ambiguous_detached_stale_and_injected_edits() {
        for source in [
            "[WireGuard test]\n[WireGuard test]\n",
            "[WireGuard test]\n#!include file.conf\n",
        ] {
            assert!(wireguard_profile_entries(source, "test").is_err());
        }
        let source = "[WireGuard test]\nmtu = 1280\n";
        for name in ["", "test]\n[Rule", "test # hidden", " test"] {
            assert!(wireguard_profile_entries(source, name).is_err());
        }
        for (expected, value) in [
            ("1200", "1300"),
            ("1280", "1300 # note"),
            ("1280", "1300 #!IOS-ONLY"),
            ("1280", "1300\n[Rule]"),
        ] {
            assert!(
                update_wireguard_profile_values(
                    source,
                    "test",
                    &[ProfileValueChange {
                        key: "mtu".into(),
                        expected_value: expected.into(),
                        value: Some(value.into()),
                    }]
                )
                .is_err()
            );
        }
    }
}
