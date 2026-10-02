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
