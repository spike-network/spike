//! MITM form schema. Runtime validation remains responsible for CA material and
//! host/client matching; editing a source does not activate or expand it.

use serde::Serialize;

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MitmEditorValueKind {
    Bool,
    String,
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct MitmEditorKeySpec {
    pub key: &'static str,
    pub kind: MitmEditorValueKind,
    pub sensitive: bool,
}

pub const MITM_EDITOR_KEYS: &[MitmEditorKeySpec] = &[
    MitmEditorKeySpec {
        key: "enabled",
        kind: MitmEditorValueKind::Bool,
        sensitive: false,
    },
    MitmEditorKeySpec {
        key: "hostname",
        kind: MitmEditorValueKind::String,
        sensitive: false,
    },
    MitmEditorKeySpec {
        key: "hostname-disabled",
        kind: MitmEditorValueKind::String,
        sensitive: false,
    },
    MitmEditorKeySpec {
        key: "client-source-address",
        kind: MitmEditorValueKind::String,
        sensitive: false,
    },
    MitmEditorKeySpec {
        key: "skip-server-cert-verify",
        kind: MitmEditorValueKind::Bool,
        sensitive: false,
    },
    MitmEditorKeySpec {
        key: "h2",
        kind: MitmEditorValueKind::Bool,
        sensitive: false,
    },
    MitmEditorKeySpec {
        key: "auto-quic-block",
        kind: MitmEditorValueKind::Bool,
        sensitive: false,
    },
    MitmEditorKeySpec {
        key: "ca-p12",
        kind: MitmEditorValueKind::String,
        sensitive: true,
    },
    MitmEditorKeySpec {
        key: "ca-passphrase",
        kind: MitmEditorValueKind::String,
        sensitive: true,
    },
    MitmEditorKeySpec {
        key: "ca-keystore-name",
        kind: MitmEditorValueKind::String,
        sensitive: false,
    },
    MitmEditorKeySpec {
        key: "server-certificates",
        kind: MitmEditorValueKind::String,
        sensitive: false,
    },
];

pub(super) fn check_mitm_editor_value(key: &str, value: &str) -> Result<(), String> {
    let spec = MITM_EDITOR_KEYS
        .iter()
        .find(|spec| spec.key.eq_ignore_ascii_case(key))
        .ok_or_else(|| format!("unknown MITM key `{key}`"))?;
    if matches!(spec.kind, MitmEditorValueKind::Bool)
        && !matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "true" | "false" | "yes" | "no" | "on" | "off" | "1" | "0"
        )
    {
        // Never include the supplied value: callers can paste CA secrets into
        // the wrong field, and validation errors may become diagnostics.
        return Err(format!(
            "MITM key `{}` expects boolean (true/false)",
            spec.key
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::profile::{
        ProfileEntryValueChange, ProfileValueChange, mitm_profile_entries,
        update_mitm_profile_entry_values, update_mitm_profile_values,
    };

    fn change(key: &str, old: &str, value: Option<&str>) -> ProfileValueChange {
        ProfileValueChange {
            key: key.into(),
            expected_value: old.into(),
            value: value.map(str::to_string),
        }
    }

    #[test]
    fn flat_edits_preserve_other_sections_comments_and_crlf() {
        let source = "# keep\r\n[General]\r\nipv6 = false\r\n[MITM]\r\n  H2\t= false  // keep\r\nca-passphrase = mock-secret # retained\r\n[Rule]\r\nFINAL,DIRECT";
        let result = update_mitm_profile_values(
            source,
            &[
                change("h2", "false", Some("true")),
                change("ca-passphrase", "mock-secret", None),
                change("hostname", "", Some("*.example.test")),
            ],
        )
        .unwrap();
        assert_eq!(
            result,
            "# keep\r\n[General]\r\nipv6 = false\r\n[MITM]\r\n  H2\t= true  // keep\r\n# retained\r\nhostname = *.example.test\r\n[Rule]\r\nFINAL,DIRECT"
        );
    }

    #[test]
    fn conditional_and_repeated_fields_require_declaration_edits() {
        let source = "[MITM]\r\nh2 = false #!MACOS-ONLY\r\nh2 = true #!IOS-ONLY\r\n[MITM]\r\nhostname = *.example.test //!REQUIREMENT VERSION >= 5\r\n";
        assert!(
            update_mitm_profile_values(source, &[change("h2", "false", Some("true"))]).is_err()
        );
        let entries = mitm_profile_entries(source).unwrap();
        let result = update_mitm_profile_entry_values(
            source,
            &[
                ProfileEntryValueChange {
                    line: entries[0].line,
                    expected_raw_line: entries[0].raw_line.clone(),
                    value: "true".into(),
                },
                ProfileEntryValueChange {
                    line: entries[2].line,
                    expected_raw_line: entries[2].raw_line.clone(),
                    value: "api.example.test".into(),
                },
            ],
        )
        .unwrap();
        assert_eq!(
            result,
            source
                .replacen("h2 = false", "h2 = true", 1)
                .replace("*.example.test", "api.example.test")
        );
    }

    #[test]
    fn rejects_stale_edits_unknown_keys_and_syntax_injection() {
        let source = "[MITM]\nh2 = false\n";
        for edit in [
            change("h2", "true", Some("true")),
            change("unknown", "", Some("mock-secret")),
            change("hostname", "", Some("example.test\n[Rule]\nFINAL,DIRECT")),
            change("hostname", "", Some("example.test # hidden")),
            change("hostname", "", Some("example.test #!MACOS-ONLY")),
        ] {
            assert!(update_mitm_profile_values(source, &[edit]).is_err());
        }
        let error =
            update_mitm_profile_values(source, &[change("h2", "false", Some("mock-secret"))])
                .unwrap_err();
        assert!(!error.contains("mock-secret"));
        assert!(
            update_mitm_profile_entry_values(
                source,
                &[ProfileEntryValueChange {
                    line: 2,
                    expected_raw_line: "h2 = true\n".into(),
                    value: "true".into()
                }]
            )
            .is_err()
        );
    }

    #[test]
    fn adds_missing_section_and_keeps_opaque_ca_data() {
        let source = "[Rule]\nFINAL,DIRECT";
        let updated = update_mitm_profile_values(
            source,
            &[
                change("ca-p12", "", Some("bW9jay1jZXJ0")),
                change("ca-passphrase", "", Some("mock-secret")),
                change("ca-keystore-name", "", Some("mock-ca")),
            ],
        )
        .unwrap();
        let entries = mitm_profile_entries(&updated).unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].value, "bW9jay1jZXJ0");
        assert_eq!(entries[1].value, "mock-secret");
        assert!(updated.starts_with(source));
    }
}
