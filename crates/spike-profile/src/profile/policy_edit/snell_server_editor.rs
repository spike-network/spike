//! Source-only server settings; no inbound Snell service is started by this editor.

use crate::profile::section_keys::SNELL_SERVER_EDITOR_KEYS;
use crate::profile::{ParseOptions, ProfileEntryValueChange, ProfileValueChange};
use serde::Serialize;
use std::{net::IpAddr, path::Path};

#[derive(Serialize)]
pub struct SnellServerEditorField {
    pub key: &'static str,
    pub kind: &'static str,
    pub sensitive: bool,
    pub default_value: Option<&'static str>,
    pub choices: Option<&'static [&'static str]>,
}

pub fn snell_server_editor_fields() -> Vec<SnellServerEditorField> {
    SNELL_SERVER_EDITOR_KEYS
        .iter()
        .map(|&key| SnellServerEditorField {
            key,
            kind: match key {
                "port" => "integer",
                "version" | "mode" => "enum",
                _ => "string",
            },
            sensitive: key == "psk",
            default_value: match key {
                "version" => Some("1"),
                "mode" => Some("default"),
                _ => None,
            },
            choices: match key {
                "version" => Some(&["1", "6"]),
                "mode" => Some(&["default", "unshaped", "unsafe-raw"]),
                _ => None,
            },
        })
        .collect()
}

fn validate_entries(source: &str, complete: bool) -> Result<(), String> {
    let entries = crate::profile::snell_server_profile_entries(source)
        .map_err(|_| "Invalid Snell Server source declarations")?;
    for entry in &entries {
        let key = entry.key.to_ascii_lowercase();
        let valid = match key.as_str() {
            "interface" => entry.value.parse::<IpAddr>().is_ok(),
            "port" => {
                !entry.value.is_empty()
                    && entry.value.bytes().all(|byte| byte.is_ascii_digit())
                    && entry.value.parse::<u16>().is_ok_and(|port| port > 0)
            }
            "psk" => !entry.value.is_empty(),
            "version" => matches!(entry.value.as_str(), "1" | "6"),
            "mode" => matches!(entry.value.as_str(), "default" | "unshaped" | "unsafe-raw"),
            _ => true,
        };
        if !valid {
            return Err(format!("Invalid Snell Server {key} field"));
        }
    }
    // Only unambiguous unconditional declarations participate in cross-field
    // checks. Omitted version uses the documented v1 default, without writing it.
    let versions: Vec<_> = entries
        .iter()
        .filter(|entry| entry.key.eq_ignore_ascii_case("version"))
        .collect();
    let version = match versions.as_slice() {
        [] if complete => Some("1"),
        [entry] if entry.requirement.is_none() => Some(entry.value.as_str()),
        _ => None,
    };
    if version.is_some_and(|version| version != "6")
        && entries
            .iter()
            .any(|entry| entry.key.eq_ignore_ascii_case("mode") && entry.requirement.is_none())
    {
        return Err("Snell Server transport mode requires version 6".into());
    }
    Ok(())
}

pub fn validate_snell_server_editor_file(path: &Path) -> Result<(), String> {
    let profile = crate::profile::parse_file(path, &ParseOptions::default())
        .map_err(|_| "Invalid Snell Server profile sources")?;
    validate_snell_server_editor_profile(&profile)
}

pub fn validate_snell_server_editor_profile(
    profile: &crate::profile::Profile,
) -> Result<(), String> {
    validate_entries(
        &crate::profile::profile_section_view_source(profile, "Snell Server", None, None)?,
        true,
    )
}

pub fn update_snell_server_editor_source(
    source: &str,
    changes: &[ProfileValueChange],
    declarations: &[ProfileEntryValueChange],
) -> Result<String, String> {
    let entries = crate::profile::snell_server_profile_entries(source)
        .map_err(|_| "Invalid Snell Server source declarations")?;
    if changes.iter().any(|change| {
        declarations.iter().any(|declaration| {
            entries.iter().any(|entry| {
                entry.line == declaration.line && entry.key.eq_ignore_ascii_case(&change.key)
            })
        })
    }) {
        return Err("Snell Server field cannot be edited in both forms at once".into());
    }
    let updated = crate::profile::general_editor::update_snell_server_profile_entry_values(
        source,
        declarations,
    )
    .map_err(|_| "Invalid or stale Snell Server declaration edit")?;
    let updated =
        crate::profile::general_editor::update_snell_server_profile_values(&updated, changes)
            .map_err(|_| "Invalid or stale Snell Server field edit")?;
    validate_entries(&updated, false)?;
    Ok(updated)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{SectionKind, classify_section, snell_server_profile_entries};

    #[test]
    fn source_edits_preserve_conditions_unknown_fields_and_bytes() {
        let source = "# keep\r\n[snell server]\r\nversion = 6\r\nport = 6160 // keep\r\npsk = mock-secret #!MACOS-ONLY\r\nfuture-field = retained\r\n[Rule]\r\nFINAL,DIRECT";
        let changes = [ProfileValueChange {
            key: "port".into(),
            expected_value: "6160".into(),
            value: Some("6161".into()),
        }];
        assert_eq!(
            update_snell_server_editor_source(source, &changes, &[]).unwrap(),
            source.replace("6160", "6161")
        );
        let entry = snell_server_profile_entries(source)
            .unwrap()
            .into_iter()
            .find(|entry| entry.key == "psk")
            .unwrap();
        let declarations = [ProfileEntryValueChange {
            line: entry.line,
            expected_raw_line: entry.raw_line,
            value: "mock-replacement".into(),
        }];
        assert_eq!(
            update_snell_server_editor_source(source, &[], &declarations).unwrap(),
            source.replace("mock-secret", "mock-replacement")
        );
        assert!(
            update_snell_server_editor_source(
                source,
                &[ProfileValueChange {
                    expected_value: "stale".into(),
                    ..changes[0].clone()
                }],
                &[]
            )
            .is_err()
        );
        assert!(
            update_snell_server_editor_source(
                &format!("#!MANAGED-CONFIG https://profiles.example.test/profile.conf\n{source}"),
                &changes,
                &[]
            )
            .is_err()
        );
        assert_eq!(classify_section("Snell Server"), SectionKind::Unknown);
    }

    #[test]
    fn fields_and_transport_modes_follow_documented_versions_without_evaluating_conditions() {
        let schema = snell_server_editor_fields();
        assert_eq!(schema.len(), 5);
        assert!(
            schema
                .iter()
                .find(|field| field.key == "psk")
                .unwrap()
                .sensitive
        );
        assert_eq!(
            schema
                .iter()
                .find(|field| field.key == "version")
                .unwrap()
                .default_value,
            Some("1")
        );
        for (key, value) in [
            ("port", "0"),
            ("port", "65536"),
            ("interface", "invalid-mock-secret"),
            ("version", "5"),
            ("mode", "invalid-mock-secret"),
        ] {
            let error = update_snell_server_editor_source(
                "",
                &[ProfileValueChange {
                    key: key.into(),
                    expected_value: String::new(),
                    value: Some(value.into()),
                }],
                &[],
            )
            .unwrap_err();
            assert!(!error.contains(value));
        }
        assert!(validate_entries("[Snell Server]\nmode = default\n", true).is_err());
        assert!(validate_entries("[Snell Server]\nmode = unshaped\n", false).is_ok());
        assert!(
            validate_entries(
                "[Snell Server]\nversion = 6\nmode = unsafe-raw\ninterface = ::1\n",
                true
            )
            .is_ok()
        );
        assert!(
            validate_entries(
                "[Snell Server]\nversion = 1 #!MACOS-ONLY\nmode = unshaped #!IOS-ONLY\n",
                true
            )
            .is_ok()
        );
        assert_eq!(update_snell_server_editor_source("", &[], &[]).unwrap(), "");
    }

    #[test]
    fn expanded_validation_binds_modes_across_local_sources() {
        let directory =
            std::env::temp_dir().join(format!("spike-server-editor-{}", rand::random::<u64>()));
        std::fs::create_dir(&directory).unwrap();
        let root = directory.join("Example.conf");
        let child = directory.join("Server.dconf");
        let source = "[Snell Server]\nversion = 6\n#!include Server.dconf\n[Rule]\nFINAL,DIRECT\n";
        std::fs::write(&root, source).unwrap();
        std::fs::write(
            &child,
            "[Snell Server]\nmode = unshaped\npsk = mock-secret\n",
        )
        .unwrap();
        validate_snell_server_editor_file(&root).unwrap();
        std::fs::write(&root, source.replace("version = 6", "version = 1")).unwrap();
        assert!(validate_snell_server_editor_file(&root).is_err());
        std::fs::remove_file(&child).unwrap();
        assert!(validate_snell_server_editor_file(&root).is_err());
        std::fs::remove_dir_all(directory).unwrap();
    }
}
