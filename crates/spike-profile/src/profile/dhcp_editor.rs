//! Source-only DHCP settings. This editor does not implement a DHCP service.

use super::{ParseOptions, ProfileEntryValueChange, ProfileValueChange};
use serde::Serialize;
use std::path::Path;

pub(super) const DHCP_EDITOR_KEYS: &[&str] = &[
    "max-lease-time",
    "default-lease-time",
    "min-lease-time",
    "one-lease-per-client",
    "ping-check",
];

#[derive(Serialize)]
pub struct DhcpEditorField {
    pub key: &'static str,
    pub kind: &'static str,
    pub sensitive: bool,
}

pub fn dhcp_editor_fields() -> Vec<DhcpEditorField> {
    DHCP_EDITOR_KEYS
        .iter()
        .map(|&key| DhcpEditorField {
            key,
            kind: if matches!(key, "one-lease-per-client" | "ping-check") {
                "bool"
            } else {
                "integer"
            },
            sensitive: false,
        })
        .collect()
}

fn validate_entries(source: &str) -> Result<(), String> {
    let entries =
        super::dhcp_profile_entries(source).map_err(|_| "Invalid DHCP source declarations")?;
    for entry in &entries {
        let key = entry.key.to_ascii_lowercase();
        let valid = match key.as_str() {
            "max-lease-time" | "default-lease-time" | "min-lease-time" => {
                !entry.value.is_empty()
                    && entry.value.bytes().all(|byte| byte.is_ascii_digit())
                    && entry.value.parse::<u64>().is_ok_and(|value| value > 0)
            }
            "one-lease-per-client" | "ping-check" => {
                matches!(entry.value.as_str(), "true" | "false")
            }
            _ => true,
        };
        if !valid {
            return Err(format!("Invalid DHCP {key} field"));
        }
    }
    // Compare only explicit, unambiguous values. Conditions are not evaluated
    // and omitted fields do not acquire inferred defaults.
    let lease = |key: &str| {
        let mut matching = entries
            .iter()
            .filter(|entry| entry.key.eq_ignore_ascii_case(key));
        let entry = matching.next()?;
        if matching.next().is_some() || entry.requirement.is_some() {
            return None;
        }
        entry.value.parse::<u64>().ok()
    };
    let minimum = lease("min-lease-time");
    let default = lease("default-lease-time");
    let maximum = lease("max-lease-time");
    for (lower, upper) in [(minimum, default), (default, maximum), (minimum, maximum)] {
        if lower.zip(upper).is_some_and(|(lower, upper)| lower > upper) {
            return Err("DHCP lease times must satisfy minimum <= default <= maximum".into());
        }
    }
    Ok(())
}

pub fn validate_dhcp_editor_file(path: &Path) -> Result<(), String> {
    let profile = super::parse_file(path, &ParseOptions::default())
        .map_err(|_| "Invalid DHCP profile sources")?;
    validate_dhcp_editor_profile(&profile)
}

pub fn validate_dhcp_editor_profile(profile: &super::Profile) -> Result<(), String> {
    let source = super::profile_section_view_source(profile, "DHCP", None, None)?;
    validate_entries(&source)
}

pub fn update_dhcp_editor_source(
    source: &str,
    changes: &[ProfileValueChange],
    declarations: &[ProfileEntryValueChange],
) -> Result<String, String> {
    let entries =
        super::dhcp_profile_entries(source).map_err(|_| "Invalid DHCP source declarations")?;
    if changes.iter().any(|change| {
        declarations.iter().any(|declaration| {
            entries.iter().any(|entry| {
                entry.line == declaration.line && entry.key.eq_ignore_ascii_case(&change.key)
            })
        })
    }) {
        return Err("DHCP field cannot be edited in both forms at once".into());
    }
    let updated = super::general_editor::update_dhcp_profile_entry_values(source, declarations)
        .map_err(|_| "Invalid or stale DHCP declaration edit")?;
    let updated = super::general_editor::update_dhcp_profile_values(&updated, changes)
        .map_err(|_| "Invalid or stale DHCP field edit")?;
    validate_entries(&updated)?;
    Ok(updated)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{
        SectionKind, classify_section, dhcp_profile_entries, profile_section_source_catalog,
    };

    #[test]
    fn edits_preserve_unknown_fields_conditions_and_physical_bytes() {
        let source = "# keep\r\n[dhcp]\r\nmax-lease-time = 86400 // keep\r\nping-check = true #!MACOS-ONLY\r\nfuture-field = retained\r\n#!include Child.conf\r\n[Rule]\r\nFINAL,DIRECT";
        let changes = [ProfileValueChange {
            key: "max-lease-time".into(),
            expected_value: "86400".into(),
            value: Some("7200".into()),
        }];
        let updated = update_dhcp_editor_source(source, &changes, &[]).unwrap();
        assert_eq!(updated, source.replace("86400", "7200"));
        let entry = dhcp_profile_entries(source)
            .unwrap()
            .into_iter()
            .find(|entry| entry.key == "ping-check")
            .unwrap();
        let declarations = [ProfileEntryValueChange {
            line: entry.line,
            expected_raw_line: entry.raw_line,
            value: "false".into(),
        }];
        assert_eq!(
            update_dhcp_editor_source(source, &[], &declarations).unwrap(),
            source.replace("true #!", "false #!")
        );
        assert!(
            update_dhcp_editor_source(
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
            update_dhcp_editor_source(
                &format!("#!MANAGED-CONFIG https://profiles.example.test/profile.conf\n{source}"),
                &changes,
                &[]
            )
            .is_err()
        );
        assert_eq!(classify_section("DHCP"), SectionKind::Unknown);
    }

    #[test]
    fn fields_are_validated_without_guessing_defaults_or_evaluating_conditions() {
        assert_eq!(dhcp_editor_fields().len(), 5);
        for (key, value) in [
            ("min-lease-time", "0"),
            ("default-lease-time", "600s"),
            ("max-lease-time", "-1"),
            ("ping-check", "yes"),
            ("one-lease-per-client", "invalid-mock-secret"),
        ] {
            let error = update_dhcp_editor_source(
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
        let source = "[DHCP]\nmin-lease-time = 600 #!MACOS-ONLY\nmin-lease-time = 300 #!IOS-ONLY\n";
        assert_eq!(update_dhcp_editor_source(source, &[], &[]).unwrap(), source);
        assert!(
            update_dhcp_editor_source(
                "[DHCP]\nmin-lease-time = 600\nmax-lease-time = 300\n",
                &[],
                &[]
            )
            .is_err()
        );
        assert!(
            update_dhcp_editor_source(
                "[DHCP]\nmin-lease-time = 600 #!MACOS-ONLY\nmax-lease-time = 300 #!IOS-ONLY\n",
                &[],
                &[]
            )
            .is_ok()
        );
    }

    #[test]
    fn expanded_lease_validation_retains_sources_and_rejects_missing_includes() {
        let directory = std::env::temp_dir().join(format!(
            "spike-dhcp-editor-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        let root = directory.join("Example.conf");
        let child = directory.join("DHCP.dconf");
        std::fs::write(
            &root,
            "[DHCP]\nmin-lease-time = 600\n#!include DHCP.dconf\n[Rule]\nFINAL,DIRECT\n",
        )
        .unwrap();
        std::fs::write(
            &child,
            "[DHCP]\nmax-lease-time = 86400\nfuture-field = retained\n",
        )
        .unwrap();
        validate_dhcp_editor_file(&root).unwrap();
        assert_eq!(
            profile_section_source_catalog(&root, "DHCP", None)
                .unwrap()
                .sources
                .len(),
            2
        );
        std::fs::write(&child, "[DHCP]\nmax-lease-time = 300\n").unwrap();
        assert!(validate_dhcp_editor_file(&root).is_err());
        std::fs::remove_file(&child).unwrap();
        assert!(validate_dhcp_editor_file(&root).is_err());
        std::fs::remove_dir_all(directory).unwrap();
    }
}
