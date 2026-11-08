//! Native MTProto source editing without listeners or remote resource loading.

use crate::profile::{self, Entry, ParseOptions, ProfileEntryValueChange, ProfileValueChange};
use anyhow::{Result, anyhow, ensure};
use serde::Serialize;

#[derive(Clone, Copy, Serialize)]
pub struct MtprotoEditorField {
    pub key: &'static str,
    pub kind: &'static str,
    pub sensitive: bool,
}

pub const MTPROTO_EDITOR_FIELDS: &[MtprotoEditorField] = &[
    MtprotoEditorField {
        key: "interface",
        kind: "string",
        sensitive: false,
    },
    MtprotoEditorField {
        key: "port",
        kind: "string",
        sensitive: false,
    },
    MtprotoEditorField {
        key: "secret",
        kind: "string",
        sensitive: true,
    },
    MtprotoEditorField {
        key: "ipv6",
        kind: "bool",
        sensitive: false,
    },
    MtprotoEditorField {
        key: "dc-config-url",
        kind: "string",
        sensitive: false,
    },
];

fn validate_fields(profile: &profile::Profile) -> Result<()> {
    let sections: Vec<_> = profile.sections_named("MTProto").collect();
    ensure!(
        sections.len() == 1,
        "MTProto editing requires exactly one section"
    );
    for entry in &sections[0].entries {
        let Entry::KeyValue { key, value, .. } = entry else {
            continue;
        };
        let value = value.trim();
        let valid = match key.to_ascii_lowercase().as_str() {
            "port" => value.parse::<u16>().is_ok_and(|port| port > 0),
            "interface" => {
                value == "*"
                    || value.eq_ignore_ascii_case("any")
                    || value.parse::<std::net::IpAddr>().is_ok()
                    || value
                        .strip_prefix('[')
                        .and_then(|value| value.strip_suffix(']'))
                        .is_some_and(|value| value.parse::<std::net::Ipv6Addr>().is_ok())
            }
            "ipv6" => ["true", "false", "1", "0", "yes", "no", "on", "off"]
                .iter()
                .any(|known| known.eq_ignore_ascii_case(value)),
            "dc-config-url" => {
                value.is_empty()
                    || reqwest::Url::parse(value).is_ok_and(|url| {
                        matches!(url.scheme(), "http" | "https") && url.host_str().is_some()
                    })
            }
            "secret" => crate::runtime::inbound::mtproto::parse_secret(value).is_ok(),
            _ => true,
        };
        ensure!(
            valid,
            "Invalid MTProto field; check listener address, port, secret, IPv6 mode and DC configuration URL"
        );
    }
    Ok(())
}

fn validate_complete(profile: &profile::Profile) -> Result<()> {
    validate_fields(profile)?;
    let config =
        crate::runtime::inbound::mtproto::MtprotoConfig::from_profile_with_port(profile, None)
            .map_err(|_| {
                anyhow!("MTProto requires a listener address, valid port and valid secret")
            })?
            .ok_or_else(|| anyhow!("Missing MTProto section"))?;
    config
        .listen_addr()
        .map_err(|_| anyhow!("Invalid MTProto listener address"))?;
    Ok(())
}

pub fn validate_mtproto_editor_file(path: &std::path::Path) -> Result<()> {
    let profile = profile::parse_file(path, &ParseOptions::default())
        .map_err(|_| anyhow!("Invalid MTProto profile sources"))?;
    validate_mtproto_editor_profile(&profile)
}

pub(crate) fn validate_mtproto_editor_profile(profile: &profile::Profile) -> Result<()> {
    validate_complete(profile)
}

pub fn update_mtproto_editor_source(
    source: &str,
    changes: &[ProfileValueChange],
    declarations: &[ProfileEntryValueChange],
    fragment: bool,
) -> Result<String> {
    let entries = profile::mtproto_profile_entries(source)
        .map_err(|_| anyhow!("Invalid MTProto source declarations"))?;
    ensure!(
        !changes
            .iter()
            .any(|change| declarations.iter().any(|declaration| entries
                .iter()
                .any(|entry| entry.line == declaration.line
                    && entry.key.eq_ignore_ascii_case(&change.key)))),
        "MTProto field cannot be edited in both forms at once"
    );
    let updated = profile::update_mtproto_profile_entry_values(source, declarations)
        .map_err(|_| anyhow!("Invalid or stale MTProto declaration edit"))?;
    let updated = profile::update_mtproto_profile_values(&updated, changes)
        .map_err(|_| anyhow!("Invalid or stale MTProto field edit"))?;
    let profile = profile::parse_str(
        &updated,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .map_err(|_| anyhow!("Invalid MTProto source syntax"))?;
    if fragment {
        validate_fields(&profile)?;
    } else {
        validate_complete(&profile)?;
    }
    Ok(updated)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source() -> String {
        format!(
            "[MTProto]\r\ninterface = 127.0.0.1\r\nport = 1083 // listener\r\nsecret = {}\r\nipv6 = false #!MACOS-ONLY\r\nfuture-field = retained\r\n[Host]\r\nlocal.example.test = 127.0.0.1\r\n",
            "01".repeat(16)
        )
    }

    fn change(key: &str, expected: &str, value: &str) -> ProfileValueChange {
        ProfileValueChange {
            key: key.into(),
            expected_value: expected.into(),
            value: Some(value.into()),
        }
    }

    #[test]
    fn edits_keep_comments_conditions_unknown_fields_and_other_sections() {
        let original = source();
        let updated =
            update_mtproto_editor_source(&original, &[change("port", "1083", "2083")], &[], false)
                .unwrap();
        assert_eq!(updated, original.replace("port = 1083", "port = 2083"));
        let entries = profile::mtproto_profile_entries(&updated).unwrap();
        let entry = entries.iter().find(|entry| entry.key == "ipv6").unwrap();
        let updated = update_mtproto_editor_source(
            &updated,
            &[],
            &[ProfileEntryValueChange {
                line: entry.line,
                expected_raw_line: entry.raw_line.clone(),
                value: "true".into(),
            }],
            false,
        )
        .unwrap();
        assert!(updated.contains("ipv6 = true #!MACOS-ONLY\r\n"));
    }

    #[test]
    fn stale_ambiguous_and_overlapping_edits_fail() {
        let original = source();
        assert!(
            update_mtproto_editor_source(&original, &[change("port", "wrong", "2083")], &[], false)
                .is_err()
        );
        let entry = profile::mtproto_profile_entries(&original)
            .unwrap()
            .into_iter()
            .find(|entry| entry.key == "port")
            .unwrap();
        let declaration = ProfileEntryValueChange {
            line: entry.line,
            expected_raw_line: entry.raw_line,
            value: "2083".into(),
        };
        assert!(
            update_mtproto_editor_source(
                &original,
                &[change("port", "1083", "2083")],
                std::slice::from_ref(&declaration),
                false
            )
            .is_err()
        );
        let mut stale = declaration;
        stale.expected_raw_line = "port = 1083".into();
        assert!(update_mtproto_editor_source(&original, &[], &[stale], false).is_err());
        let duplicate = original.replace("port = 1083", "port = 1083\r\nport = 1083");
        assert!(
            update_mtproto_editor_source(&duplicate, &[change("port", "1083", "2083")], &[], false)
                .is_err()
        );
        assert!(
            update_mtproto_editor_source(&(original + "[MTProto]\nport = 2083\n"), &[], &[], false)
                .is_err()
        );
    }

    #[test]
    fn invalid_values_and_errors_do_not_echo_sensitive_input() {
        let original = source();
        for (key, expected, value) in [
            ("port", "1083", "0"),
            ("port", "1083", "65536"),
            ("interface", "127.0.0.1", "invalid-mock-secret"),
            ("interface", "127.0.0.1", "::1"),
            ("secret", &"01".repeat(16), "invalid-mock-secret"),
            ("ipv6", "false", "invalid-mock-secret"),
            ("dc-config-url", "", "file:///invalid-mock-secret"),
            ("secret", &"01".repeat(16), "invalid-mock-secret\n[Host]"),
        ] {
            let error = update_mtproto_editor_source(
                &original,
                &[change(key, expected, value)],
                &[],
                false,
            )
            .unwrap_err()
            .to_string();
            assert!(!error.contains("invalid-mock-secret"));
        }
        for interface in ["*", "any", "[::1]"] {
            update_mtproto_editor_source(
                &original,
                &[change("interface", "127.0.0.1", interface)],
                &[],
                false,
            )
            .unwrap();
        }
    }

    struct Fixture(std::path::PathBuf);
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn fragments_require_validation_against_expanded_local_file() {
        let fixture = Fixture(std::env::temp_dir().join(format!(
            "spike-mtproto-editor-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        )));
        std::fs::create_dir(&fixture.0).unwrap();
        let fragment = "[MTProto]\nport = 1083\n";
        assert!(update_mtproto_editor_source(fragment, &[], &[], false).is_err());
        let updated =
            update_mtproto_editor_source(fragment, &[change("port", "1083", "2083")], &[], true)
                .unwrap();
        let root = fixture.0.join("Example.conf");
        let child = fixture.0.join("Listener.dconf");
        std::fs::write(&child, updated).unwrap();
        std::fs::write(
            &root,
            format!(
                "[MTProto]\ninterface = 127.0.0.1\nsecret = {}\n#!include Listener.dconf\n",
                "01".repeat(16)
            ),
        )
        .unwrap();
        validate_mtproto_editor_file(&root).unwrap();
        let catalog = profile::profile_section_source_catalog(&root, "MTProto", None).unwrap();
        assert_eq!(catalog.sources.len(), 2);
        std::fs::write(&child, "[MTProto]\nport = 0\n").unwrap();
        assert!(validate_mtproto_editor_file(&root).is_err());
        std::fs::write(&root, "[MTProto]\n#!include Missing.dconf\n").unwrap();
        assert!(validate_mtproto_editor_file(&root).is_err());
    }
}
