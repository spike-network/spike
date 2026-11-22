//! Physical throughput-test configuration edits without starting a test.

use super::{
    Entry, ParseOptions, Profile, ProfileEntryValueChange, ProfileValueChange, TestingConfig,
};
use serde::Serialize;
use std::path::Path;

pub(super) const TESTING_EDITOR_KEYS: &[&str] = &[
    "download-url",
    "upload-url",
    "download-url-proxy",
    "upload-url-proxy",
    "download-concurrency",
    "upload-concurrency",
    "download-duration-limit",
    "upload-size-limit",
    "upload-duration-limit",
];

#[derive(Serialize)]
pub struct TestingEditorField {
    pub key: &'static str,
    pub kind: &'static str,
    pub sensitive: bool,
    pub default_value: String,
}

pub fn testing_editor_fields() -> Vec<TestingEditorField> {
    let defaults = TestingConfig::default();
    TESTING_EDITOR_KEYS
        .iter()
        .map(|&key| {
            let (kind, default_value) = match key {
                "download-concurrency" => ("integer", defaults.download_concurrency.to_string()),
                "upload-concurrency" => ("integer", defaults.upload_concurrency.to_string()),
                "download-duration-limit" => (
                    "string",
                    format!("{}s", defaults.download_duration_limit.as_secs()),
                ),
                "upload-duration-limit" => (
                    "string",
                    format!("{}s", defaults.upload_duration_limit.as_secs()),
                ),
                "upload-size-limit" => (
                    "string",
                    if defaults.upload_size_limit.is_multiple_of(1_000_000_000) {
                        format!("{}GB", defaults.upload_size_limit / 1_000_000_000)
                    } else {
                        format!("{}B", defaults.upload_size_limit)
                    },
                ),
                _ => ("string", String::new()),
            };
            TestingEditorField {
                key,
                kind,
                sensitive: false,
                default_value,
            }
        })
        .collect()
}

fn parse_source(source: &str) -> Result<Profile, String> {
    super::parse_str(
        source,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .map_err(|_| "Invalid Testing source syntax".into())
}

fn validate_fields(profile: &Profile) -> Result<(), String> {
    let mut candidate = parse_source("[Testing]\n")?;
    for section in profile.sections_named("Testing") {
        for entry in &section.entries {
            let Entry::KeyValue { key, .. } = entry else {
                continue;
            };
            let Some(known) = TESTING_EDITOR_KEYS
                .iter()
                .find(|known| known.eq_ignore_ascii_case(key))
            else {
                continue;
            };
            candidate.sections[0].entries.clear();
            candidate.sections[0].entries.push(entry.clone());
            TestingConfig::from_profile(&candidate)
                .map_err(|_| format!("Invalid Testing {known} field"))?;
        }
    }
    Ok(())
}

fn validate_complete(profile: &Profile) -> Result<(), String> {
    validate_fields(profile)?;
    TestingConfig::from_profile(profile).map_err(|_| {
        "Invalid Testing configuration; check duplicate keys and supported fields".to_owned()
    })?;
    Ok(())
}

pub fn validate_testing_editor_file(path: &Path) -> Result<(), String> {
    let profile = super::parse_file(path, &ParseOptions::default())
        .map_err(|_| "Invalid Testing profile sources".to_owned())?;
    validate_testing_editor_profile(&profile)
}

pub fn validate_testing_editor_profile(profile: &super::Profile) -> Result<(), String> {
    validate_complete(profile)
}

pub fn update_testing_editor_source(
    source: &str,
    changes: &[ProfileValueChange],
    declarations: &[ProfileEntryValueChange],
    fragment: bool,
) -> Result<String, String> {
    let entries = super::testing_profile_entries(source)
        .map_err(|_| "Invalid Testing source declarations".to_owned())?;
    if changes.iter().any(|change| {
        declarations.iter().any(|declaration| {
            entries.iter().any(|entry| {
                entry.line == declaration.line && entry.key.eq_ignore_ascii_case(&change.key)
            })
        })
    }) {
        return Err("Testing field cannot be edited in both forms at once".into());
    }
    let updated = super::update_testing_profile_entry_values(source, declarations)
        .map_err(|_| "Invalid or stale Testing declaration edit".to_owned())?;
    let updated = super::update_testing_profile_values(&updated, changes)
        .map_err(|_| "Invalid or stale Testing field edit".to_owned())?;
    let profile = parse_source(&updated)?;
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
    use crate::profile::{
        profile_section_source_catalog, testing_profile_entries, validate_testing_source_edit,
    };

    fn change(key: &str, expected: &str, value: Option<&str>) -> ProfileValueChange {
        ProfileValueChange {
            key: key.into(),
            expected_value: expected.into(),
            value: value.map(str::to_owned),
        }
    }

    #[test]
    fn physical_edits_keep_conditions_unknown_fields_and_include_lines() {
        let plain = "[Testing]\ndownload-concurrency = 3\n#!include Testing.dconf\n";
        let removed = update_testing_editor_source(
            plain,
            &[change("download-concurrency", "3", None)],
            &[],
            true,
        )
        .unwrap();
        assert_eq!(removed, "[Testing]\n#!include Testing.dconf\n");
        assert!(update_testing_editor_source(&removed, &[], &[], false).is_err());
        validate_testing_source_edit(plain, &removed).unwrap();
        assert!(
            validate_testing_source_edit(
                "[Testing]\n[Rule]\nFINAL,DIRECT\n",
                "[Testing]\n[Rule]\nFINAL,Missing\n"
            )
            .is_err()
        );
        let managed =
            format!("#!MANAGED-CONFIG https://profiles.example.test/profile.conf\n{plain}");
        assert!(
            update_testing_editor_source(
                &managed,
                &[change("download-concurrency", "3", Some("2"))],
                &[],
                true
            )
            .is_err()
        );
        let source = "# keep\r\n[Testing]\r\ndownload-concurrency = 4 // keep\r\nupload-duration-limit = 10s #!MACOS-ONLY\r\n#!include Testing.dconf // source\r\nfuture-field = retained\r\n[Rule]\r\nFINAL,DIRECT";
        let updated = update_testing_editor_source(
            source,
            &[change("download-concurrency", "4", Some("3"))],
            &[],
            true,
        )
        .unwrap();
        assert_eq!(updated, source.replace("= 4", "= 3"));
        let entry = testing_profile_entries(source)
            .unwrap()
            .into_iter()
            .find(|entry| entry.key == "upload-duration-limit")
            .unwrap();
        let updated = update_testing_editor_source(
            source,
            &[],
            &[ProfileEntryValueChange {
                line: entry.line,
                expected_raw_line: entry.raw_line.clone(),
                value: "1500ms".into(),
            }],
            true,
        )
        .unwrap();
        assert_eq!(
            updated,
            source.replace("10s #!MACOS-ONLY", "1500ms #!MACOS-ONLY")
        );
        assert!(update_testing_editor_source(source, &[], &[], false).is_err());
        assert!(
            update_testing_editor_source(
                source,
                &[change("download-concurrency", "stale", Some("3"))],
                &[],
                true
            )
            .is_err()
        );
        assert!(
            update_testing_editor_source(
                source,
                &[change("upload-duration-limit", "10s", Some("2s"))],
                &[],
                true
            )
            .is_err()
        );
        assert!(
            update_testing_editor_source(
                source,
                &[change("upload-duration-limit", "10s", Some("2s"))],
                &[ProfileEntryValueChange {
                    line: entry.line,
                    expected_raw_line: entry.raw_line,
                    value: "2s".into()
                }],
                true
            )
            .is_err()
        );
    }

    #[test]
    fn defaults_and_field_validation_use_throughput_parser_without_echoing_values() {
        let schema = testing_editor_fields();
        assert_eq!(schema.len(), 9);
        let source = "[Testing]\ndownload-url = https://download.example.test/data\n";
        for (key, value) in [
            ("download-concurrency", "0"),
            ("upload-concurrency", "9"),
            ("download-duration-limit", "61s"),
            ("upload-duration-limit", "0ms"),
            ("upload-size-limit", "5GiB"),
            ("upload-size-limit", "0"),
            (
                "upload-url",
                "https://mock-user:invalid-mock-secret@upload.example.test/",
            ),
            ("upload-url-proxy", "file:///invalid-mock-secret"),
            (
                "download-url-proxy",
                "https://download.example.test/data\n[Rule]",
            ),
        ] {
            let error =
                update_testing_editor_source(source, &[change(key, "", Some(value))], &[], false)
                    .unwrap_err();
            assert!(!error.contains("invalid-mock-secret"));
            assert!(!error.contains("mock-user"));
        }
        let defaults = TestingConfig::default();
        for field in schema
            .iter()
            .filter(|field| !field.default_value.is_empty())
        {
            let updated = update_testing_editor_source(
                "",
                &[change(field.key, "", Some(&field.default_value))],
                &[],
                false,
            )
            .unwrap();
            assert_eq!(
                TestingConfig::from_profile(&parse_source(&updated).unwrap()).unwrap(),
                defaults
            );
        }
        let updated = update_testing_editor_source(
            source,
            &[
                change("upload-size-limit", "", Some("8MiB")),
                change("download-duration-limit", "", Some("1500ms")),
            ],
            &[],
            false,
        )
        .unwrap();
        let config = TestingConfig::from_profile(&parse_source(&updated).unwrap()).unwrap();
        assert_eq!(config.upload_size_limit, 8 * 1024 * 1024);
        assert_eq!(config.download_duration_limit.as_millis(), 1500);
    }

    #[test]
    fn expanded_sources_reject_duplicates_and_unresolved_includes() {
        let directory = std::env::temp_dir().join(format!(
            "spike-testing-editor-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        let root = directory.join("Example.conf");
        let child = directory.join("Testing.dconf");
        std::fs::write(
            &root,
            "[Testing]\ndownload-concurrency = 4\n#!include Testing.dconf\n[Rule]\nFINAL,DIRECT\n",
        )
        .unwrap();
        std::fs::write(&child, "[Testing]\nupload-size-limit = 8MiB\n").unwrap();
        validate_testing_editor_file(&root).unwrap();
        assert_eq!(
            profile_section_source_catalog(&root, "Testing", None)
                .unwrap()
                .sources
                .len(),
            2
        );
        std::fs::write(&child, "[Testing]\ndownload-concurrency = 3\n").unwrap();
        assert!(validate_testing_editor_file(&root).is_err());
        std::fs::remove_file(&child).unwrap();
        assert!(validate_testing_editor_file(&root).is_err());
        std::fs::remove_dir_all(directory).unwrap();
    }
}
