//! Named Tailscale source editing without starting a daemon or login flow.

use crate::profile::{self, Entry, ParseOptions, ProfileEntryValueChange, ProfileValueChange};
use anyhow::{Result, anyhow, ensure};

fn parse_source(source: &str) -> Result<profile::Profile> {
    profile::parse_str(
        source,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .map_err(|_| anyhow!("Invalid Tailscale source syntax"))
}

fn validate_fields(profile: &profile::Profile, name: &str) -> Result<()> {
    // Validate each declaration through the runtime parser, including retained
    // conditions. Supply only the unrelated login default needed for fragments.
    for section in profile
        .sections_named("Tailscale")
        .filter(|section| section.arg.as_deref() == Some(name))
    {
        for entry in &section.entries {
            let Entry::KeyValue { key, .. } = entry else {
                continue;
            };
            if !profile::TAILSCALE_EDITOR_KEYS
                .iter()
                .any(|spec| spec.key.eq_ignore_ascii_case(key))
            {
                continue;
            }
            // The runtime ignores `system` so existing profiles load; editors
            // do not write it.
            if key.eq_ignore_ascii_case("dns-server")
                && let Entry::KeyValue { value, .. } = entry
                && value
                    .split(',')
                    .any(crate::runtime::outbound::tailscale::is_system_dns_server)
            {
                return Err(anyhow!("Invalid Tailscale field value"));
            }
            let mut candidate = parse_source("[Tailscale editor]\ninteractive-login = true\n")?;
            if key.eq_ignore_ascii_case("auth-key") || key.eq_ignore_ascii_case("interactive-login")
            {
                candidate.sections[0].entries.clear();
                if key.eq_ignore_ascii_case("interactive-login") {
                    candidate = parse_source("[Tailscale editor]\nauth-key = mock-secret\n")?;
                    // A true login flag is valid by itself, while a false flag
                    // may belong to a fragment whose auth key lives elsewhere.
                    let mut standalone = candidate.clone();
                    standalone.sections[0].entries = vec![entry.clone()];
                    if crate::runtime::outbound::tailscale::config_from_profile(
                        &standalone,
                        "editor",
                    )
                    .is_ok()
                    {
                        continue;
                    }
                }
            }
            candidate.sections[0].entries.push(entry.clone());
            crate::runtime::outbound::tailscale::config_from_profile(&candidate, "editor")
                .map_err(|_| anyhow!("Invalid Tailscale field value"))?;
        }
    }
    Ok(())
}

fn validate_complete(profile: &profile::Profile, name: &str) -> Result<()> {
    ensure!(
        !profile
            .sections_named("Tailscale")
            .filter(|section| section.arg.as_deref() == Some(name))
            .flat_map(|section| &section.entries)
            .any(|entry| matches!(entry, Entry::Include { .. })),
        "Tailscale configuration contains unresolved sources; validate the expanded file"
    );
    ensure!(
        profile
            .sections_named("Tailscale")
            .filter(|section| section.arg.as_deref() == Some(name))
            .count()
            == 1,
        "Tailscale editing requires exactly one matching section"
    );
    validate_fields(profile, name)?;
    crate::runtime::outbound::tailscale::config_from_profile(profile, name)
        .map_err(|_| anyhow!("Invalid Tailscale configuration; check login method, duplicate keys and supported fields"))?;
    Ok(())
}

pub fn validate_tailscale_editor_file(path: &std::path::Path, name: &str) -> Result<()> {
    profile::tailscale_profile_entries("", name)
        .map_err(|_| anyhow!("Invalid Tailscale section name"))?;
    let profile = profile::parse_file(path, &ParseOptions::default())
        .map_err(|_| anyhow!("Invalid Tailscale profile sources"))?;
    validate_tailscale_editor_profile(&profile, name)
}

pub(crate) fn validate_tailscale_editor_profile(
    profile: &profile::Profile,
    name: &str,
) -> Result<()> {
    profile::tailscale_profile_entries("", name)
        .map_err(|_| anyhow!("Invalid Tailscale section name"))?;
    validate_complete(profile, name)
}

pub fn update_tailscale_editor_source(
    source: &str,
    name: &str,
    changes: &[ProfileValueChange],
    declarations: &[ProfileEntryValueChange],
    fragment: bool,
) -> Result<String> {
    let entries = profile::tailscale_profile_entries(source, name)
        .map_err(|_| anyhow!("Invalid Tailscale source declarations or section name"))?;
    ensure!(
        !changes
            .iter()
            .any(|change| declarations.iter().any(|declaration| entries
                .iter()
                .any(|entry| entry.line == declaration.line
                    && entry.key.eq_ignore_ascii_case(&change.key)))),
        "Tailscale field cannot be edited in both forms at once"
    );
    let updated = profile::update_tailscale_profile_entry_values(source, name, declarations)
        .map_err(|_| anyhow!("Invalid or stale Tailscale declaration edit"))?;
    let updated = profile::update_tailscale_profile_values(&updated, name, changes)
        .map_err(|_| anyhow!("Invalid or stale Tailscale field edit"))?;
    let profile = parse_source(&updated)?;
    if fragment {
        validate_fields(&profile, name)?;
    } else {
        validate_complete(&profile, name)?;
    }
    Ok(updated)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn change(key: &str, expected: &str, value: Option<&str>) -> ProfileValueChange {
        ProfileValueChange {
            key: key.into(),
            expected_value: expected.into(),
            value: value.map(str::to_owned),
        }
    }

    #[test]
    fn named_edits_preserve_boundaries_annotations_and_unknowns() {
        let source = "# keep\r\n[Tailscale first]\r\nauth-key = mock-first\r\n[Tailscale second]\r\nauth-key = mock-secret\r\nmtu = 1280 // keep\r\nderp-only = false #!MACOS-ONLY\r\n[Rule]\r\nFINAL,DIRECT";
        let updated = update_tailscale_editor_source(
            source,
            "second",
            &[change("mtu", "1280", Some("1300"))],
            &[],
            false,
        )
        .unwrap();
        assert_eq!(updated, source.replace("1280", "1300"));
        let entries = profile::tailscale_profile_entries(source, "second").unwrap();
        let entry = entries
            .iter()
            .find(|entry| entry.key == "derp-only")
            .unwrap();
        let updated = update_tailscale_editor_source(
            source,
            "second",
            &[],
            &[ProfileEntryValueChange {
                line: entry.line,
                expected_raw_line: entry.raw_line.clone(),
                value: "true".into(),
            }],
            false,
        )
        .unwrap();
        assert_eq!(
            updated,
            source.replace("false #!MACOS-ONLY", "true #!MACOS-ONLY")
        );
        let unknown = source.replace("[Rule]", "future-key = retained\r\n[Rule]");
        let updated = update_tailscale_editor_source(
            &unknown,
            "second",
            &[change("mtu", "1280", Some("1300"))],
            &[],
            true,
        )
        .unwrap();
        assert!(updated.contains("future-key = retained\r\n"));
        assert!(update_tailscale_editor_source(&updated, "second", &[], &[], false).is_err());
        for name in ["", " second", "second # hidden", "second]\n[Rule", "first"] {
            assert!(
                update_tailscale_editor_source(
                    source,
                    name,
                    &[change("mtu", "1280", Some("1300"))],
                    &[],
                    false
                )
                .is_err()
            );
        }
        assert!(
            update_tailscale_editor_source(
                source,
                "second",
                &[change("mtu", "stale", Some("1300"))],
                &[],
                false
            )
            .is_err()
        );
        assert!(
            update_tailscale_editor_source(
                &(source.to_owned() + "\n[Tailscale second]\n"),
                "second",
                &[],
                &[],
                true
            )
            .is_err()
        );
    }

    #[test]
    fn runtime_validation_rejects_bad_fields_without_echoing_secrets() {
        let source = "[Tailscale test]\nauth-key = mock-secret\n";
        for (key, expected, value) in [
            ("mtu", "", "575"),
            ("mtu", "", "1421"),
            ("mtu", "", "invalid-mock-secret"),
            ("control-url", "", "file:///invalid-mock-secret"),
            ("dns-server", "", "invalid-mock-secret"),
            ("dns-server", "", "224.0.0.1"),
            ("dns-server", "", "system"),
            ("dns-server", "", "192.0.2.53, System"),
            ("derp-only", "", "invalid-mock-secret"),
            ("idle-keepalive", "", "-2"),
            ("allow-peer-access", "", "invalid-mock-secret"),
            ("advertise-routes", "", "192.0.2.1/24"),
            ("advertise-routes", "", "0.0.0.0/0"),
            ("interactive-login", "", "true"),
            ("auth-key", "mock-secret", "injected\n[Rule]"),
        ] {
            let error = update_tailscale_editor_source(
                source,
                "test",
                &[change(key, expected, Some(value))],
                &[],
                false,
            )
            .unwrap_err()
            .to_string();
            assert!(!error.contains("invalid-mock-secret"));
            assert!(!error.contains("injected"));
        }
        update_tailscale_editor_source(
            source,
            "test",
            &[
                change("auth-key", "mock-secret", None),
                change("interactive-login", "", Some("true")),
            ],
            &[],
            false,
        )
        .unwrap();
        for value in ["0", "-1", "600"] {
            update_tailscale_editor_source(
                source,
                "test",
                &[change("idle-keepalive", "", Some(value))],
                &[],
                false,
            )
            .unwrap();
        }
        assert!(
            update_tailscale_editor_source(
                source,
                "test",
                &[change("auth-key", "mock-secret", None)],
                &[],
                false
            )
            .is_err()
        );
    }

    #[test]
    fn fragments_validate_against_expanded_file_without_network_or_daemon() {
        let path = std::env::temp_dir().join(format!(
            "spike-tailscale-editor-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&path).unwrap();
        let result = (|| -> Result<()> {
            let root = path.join("Example.conf");
            let child = path.join("Tailnet.dconf");
            let root_source =
                "[Tailscale test]\nauth-key = mock-secret\n#!include Tailnet.dconf // keep\n";
            assert!(update_tailscale_editor_source(root_source, "test", &[], &[], false).is_err());
            let root_updated = update_tailscale_editor_source(
                root_source,
                "test",
                &[change("auth-key", "mock-secret", Some("mock-updated"))],
                &[],
                true,
            )?;
            assert_eq!(
                root_updated,
                root_source.replace("mock-secret", "mock-updated")
            );
            std::fs::write(&root, root_updated)?;
            let fragment = "[Tailscale test]\nmtu = 1280\ninteractive-login = false\n";
            assert!(update_tailscale_editor_source(fragment, "test", &[], &[], false).is_err());
            let updated = update_tailscale_editor_source(
                fragment,
                "test",
                &[change("mtu", "1280", Some("1300"))],
                &[],
                true,
            )?;
            std::fs::write(&child, &updated)?;
            validate_tailscale_editor_file(&root, "test")?;
            assert_eq!(
                profile::profile_section_source_catalog(&root, "Tailscale", Some("test"))
                    .unwrap()
                    .sources
                    .len(),
                2
            );
            std::fs::write(&child, "[Tailscale test]\ninteractive-login = true\n")?;
            assert!(validate_tailscale_editor_file(&root, "test").is_err());
            Ok(())
        })();
        std::fs::remove_dir_all(path).unwrap();
        result.unwrap();
    }
}
