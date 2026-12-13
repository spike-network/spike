//! Editor section key schemas and named-section target checks.

use crate::profile::{Entry, parse_physical_str};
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

impl MitmEditorKeySpec {
    const fn new(key: &'static str, kind: MitmEditorValueKind, sensitive: bool) -> Self {
        Self {
            key,
            kind,
            sensitive,
        }
    }
}

pub const MITM_EDITOR_KEYS: &[MitmEditorKeySpec] = &[
    MitmEditorKeySpec::new("enabled", MitmEditorValueKind::Bool, false),
    MitmEditorKeySpec::new("hostname", MitmEditorValueKind::String, false),
    MitmEditorKeySpec::new("hostname-disabled", MitmEditorValueKind::String, false),
    MitmEditorKeySpec::new("client-source-address", MitmEditorValueKind::String, false),
    MitmEditorKeySpec::new("skip-server-cert-verify", MitmEditorValueKind::Bool, false),
    MitmEditorKeySpec::new("h2", MitmEditorValueKind::Bool, false),
    MitmEditorKeySpec::new("auto-quic-block", MitmEditorValueKind::Bool, false),
    MitmEditorKeySpec::new("ca-p12", MitmEditorValueKind::String, true),
    MitmEditorKeySpec::new("ca-passphrase", MitmEditorValueKind::String, true),
    MitmEditorKeySpec::new("ca-keystore-name", MitmEditorValueKind::String, false),
    MitmEditorKeySpec::new("server-certificates", MitmEditorValueKind::String, false),
];

pub(in crate::profile) const DHCP_EDITOR_KEYS: &[&str] = &[
    "max-lease-time",
    "default-lease-time",
    "min-lease-time",
    "one-lease-per-client",
    "ping-check",
];

pub(in crate::profile) const PONTE_EDITOR_KEYS: &[&str] =
    &["client-proxy-name", "server-proxy-name"];

pub(in crate::profile) const SNELL_SERVER_EDITOR_KEYS: &[&str] =
    &["interface", "port", "psk", "version", "mode"];

pub(in crate::profile) const TESTING_EDITOR_KEYS: &[&str] = &[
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

#[derive(Clone, Copy, Serialize)]
pub struct TailscaleEditorKeySpec {
    pub key: &'static str,
    pub kind: &'static str,
    pub sensitive: bool,
}

impl TailscaleEditorKeySpec {
    const fn new(key: &'static str, kind: &'static str, sensitive: bool) -> Self {
        Self {
            key,
            kind,
            sensitive,
        }
    }
}

pub const TAILSCALE_EDITOR_KEYS: &[TailscaleEditorKeySpec] = &[
    TailscaleEditorKeySpec::new("auth-key", "string", true),
    TailscaleEditorKeySpec::new("interactive-login", "bool", false),
    TailscaleEditorKeySpec::new("control-url", "string", false),
    TailscaleEditorKeySpec::new("hostname", "string", false),
    TailscaleEditorKeySpec::new("derp-only", "bool", false),
    TailscaleEditorKeySpec::new("auto-add-magic-dns-rule", "bool", false),
    TailscaleEditorKeySpec::new("magic-dns-short-name", "bool", false),
    TailscaleEditorKeySpec::new("exit-node", "string", false),
    TailscaleEditorKeySpec::new("idle-keepalive", "integer", false),
    TailscaleEditorKeySpec::new("prefer-ipv6", "bool", false),
    TailscaleEditorKeySpec::new("dns-server", "string", false),
    TailscaleEditorKeySpec::new("mtu", "integer", false),
    TailscaleEditorKeySpec::new("allow-peer-access", "bool", false),
    TailscaleEditorKeySpec::new("peer-passthrough-ports", "string", false),
    TailscaleEditorKeySpec::new("advertise-exit-node", "bool", false),
    TailscaleEditorKeySpec::new("advertise-routes", "string", false),
];

#[derive(Clone, Copy, Serialize)]
pub struct WireGuardEditorKeySpec {
    pub key: &'static str,
    pub kind: &'static str,
    pub sensitive: bool,
    pub default_value: &'static str,
}

impl WireGuardEditorKeySpec {
    const fn new(
        key: &'static str,
        kind: &'static str,
        sensitive: bool,
        default_value: &'static str,
    ) -> Self {
        Self {
            key,
            kind,
            sensitive,
            default_value,
        }
    }
}

pub const WIREGUARD_EDITOR_KEYS: &[WireGuardEditorKeySpec] = &[
    WireGuardEditorKeySpec::new("private-key", "string", true, ""),
    // Names a wireguard-private-key [Keystore] item instead of private-key.
    WireGuardEditorKeySpec::new("private-key-keystore-name", "string", false, ""),
    WireGuardEditorKeySpec::new("self-ip", "string", false, ""),
    WireGuardEditorKeySpec::new("self-ip-v6", "string", false, ""),
    WireGuardEditorKeySpec::new("dns-server", "string", false, ""),
    WireGuardEditorKeySpec::new("prefer-ipv6", "bool", false, "false"),
    WireGuardEditorKeySpec::new("mtu", "integer", false, "1280"),
    WireGuardEditorKeySpec::new("allow-peer-access", "bool", false, "false"),
    WireGuardEditorKeySpec::new("listen-port", "integer", false, ""),
    WireGuardEditorKeySpec::new("peer-passthrough-ports", "string", false, ""),
    WireGuardEditorKeySpec::new("peer", "peers", true, ""),
];

pub(in crate::profile) fn check_mitm_editor_value(key: &str, value: &str) -> Result<(), String> {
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

pub(in crate::profile) fn check_wireguard_editor_target(
    source: &str,
    name: &str,
) -> Result<(), String> {
    check_named_editor_target(source, "WireGuard", name, false)
}

pub(in crate::profile) fn check_named_editor_target(
    source: &str,
    section: &str,
    name: &str,
    allow_includes: bool,
) -> Result<(), String> {
    let header = parse_physical_str(&format!("[{section} {name}]\n"))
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
        parse_physical_str(source).map_err(|_| format!("invalid {section} source syntax"))?;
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
