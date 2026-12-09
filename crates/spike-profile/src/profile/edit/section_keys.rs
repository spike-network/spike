//! Editor section key schemas and named-section target checks.

use crate::profile::{Entry, ParseOptions, parse_str};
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

pub const TAILSCALE_EDITOR_KEYS: &[TailscaleEditorKeySpec] = &[
    TailscaleEditorKeySpec {
        key: "auth-key",
        kind: "string",
        sensitive: true,
    },
    TailscaleEditorKeySpec {
        key: "interactive-login",
        kind: "bool",
        sensitive: false,
    },
    TailscaleEditorKeySpec {
        key: "control-url",
        kind: "string",
        sensitive: false,
    },
    TailscaleEditorKeySpec {
        key: "hostname",
        kind: "string",
        sensitive: false,
    },
    TailscaleEditorKeySpec {
        key: "derp-only",
        kind: "bool",
        sensitive: false,
    },
    TailscaleEditorKeySpec {
        key: "auto-add-magic-dns-rule",
        kind: "bool",
        sensitive: false,
    },
    TailscaleEditorKeySpec {
        key: "magic-dns-short-name",
        kind: "bool",
        sensitive: false,
    },
    TailscaleEditorKeySpec {
        key: "exit-node",
        kind: "string",
        sensitive: false,
    },
    TailscaleEditorKeySpec {
        key: "idle-keepalive",
        kind: "integer",
        sensitive: false,
    },
    TailscaleEditorKeySpec {
        key: "prefer-ipv6",
        kind: "bool",
        sensitive: false,
    },
    TailscaleEditorKeySpec {
        key: "dns-server",
        kind: "string",
        sensitive: false,
    },
    TailscaleEditorKeySpec {
        key: "mtu",
        kind: "integer",
        sensitive: false,
    },
    TailscaleEditorKeySpec {
        key: "allow-peer-access",
        kind: "bool",
        sensitive: false,
    },
    TailscaleEditorKeySpec {
        key: "peer-passthrough-ports",
        kind: "string",
        sensitive: false,
    },
    TailscaleEditorKeySpec {
        key: "advertise-exit-node",
        kind: "bool",
        sensitive: false,
    },
    TailscaleEditorKeySpec {
        key: "advertise-routes",
        kind: "string",
        sensitive: false,
    },
];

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
    // Names a wireguard-private-key [Keystore] item instead of private-key.
    WireGuardEditorKeySpec {
        key: "private-key-keystore-name",
        kind: "string",
        sensitive: false,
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
        key: "allow-peer-access",
        kind: "bool",
        sensitive: false,
        default_value: "false",
    },
    WireGuardEditorKeySpec {
        key: "listen-port",
        kind: "integer",
        sensitive: false,
        default_value: "",
    },
    WireGuardEditorKeySpec {
        key: "peer-passthrough-ports",
        kind: "string",
        sensitive: false,
        default_value: "",
    },
    WireGuardEditorKeySpec {
        key: "peer",
        kind: "peers",
        sensitive: true,
        default_value: "",
    },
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
