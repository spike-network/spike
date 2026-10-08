//! Named Tailscale form fields. Runtime validation remains in the core runtime.

use serde::Serialize;

/// Copy configuration declarations, not an authorized runtime identity.
/// Detached sources must first be materialized from a bound namespace.
pub fn copy_tailscale_profile_fragment(
    source: &str,
    original_name: &str,
    new_name: &str,
) -> Result<String, String> {
    super::wireguard_editor::copy_named_profile_fragment(
        source,
        "Tailscale",
        original_name,
        new_name,
    )
}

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
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{ParseOptions, parse_str, tailscale_profile_entries};

    #[test]
    fn independent_copy_preserves_raw_declarations_and_annotations() {
        let source = "# profile\r\n[Tailscale Original] # header\r\ninteractive-login = true\r\ncontrol-url = https://control.example.test/ # keep\r\nauth-key = mock-secret #!MACOS-ONLY\r\nMTU\t= 1280 #!REQUIREMENT mock-condition\r\nunknown = \r\n# trailing\r\n[Rule]\r\nFINAL,DIRECT";
        let copied = copy_tailscale_profile_fragment(source, "Original", "Independent").unwrap();
        let body = source
            .split_once("[Tailscale Original]")
            .unwrap()
            .1
            .split_once("[Rule]")
            .unwrap()
            .0;
        assert_eq!(copied, format!("[Tailscale Independent]{body}"));
        let old = tailscale_profile_entries(source, "Original").unwrap();
        let new = tailscale_profile_entries(&copied, "Independent").unwrap();
        assert_eq!(old.len(), new.len());
        for (old, new) in old.iter().zip(new) {
            assert_eq!(old.key, new.key);
            assert_eq!(old.value, new.value);
            assert_eq!(old.requirement, new.requirement);
            assert_eq!(old.raw_line, new.raw_line);
        }
        assert!(!copied.contains("FINAL"));
    }

    #[test]
    fn independent_copy_preserves_repeated_blocks_and_missing_final_newline() {
        let source = "[Tailscale Original]\nmtu = 1280\n[Host]\nexample.test = 203.0.113.1\n[Tailscale Other]\nmtu = 1400\n[Tailscale Original]\nhostname = mock-host";
        let copied = copy_tailscale_profile_fragment(source, "Original", "Independent").unwrap();
        assert_eq!(
            copied,
            "[Tailscale Independent]\nmtu = 1280\n[Tailscale Independent]\nhostname = mock-host"
        );
        let parsed = parse_str(&copied, &ParseOptions::default()).unwrap();
        assert_eq!(parsed.sections.len(), 2);
        assert!(
            parsed
                .sections
                .iter()
                .all(|section| section.name == "Tailscale"
                    && section.arg.as_deref() == Some("Independent"))
        );
    }

    #[test]
    fn independent_copy_requires_an_unused_name_and_materialized_content() {
        let source = "[Tailscale Original]\nmtu = 1280\n[Tailscale independent]\nmtu = 1300\n";
        for name in [
            "original",
            "Independent",
            "",
            "Bad]\n[Rule",
            " bad",
            "bad\0name",
        ] {
            assert!(copy_tailscale_profile_fragment(source, "Original", name).is_err());
        }
        assert!(copy_tailscale_profile_fragment(source, "Missing", "New").is_err());
        let detached = "[Tailscale Original]\n#!include Missing.dconf\n";
        assert!(
            copy_tailscale_profile_fragment(detached, "Original", "New")
                .unwrap_err()
                .contains("Tailscale copy requires materialized")
        );
        assert!(
            copy_tailscale_profile_fragment(&" ".repeat(8 * 1024 * 1024 + 1), "Original", "New")
                .unwrap_err()
                .contains("size limit")
        );
    }
}
