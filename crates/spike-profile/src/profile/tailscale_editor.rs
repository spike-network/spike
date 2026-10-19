//! Named Tailscale form fields. Runtime validation remains in the core runtime.

use serde::Serialize;

/// Materialize expanded configuration declarations without copying login state.
pub fn materialize_tailscale_profile_fragment(
    profile: &super::Profile,
    documents: &[super::PolicyFileEdit],
    original_name: &str,
    new_name: &str,
) -> Result<String, String> {
    if profile.include_requirements.iter().any(|scope| {
        scope.section == "Tailscale" && scope.section_arg.as_deref() == Some(original_name)
    }) {
        return Err("Tailscale copy cannot yet preserve conditional include scopes".into());
    }
    super::wireguard_editor::materialize_named_profile_fragment(
        profile,
        documents,
        "Tailscale",
        original_name,
        new_name,
    )
}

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
    TailscaleEditorKeySpec {
        key: "allow-peer-access",
        kind: "bool",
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{ParseOptions, parse_str, tailscale_profile_entries};

    #[test]
    fn materialization_expands_bound_includes_without_writing_sources() {
        let directory = std::env::temp_dir().canonicalize().unwrap();
        let stem = format!("spike-tailscale-copy-{:032x}", rand::random::<u128>());
        let root = directory.join(format!("{stem}.conf"));
        let child = directory.join(format!("{stem}.dconf"));
        let source = format!(
            "[Tailscale Original] # root\r\ninteractive-login = true\r\n#!include {stem}.dconf\r\n[Rule]\r\nFINAL,DIRECT\r\n"
        );
        let detached = "# detached\r\ncontrol-url = https://control.example.test/ # keep\r\nmtu = 1280 #!MACOS-ONLY\r\nunknown =\r\n";
        let documents = vec![
            super::super::PolicyFileEdit {
                path: root.clone(),
                original: source.clone(),
                source: source.clone(),
            },
            super::super::PolicyFileEdit {
                path: child.clone(),
                original: format!("[Tailscale Original]\r\n{detached}"),
                source: format!("[Tailscale Original]\r\n{detached}"),
            },
        ];
        let parsed = super::super::parse_planned_profile(
            &root,
            &ParseOptions {
                keep_comments: true,
                ..Default::default()
            },
            documents
                .iter()
                .map(|document| (document.path.clone(), document.original.clone()))
                .collect(),
            Default::default(),
        )
        .unwrap();
        let copied =
            materialize_tailscale_profile_fragment(&parsed, &documents, "Original", "Independent")
                .unwrap();
        assert_eq!(
            copied,
            format!("[Tailscale Independent] # root\r\ninteractive-login = true\r\n{detached}")
        );
        assert!(!copied.contains("#!include"));
        assert!(!copied.contains("FINAL"));
        assert!(!root.exists());
        assert!(!child.exists());

        let conditional = super::super::parse_planned_profile(
            &root,
            &ParseOptions {
                keep_comments: true,
                ..Default::default()
            },
            documents
                .iter()
                .map(|document| {
                    (
                        document.path.clone(),
                        if document.path == root {
                            source.replace(
                                &format!("#!include {stem}.dconf"),
                                &format!("#!include {stem}.dconf #!MACOS-ONLY"),
                            )
                        } else {
                            document.original.clone()
                        },
                    )
                })
                .collect(),
            Default::default(),
        )
        .unwrap();
        assert!(
            materialize_tailscale_profile_fragment(
                &conditional,
                &documents,
                "Original",
                "Independent"
            )
            .unwrap_err()
            .contains("conditional include scopes")
        );
    }

    #[test]
    fn materialization_preserves_effective_overlay_values_and_repeated_blocks() {
        let source = "[Tailscale Original] # first\r\nmtu = 1280 # keep\r\n[Tailscale Original]\r\nhostname = mock-host";
        let mut parsed = parse_str(
            source,
            &ParseOptions {
                keep_comments: true,
                ..Default::default()
            },
        )
        .unwrap();
        if let super::super::Entry::KeyValue { value, raw, .. } = &mut parsed.sections[0].entries[0]
        {
            *value = "1300".into();
            *raw = "mtu = %APPEND% 1300 # overlay".into();
        } else {
            panic!("expected declaration");
        }
        let copied =
            materialize_tailscale_profile_fragment(&parsed, &[], "Original", "Independent")
                .unwrap();
        assert!(copied.contains("mtu = 1300 # overlay"));
        assert!(!copied.contains("%APPEND%"));
        assert_eq!(
            parse_str(&copied, &ParseOptions::default())
                .unwrap()
                .sections
                .len(),
            2
        );
        assert!(copied.ends_with("hostname = mock-host"));
        assert!(
            materialize_tailscale_profile_fragment(&parsed, &[], "Original", "Original").is_err()
        );
        parsed.sections[0]
            .entries
            .push(super::super::Entry::Include {
                module: None,
                paths: vec!["missing.conf".into()],
                line: 1,
                file: None,
                raw: "#!include missing.conf".into(),
            });
        assert!(
            materialize_tailscale_profile_fragment(&parsed, &[], "Original", "Independent")
                .unwrap_err()
                .contains("fully expanded")
        );
    }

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
