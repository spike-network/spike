//! Fixture-driven tests for the Surge profile parser.
//!
//! Official snippets/composed profiles come from https://manual.nssurge.com/

use pretty_assertions::assert_eq;
use spike_profile::profile::{
    Entry, ParseOptions, SectionKind, ValidateOptions, parse_file, parse_str, validate,
};
use std::path::{Path, PathBuf};

fn fixtures_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/fixtures")
}

fn parse_opts() -> ParseOptions {
    ParseOptions {
        expand_includes: true,
        ..Default::default()
    }
}

#[test]
fn official_composed_profiles_parse() {
    let dir = fixtures_root().join("official/composed");
    let mut confs: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            // include-proxy.dconf is a fragment, loaded via include
            p.extension().and_then(|s| s.to_str()) == Some("conf") || name.ends_with(".sgmodule")
        })
        .collect();
    confs.sort();
    assert!(
        !confs.is_empty(),
        "expected composed fixtures under {}",
        dir.display()
    );

    for path in confs {
        let profile = parse_file(&path, &parse_opts())
            .unwrap_or_else(|e| panic!("parse {} failed: {e}", path.display()));
        assert!(
            !profile.sections.is_empty() || !profile.meta.is_empty(),
            "{} produced empty AST",
            path.display()
        );
    }
}

#[test]
fn quick_start_shape() {
    let path = fixtures_root().join("official/composed/quick-start.conf");
    let profile = parse_file(&path, &parse_opts()).unwrap();
    assert_eq!(profile.sections.len(), 4);
    assert!(profile.first_section("General").is_some());
    assert_eq!(profile.proxy_names().len(), 1);
    assert!(profile.proxy_names().contains_key("ProxyA"));
    assert!(profile.group_names().contains_key("Proxy"));

    let rules: Vec<_> = profile
        .first_section("Rule")
        .unwrap()
        .entries
        .iter()
        .filter_map(|e| match e {
            Entry::List { value, .. } => Some(value.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(rules.last().copied(), Some("FINAL,Proxy"));

    let report = validate(&profile, &ValidateOptions::default());
    assert!(
        report.ok(),
        "quick-start should validate: {:?}",
        report.diagnostics
    );
}

#[test]
fn include_expands_proxy() {
    let path = fixtures_root().join("official/composed/include-main.conf");
    let profile = parse_file(&path, &parse_opts()).unwrap();
    assert!(
        profile.proxy_names().contains_key("ProxyA"),
        "ProxyA should come from include-proxy.dconf"
    );
    assert!(!profile.expanded_includes.is_empty());
}

#[test]
fn module_meta() {
    let path = fixtures_root().join("official/composed/mitm-all.sgmodule");
    let profile = parse_file(&path, &parse_opts()).unwrap();
    assert!(profile.meta.iter().any(|m| m.key == "name"));
    assert!(profile.meta.iter().any(|m| m.key == "desc"));
    let mitm = profile.first_section("MITM").expect("MITM section");
    assert_eq!(mitm.kind, SectionKind::KeyValue);
}

#[test]
fn comments_and_requirements() {
    let path = fixtures_root().join("official/composed/comments-requirements.conf");
    let profile = parse_file(&path, &parse_opts()).unwrap();

    // dns-server line should not lose value to comments
    let general = profile.first_section("General").unwrap();
    let dns = general.entries.iter().find_map(|e| match e {
        Entry::KeyValue { key, value, .. } if key == "dns-server" => Some(value.as_str()),
        _ => None,
    });
    assert_eq!(dns, Some("8.8.8.8"));

    // MACOS-ONLY rule keeps requirement
    let rule = profile
        .first_section("Rule")
        .unwrap()
        .entries
        .iter()
        .find_map(|e| match e {
            Entry::List {
                value, requirement, ..
            } if value.starts_with("DOMAIN,reject.com") => Some(requirement.clone()),
            _ => None,
        })
        .expect("macos-only rule");
    assert_eq!(rule.as_deref(), Some("#!MACOS-ONLY"));
}

#[test]
fn inline_url_not_comment() {
    let path = fixtures_root().join("synthetic/inline-url-not-comment.conf");
    let profile = parse_file(&path, &parse_opts()).unwrap();
    let general = profile.first_section("General").unwrap();
    let url = general.entries.iter().find_map(|e| match e {
        Entry::KeyValue { key, value, .. } if key == "proxy-test-url" => Some(value.clone()),
        _ => None,
    });
    assert_eq!(url.as_deref(), Some("http://www.gstatic.com/generate_204"));
}

#[test]
fn synthetic_duplicate_proxy_fails_validation() {
    let path = fixtures_root().join("synthetic/duplicate-proxy.conf");
    let profile = parse_file(&path, &parse_opts()).unwrap();
    let report = validate(&profile, &ValidateOptions::default());
    assert!(!report.ok());
    assert!(
        report
            .diagnostics
            .iter()
            .any(|d| d.message.contains("duplicate"))
    );
}

#[test]
fn synthetic_missing_policy_fails_validation() {
    let path = fixtures_root().join("synthetic/missing-policy.conf");
    let profile = parse_file(&path, &parse_opts()).unwrap();
    let report = validate(&profile, &ValidateOptions::default());
    assert!(!report.ok());
}

#[test]
fn synthetic_no_final_warns() {
    let path = fixtures_root().join("synthetic/no-final.conf");
    let profile = parse_file(&path, &parse_opts()).unwrap();
    let report = validate(&profile, &ValidateOptions::default());
    assert!(report.ok(), "missing FINAL is warning by default");
    assert!(
        report
            .diagnostics
            .iter()
            .any(|d| d.message.contains("FINAL"))
    );
}

#[test]
fn section_case_normalized() {
    let path = fixtures_root().join("synthetic/section-case.conf");
    let profile = parse_file(&path, &parse_opts()).unwrap();
    assert_eq!(profile.sections[0].name, "General");
    assert_eq!(profile.sections[1].name, "Proxy");
    assert_eq!(profile.sections[2].name, "Rule");
}

#[test]
fn official_snippets_do_not_panic() {
    // Snippets are partial; we only require the parser not to crash.
    // Full sections should parse; bare rule lines without a section header will error.
    let dir = fixtures_root().join("official/snippets");
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("txt"))
        .collect();
    files.sort();

    let mut parsed = 0usize;
    let mut skipped_no_section = 0usize;

    for path in files {
        let text = std::fs::read_to_string(&path).unwrap();
        // Wrap bare rule/list snippets in a synthetic section when needed
        let wrapped = wrap_snippet_if_needed(&text);
        match parse_str(
            &wrapped,
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        ) {
            Ok(_) => parsed += 1,
            Err(e) => {
                let msg = e.to_string();
                if msg.contains("outside of any section") || msg.contains("include") {
                    skipped_no_section += 1;
                } else {
                    panic!("unexpected parse error for {}: {e}", path.display());
                }
            }
        }
    }

    assert!(parsed > 50, "expected most snippets to parse, got {parsed}");
    let _ = skipped_no_section;
}

fn wrap_snippet_if_needed(text: &str) -> String {
    let t = text.trim();
    if t.is_empty() {
        return String::new();
    }
    // Already has a section or module meta
    if t.contains('[') || t.starts_with("#!name") || t.starts_with("#!desc") {
        return text.to_string();
    }
    // Bare key=value from General examples
    if t.lines().all(|l| {
        let l = l.trim();
        l.is_empty()
            || l.starts_with('#')
            || l.starts_with(';')
            || l.starts_with("//")
            || l.contains('=')
    }) && t.contains('=')
        && !t.to_ascii_uppercase().contains("DOMAIN")
    {
        return format!("[General]\n{text}");
    }
    // Bare rules / rewrite lines
    format!("[Rule]\n{text}")
}

#[test]
fn wireguard_fixture_links_section() {
    let path = fixtures_root().join("official/composed/wireguard.conf");
    let profile = parse_file(&path, &parse_opts()).unwrap();
    let report = validate(&profile, &ValidateOptions::default());
    assert!(
        report.ok(),
        "wireguard fixture should validate: {:?}",
        report.diagnostics
    );
    let wg = profile.sections_named("WireGuard").next().unwrap();
    assert_eq!(wg.arg.as_deref(), Some("office-wg"));
}

#[test]
fn http_processing_sections_present() {
    let path = fixtures_root().join("official/composed/http-processing.conf");
    let profile = parse_file(&path, &parse_opts()).unwrap();
    for name in [
        "URL Rewrite",
        "Header Rewrite",
        "Body Rewrite",
        "MITM",
        "Script",
    ] {
        assert!(
            profile.first_section(name).is_some(),
            "missing section {name}"
        );
    }
}

/// Ensure fixture tree exists (guards against accidental deletion).
#[test]
fn fixture_tree_present() {
    assert!(Path::new(&fixtures_root().join("official/MANIFEST.json")).is_file());
    assert!(Path::new(&fixtures_root().join("official/composed/quick-start.conf")).is_file());
}

#[test]
fn unknown_general_key_warns() {
    let path = fixtures_root().join("synthetic/unknown-general-key.conf");
    let profile = parse_file(&path, &parse_opts()).unwrap();
    let report = validate(&profile, &ValidateOptions::default());
    assert!(report.ok(), "unknown general keys are warnings by default");
    assert!(
        report
            .diagnostics
            .iter()
            .any(|d| d.message.contains("this-key-does-not-exist"))
    );
}

#[test]
fn bad_general_value_can_be_strict() {
    let path = fixtures_root().join("synthetic/bad-general-value.conf");
    let profile = parse_file(&path, &parse_opts()).unwrap();
    let report = validate(
        &profile,
        &ValidateOptions {
            strict_general_values: true,
            ..Default::default()
        },
    );
    assert!(!report.ok());
    assert!(report.error_count >= 3);
}

#[test]
fn official_composed_general_keys_known() {
    // Official composed fixtures should not emit unknown-general-key warnings.
    let dir = fixtures_root().join("official/composed");
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|s| s.to_str()) != Some("conf") {
            continue;
        }
        let profile = parse_file(&path, &parse_opts()).unwrap();
        let report = validate(&profile, &ValidateOptions::default());
        let unknown: Vec<_> = report
            .diagnostics
            .iter()
            .filter(|d| d.message.contains("unknown [General] key"))
            .collect();
        assert!(
            unknown.is_empty(),
            "{} has unknown general keys: {:?}",
            path.display(),
            unknown
        );
    }
}

#[test]
fn proxy_schema_ok_fixture() {
    let path = fixtures_root().join("synthetic/proxy-schema-ok.conf");
    let profile = parse_file(&path, &parse_opts()).unwrap();
    let report = validate(&profile, &ValidateOptions::default());
    assert!(
        report.ok(),
        "proxy-schema-ok should pass: {:?}",
        report.diagnostics
    );
}

#[test]
fn proxy_schema_bad_fixture() {
    let path = fixtures_root().join("synthetic/proxy-schema-bad.conf");
    let profile = parse_file(&path, &parse_opts()).unwrap();
    let report = validate(&profile, &ValidateOptions::default());
    assert!(!report.ok());
    let joined = report
        .diagnostics
        .iter()
        .map(|d| d.message.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(joined.contains("password"), "{joined}");
    assert!(
        joined.contains("missing port") || joined.contains("port"),
        "{joined}"
    );
    assert!(joined.contains("totally-unknown"), "{joined}");
    assert!(
        joined.contains("not-a-protocol") || joined.contains("unknown type"),
        "{joined}"
    );
    assert!(
        joined.contains("no-such-section") || joined.contains("WireGuard"),
        "{joined}"
    );
}

#[test]
fn ruleset_local_expand_ok() {
    let path = fixtures_root().join("synthetic/ruleset-main.conf");
    let profile = parse_file(&path, &parse_opts()).unwrap();
    let report = validate(&profile, &ValidateOptions::default());
    assert!(
        report.ok(),
        "ruleset-main should validate: {:?}",
        report.diagnostics
    );

    let expand = spike_profile::profile::expand_profile_rules(
        &profile,
        &spike_profile::profile::ExpandOptions {
            base_dir: path.parent().unwrap().to_path_buf(),
            ..Default::default()
        },
    );
    assert!(
        expand.rules.iter().any(|r| {
            r.rule.rtype == "DOMAIN-SUFFIX"
                && r.rule.value.as_deref() == Some("doubleclick.net")
                && r.rule.policy.as_deref() == Some("REJECT")
        }),
        "expanded ads rules: {:?}",
        expand.rules.iter().map(|r| &r.rule.raw).collect::<Vec<_>>()
    );
    assert!(expand.rules.iter().any(|r| {
        r.rule.rtype == "DOMAIN-SUFFIX" && r.rule.value.as_deref() == Some("google.com")
    }));
}

#[test]
fn official_composed_proxy_schema_ok() {
    let dir = fixtures_root().join("official/composed");
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|s| s.to_str()) != Some("conf") {
            continue;
        }
        let profile = parse_file(&path, &parse_opts()).unwrap();
        let report = validate(&profile, &ValidateOptions::default());
        let proxy_errs: Vec<_> = report
            .diagnostics
            .iter()
            .filter(|d| {
                d.severity == spike_profile::profile::Severity::Error
                    && d.section.as_deref() == Some("Proxy")
            })
            .collect();
        assert!(
            proxy_errs.is_empty(),
            "{} proxy schema errors: {:?}",
            path.display(),
            proxy_errs
        );
    }
}
