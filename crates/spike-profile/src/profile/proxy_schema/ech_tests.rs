use super::*;
use crate::profile::{ParseOptions, parse_proxy_definition, parse_str, serialize_proxy_definition};
const CONFIG: &str = include_str!("../../../../../testdata/mock-snell-ech-config.txt");

#[test]
fn ech_profile_roundtrips_and_editor_follows_obfuscation_mode() {
    let body = format!(
        "snell, example.test, 443, psk=mock-secret, version=4, obfs=ech-tls, obfs-host=front.example.test, ech-config={}, reuse=true, udp-relay=true",
        CONFIG.trim()
    );
    let definition = parse_proxy_definition(&body).unwrap();
    let serialized = serialize_proxy_definition(&definition).unwrap();
    assert_eq!(parse_proxy_definition(&serialized).unwrap(), definition);
    let profile = parse_str(
        &format!("[Proxy]\nMock = {body}\n[Rule]\nFINAL,Mock\n"),
        &ParseOptions::default(),
    )
    .unwrap();
    let diagnostics = validate_proxies(&profile, false, true);
    assert!(diagnostics.is_empty(), "{diagnostics:?}");
    let presentation = proxy_editor_presentation(&definition).unwrap();
    let fields = presentation.editor_parameters.unwrap();
    assert!(fields.contains(&"ech-config"));
    assert!(!fields.contains(&"obfs-uri"));
    assert_eq!(presentation.parameter_choices["obfs"], ["http", "ech-tls"]);
    assert_eq!(presentation.refresh_parameters, ["version", "obfs"]);
    assert!(!presentation.default_values.contains_key("psk"));
}

#[test]
fn ech_invalid_versions_missing_configs_and_uri_fail_validation() {
    for options in [
        "version=5, obfs=ech-tls",
        "version=3, obfs=ech-tls",
        "version=6, obfs=ech-tls",
        "version=4, obfs=ech-tls",
        "version=4, obfs=ech-tls, ech-config=AAAA",
        "version=4, ech-config=AAAA",
        "version=4, obfs=ech-tls, obfs-uri=/mock",
    ] {
        let profile = parse_str(
            &format!("[Proxy]\nMock = snell, example.test, 443, psk=mock-secret, {options}\n"),
            &ParseOptions::default(),
        )
        .unwrap();
        assert!(
            !validate_proxies(&profile, false, true).is_empty(),
            "{options}"
        );
    }
}
