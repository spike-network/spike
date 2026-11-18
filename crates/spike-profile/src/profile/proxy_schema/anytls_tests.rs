use super::*;
use crate::profile::{AnyTlsCdn, ParseOptions, parse_str};

#[test]
fn anytls_accepts_an_explicit_tls_enabled_flag() {
    let base = "[Proxy]\nMock = anytls, 192.0.2.1, 443, password=mock-secret, \
                sni=origin.example.test, skip-cert-verify=true, tfo=true";
    for suffix in ["", ", tls=true", ", TLS=YES"] {
        let profile = parse_str(&format!("{base}{suffix}\n"), &ParseOptions::default()).unwrap();
        let diagnostics = validate_proxies(&profile, false, true);
        assert!(diagnostics.is_empty(), "{diagnostics:?}");
    }
    for (suffix, message) in [
        (", tls=false", "AnyTLS requires TLS"),
        (", tls=false, tls=true", "AnyTLS requires TLS"),
        (", tls=mock-invalid", "AnyTLS expects a boolean"),
    ] {
        let profile = parse_str(&format!("{base}{suffix}\n"), &ParseOptions::default()).unwrap();
        let diagnostics = validate_proxies(&profile, false, true);
        assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
        assert!(diagnostics[0].message.contains(message));
        assert!(!diagnostics[0].message.contains("mock-invalid"));
    }
    let (fields, advanced) = proxy_editor_parameters("anytls").unwrap();
    assert!(!fields.contains(&"tls") && !advanced.contains(&"tls"));
}

#[test]
fn anytls_raw_provider_contract_validates_and_exposes_editor_fields() {
    let raw = include_str!("anytls-raw-provider.txt");
    let profile = parse_str(&format!("[Proxy]\n{raw}"), &ParseOptions::default()).unwrap();
    let errors = validate_proxies(&profile, false, true);
    assert!(errors.is_empty(), "{errors:?}");
    for line in raw.lines() {
        let (_, body) = line.split_once(" = ").unwrap();
        let parsed = parse_proxy_body(body).unwrap();
        assert_eq!(parsed.params["password"], "mock-secret");
        assert_eq!(parsed.params["sni"], "origin.example.test");
        assert_eq!(parsed.server.as_deref(), Some("203.0.113.10"));
        if let Some(path) = parsed.params.get("obfs-uri") {
            assert_eq!(path, "/carrier?route=1&mode=tls");
        }
    }
    let (fields, _) = proxy_editor_parameters("anytls").unwrap();
    for key in ["obfs", "obfs-host", "obfs-uri", "udp-relay", "reuse", "sni"] {
        assert!(fields.contains(&key), "{key}");
    }
    assert_eq!(
        proxy_editor_parameter_choices("anytls", "obfs"),
        Some(["wss-tls"].as_slice())
    );
    let definition = ProxyDefinition {
        protocol: "anytls".into(),
        server: None,
        port: None,
        positional: vec![],
        parameters: vec![],
    };
    let presentation = proxy_editor_presentation(&definition).unwrap();
    assert_eq!(presentation.parameter_choices["obfs"], ["wss-tls"]);
    assert_eq!(presentation.default_values["reuse"], "true");
    assert_eq!(presentation.default_values["udp-relay"], "true");
    assert!(definition.parameters.is_empty());
}

#[test]
fn anytls_cdn_rejects_partial_unknown_and_injected_carriers() {
    for suffix in [
        "obfs=unknown",
        "obfs=wss-tls",
        "obfs-host=cdn.example.test",
        "obfs-uri=/carrier",
        "obfs=wss-tls, obfs-host=cdn.example.test",
        "obfs=wss-tls, obfs-uri=/carrier",
        "obfs=wss-tls, obfs-host=cdn.example.test, obfs-uri=relative",
    ] {
        let source =
            format!("[Proxy]\nMock = anytls, 192.0.2.1, 443, password=mock-secret, {suffix}\n");
        let profile = parse_str(&source, &ParseOptions::default()).unwrap();
        assert!(
            !validate_proxies(&profile, false, true).is_empty(),
            "{suffix}"
        );
    }
    for (host, path) in [
        ("cdn.example.test:443", "/carrier"),
        ("mock-secret\r\nX-Test: value", "/"),
        ("cdn.example.test", "/mock-secret\r\nInjected: value"),
        ("cdn.example.test", "/carrier#mock-secret"),
    ] {
        let error = AnyTlsCdn::parse(Some("wss-tls"), Some(host), Some(path)).unwrap_err();
        assert!(!error.contains("mock-secret"));
    }
    assert_eq!(AnyTlsCdn::parse(None, None, None).unwrap(), None);
    let path = "/raw/../carrier?x=%2F&x=2";
    assert_eq!(
        AnyTlsCdn::parse(Some("wss-tls"), Some("cdn.example.test"), Some(path))
            .unwrap()
            .unwrap()
            .path,
        path
    );
    let cdn = AnyTlsCdn::parse(
        Some("wss-tls"),
        Some("cdn.example.test"),
        Some("/mock-secret?route=1"),
    )
    .unwrap()
    .unwrap();
    assert!(!format!("{cdn:?}").contains("mock-secret"));
}
