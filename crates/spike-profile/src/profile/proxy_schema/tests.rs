use super::*;
use crate::profile::parse::{ParseOptions, parse_str};

#[test]
fn reality_schema_validates_authentication_and_editor_choices() {
    let base = "Mock = vless, 192.0.2.1, 443, username=mock-user, sni=cover.example.test, reality-public-key=CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk";
    for suffix in [
        "",
        ", tls=YES, ws=off, reality-short-id=0102, client-fingerprint=chrome133, alpn=h2|http/1.1",
    ] {
        let profile = parse_str(
            &format!("[Proxy]\n{base}{suffix}\n"),
            &ParseOptions::default(),
        )
        .unwrap();
        let diagnostics = validate_proxies(&profile, false, true);
        assert!(diagnostics.is_empty(), "{diagnostics:?}");
    }
    for suffix in [
        ", reality-short-id=1",
        ", reality-short-id=mock-secret",
        ", reality-mldsa65-verify=mock-verify-key",
        ", tls=false",
        ", ws=true",
        ", alpn=h2",
        ", skip-cert-verify=true",
        ", client-cert=mock-secret",
        ", client-fingerprint=firefox",
    ] {
        let profile = parse_str(
            &format!("[Proxy]\n{base}{suffix}\n"),
            &ParseOptions::default(),
        )
        .unwrap();
        let diagnostics = validate_proxies(&profile, false, true);
        assert!(!diagnostics.is_empty(), "{suffix}");
        assert!(
            diagnostics
                .iter()
                .all(|d| !d.message.contains("mock-secret"))
        );
    }
    assert_eq!(
        proxy_parameter_choices("client-fingerprint"),
        Some(&["auto", "apple-26", "chromium-155", "none"][..])
    );
}

#[test]
fn client_fingerprint_is_a_common_tls_parameter() {
    let accepted = [
        "Mock = https, 192.0.2.1, 443, client-fingerprint=Apple-26",
        "Mock = trojan, 192.0.2.1, 443, password=mock-password, client-fingerprint=none",
        "Mock = vless, 192.0.2.1, 443, username=mock-user, tls=true, client-fingerprint=chromium-155",
        "Mock = vmess, 192.0.2.1, 443, username=mock-user, client-fingerprint=auto",
        "Mock = anytls, 192.0.2.1, 443, password=mock-password, client-fingerprint=chrome",
        "Mock = ss, 192.0.2.1, 443, encrypt-method=aes-128-gcm, password=mock-password, client-fingerprint=auto",
    ];
    for line in accepted {
        let profile = parse_str(&format!("[Proxy]\n{line}\n"), &ParseOptions::default()).unwrap();
        let diagnostics = validate_proxies(&profile, false, true);
        assert!(diagnostics.is_empty(), "{line}: {diagnostics:?}");
    }
    let profile = parse_str(
        "[Proxy]\nMock = https, 192.0.2.1, 443, client-fingerprint=firefox\n",
        &ParseOptions::default(),
    )
    .unwrap();
    assert!(!validate_proxies(&profile, false, true).is_empty());

    let fields = |name| proxy_editor_parameters(name).unwrap().0;
    for name in [
        "https",
        "socks5-tls",
        "trojan",
        "anytls",
        "vless",
        "vmess",
        "h2-connect",
        "trust-tunnel",
    ] {
        assert!(fields(name).contains(&"client-fingerprint"), "{name}");
    }
    for name in [
        "http",
        "socks5",
        "ss",
        "snell",
        "ssh",
        "tuic",
        "tuic-v5",
        "hysteria2",
        "masque",
        "wireguard",
    ] {
        assert!(!fields(name).contains(&"client-fingerprint"), "{name}");
    }
    let definition = ProxyDefinition {
        protocol: "trojan".into(),
        server: None,
        port: None,
        positional: Vec::new(),
        parameters: Vec::new(),
    };
    let presentation = proxy_editor_presentation(&definition).unwrap();
    assert_eq!(
        presentation.default_values.get("client-fingerprint"),
        Some(&"auto")
    );
    assert_eq!(
        presentation.parameter_choices.get("client-fingerprint"),
        Some(&&["auto", "apple-26", "chromium-155", "none"][..])
    );
}

#[test]
fn parse_http_positional() {
    let p = parse_proxy_body("http, 1.2.3.4, 443, username, password").unwrap();
    assert_eq!(p.type_name, "http");
    assert_eq!(p.server.as_deref(), Some("1.2.3.4"));
    assert_eq!(p.port, Some(443));
    assert_eq!(
        p.params.get("username").map(String::as_str),
        Some("username")
    );
}

#[test]
fn interface_editor_choices_preserve_existing_boolean_spellings() {
    for key in ["allow-other-interface", "DNS-FOLLOW-INTERFACE"] {
        assert_eq!(proxy_parameter_choices(key), Some(&["true", "false"][..]));
    }
    let parsed = parse_proxy_body(
        "direct, interface=mock0, allow-other-interface=YES, dns-follow-interface=on",
    )
    .unwrap();
    assert_eq!(parsed.params["allow-other-interface"], "YES");
    assert_eq!(parsed.params["dns-follow-interface"], "on");
    assert_eq!(proxy_parameter_choices("custom"), None);
}

#[test]
fn boolean_editor_choices_do_not_normalize_existing_declarations() {
    for key in [
        "no-error-alert",
        "tfo",
        "tls",
        "skip-cert-verify",
        "skip-server-cert-verify",
        "skip-common-name-verify",
    ] {
        assert_eq!(proxy_parameter_choices(key), Some(&["true", "false"][..]));
        assert_eq!(
            proxy_parameter_choices(&key.to_ascii_uppercase()),
            Some(&["true", "false"][..])
        );
        for value in ["true", "false", "YES", "no", "on", "off", "1", "0"] {
            let parsed =
                parse_proxy_body(&format!("https, proxy.example.test, 443, {key}={value}"))
                    .unwrap();
            assert_eq!(parsed.params[key], value);
        }
    }
    assert_eq!(proxy_parameter_choices("hybrid"), None);
}

#[test]
fn parse_ss_required() {
    let p =
        parse_proxy_body("ss, 1.2.3.4, 8000, encrypt-method=chacha20-ietf-poly1305, password=abcd")
            .unwrap();
    assert_eq!(p.params.get("password").map(String::as_str), Some("abcd"));
    let schema = lookup_proxy_type("ss").unwrap();
    for req in schema.required_params {
        assert!(
            p.params.contains_key(*req) || p.params.keys().any(|k| k.eq_ignore_ascii_case(req))
        );
    }
}

#[test]
fn parse_wireguard() {
    let p = parse_proxy_body("wireguard, section-name=office-wg").unwrap();
    assert_eq!(
        p.params.get("section-name").map(String::as_str),
        Some("office-wg")
    );
    assert!(p.server.is_none());
}

#[test]
fn external_preserves_repeated_arguments_and_addresses() {
    let parsed = parse_proxy_body(
        "external, exec=/opt/mock-helper, args=-c, args=/tmp/mock.conf, local-port=1080, addresses=203.0.113.10, addresses=2001:db8::10, udp-relay=true",
    )
    .unwrap();
    let values = |name: &str| {
        parsed
            .ordered_params
            .iter()
            .filter(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
            .collect::<Vec<_>>()
    };
    assert_eq!(values("args"), ["-c", "/tmp/mock.conf"]);
    assert_eq!(values("addresses"), ["203.0.113.10", "2001:db8::10"]);
}

#[test]
fn parse_quoted_proxy_values_and_escapes() {
    let p = parse_proxy_body(
        r#"trojan, "proxy.example.com", 443, password="a,b\"c\\d", sni="m.ctrip.com""#,
    )
    .unwrap();
    assert_eq!(p.server.as_deref(), Some("proxy.example.com"));
    assert_eq!(
        p.params.get("password").map(String::as_str),
        Some("a,b\"c\\d")
    );
    assert_eq!(p.params.get("sni").map(String::as_str), Some("m.ctrip.com"));
}

#[test]
fn parse_quoted_positional_credentials() {
    let p = parse_proxy_body(r#"http, 1.2.3.4, 443, "user=name", "p,ass\"word""#).unwrap();
    assert_eq!(
        p.params.get("username").map(String::as_str),
        Some("user=name")
    );
    assert_eq!(
        p.params.get("password").map(String::as_str),
        Some("p,ass\"word")
    );
}

#[test]
fn reject_unterminated_quoted_proxy_value() {
    let error = parse_proxy_body(r#"ss, 1.2.3.4, 443, password="secret"#).unwrap_err();
    assert!(error.contains("unterminated quoted proxy value"));
}

#[test]
fn validate_missing_ss_password() {
    let profile = parse_str(
        "[Proxy]\nBad = ss, 1.2.3.4, 8000, encrypt-method=aes-128-gcm\n[Rule]\nFINAL,Bad\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let diags = validate_proxies(&profile, false, true);
    assert!(diags.iter().any(|d| d.message.contains("password")));
}

#[test]
fn shadowsocks_none_does_not_require_password() {
    let profile = parse_str(
        "[Proxy]\nPlain = ss, 192.0.2.1, 8388, encrypt-method=none\n",
        &ParseOptions::default(),
    )
    .unwrap();
    let diags = validate_proxies(&profile, false, true);
    assert!(diags.is_empty(), "{diags:#?}");
}

#[test]
fn validates_sip003_parameter_combinations() {
    let profile = parse_str(
        "[Proxy]\n\
         Plugin = ss, 192.0.2.1, 8388, encrypt-method=aes-128-gcm, password=mock-secret, plugin=mock-plugin, plugin-opts=mode=ws\n\
         Missing = ss, 192.0.2.1, 8388, encrypt-method=aes-128-gcm, password=mock-secret, plugin-opts=mode=ws\n\
         Stacked = ss, 192.0.2.1, 8388, encrypt-method=aes-128-gcm, password=mock-secret, plugin=mock-plugin, obfs=http\n\
         Udp = ss, 192.0.2.1, 8388, encrypt-method=aes-128-gcm, password=mock-secret, plugin=mock-plugin, udp-relay=true\n",
        &ParseOptions::default(),
    )
    .unwrap();
    let diags = validate_proxies(&profile, false, true);
    assert!(!diags.iter().any(|diag| diag.message.contains("Plugin")));
    assert!(diags.iter().any(|diag| diag.message.contains("Missing")));
    assert!(diags.iter().any(|diag| diag.message.contains("Stacked")));
    assert!(diags.iter().any(|diag| diag.message.contains("Udp")));
}

#[test]
fn validate_unknown_param() {
    let profile = parse_str(
        "[Proxy]\nA = http, 1.2.3.4, 80, not-a-real-param=1\n[Rule]\nFINAL,A\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let diags = validate_proxies(&profile, false, true);
    assert!(diags.iter().any(|d| d.message.contains("not-a-real-param")));
}

#[test]
fn validate_trust_tunnel_requires_nonempty_credentials() {
    let profile = parse_str(
        "[Proxy]\n\
Valid = trust-tunnel, 192.0.2.1, 443, username=mock-user, password=mock-pass\n\
MissingUser = trust-tunnel, 192.0.2.1, 443, password=mock-pass\n\
MissingPassword = trust-tunnel, 192.0.2.1, 443, username=mock-user\n\
EmptyUser = trust-tunnel, 192.0.2.1, 443, username=, password=mock-pass\n\
EmptyPassword = trust-tunnel, 192.0.2.1, 443, username=mock-user, password=\n\
AnonymousH2 = h2-connect, 192.0.2.1, 443\n\
[Rule]\nFINAL,Valid\n",
        &ParseOptions::default(),
    )
    .unwrap();
    let diags = validate_proxies(&profile, false, true);
    for valid in ["Valid", "AnonymousH2"] {
        assert!(
            !diags.iter().any(|diag| diag.message.contains(valid)),
            "{valid} should remain valid: {diags:?}"
        );
    }
    for invalid in [
        "MissingUser",
        "MissingPassword",
        "EmptyUser",
        "EmptyPassword",
    ] {
        assert!(
            diags.iter().any(|diag| diag.message.contains(invalid)),
            "expected credential diagnostic for {invalid}: {diags:?}"
        );
    }
}

#[test]
fn trust_tunnel_accepts_boolean_h3_only() {
    let profile = crate::profile::parse_str(
        "[Proxy]\n\
         Quic = trust-tunnel, proxy.example.test, 443, username=mock-user, password=mock-pass, h3=true\n\
         Invalid = trust-tunnel, proxy.example.test, 443, username=mock-user, password=mock-pass, h3=maybe\n\
         WrongType = h2-connect, proxy.example.test, 443, h3=true\n",
        &crate::profile::ParseOptions::default(),
    )
    .unwrap();
    let diagnostics = validate_proxies(&profile, true, true);
    assert!(diagnostics.iter().all(|diagnostic| {
        diagnostic.message.contains("Invalid") || diagnostic.message.contains("WrongType")
    }));
    assert!(diagnostics.iter().any(|diagnostic| {
        diagnostic.message.contains("Invalid") && diagnostic.message.contains("expects boolean")
    }));
    assert!(diagnostics.iter().any(|diagnostic| {
        diagnostic.message.contains("WrongType")
            && diagnostic.message.contains("unknown parameter `h3`")
    }));
}

#[test]
fn trust_tunnel_client_random_rules_are_exclusive_and_scoped() {
    let profile = crate::profile::parse_str(
        "[Proxy]\n\
         Key = trust-tunnel, proxy.example.test, 443, username=mock-user, password=mock-pass, client-random-auth-key=00ff\n\
         Prefix = trust-tunnel, proxy.example.test, 443, username=mock-user, password=mock-pass, client-random-prefix=aa/f0\n\
         Both = trust-tunnel, proxy.example.test, 443, username=mock-user, password=mock-pass, client-random-auth-key=00ff, client-random-prefix=aa\n\
         WrongType = h2-connect, proxy.example.test, 443, client-random-prefix=aa\n",
        &crate::profile::ParseOptions::default(),
    )
    .unwrap();
    let diagnostics = validate_proxies(&profile, true, true);
    assert!(diagnostics.iter().all(|diagnostic| {
        diagnostic.message.contains("Both") || diagnostic.message.contains("WrongType")
    }));
    assert!(diagnostics.iter().any(|diagnostic| {
        diagnostic.message.contains("Both")
            && diagnostic.message.contains("cannot be used together")
    }));
    assert!(diagnostics.iter().any(|diagnostic| {
        diagnostic.message.contains("WrongType")
            && diagnostic
                .message
                .contains("unknown parameter `client-random-prefix`")
    }));
}

#[test]
fn masque_accepts_optional_auth_and_hopping_parameters() {
    let profile = crate::profile::parse_str(
        "[Proxy]\n\
         Anonymous = masque, proxy.example.test, 443\n\
         Authenticated = masque, proxy.example.test, 443, username=mock-user, password=mock-pass, port-hopping=5443;6443, port-hopping-interval=15\n",
        &crate::profile::ParseOptions::default(),
    )
    .unwrap();
    assert!(validate_proxies(&profile, true, true).is_empty());
}

#[test]
fn websocket_headers_validate_without_exposing_values() {
    let profile = parse_str(
        "[Proxy]\nValid = trojan, proxy.example.test, 443, password=mock-pass, ws=true, ws-headers=Host:cover.example.test|Cookie:a=1;b=2\nInvalid = vmess, proxy.example.test, 443, username=00000000-0000-0000-0000-000000000001, ws=true, ws-headers=Sec-WebSocket-Key:mock-secret\n",
        &ParseOptions::default(),
    ).unwrap();
    let diagnostics = validate_proxies(&profile, true, true);
    assert!(
        !diagnostics
            .iter()
            .any(|diagnostic| diagnostic.message.contains("`Valid`"))
    );
    assert!(
        diagnostics
            .iter()
            .any(|diagnostic| diagnostic.message.contains("handshake control headers"))
    );
    assert!(
        diagnostics
            .iter()
            .all(|diagnostic| !diagnostic.message.contains("mock-secret"))
    );
}

#[test]
fn editor_fields_distinguish_http_tls_and_vmess_credentials() {
    let (http, advanced) = proxy_editor_parameters("HTTP").unwrap();
    assert!(http.contains(&"username") && http.contains(&"password"));
    assert!(!http.contains(&"sni") && !http.contains(&"client-cert"));
    assert!(!http.contains(&"shadow-tls-password"));
    assert!(advanced.contains(&"shadow-tls-password"));
    for key in ["test-timeout", "test-udp", "hybrid", "ecn"] {
        assert!(!http.contains(&key));
        assert!(advanced.contains(&key));
    }
    for key in [
        "test-url",
        "interface",
        "ip-version",
        "tos",
        "tfo",
        "no-error-alert",
        "always-use-connect",
    ] {
        assert!(http.contains(&key));
    }
    let (https, _) = proxy_editor_parameters("https").unwrap();
    assert!(https.contains(&"sni") && https.contains(&"client-cert"));
    let (vmess, _) = proxy_editor_parameters("vmess").unwrap();
    assert!(vmess.contains(&"username") && !vmess.contains(&"password"));
    assert!(vmess.contains(&"tls") && vmess.contains(&"ws-headers"));
    let (vless, _) = proxy_editor_parameters("vless").unwrap();
    assert!(vless.contains(&"username") && !vless.contains(&"password"));
    assert!(vless.contains(&"tls") && vless.contains(&"ws-http-upgrade"));
    assert_eq!(
        proxy_editor_parameter_choices("vless", "ws-http-upgrade"),
        Some(&["true", "false"][..])
    );
    assert!(proxy_editor_parameters("unknown-protocol").is_none());
}

#[test]
fn editor_ip_version_default_is_scoped_and_preserves_declarations() {
    for schema in PROXY_TYPES {
        for value in [None, Some(""), Some("dual"), Some("prefer-v6")] {
            let definition = ProxyDefinition {
                protocol: schema.name.to_ascii_uppercase(),
                server: None,
                port: None,
                positional: Vec::new(),
                parameters: value
                    .map(|value| vec![("IP-VERSION".into(), value.into())])
                    .unwrap_or_default(),
            };
            let original = definition.clone();
            let presentation = proxy_editor_presentation(&definition).unwrap();
            let has_field = presentation
                .editor_parameters
                .as_ref()
                .is_some_and(|fields| fields.contains(&"ip-version"));
            assert_eq!(
                presentation.default_values.get("ip-version").copied(),
                has_field.then_some("dual")
            );
            assert_eq!(definition, original);
        }
    }
}

#[test]
fn editor_optional_credentials_are_protocol_scoped_and_do_not_change_drafts() {
    for schema in PROXY_TYPES {
        let definition = ProxyDefinition {
            protocol: schema.name.to_ascii_uppercase(),
            server: None,
            port: None,
            positional: vec!["mock-user".into(), "mock-pass".into()],
            parameters: vec![("PASSWORD".into(), String::new())],
        };
        let original = definition.clone();
        let presentation = proxy_editor_presentation(&definition).unwrap();
        let expected = match schema.name {
            "http" | "https" | "h2-connect" | "masque" | "socks5" | "socks5-tls" => {
                vec!["username", "password"]
            }
            "ssh" => vec!["password"],
            _ => Vec::new(),
        };
        assert_eq!(presentation.optional_credentials, expected);
        assert_eq!(definition, original);
    }
}

#[test]
fn editor_fields_follow_socks5_and_password_protocol_semantics() {
    for protocol in ["socks5", "socks5-tls", "trojan", "anytls"] {
        let (fields, advanced) = proxy_editor_parameters(protocol).unwrap();
        assert!(fields.contains(&"password"));
        assert_eq!(fields.contains(&"username"), protocol.starts_with("socks5"));
        assert_eq!(
            fields.contains(&"udp-relay"),
            protocol.starts_with("socks5") || protocol == "anytls"
        );
        assert_eq!(fields.contains(&"client-cert"), protocol != "socks5");
        assert_eq!(fields.contains(&"ws-headers"), protocol == "trojan");
        assert_eq!(fields.contains(&"reuse"), protocol == "anytls");
        assert!(advanced.contains(&"shadow-tls-password"));
        assert_eq!(fields.iter().collect::<BTreeSet<_>>().len(), fields.len());
    }
    let (fields, _) = proxy_editor_parameters("socks5-tls").unwrap();
    assert!(fields.contains(&"skip-cert-verify"));
    assert!(!fields.contains(&"skip-server-cert-verify"));
}

#[test]
fn editor_choices_scope_vmess_encryption_without_narrowing_parser_values() {
    assert_eq!(
        proxy_editor_parameter_choices("VMESS", "ENCRYPT-METHOD"),
        Some(&["aes-128-gcm", "chacha20-ietf-poly1305"][..])
    );
    let choices = proxy_editor_parameter_choices("ss", "encrypt-method").unwrap();
    assert!(choices.contains(&"none"));
    assert!(choices.contains(&"2022-blake3-chacha20-poly1305"));
    assert!(!choices.contains(&"auto"));
    assert_eq!(
        proxy_editor_parameter_choices("vmess", "ws"),
        Some(&["true", "false"][..])
    );
    assert!(proxy_editor_parameter_choices("unknown", "encrypt-method").is_none());
    assert!(
        param_enum_values("encrypt-method")
            .unwrap()
            .contains(&"auto")
    );
}

#[test]
fn editor_fields_scope_shadowsocks_credentials_and_extensions() {
    let (fields, advanced) = proxy_editor_parameters("ss").unwrap();
    for key in [
        "password",
        "encrypt-method",
        "udp-relay",
        "udp-port",
        "obfs",
        "obfs-host",
        "obfs-uri",
    ] {
        assert!(fields.contains(&key));
    }
    for key in [
        "username",
        "psk",
        "sni",
        "client-cert",
        "skip-cert-verify",
        "alpn",
        "plugin",
        "plugin-opts",
    ] {
        assert!(!fields.contains(&key));
    }
    for key in [
        "plugin",
        "plugin-opts",
        "shadow-tls-password",
        "shadow-tls-sni",
        "shadow-tls-version",
    ] {
        assert!(advanced.contains(&key));
    }
    assert_eq!(fields.iter().collect::<BTreeSet<_>>().len(), fields.len());
}

#[test]
fn editor_snell_presentation_follows_versions_without_materializing_defaults() {
    for declared in [
        None,
        Some("1"),
        Some("2"),
        Some("3"),
        Some("4"),
        Some("5"),
        Some("6"),
    ] {
        let definition = ProxyDefinition {
            protocol: "snell".into(),
            server: None,
            port: None,
            positional: Vec::new(),
            parameters: declared
                .map(|value| vec![("version".into(), value.into())])
                .unwrap_or_default(),
        };
        let version = declared.unwrap_or("1").parse::<u8>().unwrap();
        let before = definition.clone();
        let presentation = proxy_editor_presentation(&definition).unwrap();
        let fields = presentation.editor_parameters.unwrap();
        assert!(fields.contains(&"psk"));
        for key in [
            "username",
            "password",
            "sni",
            "client-cert",
            "skip-cert-verify",
        ] {
            assert!(!fields.contains(&key));
        }
        assert_eq!(fields.contains(&"obfs"), version < 6);
        assert_eq!(fields.contains(&"reuse"), version >= 4);
        assert_eq!(fields.contains(&"udp-port"), version >= 3);
        assert_eq!(fields.contains(&"mode"), version == 6);
        assert_eq!(fields.contains(&"user-key"), version == 6);
        let obfs: &[&str] = match version {
            1..=3 => &["http", "tls"],
            4 => &["http", "ech-tls"],
            5 => &["http"],
            _ => &[],
        };
        assert_eq!(presentation.parameter_choices["obfs"], obfs);
        assert_eq!(presentation.default_values["version"], "1");
        assert_eq!(presentation.refresh_parameters, ["version", "obfs"]);
        assert_eq!(definition, before);
    }
}

#[test]
fn editor_ssh_fields_distinguish_keystore_authentication_from_tls() {
    let (fields, advanced) = proxy_editor_parameters("SSH").unwrap();
    for key in [
        "username",
        "password",
        "private-key",
        "idle-timeout",
        "server-fingerprint",
        "underlying-proxy",
        "test-url",
    ] {
        assert!(fields.contains(&key));
    }
    for key in [
        "tls",
        "sni",
        "client-cert",
        "skip-cert-verify",
        "alpn",
        "udp-relay",
    ] {
        assert!(!fields.contains(&key));
    }
    assert_eq!(advanced, ["hybrid", "ecn", "test-timeout", "test-udp"]);
    for key in &advanced {
        assert!(!fields.contains(key));
    }
    assert_eq!(fields.iter().collect::<BTreeSet<_>>().len(), fields.len());
}

#[test]
fn editor_tuic_fields_follow_versioned_auth_and_quic_defaults() {
    for name in ["tuic", "tuic-v5"] {
        let definition = ProxyDefinition {
            protocol: name.into(),
            server: None,
            port: None,
            positional: Vec::new(),
            parameters: vec![
                ("alpn".into(), "custom".into()),
                ("token".into(), "mock-secret".into()),
            ],
        };
        let before = definition.clone();
        let presentation = proxy_editor_presentation(&definition).unwrap();
        let fields = presentation.editor_parameters.unwrap();
        assert_eq!(fields.contains(&"token"), name == "tuic");
        assert_eq!(fields.contains(&"uuid"), name == "tuic-v5");
        assert_eq!(fields.contains(&"password"), name == "tuic-v5");
        for key in ["username", "tls", "udp-relay", "shadow-tls-password"] {
            assert!(!fields.contains(&key));
        }
        for key in [
            "alpn",
            "sni",
            "skip-cert-verify",
            "client-cert",
            "port-hopping",
            "port-hopping-interval",
            "underlying-proxy",
            "ecn",
        ] {
            assert!(fields.contains(&key));
        }
        assert!(presentation.advanced_editor_parameters.unwrap().is_empty());
        assert_eq!(fields.iter().collect::<BTreeSet<_>>().len(), fields.len());
        assert_eq!(presentation.default_values["alpn"], "h3");
        assert_eq!(presentation.default_values["port-hopping-interval"], "30");
        assert_eq!(definition, before);
    }
}

#[test]
fn editor_named_tunnel_fields_exclude_physical_binding_credentials_and_tls() {
    for protocol in ["wireguard", "tailscale"] {
        let definition = ProxyDefinition {
            protocol: protocol.into(),
            server: None,
            port: None,
            positional: Vec::new(),
            parameters: vec![
                ("section-name".into(), "mock-tunnel".into()),
                ("interface".into(), "mock0".into()),
            ],
        };
        let before = definition.clone();
        let presentation = proxy_editor_presentation(&definition).unwrap();
        let fields = presentation.editor_parameters.unwrap();
        for key in [
            "section-name",
            "underlying-proxy",
            "test-url",
            "test-timeout",
            "test-udp",
            "ecn",
            "block-quic",
        ] {
            assert!(fields.contains(&key));
        }
        // Tailscale relays over DERP through its own interface; WireGuard
        // does not bind one.
        for key in ["interface", "allow-other-interface", "dns-follow-interface"] {
            assert_eq!(
                fields.contains(&key),
                protocol == "tailscale",
                "{protocol} {key}"
            );
        }
        for key in [
            "username",
            "password",
            "client-cert",
            "sni",
            "shadow-tls-password",
            "udp-relay",
        ] {
            assert!(!fields.contains(&key));
        }
        assert!(presentation.advanced_editor_parameters.unwrap().is_empty());
        assert!(presentation.repeatable_parameters.is_empty());
        assert_eq!(
            presentation.default_values,
            BTreeMap::from([("ip-version", "dual")])
        );
        assert_eq!(definition, before);
    }
}

#[test]
fn editor_named_tunnel_reference_matches_runtime_parameter_precedence() {
    let cases = [
        (vec![], None),
        (vec![("section-name", "mock-single")], Some("mock-single")),
        (
            vec![
                ("section-name", "mock-first"),
                ("section-name", "mock-last"),
            ],
            Some("mock-last"),
        ),
        (
            vec![
                ("SECTION-NAME", "mock-upper"),
                ("section-name", "mock-lower"),
            ],
            Some("mock-upper"),
        ),
        (
            vec![
                ("section-name", "mock-lower"),
                ("SECTION-NAME", "mock-upper"),
            ],
            Some("mock-upper"),
        ),
        (
            vec![("SECTION-NAME", ""), ("section-name", "mock-lower")],
            None,
        ),
    ];
    for protocol in ["WIREGUARD", "TailScale", "http"] {
        for (parameters, expected) in &cases {
            let definition = ProxyDefinition {
                protocol: protocol.into(),
                server: None,
                port: None,
                positional: Vec::new(),
                parameters: parameters
                    .iter()
                    .map(|(key, value)| ((*key).into(), (*value).into()))
                    .collect(),
            };
            let before = definition.clone();
            let presentation = proxy_editor_presentation(&definition).unwrap();
            assert_eq!(
                presentation.effective_section_name.as_deref(),
                if protocol == "http" { None } else { *expected }
            );
            assert_eq!(definition, before);
        }
    }
}

#[test]
fn editor_masque_fields_scope_optional_auth_tls_and_advanced_port_hopping() {
    let definition = ProxyDefinition {
        protocol: "MASQUE".into(),
        server: Some("proxy.example.test".into()),
        port: Some(443),
        positional: Vec::new(),
        parameters: Vec::new(),
    };
    let presentation = proxy_editor_presentation(&definition).unwrap();
    let fields = presentation.editor_parameters.unwrap();
    for key in [
        "username",
        "password",
        "sni",
        "client-cert",
        "server-cert-fingerprint-sha256",
        "test-url",
    ] {
        assert!(fields.contains(&key));
    }
    for key in [
        "udp-relay",
        "tls",
        "headers",
        "max-streams",
        "token",
        "uuid",
        "port-hopping",
        "port-hopping-interval",
        "shadow-tls-password",
    ] {
        assert!(!fields.contains(&key));
    }
    assert_eq!(
        presentation.advanced_editor_parameters.unwrap(),
        ["port-hopping", "port-hopping-interval"]
    );
    assert_eq!(
        presentation.default_values,
        BTreeMap::from([("ip-version", "dual"), ("port-hopping-interval", "30")])
    );
    assert!(presentation.repeatable_parameters.is_empty());
    assert!(definition.parameters.is_empty());
}

#[test]
fn editor_external_fields_expose_ordered_repeatable_arguments_and_addresses() {
    let definition = ProxyDefinition {
        protocol: "external".into(),
        server: None,
        port: None,
        positional: Vec::new(),
        parameters: vec![
            ("args".into(), "mock-first".into()),
            ("custom".into(), "mock-value".into()),
            ("args".into(), "".into()),
            ("addresses".into(), "203.0.113.10".into()),
        ],
    };
    let before = definition.clone();
    let presentation = proxy_editor_presentation(&definition).unwrap();
    let fields = presentation.editor_parameters.unwrap();
    for key in [
        "exec",
        "local-port",
        "args",
        "addresses",
        "udp-relay",
        "interface",
        "test-url",
    ] {
        assert!(fields.contains(&key));
    }
    for key in [
        "username",
        "password",
        "sni",
        "client-cert",
        "shadow-tls-password",
    ] {
        assert!(!fields.contains(&key));
    }
    assert_eq!(presentation.repeatable_parameters, ["args", "addresses"]);
    assert!(presentation.advanced_editor_parameters.unwrap().is_empty());
    assert_eq!(
        presentation.default_values,
        BTreeMap::from([("ip-version", "dual")])
    );
    assert_eq!(definition, before);
}

#[test]
fn editor_builtin_aliases_scope_egress_and_testing_without_proxy_credentials() {
    for protocol in [
        "DIRECT",
        "reject",
        "reject-drop",
        "reject-no-drop",
        "reject-tinygif",
    ] {
        let definition = ProxyDefinition {
            protocol: protocol.into(),
            server: None,
            port: None,
            positional: Vec::new(),
            parameters: vec![("custom".into(), "mock-value".into())],
        };
        let before = definition.clone();
        let presentation = proxy_editor_presentation(&definition).unwrap();
        let fields = presentation.editor_parameters.unwrap();
        assert_eq!(
            fields,
            [
                "interface",
                "allow-other-interface",
                "dns-follow-interface",
                "ip-version",
                "tfo",
                "tos",
                "block-quic",
                "test-url",
                "test-timeout",
                "test-udp"
            ]
        );
        assert!(presentation.advanced_editor_parameters.unwrap().is_empty());
        assert_eq!(
            presentation.default_values,
            BTreeMap::from([("ip-version", "dual")])
        );
        assert_eq!(definition, before);
    }
}

#[test]
fn editor_trust_tunnel_fields_scope_required_auth_and_h3_extension() {
    let definition = ProxyDefinition {
        protocol: "Trust-Tunnel".into(),
        server: None,
        port: None,
        positional: Vec::new(),
        parameters: vec![("h3".into(), "true".into())],
    };
    let before = definition.clone();
    let presentation = proxy_editor_presentation(&definition).unwrap();
    let fields = presentation.editor_parameters.unwrap();
    for key in [
        "username",
        "password",
        "headers",
        "max-streams",
        "sni",
        "client-cert",
        "alpn",
    ] {
        assert!(fields.contains(&key));
    }
    for key in [
        "h3",
        "udp-relay",
        "tls",
        "always-use-connect",
        "token",
        "uuid",
        "shadow-tls-password",
    ] {
        assert!(!fields.contains(&key));
    }
    assert_eq!(fields.iter().collect::<BTreeSet<_>>().len(), fields.len());
    assert!(
        presentation
            .advanced_editor_parameters
            .unwrap()
            .contains(&"h3")
    );
    assert_eq!(
        presentation.default_values,
        BTreeMap::from([
            ("client-fingerprint", "auto"),
            ("ip-version", "dual"),
            ("max-streams", "3")
        ])
    );
    assert_eq!(definition, before);
}

#[test]
fn editor_h2_connect_fields_distinguish_optional_auth_and_udp_extension() {
    let definition = ProxyDefinition {
        protocol: "H2-CONNECT".into(),
        server: None,
        port: None,
        positional: Vec::new(),
        parameters: vec![("udp-relay".into(), "true".into())],
    };
    let before = definition.clone();
    let presentation = proxy_editor_presentation(&definition).unwrap();
    let fields = presentation.editor_parameters.unwrap();
    for key in [
        "username",
        "password",
        "headers",
        "max-streams",
        "sni",
        "alpn",
        "client-cert",
    ] {
        assert!(fields.contains(&key));
    }
    for key in [
        "tls",
        "always-use-connect",
        "udp-relay",
        "shadow-tls-password",
    ] {
        assert!(!fields.contains(&key));
    }
    let advanced = presentation.advanced_editor_parameters.unwrap();
    assert!(advanced.contains(&"udp-relay"));
    assert!(advanced.contains(&"shadow-tls-password"));
    assert_eq!(fields.iter().collect::<BTreeSet<_>>().len(), fields.len());
    assert_eq!(
        presentation.default_values,
        BTreeMap::from([
            ("client-fingerprint", "auto"),
            ("ip-version", "dual"),
            ("max-streams", "3")
        ])
    );
    assert_eq!(definition, before);
}

#[test]
fn editor_hysteria2_fields_scope_auth_obfuscation_and_bandwidth() {
    let definition = ProxyDefinition {
        protocol: "hysteria2".into(),
        server: None,
        port: None,
        positional: Vec::new(),
        parameters: vec![
            ("password".into(), "mock-pass".into()),
            ("salamander-password".into(), "mock-secret".into()),
            ("gecko-password".into(), "mock-secret".into()),
            ("upload-bandwidth".into(), "20".into()),
        ],
    };
    let before = definition.clone();
    let presentation = proxy_editor_presentation(&definition).unwrap();
    let fields = presentation.editor_parameters.unwrap();
    for key in [
        "password",
        "download-bandwidth",
        "salamander-password",
        "gecko-password",
        "port-hopping",
        "port-hopping-interval",
        "alpn",
        "sni",
        "client-cert",
    ] {
        assert!(fields.contains(&key));
    }
    for key in [
        "username",
        "tls",
        "udp-relay",
        "upload-bandwidth",
        "shadow-tls-password",
    ] {
        assert!(!fields.contains(&key));
    }
    assert_eq!(
        presentation.advanced_editor_parameters.unwrap(),
        ["upload-bandwidth"]
    );
    assert_eq!(fields.iter().collect::<BTreeSet<_>>().len(), fields.len());
    assert_eq!(presentation.default_values["alpn"], "h3");
    assert_eq!(presentation.default_values["port-hopping-interval"], "30");
    assert!(
        !presentation
            .default_values
            .contains_key("download-bandwidth")
    );
    assert_eq!(definition, before);
}

#[test]
fn editor_snell_presentation_matches_runtime_parameter_precedence() {
    for (parameters, mode, obfs) in [
        (vec![("version", "4"), ("version", "6")], true, false),
        (vec![("version", "6"), ("VERSION", "4")], false, true),
        (
            vec![("version", "4"), ("VERSION", "6"), ("version", "2")],
            true,
            false,
        ),
        (vec![("version", "01")], false, true),
        (vec![("version", "")], false, false),
        (vec![("version", "invalid")], false, false),
        (vec![("version", "7")], false, false),
    ] {
        let definition = ProxyDefinition {
            protocol: "snell".into(),
            server: None,
            port: None,
            positional: Vec::new(),
            parameters: parameters
                .into_iter()
                .map(|(key, value)| (key.into(), value.into()))
                .collect(),
        };
        let fields = proxy_editor_presentation(&definition)
            .unwrap()
            .editor_parameters
            .unwrap();
        assert_eq!(fields.contains(&"mode"), mode);
        assert_eq!(fields.contains(&"obfs"), obfs);
    }
}

#[test]
fn validate_hysteria2_obfuscation_is_mutually_exclusive() {
    let profile = parse_str(
        "[Proxy]\n\
Plain = hysteria2, 192.0.2.1, 443, password=mock-pass\n\
Salamander = hysteria2, 192.0.2.1, 443, password=mock-pass, salamander-password=mock-secret\n\
Gecko = hysteria2, 192.0.2.1, 443, password=mock-pass, gecko-password=mock-secret\n\
Both = hysteria2, 192.0.2.1, 443, password=mock-pass, salamander-password=mock-secret, gecko-password=mock-secret\n\
[Rule]\nFINAL,Plain\n",
        &ParseOptions::default(),
    )
    .unwrap();
    let diags = validate_proxies(&profile, false, true);
    for valid in ["Plain", "Salamander", "Gecko"] {
        assert!(
            !diags.iter().any(|diag| diag.message.contains(valid)),
            "{valid} should remain valid: {diags:?}"
        );
    }
    assert!(
        diags.iter().any(|diag| {
            diag.message.contains("Both") && diag.message.contains("mutually exclusive")
        }),
        "expected mixed-obfuscation diagnostic: {diags:?}"
    );
}

#[test]
fn validate_h2_connect_udp_relay_rejects_shadow_tls() {
    let profile = parse_str(
        "[Proxy]\n\
Plain = h2-connect, proxy.example.test, 443, udp-relay=true\n\
Wrapped = h2-connect, proxy.example.test, 443, udp-relay=true, shadow-tls-password=mock-secret, shadow-tls-sni=cover.example.test\n",
        &ParseOptions::default(),
    )
    .unwrap();
    let diagnostics = validate_proxies(&profile, false, true);
    assert!(
        !diagnostics
            .iter()
            .any(|diagnostic| diagnostic.message.contains("Plain")),
        "plain h2 CONNECT-UDP should remain valid: {diagnostics:?}"
    );
    assert!(diagnostics.iter().any(|diagnostic| {
        diagnostic.message.contains("Wrapped")
            && diagnostic
                .message
                .contains("cannot be combined with ShadowTLS")
    }));
}

#[test]
fn validate_tuic_accepts_token_or_uuid_password_auth() {
    let profile = parse_str(
        "[Proxy]\n\
V4 = tuic, 192.0.2.1, 443, token=mock-token\n\
V5 = tuic, 192.0.2.1, 443, uuid=00000000-0000-0000-0000-000000000000, password=mock-pass\n\
Both = tuic, 192.0.2.1, 443, token=mock-token, uuid=00000000-0000-0000-0000-000000000000\n\
NoPass = tuic, 192.0.2.1, 443, uuid=00000000-0000-0000-0000-000000000000\n\
NoAuth = tuic, 192.0.2.1, 443, alpn=h3\n\
[Rule]\nFINAL,V4\n",
        &ParseOptions::default(),
    )
    .unwrap();
    let diags = validate_proxies(&profile, false, true);
    for valid in ["`V4`", "`V5`", "`Both`"] {
        assert!(
            !diags.iter().any(|diag| diag.message.contains(valid)),
            "{valid} should remain valid: {diags:?}"
        );
    }
    assert!(
        diags.iter().any(|diag| diag.message.contains("`NoPass`")
            && diag.message.contains("requires `password`"))
    );
    assert!(diags.iter().any(|diag| diag.message.contains("`NoAuth`")
        && diag.message.contains("missing required parameter `token`")));
}

#[test]
fn validate_quic_port_hopping_rejects_underlying_proxy() {
    let profile = parse_str(
        "[Proxy]\n\
Relay = ss, 192.0.2.2, 8388, encrypt-method=aes-128-gcm, password=mock-secret, udp-relay=true\n\
HyHop = hysteria2, 192.0.2.1, 443, password=mock-pass, port-hopping=8443;9443\n\
HyChain = hysteria2, 192.0.2.1, 443, password=mock-pass, underlying-proxy=Relay\n\
HyBoth = hysteria2, 192.0.2.1, 443, password=mock-pass, port-hopping=8443;9443, underlying-proxy=Relay\n\
TuicBoth = tuic, 192.0.2.1, 443, token=mock-token, port-hopping=8443;9443, underlying-proxy=Relay\n\
TuicV5Both = tuic-v5, 192.0.2.1, 443, uuid=00000000-0000-0000-0000-000000000000, password=mock-pass, port-hopping=8443;9443, underlying-proxy=Relay\n\
MasqueHop = masque, proxy.example.test, 443, port-hopping=8443;9443\n\
MasqueChain = masque, proxy.example.test, 443, underlying-proxy=Relay\n\
MasqueBoth = masque, proxy.example.test, 443, port-hopping=8443;9443, underlying-proxy=Relay\n\
[Rule]\nFINAL,HyHop\n",
        &ParseOptions::default(),
    )
    .unwrap();
    let diags = validate_proxies(&profile, false, true);
    for valid in ["HyHop", "HyChain", "MasqueHop", "MasqueChain"] {
        assert!(
            !diags.iter().any(|diag| diag.message.contains(valid)),
            "{valid} should remain valid: {diags:?}"
        );
    }
    for invalid in ["HyBoth", "TuicBoth", "TuicV5Both", "MasqueBoth"] {
        assert!(
            diags.iter().any(|diag| {
                diag.message.contains(invalid) && diag.message.contains("cannot be combined")
            }),
            "expected hopping/underlying diagnostic for {invalid}: {diags:?}"
        );
    }
}

#[test]
fn validate_snell_version_specific_parameters() {
    // Align with Surge: v1-v3 accept HTTP/TLS obfs; v5+reuse and
    // v4+obfs=http are valid; v4/v5+obfs=tls is rejected; v6 accepts only
    // default/unshaped/unsafe-raw modes.
    let profile = parse_str(
        "[Proxy]\n\
V1Tls = snell, 1.2.3.4, 8000, psk=secret, version=1, obfs=tls\n\
DefaultV1 = snell, 1.2.3.4, 8000, psk=secret\n\
V2Http = snell, 1.2.3.4, 8000, psk=secret, version=2, obfs=http\n\
V3 = snell, 1.2.3.4, 8000, psk=secret, version=3\n\
V6 = snell, 1.2.3.4, 8000, psk=secret, version=6\n\
V6Bad = snell, 1.2.3.4, 8000, psk=secret, version=6, mode=weird\n\
V5Reuse = snell, 1.2.3.4, 8000, psk=secret, version=5, reuse=true\n\
V5HttpObfs = snell, 1.2.3.4, 8000, psk=secret, version=5, obfs=http, obfs-host=cdn.example.com\n\
V4Tls = snell, 1.2.3.4, 8000, psk=secret, version=4, obfs=tls\n\
V4Http = snell, 1.2.3.4, 8000, psk=secret, version=4, reuse=true, obfs=http\n\
DefaultV1Mode = snell, 1.2.3.4, 8000, psk=secret, mode=unshaped\n\
V5Mode = snell, 1.2.3.4, 8000, psk=secret, version=5, mode=unshaped\n\
V1BadObfs = snell, 1.2.3.4, 8000, psk=secret, obfs=ws\n\
V6Obfs = snell, 1.2.3.4, 8000, psk=secret, version=6, obfs=http\n\
V6ObfsHost = snell, 1.2.3.4, 8000, psk=secret, version=6, obfs-host=cdn.example.com\n\
[Rule]\nFINAL,V6\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let diags = validate_proxies(&profile, false, true);
    for name in ["V1Tls", "DefaultV1", "V2Http", "V3"] {
        assert!(
            !diags
                .iter()
                .any(|diag| diag.message.contains(&format!("proxy `{name}` (snell)"))),
            "Snell legacy profile {name} must be accepted: {diags:?}"
        );
    }
    assert!(
        diags.iter().any(|diag| diag.message.contains("V6Bad")),
        "expected v6 bad mode diagnostic: {diags:?}"
    );
    assert!(
        !diags
            .iter()
            .any(|diag| diag.message.contains("proxy `V6` (snell)")),
        "plain v6 (no mode) must be accepted: {diags:?}"
    );
    assert!(
        !diags.iter().any(|diag| diag.message.contains("V5Reuse")),
        "v5+reuse must be accepted like Surge: {diags:?}"
    );
    assert!(
        !diags.iter().any(|diag| diag.message.contains("V5HttpObfs")),
        "v5+obfs=http must be accepted: {diags:?}"
    );
    assert!(
        !diags.iter().any(|diag| diag.message.contains("V4Http")),
        "v4+reuse+obfs=http must be accepted: {diags:?}"
    );
    assert!(
        diags.iter().any(|diag| {
            diag.message.contains("V4Tls")
                && diag.message.contains("does not support TLS obfuscating")
        }),
        "expected TLS obfs rejection: {diags:?}"
    );
    for name in ["DefaultV1Mode", "V5Mode"] {
        assert!(
            diags.iter().any(|diag| {
                diag.message.contains(name) && diag.message.contains("only supported by Snell v6")
            }),
            "expected old-version mode rejection for {name}: {diags:?}"
        );
    }
    assert!(
        diags.iter().any(|diag| {
            diag.message.contains("V1BadObfs") && diag.message.contains("expects `http` or `tls`")
        }),
        "expected v1 bad obfs rejection: {diags:?}"
    );
    for name in ["V6Obfs", "V6ObfsHost"] {
        assert!(
            diags.iter().any(|diag| {
                diag.message.contains(name)
                    && diag
                        .message
                        .contains("does not support obfuscation parameters")
            }),
            "expected v6 obfuscation rejection for {name}: {diags:?}"
        );
    }
}
