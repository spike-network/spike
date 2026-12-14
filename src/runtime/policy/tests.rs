use super::*;
use crate::profile::{ParseOptions, parse_str};

#[test]
fn is_tunnel_self_address_canonicalizes_ipv4_mapped_ipv6() {
    let profile = parse_str(
        r#"
[Proxy]
WG = wireguard, section-name=wg-self
[WireGuard wg-self]
private-key = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=
self-ip = 192.0.2.2
peer = (public-key = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=, allowed-ips = 192.0.2.0/24, endpoint = 203.0.113.2:51820)
"#,
        &ParseOptions::default(),
    )
    .unwrap();
    let table = PolicyTable::from_profile(&profile).unwrap();
    assert!(table.is_tunnel_self_address("192.0.2.2".parse().unwrap()));
    assert!(table.is_tunnel_self_address("::ffff:192.0.2.2".parse().unwrap()));
    assert!(!table.is_tunnel_self_address("::ffff:192.0.2.3".parse().unwrap()));
}

#[test]
fn vless_reality_requires_complete_authentication_and_preserves_plain_tls() {
    let key = "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk";
    let plain = "vless, proxy.example.test, 443, username=mock-user, sni=cover.example.test";
    let body = format!(
        "{plain}, reality-public-key={key}, reality-short-id=0102, client-fingerprint=chrome"
    );
    let fingerprint = outbound_from_proxy_body(&body)
        .unwrap()
        .history_fingerprint();
    for changed in [
        body.replace("0102", "0103"),
        body.replace("cover.example.test", "other.example.test"),
        body.replace(key, "E75P6uryBMf9M1j8nAByGIHRdCeBKCJ-xnTzf3_pe20"),
        plain.to_owned(),
    ] {
        assert_ne!(
            fingerprint,
            outbound_from_proxy_body(&changed)
                .unwrap()
                .history_fingerprint()
        );
    }
    let Outbound::Vless(config) = outbound_from_proxy_body(&body).unwrap() else {
        panic!("expected VLESS")
    };
    assert!(config.reality.is_some());
    let Outbound::Vless(config) = outbound_from_proxy_body(plain).unwrap() else {
        panic!("expected VLESS")
    };
    assert!(config.reality.is_none());
    assert!(config.tls);
    for invalid in [
        body.replace(key, "bad"),
        body.replace("0102", "xyz"),
        body.replace("=chrome", "=firefox"),
        format!("{body}, ws=true"),
        format!("{body}, skip-cert-verify=true"),
        format!("{body}, tls=false"),
        format!("{body}, flow=xtls-rprx-vision"),
        format!("{plain}, reality-short-id=0102"),
    ] {
        assert!(outbound_from_proxy_body(&invalid).is_err());
    }
}

#[test]
fn client_fingerprint_defaults_to_apple_26_only_for_tcp_tls() {
    use crate::runtime::outbound::ClientFingerprint as Fp;
    fn fingerprint(body: &str) -> Fp {
        match outbound_from_proxy_body(body).unwrap() {
            Outbound::Http { tls_config, .. }
            | Outbound::Socks5 { tls_config, .. }
            | Outbound::Trojan { tls_config, .. }
            | Outbound::AnyTls { tls_config, .. }
            | Outbound::H2Connect { tls_config, .. }
            | Outbound::Vmess { tls_config, .. } => tls_config.client_fingerprint,
            Outbound::Vless(config) => match config.reality {
                Some(reality) => reality.fingerprint(),
                None => config.tls_config.client_fingerprint,
            },
            other => panic!("unexpected outbound {other:?}"),
        }
    }
    let key = "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk";
    let reality = format!(
        "vless, 192.0.2.1, 443, username=mock-user, sni=cover.example.test, reality-public-key={key}"
    );
    for (body, expected) in [
        ("https, 192.0.2.1, 443".to_owned(), Fp::Apple26),
        ("http, 192.0.2.1, 80".to_owned(), Fp::None),
        ("socks5-tls, 192.0.2.1, 443".to_owned(), Fp::Apple26),
        ("socks5, 192.0.2.1, 1080, client-fingerprint=chromium-155".to_owned(), Fp::None),
        ("trojan, 192.0.2.1, 443, password=mock-password, client-fingerprint=NONE".to_owned(), Fp::None),
        ("trojan, 192.0.2.1, 443, password=mock-password, client-fingerprint=chrome133".to_owned(), Fp::Chromium155),
        ("anytls, 192.0.2.1, 443, password=mock-password".to_owned(), Fp::Apple26),
        ("h2-connect, 192.0.2.1, 443".to_owned(), Fp::Apple26),
        ("trust-tunnel, 192.0.2.1, 443, username=mock-user, password=mock-password, h3=true, client-fingerprint=chromium-155".to_owned(), Fp::None),
        ("vmess, 192.0.2.1, 443, username=00000000-0000-4000-8000-000000000001".to_owned(), Fp::None),
        ("vmess, 192.0.2.1, 443, username=00000000-0000-4000-8000-000000000001, tls=true".to_owned(), Fp::Apple26),
        ("vless, 192.0.2.1, 443, username=00000000-0000-4000-8000-000000000001, tls=true, client-fingerprint=chromium-155".to_owned(), Fp::Chromium155),
        (reality.replace("mock-user", "00000000-0000-4000-8000-000000000001"), Fp::Apple26),
        (format!("{}, client-fingerprint=none", reality.replace("mock-user", "00000000-0000-4000-8000-000000000001")), Fp::Apple26),
        (format!("{}, client-fingerprint=chrome", reality.replace("mock-user", "00000000-0000-4000-8000-000000000001")), Fp::Chromium155),
    ] {
        assert_eq!(fingerprint(&body), expected, "{body}");
    }
    for invalid in [
        "https, 192.0.2.1, 443, client-fingerprint=firefox",
        "socks5, 192.0.2.1, 1080, client-fingerprint=mock-browser",
    ] {
        assert!(outbound_from_proxy_body(invalid).is_err(), "{invalid}");
    }
}

#[test]
fn snell_ech_policy_validates_before_dial_and_honors_existing_certificate_options() {
    let config = include_str!("../../../testdata/mock-snell-ech-config.txt").trim();
    let body = format!(
        "snell, example.test, 443, psk=mock-secret, version=4, obfs=ech-tls, obfs-host=front.example.test, ech-config={config}, reuse=true, skip-cert-verify=true"
    );
    let out = outbound_from_proxy_body(&body).unwrap();
    let Outbound::Snell {
        version: 4,
        reuse: true,
        ech_config: Some(settings),
        obfs_host: Some(name),
        ..
    } = out
    else {
        panic!("expected ECH outbound")
    };
    assert_eq!(name, "front.example.test");
    assert!(settings.skip_verify);
    assert_eq!(settings.encoded, config);
    for invalid in [
        body.replace("version=4", "version=5"),
        body.replace(config, "AAAA"),
        format!("{body}, obfs-uri=/mock"),
        body.replace(", obfs=ech-tls", ""),
        body.replace(&format!(", ech-config={config}"), ""),
    ] {
        assert!(outbound_from_proxy_body(&invalid).is_err());
    }
}

#[test]
fn policy_path_interval_uses_shared_default_and_keeps_explicit_values() {
    for (parameter, expected) in [
        (
            "",
            crate::profile::DEFAULT_POLICY_PATH_UPDATE_INTERVAL_SECONDS,
        ),
        (",update-interval=60", 60),
        (
            ",update-interval=0",
            crate::profile::DEFAULT_POLICY_PATH_UPDATE_INTERVAL_SECONDS,
        ),
    ] {
        let source = format!(
            "[Proxy Group]\nExample = select,DIRECT,policy-path=https://resources.example.test/policies{parameter}\n"
        );
        let profile = parse_str(&source, &ParseOptions::default()).unwrap();
        let table = PolicyTable::from_profile(&profile).unwrap();
        assert_eq!(
            table.groups["Example"].policy_path_update_interval,
            Some(Duration::from_secs(expected))
        );
    }
    let profile = parse_str(
        "[Proxy Group]\nExample = select,DIRECT,policy-path=https://resources.example.test/policies,update-interval=-1\n",
        &ParseOptions::default(),
    )
    .unwrap();
    let table = PolicyTable::from_profile(&profile).unwrap();
    assert_eq!(table.groups["Example"].policy_path_update_interval, None);
}

#[tokio::test]
async fn proxy_editor_draft_probe_uses_edited_endpoint_and_credentials() {
    use futures_util::FutureExt as _;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let saved = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let edited = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let saved_port = saved.local_addr().unwrap().port();
    let edited_port = edited.local_addr().unwrap().port();
    let profile = parse_str(
        &format!("[Proxy]\nSaved = http, 127.0.0.1, {saved_port}\n"),
        &ParseOptions::default(),
    )
    .unwrap();
    let table = PolicyTable::from_profile(&profile).unwrap();
    let definition = crate::profile::parse_proxy_definition(&format!(
        "http, 127.0.0.1, {edited_port}, username=mock-user, password=mock-pass"
    ))
    .unwrap();
    let (draft, target) = table
        .with_proxy_editor_draft(&definition, &profile)
        .unwrap();
    let root = std::env::temp_dir().join(format!(
        "spike-draft-compile-probe-{}-{}",
        std::process::id(),
        edited_port
    ));
    assert!(!root.exists());
    let engine = crate::runtime::PolicyEngine::with_runtime_context(
        draft,
        crate::runtime::outbound::DialOptions::default(),
        crate::runtime::stats::RuntimeMetrics::new(),
        crate::runtime::RuntimeDirectories {
            cache_dir: root.join("cache"),
            state_dir: root.join("state"),
            runtime_dir: root.join("runtime"),
        },
    );
    let resolver = crate::runtime::dns::DnsResolver::new(crate::runtime::dns::DnsConfig {
        use_system_resolvers: false,
        read_etc_hosts: false,
        ..Default::default()
    });
    let mut servers = tokio::task::JoinSet::new();
    servers.spawn(async move {
        let (mut stream, _) = edited.accept().await.unwrap();
        let mut request = Vec::new();
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            let mut chunk = [0; 1024];
            let length = stream.read(&mut chunk).await.unwrap();
            assert!(length > 0 && request.len() + length <= 8192);
            request.extend_from_slice(&chunk[..length]);
        }
        let request = String::from_utf8(request).unwrap();
        assert!(request.starts_with("HEAD http://probe.example.test/check HTTP/1.1\r\n"));
        let auth = base64::engine::general_purpose::STANDARD.encode("mock-user:mock-pass");
        let authorization = request
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(name, _)| name.eq_ignore_ascii_case("Proxy-Authorization"))
            .map(|(_, value)| value.trim());
        assert_eq!(authorization, Some(format!("Basic {auth}").as_str()));
        stream
            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
    });
    let (status, _, _) = tokio::time::timeout(
        Duration::from_secs(3),
        crate::runtime::group::http_probe_once(
            &engine,
            &target,
            "http://probe.example.test/check",
            resolver,
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(status, 204);
    servers.join_next().await.unwrap().unwrap();
    assert!(
        saved.accept().now_or_never().is_none(),
        "saved endpoint must not receive the draft probe"
    );
    drop(engine);
    assert!(
        !root.exists(),
        "HTTP draft compile/probe must not create persistence directories"
    );
    assert!(!table.has_policy(&target));
}

#[test]
fn proxy_editor_draft_keeps_saved_dependencies_and_complete_leaf_settings() {
    let profile = parse_str(
        "[Proxy]\nSaved = http, saved.example.test, 8080\n__spike_editor_draft_0 = direct\n__SPIKE_EDITOR_DRAFT_2 = direct\n[Proxy Group]\n__spike_editor_draft_1 = select,DIRECT\nRelay = select,Saved,include-all-proxies=true\n",
        &ParseOptions { expand_includes: false, ..Default::default() },
    ).unwrap();
    let table = PolicyTable::from_profile(&profile).unwrap();
    let definition = crate::profile::parse_proxy_definition(
        "http, draft.example.test, 9090, underlying-proxy=Relay, interface=en1, allow-other-interface=true, dns-follow-interface=true, ip-version=v4-only, tfo=true, tos=16, test-url=https://probe.example.test/, test-timeout=7, test-udp=dns.example.test@203.0.113.1",
    ).unwrap();
    let (draft, target) = table
        .with_proxy_editor_draft(&definition, &profile)
        .unwrap();
    assert_eq!(target, "__spike_editor_draft_2");
    assert!(!table.has_policy(&target));
    assert_eq!(draft.leaves.len(), table.leaves.len() + 1);
    assert_eq!(
        draft.find_group("Relay").unwrap().members,
        table.find_group("Relay").unwrap().members
    );
    assert!(!draft.find_group("Relay").unwrap().members.contains(&target));
    assert!(matches!(&draft.find_leaf("Saved").unwrap().outbound,
        Outbound::Http { server, port: 8080, .. } if server == "saved.example.test"));
    let leaf = draft.find_leaf(&target).unwrap();
    assert!(matches!(&leaf.outbound,
        Outbound::Http { server, port: 9090, .. } if server == "draft.example.test"));
    assert_eq!(leaf.underlying.as_deref(), Some("Relay"));
    let interface = leaf.interface.unwrap();
    assert_eq!(interface.name(), "en1");
    assert!(interface.allow_other());
    assert!(interface.dns_follow());
    assert!(leaf.tfo);
    assert_eq!(leaf.tos, Some(16));
    assert_eq!(leaf.ip_version, crate::runtime::outbound::IpVersion::V4Only);
    assert_eq!(
        leaf.test_url.as_deref(),
        Some("https://probe.example.test/")
    );
    assert_eq!(leaf.test_timeout, Some(Duration::from_secs(7)));
    assert!(leaf.test_udp.is_some());
}

#[test]
fn proxy_editor_draft_rejects_invalid_chains_and_fields_without_mutating_base() {
    let profile = parse_str("[Proxy]\nSaved = direct\n", &ParseOptions::default()).unwrap();
    let table = PolicyTable::from_profile(&profile).unwrap();
    for body in [
        "http, draft.example.test, 8080, underlying-proxy=Missing",
        "http, draft.example.test, 8080, underlying-proxy=__spike_editor_draft_0",
        "direct, dns-follow-interface=true",
        "hysteria2, draft.example.test, 443, password=mock-secret, port-hopping=8443;9443, underlying-proxy=Saved",
        "wireguard, section-name=Missing",
    ] {
        let definition = crate::profile::parse_proxy_definition(body).unwrap();
        assert!(
            table
                .with_proxy_editor_draft(&definition, &profile)
                .is_err(),
            "{body}"
        );
        assert!(!table.has_policy("__spike_editor_draft_0"));
        assert!(matches!(
            table.find_leaf("Saved").unwrap().outbound,
            Outbound::Direct
        ));
    }
}

#[test]
fn proxy_editor_draft_compiles_named_tunnel_fields_from_draft_context() {
    let base = parse_str("[Proxy]\nSaved = direct\n", &ParseOptions::default()).unwrap();
    let table = PolicyTable::from_profile(&base).unwrap();
    let profile = parse_str(
        "[Tailscale mock-tailnet]\nauth-key=mock-secret\nmtu=1280\n[WireGuard mock-tunnel]\nprivate-key=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nself-ip=192.0.2.2\nmtu=1280\npeer=(public-key=AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=, allowed-ips=192.0.2.0/24, endpoint=203.0.113.2:51820)\n",
        &ParseOptions::default(),
    ).unwrap();
    for (protocol, section) in [("wireguard", "mock-tunnel"), ("tailscale", "mock-tailnet")] {
        let definition =
            crate::profile::parse_proxy_definition(&format!("{protocol}, section-name={section}"))
                .unwrap();
        let (draft, target) = table
            .with_proxy_editor_draft(&definition, &profile)
            .unwrap();
        let outbound = &draft.find_leaf(&target).unwrap().outbound;
        assert!(matches!(
            (protocol, outbound),
            ("wireguard", Outbound::WireGuard(_)) | ("tailscale", Outbound::Tailscale(_))
        ));
        let edited = parse_str(
            "[Tailscale mock-tailnet]\nauth-key=mock-secret\nmtu=1400\n[WireGuard mock-tunnel]\nprivate-key=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nself-ip=192.0.2.2\nmtu=1400\npeer=(public-key=AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=, allowed-ips=192.0.2.0/24, endpoint=203.0.113.2:51820)\n",
            &ParseOptions::default(),
        ).unwrap();
        let (changed, changed_target) =
            table.with_proxy_editor_draft(&definition, &edited).unwrap();
        assert_ne!(
            outbound.history_fingerprint().unwrap(),
            changed
                .find_leaf(&changed_target)
                .unwrap()
                .outbound
                .history_fingerprint()
                .unwrap()
        );
        assert!(!table.has_policy(&target));
    }
}

#[tokio::test]
async fn proxy_editor_draft_preserves_loaded_provider_dependencies_without_reloading() {
    let profile = parse_str(
        "[Proxy Group]\nProvider = select, policy-path=policy-path/nodes.list\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let mut table = PolicyTable::from_profile(&profile).unwrap();
    let fixtures =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/fixtures/synthetic");
    let report = table
        .load_policy_paths(
            &profile,
            crate::runtime::provider::policy_path::PolicyPathLoadOptions {
                base_dir: fixtures,
                cache_dir: std::env::temp_dir().join("spike-editor-unused-provider-cache"),
                cache_only: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(report.ok());
    assert!(table.has_policy("NodeA"));
    let definition = crate::profile::parse_proxy_definition(
        "http, draft.example.test, 8080, underlying-proxy=Provider",
    )
    .unwrap();
    let context = parse_str(
        "[Proxy Group]\nProvider = select, policy-path=missing.example.test\n",
        &ParseOptions::default(),
    )
    .unwrap();
    let (draft, target) = table
        .with_proxy_editor_draft(&definition, &context)
        .unwrap();
    assert!(draft.has_policy("NodeA"));
    assert_eq!(
        draft.find_group("Provider").unwrap().members,
        table.find_group("Provider").unwrap().members
    );
    assert_eq!(
        draft
            .find_leaf("NodeA")
            .unwrap()
            .outbound
            .history_fingerprint(),
        table
            .find_leaf("NodeA")
            .unwrap()
            .outbound
            .history_fingerprint()
    );
    assert_eq!(
        draft.find_leaf(&target).unwrap().underlying.as_deref(),
        Some("Provider")
    );
    assert!(!table.has_policy(&target));
}

#[test]
fn proxy_editor_draft_loads_its_own_keystore_context() {
    let base = parse_str("[Proxy]\nSaved = direct\n", &ParseOptions::default()).unwrap();
    let table = PolicyTable::from_profile(&base).unwrap();
    let encoded = test_client_pkcs12("mock-pass");
    let profile = parse_str(
        &format!("[Keystore]\nDraft Identity = base64={encoded}, password=mock-pass\n"),
        &ParseOptions::default(),
    )
    .unwrap();
    let definition = crate::profile::parse_proxy_definition(
        "https, draft.example.test, 443, client-cert=Draft Identity",
    )
    .unwrap();
    assert!(table.with_proxy_editor_draft(&definition, &base).is_err());
    let (draft, target) = table
        .with_proxy_editor_draft(&definition, &profile)
        .unwrap();
    assert!(matches!(
        &draft.find_leaf(&target).unwrap().outbound,
        Outbound::Http { tls_config, .. } if tls_config.client_identity.is_some()
    ));
    assert!(!table.has_policy(&target));
}

#[test]
fn keystore_import_validates_material_and_bounds_local_files() {
    let directory = std::env::temp_dir().join(format!(
        "spike-keystore-import-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&directory).unwrap();
    let path = directory.join("Mock.key");
    let (encoded, _) = test_ca_pkcs12("mock-secret");
    std::fs::write(
        &path,
        base64::engine::general_purpose::STANDARD
            .decode(&encoded)
            .unwrap(),
    )
    .unwrap();
    let imported =
        import_keystore_file(path.to_str().unwrap(), "auto", Some("mock-secret".into())).unwrap();
    let values = crate::profile::keystore_form_values(&imported).unwrap();
    assert_eq!(values["base64"], encoded);
    assert_eq!(values["type"], "p12");
    assert!(import_keystore_file(path.to_str().unwrap(), "p12", Some("wrong".into())).is_err());
    let key =
        russh::keys::PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519).unwrap();
    std::fs::write(
        &path,
        key.to_openssh(russh::keys::ssh_key::LineEnding::LF)
            .unwrap()
            .as_bytes(),
    )
    .unwrap();
    let imported = import_keystore_file(path.to_str().unwrap(), "auto", None).unwrap();
    assert_eq!(
        crate::profile::keystore_form_values(&imported).unwrap()["type"],
        "openssh-private-key"
    );
    assert!(import_keystore_file(path.to_str().unwrap(), "auto", Some(String::new())).is_ok());
    assert!(import_keystore_file(path.to_str().unwrap(), "p12", None).is_err());
    let encrypted = key.encrypt(&mut rand::rng(), "mock-key-pass").unwrap();
    let encrypted_text = encrypted
        .to_openssh(russh::keys::ssh_key::LineEnding::LF)
        .unwrap();
    std::fs::write(&path, encrypted_text.as_bytes()).unwrap();
    for kind in ["auto", "openssh-private-key"] {
        let imported =
            import_keystore_file(path.to_str().unwrap(), kind, Some("mock-key-pass".into()))
                .unwrap();
        let values = crate::profile::keystore_form_values(&imported).unwrap();
        assert_eq!(values["type"], "openssh-private-key");
        assert_eq!(values["password"], "mock-key-pass");
        for password in [None, Some("mock-wrong-pass".into())] {
            let error = import_keystore_file(path.to_str().unwrap(), kind, password)
                .err()
                .unwrap()
                .to_string();
            assert!(!error.contains("mock-") && !error.contains(path.to_str().unwrap()));
            assert!(!error.contains(encrypted_text.as_str()));
        }
    }
    std::fs::write(&path, "mock-private-invalid").unwrap();
    let error = import_keystore_file(path.to_str().unwrap(), "auto", None)
        .err()
        .unwrap()
        .to_string();
    assert!(!error.contains("mock-private-invalid"));
    assert!(!error.contains(path.to_str().unwrap()));
    std::fs::write(&path, vec![0; 1024 * 1024 + 1]).unwrap();
    assert!(import_keystore_file(path.to_str().unwrap(), "p12", None).is_err());
    assert!(import_keystore_file(directory.to_str().unwrap(), "p12", None).is_err());
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn builtin_reject_aliases_preserve_their_variant() {
    let profile = parse_str(
            "[Proxy]\nOff = reject\nSilent = reject-drop\nRetry = reject-no-drop\nPixel = reject-tinygif\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
    let table = PolicyTable::from_profile(&profile).unwrap();
    for (name, expected) in [
        ("Off", crate::runtime::reject::RejectPolicy::Reject),
        ("Silent", crate::runtime::reject::RejectPolicy::Drop),
        ("Retry", crate::runtime::reject::RejectPolicy::NoDrop),
        ("Pixel", crate::runtime::reject::RejectPolicy::TinyGif),
    ] {
        assert!(matches!(
            table.find_leaf(name).unwrap().outbound,
            Outbound::Reject(actual) if actual == expected
        ));
    }
}

#[test]
fn vmess_parsed() {
    let leaf = leaf_from_proxy_body(
            "vmess, 1.2.3.4, 443, username=0233d11c-15a4-47d3-ade3-48ffca0ce119, encrypt-method=auto, sni=www.example.com, skip-cert-verify=true",
        )
        .unwrap();
    match leaf.outbound {
        Outbound::Vmess {
            server,
            port,
            uuid,
            tls,
            tls_config,
            ..
        } => {
            assert_eq!(server, "1.2.3.4");
            assert_eq!(port, 443);
            assert!(uuid.contains("0233d11c"));
            assert!(tls);
            assert_eq!(tls_config.sni.as_deref(), Some("www.example.com"));
            assert!(tls_config.skip_cert_verify);
        }
        _ => panic!("expected vmess"),
    }
}

#[test]
fn vless_parses_its_transports_and_rejects_unimplemented_features() {
    let id = "00000000-0000-4000-8000-000000000001";
    match outbound_from_proxy_body(&format!(
        "vless, proxy.example.test, 443, username={id}, sni=cover.example.test, ws=true, ws-path=/up, ws-http-upgrade=true, encryption=none"
    ))
    .unwrap()
    {
        Outbound::Vless(config) => {
            assert_eq!(config.server, "proxy.example.test");
            assert_eq!(config.port, 443);
            assert_eq!(config.id[15], 1);
            assert!(config.tls && config.ws.enabled && config.ws.http_upgrade);
            assert_eq!(config.ws.path.as_deref(), Some("/up"));
        }
        _ => panic!("expected vless"),
    }
    // `uuid` names the user too; HTTPUpgrade only applies on top of ws.
    match outbound_from_proxy_body(&format!(
        "vless, 192.0.2.1, 80, uuid={id}, ws-http-upgrade=true"
    ))
    .unwrap()
    {
        Outbound::Vless(config) => {
            assert!(!config.tls && !config.ws.enabled && !config.ws.http_upgrade)
        }
        _ => panic!("expected vless"),
    }
    for (extra, expected) in [
        ("flow=xtls-rprx-vision", "`flow` is not supported"),
        ("reality-public-key=mock-secret", "REALITY requires sni"),
        ("grpc=true", "`grpc` is not supported"),
        ("encryption=mlkem768x25519plus", "encryption"),
    ] {
        let error =
            outbound_from_proxy_body(&format!("vless, 192.0.2.1, 443, username={id}, {extra}"))
                .unwrap_err()
                .to_string();
        assert!(error.contains(expected), "{extra}: {error}");
    }
    assert!(outbound_from_proxy_body("vless, 192.0.2.1, 443").is_err());
    assert!(outbound_from_proxy_body("vless, 192.0.2.1, 443, username=").is_err());
}

#[test]
fn vmess_websocket_does_not_imply_tls_and_aead_is_opt_in() {
    match outbound_from_proxy_body(
            "vmess, 1.2.3.4, 80, username=0233d11c-15a4-47d3-ade3-48ffca0ce119, ws=true, vmess-aead=true",
        )
        .unwrap()
        {
            Outbound::Vmess { tls, ws, .. } => {
                assert!(!tls);
                assert!(ws.enabled);
            }
            _ => panic!("expected vmess"),
        }

    // vmess-aead=false selects the legacy alterId handshake.
    match outbound_from_proxy_body(
        "vmess, 1.2.3.4, 80, username=0233d11c-15a4-47d3-ade3-48ffca0ce119, vmess-aead=false",
    )
    .unwrap()
    {
        Outbound::Vmess { aead, .. } => assert!(!aead),
        _ => panic!("expected vmess"),
    }
    // Omitted vmess-aead defaults to legacy (Surge semantics).
    match outbound_from_proxy_body(
        "vmess, 1.2.3.4, 80, username=0233d11c-15a4-47d3-ade3-48ffca0ce119",
    )
    .unwrap()
    {
        Outbound::Vmess { aead, .. } => assert!(!aead),
        _ => panic!("expected vmess"),
    }
    assert!(
        outbound_from_proxy_body(
            "vmess, 1.2.3.4, 80, username=0233d11c-15a4-47d3-ade3-48ffca0ce119, vmess-aead=maybe"
        )
        .unwrap_err()
        .to_string()
        .contains("invalid boolean")
    );
}

#[test]
fn common_tls_parameters_are_parsed_and_dangerous_gaps_fail_closed() {
    let fingerprint = "11:".repeat(31) + "11";
    let outbound = outbound_from_proxy_body(&format!(
        "https, proxy.example, 443, server-cert-fingerprint-sha256={fingerprint}, alpn=http/1.1"
    ))
    .unwrap();
    match outbound {
        Outbound::Http { tls_config, .. } => {
            assert_eq!(tls_config.server_cert_fingerprint_sha256, Some([0x11; 32]));
            assert_eq!(tls_config.alpn, ["http/1.1"]);
        }
        _ => panic!("expected HTTPS outbound"),
    }

    let outbound = outbound_from_proxy_body(
            "https, proxy.example, 443, sni=cdn.example.com, server-cert-verify-name=origin.example.com",
        )
        .unwrap();
    match outbound {
        Outbound::Http { tls_config, .. } => {
            assert_eq!(tls_config.sni.as_deref(), Some("cdn.example.com"));
            assert_eq!(
                tls_config.server_cert_verify_name.as_deref(),
                Some("origin.example.com")
            );
        }
        _ => panic!("expected HTTPS outbound"),
    }

    assert!(
        outbound_from_proxy_body("https, proxy.example, 443, server-cert-fingerprint-sha256=abcd")
            .unwrap_err()
            .to_string()
            .contains("must contain 32 bytes")
    );
    assert!(
        outbound_from_proxy_body("https, proxy.example, 443, client-cert=my-cert")
            .unwrap_err()
            .to_string()
            .contains("client-cert")
    );
    let shadow = leaf_from_proxy_body(
            "snell, proxy.example, 443, psk=mock-secret, version=4, shadow-tls-password=mock-shadow-secret, shadow-tls-version=3, shadow-tls-sni=camouflage.example.test",
        )
        .unwrap();
    assert_eq!(
        shadow.shadow_tls.as_ref().unwrap().version(),
        ShadowTlsVersion::V3
    );
    let debug = format!("{:?}", shadow.shadow_tls);
    assert!(debug.contains("<redacted>"));
    assert!(!debug.contains("mock-shadow-secret"));
    assert!(
            leaf_from_proxy_body(
                "snell, proxy.example, 443, psk=mock-secret, version=4, shadow-tls-password=mock-shadow-secret, shadow-tls-version=3"
            )
            .unwrap_err()
            .to_string()
            .contains("requires a hostname")
        );
    assert!(
            leaf_from_proxy_body(
                "hysteria2, proxy.example, 443, password=mock-secret, shadow-tls-password=mock-shadow-secret"
            )
            .unwrap_err()
            .to_string()
            .contains("no TCP proxy endpoint")
        );
}

#[test]
fn client_cert_loads_pkcs12_from_keystore_and_builds_tls_config() {
    let encoded = test_client_pkcs12("mock-pass");
    let profile = parse_str(
            &format!(
                "[Proxy]\nSecure = https, proxy.example.test, 443, skip-cert-verify=true, client-cert=Client Identity\n\
                 [Keystore]\nClient Identity = base64={encoded}, password=mock-pass\n"
            ),
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
    let table = PolicyTable::from_profile(&profile).unwrap();
    let identity = match &table.find_leaf("Secure").unwrap().outbound {
        Outbound::Http { tls_config, .. } => tls_config
            .client_identity
            .as_ref()
            .expect("expected HTTPS client identity"),
        other => panic!("expected HTTPS client identity, got {other:?}"),
    };
    crate::runtime::transport::tls::cached_tls_config_alpn_with_identity(
        true,
        None,
        &[],
        None,
        false,
        Some(identity),
    )
    .unwrap();
    let debug = format!("{:?}", table.find_leaf("Secure").unwrap().outbound);
    assert!(debug.contains("<redacted>"));
    assert!(!debug.contains(&encoded));
}

#[test]
fn client_cert_rejects_wrong_keystore_type_password_and_plain_transport() {
    let encoded = test_client_pkcs12("mock-pass");
    for (source, expected) in [
        (
            format!(
                "[Proxy]\nSecure = https, proxy.example.test, 443, client-cert=Client\n\
                     [Keystore]\nClient = type=openssh-private-key, base64={encoded}\n"
            ),
            "must reference a p12",
        ),
        (
            format!(
                "[Proxy]\nSecure = https, proxy.example.test, 443, client-cert=Client\n\
                     [Keystore]\nClient = type=p12, base64={encoded}, password=wrong-pass\n"
            ),
            "PKCS#12 data or password is invalid",
        ),
        (
            format!(
                "[Proxy]\nPlain = http, proxy.example.test, 80, client-cert=Client\n\
                     [Keystore]\nClient = type=p12, base64={encoded}, password=mock-pass\n"
            ),
            "only valid for a TLS or QUIC policy",
        ),
    ] {
        let profile = parse_str(
            &source,
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let error = PolicyTable::from_profile(&profile).unwrap_err();
        assert!(
            format!("{error:#}").contains(expected),
            "unexpected error: {error:#}"
        );
    }
}

#[test]
fn ssh_password_and_private_key_profiles_build_runtime_outbounds() {
    let password = outbound_from_proxy_body(
        "ssh, proxy.example.test, 22, username=mock-user, password=mock-pass, idle-timeout=45",
    )
    .unwrap();
    match password {
        Outbound::Ssh(config) => {
            assert_eq!(config.username, "mock-user");
            assert_eq!(config.idle_timeout, Duration::from_secs(45));
            assert!(matches!(config.auth, SshAuth::Password(_)));
            let debug = format!("{config:?}");
            assert!(debug.contains("<redacted>"));
            assert!(!debug.contains("mock-pass"));
        }
        other => panic!("expected SSH outbound, got {other:?}"),
    }

    let key =
        russh::keys::PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519).unwrap();
    let encoded = base64::engine::general_purpose::STANDARD.encode(
        key.to_openssh(russh::keys::ssh_key::LineEnding::LF)
            .unwrap()
            .as_bytes(),
    );
    let profile = parse_str(
            &format!(
                "[Proxy]\nSecure Shell = ssh, proxy.example.test, 22, username=mock-user, private-key=Client Key\n\
                 [Keystore]\nClient Key = type=openssh-private-key, base64={encoded}\n"
            ),
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
    let table = PolicyTable::from_profile(&profile).unwrap();
    match &table.find_leaf("Secure Shell").unwrap().outbound {
        Outbound::Ssh(config) => {
            assert!(matches!(config.auth, SshAuth::PrivateKey(_)));
            assert_eq!(config.idle_timeout, Duration::from_secs(180));
        }
        other => panic!("expected SSH outbound, got {other:?}"),
    }
}

#[test]
fn ssh_rejects_invalid_key_timeout_and_fingerprint_configuration() {
    for (source, expected) in [
        (
            "[Proxy]\nSecure Shell = ssh, proxy.example.test, 22, username=mock-user, private-key=Missing\n",
            "unknown keystore item",
        ),
        (
            "[Proxy]\nSecure Shell = ssh, proxy.example.test, 22, username=mock-user, private-key=Client\n[Keystore]\nClient = type=p12, base64=bW9jaw==, password=mock-pass\n",
            "must reference an openssh-private-key",
        ),
        (
            "[Proxy]\nSecure Shell = ssh, proxy.example.test, 22, username=mock-user, password=mock-pass, idle-timeout=0\n",
            "must be greater than zero",
        ),
        (
            "[Proxy]\nSecure Shell = ssh, proxy.example.test, 22, username=mock-user, password=mock-pass, server-fingerprint=ssh-ed25519 invalid\n",
            "invalid public key",
        ),
    ] {
        let profile = parse_str(
            source,
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let error = PolicyTable::from_profile(&profile).unwrap_err();
        assert!(
            format!("{error:#}").contains(expected),
            "unexpected error: {error:#}"
        );
    }
}

#[test]
fn tuic_token_parsed() {
    let leaf =
        leaf_from_proxy_body("tuic, 1.2.3.4, 443, token=secret, alpn=h3, skip-cert-verify=true")
            .unwrap();
    match leaf.outbound {
        Outbound::Tuic {
            token, tls_config, ..
        } => {
            assert_eq!(token.as_deref(), Some("secret"));
            assert_eq!(tls_config.alpn, vec!["h3".to_string()]);
            assert!(tls_config.skip_cert_verify);
        }
        _ => panic!("expected tuic"),
    }

    // Without a version parameter, a UUID and no token selects v5 while a
    // token keeps v4 even when a UUID is also present.
    match outbound_from_proxy_body(
        "tuic, 192.0.2.1, 443, uuid=00000000-0000-0000-0000-000000000000, password=mock-pass",
    )
    .unwrap()
    {
        Outbound::Tuic {
            token,
            uuid,
            password,
            ..
        } => {
            assert!(token.is_none());
            assert_eq!(
                uuid.as_deref(),
                Some("00000000-0000-0000-0000-000000000000")
            );
            assert_eq!(password.as_deref(), Some("mock-pass"));
        }
        _ => panic!("expected tuic"),
    }
    match outbound_from_proxy_body(
        "tuic, 192.0.2.1, 443, token=mock-token, uuid=00000000-0000-0000-0000-000000000000",
    )
    .unwrap()
    {
        Outbound::Tuic {
            token,
            uuid,
            password,
            ..
        } => {
            assert_eq!(token.as_deref(), Some("mock-token"));
            assert!(uuid.is_none() && password.is_none());
        }
        _ => panic!("expected tuic"),
    }
    assert!(
        outbound_from_proxy_body("tuic, 192.0.2.1, 443, uuid=00000000-0000-0000-0000-000000000000")
            .unwrap_err()
            .to_string()
            .contains("requires password")
    );
    assert!(
        outbound_from_proxy_body("tuic, 192.0.2.1, 443, alpn=h3")
            .unwrap_err()
            .to_string()
            .contains("requires token")
    );
    match outbound_from_proxy_body(
        "tuic-v5, 1.2.3.4, 443, uuid=00000000-0000-0000-0000-000000000000, password=secret",
    )
    .unwrap()
    {
        Outbound::Tuic {
            token,
            uuid,
            password,
            ..
        } => {
            assert!(token.is_none());
            assert!(uuid.is_some());
            assert_eq!(password.as_deref(), Some("secret"));
        }
        _ => panic!("expected tuic-v5"),
    }
}

#[test]
fn hysteria2_parsed() {
    let leaf = leaf_from_proxy_body(
            "hysteria2, 1.2.3.4, 443, password=secret, skip-cert-verify=true, sni=www.example.com, port-hopping=28000;29000-29001, port-hopping-interval=15",
        )
        .unwrap();
    match leaf.outbound {
        Outbound::Hysteria2 {
            server,
            port,
            password,
            tls_config,
            port_hopping,
            ..
        } => {
            assert_eq!(server, "1.2.3.4");
            assert_eq!(port, 443);
            assert_eq!(password, "secret");
            assert_eq!(tls_config.sni.as_deref(), Some("www.example.com"));
            assert!(tls_config.skip_cert_verify);
            let port_hopping = port_hopping.expect("port hopping");
            assert_eq!(port_hopping.ports(), &[28000, 29000, 29001]);
            assert_eq!(port_hopping.interval(), Duration::from_secs(15));
        }
        _ => panic!("expected hysteria2"),
    }
    let error = outbound_from_proxy_body(
            "hysteria2, 192.0.2.1, 443, password=mock-pass, salamander-password=mock-secret, gecko-password=mock-secret",
        )
        .unwrap_err();
    assert!(
        error.to_string().contains("mutually exclusive"),
        "{error:#}"
    );
}

#[test]
fn quic_port_hopping_rejects_underlying_proxy() {
    for body in [
        "hysteria2, 192.0.2.1, 443, password=mock-pass, port-hopping=8443;9443, underlying-proxy=Relay",
        "tuic, 192.0.2.1, 443, token=mock-token, port-hopping=8443;9443, underlying-proxy=Relay",
        "tuic-v5, 192.0.2.1, 443, uuid=00000000-0000-0000-0000-000000000000, password=mock-pass, port-hopping=8443;9443, underlying-proxy=Relay",
        "masque, proxy.example.test, 443, port-hopping=8443;9443, underlying-proxy=Relay",
    ] {
        let error = leaf_from_proxy_body(body).unwrap_err();
        assert!(
            error.to_string().contains("cannot be combined"),
            "{body}: {error:#}"
        );
    }
    assert!(
        leaf_from_proxy_body(
            "hysteria2, 192.0.2.1, 443, password=mock-pass, port-hopping=8443;9443"
        )
        .is_ok()
    );
    assert!(
        leaf_from_proxy_body("tuic, 192.0.2.1, 443, token=mock-token, underlying-proxy=Relay")
            .is_ok()
    );
    assert!(
        leaf_from_proxy_body("masque, proxy.example.test, 443, port-hopping=8443;9443").is_ok()
    );
    assert!(
        leaf_from_proxy_body("masque, proxy.example.test, 443, underlying-proxy=Relay").is_ok()
    );
}

#[test]
fn anytls_parsed() {
    let leaf =
        leaf_from_proxy_body("anytls, example.com, 443, password=secret, skip-cert-verify=true")
            .unwrap();
    match leaf.outbound {
        Outbound::AnyTls {
            server,
            port,
            password,
            tls_config,
            reuse,
            ..
        } => {
            assert_eq!(server, "example.com");
            assert_eq!(port, 443);
            assert_eq!(password, "secret");
            assert!(tls_config.skip_cert_verify);
            assert!(reuse);
        }
        _ => panic!("expected anytls"),
    }

    match outbound_from_proxy_body("anytls, example.com, 443, password=secret, reuse=false")
        .unwrap()
    {
        Outbound::AnyTls { reuse, .. } => assert!(!reuse),
        _ => panic!("expected anytls"),
    }
}

#[test]
fn anytls_explicit_tls_flag_preserves_outbound_options() {
    let base = "anytls, 192.0.2.1, 6606, password=mock-secret, \
                sni=origin.example.test, skip-cert-verify=true, tfo=true";
    for suffix in ["", ", tls=true"] {
        let leaf = leaf_from_proxy_body(&format!("{base}{suffix}")).unwrap();
        assert!(leaf.tfo);
        let Outbound::AnyTls { tls_config, .. } = leaf.outbound else {
            panic!("expected AnyTLS");
        };
        assert_eq!(tls_config.sni.as_deref(), Some("origin.example.test"));
        assert!(tls_config.skip_cert_verify);
    }
    assert!(leaf_from_proxy_body(&format!("{base}, tls=false")).is_err());
    assert!(leaf_from_proxy_body(&format!("{base}, tls=mock-invalid")).is_err());
}

#[test]
fn anytls_cdn_contract_builds_distinct_carrier_and_udp_capability() {
    let raw = include_str!(
        "../../../crates/spike-profile/src/profile/proxy_schema/anytls-raw-provider.txt"
    );
    for (index, line) in raw.lines().enumerate() {
        let (_, body) = line.split_once(" = ").unwrap();
        let outbound = outbound_from_proxy_body(body).unwrap();
        assert!(outbound.udp_capable());
        let Outbound::AnyTls {
            server,
            cdn,
            tls_config,
            ..
        } = outbound
        else {
            panic!("expected AnyTLS")
        };
        assert_eq!(server, "203.0.113.10");
        assert_eq!(tls_config.sni.as_deref(), Some("origin.example.test"));
        assert!(tls_config.alpn.is_empty());
        assert_eq!(cdn.is_some(), index == 1);
        if let Some(cdn) = cdn {
            assert_eq!(cdn.host, "cdn.example.test");
            assert_eq!(cdn.path, "/carrier?route=1&mode=tls");
        }
    }
    let disabled =
        outbound_from_proxy_body("anytls, 192.0.2.1, 443, password=mock-secret, udp-relay=false")
            .unwrap();
    assert!(!disabled.udp_capable());
    assert!(
        outbound_from_proxy_body("anytls, 192.0.2.1, 443, password=mock-secret, obfs=wss-tls")
            .is_err()
    );
}

#[test]
fn snell_parsed() {
    let leaf = leaf_from_proxy_body(
            "snell, 1.2.3.4, 11280, psk=secret, version=4, reuse=true, obfs=http, obfs-host=cdn.example.com, obfs-uri=/camouflage, udp-port=11281",
        )
        .unwrap();
    match leaf.outbound {
        Outbound::Snell {
            server,
            port,
            udp_port,
            psk,
            version,
            reuse,
            obfs,
            obfs_host,
            obfs_uri,
            ech_config,
            udp_relay,
        } => {
            assert!(ech_config.is_none());
            assert!(udp_relay);
            assert_eq!(server, "1.2.3.4");
            assert_eq!(port, 11280);
            assert_eq!(udp_port, Some(11281));
            assert_eq!(psk, "secret");
            assert_eq!(version, 4);
            assert!(reuse);
            assert_eq!(obfs.as_deref(), Some("http"));
            assert_eq!(obfs_host.as_deref(), Some("cdn.example.com"));
            assert_eq!(obfs_uri.as_deref(), Some("/camouflage"));
        }
        _ => panic!("expected snell"),
    }

    assert!(matches!(
        outbound_from_proxy_body("snell, 1.2.3.4, 11280, psk=secret, version=5").unwrap(),
        Outbound::Snell { version: 5, .. }
    ));
    assert!(matches!(
        outbound_from_proxy_body("snell, 1.2.3.4, 11280, psk=secret").unwrap(),
        Outbound::Snell {
            version: 1,
            reuse: false,
            ..
        }
    ));
}

#[test]
fn snell_rejects_incompatible_versions_and_options() {
    // Surge allows v5+reuse; Spike runtime shares the v4/v5 wire path.
    let v5_reuse =
        outbound_from_proxy_body("snell, 1.2.3.4, 11280, psk=secret, version=5, reuse=true")
            .unwrap();
    assert!(matches!(
        v5_reuse,
        Outbound::Snell {
            version: 5,
            reuse: true,
            ..
        }
    ));

    // v6 resolves to the SnellV6 outbound with mode/user-key.
    let v6 = outbound_from_proxy_body(
        "snell, 1.2.3.4, 11280, psk=secret, version=6, mode=unshaped, udp-port=11281",
    )
    .unwrap();
    assert!(matches!(
        v6,
        Outbound::SnellV6 {
            mode: crate::runtime::outbound::snell::v6::Mode::Unshaped,
            udp_port: Some(11281),
            ..
        }
    ));

    for (body, expected) in [
        (
            "snell, 1.2.3.4, 11280, psk=secret, version=latest",
            "invalid Snell version",
        ),
        (
            "snell, 1.2.3.4, 11280, psk=secret, version=6, mode=bogus",
            "must be `default`, `unshaped` or `unsafe-raw`",
        ),
        (
            "snell, 1.2.3.4, 11280, psk=secret, mode=unshaped",
            "only supported by v6",
        ),
        (
            "snell, 1.2.3.4, 11280, psk=secret, version=5, mode=unshaped",
            "only supported by v6",
        ),
        (
            "snell, 1.2.3.4, 11280, psk=secret, obfs=ws",
            "expects `http` or `tls`",
        ),
        (
            "snell, 1.2.3.4, 11280, psk=secret, version=6, obfs=http",
            "does not support obfuscation parameters",
        ),
        (
            "snell, 1.2.3.4, 11280, psk=secret, version=6, obfs-host=cdn.example.com",
            "does not support obfuscation parameters",
        ),
        (
            "snell, 1.2.3.4, 11280, psk=secret, version=4, udp-port=0",
            "must be between 1 and 65535",
        ),
        (
            "snell, 1.2.3.4, 11280, psk=secret, version=4, obfs=tls",
            "does not support TLS obfuscating",
        ),
        (
            "snell, 1.2.3.4, 11280, psk=secret, version=5, obfs=tls",
            "does not support TLS obfuscating",
        ),
        (
            "snell, 1.2.3.4, 11280, psk=secret, version=4, obfs=ws",
            "only supports `http`",
        ),
    ] {
        let error = outbound_from_proxy_body(body).unwrap_err();
        assert!(
            error.to_string().contains(expected),
            "unexpected error for `{body}`: {error:#}"
        );
    }
}

mod groups_and_paths;
mod validation_and_transport;
