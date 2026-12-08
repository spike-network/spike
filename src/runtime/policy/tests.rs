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
            Outbound::Http {
                client_fingerprint, ..
            }
            | Outbound::Socks5 {
                client_fingerprint, ..
            }
            | Outbound::Trojan {
                client_fingerprint, ..
            }
            | Outbound::AnyTls {
                client_fingerprint, ..
            }
            | Outbound::H2Connect {
                client_fingerprint, ..
            }
            | Outbound::Vmess {
                client_fingerprint, ..
            } => client_fingerprint,
            Outbound::Vless(config) => match config.reality {
                Some(reality) => reality.fingerprint(),
                None => config.client_fingerprint,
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
        Outbound::Http {
            client_identity: Some(_),
            ..
        }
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
            sni,
            skip_cert_verify,
            ..
        } => {
            assert_eq!(server, "1.2.3.4");
            assert_eq!(port, 443);
            assert!(uuid.contains("0233d11c"));
            assert!(tls);
            assert_eq!(sni.as_deref(), Some("www.example.com"));
            assert!(skip_cert_verify);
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
            assert!(config.tls && config.ws && config.ws_http_upgrade);
            assert_eq!(config.ws_path.as_deref(), Some("/up"));
        }
        _ => panic!("expected vless"),
    }
    // `uuid` names the user too; HTTPUpgrade only applies on top of ws.
    match outbound_from_proxy_body(&format!(
        "vless, 192.0.2.1, 80, uuid={id}, ws-http-upgrade=true"
    ))
    .unwrap()
    {
        Outbound::Vless(config) => assert!(!config.tls && !config.ws && !config.ws_http_upgrade),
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
                assert!(ws);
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
        Outbound::Http {
            server_cert_fingerprint_sha256,
            alpn,
            ..
        } => {
            assert_eq!(server_cert_fingerprint_sha256, Some([0x11; 32]));
            assert_eq!(alpn, ["http/1.1"]);
        }
        _ => panic!("expected HTTPS outbound"),
    }

    let outbound = outbound_from_proxy_body(
            "https, proxy.example, 443, sni=cdn.example.com, server-cert-verify-name=origin.example.com",
        )
        .unwrap();
    match outbound {
        Outbound::Http {
            sni,
            server_cert_verify_name,
            ..
        } => {
            assert_eq!(sni.as_deref(), Some("cdn.example.com"));
            assert_eq!(
                server_cert_verify_name.as_deref(),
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
        Outbound::Http {
            client_identity: Some(identity),
            ..
        } => identity,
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
            token,
            alpn,
            skip_cert_verify,
            ..
        } => {
            assert_eq!(token.as_deref(), Some("secret"));
            assert_eq!(alpn, vec!["h3".to_string()]);
            assert!(skip_cert_verify);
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
            sni,
            skip_cert_verify,
            port_hopping,
            ..
        } => {
            assert_eq!(server, "1.2.3.4");
            assert_eq!(port, 443);
            assert_eq!(password, "secret");
            assert_eq!(sni.as_deref(), Some("www.example.com"));
            assert!(skip_cert_verify);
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
            skip_cert_verify,
            reuse,
            ..
        } => {
            assert_eq!(server, "example.com");
            assert_eq!(port, 443);
            assert_eq!(password, "secret");
            assert!(skip_cert_verify);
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
        let Outbound::AnyTls {
            sni,
            skip_cert_verify,
            ..
        } = leaf.outbound
        else {
            panic!("expected AnyTLS");
        };
        assert_eq!(sni.as_deref(), Some("origin.example.test"));
        assert!(skip_cert_verify);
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
            sni,
            alpn,
            ..
        } = outbound
        else {
            panic!("expected AnyTLS")
        };
        assert_eq!(server, "203.0.113.10");
        assert_eq!(sni.as_deref(), Some("origin.example.test"));
        assert!(alpn.is_empty());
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

#[test]
fn unknown_leaf_underlying_policy_is_rejected() {
    let profile = parse_str(
        "[Proxy]\nEntry = socks5, proxy.example.test, 1080, underlying-proxy=Missing\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();

    let error = PolicyTable::from_profile(&profile).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("references unknown underlying policy `Missing`"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn conditional_underlying_cycle_is_rejected_for_the_group_member_only() {
    let profile = parse_str(
            "[Proxy]\nEntry = socks5, entry.example.test, 1080, underlying-proxy=Relay\nExit = socks5, exit.example.test, 1080\n[Proxy Group]\nRelay = select, Entry, Exit\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();

    let table = PolicyTable::from_profile(&profile).unwrap();
    let error = table
        .validate_group_member_underlying("Relay", "Entry")
        .unwrap_err();
    assert!(
        format!("{error:#}").contains("Relay -> Entry -> Relay"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn conditional_underlying_cycle_does_not_reject_safe_nested_group_route() {
    let profile = parse_str(
            "[Proxy]\nExit = snell, exit.example.test, 443, psk=mock-secret, version=5, underlying-proxy=Relay\nLoop = socks5, loop.example.test, 1080, underlying-proxy=Relay\nEntry = socks5, entry.example.test, 1080\n[Proxy Group]\nRelay = select, Loop, Entry\nDestination = select, Exit\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();

    let table = PolicyTable::from_profile(&profile).unwrap();
    table
        .validate_group_member_underlying("Destination", "Exit")
        .unwrap();
    let error = table
        .validate_group_member_underlying("Relay", "Loop")
        .unwrap_err();
    assert!(
        format!("{error:#}").contains("Relay -> Loop -> Relay"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn group_underlying_cycle_is_rejected_for_the_group_member_only() {
    let profile = parse_str(
            "[Proxy]\nEntry = socks5, entry.example.test, 1080\n[Proxy Group]\nRelay = select, Entry, DIRECT, underlying-proxy=Hop\nHop = select, Relay\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();

    let table = PolicyTable::from_profile(&profile).unwrap();
    let error = table
        .validate_group_member_underlying("Relay", "Entry (via Hop)")
        .unwrap_err();
    assert!(
        format!("{error:#}").contains("Relay -> Entry (via Hop) -> Hop -> Relay"),
        "unexpected error: {error:#}"
    );
    table
        .validate_group_member_underlying("Relay", "DIRECT")
        .unwrap();
}

#[test]
fn underlying_validation_preserves_pure_group_cycle_contract() {
    let profile = parse_str(
            "[Proxy]\nEntry = socks5, entry.example.test, 1080, underlying-proxy=Outer\n[Proxy Group]\nOuter = select, First\nFirst = select, Second\nSecond = select, First\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();

    PolicyTable::from_profile(&profile)
        .unwrap()
        .validate_group_policy_references()
        .unwrap();
}

#[test]
fn expanded_group_member_validation_rejects_unknown_members() {
    for kind in ["select", "url-test", "fallback", "load-balance"] {
        let profile = parse_str(
            &format!("[Proxy Group]\nChoice = {kind},DIRECT,Missing\n"),
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let error = PolicyTable::from_profile(&profile)
            .unwrap()
            .validate_group_policy_references()
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "Policy group Choice references an unavailable policy"
        );
        let detail = crate::runtime::user_error::error_detail(&error).unwrap();
        assert_eq!(detail.code, "profile.group_member_unavailable");
        assert_eq!(detail.args["group"], "Choice");
        assert_eq!(detail.args["member"], "Missing");
    }
    for members in ["node", "direct", "reject", "other"] {
        let profile = parse_str(
            &format!(
                "[Proxy]\nNode = direct\n[Proxy Group]\nChoice = select,{members}\nOther = select,DIRECT\n"
            ),
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let error = PolicyTable::from_profile(&profile)
            .unwrap()
            .validate_group_policy_references()
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "Policy group Choice references an unavailable policy",
            "{members}"
        );
        let detail = crate::runtime::user_error::error_detail(&error).unwrap();
        assert_eq!(detail.code, "profile.group_member_unavailable", "{members}");
    }
    let profile = parse_str(
        "[Proxy]\nNode = direct\n[Proxy Group]\nChoice = select,Node,DIRECT,REJECT,Other\nOther = select,DIRECT\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    PolicyTable::from_profile(&profile)
        .unwrap()
        .validate_group_policy_references()
        .unwrap();
}

#[test]
fn underlying_proxy_parsed() {
    let leaf = leaf_from_proxy_body(
            "ss, 1.2.3.4, 8388, encrypt-method=aes-128-gcm, password=x, udp-port=8389, underlying-proxy=Relay",
        )
        .unwrap();
    assert_eq!(leaf.underlying.as_deref(), Some("Relay"));
    match leaf.outbound {
        Outbound::Shadowsocks {
            server,
            port,
            udp_port,
            ..
        } => {
            assert_eq!(server, "1.2.3.4");
            assert_eq!(port, 8388);
            assert_eq!(udp_port, Some(8389));
        }
        _ => panic!("expected ss"),
    }
}

#[test]
fn interface_binding_parameters_are_compiled() {
    let leaf = leaf_from_proxy_body(
        "direct, interface=eth0, allow-other-interface=true, dns-follow-interface=true",
    )
    .unwrap();
    let binding = leaf.interface.unwrap();
    assert_eq!(binding.name(), "eth0");
    assert!(binding.allow_other());
    assert!(binding.dns_follow());

    let error = leaf_from_proxy_body("direct, dns-follow-interface=true").unwrap_err();
    assert!(error.to_string().contains("require interface"));
}

#[test]
fn ip_version_parameter_is_compiled_per_policy() {
    for body in [
        "http, proxy.example.test, 8080",
        "ssh, proxy.example.test, 22, username=mock-user, password=mock-pass",
        "direct",
    ] {
        let definition = crate::profile::parse_proxy_definition(body).unwrap();
        let presentation = crate::profile::proxy_editor_presentation(&definition).unwrap();
        let default = presentation.default_values["ip-version"];
        assert_eq!(
            leaf_from_proxy_body(body).unwrap().ip_version,
            crate::runtime::outbound::IpVersion::parse(default).unwrap()
        );
    }
    let leaf =
        leaf_from_proxy_body("http, proxy.example.test, 8080, ip-version=prefer-v6").unwrap();
    assert_eq!(
        leaf.ip_version,
        crate::runtime::outbound::IpVersion::PreferV6
    );
    assert_eq!(
        leaf_from_proxy_body("direct").unwrap().ip_version,
        crate::runtime::outbound::IpVersion::Dual
    );
}

#[test]
fn socket_parameters_are_compiled() {
    let leaf = leaf_from_proxy_body("direct, tfo=true, tos=0xb8").unwrap();
    assert!(leaf.tfo);
    assert_eq!(leaf.tos, Some(184));
    assert_eq!(
        leaf_from_proxy_body("direct, tos=255").unwrap().tos,
        Some(255)
    );
    for body in ["direct, tos=256", "direct, tos=-1", "direct, tos=0x100"] {
        assert!(leaf_from_proxy_body(body).is_err(), "{body}");
    }
}

#[test]
fn leaf_socket_settings_apply_only_to_its_physical_dial() {
    let outer = leaf_from_proxy_body(
        "http, proxy.example.test, 8080, underlying-proxy=Entry, interface=en1, tfo=true, tos=16",
    )
    .unwrap();
    let entry = leaf_from_proxy_body("direct, tfo=false, tos=32").unwrap();
    let capture_interface =
        crate::runtime::outbound::InterfaceBinding::new("en0", false, true).unwrap();
    let base =
        crate::runtime::outbound::DialOptions::default().with_interface(Some(capture_interface));
    let outer_options = outer.physical_dial_options(base);
    let entry_options = entry.physical_dial_options(base);
    assert!(outer_options.tfo);
    assert_eq!(outer_options.tos, Some(16));
    assert_eq!(outer_options.interface.unwrap().name(), "en1");
    assert!(!entry_options.tfo);
    assert_eq!(entry_options.tos, Some(32));
    assert_eq!(entry_options.interface, Some(capture_interface));
}

#[test]
fn trust_tunnel_requires_credentials_while_h2_connect_does_not() {
    for body in [
        "trust-tunnel, 192.0.2.1, 443",
        "trust-tunnel, 192.0.2.1, 443, username=mock-user",
        "trust-tunnel, 192.0.2.1, 443, password=mock-pass",
        "trust-tunnel, 192.0.2.1, 443, username=, password=mock-pass",
        "trust-tunnel, 192.0.2.1, 443, username=mock-user, password=",
    ] {
        assert!(outbound_from_proxy_body(body).is_err(), "{body}");
    }

    assert!(matches!(
        outbound_from_proxy_body(
            "trust-tunnel, 192.0.2.1, 443, username=mock-user, password=mock-pass"
        )
        .unwrap(),
        Outbound::H2Connect {
            username: Some(ref username),
            password: Some(ref password),
            trust_tunnel: true,
            h3: false,
            ..
        } if username == "mock-user" && password == "mock-pass"
    ));
    assert!(matches!(
        outbound_from_proxy_body("h2-connect, 192.0.2.1, 443").unwrap(),
        Outbound::H2Connect {
            username: None,
            password: None,
            trust_tunnel: false,
            h3: false,
            ..
        }
    ));
}

#[test]
fn trust_tunnel_client_random_rules_parse_and_validate() {
    use spike_transport::ClientRandomRule;
    let base = "trust-tunnel, proxy.example.test, 443, username=mock-user, password=mock-pass";
    let rule = |extra: &str| match outbound_from_proxy_body(&format!("{base}, {extra}")) {
        Ok(Outbound::H2Connect { client_random, .. }) => Ok(client_random),
        Ok(other) => panic!("unexpected outbound {other:?}"),
        Err(error) => Err(error.to_string()),
    };

    assert_eq!(
        rule("client-random-auth-key=00FF").unwrap(),
        Some(ClientRandomRule::AuthKey(vec![0x00, 0xff]))
    );
    assert_eq!(
        rule("client-random-prefix=aabb/f00f").unwrap(),
        Some(ClientRandomRule::Prefix {
            prefix: vec![0xaa, 0xbb],
            mask: Some(vec![0xf0, 0x0f]),
        })
    );
    assert_eq!(
        rule("h3=true, client-random-prefix=aabb").unwrap(),
        Some(ClientRandomRule::Prefix {
            prefix: vec![0xaa, 0xbb],
            mask: None,
        })
    );

    for (extra, message) in [
        (
            "client-random-auth-key=0",
            "The value of `client-random-auth-key` is invalid.",
        ),
        (
            "client-random-auth-key=",
            "The value of `client-random-auth-key` is invalid.",
        ),
        (
            "client-random-prefix=aabb/ff",
            "The value of `client-random-prefix` is invalid.",
        ),
        (
            "client-random-prefix=xyz0",
            "The value of `client-random-prefix` is invalid.",
        ),
        (
            "client-random-auth-key=00ff, client-random-prefix=aa",
            "cannot be used together",
        ),
        ("client-random-auth-key=00ff, sni=off", "requires an SNI"),
    ] {
        let error = rule(extra).unwrap_err();
        assert!(error.contains(message), "{extra}: {error}");
    }

    let on_ip = "trust-tunnel, 192.0.2.1, 443, username=mock-user, password=mock-pass, \
                 client-random-auth-key=00ff";
    assert!(
        outbound_from_proxy_body(on_ip)
            .unwrap_err()
            .to_string()
            .contains("requires an SNI")
    );
    assert!(outbound_from_proxy_body(&format!("{on_ip}, sni=proxy.example.test")).is_ok());
    assert!(
        outbound_from_proxy_body("h2-connect, proxy.example.test, 443, client-random-prefix=aa")
            .unwrap_err()
            .to_string()
            .contains("only supported by trust-tunnel")
    );
}

#[test]
fn h2_connect_udp_relay_is_explicit_and_excludes_trust_tunnel() {
    assert!(matches!(
        outbound_from_proxy_body("h2-connect, proxy.example.test, 443, udp-relay=true").unwrap(),
        Outbound::H2Connect {
            udp_relay: true,
            trust_tunnel: false,
            h3: false,
            ..
        }
    ));
    assert!(matches!(
        outbound_from_proxy_body("h2-connect, proxy.example.test, 443").unwrap(),
        Outbound::H2Connect {
            udp_relay: false,
            trust_tunnel: false,
            h3: false,
            ..
        }
    ));
    assert!(outbound_from_proxy_body(
            "trust-tunnel, proxy.example.test, 443, username=mock-user, password=mock-pass, udp-relay=true"
        )
        .is_err());
    assert!(leaf_from_proxy_body(
            "h2-connect, proxy.example.test, 443, udp-relay=true, shadow-tls-password=mock-secret, shadow-tls-sni=cover.example.test"
        )
        .is_err());
}

#[test]
fn trust_tunnel_h3_is_explicit_and_type_scoped() {
    assert!(matches!(
        outbound_from_proxy_body(
            "trust-tunnel, proxy.example.test, 443, username=mock-user, password=mock-pass, h3=true"
        )
        .unwrap(),
        Outbound::H2Connect {
            trust_tunnel: true,
            h3: true,
            ..
        }
    ));
    assert!(matches!(
        outbound_from_proxy_body(
            "trust-tunnel, proxy.example.test, 443, username=mock-user, password=mock-pass"
        )
        .unwrap(),
        Outbound::H2Connect {
            trust_tunnel: true,
            h3: false,
            ..
        }
    ));
    assert!(outbound_from_proxy_body(
            "trust-tunnel, proxy.example.test, 443, username=mock-user, password=mock-pass, h3=maybe"
        )
        .is_err());
    assert!(outbound_from_proxy_body("h2-connect, proxy.example.test, 443, h3=true").is_err());
}

#[test]
fn sip003_plugin_is_parsed_and_rejects_unsupported_stacking() {
    let leaf = leaf_from_proxy_body(
            "ss, 192.0.2.1, 8388, encrypt-method=aes-128-gcm, password=mock-secret, plugin=mock-plugin, plugin-opts=mode=ws",
        )
        .unwrap();
    match leaf.outbound {
        Outbound::Shadowsocks {
            plugin,
            plugin_opts,
            ..
        } => {
            assert_eq!(plugin.as_deref(), Some("mock-plugin"));
            assert_eq!(plugin_opts.as_deref(), Some("mode=ws"));
        }
        _ => panic!("expected Shadowsocks"),
    }

    for body in [
        "ss, 192.0.2.1, 8388, encrypt-method=aes-128-gcm, password=mock-secret, plugin-opts=mode=ws",
        "ss, 192.0.2.1, 8388, encrypt-method=aes-128-gcm, password=mock-secret, plugin=mock-plugin, obfs=http",
        "ss, 192.0.2.1, 8388, encrypt-method=aes-128-gcm, password=mock-secret, plugin=mock-plugin, udp-relay=true",
    ] {
        assert!(outbound_from_proxy_body(body).is_err(), "{body}");
    }
}

#[test]
fn per_policy_probe_settings_are_parsed() {
    let leaf = leaf_from_proxy_body(
            "http, 1.2.3.4, 8080, test-url=https://probe.example.test/204, test-timeout=45, test-udp=dns.example.test@203.0.113.53",
        )
        .unwrap();
    assert_eq!(
        leaf.test_url.as_deref(),
        Some("https://probe.example.test/204")
    );
    assert_eq!(leaf.test_timeout, Some(Duration::from_secs(45)));
    assert_eq!(
        leaf.test_udp
            .as_ref()
            .map(|target| target.hostname.as_str()),
        Some("dns.example.test")
    );
}

#[test]
fn invalid_per_policy_probe_timeout_is_rejected() {
    let error = leaf_from_proxy_body("http, 1.2.3.4, 8080, test-timeout=eventually").unwrap_err();
    assert!(error.to_string().contains("invalid test-timeout"));
}

#[test]
fn tailscale_binds_its_own_interface_while_wireguard_still_rejects_one() {
    let options = ParseOptions {
        expand_includes: false,
        ..Default::default()
    };
    let profile = parse_str(
        "[Proxy]\nTailnet = tailscale, section-name=mock-tailnet, interface=en0, dns-follow-interface=true\nPlain = tailscale, section-name=mock-tailnet\n[Tailscale mock-tailnet]\nauth-key=mock-secret\n",
        &options,
    )
    .unwrap();
    let table = PolicyTable::from_profile(&profile).unwrap();
    let bound = table.find_leaf("Tailnet").unwrap();
    let Outbound::Tailscale(config) = &bound.outbound else {
        panic!("expected a Tailscale leaf");
    };
    assert!(config.bound_interface);
    let binding = bound.interface.unwrap();
    assert_eq!(binding.name(), "en0");
    assert!(binding.dns_follow());
    let Outbound::Tailscale(plain) = &table.find_leaf("Plain").unwrap().outbound else {
        panic!("expected a Tailscale leaf");
    };
    assert!(!plain.bound_interface);

    let profile = parse_str(
        "[Proxy]\nTunnel = wireguard, section-name=mock-tunnel, interface=en0\n\
         [WireGuard mock-tunnel]\n\
         private-key=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\n\
         self-ip=192.0.2.2\n\
         peer=(public-key=AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=, allowed-ips=192.0.2.0/24, endpoint=203.0.113.2:51820)\n",
        &options,
    )
    .unwrap();
    let error = PolicyTable::from_profile(&profile).err().unwrap();
    assert!(format!("{error:#}").contains("not supported by wireguard"));
}

#[test]
fn layer3_test_url_accepts_http_and_https_and_rejects_invalid_urls() {
    for (url, accepted) in [
        ("http://probe.example.test/", true),
        ("https://probe.example.test/", true),
        ("https://[2001:db8::1]:8443/probe?check=1", true),
        ("ftp://probe.example.test/", false),
        ("http://", false),
        ("https://mock-user:mock-secret@probe.example.test/", false),
        ("https://probe.example.test:0/", false),
        ("https://probe.example.test:65536/", false),
        ("/probe", false),
    ] {
        let profile = parse_str(
                &format!(
                    "[Proxy]\nTailnet = tailscale, section-name=mock-tailnet, test-url={url}\n[Tailscale mock-tailnet]\nauth-key=mock-secret\n"
                ),
                &ParseOptions {
                    expand_includes: false,
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(
            PolicyTable::from_profile(&profile).is_ok(),
            accepted,
            "{url}"
        );

        let profile = parse_str(
                &format!(
                    "[Proxy]\nTunnel = wireguard, section-name=mock-tunnel, test-url={url}\n\
                     [WireGuard mock-tunnel]\n\
                     private-key=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\n\
                     self-ip=192.0.2.2\n\
                     peer=(public-key=AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=, allowed-ips=192.0.2.0/24, endpoint=203.0.113.2:51820)\n"
                ),
                &ParseOptions {
                    expand_includes: false,
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(
            PolicyTable::from_profile(&profile).is_ok(),
            accepted,
            "{url}"
        );
    }
}

#[test]
fn policy_test_url_validation_does_not_disclose_credentials() {
    let error = leaf_from_proxy_body(
        "http, proxy.example.test, 8080, test-url=https://mock-user:mock-secret@probe.example.test/",
    )
    .unwrap_err();
    let detail = format!("{error:#}");
    assert!(detail.contains("must not contain credentials"));
    assert!(!detail.contains("mock-secret"));
}

#[test]
fn invalid_per_policy_udp_probe_target_is_rejected() {
    let error = leaf_from_proxy_body("http, 1.2.3.4, 8080, test-udp=dns.example.test@2001:db8::53")
        .unwrap_err();
    assert!(error.to_string().contains("invalid test-udp"));
}

fn table_without_includes(source: &str) -> anyhow::Result<PolicyTable> {
    let profile = parse_str(
        source,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    PolicyTable::from_profile(&profile)
}

#[test]
fn policy_table_rejects_exact_name_collisions() {
    for (source, expected) in [
        (
            "[Proxy]\nShared = http, 127.0.0.1, 8000\n[Proxy Group]\nShared = select, DIRECT\n",
            "[Proxy Group] entry `Shared` conflicts with [Proxy] entry `Shared`",
        ),
        (
            "[Proxy]\nREJECT = http, 127.0.0.1, 8000\n",
            "[Proxy] entry `REJECT` conflicts with built-in policy `REJECT`",
        ),
        (
            "[Proxy Group]\nDIRECT = select, REJECT\n",
            "[Proxy Group] entry `DIRECT` conflicts with built-in policy `DIRECT`",
        ),
    ] {
        let error = table_without_includes(source).unwrap_err().to_string();
        assert!(error.contains("policy name collision"), "{error}");
        assert!(error.contains(expected), "{error}");
        assert!(!error.contains("case-insensitive"), "{error}");
    }
}

#[test]
fn proxy_entry_named_direct_keeps_builtin_direct() {
    let table = table_without_includes(
        "[Proxy]\nDIRECT = direct, interface=en1\nNode = http, 127.0.0.1, 8000\n\
         [Proxy Group]\nG = select, DIRECT, Node\n",
    )
    .unwrap();
    let direct = table.find_leaf("DIRECT").unwrap();
    assert!(matches!(direct.outbound, Outbound::Direct));
    assert!(direct.interface.is_none());
    assert_eq!(table.find_group("G").unwrap().members, ["DIRECT", "Node"]);
}

#[test]
fn case_distinct_policy_names_coexist() {
    let table = table_without_includes(
        "[Proxy]\nNode = http, 127.0.0.1, 8000\nnode = http, 127.0.0.1, 8001\n\
         direct = http, 127.0.0.1, 8002\nDirect = http, 127.0.0.1, 8003\n\
         [Proxy Group]\nProxy = select, Node, direct\nproxy = select, node, Direct\n\
         reject = select, include-other-group=proxy\n",
    )
    .unwrap();
    assert!(matches!(
        &table.find_leaf("Node").unwrap().outbound,
        Outbound::Http { port: 8000, .. }
    ));
    assert!(matches!(
        &table.find_leaf("node").unwrap().outbound,
        Outbound::Http { port: 8001, .. }
    ));
    assert!(matches!(
        &table.find_leaf("direct").unwrap().outbound,
        Outbound::Http { port: 8002, .. }
    ));
    assert!(matches!(
        &table.find_leaf("Direct").unwrap().outbound,
        Outbound::Http { port: 8003, .. }
    ));
    assert!(matches!(
        table.find_leaf("DIRECT").unwrap().outbound,
        Outbound::Direct
    ));
    assert!(table.find_leaf("NODE").is_none());
    assert_eq!(
        table.find_group("Proxy").unwrap().members,
        ["Node", "direct"]
    );
    assert_eq!(
        table.find_group("proxy").unwrap().members,
        ["node", "Direct"]
    );
    assert_eq!(
        table.find_group("reject").unwrap().members,
        ["node", "Direct"]
    );
    assert!(table.find_group("PROXY").is_none());
}

#[test]
fn group_members_resolve_by_exact_case() {
    for source in [
        "[Proxy]\nNode = http, 127.0.0.1, 8000\n[Proxy Group]\nG = select, node\n",
        "[Proxy Group]\nSource = select, DIRECT\nG = select, include-other-group=source\n",
    ] {
        let result = table_without_includes(source)
            .and_then(|table| table.validate_group_policy_references());
        assert!(result.is_err(), "{source:?}");
    }
    table_without_includes(
        "[Proxy]\nNode = http, 127.0.0.1, 8000\n[Proxy Group]\nSource = select, Node\n\
         G = select, include-other-group=Source\n",
    )
    .unwrap()
    .validate_group_policy_references()
    .unwrap();
}

#[test]
fn exact_same_namespace_names_keep_existing_last_wins_behavior() {
    let profile = parse_str(
        r#"
[Proxy]
Node = http, first.example, 8000
Node = http, second.example, 8001
[Proxy Group]
Group = select, DIRECT
Group = select, Node
"#,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();

    let table = PolicyTable::from_profile(&profile).unwrap();
    assert!(matches!(
        &table.find_leaf("Node").unwrap().outbound,
        Outbound::Http { server, port, .. }
            if server == "second.example" && *port == 8001
    ));
    assert_eq!(table.find_group("Group").unwrap().members, ["Node"]);
    assert_eq!(table.group_order, ["Group"]);
}

#[test]
fn compile_select_group() {
    let p = parse_str(
        r#"
[Proxy]
A = http, 1.1.1.1, 80
B = socks5, 1.1.1.1, 1080
[Proxy Group]
G = select, A, B
[Rule]
FINAL,G
"#,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let table = PolicyTable::from_profile(&p).unwrap();
    let g = table.find_group("G").unwrap();
    assert_eq!(g.kind, GroupKind::Select);
    assert_eq!(g.members, vec!["A", "B"]);
}

#[test]
fn edited_subnet_conditions_compile_in_display_order() {
    use crate::profile::{
        group_network_conditions, parse_group_definition, replace_group_network_conditions,
        serialize_group_definition,
    };
    let original = parse_group_definition(
        "SsId,default=DIRECT,SSID:Example=DIRECT,hidden=true,SSID:Example=REJECT,cellular=REJECT,policy-path=DIRECT",
    ).unwrap();
    let mut conditions = group_network_conditions(&original).conditions;
    conditions.reverse();
    let edited = replace_group_network_conditions(&original, &conditions).unwrap();
    let body = serialize_group_definition(&edited).unwrap();
    let profile = parse_str(
        &format!("[Proxy Group]\nNetwork = {body}\n[Rule]\nFINAL,Network\n"),
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let table = PolicyTable::from_profile(&profile).unwrap();
    let group = table.find_group("Network").unwrap();
    assert_eq!(group.subnet_conditions.len(), 4);
    assert_eq!(group.subnet_conditions[0].1, "REJECT");
    for ((expression, policy), (compiled, member)) in
        conditions.iter().zip(&group.subnet_conditions[1..])
    {
        assert_eq!(&NetworkExpression::parse(expression).unwrap(), compiled);
        assert_eq!(policy, member);
    }
    assert_eq!(group.default_member.as_deref(), Some("DIRECT"));
}

#[test]
fn compile_subnet_group_preserves_condition_order_and_members() {
    let profile = parse_str(
        r#"
[Proxy]
Wifi = http, wifi.example.test, 8080
Office = http, office.example.test, 8080
Mobile = http, mobile.example.test, 8080
Fallback = http, fallback.example.test, 8080
[Proxy Group]
Network = subnet, default=Fallback, cellular=Mobile, TYPE:WIFI=Wifi, SSID:Office-*=Office
[Rule]
FINAL,Network
"#,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let table = PolicyTable::from_profile(&profile).unwrap();
    let group = table.find_group("Network").unwrap();
    assert_eq!(group.kind, GroupKind::Subnet);
    assert_eq!(group.members, ["Mobile", "Wifi", "Office", "Fallback"]);
    assert_eq!(group.default_member.as_deref(), Some("Fallback"));
    assert!(matches!(
        group.subnet_conditions[0].0,
        NetworkExpression::Type(crate::runtime::network::NetworkType::Cellular)
    ));
    assert!(matches!(
        group.subnet_conditions[1].0,
        NetworkExpression::Type(crate::runtime::network::NetworkType::Wifi)
    ));
    assert!(matches!(
        &group.subnet_conditions[2].0,
        NetworkExpression::Ssid(pattern) if pattern == "Office-*"
    ));
}

#[test]
fn include_all_proxies() {
    let p = parse_str(
        r#"
[Proxy]
HK = http, 1.1.1.1, 80
US = http, 1.1.1.1, 81
[Proxy Group]
Auto = url-test, include-all-proxies=true, interval=60, tolerance=50
[Rule]
FINAL,Auto
"#,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let table = PolicyTable::from_profile(&p).unwrap();
    let g = table.find_group("Auto").unwrap();
    assert_eq!(g.kind, GroupKind::UrlTest);
    assert!(g.members.iter().any(|m| m == "HK"));
    assert!(g.members.iter().any(|m| m == "US"));
    assert_eq!(g.interval, Duration::from_secs(60));
    assert_eq!(g.tolerance_ms, 50);
}

#[test]
fn include_all_proxies_uses_full_policy_regex_semantics() {
    let profile = parse_str(
        r#"
[Proxy]
Primary HK = http, 203.0.113.1, 80
Backup HK = http, 203.0.113.2, 80
Primary SG = http, 203.0.113.3, 80
[Proxy Group]
Auto = url-test, include-all-proxies=true, policy-regex-filter="^(?!Backup).* HK$"
"#,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();

    let table = PolicyTable::from_profile(&profile).unwrap();
    let group = table.find_group("Auto").unwrap();
    assert_eq!(group.members, ["Primary HK"]);
}

#[test]
fn smart_group_parses_ordered_policy_filter_priorities() {
    let profile = parse_str(
        r#"
[Proxy]
HK Premium = http, 127.0.0.1, 8080
US Standard = http, 127.0.0.1, 8081
[Proxy Group]
Adaptive = smart, HK Premium, US Standard, policy-priority="^(?!US)HK:0.5;(?i)Standard$:1.5"
"#,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();

    let table = PolicyTable::from_profile(&profile).unwrap();
    let group = table.find_group("Adaptive").unwrap();
    assert_eq!(group.kind, GroupKind::Smart);
    assert_eq!(group.smart_priorities.len(), 2);
    assert_eq!(group.smart_priority_adjustment("HK Premium"), 0.5);
    assert_eq!(group.smart_priority_adjustment("US STANDARD"), 1.5);
    assert_eq!(group.smart_priority_adjustment("hk premium"), 1.0);
    assert_eq!(group.smart_priority_adjustment("other"), 1.0);

    let cloned = group.smart_priorities[0].clone();
    assert!(Arc::ptr_eq(
        &group.smart_priorities[0].matcher,
        &cloned.matcher
    ));
}

#[test]
fn smart_include_other_group_flattens_forward_references_and_filters_members() {
    let profile = parse_str(
        r#"
[Proxy]
🇯🇵 FCLD 01 = http, 127.0.0.1, 8080
🇺🇸 FCLD 01 = http, 127.0.0.1, 8081
[Proxy Group]
🇯🇵 All = smart, include-other-group="🇯🇵 FCLD"
🇯🇵 FCLD = smart, include-other-group="☁️ FCLD", policy-regex-filter=🇯🇵
☁️ FCLD = select, 🇯🇵 FCLD 01, 🇺🇸 FCLD 01
"#,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();

    let table = PolicyTable::from_profile(&profile).unwrap();
    assert_eq!(table.find_group("🇯🇵 FCLD").unwrap().members, ["🇯🇵 FCLD 01"]);
    assert_eq!(table.find_group("🇯🇵 All").unwrap().members, ["🇯🇵 FCLD 01"]);
}

#[test]
fn smart_include_other_group_leaves_pending_provider_empty() {
    let profile = parse_str(
        r#"
[Proxy Group]
🇯🇵 FCLD = smart, include-other-group="☁️ FCLD", policy-regex-filter=🇯🇵
☁️ FCLD = select, policy-path=https://provider.example.test/fcld.list
"#,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();

    let table = PolicyTable::from_profile(&profile).unwrap();
    assert!(table.find_group("🇯🇵 FCLD").unwrap().members.is_empty());
}

#[tokio::test]
async fn group_underlying_derives_every_direct_proxy_member() {
    let profile = parse_str(
        r#"
[Proxy]
Relay = socks5, relay.example.test, 1080
Hop = socks5, hop.example.test, 1080
Own = socks5, own.example.test, 1080, underlying-proxy=Hop
[Proxy Group]
Provider = select, policy-path=policy-path/nodes.list, external-policy-modifier="underlying-proxy=Hop"
Nested = select, Own
All = select, include-all-proxies=true, policy-regex-filter=^Own$, underlying-proxy=Relay
Chained = select, Own, Nested, DIRECT, REJECT, include-other-group=Provider, underlying-proxy=Relay
"#,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let mut table = PolicyTable::from_profile(&profile).unwrap();
    assert_eq!(
        table.find_group("All").unwrap().members,
        ["Own (via Relay)"]
    );
    let fixture_dir =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/fixtures/synthetic");
    let report = table
        .load_policy_paths(
            &profile,
            crate::runtime::provider::policy_path::PolicyPathLoadOptions {
                base_dir: fixture_dir,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(report.ok());
    for round in 0..2 {
        if round == 1 {
            // Deriving again starts from the declared names.
            let leaves = table.leaves.len();
            table.derive_group_underlying_members().unwrap();
            assert_eq!(table.leaves.len(), leaves);
        }
        assert_eq!(
            table.find_group("Chained").unwrap().members,
            [
                "Own (via Relay)",
                "Nested",
                "DIRECT",
                "REJECT",
                "NodeA (via Relay)",
                "NodeB (via Relay)",
            ]
        );
    }
    // The declared policies and nested groups keep their own settings.
    assert_eq!(table.find_group("Nested").unwrap().members, ["Own"]);
    assert_eq!(
        table.find_group("Provider").unwrap().members,
        ["NodeA", "NodeB"]
    );
    assert_eq!(
        table.find_leaf("NodeA").unwrap().underlying.as_deref(),
        Some("Hop")
    );
    assert_eq!(
        table.find_leaf("Own").unwrap().underlying.as_deref(),
        Some("Hop")
    );
    // The group value overrides the member's own, including provider modifiers.
    for name in ["Own (via Relay)", "NodeA (via Relay)"] {
        assert_eq!(
            table.find_leaf(name).unwrap().underlying.as_deref(),
            Some("Relay")
        );
    }
    assert!(table.derived_leaf("nodea (VIA relay)").is_none());
    let origin = table.derived_leaf("NodeA (via Relay)").unwrap();
    assert_eq!(
        (origin.base.as_str(), origin.via.as_str()),
        ("NodeA", "Relay")
    );
    assert!(table.derived_leaf("NodeA").is_none());
}

#[test]
fn group_underlying_rejects_subnet_groups_and_name_collisions() {
    let load = |source: &str| {
        let profile = parse_str(
            source,
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        PolicyTable::from_profile(&profile).map(|_| ())
    };
    let error = load(
        "[Proxy]\nLeaf = http, leaf.example.test, 8080\nRelay = http, relay.example.test, 8080\n\
         [Proxy Group]\nNet = subnet, default=Leaf, underlying-proxy=Relay\n",
    )
    .unwrap_err();
    assert!(
        format!("{error:#}")
            .contains("subnet policy group `Net` does not support underlying-proxy"),
        "{error:#}"
    );
    let error = load(
        "[Proxy]\nLeaf = http, leaf.example.test, 8080\nRelay = http, relay.example.test, 8080\n\
         Leaf (via Relay) = http, taken.example.test, 8080\n\
         [Proxy Group]\nG = select, Leaf, underlying-proxy=Relay\n",
    )
    .unwrap_err();
    assert!(
        format!("{error:#}")
            .contains("derived policy `Leaf (via Relay)` conflicts with an existing policy"),
        "{error:#}"
    );
    let error = load(
        "[Proxy]\nLeaf = http, leaf.example.test, 8080\n\
         [Proxy Group]\nG = select, Leaf, underlying-proxy=Missing\n",
    )
    .unwrap_err();
    assert!(format!("{error:#}").contains("Missing"), "{error:#}");
}

#[tokio::test]
async fn smart_include_other_group_expands_members_after_policy_path_load() {
    let profile = parse_str(
        r#"
[Proxy Group]
Filtered = smart, include-other-group=Provider, policy-regex-filter=NodeA
Provider = select, policy-path=policy-path/nodes.list
"#,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let mut table = PolicyTable::from_profile(&profile).unwrap();
    assert!(table.find_group("Filtered").unwrap().members.is_empty());

    let fixture_dir =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/fixtures/synthetic");
    let report = table
        .load_policy_paths(
            &profile,
            crate::runtime::provider::policy_path::PolicyPathLoadOptions {
                base_dir: fixture_dir,
                ..Default::default()
            },
        )
        .await
        .unwrap();

    assert!(report.ok());
    assert_eq!(report.proxies_added, 2);
    assert_eq!(table.find_group("Filtered").unwrap().members, ["NodeA"]);
}

#[tokio::test]
async fn policy_paths_load_concurrently_before_ordered_injection() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::Notify;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let arrived = Arc::new(AtomicUsize::new(0));
    let notify = Arc::new(Notify::new());
    tokio::spawn({
        let arrived = arrived.clone();
        let notify = notify.clone();
        async move {
            for index in 0..2 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let arrived = arrived.clone();
                let notify = notify.clone();
                tokio::spawn(async move {
                    let mut request = [0u8; 1024];
                    assert!(socket.read(&mut request).await.unwrap() > 0);
                    arrived.fetch_add(1, Ordering::SeqCst);
                    notify.notify_waiters();
                    loop {
                        let notified = notify.notified();
                        if arrived.load(Ordering::SeqCst) == 2 {
                            break;
                        }
                        notified.await;
                    }
                    let body =
                        format!("Mock Node {index} = http, proxy-{index}.example.test, 8080\n");
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    socket.write_all(response.as_bytes()).await.unwrap();
                });
            }
        }
    });

    let profile = parse_str(
        &format!(
            "[Proxy Group]\nOne = select, policy-path=http://{address}/one.list\n\
                 Two = select, policy-path=http://{address}/two.list\n"
        ),
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let mut table = PolicyTable::from_profile(&profile).unwrap();
    let opts = crate::runtime::provider::policy_path::PolicyPathLoadOptions {
        cache_dir: std::env::temp_dir().join(format!(
            "spike-policy-path-parallel-{}",
            rand::random::<u64>()
        )),
        force_refresh: true,
        allow_stale_on_error: false,
        timeout: Duration::from_secs(2),
        ..Default::default()
    };

    let report = tokio::time::timeout(
        Duration::from_secs(3),
        table.load_policy_paths(&profile, opts),
    )
    .await
    .expect("parallel policy-path loading stalled")
    .unwrap();
    assert!(report.ok());
    assert_eq!(report.groups_loaded, 2);
    assert_eq!(report.proxies_added, 2);
    assert_eq!(arrived.load(Ordering::SeqCst), 2);
    assert!(table.find_leaf("Mock Node 0").is_some());
    assert!(table.find_leaf("Mock Node 1").is_some());
    assert!(table.find_leaf("mock node 0").is_none());
}

#[tokio::test]
async fn policy_path_progress_is_reported_before_the_batch_finishes() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::{Notify, mpsc};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let slow_started = Arc::new(Notify::new());
    let release_slow = Arc::new(Notify::new());
    tokio::spawn({
        let slow_started = Arc::clone(&slow_started);
        let release_slow = Arc::clone(&release_slow);
        async move {
            for _ in 0..2 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let slow_started = Arc::clone(&slow_started);
                let release_slow = Arc::clone(&release_slow);
                tokio::spawn(async move {
                    let mut request = [0u8; 1024];
                    let length = socket.read(&mut request).await.unwrap();
                    let request = String::from_utf8_lossy(&request[..length]);
                    if request.contains("/slow.list") {
                        slow_started.notify_one();
                        release_slow.notified().await;
                    }
                    let body = "Mock = http, proxy.example.test, 8080\n";
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    socket.write_all(response.as_bytes()).await.unwrap();
                });
            }
        }
    });

    let fast_url = format!("http://{address}/fast.list");
    let slow_url = format!("http://{address}/slow.list");
    let profile = parse_str(
        &format!(
            "[Proxy Group]\nFast = select, policy-path={fast_url}\n\
             Slow = select, policy-path={slow_url}\n"
        ),
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let cache_dir = std::env::temp_dir().join(format!(
        "spike-policy-path-progress-{}",
        rand::random::<u64>()
    ));
    let opts = crate::runtime::provider::policy_path::PolicyPathLoadOptions {
        cache_dir: cache_dir.clone(),
        force_refresh: true,
        allow_stale_on_error: false,
        timeout: Duration::from_secs(2),
        ..Default::default()
    };
    let mut table = PolicyTable::from_profile(&profile).unwrap();
    let (progress_tx, mut progress_rx) = mpsc::unbounded_channel();
    let load = tokio::spawn(async move {
        let progress = move |item| {
            progress_tx.send(item).unwrap();
        };
        let fetch_policy = crate::runtime::provider::remote_cache::RemoteFetchPolicy::default();
        table
            .load_policy_paths_with_policy(&profile, opts, &fetch_policy, Some(&progress))
            .await
    });

    tokio::time::timeout(Duration::from_secs(1), slow_started.notified())
        .await
        .expect("slow policy-path request did not start");
    let first = tokio::time::timeout(Duration::from_secs(1), progress_rx.recv())
        .await
        .expect("fast policy-path result waited for the slow source")
        .unwrap();
    assert_eq!(
        first.provider_id,
        crate::runtime::provider::refresh::provider_id("policy-group", "Fast", &fast_url)
    );
    assert_eq!(
        first.status,
        crate::runtime::ControlProviderRefreshItemStatus::Succeeded
    );

    release_slow.notify_one();
    let report = load.await.unwrap().unwrap();
    assert!(report.ok());
    assert_eq!(progress_rx.recv().await.unwrap().status, first.status);
    std::fs::remove_dir_all(cache_dir).unwrap();
}

#[tokio::test]
async fn policy_path_names_are_scoped_away_from_group_collisions() {
    let profile = parse_str(
        r#"
[Proxy Group]
NodeA = select, DIRECT
Provider = select, policy-path=policy-path/nodes.list
"#,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let mut table = PolicyTable::from_profile(&profile).unwrap();
    let fixture_dir =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/fixtures/synthetic");

    let report = table
        .load_policy_paths(
            &profile,
            crate::runtime::provider::policy_path::PolicyPathLoadOptions {
                base_dir: fixture_dir,
                ..Default::default()
            },
        )
        .await
        .unwrap();

    assert!(report.ok());
    assert!(table.find_leaf("Provider/NodeA").is_some());
    assert!(
        table
            .find_group("Provider")
            .unwrap()
            .members
            .iter()
            .any(|member| member == "Provider/NodeA")
    );
    assert_eq!(
        table.external_leaves(),
        [
            ("Provider/NodeA".to_owned(), "Provider".to_owned()),
            ("NodeB".to_owned(), "Provider".to_owned()),
        ]
    );
    table.validate_compiled_policy_names().unwrap();
}

#[tokio::test]
async fn policy_path_names_differing_only_in_case_from_groups_are_kept() {
    let profile = parse_str(
        "[Proxy Group]\nnodea = select, DIRECT\nProvider = select, policy-path=policy-path/nodes.list\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let mut table = PolicyTable::from_profile(&profile).unwrap();
    let report = table
        .load_policy_paths(
            &profile,
            crate::runtime::provider::policy_path::PolicyPathLoadOptions {
                base_dir: std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("testdata/fixtures/synthetic"),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    assert!(report.ok());
    assert!(table.find_leaf("NodeA").is_some());
    assert!(table.find_group("nodea").is_some());
    assert_eq!(
        table.find_group("Provider").unwrap().members,
        ["NodeA", "NodeB"]
    );
    table.validate_compiled_policy_names().unwrap();
}

#[tokio::test]
async fn policy_path_skips_entries_that_restate_builtin_policies() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("sub.conf"),
        "[Proxy]\nDIRECT = direct\nREJECT = reject\nreject = reject\nNode = http, 192.0.2.1, 80\n",
    )
    .unwrap();
    let profile = parse_str(
        "[Proxy Group]\nProvider = select, policy-path=sub.conf\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let mut table = PolicyTable::from_profile(&profile).unwrap();
    let report = table
        .load_policy_paths(
            &profile,
            crate::runtime::provider::policy_path::PolicyPathLoadOptions {
                base_dir: dir.path().to_path_buf(),
                ..Default::default()
            },
        )
        .await
        .unwrap();

    assert!(report.ok());
    // Only exact built-in names are skipped; `reject` is an ordinary policy.
    assert_eq!(
        table.find_group("Provider").unwrap().members,
        ["reject", "Node"]
    );
    assert_eq!(
        table.external_leaves(),
        [
            ("reject".to_owned(), "Provider".to_owned()),
            ("Node".to_owned(), "Provider".to_owned()),
        ]
    );
    assert!(table.find_leaf("Provider/DIRECT").is_none());
    assert!(table.find_leaf("Provider/REJECT").is_none());
    table.validate_compiled_policy_names().unwrap();
}

#[test]
fn include_other_group_preserves_separately_declared_group_member() {
    let profile = parse_str(
        r#"
[Proxy]
A = http, 127.0.0.1, 8080
[Proxy Group]
Source = select, A
Target = select, Source, include-other-group=Source
"#,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();

    let table = PolicyTable::from_profile(&profile).unwrap();
    assert_eq!(table.find_group("Target").unwrap().members, ["Source", "A"]);
}

#[test]
fn group_category_is_preserved_as_display_metadata() {
    let profile = parse_str(
        "[Proxy Group]\nMedia = select, DIRECT, category=🎞 media\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();

    let table = PolicyTable::from_profile(&profile).unwrap();
    assert_eq!(
        table.find_group("Media").unwrap().category.as_deref(),
        Some("🎞 media")
    );
}

#[test]
fn smart_group_ignores_internal_and_nested_members() {
    let profile = parse_str(
        r#"
[Proxy]
A = http, 127.0.0.1, 8080
[Proxy Group]
Child = select, A
Adaptive = smart, DIRECT, Child, REJECT, A
"#,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();

    let table = PolicyTable::from_profile(&profile).unwrap();
    assert_eq!(table.find_group("Adaptive").unwrap().members, ["A"]);
}

#[test]
fn smart_group_still_rejects_unknown_members() {
    let profile = parse_str(
        "[Proxy]\nA = http, 127.0.0.1, 8080\n[Proxy Group]\nAdaptive = smart, A, Missing\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let error = PolicyTable::from_profile(&profile).unwrap_err();
    assert_eq!(
        error.to_string(),
        "Smart group Adaptive references unknown proxy Missing"
    );
    let detail = crate::runtime::user_error::error_detail(&error).unwrap();
    assert_eq!(detail.code, "profile.smart_group_member_unknown");
    assert_eq!(detail.args["group"], "Adaptive");
    assert_eq!(detail.args["member"], "Missing");
}

#[test]
fn masque_parses_tcp_and_udp_transport_parameters() {
    let outbound = outbound_from_proxy_body(
            "masque, proxy.example.test, 443, username=mock-user, password=mock-pass, alpn=h3, port-hopping=5443;6443, port-hopping-interval=15",
        )
        .unwrap();
    match &outbound {
        Outbound::Masque {
            server,
            port,
            username,
            password,
            alpn,
            port_hopping: Some(hopping),
            ..
        } => {
            assert_eq!(server, "proxy.example.test");
            assert_eq!(*port, 443);
            assert_eq!(username.as_deref(), Some("mock-user"));
            assert_eq!(password.as_deref(), Some("mock-pass"));
            assert_eq!(alpn, &["h3"]);
            assert_eq!(hopping.ports(), &[5443, 6443]);
            assert_eq!(hopping.interval(), std::time::Duration::from_secs(15));
        }
        _ => panic!("expected MASQUE outbound"),
    }
    assert!(outbound.udp_capable());
}

#[test]
fn automatic_groups_reject_smart_children() {
    let profile = parse_str(
        r#"
[Proxy]
A = http, 127.0.0.1, 8080
B = http, 127.0.0.1, 8081
[Proxy Group]
Adaptive = smart, A, B
Automatic = fallback, Adaptive
"#,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let error = PolicyTable::from_profile(&profile).unwrap_err();
    assert!(error.to_string().contains("automatic testing group"));
}

#[test]
fn quic_blocking_obeys_global_and_policy_modes() {
    use crate::runtime::outbound::BlockQuicMode;

    let mut direct = LeafPolicy::from(Outbound::Direct);
    let mut proxy = LeafPolicy::from(Outbound::Http {
        server: "proxy.example.test".into(),
        port: 8080,
        username: None,
        password: None,
        tls: false,
        sni: None,
        skip_cert_verify: false,
        server_cert_fingerprint_sha256: None,
        alpn: Vec::new(),
        client_identity: None,
        server_cert_verify_name: None,
        client_fingerprint: Default::default(),
        always_use_connect: false,
        headers: None,
    });

    let mut relay = LeafPolicy::from(Outbound::Socks5 {
        server: "relay.example.test".into(),
        port: 1080,
        username: None,
        password: None,
        tls: false,
        sni: None,
        skip_cert_verify: false,
        server_cert_fingerprint_sha256: None,
        alpn: Vec::new(),
        client_identity: None,
        server_cert_verify_name: None,
        client_fingerprint: Default::default(),
        udp_relay: true,
    });

    let per_policy = GlobalBlockQuicMode::PerPolicy;
    assert_eq!(direct.quic_action(per_policy), QuicAction::Allow);
    assert_eq!(proxy.quic_action(per_policy), QuicAction::Block);
    assert_eq!(relay.quic_action(per_policy), QuicAction::Adaptive);
    assert_eq!(
        proxy.quic_action(GlobalBlockQuicMode::AllProxy),
        QuicAction::Block
    );
    assert_eq!(
        direct.quic_action(GlobalBlockQuicMode::AllProxy),
        QuicAction::Allow
    );
    assert_eq!(
        direct.quic_action(GlobalBlockQuicMode::All),
        QuicAction::Block
    );
    assert_eq!(
        proxy.quic_action(GlobalBlockQuicMode::AlwaysAllow),
        QuicAction::Allow
    );

    assert_eq!(
        direct.transparent_udp_quic_action(GlobalBlockQuicMode::All, "QUIC"),
        QuicAction::Block
    );
    for protocol in ["UDP", "STUN"] {
        assert_eq!(
            direct.transparent_udp_quic_action(GlobalBlockQuicMode::All, protocol),
            QuicAction::Allow
        );
    }

    proxy.block_quic = BlockQuicMode::Off;
    assert_eq!(proxy.quic_action(per_policy), QuicAction::Allow);
    direct.block_quic = BlockQuicMode::On;
    assert_eq!(direct.quic_action(per_policy), QuicAction::Block);
    direct.block_quic = BlockQuicMode::Adaptive;
    assert_eq!(direct.quic_action(per_policy), QuicAction::Adaptive);
    relay.block_quic = BlockQuicMode::parse(" Adaptive ").unwrap();
    assert_eq!(relay.quic_action(per_policy), QuicAction::Adaptive);
}

#[test]
fn imported_share_links_build_runtime_outbounds() {
    let text = "ss://YWVzLTEyOC1nY206bW9jay1wYXNz@192.0.2.1:8388#SS\n\
        trojan://mock-pass@proxy.example.test:443?type=httpupgrade&path=%2Fup&sni=cover.example.test#Trojan\n\
        vmess://00000000-0000-4000-8000-000000000001@proxy.example.test:443?security=tls&type=httpupgrade#VMess\n\
        vless://00000000-0000-4000-8000-000000000001@[2001:db8::1]:80?type=ws&host=cover.example.test#VLESS\n";
    let imports = crate::runtime::import_share_links(text);
    assert_eq!(imports.len(), 4);
    for import in &imports {
        let proxy = import
            .proxy
            .as_ref()
            .unwrap_or_else(|| panic!("{import:?}"));
        outbound_from_proxy_body(&proxy.definition).unwrap();
    }
    match outbound_from_proxy_body(&imports[1].proxy.as_ref().unwrap().definition).unwrap() {
        Outbound::Trojan {
            ws_http_upgrade, ..
        } => assert!(ws_http_upgrade),
        _ => panic!("expected trojan"),
    }
}

#[test]
fn dns_to_the_own_wireguard_address_is_answered_locally() {
    let profile = parse_str(
        "[Proxy]\nTunnel = wireguard, section-name=mock-tunnel\n\
         [WireGuard mock-tunnel]\n\
         private-key=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\n\
         self-ip=192.0.2.2\nself-ip-v6=2001:db8::2\n\
         peer=(public-key=AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=, allowed-ips=\"192.0.2.0/24, 2001:db8::/64\", endpoint=127.0.0.1:19051)\n",
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let table = PolicyTable::from_profile(&profile).unwrap();
    assert!(table.is_tunnel_self_dns("192.0.2.2:53".parse().unwrap()));
    assert!(table.is_tunnel_self_dns("[2001:db8::2]:53".parse().unwrap()));
    // Other ports and other tunnel addresses keep their normal routing.
    assert!(!table.is_tunnel_self_dns("192.0.2.2:853".parse().unwrap()));
    assert!(!table.is_tunnel_self_dns("192.0.2.3:53".parse().unwrap()));
    assert!(!table.is_tunnel_self_dns("100.64.0.2:53".parse().unwrap()));
}
