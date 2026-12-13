//! Effective transport identity for automatic-group history, never diagnostics.

use super::*;
use serde_json::{Map, Value, json};

fn tls_identity(
    identity: &Option<Arc<crate::runtime::transport::tls::TlsClientIdentity>>,
) -> Option<[u8; 32]> {
    identity.as_ref().map(|identity| identity.cache_key())
}

fn hopping(config: &Option<PortHoppingConfig>) -> Value {
    config
        .as_ref()
        .map(|config| json!([config.ports(), config.interval()]))
        .into()
}

macro_rules! push_fields {
    ($sink:expr, $($field:ident),* $(,)?) => {
        $( $sink.push(stringify!($field), json!($field)); )*
    };
}

trait HistoryFieldSink {
    fn push(&mut self, key: &'static str, value: Value);
}

impl HistoryFieldSink for Map<String, Value> {
    fn push(&mut self, key: &'static str, value: Value) {
        self.insert(key.into(), value);
    }
}

/// Emit the exact flat TLS keys expected by persisted group-history digests in
/// their historical insertion order (matters when downstream crates enable
/// `serde_json/preserve_order`). `client_fingerprint` is intentionally omitted
/// here and appended only when non-default.
fn write_tls_history_fields(sink: &mut impl HistoryFieldSink, tls: &TlsConfig) {
    sink.push("sni", json!(tls.sni));
    sink.push("skip_cert_verify", json!(tls.skip_cert_verify));
    sink.push(
        "server_cert_fingerprint_sha256",
        json!(tls.server_cert_fingerprint_sha256),
    );
    sink.push("alpn", json!(tls.alpn));
    sink.push("client_identity", json!(tls_identity(&tls.client_identity)));
    sink.push(
        "server_cert_verify_name",
        json!(tls.server_cert_verify_name),
    );
}

fn write_ws_history_fields(
    sink: &mut impl HistoryFieldSink,
    ws: &ws::WsConfig,
    always_include_http_upgrade: bool,
) {
    sink.push("ws", json!(ws.enabled));
    sink.push("ws_path", json!(ws.path));
    sink.push("ws_headers", json!(ws.headers));
    if always_include_http_upgrade || ws.http_upgrade {
        sink.push("ws_http_upgrade", json!(ws.http_upgrade));
    }
}

impl Outbound {
    /// None means identity could not be encoded; callers must discard history.
    /// Exhaustive field patterns deliberately require review for new parameters.
    pub fn history_fingerprint(&self) -> Option<[u8; 32]> {
        let material =
            self.history_material_into(Map::new, |kind, map| json!([kind, Value::Object(map)]))?;
        Some(history_digest(material))
    }

    fn history_material_into<S: HistoryFieldSink>(
        &self,
        new_sink: impl Fn() -> S,
        mut finish_tagged: impl FnMut(&'static str, S) -> Value,
    ) -> Option<Value> {
        let mut tagged = |kind: &'static str, build: &mut dyn FnMut(&mut S)| {
            let mut sink = new_sink();
            build(&mut sink);
            if let Some(fingerprint) = self.non_default_client_fingerprint() {
                sink.push("client_fingerprint", json!(fingerprint.as_str()));
            }
            finish_tagged(kind, sink)
        };
        let material = match self {
            Self::Direct => json!("direct"),
            Self::Reject(policy) => json!(["reject", policy.name()]),
            Self::Http {
                server,
                port,
                username,
                password,
                tls,
                tls_config,
                always_use_connect,
                headers,
            } => tagged("http", &mut |f| {
                push_fields!(f, server, port, username, password, tls);
                write_tls_history_fields(f, tls_config);
                push_fields!(f, always_use_connect, headers);
            }),
            Self::Socks5 {
                server,
                port,
                username,
                password,
                tls,
                tls_config,
                udp_relay,
            } => tagged("socks5", &mut |f| {
                push_fields!(f, server, port, username, password, tls);
                write_tls_history_fields(f, tls_config);
                push_fields!(f, udp_relay);
            }),
            Self::Shadowsocks {
                server,
                port,
                method,
                password,
                obfs,
                obfs_host,
                obfs_uri,
                plugin,
                plugin_opts,
                udp_port,
                udp_relay,
            } => {
                let method = match method {
                    SsMethod::None => "none",
                    SsMethod::Aes128Gcm => "aes128gcm",
                    SsMethod::Aes192Gcm => "aes192gcm",
                    SsMethod::Aes256Gcm => "aes256gcm",
                    SsMethod::Rc4 => "rc4",
                    SsMethod::Rc4Md5 => "rc4md5",
                    SsMethod::Aes128Cfb => "aes128cfb",
                    SsMethod::Aes192Cfb => "aes192cfb",
                    SsMethod::Aes256Cfb => "aes256cfb",
                    SsMethod::Aes128Ctr => "aes128ctr",
                    SsMethod::Aes192Ctr => "aes192ctr",
                    SsMethod::Aes256Ctr => "aes256ctr",
                    SsMethod::Salsa20 => "salsa20",
                    SsMethod::Chacha20 => "chacha20",
                    SsMethod::Chacha20Ietf => "chacha20ietf",
                    SsMethod::Chacha20IetfPoly1305 => "chacha20ietfpoly1305",
                    SsMethod::XChacha20IetfPoly1305 => "xchacha20ietfpoly1305",
                    SsMethod::Blake3Aes128Gcm => "blake3aes128gcm",
                    SsMethod::Blake3Aes256Gcm => "blake3aes256gcm",
                    SsMethod::Blake3Chacha20Poly1305 => "blake3chacha20poly1305",
                };
                tagged("shadowsocks", &mut |f| {
                    push_fields!(
                        f,
                        server,
                        port,
                        method,
                        password,
                        obfs,
                        obfs_host,
                        obfs_uri,
                        plugin,
                        plugin_opts,
                        udp_port,
                        udp_relay
                    );
                })
            }
            Self::Trojan {
                server,
                port,
                password,
                tls_config,
                ws,
            } => tagged("trojan", &mut |f| {
                push_fields!(f, server, port, password);
                write_tls_history_fields(f, tls_config);
                // Only an enabled http_upgrade carrier joins the identity, so
                // existing WebSocket and plain-TLS history stays valid.
                write_ws_history_fields(f, ws, false);
            }),
            Self::Snell {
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
            } => tagged("snell", &mut |f| {
                push_fields!(
                    f, server, port, udp_port, psk, version, reuse, obfs, obfs_host, obfs_uri,
                    ech_config, udp_relay
                );
            }),
            Self::SnellV6 {
                server,
                port,
                udp_port,
                psk,
                user_key,
                mode,
                reuse,
            } => {
                let mode = mode.as_str();
                tagged("snell-v6", &mut |f| {
                    push_fields!(f, server, port, udp_port, psk, user_key, mode, reuse);
                })
            }
            Self::AnyTls {
                server,
                port,
                password,
                cdn,
                udp_relay,
                tls_config,
                reuse,
            } => tagged("anytls", &mut |f| {
                push_fields!(f, server, port, password, cdn, udp_relay);
                write_tls_history_fields(f, tls_config);
                push_fields!(f, reuse);
            }),
            Self::Hysteria2 {
                server,
                port,
                password,
                tls_config,
                port_hopping,
                salamander,
                gecko,
                download_bandwidth,
                upload_bandwidth,
            } => {
                let port_hopping = hopping(port_hopping);
                tagged("hysteria2", &mut |f| {
                    push_fields!(f, server, port, password);
                    write_tls_history_fields(f, tls_config);
                    push_fields!(
                        f,
                        port_hopping,
                        salamander,
                        gecko,
                        download_bandwidth,
                        upload_bandwidth
                    );
                })
            }
            Self::H2Connect {
                server,
                port,
                username,
                password,
                tls_config,
                headers,
                max_streams,
                udp_relay,
                trust_tunnel,
                client_random,
                h3,
            } => tagged("h2connect", &mut |f| {
                push_fields!(f, server, port, username, password);
                write_tls_history_fields(f, tls_config);
                push_fields!(f, headers, max_streams, udp_relay, trust_tunnel, h3);
                // Joins only when set, so earlier history stays valid.
                if let Some(rule) = client_random {
                    f.push("client_random", json!(rule.profile_value()));
                }
            }),
            Self::Masque {
                server,
                port,
                username,
                password,
                tls_config,
                port_hopping,
            } => {
                let port_hopping = hopping(port_hopping);
                tagged("masque", &mut |f| {
                    push_fields!(f, server, port, username, password);
                    write_tls_history_fields(f, tls_config);
                    push_fields!(f, port_hopping);
                })
            }
            Self::Vless(config) => {
                let crate::runtime::outbound::vless::VlessConfig {
                    reality,
                    server,
                    port,
                    id,
                    tls,
                    tls_config,
                    ws,
                } = config.as_ref();
                let id = hex::encode(id);
                let reality_mldsa65 = reality
                    .as_ref()
                    .and_then(|config| config.mldsa65_verify_key());
                let reality = reality.as_ref().map(|config| config.history_key());
                tagged("vless", &mut |f| {
                    push_fields!(f, reality, reality_mldsa65, server, port, id, tls);
                    write_tls_history_fields(f, tls_config);
                    write_ws_history_fields(f, ws, true);
                })
            }
            Self::Vmess {
                server,
                port,
                uuid,
                security,
                tls,
                tls_config,
                aead,
                ws,
            } => {
                let security = match security {
                    VmessSecurity::Aes128Gcm => "aes128gcm",
                    VmessSecurity::Chacha20Poly1305 => "chacha20poly1305",
                };
                tagged("vmess", &mut |f| {
                    push_fields!(f, server, port, uuid, security, tls);
                    write_tls_history_fields(f, tls_config);
                    push_fields!(f, aead);
                    // Only an enabled http_upgrade carrier joins the identity, so
                    // existing WebSocket and plain-TLS history stays valid.
                    write_ws_history_fields(f, ws, false);
                })
            }
            Self::Tuic {
                server,
                port,
                token,
                uuid,
                password,
                tls_config,
                port_hopping,
            } => {
                let port_hopping = hopping(port_hopping);
                tagged("tuic", &mut |f| {
                    push_fields!(f, server, port, token, uuid, password);
                    write_tls_history_fields(f, tls_config);
                    push_fields!(f, port_hopping);
                })
            }
            Self::Ssh(ssh::SshConfig {
                server,
                port,
                username,
                auth,
                idle_timeout,
                server_fingerprints,
            }) => {
                let auth = match auth {
                    ssh::SshAuth::Password(password) => json!(["password", password]),
                    ssh::SshAuth::PrivateKey(key) => {
                        // Normalize envelope comments/checkints, retaining actual key material.
                        let key = russh::keys::PrivateKey::new(key.key_data().clone(), "").ok()?;
                        let bytes = key.to_bytes().ok()?;
                        json!(["private-key", blake3::hash(&bytes).as_bytes()])
                    }
                };
                tagged("ssh", &mut |f| {
                    push_fields!(
                        f,
                        server,
                        port,
                        username,
                        auth,
                        idle_timeout,
                        server_fingerprints
                    );
                })
            }
            Self::WireGuard(config) => json!(["wireguard", config.history_fingerprint()]),
            Self::Tailscale(config) => json!(["tailscale", config.history_fingerprint()]),
            Self::External(config) => json!(["external", config.history_fingerprint()]),
        };
        Some(material)
    }

    /// The ClientHello template when it differs from the transport default:
    /// `auto` for a TCP TLS handshake, the native hello otherwise.
    fn non_default_client_fingerprint(&self) -> Option<ClientFingerprint> {
        let (fingerprint, tls) = match self {
            Self::Http {
                tls, tls_config, ..
            }
            | Self::Socks5 {
                tls, tls_config, ..
            }
            | Self::Vmess {
                tls, tls_config, ..
            } => (tls_config.client_fingerprint, *tls),
            Self::Trojan { tls_config, .. } | Self::AnyTls { tls_config, .. } => {
                (tls_config.client_fingerprint, true)
            }
            Self::H2Connect { tls_config, h3, .. } => (tls_config.client_fingerprint, !*h3),
            Self::Vless(config) => match &config.reality {
                Some(reality) => (reality.fingerprint(), true),
                None => (config.tls_config.client_fingerprint, config.tls),
            },
            _ => return None,
        };
        let default = if tls {
            ClientFingerprint::Apple26
        } else {
            ClientFingerprint::None
        };
        (fingerprint != default).then_some(fingerprint)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct OrderedFields(Vec<(&'static str, Value)>);

    impl HistoryFieldSink for OrderedFields {
        fn push(&mut self, key: &'static str, value: Value) {
            self.0.push((key, value));
        }
    }

    fn ordered_keys_and_json(outbound: &Outbound) -> (Vec<&'static str>, String) {
        let mut captured_kind = "";
        let mut captured_fields: Vec<(&'static str, Value)> = Vec::new();
        let _ = outbound
            .history_material_into(
                || OrderedFields(Vec::new()),
                |kind, fields| {
                    captured_kind = kind;
                    captured_fields = fields.0;
                    Value::Null
                },
            )
            .expect("outbound history material");
        let keys: Vec<&'static str> = captured_fields.iter().map(|(k, _)| *k).collect();
        // Serialize the object in exact insertion order, matching serde_json with `preserve_order`.
        let mut out = String::new();
        out.push('[');
        out.push_str(&serde_json::to_string(captured_kind).unwrap());
        out.push(',');
        out.push('{');
        for (i, (k, v)) in captured_fields.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&serde_json::to_string(k).unwrap());
            out.push(':');
            out.push_str(&serde_json::to_string(v).unwrap());
        }
        out.push_str("}]");
        (keys, out)
    }

    #[test]
    fn tls_and_ws_protocols_preserve_historical_field_insertion_order() {
        let tls = TlsConfig {
            sni: Some("sni.example.test".into()),
            skip_cert_verify: false,
            server_cert_fingerprint_sha256: None,
            alpn: vec!["h2".into()],
            client_identity: None,
            server_cert_verify_name: None,
            client_fingerprint: ClientFingerprint::Apple26,
        };
        let ws = ws::WsConfig {
            enabled: true,
            path: Some("/ws".into()),
            headers: Some("Host:ws.example.test".into()),
            http_upgrade: false,
        };
        let tls_keys = [
            "sni",
            "skip_cert_verify",
            "server_cert_fingerprint_sha256",
            "alpn",
            "client_identity",
            "server_cert_verify_name",
        ];

        let cases: Vec<(Outbound, Vec<&'static str>)> = vec![
            (
                Outbound::Http {
                    server: "http.example.test".into(),
                    port: 443,
                    username: None,
                    password: None,
                    tls: true,
                    tls_config: tls.clone(),
                    always_use_connect: false,
                    headers: None,
                },
                [
                    &["server", "port", "username", "password", "tls"][..],
                    &tls_keys,
                    &["always_use_connect", "headers"],
                ]
                .concat(),
            ),
            (
                Outbound::Socks5 {
                    server: "socks.example.test".into(),
                    port: 1080,
                    username: None,
                    password: None,
                    tls: true,
                    tls_config: tls.clone(),
                    udp_relay: true,
                },
                [
                    &["server", "port", "username", "password", "tls"][..],
                    &tls_keys,
                    &["udp_relay"],
                ]
                .concat(),
            ),
            (
                Outbound::Trojan {
                    server: "trojan.example.test".into(),
                    port: 443,
                    password: "mock-password".into(),
                    tls_config: tls.clone(),
                    ws: ws.clone(),
                },
                [
                    &["server", "port", "password"][..],
                    &tls_keys,
                    &["ws", "ws_path", "ws_headers"],
                ]
                .concat(),
            ),
            (
                Outbound::AnyTls {
                    server: "anytls.example.test".into(),
                    port: 443,
                    password: "mock-password".into(),
                    cdn: None,
                    udp_relay: true,
                    tls_config: tls.clone(),
                    reuse: true,
                },
                [
                    &["server", "port", "password", "cdn", "udp_relay"][..],
                    &tls_keys,
                    &["reuse"],
                ]
                .concat(),
            ),
            (
                Outbound::Hysteria2 {
                    server: "hy2.example.test".into(),
                    port: 443,
                    password: "mock-password".into(),
                    tls_config: tls.clone(),
                    port_hopping: None,
                    salamander: None,
                    gecko: None,
                    download_bandwidth: None,
                    upload_bandwidth: None,
                },
                [
                    &["server", "port", "password"][..],
                    &tls_keys,
                    &[
                        "port_hopping",
                        "salamander",
                        "gecko",
                        "download_bandwidth",
                        "upload_bandwidth",
                    ],
                ]
                .concat(),
            ),
            (
                Outbound::H2Connect {
                    server: "h2.example.test".into(),
                    port: 443,
                    username: None,
                    password: None,
                    tls_config: tls.clone(),
                    headers: None,
                    max_streams: 32,
                    udp_relay: false,
                    trust_tunnel: false,
                    client_random: None,
                    h3: false,
                },
                [
                    &["server", "port", "username", "password"][..],
                    &tls_keys,
                    &["headers", "max_streams", "udp_relay", "trust_tunnel", "h3"],
                ]
                .concat(),
            ),
            (
                Outbound::Masque {
                    server: "masque.example.test".into(),
                    port: 443,
                    username: None,
                    password: None,
                    tls_config: tls.clone(),
                    port_hopping: None,
                },
                [
                    &["server", "port", "username", "password"][..],
                    &tls_keys,
                    &["port_hopping"],
                ]
                .concat(),
            ),
            (
                Outbound::Vless(Box::new(crate::runtime::outbound::vless::VlessConfig {
                    reality: None,
                    server: "vless.example.test".into(),
                    port: 443,
                    id: [0x11; 16],
                    tls: true,
                    tls_config: tls.clone(),
                    ws: ws.clone(),
                })),
                [
                    &["reality", "reality_mldsa65", "server", "port", "id", "tls"][..],
                    &tls_keys,
                    &["ws", "ws_path", "ws_headers", "ws_http_upgrade"],
                ]
                .concat(),
            ),
            (
                Outbound::Vmess {
                    server: "vmess.example.test".into(),
                    port: 443,
                    uuid: "00000000-0000-0000-0000-000000000001".into(),
                    security: VmessSecurity::Aes128Gcm,
                    tls: true,
                    tls_config: tls.clone(),
                    aead: true,
                    ws: ws.clone(),
                },
                [
                    &["server", "port", "uuid", "security", "tls"][..],
                    &tls_keys,
                    &["aead", "ws", "ws_path", "ws_headers"],
                ]
                .concat(),
            ),
            (
                Outbound::Tuic {
                    server: "tuic.example.test".into(),
                    port: 443,
                    token: None,
                    uuid: Some("00000000-0000-0000-0000-000000000001".into()),
                    password: Some("mock-password".into()),
                    tls_config: tls,
                    port_hopping: None,
                },
                [
                    &["server", "port", "token", "uuid", "password"][..],
                    &tls_keys,
                    &["port_hopping"],
                ]
                .concat(),
            ),
        ];

        for (outbound, expected_keys) in &cases {
            let (actual_keys, _) = ordered_keys_and_json(outbound);
            assert_eq!(&actual_keys, expected_keys, "key order for {outbound:?}");
        }

        // Pin exact pre-refactor insertion-ordered JSON and derive-key digest
        // for HTTP TLS so both `preserve_order` enabled (Windows GPUI) and
        // default builds remain backward compatible with persisted history.
        let (_, http_preserve_order_json) = ordered_keys_and_json(&cases[0].0);
        let expected_http_preserve_order_json = r#"["http",{"server":"http.example.test","port":443,"username":null,"password":null,"tls":true,"sni":"sni.example.test","skip_cert_verify":false,"server_cert_fingerprint_sha256":null,"alpn":["h2"],"client_identity":null,"server_cert_verify_name":null,"always_use_connect":false,"headers":null}]"#;
        assert_eq!(http_preserve_order_json, expected_http_preserve_order_json);
        let mut expected_hasher = blake3::Hasher::new_derive_key("spike outbound history v1");
        expected_hasher.update(expected_http_preserve_order_json.as_bytes());
        let expected_preserve_order_digest = *expected_hasher.finalize().as_bytes();
        let mut actual_hasher = blake3::Hasher::new_derive_key("spike outbound history v1");
        actual_hasher.update(http_preserve_order_json.as_bytes());
        assert_eq!(
            *actual_hasher.finalize().as_bytes(),
            expected_preserve_order_digest
        );
        // Under default serde_json (BTreeMap) AND under serde_json/preserve_order,
        // `history_fingerprint()` must match the hand-ordered JSON literal identically.
        let handwritten_http: Value =
            serde_json::from_str(expected_http_preserve_order_json).unwrap();
        assert_eq!(
            cases[0].0.history_fingerprint(),
            Some(history_digest(handwritten_http))
        );
    }

    #[test]
    fn ssh_identity_uses_key_material_not_redacted_debug_or_comments() {
        let key =
            russh::keys::PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519)
                .unwrap();
        let make = |key| {
            Outbound::Ssh(ssh::SshConfig {
                server: "ssh.example.test".into(),
                port: 22,
                username: "mock-user".into(),
                auth: ssh::SshAuth::PrivateKey(Arc::new(key)),
                idle_timeout: Duration::from_secs(30),
                server_fingerprints: vec![],
            })
        };
        let first = make(key.clone());
        let commented = make(
            russh::keys::PrivateKey::new(key.key_data().clone(), "different comment").unwrap(),
        );
        let second = make(
            russh::keys::PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519)
                .unwrap(),
        );
        assert_eq!(format!("{first:?}"), format!("{second:?}"));
        assert!(first.history_fingerprint().is_some());
        assert_eq!(first.history_fingerprint(), commented.history_fingerprint());
        assert_ne!(first.history_fingerprint(), second.history_fingerprint());
    }

    #[test]
    fn tls_identity_includes_client_keys_and_server_verification() {
        let make = || Outbound::Http {
            server: "tls.example.test".into(),
            port: 443,
            username: None,
            password: None,
            tls: true,
            tls_config: TlsConfig {
                sni: Some("sni.example.test".into()),
                alpn: vec!["http/1.1".into()],
                client_fingerprint: ClientFingerprint::Apple26,
                ..TlsConfig::default()
            },
            always_use_connect: false,
            headers: None,
        };
        let mut first = make();
        let mut second = make();
        let identity = |key| {
            Arc::new(
                crate::runtime::transport::tls::TlsClientIdentity::from_pkcs8_der(
                    vec![vec![1, 2, 3]],
                    vec![key],
                )
                .unwrap(),
            )
        };
        if let Outbound::Http { tls_config, .. } = &mut first {
            tls_config.client_identity = Some(identity(4));
        }
        if let Outbound::Http { tls_config, .. } = &mut second {
            tls_config.client_identity = Some(identity(5));
        }
        assert_eq!(format!("{first:?}"), format!("{second:?}"));
        assert_ne!(first.history_fingerprint(), second.history_fingerprint());
        let baseline = make().history_fingerprint();
        for variant in 0..4 {
            let mut changed = make();
            if let Outbound::Http { tls_config, .. } = &mut changed {
                match variant {
                    0 => tls_config.skip_cert_verify = true,
                    1 => tls_config.server_cert_fingerprint_sha256 = Some([7; 32]),
                    2 => tls_config.alpn.push("h2".into()),
                    _ => tls_config.server_cert_verify_name = Some("verify.example.test".into()),
                }
            }
            assert_ne!(baseline, changed.history_fingerprint());
        }
    }

    #[test]
    fn only_a_non_default_client_fingerprint_joins_the_identity() {
        let make = |tls, client_fingerprint| Outbound::Http {
            server: "tls.example.test".into(),
            port: 443,
            username: None,
            password: None,
            tls,
            tls_config: TlsConfig {
                client_fingerprint,
                ..TlsConfig::default()
            },
            always_use_connect: false,
            headers: None,
        };
        let material = |tls| {
            json!([
                "http",
                {
                    "server": "tls.example.test",
                    "port": 443,
                    "username": null,
                    "password": null,
                    "tls": tls,
                    "sni": null,
                    "skip_cert_verify": false,
                    "server_cert_fingerprint_sha256": null,
                    "alpn": [],
                    "client_identity": null,
                    "server_cert_verify_name": null,
                    "always_use_connect": false,
                    "headers": null
                }
            ])
        };
        // History recorded before fingerprints existed keeps its identity.
        assert_eq!(
            make(true, ClientFingerprint::Apple26).history_fingerprint(),
            Some(history_digest(material(true)))
        );
        assert_eq!(
            make(false, ClientFingerprint::None).history_fingerprint(),
            Some(history_digest(material(false)))
        );
        let baseline = make(true, ClientFingerprint::Apple26).history_fingerprint();
        for other in [ClientFingerprint::None, ClientFingerprint::Chromium155] {
            assert_ne!(baseline, make(true, other).history_fingerprint());
        }
    }
}
