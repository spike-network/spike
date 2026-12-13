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

macro_rules! fields {
    ($($field:ident),* $(,)?) => { json!({$(stringify!($field): $field),*}) };
}

/// Emit the exact flat TLS keys expected by persisted group-history digests.
/// `client_fingerprint` is intentionally omitted here and added only when non-default.
fn write_tls_history_fields(fields: &mut Map<String, Value>, tls: &TlsConfig) {
    fields.insert("sni".into(), json!(tls.sni));
    fields.insert("skip_cert_verify".into(), json!(tls.skip_cert_verify));
    fields.insert(
        "server_cert_fingerprint_sha256".into(),
        json!(tls.server_cert_fingerprint_sha256),
    );
    fields.insert("alpn".into(), json!(tls.alpn));
    fields.insert(
        "client_identity".into(),
        json!(tls_identity(&tls.client_identity)),
    );
    fields.insert(
        "server_cert_verify_name".into(),
        json!(tls.server_cert_verify_name),
    );
}

fn write_ws_history_fields(
    fields: &mut Map<String, Value>,
    ws: &ws::WsConfig,
    always_include_http_upgrade: bool,
) {
    fields.insert("ws".into(), json!(ws.enabled));
    fields.insert("ws_path".into(), json!(ws.path));
    fields.insert("ws_headers".into(), json!(ws.headers));
    if always_include_http_upgrade || ws.http_upgrade {
        fields.insert("ws_http_upgrade".into(), json!(ws.http_upgrade));
    }
}

fn tagged_with_tls(kind: &str, mut base: Value, tls: &TlsConfig) -> Value {
    if let Some(fields) = base.as_object_mut() {
        write_tls_history_fields(fields, tls);
    }
    json!([kind, base])
}

impl Outbound {
    /// None means identity could not be encoded; callers must discard history.
    /// Exhaustive field patterns deliberately require review for new parameters.
    pub fn history_fingerprint(&self) -> Option<[u8; 32]> {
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
            } => tagged_with_tls(
                "http",
                fields!(
                    server,
                    port,
                    username,
                    password,
                    tls,
                    always_use_connect,
                    headers
                ),
                tls_config,
            ),
            Self::Socks5 {
                server,
                port,
                username,
                password,
                tls,
                tls_config,
                udp_relay,
            } => tagged_with_tls(
                "socks5",
                fields!(server, port, username, password, tls, udp_relay),
                tls_config,
            ),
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
                json!([
                    "shadowsocks",
                    fields!(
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
                    )
                ])
            }
            Self::Trojan {
                server,
                port,
                password,
                tls_config,
                ws,
            } => {
                let mut base = fields!(server, port, password);
                if let Some(fields) = base.as_object_mut() {
                    write_tls_history_fields(fields, tls_config);
                    // Only an enabled http_upgrade carrier joins the identity, so
                    // existing WebSocket and plain-TLS history stays valid.
                    write_ws_history_fields(fields, ws, false);
                }
                json!(["trojan", base])
            }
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
            } => json!([
                "snell",
                fields!(
                    server, port, udp_port, psk, version, reuse, obfs, obfs_host, obfs_uri,
                    ech_config, udp_relay
                )
            ]),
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
                json!([
                    "snell-v6",
                    fields!(server, port, udp_port, psk, user_key, mode, reuse)
                ])
            }
            Self::AnyTls {
                server,
                port,
                password,
                cdn,
                udp_relay,
                tls_config,
                reuse,
            } => tagged_with_tls(
                "anytls",
                fields!(server, port, password, cdn, udp_relay, reuse),
                tls_config,
            ),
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
                tagged_with_tls(
                    "hysteria2",
                    fields!(
                        server,
                        port,
                        password,
                        port_hopping,
                        salamander,
                        gecko,
                        download_bandwidth,
                        upload_bandwidth
                    ),
                    tls_config,
                )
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
            } => {
                let mut base = fields!(
                    server,
                    port,
                    username,
                    password,
                    headers,
                    max_streams,
                    udp_relay,
                    trust_tunnel,
                    h3
                );
                if let Some(fields) = base.as_object_mut() {
                    write_tls_history_fields(fields, tls_config);
                    // Joins only when set, so earlier history stays valid.
                    if let Some(rule) = client_random {
                        fields.insert("client_random".into(), json!(rule.profile_value()));
                    }
                }
                json!(["h2connect", base])
            }
            Self::Masque {
                server,
                port,
                username,
                password,
                tls_config,
                port_hopping,
            } => {
                let port_hopping = hopping(port_hopping);
                tagged_with_tls(
                    "masque",
                    fields!(server, port, username, password, port_hopping),
                    tls_config,
                )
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
                let mut base = fields!(reality, reality_mldsa65, server, port, id, tls);
                if let Some(fields) = base.as_object_mut() {
                    write_tls_history_fields(fields, tls_config);
                    write_ws_history_fields(fields, ws, true);
                }
                json!(["vless", base])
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
                let mut base = fields!(server, port, uuid, security, tls, aead);
                if let Some(fields) = base.as_object_mut() {
                    write_tls_history_fields(fields, tls_config);
                    // Only an enabled http_upgrade carrier joins the identity, so
                    // existing WebSocket and plain-TLS history stays valid.
                    write_ws_history_fields(fields, ws, false);
                }
                json!(["vmess", base])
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
                tagged_with_tls(
                    "tuic",
                    fields!(server, port, token, uuid, password, port_hopping),
                    tls_config,
                )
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
                json!([
                    "ssh",
                    fields!(
                        server,
                        port,
                        username,
                        auth,
                        idle_timeout,
                        server_fingerprints
                    )
                ])
            }
            Self::WireGuard(config) => json!(["wireguard", config.history_fingerprint()]),
            Self::Tailscale(config) => json!(["tailscale", config.history_fingerprint()]),
            Self::External(config) => json!(["external", config.history_fingerprint()]),
        };
        Some(history_digest(with_client_fingerprint(
            material,
            self.non_default_client_fingerprint(),
        )))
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

/// Only a non-default template joins the identity, so history recorded before
/// client fingerprints stays valid.
fn with_client_fingerprint(mut material: Value, fingerprint: Option<ClientFingerprint>) -> Value {
    if let Some(fingerprint) = fingerprint
        && let Some(fields) = material.get_mut(1).and_then(|f| f.as_object_mut())
    {
        fields.insert("client_fingerprint".into(), json!(fingerprint.as_str()));
    }
    material
}

#[cfg(test)]
mod tests {
    use super::*;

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
