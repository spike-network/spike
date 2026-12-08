//! Effective transport identity for automatic-group history, never diagnostics.

use super::*;
use serde_json::{Value, json};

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

fn with_http_upgrade(mut material: serde_json::Value, http_upgrade: bool) -> serde_json::Value {
    if http_upgrade && let Some(fields) = material.get_mut(1).and_then(|f| f.as_object_mut()) {
        fields.insert("ws_http_upgrade".into(), json!(true));
    }
    material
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
                sni,
                skip_cert_verify,
                server_cert_fingerprint_sha256,
                alpn,
                client_identity,
                server_cert_verify_name,
                // Joins below only when it differs from the default.
                client_fingerprint: _,
                always_use_connect,
                headers,
            } => {
                let client_identity = tls_identity(client_identity);
                json!([
                    "http",
                    fields!(
                        server,
                        port,
                        username,
                        password,
                        tls,
                        sni,
                        skip_cert_verify,
                        server_cert_fingerprint_sha256,
                        alpn,
                        client_identity,
                        server_cert_verify_name,
                        always_use_connect,
                        headers
                    )
                ])
            }
            Self::Socks5 {
                server,
                port,
                username,
                password,
                tls,
                sni,
                skip_cert_verify,
                server_cert_fingerprint_sha256,
                alpn,
                client_identity,
                server_cert_verify_name,
                // Joins below only when it differs from the default.
                client_fingerprint: _,
                udp_relay,
            } => {
                let client_identity = tls_identity(client_identity);
                json!([
                    "socks5",
                    fields!(
                        server,
                        port,
                        username,
                        password,
                        tls,
                        sni,
                        skip_cert_verify,
                        server_cert_fingerprint_sha256,
                        alpn,
                        client_identity,
                        server_cert_verify_name,
                        udp_relay
                    )
                ])
            }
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
                sni,
                skip_cert_verify,
                server_cert_fingerprint_sha256,
                alpn,
                client_identity,
                server_cert_verify_name,
                // Joins below only when it differs from the default.
                client_fingerprint: _,
                ws,
                ws_path,
                ws_headers,
                ws_http_upgrade,
            } => {
                let client_identity = tls_identity(client_identity);
                let material = json!([
                    "trojan",
                    fields!(
                        server,
                        port,
                        password,
                        sni,
                        skip_cert_verify,
                        server_cert_fingerprint_sha256,
                        alpn,
                        client_identity,
                        server_cert_verify_name,
                        ws,
                        ws_path,
                        ws_headers
                    )
                ]);
                // Only an enabled carrier joins the identity, so existing
                // WebSocket and plain-TLS history stays valid.
                with_http_upgrade(material, *ws_http_upgrade)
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
                sni,
                skip_cert_verify,
                server_cert_fingerprint_sha256,
                alpn,
                client_identity,
                server_cert_verify_name,
                // Joins below only when it differs from the default.
                client_fingerprint: _,
                reuse,
            } => {
                let client_identity = tls_identity(client_identity);
                json!([
                    "anytls",
                    fields!(
                        server,
                        port,
                        password,
                        cdn,
                        udp_relay,
                        sni,
                        skip_cert_verify,
                        server_cert_fingerprint_sha256,
                        alpn,
                        client_identity,
                        server_cert_verify_name,
                        reuse
                    )
                ])
            }
            Self::Hysteria2 {
                server,
                port,
                password,
                sni,
                skip_cert_verify,
                server_cert_fingerprint_sha256,
                alpn,
                client_identity,
                server_cert_verify_name,
                port_hopping,
                salamander,
                gecko,
                download_bandwidth,
                upload_bandwidth,
            } => {
                let client_identity = tls_identity(client_identity);
                let port_hopping = hopping(port_hopping);
                json!([
                    "hysteria2",
                    fields!(
                        server,
                        port,
                        password,
                        sni,
                        skip_cert_verify,
                        server_cert_fingerprint_sha256,
                        alpn,
                        client_identity,
                        server_cert_verify_name,
                        port_hopping,
                        salamander,
                        gecko,
                        download_bandwidth,
                        upload_bandwidth
                    )
                ])
            }
            Self::H2Connect {
                server,
                port,
                username,
                password,
                sni,
                skip_cert_verify,
                server_cert_fingerprint_sha256,
                alpn,
                client_identity,
                server_cert_verify_name,
                // Joins below only when it differs from the default.
                client_fingerprint: _,
                headers,
                max_streams,
                udp_relay,
                trust_tunnel,
                client_random,
                h3,
            } => {
                let client_identity = tls_identity(client_identity);
                let mut material = json!([
                    "h2connect",
                    fields!(
                        server,
                        port,
                        username,
                        password,
                        sni,
                        skip_cert_verify,
                        server_cert_fingerprint_sha256,
                        alpn,
                        client_identity,
                        server_cert_verify_name,
                        headers,
                        max_streams,
                        udp_relay,
                        trust_tunnel,
                        h3
                    )
                ]);
                // Joins only when set, so earlier history stays valid.
                if let Some(rule) = client_random
                    && let Some(fields) = material[1].as_object_mut()
                {
                    fields.insert("client_random".into(), json!(rule.profile_value()));
                }
                material
            }
            Self::Masque {
                server,
                port,
                username,
                password,
                sni,
                skip_cert_verify,
                server_cert_fingerprint_sha256,
                alpn,
                client_identity,
                server_cert_verify_name,
                port_hopping,
            } => {
                let client_identity = tls_identity(client_identity);
                let port_hopping = hopping(port_hopping);
                json!([
                    "masque",
                    fields!(
                        server,
                        port,
                        username,
                        password,
                        sni,
                        skip_cert_verify,
                        server_cert_fingerprint_sha256,
                        alpn,
                        client_identity,
                        server_cert_verify_name,
                        port_hopping
                    )
                ])
            }
            Self::Vless(config) => {
                let crate::runtime::outbound::vless::VlessConfig {
                    reality,
                    server,
                    port,
                    id,
                    tls,
                    sni,
                    skip_cert_verify,
                    server_cert_fingerprint_sha256,
                    alpn,
                    client_identity,
                    server_cert_verify_name,
                    // Joins below only when it differs from the default.
                    client_fingerprint: _,
                    ws,
                    ws_path,
                    ws_headers,
                    ws_http_upgrade,
                } = config.as_ref();
                let id = hex::encode(id);
                let reality_mldsa65 = reality
                    .as_ref()
                    .and_then(|config| config.mldsa65_verify_key());
                let reality = reality.as_ref().map(|config| config.history_key());
                let client_identity = tls_identity(client_identity);
                json!([
                    "vless",
                    fields!(
                        reality,
                        reality_mldsa65,
                        server,
                        port,
                        id,
                        tls,
                        sni,
                        skip_cert_verify,
                        server_cert_fingerprint_sha256,
                        alpn,
                        client_identity,
                        server_cert_verify_name,
                        ws,
                        ws_path,
                        ws_headers,
                        ws_http_upgrade
                    )
                ])
            }
            Self::Vmess {
                server,
                port,
                uuid,
                security,
                tls,
                sni,
                skip_cert_verify,
                server_cert_fingerprint_sha256,
                alpn,
                client_identity,
                server_cert_verify_name,
                // Joins below only when it differs from the default.
                client_fingerprint: _,
                aead,
                ws,
                ws_path,
                ws_headers,
                ws_http_upgrade,
            } => {
                let security = match security {
                    VmessSecurity::Aes128Gcm => "aes128gcm",
                    VmessSecurity::Chacha20Poly1305 => "chacha20poly1305",
                };
                let client_identity = tls_identity(client_identity);
                let material = json!([
                    "vmess",
                    fields!(
                        server,
                        port,
                        uuid,
                        security,
                        tls,
                        sni,
                        skip_cert_verify,
                        server_cert_fingerprint_sha256,
                        alpn,
                        client_identity,
                        server_cert_verify_name,
                        aead,
                        ws,
                        ws_path,
                        ws_headers
                    )
                ]);
                // Only an enabled carrier joins the identity, so existing
                // WebSocket and plain-TLS history stays valid.
                with_http_upgrade(material, *ws_http_upgrade)
            }
            Self::Tuic {
                server,
                port,
                token,
                uuid,
                password,
                sni,
                skip_cert_verify,
                server_cert_fingerprint_sha256,
                alpn,
                client_identity,
                server_cert_verify_name,
                port_hopping,
            } => {
                let client_identity = tls_identity(client_identity);
                let port_hopping = hopping(port_hopping);
                json!([
                    "tuic",
                    fields!(
                        server,
                        port,
                        token,
                        uuid,
                        password,
                        sni,
                        skip_cert_verify,
                        server_cert_fingerprint_sha256,
                        alpn,
                        client_identity,
                        server_cert_verify_name,
                        port_hopping
                    )
                ])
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
                tls,
                client_fingerprint,
                ..
            }
            | Self::Socks5 {
                tls,
                client_fingerprint,
                ..
            }
            | Self::Vmess {
                tls,
                client_fingerprint,
                ..
            } => (*client_fingerprint, *tls),
            Self::Trojan {
                client_fingerprint, ..
            }
            | Self::AnyTls {
                client_fingerprint, ..
            } => (*client_fingerprint, true),
            Self::H2Connect {
                client_fingerprint,
                h3,
                ..
            } => (*client_fingerprint, !*h3),
            Self::Vless(config) => match &config.reality {
                Some(reality) => (reality.fingerprint(), true),
                None => (config.client_fingerprint, config.tls),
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
            sni: Some("sni.example.test".into()),
            skip_cert_verify: false,
            server_cert_fingerprint_sha256: None,
            alpn: vec!["http/1.1".into()],
            client_identity: None,
            server_cert_verify_name: None,
            client_fingerprint: ClientFingerprint::Apple26,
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
        if let Outbound::Http {
            client_identity, ..
        } = &mut first
        {
            *client_identity = Some(identity(4));
        }
        if let Outbound::Http {
            client_identity, ..
        } = &mut second
        {
            *client_identity = Some(identity(5));
        }
        assert_eq!(format!("{first:?}"), format!("{second:?}"));
        assert_ne!(first.history_fingerprint(), second.history_fingerprint());
        let baseline = make().history_fingerprint();
        for variant in 0..4 {
            let mut changed = make();
            if let Outbound::Http {
                skip_cert_verify,
                server_cert_fingerprint_sha256,
                alpn,
                server_cert_verify_name,
                ..
            } = &mut changed
            {
                match variant {
                    0 => *skip_cert_verify = true,
                    1 => *server_cert_fingerprint_sha256 = Some([7; 32]),
                    2 => alpn.push("h2".into()),
                    _ => *server_cert_verify_name = Some("verify.example.test".into()),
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
            sni: None,
            skip_cert_verify: false,
            server_cert_fingerprint_sha256: None,
            alpn: Vec::new(),
            client_identity: None,
            server_cert_verify_name: None,
            client_fingerprint,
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
