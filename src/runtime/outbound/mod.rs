//! Outbound connectors: DIRECT, REJECT, HTTP, SOCKS5, Shadowsocks, Trojan.

#[path = "protocols/anytls/mod.rs"]
pub(crate) mod anytls;
#[path = "quic/brutal.rs"]
pub(crate) mod brutal;
pub(crate) use crate::runtime::dns::child_lifecycle;
#[path = "quic/connect_udp.rs"]
pub(crate) mod connect_udp;
#[path = "transports/external/mod.rs"]
pub(crate) mod external;
#[path = "transports/h2_connect.rs"]
pub(crate) mod h2_connect;
#[path = "quic/h3_connect.rs"]
pub(crate) mod h3_connect;
#[path = "transports/history.rs"]
mod history;
#[path = "quic/hysteria2.rs"]
pub(crate) mod hysteria2;
pub(crate) use crate::runtime::stats::pool_metrics;
#[path = "quic/port_hopping.rs"]
pub(crate) mod port_hopping;
#[path = "transports/proxy_headers.rs"]
pub(crate) mod proxy_headers;
#[path = "transports/shadow_tls.rs"]
pub(crate) mod shadow_tls;
#[path = "transports/simple_obfs.rs"]
mod simple_obfs;
#[path = "transports/sip003/mod.rs"]
mod sip003;
#[path = "protocols/snell/mod.rs"]
pub(crate) mod snell;
#[path = "protocols/ss.rs"]
pub(crate) mod ss;
#[path = "protocols/ssh.rs"]
pub(crate) mod ssh;
pub(crate) mod tailscale;
pub(crate) use crate::runtime::transport::tcp_retransmission;
#[path = "protocols/trojan.rs"]
pub(crate) mod trojan;
#[path = "quic/tuic.rs"]
pub(crate) mod tuic;
#[path = "protocols/vless/mod.rs"]
pub(crate) mod vless;
#[path = "protocols/vmess.rs"]
pub(crate) mod vmess;
pub(crate) mod wireguard;
#[path = "transports/ws.rs"]
pub(crate) mod ws;

use crate::runtime::outbound::hysteria2::Hy2Config;
use crate::runtime::outbound::port_hopping::PortHoppingConfig;
use crate::runtime::outbound::ss::SsMethod;
use crate::runtime::outbound::tuic::TuicConfig;
use crate::runtime::outbound::vmess::VmessSecurity;
use crate::runtime::transport::PolicyDatagram;
pub(crate) use crate::runtime::transport::socket::{PhysicalDialIdentity, bind_udp_socket};
use anyhow::{Context, Result, bail};
use spike_transport::AnyStream;
pub use spike_transport::{ClientFingerprint, DialOptions, EcnMode, InterfaceBinding, IpVersion};
use std::sync::Arc;
#[cfg(test)]
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The policy reached its server, which reported that the target itself refused or
/// could not be reached. The policy stays healthy; only this request fails.
#[derive(Debug, thiserror::Error)]
#[error("{protocol} target dial rejected: {message}")]
struct TargetDialRejected {
    protocol: &'static str,
    message: String,
    #[source]
    source: Option<std::io::Error>,
}

pub(crate) fn target_dial_rejected(
    protocol: &'static str,
    message: impl Into<String>,
) -> anyhow::Error {
    TargetDialRejected {
        protocol,
        message: message.into(),
        source: None,
    }
    .into()
}

/// A target port that answered through the tunnel with a reset: the tunnel works,
/// the port is closed. Keeps the `ConnectionRefused` kind for error reporting.
pub(crate) fn target_connection_refused(protocol: &'static str) -> anyhow::Error {
    TargetDialRejected {
        protocol,
        message: "the target port is closed".into(),
        source: Some(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "Connection refused",
        )),
    }
    .into()
}

pub(crate) fn is_target_dial_rejection(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| cause.is::<TargetDialRejected>())
}

fn history_digest(material: serde_json::Value) -> [u8; 32] {
    let mut hash = blake3::Hasher::new_derive_key("spike outbound history v1");
    hash.update(&serde_json::to_vec(&material).expect("JSON value serialization"));
    *hash.finalize().as_bytes()
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum BlockQuicMode {
    #[default]
    Auto,
    On,
    Off,
    Adaptive,
}

impl BlockQuicMode {
    pub fn parse(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "on" | "true" | "yes" | "1" => Ok(Self::On),
            "off" | "false" | "no" | "0" => Ok(Self::Off),
            "adaptive" => Ok(Self::Adaptive),
            value => bail!("invalid block-quic `{value}`; expected auto, on, off, or adaptive"),
        }
    }
}

pub(crate) use child_lifecycle::configure_child_parent_death_signal;

#[cfg(test)]
mod pending_write_tests {
    use spike_transport::finish_pending_write;

    #[test]
    fn completed_pending_write_requires_the_original_plaintext() {
        let mut pending = Some(b"original".to_vec());
        let error = finish_pending_write(&mut pending, b"replacement", "test").unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(pending.as_deref(), Some(b"original".as_slice()));

        assert_eq!(
            finish_pending_write(&mut pending, b"original-tail", "test").unwrap(),
            b"original".len()
        );
        assert!(pending.is_none());
    }
}

pub use crate::runtime::dns::ResolvedAddresses;
pub use crate::runtime::dns::tcp_connect;
pub(crate) use crate::runtime::dns::{resolve_addresses, tcp_connect_with_addresses};

#[derive(Debug, Clone)]
pub enum Outbound {
    Direct,
    Reject(crate::runtime::reject::RejectPolicy),
    Http {
        server: String,
        port: u16,
        username: Option<String>,
        password: Option<String>,
        /// When true, connect to the proxy with TLS (Surge `https` type).
        tls: bool,
        sni: Option<String>,
        skip_cert_verify: bool,
        server_cert_fingerprint_sha256: Option<[u8; 32]>,
        alpn: Vec<String>,
        client_identity: Option<Arc<crate::runtime::transport::tls::TlsClientIdentity>>,
        /// Validate the server certificate against this name instead of the SNI
        /// (Surge `server-cert-verify-name`).
        server_cert_verify_name: Option<String>,
        /// ClientHello template (`client-fingerprint`) for the TLS wrapper.
        client_fingerprint: ClientFingerprint,
        always_use_connect: bool,
        headers: Option<String>,
    },
    Socks5 {
        server: String,
        port: u16,
        username: Option<String>,
        password: Option<String>,
        /// SOCKS5 over TLS (Surge `socks5-tls`).
        tls: bool,
        sni: Option<String>,
        skip_cert_verify: bool,
        server_cert_fingerprint_sha256: Option<[u8; 32]>,
        alpn: Vec<String>,
        client_identity: Option<Arc<crate::runtime::transport::tls::TlsClientIdentity>>,
        server_cert_verify_name: Option<String>,
        /// ClientHello template (`client-fingerprint`) for the TLS wrapper.
        client_fingerprint: ClientFingerprint,
        /// Surge requires an explicit `udp-relay=true` opt-in.
        udp_relay: bool,
    },
    Shadowsocks {
        server: String,
        port: u16,
        method: SsMethod,
        password: String,
        obfs: Option<String>,
        obfs_host: Option<String>,
        obfs_uri: Option<String>,
        /// SIP003 plugin executable and its opaque option string.
        plugin: Option<String>,
        plugin_opts: Option<String>,
        /// Optional UDP-only server port (`udp-port=`).
        udp_port: Option<u16>,
        /// Surge requires an explicit `udp-relay=true` opt-in.
        udp_relay: bool,
    },
    Trojan {
        server: String,
        port: u16,
        password: String,
        sni: Option<String>,
        skip_cert_verify: bool,
        server_cert_fingerprint_sha256: Option<[u8; 32]>,
        alpn: Vec<String>,
        client_identity: Option<Arc<crate::runtime::transport::tls::TlsClientIdentity>>,
        server_cert_verify_name: Option<String>,
        /// ClientHello template (`client-fingerprint`) for the TLS wrapper.
        client_fingerprint: ClientFingerprint,
        ws: bool,
        ws_path: Option<String>,
        ws_headers: Option<String>,
        ws_http_upgrade: bool,
    },
    Snell {
        server: String,
        port: u16,
        /// Optional UDP-only server port (`udp-port=`).
        udp_port: Option<u16>,
        psk: String,
        /// Version 1 through 5.
        version: u8,
        reuse: bool,
        /// simple-obfs (`http` | `tls`) or authenticated v4 `ech-tls`.
        obfs: Option<String>,
        obfs_host: Option<String>,
        obfs_uri: Option<String>,
        ech_config: Option<snell::ech::Config>,
        udp_relay: bool,
    },
    SnellV6 {
        server: String,
        port: u16,
        /// Optional UDP-only server port (`udp-port=`).
        udp_port: Option<u16>,
        psk: String,
        user_key: String,
        mode: snell::v6::Mode,
        reuse: bool,
    },
    AnyTls {
        server: String,
        port: u16,
        password: String,
        cdn: Option<crate::profile::AnyTlsCdn>,
        udp_relay: bool,
        sni: Option<String>,
        skip_cert_verify: bool,
        server_cert_fingerprint_sha256: Option<[u8; 32]>,
        alpn: Vec<String>,
        client_identity: Option<Arc<crate::runtime::transport::tls::TlsClientIdentity>>,
        server_cert_verify_name: Option<String>,
        /// ClientHello template (`client-fingerprint`) for the TLS wrapper.
        client_fingerprint: ClientFingerprint,
        reuse: bool,
    },
    Hysteria2 {
        server: String,
        port: u16,
        password: String,
        sni: Option<String>,
        skip_cert_verify: bool,
        server_cert_fingerprint_sha256: Option<[u8; 32]>,
        alpn: Vec<String>,
        client_identity: Option<Arc<crate::runtime::transport::tls::TlsClientIdentity>>,
        server_cert_verify_name: Option<String>,
        /// Inclusive port range for hopping.
        port_hopping: Option<PortHoppingConfig>,
        salamander: Option<String>,
        gecko: Option<String>,
        download_bandwidth: Option<String>,
        upload_bandwidth: Option<String>,
    },
    H2Connect {
        server: String,
        port: u16,
        username: Option<String>,
        password: Option<String>,
        sni: Option<String>,
        skip_cert_verify: bool,
        server_cert_fingerprint_sha256: Option<[u8; 32]>,
        alpn: Vec<String>,
        client_identity: Option<Arc<crate::runtime::transport::tls::TlsClientIdentity>>,
        server_cert_verify_name: Option<String>,
        /// ClientHello template (`client-fingerprint`) for the TLS wrapper.
        client_fingerprint: ClientFingerprint,
        headers: Option<String>,
        max_streams: usize,
        /// Enable RFC 9298 CONNECT-UDP over the HTTP/2 session.
        udp_relay: bool,
        trust_tunnel: bool,
        /// TrustTunnel `client-random-auth-key` or `client-random-prefix`.
        client_random: Option<spike_transport::ClientRandomRule>,
        /// Use HTTP/3 instead of the default HTTP/2 TrustTunnel transport.
        h3: bool,
    },
    Masque {
        server: String,
        port: u16,
        username: Option<String>,
        password: Option<String>,
        sni: Option<String>,
        skip_cert_verify: bool,
        server_cert_fingerprint_sha256: Option<[u8; 32]>,
        alpn: Vec<String>,
        client_identity: Option<Arc<crate::runtime::transport::tls::TlsClientIdentity>>,
        server_cert_verify_name: Option<String>,
        port_hopping: Option<PortHoppingConfig>,
    },
    Vmess {
        server: String,
        port: u16,
        uuid: String,
        security: VmessSecurity,
        /// Wrap with TLS when true (sni present or explicit).
        tls: bool,
        sni: Option<String>,
        skip_cert_verify: bool,
        server_cert_fingerprint_sha256: Option<[u8; 32]>,
        alpn: Vec<String>,
        client_identity: Option<Arc<crate::runtime::transport::tls::TlsClientIdentity>>,
        server_cert_verify_name: Option<String>,
        /// ClientHello template (`client-fingerprint`) for the TLS wrapper.
        client_fingerprint: ClientFingerprint,
        /// AEAD (true) or legacy alterId (false) handshake (`vmess-aead`).
        aead: bool,
        ws: bool,
        ws_path: Option<String>,
        ws_headers: Option<String>,
        ws_http_upgrade: bool,
    },
    Tuic {
        server: String,
        port: u16,
        token: Option<String>,
        uuid: Option<String>,
        password: Option<String>,
        sni: Option<String>,
        skip_cert_verify: bool,
        server_cert_fingerprint_sha256: Option<[u8; 32]>,
        alpn: Vec<String>,
        client_identity: Option<Arc<crate::runtime::transport::tls::TlsClientIdentity>>,
        server_cert_verify_name: Option<String>,
        port_hopping: Option<PortHoppingConfig>,
    },
    Ssh(ssh::SshConfig),
    WireGuard(Arc<wireguard::WireGuardConfig>),
    Tailscale(Arc<tailscale::TailscaleConfig>),
    /// Boxed so the enum stays small in large policy tables.
    Vless(Box<vless::VlessConfig>),
    External(Arc<external::ExternalConfig>),
}

impl Outbound {
    /// Stable protocol label used by diagnostics and control-plane schemas.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Reject(_) => "reject",
            Self::Http { tls: false, .. } => "http",
            Self::Http { tls: true, .. } => "https",
            Self::Socks5 { tls: false, .. } => "socks5",
            Self::Socks5 { tls: true, .. } => "socks5-tls",
            Self::Shadowsocks { .. } => "shadowsocks",
            Self::Trojan { .. } => "trojan",
            Self::Snell { .. } => "snell",
            Self::SnellV6 { .. } => "snell",
            Self::AnyTls { .. } => "anytls",
            Self::Hysteria2 { .. } => "hysteria2",
            Self::Tuic { .. } => "tuic",
            Self::Vmess { .. } => "vmess",
            Self::Vless(_) => "vless",
            Self::H2Connect {
                trust_tunnel: true, ..
            } => "trust-tunnel",
            Self::H2Connect { .. } => "h2-connect",
            Self::Masque { .. } => "masque",
            Self::Ssh(_) => "ssh",
            Self::WireGuard(_) => "wireguard",
            Self::Tailscale(_) => "tailscale",
            Self::External(_) => "external",
        }
    }

    /// Remote proxy endpoint for byte-stream `underlying-proxy` chaining.
    /// QUIC outbounds use their server fields through the datagram path instead.
    pub fn proxy_endpoint(&self) -> Option<(&str, u16)> {
        match self {
            Outbound::Http { server, port, .. }
            | Outbound::Socks5 { server, port, .. }
            | Outbound::Shadowsocks { server, port, .. }
            | Outbound::Trojan { server, port, .. }
            | Outbound::Snell { server, port, .. }
            | Outbound::SnellV6 { server, port, .. }
            | Outbound::AnyTls { server, port, .. }
            | Outbound::Vmess { server, port, .. }
            | Outbound::H2Connect {
                server,
                port,
                h3: false,
                ..
            } => Some((server.as_str(), *port)),
            Outbound::Ssh(config) => Some((config.server.as_str(), config.port)),
            Outbound::Vless(config) => Some((config.server.as_str(), config.port)),
            Outbound::WireGuard(_) | Outbound::Tailscale(_) | Outbound::External(_) => None,
            Outbound::H2Connect { h3: true, .. }
            | Outbound::Masque { .. }
            | Outbound::Hysteria2 { .. }
            | Outbound::Tuic { .. }
            | Outbound::Direct
            | Outbound::Reject(_) => None,
        }
    }

    pub fn is_reject(&self) -> bool {
        matches!(self, Outbound::Reject(_))
    }

    /// Whether forwarding QUIC datagrams is a native capability of this leaf.
    /// `block-quic=auto` allows QUIC on these leaves outright instead of
    /// probing, which would also delay QUIC-native policies themselves.
    pub(crate) fn quic_forwarding_suitable(&self) -> bool {
        matches!(
            self,
            Self::Direct
                | Self::Hysteria2 { .. }
                | Self::Tuic { .. }
                | Self::H2Connect {
                    udp_relay: true,
                    ..
                }
                | Self::Masque { .. }
                | Self::WireGuard(_)
                | Self::Tailscale(_)
        )
    }

    /// Whether this outbound can carry UDP when selected as a leaf.
    /// Used by control-plane UI labels (`Trojan / UDP`).
    pub fn udp_capable(&self) -> bool {
        match self {
            Self::Direct => true,
            Self::Reject(_) | Self::Http { .. } | Self::Ssh(_) => false,
            Self::H2Connect { udp_relay, .. } => *udp_relay,
            Self::AnyTls { udp_relay, .. } => *udp_relay,
            Self::Masque { .. } => true,
            Self::WireGuard(_) | Self::Tailscale(_) => true,
            Self::External(config) => config.udp_relay(),
            Self::Socks5 { udp_relay, .. } => *udp_relay,
            Self::Shadowsocks {
                udp_relay, plugin, ..
            } => *udp_relay && plugin.is_none(),
            Self::Snell {
                version, udp_relay, ..
            } => *version >= 3 && *udp_relay,
            Self::Trojan { .. }
            | Self::SnellV6 { .. }
            | Self::Vmess { .. }
            | Self::Vless(_)
            | Self::Hysteria2 { .. }
            | Self::Tuic { .. } => true,
        }
    }
}

fn hysteria2_config(outbound: &Outbound) -> Hy2Config {
    let Outbound::Hysteria2 {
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
    } = outbound
    else {
        unreachable!("hysteria2 config requested for another outbound")
    };
    let download_bandwidth_bps = download_bandwidth
        .as_deref()
        .and_then(crate::runtime::outbound::brutal::parse_bandwidth_bps);
    Hy2Config {
        server: server.clone(),
        port: *port,
        password: password.clone(),
        sni: sni.clone(),
        skip_cert_verify: *skip_cert_verify,
        server_cert_fingerprint_sha256: *server_cert_fingerprint_sha256,
        alpn: alpn.clone(),
        client_identity: client_identity.clone(),
        server_cert_verify_name: server_cert_verify_name.clone(),
        port_hopping: port_hopping.clone(),
        salamander: salamander.clone(),
        gecko: gecko.clone(),
        download_bandwidth_bps,
        upload_bandwidth_bps: upload_bandwidth
            .as_deref()
            .and_then(crate::runtime::outbound::brutal::parse_bandwidth_bps)
            .or(download_bandwidth_bps),
    }
}

fn tuic_config(outbound: &Outbound) -> TuicConfig {
    let Outbound::Tuic {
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
    } = outbound
    else {
        unreachable!("TUIC config requested for another outbound")
    };
    TuicConfig {
        server: server.clone(),
        port: *port,
        token: token.clone(),
        uuid: uuid.clone(),
        password: password.clone(),
        sni: sni.clone(),
        skip_cert_verify: *skip_cert_verify,
        server_cert_fingerprint_sha256: *server_cert_fingerprint_sha256,
        alpn: alpn.clone(),
        client_identity: client_identity.clone(),
        server_cert_verify_name: server_cert_verify_name.clone(),
        port_hopping: port_hopping.clone(),
    }
}

/// Connect to `target_host:target_port`, optionally using a pre-connected
/// transport to the **proxy server** for `underlying-proxy` chaining.
pub async fn dial_with_transport(
    outbound: &Outbound,
    transport: Option<AnyStream>,
    target_host: &str,
    target_port: u16,
    opts: DialOptions,
    resolved: ResolvedAddresses,
    reuse_scope: &str,
) -> Result<AnyStream> {
    match outbound {
        Outbound::Reject(policy) => Err(crate::runtime::reject::RejectError::new(*policy).into()),
        Outbound::Direct => {
            if let Some(t) = transport {
                // underlying on DIRECT is unusual; treat transport as already the target.
                return Ok(t);
            }
            let s = tcp_connect_with_addresses(target_host, target_port, opts, resolved)
                .await
                .with_context(|| format!("DIRECT connect {target_host}:{target_port}"))?;
            Ok(AnyStream::new(s))
        }
        value @ Outbound::Http {
            username,
            password,
            headers,
            ..
        } => {
            let mut stream = dial_http_forward(value, transport, opts).await?;
            http_connect_handshake(
                &mut stream,
                target_host,
                target_port,
                username.as_deref(),
                password.as_deref(),
                headers.as_deref(),
            )
            .await?;
            Ok(stream)
        }
        Outbound::Socks5 {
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
            client_fingerprint,
            ..
        } => {
            let mut stream = match transport {
                Some(stream) => stream,
                None => AnyStream::new(
                    tcp_connect(server, *port, opts)
                        .await
                        .with_context(|| format!("SOCKS5 connect {server}:{port}"))?,
                ),
            };
            if *tls {
                stream =
                    crate::runtime::transport::tls::wrap_tls_stream_proxy_configured_with_identity(
                        stream,
                        server,
                        crate::runtime::transport::tls::TlsSettings {
                            sni: sni.as_deref(),
                            skip_cert_verify: *skip_cert_verify,
                            fingerprint: *server_cert_fingerprint_sha256,
                            alpn,
                            verify_name: server_cert_verify_name.as_deref(),
                            client_identity: client_identity.as_deref(),
                            client_fingerprint: *client_fingerprint,
                            client_random: None,
                        },
                    )
                    .await
                    .with_context(|| format!("TLS to socks5-tls {server}"))?;
            }
            socks5_handshake(&mut stream, username.as_deref(), password.as_deref()).await?;
            socks5_connect(&mut stream, target_host, target_port).await?;
            Ok(stream)
        }
        Outbound::Ssh(config) => {
            let stream = match transport {
                Some(stream) => stream,
                None => AnyStream::new(
                    tcp_connect(&config.server, config.port, opts)
                        .await
                        .with_context(|| {
                            format!("SSH connect {}:{}", config.server, config.port)
                        })?,
                ),
            };
            ssh::dial_ssh_over(stream, config, target_host, target_port, opts.timeout).await
        }
        Outbound::WireGuard(_) => {
            bail!("WireGuard requires a policy-engine scoped userspace network session")
        }
        Outbound::Tailscale(_) => {
            bail!("Tailscale requires a policy-engine scoped userspace network session")
        }
        Outbound::External(_) => {
            bail!("external requires a policy-engine scoped process lifecycle")
        }
        Outbound::Shadowsocks {
            server,
            port,
            method,
            password,
            obfs,
            obfs_host,
            obfs_uri,
            plugin,
            plugin_opts,
            ..
        } => {
            if let Some(executable) = plugin.as_deref() {
                let stream = sip003::connect(
                    executable,
                    plugin_opts.as_deref(),
                    server,
                    *port,
                    transport,
                    opts.timeout,
                    reuse_scope,
                )
                .await?;
                return ss::dial_ss_over(stream, *method, password, target_host, target_port).await;
            }
            if let Some(t) = transport {
                let host = obfs_host.as_deref().unwrap_or(server);
                let t = crate::runtime::outbound::simple_obfs::wrap_obfs(
                    t,
                    obfs.as_deref(),
                    host,
                    *port,
                    obfs_uri.as_deref(),
                )
                .await?;
                ss::dial_ss_over(t, *method, password, target_host, target_port).await
            } else {
                let obfs = simple_obfs::ObfsSettings {
                    mode: obfs.as_deref(),
                    host: obfs_host.as_deref(),
                    uri: obfs_uri.as_deref(),
                };
                let stream = obfs.connect("ss", server, *port, opts).await?;
                ss::dial_ss_over(stream, *method, password, target_host, target_port).await
            }
        }
        Outbound::Trojan {
            server,
            port,
            password,
            sni,
            skip_cert_verify,
            server_cert_fingerprint_sha256,
            alpn,
            client_identity,
            server_cert_verify_name,
            client_fingerprint,
            ws,
            ws_path,
            ws_headers,
            ws_http_upgrade,
        } => {
            let endpoint = trojan::TrojanEndpoint {
                server,
                port: *port,
                password,
                tls: crate::runtime::transport::tls::TlsSettings {
                    sni: sni.as_deref(),
                    skip_cert_verify: *skip_cert_verify,
                    fingerprint: *server_cert_fingerprint_sha256,
                    alpn,
                    verify_name: server_cert_verify_name.as_deref(),
                    client_identity: client_identity.as_deref(),
                    client_fingerprint: *client_fingerprint,
                    client_random: None,
                },
                ws: crate::runtime::outbound::ws::WsSettings::when(
                    *ws,
                    ws_path.as_deref(),
                    ws_headers.as_deref(),
                    *ws_http_upgrade,
                ),
            };
            if let Some(t) = transport {
                let stream = endpoint
                    .wrap(t)
                    .await
                    .context("trojan over underlying-proxy")?;
                trojan::dial_trojan_over(stream, password, target_host, target_port).await
            } else {
                trojan::dial_trojan(&endpoint, target_host, target_port, opts).await
            }
        }
        Outbound::Snell {
            server,
            port,
            psk,
            version,
            reuse,
            obfs,
            obfs_host,
            obfs_uri,
            ech_config,
            ..
        } => {
            if let Some(config) = ech_config {
                let mut pending = transport;
                let provided = pending.is_some();
                return snell::ech::dial(
                    snell::ech::Options {
                        scope: reuse_scope,
                        server,
                        port: *port,
                        psk,
                        sni: obfs_host.as_deref().unwrap_or(server),
                        config,
                        reuse: *reuse,
                        physical: opts.physical_identity(),
                        timeout: opts.timeout,
                    },
                    target_host,
                    target_port,
                    |_| None,
                    || {
                        let stream = pending.take();
                        async move {
                            if let Some(stream) = stream {
                                return Ok(stream);
                            }
                            if provided {
                                anyhow::bail!(
                                    "ECH retry requires a repeatable underlying transport"
                                );
                            }
                            tcp_connect(server, *port, opts).await.map(AnyStream::new)
                        }
                    },
                )
                .await;
            }
            if let Some(t) = transport {
                let host = obfs_host.as_deref().unwrap_or(server);
                let t = crate::runtime::outbound::simple_obfs::wrap_obfs(
                    t,
                    obfs.as_deref(),
                    host,
                    *port,
                    obfs_uri.as_deref(),
                )
                .await?;
                snell::dial_snell_over(t, psk, *version, *reuse, target_host, target_port).await
            } else {
                let obfs = simple_obfs::ObfsSettings {
                    mode: obfs.as_deref(),
                    host: obfs_host.as_deref(),
                    uri: obfs_uri.as_deref(),
                };
                let stream = obfs.connect("snell", server, *port, opts).await?;
                snell::dial_snell_over(stream, psk, *version, *reuse, target_host, target_port)
                    .await
            }
        }
        Outbound::SnellV6 {
            server,
            port,
            psk,
            user_key,
            mode,
            reuse,
            ..
        } => {
            let client = snell::v6::client::SnellV6Client::new(
                psk.as_bytes().to_vec(),
                user_key.as_bytes().to_vec(),
                *mode,
            );
            if *reuse {
                return snell::v6::reuse::dial_reused_with_physical_identity(
                    client,
                    reuse_scope,
                    snell::v6::reuse::V6Node {
                        server,
                        server_port: *port,
                        physical_dial: opts.physical_identity(),
                    },
                    snell::v6::reuse::V6Target {
                        host: target_host,
                        port: target_port,
                        deadline: opts.timeout,
                    },
                    |_| None,
                    || async {
                        match transport {
                            Some(t) => Ok(AnyStream::new(t)),
                            None => crate::runtime::outbound::tcp_connect(server, *port, opts)
                                .await
                                .map(AnyStream::new)
                                .with_context(|| format!("snell v6 connect {server}:{port}")),
                        }
                    },
                )
                .await
                .with_context(|| format!("snell v6 reuse dial {server}:{port}"));
            }
            let stream = match transport {
                Some(t) => AnyStream::new(t),
                None => crate::runtime::outbound::tcp_connect(server, *port, opts)
                    .await
                    .map(AnyStream::new)
                    .with_context(|| format!("snell v6 connect {server}:{port}"))?,
            };
            let conn = client
                .dial_tcp(stream, target_host, target_port)
                .await
                .with_context(|| format!("snell v6 dial {server}:{port}"))?;
            Ok(AnyStream::new(conn))
        }
        Outbound::AnyTls {
            server,
            port,
            password,
            cdn,
            udp_relay: _,
            sni,
            skip_cert_verify,
            server_cert_fingerprint_sha256,
            alpn,
            client_identity,
            server_cert_verify_name,
            client_fingerprint,
            reuse,
        } => {
            let endpoint = anytls::AnyTlsEndpoint {
                server,
                port: *port,
                password,
                cdn: cdn.as_ref(),
                tls: crate::runtime::transport::tls::TlsSettings {
                    sni: sni.as_deref(),
                    skip_cert_verify: *skip_cert_verify,
                    fingerprint: *server_cert_fingerprint_sha256,
                    alpn,
                    verify_name: server_cert_verify_name.as_deref(),
                    client_identity: client_identity.as_deref(),
                    client_fingerprint: *client_fingerprint,
                    client_random: None,
                },
            };
            if let Some(t) = transport {
                let t = anytls::wrap_carrier(t, &endpoint, opts.timeout)
                    .await
                    .context("anytls TLS over underlying-proxy")?;
                anytls::dial_anytls_over(t, password, target_host, target_port, opts.timeout).await
            } else {
                anytls::dial_anytls(
                    &endpoint,
                    reuse_scope,
                    *reuse,
                    target_host,
                    target_port,
                    opts,
                )
                .await
            }
        }
        value @ Outbound::Hysteria2 { .. } => {
            if transport.is_some() {
                bail!("hysteria2 cannot use underlying-proxy (requires QUIC/UDP)");
            }
            let cfg = hysteria2_config(value);
            hysteria2::dial_hysteria2(&cfg, target_host, target_port, opts, reuse_scope).await
        }
        Outbound::H2Connect {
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
            client_fingerprint,
            headers,
            max_streams,
            udp_relay: _,
            trust_tunnel,
            client_random,
            h3,
        } => {
            if *h3 {
                if transport.is_some() {
                    bail!("trust-tunnel h3 requires a UDP-capable underlying-proxy");
                }
                let config = crate::runtime::outbound::h3_connect::H3ConnectConfig {
                    server: server.clone(),
                    port: *port,
                    username: username.clone(),
                    password: password.clone(),
                    sni: sni.clone(),
                    skip_cert_verify: *skip_cert_verify,
                    server_cert_fingerprint_sha256: *server_cert_fingerprint_sha256,
                    client_identity: client_identity.clone(),
                    server_cert_verify_name: server_cert_verify_name.clone(),
                    headers: headers.clone(),
                    max_streams: *max_streams,
                    alpn: alpn.clone(),
                    port_hopping: None,
                    client_random: client_random.clone(),
                };
                let request = crate::runtime::outbound::h3_connect::tcp_connect_request(
                    target_host,
                    target_port,
                    Some("spike trust-tunnel"),
                )?;
                return crate::runtime::outbound::h3_connect::open_stream(
                    &config,
                    reuse_scope,
                    request,
                    opts,
                )
                .await;
            }
            let cfg = crate::runtime::outbound::h2_connect::H2ConnectConfig {
                server: server.clone(),
                port: *port,
                username: username.clone(),
                password: password.clone(),
                sni: sni.clone(),
                skip_cert_verify: *skip_cert_verify,
                server_cert_fingerprint_sha256: *server_cert_fingerprint_sha256,
                alpn: alpn.clone(),
                client_identity: client_identity.clone(),
                server_cert_verify_name: server_cert_verify_name.clone(),
                client_fingerprint: *client_fingerprint,
                headers: headers.clone(),
                max_streams: *max_streams,
                trust_tunnel: *trust_tunnel,
                client_random: client_random.clone(),
            };
            if let Some(stream) = transport {
                crate::runtime::outbound::h2_connect::dial_h2_connect_over(
                    &cfg,
                    stream,
                    target_host,
                    target_port,
                )
                .await
            } else {
                crate::runtime::outbound::h2_connect::dial_h2_connect(
                    &cfg,
                    target_host,
                    target_port,
                    reuse_scope,
                    opts,
                )
                .await
            }
        }
        Outbound::Masque {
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
            if transport.is_some() {
                bail!("MASQUE requires a UDP-capable underlying-proxy");
            }
            let config = crate::runtime::outbound::h3_connect::H3ConnectConfig {
                server: server.clone(),
                port: *port,
                username: username.clone(),
                password: password.clone(),
                sni: sni.clone(),
                skip_cert_verify: *skip_cert_verify,
                server_cert_fingerprint_sha256: *server_cert_fingerprint_sha256,
                client_identity: client_identity.clone(),
                server_cert_verify_name: server_cert_verify_name.clone(),
                headers: None,
                max_streams: 0,
                alpn: alpn.clone(),
                port_hopping: port_hopping.clone(),
                client_random: None,
            };
            let request = crate::runtime::outbound::h3_connect::tcp_connect_request(
                target_host,
                target_port,
                None,
            )?;
            crate::runtime::outbound::h3_connect::open_stream(&config, reuse_scope, request, opts)
                .await
        }
        Outbound::Vmess {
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
            client_fingerprint,
            aead,
            ws,
            ws_path,
            ws_headers,
            ws_http_upgrade,
        } => {
            let endpoint = vmess::VmessEndpoint {
                server,
                port: *port,
                uuid,
                security: *security,
                legacy: !*aead,
                use_tls: *tls,
                tls: crate::runtime::transport::tls::TlsSettings {
                    sni: sni.as_deref(),
                    skip_cert_verify: *skip_cert_verify,
                    fingerprint: *server_cert_fingerprint_sha256,
                    alpn,
                    verify_name: server_cert_verify_name.as_deref(),
                    client_identity: client_identity.as_deref(),
                    client_fingerprint: *client_fingerprint,
                    client_random: None,
                },
                ws: crate::runtime::outbound::ws::WsSettings::when(
                    *ws,
                    ws_path.as_deref(),
                    ws_headers.as_deref(),
                    *ws_http_upgrade,
                ),
            };
            if let Some(t) = transport {
                let t = endpoint
                    .wrap(t)
                    .await
                    .context("vmess over underlying-proxy")?;
                vmess::dial_vmess_over(t, uuid, *security, target_host, target_port, !*aead).await
            } else {
                vmess::dial_vmess(&endpoint, target_host, target_port, opts).await
            }
        }
        Outbound::Vless(config) => {
            let stream = vless::connect(config, transport, opts).await?;
            vless::dial_over(stream, &config.id, target_host, target_port).await
        }
        value @ Outbound::Tuic { .. } => {
            if transport.is_some() {
                bail!("tuic cannot use underlying-proxy (requires QUIC/UDP)");
            }
            let cfg = tuic_config(value);
            tuic::dial_tuic(&cfg, target_host, target_port, opts, reuse_scope).await
        }
    }
}

/// Connect to an HTTP/HTTPS proxy without issuing CONNECT. The caller writes
/// one or more absolute-form HTTP requests to the returned stream.
pub(crate) async fn dial_http_forward(
    outbound: &Outbound,
    transport: Option<AnyStream>,
    opts: DialOptions,
) -> Result<AnyStream> {
    let Outbound::Http {
        server,
        port,
        tls,
        sni,
        skip_cert_verify,
        server_cert_fingerprint_sha256,
        alpn,
        client_identity,
        server_cert_verify_name,
        client_fingerprint,
        ..
    } = outbound
    else {
        bail!("absolute-form forwarding requires an HTTP proxy outbound")
    };
    let mut stream = match transport {
        Some(stream) => stream,
        None => AnyStream::new(
            tcp_connect(server, *port, opts)
                .await
                .with_context(|| format!("HTTP(S) proxy connect {server}:{port}"))?,
        ),
    };
    if *tls {
        stream = crate::runtime::transport::tls::wrap_tls_stream_proxy_configured_with_identity(
            stream,
            server,
            crate::runtime::transport::tls::TlsSettings {
                sni: sni.as_deref(),
                skip_cert_verify: *skip_cert_verify,
                fingerprint: *server_cert_fingerprint_sha256,
                alpn,
                verify_name: server_cert_verify_name.as_deref(),
                client_identity: client_identity.as_deref(),
                client_fingerprint: *client_fingerprint,
                client_random: None,
            },
        )
        .await
        .with_context(|| format!("TLS to https proxy {server}"))?;
    }
    Ok(stream)
}

/// Connect through a QUIC outbound whose UDP socket is supplied by another
/// recursively resolved policy.
pub(crate) async fn dial_with_datagram(
    outbound: &Outbound,
    datagram: PolicyDatagram,
    target_host: &str,
    target_port: u16,
    opts: DialOptions,
    reuse_scope: &str,
) -> Result<AnyStream> {
    match outbound {
        value @ Outbound::Hysteria2 { .. } => {
            hysteria2::dial_hysteria2_over_policy(
                &hysteria2_config(value),
                target_host,
                target_port,
                opts,
                reuse_scope,
                datagram,
            )
            .await
        }
        value @ Outbound::Tuic { .. } => {
            tuic::dial_tuic_over_policy(
                &tuic_config(value),
                target_host,
                target_port,
                opts,
                reuse_scope,
                datagram,
            )
            .await
        }
        Outbound::H2Connect {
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
            trust_tunnel,
            client_random,
            h3: true,
            ..
        } => {
            let config = h3_connect::H3ConnectConfig {
                server: server.clone(),
                port: *port,
                username: username.clone(),
                password: password.clone(),
                sni: sni.clone(),
                skip_cert_verify: *skip_cert_verify,
                server_cert_fingerprint_sha256: *server_cert_fingerprint_sha256,
                client_identity: client_identity.clone(),
                server_cert_verify_name: server_cert_verify_name.clone(),
                headers: headers.clone(),
                max_streams: *max_streams,
                alpn: alpn.clone(),
                port_hopping: None,
                client_random: client_random.clone(),
            };
            let request = h3_connect::tcp_connect_request(
                target_host,
                target_port,
                trust_tunnel.then_some("spike trust-tunnel"),
            )?;
            h3_connect::open_stream_over_policy(&config, reuse_scope, request, opts, datagram).await
        }
        Outbound::Masque {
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
            if port_hopping.is_some() {
                bail!("MASQUE port-hopping cannot be combined with underlying-proxy");
            }
            let config = h3_connect::H3ConnectConfig {
                server: server.clone(),
                port: *port,
                username: username.clone(),
                password: password.clone(),
                sni: sni.clone(),
                skip_cert_verify: *skip_cert_verify,
                server_cert_fingerprint_sha256: *server_cert_fingerprint_sha256,
                client_identity: client_identity.clone(),
                server_cert_verify_name: server_cert_verify_name.clone(),
                headers: None,
                max_streams: 0,
                alpn: alpn.clone(),
                port_hopping: None,
                client_random: None,
            };
            let request = h3_connect::tcp_connect_request(target_host, target_port, None)?;
            h3_connect::open_stream_over_policy(&config, reuse_scope, request, opts, datagram).await
        }
        _ => bail!(
            "datagram underlying transport requires Hysteria2, TUIC, TrustTunnel h3, or MASQUE"
        ),
    }
}

async fn http_connect_handshake<S>(
    stream: &mut S,
    target_host: &str,
    target_port: u16,
    username: Option<&str>,
    password: Option<&str>,
    configured_headers: Option<&str>,
) -> Result<()>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    let authority = proxy_authority(target_host, target_port);
    let configured_headers = proxy_headers::parse_and_expand(configured_headers)?;
    let replaces_host = configured_headers
        .iter()
        .any(|header| header.name.eq_ignore_ascii_case("host"));
    let replaces_auth = configured_headers
        .iter()
        .any(|header| header.name.eq_ignore_ascii_case("proxy-authorization"));
    let mut req = format!("CONNECT {authority} HTTP/1.1\r\n");
    if !replaces_host {
        req.push_str(&format!("Host: {authority}\r\n"));
    }
    if !replaces_auth && let (Some(u), Some(p)) = (username, password) {
        let token = base64_encode(&format!("{u}:{p}"));
        req.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
    }
    for header in configured_headers {
        req.push_str(&header.name);
        req.push_str(": ");
        req.push_str(&header.value);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;

    let mut buf = [0u8; 8192];
    let mut n = 0usize;
    loop {
        let read = stream.read(&mut buf[n..]).await?;
        if read == 0 {
            bail!("HTTP proxy closed during CONNECT");
        }
        n += read;
        if let Some(pos) = find_double_crlf(&buf[..n]) {
            let head = std::str::from_utf8(&buf[..pos]).unwrap_or("");
            let status = head.lines().next().unwrap_or("");
            if !status.contains(" 200") {
                bail!("HTTP proxy CONNECT failed: {status}");
            }
            break;
        }
        if n == buf.len() {
            bail!("HTTP proxy CONNECT response too large");
        }
    }
    Ok(())
}

fn proxy_authority(host: &str, port: u16) -> String {
    let unbracketed = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    if unbracketed.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{unbracketed}]:{port}")
    } else {
        format!("{unbracketed}:{port}")
    }
}

pub(crate) async fn socks5_handshake<S>(
    stream: &mut S,
    username: Option<&str>,
    password: Option<&str>,
) -> Result<()>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    if username.is_some() {
        stream.write_all(&[0x05, 0x01, 0x02]).await?;
    } else {
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
    }
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await?;
    if resp[0] != 0x05 {
        bail!("invalid SOCKS version from server");
    }
    match resp[1] {
        0x00 => Ok(()),
        0x02 => {
            let u = username.unwrap_or("");
            let p = password.unwrap_or("");
            if u.len() > 255 || p.len() > 255 {
                bail!("SOCKS5 credentials too long");
            }
            let mut req = Vec::with_capacity(3 + u.len() + p.len());
            req.push(0x01);
            req.push(u.len() as u8);
            req.extend_from_slice(u.as_bytes());
            req.push(p.len() as u8);
            req.extend_from_slice(p.as_bytes());
            stream.write_all(&req).await?;
            let mut auth = [0u8; 2];
            stream.read_exact(&mut auth).await?;
            if auth[1] != 0x00 {
                bail!("SOCKS5 auth failed");
            }
            Ok(())
        }
        0xFF => bail!("SOCKS5 no acceptable auth"),
        o => bail!("SOCKS5 unexpected auth method {o}"),
    }
}

/// A SOCKS5 server answered a request with a non-zero REP code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Socks5Rejected {
    pub(crate) code: u8,
}

impl Socks5Rejected {
    /// The RFC 1928 meaning of the reply code.
    pub(crate) fn reason(self) -> &'static str {
        match self.code {
            0x01 => "general SOCKS server failure",
            0x02 => "connection not allowed by ruleset",
            0x03 => "network unreachable",
            0x04 => "host unreachable",
            0x05 => "connection refused",
            0x06 => "TTL expired",
            0x07 => "command not supported",
            0x08 => "address type not supported",
            _ => "unassigned reply code",
        }
    }
}

impl std::fmt::Display for Socks5Rejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "SOCKS5 server rejected the request: {} (code {})",
            self.reason(),
            self.code
        )
    }
}

impl std::error::Error for Socks5Rejected {}

pub(crate) async fn socks5_connect<S>(stream: &mut S, host: &str, port: u16) -> Result<()>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    let mut req = vec![0x05, 0x01, 0x00];
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        req.push(0x01);
        req.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
        req.push(0x04);
        req.extend_from_slice(&ip.octets());
    } else {
        let hb = host.as_bytes();
        if hb.len() > 255 {
            bail!("hostname too long for SOCKS5");
        }
        req.push(0x03);
        req.push(hb.len() as u8);
        req.extend_from_slice(hb);
    }
    req.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&req).await?;

    // A rejecting server may close right after VER and REP, so the reason is
    // read before the rest of the reply.
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr[..2]).await?;
    if hdr[0] != 0x05 {
        bail!("bad SOCKS5 connect response");
    }
    if hdr[1] != 0x00 {
        return Err(Socks5Rejected { code: hdr[1] }.into());
    }
    stream.read_exact(&mut hdr[2..]).await?;
    match hdr[3] {
        0x01 => {
            let mut skip = [0u8; 4 + 2];
            stream.read_exact(&mut skip).await?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut skip = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut skip).await?;
        }
        0x04 => {
            let mut skip = [0u8; 16 + 2];
            stream.read_exact(&mut skip).await?;
        }
        _ => bail!("unknown SOCKS5 atyp"),
    }
    Ok(())
}

fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

/// Public for probe absolute-form Proxy-Authorization.
pub fn base64_encode_basic(input: &str) -> String {
    base64_encode(input)
}

fn base64_encode(input: &str) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = input.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    while i < bytes.len() {
        let b0 = bytes[i] as u32;
        let b1 = if i + 1 < bytes.len() {
            bytes[i + 1] as u32
        } else {
            0
        };
        let b2 = if i + 2 < bytes.len() {
            bytes[i + 2] as u32
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(T[((triple >> 18) & 63) as usize] as char);
        out.push(T[((triple >> 12) & 63) as usize] as char);
        if i + 1 < bytes.len() {
            out.push(T[((triple >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < bytes.len() {
            out.push(T[(triple & 63) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

#[cfg(test)]
mod parse_tests {
    use super::*;
    use crate::runtime::dns::DnsResolver;
    use crate::runtime::transport::socket::{MAX_TCP_DIAL_CANDIDATES, interleave_address_families};
    use std::net::SocketAddr;

    const MAX_RESOLVED_ADDRESSES: usize = MAX_TCP_DIAL_CANDIDATES * 2;

    #[tokio::test]
    async fn socks5_connect_reports_the_server_rejection_reason() {
        for (reply, code, reason) in [
            (&[0x05, 0x05][..], 5, "connection refused"),
            (
                &[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0][..],
                4,
                "host unreachable",
            ),
            (&[0x05, 0x02][..], 2, "connection not allowed by ruleset"),
            (&[0x05, 0x7f][..], 0x7f, "unassigned reply code"),
        ] {
            let (mut client, mut server) = tokio::io::duplex(64);
            let reply = reply.to_vec();
            let server = tokio::spawn(async move {
                let mut request = [0u8; 4 + 1 + 16 + 2];
                server.read_exact(&mut request).await.unwrap();
                server.write_all(&reply).await.unwrap();
            });
            let error = socks5_connect(&mut client, "origin.example.test", 443)
                .await
                .unwrap_err();
            server.await.unwrap();
            let rejected = error.downcast_ref::<Socks5Rejected>().unwrap();
            assert_eq!(rejected.code, code);
            assert!(error.to_string().contains(reason), "{error}");
        }
    }

    #[tokio::test]
    async fn resolved_addresses_do_not_fall_back_to_system_dns() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let opts = DialOptions {
            ipv6: true,
            timeout: Duration::from_secs(1),
            ..DialOptions::default()
        };

        // `localhost` would reach the listener through the system resolver.
        // The supplied IPv6 address intentionally has no listener; falling
        // back to the IPv4 localhost mapping would therefore turn this
        // expected error into a successful connection to another address.
        tcp_connect_with_addresses(
            "localhost",
            port,
            opts,
            ResolvedAddresses::resolved(["::1".parse().unwrap()]),
        )
        .await
        .unwrap_err();
    }

    #[tokio::test]
    async fn selected_ipv6_endpoint_bypasses_only_the_global_family_gate() {
        let Ok(listener) = tokio::net::TcpListener::bind("[::1]:0").await else {
            return;
        };
        let port = listener.local_addr().unwrap().port();
        let accept = tokio::spawn(async move { listener.accept().await.unwrap() });
        let selected = "::1".parse().unwrap();

        let stream = tcp_connect_with_addresses(
            "::1",
            port,
            DialOptions::default(),
            ResolvedAddresses::selected_endpoint(selected),
        )
        .await
        .unwrap();
        assert!(stream.get_ref().peer_addr().unwrap().ip().is_ipv6());
        accept.await.unwrap();

        let error = tcp_connect_with_addresses(
            "::1",
            port,
            DialOptions::default().with_ip_version(IpVersion::V4Only),
            ResolvedAddresses::selected_endpoint(selected),
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("no usable addresses"));
    }

    #[tokio::test]
    async fn empty_resolved_result_does_not_fall_back_to_system_dns() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let error = tcp_connect_with_addresses(
            "localhost",
            port,
            DialOptions::default(),
            ResolvedAddresses::resolved([]),
        )
        .await
        .unwrap_err();

        assert!(error.to_string().contains("no usable addresses"));
    }

    #[tokio::test]
    async fn deferred_configured_resolution_fails_closed() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let resolver = DnsResolver::new(crate::runtime::dns::DnsConfig {
            encrypted_configured: true,
            read_etc_hosts: false,
            ..Default::default()
        });

        let error = tcp_connect_with_addresses(
            "unresolved.example.test",
            port,
            DialOptions::default(),
            ResolvedAddresses::deferred(resolver),
        )
        .await
        .unwrap_err();

        assert!(error.to_string().contains("no usable addresses"));
    }

    #[tokio::test]
    async fn all_configured_resolution_candidates_are_usable() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accept = tokio::spawn(async move { listener.accept().await.unwrap() });

        let stream = tcp_connect_with_addresses(
            "does-not-resolve.invalid",
            port,
            DialOptions {
                ipv6: true,
                ..DialOptions::default()
            },
            ResolvedAddresses::resolved(["::1".parse().unwrap(), "127.0.0.1".parse().unwrap()]),
        )
        .await
        .unwrap();

        assert_eq!(
            stream.get_ref().peer_addr().unwrap().ip().to_string(),
            "127.0.0.1"
        );
        accept.await.unwrap();
    }

    #[test]
    fn resolved_candidates_retain_one_dial_budget_per_family() {
        let addresses = (1..=40)
            .map(|suffix| {
                std::net::IpAddr::V6(std::net::Ipv6Addr::new(
                    0x2001, 0xdb8, 0, 0, 0, 0, 0, suffix,
                ))
            })
            .chain(
                (1..=40)
                    .map(|suffix| std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, suffix))),
            );
        let resolved = ResolvedAddresses::resolved(addresses);
        let candidates = resolved.addresses().unwrap();

        assert_eq!(candidates.len(), MAX_RESOLVED_ADDRESSES);
        assert!(
            candidates
                .as_chunks::<2>()
                .0
                .iter()
                .all(|pair| pair[0].is_ipv6() && pair[1].is_ipv4())
        );
        assert_eq!(
            candidates[0],
            "2001:db8::1".parse::<std::net::IpAddr>().unwrap()
        );
        assert_eq!(
            candidates[1],
            "192.0.2.1".parse::<std::net::IpAddr>().unwrap()
        );

        let ipv4_candidates = interleave_address_families(
            candidates
                .iter()
                .copied()
                .filter(std::net::IpAddr::is_ipv4)
                .map(|ip| SocketAddr::new(ip, 443)),
        );
        assert_eq!(ipv4_candidates.len(), MAX_TCP_DIAL_CANDIDATES);
    }

    async fn assert_chained_protocol_starts_with_tls(outbound: Outbound) {
        let (client, mut server) = tokio::io::duplex(16 * 1024);
        let dial = dial_with_transport(
            &outbound,
            Some(AnyStream::new(client)),
            "target.example",
            443,
            DialOptions::default(),
            ResolvedAddresses::Unresolved,
            "test-scope",
        );
        let inspect = async move {
            let mut record = [0u8; 3];
            server.read_exact(&mut record).await.unwrap();
            assert_eq!(record[0], 0x16, "expected a TLS handshake record");
            assert_eq!(&record[1..], &[0x03, 0x01], "expected TLS record version");
            server.shutdown().await.unwrap();
        };
        let (result, ()) = tokio::join!(dial, inspect);
        assert!(
            result.is_err(),
            "the mock TLS peer closes after ClientHello"
        );
    }

    #[test]
    fn http_connect_authority_brackets_ipv6_literals() {
        assert_eq!(proxy_authority("2001:db8::1", 443), "[2001:db8::1]:443");
        assert_eq!(proxy_authority("[2001:db8::1]", 443), "[2001:db8::1]:443");
        assert_eq!(proxy_authority("proxy.example", 443), "proxy.example:443");
    }

    #[test]
    fn parse_https_positional_auth() {
        use crate::runtime::policy::outbound_from_proxy_body;
        // Mock credentials/host only — never put real subscription nodes in tests.
        let ob = outbound_from_proxy_body(
            "https,proxy.example.test,8443,mock-user,mock-pass,tfo=true,skip-cert-verify=true",
        )
        .unwrap();
        match ob {
            Outbound::Http {
                server,
                port,
                username,
                password,
                tls,
                skip_cert_verify,
                ..
            } => {
                assert_eq!(server, "proxy.example.test");
                assert_eq!(port, 8443);
                assert_eq!(username.as_deref(), Some("mock-user"));
                assert_eq!(password.as_deref(), Some("mock-pass"));
                assert!(tls);
                assert!(skip_cert_verify);
            }
            _ => panic!("expected Http"),
        }
    }

    #[test]
    fn snell_udp_capability_starts_with_version_three() {
        use crate::runtime::policy::outbound_from_proxy_body;

        let v1 =
            outbound_from_proxy_body("snell,proxy.example.test,8388,psk=mock-secret,version=1")
                .unwrap();
        let v3 =
            outbound_from_proxy_body("snell,proxy.example.test,8388,psk=mock-secret,version=3")
                .unwrap();
        assert!(!v1.udp_capable());
        assert!(v3.udp_capable());
    }

    #[tokio::test]
    async fn tls_protocols_negotiate_tls_over_underlying_streams() {
        let protocols = [
            Outbound::Http {
                server: "proxy.example".into(),
                port: 443,
                username: None,
                password: None,
                tls: true,
                sni: None,
                skip_cert_verify: true,
                server_cert_fingerprint_sha256: None,
                alpn: Vec::new(),
                client_identity: None,
                server_cert_verify_name: None,
                client_fingerprint: ClientFingerprint::Apple26,
                always_use_connect: false,
                headers: None,
            },
            Outbound::Socks5 {
                server: "proxy.example".into(),
                port: 443,
                username: None,
                password: None,
                tls: true,
                sni: None,
                skip_cert_verify: true,
                server_cert_fingerprint_sha256: None,
                alpn: Vec::new(),
                client_identity: None,
                server_cert_verify_name: None,
                client_fingerprint: ClientFingerprint::Apple26,
                udp_relay: false,
            },
            Outbound::Trojan {
                server: "proxy.example".into(),
                port: 443,
                password: "test-password".into(),
                sni: None,
                skip_cert_verify: true,
                server_cert_fingerprint_sha256: None,
                alpn: Vec::new(),
                client_identity: None,
                server_cert_verify_name: None,
                client_fingerprint: ClientFingerprint::Apple26,
                ws: false,
                ws_path: None,
                ws_headers: None,
                ws_http_upgrade: false,
            },
            Outbound::AnyTls {
                server: "proxy.example".into(),
                port: 443,
                password: "test-password".into(),
                cdn: None,
                udp_relay: true,
                sni: None,
                skip_cert_verify: true,
                server_cert_fingerprint_sha256: None,
                alpn: Vec::new(),
                client_identity: None,
                server_cert_verify_name: None,
                client_fingerprint: ClientFingerprint::Apple26,
                reuse: false,
            },
            Outbound::Vmess {
                server: "proxy.example".into(),
                port: 443,
                uuid: "00000000-0000-0000-0000-000000000000".into(),
                security: VmessSecurity::Aes128Gcm,
                tls: true,
                sni: None,
                skip_cert_verify: true,
                server_cert_fingerprint_sha256: None,
                alpn: Vec::new(),
                client_identity: None,
                server_cert_verify_name: None,
                client_fingerprint: ClientFingerprint::Apple26,
                aead: true,
                ws: false,
                ws_path: None,
                ws_headers: None,
                ws_http_upgrade: false,
            },
            Outbound::H2Connect {
                server: "proxy.example".into(),
                port: 443,
                username: None,
                password: None,
                sni: None,
                skip_cert_verify: true,
                server_cert_fingerprint_sha256: None,
                alpn: Vec::new(),
                client_identity: None,
                server_cert_verify_name: None,
                client_fingerprint: ClientFingerprint::Apple26,
                headers: None,
                max_streams: 3,
                udp_relay: false,
                trust_tunnel: false,
                client_random: None,
                h3: false,
            },
        ];

        for outbound in protocols {
            assert_chained_protocol_starts_with_tls(outbound).await;
        }
    }
}
