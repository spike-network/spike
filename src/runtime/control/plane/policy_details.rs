use super::*;
use crate::runtime::outbound::{Outbound, ssh::SshAuth};

impl ControlPlane {
    /// Details for a single policy in the trusted embedded host. Never routed
    /// through HTTP, scripts, or the bulk catalog.
    #[doc(hidden)]
    pub fn embedded_policy_details(
        &self,
        name: &str,
        revision: u64,
        reveal_credential: bool,
    ) -> Result<serde_json::Value> {
        ensure!(
            self.embedded_host,
            "policy details require an embedded host"
        );
        let snapshot = self.state.load_full();
        ensure!(snapshot.revision == revision, "policy catalog changed");
        let leaf = snapshot
            .engine
            .find_leaf(name)
            .context("policy not found")?;
        let outbound = &leaf.outbound;
        let endpoint = match outbound {
            Outbound::Masque { server, port, .. }
            | Outbound::Tuic { server, port, .. }
            | Outbound::Hysteria2 { server, port, .. }
            | Outbound::H2Connect { server, port, .. } => Some((server.as_str(), *port)),
            _ => outbound.proxy_endpoint(),
        };
        let (username, credential) = account(outbound);
        let mut details = serde_json::json!({
            "type": outbound.kind(),
            "host": endpoint.map(|(host, _)| host),
            "port": endpoint.map(|(_, port)| port),
            "username": username,
            "credential_kind": credential.map(|(kind, _)| kind),
            "underlying_proxy": leaf.underlying.as_deref(),
            "udp": outbound.udp_capable(),
        });
        if reveal_credential && let Some((_, value)) = credential {
            details["credential"] = serde_json::json!(value);
        }
        Ok(details)
    }
}

fn account(outbound: &Outbound) -> (Option<&str>, Option<(&'static str, &str)>) {
    let password = |value| ("password", value);
    match outbound {
        Outbound::Http {
            username,
            password: secret,
            ..
        }
        | Outbound::Socks5 {
            username,
            password: secret,
            ..
        }
        | Outbound::Masque {
            username,
            password: secret,
            ..
        }
        | Outbound::H2Connect {
            username,
            password: secret,
            ..
        } => (username.as_deref(), secret.as_deref().map(password)),
        Outbound::Shadowsocks {
            password: secret, ..
        }
        | Outbound::Trojan {
            password: secret, ..
        }
        | Outbound::AnyTls {
            password: secret, ..
        }
        | Outbound::Hysteria2 {
            password: secret, ..
        } => (None, Some(password(secret))),
        Outbound::Snell { psk, .. } | Outbound::SnellV6 { psk, .. } => (None, Some(("psk", psk))),
        Outbound::Tuic {
            token,
            password: secret,
            ..
        } => (
            None,
            token
                .as_deref()
                .map(|token| ("token", token))
                .or_else(|| secret.as_deref().map(password)),
        ),
        Outbound::Vmess { uuid, .. } => (None, Some(("uuid", uuid))),
        Outbound::Ssh(config) => (
            Some(&config.username),
            match &config.auth {
                SshAuth::Password(secret) => Some(password(secret)),
                SshAuth::PrivateKey(_) => None,
            },
        ),
        _ => (None, None),
    }
}
