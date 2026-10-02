//! `[Port Forwarding]` TCP listener declarations.

use crate::profile::{Entry, Profile};
use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;
use std::collections::HashSet;
use std::net::SocketAddr;

const MAX_PORT_FORWARDERS: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PortForwardingConfig {
    pub listen: SocketAddr,
    pub target_host: String,
    pub target_port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
}

pub fn parse_port_forwarding(profile: &Profile) -> Result<Vec<PortForwardingConfig>> {
    let mut configs = Vec::new();
    let mut listeners = HashSet::new();
    let policies = profile.all_policy_names();

    for section in profile.sections_named("Port Forwarding") {
        for entry in &section.entries {
            let Entry::List { value, line, .. } = entry else {
                bail!(
                    "[Port Forwarding] line {} must be a bare declaration",
                    entry.line()
                );
            };
            ensure!(
                configs.len() < MAX_PORT_FORWARDERS,
                "[Port Forwarding] supports at most {MAX_PORT_FORWARDERS} listeners"
            );
            let config = parse_line(value)
                .with_context(|| format!("invalid [Port Forwarding] declaration at line {line}"))?;
            ensure!(
                listeners.insert(config.listen),
                "duplicate [Port Forwarding] listener {} at line {line}",
                config.listen
            );
            if let Some(policy) = config.policy.as_deref() {
                ensure!(
                    policies
                        .iter()
                        .any(|known| known.eq_ignore_ascii_case(policy)),
                    "[Port Forwarding] line {line} references undefined policy `{policy}`"
                );
            }
            configs.push(config);
        }
    }
    Ok(configs)
}

pub(super) fn parse_line(value: &str) -> Result<PortForwardingConfig> {
    let mut fields = value.split_whitespace();
    let listen = fields.next().context("missing listen address")?;
    let target = fields.next().context("missing target address")?;
    let option = fields.next();
    ensure!(fields.next().is_none(), "unexpected trailing option");

    let listen = listen
        .parse::<SocketAddr>()
        .with_context(|| format!("invalid listen address `{listen}`"))?;
    ensure!(listen.port() != 0, "listen port must not be zero");
    let authority = target
        .parse::<http::uri::Authority>()
        .with_context(|| format!("invalid target address `{target}`"))?;
    let target_port = authority
        .port_u16()
        .context("target address must include a valid port")?;
    ensure!(target_port != 0, "target port must not be zero");
    let target_host = authority
        .host()
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or_else(|| authority.host())
        .to_string();
    ensure!(!target_host.is_empty(), "target host must not be empty");

    let policy = option
        .map(|option| {
            option
                .strip_prefix("policy=")
                .filter(|policy| !policy.trim().is_empty())
                .map(str::to_string)
                .with_context(|| format!("invalid option `{option}`; expected policy=<name>"))
        })
        .transpose()?;

    Ok(PortForwardingConfig {
        listen,
        target_host,
        target_port,
        policy,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{ParseOptions, parse_str};

    fn parse(source: &str) -> Result<Vec<PortForwardingConfig>> {
        let profile = parse_str(
            source,
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )?;
        parse_port_forwarding(&profile)
    }

    #[test]
    fn parses_rule_selected_and_fixed_policy_listeners() {
        let configs = parse(
            "[Proxy Group]\nRoute = select, DIRECT\n\
             [Port Forwarding]\n\
             127.0.0.1:6841 service.example.test:3306\n\
             [::1]:6842 [2001:db8::10]:443 policy=Route\n",
        )
        .unwrap();

        assert_eq!(configs.len(), 2);
        assert_eq!(configs[0].target_host, "service.example.test");
        assert_eq!(configs[0].target_port, 3306);
        assert_eq!(configs[0].policy, None);
        assert_eq!(configs[1].target_host, "2001:db8::10");
        assert_eq!(configs[1].policy.as_deref(), Some("Route"));
    }

    #[test]
    fn rejects_invalid_or_ambiguous_declarations() {
        assert!(parse("[Port Forwarding]\n127.0.0.1:0 example.test:80\n").is_err());
        assert!(parse("[Port Forwarding]\n127.0.0.1:1 example.test\n").is_err());
        assert!(parse("[Port Forwarding]\n127.0.0.1:1 example.test:80 policy=Missing\n").is_err());
        assert!(
            parse("[Port Forwarding]\n127.0.0.1:1 example.test:80\n127.0.0.1:1 example.test:81\n")
                .is_err()
        );
    }
}
