//! Converts the `dns` and `hosts` settings of a YAML configuration.

use super::fields::Fields;
use super::output::{GENERAL, HOST, Output, field_error, fits_line, line_of};
use super::yaml::{Node, YamlError};
use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;

type HostEntry = (usize, String, Rc<str>);

/// A DNS server of a YAML configuration.
#[derive(Debug, PartialEq, Eq)]
enum Server {
    /// An IP address with an optional port, queried over UDP.
    Plain(String),
    /// A URL for TCP, DoH, DoH3, DoT or DoQ.
    Encrypted(String),
    System,
}

/// Reads one server; the second value is a note on what was dropped.
fn server(raw: &str) -> Result<(Server, Option<String>), String> {
    let raw = raw.trim();
    let (address, note) = match raw.split_once('#') {
        Some((address, _)) => (
            address.trim(),
            Some("the `#` options of a DNS server are not supported and are ignored".into()),
        ),
        None => (raw, None),
    };
    let lower = address.to_ascii_lowercase();
    if lower == "system" || lower == "system://" {
        return Ok((Server::System, note));
    }
    if let Some((scheme, rest)) = address.split_once("://") {
        let scheme = scheme.to_ascii_lowercase();
        return match scheme.as_str() {
            "udp" => plain(rest).map(|server| (server, note)),
            "tcp" | "https" | "http" | "tls" | "quic" | "h3" => {
                Ok((Server::Encrypted(address.to_string()), note))
            }
            _ => Err("the DNS server scheme is not supported".into()),
        };
    }
    plain(address).map(|server| (server, note))
}

fn plain(address: &str) -> Result<Server, String> {
    let address = address.trim().trim_end_matches('/');
    if address.parse::<IpAddr>().is_ok() || address.parse::<SocketAddr>().is_ok() {
        Ok(Server::Plain(address.to_string()))
    } else {
        Err("the plain DNS server must be an IP address".into())
    }
}

/// Patterns for a domain written as `+.example`, `*.example`, `.example` or
/// `example`, exact names first.
fn domain_patterns(domain: &str) -> Vec<String> {
    let domain = domain.trim();
    if let Some(suffix) = domain.strip_prefix("+.") {
        vec![suffix.to_string(), format!("*.{suffix}")]
    } else if let Some(suffix) = domain.strip_prefix('.') {
        vec![format!("*.{suffix}")]
    } else {
        vec![domain.to_string()]
    }
}

/// Host entries: exact names keep their order before wildcards, which go
/// from the most specific, as the YAML lookup prefers the closest match.
fn host_lines(entries: Vec<HostEntry>, out: &mut Output) {
    let (exact, mut wildcard): (Vec<_>, Vec<_>) = entries
        .into_iter()
        .partition(|(_, pattern, _)| !pattern.contains(['*', '?']));
    wildcard.sort_by_key(|(_, pattern, _)| std::cmp::Reverse(pattern.len()));
    for (line, pattern, value) in exact.into_iter().chain(wildcard) {
        if out.check().is_err() {
            break;
        }
        let entry = format!("{pattern} = {value}");
        if fits_line(&entry) && !pattern.contains([',', '=', ' ']) {
            out.push(HOST, line, entry);
        } else {
            out.note(
                line,
                HOST,
                format!("the host entry `{pattern}` cannot be written to a profile line"),
            );
        }
    }
}

pub(super) fn convert(
    top: &mut Fields<'_>,
    root: &Node,
    out: &mut Output,
) -> Result<(), YamlError> {
    let mut use_hosts = true;
    let mut policy_hosts = Vec::new();
    let dns_node = root.get("dns");
    if let (Some(node), Some(mut dns)) = (
        dns_node,
        top.map("dns", "dns.").map_err(field_error(root, "dns"))?,
    ) {
        let error = |key| field_error(node, key);
        if dns.bool("enable").map_err(error("enable"))? != Some(false) {
            use_hosts = dns.bool("use-hosts").map_err(error("use-hosts"))? != Some(false);
            if dns
                .bool("use-system-hosts")
                .map_err(error("use-system-hosts"))?
                == Some(false)
            {
                out.push(
                    GENERAL,
                    line_of(node, "use-system-hosts"),
                    "read-etc-hosts = false".into(),
                );
            }
            servers(&mut dns, node, out)?;
            fake_ip(&mut dns, node, out)?;
            policy_hosts = nameserver_policy(&mut dns, out)?;
            for (line, message) in dns.unread() {
                out.note(line, GENERAL, message);
            }
        }
    }
    let mut hosts = Vec::new();
    if let Some(node) = top.get("hosts") {
        let Some(entries) = node.entries() else {
            return Err(YamlError {
                line: node.line,
                message: format!("`hosts` must be a mapping, not {}", node.kind_name()),
            });
        };
        if use_hosts {
            for (key, value) in entries {
                let Some(domain) = key.text() else { continue };
                let values = match (value.items(), value.text()) {
                    (Some(items), _) => {
                        items.iter().filter_map(Node::text).map(str::trim).collect()
                    }
                    (None, Some(text)) => vec![text.trim()],
                    (None, None) => Vec::new(),
                };
                if values.is_empty() {
                    out.note(
                        key.line,
                        HOST,
                        format!("the host entry `{domain}` has no address and is ignored"),
                    );
                    continue;
                }
                let value: Rc<str> = values.join(", ").into();
                for pattern in domain_patterns(domain) {
                    hosts.push((key.line, pattern, Rc::clone(&value)));
                }
            }
        } else if !entries.is_empty() {
            out.note(
                node.line,
                HOST,
                "`hosts` is ignored because `dns.use-hosts` is false",
            );
        }
    }
    // The configuration's own hosts come before the name server policy.
    host_lines(hosts, out);
    host_lines(policy_hosts, out);
    Ok(())
}

fn servers(dns: &mut Fields<'_>, node: &Node, out: &mut Output) -> Result<(), YamlError> {
    // `default-nameserver` only resolves the names of encrypted servers.
    let mut bootstrap = Vec::new();
    let mut plain = Vec::new();
    let mut encrypted = Vec::new();
    for key in ["default-nameserver", "nameserver"] {
        let line = line_of(node, key);
        for raw in dns.list(key).map_err(field_error(node, key))? {
            match server(raw) {
                Ok((server, note)) => {
                    if let Some(note) = note {
                        out.note(line, GENERAL, note);
                    }
                    let address = match server {
                        Server::Plain(address) => address,
                        Server::System => "system".into(),
                        Server::Encrypted(_) if key == "default-nameserver" => {
                            out.note(
                                line,
                                GENERAL,
                                "a `default-nameserver` entry is not an IP address and is ignored",
                            );
                            continue;
                        }
                        Server::Encrypted(url) => {
                            if !encrypted.contains(&url) {
                                encrypted.push(url);
                            }
                            continue;
                        }
                    };
                    let list = if key == "nameserver" {
                        &mut plain
                    } else {
                        &mut bootstrap
                    };
                    if !list.contains(&address) {
                        list.push(address);
                    }
                }
                Err(message) => out.note(line, GENERAL, format!("{message} and is ignored")),
            }
        }
    }
    let line = line_of(node, "nameserver");
    if !encrypted.is_empty() && !plain.is_empty() {
        out.note(
            line,
            GENERAL,
            "plain `nameserver` addresses only resolve the names of encrypted servers \
             when encrypted servers are listed",
        );
    }
    let queried_plain = !plain.is_empty();
    if !encrypted.is_empty() || plain.is_empty() {
        for address in bootstrap {
            if !plain.contains(&address) {
                plain.push(address);
            }
        }
    }
    if !plain.is_empty() {
        out.push(GENERAL, line, format!("dns-server = {}", plain.join(", ")));
    }
    if !encrypted.is_empty() {
        let entry = format!("encrypted-dns-server = {}", encrypted.join(", "));
        if fits_line(&entry) {
            out.push(GENERAL, line, entry);
        } else {
            out.note(
                line,
                GENERAL,
                "the encrypted DNS servers cannot be written to a profile line",
            );
        }
    }
    if dns
        .flag("respect-rules")
        .map_err(field_error(node, "respect-rules"))?
    {
        out.push(
            GENERAL,
            line_of(node, "respect-rules"),
            "encrypted-dns-follow-outbound-mode = true".into(),
        );
        if queried_plain && encrypted.is_empty() {
            out.note(
                line_of(node, "respect-rules"),
                GENERAL,
                "`respect-rules` applies to encrypted DNS servers only; plain servers are queried directly",
            );
        }
    }
    Ok(())
}

fn fake_ip(dns: &mut Fields<'_>, node: &Node, out: &mut Output) -> Result<(), YamlError> {
    if let Some(mode) = dns
        .nonempty("enhanced-mode")
        .map_err(field_error(node, "enhanced-mode"))?
        && !mode.trim().eq_ignore_ascii_case("fake-ip")
    {
        out.note(
            line_of(node, "enhanced-mode"),
            GENERAL,
            format!(
                "`dns.enhanced-mode: {}` is not supported; captured traffic uses fake addresses",
                mode.trim()
            ),
        );
    }
    let whitelist = dns
        .nonempty("fake-ip-filter-mode")
        .map_err(field_error(node, "fake-ip-filter-mode"))?
        .is_some_and(|mode| mode.trim().eq_ignore_ascii_case("whitelist"));
    let filter = dns
        .list("fake-ip-filter")
        .map_err(field_error(node, "fake-ip-filter"))?;
    let line = line_of(node, "fake-ip-filter");
    if whitelist {
        if !filter.is_empty() {
            out.note(
                line,
                GENERAL,
                "`dns.fake-ip-filter-mode: whitelist` is not supported; `fake-ip-filter` is ignored",
            );
        }
        return Ok(());
    }
    let mut hosts = Vec::new();
    for domain in filter {
        if domain.contains(':') || domain.contains(',') {
            out.note(
                line,
                GENERAL,
                format!("the `fake-ip-filter` entry `{domain}` is not supported and is ignored"),
            );
            continue;
        }
        hosts.extend(domain_patterns(domain));
    }
    if !hosts.is_empty() {
        let entry = format!("always-real-ip = {}", hosts.join(", "));
        if fits_line(&entry) {
            out.push(GENERAL, line, entry);
        } else {
            out.note(
                line,
                GENERAL,
                "`fake-ip-filter` cannot be written to a profile line",
            );
        }
    }
    Ok(())
}

fn nameserver_policy(dns: &mut Fields<'_>, out: &mut Output) -> Result<Vec<HostEntry>, YamlError> {
    let mut hosts = Vec::new();
    let Some(policy) = dns.get("nameserver-policy") else {
        return Ok(hosts);
    };
    let Some(entries) = policy.entries() else {
        return Err(YamlError {
            line: policy.line,
            message: format!(
                "`dns.nameserver-policy` must be a mapping, not {}",
                policy.kind_name()
            ),
        });
    };
    for (key, value) in entries {
        let Some(domains) = key.text() else { continue };
        let servers: Vec<&str> = match (value.items(), value.text()) {
            (Some(items), _) => items.iter().filter_map(Node::text).collect(),
            (None, Some(text)) => text.split(',').collect(),
            (None, None) => Vec::new(),
        };
        let mut targets = Vec::new();
        for raw in servers
            .iter()
            .map(|raw| raw.trim())
            .filter(|raw| !raw.is_empty())
        {
            match server(raw) {
                Ok((server, note)) => {
                    if let Some(note) = note {
                        out.note(key.line, HOST, note);
                    }
                    let target = match server {
                        Server::Plain(address) | Server::Encrypted(address) => address,
                        Server::System => "system".into(),
                    };
                    if !targets.contains(&target) {
                        targets.push(target);
                    }
                }
                Err(message) => out.note(key.line, HOST, format!("{message} and is ignored")),
            }
        }
        if targets.is_empty() {
            out.note(
                key.line,
                HOST,
                format!(
                    "the name server policy for `{domains}` has no usable server and is ignored"
                ),
            );
            continue;
        }
        let target: Rc<str> = format!("server:{}", targets.join(", ")).into();
        for domain in domains
            .split(',')
            .map(str::trim)
            .filter(|domain| !domain.is_empty())
        {
            if domain.contains(':') {
                out.note(
                    key.line,
                    HOST,
                    format!(
                        "the name server policy for `{domain}` is not supported and is ignored"
                    ),
                );
                continue;
            }
            for pattern in domain_patterns(domain) {
                hosts.push((key.line, pattern, Rc::clone(&target)));
            }
        }
    }
    Ok(hosts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_servers_by_scheme() {
        assert_eq!(
            server("192.0.2.53").unwrap(),
            (Server::Plain("192.0.2.53".into()), None)
        );
        assert_eq!(
            server("udp://192.0.2.53:5353").unwrap(),
            (Server::Plain("192.0.2.53:5353".into()), None)
        );
        assert_eq!(server("system").unwrap(), (Server::System, None));
        let (doh, note) = server("https://dns.example.test/dns-query#Proxy").unwrap();
        assert_eq!(
            doh,
            Server::Encrypted("https://dns.example.test/dns-query".into())
        );
        assert!(note.unwrap().contains("`#` options"));
        assert!(server("dhcp://en0").is_err());
        assert!(server("dns.example.test").is_err());
    }

    #[test]
    fn server_diagnostics_never_echo_endpoints_or_options() {
        let converted = super::super::convert_config(
            r#"dns:
  default-nameserver: ["https://dns.example.test/mock-secret"]
  nameserver:
    - "https://dns.example.test/mock-secret?key=mock-secret#mock-secret"
    - "unknown://mock-user:mock-pass@dns.example.test/mock-secret"
  nameserver-policy:
    example.test: ["udp://mock-secret", "192.0.2.1"]
"#,
        )
        .unwrap();
        assert_eq!(converted.notes.len(), 4);
        for note in converted.notes {
            assert!(!note.message.contains("mock-"));
            assert!(!note.message.contains("dns.example.test"));
        }
        assert!(converted.text.contains(
            "encrypted-dns-server = https://dns.example.test/mock-secret?key=mock-secret\n"
        ));
        assert!(converted.text.contains("example.test = server:192.0.2.1"));
    }

    #[test]
    fn default_nameservers_only_resolve_encrypted_servers() {
        let general = |yaml: &str| {
            let text = super::super::convert_config(yaml).unwrap().text;
            text.lines()
                .filter(|line| line.contains("dns-server"))
                .map(str::to_string)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            general("dns:\n  default-nameserver: [192.0.2.1]\n  nameserver: [192.0.2.2, system]\n"),
            ["dns-server = 192.0.2.2, system"]
        );
        assert_eq!(
            general(
                "dns:\n  default-nameserver: [192.0.2.1, \"tls://192.0.2.9\"]\n  nameserver: [\"quic://dns.example.test\"]\n"
            ),
            [
                "dns-server = 192.0.2.1",
                "encrypted-dns-server = quic://dns.example.test"
            ]
        );
        assert_eq!(
            general("dns:\n  default-nameserver: [192.0.2.1]\n"),
            ["dns-server = 192.0.2.1"]
        );
        assert!(general("dns:\n  enable: false\n  nameserver: [192.0.2.2]\n").is_empty());
    }

    #[test]
    fn hosts_keep_exact_names_before_wildcards() {
        let converted = super::super::convert_config(
            "hosts:\n  '*.example.test': 192.0.2.1\n  '+.a.example.test': [192.0.2.2, 192.0.2.3]\n  b.example.test: alias.example.test\n",
        )
        .unwrap();
        assert!(converted.text.ends_with(
            "[Host]\na.example.test = 192.0.2.2, 192.0.2.3\nb.example.test = alias.example.test\n*.a.example.test = 192.0.2.2, 192.0.2.3\n*.example.test = 192.0.2.1\n"
        ), "{}", converted.text);
    }

    #[test]
    fn expands_domain_forms() {
        assert_eq!(
            domain_patterns("+.example.test"),
            ["example.test", "*.example.test"]
        );
        assert_eq!(domain_patterns(".example.test"), ["*.example.test"]);
        assert_eq!(domain_patterns("*.example.test"), ["*.example.test"]);
        assert_eq!(domain_patterns("example.test"), ["example.test"]);
    }
}
