//! DNS resolution for the data plane.
//!
//! Order:
//! 1. Literal IP
//! 2. `[Host]` static mappings
//! 3. `/etc/hosts` when `read-etc-hosts=true`
//! 4. Configured `dns-server=` (UDP A/AAAA), then system resolver

use crate::profile::{Entry, Profile};
use anyhow::{bail, Context, Result};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::RwLock;
use tracing::debug;

const DEFAULT_TTL: Duration = Duration::from_secs(300);
const QUERY_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Debug, Clone)]
pub struct DnsConfig {
    /// Upstream servers (empty = system only). `"system"` is ignored here.
    pub servers: Vec<SocketAddr>,
    pub read_etc_hosts: bool,
    pub ipv6: bool,
    /// Static host → IP from `[Host]`.
    pub static_hosts: HashMap<String, Vec<IpAddr>>,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            servers: Vec::new(),
            read_etc_hosts: true,
            ipv6: false,
            static_hosts: HashMap::new(),
        }
    }
}

impl DnsConfig {
    pub fn from_profile(profile: &Profile, read_etc_hosts: bool, ipv6: bool, dns_server: Option<&str>) -> Self {
        let mut servers = Vec::new();
        if let Some(raw) = dns_server {
            for part in raw.split(',') {
                let t = part.trim();
                if t.is_empty() || t.eq_ignore_ascii_case("system") {
                    continue;
                }
                // strip interface suffix: 1.1.1.1%en0
                let host = t.split('%').next().unwrap_or(t);
                if let Ok(ip) = host.parse::<IpAddr>() {
                    servers.push(SocketAddr::new(ip, 53));
                } else if let Ok(sa) = host.parse::<SocketAddr>() {
                    servers.push(sa);
                }
            }
        }
        let static_hosts = parse_host_section(profile);
        Self {
            servers,
            read_etc_hosts,
            ipv6,
            static_hosts,
        }
    }
}

fn parse_host_section(profile: &Profile) -> HashMap<String, Vec<IpAddr>> {
    let mut map = HashMap::new();
    for section in profile.sections.iter().filter(|s| s.name.eq_ignore_ascii_case("Host")) {
        for entry in &section.entries {
            let (name, body) = match entry {
                Entry::Named { name, body, .. } => (name.as_str(), body.as_str()),
                Entry::KeyValue { key, value, .. } => (key.as_str(), value.as_str()),
                _ => continue,
            };
            let host = name.trim().trim_end_matches('.').to_ascii_lowercase();
            // Skip special Surge directives like `server:xxx`
            let body = body.trim();
            if body.to_ascii_lowercase().starts_with("server:") {
                continue;
            }
            let mut ips = Vec::new();
            for part in body.split(|c| c == ',' || c == ' ') {
                let p = part.trim();
                if let Ok(ip) = p.parse::<IpAddr>() {
                    ips.push(ip);
                }
            }
            if !ips.is_empty() {
                map.insert(host, ips);
            }
        }
    }
    map
}

#[derive(Clone)]
struct CacheEntry {
    ips: Vec<IpAddr>,
    expires: Instant,
}

/// Shared DNS resolver with short TTL cache.
pub struct DnsResolver {
    cfg: DnsConfig,
    cache: RwLock<HashMap<String, CacheEntry>>,
}

impl DnsResolver {
    pub fn new(cfg: DnsConfig) -> Arc<Self> {
        Arc::new(Self {
            cfg,
            cache: RwLock::new(HashMap::new()),
        })
    }

    pub fn config(&self) -> &DnsConfig {
        &self.cfg
    }

    /// Resolve host to IP addresses (may be empty on failure).
    pub async fn resolve(&self, host: &str) -> Vec<IpAddr> {
        let host = host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if host.is_empty() {
            return Vec::new();
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            return vec![ip];
        }

        // cache
        {
            let c = self.cache.read().await;
            if let Some(e) = c.get(&host) {
                if e.expires > Instant::now() {
                    return e.ips.clone();
                }
            }
        }

        let mut ips = Vec::new();

        // [Host]
        if let Some(v) = self.cfg.static_hosts.get(&host) {
            ips.extend(v.iter().copied());
        }

        // etc hosts
        if ips.is_empty() && self.cfg.read_etc_hosts {
            ips.extend(lookup_etc_hosts(&host));
        }

        // configured DNS servers
        if ips.is_empty() && !self.cfg.servers.is_empty() {
            for server in &self.cfg.servers {
                match query_udp(*server, &host, self.cfg.ipv6).await {
                    Ok(found) if !found.is_empty() => {
                        ips = found;
                        break;
                    }
                    Ok(_) => {}
                    Err(e) => debug!(%server, error = %e, "dns query failed"),
                }
            }
        }

        // system
        if ips.is_empty() {
            if let Ok(iter) = tokio::net::lookup_host((host.as_str(), 0)).await {
                for sa in iter {
                    let ip = sa.ip();
                    if !self.cfg.ipv6 && ip.is_ipv6() {
                        continue;
                    }
                    ips.push(ip);
                }
            }
        }

        // filter family
        if !self.cfg.ipv6 {
            ips.retain(|ip| ip.is_ipv4());
        }

        if !ips.is_empty() {
            let mut c = self.cache.write().await;
            c.insert(
                host,
                CacheEntry {
                    ips: ips.clone(),
                    expires: Instant::now() + DEFAULT_TTL,
                },
            );
        }
        ips
    }

    /// First usable IP, if any.
    pub async fn resolve_one(&self, host: &str) -> Option<IpAddr> {
        self.resolve(host).await.into_iter().next()
    }
}

fn lookup_etc_hosts(host: &str) -> Vec<IpAddr> {
    let path = if cfg!(windows) {
        Path::new(r"C:\Windows\System32\drivers\etc\hosts")
    } else {
        Path::new("/etc/hosts")
    };
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let host_l = host.to_ascii_lowercase();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(ip_s) = parts.next() else { continue };
        let Ok(ip) = ip_s.parse::<IpAddr>() else { continue };
        for name in parts {
            if name.to_ascii_lowercase() == host_l {
                out.push(ip);
            }
        }
    }
    out
}

/// Minimal DNS A/AAAA query over UDP.
async fn query_udp(server: SocketAddr, name: &str, want_v6: bool) -> Result<Vec<IpAddr>> {
    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    sock.connect(server).await?;

    let mut ips = Vec::new();
    // A
    let q = build_query(name, 1)?;
    sock.send(&q).await?;
    let mut buf = [0u8; 1500];
    let n = tokio::time::timeout(QUERY_TIMEOUT, sock.recv(&mut buf))
        .await
        .context("dns timeout")??;
    ips.extend(parse_answers(&buf[..n], 1)?);

    if want_v6 {
        let q6 = build_query(name, 28)?;
        sock.send(&q6).await?;
        let n = tokio::time::timeout(QUERY_TIMEOUT, sock.recv(&mut buf))
            .await
            .context("dns aaaa timeout")??;
        ips.extend(parse_answers(&buf[..n], 28)?);
    }
    Ok(ips)
}

fn build_query(name: &str, qtype: u16) -> Result<Vec<u8>> {
    let id = rand::random::<u16>();
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    // QNAME
    for label in name.split('.') {
        if label.is_empty() {
            continue;
        }
        if label.len() > 63 {
            bail!("dns label too long");
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // IN
    Ok(out)
}

fn parse_answers(msg: &[u8], want_type: u16) -> Result<Vec<IpAddr>> {
    if msg.len() < 12 {
        bail!("dns short");
    }
    let ancount = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    let mut off = 12;
    // skip question
    off = skip_name(msg, off)?;
    off += 4; // qtype qclass
    let mut ips = Vec::new();
    for _ in 0..ancount {
        off = skip_name(msg, off)?;
        if off + 10 > msg.len() {
            break;
        }
        let rtype = u16::from_be_bytes([msg[off], msg[off + 1]]);
        let rdlen = u16::from_be_bytes([msg[off + 8], msg[off + 9]]) as usize;
        off += 10;
        if off + rdlen > msg.len() {
            break;
        }
        if rtype == want_type {
            if want_type == 1 && rdlen == 4 {
                ips.push(IpAddr::V4(Ipv4Addr::new(
                    msg[off],
                    msg[off + 1],
                    msg[off + 2],
                    msg[off + 3],
                )));
            } else if want_type == 28 && rdlen == 16 {
                let mut a = [0u8; 16];
                a.copy_from_slice(&msg[off..off + 16]);
                ips.push(IpAddr::V6(Ipv6Addr::from(a)));
            }
        }
        off += rdlen;
    }
    Ok(ips)
}

fn skip_name(msg: &[u8], mut off: usize) -> Result<usize> {
    let mut jumps = 0;
    loop {
        if off >= msg.len() {
            bail!("dns name overflow");
        }
        let len = msg[off];
        if len == 0 {
            return Ok(off + 1);
        }
        if len & 0xc0 == 0xc0 {
            // pointer
            return Ok(off + 2);
        }
        off += 1 + len as usize;
        jumps += 1;
        if jumps > 64 {
            bail!("dns name loop");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{parse_str, ParseOptions};

    #[test]
    fn host_section_parsed() {
        let p = parse_str(
            "[Host]\nexample.com = 1.2.3.4\nfoo.bar = 10.0.0.1, 10.0.0.2\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let cfg = DnsConfig::from_profile(&p, true, false, None);
        assert_eq!(
            cfg.static_hosts.get("example.com").unwrap()[0],
            "1.2.3.4".parse::<IpAddr>().unwrap()
        );
        assert_eq!(cfg.static_hosts.get("foo.bar").unwrap().len(), 2);
    }

    #[test]
    fn dns_server_parse() {
        let p = parse_str(
            "[General]\nloglevel = info\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let cfg = DnsConfig::from_profile(&p, true, false, Some("system, 1.1.1.1, 8.8.8.8"));
        assert_eq!(cfg.servers.len(), 2);
    }

    #[test]
    fn build_query_has_header() {
        let q = build_query("example.com", 1).unwrap();
        assert!(q.len() > 12);
        assert_eq!(&q[2..4], &0x0100u16.to_be_bytes());
    }
}
