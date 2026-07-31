//! Compile a profile into a runnable proxy engine and serve mixed port.

use crate::profile::{
    parse_file, parse_group_body, parse_proxy_body, Entry, ParseOptions, Profile,
};
use crate::runtime::inbound;
use crate::runtime::outbound::Outbound;
use crate::runtime::router::Router;
use anyhow::{bail, Context, Result};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::net::TcpListener;
use tracing::{error, info};

#[derive(Debug, Clone)]
pub struct RunOptions {
    pub profile: PathBuf,
    pub listen: String,
    pub mixed_port: u16,
}

pub async fn run(opts: RunOptions) -> Result<()> {
    let profile = parse_file(
        &opts.profile,
        &ParseOptions {
            expand_includes: true,
            ..Default::default()
        },
    )
    .with_context(|| format!("parse {}", opts.profile.display()))?;

    let base_dir = opts
        .profile
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();

    let policies = compile_policies(&profile)?;
    let router = Router::from_profile(&profile, base_dir);

    let addr: SocketAddr = format!("{}:{}", opts.listen, opts.mixed_port)
        .parse()
        .context("invalid listen address")?;
    let listener = TcpListener::bind(addr).await?;
    info!(%addr, profile = %opts.profile.display(), "spike mixed proxy listening");

    let policies = Arc::new(policies);
    let router = Arc::new(router);

    loop {
        let (socket, peer) = listener.accept().await?;
        let policies = Arc::clone(&policies);
        let router = Arc::clone(&router);
        tokio::spawn(async move {
            if let Err(e) = inbound::handle_connection(socket, router, policies).await {
                error!(%peer, error = %e, "connection error");
            }
        });
    }
}

fn compile_policies(profile: &Profile) -> Result<HashMap<String, Outbound>> {
    let mut map: HashMap<String, Outbound> = HashMap::new();
    map.insert("DIRECT".into(), Outbound::Direct);
    map.insert("REJECT".into(), Outbound::Reject);
    map.insert("REJECT-DROP".into(), Outbound::Reject);
    map.insert("REJECT-TINYGIF".into(), Outbound::Reject);

    // Proxies
    for section in profile.sections_named("Proxy") {
        for entry in &section.entries {
            if let Entry::Named { name, body, .. } = entry {
                let ob = outbound_from_proxy_body(body)
                    .with_context(|| format!("proxy `{name}`"))?;
                map.insert(name.clone(), ob);
            }
        }
    }

    // Groups: resolve to a concrete outbound (MVP heuristics)
    // Multiple passes for shallow nesting
    for _ in 0..8 {
        let mut changed = false;
        for section in profile.sections_named("Proxy Group") {
            for entry in &section.entries {
                if let Entry::Named { name, body, .. } = entry {
                    if map.contains_key(name) {
                        continue;
                    }
                    if let Ok(ob) = resolve_group(name, body, &map) {
                        map.insert(name.clone(), ob);
                        changed = true;
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }

    Ok(map)
}

fn outbound_from_proxy_body(body: &str) -> Result<Outbound> {
    let p = parse_proxy_body(body).map_err(|e| anyhow::anyhow!(e))?;
    let t = p.type_name.to_ascii_lowercase();
    match t.as_str() {
        "direct" => Ok(Outbound::Direct),
        "http" | "https" => Ok(Outbound::Http {
            server: p
                .server
                .ok_or_else(|| anyhow::anyhow!("missing server"))?,
            port: p.port.ok_or_else(|| anyhow::anyhow!("missing port"))?,
            username: p
                .params
                .get("username")
                .cloned()
                .or_else(|| p.positional.first().cloned()),
            password: p
                .params
                .get("password")
                .cloned()
                .or_else(|| p.positional.get(1).cloned()),
        }),
        "socks5" | "socks5-tls" => {
            // socks5-tls treated as socks5 for MVP (no TLS wrap yet)
            Ok(Outbound::Socks5 {
                server: p
                    .server
                    .ok_or_else(|| anyhow::anyhow!("missing server"))?,
                port: p.port.ok_or_else(|| anyhow::anyhow!("missing port"))?,
                username: p
                    .params
                    .get("username")
                    .cloned()
                    .or_else(|| p.positional.first().cloned()),
                password: p
                    .params
                    .get("password")
                    .cloned()
                    .or_else(|| p.positional.get(1).cloned()),
            })
        }
        "ss" => {
            let method = p
                .params
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("encrypt-method"))
                .map(|(_, v)| v.as_str())
                .ok_or_else(|| anyhow::anyhow!("ss missing encrypt-method"))?;
            let password = p
                .params
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("password"))
                .map(|(_, v)| v.clone())
                .ok_or_else(|| anyhow::anyhow!("ss missing password"))?;
            Ok(Outbound::Shadowsocks {
                server: p
                    .server
                    .ok_or_else(|| anyhow::anyhow!("missing server"))?,
                port: p.port.ok_or_else(|| anyhow::anyhow!("missing port"))?,
                method: crate::runtime::ss::SsMethod::parse(method)?,
                password,
            })
        }
        "trojan" => {
            let password = p
                .params
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("password"))
                .map(|(_, v)| v.clone())
                .ok_or_else(|| anyhow::anyhow!("trojan missing password"))?;
            let sni = p
                .params
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("sni"))
                .map(|(_, v)| v.clone());
            let skip_cert_verify = p
                .params
                .iter()
                .find(|(k, _)| {
                    k.eq_ignore_ascii_case("skip-cert-verify")
                        || k.eq_ignore_ascii_case("skip-server-cert-verify")
                })
                .map(|(_, v)| {
                    matches!(
                        v.to_ascii_lowercase().as_str(),
                        "true" | "1" | "yes" | "on"
                    )
                })
                .unwrap_or(false);
            Ok(Outbound::Trojan {
                server: p
                    .server
                    .ok_or_else(|| anyhow::anyhow!("missing server"))?,
                port: p.port.ok_or_else(|| anyhow::anyhow!("missing port"))?,
                password,
                sni,
                skip_cert_verify,
            })
        }
        other => bail!("runtime does not support proxy type `{other}` yet"),
    }
}

fn resolve_group(
    name: &str,
    body: &str,
    map: &HashMap<String, Outbound>,
) -> Result<Outbound> {
    let g = parse_group_body(body).map_err(|e| anyhow::anyhow!(e))?;
    // Prefer first resolvable member; for select/url-test/fallback/load-balance
    let mut tried = HashSet::new();
    for m in &g.members {
        if !tried.insert(m.clone()) {
            continue;
        }
        if let Some(ob) = lookup(map, m) {
            return Ok(ob);
        }
    }
    // include-all-proxies: pick first non-builtin proxy
    if g.params
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("include-all-proxies") && is_true(v))
    {
        for (k, v) in map {
            if k.eq_ignore_ascii_case("DIRECT")
                || k.to_ascii_uppercase().starts_with("REJECT")
            {
                continue;
            }
            return Ok(v.clone());
        }
    }
    if let Some(def) = g.params.get("default").or_else(|| {
        g.params
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("default"))
            .map(|(_, v)| v)
    }) {
        if let Some(ob) = lookup(map, def) {
            return Ok(ob);
        }
    }
    bail!("group `{name}` has no resolvable member yet");
}

fn lookup(map: &HashMap<String, Outbound>, name: &str) -> Option<Outbound> {
    map.get(name)
        .cloned()
        .or_else(|| {
            map.iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.clone())
        })
}

fn is_true(v: &str) -> bool {
    matches!(
        v.to_ascii_lowercase().as_str(),
        "true" | "yes" | "on" | "1"
    )
}
