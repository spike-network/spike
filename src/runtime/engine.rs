//! Compile a profile into a runnable proxy engine and serve listeners.

use crate::profile::{parse_file, ParseOptions};
use crate::runtime::general::GeneralSettings;
use crate::runtime::group::PolicyEngine;
use crate::runtime::inbound;
use crate::runtime::listen::ListenPlan;
use crate::runtime::policy::PolicyTable;
use crate::runtime::router::Router;
use crate::runtime::stats::{self, ConnectionLog};
use anyhow::{Context, Result};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::net::TcpListener;
use tracing::{error, info};

#[derive(Debug, Clone)]
pub struct RunOptions {
    pub profile: PathBuf,
    pub listen: String,
    /// CLI mixed port override; `None` = use conf / default.
    pub mixed_port: Option<u16>,
    pub http_port: Option<u16>,
    pub socks_port: Option<u16>,
    pub api_port: Option<u16>,
    /// Initial select overrides: `GroupName=MemberName`
    pub selects: Vec<(String, String)>,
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

    let general = GeneralSettings::from_profile(&profile);
    // RUST_LOG still wins when set; otherwise map [General] loglevel.
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(general.loglevel.env_filter()));
    // Ignore re-init errors when tests call run more than once.
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();
    info!(loglevel = ?general.loglevel, "general settings loaded");
    general.log_deferred();

    let base_dir = opts
        .profile
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();

    let mut table = PolicyTable::from_profile(&profile)?;
    let load_opts = crate::runtime::policy_path::PolicyPathLoadOptions {
        base_dir: base_dir.clone(),
        ..Default::default()
    };
    let report = table
        .load_policy_paths(&profile, load_opts)
        .await
        .context("load policy-path")?;
    for s in &report.sources {
        info!(%s, "policy-path");
    }
    for e in &report.errors {
        error!(%e, "policy-path error");
    }
    info!(
        groups = report.groups_loaded,
        proxies = report.proxies_added,
        skipped = report.skipped_lines,
        "policy-path load finished"
    );

    let engine = PolicyEngine::with_dial_opts(
        table,
        crate::runtime::outbound::DialOptions {
            ipv6: general.ipv6,
            read_etc_hosts: general.read_etc_hosts,
        },
    );
    for (g, m) in &opts.selects {
        engine
            .select_member(g, m)
            .await
            .with_context(|| format!("select {g}={m}"))?;
        info!(group = %g, member = %m, "initial group selection");
    }

    let remote_opts = crate::runtime::remote_cache::RemoteCacheOptions {
        cache_dir: crate::runtime::remote_cache::default_cache_root(),
        ..Default::default()
    };
    let (router, rulesets_loaded) = Router::from_profile_async(
        &profile,
        base_dir,
        remote_opts,
        std::time::Duration::from_secs(86400),
    )
    .await
    .context("load rulesets")?;
    info!(rulesets_loaded, "remote ruleset load finished");

    let plan = ListenPlan::from_profile_and_cli(
        &profile,
        &opts.listen,
        opts.mixed_port,
        opts.http_port,
        opts.socks_port,
        opts.api_port,
    );

    let conn_log = ConnectionLog::new(200);
    if let Some(api) = plan.api_port {
        let addr = format!("{}:{}", plan.api_host, api)
            .parse()
            .context("api listen addr")?;
        let log = Arc::clone(&conn_log);
        let password = plan.api_password.clone();
        let dashboard = plan.api_web_dashboard;
        tokio::spawn(async move {
            if let Err(e) = stats::serve_api(log, addr, password, dashboard).await {
                error!(error = %e, "api server exited");
            }
        });
    }

    let router = Arc::new(router);
    let general = Arc::new(general);
    let addrs = plan.data_addrs();
    if addrs.is_empty() {
        anyhow::bail!("no listen ports configured");
    }

    // Bind all listeners first
    let mut listeners = Vec::new();
    for (addr, kind) in addrs {
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("bind {addr} ({kind})"))?;
        info!(
            %addr,
            kind,
            profile = %opts.profile.display(),
            groups = engine.table().groups.len(),
            leaves = engine.table().leaves.len(),
            skip_proxy = general.skip_proxy.len(),
            "spike proxy listening"
        );
        listeners.push((listener, kind));
    }

    // Accept loop: join all listeners
    let mut set = tokio::task::JoinSet::new();
    for (listener, kind) in listeners {
        let engine = Arc::clone(&engine);
        let router = Arc::clone(&router);
        let conn_log = Arc::clone(&conn_log);
        let general = Arc::clone(&general);
        set.spawn(async move {
            loop {
                let (socket, peer) = match listener.accept().await {
                    Ok(v) => v,
                    Err(e) => {
                        error!(error = %e, "accept failed");
                        continue;
                    }
                };
                let engine = Arc::clone(&engine);
                let router = Arc::clone(&router);
                let conn_log = Arc::clone(&conn_log);
                let general = Arc::clone(&general);
                let kind = kind.to_string();
                tokio::spawn(async move {
                    if !general.allow_client(peer) {
                        tracing::warn!(%peer, "reject non-LAN client (proxy-restricted-to-lan)");
                        return;
                    }
                    if let Err(e) = inbound::handle_connection(
                        socket,
                        peer,
                        router,
                        engine,
                        conn_log,
                        general,
                        &kind,
                    )
                    .await
                    {
                        error!(%peer, error = %e, "connection error");
                    }
                });
            }
        });
    }
    // run forever
    while set.join_next().await.is_some() {}
    Ok(())
}
