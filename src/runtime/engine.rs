//! Compile a profile into a runnable proxy engine and serve mixed port.

use crate::profile::{parse_file, ParseOptions};
use crate::runtime::group::PolicyEngine;
use crate::runtime::inbound;
use crate::runtime::policy::PolicyTable;
use crate::runtime::router::Router;
use anyhow::{Context, Result};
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

    let engine = PolicyEngine::new(table);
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

    let addr: SocketAddr = format!("{}:{}", opts.listen, opts.mixed_port)
        .parse()
        .context("invalid listen address")?;
    let listener = TcpListener::bind(addr).await?;
    info!(
        %addr,
        profile = %opts.profile.display(),
        groups = engine.table().groups.len(),
        leaves = engine.table().leaves.len(),
        "spike mixed proxy listening"
    );

    let router = Arc::new(router);

    loop {
        let (socket, peer) = listener.accept().await?;
        let engine = Arc::clone(&engine);
        let router = Arc::clone(&router);
        tokio::spawn(async move {
            if let Err(e) = inbound::handle_connection(socket, router, engine).await {
                error!(%peer, error = %e, "connection error");
            }
        });
    }
}
