//! Compile a profile into a runnable proxy engine and serve listeners.

use crate::runtime::ProxyAuth;
use crate::runtime::control::{self, ControlPlane};
use crate::runtime::inbound;
use crate::runtime::listen::ListenPlan;
use crate::runtime::stats::ConnectionLog;
use anyhow::{Context, Result};
use arc_swap::ArcSwap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tracing::{error, info};

pub(super) const MAX_CONCURRENT_CONNECTIONS: usize = 4096;

#[derive(Debug, Clone)]
pub struct RunOptions {
    pub profile: PathBuf,
    pub listen: String,
    pub mixed_port: Option<u16>,
    pub http_port: Option<u16>,
    pub socks_port: Option<u16>,
    pub api_port: Option<u16>,
    /// Shared HTTP Basic / SOCKS5 username-password credentials.
    pub proxy_auth: Option<ProxyAuth>,
    /// Initial select overrides: `GroupName=MemberName`
    pub selects: Vec<(String, String)>,
}

pub async fn run(opts: RunOptions) -> Result<()> {
    // Initial load (also sets up tracing)
    let snap = control::load_snapshot(&opts.profile, opts.selects.clone()).await?;

    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(snap.general.loglevel.env_filter()));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();
    info!(loglevel = ?snap.general.loglevel, "general settings loaded");
    snap.general.log_deferred();
    info!(
        groups = snap.engine.table().groups.len(),
        leaves = snap.engine.table().leaves.len(),
        rules = snap.router.rule_count(),
        geoip = snap.geoip.loaded(),
        dns_servers = snap.dns.config().servers.len(),
        "runtime snapshot ready"
    );

    // Listen plan from profile
    let profile_for_listen = crate::profile::parse_file(
        &opts.profile,
        &crate::profile::ParseOptions {
            expand_includes: true,
            ..Default::default()
        },
    )?;
    let plan = ListenPlan::from_profile_and_cli(
        &profile_for_listen,
        &opts.listen,
        opts.mixed_port,
        opts.http_port,
        opts.socks_port,
        opts.api_port,
    );

    let conn_log = ConnectionLog::new(200);
    let state = Arc::new(ArcSwap::from(snap));
    let plane = Arc::new(ControlPlane {
        state: Arc::clone(&state),
        conn_log: Arc::clone(&conn_log),
        profile_path: opts.profile.clone(),
        initial_selects: opts.selects.clone(),
    });

    // Control API
    if let Some(api) = plan.api_port {
        let addr: std::net::SocketAddr = format!("{}:{}", plan.api_host, api)
            .parse()
            .context("api listen addr")?;
        let plane_api = Arc::clone(&plane);
        let password = plan.api_password.clone();
        let dashboard = plan.api_web_dashboard;
        tokio::spawn(async move {
            if let Err(e) = control::serve_control_api(plane_api, addr, password, dashboard).await {
                error!(error = %e, "control API exited");
            }
        });
    }

    // SIGHUP → reload (Unix)
    {
        let plane_hup = Arc::clone(&plane);
        tokio::spawn(async move {
            #[cfg(unix)]
            {
                use tokio::signal::unix::{SignalKind, signal};
                let mut hup = match signal(SignalKind::hangup()) {
                    Ok(s) => s,
                    Err(e) => {
                        warn_signal(e);
                        return;
                    }
                };
                loop {
                    hup.recv().await;
                    info!("SIGHUP received — reloading profile");
                    if let Err(e) = plane_hup.reload().await {
                        error!(error = %e, "reload failed");
                    }
                }
            }
            #[cfg(not(unix))]
            {
                let _ = plane_hup;
                // Windows: no SIGHUP; use POST /reload
                std::future::pending::<()>().await;
            }
        });
    }

    // Optional file watcher
    {
        let plane_w = Arc::clone(&plane);
        let path = opts.profile.clone();
        tokio::spawn(async move {
            if let Err(e) = watch_profile(path, plane_w).await {
                tracing::debug!(error = %e, "profile watcher stopped");
            }
        });
    }

    let addrs = plan.data_addrs();
    if addrs.is_empty() {
        anyhow::bail!("no listen ports configured");
    }

    let mut listeners = Vec::new();
    for (addr, kind) in addrs {
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("bind {addr} ({kind})"))?;
        info!(
            %addr,
            kind,
            profile = %opts.profile.display(),
            "spike proxy listening"
        );
        listeners.push((listener, kind));
    }

    let mut set = tokio::task::JoinSet::new();
    let conn_sem = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
    let proxy_auth = opts.proxy_auth.clone();
    for (listener, kind) in listeners {
        let state = Arc::clone(&state);
        let conn_log = Arc::clone(&conn_log);
        let sem = Arc::clone(&conn_sem);
        let proxy_auth = proxy_auth.clone();
        set.spawn(async move {
            let mut err_count = 0u32;
            loop {
                let (socket, peer) = match listener.accept().await {
                    Ok(v) => {
                        err_count = 0;
                        v
                    }
                    Err(e) => {
                        err_count += 1;
                        error!(error = %e, "accept failed");
                        if err_count >= 10 {
                            tokio::time::sleep(Duration::from_millis(500)).await;
                        }
                        continue;
                    }
                };
                let Ok(permit) = sem.clone().try_acquire_owned() else {
                    tracing::warn!(%peer, "connection limit reached, dropping");
                    continue;
                };
                let state = Arc::clone(&state);
                let conn_log = Arc::clone(&conn_log);
                let kind = kind.to_string();
                let proxy_auth = proxy_auth.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let snap = state.load_full();
                    let allowed = if kind.starts_with("wifi-") {
                        snap.general.allow_wifi_client(peer)
                    } else {
                        snap.general.allow_client(peer)
                    };
                    if !allowed {
                        tracing::warn!(%peer, listener = %kind, "reject non-LAN client");
                        return;
                    }
                    if let Err(e) = inbound::handle_connection(
                        socket,
                        peer,
                        Arc::clone(&snap.router),
                        Arc::clone(&snap.engine),
                        conn_log,
                        Arc::clone(&snap.general),
                        Arc::clone(&snap.dns),
                        Arc::clone(&snap.geoip),
                        &kind,
                        proxy_auth,
                    )
                    .await
                    {
                        error!(%peer, error = %e, "connection error");
                    }
                });
            }
        });
    }

    let signal = shutdown_signal().await?;
    info!(signal, "shutdown signal received; stopping listeners");
    set.abort_all();
    while set.join_next().await.is_some() {}
    Ok(())
}

#[cfg(unix)]
async fn shutdown_signal() -> Result<&'static str> {
    use tokio::signal::unix::{SignalKind, signal};

    let mut terminate = signal(SignalKind::terminate()).context("register SIGTERM handler")?;
    tokio::select! {
        result = tokio::signal::ctrl_c() => {
            result.context("listen for SIGINT")?;
            Ok("SIGINT")
        }
        received = terminate.recv() => {
            received.context("SIGTERM signal stream closed")?;
            Ok("SIGTERM")
        }
    }
}

#[cfg(not(unix))]
async fn shutdown_signal() -> Result<&'static str> {
    tokio::signal::ctrl_c()
        .await
        .context("listen for shutdown signal")?;
    Ok("SIGINT")
}

fn warn_signal(e: std::io::Error) {
    tracing::debug!(error = %e, "SIGHUP not available");
}

async fn watch_profile(path: PathBuf, plane: Arc<ControlPlane>) -> Result<()> {
    use notify::{EventKind, RecommendedWatcher, RecursiveMode, Watcher};
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let mut watcher = RecommendedWatcher::new(
        move |res: notify::Result<notify::Event>| {
            if let Ok(ev) = res {
                let _ = tx.send(ev);
            }
        },
        notify::Config::default(),
    )?;
    let watch_path = path.parent().unwrap_or(path.as_path());
    watcher.watch(watch_path, RecursiveMode::NonRecursive)?;
    info!(path = %path.display(), "watching profile for changes");

    let mut last = std::time::Instant::now() - Duration::from_secs(10);
    while let Some(ev) = rx.recv().await {
        if !matches!(
            ev.kind,
            EventKind::Modify(_) | EventKind::Create(_) | EventKind::Remove(_)
        ) {
            continue;
        }
        let relevant = ev.paths.iter().any(|p| {
            p == &path
                || p.extension()
                    .map(|e| e == "conf" || e == "list" || e == "txt")
                    .unwrap_or(false)
        });
        if !relevant {
            continue;
        }
        // debounce
        if last.elapsed() < Duration::from_millis(500) {
            continue;
        }
        last = std::time::Instant::now();
        // small delay so write finishes
        tokio::time::sleep(Duration::from_millis(200)).await;
        info!("profile change detected — reloading");
        if let Err(e) = plane.reload().await {
            error!(error = %e, "auto-reload failed");
        }
    }
    Ok(())
}
