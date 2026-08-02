//! Shared runtime state + control API (reload, select, rule match).

use crate::profile::ParseOptions;
use crate::runtime::dns::{DnsConfig, DnsResolver, HijackServers};
use crate::runtime::gateway::{GatewayRuntimeConfig, GatewayRuntimePolicy};
use crate::runtime::general::GeneralSettings;
use crate::runtime::geoip::{self, GeoDb};
use crate::runtime::group::PolicyEngine;
use crate::runtime::linux_route::LinuxRouteManager;
use crate::runtime::linux_tproxy::LinuxTproxyManager;
use crate::runtime::policy::{PolicyPathReport, PolicyTable};
use crate::runtime::provider_refresh::{
    ProviderRefreshPlan, ProviderRefreshState, RULESET_REFRESH_INTERVAL, retry_backoff,
    scheduled_delay,
};
use crate::runtime::router::Router;
use crate::runtime::state::SelectionStore;
use crate::runtime::stats::ConnectionLog;
use anyhow::{Context, Result, bail};
use arc_swap::ArcSwap;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tracing::{error, info, warn};

/// Immutable snapshot swapped on reload.
pub struct RuntimeSnapshot {
    pub revision: u64,
    pub profile: Arc<crate::profile::Profile>,
    pub general: Arc<GeneralSettings>,
    pub router: Arc<Router>,
    pub engine: Arc<PolicyEngine>,
    pub dns: Arc<DnsResolver>,
    pub geoip: Arc<GeoDb>,
    pub(crate) gateway: Option<Arc<GatewayRuntimePolicy>>,
    pub profile_path: PathBuf,
    pub loaded_at_unix: u64,
    /// hijack-dns listeners; aborted on reload when this snapshot is replaced.
    pub hijack: HijackServers,
    pub(crate) selection_warnings: Vec<SelectionWarning>,
    pub(crate) provider_refresh: ProviderRefreshPlan,
}

#[derive(Debug)]
pub(crate) struct SelectionWarning {
    source: &'static str,
    group: Option<String>,
    member: Option<String>,
    detail: String,
}

pub(crate) struct TransparentControl {
    routes: Option<Arc<StdMutex<LinuxRouteManager>>>,
    tproxy: Option<Arc<StdMutex<LinuxTproxyManager>>>,
    gateway_config: Option<GatewayRuntimeConfig>,
}

impl TransparentControl {
    pub(crate) fn new(
        routes: Option<Arc<StdMutex<LinuxRouteManager>>>,
        tproxy: Option<Arc<StdMutex<LinuxTproxyManager>>>,
        gateway_config: Option<GatewayRuntimeConfig>,
    ) -> Self {
        Self {
            routes,
            tproxy,
            gateway_config,
        }
    }
}

/// Handle shared by accept loops and control API.
pub struct ControlPlane {
    pub state: Arc<ArcSwap<RuntimeSnapshot>>,
    pub conn_log: Arc<ConnectionLog>,
    pub profile_path: PathBuf,
    directories: crate::runtime::RuntimeDirectories,
    selection_store: Arc<SelectionStore>,
    provider_refresh_state: ProviderRefreshState,
    provider_refresh_notify: tokio::sync::Notify,
    reload_lock: tokio::sync::Mutex<()>,
    transparent: TransparentControl,
}

impl ControlPlane {
    pub(crate) fn new(
        state: Arc<ArcSwap<RuntimeSnapshot>>,
        conn_log: Arc<ConnectionLog>,
        profile_path: PathBuf,
        directories: crate::runtime::RuntimeDirectories,
        selection_store: Arc<SelectionStore>,
        transparent: TransparentControl,
    ) -> Self {
        let provider_refresh = state.load().provider_refresh;
        Self {
            state,
            conn_log,
            profile_path,
            directories,
            selection_store,
            provider_refresh_state: ProviderRefreshState::new(provider_refresh),
            provider_refresh_notify: tokio::sync::Notify::new(),
            reload_lock: tokio::sync::Mutex::new(()),
            transparent,
        }
    }

    pub fn current(&self) -> arc_swap::Guard<Arc<RuntimeSnapshot>> {
        self.state.load()
    }

    pub async fn reload(&self) -> Result<crate::runtime::ControlReload> {
        let reload = self.reload_snapshot(false, false).await?;
        self.provider_refresh_notify.notify_one();
        Ok(reload)
    }

    async fn refresh_providers(
        &self,
        force_refresh: bool,
    ) -> Result<crate::runtime::ControlReload> {
        self.reload_snapshot(true, force_refresh).await
    }

    async fn reload_snapshot(
        &self,
        scheduled_provider_refresh: bool,
        force_provider_refresh: bool,
    ) -> Result<crate::runtime::ControlReload> {
        let _reload_guard = self.reload_lock.lock().await;
        let revision = self
            .current()
            .revision
            .checked_add(1)
            .context("runtime revision exhausted")?;
        let snap = load_snapshot_at_revision(
            &self.profile_path,
            Vec::new(),
            revision,
            &self.selection_store,
            &self.directories,
            SnapshotLoadOptions {
                gateway_config: self.transparent.gateway_config.as_ref(),
                allow_stale_on_error: !scheduled_provider_refresh,
                force_provider_refresh,
            },
        )
        .await?;
        let reload = crate::runtime::ControlReload {
            schema_version: crate::runtime::CONTROL_RELOAD_SCHEMA_VERSION,
            ok: true,
            message: format!(
                "reloaded {} groups={} leaves={} rules={}",
                snap.profile_path.display(),
                snap.engine.table().groups.len(),
                snap.engine.table().leaves.len(),
                snap.router.rule_count(),
            ),
            revision: snap.revision,
            profile: snap.profile_path.display().to_string(),
            loaded_at_unix: snap.loaded_at_unix,
            groups: snap.engine.table().groups.len(),
            leaves: snap.engine.table().leaves.len(),
            rules: snap.router.rule_count(),
        };
        if let Some(routes) = &self.transparent.routes {
            let gateway = snap
                .gateway
                .as_ref()
                .context("Linux route reload lost its gateway policy")?;
            routes
                .lock()
                .map_err(|_| anyhow::anyhow!("Linux route manager lock is poisoned"))?
                .reconcile(&snap.profile, gateway.plan())
                .context("apply reloaded Linux route plan")?;
        }
        if let Some(tproxy) = &self.transparent.tproxy {
            let gateway = snap
                .gateway
                .as_ref()
                .context("Linux TPROXY reload lost its gateway policy")?;
            tproxy
                .lock()
                .map_err(|_| anyhow::anyhow!("Linux TPROXY manager lock is poisoned"))?
                .reconcile(&snap.profile, gateway.plan())
                .context("apply reloaded Linux TPROXY plan")?;
        }
        // Abort previous hijack listeners so :53 can re-bind.
        let prev = self.state.swap(snap);
        prev.hijack.abort();
        log_selection_warnings(&self.current());
        if scheduled_provider_refresh {
            info!(
                revision = reload.revision,
                groups = reload.groups,
                leaves = reload.leaves,
                rules = reload.rules,
                "provider refresh activated"
            );
        } else {
            info!(
                revision = reload.revision,
                profile = %reload.profile,
                groups = reload.groups,
                leaves = reload.leaves,
                rules = reload.rules,
                "runtime reloaded"
            );
        }
        Ok(reload)
    }

    pub(crate) fn provider_refresh_status(&self) -> crate::runtime::ControlProviderRefresh {
        self.provider_refresh_state.snapshot()
    }

    pub async fn select_group(
        &self,
        group: &str,
        member: &str,
    ) -> Result<crate::runtime::ControlGroupSelection> {
        let _reload_guard = self.reload_lock.lock().await;
        let snap = self.state.load_full();
        let (group, member) = snap.engine.canonical_selection(group, member)?;
        self.selection_store
            .set(group.clone(), member.clone())
            .await
            .context("persist group selection")?;
        snap.engine.select_member(&group, &member).await?;
        Ok(crate::runtime::ControlGroupSelection {
            schema_version: crate::runtime::CONTROL_GROUP_SCHEMA_VERSION,
            ok: true,
            revision: snap.revision,
            group,
            member,
        })
    }

    pub async fn list_groups(&self) -> crate::runtime::ControlGroups {
        let snap = self.state.load_full();
        let mut out = Vec::new();
        let mut groups: Vec<_> = snap.engine.table().groups.iter().collect();
        groups.sort_by_key(|(name, _)| *name);
        for (name, g) in groups {
            let selected = snap.engine.current_selection(name).await;
            out.push(crate::runtime::ControlGroup {
                name: name.clone(),
                kind: g.kind.as_str().into(),
                members: g.members.clone(),
                selected,
            });
        }
        crate::runtime::ControlGroups {
            schema_version: crate::runtime::CONTROL_GROUP_SCHEMA_VERSION,
            ok: true,
            revision: snap.revision,
            groups: out,
        }
    }

    pub async fn test_group(
        &self,
        group: &str,
        member: Option<&str>,
    ) -> Result<crate::runtime::ControlGroupTest> {
        let snap = self.state.load_full();
        let definition = snap
            .engine
            .table()
            .find_group(group)
            .with_context(|| format!("unknown group `{group}`"))?;
        let group = definition.name.clone();
        let results = snap.engine.test_group(&group, member).await?;
        let results: Vec<_> = results
            .into_iter()
            .map(|result| crate::runtime::ControlGroupTestResult {
                member: result.member,
                ok: result.ok,
                latency_ms: result.latency_ms,
                error: result.error,
            })
            .collect();
        Ok(crate::runtime::ControlGroupTest {
            schema_version: crate::runtime::CONTROL_GROUP_SCHEMA_VERSION,
            ok: results.iter().all(|result| result.ok),
            revision: snap.revision,
            group,
            results,
        })
    }

    pub async fn query_dns(
        &self,
        name: &str,
        qtype: u16,
        client_mode: bool,
    ) -> Result<crate::runtime::ControlDnsQuery> {
        let snap = self.state.load_full();
        let diagnostic = snap.dns.query_diagnostic(name, qtype, client_mode).await?;
        let addresses = diagnostic
            .addresses
            .into_iter()
            .map(|address| address.to_string())
            .collect::<Vec<_>>();
        Ok(crate::runtime::ControlDnsQuery {
            schema_version: crate::runtime::CONTROL_DNS_SCHEMA_VERSION,
            ok: !addresses.is_empty(),
            revision: snap.revision,
            name: diagnostic.name,
            qtype: if qtype == 1 { "A" } else { "AAAA" }.into(),
            mode: if client_mode { "client" } else { "real" }.into(),
            source: diagnostic.source,
            cached: diagnostic.cached,
            addresses,
            steps: diagnostic.steps,
        })
    }

    pub async fn flush_dns(&self) -> crate::runtime::ControlDnsFlush {
        let snap = self.state.load_full();
        let result = snap.dns.flush().await;
        crate::runtime::ControlDnsFlush {
            schema_version: crate::runtime::CONTROL_DNS_SCHEMA_VERSION,
            ok: true,
            revision: snap.revision,
            cache_entries_removed: result.cache_entries_removed,
            fake_ip_entries_removed: result.fake_ip_entries_removed,
        }
    }
}

pub(crate) async fn run_provider_refresh_scheduler(plane: Arc<ControlPlane>) {
    let mut retry_delay = None;
    loop {
        let plan = plane.current().provider_refresh;
        if !plan.enabled() {
            plane.provider_refresh_state.disable(plan);
            plane.provider_refresh_notify.notified().await;
            retry_delay = None;
            continue;
        }

        let retrying = retry_delay.is_some();
        let (delay, backoff) = match retry_delay.take() {
            Some(delay) => (delay, Some(delay)),
            None => match scheduled_delay(plan) {
                Some(delay) => (delay, None),
                None => {
                    plane.provider_refresh_state.disable(plan);
                    plane.provider_refresh_notify.notified().await;
                    continue;
                }
            },
        };
        plane.provider_refresh_state.schedule(plan, delay, backoff);
        tokio::select! {
            _ = tokio::time::sleep(delay) => {}
            _ = plane.provider_refresh_notify.notified() => {
                retry_delay = None;
                continue;
            }
        }

        plane.provider_refresh_state.begin_attempt();
        match plane.refresh_providers(retrying).await {
            Ok(reload) => {
                plane.provider_refresh_state.record_success();
                retry_delay = None;
                info!(
                    revision = reload.revision,
                    attempts_total = plane.provider_refresh_status().attempts_total,
                    successes_total = plane.provider_refresh_status().successes_total,
                    "provider refresh completed"
                );
            }
            Err(error) => {
                let consecutive_failures = plane.provider_refresh_state.record_failure();
                let interval = plan.interval.unwrap_or(RULESET_REFRESH_INTERVAL);
                let backoff = retry_backoff(interval, consecutive_failures);
                retry_delay = Some(backoff);
                error!(
                    error = %error,
                    consecutive_failures,
                    backoff_seconds = backoff.as_secs(),
                    "provider refresh failed; keeping active snapshot"
                );
            }
        }
    }
}

pub async fn load_snapshot(
    profile_path: &Path,
    selects: Vec<(String, String)>,
    selection_store: &SelectionStore,
    directories: &crate::runtime::RuntimeDirectories,
    gateway_config: Option<&GatewayRuntimeConfig>,
) -> Result<Arc<RuntimeSnapshot>> {
    load_snapshot_at_revision(
        profile_path,
        selects,
        1,
        selection_store,
        directories,
        SnapshotLoadOptions {
            gateway_config,
            allow_stale_on_error: true,
            force_provider_refresh: false,
        },
    )
    .await
}

#[derive(Clone, Copy)]
struct SnapshotLoadOptions<'a> {
    gateway_config: Option<&'a GatewayRuntimeConfig>,
    allow_stale_on_error: bool,
    force_provider_refresh: bool,
}

async fn load_snapshot_at_revision(
    profile_path: &Path,
    selects: Vec<(String, String)>,
    revision: u64,
    selection_store: &SelectionStore,
    directories: &crate::runtime::RuntimeDirectories,
    options: SnapshotLoadOptions<'_>,
) -> Result<Arc<RuntimeSnapshot>> {
    let profile = crate::runtime::remote_include::load_profile_with_cache(
        profile_path,
        &ParseOptions {
            expand_includes: true,
            ..Default::default()
        },
        &directories.cache_dir,
    )
    .await
    .with_context(|| format!("load {}", profile_path.display()))?;

    let gateway = options
        .gateway_config
        .map(|config| GatewayRuntimePolicy::activate(&profile, config).map(Arc::new))
        .transpose()
        .context("activate Linux gateway policy")?;

    let general = GeneralSettings::from_profile(&profile);
    let base_dir = profile_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();

    let mut table = PolicyTable::from_profile(&profile)?;
    let load_opts = crate::runtime::policy_path::PolicyPathLoadOptions {
        base_dir: base_dir.clone(),
        cache_dir: directories.cache_dir.join("policy-path"),
        allow_stale_on_error: options.allow_stale_on_error,
        force_refresh: options.force_provider_refresh,
        ..Default::default()
    };
    let report = table
        .load_policy_paths(&profile, load_opts)
        .await
        .context("load policy-path")?;
    for e in &report.errors {
        error!(%e, "policy-path error");
    }
    ensure_policy_paths_complete(&table, &report)?;

    let engine = PolicyEngine::with_dial_opts(
        table,
        crate::runtime::outbound::DialOptions {
            ipv6: general.ipv6,
            read_etc_hosts: general.read_etc_hosts,
            ..Default::default()
        },
    );

    let remote_opts = crate::runtime::remote_cache::RemoteCacheOptions {
        cache_dir: directories.cache_dir.clone(),
        allow_stale_on_error: options.allow_stale_on_error,
        force_refresh: options.force_provider_refresh,
        ..Default::default()
    };
    let (router, rulesets_loaded) =
        Router::from_profile_async(&profile, base_dir, remote_opts, RULESET_REFRESH_INTERVAL)
            .await
            .context("load rulesets")?;
    info!(rulesets_loaded, "remote ruleset load finished");
    let provider_refresh =
        ProviderRefreshPlan::from_profile(&profile, engine.table(), &directories.cache_dir);

    let dns_cfg = DnsConfig::from_general(&profile, &general);
    let dns = DnsResolver::new(dns_cfg);
    // hijack-dns UDP/TCP listeners (may require CAP_NET_BIND_SERVICE for :53)
    let hijack = crate::runtime::dns::spawn_hijack_servers(Arc::clone(&dns));

    let geoip = geoip::load_geoip(
        general.geoip_maxmind_url.as_deref(),
        general.disable_geoip_db_auto_update,
        &directories.cache_dir,
    )
    .await;

    // Apply and persist selections only after every fallible snapshot dependency
    // has loaded, so a failed reload cannot mutate the state used by the next one.
    let selection_warnings = apply_group_selections(&engine, selection_store, selects).await;

    let loaded_at_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    Ok(Arc::new(RuntimeSnapshot {
        revision,
        profile: Arc::new(profile),
        general: Arc::new(general),
        router: Arc::new(router),
        engine,
        dns,
        geoip,
        gateway,
        profile_path: profile_path.to_path_buf(),
        loaded_at_unix,
        hijack,
        selection_warnings,
        provider_refresh,
    }))
}

async fn apply_group_selections(
    engine: &Arc<PolicyEngine>,
    selection_store: &SelectionStore,
    startup_selects: Vec<(String, String)>,
) -> Vec<SelectionWarning> {
    let mut warnings = Vec::new();
    if let Some(detail) = selection_store.take_load_warning() {
        warnings.push(SelectionWarning {
            source: "state-file",
            group: None,
            member: None,
            detail,
        });
    }

    let persisted = selection_store.snapshot().await;
    let mut valid = BTreeMap::new();
    for (group, member) in &persisted {
        match engine.select_member(group, member).await {
            Ok((group, member)) => {
                valid.insert(group, member);
            }
            Err(error) => warnings.push(SelectionWarning {
                source: "persisted",
                group: Some(group.clone()),
                member: Some(member.clone()),
                detail: error.to_string(),
            }),
        }
    }

    for (group, member) in startup_selects {
        match engine.select_member(&group, &member).await {
            Ok((group, member)) => {
                valid.insert(group, member);
            }
            Err(error) => warnings.push(SelectionWarning {
                source: "cli",
                group: Some(group),
                member: Some(member),
                detail: error.to_string(),
            }),
        }
    }

    if valid != persisted
        && let Err(error) = selection_store.replace(valid).await
    {
        warnings.push(SelectionWarning {
            source: "state-write",
            group: None,
            member: None,
            detail: error.to_string(),
        });
    }
    warnings
}

pub(crate) fn log_selection_warnings(snapshot: &RuntimeSnapshot) {
    for warning in &snapshot.selection_warnings {
        warn!(
            source = warning.source,
            group = warning.group.as_deref().unwrap_or(""),
            member = warning.member.as_deref().unwrap_or(""),
            error = %warning.detail,
            "group selection state ignored; using profile fallback"
        );
    }
}

fn ensure_policy_paths_complete(table: &PolicyTable, report: &PolicyPathReport) -> Result<()> {
    if !report.errors.is_empty() {
        bail!(
            "policy-path loading failed with {} error(s): {}",
            report.errors.len(),
            report.errors.join("; ")
        );
    }
    let mut empty_groups: Vec<&str> = table
        .groups
        .values()
        .filter(|group| {
            group.policy_path.is_some()
                && group.members.is_empty()
                && group.default_member.is_none()
        })
        .map(|group| group.name.as_str())
        .collect();
    empty_groups.sort_unstable();
    if !empty_groups.is_empty() {
        bail!(
            "policy-path groups have no usable members: {}",
            empty_groups.join(", ")
        );
    }
    Ok(())
}

/// Extended control API.
const MAX_CONTROL_HEADER_BYTES: usize = 32 * 1024;
const MAX_CONTROL_BODY_BYTES: usize = 1024 * 1024;
const CONTROL_READ_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug)]
struct ControlHttpRequest {
    raw_head: String,
    method: String,
    path: String,
    body: String,
}

#[derive(Debug, thiserror::Error)]
enum ControlReadError {
    #[error("control request timed out")]
    Timeout,
    #[error("control request headers are too large")]
    HeadersTooLarge,
    #[error("control request body is too large")]
    BodyTooLarge,
    #[error("bad control request: {0}")]
    BadRequest(&'static str),
    #[error("control request I/O: {0}")]
    Io(#[from] std::io::Error),
}

impl ControlReadError {
    fn response_status(&self) -> Option<(u16, &'static str)> {
        match self {
            Self::Timeout => Some((408, "Request Timeout")),
            Self::HeadersTooLarge => Some((431, "Request Header Fields Too Large")),
            Self::BodyTooLarge => Some((413, "Content Too Large")),
            Self::BadRequest(_) => Some((400, "Bad Request")),
            Self::Io(_) => None,
        }
    }
}

pub async fn serve_control_api(
    plane: Arc<ControlPlane>,
    addr: std::net::SocketAddr,
    password: Option<String>,
    web_dashboard: bool,
    max_connections: usize,
) -> Result<()> {
    use tokio::net::TcpListener;
    use tokio::sync::Semaphore;

    let listener = TcpListener::bind(addr).await?;
    let connection_permits = Arc::new(Semaphore::new(max_connections));
    info!(
        %addr,
        auth = password.is_some(),
        web_dashboard,
        max_connections,
        "spike control API listening"
    );

    loop {
        let (mut sock, _) = listener.accept().await?;
        let permit = match Arc::clone(&connection_permits).try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                let _ = write_control_response(
                    &mut sock,
                    503,
                    "Service Unavailable",
                    "text/plain; charset=utf-8",
                    "control API is busy",
                )
                .await;
                continue;
            }
        };
        let plane = Arc::clone(&plane);
        let password = password.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let request = match read_control_request(&mut sock).await {
                Ok(request) => request,
                Err(error) => {
                    if let Some((status, reason)) = error.response_status() {
                        let _ = write_control_response(
                            &mut sock,
                            status,
                            reason,
                            "text/plain; charset=utf-8",
                            reason,
                        )
                        .await;
                    }
                    return;
                }
            };
            if let Some(ref pw) = password
                && !crate::runtime::stats::api_authorized_pub(&request.raw_head, pw)
            {
                let response = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"spike\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = sock.write_all(response.as_bytes()).await;
                return;
            }

            let (path, query) = split_query(&request.path);

            let (status, content_type, body) = handle_request(
                &plane,
                &request.method,
                path,
                query,
                &request.body,
                web_dashboard,
            )
            .await;

            let _ = write_control_response(
                &mut sock,
                status,
                control_reason_phrase(status),
                content_type,
                &body,
            )
            .await;
        });
    }
}

async fn read_control_request<S>(
    stream: &mut S,
) -> std::result::Result<ControlHttpRequest, ControlReadError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match tokio::time::timeout(CONTROL_READ_TIMEOUT, read_control_request_inner(stream)).await {
        Ok(result) => result,
        Err(_) => Err(ControlReadError::Timeout),
    }
}

async fn read_control_request_inner<S>(
    stream: &mut S,
) -> std::result::Result<ControlHttpRequest, ControlReadError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut buffer = Vec::with_capacity(4096);
    let header_end = loop {
        if let Some(end) = find_control_header_end(&buffer) {
            if end > MAX_CONTROL_HEADER_BYTES {
                return Err(ControlReadError::HeadersTooLarge);
            }
            break end;
        }
        if buffer.len() >= MAX_CONTROL_HEADER_BYTES {
            return Err(ControlReadError::HeadersTooLarge);
        }
        let mut chunk = [0u8; 4096];
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            return Err(ControlReadError::BadRequest("incomplete headers"));
        }
        buffer.extend_from_slice(&chunk[..read]);
    };

    let raw_head = std::str::from_utf8(&buffer[..header_end])
        .map_err(|_| ControlReadError::BadRequest("headers are not UTF-8"))?
        .to_string();
    let mut lines = raw_head.split("\r\n");
    let request_line = lines
        .next()
        .ok_or(ControlReadError::BadRequest("missing request line"))?;
    let (method, path) = parse_control_request_line(request_line)?;

    let mut content_length = None;
    let mut expect_continue = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if line.starts_with([' ', '\t']) {
            return Err(ControlReadError::BadRequest(
                "folded headers are not accepted",
            ));
        }
        let (name, raw_value) = line
            .split_once(':')
            .ok_or(ControlReadError::BadRequest("malformed header"))?;
        if !valid_control_header_name(name) {
            return Err(ControlReadError::BadRequest("invalid header name"));
        }
        let value = raw_value.trim();
        if name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err(ControlReadError::BadRequest(
                    "multiple Content-Length headers",
                ));
            }
            if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(ControlReadError::BadRequest("invalid Content-Length"));
            }
            let length = value
                .parse::<usize>()
                .map_err(|_| ControlReadError::BodyTooLarge)?;
            if length > MAX_CONTROL_BODY_BYTES {
                return Err(ControlReadError::BodyTooLarge);
            }
            content_length = Some(length);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(ControlReadError::BadRequest(
                "Transfer-Encoding is not supported",
            ));
        } else if name.eq_ignore_ascii_case("expect") {
            if !value.eq_ignore_ascii_case("100-continue") {
                return Err(ControlReadError::BadRequest("unsupported Expect header"));
            }
            expect_continue = true;
        }
    }

    let content_length = content_length.unwrap_or(0);
    let available_body = &buffer[header_end..];
    let prefix_len = available_body.len().min(content_length);
    let mut body = Vec::with_capacity(content_length);
    body.extend_from_slice(&available_body[..prefix_len]);
    if body.len() < content_length {
        if expect_continue {
            stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await?;
        }
        let prefix_len = body.len();
        body.resize(content_length, 0);
        stream
            .read_exact(&mut body[prefix_len..])
            .await
            .map_err(|error| {
                if error.kind() == std::io::ErrorKind::UnexpectedEof {
                    ControlReadError::BadRequest("incomplete request body")
                } else {
                    ControlReadError::Io(error)
                }
            })?;
    }
    let body =
        String::from_utf8(body).map_err(|_| ControlReadError::BadRequest("body is not UTF-8"))?;

    Ok(ControlHttpRequest {
        raw_head,
        method,
        path,
        body,
    })
}

fn parse_control_request_line(
    line: &str,
) -> std::result::Result<(String, String), ControlReadError> {
    let mut parts = line.split_whitespace();
    let method = parts
        .next()
        .ok_or(ControlReadError::BadRequest("missing method"))?;
    let path = parts
        .next()
        .ok_or(ControlReadError::BadRequest("missing path"))?;
    let version = parts
        .next()
        .ok_or(ControlReadError::BadRequest("missing HTTP version"))?;
    if parts.next().is_some() {
        return Err(ControlReadError::BadRequest("invalid request line"));
    }
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
        return Err(ControlReadError::BadRequest("unsupported HTTP version"));
    }
    if !path.starts_with('/') || path.contains('#') {
        return Err(ControlReadError::BadRequest("invalid control API path"));
    }
    if method.is_empty()
        || !method.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#' | b'$' | b'%' | b'&' | b'*' | b'+' | b'-' | b'.'
                )
        })
    {
        return Err(ControlReadError::BadRequest("invalid HTTP method"));
    }
    Ok((method.to_string(), path.to_string()))
}

fn valid_control_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn find_control_header_end(buffer: &[u8]) -> Option<usize> {
    buffer
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|index| index + 4)
}

fn control_reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        408 => "Request Timeout",
        413 => "Content Too Large",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Unknown",
    }
}

async fn write_control_response<S>(
    stream: &mut S,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &str,
) -> std::io::Result<()>
where
    S: AsyncWrite + Unpin,
{
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes()).await
}

fn split_query(path_q: &str) -> (&str, &str) {
    match path_q.split_once('?') {
        Some((p, q)) => (p, q),
        None => (path_q, ""),
    }
}

fn query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    for part in query.split('&') {
        if let Some((k, v)) = part.split_once('=')
            && k == key
        {
            return Some(v);
        }
    }
    None
}

async fn handle_request(
    plane: &ControlPlane,
    method: &str,
    path: &str,
    query: &str,
    body: &str,
    web_dashboard: bool,
) -> (u16, &'static str, String) {
    let method = method.to_ascii_uppercase();
    match (method.as_str(), path) {
        ("GET", "/") if web_dashboard => (
            200,
            "text/html; charset=utf-8",
            crate::runtime::stats::DASHBOARD_HTML_EXT.to_string(),
        ),
        ("GET", "/") | ("GET", "/status") => {
            let snap = plane.current();
            let status = crate::runtime::ControlStatus {
                schema_version: crate::runtime::CONTROL_STATUS_SCHEMA_VERSION,
                ok: true,
                revision: Some(snap.revision),
                profile: snap.profile_path.display().to_string(),
                loaded_at_unix: snap.loaded_at_unix,
                groups: snap.engine.table().groups.len(),
                leaves: snap.engine.table().leaves.len(),
                rules: snap.router.rule_count(),
                geoip_loaded: snap.geoip.loaded(),
                dns_servers: snap
                    .dns
                    .config()
                    .servers
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
                gateway: snap.gateway.as_ref().map(|gateway| gateway.plan().clone()),
                provider_refresh: Some(plane.provider_refresh_status()),
            };
            (
                200,
                "application/json",
                serde_json::to_string(&status).unwrap_or_else(|_| "{}".into()),
            )
        }
        ("GET", "/health") => (200, "application/json", r#"{"ok":true}"#.into()),
        ("GET", "/connections") => {
            let (sequence, live, recent) = plane.conn_log.snapshot().await;
            let connections = crate::runtime::ControlConnections {
                schema_version: crate::runtime::CONTROL_CONNECTION_SCHEMA_VERSION,
                ok: true,
                sequence,
                live,
                recent,
            };
            (
                200,
                "application/json",
                serde_json::to_string(&connections).unwrap_or_else(|_| "{}".into()),
            )
        }
        ("DELETE", path) if path.starts_with("/connections/") => {
            let id = path
                .strip_prefix("/connections/")
                .filter(|id| !id.is_empty() && !id.contains('/'))
                .and_then(|id| id.parse::<u64>().ok());
            let Some(id) = id else {
                return (
                    400,
                    "application/json",
                    r#"{"ok":false,"error":"invalid connection id"}"#.into(),
                );
            };
            let status = plane.conn_log.kill(id).await;
            match status {
                crate::runtime::stats::KillConnectionStatus::Requested
                | crate::runtime::stats::KillConnectionStatus::AlreadyRequested => {
                    let already_requested = matches!(
                        status,
                        crate::runtime::stats::KillConnectionStatus::AlreadyRequested
                    );
                    let result = crate::runtime::ControlConnectionKill {
                        schema_version: crate::runtime::CONTROL_CONNECTION_SCHEMA_VERSION,
                        ok: true,
                        id,
                        already_requested,
                    };
                    (
                        200,
                        "application/json",
                        serde_json::to_string(&result).unwrap_or_else(|_| "{}".into()),
                    )
                }
                crate::runtime::stats::KillConnectionStatus::NotFound => (
                    404,
                    "application/json",
                    serde_json::json!({
                        "ok": false,
                        "error": format!("connection {id} is not live")
                    })
                    .to_string(),
                ),
            }
        }
        ("GET", "/groups") => {
            let groups = plane.list_groups().await;
            (
                200,
                "application/json",
                serde_json::to_string(&groups).unwrap_or_else(|_| "{}".into()),
            )
        }
        ("POST", "/dns/query") => {
            let value: serde_json::Value = match serde_json::from_str(body) {
                Ok(value) => value,
                Err(_) => {
                    return (
                        400,
                        "application/json",
                        r#"{"ok":false,"error":"invalid JSON body"}"#.into(),
                    );
                }
            };
            let name = match value.get("name").and_then(|value| value.as_str()) {
                Some(name) => name,
                None => {
                    return (
                        400,
                        "application/json",
                        r#"{"ok":false,"error":"name must be a string"}"#.into(),
                    );
                }
            };
            let qtype_name = match value.get("qtype") {
                Some(value) => match value.as_str() {
                    Some(value) => value,
                    None => {
                        return (
                            400,
                            "application/json",
                            r#"{"ok":false,"error":"qtype must be a string"}"#.into(),
                        );
                    }
                },
                None => "A",
            };
            let qtype = if qtype_name.eq_ignore_ascii_case("A") {
                1
            } else if qtype_name.eq_ignore_ascii_case("AAAA") {
                28
            } else {
                return (
                    400,
                    "application/json",
                    r#"{"ok":false,"error":"qtype must be A or AAAA"}"#.into(),
                );
            };
            let client_mode = match value.get("client") {
                Some(value) => match value.as_bool() {
                    Some(value) => value,
                    None => {
                        return (
                            400,
                            "application/json",
                            r#"{"ok":false,"error":"client must be a boolean"}"#.into(),
                        );
                    }
                },
                None => false,
            };
            match plane.query_dns(name, qtype, client_mode).await {
                Ok(query) => (
                    200,
                    "application/json",
                    serde_json::to_string(&query).unwrap_or_else(|_| "{}".into()),
                ),
                Err(error) => (
                    400,
                    "application/json",
                    serde_json::json!({ "ok": false, "error": format!("{error:#}") }).to_string(),
                ),
            }
        }
        ("POST", "/dns/flush") => {
            let flushed = plane.flush_dns().await;
            (
                200,
                "application/json",
                serde_json::to_string(&flushed).unwrap_or_else(|_| "{}".into()),
            )
        }
        ("POST", "/reload") | ("PUT", "/reload") => match plane.reload().await {
            Ok(reload) => (
                200,
                "application/json",
                serde_json::to_string(&reload).unwrap_or_else(|_| "{}".into()),
            ),
            Err(e) => (
                500,
                "application/json",
                serde_json::json!({ "ok": false, "error": format!("{e:#}") }).to_string(),
            ),
        },
        ("PUT", p) if p.starts_with("/groups/") && p.ends_with("/select") => {
            // /groups/{name}/select
            let name = p
                .trim_start_matches("/groups/")
                .trim_end_matches("/select")
                .trim_matches('/');
            let member = parse_member_body(body)
                .or_else(|| query_param(query, "member").map(|s| s.to_string()));
            let Some(member) = member else {
                return (
                    400,
                    "application/json",
                    r#"{"ok":false,"error":"missing member"}"#.into(),
                );
            };
            match plane.select_group(name, &member).await {
                Ok(selection) => (
                    200,
                    "application/json",
                    serde_json::to_string(&selection).unwrap_or_else(|_| "{}".into()),
                ),
                Err(e) => (
                    400,
                    "application/json",
                    serde_json::json!({ "ok": false, "error": format!("{e:#}") }).to_string(),
                ),
            }
        }
        ("POST", "/groups/test") => {
            let value: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
            let group = value
                .get("group")
                .and_then(|value| value.as_str())
                .unwrap_or("");
            let member = value.get("member").and_then(|value| value.as_str());
            if group.is_empty() {
                return (
                    400,
                    "application/json",
                    r#"{"ok":false,"error":"missing group"}"#.into(),
                );
            }
            match plane.test_group(group, member).await {
                Ok(test) => (
                    200,
                    "application/json",
                    serde_json::to_string(&test).unwrap_or_else(|_| "{}".into()),
                ),
                Err(error) => (
                    400,
                    "application/json",
                    serde_json::json!({ "ok": false, "error": format!("{error:#}") }).to_string(),
                ),
            }
        }
        ("POST", "/select") => {
            // {"group":"PROXY","member":"HK"}
            let v: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
            let group = v.get("group").and_then(|x| x.as_str()).unwrap_or("");
            let member = v.get("member").and_then(|x| x.as_str()).unwrap_or("");
            if group.is_empty() || member.is_empty() {
                return (
                    400,
                    "application/json",
                    r#"{"ok":false,"error":"need group and member"}"#.into(),
                );
            }
            match plane.select_group(group, member).await {
                Ok(selection) => (
                    200,
                    "application/json",
                    serde_json::to_string(&selection).unwrap_or_else(|_| "{}".into()),
                ),
                Err(e) => (
                    400,
                    "application/json",
                    serde_json::json!({ "ok": false, "error": format!("{e:#}") }).to_string(),
                ),
            }
        }
        ("GET", "/rules/match") => {
            let host = query_param(query, "host").unwrap_or("example.com");
            let port: u16 = query_param(query, "port")
                .and_then(|p| p.parse().ok())
                .unwrap_or(443);
            let snap = plane.current();
            let mut meta = crate::runtime::router::RequestMeta {
                host: host.to_string(),
                port,
                protocol: Some("TCP".into()),
                ..Default::default()
            };
            let detail = snap
                .router
                .match_detail_async(&mut meta, Some(&snap.dns), Some(&snap.geoip))
                .await;
            (
                200,
                "application/json",
                serde_json::to_string(&detail).unwrap_or_else(|_| "{}".into()),
            )
        }
        _ => (
            404,
            "application/json",
            r#"{"ok":false,"error":"not found"}"#.into(),
        ),
    }
}

fn parse_member_body(body: &str) -> Option<String> {
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(body)
        && let Some(m) = v.get("member").and_then(|x| x.as_str())
    {
        return Some(m.to_string());
    }
    // plain text
    let t = body.trim();
    if !t.is_empty() && !t.starts_with('{') {
        return Some(t.to_string());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{ParseOptions, parse_str};

    fn table_with_external_group() -> PolicyTable {
        let profile = parse_str(
            "[Proxy Group]\nRemote = select, policy-path=https://example.test/list\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        PolicyTable::from_profile(&profile).unwrap()
    }

    #[tokio::test]
    async fn reads_a_fragmented_control_request_body() {
        let body = r#"{"group":"G","member":"DIRECT"}"#;
        let head = format!(
            "POST /select HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        let (mut client, mut server) = tokio::io::duplex(4096);
        let reader = tokio::spawn(async move { read_control_request(&mut server).await });

        client.write_all(&head.as_bytes()[..17]).await.unwrap();
        tokio::task::yield_now().await;
        client.write_all(&head.as_bytes()[17..]).await.unwrap();
        client.write_all(&body.as_bytes()[..8]).await.unwrap();
        tokio::task::yield_now().await;
        client.write_all(&body.as_bytes()[8..]).await.unwrap();

        let request = reader.await.unwrap().unwrap();
        assert_eq!(request.method, "POST");
        assert_eq!(request.path, "/select");
        assert_eq!(request.body, body);
    }

    #[tokio::test]
    async fn supports_expect_100_continue() {
        const CONTINUE: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";
        let body = b"DIRECT";
        let head = format!(
            "PUT /groups/G/select HTTP/1.1\r\nContent-Length: {}\r\nExpect: 100-continue\r\n\r\n",
            body.len()
        );
        let (mut client, mut server) = tokio::io::duplex(4096);
        let reader = tokio::spawn(async move { read_control_request(&mut server).await });

        client.write_all(head.as_bytes()).await.unwrap();
        let mut interim = vec![0; CONTINUE.len()];
        client.read_exact(&mut interim).await.unwrap();
        assert_eq!(interim, CONTINUE);
        client.write_all(body).await.unwrap();

        let request = reader.await.unwrap().unwrap();
        assert_eq!(request.body, "DIRECT");
    }

    #[tokio::test]
    async fn rejects_ambiguous_or_oversized_control_bodies() {
        for request in [
            "POST /select HTTP/1.1\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n".to_string(),
            "POST /select HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n".to_string(),
            format!(
                "POST /select HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
                MAX_CONTROL_BODY_BYTES + 1
            ),
        ] {
            let (mut client, mut server) = tokio::io::duplex(4096);
            let reader = tokio::spawn(async move { read_control_request(&mut server).await });
            client.write_all(request.as_bytes()).await.unwrap();
            client.shutdown().await.unwrap();
            assert!(reader.await.unwrap().is_err());
        }
    }

    #[test]
    fn incomplete_policy_paths_cannot_activate_a_snapshot() {
        let table = table_with_external_group();
        let empty_report = PolicyPathReport::default();
        let error = ensure_policy_paths_complete(&table, &empty_report).unwrap_err();
        assert!(error.to_string().contains("no usable members"));

        let failed_report = PolicyPathReport {
            errors: vec!["Remote: fetch failed".to_string()],
            ..Default::default()
        };
        let error = ensure_policy_paths_complete(&table, &failed_report).unwrap_err();
        assert!(error.to_string().contains("loading failed"));

        let mut complete = table_with_external_group();
        complete
            .groups
            .get_mut("Remote")
            .unwrap()
            .members
            .push("DIRECT".to_string());
        assert!(ensure_policy_paths_complete(&complete, &PolicyPathReport::default()).is_ok());
    }
}
