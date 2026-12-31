mod compat_handlers;
mod handlers;
#[cfg(test)]
mod stream_tests;
mod streams;
#[cfg(test)]
mod tests;

use super::*;
use compat_handlers::*;
use handlers::*;
use streams::*;
use tokio_util::sync::CancellationToken;

/// Extended control API.
const MAX_CONTROL_HEADER_BYTES: usize = 32 * 1024;
const CONTROL_READ_TIMEOUT: Duration = Duration::from_secs(10);
#[cfg(any(test, feature = "test-support"))]
pub use super::compatible_prometheus_metrics;
const DEFAULT_GROUP_TEST_TASK_LIMIT: usize = 20;
const MAX_GROUP_TEST_TASK_LIMIT: usize = 100;

#[derive(Clone)]
struct ControlApiState {
    plane: Arc<ControlPlane>,
    password: Option<Arc<str>>,
    dashboard_assets: Option<DashboardAssets>,
    require_local_host: bool,
    scheme: &'static str,
}

/// Takes a bound listener, so a busy or forbidden address fails engine
/// startup instead of leaving a running engine without its control API.
pub async fn serve_control_api(
    plane: Arc<ControlPlane>,
    listener: tokio::net::TcpListener,
    password: Option<String>,
    connection_permits: Arc<Semaphore>,
    tls: Option<Arc<rustls::ServerConfig>>,
    dashboard_assets: Option<DashboardAssets>,
) -> Result<()> {
    let addr = listener.local_addr()?;
    // An empty password authenticates nothing; keep the local-only guard.
    let password = password.filter(|password| !password.is_empty());
    let require_local_host = password.is_none();
    let web_dashboard = dashboard_assets.is_some();
    let state = ControlApiState {
        plane,
        password: password.map(Arc::from),
        dashboard_assets,
        require_local_host,
        scheme: if tls.is_some() { "https" } else { "http" },
    };
    let mut app = control_router(state.clone());
    // Only the private, authenticated loopback listener used by the Mac app.
    // The CLI, web dashboard, Unix sockets and TLS keep their existing framing.
    let dashboard = (cfg!(target_os = "macos")
        && state.plane.embedded_host
        && addr.ip().is_loopback()
        && state.password.is_some()
        && !web_dashboard
        && tls.is_none())
    .then(CancellationToken::new);
    let _close_on_exit = dashboard.clone().map(CancellationToken::drop_guard);
    if dashboard.is_some() {
        app = app.layer(middleware::from_fn(dashboard_poll_response));
    }
    let max_connections = connection_permits.available_permits();
    info!(
        %addr,
        auth = state.password.is_some(),
        tls = tls.is_some(),
        web_dashboard,
        max_connections,
        "spike control API listening"
    );
    loop {
        let (socket, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(error) => {
                accept_failed(&error).await;
                continue;
            }
        };
        if let Some(tls) = tls.as_ref() {
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::clone(tls));
            let app = app.clone();
            let permits = Arc::clone(&connection_permits);
            tokio::spawn(async move {
                let permit = match permits.try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(_) => return,
                };
                match tokio::time::timeout(CONTROL_READ_TIMEOUT, acceptor.accept(socket)).await {
                    Ok(Ok(socket)) => {
                        serve_control_connection_with_permit(
                            socket,
                            &app,
                            permit,
                            Some(security_ban::ControlPeer(peer.ip().to_canonical())),
                            None,
                        )
                        .await
                    }
                    Ok(Err(error)) => tracing::debug!(%error, "control API TLS handshake failed"),
                    Err(_) => tracing::debug!("control API TLS handshake timed out"),
                }
            });
        } else {
            serve_control_connection(
                socket,
                &app,
                &connection_permits,
                Some(security_ban::ControlPeer(peer.ip().to_canonical())),
                dashboard
                    .as_ref()
                    .filter(|_| peer.ip().is_loopback())
                    .cloned(),
            )
            .await
        }
    }
}

#[cfg(unix)]
pub async fn serve_control_api_unix(
    plane: Arc<ControlPlane>,
    listener: crate::runtime::control::socket::ControlUnixListener,
    path: std::path::PathBuf,
    mode: u32,
    password: Option<String>,
    connection_permits: Arc<Semaphore>,
    dashboard_assets: Option<DashboardAssets>,
) -> Result<()> {
    let web_dashboard = dashboard_assets.is_some();
    let state = ControlApiState {
        plane,
        password: password
            .filter(|password| !password.is_empty())
            .map(Arc::from),
        dashboard_assets,
        require_local_host: false,
        scheme: "http",
    };
    let app = control_router(state.clone());
    let max_connections = connection_permits.available_permits();
    info!(
        path = %path.display(),
        mode = %format_args!("{mode:04o}"),
        auth = state.password.is_some(),
        web_dashboard,
        max_connections,
        "spike control API listening on Unix socket"
    );
    loop {
        let (socket, _) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(error) => {
                accept_failed(&error).await;
                continue;
            }
        };
        serve_control_connection(socket, &app, &connection_permits, None, None).await;
    }
}

/// Accept errors such as descriptor exhaustion are transient; ending the loop
/// would silently remove the control API from a running engine.
async fn accept_failed(error: &std::io::Error) {
    tracing::warn!(%error, "control API accept failed");
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
}

async fn serve_control_connection<Socket>(
    mut socket: Socket,
    app: &AxumRouter,
    connection_permits: &Arc<Semaphore>,
    peer: Option<security_ban::ControlPeer>,
    dashboard: Option<CancellationToken>,
) where
    Socket: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let permit = match Arc::clone(connection_permits).try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => {
            let _ = socket
                .write_all(
                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 19\r\nConnection: close\r\n\r\ncontrol API is busy",
                )
                .await;
            return;
        }
    };
    serve_control_connection_with_permit(socket, app, permit, peer, dashboard).await;
}

async fn serve_control_connection_with_permit<Socket>(
    socket: Socket,
    app: &AxumRouter,
    permit: tokio::sync::OwnedSemaphorePermit,
    peer: Option<security_ban::ControlPeer>,
    dashboard: Option<CancellationToken>,
) where
    Socket: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let service =
        app.clone()
            .map_request(move |mut request: hyper::Request<hyper::body::Incoming>| {
                if let Some(peer) = peer {
                    request.extensions_mut().insert(peer);
                }
                request.map(Body::new)
            });
    tokio::spawn(async move {
        let _permit = permit;
        let io = hyper_util::rt::TokioIo::new(socket);
        let service = hyper_util::service::TowerToHyperService::new(service);
        let mut builder = hyper::server::conn::http1::Builder::new();
        builder
            .half_close(true)
            .keep_alive(dashboard.is_some())
            .max_buf_size(MAX_CONTROL_HEADER_BYTES)
            .timer(hyper_util::rt::TokioTimer::new())
            .header_read_timeout(CONTROL_READ_TIMEOUT);
        let connection = builder.serve_connection(io, service);
        tokio::pin!(connection);
        let result = if let Some(shutdown) = dashboard {
            tokio::select! {
                result = &mut connection => result,
                () = shutdown.cancelled() => {
                    connection.as_mut().graceful_shutdown();
                    connection.await
                }
            }
        } else {
            connection.await
        };
        if let Err(error) = result {
            tracing::debug!(%error, "control API connection closed");
        }
    });
}

// This is outside the normal router so every request still passes through
// control_guard. Only successful native polling reads may keep their socket.
async fn dashboard_poll_response(
    axum::extract::OriginalUri(uri): axum::extract::OriginalUri,
    request: Request,
    next: Next,
) -> Response {
    let headers = request.headers();
    let poll = request.version() == hyper::Version::HTTP_11
        && request.method() == Method::GET
        && headers.contains_key("x-key")
        && !headers.contains_key(axum::http::header::ORIGIN)
        && headers
            .get_all(CONNECTION)
            .iter()
            .all(|value| value.as_bytes().eq_ignore_ascii_case(b"keep-alive"))
        && matches!(
            uri.path(),
            "/spike/refresh/summary"
                | "/spike/connections/changes"
                | "/spike/http-capture"
                | "/spike/http-capture/changes"
        );
    let mut response = next.run(request).await;
    if poll && response.status() == StatusCode::OK {
        response.headers_mut().remove(CONNECTION);
    } else {
        response
            .headers_mut()
            .insert(CONNECTION, HeaderValue::from_static("close"));
    }
    response
}

fn native_control_routes() -> AxumRouter<ControlApiState> {
    AxumRouter::new()
        .route("/health", get(control_health))
        .route("/api", get(control_api_info))
        .route("/ready", get(control_readiness))
        .route("/status", get(control_status))
        .route("/environment", get(control_environment))
        .route(
            "/security/bans",
            get(control_security_bans).delete(control_security_bans_clear),
        )
        .route("/policies", get(control_policies))
        .route("/policies/test", post(control_policies_test))
        .route("/policies/test-udp", post(control_policies_test_udp))
        .route(
            "/policies/test-all-udp",
            post(control_policies_test_all_udp),
        )
        .route(
            "/policies/test-nat-type",
            post(control_policies_test_nat_type),
        )
        .route(
            "/policies/test-external-ip",
            post(control_policies_test_external_ip),
        )
        .route(
            "/network/test-external-ip",
            post(control_network_test_external_ip),
        )
        .route(
            "/network/test-nat-type",
            post(control_network_test_nat_type),
        )
        .route("/network/test-dns", post(control_network_test_dns))
        .route(
            "/network/test-encrypted-dns",
            post(control_network_test_encrypted_dns),
        )
        .route(
            "/network/test-v4-router",
            post(control_network_test_v4_router),
        )
        .route("/policies/test-all", post(control_policies_test_all))
        .route(
            "/policies/avoided",
            get(control_policy_avoidance).post(control_policy_avoidance_update),
        )
        .route("/outbound", get(control_outbound).put(control_outbound_set))
        .route("/outbound/global", put(control_global_policy_set))
        .route("/connections", get(control_connections))
        .route("/connections/changes", get(control_connections_changes))
        .route("/connections/summary", get(control_connections_summary))
        .route("/refresh/summary", get(control_refresh_summary))
        .route("/connections/{id}", delete(control_connection_kill))
        .route(
            "/http-capture",
            get(control_http_capture_status)
                .put(control_http_capture_configure)
                .delete(control_http_capture_clear),
        )
        .route("/http-capture/edit", post(control_http_capture_edit))
        .route("/http-capture/records", get(control_http_capture_records))
        .route("/http-capture/changes", get(control_http_capture_changes))
        .route(
            "/http-capture/records/{id}",
            get(control_http_capture_record),
        )
        .route("/devices", get(control_devices))
        .route(
            "/devices/{mac}",
            put(control_device_set).delete(control_device_clear),
        )
        .route("/events", get(control_events))
        .route("/events/stream", get(control_event_stream))
        .route("/refresh/stream", get(control_refresh_stream))
        .route("/groups", get(control_groups))
        .route("/groups/test", post(control_group_test))
        .route(
            "/groups/{name}/select",
            put(control_group_select).delete(control_group_clear_selection),
        )
        .route(
            "/group-tests",
            get(control_group_test_tasks).post(control_group_test_start),
        )
        .route(
            "/group-tests/{id}",
            get(control_group_test_task).delete(control_group_test_cancel),
        )
        .route(
            "/throughput-tests",
            get(control_throughput_test_tasks).post(control_throughput_test_start),
        )
        .route(
            "/throughput-tests/{id}",
            get(control_throughput_test_task).delete(control_throughput_test_cancel),
        )
        .route("/dns/query", post(control_dns_query))
        .route("/dns/virtual-ip/lookup", post(control_virtual_ip_lookup))
        .route("/dns/flush", post(control_dns_flush))
        .route("/dns/cache", get(control_dns_cache))
        .route("/dns/delay", post(control_dns_delay))
        .route("/geoip/lookup", post(control_geoip_lookup))
        .route("/geoip/update", post(control_geodata_update))
        .route("/http/probe", post(control_http_probe))
        .route("/reload", post(control_reload).put(control_reload))
        .route(
            "/network/context",
            post(control_network_context).delete(control_network_context_reset),
        )
        .route("/stop", post(control_stop))
        .route("/profiles", get(control_profiles))
        .route("/profiles/current", get(control_profiles_current))
        .route("/profiles/check", post(control_profiles_check))
        .route("/profiles/switch", post(control_profiles_switch))
        .route(
            "/managed-profile/update",
            post(control_managed_profile_update),
        )
        .route("/reload/preview", post(control_reload_preview))
        .route("/select", post(control_select).delete(control_clear_select))
        .route("/logs", get(control_logs))
        .route("/logs/level", post(surge_log_level))
        .route("/logs/stream", get(control_log_stream))
        .route("/metrics", get(control_metrics_prometheus))
        .route("/metrics.json", get(control_metrics_json))
        .route("/performance", get(control_performance))
        .route("/features", get(control_features).post(control_feature_set))
        .route("/mitm", get(control_mitm_state))
        .route("/summary", get(control_network_summary))
        .route("/profiles/diff", get(control_profile_diff))
        .route("/script-log", get(control_script_log))
        .route("/logbook", get(control_logbook))
        .route("/benchmarks/encryption", post(control_encryption_benchmark))
        .route("/traffic-overview", get(control_traffic_overview))
        .route(
            "/traffic-stat-records/{period}",
            get(control_traffic_stat_records),
        )
        .route("/providers", get(control_providers))
        .route("/providers/refresh", post(control_provider_refresh))
        .route("/provider-refreshes", post(control_provider_refresh_start))
        .route(
            "/provider-refreshes/{id}",
            get(control_provider_refresh_task),
        )
        .route("/rules/match", get(control_rule_match))
        .route("/rules/explain", post(control_route_explain))
        .route("/rules/usage", get(control_rule_usage))
        .route(
            "/benchmarks/rule-matching",
            post(control_rule_matching_benchmark),
        )
        .route(
            "/rules/temp",
            get(control_temporary_rules)
                .post(control_temporary_rule_add)
                .delete(control_temporary_rules_clear),
        )
        .route(
            "/rules/temp/{id}",
            put(control_temporary_rule_replace).delete(control_temporary_rule_remove),
        )
        .route("/scripts", get(control_scripts))
        .route("/panels", get(control_panels))
        .route("/panels/{name}/refresh", post(control_panel_refresh))
        .route("/scripts/evaluate", post(control_script_evaluate))
        .route("/scripts/cron/evaluate", post(control_script_cron_evaluate))
        .route(
            "/modules",
            get(control_modules).post(control_modules_update),
        )
        .route(
            "/module-updates",
            get(control_module_updates).post(control_module_update_start),
        )
        .route("/module-updates/{id}", get(control_module_update_task))
        .route("/modules/source", post(control_module_source))
        .route("/modules/detail", get(control_module_detail))
}

fn surge_compat_routes() -> AxumRouter<ControlApiState> {
    let routes = AxumRouter::new()
        .route(
            "/features/{name}",
            get(spike_feature).post(spike_feature_set),
        )
        .route("/outbound", get(spike_outbound).post(spike_outbound_set))
        .route(
            "/outbound/global",
            get(spike_outbound_global).post(spike_outbound_global_set),
        )
        .route("/policies", get(spike_policies))
        .route("/policies/detail", get(surge_policy_detail))
        .route("/policies/test", post(control_policies_test))
        .route("/policies/test-udp", post(control_policies_test_udp))
        .route(
            "/policies/test-all-udp",
            post(control_policies_test_all_udp),
        )
        .route(
            "/policies/test-nat-type",
            post(control_policies_test_nat_type),
        )
        .route(
            "/policies/test-external-ip",
            post(control_policies_test_external_ip),
        )
        .route(
            "/network/test-external-ip",
            post(control_network_test_external_ip),
        )
        .route(
            "/network/test-nat-type",
            post(control_network_test_nat_type),
        )
        .route("/network/test-dns", post(control_network_test_dns))
        .route(
            "/network/test-encrypted-dns",
            post(control_network_test_encrypted_dns),
        )
        .route(
            "/network/test-v4-router",
            post(control_network_test_v4_router),
        )
        .route("/policy_groups", get(spike_policy_groups))
        .route(
            "/policy_groups/test_results",
            get(surge_policy_group_test_results),
        )
        .route(
            "/policy_groups/select",
            get(spike_policy_group_select).post(spike_policy_group_select_set),
        )
        .route("/policy_groups/test", post(surge_policy_group_test))
        .route("/requests/recent", get(surge_requests_recent))
        .route("/requests/active", get(surge_requests_active))
        .route("/requests/kill", post(surge_requests_kill))
        .route("/profiles/current", get(control_profiles_current))
        .route("/profiles", get(control_profiles))
        .route("/profiles/switch", post(control_profiles_switch))
        .route("/profiles/check", post(control_profiles_check))
        .route("/profiles/reload", post(control_reload))
        .route("/dns/flush", post(control_dns_flush))
        .route("/dns", get(control_dns_cache))
        .route("/external_resources", get(surge_external_resources))
        .route(
            "/external_resources/update",
            post(surge_external_resources_update),
        )
        .route("/geoip", get(surge_geoip_lookup))
        .route("/metrics", get(surge_metrics))
        .route("/test/dns_delay", post(control_dns_delay))
        .route(
            "/modules",
            get(control_modules).post(control_modules_update),
        )
        .route("/modules/detail", get(control_module_detail))
        .route("/scripting", get(control_scripts))
        .route("/scripting/evaluate", post(control_script_evaluate))
        .route(
            "/scripting/cron/evaluate",
            post(control_script_cron_evaluate),
        )
        .route("/devices", get(surge_unsupported).post(surge_unsupported))
        .route("/resources/devices-icon", get(surge_unsupported))
        .route("/stop", post(control_stop))
        .route("/events", get(surge_events))
        .route("/rules", get(surge_rules))
        .route("/traffic", get(surge_traffic))
        .route("/traffic/speed", get(surge_traffic_speed))
        .route("/log/level", post(surge_log_level))
        .route("/mitm/ca", get(surge_unsupported));

    routes.clone().nest("/v1", routes)
}

fn control_router(state: ControlApiState) -> AxumRouter {
    AxumRouter::new()
        .route("/", get(control_root))
        .route("/health", get(control_health))
        .merge(surge_compat_routes())
        .nest("/spike", native_control_routes())
        // Embedded spike-web SPA assets (`http-api-web-dashboard` only).
        .route("/assets/{path}", get(control_ui_asset))
        .fallback(control_not_found)
        .layer(RequestBodyLimitLayer::new(MAX_CONTROL_BODY_BYTES))
        .layer(RequestBodyTimeoutLayer::new(CONTROL_READ_TIMEOUT))
        .layer(middleware::from_fn_with_state(state.clone(), control_guard))
        .layer(control_cors()) // Outermost: CORS preflights short-circuit before `control_guard`.
        .with_state(state)
}

/// Permissive CORS for browser dashboards calling the control API directly
/// (Zashboard-style). The control password is the credential; the wildcard
/// origin follows the Clash/mihomo external-controller convention.
///
/// `AUTHORIZATION` must be listed explicitly: it is a CORS non-wildcard
/// request header, so `Access-Control-Allow-Headers: *` would not match it.
/// This layer sits outside `control_guard` so unauthenticated OPTIONS
/// preflights are short-circuited by tower-http before the auth check, while
/// 401s and every other response (including SSE) still carry the CORS
/// headers on the way out.
///
/// The wildcard origin is safe only because the browser never attaches the
/// credential on its own: callers send it explicitly in a header. The control
/// API must never accept cookie or other ambient credentials, and must not
/// enable `allow_credentials`. Doing either would let any page the user
/// visits drive the control API.
fn control_cors() -> CorsLayer {
    CorsLayer::new()
        .allow_origin(Any)
        .allow_methods([Method::GET, Method::POST, Method::PUT, Method::DELETE])
        .allow_headers([
            AUTHORIZATION,
            CONTENT_TYPE,
            HeaderName::from_static("x-key"),
            HeaderName::from_static(client::CONTROL_API_VERSION_HEADER),
            HeaderName::from_static(client::CONTROL_API_RUNTIME_HEADER),
        ])
        .expose_headers([
            HeaderName::from_static(client::CONTROL_API_VERSION_HEADER),
            HeaderName::from_static(client::CONTROL_API_RUNTIME_HEADER),
        ])
        .max_age(Duration::from_secs(3600))
}

async fn control_guard(
    State(state): State<ControlApiState>,
    request: Request,
    next: Next,
) -> Response {
    if let Some(value) = request.headers().get(client::CONTROL_API_VERSION_HEADER) {
        let version = match value
            .to_str()
            .ok()
            .and_then(|value| value.parse::<u32>().ok())
        {
            Some(version) => version,
            None => {
                return control_response(control_json(
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({
                        "schema_version": client::CONTROL_API_INFO_SCHEMA_VERSION,
                        "ok": false,
                        "error": "invalid control API version header",
                        "api_version": client::CONTROL_API_VERSION,
                        "minimum_supported_api_version": client::CONTROL_API_MIN_VERSION,
                    }),
                ));
            }
        };
        if !(client::CONTROL_API_MIN_VERSION..=client::CONTROL_API_VERSION).contains(&version) {
            return control_response(control_json(
                StatusCode::UPGRADE_REQUIRED,
                serde_json::json!({
                    "schema_version": client::CONTROL_API_INFO_SCHEMA_VERSION,
                    "ok": false,
                    "error": "unsupported control API version",
                    "api_version": client::CONTROL_API_VERSION,
                    "minimum_supported_api_version": client::CONTROL_API_MIN_VERSION,
                }),
            ));
        }
    }
    if state.require_local_host {
        let local_host = request
            .headers()
            .get(axum::http::header::HOST)
            .and_then(|value| value.to_str().ok())
            .is_some_and(is_local_control_host);
        if !local_host {
            return control_error(
                StatusCode::MISDIRECTED_REQUEST,
                "control API Host must be localhost or a loopback address",
            );
        }
        if !is_same_origin_control_request(&request, state.scheme) {
            return control_error(
                StatusCode::FORBIDDEN,
                "cross-origin control API requests require authentication",
            );
        }
    }
    if request
        .headers()
        .contains_key(axum::http::header::TRANSFER_ENCODING)
    {
        return control_error(
            StatusCode::BAD_REQUEST,
            "Transfer-Encoding is not supported",
        );
    }
    if let Some(password) = state.password.as_deref() {
        let remote_peer = ban_source(&request, state.scheme);
        if let Some(address) = remote_peer
            && state.plane.is_control_source_banned(address)
        {
            return control_error(StatusCode::TOO_MANY_REQUESTS, "control source is banned");
        }
        // The SPA shell and its static assets are browsable without auth (a
        // browser navigation cannot carry an Authorization header); every API
        // call inside the page still does. The connection secret is entered in
        // the UI and stored in localStorage, matching the spike-web design.
        let is_ui_request = state.dashboard_assets.is_some()
            && request.method() == Method::GET
            && (request.uri().path() == "/" || request.uri().path().starts_with("/assets/"));
        if !is_ui_request {
            let authorized = control_request_authorized(&request, password);
            if !authorized {
                if let Some(address) = remote_peer
                    && state.plane.record_control_auth_failure(address)
                {
                    return control_error(
                        StatusCode::TOO_MANY_REQUESTS,
                        "control source is banned",
                    );
                }
                let mut response = StatusCode::UNAUTHORIZED.into_response();
                response.headers_mut().insert(
                    WWW_AUTHENTICATE,
                    HeaderValue::from_static("Basic realm=\"spike\""),
                );
                return control_response(response);
            }
            if let Some(address) = remote_peer {
                state.plane.clear_control_source_ban(address);
            }
        }
    }

    let mut namespaces = request
        .headers()
        .get_all(client::CONTROL_API_RUNTIME_HEADER)
        .iter();
    if let Some(namespace) = namespaces.next()
        && (namespaces.next().is_some()
            || namespace.as_bytes() != state.plane.event_namespace().as_bytes())
    {
        return control_error(
            StatusCode::PRECONDITION_FAILED,
            "control API runtime has changed",
        );
    }
    control_response(next.run(request).await)
}

/// Remote peers, and loopback requests from a foreign browser origin: any web
/// page can reach a loopback controller, so its password guesses are limited
/// like a remote source's. Native loopback clients send no Origin and are
/// never banned.
fn ban_source(request: &Request, scheme: &str) -> Option<std::net::IpAddr> {
    request
        .extensions()
        .get::<security_ban::ControlPeer>()
        .map(|peer| peer.0)
        .filter(|address| {
            !address.is_loopback() || !is_same_origin_control_request(request, scheme)
        })
}

fn is_same_origin_control_request(request: &Request, scheme: &str) -> bool {
    use axum::http::header::{HOST, ORIGIN};

    let mut origins = request.headers().get_all(ORIGIN).iter();
    let Some(origin) = origins.next() else {
        // CLI and native clients do not send Origin.
        return true;
    };
    if origins.next().is_some() {
        return false;
    }
    let Some(origin) = origin
        .to_str()
        .ok()
        .and_then(|v| reqwest::Url::parse(v).ok())
    else {
        return false;
    };
    let Some(host) = request.headers().get(HOST).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let Ok(target) = reqwest::Url::parse(&format!("{scheme}://{host}")) else {
        return false;
    };
    origin.scheme() == scheme
        && origin.username().is_empty()
        && origin.password().is_none()
        && origin.path() == "/"
        && origin.query().is_none()
        && origin.fragment().is_none()
        && origin.origin() == target.origin()
}

fn is_local_control_host(value: &str) -> bool {
    let Ok(authority) = value.parse::<axum::http::uri::Authority>() else {
        return false;
    };
    let host = authority
        .host()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|address| address.is_loopback())
}

fn control_request_authorized(request: &Request, password: &str) -> bool {
    request
        .headers()
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| crate::runtime::auth::control_authorization_matches(value, password))
        || request
            .headers()
            .get(HeaderName::from_static("x-key"))
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| crate::runtime::auth::control_api_key_matches(value, password))
        || (request.method() == Method::GET
            && matches!(request.uri().path(), "/v1/metrics" | "/metrics")
            && request.uri().query().is_some_and(|query| {
                let Ok(mut url) = reqwest::Url::parse("http://localhost/") else {
                    return false;
                };
                url.set_query(Some(query));
                let mut keys = url.query_pairs().filter(|(name, _)| name == "x-key");
                let Some((_, key)) = keys.next() else {
                    return false;
                };
                keys.next().is_none()
                    && crate::runtime::auth::control_api_key_matches(&key, password)
            }))
}

fn control_response(mut response: Response) -> Response {
    response.headers_mut().insert(
        HeaderName::from_static(client::CONTROL_API_VERSION_HEADER),
        HeaderValue::from_static("1"),
    );
    let streaming = response
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.starts_with("text/event-stream"));
    if !streaming {
        response
            .headers_mut()
            .insert(CONNECTION, HeaderValue::from_static("close"));
    }
    response
}

async fn control_api_info() -> Json<client::ControlApiInfo> {
    Json(client::ControlApiInfo::current())
}

fn control_json<T: Serialize>(status: StatusCode, value: T) -> Response {
    (status, Json(value)).into_response()
}

fn control_error(status: StatusCode, error: impl Into<String>) -> Response {
    control_json(status, control_error_value(error))
}

/// A failed request with its full English chain plus any stable code and
/// arguments (see `docs/reference/error-codes.md`).
fn anyhow_control_error(status: StatusCode, error: &anyhow::Error) -> Response {
    control_json(status, crate::runtime::http_api::anyhow_error_value(error))
}

fn provider_refresh_error(status: StatusCode, error: ProviderRefreshRequestError) -> Response {
    coded_control_error(status, error.to_string(), error.code())
}

fn coded_control_error(
    status: StatusCode,
    error: impl Into<String>,
    code: Option<&str>,
) -> Response {
    let mut value = control_error_value(error);
    if let Some(code) = code {
        value["code"] = code.into();
    }
    control_json(status, value)
}

fn parse_json_value(body: &[u8]) -> std::result::Result<serde_json::Value, &'static str> {
    serde_json::from_slice(body).map_err(|_| "invalid JSON body")
}

fn query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    query.split('&').find_map(|part| {
        let (candidate, value) = part.split_once('=')?;
        (candidate == key).then_some(value)
    })
}

fn parse_member_body(body: &[u8]) -> Option<String> {
    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(body)
        && let Some(member) = value.get("member").and_then(|value| value.as_str())
    {
        return Some(member.to_string());
    }
    std::str::from_utf8(body)
        .ok()
        .map(str::trim)
        .filter(|body| !body.is_empty() && !body.starts_with('{'))
        .map(ToOwned::to_owned)
}

fn parse_retest_active(value: &Value) -> Result<bool, &'static str> {
    match value.get("retest_active") {
        None => Ok(true),
        Some(Value::Bool(retest_active)) => Ok(*retest_active),
        Some(_) => Err("retest_active must be a boolean"),
    }
}

#[derive(Debug)]
struct ControlEventQuery {
    exclude_logs: bool,
    after: u64,
    namespace: Option<String>,
    limit: usize,
    kind: Option<String>,
    category: Option<String>,
    severity: Option<String>,
}

impl ControlEventQuery {
    fn parse(query: Option<&str>) -> Self {
        let query = query.unwrap_or_default();
        let after = query_param(query, "after")
            .and_then(|value| value.parse().ok())
            .unwrap_or(0);
        let limit = query_param(query, "limit")
            .and_then(|value| value.parse().ok())
            .unwrap_or(DEFAULT_CONTROL_EVENT_LIMIT)
            .clamp(1, MAX_CONTROL_EVENT_LIMIT);
        let kind = query_param(query, "kind")
            .filter(|kind| !kind.is_empty())
            .map(ToOwned::to_owned);
        let category = query_param(query, "category")
            .filter(|category| !category.is_empty())
            .map(ToOwned::to_owned);
        let severity = query_param(query, "severity")
            .filter(|severity| !severity.is_empty())
            .map(ToOwned::to_owned);
        Self {
            exclude_logs: query_param(query, "exclude_logs") == Some("true"),
            after,
            namespace: query_param(query, "namespace")
                .filter(|value| !value.is_empty())
                .map(ToOwned::to_owned),
            limit,
            kind,
            category,
            severity,
        }
    }

    fn apply_last_event_id(&mut self, headers: &HeaderMap) {
        let Some(value) = headers
            .get("last-event-id")
            .and_then(|value| value.to_str().ok())
        else {
            return;
        };
        let (namespace, sequence) = value
            .split_once(':')
            .map_or((None, value), |(namespace, sequence)| {
                (Some(namespace), sequence)
            });
        if let Ok(after) = sequence.parse() {
            self.after = after;
            if let Some(namespace) = namespace {
                self.namespace = Some(namespace.to_owned());
            }
        }
    }
}
