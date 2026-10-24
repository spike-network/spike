use super::*;

/// Extended control API.
const MAX_CONTROL_HEADER_BYTES: usize = 32 * 1024;
pub(super) const MAX_CONTROL_BODY_BYTES: usize = 1024 * 1024;
const CONTROL_READ_TIMEOUT: Duration = Duration::from_secs(10);
pub(super) const DEFAULT_CONTROL_EVENT_LIMIT: usize = 200;
pub(super) const MAX_CONTROL_EVENT_LIMIT: usize = 1_000;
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
    let app = control_router(state.clone());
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
        serve_control_connection(socket, &app, &connection_permits, None).await;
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
    serve_control_connection_with_permit(socket, app, permit, peer).await;
}

async fn serve_control_connection_with_permit<Socket>(
    socket: Socket,
    app: &AxumRouter,
    permit: tokio::sync::OwnedSemaphorePermit,
    peer: Option<security_ban::ControlPeer>,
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
            .keep_alive(false)
            .max_buf_size(MAX_CONTROL_HEADER_BYTES)
            .timer(hyper_util::rt::TokioTimer::new())
            .header_read_timeout(CONTROL_READ_TIMEOUT);
        if let Err(error) = builder.serve_connection(io, service).await {
            tracing::debug!(%error, "control API connection closed");
        }
    });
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
        .route("/outbound", get(control_outbound).put(control_outbound_set))
        .route("/outbound/global", put(control_global_policy_set))
        .route("/connections", get(control_connections))
        .route("/connections/{id}", delete(control_connection_kill))
        .route(
            "/http-capture",
            get(control_http_capture_status)
                .put(control_http_capture_configure)
                .delete(control_http_capture_clear),
        )
        .route("/http-capture/records", get(control_http_capture_records))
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
}

fn surge_compat_routes() -> AxumRouter<ControlApiState> {
    fn routes_at(prefix: &'static str) -> AxumRouter<ControlApiState> {
        AxumRouter::new()
            .route(
                &format!("{prefix}/features/{{name}}"),
                get(spike_feature).post(spike_feature_set),
            )
            .route(
                &format!("{prefix}/outbound"),
                get(spike_outbound).post(spike_outbound_set),
            )
            .route(
                &format!("{prefix}/outbound/global"),
                get(spike_outbound_global).post(spike_outbound_global_set),
            )
            .route(&format!("{prefix}/policies"), get(spike_policies))
            .route(
                &format!("{prefix}/policies/detail"),
                get(surge_policy_detail),
            )
            .route(
                &format!("{prefix}/policies/test"),
                post(control_policies_test),
            )
            .route(
                &format!("{prefix}/policies/test-udp"),
                post(control_policies_test_udp),
            )
            .route(
                &format!("{prefix}/policies/test-all-udp"),
                post(control_policies_test_all_udp),
            )
            .route(
                &format!("{prefix}/policies/test-nat-type"),
                post(control_policies_test_nat_type),
            )
            .route(
                &format!("{prefix}/policies/test-external-ip"),
                post(control_policies_test_external_ip),
            )
            .route(
                &format!("{prefix}/network/test-external-ip"),
                post(control_network_test_external_ip),
            )
            .route(
                &format!("{prefix}/network/test-nat-type"),
                post(control_network_test_nat_type),
            )
            .route(
                &format!("{prefix}/network/test-dns"),
                post(control_network_test_dns),
            )
            .route(
                &format!("{prefix}/network/test-encrypted-dns"),
                post(control_network_test_encrypted_dns),
            )
            .route(
                &format!("{prefix}/network/test-v4-router"),
                post(control_network_test_v4_router),
            )
            .route(&format!("{prefix}/policy_groups"), get(spike_policy_groups))
            .route(
                &format!("{prefix}/policy_groups/test_results"),
                get(surge_policy_group_test_results),
            )
            .route(
                &format!("{prefix}/policy_groups/select"),
                get(spike_policy_group_select).post(spike_policy_group_select_set),
            )
            .route(
                &format!("{prefix}/policy_groups/test"),
                post(surge_policy_group_test),
            )
            .route(
                &format!("{prefix}/requests/recent"),
                get(surge_requests_recent),
            )
            .route(
                &format!("{prefix}/requests/active"),
                get(surge_requests_active),
            )
            .route(
                &format!("{prefix}/requests/kill"),
                post(surge_requests_kill),
            )
            .route(
                &format!("{prefix}/profiles/current"),
                get(control_profiles_current),
            )
            .route(&format!("{prefix}/profiles"), get(control_profiles))
            .route(
                &format!("{prefix}/profiles/switch"),
                post(control_profiles_switch),
            )
            .route(
                &format!("{prefix}/profiles/check"),
                post(control_profiles_check),
            )
            .route(&format!("{prefix}/profiles/reload"), post(control_reload))
            .route(&format!("{prefix}/dns/flush"), post(control_dns_flush))
            .route(&format!("{prefix}/dns"), get(control_dns_cache))
            .route(
                &format!("{prefix}/external_resources"),
                get(surge_external_resources),
            )
            .route(
                &format!("{prefix}/external_resources/update"),
                post(surge_external_resources_update),
            )
            .route(&format!("{prefix}/geoip"), get(surge_geoip_lookup))
            .route(&format!("{prefix}/metrics"), get(surge_metrics))
            .route(&format!("{prefix}/test/dns_delay"), post(control_dns_delay))
            .route(
                &format!("{prefix}/modules"),
                get(control_modules).post(control_modules_update),
            )
            .route(&format!("{prefix}/scripting"), get(control_scripts))
            .route(
                &format!("{prefix}/scripting/evaluate"),
                post(control_script_evaluate),
            )
            .route(
                &format!("{prefix}/scripting/cron/evaluate"),
                post(control_script_cron_evaluate),
            )
            .route(
                &format!("{prefix}/devices"),
                get(surge_unsupported).post(surge_unsupported),
            )
            .route(
                &format!("{prefix}/resources/devices-icon"),
                get(surge_unsupported),
            )
            .route(&format!("{prefix}/stop"), post(control_stop))
            .route(&format!("{prefix}/events"), get(surge_events))
            .route(&format!("{prefix}/rules"), get(surge_rules))
            .route(&format!("{prefix}/traffic"), get(surge_traffic))
            .route(&format!("{prefix}/log/level"), post(surge_log_level))
            .route(&format!("{prefix}/mitm/ca"), get(surge_unsupported))
    }

    routes_at("").merge(routes_at("/v1"))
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
            && state
                .plane
                .security_bans
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_banned(address, Instant::now())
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
                    && state
                        .plane
                        .security_bans
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .record_failure(address, Instant::now())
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
                state
                    .plane
                    .security_bans
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clear_source(address);
            }
        }
    }

    let mut namespaces = request
        .headers()
        .get_all(client::CONTROL_API_RUNTIME_HEADER)
        .iter();
    if let Some(namespace) = namespaces.next()
        && (namespaces.next().is_some()
            || namespace.as_bytes() != state.plane.events.namespace().as_bytes())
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
        .is_some_and(|value| crate::runtime::stats::api_authorized_value_pub(value, password))
        || request
            .headers()
            .get(HeaderName::from_static("x-key"))
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| {
                crate::runtime::stats::api_key_authorized_value_pub(value, password)
            })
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
                    && crate::runtime::stats::api_key_authorized_value_pub(&key, password)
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

pub(super) fn control_error_value(error: impl Into<String>) -> Value {
    serde_json::json!({ "ok": false, "error": error.into() })
}

pub(super) fn reload_activation_failure(
    cause: anyhow::Error,
    rollback: Vec<anyhow::Error>,
) -> anyhow::Error {
    if rollback.is_empty() {
        return cause;
    }
    let rollback = rollback
        .into_iter()
        .map(|error| format!("{error:#}"))
        .collect::<Vec<_>>()
        .join("; ");
    anyhow::anyhow!("{cause:#}; reload activation rollback failed: {rollback}")
}

pub(super) fn surge_unsupported_value(error: impl Into<String>) -> Value {
    serde_json::json!({
        "ok": false,
        "unsupported": true,
        "error": error.into(),
    })
}

fn parse_json_value(body: &[u8]) -> std::result::Result<serde_json::Value, &'static str> {
    serde_json::from_slice(body).map_err(|_| "invalid JSON body")
}

#[cfg_attr(not(feature = "scripting"), allow(dead_code))]
pub(super) fn split_http_api_path(path: &str) -> (&str, Option<&str>) {
    match path.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (path, None),
    }
}

#[cfg_attr(not(feature = "scripting"), allow(dead_code))]
pub(super) fn normalize_surge_http_api_route(route: &str) -> &str {
    route
        .strip_prefix("/v1")
        .filter(|suffix| suffix.is_empty() || suffix.starts_with('/'))
        .unwrap_or(route)
}

pub(super) fn parse_http_api_query(query: Option<&str>) -> BTreeMap<String, String> {
    query
        .unwrap_or_default()
        .split('&')
        .filter_map(|part| {
            let (key, value) = part.split_once('=')?;
            Some((decode_query_component(key), decode_query_component(value)))
        })
        .collect()
}

fn decode_query_component(value: &str) -> String {
    let mut out = Vec::with_capacity(value.len());
    let bytes = value.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            b'%' if index + 2 < bytes.len() => {
                let high = (bytes[index + 1] as char).to_digit(16);
                let low = (bytes[index + 2] as char).to_digit(16);
                if let (Some(high), Some(low)) = (high, low) {
                    out.push(((high << 4) | low) as u8);
                    index += 3;
                } else {
                    out.push(bytes[index]);
                    index += 1;
                }
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg_attr(not(feature = "scripting"), allow(dead_code))]
pub(super) fn http_api_param(
    body: &Value,
    query: &BTreeMap<String, String>,
    key: &str,
) -> Option<String> {
    query
        .get(key)
        .cloned()
        .or_else(|| body.get(key)?.as_str().map(str::to_owned))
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

async fn control_root(State(state): State<ControlApiState>, headers: HeaderMap) -> Response {
    match state.dashboard_assets {
        Some(assets) => assets.serve_index(&headers),
        None => control_status(State(state)).await,
    }
}

/// Embedded SPA build assets (`/assets/{name}`), dashboard enabled only.
async fn control_ui_asset(
    AxumPath(name): AxumPath<String>,
    State(state): State<ControlApiState>,
    headers: HeaderMap,
) -> Response {
    match state
        .dashboard_assets
        .and_then(|assets| assets.serve_asset(&name, &headers))
    {
        Some(response) => response,
        None => control_not_found().await,
    }
}

async fn control_health() -> Response {
    control_json(StatusCode::OK, serde_json::json!({ "ok": true }))
}

async fn control_readiness(State(state): State<ControlApiState>) -> Response {
    let readiness = state.plane.readiness();
    let status = if readiness.ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    control_json(status, readiness)
}

async fn control_status(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.status())
}

async fn control_security_bans(State(state): State<ControlApiState>) -> Response {
    let bans = state
        .plane
        .security_bans
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .active(Instant::now());
    control_json(
        StatusCode::OK,
        serde_json::json!({"schema_version": 1, "ok": true, "bans": bans}),
    )
}

async fn control_security_bans_clear(State(state): State<ControlApiState>) -> Response {
    let cleared = state
        .plane
        .security_bans
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clear_all();
    control_json(
        StatusCode::OK,
        serde_json::json!({"schema_version": 1, "ok": true, "cleared": cleared}),
    )
}

async fn control_performance(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.performance().await)
}

async fn control_features(State(state): State<ControlApiState>) -> Response {
    control_json(
        StatusCode::OK,
        crate::runtime::ControlFeatures {
            schema_version: 1,
            ok: true,
            features: state.plane.feature_states(),
        },
    )
}

async fn control_mitm_state(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.mitm_state())
}

async fn control_environment(State(state): State<ControlApiState>) -> Response {
    let status = state.plane.status();
    let outbound = state.plane.outbound();
    let groups = state.plane.list_groups().await;
    let group_selection = groups
        .groups
        .into_iter()
        .filter_map(|group| group.selected.map(|selected| (group.name, selected)))
        .collect::<std::collections::BTreeMap<_, _>>();
    let features = state
        .plane
        .feature_states()
        .into_iter()
        .map(|feature| (feature.name, feature.enabled))
        .collect::<std::collections::BTreeMap<_, _>>();
    control_json(
        StatusCode::OK,
        serde_json::json!({
            "schema_version": 1,
            "ok": true,
            "profile": status.profile,
            "profile_revision": status.revision,
            "outbound": outbound,
            "group_revision": groups.revision,
            "group_selection": group_selection,
            "features": features,
        }),
    )
}

async fn control_feature_set(State(state): State<ControlApiState>, body: Bytes) -> Response {
    let value = match parse_json_value(&body) {
        Ok(value) => value,
        Err(error) => return control_error(StatusCode::BAD_REQUEST, error),
    };
    let Some(name) = value.get("name").and_then(Value::as_str) else {
        return control_error(StatusCode::BAD_REQUEST, "name is required");
    };
    let Some(enabled) = value.get("enabled").and_then(Value::as_bool) else {
        return control_error(StatusCode::BAD_REQUEST, "enabled must be a boolean");
    };
    match state.plane.set_feature_enabled(name, enabled).await {
        Ok(enabled) => control_json(
            StatusCode::OK,
            serde_json::json!({"ok": true, "name": name, "enabled": enabled}),
        ),
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn control_network_summary(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.network_summary())
}

async fn control_profile_diff(State(state): State<ControlApiState>) -> Response {
    match state.plane.profile_diff().await {
        Ok(value) => control_json(StatusCode::OK, value),
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn control_script_log(
    State(state): State<ControlApiState>,
    RawQuery(query): RawQuery,
) -> Response {
    let query = parse_http_api_query(query.as_deref());
    let script = query.get("script").map(String::as_str);
    let limit = query
        .get("limit")
        .and_then(|value| value.parse().ok())
        .unwrap_or(100);
    control_json(StatusCode::OK, state.plane.script_records(script, limit))
}

async fn control_logbook(
    State(state): State<ControlApiState>,
    RawQuery(query): RawQuery,
) -> Response {
    let query = parse_http_api_query(query.as_deref());
    let script = query.get("script").map(String::as_str);
    let limit = query
        .get("limit")
        .and_then(|value| value.parse().ok())
        .unwrap_or(100);
    control_json(StatusCode::OK, state.plane.logbook_records(script, limit))
}

async fn control_encryption_benchmark(
    State(state): State<ControlApiState>,
    body: Bytes,
) -> Response {
    let request = match parse_json_value(&body) {
        Ok(request) => request,
        Err(error) => return control_error(StatusCode::BAD_REQUEST, error),
    };
    let size_mib = match request.get("data_size_mib") {
        None if request.get("iterations").is_none() => 100,
        Some(value) => match value.as_u64().and_then(|size| u16::try_from(size).ok()) {
            Some(size @ 1..=1024) => size,
            _ => return control_error(StatusCode::BAD_REQUEST, "data_size_mib must be 1-1024"),
        },
        None => return control_error(StatusCode::BAD_REQUEST, "use data_size_mib, not iterations"),
    };
    match state.plane.encryption_benchmark(size_mib).await {
        Ok(result) => control_json(StatusCode::OK, result),
        Err(error) if error.is::<super::encryption_benchmark::BenchmarkBusy>() => {
            control_error(StatusCode::CONFLICT, error.to_string())
        }
        Err(error) => control_error(StatusCode::INTERNAL_SERVER_ERROR, format!("{error:#}")),
    }
}

async fn control_devices(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.devices())
}

async fn control_device_set(
    AxumPath(mac): AxumPath<String>,
    State(state): State<ControlApiState>,
    body: Bytes,
) -> Response {
    let name = match parse_json_value(&body).ok().and_then(|value| {
        value
            .get("name")
            .and_then(|name| name.as_str())
            .map(str::to_owned)
    }) {
        Some(name) => name,
        None => return control_error(StatusCode::BAD_REQUEST, "device name is required"),
    };
    match state.plane.set_device(&mac, &name).await {
        Ok(devices) => control_json(StatusCode::OK, devices),
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn control_device_clear(
    AxumPath(mac): AxumPath<String>,
    State(state): State<ControlApiState>,
) -> Response {
    match state.plane.clear_device(&mac).await {
        Ok(devices) => control_json(StatusCode::OK, devices),
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn control_scripts(State(state): State<ControlApiState>) -> Response {
    let snap = state.plane.current();
    let scripts: Vec<_> = snap
        .scripts
        .definitions()
        .iter()
        .map(|script| {
            serde_json::json!({
                "name": script.name,
                "type": script.kind.as_str(),
                "timeout_ms": script.timeout.as_millis(),
                "cronexp": script.cronexp,
                "event_name": script.event_name,
            })
        })
        .collect();
    control_json(
        StatusCode::OK,
        serde_json::json!({
            "ok": true,
            "revision": snap.revision,
            "scripts": scripts,
        }),
    )
}

async fn control_panels(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.panels())
}

async fn control_panel_refresh(
    AxumPath(name): AxumPath<String>,
    State(state): State<ControlApiState>,
    body: Bytes,
) -> Response {
    #[derive(Default, serde::Deserialize)]
    struct Request {
        #[serde(default)]
        trigger: crate::runtime::panel::PanelTrigger,
    }
    let request = if body.is_empty() {
        Request::default()
    } else {
        match serde_json::from_slice::<Request>(&body) {
            Ok(request) => request,
            Err(_) => return control_error(StatusCode::BAD_REQUEST, "invalid panel refresh JSON"),
        }
    };
    match state.plane.refresh_panel(&name, request.trigger).await {
        Ok(value) => control_json(StatusCode::OK, value),
        Err(error) => control_error(StatusCode::BAD_REQUEST, error.to_string()),
    }
}

async fn control_script_evaluate(State(state): State<ControlApiState>, body: Bytes) -> Response {
    let request = match serde_json::from_slice::<serde_json::Value>(&body) {
        Ok(request) => request,
        Err(_) => return control_error(StatusCode::BAD_REQUEST, "invalid script evaluate JSON"),
    };
    match state.plane.evaluate_http_api_script(&request).await {
        Ok(value) => {
            if value.get("error").and_then(Value::as_str).is_some() {
                control_json(StatusCode::BAD_REQUEST, value)
            } else {
                control_json(StatusCode::OK, value)
            }
        }
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn control_script_cron_evaluate(
    State(state): State<ControlApiState>,
    body: Bytes,
) -> Response {
    let request = match serde_json::from_slice::<serde_json::Value>(&body) {
        Ok(request) => request,
        Err(_) => return control_error(StatusCode::BAD_REQUEST, "invalid cron evaluate JSON"),
    };
    match state.plane.evaluate_cron_script_by_name(&request).await {
        Ok(value) => {
            if value.get("error").and_then(Value::as_str).is_some() {
                control_json(StatusCode::BAD_REQUEST, value)
            } else {
                control_json(StatusCode::OK, value)
            }
        }
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn control_outbound(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.outbound())
}

async fn control_policies_test(State(state): State<ControlApiState>, body: Bytes) -> Response {
    let request = match serde_json::from_slice::<serde_json::Value>(&body) {
        Ok(request) => request,
        Err(_) => return control_error(StatusCode::BAD_REQUEST, "invalid policy test JSON"),
    };
    match state.plane.test_policies_http_api(&request).await {
        Ok(value) => {
            if value.get("error").and_then(Value::as_str).is_some() {
                control_json(StatusCode::BAD_REQUEST, value)
            } else {
                control_json(StatusCode::OK, value)
            }
        }
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn control_policies_test_udp(State(state): State<ControlApiState>, body: Bytes) -> Response {
    let request = match serde_json::from_slice::<serde_json::Value>(&body) {
        Ok(request) => request,
        Err(_) => return control_error(StatusCode::BAD_REQUEST, "invalid UDP policy test JSON"),
    };
    match state.plane.test_policy_udp_http_api(&request).await {
        Ok(value) => {
            if value.get("revision").is_none() {
                control_json(StatusCode::BAD_REQUEST, value)
            } else {
                control_json(StatusCode::OK, value)
            }
        }
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn control_policies_test_all_udp(State(state): State<ControlApiState>) -> Response {
    match state.plane.test_all_policies_udp_http_api().await {
        Ok(value) => control_json(StatusCode::OK, value),
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn control_policies_test_nat_type(
    State(state): State<ControlApiState>,
    body: Bytes,
) -> Response {
    let request = match serde_json::from_slice::<serde_json::Value>(&body) {
        Ok(request) => request,
        Err(_) => return control_error(StatusCode::BAD_REQUEST, "invalid NAT test JSON"),
    };
    match state.plane.test_policy_nat_type_http_api(&request).await {
        Ok(value) => {
            if value.get("revision").is_none() {
                control_json(StatusCode::BAD_REQUEST, value)
            } else {
                control_json(StatusCode::OK, value)
            }
        }
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn control_policies_test_external_ip(
    State(state): State<ControlApiState>,
    body: Bytes,
) -> Response {
    let request = match serde_json::from_slice::<serde_json::Value>(&body) {
        Ok(request) => request,
        Err(_) => return control_error(StatusCode::BAD_REQUEST, "invalid external IP test JSON"),
    };
    match state.plane.test_policy_external_ip_http_api(&request).await {
        Ok(value) => {
            if value.get("revision").is_none() {
                control_json(StatusCode::BAD_REQUEST, value)
            } else {
                control_json(StatusCode::OK, value)
            }
        }
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn control_network_test_external_ip(
    State(state): State<ControlApiState>,
    body: Bytes,
) -> Response {
    let request = match serde_json::from_slice::<serde_json::Value>(&body) {
        Ok(request) => request,
        Err(_) => return control_error(StatusCode::BAD_REQUEST, "invalid external IP test JSON"),
    };
    match state.plane.test_external_ip_http_api(&request).await {
        Ok(value) => {
            if value.get("revision").is_none() {
                control_json(StatusCode::BAD_REQUEST, value)
            } else {
                control_json(StatusCode::OK, value)
            }
        }
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn control_network_test_nat_type(
    State(state): State<ControlApiState>,
    body: Bytes,
) -> Response {
    let request = match serde_json::from_slice::<serde_json::Value>(&body) {
        Ok(request) => request,
        Err(_) => return control_error(StatusCode::BAD_REQUEST, "invalid NAT test JSON"),
    };
    match state.plane.test_nat_type_http_api(&request).await {
        Ok(value) => {
            if value.get("revision").is_none() {
                control_json(StatusCode::BAD_REQUEST, value)
            } else {
                control_json(StatusCode::OK, value)
            }
        }
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn control_network_test_dns(State(state): State<ControlApiState>) -> Response {
    match state.plane.test_dns_upstreams_http_api().await {
        Ok(value) => control_json(StatusCode::OK, value),
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn control_network_test_encrypted_dns(State(state): State<ControlApiState>) -> Response {
    match state.plane.test_encrypted_dns_upstreams_http_api().await {
        Ok(value) => control_json(StatusCode::OK, value),
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn control_network_test_v4_router(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.test_v4_router_http_api().await)
}

async fn control_policies_test_all(State(state): State<ControlApiState>, body: Bytes) -> Response {
    let request = match serde_json::from_slice::<serde_json::Value>(&body) {
        Ok(request) => request,
        Err(_) => return control_error(StatusCode::BAD_REQUEST, "invalid policy test JSON"),
    };
    match state.plane.test_all_policies_http_api(&request).await {
        Ok(value) => {
            if value.get("error").and_then(Value::as_str).is_some() {
                control_json(StatusCode::BAD_REQUEST, value)
            } else {
                control_json(StatusCode::OK, value)
            }
        }
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn control_policies(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.list_policies().await)
}

async fn control_outbound_set(State(state): State<ControlApiState>, body: Bytes) -> Response {
    let request = match serde_json::from_slice::<crate::runtime::ControlOutboundRequest>(&body) {
        Ok(request) => request,
        Err(_) => return control_error(StatusCode::BAD_REQUEST, "invalid outbound mode JSON"),
    };
    match state.plane.set_outbound(request).await {
        Ok(outbound) => control_json(StatusCode::OK, outbound),
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn control_global_policy_set(State(state): State<ControlApiState>, body: Bytes) -> Response {
    let request = match serde_json::from_slice::<serde_json::Value>(&body) {
        Ok(request) => request,
        Err(_) => return control_error(StatusCode::BAD_REQUEST, "invalid global policy JSON"),
    };
    let Some(policy) = request.get("policy").and_then(Value::as_str) else {
        return control_error(StatusCode::BAD_REQUEST, "policy is required");
    };
    match state.plane.set_global_policy(policy.to_owned()).await {
        Ok(outbound) => control_json(StatusCode::OK, outbound),
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn control_metrics_json(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.metrics().await)
}

async fn control_traffic_overview(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.traffic_overview())
}

async fn control_metrics_prometheus(State(state): State<ControlApiState>) -> Response {
    let metrics = state.plane.metrics().await;
    (
        [(
            CONTENT_TYPE,
            HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
        )],
        prometheus_metrics(&metrics),
    )
        .into_response()
}

async fn surge_metrics(State(state): State<ControlApiState>) -> Response {
    (
        [(
            CONTENT_TYPE,
            HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
        )],
        state.plane.surge_metrics().await,
    )
        .into_response()
}

pub(super) fn compatible_prometheus_metrics(
    metrics: &crate::runtime::ControlMetrics,
    memory_bytes: Option<u64>,
    active_bans: usize,
    interface_traffic: &crate::runtime::stats::InterfaceTrafficSnapshot,
) -> String {
    use std::fmt::Write as _;
    let mut output = prometheus_metrics(metrics);
    let version = prometheus_label(env!("CARGO_PKG_VERSION"));
    let build = prometheus_label(option_env!("SPIKE_CORE_COMMIT").unwrap_or("unknown"));
    let system = super::platform::details()
        .os_version
        .as_deref()
        .map(|version| format!("{} {version}", std::env::consts::OS))
        .unwrap_or_else(|| std::env::consts::OS.to_owned());
    let system = prometheus_label(&system);
    let _ = writeln!(
        output,
        "# HELP surge_build_info Engine build information.\n\
         # TYPE surge_build_info gauge\n\
         surge_build_info{{version=\"{version}\",build=\"{build}\",system=\"{system}\"}} 1"
    );
    for (name, help, value) in [
        (
            "surge_uptime_seconds",
            "Engine uptime in seconds.",
            Some(metrics.uptime_seconds),
        ),
        (
            "surge_memory_bytes",
            "Physical memory footprint of the engine process (resident bytes on Linux).",
            memory_bytes,
        ),
        (
            "surge_active_requests",
            "Current live data-plane connections.",
            Some(metrics.connections.live as u64),
        ),
        (
            "surge_dns_cache_entries",
            "Current cached DNS results.",
            Some(metrics.dns.cache_entries as u64),
        ),
        (
            "surge_active_bans",
            "Current unauthorized-access bans.",
            Some(active_bans as u64),
        ),
    ] {
        let _ = writeln!(output, "# HELP {name} {help}\n# TYPE {name} gauge");
        if let Some(value) = value {
            let _ = writeln!(output, "{name} {value}");
        }
    }
    output.push_str(
        "# HELP surge_policy_in_bytes_total Bytes sent to clients per entry policy since engine start.\n\
         # TYPE surge_policy_in_bytes_total counter\n\
         # HELP surge_policy_out_bytes_total Bytes received from clients per entry policy since engine start.\n\
         # TYPE surge_policy_out_bytes_total counter\n",
    );
    for policy in &metrics.policy_traffic_totals {
        let label = prometheus_label(&policy.label);
        let _ = writeln!(
            output,
            "surge_policy_in_bytes_total{{policy=\"{label}\"}} {}",
            policy.download_bytes
        );
        let _ = writeln!(
            output,
            "surge_policy_out_bytes_total{{policy=\"{label}\"}} {}",
            policy.upload_bytes
        );
    }
    if cfg!(any(target_os = "macos", target_os = "linux"))
        || !interface_traffic.interfaces.is_empty()
    {
        output.push_str(if cfg!(target_os = "linux") {
            "# HELP surge_interface_in_bytes_total Observed physical TCP/UDP bytes received per interface; UDP from packet metadata, TCP from the kernel route lookup (partial transport coverage).\n\
             # TYPE surge_interface_in_bytes_total counter\n\
             # HELP surge_interface_out_bytes_total Observed physical TCP/UDP bytes sent per kernel route lookup interface (partial transport coverage).\n\
             # TYPE surge_interface_out_bytes_total counter\n"
        } else {
            "# HELP surge_interface_in_bytes_total Observed physical TCP/UDP bytes received per verified interface (partial transport coverage).\n\
             # TYPE surge_interface_in_bytes_total counter\n\
             # HELP surge_interface_out_bytes_total Observed physical TCP/UDP bytes sent per last outbound interface (partial transport coverage).\n\
             # TYPE surge_interface_out_bytes_total counter\n"
        });
        for (interface, traffic) in &interface_traffic.interfaces {
            let label = prometheus_label(interface);
            let _ = writeln!(
                output,
                "surge_interface_in_bytes_total{{interface=\"{label}\"}} {}",
                traffic.received_bytes
            );
            let _ = writeln!(
                output,
                "surge_interface_out_bytes_total{{interface=\"{label}\"}} {}",
                traffic.sent_bytes
            );
        }
        let _ = writeln!(
            output,
            "# HELP spike_tcp_interface_unattributed_in_bytes_total Observed physical TCP receive bytes without a verified interface or admitted label.\n\
             # TYPE spike_tcp_interface_unattributed_in_bytes_total counter\n\
             spike_tcp_interface_unattributed_in_bytes_total {}\n\
             # HELP spike_tcp_interface_unattributed_out_bytes_total Observed physical TCP send bytes without a verified interface or admitted label.\n\
             # TYPE spike_tcp_interface_unattributed_out_bytes_total counter\n\
             spike_tcp_interface_unattributed_out_bytes_total {}",
            interface_traffic.unattributed.received_bytes,
            interface_traffic.unattributed.sent_bytes,
        );
        let _ = writeln!(
            output,
            "# HELP spike_udp_interface_unattributed_in_bytes_total Observed physical UDP receive bytes without a verified interface or admitted label.\n\
             # TYPE spike_udp_interface_unattributed_in_bytes_total counter\n\
             spike_udp_interface_unattributed_in_bytes_total {}\n\
             # HELP spike_udp_interface_unattributed_out_bytes_total Observed physical UDP send bytes without a verified interface or admitted label.\n\
             # TYPE spike_udp_interface_unattributed_out_bytes_total counter\n\
             spike_udp_interface_unattributed_out_bytes_total {}",
            interface_traffic.udp_unattributed.received_bytes,
            interface_traffic.udp_unattributed.sent_bytes,
        );
    }
    output
}

fn prometheus_label(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('\n', "\\n")
        .replace('"', "\\\"")
}

fn prometheus_metrics(metrics: &crate::runtime::ControlMetrics) -> String {
    let mut output = format!(
        concat!(
            "# HELP spike_build_info Spike build information.\n",
            "# TYPE spike_build_info gauge\n",
            "spike_build_info{{version=\"{}\"}} 1\n",
            "# HELP spike_runtime_uptime_seconds Seconds since the runtime control plane started.\n",
            "# TYPE spike_runtime_uptime_seconds gauge\n",
            "spike_runtime_uptime_seconds {}\n",
            "# HELP spike_runtime_started_at_seconds Unix timestamp when the runtime control plane started.\n",
            "# TYPE spike_runtime_started_at_seconds gauge\n",
            "spike_runtime_started_at_seconds {}\n",
            "# HELP spike_runtime_revision Active runtime snapshot revision.\n",
            "# TYPE spike_runtime_revision gauge\n",
            "spike_runtime_revision {}\n",
            "# HELP spike_connections_active Current live data-plane connections.\n",
            "# TYPE spike_connections_active gauge\n",
            "spike_connections_active {}\n",
            "# HELP spike_connections_started_total Data-plane connections started.\n",
            "# TYPE spike_connections_started_total counter\n",
            "spike_connections_started_total {}\n",
            "# HELP spike_connections_finished_total Data-plane connections finished.\n",
            "# TYPE spike_connections_finished_total counter\n",
            "spike_connections_finished_total {}\n",
            "# HELP spike_connections_succeeded_total Successful data-plane connections.\n",
            "# TYPE spike_connections_succeeded_total counter\n",
            "spike_connections_succeeded_total {}\n",
            "# HELP spike_connections_failed_total Failed data-plane connections.\n",
            "# TYPE spike_connections_failed_total counter\n",
            "spike_connections_failed_total {}\n",
            "# HELP spike_connections_idle_timeouts_total Data-plane connections closed after the configured idle timeout.\n",
            "# TYPE spike_connections_idle_timeouts_total counter\n",
            "spike_connections_idle_timeouts_total {}\n",
            "# HELP spike_connection_kill_requests_total Accepted connection cancellation requests.\n",
            "# TYPE spike_connection_kill_requests_total counter\n",
            "spike_connection_kill_requests_total {}\n",
            "# HELP spike_traffic_upload_bytes_total Bytes received from data-plane clients.\n",
            "# TYPE spike_traffic_upload_bytes_total counter\n",
            "spike_traffic_upload_bytes_total {}\n",
            "# HELP spike_traffic_download_bytes_total Bytes sent to data-plane clients.\n",
            "# TYPE spike_traffic_download_bytes_total counter\n",
            "spike_traffic_download_bytes_total {}\n",
            "# HELP spike_connections_active_upload_bytes Bytes received on live data-plane connections.\n",
            "# TYPE spike_connections_active_upload_bytes gauge\n",
            "spike_connections_active_upload_bytes {}\n",
            "# HELP spike_connections_active_download_bytes Bytes sent on live data-plane connections.\n",
            "# TYPE spike_connections_active_download_bytes gauge\n",
            "spike_connections_active_download_bytes {}\n",
            "# HELP spike_traffic_upload_bytes_per_second Process upload rate over the last sampling window.\n",
            "# TYPE spike_traffic_upload_bytes_per_second gauge\n",
            "spike_traffic_upload_bytes_per_second {}\n",
            "# HELP spike_traffic_download_bytes_per_second Process download rate over the last sampling window.\n",
            "# TYPE spike_traffic_download_bytes_per_second gauge\n",
            "spike_traffic_download_bytes_per_second {}\n",
            "# HELP spike_dns_cache_entries Current real-address DNS cache entries.\n",
            "# TYPE spike_dns_cache_entries gauge\n",
            "spike_dns_cache_entries {}\n",
            "# HELP spike_dns_cache_stale_entries Expired real-address DNS cache entries retained for optimistic refresh.\n",
            "# TYPE spike_dns_cache_stale_entries gauge\n",
            "spike_dns_cache_stale_entries {}\n",
            "# HELP spike_dns_refreshing_entries DNS names currently being refreshed.\n",
            "# TYPE spike_dns_refreshing_entries gauge\n",
            "spike_dns_refreshing_entries {}\n",
            "# HELP spike_dns_refresh_successes_total Successful optimistic DNS cache refreshes.\n",
            "# TYPE spike_dns_refresh_successes_total counter\n",
            "spike_dns_refresh_successes_total {}\n",
            "# HELP spike_dns_refresh_failures_total Failed optimistic DNS cache refreshes that retained stale answers.\n",
            "# TYPE spike_dns_refresh_failures_total counter\n",
            "spike_dns_refresh_failures_total {}\n",
            "# HELP spike_dns_fake_ip_entries Current fake-IP mappings.\n",
            "# TYPE spike_dns_fake_ip_entries gauge\n",
            "spike_dns_fake_ip_entries {}\n",
            "# HELP spike_dns_real_ip_mappings Current client-scoped real-IP domain mappings.\n",
            "# TYPE spike_dns_real_ip_mappings gauge\n",
            "spike_dns_real_ip_mappings {}\n",
            "# HELP spike_control_events_sequence Latest runtime event sequence.\n",
            "# TYPE spike_control_events_sequence gauge\n",
            "spike_control_events_sequence {}\n",
            "# HELP spike_control_events_retained Runtime events retained in memory.\n",
            "# TYPE spike_control_events_retained gauge\n",
            "spike_control_events_retained {}\n",
            "# HELP spike_group_test_tasks Group test tasks retained by status.\n",
            "# TYPE spike_group_test_tasks gauge\n",
            "spike_group_test_tasks{{status=\"queued\"}} {}\n",
            "spike_group_test_tasks{{status=\"running\"}} {}\n",
            "spike_group_test_tasks{{status=\"completed\"}} {}\n",
            "spike_group_test_tasks{{status=\"cancelled\"}} {}\n",
            "spike_group_test_tasks{{status=\"failed\"}} {}\n",
            "# HELP spike_provider_refresh_enabled Whether remote provider refresh is configured.\n",
            "# TYPE spike_provider_refresh_enabled gauge\n",
            "spike_provider_refresh_enabled {}\n",
            "# HELP spike_provider_refreshing Whether a provider refresh is running.\n",
            "# TYPE spike_provider_refreshing gauge\n",
            "spike_provider_refreshing {}\n",
            "# HELP spike_provider_sources Configured remote provider sources.\n",
            "# TYPE spike_provider_sources gauge\n",
            "spike_provider_sources{{kind=\"policy\"}} {}\n",
            "spike_provider_sources{{kind=\"ruleset\"}} {}\n",
            "spike_provider_sources{{kind=\"include\"}} {}\n",
            "spike_provider_sources{{kind=\"script\"}} {}\n",
            "# HELP spike_provider_refresh_attempts_total Provider refresh attempts.\n",
            "# TYPE spike_provider_refresh_attempts_total counter\n",
            "spike_provider_refresh_attempts_total {}\n",
            "# HELP spike_provider_refresh_successes_total Successful provider refresh attempts.\n",
            "# TYPE spike_provider_refresh_successes_total counter\n",
            "spike_provider_refresh_successes_total {}\n",
            "# HELP spike_provider_refresh_failures_total Failed provider refresh attempts.\n",
            "# TYPE spike_provider_refresh_failures_total counter\n",
            "spike_provider_refresh_failures_total {}\n",
            "# HELP spike_provider_refresh_consecutive_failures Current provider refresh failure streak.\n",
            "# TYPE spike_provider_refresh_consecutive_failures gauge\n",
            "spike_provider_refresh_consecutive_failures {}\n",
        ),
        env!("CARGO_PKG_VERSION"),
        metrics.uptime_seconds,
        metrics.started_at_unix,
        metrics.revision,
        metrics.connections.live,
        metrics.connections.started_total,
        metrics.connections.finished_total,
        metrics.connections.succeeded_total,
        metrics.connections.failed_total,
        metrics.connections.idle_timeouts_total,
        metrics.connections.kill_requests_total,
        metrics.traffic.upload_bytes_total,
        metrics.traffic.download_bytes_total,
        metrics.traffic.active_upload_bytes,
        metrics.traffic.active_download_bytes,
        metrics.traffic.upload_bytes_per_second,
        metrics.traffic.download_bytes_per_second,
        metrics.dns.cache_entries,
        metrics.dns.stale_cache_entries,
        metrics.dns.refreshing_entries,
        metrics.dns.refresh_successes_total,
        metrics.dns.refresh_failures_total,
        metrics.dns.fake_ip_entries,
        metrics.dns.real_ip_mappings,
        metrics.events.sequence,
        metrics.events.retained,
        metrics.group_tests.queued,
        metrics.group_tests.running,
        metrics.group_tests.completed,
        metrics.group_tests.cancelled,
        metrics.group_tests.failed,
        u8::from(metrics.provider_refresh.enabled),
        u8::from(metrics.provider_refresh.refreshing),
        metrics.provider_refresh.policy_providers,
        metrics.provider_refresh.ruleset_providers,
        metrics.provider_refresh.include_providers,
        metrics.provider_refresh.script_providers,
        metrics.provider_refresh.attempts_total,
        metrics.provider_refresh.successes_total,
        metrics.provider_refresh.failures_total,
        metrics.provider_refresh.consecutive_failures,
    );
    use std::fmt::Write as _;
    let retransmissions = &metrics.smart_tcp_retransmissions;
    let _ = writeln!(
        output,
        concat!(
            "# HELP spike_smart_tcp_retransmission_samples_total Native TCP counter samples used by smart scoring.\n",
            "# TYPE spike_smart_tcp_retransmission_samples_total counter\n",
            "spike_smart_tcp_retransmission_samples_total {}\n",
            "# HELP spike_smart_tcp_retransmitted_segments_total Retransmitted TCP segments observed by smart scoring.\n",
            "# TYPE spike_smart_tcp_retransmitted_segments_total counter\n",
            "spike_smart_tcp_retransmitted_segments_total {}\n",
            "# HELP spike_smart_tcp_segments_out_total Outbound TCP segments covered by smart retransmission samples.\n",
            "# TYPE spike_smart_tcp_segments_out_total counter\n",
            "spike_smart_tcp_segments_out_total {}\n",
            "# HELP spike_smart_tcp_retransmission_unavailable_total Smart connections without a native TCP counter sample.\n",
            "# TYPE spike_smart_tcp_retransmission_unavailable_total counter\n",
            "spike_smart_tcp_retransmission_unavailable_total{{reason=\"unsupported_platform\"}} {}\n",
            "spike_smart_tcp_retransmission_unavailable_total{{reason=\"unsupported_transport\"}} {}\n",
            "spike_smart_tcp_retransmission_unavailable_total{{reason=\"sampling_error\"}} {}",
        ),
        retransmissions.samples_total,
        retransmissions.retransmitted_segments_total,
        retransmissions.segments_out_total,
        retransmissions.unsupported_platform_total,
        retransmissions.unsupported_transport_total,
        retransmissions.sampling_errors_total,
    );
    append_prometheus_histogram(
        &mut output,
        "spike_outbound_connect_duration_seconds",
        "Completed top-level outbound dial latency; successes and failures are included.",
        &metrics.latency.outbound_connect,
    );
    append_prometheus_histogram(
        &mut output,
        "spike_first_remote_byte_duration_seconds",
        "Latency from connection tracking start to the first remote payload byte.",
        &metrics.latency.first_remote_byte,
    );
    append_prometheus_histogram(
        &mut output,
        "spike_group_probe_duration_seconds",
        "Completed group probe latency; successes, failures, and timeouts are included.",
        &metrics.latency.group_probe,
    );
    append_session_pool_metrics(&mut output, &metrics.session_pools);
    append_policy_traffic_metrics(&mut output, &metrics.policy_traffic_totals);
    append_ip_rewrite_metrics(&mut output, &metrics.ip_rewrite);
    output
}

fn append_ip_rewrite_metrics(
    output: &mut String,
    metrics: &crate::runtime::ControlIpRewriteMetrics,
) {
    use std::fmt::Write as _;
    output.push_str(
        "# HELP spike_ip_rewrite_packets_total Matched TUN ingress packets since engine start.\n\
         # TYPE spike_ip_rewrite_packets_total counter\n\
         # HELP spike_ip_rewrite_response_drops_total IP rewrite replies dropped because the egress queue is full.\n\
         # TYPE spike_ip_rewrite_response_drops_total counter\n",
    );
    for (action, count) in [
        ("reflect", metrics.reflect_packets_total),
        ("reject", metrics.reject_packets_total),
        ("drop", metrics.drop_packets_total),
    ] {
        let _ = writeln!(
            output,
            "spike_ip_rewrite_packets_total{{action=\"{action}\"}} {count}"
        );
    }
    let _ = writeln!(
        output,
        "spike_ip_rewrite_response_drops_total {}",
        metrics.response_drops_total
    );
}

fn append_policy_traffic_metrics(
    output: &mut String,
    policies: &[crate::runtime::ControlTrafficRank],
) {
    use std::fmt::Write as _;
    output.push_str(
        "# HELP spike_policy_upload_bytes_total Bytes received from clients per entry policy since engine start.\n\
         # TYPE spike_policy_upload_bytes_total counter\n\
         # HELP spike_policy_download_bytes_total Bytes sent to clients per entry policy since engine start.\n\
         # TYPE spike_policy_download_bytes_total counter\n",
    );
    for policy in policies {
        let label = prometheus_label(&policy.label);
        let _ = writeln!(
            output,
            "spike_policy_upload_bytes_total{{policy=\"{label}\"}} {}",
            policy.upload_bytes
        );
        let _ = writeln!(
            output,
            "spike_policy_download_bytes_total{{policy=\"{label}\"}} {}",
            policy.download_bytes
        );
    }
}

fn append_session_pool_metrics(
    output: &mut String,
    pools: &[crate::runtime::ControlSessionPoolMetrics],
) {
    use std::fmt::Write as _;

    output.push_str(
        "# HELP spike_session_pool_keys Current session pool routing keys.\n\
         # TYPE spike_session_pool_keys gauge\n\
         # HELP spike_session_pool_sessions Current physical sessions retained by a pool.\n\
         # TYPE spike_session_pool_sessions gauge\n\
         # HELP spike_session_pool_active Current sessions with active logical work.\n\
         # TYPE spike_session_pool_active gauge\n\
         # HELP spike_session_pool_capacity_keys Maximum routing keys retained by a pool.\n\
         # TYPE spike_session_pool_capacity_keys gauge\n\
         # HELP spike_session_pool_capacity_sessions_per_key Maximum physical sessions retained per key.\n\
         # TYPE spike_session_pool_capacity_sessions_per_key gauge\n\
         # HELP spike_session_pool_events_total Session pool lifecycle events.\n\
         # TYPE spike_session_pool_events_total counter\n",
    );
    for pool in pools {
        let name = &pool.name;
        let _ = writeln!(
            output,
            "spike_session_pool_keys{{pool=\"{name}\"}} {}",
            pool.keys
        );
        let _ = writeln!(
            output,
            "spike_session_pool_sessions{{pool=\"{name}\"}} {}",
            pool.sessions
        );
        if let Some(active) = pool.active {
            let _ = writeln!(
                output,
                "spike_session_pool_active{{pool=\"{name}\"}} {active}"
            );
        }
        let _ = writeln!(
            output,
            "spike_session_pool_capacity_keys{{pool=\"{name}\"}} {}",
            pool.max_keys
        );
        let _ = writeln!(
            output,
            "spike_session_pool_capacity_sessions_per_key{{pool=\"{name}\"}} {}",
            pool.max_sessions_per_key
        );
        for (event, value) in [
            ("reuse", pool.reuses_total),
            ("miss", pool.misses_total),
            ("created", pool.created_total),
            ("rebuild", pool.rebuilds_total),
            ("eviction", pool.evictions_total),
            ("failure", pool.failures_total),
        ] {
            let _ = writeln!(
                output,
                "spike_session_pool_events_total{{pool=\"{name}\",event=\"{event}\"}} {value}"
            );
        }
        if let Some(reason) = &pool.last_failure {
            let _ = writeln!(
                output,
                "spike_session_pool_last_failure{{pool=\"{name}\",reason=\"{reason}\"}} 1"
            );
        }
    }
}

fn append_prometheus_histogram(
    output: &mut String,
    name: &str,
    help: &str,
    histogram: &crate::runtime::ControlLatencyHistogram,
) {
    use std::fmt::Write as _;

    let _ = writeln!(output, "# HELP {name} {help}");
    let _ = writeln!(output, "# TYPE {name} histogram");
    for bucket in &histogram.buckets {
        let seconds = bucket.upper_bound_ms as f64 / 1_000.0;
        let _ = writeln!(output, "{name}_bucket{{le=\"{seconds}\"}} {}", bucket.count);
    }
    let _ = writeln!(output, "{name}_bucket{{le=\"+Inf\"}} {}", histogram.count);
    let _ = writeln!(output, "{name}_count {}", histogram.count);
    let _ = writeln!(
        output,
        "{name}_sum {}",
        histogram.sum_microseconds as f64 / 1_000_000.0
    );
}

async fn control_connections(
    State(state): State<ControlApiState>,
    RawQuery(query): RawQuery,
) -> Response {
    let recent_after = query
        .as_deref()
        .and_then(|query| query_param(query, "recent_after"));
    control_json(
        StatusCode::OK,
        state.plane.connections_after(recent_after).await,
    )
}

async fn control_http_capture_status(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.http_capture_status().await)
}

async fn control_http_capture_records(
    State(state): State<ControlApiState>,
    RawQuery(query): RawQuery,
) -> Response {
    let query = query.as_deref().unwrap_or_default();
    if let Some(after) = query_param(query, "after").and_then(|value| value.parse::<u64>().ok()) {
        let limit = query_param(query, "limit")
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or(200);
        control_json(
            StatusCode::OK,
            state.plane.http_capture_records_after(after, limit).await,
        )
    } else {
        control_json(StatusCode::OK, state.plane.http_capture_records().await)
    }
}

async fn control_http_capture_record(
    State(state): State<ControlApiState>,
    AxumPath(id): AxumPath<u64>,
) -> Response {
    match state.plane.http_capture_record(id).await {
        Some(record) => control_json(StatusCode::OK, record),
        None => control_error(StatusCode::NOT_FOUND, "HTTP capture record not found"),
    }
}

async fn control_http_capture_configure(
    State(state): State<ControlApiState>,
    body: Bytes,
) -> Response {
    let settings = match serde_json::from_slice::<crate::runtime::ControlHttpCaptureSettings>(&body)
    {
        Ok(settings) => settings,
        Err(_) => {
            return control_error(
                StatusCode::BAD_REQUEST,
                "invalid HTTP capture settings JSON",
            );
        }
    };
    match state.plane.configure_http_capture(settings).await {
        Ok(status) => control_json(StatusCode::OK, status),
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn control_http_capture_clear(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.clear_http_capture().await)
}

async fn control_events(
    State(state): State<ControlApiState>,
    RawQuery(query): RawQuery,
) -> Response {
    let query = ControlEventQuery::parse(query.as_deref());
    control_json(
        StatusCode::OK,
        state.plane.events.snapshot_filtered(
            state
                .plane
                .events
                .resolve_cursor(query.after, query.namespace.as_deref())
                .0,
            query.limit,
            query.kind.as_deref(),
            query.category.as_deref(),
            query.severity.as_deref(),
        ),
    )
}

async fn control_logs(State(state): State<ControlApiState>, RawQuery(query): RawQuery) -> Response {
    let query = ControlEventQuery::parse(query.as_deref());
    control_json(
        StatusCode::OK,
        state.plane.events.logs(
            state
                .plane
                .events
                .resolve_cursor(query.after, query.namespace.as_deref())
                .0,
            query.limit,
        ),
    )
}

async fn control_event_stream(
    State(state): State<ControlApiState>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let mut query = ControlEventQuery::parse(query.as_deref());
    query.apply_last_event_id(&headers);
    control_stream(
        Arc::clone(&state.plane.events),
        query.after,
        query.namespace.as_deref(),
        query.kind,
        ControlStreamMode::Events,
    )
}

async fn control_log_stream(
    State(state): State<ControlApiState>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let mut query = ControlEventQuery::parse(query.as_deref());
    query.apply_last_event_id(&headers);
    control_stream(
        Arc::clone(&state.plane.events),
        query.after,
        query.namespace.as_deref(),
        Some("log".to_string()),
        ControlStreamMode::Logs,
    )
}

#[derive(Debug)]
struct ControlEventQuery {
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

#[derive(Clone, Copy)]
enum ControlStreamMode {
    Events,
    Logs,
}

struct ControlStreamState {
    receiver: tokio::sync::broadcast::Receiver<Arc<crate::runtime::ControlEvent>>,
    floor: u64,
    kind: Option<String>,
    mode: ControlStreamMode,
}

fn control_stream(
    events: Arc<RuntimeEventLog>,
    after: u64,
    namespace: Option<&str>,
    kind: Option<String>,
    mode: ControlStreamMode,
) -> Response {
    let receiver = events.subscribe();
    let (after, reset) = events.resolve_cursor(after, namespace);
    let snapshot = events.stream_snapshot(after, MAX_CONTROL_EVENT_LIMIT, kind.as_deref());
    let hello = Ok::<_, Infallible>(
        SseEvent::default().event("stream").data(
            serde_json::json!({
                "event_namespace": events.namespace(),
                "resume_after": after,
                "sequence": snapshot.sequence,
                "reset": reset,
            })
            .to_string(),
        ),
    );
    let floor = after.max(snapshot.sequence);
    let gap = snapshot.truncated.then(|| {
        Ok::<_, Infallible>(
            SseEvent::default().event("gap").data(
                serde_json::json!({
                    "resume_after": after,
                    "oldest_sequence": snapshot.oldest_sequence,
                    "sequence": snapshot.sequence,
                    "reason": "history_evicted",
                })
                .to_string(),
            ),
        )
    });
    let backlog = snapshot
        .events
        .into_iter()
        .filter_map(move |event| sse_event(&event, mode))
        .map(Ok::<_, Infallible>);
    let live = stream::unfold(
        ControlStreamState {
            receiver,
            floor,
            kind,
            mode,
        },
        |mut state| async move {
            loop {
                match state.receiver.recv().await {
                    Ok(event) => {
                        if event.sequence <= state.floor {
                            continue;
                        }
                        state.floor = event.sequence;
                        if state.kind.as_deref().is_some_and(|kind| event.kind != kind) {
                            continue;
                        }
                        if let Some(event) = sse_event(&event, state.mode) {
                            return Some((Ok::<_, Infallible>(event), state));
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(missed)) => {
                        let gap = SseEvent::default().event("gap").data(
                            serde_json::json!({
                                "missed": missed,
                                "resume_after": state.floor,
                            })
                            .to_string(),
                        );
                        return Some((Ok::<_, Infallible>(gap), state));
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
                }
            }
        },
    );
    Sse::new(
        stream::iter([hello])
            .chain(stream::iter(gap))
            .chain(stream::iter(backlog))
            .chain(live),
    )
    .keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("keep-alive"),
    )
    .into_response()
}

fn sse_event(event: &crate::runtime::ControlEvent, mode: ControlStreamMode) -> Option<SseEvent> {
    let id = event.sequence.to_string();
    match mode {
        ControlStreamMode::Events => Some(
            SseEvent::default()
                .event(event.kind.clone())
                .id(id)
                .data(serde_json::to_string(event).ok()?),
        ),
        ControlStreamMode::Logs => {
            let entry = crate::runtime::control::events::control_log_entry_from_event(event)?;
            Some(
                SseEvent::default()
                    .event("log")
                    .id(id)
                    .data(serde_json::to_string(&entry).ok()?),
            )
        }
    }
}

async fn control_connection_kill(
    State(state): State<ControlApiState>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let Ok(id) = id.parse::<u64>() else {
        return control_error(StatusCode::BAD_REQUEST, "invalid connection id");
    };
    match state.plane.terminate_connection(id).await {
        Ok(kill) => control_json(StatusCode::OK, kill),
        Err(error) => control_error(StatusCode::NOT_FOUND, format!("{error:#}")),
    }
}

async fn control_groups(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.list_groups().await)
}

async fn control_dns_query(State(state): State<ControlApiState>, body: Bytes) -> Response {
    let value = match parse_json_value(&body) {
        Ok(value) => value,
        Err(error) => return control_error(StatusCode::BAD_REQUEST, error),
    };
    let Some(name) = value.get("name").and_then(|value| value.as_str()) else {
        return control_error(StatusCode::BAD_REQUEST, "name must be a string");
    };
    let qtype_name = match value.get("qtype") {
        Some(value) => match value.as_str() {
            Some(value) => value,
            None => return control_error(StatusCode::BAD_REQUEST, "qtype must be a string"),
        },
        None => "A",
    };
    let qtype = if qtype_name.eq_ignore_ascii_case("A") {
        1
    } else if qtype_name.eq_ignore_ascii_case("AAAA") {
        28
    } else if qtype_name.eq_ignore_ascii_case("ALL") {
        0
    } else {
        return control_error(StatusCode::BAD_REQUEST, "qtype must be A, AAAA, or ALL");
    };
    let client_mode = match value.get("client") {
        Some(value) => match value.as_bool() {
            Some(value) => value,
            None => return control_error(StatusCode::BAD_REQUEST, "client must be a boolean"),
        },
        None => false,
    };
    let interface = match value.get("interface") {
        Some(serde_json::Value::Null) => None,
        Some(value) => match value.as_str() {
            Some(value) => Some(value),
            None => return control_error(StatusCode::BAD_REQUEST, "interface must be a string"),
        },
        None => None,
    };
    match state
        .plane
        .query_dns(name, qtype, client_mode, interface)
        .await
    {
        Ok(query) => control_json(StatusCode::OK, query),
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn control_geoip_lookup(State(state): State<ControlApiState>, body: Bytes) -> Response {
    let request = match serde_json::from_slice::<crate::runtime::ControlGeoIpLookupRequest>(&body) {
        Ok(request) => request,
        Err(_) => return control_error(StatusCode::BAD_REQUEST, "invalid GeoIP lookup JSON"),
    };
    control_json(StatusCode::OK, state.plane.geoip_lookup(request.ip))
}

async fn surge_geoip_lookup(
    State(state): State<ControlApiState>,
    RawQuery(query): RawQuery,
) -> Response {
    let query = parse_http_api_query(query.as_deref());
    let Some(ip) = query.get("ip") else {
        return control_error(StatusCode::BAD_REQUEST, "ip is required");
    };
    match state.plane.surge_geoip_lookup(ip) {
        Ok(value) => control_json(StatusCode::OK, value),
        Err(error) => control_error(StatusCode::BAD_REQUEST, error.to_string()),
    }
}

async fn control_geodata_update(State(state): State<ControlApiState>, body: Bytes) -> Response {
    let request = match serde_json::from_slice::<crate::runtime::ControlGeodataUpdateRequest>(&body)
    {
        Ok(request) => request,
        Err(_) => return control_error(StatusCode::BAD_REQUEST, "invalid geodata update JSON"),
    };
    match state.plane.update_geodata(request.database).await {
        Ok(reload) => control_json(StatusCode::OK, reload),
        Err(error) => control_error(StatusCode::INTERNAL_SERVER_ERROR, format!("{error:#}")),
    }
}

async fn control_virtual_ip_lookup(State(state): State<ControlApiState>, body: Bytes) -> Response {
    let request =
        match serde_json::from_slice::<crate::runtime::ControlVirtualIpLookupRequest>(&body) {
            Ok(request) => request,
            Err(_) => {
                return control_error(StatusCode::BAD_REQUEST, "invalid virtual IP lookup JSON");
            }
        };
    match state.plane.virtual_ip_lookup(&request.query).await {
        Ok(result) => control_json(StatusCode::OK, result),
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn control_http_probe(State(state): State<ControlApiState>, body: Bytes) -> Response {
    let request = match serde_json::from_slice::<crate::runtime::ControlHttpProbeRequest>(&body) {
        Ok(request) => request,
        Err(_) => return control_error(StatusCode::BAD_REQUEST, "invalid HTTP probe JSON"),
    };
    match state.plane.http_probe(request).await {
        Ok(result) => control_json(StatusCode::OK, result),
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn control_profiles(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.surge_profile_list().await)
}

async fn control_profiles_current(
    State(state): State<ControlApiState>,
    RawQuery(query): RawQuery,
) -> Response {
    let query = parse_http_api_query(query.as_deref());
    match state.plane.surge_current_profile(&query).await {
        Ok(value) => {
            if value.get("error").and_then(Value::as_str).is_some() {
                control_json(StatusCode::BAD_REQUEST, value)
            } else {
                control_json(StatusCode::OK, value)
            }
        }
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn control_profiles_check(State(state): State<ControlApiState>, body: Bytes) -> Response {
    let request = match serde_json::from_slice::<serde_json::Value>(&body) {
        Ok(request) => request,
        Err(_) => return control_error(StatusCode::BAD_REQUEST, "invalid profile check JSON"),
    };
    let value = state.plane.surge_profile_check(&request).await;
    if value.get("error").and_then(Value::as_str).is_some() {
        control_json(StatusCode::BAD_REQUEST, value)
    } else {
        control_json(StatusCode::OK, value)
    }
}

async fn control_profiles_switch(State(state): State<ControlApiState>, body: Bytes) -> Response {
    let request = match serde_json::from_slice::<serde_json::Value>(&body) {
        Ok(request) => request,
        Err(_) => return control_error(StatusCode::BAD_REQUEST, "invalid profile switch JSON"),
    };
    match state.plane.surge_profile_switch(&request).await {
        Ok(value) => {
            if value.get("error").and_then(Value::as_str).is_some() {
                control_json(StatusCode::BAD_REQUEST, value)
            } else {
                control_json(StatusCode::OK, value)
            }
        }
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn control_managed_profile_update(State(state): State<ControlApiState>) -> Response {
    let result = state.plane.refresh_managed_profile(true).await;
    managed_profile_update_response(result, state.plane.current().revision)
}

fn managed_profile_update_response(result: Result<bool>, revision: u64) -> Response {
    match result {
        Ok(true) => control_json(
            StatusCode::OK,
            serde_json::json!({"updated": true, "revision": revision}),
        ),
        Ok(false) => control_error(StatusCode::BAD_REQUEST, "active profile is not managed"),
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn control_dns_cache(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.dns_cache().await)
}

async fn control_dns_delay(State(state): State<ControlApiState>) -> Response {
    let value = state.plane.surge_dns_delay().await;
    if value.get("error").and_then(Value::as_str).is_some() {
        control_json(StatusCode::BAD_REQUEST, value)
    } else {
        control_json(StatusCode::OK, value)
    }
}

async fn control_modules(State(state): State<ControlApiState>) -> Response {
    let value = state.plane.surge_modules();
    if value.get("error").and_then(Value::as_str).is_some() {
        control_json(StatusCode::BAD_REQUEST, value)
    } else {
        control_json(StatusCode::OK, value)
    }
}

async fn control_modules_update(State(state): State<ControlApiState>, body: Bytes) -> Response {
    let request = match serde_json::from_slice::<serde_json::Value>(&body) {
        Ok(request) => request,
        Err(_) => return control_error(StatusCode::BAD_REQUEST, "invalid module update JSON"),
    };
    match state.plane.surge_modules_update(&request).await {
        Ok(value) => {
            if value.get("error").and_then(Value::as_str).is_some() {
                control_json(StatusCode::BAD_REQUEST, value)
            } else {
                control_json(StatusCode::OK, value)
            }
        }
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn control_module_updates(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.module_update_tasks())
}

async fn control_module_source(State(state): State<ControlApiState>, body: Bytes) -> Response {
    let request = match serde_json::from_slice::<Value>(&body) {
        Ok(request) => request,
        Err(_) => return control_error(StatusCode::BAD_REQUEST, "invalid module source request"),
    };
    match state.plane.read_module_source(&request).await {
        Ok(value) => control_json(StatusCode::OK, value),
        Err(_) => control_error(
            StatusCode::BAD_REQUEST,
            "module source is unavailable or active profile changed",
        ),
    }
}

async fn control_module_update_start(
    State(state): State<ControlApiState>,
    body: Bytes,
) -> Response {
    let request =
        match serde_json::from_slice::<spike_control_types::ControlModuleUpdateRequest>(&body) {
            Ok(request) => request,
            Err(_) => {
                return control_error(StatusCode::BAD_REQUEST, "invalid module update request");
            }
        };
    match state.plane.start_module_update(request) {
        Ok(task) => control_json(StatusCode::ACCEPTED, task),
        Err(error) => {
            use super::module_tasks::StartError;
            let (status, message) = match error {
                StartError::Invalid => (
                    StatusCode::BAD_REQUEST,
                    "invalid module operation ID or changes",
                ),
                StartError::Namespace => (
                    StatusCode::CONFLICT,
                    "module task namespace changed; request not accepted",
                ),
                StartError::Identity => (
                    StatusCode::CONFLICT,
                    "module operation ID already belongs to different changes",
                ),
                StartError::Busy => (
                    StatusCode::CONFLICT,
                    "module update busy; request not accepted",
                ),
            };
            control_error(status, message)
        }
    }
}

async fn control_module_update_task(
    State(state): State<ControlApiState>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    match state
        .plane
        .module_update_tasks()
        .tasks
        .into_iter()
        .find(|task| task.id == id)
    {
        Some(task) => control_json(StatusCode::OK, task),
        None => control_error(StatusCode::NOT_FOUND, "module update task is not retained"),
    }
}

async fn control_dns_flush(State(state): State<ControlApiState>) -> Response {
    match state.plane.flush_dns().await {
        Ok(flushed) => control_json(StatusCode::OK, flushed),
        Err(error) => control_error(StatusCode::INTERNAL_SERVER_ERROR, format!("{error:#}")),
    }
}

async fn control_stop(State(state): State<ControlApiState>) -> Json<Value> {
    Json(state.plane.request_stop())
}

async fn control_reload(State(state): State<ControlApiState>) -> Response {
    match state.plane.reload().await {
        Ok(reload) => control_json(StatusCode::OK, reload),
        Err(error) => control_error(StatusCode::INTERNAL_SERVER_ERROR, format!("{error:#}")),
    }
}

async fn control_network_context(State(state): State<ControlApiState>, body: Bytes) -> Response {
    let network = match serde_json::from_slice::<crate::profile::SubnetNetwork>(&body) {
        Ok(network) => network,
        Err(_) => return control_error(StatusCode::BAD_REQUEST, "invalid network context"),
    };
    match state.plane.set_network_context(Some(network)).await {
        Ok(status) => control_json(StatusCode::OK, status),
        Err(_) => control_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "network context activation failed",
        ),
    }
}

async fn control_network_context_reset(State(state): State<ControlApiState>) -> Response {
    match state.plane.set_network_context(None).await {
        Ok(status) => control_json(StatusCode::OK, status),
        Err(_) => control_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "network context activation failed",
        ),
    }
}

async fn control_reload_preview(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.preview_reload().await)
}

async fn control_providers(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.list_providers())
}

async fn surge_external_resources(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.surge_external_resources())
}

async fn surge_external_resources_update(
    State(state): State<ControlApiState>,
    body: Bytes,
) -> Response {
    let body = match parse_json_value(&body) {
        Ok(body) => body,
        Err(error) => return control_error(StatusCode::BAD_REQUEST, error),
    };
    let key = match super::external_resources::resource_key(&body) {
        Ok(key) => key,
        Err(error) => return control_error(StatusCode::BAD_REQUEST, error),
    };
    match state.plane.surge_external_resources_update(key).await {
        Ok(value) => control_json(StatusCode::OK, value),
        Err(error @ ProviderRefreshRequestError::NotFound) => {
            provider_refresh_error(StatusCode::BAD_REQUEST, error)
        }
        Err(error @ ProviderRefreshRequestError::Disabled) => {
            provider_refresh_error(StatusCode::CONFLICT, error)
        }
        Err(ProviderRefreshRequestError::Failed(error)) => {
            control_error(StatusCode::INTERNAL_SERVER_ERROR, format!("{error:#}"))
        }
    }
}

async fn control_provider_refresh(State(state): State<ControlApiState>, body: Bytes) -> Response {
    let request = match parse_provider_refresh_request(&body) {
        Ok(id) => id,
        Err(error) => return control_error(StatusCode::BAD_REQUEST, error),
    };
    match state
        .plane
        .force_refresh_provider_request(request, None, false)
        .await
    {
        Ok(refreshed) => control_json(StatusCode::OK, refreshed),
        Err(error @ ProviderRefreshRequestError::Disabled) => {
            provider_refresh_error(StatusCode::CONFLICT, error)
        }
        Err(error @ ProviderRefreshRequestError::NotFound) => {
            provider_refresh_error(StatusCode::NOT_FOUND, error)
        }
        Err(ProviderRefreshRequestError::Failed(error)) => {
            control_error(StatusCode::INTERNAL_SERVER_ERROR, format!("{error:#}"))
        }
    }
}

async fn control_provider_refresh_start(
    State(state): State<ControlApiState>,
    body: Bytes,
) -> Response {
    let request = match parse_provider_refresh_request(&body) {
        Ok(id) => id,
        Err(error) => return control_error(StatusCode::BAD_REQUEST, error),
    };
    match state.plane.start_provider_refresh_request(request) {
        Ok(task) => control_json(StatusCode::ACCEPTED, task),
        Err(error @ ProviderRefreshRequestError::Disabled) => {
            provider_refresh_error(StatusCode::CONFLICT, error)
        }
        Err(error @ ProviderRefreshRequestError::NotFound) => {
            provider_refresh_error(StatusCode::NOT_FOUND, error)
        }
        Err(ProviderRefreshRequestError::Failed(error)) => {
            control_error(StatusCode::INTERNAL_SERVER_ERROR, format!("{error:#}"))
        }
    }
}

async fn control_provider_refresh_task(
    State(state): State<ControlApiState>,
    AxumPath(id): AxumPath<u64>,
) -> Response {
    match state.plane.provider_refresh_task(id) {
        Some(task) => control_json(StatusCode::OK, task),
        None => coded_control_error(
            StatusCode::NOT_FOUND,
            "provider refresh task not found",
            Some(ProviderRefreshTaskNotFound::CODE),
        ),
    }
}

fn parse_provider_refresh_request(
    body: &[u8],
) -> std::result::Result<crate::runtime::ControlProviderRefreshRequest, String> {
    if body.is_empty() {
        return Ok(Default::default());
    }
    serde_json::from_slice(body).map_err(|_| "invalid resource refresh request".into())
}

async fn control_group_select(
    State(state): State<ControlApiState>,
    AxumPath(name): AxumPath<String>,
    RawQuery(query): RawQuery,
    body: Bytes,
) -> Response {
    let retest_active = match serde_json::from_slice::<Value>(&body) {
        Ok(value) => match parse_retest_active(&value) {
            Ok(retest_active) => retest_active,
            Err(error) => return control_error(StatusCode::BAD_REQUEST, error),
        },
        Err(_) => true,
    };
    let member = parse_member_body(&body).or_else(|| {
        query
            .as_deref()
            .and_then(|query| query_param(query, "member"))
            .map(ToOwned::to_owned)
    });
    let Some(member) = member else {
        return control_error(StatusCode::BAD_REQUEST, "missing member");
    };
    match state
        .plane
        .select_group_with_options(&name, &member, retest_active)
        .await
    {
        Ok(selection) => control_json(StatusCode::OK, selection),
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn control_group_clear_selection(
    State(state): State<ControlApiState>,
    AxumPath(name): AxumPath<String>,
    body: Bytes,
) -> Response {
    let retest_active = if body.is_empty() {
        true
    } else {
        let value = match parse_json_value(&body) {
            Ok(value) => value,
            Err(error) => return control_error(StatusCode::BAD_REQUEST, error),
        };
        match parse_retest_active(&value) {
            Ok(retest_active) => retest_active,
            Err(error) => return control_error(StatusCode::BAD_REQUEST, error),
        }
    };
    match state
        .plane
        .clear_group_selection_with_options(&name, retest_active)
        .await
    {
        Ok(selection) => control_json(StatusCode::OK, selection),
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn control_group_test(State(state): State<ControlApiState>, body: Bytes) -> Response {
    let value = match parse_json_value(&body) {
        Ok(value) => value,
        Err(error) => return control_error(StatusCode::BAD_REQUEST, error),
    };
    let group = value
        .get("group")
        .and_then(|value| value.as_str())
        .unwrap_or("");
    let member = value.get("member").and_then(|value| value.as_str());
    if group.is_empty() {
        return control_error(StatusCode::BAD_REQUEST, "missing group");
    }
    match state.plane.test_group(group, member).await {
        Ok(test) => control_json(StatusCode::OK, test),
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn control_group_test_start(State(state): State<ControlApiState>, body: Bytes) -> Response {
    let value = match parse_json_value(&body) {
        Ok(value) => value,
        Err(error) => return control_error(StatusCode::BAD_REQUEST, error),
    };
    let group = value
        .get("group")
        .and_then(|value| value.as_str())
        .unwrap_or("");
    let member = value.get("member").and_then(|value| value.as_str());
    if group.is_empty() {
        return control_error(StatusCode::BAD_REQUEST, "missing group");
    }
    match state.plane.start_group_test(group, member).await {
        Ok(task) => control_json(StatusCode::ACCEPTED, task),
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn control_group_test_tasks(
    State(state): State<ControlApiState>,
    RawQuery(query): RawQuery,
) -> Response {
    let limit = query
        .as_deref()
        .and_then(|query| query_param(query, "limit"))
        .and_then(|value| value.parse().ok())
        .unwrap_or(DEFAULT_GROUP_TEST_TASK_LIMIT)
        .clamp(1, MAX_GROUP_TEST_TASK_LIMIT);
    control_json(StatusCode::OK, state.plane.group_test_tasks(limit))
}

async fn control_group_test_task(
    State(state): State<ControlApiState>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let Ok(id) = id.parse::<u64>() else {
        return control_error(StatusCode::BAD_REQUEST, "invalid group test task id");
    };
    match state.plane.group_test_task(id) {
        Some(task) => control_json(StatusCode::OK, task),
        None => control_error(
            StatusCode::NOT_FOUND,
            format!("group test task {id} was not found"),
        ),
    }
}

async fn control_group_test_cancel(
    State(state): State<ControlApiState>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let Ok(id) = id.parse::<u64>() else {
        return control_error(StatusCode::BAD_REQUEST, "invalid group test task id");
    };
    match state.plane.cancel_group_test(id) {
        Some(task) => control_json(StatusCode::OK, task),
        None => control_error(
            StatusCode::NOT_FOUND,
            format!("group test task {id} was not found"),
        ),
    }
}

async fn control_throughput_test_start(
    State(state): State<ControlApiState>,
    body: Bytes,
) -> Response {
    let request =
        match serde_json::from_slice::<crate::runtime::ControlThroughputTestRequest>(&body) {
            Ok(request) => request,
            Err(_) => {
                return control_error(StatusCode::BAD_REQUEST, "invalid throughput test JSON");
            }
        };
    match state.plane.start_throughput_test(request) {
        Ok(task) => control_json(StatusCode::ACCEPTED, task),
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn control_throughput_test_tasks(
    State(state): State<ControlApiState>,
    RawQuery(query): RawQuery,
) -> Response {
    let limit = query
        .as_deref()
        .and_then(|query| query_param(query, "limit"))
        .and_then(|value| value.parse().ok())
        .unwrap_or(20);
    control_json(StatusCode::OK, state.plane.throughput_tests(limit))
}

async fn control_throughput_test_task(
    State(state): State<ControlApiState>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let Ok(id) = id.parse::<u64>() else {
        return control_error(StatusCode::BAD_REQUEST, "invalid throughput test id");
    };
    match state.plane.throughput_test(id) {
        Some(task) => control_json(StatusCode::OK, task),
        None => control_error(
            StatusCode::NOT_FOUND,
            format!("throughput test {id} was not found"),
        ),
    }
}

async fn control_throughput_test_cancel(
    State(state): State<ControlApiState>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let Ok(id) = id.parse::<u64>() else {
        return control_error(StatusCode::BAD_REQUEST, "invalid throughput test id");
    };
    match state.plane.cancel_throughput_test(id) {
        Some(task) => control_json(StatusCode::OK, task),
        None => control_error(
            StatusCode::NOT_FOUND,
            format!("throughput test {id} was not found"),
        ),
    }
}

pub(super) fn spike_outbound_mode(mode: crate::runtime::router::OutboundMode) -> &'static str {
    match mode {
        crate::runtime::router::OutboundMode::Direct => "direct",
        crate::runtime::router::OutboundMode::Global => "proxy",
        crate::runtime::router::OutboundMode::Rule => "rule",
    }
}

pub(super) fn parse_spike_outbound_mode(
    value: &str,
) -> Option<crate::runtime::router::OutboundMode> {
    match value.trim().to_ascii_lowercase().as_str() {
        "direct" => Some(crate::runtime::router::OutboundMode::Direct),
        "proxy" | "global" => Some(crate::runtime::router::OutboundMode::Global),
        "rule" => Some(crate::runtime::router::OutboundMode::Rule),
        _ => None,
    }
}

fn spike_feature_enabled(state: &ControlApiState, name: &str) -> Option<bool> {
    let snap = state.plane.current();
    match name {
        "mitm" => Some(snap.http_inspect.mitm.is_some()),
        "rewrite" => Some(
            !snap.http_inspect.rewrite.url.is_empty()
                || !snap.http_inspect.rewrite.headers.is_empty()
                || !snap.http_inspect.body.is_empty()
                || !snap.http_inspect.map_local.is_empty(),
        ),
        "scripting" => Some(!snap.scripts.definitions().is_empty()),
        "capture" => state
            .plane
            .readiness()
            .checks
            .iter()
            .find(|check| check.name == "capture")
            .and_then(|check| check.expected)
            .map(|expected| expected > 0),
        "system_proxy" | "enhanced_mode" => Some(false),
        _ => None,
    }
}

async fn spike_feature(
    State(state): State<ControlApiState>,
    AxumPath(name): AxumPath<String>,
) -> Response {
    match spike_feature_enabled(&state, &name) {
        Some(enabled) => control_json(StatusCode::OK, serde_json::json!({ "enabled": enabled })),
        None => control_error(
            StatusCode::NOT_FOUND,
            format!("feature `{name}` is not mapped"),
        ),
    }
}

async fn spike_feature_set(
    State(state): State<ControlApiState>,
    AxumPath(name): AxumPath<String>,
    body: Bytes,
) -> Response {
    let request = match parse_json_value(&body) {
        Ok(value) => value,
        Err(error) => return control_error(StatusCode::BAD_REQUEST, error),
    };
    let Some(requested) = request.get("enabled").and_then(|value| value.as_bool()) else {
        return control_error(StatusCode::BAD_REQUEST, "enabled must be a boolean");
    };
    let Some(enabled) = spike_feature_enabled(&state, &name) else {
        return control_error(
            StatusCode::NOT_FOUND,
            format!("feature `{name}` is not mapped"),
        );
    };
    if requested != enabled {
        return control_error(
            StatusCode::BAD_REQUEST,
            format!("feature `{name}` cannot be toggled through the /spike API"),
        );
    }
    control_json(StatusCode::OK, serde_json::json!({ "enabled": enabled }))
}

async fn spike_outbound(State(state): State<ControlApiState>) -> Response {
    let outbound = state.plane.outbound();
    control_json(
        StatusCode::OK,
        serde_json::json!({ "mode": spike_outbound_mode(outbound.mode) }),
    )
}

async fn spike_outbound_set(State(state): State<ControlApiState>, body: Bytes) -> Response {
    let request = match parse_json_value(&body) {
        Ok(value) => value,
        Err(error) => return control_error(StatusCode::BAD_REQUEST, error),
    };
    let Some(mode) = request
        .get("mode")
        .and_then(|value| value.as_str())
        .and_then(parse_spike_outbound_mode)
    else {
        return control_error(
            StatusCode::BAD_REQUEST,
            "mode must be direct, proxy, or rule",
        );
    };
    let policy = request
        .get("policy")
        .and_then(|value| value.as_str())
        .map(str::to_owned);
    match state
        .plane
        .set_outbound(crate::runtime::ControlOutboundRequest { mode, policy })
        .await
    {
        Ok(outbound) => control_json(
            StatusCode::OK,
            serde_json::json!({ "mode": spike_outbound_mode(outbound.mode) }),
        ),
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn spike_outbound_global(State(state): State<ControlApiState>) -> Response {
    let outbound = state.plane.outbound();
    control_json(
        StatusCode::OK,
        serde_json::json!({ "policy": outbound.global_policy }),
    )
}

async fn spike_outbound_global_set(State(state): State<ControlApiState>, body: Bytes) -> Response {
    let request = match parse_json_value(&body) {
        Ok(value) => value,
        Err(error) => return control_error(StatusCode::BAD_REQUEST, error),
    };
    let Some(policy) = request
        .get("policy")
        .and_then(|value| value.as_str())
        .map(str::to_owned)
    else {
        return control_error(StatusCode::BAD_REQUEST, "policy is required");
    };
    match state
        .plane
        .set_outbound(crate::runtime::ControlOutboundRequest {
            mode: crate::runtime::router::OutboundMode::Global,
            policy: Some(policy),
        })
        .await
    {
        Ok(outbound) => control_json(
            StatusCode::OK,
            serde_json::json!({ "policy": outbound.global_policy }),
        ),
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn spike_policies(
    State(state): State<ControlApiState>,
    RawQuery(query): RawQuery,
) -> Response {
    let query = parse_http_api_query(query.as_deref());
    let include_external = super::context::http_api_flag(query.get("include_external").cloned());
    control_json(
        StatusCode::OK,
        state.plane.policies_http_api(include_external).await,
    )
}

async fn spike_policy_groups(State(state): State<ControlApiState>) -> Response {
    let groups = state.plane.list_groups().await;
    let policy_groups = groups
        .groups
        .into_iter()
        .map(|group| {
            serde_json::json!({
                "name": group.name,
                "type": group.kind,
                "policies": group.members,
                "policy": group.selected,
                "hidden": group.hidden,
            })
        })
        .collect::<Vec<_>>();
    control_json(
        StatusCode::OK,
        serde_json::json!({ "policy_groups": policy_groups }),
    )
}

async fn spike_policy_group_select(
    State(state): State<ControlApiState>,
    RawQuery(query): RawQuery,
) -> Response {
    let query = query.unwrap_or_default();
    let Some(group_name) = query_param(&query, "group_name") else {
        return control_error(StatusCode::BAD_REQUEST, "group_name is required");
    };
    let Some(selected) = state.plane.selected_group_member(group_name).await else {
        return control_error(
            StatusCode::NOT_FOUND,
            format!("group `{group_name}` was not found"),
        );
    };
    control_json(StatusCode::OK, serde_json::json!({ "policy": selected }))
}

async fn spike_policy_group_select_set(
    State(state): State<ControlApiState>,
    body: Bytes,
) -> Response {
    let request = match parse_json_value(&body) {
        Ok(value) => value,
        Err(error) => return control_error(StatusCode::BAD_REQUEST, error),
    };
    let group = request
        .get("group_name")
        .and_then(|value| value.as_str())
        .unwrap_or("");
    let policy = request
        .get("policy")
        .and_then(|value| value.as_str())
        .unwrap_or("");
    if group.is_empty() || policy.is_empty() {
        return control_error(
            StatusCode::BAD_REQUEST,
            "group_name and policy are required",
        );
    }
    match state.plane.select_group(group, policy).await {
        Ok(selection) => control_json(
            StatusCode::OK,
            serde_json::json!({ "policy": selection.member }),
        ),
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn surge_policy_detail(
    State(state): State<ControlApiState>,
    RawQuery(query): RawQuery,
) -> Response {
    let query = parse_http_api_query(query.as_deref());
    let Some(policy_name) = query.get("policy_name") else {
        return control_error(StatusCode::BAD_REQUEST, "policy_name is required");
    };
    let value = state.plane.surge_policy_detail(policy_name).await;
    let status = if value.get("ok") == Some(&Value::Bool(false)) {
        StatusCode::NOT_FOUND
    } else {
        StatusCode::OK
    };
    control_json(status, value)
}

async fn surge_policy_group_test_results(State(state): State<ControlApiState>) -> Response {
    control_json(
        StatusCode::OK,
        state.plane.surge_policy_group_test_results().await,
    )
}

async fn surge_policy_group_test(State(state): State<ControlApiState>, body: Bytes) -> Response {
    let request = match parse_json_value(&body) {
        Ok(value) => value,
        Err(error) => return control_error(StatusCode::BAD_REQUEST, error),
    };
    let group = request
        .get("group_name")
        .and_then(Value::as_str)
        .unwrap_or("");
    if group.is_empty() {
        return control_error(StatusCode::BAD_REQUEST, "group_name is required");
    }
    let value = state.plane.surge_policy_group_test(group).await;
    let status = if value.get("ok") == Some(&Value::Bool(false)) {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::OK
    };
    control_json(status, value)
}

async fn surge_requests_recent(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.surge_requests(false).await)
}

async fn surge_requests_active(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.surge_requests(true).await)
}

async fn surge_requests_kill(State(state): State<ControlApiState>, body: Bytes) -> Response {
    let request = match parse_json_value(&body) {
        Ok(value) => value,
        Err(error) => return control_error(StatusCode::BAD_REQUEST, error),
    };
    let Some(id) = request.get("id").and_then(Value::as_u64) else {
        return control_error(StatusCode::BAD_REQUEST, "id is required");
    };
    let value = state.plane.surge_request_kill(id).await;
    let status = if value.get("ok") == Some(&Value::Bool(false)) {
        StatusCode::NOT_FOUND
    } else {
        StatusCode::OK
    };
    control_json(status, value)
}

async fn surge_events(State(state): State<ControlApiState>, RawQuery(query): RawQuery) -> Response {
    let query = parse_http_api_query(query.as_deref());
    control_json(StatusCode::OK, state.plane.surge_events(&query))
}

async fn surge_rules(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.surge_rules())
}

async fn surge_traffic(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.surge_traffic().await)
}

async fn surge_log_level(State(state): State<ControlApiState>, body: Bytes) -> Response {
    let request = match parse_json_value(&body) {
        Ok(value) => value,
        Err(error) => return control_error(StatusCode::BAD_REQUEST, error),
    };
    let Some(level) = request.get("level").and_then(Value::as_str) else {
        return control_error(StatusCode::BAD_REQUEST, "level is required");
    };
    let value = state.plane.surge_log_level(level);
    let status = if value.get("ok") == Some(&Value::Bool(false)) {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::OK
    };
    control_json(status, value)
}

async fn surge_unsupported() -> Response {
    control_json(
        StatusCode::NOT_IMPLEMENTED,
        surge_unsupported_value("this official Surge HTTP API endpoint is not mapped by Spike"),
    )
}

async fn control_select(State(state): State<ControlApiState>, body: Bytes) -> Response {
    let value = match parse_json_value(&body) {
        Ok(value) => value,
        Err(error) => return control_error(StatusCode::BAD_REQUEST, error),
    };
    let group = value
        .get("group")
        .and_then(|value| value.as_str())
        .unwrap_or("");
    let member = value
        .get("member")
        .and_then(|value| value.as_str())
        .unwrap_or("");
    let retest_active = match parse_retest_active(&value) {
        Ok(retest_active) => retest_active,
        Err(error) => return control_error(StatusCode::BAD_REQUEST, error),
    };
    if group.is_empty() || member.is_empty() {
        return control_error(StatusCode::BAD_REQUEST, "need group and member");
    }
    match state
        .plane
        .select_group_with_options(group, member, retest_active)
        .await
    {
        Ok(selection) => control_json(StatusCode::OK, selection),
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn control_clear_select(State(state): State<ControlApiState>, body: Bytes) -> Response {
    let value = match parse_json_value(&body) {
        Ok(value) => value,
        Err(error) => return control_error(StatusCode::BAD_REQUEST, error),
    };
    let group = value
        .get("group")
        .and_then(|value| value.as_str())
        .unwrap_or("");
    let retest_active = match parse_retest_active(&value) {
        Ok(retest_active) => retest_active,
        Err(error) => return control_error(StatusCode::BAD_REQUEST, error),
    };
    if group.is_empty() {
        return control_error(StatusCode::BAD_REQUEST, "need group");
    }
    match state
        .plane
        .clear_group_selection_with_options(group, retest_active)
        .await
    {
        Ok(selection) => control_json(StatusCode::OK, selection),
        Err(error) => control_error(StatusCode::BAD_REQUEST, format!("{error:#}")),
    }
}

async fn control_rule_match(
    State(state): State<ControlApiState>,
    RawQuery(query): RawQuery,
) -> Response {
    let query = query.unwrap_or_default();
    let host = query_param(&query, "host").unwrap_or("example.com");
    let port = query_param(&query, "port")
        .and_then(|port| port.parse::<u16>().ok())
        .unwrap_or(443);
    let snap = state.plane.current();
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
    control_json(StatusCode::OK, detail)
}

static RULE_BENCHMARK_GATE: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

async fn control_rule_matching_benchmark(
    State(state): State<ControlApiState>,
    body: Bytes,
) -> Response {
    let request = match serde_json::from_slice::<
        spike_control_types::ControlRuleMatchingBenchmarkRequest,
    >(&body)
    {
        Ok(request) => request,
        Err(_) => return control_error(StatusCode::BAD_REQUEST, "invalid rule benchmark JSON"),
    };
    if request.host.as_deref().is_some_and(|host| {
        let host = host.trim();
        host.is_empty() || host.len() > 253 || host.contains(char::is_whitespace)
    }) {
        return control_error(
            StatusCode::BAD_REQUEST,
            "host must be a nonempty hostname or IP",
        );
    }
    if request.port == 0 || !(1..=10_000).contains(&request.iterations) {
        return control_error(
            StatusCode::BAD_REQUEST,
            "port must be nonzero and iterations must be 1..10000",
        );
    }
    let Ok(permit) = RULE_BENCHMARK_GATE.try_acquire() else {
        return control_error(
            StatusCode::TOO_MANY_REQUESTS,
            "rule benchmark already running",
        );
    };
    let snap = state.plane.current();
    match tokio::task::spawn_blocking(move || {
        let _permit = permit;
        run_rule_matching_benchmark(&snap.router, Some(&snap.geoip), snap.revision, request)
    })
    .await
    {
        Ok(result) => control_json(StatusCode::OK, result),
        Err(error) => control_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("rule benchmark failed: {error}"),
        ),
    }
}

fn run_rule_matching_benchmark(
    router: &crate::runtime::router::Router,
    geoip: Option<&crate::runtime::geoip::GeoDb>,
    revision: u64,
    request: spike_control_types::ControlRuleMatchingBenchmarkRequest,
) -> spike_control_types::ControlRuleMatchingBenchmark {
    let fixed_host = request.host.as_deref().map(str::trim).map(str::to_owned);
    let mut seed = rand::random::<u64>().max(1);
    let mut meta = crate::runtime::router::RequestMeta {
        host: String::new(),
        port: request.port,
        protocol: Some("TCP".into()),
        ..Default::default()
    };
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    let mut iterations = 0_u32;
    let mut elapsed_ns = 0_u64;
    let mut minimum_ns = u64::MAX;
    let mut maximum_ns = 0_u64;
    while iterations < request.iterations
        && (iterations == 0 || std::time::Instant::now() < deadline)
    {
        if let Some(host) = &fixed_host {
            meta.host.clone_from(host);
        } else {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            meta.host = format!("bench-{seed:016x}.invalid");
        }
        let started = std::time::Instant::now();
        std::hint::black_box(router.match_detail(&meta, geoip));
        let nanos = started.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64;
        elapsed_ns = elapsed_ns.saturating_add(nanos);
        minimum_ns = minimum_ns.min(nanos);
        maximum_ns = maximum_ns.max(nanos);
        iterations += 1;
    }
    spike_control_types::ControlRuleMatchingBenchmark {
        schema_version: 1,
        ok: true,
        revision,
        host: fixed_host,
        port: meta.port,
        requested_iterations: request.iterations,
        iterations,
        elapsed_ns,
        average_ns: elapsed_ns / u64::from(iterations.max(1)),
        minimum_ns: if iterations == 0 { 0 } else { minimum_ns },
        maximum_ns,
        truncated: iterations < request.iterations,
    }
}

async fn control_route_explain(State(state): State<ControlApiState>, body: Bytes) -> Response {
    let request = match serde_json::from_slice::<crate::runtime::ControlRouteExplainRequest>(&body)
    {
        Ok(request) => request,
        Err(_) => return control_error(StatusCode::BAD_REQUEST, "invalid route context JSON"),
    };
    match state.plane.explain_route(request).await {
        Ok(explanation) => control_json(StatusCode::OK, explanation),
        Err(error) => control_error(StatusCode::BAD_REQUEST, error.to_string()),
    }
}

async fn control_rule_usage(
    State(state): State<ControlApiState>,
    RawQuery(query): RawQuery,
) -> Response {
    let query = parse_http_api_query(query.as_deref());
    let offset = match query.get("offset").map(|value| value.parse::<usize>()) {
        None => 0,
        Some(Ok(offset)) => offset,
        Some(Err(_)) => return control_error(StatusCode::BAD_REQUEST, "invalid rule usage offset"),
    };
    let limit = match query.get("limit").map(|value| value.parse::<usize>()) {
        None => 256,
        Some(Ok(limit)) if (1..=512).contains(&limit) => limit,
        _ => return control_error(StatusCode::BAD_REQUEST, "rule usage limit must be 1..512"),
    };
    control_json(StatusCode::OK, state.plane.rule_usage(offset, limit))
}

async fn control_temporary_rules(State(state): State<ControlApiState>) -> Response {
    control_json(
        StatusCode::OK,
        serde_json::json!({"schema_version": 1, "ok": true, "rules": state.plane.temporary_rules()}),
    )
}

fn temporary_rule_from_body(body: &[u8]) -> std::result::Result<String, String> {
    let value: Value = serde_json::from_slice(body).map_err(|_| "invalid temporary rule JSON")?;
    value
        .get("rule")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| "temporary rule JSON requires a rule string".into())
}

async fn control_temporary_rule_add(State(state): State<ControlApiState>, body: Bytes) -> Response {
    let rule = match temporary_rule_from_body(&body) {
        Ok(rule) => rule,
        Err(error) => return control_error(StatusCode::BAD_REQUEST, error),
    };
    match state
        .plane
        .change_temporary_rules(TemporaryRuleChange::Add(rule))
        .await
    {
        Ok(rules) => control_json(
            StatusCode::OK,
            serde_json::json!({"schema_version": 1, "ok": true, "rules": rules}),
        ),
        Err(error) => control_error(StatusCode::BAD_REQUEST, error.to_string()),
    }
}

async fn control_temporary_rule_replace(
    State(state): State<ControlApiState>,
    AxumPath(id): AxumPath<u64>,
    body: Bytes,
) -> Response {
    let rule = match temporary_rule_from_body(&body) {
        Ok(rule) => rule,
        Err(error) => return control_error(StatusCode::BAD_REQUEST, error),
    };
    match state
        .plane
        .change_temporary_rules(TemporaryRuleChange::Replace(id, rule))
        .await
    {
        Ok(rules) => control_json(
            StatusCode::OK,
            serde_json::json!({"schema_version": 1, "ok": true, "rules": rules}),
        ),
        Err(error) => control_error(StatusCode::BAD_REQUEST, error.to_string()),
    }
}

async fn control_temporary_rule_remove(
    State(state): State<ControlApiState>,
    AxumPath(id): AxumPath<u64>,
) -> Response {
    match state
        .plane
        .change_temporary_rules(TemporaryRuleChange::Remove(id))
        .await
    {
        Ok(rules) => control_json(
            StatusCode::OK,
            serde_json::json!({"schema_version": 1, "ok": true, "rules": rules}),
        ),
        Err(error) => control_error(StatusCode::BAD_REQUEST, error.to_string()),
    }
}

async fn control_temporary_rules_clear(State(state): State<ControlApiState>) -> Response {
    match state
        .plane
        .change_temporary_rules(TemporaryRuleChange::Clear)
        .await
    {
        Ok(rules) => control_json(
            StatusCode::OK,
            serde_json::json!({"schema_version": 1, "ok": true, "rules": rules}),
        ),
        Err(error) => control_error(StatusCode::BAD_REQUEST, error.to_string()),
    }
}

async fn control_not_found() -> Response {
    control_error(StatusCode::NOT_FOUND, "not found")
}

#[cfg(test)]
#[path = "api_stream_tests.rs"]
mod stream_tests;

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn browser_clients_can_observe_runtime_identity_for_refresh_feedback() {
        use super::*;
        use tower::ServiceExt;
        let response = AxumRouter::new()
            .route("/mock", get(|| async { "mock" }))
            .layer(control_cors())
            .oneshot(
                Request::builder()
                    .uri("/mock")
                    .header("origin", "https://example.test")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let exposed = response.headers()["access-control-expose-headers"]
            .to_str()
            .unwrap();
        for header in [
            client::CONTROL_API_VERSION_HEADER,
            client::CONTROL_API_RUNTIME_HEADER,
        ] {
            assert!(exposed.split(',').any(|item| item.trim() == header));
        }
    }

    #[tokio::test]
    async fn provider_refresh_control_errors_have_additive_codes() {
        use super::*;
        for (error, status, code) in [
            (
                ProviderRefreshRequestError::Disabled,
                StatusCode::CONFLICT,
                "provider_refresh_disabled",
            ),
            (
                ProviderRefreshRequestError::NotFound,
                StatusCode::NOT_FOUND,
                "provider_refresh_not_found",
            ),
        ] {
            let text = error.to_string();
            let response = provider_refresh_error(status, error);
            assert_eq!(response.status(), status);
            let body = axum::body::to_bytes(response.into_body(), 4096)
                .await
                .unwrap();
            let value: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(
                value,
                serde_json::json!({"ok":false,"error":text,"code":code})
            );
        }
        assert_eq!(
            control_error_value("Mock failure"),
            serde_json::json!({"ok":false,"error":"Mock failure"})
        );
    }

    #[tokio::test]
    async fn missing_refresh_task_code_is_distinct_from_an_unknown_resource() {
        use super::*;
        let response = coded_control_error(
            StatusCode::NOT_FOUND,
            "provider refresh task not found",
            Some(ProviderRefreshTaskNotFound::CODE),
        );
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let value: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            value,
            serde_json::json!({"ok":false,"error":"provider refresh task not found",
            "code":"provider_refresh_task_not_found"})
        );
        assert_ne!(
            Some(ProviderRefreshTaskNotFound::CODE),
            ProviderRefreshRequestError::NotFound.code()
        );
    }

    #[test]
    fn ip_rewrite_prometheus_exports_all_actions_and_response_drops() {
        let mut output = String::new();
        super::append_ip_rewrite_metrics(
            &mut output,
            &crate::runtime::ControlIpRewriteMetrics {
                reflect_packets_total: 1,
                reject_packets_total: 2,
                drop_packets_total: 3,
                response_drops_total: 4,
            },
        );
        for (action, count) in [("reflect", 1), ("reject", 2), ("drop", 3)] {
            assert!(output.contains(&format!(
                "spike_ip_rewrite_packets_total{{action=\"{action}\"}} {count}\n"
            )));
        }
        assert!(output.contains("spike_ip_rewrite_response_drops_total 4\n"));
        assert!(output.contains("# TYPE spike_ip_rewrite_packets_total counter\n"));
    }

    #[test]
    fn policy_traffic_prometheus_escapes_labels_and_preserves_counter_values() {
        let mut output = String::new();
        append_policy_traffic_metrics(
            &mut output,
            &[crate::runtime::ControlTrafficRank {
                label: "Mock \\\"Policy\nNext".into(),
                upload_bytes: 12,
                download_bytes: 34,
            }],
        );
        assert!(output.contains("# TYPE spike_policy_upload_bytes_total counter\n"));
        assert!(output.contains("# TYPE spike_policy_download_bytes_total counter\n"));
        assert!(
            output.contains(
                "spike_policy_upload_bytes_total{policy=\"Mock \\\\\\\"Policy\\nNext\"} 12\n"
            ),
            "{output}"
        );
        assert!(
            output.contains(
                "spike_policy_download_bytes_total{policy=\"Mock \\\\\\\"Policy\\nNext\"} 34\n"
            ),
            "{output}"
        );
    }

    #[test]
    fn ban_source_uses_only_tcp_peer_and_exempts_native_loopback() {
        let mut request = axum::http::Request::builder()
            .uri("/spike/status")
            .header(axum::http::header::HOST, "127.0.0.1:6170")
            .body(Body::empty())
            .unwrap();
        assert_eq!(ban_source(&request, "http"), None);
        request
            .extensions_mut()
            .insert(security_ban::ControlPeer("127.0.0.1".parse().unwrap()));
        assert_eq!(ban_source(&request, "http"), None);
        request.headers_mut().insert(
            axum::http::header::ORIGIN,
            HeaderValue::from_static("http://127.0.0.1:6170"),
        );
        assert_eq!(ban_source(&request, "http"), None);
        request.headers_mut().insert(
            axum::http::header::ORIGIN,
            HeaderValue::from_static("https://untrusted.example.test"),
        );
        assert_eq!(
            ban_source(&request, "http"),
            Some("127.0.0.1".parse().unwrap())
        );
        request.headers_mut().remove(axum::http::header::ORIGIN);
        request
            .extensions_mut()
            .insert(security_ban::ControlPeer("192.0.2.10".parse().unwrap()));
        assert_eq!(
            ban_source(&request, "http"),
            Some("192.0.2.10".parse().unwrap())
        );
    }
    #[test]
    fn rule_matching_benchmark_is_bounded_and_does_not_record_rule_usage() {
        let profile = crate::profile::parse_str(
            "[Rule]\nDOMAIN,example.test,REJECT\nFINAL,DIRECT\n",
            &crate::profile::ParseOptions::default(),
        )
        .unwrap();
        let router = crate::runtime::router::Router::from_profile(&profile, PathBuf::from("."));
        let result = run_rule_matching_benchmark(
            &router,
            None,
            7,
            spike_control_types::ControlRuleMatchingBenchmarkRequest {
                host: Some("example.test".into()),
                port: 443,
                iterations: 20,
            },
        );
        assert_eq!(result.revision, 7);
        assert_eq!(result.iterations, 20);
        assert!(!result.truncated);
        assert!(result.minimum_ns <= result.average_ns);
        assert!(result.average_ns <= result.maximum_ns);
        assert!(router.rule_usage().iter().all(|entry| entry.hits == 0));
        let random = run_rule_matching_benchmark(
            &router,
            None,
            7,
            spike_control_types::ControlRuleMatchingBenchmarkRequest {
                host: None,
                port: 443,
                iterations: 20,
            },
        );
        assert_eq!(random.host, None);
        assert_eq!(random.iterations, 20);
        assert!(router.rule_usage().iter().all(|entry| entry.hits == 0));
    }

    #[test]
    fn managed_profile_update_reports_updated_not_configured_and_failure() {
        assert_eq!(
            managed_profile_update_response(Ok(true), 4).status(),
            StatusCode::OK
        );
        assert_eq!(
            managed_profile_update_response(Ok(false), 4).status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            managed_profile_update_response(Err(anyhow::anyhow!("download failed")), 4).status(),
            StatusCode::BAD_REQUEST
        );
    }

    #[test]
    fn event_cursor_header_keeps_namespace_and_sequence_together() {
        let mut query = ControlEventQuery::parse(Some("after=99&namespace=old"));
        let mut headers = HeaderMap::new();
        headers.insert("last-event-id", HeaderValue::from_static("new:2"));
        query.apply_last_event_id(&headers);
        assert_eq!(query.after, 2);
        assert_eq!(query.namespace.as_deref(), Some("new"));
        headers.insert("last-event-id", HeaderValue::from_static("3"));
        query.apply_last_event_id(&headers);
        assert_eq!(query.after, 3);
        assert_eq!(query.namespace.as_deref(), Some("new"));
    }

    use super::*;

    #[test]
    fn group_runtime_persistence_honors_minimum_interval() {
        let unchanged = (1, 7);
        let previous = Some(unchanged);
        let changed = (1, 8);
        assert!(group_runtime_persist_due(None, changed, None));
        assert!(!group_runtime_persist_due(previous, unchanged, None));
        assert!(!group_runtime_persist_due(
            previous,
            changed,
            Some(GROUP_RUNTIME_PERSIST_INTERVAL - Duration::from_millis(1)),
        ));
        assert!(group_runtime_persist_due(
            previous,
            changed,
            Some(GROUP_RUNTIME_PERSIST_INTERVAL),
        ));
    }

    #[test]
    fn reload_activation_error_retains_rollback_failures() {
        let error = reload_activation_failure(
            anyhow::anyhow!("listener activation failed"),
            vec![
                anyhow::anyhow!("TPROXY restore failed"),
                anyhow::anyhow!("route restore failed"),
            ],
        );
        let message = format!("{error:#}");
        assert!(message.contains("listener activation failed"));
        assert!(message.contains("TPROXY restore failed"));
        assert!(message.contains("route restore failed"));
    }

    fn provider_status(
        enabled: bool,
        consecutive_failures: u32,
    ) -> crate::runtime::ControlProviders {
        let mut providers = Vec::new();
        if enabled {
            let mut provider = control_provider(
                &external_provider(
                    "mock",
                    "ruleset",
                    "https://example.test/mock-list",
                    None,
                    10,
                ),
                10,
            );
            provider.last_refresh_error =
                (consecutive_failures > 0).then(|| "Mock refresh failed".into());
            providers.push(provider);
        }
        crate::runtime::ControlProviders {
            schema_version: 1,
            ok: true,
            refreshing: false,
            providers,
        }
    }

    fn external_provider(
        id: &str,
        type_name: &str,
        source: &str,
        group: Option<&str>,
        updated: u64,
    ) -> ExternalProvider {
        ExternalProvider {
            id: id.into(),
            type_name: type_name.into(),
            source: source.into(),
            source_kind: "remote".into(),
            ruleset_types: Vec::new(),
            references: Vec::new(),
            group: group.map(str::to_string),
            status: "ready".into(),
            last_updated_unix: Some(updated),
            update_interval_seconds: 3600,
        }
    }

    fn control_provider(
        provider: &ExternalProvider,
        updated: u64,
    ) -> crate::runtime::ControlProvider {
        crate::runtime::ControlProvider {
            id: provider.id.clone(),
            type_name: provider.type_name.clone(),
            source: provider.source.clone(),
            source_kind: provider.source_kind.clone(),
            ruleset_types: provider.ruleset_types.clone(),
            references: provider.references.clone(),
            group: provider.group.clone(),
            status: "ready".into(),
            availability: Some(crate::runtime::ControlProviderAvailability::Available),
            freshness: Some(crate::runtime::ControlProviderFreshness::Fresh),
            refreshing: false,
            refresh_state: Default::default(),
            last_successful_activation_unix_ms: None,
            last_updated_unix: Some(updated),
            update_interval_seconds: provider.update_interval_seconds,
            last_refresh_attempt_unix: None,
            last_refresh_error: None,
        }
    }

    #[test]
    fn passwordless_origin_checks_scheme_host_port_and_opaque_origins() {
        for (host, scheme, origin, expected) in [
            ("localhost:80", "http", "http://localhost", true),
            ("[::1]:443", "https", "https://[::1]", true),
            ("127.0.0.1:6170", "http", "http://127.0.0.1:6170", true),
            ("localhost:6170", "http", "http://localhost:6171", false),
            ("localhost:6170", "http", "https://localhost:6170", false),
            ("localhost:6170", "http", "http://127.0.0.1:6170", false),
            ("localhost:6170", "http", "null", false),
            ("localhost:6170", "http", "", false),
            (
                "localhost:6170",
                "http",
                "http://localhost:6170/path",
                false,
            ),
            (
                "localhost:6170",
                "http",
                "http://mock-user@localhost:6170",
                false,
            ),
        ] {
            let request = Request::builder()
                .header("Host", host)
                .header("Origin", origin)
                .body(axum::body::Body::empty())
                .unwrap();
            assert_eq!(
                is_same_origin_control_request(&request, scheme),
                expected,
                "{origin}"
            );
        }
        let request = Request::builder()
            .header("Host", "localhost")
            .header("Origin", "http://localhost")
            .header("Origin", "http://localhost")
            .body(axum::body::Body::empty())
            .unwrap();
        assert!(!is_same_origin_control_request(&request, "http"));
    }

    #[test]
    fn unauthenticated_control_host_accepts_only_loopback_authorities() {
        for host in [
            "localhost",
            "LOCALHOST:6170",
            "localhost.:6170",
            "127.0.0.1:6170",
            "[::1]:6170",
        ] {
            assert!(is_local_control_host(host), "host={host}");
        }
        for host in [
            "example.test:6170",
            "127.0.0.2.example.test:6170",
            "192.0.2.1:6170",
            "[2001:db8::1]:6170",
            "",
        ] {
            assert!(!is_local_control_host(host), "host={host}");
        }
    }

    #[test]
    fn query_credentials_are_rejected_outside_compatible_metrics() {
        let request = |uri| {
            axum::http::Request::builder()
                .uri(uri)
                .body(axum::body::Body::empty())
                .unwrap()
        };

        for uri in [
            "/spike/events/stream?x-key=mock-secret",
            "/spike/logs/stream?X-Key=mock-secret",
            "/spike/status?x-key=mock-secret",
            "/spike/reload?x-key=mock-secret",
            "/spike/metrics?x-key=mock-secret",
            "/spike/metrics.json?x-key=mock-secret",
            "/v1/policies?x-key=mock-secret",
        ] {
            assert!(!control_request_authorized(&request(uri), "mock-secret"));
        }
    }

    #[test]
    fn compatible_metrics_query_key_is_decoded_and_scoped_to_one_get_endpoint() {
        for (method, uri, expected) in [
            ("GET", "/v1/metrics?x-key=mock%2Bsecret%2F%3D", true),
            (
                "GET",
                "/metrics?x-key=mock%2Bsecret%2F%3D&other=value",
                true,
            ),
            ("GET", "/v1/metrics?x-key=mock+secret%2F%3D", false),
            ("GET", "/v1/metrics?X-Key=mock%2Bsecret%2F%3D", false),
            ("GET", "/v1/metrics?x-key=", false),
            ("GET", "/v1/metrics", false),
            ("GET", "/v1/metrics/?x-key=mock%2Bsecret%2F%3D", false),
            (
                "GET",
                "/v1/metrics?x-key=wrong&x-key=mock%2Bsecret%2F%3D",
                false,
            ),
            ("POST", "/v1/metrics?x-key=mock%2Bsecret%2F%3D", false),
            ("HEAD", "/v1/metrics?x-key=mock%2Bsecret%2F%3D", false),
        ] {
            let request = axum::http::Request::builder()
                .method(method)
                .uri(uri)
                .body(Body::empty())
                .unwrap();
            assert_eq!(
                control_request_authorized(&request, "mock+secret/="),
                expected,
                "{method} {uri}"
            );
        }
    }

    #[test]
    fn rules_api_preserves_remote_resource_fields() {
        let rule = "RULE-SET,\"https://rules.example.test/private,list?token=resource-identity#fragment\",Proxy";
        assert_eq!(ControlPlane::display_control_rule(rule), rule);
    }

    #[test]
    fn provider_refresh_results_do_not_spread_aggregate_failure() {
        use crate::runtime::ControlProviderRefreshItemStatus::{Failed, Skipped, Succeeded};

        let updated = external_provider(
            "policy-group-updated",
            "policy-group",
            "https://updated.example.test/list",
            Some("Updated"),
            10,
        );
        let failed = external_provider(
            "policy-group-failed",
            "policy-group",
            "https://failed.example.test/list",
            Some("Failed"),
            10,
        );
        let skipped = external_provider(
            "ruleset-skipped",
            "ruleset",
            "https://rules.example.test/list",
            None,
            10,
        );
        let before = vec![updated.clone(), failed.clone(), skipped.clone()];
        let after = vec![
            control_provider(&updated, 11),
            control_provider(&failed, 10),
            control_provider(&skipped, 10),
        ];
        let failed_source =
            crate::runtime::provider::remote_cache::display_remote_resource(&failed.source);
        let error =
            format!("policy-path loading failed: Failed: {failed_source}: connection error");

        let results = provider_refresh_results(&before, &after, None, false, Some(&error));
        assert_eq!(results[0].status, Succeeded);
        assert_eq!(results[0].error, None);
        assert_eq!(results[1].status, Failed);
        assert_eq!(results[1].error.as_deref(), Some(error.as_str()));
        assert_eq!(results[2].status, Skipped);
        assert_eq!(results[2].error, None);
    }

    #[test]
    fn successful_single_refresh_marks_only_the_selected_source() {
        use crate::runtime::ControlProviderRefreshItemStatus::Succeeded;

        let selected = external_provider(
            "policy-group-selected",
            "policy-group",
            "https://selected.example.test/list",
            Some("Selected"),
            10,
        );
        let unrelated = external_provider(
            "ruleset-unrelated",
            "ruleset",
            "https://rules.example.test/list",
            None,
            10,
        );
        let before = vec![selected.clone(), unrelated.clone()];
        let after = vec![
            control_provider(&selected, 11),
            control_provider(&unrelated, 10),
        ];

        let results =
            provider_refresh_results(&before, &after, Some("policy-group-selected"), true, None);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].provider_id, selected.id);
        assert_eq!(results[0].status, Succeeded);
    }

    #[test]
    fn terminal_provider_results_preserve_incremental_outcomes() {
        use crate::runtime::ControlProviderRefreshItemStatus::{
            Failed, Pending, Skipped, Succeeded,
        };

        let item = |provider_id: &str, status, error: Option<&str>| {
            crate::runtime::ControlProviderRefreshItem {
                joined: false,
                provider_id: provider_id.into(),
                status,
                error: error.map(str::to_string),
            }
        };
        let progress = vec![
            item("downloaded", Succeeded, None),
            item("failed", Failed, Some("specific download failure")),
            item("pending", Pending, None),
        ];
        let inferred = vec![
            item("downloaded", Skipped, None),
            item("failed", Failed, Some("aggregate failure")),
            item("pending", Skipped, None),
        ];

        let merged = merge_provider_refresh_results(&progress, inferred);
        assert_eq!(merged[0].status, Succeeded);
        assert_eq!(merged[1].status, Failed);
        assert_eq!(
            merged[1].error.as_deref(),
            Some("specific download failure")
        );
        assert_eq!(merged[2].status, Skipped);
    }

    #[test]
    fn readiness_transitions_without_failing_on_provider_refresh() {
        use crate::runtime::ControlReadinessStatus::{Degraded, NotReady, Ready};

        let runtime = RuntimeReadiness::new(1, 1);
        let starting = readiness_report(1, runtime.snapshot(), &provider_status(false, 0));
        assert!(!starting.ok);
        assert_eq!(starting.status, NotReady);
        assert_eq!(starting.revision, Some(1));

        let listener = runtime.listener_guard();
        let capture = runtime.capture_guard();
        runtime.mark_serving();
        let ready = readiness_report(1, runtime.snapshot(), &provider_status(false, 0));
        assert!(ready.ok);
        assert_eq!(ready.status, Ready);

        let degraded = readiness_report(1, runtime.snapshot(), &provider_status(true, 2));
        assert!(degraded.ok);
        assert_eq!(degraded.status, Degraded);
        assert_eq!(
            degraded
                .checks
                .iter()
                .find(|check| check.name == "providers")
                .map(|check| check.reason.as_str()),
            Some("provider_refresh_failed")
        );

        drop(listener);
        let listener_lost = readiness_report(1, runtime.snapshot(), &provider_status(false, 0));
        assert!(!listener_lost.ok);
        assert_eq!(listener_lost.status, NotReady);
        assert_eq!(
            listener_lost
                .checks
                .iter()
                .find(|check| check.name == "listeners")
                .map(|check| (check.active, check.expected)),
            Some((Some(0), Some(1)))
        );

        runtime.begin_shutdown();
        let stopping = readiness_report(1, runtime.snapshot(), &provider_status(false, 0));
        assert_eq!(stopping.status, NotReady);
        assert_eq!(
            stopping
                .checks
                .iter()
                .find(|check| check.name == "runtime")
                .map(|check| check.reason.as_str()),
            Some("runtime_shutting_down")
        );
        drop(capture);
    }
}
