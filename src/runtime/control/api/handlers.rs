use super::*;

pub(super) async fn control_root(
    State(state): State<ControlApiState>,
    headers: HeaderMap,
) -> Response {
    match state.dashboard_assets {
        Some(assets) => assets.serve_index(&headers),
        None => control_status(State(state)).await,
    }
}

/// Embedded SPA build assets (`/assets/{name}`), dashboard enabled only.
pub(super) async fn control_ui_asset(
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

pub(super) async fn control_health() -> Response {
    control_json(StatusCode::OK, serde_json::json!({ "ok": true }))
}

pub(super) async fn control_readiness(State(state): State<ControlApiState>) -> Response {
    let readiness = state.plane.readiness();
    let status = if readiness.ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    control_json(status, readiness)
}

pub(super) async fn control_status(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.status())
}

pub(super) async fn control_security_bans(State(state): State<ControlApiState>) -> Response {
    let bans = state.plane.active_security_bans();
    control_json(
        StatusCode::OK,
        serde_json::json!({"schema_version": 1, "ok": true, "bans": bans}),
    )
}

pub(super) async fn control_security_bans_clear(State(state): State<ControlApiState>) -> Response {
    let cleared = state.plane.clear_all_security_bans();
    control_json(
        StatusCode::OK,
        serde_json::json!({"schema_version": 1, "ok": true, "cleared": cleared}),
    )
}

pub(super) async fn control_performance(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.performance().await)
}

pub(super) async fn control_features(State(state): State<ControlApiState>) -> Response {
    control_json(
        StatusCode::OK,
        crate::runtime::ControlFeatures {
            schema_version: 1,
            ok: true,
            features: state.plane.feature_states(),
        },
    )
}

pub(super) async fn control_mitm_state(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.mitm_state())
}

pub(super) async fn control_environment(State(state): State<ControlApiState>) -> Response {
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

pub(super) async fn control_feature_set(
    State(state): State<ControlApiState>,
    body: Bytes,
) -> Response {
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
        Err(error) => anyhow_control_error(StatusCode::BAD_REQUEST, &error),
    }
}

pub(super) async fn control_network_summary(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.network_summary())
}

pub(super) async fn control_profile_diff(State(state): State<ControlApiState>) -> Response {
    match state.plane.profile_diff().await {
        Ok(value) => control_json(StatusCode::OK, value),
        Err(error) => anyhow_control_error(StatusCode::BAD_REQUEST, &error),
    }
}

pub(super) async fn control_script_log(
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

pub(super) async fn control_logbook(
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

pub(super) async fn control_encryption_benchmark(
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
        Err(error) => anyhow_control_error(StatusCode::INTERNAL_SERVER_ERROR, &error),
    }
}

pub(super) async fn control_devices(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.devices())
}

pub(super) async fn control_device_set(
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
        Err(error) => anyhow_control_error(StatusCode::BAD_REQUEST, &error),
    }
}

pub(super) async fn control_device_clear(
    AxumPath(mac): AxumPath<String>,
    State(state): State<ControlApiState>,
) -> Response {
    match state.plane.clear_device(&mac).await {
        Ok(devices) => control_json(StatusCode::OK, devices),
        Err(error) => anyhow_control_error(StatusCode::BAD_REQUEST, &error),
    }
}

pub(super) async fn control_scripts(State(state): State<ControlApiState>) -> Response {
    let snap = state.plane.current();
    let scripts = snap.scripts.summary_json();
    control_json(
        StatusCode::OK,
        serde_json::json!({
            "ok": true,
            "revision": snap.revision,
            "scripts": scripts,
        }),
    )
}

pub(super) async fn control_panels(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.panels())
}

pub(super) async fn control_panel_refresh(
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

pub(super) async fn control_script_evaluate(
    State(state): State<ControlApiState>,
    body: Bytes,
) -> Response {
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
        Err(error) => anyhow_control_error(StatusCode::BAD_REQUEST, &error),
    }
}

pub(super) async fn control_script_cron_evaluate(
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
        Err(error) => anyhow_control_error(StatusCode::BAD_REQUEST, &error),
    }
}

pub(super) async fn control_outbound(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.outbound())
}

pub(super) async fn control_policies_test(
    State(state): State<ControlApiState>,
    body: Bytes,
) -> Response {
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
        Err(error) => anyhow_control_error(StatusCode::BAD_REQUEST, &error),
    }
}

pub(super) async fn control_policies_test_udp(
    State(state): State<ControlApiState>,
    body: Bytes,
) -> Response {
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
        Err(error) => anyhow_control_error(StatusCode::BAD_REQUEST, &error),
    }
}

pub(super) async fn control_policies_test_all_udp(
    State(state): State<ControlApiState>,
) -> Response {
    match state.plane.test_all_policies_udp_http_api().await {
        Ok(value) => control_json(StatusCode::OK, value),
        Err(error) => anyhow_control_error(StatusCode::BAD_REQUEST, &error),
    }
}

pub(super) async fn control_policies_test_nat_type(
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
        Err(error) => anyhow_control_error(StatusCode::BAD_REQUEST, &error),
    }
}

pub(super) async fn control_policies_test_external_ip(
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
        Err(error) => anyhow_control_error(StatusCode::BAD_REQUEST, &error),
    }
}

pub(super) async fn control_network_test_external_ip(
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
        Err(error) => anyhow_control_error(StatusCode::BAD_REQUEST, &error),
    }
}

pub(super) async fn control_network_test_nat_type(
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
        Err(error) => anyhow_control_error(StatusCode::BAD_REQUEST, &error),
    }
}

pub(super) async fn control_network_test_dns(State(state): State<ControlApiState>) -> Response {
    match state.plane.test_dns_upstreams_http_api().await {
        Ok(value) => control_json(StatusCode::OK, value),
        Err(error) => anyhow_control_error(StatusCode::BAD_REQUEST, &error),
    }
}

pub(super) async fn control_network_test_encrypted_dns(
    State(state): State<ControlApiState>,
) -> Response {
    match state.plane.test_encrypted_dns_upstreams_http_api().await {
        Ok(value) => control_json(StatusCode::OK, value),
        Err(error) => anyhow_control_error(StatusCode::BAD_REQUEST, &error),
    }
}

pub(super) async fn control_network_test_v4_router(
    State(state): State<ControlApiState>,
) -> Response {
    control_json(StatusCode::OK, state.plane.test_v4_router_http_api().await)
}

pub(super) async fn control_policies_test_all(
    State(state): State<ControlApiState>,
    body: Bytes,
) -> Response {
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
        Err(error) => anyhow_control_error(StatusCode::BAD_REQUEST, &error),
    }
}

pub(super) async fn control_policies(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.list_policies().await)
}

pub(super) async fn control_outbound_set(
    State(state): State<ControlApiState>,
    body: Bytes,
) -> Response {
    let request = match serde_json::from_slice::<crate::runtime::ControlOutboundRequest>(&body) {
        Ok(request) => request,
        Err(_) => return control_error(StatusCode::BAD_REQUEST, "invalid outbound mode JSON"),
    };
    match state.plane.set_outbound(request).await {
        Ok(outbound) => control_json(StatusCode::OK, outbound),
        Err(error) => anyhow_control_error(StatusCode::BAD_REQUEST, &error),
    }
}

pub(super) async fn control_global_policy_set(
    State(state): State<ControlApiState>,
    body: Bytes,
) -> Response {
    let request = match serde_json::from_slice::<serde_json::Value>(&body) {
        Ok(request) => request,
        Err(_) => return control_error(StatusCode::BAD_REQUEST, "invalid global policy JSON"),
    };
    let Some(policy) = request.get("policy").and_then(Value::as_str) else {
        return control_error(StatusCode::BAD_REQUEST, "policy is required");
    };
    match state.plane.set_global_policy(policy.to_owned()).await {
        Ok(outbound) => control_json(StatusCode::OK, outbound),
        Err(error) => anyhow_control_error(StatusCode::BAD_REQUEST, &error),
    }
}

pub(super) async fn control_metrics_json(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.metrics().await)
}

pub(super) async fn control_traffic_overview(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.traffic_overview())
}

pub(super) async fn control_traffic_stat_records(
    State(state): State<ControlApiState>,
    AxumPath(period): AxumPath<String>,
) -> Response {
    let Some(period) = crate::runtime::ControlTrafficStatPeriod::parse(&period) else {
        return control_error(
            StatusCode::BAD_REQUEST,
            "traffic stat period must be today, this-month, or last-month",
        );
    };
    control_json(StatusCode::OK, state.plane.traffic_stat_records(period))
}

pub(super) async fn control_metrics_prometheus(State(state): State<ControlApiState>) -> Response {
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

pub(super) async fn surge_metrics(State(state): State<ControlApiState>) -> Response {
    (
        [(
            CONTENT_TYPE,
            HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
        )],
        state.plane.surge_metrics().await,
    )
        .into_response()
}

pub(super) async fn control_connections(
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

pub(super) async fn control_connections_changes(
    State(state): State<ControlApiState>,
    RawQuery(query): RawQuery,
) -> Response {
    let since = query
        .as_deref()
        .and_then(|query| query_param(query, "since"));
    control_json(StatusCode::OK, state.plane.connections_changes(since).await)
}

pub(super) async fn control_connections_summary(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.connections_summary().await)
}

pub(super) async fn control_refresh_summary(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.refresh_summary().await)
}

pub(super) async fn control_http_capture_status(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.http_capture_status().await)
}

pub(super) async fn control_http_capture_records(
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

pub(super) async fn control_http_capture_changes(
    State(state): State<ControlApiState>,
    RawQuery(query): RawQuery,
) -> Response {
    let since = query
        .as_deref()
        .and_then(|query| query_param(query, "since"));
    control_json(
        StatusCode::OK,
        state.plane.http_capture_changes(since).await,
    )
}

pub(super) async fn control_http_capture_record(
    State(state): State<ControlApiState>,
    AxumPath(id): AxumPath<u64>,
) -> Response {
    match state.plane.http_capture_record(id).await {
        Some(record) => control_json(StatusCode::OK, record),
        None => control_error(StatusCode::NOT_FOUND, "HTTP capture record not found"),
    }
}

pub(super) async fn control_http_capture_configure(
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
        Err(error) => anyhow_control_error(StatusCode::BAD_REQUEST, &error),
    }
}

pub(super) async fn control_http_capture_edit(
    State(state): State<ControlApiState>,
    body: Bytes,
) -> Response {
    let Ok(edit) = serde_json::from_slice::<crate::runtime::ControlHttpCaptureEdit>(&body) else {
        return control_error(StatusCode::BAD_REQUEST, "invalid HTTP capture edit JSON");
    };
    match state.plane.edit_http_capture(edit).await {
        Ok(status) => control_json(StatusCode::OK, status),
        Err(error) => anyhow_control_error(StatusCode::BAD_REQUEST, &error),
    }
}

pub(super) async fn control_http_capture_clear(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.clear_http_capture().await)
}

pub(super) async fn control_events(
    State(state): State<ControlApiState>,
    RawQuery(query): RawQuery,
) -> Response {
    let query = ControlEventQuery::parse(query.as_deref());
    control_json(
        StatusCode::OK,
        state.plane.events_snapshot_filtered(
            query.after,
            query.namespace.as_deref(),
            query.limit,
            query.kind.as_deref(),
            query.category.as_deref(),
            query.severity.as_deref(),
        ),
    )
}

pub(super) async fn control_logs(
    State(state): State<ControlApiState>,
    RawQuery(query): RawQuery,
) -> Response {
    let query = ControlEventQuery::parse(query.as_deref());
    control_json(
        StatusCode::OK,
        state
            .plane
            .event_logs(query.after, query.namespace.as_deref(), query.limit),
    )
}

pub(super) async fn control_connection_kill(
    State(state): State<ControlApiState>,
    AxumPath(id): AxumPath<String>,
) -> Response {
    let Ok(id) = id.parse::<u64>() else {
        return control_error(StatusCode::BAD_REQUEST, "invalid connection id");
    };
    match state.plane.terminate_connection(id).await {
        Ok(kill) => control_json(StatusCode::OK, kill),
        Err(error) => anyhow_control_error(StatusCode::NOT_FOUND, &error),
    }
}

pub(super) async fn control_policy_avoidance(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.avoided_policies().await)
}

pub(super) async fn control_policy_avoidance_update(
    State(state): State<ControlApiState>,
    body: Bytes,
) -> Response {
    let request =
        match serde_json::from_slice::<spike_control_types::ControlPolicyAvoidanceRequest>(&body) {
            Ok(request) => request,
            Err(error) => {
                return control_error(StatusCode::BAD_REQUEST, format!("invalid request: {error}"));
            }
        };
    match state.plane.update_policy_avoidance(&request).await {
        Ok(avoidance) => control_json(StatusCode::OK, avoidance),
        Err(error) => anyhow_control_error(StatusCode::BAD_REQUEST, &error),
    }
}

pub(super) async fn control_groups(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.list_groups().await)
}

pub(super) async fn control_dns_query(
    State(state): State<ControlApiState>,
    body: Bytes,
) -> Response {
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
        Err(error) => anyhow_control_error(StatusCode::BAD_REQUEST, &error),
    }
}

pub(super) async fn control_geoip_lookup(
    State(state): State<ControlApiState>,
    body: Bytes,
) -> Response {
    let request = match serde_json::from_slice::<crate::runtime::ControlGeoIpLookupRequest>(&body) {
        Ok(request) => request,
        Err(_) => return control_error(StatusCode::BAD_REQUEST, "invalid GeoIP lookup JSON"),
    };
    control_json(StatusCode::OK, state.plane.geoip_lookup(request.ip))
}

pub(super) async fn surge_geoip_lookup(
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

pub(super) async fn control_geodata_update(
    State(state): State<ControlApiState>,
    body: Bytes,
) -> Response {
    let request = match serde_json::from_slice::<crate::runtime::ControlGeodataUpdateRequest>(&body)
    {
        Ok(request) => request,
        Err(_) => return control_error(StatusCode::BAD_REQUEST, "invalid geodata update JSON"),
    };
    match state.plane.update_geodata(request.database).await {
        Ok(reload) => control_json(StatusCode::OK, reload),
        Err(error) => anyhow_control_error(StatusCode::INTERNAL_SERVER_ERROR, &error),
    }
}

pub(super) async fn control_virtual_ip_lookup(
    State(state): State<ControlApiState>,
    body: Bytes,
) -> Response {
    let request =
        match serde_json::from_slice::<crate::runtime::ControlVirtualIpLookupRequest>(&body) {
            Ok(request) => request,
            Err(_) => {
                return control_error(StatusCode::BAD_REQUEST, "invalid virtual IP lookup JSON");
            }
        };
    match state.plane.virtual_ip_lookup(&request.query).await {
        Ok(result) => control_json(StatusCode::OK, result),
        Err(error) => anyhow_control_error(StatusCode::BAD_REQUEST, &error),
    }
}

pub(super) async fn control_http_probe(
    State(state): State<ControlApiState>,
    body: Bytes,
) -> Response {
    let request = match serde_json::from_slice::<crate::runtime::ControlHttpProbeRequest>(&body) {
        Ok(request) => request,
        Err(_) => return control_error(StatusCode::BAD_REQUEST, "invalid HTTP probe JSON"),
    };
    match state.plane.http_probe(request).await {
        Ok(result) => control_json(StatusCode::OK, result),
        Err(error) => anyhow_control_error(StatusCode::BAD_REQUEST, &error),
    }
}

pub(super) async fn control_profiles(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.surge_profile_list().await)
}

pub(super) async fn control_profiles_current(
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
        Err(error) => anyhow_control_error(StatusCode::BAD_REQUEST, &error),
    }
}

pub(super) async fn control_profiles_check(
    State(state): State<ControlApiState>,
    body: Bytes,
) -> Response {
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

pub(super) async fn control_profiles_switch(
    State(state): State<ControlApiState>,
    body: Bytes,
) -> Response {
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
        Err(error) => anyhow_control_error(StatusCode::BAD_REQUEST, &error),
    }
}

pub(super) async fn control_managed_profile_update(
    State(state): State<ControlApiState>,
) -> Response {
    let result = state.plane.refresh_managed_profile(true).await;
    managed_profile_update_response(result, state.plane.current().revision)
}

pub(super) fn managed_profile_update_response(result: Result<bool>, revision: u64) -> Response {
    match result {
        Ok(true) => control_json(
            StatusCode::OK,
            serde_json::json!({"updated": true, "revision": revision}),
        ),
        Ok(false) => control_error(StatusCode::BAD_REQUEST, "active profile is not managed"),
        Err(error) => anyhow_control_error(StatusCode::BAD_REQUEST, &error),
    }
}

pub(super) async fn control_dns_cache(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.dns_cache().await)
}

pub(super) async fn control_dns_delay(State(state): State<ControlApiState>) -> Response {
    let value = state.plane.surge_dns_delay().await;
    if value.get("error").and_then(Value::as_str).is_some() {
        control_json(StatusCode::BAD_REQUEST, value)
    } else {
        control_json(StatusCode::OK, value)
    }
}

pub(super) async fn control_modules(State(state): State<ControlApiState>) -> Response {
    let value = state.plane.surge_modules();
    if value.get("error").and_then(Value::as_str).is_some() {
        control_json(StatusCode::BAD_REQUEST, value)
    } else {
        control_json(StatusCode::OK, value)
    }
}

pub(super) async fn control_module_detail(
    State(state): State<ControlApiState>,
    RawQuery(query): RawQuery,
) -> Response {
    let query = parse_http_api_query(query.as_deref());
    let Some(name) = query.get("name").filter(|name| !name.is_empty()) else {
        return control_error(StatusCode::BAD_REQUEST, "name is required");
    };
    match state
        .plane
        .module_detail(name, query.get("source").map(String::as_str))
    {
        Ok(value) => control_json(StatusCode::OK, value),
        Err(error) => anyhow_control_error(StatusCode::NOT_FOUND, &error),
    }
}

pub(super) async fn control_modules_update(
    State(state): State<ControlApiState>,
    body: Bytes,
) -> Response {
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
        Err(error) => anyhow_control_error(StatusCode::BAD_REQUEST, &error),
    }
}

pub(super) async fn control_module_updates(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.module_update_tasks())
}

pub(super) async fn control_module_source(
    State(state): State<ControlApiState>,
    body: Bytes,
) -> Response {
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

pub(super) async fn control_module_update_start(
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

pub(super) async fn control_module_update_task(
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

pub(super) async fn control_dns_flush(State(state): State<ControlApiState>) -> Response {
    match state.plane.flush_dns().await {
        Ok(flushed) => control_json(StatusCode::OK, flushed),
        Err(error) => anyhow_control_error(StatusCode::INTERNAL_SERVER_ERROR, &error),
    }
}

pub(super) async fn control_stop(State(state): State<ControlApiState>) -> Json<Value> {
    Json(state.plane.request_stop())
}

pub(super) async fn control_reload(State(state): State<ControlApiState>) -> Response {
    match state.plane.reload().await {
        Ok(reload) => control_json(StatusCode::OK, reload),
        Err(error) => anyhow_control_error(StatusCode::INTERNAL_SERVER_ERROR, &error),
    }
}

pub(super) async fn control_network_context(
    State(state): State<ControlApiState>,
    body: Bytes,
) -> Response {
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

pub(super) async fn control_network_context_reset(
    State(state): State<ControlApiState>,
) -> Response {
    match state.plane.set_network_context(None).await {
        Ok(status) => control_json(StatusCode::OK, status),
        Err(_) => control_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "network context activation failed",
        ),
    }
}

pub(super) async fn control_reload_preview(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.preview_reload().await)
}

pub(super) async fn control_providers(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.list_providers())
}

pub(super) async fn surge_external_resources(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.surge_external_resources())
}

pub(super) async fn surge_external_resources_update(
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
            anyhow_control_error(StatusCode::INTERNAL_SERVER_ERROR, &error)
        }
    }
}

pub(super) async fn control_provider_refresh(
    State(state): State<ControlApiState>,
    body: Bytes,
) -> Response {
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
            anyhow_control_error(StatusCode::INTERNAL_SERVER_ERROR, &error)
        }
    }
}

pub(super) async fn control_provider_refresh_start(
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
            anyhow_control_error(StatusCode::INTERNAL_SERVER_ERROR, &error)
        }
    }
}

pub(super) async fn control_provider_refresh_task(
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

pub(super) fn parse_provider_refresh_request(
    body: &[u8],
) -> std::result::Result<crate::runtime::ControlProviderRefreshRequest, String> {
    if body.is_empty() {
        return Ok(Default::default());
    }
    serde_json::from_slice(body).map_err(|_| "invalid resource refresh request".into())
}

pub(super) async fn control_group_select(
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
        Err(error) => anyhow_control_error(StatusCode::BAD_REQUEST, &error),
    }
}

pub(super) async fn control_group_clear_selection(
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
        Err(error) => anyhow_control_error(StatusCode::BAD_REQUEST, &error),
    }
}

pub(super) async fn control_group_test(
    State(state): State<ControlApiState>,
    body: Bytes,
) -> Response {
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
        Err(error) => anyhow_control_error(StatusCode::BAD_REQUEST, &error),
    }
}

pub(super) async fn control_group_test_start(
    State(state): State<ControlApiState>,
    body: Bytes,
) -> Response {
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
        Err(error) => anyhow_control_error(StatusCode::BAD_REQUEST, &error),
    }
}

pub(super) async fn control_group_test_tasks(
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

pub(super) async fn control_group_test_task(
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

pub(super) async fn control_group_test_cancel(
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

pub(super) async fn control_throughput_test_start(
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
        Err(error) => anyhow_control_error(StatusCode::BAD_REQUEST, &error),
    }
}

pub(super) async fn control_throughput_test_tasks(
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

pub(super) async fn control_throughput_test_task(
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

pub(super) async fn control_throughput_test_cancel(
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

pub(super) async fn control_select(State(state): State<ControlApiState>, body: Bytes) -> Response {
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
        Err(error) => anyhow_control_error(StatusCode::BAD_REQUEST, &error),
    }
}

pub(super) async fn control_clear_select(
    State(state): State<ControlApiState>,
    body: Bytes,
) -> Response {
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
        Err(error) => anyhow_control_error(StatusCode::BAD_REQUEST, &error),
    }
}

pub(super) async fn control_rule_match(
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
    let source = snap.router.rule_source(&detail);
    let mut body = serde_json::to_value(&detail).unwrap_or_default();
    if let (Some(object), Some(source)) = (body.as_object_mut(), source) {
        object.insert(
            "source".into(),
            serde_json::to_value(source).unwrap_or_default(),
        );
    }
    control_json(StatusCode::OK, body)
}

static RULE_BENCHMARK_GATE: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

pub(super) async fn control_rule_matching_benchmark(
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

pub(super) fn run_rule_matching_benchmark(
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

pub(super) async fn control_route_explain(
    State(state): State<ControlApiState>,
    body: Bytes,
) -> Response {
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

pub(super) async fn control_rule_usage(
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

pub(super) async fn control_temporary_rules(State(state): State<ControlApiState>) -> Response {
    control_json(
        StatusCode::OK,
        serde_json::json!({"schema_version": 1, "ok": true, "rules": state.plane.temporary_rules()}),
    )
}

pub(super) fn temporary_rule_from_body(body: &[u8]) -> std::result::Result<String, String> {
    let value: Value = serde_json::from_slice(body).map_err(|_| "invalid temporary rule JSON")?;
    value
        .get("rule")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| "temporary rule JSON requires a rule string".into())
}

pub(super) async fn control_temporary_rule_add(
    State(state): State<ControlApiState>,
    body: Bytes,
) -> Response {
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

pub(super) async fn control_temporary_rule_replace(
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

pub(super) async fn control_temporary_rule_remove(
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

pub(super) async fn control_temporary_rules_clear(
    State(state): State<ControlApiState>,
) -> Response {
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

pub(super) async fn control_not_found() -> Response {
    control_error(StatusCode::NOT_FOUND, "not found")
}
