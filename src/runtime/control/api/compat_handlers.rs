use super::*;

pub(super) fn spike_feature_enabled(state: &ControlApiState, name: &str) -> Option<bool> {
    let snap = state.plane.current();
    match name {
        "mitm" => Some(snap.http_inspect.mitm_available()),
        "rewrite" => Some(
            !snap.http_inspect.rewrite.url.is_empty()
                || !snap.http_inspect.rewrite.headers.is_empty()
                || !snap.http_inspect.body.is_empty()
                || !snap.http_inspect.map_local.is_empty(),
        ),
        "scripting" => Some(snap.scripts.has_configured_scripts()),
        "capture" => state
            .plane
            .readiness()
            .checks
            .iter()
            .find(|check| check.name == "capture")
            .and_then(|check| check.expected)
            .map(|expected| expected > 0),
        "system_proxy" | "enhanced_mode" => state.plane.spike_feature_enabled(name),
        _ => None,
    }
}

pub(super) async fn spike_feature(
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

pub(super) async fn spike_feature_set(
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

pub(super) async fn spike_outbound(State(state): State<ControlApiState>) -> Response {
    let outbound = state.plane.outbound();
    control_json(
        StatusCode::OK,
        serde_json::json!({ "mode": spike_outbound_mode(outbound.mode) }),
    )
}

pub(super) async fn spike_outbound_set(
    State(state): State<ControlApiState>,
    body: Bytes,
) -> Response {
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
        Err(error) => anyhow_control_error(StatusCode::BAD_REQUEST, &error),
    }
}

pub(super) async fn spike_outbound_global(State(state): State<ControlApiState>) -> Response {
    let outbound = state.plane.outbound();
    control_json(
        StatusCode::OK,
        serde_json::json!({ "policy": outbound.global_policy }),
    )
}

pub(super) async fn spike_outbound_global_set(
    State(state): State<ControlApiState>,
    body: Bytes,
) -> Response {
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
        Err(error) => anyhow_control_error(StatusCode::BAD_REQUEST, &error),
    }
}

pub(super) async fn spike_policies(
    State(state): State<ControlApiState>,
    RawQuery(query): RawQuery,
) -> Response {
    let query = parse_http_api_query(query.as_deref());
    let include_external =
        crate::runtime::http_api::context::http_api_flag(query.get("include_external").cloned());
    control_json(
        StatusCode::OK,
        state.plane.policies_http_api(include_external).await,
    )
}

pub(super) async fn spike_policy_groups(State(state): State<ControlApiState>) -> Response {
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

pub(super) async fn spike_policy_group_select(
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

pub(super) async fn spike_policy_group_select_set(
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
        Err(error) => anyhow_control_error(StatusCode::BAD_REQUEST, &error),
    }
}

pub(super) async fn surge_policy_detail(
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

pub(super) async fn surge_policy_group_test_results(
    State(state): State<ControlApiState>,
) -> Response {
    control_json(
        StatusCode::OK,
        state.plane.surge_policy_group_test_results().await,
    )
}

pub(super) async fn surge_policy_group_test(
    State(state): State<ControlApiState>,
    body: Bytes,
) -> Response {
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

pub(super) async fn surge_requests_recent(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.surge_requests(false).await)
}

pub(super) async fn surge_requests_active(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.surge_requests(true).await)
}

pub(super) async fn surge_requests_kill(
    State(state): State<ControlApiState>,
    body: Bytes,
) -> Response {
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

pub(super) async fn surge_events(
    State(state): State<ControlApiState>,
    RawQuery(query): RawQuery,
) -> Response {
    let query = parse_http_api_query(query.as_deref());
    control_json(StatusCode::OK, state.plane.surge_events(&query))
}

pub(super) async fn surge_rules(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.surge_rules())
}

pub(super) async fn surge_traffic(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.surge_traffic().await)
}

pub(super) async fn surge_traffic_speed(State(state): State<ControlApiState>) -> Response {
    control_json(StatusCode::OK, state.plane.surge_traffic_speed())
}

pub(super) async fn surge_log_level(State(state): State<ControlApiState>, body: Bytes) -> Response {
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

pub(super) async fn surge_unsupported() -> Response {
    control_json(
        StatusCode::NOT_IMPLEMENTED,
        surge_unsupported_value("this official Surge HTTP API endpoint is not mapped by Spike"),
    )
}
