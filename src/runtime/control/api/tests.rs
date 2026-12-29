#[tokio::test(start_paused = true)]
async fn dashboard_poll_releases_its_permit_on_idle_timeout_or_listener_exit() {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};

    let app = AxumRouter::new()
        .route(
            "/spike/refresh/summary",
            get(|| async { control_response("ok".into_response()) }),
        )
        .layer(middleware::from_fn(dashboard_poll_response));
    let permits = Arc::new(Semaphore::new(1));
    for stop in [false, true] {
        let shutdown = CancellationToken::new();
        let (mut client, server) = tokio::io::duplex(1024);
        serve_control_connection(server, &app, &permits, None, Some(shutdown.clone())).await;
        client
            .write_all(b"GET /spike/refresh/summary HTTP/1.1\r\nHost: localhost\r\nX-Key: mock-secret\r\n\r\n")
            .await
            .unwrap();
        let mut reader = BufReader::new(client);
        let mut line = String::new();
        loop {
            line.clear();
            assert_ne!(reader.read_line(&mut line).await.unwrap(), 0);
            if line == "\r\n" {
                break;
            }
        }
        let mut body = [0; 2];
        reader.read_exact(&mut body).await.unwrap();
        assert_eq!(&body, b"ok");
        assert_eq!(permits.available_permits(), 0);
        if stop {
            shutdown.cancel();
        } else {
            tokio::time::advance(CONTROL_READ_TIMEOUT).await;
        }
        let _permit = tokio::time::timeout(Duration::from_secs(1), permits.acquire())
            .await
            .expect("idle socket should release its control slot")
            .unwrap();
    }
}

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

fn provider_status(enabled: bool, consecutive_failures: u32) -> crate::runtime::ControlProviders {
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
        content_path: None,
    }
}

fn control_provider(provider: &ExternalProvider, updated: u64) -> crate::runtime::ControlProvider {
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
        content_path: None,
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
        "/spike/refresh/stream?x-key=mock-secret",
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
