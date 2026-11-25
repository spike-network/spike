use super::*;
use serde_json::Value;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::mpsc::{self, Receiver};
use std::thread::{self, JoinHandle};
use std::time::Instant;

fn accept_with_deadline<T>(mut accept: impl FnMut() -> std::io::Result<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        match accept() {
            Ok(stream) => return stream,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(Instant::now() < deadline, "mock accept timed out");
                thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("mock accept failed: {error}"),
        }
    }
}

#[cfg(unix)]
struct SocketDirectory(PathBuf);

#[cfg(unix)]
impl Drop for SocketDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(self.0.join("api.sock"));
        let _ = std::fs::remove_dir(&self.0);
    }
}

fn status_body(schema_version: u32) -> Vec<u8> {
    serde_json::to_vec(&ControlStatusPayload {
        schema_version,
        ok: true,
        revision: Some(7),
        profile: "profile.conf".into(),
        loaded_at_unix: 123,
        uptime_seconds: None,
        core_version: None,
        core_commit: None,
        app_version: None,
        platform_os: None,
        platform_os_version: None,
        platform_arch: None,
        device_model: None,
        groups: 2,
        leaves: 3,
        rules: 4,
        geoip_loaded: false,
        geodata: None,
        dns_servers: vec!["198.51.100.53".into()],
        listeners: Vec::new(),
        gateway: Some(ControlGatewayPlan {
            forwarding_enabled: true,
            interfaces: vec!["eth0".into()],
            restricted_to_lan: true,
            client_restriction: GatewayClientRestriction::Lan,
            client_cidrs: vec!["192.0.2.0/24".into()],
            ipv6_forwarding_enabled: true,
            last_error: None,
        }),
        provider_refresh: None,
        network_change: None,
        network_setting: None,
        capture_restart_required: false,
        metered_mode: None,
        outbound: None,
        features: Vec::new(),
    })
    .unwrap()
}

fn serve_response<S>(
    mut stream: S,
    status: u16,
    body: Vec<u8>,
    advertised_length: Option<usize>,
    headers: Vec<(String, String)>,
    requests: &mpsc::Sender<Vec<u8>>,
) where
    S: Read + Write,
{
    let mut request = Vec::new();
    let mut chunk = [0_u8; 1024];
    let deadline = Instant::now() + Duration::from_secs(3);
    while let Ok(read) = stream.read(&mut chunk) {
        if read == 0 {
            break;
        }
        request.extend_from_slice(&chunk[..read]);
        assert!(request.len() <= 16 * 1024 && Instant::now() < deadline);
        if request.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
    }
    let _ = requests.send(request);
    let reason = match status {
        200 => "OK",
        302 => "Found",
        500 => "Internal Server Error",
        _ => "Error",
    };
    let mut response = format!("HTTP/1.1 {status} {reason}\r\nConnection: close\r\n").into_bytes();
    if let Some(length) = advertised_length {
        response.extend_from_slice(format!("Content-Length: {length}\r\n").as_bytes());
    }
    for (name, value) in headers {
        response.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    response.extend_from_slice(b"\r\n");
    response.extend_from_slice(&body);
    let _ = stream.write_all(&response);
}

fn spawn_http_server(
    status: u16,
    body: Vec<u8>,
    advertised_length: Option<usize>,
    headers: Vec<(String, String)>,
) -> (String, Receiver<Vec<u8>>, JoinHandle<()>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let (sender, requests) = mpsc::channel();
    let handle = thread::spawn(move || {
        let (stream, _) = accept_with_deadline(|| listener.accept());
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        serve_response(stream, status, body, advertised_length, headers, &sender);
    });
    (format!("http://{address}"), requests, handle)
}

fn join_request(requests: Receiver<Vec<u8>>, handle: JoinHandle<()>) -> Vec<u8> {
    let request = requests
        .recv_timeout(Duration::from_secs(2))
        .expect("mock server did not receive a request");
    handle.join().unwrap();
    request
}

#[test]
fn dns_query_omits_unset_interface() {
    let body = serde_json::to_vec(&serde_json::json!({
        "schema_version": CONTROL_DNS_SCHEMA_VERSION,
        "ok": true,
        "revision": 1,
        "name": "example.com",
        "qtype": "A",
        "mode": "client",
        "source": "fake-ip",
        "cached": false,
        "addresses": ["198.18.1.1"],
        "steps": [{"stage": "fake-ip", "status": "allocated-deferred", "latency_ms": 0}]
    }))
    .unwrap();
    let (url, requests, handle) =
        spawn_http_server(200, body.clone(), Some(body.len()), Vec::new());
    let client = ControlApiClient::new(&url, None, Duration::from_secs(2)).unwrap();
    client.query_dns("example.com", "A", true, None).unwrap();
    let request = String::from_utf8(join_request(requests, handle)).unwrap();
    let payload: Value = serde_json::from_str(request.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    assert_eq!(payload["client"], true);
    assert!(payload.get("interface").is_none());
}

#[test]
fn rule_usage_fetches_and_validates_multiple_pages() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let (sender, requests) = mpsc::channel();
    let handle = thread::spawn(move || {
        for offset in 0..2 {
            let (stream, _) = accept_with_deadline(|| listener.accept());
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let page = ControlRuleUsage {
                schema_version: CONTROL_RULE_USAGE_SCHEMA_VERSION,
                ok: true,
                revision: 7,
                temporary_generation: 3,
                offset,
                total: 2,
                rules: vec![ControlRuleUsageEntry {
                    id: format!("DOMAIN#{offset}"),
                    rule: format!("DOMAIN,host{offset}.test,DIRECT"),
                    hits: offset as u64,
                    origin: None,
                    temporary_rule_id: None,
                }],
            };
            let body = serde_json::to_vec(&page).unwrap();
            serve_response(stream, 200, body.clone(), Some(body.len()), vec![], &sender);
        }
    });
    let client =
        ControlApiClient::new(&format!("http://{address}"), None, Duration::from_secs(2)).unwrap();
    let usage = client.rule_usage().unwrap();
    assert_eq!(usage.total, 2);
    assert_eq!(usage.rules.len(), 2);
    assert_eq!(usage.rules[1].hits, 1);
    let first = requests.recv_timeout(Duration::from_secs(2)).unwrap();
    let second = requests.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(String::from_utf8_lossy(&first).contains("offset=0&limit=256"));
    assert!(String::from_utf8_lossy(&second).contains("offset=1&limit=256"));
    handle.join().unwrap();
}

#[test]
fn normalizes_base_url_and_rejects_embedded_credentials() {
    let client = ControlApiClient::new(
        "http://127.0.0.1:6153/control",
        None,
        Duration::from_secs(1),
    )
    .unwrap();
    assert_eq!(client.base_url().as_str(), "http://127.0.0.1:6153/control/");

    let error = ControlApiClient::new("http://secret@127.0.0.1:6153", None, Duration::from_secs(1))
        .err()
        .unwrap();
    assert_eq!(error.kind(), ControlFailureKind::Error);
    assert!(!error.to_string().contains("secret"));
}

#[cfg(unix)]
#[test]
fn unix_socket_client_uses_spike_native_paths_and_reports_the_socket() {
    let path = PathBuf::from("/run/spike/control.sock");
    let client = ControlApiClient::new_unix_socket(&path, None, Duration::from_secs(1)).unwrap();
    assert_eq!(client.unix_socket(), Some(path.as_path()));
    let endpoint = client.endpoint("status").unwrap();
    assert_eq!(endpoint.as_str(), "http://localhost/spike/status");
    assert_eq!(
        client.endpoint_label(&endpoint),
        "unix:///run/spike/control.sock/spike/status"
    );
    assert!(
        ControlApiClient::new_unix_socket(Path::new("control.sock"), None, Duration::from_secs(1))
            .is_err()
    );
}

#[test]
fn authentication_debug_output_is_redacted() {
    for auth in [
        ControlAuth::bearer("bearer-secret"),
        ControlAuth::basic("admin", "basic-secret"),
    ] {
        let debug = format!("{auth:?}");
        assert!(!debug.contains("bearer-secret"));
        assert!(!debug.contains("basic-secret"));
        assert!(!debug.contains("admin"));
        assert!(debug.contains("<redacted>"));
    }
}

#[test]
fn rejects_invalid_authentication_values_as_configuration_errors() {
    for auth in [
        ControlAuth::bearer("invalid\0token"),
        ControlAuth::basic("", "password"),
    ] {
        let error =
            ControlApiClient::new("http://127.0.0.1:6153", Some(auth), Duration::from_secs(1))
                .err()
                .unwrap();
        assert_eq!(error.kind(), ControlFailureKind::Error);
    }
}

#[test]
fn error_kinds_are_stable() {
    assert_eq!(
        ControlClientError::Unavailable {
            endpoint: "http://localhost/status".into(),
            detail: "connection failed".into(),
        }
        .kind(),
        ControlFailureKind::Unavailable
    );
    assert_eq!(
        ControlClientError::Authentication {
            endpoint: "http://localhost/status".into(),
        }
        .kind(),
        ControlFailureKind::Authentication
    );
    assert_eq!(
        ControlClientError::InvalidStatus("bad".into()).kind(),
        ControlFailureKind::Error
    );
}

#[test]
fn group_test_result_validates_udp_fields_independently() {
    let valid = ControlGroupTestResult {
        member: "Node".into(),
        paths: Vec::new(),
        underlying: None,
        ok: true,
        latency_ms: Some(20),
        error: None,
        tested_at_unix_ms: Some(1),
        udp_ok: Some(false),
        udp_latency_ms: Some(500),
        udp_error: Some("timeout".into()),
        error_code: None,
        udp_error_code: Some("net.timeout".into()),
    };
    assert!(!group_test_result_is_invalid(&valid));

    let mut invalidated = valid.clone();
    invalidated.udp_latency_ms = None;
    invalidated.udp_error = Some("underlying selection changed during group probe".into());
    assert!(!group_test_result_is_invalid(&invalidated));
    invalidated.udp_ok = Some(true);
    invalidated.udp_error = None;
    assert!(group_test_result_is_invalid(&invalidated));

    let mut routed = valid.clone();
    routed.paths = vec![vec!["Outer".into(), "Inner".into(), "Node".into()]];
    routed.underlying = Some("Relay".into());
    assert!(!group_test_result_is_invalid(&routed));
    let roundtrip: ControlGroupTestResult =
        serde_json::from_value(serde_json::to_value(&routed).unwrap()).unwrap();
    assert_eq!(roundtrip, routed);
    routed.paths[0].pop();
    assert!(group_test_result_is_invalid(&routed));
    let mut legacy = serde_json::to_value(&valid).unwrap();
    legacy.as_object_mut().unwrap().remove("paths");
    legacy.as_object_mut().unwrap().remove("underlying");
    assert_eq!(
        serde_json::from_value::<ControlGroupTestResult>(legacy).unwrap(),
        valid
    );

    let mut invalid = valid.clone();
    invalid.udp_error = None;
    assert!(group_test_result_is_invalid(&invalid));

    let tcp_only = ControlGroupTestResult {
        udp_ok: None,
        udp_latency_ms: None,
        udp_error: None,
        ..valid
    };
    assert!(!group_test_result_is_invalid(&tcp_only));
}

#[test]
fn group_selection_basis_is_additive_for_legacy_responses() {
    let group = ControlGroup {
        name: "Auto".into(),
        kind: "fallback".into(),
        members: vec!["A".into(), "B".into()],
        member_info: Vec::new(),
        hidden: false,
        category: None,
        selected: Some("B".into()),
        selection_basis: Some("first_available_member".into()),
        override_member: None,
        underlying_proxy: None,
        smart: None,
    };
    let mut value = serde_json::to_value(group).unwrap();
    assert_eq!(
        value.get("selection_basis").and_then(Value::as_str),
        Some("first_available_member")
    );

    value.as_object_mut().unwrap().remove("selection_basis");
    let legacy: ControlGroup = serde_json::from_value(value).unwrap();
    assert_eq!(legacy.selection_basis, None);
}

#[test]
fn http_status_preserves_auth_and_shared_gateway_payload() {
    let body = status_body(CONTROL_STATUS_SCHEMA_VERSION);
    let (url, requests, handle) =
        spawn_http_server(200, body.clone(), Some(body.len()), Vec::new());
    let client = ControlApiClient::new(
        &url,
        Some(ControlAuth::bearer("mock-token")),
        Duration::from_secs(2),
    )
    .unwrap();
    let status = client.status().unwrap();
    assert_eq!(status.gateway.unwrap().interfaces, vec!["eth0"]);
    let request = String::from_utf8(join_request(requests, handle)).unwrap();
    assert!(request.contains("GET /spike/status HTTP/1.1"));
    assert!(request.contains("authorization: Bearer mock-token"));
    assert!(request.contains("spike-control-api-version: 1"));
    assert!(request.contains(concat!("user-agent: spike/", env!("CARGO_PKG_VERSION"))));
}

#[cfg(unix)]
#[test]
fn unix_socket_status_uses_the_same_wire_contract() {
    use std::os::unix::net::UnixListener;

    let directory = std::env::temp_dir().join(format!(
        "ctl-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&directory).unwrap();
    let directory = SocketDirectory(directory);
    let path = directory.0.join("api.sock");
    let listener = UnixListener::bind(&path).unwrap();
    listener.set_nonblocking(true).unwrap();
    let (sender, requests) = mpsc::channel();
    let handle = thread::spawn(move || {
        let (stream, _) = accept_with_deadline(|| listener.accept());
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let body = status_body(CONTROL_STATUS_SCHEMA_VERSION);
        let length = body.len();
        serve_response(stream, 200, body, Some(length), Vec::new(), &sender);
    });
    let client = ControlApiClient::new_unix_socket(&path, None, Duration::from_secs(2)).unwrap();
    assert_eq!(client.status().unwrap().profile, "profile.conf");
    let request = String::from_utf8(join_request(requests, handle)).unwrap();
    assert!(request.contains("GET /spike/status HTTP/1.1"));
}

#[test]
fn client_does_not_follow_redirects() {
    let (url, requests, handle) = spawn_http_server(
        302,
        Vec::new(),
        Some(0),
        vec![("Location".into(), "/redirect".into())],
    );
    let client = ControlApiClient::new(&url, None, Duration::from_secs(2)).unwrap();
    let error = client.get_json::<Value>("status").unwrap_err();
    assert!(matches!(error, ControlClientError::Api { status: 302, .. }));
    let _ = join_request(requests, handle);
}

#[test]
fn client_rejects_announced_oversized_responses() {
    let (url, requests, handle) = spawn_http_server(
        200,
        Vec::new(),
        Some(MAX_CONTROL_RESPONSE_BYTES + 1),
        Vec::new(),
    );
    let client = ControlApiClient::new(&url, None, Duration::from_secs(2)).unwrap();
    let error = client.get_json::<Value>("status").unwrap_err();
    assert!(matches!(
        error,
        ControlClientError::ResponseTooLarge {
            limit: MAX_CONTROL_RESPONSE_BYTES,
            ..
        }
    ));
    let _ = join_request(requests, handle);
}

#[test]
fn client_reports_malformed_and_incompatible_status_payloads() {
    let (url, requests, handle) = spawn_http_server(200, b"not-json".to_vec(), Some(8), Vec::new());
    let client = ControlApiClient::new(&url, None, Duration::from_secs(2)).unwrap();
    assert!(matches!(
        client.get_json::<Value>("status").unwrap_err(),
        ControlClientError::InvalidJson { .. }
    ));
    let _ = join_request(requests, handle);

    let body = status_body(CONTROL_STATUS_SCHEMA_VERSION + 1);
    let (url, requests, handle) =
        spawn_http_server(200, body.clone(), Some(body.len()), Vec::new());
    let client = ControlApiClient::new(&url, None, Duration::from_secs(2)).unwrap();
    let error = client.status().unwrap_err();
    assert!(matches!(error, ControlClientError::InvalidStatus(_)));
    let _ = join_request(requests, handle);
}

#[test]
fn rejects_untrusted_https_certificate_with_ip_san() {
    ensure_rustls_provider();
    let certified = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    let rcgen::CertifiedKey { cert, signing_key } = certified;
    let server_config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert.der().clone()], signing_key.into())
    .unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (stream, _) = accept_with_deadline(|| listener.accept());
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let connection = rustls::ServerConnection::new(Arc::new(server_config)).unwrap();
        let mut stream = rustls::StreamOwned::new(connection, stream);
        let mut request = [0_u8; 1024];
        let error = stream.read(&mut request).unwrap_err();
        assert!(
            matches!(
                error
                    .get_ref()
                    .and_then(|error| error.downcast_ref::<rustls::Error>()),
                Some(rustls::Error::AlertReceived(
                    rustls::AlertDescription::UnknownCA
                ))
            ),
            "unexpected TLS error: {error}"
        );
    });
    let client =
        ControlApiClient::new(&format!("https://{address}"), None, Duration::from_secs(2)).unwrap();
    let error = client.status().unwrap_err();
    assert_eq!(error.kind(), ControlFailureKind::Unavailable);
    handle.join().unwrap();
}

#[test]
fn geodata_updates_share_reload_response_validation() {
    let value = serde_json::json!({
        "schema_version": CONTROL_RELOAD_SCHEMA_VERSION,
        "ok": true, "message": "reloaded", "revision": 8,
        "profile": "Active.conf", "loaded_at_unix": 123,
        "groups": 0, "leaves": 0, "rules": 1, "classification": "no_change"
    });
    let valid: ControlReload = serde_json::from_value(value).unwrap();
    assert!(validate_reload(&valid).is_ok());
    let mut invalid = valid.clone();
    invalid.ok = false;
    assert!(validate_reload(&invalid).is_err());
    invalid = valid.clone();
    invalid.schema_version += 1;
    assert!(validate_reload(&invalid).is_err());
    invalid = valid;
    invalid.classification = ControlReloadClassification::HotApply;
    assert!(validate_reload(&invalid).is_err());
    invalid.classification = ControlReloadClassification::Invalid;
    assert!(validate_reload(&invalid).is_err());
}

#[test]
fn validates_device_name_and_mac_contract_at_the_client_boundary() {
    assert_eq!(
        normalize_mac_address("aa:bb:cc:dd:ee:ff").as_deref(),
        Some("AA:BB:CC:DD:EE:FF")
    );
    for malformed in ["aa:bb:cc:dd:ee", "aa:bb:cc:dd:ee:gg", "aabb.ccdd.eeff"] {
        assert!(normalize_mac_address(malformed).is_none());
    }
    assert!(validate_device_name("").is_err());
    assert!(validate_device_name("contains\nnewline").is_err());
    assert!(validate_device_name(&"a".repeat(128)).is_ok());
    assert!(validate_device_name(&"a".repeat(129)).is_err());
}

#[test]
fn rejects_provider_refresh_task_without_process_identity() {
    let task = ControlProviderRefreshTask {
        schema_version: CONTROL_PROVIDER_REFRESH_TASK_SCHEMA_VERSION,
        id: 1,
        task_namespace: String::new(),
        status: ControlProviderRefreshTaskStatus::Running,
        provider_id: None,
        started_at_unix_ms: 1,
        completed_at_unix_ms: None,
        revision: None,
        error: None,
        error_code: None,
        error_args: Default::default(),
        provider_results: Vec::new(),
    };

    assert!(matches!(
        validate_provider_refresh_task(&task),
        Err(ControlClientError::InvalidReload(_))
    ));
}

#[test]
fn refresh_tasks_accept_running_joined_items_and_partial_activation_revisions() {
    let mut task: ControlProviderRefreshTask = serde_json::from_value(serde_json::json!({
        "schema_version":CONTROL_PROVIDER_REFRESH_TASK_SCHEMA_VERSION,"id":1,"task_namespace":"mock-runtime",
        "status":"running","started_at_unix_ms":1,
        "provider_results":[{"provider_id":"mock-a","status":"running","joined":true}]
    })).unwrap();
    validate_provider_refresh_task(&task).unwrap();
    task.status = ControlProviderRefreshTaskStatus::Failed;
    task.completed_at_unix_ms = Some(2);
    task.revision = Some(3);
    task.error = Some("1 external resource(s) did not update".into());
    task.provider_results[0].status = ControlProviderRefreshItemStatus::Failed;
    task.provider_results[0].error = Some("Mock failure".into());
    validate_provider_refresh_task(&task).unwrap();
}

#[test]
fn client_bounds_bodies_without_content_length() {
    let (url, requests, handle) = spawn_http_server(
        200,
        vec![b' '; MAX_CONTROL_RESPONSE_BYTES + 1],
        None,
        Vec::new(),
    );
    let client = ControlApiClient::new(&url, None, Duration::from_secs(2)).unwrap();
    assert!(matches!(
        client.status().unwrap_err(),
        ControlClientError::ResponseTooLarge { .. }
    ));
    let _ = join_request(requests, handle);
}
