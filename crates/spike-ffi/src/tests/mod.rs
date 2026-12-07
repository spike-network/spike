#[cfg(unix)]
mod editor_save_acceptance;
#[cfg(unix)]
mod named_tunnel_copy_requests;
use super::*;
#[cfg(unix)]
use crate::request::editor_authorization_view;
use serde_json::json;
use spike_core::runtime::ProviderRefreshRequestError;
use spike_core::runtime::{OutboundMode, ProviderRefreshTaskNotFound};
use std::io::{Read, Write};
use std::path::Path;

mod editor_abi;
mod runtime_abi;

#[test]
fn network_unavailable_envelope_uses_only_the_typed_cause() {
    let encode = |error| serde_json::from_str::<Value>(&envelope(Err(error))).unwrap();
    let typed = encode(
        anyhow::Error::new(spike_core::runtime::NetworkUnavailable)
            .context("resolve physical outlet before preparing TUN"),
    );
    assert_eq!(typed["code"], "network_unavailable");
    assert_eq!(typed["ok"], false);
    for message in [spike_core::runtime::NetworkUnavailable.to_string(),
        "macOS reachability did not report any interfaces".into(),
        "macOS IPv4 and IPv6 default routes use different physical interfaces (mock-one and mock-two)".into()] {
        assert!(encode(anyhow!(message)).get("code").is_none());
    }
}

#[test]
fn embedded_error_envelope_preserves_provider_refresh_codes() {
    let value = |result| serde_json::from_str::<Value>(&envelope(result)).unwrap();
    assert_eq!(
        value(Ok(json!({"mock":true}))),
        json!({"ok":true,"result":{"mock":true}})
    );
    assert_eq!(
        value(Err(anyhow!("Mock failure"))),
        json!({"ok":false,"error":"Mock failure"})
    );
    // Identical text without the typed cause must never acquire a code.
    assert_eq!(
        value(Err(anyhow!(
            ProviderRefreshRequestError::Disabled.to_string()
        )))["code"],
        Value::Null
    );
    for (error, code) in [
        (
            ProviderRefreshRequestError::Disabled,
            "provider_refresh_disabled",
        ),
        (
            ProviderRefreshRequestError::NotFound,
            "provider_refresh_not_found",
        ),
    ] {
        let result = value(Err(anyhow::Error::new(error).context("Mock context")));
        assert_eq!(result["code"], code);
        assert_eq!(result["ok"], false);
        assert!(
            result["error"]
                .as_str()
                .unwrap()
                .starts_with("Mock context:")
        );
    }
    assert!(
        value(Err(anyhow::Error::new(
            ProviderRefreshRequestError::Failed(anyhow!("Mock failure"))
        )))
        .get("code")
        .is_none()
    );
}

#[test]
fn provider_refresh_request_accepts_explicit_ids() {
    let request: RuntimeRequest =
        serde_json::from_str(r#"{"command":"start_provider_refresh","ids":["mock-a","mock-b"]}"#)
            .unwrap();
    match request {
        RuntimeRequest::StartProviderRefresh { id, ids } => {
            assert!(id.is_none());
            assert_eq!(ids, Some(vec!["mock-a".into(), "mock-b".into()]));
        }
        _ => panic!("wrong command"),
    }
}

#[test]
fn envelope_carries_innermost_code_and_args_through_context() {
    use spike_core::runtime::user_error::{UserError, codes};
    let error = anyhow::Error::new(
        UserError::new(&codes::PROFILE_GROUP_MEMBER_UNAVAILABLE)
            .arg("group", "Group-A")
            .arg("member", "Missing-B"),
    )
    .context("validate group policy references")
    .context("load profile");
    let value: Value = serde_json::from_str(&envelope(Err(error))).unwrap();
    assert_eq!(
        value,
        json!({
            "ok": false,
            "error": "load profile: validate group policy references: \
                Policy group Group-A references an unavailable policy",
            "code": "profile.group_member_unavailable",
            "args": {"group": "Group-A", "member": "Missing-B"},
        })
    );
}

#[test]
fn create_ex_reports_the_error_envelope_and_create_keeps_the_message() {
    let config = CString::new("{").unwrap();
    let mut plain = ptr::null_mut();
    let mut coded = ptr::null_mut();
    // SAFETY: Live NUL-terminated input and writable error storage.
    let runtime = unsafe { spike_runtime_create(config.as_ptr(), &mut plain) };
    assert!(runtime.is_null());
    // SAFETY: As above.
    let runtime = unsafe { spike_runtime_create_ex(config.as_ptr(), &mut coded) };
    assert!(runtime.is_null());
    // SAFETY: Both pointers were just returned by the constructors.
    let (plain, coded) = unsafe {
        (
            CString::from_raw(plain).into_string().unwrap(),
            CString::from_raw(coded).into_string().unwrap(),
        )
    };
    assert!(plain.starts_with("parse engine configuration: "));
    let coded: Value = serde_json::from_str(&coded).unwrap();
    assert_eq!(coded["ok"], false);
    assert_eq!(coded["error"], plain);
    assert!(coded.get("code").is_none());
}

#[test]
fn missing_provider_refresh_task_has_its_own_code() {
    let error = anyhow::Error::new(ProviderRefreshTaskNotFound { id: 23 });
    let value: Value = serde_json::from_str(&envelope(Err(error))).unwrap();
    assert_eq!(
        value,
        json!({"ok":false,"error":"unknown external resource refresh task 23",
        "code":"provider_refresh_task_not_found","args":{"id":"23"}})
    );
    let resource: Value =
        serde_json::from_str(&envelope(Err(ProviderRefreshRequestError::NotFound.into()))).unwrap();
    assert_eq!(resource["code"], "provider_refresh_not_found");
}

unsafe extern "C" fn scripted_socket_owners(
    queries: *const SpikeSocketOwnerQuery,
    count: u32,
    pids: *mut i32,
) -> i32 {
    let queries = unsafe { std::slice::from_raw_parts(queries, count as usize) };
    let pids = unsafe { std::slice::from_raw_parts_mut(pids, count as usize) };
    for (query, pid) in queries.iter().zip(pids) {
        let address = &query.address[..usize::from(query.address_length)];
        *pid = match (query.udp, address, query.port) {
            (0, [198, 18, 0, 1], 63099) => 581,
            (1, [198, 18, 0, 1], 63099) => 0,
            (_, [0xfd, 0, .., 2], 63099) => 582,
            (_, _, 1) => return -1,
            _ => -1,
        };
    }
    0
}

#[test]
fn socket_owner_lookup_passes_canonical_source_addresses_in_one_batch() {
    let query = |udp, source: &str| spike_core::runtime::SocketOwnerQuery {
        udp,
        source: source.parse().unwrap(),
    };
    let lookup = scripted_socket_owners;
    assert_eq!(
        socket_owners(
            lookup,
            &[
                query(false, "[::ffff:198.18.0.1]:63099"),
                query(true, "198.18.0.1:63099"),
                query(false, "[fd00::2]:63099"),
            ]
        ),
        Ok(vec![Some(581), None, Some(582)])
    );
    // An entry the host could not answer fails the batch.
    assert_eq!(
        socket_owners(
            lookup,
            &[
                query(false, "198.18.0.1:63099"),
                query(false, "198.18.0.1:63100")
            ]
        ),
        Err(())
    );
    assert_eq!(
        socket_owners(lookup, &[query(false, "198.18.0.1:1")]),
        Err(())
    );
}
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub(crate) static NEXT_TEST_ROOT_ID: AtomicU64 = AtomicU64::new(0);

#[test]
fn geodata_update_command_decodes_database_and_profile_binding() {
    for (name, target) in [
        (
            "country",
            spike_core::runtime::ControlGeodataDatabase::Country,
        ),
        ("asn", spike_core::runtime::ControlGeodataDatabase::Asn),
    ] {
        let request: RuntimeRequest = serde_json::from_value(json!({
            "command": "update_geodata", "database": name, "expected_profile": "/mock/Active.conf"
        }))
        .unwrap();
        let RuntimeRequest::UpdateGeodata {
            database,
            expected_profile,
        } = request
        else {
            panic!("wrong geodata command");
        };
        assert_eq!(database, target);
        assert_eq!(expected_profile, Some(PathBuf::from("/mock/Active.conf")));
    }
    for value in [
        json!({ "command": "update_geodata" }),
        json!({ "command": "update_geodata", "database": "all" }),
    ] {
        assert!(serde_json::from_value::<RuntimeRequest>(value).is_err());
    }
}

#[cfg(unix)]
fn abi_request(runtime: &mut SpikeRuntime, request: serde_json::Value) -> serde_json::Value {
    let input = CString::new(request.to_string()).unwrap();
    // Both pointers remain live throughout the synchronous ABI call.
    let output = unsafe { spike_runtime_request(runtime, input.as_ptr()) };
    assert!(!output.is_null());
    let text = unsafe { CStr::from_ptr(output) }
        .to_str()
        .unwrap()
        .to_owned();
    unsafe { spike_string_free(output) };
    serde_json::from_str(&text).unwrap()
}

#[cfg(unix)]
fn wait_editor_task(runtime: &mut SpikeRuntime, id: &serde_json::Value) -> serde_json::Value {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let response = abi_request(runtime, json!({"command":"editor_protocol_test","id":id}));
        assert_eq!(response["ok"], true, "{response}");
        if !matches!(
            response["result"]["status"].as_str(),
            Some("running" | "cancelling")
        ) {
            return response;
        }
        assert!(Instant::now() < deadline, "editor task did not settle");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn removed_packet_socket_is_rejected_before_profile_or_directory_access() {
    let config: EmbeddedConfig = serde_json::from_value(json!({
        "profile_path": "/missing/profile.conf", "packet_tunnel_socket": "/missing/bridge.sock"
    }))
    .unwrap();
    assert!(
        config
            .into_options()
            .err()
            .unwrap()
            .to_string()
            .contains("packet_tunnel_socket has been removed")
    );
}

fn reserve_port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn post_stop(port: u16) -> String {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
    stream
        .write_all(
            b"POST /spike/stop HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer test-token\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    response
}

unsafe extern "C" fn send_async_response(context: *mut c_void, response: *mut c_char) {
    // SAFETY: Tests pass a boxed `Sender<String>`; the callback runs once
    // and takes ownership of it.
    let sender = unsafe { Box::from_raw(context.cast::<std::sync::mpsc::Sender<String>>()) };
    let text = unsafe { CStr::from_ptr(response) }
        .to_str()
        .unwrap()
        .to_owned();
    unsafe { spike_string_free(response) };
    sender.send(text).unwrap();
}

fn async_request(runtime: *mut SpikeRuntime, request: &str) -> std::sync::mpsc::Receiver<String> {
    let (sender, receiver) = std::sync::mpsc::channel();
    let context = Box::into_raw(Box::new(sender));
    let input = CString::new(request).unwrap();
    unsafe {
        spike_runtime_request_async(
            runtime,
            input.as_ptr(),
            Some(send_async_response),
            context.cast(),
        );
    }
    receiver
}

fn async_envelope(receiver: &std::sync::mpsc::Receiver<String>) -> serde_json::Value {
    let text = receiver.recv_timeout(Duration::from_secs(10)).unwrap();
    assert!(
        receiver.recv_timeout(Duration::from_millis(50)).is_err(),
        "callback ran more than once"
    );
    serde_json::from_str(&text).unwrap()
}

#[test]
fn async_request_reports_immediate_failures_through_the_callback() {
    let null = async_envelope(&async_request(ptr::null_mut(), r#"{"command":"status"}"#));
    assert_eq!(null["ok"], false);
    assert!(null["error"].as_str().unwrap().contains("must not be null"));

    let (runtime, root, _) = start_test_runtime();
    let runtime = Box::into_raw(Box::new(runtime));
    let malformed = async_envelope(&async_request(runtime, r#"{"command":"mock-unknown"}"#));
    assert_eq!(malformed["ok"], false);
    assert!(
        malformed["error"]
            .as_str()
            .unwrap()
            .contains("parse runtime request")
    );
    unsafe { spike_runtime_destroy(runtime) };
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn async_request_not_ready_error_runs_callback_off_calling_thread() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "spike-ffi-async-thread-{}-{nonce}-{}",
        std::process::id(),
        NEXT_TEST_ROOT_ID.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir(&root).unwrap();
    let profile = root.join("mock.conf");
    std::fs::write(&profile, "[Rule]\nFINAL,DIRECT\n").unwrap();
    let config: EmbeddedConfig = serde_json::from_value(json!({
        "profile_path": profile,
        "mixed_port": reserve_port(),
        "cache_dir": root.join("cache"),
        "state_dir": root.join("state"),
        "runtime_dir": root.join("run"),
    }))
    .unwrap();
    let runtime = SpikeRuntime::start(config).unwrap();
    // Force shutdown before wait_until_ready so control_plane() returns an error,
    // ensuring request_async takes the plane() error branch.
    runtime.control.force_shutdown();

    let caller_thread = std::thread::current().id();
    let (tx, rx) = std::sync::mpsc::channel::<(std::thread::ThreadId, String)>();
    unsafe extern "C" fn record_thread(context: *mut c_void, response: *mut c_char) {
        let tx = unsafe {
            Box::from_raw(
                context.cast::<std::sync::mpsc::Sender<(std::thread::ThreadId, String)>>(),
            )
        };
        let text = unsafe { CStr::from_ptr(response) }
            .to_str()
            .unwrap()
            .to_owned();
        unsafe { spike_string_free(response) };
        tx.send((std::thread::current().id(), text)).unwrap();
    }
    let runtime = Box::into_raw(Box::new(runtime));
    let input = CString::new(r#"{"command":"readiness"}"#).unwrap();
    let ctx = Box::into_raw(Box::new(tx));
    unsafe {
        spike_runtime_request_async(runtime, input.as_ptr(), Some(record_thread), ctx.cast());
    }
    let (callback_thread, text) = rx.recv_timeout(Duration::from_secs(10)).unwrap();
    let envelope: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(envelope["ok"], false);
    assert_ne!(
        callback_thread, caller_thread,
        "request_async callback must run on an executor thread, never synchronously on the caller thread"
    );
    unsafe { spike_runtime_destroy(runtime) };
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn async_request_matches_the_blocking_envelope() {
    let (runtime, root, _) = start_test_runtime();
    let blocking = runtime.request(RuntimeRequest::Readiness).unwrap();
    let runtime = Box::into_raw(Box::new(runtime));
    let receiver = async_request(runtime, r#"{"command":"readiness"}"#);
    let envelope = async_envelope(&receiver);
    assert_eq!(envelope["ok"], true, "{envelope}");
    assert_eq!(envelope["result"], blocking);
    unsafe { spike_runtime_destroy(runtime) };
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn dropped_async_completion_reports_stopping_once() {
    let (sender, receiver) = std::sync::mpsc::channel::<String>();
    let context = Box::into_raw(Box::new(sender));
    drop(RequestCompletion {
        callback: Some(send_async_response),
        context: context.cast(),
    });
    let envelope = async_envelope(&receiver);
    assert_eq!(envelope["ok"], false);
    assert_eq!(envelope["error"], "engine is stopping");
}

fn start_test_runtime() -> (SpikeRuntime, PathBuf, u16) {
    start_test_runtime_with_mitm("")
}

fn start_test_runtime_with_mitm(mitm: &str) -> (SpikeRuntime, PathBuf, u16) {
    start_test_runtime_with_setup(mitm, |_| {})
}

fn start_test_runtime_with_setup(
    extra: &str,
    setup: impl FnOnce(&Path),
) -> (SpikeRuntime, PathBuf, u16) {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "spike-ffi-stop-{}-{nonce}-{}",
        std::process::id(),
        NEXT_TEST_ROOT_ID.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir(&root).unwrap();
    setup(&root);
    let profile = root.join("profile.conf");
    std::fs::write(
        &profile,
        format!("[General]\nloglevel = error\n[Proxy Group]\nPROXY = select, DIRECT, REJECT\n[Rule]\nFINAL,PROXY\n{extra}"),
    )
    .unwrap();
    let port = reserve_port();
    let config: EmbeddedConfig = serde_json::from_value(json!({
        "profile_path": profile,
        "mixed_port": reserve_port(),
        "dashboard_api_port": port,
        "dashboard_api_token": "test-token",
        "cache_dir": root.join("cache"),
        "state_dir": root.join("state"),
        "runtime_dir": root.join("runtime"),
    }))
    .unwrap();
    let runtime = SpikeRuntime::start(config).unwrap();
    runtime.wait_ready(Some(Duration::from_secs(10))).unwrap();
    (runtime, root, port)
}

fn run_module_changes(
    runtime: &SpikeRuntime,
    id: &str,
    changes: serde_json::Value,
) -> serde_json::Value {
    let tasks = runtime.request(RuntimeRequest::ModuleUpdateTasks).unwrap();
    let request = serde_json::from_value(
        json!({"id":id,"task_namespace":tasks["task_namespace"],"changes":changes}),
    )
    .unwrap();
    runtime
        .request(RuntimeRequest::StartModuleUpdate { request })
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let task = runtime
            .request(RuntimeRequest::ModuleUpdate { id: id.into() })
            .unwrap();
        if task["status"] != "running" {
            return task;
        }
        assert!(Instant::now() < deadline, "module task did not settle");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn embedded_runtime_can_start_without_data_listeners() {
    let root = std::env::temp_dir().join(format!(
        "spike-ffi-no-listeners-{}-{}",
        std::process::id(),
        NEXT_TEST_ROOT_ID.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir(&root).unwrap();
    let profile = root.join("profile.conf");
    std::fs::write(
        &profile,
        "[General]\nloglevel=warning\n[Rule]\nFINAL,DIRECT,dns-failed\n",
    )
    .unwrap();
    let config = serde_json::from_value(json!({
        "profile_path": profile,
        "disable_default_mixed_listener": true,
        "cache_dir": root.join("cache"),
        "state_dir": root.join("state"),
        "runtime_dir": root.join("runtime"),
    }))
    .unwrap();
    let runtime = SpikeRuntime::start(config).unwrap();
    let ready = runtime.wait_ready(Some(Duration::from_secs(10)));
    let status = ready.and_then(|_| runtime.request(RuntimeRequest::Status));
    let rules = runtime.request(RuntimeRequest::Rules);
    let reset = runtime.request(RuntimeRequest::ResetRuleHits);
    runtime.control.shutdown();
    runtime.join();
    std::fs::remove_dir_all(root).unwrap();
    let status: spike_core::runtime::ControlStatus =
        serde_json::from_value(status.unwrap()).unwrap();
    assert!(status.ok);
    assert!(status.listeners.is_empty());
    let rules: spike_core::runtime::ControlRuleDeclarations =
        serde_json::from_value(rules.unwrap()).unwrap();
    assert!(rules.temporary_rules.is_empty());
    assert_eq!(rules.rules.len(), 1);
    assert_eq!(rules.rules[0].rule, "FINAL,DIRECT,dns-failed");
    assert_eq!(rules.rules[0].policy.as_deref(), Some("DIRECT"));
    assert_eq!(rules.rules[0].modifiers, ["dns-failed"]);
    let reset: spike_core::runtime::ControlRuleDeclarations =
        serde_json::from_value(reset.unwrap()).unwrap();
    assert_eq!(reset.rules, rules.rules);
    assert_eq!(rules.rules[0].line, 4);
    assert_eq!(rules.rules[0].expanded_rules, 1);
}

#[test]
fn embedded_log_directory_is_optional_and_passed_through_without_creating_it() {
    for directory in [None, Some("/tmp/mock-runtime-logs")] {
        let mut value = json!({"profile_path":"/tmp/mock-profile.conf"});
        if let Some(directory) = directory {
            value["log_directory"] = json!(directory);
        }
        let options = serde_json::from_value::<EmbeddedConfig>(value)
            .unwrap()
            .into_options()
            .unwrap();
        assert_eq!(
            options.log_directory.as_deref(),
            directory.map(std::path::Path::new)
        );
    }
}

#[test]
fn embedded_listen_override_is_explicit_and_does_not_change_control_host() {
    for host in [None, Some("127.0.0.1"), Some("::1")] {
        let mut value = json!({
            "profile_path":"/tmp/profile.example.test.conf",
            "dashboard_api_port":6177,
            "dashboard_api_token":"mock-token",
        });
        if let Some(host) = host {
            value["listen"] = json!(host);
        }
        let options = serde_json::from_value::<EmbeddedConfig>(value)
            .unwrap()
            .into_options()
            .unwrap();
        assert_eq!(options.listen.as_deref(), host);
        assert_eq!(options.api_listen.as_deref(), Some("127.0.0.1"));
    }
}

#[test]
fn embedded_default_mixed_suppression_is_opt_in() {
    for requested in [None, Some(false), Some(true)] {
        let mut value = json!({"profile_path":"/tmp/profile.example.test.conf"});
        if let Some(disabled) = requested {
            value["disable_default_mixed_listener"] = json!(disabled);
        }
        let options = serde_json::from_value::<EmbeddedConfig>(value)
            .unwrap()
            .into_options()
            .unwrap();
        assert_eq!(
            options.disable_default_mixed_listener,
            requested.unwrap_or(false)
        );
    }
}

#[test]
fn rejects_unknown_configuration_fields() {
    let error = serde_json::from_str::<EmbeddedConfig>(
        r#"{"profile_path":"/tmp/default.conf","unexpected":true}"#,
    )
    .expect_err("unknown fields must fail");
    assert!(error.to_string().contains("unknown field"));
}

#[test]
fn embedded_bundled_geodata_is_optional_and_separate_from_cache() {
    let country = PathBuf::from("/tmp/resources.example.test/Country.mmdb");
    let asn = PathBuf::from("/tmp/resources.example.test/ASN.mmdb");
    for supplied in [false, true] {
        let mut value = json!({"profile_path":"/tmp/profile.example.test.conf", "cache_dir":"/tmp/cache.example.test"});
        if supplied {
            value["bundled_geodata"] = json!({"country":country, "asn":asn});
        }
        let options = serde_json::from_value::<EmbeddedConfig>(value)
            .unwrap()
            .into_options()
            .unwrap();
        assert_eq!(
            options.bundled_geodata.country,
            supplied.then(|| country.clone())
        );
        assert_eq!(options.bundled_geodata.asn, supplied.then(|| asn.clone()));
        assert_eq!(
            options.directories.cache_dir,
            PathBuf::from("/tmp/cache.example.test")
        );
    }
}

#[test]
fn dashboard_control_endpoint_requires_port_and_token_together() {
    let missing_token = serde_json::from_str::<EmbeddedConfig>(
        r#"{"profile_path":"/tmp/default.conf","dashboard_api_port":6177}"#,
    )
    .unwrap()
    .into_options()
    .err()
    .expect("dashboard API without token must fail");
    assert!(missing_token.to_string().contains("configured together"));

    let config = serde_json::from_str::<EmbeddedConfig>(
        r#"{"profile_path":"/tmp/default.conf","dashboard_api_port":6177,"dashboard_api_token":"secret"}"#,
    )
    .unwrap()
    .into_options()
    .unwrap();
    assert_eq!(config.api_port, Some(6177));
    assert_eq!(config.api_listen.as_deref(), Some("127.0.0.1"));
    assert_eq!(config.api_token.as_deref(), Some("secret"));
    assert!(config.disable_control_web_dashboard);
    assert!(config.disable_control_tls);
}

#[cfg(unix)]
#[test]
fn invalid_tun_configuration_preserves_the_callers_descriptor() {
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;
    let (mut supplied, mut peer) = UnixStream::pair().unwrap();
    let invalid = CString::new("not json").unwrap();
    let mut error = ptr::null_mut();
    let runtime = unsafe {
        spike_runtime_create_with_tun(invalid.as_ptr(), supplied.as_raw_fd(), &mut error)
    };
    assert!(runtime.is_null());
    assert!(!error.is_null());
    unsafe { spike_string_free(error) };
    supplied.write_all(b"x").unwrap();
    let mut byte = [0];
    peer.read_exact(&mut byte).unwrap();
    assert_eq!(byte, *b"x");
    // No leaked duplicate may keep the stream open after the caller closes it.
    drop(supplied);
    peer.set_nonblocking(true).unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(1);
    loop {
        match peer.read(&mut byte) {
            Ok(0) => break,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(
                    std::time::Instant::now() < deadline,
                    "caller FD was retained"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
            result => panic!("expected EOF after caller FD closed, got {result:?}"),
        }
    }
}

#[test]
fn helper_mode_without_a_descriptor_fails_synchronously() {
    let config = serde_json::from_str::<EmbeddedConfig>(
        r#"{"profile_path":"/tmp/default.conf","tun":true,"helper_managed_tun":true}"#,
    )
    .unwrap();
    assert!(SpikeRuntime::start(config).is_err());
}

#[test]
fn request_contract_accepts_capture_edits_without_session_settings() {
    for setting in ["memory_filter", "capture_filter", "auto_mitm_hostnames"] {
        let edit = if setting == "auto_mitm_hostnames" {
            serde_json::json!({"setting": setting, "hostnames": ["*.example.test"]})
        } else {
            serde_json::json!({"setting": setting, "filter": spike_core::runtime::ControlHttpCaptureFilter::default()})
        };
        let request: RuntimeRequest = serde_json::from_value(serde_json::json!({
            "command": "edit_http_capture", "edit": edit
        }))
        .unwrap();
        assert!(matches!(request, RuntimeRequest::EditHttpCapture { .. }));
    }
}

#[test]
fn panel_requests_share_on_demand_cache_and_trigger_semantics() {
    struct Fixture {
        runtime: SpikeRuntime,
        root: PathBuf,
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            self.runtime.control.shutdown();
            self.runtime.join();
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }
    let (runtime, root, _) = start_test_runtime_with_setup(
        "[Script]\nPanelScript = type=generic,script-path=panel.js\n[Panel]\nStatic = title=Static,content=Ready\nDynamic = title=Waiting,script-name=PanelScript,update-interval=3600\n",
        |root| {
            std::fs::write(
                root.join("panel.js"),
                "$done({title: $input.panelName, content: $trigger, style: 'good'});",
            )
            .unwrap();
        },
    );
    let fixture = Fixture { runtime, root };
    let request = |value| {
        fixture
            .runtime
            .request(serde_json::from_value(value).unwrap())
    };
    let listed = request(json!({"command":"panels"})).unwrap();
    assert_eq!(listed["panels"][0]["content"], "Ready");
    assert_eq!(listed["panels"][1]["title"], "Waiting");
    let automatic =
        request(json!({"command":"refresh_panel", "name":"Dynamic", "trigger":"auto-interval"}))
            .unwrap();
    assert_eq!(automatic["revision"], listed["revision"]);
    assert_eq!(automatic["panel"]["content"], "auto-interval");
    assert_eq!(automatic["panel"]["title"], "Dynamic");
    let manual = request(json!({"command":"refresh_panel", "name":"Dynamic"})).unwrap();
    assert_eq!(manual["panel"]["content"], "button");
    let cached =
        request(json!({"command":"refresh_panel", "name":"Dynamic", "trigger":"auto-interval"}))
            .unwrap();
    assert_eq!(cached["panel"]["content"], "button");
    assert!(!cached["panel"]["refresh_due"].as_bool().unwrap());
    assert!(request(json!({"command":"refresh_panel", "name":"Missing"})).is_err());
    assert!(
        serde_json::from_value::<RuntimeRequest>(
            json!({"command":"refresh_panel", "name":"Dynamic", "trigger":"timer"})
        )
        .is_err()
    );
}

#[test]
fn policy_avoidance_requests_parse() {
    let query: RuntimeRequest =
        serde_json::from_str(r#"{"command":"policy_avoidance"}"#).expect("avoidance query parses");
    assert!(matches!(query, RuntimeRequest::PolicyAvoidance));
    let temporary: RuntimeRequest = serde_json::from_str(
        r#"{"command":"add_temporary_rule","rule":"DOMAIN-SUFFIX,example.test,DIRECT"}"#,
    )
    .expect("temporary rule add parses");
    assert!(matches!(
        temporary,
        RuntimeRequest::AddTemporaryRule { rule } if rule == "DOMAIN-SUFFIX,example.test,DIRECT"
    ));
    let update: RuntimeRequest = serde_json::from_str(
        r#"{"command":"update_policy_avoidance","request":{"action":"add","policies":["Proxy A"]}}"#,
    )
    .expect("avoidance update parses");
    assert!(matches!(
        update,
        RuntimeRequest::UpdatePolicyAvoidance { request }
            if request.action == spike_core::runtime::ControlPolicyAvoidanceAction::Add
                && request.policies == ["Proxy A"]
    ));
}

#[test]
fn request_contract_uses_tagged_commands() {
    let request: RuntimeRequest =
        serde_json::from_str(r#"{"command":"select_group","group":"Proxy","member":"Direct"}"#)
            .expect("request parses");
    assert!(matches!(
        request,
        RuntimeRequest::SelectGroup {
            group,
            member,
            retest_active: true,
        } if group == "Proxy" && member == "Direct"
    ));
}

#[test]
fn request_contract_binds_local_resource_navigation_to_loaded_revision() {
    let value = serde_json::json!({
        "command": "read_profile_local_rule_resource",
        "profile_path": "/tmp/Example.conf",
        "expected_revision": 7,
        "resource": {
            "navigation": {
                "declaration": {"path": "/tmp/Example.conf", "source_path": "/tmp/Example.conf",
                    "section": "Rule", "line": 2, "expected_raw_line": "RULE-SET,local.rules,DIRECT"},
                "selections": [], "refresh": false
            }, "selections": []
        }
    });
    let request: RuntimeRequest = serde_json::from_value(value.clone()).unwrap();
    assert!(matches!(
        request,
        RuntimeRequest::ReadProfileLocalRuleResource {
            expected_revision: 7,
            expected_binding: None,
            ..
        }
    ));
    let mut missing_revision = value;
    missing_revision
        .as_object_mut()
        .unwrap()
        .remove("expected_revision");
    assert!(serde_json::from_value::<RuntimeRequest>(missing_revision).is_err());
}

#[test]
fn request_contract_supports_external_resource_tasks() {
    let inventory: RuntimeRequest =
        serde_json::from_str(r#"{"command":"providers"}"#).expect("inventory parses");
    assert!(matches!(inventory, RuntimeRequest::Providers));

    let start: RuntimeRequest =
        serde_json::from_str(r#"{"command":"start_provider_refresh","id":"policy-path-example"}"#)
            .expect("refresh start parses");
    assert!(matches!(
        start,
        RuntimeRequest::StartProviderRefresh { id: Some(id), ids: None }
            if id == "policy-path-example"
    ));

    let status: RuntimeRequest = serde_json::from_str(r#"{"command":"provider_refresh","id":7}"#)
        .expect("refresh status parses");
    assert!(matches!(status, RuntimeRequest::ProviderRefresh { id: 7 }));
    let resume: RuntimeRequest =
        serde_json::from_str(r#"{"command":"resume_resource_schedulers"}"#)
            .expect("host wake parses");
    assert!(matches!(resume, RuntimeRequest::ResumeResourceSchedulers));
}

#[test]
fn request_contract_supports_feature_and_diagnostic_commands() {
    let feature: RuntimeRequest =
        serde_json::from_str(r#"{"command":"set_feature","name":"mitm","enabled":false}"#)
            .expect("feature request parses");
    assert!(matches!(
        feature,
        RuntimeRequest::SetFeature { name, enabled: false } if name == "mitm"
    ));
    let records: RuntimeRequest =
        serde_json::from_str(r#"{"command":"script_log","script":"Refresh","limit":20}"#)
            .expect("script log parses");
    assert!(matches!(
        records,
        RuntimeRequest::ScriptLog { script: Some(script), limit: 20 } if script == "Refresh"
    ));
}

#[test]
fn capture_records_page_only_when_asked() {
    let summaries: RuntimeRequest = serde_json::from_str(r#"{"command":"http_capture_records"}"#)
        .expect("capture records parse");
    assert!(matches!(
        summaries,
        RuntimeRequest::HttpCaptureRecords {
            after: None,
            limit: 200
        }
    ));
    let page: RuntimeRequest =
        serde_json::from_str(r#"{"command":"http_capture_records","after":0,"limit":50}"#)
            .expect("capture page parses");
    assert!(matches!(
        page,
        RuntimeRequest::HttpCaptureRecords {
            after: Some(0),
            limit: 50
        }
    ));
}

#[test]
fn request_contract_accepts_optional_recent_cursor() {
    let full: RuntimeRequest =
        serde_json::from_str(r#"{"command":"connections"}"#).expect("connections parses");
    assert!(matches!(
        full,
        RuntimeRequest::Connections { recent_after: None }
    ));
    let delta: RuntimeRequest =
        serde_json::from_str(r#"{"command":"connections","recent_after":"1f-3"}"#)
            .expect("connections cursor parses");
    assert!(matches!(
        delta,
        RuntimeRequest::Connections { recent_after: Some(cursor) } if cursor == "1f-3"
    ));
}

#[test]
fn request_contract_supports_diagnostics_and_devices() {
    let devices: RuntimeRequest =
        serde_json::from_str(r#"{"command":"devices"}"#).expect("devices parses");
    assert!(matches!(devices, RuntimeRequest::Devices));
    let rules: RuntimeRequest =
        serde_json::from_str(r#"{"command":"rules"}"#).expect("rules parses");
    assert!(matches!(rules, RuntimeRequest::Rules));
    let reset: RuntimeRequest =
        serde_json::from_str(r#"{"command":"reset_rule_hits"}"#).expect("rule hit reset parses");
    assert!(matches!(reset, RuntimeRequest::ResetRuleHits));
    let processes: RuntimeRequest =
        serde_json::from_str(r#"{"command":"processes"}"#).expect("processes parses");
    assert!(matches!(processes, RuntimeRequest::Processes));
    let overview: RuntimeRequest =
        serde_json::from_str(r#"{"command":"traffic_overview"}"#).expect("traffic overview parses");
    assert!(matches!(overview, RuntimeRequest::TrafficOverview));
    let performance: RuntimeRequest =
        serde_json::from_str(r#"{"command":"performance"}"#).expect("performance parses");
    assert!(matches!(performance, RuntimeRequest::Performance));
    let bypass: RuntimeRequest = serde_json::from_str(r#"{"command":"system_proxy_bypass"}"#)
        .expect("system proxy bypass parses");
    assert!(matches!(bypass, RuntimeRequest::SystemProxyBypass));
    let dns_cache: RuntimeRequest =
        serde_json::from_str(r#"{"command":"dns_cache"}"#).expect("DNS cache parses");
    assert!(matches!(dns_cache, RuntimeRequest::DnsCache));
    let dns_delay: RuntimeRequest =
        serde_json::from_str(r#"{"command":"dns_delay"}"#).expect("DNS delay parses");
    assert!(matches!(dns_delay, RuntimeRequest::DnsDelay));

    let query: RuntimeRequest = serde_json::from_str(
        r#"{"command":"query_dns","name":"example.com","qtype":"AAAA","client_mode":true}"#,
    )
    .expect("DNS query parses");
    assert!(matches!(
        query,
        RuntimeRequest::QueryDns { name, qtype, client_mode }
            if name == "example.com" && qtype == "AAAA" && client_mode
    ));

    let throughput: RuntimeRequest = serde_json::from_str(
        r#"{"command":"start_throughput_test","request":{"direction":"download","policy":"DIRECT"}}"#,
    )
    .expect("throughput request parses");
    assert!(matches!(
        throughput,
        RuntimeRequest::StartThroughputTest { .. }
    ));
}

#[cfg(unix)]
#[test]
fn custom_url_policy_probes_cross_c_abi_without_changing_profile() {
    let (mut runtime, root, _) = start_test_runtime();
    let original = std::fs::read(root.join("profile.conf")).unwrap();
    let revision =
        abi_request(&mut runtime, json!({"command":"status"}))["result"]["revision"].clone();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let server = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut seen = 0;
        while seen < 2 {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    // An accepted stream can inherit the listener's non-blocking mode.
                    stream.set_nonblocking(false).unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(1)))
                        .unwrap();
                    let mut request = Vec::new();
                    let mut byte = [0];
                    while !request.ends_with(b"\r\n\r\n") {
                        if stream.read(&mut byte).unwrap() == 0 {
                            break;
                        }
                        request.push(byte[0]);
                        assert!(request.len() < 8192);
                    }
                    assert!(
                        String::from_utf8(request)
                            .unwrap()
                            .starts_with("HEAD /mock?raw=1 ")
                    );
                    stream.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
                    seen += 1;
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline, "mock probes did not arrive");
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("mock listener failed: {error}"),
            }
        }
    });
    let response = abi_request(
        &mut runtime,
        json!({
            "command":"test_policies", "policy_names":["DIRECT", "PROXY"],
            "url":format!("http://127.0.0.1:{port}/mock?raw=1")
        }),
    );
    server.join().unwrap();
    assert_eq!(response["ok"], true, "{response}");
    let results = response["result"].as_array().unwrap();
    assert_eq!(results.len(), 2);
    assert_eq!(results[0]["member"], "DIRECT");
    assert_eq!(results[1]["member"], "PROXY");
    assert!(
        results
            .iter()
            .all(|row| row["ok"] == true && row["latency_ms"].is_number())
    );
    for names in [Vec::<String>::new(), vec!["DIRECT".to_owned(); 17]] {
        let rejected = abi_request(
            &mut runtime,
            json!({
                "command":"test_policies", "policy_names":names, "url":"https://example.test/mock"
            }),
        );
        assert_eq!(rejected["ok"], false);
    }
    assert_eq!(std::fs::read(root.join("profile.conf")).unwrap(), original);
    assert_eq!(
        abi_request(&mut runtime, json!({"command":"status"}))["result"]["revision"],
        revision
    );
    drop(runtime);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn embedded_runtime_worker_count_is_bounded() {
    assert!((2..=4).contains(&embedded_worker_threads()));
}

fn assert_round_trip(request: &RuntimeRequest, expected: Value) {
    let value = serde_json::to_value(request).unwrap();
    assert_eq!(value, expected);
    let parsed = serde_json::from_value::<RuntimeRequest>(value.clone()).unwrap();
    assert_eq!(serde_json::to_value(&parsed).unwrap(), value);
    // The string form callers already send must parse to the same value.
    let text = serde_json::to_string(request).unwrap();
    let reparsed = serde_json::from_str::<RuntimeRequest>(&text).unwrap();
    assert_eq!(serde_json::to_string(&reparsed).unwrap(), text);
}

#[test]
fn typed_requests_round_trip_through_the_runtime_deserialiser() {
    assert_round_trip(&RuntimeRequest::Status, json!({"command":"status"}));
    assert_eq!(
        serde_json::to_string(&RuntimeRequest::Status).unwrap(),
        r#"{"command":"status"}"#
    );
    assert_round_trip(
        &RuntimeRequest::SetGateway { enabled: true },
        json!({"command":"set_gateway","enabled":true}),
    );
    // Defaulted fields are omitted at their default; other `Option`
    // fields serialise as `null`, which the deserialiser accepts.
    assert_round_trip(
        &RuntimeRequest::Connections { recent_after: None },
        json!({"command":"connections"}),
    );
    assert_round_trip(
        &RuntimeRequest::Connections {
            recent_after: Some("mock-cursor".into()),
        },
        json!({"command":"connections","recent_after":"mock-cursor"}),
    );
    assert_round_trip(
        &RuntimeRequest::StartGroupTest {
            group: "mock-group".into(),
            member: Some("mock-member".into()),
        },
        json!({"command":"start_group_test","group":"mock-group","member":"mock-member"}),
    );
    assert_round_trip(
        &RuntimeRequest::SetOutbound {
            mode: OutboundMode::Direct,
            policy: None,
        },
        json!({"command":"set_outbound","mode":"direct","policy":null}),
    );
    assert_round_trip(
        &RuntimeRequest::HttpCaptureRecords {
            after: None,
            limit: 200,
        },
        json!({"command":"http_capture_records"}),
    );
    assert_round_trip(
        &RuntimeRequest::HttpCaptureRecords {
            after: Some(7),
            limit: 50,
        },
        json!({"command":"http_capture_records","after":7,"limit":50}),
    );
    assert_round_trip(
        &RuntimeRequest::ConnectionsChanges { since: None },
        json!({"command":"connections_changes"}),
    );
    assert_round_trip(
        &RuntimeRequest::ConnectionsChanges {
            since: Some("1a-3-2-f".into()),
        },
        json!({"command":"connections_changes","since":"1a-3-2-f"}),
    );
    assert_round_trip(
        &RuntimeRequest::ConnectionsSummary,
        json!({"command":"connections_summary"}),
    );
    assert_round_trip(
        &RuntimeRequest::RefreshSummary,
        json!({"command":"refresh_summary"}),
    );
    assert_round_trip(
        &RuntimeRequest::HttpCaptureChanges { since: None },
        json!({"command":"http_capture_changes"}),
    );
    assert_round_trip(
        &RuntimeRequest::HttpCaptureChanges {
            since: Some("1a-3".into()),
        },
        json!({"command":"http_capture_changes","since":"1a-3"}),
    );
    assert_round_trip(
        &RuntimeRequest::RefreshPanel {
            name: "mock-panel".into(),
            trigger: spike_core::runtime::PanelTrigger::AutoInterval,
        },
        json!({"command":"refresh_panel","name":"mock-panel","trigger":"auto-interval"}),
    );
    let explain = serde_json::from_value(json!({
        "host":"example.test","port":443,"protocol":"tcp"
    }))
    .unwrap();
    let request = RuntimeRequest::ExplainRoute { request: explain };
    let value = serde_json::to_value(&request).unwrap();
    assert_eq!(value["command"], "explain_route");
    assert_eq!(value["request"]["host"], "example.test");
    let parsed = serde_json::from_value::<RuntimeRequest>(value.clone()).unwrap();
    assert_eq!(serde_json::to_value(&parsed).unwrap(), value);
}
