#[cfg(unix)]
use super::*;

#[cfg(unix)]
fn editor_save_requests(owner: &str) -> Vec<Value> {
    let definition =
        spike_core::profile::parse_proxy_definition("tailscale,section-name=mock-tunnel").unwrap();
    let mut requests = Vec::new();
    for operation in [
        "stage_identity",
        "prepare_preview",
        "prepare_copy_preview",
        "prepare_copy_files",
        "begin_copy_files",
        "prepare_publication",
        "seal_candidates",
        "seal_restores",
        "checkpoint",
        "begin_files",
        "prepare_registration",
        "prepare_candidate_runtime",
        "prepare_runtime_commit",
        "prepare_production_runtime",
        "exchange_registration_selection",
        "commit_inactive_save",
        "commit_current_save",
    ] {
        let mut request = json!({"operation":operation,"owner":owner,"id":"1".repeat(32)});
        match operation {
            "prepare_copy_preview" => {
                request["node"] = json!({"profile_path":"/mock-private/profile.conf","proxy_path":"/mock-private/profile.conf",
                    "expected_binding":"mock-private-binding","mutation":{"kind":"add","name":"Copy","definition":definition},
                    "tunnel_sources":[]});
                request["keystore"] = Value::Null;
                request["acknowledge_shared_references"] = json!(false);
            }
            "prepare_copy_files" => {
                request["preview_id"] = json!("2".repeat(32));
                for field in ["creations", "candidates", "restores"] {
                    request[field] = json!([{"target":"/mock-private/profile.conf","path":"/mock-private/staged.tmp"}]);
                }
            }
            "begin_copy_files" => {
                request["preview_id"] = json!("2".repeat(32));
                request["publication_id"] = json!("3".repeat(32));
                request["receipt_id"] = json!("4".repeat(32));
            }
            "prepare_preview" => {
                request["node"] = json!({"kind":"proxy","proxy_path":"/mock-private/profile.conf",
                    "mutation":{"kind":"add","name":"Mock","definition":definition}});
                request["keystore"] = json!({"expected_binding":"mock-private-binding","sources":[{
                    "path":"/mock-private/keys.conf", "original":"# mock-secret",
                    "mutations":[]
                }]});
                request["acknowledge_shared_references"] = json!(false);
            }
            "prepare_publication" => {
                request["preview_id"] = json!("2".repeat(32));
            }
            "seal_candidates" | "seal_restores" => {
                request["preview_id"] = json!("2".repeat(32));
                request["publication_id"] = json!("3".repeat(32));
                request["files"] = json!([{"target":"/mock-private/profile.conf","path":"/mock-private/staged.tmp"}]);
            }
            "checkpoint" | "begin_files" => {
                request["preview_id"] = json!("2".repeat(32));
                request["publication_id"] = json!("3".repeat(32));
                request["candidate_id"] = json!("4".repeat(32));
                request["restore_id"] = json!("5".repeat(32));
            }
            "prepare_registration"
            | "prepare_candidate_runtime"
            | "prepare_runtime_commit"
            | "prepare_production_runtime"
            | "exchange_registration_selection"
            | "commit_inactive_save"
            | "commit_current_save" => {
                request["preview_id"] = json!("2".repeat(32));
                request["publication_id"] = json!("3".repeat(32));
                request["token"] = json!("4".repeat(32));
                if matches!(
                    operation,
                    "prepare_production_runtime"
                        | "exchange_registration_selection"
                        | "commit_inactive_save"
                        | "commit_current_save"
                ) {
                    request["intent"] = json!("5".repeat(32));
                }
            }
            _ => {}
        }
        requests.push(json!({"command":"editor_tailscale_save","request":request}));
    }
    requests
}

#[cfg(unix)]
#[test]
fn unpublished_publication_cleanup_contract_accepts_only_an_opaque_id() {
    let id = "1".repeat(32);
    let request: RuntimeRequest = serde_json::from_value(json!({
        "command": "discard_unpublished_editor_tailscale_publication", "id": id,
    }))
    .unwrap();
    assert!(
        matches!(request, RuntimeRequest::DiscardUnpublishedEditorTailscalePublication { id: value } if value == id)
    );
    for field in ["state_root", "owner", "path", "force"] {
        let mut request =
            json!({"command": "discard_unpublished_editor_tailscale_publication", "id": id});
        request[field] = json!("mock");
        assert!(serde_json::from_value::<RuntimeRequest>(request).is_err());
    }
    assert!(
        serde_json::from_value::<RuntimeRequest>(json!({
            "command": "discard_unpublished_editor_tailscale_publication",
        }))
        .is_err()
    );
}

#[cfg(unix)]
#[test]
fn editor_publication_inspection_contract_returns_state_and_cleanup_eligibility() {
    let pending: RuntimeRequest = serde_json::from_value(json!({
        "command": "inspect_editor_tailscale_pending_count"
    }))
    .unwrap();
    assert!(matches!(
        pending,
        RuntimeRequest::InspectEditorTailscalePendingCount
    ));
    use spike_editor::{EditorTailscaleJournalInspection, EditorTailscaleJournalState as State};

    let request: RuntimeRequest = serde_json::from_value(json!({
        "command": "inspect_editor_tailscale_publications"
    }))
    .unwrap();
    assert!(matches!(
        request,
        RuntimeRequest::InspectEditorTailscalePublications
    ));
    for (state, expected) in [
        (State::InUse, "in_use"),
        (State::InvalidJournal, "invalid_journal"),
        (State::IdentityChanged, "identity_changed"),
        (State::OriginalSources, "original_sources"),
        (
            State::CandidateSourcesUnconfirmed,
            "candidate_sources_unconfirmed",
        ),
        (State::MixedSources, "mixed_sources"),
        (State::SourceChanged, "source_changed"),
        (State::RegistrationChanged, "registration_changed"),
        (State::RegistrationUnconfirmed, "registration_unconfirmed"),
        (
            State::RuntimeCommitUnconfirmed,
            "runtime_commit_unconfirmed",
        ),
        (
            State::SelectionExchangeUnconfirmed,
            "selection_exchange_unconfirmed",
        ),
        (State::SaveCommitUnconfirmed, "save_commit_unconfirmed"),
        (
            State::RuntimeActivationUnconfirmed,
            "runtime_activation_unconfirmed",
        ),
        (
            State::RuntimeActivatedUnconfirmed,
            "runtime_activated_unconfirmed",
        ),
    ] {
        let id = "1".repeat(32);
        let value = serde_json::to_value(vec![EditorTailscaleJournalInspection {
            id: id.clone(),
            state,
            can_discard_unpublished: false,
        }])
        .unwrap();
        assert_eq!(
            value,
            json!([{"id": id, "state": expected, "can_discard_unpublished": false}])
        );
    }
}

#[cfg(unix)]
#[test]
fn editor_save_contract_keeps_requests_private_and_scrubs_decode_errors() {
    for value in editor_save_requests("mock-private-owner") {
        let parsed: RuntimeRequest = serde_json::from_value(value.clone()).unwrap();
        let debug = format!("{parsed:?}");
        assert!(!debug.contains("mock-private"));
        assert!(!debug.contains("mock-secret"));
        let mut unknown = value.clone();
        unknown["request"]["mock-secret-field"] = json!("mock-secret");
        let error = serde_json::from_value::<RuntimeRequest>(unknown).unwrap_err();
        assert!(error.to_string().contains("Invalid editor save request"));
        assert!(!error.to_string().contains("mock-secret"));
        let mut invalid = value.clone();
        invalid["request"]["operation"] = json!("mock-secret-operation");
        let error = serde_json::from_value::<RuntimeRequest>(invalid).unwrap_err();
        assert!(!error.to_string().contains("mock-secret"));
        for required in ["owner", "id"] {
            let mut missing = value.clone();
            missing["request"].as_object_mut().unwrap().remove(required);
            assert!(serde_json::from_value::<RuntimeRequest>(missing).is_err());
        }
        for required in [
            "preview_id",
            "publication_id",
            "token",
            "intent",
            "receipt_id",
            "creations",
            "candidates",
            "restores",
            "node",
            "acknowledge_shared_references",
        ] {
            if value["request"].get(required).is_some() {
                let mut missing = value.clone();
                missing["request"].as_object_mut().unwrap().remove(required);
                assert!(serde_json::from_value::<RuntimeRequest>(missing).is_err());
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn editor_save_rejections_cross_c_abi_without_writes_or_materials() {
    let (mut runtime, root, _) = start_test_runtime();
    let before = std::fs::read(root.join("profile.conf")).unwrap();
    let status = abi_request(&mut runtime, json!({"command":"status"}));
    let owner = abi_request(
        &mut runtime,
        json!({"command":"create_editor_authorization_owner"}),
    );
    let owner = owner["result"]["owner"].as_str().unwrap();
    let closed = abi_request(
        &mut runtime,
        json!({"command":"create_editor_authorization_owner"}),
    );
    let closed = closed["result"]["owner"].as_str().unwrap();
    let retired = abi_request(
        &mut runtime,
        json!({"command":"close_editor_authorization_owner","owner":closed}),
    );
    assert_eq!(retired["ok"], true);
    for request in [owner, closed, "mock-private-unknown-owner"]
        .into_iter()
        .flat_map(editor_save_requests)
    {
        let denied = abi_request(&mut runtime, request.clone());
        assert_eq!(denied["ok"], false);
        assert!(
            denied
                .to_string()
                .contains("Editor save operation unavailable or changed")
        );
        assert!(!denied.to_string().contains("mock-private"));
        assert!(!denied.to_string().contains("mock-secret"));
        let mut malformed = request.clone();
        malformed["request"]["operation"] = json!("mock-secret-operation");
        let denied = abi_request(&mut runtime, malformed);
        assert_eq!(denied["ok"], false);
        assert!(!denied.to_string().contains("mock-secret"));
    }
    assert_eq!(std::fs::read(root.join("profile.conf")).unwrap(), before);
    let after = abi_request(&mut runtime, json!({"command":"status"}));
    assert_eq!(after["result"]["revision"], status["result"]["revision"]);
    assert!(!root.join("state/tailscale").exists());
    runtime.control.shutdown();
    runtime.join();
    std::fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn editor_authorization_request_contract_keeps_material_private() {
    let definition =
        spike_core::profile::parse_proxy_definition("tailscale,section-name=mock-private-tunnel")
            .unwrap();
    let request = json!({
        "owner":"mock-private-owner", "path":"/mock-private/profile.conf",
        "source_path":"/mock-private/nodes.conf", "expected_binding":"mock-private-binding",
        "expected_revision":7, "definition":definition,
        "keystore_draft":{"expected_binding":"mock-private-binding","sources":[{
            "path":"/mock-private/keys.conf", "original":"[Keystore]\nMock=base64=mock-secret",
            "mutations":[{"operation":"add","name":"MockNew","definition":{
                "parameters":[["base64","mock-secret"]]
            }}]
        }]}
    });
    let parsed: EditorAuthorizationRequest = serde_json::from_value(request.clone()).unwrap();
    assert!(!format!("{parsed:?}").contains("mock-private"));
    assert!(!format!("{parsed:?}").contains("mock-secret"));
    let converted = parsed.into_core().unwrap();
    assert_eq!(
        converted.source_path,
        PathBuf::from("/mock-private/nodes.conf")
    );
    assert!(converted.keystore_draft.is_some());
    for required in ["owner", "source_path", "expected_revision"] {
        let mut missing = request.clone();
        missing.as_object_mut().unwrap().remove(required);
        assert!(serde_json::from_value::<EditorAuthorizationRequest>(missing).is_err());
    }
    for field in ["auth_url", "storage_parent", "timeout_ms"] {
        let mut unknown = request.clone();
        unknown[field] = json!("mock-secret");
        assert!(serde_json::from_value::<EditorAuthorizationRequest>(unknown).is_err());
    }
    let mut copied = request.clone();
    copied["named_tunnel_copy_origin"] = json!("mock-private-tunnel");
    assert!(
        serde_json::from_value::<EditorAuthorizationRequest>(copied)
            .unwrap()
            .into_core()
            .is_err()
    );
    let command: RuntimeRequest = serde_json::from_value(json!({
        "command":"start_editor_tailscale_authorization", "request":request
    }))
    .unwrap();
    assert!(!format!("{command:?}").contains("mock-secret"));
    assert!(!format!("{command:?}").contains("mock-private"));
}

#[cfg(unix)]
#[test]
fn editor_authorization_query_withholds_url_outside_waiting_state() {
    use spike_editor::{
        EditorTailscaleAuthorizationTask as Task, EditorTailscaleAuthorizationTaskStatus as Status,
        EditorTailscaleAuthorizationTaskView as View,
    };
    for status in [
        Status::Starting,
        Status::WaitingForUser,
        Status::Authorizing,
        Status::Authorized,
        Status::Cancelling,
        Status::Cancelled,
        Status::Expired,
        Status::Failed,
        Status::CleanupRequired,
        Status::Retiring,
    ] {
        let task = Task {
            id: "mock-id".into(),
            status,
        };
        assert!(!serde_json::to_string(&task).unwrap().contains("auth_url"));
        let result = editor_authorization_view(View {
            task,
            auth_url: Some("https://login.example.test/mock-secret".parse().unwrap()),
        });
        assert_eq!(
            result["auth_url"].is_string(),
            status == Status::WaitingForUser
        );
        if status != Status::WaitingForUser {
            assert!(!result.to_string().contains("mock-secret"));
        }
    }
}

#[cfg(unix)]
#[test]
fn editor_authorization_owner_and_rejection_cross_c_abi() {
    let (mut runtime, root, _) = start_test_runtime();
    let status = abi_request(&mut runtime, json!({"command":"status"}))["result"].clone();
    let before = std::fs::read(root.join("profile.conf")).unwrap();
    let owner = abi_request(
        &mut runtime,
        json!({"command":"create_editor_authorization_owner"}),
    );
    assert_eq!(owner["ok"], true);
    let owner = owner["result"]["owner"].as_str().unwrap().to_owned();
    assert_eq!(owner.len(), 32);
    let definition =
        spike_core::profile::parse_proxy_definition("tailscale,section-name=mock-tunnel").unwrap();
    let request = json!({
        "owner":owner, "path":root.join("profile.conf"), "source_path":root.join("profile.conf"),
        "expected_binding":"mock-stale-binding", "expected_revision":status["revision"],
        "definition":definition
    });
    let started = abi_request(
        &mut runtime,
        json!({"command":"start_editor_tailscale_authorization","request":request}),
    );
    assert_eq!(started["ok"], true, "{started}");
    let id = started["result"]["id"].as_str().unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let query = abi_request(
            &mut runtime,
            json!({"command":"editor_tailscale_authorization","owner":owner,"id":id}),
        );
        assert_eq!(query["ok"], true, "{query}");
        assert!(query["result"]["auth_url"].is_null());
        if query["result"]["status"] == "failed" {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "authorization rejection did not settle"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    for command in [
        "editor_tailscale_authorization",
        "cancel_editor_tailscale_authorization",
        "retry_editor_authorization_cleanup",
    ] {
        let wrong = abi_request(
            &mut runtime,
            json!({"command":command,"owner":"mock-secret","id":id}),
        );
        assert_eq!(wrong["ok"], false);
        assert!(!wrong.to_string().contains("mock-secret"));
    }
    let closed = abi_request(
        &mut runtime,
        json!({"command":"close_editor_authorization_owner","owner":owner}),
    );
    assert_eq!(closed["ok"], true);
    let late = abi_request(
        &mut runtime,
        json!({"command":"start_editor_tailscale_authorization","request":request}),
    );
    assert_eq!(late["ok"], false);
    assert!(!late.to_string().contains("mock-stale-binding"));
    assert_eq!(std::fs::read(root.join("profile.conf")).unwrap(), before);
    let after = abi_request(&mut runtime, json!({"command":"status"}));
    assert_eq!(after["result"]["revision"], status["revision"]);
    runtime.control.shutdown();
    runtime.join();
    std::fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn editor_protocol_request_contract_keeps_private_fields_out_of_debug() {
    let definition = spike_core::profile::parse_proxy_definition(
        "http,proxy.example.test,8080,username=mock-user,password=mock-secret",
    )
    .unwrap();
    let mut request = json!({
        "path":"/mock-private/profile.conf", "expected_binding":"mock-binding",
        "expected_revision":7, "definition":definition, "timeout_ms":5000
    });
    request["named_tunnel_draft"] = json!({
        "profile_path":"/mock-private/profile.conf", "proxy_path":"/mock-private/profile.conf",
        "expected_binding":"mock-binding", "mutation":{
            "kind":"update", "line":1, "expected_raw_line":"Draft = mock-secret",
            "definition":request["definition"]
        }, "tunnel_sources":[{
            "path":"/mock-private/tunnel.conf", "section":"Tailscale", "name":"mock-tunnel",
            "changes":[{"key":"auth-key","expected_value":"mock-secret","value":"mock-secret"}],
            "declarations":[]
        }]
    });
    request["named_tunnel_copy_origin"] = json!("mock-private-origin");
    request["keystore_draft"] = json!({
        "expected_binding":"mock-binding", "sources":[{
            "path":"/mock-private/keys.conf", "original":"[Keystore]\nMock = base64=mock-key-material",
            "mutations":[{"operation":"add","name":"MockNew","definition":{
                "parameters":[["base64","mock-key-material"],["password","mock-secret"]]
            }}]
        }]
    });
    let parsed: EditorDraftProbeRequest = serde_json::from_value(request.clone()).unwrap();
    let debug = format!("{parsed:?}");
    for private in [
        "mock-private",
        "mock-binding",
        "proxy.example.test",
        "mock-secret",
        "mock-private-origin",
        "mock-key-material",
    ] {
        assert!(!debug.contains(private));
    }
    let converted = parsed.into_core().unwrap();
    assert_eq!(converted.keystore_draft.unwrap().sources.len(), 1);
    let dependency = converted.named_tunnel_draft.unwrap();
    assert_eq!(
        dependency.original_name.as_deref(),
        Some("mock-private-origin")
    );
    let mut unknown_keystore_field = request.clone();
    unknown_keystore_field["keystore_draft"]["sources"][0]["replacement_text"] =
        json!("mock-key-material");
    assert!(serde_json::from_value::<EditorDraftProbeRequest>(unknown_keystore_field).is_err());
    let mut missing_draft = request.clone();
    missing_draft
        .as_object_mut()
        .unwrap()
        .remove("named_tunnel_draft");
    assert!(
        serde_json::from_value::<EditorDraftProbeRequest>(missing_draft)
            .unwrap()
            .into_core()
            .is_err()
    );
    for required in ["expected_revision", "timeout_ms"] {
        let mut missing = request.clone();
        missing.as_object_mut().unwrap().remove(required);
        assert!(serde_json::from_value::<EditorDraftProbeRequest>(missing).is_err());
    }
    let mut unknown = request.clone();
    unknown["storage_parent"] = json!("/mock-private/storage");
    assert!(serde_json::from_value::<EditorDraftProbeRequest>(unknown).is_err());
    serde_json::from_value::<RuntimeRequest>(json!({
        "command":"start_editor_protocol_test", "request":request
    }))
    .unwrap();
    for command in [
        "editor_protocol_test",
        "cancel_editor_protocol_test",
        "retry_editor_test_cleanup",
    ] {
        serde_json::from_value::<RuntimeRequest>(json!({"command":command,"id":"mock-id"}))
            .unwrap();
    }
}

#[cfg(unix)]
#[test]
fn editor_protocol_tasks_cross_c_abi_without_mutating_source() {
    let (mut runtime, root, _) = start_test_runtime();
    let status = abi_request(&mut runtime, json!({"command":"status"}))["result"].clone();
    let before = std::fs::read(root.join("profile.conf")).unwrap();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let (started, observed) = std::sync::mpsc::channel();
    let server = std::thread::spawn(move || {
        for cancelled in [false, true] {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            for _ in 0..if cancelled { 1 } else { 2 } {
                let mut header = Vec::new();
                while !header.ends_with(b"\r\n\r\n") {
                    assert!(header.len() < 8192);
                    let mut byte = [0];
                    stream.read_exact(&mut byte).unwrap();
                    header.push(byte[0]);
                }
                assert!(header.starts_with(b"HEAD http://probe.example.test/check "));
                if cancelled {
                    started.send(()).unwrap();
                    assert_eq!(stream.read(&mut [0]).unwrap(), 0);
                } else {
                    stream.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: keep-alive\r\nSet-Cookie: mock-secret\r\n\r\n").unwrap();
                }
            }
        }
    });
    let definition = spike_core::profile::parse_proxy_definition(&format!(
        "http,127.0.0.1,{port},username=mock-user,password=mock-secret,test-url=http://probe.example.test/check"
    )).unwrap();
    let request = json!({"command":"start_editor_protocol_test","request":{
        "path":status["profile"], "expected_revision":status["revision"],
        "definition":definition, "timeout_ms":5000
    }});
    let first = abi_request(&mut runtime, request.clone());
    assert_eq!(first["ok"], true, "{first}");
    let completed = wait_editor_task(&mut runtime, &first["result"]["id"]);
    assert_eq!(completed["result"]["status"], "succeeded", "{completed}");
    assert_eq!(completed["result"]["result"]["ok"], true);
    let second = abi_request(&mut runtime, request);
    assert_eq!(second["ok"], true, "{second}");
    observed.recv_timeout(Duration::from_secs(10)).unwrap();
    let cancelled = abi_request(
        &mut runtime,
        json!({
            "command":"cancel_editor_protocol_test", "id":second["result"]["id"]
        }),
    );
    assert_eq!(cancelled["ok"], true);
    let settled = wait_editor_task(&mut runtime, &second["result"]["id"]);
    assert_eq!(settled["result"]["status"], "cancelled", "{settled}");
    for command in [
        "editor_protocol_test",
        "cancel_editor_protocol_test",
        "retry_editor_test_cleanup",
    ] {
        let unknown = abi_request(&mut runtime, json!({"command":command,"id":"mock-secret"}));
        assert_eq!(unknown["ok"], false);
        assert!(!unknown.to_string().contains("mock-secret"));
    }
    for response in [first, completed, second, cancelled, settled] {
        for private in ["mock-secret", "probe.example.test", "mock-user"] {
            assert!(!response.to_string().contains(private));
        }
    }
    assert_eq!(std::fs::read(root.join("profile.conf")).unwrap(), before);
    let after = abi_request(&mut runtime, json!({"command":"status"}));
    assert_eq!(after["result"]["revision"], status["revision"]);
    runtime.control.shutdown();
    runtime.join();
    server.join().unwrap();
    std::fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn editor_named_tunnel_draft_crosses_c_abi_and_probes_the_unsaved_peer() {
    for mode in ["update", "add", "duplicate"] {
        let (mut runtime, root, _) = start_test_runtime();
        let revision =
            abi_request(&mut runtime, json!({"command":"status"}))["result"]["revision"].clone();
        let saved = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let edited = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        edited
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        saved.set_nonblocking(true).unwrap();
        let peer = |address| {
            format!(
                "(public-key=AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=,allowed-ips=192.0.2.0/24,endpoint={address})"
            )
        };
        let saved_peer = peer(saved.local_addr().unwrap());
        let path = root.join("Edited.conf");
        let raw_node = "Draft = wireguard,section-name=mock-tunnel";
        let source = format!(
            "[Proxy]\n{raw_node}\n[Keystore]\nMockKey = type=openssh-private-key,base64=bW9jaw==\n[WireGuard mock-tunnel]\nprivate-key=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nself-ip=192.0.2.2\npeer={saved_peer}\n[Rule]\nFINAL,DIRECT\n"
        );
        std::fs::write(&path, &source).unwrap();
        let entry = spike_core::profile::proxy_profile_entries(&source)
            .unwrap()
            .into_iter()
            .find(|entry| entry.name == "Draft")
            .unwrap();
        let name = if mode == "update" {
            "mock-tunnel"
        } else {
            "mock-new"
        };
        let definition =
            spike_core::profile::parse_proxy_definition(&format!("wireguard,section-name={name}"))
                .unwrap();
        let input = CString::new(
            json!({"command":"cached_named_tunnel_proxy_sources",
                "path":path, "proxy_path":path, "cache_dir":root.join("cache"),
                "installed_dir":root.join("state/modules"), "definition":definition
            })
            .to_string(),
        )
        .unwrap();
        let output = unsafe { spike_profile_editor_request(input.as_ptr()) };
        assert!(!output.is_null());
        let sources: serde_json::Value =
            serde_json::from_str(unsafe { CStr::from_ptr(output) }.to_str().unwrap()).unwrap();
        unsafe { spike_string_free(output) };
        assert_eq!(sources["ok"], true);
        let sources = &sources["result"];
        let mut mutation = json!({"kind":mode,"definition":definition});
        if mode != "add" {
            mutation["line"] = json!(entry.line);
            mutation["expected_raw_line"] = json!(entry.raw_line);
        }
        if mode != "update" {
            mutation["name"] = json!("Unsaved");
        }
        let mut changes = vec![
            json!({"key":"peer", "expected_value":if mode == "add" { "" } else { &saved_peer }, "value":peer(edited.local_addr().unwrap())}),
        ];
        if mode == "add" {
            changes.extend([
            json!({"key":"private-key","expected_value":"","value":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="}),
            json!({"key":"self-ip","expected_value":"","value":"192.0.2.2"}),
        ]);
        }
        let command = json!({"command":"start_editor_protocol_test", "request":{
            "path":path, "expected_revision":revision, "expected_binding":sources["namespace_binding"],
            "named_tunnel_copy_origin":if mode == "duplicate" { Some("mock-tunnel") } else { None },
            "definition":definition, "timeout_ms":5000, "named_tunnel_draft":{
                "profile_path":sources["sources"]["profile_path"], "proxy_path":sources["sources"]["proxy_path"],
                "expected_binding":sources["sources"]["binding"], "mutation":mutation, "tunnel_sources":[{
                    "path":sources["sources"]["proxy_path"], "section":"WireGuard", "name":name,
                    "changes":changes,
                    "declarations":[]
                }]
            }, "keystore_draft":{
                "expected_binding":sources["namespace_binding"], "sources":[{
                    "path":path, "original":source, "mutations":[{
                        "operation":"update", "line":4,
                        "expected_raw_line":"MockKey = type=openssh-private-key,base64=bW9jaw==\n",
                        "definition":{"parameters":[["type","openssh-private-key"],["base64","bW9jay1uZXc="]]}
                    }]
                }]
            }
        }});
        if mode == "update" {
            let mut invalid = command.clone();
            invalid["request"]["keystore_draft"]["expected_binding"] =
                json!("mock-stale-keystore-binding");
            let rejected = abi_request(&mut runtime, invalid);
            assert_eq!(rejected["ok"], true, "{rejected}");
            let failed = wait_editor_task(&mut runtime, &rejected["result"]["id"]);
            assert_eq!(failed["result"]["status"], "failed", "{failed}");
            assert!(!failed.to_string().contains("mock-stale-keystore-binding"));
            edited.set_nonblocking(true).unwrap();
            assert_eq!(
                edited.recv_from(&mut [0; 2048]).unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
            edited.set_nonblocking(false).unwrap();
        }
        if mode == "duplicate" {
            let mut invalid = command.clone();
            invalid["request"]["named_tunnel_copy_origin"] = json!("mock-foreign-origin");
            let rejected = abi_request(&mut runtime, invalid);
            assert_eq!(rejected["ok"], true, "{rejected}");
            let failed = wait_editor_task(&mut runtime, &rejected["result"]["id"]);
            assert_eq!(failed["result"]["status"], "failed", "{failed}");
            assert!(!failed.to_string().contains("mock-foreign-origin"));
            edited.set_nonblocking(true).unwrap();
            assert_eq!(
                edited.recv_from(&mut [0; 2048]).unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
            edited.set_nonblocking(false).unwrap();
        }
        let started = abi_request(&mut runtime, command);
        assert_eq!(started["ok"], true, "{started}");
        let mut packet = [0; 2048];
        let received = edited.recv_from(&mut packet).unwrap_or_else(|error| {
            let task = abi_request(
                &mut runtime,
                json!({"command":"editor_protocol_test","id":started["result"]["id"]}),
            );
            panic!("unsaved peer did not receive a probe ({error}); task: {task}");
        });
        assert!(received.0 >= 148);
        assert_eq!(&packet[..4], &[1, 0, 0, 0]);
        assert_eq!(
            saved.recv_from(&mut packet).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        let cancelled = abi_request(
            &mut runtime,
            json!({"command":"cancel_editor_protocol_test","id":started["result"]["id"]}),
        );
        assert_eq!(cancelled["ok"], true);
        let settled = wait_editor_task(&mut runtime, &started["result"]["id"]);
        assert_eq!(settled["result"]["status"], "cancelled", "{settled}");
        assert!(!settled.to_string().contains("AQEBA"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
        assert_eq!(
            abi_request(&mut runtime, json!({"command":"status"}))["result"]["revision"],
            revision
        );
        runtime.control.shutdown();
        runtime.join();
        std::fs::remove_dir_all(root).unwrap();
    }
}
