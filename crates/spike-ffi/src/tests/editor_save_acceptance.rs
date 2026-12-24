use super::*;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::process::Stdio;

struct ScratchFixture {
    root: PathBuf,
}

fn remove_fixture(root: &std::path::Path) {
    if let Err(error) = std::fs::remove_dir_all(root) {
        assert!(
            std::thread::panicking() || error.kind() == std::io::ErrorKind::NotFound,
            "fixture cleanup failed: {error}"
        );
    }
}

impl Drop for ScratchFixture {
    fn drop(&mut self) {
        remove_fixture(&self.root);
    }
}

struct RuntimeFixture {
    runtime: SpikeRuntime,
    root: PathBuf,
}

impl Drop for RuntimeFixture {
    fn drop(&mut self) {
        self.runtime.control.shutdown();
        self.runtime.join();
        remove_fixture(&self.root);
    }
}

#[test]
fn authorized_editor_saves_cross_c_abi_in_isolated_processes() {
    const CHILD: &str = "SPIKE_MOCK_EDITOR_SAVE_CHILD";
    if let Ok(target) = std::env::var(CHILD) {
        assert!(matches!(target.as_str(), "current" | "inactive"));
        exercise_save(&target);
        std::fs::write(
            std::env::var_os("SPIKE_MOCK_EDITOR_SAVE_PROOF").unwrap(),
            target,
        )
        .unwrap();
        return;
    }
    let executor = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    for target in ["inactive", "current"] {
        let root = scratch_root(&format!("spike-ffi-authorized-{target}-"));
        let fixture = ScratchFixture { root };
        let daemon = fixture.root.join("mock-daemon");
        let cli = fixture.root.join("mock-cli");
        std::fs::write(&daemon, "#!/bin/sh\nset -eu\numask 077\ntouch \"$0.started\"\nfor arg in \"$@\"; do case \"$arg\" in --state=*) printf '%s' 'mock-draft-identity' > \"${arg#--state=}\" ;; esac; done\nprintf '%s\\n' 'SOCKS5 listening on 127.0.0.1:43123' >&2\nexec sleep 30\n").unwrap();
        std::fs::write(&cli, "#!/bin/sh\nset -eu\ncase \"$2\" in\nup) touch \"$0.up\" ;;\nstatus) printf '%s' '{\"BackendState\":\"Running\"}' ;;\n*) exit 19 ;;\nesac\n").unwrap();
        for path in [&daemon, &cli] {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let status = executor.block_on(async {
            // Process-local overrides avoid global environment races with other tests.
            let mut child = tokio::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "tests::editor_save_acceptance::authorized_editor_saves_cross_c_abi_in_isolated_processes", "--nocapture"])
                .env(CHILD, target)
                .env("SPIKE_MOCK_EDITOR_SAVE_PROOF", fixture.root.join("completed"))
                .env("SPIKE_TAILSCALED", &daemon)
                .env("SPIKE_TAILSCALE", &cli)
                .stdout(Stdio::null())
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            match tokio::time::timeout(Duration::from_secs(60), child.wait()).await {
                Ok(status) => status.unwrap(),
                Err(_) => {
                    // Reap the child before the fixture removes its directory.
                    child.kill().await.unwrap();
                    panic!("{target} authorized C ABI child timed out")
                }
            }
        });
        assert!(
            status.success(),
            "{target} authorized C ABI child failed: {status}; daemon={}, up={}",
            fixture.root.join("mock-daemon.started").exists(),
            fixture.root.join("mock-cli.up").exists()
        );
        assert_eq!(
            std::fs::read_to_string(fixture.root.join("completed")).unwrap(),
            target
        );
    }
}

fn save_request(runtime: &mut SpikeRuntime, mut request: serde_json::Value) -> serde_json::Value {
    let operation = request["operation"].as_str().unwrap().to_owned();
    let response = abi_request(
        runtime,
        json!({"command":"editor_tailscale_save", "request":request.take()}),
    );
    assert_eq!(response["ok"], true, "{operation}: {response}");
    response["result"].clone()
}

fn stage_documents(plan: &serde_json::Value, role: &str) -> Vec<serde_json::Value> {
    plan["documents"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|document| document["original"] != document["source"])
        .enumerate()
        .map(|(index, document)| {
            let target = PathBuf::from(document["path"].as_str().unwrap());
            let path = target.with_file_name(format!(".mock-{role}-{index}"));
            let mut file = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&path)
                .unwrap();
            let key = if role == "restore" {
                "original"
            } else {
                "source"
            };
            file.write_all(document[key].as_str().unwrap().as_bytes())
                .unwrap();
            file.sync_all().unwrap();
            json!({"target":target,"path":path})
        })
        .collect()
}

fn exercise_save(target: &str) {
    let tailnet = "[Proxy]\nDraft=tailscale,section-name=mock-tailnet\n[Tailscale mock-tailnet]\ninteractive-login=true\ncontrol-url=https://control.example.test\nexit-node=auto\nauto-add-magic-dns-rule=false\n";
    let (runtime, root, _) =
        start_test_runtime_with_mitm(if target == "current" { tailnet } else { "" });
    let mut fixture = RuntimeFixture { runtime, root };
    let root = fixture.root.clone();
    let path = root.join(if target == "current" {
        "profile.conf"
    } else {
        "Edited.conf"
    });
    if target == "inactive" {
        std::fs::write(&path, format!("{tailnet}[Rule]\nFINAL,DIRECT\n")).unwrap();
    }
    let original = std::fs::read_to_string(&path).unwrap();
    let active_original = std::fs::read(root.join("profile.conf")).unwrap();
    let runtime = &mut fixture.runtime;
    let status = abi_request(runtime, json!({"command":"status"}))["result"].clone();
    let definition =
        spike_core::profile::parse_proxy_definition("tailscale,section-name=mock-tailnet").unwrap();
    let input = CString::new(
        json!({"command":"cached_named_tunnel_proxy_sources",
        "path":path,"proxy_path":path,"cache_dir":root.join("cache"),
        "installed_dir":root.join("state/modules"),"definition":definition
        })
        .to_string(),
    )
    .unwrap();
    let output = unsafe { spike_profile_editor_request(input.as_ptr()) };
    assert!(!output.is_null());
    let sources: serde_json::Value =
        serde_json::from_str(unsafe { CStr::from_ptr(output) }.to_str().unwrap()).unwrap();
    unsafe { spike_string_free(output) };
    assert_eq!(sources["ok"], true, "{sources}");
    let sources = &sources["result"];
    let entry = spike_core::profile::proxy_profile_entries(&original)
        .unwrap()
        .into_iter()
        .find(|entry| entry.name == "Draft")
        .unwrap();
    let draft = json!({"profile_path":sources["sources"]["profile_path"],"proxy_path":sources["sources"]["proxy_path"],"installed_dir":root.join("state/modules"),
        "expected_binding":sources["sources"]["binding"],
        "mutation":{"kind":"update","line":entry.line,"expected_raw_line":entry.raw_line,"definition":definition},
        "tunnel_sources":[{"path":sources["sources"]["proxy_path"],"section":"Tailscale","name":"mock-tailnet",
            "changes":[{"key":"hostname","expected_value":"","value":"mock-editor-device"}],"declarations":[]}],
        "acknowledge_shared_references":false});
    let owner = abi_request(
        runtime,
        json!({"command":"create_editor_authorization_owner"}),
    );
    assert_eq!(owner["ok"], true);
    let owner = owner["result"]["owner"].clone();
    let started = abi_request(
        runtime,
        json!({"command":"start_editor_tailscale_authorization","request":{
        "owner":owner,"path":path,"source_path":path,"expected_binding":sources["namespace_binding"],
        "expected_revision":status["revision"],"definition":definition,"named_tunnel_draft":draft
        }}),
    );
    assert_eq!(started["ok"], true, "{started}");
    let id = started["result"]["id"].clone();
    settle("authorized task", || {
        let query = abi_request(
            runtime,
            json!({"command":"editor_tailscale_authorization","owner":owner,"id":id}),
        );
        assert_eq!(query["ok"], true, "{query}");
        if query["result"]["status"] == "authorized" {
            return Some(());
        }
        assert!(
            matches!(
                query["result"]["status"].as_str(),
                Some("starting" | "waiting_for_user" | "authorizing" | "retiring")
            ),
            "{query}"
        );
        None
    });
    save_request(
        runtime,
        json!({"operation":"stage_identity","owner":owner,"id":id}),
    );
    let preview = save_request(
        runtime,
        json!({"operation":"prepare_preview","owner":owner,"id":id,
        "node":{"kind":"named_tunnel","draft":draft},"acknowledge_shared_references":false}),
    );
    let preview_id = &preview["id"];
    let publication = save_request(
        runtime,
        json!({"operation":"prepare_publication","owner":owner,"id":id,"preview_id":preview_id}),
    );
    let publication_id = &publication["id"];
    let candidates = stage_documents(&preview["plan"], "candidate");
    let restores = stage_documents(&preview["plan"], "restore");
    assert!(!candidates.is_empty());
    let candidate = save_request(
        runtime,
        json!({"operation":"seal_candidates","owner":owner,"id":id,
        "preview_id":preview_id,"publication_id":publication_id,"files":candidates}),
    );
    let restore = save_request(
        runtime,
        json!({"operation":"seal_restores","owner":owner,"id":id,
        "preview_id":preview_id,"publication_id":publication_id,"files":restores}),
    );
    let mut request = json!({"operation":"checkpoint","owner":owner,"id":id,"preview_id":preview_id,
        "publication_id":publication_id,"candidate_id":candidate["id"],"restore_id":restore["id"]});
    save_request(runtime, request.clone());
    request["operation"] = json!("begin_files");
    let publication = save_request(runtime, request);
    for file in &candidates {
        std::fs::rename(
            file["path"].as_str().unwrap(),
            file["target"].as_str().unwrap(),
        )
        .unwrap();
    }
    let mut request = json!({"operation":"prepare_registration","owner":owner,"id":id,
        "preview_id":preview_id,"publication_id":publication_id,"token":publication["token"]});
    save_request(runtime, request.clone());
    request["operation"] = json!("prepare_candidate_runtime");
    save_request(runtime, request.clone());
    request["operation"] = json!("prepare_runtime_commit");
    let intent = save_request(runtime, request.clone());
    request["intent"] = intent["id"].clone();
    for operation in [
        "prepare_production_runtime",
        "exchange_registration_selection",
    ] {
        request["operation"] = json!(operation);
        save_request(runtime, request.clone());
    }
    request["operation"] = json!(if target == "current" {
        "commit_current_save"
    } else {
        "commit_inactive_save"
    });
    let mut wrong_owner = request.clone();
    wrong_owner["owner"] = json!("mock-unknown-owner");
    let denied = abi_request(
        runtime,
        json!({"command":"editor_tailscale_save","request":wrong_owner}),
    );
    assert_eq!(denied["ok"], false);
    assert!(!denied.to_string().contains("mock-unknown-owner"));
    let mut wrong_target = request.clone();
    wrong_target["operation"] = json!(if target == "current" {
        "commit_inactive_save"
    } else {
        "commit_current_save"
    });
    let denied = abi_request(
        runtime,
        json!({"command":"editor_tailscale_save","request":wrong_target}),
    );
    assert_eq!(denied["ok"], false);
    assert_eq!(
        abi_request(runtime, json!({"command":"status"}))["result"]["revision"],
        status["revision"]
    );
    assert_eq!(save_request(runtime, request)["id"], intent["id"]);
    let saved = settle("saved task retirement", || {
        let saved = abi_request(
            runtime,
            json!({"command":"editor_tailscale_authorization","owner":owner,"id":id}),
        );
        assert_eq!(saved["ok"], true, "{saved}");
        if saved["result"]["status"] == "saved" {
            return Some(saved);
        }
        assert!(
            matches!(
                saved["result"]["status"].as_str(),
                Some("authorized" | "retiring")
            ),
            "{saved}"
        );
        None
    });
    assert!(saved["result"]["auth_url"].is_null());
    let after = abi_request(runtime, json!({"command":"status"}))["result"].clone();
    assert_eq!(
        after["revision"].as_u64().unwrap(),
        status["revision"].as_u64().unwrap() + u64::from(target == "current")
    );
    assert_eq!(after["profile"], status["profile"]);
    let published = std::fs::read_to_string(&path).unwrap();
    assert_ne!(published, original);
    assert!(published.contains("mock-editor-device"));
    if target == "inactive" {
        assert_eq!(
            std::fs::read(root.join("profile.conf")).unwrap(),
            active_original
        );
    }
    for file in restores {
        std::fs::remove_file(file["path"].as_str().unwrap()).unwrap();
    }
    let closed = abi_request(
        runtime,
        json!({"command":"close_editor_authorization_owner","owner":owner}),
    );
    assert_eq!(closed["ok"], true, "{closed}");
}
