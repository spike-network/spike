use super::*;

#[test]
fn installed_module_source_edits_preserve_instance_and_reject_stale_or_invalid_content() {
    let (runtime, root, port) =
        start_test_runtime_with_mitm("[MITM]\nenabled = false\nhostname = source.example.test\n");
    let profile = root.join("profile.conf");
    let modules = root.join("state/modules");
    std::fs::create_dir_all(&modules).unwrap();
    let path = modules.join("Example.sgmodule");
    let original = "#!name=Example Module\r\n#!arguments=host=default.example.test\r\n[MITM]\r\nhostname = %host%\r\n";
    std::fs::write(&path, original).unwrap();
    let index = json!({"modules":[{"name":"Example","url":"https://modules.example.test/example.sgmodule","file":"Example.sgmodule","enabled":false,"arguments":{"host":"updated.example.test"}}]});
    std::fs::write(
        modules.join("index.json"),
        serde_json::to_vec(&index).unwrap(),
    )
    .unwrap();
    let index_before = std::fs::read(modules.join("index.json")).unwrap();
    let profile_before = std::fs::read(&profile).unwrap();
    let read = || {
        runtime.request(serde_json::from_value(json!({"command":"installed_module_source","name":"Example","profile_path":profile})).unwrap()).unwrap()
    };
    let source = read();
    assert_eq!(source["content"], original);
    assert_eq!(source["source"], "installed");
    assert_eq!(source["name"], "Example");
    assert_eq!(source["file"], "Example.sgmodule");
    assert_eq!(source["source_path"], json!(path.canonicalize().unwrap()));
    let body = json!({"source":"installed","name":"Example","profile_path":profile}).to_string();
    for (authorization, expected) in [("", "401"), ("Authorization: Bearer test-token\r\n", "200")]
    {
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
        write!(stream, "POST /spike/modules/source HTTP/1.1\r\nHost: 127.0.0.1\r\n{authorization}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        assert!(
            response.starts_with(&format!("HTTP/1.1 {expected}")),
            "{response}"
        );
        if expected == "200" {
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(
                    response.split_once("\r\n\r\n").unwrap().1
                )
                .unwrap(),
                source
            );
        }
    }
    let updated = format!("{original}skip-server-cert-verify = true\r\n");
    let changes = json!({"source":"installed","name":"Example","profile_path":profile,"expected_source_path":source["source_path"],"expected_sha256":source["sha256"],"content":updated});
    assert_eq!(
        run_module_changes(&runtime, "edit-disabled", changes.clone())["status"],
        "succeeded"
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), updated);
    assert_eq!(
        std::fs::read(modules.join("index.json")).unwrap(),
        index_before
    );
    assert_eq!(
        runtime.request(RuntimeRequest::MitmState).unwrap()["hostnames"],
        json!(["source.example.test"])
    );
    assert_eq!(
        run_module_changes(&runtime, "stale-edit", changes)["status"],
        "failed"
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), updated);
    assert_eq!(
        run_module_changes(
            &runtime,
            "enable-edited",
            json!({"name":"Example","enabled":true})
        )["status"],
        "succeeded"
    );
    let state = runtime.request(RuntimeRequest::MitmState).unwrap();
    assert_eq!(state["hostnames"], json!(["updated.example.test"]));
    assert_eq!(state["skip_server_cert_verify"], true);
    let enabled_index = std::fs::read(modules.join("index.json")).unwrap();
    let source = read();
    let updated = original.replace("%host%", "active.example.test");
    let mut changes = json!({"source":"installed","name":"Example","profile_path":profile,"expected_source_path":source["source_path"],"expected_sha256":source["sha256"],"content":updated});
    assert_eq!(
        run_module_changes(&runtime, "edit-active", changes.clone())["status"],
        "succeeded"
    );
    assert_eq!(
        runtime.request(RuntimeRequest::MitmState).unwrap()["hostnames"],
        json!(["active.example.test"])
    );
    let source = read();
    changes["expected_sha256"] = source["sha256"].clone();
    changes["content"] = json!("[MITM]\nca-passphrase = mock-secret\n");
    let before = runtime.request(RuntimeRequest::MitmState).unwrap();
    assert_eq!(
        run_module_changes(&runtime, "invalid-active", changes.clone())["status"],
        "failed"
    );
    assert_eq!(runtime.request(RuntimeRequest::MitmState).unwrap(), before);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), updated);
    changes["content"] = json!(updated);
    changes["enabled"] = json!(false);
    assert_eq!(
        run_module_changes(&runtime, "mixed-edit", changes.clone())["status"],
        "failed"
    );
    changes.as_object_mut().unwrap().remove("enabled");
    changes["expected_source_path"] = json!(root.join("Different.sgmodule"));
    assert_eq!(
        run_module_changes(&runtime, "changed-path", changes.clone())["status"],
        "failed"
    );
    changes["expected_source_path"] = source["source_path"].clone();
    changes["profile_path"] = json!(root.join("Different.conf"));
    assert_eq!(
        run_module_changes(&runtime, "changed-profile", changes)["status"],
        "failed"
    );
    assert_eq!(
        std::fs::read(modules.join("index.json")).unwrap(),
        enabled_index
    );
    assert_eq!(std::fs::read(&profile).unwrap(), profile_before);
    assert!(
        runtime
            .request(RuntimeRequest::ModuleSource {
                file: "state/modules/Example.sgmodule".into(),
                profile_path: profile.display().to_string()
            })
            .is_err()
    );
    runtime.control.shutdown();
    runtime.join();
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn installed_module_source_rejects_catalog_traversal_and_symlinks() {
    let (runtime, root, _) = start_test_runtime();
    let modules = root.join("state/modules");
    std::fs::create_dir_all(&modules).unwrap();
    let outside = root.join("Outside.sgmodule");
    std::fs::write(&outside, "[Rule]\nDOMAIN,example.test,REJECT\n").unwrap();
    for file in [
        "../../Outside.sgmodule",
        "../Outside.sgmodule",
        "index.json",
    ] {
        std::fs::write(modules.join("index.json"), serde_json::to_vec(&json!({"modules":[{"name":"Example","url":"https://modules.example.test/example.sgmodule","file":file,"enabled":false}]})).unwrap()).unwrap();
        assert!(
            runtime
                .request(RuntimeRequest::InstalledModuleSource {
                    name: "Example".into(),
                    profile_path: root.join("profile.conf").display().to_string()
                })
                .is_err()
        );
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside, modules.join("Alias.sgmodule")).unwrap();
        std::fs::write(modules.join("index.json"), serde_json::to_vec(&json!({"modules":[{"name":"Example","url":"https://modules.example.test/example.sgmodule","file":"Alias.sgmodule","enabled":false}]})).unwrap()).unwrap();
        assert!(
            runtime
                .request(RuntimeRequest::InstalledModuleSource {
                    name: "Example".into(),
                    profile_path: root.join("profile.conf").display().to_string()
                })
                .is_err()
        );
    }
    assert_eq!(
        std::fs::read_to_string(&outside).unwrap(),
        "[Rule]\nDOMAIN,example.test,REJECT\n"
    );
    runtime.control.shutdown();
    runtime.join();
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn embedded_mitm_state_does_not_load_disabled_ca_or_pending_disk_edits() {
    let (runtime, root, port) = start_test_runtime_with_mitm(
        "[MITM]\nenabled = false\nhostname = *.example.test, api.example.test\nhostname-disabled = api.example.test\nclient-source-address = 203.0.113.0/24\nh2 = true\nauto-quic-block = false\nca-p12 = mock-invalid-archive\nca-passphrase = mock-secret\n",
    );
    let before = runtime.request(RuntimeRequest::MitmState).unwrap();
    assert_eq!(before["configured"], true);
    assert_eq!(before["configured_enabled"], false);
    assert_eq!(before["available"], false);
    assert_eq!(before["enabled"], false);
    assert_eq!(
        before["hostnames"],
        json!(["*.example.test", "api.example.test"])
    );
    assert_eq!(before["disabled_hostnames"], json!(["api.example.test"]));
    assert_eq!(before["client_source_addresses"], json!(["203.0.113.0/24"]));
    assert_eq!(before["h2"], true);
    assert_eq!(before["auto_quic_block"], false);
    assert!(before.get("ca_certificate_base64").is_none());
    assert!(!before.to_string().contains("mock-secret"));
    assert!(!before.to_string().contains("mock-invalid-archive"));
    std::fs::write(root.join("profile.conf"), "[Rule]\nFINAL,DIRECT\n").unwrap();
    assert_eq!(runtime.request(RuntimeRequest::MitmState).unwrap(), before);

    for (authorization, expected) in [("", "401"), ("Authorization: Bearer test-token\r\n", "200")]
    {
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
        write!(stream, "GET /spike/mitm HTTP/1.1\r\nHost: 127.0.0.1\r\n{authorization}Connection: close\r\n\r\n").unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        assert!(
            response.starts_with(&format!("HTTP/1.1 {expected}")),
            "{response}"
        );
        if expected == "200" {
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(
                    response.split_once("\r\n\r\n").unwrap().1
                )
                .unwrap(),
                before
            );
        }
    }
    runtime
        .request(RuntimeRequest::Reload {
            expected_profile: None,
        })
        .unwrap();
    let after = runtime.request(RuntimeRequest::MitmState).unwrap();
    assert_eq!(after["configured"], false);
    assert!(after["revision"].as_u64().unwrap() > before["revision"].as_u64().unwrap());
    runtime.control.shutdown();
    runtime.join();
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn gateway_request_accepts_only_an_explicit_boolean() {
    for enabled in [true, false] {
        let request: RuntimeRequest = serde_json::from_value(json!({
            "command":"set_gateway", "enabled":enabled
        }))
        .unwrap();
        assert!(
            matches!(request, RuntimeRequest::SetGateway { enabled: actual } if actual == enabled)
        );
    }
    for request in [
        json!({"command":"set_gateway"}),
        json!({"command":"set_gateway","enabled":"true"}),
        json!({"command":"set_gateway","enabled":true,"interface":"mock-lan"}),
    ] {
        assert!(serde_json::from_value::<RuntimeRequest>(request).is_err());
    }
}

#[test]
fn named_section_requests_use_loaded_snapshot_and_reject_stale_revision() {
    let (runtime, root, _) =
        start_test_runtime_with_mitm("[Ruleset Loaded]\nDOMAIN,loaded.example.test\n");
    let status = runtime.request(RuntimeRequest::Status).unwrap();
    let path = PathBuf::from(status["profile"].as_str().unwrap());
    let revision = status["revision"].as_u64().unwrap();
    let read = |profile_path, expected_revision| RuntimeRequest::ReadProfileNamedSectionNames {
        profile_path,
        expected_revision: Some(expected_revision),
        section: "Ruleset".into(),
    };
    let names = runtime.request(read(path.clone(), revision)).unwrap();
    assert_eq!(names["names"], json!(["Loaded"]));
    assert_eq!(names["items"][0]["name"], "Loaded");
    assert_eq!(names["items"][0]["sources"][0]["kind"], "profile");
    assert_eq!(names["kind"], "loaded");
    std::fs::write(
        &path,
        "[Ruleset Pending]\nDOMAIN,pending.example.test\n[Rule]\nFINAL,DIRECT\n",
    )
    .unwrap();
    assert_eq!(
        runtime.request(read(path.clone(), revision)).unwrap(),
        names
    );
    assert!(
        runtime
            .request(read(root.join("Other.conf"), revision))
            .is_err()
    );
    assert!(runtime.request(read(path.clone(), revision + 1)).is_err());
    runtime
        .request(RuntimeRequest::Reload {
            expected_profile: None,
        })
        .unwrap();
    assert!(runtime.request(read(path.clone(), revision)).is_err());
    let status = runtime.request(RuntimeRequest::Status).unwrap();
    assert_eq!(
        runtime
            .request(read(path, status["revision"].as_u64().unwrap()))
            .unwrap()["names"],
        json!(["Pending"])
    );
    runtime.control.shutdown();
    runtime.join();
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn loaded_section_requests_are_bound_to_snapshot_path_and_revision() {
    let (runtime, root, _) = start_test_runtime_with_mitm("");
    let status = runtime.request(RuntimeRequest::Status).unwrap();
    let path = PathBuf::from(status["profile"].as_str().unwrap());
    let revision = status["revision"].as_u64().unwrap();
    let request =
        |profile_path: PathBuf, expected_revision: u64| RuntimeRequest::ReadProfileSectionView {
            profile_path,
            expected_revision: Some(expected_revision),
            section: "Rule".into(),
            arg: None,
        };
    let original = runtime.request(request(path.clone(), revision)).unwrap();
    assert_eq!(original["source"], "[Rule]\nFINAL,PROXY\n");
    assert_eq!(original["has_section"], true);
    std::fs::write(&path, "[Rule]\nFINAL,REJECT\n").unwrap();
    assert_eq!(
        runtime.request(request(path.clone(), revision)).unwrap(),
        original
    );
    assert!(
        runtime
            .request(request(root.join("Other.conf"), revision))
            .is_err()
    );
    assert!(
        runtime
            .request(request(path.clone(), revision + 1))
            .is_err()
    );
    runtime
        .request(RuntimeRequest::Reload {
            expected_profile: Some(path.clone()),
        })
        .unwrap();
    assert!(runtime.request(request(path.clone(), revision)).is_err());
    let current = runtime
        .request(
            serde_json::from_value(json!({"command":"read_profile_section_view",
        "profile_path":path,"section":"Rule"}))
            .unwrap(),
        )
        .unwrap();
    assert_eq!(current["source"], "[Rule]\nFINAL,REJECT\n");
    assert!(current["revision"].as_u64().unwrap() > revision);
    let inactive = root.join("Inactive.conf");
    std::fs::write(&inactive, "[Host]\nother.example.test = 192.0.2.4\n").unwrap();
    let cached = runtime
        .request(RuntimeRequest::ReadCachedProfileSectionView {
            profile_path: inactive.clone(),
            section: "Host".into(),
            arg: None,
            expected_binding: None,
        })
        .unwrap();
    assert_eq!(cached["kind"], "cached");
    assert!(cached["revision"].is_null());
    assert_eq!(cached["source"], "[Host]\nother.example.test = 192.0.2.4\n");
    assert_eq!(cached["has_section"], true);
    let absent = runtime
        .request(RuntimeRequest::ReadCachedProfileSectionView {
            profile_path: inactive.clone(),
            section: "Ruleset".into(),
            arg: Some("Created".into()),
            expected_binding: None,
        })
        .unwrap();
    assert_eq!(absent["has_section"], false);
    assert_eq!(absent["source"], "[Ruleset Created]\n");
    assert_eq!(
        runtime.request(RuntimeRequest::Status).unwrap()["profile"],
        status["profile"]
    );
    // Static editor calls also work from an existing Tokio context.
    let executor = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let static_view = executor.block_on(async {
        spike_editor::offline::request(
            &json!({"command":"cached_section_view", "path":inactive,
            "cache_dir":root.join("absent-editor-cache"), "section":"Host"})
            .to_string(),
        )
        .unwrap()
    });
    assert_eq!(static_view["source"], cached["source"]);
    assert_eq!(static_view["has_section"], true);
    assert!(!root.join("absent-editor-cache").exists());
    runtime.control.shutdown();
    runtime.join();
    std::fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn unsafe_listener_switch_reports_a_fixed_reason_across_c_abi() {
    let (mut runtime, root, _) = start_test_runtime();
    let before = abi_request(&mut runtime, json!({"command":"status"}));
    std::fs::write(
        root.join("Unsafe.conf"),
        format!(
            "[General]\nhttp-listen = 0.0.0.0:{}\n[Rule]\nFINAL,DIRECT\n",
            reserve_port()
        ),
    )
    .unwrap();
    let denied = abi_request(
        &mut runtime,
        json!({"command":"switch_profile","name":"Unsafe"}),
    );
    assert_eq!(denied["ok"], false);
    assert_eq!(denied["error"], UnsafeListenerConfiguration::SUMMARY);
    let after = abi_request(&mut runtime, json!({"command":"status"}));
    assert_eq!(after["result"]["profile"], before["result"]["profile"]);
    assert_eq!(after["result"]["revision"], before["result"]["revision"]);
    runtime.control.shutdown();
    runtime.join();
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn guarded_profile_mutations_reject_stale_bindings_and_support_physical_rename() {
    let (runtime, root, _) = start_test_runtime_with_mitm("");
    let old = runtime.request(RuntimeRequest::Status).unwrap()["profile"]
        .as_str()
        .unwrap()
        .to_string();
    let stale = root.join("Other.conf");
    let before = runtime.request(RuntimeRequest::Status).unwrap();
    for request in [
        RuntimeRequest::Reload {
            expected_profile: Some(stale.clone()),
        },
        RuntimeRequest::SwitchProfile {
            name: "Renamed".into(),
            expected_profile: Some(stale),
        },
    ] {
        assert!(runtime.request(request).is_err());
        assert_eq!(
            runtime.request(RuntimeRequest::Status).unwrap()["revision"],
            before["revision"]
        );
    }
    std::fs::rename(root.join("profile.conf"), root.join("Renamed.conf")).unwrap();
    runtime
        .request(RuntimeRequest::SwitchProfile {
            name: "Renamed".into(),
            expected_profile: Some(PathBuf::from(&old)),
        })
        .unwrap();
    let current = runtime.request(RuntimeRequest::Status).unwrap();
    assert!(
        current["profile"]
            .as_str()
            .unwrap()
            .ends_with("Renamed.conf")
    );
    assert!(
        runtime
            .request(RuntimeRequest::Reload {
                expected_profile: Some(PathBuf::from(old))
            })
            .is_err()
    );
    runtime
        .request(serde_json::from_value(json!({"command":"reload"})).unwrap())
        .unwrap();
    runtime.control.shutdown();
    runtime.join();
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn embedded_runtime_prefetches_the_remote_includes_of_an_imported_profile() {
    let (runtime, root, _) = start_test_runtime();
    let server = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let url = format!(
        "http://127.0.0.1:{}/Proxies.dconf?token=mock-secret",
        server.local_addr().unwrap().port()
    );
    std::thread::spawn(move || {
        for mut stream in server.incoming().flatten() {
            let mut request = [0_u8; 2048];
            let _ = stream.read(&mut request);
            let text = "[Proxy]\nOne = direct\n";
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
                text.len()
            );
        }
    });
    let imported = root.join("Imported.conf");
    std::fs::write(
        &imported,
        format!("[Proxy]\n#!include {url}\n[Rule]\nFINAL,One\n"),
    )
    .unwrap();
    let validate = || {
        spike_editor::offline::request(
            &json!({"command": "validate_cached_document", "path": imported, "cache_dir": root.join("cache")})
                .to_string(),
        )
    };
    assert!(validate().is_err());
    let prefetch =
        |path: PathBuf| runtime.request(RuntimeRequest::PrefetchProfileIncludes { path });
    assert!(prefetch(PathBuf::from("Imported.conf")).is_err());
    assert!(prefetch(root.join("Missing.conf")).is_err());
    let generations = || {
        std::fs::read_dir(root.join("cache/remote-generations"))
            .map_or(0, |entries| entries.count())
    };
    let before = generations();
    assert_eq!(
        prefetch(root.join("profile.conf")).unwrap()["prefetched"],
        false
    );
    assert_eq!(generations(), before);
    assert_eq!(prefetch(imported.clone()).unwrap()["prefetched"], true);
    let checked = validate().unwrap();
    assert_eq!(checked["summary"]["proxies"], 1);
    // The active profile keeps running from the cache it was built with.
    assert!(
        runtime
            .request(RuntimeRequest::Reload {
                expected_profile: None
            })
            .is_ok()
    );

    std::fs::write(
        &imported,
        "[Proxy]\n#!include http://127.0.0.1:9/Missing.dconf?token=mock-secret\n[Rule]\nFINAL,DIRECT\n",
    )
    .unwrap();
    let error = prefetch(imported.clone()).unwrap_err().to_string();
    assert!(
        !error.contains("mock-secret") && !error.contains("127.0.0.1"),
        "{error}"
    );
    runtime.control.shutdown();
    runtime.join();
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn embedded_runtime_plans_url_installs_and_updates_the_active_managed_profile() {
    use base64::Engine as _;
    let (runtime, root, _) = start_test_runtime();
    let server = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let url = format!(
        "http://127.0.0.1:{}/Remote.conf?token=mock-secret",
        server.local_addr().unwrap().port()
    );
    let managed =
        |policy: &str| format!("#!MANAGED-CONFIG {url} interval=86400\n[Rule]\nFINAL,{policy}\n");
    let body = std::sync::Arc::new(std::sync::Mutex::new(managed("DIRECT")));
    let served = std::sync::Arc::clone(&body);
    std::thread::spawn(move || {
        for mut stream in server.incoming().flatten() {
            let mut request = [0_u8; 2048];
            let _ = stream.read(&mut request);
            let text = served.lock().unwrap().clone();
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
                text.len()
            );
        }
    });
    let plan = |url: &str| {
        runtime.request(RuntimeRequest::PlanProfileUrlInstall {
            url: url.into(),
            directory: root.clone(),
        })
    };
    for rejected in [
        "/etc/hosts",
        "http://192.0.2.1/Remote.conf",
        "ftp://127.0.0.1/Remote.conf",
    ] {
        assert!(plan(rejected).is_err(), "{rejected}");
    }
    assert!(
        runtime
            .request(RuntimeRequest::UpdateManagedProfile {
                expected_profile: None
            })
            .unwrap_err()
            .to_string()
            .contains("not managed")
    );

    std::fs::write(root.join("Remote.conf"), "[Rule]\nFINAL,DIRECT\n").unwrap();
    let installed = plan(&url).unwrap();
    assert_eq!(installed["main_file"], "Remote 2.conf");
    assert_eq!(installed["files"].as_array().unwrap().len(), 1);
    let data = base64::engine::general_purpose::STANDARD
        .decode(installed["files"][0]["data_base64"].as_str().unwrap())
        .unwrap();
    assert_eq!(data, managed("DIRECT").as_bytes());
    assert!(!root.join("Remote 2.conf").exists());
    for invalid in [
        " \n".to_owned(),
        format!("#!MANAGED-CONFIG {url} unknown=1\n"),
    ] {
        *body.lock().unwrap() = invalid;
        assert!(plan(&url).is_err());
    }

    let active = root.join("Managed.conf");
    std::fs::write(&active, managed("DIRECT")).unwrap();
    runtime
        .request(RuntimeRequest::SwitchProfile {
            name: "Managed".into(),
            expected_profile: None,
        })
        .unwrap();
    *body.lock().unwrap() = managed("REJECT");
    assert!(
        runtime
            .request(RuntimeRequest::UpdateManagedProfile {
                expected_profile: Some(root.join("profile.conf"))
            })
            .is_err()
    );
    assert_eq!(std::fs::read_to_string(&active).unwrap(), managed("DIRECT"));
    let updated = runtime
        .request(RuntimeRequest::UpdateManagedProfile {
            expected_profile: Some(active.clone()),
        })
        .unwrap();
    assert_eq!(updated["updated"], true);
    assert_eq!(std::fs::read_to_string(&active).unwrap(), managed("REJECT"));
    runtime.control.shutdown();
    runtime.join();
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn embedded_mitm_state_retains_only_public_certificate_when_paused() {
    use base64::Engine as _;
    let mut params = rcgen::CertificateParams::new(vec!["ca.example.test".into()]).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
    let ca =
        rcgen::CertifiedIssuer::self_signed(params, rcgen::KeyPair::generate().unwrap()).unwrap();
    let chain = p12_keystore::PrivateKeyChain::new(
        "mock-ca",
        p12_keystore::PrivateKey::from_der(&ca.key().serialize_der()).unwrap(),
        [p12_keystore::Certificate::from_der(ca.der()).unwrap()],
    );
    let mut store = p12_keystore::KeyStore::new();
    store.add_entry(
        "mock-ca",
        p12_keystore::KeyStoreEntry::PrivateKeyChain(chain),
    );
    let archive = base64::engine::general_purpose::STANDARD
        .encode(store.writer("mock-secret").write().unwrap());
    let (runtime, root, _) = start_test_runtime_with_mitm(&format!(
        "[MITM]\nhostname = *.example.test\nca-p12 = {archive}\nca-passphrase = mock-secret\n"
    ));
    let before = runtime.request(RuntimeRequest::MitmState).unwrap();
    assert_eq!(before["enabled"], true);
    assert_eq!(before["available"], true);
    assert_eq!(
        before["ca_certificate_base64"],
        base64::engine::general_purpose::STANDARD.encode(ca.der())
    );
    assert!(!before.to_string().contains(&archive));
    assert!(!before.to_string().contains("mock-secret"));
    assert!(before.get("ca_p12").is_none());
    assert!(before.get("ca_passphrase").is_none());
    runtime
        .request(RuntimeRequest::SetFeature {
            name: "mitm".into(),
            enabled: false,
        })
        .unwrap();
    let after = runtime.request(RuntimeRequest::MitmState).unwrap();
    assert_eq!(after["enabled"], false);
    assert_eq!(after["configured_enabled"], true);
    assert_eq!(after["available"], true);
    assert_eq!(
        after["ca_certificate_base64"],
        before["ca_certificate_base64"]
    );
    assert_eq!(after["revision"], before["revision"]);
    runtime.control.shutdown();
    runtime.join();
    std::fs::remove_dir_all(root).unwrap();
}

/// Typed responses must decode and re-encode to exactly what Core sends,
/// so hosts reading them see the same wire the string API always had.
#[test]
fn typed_responses_reserialize_to_the_wire_bytes() {
    use spike_control_types::{
        ControlDnsCache, ControlFeatureUpdate, ControlModuleInventory, ControlProfiles,
        ControlSnapshot, ControlSystemProxyBypass,
    };
    fn same<T: serde::Serialize + serde::de::DeserializeOwned>(wire: serde_json::Value) {
        let typed: T = serde_json::from_value(wire.clone()).unwrap();
        // Core sends `Value`s (sorted keys), so compare through `Value`.
        assert_eq!(
            serde_json::to_string(&serde_json::to_value(&typed).unwrap()).unwrap(),
            serde_json::to_string(&wire).unwrap()
        );
    }
    let (runtime, root, _) = start_test_runtime_with_mitm("");
    same::<ControlSystemProxyBypass>(runtime.request(RuntimeRequest::SystemProxyBypass).unwrap());
    same::<ControlProfiles>(runtime.request(RuntimeRequest::Profiles).unwrap());
    same::<ControlSnapshot>(
        runtime
            .request(RuntimeRequest::Snapshot {
                after_event: 0,
                after_log: 0,
                event_limit: 150,
                log_limit: 250,
            })
            .unwrap(),
    );
    same::<ControlModuleInventory>(runtime.request(RuntimeRequest::Modules).unwrap());
    same::<ControlDnsCache>(runtime.request(RuntimeRequest::DnsCache).unwrap());
    let update = runtime
        .request(RuntimeRequest::SetFeature {
            name: "rewrite".into(),
            enabled: false,
        })
        .unwrap();
    same::<ControlFeatureUpdate>(update.clone());
    assert_eq!(update["name"], "rewrite");
    runtime.control.shutdown();
    runtime.join();
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn embedded_system_proxy_settings_follow_profile_reload() {
    let (runtime, root, _) = start_test_runtime_with_mitm("");
    let defaults = runtime.request(RuntimeRequest::SystemProxyBypass).unwrap();
    assert_eq!(defaults["exclude_simple_hostnames"], false);
    assert_eq!(defaults["set_system_socks_proxy"], true);
    let profile = root.join("profile.conf");
    let original = std::fs::read_to_string(&profile).unwrap();
    for enabled in [true, false] {
        let candidate = original.replacen(
            "[General]",
            &format!("[General]\nexclude-simple-hostnames={enabled}\nskip-proxy=*.example.test"),
            1,
        );
        std::fs::write(&profile, candidate).unwrap();
        runtime
            .request(RuntimeRequest::Reload {
                expected_profile: None,
            })
            .unwrap();
        let settings = runtime.request(RuntimeRequest::SystemProxyBypass).unwrap();
        assert_eq!(settings["exclude_simple_hostnames"], enabled);
        assert_eq!(settings["domains"], json!(["*.example.test"]));
    }
    runtime.control.shutdown();
    runtime.join();
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn embedded_script_events_follow_start_reload_and_notifications() {
    struct Fixture {
        runtime: SpikeRuntime,
        root: PathBuf,
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            self.runtime.control.shutdown();
            self.runtime.join();
            std::fs::remove_dir_all(&self.root).unwrap();
        }
    }
    fn values(root: &Path) -> Value {
        std::fs::read(root.join("state/script-store.json"))
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
            .map(|file| file["values"].clone())
            .unwrap_or_else(|| json!({}))
    }
    fn wait_value(fixture: &Fixture, key: &str, expected: &str) {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if values(&fixture.root)[key] == expected {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "event store did not settle: {key}"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    let (runtime, root, _) = start_test_runtime_with_setup(
        "[Script]\nstart = type=event,event-name=engine-started,script-path=started.js\nreload = type=event,event-name=profile-reloaded,script-path=reloaded.js\nnotice = type=event,event-name=notification,script-path=notification.js\n",
        |root| {
            std::fs::write(root.join("started.js"), "$persistentStore.write(String(Number($persistentStore.read('started') || '0') + 1), 'started'); $persistentStore.write(JSON.stringify($network), 'network'); $notification.post('Example', 'Example subtitle', 'Example body', {sound:false}); $done();").unwrap();
            std::fs::write(root.join("reloaded.js"), "setTimeout(function(){ $persistentStore.write(String(Number($persistentStore.read('reloaded') || '0') + 1), 'reloaded'); $done(); }, 50);").unwrap();
            std::fs::write(root.join("notification.js"), "$persistentStore.write(JSON.stringify($event), 'notification'); $persistentStore.write(String(Number($persistentStore.read('notified') || '0') + 1), 'notified'); $notification.post('Recursive', '', 'Not allowed'); $persistentStore.write('bad', 'recursive'); $done();").unwrap();
        },
    );
    let fixture = Fixture { runtime, root };
    wait_value(&fixture, "started", "1");
    wait_value(&fixture, "notified", "1");
    let store = values(&fixture.root);
    assert!(store.get("reloaded").is_none());
    assert!(store.get("recursive").is_none());
    assert!(
        serde_json::from_str::<Value>(store["network"].as_str().unwrap())
            .unwrap()
            .is_object()
    );
    let notification: Value =
        serde_json::from_str(store["notification"].as_str().unwrap()).unwrap();
    assert_eq!(notification["name"], "notification");
    assert_eq!(notification["data"]["title"], "Example");
    assert_eq!(notification["data"]["subtitle"], "Example subtitle");
    assert_eq!(notification["data"]["body"], "Example body");
    assert!(notification["data"]["identifier"].is_string());
    assert_eq!(
        notification["data"]["script-options"],
        json!({"sound":false})
    );
    for _ in 1..=3 {
        fixture
            .runtime
            .request(RuntimeRequest::Reload {
                expected_profile: None,
            })
            .unwrap();
    }
    wait_value(&fixture, "reloaded", "3");
    let profile = fixture.root.join("profile.conf");
    let original = std::fs::read_to_string(&profile).unwrap();
    std::fs::write(&profile, "[Rule]\nFINAL,Missing\n").unwrap();
    assert!(
        fixture
            .runtime
            .request(RuntimeRequest::Reload {
                expected_profile: None
            })
            .is_err()
    );
    std::fs::write(&profile, &original).unwrap();
    fixture
        .runtime
        .request(RuntimeRequest::Reload {
            expected_profile: None,
        })
        .unwrap();
    wait_value(&fixture, "reloaded", "4");
    let modules = fixture.root.join("state/modules");
    std::fs::create_dir_all(&modules).unwrap();
    std::fs::write(
        modules.join("Example.sgmodule"),
        "#!name=Example\n[Rule]\nDOMAIN,module.example.test,REJECT\n",
    )
    .unwrap();
    std::fs::write(modules.join("index.json"), r#"{"modules":[{"name":"Example","url":"https://modules.example.test/example.sgmodule","file":"Example.sgmodule","enabled":false}]}"#).unwrap();
    for (id, enabled, count) in [
        ("enable-event-module", true, "5"),
        ("disable-event-module", false, "6"),
    ] {
        let task = run_module_changes(
            &fixture.runtime,
            id,
            json!({"name":"Example","enabled":enabled}),
        );
        assert_eq!(task["status"], "succeeded", "{task}");
        wait_value(&fixture, "reloaded", count);
    }
    std::fs::write(
        modules.join("Example.sgmodule"),
        "[Rule]\nDOMAIN,module.example.test,Missing\n",
    )
    .unwrap();
    let failed = run_module_changes(
        &fixture.runtime,
        "invalid-event-module",
        json!({"name":"Example","enabled":true}),
    );
    assert_eq!(failed["status"], "failed", "{failed}");
    fixture
        .runtime
        .request(RuntimeRequest::Reload {
            expected_profile: None,
        })
        .unwrap();
    wait_value(&fixture, "reloaded", "7");
    assert_eq!(values(&fixture.root)["started"], "1");
    assert_eq!(values(&fixture.root)["notified"], "1");
    assert!(values(&fixture.root).get("recursive").is_none());
}

#[test]
fn embedded_module_tasks_share_catalog_metadata_arguments_and_reload() {
    let (runtime, root, _) =
        start_test_runtime_with_mitm("[MITM]\nenabled = false\nhostname = source.example.test\n");
    let modules = root.join("state/modules");
    std::fs::create_dir_all(&modules).unwrap();
    std::fs::write(modules.join("Example.sgmodule"),"#!name=Example Module\n#!arguments=host:default.example.test\n#!arguments-desc=Choose a hostname\n[Rule]\nDOMAIN,{{{host}}},REJECT\n[MITM]\nhostname = {{{host}}}\nskip-server-cert-verify = true\n").unwrap();
    let initial_mitm = runtime.request(RuntimeRequest::MitmState).unwrap();
    assert_eq!(initial_mitm["hostnames"], json!(["source.example.test"]));
    std::fs::write(modules.join("index.json"),r#"{"modules":[{"name":"Example","url":"https://modules.example.test/example.sgmodule","file":"Example.sgmodule","enabled":false}]}"#).unwrap();
    let inventory = runtime.request(RuntimeRequest::Modules).unwrap();
    assert_eq!(inventory["modules"][0]["display_name"], "Example Module");
    assert_eq!(inventory["modules"][0]["type"], "remote");
    assert_eq!(
        inventory["modules"][0]["sections"][0]["lines"],
        json!(["DOMAIN,default.example.test,REJECT"])
    );
    let detail = runtime
        .request(
            serde_json::from_value(json!({"command":"module_detail","name":"Example"})).unwrap(),
        )
        .unwrap();
    assert!(
        detail["module"]["text"]
            .as_str()
            .unwrap()
            .starts_with("#!name=Example Module\n")
    );
    assert_eq!(
        inventory["modules"][0]["arguments_description"],
        "Choose a hostname"
    );
    assert_eq!(
        inventory["modules"][0]["argument_defaults"]["host"],
        "default.example.test"
    );
    let tasks = runtime.request(RuntimeRequest::ModuleUpdateTasks).unwrap();
    let request = serde_json::from_value(json!({"id":"configure-module","task_namespace":tasks["task_namespace"],"changes":{"name":"Example","enabled":true,"arguments":{"host":"updated.example.test"}}})).unwrap();
    runtime
        .request(RuntimeRequest::StartModuleUpdate { request })
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let task = runtime
            .request(RuntimeRequest::ModuleUpdate {
                id: "configure-module".into(),
            })
            .unwrap();
        if task["status"] != "running" {
            assert_eq!(task["status"], "succeeded", "{task}");
            break;
        }
        assert!(Instant::now() < deadline, "module task did not settle");
        std::thread::sleep(Duration::from_millis(20));
    }
    let modules = runtime.request(RuntimeRequest::Modules).unwrap();
    assert_eq!(
        modules["modules"][0]["arguments"]["host"],
        "updated.example.test"
    );
    assert_eq!(modules["enabled"], json!(["Example"]));
    let effective_mitm = runtime.request(RuntimeRequest::MitmState).unwrap();
    assert_eq!(effective_mitm["configured"], true);
    assert_eq!(effective_mitm["hostnames"], json!(["updated.example.test"]));
    assert_eq!(effective_mitm["skip_server_cert_verify"], true);
    assert!(
        effective_mitm["revision"].as_u64().unwrap() > initial_mitm["revision"].as_u64().unwrap()
    );
    assert!(
        !std::fs::read_to_string(root.join("profile.conf"))
            .unwrap()
            .contains("updated.example.test")
    );
    assert!(
        runtime
            .request(RuntimeRequest::ModuleUpdate {
                id: "missing-task".into()
            })
            .is_err()
    );
    runtime.control.shutdown();
    runtime.join();
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn embedded_editor_evaluation_keeps_draft_source_and_console_output_local() {
    let (runtime, root, _) = start_test_runtime();
    let command = serde_json::from_value(json!({"command":"script_editor_evaluate", "request":{
        "script_text":"console.log('mock-output'); $done({trigger:$trigger, domain:$domain, binary:$script.binaryBodyMode, name:$script.name});",
        "mock_type":"dns", "mock_json":"{\"domain\":\"example.test\"}", "timeout":1,
        "argument":"mock-argument", "name":"EditorExample", "declaration":"type=dns,script-path=missing.js,binary-body-mode=YES"
    }})).unwrap();
    let output = runtime.request(command).unwrap();
    assert_eq!(output["ok"], true);
    assert_eq!(
        output["result"],
        json!({"trigger":"editor","domain":"example.test","binary":true,"name":"EditorExample"})
    );
    assert_eq!(output["logs"], json!(["mock-output"]));
    let records = runtime
        .request(RuntimeRequest::ScriptLog {
            script: Some("EditorExample".into()),
            limit: 50,
        })
        .unwrap();
    assert!(!records.to_string().contains("mock-output"));
    assert!(!root.join("missing.js").exists());
    runtime.control.shutdown();
    runtime.join();
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn embedded_stop_notifies_the_host_without_exiting_core() {
    let (runtime, root, port) = start_test_runtime();

    for _ in 0..2 {
        let response = post_stop(port);
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert!(response.contains("\"stopping\":true"), "{response}");
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let event = runtime.next_event(Duration::from_millis(500)).unwrap();
            if event["kind"] == "runtime.stop-requested" {
                break;
            }
            assert!(Instant::now() < deadline, "stop event was not delivered");
        }
        assert!(runtime.control.control_plane().is_some());
    }

    runtime.control.shutdown();
    runtime.join();
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn embedded_host_features_reflect_helper_state() {
    let (runtime, root, port) = start_test_runtime();
    let read_feature = |name: &str| {
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
        write!(stream, "GET /v1/features/{name} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer test-token\r\nConnection: close\r\n\r\n").unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        serde_json::from_str::<serde_json::Value>(response.split_once("\r\n\r\n").unwrap().1)
            .unwrap()
    };
    let plane = runtime.plane().unwrap();
    runtime
        .request(RuntimeRequest::SetHostFeatures {
            system_proxy: true,
            enhanced_mode: false,
            helper_ready: true,
        })
        .unwrap();
    let features = plane.feature_states();
    let system_proxy = features
        .iter()
        .find(|feature| feature.name == "system_proxy")
        .unwrap();
    assert!(system_proxy.enabled);
    assert!(system_proxy.available);
    assert!(system_proxy.mutable);
    assert_eq!(read_feature("system%5Fproxy"), json!({"enabled":true}));
    assert_eq!(read_feature("enhanced%5Fmode"), json!({"enabled":false}));
    let enhanced_mode = features
        .iter()
        .find(|feature| feature.name == "enhanced_mode")
        .unwrap();
    assert!(!enhanced_mode.enabled);
    assert!(enhanced_mode.available);
    let packet_capture = features
        .iter()
        .find(|feature| feature.name == "packet_capture")
        .unwrap();
    assert!(!packet_capture.enabled);
    assert!(!packet_capture.available);
    assert!(!packet_capture.mutable);

    runtime
        .request(RuntimeRequest::SetHostFeatures {
            system_proxy: false,
            enhanced_mode: true,
            helper_ready: true,
        })
        .unwrap();
    assert_eq!(read_feature("enhanced%5Fmode"), json!({"enabled":true}));
    assert_eq!(read_feature("system%5Fproxy"), json!({"enabled":false}));

    runtime
        .request(RuntimeRequest::SetHostFeatures {
            system_proxy: false,
            enhanced_mode: false,
            helper_ready: false,
        })
        .unwrap();
    let system_proxy = plane
        .feature_states()
        .into_iter()
        .find(|feature| feature.name == "system_proxy")
        .unwrap();
    assert!(!system_proxy.enabled);
    assert!(!system_proxy.available);
    assert_eq!(read_feature("enhanced%5Fmode"), json!({"enabled":false}));

    runtime.control.shutdown();
    runtime.join();
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn embedded_metered_mode_is_operator_controlled() {
    let (runtime, root, _) = start_test_runtime();
    let request: RuntimeRequest = serde_json::from_str(
        r#"{"command":"set_metered_mode_allowed_processes","paths":["/Applications/Mock.app"]}"#,
    )
    .unwrap();
    runtime.request(request).unwrap();
    assert!(
        runtime
            .request(RuntimeRequest::SetMeteredModeAllowedProcesses {
                paths: vec!["Mock.app".into()],
            })
            .is_err()
    );
    let updated = runtime
        .request(RuntimeRequest::SetFeature {
            name: "cellular_mode".into(),
            enabled: true,
        })
        .unwrap();
    assert_eq!(updated["enabled"], true);
    let status = runtime.plane().unwrap().status();
    let metered = status.metered_mode.unwrap();
    assert!(metered.enabled);
    assert!(!metered.automatic);
    assert_eq!(metered.allowed_process_paths, ["/Applications/Mock.app"]);
    assert!(
        status
            .features
            .iter()
            .any(|feature| feature.name == "cellular_mode" && feature.enabled)
    );

    runtime.control.shutdown();
    runtime.join();
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn embedded_network_context_update_and_reset() {
    let (runtime, root, _) = start_test_runtime();
    let request: RuntimeRequest = serde_json::from_value(json!({
        "command": "set_network_context",
        "context": {"ssid": "Mock Network", "network_type": "wifi"}
    }))
    .unwrap();
    let updated = runtime.request(request).unwrap();
    let repeated = runtime
        .request(RuntimeRequest::SetNetworkContext {
            context: Some(spike_core::profile::SubnetNetwork {
                ssid: Some("Mock Network".into()),
                network_type: Some(spike_core::profile::SubnetNetworkType::Wifi),
                ..Default::default()
            }),
        })
        .unwrap();
    assert_eq!(updated["revision"], repeated["revision"]);
    assert_eq!(
        runtime.request(RuntimeRequest::NetworkSummary).unwrap()["ssid"],
        "Mock Network"
    );
    let reset = runtime
        .request(RuntimeRequest::SetNetworkContext { context: None })
        .unwrap();
    assert_eq!(reset["ok"], true);
    runtime.control.shutdown();
    runtime.join();
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn embedded_metered_mode_follows_cellular_network_setting() {
    let (runtime, root, _) =
        start_test_runtime_with_mitm("[SSID Setting]\n\"SSID:Mock Hotspot\" cellular-mode=true\n");
    let plane = runtime.plane().unwrap();
    let join = |ssid: Option<&str>| {
        runtime
            .request(RuntimeRequest::SetNetworkContext {
                context: ssid.map(|ssid| spike_core::profile::SubnetNetwork {
                    ssid: Some(ssid.into()),
                    network_type: Some(spike_core::profile::SubnetNetworkType::Wifi),
                    ..Default::default()
                }),
            })
            .unwrap();
        plane.status().metered_mode.unwrap()
    };

    let metered = join(Some("Mock Hotspot"));
    assert!(metered.enabled && metered.automatic);
    assert_eq!(
        plane
            .status()
            .network_setting
            .and_then(|setting| setting.cellular_mode_requested),
        Some(true)
    );
    let metered = join(Some("Mock Network"));
    assert!(!metered.enabled && !metered.automatic);

    // An operator choice made on the metered network outlives leaving it.
    join(Some("Mock Hotspot"));
    runtime
        .request(RuntimeRequest::SetFeature {
            name: "cellular_mode".into(),
            enabled: true,
        })
        .unwrap();
    let metered = join(Some("Mock Network"));
    assert!(metered.enabled && !metered.automatic);

    runtime.control.shutdown();
    runtime.join();
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn embedded_system_proxy_request_waits_for_host_result() {
    let (runtime, root, _) = start_test_runtime();
    runtime
        .request(RuntimeRequest::SetHostFeatures {
            system_proxy: false,
            enhanced_mode: false,
            helper_ready: true,
        })
        .unwrap();
    let plane = runtime.plane().unwrap();
    let task = runtime
        .executor
        .spawn(async move { plane.set_feature_enabled("system_proxy", true).await });

    let request = loop {
        let event = runtime.next_event(Duration::from_secs(1)).unwrap();
        if event["kind"] == "host-feature.request" {
            break event;
        }
    };
    assert_eq!(request["data"]["name"], "system_proxy");
    assert_eq!(request["data"]["enabled"], true);
    let id = request["data"]["id"].as_u64().unwrap();
    assert!(!task.is_finished());
    runtime
        .request(RuntimeRequest::CompleteHostFeatureRequest {
            id,
            enabled: Some(true),
            error: None,
        })
        .unwrap();
    assert!(runtime.executor.block_on(task).unwrap().unwrap());

    let plane = runtime.plane().unwrap();
    let task = runtime
        .executor
        .spawn(async move { plane.set_feature_enabled("system_proxy", false).await });
    let request = loop {
        let event = runtime.next_event(Duration::from_secs(1)).unwrap();
        if event["kind"] == "host-feature.request" {
            break event;
        }
    };
    runtime
        .request(RuntimeRequest::CompleteHostFeatureRequest {
            id: request["data"]["id"].as_u64().unwrap(),
            enabled: Some(true),
            error: None,
        })
        .unwrap();
    assert!(
        runtime
            .executor
            .block_on(task)
            .unwrap()
            .unwrap_err()
            .to_string()
            .contains("requested false")
    );

    runtime.control.shutdown();
    runtime.join();
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn host_feature_response_command_accepts_swift_wire_shape() {
    let command = serde_json::from_str::<RuntimeRequest>(
        r#"{"command":"complete_host_feature_request","id":7,"enabled":true}"#,
    )
    .unwrap();
    assert!(matches!(
        command,
        RuntimeRequest::CompleteHostFeatureRequest {
            id: 7,
            enabled: Some(true),
            error: None,
        }
    ));
}

#[test]
fn remote_script_source_command_accepts_swift_shape_without_debugging_source() {
    let request = serde_json::from_value::<RuntimeRequest>(json!({
        "command":"read_remote_script_source", "request": {
            "path":"Example.conf", "source_path":"Scripts.dconf", "line":2,
            "expected_raw_line":"Example = type=generic,script-path=https://scripts.example.test/example.js?token=mock-secret\n"
        }
    })).unwrap();
    assert!(!format!("{request:?}").contains("mock-secret"));
    assert!(matches!(
        request,
        RuntimeRequest::ReadRemoteScriptSource { .. }
    ));
}

#[test]
fn encryption_benchmark_request_uses_data_size_not_hash_iterations() {
    let request = serde_json::from_str::<RuntimeRequest>(
        r#"{"command":"encryption_benchmark","data_size_mib":8}"#,
    )
    .unwrap();
    assert!(matches!(
        request,
        RuntimeRequest::EncryptionBenchmark { data_size_mib: 8 }
    ));
    let default =
        serde_json::from_str::<RuntimeRequest>(r#"{"command":"encryption_benchmark"}"#).unwrap();
    assert!(matches!(
        default,
        RuntimeRequest::EncryptionBenchmark { data_size_mib: 100 }
    ));
    let old = serde_json::from_str::<RuntimeRequest>(
        r#"{"command":"encryption_benchmark","iterations":1000}"#,
    );
    assert!(old.unwrap_err().to_string().contains("unknown field"));
}
