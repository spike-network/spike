use super::*;

#[test]
fn general_schema_matches_core_types_and_declared_capabilities() {
    let result = request(r#"{"command":"general_schema"}"#).unwrap();
    let fields = result["fields"].as_array().unwrap();
    assert_eq!(fields.len(), GENERAL_KEYS.len());
    for spec in GENERAL_KEYS {
        let field = fields
            .iter()
            .find(|field| field["key"] == spec.name)
            .unwrap();
        assert!(field["status"].is_string());
        assert!(field["reason"].is_string());
    }
    assert_eq!(
        fields
            .iter()
            .find(|field| field["key"] == "loglevel")
            .unwrap()["choices"],
        json!(["verbose", "info", "notify", "warning"])
    );
    assert_eq!(
        fields
            .iter()
            .find(|field| field["key"] == "debug-cpu-usage")
            .unwrap()["status"],
        "parse-only"
    );
    for values in [
        json!({"ipv6":"invalid"}),
        json!({"test-timeout":"five"}),
        json!({"loglevel":"invalid"}),
        json!({"unknown":"true"}),
    ] {
        assert!(
            request(&json!({ "command": "validate_general_values", "values": values }).to_string())
                .is_err()
        );
    }
    assert!(request(&json!({ "command": "validate_general_values", "values": { "ipv6":"false", "loglevel":"notify", "test-timeout":"5", "dns-server":"" } }).to_string()).is_ok());
}

#[test]
fn managed_linked_edit_requests_keep_target_local_and_reject_stale_metadata() {
    let source = "#!MANAGED-CONFIG https://config.example.test/profile\n[Proxy]\nOne = direct\n[Rule]\nFINAL,One\n";
    let editable = json!([{"name":"Proxy", "arg":null}]);
    let plan = request(&json!({"command":"linked_document_edit_plan", "source":source, "editable_sections":editable}).to_string()).unwrap();
    assert_eq!(plan["sections"].as_array().unwrap().len(), 2);
    assert_eq!(plan["editable_sections"], editable);
    assert!(request(&json!({"command":"linked_document_copy", "source":source, "reference":"Original.conf", "sections":editable, "editable_sections":editable}).to_string()).is_err());
    let copy = request(&json!({"command":"linked_document_copy", "source":source, "reference":"Original.conf", "sections":[{"name":"Rule","arg":null}], "editable_sections":editable}).to_string()).unwrap();
    assert!(
        copy["source"]
            .as_str()
            .unwrap()
            .contains("[Proxy]\nOne = direct\n")
    );
    assert!(request(&json!({"command":"linked_document_edit_plan", "source":"[Proxy]\nOne = direct\n", "editable_sections":editable}).to_string()).is_err());
}

#[test]
fn cached_section_validation_requests_apply_typed_checks_and_bind_dependencies() {
    let directory = std::env::temp_dir().join(format!(
        "spike-ffi-section-check-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&directory).unwrap();
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(directory.clone());
    let path = directory.join("Example.conf");
    let local = directory.join("Fields.conf");
    let cache = directory.join("cache");
    std::fs::write(
        &path,
        "[Testing]\ndownload-concurrency = 4\n#!include Fields.conf\n[Rule]\nFINAL,DIRECT\n",
    )
    .unwrap();
    std::fs::write(&local, "[Testing]\nupload-size-limit = 8MiB\n").unwrap();
    let mut input = json!({"command":"validate_cached_section", "path":path,
        "cache_dir":cache,"section":"Testing"});
    let checked = request(&input.to_string()).unwrap();
    assert_eq!(checked["valid"], true);
    input["expected_binding"] = checked["binding"].clone();
    request(&input.to_string()).unwrap();
    std::fs::write(&local, "[Testing]\ndownload-concurrency = 3\n").unwrap();
    assert!(request(&input.to_string()).is_err());
    input.as_object_mut().unwrap().remove("expected_binding");
    assert_eq!(
        request(&input.to_string()).unwrap_err().to_string(),
        "Cached section configuration is invalid"
    );
    input["arg"] = json!("Unexpected");
    assert!(request(&input.to_string()).is_err());
    let namespace = json!({"command":"file_editor_namespace_info", "path":path});
    assert_eq!(
        request(&namespace.to_string()).unwrap()["requires_cached_validation"],
        false
    );
    std::fs::write(
        &local,
        "[Testing]\n#!include http://127.0.0.1:9/fields?token=mock-secret\n",
    )
    .unwrap();
    let classified = request(&namespace.to_string()).unwrap();
    assert_eq!(classified["requires_cached_validation"], true);
    assert!(!classified.to_string().contains("mock-secret"));
    assert!(!cache.exists());
}

#[test]
fn cached_document_edit_requests_preserve_guarded_dependencies_and_hide_errors() {
    let directory = std::env::temp_dir().join(format!(
        "spike-ffi-edit-guard-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&directory).unwrap();
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(directory.clone());
    let path = directory.join("Example.conf");
    let cache = directory.join("cache");
    std::fs::write(&path, "[Rule]\nFINAL,Missing\n").unwrap();
    let mut input = json!({"command":"validate_cached_document_edit", "path":path,
        "cache_dir":cache, "edited_paths":[path]});
    let before = request(&input.to_string()).unwrap();
    assert!(!before.to_string().contains("Missing"));
    input["expected_guard"] = before["guard_binding"].clone();
    input["allowed_error_ids"] = before["error_ids"].clone();
    std::fs::write(&path, "[Rule]\nFINAL,DIRECT\n").unwrap();
    let after = request(&input.to_string()).unwrap();
    assert_eq!(after["error_ids"], json!([]));
    std::fs::write(&path, "[Rule]\nFINAL,OtherMissing\n").unwrap();
    let error = request(&input.to_string()).unwrap_err().to_string();
    assert!(!error.contains("OtherMissing"));
    assert!(!cache.exists());
    input.as_object_mut().unwrap().remove("allowed_error_ids");
    assert!(request(&input.to_string()).is_err());
}

#[test]
fn cached_rename_requests_bind_plans_and_reject_stale_sources() {
    let directory = std::env::temp_dir().join(format!(
        "spike-ffi-cached-rename-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&directory).unwrap();
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(directory.clone());
    let path = directory.join("Example.conf");
    let cache = directory.join("cache");
    let source = "[Proxy]\nOld = direct\n[Rule]\nFINAL,Old\n";
    std::fs::write(&path, source).unwrap();
    let mut input = json!({"command":"plan_cached_file_entry_rename", "path":path,
        "source_path":path, "cache_dir":cache, "line":2,
        "expected_raw_line":"Old = direct\n", "name":"New"});
    let plan = request(&input.to_string()).unwrap();
    assert_eq!(plan["declarations_changed"], 1);
    assert_eq!(plan["references_changed"], 1);
    assert!(plan["namespace_binding"].is_string());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
    assert!(!cache.exists());
    input["expected_binding"] = plan["namespace_binding"].clone();
    std::fs::write(&path, format!("{source}# changed\n")).unwrap();
    assert!(
        request(&input.to_string())
            .unwrap_err()
            .to_string()
            .contains("changed")
    );
}

#[test]
fn cached_file_rename_requests_roundtrip_large_bound_plans_and_reject_tampering() {
    let directory = std::env::temp_dir().join(format!(
        "spike-ffi-cached-file-rename-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&directory).unwrap();
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(directory.clone());
    let path = directory.join("Old.conf");
    let cache = directory.join("cache");
    let source = format!("{}[Rule]\nFINAL,DIRECT\n", "# keep\n".repeat(80_000));
    std::fs::write(&path, &source).unwrap();
    let plan = request(
        &json!({"command":"plan_cached_profile_rename", "directory":directory,
        "path":path,"name":"New","protected_paths":[],"cache_dir":cache})
        .to_string(),
    )
    .unwrap();
    assert_eq!(plan["namespace_bindings"].as_object().unwrap().len(), 1);
    let mut validation = json!({"command":"validate_cached_profile_rename_plan","cache_dir":cache,
        "protected_paths":[],"plan":plan});
    assert!(validation.to_string().len() > 1024 * 1024);
    assert_eq!(request(&validation.to_string()).unwrap()["valid"], true);
    validation["plan"]["plan"]["documents"][0]["source"] = "[Rule]\nFINAL,REJECT\n".into();
    assert!(request(&validation.to_string()).is_err());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
    assert!(!directory.join("New.conf").exists());
    assert!(!cache.exists());
    let plan = validation["plan"].clone();
    let mut plan = plan;
    plan["plan"]["documents"][0]["source"] = source.into();
    let destination = std::path::PathBuf::from(plan["plan"]["destination"].as_str().unwrap());
    std::fs::rename(&path, &destination).unwrap();
    let identity = plan["plan"]["documents"][0]["fingerprint"]["identity"].clone();
    let post = json!({"command":"validate_cached_profile_rename_result", "cache_dir":cache,
        "plan":plan, "identities":{destination.to_string_lossy().to_string():identity}});
    assert!(post.to_string().len() > 1024 * 1024);
    assert_eq!(request(&post.to_string()).unwrap()["valid"], true);
    let mut stale = post;
    stale["identities"] = json!({});
    assert!(request(&stale.to_string()).is_err());
    assert!(!cache.exists());
}

#[test]
fn cached_delete_requests_bind_plans_without_writes_and_reject_stale_sources() {
    let directory = std::env::temp_dir().join(format!(
        "spike-ffi-cached-delete-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&directory).unwrap();
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(directory.clone());
    let path = directory.join("Example.conf");
    let cache = directory.join("cache");
    let source =
        "[Proxy]\nOld = direct\n[Ponte]\nclient-proxy-name = Old\nserver-proxy-name = DIRECT,Old\n";
    std::fs::write(&path, source).unwrap();
    let mut input = json!({"command":"plan_cached_file_policy_delete", "path":path,
        "source_path":path,"cache_dir":cache,"line":2,"expected_raw_line":"Old = direct\n"});
    let plan = request(&input.to_string()).unwrap();
    assert_eq!(plan["declarations_changed"], 1);
    assert_eq!(plan["references_changed"], 2);
    assert!(plan["namespace_binding"].is_string());
    assert!(
        !plan["documents"][0]["source"]
            .as_str()
            .unwrap()
            .contains("Old")
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
    assert!(!cache.exists());
    input["expected_binding"] = plan["namespace_binding"].clone();
    std::fs::write(&path, format!("{source}# changed\n")).unwrap();
    assert!(
        request(&input.to_string())
            .unwrap_err()
            .to_string()
            .contains("changed")
    );
    input.as_object_mut().unwrap().remove("expected_binding");
    std::fs::write(&path, format!("{source}[Rule]\nFINAL,Old\n")).unwrap();
    let error = request(&input.to_string()).unwrap_err().to_string();
    assert!(error.contains("Delete is unavailable"));
    assert!(!error.contains("Old"));
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        format!("{source}[Rule]\nFINAL,Old\n")
    );
}

#[test]
fn managed_linked_initialization_request_publishes_a_bound_cache_without_fetching() {
    let directory = std::env::temp_dir().join(format!(
        "spike-ffi-linked-cache-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&directory).unwrap();
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(directory.clone());
    let original = directory.join("Original.conf");
    let candidate = directory.join("Linked.conf");
    let cache = directory.join("cache");
    let source = "#!MANAGED-CONFIG https://config.example.test/managed\n[General]\nloglevel = info\n[Rule]\nFINAL,DIRECT\n";
    let selected = json!([{"name":"Rule","arg":null}]);
    let editable = json!([{"name":"General","arg":null}]);
    let copy = request(
        &json!({"command":"linked_managed_document_copy", "source":source,
        "sections":selected,"editable_sections":editable})
        .to_string(),
    )
    .unwrap();
    std::fs::write(&original, source).unwrap();
    std::fs::write(&candidate, copy["source"].as_str().unwrap()).unwrap();
    let input = json!({"command":"initialize_managed_linked_document", "original_path":original,
        "original_source":source,"candidate_path":candidate,"cache_dir":cache,
        "sections":selected,"editable_sections":editable});
    let initialized = request(&input.to_string()).unwrap();
    let checked = request(
        &json!({"command":"validate_cached_document", "path":candidate,
        "cache_dir":cache,"expected_binding":initialized["binding"]})
        .to_string(),
    )
    .unwrap();
    assert_eq!(checked["valid"], true);
    std::fs::write(&original, source.replace("info", "debug")).unwrap();
    assert!(request(&input.to_string()).is_err());
    assert_eq!(
        std::fs::read_to_string(candidate).unwrap(),
        copy["source"].as_str().unwrap()
    );
}

#[test]
#[cfg(unix)]
fn bound_managed_linked_requests_validate_identity_and_return_both_bindings() {
    use std::os::unix::fs::MetadataExt;
    let directory = std::env::temp_dir().join(format!(
        "spike-ffi-bound-managed-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&directory).unwrap();
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).unwrap();
        }
    }
    let _cleanup = Cleanup(directory.clone());
    let original = directory.join("Original.conf");
    let child = directory.join("Child.conf");
    let candidate = directory.join("Linked.conf");
    let cache = directory.join("cache");
    let source = "#!MANAGED-CONFIG https://profiles.example.test/managed\r\n[Proxy]\r\n#!include Child.conf\r\n[Rule]\r\n#!include Child.conf\r\n";
    let child_source = "[Proxy]\r\nOne = direct # retained\r\n[Rule]\r\nFINAL,One\r\n";
    std::fs::write(&original, source).unwrap();
    std::fs::write(&child, child_source).unwrap();
    let checked = request(
        &json!({"command":"validate_cached_document", "path":original, "cache_dir":cache})
            .to_string(),
    )
    .unwrap();
    let input = json!({"path":original, "cache_dir":cache, "sections":[{"name":"Rule","arg":null}],
        "editable_sections":[{"name":"Proxy","arg":null}], "expected_binding":checked["binding"]});
    let preparation = json!({"command":"prepare_cached_managed_linked_copy","request":input});
    let prepared = request(&preparation.to_string()).unwrap();
    assert_eq!(prepared["binding"], checked["binding"]);
    let copied = prepared["source"].as_str().unwrap();
    assert!(copied.contains("One = direct # retained\r\n"));
    assert!(copied.contains("[Rule]\r\n#!include https://profiles.example.test/managed\r\n"));
    assert!(!cache.exists());
    let mut invalid = preparation.clone();
    invalid["request"]
        .as_object_mut()
        .unwrap()
        .remove("expected_binding");
    assert!(request(&invalid.to_string()).is_err());
    invalid = preparation.clone();
    invalid["request"]["source"] = json!("client text is not accepted");
    assert!(request(&invalid.to_string()).is_err());
    std::fs::write(&candidate, copied).unwrap();
    let metadata = std::fs::metadata(&candidate).unwrap();
    let identity = json!([metadata.dev(), metadata.ino()]);
    let initialize = json!({"command":"initialize_bound_managed_linked_document", "request":input,
        "candidate_path":candidate, "candidate_identity":identity});
    invalid = initialize.clone();
    invalid["candidate_identity"] = json!([0, 0]);
    assert!(request(&invalid.to_string()).is_err());
    let result = request(&initialize.to_string()).unwrap();
    assert_eq!(result["valid"], true);
    assert_eq!(result["cache_changed"], true);
    for (path, binding) in [
        (&original, &result["original_binding"]),
        (&candidate, &result["candidate_binding"]),
    ] {
        let checked = request(
            &json!({"command":"validate_cached_document", "path":path,
            "cache_dir":cache, "expected_binding":binding})
            .to_string(),
        )
        .unwrap();
        assert_eq!(checked["valid"], true);
    }
    assert_eq!(std::fs::read_to_string(&original).unwrap(), source);
    assert_eq!(std::fs::read_to_string(&child).unwrap(), child_source);
    assert!(request(&initialize.to_string()).is_err());
    assert!(request(&preparation.to_string()).is_err());
}

#[test]
fn cached_linked_copy_materializes_independent_sections_and_requires_original_binding() {
    verify_cached_linked_copy(false, false);
}

#[test]
fn cached_managed_direct_copy_materializes_independent_sections_without_upstream_cache() {
    verify_cached_linked_copy(true, false);
}

#[test]
fn cached_linked_copy_preserves_conditional_synchronization_without_flattening() {
    verify_cached_linked_copy(false, true);
}

fn verify_cached_linked_copy(managed: bool, conditional: bool) {
    let directory = std::env::temp_dir().join(format!(
        "spike-ffi-linked-preparation-{}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
        NEXT_TEST_ROOT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&directory).unwrap();
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).unwrap();
        }
    }
    let _cleanup = Cleanup(directory.clone());
    let path = directory.join("Original.conf");
    let child = directory.join("Child.conf");
    let cache = directory.join("cache");
    let source = format!(
        "{}[Proxy]\r\n#!include Child.conf{}\r\n[Rule]\r\n#!include Child.conf\r\n",
        if managed {
            "#!MANAGED-CONFIG https://profiles.example.test/managed\r\n"
        } else {
            ""
        },
        if conditional { " #!MACOS-ONLY" } else { "" }
    );
    let child_source = "[Proxy]\r\nOne = direct # retained\r\n[Rule]\r\nFINAL,One\r\n";
    std::fs::write(&path, &source).unwrap();
    std::fs::write(&child, child_source).unwrap();
    let checked = request(
        &json!({"command":"validate_cached_document", "path":path, "cache_dir":cache}).to_string(),
    )
    .unwrap();
    assert_eq!(checked["valid"], true);
    let input = json!({"command":"prepare_cached_linked_copy", "path":path, "cache_dir":cache,
        "sections":[{"name":"Proxy","arg":null}], "expected_binding":checked["binding"]});
    let prepared = request(&input.to_string()).unwrap();
    assert_eq!(prepared["binding"], checked["binding"]);
    let text = prepared["source"].as_str().unwrap();
    assert!(text.contains("[Proxy]\r\n#!include Original.conf\r\n"));
    assert!(text.contains("FINAL,One\r\n"));
    assert!(!text.contains("Child.conf"));
    assert!(!text.contains("#!MANAGED-CONFIG"));
    assert!(!text.contains("https://profiles.example.test/managed"));
    let mut independent = input.clone();
    independent["sections"] = json!([]);
    if conditional {
        assert!(request(&independent.to_string()).is_err());
    } else {
        let prepared = request(&independent.to_string()).unwrap();
        let text = prepared["source"].as_str().unwrap();
        assert!(text.contains("One = direct # retained\r\n"));
        assert!(text.contains("FINAL,One\r\n"));
        assert!(!text.contains("#!include"));
    }
    assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
    assert_eq!(std::fs::read_to_string(&child).unwrap(), child_source);
    assert!(!cache.exists());
    let mut invalid = input.clone();
    invalid.as_object_mut().unwrap().remove("expected_binding");
    assert!(request(&invalid.to_string()).is_err());
    invalid = input.clone();
    invalid["sections"] = json!([{"name":"Missing","arg":null}]);
    assert!(request(&invalid.to_string()).is_err());
    std::fs::write(&child, format!("{child_source}# changed\n")).unwrap();
    assert!(request(&input.to_string()).is_err());
}

#[test]
fn cached_document_validation_requests_guard_bindings_and_keep_failures_private() {
    let directory = std::env::temp_dir().join(format!(
        "spike-ffi-cached-validation-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
    ));
    std::fs::create_dir_all(&directory).unwrap();
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(directory.clone());
    let path = directory.join("Profile.conf");
    let cache = directory.join("cache");
    std::fs::write(&path, "[Rule]\nFINAL,DIRECT\n").unwrap();
    let mut input = json!({"command":"validate_cached_document", "path":path, "cache_dir":cache});
    let checked = request(&input.to_string()).unwrap();
    assert_eq!(checked["valid"], true);
    assert_eq!(checked["summary"]["rule_declarations"], 1);
    assert_eq!(checked["summary"]["proxies"], 0);
    input["expected_binding"] = checked["binding"].clone();
    request(&input.to_string()).unwrap();
    std::fs::write(&path, "[Rule]\nFINAL,REJECT\n").unwrap();
    assert!(request(&input.to_string()).is_err());
    input["expected_binding"] = serde_json::Value::Null;
    std::fs::write(&path, "[Proxy]\n#!include https://config.example.test/source?token=mock-secret\n[Rule]\nFINAL,DIRECT\n").unwrap();
    let error = request(&input.to_string()).unwrap_err().to_string();
    assert!(!error.contains("mock-secret"));
    assert!(!error.contains("https://"));
    assert!(!cache.exists());
}

#[test]
fn managed_upstream_copy_requests_derive_reference_and_protect_edit_target() {
    let source = "#!MANAGED-CONFIG https://config.example.test/profile?token=mock-secret\n[Proxy]\nOne = direct\n[Rule]\nFINAL,One\n";
    let input = json!({"command":"linked_managed_document_copy", "source":source,
        "sections":[{"name":"Rule","arg":null}],
        "editable_sections":[{"name":"Proxy","arg":null}]});
    let copy = request(&input.to_string()).unwrap();
    let text = copy["source"].as_str().unwrap();
    assert!(
        text.contains("[Rule]\n#!include https://config.example.test/profile?token=mock-secret\n")
    );
    assert!(text.contains("[Proxy]\nOne = direct\n"));
    assert!(!text.contains("MANAGED-CONFIG"));
    let mut invalid = input.clone();
    invalid["editable_sections"] = input["sections"].clone();
    assert!(request(&invalid.to_string()).is_err());
    invalid = input;
    invalid["source"] = "#!MANAGED-CONFIG https://[invalid?token=mock-secret\n[Proxy]\nOne = direct\n[Rule]\nFINAL,One\n".into();
    let error = request(&invalid.to_string()).unwrap_err().to_string();
    assert!(!error.contains("mock-secret"));
    assert!(!error.contains("https://"));
}

#[test]
fn linked_copy_selects_section_references_without_loading_sources() {
    let source = "#!MANAGED-CONFIG https://config.example.test/profile?token=mock-secret\r\n[General]\r\nloglevel = info\r\n[Proxy]\r\nOne = direct\r\n[Rule]\r\nFINAL,One\r\n";
    let sections =
        request(&json!({"command":"linked_document_sections", "source":source}).to_string())
            .unwrap();
    assert_eq!(sections["sections"].as_array().unwrap().len(), 3);
    let copy = request(&json!({"command":"linked_document_copy", "source":source, "reference":"Original.conf", "sections":[{"name":"Proxy", "arg":null}]}).to_string()).unwrap();
    let text = copy["source"].as_str().unwrap();
    assert!(text.contains("[Proxy]\r\n#!include Original.conf\r\n"));
    assert!(text.contains("FINAL,One"));
    assert!(!text.contains("mock-secret"));
    assert!(request(&json!({"command":"linked_document_copy", "source":source, "reference":"Original.conf", "sections":[{"name":"Proxy", "arg":null, "extra":true}]}).to_string()).is_err());
}

#[test]
fn document_creation_and_local_copy_preserve_unrelated_source() {
    let created = request(r#"{"command":"new_document"}"#).unwrap();
    let source = created["source"].as_str().unwrap();
    validate_profile_source_edit("", source).unwrap();
    assert!(source.contains("FINAL,DIRECT"));
    let source = "#!name=Example\r\n#!MANAGED-CONFIG https://config.example.test/profile interval=60\r\n#!managed-config https://config.example.test/other\r\n# #!MANAGED-CONFIG keep comment\r\n[Proxy]\r\n#!include detached.dconf\r\n[Proxy Group]\r\nGroup = select,DIRECT #!MACOS-ONLY\r\n[Rule]\r\nFINAL,Group";
    let copy = request(&json!({ "command": "local_document_copy", "source": source }).to_string())
        .unwrap();
    let copy = copy["source"].as_str().unwrap();
    let expected = source
        .replace(
            "#!MANAGED-CONFIG https://config.example.test/profile interval=60\r\n",
            "",
        )
        .replace("#!managed-config https://config.example.test/other\r\n", "");
    assert_eq!(copy, expected);
    assert_eq!(
        request(&json!({ "command": "document_info", "source": copy }).to_string()).unwrap()["managed"],
        false
    );
    assert_eq!(local_profile_copy(copy).unwrap(), copy);
}

#[test]
fn document_edit_validation_rejects_new_errors_and_preserves_existing_external_references() {
    let original = "[Proxy Group]\nGroup = select,DIRECT\n[Rule]\nFINAL,Group\n";
    for source in [
        original.replace("FINAL,Group", "FINAL,Missing"),
        original.replace("select,DIRECT", "select,Missing"),
        "[Proxy]\nBroken = http, proxy.example.test\n".into(),
    ] {
        assert!(request(&json!({ "command": "validate_document_edit", "original": original, "source": source }).to_string()).is_err());
    }
    let external = "[Proxy]\n#!include missing.example.test\n[Rule]\nFINAL,External\n";
    let result = request(&json!({ "command": "validate_document_edit", "original": external, "source": format!("{external}# keep\n") }).to_string()).unwrap();
    assert_eq!(result, json!({ "valid": true }));
    let source = original.replace("select,DIRECT", "select,DIRECT,REJECT");
    assert!(
        request(
            &json!({ "command": "validate_document_edit", "original": original, "source": source })
                .to_string()
        )
        .is_ok()
    );
}

#[test]
fn document_info_identifies_managed_metadata_without_loading_resources() {
    for source in [
        "#!MANAGED-CONFIG https://config.example.test/profile\n[Rule]\nFINAL,DIRECT\n",
        "#!managed-config https://config.example.test/profile\n[Proxy]\n#!include missing.example.test\n",
    ] {
        let result =
            request(&json!({ "command": "document_info", "source": source }).to_string()).unwrap();
        assert_eq!(result["managed"], true);
        assert!(!result.to_string().contains("config.example.test"));
    }
    let result = request(&json!({ "command": "document_info", "source": "# note: #!MANAGED-CONFIG\n[Rule]\nFINAL,DIRECT\n" }).to_string()).unwrap();
    assert_eq!(result["managed"], false);
    let result = request(&json!({ "command": "document_info", "source": "[Proxy]\n#!include Nodes.dconf, Other.dconf\nLocal = direct\n[General]\n# note\nipv6 = false\n" }).to_string()).unwrap();
    assert_eq!(
        result["sections"][0]["includes"],
        json!(["Nodes.dconf", "Other.dconf"])
    );
    assert_eq!(result["sections"][0]["local_declarations"], 1);
    assert_eq!(result["sections"][1]["includes"], json!([]));
    assert_eq!(result["sections"][1]["local_declarations"], 1);
}

#[test]
fn malformed_document_metadata_and_repair_do_not_expose_source() {
    let original = "[Rule\r\n#!MANAGED-CONFIG https://config.example.test/profile\r\n";
    let result =
        request(&json!({ "command": "document_info", "source": original }).to_string()).unwrap();
    assert_eq!(
        result,
        json!({ "managed": true, "sections": [], "syntax_valid": false, "syntax_error_line": 1 })
    );
    assert!(!result.to_string().contains("config.example.test"));
    let repaired = "[Rule]\r\nFINAL,DIRECT\r\n";
    assert!(request(&json!({ "command": "validate_document_edit", "original": original, "source": repaired }).to_string()).is_err());
    let original = "[Rule\r\nFINAL,DIRECT\r\n";
    assert_eq!(request(&json!({ "command": "validate_document_edit", "original": original, "source": repaired }).to_string()).unwrap(), json!({ "valid": true }));
    let info =
        request(&json!({ "command": "document_info", "source": repaired }).to_string()).unwrap();
    assert_eq!(info["syntax_valid"], true);
    assert!(info["syntax_error_line"].is_null());
}

#[test]
fn policy_rename_preview_includes_ponte_references() {
    let source = "[Proxy]\nOld = direct\n[Ponte]\nclient-proxy-name = Old\nserver-proxy-name = Old, DIRECT\n";
    let input = json!({ "command": "preview_policy_rename", "source": source, "line": 2,
        "expected_raw_line": "Old = direct\n", "name": "New" });
    let preview = request(&input.to_string()).unwrap();
    assert_eq!(preview["references_changed"], 2);
    assert!(
        preview["source"]
            .as_str()
            .unwrap()
            .contains("client-proxy-name = New\nserver-proxy-name = New, DIRECT\n")
    );
}

#[test]
fn policy_rename_preview_and_external_acknowledgement_are_separate() {
    let source = "[Proxy]\nOld = direct\n[Rule]\n#!include missing.example.test\nFINAL,Old\n";
    let mut input = json!({ "command": "preview_policy_rename", "source": source, "line": 2,
        "expected_raw_line": "Old = direct\n", "name": "New" });
    let preview = request(&input.to_string()).unwrap();
    assert_eq!(preview["external_references"], true);
    assert_eq!(preview["declarations_changed"], 1);
    input["command"] = json!("rename_policy");
    assert!(request(&input.to_string()).is_err());
    input["allow_external_references"] = json!(true);
    assert_eq!(request(&input.to_string()).unwrap(), preview);
    input["expected_raw_line"] = json!("changed");
    assert!(request(&input.to_string()).is_err());
}

#[test]
fn group_mutation_requests_add_duplicate_delete_and_reject_references() {
    let definition = request(r#"{"command":"parse_group","body":"select,DIRECT"}"#).unwrap();
    let added = request(
        &json!({ "command": "add_group_entry", "source": "",
        "name": "Example", "definition": definition })
        .to_string(),
    )
    .unwrap();
    let rows =
        request(&json!({ "command": "group_entries", "source": added["source"] }).to_string())
            .unwrap();
    let row = &rows["entries"][0];
    let copied = request(
        &json!({ "command": "duplicate_group_entry", "source": added["source"],
        "line": row["line"], "expected_raw_line": row["raw_line"], "name": "Copy",
        "definition": row["definition"] })
        .to_string(),
    )
    .unwrap();
    let rows =
        request(&json!({ "command": "group_entries", "source": copied["source"] }).to_string())
            .unwrap();
    let copy = &rows["entries"][1];
    let delete = json!({ "command": "delete_group_entry", "source": copied["source"],
        "line": copy["line"], "expected_raw_line": copy["raw_line"] });
    let deleted = request(&delete.to_string()).unwrap();
    assert_eq!(deleted["source"], added["source"]);
    let mut referenced = delete;
    referenced["source"] = json!(format!(
        "{}[Rule]\nFINAL,Copy\n",
        copied["source"].as_str().unwrap()
    ));
    assert!(request(&referenced.to_string()).is_err());
}

#[test]
fn group_network_condition_requests_preserve_order_and_validate_edits() {
    let definition = parse_group_definition(
        "SsId,default=DIRECT,SSID:Example=DIRECT,hidden=true,SSID:Example=REJECT",
    )
    .unwrap();
    let state =
        request(&json!({"command":"group_network_conditions","definition":definition}).to_string())
            .unwrap();
    assert_eq!(state["supported"], true);
    assert_eq!(state["parameter_indices"], json!([1, 3]));
    assert_eq!(
        state["conditions"],
        json!([["SSID:Example", "DIRECT"], ["SSID:Example", "REJECT"]])
    );
    let conditions = json!([
        ["SSID:Example", "REJECT"],
        ["SSID:Example", "DIRECT"],
        ["TYPE:WIRED", "DIRECT"]
    ]);
    let updated = request(&json!({"command":"replace_group_network_conditions","definition":definition,"conditions":conditions}).to_string()).unwrap();
    assert_eq!(updated["group_type"], "SsId");
    let reread =
        request(&json!({"command":"group_network_conditions","definition":updated}).to_string())
            .unwrap();
    assert_eq!(reread["conditions"], conditions);
    assert!(request(&json!({"command":"replace_group_network_conditions","definition":definition,"conditions":[["TYPE:invalid","DIRECT"]]}).to_string()).is_err());
    assert_eq!(definition.parameters.len(), 4);
}

#[test]
fn group_member_selection_checks_draft_sources_without_changing_runtime_validation() {
    for (body, ready) in [
        ("select", false),
        ("url-test", false),
        ("fallback", false),
        ("load-balance", false),
        ("smart", false),
        ("subnet", true),
        ("select,DIRECT", true),
        ("select,include-all-proxies=false", false),
        ("select,include-all-proxies=true", true),
        ("select,INCLUDE-ALL-PROXIES=YES", true),
        ("select,policy-path=", false),
        ("select,policy-path=https://example.test/list", true),
        ("select,include-other-group=", false),
        ("select,include-other-group=Example", true),
        (
            "select,include-all-proxies=true,include-all-proxies=false",
            false,
        ),
    ] {
        let definition = parse_group_definition(body).unwrap();
        let result = request(
            &json!({"command": "group_member_selection", "definition": definition}).to_string(),
        )
        .unwrap();
        assert_eq!(result["can_continue"], ready, "{body}");
        assert_eq!(
            parse_group_definition(&serialize_group_definition(&definition).unwrap()).unwrap(),
            definition
        );
    }
    assert!(request(r#"{"command":"group_member_selection","definition":{"group_type":"unknown","members":[],"parameters":[]}}"#).is_err());
}

#[test]
fn group_schema_primary_fields_do_not_restrict_parameter_round_trips() {
    let schema = request(r#"{"command":"group_schema"}"#).unwrap();
    for entry in schema["types"].as_array().unwrap() {
        let name = entry["name"].as_str().unwrap();
        let primary = entry["primary_parameters"].as_array().unwrap();
        assert!(!primary.is_empty(), "{name}");
        for key in primary {
            assert!(
                schema["common_parameters"]
                    .as_array()
                    .unwrap()
                    .contains(key)
                    || entry["parameters"].as_array().unwrap().contains(key),
                "{name}: {key}"
            );
        }
        assert_eq!(
            primary.len(),
            primary
                .iter()
                .map(|key| key.as_str().unwrap())
                .collect::<std::collections::BTreeSet<_>>()
                .len()
        );
        let body = format!(
            "{name},DIRECT,url=https://probe.example.test/,interval=60,category=Example,extension=synthetic,interval=120"
        );
        let parsed = request(&json!({"command":"parse_group","body":body}).to_string()).unwrap();
        let serialized =
            request(&json!({"command":"serialize_group","definition":parsed}).to_string()).unwrap();
        let reparsed =
            request(&json!({"command":"parse_group","body":serialized["body"]}).to_string())
                .unwrap();
        assert_eq!(reparsed, parsed, "{name}");
    }
    let primary = |name: &str| {
        schema["types"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["name"] == name)
            .unwrap()["primary_parameters"]
            .clone()
    };
    assert_eq!(primary("select"), json!(["hidden", "underlying-proxy"]));
    assert_eq!(primary("subnet"), json!(["hidden", "default"]));
    assert_eq!(primary("url"), primary("url-test"));
    assert_eq!(primary("ssid"), primary("subnet"));
    for name in ["select", "load-balance", "smart", "subnet"] {
        assert!(
            !primary(name)
                .as_array()
                .unwrap()
                .contains(&json!("no-alert"))
        );
    }
    assert!(
        !primary("smart")
            .as_array()
            .unwrap()
            .contains(&json!("interval"))
    );
}

#[test]
fn group_schema_editor_fields_follow_group_type_without_restricting_serialization() {
    let schema = request(r#"{"command":"group_schema"}"#).unwrap();
    for entry in schema["types"].as_array().unwrap() {
        let name = entry["name"].as_str().unwrap();
        let parameters = entry["editor_parameters"].as_array().unwrap();
        if matches!(name, "subnet" | "ssid") {
            assert_eq!(
                entry["editor_parameters"],
                json!(["default", "cellular", "hidden", "icon-url"])
            );
        } else {
            let expected = entry["parameters"]
                .as_array()
                .unwrap()
                .iter()
                .chain(schema["common_parameters"].as_array().unwrap())
                .cloned()
                .collect::<Vec<_>>();
            assert_eq!(parameters, &expected, "{name}");
        }
        for key in entry["primary_parameters"].as_array().unwrap() {
            assert!(parameters.contains(key), "{name}: {key}");
        }
    }
    for name in ["subnet", "ssid"] {
        let definition = parse_group_definition(&format!(
            "{name},default=DIRECT,SSID:Office-*=REJECT,TYPE:WIRED=DIRECT,SSID:Office-*=DIRECT,policy-path=legacy.example.test"
        )).unwrap();
        let serialized =
            request(&json!({"command":"serialize_group","definition":definition}).to_string())
                .unwrap();
        let reparsed =
            request(&json!({"command":"parse_group","body":serialized["body"]}).to_string())
                .unwrap();
        assert_eq!(reparsed, serde_json::to_value(definition).unwrap());
    }
}

#[test]
fn group_requests_expose_schema_and_preserve_source_annotations() {
    let schema = request(r#"{"command":"group_schema"}"#).unwrap();
    assert_eq!(schema["types"].as_array().unwrap().len(), GROUP_TYPES.len());
    assert_eq!(
        schema["parameter_defaults"]["update-interval"],
        DEFAULT_POLICY_PATH_UPDATE_INTERVAL_SECONDS.to_string()
    );
    assert_eq!(
        schema["creation_types"],
        json!([
            "select",
            "url-test",
            "fallback",
            "load-balance",
            "subnet",
            "smart"
        ])
    );
    for alias in ["ssid", "url"] {
        assert!(
            schema["types"]
                .as_array()
                .unwrap()
                .iter()
                .any(|entry| entry["name"] == alias)
        );
        let parsed = request(
            &json!({ "command": "parse_group", "body": format!("{alias},DIRECT") }).to_string(),
        )
        .unwrap();
        assert_eq!(parsed["group_type"], alias);
        let rendered =
            request(&json!({ "command": "serialize_group", "definition": parsed }).to_string())
                .unwrap();
        assert!(rendered["body"].as_str().unwrap().starts_with(alias));
    }
    let source = "[Proxy Group]\nGroup = select, DIRECT # keep\n";
    let rows =
        request(&json!({ "command": "group_entries", "source": source }).to_string()).unwrap();
    let row = &rows["entries"][0];
    let mut definition = row["definition"].clone();
    definition["members"] = json!(["DIRECT", "REJECT"]);
    let rendered =
        request(&json!({ "command": "serialize_group", "definition": definition }).to_string())
            .unwrap();
    let parsed =
        request(&json!({ "command": "parse_group", "body": rendered["body"] }).to_string())
            .unwrap();
    assert_eq!(parsed, definition);
    let updated = request(
        &json!({ "command": "update_group_entry", "source": source,
        "line": row["line"], "expected_raw_line": row["raw_line"], "definition": definition })
        .to_string(),
    )
    .unwrap();
    assert_eq!(
        updated["source"],
        source.replace("select, DIRECT", "select, DIRECT, REJECT")
    );
}

#[test]
fn imports_share_links_and_reports_links_the_runtime_refuses() {
    let text = "vless://00000000-0000-4000-8000-000000000001@proxy.example.test:443?security=tls&type=httpupgrade&path=%2Fup#Mock\n\
        vless://not-a-valid-id-because-it-is-much-too-long@192.0.2.1:443#Bad\n\
        hysteria2://mock-pass@192.0.2.1:443\n";
    let response =
        request(&json!({"command":"import_share_links","text":text}).to_string()).unwrap();
    let imports = response["imports"].as_array().unwrap();
    assert_eq!(imports.len(), 3);
    assert_eq!(imports[0]["line"], 1);
    assert_eq!(imports[0]["proxy"]["name"], "Mock");
    assert_eq!(
        imports[0]["proxy"]["definition"],
        "vless, proxy.example.test, 443, username=00000000-0000-4000-8000-000000000001, ws=true, ws-path=/up, ws-http-upgrade=true, tls=true"
    );
    assert!(imports[0].get("error").is_none());
    assert!(imports[1]["error"].as_str().unwrap().contains("user id"));
    assert!(imports[1].get("proxy").is_none());
    assert!(
        imports[2]["error"]
            .as_str()
            .unwrap()
            .contains("not supported")
    );
    assert!(request(r#"{"command":"import_share_links"}"#).is_err());
}

#[test]
fn copies_proxy_lines_and_imports_them_as_share_links() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("Main.conf");
    std::fs::write(
        &root,
        "[Proxy]\nMock = trojan, proxy.example.test, 443, password=mock-secret # note\nCert = https, proxy.example.test, 443, client-cert=Item\n#!include Shared.dconf\n#!include Managed.dconf\n",
    )
    .unwrap();
    std::fs::write(
        directory.path().join("Shared.dconf"),
        "[Proxy]\nShared = socks5, 192.0.2.1, 1080, mock-user, mock-pass\n",
    )
    .unwrap();
    std::fs::write(
        directory.path().join("Managed.dconf"),
        "#!MANAGED-CONFIG https://config.example.test/mock\n[Proxy]\nRemote = socks5, 192.0.2.2, 1080\n",
    )
    .unwrap();
    let line = |name: &str| {
        request(&json!({"command":"shareable_proxy_line","path":root,"name":name}).to_string())
    };
    let copied = line("Mock").unwrap()["line"].as_str().unwrap().to_string();
    assert_eq!(
        copied,
        "Mock = trojan, proxy.example.test, 443, password=mock-secret"
    );
    assert_eq!(
        line("Shared").unwrap()["line"],
        "Shared = socks5, 192.0.2.1, 1080, mock-user, mock-pass"
    );
    for (name, reason) in [
        ("Cert", "Keystore"),
        ("Remote", "managed"),
        ("Missing", "does not declare"),
    ] {
        let error = line(name).unwrap_err().to_string();
        assert!(error.contains(reason), "{name}: {error}");
    }

    let response =
        request(&json!({"command":"import_share_links","text":copied}).to_string()).unwrap();
    let imports = response["imports"].as_array().unwrap();
    assert_eq!(imports.len(), 1);
    assert_eq!(imports[0]["proxy"]["name"], "Mock");
    assert_eq!(
        imports[0]["proxy"]["definition"],
        "trojan, proxy.example.test, 443, password=mock-secret"
    );

    std::fs::write(
        &root,
        "#!MANAGED-CONFIG https://config.example.test/mock\n[Proxy]\nMock = socks5, 192.0.2.1, 1080\n",
    )
    .unwrap();
    assert!(line("Mock").unwrap_err().to_string().contains("managed"));
}

#[test]
fn edits_mixed_include_sections_through_planned_documents() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("Main.conf");
    std::fs::write(
        &root,
        "[Proxy]\nMain = socks5, 192.0.2.1, 1080\n#!include Shared.dconf\n",
    )
    .unwrap();
    let shared = directory.path().join("Shared.dconf");
    std::fs::write(
        &shared,
        "[Proxy]\n# kept\nShared = socks5, 192.0.2.2, 1080\n",
    )
    .unwrap();

    let listed = request(
        &json!({"command":"mixed_section_entries","path":root,"section":"Proxy"}).to_string(),
    )
    .unwrap();
    assert_eq!(listed["editable"], true);
    let entries = listed["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[1]["name"], "Shared");
    assert_eq!(entries[1]["display_path"], "Shared.dconf");
    assert_eq!(entries[1]["definition"]["server"], "192.0.2.2");

    let plan = request(
        &json!({
            "command":"plan_mixed_section_edit", "path":root, "section":"Proxy",
            "mutation":{
                "kind":"update", "path":entries[1]["path"], "line":entries[1]["line"],
                "expected_raw_line":entries[1]["raw_line"],
                "definition":{"protocol":"socks5","server":"192.0.2.3","port":1080,
                    "positional":[],"parameters":[]},
            },
        })
        .to_string(),
    )
    .unwrap();
    let changed: Vec<_> = plan["documents"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|document| document["source"] != document["original"])
        .collect();
    assert_eq!(changed.len(), 1);
    assert_eq!(changed[0]["path"], entries[1]["path"]);
    assert_eq!(
        changed[0]["source"],
        "[Proxy]\n# kept\nShared = socks5, 192.0.2.3, 1080\n"
    );
    // Planning never writes.
    assert!(
        std::fs::read_to_string(&shared)
            .unwrap()
            .contains("192.0.2.2")
    );
}

#[test]
fn exposes_schema_and_round_trips_ordered_parameters_without_runtime() {
    let schema = request(r#"{"command":"proxy_schema"}"#).unwrap();
    let types = schema["types"].as_array().unwrap();
    assert_eq!(types.len(), PROXY_TYPES.len());
    let vmess = types.iter().find(|entry| entry["name"] == "vmess").unwrap();
    assert_eq!(
        vmess["parameter_choices"]["encrypt-method"],
        json!(["aes-128-gcm", "chacha20-ietf-poly1305"])
    );
    let ss = types.iter().find(|entry| entry["name"] == "ss").unwrap();
    let ss_choices = ss["parameter_choices"]["encrypt-method"]
        .as_array()
        .unwrap();
    assert!(!ss_choices.contains(&json!("auto")));
    assert!(ss_choices.contains(&json!("none")));
    assert!(
        schema["parameter_choices"]["encrypt-method"]
            .as_array()
            .unwrap()
            .contains(&json!("auto"))
    );
    assert!(
        types
            .iter()
            .any(|entry| entry["name"] == "wireguard" && entry["layout"] == "params_only")
    );
    let definition = request(
        &json!({
            "command": "parse_proxy",
            "body": "external, exec=/opt/mock, local-port=8080, args=one, args=two",
        })
        .to_string(),
    )
    .unwrap();
    assert_eq!(definition["parameters"].as_array().unwrap().len(), 4);
    let rendered =
        request(&json!({ "command": "serialize_proxy", "definition": definition }).to_string())
            .unwrap();
    assert_eq!(
        rendered["body"],
        "external, exec=/opt/mock, local-port=8080, args=one, args=two"
    );
}

#[test]
fn rejects_unknown_requests_and_oversized_input() {
    assert!(request(r#"{"command":"proxy_schema","unknown":true}"#).is_err());
    assert!(request(r#"{"command":"run"}"#).is_err());
    assert!(request(&" ".repeat(1024 * 1024 + 1)).is_err());
}

#[test]
fn snell_ech_editor_roundtrips_new_options_without_materializing_credentials() {
    let config = include_str!("../../../../../testdata/mock-snell-ech-config.txt").trim();
    let body = format!(
        "snell, example.test, 443, psk=mock-secret, version=4, obfs=ech-tls, obfs-host=front.example.test, ech-config={config}, reuse=true"
    );
    let definition = request(&json!({"command":"parse_proxy","body":body}).to_string()).unwrap();
    let presentation = request(
        &json!({"command":"proxy_editor_presentation","definition":definition}).to_string(),
    )
    .unwrap();
    assert!(
        presentation["editor_parameters"]
            .as_array()
            .unwrap()
            .contains(&json!("ech-config"))
    );
    assert!(
        !presentation["editor_parameters"]
            .as_array()
            .unwrap()
            .contains(&json!("obfs-uri"))
    );
    assert!(!presentation.to_string().contains("mock-secret"));
    let rendered =
        request(&json!({"command":"serialize_proxy","definition":definition}).to_string()).unwrap();
    let reparsed =
        request(&json!({"command":"parse_proxy","body":rendered["body"]}).to_string()).unwrap();
    assert_eq!(reparsed, definition);
}

#[test]
fn proxy_editor_presentation_accepts_partial_drafts_without_echoing_credentials() {
    let presentation = request(
        &json!({"command":"proxy_editor_presentation", "definition":{
            "protocol":"snell", "server":null, "port":null, "positional":[],
            "parameters":[["version","6"],["psk","mock-secret"],["obfs","tls"]],
        }})
        .to_string(),
    )
    .unwrap();
    let fields = presentation["editor_parameters"].as_array().unwrap();
    assert!(fields.contains(&json!("mode")));
    assert!(!fields.contains(&json!("obfs")));
    assert_eq!(presentation["parameter_choices"]["obfs"], json!([]));
    assert_eq!(
        presentation["parameter_choices"]["mode"],
        json!(["default", "unshaped", "unsafe-raw"])
    );
    assert_eq!(
        presentation["refresh_parameters"],
        json!(["version", "obfs"])
    );
    assert!(!presentation.to_string().contains("mock-secret"));
    let schema = request(r#"{"command":"proxy_schema"}"#).unwrap();
    let snell = schema["types"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["name"] == "snell")
        .unwrap();
    assert!(
        !snell["editor_parameters"]
            .as_array()
            .unwrap()
            .contains(&json!("mode"))
    );
    assert_eq!(snell["refresh_parameters"], json!(["version", "obfs"]));
}

#[test]
fn proxy_editor_ip_version_default_matches_schema_and_draft_presentation() {
    let schema = request(r#"{"command":"proxy_schema"}"#).unwrap();
    for metadata in schema["types"].as_array().unwrap() {
        let protocol = metadata["name"].as_str().unwrap();
        let has_field = metadata["editor_parameters"]
            .as_array()
            .is_some_and(|fields| fields.contains(&json!("ip-version")));
        let expected = if has_field {
            json!("dual")
        } else {
            Value::Null
        };
        assert_eq!(metadata["default_values"]["ip-version"], expected);
        for parameters in [
            json!([]),
            json!([["IP-VERSION", ""]]),
            json!([["ip-version", "prefer-v6"]]),
        ] {
            let presentation = request(
                &json!({"command":"proxy_editor_presentation", "definition":{
                    "protocol":protocol.to_ascii_uppercase(), "server":null, "port":null,
                    "positional":[], "parameters":parameters,
                }})
                .to_string(),
            )
            .unwrap();
            assert_eq!(presentation["default_values"]["ip-version"], expected);
        }
    }
}

#[test]
fn proxy_editor_optional_credentials_match_schema_and_presentation() {
    let schema = request(r#"{"command":"proxy_schema"}"#).unwrap();
    for protocol in [
        "http",
        "https",
        "h2-connect",
        "masque",
        "socks5",
        "socks5-tls",
        "ss",
        "ssh",
        "trojan",
    ] {
        let metadata = schema["types"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["name"] == protocol)
            .unwrap();
        let presentation = request(
            &json!({"command":"proxy_editor_presentation", "definition":{
                "protocol":protocol.to_ascii_uppercase(), "server":null, "port":null,
                "positional":["mock-user", "mock-pass"], "parameters":[["password", "mock-secret"]],
            }})
            .to_string(),
        )
        .unwrap();
        assert_eq!(
            metadata["optional_credentials"],
            presentation["optional_credentials"]
        );
        if protocol == "ssh" {
            assert_eq!(presentation["optional_credentials"], json!(["password"]));
            assert_eq!(metadata["required_parameters"], json!(["username"]));
        }
        assert!(!presentation.to_string().contains("mock-secret"));
        assert!(!presentation.to_string().contains("mock-pass"));
        assert!(!presentation.to_string().contains("mock-user"));
    }
}

#[test]
fn proxy_editor_ssh_schema_exposes_idle_timeout_default() {
    let schema = request(r#"{"command":"proxy_schema"}"#).unwrap();
    let ssh = schema["types"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["name"] == "ssh")
        .unwrap();
    assert_eq!(ssh["default_values"]["idle-timeout"], "180");
    let presentation = request(
        &json!({"command":"proxy_editor_presentation", "definition":{
            "protocol":"SSH", "server":null, "port":null, "positional":[],
            "parameters":[["idle-timeout", "30"], ["custom", "mock-value"]],
        }})
        .to_string(),
    )
    .unwrap();
    assert_eq!(presentation["default_values"]["idle-timeout"], "180");
}

#[test]
fn proxy_editor_tuic_schema_exposes_auth_fields_and_display_defaults() {
    let schema = request(r#"{"command":"proxy_schema"}"#).unwrap();
    for name in ["tuic", "tuic-v5"] {
        let entry = schema["types"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["name"] == name)
            .unwrap();
        let fields = entry["editor_parameters"].as_array().unwrap();
        assert_eq!(fields.contains(&json!("token")), name == "tuic");
        assert_eq!(fields.contains(&json!("uuid")), name == "tuic-v5");
        assert_eq!(fields.contains(&json!("password")), name == "tuic-v5");
        assert!(!fields.contains(&json!("username")));
        assert_eq!(
            entry["default_values"],
            json!({"alpn":"h3", "ip-version":"dual", "port-hopping-interval":"30"})
        );
        assert_eq!(entry["advanced_editor_parameters"], json!([]));
    }
}

#[test]
fn proxy_editor_named_tunnel_effective_reference_preserves_empty_and_case_precedence() {
    for protocol in ["WIREGUARD", "TailScale"] {
        for (upper, expected) in [("mock-upper", json!("mock-upper")), ("", json!(null))] {
            let presentation = request(
                &json!({"command":"proxy_editor_presentation", "definition":{
                    "protocol":protocol, "server":null, "port":null, "positional":[],
                    "parameters":[["SECTION-NAME",upper],["section-name","mock-lower"],
                                  ["password","mock-secret"]]
                }})
                .to_string(),
            )
            .unwrap();
            assert_eq!(presentation["effective_section_name"], expected);
            assert!(!presentation.to_string().contains("mock-secret"));
        }
    }
}

#[test]
fn proxy_editor_masque_schema_exposes_tls_and_advanced_hopping_without_shadow_tls() {
    let schema = request(r#"{"command":"proxy_schema"}"#).unwrap();
    let entry = schema["types"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["name"] == "masque")
        .unwrap();
    let fields = entry["editor_parameters"].as_array().unwrap();
    for key in ["username", "password", "sni", "client-cert"] {
        assert!(fields.contains(&json!(key)));
    }
    for key in ["udp-relay", "tls", "port-hopping", "shadow-tls-password"] {
        assert!(!fields.contains(&json!(key)));
    }
    assert_eq!(
        entry["advanced_editor_parameters"],
        json!(["port-hopping", "port-hopping-interval"])
    );
    assert_eq!(
        entry["default_values"],
        json!({"ip-version":"dual", "port-hopping-interval":"30"})
    );
}

#[test]
fn proxy_editor_named_tunnel_schemas_scope_section_reference_and_transport_fields() {
    let schema = request(r#"{"command":"proxy_schema"}"#).unwrap();
    for name in ["wireguard", "tailscale"] {
        let entry = schema["types"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["name"] == name)
            .unwrap();
        assert_eq!(entry["layout"], "params_only");
        let fields = entry["editor_parameters"].as_array().unwrap();
        for key in ["section-name", "underlying-proxy", "ecn", "test-url"] {
            assert!(fields.contains(&json!(key)));
        }
        assert_eq!(fields.contains(&json!("interface")), name == "tailscale");
        for key in ["username", "password", "client-cert", "shadow-tls-password"] {
            assert!(!fields.contains(&json!(key)));
        }
        assert_eq!(entry["advanced_editor_parameters"], json!([]));
        assert_eq!(entry["repeatable_parameters"], json!([]));
    }
}

#[test]
fn proxy_editor_external_schema_exposes_repeatable_fields_without_credentials() {
    let schema = request(r#"{"command":"proxy_schema"}"#).unwrap();
    let entry = schema["types"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["name"] == "external")
        .unwrap();
    assert_eq!(entry["layout"], "params_only");
    assert_eq!(entry["repeatable_parameters"], json!(["args", "addresses"]));
    let fields = entry["editor_parameters"].as_array().unwrap();
    assert!(fields.contains(&json!("udp-relay")));
    assert!(!fields.contains(&json!("password")));
    assert!(!fields.contains(&json!("client-cert")));
    for other in schema["types"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|entry| entry["name"] != "external")
    {
        assert_eq!(other["repeatable_parameters"], json!([]));
    }
}

#[test]
fn proxy_editor_builtin_alias_schemas_scope_egress_and_testing() {
    let schema = request(r#"{"command":"proxy_schema"}"#).unwrap();
    for name in [
        "direct",
        "reject",
        "reject-drop",
        "reject-no-drop",
        "reject-tinygif",
    ] {
        let entry = schema["types"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["name"] == name)
            .unwrap();
        assert_eq!(entry["layout"], "type_only");
        let fields = entry["editor_parameters"].as_array().unwrap();
        for key in ["interface", "test-url", "block-quic"] {
            assert!(fields.contains(&json!(key)));
        }
        for key in [
            "username",
            "password",
            "client-cert",
            "shadow-tls-password",
            "underlying-proxy",
            "ecn",
            "no-error-alert",
            "hybrid",
        ] {
            assert!(!fields.contains(&json!(key)));
        }
        assert_eq!(entry["advanced_editor_parameters"], json!([]));
        assert_eq!(entry["default_values"], json!({"ip-version":"dual"}));
    }
}

#[test]
fn proxy_editor_trust_tunnel_schema_scopes_h3_extension_and_stream_default() {
    let schema = request(r#"{"command":"proxy_schema"}"#).unwrap();
    let entry = schema["types"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["name"] == "trust-tunnel")
        .unwrap();
    let fields = entry["editor_parameters"].as_array().unwrap();
    for key in [
        "username",
        "password",
        "headers",
        "max-streams",
        "client-random-auth-key",
        "client-random-prefix",
        "client-cert",
        "client-fingerprint",
    ] {
        assert!(fields.contains(&json!(key)));
    }
    assert!(!fields.contains(&json!("h3")));
    assert!(!fields.contains(&json!("udp-relay")));
    assert!(
        entry["advanced_editor_parameters"]
            .as_array()
            .unwrap()
            .contains(&json!("h3"))
    );
    assert_eq!(
        entry["default_values"],
        json!({"client-fingerprint":"auto", "ip-version":"dual", "max-streams":"3"})
    );
    assert_eq!(
        entry["parameter_choices"]["client-fingerprint"],
        json!(["auto", "apple-26", "chromium-155", "none"])
    );
}

#[test]
fn proxy_editor_h2_connect_schema_scopes_udp_extension_and_stream_default() {
    let schema = request(r#"{"command":"proxy_schema"}"#).unwrap();
    let entry = schema["types"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["name"] == "h2-connect")
        .unwrap();
    let fields = entry["editor_parameters"].as_array().unwrap();
    for key in [
        "username",
        "password",
        "headers",
        "max-streams",
        "client-cert",
        "client-fingerprint",
    ] {
        assert!(fields.contains(&json!(key)));
    }
    assert!(!fields.contains(&json!("udp-relay")));
    assert!(
        entry["advanced_editor_parameters"]
            .as_array()
            .unwrap()
            .contains(&json!("udp-relay"))
    );
    assert_eq!(
        entry["default_values"],
        json!({"client-fingerprint":"auto", "ip-version":"dual", "max-streams":"3"})
    );
    assert_eq!(
        entry["parameter_choices"]["client-fingerprint"],
        json!(["auto", "apple-26", "chromium-155", "none"])
    );
}

#[test]
fn proxy_editor_hysteria2_schema_scopes_main_and_advanced_bandwidth_fields() {
    let schema = request(r#"{"command":"proxy_schema"}"#).unwrap();
    let entry = schema["types"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["name"] == "hysteria2")
        .unwrap();
    let fields = entry["editor_parameters"].as_array().unwrap();
    assert!(fields.contains(&json!("password")));
    assert!(fields.contains(&json!("download-bandwidth")));
    assert!(fields.contains(&json!("salamander-password")));
    assert!(fields.contains(&json!("gecko-password")));
    assert!(!fields.contains(&json!("username")));
    assert!(!fields.contains(&json!("upload-bandwidth")));
    assert_eq!(
        entry["advanced_editor_parameters"],
        json!(["upload-bandwidth"])
    );
    assert_eq!(
        entry["default_values"],
        json!({"alpn":"h3", "ip-version":"dual", "port-hopping-interval":"30"})
    );
}

#[test]
fn source_requests_preserve_annotation_and_enforce_the_raw_line_precondition() {
    let source = "[Proxy]\nExample = http, proxy.example.test, 8080 # note\n";
    let rows =
        request(&json!({ "command": "proxy_entries", "source": source }).to_string()).unwrap();
    let entry = &rows["entries"][0];
    let mut definition = entry["definition"].clone();
    definition["port"] = json!(8888);
    let mut update = json!({
        "command": "update_proxy_entry", "source": source,
        "line": entry["line"], "expected_raw_line": entry["raw_line"], "definition": definition,
    });
    let changed = request(&update.to_string()).unwrap();
    assert_eq!(changed["source"], source.replace("8080", "8888"));
    update["expected_raw_line"] = json!("changed");
    assert!(request(&update.to_string()).is_err());
}

#[test]
fn source_mutation_requests_add_duplicate_and_delete() {
    let definition = request(r#"{"command":"parse_proxy","body":"direct"}"#).unwrap();
    let added = request(
        &json!({ "command": "add_proxy_entry", "source": "",
        "name": "Example", "definition": definition })
        .to_string(),
    )
    .unwrap();
    let rows =
        request(&json!({ "command": "proxy_entries", "source": added["source"] }).to_string())
            .unwrap();
    let row = &rows["entries"][0];
    let copied = request(
        &json!({ "command": "duplicate_proxy_entry", "source": added["source"],
        "line": row["line"], "expected_raw_line": row["raw_line"], "name": "Copy",
        "definition": row["definition"] })
        .to_string(),
    )
    .unwrap();
    let rows =
        request(&json!({ "command": "proxy_entries", "source": copied["source"] }).to_string())
            .unwrap();
    let copy = &rows["entries"][1];
    let deleted = request(
        &json!({ "command": "delete_proxy_entry", "source": copied["source"],
        "line": copy["line"], "expected_raw_line": copy["raw_line"] })
        .to_string(),
    )
    .unwrap();
    assert_eq!(deleted["source"], added["source"]);
}

#[test]
fn tailscale_identity_maintenance_requests_leave_empty_storage_untouched() {
    let directory = std::env::temp_dir().join(format!(
        "spike-ffi-identities-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&directory).unwrap();
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(directory.clone());
    let old = directory.join("Old.conf");
    let new = directory.join("New.conf");
    let state = directory.join("state");
    let cache = directory.join("cache");
    std::fs::write(
        &new,
        "[Tailscale mock-tailnet]\ninteractive-login=true\ncontrol-url=https://control.example.test\n",
    )
    .unwrap();
    let inspected = request(
        &json!({"command":"inspect_unused_tailscale_identities", "state_dir":state,
            "cache_dir":cache, "profiles":[new]})
        .to_string(),
    )
    .unwrap();
    assert_eq!(
        (
            inspected["identities"].as_u64(),
            inspected["records"].as_u64()
        ),
        (Some(0), Some(0))
    );
    let reclaimed = request(
        &json!({"command":"reclaim_unused_tailscale_identities", "state_dir":state,
            "cache_dir":cache, "profiles":[new], "plan":inspected["plan"]})
        .to_string(),
    )
    .unwrap();
    assert_eq!(reclaimed, inspected);
    for (command, keys) in [
        ("link_renamed_tailscale_identities", ["from", "to"]),
        ("unlink_renamed_tailscale_identities", ["dropped", "kept"]),
    ] {
        let mut input = json!({"command":command, "state_dir":state, "cache_dir":cache});
        input[keys[0]] = json!(old);
        input[keys[1]] = json!(new);
        assert_eq!(request(&input.to_string()).unwrap()["count"], 0);
        input["unexpected"] = true.into();
        assert!(request(&input.to_string()).is_err());
    }
    assert!(!state.exists() && !cache.exists());
}
