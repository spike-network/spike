mod cached_and_policy;
mod forms_and_sources;

use super::*;
use serde_json::json;
use spike_core::profile::{
    DEFAULT_POLICY_PATH_UPDATE_INTERVAL_SECONDS, GENERAL_KEYS, GROUP_TYPES, PROXY_TYPES,
    ParseOptions, local_profile_copy, parse_group_definition, parse_str, proxy_profile_entries,
    serialize_group_definition, validate_profile_source_edit,
};

#[test]
fn rule_resource_error_ids_request_returns_only_opaque_diagnostics() {
    use serde_json::json;
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let directory = std::env::temp_dir().join(format!(
        "spike-rule-errors-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&directory).unwrap();
    let fixture = Cleanup(directory);
    let root = fixture.0.join("Root.conf");
    std::fs::write(&root, "[Rule]\nRULE-SET,Missing,DIRECT\nFINAL,DIRECT\n").unwrap();
    let input = json!({"command": "rule_resource_error_ids", "path": root, "cache_dir": fixture.0.join("cache")});
    let response = super::request(&input.to_string()).unwrap();
    assert_eq!(response.as_object().unwrap().len(), 1);
    let ids = response["error_ids"].as_array().unwrap();
    assert!(!ids.is_empty());
    assert!(
        ids.iter()
            .all(|id| id.as_str().is_some_and(|id| id.len() == 64))
    );
}

#[test]
fn named_section_deletion_is_source_only_and_keeps_other_blocks() {
    use serde_json::json;
    for section in ["Ruleset", "WireGuard", "Tailscale"] {
        let source = format!(
            "#!name=Example\r\n[{section} Selected]\r\n#!include missing.conf #!MACOS-ONLY\r\n[{section} Other]\r\n# keep\r\n"
        );
        let input = json!({"command": "delete_named_section", "source": source, "section": section, "name": "Selected"});
        assert_eq!(
            super::request(&input.to_string()).unwrap()["source"],
            format!("#!name=Example\r\n[{section} Other]\r\n# keep\r\n")
        );
        let missing = json!({"command": "delete_named_section", "source": source, "section": section, "name": "Missing"});
        assert!(super::request(&missing.to_string()).is_err());
    }
}

#[test]
fn ordered_keystore_draft_requests_plan_read_and_compose_without_writes() {
    use super::request;
    use serde_json::json;
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let directory = std::env::temp_dir().join(format!(
        "spike-keystore-steps-ffi-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&directory).unwrap();
    let fixture = Cleanup(directory.canonicalize().unwrap());
    let path = fixture.0.join("Root.conf");
    let cache = fixture.0.join("cache");
    let source = "[Proxy]\r\nLocal = ssh,ssh.example.test,22,username=mock-user,private-key=Key\r\nOther = ssh,other.example.test,22,username=mock-user,private-key=Key\r\n[Keystore]\r\nKey = type=openssh-private-key,base64=bW9jaw==\r\n[Rule]\r\nFINAL,DIRECT\r\n";
    std::fs::write(&path, source).unwrap();
    let binding = request(
        &json!({"command":"preview_editor_keystore_draft","path":path,"cache_dir":cache})
            .to_string(),
    )
    .unwrap()["binding"]
        .clone();
    let entry = spike_core::profile::keystore_profile_entries(source)
        .unwrap()
        .remove(0);
    let mut rename = json!({"command":"plan_editor_keystore_draft_rename","path":path,"cache_dir":cache,"expected_binding":binding,
        "source_path":path,"line":entry.line,"expected_raw_line":entry.raw_line,"name":"NewKey"});
    let first = request(&rename.to_string()).unwrap();
    assert_eq!(first["namespace_binding"], binding);
    assert_eq!(first["declarations_changed"], 1);
    assert_eq!(first["references_changed"], 2);
    let mut draft = json!({"expected_binding":binding,"sources":[],"steps":[{
        "kind":"rename","path":path,"line":entry.line,"expected_raw_line":entry.raw_line,"name":"NewKey"}]});
    let read = |draft: &serde_json::Value| {
        request(
            &json!({"command":"read_editor_keystore_draft","path":path,"cache_dir":cache,
        "expected_binding":binding,"keystore":draft})
            .to_string(),
        )
    };
    let candidate = read(&draft).unwrap();
    assert_eq!(candidate["namespace_binding"], binding);
    assert!(candidate["source"].as_str().unwrap().contains("NewKey"));
    assert_eq!(candidate["documents"][0]["original"], source);
    let entry = spike_core::profile::keystore_profile_entries(
        candidate["documents"][0]["source"].as_str().unwrap(),
    )
    .unwrap()
    .remove(0);
    assert_eq!(entry.name, "NewKey");
    rename["keystore"] = draft.clone();
    rename["line"] = entry.line.into();
    rename["expected_raw_line"] = entry.raw_line.clone().into();
    rename["name"] = "FinalKey".into();
    let second = request(&rename.to_string()).unwrap();
    assert_eq!(second["references_changed"], 2);
    assert_eq!(
        second["documents"][0]["original"],
        candidate["documents"][0]["source"]
    );
    draft["steps"].as_array_mut().unwrap().push(json!({"kind":"rename","path":path,"line":entry.line,"expected_raw_line":entry.raw_line,"name":"FinalKey"}));
    let candidate = read(&draft).unwrap();
    let entry = spike_core::profile::keystore_profile_entries(
        candidate["documents"][0]["source"].as_str().unwrap(),
    )
    .unwrap()
    .remove(0);
    draft["steps"].as_array_mut().unwrap().push(json!({"kind":"mutation","path":path,"mutation":{
        "operation":"update","line":entry.line,"expected_raw_line":entry.raw_line,"definition":{"parameters":[["type","openssh-private-key"],["base64","bW9jay1uZXc="]]}}}));
    let resolve = |cursor: usize, values: serde_json::Value| {
        request(
            &json!({
        "command":"resolve_editor_keystore_draft_selections","path":path,"cache_dir":cache,
        "expected_binding":binding,"keystore":draft,"since_step":cursor,"values":values})
            .to_string(),
        )
    };
    assert_eq!(
        resolve(0, json!([" KEY ", "NewKey", "Unknown", "", null])).unwrap()["values"],
        json!(["FinalKey", "FinalKey", "Unknown", "", null])
    );
    assert_eq!(
        resolve(1, json!(["Key", "NEWKEY"])).unwrap()["values"],
        json!(["Key", "FinalKey"])
    );
    assert!(resolve(4, json!([])).is_err());
    let candidate = read(&draft).unwrap();
    assert!(
        candidate["documents"][0]["source"]
            .as_str()
            .unwrap()
            .contains("bW9jay1uZXc=")
    );
    let node = spike_core::profile::proxy_profile_entries(source)
        .unwrap()
        .remove(0);
    let combined = request(&json!({"command":"plan_editor_proxy_keystore_edit","path":path,"cache_dir":cache,"expected_binding":binding,
        "node":{"kind":"proxy","proxy_path":path,"mutation":{"kind":"update","line":node.line,"expected_raw_line":node.raw_line,"definition":node.definition}},
        "keystore":draft,"acknowledge_shared_references":true}).to_string()).unwrap();
    assert!(
        combined["documents"][0]["source"]
            .as_str()
            .unwrap()
            .contains("private-key=FinalKey")
    );
    let choices = request(&json!({"command":"preview_editor_keystore_draft","path":path,"cache_dir":cache,"expected_binding":binding,"keystore":draft}).to_string()).unwrap();
    assert_eq!(choices["private_key_names"], json!(["FinalKey"]));
    assert!(!choices.to_string().contains("bW9jay1uZXc="));
    rename["expected_raw_line"] = "stale".into();
    assert!(request(&rename.to_string()).is_err());
    draft["expected_binding"] = "stale".into();
    assert!(read(&draft).is_err());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
    assert!(!cache.exists());
}

#[cfg(unix)]
#[test]
fn combined_node_keystore_requests_bind_preview_confirmation_and_restore() {
    use super::request;
    use serde_json::json;
    use std::os::unix::fs::MetadataExt;
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let directory = std::env::temp_dir().join(format!(
        "spike-combined-save-ffi-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&directory).unwrap();
    let fixture = Cleanup(directory.canonicalize().unwrap());
    let path = fixture.0.join("Root.conf");
    let cache = fixture.0.join("cache");
    let source = "[Proxy]\nLocal = ssh,ssh.example.test,22,username=mock-user,private-key=Key\nOther = ssh,other.example.test,22,username=mock-user,private-key=Key\n[Keystore]\nKey = type=openssh-private-key,base64=bW9jaw==\n[Rule]\nFINAL,DIRECT\n";
    std::fs::write(&path, source).unwrap();
    let binding = request(&json!({"command":"validate_cached_document_edit","path":path,"cache_dir":cache,"edited_paths":[]}).to_string()).unwrap()["binding"].clone();
    let node = spike_core::profile::proxy_profile_entries(source)
        .unwrap()
        .remove(0);
    let key = spike_core::profile::keystore_profile_entries(source)
        .unwrap()
        .remove(0);
    let mut input = json!({"command":"plan_editor_proxy_keystore_edit","path":path,"cache_dir":cache,"expected_binding":binding,
        "node":{"kind":"proxy","proxy_path":path,"mutation":{"kind":"update","line":node.line,"expected_raw_line":node.raw_line,"definition":node.definition}},
        "keystore":{"expected_binding":binding,"sources":[{"path":path,"original":source,"mutations":[{"operation":"update","line":key.line,"expected_raw_line":key.raw_line,"definition":{"parameters":[["type","openssh-private-key"],["base64","bW9jay1uZXc="]]}}]}]}});
    let choices = request(
        &json!({"command":"preview_editor_keystore_draft","path":path,"cache_dir":cache,
        "expected_binding":binding})
        .to_string(),
    )
    .unwrap();
    assert_eq!(choices["private_key_names"], json!(["Key"]));
    assert_eq!(choices["client_certificate_names"], json!([]));
    assert_eq!(choices["binding"], binding);
    let mut candidate = input["keystore"].clone();
    candidate["sources"][0]["mutations"].as_array_mut().unwrap().push(json!({
        "operation":"add","name":"DraftCA","definition":{"parameters":[["type","p12"],["base64","bW9jaw=="]]}}));
    let choices = request(
        &json!({"command":"preview_editor_keystore_draft","path":path,"cache_dir":cache,
        "expected_binding":binding,"keystore":candidate})
        .to_string(),
    )
    .unwrap();
    assert_eq!(choices["client_certificate_names"], json!(["DraftCA"]));
    assert!(!choices.to_string().contains("bW9jaw=="));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
    let preview = request(&input.to_string()).unwrap();
    assert_eq!(preview["shared_references"][0]["owner_name"], "Other");
    assert_eq!(preview["shared_references"].as_array().unwrap().len(), 1);
    let metadata = serde_json::to_string(&preview["shared_references"]).unwrap();
    assert!(!metadata.contains("bW9jay1uZXc="));
    assert!(
        request(&json!({"command":"verify_editor_proxy_keystore_edit","plan":preview}).to_string())
            .is_err()
    );
    input["acknowledge_shared_references"] = json!(true);
    let plan = request(&input.to_string()).unwrap();
    request(&json!({"command":"verify_editor_proxy_keystore_edit","plan":plan}).to_string())
        .unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
    let document = &plan["documents"][0];
    let stage = fixture.0.join("publication.tmp");
    std::fs::write(&stage, document["source"].as_str().unwrap()).unwrap();
    std::fs::rename(&stage, &path).unwrap();
    let metadata = std::fs::metadata(&path).unwrap();
    let published = json!([{"path":path,"identity":[metadata.dev(),metadata.ino()]}]);
    let verify =
        json!({"command":"verify_editor_proxy_keystore_edit","plan":plan,"published":published});
    request(&verify.to_string()).unwrap();
    let mut invalid = verify.clone();
    invalid["restored"] = published.clone();
    assert!(request(&invalid.to_string()).is_err());
    invalid.as_object_mut().unwrap().remove("restored");
    invalid["published"] = json!([]);
    assert!(request(&invalid.to_string()).is_err());
    std::fs::write(&stage, source).unwrap();
    std::fs::rename(&stage, &path).unwrap();
    let metadata = std::fs::metadata(&path).unwrap();
    let restored = json!([{"path":path,"identity":[metadata.dev(),metadata.ino()]}]);
    let checked = request(
        &json!({"command":"verify_editor_proxy_keystore_edit","plan":plan,"restored":restored})
            .to_string(),
    )
    .unwrap();
    input["expected_binding"] = checked["binding"].clone();
    input["keystore"]["expected_binding"] = checked["binding"].clone();
    let retry = request(&input.to_string()).unwrap();
    request(&json!({"command":"verify_editor_proxy_keystore_edit","plan":retry}).to_string())
        .unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
    input["keystore"]["expected_binding"] = json!("stale");
    assert!(request(&input.to_string()).is_err());
}

#[cfg(unix)]
#[test]
fn cached_unlink_requests_bind_publication_and_reject_stale_dependencies() {
    use serde_json::json;
    use std::os::unix::fs::MetadataExt;

    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let directory = std::env::temp_dir().join(format!(
        "spike-unlink-ffi-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&directory).unwrap();
    let fixture = Cleanup(directory.canonicalize().unwrap());
    let path = fixture.0.join("Linked.conf");
    let upstream = fixture.0.join("Original.conf");
    let cache = fixture.0.join("cache");
    std::fs::create_dir(&cache).unwrap();
    let source = "[Proxy]\n#!include Original.conf\n[Rule]\nFINAL,One\n";
    let original = format!(
        "[Proxy]\n# keep annotation {}\nOne = direct #!MACOS-ONLY\n",
        "x".repeat(1024 * 1024)
    );
    std::fs::write(&path, source).unwrap();
    std::fs::write(&upstream, &original).unwrap();
    let input = json!({"command":"plan_cached_profile_unlink", "path":path,
        "cache_dir":cache, "section":{"name":"Proxy","arg":null}});
    let plan = super::request(&input.to_string()).unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
    let candidate = plan["document"]["source"].as_str().unwrap();
    assert!(candidate.contains("# keep annotation"));
    assert!(candidate.contains("#!MACOS-ONLY"));
    assert!(!candidate.contains("#!include"));
    let verify = json!({"command":"verify_cached_profile_unlink", "plan":plan});
    assert!(verify.to_string().len() > 1024 * 1024);
    let checked = super::request(&verify.to_string()).unwrap();
    assert_eq!(checked["valid"], true);
    assert_eq!(checked["binding"], plan["namespace_binding"]);
    let mut stale = input.clone();
    stale["expected_binding"] = json!("stale-binding");
    assert!(super::request(&stale.to_string()).is_err());
    let mut unknown = verify.clone();
    unknown["plan"]["extra"] = json!(true);
    assert!(super::request(&unknown.to_string()).is_err());
    let mut altered = verify.clone();
    altered["plan"]["document"]["source"] = json!("[Proxy]\nOne = reject\n");
    assert!(super::request(&altered.to_string()).is_err());
    let temporary = fixture.0.join("Publication.conf");
    std::fs::write(&temporary, candidate).unwrap();
    std::fs::rename(&temporary, &path).unwrap();
    let metadata = std::fs::metadata(&path).unwrap();
    let identity = [metadata.dev(), metadata.ino()];
    let published = json!({"command":"verify_cached_profile_unlink", "plan":plan,
        "published_identity":identity});
    assert_eq!(
        super::request(&published.to_string()).unwrap()["valid"],
        true
    );
    assert!(super::request(&verify.to_string()).is_err());
    let publication = json!({"command":"verify_cached_profile_unlink_publication",
        "plan":plan, "published_identity":identity});
    assert_eq!(
        super::request(&publication.to_string()).unwrap()["valid"],
        true
    );
    let missing_identity =
        json!({"command":"verify_cached_profile_unlink_publication", "plan":plan});
    assert!(super::request(&missing_identity.to_string()).is_err());
    let wrong_identity = json!({"command":"verify_cached_profile_unlink_publication",
        "plan":plan, "published_identity":[0,0]});
    assert!(super::request(&wrong_identity.to_string()).is_err());
    assert_eq!(std::fs::read_to_string(&upstream).unwrap(), original);
    std::fs::write(&upstream, "[Proxy]\nOne = reject\n").unwrap();
    assert!(super::request(&published.to_string()).is_err());
    assert!(super::request(&publication.to_string()).is_err());
}

#[test]
fn copy_preparation_selects_inline_or_graph_from_source_structure() {
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let directory = std::env::temp_dir().join(format!(
        "spike-copy-selection-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&directory).unwrap();
    let fixture = Cleanup(directory.canonicalize().unwrap());
    let path = fixture.0.join("Example.conf");
    let child = fixture.0.join("Child.dconf");
    let cache = fixture.0.join("cache");
    for (section, protocol) in [("Tailscale", "tailscale"), ("WireGuard", "wireguard")] {
        for conditional in [false, true] {
            let directive = if conditional {
                " //!REQUIREMENT CORE_VERSION<0"
            } else {
                ""
            };
            let source = format!(
                "[{section} shared]\n#!include Child.dconf{directive}\n[Proxy]\nOriginal = {protocol}, section-name=shared\n"
            );
            std::fs::write(&path, &source).unwrap();
            std::fs::write(&child, format!("[{section} shared]\nmtu = 1280\n")).unwrap();
            let definition = spike_core::profile::proxy_profile_entries(&source)
                .unwrap()
                .remove(0)
                .definition
                .unwrap();
            let prepared = super::request(
                &json!({"command":"prepare_named_tunnel_proxy_copy",
                "path":path,"proxy_path":path,"cache_dir":cache,"definition":definition})
                .to_string(),
            )
            .unwrap();
            assert_eq!(
                prepared["kind"],
                if conditional { "graph" } else { "inline" }
            );
            if conditional {
                assert!(
                    prepared["graph"]["document"]["source"]
                        .as_str()
                        .unwrap()
                        .contains("//!REQUIREMENT CORE_VERSION<0")
                );
                super::request(&json!({"command":"release_cached_named_tunnel_copy","id":prepared["graph"]["id"]}).to_string()).unwrap();
            } else {
                assert_eq!(prepared["draft"]["original_name"], "shared");
            }
            assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
            assert!(!cache.exists());
        }
    }
    let module = fixture.0.join("Example.sgmodule");
    std::fs::write(&module, "[WireGuard shared]\n#!include Child.dconf\n").unwrap();
    std::fs::write(&child, "[WireGuard shared]\nmtu = %APPEND% 1400\n").unwrap();
    let source = "[WireGuard shared]\nmtu = 1280\n[Module]\nOverlay = Example.sgmodule\n[Proxy]\nOriginal = wireguard, section-name=shared\n";
    std::fs::write(&path, source).unwrap();
    let definition = spike_core::profile::proxy_profile_entries(source)
        .unwrap()
        .remove(0)
        .definition
        .unwrap();
    let input = json!({"command":"prepare_named_tunnel_proxy_copy",
        "path":path,"proxy_path":path,"cache_dir":cache,"definition":definition});
    let inline_base = super::request(&input.to_string()).unwrap();
    assert_eq!(inline_base["kind"], "graph");
    assert_eq!(
        inline_base["graph"]["creations"].as_array().unwrap().len(),
        2
    );
    super::request(
        &json!({"command":"release_cached_named_tunnel_copy","id":inline_base["graph"]["id"]})
            .to_string(),
    )
    .unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
    let base = fixture.0.join("Base.dconf");
    std::fs::write(&base, "[WireGuard shared]\nmtu = 1280\n").unwrap();
    let source = "[WireGuard shared]\n#!include Base.dconf\n[Module]\nOverlay = Example.sgmodule\n[Proxy]\nOriginal = wireguard, section-name=shared\n";
    std::fs::write(&path, source).unwrap();
    let prepared = super::request(&input.to_string()).unwrap();
    assert_eq!(prepared["kind"], "graph");
    assert!(
        prepared["graph"]["creations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|document| document["path"].as_str().unwrap().ends_with(".sgmodule"))
    );
    super::request(
        &json!({"command":"release_cached_named_tunnel_copy","id":prepared["graph"]["id"]})
            .to_string(),
    )
    .unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
}

#[test]
fn independent_copy_requests_bind_the_original_node_and_reject_client_seed_text() {
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let directory = std::env::temp_dir().join(format!(
        "spike-copy-ffi-{}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
        NEXT_TEST_ROOT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir(&directory).unwrap();
    let fixture = Cleanup(directory.canonicalize().unwrap());
    let path = fixture.0.join("Example.conf");
    let cache = fixture.0.join("cache");
    let source = "[WireGuard shared]\r\nmtu = 1280 # keep\r\n[Proxy]\r\nOriginal = wireguard, section-name=shared";
    std::fs::write(&path, source).unwrap();
    let entry = spike_core::profile::proxy_profile_entries(source)
        .unwrap()
        .remove(0);
    let prepared = super::request(
        &serde_json::json!({"command":"prepare_copied_named_tunnel_proxy",
        "path":path,"proxy_path":path,"cache_dir":cache,"definition":entry.definition})
        .to_string(),
    )
    .unwrap();
    let definition = prepared["draft"]["definition"].clone();
    let mut input = serde_json::json!({"command":"plan_bound_copied_named_tunnel_proxy_edit",
        "original_name":prepared["original_name"], "request": {
            "profile_path":path,"proxy_path":path,"expected_binding":prepared["draft"]["sources"]["binding"],
            "mutation":{"kind":"duplicate","line":entry.line,"expected_raw_line":entry.raw_line,
                "name":"Independent","definition":definition}, "tunnel_sources":[] }});
    let plan = super::request(&input.to_string()).unwrap();
    assert_eq!(plan["documents"][0]["original"], source);
    assert!(
        plan["documents"][0]["source"]
            .as_str()
            .unwrap()
            .contains("[WireGuard WireGuard]")
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
    assert!(!cache.exists());
    let cached = super::request(
        &serde_json::json!({
            "command":"cached_named_tunnel_proxy_sources", "path":path, "proxy_path":path,
            "cache_dir":cache, "definition":definition,
        })
        .to_string(),
    )
    .unwrap();
    let mut cached_request = input["request"].clone();
    cached_request["expected_binding"] = cached["sources"]["binding"].clone();
    let cached_plan = super::request(&serde_json::json!({
        "command":"plan_cached_copied_named_tunnel_proxy_edit", "cache_dir":cache,
        "expected_namespace_binding":cached["namespace_binding"], "original_name":prepared["original_name"],
        "request":cached_request,
    }).to_string()).unwrap();
    assert_eq!(cached_plan["plan"]["documents"], plan["documents"]);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
    assert!(!cache.exists());
    input["request"]["source"] = serde_json::json!("[General]\nallow-lan=true\n");
    assert!(super::request(&input.to_string()).is_err());
    input["request"].as_object_mut().unwrap().remove("source");
    input["request"]["mutation"]["expected_raw_line"] = serde_json::json!("Original = DIRECT");
    assert!(super::request(&input.to_string()).is_err());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
}

#[test]
fn new_named_tunnel_drafts_allocate_without_writes_and_bind_all_sources() {
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let directory = std::env::temp_dir().join(format!(
        "spike-new-tunnel-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(directory.join("modules")).unwrap();
    let _cleanup = Cleanup(directory.clone());
    let path = directory.join("Example.conf");
    let cache = directory.join("cache");
    let modules = directory.join("modules");
    let source = "[Proxy]\n[Tailscale tailscale]\nauth-key = mock-secret\n[Tailscale Tailscale 2]\nauth-key = mock-secret\n[Module]\nFeature = https://modules.example.test/feature.sgmodule\n[Rule]\nFINAL,DIRECT\n";
    std::fs::write(&path, source).unwrap();
    std::fs::write(
        modules.join("Feature.sgmodule"),
        "[WireGuard wireguard]\nprivate-key = mock-secret\n",
    )
    .unwrap();
    let input = |protocol: &str, parameters: serde_json::Value| {
        serde_json::json!({
        "command":"prepare_new_named_tunnel_proxy", "path":path, "proxy_path":path,
        "cache_dir":cache, "installed_dir":modules,
        "definition":{"protocol":protocol,"server":null,"port":null,"positional":[],"parameters":parameters}
    }).to_string()
    };
    let prepared = super::request(&input(
        "Tailscale",
        serde_json::json!([["test-url", "https://example.test/"]]),
    ))
    .unwrap();
    assert_eq!(
        prepared["definition"]["parameters"],
        serde_json::json!([
            ["test-url", "https://example.test/"],
            ["section-name", "Tailscale 3"]
        ])
    );
    assert_eq!(prepared["cached_sources"]["sources"]["name"], "Tailscale 3");
    assert!(
        !prepared["cached_sources"]["namespace_binding"]
            .as_str()
            .unwrap()
            .is_empty()
    );
    let wireguard = super::request(&input("WireGuard", serde_json::json!([]))).unwrap();
    assert_eq!(
        wireguard["definition"]["parameters"],
        serde_json::json!([["section-name", "WireGuard 2"]])
    );
    assert!(
        super::request(&input(
            "Tailscale",
            serde_json::json!([["SECTION-NAME", ""]])
        ))
        .is_err()
    );
    assert!(super::request(&input("http", serde_json::json!([]))).is_err());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
    assert!(!cache.exists());
    std::fs::write(
        &path,
        source.replacen(
            "[Proxy]\n",
            "[Proxy]\nExisting = Tailscale,section-name=Tailscale 3\n",
            1,
        ),
    )
    .unwrap();
    let missing_reference = super::request(&input("Tailscale", serde_json::json!([]))).unwrap();
    assert_eq!(
        missing_reference["definition"]["parameters"],
        serde_json::json!([["section-name", "Tailscale 4"]])
    );
    assert_eq!(
        missing_reference["cached_sources"]["sources"]["shared_nodes"],
        serde_json::json!([])
    );
    std::fs::write(
        &path,
        "[Proxy]\n#!include https://nodes.example.test/list\n",
    )
    .unwrap();
    assert!(super::request(&input("Tailscale", serde_json::json!([]))).is_err());
    assert!(!cache.exists());
    std::fs::write(&path, "[Proxy]\n[Rule]\nFINAL,DIRECT\n").unwrap();
    let local = super::request(&input("Tailscale", serde_json::json!([]))).unwrap();
    assert_eq!(local["sources"]["name"], "Tailscale");
    assert!(local["cached_sources"].is_null());
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn named_tunnel_proxy_source_requests_bind_disk_and_reject_old_snapshots() {
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).unwrap();
        }
    }
    let directory = std::env::temp_dir().join(format!(
        "spike-tunnel-ffi-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&directory).unwrap();
    let cleanup = Cleanup(directory.canonicalize().unwrap());
    let path = cleanup.0.join("Example.conf");
    let source = "[Tailscale test]\nauth-key = mock-secret\nmtu = 1280\n[Proxy]\nExample = Tailscale, section-name=test\n";
    std::fs::write(&path, source).unwrap();
    let entry = spike_core::profile::proxy_profile_entries(source)
        .unwrap()
        .remove(0);
    let snapshot = super::request(
        &serde_json::json!({"command":"named_tunnel_proxy_sources",
        "profile_path":path,"proxy_path":path,"definition":entry.definition})
        .to_string(),
    )
    .unwrap();
    assert_eq!(snapshot["references_complete"], true);
    assert_eq!(snapshot["proxy_read_only"], false);
    assert_eq!(snapshot["shared_nodes"].as_array().unwrap().len(), 1);
    let input = serde_json::json!({"command":"plan_bound_named_tunnel_proxy_edit",
        "profile_path":path,"proxy_path":path,"expected_binding":snapshot["binding"],
        "mutation":{"kind":"update","line":entry.line,"expected_raw_line":entry.raw_line,"definition":entry.definition},
        "tunnel_sources":[{"path":path,"section":"Tailscale","name":"test","changes":[{"key":"mtu","expected_value":"1280","value":"1300"}],"declarations":[]}]});
    let plan = super::request(&input.to_string()).unwrap();
    assert!(
        plan["documents"][0]["source"]
            .as_str()
            .unwrap()
            .contains("mtu = 1300\n")
    );
    assert!(!plan["fingerprints"].as_array().unwrap().is_empty());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
    let verify =
        serde_json::json!({"command":"verify_named_tunnel_proxy_edit_sources", "plan":plan});
    assert_eq!(super::request(&verify.to_string()).unwrap()["valid"], true);
    let cache = cleanup.0.join("cache");
    std::fs::create_dir(&cache).unwrap();
    let context = super::request(
        &serde_json::json!({"command":"cached_named_tunnel_proxy_context",
        "path":path,"cache_dir":cache,"definition":entry.definition})
        .to_string(),
    )
    .unwrap();
    assert_eq!(context["references_complete"], true);
    assert_eq!(context["shared_nodes"][0]["name"], "Example");
    assert_eq!(context["tunnel_view"]["kind"], "cached");
    let cached_request = serde_json::json!({"command":"cached_named_tunnel_proxy_context",
        "path":path,"cache_dir":cache,"definition":entry.definition,
        "expected_binding":context["namespace_binding"]});
    super::request(&cached_request.to_string()).unwrap();
    let cached_sources = super::request(
        &serde_json::json!({
            "command":"cached_named_tunnel_proxy_sources", "path":path, "proxy_path":path,
            "cache_dir":cache, "definition":entry.definition,
            "expected_binding":context["namespace_binding"]
        })
        .to_string(),
    )
    .unwrap();
    let mut cached_draft = input.clone();
    assert_eq!(
        cached_sources["read_only_tunnel_sources"],
        serde_json::json!([])
    );
    assert!(
        cached_sources["tunnel_view"]["source"]
            .as_str()
            .unwrap()
            .contains("auth-key = mock-secret")
    );
    cached_draft.as_object_mut().unwrap().remove("command");
    cached_draft["expected_binding"] = cached_sources["sources"]["binding"].clone();
    let cached_plan_request = serde_json::json!({"command":"plan_cached_named_tunnel_proxy_edit",
        "cache_dir":cache, "expected_namespace_binding":cached_sources["namespace_binding"],
        "request":cached_draft});
    let cached_plan = super::request(&cached_plan_request.to_string()).unwrap();
    assert_eq!(cached_plan["plan"]["documents"], plan["documents"]);
    let cached_verify = serde_json::json!({"command":"verify_cached_named_tunnel_proxy_edit",
        "envelope":cached_plan});
    let checked = super::request(&cached_verify.to_string()).unwrap();
    assert_eq!(checked["binding"], context["namespace_binding"]);
    assert!(
        cached_plan["validation"]["publication_guard_binding"]
            .as_str()
            .is_some()
    );
    let publication = serde_json::json!({"command":"verify_cached_named_tunnel_proxy_edit_publication",
        "envelope":cached_plan});
    assert!(super::request(&publication.to_string()).is_err());
    let publication = serde_json::json!({"command":"verify_cached_named_tunnel_proxy_edit_publication",
        "envelope":cached_plan,"published":[]});
    assert!(super::request(&publication.to_string()).is_err());
    let replacement = cleanup.0.join("rollback.conf");
    std::fs::write(&replacement, source).unwrap();
    std::fs::rename(&replacement, &path).unwrap();
    let fresh = super::request(
        &serde_json::json!({"command":"named_tunnel_proxy_sources",
        "profile_path":path,"proxy_path":path,"definition":entry.definition})
        .to_string(),
    )
    .unwrap();
    let rebound = super::request(
        &serde_json::json!({"command":"rebind_named_tunnel_proxy_sources_after_rollback",
        "profile_path":path,"proxy_path":path,"definition":entry.definition,"plan":plan,
        "restored":[{"path":path,"identity":fresh["fingerprints"][0]["identity"]}],
        "expected_binding":snapshot["binding"]})
        .to_string(),
    )
    .unwrap();
    assert_eq!(rebound["binding"], fresh["binding"]);
    let cached_recovery = serde_json::json!({"command":"rebind_cached_named_tunnel_proxy_sources_after_rollback",
        "envelope":cached_plan,"proxy_path":path,"definition":entry.definition,
        "restored":[{"path":path,"identity":fresh["fingerprints"][0]["identity"]}],
        "expected_binding":cached_sources["sources"]["binding"]});
    let cached_rebound = super::request(&cached_recovery.to_string()).unwrap();
    let mut runtime_recovery = cached_recovery.clone();
    runtime_recovery["runtime_reloaded"] = serde_json::json!(true);
    assert_eq!(
        super::request(&runtime_recovery.to_string()).unwrap(),
        cached_rebound
    );
    assert_ne!(
        cached_rebound["namespace_binding"],
        cached_sources["namespace_binding"]
    );
    let mut invalid_recovery = cached_recovery.clone();
    invalid_recovery["restored"] = serde_json::json!([]);
    assert!(super::request(&invalid_recovery.to_string()).is_err());
    assert!(super::request(&cached_request.to_string()).is_err());
    assert!(super::request(&cached_plan_request.to_string()).is_err());
    assert!(super::request(&cached_verify.to_string()).is_err());
    assert!(super::request(&input.to_string()).is_err());
    std::fs::write(&path, format!("{source}# changed\n")).unwrap();
    assert!(super::request(&cached_recovery.to_string()).is_err());
    assert!(super::request(&verify.to_string()).is_err());
    assert!(super::request(&input.to_string()).is_err());
}
#[test]
fn named_tunnel_proxy_plan_composes_drafts_without_file_access() {
    let original = "[Tailscale test]\nauth-key = mock-secret\n[Proxy]\nExample = Tailscale, section-name=test\n";
    let entry = spike_core::profile::proxy_profile_entries(original)
        .unwrap()
        .remove(0);
    let input = serde_json::json!({
        "command": "plan_named_tunnel_proxy_edit",
        "documents": [{"path":"/mock/Example.conf","original":original,"source":original}],
        "proxy_path":"/mock/Example.conf",
        "mutation":{"kind":"update","line":entry.line,"expected_raw_line":entry.raw_line,"definition":entry.definition},
        "tunnel_sources":[{"path":"/mock/Example.conf","section":"Tailscale","name":"test","changes":[{"key":"mtu","expected_value":"","value":"1300"}],"declarations":[]}]
    });
    let plan = super::request(&input.to_string()).unwrap();
    assert_eq!(plan["section"], "Tailscale");
    assert_eq!(plan["name"], "test");
    assert_eq!(plan["documents"][0]["original"], original);
    assert!(
        plan["documents"][0]["source"]
            .as_str()
            .unwrap()
            .contains("mtu = 1300\n")
    );
    let mut invalid = input;
    invalid["mutation"]["expected_raw_line"] = serde_json::json!("stale");
    assert!(super::request(&invalid.to_string()).is_err());
}
#[test]
fn proxy_header_editor_roundtrip_preserves_templates_and_rejects_injection() {
    let headers = super::request(r#"{"command":"parse_proxy_headers","value":"X-Token:mock:first;X-Token:mock:second;X-Padding:<random-string(4-8)>"}"#).unwrap();
    let serialized = super::request(
        &serde_json::json!({"command":"serialize_proxy_headers","headers":headers["headers"]})
            .to_string(),
    )
    .unwrap();
    assert!(
        serialized["value"]
            .as_str()
            .unwrap()
            .contains("<random-string(4-8)>")
    );
    assert_eq!(
        super::request(
            &serde_json::json!({"command":"parse_proxy_headers","value":serialized["value"]})
                .to_string()
        )
        .unwrap(),
        headers
    );
    assert!(super::request(&serde_json::json!({"command":"serialize_proxy_headers","headers":[["X-Test","mock\r\nInjected: bad"]]}).to_string()).is_err());
    assert!(
        super::request(r#"{"command":"serialize_proxy_headers","headers":[["X-Test"]]}"#).is_err()
    );
}

#[test]
fn profile_rename_requests_plan_without_writes_and_reject_forged_sources() {
    let directory = std::env::temp_dir().join(format!(
        "spike-rename-ffi-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&directory).unwrap();
    let path = directory.join("Old.conf");
    std::fs::write(&path, "[Host]\nexample.test = 203.0.113.1\n").unwrap();
    let root = directory.join("Root.conf");
    std::fs::write(&root, "[Host]\n#!include Old.conf # keep\n").unwrap();
    let mut plan = request(&json!({"command":"plan_profile_rename","directory":directory,"path":path,"name":"New","protected_paths":[path]}).to_string()).unwrap();
    assert!(plan["documents"].as_array().unwrap().iter().any(|doc| {
        doc["source"]
            .as_str()
            .unwrap()
            .contains("#!include New.conf # keep")
    }));
    assert!(path.exists());
    assert!(!directory.join("New.conf").exists());
    let result = request(
        &json!({"command":"validate_profile_rename_plan","plan":plan,"protected_paths":[path]})
            .to_string(),
    )
    .unwrap();
    assert_eq!(result["valid"], true);
    plan["documents"][0]["source"] = json!("[Rule]\nFINAL,REJECT\n");
    assert!(
        request(
            &json!({"command":"validate_profile_rename_plan","plan":plan,"protected_paths":[path]})
                .to_string()
        )
        .is_err()
    );
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn named_ruleset_requests_preserve_scope_and_reject_policy_injection() {
    let source = "[Ruleset First]\r\nDOMAIN,one.example.test #!MACOS-ONLY\r\n[Ruleset Second]\r\nDOMAIN,other.example.test\r\n";
    let entries =
        request(&json!({"command":"ruleset_entries","source":source,"name":"First"}).to_string())
            .unwrap();
    let entry = &entries["entries"][0];
    assert_eq!(entry["requirement"], "#!MACOS-ONLY");
    let definition =
        json!({"rule_type":"DOMAIN","value":"new.example.test","modifiers":["extended-matching"]});
    let edited = request(&json!({"command":"edit_ruleset_entry","source":source,"name":"First","mutation":{
        "operation":"update","line":entry["line"],"expected_raw_line":entry["raw_line"],"definition":definition
    }}).to_string()).unwrap();
    let updated = edited["source"].as_str().unwrap();
    assert_eq!(
        updated,
        source.replace(
            "DOMAIN,one.example.test",
            "DOMAIN,new.example.test,extended-matching"
        )
    );
    request(&json!({"command":"validate_section_edit","original":source,"source":updated,"section":"Ruleset","arg":"First"}).to_string()).unwrap();
    let noted = request(&json!({"command":"edit_ruleset_entry","source":source,"name":"First","mutation":{
        "operation":"update","line":entry["line"],"expected_raw_line":entry["raw_line"],"definition":entry["definition"],"comment":"note"
    }}).to_string()).unwrap();
    assert_eq!(
        noted["source"],
        source.replace("#!MACOS-ONLY\r\n", "#!MACOS-ONLY // note\r\n")
    );
    let noted = request(
        &json!({"command":"ruleset_entries","source":noted["source"],"name":"First"}).to_string(),
    )
    .unwrap();
    assert_eq!(noted["entries"][0]["comment"], "note");
    assert_eq!(noted["entries"][0]["requirement"], "#!MACOS-ONLY");
    assert!(request(&json!({"command":"validate_section_edit","original":source,"source":updated.replace("other.example.test", "changed.example.test"),"section":"Ruleset","arg":"First"}).to_string()).is_err());
    assert!(
        request(&json!({"command":"ruleset_entries","source":source,"name":"first"}).to_string())
            .is_err()
    );
    assert!(request(&json!({"command":"serialize_ruleset","definition":{"rule_type":"DOMAIN","value":"example.test","modifiers":[],"policy":"DIRECT"}}).to_string()).is_err());
    let schema = request(r#"{"command":"ruleset_schema"}"#).unwrap();
    assert!(
        !schema["types"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["name"] == "FINAL")
    );
    assert!(
        !schema["flags"]
            .as_array()
            .unwrap()
            .iter()
            .any(|flag| flag == "pre-matching")
    );
}

#[test]
fn named_ruleset_file_validation_expands_sources_and_rejects_cycles_without_fetching() {
    let directory = std::env::temp_dir().join(format!(
        "spike-ruleset-editor-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&directory).unwrap();
    let root = directory.join("Example.conf");
    let child = directory.join("Members.list");
    std::fs::write(&root, "[Ruleset First]\n#!include Members.list\n[Ruleset Nested]\nDOMAIN,nested.example.test\n[Rule]\nFINAL,DIRECT\n").unwrap();
    std::fs::write(&child, "[Ruleset First]\nDOMAIN,example.test\nRULE-SET,Nested\nRULE-SET,https://sets.example.test/members.list\n").unwrap();
    let validate =
        json!({"command":"validate_ruleset_file","path":root,"name":"First"}).to_string();
    request(&validate).unwrap();
    std::fs::write(&root, "[Ruleset First]\n#!include Members.list\n[Ruleset Nested]\nFINAL,DIRECT\n[Rule]\nFINAL,DIRECT\n").unwrap();
    assert!(request(&validate).is_err());
    std::fs::write(&root, "[Ruleset First]\n#!include Members.list\n[Module]\nFeature = feature.sgmodule\n[Rule]\nFINAL,DIRECT\n").unwrap();
    std::fs::write(
        directory.join("feature.sgmodule"),
        "#!name=Feature\n[Ruleset Nested]\nDOMAIN,module.example.test\n",
    )
    .unwrap();
    request(&validate).unwrap();
    let catalog =
        spike_core::profile::profile_section_source_catalog(&root, "Ruleset", Some("First"))
            .unwrap();
    assert!(
        catalog
            .sources
            .iter()
            .any(|source| source.path == child.canonicalize().unwrap())
    );
    let installed = directory.join("installed");
    std::fs::create_dir_all(&installed).unwrap();
    std::fs::write(
        installed.join("Feature.sgmodule"),
        "#!name=Feature\n[Ruleset Nested]\nDOMAIN,module.example.test\n",
    )
    .unwrap();
    std::fs::write(&root, "[Ruleset First]\n#!include Members.list\n[Module]\nFeature = https://modules.example.test/feature.sgmodule\n[Rule]\nFINAL,DIRECT\n").unwrap();
    assert!(request(&validate).is_err());
    request(&json!({"command":"validate_ruleset_file","path":root,"name":"First","installed_dir":installed}).to_string()).unwrap();
    std::fs::write(&root, "[Ruleset First]\n#!include Members.list\n[Module]\nFeature = feature.sgmodule\n[Rule]\nFINAL,DIRECT\n").unwrap();
    for invalid in [
        "RULE-SET,First\n",
        "FINAL,DIRECT\n",
        "DOMAIN,example.test,DIRECT\n",
        "DEST-PORT,invalid\n",
        "RULE-SET,Missing\n",
    ] {
        std::fs::write(&child, format!("[Ruleset First]\n{invalid}")).unwrap();
        assert!(request(&validate).is_err(), "{invalid}");
    }
    std::fs::write(&child, "[Ruleset First]\nPROTOCOL,TCP\n").unwrap();
    std::fs::write(&root, "[Ruleset First]\n#!include Members.list\n[Rule]\nRULE-SET,First,REJECT,pre-matching\nFINAL,DIRECT\n").unwrap();
    assert!(request(&validate).is_err());
    std::fs::remove_file(&child).unwrap();
    assert!(request(&validate).is_err());
    std::fs::remove_dir_all(&directory).unwrap();
}

#[test]
fn profile_rename_confirmation_accepts_bounded_source_snapshots_above_one_megabyte() {
    let directory = std::env::temp_dir().join(format!(
        "spike-rename-large-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&directory).unwrap();
    let path = directory.join("Old.conf");
    let source = format!("{}[Rule]\nFINAL,DIRECT\n", "# keep\n".repeat(80_000));
    std::fs::write(&path, source).unwrap();
    let plan = request(&json!({"command":"plan_profile_rename","directory":directory,"path":path,"name":"New","protected_paths":[]}).to_string()).unwrap();
    let confirmation =
        json!({"command":"validate_profile_rename_plan","plan":plan,"protected_paths":[]})
            .to_string();
    assert!(confirmation.len() > 1024 * 1024);
    assert_eq!(request(&confirmation).unwrap()["valid"], true);
    assert!(path.exists());
    assert!(!directory.join("New.conf").exists());
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn profile_trash_requests_are_read_only_and_never_return_source_contents() {
    let directory = std::env::temp_dir().join(format!(
        "spike-trash-ffi-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&directory).unwrap();
    let path = directory.join("Example.conf");
    std::fs::write(&path, "[MITM]\nca-passphrase = mock-secret\n").unwrap();
    let plan = request(&json!({"command":"plan_profile_trash","directory":directory,"path":path,"protected_paths":[]}).to_string()).unwrap();
    assert!(!plan.to_string().contains("mock-secret"));
    let result = request(
        &json!({"command":"validate_profile_trash_plan","plan":plan,"protected_paths":[]})
            .to_string(),
    )
    .unwrap();
    assert_eq!(result["valid"], true);
    assert!(path.exists());
    assert!(
        request(
            &json!({"command":"validate_profile_trash_plan","plan":plan,"protected_paths":[path]})
                .to_string()
        )
        .is_err()
    );
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn tailscale_form_requests_bind_named_sources_and_reject_cross_section_edits() {
    let repeated = spike_core::profile::parse_str(
        "[Tailscale second]\nauth-key = mock-secret\n[Tailscale second]\nmtu = 1280\n",
        &ParseOptions::default(),
    )
    .unwrap();
    let view = spike_core::profile::profile_section_view_source(
        &repeated,
        "Tailscale",
        Some("second"),
        None,
    )
    .unwrap();
    assert_eq!(view.matches("[Tailscale second]").count(), 2);
    let schema = request(r#"{"command":"tailscale_schema"}"#).unwrap();
    assert_eq!(schema["fields"].as_array().unwrap().len(), 16);
    assert!(
        schema["fields"]
            .as_array()
            .unwrap()
            .iter()
            .any(|field| field["key"] == "auth-key" && field["sensitive"] == true)
    );
    let source = "[Tailscale first]\r\nauth-key = mock-first\r\n[Tailscale second]\r\nauth-key = mock-secret\r\nmtu = 1280 // keep\r\n[Rule]\r\nFINAL,DIRECT";
    let entries = request(
        &json!({"command":"tailscale_entries","source":source,"name":"second"}).to_string(),
    )
    .unwrap();
    assert_eq!(entries["entries"].as_array().unwrap().len(), 2);
    let updated = request(&json!({"command":"update_tailscale_source","source":source,"name":"second","changes":[{"key":"mtu","expected_value":"1280","value":"1300"}],"declarations":[]}).to_string()).unwrap();
    let text = updated["source"].as_str().unwrap();
    assert_eq!(text, source.replace("1280", "1300"));
    request(&json!({"command":"validate_section_edit","original":source,"source":text,"section":"Tailscale","arg":"second"}).to_string()).unwrap();
    assert!(request(&json!({"command":"validate_section_edit","original":source,"source":text.replace("mock-first", "mock-changed"),"section":"Tailscale","arg":"second"}).to_string()).is_err());
    assert!(request(&json!({"command":"validate_section_edit","original":source,"source":text,"section":"Tailscale"}).to_string()).is_err());
    assert!(
        request(
            &json!({"command":"tailscale_entries","source":source,"name":"second]\n[Rule"})
                .to_string()
        )
        .is_err()
    );
}

#[test]
fn subnet_settings_form_and_source_requests_preserve_parse_only_behavior() {
    let schema = request(r#"{"command":"ssid_setting_schema"}"#).unwrap();
    assert_eq!(schema["fields"].as_array().unwrap().len(), 7);
    assert!(
        schema["notice"]
            .as_str()
            .unwrap()
            .contains("does not apply")
    );
    let body = "SSID:Mock suspend=true,dns-server=192.0.2.53,system,future=retained";
    let definition =
        request(&json!({"command":"parse_ssid_setting", "body":body}).to_string()).unwrap();
    let values = request(
        &json!({"command":"ssid_setting_form_values", "definition":definition}).to_string(),
    )
    .unwrap();
    assert_eq!(values["values"].as_array().unwrap().len(), 7);
    let changed = request(
        &json!({"command":"update_ssid_setting_form", "definition":definition,
        "changes":[{"key":"suspend","index":0,"expected_value":"true","value":"false"}]})
        .to_string(),
    )
    .unwrap();
    let serialized =
        request(&json!({"command":"serialize_ssid_setting", "definition":changed}).to_string())
            .unwrap();
    let source = "[SSID Setting]\r\nSSID:Mock suspend=true #!MACOS-ONLY # keep\r\n[Rule]\r\nFINAL,DIRECT\r\n";
    let edited = request(&json!({"command":"edit_ssid_setting_entry", "source":source,
        "mutation":{"operation":"update","line":2,"expected_raw_line":"SSID:Mock suspend=true #!MACOS-ONLY # keep\r\n","body":serialized["body"]}}).to_string()).unwrap();
    request(&json!({"command":"validate_section_edit", "section":"SSID Setting", "original":source,"source":edited["source"]}).to_string()).unwrap();
    assert!(
        edited["source"]
            .as_str()
            .unwrap()
            .contains("#!MACOS-ONLY # keep\r\n")
    );
    assert!(
        request(
            &json!({"command":"validate_section_edit", "section":"SSID Setting", "original":source,
        "source":source.replace("suspend=true", "suspend=invalid")})
            .to_string()
        )
        .is_err()
    );
    let entries =
        request(&json!({"command":"ssid_setting_entries", "source":source}).to_string()).unwrap();
    assert_eq!(entries["entries"].as_array().unwrap().len(), 1);
}

#[test]
fn ponte_form_requests_preserve_source_only_status() {
    let schema = request(r#"{"command":"ponte_schema"}"#).unwrap();
    assert_eq!(schema["fields"].as_array().unwrap().len(), 2);
    assert!(
        schema["notice"]
            .as_str()
            .unwrap()
            .contains("does not run Ponte")
    );
    let source = "[Ponte]\nclient-proxy-name = Old # keep\nfuture = retained\n";
    let updated = request(&json!({"command":"update_ponte_source", "source":source,
        "changes":[{"key":"client-proxy-name","expected_value":"Old","value":"New"}], "declarations":[]}).to_string()).unwrap();
    assert_eq!(updated["source"], source.replace("= Old", "= New"));
    request(
        &json!({"command":"validate_section_edit", "section":"Ponte", "original":source,
        "source":updated["source"]})
        .to_string(),
    )
    .unwrap();
    assert!(
        request(
            &json!({"command":"validate_section_edit", "section":"Ponte", "original":source,
        "source":format!("{}[Rule]\nFINAL,REJECT\n", updated["source"].as_str().unwrap())})
            .to_string()
        )
        .is_err()
    );
    let entries = request(&json!({"command":"ponte_entries","source":source}).to_string()).unwrap();
    assert_eq!(entries["entries"].as_array().unwrap().len(), 2);
}

#[test]
fn snell_server_form_requests_preserve_source_only_status_and_boundaries() {
    let schema = request(r#"{"command":"snell_server_schema"}"#).unwrap();
    assert_eq!(schema["fields"].as_array().unwrap().len(), 5);
    assert!(schema["notice"].as_str().unwrap().contains("does not run"));
    assert!(
        schema["fields"]
            .as_array()
            .unwrap()
            .iter()
            .any(|field| field["key"] == "psk" && field["sensitive"] == true)
    );
    let source = "[Snell Server]\nversion = 6\nport = 6160 // retained\npsk = mock-secret\nfuture-field = retained\n[Rule]\nFINAL,DIRECT\n";
    let entries =
        request(&json!({"command":"snell_server_entries","source":source}).to_string()).unwrap();
    assert_eq!(entries["entries"].as_array().unwrap().len(), 4);
    let updated = request(&json!({"command":"update_snell_server_source","source":source,"changes":[{"key":"port","expected_value":"6160","value":"6161"}],"declarations":[]}).to_string()).unwrap();
    assert_eq!(updated["source"], source.replace("6160", "6161"));
    request(&json!({"command":"validate_section_edit","section":"Snell Server","original":source,"source":updated["source"]}).to_string()).unwrap();
    for candidate in [
        source.replace("6160", "0"),
        source.replace("FINAL,DIRECT", "FINAL,REJECT"),
    ] {
        assert!(request(&json!({"command":"validate_section_edit","section":"Snell Server","original":source,"source":candidate}).to_string()).is_err());
    }
}

#[test]
fn dhcp_form_requests_keep_source_only_status_and_scoped_edits() {
    let schema = request(r#"{"command":"dhcp_schema"}"#).unwrap();
    assert_eq!(schema["fields"].as_array().unwrap().len(), 5);
    assert!(schema["notice"].as_str().unwrap().contains("does not run"));
    assert!(
        schema["fields"]
            .as_array()
            .unwrap()
            .iter()
            .all(|field| field.get("default_value").is_none())
    );
    let source = "[DHCP]\nmax-lease-time = 86400 // retained\nfuture-field = retained\n[Rule]\nFINAL,DIRECT\n";
    let entries = request(&json!({"command":"dhcp_entries","source":source}).to_string()).unwrap();
    assert_eq!(entries["entries"][0]["key"], "max-lease-time");
    let updated = request(&json!({"command":"update_dhcp_source","source":source,"changes":[{"key":"max-lease-time","expected_value":"86400","value":"7200"}],"declarations":[]}).to_string()).unwrap();
    assert_eq!(updated["source"], source.replace("86400", "7200"));
    request(&json!({"command":"validate_section_edit","section":"DHCP","original":source,"source":updated["source"]}).to_string()).unwrap();
    assert!(request(&json!({"command":"validate_section_edit","section":"DHCP","original":source,"source":source.replace("86400", "0")}).to_string()).is_err());
    assert!(request(&json!({"command":"validate_section_edit","section":"DHCP","original":source,"source":source.replace("FINAL,DIRECT", "FINAL,REJECT")}).to_string()).is_err());
}

#[test]
fn testing_form_requests_share_defaults_bounds_and_source_guards() {
    let repeated = parse_str(
        "[Testing]\ndownload-concurrency = 4\n[Testing]\nupload-concurrency = 3\n",
        &ParseOptions::default(),
    )
    .unwrap();
    let view =
        spike_core::profile::profile_section_view_source(&repeated, "Testing", None, None).unwrap();
    assert_eq!(view.matches("[Testing]").count(), 2);
    let schema = request(r#"{"command":"testing_schema"}"#).unwrap();
    assert_eq!(schema["fields"].as_array().unwrap().len(), 9);
    assert!(
        schema["fields"]
            .as_array()
            .unwrap()
            .iter()
            .any(|field| field["key"] == "download-concurrency" && field["default_value"] == "4")
    );
    let source = "[Testing]\r\ndownload-concurrency = 4 // keep\r\nupload-duration-limit = 10s #!MACOS-ONLY\r\n[Rule]\r\nFINAL,DIRECT";
    let entries =
        request(&json!({"command":"testing_entries","source":source}).to_string()).unwrap();
    assert_eq!(entries["entries"].as_array().unwrap().len(), 2);
    assert_eq!(entries["entries"][1]["requirement"], "#!MACOS-ONLY");
    let updated = request(&json!({"command":"update_testing_source","source":source,"changes":[{"key":"download-concurrency","expected_value":"4","value":"3"}],"declarations":[]}).to_string()).unwrap();
    let updated = updated["source"].as_str().unwrap();
    assert_eq!(updated, source.replace("= 4", "= 3"));
    request(&json!({"command":"validate_section_edit","original":source,"source":updated,"section":"Testing"}).to_string()).unwrap();
    assert!(request(&json!({"command":"validate_section_edit","original":source,"source":updated.replace("FINAL,DIRECT", "FINAL,REJECT"),"section":"Testing"}).to_string()).is_err());
    assert!(request(&json!({"command":"validate_section_edit","original":source,"source":updated,"section":"Testing","arg":"unexpected"}).to_string()).is_err());
    let error = request(&json!({"command":"update_testing_source","source":source,"changes":[{"key":"upload-url","expected_value":"","value":"https://mock-user:invalid-mock-secret@upload.example.test/"}],"declarations":[]}).to_string()).unwrap_err().to_string();
    assert!(!error.contains("invalid-mock-secret"));
}

#[test]
fn mtproto_form_requests_keep_physical_sources_and_validate_values() {
    let schema = request(r#"{"command":"mtproto_schema"}"#).unwrap();
    assert_eq!(schema["fields"].as_array().unwrap().len(), 5);
    assert!(
        schema["fields"]
            .as_array()
            .unwrap()
            .iter()
            .any(|field| field["key"] == "secret" && field["sensitive"] == true)
    );
    let source = format!(
        "[MTProto]\ninterface = 127.0.0.1\nport = 1083 // listener\nsecret = {}\n",
        "01".repeat(16)
    );
    let entries =
        request(&json!({"command":"mtproto_entries","source":source}).to_string()).unwrap();
    assert_eq!(entries["entries"].as_array().unwrap().len(), 3);
    let update = json!({"command":"update_mtproto_source","source":source,"changes":[{"key":"port","expected_value":"1083","value":"2083"}],"declarations":[]});
    let updated = request(&update.to_string()).unwrap()["source"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(updated, source.replace("1083", "2083"));
    request(&json!({"command":"validate_section_edit","original":source,"source":updated,"section":"MTProto"}).to_string()).unwrap();
    assert!(request(&json!({"command":"update_mtproto_source","source":"[MTProto]\nport = 1083\n","changes":[],"declarations":[]}).to_string()).is_err());
    request(&json!({"command":"update_mtproto_source","source":"[MTProto]\nport = 1083\n","changes":[],"declarations":[],"fragment":true}).to_string()).unwrap();
    let error = request(&json!({"command":"update_mtproto_source","source":source,"changes":[{"key":"secret","expected_value":"01".repeat(16),"value":"invalid-mock-secret"}],"declarations":[]}).to_string()).unwrap_err().to_string();
    assert!(!error.contains("invalid-mock-secret"));
}

#[test]
fn section_source_catalog_returns_physical_bindings_and_guarded_documents() {
    let directory = std::env::temp_dir().join(format!(
        "spike-source-catalog-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&directory).unwrap();
    let path = directory.join("Example.conf");
    let selected = directory.join("Scripts.dconf");
    std::fs::write(&path, "[Script]\n#!include Scripts.dconf\n").unwrap();
    std::fs::write(&selected, "[Script]\nExample = true\n").unwrap();
    let result = request(
        &json!({"command":"file_section_sources","path":path,"section":"Script"}).to_string(),
    )
    .unwrap();
    assert_eq!(result["sources"].as_array().unwrap().len(), 2);
    assert_eq!(
        result["sources"][1]["path"],
        selected.canonicalize().unwrap().to_str().unwrap()
    );
    assert_eq!(result["sources"][1]["read_only"], false);
    assert_eq!(result["sources"][1]["local_declarations"], 1);
    assert_eq!(result["has_remote_sources"], false);
    assert_eq!(result["documents"].as_array().unwrap().len(), 2);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn external_ruleset_requests_use_plain_members_and_guard_bound_plans() {
    let directory = std::env::temp_dir().join(format!(
        "spike-ruleset-resource-ffi-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&directory).unwrap();
    let path = directory.join("Example.conf");
    let resource = directory.join("Rules.list");
    let raw = "RULE-SET:Rules.list = server:system\n";
    std::fs::write(&path, format!("[Host]\n{raw}[Rule]\nFINAL,DIRECT\n")).unwrap();
    let original = "# retained\r\nDOMAIN,example.test,extended-matching\r\n";
    std::fs::write(&resource, original).unwrap();
    let declaration =
        json!({"path":path,"source_path":path,"section":"Host","line":2,"expected_raw_line":raw});
    let mut read = declaration.clone();
    read["command"] = json!("read_rule_resource");
    let document = request(&read.to_string()).unwrap();
    assert_eq!(document["resource_type"], "RULE-SET");
    let entries =
        request(&json!({"command":"ruleset_resource_entries","source":original}).to_string())
            .unwrap();
    assert_eq!(
        entries["entries"][0]["definition"]["modifiers"],
        json!(["extended-matching"])
    );
    assert_eq!(entries["entries"][0]["comment"], json!(null));
    let noted = request(&json!({"command":"edit_ruleset_resource_entry","source":original,"mutation":{"operation":"update","line":2,"expected_raw_line":entries["entries"][0]["raw_line"],"definition":entries["entries"][0]["definition"],"comment":"note"}}).to_string()).unwrap();
    assert_eq!(
        noted["source"],
        original.replace("matching\r\n", "matching // note\r\n")
    );
    let noted = request(
        &json!({"command":"ruleset_resource_entries","source":noted["source"]}).to_string(),
    )
    .unwrap();
    assert_eq!(noted["entries"][0]["comment"], "note");
    assert_eq!(
        noted["entries"][0]["value"],
        "DOMAIN,example.test,extended-matching"
    );
    let candidate = request(&json!({"command":"edit_ruleset_resource_entry","source":original,"mutation":{"operation":"update","line":2,"expected_raw_line":document["entries"][0]["raw_line"],"definition":{"rule_type":"DOMAIN","value":"new.example.test","modifiers":["extended-matching"]}}}).to_string()).unwrap();
    let plan = request(&json!({"command":"plan_rule_resource_edit","declaration":declaration,"expected_resource_path":document["path"],"expected_binding":document["binding"],"content":candidate["source"]}).to_string()).unwrap();
    assert_eq!(plan["documents"].as_array().unwrap().len(), 2);
    assert_eq!(std::fs::read_to_string(&resource).unwrap(), original);
    assert!(request(&json!({"command":"edit_ruleset_resource_entry","source":original,"mutation":{"operation":"add","definition":{"rule_type":"DOMAIN","value":"example.test","modifiers":[],"policy":"DIRECT"}}}).to_string()).is_err());
    let disabled = request(&json!({"command":"set_ruleset_resource_entry_enabled","source":original,"line":2,"expected_raw_line":document["entries"][0]["raw_line"],"enabled":false}).to_string()).unwrap();
    assert_eq!(
        disabled["source"],
        original.replace("\nDOMAIN", "\n#DOMAIN")
    );
    let listed = request(
        &json!({"command":"ruleset_resource_disabled_entries","source":disabled["source"]})
            .to_string(),
    )
    .unwrap();
    assert_eq!(
        listed["entries"][0]["value"],
        "DOMAIN,example.test,extended-matching"
    );
    let restored = request(&json!({"command":"set_ruleset_resource_entry_enabled","source":disabled["source"],"line":2,"expected_raw_line":listed["entries"][0]["raw_line"],"enabled":true}).to_string()).unwrap();
    assert_eq!(restored["source"], original);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn local_cached_resource_command_preserves_ancestors_and_rejects_stale_bindings() {
    let directory = std::env::temp_dir().join(format!(
        "spike-local-cache-ffi-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let cache = directory.join("cache");
    std::fs::create_dir_all(cache.join("ruleset")).unwrap();
    let path = directory.join("Example.conf");
    let local = directory.join("Outer.list");
    let url = "http://127.0.0.1:9/domains";
    let raw = "RULE-SET,Outer.list,DIRECT\n";
    let source = format!("[Rule]\n{raw}FINAL,DIRECT\n");
    std::fs::write(&path, &source).unwrap();
    std::fs::write(&local, format!("DOMAIN-SET,{url}\n")).unwrap();
    // SHA-256 cache identity of the loopback URL above.
    let cached =
        cache.join("ruleset/0fe57ff121ab547238bfa99c7cce8eeba6dc8e8a0c448f5f155dfd5766b99273.txt");
    std::fs::write(&cached, ".example.test\r\n").unwrap();
    let document = request(&json!({"command":"read_rule_resource","path":path,"source_path":path,"section":"Rule","line":2,"expected_raw_line":raw}).to_string()).unwrap();
    let resource = json!({"navigation":{"declaration":{"path":path,"source_path":path,"section":"Rule","line":2,"expected_raw_line":raw},
        "selections":[{"expected_path":document["path"],"expected_binding":document["binding"],"line":1,"expected_raw_line":format!("DOMAIN-SET,{url}\n")}]}});
    let mut input =
        json!({"command":"cached_local_rule_resource","cache_dir":cache,"resource":resource});
    let result = request(&input.to_string()).unwrap();
    assert_eq!(result["document"]["read_only"], true);
    assert_eq!(result["document"]["content"], ".example.test\r\n");
    input["expected_binding"] = result["binding"].clone();
    std::fs::write(&cached, ".changed.example.test\n").unwrap();
    assert!(request(&input.to_string()).is_err());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
    assert_eq!(
        std::fs::read_to_string(&local).unwrap(),
        format!("DOMAIN-SET,{url}\n")
    );
    assert!(!cache.join("remote-cache.lock").exists());
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn named_resource_source_commands_bind_physical_choices_without_writes() {
    let directory = std::env::temp_dir().join(format!(
        "spike-named-source-ffi-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&directory).unwrap();
    let path = directory.join("Example.conf");
    let raw = "RULE-SET,Named,DIRECT\n";
    let source = format!("[Rule]\n{raw}FINAL,DIRECT\n[Ruleset Named]\nDOMAIN,example.test\n");
    std::fs::write(&path, &source).unwrap();
    let declaration =
        json!({"path":path,"source_path":path,"section":"Rule","line":2,"expected_raw_line":raw});
    let document = request(&json!({"command":"read_rule_resource","path":path,"source_path":path,"section":"Rule","line":2,"expected_raw_line":raw}).to_string()).unwrap();
    let resource = json!({"declaration":declaration,"expected_resource_path":document["path"],"expected_binding":document["binding"],"source_path":path});
    let selected = request(&json!({"command":"read_rule_resource_sources","declaration":declaration,
        "expected_resource_path":document["path"],"expected_binding":document["binding"],"source_path":path}).to_string()).unwrap();
    assert_eq!(selected["sources"].as_array().unwrap().len(), 1);
    assert_eq!(selected["document"]["read_only"], false);
    let plan = request(&json!({"command":"plan_rule_resource_source_edit","resource":resource,
        "expected_source_binding":selected["document"]["binding"],"content":source.replace("DOMAIN,example.test","DOMAIN,new.example.test")}).to_string()).unwrap();
    assert_eq!(plan["documents"].as_array().unwrap().len(), 1);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn domain_set_commands_bind_local_resources_and_keep_plans_private() {
    let directory = std::env::temp_dir().join(format!(
        "spike-domain-set-ffi-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&directory).unwrap();
    let path = directory.join("Example.conf");
    let resource = directory.join("Domains.list");
    for (section, raw) in [
        ("Rule", "DOMAIN-SET,Domains.list,DIRECT\n"),
        ("Host", "domain-set:Domains.list = server:system\n"),
    ] {
        std::fs::write(&path, format!("[{section}]\n{raw}[Rule]\nFINAL,DIRECT\n")).unwrap();
        std::fs::write(&resource, "# comment\n.example.test\n").unwrap();
        let document = request(&json!({"command":"read_domain_set_resource","path":path,"source_path":path,"section":section,"line":2,"expected_raw_line":raw}).to_string()).unwrap();
        assert_eq!(document["entries"][0]["rule_type"], "DOMAIN-SUFFIX");
        let candidate = request(&json!({"command":"edit_domain_set_entry","source":document["content"],"mutation":{"operation":"update","line":2,"expected_raw_line":".example.test\n","value":".new.example.test"}}).to_string()).unwrap();
        let plan = request(&json!({"command":"plan_domain_set_resource_edit","declaration":{"path":path,"source_path":path,"section":section,"line":2,"expected_raw_line":raw},"expected_resource_path":document["path"],"expected_binding":document["binding"],"content":candidate["source"]}).to_string()).unwrap();
        assert_eq!(plan["documents"].as_array().unwrap().len(), 2);
        assert_eq!(
            std::fs::read_to_string(&resource).unwrap(),
            "# comment\n.example.test\n"
        );
        assert!(request(&json!({"command":"edit_domain_set_entry","source":"example.test\n","mutation":{"operation":"add","value":"other.example.test","policy":"DIRECT"}}).to_string()).is_err());
    }
    std::fs::remove_dir_all(directory).unwrap();
}
