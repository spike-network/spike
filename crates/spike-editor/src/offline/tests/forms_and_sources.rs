use super::*;

#[test]
fn script_source_commands_bind_files_and_never_publish_the_plan() {
    let directory = std::env::temp_dir().join(format!(
        "spike-script-source-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&directory).unwrap();
    let path = directory.join("Example.conf");
    let script = directory.join("example.js");
    let raw = "Example = type=generic,script-path=example.js\n";
    std::fs::write(&path, format!("[Script]\n{raw}")).unwrap();
    std::fs::write(&script, "$done({});").unwrap();
    let document = request(&json!({"command":"read_script_source","path":path,"source_path":path,"line":2,"expected_raw_line":raw}).to_string()).unwrap();
    assert_eq!(document["content"], "$done({});");
    assert_eq!(document["read_only"], false);
    assert_eq!(document["kind"], "local");
    let plan = request(&json!({"command":"plan_script_source_edit","path":path,"source_path":path,"line":2,"expected_raw_line":raw,"expected_script_path":document["path"],"expected_sha256":document["sha256"],"content":"while (true) {}"}).to_string()).unwrap();
    assert_eq!(plan["documents"].as_array().unwrap().len(), 2);
    assert_eq!(std::fs::read_to_string(script).unwrap(), "$done({});");
    assert!(
        request(
            &json!({"command":"validate_script_source_syntax","content":"const x = ;"}).to_string()
        )
        .is_err()
    );
    let inline_raw = "Example = true #!MACOS-ONLY # keep\n";
    std::fs::write(&path, format!("[Script]\n{inline_raw}")).unwrap();
    let inline = request(&json!({"command":"read_script_source","path":path,"source_path":path,"line":2,"expected_raw_line":inline_raw}).to_string()).unwrap();
    assert_eq!(inline["kind"], "inline");
    assert_eq!(inline["content"], "true");
    let destination = directory.join("local.js");
    let copy = request(&json!({"command":"plan_script_source_copy","path":path,"source_path":path,"line":2,"expected_raw_line":inline_raw,"expected_script_path":inline["path"],"expected_sha256":inline["sha256"],"original_content":"true","content":"false","destination":destination}).to_string()).unwrap();
    assert_eq!(copy["creations"][0]["source"], "false");
    assert!(
        copy["documents"][0]["source"]
            .as_str()
            .unwrap()
            .contains("type=rule,script-path=")
    );
    assert!(!destination.exists());
    let inline_plan = request(&json!({"command":"plan_script_source_edit","path":path,"source_path":path,"line":2,"expected_raw_line":inline_raw,"expected_script_path":inline["path"],"expected_sha256":inline["sha256"],"content":"false"}).to_string()).unwrap();
    assert_eq!(inline_plan["documents"].as_array().unwrap().len(), 1);
    assert_eq!(
        inline_plan["documents"][0]["source"],
        "[Script]\nExample = false #!MACOS-ONLY # keep\n"
    );
    assert_eq!(
        std::fs::read_to_string(path).unwrap(),
        format!("[Script]\n{inline_raw}")
    );
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn module_metadata_inspection_is_offline_and_preserves_requirements() {
    let value = request(&json!({"command":"module_source_info","source":"#!name=Example\n#!arguments=host=example.test\n#!system=ios\n#!requirement=CORE_VERSION>=99999\n[Script]\n#!include missing.dconf\n"}).to_string()).unwrap();
    assert_eq!(value["name"], "Example");
    assert_eq!(value["arguments"]["host"], "example.test");
    assert_eq!(value["requirement"], "CORE_VERSION>=99999");
}

#[test]
fn script_edits_preserve_noop_legacy_bytes_and_validate_fields() {
    let source = "[Script]\r\nExample  = http-request ^https://example.test/, script-path=missing.js, timeout=1, timeout=2, requires-body=YES #!MACOS-ONLY\r\n[Scripting]\r\nOther = const:true\r\n";
    let list = request(
        &json!({"command":"script_entries","source":source,"section":"Script"}).to_string(),
    )
    .unwrap();
    let entry = &list["entries"][0];
    assert_eq!(list["entries"].as_array().unwrap().len(), 1);
    assert_eq!(entry["inspection"]["kind"], "http-request");
    let definition = entry["inspection"]["definition"].clone();
    let edit = |definition: Value| {
        request(&json!({"command":"update_script_entry","source":source,"line":entry["line"],"expected_raw_line":entry["raw_line"],"name":"Example","definition":definition}).to_string())
    };
    assert_eq!(edit(definition.clone()).unwrap()["source"], source);
    let mut changed = definition.clone();
    changed["parameters"][4][1] = json!("3");
    let updated = edit(changed).unwrap();
    assert!(
        updated["source"]
            .as_str()
            .unwrap()
            .contains("timeout=1,timeout=3,requires-body=YES #!MACOS-ONLY\r\n")
    );
    assert!(request(&json!({"command":"delete_script_entry","source":updated["source"],"line":entry["line"],"expected_raw_line":entry["raw_line"]}).to_string()).is_err());
    for body in [
        "type=cron,script-path=missing.js",
        "type=cron,cronexp=invalid,script-path=missing.js",
        "type=http-request,pattern=[,script-path=missing.js",
        "type=dns,requires-body=invalid,script-path=missing.js",
    ] {
        assert!(request(&json!({"command":"serialize_script","definition":{"parameters":[],"raw_body":body}}).to_string()).is_err());
    }
    let managed = format!("#!MANAGED-CONFIG https://config.example.test/profile\n{source}");
    let entry = request(&json!({"command":"script_entries","source":managed}).to_string()).unwrap()
        ["entries"][0]
        .clone();
    assert!(request(&json!({"command":"update_script_entry","source":managed,"line":entry["line"],"expected_raw_line":entry["raw_line"],"name":"Example","definition":definition}).to_string()).is_err());
    let schema = request(r#"{"command":"script_schema"}"#).unwrap();
    assert_eq!(schema["types"].as_array().unwrap().len(), 7);
    assert_eq!(
        schema["fields"][3]["choices"],
        json!([
            "network-changed",
            "notification",
            "engine-started",
            "profile-reloaded"
        ])
    );
    assert_eq!(
        schema["fields"][4]["default_value"],
        spike_core::runtime::SCRIPT_DEFAULT_TIMEOUT_SECS.to_string()
    );
}

#[test]
fn host_requests_share_runtime_semantics_and_guard_raw_lines() {
    for (name, value, kind) in [
        ("*.example.test", "192.0.2.1, 2001:db8::1", "addresses"),
        ("alias.example.test", "target.example.test", "alias"),
        (
            "alias.example.test",
            "target.example.test, server:192.0.2.53",
            "alias",
        ),
        (
            "pinned.example.test",
            "192.0.2.1, server:192.0.2.53",
            "addresses",
        ),
        (
            "example.test",
            "server:system, 192.0.2.53:5353",
            "resolvers",
        ),
        (
            "example.test",
            "server:https://dns.example.test/dns-query",
            "resolvers",
        ),
        ("example.test", "script:Resolver", "script"),
        ("DOMAIN-SET:domains.list", "server:syslib", "resolvers"),
        ("RULE-SET:rules.list", "192.0.2.1", "addresses"),
    ] {
        let definition = json!({"name": name, "value": value});
        let encoded =
            request(&json!({"command":"serialize_host", "definition":definition}).to_string())
                .unwrap();
        let source = format!("[Host]\n{}\n", encoded["body"].as_str().unwrap());
        let entries =
            request(&json!({"command":"host_entries", "source":source}).to_string()).unwrap();
        assert_eq!(entries["entries"][0]["kind"], kind);
        assert_eq!(entries["entries"][0]["definition"], definition);
        assert_eq!(
            entries["entries"][0]["resource_type"],
            spike_core::profile::host_set_reference(name)
                .map_or(Value::Null, |(kind, _)| json!(kind))
        );
    }
    for value in [
        "server:",
        "server:invalid endpoint",
        "script:",
        "192.0.2.1, invalid",
        "bad alias",
        "192.0.2.1, 192.0.2.2, server:192.0.2.53",
        "target.example.test, server:",
    ] {
        assert!(request(&json!({"command":"serialize_host", "definition":{"name":"example.test", "value":value}}).to_string()).is_err());
    }
    assert!(request(&json!({"command":"serialize_host", "definition":{"name":"domain-set:domains.list", "value":"script:MockResolver"}}).to_string()).is_err());
    for value in [
        "alias.example.test",
        "alias.example.test, server:192.0.2.53",
    ] {
        assert!(request(&json!({"command":"serialize_host", "definition":{"name":"domain-set:domains.list", "value":value}}).to_string()).is_ok());
    }
    let source = "[Host]\nA1.Alias.Example.Test.=b1.target.example.test\n0f0f0f0f-1111-2222-3333-444444444444.alias.example.test=b1.target.example.test,server:192.0.2.53\n";
    let entries = request(&json!({"command":"host_entries", "source":source}).to_string()).unwrap()
        ["entries"]
        .clone();
    assert_eq!(
        entries[0]["definition"],
        json!({"name":"A1.Alias.Example.Test.", "value":"b1.target.example.test"})
    );
    assert_eq!(
        entries[1]["definition"]["value"],
        "b1.target.example.test,server:192.0.2.53"
    );
    for entry in entries.as_array().unwrap() {
        assert_eq!(entry["kind"], "alias");
        assert_eq!(entry["error"], Value::Null);
    }
    let source = "[Host]\nexample.test = 192.0.2.1 #!MACOS-ONLY\n";
    let entry = request(&json!({"command":"host_entries", "source":source}).to_string())
        .unwrap()["entries"][0]
        .clone();
    let updated = request(&json!({"command":"update_host_entry", "source":source, "line":entry["line"], "expected_raw_line":entry["raw_line"], "definition":{"name":"example.test", "value":"server:force-syslib"}}).to_string()).unwrap();
    assert!(
        updated["source"]
            .as_str()
            .unwrap()
            .contains("server:force-syslib #!MACOS-ONLY")
    );
    assert!(request(&json!({"command":"delete_host_entry", "source":updated["source"], "line":entry["line"], "expected_raw_line":entry["raw_line"]}).to_string()).is_err());
}

#[test]
fn expanded_host_errors_and_script_catalog_use_local_include_definitions() {
    let directory = std::env::temp_dir().join(format!(
        "spike-host-editor-{}-{}",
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
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(directory.clone());
    let root = directory.join("Example.conf");
    std::fs::write(
        &root,
        "[Script]\n#!include Scripts.dconf\n[Host]\n#!include Hosts.dconf\n[Rule]\nFINAL,DIRECT\n",
    )
    .unwrap();
    std::fs::write(directory.join("Scripts.dconf"), "[Script]\nResolver = type=dns,script-path=script.js\nOther = type=generic,script-path=other.js\n").unwrap();
    std::fs::write(
        directory.join("Hosts.dconf"),
        "[Host]\nexample.test = script:Resolver\n",
    )
    .unwrap();
    let errors = || {
        request(&json!({"command":"file_errors", "path":root}).to_string()).unwrap()["errors"]
            .clone()
    };
    assert_eq!(errors(), json!([]));
    std::fs::write(&root, "[Script]\n#!include Scripts.dconf\n[Scripting]\nCheck = type=rule,script-path=missing.js\n[Host]\n#!include Hosts.dconf\n[Rule]\nAND,((SCRIPT,check),(DOMAIN,example.test)),DIRECT\nFINAL,DIRECT\n").unwrap();
    assert_eq!(errors(), json!([]));
    std::fs::write(&root, "[Script]\n#!include Scripts.dconf\n[Scripting]\nCheck = type=dns,script-path=missing.js\n[Host]\n#!include Hosts.dconf\n[Rule]\nAND,((SCRIPT,check),(DOMAIN,example.test)),DIRECT\nFINAL,DIRECT\n").unwrap();
    assert!(
        errors()
            .as_array()
            .unwrap()
            .iter()
            .any(|error| error.as_str().unwrap().contains("undefined rule script"))
    );
    std::fs::write(
        &root,
        "[Script]\n#!include Scripts.dconf\n[Host]\n#!include Hosts.dconf\n[Rule]\nFINAL,DIRECT\n",
    )
    .unwrap();
    let names =
        request(&json!({"command":"file_dns_script_names", "path":root}).to_string()).unwrap();
    assert_eq!(names["names"], json!(["Resolver"]));
    std::fs::write(
        directory.join("Hosts.dconf"),
        "[Host]\nexample.test = script:Other\n",
    )
    .unwrap();
    assert!(
        errors()
            .as_array()
            .unwrap()
            .iter()
            .any(|error| error.as_str().unwrap().contains("undefined DNS script"))
    );
    std::fs::write(
        directory.join("Hosts.dconf"),
        "[Host]\nexample.test = server:invalid endpoint\n",
    )
    .unwrap();
    assert!(
        errors()
            .as_array()
            .unwrap()
            .iter()
            .any(|error| error.as_str().unwrap().contains("invalid Host mapping"))
    );
    let projection = request(
        &json!({"command":"file_section_source", "path":root, "section":"Host"}).to_string(),
    )
    .unwrap();
    assert!(
        projection["source"]
            .as_str()
            .unwrap()
            .contains("example.test = server:invalid endpoint")
    );
}

#[test]
fn rule_requests_preserve_conditions_and_scope_validation() {
    let original = "[Proxy]\n#!include Nodes.dconf\n[Rule]\nDOMAIN,example.test,DIRECT //!REQUIREMENT VERSION >= 5\nFINAL,DIRECT\n[Host]\nlocal.example.test = 192.0.2.1\n";
    let entries =
        request(&json!({"command":"rule_entries", "source":original}).to_string()).unwrap();
    let entry = &entries["entries"][0];
    let definition = json!({"rule_type":"DOMAIN", "value":"example.test", "policy":"Included", "modifiers":["no-resolve"]});
    let updated = request(&json!({"command":"update_rule_entry", "source":original, "line":entry["line"], "expected_raw_line":entry["raw_line"], "definition":definition}).to_string()).unwrap();
    let source = updated["source"].as_str().unwrap();
    assert!(source.contains("Included,no-resolve //!REQUIREMENT VERSION >= 5"));
    let validate = |source: &str| {
        request(&json!({"command":"validate_section_edit", "section":"Rule", "original":original, "source":source}).to_string())
    };
    assert!(validate(source).is_ok());
    assert!(validate(&source.replace("192.0.2.1", "192.0.2.2")).is_err());
    assert!(validate(&source.replace("DOMAIN,example.test", "DEST-PORT,invalid")).is_err());
    assert!(request(&json!({"command":"update_rule_entry", "source":source, "line":entry["line"], "expected_raw_line":entry["raw_line"], "definition":definition}).to_string()).is_err());
    let managed = format!("#!MANAGED-CONFIG https://config.example.test/profile\n{original}");
    assert!(request(&json!({"command":"validate_section_edit", "section":"Rule", "original":managed, "source":source}).to_string()).is_err());
    assert!(
        request(&json!({"command":"rule_schema"}).to_string()).unwrap()["types"]
            .as_array()
            .unwrap()
            .iter()
            .any(|rule| rule["name"] == "FINAL")
    );
    let disabled = request(&json!({"command":"set_rule_entry_enabled", "source":original, "line":5, "expected_raw_line":"FINAL,DIRECT\n", "enabled":false}).to_string()).unwrap();
    let disabled = disabled["source"].as_str().unwrap();
    assert_eq!(disabled, original.replace("\nFINAL", "\n#FINAL"));
    let notes = request(&json!({"command":"rule_notes", "source":disabled}).to_string()).unwrap();
    assert_eq!(notes["notes"][0]["disabled"]["rule_type"], "FINAL");
    assert!(request(&json!({"command":"set_rule_entry_enabled", "source":original, "line":entry["line"], "expected_raw_line":entry["raw_line"], "enabled":false}).to_string()).is_err());
}

#[test]
fn file_section_view_preserves_include_order_and_requirements() {
    let directory = std::env::temp_dir().join(format!(
        "spike-section-view-{}-{}",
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
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(directory.clone());
    let path = directory.join("Example.conf");
    std::fs::write(
        &path,
        "[Proxy]\nLocal = direct\n#!include A.dconf, B.dconf\n[Rule]\nFINAL,DIRECT\n",
    )
    .unwrap();
    std::fs::write(directory.join("A.dconf"), "[Proxy]\nFirst = direct //!REQUIREMENT VERSION >= 5\n[Host]\nlocal.example.test = 192.0.2.1\n").unwrap();
    std::fs::write(
        directory.join("B.dconf"),
        "[Proxy]\n#!include C.dconf\nLast = reject\n",
    )
    .unwrap();
    std::fs::write(directory.join("C.dconf"), "[Proxy]\nNested = direct\n").unwrap();
    let query = || {
        request(
            &json!({"command": "file_section_source", "path": path, "section": "Proxy"})
                .to_string(),
        )
    };
    let result = query().unwrap();
    let source = result["source"].as_str().unwrap();
    let entries = proxy_profile_entries(source).unwrap();
    assert_eq!(
        entries
            .iter()
            .map(|entry| entry.name.as_str())
            .collect::<Vec<_>>(),
        ["Local", "First", "Nested", "Last"]
    );
    assert_eq!(
        entries[1].requirement.as_deref(),
        Some("#!REQUIREMENT VERSION >= 5")
    );
    assert!(!source.contains("[Host]"));
    std::fs::write(directory.join("C.dconf"), "[General]\nipv6 = false\n").unwrap();
    assert!(query().is_err());
    std::fs::write(
        directory.join("C.dconf"),
        "[Proxy]\n#!include https://config.example.test/profile\n",
    )
    .unwrap();
    assert!(query().is_err());
    assert!(
        request(
            &json!({"command": "file_section_source", "path": path, "section": "Proxy]\n[Host"})
                .to_string()
        )
        .is_err()
    );
}

#[test]
fn section_validation_preserves_unused_sections_and_file_metadata() {
    let original =
        "# keep\r\n[Proxy]\r\nExample = direct\r\n[Host]\r\nlocal.example.test = 192.0.2.1\r\n";
    let request_edit = |source: String| {
        request(&json!({ "command": "validate_section_edit", "original": original, "source": source, "section": "Proxy" }).to_string())
    };
    assert!(request_edit(original.replace("Example = direct", "Example = reject")).is_ok());
    assert!(request_edit(original.replace("192.0.2.1", "192.0.2.2")).is_err());
    assert!(request_edit(original.replace("# keep", "# changed")).is_err());
}

#[test]
fn websocket_header_requests_preserve_order_and_distinguish_http_grammar() {
    let rows = json!([
        ["Host", "cover.example.test"],
        ["X-Test", "one"],
        ["X-Test", "two"],
        ["Cookie", "a=1;b=2"]
    ]);
    let encoded =
        request(&json!({"command":"serialize_websocket_headers", "headers":rows}).to_string())
            .unwrap();
    assert_eq!(
        encoded["value"],
        "Host: cover.example.test|X-Test: one|X-Test: two|Cookie: a=1;b=2"
    );
    let decoded = request(
        &json!({"command":"parse_websocket_headers", "value":encoded["value"]}).to_string(),
    )
    .unwrap();
    assert_eq!(decoded["headers"], rows);
    assert!(
        request(
            &json!({"command":"serialize_websocket_headers", "headers":[["X-Test", "mock|bad"]]})
                .to_string()
        )
        .is_err()
    );
    assert!(request(&json!({"command":"parse_websocket_headers", "value":"X-Test:mock-secret\r\nInjected:bad"}).to_string()).unwrap_err().to_string().contains("Invalid WebSocket"));
}

#[test]
fn client_certificate_names_expand_sources_without_returning_key_material() {
    let directory = std::env::temp_dir().join(format!(
        "spike-cert-names-{}-{}",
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
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(directory.clone());
    let path = directory.join("Example.conf");
    let keys = directory.join("Keys.dconf");
    std::fs::write(&path, "[Keystore]\nRoot = type=p12,base64=bW9jaw==\n#!include Keys.dconf\nChanged = type=p12,base64=bW9jaw==\nChanged = type=openssh-private-key,base64=bW9jaw==\n[Rule]\nFINAL,DIRECT\n").unwrap();
    let wireguard_key = "02".repeat(32);
    std::fs::write(&keys, format!("[Keystore]\nDetached = base64=bW9jaw==,password=mock-secret\nSSH = type=openssh-private-key,base64=bW9jaw==\nTunnel = type=wireguard-private-key,base64={wireguard_key}\nInvalid = type=unknown,base64=bW9jaw==\n")).unwrap();
    let input = json!({"command":"file_client_certificate_names", "path":path}).to_string();
    let result = request(&input).unwrap();
    assert_eq!(result, json!({"names":["Detached", "Root"]}));
    assert!(!result.to_string().contains("bW9jaw"));
    assert!(!result.to_string().contains("mock-secret"));
    let ssh_input = json!({"command":"file_ssh_private_key_names", "path":path}).to_string();
    let ssh_result = request(&ssh_input).unwrap();
    assert_eq!(ssh_result, json!({"names":["Changed", "SSH"]}));
    assert!(!ssh_result.to_string().contains("bW9jaw"));
    assert!(!ssh_result.to_string().contains("mock-secret"));
    let wireguard_input =
        json!({"command":"file_wireguard_private_key_names", "path":path}).to_string();
    let wireguard_result = request(&wireguard_input).unwrap();
    assert_eq!(wireguard_result, json!({"names":["Tunnel"]}));
    assert!(!wireguard_result.to_string().contains(&wireguard_key));
    std::fs::write(&keys, "[Keystore]\nroot = type=p12,base64=bW9jaw==\n").unwrap();
    assert!(request(&input).is_err());
    assert!(request(&ssh_input).is_err());
    assert!(request(&wireguard_input).is_err());
    std::fs::write(&keys, "[Keystore]\n#!include https://example.test/keys\n").unwrap();
    assert!(request(&input).is_err());
    assert!(request(&ssh_input).is_err());
    assert!(request(&wireguard_input).is_err());
    std::fs::write(&keys, "[Keystore]\n#!include Missing.dconf\n").unwrap();
    assert!(request(&input).is_err());
    assert!(request(&ssh_input).is_err());
    assert!(request(&wireguard_input).is_err());
}

#[test]
fn file_errors_validate_references_in_local_detached_sections() {
    let directory = std::env::temp_dir().join(format!(
        "spike-editor-{}-{}",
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
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(directory.clone());
    let path = directory.join("Example.conf");
    let nodes = directory.join("Nodes.dconf");
    std::fs::write(
        &path,
        "[Proxy]\nRootOnly = direct\n#!include Nodes.dconf\n[Proxy Group]\nGroup = select,Example,RootOnly\n[Rule]\nFINAL,Group\n",
    )
    .unwrap();
    std::fs::write(&nodes, "[Proxy]\nExample = direct\n").unwrap();
    let input = json!({ "command": "file_errors", "path": path }).to_string();
    assert_eq!(request(&input).unwrap()["errors"], json!([]));
    let catalog =
        request(&json!({ "command": "file_policy_names", "path": path }).to_string()).unwrap();
    let policies = catalog["policies"].as_array().unwrap();
    for name in ["RootOnly", "Example", "Group", "DIRECT", "REJECT"] {
        assert!(policies.contains(&json!(name)));
    }
    let choices = catalog["policy_choices"].as_array().unwrap();
    assert_eq!(
        choices
            .iter()
            .filter(|choice| choice["kind"] == "proxy")
            .map(|choice| choice["name"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["RootOnly", "Example"]
    );
    for (name, kind) in [
        ("Example", "proxy"),
        ("Group", "group"),
        ("DIRECT", "builtin"),
    ] {
        assert!(choices.contains(&json!({"name": name, "kind": kind})));
    }
    let rename = request(
        &json!({ "command": "plan_file_policy_rename", "path": path, "source_path": nodes,
        "line": 2, "expected_raw_line": "Example = direct\n", "name": "Renamed" })
        .to_string(),
    )
    .unwrap();
    assert_eq!(rename["documents"].as_array().unwrap().len(), 2);
    assert_eq!(rename["declarations_changed"], 1);
    assert_eq!(rename["references_changed"], 1);
    assert_eq!(rename["external_references"], false);
    let deletion_profile = directory.join("Deletion.conf");
    std::fs::write(&deletion_profile, "[Proxy]\n#!include Nodes.dconf\n[Ponte]\nclient-proxy-name = Example # keep\n[Rule]\nFINAL,DIRECT\n").unwrap();
    let deletion = request(
        &json!({"command":"plan_file_policy_delete", "path":deletion_profile,
        "source_path":nodes, "line":2, "expected_raw_line":"Example = direct\n"})
        .to_string(),
    )
    .unwrap();
    assert_eq!(deletion["declarations_changed"], 1);
    assert_eq!(deletion["references_changed"], 1);
    assert_eq!(deletion["documents"].as_array().unwrap().len(), 2);
    assert_eq!(
        std::fs::read_to_string(&nodes).unwrap(),
        "[Proxy]\nExample = direct\n"
    );
    let keys = directory.join("Keys.dconf");
    let key_raw = "Mock = type=p12,base64=bW9jaw==,password=mock-secret\n";
    std::fs::write(&keys, format!("[Keystore]\n{key_raw}")).unwrap();
    let keystore_profile = directory.join("Keystore.conf");
    std::fs::write(
        &keystore_profile,
        "[Keystore]\n#!include Keys.dconf\n[MITM]\nca-keystore-name = Mock\n",
    )
    .unwrap();
    let key_plan = request(
        &json!({"command":"plan_file_keystore_rename", "path":keystore_profile,
        "source_path":keys, "line":2, "expected_raw_line":key_raw, "name":"Renamed"})
        .to_string(),
    )
    .unwrap();
    assert_eq!(key_plan["declarations_changed"], 1);
    assert_eq!(key_plan["references_changed"], 1);
    assert_eq!(
        std::fs::read_to_string(keys).unwrap(),
        format!("[Keystore]\n{key_raw}")
    );
    std::fs::write(&nodes, "[Proxy]\nOther = direct\n").unwrap();
    assert!(
        !request(&input).unwrap()["errors"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}

#[test]
fn mitm_composite_views_preserve_first_section_and_conditional_entries() {
    let directory = std::env::temp_dir().join(format!(
        "spike-mitm-view-{}-{}",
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
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(directory.clone());
    let path = directory.join("Example.conf");
    std::fs::write(
        &path,
        "[MITM]\n#!include First.dconf, Second.dconf\n[MITM]\nh2 = true\n",
    )
    .unwrap();
    std::fs::write(
        directory.join("First.dconf"),
        "[MITM]\nh2 = false #!MACOS-ONLY\n",
    )
    .unwrap();
    std::fs::write(
        directory.join("Second.dconf"),
        "[MITM]\nhostname = *.example.test\n",
    )
    .unwrap();
    let result = request(
        &json!({"command":"file_section_source", "path":path, "section":"MITM"}).to_string(),
    )
    .unwrap();
    assert_eq!(
        result["source"],
        "[MITM]\nh2 = false #!MACOS-ONLY\nhostname = *.example.test\n[MITM]\nh2 = true\n"
    );
    let configuration = request(
        &json!({"command":"mitm_source_configuration", "source":result["source"]}).to_string(),
    )
    .unwrap();
    assert_eq!(configuration["settings"]["h2"], false);
    assert_eq!(configuration["hostnames"], json!(["*.example.test"]));
}

#[test]
fn large_keystore_material_survives_the_complete_editor_request_cycle() {
    let encoded = "A".repeat(1400000);
    let source = format!(
        "[Keystore]\nMock = type=p12,base64={encoded},password=mock-secret\n[MITM]\nca-keystore-name=Mock\n"
    );
    let info = request(&json!({"command":"document_info","source":source}).to_string()).unwrap();
    assert_eq!(info["syntax_valid"], true);
    let entries =
        request(&json!({"command":"keystore_entries","source":source}).to_string()).unwrap();
    let definition = entries["entries"][0]["definition"].clone();
    let values =
        request(&json!({"command":"keystore_form_values","definition":definition}).to_string())
            .unwrap();
    assert_eq!(values["base64"].as_str().unwrap().len(), encoded.len());
    let updated = request(&json!({"command":"update_keystore_fields","definition":definition,"changes":{"password":"mock-new"}}).to_string()).unwrap();
    let result = request(&json!({"command":"edit_keystore_entry","source":source,"mutation":{"operation":"update","line":2,"expected_raw_line":entries["entries"][0]["raw_line"],"definition":updated}}).to_string()).unwrap();
    assert!(request(&json!({"command":"validate_section_edit","section":"Keystore","original":source,"source":result["source"]}).to_string()).is_ok());
    let oversized = "#".repeat(8 * 1024 * 1024 + 1);
    assert!(request(&json!({"command":"document_info","source":oversized}).to_string()).is_err());
}

#[test]
fn keystore_requests_preserve_private_declarations_and_validate_references() {
    let source = "[Keystore]\nMock = base64=bW9jaw==,password=mock-secret #!MACOS-ONLY # keep\n[MITM]\nca-keystore-name = mock\n";
    let entries =
        request(&json!({"command":"keystore_entries","source":source}).to_string()).unwrap();
    assert_eq!(entries["entries"][0]["kind"], "p12");
    let definition = request(r#"{"command":"parse_keystore_definition","body":"type=p12,base64=bW9jaw==,password=mock-new"}"#).unwrap();
    let result = request(&json!({"command":"edit_keystore_entry","source":source,"mutation":{"operation":"update","line":2,"expected_raw_line":entries["entries"][0]["raw_line"],"definition":definition}}).to_string()).unwrap();
    assert!(
        result["source"]
            .as_str()
            .unwrap()
            .contains("#!MACOS-ONLY # keep")
    );
    assert!(request(&json!({"command":"validate_section_edit","section":"Keystore","original":source,"source":result["source"]}).to_string()).is_ok());
    assert!(request(&json!({"command":"validate_section_edit","section":"Keystore","original":source,"source":"[Keystore]\nMock = base64=bW9jaw==\n[MITM]\nca-keystore-name = other\n"}).to_string()).is_err());
    let directory =
        std::env::temp_dir().join(format!("spike-keystore-editor-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let path = directory.join("Mock.conf");
    std::fs::write(&path, source).unwrap();
    assert!(
        request(&json!({"command":"file_errors","path":path}).to_string()).unwrap()["errors"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    std::fs::write(
        &path,
        source.replace(
            "Mock = base64=bW9jaw==,password=mock-secret #!MACOS-ONLY # keep\n",
            "",
        ),
    )
    .unwrap();
    assert_eq!(
        request(&json!({"command":"file_errors","path":path}).to_string()).unwrap()["errors"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    std::fs::write(
        &path,
        "[Keystore]\nMock = base64=bW9jaw==\n[Keystore]\nOther = base64=bW9jaw==\n",
    )
    .unwrap();
    let view = request(
        &json!({"command":"file_section_source","path":path,"section":"Keystore"}).to_string(),
    )
    .unwrap();
    assert_eq!(
        view["source"]
            .as_str()
            .unwrap()
            .matches("[Keystore]")
            .count(),
        2
    );
    std::fs::remove_dir_all(directory).unwrap();
}

#[test]
fn rewrite_form_requests_expose_fields_and_validate_serialization() {
    for (section, body) in [
        ("IP Rewrite", "2001:db8::/32 = drop"),
        (
            "URL Rewrite",
            "^https://example.test https://other.example.test 307",
        ),
        (
            "Header Rewrite",
            "http-response ^https://example.test header-replace Server Mock",
        ),
        (
            "Body Rewrite",
            "http-response ^https://example.test old new next last",
        ),
        (
            "Map Local",
            "^https://example.test data-type=text data=first data=last status-code=503",
        ),
        (
            "Port Forwarding",
            "127.0.0.1:12345 example.test:443 policy=Mock",
        ),
    ] {
        let schema =
            request(&json!({"command":"rewrite_form_schema", "section":section}).to_string())
                .unwrap();
        assert!(!schema["fields"].as_array().unwrap().is_empty());
        let definition = request(
            &json!({"command":"parse_rewrite_form", "section":section, "body":body}).to_string(),
        )
        .unwrap();
        let encoded = request(&json!({"command":"serialize_rewrite_form", "section":section, "definition":definition}).to_string()).unwrap();
        let decoded = request(
            &json!({"command":"parse_rewrite_form", "section":section, "body":encoded["body"]})
                .to_string(),
        )
        .unwrap();
        assert_eq!(decoded, definition);
    }
    let mut definition =
        request(r#"{"command":"new_rewrite_form","section":"URL Rewrite"}"#).unwrap();
    definition["values"]["mode"] = json!("reject");
    definition["values"]["url_pattern"] = json!("^https://example.test");
    let encoded = request(&json!({"command":"serialize_rewrite_form", "section":"URL Rewrite", "definition":definition}).to_string()).unwrap();
    assert_eq!(encoded["body"], "^https://example.test _ reject");
    definition["values"]["extra"] = json!("injected");
    assert!(request(&json!({"command":"serialize_rewrite_form", "section":"URL Rewrite", "definition":definition}).to_string()).is_err());
}

#[test]
fn rewrite_composite_source_views_preserve_include_order_and_repeated_blocks() {
    let directory = std::env::temp_dir().join(format!(
        "spike-rewrite-view-{}-{}",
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
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(directory.clone());
    let root = directory.join("Example.conf");
    for section in spike_core::profile::REWRITE_EDITOR_SECTIONS {
        std::fs::write(
            &root,
            format!("[{section}]\nfirst\n#!include Extra.dconf\n[{section}]\nlast #!MACOS-ONLY\n"),
        )
        .unwrap();
        std::fs::write(
            directory.join("Extra.dconf"),
            format!("[{section}]\nmiddle\n"),
        )
        .unwrap();
        let result = request(
            &json!({"command":"file_section_source", "path":root, "section":section}).to_string(),
        )
        .unwrap();
        let source = result["source"].as_str().unwrap();
        let entries = spike_core::profile::rewrite_profile_entries(source, section).unwrap();
        assert_eq!(
            entries
                .iter()
                .map(|entry| entry.body.as_str())
                .collect::<Vec<_>>(),
            ["first", "middle", "last"]
        );
        assert_ne!(entries[0].section_line, entries[2].section_line);
        assert_eq!(entries[2].requirement.as_deref(), Some("#!MACOS-ONLY"));
    }
}

#[test]
fn ip_rewrite_requests_preserve_annotations_and_use_the_shared_address_grammar() {
    let source = "[IP Rewrite]\r\n192.0.2.1 = reflect #!IOS-ONLY # keep\r\n203.0.113.0/24 = drop\r\n[Rule]\r\nFINAL,DIRECT";
    let entries = request(
        &json!({"command":"rewrite_entries","section":"IP Rewrite","source":source}).to_string(),
    )
    .unwrap();
    let entry = &entries["entries"][0];
    assert_eq!(entry["requirement"], "#!IOS-ONLY");
    assert!(entry["error"].is_null());
    let changed = request(&json!({"command":"edit_rewrite_entry","source":source,"section":"IP Rewrite","mutation":{"operation":"update","line":entry["line"],"expected_raw_line":entry["raw_line"],"body":"2001:db8::/32 = reject"}}).to_string()).unwrap();
    assert_eq!(
        changed["source"],
        source.replace("192.0.2.1 = reflect", "2001:db8::/32 = reject")
    );
    request(&json!({"command":"validate_section_edit","section":"IP Rewrite","original":source,"source":changed["source"]}).to_string()).unwrap();
    assert!(request(&json!({"command":"validate_section_edit","section":"IP Rewrite","original":source,"source":changed["source"].as_str().unwrap().replace("FINAL,DIRECT", "FINAL,REJECT")}).to_string()).is_err());
    assert!(request(&json!({"command":"validate_section_edit","section":"IP Rewrite","arg":"unexpected","original":source,"source":changed["source"]}).to_string()).is_err());
    for body in [
        "192.0.2.1/33 = drop",
        "2001:db8::/129 = reject",
        "192.0.2.1 = pass",
        "192.0.2.1 = reflect #!MACOS-ONLY",
    ] {
        assert!(
            request(
                &json!({"command":"validate_rewrite_body","section":"IP Rewrite","body":body})
                    .to_string()
            )
            .is_err()
        );
    }
    let schema = request(r#"{"command":"rewrite_form_schema","section":"IP Rewrite"}"#).unwrap();
    assert_eq!(
        schema["fields"][1]["choices"],
        json!(["reflect", "reject", "drop"])
    );
}

#[test]
fn rewrite_entries_expose_comments_and_disabled_declarations() {
    let source = "[URL Rewrite]\n^https://example.test/a _ reject # note\n# ^https://example.test/off _ reject\n# legacy\n[Rule]\nFINAL,DIRECT\n";
    let listed = request(
        &json!({"command":"rewrite_entries","source":source,"section":"URL Rewrite"}).to_string(),
    )
    .unwrap();
    let entries = listed["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["comment"], "note");
    assert_eq!(entries[0]["comment_delimiter"], "#");
    assert_eq!(entries[0]["disabled"], false);

    let listed = request(
        &json!({"command":"rewrite_entries","source":source,"section":"URL Rewrite","include_disabled":true})
            .to_string(),
    )
    .unwrap();
    let entries = listed["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 2, "{entries:?}");
    let off = &entries[1];
    assert_eq!(off["disabled"], true);
    assert_eq!(off["body"], "^https://example.test/off _ reject");
    assert!(off["comment"].is_null());
    assert!(off["comment_delimiter"].is_null());

    let edit = |mutation: serde_json::Value| {
        request(&json!({"command":"edit_rewrite_entry","source":source,"section":"URL Rewrite","mutation":mutation}).to_string())
    };
    let entry = &entries[0];
    assert_eq!(
        edit(json!({"operation":"update","line":entry["line"],"expected_raw_line":entry["raw_line"],"body":entry["body"],"comment":"changed"})).unwrap()["source"],
        source.replace("# note", "// changed")
    );
    assert_eq!(
        edit(json!({"operation":"update","line":entry["line"],"expected_raw_line":entry["raw_line"],"body":entry["body"],"comment":null})).unwrap()["source"],
        source
    );
    assert_eq!(
        edit(json!({"operation":"update","line":entry["line"],"expected_raw_line":entry["raw_line"],"body":entry["body"],"comment":""})).unwrap()["source"],
        source.replace(" # note", "")
    );
    assert!(
        edit(json!({"operation":"add","body":"^https://example.test/b _ reject","comment":"new"}))
            .unwrap()["source"]
            .as_str()
            .unwrap()
            .contains("^https://example.test/b _ reject // new\n")
    );
    assert_eq!(
        edit(json!({"operation":"set_enabled","line":off["line"],"expected_raw_line":off["raw_line"],"enabled":true})).unwrap()["source"],
        source.replace("# ^https://example.test/off", "^https://example.test/off")
    );
    // Prose comments are not offered and cannot be restored as rules.
    assert!(
        edit(json!({"operation":"set_enabled","line":4,"expected_raw_line":"# legacy\n","enabled":true}))
            .is_err()
    );
}

#[test]
fn rewrite_requests_use_engine_grammar_and_guard_physical_declarations() {
    let source = "[URL Rewrite]\r\n  ^https://example.test/old _ reject #!MACOS-ONLY # keep\r\n[Rule]\r\nFINAL,DIRECT";
    let entries = request(
        &json!({"command":"rewrite_entries", "source":source, "section":"URL Rewrite"}).to_string(),
    )
    .unwrap();
    let entry = &entries["entries"][0];
    assert_eq!(entry["requirement"], "#!MACOS-ONLY");
    assert!(entry["error"].is_null());
    let edit = |mutation| {
        request(&json!({"command":"edit_rewrite_entry", "source":source, "section":"URL Rewrite", "mutation":mutation}).to_string())
    };
    let update = json!({"operation":"update", "line":entry["line"], "expected_raw_line":entry["raw_line"], "body":"^https://example.test/new _ reject"});
    assert_eq!(
        edit(update).unwrap()["source"],
        source.replace("/old", "/new")
    );
    assert!(edit(json!({"operation":"delete", "line":2, "expected_raw_line":"stale"})).is_err());
    assert!(edit(json!({"operation":"add", "body":"^https://example.test"})).is_err());
    assert!(edit(json!({"operation":"move", "line":2, "expected_raw_line":entry["raw_line"], "direction":0})).is_err());
    assert!(request(&json!({"command":"validate_rewrite_body", "section":"Map Local", "body":"^https://example.test data-type=file data=https://example.test/mock.json"}).to_string()).is_ok());
    assert!(request(&json!({"command":"validate_rewrite_body", "section":"Port Forwarding", "body":"127.0.0.1:12345 example.test:443 policy=Mock"}).to_string()).is_ok());
    let config = request(&json!({"command":"rewrite_source_configuration", "source":"[General]\nhttp-rewrite-enabled = true\nhttp-rewrite-enabled = false #!MACOS-ONLY\n"}).to_string()).unwrap();
    assert_eq!(config["enabled"], false);
}

#[test]
fn file_mitm_ca_material_resolves_local_keystore_without_inline_fallback() {
    let directory = std::env::temp_dir().join(format!(
        "spike-ca-editor-{}-{}",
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
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(directory.clone());
    let path = directory.join("Example.conf");
    std::fs::write(
        &path,
        "[MITM]\n#!include CA.dconf\n[Keystore]\n#!include Keys.dconf\n",
    )
    .unwrap();
    std::fs::write(directory.join("CA.dconf"), "[MITM]\nca-keystore-name = mock-ca\nca-p12 = inline-mock\nca-passphrase = inline-password\n").unwrap();
    let keys = directory.join("Keys.dconf");
    std::fs::write(
        &keys,
        "[Keystore]\nMOCK-CA = type=p12,base64=bW9jaw==,password=mock-secret\n",
    )
    .unwrap();
    let input = json!({"command":"file_mitm_ca_material", "path":path}).to_string();
    let result = request(&input).unwrap();
    assert_eq!(
        result["material"],
        json!({"encoded":"bW9jaw==", "password":"mock-secret"})
    );
    std::fs::write(
        &keys,
        "[Keystore]\nMOCK-CA = type=openssh-private-key,base64=bW9jaw==\n",
    )
    .unwrap();
    assert!(request(&input).is_err());
    std::fs::write(
        &keys,
        "[Keystore]\nother = type=p12,base64=bW9jaw==,password=mock-secret\n",
    )
    .unwrap();
    assert!(request(&input).is_err());
    std::fs::write(&path, "[MITM]\nca-p12 = bW9jay1pbmxpbmU=\nca-passphrase = mock-inline\n[MITM]\nca-keystore-name = missing\n").unwrap();
    assert_eq!(
        request(&input).unwrap()["material"]["password"],
        "mock-inline"
    );
    std::fs::write(&path, "[MITM]\nhostname = *.example.test\n").unwrap();
    assert!(request(&input).unwrap()["material"].is_null());
    std::fs::write(&path, "[MITM]\nca-p12 = bW9jay1pbmxpbmU=\nca-passphrase = mock-inline\n#!include https://example.test/ca.conf\n").unwrap();
    assert!(request(&input).is_err());
    let material = spike_core::runtime::MitmCaMaterial {
        encoded: "mock-encoded".into(),
        password: "mock-secret".into(),
    };
    let debug = format!("{material:?}");
    assert!(!debug.contains("mock-encoded"));
    assert!(!debug.contains("mock-secret"));
}

#[test]
fn generated_mitm_ca_round_trips_through_inspection() {
    let generated = request(r#"{"command":"generate_mitm_ca"}"#).unwrap();
    let inspected = request(
        &json!({"command":"inspect_mitm_ca", "material":generated["material"]}).to_string(),
    )
    .unwrap();
    assert_eq!(inspected["certificate"], generated["certificate"]);
    assert!(
        request(
            &json!({"command":"inspect_mitm_ca", "material":{
                "encoded":generated["material"]["encoded"], "password":"mock-pass"}})
            .to_string(),
        )
        .is_err()
    );
}

#[test]
fn mitm_source_configuration_shares_runtime_defaults_and_value_precedence() {
    let result = request(&json!({"command":"mitm_source_configuration", "source":
        "[MITM]\nh2 = on\nH2 = false #!MACOS-ONLY\nhostname = *.example.test, api.example.test // keep\nhostname-disabled = api.example.test\nca-passphrase = mock-secret\n"}).to_string()).unwrap();
    assert_eq!(result["settings"]["h2"], false);
    assert_eq!(result["settings"]["enabled"], true);
    assert_eq!(result["settings"]["auto_quic_block"], true);
    assert_eq!(result["settings"]["ca_passphrase"], "mock-secret");
    assert_eq!(
        result["hostnames"],
        json!(["*.example.test", "api.example.test"])
    );
    assert_eq!(result["disabled_hostnames"], json!(["api.example.test"]));
    let result = request(
        &json!({"command":"mitm_source_configuration", "source":"[Rule]\nFINAL,DIRECT"})
            .to_string(),
    )
    .unwrap();
    assert!(result["settings"].is_null());
}

#[test]
fn wireguard_block_requests_keep_edits_scoped_and_reject_mixed_forms() {
    let source =
        "[WireGuard shared] # first\r\nmtu = 1280\r\n[WireGuard shared] # second\r\nmtu = 1400\r\n";
    let read = request(
        &json!({"command":"wireguard_blocks", "source":source, "name":"shared", "fragment":true})
            .to_string(),
    )
    .unwrap();
    assert_eq!(read["blocks"].as_array().unwrap().len(), 2);
    assert_eq!(read["blocks"][1]["header_line"], 3);
    assert!(read["blocks"][0].get("start").is_none());
    let mut update = json!({"command":"update_wireguard_source", "source":source, "name":"shared", "fragment":true, "changes":[], "declarations":[], "blocks":[{
        "header_line":3, "expected_header_raw":read["blocks"][1]["header_raw"], "changes":[{"key":"mtu", "expected_value":"1400", "value":"1420"}], "declarations":[]
    }]});
    assert_eq!(
        request(&update.to_string()).unwrap()["source"],
        source.replace("1400", "1420")
    );
    update["changes"] = json!([{"key":"mtu", "expected_value":"1280", "value":"1300"}]);
    assert!(request(&update.to_string()).is_err());
    update["changes"] = json!([]);
    update["blocks"][0]["source"] = json!("client-supplied-source");
    assert!(request(&update.to_string()).is_err());
}

#[test]
fn wireguard_form_requests_validate_runtime_parameters_and_keep_source_boundaries() {
    let detached = "[WireGuard test]\nmtu = 1280\n#!include https://nodes.example.test/tunnel\n";
    assert!(
        request(
            &json!({"command":"wireguard_entries","source":detached,"name":"test"}).to_string()
        )
        .is_err()
    );
    let fragment = request(
        &json!({"command":"wireguard_entries","source":detached,"name":"test","fragment":true})
            .to_string(),
    )
    .unwrap();
    assert_eq!(fragment["entries"].as_array().unwrap().len(), 1);
    let key = "01".repeat(32);
    let source = format!(
        "[WireGuard first]\r\nmtu = 1200\r\n[WireGuard test]\r\nprivate-key = {key}\r\nself-ip = 192.0.2.2\r\nmtu = 1280 # keep\r\npeer = (public-key={key},allowed-ips=192.0.2.0/24,endpoint=wg.example.test:51820) #!MACOS-ONLY\r\n[Rule]\r\nFINAL,DIRECT"
    );
    let schema = request(r#"{"command":"wireguard_schema"}"#).unwrap();
    assert_eq!(schema["fields"][0]["sensitive"], true);
    assert!(
        schema["peer_fields"]
            .as_array()
            .unwrap()
            .iter()
            .any(|field| field["key"] == "preshared-key" && field["sensitive"] == true)
    );
    let entries =
        request(&json!({"command":"wireguard_entries","source":source,"name":"test"}).to_string())
            .unwrap();
    assert_eq!(entries["entries"].as_array().unwrap().len(), 4);
    let peer = entries["entries"][3]["value"].as_str().unwrap();
    let peers =
        request(&json!({"command":"parse_wireguard_peers","value":peer}).to_string()).unwrap();
    let serialized =
        request(&json!({"command":"serialize_wireguard_peers","peers":peers["peers"]}).to_string())
            .unwrap();
    assert_eq!(
        request(
            &json!({"command":"parse_wireguard_peers","value":serialized["value"]}).to_string()
        )
        .unwrap(),
        peers
    );
    let change = json!({"key":"mtu","expected_value":"1280","value":"1300"});
    let update = json!({"command":"update_wireguard_source","source":source,"name":"test","changes":[change],"declarations":[]});
    let updated = request(&update.to_string()).unwrap()["source"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(updated, source.replacen("1280", "1300", 1));
    let boundary = json!({"command":"validate_section_edit","original":source,"source":updated,"section":"WireGuard","arg":"test"});
    request(&boundary.to_string()).unwrap();
    let mut tampered = boundary.clone();
    tampered["source"] = json!(updated.replace("mtu = 1200", "mtu = 1100"));
    assert!(request(&tampered.to_string()).is_err());
    let mut invalid = update.clone();
    invalid["changes"][0]["value"] = json!("mock-secret");
    let error = request(&invalid.to_string()).unwrap_err().to_string();
    assert!(!error.contains("mock-secret"));
    let mut stale = update;
    stale["changes"][0]["expected_value"] = json!("1200");
    assert!(request(&stale.to_string()).is_err());
}

#[test]
fn wireguard_named_source_view_selects_exact_detached_section() {
    let directory = std::env::temp_dir().join(format!(
        "spike-wireguard-editor-{}-{}",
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
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(directory.clone());
    let root = directory.join("profile.conf");
    let detached = directory.join("wireguard.conf");
    let fragment = "[WireGuard second]\nmtu = 1280\n";
    let update = json!({"command":"update_wireguard_source","source":fragment,"name":"second","changes":[{"key":"mtu","expected_value":"1280","value":"1300"}],"declarations":[],"fragment":true});
    let result = request(&update.to_string()).unwrap();
    assert_eq!(result["source"], fragment.replace("1280", "1300"));
    let mut complete = update;
    complete["fragment"] = json!(false);
    assert!(request(&complete.to_string()).is_err());
    let key = "01".repeat(32);
    std::fs::write(&root, format!("[WireGuard second]\nprivate-key = {key}\nself-ip = 192.0.2.2\n#!include wireguard.conf\n")).unwrap();
    std::fs::write(&detached, format!("[WireGuard second]\npeer = (public-key={key},allowed-ips=192.0.2.0/24,endpoint=wg.example.test:51820)\n")).unwrap();
    let validate = json!({"command":"validate_wireguard_file","path":root,"name":"second"});
    assert_eq!(request(&validate.to_string()).unwrap()["valid"], true);
    std::fs::write(&detached, fragment).unwrap();
    assert!(request(&validate.to_string()).is_err());
    std::fs::write(&root, "[WireGuard first]\nmtu = 1200\n[WireGuard second]\n#!include wireguard.conf\n[Rule]\nFINAL,DIRECT\n").unwrap();
    std::fs::write(&detached, "[WireGuard second]\nmtu = 1280 #!MACOS-ONLY\n").unwrap();
    let result = request(
        &json!({"command":"file_section_source","path":root,"section":"WireGuard","arg":"second"})
            .to_string(),
    )
    .unwrap();
    assert_eq!(
        result["source"],
        "[WireGuard second]\nmtu = 1280 #!MACOS-ONLY\n"
    );
    let metadata = request(
        &json!({"command":"document_info","source":std::fs::read_to_string(&root).unwrap()})
            .to_string(),
    )
    .unwrap();
    assert_eq!(metadata["sections"][0]["arg"], "first");
    assert_eq!(metadata["sections"][1]["arg"], "second");
    assert!(
        request(
            &json!({"command":"file_section_source","path":root,"section":"WireGuard"}).to_string()
        )
        .is_err()
    );
}

#[test]
fn first_named_section_preserves_comment_only_sources() {
    for source in ["", "# keep", "# keep\r\n", "# keep\n"] {
        let change = json!({"key":"mtu","expected_value":"","value":"1280"});
        let changes =
            serde_json::from_value::<Vec<spike_core::profile::ProfileValueChange>>(json!([change]))
                .unwrap();
        let updated =
            spike_core::profile::update_wireguard_profile_values(source, "new", &changes).unwrap();
        request(&json!({"command":"validate_section_edit","original":source,"source":updated,"section":"WireGuard","arg":"new"}).to_string()).unwrap();
        assert!(updated.starts_with(source));
        let tampered = updated.replacen("# keep", "# changed", 1);
        if !source.is_empty() {
            assert!(request(&json!({"command":"validate_section_edit","original":source,"source":tampered,"section":"WireGuard","arg":"new"}).to_string()).is_err());
        }
    }
}

#[test]
fn mitm_source_requests_preserve_annotations_and_mask_sensitive_schema_fields() {
    let schema = request(r#"{"command":"mitm_schema"}"#).unwrap();
    let fields = schema["fields"].as_array().unwrap();
    assert_eq!(fields.len(), spike_core::profile::MITM_EDITOR_KEYS.len());
    for key in ["ca-p12", "ca-passphrase"] {
        assert_eq!(
            fields.iter().find(|field| field["key"] == key).unwrap()["sensitive"],
            true
        );
    }
    let source = "[MITM]\r\nh2 = false #!MACOS-ONLY\r\nhostname = *.example.test // keep\r\n";
    let entries = request(&json!({"command":"mitm_entries", "source":source}).to_string()).unwrap();
    assert_eq!(entries["entries"][0]["requirement"], "#!MACOS-ONLY");
    let input = json!({"command":"update_mitm_entry_values", "source":source,
        "changes":[{"line":2,"expected_raw_line":"h2 = false #!MACOS-ONLY\r\n","value":"true"}]});
    assert_eq!(
        request(&input.to_string()).unwrap()["source"],
        source.replace("false", "true")
    );
    let input = json!({"command":"update_mitm_values", "source":source,
        "changes":[{"key":"hostname","expected_value":"*.example.test","value":"api.example.test"}]});
    assert_eq!(
        request(&input.to_string()).unwrap()["source"],
        source.replace("*.example.test", "api.example.test")
    );
    let input = json!({"command":"update_mitm_values", "source":source,
        "changes":[{"key":"h2","expected_value":"false","value":"true"}]});
    assert!(request(&input.to_string()).is_err());
}

#[test]
fn general_source_requests_preserve_comments_and_guard_changed_values() {
    let source = "[General]\r\nDNS-Server = system # keep\r\n[Rule]\r\nFINAL,DIRECT";
    let entries =
        request(&json!({ "command": "general_entries", "source": source }).to_string()).unwrap();
    assert_eq!(entries["entries"][0]["value"], "system");
    assert_eq!(
        entries["entries"][0]["raw_line"],
        "DNS-Server = system # keep\r\n"
    );
    let change = json!({ "key": "dns-server", "expected_value": "system", "value": "192.0.2.53" });
    let mut input =
        json!({ "command": "update_general_values", "source": source, "changes": [change] });
    assert_eq!(
        request(&input.to_string()).unwrap()["source"],
        source.replace("system", "192.0.2.53")
    );
    input["changes"][0]["expected_value"] = json!("changed");
    assert!(request(&input.to_string()).is_err());
}

#[test]
fn general_listener_lists_validate_and_preserve_physical_source() {
    let source = "[General]\r\nHTTP-Listen = 127.0.0.1:18080 # keep\r\nsocks5-listen = [::1]:18081 #!MACOS-ONLY\r\n[Rule]\r\nFINAL,DIRECT";
    let value = "127.0.0.1:18080,[::1]:18082";
    assert!(request(&json!({"command":"validate_general_values", "source":source, "values":{"http-listen":value}}).to_string()).is_ok());
    let result = request(
        &json!({"command":"update_general_values", "source":source,
        "changes":[{"key":"http-listen", "expected_value":"127.0.0.1:18080", "value":value}]})
        .to_string(),
    )
    .unwrap();
    assert_eq!(result["source"], source.replace("127.0.0.1:18080", value));
    for invalid in [
        "127.0.0.1:18080,",
        "127.0.0.1:18080,proxy.example.test:18081",
        "mock-secret@proxy.example.test:18080",
    ] {
        let error = request(
            &json!({"command":"validate_general_values", "source":source,
            "values":{"http-listen":invalid}})
            .to_string(),
        )
        .unwrap_err()
        .to_string();
        assert!(!error.contains("mock-secret"));
    }
    assert!(
        request(
            &json!({"command":"validate_general_values", "source":source,
        "values":{"socks5-listen":"[::1]:18081,127.0.0.1:18083"}})
            .to_string()
        )
        .is_err()
    );
}

#[test]
fn general_entry_requests_update_one_conditional_declaration() {
    let source = "[General]\nipv6 = false #!MACOS-ONLY\nipv6 = false #!IOS-ONLY\n";
    let mut input = json!({"command": "update_general_entry_values", "source": source,
        "changes": [{"line": 3, "expected_raw_line": "ipv6 = false #!IOS-ONLY\n", "value": "true"}]});
    assert_eq!(
        request(&input.to_string()).unwrap()["source"],
        source.replace("false #!IOS-ONLY", "true #!IOS-ONLY")
    );
    input["changes"][0]["line"] = json!(2);
    assert!(request(&input.to_string()).is_err());
}

#[test]
fn general_form_validation_preserves_conditional_and_repeated_declarations() {
    for source in [
        "[General]\nipv6 = false #!MACOS-ONLY\n",
        "[General]\n#!REQUIREMENT CORE_VERSION>=22 ipv6 = false\n",
        "[General]\nipv6 = false\nIPV6 = true\n",
    ] {
        assert!(request(&json!({ "command": "validate_general_values", "source": source, "values": {"ipv6":"true"} }).to_string()).is_err());
        assert!(request(&json!({ "command": "validate_general_values", "source": source, "values": {"loglevel":"info"} }).to_string()).is_ok());
    }
}

#[test]
fn general_service_preview_returns_source_feedback_without_credentials() {
    let input = json!({ "command": "general_service_preview", "source": "[General]\nhttp-api=mock-secret@6159\nexternal-controller-access=mock-controller@6170\nhttp-api-web-dashboard=true\n" });
    let result = request(&input.to_string()).unwrap();
    assert_eq!(
        result,
        json!({"state":"ready", "listener_source":"http-api", "notices":["http_api_overrides_controller"]})
    );
    assert!(!result.to_string().contains("mock-secret"));
    for (source, expected) in [
        (
            "[General]\nhttp-api-tls=true\nhttp-api-web-dashboard=true\n",
            json!({"state":"ready", "listener_source":null, "notices":["dashboard_needs_listener", "tls_needs_listener"]}),
        ),
        (
            "[General]\n#!include https://config.example.test/mock-secret\n",
            json!({"state":"needs_sources", "listener_source":null, "notices":[]}),
        ),
        (
            "[General]\nhttp-api=mock-secret@invalid\n",
            json!({"state":"invalid_values", "listener_source":null, "notices":[]}),
        ),
        (
            "[General]\nhttp-api=6159 #!MACOS-ONLY\n",
            json!({"state":"needs_declarations", "listener_source":null, "notices":[]}),
        ),
    ] {
        assert_eq!(
            request(&json!({"command":"general_service_preview", "source":source}).to_string())
                .unwrap(),
            expected
        );
    }
    let error =
        request(&json!({"command":"general_service_preview", "source":"mock-secret"}).to_string())
            .unwrap_err()
            .to_string();
    assert!(!error.contains("mock-secret"));
    assert!(
        request(
            &json!({"command":"general_service_preview", "source":"", "unexpected":true})
                .to_string()
        )
        .is_err()
    );
}

#[test]
fn general_listener_migration_is_a_source_only_roundtrip() {
    let result = request(&json!({"command":"migrate_general_proxy_listeners", "source":"[General]\nhttp-port=18080 # keep\n", "mixed_port_override":18081}).to_string()).unwrap();
    assert_eq!(result["source"], "[General]\n# keep\nhttp-listen = 18080\n");
    let source = "[General]\ninterface=127.0.0.1\nport=18080\n";
    let result =
        request(&json!({"command":"migrate_general_proxy_listeners", "source":source}).to_string())
            .unwrap();
    assert_eq!(
        result["source"],
        "[General]\nhttp-listen = 127.0.0.1:18080\n"
    );
    assert!(request(&json!({"command":"migrate_general_proxy_listeners", "source":source, "unexpected":true}).to_string()).is_err());
    let source = "[General]\ninterface=127.0.0.2\nport=18080\n";
    let result = request(&json!({"command":"migrate_general_proxy_listeners", "source":source, "mixed_port_override":18081}).to_string()).unwrap();
    assert_eq!(result["source"], source);
    let result =
        request(&json!({"command":"migrate_general_proxy_listeners", "source":source}).to_string())
            .unwrap();
    assert_ne!(result["source"], source);
}

#[test]
fn general_service_preview_reports_public_proxy_access_without_credentials() {
    let result = request(&json!({"command":"general_service_preview", "source":
        "[General]\nhttp-api=mock-secret@6159\nhttp-listen=0.0.0.0:18080\nwifi-access-http-auth=mock-user:mock-password\n"
    }).to_string()).unwrap();
    assert_eq!(
        result,
        json!({"state":"ready", "listener_source":"http-api", "notices":["public_proxy_needs_access_guard"]})
    );
    assert!(!result.to_string().contains("mock-"));
}

#[test]
fn proxy_listener_editor_roundtrips_physical_entries() {
    for protocol in ["HTTP", "SOCKS5"] {
        let baseline = " 127.0.0.1, [::0001]:18080 , 18081,127.0.0.1 ";
        let parsed = request(
            &json!({"command":"proxy_listen_entries", "protocol":protocol, "value":baseline})
                .to_string(),
        )
        .unwrap();
        assert_eq!(
            parsed["addresses"],
            json!(["127.0.0.1", "[::0001]:18080", "18081", "127.0.0.1"])
        );
        let unchanged = request(&json!({"command":"serialize_proxy_listen_entries", "protocol":protocol, "baseline":baseline, "addresses":parsed["addresses"]}).to_string()).unwrap();
        assert_eq!(unchanged["value"], baseline);
        let empty = request(
            &json!({"command":"proxy_listen_entries", "protocol":protocol, "value":""}).to_string(),
        )
        .unwrap();
        assert_eq!(empty["addresses"], json!([]));
        let removed = request(&json!({"command":"serialize_proxy_listen_entries", "protocol":protocol, "baseline":baseline, "addresses":[]}).to_string()).unwrap();
        assert_eq!(removed["value"], "");
    }
}

#[test]
fn proxy_listener_editor_rejects_invalid_rows_without_echoing_input() {
    for address in [
        "",
        "127.0.0.1,127.0.0.2",
        "127.0.0.1\n",
        "proxy.example.test",
        "mock-secret@127.0.0.1",
    ] {
        let error = request(&json!({"command":"serialize_proxy_listen_entries", "protocol":"HTTP", "baseline":"", "addresses":[address]}).to_string()).unwrap_err().to_string();
        assert!(!error.contains("mock-secret"));
        assert!(!error.contains("proxy.example.test"));
    }
    for input in [
        json!({"command":"proxy_listen_entries", "protocol":"HTTP", "value":"127.0.0.1,"}),
        json!({"command":"proxy_listen_entries", "protocol":"HTTP", "value":"", "unexpected":true}),
        json!({"command":"proxy_listen_entries", "protocol":"http", "value":""}),
    ] {
        assert!(request(&input.to_string()).is_err());
    }
}

#[test]
fn proxy_listener_remote_access_updates_only_physical_endpoints() {
    let state = request(&json!({"command":"proxy_listener_remote_access", "protocol":"HTTP", "value":"mock-secret@127.0.0.1:18080"}).to_string()).unwrap();
    assert_eq!(state, json!({"state":"disabled"}));
    for protocol in ["HTTP", "SOCKS5"] {
        let baseline = "127.0.0.2:18080, [::1]";
        assert_eq!(request(&json!({"command":"proxy_listener_remote_access", "protocol":protocol, "value":baseline}).to_string()).unwrap()["state"], "disabled");
        let updated = request(&json!({"command":"set_proxy_listener_remote_access", "protocol":protocol, "baseline":baseline, "enabled":true}).to_string()).unwrap();
        assert_eq!(updated["value"], "0.0.0.0:18080, [::]");
        assert_eq!(request(&json!({"command":"proxy_listener_remote_access", "protocol":protocol, "value":updated["value"]}).to_string()).unwrap()["state"], "enabled");
        assert_eq!(request(&json!({"command":"set_proxy_listener_remote_access", "protocol":protocol, "baseline":"", "enabled":true}).to_string()).unwrap()["value"], "");
    }
    assert_eq!(request(&json!({"command":"set_proxy_listener_remote_access", "protocol":"HTTP", "baseline":"mock-secret@127.0.0.1:18080", "enabled":true}).to_string()).unwrap()["value"], "mock-secret@0.0.0.0:18080");
    for value in [
        json!({"command":"set_proxy_listener_remote_access", "protocol":"SOCKS5", "baseline":"mock-secret@127.0.0.1", "enabled":true}),
        json!({"command":"set_proxy_listener_remote_access", "protocol":"HTTP", "baseline":"", "enabled":true, "unexpected":true}),
    ] {
        let error = request(&value.to_string()).unwrap_err().to_string();
        assert!(!error.contains("mock-secret"));
    }
}

#[test]
fn general_proxy_editor_accepts_complete_startup_port_context() {
    let source = "[General]\nhttp-listen=mock-secret@0.0.0.0:18080\n";
    assert_eq!(
        request(&json!({"command":"general_proxy_remote_access", "source":source}).to_string())
            .unwrap()["startup_needs_access_guard"],
        false
    );
    let overrides = json!({"http_port":18083,"socks_port":18084});
    assert_eq!(request(&json!({"command":"general_proxy_remote_access", "source":source,"startup_overrides":overrides}).to_string()).unwrap()["startup_needs_access_guard"], true);
    let local = request(&json!({"command":"set_general_proxy_remote_access", "source":source,"startup_overrides":overrides,"enabled":false}).to_string()).unwrap();
    assert_eq!(local["source"], source.replace("0.0.0.0", "127.0.0.1"));
    assert_eq!(request(&json!({"command":"general_proxy_remote_access", "source":local["source"],"startup_overrides":overrides}).to_string()).unwrap()["startup_needs_access_guard"], false);
    let legacy = "[General]\ninterface=127.0.0.2\nhttp-port=18080\n";
    assert_eq!(request(&json!({"command":"migrate_general_proxy_listeners", "source":legacy,"mixed_port_override":18082,"startup_overrides":overrides}).to_string()).unwrap()["source"], legacy);
    assert!(request(&json!({"command":"general_proxy_remote_access", "source":source,"startup_overrides":{"proxy_auth":"mock-secret"}}).to_string()).is_err());
}

#[test]
fn general_proxy_remote_access_uses_source_and_startup_guards() {
    let source = "[General]\nhttp-listen=mock-secret@127.0.0.1:18080 # keep\nsocks5-listen=[::1]\nproxy-restricted-to-lan=true\n";
    assert_eq!(
        request(&json!({"command":"general_proxy_remote_access", "source":source}).to_string())
            .unwrap(),
        json!({"state":"disabled", "editable":true, "startup_needs_access_guard":false, "unavailable_reason":null})
    );
    let updated = request(
        &json!({"command":"set_general_proxy_remote_access", "source":source, "enabled":true})
            .to_string(),
    )
    .unwrap();
    assert_eq!(
        updated["source"],
        source
            .replace("127.0.0.1", "0.0.0.0")
            .replace("[::1]", "[::]")
    );
    assert_eq!(request(&json!({"command":"general_proxy_remote_access", "source":source, "mixed_port_override":18081}).to_string()).unwrap()["editable"], true);
    assert_eq!(request(&json!({"command":"set_general_proxy_remote_access", "source":source, "mixed_port_override":18081, "enabled":true}).to_string()).unwrap(), updated);
    assert_eq!(request(&json!({"command":"general_proxy_remote_access", "source":source.replace(" # keep", " #!MACOS-ONLY")}).to_string()).unwrap(), json!({"state":null,"editable":false,"startup_needs_access_guard":false,"unavailable_reason":"needs_declarations"}));
}

#[test]
fn proxy_listener_fields_keep_credentials_separate_and_preserve_original_tokens() {
    let baseline = " mock-user:mock-pass@[::0001]:18080, mock-secret@18081 ";
    let mut parsed = request(
        &json!({"command":"proxy_listener_fields", "protocol":"HTTP", "value":baseline})
            .to_string(),
    )
    .unwrap();
    assert_eq!(
        parsed["listeners"][0],
        json!({"address":"[::0001]:18080", "credential":"mock-user:mock-pass"})
    );
    let unchanged = request(&json!({"command":"serialize_proxy_listener_fields", "protocol":"HTTP", "baseline":baseline, "listeners":parsed["listeners"]}).to_string()).unwrap();
    assert_eq!(unchanged["value"], baseline);
    parsed["listeners"][0]["credential"] = json!("mock-updated");
    let updated = request(&json!({"command":"serialize_proxy_listener_fields", "protocol":"HTTP", "baseline":baseline, "listeners":parsed["listeners"]}).to_string()).unwrap();
    assert_eq!(
        updated["value"],
        "mock-updated@[::0001]:18080, mock-secret@18081"
    );
    for protocol in ["HTTP", "SOCKS5"] {
        assert_eq!(
            request(
                &json!({"command":"proxy_listener_fields", "protocol":protocol, "value":""})
                    .to_string()
            )
            .unwrap()["listeners"],
            json!([])
        );
        assert_eq!(request(&json!({"command":"serialize_proxy_listener_fields", "protocol":protocol, "baseline":"127.0.0.1", "listeners":[]}).to_string()).unwrap()["value"], "");
    }
}

#[test]
fn proxy_listener_fields_reject_invalid_and_socks_credentials_without_echoing_values() {
    for input in [
        json!({"command":"proxy_listener_fields", "protocol":"SOCKS5", "value":"mock-secret@127.0.0.1"}),
        json!({"command":"serialize_proxy_listener_fields", "protocol":"SOCKS5", "baseline":"", "listeners":[{"address":"127.0.0.1", "credential":"mock-secret"}]}),
        json!({"command":"serialize_proxy_listener_fields", "protocol":"HTTP", "baseline":"", "listeners":[{"address":"127.0.0.1", "credential":"mock-secret # comment"}]}),
        json!({"command":"serialize_proxy_listener_fields", "protocol":"HTTP", "baseline":"", "listeners":[{"address":"127.0.0.1", "credential":"mock-secret", "unexpected":true}]}),
    ] {
        assert!(
            !request(&input.to_string())
                .unwrap_err()
                .to_string()
                .contains("mock-secret")
        );
    }
}

#[test]
fn controller_editor_values_roundtrip_and_reject_ambiguous_input() {
    for (value, host, port, password) in [
        ("6159", "127.0.0.1", "6159", ""),
        ("mock-pass@127.0.0.1:6159", "127.0.0.1", "6159", "mock-pass"),
        ("mock-pass@[::1]:6159", "[::1]", "6159", "mock-pass"),
    ] {
        let parsed =
            request(&json!({ "command": "parse_controller_access", "value": value }).to_string())
                .unwrap();
        assert_eq!(
            parsed["access"],
            json!({ "host": host, "port": port, "password": password })
        );
        let serialized = request(&json!({ "command": "serialize_controller_access", "host": host, "port": port, "password": password }).to_string()).unwrap();
        let reparsed = request(
            &json!({ "command": "parse_controller_access", "value": serialized["value"] })
                .to_string(),
        )
        .unwrap();
        assert_eq!(parsed, reparsed);
    }
    assert!(
        request(r#"{"command":"parse_controller_access","value":""}"#).unwrap()["access"].is_null()
    );
    assert!(request(r#"{"command":"parse_controller_access","value":"invalid"}"#).is_err());
    for (host, port, password) in [
        ("127.0.0.1", "0", "mock-pass"),
        ("127.0.0.1", "65536", "mock-pass"),
        ("127.0.0.1", "invalid", "mock-pass"),
        ("127.0.0.1", "6159", "mock@pass"),
        ("127.0.0.1", "6159", "mock\npass"),
        ("127.0.0.1", "6159", "mock # comment"),
        ("127.0.0.1\nhttp-api-tls=true", "6159", "mock-pass"),
    ] {
        let error = request(&json!({ "command": "serialize_controller_access", "host": host, "port": port, "password": password }).to_string()).unwrap_err().to_string();
        assert!(!error.contains(password));
        assert!(!error.contains(host));
    }
}
