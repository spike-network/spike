use super::*;

#[test]
fn provider_reference_metadata_is_optional_and_preserves_pairs() {
    let mut provider: ControlProvider = serde_json::from_value(serde_json::json!({
        "id": "ruleset-example", "type": "ruleset",
        "source": "https://sets.example.test/shared.list", "source_kind": "remote",
        "status": "ready", "update_interval_seconds": 3600
    }))
    .unwrap();
    assert!(provider.references.is_empty());
    assert!(
        serde_json::to_value(&provider)
            .unwrap()
            .get("references")
            .is_none()
    );
    provider.references = vec![
        ControlProviderReference {
            type_name: "ruleset".into(),
            from_module: None,
        },
        ControlProviderReference {
            type_name: "domainset".into(),
            from_module: Some("Alpha".into()),
        },
    ];
    let encoded = serde_json::to_value(&provider).unwrap();
    assert_eq!(
        encoded["references"],
        serde_json::json!([
            {"type": "ruleset", "from_module": null},
            {"type": "domainset", "from_module": "Alpha"}
        ])
    );
    assert_eq!(
        serde_json::from_value::<ControlProvider>(encoded).unwrap(),
        provider
    );
}

#[test]
fn connection_rule_value_is_optional_and_round_trips() {
    let legacy = serde_json::json!({
        "rule": "DOMAIN-SUFFIX#7",
        "rule_policy": "DIRECT",
        "pre_matching": false,
        "dns": { "mode": "remote", "addresses": [] },
        "route": { "policy_chain": ["DIRECT"], "node": null,
                   "group_steps": [], "underlying_chain": [] }
    });
    let mut trace: ControlConnectionDecisionTrace = serde_json::from_value(legacy).unwrap();
    assert!(trace.rule_value.is_none());
    assert!(
        serde_json::to_value(&trace)
            .unwrap()
            .get("rule_value")
            .is_none()
    );
    trace.rule_value = Some("example.test".into());
    let encoded = serde_json::to_value(&trace).unwrap();
    assert_eq!(encoded["rule"], "DOMAIN-SUFFIX#7");
    assert_eq!(encoded["rule_value"], "example.test");
    assert_eq!(
        serde_json::from_value::<ControlConnectionDecisionTrace>(encoded).unwrap(),
        trace
    );
}

#[test]
fn serializes_wire_enums_with_stable_values() {
    assert_eq!(
        serde_json::to_string(&OutboundMode::Direct).unwrap(),
        "\"direct\""
    );
    assert_eq!(
        serde_json::to_string(&OutboundMode::Global).unwrap(),
        "\"global\""
    );
    assert_eq!(
        serde_json::to_string(&GatewayClientRestriction::Unrestricted).unwrap(),
        "\"unrestricted\""
    );
    assert_eq!(OutboundMode::Rule.as_str(), "rule");
    assert_eq!(GatewayClientRestriction::Lan.as_str(), "lan");
}

#[test]
fn decodes_status_with_nested_gateway_and_omitted_optional_fields() {
    let value = serde_json::json!({
        "schema_version": CONTROL_STATUS_SCHEMA_VERSION,
        "ok": true,
        "profile": "profile.conf",
        "loaded_at_unix": 123,
        "groups": 2,
        "leaves": 3,
        "rules": 4,
        "geoip_loaded": false,
        "dns_servers": ["198.51.100.53"],
        "gateway": {
            "forwarding_enabled": true,
            "interfaces": ["eth0"],
            "restricted_to_lan": true,
            "client_restriction": "lan",
            "client_cidrs": ["192.0.2.0/24"]
        }
    });
    let status: ControlStatus = serde_json::from_value(value).unwrap();
    assert_eq!(
        status.gateway.as_ref().unwrap().client_restriction,
        GatewayClientRestriction::Lan
    );
    assert!(status.revision.is_none());
    assert!(status.geodata.is_none());
    assert!(status.listeners.is_empty());
    assert!(status.features.is_empty());

    let explicit: ControlStatusPayload<ControlGatewayPlan> = status;
    assert_eq!(explicit.profile, "profile.conf");
}

#[test]
fn geodata_update_request_has_an_explicit_database_target() {
    for (name, database) in [
        ("country", ControlGeodataDatabase::Country),
        ("asn", ControlGeodataDatabase::Asn),
    ] {
        let value = serde_json::json!({ "database": name });
        let request: ControlGeodataUpdateRequest = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(request.database, database);
        assert_eq!(serde_json::to_value(request).unwrap(), value);
    }
    for value in [
        serde_json::json!({}),
        serde_json::json!({ "database": "all" }),
    ] {
        assert!(serde_json::from_value::<ControlGeodataUpdateRequest>(value).is_err());
    }
    assert_eq!(
        ControlApiInfo::current().features.get("geodata_update"),
        Some(&1)
    );
}

#[test]
fn geodata_status_roundtrips_distinct_optional_timestamps() {
    let value = serde_json::json!({
        "automatic_updates": false,
        "country": {
            "loaded": true,
            "update_source_configured": true,
            "database_type": "GeoLite2-Country",
            "database_build_unix": 123,
            "cache_modified_unix": 456
        },
        "asn": { "loaded": false, "update_source_configured": false }
    });
    let status: ControlGeodataStatus = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(status.country.database_build_unix, Some(123));
    assert_eq!(status.country.cache_modified_unix, Some(456));
    assert!(status.asn.database_type.is_none());
    assert!(status.asn.database_build_unix.is_none());
    assert!(status.asn.cache_modified_unix.is_none());
    assert_eq!(serde_json::to_value(status).unwrap(), value);
}

#[test]
fn applies_legacy_connection_defaults_when_fields_are_omitted() {
    let connections: ControlConnections =
        serde_json::from_value(serde_json::json!({ "live": [], "recent": [] })).unwrap();
    assert_eq!(
        connections.schema_version,
        CONTROL_CONNECTION_SCHEMA_VERSION
    );
    assert!(connections.ok);
    assert_eq!(connections.sequence, 0);
}

#[test]
fn decodes_dns_query_without_timing_fields() {
    let query: ControlDnsQuery = serde_json::from_value(serde_json::json!({
        "schema_version": CONTROL_DNS_SCHEMA_VERSION,
        "ok": true,
        "revision": 1,
        "name": "example.test",
        "qtype": "A",
        "mode": "real",
        "source": "cache",
        "cached": true,
        "addresses": ["203.0.113.10"],
        "steps": []
    }))
    .unwrap();
    assert_eq!(query.elapsed_ms, 0);
    assert_eq!(query.cache_ttl_secs, None);
    assert_eq!(query.server, None);
}

#[test]
fn route_explanation_request_keeps_new_metadata_optional() {
    let request: ControlRouteExplainRequest = serde_json::from_value(serde_json::json!({
        "host": "example.test",
        "port": 443,
        "protocol": "HTTPS"
    }))
    .unwrap();
    assert!(request.tls_sni.is_none());
    assert!(request.http_host.is_none());
    assert!(request.source_mac.is_none());
    assert!(request.source_device.is_none());
    let encoded = serde_json::to_value(request).unwrap();
    assert!(encoded.get("tls_sni").is_none());
    assert!(encoded.get("source_mac").is_none());
}

#[test]
fn status_error_codes_round_trip_and_stay_optional() {
    let legacy = serde_json::json!({
        "member": "Node-A",
        "ok": false,
        "latency_ms": null,
        "error": "probe timeout",
        "udp_error": "UDP probe timeout"
    });
    let result: ControlGroupTestResult = serde_json::from_value(legacy.clone()).unwrap();
    assert_eq!(result.error_code, None);
    assert_eq!(result.udp_error_code, None);
    assert_eq!(serde_json::to_value(&result).unwrap(), legacy);

    let mut coded = legacy;
    coded["error_code"] = "net.timeout".into();
    coded["udp_error_code"] = "net.timeout".into();
    let result: ControlGroupTestResult = serde_json::from_value(coded.clone()).unwrap();
    assert_eq!(result.error_code.as_deref(), Some("net.timeout"));
    assert_eq!(serde_json::to_value(&result).unwrap(), coded);

    let task = serde_json::json!({
        "schema_version": 1,
        "id": 3,
        "task_namespace": "mock-namespace",
        "status": "failed",
        "started_at_unix_ms": 1,
        "error": "2 external resource(s) did not update",
        "error_code": "provider_refresh.incomplete",
        "error_args": {"count": "2"}
    });
    let decoded: ControlProviderRefreshTask = serde_json::from_value(task.clone()).unwrap();
    assert_eq!(decoded.error_args["count"], "2");
    assert_eq!(serde_json::to_value(&decoded).unwrap(), task);
    let mut plain = task;
    plain.as_object_mut().unwrap().remove("error_code");
    plain.as_object_mut().unwrap().remove("error_args");
    let decoded: ControlProviderRefreshTask = serde_json::from_value(plain.clone()).unwrap();
    assert!(decoded.error_code.is_none() && decoded.error_args.is_empty());
    assert_eq!(serde_json::to_value(&decoded).unwrap(), plain);

    let capabilities = ControlPolicyTestCapabilities::default();
    let encoded = serde_json::to_value(&capabilities).unwrap();
    assert!(encoded.get("unsupported_code").is_none());
    let issue: ControlReloadIssue =
        serde_json::from_value(serde_json::json!({"code": "invalid_candidate", "message": "m"}))
            .unwrap();
    assert!(issue.args.is_empty());
    assert!(serde_json::to_value(&issue).unwrap().get("args").is_none());
}

#[test]
fn embedded_response_types_keep_the_wire_shape() {
    use serde_json::json;
    fn same<T: Serialize + serde::de::DeserializeOwned>(wire: Value) {
        let typed: T = serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(serde_json::to_value(&typed).unwrap(), wire);
    }
    same::<ControlProfiles>(json!({"profiles": ["a.conf", "b.conf"]}));
    same::<ControlDnsDelay>(json!({"delay_ms": 12}));
    same::<ControlSystemProxyBypass>(json!({
        "domains": ["*.example.test"],
        "set_system_socks_proxy": true,
        "exclude_simple_hostnames": false,
    }));
    same::<ControlFeatureUpdate>(json!({"ok": true, "name": "mitm", "enabled": false}));
    same::<ControlHostFeatureRequest>(json!({"id": 3, "name": "system_proxy", "enabled": true}));
    same::<ControlTailscalePendingCount>(json!({"count": 2}));
    same::<ControlTailscalePublicationDiscard>(json!({"discarded": true}));
    same::<ControlProfilePrefetch>(json!({"prefetched": false}));
    same::<ControlModuleInventory>(json!({
        "ok": true, "enabled": ["m"], "available": ["m"],
        "modules": [{"name": "m", "source": "installed"}],
        "declarations_inspected": true, "profile_path": "/profiles/a.conf",
    }));
    same::<ControlNamedSectionNames>(json!({
        "kind": "loaded", "profile_path": "/profiles/a.conf", "revision": 4,
        "binding": null, "section": "Tailscale", "names": ["Mock"], "items": [],
    }));
    same::<ControlDnsCache>(json!({
        "dnsCache": [{"domain": "mock.example.test", "address": ["192.0.2.1"], "expires": 60}],
        "records": [{
            "kind": "dynamic", "domain": "mock.example.test", "value": ["192.0.2.1"],
            "server": "192.0.2.53", "interface": null, "comment": null, "expires": 60,
        }],
    }));
    same::<ControlDnsCache>(json!({"dnsCache": []}));
}
