use spike_core::runtime::{
    ControlApiClient, ControlAuth, ControlClientError, ControlStatus, GatewayConfig, GatewayPlan,
    OutboundMode,
};
use std::time::Duration;

fn legacy_status(gateway: Option<GatewayPlan>) -> ControlStatus {
    ControlStatus {
        schema_version: 1,
        ok: true,
        revision: None,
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
        groups: 0,
        leaves: 0,
        rules: 1,
        geoip_loaded: false,
        geodata: None,
        dns_servers: Vec::new(),
        listeners: Vec::new(),
        gateway,
        provider_refresh: None,
        network_change: None,
        network_setting: None,
        capture_restart_required: false,
        metered_mode: None,
        outbound: None,
        features: Vec::new(),
    }
}

#[test]
fn legacy_client_constructors_and_method_references_keep_their_types() {
    type Constructor =
        fn(&str, Option<ControlAuth>, Duration) -> Result<ControlApiClient, ControlClientError>;
    let _: Constructor = ControlApiClient::new;
    let _: fn(&ControlApiClient) -> Result<ControlStatus, ControlClientError> =
        ControlApiClient::status;
    #[cfg(unix)]
    {
        type UnixConstructor = fn(
            &std::path::Path,
            Option<ControlAuth>,
            Duration,
        ) -> Result<ControlApiClient, ControlClientError>;
        let _: UnixConstructor = ControlApiClient::new_unix_socket;
    }
    let _: spike_control_types::OutboundMode = OutboundMode::Rule;
}

#[test]
fn legacy_gateway_plan_and_wire_status_have_identical_json() {
    let profile = spike_core::parse_str("[Rule]\nFINAL,DIRECT\n", &Default::default()).unwrap();
    let gateway = GatewayPlan::compile(&profile, &GatewayConfig::default()).unwrap();
    assert!(!gateway.summary_lines().is_empty());
    let status = legacy_status(Some(gateway.clone()));
    let _: Option<GatewayPlan> = status.gateway.clone();
    let value = serde_json::to_value(&status).unwrap();
    let wire: spike_control_types::ControlStatus = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(serde_json::to_value(wire).unwrap(), value);
    let legacy: ControlStatus = serde_json::from_value(value).unwrap();
    assert_eq!(legacy.gateway.unwrap(), gateway);
}

#[test]
fn omitted_gateway_decodes_without_requiring_a_default_gateway_plan() {
    let value = serde_json::to_value(legacy_status(None)).unwrap();
    for field in [
        "gateway",
        "geodata",
        "revision",
        "listeners",
        "provider_refresh",
        "network_change",
        "network_setting",
        "capture_restart_required",
        "metered_mode",
        "outbound",
        "features",
    ] {
        assert!(
            value.get(field).is_none(),
            "unexpected optional field: {field}"
        );
    }
    let legacy: ControlStatus = serde_json::from_value(value.clone()).unwrap();
    let wire: spike_control_types::ControlStatus = serde_json::from_value(value).unwrap();
    assert!(legacy.gateway.is_none());
    assert!(wire.gateway.is_none());
}
