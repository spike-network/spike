use spike_core::runtime::{
    CONTROL_API_INFO_SCHEMA_VERSION, CONTROL_API_MIN_VERSION, CONTROL_API_VERSION,
    CONTROL_API_VERSION_HEADER, ControlApiInfo,
};

#[test]
fn native_control_api_v1_matches_the_committed_contract() {
    let expected: serde_json::Value =
        serde_json::from_str(include_str!("../fixtures/control-api-v1.json")).unwrap();
    let actual = serde_json::to_value(ControlApiInfo::current()).unwrap();

    assert_eq!(actual, expected);
    assert_eq!(CONTROL_API_INFO_SCHEMA_VERSION, 1);
    assert_eq!(CONTROL_API_MIN_VERSION, 1);
    assert_eq!(CONTROL_API_VERSION, 1);
    assert_eq!(CONTROL_API_VERSION_HEADER, "spike-control-api-version");
}
