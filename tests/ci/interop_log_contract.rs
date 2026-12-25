const INTEROP_SUPPORT: &str = include_str!("../../crates/spike-app/tests/support/interop.rs");

#[test]
fn reference_container_logs_are_bounded() {
    let driver = INTEROP_SUPPORT.find("\"--log-driver\"").unwrap();
    let max_size = INTEROP_SUPPORT.find("\"max-size=1m\"").unwrap();
    let max_files = INTEROP_SUPPORT.find("\"max-file=2\"").unwrap();

    assert!(driver < max_size && max_size < max_files);
    assert!(INTEROP_SUPPORT[driver..max_size].contains("\"local\""));
    assert_eq!(INTEROP_SUPPORT.matches("\"max-size=1m\"").count(), 1);
    assert_eq!(INTEROP_SUPPORT.matches("\"max-file=2\"").count(), 1);
}
