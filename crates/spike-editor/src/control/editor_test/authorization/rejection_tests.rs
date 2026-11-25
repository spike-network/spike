use super::*;
use anyhow::Context;

#[test]
fn production_build_reports_only_unsafe_listener_rejections() {
    let profile = crate::profile::parse_str(
        "[General]\nmixed-port = 6152\n[Rule]\nFINAL,DIRECT\n",
        &crate::profile::ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap();
    let plan = crate::runtime::listen::ListenPlan::from_profile_and_cli(
        &profile, "0.0.0.0", None, None, None, None,
    );
    let unsafe_listeners = plan
        .validate_security(false, false)
        .context("validate listener security")
        .context("load mock-private-profile.conf")
        .unwrap_err();
    let rejection = EditorTailscaleSaveRejection::from_production_build(&unsafe_listeners);
    assert_eq!(
        rejection.downcast_ref::<EditorTailscaleSaveRejection>(),
        Some(&EditorTailscaleSaveRejection::UNSAFE_LISTENERS)
    );
    assert!(!format!("{rejection:#}").contains("0.0.0.0"));

    let other = anyhow!("mock-private-dependency").context("load mock-private-profile.conf");
    let masked = EditorTailscaleSaveRejection::from_production_build(&other);
    assert!(
        masked
            .downcast_ref::<EditorTailscaleSaveRejection>()
            .is_none()
    );
    assert_eq!(
        format!("{masked:#}"),
        "Production candidate dependencies are unavailable or invalid"
    );
}
