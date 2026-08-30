use spike_core::runtime::ControlConnectionRouteDecision;

#[test]
fn connection_route_decision_splits_policy_and_underlying_steps() {
    let decision = ControlConnectionRouteDecision::from_policy_chain(
        ["Proxy", "Exit", "Relay", "Hop"]
            .into_iter()
            .map(str::to_string)
            .collect(),
        Some("Exit".into()),
    );

    assert_eq!(decision.node.as_deref(), Some("Exit"));
    assert_eq!(decision.underlying_chain, ["Relay", "Hop"]);
    assert_eq!(decision.group_steps.len(), 2);
    assert_eq!(decision.group_steps[0].group, "Proxy");
    assert_eq!(decision.group_steps[0].selected, "Exit");
    assert_eq!(decision.group_steps[0].stage, "policy");
    assert_eq!(decision.group_steps[1].group, "Relay");
    assert_eq!(decision.group_steps[1].selected, "Hop");
    assert_eq!(decision.group_steps[1].stage, "underlying");
}
