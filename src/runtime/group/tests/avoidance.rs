use super::*;

const AUTOMATIC_GROUPS: &str = "[Proxy]\n\
     A = direct\n\
     B = direct\n\
     [Proxy Group]\n\
     Manual = select, A, B\n\
     Fallback = fallback, A, B\n\
     Url = url-test, A, B\n\
     Smart = smart, A, B\n\
     Balanced = load-balance, A, B\n";

/// Each automatic group's choice, checked across dial, snapshot and explain.
/// Load balancing picks randomly among usable members, so it is compared
/// only when `single_pool` says one candidate remains.
async fn first_choices(engine: &PolicyEngine, single_pool: bool) -> Vec<(String, String)> {
    let table = engine.table();
    let mut choices = Vec::new();
    for name in ["Fallback", "Url", "Smart", "Balanced"] {
        let group = table.find_group(name).unwrap();
        // Preview first: a Smart dial advances its exploration cursor.
        let explained = engine.explain_policy(name, "example.test", "UDP").await;
        let snapshot = engine.current_selection(name).await.unwrap();
        let dial = match group.kind {
            GroupKind::Fallback => engine.fallback_decision(group).await.order[0].clone(),
            GroupKind::UrlTest => engine.url_test_dial_order(group).await[0].clone(),
            GroupKind::Smart => {
                engine.smart_dial_order(group, "example.test", "TCP").await[0].clone()
            }
            GroupKind::LoadBalance => engine
                .pick_load_balance(group, "example.test")
                .await
                .unwrap(),
            _ => unreachable!(),
        };
        if group.kind == GroupKind::LoadBalance && !single_pool {
            choices.push((name.to_string(), snapshot));
            continue;
        }
        assert_eq!(dial, snapshot, "dial and snapshot disagree for {name}");
        assert_eq!(
            explained.groups[0].selected, dial,
            "dial and explain disagree for {name}"
        );
        choices.push((name.to_string(), dial));
    }
    choices
}

fn all(member: &str) -> Vec<(String, String)> {
    ["Fallback", "Url", "Smart", "Balanced"]
        .into_iter()
        .map(|group| (group.to_string(), member.to_string()))
        .collect()
}

#[tokio::test]
async fn automatic_groups_skip_avoided_members_while_another_is_usable() {
    let engine = engine_from_profile(AUTOMATIC_GROUPS);
    engine.mark_alive("Smart", "A", Some(10)).await;
    {
        let mut state = engine.state.write().await;
        state.url_test_winner.insert("Url".into(), "A".into());
        state.smart_last_selected.insert("Smart".into(), "A".into());
    }
    assert_eq!(first_choices(&engine, false).await, all("A"));

    let avoided = engine
        .update_policy_avoidance(PolicyAvoidanceAction::Add, &["A".into()])
        .await
        .unwrap();
    assert_eq!(avoided, ["A"]);
    assert_eq!(first_choices(&engine, true).await, all("B"));
    assert_eq!(
        engine.current_selection("Manual").await.as_deref(),
        Some("A"),
        "select groups ignore avoidance"
    );
    let fallback = engine.table().find_group("Fallback").unwrap();
    assert_eq!(
        engine.fallback_decision(fallback).await.order,
        ["B", "A"],
        "avoided members stay available as a last resort"
    );
    assert!(engine.group_avoided_members(fallback).await.contains("A"));
    let manual = engine.table().find_group("Manual").unwrap();
    assert!(engine.group_avoided_members(manual).await.is_empty());

    for group in ["Fallback", "Url", "Smart", "Balanced"] {
        engine.mark_dead(group, "B").await;
    }
    let mut expected = all("A");
    // Smart keeps an avoided member last while any other member exists, and
    // reaches it only after the members ahead of it fail.
    expected[2].1 = "B".into();
    assert_eq!(
        first_choices(&engine, true).await,
        expected,
        "an avoided member is still used when nothing else is usable"
    );
    let smart = engine.table().find_group("Smart").unwrap();
    assert_eq!(
        engine.smart_dial_order(smart, "example.test", "TCP").await,
        ["B", "A"]
    );
    engine
        .update_policy_avoidance(PolicyAvoidanceAction::Add, &["B".into()])
        .await
        .unwrap();
    assert_eq!(
        engine.current_selection("Smart").await.as_deref(),
        Some("A"),
        "with every member avoided, Smart selects normally"
    );
    engine
        .update_policy_avoidance(PolicyAvoidanceAction::Remove, &["B".into()])
        .await
        .unwrap();

    engine.select_member("Url", "B").await.unwrap();
    assert_eq!(
        engine.current_selection("Url").await.as_deref(),
        Some("B"),
        "manual overrides are not affected"
    );
}

#[tokio::test]
async fn avoidance_updates_validate_every_name_and_clear() {
    let engine = engine_from_profile(AUTOMATIC_GROUPS);
    engine.mark_alive("Smart", "A", Some(10)).await;
    let error = engine
        .update_policy_avoidance(PolicyAvoidanceAction::Add, &["A".into(), "Missing".into()])
        .await
        .unwrap_err();
    assert!(format!("{error:#}").contains("unknown policy `Missing`"));
    assert!(engine.avoided_policies().await.is_empty());
    let error = engine
        .update_policy_avoidance(PolicyAvoidanceAction::Add, &["a".into()])
        .await
        .unwrap_err();
    assert!(format!("{error:#}").contains("unknown policy `a`"));

    engine
        .update_policy_avoidance(PolicyAvoidanceAction::Add, &["A".into(), "B".into()])
        .await
        .unwrap();
    assert_eq!(
        engine
            .update_policy_avoidance(PolicyAvoidanceAction::Remove, &["B".into()])
            .await
            .unwrap(),
        ["A"]
    );
    assert!(
        engine
            .update_policy_avoidance(PolicyAvoidanceAction::Clear, &[])
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(first_choices(&engine, false).await, all("A"));
}

#[tokio::test]
async fn avoiding_a_base_policy_covers_its_derived_members() {
    let engine = engine_from_profile(
        "[Proxy]\n\
             A = http, a.example.test, 8080\n\
             B = http, b.example.test, 8080\n\
             Relay = direct\n\
             [Proxy Group]\n\
             Auto = fallback, A, B, underlying-proxy=Relay\n",
    );
    let group = engine.table().find_group("Auto").unwrap();
    assert_eq!(group.members, ["A (via Relay)", "B (via Relay)"]);
    engine
        .update_policy_avoidance(PolicyAvoidanceAction::Add, &["A".into()])
        .await
        .unwrap();
    assert_eq!(
        engine.current_selection("Auto").await.as_deref(),
        Some("B (via Relay)")
    );
}

#[tokio::test]
async fn avoidance_survives_reload_for_policies_that_still_exist() {
    let previous = engine_from_profile(AUTOMATIC_GROUPS);
    previous
        .update_policy_avoidance(PolicyAvoidanceAction::Add, &["A".into(), "B".into()])
        .await
        .unwrap();
    let current = engine_from_profile(
        "[Proxy]\n\
             A = direct\n\
             C = direct\n\
             [Proxy Group]\n\
             Url = url-test, A, C\n",
    );
    current
        .inherit_compatible_group_state(previous.as_ref())
        .await;
    assert_eq!(current.avoided_policies().await, ["A"]);
    assert_eq!(current.current_selection("Url").await.as_deref(), Some("C"));
}
