use super::*;
use crate::profile::{ParseOptions, parse_str};
use crate::runtime::capture::gateway::GatewayConfig;
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Default)]
struct FakeState {
    objects: BTreeSet<ManagedObject>,
    add_calls: usize,
    delete_calls: usize,
    fail_add_call: Option<usize>,
}

#[derive(Clone, Default)]
struct FakeOps(Arc<Mutex<FakeState>>);

impl RouteOps for FakeOps {
    fn check_available(
        &self,
        _desired: &[ManagedObject],
        _currently_owned: &[ManagedObject],
    ) -> Result<()> {
        Ok(())
    }

    fn add(&self, object: &ManagedObject) -> Result<()> {
        let mut state = self.0.lock().unwrap();
        state.add_calls += 1;
        if state.fail_add_call == Some(state.add_calls) {
            bail!("injected add failure");
        }
        state.objects.insert(object.clone());
        Ok(())
    }

    fn delete(&self, object: &ManagedObject) -> Result<()> {
        let mut state = self.0.lock().unwrap();
        state.delete_calls += 1;
        state.objects.remove(object);
        Ok(())
    }
}

fn profile(general: &str) -> Profile {
    parse_str(
        &format!("[General]\n{general}\n[Rule]\nFINAL,DIRECT\n"),
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .unwrap()
}

fn temp_root(label: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "spike-linux-route-{label}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

fn gateway(profile: &Profile) -> GatewayPlan {
    GatewayPlan::compile(profile, &GatewayConfig::default()).unwrap()
}

fn test_manager(root: &Path, profile: &Profile, ops: FakeOps) -> Result<LinuxRouteManager> {
    let profile_path = root.join("Profile.conf");
    std::fs::create_dir_all(root)?;
    std::fs::write(&profile_path, "[Rule]\nFINAL,DIRECT\n")?;
    let tun = TunDeviceConfig::default();
    let config = LinuxRouteConfig::default();
    let namespace_inode = 7;
    let effective_uid = 1000;
    let mut manager = LinuxRouteManager {
        profile_path: profile_path.clone(),
        state_path: route_state_path(
            &profile_path,
            &root.join("state"),
            namespace_inode,
            effective_uid,
        ),
        namespace_inode,
        effective_uid,
        tun,
        config,
        ops: Box::new(ops),
        current: None,
        _state_lock: None,
    };
    manager.recover_stale()?;
    let plan = ManagedRoutePlan::compile(
        profile,
        &manager.tun,
        manager.config,
        manager.effective_uid,
        &gateway(profile),
    )?;
    manager.apply_initial(plan)?;
    Ok(manager)
}

#[test]
fn route_plan_orders_longest_prefix_and_preserves_include_override() {
    let profile = profile(
        "tun-excluded-routes = 10.0.0.0/8, 0.0.0.0/0\n\
             tun-included-routes = 10.1.0.0/16",
    );
    let plan = ManagedRoutePlan::compile(
        &profile,
        &TunDeviceConfig::default(),
        LinuxRouteConfig::default(),
        1000,
        &gateway(&profile),
    )
    .unwrap();
    assert!(matches!(plan.objects[0], ManagedObject::Route { .. }));
    assert!(matches!(
        &plan.objects[1],
        ManagedObject::UidRule {
            priority: DEFAULT_LINUX_ROUTE_PRIORITY,
            uid_start: 1000,
            uid_end: 1000,
            incoming_interface: Some(interface),
            lookup: MAIN_ROUTE_TABLE,
            ..
        } if interface == "lo"
    ));
    let rules = plan
        .objects
        .iter()
        .filter_map(|object| match object {
            ManagedObject::Rule {
                destination,
                lookup,
                ..
            } => Some((destination.as_str(), *lookup)),
            ManagedObject::Route { .. } | ManagedObject::UidRule { .. } => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(
        rules,
        vec![
            ("10.1.0.0/16", DEFAULT_LINUX_ROUTE_TABLE),
            ("10.0.0.0/8", MAIN_ROUTE_TABLE),
            ("0.0.0.0/0", MAIN_ROUTE_TABLE),
            ("0.0.0.0/0", DEFAULT_LINUX_ROUTE_TABLE),
        ]
    );
}

#[test]
fn route_plan_scopes_forwarding_to_allowed_interfaces_and_sources() {
    let profile = profile("");
    let gateway = GatewayPlan::compile(
        &profile,
        &GatewayConfig {
            interfaces: vec!["eth0".into()],
            client_cidrs: vec!["192.168.0.0/16".into(), "10.0.0.0/8".into()],
        },
    )
    .unwrap();
    let plan = ManagedRoutePlan::compile(
        &profile,
        &TunDeviceConfig::default(),
        LinuxRouteConfig::default(),
        1000,
        &gateway,
    )
    .unwrap();
    let rules = plan
        .objects
        .iter()
        .filter_map(|object| match object {
            ManagedObject::Rule {
                priority,
                source,
                destination,
                incoming_interface,
                lookup,
                ..
            } => Some((
                *priority,
                source.as_deref(),
                destination.as_str(),
                incoming_interface.as_deref(),
                *lookup,
            )),
            ManagedObject::Route { .. } | ManagedObject::UidRule { .. } => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(
        rules,
        vec![
            (
                DEFAULT_LINUX_ROUTE_PRIORITY + 1,
                None,
                "0.0.0.0/0",
                Some("lo"),
                DEFAULT_LINUX_ROUTE_TABLE,
            ),
            (
                DEFAULT_LINUX_ROUTE_PRIORITY + 2,
                Some("10.0.0.0/8"),
                "0.0.0.0/0",
                Some("eth0"),
                DEFAULT_LINUX_ROUTE_TABLE,
            ),
            (
                DEFAULT_LINUX_ROUTE_PRIORITY + 3,
                Some("192.168.0.0/16"),
                "0.0.0.0/0",
                Some("eth0"),
                DEFAULT_LINUX_ROUTE_TABLE,
            ),
        ]
    );
}

#[test]
fn route_plan_adds_family_scoped_ipv6_route_rules_and_uid_exclusion() {
    let profile = profile(
        "ipv6-vif=always\n\
         tun-included-routes=2001:db8:1::/48\n\
         tun-excluded-routes=2001:db8::/32",
    );
    let tun = TunDeviceConfig {
        ipv6_address: Some("fd00:6152::1/64".parse().unwrap()),
        ..TunDeviceConfig::default()
    };
    let plan = ManagedRoutePlan::compile(
        &profile,
        &tun,
        LinuxRouteConfig::default(),
        1000,
        &gateway(&profile),
    )
    .unwrap();
    let ipv6 = plan
        .objects
        .iter()
        .filter(|object| match object {
            ManagedObject::Route { family, .. }
            | ManagedObject::Rule { family, .. }
            | ManagedObject::UidRule { family, .. } => *family == AddressFamily::Ipv6,
        })
        .collect::<Vec<_>>();
    assert!(matches!(
        ipv6[0],
        ManagedObject::Route {
            destination,
            ..
        } if destination == "::/0"
    ));
    assert!(matches!(
        ipv6[1],
        ManagedObject::UidRule {
            priority: DEFAULT_LINUX_ROUTE_PRIORITY,
            uid_start: 1000,
            uid_end: 1000,
            incoming_interface: Some(interface),
            lookup: MAIN_ROUTE_TABLE,
            ..
        } if interface == "lo"
    ));
    let rules = ipv6
        .iter()
        .filter_map(|object| match object {
            ManagedObject::Rule {
                priority,
                destination,
                incoming_interface,
                lookup,
                ..
            } => Some((
                *priority,
                destination.as_str(),
                incoming_interface.as_deref(),
                *lookup,
            )),
            ManagedObject::Route { .. } | ManagedObject::UidRule { .. } => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(
        rules,
        [
            (
                DEFAULT_LINUX_ROUTE_PRIORITY + 1,
                "2001:db8:1::/48",
                Some("lo"),
                DEFAULT_LINUX_ROUTE_TABLE,
            ),
            (
                DEFAULT_LINUX_ROUTE_PRIORITY + 2,
                "2001:db8::/32",
                Some("lo"),
                MAIN_ROUTE_TABLE,
            ),
            (
                DEFAULT_LINUX_ROUTE_PRIORITY + 3,
                "::/0",
                Some("lo"),
                DEFAULT_LINUX_ROUTE_TABLE,
            ),
        ]
    );
}

#[test]
fn route_plan_scopes_ipv6_forwarding_to_allowed_clients() {
    let profile = profile("ipv6-vif=always");
    let tun = TunDeviceConfig {
        ipv6_address: Some("fd00:6152::1/64".parse().unwrap()),
        ..TunDeviceConfig::default()
    };
    let gateway = GatewayPlan::compile(
        &profile,
        &GatewayConfig {
            interfaces: vec!["eth0".into()],
            client_cidrs: vec!["2001:db8:1::/64".into()],
        },
    )
    .unwrap();
    let plan =
        ManagedRoutePlan::compile(&profile, &tun, LinuxRouteConfig::default(), 1000, &gateway)
            .unwrap();
    assert!(plan.objects.iter().any(|object| matches!(
        object,
        ManagedObject::Rule {
            family: AddressFamily::Ipv6,
            source: Some(source),
            incoming_interface: Some(interface),
            destination,
            lookup: DEFAULT_LINUX_ROUTE_TABLE,
            ..
        } if source == "2001:db8:1::/64" && interface == "eth0" && destination == "::/0"
    )));
    assert!(!plan.objects.iter().any(|object| matches!(
        object,
        ManagedObject::Rule {
            family: AddressFamily::Ipv4,
            incoming_interface: Some(interface),
            ..
        } if interface == "eth0"
    )));
}

#[test]
fn route_journal_accepts_rules_written_before_gateway_scoping() {
    let object: ManagedObject = serde_json::from_str(
        r#"{
            "kind": "rule",
            "priority": 10001,
            "destination": "0.0.0.0/0",
            "lookup": 20260,
            "protocol": 242
        }"#,
    )
    .unwrap();
    assert!(matches!(
        object,
        ManagedObject::Rule {
            family: AddressFamily::Ipv4,
            source: None,
            incoming_interface: None,
            ..
        }
    ));
    object.validate().unwrap();
}

#[test]
fn route_journal_validates_ipv6_family_and_canonical_prefixes() {
    let object: ManagedObject = serde_json::from_str(
        r#"{
            "kind": "rule",
            "family": "ipv6",
            "priority": 10001,
            "destination": "2001:db8::/32",
            "lookup": 20260,
            "protocol": 242
        }"#,
    )
    .unwrap();
    object.validate().unwrap();

    let mismatched = ManagedObject::Rule {
        family: AddressFamily::Ipv6,
        priority: 10001,
        source: None,
        destination: "0.0.0.0/0".into(),
        incoming_interface: None,
        lookup: DEFAULT_LINUX_ROUTE_TABLE,
        protocol: SPIKE_ROUTE_PROTOCOL,
    };
    assert!(mismatched.validate().is_err());
}

#[test]
fn route_journal_rejects_uid_rule_for_a_foreign_table() {
    let error = ManagedObject::UidRule {
        family: AddressFamily::Ipv4,
        priority: DEFAULT_LINUX_ROUTE_PRIORITY,
        uid_start: 1000,
        uid_end: 1000,
        incoming_interface: Some("lo".into()),
        lookup: DEFAULT_LINUX_ROUTE_TABLE,
        protocol: SPIKE_ROUTE_PROTOCOL,
    }
    .validate()
    .unwrap_err();
    assert!(error.to_string().contains("main table"));
}

#[test]
fn route_journal_accepts_legacy_unscoped_uid_rule_for_recovery() {
    let object: ManagedObject = serde_json::from_str(
        r#"{
            "kind": "uid-rule",
            "priority": 10000,
            "uid_start": 1000,
            "uid_end": 1000,
            "lookup": 254,
            "protocol": 242
        }"#,
    )
    .unwrap();
    assert!(matches!(
        object,
        ManagedObject::UidRule {
            incoming_interface: None,
            ..
        }
    ));
    object.validate().unwrap();
}

#[test]
fn partial_initial_apply_is_rolled_back_and_journal_removed() {
    let root = temp_root("initial-failure");
    let ops = FakeOps::default();
    ops.0.lock().unwrap().fail_add_call = Some(2);
    let result = test_manager(&root, &profile(""), ops.clone());
    assert!(result.is_err());
    assert!(ops.0.lock().unwrap().objects.is_empty());
    let state_dir = root.join("state/linux-routes");
    assert!(!state_dir.exists() || std::fs::read_dir(state_dir).unwrap().next().is_none());
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn failed_reload_restores_previous_kernel_plan() {
    let root = temp_root("reload-failure");
    let ops = FakeOps::default();
    let mut manager = test_manager(&root, &profile(""), ops.clone()).unwrap();
    let previous = ops.0.lock().unwrap().objects.clone();
    let next_add = ops.0.lock().unwrap().add_calls + 2;
    ops.0.lock().unwrap().fail_add_call = Some(next_add);
    let reloaded = profile("tun-excluded-routes = 10.0.0.0/8");
    let error = manager
        .reconcile(&reloaded, &gateway(&reloaded))
        .unwrap_err();
    assert!(error.to_string().contains("restored previous plan"));
    assert_eq!(ops.0.lock().unwrap().objects, previous);
    manager.rollback().unwrap();
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn successful_reload_only_mutates_changed_route_objects() {
    let root = temp_root("incremental-reload");
    let ops = FakeOps::default();
    let mut manager = test_manager(&root, &profile(""), ops.clone()).unwrap();
    let (initial_adds, initial_deletes) = {
        let state = ops.0.lock().unwrap();
        (state.add_calls, state.delete_calls)
    };

    let reloaded = profile("tun-excluded-routes = 10.0.0.0/8");
    manager.reconcile(&reloaded, &gateway(&reloaded)).unwrap();

    let state = ops.0.lock().unwrap();
    assert_eq!(state.delete_calls - initial_deletes, 1);
    assert_eq!(state.add_calls - initial_adds, 2);
    drop(state);
    manager.rollback().unwrap();
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn stale_journal_is_cleaned_before_idempotent_reapply() {
    let root = temp_root("recovery");
    let ops = FakeOps::default();
    let mut first = test_manager(&root, &profile(""), ops.clone()).unwrap();
    let active = first.current.take().unwrap();
    drop(first);
    assert_eq!(ops.0.lock().unwrap().objects.len(), active.objects.len());

    let mut recovered = test_manager(&root, &profile(""), ops.clone()).unwrap();
    assert!(ops.0.lock().unwrap().delete_calls >= active.objects.len());
    assert_eq!(ops.0.lock().unwrap().objects.len(), active.objects.len());
    recovered.rollback().unwrap();
    assert!(ops.0.lock().unwrap().objects.is_empty());
    std::fs::remove_dir_all(root).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn live_route_state_lock_rejects_a_second_owner() {
    let root = temp_root("state-lock");
    let state_path = root.join("state/linux-routes/route.json");
    let first = acquire_state_lock(&state_path).unwrap();
    let error = acquire_state_lock(&state_path).unwrap_err();
    assert!(error.to_string().contains("another Spike process"));
    drop(first);
    let recovered = acquire_state_lock(&state_path).unwrap();
    drop(recovered);
    std::fs::remove_dir_all(root).unwrap();
}
