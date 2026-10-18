use super::*;
use crate::plan::tests::plan_value;

const PHYSICAL: u64 = 7;
const TUNNEL: u64 = 42;

#[derive(Default)]
struct Fake {
    table: Vec<Route>,
    journal: Option<Journal>,
    policy: bool,
    group_policy: bool,
    gateway: u8,
    fail_add: Option<Prefix>,
    fail_delete: bool,
    bridge_dead: bool,
    adapter_changed: bool,
    log: Vec<String>,
}

impl Fake {
    fn new() -> Self {
        Self {
            gateway: 1,
            table: vec![Route {
                destination: "0.0.0.0/0".parse().unwrap(),
                luid: PHYSICAL,
                next_hop: "192.0.2.1".parse().unwrap(),
            }],
            ..Default::default()
        }
    }
}

struct Adapter;

impl Platform for Fake {
    type Adapter = Adapter;

    fn physical(&mut self, _: &TunPlan) -> Result<Physical> {
        Ok(Physical {
            luid: PHYSICAL,
            ipv4_gateway: IpAddr::from([192, 0, 2, self.gateway]),
            ipv6_gateway: Some("fe80::1".parse()?),
            addresses: BTreeSet::from(["192.0.2.10".parse()?]),
        })
    }
    fn open_adapter(&mut self, _: &TunPlan) -> Result<Adapter> {
        self.log.push("open".into());
        Ok(Adapter)
    }
    fn adapter_luid(&self, _: &Adapter) -> u64 {
        TUNNEL
    }
    fn bridge(&mut self, _: &mut Adapter, client: u64) -> Result<u64> {
        Ok(client + 1000)
    }
    fn bridge_alive(&self, _: &Adapter) -> bool {
        !self.bridge_dead
    }
    fn adapter_configured(&mut self, _: &Adapter, _: &TunPlan) -> Result<bool> {
        Ok(!self.adapter_changed)
    }
    fn routes(&mut self) -> Result<Vec<Route>> {
        Ok(self.table.clone())
    }
    fn add_route(&mut self, route: &Route) -> Result<()> {
        ensure!(self.journal.is_some(), "route before journal");
        ensure!(self.fail_add != Some(route.destination), "add failed");
        self.table.push(route.clone());
        Ok(())
    }
    fn delete_route(&mut self, route: &Route) -> Result<()> {
        ensure!(!self.fail_delete, "delete failed");
        self.table.retain(|row| row != route);
        Ok(())
    }
    fn set_resolver_policy(&mut self) -> Result<bool> {
        ensure!(self.journal.is_some(), "policy before journal");
        self.policy = !self.group_policy;
        Ok(self.policy)
    }
    fn resolver_policy_present(&mut self) -> Result<bool> {
        Ok(self.policy)
    }
    fn clear_resolver_policy(&mut self) -> Result<()> {
        self.policy = false;
        Ok(())
    }
    fn load_journal(&mut self) -> Result<Option<Journal>> {
        Ok(self.journal.clone())
    }
    fn store_journal(&mut self, journal: &Journal) -> Result<()> {
        self.journal = Some(journal.clone());
        Ok(())
    }
    fn clear_journal(&mut self) -> Result<()> {
        self.journal = None;
        Ok(())
    }
}

fn plan() -> TunPlan {
    TunPlan::parse(plan_value()).unwrap()
}

fn kind(error: anyhow::Error) -> ErrorKind {
    ServiceError::from(error).kind
}

fn physical_routes(fake: &Fake) -> Vec<String> {
    fake.table
        .iter()
        .filter(|route| route.luid == PHYSICAL && !route.destination.is_default())
        .map(|route| format!("{} via {}", route.destination, route.next_hop))
        .collect()
}

#[test]
fn activation_journals_first_and_stop_restores_everything() {
    let mut fake = Fake::new();
    let (mut session, pipe) = Session::prepare(&mut fake, plan(), 5).unwrap();
    assert_eq!(pipe, 1005);
    assert!(fake.journal.is_none() && fake.table.len() == 1);
    assert_eq!(session.activate(&mut fake).unwrap(), DnsMode::Policy);
    assert!(fake.policy);
    assert_eq!(
        physical_routes(&fake),
        ["198.51.100.0/24 via 192.0.2.1", "2001:db8::/32 via fe80::1"]
    );
    let tunnel: Vec<_> = fake
        .table
        .iter()
        .filter(|route| route.luid == TUNNEL)
        .map(|route| route.destination.to_string())
        .collect();
    assert_eq!(
        tunnel,
        [
            "192.0.2.0/24",
            "0.0.0.0/1",
            "128.0.0.0/1",
            "::/1",
            "8000::/1",
            "198.18.0.2/32"
        ]
    );
    assert_eq!(fake.journal.as_ref().unwrap().routes.len(), 2);
    session.validate(&mut fake).unwrap();
    assert_eq!(
        kind(session.activate(&mut fake).unwrap_err()),
        ErrorKind::AlreadyActive
    );
    session.stop(&mut fake).unwrap();
    assert!(fake.journal.is_none() && !fake.policy);
    assert!(physical_routes(&fake).is_empty());
}

#[test]
fn failed_activation_rolls_back_and_failed_rollback_keeps_the_journal() {
    let mut fake = Fake::new();
    fake.fail_add = Some("::/1".parse().unwrap());
    let (mut session, _) = Session::prepare(&mut fake, plan(), 5).unwrap();
    assert_eq!(
        kind(session.activate(&mut fake).unwrap_err()),
        ErrorKind::Failed
    );
    assert!(fake.journal.is_none() && physical_routes(&fake).is_empty());

    fake.fail_delete = true;
    assert_eq!(
        kind(session.activate(&mut fake).unwrap_err()),
        ErrorKind::RecoveryFailed
    );
    assert!(fake.journal.is_some());
    assert_eq!(
        kind(Session::prepare(&mut fake, plan(), 6).err().unwrap()),
        ErrorKind::RecoveryFailed
    );
    fake.fail_delete = false;
    Session::prepare(&mut fake, plan(), 6).unwrap();
    assert!(fake.journal.is_none() && physical_routes(&fake).is_empty());
}

#[test]
fn failed_stop_keeps_the_session_and_the_journal_for_a_retry() {
    let mut fake = Fake::new();
    let (mut session, _) = Session::prepare(&mut fake, plan(), 5).unwrap();
    session.activate(&mut fake).unwrap();
    fake.fail_delete = true;
    assert_eq!(
        kind(session.stop(&mut fake).unwrap_err()),
        ErrorKind::RecoveryFailed
    );
    assert!(fake.journal.is_some());
    assert_eq!(
        kind(session.activate(&mut fake).unwrap_err()),
        ErrorKind::AlreadyActive
    );
    fake.fail_delete = false;
    session.stop(&mut fake).unwrap();
    assert!(fake.journal.is_none() && !fake.policy);
    assert!(physical_routes(&fake).is_empty());
}

#[test]
fn existing_exclusions_are_kept_and_never_journaled() {
    let mut fake = Fake::new();
    let foreign = Route {
        destination: "198.51.100.0/24".parse().unwrap(),
        luid: 9,
        next_hop: "203.0.113.1".parse().unwrap(),
    };
    fake.table.push(foreign.clone());
    let (mut session, _) = Session::prepare(&mut fake, plan(), 5).unwrap();
    session.activate(&mut fake).unwrap();
    let journal = fake.journal.clone().unwrap();
    assert!(
        journal
            .routes
            .iter()
            .all(|route| route.destination != foreign.destination)
    );
    session.stop(&mut fake).unwrap();
    assert!(fake.table.contains(&foreign));
}

#[test]
fn network_and_ownership_changes_end_the_session() {
    let mut fake = Fake::new();
    let (mut session, _) = Session::prepare(&mut fake, plan(), 5).unwrap();
    fake.gateway = 2;
    assert_eq!(
        kind(session.activate(&mut fake).unwrap_err()),
        ErrorKind::NetworkChanged
    );
    fake.gateway = 1;
    session.activate(&mut fake).unwrap();
    fake.policy = false;
    assert_eq!(
        kind(session.validate(&mut fake).unwrap_err()),
        ErrorKind::OwnershipChanged
    );
    fake.policy = true;
    let excluded = fake.journal.as_ref().unwrap().routes[0].clone();
    fake.table.retain(|route| route != &excluded);
    assert_eq!(
        kind(session.validate(&mut fake).unwrap_err()),
        ErrorKind::OwnershipChanged
    );
    fake.bridge_dead = true;
    assert_eq!(
        kind(session.validate(&mut fake).unwrap_err()),
        ErrorKind::OwnershipChanged
    );
    session.stop(&mut fake).unwrap();
}

#[test]
fn removed_tunnel_routes_or_changed_adapter_dns_end_the_session() {
    for group_policy in [false, true] {
        let mut fake = Fake::new();
        fake.group_policy = group_policy;
        let (mut session, _) = Session::prepare(&mut fake, plan(), 5).unwrap();
        session.activate(&mut fake).unwrap();
        session.validate(&mut fake).unwrap();
        let half: Prefix = "128.0.0.0/1".parse().unwrap();
        let row = fake
            .table
            .iter()
            .position(|route| route.destination == half && route.luid == TUNNEL)
            .unwrap();
        let removed = fake.table.remove(row);
        assert_eq!(
            kind(session.validate(&mut fake).unwrap_err()),
            ErrorKind::OwnershipChanged
        );
        fake.table.push(removed);
        session.validate(&mut fake).unwrap();
        fake.adapter_changed = true;
        assert_eq!(
            kind(session.validate(&mut fake).unwrap_err()),
            ErrorKind::OwnershipChanged
        );
        session.stop(&mut fake).unwrap();
    }
}

#[test]
fn group_policy_falls_back_to_adapter_dns() {
    let mut fake = Fake::new();
    fake.group_policy = true;
    let (mut session, _) = Session::prepare(&mut fake, plan(), 5).unwrap();
    assert_eq!(session.activate(&mut fake).unwrap(), DnsMode::AdapterOnly);
    session.validate(&mut fake).unwrap();
    session.stop(&mut fake).unwrap();
}

#[test]
fn plans_without_ipv6_or_with_a_bypassed_default_add_no_halves() {
    let mut value = plan_value();
    value["ipv6_address"] = serde_json::Value::Null;
    value["capture_plan"]["ipv4"]["excluded_routes"] = serde_json::json!(["0.0.0.0/0"]);
    value["capture_plan"]["ipv4"]["included_routes"] = serde_json::json!(["192.0.2.0/24"]);
    let plan = TunPlan::parse(value).unwrap();
    let physical = Fake::new().physical(&plan).unwrap();
    let routes: Vec<_> = planned_routes(&plan, &physical, TUNNEL)
        .unwrap()
        .into_iter()
        .map(|route| route.destination.to_string())
        .collect();
    assert_eq!(routes, ["192.0.2.0/24", "198.18.0.2/32"]);
    let journal = Journal {
        version: 1,
        routes: vec![Route {
            destination: "0.0.0.0/0".parse().unwrap(),
            luid: PHYSICAL,
            next_hop: "192.0.2.1".parse().unwrap(),
        }],
        resolver_policy: false,
    };
    assert!(journal.validate().is_err());
}
