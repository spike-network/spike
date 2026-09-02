//! Shared cleanup helpers for the Linux transparent UDP session tables.

use crate::runtime::group::UdpGroupChoice;
use crate::runtime::udp_relay::UDP_ROUTE_CACHE_TTL;
use std::collections::HashMap;
use std::hash::Hash;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TransparentUdpRouteIdentity {
    pub(crate) revision: u64,
    pub(crate) policy: String,
    pub(crate) leaf_name: String,
    pub(crate) leaf_generation: u64,
    pub(crate) smart_group: Option<String>,
    pub(crate) smart_target_host: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct TransparentUdpRouteState {
    pub(crate) identity: TransparentUdpRouteIdentity,
    pub(crate) root_generation: u64,
    pub(crate) group_choices: Vec<UdpGroupChoice>,
    pub(crate) host: String,
    pub(crate) protocol: &'static str,
    pub(crate) resolved_at: Instant,
}

impl TransparentUdpRouteState {
    pub(crate) fn is_fresh(&self, revision: u64, root_generation: u64) -> bool {
        self.identity.revision == revision
            && self.root_generation == root_generation
            && self.resolved_at.elapsed() < UDP_ROUTE_CACHE_TTL
    }

    pub(crate) fn leaf_is_current(
        &self,
        revision: u64,
        policy: &str,
        root_generation: u64,
    ) -> bool {
        self.identity.revision == revision
            && self.identity.policy.eq_ignore_ascii_case(policy)
            && self.root_generation == root_generation
    }

    pub(crate) fn same_transport(&self, other: &Self) -> bool {
        self.identity == other.identity
    }
}

pub(crate) const CLOSED_SESSION_PRUNE_INTERVAL: Duration = Duration::from_secs(30);

/// Retire the current flow when its transport has already closed.
///
/// Keeping this lookup separate from the table-wide maintenance pass makes
/// the steady-state packet path independent of the number of other flows.
pub(crate) fn retire_closed_flow<K, V>(
    sessions: &mut HashMap<K, V>,
    flow: &K,
    is_closed: impl FnOnce(&V) -> bool,
    retire: impl FnOnce(V),
) -> bool
where
    K: Eq + Hash,
{
    if !sessions.get(flow).is_some_and(is_closed) {
        return false;
    }

    if let Some(session) = sessions.remove(flow) {
        retire(session);
        true
    } else {
        false
    }
}

/// Retire every closed session without allocating a temporary key list.
///
/// Callers use this only before opening a new transport or from their
/// low-frequency maintenance tick; it must not run for every packet.
pub(crate) fn prune_closed_sessions<K, V>(
    sessions: &mut HashMap<K, V>,
    mut is_closed: impl FnMut(&V) -> bool,
    mut retire: impl FnMut(V),
) where
    K: Eq + Hash,
{
    for (_, session) in sessions.extract_if(|_, session| is_closed(session)) {
        retire(session);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::group::policy_identity_key;
    use std::cell::Cell;

    fn route_state() -> TransparentUdpRouteState {
        TransparentUdpRouteState {
            identity: TransparentUdpRouteIdentity {
                revision: 7,
                policy: "G".into(),
                leaf_name: "DIRECT".into(),
                leaf_generation: 3,
                smart_group: None,
                smart_target_host: None,
            },
            root_generation: 11,
            group_choices: Vec::new(),
            host: "example.com".into(),
            protocol: "UDP",
            resolved_at: Instant::now(),
        }
    }

    #[test]
    fn route_reuses_leaf_until_revision_or_generation_changes() {
        let mut route = route_state();
        assert!(route.is_fresh(7, 11));
        assert!(route.leaf_is_current(7, "G", 11));

        route.resolved_at = Instant::now() - UDP_ROUTE_CACHE_TTL;
        assert!(!route.is_fresh(7, 11));
        assert!(
            route.leaf_is_current(7, "G", 11),
            "rule TTL must not advance a sticky group cursor"
        );
        assert!(!route.leaf_is_current(8, "G", 11));
        assert!(!route.leaf_is_current(7, "G", 12));
        assert!(!route.leaf_is_current(7, "Other", 11));

        let mut changed_root = route_state();
        changed_root.root_generation = 12;
        assert!(route.same_transport(&changed_root));

        let mut changed_leaf = route_state();
        changed_leaf.identity.leaf_generation = 4;
        assert!(!route.same_transport(&changed_leaf));

        let mut changed_smart_context = route_state();
        changed_smart_context.identity.smart_group = Some("Adaptive".into());
        changed_smart_context.identity.smart_target_host = Some("example.com".into());
        assert!(!route.same_transport(&changed_smart_context));

        let mut mixed_case = route_state();
        mixed_case.identity.policy = policy_identity_key("MixedCaseGroup");
        let first_packet_key = mixed_case.identity.policy.clone();
        mixed_case.identity.policy = policy_identity_key("mIXEDcASEgROUP");
        assert_eq!(mixed_case.identity.policy, first_packet_key);
        assert!(mixed_case.leaf_is_current(7, "MIXEDCASEGROUP", 11));
    }

    #[derive(Debug)]
    struct TestSession {
        closed: bool,
    }

    #[test]
    fn active_flow_packets_only_probe_the_current_session() {
        const OTHER_SESSIONS: usize = 1_024;
        const PACKETS: usize = 64;

        let active_flow = 0_u32;
        let mut sessions = HashMap::from([(active_flow, TestSession { closed: false })]);
        sessions.extend((1..=OTHER_SESSIONS as u32).map(|flow| {
            (
                flow,
                TestSession {
                    closed: flow % 2 == 0,
                },
            )
        }));
        let probes = Cell::new(0);

        for _ in 0..PACKETS {
            assert!(!retire_closed_flow(
                &mut sessions,
                &active_flow,
                |session| {
                    probes.set(probes.get() + 1);
                    session.closed
                },
                |_| panic!("active session must not be retired"),
            ));
        }

        assert_eq!(probes.get(), PACKETS);
        assert_eq!(sessions.len(), OTHER_SESSIONS + 1);
    }

    #[test]
    fn new_flow_prune_retires_all_closed_sessions() {
        let mut sessions = HashMap::from([
            (1_u32, TestSession { closed: true }),
            (2, TestSession { closed: false }),
            (3, TestSession { closed: true }),
        ]);
        let probes = Cell::new(0);
        let retired = Cell::new(0);

        prune_closed_sessions(
            &mut sessions,
            |session| {
                probes.set(probes.get() + 1);
                session.closed
            },
            |_| retired.set(retired.get() + 1),
        );

        assert_eq!(probes.get(), 3);
        assert_eq!(retired.get(), 2);
        assert_eq!(sessions.len(), 1);
        assert!(sessions.contains_key(&2));
    }
}
