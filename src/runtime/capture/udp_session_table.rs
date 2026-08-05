//! Shared cleanup helpers for the Linux transparent UDP session tables.

use std::collections::HashMap;
use std::hash::Hash;
use std::time::Duration;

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
    use std::cell::Cell;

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
