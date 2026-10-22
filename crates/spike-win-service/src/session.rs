//! One application's TUN session: prepare → activate → validate → stop.
//!
//! Privileged effects go through [`Platform`] so the transaction is tested
//! without changing a real route table. Every persistent effect is journaled
//! before it happens; the adapter itself, and with it every route through it,
//! disappears when its handle closes. Physical routes, name resolution and
//! owned IPv4 forwarding changes share the durable recovery journal.

use crate::plan::{FamilyRoutes, Prefix, TunPlan};
use crate::protocol::{DnsMode, ErrorKind, ServiceError};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

mod gateway;

const MAX_JOURNAL_ROUTES: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    pub destination: Prefix,
    pub luid: u64,
    /// Unspecified for an on-link route.
    pub next_hop: IpAddr,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Journal {
    pub version: u32,
    pub routes: Vec<Route>,
    pub resolver_policy: bool,
    /// IPv4 interfaces this session changed from disabled to enabled.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forwarding: Vec<u64>,
}

impl Journal {
    pub fn validate(&self) -> Result<()> {
        ensure!(self.version == 1, "unsupported recovery journal");
        ensure!(
            self.forwarding.len() <= 2
                && self.forwarding.iter().all(|luid| *luid != 0)
                && self.forwarding.iter().collect::<BTreeSet<_>>().len() == self.forwarding.len(),
            "invalid forwarding recovery journal"
        );
        ensure!(
            self.routes.len() <= MAX_JOURNAL_ROUTES,
            "recovery journal is too large"
        );
        ensure!(
            self.routes
                .iter()
                .all(|route| !route.destination.is_default() && route.luid != 0),
            "invalid recovery journal route"
        );
        Ok(())
    }
}

/// The outlet a session was prepared on. Any change ends the session: the
/// application restarts Enhanced Mode for the new network, as on macOS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Physical {
    pub luid: u64,
    pub ipv4_gateway: IpAddr,
    pub ipv6_gateway: Option<IpAddr>,
    pub addresses: BTreeSet<IpAddr>,
}

pub trait Platform {
    type Adapter;

    /// Resolves the outlet; fails unless it is the preferred default route.
    fn physical(&mut self, plan: &TunPlan) -> Result<Physical>;
    /// Creates the adapter with its addresses, MTU, metric and DNS server.
    fn open_adapter(&mut self, plan: &TunPlan) -> Result<Self::Adapter>;
    fn adapter_luid(&self, adapter: &Self::Adapter) -> u64;
    /// Starts the packet bridge and returns the application's pipe end as a
    /// handle value in the process `client` refers to.
    fn bridge(&mut self, adapter: &mut Self::Adapter, client: u64) -> Result<u64>;
    fn bridge_alive(&self, adapter: &Self::Adapter) -> bool;
    /// Whether the adapter still has the metric and DNS server it was
    /// created with.
    fn adapter_configured(&mut self, adapter: &Self::Adapter, plan: &TunPlan) -> Result<bool>;
    fn routes(&mut self) -> Result<Vec<Route>>;
    fn add_route(&mut self, route: &Route) -> Result<()>;
    /// Removes the exact route; an already missing route is not an error.
    fn delete_route(&mut self, route: &Route) -> Result<()>;
    /// Installs the catch-all policy rule; `false` when Group Policy owns
    /// the rule table and local rules would be ignored.
    fn set_resolver_policy(&mut self) -> Result<bool>;
    fn resolver_policy_present(&mut self) -> Result<bool>;
    fn clear_resolver_policy(&mut self) -> Result<()>;
    fn load_journal(&mut self) -> Result<Option<Journal>>;
    fn store_journal(&mut self, journal: &Journal) -> Result<()>;
    fn clear_journal(&mut self) -> Result<()>;
    /// None means the interface no longer exists; never probes the network.
    fn ipv4_forwarding(&mut self, luid: u64) -> Result<Option<bool>>;
    fn set_ipv4_forwarding(&mut self, luid: u64, enabled: bool) -> Result<()>;
}

pub struct Session<P: Platform> {
    plan: TunPlan,
    physical: Physical,
    adapter: P::Adapter,
    active: Option<DnsMode>,
    gateway: bool,
    /// Every route through the adapter, including those it already had;
    /// they vanish with the adapter, so they are checked but not journaled.
    tunnel_routes: Vec<Route>,
}

impl<P: Platform> Session<P> {
    /// Creates the adapter and bridge. Nothing outside the new adapter
    /// changes, so a failure here leaves the system as it was.
    pub fn prepare(platform: &mut P, plan: TunPlan, client: u64) -> Result<(Self, u64)> {
        plan.validate()
            .map_err(|error| ServiceError::new(ErrorKind::InvalidRequest, format!("{error:#}")))?;
        // No session owns a journal here, so it is left over: retry it.
        restore(platform).map_err(|error| {
            ServiceError::new(
                ErrorKind::RecoveryFailed,
                format!("a previous TUN session is not fully restored: {error:#}"),
            )
        })?;
        let physical = platform.physical(&plan)?;
        let mut adapter = platform.open_adapter(&plan)?;
        let pipe = platform.bridge(&mut adapter, client)?;
        Ok((
            Self {
                plan,
                physical,
                adapter,
                active: None,
                gateway: false,
                tunnel_routes: Vec::new(),
            },
            pipe,
        ))
    }

    pub fn activate(&mut self, platform: &mut P) -> Result<DnsMode> {
        if self.active.is_some() {
            return Err(ServiceError::new(
                ErrorKind::AlreadyActive,
                "TUN routes are already active",
            )
            .into());
        }
        self.check_network(platform)?;
        if platform.load_journal()?.is_some() {
            return Err(recovery_pending());
        }
        let tunnel = platform.adapter_luid(&self.adapter);
        let planned = planned_routes(&self.plan, &self.physical, tunnel)?;
        let table = platform.routes()?;
        self.tunnel_routes = planned
            .iter()
            .filter(|route| route.luid == tunnel)
            .cloned()
            .collect();
        let routes: Vec<Route> = planned
            .into_iter()
            .filter(|route| !already_satisfied(route, &table, tunnel))
            .collect();
        let journal = Journal {
            version: 1,
            routes: routes
                .iter()
                .filter(|route| route.luid != tunnel)
                .cloned()
                .collect(),
            resolver_policy: true,
            forwarding: Vec::new(),
        };
        platform.store_journal(&journal)?;
        let applied = (|| -> Result<DnsMode> {
            for route in &routes {
                platform.add_route(route)?;
            }
            self.check_network(platform)?;
            Ok(if platform.set_resolver_policy()? {
                DnsMode::Policy
            } else {
                DnsMode::AdapterOnly
            })
        })();
        match applied {
            Ok(mode) => {
                self.active = Some(mode);
                Ok(mode)
            }
            Err(error) => match restore(platform) {
                Ok(()) => Err(error),
                Err(recovery) => Err(ServiceError::new(
                    ErrorKind::RecoveryFailed,
                    format!("{error:#}; recovery is incomplete: {recovery:#}"),
                )
                .into()),
            },
        }
    }

    pub fn validate(&mut self, platform: &mut P) -> Result<()> {
        ensure!(
            platform.bridge_alive(&self.adapter),
            ServiceError::new(ErrorKind::OwnershipChanged, "the packet bridge stopped")
        );
        self.check_network(platform)?;
        let Some(mode) = self.active else {
            return Ok(());
        };
        let Some(journal) = platform.load_journal()? else {
            return Err(ownership_changed("the recovery journal disappeared"));
        };
        let table = platform.routes()?;
        ensure!(
            journal
                .routes
                .iter()
                .chain(&self.tunnel_routes)
                .all(|route| table.contains(route)),
            ownership_changed("TUN route ownership changed; restart Enhanced Mode")
        );
        // In adapter-only mode the adapter's server is the only DNS path.
        ensure!(
            platform.adapter_configured(&self.adapter, &self.plan)?,
            ownership_changed("the TUN adapter's DNS or metric changed; restart Enhanced Mode")
        );
        if mode == DnsMode::Policy {
            ensure!(
                platform.resolver_policy_present()?,
                ownership_changed("TUN name resolution policy was removed; restart Enhanced Mode")
            );
        }
        Ok(())
    }

    /// Restores the system network, then drops the adapter.
    /// Undoes the journaled changes. On failure the journal stays and the
    /// session is still active, so its owner keeps the duty to retry; the
    /// adapter closes only when the session is dropped.
    pub fn stop(&mut self, platform: &mut P) -> Result<()> {
        restore(platform).map_err(|error| {
            anyhow::Error::from(ServiceError::new(
                ErrorKind::RecoveryFailed,
                format!("{error:#}"),
            ))
        })?;
        self.active = None;
        self.gateway = false;
        Ok(())
    }

    fn check_network(&self, platform: &mut P) -> Result<()> {
        let current = platform
            .physical(&self.plan)
            .map_err(|error| ServiceError::new(ErrorKind::NetworkChanged, format!("{error:#}")))?;
        ensure!(
            current == self.physical,
            ServiceError::new(
                ErrorKind::NetworkChanged,
                "the physical network changed; restart Enhanced Mode"
            )
        );
        Ok(())
    }
}

fn recovery_pending() -> anyhow::Error {
    ServiceError::new(
        ErrorKind::RecoveryFailed,
        "a previous TUN session is not fully restored",
    )
    .into()
}

fn ownership_changed(message: &str) -> anyhow::Error {
    ServiceError::new(ErrorKind::OwnershipChanged, message).into()
}

/// Undoes every journaled change. The journal stays on any failure so the
/// next attempt, or the next service start, retries.
pub fn restore<P: Platform>(platform: &mut P) -> Result<()> {
    let forwarding = gateway::restore_forwarding(platform);
    let Some(journal) = platform.load_journal()? else {
        return forwarding;
    };
    journal.validate()?;
    let mut errors: Vec<String> = forwarding
        .err()
        .map(|error| format!("{error:#}"))
        .into_iter()
        .collect();
    if journal.resolver_policy
        && let Err(error) = platform.clear_resolver_policy()
    {
        errors.push(format!("{error:#}"));
    }
    match platform.routes() {
        Ok(table) => {
            for route in journal.routes.iter().rev() {
                if table.contains(route)
                    && let Err(error) = platform.delete_route(route)
                {
                    errors.push(format!("{error:#}"));
                }
            }
        }
        Err(error) => errors.push(format!("{error:#}")),
    }
    ensure!(
        errors.is_empty(),
        "TUN restore failed: {}",
        errors.join("; ")
    );
    platform.clear_journal()
}

/// Exclusions leave through the physical gateway; inclusions, the two
/// halves of a full tunnel and the reserved resolver go to the adapter.
/// Unlike macOS, no scoped physical default is needed: the Core binds its
/// own sockets to the outlet with `IP_UNICAST_IF`, and the outlet's 0/0
/// route stays in place.
pub fn planned_routes(plan: &TunPlan, physical: &Physical, tunnel: u64) -> Result<Vec<Route>> {
    let mut routes = Vec::new();
    let mut family = |family: FamilyRoutes, gateway: IpAddr, halves: [Prefix; 2]| {
        for &prefix in &family.excluded {
            if !prefix.is_default() && !prefix.is_loopback() {
                routes.push(Route {
                    destination: prefix,
                    luid: physical.luid,
                    next_hop: gateway,
                });
            }
        }
        let on_tunnel = |destination| Route {
            destination,
            luid: tunnel,
            next_hop: unspecified(gateway),
        };
        routes.extend(
            family
                .included
                .into_iter()
                .filter(|prefix| !prefix.is_default())
                .map(on_tunnel),
        );
        if !family.excluded.iter().any(|prefix| prefix.is_default()) {
            routes.extend(halves.map(on_tunnel));
        }
    };
    family(
        plan.ipv4_routes()?,
        physical.ipv4_gateway,
        ["0.0.0.0/1".parse()?, "128.0.0.0/1".parse()?],
    );
    if plan.ipv6_address.is_some() {
        let gateway = physical.ipv6_gateway.ok_or_else(|| {
            ServiceError::new(
                ErrorKind::NetworkChanged,
                "no usable physical IPv6 default gateway",
            )
        })?;
        family(
            plan.ipv6_routes()?,
            gateway,
            ["::/1".parse()?, "8000::/1".parse()?],
        );
    }
    let resolver: Prefix = "198.18.0.2/32".parse()?;
    routes.retain(|route| route.destination != resolver);
    routes.push(Route {
        destination: resolver,
        luid: tunnel,
        next_hop: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
    });
    let mut seen = BTreeSet::new();
    routes.retain(|route| seen.insert((route.destination, route.luid)));
    Ok(routes)
}

fn unspecified(family: IpAddr) -> IpAddr {
    match family {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    }
}

/// An exclusion only has to keep its prefix off the adapter. A route for the
/// same prefix through any other interface, such as the LAN or another VPN,
/// already does that, and adding a competing one could break its owner.
fn already_satisfied(route: &Route, table: &[Route], tunnel: u64) -> bool {
    if table.contains(route) {
        return true;
    }
    route.luid != tunnel
        && table
            .iter()
            .any(|row| row.destination == route.destination && row.luid != tunnel)
}

#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;
