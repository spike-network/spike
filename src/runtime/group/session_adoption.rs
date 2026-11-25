//! Tunnel sessions carried across a profile reload.
//!
//! A WireGuard or Tailscale session holds a handshake, a daemon and a login.
//! When a reload leaves a tunnel policy's line, its own section and its
//! underlying chain unchanged, the replacement engine shares the running
//! session instead of starting another. The session is pooled under the new
//! engine's scope while the new snapshot is prepared; its policy-routed
//! transports move to the new engine when that snapshot becomes active.

use super::*;
use crate::runtime::outbound::{tailscale, wireguard};
use tracing::{debug, info};

pub(in crate::runtime::group) enum AdoptedSession {
    WireGuard {
        policy: String,
        underlying: Option<String>,
        config: Arc<wireguard::WireGuardConfig>,
        dial_options: outbound::DialOptions,
        adoption: wireguard::SessionAdoption,
    },
    Tailscale {
        policy: String,
        underlying: Option<String>,
        /// Pooled under the scope traffic dials use, not the warm-up scope.
        dialed: bool,
        rebinding: tailscale::SessionRebinding,
    },
}

impl PolicyEngine {
    /// Share `previous`'s tunnel sessions whose policies are unchanged.
    /// Call before starting this engine's warm sessions, so an adopted
    /// tunnel is not started a second time.
    pub(crate) fn adopt_tunnel_sessions(
        self: &Arc<Self>,
        previous: &Arc<PolicyEngine>,
        probe_resolver: &Arc<DnsResolver>,
    ) {
        let policies = self
            .table
            .leaves
            .iter()
            .filter(|(_, leaf)| {
                matches!(
                    leaf.outbound,
                    Outbound::WireGuard(_) | Outbound::Tailscale(_)
                )
            })
            .map(|(policy, _)| policy.as_str())
            .collect::<Vec<_>>();
        if policies.is_empty() {
            return;
        }
        let current = history::transport_fingerprints(&self.table, self.dial_opts, &policies);
        let earlier =
            history::transport_fingerprints(&previous.table, previous.dial_opts, &policies);
        let mut adopted = Vec::new();
        for ((policy, current), earlier) in policies.into_iter().zip(current).zip(earlier) {
            if current.is_none() || current != earlier {
                continue;
            }
            let (Some(leaf), Some(previous_leaf)) = (
                self.table.leaves.get(policy),
                previous.table.leaves.get(policy),
            ) else {
                continue;
            };
            let dial_options = leaf.physical_dial_options(self.dial_options());
            let previous_options = previous_leaf.physical_dial_options(previous.dial_options());
            if dial_options.physical_identity() != previous_options.physical_identity()
                || dial_options.ecn != previous_options.ecn
            {
                continue;
            }
            match &leaf.outbound {
                Outbound::WireGuard(config) => {
                    let underlying = config.transport_underlying(leaf.underlying.as_deref());
                    if let Some(adoption) = wireguard::adopt_session(
                        previous.reusable_transport_scope(policy, underlying),
                        self.reusable_transport_scope(policy, underlying),
                        config,
                        dial_options.physical_identity(),
                        dial_options.ecn,
                    ) {
                        adopted.push(AdoptedSession::WireGuard {
                            policy: policy.to_string(),
                            underlying: underlying.map(str::to_string),
                            config: Arc::clone(config),
                            dial_options,
                            adoption,
                        });
                    }
                }
                Outbound::Tailscale(config) if leaf.shadow_tls.is_none() => {
                    let underlying = leaf
                        .underlying
                        .as_deref()
                        .filter(|underlying| *underlying != "DIRECT");
                    let router = config
                        .auto_add_magic_dns_rule()
                        .then(|| self.runtime_router_handle())
                        .flatten();
                    let scopes = [
                        (
                            previous.tailscale_warm_scope(policy, underlying),
                            self.tailscale_warm_scope(policy, underlying),
                            false,
                        ),
                        (
                            previous.reusable_transport_scope(policy, underlying),
                            self.reusable_transport_scope(policy, underlying),
                            true,
                        ),
                    ];
                    for (previous_scope, scope, dialed) in scopes {
                        let derp = underlying.map(|underlying| {
                            self.tailscale_underlying_dial(
                                underlying.to_string(),
                                Vec::new(),
                                Some(Arc::clone(probe_resolver)),
                            )
                        });
                        if let Some(rebinding) = tailscale::adopt_session(
                            previous_scope,
                            scope,
                            config,
                            &self.directories,
                            dial_options,
                            tailscale::PolicyTransportDials {
                                derp,
                                control: self.tailscale_control_dial(policy, config, underlying),
                            },
                            router.clone(),
                        ) {
                            adopted.push(AdoptedSession::Tailscale {
                                policy: policy.to_string(),
                                underlying: underlying.map(str::to_string),
                                dialed,
                                rebinding,
                            });
                        }
                    }
                }
                _ => {}
            }
        }
        if adopted.is_empty() {
            return;
        }
        info!(
            sessions = adopted.len(),
            "kept tunnel sessions whose policies are unchanged"
        );
        self.adopted_sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .extend(adopted);
    }

    /// Route adopted sessions through this engine. Call when its snapshot
    /// becomes active, after group selections are applied.
    pub(crate) fn activate_adopted_sessions(self: &Arc<Self>, probe_resolver: &Arc<DnsResolver>) {
        let adopted = std::mem::take(
            &mut *self
                .adopted_sessions
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
        );
        for session in adopted {
            match session {
                AdoptedSession::Tailscale {
                    policy,
                    underlying,
                    dialed,
                    rebinding,
                } => {
                    // Applied selections advance route generations.
                    if dialed {
                        rebinding
                            .alias(self.reusable_transport_scope(&policy, underlying.as_deref()));
                    }
                    rebinding.bind_host_resolver(Arc::clone(probe_resolver));
                    rebinding.apply();
                }
                AdoptedSession::WireGuard {
                    policy,
                    underlying,
                    config,
                    dial_options,
                    adoption,
                } => {
                    adoption.alias(self.reusable_transport_scope(&policy, underlying.as_deref()));
                    let session = Arc::clone(adoption.session());
                    session.rebind_endpoint_resolver(Some(Arc::clone(probe_resolver)));
                    let Some(underlying) = underlying else {
                        continue;
                    };
                    let peers = session.underlying_peers().collect::<Vec<_>>();
                    if peers.is_empty() {
                        continue;
                    }
                    let engine = Arc::downgrade(self);
                    let probe_resolver = Arc::clone(probe_resolver);
                    let reopen = async move {
                        for peer in peers {
                            let Some(engine) = engine.upgrade() else {
                                return;
                            };
                            if engine.is_retired() {
                                return;
                            }
                            let Some(endpoint) = config.peers().get(peer) else {
                                continue;
                            };
                            match crate::runtime::udp_relay::open_policy_datagram(
                                &engine,
                                &underlying,
                                endpoint.endpoint_host(),
                                Vec::new(),
                                crate::runtime::limits::DEFAULT_UDP_SESSION_IDLE_TIMEOUT,
                                dial_options,
                                Some(Arc::clone(&probe_resolver)),
                            )
                            .await
                            {
                                Ok(datagram) => {
                                    if engine.is_retired() {
                                        return;
                                    }
                                    session.replace_underlying_transport(peer, datagram).await;
                                }
                                // The previous transport stays in use.
                                Err(error) => debug!(
                                    policy,
                                    error = %format!("{error:#}"),
                                    "WireGuard underlying transport not reopened"
                                ),
                            }
                        }
                    };
                    drop(self.metrics.outbound_traffic_context().spawn(reopen));
                }
            }
        }
    }
}
