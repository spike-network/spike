//! SOCKS5 UDP ASSOCIATE inbound + multiplexed UDP outbound sessions.
//!
//! One TCP control channel owns a UDP socket. Client datagrams are demuxed by
//! `(client_addr, policy, detected_protocol)` into long-lived outbound sessions
//! that carry many packets (and destinations) until the control channel closes or idle.
//!
//! Outbounds: DIRECT, SS AEAD-2017 / SS2022, SOCKS5 / SOCKS5-TLS, Trojan
//! (+ optional WS), Hysteria2, TUIC, VMess, AnyTLS UoT v2, and HTTP/2
//! CONNECT-UDP capsules, and MASQUE CONNECT-UDP over HTTP/3 Datagrams.

#[cfg(feature = "bench-internals")]
#[doc(hidden)]
pub mod bench;
mod cache;
mod outbound_sessions;
mod session;

pub(crate) use crate::runtime::transport::PolicyDatagram;
use cache::*;
pub(crate) use outbound_sessions::is_quic_initial;
use outbound_sessions::*;
#[cfg(test)]
pub(crate) use outbound_sessions::{Socks5UdpServer, Socks5UdpTransport, session_socks5};
use session::*;
pub(crate) use session::{
    UdpReplySink, UdpSessionHandle, UdpSessionLog, UdpSessionPacket, UdpSessionRoute,
};

use crate::runtime::dns::tproxy_socket::TproxyUdpReplySocket;
use crate::runtime::dns::{DnsCacheToken, DnsResolver};
use crate::runtime::group::{PolicyEngine, UdpGroupChoice};
use crate::runtime::outbound::hysteria2::{
    Hy2Config, connect_hysteria2_udp, connect_hysteria2_udp_over_policy,
};
use crate::runtime::outbound::shadow_tls::ShadowTlsConfig;
use crate::runtime::outbound::ss::{
    Ss2022UdpSession, SsAead2017Udp, SsMethod, SsStreamUdp, encode_addr, parse_addr,
};
use crate::runtime::outbound::tuic::{TuicConfig, connect_tuic_udp, connect_tuic_udp_over_policy};
use crate::runtime::outbound::{DialOptions, Outbound};
use crate::runtime::policy::LeafPolicy;
use crate::runtime::stats::{ConnectionLog, format_error_chain};
use anyhow::{Context, Result, bail};
use spike_transport::AnyStream;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::{OwnedSemaphorePermit, mpsc, oneshot};
use tokio::task::{JoinHandle, JoinSet};
use tracing::{Instrument, debug, info};

// Short TTL keeps rule matching off the hot path while still refreshing
// time-dependent routing inputs. Group state uses an explicit generation.
pub(crate) const UDP_ROUTE_CACHE_TTL: Duration = Duration::from_secs(5);
const DIRECT_ADDRESS_CACHE_POSITIVE_TTL: Duration = Duration::from_secs(60);
const DIRECT_ADDRESS_CACHE_NEGATIVE_TTL: Duration = Duration::from_secs(5);
const MAX_DIRECT_ADDRESS_CACHE_ENTRIES: usize = 512;
const MAX_DIRECT_ADDRESSES_PER_DESTINATION: usize = 32;
const MAX_SNELL_QPM_FLOWS_PER_SESSION: usize = 256;
const MAX_SNELL_V5_DESTINATIONS_PER_SESSION: usize = 512;
const MAX_VMESS_UDP_FLOWS_PER_SESSION: usize = 256;
const MAX_H2_CONNECT_UDP_FLOWS_PER_SESSION: usize = 256;
const MAX_MASQUE_CONNECT_UDP_FLOWS_PER_SESSION: usize = 256;
const UDP_SESSION_SHUTDOWN_GRACE: Duration = Duration::from_millis(250);

pub(crate) async fn open_udp_session(
    reply_sink: UdpReplySink,
    log: UdpSessionLog,
    route: UdpSessionRoute,
    conn_log: Arc<ConnectionLog>,
    idle_timeout: Duration,
    dial_options: DialOptions,
    permit: Option<OwnedSemaphorePermit>,
) -> Result<UdpSessionHandle> {
    let UdpSessionRoute {
        preferred_source_port,
        engine,
        resolver,
        policy,
        group,
        rule,
        rule_value,
        matched_sub_rules,
        leaf_name,
        leaf,
        smart_group,
        smart_target_host,
        group_choices,
        dns,
        pre_matching,
    } = route;
    if let Outbound::Reject(reject) = &leaf.outbound {
        return Err(crate::runtime::reject::RejectError::new(*reject).into());
    }
    let suppress_smart_failure = Arc::new(AtomicBool::new(false));
    let wake_epoch = crate::runtime::network::transport_wake_epoch();
    let direct = leaf.is_plain_direct();
    let mut datagram = open_leaf_datagram(
        &engine,
        &leaf_name,
        leaf,
        vec![policy.clone()],
        idle_timeout,
        dial_options,
        OpenDatagramContext {
            preferred_source_port,
            smart: smart_group.map(|group| SmartDatagramContext {
                group,
                target_host: smart_target_host,
            }),
            resolvers: DatagramResolvers {
                target: Some(Arc::clone(&resolver)),
                probe: Some(resolver),
                suppress_smart_failure: Arc::clone(&suppress_smart_failure),
            },
        },
    )
    .await?;
    let (tx, rx) = mpsc::channel::<UdpSessionPacket>(256);
    let (stop, mut stopped) = oneshot::channel();
    let outcome = Arc::new(Mutex::new(None));
    let task_outcome = Arc::clone(&outcome);
    let mut connection = conn_log
        .start(log.peer, log.host, log.port, policy.clone(), log.kind)
        .await;
    let cid = connection.id();
    if log.protocol != "UDP" {
        conn_log.set_protocol(cid, log.protocol).await;
    }
    // Register before checking the epoch: a wake after this check is covered
    // by the connection cutoff, and a wake during dial/admission is caught here.
    if wake_epoch != crate::runtime::network::transport_wake_epoch() {
        suppress_smart_failure.store(true, Ordering::Release);
        conn_log.cancel_for_system_wake(cid).await;
        bail!(crate::runtime::stats::CONNECTION_SYSTEM_WAKE_ERROR);
    }
    let process = log.process.recorded();
    conn_log.set_process_metadata(cid, process.clone()).await;
    log.process.backfill(&conn_log, cid, &process);
    conn_log.set_client_metadata(cid, log.client).await;
    let mut policy_chain = vec![policy.clone()];
    for choice in &group_choices {
        if !policy_chain
            .last()
            .is_some_and(|name| name == &choice.group)
        {
            policy_chain.push(choice.group.clone());
        }
        if !policy_chain
            .last()
            .is_some_and(|name| name == &choice.member)
        {
            policy_chain.push(choice.member.clone());
        }
    }
    if !policy_chain.last().is_some_and(|name| name == &leaf_name) {
        policy_chain.push(leaf_name.clone());
    }
    let mut route_decision = crate::runtime::ControlConnectionRouteDecision::from_policy_chain(
        policy_chain,
        Some(leaf_name.clone()),
    );
    route_decision.direct = Some(direct);
    for step in &mut route_decision.group_steps {
        step.manual = group_choices
            .iter()
            .find(|choice| choice.group == step.group)
            .map(|choice| choice.manual);
    }
    conn_log
        .record_decision_trace(
            cid,
            crate::runtime::ControlConnectionDecisionTrace {
                rule: rule.clone(),
                rule_value,
                matched_sub_rules,
                rule_policy: policy.clone(),
                pre_matching,
                dns,
                route: route_decision,
            },
        )
        .await;
    connection.delegate_drop_cleanup();
    let task_conn_log = Arc::clone(&conn_log);
    let activity = connection.activity_marker();
    let task_suppress_smart_failure = Arc::clone(&suppress_smart_failure);
    let span = tracing::error_span!(
        "data_plane",
        connection = cid,
        group = %group,
        policy = %leaf_name,
        rule = %rule
    );

    let task = tokio::spawn(
        async move {
            let _permit = permit;
            info!(leaf = %leaf_name, kind = log.kind, "UDP session");
            let mut rx = rx;
            let operation = async {
                let mut idle = IdleTimer::new(idle_timeout);
                loop {
                    tokio::select! {
                        message = rx.recv() => {
                            let Some((host, port, payload)) = message else {
                                break;
                            };
                            activity.mark();
                            activity.add_upload_bytes(payload.len());
                            datagram.send(host, port, payload).await?;
                        }
                        reply = datagram.recv() => {
                            let (host, port, payload) = reply?;
                            activity.mark();
                            activity.add_download_bytes(payload.len());
                            activity.record_first_remote_byte();
                            reply_sink.send_owned(host, port, payload).await?;
                        }
                        _ = idle.restart() => {
                            if rx.is_empty() {
                                break;
                            }
                        }
                        _ = &mut stopped => break,
                    }
                }
                Ok(())
            };
            let result = connection.run(operation).await;
            if connection.system_wake_requested() {
                task_suppress_smart_failure.store(true, Ordering::Release);
            }
            let outcome = UdpSessionOutcome {
                ok: result.is_ok(),
                error: result.err().as_ref().map(format_error_chain),
            };
            *task_outcome
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(outcome.clone());
            // Publish the outcome and release transport resources before
            // closing the receiver. Another runtime worker can observe
            // `tx.is_closed()` immediately.
            drop(datagram);
            drop(reply_sink);
            drop(stopped);
            drop(_permit);
            drop(rx);
            task_conn_log.finish(cid, outcome.ok, outcome.error).await;
        }
        .instrument(span),
    );

    Ok(UdpSessionHandle {
        tx: Some(tx),
        stop: Some(stop),
        task: Some(task),
        suppress_smart_failure,
        tracking: Some(UdpSessionTracking {
            conn_log,
            id: cid,
            outcome,
        }),
    })
}

struct UdpRelayDatagramOpener;

impl crate::runtime::group::PolicyDatagramOpener for UdpRelayDatagramOpener {
    fn open_policy_datagram<'a>(
        &'a self,
        engine: &'a Arc<PolicyEngine>,
        policy: &'a str,
        target_host: &'a str,
        params: crate::runtime::group::PolicyDatagramOpenParams,
    ) -> crate::runtime::group::BoxPolicyDatagramFuture<'a> {
        open_policy_datagram(
            engine,
            policy,
            target_host,
            params.chain,
            params.idle_timeout,
            params.dial_options,
            params.probe_resolver,
        )
    }

    fn open_leaf_probe_datagram<'a>(
        &'a self,
        engine: &'a Arc<PolicyEngine>,
        leaf_name: &'a str,
        leaf: LeafPolicy,
        params: crate::runtime::group::PolicyDatagramOpenParams,
    ) -> crate::runtime::group::BoxPolicyDatagramFuture<'a> {
        Box::pin(open_leaf_probe_datagram(
            engine,
            leaf_name,
            leaf,
            params.chain,
            params.idle_timeout,
            params.dial_options,
            params.probe_resolver,
        ))
    }
}

pub(crate) fn datagram_opener() -> Arc<dyn crate::runtime::group::PolicyDatagramOpener> {
    Arc::new(UdpRelayDatagramOpener)
}

pub(crate) fn open_policy_datagram<'a>(
    engine: &'a Arc<PolicyEngine>,
    policy: &'a str,
    target_host: &'a str,
    chain: Vec<String>,
    idle_timeout: Duration,
    dial_options: DialOptions,
    probe_resolver: Option<Arc<DnsResolver>>,
) -> PolicyDatagramFuture<'a> {
    open_policy_datagram_inner(
        engine,
        policy,
        target_host,
        chain,
        idle_timeout,
        dial_options,
        DatagramResolvers {
            target: None,
            probe: probe_resolver,
            suppress_smart_failure: Arc::new(AtomicBool::new(false)),
        },
    )
}

/// Open an already resolved concrete leaf for a group-scoped health probe.
pub(crate) async fn open_leaf_probe_datagram(
    engine: &Arc<PolicyEngine>,
    leaf_name: &str,
    leaf: LeafPolicy,
    chain: Vec<String>,
    idle_timeout: Duration,
    dial_options: DialOptions,
    probe_resolver: Option<Arc<DnsResolver>>,
) -> Result<PolicyDatagram> {
    if leaf.outbound.is_reject() || !leaf.outbound.udp_capable() {
        bail!("policy `{leaf_name}` does not support UDP relay");
    }
    open_leaf_datagram(
        engine,
        leaf_name,
        leaf,
        chain,
        idle_timeout,
        dial_options,
        OpenDatagramContext {
            preferred_source_port: None,
            smart: None,
            resolvers: DatagramResolvers {
                target: None,
                probe: probe_resolver,
                suppress_smart_failure: Arc::new(AtomicBool::new(true)),
            },
        },
    )
    .await
}

fn open_policy_datagram_inner<'a>(
    engine: &'a Arc<PolicyEngine>,
    policy: &'a str,
    target_host: &'a str,
    mut chain: Vec<String>,
    idle_timeout: Duration,
    dial_options: DialOptions,
    resolvers: DatagramResolvers,
) -> PolicyDatagramFuture<'a> {
    Box::pin(async move {
        if chain.iter().any(|visited| visited == policy) {
            chain.push(policy.to_string());
            bail!("UDP policy chain cycle: {}", chain.join(" -> "));
        }
        if chain.len() >= 64 {
            bail!("UDP policy chain is deeper than 64 nodes at `{policy}`");
        }
        chain.push(policy.to_string());
        let resolved = engine
            .resolve_datagram_leaf_with_resolver(policy, target_host, resolvers.probe.clone())
            .await?;
        open_leaf_datagram(
            engine,
            &resolved.leaf_name,
            resolved.leaf,
            chain,
            idle_timeout,
            dial_options,
            OpenDatagramContext {
                preferred_source_port: None,
                smart: resolved.smart_group.map(|group| SmartDatagramContext {
                    group,
                    target_host: target_host.to_string(),
                }),
                resolvers,
            },
        )
        .await
    })
}

async fn open_leaf_datagram(
    engine: &Arc<PolicyEngine>,
    leaf_name: &str,
    leaf: LeafPolicy,
    mut chain: Vec<String>,
    idle_timeout: Duration,
    dial_options: DialOptions,
    context: OpenDatagramContext,
) -> Result<PolicyDatagram> {
    let proxy_resolver = context.resolvers.probe.clone();
    crate::runtime::dns::DnsResolver::scope_proxy_resolver(proxy_resolver, async move {
        let OpenDatagramContext {
            preferred_source_port,
            smart,
            resolvers,
        } = context;
    let suppress_smart_failure = Arc::clone(&resolvers.suppress_smart_failure);
    if !chain.last().is_some_and(|policy| policy == leaf_name) {
        if chain.iter().any(|policy| policy == leaf_name) {
            chain.push(leaf_name.to_string());
            bail!("UDP policy chain cycle: {}", chain.join(" -> "));
        }
        chain.push(leaf_name.to_string());
    }
    if let Outbound::Reject(reject) = &leaf.outbound {
        return Err(crate::runtime::reject::RejectError::new(*reject).into());
    }
    match &leaf.outbound {
        Outbound::Socks5 {
            udp_relay: false, ..
        } => bail!("SOCKS5 UDP relay is disabled for policy `{leaf_name}`"),
        Outbound::Shadowsocks {
            plugin: Some(_), ..
        } => bail!("classic SIP003 plugins carry TCP only for policy `{leaf_name}`"),
        Outbound::Shadowsocks {
            udp_relay: false, ..
        } => bail!("Shadowsocks UDP relay is disabled for policy `{leaf_name}`"),
        Outbound::H2Connect {
            udp_relay: false, ..
        } => bail!("h2-connect UDP relay is disabled for policy `{leaf_name}`"),
        _ => {}
    }
    let opts = engine.leaf_quic_dial_options(&leaf, leaf.physical_dial_options(dial_options));

    let wireguard_session = if let Outbound::WireGuard(config) = &leaf.outbound {
        let underlying = config
            .transport_underlying(leaf.underlying.as_deref())
            .map(str::to_string);
        if let Some(underlying) = underlying.as_deref()
            && let Some(cycle_start) = chain.iter().position(|visited| visited == underlying)
        {
            let mut cycle = chain[cycle_start..].to_vec();
            cycle.push(underlying.to_string());
            bail!("policy chain cycle: {}", cycle.join(" -> "));
        }
        let scope = engine.reusable_transport_scope(leaf_name, underlying.as_deref());
        let config = Arc::clone(config);
        Some(
            crate::runtime::outbound::wireguard::session_reused(
                scope,
                Arc::clone(&config),
                opts.physical_identity(),
                opts.ecn,
                Some(engine.peer_inbound_slot()),
                || async {
                    if let Some(underlying) = underlying.as_deref() {
                        let mut transports = Vec::with_capacity(config.peers().len());
                        for peer in config.peers() {
                            let datagram = open_policy_datagram_inner(
                                engine,
                                underlying,
                                peer.endpoint_host(),
                                chain.clone(),
                                idle_timeout,
                                dial_options,
                                DatagramResolvers {
                                    target: None,
                                    probe: resolvers.probe.clone(),
                                    suppress_smart_failure: Arc::clone(
                                        &resolvers.suppress_smart_failure,
                                    ),
                                },
                            )
                            .await
                            .with_context(|| {
                                format!(
                                    "WireGuard underlying-proxy `{underlying}` to {}:{}",
                                    peer.endpoint_host(),
                                    peer.endpoint_port()
                                )
                            })?;
                            transports.push(
                                crate::runtime::outbound::wireguard::PeerTransport::Policy(
                                    datagram,
                                ),
                            );
                        }
                        Ok(transports)
                    } else {
                        crate::runtime::outbound::wireguard::prepare_direct_transports(
                            &config,
                            resolvers.probe.clone(),
                            engine.runtime_metrics(),
                            dial_options,
                        )
                        .await
                    }
                },
            )
            .await?,
        )
    } else {
        None
    };
    if let Some(session) = &wireguard_session {
        session.rebind_endpoint_resolver(resolvers.probe.clone());
    }

    let tailscale_session = if let Outbound::Tailscale(config) = &leaf.outbound {
        if leaf.shadow_tls.is_some() {
            bail!("Tailscale policy `{leaf_name}` cannot use ShadowTLS");
        }
        let underlying = leaf
            .underlying
            .as_deref()
            .filter(|underlying| *underlying != "DIRECT")
            .map(str::to_string);
        let scope = engine.reusable_transport_scope(leaf_name, underlying.as_deref());
        let control = engine.tailscale_control_dial(leaf_name, config, underlying.as_deref());
        let underlying_dial = underlying.map(|underlying| {
            engine.tailscale_underlying_dial(underlying, chain.clone(), resolvers.probe.clone())
        });
        Some(
            engine
                .open_tailscale_session(crate::runtime::outbound::tailscale::SessionRequest {
                    scope,
                    config: Arc::clone(config),
                    dial_options: opts,
                    transport: crate::runtime::outbound::tailscale::PolicyTransportDials {
                        derp: underlying_dial,
                        control,
                    },
                    dynamic_route_sink: engine.tailscale_route_sink(leaf_name, config),
                    host_resolver: resolvers.probe.clone(),
                })
                .await?,
        )
    } else {
        None
    };

    let external_process = if let Outbound::External(config) = &leaf.outbound {
        if !config.udp_relay() {
            bail!("external policy `{leaf_name}` requires udp-relay=true for UDP");
        }
        if leaf.underlying.is_some() {
            bail!("external policy `{leaf_name}` cannot use underlying-proxy");
        }
        if leaf.shadow_tls.is_some() {
            bail!("external policy `{leaf_name}` cannot use ShadowTLS");
        }
        Some(
            engine
                .open_external_process(leaf_name, Arc::clone(config))
                .await?,
        )
    } else {
        None
    };

    let prepared = if wireguard_session.is_some()
        || tailscale_session.is_some()
        || external_process.is_some()
    {
        PreparedUnderlying::None
    } else if let Some(underlying) = leaf.underlying.as_deref() {
        if let Some(cycle_start) = chain.iter().position(|visited| visited == underlying) {
            let mut cycle = chain[cycle_start..].to_vec();
            cycle.push(underlying.to_string());
            bail!("policy chain cycle: {}", cycle.join(" -> "));
        }
        // The target resolver belongs to the original user destination. An
        // underlying policy dials a proxy endpoint instead, so clear only that
        // resolver to preserve bootstrap semantics. The probe resolver remains
        // available for health checks of groups expanded below this boundary.
        match &leaf.outbound {
            Outbound::Shadowsocks { server, .. } => PreparedUnderlying::Datagram(
                open_policy_datagram_inner(
                    engine,
                    underlying,
                    server,
                    chain,
                    idle_timeout,
                    dial_options,
                    DatagramResolvers {
                        target: None,
                        probe: resolvers.probe.clone(),
                        suppress_smart_failure: Arc::clone(&resolvers.suppress_smart_failure),
                    },
                )
                .await
                .with_context(|| {
                    format!("UDP underlying-proxy `{underlying}` for `{leaf_name}`")
                })?,
            ),
            Outbound::Hysteria2 { server, .. } => PreparedUnderlying::Datagram(
                open_policy_datagram_inner(
                    engine,
                    underlying,
                    server,
                    chain,
                    idle_timeout,
                    dial_options,
                    DatagramResolvers {
                        target: None,
                        probe: resolvers.probe.clone(),
                        suppress_smart_failure: Arc::clone(&resolvers.suppress_smart_failure),
                    },
                )
                .await
                .with_context(|| {
                    format!("UDP underlying-proxy `{underlying}` for `{leaf_name}`")
                })?,
            ),
            Outbound::Tuic { server, .. } => PreparedUnderlying::Datagram(
                open_policy_datagram_inner(
                    engine,
                    underlying,
                    server,
                    chain,
                    idle_timeout,
                    dial_options,
                    DatagramResolvers {
                        target: None,
                        probe: resolvers.probe.clone(),
                        suppress_smart_failure: Arc::clone(&resolvers.suppress_smart_failure),
                    },
                )
                .await
                .with_context(|| {
                    format!("UDP underlying-proxy `{underlying}` for `{leaf_name}`")
                })?,
            ),
            Outbound::Masque {
                server,
                port_hopping,
                ..
            } => {
                if port_hopping.is_some() {
                    bail!("MASQUE port-hopping cannot be combined with underlying-proxy");
                }
                let dial_engine = Arc::clone(engine);
                let dial_policy = underlying.to_string();
                let dial_server = server.clone();
                let dial_resolvers = DatagramResolvers {
                    target: None,
                    probe: resolvers.probe.clone(),
                    suppress_smart_failure: Arc::clone(&resolvers.suppress_smart_failure),
                };
                let open: crate::runtime::outbound::h3_connect::PolicyDatagramDial =
                    Arc::new(move || {
                        let engine = Arc::clone(&dial_engine);
                        let policy = dial_policy.clone();
                        let server = dial_server.clone();
                        let chain = chain.clone();
                        let resolvers = dial_resolvers.clone();
                        Box::pin(async move {
                            open_policy_datagram_inner(
                                &engine,
                                &policy,
                                &server,
                                chain,
                                idle_timeout,
                                dial_options,
                                resolvers,
                            )
                            .await
                            .with_context(|| {
                                format!("datagram underlying-proxy `{policy}` to {server}")
                            })
                        })
                    });
                PreparedUnderlying::DatagramDial(open)
            }
            Outbound::Socks5 { server, port, .. } => {
                let control = engine
                    .dial_chained(
                        underlying,
                        server,
                        *port,
                        chain.clone(),
                        resolvers.probe.clone(),
                    )
                    .await
                    .with_context(|| {
                        format!("SOCKS5 control underlying-proxy `{underlying}` for `{leaf_name}`")
                    })?;
                let datagram = open_policy_datagram_inner(
                    engine,
                    underlying,
                    server,
                    chain,
                    idle_timeout,
                    dial_options,
                    DatagramResolvers {
                        target: None,
                        probe: resolvers.probe.clone(),
                        suppress_smart_failure: Arc::clone(&resolvers.suppress_smart_failure),
                    },
                )
                .await
                .with_context(|| {
                    format!("SOCKS5 datagram underlying-proxy `{underlying}` for `{leaf_name}`")
                })?;
                PreparedUnderlying::Socks5 { control, datagram }
            }
            Outbound::Trojan { server, port, .. } => PreparedUnderlying::Stream(StreamUnderlying {
                engine: Arc::clone(engine),
                policy: underlying.to_string(),
                server: server.clone(),
                port: *port,
                chain,
                probe_resolver: resolvers.probe.clone(),
                reuse_scope: engine.reusable_transport_scope(leaf_name, Some(underlying)),
                datagram: None,
            }),
            Outbound::Snell {
                server,
                port,
                udp_port,
                version: 5,
                ..
            } => {
                let dial_engine = Arc::clone(engine);
                let dial_policy = underlying.to_string();
                let dial_server = server.clone();
                let dial_chain = chain.clone();
                let dial_resolvers = DatagramResolvers {
                    target: None,
                    probe: resolvers.probe.clone(),
                    suppress_smart_failure: Arc::clone(&resolvers.suppress_smart_failure),
                };
                let open: crate::runtime::outbound::h3_connect::PolicyDatagramDial =
                    Arc::new(move || {
                        let engine = Arc::clone(&dial_engine);
                        let policy = dial_policy.clone();
                        let server = dial_server.clone();
                        let chain = dial_chain.clone();
                        let resolvers = dial_resolvers.clone();
                        Box::pin(async move {
                            open_policy_datagram_inner(
                                &engine,
                                &policy,
                                &server,
                                chain,
                                idle_timeout,
                                dial_options,
                                resolvers,
                            )
                            .await
                            .with_context(|| {
                                format!("datagram underlying-proxy `{policy}` to {server}")
                            })
                        })
                    });
                let datagram = DatagramUnderlying {
                    engine: Arc::clone(engine),
                    policy: underlying.to_string(),
                    server: server.clone(),
                    probe_resolver: resolvers.probe.clone(),
                    open,
                };
                PreparedUnderlying::Stream(StreamUnderlying {
                    engine: Arc::clone(engine),
                    policy: underlying.to_string(),
                    server: server.clone(),
                    port: udp_port.unwrap_or(*port),
                    chain,
                    probe_resolver: resolvers.probe.clone(),
                    reuse_scope: engine.reusable_transport_scope(leaf_name, Some(underlying)),
                    datagram: Some(datagram),
                })
            }
            Outbound::Snell {
                server,
                port,
                udp_port,
                ..
            }
            | Outbound::SnellV6 {
                server,
                port,
                udp_port,
                ..
            } => PreparedUnderlying::Stream(StreamUnderlying {
                engine: Arc::clone(engine),
                policy: underlying.to_string(),
                server: server.clone(),
                port: udp_port.unwrap_or(*port),
                chain,
                probe_resolver: resolvers.probe.clone(),
                reuse_scope: engine.reusable_transport_scope(leaf_name, Some(underlying)),
                datagram: None,
            }),
            Outbound::Vless(config) => PreparedUnderlying::Stream(StreamUnderlying {
                engine: Arc::clone(engine),
                policy: underlying.to_string(),
                server: config.server.clone(),
                port: config.port,
                chain,
                probe_resolver: resolvers.probe.clone(),
                reuse_scope: engine.reusable_transport_scope(leaf_name, Some(underlying)),
                datagram: None,
            }),
            Outbound::Vmess { server, port, .. }
            | Outbound::AnyTls { server, port, .. }
            | Outbound::H2Connect { server, port, .. } => {
                PreparedUnderlying::Stream(StreamUnderlying {
                    engine: Arc::clone(engine),
                    policy: underlying.to_string(),
                    server: server.clone(),
                    port: *port,
                    chain,
                    probe_resolver: resolvers.probe.clone(),
                    reuse_scope: engine.reusable_transport_scope(leaf_name, Some(underlying)),
                    datagram: None,
                })
            }
            _ => bail!(
                "UDP policy `{leaf_name}` cannot use underlying-proxy `{underlying}` with its current transport"
            ),
        }
    } else {
        PreparedUnderlying::None
    };

    let (tx, rx) = mpsc::channel::<UdpSessionPacket>(256);
    let (reply_tx, reply_rx) = mpsc::channel::<UdpSessionPacket>(256);
    let (done_tx, done) = oneshot::channel();
    let session = PreparedOutboundSession {
        preferred_source_port,
        metrics: engine.runtime_metrics(),
        outbound: leaf.outbound,
        shadow_tls: leaf.shadow_tls.map(|config| *config),
        underlying: prepared,
        reuse_scope: engine.reusable_transport_scope(leaf_name, leaf.underlying.as_deref()),
        idle_timeout,
        opts,
        resolver: resolvers.target,
        wireguard_session,
        tailscale_session,
        external_process,
    };
    let task = crate::runtime::dns::spawn_connector_task(
        crate::runtime::dns::inherit_connector_dns(async move {
            let result = run_outbound_session(session, UdpReplySink::Channel(reply_tx), rx).await;
            let _ = done_tx.send(result);
        }),
    );
    let mut datagram = PolicyDatagram::new(tx, reply_rx, done, task);
    if let Some(context) = smart {
        datagram = datagram.with_observer(Box::new(SmartDatagramObserver {
            engine: Arc::downgrade(engine),
            group: context.group,
            member: leaf_name.to_string(),
            target_host: context.target_host,
            first_sent_at: None,
            feedback_reported: false,
            suppress_failure: Arc::clone(&suppress_smart_failure),
        }));
    }
        Ok(datagram)
    })
    .await
}

// --- framing helpers ---

pub(crate) fn parse_socks5_udp(packet: &[u8]) -> Result<(String, u16, &[u8])> {
    if packet.len() < 4 {
        bail!("socks5 udp short");
    }
    if packet[2] != 0 {
        bail!("socks5 udp frag not supported");
    }
    let atyp = packet[3];
    let (host, port, rest) = parse_socks_addr_at(&packet[4..], atyp)?;
    Ok((host, port, rest))
}

pub(crate) fn encode_socks5_udp(host: &str, port: u16, payload: &[u8]) -> Result<Vec<u8>> {
    let addr = encode_socks_addr(host, port)?;
    let mut out = Vec::with_capacity(3 + addr.len() + payload.len());
    out.extend_from_slice(&[0, 0, 0]);
    out.extend_from_slice(&addr);
    out.extend_from_slice(payload);
    Ok(out)
}

/// Same packet as `encode_socks5_udp` for the text form of `source`.
fn encode_socks5_udp_from(source: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(3 + 1 + 16 + 2 + payload.len());
    out.extend_from_slice(&[0, 0, 0]);
    match source.ip() {
        IpAddr::V4(ip) => {
            out.push(0x01);
            out.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            out.push(0x04);
            out.extend_from_slice(&ip.octets());
        }
    }
    out.extend_from_slice(&source.port().to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn encode_socks_addr(host: &str, port: u16) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        out.push(0x01);
        out.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
        out.push(0x04);
        out.extend_from_slice(&ip.octets());
    } else {
        let b = host.as_bytes();
        if b.is_empty() {
            bail!("SOCKS5 target host must not be empty");
        }
        let len = u8::try_from(b.len())
            .map_err(|_| anyhow::anyhow!("SOCKS5 target host exceeds 255 bytes"))?;
        out.push(0x03);
        out.push(len);
        out.extend_from_slice(b);
    }
    out.extend_from_slice(&port.to_be_bytes());
    Ok(out)
}

fn parse_socks_addr_at(buf: &[u8], atyp: u8) -> Result<(String, u16, &[u8])> {
    match atyp {
        0x01 => {
            if buf.len() < 6 {
                bail!("ipv4 short");
            }
            let host = format!("{}.{}.{}.{}", buf[0], buf[1], buf[2], buf[3]);
            let port = u16::from_be_bytes([buf[4], buf[5]]);
            Ok((host, port, &buf[6..]))
        }
        0x03 => {
            if buf.is_empty() {
                bail!("domain short");
            }
            let len = buf[0] as usize;
            if buf.len() < 1 + len + 2 {
                bail!("domain short");
            }
            let host = String::from_utf8_lossy(&buf[1..1 + len]).into_owned();
            let port = u16::from_be_bytes([buf[1 + len], buf[2 + len]]);
            Ok((host, port, &buf[3 + len..]))
        }
        0x04 => {
            if buf.len() < 18 {
                bail!("ipv6 short");
            }
            let mut a = [0u8; 16];
            a.copy_from_slice(&buf[..16]);
            let host = std::net::Ipv6Addr::from(a).to_string();
            let port = u16::from_be_bytes([buf[16], buf[17]]);
            Ok((host, port, &buf[18..]))
        }
        _ => bail!("bad atyp {atyp}"),
    }
}

async fn read_socks_addr_stream(stream: &mut AnyStream, atyp: u8) -> Result<(String, u16)> {
    match atyp {
        0x01 => {
            let mut b = [0u8; 4];
            stream.read_exact(&mut b).await?;
            let mut p = [0u8; 2];
            stream.read_exact(&mut p).await?;
            Ok((
                format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]),
                u16::from_be_bytes(p),
            ))
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut name = vec![0u8; len[0] as usize];
            stream.read_exact(&mut name).await?;
            let mut p = [0u8; 2];
            stream.read_exact(&mut p).await?;
            Ok((
                String::from_utf8_lossy(&name).into_owned(),
                u16::from_be_bytes(p),
            ))
        }
        0x04 => {
            let mut b = [0u8; 16];
            stream.read_exact(&mut b).await?;
            let mut p = [0u8; 2];
            stream.read_exact(&mut p).await?;
            Ok((
                std::net::Ipv6Addr::from(b).to_string(),
                u16::from_be_bytes(p),
            ))
        }
        _ => bail!("bad atyp"),
    }
}

#[cfg(test)]
mod tests;
