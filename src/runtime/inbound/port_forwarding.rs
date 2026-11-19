//! Raw TCP port forwarding through the policy engine.

use crate::profile::PortForwardingConfig;
use crate::runtime::dns::DnsResolver;
use crate::runtime::general::GeneralSettings;
use crate::runtime::geoip::GeoDb;
use crate::runtime::group::PolicyEngine;
use crate::runtime::inbound::{
    ActivityStream, ConnectionActivity, ResolvedPolicy, base_meta, enforce_idle_timeout,
    idle_timeout_duration, log_outbound_connected, outbound_route_snapshot,
    record_data_plane_fallback_chain, record_data_plane_request, resolve_policy_meta_with_metadata,
};
use crate::runtime::outbound::ResolvedAddresses;
use crate::runtime::process::ProcessMetadata;
use crate::runtime::relay::relay;
use crate::runtime::router::Router;
use crate::runtime::stats::{ConnectionLog, format_error_chain};
use anyhow::Result;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tracing::info;

#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_connection(
    client: TcpStream,
    peer: SocketAddr,
    config: PortForwardingConfig,
    router: Arc<Router>,
    engine: Arc<PolicyEngine>,
    conn_log: Arc<ConnectionLog>,
    general: Arc<GeneralSettings>,
    dns: Arc<DnsResolver>,
    geoip: Arc<GeoDb>,
    tcp_idle_timeout: Duration,
    process: ProcessMetadata,
) -> Result<()> {
    let client = conn_log
        .runtime_metrics()
        .tcp_traffic_context()
        .meter(client);
    let route = match config.policy.as_deref() {
        Some(policy) => ResolvedPolicy {
            evaluation_duration: None,
            policy: policy.to_string(),
            always_capture: None,
            rule: "PORT-FORWARD".into(),
            rule_value: None,
            matched_sub_rules: Vec::new(),
            pre_matching_reject: false,
            resolved_addresses: ResolvedAddresses::deferred(Arc::clone(&dns)),
            proxy_target: general
                .use_local_host_item_for_proxy
                .then(|| dns.local_proxy_target(&config.target_host))
                .flatten(),
            process: process.recorded(),
            client: None,
        },
        None => {
            let mut meta = base_meta(
                peer,
                config.listen.port(),
                &config.target_host,
                config.target_port,
                "TCP",
            );
            process.apply_to_request(&mut meta);
            resolve_policy_meta_with_metadata(
                &general,
                &router,
                &dns,
                &geoip,
                meta,
                process.recorded(),
                None,
            )
            .await
        }
    };
    let policy = route.policy.clone();
    let (activity, activity_receiver) = ConnectionActivity::channel();
    let mut connection = conn_log
        .start(
            peer.to_string(),
            config.target_host.clone(),
            config.target_port,
            policy.clone(),
            "port-forward",
        )
        .await;
    let id = connection.id();
    conn_log
        .set_process_metadata(id, route.process.clone())
        .await;
    process.backfill(&conn_log, id, &route.process);
    activity.bind(id, connection.activity_marker());
    record_data_plane_request(&engine, &conn_log, id, &route, &config.target_host).await;

    if crate::runtime::reject::RejectPolicy::from_name(&policy).is_some() {
        record_data_plane_fallback_chain(&policy);
        let reject = crate::runtime::reject::RejectPolicy::from_name(&policy)
            .expect("reject policy was checked above");
        let decision = general
            .reject_tracker
            .decide_tcp(reject, &config.target_host);
        conn_log
            .finish(id, false, Some(format!("rejected by {policy}")))
            .await;
        if decision == crate::runtime::reject::RejectDecision::Drop {
            crate::runtime::reject::hold_drop().await;
        }
        return Ok(());
    }

    let result = connection
        .run(async {
            let remote = match engine
                .dial_with_resolution(
                    &policy,
                    &config.target_host,
                    config.target_port,
                    route.resolved_addresses,
                    Some(Arc::clone(&dns)),
                    route.proxy_target,
                )
                .await
            {
                Ok(remote) => remote,
                Err(error) => {
                    record_data_plane_fallback_chain(&policy);
                    if let Some(reject) = crate::runtime::reject::policy_from_error(&error)
                        && general
                            .reject_tracker
                            .decide_tcp(reject, &config.target_host)
                            == crate::runtime::reject::RejectDecision::Drop
                    {
                        crate::runtime::reject::hold_drop().await;
                    }
                    return Err(error);
                }
            };
            log_outbound_connected(&engine, &conn_log, id, outbound_route_snapshot(&remote)).await;
            info!(
                %peer,
                host = %config.target_host,
                port = config.target_port,
                listen = %config.listen,
                id,
                "TCP port forward"
            );
            let client = ActivityStream::new(client, activity.clone());
            let remote = ActivityStream::remote(remote, activity);
            enforce_idle_timeout(relay(client, remote), activity_receiver, tcp_idle_timeout).await
        })
        .await;
    let killed = connection.kill_requested();
    if let Err(error) = &result
        && idle_timeout_duration(error).is_some()
    {
        conn_log.finish_idle_timeout(id).await;
        return Ok(());
    }
    conn_log
        .finish(
            id,
            result.is_ok(),
            result.as_ref().err().map(format_error_chain),
        )
        .await;
    if !killed {
        result?;
    }
    Ok(())
}
