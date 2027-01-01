use crate::runtime::dns::DnsResolver;
use crate::runtime::group::PolicyEngine;
use crate::runtime::router::{OutboundMode, Router};
use anyhow::{Context, Result};
use futures_util::stream::{self, StreamExt};
use serde_json::Value;
use std::sync::Arc;
use std::time::Duration;

const POLICY_STATUS_TIMEOUT: Duration = Duration::from_secs(2);
const POLICY_STATUS_CONCURRENCY: usize = 4;

pub(crate) fn geoip_lookup(
    database: &crate::runtime::geoip::GeoDb,
    ip: std::net::IpAddr,
) -> crate::runtime::ControlGeoIpLookup {
    let country = database.database_info();
    let asn = database.asn_database_info();
    crate::runtime::ControlGeoIpLookup {
        schema_version: crate::runtime::CONTROL_GEOIP_SCHEMA_VERSION,
        ok: true,
        ip,
        database_loaded: country.is_some() || asn.is_some(),
        database_type: country.as_ref().map(|(name, _)| name.clone()),
        database_build_unix: country.map(|(_, build)| build),
        asn_database_type: asn.as_ref().map(|(name, _)| name.clone()),
        asn_database_build_unix: asn.map(|(_, build)| build),
        country_code: database.country_code(ip),
        asn: database.asn(ip),
        organization: database.aso(ip),
    }
}

pub(crate) fn surge_geoip_lookup(
    database: &crate::runtime::geoip::GeoDb,
    ip: &str,
) -> Result<Value> {
    let ip = ip
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid IP address"))?;
    let lookup = geoip_lookup(database, ip);
    Ok(serde_json::json!({
        "address": lookup.ip,
        "country": lookup.country_code,
        "asn": lookup.asn,
        "organization": lookup.organization,
        "geoip-db-date": lookup.database_build_unix,
        "asn-db-date": lookup.asn_database_build_unix,
    }))
}

pub(crate) async fn test_context_policies(
    engine: &Arc<PolicyEngine>,
    dns: &Arc<DnsResolver>,
    body: &Value,
) -> Value {
    let Some(names) = body.get("policy_names").and_then(Value::as_array) else {
        return super::control_error_value("policy_names is required");
    };
    let names = names
        .iter()
        .filter_map(|value| value.as_str().map(str::to_owned))
        .collect::<Vec<_>>();
    let url = body
        .get("url")
        .and_then(Value::as_str)
        .unwrap_or(engine.proxy_test_url());
    match engine
        .test_policies(&names, url, Some(Arc::clone(dns)))
        .await
    {
        Ok(results) => serde_json::json!({
            "ok": results.iter().all(|result| result.ok),
            "results": results.into_iter().map(|result| serde_json::json!({
                "policy": result.member,
                "ok": result.ok,
                "latency_ms": result.latency_ms,
                "error": result.error,
            })).collect::<Vec<_>>(),
        }),
        Err(error) => super::anyhow_error_value(&error),
    }
}

pub(crate) fn group_probe_results(
    results: Vec<crate::runtime::group::GroupProbeResult>,
) -> Vec<crate::runtime::ControlGroupTestResult> {
    results
        .into_iter()
        .map(|result| crate::runtime::ControlGroupTestResult {
            member: result.member,
            paths: result.paths,
            underlying: result.underlying,
            ok: result.ok,
            latency_ms: result.latency_ms,
            error_code: result
                .error
                .as_deref()
                .and_then(crate::runtime::user_error::status_message_code),
            error: result.error,
            tested_at_unix_ms: Some(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |duration| {
                        u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
                    }),
            ),
            udp_ok: result.udp.as_ref().map(|udp| udp.ok),
            udp_latency_ms: result.udp.as_ref().and_then(|udp| udp.latency_ms),
            udp_error_code: result
                .udp
                .as_ref()
                .and_then(|udp| udp.error.as_deref())
                .and_then(crate::runtime::user_error::status_message_code),
            udp_error: result.udp.and_then(|udp| udp.error),
        })
        .collect()
}

/// The HTTP API policy list. With `include_external`, `external-policies`
/// also lists the leaves loaded from `policy-path` sources with their group.
/// A leaf's identifier is the unique name it is registered under, which
/// `$httpClient` accepts as its `policy`.
pub(crate) async fn policies_http_api_value(
    engine: &PolicyEngine,
    include_external: bool,
) -> Value {
    let policies = list_context_policies(engine).await;
    let names = policies
        .iter()
        .map(|policy| policy.name.clone())
        .collect::<Vec<_>>();
    let mut value = serde_json::json!({ "policies": names, "details": policies });
    if include_external {
        value["external-policies"] = engine
            .external_leaves()
            .iter()
            .map(|(name, group)| {
                serde_json::json!({ "name": name, "group": group, "identifier": name })
            })
            .collect();
    }
    value
}

/// Whether an HTTP API flag such as `include_external` is set.
pub(crate) fn http_api_flag(value: Option<String>) -> bool {
    value.is_some_and(|value| matches!(value.as_str(), "true" | "1"))
}

pub(crate) async fn list_context_policies(
    engine: &PolicyEngine,
) -> Vec<crate::runtime::ControlPolicy> {
    let engine_scope = format!("{engine:p}");
    let dial_options = engine.dial_options();
    let policies = engine
        .leaf_entries()
        .map(|(name, leaf)| {
            let tailscale = match &leaf.outbound {
                crate::runtime::outbound::Outbound::Tailscale(config) => Some(Arc::clone(config)),
                _ => None,
            };
            let wireguard = match &leaf.outbound {
                crate::runtime::outbound::Outbound::WireGuard(config) => Some(Arc::clone(config)),
                _ => None,
            };
            (
                name.clone(),
                leaf.outbound.kind().to_string(),
                leaf.outbound.udp_capable(),
                leaf.underlying.clone(),
                tailscale,
                wireguard,
                leaf.physical_dial_options(dial_options).ecn,
                crate::runtime::group::policy_test_capabilities(leaf, engine.udp_test_target(leaf)),
            )
        })
        .collect::<Vec<_>>();
    let mut policies = stream::iter(policies)
        .map(
            |(name, policy_type, udp, underlying, tailscale, wireguard, ecn, test_capabilities)| {
                let engine_scope = engine_scope.clone();
                async move {
                    let chained = underlying
                        .as_deref()
                        .is_some_and(|policy| policy != "DIRECT");
                    let scope = format!(
                        "{engine_scope}:{name}:{}",
                        underlying.as_deref().unwrap_or("DIRECT")
                    );
                    let tailscale = match tailscale {
                        Some(config) => Some(control_tailscale_status(
                            engine
                                .tailscale_runtime_status(
                                    &scope,
                                    &config,
                                    chained,
                                    POLICY_STATUS_TIMEOUT,
                                )
                                .await,
                        )),
                        None => None,
                    };
                    let wireguard = wireguard.map(|config| {
                        control_wireguard_status(
                            crate::runtime::outbound::wireguard::runtime_status(
                                &scope, &config, ecn, chained,
                            ),
                        )
                    });
                    crate::runtime::ControlPolicy {
                        name,
                        r#type: policy_type,
                        udp,
                        underlying_proxy: underlying,
                        tailscale,
                        wireguard,
                        test_capabilities,
                    }
                }
            },
        )
        .buffer_unordered(POLICY_STATUS_CONCURRENCY)
        .collect::<Vec<_>>()
        .await;
    policies.sort_by(|left, right| {
        left.name
            .to_ascii_lowercase()
            .cmp(&right.name.to_ascii_lowercase())
            .then_with(|| left.name.cmp(&right.name))
    });
    policies
}

pub(crate) fn group_test_results_value(groups: Vec<crate::runtime::ControlGroup>) -> Value {
    let mut results = serde_json::Map::new();
    for group in groups {
        let mut members = serde_json::Map::new();
        for member in group.member_info {
            if member.last_test_ok.is_some()
                || member.last_test_ms.is_some()
                || member.last_udp_test_ok.is_some()
                || member.last_udp_test_ms.is_some()
            {
                members.insert(
                    member.name,
                    serde_json::json!({
                        "delay": member.last_test_ms,
                        "ok": member.last_test_ok,
                        "udp_delay": member.last_udp_test_ms,
                        "udp_ok": member.last_udp_test_ok,
                        "updated_at": member.last_test_at_unix_ms,
                        "udp_updated_at": member.last_udp_test_at_unix_ms,
                    }),
                );
            }
        }
        results.insert(group.name, Value::Object(members));
    }
    serde_json::json!({ "results": results })
}

/// The DNS cache dump. Each record lists its answer's addresses in order with
/// the region and network the GeoIP and ASN databases give for each.
pub(crate) async fn dns_cache_value(
    dns: &DnsResolver,
    geoip: &crate::runtime::geoip::GeoDb,
) -> Value {
    let (records, entries) = dns.dump_records(4096, 256).await;
    let records = records
        .into_iter()
        .map(|record| dns_record_value(record, geoip))
        .collect::<Vec<_>>();
    let cache = entries
        .into_iter()
        .map(|entry| {
            serde_json::json!({
                "domain": entry.domain,
                "address": entry.address,
                "expires": entry.expires_in,
            })
        })
        .collect();
    Value::Object(serde_json::Map::from_iter([
        ("records".into(), Value::Array(records)),
        ("dnsCache".into(), Value::Array(cache)),
    ]))
}

fn dns_record_value(
    record: crate::runtime::dns::DnsRecordDumpEntry,
    geoip: &crate::runtime::geoip::GeoDb,
) -> Value {
    let addresses = record
        .value
        .iter()
        .filter_map(|value| value.parse::<std::net::IpAddr>().ok())
        .map(|ip| {
            serde_json::json!({
                "address": ip,
                "country": geoip.country_code(ip),
                "asn": geoip.asn(ip),
                "organization": geoip.aso(ip),
            })
        })
        .collect::<Vec<_>>();
    let mut value = serde_json::to_value(record).unwrap_or(Value::Null);
    if let Some(object) = value.as_object_mut() {
        object.insert("addresses".into(), Value::Array(addresses));
    }
    value
}

pub(crate) fn apply_outbound_request(
    router: &Router,
    engine: &PolicyEngine,
    request: crate::runtime::ControlOutboundRequest,
) -> Result<crate::runtime::ControlOutbound> {
    let (_, remembered_policy) = router.outbound_mode();
    let global_policy = match (request.policy, request.mode) {
        (Some(requested), _) => Some(
            engine
                .canonical_policy_name(requested.trim())
                .with_context(|| format!("unknown global outbound policy `{requested}`"))?,
        ),
        (None, OutboundMode::Global) => {
            let remembered = remembered_policy.context(
                "global outbound mode requires `policy` until a global policy has been selected",
            )?;
            Some(
                engine
                    .canonical_policy_name(remembered.trim())
                    .with_context(|| format!("unknown global outbound policy `{remembered}`"))?,
            )
        }
        (None, _) => remembered_policy,
    };
    router.set_outbound_mode(request.mode, global_policy.clone());
    Ok(crate::runtime::ControlOutbound {
        schema_version: crate::runtime::CONTROL_OUTBOUND_SCHEMA_VERSION,
        ok: true,
        mode: request.mode,
        global_policy,
    })
}

pub(crate) async fn list_context_groups(
    engine: &PolicyEngine,
) -> Vec<crate::runtime::ControlGroup> {
    let mut out = Vec::new();
    for g in engine.ordered_groups() {
        let name = &g.name;
        let selection = engine.current_selection_snapshot(name).await;
        let selected = selection
            .as_ref()
            .and_then(|selection| selection.selected.clone());
        let override_member = engine.current_override(name).await;
        let smart = engine.smart_group_report(g).await;
        let probe_snapshots = engine.group_probe_snapshots(g).await;
        let udp_probe_snapshots = engine.group_udp_probe_snapshots(g).await;
        let avoided = engine.group_avoided_members(g).await;
        let member_info = g
            .members
            .iter()
            .map(|member| {
                let mut info = control_group_member_info(
                    engine,
                    member,
                    probe_snapshots.get(member),
                    udp_probe_snapshots.get(member),
                );
                info.avoided = avoided.contains(member);
                info
            })
            .collect();
        out.push(crate::runtime::ControlGroup {
            name: name.clone(),
            kind: g.kind.as_str().into(),
            members: g.members.clone(),
            member_info,
            hidden: g.hidden,
            category: g.category.clone(),
            selected,
            selection_basis: selection.map(|selection| selection.basis.into()),
            override_member,
            underlying_proxy: g.underlying.clone(),
            smart,
        });
    }
    out
}

fn control_wireguard_status(
    status: crate::runtime::outbound::wireguard::WireGuardRuntimeStatus,
) -> crate::runtime::ControlWireGuardStatus {
    crate::runtime::ControlWireGuardStatus {
        state: status.state,
        transport: status.transport,
        local_addresses: status.local_addresses,
        dns_servers: status.dns_servers,
        active_tcp: status.active_tcp,
        active_udp: status.active_udp,
        peers: status
            .peers
            .into_iter()
            .map(|peer| crate::runtime::ControlWireGuardPeerStatus {
                endpoint: peer.endpoint,
                transport: peer.transport,
                transport_endpoint: peer.transport_endpoint,
                allowed_ip_routes: peer.allowed_ip_routes,
                handshake_state: peer.handshake_state,
                last_handshake_age_ms: peer.last_handshake_age_ms,
                error: peer.error,
            })
            .collect(),
        error: status.error,
    }
}

fn control_tailscale_status(
    status: crate::runtime::outbound::tailscale::TailscaleRuntimeStatus,
) -> crate::runtime::ControlTailscaleStatus {
    crate::runtime::ControlTailscaleStatus {
        state: status.state,
        backend_state: status.backend_state,
        control_host: status.control_host,
        configured_hostname: status.configured_hostname,
        hostname: status.hostname,
        dns_name: status.dns_name,
        addresses: status.addresses,
        active_connections: status.active_connections,
        transport: status.transport,
        exit_node_selector: status.exit_node_selector,
        selected_exit_node: status.selected_exit_node,
        home_derp: status.home_derp,
        magic_dns_suffix: status.magic_dns_suffix,
        dns_servers: status.dns_servers,
        split_dns_routes: status
            .split_dns_routes
            .into_iter()
            .map(|route| crate::runtime::ControlTailscaleSplitDnsRoute {
                domain: route.domain,
                resolvers: route.resolvers,
            })
            .collect(),
        unreachable_dns_servers: status.unreachable_dns_servers,
        health_issues: status.health_issues,
        peers: status
            .peers
            .into_iter()
            .map(|peer| crate::runtime::ControlTailscalePeerStatus {
                name: peer.name,
                addresses: peer.addresses,
                online: peer.online,
                active: peer.active,
                path: peer.path,
                endpoint: peer.endpoint,
                relay: peer.relay,
                last_handshake: peer.last_handshake,
                exit_node_candidate: peer.exit_node_candidate,
            })
            .collect(),
        error: status.error,
        auth_warning: status.auth_warning,
    }
}

/// Resolve a group member name to protocol metadata for UI labels.
fn control_group_member_info(
    engine: &PolicyEngine,
    member: &str,
    last_test: Option<&crate::runtime::group::GroupProbeSnapshot>,
    last_udp_test: Option<&crate::runtime::group::GroupUdpProbeSnapshot>,
) -> crate::runtime::ControlGroupMemberInfo {
    let (member_type, udp) = if member == "DIRECT" {
        ("direct", true)
    } else if crate::runtime::reject::RejectPolicy::from_name(member).is_some() {
        ("reject", false)
    } else if let Some(leaf) = engine.find_leaf(member) {
        (leaf.outbound.kind(), leaf.outbound.udp_capable())
    } else if let Some(group) = engine.find_group(member) {
        (
            group.kind.as_str(),
            // Nested groups may resolve to UDP-capable leaves; keep the label
            // conservative and omit UDP unless every expanded leaf is known.
            false,
        )
    } else {
        ("unknown", false)
    };
    crate::runtime::ControlGroupMemberInfo {
        name: member.to_string(),
        r#type: member_type.into(),
        udp,
        last_test_ok: last_test.map(|snapshot| snapshot.ok),
        last_test_ms: last_test.and_then(|snapshot| snapshot.latency_ms),
        last_test_at_unix_ms: last_test.map(|snapshot| snapshot.checked_at_unix_ms),
        last_udp_test_ok: last_udp_test.map(|snapshot| snapshot.ok),
        last_udp_test_ms: last_udp_test.and_then(|snapshot| snapshot.latency_ms),
        last_udp_test_at_unix_ms: last_udp_test.map(|snapshot| snapshot.checked_at_unix_ms),
        avoided: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{ParseOptions, parse_str};
    use crate::runtime::policy::PolicyTable;

    #[test]
    fn dns_records_list_each_address_in_answer_order() {
        let record = crate::runtime::dns::DnsRecordDumpEntry {
            kind: "dynamic",
            domain: "mock.example.test".into(),
            value: vec![
                "198.51.100.7".into(),
                "alias.example.test".into(),
                "2001:db8::7".into(),
                "192.0.2.7".into(),
            ],
            server: Some("192.0.2.53".into()),
            interface: None,
            comment: None,
            expires: Some(30),
        };
        let value = dns_record_value(record, &crate::runtime::geoip::GeoDb::empty());
        assert_eq!(value["domain"], "mock.example.test");
        assert_eq!(value["value"].as_array().unwrap().len(), 4);
        let addresses = value["addresses"].as_array().unwrap();
        let listed = addresses
            .iter()
            .map(|entry| entry["address"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(listed, ["198.51.100.7", "2001:db8::7", "192.0.2.7"]);
        for entry in addresses {
            for key in ["country", "asn", "organization"] {
                assert!(entry[key].is_null(), "{key} without a database");
            }
        }
        let decoded: spike_control_types::ControlDnsRecord = serde_json::from_value(value).unwrap();
        assert_eq!(decoded.addresses.len(), 3);
        assert_eq!(decoded.addresses[1].address, "2001:db8::7");
    }

    #[tokio::test]
    async fn external_policies_are_listed_only_on_request() {
        let profile = parse_str(
            "[Proxy Group]\nProvider = select, policy-path=policy-path/nodes.list\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let mut table = PolicyTable::from_profile(&profile).unwrap();
        let report = table
            .load_policy_paths(
                &profile,
                crate::runtime::provider::policy_path::PolicyPathLoadOptions {
                    base_dir: std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                        .join("testdata/fixtures/synthetic"),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert!(report.ok());
        let engine = PolicyEngine::new(table);

        let plain = policies_http_api_value(&engine, false).await;
        assert!(plain.get("external-policies").is_none());
        assert!(
            plain["policies"]
                .as_array()
                .unwrap()
                .contains(&"NodeA".into())
        );

        let value = policies_http_api_value(&engine, true).await;
        assert_eq!(value["policies"], plain["policies"]);
        assert_eq!(
            value["external-policies"],
            serde_json::json!([
                { "name": "NodeA", "group": "Provider", "identifier": "NodeA" },
                { "name": "NodeB", "group": "Provider", "identifier": "NodeB" },
            ])
        );
    }

    #[test]
    fn http_api_flags_accept_true_and_one() {
        assert!(http_api_flag(Some("true".into())));
        assert!(http_api_flag(Some("1".into())));
        assert!(!http_api_flag(Some("false".into())));
        assert!(!http_api_flag(None));
    }
}
