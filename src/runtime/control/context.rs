use crate::runtime::dns::DnsResolver;
use crate::runtime::group::PolicyEngine;
use crate::runtime::router::{OutboundMode, Router};
use anyhow::{Context, Result};
use serde_json::Value;

pub(super) async fn dns_cache_value(dns: &DnsResolver) -> Value {
    let entries = dns.dump_cache(256).await;
    let records = dns.dump_records(4096).await;
    serde_json::json!({
        "records": records,
        "dnsCache": entries.into_iter().map(|entry| serde_json::json!({
            "domain": entry.domain,
            "address": entry.address,
            "expires": entry.expires_in,
        })).collect::<Vec<_>>(),
    })
}

pub(super) fn apply_outbound_request(
    router: &Router,
    engine: &PolicyEngine,
    request: crate::runtime::ControlOutboundRequest,
) -> Result<crate::runtime::ControlOutbound> {
    let (_, remembered_policy) = router.outbound_mode();
    let global_policy = match (request.policy, request.mode) {
        (Some(requested), _) => Some(
            engine
                .table()
                .canonical_policy_name(requested.trim())
                .with_context(|| format!("unknown global outbound policy `{requested}`"))?,
        ),
        (None, OutboundMode::Global) => {
            let remembered = remembered_policy.context(
                "global outbound mode requires `policy` until a global policy has been selected",
            )?;
            Some(
                engine
                    .table()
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

pub(super) async fn list_context_groups(
    engine: &PolicyEngine,
) -> Vec<crate::runtime::ControlGroup> {
    let table = engine.table();
    let mut out = Vec::new();
    for name in &table.group_order {
        let Some(g) = table.groups.get(name) else {
            continue;
        };
        let selection = engine.current_selection_snapshot(name).await;
        let selected = selection
            .as_ref()
            .and_then(|selection| selection.selected.clone());
        let override_member = engine.current_override(name).await;
        let smart = engine.smart_group_report(g).await;
        let probe_snapshots = engine.group_probe_snapshots(g).await;
        let udp_probe_snapshots = engine.group_udp_probe_snapshots(g).await;
        let member_info = g
            .members
            .iter()
            .map(|member| {
                super::control_group_member_info(
                    table,
                    member,
                    probe_snapshots.get(member),
                    udp_probe_snapshots.get(member),
                )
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
