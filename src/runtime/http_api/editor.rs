//! `$httpAPI` routes confined to an isolated editor runtime.

use super::context::{
    apply_outbound_request, dns_cache_value, group_probe_results, group_test_results_value,
    list_context_groups, list_context_policies, test_context_policies,
};
use super::{
    MAX_CONTROL_BODY_BYTES, control_error_value, http_api_param, normalize_surge_http_api_route,
    parse_http_api_query, parse_spike_outbound_mode, spike_outbound_mode, split_http_api_path,
};
use crate::runtime::dns::DnsResolver;
use crate::runtime::group::PolicyEngine;
use crate::runtime::observability::events::RuntimeEventLog;
use crate::runtime::router::{OutboundMode, Router};
use anyhow::{Context, Result, bail};
use serde_json::Value;
use std::sync::Arc;
use tokio::sync::Mutex;

/// Script switches the editor API toggles, implemented by the script runtime.
pub(crate) trait EditorScripts {
    fn has_scripts(&self) -> bool;
    fn enabled(&self) -> bool;
    fn set_enabled(&self, enabled: bool);
}

pub(crate) struct EditorHttpApi<'a> {
    pub router: &'a Router,
    pub engine: &'a Arc<PolicyEngine>,
    pub dns: &'a Arc<DnsResolver>,
    pub geoip: &'a crate::runtime::geoip::GeoDb,
    pub scripts: &'a dyn EditorScripts,
    pub events: &'a RuntimeEventLog,
    pub outbound_lock: &'a Mutex<()>,
}

impl EditorHttpApi<'_> {
    pub(crate) async fn call(&self, method: &str, path: &str, body: Value) -> Result<Value> {
        self.dns
            .scope_proxy_editor_connectors(self.dispatch(method, path, body))
            .await?
    }

    async fn dispatch(&self, method: &str, path: &str, body: Value) -> Result<Value> {
        if serde_json::to_vec(&body)
            .context("encode $httpAPI body")?
            .len()
            > MAX_CONTROL_BODY_BYTES
        {
            bail!("$httpAPI body exceeds {MAX_CONTROL_BODY_BYTES} bytes");
        }
        let method = method.trim().to_ascii_uppercase();
        let (route, query) = split_http_api_path(path);
        let route = normalize_surge_http_api_route(route);
        let query = parse_http_api_query(query);
        match (method.as_str(), route) {
            ("POST", "/policies/test") => {
                Ok(test_context_policies(self.engine, self.dns, &body).await)
            }
            ("POST", "/policy_groups/test") => {
                let name = body.get("group_name").and_then(Value::as_str).unwrap_or("");
                if name.is_empty() {
                    return Ok(control_error_value("group_name is required"));
                }
                let Some(group) = self.engine.table().find_group(name) else {
                    return Ok(control_error_value(format!("unknown group `{name}`")));
                };
                match self
                    .engine
                    .test_group(&group.name, None, Some(Arc::clone(self.dns)))
                    .await
                {
                    Ok(results) => {
                        let results = group_probe_results(results);
                        self.events.publish(
                            "group.test-completed",
                            serde_json::json!({
                                "group": group.name,
                                "ok": results.iter().all(|result| result.ok),
                                "results": results,
                            }),
                        );
                        let available = results
                            .iter()
                            .filter(|result| result.ok)
                            .map(|result| result.member.clone())
                            .collect::<Vec<_>>();
                        Ok(serde_json::json!({ "available": available, "results": results }))
                    }
                    Err(error) => Ok(control_error_value(format!("{error:#}"))),
                }
            }
            ("GET", "/policies") => {
                let include_external = super::context::http_api_flag(http_api_param(
                    &body,
                    &query,
                    "include_external",
                ));
                Ok(super::context::policies_http_api_value(self.engine, include_external).await)
            }
            ("GET", "/policies/detail") => {
                let Some(name) = http_api_param(&body, &query, "policy_name") else {
                    return Ok(control_error_value("policy_name is required"));
                };
                match list_context_policies(self.engine)
                    .await
                    .into_iter()
                    .find(|policy| policy.name == name)
                {
                    Some(policy) => Ok(serde_json::json!({ "policy": policy })),
                    None => Ok(control_error_value(format!(
                        "policy `{name}` was not found"
                    ))),
                }
            }
            ("GET", "/policy_groups/test_results") => Ok(group_test_results_value(
                list_context_groups(self.engine).await,
            )),
            ("GET", "/dns") => Ok(dns_cache_value(self.dns).await),
            ("GET", "/geoip") => {
                let Some(ip) = http_api_param(&body, &query, "ip") else {
                    return Ok(control_error_value("ip is required"));
                };
                match super::context::surge_geoip_lookup(self.geoip, &ip) {
                    Ok(value) => Ok(value),
                    Err(error) => Ok(control_error_value(error.to_string())),
                }
            }
            ("POST", "/dns/flush") => match self.dns.flush().await {
                Ok(result) => {
                    let flushed = serde_json::json!({
                        "ok": true,
                        "cache_entries_removed": result.cache_entries_removed,
                        "fake_ip_entries_removed": result.fake_ip_entries_removed,
                        "real_ip_mappings_removed": result.real_ip_mappings_removed,
                    });
                    self.events.publish("dns.flushed", &flushed);
                    Ok(flushed)
                }
                Err(error) => Ok(control_error_value(format!("{error:#}"))),
            },
            ("POST", "/test/dns_delay") => match self.dns.measure_delay().await {
                Ok(delay) => Ok(serde_json::json!({ "delay": delay })),
                Err(error) => Ok(control_error_value(error)),
            },
            ("GET", "/outbound") => Ok(serde_json::json!({
                "mode": spike_outbound_mode(self.router.outbound_mode().0)
            })),
            ("GET", "/outbound/global") => Ok(serde_json::json!({
                "policy": self.router.outbound_mode().1
            })),
            ("POST", "/outbound") => {
                let Some(mode) = body
                    .get("mode")
                    .and_then(Value::as_str)
                    .and_then(parse_spike_outbound_mode)
                else {
                    return Ok(control_error_value("mode must be direct, proxy, or rule"));
                };
                let policy = body
                    .get("policy")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                let _guard = self.outbound_lock.lock().await;
                match apply_outbound_request(
                    self.router,
                    self.engine,
                    crate::runtime::ControlOutboundRequest { mode, policy },
                ) {
                    Ok(outbound) => {
                        self.events.publish("outbound.changed", &outbound);
                        Ok(serde_json::json!({ "mode": spike_outbound_mode(outbound.mode) }))
                    }
                    Err(error) => Ok(control_error_value(format!("{error:#}"))),
                }
            }
            ("POST", "/outbound/global") => {
                let Some(policy) = body
                    .get("policy")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                else {
                    return Ok(control_error_value("policy is required"));
                };
                let _guard = self.outbound_lock.lock().await;
                match apply_outbound_request(
                    self.router,
                    self.engine,
                    crate::runtime::ControlOutboundRequest {
                        mode: OutboundMode::Global,
                        policy: Some(policy),
                    },
                ) {
                    Ok(outbound) => {
                        self.events.publish("outbound.changed", &outbound);
                        Ok(serde_json::json!({ "policy": outbound.global_policy }))
                    }
                    Err(error) => Ok(control_error_value(format!("{error:#}"))),
                }
            }
            ("GET", "/policy_groups") => {
                let groups = list_context_groups(self.engine)
                    .await
                    .into_iter()
                    .map(|group| {
                        serde_json::json!({
                            "name": group.name,
                            "type": group.kind,
                            "policies": group.members,
                            "policy": group.selected,
                            "hidden": group.hidden,
                        })
                    })
                    .collect::<Vec<_>>();
                Ok(serde_json::json!({ "policy_groups": groups }))
            }
            ("GET", "/policy_groups/select") => {
                let Some(name) = http_api_param(&body, &query, "group_name") else {
                    return Ok(control_error_value("group_name is required"));
                };
                let Some(group) = self.engine.table().find_group(&name) else {
                    return Ok(control_error_value(format!("group `{name}` was not found")));
                };
                match self.engine.current_selection(&group.name).await {
                    Some(selected) => Ok(serde_json::json!({ "policy": selected })),
                    None => Ok(control_error_value(format!("group `{name}` was not found"))),
                }
            }
            ("POST", "/policy_groups/select") => {
                let group = body.get("group_name").and_then(Value::as_str).unwrap_or("");
                let policy = body.get("policy").and_then(Value::as_str).unwrap_or("");
                if group.is_empty() || policy.is_empty() {
                    return Ok(control_error_value("group_name and policy are required"));
                }
                match self.engine.select_member(group, policy).await {
                    Ok((group, member)) => {
                        self.events.publish(
                            "group.selected",
                            serde_json::json!({ "group": group, "member": member }),
                        );
                        Ok(serde_json::json!({ "policy": member }))
                    }
                    Err(error) => Ok(control_error_value(format!("{error:#}"))),
                }
            }
            ("GET", "/features/scripting") | ("POST", "/features/scripting") => {
                if method == "POST" {
                    let Some(enabled) = body.get("enabled").and_then(Value::as_bool) else {
                        return Ok(control_error_value("enabled must be a boolean"));
                    };
                    if enabled && !self.scripts.has_scripts() {
                        return Ok(control_error_value(
                            "no scripts are configured in the editor context",
                        ));
                    }
                    self.scripts.set_enabled(enabled);
                    self.events.publish(
                        "feature.changed",
                        serde_json::json!({ "name": "scripting", "enabled": enabled }),
                    );
                }
                let enabled = self.scripts.enabled() && self.scripts.has_scripts();
                Ok(serde_json::json!({ "enabled": enabled }))
            }
            _ => bail!("unsupported editor $httpAPI route {method} {route}"),
        }
    }
}
