//! Compatible HTTP API dispatch, policy probes, and profile commands.

use super::*;

impl ControlPlane {
    test_support_fn! {
        pub(crate) async fn surge_metrics(&self) -> String {
            let metrics = self.metrics().await;
            let active_bans = self
                .security_bans
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .active(Instant::now())
                .len();
            super::compatible_prometheus_metrics(
                &metrics,
                performance::physical_footprint_bytes(),
                active_bans,
                &self.conn_log.runtime_metrics().interface_traffic_snapshot(),
            )
        }
    }

    test_support_fn! {
        #[cfg_attr(not(feature = "scripting"), allow(dead_code))]
        pub(crate) async fn call_surge_http_api(
            self: &Arc<Self>,
            method: &str,
            path: &str,
            body: Value,
        ) -> Result<Value> {
            self.dispatch_http_api(method, path, body).await
        }
    }

    #[cfg_attr(not(feature = "scripting"), allow(dead_code))]
    async fn dispatch_http_api(
        self: &Arc<Self>,
        method: &str,
        path: &str,
        body: Value,
    ) -> Result<Value> {
        let encoded_body = serde_json::to_vec(&body).context("encode $httpAPI body")?;
        if encoded_body.len() > MAX_CONTROL_BODY_BYTES {
            bail!("$httpAPI body exceeds {MAX_CONTROL_BODY_BYTES} bytes");
        }
        let method = method.trim().to_ascii_uppercase();
        let (route, query) = split_http_api_path(path);
        let route = normalize_surge_http_api_route(route);
        let query = parse_http_api_query(query);
        match (method.as_str(), route) {
            ("GET", "/features/mitm") => self.spike_feature_value("mitm"),
            ("GET", "/features/capture") => self.spike_feature_value("capture"),
            ("GET", "/features/rewrite") => self.spike_feature_value("rewrite"),
            ("GET", "/features/scripting") => self.spike_feature_value("scripting"),
            ("GET", "/features/system_proxy") => self.spike_feature_value("system_proxy"),
            ("GET", "/features/enhanced_mode") => self.spike_feature_value("enhanced_mode"),
            ("POST", route) if route.starts_with("/features/") => {
                let name = route.trim_start_matches("/features/");
                let Some(requested) = body.get("enabled").and_then(Value::as_bool) else {
                    return Ok(control_error_value("enabled must be a boolean"));
                };
                match self.set_feature_enabled(name, requested).await {
                    Ok(enabled) => Ok(serde_json::json!({ "enabled": enabled })),
                    Err(error) => Ok(control_error_value(format!("{error:#}"))),
                }
            }
            ("GET", "/outbound") => Ok(serde_json::json!({
                "mode": spike_outbound_mode(self.outbound().mode)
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
                match self
                    .set_outbound(crate::runtime::ControlOutboundRequest { mode, policy })
                    .await
                {
                    Ok(outbound) => Ok(serde_json::json!({
                        "mode": spike_outbound_mode(outbound.mode)
                    })),
                    Err(error) => Ok(control_error_value(format!("{error:#}"))),
                }
            }
            ("GET", "/outbound/global") => Ok(serde_json::json!({
                "policy": self.outbound().global_policy
            })),
            ("POST", "/outbound/global") => {
                let Some(policy) = body
                    .get("policy")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                else {
                    return Ok(control_error_value("policy is required"));
                };
                match self
                    .set_outbound(crate::runtime::ControlOutboundRequest {
                        mode: crate::runtime::router::OutboundMode::Global,
                        policy: Some(policy),
                    })
                    .await
                {
                    Ok(outbound) => Ok(serde_json::json!({ "policy": outbound.global_policy })),
                    Err(error) => Ok(control_error_value(format!("{error:#}"))),
                }
            }
            ("GET", "/policies") => {
                let include_external = crate::runtime::http_api::context::http_api_flag(
                    http_api_param(&body, &query, "include_external"),
                );
                Ok(self.policies_http_api(include_external).await)
            }
            ("GET", "/policies/detail") => {
                let Some(policy_name) = http_api_param(&body, &query, "policy_name") else {
                    return Ok(control_error_value("policy_name is required"));
                };
                Ok(self.surge_policy_detail(&policy_name).await)
            }
            ("POST", "/policies/test") => self.test_policies_http_api(&body).await,
            ("POST", "/policies/test-udp") => self.test_policy_udp_http_api(&body).await,
            ("POST", "/policies/test-all-udp") => self.test_all_policies_udp_http_api().await,
            ("POST", "/policies/test-nat-type") => self.test_policy_nat_type_http_api(&body).await,
            ("POST", "/policies/test-external-ip") => {
                self.test_policy_external_ip_http_api(&body).await
            }
            ("POST", "/network/test-external-ip") => self.test_external_ip_http_api(&body).await,
            ("POST", "/network/test-nat-type") => self.test_nat_type_http_api(&body).await,
            ("POST", "/network/test-dns") => self.test_dns_upstreams_http_api().await,
            ("POST", "/network/test-encrypted-dns") => {
                self.test_encrypted_dns_upstreams_http_api().await
            }
            ("POST", "/network/test-v4-router") => Ok(self.test_v4_router_http_api().await),
            ("GET", "/policy_groups") => {
                let groups = self.list_groups().await;
                let policy_groups = groups
                    .groups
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
                Ok(serde_json::json!({ "policy_groups": policy_groups }))
            }
            ("GET", "/policy_groups/test_results") => {
                Ok(self.surge_policy_group_test_results().await)
            }
            ("GET", "/policy_groups/select") => {
                let Some(group_name) = http_api_param(&body, &query, "group_name") else {
                    return Ok(control_error_value("group_name is required"));
                };
                let Some(selected) = self.selected_group_member(&group_name).await else {
                    return Ok(control_error_value(format!(
                        "group `{group_name}` was not found"
                    )));
                };
                Ok(serde_json::json!({ "policy": selected }))
            }
            ("POST", "/policy_groups/select") => {
                let group = body.get("group_name").and_then(Value::as_str).unwrap_or("");
                let policy = body.get("policy").and_then(Value::as_str).unwrap_or("");
                if group.is_empty() || policy.is_empty() {
                    return Ok(control_error_value("group_name and policy are required"));
                }
                match self.select_group(group, policy).await {
                    Ok(selection) => Ok(serde_json::json!({ "policy": selection.member })),
                    Err(error) => Ok(control_error_value(format!("{error:#}"))),
                }
            }
            ("POST", "/policy_groups/test") => {
                let group = body.get("group_name").and_then(Value::as_str).unwrap_or("");
                if group.is_empty() {
                    return Ok(control_error_value("group_name is required"));
                }
                Ok(self.surge_policy_group_test(group).await)
            }
            ("GET", "/requests/recent") => Ok(self.surge_requests(false).await),
            ("GET", "/requests/active") => Ok(self.surge_requests(true).await),
            ("POST", "/requests/kill") => {
                let Some(id) = body.get("id").and_then(Value::as_u64) else {
                    return Ok(control_error_value("id is required"));
                };
                Ok(self.surge_request_kill(id).await)
            }
            ("GET", "/profiles/current") => self.surge_current_profile(&query).await,
            ("GET", "/profiles") => Ok(self.surge_profile_list().await),
            ("POST", "/profiles/switch") => self.surge_profile_switch(&body).await,
            ("POST", "/profiles/check") => Ok(self.surge_profile_check(&body).await),
            ("POST", "/profiles/reload") => match self.reload().await {
                Ok(reload) => Ok(serde_json::to_value(reload)
                    .unwrap_or_else(|_| control_error_value("failed to encode reload response"))),
                Err(error) => Ok(control_error_value(format!("{error:#}"))),
            },
            ("POST", "/dns/flush") => match self.flush_dns().await {
                Ok(flushed) => Ok(serde_json::to_value(flushed).unwrap_or_else(|_| {
                    control_error_value("failed to encode DNS flush response")
                })),
                Err(error) => Ok(control_error_value(format!("{error:#}"))),
            },
            ("GET", "/dns") => Ok(self.dns_cache().await),
            ("GET", "/metrics") => Ok(Value::String(self.surge_metrics().await)),
            ("GET", "/external_resources") => Ok(self.surge_external_resources()),
            ("POST", "/external_resources/update") => {
                let key = match super::external_resources::resource_key(&body) {
                    Ok(key) => key,
                    Err(error) => return Ok(control_error_value(error)),
                };
                match self.surge_external_resources_update(key).await {
                    Ok(value) => Ok(value),
                    Err(error) => Ok(control_error_value(error.to_string())),
                }
            }
            ("GET", "/geoip") => {
                let Some(ip) = http_api_param(&body, &query, "ip") else {
                    return Ok(control_error_value("ip is required"));
                };
                match self.surge_geoip_lookup(&ip) {
                    Ok(value) => Ok(value),
                    Err(error) => Ok(control_error_value(error.to_string())),
                }
            }
            ("POST", "/test/dns_delay") => Ok(self.surge_dns_delay().await),
            ("GET", "/modules") => Ok(self.surge_modules()),
            ("POST", "/modules") => self.surge_modules_update(&body).await,
            ("GET", "/scripting") => {
                let snap = self.current();
                let scripts = snap.scripts.summary_json();
                Ok(serde_json::json!({
                    "ok": true,
                    "revision": snap.revision,
                    "scripts": scripts,
                }))
            }
            ("POST", "/scripting/evaluate") => self.evaluate_http_api_script(&body).await,
            ("POST", "/scripting/cron/evaluate") => self.evaluate_cron_script_by_name(&body).await,
            ("GET", "/devices") | ("POST", "/devices") | ("GET", "/resources/devices-icon") => {
                Ok(surge_unsupported_value(
                    "device management is macOS product-surface behavior and is not mapped for the Linux headless runtime",
                ))
            }
            ("POST", "/stop") => Ok(self.request_stop()),
            ("GET", "/events") => Ok(self.surge_events(&query)),
            ("GET", "/rules") => Ok(self.surge_rules()),
            ("GET", "/traffic") => Ok(self.surge_traffic().await),
            ("GET", "/traffic/speed") => Ok(self.surge_traffic_speed()),
            ("POST", "/log/level") => {
                let Some(level) = body.get("level").and_then(Value::as_str) else {
                    return Ok(control_error_value("level is required"));
                };
                Ok(self.surge_log_level(level))
            }
            ("GET", "/mitm/ca") => Ok(surge_unsupported_value(
                "MITM CA download is not exposed by the compatibility API yet",
            )),
            _ => bail!("unsupported $httpAPI route {method} {route}"),
        }
    }

    #[cfg_attr(not(feature = "scripting"), allow(dead_code))]
    pub(in crate::runtime::control) fn spike_feature_enabled(&self, name: &str) -> Option<bool> {
        self.feature_states()
            .into_iter()
            .find(|feature| feature.name == name)
            .map(|feature| feature.enabled)
    }

    pub(in crate::runtime::control) fn feature_available(&self, name: &str) -> bool {
        self.feature_states()
            .into_iter()
            .find(|feature| feature.name == name)
            .is_some_and(|feature| feature.available)
    }

    #[cfg_attr(not(feature = "scripting"), allow(dead_code))]
    pub(in crate::runtime::control) fn spike_feature_value(&self, name: &str) -> Result<Value> {
        let Some(enabled) = self.spike_feature_enabled(name) else {
            bail!("unsupported $httpAPI feature `{name}`");
        };
        Ok(serde_json::json!({ "enabled": enabled }))
    }

    pub(in crate::runtime::control) async fn surge_policy_detail(
        &self,
        policy_name: &str,
    ) -> Value {
        let policies = self.list_policies().await;
        match policies
            .policies
            .into_iter()
            .find(|policy| policy.name == policy_name)
        {
            Some(policy) => serde_json::json!({ "policy": policy }),
            None => control_error_value(format!("policy `{policy_name}` was not found")),
        }
    }

    pub(in crate::runtime::control) async fn surge_policy_group_test_results(&self) -> Value {
        let groups = self.list_groups().await;
        crate::runtime::http_api::context::group_test_results_value(groups.groups)
    }

    pub(in crate::runtime::control) async fn surge_policy_group_test(&self, group: &str) -> Value {
        match self.test_group(group, None).await {
            Ok(test) => {
                let available = test
                    .results
                    .iter()
                    .filter(|result| result.ok)
                    .map(|result| result.member.clone())
                    .collect::<Vec<_>>();
                serde_json::json!({ "available": available, "results": test.results })
            }
            Err(error) => control_error_value(format!("{error:#}")),
        }
    }

    pub(in crate::runtime::control) async fn surge_requests(&self, active: bool) -> Value {
        if active {
            let (_sequence, live) = self.conn_log.snapshot_live().await;
            serde_json::json!({ "requests": live })
        } else {
            let (_sequence, recent) = self.conn_log.snapshot_recent().await;
            serde_json::json!({ "requests": recent })
        }
    }

    pub(in crate::runtime::control) async fn surge_request_kill(&self, id: u64) -> Value {
        match self.conn_log.kill(id).await {
            crate::runtime::stats::KillConnectionStatus::Requested
            | crate::runtime::stats::KillConnectionStatus::AlreadyRequested => {
                serde_json::json!({ "ok": true, "id": id })
            }
            crate::runtime::stats::KillConnectionStatus::NotFound => {
                control_error_value(format!("request {id} is not active"))
            }
        }
    }

    pub(in crate::runtime::control) fn surge_events(
        &self,
        query: &BTreeMap<String, String>,
    ) -> Value {
        let after = query
            .get("after")
            .and_then(|value| value.parse().ok())
            .unwrap_or(0);
        let limit = query
            .get("limit")
            .and_then(|value| value.parse().ok())
            .unwrap_or(DEFAULT_CONTROL_EVENT_LIMIT)
            .clamp(1, MAX_CONTROL_EVENT_LIMIT);
        let snapshot = self.events.snapshot(after, limit, None);
        serde_json::json!({
            "sequence": snapshot.sequence,
            "events": snapshot.events,
        })
    }

    pub(in crate::runtime::control) fn surge_rules(&self) -> Value {
        let snap = self.current();
        let mut rules = Vec::new();
        for section in snap.profile.sections_named("Rule") {
            for entry in &section.entries {
                if let crate::profile::Entry::List {
                    value, line, file, ..
                } = entry
                {
                    rules.push(serde_json::json!({
                        "line": line,
                        "file": file.as_ref().map(|path| path.display().to_string()),
                        "rule": Self::display_control_rule(value),
                    }));
                }
            }
        }
        serde_json::json!({
            "rules": rules,
            "rule_count": snap.router.rule_count(),
        })
    }

    pub(in crate::runtime::control) async fn surge_traffic(&self) -> Value {
        let metrics = self.metrics().await;
        serde_json::json!({
            "upload": metrics.traffic.upload_bytes_total,
            "download": metrics.traffic.download_bytes_total,
            "uploadTotal": metrics.traffic.upload_bytes_total,
            "downloadTotal": metrics.traffic.download_bytes_total,
            "uploadSpeed": metrics.traffic.upload_bytes_per_second,
            "downloadSpeed": metrics.traffic.download_bytes_per_second,
            "activeUpload": metrics.traffic.active_upload_bytes,
            "activeDownload": metrics.traffic.active_download_bytes,
        })
    }

    /// The last 60 rate samples (about one per second), oldest first, in
    /// bytes per second. `in`/`out` are the newest samples.
    pub(in crate::runtime::control) fn surge_traffic_speed(&self) -> Value {
        let speed = self.conn_log.runtime_metrics().traffic_speed_snapshot();
        serde_json::json!({
            "in": speed.download_bytes_per_second,
            "out": speed.upload_bytes_per_second,
            "downloadSpeedHistory": speed.download_history,
            "uploadSpeedHistory": speed.upload_history,
        })
    }

    pub(in crate::runtime::control) fn surge_log_level(&self, level: &str) -> Value {
        let Some(level) = crate::runtime::general::LogLevel::parse(level) else {
            return control_error_value("level must be verbose, info, notify, or warning");
        };
        match self
            .log_filter
            .reload(tracing_subscriber::EnvFilter::new(level.env_filter()))
        {
            Ok(()) => {
                crate::runtime::observability::subscriber::set_runtime_log_verbose(
                    level == crate::runtime::general::LogLevel::Verbose,
                );
                serde_json::json!({ "ok": true, "level": level.env_filter() })
            }
            Err(error) => control_error_value(format!("failed to update log level: {error}")),
        }
    }

    pub(crate) async fn policies_http_api(&self, include_external: bool) -> Value {
        let snap = self.state.load_full();
        crate::runtime::http_api::context::policies_http_api_value(&snap.engine, include_external)
            .await
    }

    pub(crate) async fn test_policies_http_api(&self, body: &Value) -> Result<Value> {
        let snap = self.current();
        Ok(
            crate::runtime::http_api::context::test_context_policies(&snap.engine, &snap.dns, body)
                .await,
        )
    }

    pub(crate) async fn test_policy_udp_http_api(&self, body: &Value) -> Result<Value> {
        let Some(policy) = body.get("policy").and_then(Value::as_str) else {
            return Ok(control_error_value("policy is required"));
        };
        let snap = self.state.load_full();
        match snap
            .engine
            .test_policy_udp(policy, Some(Arc::clone(&snap.dns)))
            .await
        {
            Ok((underlying, result)) => Ok(serde_json::json!({
                "ok": result.ok,
                "supported": true,
                "revision": snap.revision,
                "policy": policy,
                "underlying": underlying,
                "latency_ms": result.latency_ms,
                "error": result.error,
            })),
            Err(error) => Ok(policy_test_error_value(snap.revision, policy, &error)),
        }
    }

    pub(crate) async fn test_all_policies_udp_http_api(&self) -> Result<Value> {
        const MAX_CONCURRENT_UDP_TESTS: usize = 10;
        let snap = self.state.load_full();
        let names = snap.engine.udp_capable_leaf_names();
        let mut results = stream::iter(names)
            .map(|name| {
                let engine = Arc::clone(&snap.engine);
                let dns = Arc::clone(&snap.dns);
                async move {
                    match engine.test_policy_udp(&name, Some(dns)).await {
                        Ok((underlying, result)) => serde_json::json!({
                            "policy": name,
                            "underlying": underlying,
                            "ok": result.ok,
                            "supported": true,
                            "latency_ms": result.latency_ms,
                            "error": result.error,
                        }),
                        Err(error) => serde_json::json!({
                            "policy": name,
                            "ok": false,
                            "supported": !crate::runtime::group::is_unsupported_policy_test(&error),
                            "error": format!("{error:#}"),
                            "error_code": crate::runtime::user_error::status_error_code(&error),
                        }),
                    }
                }
            })
            .buffer_unordered(MAX_CONCURRENT_UDP_TESTS)
            .collect::<Vec<_>>()
            .await;
        results.sort_by(|left, right| left["policy"].as_str().cmp(&right["policy"].as_str()));
        Ok(serde_json::json!({
            "ok": results.iter().all(|result| result["ok"] == true),
            "revision": snap.revision,
            "results": results,
        }))
    }

    pub(crate) async fn test_policy_nat_type_http_api(&self, body: &Value) -> Result<Value> {
        let Some(policy) = body.get("policy").and_then(Value::as_str) else {
            return Ok(control_error_value("policy is required"));
        };
        let (server, host, port) = match parse_stun_server(body) {
            Ok(parsed) => parsed,
            Err(error) => return Ok(control_error_value(format!("{error:#}"))),
        };
        let snap = self.state.load_full();
        match snap
            .engine
            .test_policy_nat_type(policy, &host, port, Some(Arc::clone(&snap.dns)))
            .await
        {
            Ok((underlying, result)) => {
                let nat_type = match (result.mapping_behavior, result.filtering_behavior) {
                    (Some(mapping), Some(filtering)) => {
                        format!("{mapping} mapping, {filtering} filtering")
                    }
                    _ => "unknown".into(),
                };
                Ok(serde_json::json!({
                    "ok": result.mapped_address.is_some(),
                    "supported": true,
                    "revision": snap.revision,
                    "policy": policy,
                    "underlying": underlying,
                    "server": server,
                    "mapped_address": result.mapped_address,
                    "nat_type": nat_type,
                    "mapping_behavior": result.mapping_behavior,
                    "filtering_behavior": result.filtering_behavior,
                    "rfc5780_supported": result.rfc5780_supported,
                    "latency_ms": result.latency_ms,
                    "error": result.error,
                }))
            }
            Err(error) => Ok(policy_test_error_value(snap.revision, policy, &error)),
        }
    }

    pub(crate) async fn test_nat_type_http_api(&self, body: &Value) -> Result<Value> {
        let (server, host, port) = match parse_stun_server(body) {
            Ok(parsed) => parsed,
            Err(error) => return Ok(control_error_value(format!("{error:#}"))),
        };
        let snap = self.state.load_full();
        let mut meta = crate::runtime::router::RequestMeta {
            host: host.clone(),
            port,
            protocol: Some("STUN".into()),
            ..Default::default()
        };
        let detail = snap
            .router
            .match_detail_async(&mut meta, Some(&snap.dns), Some(&snap.geoip))
            .await;
        let matched_rule = if let Some(id) = detail.temporary_rule_id {
            format!("{}#{id}", detail.rule_type)
        } else {
            detail.rule_index.map_or_else(
                || "DEFAULT".into(),
                |index| format!("{}#{index}", detail.rule_type),
            )
        };
        let policy = detail.policy;
        match snap
            .engine
            .test_policy_nat_type(&policy, &host, port, Some(Arc::clone(&snap.dns)))
            .await
        {
            Ok((underlying, result)) => {
                let nat_type = match (result.mapping_behavior, result.filtering_behavior) {
                    (Some(mapping), Some(filtering)) => {
                        format!("{mapping} mapping, {filtering} filtering")
                    }
                    _ => "unknown".into(),
                };
                Ok(serde_json::json!({
                    "ok": result.mapped_address.is_some(),
                    "supported": true,
                    "revision": snap.revision,
                    "policy": policy,
                    "matched_rule": matched_rule,
                    "underlying": underlying,
                    "server": server,
                    "mapped_address": result.mapped_address,
                    "nat_type": nat_type,
                    "mapping_behavior": result.mapping_behavior,
                    "filtering_behavior": result.filtering_behavior,
                    "rfc5780_supported": result.rfc5780_supported,
                    "latency_ms": result.latency_ms,
                    "error": result.error,
                }))
            }
            Err(error) => Ok(policy_test_error_value(snap.revision, &policy, &error)),
        }
    }

    pub(crate) async fn test_policy_external_ip_http_api(&self, body: &Value) -> Result<Value> {
        const DEFAULT_URL: &str = "https://api64.ipify.org";
        let Some(policy) = body.get("policy").and_then(Value::as_str) else {
            return Ok(control_error_value("policy is required"));
        };
        let url = body
            .get("url")
            .and_then(Value::as_str)
            .unwrap_or(DEFAULT_URL);
        let snap = self.state.load_full();
        match snap
            .engine
            .test_policy_external_ip(policy, url, Arc::clone(&snap.dns))
            .await
        {
            Ok(result) => Ok(serde_json::json!({
                "ok": result.ip.is_some(),
                "supported": true,
                "revision": snap.revision,
                "policy": policy,
                "target": url,
                "ip": result.ip,
                "latency_ms": result.latency_ms,
                "error": result.error,
            })),
            Err(error) => Ok(policy_test_error_value(snap.revision, policy, &error)),
        }
    }

    pub(crate) async fn test_external_ip_http_api(&self, body: &Value) -> Result<Value> {
        const DEFAULT_URL: &str = "https://api64.ipify.org";
        let url = body
            .get("url")
            .and_then(Value::as_str)
            .unwrap_or(DEFAULT_URL);
        if url.len() > 4096 {
            return Ok(control_error_value("target URL is too long"));
        }
        if let Err(error) = crate::runtime::group::validate_probe_url(url) {
            return Ok(control_error_value(format!("{error:#}")));
        }
        let parsed = reqwest::Url::parse(url)?;
        let host = parsed.host_str().context("target URL has no host")?;
        let port = parsed
            .port_or_known_default()
            .context("target URL has no port")?;
        let snap = self.state.load_full();
        let mut meta = crate::runtime::router::RequestMeta {
            host: host.to_string(),
            port,
            protocol: Some(
                if parsed.scheme() == "https" {
                    "HTTPS"
                } else {
                    "HTTP"
                }
                .into(),
            ),
            url: Some(url.to_string()),
            user_agent: Some(crate::runtime::group::HTTP_PROBE_USER_AGENT.into()),
            ..Default::default()
        };
        let detail = snap
            .router
            .match_detail_async(&mut meta, Some(&snap.dns), Some(&snap.geoip))
            .await;
        let matched_rule = if let Some(id) = detail.temporary_rule_id {
            format!("{}#{id}", detail.rule_type)
        } else {
            detail.rule_index.map_or_else(
                || "DEFAULT".into(),
                |index| format!("{}#{index}", detail.rule_type),
            )
        };
        let policy = detail.policy;
        match snap
            .engine
            .test_policy_external_ip(&policy, url, Arc::clone(&snap.dns))
            .await
        {
            Ok(result) => Ok(serde_json::json!({
                "ok": result.ip.is_some(),
                "supported": true,
                "revision": snap.revision,
                "policy": policy,
                "matched_rule": matched_rule,
                "target": url,
                "ip": result.ip,
                "latency_ms": result.latency_ms,
                "error": result.error,
            })),
            Err(error) => Ok(policy_test_error_value(snap.revision, &policy, &error)),
        }
    }

    pub(crate) async fn test_all_policies_http_api(&self, body: &Value) -> Result<Value> {
        let snap = self.state.load_full();
        let url = body
            .get("url")
            .and_then(Value::as_str)
            .unwrap_or(snap.engine.proxy_test_url());
        match snap
            .engine
            .test_all_policies(url, Some(Arc::clone(&snap.dns)))
            .await
        {
            Ok(results) => Ok(serde_json::json!({
                "ok": results.iter().all(|result| result.ok),
                "revision": snap.revision,
                "results": results.into_iter().map(|result| serde_json::json!({
                    "policy": result.member,
                    "ok": result.ok,
                    "latency_ms": result.latency_ms,
                    "error": result.error,
                })).collect::<Vec<_>>(),
            })),
            Err(error) => Ok(control_error_value(format!("{error:#}"))),
        }
    }

    pub(in crate::runtime::control) fn resolve_named_profile(&self, name: &str) -> Result<PathBuf> {
        let name = name.trim();
        ensure!(!name.is_empty(), "profile name is required");
        ensure!(
            !name.contains('/') && !name.contains('\\') && !name.contains(".."),
            "profile name must be a basename"
        );
        let current = self.active_profile_path();
        let dir = current.parent().unwrap_or_else(|| Path::new("."));
        let path = dir.join(format!("{name}.conf"));
        ensure!(path.is_file(), "profile `{name}` was not found");
        Ok(path)
    }

    pub(crate) async fn check_named_profile(&self, name: &str) -> Result<()> {
        self.check_named_profile_source(name, true).await
    }

    pub(super) async fn check_named_profile_source(
        &self,
        name: &str,
        check_rulesets: bool,
    ) -> Result<()> {
        let path = self.resolve_named_profile(name)?;
        tokio::task::spawn_blocking(move || {
            let profile = crate::profile::parse_file(
                &path,
                &crate::profile::ParseOptions {
                    expand_includes: true,
                    base_dir: path.parent().map(Path::to_path_buf),
                    ..Default::default()
                },
            )?;
            let report = crate::profile::validate(
                &profile,
                &crate::profile::ValidateOptions {
                    check_rulesets,
                    ruleset_base_dir: path.parent().map(Path::to_path_buf),
                    ..Default::default()
                },
            );
            if !report.ok() {
                let first = report
                    .diagnostics
                    .iter()
                    .find(|diag| diag.severity == crate::profile::Severity::Error)
                    .map(|diag| diag.message.clone())
                    .unwrap_or_else(|| "profile check failed".into());
                bail!("{first}");
            }
            Ok(())
        })
        .await
        .context("profile check blocking task failed")?
    }

    pub(crate) async fn export_current_profile(&self, sensitive: bool) -> Result<String> {
        if sensitive {
            bail!("exporting unredacted profile text is not allowed");
        }
        let path = self.active_profile_path();
        tokio::task::spawn_blocking(move || {
            let text = std::fs::read_to_string(&path)
                .with_context(|| format!("read {}", path.display()))?;
            Ok(crate::runtime::effective_config::redact_profile_text(&text))
        })
        .await
        .context("profile export blocking task failed")?
    }

    pub(crate) async fn surge_profile_list(&self) -> Value {
        serde_json::json!({ "profiles": self.list_profile_names().await })
    }

    pub(crate) async fn surge_profile_check(&self, body: &Value) -> Value {
        let Some(name) = body.get("name").and_then(Value::as_str) else {
            return control_error_value("name is required");
        };
        match self.check_named_profile(name).await {
            Ok(()) => serde_json::json!({ "error": serde_json::Value::Null }),
            Err(error) => control_error_value(format!("{error:#}")),
        }
    }

    pub(crate) async fn surge_current_profile(
        &self,
        query: &BTreeMap<String, String>,
    ) -> Result<Value> {
        let sensitive = query
            .get("sensitive")
            .map(|value| value != "0" && value != "false")
            .unwrap_or(false);
        match self.export_current_profile(sensitive).await {
            Ok(profile) => Ok(serde_json::json!({ "profile": profile })),
            Err(error) => Ok(control_error_value(format!("{error:#}"))),
        }
    }

    pub(crate) async fn surge_profile_switch(&self, body: &Value) -> Result<Value> {
        let Some(name) = body.get("name").and_then(Value::as_str) else {
            return Ok(control_error_value("name is required"));
        };
        match self.switch_named_profile(name).await {
            Ok(value) => Ok(value),
            Err(error) => Ok(control_error_value(format!("{error:#}"))),
        }
    }

    pub(crate) fn surge_modules(&self) -> Value {
        match self.list_modules() {
            Ok(value) => value,
            Err(error) => control_error_value(format!("{error:#}")),
        }
    }

    pub(crate) async fn surge_modules_update(self: &Arc<Self>, body: &Value) -> Result<Value> {
        let _guard = self.module_updates.lock_gate().await;
        match self.update_modules(body, None).await {
            Ok(value) => Ok(value),
            Err(error) => Ok(control_error_value(format!("{error:#}"))),
        }
    }
}

impl crate::runtime::control_hooks::ControlHooks for ControlPlane {
    fn post_rule_notification(&self, body: &str, rule: &str) {
        let data = serde_json::json!({
            "title": "Rule matched",
            "subtitle": "",
            "body": body,
            "identifier": format!("spike-rule-{:032x}", rand::random::<u128>()),
            "rule": Self::display_control_rule(rule),
        });
        self.events.publish("rule.notification", &data);
        self.queue_script_event("notification", data);
    }

    #[cfg(feature = "scripting")]
    fn post_script_notification(&self, data: Value) {
        self.events.publish("script.notification", &data);
        self.queue_script_event("notification", data);
    }

    #[cfg(feature = "scripting")]
    fn call_http_api(
        self: Arc<Self>,
        method: String,
        path: String,
        body: Value,
    ) -> crate::runtime::control_hooks::HttpApiFuture {
        Box::pin(async move { self.call_surge_http_api(&method, &path, body).await })
    }
}

/// A failed policy test. A test that does not apply to the policy (for example
/// the NAT type test through Tailscale without an exit node) is reported as a
/// completed result with `supported: false`; other failures stay request errors.
pub(super) fn policy_test_error_value(revision: u64, policy: &str, error: &anyhow::Error) -> Value {
    let mut value = crate::runtime::http_api::anyhow_error_value(error);
    if crate::runtime::group::is_unsupported_policy_test(error) {
        value["supported"] = false.into();
        value["revision"] = revision.into();
        value["policy"] = policy.into();
    }
    value
}

pub(super) fn parse_stun_server(body: &Value) -> Result<(String, String, u16)> {
    let server = body
        .get("server")
        .and_then(Value::as_str)
        .unwrap_or("stun.cloudflare.com:3478");
    anyhow::ensure!(server.len() <= 253, "STUN server is too long");
    let parsed = reqwest::Url::parse(&format!("stun://{server}"))?;
    anyhow::ensure!(
        parsed.username().is_empty()
            && parsed.password().is_none()
            && parsed.path().is_empty()
            && parsed.query().is_none()
            && parsed.fragment().is_none(),
        "STUN server must be host:port"
    );
    let host = parsed
        .host_str()
        .context("STUN server has no host")?
        .trim_start_matches('[')
        .trim_end_matches(']');
    let port = parsed.port().unwrap_or(3478);
    anyhow::ensure!(port != 0, "STUN server port must be nonzero");
    Ok((server.to_string(), host.to_string(), port))
}
