//! Route explanation, metrics, HTTP probes, and connection/process views.

use super::*;

impl ControlPlane {
    pub async fn explain_route(
        &self,
        request: crate::runtime::ControlRouteExplainRequest,
    ) -> Result<crate::runtime::ControlRouteExplanation> {
        let host = request
            .host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();
        anyhow::ensure!(
            !host.is_empty() && host.len() <= 253,
            "host must contain 1 to 253 bytes"
        );
        anyhow::ensure!(request.port > 0, "port must be greater than zero");
        let protocol = request.protocol.trim().to_ascii_uppercase();
        anyhow::ensure!(
            !protocol.is_empty()
                && protocol.len() <= 16
                && protocol
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'),
            "protocol must be a 1 to 16 character alphanumeric tag"
        );
        anyhow::ensure!(
            request.in_port != Some(0),
            "in_port must be greater than zero"
        );
        anyhow::ensure!(
            request.source_port != Some(0),
            "source_port must be greater than zero"
        );
        for (name, value) in [
            ("tls_sni", &request.tls_sni),
            ("http_host", &request.http_host),
        ] {
            if let Some(value) = value {
                anyhow::ensure!(
                    !value.is_empty() && value.len() <= 253 && !value.chars().any(char::is_control),
                    "{name} must be a non-empty host of at most 253 bytes"
                );
            }
        }
        if let Some(name) = request.source_device.as_deref() {
            crate::profile::validate_device_name(name)?;
        }
        let source_mac = request
            .source_mac
            .as_deref()
            .map(|mac| {
                crate::profile::normalize_mac_address(mac).context("invalid client MAC address")
            })
            .transpose()?;

        let snap = self.state.load_full();
        let mut meta = crate::runtime::router::RequestMeta {
            host: host.clone(),
            port: request.port,
            ip: request.destination_ip,
            src_ip: request.source_ip,
            src_port: request.source_port,
            in_port: request.in_port,
            protocol: Some(protocol.clone()),
            user_agent: request.user_agent.clone(),
            url: request.url.clone(),
            tls_sni: request.tls_sni.clone(),
            http_host: request.http_host.clone(),
            source_mac: source_mac.clone(),
            source_device: request.source_device.clone(),
            process_name: request.process_name.clone(),
            process_path: request.process_path.clone(),
            process_cgroup: request.process_cgroup.clone(),
            ..Default::default()
        };
        let detail = snap
            .router
            .match_detail_async(&mut meta, Some(&snap.dns), Some(&snap.geoip))
            .await;
        let resolution = snap
            .engine
            .explain_policy(&detail.policy, &host, &protocol)
            .await;
        let source = snap.router.rule_source(&detail);
        let matched_rule = crate::runtime::ControlMatchedRule {
            id: format_matched_rule_id(&detail),
            kind: detail.rule_type,
            index: detail.rule_index,
            temporary_rule_id: detail.temporary_rule_id,
            value: detail.rule_value,
            resolved_ip: detail.resolved_ip.and_then(|ip| ip.parse().ok()),
            source,
        };
        Ok(crate::runtime::ControlRouteExplanation {
            schema_version: crate::runtime::CONTROL_ROUTE_EXPLAIN_SCHEMA_VERSION,
            ok: resolution.error.is_none(),
            revision: snap.revision,
            context: crate::runtime::ControlRouteContext {
                host,
                port: request.port,
                protocol,
                source_ip: request.source_ip,
                source_port: request.source_port,
                in_port: request.in_port,
                destination_ip: request.destination_ip,
                user_agent: request.user_agent,
                url: request.url,
                tls_sni: request.tls_sni,
                http_host: request.http_host,
                source_mac,
                source_device: request.source_device,
                process_name: request.process_name,
                process_path: request.process_path,
                process_cgroup: request.process_cgroup,
            },
            matched_rule,
            rule_policy: detail.policy,
            resolution,
        })
    }

    pub async fn http_probe(
        &self,
        request: crate::runtime::ControlHttpProbeRequest,
    ) -> Result<crate::runtime::ControlHttpProbe> {
        anyhow::ensure!(request.url.len() <= 4096, "probe URL is too long");
        crate::runtime::group::validate_probe_url(&request.url)?;
        let url = reqwest::Url::parse(&request.url)?;
        let host = url.host_str().context("probe URL has no host")?;
        let port = url
            .port_or_known_default()
            .context("probe URL has no port")?;
        let timeout_seconds = request.timeout_seconds.unwrap_or(4);
        anyhow::ensure!(
            (1..=30).contains(&timeout_seconds),
            "probe timeout must be between 1 and 30 seconds"
        );
        let snap = self.state.load_full();
        let (policy, matched_rule) = if let Some(policy) = request.policy {
            anyhow::ensure!(
                !policy.trim().is_empty() && policy.len() <= 256,
                "probe policy must contain 1 to 256 bytes"
            );
            let resolution = snap.engine.explain_policy(&policy, host, "TCP").await;
            anyhow::ensure!(
                resolution.error.is_none(),
                "{}",
                resolution.error.unwrap_or_default()
            );
            (policy, None)
        } else {
            let explanation = self
                .explain_route(crate::runtime::ControlRouteExplainRequest {
                    host: host.to_string(),
                    port,
                    protocol: "TCP".into(),
                    source_ip: None,
                    source_port: None,
                    in_port: None,
                    destination_ip: None,
                    user_agent: Some(crate::runtime::group::HTTP_PROBE_USER_AGENT.into()),
                    url: Some(request.url.clone()),
                    tls_sni: None,
                    http_host: None,
                    source_mac: None,
                    source_device: None,
                    process_name: None,
                    process_path: None,
                    process_cgroup: None,
                })
                .await?;
            anyhow::ensure!(
                explanation.resolution.error.is_none(),
                "{}",
                explanation.resolution.error.unwrap_or_default()
            );
            (explanation.rule_policy, Some(explanation.matched_rule))
        };
        let result = tokio::time::timeout(
            Duration::from_secs(timeout_seconds),
            crate::runtime::group::http_probe_once(
                &snap.engine,
                &policy,
                &request.url,
                Arc::clone(&snap.dns),
            ),
        )
        .await;
        let (status, latency_ms, headers, error, error_code) = match result {
            Ok(Ok((status, latency_ms, headers))) => {
                (Some(status), Some(latency_ms), headers, None, None)
            }
            Ok(Err(error)) => (
                None,
                None,
                Vec::new(),
                Some(format!("{error:#}")),
                crate::runtime::user_error::status_error_code(&error),
            ),
            Err(_) => (
                None,
                None,
                Vec::new(),
                Some("probe timed out".into()),
                Some(
                    crate::runtime::user_error::codes::NET_TIMEOUT
                        .code
                        .to_owned(),
                ),
            ),
        };
        Ok(crate::runtime::ControlHttpProbe {
            schema_version: crate::runtime::CONTROL_HTTP_PROBE_SCHEMA_VERSION,
            ok: error.is_none(),
            url: request.url,
            policy,
            matched_rule,
            status,
            latency_ms,
            headers,
            error,
            error_code,
        })
    }

    pub async fn metrics(&self) -> crate::runtime::ControlMetrics {
        let snap = self.state.load_full();
        let connections = self.conn_log.metrics().await;
        let runtime_metrics = self.conn_log.runtime_metrics();
        let traffic = runtime_metrics.traffic_snapshot();
        let latency = runtime_metrics.latency_snapshot();
        let smart_tcp_retransmissions = runtime_metrics.smart_tcp_retransmission_snapshot();
        let dns = snap.dns.metrics().await;
        let (event_sequence, retained_events) = self.events.metrics();
        let group_tests = self.group_tests.metrics();
        crate::runtime::ControlMetrics {
            schema_version: crate::runtime::CONTROL_METRICS_SCHEMA_VERSION,
            ok: true,
            revision: snap.revision,
            started_at_unix: self.started_at_unix,
            uptime_seconds: self.started_at.elapsed().as_secs(),
            connections: crate::runtime::ControlConnectionMetrics {
                live: connections.live,
                started_total: connections.started_total,
                finished_total: connections.finished_total,
                succeeded_total: connections.succeeded_total,
                failed_total: connections.failed_total,
                idle_timeouts_total: connections.idle_timeouts_total,
                kill_requests_total: connections.kill_requests_total,
            },
            traffic: crate::runtime::ControlTrafficMetrics {
                upload_bytes_total: traffic.upload_bytes_total,
                download_bytes_total: traffic.download_bytes_total,
                active_upload_bytes: connections.active_upload_bytes,
                active_download_bytes: connections.active_download_bytes,
                upload_bytes_per_second: traffic.upload_bytes_per_second,
                download_bytes_per_second: traffic.download_bytes_per_second,
                sampled_at_unix_ms: traffic.sampled_at_unix_ms,
            },
            policy_traffic_totals: self.conn_log.policy_traffic_totals().await,
            ip_rewrite: runtime_metrics.ip_rewrite_snapshot(),
            latency: crate::runtime::ControlLatencyMetrics {
                outbound_connect: control_latency_histogram(latency.outbound_connect),
                first_remote_byte: control_latency_histogram(latency.first_remote_byte),
                group_probe: control_latency_histogram(latency.group_probe),
            },
            smart_tcp_retransmissions: crate::runtime::ControlSmartTcpRetransmissionMetrics {
                samples_total: smart_tcp_retransmissions.samples_total,
                retransmitted_segments_total: smart_tcp_retransmissions
                    .retransmitted_segments_total,
                segments_out_total: smart_tcp_retransmissions.segments_out_total,
                unsupported_platform_total: smart_tcp_retransmissions.unsupported_platform_total,
                unsupported_transport_total: smart_tcp_retransmissions.unsupported_transport_total,
                sampling_errors_total: smart_tcp_retransmissions.sampling_errors_total,
            },
            dns: crate::runtime::ControlDnsMetrics {
                cache_entries: dns.cache_entries,
                stale_cache_entries: dns.stale_cache_entries,
                refreshing_entries: dns.refreshing_entries,
                refresh_successes_total: dns.refresh_successes_total,
                refresh_failures_total: dns.refresh_failures_total,
                fake_ip_entries: dns.fake_ip_entries,
                real_ip_mappings: dns.real_ip_mappings,
            },
            events: crate::runtime::ControlEventMetrics {
                sequence: event_sequence,
                retained: retained_events,
            },
            group_tests: crate::runtime::ControlGroupTestTaskMetrics {
                queued: group_tests.queued,
                running: group_tests.running,
                completed: group_tests.completed,
                cancelled: group_tests.cancelled,
                failed: group_tests.failed,
            },
            provider_refresh: self.provider_refresh_status(),
            session_pools: crate::runtime::outbound::pool_metrics::snapshots()
                .into_iter()
                .map(|pool| crate::runtime::ControlSessionPoolMetrics {
                    name: pool.name.to_string(),
                    max_keys: pool.max_keys,
                    max_sessions_per_key: pool.max_sessions_per_key,
                    keys: pool.keys,
                    sessions: pool.sessions,
                    active: pool.active,
                    reuses_total: pool.reuses_total,
                    misses_total: pool.misses_total,
                    created_total: pool.created_total,
                    rebuilds_total: pool.rebuilds_total,
                    evictions_total: pool.evictions_total,
                    failures_total: pool.failures_total,
                    last_failure: pool.last_failure.map(str::to_string),
                })
                .collect(),
        }
    }

    /// Active `[Rule]` declarations with hits aggregated across expanded sets.
    pub fn rule_declarations(&self) -> crate::runtime::ControlRuleDeclarations {
        let snap = self.state.load();
        let temporary_count = snap.router.temporary_rule_count();
        let (_, temporary_generation, temporary_rules) =
            snap.router.rule_usage_page(0, temporary_count);
        let display_value = |value: &str| {
            if crate::runtime::provider::remote_cache::looks_like_url(value) {
                crate::runtime::provider::remote_cache::display_remote_resource(value)
            } else {
                value.to_string()
            }
        };
        let rules = snap
            .router
            .rule_declaration_usage()
            .map(|(declaration, hits)| {
                let rule = declaration.rule();
                crate::runtime::ControlRuleDeclaration {
                    rule: Self::display_control_rule(&declaration.raw),
                    rule_type: rule
                        .as_ref()
                        .map(|rule| rule.rtype.clone())
                        .unwrap_or_default(),
                    value: rule
                        .as_ref()
                        .and_then(|rule| rule.value.as_deref())
                        .map(display_value),
                    policy: rule.and_then(|rule| rule.policy),
                    line: declaration.line,
                    file: declaration
                        .file
                        .as_ref()
                        .map(|path| path.display().to_string()),
                    modifiers: crate::profile::parse_rule_definition(&declaration.raw)
                        .map(|definition| definition.modifiers)
                        .unwrap_or_default(),
                    expanded_rules: declaration.rules.len(),
                    hits,
                }
            })
            .collect();
        crate::runtime::ControlRuleDeclarations {
            schema_version: crate::runtime::CONTROL_RULE_DECLARATIONS_SCHEMA_VERSION,
            ok: true,
            revision: snap.revision,
            temporary_generation,
            temporary_rules: temporary_rules
                .into_iter()
                .map(|mut entry| {
                    entry.rule = Self::display_control_rule(&entry.rule);
                    entry
                })
                .collect(),
            rules,
        }
    }

    pub async fn profile_diff(&self) -> Result<Value> {
        let path = self.active_profile_path();
        let directories = self.directories.clone();
        let (changes, diff) = tokio::task::spawn_blocking(move || {
            let options = crate::profile::ParseOptions {
                expand_includes: false,
                base_dir: path.parent().map(Path::to_path_buf),
                yaml_config: true,
                ..Default::default()
            };
            let base = crate::profile::parse_file(&path, &options)
                .with_context(|| format!("parse {}", path.display()))?;
            let mut effective_options = options;
            effective_options.expand_includes = true;
            let module_dir = directories.state_dir.join("modules");
            let loaded = crate::runtime::load_profile_with_modules(
                &path,
                &effective_options,
                &directories.cache_dir,
                Some(&module_dir),
            );
            let effective = futures_executor_block(loaded)?;
            anyhow::Ok(profile_comparison(&base, &effective))
        })
        .await
        .context("compare effective profile")??;
        Ok(serde_json::json!({
            "ok": true,
            "changed": !diff.is_empty(),
            "changes": changes,
            "diff": diff,
        }))
    }
    pub(in crate::runtime::control) fn display_control_rule(value: &str) -> String {
        let Ok(fields) = crate::profile::split_rule_csv(value) else {
            return "<invalid-rule>".to_string();
        };
        fields
            .into_iter()
            .map(|field| {
                let (unquoted, quote) = match field.as_bytes() {
                    [b'"', .., b'"'] if field.len() >= 2 => (&field[1..field.len() - 1], Some('"')),
                    [b'\'', .., b'\''] if field.len() >= 2 => {
                        (&field[1..field.len() - 1], Some('\''))
                    }
                    _ => (field, None),
                };
                let (prefix, candidate) = unquoted
                    .split_once('=')
                    .filter(|(_, value)| {
                        crate::runtime::provider::remote_cache::looks_like_url(value)
                    })
                    .map_or((None, unquoted), |(key, value)| (Some(key), value));
                if !crate::runtime::provider::remote_cache::looks_like_url(candidate) {
                    return field.to_string();
                }
                let displayed =
                    crate::runtime::provider::remote_cache::display_remote_resource(candidate);
                let displayed =
                    prefix.map_or(displayed.clone(), |key| format!("{key}={displayed}"));
                quote.map_or(displayed.clone(), |quote| {
                    format!("{quote}{displayed}{quote}")
                })
            })
            .collect::<Vec<_>>()
            .join(",")
    }
    pub(crate) async fn evaluate_http_api_script(&self, body: &Value) -> Result<Value> {
        if let Some(source) = body.get("script_text").and_then(Value::as_str) {
            let mock_type = body.get("mock_type").and_then(Value::as_str).unwrap_or("");
            let timeout = body.get("timeout").and_then(|value| {
                value
                    .as_u64()
                    .or_else(|| value.as_f64().map(|seconds| seconds as u64))
                    .map(std::time::Duration::from_secs)
            });
            return match self
                .current()
                .scripts
                .evaluate_text(source, mock_type, timeout)
                .await
            {
                Ok(output) => Ok(serde_json::json!({
                    "ok": true,
                    "result": output.value,
                })),
                Err(error) => Ok(control_error_value(format!("{error:#}"))),
            };
        }
        let Some(name) = body.get("name").and_then(Value::as_str) else {
            return Ok(control_error_value("script_text is required"));
        };
        let trigger = body
            .get("trigger")
            .and_then(Value::as_str)
            .unwrap_or("http-api");
        match self
            .current()
            .scripts
            .run_named(
                name,
                Some(trigger),
                crate::runtime::script::ScriptInput::default(),
            )
            .await
        {
            Ok(output) => Ok(serde_json::json!({
                "ok": true,
                "name": name,
                "result": output.value,
            })),
            Err(error) => Ok(control_error_value(format!("{error:#}"))),
        }
    }
    pub(crate) async fn evaluate_cron_script_by_name(&self, body: &Value) -> Result<Value> {
        let Some(name) = body
            .get("script_name")
            .or_else(|| body.get("name"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|name| !name.is_empty())
        else {
            return Ok(control_error_value("script_name is required"));
        };
        let snap = self.current();
        let Some(script) = snap.scripts.find(name) else {
            return Ok(control_error_value(format!(
                "script `{name}` is not defined"
            )));
        };
        if script.kind != crate::runtime::script::ScriptKind::Cron {
            return Ok(control_error_value(format!(
                "script `{name}` is not a cron script"
            )));
        }
        match snap
            .scripts
            .run_named(
                name,
                Some("http-api"),
                crate::runtime::script::ScriptInput::default(),
            )
            .await
        {
            Ok(output) => Ok(serde_json::json!({
                "ok": true,
                "name": name,
                "result": output.value,
            })),
            Err(error) => Ok(control_error_value(format!("{error:#}"))),
        }
    }
    pub(crate) fn queue_script_event(&self, name: &'static str, data: Value) {
        let snapshot = self.state.load_full();
        if !snapshot.scripts.has_event(name) {
            return;
        }
        if self
            .script_event_sender
            .try_send(crate::runtime::snapshot::ScriptEvent {
                name,
                data,
                snapshot,
            })
            .is_err()
        {
            warn!(
                event = name,
                "script event queue unavailable; event dropped"
            );
        }
    }
    pub(in crate::runtime::control) fn script_control_plane(&self) -> Option<Weak<ControlPlane>> {
        self.script_control_plane
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }
    pub(in crate::runtime::control) fn event_namespace(&self) -> &str {
        self.events.namespace()
    }
    pub(in crate::runtime::control) fn events_snapshot_filtered(
        &self,
        after: u64,
        namespace: Option<&str>,
        limit: usize,
        kind: Option<&str>,
        category: Option<&str>,
        severity: Option<&str>,
    ) -> crate::runtime::ControlEvents {
        let (after, _) = self.events.resolve_cursor(after, namespace);
        self.events
            .snapshot_filtered(after, limit, kind, category, severity)
    }
    pub(in crate::runtime::control) fn event_logs(
        &self,
        after: u64,
        namespace: Option<&str>,
        limit: usize,
    ) -> crate::runtime::ControlLogs {
        let (after, _) = self.events.resolve_cursor(after, namespace);
        self.events.logs(after, limit)
    }
    pub(in crate::runtime::control) fn open_event_stream(
        &self,
        after: u64,
        namespace: Option<&str>,
        kind: Option<&str>,
    ) -> (
        tokio::sync::broadcast::Receiver<Arc<crate::runtime::ControlEvent>>,
        u64,
        bool,
        crate::runtime::ControlEvents,
        String,
    ) {
        let receiver = self.events.subscribe();
        let (after, reset) = self.events.resolve_cursor(after, namespace);
        let snapshot = self
            .events
            .stream_snapshot(after, MAX_CONTROL_EVENT_LIMIT, kind);
        (
            receiver,
            after,
            reset,
            snapshot,
            self.events.namespace().to_owned(),
        )
    }
    pub(crate) fn surge_geoip_lookup(&self, ip: &str) -> Result<Value> {
        let snap = self.state.load();
        crate::runtime::http_api::context::surge_geoip_lookup(&snap.geoip, ip)
    }
    pub(crate) async fn surge_dns_delay(&self) -> Value {
        match self.dns_delay_ms().await {
            Ok(delay) => serde_json::json!({ "delay": delay }),
            Err(error) => control_error_value(error),
        }
    }
    pub(super) fn dns_upstream_test_response(
        revision: u64,
        probes: Vec<crate::runtime::dns::DnsUpstreamProbe>,
    ) -> Value {
        let mut delay = std::collections::BTreeMap::new();
        let mut errors = std::collections::BTreeMap::new();
        for probe in probes {
            if let Some(value) = probe.delay_us {
                delay.insert(probe.server, value);
            } else if let Some(error) = probe.error {
                errors.insert(probe.server, error);
            }
        }
        let ok = !delay.is_empty() && errors.is_empty();
        serde_json::json!({
            "ok": ok,
            "revision": revision,
            "delay": delay,
            "errors": errors,
        })
    }

    test_support_fn! {
        pub(crate) fn take_script_events(
            &self,
        ) -> tokio::sync::mpsc::Receiver<crate::runtime::snapshot::ScriptEvent> {
            self.script_event_receiver
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .take()
                .expect("script scheduler starts once")
        }
    }
}

pub(super) fn format_matched_rule_id(detail: &crate::runtime::router::MatchDetail) -> String {
    if let Some(id) = detail.temporary_rule_id {
        format!("{}#{id}", detail.rule_type)
    } else {
        detail.rule_index.map_or_else(
            || "DEFAULT".into(),
            |index| format!("{}#{index}", detail.rule_type),
        )
    }
}

pub(super) fn futures_executor_block<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(future))
}

pub(super) fn profile_comparison(
    before: &crate::profile::Profile,
    after: &crate::profile::Profile,
) -> (Vec<Value>, String) {
    // Both sides go through the export redaction: unchanged context lines
    // and module-added lines can carry credentials too.
    let redact = |profile| {
        crate::runtime::effective_config::redact_profile_text(&profile_lines(profile).join("\n"))
    };
    let before = redact(before);
    let after = redact(after);
    if before == after {
        return (Vec::new(), String::new());
    }
    let before = format!("{before}\n");
    let after = format!("{after}\n");
    let comparison = similar::TextDiff::from_lines(&before, &after);
    let changes = comparison
        .iter_all_changes()
        .filter_map(|change| {
            let op = match change.tag() {
                similar::ChangeTag::Delete => "remove",
                similar::ChangeTag::Insert => "add",
                similar::ChangeTag::Equal => return None,
            };
            Some(serde_json::json!({
                "op": op,
                "text": change.to_string().trim_end_matches('\n'),
            }))
        })
        .take(200)
        .collect();
    let diff = comparison
        .unified_diff()
        .header("original", "effective")
        .to_string();
    (changes, diff)
}

pub(super) fn connections_view(
    snapshot: crate::runtime::stats::ConnectionSnapshot,
    filter: &crate::runtime::ControlHttpCaptureFilter,
    recent_after: Option<&str>,
) -> crate::runtime::ControlConnections {
    use crate::runtime::http_capture::connection_filter_allows;

    let recent_cursor = snapshot.recent_cursor();
    let newer = recent_after.and_then(|cursor| snapshot.recent_newer_than(cursor));
    let mut live = snapshot.live;
    live.retain(|connection| connection_filter_allows(filter, connection));
    let visible = snapshot
        .recent
        .into_iter()
        .enumerate()
        .filter(|(_, connection)| connection_filter_allows(filter, connection));
    let (recent, recent_ids) = match newer {
        Some(newer) => {
            let mut ids = Vec::new();
            let mut recent = Vec::new();
            for (index, connection) in visible {
                ids.push(connection.id);
                if index < newer {
                    recent.push(Arc::unwrap_or_clone(connection));
                }
            }
            (recent, Some(ids))
        }
        None => (
            visible
                .map(|(_, connection)| Arc::unwrap_or_clone(connection))
                .collect(),
            None,
        ),
    };
    crate::runtime::ControlConnections {
        schema_version: crate::runtime::CONTROL_CONNECTION_SCHEMA_VERSION,
        ok: true,
        sequence: snapshot.sequence,
        live,
        recent,
        recent_cursor: Some(recent_cursor),
        recent_ids,
    }
}

/// Identifies the memory filter inside change cursors, so widening or
/// narrowing it makes older cursors fall back to full lists.
pub(super) fn memory_filter_fingerprint(filter: &crate::runtime::ControlHttpCaptureFilter) -> u64 {
    use std::hash::{Hash, Hasher};

    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    serde_json::to_string(filter)
        .unwrap_or_default()
        .hash(&mut hasher);
    hasher.finish()
}

pub(super) async fn connections_changes(
    log: &crate::runtime::stats::ConnectionLog,
    filter: &crate::runtime::ControlHttpCaptureFilter,
    since: Option<&str>,
) -> crate::runtime::ControlConnectionsChanges {
    let fingerprint = memory_filter_fingerprint(filter);
    let since = since
        .and_then(crate::runtime::stats::ConnectionChangesCursor::parse)
        .filter(|cursor| cursor.filter == fingerprint);
    let snapshot = log.snapshot_changes(since).await;
    connections_changes_view(snapshot, filter, fingerprint)
}

pub(super) fn connections_changes_view(
    snapshot: crate::runtime::stats::ConnectionChangesSnapshot,
    filter: &crate::runtime::ControlHttpCaptureFilter,
    fingerprint: u64,
) -> crate::runtime::ControlConnectionsChanges {
    use crate::runtime::http_capture::connection_filter_allows;

    let since = snapshot.since.map(|cursor| cursor.sequence);
    let mut removed_live_ids = snapshot.removed_live_ids;
    let mut live = Vec::new();
    let mut live_stats = Vec::new();
    for connection in snapshot.live {
        if !connection_filter_allows(filter, &connection.view) {
            // Only a connection changed since the cursor can have been sent
            // before; one that was never visible is not worth a removal.
            if since.is_some_and(|since| connection.revision > since) {
                removed_live_ids.push(connection.view.id);
            }
            continue;
        }
        live_stats.push(crate::runtime::ControlConnectionLiveStat {
            id: connection.view.id,
            upload_bytes: connection.upload_bytes,
            download_bytes: connection.download_bytes,
            duration_ms: u64::try_from(connection.duration_ms).unwrap_or(u64::MAX),
            modified: connection.modified,
        });
        if since.is_none_or(|since| connection.revision > since) {
            live.push(connection.materialize());
        }
    }
    live.sort_unstable_by_key(|connection| connection.id);
    live_stats.sort_unstable_by_key(|stat| stat.id);
    removed_live_ids.sort_unstable();
    removed_live_ids.dedup();
    let mut recent = Vec::new();
    let mut recent_ids = Vec::new();
    for (index, connection) in snapshot.recent.into_iter().enumerate() {
        if !connection_filter_allows(filter, &connection) {
            continue;
        }
        recent_ids.push(connection.id);
        if index < snapshot.recent_newer {
            recent.push(Arc::unwrap_or_clone(connection));
        }
    }
    let cursor = crate::runtime::stats::ConnectionChangesCursor {
        epoch: snapshot.epoch,
        sequence: snapshot.sequence,
        finished: snapshot.finished,
        filter: fingerprint,
    };
    crate::runtime::ControlConnectionsChanges {
        schema_version: crate::runtime::CONTROL_CONNECTION_SCHEMA_VERSION,
        ok: true,
        cursor: cursor.encode(),
        revision: snapshot.sequence,
        reset: since.is_none(),
        live,
        removed_live_ids,
        live_stats,
        recent,
        recent_ids,
    }
}

pub(super) fn processes_view(
    snapshot: &crate::runtime::stats::ConnectionSnapshot,
    filter: &crate::runtime::ControlHttpCaptureFilter,
) -> crate::runtime::ControlProcesses {
    use crate::runtime::http_capture::connection_filter_allows;

    let mut processes = BTreeMap::<String, crate::runtime::ControlProcess>::new();
    let live = snapshot.live.iter().map(|connection| (connection, true));
    let recent = snapshot
        .recent
        .iter()
        .map(|connection| (connection.as_ref(), false));
    for (connection, active) in live.chain(recent) {
        if !connection_filter_allows(filter, connection) {
            continue;
        }
        let metadata = connection.process.as_ref();
        let name = metadata
            .and_then(|process| process.name.as_deref().or(process.path.as_deref()))
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .unwrap_or("Unknown");
        let entry =
            processes
                .entry(name.to_string())
                .or_insert_with(|| crate::runtime::ControlProcess {
                    name: name.to_string(),
                    path: None,
                    pids: Vec::new(),
                    active_connections: 0,
                    total_connections: 0,
                    upload_bytes: 0,
                    download_bytes: 0,
                    last_started_unix_ms: 0,
                });
        if let Some(metadata) = metadata {
            if entry.path.is_none() {
                entry.path.clone_from(&metadata.path);
            }
            if let Some(pid) = metadata.pid
                && let Err(index) = entry.pids.binary_search(&pid)
            {
                entry.pids.insert(index, pid);
            }
        }
        entry.active_connections += u64::from(active);
        entry.total_connections += 1;
        entry.upload_bytes = entry.upload_bytes.saturating_add(connection.upload_bytes);
        entry.download_bytes = entry
            .download_bytes
            .saturating_add(connection.download_bytes);
        entry.last_started_unix_ms = entry.last_started_unix_ms.max(connection.started_unix_ms);
    }
    let mut processes = processes.into_values().collect::<Vec<_>>();
    processes.sort_by(|left, right| {
        right
            .active_connections
            .cmp(&left.active_connections)
            .then_with(|| {
                right
                    .upload_bytes
                    .saturating_add(right.download_bytes)
                    .cmp(&left.upload_bytes.saturating_add(left.download_bytes))
            })
            .then_with(|| left.name.cmp(&right.name))
    });
    crate::runtime::ControlProcesses {
        schema_version: crate::runtime::CONTROL_PROCESSES_SCHEMA_VERSION,
        ok: true,
        sequence: snapshot.sequence,
        processes,
    }
}

pub(super) fn profile_lines(profile: &crate::profile::Profile) -> Vec<String> {
    profile
        .sections
        .iter()
        .flat_map(|section| {
            std::iter::once(format!("[{}]", section.name))
                .chain(section.entries.iter().map(entry_text))
        })
        .collect()
}

fn entry_text(entry: &crate::profile::Entry) -> String {
    match entry {
        crate::profile::Entry::KeyValue { key, value, .. } => format!("{key} = {value}"),
        crate::profile::Entry::Named { name, body, .. } => format!("{name} = {body}"),
        crate::profile::Entry::List { value, .. } => value.clone(),
        crate::profile::Entry::Include { raw, .. }
        | crate::profile::Entry::Comment { text: raw, .. } => raw.clone(),
    }
}
