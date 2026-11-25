//! Engine-backed probe execution, smart dial spawning, and history invalidation.

use super::super::*;

struct AbortHttpConnection(tokio::task::JoinHandle<()>);

impl Drop for AbortHttpConnection {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub async fn http_probe_once(
    engine: &Arc<PolicyEngine>,
    policy: &str,
    url: &str,
    resolver: Arc<DnsResolver>,
) -> Result<(u16, u64, Vec<(String, String)>)> {
    let ProbeUrl {
        host,
        port,
        path,
        authority,
        absolute,
        https,
    } = ProbeUrl::parse(url)?;
    let started = Instant::now();
    let addresses = ResolvedAddresses::deferred(resolver.clone());
    let (stream, forward) = if https {
        let stream = engine
            .dial_with_resolution(policy, &host, port, addresses, Some(resolver), None)
            .await?;
        (stream, None)
    } else {
        let dial = engine
            .dial_http_with_resolution(policy, &host, port, addresses, Some(resolver), None)
            .await?;
        (dial.stream, dial.forward)
    };
    let target = if forward.is_some() { &absolute } else { &path };
    let request = build_probe_request_with_user_agent(
        target,
        &authority,
        forward.as_ref(),
        HTTP_PROBE_USER_AGENT,
    );
    let mut stream = prepare_probe_stream(stream, &host, https).await?;
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;
    let raw_headers = read_http_response_headers(&mut stream).await?;
    let latency_ms = (started.elapsed().as_millis() as u64).max(1);
    let mut lines = raw_headers.lines();
    let status_line = lines.next().context("probe response missing status line")?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .context("probe response missing status")?
        .parse()?;
    let headers = lines
        .take_while(|line| !line.trim().is_empty())
        .filter_map(|line| line.trim_end_matches('\r').split_once(':'))
        .map(|(name, value)| (name.to_string(), value.trim_start().to_string()))
        .collect();
    Ok((status, latency_ms, headers))
}

#[cfg(test)]
pub(in crate::runtime::group) async fn probe_udp_policy_at_port(
    engine: &Arc<PolicyEngine>,
    group: Option<&GroupDef>,
    policy: &str,
    target: &crate::runtime::general::UdpProbeTarget,
    server_port: u16,
    probe_timeout: Duration,
    resolver: Option<Arc<DnsResolver>>,
) -> Result<u64> {
    engine
        .probe_udp_policy_at_port_inner(group, policy, target, server_port, probe_timeout, resolver)
        .await
}

impl PolicyEngine {
    pub(super) fn spawn_smart_dial(
        self: &Arc<Self>,
        attempts: &mut tokio::task::JoinSet<SmartDialOutcome>,
        member: String,
        request: &SmartDialRequest<'_>,
    ) {
        let engine = Arc::clone(self);
        let target_host = request.target_host.to_string();
        let target_port = request.target_port;
        let chain = request.chain.to_vec();
        let attempt_timeout = request.attempt_timeout;
        let dial_context = request.dial_context.clone();
        crate::runtime::dns::spawn_connector_task_in(
            attempts,
            ProbeAdmission::inherit(async move {
                let started = Instant::now();
                let (result, telemetry) = outbound::tcp_retransmission::collect(async {
                    timeout(
                        attempt_timeout,
                        engine.dial_group_member(
                            &member,
                            &target_host,
                            target_port,
                            chain,
                            dial_context,
                        ),
                    )
                    .await
                    .map_err(|_| {
                        anyhow::anyhow!("smart connector timed out after {attempt_timeout:?}")
                    })
                    .and_then(|result| result)
                })
                .await;
                (member, started.elapsed(), result, telemetry)
            }),
        );
    }

    pub(super) fn spawn_smart_http_dial(
        self: &Arc<Self>,
        attempts: &mut tokio::task::JoinSet<SmartHttpDialOutcome>,
        member: String,
        request: &SmartDialRequest<'_>,
    ) {
        let engine = Arc::clone(self);
        let target_host = request.target_host.to_string();
        let target_port = request.target_port;
        let chain = request.chain.to_vec();
        let attempt_timeout = request.attempt_timeout;
        let dial_context = request.dial_context.clone();
        crate::runtime::dns::spawn_connector_task_in(
            attempts,
            ProbeAdmission::inherit(async move {
                let started = Instant::now();
                let (result, telemetry) = outbound::tcp_retransmission::collect(async {
                    match engine.table.find_leaf(&member) {
                        Some(_) => timeout(
                            attempt_timeout,
                            engine.dial_http_group_member(
                                &member,
                                &target_host,
                                target_port,
                                chain,
                                dial_context,
                            ),
                        )
                        .await
                        .map_err(|_| {
                            anyhow::anyhow!(
                                "smart HTTP connector timed out after {attempt_timeout:?}"
                            )
                        })
                        .and_then(|result| result),
                        None => Err(anyhow::anyhow!(
                            "smart group member `{member}` is not a leaf policy"
                        )),
                    }
                })
                .await;
                (member, started.elapsed(), result, telemetry)
            }),
        );
    }

    /// A saved parent summary cannot stand in for a missing contextual leaf sample.
    pub(super) fn invalidate_missing_probe_history(&self, state: &mut GroupRuntimeState) {
        let table = self.table();
        let mut incomplete = Vec::new();
        let mut projection = ProbeProjection::new(&self.probe_projection, state);
        for group in table.groups.values() {
            for member in group.members.iter().chain(group.default_member.iter()) {
                if state
                    .health
                    .get(&health_key(&group.name, member))
                    .is_some_and(|health| health.last_probe.is_some())
                    && contextual_member_probe_health(table, group, member, &mut projection)
                        .is_none_or(|health| health.last_probe.is_none())
                {
                    incomplete.push((group.name.clone(), member.clone()));
                }
            }
        }
        let mut queue = VecDeque::new();
        for (group, member) in incomplete {
            state.health.remove(&health_key(&group, &member));
            queue.push_back(policy_identity_key(&group));
        }
        let mut visited = HashSet::new();
        while let Some(key) = queue.pop_front() {
            if !visited.insert(key.clone()) {
                continue;
            }
            let Some(group) = table.find_group(&key) else {
                continue;
            };
            state.last_eval.remove(&group.name);
            state.url_test_winner.remove(&group.name);
            state.smart_last_selected.remove(&group.name);
            for parent in self.group_dependents.get(&key).into_iter().flatten() {
                if let Some(parent_group) = table.find_group(parent) {
                    for member in parent_group
                        .members
                        .iter()
                        .chain(parent_group.default_member.iter())
                    {
                        if member == &group.name {
                            state.health.remove(&health_key(&parent_group.name, member));
                        }
                    }
                }
                queue.push_back(parent.clone());
            }
        }
    }

    /// Run `leaves` concurrently up to [`GROUP_PROBE_CONCURRENCY`] and return
    /// results in the caller's original order.
    ///
    /// When `on_result` is set it is invoked as each leaf finishes (unordered).
    pub(crate) async fn probe_leaves_pooled(
        self: &Arc<Self>,
        group: &Arc<GroupDef>,
        leaves: Vec<ProbeTarget>,
        selection: &[String],
        resolver: Option<Arc<DnsResolver>>,
        mut on_result: Option<&mut (dyn FnMut(GroupProbeResult) + Send)>,
    ) -> Result<Vec<GroupProbeResult>> {
        if leaves.is_empty() {
            return Ok(Vec::new());
        }

        let mut pending = selection_first(leaves, selection).into_iter();
        let mut probes = tokio::task::JoinSet::new();
        let mut indexed_results = Vec::new();

        for _ in 0..GROUP_PROBE_CONCURRENCY {
            let Some((index, member)) = pending.next() else {
                break;
            };
            self.spawn_indexed_probe(&mut probes, group, index, member, resolver.clone());
        }

        while let Some(joined) = probes.join_next().await {
            let (index, result) =
                joined.map_err(|error| anyhow::anyhow!("group probe task failed: {error}"))?;
            if let Some(cb) = on_result.as_mut() {
                cb(result.clone());
            }
            indexed_results.push((index, result));
            if let Some((index, member)) = pending.next() {
                self.spawn_indexed_probe(&mut probes, group, index, member, resolver.clone());
            }
        }

        indexed_results.sort_by_key(|(index, _)| *index);
        Ok(indexed_results
            .into_iter()
            .map(|(_, result)| result)
            .collect())
    }

    fn spawn_indexed_probe(
        self: &Arc<Self>,
        probes: &mut tokio::task::JoinSet<(usize, GroupProbeResult)>,
        group: &Arc<GroupDef>,
        index: usize,
        target: ProbeTarget,
        resolver: Option<Arc<DnsResolver>>,
    ) {
        let engine = Arc::clone(self);
        let group = Arc::clone(group);
        crate::runtime::dns::spawn_connector_task_in(
            probes,
            crate::runtime::dns::inherit_connector_dns(async move {
                let started = Instant::now();
                let (outcome, udp) = engine
                    .probe_target_health(group.as_ref(), &target, resolver)
                    .await;
                let member = target.member;
                let result = match outcome {
                    Ok(latency_ms) => GroupProbeResult {
                        member,
                        paths: target.paths,
                        underlying: target.leaf.underlying,
                        ok: true,
                        latency_ms: Some(latency_ms),
                        error: None,
                        udp,
                    },
                    Err(error) => GroupProbeResult {
                        member,
                        paths: target.paths,
                        underlying: target.leaf.underlying,
                        ok: false,
                        latency_ms: Some(started.elapsed().as_millis() as u64),
                        error: Some(probe_error_detail(&error)),
                        udp,
                    },
                };
                (index, result)
            }),
        );
    }

    /// See `docs/decisions/004-proxy-test-semantics.md`.
    pub(super) async fn probe_policy_url(
        self: &Arc<Self>,
        policy: &str,
        test_url: &str,
        resolver: Option<Arc<DnsResolver>>,
    ) -> Result<u64> {
        if self
            .table
            .find_leaf(policy)
            .is_some_and(|leaf| leaf.outbound.is_reject())
        {
            bail!("reject");
        }
        self.probe_policy_without_group(policy, test_url, resolver)
            .await
    }

    async fn probe_policy_without_group(
        self: &Arc<Self>,
        policy: &str,
        test_url: &str,
        resolver: Option<Arc<DnsResolver>>,
    ) -> Result<u64> {
        let ProbeUrl {
            host,
            port,
            path,
            authority,
            absolute,
            https: is_https_url,
        } = ProbeUrl::parse(test_url)?;
        let resolved_addresses = resolver.clone().map_or_else(
            || ResolvedAddresses::Unresolved,
            ResolvedAddresses::deferred,
        );
        let (stream, forward) = if is_https_url {
            let stream = self
                .dial_with_resolution(
                    policy,
                    &host,
                    port,
                    resolved_addresses,
                    resolver.clone(),
                    None,
                )
                .await
                .with_context(|| format!("probe policy `{policy}`"))?;
            (stream, None)
        } else {
            let dial = self
                .dial_http_with_resolution(policy, &host, port, resolved_addresses, resolver, None)
                .await
                .with_context(|| format!("probe policy `{policy}`"))?;
            (dial.stream, dial.forward)
        };
        let target = if forward.is_some() { &absolute } else { &path };
        let req = build_probe_request(target, &authority, forward.as_ref());
        measure_probe_rounds(
            prepare_probe_stream(stream, &host, is_https_url),
            &req,
            policy,
        )
        .await
    }

    pub(super) async fn fetch_policy_external_ip(
        self: &Arc<Self>,
        policy: &str,
        url: &str,
        resolver: Arc<DnsResolver>,
    ) -> Result<(IpAddr, u64)> {
        use http_body_util::{BodyExt, Empty};
        use hyper_util::rt::TokioIo;

        const MAX_IP_BODY: usize = 64;
        let ProbeUrl {
            host,
            port,
            path,
            authority,
            absolute,
            https,
        } = ProbeUrl::parse(url)?;
        let started = Instant::now();
        let addresses = ResolvedAddresses::deferred(Arc::clone(&resolver));
        let (stream, forward) = if https {
            let stream = self
                .dial_with_resolution(policy, &host, port, addresses, Some(resolver), None)
                .await?;
            (stream, None)
        } else {
            let dial = self
                .dial_http_with_resolution(policy, &host, port, addresses, Some(resolver), None)
                .await?;
            (dial.stream, dial.forward)
        };
        let stream = prepare_probe_stream(stream, &host, https).await?;
        let target = if forward.is_some() { &absolute } else { &path };
        let configured_headers = forward
            .as_ref()
            .map_or(&[][..], |item| item.headers.as_slice());
        let replaces = |name: &str| {
            configured_headers
                .iter()
                .any(|header| header.name.eq_ignore_ascii_case(name))
        };
        let mut request = hyper::Request::builder()
            .method(hyper::Method::GET)
            .uri(target.as_str());
        if !replaces("host") {
            request = request.header(hyper::header::HOST, authority.as_str());
        }
        if !replaces("user-agent") {
            request = request.header(hyper::header::USER_AGENT, HTTP_PROBE_USER_AGENT);
        }
        if !replaces("accept") {
            request = request.header(hyper::header::ACCEPT, "text/plain");
        }
        if !replaces("connection") {
            request = request.header(hyper::header::CONNECTION, "close");
        }
        if !replaces("proxy-authorization")
            && let Some(forward) = &forward
            && let (Some(username), Some(password)) =
                (forward.username.as_deref(), forward.password.as_deref())
        {
            let token =
                crate::runtime::outbound::base64_encode_basic(&format!("{username}:{password}"));
            request = request.header(hyper::header::PROXY_AUTHORIZATION, format!("Basic {token}"));
        }
        for header in configured_headers {
            request = request.header(header.name.as_str(), header.value.as_str());
        }
        let request = request
            .body(Empty::<bytes::Bytes>::new())
            .context("build external IP request")?;
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .context("external IP HTTP handshake")?;
        let _connection =
            AbortHttpConnection(crate::runtime::dns::spawn_connector_task(async move {
                let _ = connection.await;
            }));
        let response = sender
            .send_request(request)
            .await
            .context("external IP response")?;
        ensure!(
            response.status() == hyper::StatusCode::OK,
            "external IP endpoint returned {}",
            response.status()
        );
        let mut body = Vec::new();
        let mut incoming = response.into_body();
        while let Some(frame) = incoming.frame().await {
            let frame = frame.context("external IP body")?;
            if let Some(data) = frame.data_ref() {
                ensure!(
                    body.len().saturating_add(data.len()) <= MAX_IP_BODY,
                    "external IP response exceeds {MAX_IP_BODY} bytes"
                );
                body.extend_from_slice(data);
            }
        }
        let ip = std::str::from_utf8(&body)
            .context("external IP response is not UTF-8")?
            .trim()
            .parse::<IpAddr>()
            .context("external IP response is not an IP address")?;
        Ok((ip, (started.elapsed().as_millis() as u64).max(1)))
    }

    pub(super) async fn probe_policy(
        self: &Arc<Self>,
        target: &ProbeTarget,
        test_url: &str,
        resolver: Option<Arc<DnsResolver>>,
    ) -> Result<u64> {
        let policy = &target.member;
        let ProbeUrl {
            host,
            port,
            path,
            authority,
            absolute,
            https: is_https_url,
        } = ProbeUrl::parse(test_url)?;
        let resolved_addresses = resolver.clone().map_or_else(
            || ResolvedAddresses::Unresolved,
            ResolvedAddresses::deferred,
        );
        let chain = target
            .paths
            .first()
            .cloned()
            .context("probe target has no membership path")?;
        let context = DialContext {
            target_addresses: resolved_addresses,
            probe_resolver: resolver,
            proxy_target: None,
        };
        // Connector setup (TCP/TLS/proxy handshake) — outside measured RTT.
        let started = Instant::now();
        let dial = with_dial_deadline(self.dial_options().timeout, policy, &host, port, async {
            if is_https_url {
                self.dial_leaf(policy, &target.leaf, &host, port, chain, context)
                    .await
                    .map(|stream| HttpDial {
                        stream,
                        forward: None,
                    })
            } else {
                self.dial_http_leaf(policy, &target.leaf, &host, port, chain, context)
                    .await
            }
        })
        .await;
        self.metrics.observe_outbound_connect(started.elapsed());
        let dial = dial.with_context(|| format!("probe policy `{policy}`"))?;
        let (stream, forward) = (dial.stream, dial.forward);
        let target = if forward.is_some() { &absolute } else { &path };
        let req = build_probe_request(target, &authority, forward.as_ref());
        measure_probe_rounds(
            prepare_probe_stream(stream, &host, is_https_url),
            &req,
            policy,
        )
        .await
    }

    pub(super) async fn probe_udp_policy(
        self: &Arc<Self>,
        policy: &ProbeTarget,
        target: &crate::runtime::general::UdpProbeTarget,
        probe_timeout: Duration,
        resolver: Option<Arc<DnsResolver>>,
    ) -> Result<u64> {
        self.probe_udp_target_at_port(policy, target, 53, probe_timeout, resolver)
            .await
    }

    pub(super) async fn probe_udp_resolved_policy(
        self: &Arc<Self>,
        policy: &str,
        leaf: LeafPolicy,
        target: &crate::runtime::general::UdpProbeTarget,
        server_port: u16,
        probe_timeout: Duration,
        resolver: Option<Arc<DnsResolver>>,
    ) -> Result<u64> {
        resume_probe().await;
        let datagram = self
            .open_leaf_probe_datagram(
                policy,
                leaf,
                vec![policy.to_string()],
                probe_timeout,
                self.dial_options(),
                resolver,
            )
            .await
            .with_context(|| format!("open UDP probe policy `{policy}`"))?;
        measure_udp_dns_probe(datagram, policy, target, server_port).await
    }

    async fn probe_udp_target_at_port(
        self: &Arc<Self>,
        policy: &ProbeTarget,
        target: &crate::runtime::general::UdpProbeTarget,
        server_port: u16,
        probe_timeout: Duration,
        resolver: Option<Arc<DnsResolver>>,
    ) -> Result<u64> {
        resume_probe().await;
        let datagram = self
            .open_leaf_probe_datagram(
                &policy.member,
                policy.leaf.clone(),
                policy
                    .paths
                    .first()
                    .cloned()
                    .context("probe target has no membership path")?,
                probe_timeout,
                self.dial_options(),
                resolver,
            )
            .await;
        let policy = &policy.member;
        let datagram = datagram.with_context(|| format!("open UDP probe policy `{policy}`"))?;
        measure_udp_dns_probe(datagram, policy, target, server_port).await
    }

    #[cfg(test)]
    async fn probe_udp_policy_at_port_inner(
        self: &Arc<Self>,
        group: Option<&GroupDef>,
        policy: &str,
        target: &crate::runtime::general::UdpProbeTarget,
        server_port: u16,
        probe_timeout: Duration,
        resolver: Option<Arc<DnsResolver>>,
    ) -> Result<u64> {
        let resolved = if let Some(group) = group {
            let targets = self
                .expand_group_probe_targets(
                    group,
                    group
                        .members
                        .iter()
                        .chain(group.default_member.iter())
                        .cloned()
                        .collect(),
                )
                .await?;
            let mut candidates = targets.into_iter().filter(|target| target.member == policy);
            let resolved = candidates.next().context("unknown UDP probe target")?;
            ensure!(candidates.next().is_none(), "ambiguous UDP probe target");
            resolved
        } else {
            let member = canonical_policy_name(self.table(), policy)
                .context("unknown UDP probe policy")?
                .to_string();
            let leaf = self
                .table()
                .find_leaf(&member)
                .context("UDP probe policy is not a leaf")?
                .clone();
            let route = probe_route_identity(self.table(), &member)
                .context("UDP probe policy is not a leaf")?;
            let state = self.state.read().await;
            ProbeTarget {
                network_epoch: state.network_epoch,
                transport_revision: state.probe_route_revision(&route),
                automatic_transport_revision: state.automatic_probe_route_revision(&route),
                route,
                paths: vec![vec![member.clone()]],
                member,
                leaf,
                validation_error: None,
            }
        };
        self.probe_udp_target_at_port(&resolved, target, server_port, probe_timeout, resolver)
            .await
    }
}
