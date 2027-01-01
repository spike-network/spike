use super::*;

/// Keep only the requested prefix before formatting addresses or cloning names.
fn take_page<T, K: Ord>(rows: &mut Vec<T>, limit: usize, key: impl Fn(&T) -> K) {
    if rows.len() > limit {
        rows.select_nth_unstable_by_key(limit, key);
        rows.truncate(limit);
    }
}

impl DnsResolver {
    /// Resolve for data-plane dial: **always real IPs** (never fake).
    pub async fn resolve(&self, host: &str) -> Vec<IpAddr> {
        self.resolve_inner(host, /*allow_fake*/ false).await
    }

    /// Resolve like [`Self::resolve`], also returning until when the answer
    /// may be reused without asking again: the cached record's expiry, or the
    /// client TTL for an IP literal. `None` when the answer has no lifetime
    /// yet, as on the lookup that first fills the cache without a record TTL.
    pub(crate) async fn resolve_with_expiry(&self, host: &str) -> (Vec<IpAddr>, Option<Instant>) {
        let resolution = self.resolve_real_with_trace(host, false).await;
        let expires_at = if resolution.source == "literal" {
            Some(Instant::now() + DEFAULT_CLIENT_TTL)
        } else {
            resolution.expires_at
        };
        (resolution.ips, expires_at)
    }

    /// Resolve a proxy endpoint through the snapshot's real-address DNS chain,
    /// including ordered `[Host]` mappings and dedicated upstreams.
    pub(crate) async fn resolve_proxy_server(&self, host: &str) -> Vec<IpAddr> {
        self.resolve(host)
            .await
            .into_iter()
            .filter(|ip| self.cfg.ipv6 || ip.is_ipv4())
            .collect()
    }

    /// Resolve a long-lived transport endpoint without reusing an older
    /// positive answer from Spike's shared DNS cache.
    pub(crate) async fn resolve_fresh(&self, host: &str) -> Vec<IpAddr> {
        if let Ok(ip) = normalize_name(host).parse::<IpAddr>() {
            return (self.cfg.ipv6 || ip.is_ipv4())
                .then_some(ip)
                .into_iter()
                .collect();
        }
        self.run_host_chain(host)
            .await
            .ips
            .iter()
            .copied()
            .filter(|ip| self.cfg.ipv6 || ip.is_ipv4())
            .collect()
    }

    /// Resolve for DNS hijack answers: may return fake-IP unless always-real-ip.
    #[cfg(test)]
    pub async fn resolve_for_client(&self, host: &str, qtype: u16) -> Vec<IpAddr> {
        self.resolve_for_client_family(host, qtype, None).await.ips
    }

    pub(in crate::runtime::dns) async fn resolve_for_client_family(
        &self,
        host: &str,
        qtype: u16,
        client_family: Option<FakeIpFamily>,
    ) -> ClientAddressResolution {
        let host_l = normalize_name(host);
        if self.must_real_ip(host, 0) || !self.cfg.fake_ip_enabled {
            let resolution = self.resolve_real_with_trace(host, false).await;
            let mut ips = resolution.ips;
            if qtype == 1 {
                ips.retain(|i| i.is_ipv4());
            } else if qtype == 28 {
                ips.retain(|i| i.is_ipv6());
            }
            return ClientAddressResolution {
                ips,
                expires_at: resolution.expires_at,
                fake: false,
                upstream_failed: resolution.upstream_failed,
                nxdomain: resolution.nxdomain,
            };
        }
        let family = match qtype {
            1 => FakeIpFamily::Ipv4,
            28 if self.cfg.ipv6 => FakeIpFamily::Ipv6,
            28 => {
                return ClientAddressResolution {
                    ips: Vec::new(),
                    expires_at: None,
                    fake: false,
                    upstream_failed: false,
                    nxdomain: false,
                };
            }
            _ => {
                return ClientAddressResolution {
                    ips: self.resolve_inner(&host_l, false).await,
                    expires_at: None,
                    fake: false,
                    upstream_failed: false,
                    nxdomain: false,
                };
            }
        };
        if client_family.is_some_and(|client_family| client_family != family) {
            return ClientAddressResolution {
                ips: Vec::new(),
                expires_at: None,
                fake: false,
                upstream_failed: false,
                nxdomain: false,
            };
        }
        if !matches!(qtype, 1 | 28) {
            return ClientAddressResolution {
                ips: self.resolve_inner(&host_l, false).await,
                expires_at: None,
                fake: false,
                upstream_failed: false,
                nxdomain: false,
            };
        }
        match self.allocate_fake_ip(&host_l, family).await {
            Some(fake) => ClientAddressResolution {
                ips: vec![fake],
                expires_at: None,
                fake: true,
                upstream_failed: false,
                nxdomain: false,
            },
            None => {
                debug!(host = %host_l, "fake-IP pool is full; returning real addresses");
                let resolution = self.resolve_real_with_trace(&host_l, false).await;
                let mut ips = resolution.ips;
                ips.retain(|address| match family {
                    FakeIpFamily::Ipv4 => address.is_ipv4(),
                    FakeIpFamily::Ipv6 => address.is_ipv6(),
                });
                ClientAddressResolution {
                    ips,
                    expires_at: resolution.expires_at,
                    fake: false,
                    upstream_failed: resolution.upstream_failed,
                    nxdomain: resolution.nxdomain,
                }
            }
        }
    }

    pub async fn query_diagnostic(
        &self,
        name: &str,
        qtype: u16,
        client_mode: bool,
    ) -> Result<DnsQueryDiagnostic> {
        let started = Instant::now();
        let mut diagnostic = self
            .query_diagnostic_inner(name, qtype, client_mode)
            .await?;
        diagnostic.elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        Ok(diagnostic)
    }

    async fn query_diagnostic_inner(
        &self,
        name: &str,
        qtype: u16,
        client_mode: bool,
    ) -> Result<DnsQueryDiagnostic> {
        if !matches!(qtype, 0 | 1 | 28) {
            bail!("DNS query type must be A, AAAA, or ALL");
        }
        let name = validate_query_name(name)?;
        if client_mode && qtype == 0 {
            bail!("client fake-IP mode requires A or AAAA");
        }
        if client_mode && !self.must_real_ip(&name, 0) && self.cfg.fake_ip_enabled {
            if qtype == 28 && !self.cfg.ipv6 {
                return Ok(DnsQueryDiagnostic {
                    name,
                    source: "none".into(),
                    cached: false,
                    elapsed_ms: 0,
                    cache_ttl_secs: None,
                    server: None,
                    addresses: Vec::new(),
                    steps: vec![ControlDnsStep {
                        stage: "fake-ip".into(),
                        status: "aaaa-suppressed".into(),
                        latency_ms: 0,
                    }],
                });
            }

            let started = Instant::now();
            let family = if qtype == 1 {
                FakeIpFamily::Ipv4
            } else {
                FakeIpFamily::Ipv6
            };
            let existed = self.fake.read().await.contains_name(&name, family);
            if let Some(address) = self.allocate_fake_ip(&name, family).await {
                return Ok(DnsQueryDiagnostic {
                    name,
                    source: "fake-ip".into(),
                    cached: existed,
                    elapsed_ms: 0,
                    cache_ttl_secs: None,
                    server: None,
                    addresses: vec![address],
                    steps: vec![ControlDnsStep {
                        stage: "fake-ip".into(),
                        status: if existed {
                            "hit-deferred"
                        } else {
                            "allocated-deferred"
                        }
                        .into(),
                        latency_ms: u64::try_from(started.elapsed().as_millis())
                            .unwrap_or(u64::MAX),
                    }],
                });
            }

            let mut resolution = self.resolve_real_with_trace(&name, true).await;
            resolution.ips.retain(IpAddr::is_ipv4);
            record_dns_step(
                &mut resolution.steps,
                true,
                "fake-ip",
                "pool-full-real-fallback",
                started,
            );
            return Ok(DnsQueryDiagnostic {
                name,
                source: if resolution.ips.is_empty() {
                    "none".into()
                } else {
                    resolution.source.into()
                },
                cached: resolution.cached,
                elapsed_ms: 0,
                cache_ttl_secs: resolution
                    .expires_at
                    .map(|expires| expires.saturating_duration_since(Instant::now()).as_secs()),
                server: resolution.server,
                addresses: resolution.ips,
                steps: resolution.steps,
            });
        }

        let mut resolution = self.resolve_real_with_trace(&name, true).await;
        if qtype == 1 {
            resolution.ips.retain(IpAddr::is_ipv4);
        } else if qtype == 28 {
            resolution.ips.retain(IpAddr::is_ipv6);
        }
        if client_mode {
            resolution.steps.push(ControlDnsStep {
                stage: "fake-ip".into(),
                status: "bypassed".into(),
                latency_ms: 0,
            });
        }
        Ok(DnsQueryDiagnostic {
            name,
            source: if resolution.ips.is_empty() {
                "none".into()
            } else {
                resolution.source.into()
            },
            cached: resolution.cached,
            elapsed_ms: 0,
            cache_ttl_secs: resolution
                .expires_at
                .map(|expires| expires.saturating_duration_since(Instant::now()).as_secs()),
            server: resolution.server,
            addresses: resolution.ips,
            steps: resolution.steps,
        })
    }

    pub(in crate::runtime::dns) async fn allocate_fake_ip(
        &self,
        name: &str,
        family: FakeIpFamily,
    ) -> Option<IpAddr> {
        let mut pool = self.fake.write().await;
        let now = Instant::now();
        let now_unix = unix_time_seconds();
        let retired = pool.retired_reservations();
        let address = match pool.alloc_at(name, family, now)? {
            FakeIpAllocation::Existing(address) | FakeIpAllocation::New(address) => address,
        };
        // Dropped reservations must leave the projection too, or they would
        // keep counting against its size limit.
        if let Err(error) = pool
            .persist_allocation(name, family, address, retired, now, now_unix)
            .await
        {
            warn!(error = %error, "persist fake-IP state failed; keeping in-memory mapping");
        }
        Some(address)
    }

    pub(crate) async fn flush(&self) -> Result<DnsFlushResult> {
        let cache_entries_removed = {
            let mut cache = self.cache.write().await;
            let removed = cache.len();
            cache.clear();
            self.cache_epoch.fetch_add(1, Ordering::Release);
            removed
        };
        self.clear_endpoint_answers();
        // Persist first without the pool lock so lookups and allocations are
        // not stalled behind disk I/O; a failed write leaves leases live.
        let projection = {
            let pool = self.fake.read().await;
            pool.flush_projection(Instant::now(), unix_time_seconds())
        };
        if let Some((store, snapshot)) = projection {
            store
                .persist(&snapshot)
                .await
                .context("clear persisted fake-IP state")?;
        }
        let fake_ip_entries_removed = {
            let mut pool = self.fake.write().await;
            pool.persist_flush_and_retire(Instant::now(), unix_time_seconds())
                .await?
        };
        let real_ip_mappings_removed = self.real.write().await.clear();
        Ok(DnsFlushResult {
            cache_entries_removed,
            fake_ip_entries_removed,
            real_ip_mappings_removed,
        })
    }

    pub(crate) async fn dump_cache(&self, limit: usize) -> Vec<DnsCacheDumpEntry> {
        let now = Instant::now();
        let cache = self.cache.read().await;
        let mut rows = cache.iter().collect::<Vec<_>>();
        take_page(&mut rows, limit, |(name, _)| *name);
        let mut entries = rows
            .into_iter()
            .map(|(name, entry)| DnsCacheDumpEntry {
                domain: name.clone(),
                address: entry.ips.iter().map(ToString::to_string).collect(),
                expires_in: entry.expires.saturating_duration_since(now).as_secs(),
                server: entry.server.clone(),
            })
            .collect::<Vec<_>>();
        drop(cache);
        entries.sort_unstable_by(|left, right| left.domain.cmp(&right.domain));
        entries
    }

    pub(crate) async fn measure_delay(&self) -> Result<u64, String> {
        let started = Instant::now();
        let name = "dns-delay.invalid";
        let query = build_probe_query(name).map_err(|error| error.to_string())?;
        let response = fresh_system_answers(self.relay_message(&query, name))
            .await
            .map_err(|error| error.to_string())?;
        validate_dns_response_for_relay(&query, &response, false)
            .map_err(|error| error.to_string())?;
        let rcode = u16::from_be_bytes([response[2], response[3]]) & 0x000f;
        if !matches!(rcode, 0 | 3) {
            return Err(format!("DNS delay probe returned error code {rcode}"));
        }
        Ok(started.elapsed().as_millis().max(1) as u64)
    }

    fn local_records(&self, limit: usize) -> Vec<DnsRecordDumpEntry> {
        // Declaration order breaks ties even when a page cuts through repeated names.
        let mappings = &self.cfg.host_mappings;
        let mut rows = mappings
            .iter()
            .enumerate()
            .map(|(index, mapping)| (mapping.pattern.as_str(), Some(index)))
            .collect::<Vec<_>>();
        if !self.cfg.static_hosts.is_empty() {
            // Legacy programmatic entries supplement the profile. Only identical
            // spelling counts as a duplicate, not a wildcard or suffix match.
            let declared = rows
                .iter()
                .map(|row| row.0)
                .collect::<std::collections::HashSet<_>>();
            rows.extend(
                self.cfg
                    .static_hosts
                    .keys()
                    .map(String::as_str)
                    .filter(|name| !declared.contains(name))
                    .map(|name| (name, None)),
            );
        }
        take_page(&mut rows, limit, |row| *row);
        rows.sort_unstable();
        rows.into_iter()
            .map(|(domain, index)| {
                let mut record = DnsRecordDumpEntry {
                    kind: "local",
                    domain: domain.to_owned(),
                    value: Vec::new(),
                    server: None,
                    interface: None,
                    comment: None,
                    expires: None,
                };
                let Some(index) = index else {
                    record.value = self.cfg.static_hosts[domain]
                        .iter()
                        .map(ToString::to_string)
                        .collect();
                    return record;
                };
                let mapping = &mappings[index];
                match &mapping.action {
                    HostMappingAction::Addresses(ips) => {
                        record.value = ips.iter().map(ToString::to_string).collect()
                    }
                    HostMappingAction::Alias { target, .. } => record.value.push(target.clone()),
                    HostMappingAction::Resolvers(_) => {}
                    HostMappingAction::Script(script) => {
                        record.comment = Some(format!("script:{script}"))
                    }
                    HostMappingAction::Invalid => {
                        record.comment = Some("invalid host mapping".into())
                    }
                }
                if let Some(resolvers) = mapping.action.resolvers() {
                    record.server = Some(
                        resolvers
                            .iter()
                            .map(|resolver| match resolver {
                                HostResolverEndpoint::Plain(server) => server.to_string(),
                                HostResolverEndpoint::Encrypted(upstream) => {
                                    upstream.display_target()
                                }
                                HostResolverEndpoint::System => "system".into(),
                                HostResolverEndpoint::ForceSystem => "force-syslib".into(),
                            })
                            .collect::<Vec<_>>()
                            .join(", "),
                    );
                }
                record
            })
            .collect()
    }

    pub(crate) async fn dump_records(
        &self,
        limit: usize,
        cache_limit: usize,
    ) -> (Vec<DnsRecordDumpEntry>, Vec<DnsCacheDumpEntry>) {
        let mut records = self.local_records(limit);
        if self.cfg.read_etc_hosts && records.len() < limit {
            let hosts = crate::runtime::etc_hosts::snapshot().await;
            let mut rows = hosts.iter().collect::<Vec<_>>();
            take_page(&mut rows, limit - records.len(), |(domain, _)| *domain);
            rows.sort_unstable_by_key(|(domain, _)| *domain);
            records.extend(rows.into_iter().map(|(domain, ips)| DnsRecordDumpEntry {
                kind: "system",
                domain: domain.clone(),
                value: ips.iter().map(ToString::to_string).collect(),
                server: None,
                interface: None,
                comment: Some("/etc/hosts".into()),
                expires: None,
            }));
        }
        // Both API arrays must see the same cache and remaining lifetimes.
        let remaining = limit - records.len();
        let cache = self.dump_cache(remaining.max(cache_limit)).await;
        if remaining == 0 {
            return (records, cache);
        }
        let summary = cache.iter().take(cache_limit).cloned().collect();
        records.extend(
            cache
                .into_iter()
                .take(remaining)
                .map(|entry| DnsRecordDumpEntry {
                    kind: "dynamic",
                    domain: entry.domain,
                    value: entry.address,
                    server: entry.server,
                    interface: None,
                    comment: None,
                    expires: Some(entry.expires_in),
                }),
        );
        (records, summary)
    }

    pub(crate) async fn probe_upstreams(&self) -> Vec<DnsUpstreamProbe> {
        self.probe_configured_upstreams(false).await
    }

    pub(crate) async fn probe_encrypted_upstreams(&self) -> Vec<DnsUpstreamProbe> {
        self.probe_configured_upstreams(true).await
    }

    async fn probe_configured_upstreams(&self, encrypted_only: bool) -> Vec<DnsUpstreamProbe> {
        use std::future::Future;
        use std::pin::Pin;

        let name = "example.com";
        let mut probes: Vec<Pin<Box<dyn Future<Output = DnsUpstreamProbe> + Send + '_>>> =
            Vec::new();
        if !encrypted_only {
            for server in &self.cfg.servers {
                let server = *server;
                probes.push(Box::pin(async move {
                    let started = Instant::now();
                    let result = tokio::time::timeout(
                        Duration::from_secs(8),
                        self.query_plain(server, name, false),
                    )
                    .await;
                    dns_upstream_probe_result(server.to_string(), started, result)
                }));
            }
        }
        if encrypted_only {
            for upstream in &self.cfg.encrypted {
                probes.push(Box::pin(async move {
                    let started = Instant::now();
                    let result = tokio::time::timeout(
                        Duration::from_secs(8),
                        self.query_encrypted(upstream, name),
                    )
                    .await;
                    dns_upstream_probe_result(upstream.display_target(), started, result)
                }));
            }
        }
        if !encrypted_only && self.cfg.use_system_resolvers {
            probes.push(Box::pin(async move {
                let started = Instant::now();
                let result = tokio::time::timeout(
                    Duration::from_secs(8),
                    self.system_addresses(name, false),
                )
                .await;
                dns_upstream_probe_result("system".to_owned(), started, result)
            }));
        }
        futures_util::future::join_all(probes).await
    }

    pub(crate) async fn metrics(&self) -> DnsMetricsSnapshot {
        let now = Instant::now();
        let cache = self.cache.read().await;
        let cache_entries = cache.len();
        let stale_cache_entries = cache.values().filter(|entry| entry.expires <= now).count();
        drop(cache);
        let refreshing_entries = self
            .refreshing
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len();
        let fake_ip_entries = self.fake.read().await.active_len();
        let real_ip_mappings = self.real.write().await.len(now);
        DnsMetricsSnapshot {
            cache_entries,
            stale_cache_entries,
            refreshing_entries,
            refresh_successes_total: self.refresh_successes_total.load(Ordering::Relaxed),
            refresh_failures_total: self.refresh_failures_total.load(Ordering::Relaxed),
            fake_ip_entries,
            real_ip_mappings,
        }
    }

    async fn resolve_inner(&self, host: &str, _allow_fake: bool) -> Vec<IpAddr> {
        self.resolve_real_with_trace(host, false).await.ips
    }

    async fn resolve_real_with_trace(&self, host: &str, trace: bool) -> RealResolution {
        let normalized_host = normalize_name(host);
        let absolute_simple = is_absolute_simple_name(host);
        let original_host = if absolute_simple {
            format!("{normalized_host}.")
        } else {
            normalized_host.clone()
        };
        let host_lookup = self.host_lookup(&normalized_host);
        let host = match &host_lookup {
            HostLookup::None { name }
            | HostLookup::Alias { name, .. }
            | HostLookup::Addresses { name, .. }
            | HostLookup::Resolvers { name, .. }
            | HostLookup::Script { name, .. } => name.clone(),
            HostLookup::Invalid => {
                let mut steps = Vec::new();
                record_dns_step(
                    &mut steps,
                    trace,
                    "static-host",
                    "invalid-alias",
                    Instant::now(),
                );
                return RealResolution {
                    ips: Vec::new(),
                    expires_at: None,
                    source: "none",
                    server: None,
                    cached: false,
                    upstream_failed: false,
                    nxdomain: false,
                    steps,
                };
            }
        };
        let mut steps = Vec::new();
        if host.is_empty() {
            record_dns_step(&mut steps, trace, "input", "invalid", Instant::now());
            return RealResolution {
                ips: Vec::new(),
                expires_at: None,
                source: "none",
                server: None,
                cached: false,
                upstream_failed: false,
                nxdomain: false,
                steps,
            };
        }
        let started = Instant::now();
        if let Ok(ip) = host.parse::<IpAddr>() {
            record_dns_step(&mut steps, trace, "literal", "hit", started);
            return RealResolution {
                ips: vec![ip],
                expires_at: None,
                source: "literal",
                server: None,
                cached: false,
                upstream_failed: false,
                nxdomain: false,
                steps,
            };
        }
        record_dns_step(&mut steps, trace, "literal", "miss", started);

        let started = Instant::now();
        let (resolution_epoch, stale) = {
            let cache = self.cache.read().await;
            // Reading the epoch while holding the cache read lock gives flush
            // a clear linearization point. A query that started before flush
            // may finish, but cannot repopulate the cleared cache afterwards.
            let epoch = self.cache_epoch.load(Ordering::Acquire);
            if let Some(entry) = cache.get(&original_host) {
                let access = self.cache_clock.fetch_add(1, Ordering::Relaxed);
                entry.last_access.store(access, Ordering::Relaxed);
                let now = Instant::now();
                if entry.expires > now {
                    record_dns_step(&mut steps, trace, "cache", "hit", started);
                    return RealResolution {
                        ips: entry.ips.clone(),
                        expires_at: Some(if entry.has_upstream_ttl {
                            entry.expires
                        } else {
                            entry.expires.min(now + DEFAULT_CLIENT_TTL)
                        }),
                        source: "cache",
                        server: None,
                        cached: true,
                        upstream_failed: false,
                        nxdomain: false,
                        steps,
                    };
                }
                (epoch, Some(entry.ips.clone()))
            } else {
                (epoch, None)
            }
        };
        if let Some(ips) = stale {
            record_dns_step(&mut steps, trace, "cache", "stale-refreshing", started);
            self.spawn_optimistic_refresh(original_host.clone(), resolution_epoch);
            return RealResolution {
                ips,
                expires_at: Some(Instant::now()),
                source: "cache-stale",
                server: None,
                cached: true,
                upstream_failed: false,
                nxdomain: false,
                steps,
            };
        }
        record_dns_step(&mut steps, trace, "cache", "miss", started);

        // Cold misses and optimistic refreshes dispatch the same ordered Host
        // action under singleflight, including script execution and fallback.
        let (outcome, joined) = self.resolve_singleflight(&original_host).await;
        if trace {
            steps.extend(outcome.steps.iter().cloned());
        }
        let mut ips = outcome.ips.clone();
        let expires_at = outcome.expires_at;

        if !self.cfg.ipv6 {
            ips.retain(|ip| ip.is_ipv4());
        }

        if !ips.is_empty() && !joined {
            let _ = self
                .store_positive_cache(
                    original_host,
                    ips.clone(),
                    expires_at,
                    resolution_epoch,
                    outcome.server.clone(),
                )
                .await;
        }
        let server = (!ips.is_empty()).then(|| outcome.server.clone()).flatten();
        RealResolution {
            source: if ips.is_empty() {
                "none"
            } else {
                outcome.source
            },
            nxdomain: ips.is_empty() && outcome.nxdomain,
            ips,
            expires_at,
            server,
            cached: false,
            upstream_failed: outcome.failed,
            steps,
        }
    }

    fn spawn_optimistic_refresh(&self, host: String, epoch: u64) {
        let inserted = self
            .refreshing
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(host.clone());
        if !inserted {
            return;
        }
        let Some(resolver) = self.weak_self.upgrade() else {
            self.refreshing
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .remove(&host);
            return;
        };
        spawn_connector_task(inherit_connector_dns(async move {
            let _cleanup = RefreshCleanup {
                refreshing: Arc::clone(&resolver.refreshing),
                host: host.clone(),
            };
            let outcome = resolver.resolve_singleflight(&host).await.0;
            let mut ips = outcome.ips.clone();
            if !resolver.cfg.ipv6 {
                ips.retain(IpAddr::is_ipv4);
            }
            if ips.is_empty() {
                resolver
                    .refresh_failures_total
                    .fetch_add(1, Ordering::Relaxed);
                debug!(%host, "optimistic DNS cache refresh failed; retaining stale answer");
                return;
            }
            if resolver
                .store_positive_cache(host, ips, outcome.expires_at, epoch, outcome.server.clone())
                .await
            {
                resolver
                    .refresh_successes_total
                    .fetch_add(1, Ordering::Relaxed);
            }
        }));
    }

    async fn store_positive_cache(
        &self,
        host: String,
        ips: Vec<IpAddr>,
        expires_at: Option<Instant>,
        epoch: u64,
        server: Option<String>,
    ) -> bool {
        let mut cache = self.cache.write().await;
        if self.cache_epoch.load(Ordering::Acquire) != epoch {
            return false;
        }
        let now = Instant::now();
        let expires = expires_at.unwrap_or(now + DEFAULT_TTL);
        if expires <= now {
            // TTL-zero refreshes must also remove the old stale entry, rather
            // than keeping it available indefinitely through optimistic reads.
            cache.remove(&host);
            return true;
        }
        insert_cache_entry(
            &mut cache,
            host,
            CacheEntry {
                ips,
                expires,
                has_upstream_ttl: expires_at.is_some(),
                server,
                last_access: AtomicU64::new(self.cache_clock.fetch_add(1, Ordering::Relaxed)),
            },
            MAX_DNS_CACHE_ENTRIES,
        );
        true
    }

    /// Join or lead an in-flight Host action and resolution for `host`. Returns the
    /// shared outcome and whether this caller joined an existing flight.
    pub(in crate::runtime::dns) async fn resolve_singleflight(
        &self,
        host: &str,
    ) -> (Arc<UpstreamOutcome>, bool) {
        // Static answers consume no network/script resources and must remain
        // available even when every upstream admission permit is occupied.
        if matches!(self.host_lookup(host), HostLookup::Addresses { .. }) {
            return (self.run_host_chain(host).await, false);
        }
        enum Role {
            Lead(
                tokio::sync::watch::Sender<Option<Arc<UpstreamOutcome>>>,
                u64,
                tokio::sync::OwnedSemaphorePermit,
            ),
            Join(InflightSlot, u64),
        }

        'retry: loop {
            let existing = self
                .inflight
                .lock()
                .await
                .get(host)
                .map(|entry| (entry.slot.clone(), entry.id));
            let role = if let Some((slot, id)) = existing {
                Role::Join(slot, id)
            } else {
                let permit = Arc::clone(&self.inflight_permits)
                    .acquire_owned()
                    .await
                    .expect("DNS inflight semaphore remains open");
                let mut inflight = self.inflight.lock().await;
                if let Some(entry) = inflight.get(host) {
                    Role::Join(entry.slot.clone(), entry.id)
                } else {
                    let (sender, receiver) = tokio::sync::watch::channel(None);
                    let id = self.flight_ids.fetch_add(1, Ordering::Relaxed) + 1;
                    inflight.insert(host.to_string(), InflightEntry { slot: receiver, id });
                    Role::Lead(sender, id, permit)
                }
            };
            match role {
                Role::Lead(sender, id, _permit) => {
                    // Cancellation path only: if the leading future is dropped
                    // mid-chain the guard removes the stale entry (id-checked so
                    // it never evicts a successor flight). On completion the
                    // removal below is synchronous and the guard is disarmed.
                    let mut cleanup = Some(InflightCleanup {
                        inflight: Arc::clone(&self.inflight),
                        host: host.to_string(),
                        id,
                    });
                    let outcome = self.run_host_chain(host).await;
                    {
                        let mut inflight = self.inflight.lock().await;
                        if inflight.get(host).is_some_and(|entry| entry.id == id) {
                            inflight.remove(host);
                        }
                    }
                    cleanup.take();
                    let _ = sender.send(Some(Arc::clone(&outcome)));
                    return (outcome, false);
                }
                Role::Join(mut receiver, id) => loop {
                    if let Some(outcome) = receiver.borrow_and_update().clone() {
                        return (outcome, true);
                    }
                    // A leader dropped without publishing (e.g. resolver
                    // shutdown or panic). Remove only that stale generation,
                    // then retry normal admission and leader election so this
                    // recovery path cannot bypass the distinct-flight limit.
                    if receiver.changed().await.is_err() {
                        let mut inflight = self.inflight.lock().await;
                        if inflight.get(host).is_some_and(|entry| entry.id == id) {
                            inflight.remove(host);
                        }
                        drop(inflight);
                        continue 'retry;
                    }
                },
            }
        }
    }
}
