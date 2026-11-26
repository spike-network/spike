use super::*;

impl DnsResolver {
    /// Runs the upstream ladder once, racing the servers of each tier. Steps
    /// are always recorded so the outcome can be shared via singleflight.
    pub(super) async fn run_upstream_chain_inner(
        &self,
        host: &str,
        route: UpstreamRoute<'_>,
    ) -> UpstreamOutcome {
        let mut steps = Vec::new();
        let mut ips = Vec::new();
        let mut expires_at = None;
        let mut source = "none";
        let mut server = None;
        let mut upstream_failed = false;
        let mut nxdomain = false;
        let mut any_responded = false;

        // Per-domain DNS from the first matching [Host] item. Legacy
        // programmatic configs without ordered mappings retain suffix lookup.
        let started = Instant::now();
        let apply_host_mapping = matches!(route, UpstreamRoute::HostMapping);
        let mapped_resolvers = match route {
            UpstreamRoute::HostMapping => match self.host_lookup(host) {
                HostLookup::Resolvers { resolvers, .. } => Some(resolvers),
                HostLookup::None { .. }
                | HostLookup::Alias { .. }
                | HostLookup::Addresses { .. }
                | HostLookup::Script { .. }
                | HostLookup::Invalid => None,
            },
            UpstreamRoute::Global => None,
            UpstreamRoute::Resolvers(resolvers) => Some(resolvers),
        };
        let normalized_host = normalize_name(host);
        let legacy_servers = (apply_host_mapping && self.cfg.host_mappings.is_empty())
            .then(|| domain_servers_for(&self.cfg.domain_servers, &normalized_host))
            .flatten();
        if let Some(resolvers) = mapped_resolvers {
            let outcome = self.query_host_resolvers(resolvers, host).await;
            any_responded |= outcome.responded;
            upstream_failed = outcome.failed;
            if let Some(found) = outcome.answer {
                ips = found.ips;
                expires_at = found.ttl.and_then(|ttl| Instant::now().checked_add(ttl));
                source = "domain-server";
                server = found.server;
            } else if outcome.nxdomain {
                nxdomain = true;
            }
            record_dns_step(
                &mut steps,
                true,
                "domain-server",
                if !ips.is_empty() {
                    "success"
                } else if outcome.failed {
                    "failed"
                } else if outcome.nxdomain {
                    "nxdomain"
                } else {
                    "miss"
                },
                started,
            );
        } else if let Some(servers) = legacy_servers {
            let outcome = race_first_nonempty(
                servers
                    .iter()
                    .map(|server| self.query_plain(*server, host, self.cfg.ipv6)),
            )
            .await;
            any_responded |= outcome.responded;
            upstream_failed = outcome.failed;
            if let Some(found) = outcome.answer {
                ips = found.ips;
                expires_at = found.ttl.and_then(|ttl| Instant::now().checked_add(ttl));
                source = "domain-server";
                server = found.server;
            } else if outcome.nxdomain {
                nxdomain = true;
            }
            record_dns_step(
                &mut steps,
                true,
                "domain-server",
                if !ips.is_empty() {
                    "success"
                } else if outcome.failed {
                    "failed"
                } else if outcome.nxdomain {
                    "nxdomain"
                } else {
                    "miss"
                },
                started,
            );
        } else {
            record_dns_step(&mut steps, true, "domain-server", "skipped", started);
        }

        // Unqualified names need the system search domain, while `.local`
        // needs the system resolver library so NSS/mDNS integrations remain
        // available. An explicit `[Host] server:` mapping above still wins.
        // This tier is authoritative: local names must not leak to public or
        // dedicated upstreams when the system lookup fails.
        let started = Instant::now();
        let special_system = ips.is_empty()
            && !nxdomain
            && mapped_resolvers.is_none()
            && legacy_servers.is_none()
            && uses_system_hostname_resolver(host);
        if special_system {
            upstream_failed = match self.system_addresses(host, self.cfg.ipv6).await {
                Ok(found) => {
                    ips = found.ips;
                    expires_at = found.ttl.and_then(|ttl| Instant::now().checked_add(ttl));
                    server = found.server;
                    nxdomain = found.nxdomain;
                    if !ips.is_empty() {
                        source = "system-special";
                    }
                    record_dns_step(
                        &mut steps,
                        true,
                        "system-special",
                        if !ips.is_empty() {
                            "success"
                        } else if nxdomain {
                            "nxdomain"
                        } else {
                            "miss"
                        },
                        started,
                    );
                    false
                }
                Err(_) => {
                    record_dns_step(&mut steps, true, "system-special", "failed", started);
                    true
                }
            };
            return UpstreamOutcome {
                ips,
                expires_at,
                source,
                server,
                failed: upstream_failed,
                nxdomain,
                steps,
            };
        }
        record_dns_step(&mut steps, true, "system-special", "skipped", started);

        // Dedicated TCP/encrypted DNS first when configured.
        let started = Instant::now();
        if ips.is_empty() && !nxdomain {
            if !self.encrypted_dns_enabled() {
                record_dns_step(&mut steps, true, "encrypted", "skipped", started);
            } else if self.cfg.encrypted.is_empty() {
                record_dns_step(&mut steps, true, "encrypted", "unavailable", started);
                upstream_failed = !any_responded;
            } else {
                let outcome = race_first_nonempty(
                    self.cfg
                        .encrypted
                        .iter()
                        .map(|upstream| self.query_encrypted(upstream, host)),
                )
                .await;
                any_responded |= outcome.responded;
                upstream_failed = outcome.failed && !any_responded;
                if let Some(found) = outcome.answer {
                    ips = found.ips;
                    expires_at = found.ttl.and_then(|ttl| Instant::now().checked_add(ttl));
                    source = "encrypted";
                    server = found.server;
                } else if outcome.nxdomain {
                    nxdomain = true;
                }
                record_dns_step(
                    &mut steps,
                    true,
                    "encrypted",
                    if !ips.is_empty() {
                        "success"
                    } else if outcome.failed {
                        "failed"
                    } else if outcome.nxdomain {
                        "nxdomain"
                    } else {
                        "miss"
                    },
                    started,
                );
            }
        } else {
            record_dns_step(&mut steps, true, "encrypted", "skipped", started);
        }

        // Global UDP DNS is bootstrap-only once a dedicated upstream is configured.
        // A per-domain `[Host] server:` entry above remains an explicit override.
        let started = Instant::now();
        if ips.is_empty() && !nxdomain {
            if self.encrypted_dns_enabled() {
                record_dns_step(&mut steps, true, "plain", "blocked-encrypted", started);
            } else if self.cfg.servers.is_empty() {
                record_dns_step(&mut steps, true, "plain", "skipped", started);
            } else {
                let outcome = race_first_nonempty(
                    self.cfg
                        .servers
                        .iter()
                        .map(|server| self.query_plain(*server, host, self.cfg.ipv6)),
                )
                .await;
                any_responded |= outcome.responded;
                upstream_failed = outcome.failed && !any_responded;
                if let Some(found) = outcome.answer {
                    ips = found.ips;
                    expires_at = found.ttl.and_then(|ttl| Instant::now().checked_add(ttl));
                    source = "plain";
                    server = found.server;
                } else if outcome.nxdomain {
                    nxdomain = true;
                }
                record_dns_step(
                    &mut steps,
                    true,
                    "plain",
                    if !ips.is_empty() {
                        "success"
                    } else if outcome.failed {
                        "failed"
                    } else if outcome.nxdomain {
                        "nxdomain"
                    } else {
                        "miss"
                    },
                    started,
                );
            }
        } else {
            record_dns_step(&mut steps, true, "plain", "skipped", started);
        }

        // The system resolver follows the same fail-closed rule. It may still
        // bootstrap a dedicated endpoint inside
        // `bootstrap_endpoint_addresses`.
        let started = Instant::now();
        if ips.is_empty() && !nxdomain {
            if self.encrypted_dns_enabled() {
                record_dns_step(&mut steps, true, "system", "blocked-encrypted", started);
            } else if !self.cfg.use_system_resolvers {
                record_dns_step(&mut steps, true, "system", "unconfigured", started);
            } else {
                match self.system_addresses(host, self.cfg.ipv6).await {
                    Ok(found) => {
                        any_responded = true;
                        upstream_failed = false;
                        ips = found.ips;
                        expires_at = found.ttl.and_then(|ttl| Instant::now().checked_add(ttl));
                        server = found.server;
                        nxdomain = found.nxdomain;
                        if !ips.is_empty() {
                            source = "system";
                        }
                        record_dns_step(
                            &mut steps,
                            true,
                            "system",
                            if !ips.is_empty() {
                                "success"
                            } else if nxdomain {
                                "nxdomain"
                            } else {
                                "miss"
                            },
                            started,
                        );
                    }
                    Err(_) => {
                        upstream_failed = !any_responded;
                        record_dns_step(&mut steps, true, "system", "failed", started);
                    }
                }
            }
        } else {
            record_dns_step(&mut steps, true, "system", "skipped", started);
        }

        // A failed-server endpoint is an explicit last resort for the normal
        // resolver chain. Dedicated encrypted DNS remains fail closed: its
        // failure must never leak the query to a plain fallback endpoint.
        // An authoritative NXDOMAIN terminates resolution and never falls
        // through to fallback servers.
        let started = Instant::now();
        if !ips.is_empty() || nxdomain {
            record_dns_step(&mut steps, true, "failed-server", "skipped", started);
        } else if self.encrypted_dns_enabled() {
            record_dns_step(
                &mut steps,
                true,
                "failed-server",
                "blocked-encrypted",
                started,
            );
        } else if self.cfg.failed_servers.is_empty() {
            record_dns_step(&mut steps, true, "failed-server", "unconfigured", started);
        } else {
            let outcome = race_first_nonempty(
                self.cfg
                    .failed_servers
                    .iter()
                    .map(|server| self.query_failed_server(server, host)),
            )
            .await;
            any_responded |= outcome.responded;
            upstream_failed = outcome.failed && !any_responded;
            if let Some(found) = outcome.answer {
                ips = found.ips;
                expires_at = found.ttl.and_then(|ttl| Instant::now().checked_add(ttl));
                source = "failed-server";
                server = found.server;
            } else if outcome.nxdomain {
                nxdomain = true;
            }
            record_dns_step(
                &mut steps,
                true,
                "failed-server",
                if !ips.is_empty() {
                    "success"
                } else if outcome.failed {
                    "failed"
                } else if outcome.nxdomain {
                    "nxdomain"
                } else {
                    "miss"
                },
                started,
            );
        }

        UpstreamOutcome {
            ips,
            expires_at,
            source,
            server,
            failed: upstream_failed,
            nxdomain,
            steps,
        }
    }

    async fn query_failed_server(
        &self,
        upstream: &DnsFallbackUpstream,
        host: &str,
    ) -> Result<AddressAnswer> {
        match upstream {
            DnsFallbackUpstream::Udp(server) => {
                self.query_plain(*server, host, self.cfg.ipv6).await
            }
            DnsFallbackUpstream::Tcp { host: server, port } => {
                let query_v4 = build_query(host, 1)?;
                let mut answer = if self.cfg.ipv6 {
                    let query_v6 = build_query(host, 28)?;
                    query_address_families(
                        async {
                            let response =
                                self.tcp_exchange_direct(server, *port, &query_v4).await?;
                            validate_dns_response(&query_v4, &response)?;
                            parse_answers(&response, 1)
                        },
                        async {
                            let response =
                                self.tcp_exchange_direct(server, *port, &query_v6).await?;
                            validate_dns_response(&query_v6, &response)?;
                            parse_answers(&response, 28)
                        },
                    )
                    .await?
                } else {
                    let response = self.tcp_exchange_direct(server, *port, &query_v4).await?;
                    validate_dns_response(&query_v4, &response)?;
                    parse_answers(&response, 1)?
                };
                answer.server = Some(format!("tcp://{server}:{port}"));
                Ok(answer)
            }
        }
    }

    pub(super) async fn query_host_resolvers(
        &self,
        resolvers: &[HostResolverEndpoint],
        host: &str,
    ) -> RaceAddressOutcome {
        race_first_nonempty(resolvers.iter().map(|resolver| async move {
            match resolver {
                HostResolverEndpoint::Plain(server) => {
                    self.query_plain(*server, host, self.cfg.ipv6).await
                }
                HostResolverEndpoint::Encrypted(upstream) => {
                    self.query_encrypted(upstream, host).await
                }
                HostResolverEndpoint::System if self.cfg.capture_dns.is_some() => {
                    self.system_addresses(host, self.cfg.ipv6).await
                }
                HostResolverEndpoint::ForceSystem if self.cfg.capture_dns.is_some() => {
                    self.force_system_addresses(host, self.cfg.ipv6).await
                }
                HostResolverEndpoint::System if self.cfg.fake_ip_enabled => {
                    let servers = system_dns_servers()?;
                    let outcome = race_first_nonempty(
                        servers
                            .into_iter()
                            .map(|server| self.query_plain(server, host, self.cfg.ipv6)),
                    )
                    .await;
                    if let Some(answer) = outcome.answer {
                        Ok(answer)
                    } else if outcome.responded {
                        Ok(AddressAnswer {
                            nxdomain: outcome.nxdomain,
                            ..AddressAnswer::default()
                        })
                    } else {
                        bail!("system DNS servers returned no addresses")
                    }
                }
                HostResolverEndpoint::System | HostResolverEndpoint::ForceSystem => {
                    self.system_addresses(host, self.cfg.ipv6).await
                }
            }
        }))
        .await
    }

    pub(super) async fn query_encrypted(
        &self,
        up: &EncryptedUpstream,
        name: &str,
    ) -> Result<AddressAnswer> {
        let q = build_query(name, 1)?;
        let mut answer = if self.cfg.ipv6 {
            let q6 = build_query(name, 28)?;
            query_address_families(
                self.exchange_validated(up, &q, 1),
                self.exchange_validated(up, &q6, 28),
            )
            .await?
        } else {
            self.exchange_validated(up, &q, 1).await?
        };
        answer.server = Some(up.display_target());
        Ok(answer)
    }

    pub(in crate::runtime::dns) async fn exchange_validated(
        &self,
        up: &EncryptedUpstream,
        query: &[u8],
        qtype: u16,
    ) -> Result<AddressAnswer> {
        let resp = self.exchange_encrypted(up, query).await?;
        validate_dns_response(query, &resp)?;
        parse_answers(&resp, qtype)
    }

    pub(super) async fn exchange_encrypted(
        &self,
        up: &EncryptedUpstream,
        query: &[u8],
    ) -> Result<Vec<u8>> {
        self.physical_traffic_context()
            .scope(self.exchange_encrypted_io(up, query))
            .await
    }

    async fn exchange_encrypted_io(&self, up: &EncryptedUpstream, query: &[u8]) -> Result<Vec<u8>> {
        if self.cfg.diagnostic_interface.is_none()
            && (self.cfg.follow_outbound || self.cfg.capture_dns.is_some())
        {
            return self.exchange_encrypted_via_outbound(up, query).await;
        }
        match up {
            EncryptedUpstream::Tcp { host, port } => {
                self.tcp_exchange_direct(host, *port, query).await
            }
            EncryptedUpstream::Doh { url } => {
                let safe_url = redact_dns_endpoint(url);
                self.http
                    .load_full()
                    .exchange(url, query)
                    .await
                    .with_context(|| format!("DoH POST {safe_url}"))
            }
            EncryptedUpstream::Doh3 { url } => {
                tokio::time::timeout(QUERY_TIMEOUT, self.doh3_exchange_direct(url, query))
                    .await
                    .context("DoH3 exchange timed out")?
            }
            EncryptedUpstream::Dot { addr, sni } => {
                let resolved_addresses = if addr.ip().is_unspecified() {
                    self.bootstrap_endpoint_addresses(sni, addr.port()).await
                } else {
                    ResolvedAddresses::resolved([addr.ip()])
                };
                query_dot_endpoint(
                    &self.dot_pool,
                    DotEndpoint {
                        host: sni,
                        port: addr.port(),
                        sni,
                        skip_cert: self.cfg.skip_cert_verify,
                    },
                    query,
                    DialOptions {
                        ipv6: self.cfg.ipv6,
                        read_etc_hosts: self.cfg.read_etc_hosts,
                        tfo_override: self.cfg.tfo_override,
                        timeout: QUERY_TIMEOUT,
                        interface: self.cfg.diagnostic_interface,
                        ..DialOptions::default()
                    },
                    resolved_addresses,
                )
                .await
            }
            EncryptedUpstream::Doq { host, port } => {
                tokio::time::timeout(QUERY_TIMEOUT, self.doq_exchange_direct(host, *port, query))
                    .await
                    .context("DoQ exchange timed out")?
            }
        }
    }

    async fn exchange_encrypted_via_outbound(
        &self,
        upstream: &EncryptedUpstream,
        query: &[u8],
    ) -> Result<Vec<u8>> {
        let exchange = async {
            match upstream {
                EncryptedUpstream::Tcp { host, port } => {
                    self.tcp_exchange_pooled_over_outbound(host, *port, query)
                        .await
                }
                EncryptedUpstream::Doh { url } => {
                    let url = reqwest::Url::parse(url).context("parse DoH URL")?;
                    let scheme = url.scheme();
                    if !matches!(scheme, "http" | "https") {
                        bail!("unsupported DoH URL scheme `{scheme}`");
                    }
                    self.doh_exchange_pooled(&url, query).await
                }
                EncryptedUpstream::Doh3 { url } => {
                    self.doh3_exchange_pooled_over_outbound(url, query).await
                }
                EncryptedUpstream::Dot { addr, sni } => {
                    self.dot_exchange_pooled_over_outbound(*addr, sni, query)
                        .await
                }
                EncryptedUpstream::Doq { host, port } => {
                    self.doq_exchange_pooled_over_outbound(host, *port, query)
                        .await
                }
            }
        };
        tokio::time::timeout(QUERY_TIMEOUT, exchange)
            .await
            .context("encrypted DNS outbound exchange timed out")?
    }

    pub(super) async fn tcp_exchange_direct(
        &self,
        host: &str,
        port: u16,
        query: &[u8],
    ) -> Result<Vec<u8>> {
        let key = (normalize_name(host), port);
        let result = tokio::time::timeout(QUERY_TIMEOUT, async {
            if let Some(mut stream) = self.tcp_pool.take(&key) {
                match tokio::time::timeout(
                    DNS_STREAM_REUSE_ATTEMPT_TIMEOUT,
                    dns_tcp_exchange(&mut stream, query),
                )
                .await
                {
                    Ok(Ok(response)) => match validate_dns_tcp_response_envelope(query, &response) {
                        Ok(()) => {
                            self.tcp_pool.put(key.clone(), stream);
                            return Ok(response);
                        }
                        Err(error) => {
                            debug!(
                                %error,
                                "pooled DNS-over-TCP response failed envelope check; reconnecting"
                            );
                        }
                    },
                    Ok(Err(error)) => {
                        debug!(%error, "pooled DNS-over-TCP connection failed; reconnecting")
                    }
                    Err(_) => debug!("pooled DNS-over-TCP connection stalled; reconnecting"),
                }
            }
            let resolved_addresses = self.bootstrap_endpoint_addresses(host, port).await;
            self.validate_capture_addresses(&resolved_addresses)?;
            let stream = tcp_connect_with_addresses(
                host,
                port,
                self.capture_direct_options(host)?,
                resolved_addresses,
            )
            .await
            .with_context(|| format!("DNS-over-TCP connect {host}:{port}"))?;
            let mut stream = stream;
            let response = dns_tcp_exchange(&mut stream, query).await?;
            validate_dns_tcp_response_envelope(query, &response)?;
            self.tcp_pool.put(key, stream);
            Ok(response)
        })
        .await;
        match result {
            Ok(inner) => inner,
            Err(_) => bail!("DNS-over-TCP query to {host}:{port} timed out"),
        }
    }

    async fn doh3_exchange_direct(&self, raw_url: &str, query: &[u8]) -> Result<Vec<u8>> {
        let url = parse_doh3_url(raw_url)?;
        let host = normalize_name(url.host_str().context("DoH3 URL has no host")?);
        let port = url.port().unwrap_or(443);
        let key = Doh3SessionKey {
            host: host.clone(),
            port,
            skip_cert_verify: self.cfg.skip_cert_verify,
            route: EncryptedQuicRouteKey::Direct,
        };
        self.doh3_exchange_cached(key, &url, query, || async {
            let resolved_addresses = self.bootstrap_endpoint_addresses(&host, port).await;
            connect_doh3_direct(
                &host,
                port,
                self.cfg.skip_cert_verify,
                resolved_addresses,
                self.cfg.diagnostic_interface,
            )
            .await
        })
        .await
    }

    async fn doh3_exchange_pooled_over_outbound(
        &self,
        raw_url: &str,
        query: &[u8],
    ) -> Result<Vec<u8>> {
        let url = parse_doh3_url(raw_url)?;
        let host = normalize_name(url.host_str().context("DoH3 URL has no host")?);
        let port = url.port().unwrap_or(443);
        let lookup =
            self.route_encrypted_endpoint_unresolved(&host, port, "DOH3", Some(raw_url))?;
        let lookup_key = Doh3SessionKey {
            host: host.clone(),
            port,
            skip_cert_verify: self.cfg.skip_cert_verify,
            route: EncryptedQuicRouteKey::Policy {
                name: lookup.policy.clone(),
                generation: self.policy_generation_of(&lookup.policy),
            },
        };
        if let Some((cell, session)) = self.doh3_pool.get(&lookup_key) {
            if session.connection.close_reason().is_none() {
                match tokio::time::timeout(
                    POOLED_QUIC_DNS_REUSE_TIMEOUT,
                    doh3_exchange(&session.sender, &url, query),
                )
                .await
                {
                    Ok(Ok(response)) => return Ok(response),
                    Ok(Err(Doh3ExchangeError::Application(error))) => return Err(error),
                    Ok(Err(Doh3ExchangeError::Transport(error))) => {
                        debug!(%error, "pooled DoH3 outbound exchange failed; redialing");
                        self.doh3_pool.remove_if(&lookup_key, &cell);
                    }
                    Err(_) => {
                        debug!(
                            "pooled DoH3 outbound exchange timed out; evicting session and redialing"
                        );
                        self.doh3_pool.remove_if(&lookup_key, &cell);
                    }
                }
            } else {
                self.doh3_pool.remove_if(&lookup_key, &cell);
            }
        }

        let route = self
            .route_encrypted_endpoint(&host, port, "DOH3", Some(raw_url))
            .await?;
        let key = Doh3SessionKey {
            host: host.clone(),
            port,
            skip_cert_verify: self.cfg.skip_cert_verify,
            route: EncryptedQuicRouteKey::Policy {
                name: route.policy.clone(),
                generation: self.policy_generation_of(&route.policy),
            },
        };
        self.doh3_exchange_cached(key, &url, query, || {
            self.connect_doh3_via_outbound(&host, port, &route)
        })
        .await
    }

    async fn doh3_exchange_cached<F, Fut>(
        &self,
        key: Doh3SessionKey,
        url: &reqwest::Url,
        query: &[u8],
        connect: F,
    ) -> Result<Vec<u8>>
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = Result<Arc<Doh3Session>>>,
    {
        self.doh3_exchange_cached_with_reuse_timeout(
            key,
            url,
            query,
            POOLED_QUIC_DNS_REUSE_TIMEOUT,
            connect,
        )
        .await
    }

    pub(in crate::runtime::dns) async fn doh3_exchange_cached_with_reuse_timeout<F, Fut>(
        &self,
        key: Doh3SessionKey,
        url: &reqwest::Url,
        query: &[u8],
        reuse_timeout: Duration,
        connect: F,
    ) -> Result<Vec<u8>>
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = Result<Arc<Doh3Session>>>,
    {
        for attempt in 0..2 {
            let cached = self
                .doh3_pool
                .get(&key)
                .filter(|(_, session)| session.connection.close_reason().is_none());
            let (cell, session, reused) = if let Some((cell, session)) = cached {
                (cell, session, true)
            } else {
                if let Some((cell, _)) = self.doh3_pool.get(&key) {
                    self.doh3_pool.remove_if(&key, &cell);
                }
                let (cell, session) = self
                    .doh3_pool
                    .get_or_try_init(key.clone(), &connect)
                    .await?;
                (cell, session, false)
            };
            let result = if reused {
                match tokio::time::timeout(
                    reuse_timeout,
                    doh3_exchange(&session.sender, url, query),
                )
                .await
                {
                    Ok(result) => result,
                    Err(_) => Err(Doh3ExchangeError::Transport(anyhow::anyhow!(
                        "pooled DoH3 session timed out after {reuse_timeout:?}"
                    ))),
                }
            } else {
                doh3_exchange(&session.sender, url, query).await
            };
            match result {
                Ok(response) => return Ok(response),
                Err(Doh3ExchangeError::Application(error)) => return Err(error),
                Err(Doh3ExchangeError::Transport(error)) => {
                    self.doh3_pool.remove_if(&key, &cell);
                    if attempt == 0 {
                        debug!(%error, "DoH3 exchange failed; replacing session once");
                    } else {
                        return Err(error);
                    }
                }
            }
        }
        unreachable!("DoH3 retry loop always returns")
    }

    async fn doq_exchange_direct(&self, host: &str, port: u16, query: &[u8]) -> Result<Vec<u8>> {
        validate_doq_query_length(query)?;
        let key = DoqSessionKey {
            host: normalize_name(host),
            port,
            skip_cert_verify: self.cfg.skip_cert_verify,
            route: EncryptedQuicRouteKey::Direct,
        };
        self.doq_exchange_cached(key, query, || async {
            let resolved_addresses = self.bootstrap_endpoint_addresses(host, port).await;
            connect_doq_direct(
                host,
                port,
                self.cfg.skip_cert_verify,
                resolved_addresses,
                self.cfg.diagnostic_interface,
            )
            .await
        })
        .await
    }

    async fn doq_exchange_pooled_over_outbound(
        &self,
        host: &str,
        port: u16,
        query: &[u8],
    ) -> Result<Vec<u8>> {
        validate_doq_query_length(query)?;
        // As with the stream pools, avoid plaintext bootstrap work while a
        // live session can be validated from the previously recorded route.
        let lookup = self.route_encrypted_endpoint_unresolved(host, port, "DOQ", None)?;
        let lookup_key = DoqSessionKey {
            host: normalize_name(host),
            port,
            skip_cert_verify: self.cfg.skip_cert_verify,
            route: EncryptedQuicRouteKey::Policy {
                name: lookup.policy.clone(),
                generation: self.policy_generation_of(&lookup.policy),
            },
        };
        if let Some((cell, session)) = self.doq_pool.get(&lookup_key) {
            if session.connection.close_reason().is_none() {
                match tokio::time::timeout(
                    POOLED_QUIC_DNS_REUSE_TIMEOUT,
                    doq_exchange(&session.connection, query),
                )
                .await
                {
                    Ok(Ok(response)) => return Ok(response),
                    Ok(Err(error)) => {
                        debug!(%error, "pooled DoQ outbound exchange failed; redialing");
                        self.doq_pool.remove_if(&lookup_key, &cell);
                    }
                    Err(_) => {
                        debug!(
                            "pooled DoQ outbound exchange timed out; evicting session and redialing"
                        );
                        self.doq_pool.remove_if(&lookup_key, &cell);
                    }
                }
            } else {
                self.doq_pool.remove_if(&lookup_key, &cell);
            }
        }

        let route = self
            .route_encrypted_endpoint(host, port, "DOQ", None)
            .await?;
        let key = DoqSessionKey {
            host: normalize_name(host),
            port,
            skip_cert_verify: self.cfg.skip_cert_verify,
            route: EncryptedQuicRouteKey::Policy {
                name: route.policy.clone(),
                generation: self.policy_generation_of(&route.policy),
            },
        };
        self.doq_exchange_cached(key, query, || {
            self.connect_doq_via_outbound(host, port, &route)
        })
        .await
    }

    async fn doq_exchange_cached<F, Fut>(
        &self,
        key: DoqSessionKey,
        query: &[u8],
        connect: F,
    ) -> Result<Vec<u8>>
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = Result<Arc<DoqSession>>>,
    {
        self.doq_exchange_cached_with_reuse_timeout(
            key,
            query,
            POOLED_QUIC_DNS_REUSE_TIMEOUT,
            connect,
        )
        .await
    }

    pub(in crate::runtime::dns) async fn doq_exchange_cached_with_reuse_timeout<F, Fut>(
        &self,
        key: DoqSessionKey,
        query: &[u8],
        reuse_timeout: Duration,
        connect: F,
    ) -> Result<Vec<u8>>
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = Result<Arc<DoqSession>>>,
    {
        for attempt in 0..2 {
            let cached = self
                .doq_pool
                .get(&key)
                .filter(|(_, session)| session.connection.close_reason().is_none());
            let (cell, session, reused) = if let Some((cell, session)) = cached {
                (cell, session, true)
            } else {
                if let Some((cell, _)) = self.doq_pool.get(&key) {
                    self.doq_pool.remove_if(&key, &cell);
                }
                let (cell, session) = self.doq_pool.get_or_try_init(key.clone(), &connect).await?;
                (cell, session, false)
            };
            let result = if reused {
                match tokio::time::timeout(reuse_timeout, doq_exchange(&session.connection, query))
                    .await
                {
                    Ok(result) => result,
                    Err(_) => Err(anyhow::anyhow!(
                        "pooled DoQ session timed out after {reuse_timeout:?}"
                    )),
                }
            } else {
                doq_exchange(&session.connection, query).await
            };
            match result {
                Ok(response) => return Ok(response),
                Err(error) => {
                    self.doq_pool.remove_if(&key, &cell);
                    if attempt == 0 {
                        debug!(%error, "DoQ exchange failed; replacing session once");
                    } else {
                        return Err(error);
                    }
                }
            }
        }
        unreachable!("DoQ retry loop always returns")
    }

    pub(in crate::runtime::dns) async fn bootstrap_endpoint_addresses(
        &self,
        host: &str,
        port: u16,
    ) -> ResolvedAddresses {
        let host = normalize_name(host);
        if let Ok(ip) = host.parse::<IpAddr>() {
            return ResolvedAddresses::resolved((self.cfg.ipv6 || ip.is_ipv4()).then_some(ip));
        }
        if let Some(ips) = self.cfg.static_hosts.get(&host)
            && let Some(addresses) = usable_endpoint_addresses(ips.iter().copied(), self.cfg.ipv6)
        {
            return addresses;
        }
        if self.cfg.read_etc_hosts
            && let Some(addresses) =
                usable_endpoint_addresses(lookup_etc_hosts(&host).await, self.cfg.ipv6)
        {
            return addresses;
        }
        if let Some(servers) = domain_servers_for(&self.cfg.domain_servers, &host)
            && let Some(addresses) = self
                .bootstrap_address_tier(servers.iter().copied(), &host, self.cfg.ipv6)
                .await
        {
            return addresses;
        }
        if let Some(addresses) = self
            .bootstrap_address_tier(self.cfg.servers.iter().copied(), &host, self.cfg.ipv6)
            .await
        {
            return addresses;
        }
        if let Some(binding) = self.cfg.diagnostic_interface {
            return self
                .resolve_system_bound(&host, self.cfg.ipv6, binding)
                .await
                .ok()
                .and_then(|addresses| usable_endpoint_addresses(addresses, self.cfg.ipv6))
                .unwrap_or_else(|| ResolvedAddresses::resolved([]));
        }
        if self.cfg.capture_dns.is_some() {
            return self
                .system_addresses(&host, self.cfg.ipv6)
                .await
                .ok()
                .and_then(|answer| usable_endpoint_addresses(answer.ips, self.cfg.ipv6))
                .unwrap_or_else(|| ResolvedAddresses::resolved([]));
        }
        let addresses = tokio::net::lookup_host((host.as_str(), port))
            .await
            .ok()
            .and_then(|addresses| {
                usable_endpoint_addresses(addresses.map(|address| address.ip()), self.cfg.ipv6)
            });
        addresses.unwrap_or_else(|| ResolvedAddresses::resolved(std::iter::empty()))
    }
}
