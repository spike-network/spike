//! On-demand group and policy probe tests.

use super::super::*;

impl PolicyEngine {
    /// Probe every configured member in a group, or one named member.
    ///
    /// Nested group members are expanded to leaf policies so a parent group
    /// "Test all" (e.g. Netflix → SG → FCLD/OIXC/…) measures the same leaves
    /// that appear on child group panels. Leaves on the current selection
    /// path are probed first so the active choice reports soonest.
    pub async fn test_group(
        self: &Arc<Self>,
        group: &str,
        member: Option<&str>,
        resolver: Option<Arc<DnsResolver>>,
    ) -> Result<Vec<GroupProbeResult>> {
        let group = Arc::new(
            self.table
                .find_group(group)
                .cloned()
                .with_context(|| format!("unknown group `{group}`"))?,
        );
        let testing_all = member.is_none();
        let configured =
            if let Some(member) = member {
                vec![self.table.group_member(&group, member).with_context(|| {
                    format!("`{member}` is not a member of group `{}`", group.name)
                })?]
            } else {
                let mut members = group.members.clone();
                if let Some(default) = &group.default_member
                    && !members.iter().any(|member| member == default)
                {
                    members.push(default.clone());
                }
                members
            };
        let leaves = self.expand_group_probe_targets(&group, configured).await?;
        if leaves.is_empty() {
            bail!("group `{}` has no members", group.name);
        }

        let coverage = ProbeBatchCoverage::from_targets(&leaves);
        let selection = self.current_selection_path(&group).await;
        let results = self
            .probe_leaves_pooled(&group, leaves, &selection, resolver, None)
            .await?;

        if testing_all {
            self.finalize_probe_batch(group.as_ref(), &coverage).await;
        }

        Ok(results)
    }

    pub fn prepare_editor_tailscale_authorization(
        self: &Arc<Self>,
        name: &str,
        resolver: Arc<DnsResolver>,
    ) -> Result<crate::runtime::outbound::tailscale::authorization::DraftAuthorization> {
        ensure!(
            self.editor_storage_lease().is_some(),
            "Draft authorization requires a private engine"
        );
        let leaf = self
            .table
            .find_leaf(name)
            .context("Draft authorization target is not a leaf")?;
        let Outbound::Tailscale(config) = &leaf.outbound else {
            bail!("Draft authorization requires a Tailscale leaf");
        };
        ensure!(
            leaf.shadow_tls.is_none(),
            "Draft Tailscale authorization cannot use ShadowTLS"
        );
        let underlying = leaf.underlying.as_deref().filter(|name| *name != "DIRECT");
        let control = self.tailscale_control_dial(name, config, underlying);
        let derp = underlying.map(|underlying| {
            let engine = Arc::downgrade(self);
            let underlying = underlying.to_string();
            let chain = vec![name.to_string()];
            Arc::new(move |host: String, port: u16| {
                let engine = engine.clone();
                let underlying = underlying.clone();
                let chain = chain.clone();
                let resolver = Arc::clone(&resolver);
                Box::pin(async move {
                    engine
                        .upgrade()
                        .context("Draft policy engine stopped")?
                        .dial_chained(&underlying, &host, port, chain, Some(resolver))
                        .await
                })
                    as std::pin::Pin<
                        Box<dyn std::future::Future<Output = Result<AnyStream>> + Send + 'static>,
                    >
            }) as crate::runtime::outbound::tailscale::UnderlyingDial
        });
        crate::runtime::outbound::tailscale::authorization::DraftAuthorization::new(
            Arc::clone(config),
            self.directories.clone(),
            leaf.physical_dial_options(self.dial_options()),
            derp,
            control,
        )
    }

    /// Use the ordinary protocol probe for one private editor leaf.
    pub async fn test_editor_leaf(
        self: &Arc<Self>,
        name: &str,
        resolver: Arc<DnsResolver>,
    ) -> Result<GroupProbeResult> {
        ensure!(
            self.editor_storage_lease().is_some(),
            "Editor protocol test requires a private engine"
        );
        ensure!(
            self.table.find_leaf(name).is_some(),
            "Editor target is not a leaf"
        );
        let mut ordinal = 0usize;
        let group_name = loop {
            let candidate = format!("__spike_editor_probe_{ordinal}");
            if !self.table.has_policy(&candidate) {
                break candidate;
            }
            ordinal += 1;
        };
        // An ephemeral group supplies the existing probe path and semantics;
        // it is never inserted into the source or private policy table.
        let group = Arc::new(crate::runtime::policy::group_def_from_parsed(
            &group_name,
            &crate::profile::ParsedGroup {
                type_name: "select".into(),
                members: vec![name.to_string()],
                params: Default::default(),
                ordered_params: Vec::new(),
            },
            &[name.to_string()],
        )?);
        let targets = self
            .expand_group_probe_targets(&group, vec![name.to_string()])
            .await?;
        ensure!(
            targets.len() == 1,
            "Editor target did not resolve to one leaf"
        );
        let mut results = self
            .probe_leaves_pooled(&group, targets, &[], Some(resolver), None)
            .await?;
        ensure!(results.len() == 1, "Editor probe returned no result");
        Ok(results.remove(0))
    }

    /// Probe named leaves or groups with an explicit HTTP URL.
    pub(crate) async fn test_policies(
        self: &Arc<Self>,
        names: &[String],
        url: &str,
        resolver: Option<Arc<DnsResolver>>,
    ) -> Result<Vec<GroupProbeResult>> {
        ensure!(
            names.len() <= 16,
            "at most 16 policies can be tested at once"
        );
        self.probe_policies(names, url, resolver).await
    }

    pub(crate) async fn test_all_policies(
        self: &Arc<Self>,
        url: &str,
        resolver: Option<Arc<DnsResolver>>,
    ) -> Result<Vec<GroupProbeResult>> {
        let mut names = self.table.leaf_names().cloned().collect::<Vec<_>>();
        names.sort_by(|left, right| {
            left.to_ascii_lowercase()
                .cmp(&right.to_ascii_lowercase())
                .then_with(|| left.cmp(right))
        });
        if names.is_empty() {
            return Ok(Vec::new());
        }
        self.probe_policies(&names, url, resolver).await
    }

    pub(crate) async fn test_policy_udp(
        self: &Arc<Self>,
        name: &str,
        resolver: Option<Arc<DnsResolver>>,
    ) -> Result<(String, GroupUdpProbeResult)> {
        self.test_policy_udp_at_port(name, resolver, 53).await
    }

    pub(crate) async fn test_policy_nat_type(
        self: &Arc<Self>,
        name: &str,
        server: &str,
        server_port: u16,
        resolver: Option<Arc<DnsResolver>>,
    ) -> Result<(String, StunProbeResult)> {
        let name = name.trim();
        ensure!(!name.is_empty(), "policy name is required");
        ensure!(
            self.table.find_leaf(name).is_some() || self.table.find_group(name).is_some(),
            "unknown policy `{name}`"
        );
        let resolved = self
            .resolve_datagram_leaf_with_resolver(name, server, resolver.clone())
            .await?;
        if let Some(error) = super::test_capability::unsupported_policy_test(
            &resolved.leaf_name,
            &resolved.leaf,
            super::PolicyTestKind::NatType,
            None,
        ) {
            return Err(error.into());
        }
        let probe_timeout = probe_timeout(&resolved.leaf, self.table.test_timeout);
        let leaf_name = resolved.leaf_name;
        let outcome = timeout(
            probe_timeout.saturating_mul(5).min(Duration::from_secs(15)),
            ProbeAdmission::new(&self.probe_permits).run(async {
                let datagram = self
                    .open_leaf_probe_datagram(
                        &leaf_name,
                        resolved.leaf,
                        vec![leaf_name.clone()],
                        probe_timeout,
                        self.dial_options(),
                        resolver,
                    )
                    .await?;
                Ok::<_, anyhow::Error>(
                    probe_nat_behavior(datagram, server, server_port, probe_timeout).await,
                )
            }),
        )
        .await;
        let result = match outcome {
            Ok(Ok(result)) => result,
            Ok(Err(error)) => StunProbeResult {
                mapped_address: None,
                mapping_behavior: None,
                filtering_behavior: None,
                rfc5780_supported: false,
                latency_ms: None,
                error: Some(probe_error_detail(&error)),
            },
            Err(_) => StunProbeResult {
                mapped_address: None,
                mapping_behavior: None,
                filtering_behavior: None,
                rfc5780_supported: false,
                latency_ms: None,
                error: Some("STUN probe timeout".into()),
            },
        };
        Ok((leaf_name, result))
    }

    pub(in crate::runtime::group) async fn test_policy_udp_at_port(
        self: &Arc<Self>,
        name: &str,
        resolver: Option<Arc<DnsResolver>>,
        server_port: u16,
    ) -> Result<(String, GroupUdpProbeResult)> {
        let name = name.trim();
        ensure!(!name.is_empty(), "policy name is required");
        ensure!(
            self.table.find_leaf(name).is_some() || self.table.find_group(name).is_some(),
            "unknown policy `{name}`"
        );
        let configured_target = self.table.configured_udp_test_target(name);
        let probe_host = configured_target
            .map(|target| target.server.to_string())
            .unwrap_or_else(|| "0.0.0.0".into());
        let resolved = self
            .resolve_datagram_leaf_with_resolver(name, &probe_host, resolver.clone())
            .await?;
        let target = self
            .table
            .effective_udp_test_target(&resolved.leaf)
            .cloned()
            .context("UDP test target is not configured; set proxy-test-udp or leaf test-udp")?;
        if let Some(error) = super::test_capability::unsupported_policy_test(
            &resolved.leaf_name,
            &resolved.leaf,
            super::PolicyTestKind::UdpRelay,
            Some(IpAddr::V4(target.server)),
        ) {
            return Err(error.into());
        }
        let probe_timeout = probe_timeout(&resolved.leaf, self.table.test_timeout);
        let leaf_name = resolved.leaf_name;
        let started = Instant::now();
        let outcome = timeout(
            probe_timeout,
            ProbeAdmission::new(&self.probe_permits).run(self.probe_udp_resolved_policy(
                &leaf_name,
                resolved.leaf,
                &target,
                server_port,
                probe_timeout,
                resolver,
            )),
        )
        .await;
        let elapsed_ms = started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
        let result = match outcome {
            Ok(Ok(latency_ms)) => GroupUdpProbeResult {
                ok: true,
                latency_ms: Some(latency_ms),
                error: None,
            },
            Ok(Err(error)) => GroupUdpProbeResult {
                ok: false,
                latency_ms: Some(elapsed_ms),
                error: Some(probe_error_detail(&error)),
            },
            Err(_) => GroupUdpProbeResult {
                ok: false,
                latency_ms: Some(elapsed_ms),
                error: Some("UDP probe timeout".into()),
            },
        };
        Ok((leaf_name, result))
    }

    pub(crate) async fn test_policy_external_ip(
        self: &Arc<Self>,
        name: &str,
        url: &str,
        resolver: Arc<DnsResolver>,
    ) -> Result<ExternalIpProbeResult> {
        let name = name.trim();
        ensure!(!name.is_empty(), "policy name is required");
        ensure!(
            self.table.find_leaf(name).is_some() || self.table.find_group(name).is_some(),
            "unknown policy `{name}`"
        );
        parse_http_url_ex(url).context("target must be an absolute http or https URL")?;
        self.ensure_policy_test_supported(name, super::PolicyTestKind::ExternalIp)
            .await?;
        let started = Instant::now();
        let outcome = timeout(
            self.table.test_timeout,
            ProbeAdmission::new(&self.probe_permits)
                .run(self.fetch_policy_external_ip(name, url, resolver)),
        )
        .await;
        let elapsed_ms = started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
        Ok(match outcome {
            Ok(Ok((ip, latency_ms))) => ExternalIpProbeResult {
                ip: Some(ip),
                latency_ms: Some(latency_ms),
                error: None,
            },
            Ok(Err(error)) => ExternalIpProbeResult {
                ip: None,
                latency_ms: Some(elapsed_ms),
                error: Some(probe_error_detail(&error)),
            },
            Err(_) => ExternalIpProbeResult {
                ip: None,
                latency_ms: Some(elapsed_ms),
                error: Some("external IP probe timeout".into()),
            },
        })
    }

    async fn probe_policies(
        self: &Arc<Self>,
        names: &[String],
        url: &str,
        resolver: Option<Arc<DnsResolver>>,
    ) -> Result<Vec<GroupProbeResult>> {
        ensure!(!names.is_empty(), "policy_names is required");
        parse_http_url_ex(url).context("url must be an absolute http or https URL")?;
        let mut unique = HashSet::new();
        for name in names {
            let name = name.trim();
            ensure!(!name.is_empty(), "policy names must be non-empty");
            ensure!(unique.insert(name.to_string()), "duplicate policy `{name}`");
            if self.table.find_leaf(name).is_none() && self.table.find_group(name).is_none() {
                bail!("unknown policy `{name}`");
            }
        }
        use futures_util::{StreamExt, stream};

        let work = names
            .iter()
            .enumerate()
            .map(|(index, name)| (index, name.trim().to_string()))
            .collect::<Vec<_>>();
        let mut results = stream::iter(work)
            .map(|(index, name)| {
                let resolver = resolver.clone();
                async move {
                    let probed = timeout(self.table.test_timeout, async {
                        ProbeAdmission::new(&self.probe_permits)
                            .run(self.probe_policy_url(&name, url, resolver))
                            .await
                    })
                    .await;
                    let result = match probed {
                        Ok(Ok(latency_ms)) => GroupProbeResult {
                            member: name.clone(),
                            paths: Vec::new(),
                            underlying: None,
                            ok: true,
                            latency_ms: Some(latency_ms),
                            error: None,
                            udp: None,
                        },
                        Ok(Err(error)) => GroupProbeResult {
                            member: name.clone(),
                            paths: Vec::new(),
                            underlying: None,
                            ok: false,
                            latency_ms: None,
                            error: Some(error.to_string()),
                            udp: None,
                        },
                        Err(_) => GroupProbeResult {
                            member: name,
                            paths: Vec::new(),
                            underlying: None,
                            ok: false,
                            latency_ms: None,
                            error: Some("probe timeout".into()),
                            udp: None,
                        },
                    };
                    (index, result)
                }
            })
            .buffer_unordered(names.len().min(16))
            .collect::<Vec<_>>()
            .await;
        results.sort_unstable_by_key(|(index, _)| *index);
        Ok(results.into_iter().map(|(_, result)| result).collect())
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
}
