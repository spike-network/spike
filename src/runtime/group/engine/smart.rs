//! Smart group dial racing and stream feedback loop.

use super::super::*;

impl PolicyEngine {
    pub(in crate::runtime::group) async fn smart_backup_delay(
        &self,
        group: &GroupDef,
        primary: &str,
        target_host: &str,
    ) -> Duration {
        let state = self.state.read().await;
        // The fastest successful record is the destination's preferred member;
        // its delay sets the interval only when that member is dialled first.
        let site_key = smart_site_key(&group.name, target_host, "TCP");
        let now = Instant::now();
        let (avoided, active): (Vec<&String>, Vec<&String>) = if group.kind.honors_avoidance() {
            group
                .members
                .iter()
                .partition(|member| state.is_avoided(member))
        } else {
            (Vec::new(), group.members.iter().collect())
        };
        let candidates = if active.is_empty() { avoided } else { active };
        let site_delay = candidates
            .into_iter()
            .filter_map(|member| state.smart_site(&site_key, member, now))
            .filter(|record| record.success)
            .filter_map(|record| record.delay_ms.map(|delay| (record, delay)))
            .min_by_key(|(_, delay)| *delay)
            .filter(|(record, _)| record.member == primary)
            .map(|(_, delay)| delay as f64);
        let primary_delay = state
            .member_health(&group.name, primary)
            .and_then(|health| health.first_data_delay_ms);
        smart_backup_interval(site_delay, primary_delay)
    }

    pub(in crate::runtime::group) async fn dial_smart(
        self: &Arc<Self>,
        group: &GroupDef,
        target_host: &str,
        target_port: u16,
        chain: Vec<String>,
        dial_context: DialContext,
    ) -> Result<AnyStream> {
        use tokio::task::JoinSet;

        let order = self.smart_dial_order(group, target_host, "TCP").await;
        let mut pending = order.into_iter();
        let primary = pending
            .next()
            .with_context(|| format!("smart group `{}` has no members", group.name))?;
        let backup_delay = self.smart_backup_delay(group, &primary, target_host).await;
        let mut attempts = JoinSet::new();
        let request = SmartDialRequest {
            target_host,
            target_port,
            chain: &chain,
            attempt_timeout: self.dial_opts.timeout,
            dial_context: &dial_context,
        };
        self.spawn_smart_dial(&mut attempts, primary, &request);
        let mut backups = SmartBackupTimer::new(backup_delay);
        let mut last_error = None;

        loop {
            tokio::select! {
                attempt = attempts.join_next(), if !attempts.is_empty() => {
                    let Some(attempt) = attempt else { continue; };
                    let (member, elapsed, result, mut telemetry) =
                        attempt.context("smart connector task failed")?;
                    match result {
                        Ok(stream) => {
                            // Losers are aborted, not awaited, so the winner
                            // is returned without waiting for them to unwind.
                            attempts.abort_all();
                            self.record_smart_handshake_success(
                                &group.name,
                                &member,
                                elapsed,
                            ).await;
                            debug!(
                                group = %group.name,
                                %member,
                                handshake_ms = elapsed.as_millis(),
                                "smart group connector selected"
                            );
                            return Ok(self.observe_smart_stream(
                                stream,
                                &group.name,
                                &member,
                                target_host,
                                "TCP",
                                telemetry,
                            ));
                        }
                        Err(error) => {
                            debug!(group = %group.name, %member, error = %error, "smart connector failed");
                            self.record_smart_dial_failure(
                                &group.name,
                                &member,
                                target_host,
                                "TCP",
                                &error,
                            ).await;
                            self.record_smart_tcp_retransmission(
                                &group.name,
                                &member,
                                telemetry.observe(),
                            ).await;
                            last_error = Some(error);
                            if let Some(next) = pending.next() {
                                self.spawn_smart_dial(&mut attempts, next, &request);
                            }
                        }
                    }
                }
                _ = backups.tick(), if !pending.as_slice().is_empty() => {
                    if let Some(next) = pending.next() {
                        debug!(group = %group.name, %next, "start smart group backup connector");
                        self.spawn_smart_dial(&mut attempts, next, &request);
                    }
                }
            }

            if attempts.is_empty() {
                if let Some(next) = pending.next() {
                    self.spawn_smart_dial(&mut attempts, next, &request);
                } else {
                    return Err(last_error
                        .unwrap_or_else(|| anyhow::anyhow!("smart group has no usable members")))
                    .with_context(|| format!("smart group `{}`", group.name));
                }
            }
        }
    }

    pub(in crate::runtime::group) async fn dial_http_smart(
        self: &Arc<Self>,
        group: &GroupDef,
        target_host: &str,
        target_port: u16,
        chain: Vec<String>,
        dial_context: DialContext,
    ) -> Result<HttpDial> {
        use tokio::task::JoinSet;

        let order = self.smart_dial_order(group, target_host, "TCP").await;
        let mut pending = order.into_iter();
        let primary = pending
            .next()
            .with_context(|| format!("smart group `{}` has no members", group.name))?;
        let backup_delay = self.smart_backup_delay(group, &primary, target_host).await;
        let mut attempts = JoinSet::new();
        let request = SmartDialRequest {
            target_host,
            target_port,
            chain: &chain,
            attempt_timeout: self.dial_opts.timeout,
            dial_context: &dial_context,
        };
        self.spawn_smart_http_dial(&mut attempts, primary, &request);
        let mut backups = SmartBackupTimer::new(backup_delay);
        let mut last_error = None;

        loop {
            tokio::select! {
                attempt = attempts.join_next(), if !attempts.is_empty() => {
                    let Some(attempt) = attempt else { continue; };
                    let (member, elapsed, result, mut telemetry) =
                        attempt.context("smart HTTP connector task failed")?;
                    match result {
                        Ok(mut dial) => {
                            // Losers are aborted, not awaited, so the winner
                            // is returned without waiting for them to unwind.
                            attempts.abort_all();
                            self.record_smart_handshake_success(
                                &group.name,
                                &member,
                                elapsed,
                            ).await;
                            dial.stream = self.observe_smart_stream(
                                dial.stream,
                                &group.name,
                                &member,
                                target_host,
                                "TCP",
                                telemetry,
                            );
                            return Ok(dial);
                        }
                        Err(error) => {
                            self.record_smart_dial_failure(
                                &group.name,
                                &member,
                                target_host,
                                "TCP",
                                &error,
                            ).await;
                            self.record_smart_tcp_retransmission(
                                &group.name,
                                &member,
                                telemetry.observe(),
                            ).await;
                            last_error = Some(error);
                            if let Some(next) = pending.next() {
                                self.spawn_smart_http_dial(&mut attempts, next, &request);
                            }
                        }
                    }
                }
                _ = backups.tick(), if !pending.as_slice().is_empty() => {
                    if let Some(next) = pending.next() {
                        self.spawn_smart_http_dial(&mut attempts, next, &request);
                    }
                }
            }

            if attempts.is_empty() {
                if let Some(next) = pending.next() {
                    self.spawn_smart_http_dial(&mut attempts, next, &request);
                } else {
                    return Err(last_error
                        .unwrap_or_else(|| anyhow::anyhow!("smart group has no usable members")))
                    .with_context(|| format!("smart group `{}`", group.name));
                }
            }
        }
    }

    pub(in crate::runtime::group) async fn record_smart_handshake_success(
        &self,
        group: &str,
        member: &str,
        elapsed: Duration,
    ) {
        let now = Instant::now();
        let mut state = self.state.write().await;
        let health = state.member_health_or_default(group, member);
        let route_changed = !health.alive;
        health.alive = true;
        health.checked_at = Some(now);
        health.handshake_ms = Some(ewma(
            health.handshake_ms,
            elapsed.as_secs_f64() * 1_000.0,
            0.2,
        ));
        health.use_score = health.decayed_use_score(now) + 1.0;
        health.use_score_updated_at = Some(now);
        state.set_smart_last_selected(group, member);
        drop(state);
        self.mark_group_runtime_dirty();
        if route_changed {
            self.bump_policy_generation(group);
        }
    }

    pub(crate) async fn record_smart_first_rx(
        &self,
        group: &str,
        member: &str,
        target_host: &str,
        protocol: &str,
        delay: Duration,
    ) {
        let now = Instant::now();
        let delay_ms = delay.as_secs_f64() * 1_000.0;
        let mut state = self.state.write().await;
        state.prune_expired_smart_sites_if_due(now);
        let health = state.member_health_or_default(group, member);
        let route_changed = !health.alive;
        health.alive = true;
        health.fail_streak = 0;
        health.checked_at = Some(now);
        health.first_data_delay_ms = Some(ewma(health.first_data_delay_ms, delay_ms, 0.2));
        health.packet_loss_avg *= 0.5;
        if protocol.eq_ignore_ascii_case("UDP") {
            health.use_score = health.decayed_use_score(now) + 1.0;
            health.use_score_updated_at = Some(now);
            state.set_smart_last_selected(group, member);
        }
        let site_key = smart_site_key(group, target_host, protocol);
        if !state.smart_transfer_demoted(&site_key, member, now) {
            state.insert_smart_site(
                site_key,
                SmartSiteRecord {
                    member: member.to_string(),
                    success: true,
                    delay_ms: Some(delay.as_millis().min(u128::from(u64::MAX)) as u64),
                    recorded_at: now,
                },
            );
        }
        drop(state);
        self.mark_group_runtime_dirty();
        if route_changed {
            self.bump_policy_generation(group);
        }
    }

    pub(crate) async fn record_smart_failure(
        &self,
        group: &str,
        member: &str,
        target_host: &str,
        protocol: &str,
    ) {
        let now = Instant::now();
        let mut state = self.state.write().await;
        state.prune_expired_smart_sites_if_due(now);
        let health = state.member_health_or_default(group, member);
        let route_changed = health.alive;
        health.alive = false;
        health.fail_streak = health.fail_streak.saturating_add(1);
        health.checked_at = Some(now);
        if health.first_data_delay_ms.is_none() {
            health.first_data_delay_ms = Some(10_000.0);
        }
        let failure_weight =
            (0.2 * 2_f64.powi((health.fail_streak.saturating_sub(1)).min(2) as i32)).min(0.8);
        health.packet_loss_avg += (1.0 - health.packet_loss_avg) * failure_weight;
        state.insert_smart_site(
            smart_site_key(group, target_host, protocol),
            SmartSiteRecord {
                member: member.to_string(),
                success: false,
                delay_ms: None,
                recorded_at: now,
            },
        );
        drop(state);
        self.mark_group_runtime_dirty();
        if route_changed {
            self.bump_policy_generation(group);
        }
    }

    pub(in crate::runtime::group) async fn record_smart_dial_failure(
        &self,
        group: &str,
        member: &str,
        target_host: &str,
        protocol: &str,
        error: &anyhow::Error,
    ) {
        if !outbound::is_target_dial_rejection(error) {
            self.record_smart_failure(group, member, target_host, protocol)
                .await;
        }
    }

    pub(crate) async fn record_smart_tcp_retransmission(
        &self,
        group: &str,
        member: &str,
        observation: TcpRetransmissionObservation,
    ) {
        let mut state = self.state.write().await;
        let health = state.member_health_or_default(group, member);
        health.tcp_retransmission_source = observation.source;
        self.metrics
            .observe_smart_tcp_retransmission(observation.source, observation.sample);
        let Some(sample) = observation.sample else {
            drop(state);
            self.mark_group_runtime_dirty();
            return;
        };
        health.tcp_retransmission_avg =
            Some(ewma(health.tcp_retransmission_avg, sample.ratio, 0.2));
        health.tcp_retransmission_samples = health.tcp_retransmission_samples.saturating_add(1);
        health.tcp_retransmitted_segments = health
            .tcp_retransmitted_segments
            .saturating_add(sample.retransmitted_segments);
        health.tcp_segments_out = health.tcp_segments_out.saturating_add(sample.segments_out);
        drop(state);
        self.mark_group_runtime_dirty();
    }

    pub(in crate::runtime::group) fn observe_smart_stream(
        self: &Arc<Self>,
        stream: AnyStream,
        group: &str,
        member: &str,
        target_host: &str,
        protocol: &'static str,
        telemetry: TcpRetransmissionTelemetry,
    ) -> AnyStream {
        self.start_smart_feedback_worker();
        let route = stream.outbound_route_parts();
        let mut observed = AnyStream::new(SmartObservedStream {
            inner: stream,
            feedback: self.smart_feedback_tx.clone(),
            group: group.to_string(),
            member: member.to_string(),
            target_host: target_host.to_string(),
            protocol,
            connected_at: Instant::now(),
            client_wrote: false,
            first_write_at: None,
            silent_deadline: None,
            feedback_reported: false,
            telemetry: Some(telemetry),
            transfer: SmartTransferMeter::default(),
        });
        if let Some((policy_chain, node)) = route {
            observed.set_outbound_route(policy_chain, node);
        }
        observed
    }

    pub(in crate::runtime::group) fn start_smart_feedback_worker(self: &Arc<Self>) {
        let Ok(_runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let receiver = self
            .smart_feedback_rx
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        let Some(mut receiver) = receiver else {
            return;
        };
        let engine = Arc::downgrade(self);
        let worker = crate::runtime::dns::spawn_connector_task(async move {
            while let Some(feedback) = receiver.recv().await {
                let Some(engine) = engine.upgrade() else {
                    break;
                };
                engine.apply_smart_stream_feedback(feedback).await;
            }
        });
        *self
            .smart_feedback_worker
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(worker);
    }

    pub(in crate::runtime::group) async fn apply_smart_stream_feedback(
        &self,
        feedback: SmartStreamFeedback,
    ) {
        match feedback {
            SmartStreamFeedback::Success {
                group,
                member,
                target_host,
                protocol,
                delay,
                retransmission,
            } => {
                self.record_smart_first_rx(&group, &member, &target_host, protocol, delay)
                    .await;
                if let Some(observation) = retransmission {
                    self.record_smart_tcp_retransmission(&group, &member, observation)
                        .await;
                }
            }
            SmartStreamFeedback::Failure {
                group,
                member,
                target_host,
                protocol,
                retransmission,
            } => {
                self.record_smart_failure(&group, &member, &target_host, protocol)
                    .await;
                if let Some(observation) = retransmission {
                    self.record_smart_tcp_retransmission(&group, &member, observation)
                        .await;
                }
            }
            SmartStreamFeedback::Transfer {
                group,
                member,
                target_host,
                protocol,
                elapsed,
            } => {
                self.record_smart_transfer(&group, &member, &target_host, protocol, elapsed)
                    .await;
            }
        }
    }

    /// Judges a burst's first-MiB time against the destination's baseline; a
    /// member that keeps being slow there is demoted for new connections.
    pub(crate) async fn record_smart_transfer(
        &self,
        group: &str,
        member: &str,
        target_host: &str,
        protocol: &str,
        elapsed: Duration,
    ) {
        let now = Instant::now();
        let site_key = smart_site_key(group, target_host, protocol);
        let mut state = self.state.write().await;
        state.prune_expired_smart_sites_if_due(now);
        let judgement = state.judge_smart_transfer(&site_key, member, elapsed, now);
        drop(state);
        let elapsed_ms = elapsed.as_millis();
        let baseline_ms = judgement.baseline_ms.unwrap_or(0);
        debug!(
            group,
            member,
            target_host,
            elapsed_ms,
            baseline_ms,
            verdict = ?judgement.verdict,
            "smart group transfer time"
        );
        let reason = || {
            format!(
                "1 MiB in {:.1} s via {member}, the site has done it in {:.1} s",
                elapsed.as_secs_f64(),
                baseline_ms as f64 / 1_000.0
            )
        };
        match judgement.verdict {
            SmartTransferVerdict::MemberSlow => tracing::info!(
                "Smart group {group}: {member} keeps being slow for {target_host} ({}), new connections to the site will use another policy",
                reason()
            ),
            SmartTransferVerdict::SiteSlow => tracing::info!(
                "Smart group {group}: {target_host} is slow through {member} as well ({}), the site is taken to be slow",
                reason()
            ),
            SmartTransferVerdict::Normal | SmartTransferVerdict::Slow => {}
        }
        if judgement.records_changed {
            self.mark_group_runtime_dirty();
        }
    }
}
