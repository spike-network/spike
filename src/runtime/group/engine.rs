mod leaf_dial;
mod lifecycle;
mod probe_exec;
mod probing;
mod selection;
mod session_adoption;
mod smart;
mod testing;
mod udp;

pub use probe_exec::http_probe_once;
#[cfg(test)]
pub(super) use probe_exec::probe_udp_policy_at_port;

/// Engine that resolves policies (including groups) at dial time.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct ActiveRouteRetestSummary {
    pub examined: usize,
    pub pending: usize,
    pub unaffected: usize,
    pub unchanged: usize,
    pub kill_requested: usize,
    pub indeterminate: usize,
}

/// How a request changes the set of policies automatic groups avoid.
pub use super::state::PolicyAvoidanceAction;

pub(crate) type BoxPolicyDatagramFuture<'a> = std::pin::Pin<
    Box<
        dyn std::future::Future<Output = Result<crate::runtime::transport::PolicyDatagram>>
            + Send
            + 'a,
    >,
>;

pub(crate) struct PolicyDatagramOpenParams {
    pub(crate) chain: Vec<String>,
    pub(crate) idle_timeout: Duration,
    pub(crate) dial_options: outbound::DialOptions,
    pub(crate) probe_resolver: Option<Arc<DnsResolver>>,
}

pub(crate) trait PolicyDatagramOpener: Send + Sync {
    fn open_policy_datagram<'a>(
        &'a self,
        engine: &'a Arc<PolicyEngine>,
        policy: &'a str,
        target_host: &'a str,
        params: PolicyDatagramOpenParams,
    ) -> BoxPolicyDatagramFuture<'a>;

    fn open_leaf_probe_datagram<'a>(
        &'a self,
        engine: &'a Arc<PolicyEngine>,
        leaf_name: &'a str,
        leaf: LeafPolicy,
        params: PolicyDatagramOpenParams,
    ) -> BoxPolicyDatagramFuture<'a>;
}

pub(crate) trait RuntimePolicyRouter: Send + Sync {
    fn match_policy_with_resolved(
        &self,
        meta: &crate::runtime::network::RequestMeta,
        resolved: ResolvedAddresses,
    ) -> Option<(String, ResolvedAddresses)>;

    fn dynamic_route_target(
        &self,
    ) -> Option<std::sync::Weak<dyn crate::runtime::network::DynamicRouteTarget>>;
}

impl crate::runtime::dns::EditorPhysicalEngine for Arc<PolicyEngine> {
    fn engine_identity(&self) -> usize {
        Arc::as_ptr(self) as usize
    }

    fn physical_interface(&self) -> Option<spike_transport::InterfaceBinding> {
        self.dial_options().interface
    }
}

pub struct PolicyEngine {
    pub(in crate::runtime::group) table: PolicyTable,
    pub(in crate::runtime::group) history: history::HistoryIdentities,
    pub(in crate::runtime::group) state: RwLock<GroupRuntimeState>,
    /// Serialize multi-step finalization with health writes and invalidation.
    /// Never held while performing a probe.
    pub(in crate::runtime::group) probe_finalization_gate: RwLock<()>,
    pub(in crate::runtime::group) probe_flights: Arc<StdMutex<HashMap<String, Arc<ProbeFlight>>>>,
    pub(in crate::runtime::group) probe_permits: Arc<tokio::sync::Semaphore>,
    pub(in crate::runtime::group) probe_owners: HashMap<(String, ProbeRouteIdentity), Vec<String>>,
    pub(in crate::runtime::group) probe_projection: ProjectionPlan,
    pub(in crate::runtime::group) smart_feedback_tx: tokio::sync::mpsc::Sender<SmartStreamFeedback>,
    pub(in crate::runtime::group) smart_feedback_rx:
        StdMutex<Option<tokio::sync::mpsc::Receiver<SmartStreamFeedback>>>,
    pub(in crate::runtime::group) smart_feedback_worker:
        StdMutex<Option<tokio::task::JoinHandle<()>>>,
    pub(in crate::runtime::group) empty_group_warnings: StdMutex<HashSet<String>>,
    pub(in crate::runtime::group) cyclic_group_warnings: StdMutex<HashSet<String>>,
    #[cfg(test)]
    pub(in crate::runtime::group) probe_batch_test_hook: StdMutex<Option<Arc<ProbeBatchTestHook>>>,
    pub(in crate::runtime::group) policy_generations: HashMap<String, AtomicU64>,
    pub(in crate::runtime::group) group_dependents: HashMap<String, Vec<String>>,
    pub(in crate::runtime::group) underlying_dependents: HashMap<String, Vec<String>>,
    pub(in crate::runtime::group) group_runtime_revision: AtomicU64,
    pub(in crate::runtime::group) sticky_clock: AtomicU64,
    pub(in crate::runtime::group) sticky_eviction: StdMutex<StickyEvictionIndex>,
    pub(in crate::runtime::group) dial_opts: outbound::DialOptions,
    pub(in crate::runtime::group) capture_interface: ArcSwapOption<outbound::InterfaceBinding>,
    pub(in crate::runtime::group) udp_policy_not_supported_behaviour:
        UdpPolicyNotSupportedBehaviour,
    pub(in crate::runtime::group) directories: crate::runtime::RuntimeDirectories,
    editor_storage: std::sync::OnceLock<crate::runtime::ProxyEditorStorageLease>,
    pub(in crate::runtime::group) metrics: Arc<RuntimeMetrics>,
    /// Optional live connection table used by explicit active-route retests.
    pub(in crate::runtime::group) connection_log: StdMutex<Option<Arc<ConnectionLog>>>,
    pub(in crate::runtime::group) runtime_router: StdMutex<Option<Arc<dyn RuntimePolicyRouter>>>,
    datagram_opener: StdMutex<Option<Arc<dyn PolicyDatagramOpener>>>,
    /// Routes connections that WireGuard peers open through this node.
    peer_inbound: tokio::sync::watch::Sender<
        Option<Arc<dyn crate::runtime::outbound::wireguard::PeerInboundHandler>>,
    >,
    /// Cancelled once a newer runtime snapshot replaces this engine.
    retired: tokio_util::sync::CancellationToken,
    /// Tunnel sessions taken over from the engine this one replaces,
    /// bound to this engine when its snapshot becomes active.
    pub(in crate::runtime::group) adopted_sessions:
        StdMutex<Vec<super::session_adoption::AdoptedSession>>,
}

impl PolicyEngine {
    pub(crate) fn runtime_metrics(&self) -> Arc<RuntimeMetrics> {
        Arc::clone(&self.metrics)
    }

    /// Bind ownership before a source-built private graph can admit workers.
    /// A lease for another private graph must never authorize this engine.
    pub fn bind_editor_storage(
        &self,
        storage: crate::runtime::ProxyEditorStorageLease,
    ) -> Result<()> {
        storage.verify()?;
        anyhow::ensure!(
            self.runtime_directories() == storage.directories(),
            "Editor storage does not belong to this policy engine"
        );
        self.editor_storage
            .set(storage)
            .map_err(|_| anyhow::anyhow!("Editor storage already configured"))
    }

    pub fn editor_storage_lease(&self) -> Option<&crate::runtime::ProxyEditorStorageLease> {
        self.editor_storage.get()
    }

    pub fn new(table: PolicyTable) -> Arc<Self> {
        Self::with_dial_opts(table, outbound::DialOptions::default())
    }

    pub fn with_dial_opts(table: PolicyTable, dial_opts: outbound::DialOptions) -> Arc<Self> {
        Self::with_dial_opts_and_metrics(table, dial_opts, RuntimeMetrics::new())
    }

    pub(crate) fn with_dial_opts_and_metrics(
        table: PolicyTable,
        dial_opts: outbound::DialOptions,
        metrics: Arc<RuntimeMetrics>,
    ) -> Arc<Self> {
        Self::with_runtime_context(
            table,
            dial_opts,
            metrics,
            crate::runtime::RuntimeDirectories::default(),
        )
    }

    pub(crate) fn with_runtime_context(
        table: PolicyTable,
        dial_opts: outbound::DialOptions,
        metrics: Arc<RuntimeMetrics>,
        directories: crate::runtime::RuntimeDirectories,
    ) -> Arc<Self> {
        let udp_policy_not_supported_behaviour = table.udp_policy_not_supported_behaviour;
        let history_options = dial_opts;
        let capture_interface = dial_opts.interface.map(Arc::new);
        let dial_opts = dial_opts.with_interface(None);
        let PolicyGenerationIndex {
            generations: policy_generations,
            group_dependents,
            underlying_dependents,
        } = policy_generation_index(&table);
        let probe_owners = build_probe_owner_index(&table);
        let probe_projection = ProjectionPlan::new(&table);
        let history = history::HistoryIdentities::new(
            &table,
            history_options,
            probe_owners.keys().map(|(_, route)| route),
        );
        let mut initial_state = GroupRuntimeState::default();
        for group in table
            .group_values()
            .filter(|group| group.kind == GroupKind::Smart)
        {
            initial_state.init_smart_cursor(group.name.clone(), 0);
        }
        let (smart_feedback_tx, smart_feedback_rx) =
            tokio::sync::mpsc::channel(SMART_FEEDBACK_QUEUE_CAPACITY);
        Arc::new(Self {
            table,
            history,
            state: RwLock::new(initial_state),
            probe_finalization_gate: RwLock::new(()),
            probe_flights: Arc::new(StdMutex::new(HashMap::new())),
            probe_permits: Arc::new(tokio::sync::Semaphore::new(GROUP_PROBE_CONCURRENCY)),
            probe_owners,
            probe_projection,
            smart_feedback_tx,
            smart_feedback_rx: StdMutex::new(Some(smart_feedback_rx)),
            smart_feedback_worker: StdMutex::new(None),
            empty_group_warnings: StdMutex::new(HashSet::new()),
            cyclic_group_warnings: StdMutex::new(HashSet::new()),
            #[cfg(test)]
            probe_batch_test_hook: StdMutex::new(None),
            policy_generations,
            group_dependents,
            underlying_dependents,
            group_runtime_revision: AtomicU64::new(0),
            sticky_clock: AtomicU64::new(1),
            sticky_eviction: StdMutex::new(StickyEvictionIndex::default()),
            dial_opts,
            capture_interface: ArcSwapOption::from(capture_interface),
            udp_policy_not_supported_behaviour,
            directories,
            editor_storage: std::sync::OnceLock::new(),
            metrics,
            connection_log: StdMutex::new(None),
            runtime_router: StdMutex::new(None),
            datagram_opener: StdMutex::new(None),
            peer_inbound: tokio::sync::watch::Sender::new(None),
            retired: tokio_util::sync::CancellationToken::new(),
            adopted_sessions: StdMutex::new(Vec::new()),
        })
    }

    pub(crate) fn group_runtime_revision(&self) -> u64 {
        self.group_runtime_revision.load(Ordering::Acquire)
    }

    pub(in crate::runtime::group) fn mark_group_runtime_dirty(&self) {
        self.group_runtime_revision.fetch_add(1, Ordering::Release);
    }

    /// Start every due Smart group probe round without blocking the caller.
    /// Other automatic groups retain their use-triggered `interval` semantics.
    pub(crate) async fn schedule_smart_probes(
        self: &Arc<Self>,
        resolver: Option<Arc<DnsResolver>>,
    ) {
        let groups = self
            .table
            .group_values()
            .filter(|group| group.kind == GroupKind::Smart)
            .cloned()
            .collect::<Vec<_>>();
        for group in groups {
            if !self.group_probe_due(&group).await {
                continue;
            }
            let ProbeFlightRole::Leader(mut flight_guard) = self.begin_probe_flight(&group.name)
            else {
                continue;
            };
            let engine = Arc::clone(self);
            let group = Arc::new(group);
            let resolver = resolver.clone();
            crate::runtime::dns::spawn_connector_task(crate::runtime::dns::inherit_connector_dns(
                async move {
                    let mut stamp = engine.probe_flight_stamp(&group.name).await;
                    if engine.group_probe_due(group.as_ref()).await {
                        stamp = engine.run_probe_batch(group, resolver).await;
                    }
                    flight_guard.complete(stamp);
                },
            ));
        }
    }

    pub async fn group_probe_snapshots(
        &self,
        group: &GroupDef,
    ) -> HashMap<String, GroupProbeSnapshot> {
        let state = self.state.read().await;
        let mut projection = ProbeProjection::new(&self.probe_projection, &state);
        group
            .members
            .iter()
            .filter_map(|member| {
                contextual_member_probe_health(&self.table, group, member, &mut projection)
                    .and_then(|health| health.displayed_test.tcp)
                    .map(|snapshot| (member.clone(), snapshot))
            })
            .collect()
    }

    pub(crate) async fn group_udp_probe_snapshots(
        &self,
        group: &GroupDef,
    ) -> HashMap<String, GroupUdpProbeSnapshot> {
        let state = self.state.read().await;
        let mut projection = ProbeProjection::new(&self.probe_projection, &state);
        group
            .members
            .iter()
            .filter_map(|member| {
                contextual_member_probe_health(&self.table, group, member, &mut projection)
                    .and_then(|health| health.displayed_test.udp)
                    .map(|snapshot| (member.clone(), snapshot))
            })
            .collect()
    }

    /// Attach the runtime connection table (once after engine construction/reload).
    pub(crate) fn attach_connection_log(&self, conn_log: Arc<ConnectionLog>) {
        if let Ok(mut slot) = self.connection_log.lock() {
            *slot = Some(conn_log);
        }
    }

    /// Attach the runtime handler for connections WireGuard peers open
    /// through this node. Sessions started earlier attach once it is set.
    pub(crate) fn attach_peer_inbound(
        &self,
        handler: Arc<dyn crate::runtime::outbound::wireguard::PeerInboundHandler>,
    ) {
        self.peer_inbound.send_replace(Some(handler));
    }

    pub(crate) fn peer_inbound(
        &self,
    ) -> Option<Arc<dyn crate::runtime::outbound::wireguard::PeerInboundHandler>> {
        self.peer_inbound.borrow().clone()
    }

    pub(crate) fn peer_inbound_slot(&self) -> crate::runtime::outbound::wireguard::PeerInboundSlot {
        self.peer_inbound.subscribe()
    }

    pub(crate) fn attach_datagram_opener(&self, opener: Arc<dyn PolicyDatagramOpener>) {
        if let Ok(mut slot) = self.datagram_opener.lock() {
            *slot = Some(opener);
        }
    }

    fn datagram_opener(&self) -> Result<Arc<dyn PolicyDatagramOpener>> {
        if let Ok(slot) = self.datagram_opener.lock()
            && let Some(opener) = slot.as_ref()
        {
            return Ok(Arc::clone(opener));
        }
        anyhow::bail!("UDP datagram opener is not attached to policy engine")
    }

    pub(in crate::runtime::group) async fn open_policy_datagram(
        self: &Arc<Self>,
        policy: &str,
        target_host: &str,
        chain: Vec<String>,
        idle_timeout: Duration,
        dial_options: outbound::DialOptions,
        probe_resolver: Option<Arc<DnsResolver>>,
    ) -> Result<crate::runtime::transport::PolicyDatagram> {
        let opener = self.datagram_opener()?;
        opener
            .open_policy_datagram(
                self,
                policy,
                target_host,
                PolicyDatagramOpenParams {
                    chain,
                    idle_timeout,
                    dial_options,
                    probe_resolver,
                },
            )
            .await
    }

    pub(in crate::runtime::group) async fn open_leaf_probe_datagram(
        self: &Arc<Self>,
        leaf_name: &str,
        leaf: LeafPolicy,
        chain: Vec<String>,
        idle_timeout: Duration,
        dial_options: outbound::DialOptions,
        probe_resolver: Option<Arc<DnsResolver>>,
    ) -> Result<crate::runtime::transport::PolicyDatagram> {
        let opener = self.datagram_opener()?;
        opener
            .open_leaf_probe_datagram(
                self,
                leaf_name,
                leaf,
                PolicyDatagramOpenParams {
                    chain,
                    idle_timeout,
                    dial_options,
                    probe_resolver,
                },
            )
            .await
    }

    pub(crate) fn attach_runtime_router(&self, router: Arc<dyn RuntimePolicyRouter>) {
        if let Ok(mut slot) = self.runtime_router.lock() {
            *slot = Some(router);
        }
    }

    pub(crate) fn tailscale_control_dial(
        self: &Arc<Self>,
        policy: &str,
        config: &crate::runtime::outbound::tailscale::TailscaleConfig,
        underlying: Option<&str>,
    ) -> Option<crate::runtime::outbound::tailscale::UnderlyingDial> {
        if config.bound_interface && underlying.is_none() {
            return None;
        }
        let router = self.runtime_router_handle()?;
        let engine = Arc::downgrade(self);
        let entry_policy = policy.to_string();
        Some(Arc::new(move |host: String, port: u16| {
            let engine = engine.clone();
            let router = Arc::clone(&router);
            let entry_policy = entry_policy.clone();
            Box::pin(async move {
                let engine = engine
                    .upgrade()
                    .context("Tailscale policy engine stopped")?;
                let addresses =
                    crate::runtime::outbound::resolve_addresses(&host, port, engine.dial_options())
                        .await?;
                let resolved = ResolvedAddresses::resolved(addresses.iter().map(SocketAddr::ip));
                let meta = crate::runtime::network::RequestMeta {
                    host: host.clone(),
                    port,
                    ip: addresses.first().map(SocketAddr::ip),
                    protocol: Some("TCP".into()),
                    ..Default::default()
                };
                let (matched_policy, resolved_addresses) = router
                    .match_policy_with_resolved(&meta, resolved)
                    .context("Tailscale runtime router stopped")?;
                engine
                    .dial_inner(
                        &matched_policy,
                        &host,
                        port,
                        vec![entry_policy],
                        DialContext {
                            target_addresses: resolved_addresses,
                            probe_resolver: None,
                            proxy_target: None,
                        },
                    )
                    .await
            })
        }))
    }

    /// Dial a Tailscale session's DERP and control connections through
    /// `underlying`.
    pub(crate) fn tailscale_underlying_dial(
        self: &Arc<Self>,
        underlying: String,
        chain: Vec<String>,
        probe_resolver: Option<Arc<DnsResolver>>,
    ) -> crate::runtime::outbound::tailscale::UnderlyingDial {
        let engine = Arc::downgrade(self);
        Arc::new(move |host: String, port: u16| {
            let engine = engine.clone();
            let underlying = underlying.clone();
            let chain = chain.clone();
            let probe_resolver = probe_resolver.clone();
            Box::pin(async move {
                let engine = engine
                    .upgrade()
                    .context("Tailscale policy engine stopped")?;
                engine
                    .dial_chained(&underlying, &host, port, chain, probe_resolver)
                    .await
            })
                as std::pin::Pin<
                    Box<dyn std::future::Future<Output = Result<AnyStream>> + Send + 'static>,
                >
        })
    }

    /// Pool scope of a Tailscale session started before traffic arrives.
    pub(in crate::runtime::group) fn tailscale_warm_scope(
        self: &Arc<Self>,
        policy: &str,
        underlying: Option<&str>,
    ) -> String {
        format!(
            "{:p}:{policy}:{}",
            Arc::as_ptr(self),
            underlying.unwrap_or("DIRECT")
        )
    }

    pub(in crate::runtime::group) fn runtime_router_handle(
        &self,
    ) -> Option<Arc<dyn RuntimePolicyRouter>> {
        self.runtime_router
            .lock()
            .ok()
            .and_then(|router| router.clone())
    }

    pub(in crate::runtime::group) fn runtime_dynamic_route_target(
        &self,
    ) -> Option<std::sync::Weak<dyn crate::runtime::network::DynamicRouteTarget>> {
        self.runtime_router_handle()?.dynamic_route_target()
    }

    pub(crate) fn tailscale_route_sink(
        &self,
        policy: &str,
        config: &crate::runtime::outbound::tailscale::TailscaleConfig,
    ) -> Option<crate::runtime::outbound::tailscale::DynamicRouteSink> {
        if !config.auto_add_magic_dns_rule() {
            return None;
        }
        let router = self.runtime_dynamic_route_target()?;
        Some(crate::runtime::outbound::tailscale::DynamicRouteSink::new(
            router, policy,
        ))
    }

    pub fn table(&self) -> &PolicyTable {
        &self.table
    }

    pub fn policy_counts(&self) -> (usize, usize) {
        (self.table.group_count(), self.table.leaf_count())
    }

    pub fn policy_path_content_binding(&self) -> blake3::Hash {
        self.table.policy_path_content_binding()
    }

    pub fn uses_runtime_directories(
        &self,
        directories: &crate::runtime::RuntimeDirectories,
    ) -> bool {
        &self.directories == directories
    }

    #[cfg(test)]
    pub(crate) fn validate_editor_isolation_from(&self, source: &PolicyEngine) -> Result<()> {
        self.directories
            .validate_editor_isolation(&source.directories)
    }

    pub(crate) fn is_tunnel_self_dns(&self, destination: SocketAddr) -> bool {
        self.table.is_tunnel_self_dns(destination)
    }

    pub(crate) fn find_group(&self, name: &str) -> Option<&GroupDef> {
        self.table.find_group(name)
    }

    pub(crate) fn find_leaf(&self, name: &str) -> Option<&LeafPolicy> {
        self.table.find_leaf(name)
    }

    pub(crate) fn plain_direct(&self, name: &str) -> Option<bool> {
        self.find_leaf(name).map(LeafPolicy::is_plain_direct)
    }

    pub(crate) fn leaf_quic_dial_options(
        &self,
        leaf: &LeafPolicy,
        mut options: outbound::DialOptions,
    ) -> outbound::DialOptions {
        use outbound::Outbound;
        if matches!(
            leaf.outbound,
            Outbound::Hysteria2 { .. }
                | Outbound::Tuic { .. }
                | Outbound::H2Connect { h3: true, .. }
                | Outbound::Masque { .. }
        ) {
            options.quic_handshake_timeout = leaf.test_timeout.or(self.table.explicit_test_timeout);
            if let Some(timeout) = options.quic_handshake_timeout {
                options.timeout = options.timeout.max(timeout);
            }
        }
        options
    }

    pub(crate) fn has_policy(&self, name: &str) -> bool {
        self.table.has_policy(name)
    }

    pub(crate) fn canonical_policy_name(&self, name: &str) -> Option<String> {
        self.table.canonical_policy_name(name)
    }

    pub(crate) fn proxy_test_url(&self) -> &str {
        &self.table.proxy_test_url
    }

    pub(crate) fn external_leaves(&self) -> &[(String, String)] {
        self.table.external_leaves()
    }

    pub(crate) fn refresh_specs(
        &self,
    ) -> Vec<crate::runtime::provider::refresh::PolicyGroupRefreshSpec> {
        self.table.refresh_specs()
    }

    pub(crate) fn group_member(&self, group: &GroupDef, member: &str) -> Option<String> {
        self.table.group_member(group, member)
    }

    pub(crate) fn udp_capable_leaf_names(&self) -> Vec<String> {
        self.table.udp_capable_leaf_names()
    }

    pub(crate) fn ordered_groups(&self) -> impl Iterator<Item = &GroupDef> {
        self.table.ordered_groups()
    }

    pub(crate) fn group_values(&self) -> impl Iterator<Item = &GroupDef> {
        self.table.group_values()
    }

    pub(crate) fn leaf_entries(&self) -> impl Iterator<Item = (&String, &LeafPolicy)> {
        self.table.leaf_entries()
    }

    pub(crate) fn validate_router_policies(
        &self,
        router: &crate::runtime::router::Router,
    ) -> Result<()> {
        router.validate_policy_references(&self.table)
    }

    pub(crate) fn inherit_router_outbound_mode(
        &self,
        next: &crate::runtime::router::Router,
        previous: &crate::runtime::router::Router,
    ) -> Option<String> {
        next.inherit_outbound_mode(previous, &self.table)
    }

    pub(crate) fn fork_for_network_context(
        &self,
        network: Arc<crate::profile::SubnetNetwork>,
        tfo_override: Option<bool>,
        metrics: Arc<RuntimeMetrics>,
        directories: crate::runtime::RuntimeDirectories,
    ) -> Arc<Self> {
        let mut table = self.table.clone();
        table.set_subnet_network(Some(network));
        Self::with_runtime_context(
            table,
            self.dial_options().with_tfo_override(tfo_override),
            metrics,
            directories,
        )
    }

    pub(crate) async fn clear_unpersisted_manual_selections(
        &self,
        valid: &std::collections::BTreeMap<String, String>,
    ) {
        for group in self.table.group_values() {
            if group.kind.supports_manual_selection() && !valid.contains_key(&group.name) {
                let _ = self.clear_member_selection(&group.name).await;
            }
        }
    }

    pub(crate) async fn open_tailscale_session(
        &self,
        request: crate::runtime::outbound::tailscale::SessionRequest,
    ) -> Result<Arc<crate::runtime::outbound::tailscale::TailscaleSession>> {
        crate::runtime::outbound::tailscale::session_reused(request, &self.directories).await
    }

    pub(crate) async fn open_external_process(
        self: &Arc<Self>,
        leaf_name: &str,
        config: Arc<crate::runtime::outbound::external::ExternalConfig>,
    ) -> Result<Arc<crate::runtime::outbound::external::ExternalProcess>> {
        crate::runtime::outbound::external::process_reused(
            format!("{:p}:{leaf_name}", Arc::as_ptr(self)),
            config,
            &self.directories,
        )
        .await
    }

    pub(crate) async fn tailscale_runtime_status(
        &self,
        scope: &str,
        config: &crate::runtime::outbound::tailscale::TailscaleConfig,
        chained: bool,
        timeout: Duration,
    ) -> crate::runtime::outbound::tailscale::TailscaleRuntimeStatus {
        crate::runtime::outbound::tailscale::runtime_status(
            scope,
            config,
            &self.directories,
            chained,
            timeout,
        )
        .await
    }

    pub fn dial_options(&self) -> outbound::DialOptions {
        self.dial_opts
            .with_interface(self.capture_interface.load().as_deref().copied())
    }

    #[cfg(any(target_os = "macos", windows, test, feature = "test-support"))]
    pub fn update_capture_interface(&self, interface: Option<outbound::InterfaceBinding>) {
        self.capture_interface.store(interface.map(Arc::new));
    }

    pub fn runtime_directories(&self) -> &crate::runtime::RuntimeDirectories {
        &self.directories
    }

    pub(in crate::runtime::group) fn clear_policy_scoped_sessions_with_wireguard(
        &self,
        clear_wireguard: bool,
    ) {
        let prefix = format!("{:p}:", self);
        self.clear_transport_scope_prefix(&prefix, clear_wireguard);
    }

    #[cfg(any(target_os = "macos", windows, test))]
    pub(crate) fn clear_retired_wake_transports(&self, epoch: u64) {
        self.clear_transport_scope_prefix(&format!("{:p}:wake={epoch}:", self), true);
    }

    fn clear_transport_scope_prefix(&self, prefix: &str, clear_wireguard: bool) {
        crate::runtime::outbound::anytls::clear_reused_transport_scopes(prefix);
        crate::runtime::outbound::h2_connect::clear_session_scopes(prefix);
        crate::runtime::outbound::snell::v6::reuse::clear_scope(prefix);
        crate::runtime::outbound::snell::ech::clear_scope(prefix);
        crate::runtime::outbound::hysteria2::clear_session_scopes(prefix);
        crate::runtime::outbound::tuic::clear_session_scopes(prefix);
        crate::runtime::outbound::h3_connect::clear_session_scopes(prefix);
        crate::runtime::outbound::ssh::clear_session_scopes(prefix);
        if clear_wireguard {
            crate::runtime::outbound::wireguard::clear_session_scopes(prefix);
        }
        crate::runtime::outbound::tailscale::clear_session_scopes(prefix);
        crate::runtime::outbound::external::clear_process_scopes(prefix);
    }

    pub(crate) fn clear_policy_scoped_sessions(&self) {
        self.clear_policy_scoped_sessions_with_wireguard(true);
    }

    /// Mark this engine as replaced by a newer snapshot. Live connections
    /// may still hold it, so its pooled transports are released now rather
    /// than when the last connection closes.
    pub(crate) fn retire(&self) {
        self.retired.cancel();
        self.clear_policy_scoped_sessions();
    }

    /// Resolves once [`Self::retire`] has been called.
    pub(crate) async fn retired(&self) {
        self.retired.cancelled().await;
    }

    pub(crate) fn is_retired(&self) -> bool {
        self.retired.is_cancelled()
    }

    /// Invalidate decisions and long-lived transports tied to the previous
    /// network path while preserving explicit operator selections.
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        windows,
        test
    ))]
    pub(crate) async fn invalidate_network_state(&self) {
        self.invalidate_network_state_inner(true).await;
    }

    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        windows,
        test
    ))]
    pub(crate) async fn invalidate_after_system_wake(&self) {
        self.invalidate_network_state_inner(false).await;
    }

    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        windows,
        test
    ))]
    async fn invalidate_network_state_inner(&self, clear_transports: bool) {
        let _finalization = self.probe_finalization_gate.write().await;
        let automatic_groups = self
            .table
            .group_values()
            .filter(|group| {
                matches!(
                    group.kind,
                    GroupKind::Subnet
                        | GroupKind::UrlTest
                        | GroupKind::Fallback
                        | GroupKind::LoadBalance
                        | GroupKind::Smart
                )
            })
            .map(|group| group.name.clone())
            .collect::<Vec<_>>();
        let automatic_keys = automatic_groups
            .iter()
            .map(|group| policy_identity_key(group))
            .collect::<HashSet<_>>();
        let mut state = self.state.write().await;
        state.invalidate_for_network_change(&automatic_keys, &self.sticky_eviction);
        drop(state);

        for group in automatic_groups {
            self.bump_policy_generation(&group);
        }
        self.mark_group_runtime_dirty();
        if clear_transports {
            self.clear_policy_scoped_sessions_with_wireguard(false);
        }
    }

    pub(in crate::runtime::group) fn bump_policy_generation(&self, group: &str) {
        for policy in self.dependent_policy_keys(group) {
            if let Some(generation) = self.policy_generations.get(&policy) {
                generation.fetch_add(1, Ordering::Release);
            }
        }
    }

    pub(in crate::runtime::group) fn dependent_policy_keys(&self, group: &str) -> HashSet<String> {
        let root = policy_identity_key(group);
        if !self.policy_generations.contains_key(&root) {
            return HashSet::new();
        }
        let mut pending = VecDeque::from([root]);
        let mut visited = HashSet::new();
        while let Some(policy) = pending.pop_front() {
            if !visited.insert(policy.clone()) {
                continue;
            }
            if let Some(dependents) = self.group_dependents.get(&policy) {
                pending.extend(dependents.iter().cloned());
            }
            if let Some(dependents) = self.underlying_dependents.get(&policy) {
                pending.extend(dependents.iter().cloned());
            }
        }
        visited
    }

    pub(in crate::runtime::group) fn invalidate_manual_underlying_history(
        &self,
        group: &str,
        state: &mut GroupRuntimeState,
    ) {
        self.invalidate_underlying_history(group, state, true);
    }

    pub(in crate::runtime::group) fn stable_automatic_probe_choice(
        &self,
        group: &str,
        state: &GroupRuntimeState,
    ) -> Option<String> {
        let group = self.table.find_group(group)?;
        if !self.history.is_probe_transport_group(&group.name) || state.has_selection(&group.name) {
            return None;
        }
        let view = avoidance_view(group, state);
        let group: &GroupDef = &view;
        let valid = |member: &&String| {
            self.table
                .validate_group_member_underlying(&group.name, member)
                .is_ok()
        };
        match group.kind {
            GroupKind::UrlTest => {
                let first = url_test_first(group, state)?;
                if valid(&first) {
                    Some(first.clone())
                } else {
                    url_test_order(group, state)
                        .iter()
                        .skip(1)
                        .find(valid)
                        .cloned()
                }
            }
            GroupKind::Fallback => group
                .members
                .iter()
                .filter(valid)
                .find(|member| group_member_is_available(group, state, member))
                .or_else(|| group.members.iter().find(valid))
                .or(group.default_member.as_ref())
                .cloned(),
            _ => None,
        }
    }

    pub(in crate::runtime::group) fn invalidate_changed_automatic_underlying(
        &self,
        group: &str,
        previous: Option<String>,
        state: &mut GroupRuntimeState,
    ) {
        if previous != self.stable_automatic_probe_choice(group, state) {
            self.invalidate_underlying_history(group, state, false);
            self.bump_policy_generation(group);
        }
    }

    pub(in crate::runtime::group) fn invalidate_underlying_history(
        &self,
        group: &str,
        state: &mut GroupRuntimeState,
        manual: bool,
    ) {
        let changed = self.dependent_policy_keys(group);
        state.bump_probe_transport_revisions(&changed, manual);
        let mut affected = HashSet::new();
        for ((member, route), owners) in &self.probe_owners {
            if !route
                .underlying_entry
                .as_ref()
                .is_some_and(|entry| changed.contains(entry))
            {
                continue;
            }
            state.remove_route_probe_health(route);
            let member = canonical_policy_name(self.table(), member).unwrap_or(member);
            for owner in self.probe_direct_owner_names(member, route) {
                state.remove_member_health(&owner, member);
            }
            affected.extend(owners.iter().cloned());
        }
        state.invalidate_for_affected_groups(&affected, &self.sticky_eviction);
        self.invalidate_missing_probe_history(state);
        self.mark_group_runtime_dirty();
    }

    /// Generation of one policy and all policies it transitively depends on.
    ///
    /// This token is unaffected by changes in unrelated groups and is safe for
    /// per-route UDP caches.
    pub(crate) fn policy_generation(&self, policy: &str) -> Option<u64> {
        let key = policy_identity_key(policy);
        self.policy_generation_by_key(&key)
    }

    /// Lookup for callers that already retain an ASCII-folded policy key.
    /// UDP fast paths use this to avoid allocating once per packet.
    pub(crate) fn policy_generation_by_key(&self, policy_key: &str) -> Option<u64> {
        self.policy_generations
            .get(policy_key)
            .or_else(|| {
                policy_key
                    .eq(EMPTY_GROUP_SUBSTITUTE)
                    .then(|| self.policy_generations.get(&policy_identity_key("DIRECT")))
                    .flatten()
            })
            .or_else(|| {
                policy_key
                    .eq(CYCLIC_GROUP_SUBSTITUTE)
                    .then(|| self.policy_generations.get(&policy_identity_key("REJECT")))
                    .flatten()
            })
            .map(|generation| generation.load(Ordering::Acquire))
    }

    /// Start or reuse the WireGuard session of `policy`.
    async fn wireguard_session(
        self: &Arc<Self>,
        policy: &str,
        config: &Arc<crate::runtime::outbound::wireguard::WireGuardConfig>,
        underlying: Option<&str>,
        chain: Vec<String>,
        dial_options: crate::runtime::outbound::DialOptions,
        probe_resolver: Option<Arc<DnsResolver>>,
    ) -> Result<Arc<crate::runtime::outbound::wireguard::WireGuardSession>> {
        let underlying = config.transport_underlying(underlying);
        let scope = self.reusable_transport_scope(policy, underlying);
        let session = crate::runtime::outbound::wireguard::session_reused(
            scope,
            Arc::clone(config),
            dial_options.physical_identity(),
            dial_options.ecn,
            Some(self.peer_inbound_slot()),
            || async {
                if let Some(underlying) = underlying {
                    let mut transports = Vec::with_capacity(config.peers().len());
                    for peer in config.peers() {
                        let datagram = self
                            .open_policy_datagram(
                                underlying,
                                peer.endpoint_host(),
                                chain.clone(),
                                crate::runtime::limits::DEFAULT_UDP_SESSION_IDLE_TIMEOUT,
                                dial_options,
                                probe_resolver.clone(),
                            )
                            .await
                            .with_context(|| {
                                format!(
                                    "WireGuard underlying-proxy `{underlying}` to {}:{}",
                                    peer.endpoint_host(),
                                    peer.endpoint_port()
                                )
                            })?;
                        transports.push(
                            crate::runtime::outbound::wireguard::PeerTransport::Policy(datagram),
                        );
                    }
                    Ok(transports)
                } else {
                    crate::runtime::outbound::wireguard::prepare_direct_transports(
                        config,
                        probe_resolver.clone(),
                        self.runtime_metrics(),
                        dial_options,
                    )
                    .await
                }
            },
        )
        .await?;
        // A reused session keeps serving later requests; bind the current
        // snapshot's resolver so session DNS honours its `[Host]` section.
        session.rebind_endpoint_resolver(probe_resolver);
        Ok(session)
    }
    /// Stable pool identity for a concrete policy transport and its resolved
    /// underlying entry. Generations make a selection change invalidate future
    /// lookups without racing an in-flight dial into the new route's scope.
    pub(crate) fn reusable_transport_scope(
        self: &Arc<Self>,
        policy: &str,
        underlying: Option<&str>,
    ) -> String {
        let policy = policy_identity_key(policy);
        let policy_generation = self.policy_generation_by_key(&policy).unwrap_or(0);
        let underlying = underlying.map(policy_identity_key);
        let underlying_generation = underlying
            .as_deref()
            .and_then(|policy| self.policy_generation_by_key(policy))
            .unwrap_or(0);
        let underlying = underlying.as_deref().unwrap_or("direct");
        format!(
            "{:p}:wake={}:p={}:{}@{policy_generation}:u={}:{}@{underlying_generation}",
            Arc::as_ptr(self),
            crate::runtime::network::transport_wake_epoch(),
            policy.len(),
            policy,
            underlying.len(),
            underlying,
        )
    }

    /// Expand group-typed members to effective leaf probe targets.
    ///
    /// Selection groups contribute only their current member. Automatic groups
    /// contribute their whole member set and are aggregated after the probe.
    pub(crate) async fn expand_group_probe_targets(
        &self,
        group: &GroupDef,
        names: Vec<String>,
    ) -> Result<Vec<ProbeTarget>> {
        let state = self.state.read().await;
        probe::collect_group_probe_targets(self.table(), &state, group, &names)
    }

    /// Dial `policy` toward `target_host:target_port`, resolving groups as needed.
    pub async fn dial(
        self: &Arc<Self>,
        policy: &str,
        target_host: &str,
        target_port: u16,
    ) -> Result<AnyStream> {
        self.dial_with_resolution(
            policy,
            target_host,
            target_port,
            ResolvedAddresses::Unresolved,
            None,
            None,
        )
        .await
    }

    /// Like [`Self::dial`], with an authoritative destination resolution from
    /// encrypted-DNS endpoint bootstrap. `None` means resolution was attempted
    /// and returned no address; use [`Self::dial`] for an unresolved hostname.
    pub async fn dial_with_ip(
        self: &Arc<Self>,
        policy: &str,
        target_host: &str,
        target_port: u16,
        resolved_ip: Option<std::net::IpAddr>,
    ) -> Result<AnyStream> {
        self.dial_with_resolution(
            policy,
            target_host,
            target_port,
            ResolvedAddresses::resolved(resolved_ip),
            None,
            None,
        )
        .await
    }

    #[cfg_attr(not(feature = "scripting"), allow(dead_code))]
    pub(crate) async fn dial_temporary_leaf(
        self: &Arc<Self>,
        leaf: &LeafPolicy,
        target_host: &str,
        target_port: u16,
        resolved_addresses: ResolvedAddresses,
        probe_resolver: Option<Arc<DnsResolver>>,
    ) -> Result<AnyStream> {
        let started = Instant::now();
        let result = with_dial_deadline(
            self.dial_opts.timeout,
            "<script-descriptor>",
            target_host,
            target_port,
            self.dial_leaf_impl(
                "<script-descriptor>",
                leaf,
                target_host,
                target_port,
                Vec::new(),
                DialContext {
                    target_addresses: resolved_addresses,
                    probe_resolver,
                    proxy_target: None,
                },
            ),
        )
        .await;
        self.metrics.observe_outbound_connect(started.elapsed());
        result
    }

    pub(crate) async fn dial_with_resolution(
        self: &Arc<Self>,
        policy: &str,
        target_host: &str,
        target_port: u16,
        resolved_addresses: ResolvedAddresses,
        probe_resolver: Option<Arc<DnsResolver>>,
        proxy_target: Option<crate::runtime::dns::LocalProxyTarget>,
    ) -> Result<AnyStream> {
        let started = Instant::now();
        let result = with_dial_deadline(
            self.dial_opts.timeout,
            policy,
            target_host,
            target_port,
            self.dial_inner(
                policy,
                target_host,
                target_port,
                Vec::new(),
                DialContext {
                    target_addresses: resolved_addresses,
                    probe_resolver,
                    proxy_target,
                },
            ),
        )
        .await;
        self.metrics.observe_outbound_connect(started.elapsed());
        result
    }

    /// Dial for an explicit absolute-form HTTP request. An HTTP proxy leaf can
    /// return its raw proxy connection when `always-use-connect` is disabled;
    /// all other leaves retain normal tunnel semantics.
    #[cfg(test)]
    pub(crate) async fn dial_http(
        self: &Arc<Self>,
        policy: &str,
        target_host: &str,
        target_port: u16,
    ) -> Result<HttpDial> {
        self.dial_http_with_resolution(
            policy,
            target_host,
            target_port,
            ResolvedAddresses::Unresolved,
            None,
            None,
        )
        .await
    }

    pub(crate) async fn dial_http_with_resolution(
        self: &Arc<Self>,
        policy: &str,
        target_host: &str,
        target_port: u16,
        resolved_addresses: ResolvedAddresses,
        probe_resolver: Option<Arc<DnsResolver>>,
        proxy_target: Option<crate::runtime::dns::LocalProxyTarget>,
    ) -> Result<HttpDial> {
        let started = Instant::now();
        let result = with_dial_deadline(
            self.dial_opts.timeout,
            policy,
            target_host,
            target_port,
            self.dial_http_inner(
                policy,
                target_host,
                target_port,
                Vec::new(),
                DialContext {
                    target_addresses: resolved_addresses,
                    probe_resolver,
                    proxy_target,
                },
            ),
        )
        .await;
        self.metrics.observe_outbound_connect(started.elapsed());
        result
    }

    pub(in crate::runtime::group) fn dial_http_inner<'a>(
        self: &'a Arc<Self>,
        policy: &'a str,
        target_host: &'a str,
        target_port: u16,
        chain: Vec<String>,
        dial_context: DialContext,
    ) -> HttpDialFuture<'a> {
        Box::pin(async move {
            self.dial_http_inner_impl(policy, target_host, target_port, chain, dial_context)
                .await
        })
    }

    pub(in crate::runtime::group) fn warn_empty_group_substitute(&self, group: &GroupDef) {
        let should_warn = self
            .empty_group_warnings
            .lock()
            .map(|mut warned| warned.insert(policy_identity_key(&group.name)))
            .unwrap_or(true);
        if should_warn {
            warn!(
                group = %group.name,
                policy = EMPTY_GROUP_SUBSTITUTE,
                "policy group has no usable members; substituting DIRECT"
            );
        }
    }

    pub(in crate::runtime::group) fn warn_cyclic_group_substitute(&self, cycle: &[String]) {
        let identity = cycle
            .first()
            .map_or_else(|| "unknown".into(), |group| policy_identity_key(group));
        let should_warn = self
            .cyclic_group_warnings
            .lock()
            .map(|mut warned| warned.insert(identity))
            .unwrap_or(true);
        if should_warn {
            warn!(
                cycle = %cycle.join(" -> "),
                policy = CYCLIC_GROUP_SUBSTITUTE,
                "policy group reference cycle detected; substituting REJECT"
            );
        }
    }

    pub(in crate::runtime::group) fn cyclic_group_reject_leaf(&self) -> Result<LeafPolicy> {
        self.table
            .find_leaf("REJECT")
            .cloned()
            .context("built-in REJECT policy is unavailable")
    }

    pub(in crate::runtime::group) async fn dial_http_group_member(
        self: &Arc<Self>,
        member: &str,
        target_host: &str,
        target_port: u16,
        chain: Vec<String>,
        dial_context: DialContext,
    ) -> Result<HttpDial> {
        self.dial_http_inner(member, target_host, target_port, chain, dial_context)
            .await
    }

    pub(in crate::runtime::group) async fn dial_http_inner_impl(
        self: &Arc<Self>,
        policy: &str,
        target_host: &str,
        target_port: u16,
        mut chain: Vec<String>,
        dial_context: DialContext,
    ) -> Result<HttpDial> {
        if chain.len() >= usize::from(MAX_POLICY_CHAIN_HOPS) {
            bail!("policy group nesting too deep at `{policy}`");
        }
        if let Some(cycle_start) = chain.iter().position(|visited| visited == policy) {
            let mut cycle = chain[cycle_start..].to_vec();
            cycle.push(policy.to_string());
            if cycle
                .iter()
                .any(|candidate| self.table.find_group(candidate).is_some())
            {
                self.warn_cyclic_group_substitute(&cycle);
                chain.push(CYCLIC_GROUP_SUBSTITUTE.into());
                let reject = self.cyclic_group_reject_leaf()?;
                let stream = self
                    .dial_leaf(
                        CYCLIC_GROUP_SUBSTITUTE,
                        &reject,
                        target_host,
                        target_port,
                        chain,
                        dial_context,
                    )
                    .await?;
                return Ok(HttpDial {
                    stream,
                    forward: None,
                });
            }
            bail!("policy chain cycle: {}", cycle.join(" -> "));
        }
        chain.push(policy.to_string());

        if let Some(leaf) = self.table.find_leaf(policy).cloned() {
            return self
                .dial_http_leaf(policy, &leaf, target_host, target_port, chain, dial_context)
                .await;
        }

        let group = self
            .table
            .find_group(policy)
            .with_context(|| format!("http: unknown policy `{policy}`"))?;
        if group.members.is_empty() && group.default_member.is_none() {
            return self
                .dial_http_empty_group_substitute(
                    group,
                    target_host,
                    target_port,
                    chain,
                    dial_context,
                )
                .await;
        }
        if let Some(member) = self.manual_override(group).await {
            debug!(group = %group.name, %member, "automatic group manual override");
            return self
                .dial_http_group_member(&member, target_host, target_port, chain, dial_context)
                .await
                .with_context(|| {
                    format!("policy group `{}` manual override `{member}`", group.name)
                });
        }
        match group.kind {
            GroupKind::Select | GroupKind::Other | GroupKind::Subnet => {
                let member = self.pick_select_or_heuristic(group).await?;
                self.dial_http_group_member(&member, target_host, target_port, chain, dial_context)
                    .await
                    .with_context(|| {
                        format!(
                            "selection group `{}` selected member `{member}`",
                            group.name
                        )
                    })
            }
            GroupKind::Smart => {
                self.prepare_group_probes(group, dial_context.probe_resolver.clone())
                    .await;
                waiting_for_probe(self.dial_http_smart(
                    group,
                    target_host,
                    target_port,
                    chain,
                    dial_context,
                ))
                .await
            }
            GroupKind::UrlTest | GroupKind::Fallback | GroupKind::LoadBalance => {
                let resolved = self
                    .resolve_udp_leaf_with_resolver(
                        policy,
                        target_host,
                        dial_context.probe_resolver.clone(),
                    )
                    .await?;
                self.dial_http_leaf(
                    &resolved.leaf_name,
                    &resolved.leaf,
                    target_host,
                    target_port,
                    chain,
                    dial_context,
                )
                .await
            }
        }
    }

    pub(in crate::runtime::group) async fn dial_http_empty_group_substitute(
        self: &Arc<Self>,
        group: &GroupDef,
        target_host: &str,
        target_port: u16,
        mut chain: Vec<String>,
        dial_context: DialContext,
    ) -> Result<HttpDial> {
        self.warn_empty_group_substitute(group);
        chain.push(EMPTY_GROUP_SUBSTITUTE.to_string());
        let direct = self
            .table
            .find_leaf("DIRECT")
            .context("built-in DIRECT policy is unavailable")?
            .clone();
        let stream = self
            .dial_leaf(
                EMPTY_GROUP_SUBSTITUTE,
                &direct,
                target_host,
                target_port,
                chain,
                dial_context,
            )
            .await?;
        Ok(HttpDial {
            stream,
            forward: None,
        })
    }

    pub(in crate::runtime::group) async fn dial_http_leaf(
        self: &Arc<Self>,
        leaf_name: &str,
        leaf: &LeafPolicy,
        target_host: &str,
        target_port: u16,
        chain: Vec<String>,
        dial_context: DialContext,
    ) -> Result<HttpDial> {
        crate::runtime::dns::DnsResolver::scope_proxy_resolver(
            dial_context.probe_resolver.clone(),
            self.metrics
                .outbound_traffic_context()
                .scope(self.dial_http_leaf_transport(
                    leaf_name,
                    leaf,
                    target_host,
                    target_port,
                    chain,
                    dial_context,
                )),
        )
        .await
    }

    /// Continue a dial from a datagram/stream mixed policy chain while
    /// preserving cycle detection and the shared depth bound.
    pub(crate) async fn dial_chained(
        self: &Arc<Self>,
        policy: &str,
        target_host: &str,
        target_port: u16,
        chain: Vec<String>,
        probe_resolver: Option<Arc<DnsResolver>>,
    ) -> Result<AnyStream> {
        self.dial_inner(
            policy,
            target_host,
            target_port,
            chain,
            DialContext::unresolved(probe_resolver),
        )
        .await
    }

    pub(in crate::runtime::group) fn dial_leaf<'a>(
        self: &'a Arc<Self>,
        policy: &'a str,
        leaf: &'a crate::runtime::policy::LeafPolicy,
        target_host: &'a str,
        target_port: u16,
        chain: Vec<String>,
        dial_context: DialContext,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<AnyStream>> + Send + 'a>> {
        Box::pin(self.dial_leaf_impl(policy, leaf, target_host, target_port, chain, dial_context))
    }

    pub(in crate::runtime::group) async fn dial_leaf_impl(
        self: &Arc<Self>,
        policy: &str,
        leaf: &crate::runtime::policy::LeafPolicy,
        target_host: &str,
        target_port: u16,
        chain: Vec<String>,
        dial_context: DialContext,
    ) -> Result<AnyStream> {
        let probe_resolver = dial_context.probe_resolver.clone();
        // Each scope keeps a second copy of the future it is given, so nesting
        // them around the transport itself would multiply its size.
        let transport = Box::pin(self.dial_leaf_transport(
            policy,
            leaf,
            target_host,
            target_port,
            chain,
            dial_context,
        ));
        crate::runtime::dns::DnsResolver::scope_proxy_resolver(
            probe_resolver,
            self.metrics.outbound_traffic_context().scope(transport),
        )
        .await
    }

    pub(in crate::runtime::group) fn dial_inner<'a>(
        self: &'a Arc<Self>,
        policy: &'a str,
        target_host: &'a str,
        target_port: u16,
        chain: Vec<String>,
        dial_context: DialContext,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<AnyStream>> + Send + 'a>> {
        let engine = Arc::clone(self);
        Box::pin(async move {
            engine
                .dial_inner_impl(policy, target_host, target_port, chain, dial_context)
                .await
        })
    }

    pub(in crate::runtime::group) async fn dial_group_member(
        self: &Arc<Self>,
        member: &str,
        target_host: &str,
        target_port: u16,
        chain: Vec<String>,
        dial_context: DialContext,
    ) -> Result<AnyStream> {
        self.dial_inner(member, target_host, target_port, chain, dial_context)
            .await
    }

    pub(in crate::runtime::group) async fn dial_inner_impl(
        self: &Arc<Self>,
        policy: &str,
        target_host: &str,
        target_port: u16,
        mut chain: Vec<String>,
        dial_context: DialContext,
    ) -> Result<AnyStream> {
        if chain.len() >= usize::from(MAX_POLICY_CHAIN_HOPS) {
            bail!("policy group nesting too deep at `{policy}`");
        }
        if let Some(cycle_start) = chain.iter().position(|visited| visited == policy) {
            let mut cycle = chain[cycle_start..].to_vec();
            cycle.push(policy.to_string());
            if cycle
                .iter()
                .any(|candidate| self.table.find_group(candidate).is_some())
            {
                self.warn_cyclic_group_substitute(&cycle);
                chain.push(CYCLIC_GROUP_SUBSTITUTE.into());
                let reject = self.cyclic_group_reject_leaf()?;
                return self
                    .dial_leaf(
                        CYCLIC_GROUP_SUBSTITUTE,
                        &reject,
                        target_host,
                        target_port,
                        chain,
                        dial_context,
                    )
                    .await;
            }
            bail!("policy chain cycle: {}", cycle.join(" -> "));
        }
        chain.push(policy.to_string());

        if let Some(leaf) = self.table.find_leaf(policy) {
            let leaf = leaf.clone();
            return self
                .dial_leaf(policy, &leaf, target_host, target_port, chain, dial_context)
                .await
                .with_context(|| format!("dial leaf `{policy}` -> {target_host}:{target_port}"));
        }

        let Some(group) = self.table.find_group(policy) else {
            bail!("unknown policy `{policy}`");
        };
        if group.members.is_empty() && group.default_member.is_none() {
            return self
                .dial_empty_group_substitute(group, target_host, target_port, chain, dial_context)
                .await;
        }

        if let Some(member) = self.manual_override(group).await {
            debug!(group = %group.name, %member, "automatic group manual override");
            return self
                .dial_group_member(&member, target_host, target_port, chain, dial_context)
                .await
                .with_context(|| {
                    format!("policy group `{}` manual override `{member}`", group.name)
                });
        }

        match group.kind {
            GroupKind::Select | GroupKind::Other | GroupKind::Subnet => {
                // Selection groups are strict: a failed selected member must not
                // silently change the configured policy (especially to DIRECT).
                let member = self
                    .pick_select_or_heuristic(group)
                    .await
                    .with_context(|| format!("selection group `{}`", group.name))?;
                debug!(group = %group.name, %member, "selection group member");
                self.dial_group_member(&member, target_host, target_port, chain, dial_context)
                    .await
                    .with_context(|| {
                        format!(
                            "selection group `{}` selected member `{member}`",
                            group.name
                        )
                    })
            }
            GroupKind::Fallback => {
                let order = self
                    .prepare_fallback_order(group, dial_context.probe_resolver.clone())
                    .await;
                let mut last_err = None;
                for member in order {
                    match self
                        .dial_group_member(
                            &member,
                            target_host,
                            target_port,
                            chain.clone(),
                            dial_context.clone(),
                        )
                        .await
                    {
                        Ok(s) => {
                            self.mark_alive(&group.name, &member, None).await;
                            return Ok(s);
                        }
                        Err(e) => {
                            debug!(group = %group.name, %member, error = %e, "fallback try failed");
                            self.mark_dead_for_dial_error(&group.name, &member, &e)
                                .await;
                            last_err = Some(e);
                        }
                    }
                }
                Err(last_err.unwrap_or_else(|| anyhow::anyhow!("fallback group empty")))
                    .with_context(|| format!("fallback group `{}`", group.name))
            }
            GroupKind::UrlTest => {
                self.prepare_group_probes(group, dial_context.probe_resolver.clone())
                    .await;
                let order = self.url_test_dial_order(group).await;
                debug!(group = %group.name, ?order, "url-test dial order");
                let mut last_err = None;
                for member in order {
                    match self
                        .dial_group_member(
                            &member,
                            target_host,
                            target_port,
                            chain.clone(),
                            dial_context.clone(),
                        )
                        .await
                    {
                        Ok(s) => {
                            self.set_url_test_winner(&group.name, &member).await;
                            self.mark_alive(&group.name, &member, None).await;
                            return Ok(s);
                        }
                        Err(e) => {
                            debug!(group = %group.name, %member, error = %e, "url-test try failed");
                            self.mark_dead_for_dial_error(&group.name, &member, &e)
                                .await;
                            last_err = Some(e);
                        }
                    }
                }
                Err(last_err.unwrap_or_else(|| anyhow::anyhow!("url-test group empty")))
                    .with_context(|| format!("url-test group `{}`", group.name))
            }
            GroupKind::LoadBalance => {
                self.prepare_group_probes(group, dial_context.probe_resolver.clone())
                    .await;
                let member = self
                    .pick_load_balance(group, target_host)
                    .await
                    .with_context(|| format!("load-balance group `{}`", group.name))?;
                debug!(group = %group.name, %member, host = %target_host, "load-balance");
                match self
                    .dial_group_member(
                        &member,
                        target_host,
                        target_port,
                        chain.clone(),
                        dial_context.clone(),
                    )
                    .await
                {
                    Ok(s) => Ok(s),
                    Err(e) => {
                        self.mark_dead_for_dial_error(&group.name, &member, &e)
                            .await;
                        // Try remaining members (alive first, then others)
                        let mut rest = self.url_test_dial_order(group).await;
                        rest.retain(|m| m != &member);
                        for alt in rest {
                            if let Ok(s) = self
                                .dial_group_member(
                                    &alt,
                                    target_host,
                                    target_port,
                                    chain.clone(),
                                    dial_context.clone(),
                                )
                                .await
                            {
                                return Ok(s);
                            }
                        }
                        Err(e).context(format!("load-balance group `{}`", group.name))
                    }
                }
            }
            GroupKind::Smart => {
                self.prepare_group_probes(group, dial_context.probe_resolver.clone())
                    .await;
                waiting_for_probe(self.dial_smart(
                    group,
                    target_host,
                    target_port,
                    chain,
                    dial_context,
                ))
                .await
            }
        }
    }

    pub(in crate::runtime::group) async fn dial_empty_group_substitute(
        self: &Arc<Self>,
        group: &GroupDef,
        target_host: &str,
        target_port: u16,
        mut chain: Vec<String>,
        dial_context: DialContext,
    ) -> Result<AnyStream> {
        self.warn_empty_group_substitute(group);
        chain.push(EMPTY_GROUP_SUBSTITUTE.to_string());
        let direct = self
            .table
            .find_leaf("DIRECT")
            .context("built-in DIRECT policy is unavailable")?
            .clone();
        self.dial_leaf(
            EMPTY_GROUP_SUBSTITUTE,
            &direct,
            target_host,
            target_port,
            chain,
            dial_context,
        )
        .await
    }
    pub(in crate::runtime::group) async fn prepare_group_probes(
        self: &Arc<Self>,
        group: &GroupDef,
        resolver: Option<Arc<DnsResolver>>,
    ) {
        if group.evaluate_before_use {
            waiting_for_probe(self.run_probes_parallel(group, resolver)).await;
        } else {
            self.kick_background_probes(group, resolver);
        }
    }

    pub(in crate::runtime::group) async fn mark_alive(
        &self,
        group: &str,
        member: &str,
        rtt: Option<u64>,
    ) {
        let _finalization = self.probe_finalization_gate.write().await;
        let mut st = self.state.write().await;
        let previous = self.stable_automatic_probe_choice(group, &st);
        let h = st.member_health_or_default(group, member);
        let smart = self
            .table
            .find_group(group)
            .is_some_and(|group| group.kind == GroupKind::Smart);
        let route_changed = h.record_reachability(true, rtt, Instant::now(), smart);
        self.invalidate_changed_automatic_underlying(group, previous, &mut st);
        drop(st);
        self.mark_group_runtime_dirty();
        if route_changed {
            self.bump_policy_generation(group);
        }
    }

    pub(in crate::runtime::group) async fn mark_dead(&self, group: &str, member: &str) {
        let _finalization = self.probe_finalization_gate.write().await;
        let mut st = self.state.write().await;
        let previous = self.stable_automatic_probe_choice(group, &st);
        let h = st.member_health_or_default(group, member);
        let route_changed = h.record_reachability(false, None, Instant::now(), false);
        self.invalidate_changed_automatic_underlying(group, previous, &mut st);
        drop(st);
        self.mark_group_runtime_dirty();
        if route_changed {
            self.bump_policy_generation(group);
        }
    }

    pub(in crate::runtime::group) async fn mark_dead_for_dial_error(
        &self,
        group: &str,
        member: &str,
        error: &anyhow::Error,
    ) {
        if !outbound::is_target_dial_rejection(error) {
            self.mark_dead(group, member).await;
        }
    }

    #[cfg(test)]
    pub(crate) async fn mark_member_dead_for_test(&self, group: &str, member: &str) {
        self.mark_dead(group, member).await;
    }
}

impl Drop for PolicyEngine {
    fn drop(&mut self) {
        if let Some(worker) = self
            .smart_feedback_worker
            .get_mut()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
        {
            worker.abort();
        }
        self.clear_policy_scoped_sessions();
    }
}
use super::*;
