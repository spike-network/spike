use super::direct_http::DirectDohClient;
use super::*;

mod capture;

/// Frozen runtime networking inputs, without the active graph or its policy
/// configuration. Absence of helper DNS is also part of this binding.
pub struct EditorPhysicalNetwork {
    network_context: Option<Arc<crate::profile::SubnetNetwork>>,
    interface: Option<crate::runtime::outbound::InterfaceBinding>,
    capture: Option<Arc<CaptureDnsContext>>,
}

impl EditorPhysicalNetwork {
    pub(crate) fn network_context(&self) -> Option<Arc<crate::profile::SubnetNetwork>> {
        self.network_context.clone()
    }

    pub(crate) fn interface(&self) -> Option<crate::runtime::outbound::InterfaceBinding> {
        self.interface
    }

    pub(crate) fn configure_dns(&self, cfg: &mut DnsConfig) -> Result<()> {
        cfg.network_context = self.network_context.clone();
        cfg.capture_dns = self.capture.clone();
        if let Some(capture) = &self.capture {
            cfg.validate_capture_dns_endpoints()?;
            anyhow::ensure!(
                !cfg.use_system_resolvers
                    || !cfg.servers.is_empty()
                    || !cfg.encrypted.is_empty()
                    || capture.has_system_upstream(),
                "Editor physical network has no usable DNS resolver"
            );
        }
        Ok(())
    }

    pub fn verify_source(&self, dns: &DnsResolver, engine: &Arc<PolicyEngine>) -> Result<()> {
        let outbound = dns
            .outbound
            .as_ref()
            .context("Editor physical network requires outbound dependencies")?;
        anyhow::ensure!(
            Arc::ptr_eq(engine, &outbound.engine),
            "Editor physical network requires a coherent runtime graph"
        );
        let same_capture = match (&self.capture, &dns.cfg.capture_dns) {
            (Some(frozen), Some(current)) => frozen.same_physical_path(current),
            (None, None) => true,
            _ => false,
        };
        anyhow::ensure!(
            self.interface == engine.dial_options().interface
                && same_capture
                && self.network_context == dns.cfg.network_context,
            "Editor physical network changed; retry the test"
        );
        Ok(())
    }
}

pub struct DnsResolver {
    weak_self: Weak<DnsResolver>,
    pub(super) cfg: DnsConfig,
    pub(super) cache: RwLock<HashMap<String, CacheEntry>>,
    cache_clock: AtomicU64,
    cache_resolver_id: u64,
    cache_epoch: AtomicU64,
    refreshing: Arc<std::sync::Mutex<std::collections::HashSet<String>>>,
    refresh_successes_total: AtomicU64,
    refresh_failures_total: AtomicU64,
    pub(super) fake: Arc<RwLock<FakeIpPool>>,
    real: RwLock<RealIpDomainMap>,
    fake_store: Option<Arc<FakeIpStore>>,
    /// In-flight Host actions and upstream resolutions keyed by name.
    pub(super) inflight: Arc<tokio::sync::Mutex<HashMap<String, InflightEntry>>>,
    /// Bounds distinct upstream leaders before they enter the inflight map or
    /// open transport resources. Same-name followers do not consume permits.
    pub(super) inflight_permits: Arc<tokio::sync::Semaphore>,
    /// Monotonic ids handed to singleflight flights for entry comparison.
    flight_ids: AtomicU64,
    http: arc_swap::ArcSwap<DirectDohClient>,
    tcp_pool: PlainTcpPool,
    dot_pool: DotPool,
    doq_pool: SessionCache<DoqSessionKey, DoqSession>,
    doh3_pool: SessionCache<Doh3SessionKey, Doh3Session>,
    outbound_dns_pool: OutboundDnsConnPool,
    /// Last authoritative bootstrap result per encrypted endpoint, so the
    /// bootstrap-free pool lookup routes IP rules the same way as the
    /// dial-time route while retaining every same-policy Happy Eyeballs
    /// candidate.
    bootstrap_addresses: std::sync::Mutex<HashMap<(String, u16), ResolvedAddresses>>,
    outbound: Option<EncryptedDnsOutbound>,
    /// Counter ownership is also retained by graph-free bootstrap views.
    traffic: Option<Arc<crate::runtime::stats::RuntimeMetrics>>,
    capture_bootstrap: std::sync::OnceLock<Arc<DnsResolver>>,
    pub(super) editor_connector_dns: std::sync::OnceLock<Arc<ConnectorDnsContext>>,
    /// Proxy-endpoint views that differ by interface, TCP Fast Open or AAAA
    /// lookups, kept so their caches and upstream sessions outlive one dial.
    proxy_scopes: std::sync::Mutex<HashMap<ProxyDnsScope, Arc<DnsResolver>>>,
}

type ProxyDnsScope = (
    Option<crate::runtime::outbound::InterfaceBinding>,
    Option<bool>,
    bool,
);

pub(crate) struct FakeIpActivation<'a> {
    pool: tokio::sync::RwLockWriteGuard<'a, FakeIpPool>,
    store: Option<Arc<FakeIpStore>>,
    retirement: Option<spike_state::FakeIpStoreRetirement>,
}

impl FakeIpActivation<'_> {
    pub(crate) fn commit(mut self) {
        if let Some(retirement) = self.retirement.take() {
            retirement.commit();
        }
        if let Some(store) = &self.store {
            store.activate();
        }
        self.pool.set_store(self.store.take());
    }
}

impl DnsResolver {
    fn build_direct_doh_client(
        resolver: Weak<DnsResolver>,
        skip_cert_verify: bool,
    ) -> DirectDohClient {
        DirectDohClient::new(skip_cert_verify, move |host, port| {
            let resolver = resolver.clone();
            Box::pin(async move {
                let resolver = resolver.upgrade().context("direct DoH resolver retired")?;
                let traffic = resolver.physical_traffic_context();
                let (candidates, options) = traffic
                    .scope(async {
                        let candidates = if resolver.cfg.diagnostic_interface.is_some() {
                            let resolved = resolver.bootstrap_endpoint_addresses(&host, port).await;
                            resolved
                                .addresses()
                                .filter(|addresses| !addresses.is_empty())
                                .context(
                                    "DoH endpoint has no addresses on the requested interface",
                                )?
                                .iter()
                                .map(|address| SocketAddr::new(*address, port))
                                .collect()
                        } else {
                            // The previous direct client used OS resolution, not Host
                            // mappings or the active encrypted-DNS/policy graph.
                            tokio::net::lookup_host((host.as_str(), port))
                                .await
                                .context("resolve direct DoH endpoint")?
                                .collect()
                        };
                        let options = resolver.capture_direct_options(&host)?;
                        Ok::<_, anyhow::Error>((candidates, options))
                    })
                    .await?;
                Ok((traffic, candidates, options))
            })
        })
    }

    /// Keep endpoint resolution on the dial's snapshot, including inherited workers.
    /// A nested bootstrap dial with no resolver must shadow the caller's resolver.
    pub(crate) async fn scope_proxy_resolver<F: std::future::Future>(
        resolver: Option<Arc<DnsResolver>>,
        future: F,
    ) -> F::Output {
        let weak = resolver
            .as_ref()
            .map(|resolver| Arc::downgrade(resolver) as Weak<dyn std::any::Any + Send + Sync>);
        ConnectorDnsContext::scope_any_proxy_resolver(weak, future).await
    }

    pub(crate) fn upgrade_proxy_resolver(
        context: &ConnectorDnsContext,
    ) -> Option<Arc<DnsResolver>> {
        context.proxy_resolver_as::<DnsResolver>()
    }
}

#[cfg(test)]
mod inflight_limit_tests {
    use super::{DnsConfig, DnsResolver, MAX_DISTINCT_UPSTREAM_FLIGHTS};
    use std::{sync::Arc, time::Duration};

    #[tokio::test]
    async fn capacity_waiters_do_not_enter_the_inflight_map() {
        let resolver = DnsResolver::new(DnsConfig::default());
        let permits = Arc::clone(&resolver.inflight_permits)
            .acquire_many_owned(MAX_DISTINCT_UPSTREAM_FLIGHTS as u32)
            .await
            .expect("semaphore remains open");
        let task = tokio::spawn({
            let resolver = Arc::clone(&resolver);
            async move { resolver.resolve_singleflight("bounded.example").await }
        });

        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(!task.is_finished());
        assert!(resolver.inflight.lock().await.is_empty());

        task.abort();
        let _ = task.await;
        drop(permits);
        assert_eq!(
            resolver.inflight_permits.available_permits(),
            MAX_DISTINCT_UPSTREAM_FLIGHTS
        );
    }

    #[tokio::test]
    async fn static_hosts_do_not_wait_for_upstream_admission() {
        let address = "203.0.113.8".parse().unwrap();
        let resolver = DnsResolver::new(DnsConfig {
            static_hosts: [("static.example.test".to_string(), vec![address])].into(),
            ..Default::default()
        });
        let _permits = Arc::clone(&resolver.inflight_permits)
            .acquire_many_owned(MAX_DISTINCT_UPSTREAM_FLIGHTS as u32)
            .await
            .unwrap();
        assert_eq!(
            tokio::time::timeout(
                Duration::from_millis(100),
                resolver.resolve("static.example.test")
            )
            .await
            .unwrap(),
            vec![address],
        );
        assert!(resolver.inflight.lock().await.is_empty());
    }
}

#[derive(Clone)]
pub(super) struct EncryptedDnsOutbound {
    router: Arc<Router>,
    engine: Arc<PolicyEngine>,
    geoip: Arc<GeoDb>,
}

/// Outbound route chosen for an encrypted DNS endpoint.
struct EncryptedEndpointRoute {
    policy: String,
    resolved_addresses: ResolvedAddresses,
}

fn dns_upstream_probe_result<T>(
    server: String,
    started: Instant,
    result: std::result::Result<Result<T>, tokio::time::error::Elapsed>,
) -> DnsUpstreamProbe {
    match result {
        Ok(Ok(_)) => DnsUpstreamProbe {
            server,
            delay_us: Some(started.elapsed().as_micros().max(1) as u64),
            error: None,
        },
        Ok(Err(error)) => DnsUpstreamProbe {
            server,
            delay_us: None,
            error: Some(error.to_string()),
        },
        Err(_) => DnsUpstreamProbe {
            server,
            delay_us: None,
            error: Some("timed out".to_owned()),
        },
    }
}

/// Outcome of applying `[Host]` to a lookup made by an L3 session.
pub(crate) enum SessionHostItem {
    /// No item, or an item a session does not apply (`script:`, or `server:`
    /// that returned nothing): the session resolves the original name.
    Unmapped,
    /// Static or `server:` answer for the name.
    Addresses(Vec<IpAddr>),
    /// Alias target: the session resolves this name instead, without another
    /// `[Host]` match.
    Alias(String),
    /// An item that failed validation; the lookup fails closed.
    Invalid,
}

impl DnsResolver {
    pub fn capture_editor_physical_network(
        &self,
        engine: &Arc<PolicyEngine>,
    ) -> Result<EditorPhysicalNetwork> {
        let network = EditorPhysicalNetwork {
            network_context: self.cfg.network_context.clone(),
            interface: engine.dial_options().interface,
            capture: self
                .cfg
                .capture_dns
                .as_ref()
                .map(|capture| Arc::new(capture.fork_for_editor())),
        };
        network.verify_source(self, engine)?;
        if let Some(capture) = &network.capture {
            anyhow::ensure!(
                network.interface == Some(capture.physical_interface()),
                "Editor physical interface and helper DNS are inconsistent"
            );
        }
        Ok(network)
    }

    /// Configure the source-built resolver in place, preserving its router,
    /// Host mappings and weak script bindings. No operation is started here.
    pub fn configure_source_editor_connectors(&self) -> Result<()> {
        let storage = self
            .outbound
            .as_ref()
            .and_then(|outbound| outbound.engine.editor_storage_lease())
            .context("Source editor connectors require owned storage")?;
        storage.verify()?;
        self.editor_connector_dns
            .set(ConnectorDnsContext::new_with_storage(
                self.cfg.capture_dns.clone(),
                Some(storage.clone()),
            ))
            .map_err(|_| anyhow::anyhow!("Editor connector DNS context already configured"))
    }

    /// Stop admission synchronously when a root owner is abandoned. This does
    /// not acknowledge worker exit or authorize storage cleanup.
    pub fn close_proxy_editor_admission(&self) -> Result<()> {
        let context = self
            .editor_connector_dns
            .get()
            .context("Closing admission requires an editor DNS context")?;
        context.close_admission();
        Ok(())
    }

    /// Stop admission, release this editor engine's pooled transports and await
    /// task / child acknowledgement. Owners must first stop root operations and
    /// must release returned references before cleaning private storage.
    #[doc(hidden)]
    pub async fn retire_proxy_editor_context(&self, timeout: Duration) -> Result<()> {
        anyhow::ensure!(
            !timeout.is_zero() && timeout <= Duration::from_secs(30),
            "Editor context retirement timeout must be in (0, 30s]"
        );
        let context = self
            .editor_connector_dns
            .get()
            .context("Context retirement requires an editor DNS context")?;
        let outbound = self
            .outbound
            .as_ref()
            .context("Editor context retirement requires outbound dependencies")?;
        context.close_admission();
        context
            .scope(async {
                outbound.engine.clear_policy_scoped_sessions();
            })
            .await;
        let (tasks, children) = tokio::join!(
            context.retire_tasks(timeout),
            context.retire_children(timeout),
        );
        match (tasks, children) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(tasks), Err(children)) => anyhow::bail!(
                "Editor context retirement failed: tasks: {tasks:#}; children: {children:#}"
            ),
            (Err(error), _) => Err(error).context("Retire editor tasks"),
            (_, Err(error)) => Err(error).context("Retire editor children"),
        }
    }

    /// Close worker admission, cancel asynchronous workers, and await capture
    /// release. Running blocking work retains ownership until it returns.
    #[doc(hidden)]
    pub async fn retire_proxy_editor_tasks(&self, timeout: Duration) -> Result<()> {
        self.editor_connector_dns
            .get()
            .context("Task retirement requires an editor DNS context")?
            .retire_tasks(timeout)
            .await
    }

    /// Close child admission and await acknowledged exit before deleting any
    /// editor storage. The caller must first stop operations and release sessions.
    #[doc(hidden)]
    pub async fn retire_proxy_editor_children(&self, timeout: Duration) -> Result<()> {
        self.editor_connector_dns
            .get()
            .context("Child retirement requires an editor DNS context")?
            .retire_children(timeout)
            .await
    }

    /// Carry the editor's physical DNS view into transport resolution. Spawned
    /// workers must explicitly inherit the scope before leaving this future.
    #[doc(hidden)]
    pub async fn scope_proxy_editor_connectors<F: std::future::Future>(
        &self,
        future: F,
    ) -> Result<F::Output> {
        let context = self
            .editor_connector_dns
            .get()
            .context("Connector scope requires an editor DNS context")?;
        context.ensure_tasks_open()?;
        #[cfg(unix)]
        if let Some(storage) = self
            .outbound
            .as_ref()
            .and_then(|outbound| outbound.engine.editor_storage_lease())
        {
            storage.verify()?;
        }
        Ok(context.scope(future).await)
    }

    /// Build independent router/DNS state from the loaded runtime. The caller
    /// must supply its isolated draft engine and bind source/network revisions.
    /// Root cancellation, entering connector DNS scopes and complete session
    /// teardown are not established by this constructor.
    #[doc(hidden)]
    pub fn fork_proxy_editor_context(
        &self,
        engine: Arc<PolicyEngine>,
    ) -> Result<(Arc<Router>, Arc<Self>)> {
        let source = self
            .outbound
            .as_ref()
            .context("Editor DNS context requires loaded outbound dependencies")?;
        anyhow::ensure!(
            !Arc::ptr_eq(&source.engine, &engine),
            "Editor DNS context must not reuse the active policy engine"
        );
        engine
            .runtime_directories()
            .validate_editor_isolation(source.engine.runtime_directories())?;
        #[cfg(unix)]
        let storage = engine.editor_storage_lease().cloned();
        #[cfg(unix)]
        if let Some(storage) = &storage {
            storage.verify()?;
        }
        let router = Arc::new(source.router.fork_proxy_editor_context());
        let mut cfg = self.cfg.clone();
        cfg.reject_tracker = Arc::new(self.cfg.reject_tracker.fork_for_editor());
        self.capture_editor_physical_network(&source.engine)?
            .configure_dns(&mut cfg)?;
        let resolver =
            Self::new_with_outbound(cfg, Arc::clone(&router), engine, Arc::clone(&source.geoip));
        #[cfg(unix)]
        let context = match storage {
            Some(storage) => ConnectorDnsContext::new_with_storage(
                resolver.cfg.capture_dns.clone(),
                Some(storage),
            ),
            None => ConnectorDnsContext::new(resolver.cfg.capture_dns.clone()),
        };
        #[cfg(not(unix))]
        let context = ConnectorDnsContext::new(resolver.cfg.capture_dns.clone());
        resolver
            .editor_connector_dns
            .set(context)
            .map_err(|_| anyhow::anyhow!("Editor connector DNS context already configured"))?;
        if let Some(scripts) = router.current_script_runtime() {
            let outbound = resolver
                .outbound
                .as_ref()
                .expect("editor outbound dependencies");
            scripts.attach_for_editor_any(
                &router,
                &outbound.engine,
                &resolver,
                Arc::clone(&outbound.geoip),
            );
        }
        Ok((router, resolver))
    }

    #[cfg(any(test, feature = "bench-internals"))]
    pub fn new(cfg: DnsConfig) -> Arc<Self> {
        Self::new_inner(cfg, None)
    }

    pub(crate) fn new_with_outbound(
        cfg: DnsConfig,
        router: Arc<Router>,
        engine: Arc<PolicyEngine>,
        geoip: Arc<GeoDb>,
    ) -> Arc<Self> {
        Self::new_inner(
            cfg,
            Some(EncryptedDnsOutbound {
                router,
                engine,
                geoip,
            }),
        )
    }

    pub(crate) async fn new_persistent_with_outbound(
        cfg: DnsConfig,
        router: Arc<Router>,
        engine: Arc<PolicyEngine>,
        geoip: Arc<GeoDb>,
        fake_store: Arc<FakeIpStore>,
        previous: Option<&Self>,
    ) -> Arc<Self> {
        Self::new_inner_persistent(
            cfg,
            Some(EncryptedDnsOutbound {
                router,
                engine,
                geoip,
            }),
            fake_store,
            previous,
        )
        .await
    }

    fn new_inner(cfg: DnsConfig, outbound: Option<EncryptedDnsOutbound>) -> Arc<Self> {
        let traffic = outbound
            .as_ref()
            .map(|outbound| outbound.engine.runtime_metrics());
        Self::new_inner_with_traffic(cfg, outbound, traffic)
    }

    fn new_inner_with_traffic(
        cfg: DnsConfig,
        outbound: Option<EncryptedDnsOutbound>,
        traffic: Option<Arc<crate::runtime::stats::RuntimeMetrics>>,
    ) -> Arc<Self> {
        Self::new_inner_with_fake_store(
            cfg,
            outbound,
            None,
            Arc::new(RwLock::new(FakeIpPool::new())),
            traffic,
        )
    }

    pub(super) async fn new_inner_persistent(
        cfg: DnsConfig,
        outbound: Option<EncryptedDnsOutbound>,
        fake_store: Arc<FakeIpStore>,
        previous: Option<&Self>,
    ) -> Arc<Self> {
        if let Some(error) = fake_store.take_load_warning() {
            warn!(error = %error, "persisted fake-IP state ignored");
        }
        let fake = if let Some(previous) = previous {
            Arc::clone(&previous.fake)
        } else {
            let mut pool = FakeIpPool::new();
            pool.restore(
                fake_store.snapshot().await,
                Instant::now(),
                unix_time_seconds(),
            );
            pool.set_store(Some(Arc::clone(&fake_store)));
            Arc::new(RwLock::new(pool))
        };
        let traffic = outbound
            .as_ref()
            .map(|outbound| outbound.engine.runtime_metrics());
        Self::new_inner_with_fake_store(cfg, outbound, Some(fake_store), fake, traffic)
    }

    /// Keep allocation locked between preparing the durable projection and
    /// the infallible snapshot commit. Dropping the guard leaves the old owner.
    pub(crate) async fn prepare_fake_ip_activation(&self) -> Result<FakeIpActivation<'_>> {
        let pool = self.fake.write().await;
        let mut retirement = None;
        if let Some(store) = &self.fake_store
            && pool
                .store()
                .is_none_or(|current| !Arc::ptr_eq(current, store))
        {
            if let Some(current) = pool.store() {
                retirement = Some(current.prepare_retirement().await);
            }
            store
                .replace(&pool.persisted_snapshot(Instant::now(), unix_time_seconds(), false))
                .await?;
        }
        Ok(FakeIpActivation {
            pool,
            store: self.fake_store.clone(),
            retirement,
        })
    }

    fn new_inner_with_fake_store(
        mut cfg: DnsConfig,
        outbound: Option<EncryptedDnsOutbound>,
        fake_store: Option<Arc<FakeIpStore>>,
        fake: Arc<RwLock<FakeIpPool>>,
        traffic: Option<Arc<crate::runtime::stats::RuntimeMetrics>>,
    ) -> Arc<Self> {
        crate::runtime::ensure_rustls_provider();
        if let Some(context) = cfg.capture_dns.as_mut() {
            *context = context.with_tfo_override(cfg.tfo_override);
        }
        if cfg.follow_outbound {
            info!("dns: encrypted DNS follows outbound rules and policy selection");
        }
        if !cfg.encrypted.is_empty() {
            info!(
                count = cfg.encrypted.len(),
                skip_cert = cfg.skip_cert_verify,
                "dns: dedicated stream/encrypted upstreams configured"
            );
        } else if cfg.encrypted_configured {
            warn!(
                "dns: dedicated DNS was explicitly configured but no supported upstream is usable; target queries will fail closed"
            );
        }
        let skip_cert_verify = cfg.skip_cert_verify;
        Arc::new_cyclic(|weak_self| Self {
            weak_self: weak_self.clone(),
            cfg,
            cache: RwLock::new(HashMap::new()),
            cache_clock: AtomicU64::new(1),
            cache_resolver_id: NEXT_DNS_RESOLVER_ID.fetch_add(1, Ordering::Relaxed),
            cache_epoch: AtomicU64::new(1),
            refreshing: Arc::new(std::sync::Mutex::new(std::collections::HashSet::new())),
            refresh_successes_total: AtomicU64::new(0),
            refresh_failures_total: AtomicU64::new(0),
            fake,
            real: RwLock::new(RealIpDomainMap::default()),
            fake_store,
            inflight: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            inflight_permits: Arc::new(tokio::sync::Semaphore::new(MAX_DISTINCT_UPSTREAM_FLIGHTS)),
            flight_ids: AtomicU64::new(0),
            http: arc_swap::ArcSwap::from_pointee(Self::build_direct_doh_client(
                weak_self.clone(),
                skip_cert_verify,
            )),
            tcp_pool: PlainTcpPool::default(),
            dot_pool: DotPool::default(),
            doq_pool: SessionCache::new(
                DOQ_POOL_CAPACITY,
                crate::runtime::outbound::pool_metrics::telemetry("dns-doq"),
            ),
            doh3_pool: SessionCache::new(
                DOH3_POOL_CAPACITY,
                crate::runtime::outbound::pool_metrics::telemetry("dns-doh3"),
            ),
            outbound_dns_pool: OutboundDnsConnPool::default(),
            bootstrap_addresses: std::sync::Mutex::new(HashMap::new()),
            outbound,
            traffic,
            capture_bootstrap: std::sync::OnceLock::new(),
            editor_connector_dns: std::sync::OnceLock::new(),
            proxy_scopes: std::sync::Mutex::new(HashMap::new()),
        })
    }

    pub fn config(&self) -> &DnsConfig {
        &self.cfg
    }

    pub(super) fn physical_traffic_context(&self) -> spike_transport::tasks::WorkerContext {
        match &self.traffic {
            Some(metrics) => metrics.outbound_traffic_context(),
            None => spike_transport::tasks::WorkerContext::capture()
                .with_tcp_traffic(spike_transport::TcpTrafficContext::default())
                .with_udp_traffic(spike_transport::UdpTrafficContext::default()),
        }
    }

    pub(super) fn udp_traffic_context(&self) -> spike_transport::UdpTrafficContext {
        self.traffic
            .as_ref()
            .map(|metrics| metrics.udp_traffic_context())
            .unwrap_or_default()
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    pub(super) fn meter_accepted_tcp(
        &self,
        stream: TcpStream,
    ) -> spike_transport::MeteredStream<TcpStream> {
        self.traffic
            .as_ref()
            .map(|metrics| metrics.tcp_traffic_context())
            .unwrap_or_default()
            .meter(stream)
    }

    pub(crate) fn cache_token(&self) -> DnsCacheToken {
        DnsCacheToken {
            resolver_id: self.cache_resolver_id,
            epoch: self.cache_epoch.load(Ordering::Acquire),
        }
    }

    /// Select the local `[Host]` destination for a proxied request without
    /// invoking resolver mappings. The first matching item wins, matching
    /// normal local-host lookup ordering: an address item yields one of its
    /// addresses at random, without filtering by the IP family setting, an
    /// alias item (with or without its own `server:`) yields its
    /// target hostname verbatim for the remote side to resolve, and
    /// `server:`-only, script, or invalid items yield nothing.
    pub(crate) fn local_proxy_target(&self, host: &str) -> Option<LocalProxyTarget> {
        let host = normalize_name(host);
        if host.parse::<IpAddr>().is_ok() {
            return None;
        }
        let addresses = if self.cfg.host_mappings.is_empty() {
            self.cfg.static_hosts.get(&host)?
        } else {
            let mapping = matching_host_mapping(&self.cfg.host_mappings, &host)?;
            match &mapping.action {
                HostMappingAction::Addresses(addresses) => addresses,
                HostMappingAction::Alias { target, .. } => {
                    return local_proxy_alias_target(target);
                }
                HostMappingAction::Resolvers(_)
                | HostMappingAction::Script(_)
                | HostMappingAction::Invalid => return None,
            }
        };
        choose_local_proxy_address(addresses, |len| rand::random_range(0..len))
            .map(LocalProxyTarget::Address)
    }

    fn encrypted_dns_enabled(&self) -> bool {
        self.cfg.encrypted_configured || !self.cfg.encrypted.is_empty()
    }

    pub(super) fn host_lookup(&self, host: &str) -> HostLookup<'_> {
        let current = normalize_name(host);
        if self.cfg.host_mappings.is_empty() {
            if let Some(addresses) = self.cfg.static_hosts.get(&current) {
                return HostLookup::Addresses {
                    name: current,
                    addresses,
                };
            }
            return HostLookup::None { name: current };
        }
        let Some(mapping) = matching_host_mapping(&self.cfg.host_mappings, &current) else {
            return HostLookup::None { name: current };
        };
        match &mapping.action {
            HostMappingAction::Addresses(addresses) => HostLookup::Addresses {
                name: current,
                addresses,
            },
            HostMappingAction::Resolvers(resolvers) => HostLookup::Resolvers {
                name: current,
                resolvers,
            },
            // One hop: the target goes to the upstream ladder and is not
            // matched against `[Host]` again, so a wildcard may name a target
            // inside its own zone without looping.
            HostMappingAction::Alias { target, resolvers } => HostLookup::Alias {
                name: target.clone(),
                resolvers: resolvers.as_deref(),
            },
            HostMappingAction::Script(script) => HostLookup::Script {
                name: current,
                script: script.clone(),
            },
            HostMappingAction::Invalid => HostLookup::Invalid,
        }
    }

    /// Applies `[Host]` to a lookup made by an L3 session (WireGuard or
    /// Tailscale) that resolves names with its own DNS. It reuses
    /// [`Self::host_lookup`] and the item's `server:` list, so the grammar is
    /// the one the main resolver uses. Script items are not consulted here.
    pub(crate) async fn resolve_host_item(&self, host: &str) -> SessionHostItem {
        match self.host_lookup(host) {
            HostLookup::None { .. } | HostLookup::Script { .. } => SessionHostItem::Unmapped,
            HostLookup::Invalid => SessionHostItem::Invalid,
            HostLookup::Addresses { addresses, .. } => {
                SessionHostItem::Addresses(addresses.to_vec())
            }
            HostLookup::Resolvers { name, resolvers } => {
                match self.query_host_resolvers(resolvers, &name).await.0 {
                    Some(answer) if !answer.ips.is_empty() => {
                        SessionHostItem::Addresses(answer.ips)
                    }
                    _ => SessionHostItem::Unmapped,
                }
            }
            HostLookup::Alias { name, resolvers } => {
                if let Some(resolvers) = resolvers
                    && let (Some(answer), _) = self.query_host_resolvers(resolvers, &name).await
                    && !answer.ips.is_empty()
                {
                    return SessionHostItem::Addresses(answer.ips);
                }
                SessionHostItem::Alias(name)
            }
        }
    }

    /// Relays a DNS query whose answer cannot be represented by the address
    /// cache. The upstream ladder mirrors real-address resolution, but keeps
    /// the complete wire response so record types, rcodes, and every section
    /// retain their original semantics.
    pub(super) async fn relay_message(&self, query: &[u8], host: &str) -> Result<Vec<u8>> {
        let mut last_error = None;
        let mut explicit_resolver = false;

        match self.host_lookup(host) {
            HostLookup::Resolvers { resolvers, .. } => {
                explicit_resolver = true;
                match self.relay_host_resolvers(resolvers, query).await {
                    Ok(response) => return Ok(response),
                    Err(error) => last_error = Some(error.context("domain DNS servers failed")),
                }
            }
            HostLookup::Invalid => bail!("invalid [Host] mapping for `{host}`"),
            HostLookup::None { .. } if self.cfg.host_mappings.is_empty() => {
                if let Some(servers) = domain_servers_for(&self.cfg.domain_servers, host) {
                    explicit_resolver = true;
                    match race_first_response(
                        servers
                            .iter()
                            .map(|server| self.relay_plain(*server, query)),
                    )
                    .await
                    {
                        Ok(response) => return Ok(response),
                        Err(error) => {
                            last_error = Some(error.context("domain DNS servers failed"));
                        }
                    }
                }
            }
            HostLookup::None { .. }
            | HostLookup::Alias { .. }
            | HostLookup::Addresses { .. }
            | HostLookup::Script { .. } => {}
        }

        if !explicit_resolver && uses_system_hostname_resolver(host) {
            return self
                .system_message(query)
                .await
                .context("system resolver failed for special hostname");
        }

        if self.encrypted_dns_enabled() {
            if self.cfg.encrypted.is_empty() {
                bail!("dedicated DNS was configured but no supported upstream is available");
            }
            return race_first_response(
                self.cfg
                    .encrypted
                    .iter()
                    .map(|upstream| self.exchange_relay_message(upstream, query)),
            )
            .await
            .context("dedicated DNS upstreams failed");
        }

        if !self.cfg.servers.is_empty() {
            match race_first_response(
                self.cfg
                    .servers
                    .iter()
                    .map(|server| self.relay_plain(*server, query)),
            )
            .await
            {
                Ok(response) => return Ok(response),
                Err(error) => last_error = Some(error.context("plain DNS servers failed")),
            }
        }

        if self.cfg.use_system_resolvers {
            if self.cfg.capture_dns.is_some() {
                return self.system_message(query).await;
            }
            match system_dns_servers() {
                Ok(system_servers) => match race_first_response(
                    system_servers
                        .into_iter()
                        .filter(|server| self.cfg.ipv6 || server.is_ipv4())
                        .map(|server| self.relay_plain(server, query)),
                )
                .await
                {
                    Ok(response) => return Ok(response),
                    Err(error) => last_error = Some(error.context("system DNS servers failed")),
                },
                Err(error) => {
                    last_error = Some(match last_error {
                        Some(previous) => {
                            error.context(format!("previous DNS tier failed: {previous:#}"))
                        }
                        None => error,
                    })
                }
            }
        }

        if self.cfg.failed_servers.is_empty() {
            return Err(last_error.unwrap_or_else(|| anyhow::anyhow!("DNS resolver chain failed")));
        }

        match race_first_response(
            self.cfg
                .failed_servers
                .iter()
                .map(|server| self.relay_failed_server(server, query)),
        )
        .await
        {
            Ok(response) => Ok(response),
            Err(error) => Err(match last_error {
                Some(previous) => error.context(format!("previous DNS tier failed: {previous:#}")),
                None => error.context("failed-server DNS endpoints failed"),
            }),
        }
    }

    async fn relay_host_resolvers(
        &self,
        resolvers: &[HostResolverEndpoint],
        query: &[u8],
    ) -> Result<Vec<u8>> {
        race_first_response(resolvers.iter().map(|resolver| async move {
            match resolver {
                HostResolverEndpoint::Plain(server) => self.relay_plain(*server, query).await,
                HostResolverEndpoint::Encrypted(upstream) => {
                    self.exchange_relay_message(upstream, query).await
                }
                HostResolverEndpoint::System if self.cfg.capture_dns.is_some() => {
                    self.system_message(query).await
                }
                HostResolverEndpoint::ForceSystem if self.cfg.capture_dns.is_some() => {
                    self.force_system_message(query).await
                }
                HostResolverEndpoint::System if self.cfg.fake_ip_enabled => {
                    race_first_response(
                        system_dns_servers()?
                            .into_iter()
                            .map(|server| self.relay_plain(server, query)),
                    )
                    .await
                }
                HostResolverEndpoint::System | HostResolverEndpoint::ForceSystem => {
                    self.system_message(query).await
                }
            }
        }))
        .await
    }

    async fn relay_failed_server(
        &self,
        upstream: &DnsFallbackUpstream,
        query: &[u8],
    ) -> Result<Vec<u8>> {
        match upstream {
            DnsFallbackUpstream::Udp(server) => self.relay_plain(*server, query).await,
            DnsFallbackUpstream::Tcp { host, port } => {
                let response = self.tcp_exchange_direct(host, *port, query).await?;
                validate_dns_response_for_relay(query, &response, false)?;
                Ok(response)
            }
        }
    }

    pub(super) fn pre_matching_policy(
        &self,
        host: &str,
        client: Option<SocketAddr>,
    ) -> Option<String> {
        let outbound = self.outbound.as_ref()?;
        let detail = outbound.router.match_pre_matching(
            &RequestMeta {
                host: host.to_string(),
                protocol: Some("DNS".into()),
                src_ip: client.map(|address| address.ip()),
                src_port: client.map(|address| address.port()),
                ..Default::default()
            },
            Some(&outbound.geoip),
        )?;
        Some(detail.policy)
    }

    async fn exchange_relay_message(
        &self,
        upstream: &EncryptedUpstream,
        query: &[u8],
    ) -> Result<Vec<u8>> {
        let response = self.exchange_encrypted(upstream, query).await?;
        validate_dns_response_for_relay(query, &response, false)?;
        Ok(response)
    }

    pub(crate) fn should_hijack(&self, destination: SocketAddr) -> bool {
        self.cfg
            .hijack_rules
            .iter()
            .any(|rule| rule.matches(destination))
    }

    /// Reverse fake-IP → domain for transparent data-plane routing.
    /// Every transparent connection asks this, so only a stale lease takes
    /// the write lock.
    pub async fn fake_ip_domain(&self, ip: IpAddr) -> Option<String> {
        let now = Instant::now();
        {
            let pool = self.fake.read().await;
            match pool.peek_domain(ip, now) {
                (Some(name), _) => return Some(name.to_string()),
                (None, false) => return None,
                (None, true) => {}
            }
        }
        self.fake
            .write()
            .await
            .lookup_domain(ip, now)
            .map(|s| s.to_string())
    }

    /// Inspect active leases without allocating, renewing, or expiring them.
    pub(crate) async fn virtual_ip_entries(
        &self,
        query: &str,
    ) -> Result<(String, bool, Vec<ControlVirtualIpEntry>)> {
        let query = validate_query_name(query)?;
        let now = Instant::now();
        let pool = self.fake.read().await;
        let entries = pool.virtual_ip_entries(&query, now);
        Ok((query, self.cfg.fake_ip_enabled, entries))
    }

    /// Recover the domain associated with a transparent destination.
    /// Fake addresses suppress the synthetic destination IP; redir-host
    /// mappings retain the real IP so ordered IP rules can still evaluate it.
    pub(crate) async fn transparent_target(
        &self,
        client: IpAddr,
        destination: IpAddr,
    ) -> TransparentDnsTarget {
        if let Some(host) = self.fake_ip_domain(destination).await {
            return TransparentDnsTarget { host, ip: None };
        }
        let host = self
            .real
            .read()
            .await
            .lookup(client, destination, Instant::now())
            .unwrap_or_else(|| destination.to_string());
        TransparentDnsTarget {
            host,
            ip: Some(destination),
        }
    }

    pub(super) async fn remember_real_answers(
        &self,
        client: IpAddr,
        name: &str,
        addresses: &[IpAddr],
    ) {
        if !addresses.is_empty() {
            self.real
                .write()
                .await
                .remember(client, name, addresses, Instant::now());
        }
    }

    /// Whether this host must use real IP (always-real-ip list or static mapping).
    pub fn must_real_ip(&self, host: &str, port: u16) -> bool {
        if host.parse::<IpAddr>().is_ok() {
            return true;
        }
        if uses_system_hostname_resolver(host) {
            return true;
        }
        if matches!(self.host_lookup(host), HostLookup::Addresses { .. }) {
            return true;
        }
        self.cfg.always_real_ip.matches(host, port)
    }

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

    /// Resolve a proxy endpoint for one dial. `ipv6` is the proxy's own
    /// address-family choice and also enables AAAA lookups when the global
    /// IPv6 setting is off; the caller filters by its IP version.
    pub(crate) async fn resolve_proxy_endpoint(
        &self,
        host: &str,
        ipv6: bool,
        binding: Option<crate::runtime::outbound::InterfaceBinding>,
        tfo_override: Option<bool>,
    ) -> Result<Vec<IpAddr>> {
        let ipv6 = ipv6 || self.cfg.ipv6;
        if binding.is_none() && self.cfg.tfo_override == tfo_override && ipv6 == self.cfg.ipv6 {
            return Ok(self.resolve_proxy_server(host).await);
        }
        let normalized = normalize_name(host);
        // Encrypted upstreams are queried over the bound interface by the
        // scoped resolver below; only plain setups use the system servers.
        if let Some(binding) = binding
            && !self.encrypted_dns_enabled()
            && matches!(self.host_lookup(host), HostLookup::None { name } if name == normalized)
            && domain_servers_for(&self.cfg.domain_servers, host).is_none()
        {
            return endpoint_addresses_on_interface(host, ipv6, binding, tfo_override).await;
        }
        let scoped = {
            let mut scopes = self
                .proxy_scopes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Arc::clone(
                scopes
                    .entry((binding, tfo_override, ipv6))
                    .or_insert_with(|| {
                        // Explicit Host DNS still uses the policy's requested physical interface.
                        let mut cfg = self.cfg.clone();
                        cfg.ipv6 = ipv6;
                        cfg.tfo_override = tfo_override;
                        if let Some(binding) = binding {
                            cfg.diagnostic_interface = Some(binding);
                            cfg.follow_outbound = false;
                        }
                        Self::new_inner_with_traffic(
                            cfg,
                            self.outbound.clone(),
                            self.traffic.clone(),
                        )
                    }),
            )
        };
        Ok(scoped.resolve_proxy_server(host).await)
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

    pub(super) async fn resolve_for_client_family(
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
                };
            }
            _ => {
                return ClientAddressResolution {
                    ips: self.resolve_inner(&host_l, false).await,
                    expires_at: None,
                    fake: false,
                    upstream_failed: false,
                };
            }
        };
        if client_family.is_some_and(|client_family| client_family != family) {
            return ClientAddressResolution {
                ips: Vec::new(),
                expires_at: None,
                fake: false,
                upstream_failed: false,
            };
        }
        if !matches!(qtype, 1 | 28) {
            return ClientAddressResolution {
                ips: self.resolve_inner(&host_l, false).await,
                expires_at: None,
                fake: false,
                upstream_failed: false,
            };
        }
        match self.allocate_fake_ip(&host_l, family).await {
            Some(fake) => ClientAddressResolution {
                ips: vec![fake],
                expires_at: None,
                fake: true,
                upstream_failed: false,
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

    pub(crate) async fn query_diagnostic_on_interface(
        &self,
        name: &str,
        qtype: u16,
        interface: &str,
    ) -> Result<DnsQueryDiagnostic> {
        let binding = crate::runtime::outbound::InterfaceBinding::new(interface, false, false)?;
        if let Err(error) =
            crate::runtime::transport::socket::interface_index_by_name(binding.name())
        {
            bail!("DNS interface `{interface}` is unavailable: {error}");
        }
        let mut cfg = self.cfg.clone();
        cfg.diagnostic_interface = Some(binding);
        cfg.follow_outbound = false;
        let isolated =
            Self::new_inner_with_traffic(cfg, self.outbound.clone(), self.traffic.clone());
        isolated.query_diagnostic(name, qtype, false).await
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

    pub(super) async fn allocate_fake_ip(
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
        let Some(store) = pool.store() else {
            return Some(address);
        };
        // Dropped reservations must leave the projection too, or they would
        // keep counting against its size limit.
        let result = if pool.retired_reservations() < retired {
            store
                .replace_deferred(&pool.persisted_snapshot(now, now_unix, false))
                .await
        } else if let Some(lease) = pool.persisted_lease(name, family, address, now, now_unix) {
            store.upsert_deferred(lease).await
        } else {
            Ok(())
        };
        if let Err(error) = result {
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
        let (store, snapshot) = {
            let pool = self.fake.read().await;
            let snapshot = pool.persisted_snapshot(Instant::now(), unix_time_seconds(), true);
            (pool.clone_store(), snapshot)
        };
        if let Some(store) = store {
            store
                .persist(&snapshot)
                .await
                .context("clear persisted fake-IP state")?;
        }
        let fake_ip_entries_removed = {
            let mut pool = self.fake.write().await;
            let now = Instant::now();
            if let Some(store) = pool.store() {
                store
                    .replace_deferred(&pool.persisted_snapshot(now, unix_time_seconds(), true))
                    .await
                    .context("clear persisted fake-IP state")?;
            }
            pool.retire_all(now)
        };
        let real_ip_mappings_removed = self.real.write().await.clear();
        Ok(DnsFlushResult {
            cache_entries_removed,
            fake_ip_entries_removed,
            real_ip_mappings_removed,
        })
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows, test))]
    pub(crate) async fn invalidate_network_state(&self) -> usize {
        let cache_entries_removed = {
            let mut cache = self.cache.write().await;
            let removed = cache.len();
            cache.clear();
            self.cache_epoch.fetch_add(1, Ordering::Release);
            removed
        };
        self.clear_endpoint_answers();
        self.refreshing
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
        self.real.write().await.clear();
        self.inflight.lock().await.clear();
        self.bootstrap_addresses
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
        self.tcp_pool.clear();
        self.dot_pool.clear();
        self.doq_pool.retain(|_| false);
        self.doh3_pool.retain(|_| false);
        self.outbound_dns_pool.clear();
        self.http.store(Arc::new(Self::build_direct_doh_client(
            self.weak_self.clone(),
            self.cfg.skip_cert_verify,
        )));
        cache_entries_removed
    }

    pub(crate) async fn dump_cache(&self, limit: usize) -> Vec<DnsCacheDumpEntry> {
        let now = Instant::now();
        let cache = self.cache.read().await;
        let mut entries = cache
            .iter()
            .map(|(name, entry)| DnsCacheDumpEntry {
                domain: name.clone(),
                address: entry.ips.iter().map(ToString::to_string).collect(),
                expires_in: entry.expires.saturating_duration_since(now).as_secs(),
                server: entry.server.clone(),
            })
            .collect::<Vec<_>>();
        drop(cache);
        entries.sort_by(|left, right| left.domain.cmp(&right.domain));
        if entries.len() > limit {
            entries.truncate(limit);
        }
        entries
    }

    pub(crate) async fn measure_delay(&self) -> Result<u64, String> {
        let started = Instant::now();
        let name = "dns-delay.invalid";
        let query = build_probe_query(name).map_err(|error| error.to_string())?;
        let response = self
            .relay_message(&query, name)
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

    pub(crate) async fn dump_records(&self, limit: usize) -> Vec<DnsRecordDumpEntry> {
        let mut records = self
            .cfg
            .host_mappings
            .iter()
            .map(|mapping| {
                let mut record = DnsRecordDumpEntry {
                    kind: "local",
                    domain: mapping.pattern.clone(),
                    value: Vec::new(),
                    server: None,
                    interface: None,
                    comment: None,
                    expires: None,
                };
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
            .collect::<Vec<_>>();
        // Preserve legacy programmatic configurations without duplicating profile mappings.
        for (domain, ips) in &self.cfg.static_hosts {
            if !records.iter().any(|record| record.domain == *domain) {
                records.push(DnsRecordDumpEntry {
                    kind: "local",
                    domain: domain.clone(),
                    value: ips.iter().map(ToString::to_string).collect(),
                    server: None,
                    interface: None,
                    comment: None,
                    expires: None,
                });
            }
        }
        if self.cfg.read_etc_hosts {
            records.extend(crate::runtime::etc_hosts::snapshot().await.iter().map(
                |(domain, ips)| DnsRecordDumpEntry {
                    kind: "system",
                    domain: domain.clone(),
                    value: ips.iter().map(ToString::to_string).collect(),
                    server: None,
                    interface: None,
                    comment: Some("/etc/hosts".into()),
                    expires: None,
                },
            ));
        }
        records.extend(
            self.dump_cache(limit)
                .await
                .into_iter()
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
        records.sort_by(|left, right| {
            let order = |kind| match kind {
                "local" => 0,
                "system" => 1,
                _ => 2,
            };
            order(left.kind)
                .cmp(&order(right.kind))
                .then(left.domain.cmp(&right.domain))
        });
        records.truncate(limit);
        records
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

    async fn run_host_chain(&self, host: &str) -> Arc<UpstreamOutcome> {
        let normalized_host = normalize_name(host);
        let absolute_simple = is_absolute_simple_name(host);
        let lookup = self.host_lookup(host);
        let mut steps = Vec::new();
        let started = Instant::now();
        let mut script_status = "skipped";
        if let HostLookup::Script { name, script } = &lookup
            && let Some(runtime) = self
                .outbound
                .as_ref()
                .and_then(|outbound| outbound.router.current_script_runtime())
        {
            match runtime.run_dns(script, name).await {
                Ok(Some(result)) => {
                    if let Some(addresses) = result.addresses {
                        record_dns_step(&mut steps, true, "script", "success", started);
                        return Arc::new(UpstreamOutcome {
                            ips: addresses,
                            expires_at: result.ttl.and_then(|ttl| Instant::now().checked_add(ttl)),
                            source: "script",
                            server: None,
                            failed: false,
                            steps,
                        });
                    }
                    if let Some(servers) = result.servers {
                        let endpoints = servers
                            .into_iter()
                            .filter_map(|server| {
                                parse_host_resolvers(&server)
                                    .and_then(|items| items.into_iter().next())
                            })
                            .collect::<Vec<_>>();
                        if !endpoints.is_empty() {
                            let (found, _) = self.query_host_resolvers(&endpoints, name).await;
                            if let Some(found) = found {
                                record_dns_step(&mut steps, true, "script", "success", started);
                                return Arc::new(UpstreamOutcome {
                                    ips: found.ips,
                                    expires_at: found
                                        .ttl
                                        .or(result.ttl)
                                        .and_then(|ttl| Instant::now().checked_add(ttl)),
                                    source: "script-server",
                                    server: found.server,
                                    failed: false,
                                    steps,
                                });
                            }
                        }
                        script_status = "failed";
                    }
                }
                Ok(None) => script_status = "fallback",
                Err(error) => {
                    script_status = "failed";
                    warn!(script = %script, error = %error, "DNS script failed");
                }
            }
        } else if matches!(lookup, HostLookup::Script { .. }) {
            script_status = "unavailable";
        }
        record_dns_step(&mut steps, true, "script", script_status, started);
        let started = Instant::now();
        let mut ips = match &lookup {
            HostLookup::Addresses { addresses, .. } => addresses.to_vec(),
            _ => Vec::new(),
        };
        let lookup_name = match &lookup {
            HostLookup::None { name }
            | HostLookup::Alias { name, .. }
            | HostLookup::Addresses { name, .. }
            | HostLookup::Resolvers { name, .. }
            | HostLookup::Script { name, .. } => name.as_str(),
            HostLookup::Invalid => {
                return Arc::new(UpstreamOutcome {
                    ips: Vec::new(),
                    expires_at: None,
                    source: "none",
                    server: None,
                    failed: false,
                    steps,
                });
            }
        };
        let mut source = "static-host";
        record_dns_step(
            &mut steps,
            true,
            "static-host",
            if ips.is_empty() { "miss" } else { "hit" },
            started,
        );
        let started = Instant::now();
        let etc_status = if !ips.is_empty() {
            "skipped"
        } else if self.cfg.read_etc_hosts {
            ips = lookup_etc_hosts(lookup_name).await;
            source = "etc-hosts";
            if ips.is_empty() { "miss" } else { "hit" }
        } else {
            "disabled"
        };
        record_dns_step(&mut steps, true, "etc-hosts", etc_status, started);
        if !ips.is_empty() {
            return Arc::new(UpstreamOutcome {
                ips,
                expires_at: None,
                source,
                server: None,
                failed: false,
                steps,
            });
        }
        let query_name = if absolute_simple && lookup_name == normalized_host {
            host
        } else {
            lookup_name
        };
        // An alias target skips `[Host]`: it uses the item's servers when
        // given, otherwise the global upstreams.
        let route = match lookup {
            HostLookup::Alias {
                resolvers: Some(resolvers),
                ..
            } => UpstreamRoute::Resolvers(resolvers),
            HostLookup::Alias { .. } => UpstreamRoute::Global,
            _ => UpstreamRoute::HostMapping,
        };
        let mut outcome = self.run_upstream_chain_inner(query_name, route).await;
        steps.append(&mut outcome.steps);
        outcome.steps = steps;
        Arc::new(outcome)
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
    pub(super) async fn resolve_singleflight(&self, host: &str) -> (Arc<UpstreamOutcome>, bool) {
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

    /// Runs the upstream ladder once, racing the servers of each tier. Steps
    /// are always recorded so the outcome can be shared via singleflight.
    async fn run_upstream_chain_inner(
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
            let (found, failed) = self.query_host_resolvers(resolvers, host).await;
            upstream_failed = failed;
            if let Some(found) = found {
                ips = found.ips;
                expires_at = found.ttl.and_then(|ttl| Instant::now().checked_add(ttl));
                source = "domain-server";
                server = found.server;
            }
            record_dns_step(
                &mut steps,
                true,
                "domain-server",
                if !ips.is_empty() {
                    "success"
                } else if failed {
                    "failed"
                } else {
                    "miss"
                },
                started,
            );
        } else if let Some(servers) = legacy_servers {
            let (found, failed) = race_first_nonempty(
                servers
                    .iter()
                    .map(|server| self.query_plain(*server, host, self.cfg.ipv6)),
            )
            .await;
            upstream_failed = failed;
            if let Some(found) = found {
                ips = found.ips;
                expires_at = found.ttl.and_then(|ttl| Instant::now().checked_add(ttl));
                source = "domain-server";
                server = found.server;
            }
            record_dns_step(
                &mut steps,
                true,
                "domain-server",
                if !ips.is_empty() {
                    "success"
                } else if failed {
                    "failed"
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
            && mapped_resolvers.is_none()
            && legacy_servers.is_none()
            && uses_system_hostname_resolver(host);
        if special_system {
            upstream_failed = match self.system_addresses(host, self.cfg.ipv6).await {
                Ok(found) => {
                    ips = found.ips;
                    expires_at = found.ttl.and_then(|ttl| Instant::now().checked_add(ttl));
                    server = found.server;
                    if !ips.is_empty() {
                        source = "system-special";
                    }
                    record_dns_step(
                        &mut steps,
                        true,
                        "system-special",
                        if ips.is_empty() { "miss" } else { "success" },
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
                steps,
            };
        }
        record_dns_step(&mut steps, true, "system-special", "skipped", started);

        // Dedicated TCP/encrypted DNS first when configured.
        let started = Instant::now();
        if ips.is_empty() {
            if !self.encrypted_dns_enabled() {
                record_dns_step(&mut steps, true, "encrypted", "skipped", started);
            } else if self.cfg.encrypted.is_empty() {
                record_dns_step(&mut steps, true, "encrypted", "unavailable", started);
                upstream_failed = true;
            } else {
                let (found, failed) = race_first_nonempty(
                    self.cfg
                        .encrypted
                        .iter()
                        .map(|upstream| self.query_encrypted(upstream, host)),
                )
                .await;
                upstream_failed = failed;
                if let Some(found) = found {
                    ips = found.ips;
                    expires_at = found.ttl.and_then(|ttl| Instant::now().checked_add(ttl));
                    source = "encrypted";
                    server = found.server;
                }
                record_dns_step(
                    &mut steps,
                    true,
                    "encrypted",
                    if !ips.is_empty() {
                        "success"
                    } else if failed {
                        "failed"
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
        if ips.is_empty() {
            if self.encrypted_dns_enabled() {
                record_dns_step(&mut steps, true, "plain", "blocked-encrypted", started);
            } else if self.cfg.servers.is_empty() {
                record_dns_step(&mut steps, true, "plain", "skipped", started);
            } else {
                let (found, failed) = race_first_nonempty(
                    self.cfg
                        .servers
                        .iter()
                        .map(|server| self.query_plain(*server, host, self.cfg.ipv6)),
                )
                .await;
                upstream_failed = failed;
                if let Some(found) = found {
                    ips = found.ips;
                    expires_at = found.ttl.and_then(|ttl| Instant::now().checked_add(ttl));
                    source = "plain";
                    server = found.server;
                }
                record_dns_step(
                    &mut steps,
                    true,
                    "plain",
                    if !ips.is_empty() {
                        "success"
                    } else if failed {
                        "failed"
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
        if ips.is_empty() {
            if self.encrypted_dns_enabled() {
                record_dns_step(&mut steps, true, "system", "blocked-encrypted", started);
            } else if !self.cfg.use_system_resolvers {
                record_dns_step(&mut steps, true, "system", "unconfigured", started);
            } else {
                match self.system_addresses(host, self.cfg.ipv6).await {
                    Ok(found) => {
                        upstream_failed = false;
                        ips = found.ips;
                        expires_at = found.ttl.and_then(|ttl| Instant::now().checked_add(ttl));
                        server = found.server;
                        if !ips.is_empty() {
                            source = "system";
                        }
                        record_dns_step(
                            &mut steps,
                            true,
                            "system",
                            if ips.is_empty() { "miss" } else { "success" },
                            started,
                        );
                    }
                    Err(_) => {
                        upstream_failed = true;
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
        let started = Instant::now();
        if !ips.is_empty() {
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
            let (found, failed) = race_first_nonempty(
                self.cfg
                    .failed_servers
                    .iter()
                    .map(|server| self.query_failed_server(server, host)),
            )
            .await;
            upstream_failed = failed;
            if let Some(found) = found {
                ips = found.ips;
                expires_at = found.ttl.and_then(|ttl| Instant::now().checked_add(ttl));
                source = "failed-server";
                server = found.server;
            }
            record_dns_step(
                &mut steps,
                true,
                "failed-server",
                if !ips.is_empty() {
                    "success"
                } else if failed {
                    "failed"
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
                            self.tcp_exchange_direct(server, *port, &query_v4)
                                .await
                                .and_then(|response| parse_answers(&response, 1))
                        },
                        async {
                            self.tcp_exchange_direct(server, *port, &query_v6)
                                .await
                                .and_then(|response| parse_answers(&response, 28))
                        },
                    )
                    .await?
                } else {
                    self.tcp_exchange_direct(server, *port, &query_v4)
                        .await
                        .and_then(|response| parse_answers(&response, 1))?
                };
                answer.server = Some(format!("tcp://{server}:{port}"));
                Ok(answer)
            }
        }
    }

    async fn query_host_resolvers(
        &self,
        resolvers: &[HostResolverEndpoint],
        host: &str,
    ) -> (Option<AddressAnswer>, bool) {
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
                    race_first_nonempty(
                        servers
                            .into_iter()
                            .map(|server| self.query_plain(server, host, self.cfg.ipv6)),
                    )
                    .await
                    .0
                    .context("system DNS servers returned no addresses")
                }
                HostResolverEndpoint::System | HostResolverEndpoint::ForceSystem => {
                    self.system_addresses(host, self.cfg.ipv6).await
                }
            }
        }))
        .await
    }

    async fn query_encrypted(&self, up: &EncryptedUpstream, name: &str) -> Result<AddressAnswer> {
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

    pub(super) async fn exchange_validated(
        &self,
        up: &EncryptedUpstream,
        query: &[u8],
        qtype: u16,
    ) -> Result<AddressAnswer> {
        let resp = self.exchange_encrypted(up, query).await?;
        validate_dns_response(query, &resp)?;
        parse_answers(&resp, qtype)
    }

    async fn exchange_encrypted(&self, up: &EncryptedUpstream, query: &[u8]) -> Result<Vec<u8>> {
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

    async fn try_pooled_doh_exchange(
        &self,
        url: &reqwest::Url,
        query: &[u8],
        key: &str,
        policy: &str,
        generation: u64,
    ) -> Option<Result<Vec<u8>>> {
        if let Some(sender) = self.outbound_dns_pool.share_doh(key, policy, generation) {
            let attempt = async {
                let request = build_doh_request(url, DohHttpProtocol::Http2, query)?;
                send_doh_request(sender, request).await
            };
            match tokio::time::timeout(DNS_STREAM_REUSE_ATTEMPT_TIMEOUT, attempt).await {
                Ok(Ok((_sender, response))) => return Some(parse_doh_body(response).await),
                Ok(Err(error)) => {
                    self.outbound_dns_pool.discard_doh(key, policy, generation);
                    debug!(%error, "shared DoH HTTP/2 request failed; redialing");
                }
                Err(_) => {
                    self.outbound_dns_pool.discard_doh(key, policy, generation);
                    debug!("shared DoH HTTP/2 request stalled; redialing");
                }
            }
        }
        if let Some(OutboundDnsConn::Doh(sender)) =
            self.outbound_dns_pool.take(key, policy, generation)
            && !sender.is_closed()
        {
            let attempt = async {
                let request = build_doh_request(url, sender.protocol(), query)?;
                send_doh_request(sender, request).await
            };
            match tokio::time::timeout(DNS_STREAM_REUSE_ATTEMPT_TIMEOUT, attempt).await {
                Ok(Ok((sender, response))) => {
                    let parsed = parse_doh_body(response).await;
                    if parsed.is_ok() {
                        self.outbound_dns_pool.put(
                            key.to_string(),
                            OutboundDnsConn::Doh(sender),
                            policy.to_string(),
                            generation,
                        );
                    }
                    return Some(parsed);
                }
                Ok(Err(error)) => debug!(%error, "pooled DoH outbound request failed; redialing"),
                Err(_) => debug!("pooled DoH outbound request stalled; redialing"),
            }
        }
        None
    }

    async fn doh_exchange_pooled(&self, url: &reqwest::Url, query: &[u8]) -> Result<Vec<u8>> {
        let host = url.host_str().context("DoH URL has no host")?;
        let port = url.port_or_known_default().context("DoH URL has no port")?;
        // Pool lookup uses the bootstrap-free route; the plaintext bootstrap
        // query is only paid on a miss. Entries are validated against the
        // policy and its group generation so routing or member changes do
        // not reuse connections dialed through the old outbound.
        let lookup =
            self.route_encrypted_endpoint_unresolved(host, port, "DOH", Some(url.as_str()))?;
        let generation = self.policy_generation_of(&lookup.policy);
        let key = format!("doh:{url}");
        if let Some(result) = self
            .try_pooled_doh_exchange(url, query, &key, &lookup.policy, generation)
            .await
        {
            return result;
        }
        let dial_lock = self.outbound_dns_pool.doh_dial_lock(&key);
        let _dial_guard = dial_lock.lock().await;
        let lookup =
            self.route_encrypted_endpoint_unresolved(host, port, "DOH", Some(url.as_str()))?;
        let generation = self.policy_generation_of(&lookup.policy);
        if let Some(result) = self
            .try_pooled_doh_exchange(url, query, &key, &lookup.policy, generation)
            .await
        {
            return result;
        }
        let route = self
            .route_encrypted_endpoint(host, port, "DOH", Some(url.as_str()))
            .await?;
        let generation = self.policy_generation_of(&route.policy);
        let stream = self.dial_encrypted_route(host, port, &route).await?;
        let (sender, protocol) =
            doh_handshake_over_stream(stream, url, self.cfg.skip_cert_verify).await?;
        let request = build_doh_request(url, protocol, query)?;
        let (sender, response) = send_doh_request(sender, request).await?;
        let parsed = parse_doh_body(response).await;
        if parsed.is_ok() {
            self.outbound_dns_pool
                .put(key, OutboundDnsConn::Doh(sender), route.policy, generation);
        }
        parsed
    }

    async fn tcp_exchange_pooled_over_outbound(
        &self,
        host: &str,
        port: u16,
        query: &[u8],
    ) -> Result<Vec<u8>> {
        let lookup = self.route_encrypted_endpoint_unresolved(host, port, "DNS", None)?;
        let generation = self.policy_generation_of(&lookup.policy);
        let key = format!("tcp:{host}:{port}");
        if let Some(OutboundDnsConn::Tcp(mut stream)) =
            self.outbound_dns_pool
                .take(&key, &lookup.policy, generation)
        {
            match tokio::time::timeout(
                DNS_STREAM_REUSE_ATTEMPT_TIMEOUT,
                dns_tcp_exchange(&mut stream, query),
            )
            .await
            {
                Ok(Ok(response)) => {
                    self.outbound_dns_pool.put(
                        key,
                        OutboundDnsConn::Tcp(stream),
                        lookup.policy,
                        generation,
                    );
                    return Ok(response);
                }
                Ok(Err(error)) => {
                    debug!(%error, "pooled DNS-over-TCP outbound exchange failed; redialing")
                }
                Err(_) => debug!("pooled DNS-over-TCP outbound exchange stalled; redialing"),
            }
        }
        let route = self
            .route_encrypted_endpoint(host, port, "DNS", None)
            .await?;
        let generation = self.policy_generation_of(&route.policy);
        let mut stream = self.dial_encrypted_route(host, port, &route).await?;
        let response = dns_tcp_exchange(&mut stream, query).await?;
        self.outbound_dns_pool
            .put(key, OutboundDnsConn::Tcp(stream), route.policy, generation);
        Ok(response)
    }

    async fn tcp_exchange_direct(&self, host: &str, port: u16, query: &[u8]) -> Result<Vec<u8>> {
        let key = (normalize_name(host), port);
        let result = tokio::time::timeout(QUERY_TIMEOUT, async {
            if let Some(mut stream) = self.tcp_pool.take(&key) {
                match tokio::time::timeout(
                    DNS_STREAM_REUSE_ATTEMPT_TIMEOUT,
                    dns_tcp_exchange(&mut stream, query),
                )
                .await
                {
                    Ok(Ok(response)) => {
                        self.tcp_pool.put(key.clone(), stream);
                        return Ok(response);
                    }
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
            self.tcp_pool.put(key, stream);
            Ok(response)
        })
        .await;
        match result {
            Ok(inner) => inner,
            Err(_) => bail!("DNS-over-TCP query to {host}:{port} timed out"),
        }
    }

    async fn dot_exchange_pooled_over_outbound(
        &self,
        addr: SocketAddr,
        sni: &str,
        query: &[u8],
    ) -> Result<Vec<u8>> {
        let host = if addr.ip().is_unspecified() {
            sni.to_string()
        } else {
            addr.ip().to_string()
        };
        // Pool lookup stays bootstrap-free; see doh_exchange_pooled.
        let lookup = self.route_encrypted_endpoint_unresolved(&host, addr.port(), "DOT", None)?;
        let generation = self.policy_generation_of(&lookup.policy);
        let key = format!("dot:{addr}:{sni}");
        if let Some(OutboundDnsConn::Dot(mut tls)) =
            self.outbound_dns_pool
                .take(&key, &lookup.policy, generation)
        {
            let result = {
                let exchange = dns_tcp_exchange(&mut tls, query);
                tokio::pin!(exchange);
                tokio::time::timeout(DNS_STREAM_REUSE_ATTEMPT_TIMEOUT, exchange).await
            };
            match result {
                Ok(Ok(response)) => {
                    self.outbound_dns_pool.put(
                        key,
                        OutboundDnsConn::Dot(tls),
                        lookup.policy,
                        generation,
                    );
                    return Ok(response);
                }
                Ok(Err(error)) => {
                    debug!(%error, "pooled DoT outbound exchange failed; redialing")
                }
                Err(_) => debug!("pooled DoT outbound exchange stalled; redialing"),
            }
        }
        let route = self
            .route_encrypted_endpoint(&host, addr.port(), "DOT", None)
            .await?;
        let generation = self.policy_generation_of(&route.policy);
        let stream = self
            .dial_encrypted_route(&host, addr.port(), &route)
            .await?;
        let mut tls = crate::runtime::transport::tls::wrap_tls_stream_proxy_configured(
            stream,
            sni,
            None,
            self.cfg.skip_cert_verify,
            None,
            &[],
            None,
        )
        .await
        .context("DoT handshake over outbound policy")?;
        let response = dns_tcp_exchange(&mut tls, query).await?;
        self.outbound_dns_pool
            .put(key, OutboundDnsConn::Dot(tls), route.policy, generation);
        Ok(response)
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
                let guard = self
                    .doh3_pool
                    .invalidate_on_drop(lookup_key.clone(), Arc::clone(&cell));
                match doh3_exchange(&session.sender, &url, query).await {
                    Ok(response) => {
                        guard.disarm();
                        return Ok(response);
                    }
                    Err(error) => {
                        debug!(%error, "pooled DoH3 outbound exchange failed; redialing");
                    }
                }
            }
            self.doh3_pool.remove_if(&lookup_key, &cell);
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
        for attempt in 0..2 {
            let cached = self
                .doh3_pool
                .get(&key)
                .filter(|(_, session)| session.connection.close_reason().is_none());
            let (cell, session) = if let Some(cached) = cached {
                cached
            } else {
                if let Some((cell, _)) = self.doh3_pool.get(&key) {
                    self.doh3_pool.remove_if(&key, &cell);
                }
                self.doh3_pool
                    .get_or_try_init(key.clone(), &connect)
                    .await?
            };
            let guard = self
                .doh3_pool
                .invalidate_on_drop(key.clone(), Arc::clone(&cell));
            match doh3_exchange(&session.sender, url, query).await {
                Ok(response) => {
                    guard.disarm();
                    return Ok(response);
                }
                Err(error) if attempt == 0 => {
                    debug!(%error, "DoH3 exchange failed; replacing session once");
                }
                Err(error) => {
                    return Err(error);
                }
            }
        }
        unreachable!("DoH3 retry loop always returns")
    }

    async fn connect_doh3_via_outbound(
        &self,
        host: &str,
        port: u16,
        route: &EncryptedEndpointRoute,
    ) -> Result<Arc<Doh3Session>> {
        let outbound = self
            .outbound
            .as_ref()
            .context("encrypted DNS outbound routing is unavailable")?;
        let addresses = route
            .resolved_addresses
            .addresses()
            .context("DoH3 endpoint has no resolved addresses")?;
        if addresses.is_empty() {
            bail!("DoH3 endpoint {host}:{port} resolved to no usable addresses");
        }

        let mut last_error = None;
        for address in addresses {
            let peer = SocketAddr::new(*address, port);
            let datagram = match open_policy_datagram(
                &outbound.engine,
                &route.policy,
                host,
                Vec::new(),
                DEFAULT_UDP_SESSION_IDLE_TIMEOUT,
                self.policy_datagram_dial_options(),
                self.capture_bootstrap_resolver(),
            )
            .await
            {
                Ok(datagram) => datagram,
                Err(error) => {
                    last_error = Some(
                        error.context(format!("open DoH3 policy datagram via `{}`", route.policy)),
                    );
                    continue;
                }
            };
            let socket: Arc<dyn quinn::AsyncUdpSocket> =
                PolicyUdpSocket::new(datagram, address.to_string(), peer);
            match connect_doh3_session(host, peer, self.cfg.skip_cert_verify, Some(socket)).await {
                Ok(session) => return Ok(Arc::new(session)),
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.unwrap_or_else(|| anyhow::anyhow!("no DoH3 endpoint candidate was tried")))
            .with_context(|| format!("DoH3 endpoint {host}:{port} via policy `{}`", route.policy))
    }

    async fn doq_exchange_direct(&self, host: &str, port: u16, query: &[u8]) -> Result<Vec<u8>> {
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
                let guard = self
                    .doq_pool
                    .invalidate_on_drop(lookup_key.clone(), Arc::clone(&cell));
                match doq_exchange(&session.connection, query).await {
                    Ok(response) => {
                        guard.disarm();
                        return Ok(response);
                    }
                    Err(error) => {
                        debug!(%error, "pooled DoQ outbound exchange failed; redialing");
                    }
                }
            }
            self.doq_pool.remove_if(&lookup_key, &cell);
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
        for attempt in 0..2 {
            let cached = self
                .doq_pool
                .get(&key)
                .filter(|(_, session)| session.connection.close_reason().is_none());
            let (cell, session) = if let Some(cached) = cached {
                cached
            } else {
                if let Some((cell, _)) = self.doq_pool.get(&key) {
                    self.doq_pool.remove_if(&key, &cell);
                }
                self.doq_pool.get_or_try_init(key.clone(), &connect).await?
            };
            let guard = self
                .doq_pool
                .invalidate_on_drop(key.clone(), Arc::clone(&cell));
            match doq_exchange(&session.connection, query).await {
                Ok(response) => {
                    guard.disarm();
                    return Ok(response);
                }
                Err(error) if attempt == 0 => {
                    debug!(%error, "DoQ exchange failed; replacing session once");
                }
                Err(error) => {
                    return Err(error);
                }
            }
        }
        unreachable!("DoQ retry loop always returns")
    }

    async fn connect_doq_via_outbound(
        &self,
        host: &str,
        port: u16,
        route: &EncryptedEndpointRoute,
    ) -> Result<Arc<DoqSession>> {
        let outbound = self
            .outbound
            .as_ref()
            .context("encrypted DNS outbound routing is unavailable")?;
        let addresses = route
            .resolved_addresses
            .addresses()
            .context("DoQ endpoint has no resolved addresses")?;
        if addresses.is_empty() {
            bail!("DoQ endpoint {host}:{port} resolved to no usable addresses");
        }

        let mut last_error = None;
        for address in addresses {
            let peer = SocketAddr::new(*address, port);
            let datagram = match open_policy_datagram(
                &outbound.engine,
                &route.policy,
                host,
                Vec::new(),
                DEFAULT_UDP_SESSION_IDLE_TIMEOUT,
                self.policy_datagram_dial_options(),
                self.capture_bootstrap_resolver(),
            )
            .await
            {
                Ok(datagram) => datagram,
                Err(error) => {
                    last_error = Some(
                        error.context(format!("open DoQ policy datagram via `{}`", route.policy)),
                    );
                    continue;
                }
            };
            let socket: Arc<dyn quinn::AsyncUdpSocket> =
                PolicyUdpSocket::new(datagram, address.to_string(), peer);
            match connect_doq_session(host, peer, self.cfg.skip_cert_verify, Some(socket)).await {
                Ok(session) => return Ok(Arc::new(session)),
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.unwrap_or_else(|| anyhow::anyhow!("no DoQ endpoint candidate was tried")))
            .with_context(|| format!("DoQ endpoint {host}:{port} via policy `{}`", route.policy))
    }

    /// Bootstrap-free route used only to validate pool entries on lookup.
    /// Domain rules match without a resolved IP; endpoints routed by IP
    /// rules reuse the IP recorded by the last dial-time bootstrap so the
    /// lookup matches the policy the pooled connection was stored under.
    fn route_encrypted_endpoint_unresolved(
        &self,
        host: &str,
        port: u16,
        protocol: &str,
        url: Option<&str>,
    ) -> Result<EncryptedEndpointRoute> {
        let resolved_addresses = host.parse::<IpAddr>().ok().map_or_else(
            || {
                self.bootstrap_addresses
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .get(&(host.to_string(), port))
                    .cloned()
                    .unwrap_or(ResolvedAddresses::Unresolved)
            },
            |ip| ResolvedAddresses::resolved([ip]),
        );
        self.match_encrypted_endpoint(host, port, protocol, url, resolved_addresses)
    }

    /// Generation of a policy's group state, used to invalidate pooled
    /// connections after member switches. Policies without group state
    /// (DIRECT and friends) report a constant.
    fn policy_generation_of(&self, policy: &str) -> u64 {
        self.outbound
            .as_ref()
            .and_then(|outbound| outbound.engine.policy_generation(policy))
            .unwrap_or(0)
    }

    /// Selects the outbound policy for an encrypted DNS endpoint.
    async fn route_encrypted_endpoint(
        &self,
        host: &str,
        port: u16,
        protocol: &str,
        url: Option<&str>,
    ) -> Result<EncryptedEndpointRoute> {
        let resolved_addresses = self.bootstrap_endpoint_addresses(host, port).await;
        if resolved_addresses
            .addresses()
            .is_some_and(|addresses| !addresses.is_empty())
        {
            self.bootstrap_addresses
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .insert((host.to_string(), port), resolved_addresses.clone());
        }
        self.match_encrypted_endpoint(host, port, protocol, url, resolved_addresses)
    }

    fn match_encrypted_endpoint(
        &self,
        host: &str,
        port: u16,
        protocol: &str,
        url: Option<&str>,
        resolved_addresses: ResolvedAddresses,
    ) -> Result<EncryptedEndpointRoute> {
        let outbound = self
            .outbound
            .as_ref()
            .context("encrypted DNS outbound routing is unavailable")?;
        if self.cfg.capture_dns.is_some() {
            self.validate_capture_addresses(&resolved_addresses)?;
            if !self.cfg.follow_outbound {
                return Ok(EncryptedEndpointRoute {
                    policy: "DIRECT".to_string(),
                    resolved_addresses,
                });
            }
        }
        let resolved_ip = resolved_addresses
            .addresses()
            .and_then(|addresses| addresses.first().copied())
            .or_else(|| host.parse::<IpAddr>().ok());
        let meta = RequestMeta {
            host: host.to_string(),
            port,
            ip: resolved_ip,
            protocol: Some(protocol.to_string()),
            url: url.map(str::to_string),
            dns_failed: resolved_ip.is_none() && host.parse::<IpAddr>().is_err(),
            ..Default::default()
        };
        // Never feed this lookup back into `self`: endpoint bootstrap is the
        // only place where traditional DNS is allowed while encrypted DNS is
        // active, and passing the resolver here would recurse on IP rules.
        let route = outbound.router.match_meta_with_resolved_addresses(
            &meta,
            Some(&outbound.geoip),
            resolved_addresses,
        );
        debug!(
            endpoint = %host,
            port,
            protocol,
            policy = %route.policy,
            rule = %route.rule_type,
            "encrypted DNS outbound route selected"
        );
        Ok(EncryptedEndpointRoute {
            policy: route.policy,
            resolved_addresses: route.resolved_addresses,
        })
    }

    async fn dial_encrypted_route(
        &self,
        host: &str,
        port: u16,
        route: &EncryptedEndpointRoute,
    ) -> Result<AnyStream> {
        let outbound = self
            .outbound
            .as_ref()
            .context("encrypted DNS outbound routing is unavailable")?;
        outbound
            .engine
            .dial_with_resolution(
                &route.policy,
                host,
                port,
                route.resolved_addresses.clone(),
                self.capture_bootstrap_resolver(),
                None,
            )
            .await
            .with_context(|| {
                format!(
                    "encrypted DNS endpoint {host}:{port} via policy `{}`",
                    route.policy
                )
            })
    }

    /// Base options for DoQ/DoH3 routed through a policy datagram. A leaf that
    /// carries UDP over TCP dials with this resolver's TFO override.
    pub(super) fn policy_datagram_dial_options(&self) -> DialOptions {
        DialOptions {
            ipv6: self.cfg.ipv6,
            read_etc_hosts: self.cfg.read_etc_hosts,
            tfo_override: self.cfg.tfo_override,
            timeout: QUERY_TIMEOUT,
            ..DialOptions::default()
        }
    }

    /// A bootstrap resolver cannot use encrypted DNS through the proxy whose
    /// address it is trying to discover. It has no Host rules or policy engine,
    /// and shares only explicit plaintext servers, the pre-capture OS view,
    /// and its parent's counter owner.
    fn capture_bootstrap_resolver(&self) -> Option<Arc<DnsResolver>> {
        let context = self.cfg.capture_dns.as_ref()?;
        Some(Arc::clone(self.capture_bootstrap.get_or_init(|| {
            let resolver = Self::new_inner_with_traffic(
                DnsConfig {
                    servers: self.cfg.servers.clone(),
                    use_system_resolvers: true,
                    tfo_override: self.cfg.tfo_override,
                    ipv6: self.cfg.ipv6,
                    read_etc_hosts: self.cfg.read_etc_hosts,
                    capture_dns: Some(Arc::clone(context)),
                    ..Default::default()
                },
                None,
                self.traffic.clone(),
            );
            if let Some(context) = self.editor_connector_dns.get() {
                let _ = resolver.editor_connector_dns.set(Arc::clone(context));
            }
            resolver
        })))
    }

    pub(super) async fn bootstrap_endpoint_addresses(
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

#[cfg(all(test, target_os = "macos"))]
mod bootstrap_traffic_tests {
    use super::*;
    use crate::profile::{ParseOptions, parse_str};
    use crate::runtime::policy::PolicyTable;

    #[tokio::test]
    async fn graph_free_bootstrap_keeps_its_owner_without_adopting_host_rules() {
        tokio::time::timeout(Duration::from_secs(4), async {
            let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let profile = parse_str("[Rule]\nFINAL,DIRECT\n", &ParseOptions::default()).unwrap();
            let engine = PolicyEngine::new(PolicyTable::from_profile(&profile).unwrap());
            let metrics = engine.runtime_metrics();
            let resolver = DnsResolver::new_with_outbound(
                DnsConfig {
                    servers: vec![server.local_addr().unwrap()],
                    ipv6: false,
                    read_etc_hosts: false,
                    tfo_override: Some(true),
                    capture_dns: Some(Arc::new(CaptureDnsContext::from_test_snapshot(
                        "resolver #1\n nameserver[0] : 127.0.0.1\n",
                    ))),
                    static_hosts: [(
                        "bootstrap.example.test".into(),
                        vec![IpAddr::from([203, 0, 113, 99])],
                    )]
                    .into(),
                    ..Default::default()
                },
                Arc::new(Router::from_profile(
                    &profile,
                    std::path::PathBuf::from("."),
                )),
                engine,
                GeoDb::empty(),
            );
            let bootstrap = resolver.capture_bootstrap_resolver().unwrap();
            assert!(bootstrap.outbound.is_none());
            assert!(bootstrap.cfg.static_hosts.is_empty());
            assert_eq!(bootstrap.cfg.tfo_override, Some(true));
            assert!(Arc::ptr_eq(bootstrap.traffic.as_ref().unwrap(), &metrics));
            let peer = tokio::spawn(async move {
                let mut query = [0; 512];
                let (length, source) = server.recv_from(&mut query).await.unwrap();
                let response = crate::runtime::dns::tests::a_response_with_ttl(
                    &query[..length],
                    Ipv4Addr::new(203, 0, 113, 13),
                    60,
                );
                server.send_to(&response, source).await.unwrap();
                (length, response.len())
            });
            let unrelated = crate::runtime::stats::RuntimeMetrics::new();
            assert_eq!(
                unrelated
                    .outbound_traffic_context()
                    .scope(bootstrap.resolve("bootstrap.example.test"))
                    .await,
                vec![IpAddr::from([203, 0, 113, 13])]
            );
            let (sent, received) = peer.await.unwrap();
            let observed = metrics.interface_traffic_snapshot();
            assert_eq!(
                observed.interfaces,
                vec![(
                    "lo0".into(),
                    spike_transport::PhysicalTrafficSnapshot {
                        sent_bytes: sent as u64,
                        received_bytes: received as u64,
                    }
                )]
            );
            assert_eq!(observed.udp_unattributed, Default::default());
            assert_eq!(unrelated.interface_traffic_snapshot(), Default::default());
        })
        .await
        .unwrap();
    }
}

#[cfg(test)]
mod delay_tests;
