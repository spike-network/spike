//! DNS I/O for an externally managed TUN session.
//!
//! Resolver views follow physical network changes without replacing the TUN.
//! Every unicast socket, including UDP-to-TCP fallback, has an explicit outlet.
//! Helper DNS overrides can hide the physical upstream in later snapshots;
//! retain the last usable view until a usable physical snapshot is available.

use super::endpoint_cache::EndpointCache;
use super::system_snapshot::{ResolverEndpoint, SystemDnsSnapshot, safe_upstream, search_names};
use super::*;
use crate::runtime::outbound::InterfaceBinding;
use std::net::SocketAddrV6;

#[derive(Debug, Clone)]
pub(crate) struct CaptureDnsContext {
    system: Arc<SystemDnsSnapshot>,
    physical: InterfaceBinding,
    scoped: bool,
    updated: Arc<arc_swap::ArcSwapOption<CaptureDnsPath>>,
    /// Shared by every scoped view; the key carries the interface scope.
    endpoints: Arc<EndpointCache>,
    tfo_override: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CaptureDnsPath {
    system: Arc<SystemDnsSnapshot>,
    physical: InterfaceBinding,
    scoped: bool,
}

impl CaptureDnsContext {
    pub(crate) fn with_tfo_override(self: &Arc<Self>, value: Option<bool>) -> Arc<Self> {
        if self.tfo_override == value {
            return Arc::clone(self);
        }
        let mut next = self.as_ref().clone();
        next.tfo_override = value;
        Arc::new(next)
    }

    pub(super) fn clear_endpoints(&self) {
        self.endpoints.clear();
    }

    pub(crate) fn fork_for_editor(&self) -> Self {
        let path = self.path();
        Self {
            system: path.system,
            physical: path.physical,
            scoped: path.scoped,
            updated: Arc::default(),
            endpoints: Arc::default(),
            tfo_override: self.tfo_override,
        }
    }

    pub(super) fn same_physical_path(&self, other: &Self) -> bool {
        self.path() == other.path()
    }

    pub(super) fn physical_interface(&self) -> InterfaceBinding {
        self.path().physical
    }

    fn path(&self) -> CaptureDnsPath {
        self.updated
            .load_full()
            .map(|path| path.as_ref().clone())
            .unwrap_or_else(|| CaptureDnsPath {
                system: Arc::clone(&self.system),
                physical: self.physical,
                scoped: self.scoped,
            })
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn rebind(&self, next: Self) -> bool {
        let mut path = next.path();
        // An active VPN owns the unscoped resolver; use the physical service's view.
        path.scoped = true;
        // Helper may have replaced this service's DNS with our filtered stub.
        // Validate the view we will publish, rather than an unrelated global resolver.
        if !path
            .system
            .scoped_resolver(".", path.physical.name())
            .is_ok_and(|resolver| !resolver.multicast && !resolver.endpoints.is_empty())
        {
            // Expected after every activation: the helper's stub now hides the upstream.
            debug!(
                interface = %path.physical.name(),
                "macOS TUN DNS snapshot has no usable physical upstream; retaining previous snapshot"
            );
            return false;
        }
        if self.path() == path {
            return false;
        }
        self.updated.store(Some(Arc::new(path)));
        self.endpoints.clear();
        true
    }

    /// The adapter owner sets DNS only on its own adapter, so the outlet's
    /// servers stay readable; an outlet without them keeps the last view.
    #[cfg(windows)]
    pub(crate) fn rebind(&self, next: Self) -> bool {
        let path = next.path();
        if !path.system.has_unicast_default(path.physical.name()) {
            debug!(
                interface = %path.physical.name(),
                "Windows TUN DNS snapshot has no usable physical upstream; retaining previous snapshot"
            );
            return false;
        }
        if self.path() == path {
            return false;
        }
        self.updated.store(Some(Arc::new(path)));
        self.endpoints.clear();
        true
    }

    /// Must run before readiness permits the helper to redirect system DNS.
    pub(crate) async fn capture(physical: InterfaceBinding) -> Result<Self> {
        #[cfg(not(any(target_os = "macos", windows)))]
        {
            let _ = physical;
            bail!("capturing the system resolver is supported only on macOS and Windows")
        }
        #[cfg(windows)]
        {
            let adapters = tokio::task::spawn_blocking(super::system_snapshot::adapters)
                .await
                .context("join adapter DNS snapshot")??;
            let system = SystemDnsSnapshot::from_adapters(adapters, physical.name())?;
            Ok(Self {
                system: Arc::new(system),
                physical,
                scoped: false,
                updated: Arc::default(),
                endpoints: Arc::default(),
                tfo_override: None,
            })
        }
        #[cfg(target_os = "macos")]
        {
            use super::system_snapshot::MAX_SNAPSHOT_BYTES;
            use std::process::Stdio;
            let mut child = tokio::process::Command::new("/usr/sbin/scutil")
                .arg("--dns")
                .env("LC_ALL", "C")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .spawn()
                .context("snapshot system DNS before TUN activation")?;
            let output = child.stdout.take().context("missing scutil stdout")?;
            let result = tokio::time::timeout(Duration::from_secs(5), async {
                let mut bytes = Vec::new();
                output
                    .take((MAX_SNAPSHOT_BYTES + 1) as u64)
                    .read_to_end(&mut bytes)
                    .await?;
                if bytes.len() > MAX_SNAPSHOT_BYTES {
                    bail!("system DNS snapshot exceeds 1 MiB");
                }
                let status = child.wait().await?;
                if !status.success() {
                    bail!("scutil could not snapshot system DNS");
                }
                let text = String::from_utf8(bytes).context("system DNS output is not UTF-8")?;
                let system = SystemDnsSnapshot::parse(&text)?;
                Ok::<Self, anyhow::Error>(Self {
                    system: Arc::new(system),
                    physical,
                    scoped: false,
                    updated: Arc::default(),
                    endpoints: Arc::default(),
                    tfo_override: None,
                })
            })
            .await;
            match result {
                Ok(Ok(context)) => Ok(context),
                Ok(Err(error)) => {
                    let _ = child.kill().await;
                    Err(error)
                }
                Err(_) => {
                    let _ = child.kill().await;
                    bail!("system DNS snapshot timed out")
                }
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn from_test_snapshot(text: &str) -> Self {
        Self {
            system: Arc::new(SystemDnsSnapshot::parse(text).unwrap()),
            physical: InterfaceBinding::new("en0", false, false).unwrap(),
            scoped: false,
            updated: Arc::default(),
            endpoints: Arc::default(),
            tfo_override: None,
        }
    }

    pub(crate) fn has_system_upstream(&self) -> bool {
        let path = self.path();
        if path.scoped {
            path.system
                .scoped_resolver(".", path.physical.name())
                .is_ok_and(|resolver| !resolver.multicast && !resolver.endpoints.is_empty())
        } else {
            path.system.has_unicast_default(path.physical.name())
        }
    }

    fn selected_resolver(&self, name: &str) -> Result<super::system_snapshot::SystemResolver> {
        let path = self.path();
        if path.scoped {
            path.system
                .scoped_resolver(name, path.physical.name())
                .cloned()
        } else {
            path.system.resolver(name, path.physical.name()).cloned()
        }
    }

    fn scoped(&self, binding: InterfaceBinding) -> Self {
        Self {
            system: self.path().system,
            physical: binding,
            scoped: true,
            updated: Arc::default(),
            endpoints: Arc::clone(&self.endpoints),
            tfo_override: self.tfo_override,
        }
    }

    pub(crate) async fn system_addresses_on_interface(
        &self,
        name: &str,
        ipv6: bool,
        binding: InterfaceBinding,
    ) -> Result<Vec<IpAddr>> {
        self.scoped(binding)
            .system_addresses(name, ipv6)
            .await
            .map(|answer| answer.ips)
    }

    /// Resolve a proxy endpoint for a connector dial, reusing an earlier
    /// answer until its TTL expires. `scope` selects a dns-follow interface's
    /// view in place of the physical default.
    pub(crate) async fn endpoint_addresses(
        &self,
        name: &str,
        ipv6: bool,
        scope: Option<InterfaceBinding>,
    ) -> Result<Vec<IpAddr>> {
        let query = async {
            match scope {
                Some(binding) => self.scoped(binding).system_addresses(name, ipv6).await,
                None => self.system_addresses(name, ipv6).await,
            }
        };
        self.endpoints.resolve(scope, name, ipv6, query).await
    }

    fn outlet(&self, endpoint: &ResolverEndpoint) -> Result<(SocketAddr, InterfaceBinding)> {
        if !safe_upstream(endpoint.address.ip()) {
            bail!("DNS upstream points into Spike's own virtual network");
        }
        let loopback = if cfg!(target_os = "macos") {
            "lo0"
        } else if cfg!(windows) {
            "Loopback Pseudo-Interface 1"
        } else {
            "lo"
        };
        let path = self.path();
        let interface = if endpoint.address.ip().is_loopback() {
            loopback
        } else {
            endpoint
                .interface
                .as_deref()
                .unwrap_or(path.physical.name())
        };
        // No allow-other fallback: a missing interface must not send a DNS
        // query through the newly installed default TUN route.
        let binding = InterfaceBinding::new(interface, false, false)?;
        let mut address = endpoint.address;
        if let SocketAddr::V6(ref mut v6) = address {
            let link_local = v6.ip().segments()[0] & 0xffc0 == 0xfe80;
            if endpoint.zone.is_some() || (link_local && v6.scope_id() == 0) {
                let scope = match endpoint.zone.as_deref() {
                    Some(zone) => match zone.parse::<u32>() {
                        Ok(index) if index != 0 => index,
                        _ => interface_index(zone)?,
                    },
                    None => interface_index(interface)?,
                };
                // A supplied zone must agree with the interface we bind.
                if scope != interface_index(interface)? {
                    bail!("system DNS scope does not match its interface");
                }
                *v6 = SocketAddrV6::new(*v6.ip(), v6.port(), v6.flowinfo(), scope);
            }
        }
        Ok((address, binding))
    }

    fn explicit_endpoint(&self, address: SocketAddr) -> ResolverEndpoint {
        ResolverEndpoint {
            address,
            interface: None,
            zone: None,
        }
    }

    pub(super) async fn wire(&self, endpoint: &ResolverEndpoint, query: &[u8]) -> Result<Vec<u8>> {
        let (server, binding) = self.outlet(endpoint)?;
        tokio::time::timeout(QUERY_TIMEOUT, async {
            let options = DialOptions {
                ipv6: server.is_ipv6(),
                tfo_override: self.tfo_override,
                timeout: QUERY_TIMEOUT,
                interface: Some(binding),
                ..Default::default()
            };
            let socket = crate::runtime::outbound::bind_udp_socket(
                server.is_ipv6(),
                options.for_peer(server.ip()),
            )?;
            socket.connect(server).await?;
            let traffic = spike_transport::UdpTrafficContext::capture();
            let socket = traffic.meter(&socket);
            let mut response = vec![0_u8; MAX_DNS_MESSAGE_SIZE];
            let length =
                super::hijack::udp_send_awaiting_reply(&socket, query, &mut response).await?;
            response.truncate(length);
            if validate_dns_response_for_relay(query, &response, true)? {
                // Unlike reconstructing a SocketAddr from server.ip(), this
                // retains IPv6 link-local scope across the TCP retry.
                let tcp = spike_transport::connect_candidates(
                    &server.ip().to_string(),
                    server.port(),
                    vec![server],
                    options,
                )
                .await?;
                let mut tcp = spike_transport::TcpTrafficContext::capture().meter_connection(tcp);
                response = dns_tcp_exchange(&mut tcp, query).await?;
                validate_dns_response_for_relay(query, &response, false)?;
            }
            Ok(response)
        })
        .await
        .context("protected DNS query timed out")?
    }

    async fn address_query(
        &self,
        endpoint: &ResolverEndpoint,
        name: &str,
        qtype: u16,
    ) -> Result<AddressAnswer> {
        let query = build_query(name, qtype)?;
        let reply = self.wire(endpoint, &query).await?;
        // A negative answer is not a transport failure and may advance the
        // search-domain list. Other rcodes retain the existing error behavior.
        if reply[3] & 0x0f == 3 {
            return Ok(AddressAnswer::default());
        }
        validate_dns_response(&query, &reply)?;
        parse_answers(&reply, qtype)
    }

    async fn addresses_at(
        &self,
        endpoint: &ResolverEndpoint,
        name: &str,
        ipv6: bool,
    ) -> Result<AddressAnswer> {
        if !ipv6 {
            return self.address_query(endpoint, name, 1).await;
        }
        query_address_families(
            self.address_query(endpoint, name, 1),
            self.address_query(endpoint, name, 28),
        )
        .await
    }

    pub(crate) async fn system_addresses(&self, name: &str, ipv6: bool) -> Result<AddressAnswer> {
        if self.selected_resolver(name).is_ok_and(|r| r.multicast) {
            // Only genuine multicast names may call the native name service.
            // A unicast request must never re-enter mDNSResponder's new stub.
            return query_system_addresses(name, ipv6).await;
        }
        let path = self.path();
        let candidates = search_names(name, |name| {
            if path.scoped {
                path.system.scoped_resolver(name, path.physical.name())
            } else {
                path.system.resolver(name, path.physical.name())
            }
        })?;
        let mut answered = false;
        for name in candidates {
            let resolver = self.selected_resolver(&name)?;
            if resolver.multicast {
                let answer = query_system_addresses(&name, ipv6).await?;
                if !answer.ips.is_empty() {
                    return Ok(answer);
                }
                answered = true;
                continue;
            }
            let (answer, failed) = race_first_nonempty(
                resolver
                    .endpoints
                    .iter()
                    .map(|endpoint| self.addresses_at(endpoint, &name, ipv6)),
            )
            .await;
            if let Some(answer) = answer {
                return Ok(answer);
            }
            answered |= !failed && !resolver.endpoints.is_empty();
            // Never try the public/default resolver for a failing split name.
            if failed || resolver.endpoints.is_empty() {
                bail!("pre-capture system DNS resolver failed for {name}");
            }
        }
        if answered {
            Ok(AddressAnswer::default())
        } else {
            bail!("no usable pre-capture system DNS server")
        }
    }

    pub(super) async fn system_message(&self, query: &[u8]) -> Result<Vec<u8>> {
        let question = parse_dns_question(query)?;
        let resolver = self.selected_resolver(&question.name)?;
        if resolver.multicast {
            // res_9_query is not DNSServiceQueryRecord and may use the stub.
            // Do not pretend a raw libc query safely implements multicast DNS.
            bail!("raw multicast DNS relay is unavailable; use the native mDNS service");
        }
        race_first_response(
            resolver
                .endpoints
                .iter()
                .map(|endpoint| self.wire(endpoint, query)),
        )
        .await
    }

    pub(super) fn permits_native_multicast(&self, name: &str) -> bool {
        self.selected_resolver(name).is_ok_and(|r| r.multicast)
    }

    pub(super) fn direct_binding(&self, address: Option<IpAddr>) -> Result<InterfaceBinding> {
        match address {
            Some(address) => self
                .outlet(&self.explicit_endpoint(SocketAddr::new(address, 53)))
                .map(|(_, binding)| binding),
            None => Ok(self.path().physical),
        }
    }
}

/// The OS DNS mutation is process-wide, but ownership is runtime-scoped.
/// Legacy endpoint dials carrying only DialOptions consult this weak view.
/// Registration rejects a second simultaneous helper runtime; it never
/// silently replaces a live view, and it is removed on every startup/stop path.
static ACTIVE_CAPTURE_DNS: std::sync::Mutex<Weak<CaptureDnsContext>> =
    std::sync::Mutex::new(Weak::new());

pub(crate) struct CaptureDnsRegistration(Arc<CaptureDnsContext>);

impl CaptureDnsRegistration {
    pub(crate) fn register(context: Arc<CaptureDnsContext>) -> Result<Self> {
        let mut slot = ACTIVE_CAPTURE_DNS.lock().unwrap_or_else(|e| e.into_inner());
        if slot.upgrade().is_some() {
            bail!("another helper TUN runtime still owns this process's DNS view");
        }
        *slot = Arc::downgrade(&context);
        Ok(Self(context))
    }
}

impl Drop for CaptureDnsRegistration {
    fn drop(&mut self) {
        let mut slot = ACTIVE_CAPTURE_DNS.lock().unwrap_or_else(|e| e.into_inner());
        if slot.ptr_eq(&Arc::downgrade(&self.0)) {
            *slot = Weak::new();
        }
    }
}

pub(crate) fn active_capture_dns() -> Option<Arc<CaptureDnsContext>> {
    if let Some(context) = super::ConnectorDnsContext::current() {
        return context.capture.clone();
    }
    ACTIVE_CAPTURE_DNS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .upgrade()
}

fn interface_index(name: &str) -> Result<u32> {
    crate::runtime::transport::socket::interface_index_by_name(name)
        .map(std::num::NonZeroU32::get)
        .map_err(|error| anyhow::anyhow!("resolver interface is no longer available: {error}"))
}

impl DnsResolver {
    /// Endpoint answers kept outside the shared cache follow its flushes and
    /// network changes.
    pub(super) fn clear_endpoint_answers(&self) {
        if let Some(context) = self.editor_connector_dns.get() {
            context.clear_endpoints();
            return;
        }
        if let Some(context) = &self.cfg.capture_dns {
            context.endpoints.clear();
        }
        clear_interface_endpoints();
    }

    /// A deferred configured lookup must keep the original scoped DNS view
    /// instead of consulting /etc/resolv.conf after helper activation.
    pub(crate) async fn resolve_system_bound(
        &self,
        name: &str,
        ipv6: bool,
        binding: InterfaceBinding,
    ) -> Result<Vec<IpAddr>> {
        self.physical_traffic_context()
            .scope(self.resolve_system_bound_io(name, ipv6, binding))
            .await
    }

    async fn resolve_system_bound_io(
        &self,
        name: &str,
        ipv6: bool,
        binding: InterfaceBinding,
    ) -> Result<Vec<IpAddr>> {
        match &self.cfg.capture_dns {
            Some(context) => {
                context
                    .system_addresses_on_interface(name, ipv6, binding)
                    .await
            }
            None => resolve_system_on_interface(name, ipv6, binding, self.cfg.tfo_override).await,
        }
    }

    pub(super) async fn query_plain(
        &self,
        server: SocketAddr,
        name: &str,
        ipv6: bool,
    ) -> Result<AddressAnswer> {
        self.physical_traffic_context()
            .scope(self.query_plain_io(server, name, ipv6))
            .await
    }

    async fn query_plain_io(
        &self,
        server: SocketAddr,
        name: &str,
        ipv6: bool,
    ) -> Result<AddressAnswer> {
        if let Some(binding) = self.cfg.diagnostic_interface {
            let mut answer =
                query_udp_on_interface(server, name, ipv6, binding, self.cfg.tfo_override).await?;
            answer.server = Some(server.to_string());
            return Ok(answer);
        }
        let mut answer = match &self.cfg.capture_dns {
            Some(context) => {
                context
                    .addresses_at(&context.explicit_endpoint(server), name, ipv6)
                    .await
            }
            None => query_udp(server, name, ipv6, self.cfg.tfo_override).await,
        }?;
        answer.server = Some(server.to_string());
        Ok(answer)
    }

    pub(super) async fn relay_plain(&self, server: SocketAddr, query: &[u8]) -> Result<Vec<u8>> {
        self.physical_traffic_context()
            .scope(self.relay_plain_io(server, query))
            .await
    }

    async fn relay_plain_io(&self, server: SocketAddr, query: &[u8]) -> Result<Vec<u8>> {
        match &self.cfg.capture_dns {
            Some(context) => {
                context
                    .wire(&context.explicit_endpoint(server), query)
                    .await
            }
            None => udp_exchange_message(server, query, self.cfg.tfo_override).await,
        }
    }

    pub(super) async fn system_addresses(&self, name: &str, ipv6: bool) -> Result<AddressAnswer> {
        self.physical_traffic_context()
            .scope(self.system_addresses_io(name, ipv6))
            .await
    }

    async fn system_addresses_io(&self, name: &str, ipv6: bool) -> Result<AddressAnswer> {
        if let Some(binding) = self.cfg.diagnostic_interface {
            let addresses = self.resolve_system_bound(name, ipv6, binding).await?;
            return Ok(AddressAnswer {
                ips: addresses,
                ttl: None,
                server: Some("system".to_owned()),
            });
        }
        match &self.cfg.capture_dns {
            Some(context) => context.system_addresses(name, ipv6).await,
            None => query_system_addresses(name, ipv6).await,
        }
    }

    pub(super) async fn system_message(&self, query: &[u8]) -> Result<Vec<u8>> {
        self.physical_traffic_context()
            .scope(self.system_message_io(query))
            .await
    }

    async fn system_message_io(&self, query: &[u8]) -> Result<Vec<u8>> {
        match &self.cfg.capture_dns {
            Some(context) => context.system_message(query).await,
            None => system_resolver_message(query).await,
        }
    }

    pub(super) async fn force_system_addresses(
        &self,
        name: &str,
        ipv6: bool,
    ) -> Result<AddressAnswer> {
        if self.cfg.diagnostic_interface.is_some() {
            return self.system_addresses(name, ipv6).await;
        }
        if self
            .cfg
            .capture_dns
            .as_ref()
            .is_some_and(|context| !context.permits_native_multicast(name))
        {
            bail!("force-syslib for unicast DNS would re-enter the TUN stub; use server:system");
        }
        query_system_addresses(name, ipv6).await
    }

    pub(super) async fn force_system_message(&self, query: &[u8]) -> Result<Vec<u8>> {
        if self.cfg.capture_dns.is_some() {
            bail!("force-syslib wire queries are not safe while system DNS points to the TUN stub");
        }
        system_resolver_message(query).await
    }

    pub(super) async fn bootstrap_address_tier(
        &self,
        servers: impl IntoIterator<Item = SocketAddr>,
        host: &str,
        ipv6: bool,
    ) -> Option<ResolvedAddresses> {
        self.physical_traffic_context()
            .scope(self.bootstrap_address_tier_io(servers, host, ipv6))
            .await
    }

    async fn bootstrap_address_tier_io(
        &self,
        servers: impl IntoIterator<Item = SocketAddr>,
        host: &str,
        ipv6: bool,
    ) -> Option<ResolvedAddresses> {
        if self.cfg.diagnostic_interface.is_some() {
            use futures_util::{StreamExt, stream::FuturesUnordered};
            let mut attempts = servers
                .into_iter()
                .map(|server| async move {
                    self.query_plain(server, host, ipv6)
                        .await
                        .ok()
                        .and_then(|answer| usable_endpoint_addresses(answer.ips, ipv6))
                })
                .collect::<FuturesUnordered<_>>();
            while let Some(result) = attempts.next().await {
                if result.is_some() {
                    return result;
                }
            }
            return None;
        }
        if self.cfg.capture_dns.is_none() {
            return query_endpoint_address_tier(servers, host, ipv6, self.cfg.tfo_override).await;
        }
        use futures_util::{StreamExt, stream::FuturesUnordered};
        let mut attempts = servers
            .into_iter()
            .map(|server| async move {
                self.query_plain(server, host, ipv6)
                    .await
                    .ok()
                    .and_then(|answer| usable_endpoint_addresses(answer.ips, ipv6))
            })
            .collect::<FuturesUnordered<_>>();
        while let Some(result) = attempts.next().await {
            if result.is_some() {
                return result;
            }
        }
        None
    }

    pub(super) fn validate_capture_addresses(&self, addresses: &ResolvedAddresses) -> Result<()> {
        if self.cfg.capture_dns.is_some()
            && addresses
                .addresses()
                .is_some_and(|values| values.iter().any(|address| !safe_upstream(*address)))
        {
            bail!("DNS endpoint bootstrap resolved into Spike's own virtual network");
        }
        Ok(())
    }

    pub(super) fn capture_direct_options(&self, host: &str) -> Result<DialOptions> {
        let interface = self.cfg.diagnostic_interface.or(self
            .cfg
            .capture_dns
            .as_ref()
            .map(|context| context.direct_binding(host.parse().ok()))
            .transpose()?);
        Ok(DialOptions {
            ipv6: self.cfg.ipv6,
            read_etc_hosts: self.cfg.read_etc_hosts,
            tfo_override: self.cfg.tfo_override,
            timeout: QUERY_TIMEOUT,
            interface,
            ..Default::default()
        })
    }
}

#[cfg(feature = "bench-internals")]
#[doc(hidden)]
pub mod bench {
    use super::*;

    /// A registered helper-TUN DNS view whose only upstream is a loopback
    /// server answering every query with one A record.
    pub struct CaptureEndpointFixture {
        runtime: tokio::runtime::Runtime,
        _registration: CaptureDnsRegistration,
    }

    impl CaptureEndpointFixture {
        pub fn start() -> Self {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("build endpoint DNS benchmark runtime");
            let server = runtime
                .block_on(UdpSocket::bind("127.0.0.1:0"))
                .expect("bind benchmark DNS server");
            let port = server.local_addr().expect("benchmark DNS address").port();
            runtime.spawn(async move {
                let mut query = [0_u8; 512];
                while let Ok((length, peer)) = server.recv_from(&mut query).await {
                    if length >= 12 {
                        let response = a_record_answer(&query[..length], 300);
                        let _ = server.send_to(&response, peer).await;
                    }
                }
            });
            let snapshot = format!("resolver #1\n nameserver[0] : 127.0.0.1\n port : {port}\n");
            let loopback = if cfg!(target_os = "macos") {
                "lo0"
            } else {
                "lo"
            };
            let context = CaptureDnsContext {
                system: Arc::new(
                    SystemDnsSnapshot::parse(&snapshot).expect("parse benchmark DNS snapshot"),
                ),
                physical: InterfaceBinding::new(loopback, false, false)
                    .expect("benchmark loopback binding"),
                scoped: false,
                updated: Arc::default(),
                endpoints: Arc::default(),
                tfo_override: None,
            };
            let registration = CaptureDnsRegistration::register(Arc::new(context))
                .expect("register benchmark DNS view");
            Self {
                runtime,
                _registration: registration,
            }
        }

        /// Resolve a proxy endpoint the way a connector's dial does.
        pub fn resolve(&self) -> usize {
            self.runtime.block_on(async {
                crate::runtime::outbound::resolve_addresses(
                    "proxy.bench.test",
                    443,
                    DialOptions {
                        read_etc_hosts: false,
                        ..Default::default()
                    },
                )
                .await
                .expect("resolve benchmark endpoint")
                .len()
            })
        }
    }
}

/// Echo the question with one A record for 192.0.2.10 lasting `ttl` seconds.
#[cfg(any(all(test, target_os = "macos"), feature = "bench-internals"))]
fn a_record_answer(query: &[u8], ttl: u32) -> Vec<u8> {
    let mut response = query.to_vec();
    response[2] = 0x81;
    response[3] = 0x80;
    response[6..8].copy_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01]);
    response.extend_from_slice(&ttl.to_be_bytes());
    response.extend_from_slice(&[0x00, 0x04, 192, 0, 2, 10]);
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::dns::ConnectorDnsContext;

    #[test]
    fn tfo_views_share_the_physical_path_without_mutating_other_resolvers() {
        let context = Arc::new(CaptureDnsContext::from_test_snapshot(
            "resolver #1\n nameserver[0] : 192.0.2.53\n",
        ));
        assert!(Arc::ptr_eq(&context, &context.with_tfo_override(None)));
        let forced = context.with_tfo_override(Some(true));
        let disabled = forced.with_tfo_override(Some(false));
        let automatic = disabled.with_tfo_override(None);
        assert_eq!(context.tfo_override, None);
        assert_eq!(forced.tfo_override, Some(true));
        assert_eq!(disabled.tfo_override, Some(false));
        assert_eq!(automatic.tfo_override, None);
        assert!(Arc::ptr_eq(&context.updated, &forced.updated));
        assert!(Arc::ptr_eq(&context.endpoints, &forced.endpoints));
        assert!(context.same_physical_path(&forced));
        assert_eq!(forced.scoped(context.physical).tfo_override, Some(true));
        assert_eq!(forced.fork_for_editor().tfo_override, Some(true));
        let resolver = DnsResolver::new(DnsConfig {
            capture_dns: Some(Arc::clone(&context)),
            tfo_override: Some(true),
            ..Default::default()
        });
        assert_eq!(
            resolver.cfg.capture_dns.as_ref().unwrap().tfo_override,
            Some(true)
        );
        assert_eq!(context.tfo_override, None);
    }

    #[tokio::test]
    async fn editor_connector_scope_overrides_helper_without_replacing_registration() {
        let helper = Arc::new(CaptureDnsContext::from_test_snapshot(
            "resolver #1\n nameserver[0] : 192.0.2.53\n",
        ));
        let registration = CaptureDnsRegistration::register(Arc::clone(&helper)).unwrap();
        let private = Arc::new(helper.fork_for_editor());
        let name = "scoped-endpoint.example.test";
        for (capture, last) in [(&helper, 1), (&private, 2)] {
            capture
                .endpoints
                .resolve(None, name, false, async {
                    Ok(AddressAnswer {
                        ips: vec![IpAddr::from([192, 0, 2, last])],
                        ttl: Some(Duration::from_secs(300)),
                        server: None,
                    })
                })
                .await
                .unwrap();
        }
        let options = crate::runtime::outbound::DialOptions {
            ipv6: false,
            read_etc_hosts: false,
            ..Default::default()
        };
        let context = ConnectorDnsContext::new(Some(Arc::clone(&private)));
        context
            .scope(async {
                assert!(Arc::ptr_eq(&active_capture_dns().unwrap(), &private));
                assert_eq!(
                    crate::runtime::outbound::resolve_addresses(name, 443, options)
                        .await
                        .unwrap(),
                    ["192.0.2.2:443".parse::<SocketAddr>().unwrap()]
                );
                let without_capture = ConnectorDnsContext::new(None);
                without_capture
                    .scope(async {
                        assert!(active_capture_dns().is_none());
                    })
                    .await;
                assert!(Arc::ptr_eq(&active_capture_dns().unwrap(), &private));
            })
            .await;
        assert!(Arc::ptr_eq(&active_capture_dns().unwrap(), &helper));
        assert_eq!(
            crate::runtime::outbound::resolve_addresses(name, 443, options)
                .await
                .unwrap(),
            ["192.0.2.1:443".parse::<SocketAddr>().unwrap()]
        );
        drop(registration);
        assert!(active_capture_dns().is_none());
    }

    #[tokio::test]
    async fn editor_capture_fork_freezes_current_path_and_keeps_private_endpoint_cache() {
        let snapshot = |server: &str| {
            CaptureDnsContext::from_test_snapshot(&format!(
                "resolver #1\n nameserver[0] : {server}\n"
            ))
        };
        let source = snapshot("192.0.2.53");
        source
            .updated
            .store(Some(Arc::new(snapshot("203.0.113.53").path())));
        let answer = |last| AddressAnswer {
            ips: vec![IpAddr::from([192, 0, 2, last])],
            ttl: Some(Duration::from_secs(300)),
            server: None,
        };
        source
            .endpoints
            .resolve(None, "endpoint.example.test", false, async {
                Ok(answer(1))
            })
            .await
            .unwrap();
        let fork = source.fork_for_editor();
        assert_eq!(fork.path(), source.path());
        assert_eq!(
            fork.endpoints
                .resolve(None, "endpoint.example.test", false, async {
                    Ok(answer(2))
                })
                .await
                .unwrap(),
            answer(2).ips
        );
        fork.endpoints.clear();
        assert_eq!(
            source
                .endpoints
                .resolve(None, "endpoint.example.test", false, async {
                    Ok(answer(3))
                })
                .await
                .unwrap(),
            answer(1).ips
        );
        source
            .updated
            .store(Some(Arc::new(snapshot("192.0.2.54").path())));
        assert_eq!(
            fork.selected_resolver("query.example.test")
                .unwrap()
                .endpoints[0]
                .address
                .ip()
                .to_string(),
            "203.0.113.53"
        );
        fork.updated
            .store(Some(Arc::new(snapshot("203.0.113.54").path())));
        assert_eq!(
            source
                .selected_resolver("query.example.test")
                .unwrap()
                .endpoints[0]
                .address
                .ip()
                .to_string(),
            "192.0.2.54"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn physical_rebind_updates_existing_dns_views_without_adopting_the_vpn_stub() {
        let context =
            CaptureDnsContext::from_test_snapshot("resolver #1\n nameserver[0] : 192.0.2.53\n");
        let shared = context.clone();
        let mut next = CaptureDnsContext::from_test_snapshot(
            "resolver #1\n nameserver[0] : 198.18.0.2\n\nDNS configuration (for scoped queries)\nresolver #1\n nameserver[0] : 203.0.113.53\n if_index : 1 (lo0)\n",
        );
        next.physical = InterfaceBinding::new("lo0", false, false).unwrap();
        context.rebind(next);
        assert_eq!(shared.direct_binding(None).unwrap().name(), "lo0");
        assert!(shared.has_system_upstream());
        let resolver = shared.selected_resolver("query.example.test").unwrap();
        assert_eq!(
            resolver.endpoints[0].address.ip().to_string(),
            "203.0.113.53"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn helper_stub_snapshot_preserves_the_previous_physical_dns_view() {
        let original = "resolver #1\n nameserver[0] : 192.0.2.53\n\nDNS configuration (for scoped queries)\nresolver #1\n nameserver[0] : 192.0.2.53\n if_index : 1 (en0)\n";
        let context = CaptureDnsContext::from_test_snapshot(original);
        let shared = context.clone();
        // Exercise both the startup snapshot and a previously refreshed view.
        for refreshed in [false, true] {
            if refreshed {
                assert!(context.rebind(CaptureDnsContext::from_test_snapshot(original)));
            }
            let previous = context.path();
            let next = CaptureDnsContext::from_test_snapshot(
                "resolver #1\n nameserver[0] : 203.0.113.53\n\nDNS configuration (for scoped queries)\nresolver #1\n nameserver[0] : 198.18.0.2\n if_index : 1 (en0)\n",
            );
            // An unrelated unscoped upstream must not make the physical stub usable.
            assert!(next.has_system_upstream());
            assert!(!context.rebind(next));
            assert_eq!(context.path(), previous);
            assert!(shared.has_system_upstream());
            assert_eq!(shared.direct_binding(None).unwrap().name(), "en0");
            assert_eq!(
                shared
                    .selected_resolver("query.example.test")
                    .unwrap()
                    .endpoints[0]
                    .address
                    .ip()
                    .to_string(),
                "192.0.2.53"
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn same_interface_network_change_refreshes_shared_dns_and_skips_identical_snapshots() {
        let snapshot = |server: &str, search: &str| {
            CaptureDnsContext::from_test_snapshot(&format!(
                "DNS configuration (for scoped queries)\nresolver #1\n nameserver[0] : {server}\n search domain[0] : {search}\n if_index : 1 (en0)\n"
            ))
        };
        let context = snapshot("192.0.2.53", "home.example");
        let shared = context.clone();
        assert!(context.rebind(snapshot("192.0.2.53", "home.example")));
        let previous = context.updated.load_full().unwrap();
        assert!(!context.rebind(snapshot("192.0.2.53", "home.example")));
        assert!(Arc::ptr_eq(
            &previous,
            &context.updated.load_full().unwrap()
        ));
        assert!(context.rebind(snapshot("203.0.113.53", "company.example")));
        assert_eq!(shared.direct_binding(None).unwrap().name(), "en0");
        let resolver = shared.selected_resolver("query.example").unwrap();
        assert_eq!(
            resolver.endpoints[0].address.ip().to_string(),
            "203.0.113.53"
        );
        assert_eq!(resolver.search, ["company.example"]);
        assert!(context.rebind(snapshot("203.0.113.53", "new.company.example")));
        assert_eq!(
            shared.selected_resolver("query.example").unwrap().search,
            ["new.company.example"]
        );
    }

    #[test]
    fn captured_resolver_is_not_replaced_by_a_later_stub_snapshot() {
        let original =
            SystemDnsSnapshot::parse("resolver #1\n nameserver[0] : 192.0.2.53\n").unwrap();
        let context = CaptureDnsContext {
            system: Arc::new(original),
            physical: InterfaceBinding::new("en0", false, false).unwrap(),
            scoped: false,
            updated: Arc::default(),
            endpoints: Arc::default(),
            tfo_override: None,
        };
        let shared = Arc::new(context);
        let reload = Arc::clone(&shared);
        let later = SystemDnsSnapshot::parse("resolver #1\n nameserver[0] : 198.18.0.2\n").unwrap();
        assert!(!later.has_unicast_default("en0"));
        assert!(reload.has_system_upstream());
        assert!(Arc::ptr_eq(&shared, &reload));
    }

    #[tokio::test]
    async fn default_and_syslib_queries_use_the_frozen_wire_upstream() {
        // No real socket should be opened: the frozen split resolver contains
        // only our stub, which was filtered out. This must fail here rather
        // than consulting the test machine's unrelated system resolver.
        let context = Arc::new(CaptureDnsContext::from_test_snapshot(
            "resolver #1\n nameserver[0] : 198.18.0.2\n",
        ));
        let resolver = DnsResolver::new(DnsConfig {
            capture_dns: Some(context),
            ..Default::default()
        });
        assert!(
            resolver
                .system_addresses("unresolved.example", false)
                .await
                .is_err()
        );
        assert!(
            resolver
                .system_message(&build_query("unresolved.example", 16).unwrap())
                .await
                .is_err()
        );
        assert!(
            resolver
                .force_system_addresses("unresolved.example", false)
                .await
                .is_err()
        );
    }

    #[test]
    fn encrypted_bootstrap_rejects_synthetic_addresses() {
        let resolver = DnsResolver::new(DnsConfig {
            capture_dns: Some(Arc::new(CaptureDnsContext::from_test_snapshot(
                "resolver #1\n nameserver[0] : 192.0.2.53\n",
            ))),
            ..Default::default()
        });
        assert!(
            resolver
                .validate_capture_addresses(&ResolvedAddresses::resolved(["198.18.0.2"
                    .parse()
                    .unwrap(),]))
                .is_err()
        );
        assert!(
            resolver
                .validate_capture_addresses(&ResolvedAddresses::resolved(["192.0.2.53"
                    .parse()
                    .unwrap(),]))
                .is_ok()
        );
    }

    #[tokio::test]
    async fn explicit_own_stub_is_rejected_before_opening_a_socket() {
        let context = CaptureDnsContext {
            system: Arc::new(
                SystemDnsSnapshot::parse("resolver #1\n nameserver[0] : 192.0.2.53\n").unwrap(),
            ),
            physical: InterfaceBinding::new("unused0", false, false).unwrap(),
            scoped: false,
            updated: Arc::default(),
            endpoints: Arc::default(),
            tfo_override: None,
        };
        let query = build_query("example.test", 1).unwrap();
        let error = context
            .wire(
                &context.explicit_endpoint("198.18.0.2:53".parse().unwrap()),
                &query,
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains("own virtual network"));
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn connector_bootstrap_tcp_retry_uses_the_dial_tfo_override() {
        use std::os::fd::AsRawFd;
        const TCP_FASTOPEN_FORCE_ENABLE: libc::c_int = 0x218;

        #[derive(Default)]
        struct TfoObserver(std::sync::Mutex<Vec<libc::c_int>>);
        impl TfoObserver {
            fn record(&self, stream: &TcpStream) {
                let mut value: libc::c_int = 0;
                let mut size = std::mem::size_of_val(&value) as libc::socklen_t;
                // SAFETY: the borrowed live socket and correctly sized output buffer remain valid.
                let result = unsafe {
                    libc::getsockopt(
                        stream.as_raw_fd(),
                        libc::IPPROTO_TCP,
                        TCP_FASTOPEN_FORCE_ENABLE,
                        (&mut value as *mut libc::c_int).cast(),
                        &mut size,
                    )
                };
                assert_eq!(result, 0);
                self.0.lock().unwrap().push(value);
            }
        }
        impl spike_transport::StreamTrafficObserver<TcpStream> for TfoObserver {
            fn received(&self, stream: &TcpStream, _: usize) {
                self.record(stream);
            }
            fn sent(&self, stream: &TcpStream, _: usize) {
                self.record(stream);
            }
        }

        tokio::time::timeout(Duration::from_secs(8), async {
            for ip in [IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)] {
                for follow in [false, true] {
                    for (original, requested) in [(None, Some(true)), (Some(true), Some(false)), (Some(true), None), (Some(false), Some(true)), (None, None)] {
                        let (tcp, udp) = crate::runtime::dns::tests::bind_tcp_udp_pair(ip).await;
                        let address = tcp.local_addr().unwrap();
                        let peer = tokio::spawn(async move {
                            let mut query = [0; 512];
                            let (length, from) = udp.recv_from(&mut query).await.unwrap();
                            let mut truncated = query[..length].to_vec();
                            truncated[2] |= 0x82;
                            udp.send_to(&truncated, from).await.unwrap();
                            let (mut stream, _) = tcp.accept().await.unwrap();
                            let tcp_length = stream.read_u16().await.unwrap() as usize;
                            let mut tcp_query = vec![0; tcp_length];
                            stream.read_exact(&mut tcp_query).await.unwrap();
                            assert_eq!(tcp_query, query[..length]);
                            let response = a_record_answer(&tcp_query, 300);
                            stream.write_u16(response.len() as u16).await.unwrap();
                            stream.write_all(&response).await.unwrap();
                        });
                        let snapshot = format!("resolver #1\n nameserver[0] : {ip}\n port : {}\n\nDNS configuration (for scoped queries)\nresolver #1\n nameserver[0] : {ip}\n port : {}\n if_index : 1 (lo0)\n", address.port(), address.port());
                        let context = Arc::new(CaptureDnsContext {
                            system: Arc::new(SystemDnsSnapshot::parse(&snapshot).unwrap()),
                            physical: InterfaceBinding::new("lo0", false, false).unwrap(),
                            scoped: false,
                            updated: Arc::default(), endpoints: Arc::default(), tfo_override: original,
                        });
                        let connector = ConnectorDnsContext::new(Some(Arc::clone(&context)));
                        let observer = Arc::new(TfoObserver::default());
                        let traffic = spike_transport::TcpTrafficContext::new(observer.clone());
                        let options = DialOptions {
                            read_etc_hosts: false, tfo_override: requested,
                            interface: follow.then(|| InterfaceBinding::new("lo0", false, true).unwrap()),
                            ..Default::default()
                        };
                        let resolve = |options| crate::runtime::outbound::resolve_addresses("proxy.example.test", 443, options);
                        let answers = connector.scope(traffic.scope(resolve(options))).await.unwrap();
                        assert_eq!(answers, ["192.0.2.10:443".parse::<SocketAddr>().unwrap()]);
                        peer.await.unwrap();
                        let observed = observer.0.lock().unwrap().clone();
                        assert!(!observed.is_empty());
                        assert!(observed.iter().all(|value| *value == i32::from(requested == Some(true))), "original={original:?}, requested={requested:?}, observed={observed:?}");
                        assert_eq!(context.tfo_override, original);
                        let cached = connector.scope(traffic.scope(resolve(options.with_tfo_override(None)))).await.unwrap();
                        assert_eq!(cached, answers);
                        assert_eq!(*observer.0.lock().unwrap(), observed);
                    }
                }
            }
        }).await.unwrap();
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn udp_truncation_retries_tcp_on_the_bound_loopback_interface() {
        let (tcp, udp) = crate::runtime::dns::tests::bind_tcp_udp_pair(IpAddr::V4(
            std::net::Ipv4Addr::LOCALHOST,
        ))
        .await;
        let address = tcp.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (len, from) = udp.recv_from(&mut buf).await.unwrap();
            let mut truncated = buf[..len].to_vec();
            truncated[2] |= 0x82;
            udp.send_to(&truncated, from).await.unwrap();
            let (mut stream, _) = tcp.accept().await.unwrap();
            let length = stream.read_u16().await.unwrap() as usize;
            let mut query = vec![0; length];
            stream.read_exact(&mut query).await.unwrap();
            query[2] = 0x81;
            query[3] = 0x80;
            stream.write_u16(query.len() as u16).await.unwrap();
            stream.write_all(&query).await.unwrap();
        });
        let context = CaptureDnsContext {
            system: Arc::new(
                SystemDnsSnapshot::parse("resolver #1\n nameserver[0] : 127.0.0.1\n").unwrap(),
            ),
            physical: InterfaceBinding::new("lo0", false, false).unwrap(),
            scoped: false,
            updated: Arc::default(),
            endpoints: Arc::default(),
            tfo_override: None,
        };
        let context = Arc::new(context).with_tfo_override(Some(true));
        let query = build_query("tcp-retry.test", 16).unwrap();
        let response = context
            .wire(&context.explicit_endpoint(address), &query)
            .await
            .unwrap();
        assert_eq!(response[2] & 2, 0);
        server.await.unwrap();
    }

    /// Resolve `name` as a connector dial and return the upstream query count.
    #[cfg(target_os = "macos")]
    async fn dial_queries(
        context: &CaptureDnsContext,
        name: &str,
        scope: Option<InterfaceBinding>,
        queries: &std::sync::atomic::AtomicUsize,
    ) -> usize {
        let addresses = context.endpoint_addresses(name, false, scope).await;
        assert_eq!(addresses.unwrap(), [IpAddr::from([192, 0, 2, 10])]);
        queries.load(Ordering::SeqCst)
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn endpoint_answers_are_reused_until_expiry_flush_or_network_change() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        let queries = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let served = Arc::clone(&queries);
        tokio::spawn(async move {
            let mut query = [0_u8; 512];
            while let Ok((length, peer)) = server.recv_from(&mut query).await {
                served.fetch_add(1, Ordering::SeqCst);
                // Names under `zero.` are answered with TTL 0.
                let ttl = if query[12..length].starts_with(b"\x04zero") {
                    0
                } else {
                    300
                };
                let response = a_record_answer(&query[..length], ttl);
                let _ = server.send_to(&response, peer).await;
            }
        });
        let snapshot = format!("resolver #1\n nameserver[0] : 127.0.0.1\n port : {port}\n");
        let context = Arc::new(CaptureDnsContext {
            system: Arc::new(SystemDnsSnapshot::parse(&snapshot).unwrap()),
            physical: InterfaceBinding::new("lo0", false, false).unwrap(),
            scoped: false,
            updated: Arc::default(),
            endpoints: Arc::default(),
            tfo_override: None,
        });
        let resolver = DnsResolver::new(DnsConfig {
            capture_dns: Some(Arc::clone(&context)),
            ..Default::default()
        });
        let follow = Some(InterfaceBinding::new("lo0", false, true).unwrap());
        let name = "proxy.example.test";

        assert_eq!(dial_queries(&context, name, None, &queries).await, 1);
        assert_eq!(
            dial_queries(&context, "Proxy.Example.Test", None, &queries).await,
            1
        );
        // A dns-follow dial uses that interface's view and keeps its own answer.
        assert_eq!(dial_queries(&context, name, follow, &queries).await, 2);
        assert_eq!(dial_queries(&context, name, follow, &queries).await, 2);
        for expected in [3, 4] {
            let zero = dial_queries(&context, "zero.example.test", None, &queries).await;
            assert_eq!(zero, expected);
        }

        resolver.flush().await.unwrap();
        assert_eq!(dial_queries(&context, name, None, &queries).await, 5);
        assert_eq!(dial_queries(&context, name, follow, &queries).await, 6);
        resolver.invalidate_network_state().await;
        assert_eq!(dial_queries(&context, name, None, &queries).await, 7);
        assert_eq!(dial_queries(&context, name, None, &queries).await, 7);
    }
}
