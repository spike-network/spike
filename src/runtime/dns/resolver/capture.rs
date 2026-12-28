//! Capture-aware and system-wire DNS I/O methods for [`DnsResolver`].

use super::super::system_snapshot::safe_upstream;
use super::super::*;
use spike_transport::InterfaceBinding;

impl DnsResolver {
    /// Endpoint answers kept outside the shared cache follow its flushes and
    /// network changes.
    pub(in crate::runtime::dns) fn clear_endpoint_answers(&self) {
        if let Some(context) = self.editor_connector_dns.get() {
            context.clear_endpoints();
            return;
        }
        if let Some(context) = &self.cfg.capture_dns {
            context.clear_endpoints();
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

    pub(in crate::runtime::dns) async fn query_plain(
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

    pub(in crate::runtime::dns) async fn relay_plain(
        &self,
        server: SocketAddr,
        query: &[u8],
    ) -> Result<Vec<u8>> {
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

    pub(in crate::runtime::dns) async fn system_addresses(
        &self,
        name: &str,
        ipv6: bool,
    ) -> Result<AddressAnswer> {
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
                nxdomain: false,
            });
        }
        match &self.cfg.capture_dns {
            Some(context) => context.system_addresses(name, ipv6).await,
            None => query_system_addresses(name, ipv6).await,
        }
    }

    pub(in crate::runtime::dns) async fn system_message(&self, query: &[u8]) -> Result<Vec<u8>> {
        self.physical_traffic_context()
            .scope(self.system_message_io(query))
            .await
    }

    async fn system_message_io(&self, query: &[u8]) -> Result<Vec<u8>> {
        match &self.cfg.capture_dns {
            Some(context) => context.system_message(query).await,
            #[cfg(target_os = "android")]
            None => self.android_system_message(query).await,
            #[cfg(not(target_os = "android"))]
            None => system_resolver_message(query).await,
        }
    }

    /// The system resolver on the network the Android host reports, or that
    /// network's servers before Android 10. An answer that arrives after the
    /// network changed is dropped.
    #[cfg(target_os = "android")]
    async fn android_system_message(&self, query: &[u8]) -> Result<Vec<u8>> {
        use super::super::android_wire::{self, Route};

        let route = android_wire::route()?;
        let response = match &route {
            Route::System { handle, .. } => {
                let handle = *handle;
                let fresh = FRESH_SYSTEM_ANSWER.try_with(|()| ()).is_ok();
                let owned = query.to_vec();
                let mut response = tokio::time::timeout(
                    QUERY_TIMEOUT + Duration::from_secs(1),
                    tokio::task::spawn_blocking(move || {
                        android_wire::send(handle, &owned, fresh, QUERY_TIMEOUT)
                    }),
                )
                .await
                .context("system resolver query timed out")?
                .context("system resolver task failed")??;
                if response.len() < 2 {
                    bail!("system DNS response is too short");
                }
                response[0..2].copy_from_slice(&query[0..2]);
                response
            }
            Route::Servers { servers, .. } => race_first_response(
                servers
                    .iter()
                    .filter(|server| self.cfg.ipv6 || server.is_ipv4())
                    .map(|server| self.relay_plain_io(*server, query)),
            )
            .await
            .context("system DNS servers failed")?,
        };
        route.ensure_current()?;
        validate_dns_response_for_relay(query, &response, false)?;
        Ok(response)
    }

    pub(in crate::runtime::dns) async fn force_system_addresses(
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

    pub(in crate::runtime::dns) async fn force_system_message(
        &self,
        query: &[u8],
    ) -> Result<Vec<u8>> {
        if self.cfg.capture_dns.is_some() {
            bail!("force-syslib wire queries are not safe while system DNS points to the TUN stub");
        }
        #[cfg(target_os = "android")]
        return self.android_system_message(query).await;
        #[cfg(not(target_os = "android"))]
        system_resolver_message(query).await
    }

    pub(in crate::runtime::dns) async fn bootstrap_address_tier(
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

    pub(in crate::runtime::dns) fn validate_capture_addresses(
        &self,
        addresses: &ResolvedAddresses,
    ) -> Result<()> {
        if self.cfg.capture_dns.is_some()
            && addresses
                .addresses()
                .is_some_and(|values| values.iter().any(|address| !safe_upstream(*address)))
        {
            bail!("DNS endpoint bootstrap resolved into Spike's own virtual network");
        }
        Ok(())
    }

    pub(in crate::runtime::dns) fn capture_direct_options(
        &self,
        host: &str,
    ) -> Result<DialOptions> {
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

tokio::task_local! {
    /// Set while a delay measurement runs, so the system resolver does not
    /// answer from its cache where it can be told not to (Android).
    static FRESH_SYSTEM_ANSWER: ();
}

/// Runs `future` with system resolver answers taken fresh, not cached.
pub(in crate::runtime::dns) async fn fresh_system_answers<F: Future>(future: F) -> F::Output {
    FRESH_SYSTEM_ANSWER.scope((), future).await
}

#[cfg_attr(target_os = "android", allow(dead_code))]
pub(crate) async fn system_resolver_message(query: &[u8]) -> Result<Vec<u8>> {
    let query = query.to_vec();
    tokio::time::timeout(
        QUERY_TIMEOUT,
        tokio::task::spawn_blocking(move || system_resolver_message_blocking(&query)),
    )
    .await
    .context("system resolver query timed out")?
    .context("system resolver task failed")?
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn system_resolver_message_blocking(query: &[u8]) -> Result<Vec<u8>> {
    use std::ffi::{CString, c_int};

    let question = parse_dns_question(query)?;
    let name = CString::new(question.name).context("DNS name contains a NUL byte")?;
    let mut response = vec![0_u8; MAX_DNS_MESSAGE_SIZE];
    // SAFETY: pointers remain valid for the duration of the synchronous call,
    // and the output buffer length is passed exactly as allocated.
    let length = unsafe {
        platform_res_query(
            name.as_ptr(),
            i32::from(question.qclass),
            i32::from(question.qtype),
            response.as_mut_ptr(),
            c_int::try_from(response.len()).expect("DNS message limit fits c_int"),
        )
    };
    if length < 0 {
        bail!("system resolver query failed");
    }
    response.truncate(usize::try_from(length).context("invalid system DNS response length")?);
    if response.len() < 2 {
        bail!("system DNS response is too short");
    }
    response[0..2].copy_from_slice(&query[0..2]);
    validate_dns_response_for_relay(query, &response, false)?;
    Ok(response)
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[link(name = "resolv")]
unsafe extern "C" {
    #[link_name = "res_query"]
    fn platform_res_query(
        name: *const std::ffi::c_char,
        class: std::ffi::c_int,
        record_type: std::ffi::c_int,
        answer: *mut std::ffi::c_uchar,
        answer_length: std::ffi::c_int,
    ) -> std::ffi::c_int;
}

#[cfg(all(target_os = "linux", target_env = "musl"))]
#[link(name = "resolv")]
unsafe extern "C" {
    #[link_name = "res_query"]
    fn platform_res_query(
        name: *const std::ffi::c_char,
        class: std::ffi::c_int,
        record_type: std::ffi::c_int,
        answer: *mut std::ffi::c_uchar,
        answer_length: std::ffi::c_int,
    ) -> std::ffi::c_int;
}

#[cfg(target_os = "macos")]
#[link(name = "resolv")]
unsafe extern "C" {
    #[link_name = "res_9_query"]
    fn platform_res_query(
        name: *const std::ffi::c_char,
        class: std::ffi::c_int,
        record_type: std::ffi::c_int,
        answer: *mut std::ffi::c_uchar,
        answer_length: std::ffi::c_int,
    ) -> std::ffi::c_int;
}

#[cfg(windows)]
fn system_resolver_message_blocking(query: &[u8]) -> Result<Vec<u8>> {
    let response = super::super::system_wire::query(query)?;
    validate_dns_response_for_relay(query, &response, false)?;
    Ok(response)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn system_resolver_message_blocking(_query: &[u8]) -> Result<Vec<u8>> {
    bail!("system resolver wire queries are unsupported on this platform")
}
