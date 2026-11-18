use super::*;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct SessionKey {
    pub(super) client: SocketAddr,
    pub(super) protocol: &'static str,
    pub(super) transport: Arc<UdpTransportIdentity>,
}

#[derive(Debug, PartialEq, Eq, Hash)]
pub(super) struct UdpTransportIdentity {
    pub(super) policy_key: String,
    pub(super) leaf_name: String,
    pub(super) leaf_generation: u64,
    pub(super) smart_group: Option<String>,
    pub(super) smart_target_host: Option<String>,
}

/// Cached rule match and concrete leaf for one `(dest_host, dest_port)`.
#[derive(Clone)]
pub(super) struct CachedUdpRoute {
    pub(super) policy: String,
    pub(super) policy_key: String,
    pub(super) rule: String,
    pub(super) rule_value: Option<String>,
    pub(super) matched_sub_rules: Vec<String>,
    pub(super) group: String,
    pub(super) leaf_name: String,
    pub(super) leaf: LeafPolicy,
    pub(super) smart_group: Option<String>,
    pub(super) smart_target_host: Option<String>,
    pub(super) proxy_target: Option<crate::runtime::dns::LocalProxyTarget>,
    pub(super) group_choices: Vec<UdpGroupChoice>,
    pub(super) dns: crate::runtime::ControlConnectionDnsDecision,
    pub(super) pre_matching: bool,
    pub(super) root_generation: u64,
    pub(super) leaf_generation: u64,
    pub(super) protocol: &'static str,
    pub(super) resolved_at: Instant,
    pub(super) transport_identity: Arc<UdpTransportIdentity>,
}

pub(super) struct CachedDirectAddresses {
    addresses: Arc<[SocketAddr]>,
    resolved_at: Instant,
    pub(super) resolver_token: Option<DnsCacheToken>,
    /// End of the resolver's own lifetime for a configured positive answer.
    expires_at: Option<Instant>,
}

impl CachedDirectAddresses {
    pub(super) fn is_fresh(&self, now: Instant) -> bool {
        let ttl = if self.addresses.is_empty() {
            DIRECT_ADDRESS_CACHE_NEGATIVE_TTL
        } else {
            DIRECT_ADDRESS_CACHE_POSITIVE_TTL
        };
        now.saturating_duration_since(self.resolved_at) < ttl
            && self.expires_at.is_none_or(|expires_at| now < expires_at)
    }
}

pub(super) enum DirectHostAddresses {
    One {
        port: u16,
        cached: CachedDirectAddresses,
    },
    Many(Vec<(u16, CachedDirectAddresses)>),
}

impl DirectHostAddresses {
    pub(super) fn get(&self, port: u16) -> Option<&CachedDirectAddresses> {
        match self {
            Self::One {
                port: cached_port,
                cached,
            } => (*cached_port == port).then_some(cached),
            Self::Many(entries) => entries
                .iter()
                .find_map(|(cached_port, cached)| (*cached_port == port).then_some(cached)),
        }
    }

    pub(super) fn contains(&self, port: u16) -> bool {
        self.get(port).is_some()
    }

    /// Inserts one port and reports whether the host gained a new entry.
    pub(super) fn insert(&mut self, port: u16, cached: CachedDirectAddresses) -> bool {
        match self {
            Self::One {
                port: cached_port,
                cached: existing,
            } if *cached_port == port => {
                *existing = cached;
                false
            }
            Self::One { .. } => {
                let previous = std::mem::replace(self, Self::Many(Vec::new()));
                let Self::One {
                    port: previous_port,
                    cached: previous_cached,
                } = previous
                else {
                    unreachable!("matched direct host entry changed variant")
                };
                *self = Self::Many(vec![(previous_port, previous_cached), (port, cached)]);
                true
            }
            Self::Many(entries) => {
                if let Some((_, existing)) = entries
                    .iter_mut()
                    .find(|(cached_port, _)| *cached_port == port)
                {
                    *existing = cached;
                    false
                } else {
                    entries.push((port, cached));
                    true
                }
            }
        }
    }

    pub(super) fn len(&self) -> usize {
        match self {
            Self::One { .. } => 1,
            Self::Many(entries) => entries.len(),
        }
    }

    pub(super) fn retain_fresh(&mut self, now: Instant) -> bool {
        match self {
            Self::One { cached, .. } => cached.is_fresh(now),
            Self::Many(entries) => {
                entries.retain(|(_, cached)| cached.is_fresh(now));
                match entries.len() {
                    0 => false,
                    1 => {
                        let (port, cached) = entries.pop().expect("one direct host entry remains");
                        *self = Self::One { port, cached };
                        true
                    }
                    _ => true,
                }
            }
        }
    }

    pub(super) fn remove(&mut self, port: u16) -> Option<CachedDirectAddresses> {
        match self {
            Self::One {
                port: cached_port, ..
            } if *cached_port == port => {
                let previous = std::mem::replace(self, Self::Many(Vec::new()));
                let Self::One { cached, .. } = previous else {
                    unreachable!("matched direct host entry changed variant")
                };
                Some(cached)
            }
            Self::One { .. } => None,
            Self::Many(entries) => {
                let index = entries
                    .iter()
                    .position(|(cached_port, _)| *cached_port == port)?;
                let (_, cached) = entries.swap_remove(index);
                if entries.len() == 1 {
                    let (remaining_port, remaining_cached) =
                        entries.pop().expect("one direct host entry remains");
                    *self = Self::One {
                        port: remaining_port,
                        cached: remaining_cached,
                    };
                }
                Some(cached)
            }
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        matches!(self, Self::Many(entries) if entries.is_empty())
    }

    pub(super) fn oldest(&self) -> (u16, Instant) {
        match self {
            Self::One { port, cached } => (*port, cached.resolved_at),
            Self::Many(entries) => entries
                .iter()
                .min_by_key(|(_, cached)| cached.resolved_at)
                .map(|(port, cached)| (*port, cached.resolved_at))
                .expect("multi-port direct host cache cannot be empty"),
        }
    }
}

#[derive(Default)]
pub(super) struct DirectAddressCache {
    pub(super) entries: HashMap<String, DirectHostAddresses>,
    pub(super) entry_count: usize,
}

impl DirectAddressCache {
    pub(super) async fn resolve(
        &mut self,
        resolver: Option<&DnsResolver>,
        host: &str,
        port: u16,
        opts: DialOptions,
    ) -> Result<Arc<[SocketAddr]>> {
        let normalized_host = normalize_destination_host(host);
        let resolver_token = resolver.map(DnsResolver::cache_token);
        if let Some(addresses) = self.get(
            normalized_host.as_ref(),
            port,
            Instant::now(),
            resolver_token,
        ) {
            return Ok(addresses);
        }

        let (addresses, expires_at) = tokio::time::timeout(opts.timeout, async {
            if let Some(binding) = opts.interface.filter(|binding| binding.dns_follow()) {
                let addresses = crate::runtime::dns::resolve_system_on_interface(
                    host,
                    opts.ipv6_enabled(),
                    binding,
                    opts.tfo_override,
                )
                .await?
                .into_iter()
                .map(|address| SocketAddr::new(address, port))
                .collect::<Vec<_>>();
                Ok((addresses, None))
            } else if let Some(resolver) = resolver {
                let (addresses, expires_at) = resolver.resolve_with_expiry(host).await;
                let addresses = addresses
                    .into_iter()
                    .filter(|address| opts.ip_version.allows(*address, opts.ipv6))
                    .map(|address| SocketAddr::new(address, port))
                    .collect::<Vec<_>>();
                Ok((addresses, expires_at))
            } else {
                crate::runtime::outbound::resolve_addresses(host, port, opts)
                    .await
                    .map(|addresses| (addresses, None))
            }
        })
        .await
        .with_context(|| format!("resolve UDP destination {host}:{port} timed out"))??;
        let mut unique = HashSet::with_capacity(MAX_DIRECT_ADDRESSES_PER_DESTINATION);
        let addresses: Arc<[SocketAddr]> = addresses
            .into_iter()
            .filter(|address| unique.insert(*address))
            .take(MAX_DIRECT_ADDRESSES_PER_DESTINATION)
            .collect::<Vec<_>>()
            .into();
        let now = Instant::now();
        if resolver_token.is_none() || addresses.is_empty() {
            self.insert(
                normalized_host,
                port,
                Arc::clone(&addresses),
                now,
                resolver_token,
                None,
            );
        } else if let Some(expires_at) = expires_at.filter(|expires_at| *expires_at > now) {
            // A configured positive answer is reused only within the lifetime
            // the resolver gives it, and only under the same cache token, so
            // `/dns/flush` and reloads take effect on the next datagram.
            self.insert(
                normalized_host,
                port,
                Arc::clone(&addresses),
                now,
                resolver_token,
                Some(expires_at),
            );
        } else {
            // Without a lifetime, as on a stale answer being refreshed, the
            // next datagram asks the resolver again.
            self.remove(normalized_host.as_ref(), port);
        }
        Ok(addresses)
    }

    pub(super) fn get(
        &self,
        host: &str,
        port: u16,
        now: Instant,
        resolver_token: Option<DnsCacheToken>,
    ) -> Option<Arc<[SocketAddr]>> {
        self.entries.get(host)?.get(port).and_then(|cached| {
            (cached.resolver_token == resolver_token && cached.is_fresh(now))
                .then(|| Arc::clone(&cached.addresses))
        })
    }

    pub(super) fn insert(
        &mut self,
        host: Cow<'_, str>,
        port: u16,
        addresses: Arc<[SocketAddr]>,
        now: Instant,
        resolver_token: Option<DnsCacheToken>,
        expires_at: Option<Instant>,
    ) {
        if self.entry_count >= MAX_DIRECT_ADDRESS_CACHE_ENTRIES {
            self.retain_fresh(now);
            let replacing = self
                .entries
                .get(host.as_ref())
                .is_some_and(|ports| ports.contains(port));
            if self.entry_count >= MAX_DIRECT_ADDRESS_CACHE_ENTRIES && !replacing {
                self.evict_oldest();
            }
        }

        let cached = CachedDirectAddresses {
            addresses,
            resolved_at: now,
            resolver_token,
            expires_at,
        };
        if let Some(ports) = self.entries.get_mut(host.as_ref()) {
            if ports.insert(port, cached) {
                self.entry_count += 1;
            }
        } else {
            self.entries
                .insert(host.into_owned(), DirectHostAddresses::One { port, cached });
            self.entry_count += 1;
        }
    }

    pub(super) fn remove(&mut self, host: &str, port: u16) -> Option<CachedDirectAddresses> {
        let mut remove_host = false;
        let removed = self.entries.get_mut(host).and_then(|ports| {
            let removed = ports.remove(port);
            remove_host = ports.is_empty();
            removed
        });
        if remove_host {
            self.entries.remove(host);
        }
        if removed.is_some() {
            self.entry_count -= 1;
        }
        removed
    }

    pub(super) fn retain_fresh(&mut self, now: Instant) {
        let mut entry_count = 0;
        self.entries.retain(|_, ports| {
            let keep = ports.retain_fresh(now);
            if keep {
                entry_count += ports.len();
            }
            keep
        });
        self.entry_count = entry_count;
    }

    pub(super) fn evict_oldest(&mut self) {
        let oldest = self
            .entries
            .iter()
            .map(|(host, ports)| {
                let (port, resolved_at) = ports.oldest();
                (host, port, resolved_at)
            })
            .min_by_key(|(_, _, resolved_at)| *resolved_at)
            .map(|(host, port, _)| (host.clone(), port));
        if let Some((host, port)) = oldest {
            self.remove(&host, port);
        }
    }
}

pub(super) fn normalize_destination_host(host: &str) -> Cow<'_, str> {
    let host = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    if host.bytes().any(|byte| byte.is_ascii_uppercase()) {
        Cow::Owned(host.to_ascii_lowercase())
    } else {
        Cow::Borrowed(host)
    }
}
