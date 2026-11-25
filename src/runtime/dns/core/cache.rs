use super::*;

/// 198.18.0.201 is reserved for TUN loopback tests, so a lease persisted from
/// the legacy fake IP range at that address is not restored.
const LEGACY_TUN_LOOPBACK_TEST_ADDRESS: u32 = 0xC6_12_00_C9;

pub(super) struct CacheEntry {
    pub(super) ips: Vec<IpAddr>,
    pub(super) expires: Instant,
    pub(super) has_upstream_ttl: bool,
    pub(super) server: Option<String>,
    pub(super) last_access: AtomicU64,
}

// Hits update their access clock under a shared cache lock. Select the exact
// minimum at eviction time, including the previous lexical tie-break, without
// allocating one owned hostname per cached entry.
fn take_oldest_cache_entry(
    cache: &mut HashMap<String, CacheEntry>,
) -> Option<(String, CacheEntry)> {
    let host = cache
        .iter()
        .map(|(host, entry)| (entry.last_access.load(Ordering::Relaxed), host))
        .min()
        .map(|(_, host)| host.clone())?;
    cache.remove_entry(&host)
}

pub(super) fn insert_cache_entry(
    cache: &mut HashMap<String, CacheEntry>,
    host: String,
    entry: CacheEntry,
    max_entries: usize,
) {
    if max_entries == 0 {
        return;
    }
    if !cache.contains_key(&host) && cache.len() >= max_entries {
        take_oldest_cache_entry(cache);
    }
    cache.insert(host, entry);
}

#[cfg(test)]
mod cache_eviction_tests {
    use super::*;

    fn entry(access: u64) -> CacheEntry {
        CacheEntry {
            ips: Vec::new(),
            expires: Instant::now() + Duration::from_secs(60),
            has_upstream_ttl: true,
            server: None,
            last_access: AtomicU64::new(access),
        }
    }

    #[test]
    fn eviction_uses_current_access_without_per_hit_heap_updates() {
        let mut cache = HashMap::from([
            ("recent.example.test".into(), entry(1)),
            ("old.example.test".into(), entry(2)),
        ]);
        cache["recent.example.test"]
            .last_access
            .store(3, Ordering::Relaxed);

        take_oldest_cache_entry(&mut cache);

        assert!(cache.contains_key("recent.example.test"));
        assert!(!cache.contains_key("old.example.test"));
    }

    #[test]
    fn eviction_preserves_lexical_ties_and_updated_access() {
        let mut cache = HashMap::from([
            ("b.example.test".into(), entry(1)),
            ("a.example.test".into(), entry(1)),
            ("c.example.test".into(), entry(2)),
        ]);
        assert_eq!(
            take_oldest_cache_entry(&mut cache).unwrap().0,
            "a.example.test"
        );
        cache["b.example.test"]
            .last_access
            .store(3, Ordering::Relaxed);
        assert_eq!(
            take_oldest_cache_entry(&mut cache).unwrap().0,
            "c.example.test"
        );
    }

    #[test]
    fn replacement_at_capacity_does_not_evict_another_name() {
        let mut cache = HashMap::new();
        insert_cache_entry(&mut cache, "a.example.test".into(), entry(1), 2);
        insert_cache_entry(&mut cache, "b.example.test".into(), entry(2), 2);
        insert_cache_entry(&mut cache, "a.example.test".into(), entry(3), 2);
        assert_eq!(cache.len(), 2);
        assert!(cache.contains_key("b.example.test"));
        insert_cache_entry(&mut cache, "c.example.test".into(), entry(4), 2);
        assert_eq!(cache.len(), 2);
        assert!(cache.contains_key("a.example.test"));
        assert!(!cache.contains_key("b.example.test"));

        let mut disabled = HashMap::new();
        insert_cache_entry(&mut disabled, "a.example.test".into(), entry(1), 0);
        assert!(disabled.is_empty());
        assert!(take_oldest_cache_entry(&mut disabled).is_none());
    }
}

#[cfg(feature = "bench-internals")]
#[doc(hidden)]
pub mod bench {
    use super::*;

    pub struct CacheEvictionFixture {
        cache: HashMap<String, CacheEntry>,
    }

    impl CacheEvictionFixture {
        pub fn new(entries: usize) -> Self {
            let expires = Instant::now() + Duration::from_secs(3600);
            Self {
                cache: (0..entries)
                    .map(|index| {
                        (
                            format!("host-{index:08}.example.test"),
                            CacheEntry {
                                ips: Vec::new(),
                                expires,
                                has_upstream_ttl: true,
                                server: None,
                                last_access: AtomicU64::new(index as u64),
                            },
                        )
                    })
                    .collect(),
            }
        }

        pub fn evict_and_restore(&mut self, legacy_heap: bool) -> usize {
            let removed = if legacy_heap {
                let mut heap = self
                    .cache
                    .iter()
                    .map(|(host, entry)| {
                        std::cmp::Reverse((entry.last_access.load(Ordering::Relaxed), host.clone()))
                    })
                    .collect::<std::collections::BinaryHeap<_>>();
                heap.pop()
                    .and_then(|std::cmp::Reverse((_, host))| self.cache.remove_entry(&host))
            } else {
                take_oldest_cache_entry(&mut self.cache)
            };
            let Some((host, entry)) = removed else {
                return 0;
            };
            let checksum = host.len();
            self.cache.insert(host, entry);
            checksum
        }
    }
}

/// Fake-IP pool state (198.18.0.0/15 style).
pub(super) struct FakeIpPool {
    /// All generations project mutations into the currently active store.
    store: Option<Arc<FakeIpStore>>,
    next_ipv4: u32,
    next_ipv6: u128,
    capacity: usize,
    lease: Duration,
    /// fake → domain
    by_ip: HashMap<IpAddr, String>,
    /// (domain, family) → fake
    by_name: HashMap<(String, FakeIpFamily), IpAddr>,
    /// (domain, family) → lease expiry
    expires: HashMap<(String, FakeIpFamily), Instant>,
    retired: HashMap<IpAddr, Instant>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum FakeIpFamily {
    Ipv4,
    Ipv6,
}

impl FakeIpFamily {
    pub(super) fn from_address(address: IpAddr) -> Self {
        match address {
            IpAddr::V4(_) => Self::Ipv4,
            IpAddr::V6(_) => Self::Ipv6,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FakeIpAllocation {
    Existing(IpAddr),
    New(IpAddr),
}

impl FakeIpPool {
    pub(super) fn new() -> Self {
        Self::with_limits(MAX_FAKE_IP_ENTRIES, FAKE_IP_LEASE)
    }

    pub(super) fn with_limits(capacity: usize, lease: Duration) -> Self {
        Self {
            store: None,
            next_ipv4: FAKE_IP_RANGE_START,
            next_ipv6: FAKE_IPV6_RANGE_START,
            capacity,
            lease,
            by_ip: HashMap::new(),
            by_name: HashMap::new(),
            expires: HashMap::new(),
            retired: HashMap::new(),
        }
    }

    pub(super) fn activate_store(&mut self, store: Option<Arc<FakeIpStore>>) {
        if let Some(store) = &store {
            store.activate();
        }
        self.store = store;
    }

    pub(super) fn restore_from_store(
        &mut self,
        leases: Vec<PersistedFakeIpLease>,
        now: Instant,
        now_unix: u64,
        store: Arc<FakeIpStore>,
    ) {
        self.restore(leases, now, now_unix);
        self.store = Some(store);
    }

    pub(super) async fn prepare_store_switch(
        &self,
        next: &Arc<FakeIpStore>,
        now: Instant,
        now_unix: u64,
    ) -> Result<Option<spike_state::FakeIpStoreRetirement>> {
        if self
            .store
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, next))
        {
            return Ok(None);
        }
        let retirement = match &self.store {
            Some(current) => Some(current.prepare_retirement().await),
            None => None,
        };
        next.replace(&self.persisted_snapshot(now, now_unix, false))
            .await?;
        Ok(retirement)
    }

    pub(super) async fn persist_allocation(
        &self,
        name: &str,
        family: FakeIpFamily,
        address: IpAddr,
        retired_before: usize,
        now: Instant,
        now_unix: u64,
    ) -> Result<()> {
        let Some(store) = &self.store else {
            return Ok(());
        };
        if self.retired.len() < retired_before {
            store
                .replace_deferred(&self.persisted_snapshot(now, now_unix, false))
                .await
        } else if let Some(lease) = self.persisted_lease(name, family, address, now, now_unix) {
            store.upsert_deferred(lease).await
        } else {
            Ok(())
        }
    }

    pub(super) fn flush_projection(
        &self,
        now: Instant,
        now_unix: u64,
    ) -> Option<(Arc<FakeIpStore>, Vec<PersistedFakeIpLease>)> {
        self.store
            .clone()
            .map(|store| (store, self.persisted_snapshot(now, now_unix, true)))
    }

    pub(super) async fn persist_flush_and_retire(
        &mut self,
        now: Instant,
        now_unix: u64,
    ) -> Result<usize> {
        if let Some(store) = &self.store {
            store
                .replace_deferred(&self.persisted_snapshot(now, now_unix, true))
                .await
                .context("clear persisted fake-IP state")?;
        }
        Ok(self.retire_all(now))
    }

    #[cfg(test)]
    pub(super) fn store(&self) -> Option<&Arc<FakeIpStore>> {
        self.store.as_ref()
    }

    #[cfg(test)]
    pub(super) fn set_store(&mut self, store: Option<Arc<FakeIpStore>>) {
        self.store = store;
    }

    #[cfg(test)]
    pub(super) fn take_store(&mut self) -> Option<Arc<FakeIpStore>> {
        self.store.take()
    }

    pub(super) fn active_len(&self) -> usize {
        self.by_name.len()
    }

    #[cfg(test)]
    pub(super) fn by_ip_len(&self) -> usize {
        self.by_ip.len()
    }

    #[cfg(test)]
    pub(super) fn expires_len(&self) -> usize {
        self.expires.len()
    }

    #[cfg(test)]
    pub(super) fn expiry(&self, key: &(String, FakeIpFamily)) -> Option<Instant> {
        self.expires.get(key).copied()
    }

    #[cfg(test)]
    pub(super) fn set_expiry(&mut self, key: (String, FakeIpFamily), at: Instant) {
        self.expires.insert(key, at);
    }

    pub(super) fn virtual_ip_entries(
        &self,
        query: &str,
        now: Instant,
    ) -> Vec<ControlVirtualIpEntry> {
        let mut entries = Vec::new();
        if let Ok(address) = query.parse::<IpAddr>() {
            if let Some(domain) = self.by_ip.get(&address) {
                let key = (domain.clone(), FakeIpFamily::from_address(address));
                if self.by_name.get(&key) == Some(&address)
                    && let Some(remaining) = self
                        .expires
                        .get(&key)
                        .and_then(|expires| expires.checked_duration_since(now))
                {
                    entries.push(ControlVirtualIpEntry {
                        domain: domain.clone(),
                        address,
                        expires_in_ms: u64::try_from(remaining.as_millis()).unwrap_or(u64::MAX),
                    });
                }
            }
        } else {
            for family in [FakeIpFamily::Ipv4, FakeIpFamily::Ipv6] {
                let key = (query.to_owned(), family);
                if let Some(address) = self.by_name.get(&key)
                    && let Some(remaining) = self
                        .expires
                        .get(&key)
                        .and_then(|expires| expires.checked_duration_since(now))
                {
                    entries.push(ControlVirtualIpEntry {
                        domain: query.to_owned(),
                        address: *address,
                        expires_in_ms: u64::try_from(remaining.as_millis()).unwrap_or(u64::MAX),
                    });
                }
            }
        }
        entries
    }

    pub(super) fn contains_name(&self, name: &str, family: FakeIpFamily) -> bool {
        self.by_name
            .contains_key(&(name.to_ascii_lowercase(), family))
    }

    pub(super) fn retire_all(&mut self, now: Instant) -> usize {
        self.expire_all(now);
        let removed = self.by_name.len();
        for (key, ip) in &self.by_name {
            if let Some(expires) = self.expires.get(key) {
                self.retired.insert(*ip, *expires);
            }
        }
        self.next_ipv4 = FAKE_IP_RANGE_START;
        self.next_ipv6 = FAKE_IPV6_RANGE_START;
        self.by_ip.clear();
        self.by_name.clear();
        self.expires.clear();
        removed
    }

    pub(super) fn alloc_at(
        &mut self,
        name: &str,
        family: FakeIpFamily,
        now: Instant,
    ) -> Option<FakeIpAllocation> {
        // Every map shares one lowercase key, so leases persist whatever case
        // a caller passes.
        let name = name.to_ascii_lowercase();
        let key = (name.clone(), family);
        if let Some(ip) = self.by_name.get(&key).copied() {
            if self.expires.get(&key).is_some_and(|expires| *expires > now) {
                self.expires.insert(key, now + self.lease);
                return Some(FakeIpAllocation::Existing(ip));
            }
            self.by_name.remove(&key);
            self.by_ip.remove(&ip);
            self.expires.remove(&key);
        }
        if self.by_name.len() + self.retired.len() >= self.capacity {
            self.expire_all(now);
            // Retired reservations only keep flushed addresses from being
            // reused at once; a live name outranks them, else repeated
            // flushes would push new names onto real addresses for a lease.
            if self.by_name.len() + self.retired.len() >= self.capacity && !self.evict_retired() {
                return None;
            }
        }

        let scan_limit = match family {
            FakeIpFamily::Ipv4 => (FAKE_IP_RANGE_END - FAKE_IP_RANGE_START + 1) as usize,
            FakeIpFamily::Ipv6 => (FAKE_IPV6_RANGE_END - FAKE_IPV6_RANGE_START + 1) as usize,
        };
        for _ in 0..scan_limit {
            let addr = match family {
                FakeIpFamily::Ipv4 => {
                    let candidate = self.next_ipv4;
                    self.next_ipv4 = if candidate >= FAKE_IP_RANGE_END {
                        FAKE_IP_RANGE_START
                    } else {
                        candidate + 1
                    };
                    IpAddr::V4(Ipv4Addr::from(candidate))
                }
                FakeIpFamily::Ipv6 => {
                    let candidate = self.next_ipv6;
                    self.next_ipv6 = if candidate >= FAKE_IPV6_RANGE_END {
                        FAKE_IPV6_RANGE_START
                    } else {
                        candidate + 1
                    };
                    IpAddr::V6(Ipv6Addr::from(candidate))
                }
            };
            if self.by_ip.contains_key(&addr) || self.retired.contains_key(&addr) {
                continue;
            }
            self.by_ip.insert(addr, name);
            self.by_name.insert(key.clone(), addr);
            self.expires.insert(key.clone(), now + self.lease);
            return Some(FakeIpAllocation::New(addr));
        }
        None
    }

    pub(super) fn restore(
        &mut self,
        leases: Vec<PersistedFakeIpLease>,
        now: Instant,
        now_unix: u64,
    ) {
        for mut lease in leases.into_iter().take(self.capacity) {
            lease.name.make_ascii_lowercase();
            if lease.expires_at_unix <= now_unix
                || (!lease.retired && lease.name.is_empty())
                || lease.name.chars().any(char::is_control)
            {
                continue;
            }
            let address = lease.address;
            let family = FakeIpFamily::from_address(address);
            let valid_range = match address {
                IpAddr::V4(address) => {
                    let raw = u32::from(address);
                    (FAKE_IP_RANGE_START..=FAKE_IP_RANGE_END).contains(&raw)
                        || ((LEGACY_FAKE_IP_RANGE_START..FAKE_IP_RANGE_START).contains(&raw)
                            && raw & 0xff > 1
                            && raw != LEGACY_TUN_LOOPBACK_TEST_ADDRESS)
                }
                IpAddr::V6(address) => {
                    (FAKE_IPV6_RANGE_START..=FAKE_IPV6_RANGE_END).contains(&u128::from(address))
                }
            };
            let key = (lease.name.clone(), family);
            if !valid_range
                || self.by_ip.contains_key(&address)
                || self.retired.contains_key(&address)
            {
                continue;
            }
            let remaining = Duration::from_secs(lease.expires_at_unix - now_unix);
            let Some(expires) = now.checked_add(remaining) else {
                continue;
            };
            if lease.retired {
                self.retired.insert(address, expires);
                continue;
            }
            if self.by_name.contains_key(&key) {
                continue;
            }
            self.by_ip.insert(address, lease.name.clone());
            self.by_name.insert(key.clone(), address);
            self.expires.insert(key, expires);
        }
    }

    pub(super) fn persisted_lease(
        &self,
        name: &str,
        family: FakeIpFamily,
        address: IpAddr,
        now: Instant,
        now_unix: u64,
    ) -> Option<PersistedFakeIpLease> {
        let name = name.to_ascii_lowercase();
        let remaining = self
            .expires
            .get(&(name.clone(), family))?
            .checked_duration_since(now)?;
        Some(PersistedFakeIpLease {
            name,
            address,
            expires_at_unix: persisted_expiration(now_unix, remaining),
            retired: false,
        })
    }

    pub(super) fn persisted_snapshot(
        &self,
        now: Instant,
        now_unix: u64,
        retire: bool,
    ) -> Vec<PersistedFakeIpLease> {
        let active = self.by_name.iter().filter_map(|((name, family), address)| {
            let mut lease = self.persisted_lease(name, *family, *address, now, now_unix)?;
            if retire {
                lease.name.clear();
                lease.retired = true;
            }
            Some(lease)
        });
        let retired = self.retired.iter().filter_map(|(address, expires)| {
            let remaining = expires.checked_duration_since(now)?;
            Some(PersistedFakeIpLease {
                name: String::new(),
                address: *address,
                expires_at_unix: persisted_expiration(now_unix, remaining),
                retired: true,
            })
        });
        active.chain(retired).collect()
    }

    pub(super) fn retired_reservations(&self) -> usize {
        self.retired.len()
    }

    /// Drops the earliest-expiring quarter of the retired reservations, so
    /// the scan for the oldest is paid once per many allocations.
    fn evict_retired(&mut self) -> bool {
        let mut expiries: Vec<Instant> = self.retired.values().copied().collect();
        if expiries.is_empty() {
            return false;
        }
        let count = expiries.len().div_ceil(4);
        let cutoff = *expiries.select_nth_unstable(count - 1).1;
        self.retired.retain(|_, expires| *expires > cutoff);
        true
    }

    pub(super) fn expire_all(&mut self, now: Instant) {
        self.retired.retain(|_, expires| *expires > now);
        let expired: Vec<(String, FakeIpFamily)> = self
            .expires
            .iter()
            .filter(|(_, expires)| **expires <= now)
            .map(|(key, _)| key.clone())
            .collect();
        for key in expired {
            self.expires.remove(&key);
            if let Some(ip) = self.by_name.remove(&key) {
                self.by_ip.remove(&ip);
            }
        }
    }

    /// The live domain for `ip` and whether a stale lease needs removal.
    pub(super) fn peek_domain(&self, ip: IpAddr, now: Instant) -> (Option<&str>, bool) {
        let Some(name) = self.by_ip.get(&ip) else {
            return (None, false);
        };
        let key = (name.clone(), FakeIpFamily::from_address(ip));
        if self.expires.get(&key).is_some_and(|expires| *expires > now) {
            (Some(name), false)
        } else {
            (None, true)
        }
    }

    pub(super) fn lookup_domain(&mut self, ip: IpAddr, now: Instant) -> Option<&str> {
        let name = self.by_ip.get(&ip)?.clone();
        let key = (name.clone(), FakeIpFamily::from_address(ip));
        if self.expires.get(&key).is_none_or(|expires| *expires <= now) {
            self.expires.remove(&key);
            self.by_name.remove(&key);
            self.by_ip.remove(&ip);
            return None;
        }
        self.by_ip.get(&ip).map(|s| s.as_str())
    }
}

fn persisted_expiration(now_unix: u64, remaining: Duration) -> u64 {
    // Unix seconds lose the current subsecond fraction. Round conservatively
    // so a restart never makes an outstanding lease expire earlier.
    now_unix
        .saturating_add(remaining.as_secs())
        .saturating_add(2)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct RealIpMappingKey {
    client: IpAddr,
    address: IpAddr,
}

pub(super) struct RealIpMappingEntry {
    name: String,
    expires: Instant,
    generation: u64,
}

#[derive(Default)]
pub(super) struct RealIpDomainMap {
    by_key: HashMap<RealIpMappingKey, RealIpMappingEntry>,
    order: VecDeque<(u64, RealIpMappingKey)>,
    generation: u64,
}

impl RealIpDomainMap {
    pub(super) fn remember(
        &mut self,
        client: IpAddr,
        name: &str,
        addresses: &[IpAddr],
        now: Instant,
    ) {
        self.expire(now);
        let client = normalize_mapping_client(client);
        for &address in addresses {
            let key = RealIpMappingKey { client, address };
            if !self.by_key.contains_key(&key) && self.by_key.len() >= MAX_REAL_IP_MAPPINGS {
                self.evict_oldest();
            }
            self.generation = self.generation.wrapping_add(1).max(1);
            let generation = self.generation;
            self.by_key.insert(
                key,
                RealIpMappingEntry {
                    name: normalize_name(name),
                    expires: now + REAL_IP_MAPPING_TTL,
                    generation,
                },
            );
            self.order.push_back((generation, key));
        }
        if self.order.len() > MAX_REAL_IP_MAPPINGS * 2 {
            let mut current = self
                .by_key
                .iter()
                .map(|(key, entry)| (entry.generation, *key))
                .collect::<Vec<_>>();
            current.sort_unstable_by_key(|(generation, _)| *generation);
            self.order = current.into();
        }
    }

    /// Read-only, so connection setup shares the lock; `remember` prunes.
    pub(super) fn lookup(&self, client: IpAddr, address: IpAddr, now: Instant) -> Option<String> {
        let key = RealIpMappingKey {
            client: normalize_mapping_client(client),
            address,
        };
        self.by_key
            .get(&key)
            .filter(|entry| entry.expires > now)
            .map(|entry| entry.name.clone())
    }

    pub(super) fn len(&mut self, now: Instant) -> usize {
        self.expire(now);
        self.by_key.len()
    }

    pub(super) fn clear(&mut self) -> usize {
        let removed = self.by_key.len();
        self.by_key.clear();
        self.order.clear();
        removed
    }

    pub(super) fn expire(&mut self, now: Instant) {
        while let Some(&(generation, key)) = self.order.front() {
            match self.by_key.get(&key) {
                None => {
                    self.order.pop_front();
                }
                Some(entry) if entry.generation != generation => {
                    self.order.pop_front();
                }
                Some(entry) if entry.expires <= now => {
                    self.order.pop_front();
                    self.by_key.remove(&key);
                }
                Some(_) => break,
            }
        }
    }

    pub(super) fn evict_oldest(&mut self) {
        while let Some((generation, key)) = self.order.pop_front() {
            if self
                .by_key
                .get(&key)
                .is_some_and(|entry| entry.generation == generation)
            {
                self.by_key.remove(&key);
                return;
            }
        }
    }
}

pub(super) fn normalize_mapping_client(client: IpAddr) -> IpAddr {
    match client {
        IpAddr::V6(address) => address
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(address)),
        address => address,
    }
}
