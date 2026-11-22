use super::*;
use tokio::sync::Barrier;

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "spike-fake-ip-generations-{}-{:x}",
            std::process::id(),
            rand::random::<u64>(),
        ));
        std::fs::create_dir_all(&root).unwrap();
        Self(root)
    }

    async fn store(&self, profile: &str) -> Arc<FakeIpStore> {
        let profile = self.0.join(profile);
        std::fs::write(&profile, "[Rule]\nFINAL,DIRECT\n").unwrap();
        FakeIpStore::open(&profile, &self.0.join("state")).await
    }

    async fn candidate_store(&self, profile: &str) -> Arc<FakeIpStore> {
        let profile = self.0.join(profile);
        std::fs::write(&profile, "[Rule]\nFINAL,DIRECT\n").unwrap();
        FakeIpStore::open_inactive(&profile, &self.0.join("state")).await
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

async fn resolver(store: Arc<FakeIpStore>, previous: Option<&DnsResolver>) -> Arc<DnsResolver> {
    DnsResolver::new_inner_persistent(
        DnsConfig {
            ipv6: true,
            fake_ip_enabled: true,
            read_etc_hosts: false,
            ..Default::default()
        },
        None,
        store,
        previous,
    )
    .await
}

async fn allocate(resolver: &DnsResolver, name: &str) -> [IpAddr; 2] {
    [
        resolver
            .allocate_fake_ip(name, FakeIpFamily::Ipv4)
            .await
            .unwrap(),
        resolver
            .allocate_fake_ip(name, FakeIpFamily::Ipv6)
            .await
            .unwrap(),
    ]
}

#[tokio::test]
async fn virtual_ip_lookup_is_bidirectional_and_does_not_renew_leases() {
    let dns = DnsResolver::new(DnsConfig {
        ipv6: true,
        fake_ip_enabled: true,
        ..Default::default()
    });
    let addresses = allocate(&dns, "virtual.example.test").await;
    let key = ("virtual.example.test".to_string(), FakeIpFamily::Ipv4);
    let original_expiry = dns.fake.read().await.expires[&key];

    let (query, enabled, by_domain) = dns
        .virtual_ip_entries("VIRTUAL.EXAMPLE.TEST.")
        .await
        .unwrap();
    assert_eq!(query, "virtual.example.test");
    assert!(enabled);
    assert_eq!(by_domain.len(), 2);
    assert_eq!(by_domain[0].address, addresses[0]);
    assert_eq!(by_domain[1].address, addresses[1]);
    assert!(by_domain.iter().all(|entry| entry.expires_in_ms > 0));

    let (_, _, by_address) = dns
        .virtual_ip_entries(&addresses[0].to_string())
        .await
        .unwrap();
    assert_eq!(by_address.len(), 1);
    assert_eq!(by_address[0].domain, "virtual.example.test");
    assert_eq!(dns.fake.read().await.expires[&key], original_expiry);

    dns.fake
        .write()
        .await
        .expires
        .insert(key, Instant::now() - Duration::from_secs(1));
    assert!(
        dns.virtual_ip_entries(&addresses[0].to_string())
            .await
            .unwrap()
            .2
            .is_empty()
    );
    assert_eq!(
        dns.virtual_ip_entries("virtual.example.test")
            .await
            .unwrap()
            .2
            .len(),
        1
    );
    assert!(dns.virtual_ip_entries("bad name").await.is_err());
}

async fn finish_store(store: &Arc<FakeIpStore>) {
    store.flush().await.unwrap();
    store.prepare_retirement().await.commit();
}

async fn finish_resolver(resolver: &DnsResolver) {
    let pool = resolver.fake.read().await;
    finish_store(pool.store.as_ref().unwrap()).await;
}

#[tokio::test]
async fn fake_ip_candidate_sees_allocations_before_activation_and_late_old_requests() {
    let fixture = Fixture::new();
    let store = fixture.store("profile.conf").await;
    let old = resolver(Arc::clone(&store), None).await;
    let candidate = resolver(Arc::clone(&store), Some(&old)).await;
    let ready = Arc::new(Barrier::new(2));
    let activate = Arc::new(Barrier::new(2));
    let activation = tokio::spawn({
        let ready = Arc::clone(&ready);
        let activate = Arc::clone(&activate);
        async move {
            ready.wait().await;
            activate.wait().await;
            candidate
                .prepare_fake_ip_activation()
                .await
                .unwrap()
                .commit();
            candidate
        }
    });
    ready.wait().await;
    let before = allocate(&old, "before.example.test").await;
    activate.wait().await;
    let current = activation.await.unwrap();
    let after = allocate(&current, "after.example.test").await;
    let late = allocate(&old, "late.example.test").await;
    for ((before, after), late) in before.into_iter().zip(after).zip(late) {
        assert_ne!(before, after);
        assert_ne!(after, late);
        assert_ne!(before, late);
        for dns in [&old, &current] {
            assert_eq!(
                dns.fake_ip_domain(before).await.as_deref(),
                Some("before.example.test")
            );
            assert_eq!(
                dns.fake_ip_domain(after).await.as_deref(),
                Some("after.example.test")
            );
            assert_eq!(
                dns.fake_ip_domain(late).await.as_deref(),
                Some("late.example.test")
            );
        }
    }
    finish_store(&store).await;
    let restarted = resolver(fixture.store("profile.conf").await, None).await;
    assert_eq!(allocate(&restarted, "before.example.test").await, before);
    assert_eq!(allocate(&restarted, "late.example.test").await, late);
    finish_resolver(&restarted).await;
}

#[tokio::test]
async fn fake_ip_profile_handoff_keeps_one_projection_and_retires_old_writers() {
    let fixture = Fixture::new();
    let store_a = fixture.store("a.conf").await;
    let old_a = resolver(Arc::clone(&store_a), None).await;
    let first = allocate(&old_a, "first.example.test").await;
    let store_b = fixture.candidate_store("b.conf").await;
    store_b
        .replace(&[PersistedFakeIpLease {
            name: "inactive.example.test".into(),
            address: first[0],
            expires_at_unix: unix_time_seconds() + 3600,
            retired: false,
        }])
        .await
        .unwrap();
    let b = resolver(Arc::clone(&store_b), Some(&old_a)).await;
    assert_eq!(
        b.fake_ip_domain(first[0]).await.as_deref(),
        Some("first.example.test")
    );

    // A cancelled prepared handoff must leave A writable and authoritative.
    drop(b.prepare_fake_ip_activation().await.unwrap());
    let cancelled = allocate(&old_a, "cancelled.example.test").await;
    store_a.flush().await.unwrap();
    assert!(
        store_a
            .snapshot()
            .await
            .iter()
            .any(|lease| lease.address == cancelled[0])
    );

    let handoff = b.prepare_fake_ip_activation().await.unwrap();
    let mut late = Box::pin(allocate(&old_a, "late.example.test"));
    assert!(futures_util::poll!(late.as_mut()).is_pending());
    handoff.commit();
    let late = late.await;
    assert!(
        store_b
            .snapshot()
            .await
            .iter()
            .any(|lease| lease.address == late[0])
    );
    assert!(
        !store_a
            .snapshot()
            .await
            .iter()
            .any(|lease| lease.address == late[0])
    );
    for address in late {
        assert_eq!(
            b.fake_ip_domain(address).await.as_deref(),
            Some("late.example.test")
        );
    }

    // Reopening A while the old A resolver still exists must not revive its writer.
    let new_store_a = fixture.candidate_store("a.conf").await;
    let new_a = resolver(Arc::clone(&new_store_a), Some(&b)).await;
    new_a.prepare_fake_ip_activation().await.unwrap().commit();
    let newest = allocate(&old_a, "newest.example.test").await;
    new_store_a.flush().await.unwrap();
    let committed = std::fs::read(new_store_a.path()).unwrap();
    store_a.flush().await.unwrap();
    assert!(store_a.replace(&[]).await.is_err());
    assert_eq!(std::fs::read(new_store_a.path()).unwrap(), committed);
    drop(old_a);
    drop(store_a);
    drop(b);
    drop(store_b);
    finish_store(&new_store_a).await;
    let restarted_store = fixture.store("a.conf").await;
    let restarted = resolver(restarted_store, None).await;
    assert_eq!(allocate(&restarted, "newest.example.test").await, newest);
    assert_eq!(allocate(&restarted, "late.example.test").await, late);
    finish_resolver(&restarted).await;
}

#[tokio::test]
async fn fake_ip_failed_handoff_and_failed_flush_keep_live_leases() {
    let fixture = Fixture::new();
    let store_a = fixture.store("a.conf").await;
    let a = resolver(Arc::clone(&store_a), None).await;
    let first = allocate(&a, "first.example.test").await;
    let store_b = fixture.candidate_store("b.conf").await;
    std::fs::create_dir_all(store_b.path()).unwrap();
    let b = resolver(store_b, Some(&a)).await;
    assert!(b.prepare_fake_ip_activation().await.is_err());
    drop(b);
    let after = allocate(&a, "after.example.test").await;
    store_a.flush().await.unwrap();
    assert!(
        store_a
            .snapshot()
            .await
            .iter()
            .any(|lease| lease.address == after[0])
    );
    {
        let _pause = store_a.prepare_retirement().await;
        std::fs::remove_file(store_a.path()).unwrap();
        std::fs::create_dir(store_a.path()).unwrap();
    }
    assert!(a.flush().await.is_err());
    for address in first {
        assert_eq!(
            a.fake_ip_domain(address).await.as_deref(),
            Some("first.example.test")
        );
    }
    store_a.prepare_retirement().await.commit();
}

#[tokio::test]
async fn fake_ip_flush_reservations_survive_restart_and_old_generation_queries() {
    let fixture = Fixture::new();
    let store = fixture.store("profile.conf").await;
    let old = resolver(Arc::clone(&store), None).await;
    let current = resolver(Arc::clone(&store), Some(&old)).await;
    let before = allocate(&old, "before.example.test").await;
    current.flush().await.unwrap();
    assert!(
        store
            .snapshot()
            .await
            .iter()
            .all(|lease| lease.retired && lease.name.is_empty())
    );
    for address in before {
        assert_eq!(old.fake_ip_domain(address).await, None);
        assert_eq!(current.fake_ip_domain(address).await, None);
    }
    let after = allocate(&old, "after.example.test").await;
    assert_ne!(after[0], before[0]);
    assert_ne!(after[1], before[1]);
    finish_store(&store).await;
    let restarted = resolver(fixture.store("profile.conf").await, None).await;
    let newest = allocate(&restarted, "newest.example.test").await;
    for ((old, after), newest) in before.into_iter().zip(after).zip(newest) {
        assert_ne!(newest, old);
        assert_ne!(newest, after);
        assert_eq!(restarted.fake_ip_domain(old).await, None);
        assert_eq!(
            restarted.fake_ip_domain(after).await.as_deref(),
            Some("after.example.test")
        );
    }
    finish_resolver(&restarted).await;
}

fn new_lease(pool: &mut FakeIpPool, name: &str, family: FakeIpFamily, at: Instant) -> IpAddr {
    match pool.alloc_at(name, family, at) {
        Some(FakeIpAllocation::New(address)) => address,
        other => panic!("new lease expected, got {other:?}"),
    }
}

#[test]
fn fake_ip_retired_reservations_give_way_to_new_names_oldest_first() {
    let families = [FakeIpFamily::Ipv4, FakeIpFamily::Ipv6];
    let now = Instant::now();
    let later = now + Duration::from_secs(10);
    let mut pool = FakeIpPool::with_limits(4, Duration::from_secs(60));
    let one = families.map(|family| new_lease(&mut pool, "one.example.test", family, now));
    assert_eq!(pool.retire_all(now), 2);
    let two = families.map(|family| new_lease(&mut pool, "two.example.test", family, later));
    assert_eq!(pool.retire_all(later), 2);
    assert_eq!(pool.retire_all(later), 0);
    // Four reservations fill the pool; new names take the earliest-expiring.
    let three = families.map(|family| new_lease(&mut pool, "three.example.test", family, later));
    assert_eq!(three, one);
    let snapshot = pool.persisted_snapshot(later, 100, false);
    assert_eq!(snapshot.len(), 4);
    // Live names are never evicted for a new one.
    for name in ["four.example.test", "five.example.test"] {
        new_lease(&mut pool, name, FakeIpFamily::Ipv4, later);
    }
    assert!(
        pool.alloc_at("six.example.test", FakeIpFamily::Ipv4, later)
            .is_none()
    );
    // A restored reservation still keeps its address from a new name.
    let mut restored = FakeIpPool::with_limits(8, Duration::from_secs(60));
    restored.restore(snapshot, later, 100);
    let fresh = new_lease(
        &mut restored,
        "seven.example.test",
        FakeIpFamily::Ipv4,
        later,
    );
    assert!(![two[0], three[0]].contains(&fresh));
}

#[test]
fn fake_ip_successful_reuse_renews_the_lease_before_returning_an_answer() {
    let now = Instant::now();
    let mut pool = FakeIpPool::with_limits(2, Duration::from_secs(60));
    for family in [FakeIpFamily::Ipv4, FakeIpFamily::Ipv6] {
        let Some(FakeIpAllocation::New(address)) = pool.alloc_at("renew.example.test", family, now)
        else {
            panic!("new lease expected")
        };
        assert_eq!(
            pool.alloc_at("renew.example.test", family, now + Duration::from_secs(59)),
            Some(FakeIpAllocation::Existing(address))
        );
        assert_eq!(
            pool.lookup_domain(address, now + Duration::from_secs(90)),
            Some("renew.example.test")
        );
        assert!(
            pool.persisted_lease(
                "renew.example.test",
                family,
                address,
                now + Duration::from_secs(59),
                159
            )
            .unwrap()
            .expires_at_unix
                >= 219
        );
    }
}

#[test]
fn mixed_case_names_share_one_persisted_lease() {
    let now = Instant::now();
    let family = FakeIpFamily::Ipv4;
    let mut pool = FakeIpPool::with_limits(4, Duration::from_secs(60));
    let Some(FakeIpAllocation::New(address)) = pool.alloc_at("Mixed.Example.TEST", family, now)
    else {
        panic!("expected a new fake address");
    };
    assert!(pool.contains_name("mixed.example.test", family));
    assert_eq!(
        pool.alloc_at("mixed.example.test", family, now),
        Some(FakeIpAllocation::Existing(address))
    );
    let leases = pool.persisted_snapshot(now, 100, false);
    assert_eq!(leases.len(), 1);
    assert_eq!(leases[0].name, "mixed.example.test");

    let mut restored = FakeIpPool::with_limits(4, Duration::from_secs(60));
    let mut lease = leases[0].clone();
    lease.name = "MIXED.example.test".into();
    restored.restore(vec![lease], now, 100);
    assert_eq!(
        restored.alloc_at("mixed.example.test", family, now),
        Some(FakeIpAllocation::Existing(address))
    );
}

#[test]
fn fake_ip_peek_reports_live_unknown_and_stale_addresses() {
    let now = Instant::now();
    let mut pool = FakeIpPool::with_limits(4, Duration::from_secs(60));
    let Some(FakeIpAllocation::New(address)) =
        pool.alloc_at("peek.example.test", FakeIpFamily::Ipv4, now)
    else {
        panic!("expected a new fake address");
    };
    assert_eq!(
        pool.peek_domain(address, now),
        (Some("peek.example.test"), false)
    );
    let unknown = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    assert_eq!(pool.peek_domain(unknown, now), (None, false));
    assert_eq!(
        pool.peek_domain(address, now + Duration::from_secs(60)),
        (None, true)
    );
}

#[tokio::test]
async fn dns_flush_persists_without_blocking_fake_ip_lookups() {
    let fixture = Fixture::new();
    let store = fixture.store("profile.conf").await;
    let dns = resolver(Arc::clone(&store), None).await;
    let old = allocate(&dns, "old.example.test").await;

    // Holding the store's write lock stalls only the flush's disk write.
    let write = store.prepare_retirement().await;
    let flush = tokio::spawn({
        let dns = Arc::clone(&dns);
        async move { dns.flush().await }
    });
    tokio::task::yield_now().await;
    let during = tokio::time::timeout(Duration::from_secs(5), async {
        assert_eq!(
            dns.fake_ip_domain(old[0]).await.as_deref(),
            Some("old.example.test")
        );
        allocate(&dns, "during.example.test").await
    })
    .await
    .expect("fake-IP lookups proceed while the flush waits on disk");
    assert!(!flush.is_finished());
    drop(write);
    assert_eq!(flush.await.unwrap().unwrap().fake_ip_entries_removed, 4);
    for address in old.into_iter().chain(during) {
        assert!(dns.fake_ip_domain(address).await.is_none());
    }
    finish_store(&store).await;

    let restarted = resolver(fixture.store("profile.conf").await, None).await;
    let again = allocate(&restarted, "old.example.test").await;
    assert!(again.iter().all(|address| !old.contains(address)));
    finish_resolver(&restarted).await;
}

#[tokio::test]
async fn repeated_flushes_keep_new_names_on_fake_addresses() {
    let fixture = Fixture::new();
    let store = fixture.store("profile.conf").await;
    let dns = resolver(Arc::clone(&store), None).await;
    {
        let mut pool = dns.fake.write().await;
        let mut small = FakeIpPool::with_limits(4, Duration::from_secs(60));
        small.store = pool.store.take();
        *pool = small;
    }
    for round in 0..4 {
        // `allocate` fails if a name falls back to its real address.
        allocate(&dns, &format!("round-{round}.example.test")).await;
        assert!(store.snapshot().await.len() <= 4);
        dns.flush().await.unwrap();
    }
    finish_resolver(&dns).await;
}
