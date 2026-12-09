use super::{InspectOriginKey, OriginRequestBody};
use crate::runtime::group::PolicyEngine;
use crate::runtime::inbound::{ActivityStream, InboundCtx};
use crate::runtime::outbound::ResolvedAddresses;
use anyhow::{Context, Result};
use hyper_util::rt::{TokioExecutor, TokioIo};
use spike_transport::AnyStream;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::task::{Poll, Waker};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, Notify, OwnedSemaphorePermit, Semaphore, watch};

const MAX_MITM_ORIGIN_CONNECTIONS: usize = 16;
const MAX_IDLE_H1_CONNECTIONS_PER_ORIGIN: usize = 6;
const MITM_ORIGIN_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

pub(super) struct MitmOriginPool {
    inner: Arc<OriginPoolInner>,
}

struct OriginPoolInner {
    state: Mutex<PoolState>,
    /// Network changes and wakes; see `network::PATH_GENERATION`.
    path: &'static AtomicU64,
    capacity: Arc<Semaphore>,
    pool_activity: Notify,
}

#[derive(Default)]
struct PoolState {
    sequence: u64,
    entries: HashMap<InspectOriginKey, OriginEntry>,
}

enum OriginEntry {
    Connecting {
        completion: watch::Receiver<bool>,
    },
    Http2 {
        connection: H2OriginConnection,
        last_used: u64,
        used_at: Instant,
    },
    Http1(H1OriginPool),
}

/// Shared lifetime and permit anchor for a pooled Hyper connection driver.
/// Detached Hyper drivers are never aborted on drop so streaming `Incoming`
/// response bodies finish naturally across idle expiry, LRU eviction, or pool drop.
struct OriginDriver {
    driver: tokio::task::JoinHandle<()>,
    _permit: OwnedSemaphorePermit,
}

struct H2OriginConnection {
    sender: hyper::client::conn::http2::SendRequest<OriginRequestBody>,
    driver: Arc<OriginDriver>,
    /// The path generation the connection was dialed under.
    path: u64,
}

struct H1OriginConnection {
    sender: hyper::client::conn::http1::SendRequest<OriginRequestBody>,
    driver: OriginDriver,
    path: u64,
}

struct IdleH1Connection {
    connection: H1OriginConnection,
    last_used: u64,
    used_at: Instant,
}

struct InFlightH1Slot {
    connection: Option<H1OriginConnection>,
    waker: Option<Waker>,
}

struct InFlightH1Entry {
    slot: Arc<std::sync::Mutex<InFlightH1Slot>>,
    sequence: u64,
}

enum InFlightPoll {
    Empty,
    Busy,
    Ready(H1OriginConnection),
}

impl InFlightH1Entry {
    fn new(
        connection: H1OriginConnection,
        sequence: u64,
    ) -> (Self, Arc<std::sync::Mutex<InFlightH1Slot>>) {
        let slot = Arc::new(std::sync::Mutex::new(InFlightH1Slot {
            connection: Some(connection),
            waker: None,
        }));
        (
            Self {
                slot: Arc::clone(&slot),
                sequence,
            },
            slot,
        )
    }

    fn sequence(&self) -> u64 {
        self.sequence
    }

    fn take_if_ready(&self) -> InFlightPoll {
        let mut guard = self.slot.lock().unwrap_or_else(|p| p.into_inner());
        let Some(conn) = guard.connection.as_ref() else {
            return InFlightPoll::Empty;
        };
        if conn.driver.driver.is_finished() || conn.sender.is_closed() {
            let _ = guard.connection.take();
            if let Some(waker) = guard.waker.take() {
                waker.wake();
            }
            return InFlightPoll::Empty;
        }
        if conn.sender.is_ready() {
            let conn = guard
                .connection
                .take()
                .expect("in-flight H1 connection verified present");
            if let Some(waker) = guard.waker.take() {
                waker.wake();
            }
            return InFlightPoll::Ready(conn);
        }
        InFlightPoll::Busy
    }

    fn detach(&self) -> bool {
        let mut guard = self.slot.lock().unwrap_or_else(|p| p.into_inner());
        let had_conn = guard.connection.take().is_some();
        if let Some(waker) = guard.waker.take() {
            waker.wake();
        }
        had_conn
    }
}

impl Drop for InFlightH1Entry {
    fn drop(&mut self) {
        self.detach();
    }
}

struct H1OriginPool {
    idle: VecDeque<IdleH1Connection>,
    in_flight: Vec<InFlightH1Entry>,
    active_requests: Arc<AtomicUsize>,
}

struct H1ActiveGuard(Arc<AtomicUsize>);

impl Drop for H1ActiveGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl H1OriginPool {
    fn new() -> Self {
        Self {
            idle: VecDeque::new(),
            in_flight: Vec::new(),
            active_requests: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn acquire_active_guard(&self) -> H1ActiveGuard {
        self.active_requests.fetch_add(1, Ordering::AcqRel);
        H1ActiveGuard(Arc::clone(&self.active_requests))
    }

    fn is_empty(&self) -> bool {
        self.idle.is_empty()
            && self.in_flight.is_empty()
            && self.active_requests.load(Ordering::Acquire) == 0
    }

    fn push_idle(&mut self, connection: H1OriginConnection, sequence: u64, now: Instant) {
        while self.idle.len() >= MAX_IDLE_H1_CONNECTIONS_PER_ORIGIN {
            self.idle.pop_front();
        }
        self.idle.push_back(IdleH1Connection {
            connection,
            last_used: sequence,
            used_at: now,
        });
    }

    fn checkout_idle(&mut self) -> Option<H1OriginConnection> {
        while let Some(idle) = self.idle.pop_back() {
            if !idle.connection.driver.driver.is_finished() && !idle.connection.sender.is_closed() {
                return Some(idle.connection);
            }
        }
        None
    }

    fn oldest_idle_last_used(&self) -> Option<u64> {
        self.idle.front().map(|front| front.last_used)
    }

    fn pop_oldest_idle(&mut self) -> bool {
        self.idle.pop_front().is_some()
    }

    fn oldest_in_flight(&self) -> Option<(usize, u64)> {
        self.in_flight
            .iter()
            .enumerate()
            .min_by_key(|(_, item)| item.sequence())
            .map(|(index, item)| (index, item.sequence()))
    }

    fn detach_in_flight(&mut self, index: usize) -> bool {
        if index < self.in_flight.len() {
            let entry = self.in_flight.remove(index);
            entry.detach()
        } else {
            false
        }
    }

    fn push_in_flight(
        &mut self,
        connection: H1OriginConnection,
        sequence: u64,
    ) -> Arc<std::sync::Mutex<InFlightH1Slot>> {
        let (entry, slot) = InFlightH1Entry::new(connection, sequence);
        self.in_flight.push(entry);
        slot
    }

    fn prune_idle(&mut self, now: Instant, path: u64) {
        self.idle.retain(|idle| {
            !idle.connection.driver.driver.is_finished()
                && !idle.connection.sender.is_closed()
                && idle.connection.path == path
                && now.duration_since(idle.used_at) < MITM_ORIGIN_IDLE_TIMEOUT
        });
    }

    fn reclaim_in_flight(&mut self, sequence: &mut u64, now: Instant, path: u64) {
        let in_flight = std::mem::take(&mut self.in_flight);
        for entry in in_flight {
            match entry.take_if_ready() {
                InFlightPoll::Empty => {}
                InFlightPoll::Busy => self.in_flight.push(entry),
                InFlightPoll::Ready(connection) if connection.path != path => {}
                InFlightPoll::Ready(connection) => {
                    *sequence = sequence.saturating_add(1);
                    let seq = *sequence;
                    self.push_idle(connection, seq, now);
                }
            }
        }
    }

    #[cfg(test)]
    fn in_flight_is_empty(&self) -> bool {
        self.in_flight.is_empty()
    }

    #[cfg(test)]
    fn idle_len(&self) -> usize {
        self.idle.len()
    }
}

struct H2Checkout {
    sender: hyper::client::conn::http2::SendRequest<OriginRequestBody>,
    driver: Option<Arc<OriginDriver>>,
    pool: Arc<OriginPoolInner>,
    from_pool: bool,
}

enum H2SendOutcome {
    Retry,
    Done(Result<OriginResponse>),
}

impl H2Checkout {
    fn new(connection: &H2OriginConnection, pool: Arc<OriginPoolInner>, from_pool: bool) -> Self {
        Self {
            sender: connection.sender.clone(),
            driver: Some(Arc::clone(&connection.driver)),
            pool,
            from_pool,
        }
    }

    async fn send(
        mut self,
        key: &InspectOriginKey,
        request: &mut Option<http::Request<OriginRequestBody>>,
        allow_retry: bool,
    ) -> H2SendOutcome {
        if let Err(error) = self
            .sender
            .ready()
            .await
            .context("MITM origin HTTP/2 connection is not ready")
        {
            let should_retry = self.from_pool && allow_retry;
            self.invalidate(key).await;
            drop(self);
            return if should_retry {
                H2SendOutcome::Retry
            } else {
                H2SendOutcome::Done(Err(error))
            };
        }
        let response = self
            .sender
            .send_request(request.take().expect("origin request is sent once"))
            .await
            .context("MITM origin HTTP/2 request");
        if response.is_err() && self.is_closed() {
            self.invalidate(key).await;
        }
        H2SendOutcome::Done(response)
    }

    fn is_closed(&self) -> bool {
        self.driver
            .as_ref()
            .expect("H2Checkout driver is present until drop")
            .driver
            .is_finished()
            || self.sender.is_closed()
    }

    async fn invalidate(&self, key: &InspectOriginKey) {
        let driver = self
            .driver
            .as_ref()
            .expect("H2Checkout driver is present until drop");
        self.pool.state.lock().await.invalidate_h2(key, driver);
    }
}

impl Drop for H2Checkout {
    fn drop(&mut self) {
        drop(self.driver.take());
        self.pool.pool_activity.notify_waiters();
    }
}

enum CheckedOutOrigin {
    Http2(H2Checkout),
    Http1 {
        connection: H1OriginConnection,
        from_pool: bool,
        _active: H1ActiveGuard,
    },
}

enum EstablishedConnection {
    Http1(H1OriginConnection),
    Http2(H2OriginConnection),
}

enum PoolAction {
    CheckedOut(CheckedOutOrigin),
    Wait(watch::Receiver<bool>),
    ConnectInitial(watch::Sender<bool>),
    ConnectAdditionalH1(H1ActiveGuard),
}

enum PermitOrH1 {
    Permit(OwnedSemaphorePermit),
    Reused(H1OriginConnection),
}

type OriginResponse = http::Response<hyper::body::Incoming>;

impl PoolState {
    fn next_sequence(&mut self) -> u64 {
        self.sequence = self.sequence.saturating_add(1);
        self.sequence
    }

    /// Drops connections that may not take a new request. One dialed before
    /// the latest network change may sit on a path that silently stopped
    /// delivering; requests already on it keep their own handles.
    fn prune_expired(&mut self, now: Instant, path: u64) {
        let sequence = &mut self.sequence;
        self.entries.retain(|_, entry| match entry {
            // A connecting task that was cancelled drops its sender without
            // publishing completion; drop the entry so waiters retry.
            OriginEntry::Connecting { completion } => completion.has_changed().is_ok(),
            OriginEntry::Http2 {
                connection,
                used_at,
                ..
            } => {
                !connection.driver.driver.is_finished()
                    && !connection.sender.is_closed()
                    && connection.path == path
                    && now.duration_since(*used_at) < MITM_ORIGIN_IDLE_TIMEOUT
            }
            OriginEntry::Http1(h1_pool) => {
                h1_pool.prune_idle(now, path);
                h1_pool.reclaim_in_flight(sequence, now, path);
                !h1_pool.is_empty()
            }
        });
    }

    fn evict_one_for_permit(&mut self) -> bool {
        enum EvictCandidate {
            Http2(InspectOriginKey),
            Http1Idle(InspectOriginKey),
            Http1InFlight(InspectOriginKey, usize),
        }

        let mut oldest_idle: Option<(u64, EvictCandidate)> = None;
        for (key, entry) in &self.entries {
            match entry {
                OriginEntry::Connecting { .. } => {}
                OriginEntry::Http2 {
                    connection,
                    last_used,
                    ..
                } => {
                    if Arc::strong_count(&connection.driver) == 1
                        && oldest_idle
                            .as_ref()
                            .is_none_or(|(best, _)| *last_used < *best)
                    {
                        oldest_idle = Some((*last_used, EvictCandidate::Http2(key.clone())));
                    }
                }
                OriginEntry::Http1(h1_pool) => {
                    if let Some(last_used) = h1_pool.oldest_idle_last_used()
                        && oldest_idle
                            .as_ref()
                            .is_none_or(|(best, _)| last_used < *best)
                    {
                        oldest_idle = Some((last_used, EvictCandidate::Http1Idle(key.clone())));
                    }
                }
            }
        }

        let chosen = oldest_idle.or_else(|| {
            let mut oldest_in_flight: Option<(u64, EvictCandidate)> = None;
            for (key, entry) in &self.entries {
                if let OriginEntry::Http1(h1_pool) = entry
                    && let Some((index, sequence)) = h1_pool.oldest_in_flight()
                    && oldest_in_flight
                        .as_ref()
                        .is_none_or(|(best, _)| sequence < *best)
                {
                    oldest_in_flight =
                        Some((sequence, EvictCandidate::Http1InFlight(key.clone(), index)));
                }
            }
            oldest_in_flight
        });

        match chosen {
            Some((_, EvictCandidate::Http2(key))) => self.entries.remove(&key).is_some(),
            Some((_, EvictCandidate::Http1Idle(key))) => {
                let mut evicted = false;
                let mut remove_key = false;
                if let Some(OriginEntry::Http1(h1_pool)) = self.entries.get_mut(&key) {
                    evicted = h1_pool.pop_oldest_idle();
                    remove_key = h1_pool.is_empty();
                }
                if remove_key {
                    self.entries.remove(&key);
                }
                evicted
            }
            Some((_, EvictCandidate::Http1InFlight(key, index))) => {
                let mut evicted = false;
                let mut remove_key = false;
                if let Some(OriginEntry::Http1(h1_pool)) = self.entries.get_mut(&key) {
                    evicted = h1_pool.detach_in_flight(index);
                    remove_key = h1_pool.is_empty();
                }
                if remove_key {
                    self.entries.remove(&key);
                }
                evicted
            }
            None => false,
        }
    }

    fn try_checkout(
        &mut self,
        key: &InspectOriginKey,
        pool: &Arc<OriginPoolInner>,
        now: Instant,
    ) -> PoolAction {
        self.prune_expired(now, pool.path.load(Ordering::Acquire));
        let sequence = self.next_sequence();
        match self.entries.get_mut(key) {
            Some(OriginEntry::Connecting { completion }) => PoolAction::Wait(completion.clone()),
            Some(OriginEntry::Http2 {
                connection,
                last_used,
                used_at,
            }) => {
                *last_used = sequence;
                *used_at = now;
                PoolAction::CheckedOut(CheckedOutOrigin::Http2(H2Checkout::new(
                    connection,
                    Arc::clone(pool),
                    true,
                )))
            }
            Some(OriginEntry::Http1(h1_pool)) => {
                let guard = h1_pool.acquire_active_guard();
                if let Some(connection) = h1_pool.checkout_idle() {
                    PoolAction::CheckedOut(CheckedOutOrigin::Http1 {
                        connection,
                        from_pool: true,
                        _active: guard,
                    })
                } else {
                    PoolAction::ConnectAdditionalH1(guard)
                }
            }
            None => {
                let (completion, receiver) = watch::channel(false);
                self.entries.insert(
                    key.clone(),
                    OriginEntry::Connecting {
                        completion: receiver,
                    },
                );
                PoolAction::ConnectInitial(completion)
            }
        }
    }

    fn insert_h2(
        &mut self,
        key: InspectOriginKey,
        connection: H2OriginConnection,
        pool: Arc<OriginPoolInner>,
        now: Instant,
    ) -> H2Checkout {
        let sequence = self.next_sequence();
        let checkout = H2Checkout::new(&connection, pool, false);
        self.entries.insert(
            key,
            OriginEntry::Http2 {
                connection,
                last_used: sequence,
                used_at: now,
            },
        );
        checkout
    }

    fn insert_h1(&mut self, key: InspectOriginKey) -> H1ActiveGuard {
        let h1_pool = H1OriginPool::new();
        let guard = h1_pool.acquire_active_guard();
        self.entries.insert(key, OriginEntry::Http1(h1_pool));
        guard
    }

    fn remove(&mut self, key: &InspectOriginKey) {
        self.entries.remove(key);
    }

    fn take_idle_h1(&mut self, key: &InspectOriginKey) -> Option<H1OriginConnection> {
        match self.entries.get_mut(key) {
            Some(OriginEntry::Http1(h1_pool)) => h1_pool.checkout_idle(),
            _ => None,
        }
    }

    fn invalidate_h2(&mut self, key: &InspectOriginKey, failed: &Arc<OriginDriver>) {
        if matches!(
            self.entries.get(key),
            Some(OriginEntry::Http2 { connection, .. }) if Arc::ptr_eq(&connection.driver, failed)
        ) {
            self.entries.remove(key);
        }
    }

    fn track_in_flight_h1(
        &mut self,
        key: &InspectOriginKey,
        connection: H1OriginConnection,
        now: Instant,
        path: u64,
    ) -> Option<Arc<std::sync::Mutex<InFlightH1Slot>>> {
        self.prune_expired(now, path);
        let sequence = self.next_sequence();
        let h1_pool = match self.entries.get_mut(key) {
            Some(OriginEntry::Http1(pool)) => pool,
            Some(OriginEntry::Http2 { .. } | OriginEntry::Connecting { .. }) => return None,
            None => {
                self.entries
                    .insert(key.clone(), OriginEntry::Http1(H1OriginPool::new()));
                match self.entries.get_mut(key) {
                    Some(OriginEntry::Http1(pool)) => pool,
                    _ => unreachable!(),
                }
            }
        };
        Some(h1_pool.push_in_flight(connection, sequence))
    }

    fn return_idle_h1(
        &mut self,
        key: InspectOriginKey,
        connection: H1OriginConnection,
        now: Instant,
        path: u64,
    ) -> bool {
        self.prune_expired(now, path);
        let sequence = self.next_sequence();
        match self.entries.get_mut(&key) {
            Some(OriginEntry::Http1(h1_pool)) => {
                h1_pool.push_idle(connection, sequence, now);
                true
            }
            Some(OriginEntry::Http2 { .. } | OriginEntry::Connecting { .. }) => false,
            None => {
                let mut h1_pool = H1OriginPool::new();
                h1_pool.push_idle(connection, sequence, now);
                self.entries.insert(key, OriginEntry::Http1(h1_pool));
                true
            }
        }
    }

    #[cfg(test)]
    fn insert_test_h2(
        &mut self,
        key: InspectOriginKey,
        connection: H2OriginConnection,
        now: Instant,
    ) {
        let sequence = self.next_sequence();
        self.entries.insert(
            key,
            OriginEntry::Http2 {
                connection,
                last_used: sequence,
                used_at: now,
            },
        );
    }

    #[cfg(test)]
    fn has_h2_driver(&self, key: &InspectOriginKey, expected: &Arc<OriginDriver>) -> bool {
        matches!(
            self.entries.get(key),
            Some(OriginEntry::Http2 { connection, .. }) if Arc::ptr_eq(&connection.driver, expected)
        )
    }

    #[cfg(test)]
    fn contains_key(&self, key: &InspectOriginKey) -> bool {
        self.entries.contains_key(key)
    }

    #[cfg(test)]
    fn h1_in_flight_is_empty(&self, key: &InspectOriginKey) -> bool {
        matches!(
            self.entries.get(key),
            Some(OriginEntry::Http1(h1)) if h1.in_flight_is_empty()
        )
    }

    #[cfg(test)]
    fn h1_idle_len(&self, key: &InspectOriginKey) -> Option<usize> {
        match self.entries.get(key) {
            Some(OriginEntry::Http1(h1)) => Some(h1.idle_len()),
            _ => None,
        }
    }
}

impl MitmOriginPool {
    pub(super) fn new() -> Self {
        // Unit tests count their own changes, unaffected by parallel tests.
        let path = if cfg!(test) {
            Box::leak(Box::new(AtomicU64::new(0)))
        } else {
            &crate::runtime::network::PATH_GENERATION
        };
        Self {
            inner: Arc::new(OriginPoolInner {
                state: Mutex::new(PoolState::default()),
                path,
                capacity: Arc::new(Semaphore::new(MAX_MITM_ORIGIN_CONNECTIONS)),
                pool_activity: Notify::new(),
            }),
        }
    }

    pub(super) async fn send(
        &self,
        ctx: &InboundCtx,
        engine: &Arc<PolicyEngine>,
        key: InspectOriginKey,
        resolved_addresses: ResolvedAddresses,
        request: http::Request<OriginRequestBody>,
    ) -> Result<OriginResponse> {
        let mut request = Some(request);
        let max_readiness_attempts = MAX_IDLE_H1_CONNECTIONS_PER_ORIGIN + 2;
        for attempt in 0..max_readiness_attempts {
            match self
                .get_or_connect(ctx, engine, &key, resolved_addresses.clone())
                .await?
            {
                CheckedOutOrigin::Http2(h2) => {
                    match h2
                        .send(&key, &mut request, attempt + 1 < max_readiness_attempts)
                        .await
                    {
                        H2SendOutcome::Retry => continue,
                        H2SendOutcome::Done(result) => return result,
                    }
                }
                CheckedOutOrigin::Http1 {
                    mut connection,
                    from_pool,
                    _active,
                } => {
                    if let Err(error) = connection
                        .sender
                        .ready()
                        .await
                        .context("MITM origin HTTP/1.1 connection is not ready")
                    {
                        drop(connection);
                        if from_pool && attempt + 1 < max_readiness_attempts {
                            continue;
                        }
                        return Err(error);
                    }
                    let (prepared, mutation) = match H1RequestMutation::apply(
                        request.take().expect("origin request is sent once"),
                    ) {
                        Ok(prepared) => prepared,
                        Err(error) => {
                            self.inner.return_h1(key, connection).await;
                            return Err(error);
                        }
                    };
                    let response = if from_pool {
                        match connection.sender.try_send_request(prepared).await {
                            Ok(response) => Ok(response),
                            Err(mut try_err) => {
                                drop(connection);
                                if attempt + 1 < max_readiness_attempts
                                    && let Some(mut unsent) = try_err.take_message()
                                {
                                    mutation.restore(&mut unsent);
                                    request = Some(unsent);
                                    continue;
                                }
                                return Err(try_err.into_error())
                                    .context("MITM origin HTTP/1.1 request");
                            }
                        }
                    } else {
                        connection
                            .sender
                            .send_request(prepared)
                            .await
                            .context("MITM origin HTTP/1.1 request")
                    };
                    match response {
                        Ok(response) => {
                            self.inner.finish_h1_checkout(key, connection).await;
                            return Ok(response);
                        }
                        Err(error) => {
                            drop(connection);
                            return Err(error);
                        }
                    }
                }
            }
        }
        unreachable!("origin readiness attempts are bounded")
    }

    async fn get_or_connect(
        &self,
        ctx: &InboundCtx,
        engine: &Arc<PolicyEngine>,
        key: &InspectOriginKey,
        resolved_addresses: ResolvedAddresses,
    ) -> Result<CheckedOutOrigin> {
        loop {
            let action = {
                let mut state = self.inner.state.lock().await;
                state.try_checkout(key, &self.inner, Instant::now())
            };

            match action {
                PoolAction::CheckedOut(checked_out) => return Ok(checked_out),
                PoolAction::Wait(mut completion) => {
                    if !*completion.borrow() {
                        let _ = completion.changed().await;
                    }
                }
                PoolAction::ConnectInitial(completion) => {
                    let result = async {
                        let permit = self.acquire_permit().await?;
                        self.connect_with_permit(
                            ctx,
                            engine,
                            key,
                            resolved_addresses.clone(),
                            permit,
                        )
                        .await
                    }
                    .await;
                    let mut state = self.inner.state.lock().await;
                    match result {
                        Ok(EstablishedConnection::Http2(connection)) => {
                            let checkout = state.insert_h2(
                                key.clone(),
                                connection,
                                Arc::clone(&self.inner),
                                Instant::now(),
                            );
                            let _ = completion.send(true);
                            return Ok(CheckedOutOrigin::Http2(checkout));
                        }
                        Ok(EstablishedConnection::Http1(connection)) => {
                            let guard = state.insert_h1(key.clone());
                            let _ = completion.send(true);
                            return Ok(CheckedOutOrigin::Http1 {
                                connection,
                                from_pool: false,
                                _active: guard,
                            });
                        }
                        Err(error) => {
                            state.remove(key);
                            let _ = completion.send(true);
                            return Err(error);
                        }
                    }
                }
                PoolAction::ConnectAdditionalH1(guard) => {
                    match self.acquire_permit_or_checkout_h1(key).await? {
                        PermitOrH1::Reused(connection) => {
                            return Ok(CheckedOutOrigin::Http1 {
                                connection,
                                from_pool: true,
                                _active: guard,
                            });
                        }
                        PermitOrH1::Permit(permit) => {
                            match self
                                .connect_with_permit(
                                    ctx,
                                    engine,
                                    key,
                                    resolved_addresses.clone(),
                                    permit,
                                )
                                .await?
                            {
                                EstablishedConnection::Http1(connection) => {
                                    return Ok(CheckedOutOrigin::Http1 {
                                        connection,
                                        from_pool: false,
                                        _active: guard,
                                    });
                                }
                                EstablishedConnection::Http2(connection) => {
                                    let mut state = self.inner.state.lock().await;
                                    let checkout = state.insert_h2(
                                        key.clone(),
                                        connection,
                                        Arc::clone(&self.inner),
                                        Instant::now(),
                                    );
                                    return Ok(CheckedOutOrigin::Http2(checkout));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    async fn acquire_permit(&self) -> Result<OwnedSemaphorePermit> {
        loop {
            if let Ok(permit) = Arc::clone(&self.inner.capacity).try_acquire_owned() {
                return Ok(permit);
            }
            let notified = self.inner.pool_activity.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            let evicted = {
                let mut state = self.inner.state.lock().await;
                state.prune_expired(Instant::now(), self.inner.path.load(Ordering::Acquire));
                state.evict_one_for_permit()
            };
            if evicted {
                continue;
            }
            if let Ok(permit) = Arc::clone(&self.inner.capacity).try_acquire_owned() {
                return Ok(permit);
            }
            tokio::select! {
                permit = Arc::clone(&self.inner.capacity).acquire_owned() => {
                    return permit.context("MITM origin pool is closed");
                }
                () = notified => continue,
            }
        }
    }

    async fn acquire_permit_or_checkout_h1(&self, key: &InspectOriginKey) -> Result<PermitOrH1> {
        loop {
            if let Ok(permit) = Arc::clone(&self.inner.capacity).try_acquire_owned() {
                return Ok(PermitOrH1::Permit(permit));
            }
            let notified = self.inner.pool_activity.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            enum Step {
                Reused(H1OriginConnection),
                Evicted,
                Wait,
            }
            let step = {
                let mut state = self.inner.state.lock().await;
                state.prune_expired(Instant::now(), self.inner.path.load(Ordering::Acquire));
                if let Some(connection) = state.take_idle_h1(key) {
                    Step::Reused(connection)
                } else if state.evict_one_for_permit() {
                    Step::Evicted
                } else {
                    Step::Wait
                }
            };
            match step {
                Step::Reused(connection) => return Ok(PermitOrH1::Reused(connection)),
                Step::Evicted => continue,
                Step::Wait => {}
            }
            if let Ok(permit) = Arc::clone(&self.inner.capacity).try_acquire_owned() {
                return Ok(PermitOrH1::Permit(permit));
            }
            tokio::select! {
                permit = Arc::clone(&self.inner.capacity).acquire_owned() => {
                    return Ok(PermitOrH1::Permit(permit.context("MITM origin pool is closed")?));
                }
                () = notified => continue,
            }
        }
    }

    async fn connect_with_permit(
        &self,
        ctx: &InboundCtx,
        engine: &Arc<PolicyEngine>,
        key: &InspectOriginKey,
        resolved_addresses: ResolvedAddresses,
        permit: OwnedSemaphorePermit,
    ) -> Result<EstablishedConnection> {
        // A change during the dial leaves this connection to its first request.
        let path = self.inner.path.load(Ordering::Acquire);
        let stream = engine
            .dial_with_resolution(
                &key.policy,
                &key.host,
                key.port,
                resolved_addresses,
                Some(Arc::clone(&ctx.dns)),
                key.proxy_target.clone(),
            )
            .await?;
        let setup_timeout = engine.dial_options().timeout;
        tokio::time::timeout(
            setup_timeout,
            Self::handshake(ctx, key, stream, permit, path),
        )
        .await
        .map_err(|_| {
            anyhow::anyhow!(
                "MITM origin {}:{} setup timed out after {setup_timeout:?}",
                key.host,
                key.port
            )
        })?
    }

    async fn handshake(
        ctx: &InboundCtx,
        key: &InspectOriginKey,
        stream: AnyStream,
        permit: OwnedSemaphorePermit,
        path: u64,
    ) -> Result<EstablishedConnection> {
        let (stream, negotiated) = crate::runtime::transport::tls::wrap_tls_stream_negotiated(
            stream,
            &key.host,
            Some(&key.host),
            key.skip_cert_verify,
            &["h2".into(), "http/1.1".into()],
        )
        .await?;
        let stream = ActivityStream::remote(stream, ctx.activity.clone());
        if negotiated.as_deref() == Some(b"h2") {
            let (sender, connection) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
                    .await
                    .context("MITM origin HTTP/2 handshake")?;
            let driver = tokio::spawn(async move {
                if let Err(error) = connection.await {
                    tracing::debug!(%error, "MITM origin HTTP/2 connection ended");
                }
            });
            Ok(EstablishedConnection::Http2(H2OriginConnection {
                sender,
                driver: Arc::new(OriginDriver {
                    driver,
                    _permit: permit,
                }),
                path,
            }))
        } else {
            let (sender, connection) = hyper::client::conn::http1::Builder::new()
                .handshake(TokioIo::new(stream))
                .await
                .context("MITM origin HTTP/1.1 handshake")?;
            let driver = tokio::spawn(async move {
                if let Err(error) = connection.await {
                    tracing::debug!(%error, "MITM origin HTTP/1.1 connection ended");
                }
            });
            Ok(EstablishedConnection::Http1(H1OriginConnection {
                sender,
                driver: OriginDriver {
                    driver,
                    _permit: permit,
                },
                path,
            }))
        }
    }

    #[cfg(test)]
    async fn invalidate_h2(&self, key: &InspectOriginKey, failed: &Arc<OriginDriver>) {
        self.inner.state.lock().await.invalidate_h2(key, failed);
    }
}

impl OriginPoolInner {
    async fn finish_h1_checkout(
        self: &Arc<Self>,
        key: InspectOriginKey,
        connection: H1OriginConnection,
    ) {
        if connection.driver.driver.is_finished() || connection.sender.is_closed() {
            return;
        }
        if connection.sender.is_ready() {
            self.return_h1(key, connection).await;
            return;
        }
        let slot = {
            let mut state = self.state.lock().await;
            state.track_in_flight_h1(
                &key,
                connection,
                Instant::now(),
                self.path.load(Ordering::Acquire),
            )
        };
        let Some(slot) = slot else {
            return;
        };
        let weak: Weak<Self> = Arc::downgrade(self);
        tokio::spawn(async move {
            let ready_conn = std::future::poll_fn(|cx| {
                let mut guard = slot.lock().unwrap_or_else(|p| p.into_inner());
                let Some(conn) = guard.connection.as_mut() else {
                    return Poll::Ready(None);
                };
                if conn.driver.driver.is_finished() || conn.sender.is_closed() {
                    let _ = guard.connection.take();
                    return Poll::Ready(None);
                }
                match conn.sender.poll_ready(cx) {
                    Poll::Pending => {
                        guard.waker = Some(cx.waker().clone());
                        Poll::Pending
                    }
                    Poll::Ready(Ok(())) => Poll::Ready(guard.connection.take()),
                    Poll::Ready(Err(_)) => {
                        let _ = guard.connection.take();
                        Poll::Ready(None)
                    }
                }
            })
            .await;
            if let Some(connection) = ready_conn
                && let Some(inner) = weak.upgrade()
            {
                inner.return_h1(key, connection).await;
            }
        });
    }

    async fn return_h1(&self, key: InspectOriginKey, connection: H1OriginConnection) {
        let path = self.path.load(Ordering::Acquire);
        if connection.driver.driver.is_finished()
            || connection.sender.is_closed()
            || connection.path != path
        {
            return;
        }
        let notify = {
            let mut state = self.state.lock().await;
            state.return_idle_h1(key, connection, Instant::now(), path)
        };
        if notify {
            self.pool_activity.notify_waiters();
        }
    }
}

struct H1RequestMutation {
    uri: http::Uri,
    host: Option<http::HeaderValue>,
}

impl H1RequestMutation {
    fn apply(
        mut request: http::Request<OriginRequestBody>,
    ) -> Result<(http::Request<OriginRequestBody>, Self)> {
        let saved = Self {
            uri: request.uri().clone(),
            host: request.headers().get(http::header::HOST).cloned(),
        };
        let authority = request
            .uri()
            .authority()
            .context("MITM origin HTTP/1.1 request URI has no authority")?
            .as_str()
            .to_string();
        let path = request
            .uri()
            .path_and_query()
            .map(|path| path.as_str())
            .unwrap_or("/")
            .parse()
            .context("MITM origin HTTP/1.1 path is invalid")?;
        *request.uri_mut() = path;
        request.headers_mut().insert(
            http::header::HOST,
            http::HeaderValue::from_str(&authority)
                .context("MITM origin HTTP/1.1 authority is invalid")?,
        );
        Ok((request, saved))
    }

    fn restore(self, request: &mut http::Request<OriginRequestBody>) {
        *request.uri_mut() = self.uri;
        if let Some(host) = self.host {
            request.headers_mut().insert(http::header::HOST, host);
        } else {
            request.headers_mut().remove(http::header::HOST);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{ParseOptions, parse_str};
    use crate::runtime::dns::{DnsConfig, DnsResolver};
    use crate::runtime::general::GeneralSettings;
    use crate::runtime::geoip::GeoDb;
    use crate::runtime::http_capture::HttpCaptureStore;
    use crate::runtime::http_inspect::HttpInspectConfig;
    use crate::runtime::inbound::ConnectionActivity;
    use crate::runtime::inbound::http::{InspectResolvedAddressesKey, full_origin_body};
    use crate::runtime::policy::PolicyTable;
    use crate::runtime::process::ProcessMetadata;
    use crate::runtime::router::Router;
    use bytes::Bytes;
    use http_body_util::BodyExt;
    use std::path::PathBuf;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::{Barrier, Notify};

    fn test_pool_deps() -> (InboundCtx, Arc<PolicyEngine>) {
        let profile = parse_str("[Rule]\nFINAL,DIRECT\n", &ParseOptions::default()).unwrap();
        let general = Arc::new(GeneralSettings::from_profile(&profile));
        let dns = DnsResolver::new(DnsConfig::from_general(&profile, &general));
        let router = Arc::new(Router::from_profile(&profile, PathBuf::from(".")));
        let engine = PolicyEngine::new(PolicyTable::from_profile(&profile).unwrap());
        let ctx = InboundCtx {
            router,
            general,
            dns,
            geoip: GeoDb::empty(),
            proxy_auth: None,
            in_port: 0,
            activity: ConnectionActivity::channel().0,
            udp_session_idle_timeout: Duration::from_secs(30),
            http_inspect: Arc::new(HttpInspectConfig::default()),
            http_capture: Arc::new(HttpCaptureStore::new(std::env::temp_dir().join(format!(
                "spike-origin-pool-test-{:032x}",
                rand::random::<u128>()
            )))),
            process: ProcessMetadata::default(),
        };
        (ctx, engine)
    }

    fn test_key(host: &str) -> InspectOriginKey {
        resolved_test_key(host, 443, &ResolvedAddresses::Unresolved)
    }

    fn resolved_test_key(host: &str, port: u16, resolved: &ResolvedAddresses) -> InspectOriginKey {
        InspectOriginKey {
            host: host.into(),
            port,
            policy: "DIRECT".into(),
            resolved_addresses: InspectResolvedAddressesKey::from_resolved(resolved),
            proxy_target: None,
            tls: true,
            skip_cert_verify: true,
        }
    }

    async fn read_http_head(io: &mut (impl tokio::io::AsyncRead + Unpin)) -> Option<Vec<u8>> {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(io.read_u8().await.ok()?);
        }
        Some(head)
    }

    async fn collect_body(response: OriginResponse) -> Bytes {
        tokio::time::timeout(Duration::from_secs(2), response.into_body().collect())
            .await
            .expect("response body should finish")
            .unwrap()
            .to_bytes()
    }

    async fn insert_idle_h2(
        pool: &MitmOriginPool,
        key: &InspectOriginKey,
        sender: hyper::client::conn::http2::SendRequest<OriginRequestBody>,
        driver: tokio::task::JoinHandle<()>,
    ) -> Arc<OriginDriver> {
        let permit = Arc::clone(&pool.inner.capacity)
            .acquire_owned()
            .await
            .unwrap();
        let driver = Arc::new(OriginDriver {
            driver,
            _permit: permit,
        });
        pool.inner.state.lock().await.insert_test_h2(
            key.clone(),
            H2OriginConnection {
                sender,
                driver: Arc::clone(&driver),
                path: pool.inner.path.load(Ordering::Acquire),
            },
            Instant::now(),
        );
        driver
    }

    async fn insert_idle_h1(
        pool: &MitmOriginPool,
        key: &InspectOriginKey,
        sender: hyper::client::conn::http1::SendRequest<OriginRequestBody>,
        driver: tokio::task::JoinHandle<()>,
    ) {
        let permit = Arc::clone(&pool.inner.capacity)
            .acquire_owned()
            .await
            .unwrap();
        pool.inner.state.lock().await.return_idle_h1(
            key.clone(),
            H1OriginConnection {
                sender,
                driver: OriginDriver {
                    driver,
                    _permit: permit,
                },
                path: pool.inner.path.load(Ordering::Acquire),
            },
            Instant::now(),
            pool.inner.path.load(Ordering::Acquire),
        );
    }

    fn test_tls_acceptor(host: &str, alpn: &[&[u8]]) -> tokio_rustls::TlsAcceptor {
        let certified = rcgen::generate_simple_self_signed(vec![host.into()]).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![certified.cert.der().clone()],
                rustls_pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der())
                    .into(),
            )
            .unwrap();
        config.alpn_protocols = alpn.iter().map(|proto| proto.to_vec()).collect();
        tokio_rustls::TlsAcceptor::from(Arc::new(config))
    }

    #[tokio::test]
    async fn evicting_pool_entry_preserves_active_streaming_h2_and_h1_bodies() {
        let (ctx, engine) = test_pool_deps();

        // HTTP/2 streaming body survives pool eviction and pool drop.
        {
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let release = Arc::new(Notify::new());
            let server_release = Arc::clone(&release);
            let server = tokio::spawn(async move {
                let mut conn = h2::server::handshake(server_io).await.unwrap();
                let mut held = None;
                while let Some(Ok((_req, mut respond))) = conn.accept().await {
                    let mut send = respond
                        .send_response(http::Response::new(()), false)
                        .unwrap();
                    send.send_data(Bytes::from_static(b"mock-h2-part1-"), false)
                        .unwrap();
                    let release = Arc::clone(&server_release);
                    held = Some(tokio::spawn(async move {
                        release.notified().await;
                        send.send_data(Bytes::from_static(b"part2"), true).unwrap();
                    }));
                }
                if let Some(task) = held {
                    let _ = task.await;
                }
            });

            let (sender, connection) = hyper::client::conn::http2::handshake(
                TokioExecutor::new(),
                TokioIo::new(client_io),
            )
            .await
            .unwrap();
            let driver_done = Arc::new(Notify::new());
            let driver_done_tx = Arc::clone(&driver_done);
            let driver = tokio::spawn(async move {
                let _ = connection.await;
                driver_done_tx.notify_one();
            });

            let pool = MitmOriginPool::new();
            let key = test_key("stream-h2.example.test");
            let _driver = insert_idle_h2(&pool, &key, sender, driver).await;

            let request = http::Request::builder()
                .uri("https://stream-h2.example.test/events")
                .body(full_origin_body(Vec::new()))
                .unwrap();
            let response = tokio::time::timeout(
                Duration::from_secs(2),
                pool.send(
                    &ctx,
                    &engine,
                    key.clone(),
                    ResolvedAddresses::Unresolved,
                    request,
                ),
            )
            .await
            .unwrap()
            .unwrap();

            // Simulate idle eviction / LRU eviction / pool drop while body is still open.
            pool.inner.state.lock().await.remove(&key);
            drop(pool);
            tokio::task::yield_now().await;

            release.notify_one();
            let body = collect_body(response).await;
            assert_eq!(body.as_ref(), b"mock-h2-part1-part2");

            tokio::time::timeout(Duration::from_secs(2), driver_done.notified())
                .await
                .expect("H2 driver should exit naturally once body and sender drop");
            let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
        }

        // HTTP/1.1 streaming body also survives pool eviction.
        {
            let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
            let release = Arc::new(Notify::new());
            let server_release = Arc::clone(&release);
            let server = tokio::spawn(async move {
                read_http_head(&mut server_io).await.unwrap();
                server_io
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\ne\r\nmock-h1-part1-\r\n",
                    )
                    .await
                    .unwrap();
                server_release.notified().await;
                server_io
                    .write_all(b"5\r\npart2\r\n0\r\n\r\n")
                    .await
                    .unwrap();
            });

            let (sender, connection) = hyper::client::conn::http1::Builder::new()
                .handshake(TokioIo::new(client_io))
                .await
                .unwrap();
            let driver_done = Arc::new(Notify::new());
            let driver_done_tx = Arc::clone(&driver_done);
            let driver = tokio::spawn(async move {
                let _ = connection.await;
                driver_done_tx.notify_one();
            });

            let pool = MitmOriginPool::new();
            let key = test_key("stream-h1.example.test");
            insert_idle_h1(&pool, &key, sender, driver).await;

            let request = http::Request::builder()
                .uri("https://stream-h1.example.test/events")
                .body(full_origin_body(Vec::new()))
                .unwrap();
            let response = tokio::time::timeout(
                Duration::from_secs(2),
                pool.send(
                    &ctx,
                    &engine,
                    key.clone(),
                    ResolvedAddresses::Unresolved,
                    request,
                ),
            )
            .await
            .unwrap()
            .unwrap();

            pool.inner.state.lock().await.remove(&key);
            drop(pool);
            tokio::task::yield_now().await;

            release.notify_one();
            let body = collect_body(response).await;
            assert_eq!(body.as_ref(), b"mock-h1-part1-part2");

            tokio::time::timeout(Duration::from_secs(2), driver_done.notified())
                .await
                .expect("H1 driver should exit naturally once body and sender drop");
            let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
        }
    }

    #[tokio::test]
    async fn h2_stream_reset_keeps_healthy_pooled_connection_while_closed_connection_invalidates() {
        let (ctx, engine) = test_pool_deps();
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let release_stream = Arc::new(Notify::new());
        let server_release = Arc::clone(&release_stream);
        let drop_conn = Arc::new(Notify::new());
        let server_drop = Arc::clone(&drop_conn);

        let server = tokio::spawn(async move {
            let mut conn = h2::server::handshake(server_io).await.unwrap();
            let mut held_send = None;
            loop {
                tokio::select! {
                    _ = server_drop.notified() => break,
                    next = conn.accept() => {
                        let Some(Ok((req, mut respond))) = next else { break; };
                        match req.uri().path() {
                            "/stream" => {
                                let mut send = respond
                                    .send_response(http::Response::new(()), false)
                                    .unwrap();
                                send.send_data(Bytes::from_static(b"mock-live-"), false).unwrap();
                                let release = Arc::clone(&server_release);
                                held_send = Some(tokio::spawn(async move {
                                    release.notified().await;
                                    send.send_data(Bytes::from_static(b"done"), true).unwrap();
                                }));
                            }
                            "/reset" => {
                                respond.send_reset(h2::Reason::REFUSED_STREAM);
                            }
                            "/after" => {
                                let mut send = respond
                                    .send_response(http::Response::new(()), false)
                                    .unwrap();
                                send.send_data(Bytes::from_static(b"mock-reused"), true).unwrap();
                            }
                            _ => unreachable!(),
                        }
                    }
                }
            }
            if let Some(task) = held_send {
                let _ = task.await;
            }
        });

        let (sender, connection) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(client_io))
                .await
                .unwrap();
        let driver = tokio::spawn(async move {
            let _ = connection.await;
        });

        let pool = MitmOriginPool::new();
        let key = test_key("h2-mux.example.test");
        let original_sender = sender.clone();
        let original_driver = insert_idle_h2(&pool, &key, sender, driver).await;

        let send_path = |path: &str| {
            let req = http::Request::builder()
                .uri(format!("https://h2-mux.example.test{path}"))
                .body(full_origin_body(Vec::new()))
                .unwrap();
            tokio::time::timeout(
                Duration::from_secs(2),
                pool.send(
                    &ctx,
                    &engine,
                    key.clone(),
                    ResolvedAddresses::Unresolved,
                    req,
                ),
            )
        };

        let live_response = send_path("/stream").await.unwrap().unwrap();
        let reset_err = send_path("/reset").await.unwrap().unwrap_err();
        assert!(format!("{reset_err:#}").contains("HTTP/2"), "{reset_err:#}");

        // The healthy H2 connection must remain pooled after a stream-level reset.
        assert!(
            pool.inner
                .state
                .lock()
                .await
                .has_h2_driver(&key, &original_driver),
            "healthy HTTP/2 connection was evicted on stream-scoped error"
        );

        let after_response = send_path("/after").await.unwrap().unwrap();
        let after_body = collect_body(after_response).await;
        assert_eq!(after_body.as_ref(), b"mock-reused");

        release_stream.notify_one();
        let live_body = collect_body(live_response).await;
        assert_eq!(live_body.as_ref(), b"mock-live-done");

        // Now close the server connection and confirm a closed H2 connection IS invalidated.
        drop_conn.notify_one();
        let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
        tokio::time::timeout(Duration::from_secs(2), async {
            while !original_driver.driver.is_finished() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        assert!(original_sender.is_closed() || original_driver.driver.is_finished());
        pool.invalidate_h2(&key, &original_driver).await;
        assert!(!pool.inner.state.lock().await.contains_key(&key));
    }

    #[tokio::test]
    async fn concurrent_h2_requests_multiplex_without_mutex_serialization() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (ctx, engine) = test_pool_deps();
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let concurrent_count = 4usize;
            let barrier = Arc::new(Barrier::new(concurrent_count));
            let server_barrier = Arc::clone(&barrier);

            let server = tokio::spawn(async move {
                let mut conn = h2::server::handshake(server_io).await.unwrap();
                let mut handlers = Vec::new();
                while let Some(Ok((req, mut respond))) = conn.accept().await {
                    let path = req.uri().path().to_string();
                    let barrier = Arc::clone(&server_barrier);
                    handlers.push(tokio::spawn(async move {
                        // Do not send response headers until all concurrent requests
                        // arrive on this single multiplexed H2 connection.
                        barrier.wait().await;
                        let mut send = respond
                            .send_response(http::Response::new(()), false)
                            .unwrap();
                        send.send_data(Bytes::from(format!("ok:{path}")), true)
                            .unwrap();
                    }));
                    if handlers.len() == concurrent_count {
                        break;
                    }
                }
                for handler in handlers {
                    handler.await.unwrap();
                }
                // Keep the H2 driver ticking while clients finish reading frames.
                while let Some(Ok(_)) = conn.accept().await {}
            });

            let (sender, connection) = hyper::client::conn::http2::handshake(
                TokioExecutor::new(),
                TokioIo::new(client_io),
            )
            .await
            .unwrap();
            let driver = tokio::spawn(async move {
                let _ = connection.await;
            });

            let pool = MitmOriginPool::new();
            let key = test_key("h2-concurrent.example.test");
            // H2 `SendRequest` is stored directly (Clone + lock-free, no Mutex wrapper).
            let direct_sender: hyper::client::conn::http2::SendRequest<OriginRequestBody> =
                sender.clone();
            assert!(!direct_sender.is_closed());
            let original_driver = insert_idle_h2(&pool, &key, sender, driver).await;

            let mut futures = Vec::with_capacity(concurrent_count);
            for idx in 0..concurrent_count {
                let pool_ref = &pool;
                let ctx_ref = &ctx;
                let engine_ref = &engine;
                let key_clone = key.clone();
                futures.push(async move {
                    let req = http::Request::builder()
                        .uri(format!("https://h2-concurrent.example.test/item-{idx}"))
                        .body(full_origin_body(Vec::new()))
                        .unwrap();
                    let resp = pool_ref
                        .send(
                            ctx_ref,
                            engine_ref,
                            key_clone,
                            ResolvedAddresses::Unresolved,
                            req,
                        )
                        .await
                        .unwrap();
                    let body = resp.into_body().collect().await.unwrap().to_bytes();
                    (idx, body)
                });
            }

            let results = futures_util::future::join_all(futures).await;
            for (idx, body) in results {
                assert_eq!(body.as_ref(), format!("ok:/item-{idx}").as_bytes());
            }

            // Still using the exact same single pooled H2 connection.
            assert!(
                pool.inner
                    .state
                    .lock()
                    .await
                    .has_h2_driver(&key, &original_driver),
                "expected pooled H2 connection to remain present"
            );
            drop(direct_sender);
            drop(pool);
            let _ = server.await;
        })
        .await
        .expect("concurrent H2 requests should multiplex without timeout");
    }

    #[tokio::test]
    async fn h1_pool_supports_concurrent_requests_reuse_and_bounded_idle_cap() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (ctx, engine) = test_pool_deps();
            let host = "h1-pool.example.test";
            let acceptor = test_tls_acceptor(host, &[b"http/1.1"]);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();

            let accepted_conns = Arc::new(AtomicUsize::new(0));
            let wave1_barrier = Arc::new(Barrier::new(2));
            let wave2_barrier = Arc::new(Barrier::new(2));
            let cap_count = MAX_IDLE_H1_CONNECTIONS_PER_ORIGIN + 2;
            let wave3_barrier = Arc::new(Barrier::new(cap_count));

            let server_conns = Arc::clone(&accepted_conns);
            let server_w1 = Arc::clone(&wave1_barrier);
            let server_w2 = Arc::clone(&wave2_barrier);
            let server_w3 = Arc::clone(&wave3_barrier);
            let server = tokio::spawn(async move {
                loop {
                    let Ok((tcp, _)) = listener.accept().await else {
                        break;
                    };
                    let conn_id = server_conns.fetch_add(1, Ordering::SeqCst) + 1;
                    let acceptor = acceptor.clone();
                    let w1 = Arc::clone(&server_w1);
                    let w2 = Arc::clone(&server_w2);
                    let w3 = Arc::clone(&server_w3);
                    tokio::spawn(async move {
                        let Ok(mut tls) = acceptor.accept(tcp).await else {
                            return;
                        };
                        loop {
                            let Some(head) = read_http_head(&mut tls).await else {
                                return;
                            };
                            let head_str = String::from_utf8_lossy(&head);
                            let path = head_str
                                .lines()
                                .next()
                                .and_then(|line| line.split_whitespace().nth(1))
                                .unwrap_or("/");
                            if path.starts_with("/wave1/") {
                                w1.wait().await;
                            } else if path.starts_with("/wave2/") {
                                w2.wait().await;
                            } else if path.starts_with("/wave3/") {
                                w3.wait().await;
                            }
                            let close = path == "/close";
                            let payload = format!("conn={conn_id};path={path}");
                            let conn_header = if close { "close" } else { "keep-alive" };
                            let response = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: {conn_header}\r\n\r\n{payload}",
                                payload.len()
                            );
                            if tls.write_all(response.as_bytes()).await.is_err() {
                                return;
                            }
                            let _ = tls.flush().await;
                            if close {
                                let _ = tls.shutdown().await;
                                return;
                            }
                        }
                    });
                }
            });

            let pool = MitmOriginPool::new();
            let resolved = ResolvedAddresses::selected_endpoint(addr.ip());
            let key = resolved_test_key(host, addr.port(), &resolved);

            let send_get = |path: String| {
                let pool_ref = &pool;
                let ctx_ref = &ctx;
                let engine_ref = &engine;
                let key_clone = key.clone();
                let resolved_clone = resolved.clone();
                async move {
                    let req = http::Request::builder()
                        .uri(format!("https://{host}:{}{path}", addr.port()))
                        .body(full_origin_body(Vec::new()))
                        .unwrap();
                    let resp = pool_ref
                        .send(ctx_ref, engine_ref, key_clone, resolved_clone, req)
                        .await
                        .unwrap();
                    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
                    String::from_utf8(bytes.to_vec()).unwrap()
                }
            };

            // Wave 1: two concurrent H1 requests must proceed simultaneously across
            // two separate connections (a 1-connection serialized pool would deadlock
            // on the 2-party server barrier).
            let (r1, r2) = tokio::join!(
                send_get("/wave1/a".into()),
                send_get("/wave1/b".into()),
            );
            assert!(r1.ends_with(";path=/wave1/a"), "{r1}");
            assert!(r2.ends_with(";path=/wave1/b"), "{r2}");
            assert_eq!(accepted_conns.load(Ordering::SeqCst), 2);

            // Wave 2: two more concurrent requests reuse the 2 keep-alive connections
            // with ZERO new dials.
            let (r3, r4) = tokio::join!(
                send_get("/wave2/a".into()),
                send_get("/wave2/b".into()),
            );
            assert!(r3.ends_with(";path=/wave2/a"), "{r3}");
            assert!(r4.ends_with(";path=/wave2/b"), "{r4}");
            assert_eq!(
                accepted_conns.load(Ordering::SeqCst),
                2,
                "concurrent keep-alive H1 requests should reuse pooled connections"
            );

            // Immediate sequential requests also reuse keep-alive connections without
            // opening any new TCP/TLS connection.
            let s1 = send_get("/seq/1".into()).await;
            let s2 = send_get("/seq/2".into()).await;
            assert!(s1.ends_with(";path=/seq/1"), "{s1}");
            assert!(s2.ends_with(";path=/seq/2"), "{s2}");
            assert_eq!(accepted_conns.load(Ordering::SeqCst), 2);

            // A `Connection: close` response drops only that one H1 connection,
            // leaving the healthy sibling connection reusable.
            let closed = send_get("/close".into()).await;
            assert!(closed.ends_with(";path=/close"), "{closed}");
            let after_close = send_get("/seq/after-close".into()).await;
            assert!(after_close.ends_with(";path=/seq/after-close"), "{after_close}");
            assert_eq!(
                accepted_conns.load(Ordering::SeqCst),
                2,
                "closing one H1 connection must leave its healthy sibling reusable"
            );

            // Wave 3: more concurrent requests than MAX_IDLE_H1_CONNECTIONS_PER_ORIGIN
            // all run concurrently, and returned idle connections are bounded by
            // MAX_IDLE_H1_CONNECTIONS_PER_ORIGIN without leaking semaphore permits.
            let wave3_futs: Vec<_> = (0..cap_count)
                .map(|idx| send_get(format!("/wave3/{idx}")))
                .collect();
            let wave3_results = futures_util::future::join_all(wave3_futs).await;
            for (idx, body) in wave3_results.iter().enumerate() {
                assert!(body.ends_with(&format!(";path=/wave3/{idx}")), "{body}");
            }

            // Wait briefly for background returner tasks to settle idle/in-flight state.
            loop {
                let settled = {
                    let mut state = pool.inner.state.lock().await;
                    state.prune_expired(Instant::now(), pool.inner.path.load(Ordering::Acquire));
                    state.h1_in_flight_is_empty(&key)
                };
                if settled {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }

            let idle_len = pool
                .inner
                .state
                .lock()
                .await
                .h1_idle_len(&key)
                .expect("expected H1 pool entry");
            assert_eq!(idle_len, MAX_IDLE_H1_CONNECTIONS_PER_ORIGIN);
            assert_eq!(
                pool.inner.capacity.available_permits(),
                MAX_MITM_ORIGIN_CONNECTIONS - idle_len
            );

            server.abort();
        })
        .await
        .expect("H1 multi-connection pool test should complete without timeout");
    }

    async fn poll_once<F: Future + Unpin>(fut: &mut F) -> Poll<F::Output> {
        std::future::poll_fn(|cx| Poll::Ready(std::pin::Pin::new(&mut *fut).poll(cx))).await
    }

    #[tokio::test]
    async fn pooled_h1_unsent_keepalive_close_retries_once_without_retrying_sent_request() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (ctx, engine) = test_pool_deps();
            let host = "h1-retry.example.test";
            let acceptor = test_tls_acceptor(host, &[b"http/1.1"]);
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let accepted = Arc::new(AtomicUsize::new(0));
            let server_accepted = Arc::clone(&accepted);
            let server = tokio::spawn(async move {
                while let Ok((tcp, _)) = listener.accept().await {
                    let id = server_accepted.fetch_add(1, Ordering::SeqCst) + 1;
                    let acceptor = acceptor.clone();
                    tokio::spawn(async move {
                        let Ok(mut tls) = acceptor.accept(tcp).await else {
                            return;
                        };
                        let Some(_) = read_http_head(&mut tls).await else {
                            return;
                        };
                        let mut body = [0u8; 14];
                        if tls.read_exact(&mut body).await.is_err() {
                            return;
                        }
                        let out = format!("conn={id};body={}", String::from_utf8_lossy(&body));
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{out}",
                            out.len()
                        );
                        let _ = tls.write_all(resp.as_bytes()).await;
                        let _ = tls.shutdown().await;
                    });
                }
            });

            let pool = MitmOriginPool::new();
            let resolved = ResolvedAddresses::selected_endpoint(addr.ip());
            let key = resolved_test_key(host, addr.port(), &resolved);
            let post_req = |path: &str, body: &[u8]| {
                http::Request::builder()
                    .method(http::Method::POST)
                    .uri(format!("https://{host}:{}{path}", addr.port()))
                    .body(full_origin_body(body.to_vec()))
                    .unwrap()
            };

            // 1. Pooled idle H1 connection passes `ready()`, then peer FIN closes it before
            // hyper starts writing the queued request -> retries once on a fresh connection.
            let (client_io, server_io) = tokio::io::duplex(4096);
            let (sender, conn) = hyper::client::conn::http1::Builder::new()
                .handshake(TokioIo::new(client_io))
                .await
                .unwrap();
            let (primed, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
            let (primed_tx, release_rx) = (Arc::clone(&primed), Arc::clone(&release));
            let driver = tokio::spawn(async move {
                let mut conn = Box::pin(conn);
                let _ = poll_once(&mut conn).await;
                primed_tx.notify_one();
                release_rx.notified().await;
                let _ = conn.await;
            });
            primed.notified().await;
            insert_idle_h1(&pool, &key, sender, driver).await;
            drop(server_io);

            let mut send_fut = Box::pin(pool.send(
                &ctx,
                &engine,
                key.clone(),
                resolved.clone(),
                post_req("/retry", b"payload-intact"),
            ));
            assert!(poll_once(&mut send_fut).await.is_pending());
            release.notify_one();
            let resp = send_fut.await.expect("unsent pooled H1 request must retry");
            assert_eq!(resp.status(), http::StatusCode::OK);
            assert_eq!(
                collect_body(resp).await.as_ref(),
                b"conn=1;body=payload-intact"
            );
            assert_eq!(accepted.load(Ordering::SeqCst), 1);

            // 2. Peer closes AFTER reading request head -> bytes were sent, must NOT retry.
            let (client_io2, mut server_io2) = tokio::io::duplex(4096);
            let (sender2, conn2) = hyper::client::conn::http1::Builder::new()
                .handshake(TokioIo::new(client_io2))
                .await
                .unwrap();
            let driver2 = tokio::spawn(async move {
                let _ = conn2.await;
            });
            let peer_drop = tokio::spawn(async move {
                read_http_head(&mut server_io2).await.unwrap();
                drop(server_io2);
            });
            insert_idle_h1(&pool, &key, sender2, driver2).await;
            let err = pool
                .send(&ctx, &engine, key, resolved, post_req("/sent", b"once-only"))
                .await
                .expect_err("sent request must not retry");
            assert!(format!("{err:#}").contains("HTTP/1.1"), "{err:#}");
            peer_drop.await.unwrap();
            assert_eq!(accepted.load(Ordering::SeqCst), 1);
            server.abort();
        })
        .await
        .expect("H1 pooled keep-alive retry test should complete without timeout");
    }

    #[tokio::test]
    async fn network_change_retires_pooled_origins_but_lets_requests_in_progress_finish() {
        let (ctx, engine) = test_pool_deps();
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let release = Arc::new(Notify::new());
        let server_release = Arc::clone(&release);
        let server = tokio::spawn(async move {
            let mut conn = h2::server::handshake(server_io).await.unwrap();
            let mut held = None;
            while let Some(Ok((_, mut respond))) = conn.accept().await {
                let mut send = respond
                    .send_response(http::Response::new(()), false)
                    .unwrap();
                send.send_data(Bytes::from_static(b"mock-live-"), false)
                    .unwrap();
                let release = Arc::clone(&server_release);
                held = Some(tokio::spawn(async move {
                    release.notified().await;
                    send.send_data(Bytes::from_static(b"done"), true).unwrap();
                }));
            }
            if let Some(task) = held {
                let _ = task.await;
            }
        });
        let (sender, connection) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(client_io))
                .await
                .unwrap();
        let driver = tokio::spawn(async move {
            let _ = connection.await;
        });
        let pool = MitmOriginPool::new();
        let key = test_key("h2-path.example.test");
        let pooled = insert_idle_h2(&pool, &key, sender, driver).await;
        let request = http::Request::builder()
            .uri("https://h2-path.example.test/stream")
            .body(full_origin_body(Vec::new()))
            .unwrap();
        let live = tokio::time::timeout(
            Duration::from_secs(2),
            pool.send(
                &ctx,
                &engine,
                key.clone(),
                ResolvedAddresses::Unresolved,
                request,
            ),
        )
        .await
        .unwrap()
        .unwrap();

        let (h1_client, _h1_server) = tokio::io::duplex(1024);
        let (h1_sender, h1_connection) =
            hyper::client::conn::http1::handshake::<_, OriginRequestBody>(TokioIo::new(h1_client))
                .await
                .unwrap();
        let h1_driver = tokio::spawn(async move {
            let _ = h1_connection.await;
        });
        let h1_key = test_key("h1-path.example.test");
        insert_idle_h1(&pool, &h1_key, h1_sender, h1_driver).await;
        assert_eq!(pool.inner.state.lock().await.h1_idle_len(&h1_key), Some(1));

        pool.inner.path.fetch_add(1, Ordering::AcqRel);
        {
            let mut state = pool.inner.state.lock().await;
            // New requests open a fresh connection instead of the pooled ones.
            assert!(matches!(
                state.try_checkout(&key, &pool.inner, Instant::now()),
                PoolAction::ConnectInitial(_)
            ));
            assert!(!state.has_h2_driver(&key, &pooled));
            assert!(!state.contains_key(&h1_key));
        }

        release.notify_one();
        assert_eq!(collect_body(live).await.as_ref(), b"mock-live-done");
        let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
    }
}
