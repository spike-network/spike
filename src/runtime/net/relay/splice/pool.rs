//! Bounded process-wide splice pipe pool and concurrency budget.
//!
//! Each active spliced connection borrows a pair permit and two pipes (upload + download).
//! Bounding concurrent pairs keeps total kernel pipe memory well below Linux's default
//! `fs.pipe-user-pages-soft` (16,384 × 4 KiB pages = 64 MiB), while caching clean idle
//! pipes avoids repeating `pipe2(2)` + `fcntl(F_SETPIPE_SZ)` on every connection.
//!
//! Safety invariant: a pipe is returned to the idle pool ONLY when `buffered_bytes == 0`,
//! no pipe I/O error occurred, and the thread is not unwinding from a panic. Any pipe with
//! unread bytes or an error is closed immediately on drop so cross-connection data leakage
//! is impossible.

use std::{
    collections::VecDeque,
    sync::{Arc, Mutex, MutexGuard, Weak},
    time::{Duration, Instant},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Maximum concurrent spliced connections (256 pairs = 512 pipes = 32 MiB at 64 KiB/pipe,
/// half of Linux's default 64 MiB `fs.pipe-user-pages-soft` ceiling).
pub(super) const MAX_ACTIVE_SPLICE_PAIRS: usize = 256;

/// Maximum clean idle pipes retained for reuse (64 pipes = 4 MiB max at 64 KiB/pipe).
pub(super) const MAX_IDLE_SPLICE_PIPES: usize = 64;

/// Idle pipes unused longer than this are evicted so traffic bursts do not retain kernel
/// pipe buffers indefinitely.
pub(super) const IDLE_PIPE_TTL: Duration = Duration::from_secs(60);

struct IdlePipe<P> {
    pipe: P,
    returned_at: Instant,
}

struct PoolState<P> {
    idle: VecDeque<IdlePipe<P>>,
    reaper_generation: u64,
    reaper_active: bool,
}

impl<P> PoolState<P> {
    fn new() -> Self {
        Self {
            idle: VecDeque::new(),
            reaper_generation: 0,
            reaper_active: false,
        }
    }

    fn evict_expired_at(
        &mut self,
        now: Instant,
        idle_ttl: Duration,
        max_idle_pipes: usize,
    ) -> Vec<P> {
        let mut expired = Vec::new();
        while let Some(front) = self.idle.front() {
            if now.saturating_duration_since(front.returned_at) < idle_ttl {
                break;
            }
            if let Some(entry) = self.idle.pop_front() {
                expired.push(entry.pipe);
            }
        }
        self.maybe_shrink_backing(max_idle_pipes);
        expired
    }

    fn maybe_shrink_backing(&mut self, max_idle_pipes: usize) {
        if self.idle.is_empty() && self.idle.capacity() > max_idle_pipes.min(16) {
            self.idle.shrink_to_fit();
        }
    }
}

/// Bounded splice pipe pool with a non-blocking active-pair permit budget and TTL-bounded
/// idle cache.
pub(super) struct SplicePipePool<P: Send + 'static> {
    pair_permits: Arc<Semaphore>,
    #[cfg_attr(not(test), allow(dead_code))]
    max_active_pairs: usize,
    max_idle_pipes: usize,
    idle_ttl: Duration,
    state: Mutex<PoolState<P>>,
}

impl<P: Send + 'static> SplicePipePool<P> {
    pub(super) fn with_defaults() -> Arc<Self> {
        Self::new(
            MAX_ACTIVE_SPLICE_PAIRS,
            MAX_IDLE_SPLICE_PIPES,
            IDLE_PIPE_TTL,
        )
    }

    pub(super) fn new(
        max_active_pairs: usize,
        max_idle_pipes: usize,
        idle_ttl: Duration,
    ) -> Arc<Self> {
        // An idle pool larger than the total active pipe ceiling can never hold more
        // pipes without exceeding the active+pooled budget.
        let capped_idle = max_idle_pipes.min(max_active_pairs.saturating_mul(2));
        Arc::new(Self {
            pair_permits: Arc::new(Semaphore::new(max_active_pairs)),
            max_active_pairs,
            max_idle_pipes: capped_idle,
            idle_ttl,
            state: Mutex::new(PoolState::new()),
        })
    }

    /// Non-blockingly acquire a splice pair permit and two pipes (reusing clean idle pipes
    /// before invoking `make`). Returns `None` when the active-pair budget is exhausted or
    /// fresh pipe creation fails, letting the caller fall back gracefully to buffered copy.
    pub(super) fn try_checkout_pair<E>(
        self: &Arc<Self>,
        mut make: impl FnMut() -> Result<P, E>,
    ) -> Option<PooledPair<P>> {
        self.try_checkout_pair_at(Instant::now(), &mut make)
    }

    pub(super) fn try_checkout_pair_at<E>(
        self: &Arc<Self>,
        now: Instant,
        make: &mut impl FnMut() -> Result<P, E>,
    ) -> Option<PooledPair<P>> {
        let permit = Arc::new(Arc::clone(&self.pair_permits).try_acquire_owned().ok()?);
        let (first_idle, second_idle) = self.pop_up_to_two_idle_at(now);
        let upload = match first_idle {
            Some(pipe) => pipe,
            None => make().ok()?,
        };
        let download = match second_idle {
            Some(pipe) => pipe,
            None => match make() {
                Ok(pipe) => pipe,
                Err(_) => {
                    // Allocation failed (e.g. EMFILE/ENOSYS): close the first pipe
                    // immediately instead of caching it under descriptor pressure.
                    drop(upload);
                    return None;
                }
            },
        };
        Some(PooledPair {
            upload: PooledPipe::new(upload, Arc::clone(self), Arc::clone(&permit)),
            download: PooledPipe::new(download, Arc::clone(self), permit),
        })
    }

    fn lock_state(&self) -> MutexGuard<'_, PoolState<P>> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn pop_up_to_two_idle_at(&self, now: Instant) -> (Option<P>, Option<P>) {
        let (expired, first, second) = {
            let mut state = self.lock_state();
            let expired = state.evict_expired_at(now, self.idle_ttl, self.max_idle_pipes);
            // LIFO reuse keeps the warm working set small so older pipes at the front
            // naturally age out after bursts.
            let first = state.idle.pop_back().map(|entry| entry.pipe);
            let second = state.idle.pop_back().map(|entry| entry.pipe);
            state.maybe_shrink_backing(self.max_idle_pipes);
            (expired, first, second)
        };
        // Close expired pipes outside the lock.
        drop(expired);
        (first, second)
    }

    fn return_clean(self: &Arc<Self>, pipe: P) {
        self.return_clean_at(pipe, Instant::now(), true);
    }

    fn return_clean_at(self: &Arc<Self>, pipe: P, now: Instant, allow_reaper: bool) {
        if self.max_idle_pipes == 0 || self.idle_ttl.is_zero() {
            drop(pipe);
            return;
        }
        let (expired, overflow, spawn) = {
            let mut state = self.lock_state();
            let expired = state.evict_expired_at(now, self.idle_ttl, self.max_idle_pipes);
            let overflow = if state.idle.len() < self.max_idle_pipes {
                state.idle.push_back(IdlePipe {
                    pipe,
                    returned_at: now,
                });
                None
            } else {
                Some(pipe)
            };
            let spawn = if allow_reaper && !state.idle.is_empty() && !state.reaper_active {
                match tokio::runtime::Handle::try_current() {
                    Ok(handle) => {
                        state.reaper_active = true;
                        state.reaper_generation = state.reaper_generation.wrapping_add(1);
                        Some((handle, state.reaper_generation))
                    }
                    Err(_) => None,
                }
            } else {
                None
            };
            (expired, overflow, spawn)
        };
        // Drop evicted/overflow pipes outside the lock so close(2) never holds the mutex.
        drop(expired);
        drop(overflow);
        if let Some((handle, generation)) = spawn {
            self.spawn_reaper(handle, generation);
        }
    }

    fn spawn_reaper(self: &Arc<Self>, handle: tokio::runtime::Handle, generation: u64) {
        let weak = Arc::downgrade(self);
        handle.spawn(async move {
            let _guard = ReaperGuard {
                pool: weak.clone(),
                generation,
            };
            loop {
                let sleep_for = {
                    let Some(pool) = weak.upgrade() else {
                        break;
                    };
                    let (expired, next_delay) = pool.reap_step_at(Instant::now(), generation);
                    drop(expired);
                    match next_delay {
                        Some(delay) => delay,
                        None => break,
                    }
                };
                tokio::time::sleep(sleep_for).await;
            }
        });
    }

    fn reap_step_at(&self, now: Instant, generation: u64) -> (Vec<P>, Option<Duration>) {
        let mut state = self.lock_state();
        let expired = state.evict_expired_at(now, self.idle_ttl, self.max_idle_pipes);
        let next_delay = match state.idle.front() {
            Some(oldest) => {
                let elapsed = now.saturating_duration_since(oldest.returned_at);
                let remaining = self.idle_ttl.saturating_sub(elapsed);
                Some(remaining.max(Duration::from_millis(1)))
            }
            None => {
                if state.reaper_generation == generation {
                    state.reaper_active = false;
                }
                None
            }
        };
        (expired, next_delay)
    }

    #[cfg(test)]
    pub(super) fn evict_expired_at(&self, now: Instant) -> usize {
        let expired = {
            let mut state = self.lock_state();
            state.evict_expired_at(now, self.idle_ttl, self.max_idle_pipes)
        };
        let count = expired.len();
        drop(expired);
        count
    }

    #[cfg(test)]
    pub(super) fn shrink_idle_to(&self, target_len: usize) -> usize {
        let evicted = {
            let mut state = self.lock_state();
            let mut evicted = Vec::new();
            while state.idle.len() > target_len {
                if let Some(entry) = state.idle.pop_front() {
                    evicted.push(entry.pipe);
                }
            }
            state.maybe_shrink_backing(self.max_idle_pipes);
            evicted
        };
        let count = evicted.len();
        drop(evicted);
        count
    }

    #[cfg(test)]
    pub(super) fn idle_len(&self) -> usize {
        self.lock_state().idle.len()
    }

    #[cfg(test)]
    pub(super) fn available_pairs(&self) -> usize {
        self.pair_permits.available_permits()
    }

    #[cfg(test)]
    pub(super) fn active_pairs(&self) -> usize {
        self.max_active_pairs
            .saturating_sub(self.pair_permits.available_permits())
    }

    #[cfg(test)]
    pub(super) fn reaper_active(&self) -> bool {
        self.lock_state().reaper_active
    }
}

struct ReaperGuard<P: Send + 'static> {
    pool: Weak<SplicePipePool<P>>,
    generation: u64,
}

impl<P: Send + 'static> Drop for ReaperGuard<P> {
    fn drop(&mut self) {
        if let Some(pool) = self.pool.upgrade() {
            let mut state = pool.lock_state();
            if state.reaper_active && state.reaper_generation == self.generation {
                state.reaper_active = false;
            }
        }
    }
}

#[cfg(target_os = "linux")]
pub(super) trait PipeFds {
    fn read_fd(&self) -> std::os::fd::RawFd;
    fn write_fd(&self) -> std::os::fd::RawFd;
}

/// Checked-out upload and download pipes backed by a single active-pair permit.
pub(super) struct PooledPair<P: Send + 'static> {
    upload: PooledPipe<P>,
    download: PooledPipe<P>,
}

impl<P: Send + 'static> PooledPair<P> {
    pub(super) fn into_parts(self) -> (PooledPipe<P>, PooledPipe<P>) {
        (self.upload, self.download)
    }
}

/// One checked-out pipe tracked for buffered byte count and I/O errors.
pub(super) struct PooledPipe<P: Send + 'static> {
    pipe: Option<P>,
    buffered_bytes: usize,
    io_error: bool,
    pool: Arc<SplicePipePool<P>>,
    // Drop order guarantee: `Drop::drop(&mut self)` runs BEFORE field destructors, so
    // `self.pipe` is returned to the idle pool (or closed) before `_permit` releases the
    // pair slot back to waiting/incoming connections.
    _permit: Arc<OwnedSemaphorePermit>,
}

impl<P: Send + 'static> PooledPipe<P> {
    fn new(pipe: P, pool: Arc<SplicePipePool<P>>, permit: Arc<OwnedSemaphorePermit>) -> Self {
        Self {
            pipe: Some(pipe),
            buffered_bytes: 0,
            io_error: false,
            pool,
            _permit: permit,
        }
    }

    #[cfg(test)]
    pub(super) fn get(&self) -> &P {
        self.pipe.as_ref().expect("live pooled pipe")
    }

    pub(super) fn buffered_bytes(&self) -> usize {
        self.buffered_bytes
    }

    pub(super) fn has_io_error(&self) -> bool {
        self.io_error
    }

    pub(super) fn is_clean(&self) -> bool {
        self.buffered_bytes == 0 && !self.io_error
    }

    /// Track bytes newly moved into the pipe. Overflow marks the pipe non-reusable.
    pub(super) fn record_buffered(&mut self, bytes: usize) {
        match self.buffered_bytes.checked_add(bytes) {
            Some(total) => self.buffered_bytes = total,
            None => {
                self.buffered_bytes = usize::MAX;
                self.io_error = true;
            }
        }
    }

    /// Track bytes drained out of the pipe. Underflow marks the pipe non-reusable.
    pub(super) fn record_drained(&mut self, bytes: usize) {
        match self.buffered_bytes.checked_sub(bytes) {
            Some(remaining) => self.buffered_bytes = remaining,
            None => {
                self.buffered_bytes = 0;
                self.io_error = true;
            }
        }
    }

    /// Permanently prevent this pipe from being recycled into the idle pool.
    pub(super) fn mark_io_error(&mut self) {
        self.io_error = true;
    }
}

#[cfg(target_os = "linux")]
impl<P: PipeFds + Send + 'static> PooledPipe<P> {
    #[inline]
    pub(super) fn read_fd(&self) -> std::os::fd::RawFd {
        self.pipe.as_ref().expect("live pooled pipe").read_fd()
    }

    #[inline]
    pub(super) fn write_fd(&self) -> std::os::fd::RawFd {
        self.pipe.as_ref().expect("live pooled pipe").write_fd()
    }
}

impl<P: Send + 'static> Drop for PooledPipe<P> {
    fn drop(&mut self) {
        let Some(pipe) = self.pipe.take() else {
            return;
        };
        if self.is_clean() && !std::thread::panicking() {
            self.pool.return_clean(pipe);
        } else {
            // Dirty (unread bytes still in kernel buffer), errored, or unwinding:
            // close immediately so zero cross-connection leakage is possible.
            drop(pipe);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct MockPipe {
        id: usize,
        live: Arc<AtomicUsize>,
        dropped: Arc<AtomicUsize>,
    }

    impl Drop for MockPipe {
        fn drop(&mut self) {
            self.live.fetch_sub(1, Ordering::AcqRel);
            self.dropped.fetch_add(1, Ordering::AcqRel);
        }
    }

    #[derive(Clone, Default)]
    struct MockFactory {
        next_id: Arc<AtomicUsize>,
        created: Arc<AtomicUsize>,
        live: Arc<AtomicUsize>,
        peak_live: Arc<AtomicUsize>,
        dropped: Arc<AtomicUsize>,
    }

    impl MockFactory {
        fn make(&self) -> Result<MockPipe, &'static str> {
            let id = self.next_id.fetch_add(1, Ordering::Relaxed) + 1;
            self.created.fetch_add(1, Ordering::AcqRel);
            let live = self.live.fetch_add(1, Ordering::AcqRel) + 1;
            self.peak_live.fetch_max(live, Ordering::AcqRel);
            Ok(MockPipe {
                id,
                live: Arc::clone(&self.live),
                dropped: Arc::clone(&self.dropped),
            })
        }

        fn created(&self) -> usize {
            self.created.load(Ordering::Acquire)
        }

        fn live(&self) -> usize {
            self.live.load(Ordering::Acquire)
        }

        fn peak_live(&self) -> usize {
            self.peak_live.load(Ordering::Acquire)
        }

        fn dropped(&self) -> usize {
            self.dropped.load(Ordering::Acquire)
        }
    }

    #[test]
    fn defaults_stay_well_below_linux_pipe_user_pages_soft() {
        const PIPE_BYTES: usize = 64 * 1024;
        const LINUX_DEFAULT_SOFT_LIMIT_BYTES: usize = 16_384 * 4096;
        const {
            assert!(MAX_ACTIVE_SPLICE_PAIRS == 256);
            assert!(MAX_IDLE_SPLICE_PIPES == 64);
            assert!(MAX_ACTIVE_SPLICE_PAIRS * 2 * PIPE_BYTES <= LINUX_DEFAULT_SOFT_LIMIT_BYTES / 2);
        }
        let pool = SplicePipePool::<MockPipe>::with_defaults();
        assert_eq!(pool.available_pairs(), MAX_ACTIVE_SPLICE_PAIRS);
        assert_eq!(pool.active_pairs(), 0);
        assert_eq!(pool.idle_len(), 0);
    }

    #[test]
    fn checkout_and_clean_return_reuses_pipes_without_reallocating() {
        let pool = SplicePipePool::new(2, 4, Duration::from_secs(60));
        let factory = MockFactory::default();

        let (mut up1, mut down1) = pool
            .try_checkout_pair(|| factory.make())
            .expect("first pair")
            .into_parts();
        let (id1, id2) = (up1.get().id, down1.get().id);
        assert_eq!(factory.created(), 2);
        assert_eq!(pool.active_pairs(), 1);
        assert_eq!(pool.available_pairs(), 1);

        up1.record_buffered(4096);
        assert!(!up1.is_clean());
        up1.record_drained(4096);
        assert!(up1.is_clean());
        down1.record_buffered(128);
        down1.record_drained(128);
        assert!(down1.is_clean());
        drop(up1);
        drop(down1);

        assert_eq!(factory.dropped(), 0);
        assert_eq!(pool.idle_len(), 2);
        assert_eq!(pool.active_pairs(), 0);
        assert_eq!(pool.available_pairs(), 2);

        let (up2, down2) = pool
            .try_checkout_pair(|| -> Result<MockPipe, &'static str> {
                panic!("warm idle pool must reuse pipes without calling make")
            })
            .expect("reused pair")
            .into_parts();
        // LIFO reuse: download was returned last, so it pops first.
        assert_eq!((up2.get().id, down2.get().id), (id2, id1));
        assert_eq!(factory.created(), 2);
        assert_eq!(pool.idle_len(), 0);
    }

    #[test]
    fn dirty_pipe_with_unread_bytes_is_dropped_never_recycled() {
        let pool = SplicePipePool::new(2, 4, Duration::from_secs(60));
        let factory = MockFactory::default();

        let (mut up, down) = pool
            .try_checkout_pair(|| factory.make())
            .expect("pair")
            .into_parts();
        let (dirty_id, clean_id) = (up.get().id, down.get().id);
        up.record_buffered(1024);
        up.record_drained(512);
        assert_eq!(up.buffered_bytes(), 512);
        assert!(!up.is_clean());
        assert!(down.is_clean());

        drop(up);
        assert_eq!(factory.dropped(), 1);
        assert_eq!(pool.idle_len(), 0);

        drop(down);
        assert_eq!(factory.dropped(), 1);
        assert_eq!(pool.idle_len(), 1);

        let (reused, fresh) = pool
            .try_checkout_pair(|| factory.make())
            .expect("second pair")
            .into_parts();
        assert_eq!(reused.get().id, clean_id);
        assert_ne!(fresh.get().id, dirty_id);
        assert_eq!(factory.created(), 3);
    }

    #[test]
    fn errored_pipe_is_dropped_even_after_draining_to_zero() {
        let pool = SplicePipePool::new(2, 4, Duration::from_secs(60));
        let factory = MockFactory::default();

        let (mut up, mut down) = pool
            .try_checkout_pair(|| factory.make())
            .expect("pair")
            .into_parts();
        // Mirrors Step::Write unsupported + drain(): bytes reach 0, but an error occurred.
        up.record_buffered(256);
        up.mark_io_error();
        up.record_drained(256);
        assert_eq!(up.buffered_bytes(), 0);
        assert!(up.has_io_error());
        assert!(!up.is_clean());

        // Mirrors Step::Read error with 0 buffered bytes.
        down.mark_io_error();
        assert_eq!(down.buffered_bytes(), 0);
        assert!(down.has_io_error());

        drop(up);
        drop(down);
        assert_eq!(factory.dropped(), 2);
        assert_eq!(pool.idle_len(), 0);
        assert_eq!(pool.available_pairs(), 2);
    }

    #[test]
    fn accounting_overflow_or_underflow_taints_and_drops_pipe() {
        let pool = SplicePipePool::new(2, 4, Duration::from_secs(60));
        let factory = MockFactory::default();

        let (mut up, mut down) = pool
            .try_checkout_pair(|| factory.make())
            .expect("pair")
            .into_parts();
        up.record_buffered(usize::MAX);
        up.record_buffered(1);
        assert!(up.has_io_error());
        assert!(!up.is_clean());

        down.record_drained(1);
        assert!(down.has_io_error());
        assert!(!down.is_clean());

        drop(up);
        drop(down);
        assert_eq!(factory.dropped(), 2);
        assert_eq!(pool.idle_len(), 0);
    }

    #[test]
    fn budget_exhaustion_returns_none_and_recovers_after_release() {
        let pool = SplicePipePool::new(2, 4, Duration::from_secs(60));
        let factory = MockFactory::default();

        let (p1_up, p1_down) = pool
            .try_checkout_pair(|| factory.make())
            .expect("pair 1")
            .into_parts();
        let pair2 = pool.try_checkout_pair(|| factory.make()).expect("pair 2");
        assert_eq!(pool.active_pairs(), 2);
        assert_eq!(pool.available_pairs(), 0);

        // Budget exhausted: must fall back immediately without allocating pipes.
        assert!(
            pool.try_checkout_pair(|| -> Result<MockPipe, &'static str> {
                panic!("exhausted pool must not allocate pipes")
            })
            .is_none()
        );

        // Half-close returns one pipe to idle, while the pair permit stays held until both halves end.
        drop(p1_up);
        assert_eq!(pool.idle_len(), 1);
        assert_eq!(pool.active_pairs(), 2);
        assert!(pool.try_checkout_pair(|| factory.make()).is_none());

        // Closing the second half frees the pair permit and makes both clean pipes reusable.
        drop(p1_down);
        assert_eq!(pool.idle_len(), 2);
        assert_eq!(pool.active_pairs(), 1);
        assert_eq!(pool.available_pairs(), 1);

        let pair3 = pool
            .try_checkout_pair(|| -> Result<MockPipe, &'static str> {
                panic!("pair 3 should reuse the two returned idle pipes")
            })
            .expect("pair 3 after release");
        assert_eq!(pool.idle_len(), 0);
        assert_eq!(pool.active_pairs(), 2);

        drop(pair2);
        drop(pair3);
        assert_eq!(pool.active_pairs(), 0);
        assert_eq!(pool.idle_len(), 4);
    }

    #[test]
    fn idle_pool_enforces_cap_and_supports_explicit_shrinking() {
        let pool = SplicePipePool::new(4, 2, Duration::from_secs(60));
        let factory = MockFactory::default();

        let pair1 = pool.try_checkout_pair(|| factory.make()).expect("pair 1");
        let pair2 = pool.try_checkout_pair(|| factory.make()).expect("pair 2");
        let pair3 = pool.try_checkout_pair(|| factory.make()).expect("pair 3");
        assert_eq!(factory.created(), 6);

        drop(pair1);
        drop(pair2);
        drop(pair3);
        assert_eq!(pool.idle_len(), 2);
        assert_eq!(factory.dropped(), 4);
        assert_eq!(factory.live(), 2);

        assert_eq!(pool.shrink_idle_to(1), 1);
        assert_eq!(pool.idle_len(), 1);
        assert_eq!(factory.dropped(), 5);

        assert_eq!(pool.shrink_idle_to(0), 1);
        assert_eq!(pool.idle_len(), 0);
        assert_eq!(factory.dropped(), 6);
        assert_eq!(factory.live(), 0);
    }

    #[test]
    fn allocation_failure_releases_permit_and_drops_partial_pipe() {
        let pool = SplicePipePool::new(1, 2, Duration::from_secs(60));
        let factory = MockFactory::default();
        let mut attempt = 0_usize;

        let failed = pool.try_checkout_pair(|| {
            attempt += 1;
            if attempt == 1 {
                factory.make()
            } else {
                Err("EMFILE")
            }
        });
        assert!(failed.is_none());
        assert_eq!(factory.created(), 1);
        assert_eq!(factory.dropped(), 1);
        assert_eq!(pool.idle_len(), 0);
        assert_eq!(pool.available_pairs(), 1);

        let recovered = pool.try_checkout_pair(|| factory.make());
        assert!(recovered.is_some());
    }

    #[test]
    fn expired_idle_pipes_are_evicted_lazily_on_checkout_and_explicit_sweep() {
        let ttl = Duration::from_secs(60);
        let pool = SplicePipePool::new(2, 4, ttl);
        let factory = MockFactory::default();
        let t0 = Instant::now();

        let p1 = factory.make().unwrap();
        let p2 = factory.make().unwrap();
        let p3 = factory.make().unwrap();
        let id3 = p3.id;
        pool.return_clean_at(p1, t0, false);
        pool.return_clean_at(p2, t0, false);
        pool.return_clean_at(p3, t0 + Duration::from_secs(30), false);
        assert_eq!(pool.idle_len(), 3);

        // At t0 + 61s, the two t0 pipes expire while the t0 + 30s pipe stays warm.
        assert_eq!(pool.evict_expired_at(t0 + Duration::from_secs(61)), 2);
        assert_eq!(factory.dropped(), 2);
        assert_eq!(pool.idle_len(), 1);

        // Checkout at t0 + 61s reuses p3 and allocates 1 fresh pipe.
        let mut make = || factory.make();
        let (reused, fresh) = pool
            .try_checkout_pair_at(t0 + Duration::from_secs(61), &mut make)
            .expect("pair")
            .into_parts();
        assert_eq!(reused.get().id, id3);
        assert_eq!(factory.created(), 4);
        drop(reused);
        drop(fresh);

        // After ttl elapses, checkout evicts both stale idle pipes and allocates fresh ones.
        let far_future = Instant::now() + ttl + Duration::from_secs(1);
        let pair = pool
            .try_checkout_pair_at(far_future, &mut make)
            .expect("fresh pair after ttl");
        assert_eq!(factory.created(), 6);
        assert_eq!(factory.dropped(), 4);
        drop(pair);
    }

    #[test]
    fn panic_while_holding_clean_pipe_drops_pipe_and_releases_permit() {
        let pool = SplicePipePool::new(1, 2, Duration::from_secs(60));
        let factory = MockFactory::default();
        let pair = pool.try_checkout_pair(|| factory.make()).expect("pair");

        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _held = pair;
            panic!("simulated task panic");
        }));
        assert!(outcome.is_err());
        assert_eq!(factory.dropped(), 2);
        assert_eq!(pool.idle_len(), 0);
        assert_eq!(pool.available_pairs(), 1);
    }

    #[tokio::test]
    async fn async_reaper_reclaims_idle_pipes_after_ttl_and_stops() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let pool = SplicePipePool::new(2, 4, Duration::from_millis(25));
            let factory = MockFactory::default();

            let pair = pool.try_checkout_pair(|| factory.make()).expect("pair");
            drop(pair);
            assert_eq!(pool.idle_len(), 2);
            assert!(pool.reaper_active());

            let deadline = Instant::now() + Duration::from_secs(2);
            while pool.idle_len() > 0 || pool.reaper_active() {
                assert!(
                    Instant::now() < deadline,
                    "reaper did not reclaim idle pipes in time"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(factory.dropped(), 2);
            assert_eq!(factory.live(), 0);
            assert!(!pool.reaper_active());
        })
        .await
        .expect("reaper test timed out");
    }

    #[tokio::test]
    async fn total_live_pipes_never_exceeds_pair_budget_under_concurrent_churn() {
        tokio::time::timeout(Duration::from_secs(5), async {
            const MAX_PAIRS: usize = 8;
            const MAX_IDLE: usize = 6;
            let pool = SplicePipePool::new(MAX_PAIRS, MAX_IDLE, Duration::from_secs(60));
            let factory = MockFactory::default();
            let fallbacks = Arc::new(AtomicUsize::new(0));

            let mut tasks = Vec::new();
            for worker in 0..32_usize {
                let pool = Arc::clone(&pool);
                let factory = factory.clone();
                let fallbacks = Arc::clone(&fallbacks);
                tasks.push(tokio::spawn(async move {
                    for iter in 0..50_usize {
                        let Some(pair) = pool.try_checkout_pair(|| factory.make()) else {
                            fallbacks.fetch_add(1, Ordering::Relaxed);
                            tokio::task::yield_now().await;
                            continue;
                        };
                        let (mut up, mut down) = pair.into_parts();
                        match (worker + iter) % 4 {
                            0 => {
                                up.record_buffered(1024);
                                up.record_drained(1024);
                                down.record_buffered(512);
                                down.record_drained(512);
                            }
                            1 => {
                                // Unread bytes remain on upload; download stays clean.
                                up.record_buffered(256);
                            }
                            2 => {
                                // Pipe I/O error on download.
                                down.mark_io_error();
                            }
                            _ => {
                                // Clean half-close with interleaved yield.
                                drop(up);
                                tokio::task::yield_now().await;
                                drop(down);
                                continue;
                            }
                        }
                        tokio::task::yield_now().await;
                        drop(up);
                        drop(down);
                    }
                }));
            }

            for task in tasks {
                task.await.expect("worker task");
            }

            assert!(
                factory.peak_live() <= MAX_PAIRS * 2,
                "peak live pipes {} exceeded ceiling {}",
                factory.peak_live(),
                MAX_PAIRS * 2
            );
            assert_eq!(pool.active_pairs(), 0);
            assert_eq!(pool.available_pairs(), MAX_PAIRS);
            assert!(pool.idle_len() <= MAX_IDLE);
            assert_eq!(factory.live(), pool.idle_len());
        })
        .await
        .expect("concurrency test timed out");
    }
}
