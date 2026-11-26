//! Process-wide TCP socket buffer budget and tiered buffer sizing for WireGuard
//! userspace netstacks.

use anyhow::{Context, Result, bail};
use std::fmt;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

pub(super) const MIN_WIREGUARD_TCP_BUFFER_BUDGET_BYTES: usize = 32 * 1024 * 1024;
pub(super) const DEFAULT_WIREGUARD_TCP_BUFFER_BUDGET_BYTES: usize = 64 * 1024 * 1024;
pub(super) const MAX_WIREGUARD_TCP_BUFFER_BUDGET_BYTES: usize = 256 * 1024 * 1024;
pub(super) const MIN_OUTBOUND_TCP_BUFFER_BUDGET_BYTES: usize = 24 * 1024 * 1024;
pub(super) const MIN_INBOUND_TCP_BUFFER_BUDGET_BYTES: usize = 8 * 1024 * 1024;
const WIREGUARD_TCP_BUFFER_BUDGET_RAM_DIVISOR: u64 = 16;
const TCP_BUFFER_BUDGET_UNIT_BYTES: usize = 1024;
const TCP_BUFFER_BUDGET_WARN_INTERVAL: Duration = Duration::from_secs(60);

pub(super) const TIERED_TCP_BUFFER_BUDGET_THRESHOLD_BYTES: usize = 128 * 1024 * 1024;
pub(super) const COMPACT_OUTBOUND_TCP_BUFFER_SIZE: usize = 128 * 1024;
pub(super) const COMPACT_INBOUND_TCP_BUFFER_SIZE: usize = 64 * 1024;
pub(super) const LARGE_OUTBOUND_TCP_BUFFER_SIZE: usize = 256 * 1024;
pub(super) const LARGE_INBOUND_TCP_BUFFER_SIZE: usize = 128 * 1024;

#[cfg(any(target_os = "linux", target_os = "android", test))]
const CGROUP_MEMORY_UNLIMITED_SENTINEL: u64 = 1u64 << 60;

#[cfg(any(target_os = "linux", target_os = "android", test))]
pub(super) fn parse_proc_meminfo_total_bytes(contents: &str) -> Option<u64> {
    for line in contents.lines() {
        let Some(rest) = line.strip_prefix("MemTotal:") else {
            continue;
        };
        let mut parts = rest.split_whitespace();
        let value = parts.next()?.parse::<u64>().ok()?;
        let multiplier = match parts.next() {
            Some("kB") | None => 1024,
            Some("mB") => 1024 * 1024,
            Some("gB") => 1024 * 1024 * 1024,
            Some("B") => 1,
            Some(_) => return None,
        };
        return value.checked_mul(multiplier).filter(|&bytes| bytes > 0);
    }
    None
}

/// Parses a Linux cgroup v2 (`memory.max`) or v1 (`memory.limit_in_bytes`)
/// memory limit, ignoring `"max"`, empty/invalid/zero values, and huge cgroup
/// v1 unlimited sentinels (`>= 1u64 << 60`).
#[cfg(any(target_os = "linux", target_os = "android", test))]
pub(super) fn parse_cgroup_memory_limit(contents: &str) -> Option<u64> {
    let trimmed = contents.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("max") {
        return None;
    }
    let bytes = trimmed.parse::<u64>().ok()?;
    (bytes > 0 && bytes < CGROUP_MEMORY_UNLIMITED_SENTINEL).then_some(bytes)
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
pub(super) fn effective_memory_bytes(
    host_memory_bytes: Option<u64>,
    cgroup_limit_bytes: Option<u64>,
) -> Option<u64> {
    match (host_memory_bytes, cgroup_limit_bytes) {
        (Some(host), Some(cgroup)) => Some(host.min(cgroup)),
        (Some(host), None) => Some(host),
        (None, Some(cgroup)) => Some(cgroup),
        (None, None) => None,
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn detect_cgroup_memory_limit_bytes() -> Option<u64> {
    const CGROUP_MEMORY_LIMIT_PATHS: [&str; 2] = [
        "/sys/fs/cgroup/memory.max",
        "/sys/fs/cgroup/memory/memory.limit_in_bytes",
    ];
    CGROUP_MEMORY_LIMIT_PATHS
        .into_iter()
        .filter_map(|path| std::fs::read_to_string(path).ok())
        .filter_map(|contents| parse_cgroup_memory_limit(&contents))
        .min()
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) fn detect_total_memory_bytes() -> Option<u64> {
    let host_memory = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|contents| parse_proc_meminfo_total_bytes(&contents));
    let cgroup_limit = detect_cgroup_memory_limit_bytes();
    effective_memory_bytes(host_memory, cgroup_limit)
}

#[cfg(target_os = "macos")]
pub(super) fn detect_total_memory_bytes() -> Option<u64> {
    let mut mib = [libc::CTL_HW, libc::HW_MEMSIZE];
    let mut total_bytes: u64 = 0;
    let mut len = std::mem::size_of::<u64>();
    // `mib` has length 2 and `total_bytes` is sized to receive `HW_MEMSIZE` (`u64`).
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as libc::c_uint,
            (&mut total_bytes as *mut u64).cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    (rc == 0 && len == std::mem::size_of::<u64>() && total_bytes > 0).then_some(total_bytes)
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
pub(super) fn detect_total_memory_bytes() -> Option<u64> {
    None
}

pub(super) fn derive_budget_bytes(total_memory_bytes: Option<u64>) -> usize {
    let Some(total_memory_bytes) = total_memory_bytes else {
        return DEFAULT_WIREGUARD_TCP_BUFFER_BUDGET_BYTES;
    };
    let target = total_memory_bytes / WIREGUARD_TCP_BUFFER_BUDGET_RAM_DIVISOR;
    target.clamp(
        MIN_WIREGUARD_TCP_BUFFER_BUDGET_BYTES as u64,
        MAX_WIREGUARD_TCP_BUFFER_BUDGET_BYTES as u64,
    ) as usize
}

/// Derives `(outbound_tcp_buffer_size, inbound_tcp_buffer_size)` from the
/// derived total WireGuard TCP buffer budget.
///
/// Hosts/containers with `>= 128 MiB` total budget (`>= 2 GiB` effective RAM)
/// use `256 KiB` outbound / `128 KiB` inbound per socket for higher single-stream
/// throughput; smaller hosts/containers keep compact `128 KiB` / `64 KiB` buffers.
pub(super) const fn derive_tcp_buffer_sizes(budget_bytes: usize) -> (usize, usize) {
    if budget_bytes >= TIERED_TCP_BUFFER_BUDGET_THRESHOLD_BYTES {
        (
            LARGE_OUTBOUND_TCP_BUFFER_SIZE,
            LARGE_INBOUND_TCP_BUFFER_SIZE,
        )
    } else {
        (
            COMPACT_OUTBOUND_TCP_BUFFER_SIZE,
            COMPACT_INBOUND_TCP_BUFFER_SIZE,
        )
    }
}

/// Splits a total WireGuard TCP buffer budget into independent outbound (75%,
/// min 24 MiB) and inbound (25%, min 8 MiB) pools so outbound FIFO waiters can
/// never starve inbound peer-access connections.
pub(super) fn split_budget_bytes(total_budget_bytes: usize) -> (usize, usize) {
    let total = total_budget_bytes
        .max(MIN_OUTBOUND_TCP_BUFFER_BUDGET_BYTES + MIN_INBOUND_TCP_BUFFER_BUDGET_BYTES);
    let inbound_reserve = (total / 4).max(MIN_INBOUND_TCP_BUFFER_BUDGET_BYTES);
    let outbound_budget = (total - inbound_reserve).max(MIN_OUTBOUND_TCP_BUFFER_BUDGET_BYTES);
    (outbound_budget, inbound_reserve)
}

pub(super) fn tcp_socket_budget_permits(tcp_buffer_size: usize) -> Result<u32> {
    let total_bytes = tcp_buffer_size
        .checked_mul(2)
        .context("WireGuard TCP socket buffer size overflow")?;
    let permits = total_bytes.div_ceil(TCP_BUFFER_BUDGET_UNIT_BYTES).max(1);
    u32::try_from(permits)
        .context("WireGuard active TCP stream buffer budget permit count overflow")
}

#[derive(Debug, Default)]
pub(super) struct BudgetWarnLimiter {
    last_warned: Option<Instant>,
    suppressed: usize,
}

impl BudgetWarnLimiter {
    pub(super) fn record(&mut self, now: Instant) -> Option<usize> {
        match self.last_warned {
            Some(last) if now.saturating_duration_since(last) < TCP_BUFFER_BUDGET_WARN_INTERVAL => {
                self.suppressed = self.suppressed.saturating_add(1);
                None
            }
            _ => {
                let suppressed = std::mem::replace(&mut self.suppressed, 0);
                self.last_warned = Some(now);
                Some(suppressed)
            }
        }
    }
}

#[derive(Clone, Debug)]
struct DirectionalBudget {
    permits: Arc<Semaphore>,
    budget_bytes: usize,
    tcp_buffer_size: usize,
    warn_limiter: Arc<Mutex<BudgetWarnLimiter>>,
}

impl DirectionalBudget {
    fn new(budget_bytes: usize, tcp_buffer_size: usize) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(budget_bytes / TCP_BUFFER_BUDGET_UNIT_BYTES)),
            budget_bytes,
            tcp_buffer_size,
            warn_limiter: Arc::new(Mutex::new(BudgetWarnLimiter::default())),
        }
    }

    fn tcp_buffer_size(&self) -> usize {
        self.tcp_buffer_size
    }

    fn warn_pressure(&self, direction: &'static str) {
        let suppressed = self
            .warn_limiter
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .record(Instant::now());
        if let Some(suppressed) = suppressed {
            tracing::warn!(
                direction,
                budget_bytes = self.budget_bytes,
                requested_bytes = self.tcp_buffer_size.saturating_mul(2),
                available_bytes = self
                    .permits
                    .available_permits()
                    .saturating_mul(TCP_BUFFER_BUDGET_UNIT_BYTES),
                suppressed,
                "WireGuard active TCP stream buffer budget contended or exhausted; closed sockets in smoltcp TIME_WAIT release netstack buffers asynchronously once Closed"
            );
        }
    }

    fn try_acquire(&self, direction: &'static str) -> Result<OwnedSemaphorePermit> {
        let permits = tcp_socket_budget_permits(self.tcp_buffer_size)?;
        Arc::clone(&self.permits)
            .try_acquire_many_owned(permits)
            .map_err(|_| {
                self.warn_pressure(direction);
                anyhow::anyhow!("WireGuard active TCP stream buffer budget exhausted")
            })
    }

    async fn acquire(
        &self,
        direction: &'static str,
        deadline: tokio::time::Instant,
    ) -> Result<OwnedSemaphorePermit> {
        let permits = tcp_socket_budget_permits(self.tcp_buffer_size)?;
        match Arc::clone(&self.permits).try_acquire_many_owned(permits) {
            Ok(permit) => return Ok(permit),
            Err(tokio::sync::TryAcquireError::Closed) => {
                bail!("WireGuard active TCP stream buffer budget closed");
            }
            Err(tokio::sync::TryAcquireError::NoPermits) => {
                self.warn_pressure(direction);
            }
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            bail!("WireGuard active TCP stream buffer budget exhausted");
        }
        match tokio::time::timeout_at(
            deadline,
            Arc::clone(&self.permits).acquire_many_owned(permits),
        )
        .await
        {
            Ok(Ok(permit)) => Ok(permit),
            Ok(Err(_)) => bail!("WireGuard active TCP stream buffer budget closed"),
            Err(_) => bail!(
                "WireGuard active TCP stream buffer budget exhausted after waiting {remaining:?}"
            ),
        }
    }

    #[cfg(test)]
    fn available_permits(&self) -> usize {
        self.permits.available_permits()
    }

    #[cfg(test)]
    fn budget_bytes(&self) -> usize {
        self.budget_bytes
    }
}

/// Process-wide buffer budget for active open WireGuard TCP streams across all
/// outbound and inbound netstacks.
///
/// Outbound and inbound traffic draw from two independent semaphores (75%
/// outbound / 25% dedicated inbound reserve) so outbound FIFO waiters can never
/// starve non-blocking inbound accepts. Each permit represents 1 KiB of
/// `rx + tx` TCP socket buffer capacity held while a
/// [`BudgetedWireGuardTcpStream`] is open. `geiserx_ts_netstack_smoltcp` does
/// not expose a socket-reap callback or live socket count, so permits are
/// released when the stream handle is dropped; closed sockets lingering in
/// smoltcp teardown states (such as `FIN_WAIT` or `TIME_WAIT`) release their
/// underlying netstack buffers asynchronously once smoltcp transitions them to
/// `Closed`.
#[derive(Clone, Debug)]
pub(super) struct WireGuardTcpBufferBudget {
    outbound: DirectionalBudget,
    inbound: DirectionalBudget,
}

static WIREGUARD_TCP_BUFFER_BUDGET: OnceLock<WireGuardTcpBufferBudget> = OnceLock::new();

impl WireGuardTcpBufferBudget {
    pub(super) fn global() -> &'static Self {
        WIREGUARD_TCP_BUFFER_BUDGET
            .get_or_init(|| Self::new(derive_budget_bytes(detect_total_memory_bytes())))
    }

    pub(super) fn new(total_budget_bytes: usize) -> Self {
        let (outbound_budget_bytes, inbound_budget_bytes) = split_budget_bytes(total_budget_bytes);
        let effective_total = outbound_budget_bytes.saturating_add(inbound_budget_bytes);
        let (outbound_tcp_buffer_size, inbound_tcp_buffer_size) =
            derive_tcp_buffer_sizes(effective_total);
        Self::from_parts(
            outbound_budget_bytes,
            inbound_budget_bytes,
            outbound_tcp_buffer_size,
            inbound_tcp_buffer_size,
        )
    }

    fn from_parts(
        outbound_budget_bytes: usize,
        inbound_budget_bytes: usize,
        outbound_tcp_buffer_size: usize,
        inbound_tcp_buffer_size: usize,
    ) -> Self {
        Self {
            outbound: DirectionalBudget::new(outbound_budget_bytes, outbound_tcp_buffer_size),
            inbound: DirectionalBudget::new(inbound_budget_bytes, inbound_tcp_buffer_size),
        }
    }

    #[cfg(test)]
    pub(super) fn with_split_budgets(
        outbound_budget_bytes: usize,
        inbound_budget_bytes: usize,
    ) -> Self {
        let (outbound_tcp_buffer_size, inbound_tcp_buffer_size) =
            derive_tcp_buffer_sizes(outbound_budget_bytes.saturating_add(inbound_budget_bytes));
        Self::from_parts(
            outbound_budget_bytes,
            inbound_budget_bytes,
            outbound_tcp_buffer_size,
            inbound_tcp_buffer_size,
        )
    }

    pub(super) fn outbound_tcp_buffer_size(&self) -> usize {
        self.outbound.tcp_buffer_size()
    }

    pub(super) fn inbound_tcp_buffer_size(&self) -> usize {
        self.inbound.tcp_buffer_size()
    }

    /// Non-blocking permit acquisition for inbound accepts against the
    /// dedicated inbound reserve so outbound FIFO waiters never starve inbound
    /// peer-access connections and the listener loop never stalls.
    pub(super) fn try_acquire_inbound(&self) -> Result<OwnedSemaphorePermit> {
        self.inbound.try_acquire("inbound")
    }

    /// Outbound permit acquisition against the outbound pool that waits up to
    /// `deadline` for an active outbound stream to close before failing.
    pub(super) async fn acquire_outbound(
        &self,
        deadline: tokio::time::Instant,
    ) -> Result<OwnedSemaphorePermit> {
        self.outbound.acquire("outbound", deadline).await
    }

    #[cfg(test)]
    pub(super) fn try_acquire_outbound(&self) -> Result<OwnedSemaphorePermit> {
        self.outbound.try_acquire("outbound")
    }

    #[cfg(test)]
    pub(super) fn outbound_available_permits(&self) -> usize {
        self.outbound.available_permits()
    }

    #[cfg(test)]
    pub(super) fn inbound_available_permits(&self) -> usize {
        self.inbound.available_permits()
    }

    #[cfg(test)]
    pub(super) fn outbound_budget_bytes(&self) -> usize {
        self.outbound.budget_bytes()
    }

    #[cfg(test)]
    pub(super) fn inbound_budget_bytes(&self) -> usize {
        self.inbound.budget_bytes()
    }
}

/// An active WireGuard netstack TCP stream holding its active-stream TCP buffer
/// budget permits until dropped.
///
/// Dropping the stream releases its budget permits immediately while smoltcp
/// reaps the underlying socket buffers asynchronously once it reaches `Closed`.
pub(crate) struct BudgetedWireGuardTcpStream<S = ts_netstack_smoltcp::netsock::TcpStream> {
    inner: S,
    _budget_permit: OwnedSemaphorePermit,
}

impl<S> BudgetedWireGuardTcpStream<S> {
    pub(super) fn new(inner: S, budget_permit: OwnedSemaphorePermit) -> Self {
        Self {
            inner,
            _budget_permit: budget_permit,
        }
    }
}

impl<S: fmt::Debug> fmt::Debug for BudgetedWireGuardTcpStream<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BudgetedWireGuardTcpStream")
            .field("inner", &self.inner)
            .finish_non_exhaustive()
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for BudgetedWireGuardTcpStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(context, buffer)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for BudgetedWireGuardTcpStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(context, buffer)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
        buffers: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(context, buffers)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(context)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(context)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_cgroup_memory_limit_handles_v2_max_v1_sentinels_and_invalid_values() {
        assert_eq!(parse_cgroup_memory_limit("max"), None);
        assert_eq!(parse_cgroup_memory_limit("max\n"), None);
        assert_eq!(parse_cgroup_memory_limit("  MAX  \r\n"), None);
        assert_eq!(parse_cgroup_memory_limit(""), None);
        assert_eq!(parse_cgroup_memory_limit("   \n"), None);
        assert_eq!(parse_cgroup_memory_limit("0"), None);
        assert_eq!(parse_cgroup_memory_limit("-1"), None);
        assert_eq!(parse_cgroup_memory_limit("not-a-number"), None);
        assert_eq!(parse_cgroup_memory_limit("256M"), None);

        // Typical cgroup v1 unlimited sentinels (near i64::MAX / >= 1 << 60).
        assert_eq!(parse_cgroup_memory_limit("9223372036854771712\n"), None);
        assert_eq!(parse_cgroup_memory_limit("9223372036854775807"), None);
        assert_eq!(parse_cgroup_memory_limit(&(1u64 << 60).to_string()), None);
        assert_eq!(parse_cgroup_memory_limit(&u64::MAX.to_string()), None);

        // Concrete numeric container limits parse cleanly.
        assert_eq!(
            parse_cgroup_memory_limit("268435456\n"),
            Some(256 * 1024 * 1024)
        );
        assert_eq!(
            parse_cgroup_memory_limit("  536870912  \r\n"),
            Some(512 * 1024 * 1024)
        );
        assert_eq!(
            parse_cgroup_memory_limit(&((1u64 << 60) - 1).to_string()),
            Some((1u64 << 60) - 1)
        );
    }

    #[test]
    fn effective_memory_selects_min_of_host_and_cgroup_before_dividing_by_sixteen() {
        let host_16_gib = Some(16 * 1024 * 1024 * 1024_u64);
        let cgroup_256_mib = parse_cgroup_memory_limit("268435456\n");
        let cgroup_1_gib = parse_cgroup_memory_limit("1073741824\n");
        let cgroup_2_gib = parse_cgroup_memory_limit("2147483648\n");

        // 16 GiB host inside 256 MiB container -> 32 MiB floor instead of 256 MiB.
        let effective = effective_memory_bytes(host_16_gib, cgroup_256_mib);
        assert_eq!(effective, Some(256 * 1024 * 1024));
        let budget = derive_budget_bytes(effective);
        assert_eq!(budget, MIN_WIREGUARD_TCP_BUFFER_BUDGET_BYTES);
        assert_eq!(
            derive_tcp_buffer_sizes(budget),
            (
                COMPACT_OUTBOUND_TCP_BUFFER_SIZE,
                COMPACT_INBOUND_TCP_BUFFER_SIZE
            )
        );

        // 16 GiB host inside 1 GiB container -> 64 MiB budget, compact buffers.
        let budget_1g = derive_budget_bytes(effective_memory_bytes(host_16_gib, cgroup_1_gib));
        assert_eq!(budget_1g, 64 * 1024 * 1024);
        assert_eq!(
            derive_tcp_buffer_sizes(budget_1g),
            (
                COMPACT_OUTBOUND_TCP_BUFFER_SIZE,
                COMPACT_INBOUND_TCP_BUFFER_SIZE
            )
        );

        // 16 GiB host inside 2 GiB container -> 128 MiB budget, large tiered buffers.
        let budget_2g = derive_budget_bytes(effective_memory_bytes(host_16_gib, cgroup_2_gib));
        assert_eq!(budget_2g, 128 * 1024 * 1024);
        assert_eq!(
            derive_tcp_buffer_sizes(budget_2g),
            (
                LARGE_OUTBOUND_TCP_BUFFER_SIZE,
                LARGE_INBOUND_TCP_BUFFER_SIZE
            )
        );

        // Unlimited cgroup ("max" or v1 sentinel) falls back to host RAM.
        assert_eq!(
            derive_budget_bytes(effective_memory_bytes(
                host_16_gib,
                parse_cgroup_memory_limit("max\n")
            )),
            MAX_WIREGUARD_TCP_BUFFER_BUDGET_BYTES
        );
        assert_eq!(
            derive_budget_bytes(effective_memory_bytes(
                host_16_gib,
                parse_cgroup_memory_limit("9223372036854771712\n")
            )),
            MAX_WIREGUARD_TCP_BUFFER_BUDGET_BYTES
        );

        // Cgroup limit larger than host RAM still respects the smaller host RAM.
        assert_eq!(
            effective_memory_bytes(Some(512 * 1024 * 1024), cgroup_2_gib),
            Some(512 * 1024 * 1024)
        );
        // Readable cgroup limit works even if /proc/meminfo is unavailable.
        assert_eq!(effective_memory_bytes(None, cgroup_2_gib), cgroup_2_gib);
        // Neither readable -> default 64 MiB fallback.
        assert_eq!(
            derive_budget_bytes(effective_memory_bytes(None, None)),
            DEFAULT_WIREGUARD_TCP_BUFFER_BUDGET_BYTES
        );
    }

    #[test]
    fn split_budget_and_tiered_buffer_sizes_enforce_invariants() {
        assert_eq!(
            derive_tcp_buffer_sizes(MIN_WIREGUARD_TCP_BUFFER_BUDGET_BYTES),
            (128 * 1024, 64 * 1024)
        );
        assert_eq!(
            derive_tcp_buffer_sizes(TIERED_TCP_BUFFER_BUDGET_THRESHOLD_BYTES - 1),
            (128 * 1024, 64 * 1024)
        );
        assert_eq!(
            derive_tcp_buffer_sizes(TIERED_TCP_BUFFER_BUDGET_THRESHOLD_BYTES),
            (256 * 1024, 128 * 1024)
        );
        assert_eq!(
            derive_tcp_buffer_sizes(MAX_WIREGUARD_TCP_BUFFER_BUDGET_BYTES),
            (256 * 1024, 128 * 1024)
        );

        let small = WireGuardTcpBufferBudget::new(32 * 1024 * 1024);
        assert_eq!(small.outbound_budget_bytes(), 24 * 1024 * 1024);
        assert_eq!(small.inbound_budget_bytes(), 8 * 1024 * 1024);
        assert_eq!(small.outbound_tcp_buffer_size(), 128 * 1024);
        assert_eq!(small.inbound_tcp_buffer_size(), 64 * 1024);

        let medium = WireGuardTcpBufferBudget::new(64 * 1024 * 1024);
        assert_eq!(medium.outbound_budget_bytes(), 48 * 1024 * 1024);
        assert_eq!(medium.inbound_budget_bytes(), 16 * 1024 * 1024);
        assert_eq!(medium.outbound_tcp_buffer_size(), 128 * 1024);
        assert_eq!(medium.inbound_tcp_buffer_size(), 64 * 1024);

        let threshold = WireGuardTcpBufferBudget::new(128 * 1024 * 1024);
        assert_eq!(threshold.outbound_budget_bytes(), 96 * 1024 * 1024);
        assert_eq!(threshold.inbound_budget_bytes(), 32 * 1024 * 1024);
        assert_eq!(threshold.outbound_tcp_buffer_size(), 256 * 1024);
        assert_eq!(threshold.inbound_tcp_buffer_size(), 128 * 1024);

        let large = WireGuardTcpBufferBudget::new(256 * 1024 * 1024);
        assert_eq!(large.outbound_budget_bytes(), 192 * 1024 * 1024);
        assert_eq!(large.inbound_budget_bytes(), 64 * 1024 * 1024);
        assert_eq!(large.outbound_tcp_buffer_size(), 256 * 1024);
        assert_eq!(large.inbound_tcp_buffer_size(), 128 * 1024);

        // Sub-floor totals still guarantee the minimum 24 MiB outbound + 8 MiB inbound pools.
        let clamped = WireGuardTcpBufferBudget::new(16 * 1024 * 1024);
        assert_eq!(clamped.outbound_budget_bytes(), 24 * 1024 * 1024);
        assert_eq!(clamped.inbound_budget_bytes(), 8 * 1024 * 1024);
    }

    #[tokio::test]
    async fn inbound_try_acquire_succeeds_while_outbound_is_saturated_with_queued_waiter() {
        tokio::time::timeout(Duration::from_secs(5), async {
            // Room for 2 compact outbound streams (512 KiB) and 2 compact inbound streams (256 KiB).
            let budget = WireGuardTcpBufferBudget::with_split_budgets(
                2 * 2 * COMPACT_OUTBOUND_TCP_BUFFER_SIZE,
                2 * 2 * COMPACT_INBOUND_TCP_BUFFER_SIZE,
            );
            assert_eq!(budget.outbound_available_permits(), 512);
            assert_eq!(budget.inbound_available_permits(), 256);

            let outbound_1 = budget.try_acquire_outbound().unwrap();
            let outbound_2 = budget.try_acquire_outbound().unwrap();
            assert_eq!(budget.outbound_available_permits(), 0);

            // Queue an outbound waiter onto Tokio's FIFO semaphore queue.
            let waiting_budget = budget.clone();
            let queued_outbound = tokio::spawn(async move {
                waiting_budget
                    .acquire_outbound(tokio::time::Instant::now() + Duration::from_secs(2))
                    .await
            });
            tokio::time::sleep(Duration::from_millis(30)).await;
            assert!(
                !queued_outbound.is_finished(),
                "outbound waiter must remain queued while outbound permits are saturated"
            );

            // Dedicated inbound reserve must not be starved by the queued outbound FIFO waiter.
            let inbound_1 = budget
                .try_acquire_inbound()
                .expect("inbound must succeed even while outbound has a queued FIFO waiter");
            assert_eq!(budget.inbound_available_permits(), 128);
            let inbound_2 = budget
                .try_acquire_inbound()
                .expect("second inbound slot within reserve must succeed");
            assert_eq!(budget.inbound_available_permits(), 0);
            assert!(
                budget.try_acquire_inbound().is_err(),
                "inbound reserve must still enforce its own ceiling"
            );

            // Releasing an inbound permit frees inbound capacity without waking the outbound waiter.
            drop(inbound_1);
            assert_eq!(budget.inbound_available_permits(), 128);
            assert!(!queued_outbound.is_finished());
            let inbound_3 = budget.try_acquire_inbound().unwrap();
            assert_eq!(budget.inbound_available_permits(), 0);

            // Releasing an outbound permit immediately unblocks the queued outbound waiter.
            drop(outbound_1);
            let outbound_3 = queued_outbound
                .await
                .unwrap()
                .expect("queued outbound waiter must succeed once an outbound permit drops");
            assert_eq!(budget.outbound_available_permits(), 0);

            drop(outbound_2);
            drop(outbound_3);
            drop(inbound_2);
            drop(inbound_3);
            assert_eq!(budget.outbound_available_permits(), 512);
            assert_eq!(budget.inbound_available_permits(), 256);
        })
        .await
        .unwrap();
    }
}
