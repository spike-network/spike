//! Process-wide TCP socket buffer budget and monotonic tiered buffer sizing
//! for WireGuard userspace netstacks.
//!
//! ## Auto-sizing
//!
//! By default, the total TCP buffer budget is derived as `effective_ram / 16`,
//! clamped to `[32 MiB, 512 MiB]` (falling back to `64 MiB` when system memory
//! cannot be determined). On Linux and Android, `effective_ram` is the minimum
//! of host RAM (from `/proc/meminfo` `MemTotal`, falling back to `sysinfo(2)`
//! when `/proc/meminfo` is unavailable such as under systemd `ProcSubset=pid`)
//! and any active cgroup v2 (`memory.max` and `memory.high`) or cgroup v1
//! (`memory.limit_in_bytes` and `memory.stat`'s `hierarchical_memory_limit`,
//! including `/dev/memcg` on Android) ancestor limit.
//!
//! A dedicated inbound reserve guarantees `64` inbound peer-access streams
//! (`8 MiB` at `64 KiB` buffers up to `16 MiB` at `128 KiB` buffers) across all
//! RAM tiers so queued outbound FIFO waiters can never starve inbound
//! connections. When the dedicated inbound reserve is full, inbound accepts
//! opportunistically borrow non-blocking capacity from the outbound pool up to
//! a `25%` borrow cap (preserving at least `75%` of the outbound pool for
//! outbound traffic); dropping the permit returns both permits cleanly.
//!
//! Per-socket `rx`/`tx` buffer sizes ramp smoothly across
//! `total_budget in [128 MiB, 256 MiB]` using the `960 + 64 = 1024` scaling
//! formula (holding `max_outbound_streams` flat at `480` and
//! `guaranteed_inbound_streams` constant at `64` while scaling
//! `outbound_tcp_buffer_size` from `128 KiB` to `256 KiB` and
//! `inbound_tcp_buffer_size` from `64 KiB` to `128 KiB`) so that buffer sizes,
//! maximum outbound concurrency, and guaranteed inbound concurrency are all
//! monotonically non-decreasing across all memory sizes.
//!
//! ## Environment override
//!
//! Set `SPIKE_WIREGUARD_TCP_BUFFER_BUDGET_MIB` to a positive integer number of
//! MiB to override auto-detection. Positive values (including integers above the
//! upper bound) are clamped to `[32, 1024]` MiB with a warning when clamped.
//! Zero, negative, empty, or non-digit values log a warning and fall back to
//! the auto-detected budget.

use anyhow::{Context, Result, bail};
use std::fmt;
use std::io;
#[cfg(any(target_os = "linux", target_os = "android", test))]
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

pub(super) const MIN_WIREGUARD_TCP_BUFFER_BUDGET_BYTES: usize = 32 * 1024 * 1024;
pub(super) const DEFAULT_WIREGUARD_TCP_BUFFER_BUDGET_BYTES: usize = 64 * 1024 * 1024;
pub(super) const MAX_WIREGUARD_TCP_BUFFER_BUDGET_BYTES: usize = 512 * 1024 * 1024;
pub(super) const MIN_OUTBOUND_TCP_BUFFER_BUDGET_BYTES: usize = 24 * 1024 * 1024;
pub(super) const MIN_INBOUND_TCP_BUFFER_BUDGET_BYTES: usize = 8 * 1024 * 1024;
pub(super) const WIREGUARD_TCP_BUFFER_BUDGET_ENV: &str = "SPIKE_WIREGUARD_TCP_BUFFER_BUDGET_MIB";
const MIN_WIREGUARD_TCP_BUFFER_BUDGET_ENV_MIB: u64 = 32;
const MAX_WIREGUARD_TCP_BUFFER_BUDGET_ENV_MIB: u64 = 1024;
const BYTES_PER_MIB: usize = 1024 * 1024;
const WIREGUARD_TCP_BUFFER_BUDGET_RAM_DIVISOR: u64 = 16;
const INBOUND_BORROW_OUTBOUND_DIVISOR: usize = 4;
const TCP_BUFFER_BUDGET_UNIT_BYTES: usize = 1024;
const TCP_BUFFER_SIZE_ALIGNMENT_BYTES: usize = 4096;
const TCP_BUFFER_BUDGET_WARN_INTERVAL: Duration = Duration::from_secs(60);

pub(super) const GUARANTEED_INBOUND_STREAMS: usize = 64;
pub(super) const LARGE_TIER_OUTBOUND_FLOOR_STREAMS: usize = 480;
pub(super) const COMPACT_OUTBOUND_TCP_BUFFER_SIZE: usize = 128 * 1024;
pub(super) const COMPACT_INBOUND_TCP_BUFFER_SIZE: usize = 64 * 1024;
pub(super) const LARGE_OUTBOUND_TCP_BUFFER_SIZE: usize = 256 * 1024;
pub(super) const LARGE_INBOUND_TCP_BUFFER_SIZE: usize = 128 * 1024;
const RAMP_OUTBOUND_BUF_DIVISOR: usize =
    LARGE_TIER_OUTBOUND_FLOOR_STREAMS * 2 + GUARANTEED_INBOUND_STREAMS;
const RAMP_START_TOTAL_BUDGET_BYTES: usize =
    RAMP_OUTBOUND_BUF_DIVISOR * COMPACT_OUTBOUND_TCP_BUFFER_SIZE;
const RAMP_END_TOTAL_BUDGET_BYTES: usize =
    RAMP_OUTBOUND_BUF_DIVISOR * LARGE_OUTBOUND_TCP_BUFFER_SIZE;

#[cfg(any(target_os = "linux", target_os = "android", test))]
const CGROUP_MEMORY_UNLIMITED_SENTINEL: u64 = 1u64 << 60;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct MemoryLimits {
    host_mem_bytes: Option<u64>,
    cgroup_limit_bytes: Option<u64>,
}

impl MemoryLimits {
    fn effective_bytes(self) -> Option<u64> {
        effective_memory_bytes(self.host_mem_bytes, self.cgroup_limit_bytes)
    }
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
#[derive(Debug, Default, PartialEq, Eq)]
struct CgroupPaths {
    v2: Option<PathBuf>,
    v1_memory: Option<PathBuf>,
}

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

/// Parses a Linux cgroup v2 (`memory.max` / `memory.high`) or v1
/// (`memory.limit_in_bytes`) memory limit, ignoring `"max"`, empty/invalid/zero
/// values, and huge cgroup v1 unlimited sentinels (`>= 1u64 << 60`).
#[cfg(any(target_os = "linux", target_os = "android", test))]
pub(super) fn parse_cgroup_memory_limit(contents: &str) -> Option<u64> {
    let trimmed = contents.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("max") {
        return None;
    }
    let bytes = trimmed.parse::<u64>().ok()?;
    (bytes > 0 && bytes < CGROUP_MEMORY_UNLIMITED_SENTINEL).then_some(bytes)
}

/// Parses `hierarchical_memory_limit` from a cgroup v1 `memory.stat` file,
/// ignoring missing keys, invalid/zero values, and unlimited sentinels
/// (`>= 1u64 << 60`).
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn parse_cgroup_v1_memory_stat_limit(contents: &str) -> Option<u64> {
    for line in contents.lines() {
        let mut parts = line.split_whitespace();
        if parts.next() != Some("hierarchical_memory_limit") {
            continue;
        }
        let value = parts.next()?;
        if parts.next().is_some() {
            return None;
        }
        return parse_cgroup_memory_limit(value);
    }
    None
}

/// Sanitizes an absolute POSIX cgroup path from `/proc/self/cgroup` into a
/// safe relative path beneath the cgroup mount root, rejecting traversal
/// components (`..`, `.`), backslashes, and NUL bytes.
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn parse_cgroup_relative_path(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if !trimmed.starts_with('/') {
        return None;
    }
    let mut path = PathBuf::new();
    for segment in trimmed.split('/') {
        if segment.is_empty() {
            continue;
        }
        if segment.contains('\\') || segment.contains('\0') {
            return None;
        }
        let mut components = Path::new(segment).components();
        if !matches!(
            (components.next(), components.next()),
            (Some(Component::Normal(_)), None)
        ) {
            return None;
        }
        path.push(segment);
    }
    Some(path)
}

/// Parses `/proc/self/cgroup` to extract the unified cgroup v2 (`0::...`) path
/// and/or the cgroup v1 `memory` controller path.
#[cfg(any(target_os = "linux", target_os = "android", test))]
fn parse_proc_self_cgroup(contents: &str) -> CgroupPaths {
    let mut paths = CgroupPaths::default();
    for line in contents.lines() {
        let mut parts = line.splitn(3, ':');
        let (Some(hierarchy_id), Some(controllers), Some(raw_path)) =
            (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let hierarchy_id = hierarchy_id.trim();
        let controllers = controllers.trim();
        if hierarchy_id == "0" && controllers.is_empty() {
            if paths.v2.is_none() {
                paths.v2 = parse_cgroup_relative_path(raw_path);
            }
        } else if controllers
            .split(',')
            .any(|controller| controller.trim() == "memory")
            && paths.v1_memory.is_none()
        {
            paths.v1_memory = parse_cgroup_relative_path(raw_path);
        }
    }
    paths
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
fn cgroup_ancestor_dirs(root: &Path, rel_path: &Path) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut current = root.to_path_buf();
    dirs.push(current.clone());
    for component in rel_path.components() {
        if let Component::Normal(segment) = component {
            current.push(segment);
            dirs.push(current.clone());
        }
    }
    dirs.reverse();
    dirs
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
fn detect_cgroup_v2_limit_in(root: &Path, rel_path: Option<&Path>) -> Option<u64> {
    let rel = rel_path.unwrap_or_else(|| Path::new(""));
    cgroup_ancestor_dirs(root, rel)
        .into_iter()
        .flat_map(|dir| {
            let max_limit = std::fs::read_to_string(dir.join("memory.max"))
                .ok()
                .and_then(|contents| parse_cgroup_memory_limit(&contents));
            let high_limit = std::fs::read_to_string(dir.join("memory.high"))
                .ok()
                .and_then(|contents| parse_cgroup_memory_limit(&contents));
            [max_limit, high_limit]
        })
        .flatten()
        .min()
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
fn detect_cgroup_v1_limit_in(root: &Path, rel_path: Option<&Path>) -> Option<u64> {
    let rel = rel_path.unwrap_or_else(|| Path::new(""));
    cgroup_ancestor_dirs(root, rel)
        .into_iter()
        .flat_map(|dir| {
            let limit = std::fs::read_to_string(dir.join("memory.limit_in_bytes"))
                .ok()
                .and_then(|contents| parse_cgroup_memory_limit(&contents));
            let hierarchical = std::fs::read_to_string(dir.join("memory.stat"))
                .ok()
                .and_then(|contents| parse_cgroup_v1_memory_stat_limit(&contents));
            [limit, hierarchical]
        })
        .flatten()
        .min()
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
fn detect_cgroup_memory_limit_in_roots(
    proc_self_cgroup_contents: Option<&str>,
    v2_root: &Path,
    v1_memory_roots: &[&Path],
) -> Option<u64> {
    let parsed = proc_self_cgroup_contents
        .map(parse_proc_self_cgroup)
        .unwrap_or_default();
    let v2_limit = detect_cgroup_v2_limit_in(v2_root, parsed.v2.as_deref());
    let v1_limit = v1_memory_roots
        .iter()
        .filter_map(|root| detect_cgroup_v1_limit_in(root, parsed.v1_memory.as_deref()))
        .min();
    effective_memory_bytes(v2_limit, v1_limit)
}

#[cfg(test)]
fn detect_cgroup_memory_limit_in(
    proc_self_cgroup_contents: Option<&str>,
    v2_root: &Path,
    v1_memory_root: &Path,
) -> Option<u64> {
    detect_cgroup_memory_limit_in_roots(proc_self_cgroup_contents, v2_root, &[v1_memory_root])
}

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
    let proc_cgroup = std::fs::read_to_string("/proc/self/cgroup").ok();
    #[cfg(target_os = "android")]
    let v1_roots: &[&Path] = &[Path::new("/sys/fs/cgroup/memory"), Path::new("/dev/memcg")];
    #[cfg(not(target_os = "android"))]
    let v1_roots: &[&Path] = &[Path::new("/sys/fs/cgroup/memory")];
    detect_cgroup_memory_limit_in_roots(
        proc_cgroup.as_deref(),
        Path::new("/sys/fs/cgroup"),
        v1_roots,
    )
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
fn detect_host_memory_with_fallback(
    read_meminfo: impl FnOnce() -> Option<u64>,
    read_sysinfo: impl FnOnce() -> Option<u64>,
) -> Option<u64> {
    read_meminfo().or_else(read_sysinfo)
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
fn sysinfo_total_memory_bytes(totalram: u64, mem_unit: u64) -> Option<u64> {
    if totalram == 0 {
        return None;
    }
    let unit = if mem_unit == 0 { 1 } else { mem_unit };
    totalram.checked_mul(unit)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn read_proc_meminfo_bytes() -> Option<u64> {
    std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|contents| parse_proc_meminfo_total_bytes(&contents))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn detect_host_memory_via_sysinfo() -> Option<u64> {
    // SAFETY: `libc::sysinfo` is a plain C struct of integer fields where zero-initialization is valid.
    let mut info: libc::sysinfo = unsafe { std::mem::zeroed() };
    // SAFETY: `info` is a valid, properly aligned `libc::sysinfo` out-parameter.
    if unsafe { libc::sysinfo(&mut info) } != 0 {
        return None;
    }
    // `totalram` is `u64` on 64-bit glibc and `c_ulong` (`u32`/`u64`) on 32-bit/musl/Android.
    #[allow(clippy::unnecessary_cast)]
    let totalram = info.totalram as u64;
    sysinfo_total_memory_bytes(totalram, u64::from(info.mem_unit))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn detect_memory_limits() -> MemoryLimits {
    let host_mem_bytes =
        detect_host_memory_with_fallback(read_proc_meminfo_bytes, detect_host_memory_via_sysinfo);
    let cgroup_limit_bytes = detect_cgroup_memory_limit_bytes();
    MemoryLimits {
        host_mem_bytes,
        cgroup_limit_bytes,
    }
}

#[cfg(target_os = "macos")]
fn detect_memory_limits() -> MemoryLimits {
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
    let host_mem_bytes =
        (rc == 0 && len == std::mem::size_of::<u64>() && total_bytes > 0).then_some(total_bytes);
    MemoryLimits {
        host_mem_bytes,
        cgroup_limit_bytes: None,
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
fn detect_memory_limits() -> MemoryLimits {
    MemoryLimits::default()
}

#[cfg(test)]
pub(super) fn detect_total_memory_bytes() -> Option<u64> {
    detect_memory_limits().effective_bytes()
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

fn parse_budget_env_override_mib(raw: &str) -> Option<usize> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || !trimmed.bytes().all(|byte| byte.is_ascii_digit())
        || trimmed.bytes().all(|byte| byte == b'0')
    {
        return None;
    }
    let clamped_mib = match trimmed.parse::<u64>().ok() {
        Some(mib) if mib < MIN_WIREGUARD_TCP_BUFFER_BUDGET_ENV_MIB => {
            tracing::warn!(
                env = WIREGUARD_TCP_BUFFER_BUDGET_ENV,
                value = trimmed,
                min_mib = MIN_WIREGUARD_TCP_BUFFER_BUDGET_ENV_MIB,
                "WireGuard TCP buffer budget override below minimum; clamping"
            );
            MIN_WIREGUARD_TCP_BUFFER_BUDGET_ENV_MIB
        }
        Some(mib) if mib <= MAX_WIREGUARD_TCP_BUFFER_BUDGET_ENV_MIB => mib,
        // Either `mib > MAX_WIREGUARD_TCP_BUFFER_BUDGET_ENV_MIB` or `u64` overflow
        // for a non-empty, all-ASCII-digit, non-zero string.
        _ => {
            tracing::warn!(
                env = WIREGUARD_TCP_BUFFER_BUDGET_ENV,
                value = trimmed,
                max_mib = MAX_WIREGUARD_TCP_BUFFER_BUDGET_ENV_MIB,
                "WireGuard TCP buffer budget override exceeds maximum; clamping"
            );
            MAX_WIREGUARD_TCP_BUFFER_BUDGET_ENV_MIB
        }
    } as usize;
    Some(clamped_mib * BYTES_PER_MIB)
}

fn resolve_budget_bytes_with_override(
    env_value: Option<std::result::Result<&str, &std::ffi::OsStr>>,
    effective_memory: Option<u64>,
) -> (&'static str, usize) {
    match env_value {
        Some(Ok(raw)) => match parse_budget_env_override_mib(raw) {
            Some(bytes) => ("env", bytes),
            None => {
                tracing::warn!(
                    env = WIREGUARD_TCP_BUFFER_BUDGET_ENV,
                    value = raw,
                    "invalid WireGuard TCP buffer budget override (expected positive integer MiB); falling back to auto-detected budget"
                );
                ("auto", derive_budget_bytes(effective_memory))
            }
        },
        Some(Err(raw_os)) => {
            tracing::warn!(
                env = WIREGUARD_TCP_BUFFER_BUDGET_ENV,
                value = %raw_os.to_string_lossy(),
                "non-UTF-8 WireGuard TCP buffer budget override; falling back to auto-detected budget"
            );
            ("auto", derive_budget_bytes(effective_memory))
        }
        None => ("auto", derive_budget_bytes(effective_memory)),
    }
}

/// Derives `(outbound_tcp_buffer_size, inbound_tcp_buffer_size)` from a total
/// WireGuard TCP buffer budget using the `960 + 64 = 1024` scaling formula.
///
/// Below `128 MiB` total, sockets use compact `128 KiB` outbound / `64 KiB`
/// inbound buffers. Across `128 MiB..=256 MiB` total, buffers smoothly ramp in
/// `4 KiB` steps up to `256 KiB` / `128 KiB` while holding
/// `max_outbound_streams` flat at `480` and `guaranteed_inbound_streams`
/// constant at `64`. Above `256 MiB` total, sockets keep `256 KiB` / `128 KiB`
/// buffers, keep `64` guaranteed inbound streams (`16 MiB` reserve), and scale
/// outbound concurrency upward.
pub(super) fn derive_tcp_buffer_sizes(total_budget_bytes: usize) -> (usize, usize) {
    if total_budget_bytes < RAMP_START_TOTAL_BUDGET_BYTES {
        (
            COMPACT_OUTBOUND_TCP_BUFFER_SIZE,
            COMPACT_INBOUND_TCP_BUFFER_SIZE,
        )
    } else if total_budget_bytes <= RAMP_END_TOTAL_BUDGET_BYTES {
        let raw_outbound = total_budget_bytes / RAMP_OUTBOUND_BUF_DIVISOR;
        let outbound_buf = ((raw_outbound / TCP_BUFFER_SIZE_ALIGNMENT_BYTES)
            * TCP_BUFFER_SIZE_ALIGNMENT_BYTES)
            .clamp(
                COMPACT_OUTBOUND_TCP_BUFFER_SIZE,
                LARGE_OUTBOUND_TCP_BUFFER_SIZE,
            );
        let inbound_buf = (((outbound_buf / 2) / TCP_BUFFER_SIZE_ALIGNMENT_BYTES)
            * TCP_BUFFER_SIZE_ALIGNMENT_BYTES)
            .clamp(
                COMPACT_INBOUND_TCP_BUFFER_SIZE,
                LARGE_INBOUND_TCP_BUFFER_SIZE,
            );
        (outbound_buf, inbound_buf)
    } else {
        (
            LARGE_OUTBOUND_TCP_BUFFER_SIZE,
            LARGE_INBOUND_TCP_BUFFER_SIZE,
        )
    }
}

/// Plans `(outbound_pool, inbound_reserve, outbound_tcp_buffer_size, inbound_tcp_buffer_size)`
/// from a total WireGuard TCP buffer budget so per-socket buffer sizes,
/// maximum outbound stream concurrency, and guaranteed inbound concurrency
/// (`64` streams) are all monotonically non-decreasing.
fn plan_budget_layout(total_budget_bytes: usize) -> (usize, usize, usize, usize) {
    let total = total_budget_bytes
        .max(MIN_OUTBOUND_TCP_BUFFER_BUDGET_BYTES + MIN_INBOUND_TCP_BUFFER_BUDGET_BYTES);
    let (outbound_buf, inbound_buf) = derive_tcp_buffer_sizes(total);
    let inbound_reserve = GUARANTEED_INBOUND_STREAMS * 2 * inbound_buf;
    let outbound_pool =
        if (RAMP_START_TOTAL_BUDGET_BYTES..=RAMP_END_TOTAL_BUDGET_BYTES).contains(&total) {
            LARGE_TIER_OUTBOUND_FLOOR_STREAMS * 2 * outbound_buf
        } else {
            total - inbound_reserve
        };
    (outbound_pool, inbound_reserve, outbound_buf, inbound_buf)
}

fn derive_inbound_borrow_cap_bytes(
    outbound_budget_bytes: usize,
    inbound_tcp_buffer_size: usize,
) -> usize {
    let per_stream_bytes = inbound_tcp_buffer_size.saturating_mul(2);
    if per_stream_bytes == 0 {
        return 0;
    }
    let quarter_outbound = outbound_budget_bytes / INBOUND_BORROW_OUTBOUND_DIVISOR;
    (quarter_outbound / per_stream_bytes) * per_stream_bytes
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

    fn budget_bytes(&self) -> usize {
        self.budget_bytes
    }

    fn max_streams(&self) -> usize {
        let per_stream = tcp_socket_budget_permits(self.tcp_buffer_size)
            .map(|permits| permits as usize)
            .unwrap_or(usize::MAX);
        (self.budget_bytes / TCP_BUFFER_BUDGET_UNIT_BYTES) / per_stream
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

    fn try_acquire_permits(
        &self,
        permits: u32,
    ) -> std::result::Result<OwnedSemaphorePermit, tokio::sync::TryAcquireError> {
        Arc::clone(&self.permits).try_acquire_many_owned(permits)
    }

    #[cfg(test)]
    fn try_acquire(&self, direction: &'static str) -> Result<OwnedSemaphorePermit> {
        let permits = tcp_socket_budget_permits(self.tcp_buffer_size)?;
        self.try_acquire_permits(permits).map_err(|_| {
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
        match self.try_acquire_permits(permits) {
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
}

/// Guard holding the active-stream buffer budget permit(s) for a single
/// WireGuard netstack TCP stream.
///
/// Outbound streams and dedicated inbound-reserve streams hold only
/// `_pool_permit`; inbound streams that opportunistically borrowed from the
/// outbound pool also hold `_borrow_permit` so dropping the stream releases
/// both permits cleanly.
#[derive(Debug)]
pub(super) struct WireGuardTcpBufferPermit {
    _pool_permit: OwnedSemaphorePermit,
    _borrow_permit: Option<OwnedSemaphorePermit>,
}

impl WireGuardTcpBufferPermit {
    fn borrowed(pool_permit: OwnedSemaphorePermit, borrow_permit: OwnedSemaphorePermit) -> Self {
        Self {
            _pool_permit: pool_permit,
            _borrow_permit: Some(borrow_permit),
        }
    }
}

impl From<OwnedSemaphorePermit> for WireGuardTcpBufferPermit {
    fn from(permit: OwnedSemaphorePermit) -> Self {
        Self {
            _pool_permit: permit,
            _borrow_permit: None,
        }
    }
}

/// Process-wide buffer budget for active open WireGuard TCP streams across all
/// outbound and inbound netstacks.
///
/// Outbound traffic draws from the main outbound pool while inbound peer-access
/// accepts draw from a dedicated reserve (`64` guaranteed streams) first so
/// outbound FIFO waiters can never starve inbound accepts, and opportunistically
/// borrow non-blocking capacity from the outbound pool up to a `25%` borrow cap
/// when the reserve is full. Each permit represents 1 KiB of `rx + tx` TCP
/// socket buffer capacity held while a [`BudgetedWireGuardTcpStream`] is open.
/// `geiserx_ts_netstack_smoltcp` does not expose a socket-reap callback or live
/// socket count, so permits are released when the stream handle is dropped;
/// closed sockets lingering in smoltcp teardown states (such as `FIN_WAIT` or
/// `TIME_WAIT`) release their underlying netstack buffers asynchronously once
/// smoltcp transitions them to `Closed`.
#[derive(Clone, Debug)]
pub(super) struct WireGuardTcpBufferBudget {
    outbound: DirectionalBudget,
    inbound: DirectionalBudget,
    inbound_borrow_cap: Arc<Semaphore>,
    inbound_borrow_cap_bytes: usize,
}

static WIREGUARD_TCP_BUFFER_BUDGET: OnceLock<WireGuardTcpBufferBudget> = OnceLock::new();

impl WireGuardTcpBufferBudget {
    pub(super) fn global() -> &'static Self {
        WIREGUARD_TCP_BUFFER_BUDGET.get_or_init(|| {
            let env_var = std::env::var_os(WIREGUARD_TCP_BUFFER_BUDGET_ENV);
            let env_value = env_var.as_deref().map(|raw| raw.to_str().ok_or(raw));
            let memory = detect_memory_limits();
            let (source, total_budget_bytes) =
                resolve_budget_bytes_with_override(env_value, memory.effective_bytes());
            let budget = Self::new(total_budget_bytes);
            tracing::info!(
                source,
                host_mem_bytes = ?memory.host_mem_bytes,
                cgroup_limit_bytes = ?memory.cgroup_limit_bytes,
                total_budget_bytes,
                outbound_budget_bytes = budget.outbound_budget_bytes(),
                inbound_reserve_bytes = budget.inbound_budget_bytes(),
                inbound_borrow_cap_bytes = budget.inbound_borrow_cap_bytes(),
                outbound_tcp_buffer_bytes = budget.outbound_tcp_buffer_size(),
                inbound_tcp_buffer_bytes = budget.inbound_tcp_buffer_size(),
                max_outbound_streams = budget.max_outbound_streams(),
                guaranteed_inbound_streams = budget.guaranteed_inbound_streams(),
                max_inbound_streams = budget.max_inbound_streams(),
                "initialized WireGuard TCP buffer budget"
            );
            budget
        })
    }

    pub(super) fn new(total_budget_bytes: usize) -> Self {
        let (
            outbound_budget_bytes,
            inbound_budget_bytes,
            outbound_tcp_buffer_size,
            inbound_tcp_buffer_size,
        ) = plan_budget_layout(total_budget_bytes);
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
        let inbound_borrow_cap_bytes =
            derive_inbound_borrow_cap_bytes(outbound_budget_bytes, inbound_tcp_buffer_size);
        Self {
            outbound: DirectionalBudget::new(outbound_budget_bytes, outbound_tcp_buffer_size),
            inbound: DirectionalBudget::new(inbound_budget_bytes, inbound_tcp_buffer_size),
            inbound_borrow_cap: Arc::new(Semaphore::new(
                inbound_borrow_cap_bytes / TCP_BUFFER_BUDGET_UNIT_BYTES,
            )),
            inbound_borrow_cap_bytes,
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

    pub(super) fn outbound_budget_bytes(&self) -> usize {
        self.outbound.budget_bytes()
    }

    pub(super) fn inbound_budget_bytes(&self) -> usize {
        self.inbound.budget_bytes()
    }

    pub(super) fn inbound_borrow_cap_bytes(&self) -> usize {
        self.inbound_borrow_cap_bytes
    }

    pub(super) fn max_outbound_streams(&self) -> usize {
        self.outbound.max_streams()
    }

    pub(super) fn guaranteed_inbound_streams(&self) -> usize {
        self.inbound.max_streams()
    }

    pub(super) fn max_inbound_streams(&self) -> usize {
        let per_stream = tcp_socket_budget_permits(self.inbound.tcp_buffer_size())
            .map(|permits| permits as usize)
            .unwrap_or(usize::MAX);
        let borrow_streams =
            (self.inbound_borrow_cap_bytes / TCP_BUFFER_BUDGET_UNIT_BYTES) / per_stream;
        self.guaranteed_inbound_streams()
            .saturating_add(borrow_streams)
    }

    /// Non-blocking permit acquisition for inbound accepts.
    ///
    /// Draws from the dedicated inbound reserve (`64` guaranteed streams) first
    /// so outbound FIFO waiters never starve inbound peer-access connections
    /// and the listener loop never stalls. When the dedicated reserve is full,
    /// opportunistically borrows non-blocking capacity from the outbound pool
    /// up to `inbound_borrow_cap_bytes` (`25%` of the outbound pool); dropping
    /// the returned permit releases both permits cleanly.
    pub(super) fn try_acquire_inbound(&self) -> Result<WireGuardTcpBufferPermit> {
        let permits = tcp_socket_budget_permits(self.inbound.tcp_buffer_size())?;
        if let Ok(permit) = self.inbound.try_acquire_permits(permits) {
            return Ok(WireGuardTcpBufferPermit::from(permit));
        }
        if let Ok(borrow_permit) =
            Arc::clone(&self.inbound_borrow_cap).try_acquire_many_owned(permits)
            && let Ok(pool_permit) = self.outbound.try_acquire_permits(permits)
        {
            return Ok(WireGuardTcpBufferPermit::borrowed(
                pool_permit,
                borrow_permit,
            ));
        }
        self.inbound.warn_pressure("inbound");
        bail!("WireGuard active TCP stream buffer budget exhausted")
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
    pub(super) fn inbound_borrow_available_permits(&self) -> usize {
        self.inbound_borrow_cap.available_permits()
    }
}

/// An active WireGuard netstack TCP stream holding its active-stream TCP buffer
/// budget permits until dropped.
///
/// Dropping the stream releases its budget permits immediately while smoltcp
/// reaps the underlying socket buffers asynchronously once it reaches `Closed`.
pub(crate) struct BudgetedWireGuardTcpStream<S = ts_netstack_smoltcp::netsock::TcpStream> {
    inner: S,
    _budget_permit: WireGuardTcpBufferPermit,
}

impl<S> BudgetedWireGuardTcpStream<S> {
    pub(super) fn new(inner: S, budget_permit: impl Into<WireGuardTcpBufferPermit>) -> Self {
        Self {
            inner,
            _budget_permit: budget_permit.into(),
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

    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * MIB;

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
        assert_eq!(parse_cgroup_memory_limit("268435456\n"), Some(256 * MIB));
        assert_eq!(
            parse_cgroup_memory_limit("  536870912  \r\n"),
            Some(512 * MIB)
        );
        assert_eq!(
            parse_cgroup_memory_limit(&((1u64 << 60) - 1).to_string()),
            Some((1u64 << 60) - 1)
        );
    }

    #[test]
    fn parse_proc_self_cgroup_handles_v2_v1_hybrid_root_and_rejects_traversal() {
        assert_eq!(
            parse_proc_self_cgroup("0::/system.slice/spike.service\n"),
            CgroupPaths {
                v2: Some(PathBuf::from("system.slice").join("spike.service")),
                v1_memory: None,
            }
        );

        assert_eq!(
            parse_proc_self_cgroup(
                "12:rdma:/\n\
                 4:memory:/kubepods/pod1\n\
                 2:cpu,cpuacct:/kubepods/pod1\n"
            ),
            CgroupPaths {
                v2: None,
                v1_memory: Some(PathBuf::from("kubepods").join("pod1")),
            }
        );

        // Co-mounted v1 memory controller (`cpu,memory`), ignoring unrelated prefixes.
        assert_eq!(
            parse_proc_self_cgroup(
                "5:memory_extra:/wrong\n\
                 2:cpu,memory:/group/sub\n"
            ),
            CgroupPaths {
                v2: None,
                v1_memory: Some(PathBuf::from("group").join("sub")),
            }
        );

        // Hybrid v1 + v2 hierarchy extracts both paths.
        assert_eq!(
            parse_proc_self_cgroup(
                "8:memory:/docker/abc\n\
                 0::/system.slice/docker-abc.scope\n"
            ),
            CgroupPaths {
                v2: Some(PathBuf::from("system.slice").join("docker-abc.scope")),
                v1_memory: Some(PathBuf::from("docker").join("abc")),
            }
        );

        // Root `/` produces empty relative path (checks mount root directly).
        assert_eq!(
            parse_proc_self_cgroup("0::/\n4:memory:/\n"),
            CgroupPaths {
                v2: Some(PathBuf::new()),
                v1_memory: Some(PathBuf::new()),
            }
        );

        // Relative path traversal and malformed paths are rejected.
        for bad in [
            "0::/../etc/passwd\n",
            "0::/system.slice/../../etc\n",
            "0::/foo/./bar\n",
            "0::relative/without/leading/slash\n",
            "0::/back\\slash\n",
            "4:memory:/kubepods/..\n",
            "4:memory:../escape\n",
            "malformed-line-without-colons\n",
        ] {
            assert_eq!(
                parse_proc_self_cgroup(bad),
                CgroupPaths::default(),
                "expected rejection for `{bad:?}`"
            );
        }
    }

    #[test]
    fn parse_cgroup_v1_memory_stat_limit_handles_normal_sentinel_and_missing() {
        let normal = "\
cache 123456
rss 654321
hierarchical_memory_limit_extra 1048576
hierarchical_memory_limit 536870912
hierarchical_memsw_limit 9223372036854771712
";
        assert_eq!(parse_cgroup_v1_memory_stat_limit(normal), Some(512 * MIB));

        let sentinel = "cache 0\nhierarchical_memory_limit 9223372036854771712\n";
        assert_eq!(parse_cgroup_v1_memory_stat_limit(sentinel), None);

        let exact_sentinel = format!("hierarchical_memory_limit {}\n", 1u64 << 60);
        assert_eq!(parse_cgroup_v1_memory_stat_limit(&exact_sentinel), None);

        assert_eq!(
            parse_cgroup_v1_memory_stat_limit("cache 1024\nrss 2048\n"),
            None
        );
        assert_eq!(
            parse_cgroup_v1_memory_stat_limit("hierarchical_memory_limit 0\n"),
            None
        );
        assert_eq!(
            parse_cgroup_v1_memory_stat_limit("hierarchical_memory_limit 536870912 extra\n"),
            None
        );
        assert_eq!(parse_cgroup_v1_memory_stat_limit(""), None);
    }

    #[test]
    fn detect_cgroup_memory_limit_walks_nested_v2_and_v1_ancestors_for_minimum() {
        let temp = tempfile::tempdir().unwrap();
        let v2_root = temp.path().join("v2");
        let v1_root = temp.path().join("v1_memory");

        // Multi-level cgroup v2 hierarchy: root -> slice -> child.
        let v2_slice = v2_root.join("system.slice");
        let v2_leaf = v2_slice.join("spike.service");
        std::fs::create_dir_all(&v2_leaf).unwrap();
        std::fs::write(v2_root.join("memory.max"), format!("{}\n", 2 * GIB)).unwrap();
        std::fs::write(v2_slice.join("memory.max"), format!("{}\n", 512 * MIB)).unwrap();
        std::fs::write(v2_leaf.join("memory.max"), "max\n").unwrap();

        // Parent limit (512 MiB) wins when child is "max" and root is 2 GiB.
        assert_eq!(
            detect_cgroup_memory_limit_in(
                Some("0::/system.slice/spike.service\n"),
                &v2_root,
                &v1_root,
            ),
            Some(512 * MIB)
        );

        // Tighter child limit (256 MiB) wins over parent (512 MiB) and root (2 GiB).
        std::fs::write(v2_leaf.join("memory.max"), format!("{}\n", 256 * MIB)).unwrap();
        assert_eq!(
            detect_cgroup_memory_limit_in(
                Some("0::/system.slice/spike.service\n"),
                &v2_root,
                &v1_root,
            ),
            Some(256 * MIB)
        );

        // Tighter root limit (128 MiB) wins over child (256 MiB) and parent (512 MiB).
        std::fs::write(v2_root.join("memory.max"), format!("{}\n", 128 * MIB)).unwrap();
        assert_eq!(
            detect_cgroup_memory_limit_in(
                Some("0::/system.slice/spike.service\n"),
                &v2_root,
                &v1_root,
            ),
            Some(128 * MIB)
        );

        // Path traversal attempt cannot escape `v2_root` to read a sibling/parent `memory.max`.
        std::fs::write(temp.path().join("memory.max"), format!("{}\n", 64 * MIB)).unwrap();
        assert_eq!(
            detect_cgroup_memory_limit_in(Some("0::/../\n"), &v2_root, &v1_root),
            Some(128 * MIB)
        );

        // Reset v2 root to unlimited so we can isolate v1 hierarchy behavior.
        std::fs::write(v2_root.join("memory.max"), "max\n").unwrap();
        std::fs::write(v2_slice.join("memory.max"), "max\n").unwrap();
        std::fs::write(v2_leaf.join("memory.max"), "max\n").unwrap();

        // Multi-level cgroup v1 hierarchy: root -> kubepods -> pod1.
        let v1_parent = v1_root.join("kubepods");
        let v1_leaf = v1_parent.join("pod1");
        std::fs::create_dir_all(&v1_leaf).unwrap();
        std::fs::write(
            v1_root.join("memory.limit_in_bytes"),
            "9223372036854771712\n",
        )
        .unwrap();
        std::fs::write(
            v1_parent.join("memory.limit_in_bytes"),
            format!("{}\n", 768 * MIB),
        )
        .unwrap();
        std::fs::write(
            v1_leaf.join("memory.limit_in_bytes"),
            "9223372036854771712\n",
        )
        .unwrap();
        std::fs::write(
            v1_leaf.join("memory.stat"),
            format!("cache 4096\nhierarchical_memory_limit {}\n", 384 * MIB),
        )
        .unwrap();

        // `hierarchical_memory_limit` (384 MiB) beats parent `limit_in_bytes` (768 MiB).
        assert_eq!(
            detect_cgroup_memory_limit_in(Some("4:memory:/kubepods/pod1\n"), &v2_root, &v1_root),
            Some(384 * MIB)
        );

        // Tighter parent `limit_in_bytes` (192 MiB) beats leaf `hierarchical_memory_limit` (384 MiB).
        std::fs::write(
            v1_parent.join("memory.limit_in_bytes"),
            format!("{}\n", 192 * MIB),
        )
        .unwrap();
        assert_eq!(
            detect_cgroup_memory_limit_in(Some("4:memory:/kubepods/pod1\n"), &v2_root, &v1_root),
            Some(192 * MIB)
        );

        // Hybrid v1 + v2 picks the minimum across both hierarchies.
        std::fs::write(v2_slice.join("memory.max"), format!("{}\n", 160 * MIB)).unwrap();
        assert_eq!(
            detect_cgroup_memory_limit_in(
                Some("4:memory:/kubepods/pod1\n0::/system.slice/spike.service\n"),
                &v2_root,
                &v1_root,
            ),
            Some(160 * MIB)
        );

        // Unreadable `/proc/self/cgroup` (`None`) falls back to checking root files directly.
        std::fs::write(
            v1_root.join("memory.stat"),
            format!("hierarchical_memory_limit {}\n", 320 * MIB),
        )
        .unwrap();
        assert_eq!(
            detect_cgroup_memory_limit_in(None, &v2_root, &v1_root),
            Some(320 * MIB)
        );
        std::fs::write(v2_root.join("memory.max"), format!("{}\n", 288 * MIB)).unwrap();
        assert_eq!(
            detect_cgroup_memory_limit_in(None, &v2_root, &v1_root),
            Some(288 * MIB)
        );
    }

    #[test]
    fn detect_cgroup_v2_respects_memory_high_and_ignores_max() {
        let temp = tempfile::tempdir().unwrap();
        let v2_root = temp.path().join("v2");
        let v1_root = temp.path().join("v1_memory");
        let v2_slice = v2_root.join("system.slice");
        let v2_leaf = v2_slice.join("spike.service");
        std::fs::create_dir_all(&v2_leaf).unwrap();

        // Systemd unit configured with `MemoryHigh=` only (`memory.max` unset/"max").
        std::fs::write(v2_root.join("memory.max"), "max\n").unwrap();
        std::fs::write(v2_root.join("memory.high"), "max\n").unwrap();
        std::fs::write(v2_slice.join("memory.max"), "max\n").unwrap();
        std::fs::write(v2_slice.join("memory.high"), format!("{}\n", 768 * MIB)).unwrap();
        std::fs::write(v2_leaf.join("memory.max"), "max\n").unwrap();
        std::fs::write(v2_leaf.join("memory.high"), format!("{}\n", 512 * MIB)).unwrap();

        assert_eq!(
            detect_cgroup_memory_limit_in(
                Some("0::/system.slice/spike.service\n"),
                &v2_root,
                &v1_root,
            ),
            Some(512 * MIB)
        );

        // `memory.high` smaller than `memory.max` wins.
        std::fs::write(v2_leaf.join("memory.max"), format!("{}\n", GIB)).unwrap();
        assert_eq!(
            detect_cgroup_memory_limit_in(
                Some("0::/system.slice/spike.service\n"),
                &v2_root,
                &v1_root,
            ),
            Some(512 * MIB)
        );

        // Tighter ancestor `memory.high` wins over child `memory.max` and `memory.high`.
        std::fs::write(v2_slice.join("memory.high"), format!("{}\n", 384 * MIB)).unwrap();
        assert_eq!(
            detect_cgroup_memory_limit_in(
                Some("0::/system.slice/spike.service\n"),
                &v2_root,
                &v1_root,
            ),
            Some(384 * MIB)
        );

        // `memory.high = "max"`, `"0"`, or invalid is ignored without breaking `memory.max`.
        std::fs::write(v2_slice.join("memory.high"), "max\n").unwrap();
        std::fs::write(v2_leaf.join("memory.high"), "max\n").unwrap();
        assert_eq!(
            detect_cgroup_memory_limit_in(
                Some("0::/system.slice/spike.service\n"),
                &v2_root,
                &v1_root,
            ),
            Some(GIB)
        );

        std::fs::write(v2_leaf.join("memory.max"), "max\n").unwrap();
        std::fs::write(v2_leaf.join("memory.high"), "0\n").unwrap();
        std::fs::write(v2_slice.join("memory.high"), "invalid\n").unwrap();
        assert_eq!(
            detect_cgroup_memory_limit_in(
                Some("0::/system.slice/spike.service\n"),
                &v2_root,
                &v1_root,
            ),
            None
        );
    }

    #[test]
    fn detect_cgroup_missing_nested_dirs_and_extra_v1_roots_fall_back_gracefully() {
        let temp = tempfile::tempdir().unwrap();
        let v2_root = temp.path().join("v2");
        let v1_root = temp.path().join("v1_memory");
        let memcg_root = temp.path().join("dev_memcg");

        // Create only root + `system.slice`, omitting intermediate + leaf dirs referenced by `/proc/self/cgroup`.
        let v2_slice = v2_root.join("system.slice");
        std::fs::create_dir_all(&v2_slice).unwrap();
        std::fs::write(v2_root.join("memory.max"), format!("{}\n", 2 * GIB)).unwrap();
        std::fs::write(v2_slice.join("memory.high"), format!("{}\n", 640 * MIB)).unwrap();

        assert_eq!(
            detect_cgroup_memory_limit_in(
                Some("0::/system.slice/missing-mid/missing-leaf\n"),
                &v2_root,
                &v1_root,
            ),
            Some(640 * MIB)
        );

        // When even the first path component is missing, walk still reaches mount root cleanly.
        assert_eq!(
            detect_cgroup_memory_limit_in(
                Some("0::/nonexistent-slice/missing-leaf\n"),
                &v2_root,
                &v1_root,
            ),
            Some(2 * GIB)
        );

        // Same graceful ancestor fallback for cgroup v1 and extra v1 roots (such as Android `/dev/memcg`).
        std::fs::write(v2_root.join("memory.max"), "max\n").unwrap();
        let v1_parent = v1_root.join("kubepods");
        std::fs::create_dir_all(&v1_parent).unwrap();
        std::fs::write(
            v1_parent.join("memory.limit_in_bytes"),
            format!("{}\n", 768 * MIB),
        )
        .unwrap();
        assert_eq!(
            detect_cgroup_memory_limit_in_roots(
                Some("4:memory:/kubepods/missing-pod/missing-container\n"),
                &v2_root,
                &[&v1_root, &memcg_root],
            ),
            Some(768 * MIB)
        );

        // Tighter limit under a secondary v1 mount root (simulating Android `/dev/memcg`) wins.
        std::fs::create_dir_all(&memcg_root).unwrap();
        std::fs::write(
            memcg_root.join("memory.limit_in_bytes"),
            format!("{}\n", 384 * MIB),
        )
        .unwrap();
        assert_eq!(
            detect_cgroup_memory_limit_in_roots(
                Some("4:memory:/kubepods/missing-pod/missing-container\n"),
                &v2_root,
                &[&v1_root, &memcg_root],
            ),
            Some(384 * MIB)
        );
    }

    #[test]
    fn effective_memory_selects_min_of_host_and_cgroup_before_dividing_by_sixteen() {
        let host_16_gib = Some(16 * GIB);
        let cgroup_256_mib = parse_cgroup_memory_limit("268435456\n");
        let cgroup_1_gib = parse_cgroup_memory_limit("1073741824\n");
        let cgroup_2_gib = parse_cgroup_memory_limit("2147483648\n");
        let cgroup_4_gib = parse_cgroup_memory_limit("4294967296\n");

        // 16 GiB host inside 256 MiB container -> 32 MiB floor instead of 512 MiB.
        let effective = effective_memory_bytes(host_16_gib, cgroup_256_mib);
        assert_eq!(effective, Some(256 * MIB));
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

        // 16 GiB host inside 2 GiB container -> 128 MiB budget, ramp start (128K/64K, 480 streams).
        let budget_2g = derive_budget_bytes(effective_memory_bytes(host_16_gib, cgroup_2_gib));
        assert_eq!(budget_2g, 128 * 1024 * 1024);
        assert_eq!(
            derive_tcp_buffer_sizes(budget_2g),
            (
                COMPACT_OUTBOUND_TCP_BUFFER_SIZE,
                COMPACT_INBOUND_TCP_BUFFER_SIZE
            )
        );

        // 16 GiB host inside 4 GiB container -> 256 MiB budget, full large buffers (256K/128K).
        let budget_4g = derive_budget_bytes(effective_memory_bytes(host_16_gib, cgroup_4_gib));
        assert_eq!(budget_4g, 256 * 1024 * 1024);
        assert_eq!(
            derive_tcp_buffer_sizes(budget_4g),
            (
                LARGE_OUTBOUND_TCP_BUFFER_SIZE,
                LARGE_INBOUND_TCP_BUFFER_SIZE
            )
        );

        // Unlimited cgroup ("max" or v1 sentinel) falls back to host RAM (512 MiB cap at 16 GiB).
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
            effective_memory_bytes(Some(512 * MIB), cgroup_2_gib),
            Some(512 * MIB)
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
    fn detect_host_memory_with_fallback_uses_meminfo_first_and_falls_back_to_sysinfo() {
        let mut fallback_called = false;
        let from_meminfo = detect_host_memory_with_fallback(
            || Some(8 * GIB),
            || {
                fallback_called = true;
                Some(4 * GIB)
            },
        );
        assert_eq!(from_meminfo, Some(8 * GIB));
        assert!(!fallback_called);
        // Simulates systemd `ProcSubset=pid` hiding `/proc/meminfo` while `sysinfo(2)` succeeds.
        let from_sysinfo = detect_host_memory_with_fallback(|| None, || Some(4 * GIB));
        assert_eq!(from_sysinfo, Some(4 * GIB));
        assert_eq!(
            derive_budget_bytes(effective_memory_bytes(from_sysinfo, None)),
            256 * BYTES_PER_MIB
        );
        assert_eq!(detect_host_memory_with_fallback(|| None, || None), None);
    }

    #[test]
    fn sysinfo_total_memory_bytes_handles_zero_unit_scaling_and_overflow() {
        for unit in [0, 1, 4096] {
            assert_eq!(sysinfo_total_memory_bytes(0, unit), None);
        }
        // Per Linux `sysinfo(2)`, `mem_unit == 0` means a 1-byte unit on older kernels.
        assert_eq!(sysinfo_total_memory_bytes(4 * GIB, 0), Some(4 * GIB));
        assert_eq!(sysinfo_total_memory_bytes(u64::MAX, 0), Some(u64::MAX));
        assert_eq!(sysinfo_total_memory_bytes(4 * GIB, 1), Some(4 * GIB));
        assert_eq!(sysinfo_total_memory_bytes(1 << 20, 4096), Some(4 * GIB));
        assert_eq!(sysinfo_total_memory_bytes(1 << 21, 4096), Some(8 * GIB));
        assert_eq!(sysinfo_total_memory_bytes(u64::MAX, 2), None);
        assert_eq!(sysinfo_total_memory_bytes(u64::MAX / 4096 + 1, 4096), None);
    }

    #[test]
    fn budget_sizing_matches_boundaries_and_is_monotonically_non_decreasing() {
        let check = |ram_bytes: u64,
                     expected_total_mib: usize,
                     expected_out_buf_kib: usize,
                     expected_in_buf_kib: usize,
                     expected_out_streams: usize,
                     expected_in_streams: usize| {
            let total = derive_budget_bytes(Some(ram_bytes));
            assert_eq!(total, expected_total_mib * BYTES_PER_MIB);
            let budget = WireGuardTcpBufferBudget::new(total);
            assert_eq!(
                budget.inbound_budget_bytes(),
                expected_in_streams * 2 * expected_in_buf_kib * 1024
            );
            assert!(
                budget.outbound_budget_bytes() + budget.inbound_budget_bytes() <= total,
                "pool sum must not exceed derived total budget for RAM={ram_bytes}"
            );
            assert_eq!(
                budget.outbound_tcp_buffer_size(),
                expected_out_buf_kib * 1024
            );
            assert_eq!(budget.inbound_tcp_buffer_size(), expected_in_buf_kib * 1024);
            assert_eq!(budget.max_outbound_streams(), expected_out_streams);
            assert_eq!(budget.guaranteed_inbound_streams(), expected_in_streams);
            budget
        };

        let b_512m = check(512 * MIB, 32, 128, 64, 96, 64);
        assert_eq!(b_512m.outbound_budget_bytes(), 24 * BYTES_PER_MIB);
        assert_eq!(b_512m.inbound_budget_bytes(), 8 * BYTES_PER_MIB);
        assert_eq!(b_512m.inbound_borrow_cap_bytes(), 6 * BYTES_PER_MIB);
        assert_eq!(b_512m.max_inbound_streams(), 112);

        let b_1g = check(GIB, 64, 128, 64, 224, 64);
        assert_eq!(b_1g.outbound_budget_bytes(), 56 * BYTES_PER_MIB);
        assert_eq!(b_1g.inbound_budget_bytes(), 8 * BYTES_PER_MIB);

        // 2032 MiB (~1.98 GiB) -> total = 127 MiB, out = 119 MiB, 476 outbound / 64 inbound.
        let b_198g = check(2032 * MIB, 127, 128, 64, 476, 64);
        assert_eq!(b_198g.outbound_budget_bytes(), 119 * BYTES_PER_MIB);

        // 2 GiB -> total = 128 MiB, out = 120 MiB, in = 8 MiB, 480/64 (zero dip!).
        let b_2g = check(2 * GIB, 128, 128, 64, 480, 64);
        assert_eq!(b_2g.outbound_budget_bytes(), 120 * BYTES_PER_MIB);
        assert_eq!(b_2g.inbound_budget_bytes(), 8 * BYTES_PER_MIB);

        // 3 GiB -> total = 192 MiB, out = 180 MiB, in = 12 MiB, 192K/96K, 480/64.
        let b_3g = check(3 * GIB, 192, 192, 96, 480, 64);
        assert_eq!(b_3g.outbound_budget_bytes(), 180 * BYTES_PER_MIB);
        assert_eq!(b_3g.inbound_budget_bytes(), 12 * BYTES_PER_MIB);

        // 4 GiB -> total = 256 MiB, out = 240 MiB, in = 16 MiB, 256K/128K, 480/64.
        let b_4g = check(4 * GIB, 256, 256, 128, 480, 64);
        assert_eq!(b_4g.outbound_budget_bytes(), 240 * BYTES_PER_MIB);
        assert_eq!(b_4g.inbound_budget_bytes(), 16 * BYTES_PER_MIB);
        assert_eq!(b_4g.inbound_borrow_cap_bytes(), 60 * BYTES_PER_MIB);
        assert_eq!(b_4g.max_inbound_streams(), 304);

        // 8 GiB and 16 GiB -> 512 MiB cap, out = 496 MiB, in = 16 MiB, 256K/128K, 992/64.
        let b_8g = check(8 * GIB, 512, 256, 128, 992, 64);
        assert_eq!(b_8g.outbound_budget_bytes(), 496 * BYTES_PER_MIB);
        assert_eq!(b_8g.inbound_budget_bytes(), 16 * BYTES_PER_MIB);
        assert_eq!(b_8g.inbound_borrow_cap_bytes(), 124 * BYTES_PER_MIB);
        assert_eq!(b_8g.max_inbound_streams(), 560);
        check(16 * GIB, 512, 256, 128, 992, 64);

        // 1024 MiB env override -> out = 1008 MiB, in = 16 MiB, 256K/128K, 2016/64.
        let b_override = WireGuardTcpBufferBudget::new(1024 * BYTES_PER_MIB);
        assert_eq!(b_override.outbound_budget_bytes(), 1008 * BYTES_PER_MIB);
        assert_eq!(b_override.inbound_budget_bytes(), 16 * BYTES_PER_MIB);
        assert_eq!(b_override.max_outbound_streams(), 2016);
        assert_eq!(b_override.guaranteed_inbound_streams(), 64);

        // Sub-floor totals still guarantee the minimum 24 MiB outbound + 8 MiB inbound pools.
        let clamped = WireGuardTcpBufferBudget::new(16 * BYTES_PER_MIB);
        assert_eq!(clamped.outbound_budget_bytes(), 24 * BYTES_PER_MIB);
        assert_eq!(clamped.inbound_budget_bytes(), 8 * BYTES_PER_MIB);
        assert_eq!(clamped.guaranteed_inbound_streams(), 64);

        // Sweep effective memory from 0 and 64 MiB..=32 GiB in 16 MiB steps plus u64::MAX:
        // outbound_tcp_buffer_size, inbound_tcp_buffer_size, max_outbound_streams, and
        // guaranteed_inbound_streams (== 64) must ALL be monotonically non-decreasing.
        let mut prev_out_buf = 0usize;
        let mut prev_in_buf = 0usize;
        let mut prev_out_streams = 0usize;
        let mut prev_in_streams = 0usize;
        let samples = std::iter::once(0u64)
            .chain((64 * MIB..=32 * GIB).step_by((16 * MIB) as usize))
            .chain(std::iter::once(u64::MAX));
        for ram in samples {
            let total = derive_budget_bytes(Some(ram));
            let budget = WireGuardTcpBufferBudget::new(total);
            let out_buf = budget.outbound_tcp_buffer_size();
            let in_buf = budget.inbound_tcp_buffer_size();
            let out_streams = budget.max_outbound_streams();
            let in_streams = budget.guaranteed_inbound_streams();

            assert_eq!(out_buf % TCP_BUFFER_SIZE_ALIGNMENT_BYTES, 0);
            assert_eq!(in_buf % TCP_BUFFER_SIZE_ALIGNMENT_BYTES, 0);
            assert_eq!(in_streams, GUARANTEED_INBOUND_STREAMS);
            assert!(
                out_buf >= prev_out_buf,
                "outbound buffer size regressed at RAM={ram}: {out_buf} < {prev_out_buf}"
            );
            assert!(
                in_buf >= prev_in_buf,
                "inbound buffer size regressed at RAM={ram}: {in_buf} < {prev_in_buf}"
            );
            assert!(
                out_streams >= prev_out_streams,
                "max_outbound_streams regressed at RAM={ram}: {out_streams} < {prev_out_streams}"
            );
            assert!(
                in_streams >= prev_in_streams,
                "guaranteed_inbound_streams regressed at RAM={ram}: {in_streams} < {prev_in_streams}"
            );
            assert!(
                budget.outbound_budget_bytes() + budget.inbound_budget_bytes() <= total,
                "pool sum exceeded total budget at RAM={ram}"
            );
            assert!(
                budget.inbound_borrow_cap_bytes()
                    <= budget.outbound_budget_bytes() / INBOUND_BORROW_OUTBOUND_DIVISOR,
                "borrow cap exceeded 25% of outbound pool at RAM={ram}"
            );
            assert_eq!(budget.inbound_borrow_cap_bytes() % (2 * in_buf), 0);
            prev_out_buf = out_buf;
            prev_in_buf = in_buf;
            prev_out_streams = out_streams;
            prev_in_streams = in_streams;
        }
        assert_eq!(prev_out_buf, LARGE_OUTBOUND_TCP_BUFFER_SIZE);
        assert_eq!(prev_in_buf, LARGE_INBOUND_TCP_BUFFER_SIZE);
        assert_eq!(prev_out_streams, 992);
        assert_eq!(prev_in_streams, GUARANTEED_INBOUND_STREAMS);
    }

    #[test]
    fn env_override_parses_clamps_and_falls_back_on_invalid_values() {
        let auto_ram = Some(4 * GIB);
        let auto_budget = 256 * BYTES_PER_MIB;

        assert_eq!(
            parse_budget_env_override_mib("99999999999999999999999999999"),
            Some(1024 * BYTES_PER_MIB)
        );
        assert_eq!(
            parse_budget_env_override_mib("2048"),
            Some(1024 * BYTES_PER_MIB)
        );
        assert_eq!(
            parse_budget_env_override_mib("16"),
            Some(32 * BYTES_PER_MIB)
        );
        assert_eq!(parse_budget_env_override_mib("0"), None);
        assert_eq!(parse_budget_env_override_mib("000"), None);
        assert_eq!(parse_budget_env_override_mib("abc"), None);

        assert_eq!(
            resolve_budget_bytes_with_override(None, auto_ram),
            ("auto", auto_budget)
        );
        assert_eq!(
            resolve_budget_bytes_with_override(Some(Ok("256")), auto_ram),
            ("env", 256 * BYTES_PER_MIB)
        );
        assert_eq!(
            resolve_budget_bytes_with_override(Some(Ok("  768 \n")), auto_ram),
            ("env", 768 * BYTES_PER_MIB)
        );
        assert_eq!(
            resolve_budget_bytes_with_override(Some(Ok("1024")), auto_ram),
            ("env", 1024 * BYTES_PER_MIB)
        );

        // Positive values outside [32, 1024] MiB (including u64-overflowing all-digit strings) clamp cleanly.
        assert_eq!(
            resolve_budget_bytes_with_override(Some(Ok("1")), auto_ram),
            ("env", 32 * BYTES_PER_MIB)
        );
        assert_eq!(
            resolve_budget_bytes_with_override(Some(Ok("16")), auto_ram),
            ("env", 32 * BYTES_PER_MIB)
        );
        assert_eq!(
            resolve_budget_bytes_with_override(Some(Ok("2048")), auto_ram),
            ("env", 1024 * BYTES_PER_MIB)
        );
        assert_eq!(
            resolve_budget_bytes_with_override(Some(Ok(&u64::MAX.to_string())), auto_ram),
            ("env", 1024 * BYTES_PER_MIB)
        );
        assert_eq!(
            resolve_budget_bytes_with_override(Some(Ok("99999999999999999999999999999")), auto_ram),
            ("env", 1024 * BYTES_PER_MIB)
        );
        assert_eq!(
            resolve_budget_bytes_with_override(Some(Ok("  999999999999999999999999 \n")), auto_ram),
            ("env", 1024 * BYTES_PER_MIB)
        );

        // Zero, negative, empty, and non-digit values fall back to auto-detection.
        for bad in ["0", "000", "-64", "+64", "", "   ", "256M", "abc"] {
            assert_eq!(
                resolve_budget_bytes_with_override(Some(Ok(bad)), auto_ram),
                ("auto", auto_budget),
                "expected fallback for `{bad}`"
            );
        }

        // Non-UTF-8 override falls back to auto-detection.
        assert_eq!(
            resolve_budget_bytes_with_override(
                Some(Err(std::ffi::OsStr::new("non-utf8-simulated"))),
                auto_ram
            ),
            ("auto", auto_budget)
        );
    }

    #[test]
    fn inbound_borrow_cap_preserves_at_least_three_quarters_of_outbound_pool() {
        let budget = WireGuardTcpBufferBudget::new(MIN_WIREGUARD_TCP_BUFFER_BUDGET_BYTES);
        assert_eq!(budget.max_outbound_streams(), 96);
        assert_eq!(budget.guaranteed_inbound_streams(), 64);
        assert_eq!(budget.inbound_borrow_cap_bytes(), 6 * BYTES_PER_MIB);
        assert_eq!(budget.max_inbound_streams(), 112);

        // 1. Exhaust dedicated inbound reserve (64 streams) and full 25% borrow cap (48 streams).
        let mut reserve_permits = Vec::with_capacity(64);
        for _ in 0..64 {
            reserve_permits.push(budget.try_acquire_inbound().unwrap());
        }
        assert_eq!(budget.inbound_available_permits(), 0);
        assert_eq!(budget.inbound_borrow_available_permits(), 6 * 1024);

        let mut borrowed_permits = Vec::with_capacity(48);
        for _ in 0..48 {
            borrowed_permits.push(budget.try_acquire_inbound().unwrap());
        }
        assert_eq!(budget.inbound_borrow_available_permits(), 0);
        assert_eq!(budget.outbound_available_permits(), 18 * 1024);

        // Next inbound accept must be rejected even though 75% of the outbound pool is idle.
        assert!(
            budget.try_acquire_inbound().is_err(),
            "inbound must not borrow beyond the 25% borrow cap"
        );

        // Outbound can STILL immediately acquire at least 75% (72 of 96 streams) of its pool.
        let mut outbound_permits = Vec::with_capacity(72);
        for _ in 0..72 {
            outbound_permits.push(
                budget
                    .try_acquire_outbound()
                    .expect("outbound must retain at least 75% of its pool capacity"),
            );
        }
        assert_eq!(budget.outbound_available_permits(), 0);
        assert!(budget.try_acquire_outbound().is_err());

        // Dropping one borrowed inbound stream releases both its outbound and borrow-cap permits.
        borrowed_permits.pop();
        assert_eq!(budget.inbound_borrow_available_permits(), 128);
        assert_eq!(budget.outbound_available_permits(), 128);
        let reborrowed = budget.try_acquire_inbound().unwrap();
        assert_eq!(budget.inbound_borrow_available_permits(), 0);
        assert_eq!(budget.outbound_available_permits(), 0);

        drop(reborrowed);
        drop(outbound_permits);
        drop(borrowed_permits);
        drop(reserve_permits);
        assert_eq!(budget.inbound_available_permits(), 8 * 1024);
        assert_eq!(budget.inbound_borrow_available_permits(), 6 * 1024);
        assert_eq!(budget.outbound_available_permits(), 24 * 1024);

        // When outbound is full and reserve is full, failed inbound borrow must not leak borrow_cap.
        let mut all_outbound = (0..96)
            .map(|_| budget.try_acquire_outbound().unwrap())
            .collect::<Vec<_>>();
        let mut all_reserve = (0..64)
            .map(|_| budget.try_acquire_inbound().unwrap())
            .collect::<Vec<_>>();
        assert!(budget.try_acquire_inbound().is_err());
        assert_eq!(
            budget.inbound_borrow_available_permits(),
            6 * 1024,
            "failed borrow against saturated outbound must release borrow cap permit immediately"
        );
        all_outbound.clear();
        all_reserve.clear();

        // Outbound pool smaller than `4 * 2 * inbound_tcp_buffer_size` yields a zero borrow cap.
        let tiny_outbound = WireGuardTcpBufferBudget::with_split_budgets(
            3 * 2 * COMPACT_INBOUND_TCP_BUFFER_SIZE,
            2 * 2 * COMPACT_INBOUND_TCP_BUFFER_SIZE,
        );
        assert_eq!(tiny_outbound.inbound_borrow_cap_bytes(), 0);
        assert_eq!(tiny_outbound.max_inbound_streams(), 2);
        let r1 = tiny_outbound.try_acquire_inbound().unwrap();
        let r2 = tiny_outbound.try_acquire_inbound().unwrap();
        assert!(tiny_outbound.try_acquire_inbound().is_err());
        assert_eq!(tiny_outbound.outbound_available_permits(), 3 * 128);
        drop(r1);
        drop(r2);
    }

    #[tokio::test(start_paused = true)]
    async fn inbound_try_acquire_borrows_from_outbound_and_never_starves_under_outbound_waiters() {
        tokio::time::timeout(Duration::from_secs(5), async {
            // Room for 4 compact outbound streams (1024 KiB, 25% borrow cap = 256 KiB = 2 inbound
            // streams) and 2 compact inbound reserve streams (256 KiB).
            let budget = WireGuardTcpBufferBudget::with_split_budgets(
                4 * 2 * COMPACT_OUTBOUND_TCP_BUFFER_SIZE,
                2 * 2 * COMPACT_INBOUND_TCP_BUFFER_SIZE,
            );
            assert_eq!(budget.outbound_available_permits(), 1024);
            assert_eq!(budget.inbound_available_permits(), 256);
            assert_eq!(budget.inbound_borrow_available_permits(), 256);

            // 1. Fill dedicated inbound reserve first (2 x 128 permits).
            let reserve_1 = budget.try_acquire_inbound().unwrap();
            let reserve_2 = budget.try_acquire_inbound().unwrap();
            assert_eq!(budget.inbound_available_permits(), 0);
            assert_eq!(budget.outbound_available_permits(), 1024);
            assert_eq!(budget.inbound_borrow_available_permits(), 256);

            // 2. With reserve full, inbound opportunistically borrows from outbound up to its
            //    25% borrow cap (2 x 128 permits) without blocking.
            let borrowed_1 = budget
                .try_acquire_inbound()
                .expect("inbound must opportunistically borrow from spare outbound pool");
            assert_eq!(budget.inbound_available_permits(), 0);
            assert_eq!(budget.outbound_available_permits(), 896);
            assert_eq!(budget.inbound_borrow_available_permits(), 128);

            let borrowed_2 = budget.try_acquire_inbound().unwrap();
            assert_eq!(budget.outbound_available_permits(), 768);
            assert_eq!(budget.inbound_borrow_available_permits(), 0);

            // Borrow cap is exhausted even while 75% of outbound remains free.
            assert!(
                budget.try_acquire_inbound().is_err(),
                "inbound must fail cleanly once borrow cap is exhausted"
            );

            // Outbound can still claim all 3 remaining 256-permit slots (75% of pool).
            let outbound_1 = budget.try_acquire_outbound().unwrap();
            let outbound_2 = budget.try_acquire_outbound().unwrap();
            let outbound_3 = budget.try_acquire_outbound().unwrap();
            assert_eq!(budget.outbound_available_permits(), 0);
            assert!(budget.try_acquire_inbound().is_err());

            // Dropping borrowed permits while an outbound waiter is queued unblocks the waiter
            // once enough permits return to the outbound semaphore.
            let borrow_wait_budget = budget.clone();
            let waiting_on_borrow = tokio::spawn(async move {
                borrow_wait_budget
                    .acquire_outbound(tokio::time::Instant::now() + Duration::from_secs(2))
                    .await
            });
            tokio::time::sleep(Duration::from_millis(30)).await;
            assert!(!waiting_on_borrow.is_finished());

            drop(borrowed_1);
            assert_eq!(budget.inbound_available_permits(), 0);
            assert_eq!(budget.inbound_borrow_available_permits(), 128);
            tokio::time::sleep(Duration::from_millis(20)).await;
            assert!(
                !waiting_on_borrow.is_finished(),
                "returning 128 permits must not unblock a 256-permit outbound waiter yet"
            );

            drop(borrowed_2);
            let outbound_after_borrow = waiting_on_borrow
                .await
                .unwrap()
                .expect("returning both borrowed inbound permits must unblock the outbound waiter");
            assert_eq!(budget.inbound_available_permits(), 0);
            assert_eq!(budget.inbound_borrow_available_permits(), 256);
            assert_eq!(budget.outbound_available_permits(), 0);
            drop(outbound_after_borrow);
            assert_eq!(budget.outbound_available_permits(), 256);

            // Release reserve before testing outbound FIFO waiter isolation.
            drop(reserve_1);
            drop(reserve_2);
            assert_eq!(budget.inbound_available_permits(), 256);

            // 3. Saturate outbound and queue an outbound FIFO waiter.
            let outbound_4 = budget.try_acquire_outbound().unwrap();
            assert_eq!(budget.outbound_available_permits(), 0);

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
                "inbound must fail once reserve is full and outbound is saturated"
            );
            assert_eq!(budget.inbound_borrow_available_permits(), 256);

            // Releasing an inbound reserve permit frees inbound capacity without waking outbound waiter.
            drop(inbound_1);
            assert_eq!(budget.inbound_available_permits(), 128);
            assert!(!queued_outbound.is_finished());
            let inbound_3 = budget.try_acquire_inbound().unwrap();
            assert_eq!(budget.inbound_available_permits(), 0);

            // Releasing an outbound permit immediately unblocks the queued outbound waiter.
            drop(outbound_1);
            let outbound_5 = queued_outbound
                .await
                .unwrap()
                .expect("queued outbound waiter must succeed once an outbound permit drops");
            assert_eq!(budget.outbound_available_permits(), 0);

            drop(outbound_2);
            drop(outbound_3);
            drop(outbound_4);
            drop(outbound_5);
            drop(inbound_2);
            drop(inbound_3);
            assert_eq!(budget.outbound_available_permits(), 1024);
            assert_eq!(budget.inbound_available_permits(), 256);
            assert_eq!(budget.inbound_borrow_available_permits(), 256);
        })
        .await
        .unwrap();
    }
}
