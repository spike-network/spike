//! Hysteria2-style Brutal congestion controller for quinn.
//!
//! Computes a congestion window that matches the target send rate under Quinn's
//! 1.25x token-bucket pacer, compensating for observed packet loss over a
//! 5-bucket x 1-second sliding window.

use quinn::congestion::{Controller, ControllerFactory, ControllerMetrics};
use quinn_proto::RttEstimator;
use std::any::Any;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Minimum Brutal target rate in bits per second (64 kbps).
pub const MIN_BPS: u64 = 64_000;
/// Quinn's `Pacer` refills tokens at `1.25 * window / srtt`.
const PACER_GAIN: f64 = 1.25;
/// Number of 1-second buckets in the loss-tracking sliding window.
const SLOT_COUNT: usize = 5;
/// Minimum acknowledged + lost packets in the sliding window before applying
/// loss compensation.
const MIN_SAMPLE_PACKETS: u64 = 50;
/// Floor for the observed ack ratio (`acked / (acked + lost)`), capping loss
/// compensation at 5x.
const MIN_ACK_RATE: f64 = 0.2;
/// Minimum congestion window in MTU-sized packets.
const MIN_CWND_PACKETS: u64 = 4;
/// Upper bound on congestion window (256 MiB), staying well below Quinn's
/// `u32::MAX` pacer-disable threshold.
const MAX_CWND: u64 = 256 * 1024 * 1024;
/// Initial RTT assumed before the first ACK arrives.
const DEFAULT_INITIAL_RTT: Duration = Duration::from_millis(100);
/// Tiny non-zero fallback used only if `RttEstimator::get()` is zero.
const ZERO_RTT_FALLBACK: Duration = Duration::from_millis(1);

fn clamp_bps(bps: u64) -> u64 {
    bps.max(MIN_BPS)
}

/// Factory holding target bandwidth in **bits per second**, backed by a shared
/// atomic so post-handshake negotiation (e.g. `Hysteria-CC-RX`) can dynamically
/// clamp the live controller rate.
#[derive(Debug, Clone)]
pub struct BrutalFactory {
    target_bps: Arc<AtomicU64>,
}

impl BrutalFactory {
    /// Create a factory initialized to `bps` bits per second.
    pub fn new(bps: u64) -> Self {
        Self {
            target_bps: Arc::new(AtomicU64::new(clamp_bps(bps))),
        }
    }

    /// Create a factory backed by an externally shared target-rate atomic.
    pub fn with_shared_rate(target_bps: Arc<AtomicU64>) -> Self {
        Self { target_bps }
    }

    /// Return a handle to the shared target bandwidth (bits per second).
    pub fn target_bps_handle(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.target_bps)
    }
}

impl ControllerFactory for BrutalFactory {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(Brutal::new(Arc::clone(&self.target_bps), now, current_mtu))
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct Slot {
    timestamp_secs: Option<u64>,
    acked_packets: u64,
    lost_packets: u64,
}

#[derive(Debug, Clone)]
struct Brutal {
    target_bps: Arc<AtomicU64>,
    cached_bps: u64,
    mtu: u64,
    window: u64,
    rtt: Duration,
    ack_rate: f64,
    start: Instant,
    slots: [Slot; SLOT_COUNT],
}

impl Brutal {
    fn new(target_bps: Arc<AtomicU64>, now: Instant, mtu: u16) -> Self {
        let mtu = u64::from(mtu.max(1200));
        let bps = clamp_bps(target_bps.load(Ordering::Relaxed));
        let mut controller = Self {
            target_bps,
            cached_bps: bps,
            mtu,
            window: mtu * MIN_CWND_PACKETS,
            rtt: DEFAULT_INITIAL_RTT,
            ack_rate: 1.0,
            start: now,
            slots: [Slot::default(); SLOT_COUNT],
        };
        controller.recompute();
        controller
    }

    fn current_bps(&self) -> u64 {
        clamp_bps(self.target_bps.load(Ordering::Relaxed))
    }

    fn slot_index_and_ts(&self, now: Instant) -> (usize, u64) {
        let ts = now.saturating_duration_since(self.start).as_secs();
        ((ts as usize) % SLOT_COUNT, ts)
    }

    fn slot_mut(&mut self, now: Instant) -> &mut Slot {
        let (idx, ts) = self.slot_index_and_ts(now);
        let slot = &mut self.slots[idx];
        if slot.timestamp_secs != Some(ts) {
            *slot = Slot {
                timestamp_secs: Some(ts),
                acked_packets: 0,
                lost_packets: 0,
            };
        }
        slot
    }

    fn record_ack(&mut self, now: Instant, packets: u64) {
        let slot = self.slot_mut(now);
        slot.acked_packets = slot.acked_packets.saturating_add(packets);
    }

    fn record_loss(&mut self, now: Instant, packets: u64) {
        let slot = self.slot_mut(now);
        slot.lost_packets = slot.lost_packets.saturating_add(packets);
    }

    fn update_ack_rate(&mut self, now: Instant) {
        let now_ts = now.saturating_duration_since(self.start).as_secs();
        let mut acked = 0u64;
        let mut lost = 0u64;
        for slot in &self.slots {
            if let Some(ts) = slot.timestamp_secs
                && ts <= now_ts
                && now_ts - ts < SLOT_COUNT as u64
            {
                acked = acked.saturating_add(slot.acked_packets);
                lost = lost.saturating_add(slot.lost_packets);
            }
        }
        let total = acked.saturating_add(lost);
        self.ack_rate = if total >= MIN_SAMPLE_PACKETS {
            (acked as f64 / total as f64).clamp(MIN_ACK_RATE, 1.0)
        } else {
            1.0
        };
    }

    fn compute_window(&self, bps: u64) -> u64 {
        let rtt_secs = if self.rtt.is_zero() {
            ZERO_RTT_FALLBACK.as_secs_f64()
        } else {
            self.rtt.as_secs_f64()
        };
        // Quinn paces at `1.25 * cwnd / rtt`, so divide by `PACER_GAIN` to keep
        // the effective send rate aligned with `(bps / 8) / ack_rate`.
        let bytes = (bps as f64 / 8.0) * rtt_secs / (self.ack_rate * PACER_GAIN);
        let min_cwnd = self.mtu.saturating_mul(MIN_CWND_PACKETS);
        if !bytes.is_finite() || bytes <= min_cwnd as f64 {
            min_cwnd
        } else if bytes >= MAX_CWND as f64 {
            MAX_CWND
        } else {
            (bytes.round() as u64).clamp(min_cwnd, MAX_CWND)
        }
    }

    fn recompute(&mut self) {
        let bps = self.current_bps();
        self.cached_bps = bps;
        self.window = self.compute_window(bps);
    }

    fn on_ack_sample(&mut self, now: Instant, sample_rtt: Duration) {
        if !sample_rtt.is_zero() {
            self.rtt = sample_rtt;
        }
        self.record_ack(now, 1);
        self.update_ack_rate(now);
        self.recompute();
    }
}

impl Controller for Brutal {
    fn on_ack(
        &mut self,
        now: Instant,
        _sent: Instant,
        _bytes: u64,
        _app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.on_ack_sample(now, rtt.get());
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        _sent: Instant,
        _is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        if lost_bytes == 0 {
            return;
        }
        let lost_packets = lost_bytes.div_ceil(self.mtu);
        self.record_loss(now, lost_packets);
        self.update_ack_rate(now);
        self.recompute();
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = u64::from(new_mtu.max(1200));
        self.recompute();
    }

    fn window(&self) -> u64 {
        let bps = self.current_bps();
        if bps == self.cached_bps {
            self.window
        } else {
            self.compute_window(bps)
        }
    }

    fn metrics(&self) -> ControllerMetrics {
        let bps = self.current_bps();
        let mut m = ControllerMetrics::default();
        m.congestion_window = if bps == self.cached_bps {
            self.window
        } else {
            self.compute_window(bps)
        };
        let wire_bps = (bps as f64 / self.ack_rate).min(u64::MAX as f64);
        m.pacing_rate = Some(wire_bps as u64);
        m
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.window()
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

/// Parse bandwidth values such as `100`, `100mbps`, `50m`, or `10gbps`.
/// A bare positive integer is expressed in Mbps.
/// Rejects zero, negative, non-finite, sub-1-bps, and overflowing values.
/// Returns **bits per second**.
pub fn parse_bandwidth_bps(s: &str) -> Option<u64> {
    let t = s.trim().to_ascii_lowercase().replace(' ', "");
    if t.is_empty() {
        return None;
    }
    if let Ok(n) = t.parse::<u64>() {
        return (n > 0).then(|| n.checked_mul(1_000_000)).flatten();
    }
    let (num, mul) = if let Some(rest) = t.strip_suffix("gbps").or_else(|| t.strip_suffix("gb")) {
        (rest, 1_000_000_000u64)
    } else if let Some(rest) = t.strip_suffix("mbps").or_else(|| t.strip_suffix("mb")) {
        (rest, 1_000_000)
    } else if let Some(rest) = t.strip_suffix("kbps").or_else(|| t.strip_suffix("kb")) {
        (rest, 1_000)
    } else if let Some(rest) = t.strip_suffix('g') {
        (rest, 1_000_000_000)
    } else if let Some(rest) = t.strip_suffix('m') {
        (rest, 1_000_000)
    } else if let Some(rest) = t.strip_suffix('k') {
        (rest, 1_000)
    } else {
        let rest = t.strip_suffix("bps").or_else(|| t.strip_suffix('b'))?;
        (rest, 1)
    };
    if num.is_empty() {
        return None;
    }
    if let Ok(int) = num.parse::<u64>() {
        return (int > 0).then(|| int.checked_mul(mul)).flatten();
    }
    let n: f64 = num.parse().ok()?;
    if !n.is_finite() || n <= 0.0 {
        return None;
    }
    let bps = n * mul as f64;
    if !bps.is_finite() || bps < 1.0 || bps >= u64::MAX as f64 {
        return None;
    }
    let value = bps as u64;
    (value > 0).then_some(value)
}

/// Convert bits/s → bytes/s for the `Hysteria-CC-RX` header.
pub fn bps_to_bytes_per_sec(bps: u64) -> u64 {
    bps / 8
}

/// Convert bytes/s from a `Hysteria-CC-RX` header → bits/s.
pub fn bytes_per_sec_to_bps(bytes_per_sec: u64) -> u64 {
    bytes_per_sec.saturating_mul(8)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_bandwidth_accepts_valid_units_and_fractional_values() {
        assert_eq!(parse_bandwidth_bps("100"), Some(100_000_000));
        assert_eq!(parse_bandwidth_bps("100mbps"), Some(100_000_000));
        assert_eq!(parse_bandwidth_bps("100 Mbps"), Some(100_000_000));
        assert_eq!(parse_bandwidth_bps("50m"), Some(50_000_000));
        assert_eq!(parse_bandwidth_bps("1gbps"), Some(1_000_000_000));
        assert_eq!(parse_bandwidth_bps("1.5gbps"), Some(1_500_000_000));
        assert_eq!(parse_bandwidth_bps("500kbps"), Some(500_000));
        assert_eq!(parse_bandwidth_bps("64k"), Some(64_000));
        assert_eq!(parse_bandwidth_bps("1024bps"), Some(1_024));
        assert_eq!(parse_bandwidth_bps("256b"), Some(256));
    }

    #[test]
    fn parse_bandwidth_rejects_non_finite_zero_negative_and_overflow() {
        for bad in [
            "",
            "   ",
            "0",
            "0mbps",
            "0.0mbps",
            "0bps",
            "-1",
            "-10mbps",
            "-0.5gbps",
            "infmbps",
            "-infmbps",
            "infinitymbps",
            "nanmbps",
            "NaNgbps",
            "mbps",
            "0.1bps",
            "18446744073709551615",
            "18446744073709551616bps",
            "99999999999999999999mbps",
            "1e30gbps",
        ] {
            assert_eq!(parse_bandwidth_bps(bad), None, "expected None for `{bad}`");
        }
    }

    #[test]
    fn cwnd_matches_target_rate_under_quinn_pacer_across_rtts() {
        let start = Instant::now();
        let target_bps = 100_000_000; // 100 Mbps = 12_500_000 B/s
        let target_bytes_per_sec = target_bps as f64 / 8.0;
        let factory = Arc::new(BrutalFactory::new(target_bps));
        let mut ctrl = Brutal::new(factory.target_bps_handle(), start, 1200);

        for rtt_ms in [1u64, 20, 100] {
            let rtt = Duration::from_millis(rtt_ms);
            ctrl.on_ack_sample(start, rtt);
            let cwnd = ctrl.window();
            let paced_bytes_per_sec = PACER_GAIN * cwnd as f64 / rtt.as_secs_f64();
            let ratio = paced_bytes_per_sec / target_bytes_per_sec;
            assert!(
                (ratio - 1.0).abs() < 0.01,
                "rtt={rtt_ms}ms cwnd={cwnd} paced={paced_bytes_per_sec} ratio={ratio}"
            );
        }

        // Zero RTT sample keeps the previous non-zero RTT rather than blowing up.
        let prev_cwnd = ctrl.window();
        ctrl.on_ack_sample(start, Duration::ZERO);
        assert_eq!(ctrl.window(), prev_cwnd);

        // Explicit zero internal RTT falls back to 1ms safely.
        ctrl.rtt = Duration::ZERO;
        ctrl.recompute();
        assert_eq!(ctrl.window(), 10_000);
    }

    #[test]
    fn sliding_window_expires_old_buckets_and_clamps_loss_compensation() {
        let start = Instant::now();
        let target_bps = 100_000_000;
        let rtt = Duration::from_millis(20); // baseline cwnd = 200_000 B
        let mut ctrl = Brutal::new(Arc::new(AtomicU64::new(target_bps)), start, 1200);

        // Fewer than 50 packets total => no loss compensation yet.
        for _ in 0..20 {
            ctrl.on_ack_sample(start, rtt);
        }
        ctrl.on_congestion_event(start, start, false, 20 * 1200);
        assert_eq!(ctrl.ack_rate, 1.0);
        assert_eq!(ctrl.window(), 200_000);

        // Reach 50% loss with >= 50 samples (30 acked + 30 lost = 60 packets).
        for _ in 0..10 {
            ctrl.on_ack_sample(start, rtt);
        }
        ctrl.on_congestion_event(start, start, false, 10 * 1200);
        assert!((ctrl.ack_rate - 0.5).abs() < 1e-9);
        assert_eq!(ctrl.window(), 400_000);

        // ECN-only congestion events (lost_bytes == 0) must not count as loss.
        ctrl.on_congestion_event(start, start, false, 0);
        assert!((ctrl.ack_rate - 0.5).abs() < 1e-9);

        // Extreme loss (95%) clamps ack_rate to MIN_ACK_RATE = 0.2 (5x cap).
        ctrl.on_congestion_event(start + Duration::from_secs(1), start, false, 600 * 1200);
        assert!((ctrl.ack_rate - MIN_ACK_RATE).abs() < 1e-9);
        assert_eq!(ctrl.window(), 1_000_000);

        // After 5 seconds pass since t=1 (at t=6), both t=0 and t=1 buckets expire
        // even though slot 0 has not been overwritten yet.
        let t6 = start + Duration::from_secs(6);
        ctrl.on_ack_sample(t6, rtt);
        assert_eq!(ctrl.ack_rate, 1.0);
        assert_eq!(ctrl.window(), 200_000);
    }

    #[test]
    fn shared_target_bps_updates_live_controller_immediately() {
        let start = Instant::now();
        let factory = Arc::new(BrutalFactory::new(200_000_000));
        let handle = factory.target_bps_handle();
        let mut ctrl = Brutal::new(Arc::clone(&handle), start, 1200);
        ctrl.on_ack_sample(start, Duration::from_millis(20));
        assert_eq!(ctrl.window(), 400_000);

        // Simulate post-handshake Hysteria-CC-RX clamping client TX to 50 Mbps.
        handle.fetch_min(50_000_000, Ordering::AcqRel);
        assert_eq!(ctrl.window(), 100_000);
        let metrics = ctrl.metrics();
        assert_eq!(metrics.congestion_window, 100_000);
        assert_eq!(metrics.pacing_rate, Some(50_000_000));

        // Subsequent ACKs preserve the clamped rate.
        ctrl.on_ack_sample(start + Duration::from_millis(20), Duration::from_millis(20));
        assert_eq!(ctrl.window(), 100_000);
    }

    #[test]
    fn mtu_floor_and_max_cwnd_bounds_hold() {
        let start = Instant::now();
        let mut low = Brutal::new(Arc::new(AtomicU64::new(MIN_BPS)), start, 1200);
        low.on_ack_sample(start, Duration::from_millis(1));
        assert_eq!(low.window(), 4 * 1200);
        low.on_mtu_update(1440);
        assert_eq!(low.window(), 4 * 1440);

        let mut high = Brutal::new(Arc::new(AtomicU64::new(u64::MAX)), start, 1200);
        high.on_ack_sample(start, Duration::from_millis(100));
        assert_eq!(high.window(), MAX_CWND);
        assert!(high.window() < u64::from(u32::MAX));
    }
}
