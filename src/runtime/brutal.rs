//! Hysteria-style Brutal congestion controller for quinn.
//!
//! Fixed-rate BDP window: `cwnd = max(2*MTU, bps/8 * RTT * gain)`.
//! Does not back off aggressively on loss; reports pacing_rate for quinn.

use quinn::congestion::{Controller, ControllerFactory, ControllerMetrics};
use quinn_proto::RttEstimator;
use std::any::Any;
use std::sync::Arc;
use std::time::{Duration, Instant};

const GAIN: f64 = 1.5;
const MIN_RTT: Duration = Duration::from_millis(10);

/// Factory holding target bandwidth in **bits per second**.
#[derive(Debug, Clone)]
pub struct BrutalFactory {
    pub bps: u64,
}

impl ControllerFactory for BrutalFactory {
    fn build(self: Arc<Self>, _now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(Brutal::new(self.bps, current_mtu))
    }
}

#[derive(Debug, Clone)]
struct Brutal {
    bps: u64,
    mtu: u64,
    window: u64,
    srtt: Duration,
    acked: u64,
    lost: u64,
}

impl Brutal {
    fn new(bps: u64, mtu: u16) -> Self {
        let mtu = mtu.max(1200) as u64;
        let mut s = Self {
            bps: bps.max(64_000), // floor 64 kbps
            mtu,
            window: mtu * 10,
            srtt: Duration::from_millis(100),
            acked: 0,
            lost: 0,
        };
        s.recompute();
        s
    }

    fn recompute(&mut self) {
        let rtt = self.srtt.max(MIN_RTT).as_secs_f64();
        let ack_rate = if self.acked + self.lost > 50 {
            let r = self.acked as f64 / (self.acked + self.lost) as f64;
            r.max(0.8)
        } else {
            1.0
        };
        // bytes = bps/8 * rtt * gain / ack_rate
        let bytes = (self.bps as f64 / 8.0) * rtt * GAIN / ack_rate;
        self.window = (bytes as u64).max(self.mtu * 2);
    }
}

impl Controller for Brutal {
    fn on_ack(
        &mut self,
        _now: Instant,
        sent: Instant,
        bytes: u64,
        _app_limited: bool,
        rtt: &RttEstimator,
    ) {
        // Use latest RTT sample from estimator
        let sample = rtt.get();
        if sample > Duration::ZERO {
            // EWMA
            let alpha = 0.125;
            let srtt_ns =
                self.srtt.as_nanos() as f64 * (1.0 - alpha) + sample.as_nanos() as f64 * alpha;
            self.srtt = Duration::from_nanos(srtt_ns as u64);
        }
        let _ = sent;
        self.acked = self.acked.saturating_add(bytes);
        self.recompute();
    }

    fn on_congestion_event(
        &mut self,
        _now: Instant,
        _sent: Instant,
        _is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.lost = self.lost.saturating_add(lost_bytes.max(1));
        // Mild reduction only on massive loss; Brutal keeps pushing
        if lost_bytes > self.window / 2 {
            self.window = (self.window * 9 / 10).max(self.mtu * 2);
        }
        self.recompute();
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = new_mtu.max(1200) as u64;
        self.recompute();
    }

    fn window(&self) -> u64 {
        self.window
    }

    fn metrics(&self) -> ControllerMetrics {
        let mut m = ControllerMetrics::default();
        m.congestion_window = self.window;
        m.pacing_rate = Some(self.bps);
        m
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.window
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

/// Parse Surge bandwidth values such as `100`, `100mbps`, `50m`, or `10gbps`.
/// A bare number is expressed in Mbps by the Surge proxy-policy contract.
/// Returns **bits per second**.
pub fn parse_bandwidth_bps(s: &str) -> Option<u64> {
    let t = s.trim().to_ascii_lowercase().replace(' ', "");
    if t.is_empty() {
        return None;
    }
    // Surge documents bare Hysteria2 bandwidth values in Mbps.
    if let Ok(n) = t.parse::<u64>() {
        return n.checked_mul(1_000_000);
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
    let n: f64 = num.parse().ok()?;
    Some((n * mul as f64) as u64)
}

/// Convert bps → bytes/s for Hysteria-CC-RX header.
pub fn bps_to_bytes_per_sec(bps: u64) -> u64 {
    bps / 8
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_mbps() {
        assert_eq!(parse_bandwidth_bps("100"), Some(100_000_000));
        assert_eq!(parse_bandwidth_bps("100mbps"), Some(100_000_000));
        assert_eq!(parse_bandwidth_bps("100 Mbps"), Some(100_000_000));
        assert_eq!(parse_bandwidth_bps("50m"), Some(50_000_000));
        assert_eq!(parse_bandwidth_bps("1gbps"), Some(1_000_000_000));
    }
}
