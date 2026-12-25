//! Surge-style QUIC port hopping shared by Hysteria2 and TUIC.

use anyhow::{Context, Result, bail};
use quinn::{AsyncUdpSocket, UdpPoller};
use rand::RngExt;
use std::collections::HashSet;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::time::Instant;

const DEFAULT_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PortHoppingConfig {
    ports: Arc<[u16]>,
    interval: Duration,
}

impl PortHoppingConfig {
    pub fn parse(value: &str, interval: Option<&str>) -> Result<Self> {
        let mut ports = Vec::new();
        let mut seen = HashSet::new();
        for item in value
            .split(';')
            .map(str::trim)
            .filter(|item| !item.is_empty())
        {
            if let Some((start, end)) = item.split_once('-') {
                let start = parse_port(start)?;
                let end = parse_port(end)?;
                let (lo, hi) = (start.min(end), start.max(end));
                for port in lo..=hi {
                    if seen.insert(port) {
                        ports.push(port);
                    }
                }
            } else {
                let port = parse_port(item)?;
                if seen.insert(port) {
                    ports.push(port);
                }
            }
        }
        if ports.is_empty() {
            bail!("port-hopping requires at least one port");
        }
        let interval = match interval {
            Some(value) => {
                let seconds = value
                    .trim()
                    .parse::<u64>()
                    .with_context(|| format!("invalid port-hopping-interval `{value}`"))?;
                if seconds == 0 {
                    bail!("port-hopping-interval must be greater than zero");
                }
                Duration::from_secs(seconds)
            }
            None => DEFAULT_INTERVAL,
        };
        Ok(Self {
            ports: ports.into(),
            interval,
        })
    }

    pub fn schedule(&self) -> PortHoppingSchedule {
        PortHoppingSchedule {
            ports: Arc::clone(&self.ports),
            ranges: merge_ports_to_ranges(&self.ports),
            interval: self.interval,
            epoch: PortHoppingEpoch::Started(Instant::now()),
            initial_index: rand::rng().random_range(0..self.ports.len()),
        }
    }

    pub fn paused_schedule(&self) -> PortHoppingSchedule {
        PortHoppingSchedule {
            ports: Arc::clone(&self.ports),
            ranges: merge_ports_to_ranges(&self.ports),
            interval: self.interval,
            epoch: PortHoppingEpoch::Paused(Arc::new(OnceLock::new())),
            initial_index: rand::rng().random_range(0..self.ports.len()),
        }
    }

    pub fn ports(&self) -> &[u16] {
        &self.ports
    }

    pub fn interval(&self) -> Duration {
        self.interval
    }
}

fn merge_ports_to_ranges(ports: &[u16]) -> Arc<[(u16, u16)]> {
    let mut sorted = ports.to_vec();
    sorted.sort_unstable();
    let mut merged: Vec<(u16, u16)> = Vec::new();
    for port in sorted {
        if let Some(last) = merged.last_mut()
            && port <= last.1.saturating_add(1)
        {
            last.1 = last.1.max(port);
        } else {
            merged.push((port, port));
        }
    }
    merged.into()
}

fn parse_port(value: &str) -> Result<u16> {
    let port = value
        .trim()
        .parse::<u16>()
        .with_context(|| format!("invalid port-hopping port `{value}`"))?;
    if port == 0 {
        bail!("port-hopping port must be greater than zero");
    }
    Ok(port)
}

#[derive(Debug, Clone)]
pub struct PortHoppingSchedule {
    ports: Arc<[u16]>,
    ranges: Arc<[(u16, u16)]>,
    interval: Duration,
    epoch: PortHoppingEpoch,
    initial_index: usize,
}

#[derive(Debug, Clone)]
enum PortHoppingEpoch {
    Started(Instant),
    Paused(Arc<OnceLock<Instant>>),
}

impl PortHoppingSchedule {
    pub fn activate(&self) {
        if let PortHoppingEpoch::Paused(activated_at) = &self.epoch {
            let _ = activated_at.set(Instant::now());
        }
    }

    pub fn current_port(&self) -> u16 {
        let elapsed = match &self.epoch {
            PortHoppingEpoch::Started(started) => started.elapsed(),
            PortHoppingEpoch::Paused(activated_at) => activated_at
                .get()
                .map(Instant::elapsed)
                .unwrap_or(Duration::ZERO),
        };
        self.port_at(elapsed)
    }

    fn port_at(&self, elapsed: Duration) -> u16 {
        let interval_nanos = self.interval.as_nanos();
        let rotations = elapsed.as_nanos() / interval_nanos;
        let index = (self.initial_index + rotations as usize) % self.ports.len();
        self.ports[index]
    }

    fn contains(&self, port: u16) -> bool {
        self.ranges
            .binary_search_by(|&(start, end)| {
                if port < start {
                    std::cmp::Ordering::Greater
                } else if port > end {
                    std::cmp::Ordering::Less
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .is_ok()
    }
}

/// Rewrites Quinn's stable peer address to a periodically rotating UDP port.
/// Incoming metadata is mapped back to the stable peer so Quinn sees one path.
pub struct PortHoppingUdp {
    inner: Arc<dyn AsyncUdpSocket>,
    peer: SocketAddr,
    schedule: PortHoppingSchedule,
}

impl PortHoppingUdp {
    pub fn wrap(
        inner: Arc<dyn AsyncUdpSocket>,
        peer: SocketAddr,
        schedule: Option<PortHoppingSchedule>,
    ) -> Arc<dyn AsyncUdpSocket> {
        match schedule {
            Some(schedule) => Arc::new(Self {
                inner,
                peer,
                schedule,
            }),
            None => inner,
        }
    }
}

impl std::fmt::Debug for PortHoppingUdp {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PortHoppingUdp")
            .field("peer", &self.peer)
            .field("schedule", &self.schedule)
            .finish()
    }
}

impl AsyncUdpSocket for PortHoppingUdp {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit<'_>) -> io::Result<()> {
        let mut destination = transmit.destination;
        if destination == self.peer {
            destination.set_port(self.schedule.current_port());
        }
        self.inner.try_send(&quinn::udp::Transmit {
            destination,
            ecn: transmit.ecn,
            contents: transmit.contents,
            segment_size: transmit.segment_size,
            src_ip: transmit.src_ip,
        })
    }

    fn poll_recv(
        &self,
        cx: &mut TaskContext<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        match self.inner.poll_recv(cx, bufs, meta) {
            Poll::Ready(Ok(count)) => {
                for item in &mut meta[..count] {
                    if item.addr.ip() == self.peer.ip() && self.schedule.contains(item.addr.port())
                    {
                        item.addr = self.peer;
                    }
                }
                Poll::Ready(Ok(count))
            }
            other => other,
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_explicit_ports_ranges_and_interval() {
        let config = PortHoppingConfig::parse("1234; 5000-5002; 1234", Some("15")).unwrap();
        assert_eq!(config.ports(), &[1234, 5000, 5001, 5002]);
        assert_eq!(config.interval, Duration::from_secs(15));
    }

    #[tokio::test(start_paused = true)]
    async fn schedule_rotates_from_its_initial_port() {
        let config = PortHoppingConfig::parse("1000;2000;3000", Some("10")).unwrap();
        let schedule = PortHoppingSchedule {
            ports: Arc::clone(&config.ports),
            ranges: merge_ports_to_ranges(&config.ports),
            interval: config.interval,
            epoch: PortHoppingEpoch::Started(Instant::now()),
            initial_index: 1,
        };
        assert_eq!(schedule.current_port(), 2000);
        tokio::time::advance(Duration::from_secs(10)).await;
        assert_eq!(schedule.current_port(), 3000);
        tokio::time::advance(Duration::from_secs(10)).await;
        assert_eq!(schedule.current_port(), 1000);
    }

    #[tokio::test(start_paused = true)]
    async fn paused_schedule_keeps_its_initial_port_until_activation() {
        let config = PortHoppingConfig::parse("1000;2000", Some("1")).unwrap();
        let schedule = config.paused_schedule();
        let initial = schedule.current_port();
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(schedule.current_port(), initial);
        let PortHoppingEpoch::Paused(activated_at) = &schedule.epoch else {
            panic!("paused schedule used an immediate epoch");
        };
        assert!(activated_at.get().is_none());

        schedule.activate();
        assert!(activated_at.get().is_some());
        assert_eq!(schedule.current_port(), initial);
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_ne!(schedule.current_port(), initial);
    }

    #[test]
    fn regular_schedule_uses_an_immediate_epoch() {
        let config = PortHoppingConfig::parse("1000;2000", Some("1")).unwrap();
        let schedule = config.schedule();
        assert!(matches!(schedule.epoch, PortHoppingEpoch::Started(_)));
    }

    #[test]
    fn contains_handles_boundary_ports_including_1_and_65535() {
        let endpoints = PortHoppingConfig::parse("1; 65535", None).unwrap();
        let schedule = endpoints.schedule();
        assert_eq!(schedule.ranges.as_ref(), &[(1, 1), (65535, 65535)]);
        assert!(!schedule.contains(0));
        assert!(schedule.contains(1));
        assert!(!schedule.contains(2));
        assert!(!schedule.contains(65534));
        assert!(schedule.contains(65535));

        let adjacent_max = PortHoppingConfig::parse("65530-65535; 65535; 65534", None).unwrap();
        let schedule = adjacent_max.schedule();
        assert_eq!(schedule.ranges.as_ref(), &[(65530, 65535)]);
        assert!(!schedule.contains(65529));
        for port in 65530..=65535 {
            assert!(schedule.contains(port), "expected port {port}");
        }

        let full = PortHoppingConfig::parse("1-65535", None).unwrap();
        let schedule = full.schedule();
        assert_eq!(schedule.ranges.as_ref(), &[(1, 65535)]);
        assert!(!schedule.contains(0));
        assert!(schedule.contains(1));
        assert!(schedule.contains(32768));
        assert!(schedule.contains(65535));
    }

    #[test]
    fn contains_handles_multi_range_and_non_members() {
        let config =
            PortHoppingConfig::parse("5000-5005; 100; 200-202; 1002-1000; 9000", None).unwrap();
        let schedule = config.schedule();
        assert_eq!(
            schedule.ranges.as_ref(),
            &[
                (100, 100),
                (200, 202),
                (1000, 1002),
                (5000, 5005),
                (9000, 9000),
            ]
        );
        let expected: HashSet<u16> = config.ports().iter().copied().collect();
        for port in 0..=u16::MAX {
            assert_eq!(
                schedule.contains(port),
                expected.contains(&port),
                "membership mismatch at port {port}"
            );
        }
    }

    #[test]
    fn contains_merges_overlapping_and_adjacent_ranges() {
        let config = PortHoppingConfig::parse(
            "100-120; 110-130; 131-140; 115-118; 105; 205-210; 200-205",
            None,
        )
        .unwrap();
        let schedule = config.schedule();
        assert_eq!(schedule.ranges.as_ref(), &[(100, 140), (200, 210)]);
        assert!(!schedule.contains(99));
        assert!(schedule.contains(100));
        assert!(schedule.contains(130));
        assert!(schedule.contains(131));
        assert!(schedule.contains(140));
        assert!(!schedule.contains(141));
        assert!(!schedule.contains(199));
        assert!(schedule.contains(200));
        assert!(schedule.contains(205));
        assert!(schedule.contains(210));
        assert!(!schedule.contains(211));

        let expected: HashSet<u16> = config.ports().iter().copied().collect();
        for port in 0..=u16::MAX {
            assert_eq!(
                schedule.contains(port),
                expected.contains(&port),
                "membership mismatch at port {port}"
            );
        }
    }

    #[test]
    fn contains_handles_large_contiguous_range_in_single_interval() {
        let config = PortHoppingConfig::parse("20000-50000", None).unwrap();
        let schedule = config.schedule();
        assert_eq!(schedule.ranges.as_ref(), &[(20000, 50000)]);
        assert!(!schedule.contains(0));
        assert!(!schedule.contains(19999));
        assert!(schedule.contains(20000));
        assert!(schedule.contains(35000));
        assert!(schedule.contains(50000));
        assert!(!schedule.contains(50001));
    }
}
