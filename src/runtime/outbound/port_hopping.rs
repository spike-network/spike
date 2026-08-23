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
use std::time::{Duration, Instant};

const DEFAULT_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PortHoppingConfig {
    ports: Arc<[u16]>,
    interval: Duration,
}

impl PortHoppingConfig {
    pub(crate) fn parse(value: &str, interval: Option<&str>) -> Result<Self> {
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
                for port in start.min(end)..=start.max(end) {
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

    pub(crate) fn schedule(&self) -> PortHoppingSchedule {
        PortHoppingSchedule {
            ports: Arc::clone(&self.ports),
            interval: self.interval,
            epoch: PortHoppingEpoch::Started(Instant::now()),
            initial_index: rand::rng().random_range(0..self.ports.len()),
        }
    }

    pub(crate) fn paused_schedule(&self) -> PortHoppingSchedule {
        PortHoppingSchedule {
            ports: Arc::clone(&self.ports),
            interval: self.interval,
            epoch: PortHoppingEpoch::Paused(Arc::new(OnceLock::new())),
            initial_index: rand::rng().random_range(0..self.ports.len()),
        }
    }

    #[cfg(test)]
    pub(crate) fn ports(&self) -> &[u16] {
        &self.ports
    }

    #[cfg(test)]
    pub(crate) fn interval(&self) -> Duration {
        self.interval
    }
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
pub(crate) struct PortHoppingSchedule {
    ports: Arc<[u16]>,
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
    pub(crate) fn activate(&self) {
        if let PortHoppingEpoch::Paused(activated_at) = &self.epoch {
            let _ = activated_at.set(Instant::now());
        }
    }

    pub(crate) fn current_port(&self) -> u16 {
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
        self.ports.contains(&port)
    }
}

/// Rewrites Quinn's stable peer address to a periodically rotating UDP port.
/// Incoming metadata is mapped back to the stable peer so Quinn sees one path.
pub(crate) struct PortHoppingUdp {
    inner: Arc<dyn AsyncUdpSocket>,
    peer: SocketAddr,
    schedule: PortHoppingSchedule,
}

impl PortHoppingUdp {
    pub(crate) fn wrap(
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

    #[test]
    fn schedule_rotates_from_its_initial_port() {
        let config = PortHoppingConfig::parse("1000;2000;3000", Some("10")).unwrap();
        let schedule = PortHoppingSchedule {
            ports: Arc::clone(&config.ports),
            interval: config.interval,
            epoch: PortHoppingEpoch::Started(Instant::now()),
            initial_index: 1,
        };
        assert_eq!(schedule.port_at(Duration::ZERO), 2000);
        assert_eq!(schedule.port_at(Duration::from_secs(10)), 3000);
        assert_eq!(schedule.port_at(Duration::from_secs(20)), 1000);
    }

    #[test]
    fn paused_schedule_keeps_its_initial_port_until_activation() {
        let config = PortHoppingConfig::parse("1000;2000", Some("1")).unwrap();
        let schedule = config.paused_schedule();
        let initial = schedule.current_port();
        assert_eq!(schedule.current_port(), initial);
        let PortHoppingEpoch::Paused(activated_at) = &schedule.epoch else {
            panic!("paused schedule used an immediate epoch");
        };
        assert!(activated_at.get().is_none());

        schedule.activate();
        assert!(activated_at.get().is_some());
        assert_eq!(schedule.current_port(), initial);
    }

    #[test]
    fn regular_schedule_uses_an_immediate_epoch() {
        let config = PortHoppingConfig::parse("1000;2000", Some("1")).unwrap();
        let schedule = config.schedule();
        assert!(matches!(schedule.epoch, PortHoppingEpoch::Started(_)));
    }
}
