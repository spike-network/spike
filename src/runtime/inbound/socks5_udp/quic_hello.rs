//! Holds a SOCKS5 association's QUIC ClientHello while it arrives in several
//! Initial packets, so the MITM QUIC drop decision sees its SNI.

use super::{ParsedSocks5Datagram, UdpDestination};
use crate::runtime::http_inspect::{HttpInspectConfig, QuicHello, QuicHelloAssembler};
use crate::runtime::network::classify_udp_protocol;
use crate::runtime::udp_relay::is_quic_initial;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

const MAX_HELLOS: usize = 16;
const MAX_HOLD: Duration = Duration::from_secs(1);

/// Admitted datagrams from `QuicHelloGate::admit`.
///
/// The common single-packet fast path (non-QUIC, non-Initial QUIC, or a
/// complete 1-packet ClientHello with nothing expired) returns `Single` or
/// `Empty` with zero heap allocation for any outer `Vec`.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum QuicHelloGateOutput {
    Empty,
    Single((SocketAddr, ParsedSocks5Datagram)),
    Batch(Vec<(SocketAddr, ParsedSocks5Datagram)>),
}

impl QuicHelloGateOutput {
    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        matches!(self, Self::Empty)
    }
}

pub(super) enum QuicHelloGateIter {
    Empty,
    Single(Option<(SocketAddr, ParsedSocks5Datagram)>),
    Batch(std::vec::IntoIter<(SocketAddr, ParsedSocks5Datagram)>),
}

impl Iterator for QuicHelloGateIter {
    type Item = (SocketAddr, ParsedSocks5Datagram);

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Empty => None,
            Self::Single(item) => item.take(),
            Self::Batch(iter) => iter.next(),
        }
    }
}

impl IntoIterator for QuicHelloGateOutput {
    type Item = (SocketAddr, ParsedSocks5Datagram);
    type IntoIter = QuicHelloGateIter;

    fn into_iter(self) -> Self::IntoIter {
        match self {
            Self::Empty => QuicHelloGateIter::Empty,
            Self::Single(item) => QuicHelloGateIter::Single(Some(item)),
            Self::Batch(packets) => QuicHelloGateIter::Batch(packets.into_iter()),
        }
    }
}

fn combine_flushed(
    mut flushed: Vec<(SocketAddr, ParsedSocks5Datagram)>,
    current: QuicHelloGateOutput,
) -> QuicHelloGateOutput {
    if flushed.is_empty() {
        return current;
    }
    match current {
        QuicHelloGateOutput::Empty => QuicHelloGateOutput::Batch(flushed),
        QuicHelloGateOutput::Single(item) => {
            flushed.push(item);
            QuicHelloGateOutput::Batch(flushed)
        }
        QuicHelloGateOutput::Batch(mut packets) => {
            flushed.append(&mut packets);
            QuicHelloGateOutput::Batch(flushed)
        }
    }
}

struct Held {
    hello: QuicHelloAssembler,
    packets: Vec<(SocketAddr, ParsedSocks5Datagram)>,
    started: Instant,
    order: u64,
}

#[derive(Default)]
pub(super) struct QuicHelloGate {
    held: HashMap<UdpDestination, Held>,
    next_order: u64,
}

impl QuicHelloGate {
    /// Earliest expiry deadline among held partial QUIC ClientHellos, or `None`
    /// when nothing is currently held.
    pub(super) fn next_expiry(&self) -> Option<Instant> {
        self.held.values().map(|held| held.started + MAX_HOLD).min()
    }

    /// Releases any partial QUIC ClientHello that exceeded `MAX_HOLD` so the
    /// association forwards its packets in arrival order instead of stalling
    /// indefinitely.
    pub(super) fn flush_expired(&mut self) -> Vec<(SocketAddr, ParsedSocks5Datagram)> {
        if self.held.is_empty() {
            return Vec::new();
        }
        let now = Instant::now();
        let mut expired: Vec<(u64, Vec<(SocketAddr, ParsedSocks5Datagram)>)> = Vec::new();
        self.held.retain(|_, held| {
            if now.saturating_duration_since(held.started) >= MAX_HOLD {
                expired.push((held.order, std::mem::take(&mut held.packets)));
                false
            } else {
                true
            }
        });
        if expired.is_empty() {
            return Vec::new();
        }
        if expired.len() == 1 {
            return expired.pop().map_or_else(Vec::new, |(_, packets)| packets);
        }
        expired.sort_unstable_by_key(|(order, _)| *order);
        let total = expired.iter().map(|(_, packets)| packets.len()).sum();
        let mut flushed = Vec::with_capacity(total);
        for (_, mut packets) in expired {
            flushed.append(&mut packets);
        }
        flushed
    }

    /// Returns the SOCKS5 datagrams to handle now, in arrival order, together
    /// with each datagram's original client source address. A packet is held
    /// while its ClientHello is incomplete; expired partial hellos are flushed
    /// rather than discarded even when `admit` runs before `flush_expired`.
    pub(super) fn admit(
        &mut self,
        inspect: &HttpInspectConfig,
        from: SocketAddr,
        datagram: ParsedSocks5Datagram,
    ) -> QuicHelloGateOutput {
        if !inspect.blocks_quic() {
            if self.held.is_empty() {
                return QuicHelloGateOutput::Single((from, datagram));
            }
            return combine_flushed(
                self.flush_expired(),
                QuicHelloGateOutput::Single((from, datagram)),
            );
        }
        let flushed = self.flush_expired();
        let current = self.admit_current(inspect, from, datagram);
        combine_flushed(flushed, current)
    }

    fn admit_current(
        &mut self,
        inspect: &HttpInspectConfig,
        from: SocketAddr,
        datagram: ParsedSocks5Datagram,
    ) -> QuicHelloGateOutput {
        if !classify_udp_protocol(datagram.payload(), datagram.port()).eq_ignore_ascii_case("QUIC")
        {
            return QuicHelloGateOutput::Single((from, datagram));
        }
        let client = from.ip();
        if datagram
            .host()
            .with_str(|host| inspect.should_drop_quic(client, host, datagram.port(), None))
        {
            tracing::debug!(
                host = %datagram.host(),
                port = datagram.port(),
                "blocked SOCKS QUIC datagram (MITM auto-quic-block)"
            );
            return QuicHelloGateOutput::Empty;
        }
        let key = (datagram.host().clone(), datagram.port());
        if let Some(held) = self.held.get_mut(&key) {
            let hello = held.hello.push(datagram.payload());
            held.packets.push((from, datagram));
            if hello == QuicHello::Incomplete {
                return QuicHelloGateOutput::Empty;
            }
            let held = self.held.remove(&key).expect("held hello disappeared");
            return match hello {
                QuicHello::Sni(sni)
                    if key.0.with_str(|host| {
                        inspect.should_drop_quic(client, host, key.1, Some(&sni))
                    }) =>
                {
                    tracing::debug!(
                        host = %key.0,
                        port = key.1,
                        %sni,
                        "blocked SOCKS QUIC datagram (MITM auto-quic-block)"
                    );
                    QuicHelloGateOutput::Empty
                }
                _ => QuicHelloGateOutput::Batch(held.packets),
            };
        }
        if !is_quic_initial(datagram.payload()) {
            return QuicHelloGateOutput::Single((from, datagram));
        }
        let mut assembler = QuicHelloAssembler::default();
        let hello = assembler.push(datagram.payload());
        match hello {
            QuicHello::Incomplete if self.held.len() < MAX_HELLOS => {
                let order = self.next_order;
                self.next_order = self.next_order.wrapping_add(1);
                self.held.insert(
                    key,
                    Held {
                        hello: assembler,
                        packets: vec![(from, datagram)],
                        started: Instant::now(),
                        order,
                    },
                );
                QuicHelloGateOutput::Empty
            }
            QuicHello::Sni(sni)
                if key
                    .0
                    .with_str(|host| inspect.should_drop_quic(client, host, key.1, Some(&sni))) =>
            {
                tracing::debug!(
                    host = %key.0,
                    port = key.1,
                    %sni,
                    "blocked SOCKS QUIC datagram (MITM auto-quic-block)"
                );
                QuicHelloGateOutput::Empty
            }
            _ => QuicHelloGateOutput::Single((from, datagram)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::http_inspect::{quic_test_packets, sample_mitm_runtime};
    use crate::runtime::inbound::socks5_udp::UdpTargetHost;
    use bytes::Bytes;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    fn client_addr() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40_000)
    }

    fn datagram(host: UdpTargetHost, port: u16, payload: Vec<u8>) -> ParsedSocks5Datagram {
        ParsedSocks5Datagram::from_parts(host, port, Bytes::from(payload))
    }

    fn split_packets() -> (ParsedSocks5Datagram, ParsedSocks5Datagram) {
        let (first, second) = quic_test_packets::split_initials(1);
        let host = UdpTargetHost::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
        (
            datagram(host.clone(), 443, first),
            datagram(host, 443, second),
        )
    }

    fn single_initial_packet(host: UdpTargetHost) -> ParsedSocks5Datagram {
        let hello = quic_test_packets::client_hello(0);
        let initial =
            quic_test_packets::client_initial(1, 0, &quic_test_packets::crypto_frame(0, &hello));
        datagram(host, 443, initial)
    }

    #[test]
    fn single_packet_fast_path_avoids_batch_for_non_quic_and_complete_initial() {
        let from = client_addr();
        let ipv4 = UdpTargetHost::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)));
        let ipv6 = UdpTargetHost::Ip(IpAddr::V6("2001:db8::10".parse::<Ipv6Addr>().unwrap()));
        let non_quic = datagram(ipv4.clone(), 53, b"dns-query".to_vec());
        let quic_short_header = datagram(ipv4.clone(), 443, vec![0x40, 1, 2, 3, 4, 5]);
        let single_initial_v4 = single_initial_packet(ipv4);
        let single_initial_v6 = single_initial_packet(ipv6);

        let allowed = HttpInspectConfig::with_mitm(sample_mitm_runtime("other.example.test", true));
        let blocked = HttpInspectConfig::with_mitm(sample_mitm_runtime("split.example.test", true));
        let disabled =
            HttpInspectConfig::with_mitm(sample_mitm_runtime("split.example.test", false));

        let mut gate = QuicHelloGate::default();
        assert_eq!(
            gate.admit(&disabled, from, non_quic.clone()),
            QuicHelloGateOutput::Single((from, non_quic.clone()))
        );
        assert_eq!(
            gate.admit(&allowed, from, non_quic.clone()),
            QuicHelloGateOutput::Single((from, non_quic))
        );
        assert_eq!(
            gate.admit(&allowed, from, quic_short_header.clone()),
            QuicHelloGateOutput::Single((from, quic_short_header))
        );
        assert_eq!(
            gate.admit(&allowed, from, single_initial_v4.clone()),
            QuicHelloGateOutput::Single((from, single_initial_v4.clone()))
        );
        assert_eq!(
            gate.admit(&allowed, from, single_initial_v6.clone()),
            QuicHelloGateOutput::Single((from, single_initial_v6.clone()))
        );
        assert_eq!(
            gate.admit(&blocked, from, single_initial_v4),
            QuicHelloGateOutput::Empty
        );
        assert_eq!(
            gate.admit(&blocked, from, single_initial_v6),
            QuicHelloGateOutput::Empty
        );
        assert!(gate.held.is_empty());
        assert!(gate.next_expiry().is_none());
    }

    #[test]
    fn split_client_hello_is_held_until_its_sni_decides_the_drop() {
        let from = client_addr();
        let (first, second) = split_packets();

        let blocked = HttpInspectConfig::with_mitm(sample_mitm_runtime("split.example.test", true));
        let mut gate = QuicHelloGate::default();
        assert!(gate.admit(&blocked, from, first.clone()).is_empty());
        assert!(gate.next_expiry().is_some());
        assert!(gate.admit(&blocked, from, second.clone()).is_empty());
        assert!(gate.held.is_empty());
        assert!(gate.next_expiry().is_none());

        let other = HttpInspectConfig::with_mitm(sample_mitm_runtime("other.example.test", true));
        let mut gate = QuicHelloGate::default();
        assert!(gate.admit(&other, from, first.clone()).is_empty());
        assert_eq!(
            gate.admit(&other, from, second.clone()),
            QuicHelloGateOutput::Batch(vec![(from, first.clone()), (from, second.clone())])
        );
        assert!(gate.held.is_empty());

        let disabled =
            HttpInspectConfig::with_mitm(sample_mitm_runtime("split.example.test", false));
        let mut gate = QuicHelloGate::default();
        assert_eq!(
            gate.admit(&disabled, from, first.clone()),
            QuicHelloGateOutput::Single((from, first))
        );
    }

    #[test]
    fn stale_partial_hello_is_flushed_and_restarts_from_the_retransmission() {
        let from = client_addr();
        let (first, second) = split_packets();
        let other = HttpInspectConfig::with_mitm(sample_mitm_runtime("other.example.test", true));
        let mut gate = QuicHelloGate::default();
        assert!(gate.admit(&other, from, first.clone()).is_empty());
        gate.held.values_mut().for_each(|held| {
            held.started -= MAX_HOLD;
        });
        // The expired partial hello is flushed rather than discarded, while the
        // new partial hello starts fresh and completes once the client
        // retransmits the other half.
        assert_eq!(
            gate.admit(&other, from, second.clone()),
            QuicHelloGateOutput::Batch(vec![(from, first.clone())])
        );
        assert_eq!(
            gate.held.values().next().unwrap().packets,
            vec![(from, second.clone())]
        );
        assert_eq!(
            gate.admit(&other, from, first.clone()),
            QuicHelloGateOutput::Batch(vec![(from, second), (from, first)])
        );
        assert!(gate.held.is_empty());
    }

    #[test]
    fn expired_partial_hello_is_flushed_on_timeout() {
        let from = client_addr();
        let (first, _) = split_packets();
        let other = HttpInspectConfig::with_mitm(sample_mitm_runtime("other.example.test", true));
        let mut gate = QuicHelloGate::default();
        assert!(gate.admit(&other, from, first.clone()).is_empty());
        assert!(gate.next_expiry().is_some());
        assert!(gate.flush_expired().is_empty());

        gate.held.values_mut().for_each(|held| {
            held.started -= MAX_HOLD;
        });
        assert_eq!(gate.flush_expired(), vec![(from, first)]);
        assert!(gate.held.is_empty());
        assert!(gate.next_expiry().is_none());
    }

    #[test]
    fn expired_partial_hello_is_flushed_with_original_source_when_admit_runs_first() {
        let from_expired = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40_001);
        let from_next = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40_002);
        let (first, _) = split_packets();
        let unrelated = datagram(
            UdpTargetHost::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20))),
            53,
            b"dns-query".to_vec(),
        );
        let blocked_quic = single_initial_packet(UdpTargetHost::Ip(IpAddr::V4(Ipv4Addr::new(
            198, 51, 100, 21,
        ))));
        let inspect = HttpInspectConfig::with_mitm(sample_mitm_runtime("split.example.test", true));

        // 1. Expired partial hello followed by a normal packet from a distinct source:
        //    both are emitted in order with each packet's original source preserved.
        let mut gate = QuicHelloGate::default();
        assert!(gate.admit(&inspect, from_expired, first.clone()).is_empty());
        gate.held.values_mut().for_each(|held| {
            held.started -= MAX_HOLD;
        });
        assert_eq!(
            gate.admit(&inspect, from_next, unrelated.clone()),
            QuicHelloGateOutput::Batch(vec![(from_expired, first.clone()), (from_next, unrelated)])
        );
        assert!(gate.held.is_empty());
        assert!(gate.next_expiry().is_none());

        // 2. Expired partial hello followed by a blocked QUIC packet: the expired
        //    hello is still flushed even though the newly arriving packet is dropped.
        assert!(gate.admit(&inspect, from_expired, first.clone()).is_empty());
        gate.held.values_mut().for_each(|held| {
            held.started -= MAX_HOLD;
        });
        assert_eq!(
            gate.admit(&inspect, from_next, blocked_quic),
            QuicHelloGateOutput::Batch(vec![(from_expired, first)])
        );
        assert!(gate.held.is_empty());
        assert!(gate.next_expiry().is_none());
    }

    #[test]
    fn expired_partial_hellos_flush_in_deterministic_arrival_order() {
        let from = client_addr();
        let (first_payload, _) = quic_test_packets::split_initials(1);
        let inspect = HttpInspectConfig::with_mitm(sample_mitm_runtime("other.example.test", true));

        for round in 0..16u8 {
            let pkt_a = datagram(
                UdpTargetHost::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, round * 3 + 1))),
                443,
                first_payload.clone(),
            );
            let pkt_b = datagram(
                UdpTargetHost::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, round * 3 + 2))),
                8443,
                first_payload.clone(),
            );
            let pkt_c = datagram(
                UdpTargetHost::Domain(std::sync::Arc::from(format!("c-{round}.example.test"))),
                443,
                first_payload.clone(),
            );

            let mut gate = QuicHelloGate::default();
            assert!(gate.admit(&inspect, from, pkt_a.clone()).is_empty());
            assert!(gate.admit(&inspect, from, pkt_b.clone()).is_empty());
            assert!(gate.admit(&inspect, from, pkt_c.clone()).is_empty());

            gate.held.values_mut().for_each(|held| {
                held.started -= MAX_HOLD;
            });

            if round % 2 == 0 {
                assert_eq!(
                    gate.flush_expired(),
                    vec![(from, pkt_a), (from, pkt_b), (from, pkt_c)],
                    "flush_expired must preserve FIFO arrival order on round {round}"
                );
            } else {
                let trailing = datagram(
                    UdpTargetHost::Ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, round + 1))),
                    53,
                    b"dns-query".to_vec(),
                );
                assert_eq!(
                    gate.admit(&inspect, from, trailing.clone()),
                    QuicHelloGateOutput::Batch(vec![
                        (from, pkt_a),
                        (from, pkt_b),
                        (from, pkt_c),
                        (from, trailing),
                    ]),
                    "admit must flush expired hellos in FIFO arrival order on round {round}"
                );
            }
            assert!(gate.held.is_empty());
        }
    }
}
