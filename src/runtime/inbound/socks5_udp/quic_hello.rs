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
/// complete 1-packet ClientHello) returns `Single` or `Empty` with zero heap
/// allocation for any outer `Vec`.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum QuicHelloGateOutput {
    Empty,
    Single(ParsedSocks5Datagram),
    Batch(Vec<ParsedSocks5Datagram>),
}

impl QuicHelloGateOutput {
    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        matches!(self, Self::Empty)
    }
}

pub(super) enum QuicHelloGateIter {
    Empty,
    Single(Option<ParsedSocks5Datagram>),
    Batch(std::vec::IntoIter<ParsedSocks5Datagram>),
}

impl Iterator for QuicHelloGateIter {
    type Item = ParsedSocks5Datagram;

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Empty => None,
            Self::Single(item) => item.take(),
            Self::Batch(iter) => iter.next(),
        }
    }
}

impl IntoIterator for QuicHelloGateOutput {
    type Item = ParsedSocks5Datagram;
    type IntoIter = QuicHelloGateIter;

    fn into_iter(self) -> Self::IntoIter {
        match self {
            Self::Empty => QuicHelloGateIter::Empty,
            Self::Single(datagram) => QuicHelloGateIter::Single(Some(datagram)),
            Self::Batch(packets) => QuicHelloGateIter::Batch(packets.into_iter()),
        }
    }
}

struct Held {
    from: SocketAddr,
    hello: QuicHelloAssembler,
    packets: Vec<ParsedSocks5Datagram>,
    started: Instant,
}

#[derive(Default)]
pub(super) struct QuicHelloGate {
    held: HashMap<UdpDestination, Held>,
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
        let mut flushed = Vec::new();
        self.held.retain(|_, held| {
            if now.saturating_duration_since(held.started) >= MAX_HOLD {
                let from = held.from;
                flushed.extend(held.packets.drain(..).map(|packet| (from, packet)));
                false
            } else {
                true
            }
        });
        flushed
    }

    /// Returns the SOCKS5 datagrams to handle now, in arrival order. A packet
    /// is held while its ClientHello is incomplete; a dropped QUIC flow returns
    /// `QuicHelloGateOutput::Empty`.
    pub(super) fn admit(
        &mut self,
        inspect: &HttpInspectConfig,
        from: SocketAddr,
        datagram: ParsedSocks5Datagram,
    ) -> QuicHelloGateOutput {
        if !inspect.blocks_quic() {
            return QuicHelloGateOutput::Single(datagram);
        }
        if !self.held.is_empty() {
            // A client sends the rest of a hello at once; a stale one was lost
            // and is retransmitted from the start.
            self.held
                .retain(|_, held| held.started.elapsed() < MAX_HOLD);
        }
        if !classify_udp_protocol(datagram.payload(), datagram.port()).eq_ignore_ascii_case("QUIC")
        {
            return QuicHelloGateOutput::Single(datagram);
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
            held.packets.push(datagram);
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
            return QuicHelloGateOutput::Single(datagram);
        }
        let mut assembler = QuicHelloAssembler::default();
        let hello = assembler.push(datagram.payload());
        match hello {
            QuicHello::Incomplete if self.held.len() < MAX_HELLOS => {
                self.held.insert(
                    key,
                    Held {
                        from,
                        hello: assembler,
                        packets: vec![datagram],
                        started: Instant::now(),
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
            _ => QuicHelloGateOutput::Single(datagram),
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
            QuicHelloGateOutput::Single(non_quic.clone())
        );
        assert_eq!(
            gate.admit(&allowed, from, non_quic.clone()),
            QuicHelloGateOutput::Single(non_quic)
        );
        assert_eq!(
            gate.admit(&allowed, from, quic_short_header.clone()),
            QuicHelloGateOutput::Single(quic_short_header)
        );
        assert_eq!(
            gate.admit(&allowed, from, single_initial_v4.clone()),
            QuicHelloGateOutput::Single(single_initial_v4.clone())
        );
        assert_eq!(
            gate.admit(&allowed, from, single_initial_v6.clone()),
            QuicHelloGateOutput::Single(single_initial_v6.clone())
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
            QuicHelloGateOutput::Batch(vec![first.clone(), second.clone()])
        );
        assert!(gate.held.is_empty());

        let disabled =
            HttpInspectConfig::with_mitm(sample_mitm_runtime("split.example.test", false));
        let mut gate = QuicHelloGate::default();
        assert_eq!(
            gate.admit(&disabled, from, first.clone()),
            QuicHelloGateOutput::Single(first)
        );
    }

    #[test]
    fn stale_partial_hello_restarts_from_the_retransmission() {
        let from = client_addr();
        let (first, second) = split_packets();
        let other = HttpInspectConfig::with_mitm(sample_mitm_runtime("other.example.test", true));
        let mut gate = QuicHelloGate::default();
        assert!(gate.admit(&other, from, first.clone()).is_empty());
        gate.held.values_mut().for_each(|held| {
            held.started -= MAX_HOLD;
        });
        // The stale half is gone, so the hello completes only once the client
        // retransmits it.
        assert!(gate.admit(&other, from, second.clone()).is_empty());
        assert_eq!(
            gate.held.values().next().unwrap().packets,
            vec![second.clone()]
        );
        assert_eq!(
            gate.admit(&other, from, first.clone()),
            QuicHelloGateOutput::Batch(vec![second, first])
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
}
