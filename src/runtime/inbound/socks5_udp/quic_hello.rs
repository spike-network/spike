//! Holds a SOCKS5 association's QUIC ClientHello while it arrives in several
//! Initial packets, so the MITM QUIC drop decision sees its SNI.

use crate::runtime::http_inspect::{HttpInspectConfig, QuicHello, QuicHelloAssembler};
use crate::runtime::network::classify_udp_protocol;
use crate::runtime::udp_relay::{is_quic_initial, parse_socks5_udp};
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

const MAX_HELLOS: usize = 16;
const MAX_HOLD: Duration = Duration::from_secs(1);

struct Held {
    hello: QuicHelloAssembler,
    packets: Vec<Vec<u8>>,
    started: Instant,
}

#[derive(Default)]
pub(super) struct QuicHelloGate {
    held: HashMap<(String, u16), Held>,
}

impl QuicHelloGate {
    /// Returns the SOCKS5 packets to handle now, in arrival order. A packet
    /// is held while its ClientHello is incomplete; a dropped QUIC flow
    /// returns nothing.
    pub(super) fn admit(
        &mut self,
        inspect: &HttpInspectConfig,
        client: IpAddr,
        packet: Vec<u8>,
    ) -> Vec<Vec<u8>> {
        if !inspect.blocks_quic() {
            return vec![packet];
        }
        // A client sends the rest of a hello at once; a stale one was lost
        // and is retransmitted from the start.
        self.held
            .retain(|_, held| held.started.elapsed() < MAX_HOLD);
        let Ok((host, port, payload)) = parse_socks5_udp(&packet) else {
            return vec![packet];
        };
        if !classify_udp_protocol(payload, port).eq_ignore_ascii_case("QUIC") {
            return vec![packet];
        }
        if inspect.should_drop_quic(client, &host, port, None) {
            tracing::debug!(%host, port, "blocked SOCKS QUIC datagram (MITM auto-quic-block)");
            return Vec::new();
        }
        let key = (host, port);
        let (hello, packets) = if let Some(held) = self.held.get_mut(&key) {
            let hello = held.hello.push(payload);
            held.packets.push(packet);
            if hello == QuicHello::Incomplete {
                return Vec::new();
            }
            let held = self.held.remove(&key).expect("held hello disappeared");
            (hello, held.packets)
        } else {
            if !is_quic_initial(payload) {
                return vec![packet];
            }
            let mut assembler = QuicHelloAssembler::default();
            let hello = assembler.push(payload);
            if hello == QuicHello::Incomplete && self.held.len() < MAX_HELLOS {
                self.held.insert(
                    key,
                    Held {
                        hello: assembler,
                        packets: vec![packet],
                        started: Instant::now(),
                    },
                );
                return Vec::new();
            }
            (hello, vec![packet])
        };
        match hello {
            QuicHello::Sni(sni) if inspect.should_drop_quic(client, &key.0, key.1, Some(&sni)) => {
                tracing::debug!(
                    host = %key.0,
                    port = key.1,
                    %sni,
                    "blocked SOCKS QUIC datagram (MITM auto-quic-block)"
                );
                Vec::new()
            }
            _ => packets,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::http_inspect::{quic_test_packets, sample_mitm_runtime};
    use crate::runtime::udp_relay::encode_socks5_udp;

    fn split_packets() -> (Vec<u8>, Vec<u8>) {
        let (first, second) = quic_test_packets::split_initials(1);
        (
            encode_socks5_udp("192.0.2.1", 443, &first).unwrap(),
            encode_socks5_udp("192.0.2.1", 443, &second).unwrap(),
        )
    }

    #[test]
    fn split_client_hello_is_held_until_its_sni_decides_the_drop() {
        let client = "127.0.0.1".parse().unwrap();
        let (first, second) = split_packets();

        let blocked = HttpInspectConfig::with_mitm(sample_mitm_runtime("split.example.test", true));
        let mut gate = QuicHelloGate::default();
        assert!(gate.admit(&blocked, client, first.clone()).is_empty());
        assert!(gate.admit(&blocked, client, second.clone()).is_empty());
        assert!(gate.held.is_empty());

        let other = HttpInspectConfig::with_mitm(sample_mitm_runtime("other.example.test", true));
        let mut gate = QuicHelloGate::default();
        assert!(gate.admit(&other, client, first.clone()).is_empty());
        assert_eq!(
            gate.admit(&other, client, second.clone()),
            vec![first.clone(), second.clone()]
        );

        let disabled =
            HttpInspectConfig::with_mitm(sample_mitm_runtime("split.example.test", false));
        let mut gate = QuicHelloGate::default();
        assert_eq!(
            gate.admit(&disabled, client, first.clone()),
            vec![first.clone()]
        );
    }

    #[test]
    fn stale_partial_hello_restarts_from_the_retransmission() {
        let client = "127.0.0.1".parse().unwrap();
        let (first, second) = split_packets();
        let other = HttpInspectConfig::with_mitm(sample_mitm_runtime("other.example.test", true));
        let mut gate = QuicHelloGate::default();
        assert!(gate.admit(&other, client, first.clone()).is_empty());
        gate.held.values_mut().for_each(|held| {
            held.started -= MAX_HOLD;
        });
        // The stale half is gone, so the hello completes only once the client
        // retransmits it.
        assert!(gate.admit(&other, client, second.clone()).is_empty());
        assert_eq!(
            gate.held.values().next().unwrap().packets,
            vec![second.clone()]
        );
        assert_eq!(
            gate.admit(&other, client, first.clone()),
            vec![second, first]
        );
        assert!(gate.held.is_empty());
    }
}
