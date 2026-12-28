//! Shared UDP sockets for WireGuard sections that accept peers on a local
//! port.
//!
//! One socket serves every peer of a section. Datagrams are routed to a peer
//! by the static key in a handshake initiation or by the receiver index this
//! node assigned, and a peer's address is learned from packets the peer's
//! tunnel has authenticated.

use super::{
    PeerEventSender, PeerOutgoing, PeerPacketEvent, PeerReceiver, WireGuardSessionRuntime,
    record_peer_error,
};
use anyhow::{Context, Result};
use boringtun::noise::handshake::parse_handshake_anon;
use boringtun::noise::rate_limiter::RateLimiter;
use boringtun::noise::{Packet, TunnResult};
use boringtun::x25519;
use spike_transport::UdpTrafficContext;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

const DATAGRAM_QUEUE: usize = 256;
/// Handshake initiations accepted per second before routing drops them. Each
/// one costs a Diffie-Hellman operation before the peer is known.
const HANDSHAKE_ROUTING_LIMIT: u64 = 1_000;
const BIND_ATTEMPTS: usize = 20;
const BIND_RETRY_DELAY: Duration = Duration::from_millis(50);
const RECEIVE_ERROR_DELAY: Duration = Duration::from_millis(100);

type Datagram = (SocketAddr, Vec<u8>);

static ENDPOINTS: OnceLock<Mutex<HashMap<u16, Weak<ListenEndpoint>>>> = OnceLock::new();

/// A bound listen port. Sessions of the same section share it across
/// reloads; the newest live subscriber receives its datagrams.
pub(crate) struct ListenEndpoint {
    socket: Arc<UdpSocket>,
    subscribers: Arc<Mutex<Vec<mpsc::Sender<Datagram>>>>,
    reader: JoinHandle<()>,
}

impl Drop for ListenEndpoint {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

impl ListenEndpoint {
    pub(crate) async fn bind(port: u16, traffic: UdpTrafficContext) -> Result<Arc<Self>> {
        let mut attempt = 0;
        loop {
            attempt += 1;
            match Self::bind_once(port, &traffic) {
                Ok(endpoint) => return Ok(endpoint),
                // A replaced session may still be closing the socket.
                Err(error)
                    if error.kind() == io::ErrorKind::AddrInUse && attempt < BIND_ATTEMPTS =>
                {
                    tokio::time::sleep(BIND_RETRY_DELAY).await;
                }
                Err(error) => {
                    return Err(error)
                        .with_context(|| format!("bind WireGuard listen-port {port}"));
                }
            }
        }
    }

    fn bind_once(port: u16, traffic: &UdpTrafficContext) -> io::Result<Arc<Self>> {
        let mut endpoints = ENDPOINTS
            .get_or_init(Default::default)
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        endpoints.retain(|_, endpoint| endpoint.strong_count() > 0);
        if port != 0
            && let Some(endpoint) = endpoints.get(&port).and_then(Weak::upgrade)
        {
            return Ok(endpoint);
        }
        let socket = Arc::new(bind_socket(port)?);
        let subscribers = Arc::new(Mutex::new(Vec::new()));
        let reader = tokio::spawn(read_datagrams(
            Arc::clone(&socket),
            Arc::clone(&subscribers),
            traffic.clone(),
        ));
        let endpoint = Arc::new(Self {
            socket,
            subscribers,
            reader,
        });
        if port != 0 {
            endpoints.insert(port, Arc::downgrade(&endpoint));
        }
        Ok(endpoint)
    }

    pub(crate) fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    fn subscribe(&self) -> mpsc::Receiver<Datagram> {
        let (sender, receiver) = mpsc::channel(DATAGRAM_QUEUE);
        self.subscribers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(sender);
        receiver
    }

    async fn send_to(
        &self,
        packet: &[u8],
        destination: SocketAddr,
        traffic: &UdpTrafficContext,
    ) -> io::Result<usize> {
        let local = self.socket.local_addr()?;
        let destination = socket_destination(local, destination).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("listen socket {local} cannot reach {destination}"),
            )
        })?;
        traffic
            .meter(&self.socket)
            .send_to(packet, &destination)
            .await
    }
}

/// Prefer a dual-stack socket so peers of either family can connect.
fn bind_socket(port: u16) -> io::Result<UdpSocket> {
    fn bind(address: SocketAddr) -> io::Result<UdpSocket> {
        let socket = socket2::Socket::new(
            socket2::Domain::for_address(address),
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )?;
        if address.is_ipv6() {
            socket.set_only_v6(false)?;
        }
        socket.set_nonblocking(true)?;
        socket.bind(&address.into())?;
        UdpSocket::from_std(socket.into())
    }
    match bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port)) {
        Err(error) if error.kind() != io::ErrorKind::AddrInUse => {
            bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port))
        }
        result => result,
    }
}

/// Address `destination` the way the listen socket's family requires.
fn socket_destination(local: SocketAddr, destination: SocketAddr) -> Option<SocketAddr> {
    match (local, destination) {
        (SocketAddr::V6(_), SocketAddr::V4(v4)) => Some(SocketAddr::new(
            IpAddr::V6(v4.ip().to_ipv6_mapped()),
            v4.port(),
        )),
        (SocketAddr::V4(_), SocketAddr::V6(v6)) => v6
            .ip()
            .to_ipv4_mapped()
            .map(|ip| SocketAddr::new(IpAddr::V4(ip), v6.port())),
        _ => Some(destination),
    }
}

/// The first configured endpoint address the listen socket can reach.
pub(super) fn reachable_address(local: SocketAddr, addresses: &[SocketAddr]) -> Option<SocketAddr> {
    addresses
        .iter()
        .copied()
        .find(|address| socket_destination(local, *address).is_some())
}

async fn read_datagrams(
    socket: Arc<UdpSocket>,
    subscribers: Arc<Mutex<Vec<mpsc::Sender<Datagram>>>>,
    traffic: UdpTrafficContext,
) {
    let metered = traffic.meter(&socket);
    let mut buffer = vec![0; 65_535];
    loop {
        let (length, source) = match metered.recv_from(&mut buffer).await {
            Ok(received) => received,
            Err(error) => {
                // Unreachable notices for earlier sends surface here on some
                // platforms; the socket itself keeps working.
                tracing::debug!(%error, "WireGuard listen socket receive failed");
                tokio::time::sleep(RECEIVE_ERROR_DELAY).await;
                continue;
            }
        };
        let source = SocketAddr::new(source.ip().to_canonical(), source.port());
        let subscriber = {
            let mut subscribers = subscribers
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            subscribers.retain(|subscriber| !subscriber.is_closed());
            subscribers.last().cloned()
        };
        if let Some(subscriber) = subscriber {
            // Dropping under backpressure is ordinary UDP loss.
            let _ = subscriber.try_send((source, buffer[..length].to_vec()));
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum RoutedDatagram {
    Peer(usize),
    CookieReply(Vec<u8>),
    Drop,
}

/// Route the session's datagrams to the peer they belong to.
pub(super) async fn run_listen_demux(
    endpoint: Arc<ListenEndpoint>,
    private_key: [u8; 32],
    public_keys: Vec<[u8; 32]>,
    incoming: PeerEventSender,
    traffic: UdpTrafficContext,
) {
    let mut datagrams = endpoint.subscribe();
    let private = x25519::StaticSecret::from(private_key);
    let public = x25519::PublicKey::from(&private);
    let limiter = RateLimiter::new(&public, HANDSHAKE_ROUTING_LIMIT);
    let mut reset = tokio::time::interval(Duration::from_secs(1));
    reset.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = reset.tick() => limiter.reset_count(),
            datagram = datagrams.recv() => {
                // A newer session took over the port.
                let Some((source, mut packet)) = datagram else {
                    return;
                };
                // Reserved header bytes; some clients fill them.
                if let Some(reserved) = packet.get_mut(1..4) {
                    reserved.fill(0);
                }
                match route_datagram(
                    source.ip(),
                    &packet,
                    &private,
                    &public,
                    &public_keys,
                    &limiter,
                ) {
                    RoutedDatagram::Peer(peer) => {
                        if !incoming.try_send_packet(PeerPacketEvent {
                            peer,
                            packet,
                            source: Some(source),
                        }) {
                            return;
                        }
                    }
                    RoutedDatagram::CookieReply(reply) => {
                        if let Err(error) = endpoint.send_to(&reply, source, &traffic).await {
                            tracing::debug!(%source, %error, "failed to send WireGuard cookie reply");
                        }
                    }
                    RoutedDatagram::Drop => {
                        tracing::trace!(%source, "dropping WireGuard datagram for no configured peer");
                    }
                }
            }
        }
    }
}

fn route_datagram(
    source: IpAddr,
    packet: &[u8],
    private: &x25519::StaticSecret,
    public: &x25519::PublicKey,
    public_keys: &[[u8; 32]],
    limiter: &RateLimiter,
) -> RoutedDatagram {
    let mut cookie = [0; 64];
    let verified = match limiter.verify_packet(Some(source), packet, &mut cookie) {
        Ok(packet) => packet,
        Err(TunnResult::WriteToNetwork(reply)) => {
            return RoutedDatagram::CookieReply(reply.to_vec());
        }
        Err(_) => return RoutedDatagram::Drop,
    };
    let receiver_index = match verified {
        Packet::HandshakeInit(initiation) => {
            let Ok(half) = parse_handshake_anon(private, public, &initiation) else {
                return RoutedDatagram::Drop;
            };
            return public_keys
                .iter()
                .position(|key| *key == half.peer_static_public)
                .map_or(RoutedDatagram::Drop, RoutedDatagram::Peer);
        }
        Packet::HandshakeResponse(response) => response.receiver_idx,
        Packet::PacketCookieReply(reply) => reply.receiver_idx,
        Packet::PacketData(data) => data.receiver_idx,
    };
    // Sessions number their tunnels from one and keep the number in the
    // upper 24 bits of every index they assign.
    usize::try_from(receiver_index >> 8)
        .ok()
        .and_then(|peer| peer.checked_sub(1))
        .filter(|peer| *peer < public_keys.len())
        .map_or(RoutedDatagram::Drop, RoutedDatagram::Peer)
}

/// Send a peer's datagrams from the listen socket to its latest address.
pub(super) async fn run_listen_peer(
    peer: usize,
    endpoint: Arc<ListenEndpoint>,
    mut address: Option<SocketAddr>,
    mut outgoing: PeerReceiver,
    runtime: Arc<Mutex<WireGuardSessionRuntime>>,
    traffic: UdpTrafficContext,
) {
    while let Some(message) = outgoing.recv().await {
        match message {
            PeerOutgoing::Learn(source) => {
                if address == Some(source) {
                    continue;
                }
                tracing::debug!(peer, previous = ?address, %source, "learned WireGuard peer address");
                address = Some(source);
                let mut status = runtime
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if let Some(status) = status.peers.get_mut(peer) {
                    status.transport_endpoint = Some(source.to_string());
                    status.error = None;
                }
            }
            PeerOutgoing::Transport(_) => {}
            PeerOutgoing::Packet(packet) => {
                let Some(destination) = address else {
                    tracing::trace!(peer, "WireGuard peer has no address yet");
                    continue;
                };
                // One unreachable peer must not stop the others.
                if let Err(error) = endpoint.send_to(&packet, destination, &traffic).await {
                    record_peer_error(&runtime, peer, &error.to_string());
                    tracing::debug!(peer, %error, "failed to send WireGuard listen datagram");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn destinations_follow_the_socket_family() {
        let v6 = "[::]:51820".parse().unwrap();
        let v4 = "0.0.0.0:51820".parse().unwrap();
        let peer_v4: SocketAddr = "192.0.2.1:51820".parse().unwrap();
        let peer_v6: SocketAddr = "[2001:db8::1]:51820".parse().unwrap();
        assert_eq!(
            socket_destination(v6, peer_v4),
            Some("[::ffff:192.0.2.1]:51820".parse().unwrap())
        );
        assert_eq!(socket_destination(v6, peer_v6), Some(peer_v6));
        assert_eq!(socket_destination(v4, peer_v4), Some(peer_v4));
        assert_eq!(socket_destination(v4, peer_v6), None);
        assert_eq!(reachable_address(v4, &[peer_v6, peer_v4]), Some(peer_v4));
    }

    #[test]
    fn data_packets_route_by_assigned_index() {
        let private = x25519::StaticSecret::from([7; 32]);
        let public = x25519::PublicKey::from(&private);
        let limiter = RateLimiter::new(&public, HANDSHAKE_ROUTING_LIMIT);
        let source = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
        let keys = [[1; 32], [2; 32]];
        let data = |index: u32| {
            let mut packet = vec![0; 32];
            packet[0] = 4;
            packet[4..8].copy_from_slice(&index.to_le_bytes());
            packet
        };
        assert_eq!(
            route_datagram(
                source,
                &data(2 << 8 | 5),
                &private,
                &public,
                &keys,
                &limiter
            ),
            RoutedDatagram::Peer(1)
        );
        assert_eq!(
            route_datagram(source, &data(1 << 8), &private, &public, &keys, &limiter),
            RoutedDatagram::Peer(0)
        );
        assert_eq!(
            route_datagram(source, &data(3 << 8), &private, &public, &keys, &limiter),
            RoutedDatagram::Drop
        );
        assert_eq!(
            route_datagram(source, &data(5), &private, &public, &keys, &limiter),
            RoutedDatagram::Drop
        );
        assert_eq!(
            route_datagram(source, &[1, 0, 0, 0], &private, &public, &keys, &limiter),
            RoutedDatagram::Drop
        );
    }

    #[test]
    fn handshake_under_load_returns_cookie_reply_and_accepts_cookie_retry() {
        let server_private = x25519::StaticSecret::from([7; 32]);
        let server_public = x25519::PublicKey::from(&server_private);
        let client_private = x25519::StaticSecret::from([8; 32]);
        let client_public = x25519::PublicKey::from(&client_private);
        let limiter = RateLimiter::new(&server_public, 0);
        let source = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
        let keys = [client_public.to_bytes()];

        let mut client =
            boringtun::noise::Tunn::new(client_private, server_public, None, None, 1, None);
        let mut init_buf = [0_u8; 256];
        let TunnResult::WriteToNetwork(initiation) =
            client.format_handshake_initiation(&mut init_buf, false)
        else {
            panic!("expected handshake initiation");
        };
        let RoutedDatagram::CookieReply(cookie_reply) = route_datagram(
            source,
            initiation,
            &server_private,
            &server_public,
            &keys,
            &limiter,
        ) else {
            panic!("expected cookie reply under load");
        };
        assert_eq!(cookie_reply.len(), 64);
        assert_eq!(cookie_reply[0], 3);

        let mut scratch = [0_u8; 256];
        assert!(matches!(
            client.decapsulate(None, &cookie_reply, &mut scratch),
            TunnResult::Done
        ));
        let TunnResult::WriteToNetwork(retried) =
            client.format_handshake_initiation(&mut init_buf, true)
        else {
            panic!("expected retried handshake initiation with cookie");
        };
        assert_eq!(
            route_datagram(
                source,
                retried,
                &server_private,
                &server_public,
                &keys,
                &limiter,
            ),
            RoutedDatagram::Peer(0)
        );
    }

    #[tokio::test]
    async fn sessions_share_a_port_and_the_newest_receives() {
        // Port 0 picks a dual-stack port among free IPv6 ports only, so the
        // IPv4 datagram below could reach a concurrent test's loopback socket.
        // Binding a known port is refused unless both families leave it free.
        let mut attempts = 0;
        let (port, endpoint) = loop {
            let port = std::net::UdpSocket::bind("0.0.0.0:0")
                .and_then(|socket| socket.local_addr())
                .unwrap()
                .port();
            if let Ok(endpoint) = ListenEndpoint::bind(port, UdpTrafficContext::default()).await {
                break (port, endpoint);
            }
            attempts += 1;
            assert!(attempts < 5, "no port free for both families");
        };
        let shared = ListenEndpoint::bind(port, UdpTrafficContext::default())
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&endpoint, &shared));
        let mut older = endpoint.subscribe();
        let mut newer = shared.subscribe();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client
            .send_to(b"datagram", ("127.0.0.1", port))
            .await
            .unwrap();
        let (source, packet) = tokio::time::timeout(Duration::from_secs(5), newer.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(packet, b"datagram");
        assert_eq!(source, client.local_addr().unwrap());
        assert!(older.try_recv().is_err());

        endpoint
            .send_to(b"reply", source, &UdpTrafficContext::default())
            .await
            .unwrap();
        let mut buffer = [0; 16];
        let (length, _) =
            tokio::time::timeout(Duration::from_secs(5), client.recv_from(&mut buffer))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(&buffer[..length], b"reply");
    }
}
