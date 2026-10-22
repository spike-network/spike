//! Routes the connections WireGuard peers open through this node.
//!
//! Traffic to this node's tunnel addresses reaches local services on the
//! loopback interface, and DNS queries to them are answered by the resolver.
//! Everything else goes through rule matching like other forwarded clients.

use super::{handle_scoped_transparent_tcp, handle_transparent_dns_tcp};
use crate::runtime::capture::gateway::GatewayClientScope;
use crate::runtime::capture::tun_tcp::{TunPacketSink, TunUdpDatagram, TunUdpFlow};
use crate::runtime::capture::udp_session_table::{
    CLOSED_SESSION_PRUNE_INTERVAL, TransparentUdpCapture, TransparentUdpFlow,
    TransparentUdpSessionTable,
};
use crate::runtime::inbound;
use crate::runtime::outbound::wireguard::{PeerInboundHandler, PeerInboundIo, PeerTcpConnection};
use crate::runtime::snapshot::RuntimeSnapshot;
use crate::runtime::stats::{ConnectionLog, format_error_chain};
use anyhow::{Context, Result, ensure};
use arc_swap::ArcSwap;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Weak};
use std::time::Duration;
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio::task::{AbortHandle, JoinSet};
use tracing::{Instrument, debug, error, info};

const CAPTURE: &str = "WireGuard";
const TCP_KIND: &str = "wireguard-tcp";
const DNS_TCP_KIND: &str = "wireguard-dns-tcp";
const DNS_PORT: u16 = 53;
const MAX_LOOPBACK_UDP_FLOWS: usize = 256;
const UDP_BUFFER_SIZE: usize = 65_535;

/// Serves the inbound traffic of every WireGuard session that allows peer
/// access. It holds the runtime state weakly because the state owns the
/// policy engine that owns this handler.
pub(super) struct WireGuardPeerHandler {
    state: Weak<ArcSwap<RuntimeSnapshot>>,
    conn_log: Arc<ConnectionLog>,
    semaphore: Arc<Semaphore>,
    tcp_idle_timeout: Duration,
    udp_idle_timeout: Duration,
}

impl WireGuardPeerHandler {
    pub(super) fn new(
        state: Weak<ArcSwap<RuntimeSnapshot>>,
        conn_log: Arc<ConnectionLog>,
        semaphore: Arc<Semaphore>,
        tcp_idle_timeout: Duration,
        udp_idle_timeout: Duration,
    ) -> Arc<Self> {
        Arc::new(Self {
            state,
            conn_log,
            semaphore,
            tcp_idle_timeout,
            udp_idle_timeout,
        })
    }
}

impl PeerInboundHandler for WireGuardPeerHandler {
    #[cfg(target_os = "macos")]
    fn forward_host_packet<'a>(
        &'a self,
        packet: &'a [u8],
        local: &'a [IpAddr],
        replies: &'a TunPacketSink,
    ) -> futures_util::future::BoxFuture<'a, bool> {
        Box::pin(async move {
            let metrics = self.conn_log.runtime_metrics();
            metrics
                .peer_host
                .forward(packet, local, replies, self.udp_idle_timeout)
                .await
        })
    }

    fn attach(&self, io: PeerInboundIo) {
        let server = PeerServer {
            state: self.state.clone(),
            conn_log: Arc::clone(&self.conn_log),
            semaphore: Arc::clone(&self.semaphore),
            tcp_idle_timeout: self.tcp_idle_timeout,
            udp_idle_timeout: self.udp_idle_timeout,
            local: io.local_addresses.clone(),
        };
        tokio::spawn(server.run(io));
    }
}

struct PeerServer {
    state: Weak<ArcSwap<RuntimeSnapshot>>,
    conn_log: Arc<ConnectionLog>,
    semaphore: Arc<Semaphore>,
    tcp_idle_timeout: Duration,
    udp_idle_timeout: Duration,
    local: Vec<IpAddr>,
}

impl PeerServer {
    async fn run(self, io: PeerInboundIo) {
        let PeerInboundIo {
            mut tcp,
            mut udp,
            replies,
            ..
        } = io;
        let mut connections = JoinSet::new();
        let mut sessions =
            TransparentUdpSessionTable::new(TransparentUdpCapture::WireGuard(replies.clone()));
        let mut loopback = LoopbackUdp::new(replies.clone(), self.udp_idle_timeout);
        let dns_permits = Arc::new(Semaphore::new(crate::runtime::dns::MAX_HIJACK_INFLIGHT));
        let mut maintenance = tokio::time::interval(CLOSED_SESSION_PRUNE_INTERVAL);
        maintenance.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let (mut tcp_open, mut udp_open) = (true, true);
        info!(addresses = ?self.local, "WireGuard peer access started");

        while tcp_open || udp_open {
            tokio::select! {
                _ = maintenance.tick() => {
                    if sessions.has_state() {
                        sessions.maintain();
                    }
                    loopback.maintain();
                }
                _ = sessions.run_next_background() => {}
                Some(_) = connections.join_next(), if !connections.is_empty() => {}
                connection = tcp.recv(), if tcp_open => {
                    let Some(connection) = connection else {
                        tcp_open = false;
                        continue;
                    };
                    let Some(state) = self.state.upgrade() else {
                        break;
                    };
                    self.spawn_tcp(&mut connections, connection, &state);
                }
                datagram = udp.recv(), if udp_open => {
                    let Some(datagram) = datagram else {
                        udp_open = false;
                        continue;
                    };
                    let Some(state) = self.state.upgrade() else {
                        break;
                    };
                    let snapshot = state.load_full();
                    let flow = datagram.flow;
                    let to_self = self.local.contains(&flow.destination.ip());
                    if (to_self && flow.destination.port() == DNS_PORT)
                        || snapshot.dns.should_hijack(flow.destination)
                    {
                        let Ok(permit) = Arc::clone(&dns_permits).try_acquire_owned() else {
                            debug!(
                                source = %flow.source,
                                destination = %flow.destination,
                                "dropping WireGuard peer DNS query at concurrency limit"
                            );
                            continue;
                        };
                        let resolver = Arc::clone(&snapshot.dns);
                        let sink = replies.clone();
                        sessions.spawn_auxiliary(async move {
                            let _permit = permit;
                            match crate::runtime::dns::answer_udp_query_for_client(
                                &resolver,
                                &datagram.payload,
                                sink.max_udp_payload(),
                                flow.source,
                            )
                            .await
                            {
                                Ok(Some(response)) => {
                                    if let Err(error) = sink.send_udp_reply(flow, &response).await {
                                        debug!(error = %error, "dropping WireGuard peer DNS reply");
                                    }
                                }
                                Ok(None) => {}
                                Err(error) => {
                                    debug!(error = %error, "dropping malformed WireGuard peer DNS query");
                                }
                            }
                        });
                    } else if to_self {
                        if let Err(error) = loopback.send(datagram).await {
                            debug!(
                                source = %flow.source,
                                destination = %flow.destination,
                                error = %format_args!("{error:#}"),
                                "dropping WireGuard peer UDP datagram to this node"
                            );
                        }
                    } else if let Err(error) = sessions.handle_datagram(
                        TransparentUdpFlow {
                            source: flow.source,
                            destination: flow.destination,
                        },
                        datagram.payload,
                        snapshot,
                        &self.conn_log,
                        &self.semaphore,
                        self.udp_idle_timeout,
                        GatewayClientScope::Forwarded,
                    ) {
                        debug!(error = %error, "dropping WireGuard peer UDP datagram");
                    }
                }
            }
        }

        sessions.shutdown().await;
        connections.shutdown().await;
        info!(addresses = ?self.local, "WireGuard peer access stopped");
    }

    fn spawn_tcp(
        &self,
        connections: &mut JoinSet<()>,
        connection: PeerTcpConnection,
        state: &ArcSwap<RuntimeSnapshot>,
    ) {
        let PeerTcpConnection {
            stream,
            source,
            destination,
        } = connection;
        let Ok(permit) = Arc::clone(&self.semaphore).try_acquire_owned() else {
            debug!(
                %source,
                %destination,
                "dropping WireGuard peer connection at the connection limit"
            );
            return;
        };
        let snap = state.load_full();
        let conn_log = Arc::clone(&self.conn_log);
        let to_self = self.local.contains(&destination.ip());
        let tcp_idle_timeout = self.tcp_idle_timeout;
        let span = tracing::error_span!(
            "data_plane",
            connection = tracing::field::Empty,
            host = tracing::field::Empty,
            chain = tracing::field::Empty,
            rule = tracing::field::Empty
        );
        connections.spawn(
            async move {
                let _permit = permit;
                let result = if to_self && destination.port() == DNS_PORT {
                    handle_transparent_dns_tcp(
                        stream,
                        source,
                        destination,
                        conn_log,
                        Arc::clone(&snap.dns),
                        Arc::clone(&snap.process_metadata),
                        Arc::clone(&snap.client_metadata),
                        Arc::clone(&snap.devices),
                        Vec::new(),
                        GatewayClientScope::Forwarded,
                        DNS_TCP_KIND,
                        CAPTURE,
                    )
                    .await
                } else if to_self {
                    relay_to_loopback(stream, source, destination, conn_log, tcp_idle_timeout)
                        .await
                } else {
                    handle_scoped_transparent_tcp(
                        stream,
                        source,
                        destination,
                        Arc::clone(&snap.router),
                        Arc::clone(&snap.engine),
                        conn_log,
                        Arc::clone(&snap.general),
                        Arc::clone(&snap.dns),
                        Arc::clone(&snap.geoip),
                        Arc::clone(&snap.process_metadata),
                        Arc::clone(&snap.client_metadata),
                        Arc::clone(&snap.devices),
                        Vec::new(),
                        GatewayClientScope::Forwarded,
                        Arc::clone(&snap.http_inspect),
                        tcp_idle_timeout,
                        TCP_KIND,
                        DNS_TCP_KIND,
                        CAPTURE,
                    )
                    .await
                };
                if let Err(error) = result {
                    error!(peer = %source, target = %destination, error = %format_args!("{error:#}"), "WireGuard peer TCP connection error");
                }
            }
            .instrument(span),
        );
    }
}

/// Relays a peer connection to a service listening on this node.
async fn relay_to_loopback<S>(
    client: S,
    source: SocketAddr,
    destination: SocketAddr,
    conn_log: Arc<ConnectionLog>,
    tcp_idle_timeout: Duration,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let target = loopback(destination);
    let (activity, activity_receiver) = inbound::ConnectionActivity::channel();
    let mut connection = conn_log
        .start(
            source.to_string(),
            destination.ip().to_string(),
            destination.port(),
            "DIRECT".into(),
            TCP_KIND,
        )
        .await;
    let id = connection.id();
    activity.bind(id, connection.activity_marker());
    let result = connection
        .run(async {
            let remote = TcpStream::connect(target)
                .await
                .with_context(|| format!("connect to {target}"))?;
            info!(peer = %source, %target, id, capture = CAPTURE, "peer connection to this node");
            let client = inbound::ActivityStream::new(client, activity.clone());
            let remote = inbound::ActivityStream::remote(remote, activity);
            inbound::enforce_idle_timeout(
                inbound::relay(client, remote),
                activity_receiver,
                tcp_idle_timeout,
            )
            .await
        })
        .await;
    let killed = connection.kill_requested();
    if let Err(error) = &result
        && inbound::idle_timeout_duration(error).is_some()
    {
        conn_log.finish_idle_timeout(id).await;
        return Ok(());
    }
    conn_log
        .finish(
            id,
            result.is_ok(),
            result.as_ref().err().map(format_error_chain),
        )
        .await;
    if !killed {
        result?;
    }
    Ok(())
}

/// The loopback address of the same family as a tunnel address.
fn loopback(destination: SocketAddr) -> SocketAddr {
    let ip = match destination {
        SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
        SocketAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
    };
    SocketAddr::new(ip, destination.port())
}

/// UDP flows from peers to services on this node, one loopback socket each.
struct LoopbackUdp {
    replies: TunPacketSink,
    idle_timeout: Duration,
    flows: HashMap<TunUdpFlow, (Arc<UdpSocket>, AbortHandle)>,
    tasks: JoinSet<()>,
}

impl LoopbackUdp {
    fn new(replies: TunPacketSink, idle_timeout: Duration) -> Self {
        Self {
            replies,
            idle_timeout,
            flows: HashMap::new(),
            tasks: JoinSet::new(),
        }
    }

    async fn send(&mut self, datagram: TunUdpDatagram) -> Result<()> {
        let flow = datagram.flow;
        if let Some((socket, task)) = self.flows.get(&flow)
            && !task.is_finished()
        {
            socket.send(&datagram.payload).await?;
            return Ok(());
        }
        self.flows.remove(&flow);
        if self.flows.len() >= MAX_LOOPBACK_UDP_FLOWS {
            self.maintain();
        }
        ensure!(
            self.flows.len() < MAX_LOOPBACK_UDP_FLOWS,
            "too many UDP flows to this node"
        );
        let target = loopback(flow.destination);
        let bind = SocketAddr::new(target.ip(), flow.source.port());
        let socket =
            spike_transport::bind_udp_socket_with_preferred_address(bind, Default::default())?;
        socket
            .connect(target)
            .await
            .with_context(|| format!("connect to {target}"))?;
        let socket = Arc::new(socket);
        socket.send(&datagram.payload).await?;
        let task = self.tasks.spawn(forward_loopback_replies(
            Arc::clone(&socket),
            flow,
            self.replies.clone(),
            self.idle_timeout,
        ));
        self.flows.insert(flow, (socket, task));
        Ok(())
    }

    fn maintain(&mut self) {
        while self.tasks.try_join_next().is_some() {}
        self.flows.retain(|_, (_, task)| !task.is_finished());
    }
}

async fn forward_loopback_replies(
    socket: Arc<UdpSocket>,
    flow: TunUdpFlow,
    replies: TunPacketSink,
    idle_timeout: Duration,
) {
    let mut buffer = vec![0; UDP_BUFFER_SIZE];
    loop {
        match tokio::time::timeout(idle_timeout, socket.recv(&mut buffer)).await {
            Ok(Ok(len)) => {
                if let Err(error) = replies.send_udp_reply(flow, &buffer[..len]).await {
                    debug!(error = %error, "dropping WireGuard peer UDP reply");
                    return;
                }
            }
            Ok(Err(error)) => {
                debug!(destination = %flow.destination, error = %error, "WireGuard peer UDP flow to this node closed");
                return;
            }
            Err(_) => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::mpsc;

    fn sink() -> (TunPacketSink, mpsc::Receiver<Vec<u8>>) {
        let (packets, receiver) = mpsc::channel(8);
        (TunPacketSink::new(packets, 1420), receiver)
    }

    #[test]
    fn tunnel_addresses_map_to_loopback_of_the_same_family() {
        assert_eq!(
            loopback("192.0.2.1:8080".parse().unwrap()),
            "127.0.0.1:8080".parse().unwrap()
        );
        assert_eq!(
            loopback("[2001:db8::1]:53".parse().unwrap()),
            "[::1]:53".parse().unwrap()
        );
    }

    #[tokio::test]
    async fn udp_to_this_node_reaches_loopback_and_replies_return() {
        let service = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = service.local_addr().unwrap().port();
        let (replies, mut packets) = sink();
        let mut loopback = LoopbackUdp::new(replies, Duration::from_secs(5));
        let flow = TunUdpFlow {
            source: "192.0.2.2:40000".parse().unwrap(),
            destination: SocketAddr::new("192.0.2.1".parse().unwrap(), port),
        };
        loopback
            .send(TunUdpDatagram {
                flow,
                payload: b"ping".to_vec(),
            })
            .await
            .unwrap();
        let mut buffer = [0; 16];
        let (len, client) = service.recv_from(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..len], b"ping");
        service.send_to(b"pong", client).await.unwrap();

        let packet = tokio::time::timeout(Duration::from_secs(5), packets.recv())
            .await
            .unwrap()
            .unwrap();
        let reply = crate::runtime::capture::tun_tcp::parse_ipv4_udp_packet(&packet)
            .unwrap()
            .unwrap();
        assert_eq!(reply.flow.source, flow.destination);
        assert_eq!(reply.flow.destination, flow.source);
        assert_eq!(reply.payload, b"pong");

        loopback
            .send(TunUdpDatagram {
                flow,
                payload: b"again".to_vec(),
            })
            .await
            .unwrap();
        let (len, same_client) = service.recv_from(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..len], b"again");
        assert_eq!(same_client, client);
        assert_eq!(loopback.flows.len(), 1);
    }

    #[tokio::test]
    async fn peer_udp_preserves_a_free_source_port_and_falls_back_when_occupied() {
        for ip in [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ] {
            for occupied in [false, true] {
                let service = UdpSocket::bind(SocketAddr::new(ip, 0)).await.unwrap();
                let reservation = UdpSocket::bind(SocketAddr::new(ip, 0)).await.unwrap();
                let source_port = reservation.local_addr().unwrap().port();
                let reservation = occupied.then_some(reservation);
                let (replies, _) = sink();
                let mut relay = LoopbackUdp::new(replies, Duration::from_secs(5));
                let tunnel_ip: IpAddr = if ip.is_ipv4() {
                    "192.0.2.1"
                } else {
                    "2001:db8::1"
                }
                .parse()
                .unwrap();
                let flow = TunUdpFlow {
                    source: SocketAddr::new(tunnel_ip, source_port),
                    destination: SocketAddr::new(tunnel_ip, service.local_addr().unwrap().port()),
                };
                relay
                    .send(TunUdpDatagram {
                        flow,
                        payload: b"mock-payload".to_vec(),
                    })
                    .await
                    .unwrap();
                let mut buffer = [0; 32];
                let (len, source) =
                    tokio::time::timeout(Duration::from_secs(5), service.recv_from(&mut buffer))
                        .await
                        .unwrap()
                        .unwrap();
                assert_eq!(&buffer[..len], b"mock-payload");
                assert_eq!(source.port() == source_port, !occupied);
                relay.tasks.shutdown().await;
                drop(reservation);
            }
        }
    }

    #[tokio::test]
    async fn tcp_to_this_node_is_relayed_to_loopback() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let service = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = service.local_addr().unwrap().port();
        let conn_log = ConnectionLog::new(16);
        let (client, peer) = tokio::io::duplex(1024);
        let relay = tokio::spawn(relay_to_loopback(
            peer,
            "192.0.2.2:40000".parse().unwrap(),
            SocketAddr::new("192.0.2.1".parse().unwrap(), port),
            Arc::clone(&conn_log),
            Duration::from_secs(5),
        ));
        let (mut accepted, _) = service.accept().await.unwrap();
        let mut client = client;
        client.write_all(b"hello").await.unwrap();
        let mut buffer = [0; 5];
        accepted.read_exact(&mut buffer).await.unwrap();
        assert_eq!(&buffer, b"hello");
        accepted.write_all(b"world").await.unwrap();
        client.read_exact(&mut buffer).await.unwrap();
        assert_eq!(&buffer, b"world");
        drop(accepted);
        drop(client);
        relay.await.unwrap().unwrap();

        let (_, live, connections) = conn_log.snapshot().await;
        assert!(live.is_empty());
        assert_eq!(connections.len(), 1);
        assert_eq!(connections[0].kind, TCP_KIND);
        assert_eq!(connections[0].policy, "DIRECT");
    }
}
