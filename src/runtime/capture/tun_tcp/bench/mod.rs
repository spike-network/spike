use super::*;
use crate::runtime::network::tun_packet::TunUdpFlow;

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod driver;

pub use crate::runtime::capture::tun::vnet::bench as vnet;

pub fn internet_checksum(parts: &[&[u8]]) -> u16 {
    crate::runtime::network::tun_packet::internet_checksum(parts)
}

/// Encodes one UDP reply for `payload` and returns the bytes produced.
pub fn encode_udp_reply(payload: &[u8], ipv6: bool) -> usize {
    let flow = if ipv6 {
        TunUdpFlow {
            source: "[fd00::2]:40000".parse().expect("benchmark source"),
            destination: "[2001:db8::1]:443".parse().expect("benchmark destination"),
        }
    } else {
        TunUdpFlow {
            source: "192.0.2.10:40000".parse().expect("benchmark source"),
            destination: "198.51.100.1:443".parse().expect("benchmark destination"),
        }
    };
    let packets = if ipv6 {
        encode_ipv6_udp_reply(flow, payload, 1500, 7)
    } else {
        encode_ipv4_udp_reply(flow, payload, 1500, 7)
    }
    .expect("encode benchmark UDP reply");
    packets.iter().map(Vec::len).sum()
}

pub struct TunTransitionFixture {
    shared: Arc<SharedStack>,
}

impl TunTransitionFixture {
    pub fn new(flow_count: usize) -> Self {
        assert!(flow_count <= 10_000);
        let shared = Arc::new(
            SharedStack::new(&TunDeviceConfig::default())
                .expect("build TUN transition benchmark stack"),
        );
        let semaphore = Arc::new(Semaphore::new(flow_count));
        {
            let mut state = shared.lock().expect("lock TUN transition benchmark stack");
            for id in 0..flow_count {
                let flow = FlowKey {
                    source: SocketAddr::V4(SocketAddrV4::new(
                        Ipv4Addr::new(192, 0, 2, 10),
                        40_000 + id as u16,
                    )),
                    destination: SocketAddr::V4(SocketAddrV4::new(
                        Ipv4Addr::new(198, 18, 0, 2),
                        10_000 + id as u16,
                    )),
                };
                let permit = Arc::clone(&semaphore)
                    .try_acquire_owned()
                    .expect("benchmark connection permit");
                state
                    .add_listener(flow, permit)
                    .expect("add benchmark TUN flow");
                state
                    .flows
                    .get_mut(&flow)
                    .expect("benchmark flow was inserted")
                    .accepted = true;
            }
        }
        Self { shared }
    }

    /// Runs one stack turn while every flow is idle; its cost must not
    /// grow with the flow count.
    pub fn scan(&self) -> usize {
        poll_stack(&self.shared)
            .expect("poll TUN transition benchmark stack")
            .0
            .len()
    }
}

/// A client smoltcp stack wired to the TUN stack through the same frame
/// ingress and egress path the driver uses, so bulk transfers measure the
/// per-packet cost without a kernel device.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub struct TunTcpLoopback {
    ip_rewrite: IpRewriteRules,
    metrics: Arc<RuntimeMetrics>,
    shared: Arc<SharedStack>,
    semaphore: Arc<Semaphore>,
    udp_tx: mpsc::Sender<TunUdpDatagram>,
    _udp_rx: mpsc::Receiver<TunUdpDatagram>,
    icmp_tx: mpsc::Sender<TunIcmpPacket>,
    _icmp_rx: mpsc::Receiver<TunIcmpPacket>,
    ipv4_fragments: Ipv4FragmentReassembler,
    ipv6_fragments: Ipv6FragmentReassembler,
    framing: TunPacketFraming,
    read_buffer: Vec<u8>,
    client: Interface,
    client_device: ClientDevice,
    client_sockets: SocketSet<'static>,
    client_handle: SocketHandle,
    client_started: Instant,
    server: Option<TunAcceptedConnection>,
    payload: Vec<u8>,
    sink: Vec<u8>,
    /// Latency added to each packet in both directions.
    one_way_delay: Duration,
    /// Client packets in flight to the TUN stack, with their arrival time.
    uplink: VecDeque<(Instant, Vec<u8>)>,
    /// TUN stack packets in flight to the client, with their arrival time.
    downlink: VecDeque<(Instant, Vec<u8>)>,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
use crate::runtime::capture::tun::TunPacketFraming;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::{cell::RefCell, rc::Rc};

#[cfg(any(target_os = "linux", target_os = "macos"))]
type BufferPool = Rc<RefCell<Vec<Vec<u8>>>>;

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn pooled(pool: &BufferPool, len: usize) -> Vec<u8> {
    let mut buffer = pool.borrow_mut().pop().unwrap_or_default();
    buffer.clear();
    buffer.resize(len, 0);
    buffer
}

/// The harness side reuses its buffers so only the TUN stack allocates.
#[cfg(any(target_os = "linux", target_os = "macos"))]
struct ClientDevice {
    mtu: usize,
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
    pool: BufferPool,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
struct ClientRxToken {
    packet: Vec<u8>,
    pool: BufferPool,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl phy::RxToken for ClientRxToken {
    fn consume<R, F>(self, operation: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        let result = operation(&self.packet);
        self.pool.borrow_mut().push(self.packet);
        result
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
struct ClientTxToken<'a> {
    queue: &'a mut VecDeque<Vec<u8>>,
    pool: BufferPool,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl phy::TxToken for ClientTxToken<'_> {
    fn consume<R, F>(self, length: usize, operation: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut packet = pooled(&self.pool, length);
        let result = operation(&mut packet);
        self.queue.push_back(packet);
        result
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl phy::Device for ClientDevice {
    type RxToken<'a> = ClientRxToken;
    type TxToken<'a> = ClientTxToken<'a>;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let packet = self.rx.pop_front()?;
        Some((
            ClientRxToken {
                packet,
                pool: Rc::clone(&self.pool),
            },
            ClientTxToken {
                queue: &mut self.tx,
                pool: Rc::clone(&self.pool),
            },
        ))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(ClientTxToken {
            queue: &mut self.tx,
            pool: Rc::clone(&self.pool),
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut capabilities = DeviceCapabilities::default();
        capabilities.max_transmission_unit = self.mtu;
        capabilities.medium = Medium::Ip;
        capabilities
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl TunTcpLoopback {
    pub fn new() -> Self {
        Self::with_one_way_delay(Duration::ZERO)
    }

    /// A loopback whose packets take `delay` to cross in each direction,
    /// as for a gateway client on a high-latency link.
    pub fn with_one_way_delay(delay: Duration) -> Self {
        let config = TunDeviceConfig::default();
        let mtu = config.mtu as usize;
        #[cfg(target_os = "macos")]
        let framing = TunPacketFraming::Utun;
        #[cfg(not(target_os = "macos"))]
        let framing = TunPacketFraming::RawIp;
        let shared = Arc::new(SharedStack::new(&config).expect("build TUN loopback stack"));
        let (udp_tx, udp_rx) = mpsc::channel(1);
        let (icmp_tx, icmp_rx) = mpsc::channel(1);

        let mut client_device = ClientDevice {
            mtu,
            rx: VecDeque::new(),
            tx: VecDeque::new(),
            pool: Rc::default(),
        };
        let mut client = Interface::new(
            InterfaceConfig::new(HardwareAddress::Ip),
            &mut client_device,
            SmolInstant::ZERO,
        );
        client.update_ip_addrs(|addresses| {
            addresses
                .push(IpCidr::new(IpAddress::v4(192, 0, 2, 10), 24))
                .expect("client address fits");
        });
        client
            .routes_mut()
            .add_default_ipv4_route(Ipv4Addr::new(192, 0, 2, 1))
            .expect("client default route");
        let buffer = || tcp::SocketBuffer::new(vec![0; 1024 * 1024]);
        let mut socket = tcp::Socket::new(buffer(), buffer());
        socket.set_nagle_enabled(false);
        socket
            .connect(
                client.context(),
                (IpAddress::v4(198, 18, 0, 2), 443),
                40_000,
            )
            .expect("client connect");
        let mut client_sockets = SocketSet::new(Vec::new());
        let client_handle = client_sockets.add(socket);

        let mut fixture = Self {
            ip_rewrite: IpRewriteRules::default(),
            metrics: RuntimeMetrics::new(),
            shared,
            semaphore: Arc::new(Semaphore::new(1)),
            udp_tx,
            _udp_rx: udp_rx,
            icmp_tx,
            _icmp_rx: icmp_rx,
            ipv4_fragments: Ipv4FragmentReassembler::default(),
            ipv6_fragments: Ipv6FragmentReassembler::default(),
            framing,
            read_buffer: vec![0; framing.read_buffer_len(mtu)],
            client,
            client_device,
            client_sockets,
            client_handle,
            client_started: Instant::now(),
            server: None,
            payload: vec![0xA5; 64 * 1024],
            sink: vec![0; 64 * 1024],
            one_way_delay: delay,
            uplink: VecDeque::new(),
            downlink: VecDeque::new(),
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        while fixture.server.is_none() {
            assert!(Instant::now() < deadline, "TUN loopback handshake stalled");
            fixture.pump();
        }
        fixture
    }

    /// Client to TUN stack: the upload direction.
    pub fn upload(&mut self, bytes: usize) -> usize {
        let (mut sent, mut received) = (0, 0);
        let mut progress = Instant::now();
        while received < bytes {
            let socket = self
                .client_sockets
                .get_mut::<tcp::Socket<'_>>(self.client_handle);
            if sent < bytes && socket.can_send() {
                let end = (bytes - sent).min(self.payload.len());
                sent += socket
                    .send_slice(&self.payload[..end])
                    .expect("client send");
            }
            self.pump();
            let flow = self.server_flow();
            let mut state = self.shared.lock().expect("lock TUN loopback stack");
            let StackState { flows, ready, .. } = &mut *state;
            let record = flows.get_mut(&flow).expect("server flow is open");
            let socket = record.socket_mut();
            let mut read_any = false;
            while socket.can_recv() {
                let read = socket.recv_slice(&mut self.sink).expect("server receive");
                if read == 0 {
                    break;
                }
                received += read;
                read_any = true;
                progress = Instant::now();
            }
            if read_any {
                // As a stream read does, advertise the freed window.
                record.schedule(flow, ready);
            }
            drop(state);
            assert!(
                progress.elapsed() < Duration::from_secs(2),
                "TUN loopback upload stalled"
            );
        }
        received
    }

    /// TUN stack to client: the download direction.
    pub fn download(&mut self, bytes: usize) -> usize {
        let (mut sent, mut received) = (0, 0);
        let mut progress = Instant::now();
        while received < bytes {
            if sent < bytes {
                let flow = self.server_flow();
                let mut state = self.shared.lock().expect("lock TUN loopback stack");
                let StackState { flows, ready, .. } = &mut *state;
                let record = flows.get_mut(&flow).expect("server flow is open");
                let socket = record.socket_mut();
                if socket.can_send() {
                    let end = (bytes - sent).min(self.payload.len());
                    sent += socket
                        .send_slice(&self.payload[..end])
                        .expect("server send");
                    record.schedule(flow, ready);
                }
            }
            self.pump();
            let socket = self
                .client_sockets
                .get_mut::<tcp::Socket<'_>>(self.client_handle);
            while socket.can_recv() {
                let read = socket.recv_slice(&mut self.sink).expect("client receive");
                if read == 0 {
                    break;
                }
                received += read;
                progress = Instant::now();
            }
            assert!(
                progress.elapsed() < Duration::from_secs(2),
                "TUN loopback download stalled"
            );
        }
        received
    }

    fn server_flow(&self) -> FlowKey {
        self.server.as_ref().expect("server accepted").stream.flow
    }

    fn client_now(&self) -> SmolInstant {
        SmolInstant::from_millis(self.client_started.elapsed().as_millis() as i64)
    }

    fn pump(&mut self) {
        let now = self.client_now();
        self.client
            .poll(now, &mut self.client_device, &mut self.client_sockets);
        let arrival = Instant::now() + self.one_way_delay;
        self.uplink.extend(
            self.client_device
                .tx
                .drain(..)
                .map(|packet| (arrival, packet)),
        );
        while self
            .uplink
            .front()
            .is_some_and(|(arrival, _)| *arrival <= Instant::now())
        {
            let (_, packet) = self.uplink.pop_front().expect("due packet");
            // Model the kernel: the packet lands in the driver's reused read buffer.
            let (header, header_len) = self.framing.header(&packet).expect("frame header");
            let len = header_len + packet.len();
            self.read_buffer[..header_len].copy_from_slice(&header[..header_len]);
            self.read_buffer[header_len..len].copy_from_slice(&packet);
            self.client_device.pool.borrow_mut().push(packet);
            let buffer = self
                .shared
                .lock()
                .expect("lock TUN loopback stack")
                .device
                .take_buffer();
            TunPacketIngress {
                shared: &self.shared,
                semaphore: &self.semaphore,
                udp_tx: &self.udp_tx,
                icmp_tx: &self.icmp_tx,
                ipv4_fragments: &mut self.ipv4_fragments,
                ipv6_fragments: &mut self.ipv6_fragments,
                accepting: true,
                ip_rewrite: &self.ip_rewrite,
                metrics: &self.metrics,
                mtu: self.read_buffer.len(),
                ipv6_enabled: false,
            }
            .enqueue_frame(self.framing, &self.read_buffer[..len], buffer)
            .expect("TUN ingress");
        }
        let (accepted, _) = poll_stack(&self.shared).expect("poll TUN stack");
        if let Some(connection) = accepted.into_iter().next() {
            self.server = Some(connection);
        }
        let mut state = self.shared.lock().expect("lock TUN loopback stack");
        let arrival = Instant::now() + self.one_way_delay;
        while let Some(packet) = state.device.tx.pop_front() {
            // Model the kernel: it gathers the header and packet and copies them out.
            self.framing.header(&packet).expect("TUN egress frame");
            let mut buffer = pooled(&self.client_device.pool, packet.len());
            buffer.copy_from_slice(&packet);
            self.downlink.push_back((arrival, buffer));
            state.device.recycle(packet);
        }
        drop(state);
        while self
            .downlink
            .front()
            .is_some_and(|(arrival, _)| *arrival <= Instant::now())
        {
            let (_, packet) = self.downlink.pop_front().expect("due packet");
            self.client_device.rx.push_back(packet);
        }
        let now = self.client_now();
        self.client
            .poll(now, &mut self.client_device, &mut self.client_sockets);
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl Default for TunTcpLoopback {
    fn default() -> Self {
        Self::new()
    }
}
