//! The real TUN packet driver against a client TCP stack on the other end of a
//! datagram socket pair. Idle flows stay established on the driver side, so a
//! per-flow cost the driver pays on every wakeup shows up in the rates.

use super::*;
use anyhow::ensure;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixDatagram;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const CLIENT_ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);
const SERVER_ADDRESS: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);
const ACTIVE_CLIENT_PORT: u16 = 40_000;
const ACTIVE_SERVER_PORT: u16 = 443;
const FIRST_IDLE_CLIENT_PORT: u16 = 20_000;
const FIRST_IDLE_SERVER_PORT: u16 = 10_000;
const MAX_IDLE_FLOWS: usize = 10_000;
const UDP_CLIENT_PORT: u16 = 50_000;
const UDP_PAYLOAD_BYTES: usize = 1_200;
/// Datagrams the client writes per turn in the UDP ingress scenario.
const UDP_INGRESS_BURST: usize = 64;
const ECHO_BYTES: usize = 64;
const WARMUP: Duration = Duration::from_millis(500);
/// Kept below the driver's handshake timeout, which would abort the flows.
const SETUP_TIMEOUT: Duration = Duration::from_secs(25);

const CONNECTING: u8 = 0;
const ESTABLISHED: u8 = 1;
const READY: u8 = 2;
const RUNNING: u8 = 3;
const STOPPING: u8 = 4;
const STOPPED: u8 = 5;
const EXIT: u8 = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Scenario {
    /// Bulk TCP from the driver side to the client.
    Download,
    /// Bulk TCP from the client to the driver side.
    Upload,
    /// One 64-byte TCP request and its echo at a time.
    Echo,
    /// Client datagrams the driver reads and hands to the UDP relay.
    UdpIngress,
    /// Relay datagrams the driver writes to the client.
    UdpEgress,
}

impl Scenario {
    pub const ALL: [Self; 5] = [
        Self::Download,
        Self::Upload,
        Self::Echo,
        Self::UdpIngress,
        Self::UdpEgress,
    ];
}

#[derive(Debug, serde::Serialize)]
pub struct Report {
    pub scenario: Scenario,
    pub idle_flows: usize,
    pub seconds: f64,
    /// Payload delivered to the receiving side.
    pub payload_mb_per_s: f64,
    /// Datagrams the client read from or wrote to the socket pair; for
    /// [`Scenario::UdpIngress`], the offered load.
    pub tun_packets_per_s: f64,
    /// Mean request-to-echo time, for [`Scenario::Echo`] only.
    pub round_trip_us: Option<f64>,
}

#[derive(Default)]
struct Control {
    phase: AtomicU8,
    payload_bytes: AtomicU64,
    tun_packets: AtomicU64,
    round_trips: AtomicU64,
}

impl Control {
    fn phase(&self) -> u8 {
        self.phase.load(Ordering::Acquire)
    }

    fn set_phase(&self, phase: u8) {
        self.phase.store(phase, Ordering::Release);
    }

    fn wait_for_phase(&self, phase: u8) {
        let deadline = Instant::now() + SETUP_TIMEOUT;
        while self.phase() != phase {
            assert!(
                Instant::now() < deadline,
                "benchmark client did not reach phase {phase}"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    fn snapshot(&self) -> Snapshot {
        Snapshot {
            at: Instant::now(),
            payload_bytes: self.payload_bytes.load(Ordering::Relaxed),
            tun_packets: self.tun_packets.load(Ordering::Relaxed),
            round_trips: self.round_trips.load(Ordering::Relaxed),
        }
    }
}

struct Snapshot {
    at: Instant,
    payload_bytes: u64,
    tun_packets: u64,
    round_trips: u64,
}

/// Establishes `idle_flows` idle TCP flows and one active flow through the
/// driver, then measures `scenario` for `duration` after a short warmup.
pub fn run(scenario: Scenario, idle_flows: usize, duration: Duration) -> Report {
    assert!(idle_flows <= MAX_IDLE_FLOWS);
    let config = TunDeviceConfig::default();
    let mtu = config.mtu as usize;
    let (device, client_socket) =
        TunDevice::datagram_pair(config.clone()).expect("create the benchmark packet queue");
    device
        .enable_nonblocking_io()
        .expect("make the benchmark queue nonblocking");
    let shared = Arc::new(SharedStack::new(&config).expect("build benchmark TUN stack"));
    let semaphore = Arc::new(Semaphore::new(idle_flows + 1));
    let (accepted_tx, mut accepted) = mpsc::unbounded_channel();
    let (udp_tx, udp_incoming) = mpsc::channel(UDP_PACKET_CHANNEL_SIZE);
    let (packet_tx, packet_rx) = mpsc::channel(UDP_PACKET_CHANNEL_SIZE);
    let (icmp_tx, _icmp_rx) = mpsc::channel(UDP_PACKET_CHANNEL_SIZE);
    let (commands, command_rx) = mpsc::unbounded_channel();
    let sink = TunPacketSink::new(packet_tx, mtu);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("build TUN driver benchmark runtime");
    let ip_rewrite = Arc::new(IpRewriteRules::default());
    let driver = runtime.spawn(run_tun_driver(
        device,
        Arc::from([shared]),
        0,
        DriverFragments::Local(FragmentReassemblers::default()),
        semaphore,
        move || TunIngressPolicy {
            udp_priority: true,
            ip_rewrite: Arc::clone(&ip_rewrite),
        },
        DriverChannels {
            accepted: accepted_tx,
            udp_incoming: udp_tx,
            udp_outbound: packet_rx,
            icmp_incoming: icmp_tx,
            commands: command_rx,
        },
        TunDriverConfig {
            mtu,
            ipv6_enabled: false,
            metrics: RuntimeMetrics::new(),
        },
    ));
    let control = Arc::new(Control::default());
    let client = {
        let control = Arc::clone(&control);
        std::thread::Builder::new()
            .name("tun-bench-client".into())
            .spawn(move || Client::new(client_socket, idle_flows, mtu).run(scenario, &control))
            .expect("spawn benchmark client")
    };

    let mut connections = runtime.block_on(async {
        tokio::time::timeout(SETUP_TIMEOUT, async {
            let mut connections = Vec::with_capacity(idle_flows + 1);
            while connections.len() <= idle_flows {
                let connection = accepted
                    .recv()
                    .await
                    .expect("benchmark driver stopped during setup");
                connections.push(connection);
            }
            connections
        })
        .await
        .expect("benchmark flows did not establish")
    });
    let active = connections
        .iter()
        .position(|connection| connection.destination.port() == ACTIVE_SERVER_PORT)
        .map(|index| connections.swap_remove(index))
        .expect("the active benchmark flow was accepted");
    control.set_phase(ESTABLISHED);
    control.wait_for_phase(READY);
    let server = runtime.spawn(serve(
        scenario,
        active.stream,
        udp_incoming,
        sink,
        Arc::clone(&control),
    ));
    control.set_phase(RUNNING);
    std::thread::sleep(WARMUP);
    let start = control.snapshot();
    std::thread::sleep(duration);
    let end = control.snapshot();

    server.abort();
    // The client stops using the socket pair before the driver closes its end.
    control.set_phase(STOPPING);
    control.wait_for_phase(STOPPED);
    let _ = commands.send(DriverCommand::Shutdown);
    runtime
        .block_on(driver)
        .expect("join benchmark driver")
        .expect("benchmark driver failed");
    control.set_phase(EXIT);
    client.join().expect("benchmark client panicked");
    drop(connections);
    runtime.shutdown_timeout(Duration::from_secs(1));

    let seconds = end.at.duration_since(start.at).as_secs_f64();
    let payload_bytes = end.payload_bytes - start.payload_bytes;
    // Datagrams the driver drops under overload are part of the measurement;
    // a stalled TCP flow or reply stream means the fixture is broken.
    assert!(
        payload_bytes > 0 || scenario == Scenario::UdpIngress,
        "{scenario:?} with {idle_flows} idle flows made no progress"
    );
    Report {
        scenario,
        idle_flows,
        seconds,
        payload_mb_per_s: payload_bytes as f64 / seconds / 1e6,
        tun_packets_per_s: (end.tun_packets - start.tun_packets) as f64 / seconds,
        round_trip_us: (scenario == Scenario::Echo)
            .then(|| seconds * 1e6 / (end.round_trips - start.round_trips) as f64),
    }
}

/// The application side of the active flow and of the UDP relay.
async fn serve(
    scenario: Scenario,
    mut stream: TunTcpStream,
    mut udp_incoming: mpsc::Receiver<TunUdpDatagram>,
    sink: TunPacketSink,
    control: Arc<Control>,
) -> Result<()> {
    match scenario {
        Scenario::Download => {
            let payload = vec![0xA5; 64 * 1024];
            loop {
                stream.write_all(&payload).await?;
            }
        }
        Scenario::Upload => {
            let mut buffer = vec![0; 64 * 1024];
            loop {
                let read = stream.read(&mut buffer).await?;
                ensure!(read > 0, "benchmark client closed the upload");
                control
                    .payload_bytes
                    .fetch_add(read as u64, Ordering::Relaxed);
            }
        }
        Scenario::Echo => {
            let mut request = [0; ECHO_BYTES];
            loop {
                stream.read_exact(&mut request).await?;
                stream.write_all(&request).await?;
            }
        }
        Scenario::UdpIngress => {
            while let Some(datagram) = udp_incoming.recv().await {
                control
                    .payload_bytes
                    .fetch_add(datagram.payload.len() as u64, Ordering::Relaxed);
            }
            Ok(())
        }
        Scenario::UdpEgress => {
            let flow = TunUdpFlow {
                source: SocketAddr::from((CLIENT_ADDRESS, UDP_CLIENT_PORT)),
                destination: SocketAddr::from((SERVER_ADDRESS, ACTIVE_SERVER_PORT)),
            };
            let payload = vec![0xA5; UDP_PAYLOAD_BYTES];
            loop {
                sink.send_udp_reply(flow, &payload).await?;
            }
        }
    }
}

/// The client kernel: a smoltcp stack reading and writing the socket pair.
struct Client {
    socket: UnixDatagram,
    mtu: usize,
    interface: Interface,
    device: ClientDevice,
    sockets: SocketSet<'static>,
    active: SocketHandle,
    started: Instant,
    buffer: Vec<u8>,
    /// Echo bytes received for the outstanding request, if one was sent.
    echo_received: Option<usize>,
    /// The last write found the driver's queue full.
    full: bool,
}

impl Client {
    fn new(socket: UnixDatagram, idle_flows: usize, mtu: usize) -> Self {
        socket
            .set_nonblocking(true)
            .expect("make the benchmark client nonblocking");
        let mut device = ClientDevice {
            mtu,
            rx: VecDeque::new(),
            tx: VecDeque::new(),
            pool: Rc::default(),
        };
        let mut interface = Interface::new(
            InterfaceConfig::new(HardwareAddress::Ip),
            &mut device,
            SmolInstant::ZERO,
        );
        interface.update_ip_addrs(|addresses| {
            addresses
                .push(IpCidr::new(IpAddress::Ipv4(CLIENT_ADDRESS), 24))
                .expect("client address fits");
        });
        interface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Addr::new(192, 0, 2, 1))
            .expect("client default route");
        let mut sockets = SocketSet::new(Vec::new());
        let mut connect = |buffer_bytes: usize, local_port: u16, remote_port: u16| {
            let buffer = || tcp::SocketBuffer::new(vec![0; buffer_bytes]);
            let mut socket = tcp::Socket::new(buffer(), buffer());
            socket.set_nagle_enabled(false);
            socket
                .connect(
                    interface.context(),
                    (IpAddress::Ipv4(SERVER_ADDRESS), remote_port),
                    local_port,
                )
                .expect("client connect");
            sockets.add(socket)
        };
        for index in 0..idle_flows as u16 {
            connect(
                1024,
                FIRST_IDLE_CLIENT_PORT + index,
                FIRST_IDLE_SERVER_PORT + index,
            );
        }
        // Connected last, so it follows every idle flow on the driver side.
        let active = connect(1024 * 1024, ACTIVE_CLIENT_PORT, ACTIVE_SERVER_PORT);
        Self {
            socket,
            mtu,
            interface,
            device,
            sockets,
            active,
            started: Instant::now(),
            buffer: vec![0xA5; 64 * 1024],
            echo_received: None,
            full: false,
        }
    }

    fn run(mut self, scenario: Scenario, control: &Control) {
        let datagram = udp_ingress_datagram();
        loop {
            let phase = control.phase();
            match phase {
                CONNECTING | READY | RUNNING => {}
                ESTABLISHED => {
                    self.forget_idle_flows();
                    control.set_phase(READY);
                }
                STOPPING => {
                    control.set_phase(STOPPED);
                    continue;
                }
                STOPPED => {
                    std::thread::sleep(Duration::from_millis(1));
                    continue;
                }
                EXIT => return,
                _ => unreachable!("unknown benchmark phase {phase}"),
            }
            let running = phase == RUNNING;
            let mut progress = self.receive(control, running && scenario == Scenario::UdpEgress);
            progress |= self.poll();
            if running {
                progress |= self.exchange(scenario, control, &datagram);
                progress |= self.poll();
            }
            progress |= self.transmit(control);
            if !progress {
                self.wait();
            }
        }
    }

    /// Drops the client half of the idle flows without a FIN or RST, so the
    /// driver side stays established and silent.
    fn forget_idle_flows(&mut self) {
        // A removed socket leaves a slot that every poll still scans, so the
        // active socket moves to a set of its own.
        let active = self.sockets.remove(self.active);
        self.sockets = SocketSet::new(Vec::with_capacity(1));
        self.active = self.sockets.add(active);
    }

    fn now(&self) -> SmolInstant {
        SmolInstant::from_micros(
            i64::try_from(self.started.elapsed().as_micros()).unwrap_or(i64::MAX),
        )
    }

    fn poll(&mut self) -> bool {
        let now = self.now();
        self.interface
            .poll(now, &mut self.device, &mut self.sockets)
            != PollResult::None
    }

    /// Reads every queued datagram. UDP payloads are counted and dropped
    /// when `count_udp`; everything else goes to the client stack.
    fn receive(&mut self, control: &Control, count_udp: bool) -> bool {
        let mut progress = false;
        loop {
            let mut packet = pooled(&self.device.pool, self.mtu + 64);
            let read = match self.socket.recv(&mut packet) {
                Ok(read) => read,
                Err(error) => {
                    self.device.pool.borrow_mut().push(packet);
                    match error.kind() {
                        io::ErrorKind::WouldBlock => return progress,
                        io::ErrorKind::Interrupted => continue,
                        _ => panic!("benchmark client read failed: {error}"),
                    }
                }
            };
            assert!(read > 0, "benchmark driver closed its socket");
            packet.truncate(read);
            progress = true;
            control.tun_packets.fetch_add(1, Ordering::Relaxed);
            if count_udp && packet.get(9) == Some(&17) {
                control
                    .payload_bytes
                    .fetch_add(read.saturating_sub(28) as u64, Ordering::Relaxed);
                self.device.pool.borrow_mut().push(packet);
            } else {
                self.device.rx.push_back(packet);
            }
        }
    }

    /// Runs the scenario's application work on the client side.
    fn exchange(&mut self, scenario: Scenario, control: &Control, datagram: &[u8]) -> bool {
        match scenario {
            Scenario::Download => {
                let socket = self.sockets.get_mut::<tcp::Socket<'_>>(self.active);
                let mut received = 0;
                while let Ok(read @ 1..) = socket.recv_slice(&mut self.buffer) {
                    received += read;
                }
                control
                    .payload_bytes
                    .fetch_add(received as u64, Ordering::Relaxed);
                received > 0
            }
            Scenario::Upload => {
                let socket = self.sockets.get_mut::<tcp::Socket<'_>>(self.active);
                socket.send_slice(&self.buffer).expect("client upload") > 0
            }
            Scenario::Echo => {
                let socket = self.sockets.get_mut::<tcp::Socket<'_>>(self.active);
                let Some(received) = self.echo_received else {
                    let sent = socket
                        .send_slice(&self.buffer[..ECHO_BYTES])
                        .expect("client echo request");
                    assert_eq!(sent, ECHO_BYTES, "echo request must fit the send buffer");
                    self.echo_received = Some(0);
                    return true;
                };
                let read = socket
                    .recv_slice(&mut self.buffer[received..ECHO_BYTES])
                    .expect("client echo response");
                if read == 0 {
                    return false;
                }
                if received + read == ECHO_BYTES {
                    control.round_trips.fetch_add(1, Ordering::Relaxed);
                    control
                        .payload_bytes
                        .fetch_add(ECHO_BYTES as u64, Ordering::Relaxed);
                    self.echo_received = None;
                } else {
                    self.echo_received = Some(received + read);
                }
                true
            }
            Scenario::UdpIngress => {
                let mut sent = 0;
                while sent < UDP_INGRESS_BURST {
                    if !send_datagram(&self.socket, datagram) {
                        self.full = true;
                        break;
                    }
                    sent += 1;
                }
                control
                    .tun_packets
                    .fetch_add(sent as u64, Ordering::Relaxed);
                sent > 0
            }
            Scenario::UdpEgress => false,
        }
    }

    fn transmit(&mut self, control: &Control) -> bool {
        let mut sent = 0;
        while let Some(packet) = self.device.tx.pop_front() {
            if !send_datagram(&self.socket, &packet) {
                self.device.tx.push_front(packet);
                self.full = true;
                break;
            }
            self.device.pool.borrow_mut().push(packet);
            sent += 1;
        }
        control.tun_packets.fetch_add(sent, Ordering::Relaxed);
        sent > 0
    }

    fn wait(&mut self) {
        let full = std::mem::take(&mut self.full);
        if full && cfg!(target_os = "macos") {
            // A full macOS datagram receiver fails sends with ENOBUFS but
            // never reports the sender unwritable, so back off briefly.
            std::thread::sleep(Duration::from_micros(20));
            return;
        }
        let now = self.now();
        let timeout = self
            .interface
            .poll_delay(now, &self.sockets)
            .map_or(10, |delay| delay.total_millis().min(10));
        let mut descriptor = libc::pollfd {
            fd: self.socket.as_raw_fd(),
            events: if full {
                libc::POLLIN | libc::POLLOUT
            } else {
                libc::POLLIN
            },
            revents: 0,
        };
        // SAFETY: one valid pollfd whose descriptor stays open for the call.
        unsafe { libc::poll(&mut descriptor, 1, timeout as libc::c_int) };
    }
}

/// A client datagram to the driver, built as a reply in the other direction.
fn udp_ingress_datagram() -> Vec<u8> {
    let flow = TunUdpFlow {
        source: SocketAddr::from((SERVER_ADDRESS, ACTIVE_SERVER_PORT)),
        destination: SocketAddr::from((CLIENT_ADDRESS, UDP_CLIENT_PORT)),
    };
    let mut packets = encode_ipv4_udp_reply(flow, &[0xA5; UDP_PAYLOAD_BYTES], 1500, 1)
        .expect("encode benchmark datagram");
    assert_eq!(packets.len(), 1, "benchmark datagram must fit the MTU");
    packets.remove(0)
}

/// Sends one datagram; `false` means the peer's queue is full.
fn send_datagram(socket: &UnixDatagram, packet: &[u8]) -> bool {
    loop {
        match socket.send(packet) {
            Ok(written) => {
                assert_eq!(written, packet.len(), "short datagram write");
                return true;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock
                    || error.raw_os_error() == Some(libc::ENOBUFS) =>
            {
                return false;
            }
            Err(error) => panic!("benchmark client write failed: {error}"),
        }
    }
}
