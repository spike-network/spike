use super::*;

pub(crate) struct TunAcceptedConnection {
    pub stream: TunTcpStream,
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub permit: OwnedSemaphorePermit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct FlowKey {
    pub(super) source: SocketAddr,
    pub(super) destination: SocketAddr,
}

impl Hash for FlowKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        // Every captured segment is looked up by its flow, so the addresses
        // and ports go in as a few whole words rather than one write per field.
        match (self.source, self.destination) {
            (SocketAddr::V4(source), SocketAddr::V4(destination)) => state.write_u64(
                u64::from(source.ip().to_bits()) << 32 | u64::from(destination.ip().to_bits()),
            ),
            (SocketAddr::V6(source), SocketAddr::V6(destination)) => {
                state.write_u128(source.ip().to_bits());
                state.write_u128(destination.ip().to_bits());
            }
            // Captured flows never mix families.
            (source, destination) => {
                source.ip().hash(state);
                destination.ip().hash(state);
            }
        }
        state.write_u32(u32::from(self.source.port()) << 16 | u32::from(self.destination.port()));
    }
}

pub(super) struct FlowRecord {
    /// A set holding only this flow's socket, so a segment can reach no other
    /// flow's socket, and polling one flow costs the same at any flow count.
    pub(super) sockets: SocketSet<'static>,
    pub(super) handle: SocketHandle,
    pub(super) permit: Option<OwnedSemaphorePermit>,
    pub(super) handshake_deadline: SmolInstant,
    pub(super) accepted: bool,
    pub(super) owner_dropped: bool,
    pub(super) abort_after_egress: bool,
    /// When an ownerless half-closed flow is reset if still open.
    pub(super) linger_deadline: Option<SmolInstant>,
    /// The deadline this flow holds in the stack's timer set.
    pub(super) timer: Option<SmolInstant>,
    /// Whether the flow waits in the stack's ready queue.
    pub(super) queued: bool,
    /// Whether the receive buffer counts against the wide receive budget.
    pub(super) wide_receive: bool,
}

impl FlowRecord {
    pub(super) fn socket(&self) -> &tcp::Socket<'static> {
        self.sockets.get::<tcp::Socket<'static>>(self.handle)
    }

    pub(super) fn socket_mut(&mut self) -> &mut tcp::Socket<'static> {
        self.sockets.get_mut::<tcp::Socket<'static>>(self.handle)
    }

    pub(super) fn handshake_pending(&self) -> bool {
        !self.accepted && !self.owner_dropped
    }

    /// Queues the flow for the next egress pass.
    pub(super) fn schedule(&mut self, flow: FlowKey, ready: &mut VecDeque<FlowKey>) {
        if !self.queued {
            self.queued = true;
            ready.push_back(flow);
        }
    }
}

pub(super) struct StackState {
    pub(super) interface: Interface,
    pub(super) device: QueueDevice,
    pub(super) flows: HashMap<FlowKey, FlowRecord>,
    /// Captured segments in arrival order, each with the flow it names.
    pub(super) ingress: VecDeque<(FlowKey, Vec<u8>)>,
    /// Holds no sockets, so a segment for an unknown flow is answered with a
    /// reset.
    pub(super) unmatched: SocketSet<'static>,
    /// Flows with segments to send or state to settle, each queued once.
    pub(super) ready: VecDeque<FlowKey>,
    /// Each flow's next socket timer or handshake deadline.
    pub(super) timers: BTreeSet<(SmolInstant, FlowKey)>,
    /// Flows holding a linger deadline.
    pub(super) lingering: usize,
    /// Bytes held by open flows' wide receive buffers.
    pub(super) wide_receive_bytes: usize,
    pub(super) started: Instant,
}

/// Combined RX + TX buffer bytes counted for one flow within the wide-buffer
/// budget, keeping total memory capped at `TCP_WIDE_RECEIVE_BUDGET`.
pub(super) const TCP_WIDE_FLOW_BUFFER_BYTES: usize = TCP_WIDE_RECEIVE_BUFFER_SIZE * 2;

impl StackState {
    pub(super) fn new(config: &TunDeviceConfig) -> Result<Self> {
        let mut device = QueueDevice::new(config.mtu as usize);
        let mut interface_config = InterfaceConfig::new(HardwareAddress::Ip);
        interface_config.random_seed = rand::random();
        let mut interface = Interface::new(interface_config, &mut device, SmolInstant::ZERO);
        let address = config.ipv4_address.address();
        let prefix = config.ipv4_address.prefix();
        interface.update_ip_addrs(|addresses| {
            addresses
                .push(IpCidr::new(IpAddress::Ipv4(address), prefix))
                .expect("one IPv4 address must fit in smoltcp interface storage");
            if let Some(address) = config.ipv6_address {
                addresses
                    .push(IpCidr::new(
                        IpAddress::Ipv6(address.address()),
                        address.prefix(),
                    ))
                    .expect("one IPv6 address must fit in smoltcp interface storage");
            }
        });
        interface.set_any_ip(true);
        interface
            .routes_mut()
            .add_default_ipv4_route(address)
            .context("install in-memory AnyIP route for TUN TCP stack")?;
        if config.ipv6_address.is_some() {
            interface
                .routes_mut()
                .add_default_ipv6_route(Ipv6Addr::UNSPECIFIED)
                .context("install in-memory IPv6 AnyIP route for TUN TCP stack")?;
        }
        Ok(Self {
            interface,
            device,
            flows: HashMap::new(),
            ingress: VecDeque::new(),
            unmatched: SocketSet::new(Vec::new()),
            ready: VecDeque::new(),
            timers: BTreeSet::new(),
            lingering: 0,
            wide_receive_bytes: 0,
            started: Instant::now(),
        })
    }

    pub(super) fn now(&self) -> SmolInstant {
        let elapsed = self.started.elapsed().as_millis();
        SmolInstant::from_millis(i64::try_from(elapsed).unwrap_or(i64::MAX))
    }

    pub(super) fn add_listener(
        &mut self,
        flow: FlowKey,
        permit: OwnedSemaphorePermit,
    ) -> Result<()> {
        let wide_receive =
            self.wide_receive_bytes + TCP_WIDE_FLOW_BUFFER_BYTES <= TCP_WIDE_RECEIVE_BUDGET;
        let buffer_size = if wide_receive {
            TCP_WIDE_RECEIVE_BUFFER_SIZE
        } else {
            TCP_BUFFER_SIZE
        };
        let rx_buffer = tcp::SocketBuffer::new(vec![0; buffer_size]);
        let tx_buffer = tcp::SocketBuffer::new(vec![0; buffer_size]);
        let mut socket = tcp::Socket::new(rx_buffer, tx_buffer);
        socket.set_nagle_enabled(false);
        socket.set_ack_delay(None);
        socket.set_timeout(Some(smoltcp::time::Duration::from_secs(60)));
        socket.set_keep_alive(Some(smoltcp::time::Duration::from_secs(30)));
        let endpoint = IpEndpoint::new(
            IpAddress::from(flow.destination.ip()),
            flow.destination.port(),
        );
        socket
            .listen(endpoint)
            .with_context(|| format!("listen for transparent TCP flow at {endpoint}"))?;
        let mut sockets = SocketSet::new(Vec::with_capacity(1));
        let handle = sockets.add(socket);
        let handshake_deadline = self.now() + smoltcp::time::Duration::from(TCP_HANDSHAKE_TIMEOUT);
        self.timers.insert((handshake_deadline, flow));
        self.flows.insert(
            flow,
            FlowRecord {
                sockets,
                handle,
                permit: Some(permit),
                handshake_deadline,
                accepted: false,
                owner_dropped: false,
                abort_after_egress: false,
                linger_deadline: None,
                timer: Some(handshake_deadline),
                queued: false,
                wide_receive,
            },
        );
        if wide_receive {
            self.wide_receive_bytes += TCP_WIDE_FLOW_BUFFER_BYTES;
        }
        Ok(())
    }

    pub(super) fn abort_unaccepted(&mut self) {
        let Self { flows, ready, .. } = self;
        for (flow, record) in flows.iter_mut() {
            if !record.accepted {
                record.socket_mut().abort();
                record.owner_dropped = true;
                record.abort_after_egress = true;
                record.schedule(*flow, ready);
            }
        }
    }

    /// Hands each captured segment to its own flow's socket alone.
    pub(super) fn poll_ingress(&mut self, now: SmolInstant) {
        let Self {
            interface,
            device,
            flows,
            ingress,
            unmatched,
            ready,
            timers,
            lingering,
            wide_receive_bytes,
            ..
        } = self;
        for _ in 0..MAX_STACK_POLLS_PER_TURN {
            // A segment may be answered at once, so it needs transmit room.
            if !device.tx_has_room() {
                break;
            }
            let Some((flow, packet)) = ingress.pop_front() else {
                break;
            };
            device.push_rx(packet);
            match flows.get_mut(&flow) {
                Some(record) => {
                    interface.poll_ingress_single(now, device, &mut record.sockets);
                    if !record.accepted && record.socket().state() == tcp::State::Listen {
                        remove_flow(flows, timers, lingering, wide_receive_bytes, &flow);
                    } else {
                        record.schedule(flow, ready);
                    }
                }
                None => {
                    interface.poll_ingress_single(now, device, unmatched);
                }
            }
            debug_assert!(device.rx_is_empty());
        }
    }

    /// Queues every flow whose timer has come due.
    pub(super) fn expire_timers(&mut self, now: SmolInstant) {
        while let Some(&(deadline, flow)) = self.timers.first() {
            if deadline > now {
                break;
            }
            self.timers.pop_first();
            if let Some(record) = self.flows.get_mut(&flow) {
                record.timer = None;
                record.schedule(flow, &mut self.ready);
            }
        }
    }

    /// Sends what each queued flow has pending, then accepts or retires the
    /// flow and files its next timer.
    pub(super) fn poll_egress(
        &mut self,
        shared: &Arc<SharedStack>,
        now: SmolInstant,
    ) -> Vec<TunAcceptedConnection> {
        let mut accepted = Vec::new();
        // Flows queued during this pass wait for the next one.
        for _ in 0..self.ready.len() {
            let Self {
                interface,
                device,
                flows,
                ready,
                timers,
                lingering,
                wide_receive_bytes,
                ..
            } = self;
            if !device.tx_has_room() {
                break;
            }
            let Some(flow) = ready.pop_front() else {
                break;
            };
            let Some(record) = flows.get_mut(&flow) else {
                continue;
            };
            record.queued = false;
            if record.handshake_pending() && now >= record.handshake_deadline {
                record.socket_mut().abort();
                record.owner_dropped = true;
                record.abort_after_egress = true;
            }
            // A peer that never finishes a half-closed flow is reset.
            if record
                .linger_deadline
                .is_some_and(|deadline| now >= deadline)
            {
                record.socket_mut().abort();
                record.abort_after_egress = true;
            }
            let drained = loop {
                if !device.tx_has_room() {
                    break false;
                }
                if matches!(
                    interface.poll_egress(now, device, &mut record.sockets),
                    PollResult::None
                ) {
                    break true;
                }
            };
            if !drained {
                // Resume after the other queued flows once the device drains.
                record.schedule(flow, ready);
                break;
            }
            let socket = record.socket();
            let established = matches!(
                socket.state(),
                tcp::State::Established | tcp::State::CloseWait
            );
            let closed = !socket.is_open();
            if record.handshake_pending() && established {
                record.accepted = true;
                let permit = record
                    .permit
                    .take()
                    .expect("unaccepted flow must retain its connection permit");
                accepted.push(TunAcceptedConnection {
                    stream: TunTcpStream::new(Arc::clone(shared), flow),
                    source: flow.source,
                    destination: flow.destination,
                    permit,
                });
            } else if (!record.accepted && closed)
                || (record.owner_dropped && (record.abort_after_egress || closed))
            {
                remove_flow(flows, timers, lingering, wide_receive_bytes, &flow);
                continue;
            }
            let mut next = interface.poll_at(now, &record.sockets);
            if record.handshake_pending() {
                next = Some(next.map_or(record.handshake_deadline, |deadline| {
                    deadline.min(record.handshake_deadline)
                }));
            }
            if let Some(linger) = record.linger_deadline {
                next = Some(next.map_or(linger, |deadline| deadline.min(linger)));
            }
            if record.timer != next {
                if let Some(deadline) = record.timer {
                    timers.remove(&(deadline, flow));
                }
                if let Some(deadline) = next {
                    timers.insert((deadline, flow));
                }
                record.timer = next;
            }
        }
        accepted
    }

    /// How long the driver may sleep before the stack needs polling again.
    pub(super) fn poll_delay(&self, now: SmolInstant) -> Duration {
        if !self.ready.is_empty() {
            return Duration::from_millis(1);
        }
        self.timers
            .first()
            .map_or(MAX_DRIVER_SLEEP, |&(deadline, _)| {
                if deadline <= now {
                    if self.device.is_tx_full() {
                        Duration::from_millis(1)
                    } else {
                        Duration::ZERO
                    }
                } else {
                    let millis = (deadline - now).total_millis();
                    Duration::from_millis(millis.clamp(1, 1_000))
                }
            })
    }

    pub(super) fn poll_turn(
        &mut self,
        shared: &Arc<SharedStack>,
    ) -> (Vec<TunAcceptedConnection>, Duration) {
        let now = self.now();
        self.interface.poll_maintenance(now);
        self.poll_ingress(now);
        self.expire_timers(now);
        let accepted = self.poll_egress(shared, now);
        (accepted, self.poll_delay(now))
    }

    pub(super) fn handle_ip_rewrite_packet(&mut self, packet: Vec<u8>, metrics: &RuntimeMetrics) {
        if packet.is_empty() {
            self.device.recycle(packet);
        } else if !self.device.try_push_tx_or_recycle(packet) {
            metrics.record_ip_rewrite_response_drop();
        }
    }

    pub(super) fn recycle_packet(&self, packet: Vec<u8>) {
        self.device.recycle(packet);
    }

    pub(super) fn has_flow(&self, flow: &FlowKey) -> bool {
        self.flows.contains_key(flow)
    }

    pub(super) fn has_ingress_room(&self) -> bool {
        self.ingress.len() < MAX_DEVICE_PACKET_QUEUE
    }

    pub(super) fn enqueue_ingress(&mut self, flow: FlowKey, packet: Vec<u8>) {
        if self.has_ingress_room() {
            self.ingress.push_back((flow, packet));
        }
    }

    pub(super) fn prepare_driver_turn(
        &mut self,
        written_buffer: &mut Option<Vec<u8>>,
        ingress_buffer: &mut Vec<u8>,
        udp_priority: bool,
        pending_udp_outbound: &mut Option<Vec<u8>>,
        pending_fifo_outbound: &mut Option<Vec<u8>>,
    ) -> (bool, bool) {
        if let Some(buffer) = written_buffer.take() {
            self.device.recycle(buffer);
        }
        if ingress_buffer.capacity() == 0 {
            *ingress_buffer = self.device.take_buffer();
        }
        if !udp_priority && pending_udp_outbound.is_some() && self.device.tx_has_room() {
            self.device
                .push_tx(pending_udp_outbound.take().expect("pending packet checked"));
        }
        if pending_fifo_outbound.is_none() {
            *pending_fifo_outbound = self.device.pop_tx();
        }
        (
            self.ingress.len() < MAX_DEVICE_PACKET_QUEUE,
            self.device.tx_has_room(),
        )
    }

    pub(super) fn advance_write_batch(
        &mut self,
        written_buffer: &mut Option<Vec<u8>>,
        pending_fifo_outbound: &mut Option<Vec<u8>>,
    ) {
        if let Some(buffer) = written_buffer.take() {
            self.device.recycle(buffer);
        }
        if pending_fifo_outbound.is_none() {
            *pending_fifo_outbound = self.device.pop_tx();
        }
    }

    pub(super) fn push_outbound_packet(&mut self, packet: Vec<u8>) {
        self.device.push_tx(packet);
    }

    pub(super) fn next_ingress_buffer_if_ready(&self) -> Option<Vec<u8>> {
        (self.ingress.len() < MAX_DEVICE_PACKET_QUEUE).then(|| self.device.take_buffer())
    }
}

pub(super) struct SharedStack {
    state: Mutex<StackState>,
    notify: tokio::sync::Notify,
}

impl SharedStack {
    pub(super) fn new(config: &TunDeviceConfig) -> Result<Self> {
        Ok(Self {
            state: Mutex::new(StackState::new(config)?),
            notify: tokio::sync::Notify::new(),
        })
    }

    pub(super) fn lock(&self) -> io::Result<MutexGuard<'_, StackState>> {
        self.state
            .lock()
            .map_err(|_| io::Error::other("TUN TCP stack lock poisoned"))
    }

    pub(super) fn notify_one(&self) {
        self.notify.notify_one();
    }

    pub(super) async fn notified(&self) {
        self.notify.notified().await;
    }
}

/// An async byte stream backed by one bounded smoltcp TCP socket.
pub(crate) struct TunTcpStream {
    shared: Arc<SharedStack>,
    pub(super) flow: FlowKey,
    write_shutdown: bool,
}

impl TunTcpStream {
    pub(super) fn new(shared: Arc<SharedStack>, flow: FlowKey) -> Self {
        Self {
            shared,
            flow,
            write_shutdown: false,
        }
    }
}

impl AsyncRead for TunTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut state = match self.shared.lock() {
            Ok(state) => state,
            Err(error) => return Poll::Ready(Err(error)),
        };
        let StackState { flows, ready, .. } = &mut *state;
        let Some(record) = flows.get_mut(&self.flow) else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TUN TCP flow is no longer active",
            )));
        };
        let socket = record.socket_mut();
        if socket.can_recv() {
            let result = socket.recv_slice(buffer.initialize_unfilled());
            match result {
                Ok(read) => {
                    buffer.advance(read);
                    // The freed window may need advertising.
                    record.schedule(self.flow, ready);
                    drop(state);
                    self.shared.notify_one();
                    Poll::Ready(Ok(()))
                }
                Err(error) => Poll::Ready(Err(io::Error::other(error))),
            }
        } else if socket.may_recv() {
            socket.register_recv_waker(cx.waker());
            Poll::Pending
        } else {
            match socket.recv_slice(&mut []) {
                Err(tcp::RecvError::Finished) => Poll::Ready(Ok(())),
                Err(tcp::RecvError::InvalidState) => Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "captured TCP peer reset the connection",
                ))),
                Ok(_) => Poll::Ready(Ok(())),
            }
        }
    }
}

impl AsyncWrite for TunTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buffer.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut state = match self.shared.lock() {
            Ok(state) => state,
            Err(error) => return Poll::Ready(Err(error)),
        };
        let StackState { flows, ready, .. } = &mut *state;
        let Some(record) = flows.get_mut(&self.flow) else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TUN TCP flow is no longer active",
            )));
        };
        let socket = record.socket_mut();
        if socket.can_send() {
            let result = socket.send_slice(buffer).map_err(io::Error::other);
            record.schedule(self.flow, ready);
            drop(state);
            self.shared.notify_one();
            Poll::Ready(result)
        } else if socket.may_send() {
            socket.register_send_waker(cx.waker());
            Poll::Pending
        } else {
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "captured TCP peer closed the write half",
            )))
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.shared.notify_one();
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let mut state = match this.shared.lock() {
            Ok(state) => state,
            Err(error) => return Poll::Ready(Err(error)),
        };
        let StackState { flows, ready, .. } = &mut *state;
        let Some(record) = flows.get_mut(&this.flow) else {
            this.write_shutdown = true;
            return Poll::Ready(Ok(()));
        };
        let mut should_notify = false;
        if !this.write_shutdown {
            if record.socket().may_send() {
                record.socket_mut().close();
                record.schedule(this.flow, ready);
                should_notify = true;
            }
            this.write_shutdown = true;
        }
        let socket = record.socket_mut();
        if socket.send_queue() > 0 && socket.is_open() {
            socket.register_send_waker(cx.waker());
            record.schedule(this.flow, ready);
            drop(state);
            this.shared.notify_one();
            return Poll::Pending;
        }
        drop(state);
        if should_notify {
            this.shared.notify_one();
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for TunTcpStream {
    fn drop(&mut self) {
        let Ok(mut state) = self.shared.lock() else {
            return;
        };
        let now = state.now();
        let StackState {
            flows,
            ready,
            lingering,
            ..
        } = &mut *state;
        let Some(record) = flows.get_mut(&self.flow) else {
            return;
        };
        let linger = self.write_shutdown && *lingering < MAX_LINGERING_FLOWS;
        if linger {
            *lingering += 1;
            record.linger_deadline = Some(now + smoltcp::time::Duration::from(TCP_LINGER_TIMEOUT));
        } else {
            record.socket_mut().abort();
        }
        record.owner_dropped = true;
        record.abort_after_egress = !linger;
        record.schedule(self.flow, ready);
        drop(state);
        self.shared.notify_one();
    }
}

/// Packet buffers kept for reuse; enough for a full transmit burst.
pub(super) const MAX_POOLED_PACKET_BUFFERS: usize = 128;
/// Pooled buffers may exceed the MTU up to this size before being dropped.
pub(super) const MIN_POOLED_PACKET_CAPACITY: usize = 4096;

pub(super) struct QueueDevice {
    pub(super) mtu: usize,
    pub(super) rx: VecDeque<Vec<u8>>,
    pub(super) tx: VecDeque<Vec<u8>>,
    /// Buffers of consumed or written packets, reused so steady traffic
    /// does not allocate per packet.
    pub(super) pool: RefCell<Vec<Vec<u8>>>,
}

impl QueueDevice {
    pub(super) fn new(mtu: usize) -> Self {
        Self {
            mtu,
            rx: VecDeque::new(),
            tx: VecDeque::new(),
            pool: RefCell::new(Vec::new()),
        }
    }

    /// Returns an empty buffer, reusing a pooled one when available.
    pub(super) fn take_buffer(&self) -> Vec<u8> {
        self.pool.borrow_mut().pop().unwrap_or_default()
    }

    pub(super) fn recycle(&self, buffer: Vec<u8>) {
        recycle_packet_buffer(&self.pool, buffer, self.mtu);
    }

    pub(super) fn tx_has_room(&self) -> bool {
        self.tx.len() < MAX_DEVICE_PACKET_QUEUE
    }

    pub(super) fn is_tx_full(&self) -> bool {
        !self.tx_has_room()
    }

    pub(super) fn push_tx(&mut self, packet: Vec<u8>) {
        self.tx.push_back(packet);
    }

    pub(super) fn try_push_tx_or_recycle(&mut self, packet: Vec<u8>) -> bool {
        if self.tx.len() < MAX_DEVICE_PACKET_QUEUE {
            self.tx.push_back(packet);
            true
        } else {
            self.recycle(packet);
            false
        }
    }

    pub(super) fn pop_tx(&mut self) -> Option<Vec<u8>> {
        self.tx.pop_front()
    }

    pub(super) fn push_rx(&mut self, packet: Vec<u8>) {
        self.rx.push_back(packet);
    }

    pub(super) fn rx_is_empty(&self) -> bool {
        self.rx.is_empty()
    }
}

pub(super) fn recycle_packet_buffer(pool: &RefCell<Vec<Vec<u8>>>, mut buffer: Vec<u8>, mtu: usize) {
    // Oversized buffers, such as reassembled fragments, are not worth keeping.
    let mut pool = pool.borrow_mut();
    if pool.len() < MAX_POOLED_PACKET_BUFFERS
        && buffer.capacity() != 0
        && buffer.capacity() <= mtu.saturating_mul(2).max(MIN_POOLED_PACKET_CAPACITY)
    {
        buffer.clear();
        pool.push(buffer);
    }
}

impl phy::Device for QueueDevice {
    type RxToken<'a> = QueueRxToken<'a>;
    type TxToken<'a> = QueueTxToken<'a>;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        if self.tx.len() >= MAX_DEVICE_PACKET_QUEUE {
            return None;
        }
        let mtu = self.mtu;
        self.rx.pop_front().map(|packet| {
            (
                QueueRxToken {
                    packet,
                    pool: &self.pool,
                    mtu,
                },
                QueueTxToken {
                    queue: &mut self.tx,
                    pool: &self.pool,
                },
            )
        })
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        (self.tx.len() < MAX_DEVICE_PACKET_QUEUE).then_some(QueueTxToken {
            queue: &mut self.tx,
            pool: &self.pool,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut capabilities = DeviceCapabilities::default();
        capabilities.max_transmission_unit = self.mtu;
        capabilities.max_burst_size = Some(64);
        capabilities.medium = Medium::Ip;
        capabilities
    }
}

pub(super) struct QueueRxToken<'a> {
    packet: Vec<u8>,
    pool: &'a RefCell<Vec<Vec<u8>>>,
    mtu: usize,
}

impl phy::RxToken for QueueRxToken<'_> {
    fn consume<R, F>(self, operation: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        let result = operation(&self.packet);
        recycle_packet_buffer(self.pool, self.packet, self.mtu);
        result
    }
}

pub(super) struct QueueTxToken<'a> {
    queue: &'a mut VecDeque<Vec<u8>>,
    pool: &'a RefCell<Vec<Vec<u8>>>,
}

impl phy::TxToken for QueueTxToken<'_> {
    fn consume<R, F>(self, length: usize, operation: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut packet = self.pool.borrow_mut().pop().unwrap_or_default();
        packet.resize(length, 0);
        let result = operation(&mut packet);
        self.queue.push_back(packet);
        result
    }
}

fn remove_flow(
    flows: &mut HashMap<FlowKey, FlowRecord>,
    timers: &mut BTreeSet<(SmolInstant, FlowKey)>,
    lingering: &mut usize,
    wide_receive_bytes: &mut usize,
    flow: &FlowKey,
) {
    let Some(record) = flows.remove(flow) else {
        return;
    };
    if let Some(deadline) = record.timer {
        timers.remove(&(deadline, *flow));
    }
    if record.linger_deadline.is_some() {
        *lingering -= 1;
    }
    if record.wide_receive {
        *wide_receive_bytes -= TCP_WIDE_FLOW_BUFFER_BYTES;
    }
}

fn is_initial_syn(flags: u8) -> bool {
    flags & (0x02 | 0x10 | 0x04 | 0x01) == 0x02
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ParsedTcpPacket {
    pub(super) flow: FlowKey,
    pub(super) initial_syn: bool,
}

pub(super) fn parse_ipv4_tcp_packet(
    packet: &[u8],
) -> std::result::Result<Option<ParsedTcpPacket>, &'static str> {
    let Some(version_and_header_length) = packet.first().copied() else {
        return Err("empty IP packet");
    };
    if version_and_header_length >> 4 != 4 {
        return Ok(None);
    }
    if packet.len() < 20 {
        return Err("IPv4 packet is shorter than its minimum header");
    }
    let ip_header_length = usize::from(version_and_header_length & 0x0f) * 4;
    if ip_header_length < 20 || packet.len() < ip_header_length {
        return Err("IPv4 header length is invalid");
    }
    let total_length = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if total_length < ip_header_length || total_length > packet.len() {
        return Err("IPv4 total length is invalid");
    }
    let fragment = u16::from_be_bytes([packet[6], packet[7]]);
    if fragment & 0x3fff != 0 || packet[9] != 6 {
        return Ok(None);
    }
    if internet_checksum(&[&packet[..ip_header_length]]) != 0 {
        return Err("IPv4 header checksum is invalid");
    }
    if total_length < ip_header_length + 20 {
        return Err("IPv4 total length does not contain a TCP header");
    }
    let tcp = &packet[ip_header_length..total_length];
    let tcp_header_length = usize::from(tcp[12] >> 4) * 4;
    if tcp_header_length < 20 || tcp_header_length > tcp.len() {
        return Err("TCP header length is invalid");
    }
    let source_ip = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let destination_ip = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    let source_port = u16::from_be_bytes([tcp[0], tcp[1]]);
    let destination_port = u16::from_be_bytes([tcp[2], tcp[3]]);
    if !valid_unicast_ip_endpoint(IpAddr::V4(source_ip), source_port)
        || !valid_unicast_ip_endpoint(IpAddr::V4(destination_ip), destination_port)
    {
        return Err("TCP flow endpoints must be unicast addresses and nonzero ports");
    }
    let tcp_len =
        u16::try_from(tcp.len()).map_err(|_| "IPv4 TCP segment exceeds maximum IPv4 length")?;
    let mut pseudo_header = [0u8; 12];
    pseudo_header[..4].copy_from_slice(&source_ip.octets());
    pseudo_header[4..8].copy_from_slice(&destination_ip.octets());
    pseudo_header[9] = 6;
    pseudo_header[10..12].copy_from_slice(&tcp_len.to_be_bytes());
    if internet_checksum(&[&pseudo_header, tcp]) != 0 {
        return Err("IPv4 TCP checksum is invalid");
    }
    let flags = tcp[13];
    Ok(Some(ParsedTcpPacket {
        flow: FlowKey {
            source: SocketAddr::V4(SocketAddrV4::new(source_ip, source_port)),
            destination: SocketAddr::V4(SocketAddrV4::new(destination_ip, destination_port)),
        },
        initial_syn: is_initial_syn(flags),
    }))
}

pub(super) fn parse_ipv6_tcp_packet(
    packet: &[u8],
) -> std::result::Result<Option<ParsedTcpPacket>, &'static str> {
    let Some(transport) = parse_ipv6_transport(packet)? else {
        return Ok(None);
    };
    if transport.next_header != 6 {
        return Ok(None);
    }
    if transport.total_len < transport.offset + 20 {
        return Err("IPv6 packet does not contain a TCP header");
    }
    let tcp = &packet[transport.offset..transport.total_len];
    let tcp_header_len = usize::from(tcp[12] >> 4) * 4;
    if tcp_header_len < 20 || tcp_header_len > tcp.len() {
        return Err("IPv6 TCP header length is invalid");
    }
    let source_port = u16::from_be_bytes([tcp[0], tcp[1]]);
    let destination_port = u16::from_be_bytes([tcp[2], tcp[3]]);
    if !valid_unicast_ip_endpoint(IpAddr::V6(transport.source), source_port)
        || !valid_unicast_ip_endpoint(IpAddr::V6(transport.destination), destination_port)
    {
        return Err("IPv6 TCP flow endpoints must be unicast addresses and nonzero ports");
    }
    let pseudo_header =
        ipv6_pseudo_header(transport.source, transport.destination, tcp.len(), 6)
            .map_err(|_| "IPv6 TCP pseudo-header length exceeds the supported packet size")?;
    if internet_checksum(&[&pseudo_header, tcp]) != 0 {
        return Err("IPv6 TCP checksum is invalid");
    }
    Ok(Some(ParsedTcpPacket {
        flow: FlowKey {
            source: SocketAddr::V6(SocketAddrV6::new(transport.source, source_port, 0, 0)),
            destination: SocketAddr::V6(SocketAddrV6::new(
                transport.destination,
                destination_port,
                0,
                0,
            )),
        },
        initial_syn: is_initial_syn(tcp[13]),
    }))
}

/// Runs one stack turn. Its cost follows the segments, due timers, and flows
/// with pending work, not the number of open flows.
pub(super) fn poll_stack(
    shared: &Arc<SharedStack>,
) -> Result<(Vec<TunAcceptedConnection>, Duration)> {
    let mut state = shared.lock()?;
    Ok(state.poll_turn(shared))
}
