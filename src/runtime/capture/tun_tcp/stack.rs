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
    /// Per-stack budget for wide receive/send buffers (sharded across queues).
    wide_receive_budget: usize,
    pub(super) started: Instant,
}

/// Combined RX + TX buffer bytes counted for one flow within the wide-buffer
/// budget, keeping total memory capped at `TCP_WIDE_RECEIVE_BUDGET`.
pub(super) const TCP_WIDE_FLOW_BUFFER_BYTES: usize = TCP_WIDE_RECEIVE_BUFFER_SIZE * 2;

impl StackState {
    #[cfg(test)]
    pub(super) fn new(config: &TunDeviceConfig) -> Result<Self> {
        Self::with_checksum_offload(config, false)
    }

    #[cfg(test)]
    pub(super) fn with_checksum_offload(
        config: &TunDeviceConfig,
        checksum_offload: bool,
    ) -> Result<Self> {
        Self::with_checksum_offload_and_budget(config, checksum_offload, TCP_WIDE_RECEIVE_BUDGET)
    }

    pub(super) fn with_checksum_offload_and_budget(
        config: &TunDeviceConfig,
        checksum_offload: bool,
        wide_receive_budget: usize,
    ) -> Result<Self> {
        let mut device = QueueDevice::with_checksum_offload(config.mtu as usize, checksum_offload);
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
            wide_receive_budget,
            started: Instant::now(),
        })
    }

    pub(super) fn smol_now(&self, now: Instant) -> SmolInstant {
        let elapsed = now.saturating_duration_since(self.started).as_millis();
        SmolInstant::from_millis(i64::try_from(elapsed).unwrap_or(i64::MAX))
    }

    pub(super) fn now(&self) -> SmolInstant {
        self.smol_now(Instant::now())
    }

    #[cfg(any(test, feature = "bench-internals"))]
    pub(super) fn add_listener(
        &mut self,
        flow: FlowKey,
        permit: OwnedSemaphorePermit,
    ) -> Result<()> {
        let now = self.now();
        self.add_listener_at(flow, permit, now)
    }

    pub(super) fn add_listener_at(
        &mut self,
        flow: FlowKey,
        permit: OwnedSemaphorePermit,
        now: SmolInstant,
    ) -> Result<()> {
        let wide_receive =
            self.wide_receive_bytes + TCP_WIDE_FLOW_BUFFER_BYTES <= self.wide_receive_budget;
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
        let handshake_deadline = now + smoltcp::time::Duration::from(TCP_HANDSHAKE_TIMEOUT);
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

    #[cfg(any(test, feature = "bench-internals"))]
    pub(super) fn poll_turn(
        &mut self,
        shared: &Arc<SharedStack>,
    ) -> (Vec<TunAcceptedConnection>, Duration) {
        let now = self.now();
        self.poll_turn_at(shared, now)
    }

    pub(super) fn poll_turn_at(
        &mut self,
        shared: &Arc<SharedStack>,
        now: SmolInstant,
    ) -> (Vec<TunAcceptedConnection>, Duration) {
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

    #[cfg(any(test, feature = "bench-internals"))]
    pub(super) fn recycle_packet(&self, packet: Vec<u8>) {
        self.device.recycle(packet);
    }

    pub(super) fn has_flow(&self, flow: &FlowKey) -> bool {
        self.flows.contains_key(flow)
    }

    pub(super) fn has_ingress_room(&self) -> bool {
        self.ingress.len() < MAX_DEVICE_PACKET_QUEUE
    }

    pub(super) fn ingress_room(&self) -> usize {
        MAX_DEVICE_PACKET_QUEUE.saturating_sub(self.ingress.len())
    }

    pub(super) fn enqueue_ingress(&mut self, flow: FlowKey, packet: Vec<u8>) {
        if self.has_ingress_room() {
            self.ingress.push_back((flow, packet));
        } else {
            self.device.recycle(packet);
        }
    }

    pub(super) fn admit_and_enqueue_tcp(
        &mut self,
        parsed: ClassifiedTcp,
        packet: Vec<u8>,
        semaphore: &Arc<Semaphore>,
        accepting: bool,
        now: SmolInstant,
    ) {
        if parsed.initial_syn && !self.has_flow(&parsed.flow) {
            if !accepting || !self.has_ingress_room() {
                self.device.recycle(packet);
                return;
            }
            let permit = match Arc::clone(semaphore).try_acquire_owned() {
                Ok(permit) => permit,
                Err(_) => {
                    tracing::warn!(
                        source = %parsed.flow.source,
                        destination = %parsed.flow.destination,
                        "connection limit reached, dropping TUN TCP SYN"
                    );
                    self.device.recycle(packet);
                    return;
                }
            };
            if let Err(error) = self.add_listener_at(parsed.flow, permit, now) {
                tracing::debug!(
                    source = %parsed.flow.source,
                    destination = %parsed.flow.destination,
                    error = %error,
                    "dropping unaddressable TUN TCP SYN"
                );
                self.device.recycle(packet);
                return;
            }
        }
        self.enqueue_ingress(parsed.flow, packet);
    }

    /// Commits a staged ingress batch (IP rewrites + TCP packets + SYN admissions),
    /// polls smoltcp once at `now`, drains immediate outbound TX packets into `batch`,
    /// and refills local RX buffers — all within one lock acquisition.
    pub(super) fn commit_ingress_batch(
        &mut self,
        shared: &Arc<SharedStack>,
        semaphore: &Arc<Semaphore>,
        accepting: bool,
        metrics: &RuntimeMetrics,
        now: Instant,
        batch: &mut DriverBatchBuffers,
    ) -> DriverTurnOutcome {
        shared.clear_dirty();
        self.reclaim_local_buffers(batch);
        self.drain_egress_batch(batch);
        for response in batch.staged_rewrites.drain(..) {
            self.handle_ip_rewrite_packet(response, metrics);
        }
        let smol_now = self.smol_now(now);
        for (parsed, packet) in batch.staged_tcp.drain(..) {
            self.admit_and_enqueue_tcp(parsed, packet, semaphore, accepting, smol_now);
        }
        let (accepted, delay) = self.poll_turn_at(shared, smol_now);
        self.drain_egress_batch(batch);
        self.refill_local_buffers(batch);
        DriverTurnOutcome {
            accepted,
            delay,
            ingress_room: self.ingress_room(),
            can_enqueue_udp_reply: self.device.tx_has_room(),
        }
    }

    /// Synchronizes driver state after an egress batch or wakeup in one lock:
    /// recycles written buffers, flushes non-priority UDP, polls smoltcp once,
    /// drains up to batch capacity of TX packets, and refills local RX buffers.
    pub(super) fn sync_driver_turn(
        &mut self,
        shared: &Arc<SharedStack>,
        now: Instant,
        udp_priority: bool,
        pending_udp_outbound: &mut Option<Vec<u8>>,
        batch: &mut DriverBatchBuffers,
    ) -> DriverTurnOutcome {
        shared.clear_dirty();
        self.reclaim_local_buffers(batch);
        self.drain_egress_batch(batch);
        if !udp_priority && pending_udp_outbound.is_some() && self.device.tx_has_room() {
            self.device
                .push_tx(pending_udp_outbound.take().expect("pending packet checked"));
        }
        let smol_now = self.smol_now(now);
        let (accepted, delay) = self.poll_turn_at(shared, smol_now);
        self.drain_egress_batch(batch);
        self.refill_local_buffers(batch);
        DriverTurnOutcome {
            accepted,
            delay,
            ingress_room: self.ingress_room(),
            can_enqueue_udp_reply: self.device.tx_has_room(),
        }
    }

    pub(super) fn drain_egress_batch(&mut self, batch: &mut DriverBatchBuffers) {
        while batch.tx_batch.len() < batch.tx_batch_limit {
            let Some(packet) = self.device.pop_tx() else {
                break;
            };
            batch.tx_batch.push_back(packet);
        }
    }

    fn reclaim_local_buffers(&self, batch: &mut DriverBatchBuffers) {
        for buffer in batch.local_buffers.drain(..) {
            self.device.recycle(buffer);
        }
    }

    fn refill_local_buffers(&self, batch: &mut DriverBatchBuffers) {
        while batch.local_buffers.len() < batch.rx_buffer_target {
            let Some(buffer) = self.device.try_take_pooled_buffer() else {
                break;
            };
            batch.local_buffers.push(buffer);
        }
    }

    pub(super) fn push_outbound_packet(&mut self, packet: Vec<u8>) {
        self.device.push_tx(packet);
    }
}

pub(super) struct DriverTurnOutcome {
    pub(super) accepted: Vec<TunAcceptedConnection>,
    pub(super) delay: Duration,
    pub(super) ingress_room: usize,
    pub(super) can_enqueue_udp_reply: bool,
}

/// Driver-local buffers shared across batched ingress and egress cycles so the
/// TUN loop runs without per-packet `StackState` lock acquisitions.
pub(super) struct DriverBatchBuffers {
    tx_batch: VecDeque<Vec<u8>>,
    local_buffers: Vec<Vec<u8>>,
    staged_tcp: Vec<(ClassifiedTcp, Vec<u8>)>,
    staged_rewrites: Vec<Vec<u8>>,
    rx_buffer_target: usize,
    tx_batch_limit: usize,
}

impl DriverBatchBuffers {
    pub(super) fn new(rx_buffer_target: usize, tx_batch_limit: usize) -> Self {
        Self {
            tx_batch: VecDeque::with_capacity(tx_batch_limit),
            local_buffers: Vec::with_capacity(rx_buffer_target.saturating_add(tx_batch_limit)),
            staged_tcp: Vec::with_capacity(rx_buffer_target),
            staged_rewrites: Vec::new(),
            rx_buffer_target,
            tx_batch_limit,
        }
    }

    /// A reused buffer still holds the bytes of its last packet.
    pub(super) fn take_rx_buffer(&mut self) -> Vec<u8> {
        self.local_buffers.pop().unwrap_or_default()
    }

    /// Like [`recycle_packet_buffer`], keeps the packet's bytes in the buffer.
    pub(super) fn recycle_local(&mut self, buffer: Vec<u8>, mtu: usize) {
        if self.local_buffers.len() < MAX_POOLED_PACKET_BUFFERS
            && buffer.capacity() != 0
            && buffer.capacity() <= mtu.saturating_mul(2).max(MIN_POOLED_PACKET_CAPACITY)
        {
            self.local_buffers.push(buffer);
        }
    }

    pub(super) fn stage_tcp(&mut self, parsed: ClassifiedTcp, packet: Vec<u8>) {
        self.staged_tcp.push((parsed, packet));
    }

    pub(super) fn stage_rewrite(&mut self, packet: Vec<u8>) {
        self.staged_rewrites.push(packet);
    }

    pub(super) fn has_staged_ingress(&self) -> bool {
        !self.staged_tcp.is_empty() || !self.staged_rewrites.is_empty()
    }

    pub(super) fn staged_tcp_len(&self) -> usize {
        self.staged_tcp.len()
    }

    pub(super) fn has_tx_ready(&self) -> bool {
        !self.tx_batch.is_empty()
    }

    pub(super) fn front_tx(&self) -> Option<&Vec<u8>> {
        self.tx_batch.front()
    }

    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
    pub(super) fn tx_queue(&self) -> &VecDeque<Vec<u8>> {
        &self.tx_batch
    }

    pub(super) fn pop_tx(&mut self) -> Option<Vec<u8>> {
        self.tx_batch.pop_front()
    }

    #[cfg(test)]
    pub(super) fn tx_len(&self) -> usize {
        self.tx_batch.len()
    }

    #[cfg(test)]
    pub(super) fn local_buffer_count(&self) -> usize {
        self.local_buffers.len()
    }
}

pub(super) struct SharedStack {
    state: Mutex<StackState>,
    notify: tokio::sync::Notify,
    dirty: std::sync::atomic::AtomicBool,
    accepting: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    lock_count: std::sync::atomic::AtomicUsize,
}

impl SharedStack {
    #[cfg(any(test, feature = "bench-internals"))]
    pub(super) fn new(config: &TunDeviceConfig) -> Result<Self> {
        Self::with_checksum_offload(config, false)
    }

    #[cfg(any(test, feature = "bench-internals"))]
    pub(super) fn with_checksum_offload(
        config: &TunDeviceConfig,
        checksum_offload: bool,
    ) -> Result<Self> {
        Self::with_checksum_offload_and_budget(config, checksum_offload, TCP_WIDE_RECEIVE_BUDGET)
    }

    pub(super) fn with_checksum_offload_and_budget(
        config: &TunDeviceConfig,
        checksum_offload: bool,
        wide_receive_budget: usize,
    ) -> Result<Self> {
        Ok(Self {
            state: Mutex::new(StackState::with_checksum_offload_and_budget(
                config,
                checksum_offload,
                wide_receive_budget,
            )?),
            notify: tokio::sync::Notify::new(),
            dirty: std::sync::atomic::AtomicBool::new(false),
            accepting: std::sync::atomic::AtomicBool::new(true),
            #[cfg(test)]
            lock_count: std::sync::atomic::AtomicUsize::new(0),
        })
    }

    pub(super) fn is_accepting(&self) -> bool {
        self.accepting.load(std::sync::atomic::Ordering::Acquire)
    }

    pub(super) fn stop_accepting(&self) {
        self.accepting
            .store(false, std::sync::atomic::Ordering::Release);
    }

    pub(super) fn lock(&self) -> io::Result<MutexGuard<'_, StackState>> {
        #[cfg(test)]
        self.lock_count
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.state
            .lock()
            .map_err(|_| io::Error::other("TUN TCP stack lock poisoned"))
    }

    pub(super) fn notify_one(&self) {
        self.dirty.store(true, std::sync::atomic::Ordering::Release);
        self.notify.notify_one();
    }

    pub(super) fn is_dirty(&self) -> bool {
        self.dirty.load(std::sync::atomic::Ordering::Acquire)
    }

    pub(super) fn clear_dirty(&self) {
        self.dirty
            .store(false, std::sync::atomic::Ordering::Release);
    }

    pub(super) async fn notified(&self) {
        self.notify.notified().await;
    }

    #[cfg(test)]
    pub(super) fn lock_count(&self) -> usize {
        self.lock_count.load(std::sync::atomic::Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(super) fn reset_lock_count(&self) {
        self.lock_count
            .store(0, std::sync::atomic::Ordering::Relaxed);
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
pub(super) const MAX_POOLED_PACKET_BUFFERS: usize = 512;
/// Pooled buffers may exceed the MTU up to this size before being dropped.
pub(super) const MIN_POOLED_PACKET_CAPACITY: usize = 4096;

pub(super) struct QueueDevice {
    pub(super) mtu: usize,
    pub(super) checksum_offload: bool,
    pub(super) rx: VecDeque<Vec<u8>>,
    pub(super) tx: VecDeque<Vec<u8>>,
    /// Buffers of consumed or written packets, reused so steady traffic
    /// does not allocate per packet.
    pub(super) pool: RefCell<Vec<Vec<u8>>>,
}

impl QueueDevice {
    #[cfg(test)]
    pub(super) fn new(mtu: usize) -> Self {
        Self::with_checksum_offload(mtu, false)
    }

    pub(super) fn with_checksum_offload(mtu: usize, checksum_offload: bool) -> Self {
        Self {
            mtu,
            checksum_offload,
            rx: VecDeque::new(),
            tx: VecDeque::new(),
            pool: RefCell::new(Vec::new()),
        }
    }

    /// Returns an empty buffer, reusing a pooled one when available.
    #[cfg(any(test, feature = "bench-internals"))]
    pub(super) fn take_buffer(&self) -> Vec<u8> {
        let mut buffer = self.try_take_pooled_buffer().unwrap_or_default();
        buffer.clear();
        buffer
    }

    /// Pops an already-pooled buffer without allocating a fresh `Vec`. It still
    /// holds the bytes of its last packet.
    pub(super) fn try_take_pooled_buffer(&self) -> Option<Vec<u8>> {
        self.pool.borrow_mut().pop()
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

/// Pools a buffer without clearing it, so that transmitting the next packet
/// does not have to initialize the same bytes again.
pub(super) fn recycle_packet_buffer(pool: &RefCell<Vec<Vec<u8>>>, buffer: Vec<u8>, mtu: usize) {
    // Oversized buffers, such as reassembled fragments, are not worth keeping.
    let mut pool = pool.borrow_mut();
    if pool.len() < MAX_POOLED_PACKET_BUFFERS
        && buffer.capacity() != 0
        && buffer.capacity() <= mtu.saturating_mul(2).max(MIN_POOLED_PACKET_CAPACITY)
    {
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
        capabilities.max_burst_size = Some(128);
        capabilities.medium = Medium::Ip;
        if self.checksum_offload {
            capabilities.checksum.tcp = phy::Checksum::None;
            capabilities.checksum.ipv4 = phy::Checksum::Tx;
        }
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
        // Bytes of an earlier packet may remain: smoltcp sets every byte of the
        // packets it emits.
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
pub(super) enum IpVersion {
    V4,
    V6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ClassifiedTcp {
    pub(super) version: IpVersion,
    pub(super) flow: FlowKey,
    pub(super) flags: u8,
    pub(super) initial_syn: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ClassifiedUdp {
    pub(super) version: IpVersion,
    pub(super) flow: TunUdpFlow,
    pub(super) payload_start: usize,
    pub(super) payload_end: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ClassifiedIcmp {
    pub(super) version: IpVersion,
    pub(super) source: IpAddr,
    pub(super) destination: IpAddr,
    pub(super) payload_start: usize,
    pub(super) payload_end: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ClassifiedPacket {
    Tcp(ClassifiedTcp),
    Udp(ClassifiedUdp),
    Icmp(ClassifiedIcmp),
    Fragment(IpVersion),
    Unsupported,
}

/// Parses L3 and L4 metadata in one pass.
///
/// For TCP, strict header/endpoint checks always run, while the full payload
/// TCP checksum pass is enforced on `initial_syn` admission packets and skipped
/// on established/non-SYN segments because smoltcp verifies TCP checksums
/// during `poll_ingress_single`.
pub(super) fn classify_packet(
    packet: &[u8],
) -> std::result::Result<ClassifiedPacket, &'static str> {
    let Some(first) = packet.first().copied() else {
        return Err("empty IP packet");
    };
    match first >> 4 {
        4 => classify_ipv4_packet(packet, first),
        6 => classify_ipv6_packet(packet),
        _ => Ok(ClassifiedPacket::Unsupported),
    }
}

fn classify_ipv4_packet(
    packet: &[u8],
    version_and_ihl: u8,
) -> std::result::Result<ClassifiedPacket, &'static str> {
    if packet.len() < 20 {
        return Err("IPv4 packet is shorter than its minimum header");
    }
    let header_len = usize::from(version_and_ihl & 0x0f) * 4;
    if header_len < 20 || packet.len() < header_len {
        return Err("IPv4 header length is invalid");
    }
    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if total_len < header_len || total_len > packet.len() {
        return Err("IPv4 total length is invalid");
    }
    let flags_and_offset = u16::from_be_bytes([packet[6], packet[7]]);
    if flags_and_offset & 0x8000 != 0 {
        return Err("IPv4 reserved fragment flag is set");
    }
    if flags_and_offset & 0x4000 != 0 && flags_and_offset & 0x3fff != 0 {
        return Err("IPv4 packet sets DF while fragmented");
    }
    if flags_and_offset & 0x3fff != 0 {
        return Ok(ClassifiedPacket::Fragment(IpVersion::V4));
    }
    let protocol = packet[9];
    let source_ip = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let destination_ip = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    match protocol {
        6 => parse_ipv4_tcp_segment(packet, header_len, total_len, source_ip, destination_ip)
            .map(ClassifiedPacket::Tcp),
        17 => {
            if internet_checksum(&[&packet[..header_len]]) != 0 {
                return Err("IPv4 header checksum is invalid");
            }
            if total_len < header_len + 8 {
                return Err("IPv4 total length does not contain a UDP header");
            }
            let udp = &packet[header_len..total_len];
            let udp_len = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
            if udp_len < 8 || udp_len != udp.len() {
                return Err("UDP length is invalid");
            }
            let source_port = u16::from_be_bytes([udp[0], udp[1]]);
            let destination_port = u16::from_be_bytes([udp[2], udp[3]]);
            if !valid_unicast_ip_endpoint(IpAddr::V4(source_ip), source_port)
                || !valid_unicast_ip_endpoint(IpAddr::V4(destination_ip), destination_port)
            {
                return Err("UDP flow endpoints must be unicast addresses and nonzero ports");
            }
            if u16::from_be_bytes([udp[6], udp[7]]) != 0 {
                let mut pseudo_header = [0u8; 12];
                pseudo_header[..4].copy_from_slice(&source_ip.octets());
                pseudo_header[4..8].copy_from_slice(&destination_ip.octets());
                pseudo_header[9] = 17;
                pseudo_header[10..12].copy_from_slice(&udp[4..6]);
                if internet_checksum(&[&pseudo_header, udp]) != 0 {
                    return Err("IPv4 UDP checksum is invalid");
                }
            }
            Ok(ClassifiedPacket::Udp(ClassifiedUdp {
                version: IpVersion::V4,
                flow: TunUdpFlow {
                    source: SocketAddr::V4(SocketAddrV4::new(source_ip, source_port)),
                    destination: SocketAddr::V4(SocketAddrV4::new(
                        destination_ip,
                        destination_port,
                    )),
                },
                payload_start: header_len + 8,
                payload_end: total_len,
            }))
        }
        1 => {
            if internet_checksum(&[&packet[..header_len]]) != 0 {
                return Err("IPv4 header checksum is invalid");
            }
            if total_len < header_len + 8 {
                return Err("IPv4 ICMP packet length is invalid");
            }
            let payload = &packet[header_len..total_len];
            if internet_checksum(&[payload]) != 0 {
                return Err("IPv4 ICMP checksum is invalid");
            }
            if source_ip.is_unspecified()
                || source_ip.is_multicast()
                || source_ip == Ipv4Addr::BROADCAST
                || destination_ip.is_unspecified()
                || destination_ip.is_multicast()
                || destination_ip == Ipv4Addr::BROADCAST
            {
                return Err("ICMP endpoints must be unicast IPv4 addresses");
            }
            Ok(ClassifiedPacket::Icmp(ClassifiedIcmp {
                version: IpVersion::V4,
                source: IpAddr::V4(source_ip),
                destination: IpAddr::V4(destination_ip),
                payload_start: header_len,
                payload_end: total_len,
            }))
        }
        _ => Ok(ClassifiedPacket::Unsupported),
    }
}

fn parse_ipv4_tcp_segment(
    packet: &[u8],
    header_len: usize,
    total_len: usize,
    source_ip: Ipv4Addr,
    destination_ip: Ipv4Addr,
) -> std::result::Result<ClassifiedTcp, &'static str> {
    if internet_checksum(&[&packet[..header_len]]) != 0 {
        return Err("IPv4 header checksum is invalid");
    }
    if total_len < header_len + 20 {
        return Err("IPv4 total length does not contain a TCP header");
    }
    let tcp = &packet[header_len..total_len];
    let tcp_header_len = usize::from(tcp[12] >> 4) * 4;
    if tcp_header_len < 20 || tcp_header_len > tcp.len() {
        return Err("TCP header length is invalid");
    }
    let source_port = u16::from_be_bytes([tcp[0], tcp[1]]);
    let destination_port = u16::from_be_bytes([tcp[2], tcp[3]]);
    if !valid_unicast_ip_endpoint(IpAddr::V4(source_ip), source_port)
        || !valid_unicast_ip_endpoint(IpAddr::V4(destination_ip), destination_port)
    {
        return Err("TCP flow endpoints must be unicast addresses and nonzero ports");
    }
    let flags = tcp[13];
    let initial_syn = is_initial_syn(flags);
    if initial_syn {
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
    }
    Ok(ClassifiedTcp {
        version: IpVersion::V4,
        flow: FlowKey {
            source: SocketAddr::V4(SocketAddrV4::new(source_ip, source_port)),
            destination: SocketAddr::V4(SocketAddrV4::new(destination_ip, destination_port)),
        },
        flags,
        initial_syn,
    })
}

enum Ipv6HeaderWalk {
    Upper {
        next_header: u8,
        offset: usize,
        total_len: usize,
    },
    Fragment,
    Unsupported,
}

fn walk_ipv6_headers(packet: &[u8]) -> std::result::Result<Ipv6HeaderWalk, &'static str> {
    if packet.len() < 40 {
        return Err("IPv6 packet is shorter than its fixed header");
    }
    let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    let total_len = 40usize
        .checked_add(payload_len)
        .ok_or("IPv6 payload length overflow")?;
    if total_len > packet.len() {
        return Err("IPv6 payload length exceeds the captured packet");
    }
    let mut next_header = packet[6];
    let mut offset = 40usize;
    for _ in 0..8 {
        match next_header {
            0 | 43 | 60 => {
                if offset + 2 > total_len {
                    return Err("truncated IPv6 extension header");
                }
                let header_len = (usize::from(packet[offset + 1]) + 1) * 8;
                if header_len < 8 || offset + header_len > total_len {
                    return Err("invalid IPv6 extension header length");
                }
                next_header = packet[offset];
                offset += header_len;
            }
            44 => return Ok(Ipv6HeaderWalk::Fragment),
            51 => {
                if offset + 2 > total_len {
                    return Err("truncated IPv6 authentication header");
                }
                let header_len = (usize::from(packet[offset + 1]) + 2) * 4;
                if header_len < 8 || offset + header_len > total_len {
                    return Err("invalid IPv6 authentication header length");
                }
                next_header = packet[offset];
                offset += header_len;
            }
            50 | 59 => return Ok(Ipv6HeaderWalk::Unsupported),
            _ => {
                return Ok(Ipv6HeaderWalk::Upper {
                    next_header,
                    offset,
                    total_len,
                });
            }
        }
    }
    Err("IPv6 extension header chain is too deep")
}

fn classify_ipv6_packet(packet: &[u8]) -> std::result::Result<ClassifiedPacket, &'static str> {
    let (next_header, offset, total_len) = match walk_ipv6_headers(packet)? {
        Ipv6HeaderWalk::Upper {
            next_header,
            offset,
            total_len,
        } => (next_header, offset, total_len),
        Ipv6HeaderWalk::Fragment => return Ok(ClassifiedPacket::Fragment(IpVersion::V6)),
        Ipv6HeaderWalk::Unsupported => return Ok(ClassifiedPacket::Unsupported),
    };
    if !matches!(next_header, 6 | 17 | 58) {
        return Ok(ClassifiedPacket::Unsupported);
    }
    let source = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).unwrap());
    let destination = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).unwrap());
    match next_header {
        6 => parse_ipv6_tcp_segment(packet, offset, total_len, source, destination)
            .map(ClassifiedPacket::Tcp),
        17 => {
            if total_len < offset + 8 {
                return Err("IPv6 packet does not contain a UDP header");
            }
            let udp = &packet[offset..total_len];
            let udp_len = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
            if udp_len < 8 || udp_len != udp.len() {
                return Err("IPv6 UDP length is invalid");
            }
            let source_port = u16::from_be_bytes([udp[0], udp[1]]);
            let destination_port = u16::from_be_bytes([udp[2], udp[3]]);
            if !valid_unicast_ip_endpoint(IpAddr::V6(source), source_port)
                || !valid_unicast_ip_endpoint(IpAddr::V6(destination), destination_port)
            {
                return Err("IPv6 UDP flow endpoints must be unicast addresses and nonzero ports");
            }
            if u16::from_be_bytes([udp[6], udp[7]]) == 0 {
                return Err("IPv6 UDP checksum must not be zero");
            }
            let pseudo_header = ipv6_pseudo_header(source, destination, udp_len, 17)
                .map_err(|_| "IPv6 UDP pseudo-header length exceeds the supported packet size")?;
            if internet_checksum(&[&pseudo_header, udp]) != 0 {
                return Err("IPv6 UDP checksum is invalid");
            }
            Ok(ClassifiedPacket::Udp(ClassifiedUdp {
                version: IpVersion::V6,
                flow: TunUdpFlow {
                    source: SocketAddr::V6(SocketAddrV6::new(source, source_port, 0, 0)),
                    destination: SocketAddr::V6(SocketAddrV6::new(
                        destination,
                        destination_port,
                        0,
                        0,
                    )),
                },
                payload_start: offset + 8,
                payload_end: total_len,
            }))
        }
        58 => {
            if total_len < offset + 8 {
                return Err("IPv6 packet does not contain an ICMPv6 header");
            }
            if source.is_unspecified()
                || source.is_multicast()
                || destination.is_unspecified()
                || destination.is_multicast()
            {
                return Err("ICMPv6 endpoints must be unicast IPv6 addresses");
            }
            let payload = &packet[offset..total_len];
            let pseudo = ipv6_pseudo_header(source, destination, payload.len(), 58)
                .map_err(|_| "ICMPv6 message length exceeds the supported packet size")?;
            if internet_checksum(&[&pseudo, payload]) != 0 {
                return Err("ICMPv6 checksum is invalid");
            }
            Ok(ClassifiedPacket::Icmp(ClassifiedIcmp {
                version: IpVersion::V6,
                source: IpAddr::V6(source),
                destination: IpAddr::V6(destination),
                payload_start: offset,
                payload_end: total_len,
            }))
        }
        _ => unreachable!(),
    }
}

fn parse_ipv6_tcp_segment(
    packet: &[u8],
    offset: usize,
    total_len: usize,
    source: Ipv6Addr,
    destination: Ipv6Addr,
) -> std::result::Result<ClassifiedTcp, &'static str> {
    if total_len < offset + 20 {
        return Err("IPv6 packet does not contain a TCP header");
    }
    let tcp = &packet[offset..total_len];
    let tcp_header_len = usize::from(tcp[12] >> 4) * 4;
    if tcp_header_len < 20 || tcp_header_len > tcp.len() {
        return Err("IPv6 TCP header length is invalid");
    }
    let source_port = u16::from_be_bytes([tcp[0], tcp[1]]);
    let destination_port = u16::from_be_bytes([tcp[2], tcp[3]]);
    if !valid_unicast_ip_endpoint(IpAddr::V6(source), source_port)
        || !valid_unicast_ip_endpoint(IpAddr::V6(destination), destination_port)
    {
        return Err("IPv6 TCP flow endpoints must be unicast addresses and nonzero ports");
    }
    let flags = tcp[13];
    let initial_syn = is_initial_syn(flags);
    if initial_syn {
        let pseudo_header = ipv6_pseudo_header(source, destination, tcp.len(), 6)
            .map_err(|_| "IPv6 TCP pseudo-header length exceeds the supported packet size")?;
        if internet_checksum(&[&pseudo_header, tcp]) != 0 {
            return Err("IPv6 TCP checksum is invalid");
        }
    }
    Ok(ClassifiedTcp {
        version: IpVersion::V6,
        flow: FlowKey {
            source: SocketAddr::V6(SocketAddrV6::new(source, source_port, 0, 0)),
            destination: SocketAddr::V6(SocketAddrV6::new(destination, destination_port, 0, 0)),
        },
        flags,
        initial_syn,
    })
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ParsedTcpPacket {
    pub(super) flow: FlowKey,
    pub(super) initial_syn: bool,
}

#[cfg(test)]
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
    let source_ip = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let destination_ip = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    let tcp = parse_ipv4_tcp_segment(
        packet,
        ip_header_length,
        total_length,
        source_ip,
        destination_ip,
    )?;
    Ok(Some(ParsedTcpPacket {
        flow: tcp.flow,
        initial_syn: tcp.initial_syn,
    }))
}

#[cfg(test)]
pub(super) fn parse_ipv6_tcp_packet(
    packet: &[u8],
) -> std::result::Result<Option<ParsedTcpPacket>, &'static str> {
    if packet.first().is_none_or(|byte| byte >> 4 != 6) {
        return Ok(None);
    }
    let Ipv6HeaderWalk::Upper {
        next_header,
        offset,
        total_len,
    } = walk_ipv6_headers(packet)?
    else {
        return Ok(None);
    };
    if next_header != 6 {
        return Ok(None);
    }
    let source = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).unwrap());
    let destination = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).unwrap());
    let tcp = parse_ipv6_tcp_segment(packet, offset, total_len, source, destination)?;
    Ok(Some(ParsedTcpPacket {
        flow: tcp.flow,
        initial_syn: tcp.initial_syn,
    }))
}

/// Runs one stack turn. Its cost follows the segments, due timers, and flows
/// with pending work, not the number of open flows.
#[cfg(any(test, feature = "bench-internals"))]
pub(super) fn poll_stack(
    shared: &Arc<SharedStack>,
) -> Result<(Vec<TunAcceptedConnection>, Duration)> {
    let mut state = shared.lock()?;
    Ok(state.poll_turn(shared))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::capture::tun::vnet;
    use smoltcp::phy::{Checksum, Device};
    use smoltcp::wire::{Ipv4Packet, Ipv6Packet, TcpPacket};

    #[test]
    fn queue_device_capabilities_reflect_checksum_offload_setting() {
        let default_caps = QueueDevice::new(1500).capabilities();
        assert!(matches!(default_caps.checksum.tcp, Checksum::Both));
        assert!(matches!(default_caps.checksum.ipv4, Checksum::Both));
        assert!(matches!(default_caps.checksum.udp, Checksum::Both));
        assert!(matches!(default_caps.checksum.icmpv4, Checksum::Both));
        assert!(matches!(default_caps.checksum.icmpv6, Checksum::Both));

        let disabled_caps = QueueDevice::with_checksum_offload(1500, false).capabilities();
        assert!(matches!(disabled_caps.checksum.tcp, Checksum::Both));
        assert!(matches!(disabled_caps.checksum.ipv4, Checksum::Both));
        assert!(matches!(disabled_caps.checksum.udp, Checksum::Both));
        assert!(matches!(disabled_caps.checksum.icmpv4, Checksum::Both));
        assert!(matches!(disabled_caps.checksum.icmpv6, Checksum::Both));

        let offloaded_caps = QueueDevice::with_checksum_offload(1500, true).capabilities();
        assert!(matches!(offloaded_caps.checksum.tcp, Checksum::None));
        assert!(matches!(offloaded_caps.checksum.ipv4, Checksum::Tx));
        assert!(matches!(offloaded_caps.checksum.udp, Checksum::Both));
        assert!(matches!(offloaded_caps.checksum.icmpv4, Checksum::Both));
        assert!(matches!(offloaded_caps.checksum.icmpv6, Checksum::Both));
    }

    #[test]
    fn checksum_offload_stack_emits_zero_tcp_checksum_completed_by_vnet_tx_offload() {
        let config = TunDeviceConfig {
            ipv6_address: Some("fd00:6152::1/64".parse().unwrap()),
            ..Default::default()
        };
        let shared = Arc::new(SharedStack::with_checksum_offload(&config, true).unwrap());
        let semaphore = Arc::new(Semaphore::new(4));

        // Build valid IPv4 TCP SYN and feed it into the offloaded stack.
        let src_v4 = Ipv4Addr::new(198, 18, 0, 2);
        let dst_v4 = Ipv4Addr::new(192, 0, 2, 10);
        let mut syn_v4 = vec![0_u8; 40];
        syn_v4[0] = 0x45;
        syn_v4[2..4].copy_from_slice(&40_u16.to_be_bytes());
        syn_v4[6..8].copy_from_slice(&0x4000_u16.to_be_bytes());
        syn_v4[8] = 64;
        syn_v4[9] = 6;
        syn_v4[12..16].copy_from_slice(&src_v4.octets());
        syn_v4[16..20].copy_from_slice(&dst_v4.octets());
        let ip_csum = internet_checksum(&[&syn_v4[..20]]);
        syn_v4[10..12].copy_from_slice(&ip_csum.to_be_bytes());
        syn_v4[20..22].copy_from_slice(&41_000_u16.to_be_bytes());
        syn_v4[22..24].copy_from_slice(&443_u16.to_be_bytes());
        syn_v4[24..28].copy_from_slice(&1_000_u32.to_be_bytes());
        syn_v4[32] = 5 << 4;
        syn_v4[33] = 0x02; // SYN
        syn_v4[34..36].copy_from_slice(&65_535_u16.to_be_bytes());
        let mut pseudo_v4 = [0_u8; 12];
        pseudo_v4[..4].copy_from_slice(&src_v4.octets());
        pseudo_v4[4..8].copy_from_slice(&dst_v4.octets());
        pseudo_v4[9] = 6;
        pseudo_v4[10..12].copy_from_slice(&20_u16.to_be_bytes());
        let tcp_csum = internet_checksum(&[&pseudo_v4, &syn_v4[20..]]);
        syn_v4[36..38].copy_from_slice(&tcp_csum.to_be_bytes());

        let ClassifiedPacket::Tcp(parsed_v4) = classify_packet(&syn_v4).unwrap() else {
            panic!("expected TCP SYN");
        };
        let tx_v4 = {
            let mut state = shared.lock().unwrap();
            let now = state.now();
            state.admit_and_enqueue_tcp(parsed_v4, syn_v4, &semaphore, true, now);
            let _ = state.poll_turn_at(&shared, now);
            state.device.pop_tx().expect("expected IPv4 SYN-ACK")
        };

        // smoltcp kept IPv4 header checksum enabled and skipped TCP payload checksum.
        let ip = Ipv4Packet::new_checked(&tx_v4).unwrap();
        assert!(ip.verify_checksum());
        let raw_tcp = TcpPacket::new_checked(ip.payload()).unwrap();
        assert_eq!(raw_tcp.checksum(), 0);

        // Passing through vnet TX offload + RX completion yields a valid RFC 1071 TCP checksum.
        let frame = vnet::prepare_vnet_tx_tcp_offload(&tx_v4);
        let slices = frame.io_slices(&tx_v4);
        assert_eq!(slices.as_slice().len(), 4);
        let mut wire = Vec::new();
        for slice in slices.as_slice() {
            wire.extend_from_slice(slice);
        }
        let mut completed = Vec::new();
        vnet::strip_and_split_vnet_rx(&wire, &mut |pkt| completed.push(pkt)).unwrap();
        assert_eq!(completed.len(), 1);
        let completed_ip = Ipv4Packet::new_checked(&completed[0]).unwrap();
        assert!(completed_ip.verify_checksum());
        let completed_tcp = TcpPacket::new_checked(completed_ip.payload()).unwrap();
        assert!(completed_tcp.verify_checksum(&IpAddress::Ipv4(dst_v4), &IpAddress::Ipv4(src_v4),));

        // Repeat with IPv6 TCP SYN.
        let src_v6 = Ipv6Addr::new(0xfd00, 0x6152, 0, 0, 0, 0, 0, 2);
        let dst_v6 = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 10);
        let mut syn_v6 = vec![0_u8; 60];
        syn_v6[0] = 0x60;
        syn_v6[4..6].copy_from_slice(&20_u16.to_be_bytes());
        syn_v6[6] = 6;
        syn_v6[7] = 64;
        syn_v6[8..24].copy_from_slice(&src_v6.octets());
        syn_v6[24..40].copy_from_slice(&dst_v6.octets());
        syn_v6[40..42].copy_from_slice(&42_000_u16.to_be_bytes());
        syn_v6[42..44].copy_from_slice(&443_u16.to_be_bytes());
        syn_v6[44..48].copy_from_slice(&2_000_u32.to_be_bytes());
        syn_v6[52] = 5 << 4;
        syn_v6[53] = 0x02; // SYN
        syn_v6[54..56].copy_from_slice(&65_535_u16.to_be_bytes());
        let pseudo_v6 = ipv6_pseudo_header(src_v6, dst_v6, 20, 6).unwrap();
        let tcp_csum = internet_checksum(&[&pseudo_v6, &syn_v6[40..]]);
        syn_v6[56..58].copy_from_slice(&tcp_csum.to_be_bytes());

        let ClassifiedPacket::Tcp(parsed_v6) = classify_packet(&syn_v6).unwrap() else {
            panic!("expected IPv6 TCP SYN");
        };
        let tx_v6 = {
            let mut state = shared.lock().unwrap();
            let now = state.now();
            state.admit_and_enqueue_tcp(parsed_v6, syn_v6, &semaphore, true, now);
            let _ = state.poll_turn_at(&shared, now);
            state.device.pop_tx().expect("expected IPv6 SYN-ACK")
        };

        let ip6 = Ipv6Packet::new_checked(&tx_v6).unwrap();
        let raw_tcp6 = TcpPacket::new_checked(ip6.payload()).unwrap();
        assert_eq!(raw_tcp6.checksum(), 0);

        let frame6 = vnet::prepare_vnet_tx_tcp_offload(&tx_v6);
        let slices6 = frame6.io_slices(&tx_v6);
        assert_eq!(slices6.as_slice().len(), 4);
        let mut wire6 = Vec::new();
        for slice in slices6.as_slice() {
            wire6.extend_from_slice(slice);
        }
        completed.clear();
        vnet::strip_and_split_vnet_rx(&wire6, &mut |pkt| completed.push(pkt)).unwrap();
        assert_eq!(completed.len(), 1);
        let completed_ip6 = Ipv6Packet::new_checked(&completed[0]).unwrap();
        let completed_tcp6 = TcpPacket::new_checked(completed_ip6.payload()).unwrap();
        assert!(
            completed_tcp6.verify_checksum(&IpAddress::Ipv6(dst_v6), &IpAddress::Ipv6(src_v6),)
        );
    }
}
