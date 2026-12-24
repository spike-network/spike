//! Best-effort process metadata for locally originated flows.
//!
//! Linux reads `/proc/net/tcp{,6}` and `/proc/<pid>/fd`. macOS walks
//! `proc_listallpids` / `PROC_PIDLISTFDS` / `PROC_PIDFDSOCKETINFO`. Windows
//! reads the IP Helper owner-PID socket tables. Android asks the embedding
//! host (see [`set_flow_owner_lookup`]), since an app cannot see other
//! apps' sockets itself. Same-host
//! explicit inbounds reuse the accepted peer and listener address. Forwarded
//! and remote clients stay unknown.
//!
//! One scan answers every lookup queued when it starts, so a burst of new
//! connections costs a few scans rather than one each.
#![cfg_attr(
    not(any(target_os = "linux", target_os = "macos", windows, test)),
    allow(dead_code)
)]

#[cfg(any(windows, test))]
mod windows;

use crate::runtime::network::{GatewayClientScope, ProcessIdentity, RequestMeta};
use futures_util::FutureExt;
use futures_util::future::{BoxFuture, Shared};
use std::net::{IpAddr, SocketAddr};
#[cfg(any(target_os = "linux", target_os = "macos", test))]
use std::path::Path;
use std::sync::Arc;
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "android",
    windows
))]
use std::time::Duration;
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "android",
    windows
))]
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot};

/// How long a lookup waits for a scan to take it, then for that scan.
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "android",
    windows
))]
const PROCESS_LOOKUP_TIMEOUT: Duration = Duration::from_millis(100);
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "android",
    windows
))]
const PROCESS_LOOKUP_CONCURRENCY: usize = 4;
/// Lookups beyond this many waiting for a scan report `busy` at once.
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "android",
    windows
))]
const MAX_WAITING_LOOKUPS: usize = 4_096;
const MAX_METADATA_TEXT_BYTES: usize = 4_096;
/// How many processes a flow's process may be attributed to on top of its own.
#[cfg(any(target_os = "linux", target_os = "macos", windows, test))]
const MAX_PROCESS_ORIGINS: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TransportProtocol {
    Tcp,
    Udp,
}

impl TransportProtocol {
    #[cfg(any(target_os = "linux", test))]
    fn proc_files(self) -> [&'static str; 2] {
        match self {
            Self::Tcp => ["net/tcp", "net/tcp6"],
            Self::Udp => ["net/udp", "net/udp6"],
        }
    }
}

/// A flow to attribute, as seen from its client socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LookupFlow {
    protocol: TransportProtocol,
    source: SocketAddr,
    destination: SocketAddr,
}

/// Flow indices by client port: a socket can only match flows on its port.
struct FlowPorts(Vec<(u16, usize)>);

impl FlowPorts {
    fn new(flows: &[LookupFlow]) -> Self {
        let mut ports = flows
            .iter()
            .enumerate()
            .map(|(index, flow)| (flow.source.port(), index))
            .collect::<Vec<_>>();
        ports.sort_unstable();
        Self(ports)
    }

    fn matching(&self, port: u16) -> impl Iterator<Item = usize> + '_ {
        let start = self.0.partition_point(|(candidate, _)| *candidate < port);
        self.0[start..]
            .iter()
            .take_while(move |(candidate, _)| *candidate == port)
            .map(|(_, index)| *index)
    }
}

/// A client socket for [`SocketOwnerLookup`], identified by its transport and
/// source address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SocketOwnerQuery {
    pub udp: bool,
    pub source: SocketAddr,
}

/// Finds the processes owning client sockets through a host helper that sees
/// every process, answering a whole lookup batch at once: one entry per query,
/// `None` when no socket matches, or `Err(())` when it cannot answer.
pub type SocketOwnerLookup = Box<dyn Fn(&[SocketOwnerQuery]) -> SocketOwners + Send + Sync>;

/// One owning pid per [`SocketOwnerQuery`], or `Err(())` without an answer.
pub type SocketOwners = Result<Vec<Option<u32>>, ()>;

static SOCKET_OWNER_LOOKUP: std::sync::RwLock<Option<SocketOwnerLookup>> =
    std::sync::RwLock::new(None);

/// Installs or clears the lookup macOS uses for sockets held by processes this
/// runtime may not inspect, such as root daemons.
pub fn set_socket_owner_lookup(lookup: Option<SocketOwnerLookup>) {
    *SOCKET_OWNER_LOOKUP
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = lookup;
}

/// A flow for [`FlowOwnerLookup`], as its client socket sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlowOwnerQuery {
    pub udp: bool,
    pub source: SocketAddr,
    pub destination: SocketAddr,
}

/// Who owns a flow, as the embedding host knows it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FlowOwner {
    pub uid: Option<u32>,
    /// What `PROCESS-NAME` rules match.
    pub name: Option<String>,
    /// An absolute path naming the owner, which metered network mode's
    /// allowlist matches.
    pub path: Option<String>,
}

/// Finds the owners of a batch of flows: one entry per query, `None` when
/// the host does not know the flow's owner.
pub type FlowOwnerLookup = Box<dyn Fn(&[FlowOwnerQuery]) -> Vec<Option<FlowOwner>> + Send + Sync>;

static FLOW_OWNER_LOOKUP: std::sync::RwLock<Option<FlowOwnerLookup>> = std::sync::RwLock::new(None);

/// Installs or clears the lookup that attributes flows on Android, where
/// only the host (the app providing the VPN) may ask the system who owns
/// a connection. Other platforms read the system's sockets themselves.
pub fn set_flow_owner_lookup(lookup: Option<FlowOwnerLookup>) {
    *FLOW_OWNER_LOOKUP
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = lookup;
}

#[derive(Debug, Clone, Default)]
pub struct ProcessMetadata {
    pub pid: Option<u32>,
    pub uid: Option<u32>,
    pub name: Option<String>,
    pub path: Option<String>,
    pub cgroup: Option<String>,
    pub container: Option<String>,
    pub lookup: String,
    /// Processes this one works for, nearest first; see
    /// [`RequestMeta::process_origins`].
    pub origins: Vec<ProcessIdentity>,
    /// Background lookup that routing did not wait for.
    pub(crate) deferred: Option<DeferredProcessLookup>,
}

impl PartialEq for ProcessMetadata {
    fn eq(&self, other: &Self) -> bool {
        self.pid == other.pid
            && self.uid == other.uid
            && self.name == other.name
            && self.path == other.path
            && self.cgroup == other.cgroup
            && self.container == other.container
            && self.lookup == other.lookup
            && self.origins == other.origins
    }
}

impl Eq for ProcessMetadata {}

#[derive(Clone)]
pub(crate) struct DeferredProcessLookup(Shared<BoxFuture<'static, ProcessMetadata>>);

impl std::fmt::Debug for DeferredProcessLookup {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DeferredProcessLookup")
            .field("resolved", &self.0.peek().is_some())
            .finish()
    }
}

impl ProcessMetadata {
    fn unknown(lookup: &str) -> Self {
        Self {
            lookup: lookup.into(),
            ..Self::default()
        }
    }

    fn pending(lookup: DeferredProcessLookup) -> Self {
        Self {
            lookup: "pending".into(),
            deferred: Some(lookup),
            ..Self::default()
        }
    }

    /// The finished background result, or this value when none is pending.
    pub(crate) fn current(&self) -> &Self {
        self.deferred
            .as_ref()
            .and_then(|deferred| deferred.0.peek())
            .unwrap_or(self)
    }

    pub(crate) fn apply_to_request(&self, meta: &mut RequestMeta) {
        let current = self.current();
        meta.process_name.clone_from(&current.name);
        meta.process_path.clone_from(&current.path);
        meta.process_origins.clone_from(&current.origins);
        meta.process_cgroup.clone_from(&current.cgroup);
    }

    /// Metadata to record now; `None` while a background lookup is pending.
    pub(crate) fn recorded(&self) -> Option<crate::runtime::ControlProcessMetadata> {
        let current = self.current();
        (current.deferred.is_none()).then(|| current.control())
    }

    /// Fill in a connection recorded before its background lookup finished.
    pub(crate) fn backfill(
        &self,
        conn_log: &Arc<crate::runtime::stats::ConnectionLog>,
        id: u64,
        recorded: &Option<crate::runtime::ControlProcessMetadata>,
    ) {
        let Some(deferred) = self.deferred.clone() else {
            return;
        };
        if recorded.is_some() {
            return;
        }
        let conn_log = Arc::clone(conn_log);
        tokio::spawn(async move {
            let metadata = deferred.0.await;
            conn_log
                .set_process_metadata(id, Some(metadata.control()))
                .await;
        });
    }

    pub(crate) fn control(&self) -> crate::runtime::ControlProcessMetadata {
        crate::runtime::ControlProcessMetadata {
            pid: self.pid,
            uid: self.uid,
            name: self.name.clone(),
            path: self.path.clone(),
            cgroup: self.cgroup.clone(),
            container: self.container.clone(),
            lookup: self.lookup.clone(),
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct ProcessMetadataResolver {
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "android",
        windows
    ))]
    queue: Arc<LookupQueue>,
}

#[allow(clippy::derivable_impls)] // Other platforms see a zero-field struct; Linux/macOS need a queue.
impl Default for ProcessMetadataResolver {
    fn default() -> Self {
        Self {
            #[cfg(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "android",
                windows
            ))]
            queue: Arc::new(LookupQueue::new(scan_local_sockets)),
        }
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
impl ProcessMetadataResolver {
    /// Answers lookups with `scan` instead of the system's sockets.
    pub(crate) fn scripted(
        scan: fn(&[LookupFlow]) -> Vec<ProcessMetadata>,
        timeout: Duration,
    ) -> Self {
        Self {
            queue: Arc::new(LookupQueue::with_timeout(scan, timeout)),
        }
    }
}

/// Holds scripted scans until the test opens it, as a slow socket table
/// would hold a real one.
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
pub(crate) struct ScanLatch {
    open: std::sync::Mutex<bool>,
    opened: std::sync::Condvar,
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
impl ScanLatch {
    pub(crate) const fn new() -> Self {
        Self {
            open: std::sync::Mutex::new(false),
            opened: std::sync::Condvar::new(),
        }
    }

    /// Blocks the scanning thread until the latch opens. The bound only keeps
    /// a failed test from parking a blocking-pool thread forever.
    pub(crate) fn wait(&self) {
        let open = self.open.lock().unwrap();
        drop(
            self.opened
                .wait_timeout_while(open, Duration::from_secs(10), |open| !*open)
                .unwrap(),
        );
    }

    pub(crate) fn open(&self) {
        *self.open.lock().unwrap() = true;
        self.opened.notify_all();
    }
}

/// Lookups waiting for a scan. A scan only answers lookups queued before it
/// started, which a scan of its own would have seen too, so sharing one
/// changes no result.
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "android",
    windows
))]
#[derive(Debug)]
struct LookupQueue {
    waiting: std::sync::Mutex<Vec<WaitingLookup>>,
    scanners: Arc<Semaphore>,
    scan: fn(&[LookupFlow]) -> Vec<ProcessMetadata>,
    timeout: Duration,
}

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "android",
    windows
))]
#[derive(Debug)]
struct WaitingLookup {
    flow: LookupFlow,
    taken: oneshot::Sender<()>,
    reply: oneshot::Sender<ProcessMetadata>,
}

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "android",
    windows
))]
impl LookupQueue {
    fn new(scan: fn(&[LookupFlow]) -> Vec<ProcessMetadata>) -> Self {
        Self::with_timeout(scan, PROCESS_LOOKUP_TIMEOUT)
    }

    fn with_timeout(scan: fn(&[LookupFlow]) -> Vec<ProcessMetadata>, timeout: Duration) -> Self {
        Self {
            waiting: std::sync::Mutex::default(),
            scanners: Arc::new(Semaphore::new(PROCESS_LOOKUP_CONCURRENCY)),
            scan,
            timeout,
        }
    }

    fn waiting(&self) -> std::sync::MutexGuard<'_, Vec<WaitingLookup>> {
        self.waiting
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    async fn lookup(self: &Arc<Self>, flow: LookupFlow) -> ProcessMetadata {
        let (taken, scan_started) = oneshot::channel();
        let (reply, answer) = oneshot::channel();
        let scanner = {
            let mut waiting = self.waiting();
            if waiting.len() >= MAX_WAITING_LOOKUPS {
                waiting.retain(|lookup| !lookup.reply.is_closed());
                if waiting.len() >= MAX_WAITING_LOOKUPS {
                    return ProcessMetadata::unknown("busy");
                }
            }
            waiting.push(WaitingLookup { flow, taken, reply });
            // Scanners give their permit back under this lock once the queue
            // is empty, so a queued lookup always has a scanner coming.
            Arc::clone(&self.scanners).try_acquire_owned().ok()
        };
        if let Some(permit) = scanner {
            let queue = Arc::clone(self);
            tokio::task::spawn_blocking(move || queue.drain(permit));
        }
        match tokio::time::timeout(self.timeout, scan_started).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => return ProcessMetadata::unknown("worker_failed"),
            Err(_) => return ProcessMetadata::unknown("busy"),
        }
        match tokio::time::timeout(self.timeout, answer).await {
            Ok(Ok(metadata)) => metadata,
            Ok(Err(_)) => ProcessMetadata::unknown("worker_failed"),
            Err(_) => ProcessMetadata::unknown("timeout"),
        }
    }

    /// Scan for everything queued until nothing is left.
    fn drain(&self, permit: OwnedSemaphorePermit) {
        loop {
            let batch = {
                let mut waiting = self.waiting();
                waiting.retain(|lookup| !lookup.reply.is_closed());
                if waiting.is_empty() {
                    drop(permit);
                    return;
                }
                std::mem::take(&mut *waiting)
            };
            let (flows, replies): (Vec<_>, Vec<_>) = batch
                .into_iter()
                .filter_map(|lookup| {
                    lookup
                        .taken
                        .send(())
                        .is_ok()
                        .then_some((lookup.flow, lookup.reply))
                })
                .unzip();
            if flows.is_empty() {
                continue;
            }
            for (reply, metadata) in replies.into_iter().zip((self.scan)(&flows)) {
                let _ = reply.send(metadata);
            }
        }
    }
}

/// Classify an accepted peer as same-host (look up) or remote (skip).
pub(crate) fn lookup_scope(source: SocketAddr) -> GatewayClientScope {
    if is_same_host(source.ip()) {
        GatewayClientScope::Local
    } else {
        GatewayClientScope::Forwarded
    }
}

fn is_same_host(ip: IpAddr) -> bool {
    if ip.is_loopback()
        || matches!(ip, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some_and(|mapped| mapped.is_loopback()))
    {
        return true;
    }
    local_addresses()
        .iter()
        .any(|local| ip_equivalent(*local, ip))
}

/// Interface addresses are re-read at most this often on the accept path.
const LOCAL_ADDRESS_TTL: std::time::Duration = std::time::Duration::from_secs(1);

/// Load times are read from the runtime clock.
type LocalAddressCache = std::sync::Mutex<Option<(tokio::time::Instant, Arc<[IpAddr]>)>>;

fn local_addresses() -> Arc<[IpAddr]> {
    static CACHE: LocalAddressCache = std::sync::Mutex::new(None);
    cached_local_addresses(&CACHE, tokio::time::Instant::now(), || {
        if_addrs::get_if_addrs()
            .ok()
            .map(|interfaces| interfaces.iter().map(|iface| iface.ip()).collect())
    })
}

/// Enumeration failures are not cached so the next peer retries.
fn cached_local_addresses(
    cache: &LocalAddressCache,
    now: tokio::time::Instant,
    load: impl FnOnce() -> Option<Arc<[IpAddr]>>,
) -> Arc<[IpAddr]> {
    let mut cache = cache
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((loaded_at, addresses)) = cache.as_ref()
        && now.saturating_duration_since(*loaded_at) < LOCAL_ADDRESS_TTL
    {
        return addresses.clone();
    }
    match load() {
        Some(addresses) => {
            *cache = Some((now, addresses.clone()));
            addresses
        }
        None => Arc::from([]),
    }
}

impl ProcessMetadataResolver {
    /// Resolve an accepted same-host peer without delaying unrelated routing.
    pub(crate) async fn resolve_peer_for_routing(
        &self,
        observed_by_rules: bool,
        protocol: TransportProtocol,
        source: SocketAddr,
        destination: SocketAddr,
    ) -> ProcessMetadata {
        self.resolve_for_routing(
            observed_by_rules,
            protocol,
            source,
            destination,
            lookup_scope(source),
        )
        .await
    }

    /// Wait only when a rule can observe the result. Otherwise scan in the
    /// background while the socket is still open and let callers backfill
    /// the connection record, keeping the scan off the first-byte path.
    pub(crate) async fn resolve_for_routing(
        &self,
        observed_by_rules: bool,
        protocol: TransportProtocol,
        source: SocketAddr,
        destination: SocketAddr,
        scope: GatewayClientScope,
    ) -> ProcessMetadata {
        if observed_by_rules
            || scope == GatewayClientScope::Forwarded
            || cfg!(not(any(
                target_os = "linux",
                target_os = "macos",
                target_os = "android",
                windows
            )))
        {
            return self.resolve(protocol, source, destination, scope).await;
        }
        let resolver = self.clone();
        let worker =
            tokio::spawn(
                async move { resolver.resolve(protocol, source, destination, scope).await },
            );
        let lookup = async move {
            worker
                .await
                .unwrap_or_else(|_| ProcessMetadata::unknown("worker_failed"))
        }
        .boxed()
        .shared();
        ProcessMetadata::pending(DeferredProcessLookup(lookup))
    }

    pub(crate) async fn resolve(
        &self,
        protocol: TransportProtocol,
        source: SocketAddr,
        destination: SocketAddr,
        scope: GatewayClientScope,
    ) -> ProcessMetadata {
        if scope == GatewayClientScope::Forwarded {
            return ProcessMetadata::unknown("forwarded");
        }
        #[cfg(not(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "android",
            windows
        )))]
        {
            let _ = (protocol, source, destination);
            ProcessMetadata::unknown("unsupported_platform")
        }
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "android",
            windows
        ))]
        {
            self.queue
                .lookup(LookupFlow {
                    protocol,
                    source,
                    destination,
                })
                .await
        }
    }
}

/// Attribute every flow from one pass over the system's sockets; results
/// follow the order of `flows`.
#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "android",
    windows
))]
fn scan_local_sockets(flows: &[LookupFlow]) -> Vec<ProcessMetadata> {
    #[cfg(target_os = "linux")]
    {
        scan_proc(Path::new("/proc"), flows)
    }
    #[cfg(target_os = "macos")]
    {
        scan_libproc(flows)
    }
    #[cfg(windows)]
    {
        windows::scan(flows)
    }
    #[cfg(target_os = "android")]
    {
        scan_host(flows)
    }
}

/// Ask the embedding host who owns each flow.
#[cfg(any(target_os = "android", test))]
fn scan_host(flows: &[LookupFlow]) -> Vec<ProcessMetadata> {
    let lookup = FLOW_OWNER_LOOKUP
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(lookup) = lookup.as_ref() else {
        return flows
            .iter()
            .map(|_| ProcessMetadata::unknown("unsupported_platform"))
            .collect();
    };
    let queries: Vec<_> = flows
        .iter()
        .map(|flow| FlowOwnerQuery {
            udp: flow.protocol == TransportProtocol::Udp,
            source: flow.source,
            destination: flow.destination,
        })
        .collect();
    let mut owners = lookup(&queries).into_iter();
    flows
        .iter()
        .map(|_| match owners.next().flatten() {
            Some(owner) => ProcessMetadata {
                uid: owner.uid,
                name: owner.name.as_deref().map(bounded_text),
                path: owner.path.as_deref().map(bounded_text),
                lookup: "host".into(),
                ..ProcessMetadata::default()
            },
            None => ProcessMetadata::unknown("not_found"),
        })
        .collect()
}

#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SocketOwner {
    uid: u32,
    inode: u64,
    score: u8,
}

#[cfg(any(target_os = "linux", test))]
fn scan_proc(proc_root: &Path, flows: &[LookupFlow]) -> Vec<ProcessMetadata> {
    let ports = FlowPorts::new(flows);
    let mut candidates = vec![Vec::new(); flows.len()];
    let mut unreadable = Vec::new();
    for protocol in [TransportProtocol::Tcp, TransportProtocol::Udp] {
        if !flows.iter().any(|flow| flow.protocol == protocol) {
            continue;
        }
        for relative in protocol.proc_files() {
            match std::fs::read_to_string(proc_root.join(relative)) {
                Ok(table) => socket_owners(&table, protocol, flows, &ports, &mut candidates),
                Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                    unreadable.push(protocol);
                }
                Err(_) => {}
            }
        }
    }
    let sockets = candidates
        .into_iter()
        .zip(flows)
        .map(|(mut sockets, flow)| {
            let Some(best_score) = sockets.iter().map(|owner| owner.score).max() else {
                return Err(if unreadable.contains(&flow.protocol) {
                    "permission_denied"
                } else {
                    "not_found"
                });
            };
            sockets.retain(|owner| owner.score == best_score);
            sockets.sort_unstable_by_key(|owner| (owner.inode, owner.uid));
            sockets.dedup_by_key(|owner| owner.inode);
            if sockets.len() != 1 {
                return Err("ambiguous_socket");
            }
            Ok(sockets[0])
        })
        .collect::<Vec<_>>();
    let wanted = sockets
        .iter()
        .filter_map(|socket| socket.as_ref().ok().copied())
        .collect::<Vec<_>>();
    let holders = socket_holders(proc_root, &wanted);
    let mut processes = std::collections::HashMap::new();
    sockets
        .into_iter()
        .map(|socket| match (socket, holders.as_ref()) {
            (Err(lookup), _) => ProcessMetadata::unknown(lookup),
            (Ok(_), None) => ProcessMetadata::unknown("proc_unavailable"),
            (Ok(socket), Some(holders)) => {
                let holders = &holders[&socket.inode];
                let uid = Some(socket.uid);
                match holders.pids.as_slice() {
                    [(pid, pid_dir)] => {
                        let mut metadata = processes
                            .entry(*pid)
                            .or_insert_with(|| process_metadata(*pid, pid_dir))
                            .clone();
                        metadata.uid = uid;
                        metadata
                    }
                    [] => ProcessMetadata {
                        uid,
                        lookup: if holders.permission_denied {
                            "permission_denied".into()
                        } else {
                            "owner_not_found".into()
                        },
                        ..ProcessMetadata::default()
                    },
                    _ => ProcessMetadata {
                        uid,
                        lookup: "ambiguous_process".into(),
                        ..ProcessMetadata::default()
                    },
                }
            }
        })
        .collect()
}

/// Add the sockets in `table` that could carry each flow to its candidates.
#[cfg(any(target_os = "linux", test))]
fn socket_owners(
    table: &str,
    protocol: TransportProtocol,
    flows: &[LookupFlow],
    ports: &FlowPorts,
    candidates: &mut [Vec<SocketOwner>],
) {
    for line in table.lines().skip(1) {
        let mut fields = line.split_ascii_whitespace();
        let (Some(local), Some(remote)) = (fields.nth(1), fields.next()) else {
            continue;
        };
        let Some(port) = local
            .rsplit_once(':')
            .and_then(|(_, port)| u16::from_str_radix(port, 16).ok())
        else {
            continue;
        };
        let mut matching = ports
            .matching(port)
            .filter(|&index| flows[index].protocol == protocol)
            .peekable();
        if matching.peek().is_none() {
            continue;
        }
        let (Some(local), Some(remote)) = (parse_proc_endpoint(local), parse_proc_endpoint(remote))
        else {
            continue;
        };
        let (Some(Ok(uid)), Some(Ok(inode))) =
            (fields.nth(4).map(str::parse), fields.nth(1).map(str::parse))
        else {
            continue;
        };
        for index in matching {
            let flow = flows[index];
            if let Some(score) =
                flow_match_score(protocol, local, remote, flow.source, flow.destination)
            {
                candidates[index].push(SocketOwner { uid, inode, score });
            }
        }
    }
}

fn flow_match_score(
    protocol: TransportProtocol,
    local: SocketAddr,
    remote: SocketAddr,
    source: SocketAddr,
    destination: SocketAddr,
) -> Option<u8> {
    if local.port() != source.port()
        || !(ip_equivalent(local.ip(), source.ip()) || local.ip().is_unspecified())
    {
        return None;
    }
    if ip_equivalent(remote.ip(), destination.ip()) && remote.port() == destination.port() {
        return Some(if ip_equivalent(local.ip(), source.ip()) {
            4
        } else {
            3
        });
    }
    (protocol == TransportProtocol::Udp && remote.ip().is_unspecified() && remote.port() == 0)
        .then_some(if ip_equivalent(local.ip(), source.ip()) {
            2
        } else {
            1
        })
}

fn ip_equivalent(left: std::net::IpAddr, right: std::net::IpAddr) -> bool {
    match (left, right) {
        (std::net::IpAddr::V6(left), std::net::IpAddr::V4(right))
        | (std::net::IpAddr::V4(right), std::net::IpAddr::V6(left)) => {
            left.to_ipv4_mapped() == Some(right)
        }
        _ => left == right,
    }
}

#[cfg(any(target_os = "linux", test))]
fn parse_proc_endpoint(value: &str) -> Option<SocketAddr> {
    let (address, port) = value.rsplit_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let ip = match address.len() {
        8 => {
            let raw = u32::from_str_radix(address, 16).ok()?;
            std::net::Ipv4Addr::from(raw.to_le_bytes()).into()
        }
        32 => {
            let mut bytes = [0_u8; 16];
            for (index, chunk) in address.as_bytes().as_chunks::<8>().0.iter().enumerate() {
                let chunk = std::str::from_utf8(chunk).ok()?;
                let raw = u32::from_str_radix(chunk, 16).ok()?;
                bytes[index * 4..index * 4 + 4].copy_from_slice(&raw.to_le_bytes());
            }
            std::net::Ipv6Addr::from(bytes).into()
        }
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

/// The processes found holding one wanted socket.
#[cfg(any(target_os = "linux", test))]
#[derive(Debug)]
struct SocketHolders {
    uid: u32,
    pids: Vec<(u32, std::path::PathBuf)>,
    permission_denied: bool,
}

/// Find the holders of every wanted socket in one walk of `/proc/<pid>/fd`,
/// keyed by inode; `None` when `proc_root` itself is unreadable.
#[cfg(any(target_os = "linux", test))]
fn socket_holders(
    proc_root: &Path,
    wanted: &[SocketOwner],
) -> Option<std::collections::HashMap<u64, SocketHolders>> {
    let mut holders = wanted
        .iter()
        .map(|socket| {
            let holders = SocketHolders {
                uid: socket.uid,
                pids: Vec::new(),
                permission_denied: false,
            };
            (socket.inode, holders)
        })
        .collect::<std::collections::HashMap<_, _>>();
    if holders.is_empty() {
        return Some(holders);
    }
    let mut uids = wanted.iter().map(|socket| socket.uid).collect::<Vec<_>>();
    uids.sort_unstable();
    uids.dedup();
    let entries = std::fs::read_dir(proc_root).ok()?;
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        let pid_dir = entry.path();
        // A process is only searched for sockets of its own uid, or for all
        // of them when its uid is unreadable.
        let process_uid = process_uid(&pid_dir);
        let searched = |uid: u32| process_uid.is_none_or(|process_uid| process_uid == uid);
        if !uids.iter().any(|uid| searched(*uid)) {
            continue;
        }
        let fds = match std::fs::read_dir(pid_dir.join("fd")) {
            Ok(fds) => fds,
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                for socket in holders.values_mut() {
                    socket.permission_denied |= searched(socket.uid);
                }
                continue;
            }
            Err(_) => continue,
        };
        for fd in fds.flatten() {
            let Some(inode) = std::fs::read_link(fd.path())
                .ok()
                .as_deref()
                .and_then(socket_inode)
            else {
                continue;
            };
            // Descriptors duplicated within one process still make one holder.
            if let Some(socket) = holders.get_mut(&inode)
                && searched(socket.uid)
                && socket.pids.last().is_none_or(|(last, _)| *last != pid)
            {
                socket.pids.push((pid, pid_dir.clone()));
            }
        }
    }
    Some(holders)
}

/// The inode of an fd link such as `socket:[12345]`.
#[cfg(any(target_os = "linux", test))]
fn socket_inode(target: &Path) -> Option<u64> {
    target
        .to_str()?
        .strip_prefix("socket:[")?
        .strip_suffix(']')?
        .parse()
        .ok()
}

#[cfg(any(target_os = "linux", test))]
fn linux_process_identity(pid_dir: &Path) -> ProcessIdentity {
    let path = std::fs::read_link(pid_dir.join("exe"))
        .ok()
        .map(|path| bounded_text(path.to_string_lossy().as_ref()));
    let name = std::fs::read_to_string(pid_dir.join("comm"))
        .ok()
        .map(|name| bounded_text(name.trim()))
        .filter(|name| !name.is_empty())
        .or_else(|| {
            path.as_deref()
                .and_then(|path| Path::new(path).file_name())
                .map(|name| bounded_text(name.to_string_lossy().as_ref()))
        });
    ProcessIdentity { name, path }
}

#[cfg(any(target_os = "linux", test))]
fn process_metadata(pid: u32, pid_dir: &Path) -> ProcessMetadata {
    let ProcessIdentity { name, path } = linux_process_identity(pid_dir);
    let cgroup = read_cgroup(&pid_dir.join("cgroup"));
    let container = cgroup.as_deref().and_then(container_from_cgroup);
    let origins = pid_dir
        .parent()
        .map(|proc_root| linux_process_origins(proc_root, pid))
        .unwrap_or_default();
    ProcessMetadata {
        pid: Some(pid),
        uid: None,
        name,
        path,
        cgroup,
        container,
        lookup: "matched".into(),
        origins,
        deferred: None,
    }
}

/// The processes that launched `pid`, nearest first, up to but not
/// including init.
#[cfg(any(target_os = "linux", test))]
fn linux_process_origins(proc_root: &Path, pid: u32) -> Vec<ProcessIdentity> {
    let mut origins = Vec::new();
    let mut seen = vec![pid];
    let mut current = pid;
    while origins.len() < MAX_PROCESS_ORIGINS {
        let Some(parent) = linux_parent_pid(&proc_root.join(current.to_string())) else {
            break;
        };
        if parent <= 1 || seen.contains(&parent) {
            break;
        }
        seen.push(parent);
        let parent_dir = proc_root.join(parent.to_string());
        origins.push(linux_process_identity(&parent_dir));
        current = parent;
    }
    origins
}

/// The parent pid from `/proc/<pid>/stat`, read after the parenthesised
/// command name, which may itself contain spaces and parentheses.
#[cfg(any(target_os = "linux", test))]
fn linux_parent_pid(pid_dir: &Path) -> Option<u32> {
    let stat = std::fs::read_to_string(pid_dir.join("stat")).ok()?;
    let (_, rest) = stat.rsplit_once(')')?;
    rest.split_whitespace().nth(1)?.parse().ok()
}

#[cfg(any(target_os = "linux", test))]
fn process_uid(pid_dir: &Path) -> Option<u32> {
    std::fs::read_to_string(pid_dir.join("status"))
        .ok()?
        .lines()
        .find_map(|line| {
            let rest = line.strip_prefix("Uid:")?;
            rest.split_ascii_whitespace().next()?.parse().ok()
        })
}

#[cfg(any(target_os = "linux", test))]
fn read_cgroup(path: &Path) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    let mut fallback = None;
    for line in text.lines() {
        let mut fields = line.splitn(3, ':');
        let (Some(hierarchy), Some(_controllers), Some(path)) =
            (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let path = path.trim();
        if path.is_empty() {
            continue;
        }
        let path = bounded_text(path);
        if hierarchy == "0" {
            return Some(path);
        }
        fallback.get_or_insert(path);
    }
    fallback
}

#[cfg(any(target_os = "linux", test))]
fn container_from_cgroup(cgroup: &str) -> Option<String> {
    cgroup.split('/').rev().find_map(|component| {
        let candidate = component
            .strip_suffix(".scope")
            .unwrap_or(component)
            .strip_prefix("docker-")
            .or_else(|| component.strip_prefix("cri-containerd-"))
            .unwrap_or(component);
        (candidate.len() >= 12 && candidate.bytes().all(|byte| byte.is_ascii_hexdigit()))
            .then(|| candidate[..12].to_ascii_lowercase())
    })
}

fn bounded_text(value: &str) -> String {
    let end = value
        .char_indices()
        .map(|(index, _)| index)
        .take_while(|index| *index <= MAX_METADATA_TEXT_BYTES)
        .last()
        .unwrap_or(0);
    if value.len() <= MAX_METADATA_TEXT_BYTES {
        value.to_string()
    } else {
        value[..end].to_string()
    }
}

#[cfg(any(target_os = "macos", all(test, unix)))]
const SOCKET_FDINFO_SIZE: usize = 792;
#[cfg(target_os = "macos")]
const PROC_PIDFDSOCKETINFO: i32 = 3;
#[cfg(any(target_os = "macos", all(test, unix)))]
const SOCKINFO_IN: i32 = 1;
#[cfg(any(target_os = "macos", all(test, unix)))]
const SOCKINFO_TCP: i32 = 2;
#[cfg(any(target_os = "macos", all(test, unix)))]
const INI_IPV4: u8 = 1;
#[cfg(any(target_os = "macos", all(test, unix)))]
const INI_IPV6: u8 = 2;
#[cfg(any(target_os = "macos", all(test, unix)))]
const SOI_TYPE: usize = 176;
#[cfg(any(target_os = "macos", all(test, unix)))]
const SOI_PROTOCOL: usize = 180;
#[cfg(any(target_os = "macos", all(test, unix)))]
const SOI_FAMILY: usize = 184;
#[cfg(any(target_os = "macos", all(test, unix)))]
const SOI_KIND: usize = 256;
#[cfg(any(target_os = "macos", all(test, unix)))]
const SOI_PROTO: usize = 264;
#[cfg(any(target_os = "macos", all(test, unix)))]
const INSI_FPORT: usize = 0;
#[cfg(any(target_os = "macos", all(test, unix)))]
const INSI_LPORT: usize = 4;
#[cfg(any(target_os = "macos", all(test, unix)))]
const INSI_VFLAG: usize = 24;
#[cfg(any(target_os = "macos", all(test, unix)))]
const INSI_FADDR: usize = 32;
#[cfg(any(target_os = "macos", all(test, unix)))]
const INSI_LADDR: usize = 48;

#[cfg(any(target_os = "macos", all(test, unix)))]
fn read_i32(buf: &[u8], offset: usize) -> Option<i32> {
    Some(i32::from_ne_bytes(
        buf.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

#[cfg(any(target_os = "macos", all(test, unix)))]
fn read_net_port(buf: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_be(read_i32(buf, offset)? as u16))
}

#[cfg(any(target_os = "macos", all(test, unix)))]
fn parse_in4in6(vflag: u8, family: i32, raw: &[u8]) -> Option<IpAddr> {
    if raw.len() < 16 {
        return None;
    }
    let ipv4 = vflag & INI_IPV4 != 0 || (vflag == 0 && family == libc::AF_INET);
    let ipv6 = vflag & INI_IPV6 != 0 || (vflag == 0 && family == libc::AF_INET6);
    if ipv4 && !ipv6 {
        let octets: [u8; 4] = raw[12..16].try_into().ok()?;
        Some(std::net::Ipv4Addr::from(octets).into())
    } else if ipv6 {
        let octets: [u8; 16] = raw[..16].try_into().ok()?;
        Some(std::net::Ipv6Addr::from(octets).into())
    } else {
        None
    }
}

#[cfg(any(target_os = "macos", all(test, unix)))]
fn parse_socket_fdinfo(buf: &[u8]) -> Option<(TransportProtocol, SocketAddr, SocketAddr)> {
    if buf.len() < SOCKET_FDINFO_SIZE {
        return None;
    }
    let soi_type = read_i32(buf, SOI_TYPE)?;
    let soi_protocol = read_i32(buf, SOI_PROTOCOL)?;
    let soi_family = read_i32(buf, SOI_FAMILY)?;
    let soi_kind = read_i32(buf, SOI_KIND)?;
    if soi_kind != SOCKINFO_IN && soi_kind != SOCKINFO_TCP {
        return None;
    }
    let protocol = match soi_type {
        libc::SOCK_STREAM => TransportProtocol::Tcp,
        libc::SOCK_DGRAM => TransportProtocol::Udp,
        _ => return None,
    };
    let expected_proto = match protocol {
        TransportProtocol::Tcp => libc::IPPROTO_TCP,
        TransportProtocol::Udp => libc::IPPROTO_UDP,
    };
    if soi_protocol != 0 && soi_protocol != expected_proto {
        return None;
    }
    if soi_family != libc::AF_INET && soi_family != libc::AF_INET6 {
        return None;
    }
    let ini = buf.get(SOI_PROTO..)?;
    let fport = read_net_port(ini, INSI_FPORT)?;
    let lport = read_net_port(ini, INSI_LPORT)?;
    let vflag = *ini.get(INSI_VFLAG)?;
    let remote = parse_in4in6(vflag, soi_family, ini.get(INSI_FADDR..INSI_FADDR + 16)?)?;
    let local = parse_in4in6(vflag, soi_family, ini.get(INSI_LADDR..INSI_LADDR + 16)?)?;
    Some((
        protocol,
        SocketAddr::new(local, lport),
        SocketAddr::new(remote, fport),
    ))
}

#[cfg(target_os = "macos")]
fn scan_libproc(flows: &[LookupFlow]) -> Vec<ProcessMetadata> {
    let pids = match list_pids() {
        Ok(pids) => pids,
        Err(()) => return vec![ProcessMetadata::unknown("proc_unavailable"); flows.len()],
    };
    let ports = FlowPorts::new(flows);
    let mut matches = vec![Vec::new(); flows.len()];
    let mut permission_denied = false;
    for pid in pids {
        match process_socket_scores(pid, flows, &ports, &mut matches) {
            Ok(()) => {}
            Err(error) if error == libc::EPERM || error == libc::EACCES => {
                permission_denied = true;
            }
            Err(_) => {}
        }
    }
    if permission_denied {
        let lookup = SOCKET_OWNER_LOOKUP
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(lookup) = lookup.as_ref() {
            permission_denied = !add_socket_owners(flows, &mut matches, lookup);
        }
    }
    let mut processes = std::collections::HashMap::new();
    matches
        .into_iter()
        .map(|mut matches| {
            let Some(best) = matches.iter().map(|(_, score)| *score).max() else {
                return ProcessMetadata::unknown(if permission_denied {
                    "permission_denied"
                } else {
                    "not_found"
                });
            };
            matches.retain(|(_, score)| *score == best);
            matches.sort_unstable();
            matches.dedup_by_key(|(pid, _)| *pid);
            if matches.len() != 1 {
                return ProcessMetadata::unknown("ambiguous_process");
            }
            let pid = matches[0].0;
            processes
                .entry(pid)
                .or_insert_with(|| macos_process_metadata(pid))
                .clone()
        })
        .collect()
}

#[cfg(target_os = "macos")]
pub(super) fn list_pids() -> Result<Vec<i32>, ()> {
    let hinted = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
    if hinted <= 0 {
        return Err(());
    }
    let mut pids = vec![0_i32; (hinted as usize).saturating_add(64)];
    let count = unsafe {
        libc::proc_listallpids(
            pids.as_mut_ptr().cast(),
            i32::try_from(pids.len().saturating_mul(std::mem::size_of::<i32>()))
                .unwrap_or(i32::MAX),
        )
    };
    if count <= 0 {
        return Err(());
    }
    pids.truncate(count as usize);
    pids.retain(|&pid| pid > 0);
    if let Ok(current_pid) = i32::try_from(std::process::id()) {
        prioritize_pid(&mut pids, current_pid);
    }
    Ok(pids)
}

#[cfg(any(target_os = "macos", all(test, unix)))]
fn prioritize_pid(pids: &mut Vec<i32>, preferred: i32) {
    let Some(index) = pids.iter().position(|pid| *pid == preferred) else {
        return;
    };
    let pid = pids.remove(index);
    pids.insert(0, pid);
}

/// Ask `lookup` for the owners of flows local sockets left unmatched; false
/// when it could not answer, so those flows may belong to hidden processes.
#[cfg(any(target_os = "macos", all(test, unix)))]
fn add_socket_owners(
    flows: &[LookupFlow],
    matches: &mut [Vec<(u32, u8)>],
    lookup: &dyn Fn(&[SocketOwnerQuery]) -> SocketOwners,
) -> bool {
    let (unmatched, queries): (Vec<_>, Vec<_>) = flows
        .iter()
        .zip(matches.iter())
        .enumerate()
        .filter(|(_, (_, found))| found.is_empty())
        .map(|(index, (flow, _))| {
            let query = SocketOwnerQuery {
                udp: flow.protocol == TransportProtocol::Udp,
                source: flow.source,
            };
            (index, query)
        })
        .unzip();
    if queries.is_empty() {
        return true;
    }
    let owners = match lookup(&queries) {
        Ok(owners) if owners.len() == queries.len() => owners,
        _ => return false,
    };
    for (index, owner) in unmatched.into_iter().zip(owners) {
        if let Some(pid) = owner {
            matches[index].push((pid, 4));
        }
    }
    true
}

/// Record the score of each socket `pid` holds against the flows on its port.
#[cfg(target_os = "macos")]
fn process_socket_scores(
    pid: i32,
    flows: &[LookupFlow],
    ports: &FlowPorts,
    matches: &mut [Vec<(u32, u8)>],
) -> Result<(), i32> {
    unsafe { *libc::__error() = 0 };
    let needed =
        unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0) };
    if needed <= 0 {
        // Another user's process answers 0 with EPERM rather than -1.
        let error = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        return if needed < 0 || error != 0 {
            Err(error)
        } else {
            Ok(())
        };
    }
    let mut fds = vec![0_u8; needed as usize];
    let written = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDLISTFDS,
            0,
            fds.as_mut_ptr().cast(),
            needed,
        )
    };
    if written <= 0 {
        return Ok(());
    }
    for chunk in fds[..written as usize]
        .as_chunks::<{ std::mem::size_of::<libc::proc_fdinfo>() }>()
        .0
    {
        let fd = i32::from_ne_bytes(chunk[0..4].try_into().unwrap_or([0; 4]));
        let fdtype = u32::from_ne_bytes(chunk[4..8].try_into().unwrap_or([0; 4]));
        if fdtype != libc::PROX_FDTYPE_SOCKET as u32 {
            continue;
        }
        let mut info = [0_u8; SOCKET_FDINFO_SIZE];
        let n = unsafe {
            libc::proc_pidfdinfo(
                pid,
                fd,
                PROC_PIDFDSOCKETINFO,
                info.as_mut_ptr().cast(),
                SOCKET_FDINFO_SIZE as i32,
            )
        };
        if n < SOCKET_FDINFO_SIZE as i32 {
            continue;
        }
        let Some((protocol, local, remote)) = parse_socket_fdinfo(&info) else {
            continue;
        };
        for index in ports.matching(local.port()) {
            let flow = flows[index];
            if flow.protocol != protocol {
                continue;
            }
            if let Some(score) =
                flow_match_score(protocol, local, remote, flow.source, flow.destination)
            {
                matches[index].push((pid as u32, score));
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn macos_process_metadata(pid: u32) -> ProcessMetadata {
    let ProcessIdentity { name, path } = macos_process_identity(pid);
    ProcessMetadata {
        pid: Some(pid),
        uid: None,
        name,
        path,
        cgroup: None,
        container: None,
        lookup: "matched".into(),
        origins: macos_process_origins(pid)
            .into_iter()
            .map(macos_process_identity)
            .collect(),
        deferred: None,
    }
}

#[cfg(target_os = "macos")]
fn macos_process_identity(pid: u32) -> ProcessIdentity {
    let mut path_buf = vec![0_u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    let path_len = unsafe {
        libc::proc_pidpath(
            pid as i32,
            path_buf.as_mut_ptr().cast(),
            path_buf.len() as u32,
        )
    };
    let path = (path_len > 0)
        .then(|| {
            let bytes = &path_buf[..path_len as usize];
            let text = std::str::from_utf8(bytes)
                .unwrap_or("")
                .trim_end_matches('\0');
            bounded_text(text)
        })
        .filter(|value| !value.is_empty());
    let mut name_buf = [0_u8; 64];
    let name_len = unsafe {
        libc::proc_name(
            pid as i32,
            name_buf.as_mut_ptr().cast(),
            name_buf.len() as u32,
        )
    };
    let name = (name_len > 0)
        .then(|| {
            let bytes = &name_buf[..name_len as usize];
            let text = std::str::from_utf8(bytes)
                .unwrap_or("")
                .trim_end_matches('\0');
            bounded_text(text)
        })
        .filter(|value| !value.is_empty())
        .or_else(|| {
            path.as_deref()
                .and_then(|path| Path::new(path).file_name())
                .map(|name| bounded_text(&name.to_string_lossy()))
        });
    ProcessIdentity { name, path }
}

/// The processes `pid` works for, nearest first: the app the system holds
/// responsible for it, which covers XPC services such as WebKit networking,
/// then the processes that launched it. A launchd daemon serving many apps is
/// its own responsible process and has no parent but launchd, so it is
/// attributed to none of them.
#[cfg(target_os = "macos")]
fn macos_process_origins(pid: u32) -> Vec<u32> {
    let mut origins = Vec::new();
    let mut seen = vec![pid];
    if let Some(responsible) = macos_responsible_pid(pid)
        && responsible > 1
        && !seen.contains(&responsible)
    {
        seen.push(responsible);
        origins.push(responsible);
    }
    let mut visited_parents = vec![pid];
    let mut current = pid;
    while origins.len() < MAX_PROCESS_ORIGINS && visited_parents.len() <= MAX_PROCESS_ORIGINS + 1 {
        let Some(parent) = macos_parent_pid(current) else {
            break;
        };
        if parent <= 1 || visited_parents.contains(&parent) {
            break;
        }
        visited_parents.push(parent);
        current = parent;
        if !seen.contains(&parent) {
            seen.push(parent);
            origins.push(parent);
        }
    }
    origins
}

#[cfg(target_os = "macos")]
fn macos_parent_pid(pid: u32) -> Option<u32> {
    let mut info = std::mem::MaybeUninit::<libc::proc_bsdshortinfo>::zeroed();
    let size = std::mem::size_of::<libc::proc_bsdshortinfo>() as i32;
    let written = unsafe {
        libc::proc_pidinfo(
            pid as i32,
            libc::PROC_PIDT_SHORTBSDINFO,
            0,
            info.as_mut_ptr().cast(),
            size,
        )
    };
    (written == size).then(|| unsafe { info.assume_init() }.pbsi_ppid)
}

/// `responsibility_get_pid_responsible_for_pid`, looked up at run time since
/// libsystem exports it without a public header.
#[cfg(target_os = "macos")]
fn macos_responsible_pid(pid: u32) -> Option<u32> {
    type Responsible = unsafe extern "C" fn(libc::pid_t) -> libc::pid_t;
    static RESPONSIBLE: std::sync::OnceLock<Option<Responsible>> = std::sync::OnceLock::new();
    let responsible = (*RESPONSIBLE.get_or_init(|| {
        let symbol = unsafe {
            libc::dlsym(
                libc::RTLD_DEFAULT,
                c"responsibility_get_pid_responsible_for_pid".as_ptr(),
            )
        };
        (!symbol.is_null())
            .then(|| unsafe { std::mem::transmute::<*mut libc::c_void, Responsible>(symbol) })
    }))?;
    u32::try_from(unsafe { responsible(pid as libc::pid_t) }).ok()
}

#[cfg(feature = "bench-internals")]
#[doc(hidden)]
pub mod bench {
    use super::*;
    use std::net::{TcpListener, TcpStream};

    /// Loopback TCP flows owned by this process, looked up all at once the
    /// way a burst of new connections does.
    pub struct ProcessLookupFixture {
        runtime: tokio::runtime::Runtime,
        resolver: ProcessMetadataResolver,
        flows: Vec<(SocketAddr, SocketAddr)>,
        _sockets: Vec<(TcpStream, TcpStream)>,
    }

    impl ProcessLookupFixture {
        pub fn new(flows: usize) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind lookup listener");
            let destination = listener.local_addr().expect("lookup listener address");
            let sockets = (0..flows)
                .map(|_| {
                    let client = TcpStream::connect(destination).expect("connect lookup flow");
                    let (server, _) = listener.accept().expect("accept lookup flow");
                    (client, server)
                })
                .collect::<Vec<_>>();
            let flows = sockets
                .iter()
                .map(|(client, _)| {
                    let source = client.local_addr().expect("lookup flow address");
                    (source, destination)
                })
                .collect();
            Self {
                runtime: tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .build()
                    .expect("build process lookup benchmark runtime"),
                resolver: ProcessMetadataResolver::default(),
                flows,
                _sockets: sockets,
            }
        }

        /// Start every lookup together; returns how many found this process.
        pub fn resolve_burst(&self) -> usize {
            self.runtime.block_on(async {
                let lookups = self
                    .flows
                    .iter()
                    .map(|&(source, destination)| {
                        let resolver = self.resolver.clone();
                        tokio::spawn(async move {
                            resolver
                                .resolve(
                                    TransportProtocol::Tcp,
                                    source,
                                    destination,
                                    GatewayClientScope::Local,
                                )
                                .await
                        })
                    })
                    .collect::<Vec<_>>();
                let mut matched = 0;
                for lookup in lookups {
                    let metadata = lookup.await.expect("process lookup task");
                    matched += usize::from(metadata.pid == Some(std::process::id()));
                }
                matched
            })
        }
    }
}

#[cfg(all(test, unix))]
mod tests;
