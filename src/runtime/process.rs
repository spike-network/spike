//! Best-effort process metadata for locally originated flows.
//!
//! Linux reads `/proc/net/tcp{,6}` and `/proc/<pid>/fd`. macOS walks
//! `proc_listallpids` / `PROC_PIDLISTFDS` / `PROC_PIDFDSOCKETINFO`. Windows
//! reads the IP Helper owner-PID socket tables. Same-host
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

use crate::runtime::capture::gateway::GatewayClientScope;
use crate::runtime::router::{ProcessIdentity, RequestMeta};
use futures_util::FutureExt;
use futures_util::future::{BoxFuture, Shared};
use std::net::{IpAddr, SocketAddr};
#[cfg(any(target_os = "linux", target_os = "macos", test))]
use std::path::Path;
use std::sync::Arc;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
use std::time::Duration;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot};

/// How long a lookup waits for a scan to take it, then for that scan.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
const PROCESS_LOOKUP_TIMEOUT: Duration = Duration::from_millis(100);
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
const PROCESS_LOOKUP_CONCURRENCY: usize = 4;
/// Lookups beyond this many waiting for a scan report `busy` at once.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
const MAX_WAITING_LOOKUPS: usize = 4_096;
const MAX_METADATA_TEXT_BYTES: usize = 4_096;
/// How many processes a flow's process may be attributed to on top of its own.
#[cfg(any(target_os = "linux", target_os = "macos", test))]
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
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    queue: Arc<LookupQueue>,
}

#[allow(clippy::derivable_impls)] // Other platforms see a zero-field struct; Linux/macOS need a queue.
impl Default for ProcessMetadataResolver {
    fn default() -> Self {
        Self {
            #[cfg(any(target_os = "linux", target_os = "macos", windows))]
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
        let mut queue = LookupQueue::new(scan);
        queue.timeout = timeout;
        Self {
            queue: Arc::new(queue),
        }
    }
}

/// Lookups waiting for a scan. A scan only answers lookups queued before it
/// started, which a scan of its own would have seen too, so sharing one
/// changes no result.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[derive(Debug)]
struct LookupQueue {
    waiting: std::sync::Mutex<Vec<WaitingLookup>>,
    scanners: Arc<Semaphore>,
    scan: fn(&[LookupFlow]) -> Vec<ProcessMetadata>,
    timeout: Duration,
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[derive(Debug)]
struct WaitingLookup {
    flow: LookupFlow,
    taken: oneshot::Sender<()>,
    reply: oneshot::Sender<ProcessMetadata>,
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
impl LookupQueue {
    fn new(scan: fn(&[LookupFlow]) -> Vec<ProcessMetadata>) -> Self {
        Self {
            waiting: std::sync::Mutex::default(),
            scanners: Arc::new(Semaphore::new(PROCESS_LOOKUP_CONCURRENCY)),
            scan,
            timeout: PROCESS_LOOKUP_TIMEOUT,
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

type LocalAddressCache = std::sync::Mutex<Option<(std::time::Instant, Arc<[IpAddr]>)>>;

fn local_addresses() -> Arc<[IpAddr]> {
    static CACHE: LocalAddressCache = std::sync::Mutex::new(None);
    cached_local_addresses(&CACHE, std::time::Instant::now(), || {
        if_addrs::get_if_addrs()
            .ok()
            .map(|interfaces| interfaces.iter().map(|iface| iface.ip()).collect())
    })
}

/// Enumeration failures are not cached so the next peer retries.
fn cached_local_addresses(
    cache: &LocalAddressCache,
    now: std::time::Instant,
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
            || cfg!(not(any(target_os = "linux", target_os = "macos", windows)))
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
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            let _ = (protocol, source, destination);
            ProcessMetadata::unknown("unsupported_platform")
        }
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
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
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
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
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn temp_root(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("spike-{name}-{}", std::process::id()))
    }

    fn flow(protocol: TransportProtocol, source: &str, destination: &str) -> LookupFlow {
        LookupFlow {
            protocol,
            source: source.parse().unwrap(),
            destination: destination.parse().unwrap(),
        }
    }

    fn scan_one(proc_root: &Path, flow: LookupFlow) -> ProcessMetadata {
        let mut results = scan_proc(proc_root, &[flow]);
        assert_eq!(results.len(), 1);
        results.remove(0)
    }

    #[test]
    fn prioritizes_a_known_process_without_changing_the_pid_set() {
        let mut pids = vec![7, 42, 9];
        prioritize_pid(&mut pids, 42);
        assert_eq!(pids, vec![42, 7, 9]);

        prioritize_pid(&mut pids, 100);
        assert_eq!(pids, vec![42, 7, 9]);
    }

    #[test]
    fn resolves_ipv4_socket_owner_and_cgroup() {
        let root = temp_root("process-meta");
        let pid = root.join("42");
        std::fs::create_dir_all(root.join("net")).unwrap();
        std::fs::create_dir_all(pid.join("fd")).unwrap();
        std::fs::write(
            root.join("net/tcp"),
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
             0: 0100007F:C001 717100CB:01BB 01 0:0 0:0 0 1000 0 12345\n",
        )
        .unwrap();
        std::fs::write(root.join("net/tcp6"), "header\n").unwrap();
        std::fs::write(
            pid.join("status"),
            "Name:\tmock\nUid:\t1000\t1000\t1000\t1000\n",
        )
        .unwrap();
        std::fs::write(pid.join("comm"), "mock-client\n").unwrap();
        std::fs::write(
            pid.join("cgroup"),
            "0::/system.slice/docker-0123456789abcdef.scope\n",
        )
        .unwrap();
        symlink("socket:[12345]", pid.join("fd/7")).unwrap();
        symlink("/usr/bin/mock-client", pid.join("exe")).unwrap();

        let metadata = scan_one(
            &root,
            flow(
                TransportProtocol::Tcp,
                "127.0.0.1:49153",
                "203.0.113.113:443",
            ),
        );
        assert_eq!(metadata.lookup, "matched");
        assert_eq!(metadata.pid, Some(42));
        assert_eq!(metadata.uid, Some(1000));
        assert_eq!(metadata.name.as_deref(), Some("mock-client"));
        assert_eq!(metadata.path.as_deref(), Some("/usr/bin/mock-client"));
        assert_eq!(
            metadata.cgroup.as_deref(),
            Some("/system.slice/docker-0123456789abcdef.scope")
        );
        assert_eq!(metadata.container.as_deref(), Some("0123456789ab"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn udp_wildcard_requires_an_unambiguous_socket() {
        let table = "header\n\
            0: 00000000:C001 00000000:0000 07 0:0 0:0 0 1000 0 10\n\
            1: 00000000:C001 00000000:0000 07 0:0 0:0 0 1000 0 11\n";
        let flows = [flow(
            TransportProtocol::Udp,
            "127.0.0.1:49153",
            "203.0.113.113:53",
        )];
        let mut owners = vec![Vec::new()];
        socket_owners(
            table,
            TransportProtocol::Udp,
            &flows,
            &FlowPorts::new(&flows),
            &mut owners,
        );
        assert_eq!(owners[0].len(), 2);
        assert!(owners[0].iter().all(|owner| owner.score == 1));
    }

    #[test]
    fn socket_owner_uid_does_not_cross_process_boundary() {
        let root = temp_root("process-uid-boundary");
        let pid = root.join("42");
        std::fs::create_dir_all(root.join("net")).unwrap();
        std::fs::create_dir_all(pid.join("fd")).unwrap();
        std::fs::write(
            root.join("net/tcp"),
            "header\n0: 0100007F:C001 717100CB:01BB 01 0:0 0:0 0 1000 0 12345\n",
        )
        .unwrap();
        std::fs::write(root.join("net/tcp6"), "header\n").unwrap();
        std::fs::write(pid.join("status"), "Uid:\t2000\t2000\t2000\t2000\n").unwrap();
        symlink("socket:[12345]", pid.join("fd/7")).unwrap();

        let metadata = scan_one(
            &root,
            flow(
                TransportProtocol::Tcp,
                "127.0.0.1:49153",
                "203.0.113.113:443",
            ),
        );
        assert_eq!(metadata.lookup, "owner_not_found");
        assert_eq!(metadata.uid, Some(1000));
        assert!(metadata.pid.is_none());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn unreadable_process_fds_report_permission_boundary() {
        use std::os::unix::fs::PermissionsExt;

        let root = temp_root("process-permission-boundary");
        let pid = root.join("42");
        std::fs::create_dir_all(root.join("net")).unwrap();
        std::fs::create_dir_all(pid.join("fd")).unwrap();
        std::fs::write(
            root.join("net/tcp"),
            "header\n0: 0100007F:C001 717100CB:01BB 01 0:0 0:0 0 1000 0 12345\n",
        )
        .unwrap();
        std::fs::write(root.join("net/tcp6"), "header\n").unwrap();
        std::fs::write(pid.join("status"), "Uid:\t1000\t1000\t1000\t1000\n").unwrap();
        std::fs::set_permissions(pid.join("fd"), std::fs::Permissions::from_mode(0o000)).unwrap();

        let metadata = scan_one(
            &root,
            flow(
                TransportProtocol::Tcp,
                "127.0.0.1:49153",
                "203.0.113.113:443",
            ),
        );
        assert_eq!(metadata.lookup, "permission_denied");
        assert!(metadata.pid.is_none());

        std::fs::set_permissions(pid.join("fd"), std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn one_procfs_scan_answers_each_flow_in_order() {
        let root = temp_root("process-batch");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("net")).unwrap();
        std::fs::write(
            root.join("net/tcp"),
            "header\n\
             0: 0100007F:C001 717100CB:01BB 01 0:0 0:0 0 1000 0 100\n\
             1: 0100007F:C002 717100CB:01BB 01 0:0 0:0 0 1000 0 200\n",
        )
        .unwrap();
        std::fs::write(root.join("net/tcp6"), "header\n").unwrap();
        std::fs::write(
            root.join("net/udp"),
            "header\n0: 0100007F:C001 717100CB:0035 07 0:0 0:0 0 1000 0 300\n",
        )
        .unwrap();
        std::fs::write(root.join("net/udp6"), "header\n").unwrap();
        // Process 42 holds socket 100 twice; 43 and 44 share socket 200.
        for (pid, inodes) in [(42, &[100, 100, 300][..]), (43, &[200]), (44, &[200])] {
            let pid_dir = root.join(pid.to_string());
            std::fs::create_dir_all(pid_dir.join("fd")).unwrap();
            std::fs::write(pid_dir.join("status"), "Uid:\t1000\t1000\t1000\t1000\n").unwrap();
            std::fs::write(pid_dir.join("comm"), format!("client-{pid}\n")).unwrap();
            for (fd, inode) in inodes.iter().enumerate() {
                symlink(
                    format!("socket:[{inode}]"),
                    pid_dir.join(format!("fd/{fd}")),
                )
                .unwrap();
            }
        }

        let tcp = flow(
            TransportProtocol::Tcp,
            "127.0.0.1:49153",
            "203.0.113.113:443",
        );
        let results = scan_proc(
            &root,
            &[
                tcp,
                flow(
                    TransportProtocol::Tcp,
                    "127.0.0.1:49154",
                    "203.0.113.113:443",
                ),
                flow(
                    TransportProtocol::Tcp,
                    "127.0.0.1:49155",
                    "203.0.113.113:443",
                ),
                flow(
                    TransportProtocol::Udp,
                    "127.0.0.1:49153",
                    "203.0.113.113:53",
                ),
                tcp,
            ],
        );
        let summary = results
            .iter()
            .map(|metadata| (metadata.lookup.as_str(), metadata.pid, metadata.uid))
            .collect::<Vec<_>>();
        assert_eq!(
            summary,
            [
                ("matched", Some(42), Some(1000)),
                ("ambiguous_process", None, Some(1000)),
                ("not_found", None, None),
                ("matched", Some(42), Some(1000)),
                ("matched", Some(42), Some(1000)),
            ]
        );
        assert_eq!(results[0].name.as_deref(), Some("client-42"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn resolves_a_live_socket_from_procfs() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let destination = listener.local_addr().unwrap();
        let stream = std::net::TcpStream::connect(destination).unwrap();
        let source = stream.local_addr().unwrap();
        let _accepted = listener.accept().unwrap();

        let metadata = scan_one(
            Path::new("/proc"),
            LookupFlow {
                protocol: TransportProtocol::Tcp,
                source,
                destination,
            },
        );
        assert_eq!(metadata.lookup, "matched");
        assert_eq!(metadata.pid, Some(std::process::id()));
        assert!(metadata.name.is_some());
        assert!(metadata.path.is_some());
    }

    #[test]
    fn forwarded_and_unsupported_results_are_explicit() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let metadata = runtime.block_on(ProcessMetadataResolver::default().resolve(
            TransportProtocol::Tcp,
            "192.0.2.10:1234".parse().unwrap(),
            "203.0.113.10:443".parse().unwrap(),
            GatewayClientScope::Forwarded,
        ));
        assert_eq!(metadata.lookup, "forwarded");
        assert!(metadata.pid.is_none());
    }

    #[test]
    fn remote_peers_use_forwarded_scope() {
        assert_eq!(
            lookup_scope("192.0.2.10:1234".parse().unwrap()),
            GatewayClientScope::Forwarded
        );
        assert_eq!(
            lookup_scope("127.0.0.1:1234".parse().unwrap()),
            GatewayClientScope::Local
        );
        assert_eq!(
            lookup_scope("[::1]:1234".parse().unwrap()),
            GatewayClientScope::Local
        );
    }

    #[test]
    fn same_host_resolver_skips_remote_clients() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let metadata =
            runtime.block_on(ProcessMetadataResolver::default().resolve_peer_for_routing(
                true,
                TransportProtocol::Tcp,
                "192.0.2.10:1234".parse().unwrap(),
                "127.0.0.1:1080".parse().unwrap(),
            ));
        assert_eq!(metadata.lookup, "forwarded");
        assert!(metadata.pid.is_none());
    }

    #[test]
    fn parses_darwin_socket_fdinfo_ipv4_tcp() {
        let mut buf = vec![0_u8; SOCKET_FDINFO_SIZE];
        buf[SOI_TYPE..SOI_TYPE + 4].copy_from_slice(&libc::SOCK_STREAM.to_ne_bytes());
        buf[SOI_PROTOCOL..SOI_PROTOCOL + 4].copy_from_slice(&libc::IPPROTO_TCP.to_ne_bytes());
        buf[SOI_FAMILY..SOI_FAMILY + 4].copy_from_slice(&libc::AF_INET.to_ne_bytes());
        buf[SOI_KIND..SOI_KIND + 4].copy_from_slice(&SOCKINFO_TCP.to_ne_bytes());
        store_net_port(&mut buf, SOI_PROTO + INSI_LPORT, 49153);
        store_net_port(&mut buf, SOI_PROTO + INSI_FPORT, 443);
        buf[SOI_PROTO + INSI_VFLAG] = INI_IPV4;
        buf[SOI_PROTO + INSI_LADDR + 12..SOI_PROTO + INSI_LADDR + 16]
            .copy_from_slice(&[127, 0, 0, 1]);
        buf[SOI_PROTO + INSI_FADDR + 12..SOI_PROTO + INSI_FADDR + 16]
            .copy_from_slice(&[203, 0, 113, 113]);

        let (protocol, local, remote) = parse_socket_fdinfo(&buf).unwrap();
        assert_eq!(protocol, TransportProtocol::Tcp);
        assert_eq!(local, "127.0.0.1:49153".parse().unwrap());
        assert_eq!(remote, "203.0.113.113:443".parse().unwrap());

        buf[SOI_TYPE..SOI_TYPE + 4].copy_from_slice(&libc::SOCK_DGRAM.to_ne_bytes());
        assert!(parse_socket_fdinfo(&buf).is_none());
        buf[SOI_PROTOCOL..SOI_PROTOCOL + 4].copy_from_slice(&libc::IPPROTO_UDP.to_ne_bytes());
        assert_eq!(parse_socket_fdinfo(&buf).unwrap().0, TransportProtocol::Udp);
    }

    #[test]
    fn socket_owner_lookup_only_fills_unmatched_flows() {
        let flow = |protocol, source: &str| LookupFlow {
            protocol,
            source: source.parse().unwrap(),
            destination: "198.18.1.4:5223".parse().unwrap(),
        };
        let flows = [
            flow(TransportProtocol::Tcp, "198.18.0.1:63099"),
            flow(TransportProtocol::Tcp, "198.18.0.1:63100"),
            flow(TransportProtocol::Udp, "198.18.0.1:63101"),
        ];
        let mut matches = vec![Vec::new(), vec![(7, 4)], Vec::new()];
        let asked = std::sync::Mutex::new(Vec::new());
        let lookup = |queries: &[SocketOwnerQuery]| {
            asked.lock().unwrap().push(
                queries
                    .iter()
                    .map(|query| (query.udp, query.source.port()))
                    .collect::<Vec<_>>(),
            );
            Ok(queries
                .iter()
                .map(|query| (!query.udp).then_some(581))
                .collect())
        };
        assert!(add_socket_owners(&flows, &mut matches, &lookup));
        assert_eq!(matches, vec![vec![(581, 4)], vec![(7, 4)], Vec::new()]);
        // Every unmatched flow goes to the helper in one call.
        assert_eq!(
            *asked.lock().unwrap(),
            vec![vec![(false, 63099), (true, 63101)]]
        );

        let mut matches = vec![Vec::new(); 3];
        assert!(!add_socket_owners(&flows, &mut matches, &|_| Err(())));
        assert!(matches.iter().all(Vec::is_empty));
        // A short answer cannot be matched to its queries.
        assert!(!add_socket_owners(&flows, &mut matches, &|_| Ok(vec![
            Some(581)
        ])));
        assert!(matches.iter().all(Vec::is_empty));

        let mut matches = vec![vec![(7, 4)]; 3];
        assert!(add_socket_owners(&flows, &mut matches, &|_| unreachable!()));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn other_users_processes_report_permission_denied() {
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let flows = [LookupFlow {
            protocol: TransportProtocol::Tcp,
            source: "127.0.0.1:9".parse().unwrap(),
            destination: "127.0.0.1:9".parse().unwrap(),
        }];
        let ports = FlowPorts::new(&flows);
        let mut matches = vec![Vec::new()];
        // launchd runs as root.
        assert_eq!(
            process_socket_scores(1, &flows, &ports, &mut matches),
            Err(libc::EPERM)
        );
    }

    fn store_net_port(buf: &mut [u8], offset: usize, port: u16) {
        let raw = i32::from(u16::to_be(port));
        buf[offset..offset + 4].copy_from_slice(&raw.to_ne_bytes());
    }

    #[test]
    fn linux_origins_follow_parents_up_to_init() {
        let root = temp_root("process-origins");
        let _ = std::fs::remove_dir_all(&root);
        for (pid, comm, stat) in [
            (300, "mock-child", "300 (mock-child) S 200 300 300"),
            (200, "mock app", "200 (mock app) x) S 100 200 200"),
            (100, "mock-shell", "100 (mock-shell) S 1 100 100"),
        ] {
            let dir = root.join(pid.to_string());
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("comm"), format!("{comm}\n")).unwrap();
            std::fs::write(dir.join("stat"), stat).unwrap();
        }
        let origins = linux_process_origins(&root, 300);
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(
            origins
                .iter()
                .map(|origin| origin.name.as_deref())
                .collect::<Vec<_>>(),
            [Some("mock app"), Some("mock-shell")]
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_launched_child_works_for_this_process() {
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("5")
            .spawn()
            .unwrap();
        let origins = macos_process_origins(child.id());
        let _ = child.kill();
        let _ = child.wait();
        assert!(origins.contains(&std::process::id()), "{origins:?}");
        assert!(!origins.contains(&child.id()));
        assert!(!origins.contains(&1));
        let metadata = macos_process_metadata(std::process::id());
        assert!(
            !metadata
                .origins
                .iter()
                .any(|origin| origin.path == metadata.path)
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn resolves_a_live_socket_from_libproc() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let destination = listener.local_addr().unwrap();
        let stream = std::net::TcpStream::connect(destination).unwrap();
        let source = stream.local_addr().unwrap();
        let _accepted = listener.accept().unwrap();

        let mut results = scan_libproc(&[LookupFlow {
            protocol: TransportProtocol::Tcp,
            source,
            destination,
        }]);
        assert_eq!(results.len(), 1);
        let metadata = results.remove(0);
        assert_eq!(metadata.lookup, "matched");
        assert_eq!(metadata.pid, Some(std::process::id()));
        assert!(metadata.name.is_some());
        assert!(metadata.path.is_some());
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn resolves_a_live_same_host_explicit_flow() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let destination = listener.local_addr().unwrap();
        let stream = std::net::TcpStream::connect(destination).unwrap();
        let source = stream.local_addr().unwrap();
        let _accepted = listener.accept().unwrap();

        let runtime = tokio::runtime::Runtime::new().unwrap();
        let metadata =
            runtime.block_on(ProcessMetadataResolver::default().resolve_peer_for_routing(
                true,
                TransportProtocol::Tcp,
                source,
                destination,
            ));
        assert_eq!(metadata.lookup, "matched");
        assert_eq!(metadata.pid, Some(std::process::id()));
        assert!(metadata.name.is_some());
        assert!(metadata.path.is_some());
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn unobserved_lookup_is_deferred_and_backfills_the_connection() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let destination = listener.local_addr().unwrap();
        let stream = std::net::TcpStream::connect(destination).unwrap();
        let source = stream.local_addr().unwrap();
        let _accepted = listener.accept().unwrap();

        let metadata = ProcessMetadataResolver::default()
            .resolve_peer_for_routing(false, TransportProtocol::Tcp, source, destination)
            .await;
        assert_eq!(metadata.lookup, "pending");

        let log = crate::runtime::stats::ConnectionLog::new(16);
        let connection = log
            .start(
                source.to_string(),
                "example.test".into(),
                443,
                "DIRECT".into(),
                "http",
            )
            .await;
        let recorded = metadata.recorded();
        log.set_process_metadata(connection.id(), recorded.clone())
            .await;
        metadata.backfill(&log, connection.id(), &recorded);

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let process = loop {
            let (_, live) = log.snapshot_live().await;
            if let Some(process) = live[0].process.clone() {
                break process;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "process was not backfilled"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        assert_eq!(process.lookup, "matched");
        assert_eq!(process.pid, Some(std::process::id()));
        assert_eq!(metadata.current().pid, Some(std::process::id()));
        assert!(metadata.recorded().is_some());
    }

    /// Answer each flow with its client port as the pid.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn port_answers(flows: &[LookupFlow]) -> Vec<ProcessMetadata> {
        flows
            .iter()
            .map(|flow| ProcessMetadata {
                pid: Some(flow.source.port().into()),
                lookup: "matched".into(),
                ..ProcessMetadata::default()
            })
            .collect()
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn spawn_port_lookups(
        queue: &Arc<LookupQueue>,
        ports: std::ops::Range<u16>,
    ) -> Vec<tokio::task::JoinHandle<ProcessMetadata>> {
        ports
            .map(|port| {
                let queue = Arc::clone(queue);
                let lookup = flow(
                    TransportProtocol::Tcp,
                    &format!("127.0.0.1:{port}"),
                    "203.0.113.113:443",
                );
                tokio::spawn(async move { queue.lookup(lookup).await })
            })
            .collect()
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn one_scan_answers_every_queued_lookup() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static SCANS: AtomicUsize = AtomicUsize::new(0);
        fn scan(flows: &[LookupFlow]) -> Vec<ProcessMetadata> {
            SCANS.fetch_add(1, Ordering::SeqCst);
            port_answers(flows)
        }

        let queue = Arc::new(LookupQueue::new(scan));
        // With every scanner busy, the lookups queue up for the next scan.
        let scanners = Arc::clone(&queue.scanners)
            .try_acquire_many_owned(PROCESS_LOOKUP_CONCURRENCY as u32)
            .unwrap();
        let lookups = spawn_port_lookups(&queue, 40_000..40_064);
        while queue.waiting().len() < lookups.len() {
            tokio::task::yield_now().await;
        }
        queue.drain(scanners);

        for (port, lookup) in (40_000..).zip(lookups) {
            let metadata = lookup.await.unwrap();
            assert_eq!(
                (metadata.lookup.as_str(), metadata.pid),
                ("matched", Some(port))
            );
        }
        assert_eq!(SCANS.load(Ordering::SeqCst), 1);
        assert_eq!(
            queue.scanners.available_permits(),
            PROCESS_LOOKUP_CONCURRENCY
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_busy_scanner_picks_up_lookups_queued_behind_it() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static SCANS: AtomicUsize = AtomicUsize::new(0);
        fn slow_scan(flows: &[LookupFlow]) -> Vec<ProcessMetadata> {
            SCANS.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(20));
            port_answers(flows)
        }

        let queue = Arc::new(LookupQueue::new(slow_scan));
        // Leave one scanner, then queue lookups while it is mid-scan: none of
        // them can start a scanner, so the busy one has to come back for them.
        let _held = Arc::clone(&queue.scanners)
            .try_acquire_many_owned(PROCESS_LOOKUP_CONCURRENCY as u32 - 1)
            .unwrap();
        let mut lookups = spawn_port_lookups(&queue, 40_000..40_001);
        while SCANS.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
        lookups.extend(spawn_port_lookups(&queue, 40_001..40_064));

        for (port, lookup) in (40_000..).zip(lookups) {
            let metadata = lookup.await.unwrap();
            assert_eq!(
                (metadata.lookup.as_str(), metadata.pid),
                ("matched", Some(port))
            );
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn a_full_queue_turns_lookups_away_until_waiters_leave() {
        fn no_scan(_: &[LookupFlow]) -> Vec<ProcessMetadata> {
            unreachable!("every scanner is held by the test")
        }

        let queue = Arc::new(LookupQueue::new(no_scan));
        let _scanners = Arc::clone(&queue.scanners)
            .try_acquire_many_owned(PROCESS_LOOKUP_CONCURRENCY as u32)
            .unwrap();
        let lookup = flow(
            TransportProtocol::Tcp,
            "127.0.0.1:49153",
            "203.0.113.113:443",
        );
        let waiters = (0..MAX_WAITING_LOOKUPS)
            .map(|_| {
                let (taken, scan_started) = oneshot::channel();
                let (reply, answer) = oneshot::channel();
                queue.waiting().push(WaitingLookup {
                    flow: lookup,
                    taken,
                    reply,
                });
                (scan_started, answer)
            })
            .collect::<Vec<_>>();

        let turned_away = queue.lookup(lookup).now_or_never().unwrap();
        assert_eq!(turned_away.lookup, "busy");
        assert_eq!(queue.waiting().len(), MAX_WAITING_LOOKUPS);

        // Lookups that gave up make room for new ones.
        drop(waiters);
        assert!(queue.lookup(lookup).now_or_never().is_none());
        assert_eq!(queue.waiting().len(), 1);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn one_live_scan_answers_tcp_and_udp_flows() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp_destination = listener.local_addr().unwrap();
        let stream = std::net::TcpStream::connect(tcp_destination).unwrap();
        let _accepted = listener.accept().unwrap();
        let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.connect(peer.local_addr().unwrap()).unwrap();

        let results = scan_local_sockets(&[
            LookupFlow {
                protocol: TransportProtocol::Tcp,
                source: stream.local_addr().unwrap(),
                destination: tcp_destination,
            },
            LookupFlow {
                protocol: TransportProtocol::Udp,
                source: socket.local_addr().unwrap(),
                destination: peer.local_addr().unwrap(),
            },
        ]);
        assert_eq!(results.len(), 2);
        for metadata in results {
            assert_eq!(metadata.lookup, "matched");
            assert_eq!(metadata.pid, Some(std::process::id()));
        }
    }

    #[test]
    fn local_addresses_are_cached_briefly_and_failures_retry() {
        let cache = LocalAddressCache::new(None);
        let start = std::time::Instant::now();
        let loads = std::cell::Cell::new(0);
        let load = |ip: &str| {
            loads.set(loads.get() + 1);
            Some(Arc::from([ip.parse::<IpAddr>().unwrap()]))
        };

        assert!(cached_local_addresses(&cache, start, || None).is_empty());
        let first = cached_local_addresses(&cache, start, || load("192.0.2.1"));
        let cached =
            cached_local_addresses(&cache, start + LOCAL_ADDRESS_TTL / 2, || load("192.0.2.2"));
        assert_eq!(first, cached);
        assert_eq!(loads.get(), 1);

        let refreshed =
            cached_local_addresses(&cache, start + LOCAL_ADDRESS_TTL, || load("192.0.2.2"));
        assert_eq!(&*refreshed, &["192.0.2.2".parse::<IpAddr>().unwrap()]);
        assert_eq!(loads.get(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn linux_process_origins_falls_back_to_exe_filename_when_comm_missing() {
        let root = std::env::temp_dir().join(format!(
            "spike-linux-origins-fallback-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let child = root.join("200");
        let parent = root.join("100");
        std::fs::create_dir_all(&child).unwrap();
        std::fs::create_dir_all(&parent).unwrap();
        std::fs::write(child.join("stat"), "200 (child) S 100 0 0 0 0").unwrap();
        std::fs::write(parent.join("stat"), "100 (parent) S 1 0 0 0 0").unwrap();
        std::fs::write(parent.join("comm"), "   \n").unwrap();
        std::os::unix::fs::symlink("/usr/bin/mock-launcher", parent.join("exe")).unwrap();

        let origins = linux_process_origins(&root, 200);
        assert_eq!(origins.len(), 1);
        assert_eq!(origins[0].name.as_deref(), Some("mock-launcher"));
        assert_eq!(origins[0].path.as_deref(), Some("/usr/bin/mock-launcher"));

        let _ = std::fs::remove_dir_all(&root);
    }
}
