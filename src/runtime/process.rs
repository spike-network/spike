//! Best-effort process metadata for locally originated flows.
//!
//! Linux reads `/proc/net/tcp{,6}` and `/proc/<pid>/fd`. macOS walks
//! `proc_listallpids` / `PROC_PIDLISTFDS` / `PROC_PIDFDSOCKETINFO`. Same-host
//! explicit inbounds reuse the accepted peer and listener address. Forwarded
//! and remote clients stay unknown.
#![cfg_attr(
    not(any(target_os = "linux", target_os = "macos", test)),
    allow(dead_code)
)]

use crate::runtime::capture::gateway::GatewayClientScope;
use crate::runtime::router::RequestMeta;
use futures_util::FutureExt;
use futures_util::future::{BoxFuture, Shared};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::time::Duration;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use tokio::sync::Semaphore;

#[cfg(any(target_os = "linux", target_os = "macos"))]
const PROCESS_LOOKUP_TIMEOUT: Duration = Duration::from_millis(100);
#[cfg(any(target_os = "linux", target_os = "macos"))]
const PROCESS_LOOKUP_CONCURRENCY: usize = 4;
const MAX_METADATA_TEXT_BYTES: usize = 4_096;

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

#[derive(Debug, Clone, Default)]
pub(crate) struct ProcessMetadata {
    pub pid: Option<u32>,
    pub uid: Option<u32>,
    pub name: Option<String>,
    pub path: Option<String>,
    pub cgroup: Option<String>,
    pub container: Option<String>,
    pub lookup: String,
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
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    permits: Arc<Semaphore>,
}

#[allow(clippy::derivable_impls)] // Other platforms see a zero-field struct; Linux/macOS need permits.
impl Default for ProcessMetadataResolver {
    fn default() -> Self {
        Self {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            permits: Arc::new(Semaphore::new(PROCESS_LOOKUP_CONCURRENCY)),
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
            || cfg!(not(any(target_os = "linux", target_os = "macos")))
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
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = (protocol, source, destination);
            ProcessMetadata::unknown("unsupported_platform")
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            let permit = match tokio::time::timeout(
                PROCESS_LOOKUP_TIMEOUT,
                Arc::clone(&self.permits).acquire_owned(),
            )
            .await
            {
                Ok(Ok(permit)) => permit,
                Ok(Err(_)) => return ProcessMetadata::unknown("unavailable"),
                Err(_) => return ProcessMetadata::unknown("busy"),
            };
            let worker = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                scan_local_sockets(protocol, source, destination)
            });
            match tokio::time::timeout(PROCESS_LOOKUP_TIMEOUT, worker).await {
                Ok(Ok(metadata)) => metadata,
                Ok(Err(_)) => ProcessMetadata::unknown("worker_failed"),
                Err(_) => ProcessMetadata::unknown("timeout"),
            }
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn scan_local_sockets(
    protocol: TransportProtocol,
    source: SocketAddr,
    destination: SocketAddr,
) -> ProcessMetadata {
    #[cfg(target_os = "linux")]
    {
        scan_proc(Path::new("/proc"), protocol, source, destination)
    }
    #[cfg(target_os = "macos")]
    {
        scan_libproc(protocol, source, destination)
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
fn scan_proc(
    proc_root: &Path,
    protocol: TransportProtocol,
    source: SocketAddr,
    destination: SocketAddr,
) -> ProcessMetadata {
    let mut sockets = Vec::new();
    let mut permission_denied = false;
    for relative in protocol.proc_files() {
        match std::fs::read_to_string(proc_root.join(relative)) {
            Ok(table) => sockets.extend(socket_owners(&table, protocol, source, destination)),
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                permission_denied = true;
            }
            Err(_) => {}
        }
    }
    let Some(best_score) = sockets.iter().map(|owner| owner.score).max() else {
        return ProcessMetadata::unknown(if permission_denied {
            "permission_denied"
        } else {
            "not_found"
        });
    };
    sockets.retain(|owner| owner.score == best_score);
    sockets.sort_unstable_by_key(|owner| (owner.inode, owner.uid));
    sockets.dedup_by_key(|owner| owner.inode);
    if sockets.len() != 1 {
        return ProcessMetadata::unknown("ambiguous_socket");
    }
    process_for_socket(proc_root, sockets[0])
}

#[cfg(any(target_os = "linux", test))]
fn socket_owners(
    table: &str,
    protocol: TransportProtocol,
    source: SocketAddr,
    destination: SocketAddr,
) -> Vec<SocketOwner> {
    table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let fields = line.split_ascii_whitespace().collect::<Vec<_>>();
            if fields.len() < 10 {
                return None;
            }
            let local = parse_proc_endpoint(fields[1])?;
            let remote = parse_proc_endpoint(fields[2])?;
            let score = flow_match_score(protocol, local, remote, source, destination)?;
            Some(SocketOwner {
                uid: fields[7].parse().ok()?,
                inode: fields[9].parse().ok()?,
                score,
            })
        })
        .collect()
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

#[cfg(any(target_os = "linux", test))]
fn process_for_socket(proc_root: &Path, socket: SocketOwner) -> ProcessMetadata {
    let mut owners = Vec::new();
    let mut permission_denied = false;
    let Ok(entries) = std::fs::read_dir(proc_root) else {
        return ProcessMetadata::unknown("proc_unavailable");
    };
    let needle = format!("socket:[{}]", socket.inode);
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        let pid_dir = entry.path();
        if process_uid(&pid_dir).is_some_and(|uid| uid != socket.uid) {
            continue;
        }
        let fds = match std::fs::read_dir(pid_dir.join("fd")) {
            Ok(fds) => fds,
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                permission_denied = true;
                continue;
            }
            Err(_) => continue,
        };
        let owns_socket = fds.flatten().any(|fd| {
            std::fs::read_link(fd.path())
                .ok()
                .is_some_and(|target| target == Path::new(&needle))
        });
        if owns_socket {
            owners.push((pid, pid_dir));
        }
    }
    owners.sort_unstable_by_key(|(pid, _)| *pid);
    if owners.len() > 1 {
        return ProcessMetadata {
            uid: Some(socket.uid),
            lookup: "ambiguous_process".into(),
            ..ProcessMetadata::default()
        };
    }
    let Some((pid, pid_dir)) = owners.into_iter().next() else {
        return ProcessMetadata {
            uid: Some(socket.uid),
            lookup: if permission_denied {
                "permission_denied".into()
            } else {
                "owner_not_found".into()
            },
            ..ProcessMetadata::default()
        };
    };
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
    let cgroup = read_cgroup(&pid_dir.join("cgroup"));
    let container = cgroup.as_deref().and_then(container_from_cgroup);
    ProcessMetadata {
        pid: Some(pid),
        uid: Some(socket.uid),
        name,
        path,
        cgroup,
        container,
        lookup: "matched".into(),
        deferred: None,
    }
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

#[cfg(any(target_os = "macos", test))]
const SOCKET_FDINFO_SIZE: usize = 792;
#[cfg(target_os = "macos")]
const PROC_PIDFDSOCKETINFO: i32 = 3;
#[cfg(any(target_os = "macos", test))]
const SOCKINFO_IN: i32 = 1;
#[cfg(any(target_os = "macos", test))]
const SOCKINFO_TCP: i32 = 2;
#[cfg(any(target_os = "macos", test))]
const INI_IPV4: u8 = 1;
#[cfg(any(target_os = "macos", test))]
const INI_IPV6: u8 = 2;
#[cfg(any(target_os = "macos", test))]
const SOI_TYPE: usize = 176;
#[cfg(any(target_os = "macos", test))]
const SOI_PROTOCOL: usize = 180;
#[cfg(any(target_os = "macos", test))]
const SOI_FAMILY: usize = 184;
#[cfg(any(target_os = "macos", test))]
const SOI_KIND: usize = 256;
#[cfg(any(target_os = "macos", test))]
const SOI_PROTO: usize = 264;
#[cfg(any(target_os = "macos", test))]
const INSI_FPORT: usize = 0;
#[cfg(any(target_os = "macos", test))]
const INSI_LPORT: usize = 4;
#[cfg(any(target_os = "macos", test))]
const INSI_VFLAG: usize = 24;
#[cfg(any(target_os = "macos", test))]
const INSI_FADDR: usize = 32;
#[cfg(any(target_os = "macos", test))]
const INSI_LADDR: usize = 48;

#[cfg(any(target_os = "macos", test))]
fn read_i32(buf: &[u8], offset: usize) -> Option<i32> {
    Some(i32::from_ne_bytes(
        buf.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

#[cfg(any(target_os = "macos", test))]
fn read_net_port(buf: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_be(read_i32(buf, offset)? as u16))
}

#[cfg(any(target_os = "macos", test))]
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

#[cfg(any(target_os = "macos", test))]
fn parse_socket_fdinfo(
    buf: &[u8],
    protocol: TransportProtocol,
) -> Option<(SocketAddr, SocketAddr)> {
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
    let expected_type = match protocol {
        TransportProtocol::Tcp => libc::SOCK_STREAM,
        TransportProtocol::Udp => libc::SOCK_DGRAM,
    };
    if soi_type != expected_type {
        return None;
    }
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
        SocketAddr::new(local, lport),
        SocketAddr::new(remote, fport),
    ))
}

#[cfg(target_os = "macos")]
fn scan_libproc(
    protocol: TransportProtocol,
    source: SocketAddr,
    destination: SocketAddr,
) -> ProcessMetadata {
    let pids = match list_pids() {
        Ok(pids) => pids,
        Err(()) => return ProcessMetadata::unknown("proc_unavailable"),
    };
    let mut matches = Vec::new();
    let mut permission_denied = false;
    for pid in pids {
        match process_socket_score(pid, protocol, source, destination) {
            Ok(Some(score)) => matches.push((pid as u32, score)),
            Ok(None) => {}
            Err(error) if error == libc::EPERM || error == libc::EACCES => {
                permission_denied = true;
            }
            Err(_) => {}
        }
    }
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
    macos_process_metadata(matches[0].0)
}

#[cfg(target_os = "macos")]
fn list_pids() -> Result<Vec<i32>, ()> {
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

#[cfg(any(target_os = "macos", test))]
fn prioritize_pid(pids: &mut Vec<i32>, preferred: i32) {
    let Some(index) = pids.iter().position(|pid| *pid == preferred) else {
        return;
    };
    let pid = pids.remove(index);
    pids.insert(0, pid);
}

#[cfg(target_os = "macos")]
fn process_socket_score(
    pid: i32,
    protocol: TransportProtocol,
    source: SocketAddr,
    destination: SocketAddr,
) -> Result<Option<u8>, i32> {
    let needed =
        unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0) };
    if needed < 0 {
        return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(0));
    }
    if needed == 0 {
        return Ok(None);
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
        return Ok(None);
    }
    let mut best = None;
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
        let Some((local, remote)) = parse_socket_fdinfo(&info, protocol) else {
            continue;
        };
        if let Some(score) = flow_match_score(protocol, local, remote, source, destination) {
            best = Some(best.map_or(score, |current: u8| current.max(score)));
        }
    }
    Ok(best)
}

#[cfg(target_os = "macos")]
fn macos_process_metadata(pid: u32) -> ProcessMetadata {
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
    ProcessMetadata {
        pid: Some(pid),
        uid: None,
        name,
        path,
        cgroup: None,
        container: None,
        lookup: "matched".into(),
        deferred: None,
    }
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

        let metadata = scan_proc(
            &root,
            TransportProtocol::Tcp,
            "127.0.0.1:49153".parse().unwrap(),
            "203.0.113.113:443".parse().unwrap(),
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
        let owners = socket_owners(
            table,
            TransportProtocol::Udp,
            "127.0.0.1:49153".parse().unwrap(),
            "203.0.113.113:53".parse().unwrap(),
        );
        assert_eq!(owners.len(), 2);
        assert!(owners.iter().all(|owner| owner.score == 1));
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

        let metadata = scan_proc(
            &root,
            TransportProtocol::Tcp,
            "127.0.0.1:49153".parse().unwrap(),
            "203.0.113.113:443".parse().unwrap(),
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

        let metadata = scan_proc(
            &root,
            TransportProtocol::Tcp,
            "127.0.0.1:49153".parse().unwrap(),
            "203.0.113.113:443".parse().unwrap(),
        );
        assert_eq!(metadata.lookup, "permission_denied");
        assert!(metadata.pid.is_none());

        std::fs::set_permissions(pid.join("fd"), std::fs::Permissions::from_mode(0o700)).unwrap();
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

        let metadata = scan_proc(
            Path::new("/proc"),
            TransportProtocol::Tcp,
            source,
            destination,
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

        let (local, remote) = parse_socket_fdinfo(&buf, TransportProtocol::Tcp).unwrap();
        assert_eq!(local, "127.0.0.1:49153".parse().unwrap());
        assert_eq!(remote, "203.0.113.113:443".parse().unwrap());
    }

    fn store_net_port(buf: &mut [u8], offset: usize, port: u16) {
        let raw = i32::from(u16::to_be(port));
        buf[offset..offset + 4].copy_from_slice(&raw.to_ne_bytes());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn resolves_a_live_socket_from_libproc() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let destination = listener.local_addr().unwrap();
        let stream = std::net::TcpStream::connect(destination).unwrap();
        let source = stream.local_addr().unwrap();
        let _accepted = listener.accept().unwrap();

        let metadata = scan_libproc(TransportProtocol::Tcp, source, destination);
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
}
