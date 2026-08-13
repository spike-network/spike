//! Best-effort Linux process metadata for locally captured transparent flows.
#![cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]

use crate::runtime::capture::gateway::GatewayClientScope;
use crate::runtime::router::RequestMeta;
use std::net::SocketAddr;
use std::path::Path;
#[cfg(target_os = "linux")]
use std::sync::Arc;
#[cfg(target_os = "linux")]
use std::time::Duration;
#[cfg(target_os = "linux")]
use tokio::sync::Semaphore;

#[cfg(target_os = "linux")]
const PROCESS_LOOKUP_TIMEOUT: Duration = Duration::from_millis(100);
#[cfg(target_os = "linux")]
const PROCESS_LOOKUP_CONCURRENCY: usize = 4;
const MAX_METADATA_TEXT_BYTES: usize = 4_096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TransportProtocol {
    Tcp,
    Udp,
}

impl TransportProtocol {
    fn proc_files(self) -> [&'static str; 2] {
        match self {
            Self::Tcp => ["net/tcp", "net/tcp6"],
            Self::Udp => ["net/udp", "net/udp6"],
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ProcessMetadata {
    pub pid: Option<u32>,
    pub uid: Option<u32>,
    pub name: Option<String>,
    pub path: Option<String>,
    pub cgroup: Option<String>,
    pub container: Option<String>,
    pub lookup: String,
}

impl ProcessMetadata {
    fn unknown(lookup: &str) -> Self {
        Self {
            lookup: lookup.into(),
            ..Self::default()
        }
    }

    pub(crate) fn apply_to_request(&self, meta: &mut RequestMeta) {
        meta.process_name.clone_from(&self.name);
        meta.process_path.clone_from(&self.path);
        meta.process_cgroup.clone_from(&self.cgroup);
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

#[derive(Debug)]
pub(crate) struct ProcessMetadataResolver {
    #[cfg(target_os = "linux")]
    permits: Arc<Semaphore>,
}

#[allow(clippy::derivable_impls)] // Non-Linux sees a zero-field struct; Linux needs four permits.
impl Default for ProcessMetadataResolver {
    fn default() -> Self {
        Self {
            #[cfg(target_os = "linux")]
            permits: Arc::new(Semaphore::new(PROCESS_LOOKUP_CONCURRENCY)),
        }
    }
}

impl ProcessMetadataResolver {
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
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (protocol, source, destination);
            ProcessMetadata::unknown("unsupported_platform")
        }
        #[cfg(target_os = "linux")]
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
                scan_proc(Path::new("/proc"), protocol, source, destination)
            });
            match tokio::time::timeout(PROCESS_LOOKUP_TIMEOUT, worker).await {
                Ok(Ok(metadata)) => metadata,
                Ok(Err(_)) => ProcessMetadata::unknown("worker_failed"),
                Err(_) => ProcessMetadata::unknown("timeout"),
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SocketOwner {
    uid: u32,
    inode: u64,
    score: u8,
}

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
            for (index, chunk) in address.as_bytes().chunks_exact(8).enumerate() {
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
    }
}

fn process_uid(pid_dir: &Path) -> Option<u32> {
    std::fs::read_to_string(pid_dir.join("status"))
        .ok()?
        .lines()
        .find_map(|line| {
            let rest = line.strip_prefix("Uid:")?;
            rest.split_ascii_whitespace().next()?.parse().ok()
        })
}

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

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn temp_root(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("spike-{name}-{}", std::process::id()))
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
}
