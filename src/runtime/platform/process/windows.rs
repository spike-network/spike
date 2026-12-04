//! Windows socket owners from the IP Helper owner-PID tables, then the image
//! path of each owning process, with its verified parent chain.
//!
//! Tables are parsed from raw bytes so the layout code is tested everywhere.
//! Addresses and ports are stored in network byte order.

use super::{FlowPorts, LookupFlow, MAX_PROCESS_ORIGINS, TransportProtocol};
#[cfg(windows)]
use super::{ProcessIdentity, ProcessMetadata};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

const TCP4_ROW: usize = 24;
const TCP6_ROW: usize = 56;
const UDP4_ROW: usize = 12;
const UDP6_ROW: usize = 28;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Family {
    V4,
    V6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct OwnedSocket {
    pub(super) local: SocketAddr,
    pub(super) remote: SocketAddr,
    pub(super) pid: u32,
}

/// Parse a `MIB_{TCP,UDP}{,6}TABLE_OWNER_PID`; `None` when the row count does
/// not fit in `table`.
pub(super) fn parse_table(
    protocol: TransportProtocol,
    family: Family,
    table: &[u8],
) -> Option<Vec<OwnedSocket>> {
    let row_size = match (protocol, family) {
        (TransportProtocol::Tcp, Family::V4) => TCP4_ROW,
        (TransportProtocol::Tcp, Family::V6) => TCP6_ROW,
        (TransportProtocol::Udp, Family::V4) => UDP4_ROW,
        (TransportProtocol::Udp, Family::V6) => UDP6_ROW,
    };
    let count = usize::try_from(u32_at(table, 0)?).ok()?;
    let rows = table.get(4..count.checked_mul(row_size)?.checked_add(4)?)?;
    let unspecified = match family {
        Family::V4 => SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0),
        Family::V6 => SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0),
    };
    rows.chunks_exact(row_size)
        .map(|row| {
            Some(match (protocol, family) {
                (TransportProtocol::Tcp, Family::V4) => OwnedSocket {
                    local: SocketAddr::new(ipv4_at(row, 4)?, port_at(row, 8)?),
                    remote: SocketAddr::new(ipv4_at(row, 12)?, port_at(row, 16)?),
                    pid: u32_at(row, 20)?,
                },
                (TransportProtocol::Tcp, Family::V6) => OwnedSocket {
                    local: SocketAddr::new(ipv6_at(row, 0)?, port_at(row, 20)?),
                    remote: SocketAddr::new(ipv6_at(row, 24)?, port_at(row, 44)?),
                    pid: u32_at(row, 52)?,
                },
                (TransportProtocol::Udp, Family::V4) => OwnedSocket {
                    local: SocketAddr::new(ipv4_at(row, 0)?, port_at(row, 4)?),
                    remote: unspecified,
                    pid: u32_at(row, 8)?,
                },
                (TransportProtocol::Udp, Family::V6) => OwnedSocket {
                    local: SocketAddr::new(ipv6_at(row, 0)?, port_at(row, 20)?),
                    remote: unspecified,
                    pid: u32_at(row, 24)?,
                },
            })
        })
        .collect()
}

fn u32_at(buf: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(
        buf.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn port_at(buf: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_be_bytes(
        buf.get(offset..offset + 2)?.try_into().ok()?,
    ))
}

fn ipv4_at(buf: &[u8], offset: usize) -> Option<IpAddr> {
    let octets: [u8; 4] = buf.get(offset..offset + 4)?.try_into().ok()?;
    Some(Ipv4Addr::from(octets).into())
}

fn ipv6_at(buf: &[u8], offset: usize) -> Option<IpAddr> {
    let octets: [u8; 16] = buf.get(offset..offset + 16)?.try_into().ok()?;
    Some(Ipv6Addr::from(octets).into())
}

/// Score each socket against the flows on its local port. PID 0 holds
/// sockets in TIME_WAIT that no process owns any more.
pub(super) fn add_scores(
    protocol: TransportProtocol,
    sockets: &[OwnedSocket],
    flows: &[LookupFlow],
    ports: &FlowPorts,
    matches: &mut [Vec<(u32, u8)>],
) {
    for socket in sockets.iter().filter(|socket| socket.pid != 0) {
        for index in ports.matching(socket.local.port()) {
            let flow = flows[index];
            if flow.protocol != protocol {
                continue;
            }
            if let Some(score) = super::flow_match_score(
                protocol,
                socket.local,
                socket.remote,
                flow.source,
                flow.destination,
            ) {
                matches[index].push((socket.pid, score));
            }
        }
    }
}

/// The single best-scoring owner, or the reason there is none.
pub(super) fn select_owner(mut matches: Vec<(u32, u8)>) -> Result<u32, &'static str> {
    let best = matches
        .iter()
        .map(|(_, score)| *score)
        .max()
        .ok_or("not_found")?;
    matches.retain(|(_, score)| *score == best);
    matches.sort_unstable();
    matches.dedup_by_key(|(pid, _)| *pid);
    match matches.as_slice() {
        [(pid, _)] => Ok(*pid),
        _ => Err("ambiguous_process"),
    }
}

/// The file name of a Win32 image path such as `C:\Tools\app.exe`.
pub(super) fn image_name(path: &str) -> Option<&str> {
    path.rsplit(['\\', '/'])
        .next()
        .filter(|name| !name.is_empty())
}

/// Map a complete NT device component, never a similarly prefixed volume.
pub(super) fn nt_path_to_win32(path: &str, mappings: &[(String, String)]) -> Option<String> {
    mappings.iter().find_map(|(device, drive)| {
        let prefix = path.get(..device.len())?;
        let suffix = path.get(device.len()..)?;
        (prefix.eq_ignore_ascii_case(device) && suffix.starts_with('\\'))
            .then(|| format!("{drive}{suffix}"))
    })
}

fn process_origin_pids(
    pid: u32,
    scan_started: u64,
    parents: &HashMap<u32, u32>,
    mut creation_time: impl FnMut(u32) -> Option<u64>,
) -> Vec<u32> {
    let Some(mut current_created) = creation_time(pid).filter(|&time| time <= scan_started) else {
        return Vec::new();
    };
    let mut origins = Vec::new();
    let mut current = pid;
    while origins.len() < MAX_PROCESS_ORIGINS {
        let Some(&parent) = parents.get(&current) else {
            break;
        };
        if parent <= 4 || parent == pid || origins.contains(&parent) {
            break;
        }
        // Windows leaves the original parent PID on its children after exit.
        // A process now using that PID must not inherit the old parent's flows.
        let Some(created) = creation_time(parent).filter(|&time| time <= current_created) else {
            break;
        };
        origins.push(parent);
        current = parent;
        current_created = created;
    }
    origins
}

#[cfg(windows)]
pub(super) fn scan(flows: &[LookupFlow]) -> Vec<ProcessMetadata> {
    let scan_started = system::system_time();
    let ports = FlowPorts::new(flows);
    let mut matches = vec![Vec::new(); flows.len()];
    let mut unavailable = false;
    for protocol in [TransportProtocol::Tcp, TransportProtocol::Udp] {
        if !flows.iter().any(|flow| flow.protocol == protocol) {
            continue;
        }
        for family in [Family::V4, Family::V6] {
            match system::owner_table(protocol, family)
                .ok()
                .and_then(|table| parse_table(protocol, family, &table))
            {
                Some(sockets) => add_scores(protocol, &sockets, flows, &ports, &mut matches),
                None => unavailable = true,
            }
        }
    }
    let mut processes = HashMap::new();
    let mut drive_mappings = None;
    let mut identities = HashMap::new();
    let mut identity = |pid| {
        identities
            .entry(pid)
            .or_insert_with(|| process_identity(pid, &mut drive_mappings))
            .clone()
    };
    let mut parents = None;
    let mut generations = HashMap::new();
    matches
        .into_iter()
        .map(|matches| match select_owner(matches) {
            Ok(pid) => processes
                .entry(pid)
                .or_insert_with(|| {
                    let origins = parents
                        .get_or_insert_with(system::process_parents)
                        .as_ref()
                        .map(|parents| {
                            process_origin_pids(pid, scan_started, parents, |pid| {
                                generations
                                    .entry(pid)
                                    .or_insert_with(|| system::process_generation(pid))
                                    .as_ref()
                                    .map(|(created, _)| *created)
                            })
                            .into_iter()
                            .map(&mut identity)
                            .collect()
                        })
                        .unwrap_or_default();
                    let ProcessIdentity { name, path } = identity(pid);
                    ProcessMetadata {
                        pid: Some(pid),
                        name,
                        path,
                        lookup: "matched".into(),
                        origins,
                        ..Default::default()
                    }
                })
                .clone(),
            Err("not_found") if unavailable => ProcessMetadata::unknown("proc_unavailable"),
            Err(reason) => ProcessMetadata::unknown(reason),
        })
        .collect()
}

#[cfg(windows)]
fn process_identity(pid: u32, mappings: &mut Option<Vec<(String, String)>>) -> ProcessIdentity {
    let direct_path = system::image_path(pid);
    let native_path = direct_path
        .is_none()
        .then(|| system::nt_image_path(pid))
        .flatten();
    let image = direct_path.as_deref().or(native_path.as_deref());
    let name = (pid == 4)
        .then(|| "System".to_owned())
        .or_else(|| image.and_then(image_name).map(super::bounded_text));
    let path = direct_path
        .or_else(|| {
            nt_path_to_win32(
                native_path.as_deref()?,
                mappings.get_or_insert_with(system::drive_mappings),
            )
        })
        .map(|path| super::bounded_text(&path))
        .filter(|path| !path.is_empty());
    ProcessIdentity { name, path }
}

#[cfg(windows)]
mod system {
    use super::{Family, TransportProtocol};
    use std::collections::HashMap;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Wdk::System::SystemInformation::NtQuerySystemInformation;
    use windows_sys::Win32::Foundation::{
        ERROR_INSUFFICIENT_BUFFER, FILETIME, INVALID_HANDLE_VALUE, NO_ERROR,
        STATUS_INFO_LENGTH_MISMATCH, UNICODE_STRING,
    };
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, TCP_TABLE_OWNER_PID_CONNECTIONS,
        UDP_TABLE_OWNER_PID,
    };
    use windows_sys::Win32::Storage::FileSystem::{GetLogicalDriveStringsW, QueryDosDeviceW};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::SystemInformation::GetSystemTimePreciseAsFileTime;
    use windows_sys::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
        QueryFullProcessImageNameW,
    };

    const AF_INET: u32 = 2;
    const AF_INET6: u32 = 23;
    const TABLE_ATTEMPTS: usize = 4;
    /// Rows of headroom for sockets opened between sizing and reading.
    const TABLE_SLACK: u32 = 64 * 56;

    /// Read one owner-PID table, retrying while it grows between calls.
    pub(super) fn owner_table(protocol: TransportProtocol, family: Family) -> Result<Vec<u8>, u32> {
        let family = match family {
            Family::V4 => AF_INET,
            Family::V6 => AF_INET6,
        };
        let mut size = 0_u32;
        for _ in 0..TABLE_ATTEMPTS {
            // u32 storage keeps the table's DWORD fields aligned.
            let mut buffer = vec![0_u32; size.div_ceil(4) as usize];
            let mut capacity = u32::try_from(buffer.len() * 4).unwrap_or(u32::MAX);
            let table = if buffer.is_empty() {
                std::ptr::null_mut()
            } else {
                buffer.as_mut_ptr().cast()
            };
            // SAFETY: `table` is null or points to `capacity` writable bytes.
            let result = unsafe {
                match protocol {
                    TransportProtocol::Tcp => GetExtendedTcpTable(
                        table,
                        &mut capacity,
                        0,
                        family,
                        TCP_TABLE_OWNER_PID_CONNECTIONS,
                        0,
                    ),
                    TransportProtocol::Udp => {
                        GetExtendedUdpTable(table, &mut capacity, 0, family, UDP_TABLE_OWNER_PID, 0)
                    }
                }
            };
            match result {
                NO_ERROR if !buffer.is_empty() => {
                    return Ok(buffer.into_iter().flat_map(u32::to_ne_bytes).collect());
                }
                NO_ERROR | ERROR_INSUFFICIENT_BUFFER => {
                    size = capacity.saturating_add(TABLE_SLACK);
                }
                error => return Err(error),
            }
        }
        Err(ERROR_INSUFFICIENT_BUFFER)
    }

    pub(super) fn process_parents() -> Option<HashMap<u32, u32>> {
        // SAFETY: TH32CS_SNAPPROCESS snapshots all processes and ignores the PID.
        let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if raw == INVALID_HANDLE_VALUE {
            return None;
        }
        // SAFETY: `raw` is a new owned snapshot handle.
        let snapshot = unsafe { OwnedHandle::from_raw_handle(raw) };
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut parents = HashMap::new();
        // SAFETY: the snapshot is live and `entry` is writable with the required size.
        unsafe {
            let mut more = Process32FirstW(snapshot.as_raw_handle(), &mut entry);
            while more != 0 {
                parents.insert(entry.th32ProcessID, entry.th32ParentProcessID);
                more = Process32NextW(snapshot.as_raw_handle(), &mut entry);
            }
        }
        Some(parents)
    }

    fn filetime(time: FILETIME) -> u64 {
        (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime)
    }

    pub(super) fn system_time() -> u64 {
        let mut time = FILETIME::default();
        // SAFETY: `time` is a writable FILETIME.
        unsafe { GetSystemTimePreciseAsFileTime(&mut time) };
        filetime(time)
    }

    pub(super) fn process_generation(pid: u32) -> Option<(u64, OwnedHandle)> {
        let process = open_process(pid)?;
        let mut created = FILETIME::default();
        let mut exited = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        // SAFETY: `process` is live and each output points to a writable FILETIME.
        let ok = unsafe {
            GetProcessTimes(
                process.as_raw_handle(),
                &mut created,
                &mut exited,
                &mut kernel,
                &mut user,
            )
        };
        // Keeping the handle alive prevents PID reuse during image lookup.
        (ok != 0).then(|| (filetime(created), process))
    }

    fn open_process(pid: u32) -> Option<OwnedHandle> {
        // SAFETY: plain call; a null handle reports failure.
        let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if raw.is_null() {
            return None;
        }
        // SAFETY: `raw` is a fresh process handle that nothing else owns.
        Some(unsafe { OwnedHandle::from_raw_handle(raw) })
    }

    pub(super) fn image_path(pid: u32) -> Option<String> {
        let process = open_process(pid)?;
        for capacity in [260_u32, 32_768] {
            let mut buffer = vec![0_u16; capacity as usize];
            let mut written = capacity;
            // SAFETY: `buffer` has room for `written` UTF-16 units.
            let ok = unsafe {
                QueryFullProcessImageNameW(
                    process.as_raw_handle(),
                    PROCESS_NAME_WIN32,
                    buffer.as_mut_ptr(),
                    &mut written,
                )
            };
            if ok != 0 {
                return Some(String::from_utf16_lossy(&buffer[..written as usize]));
            }
        }
        None
    }

    #[repr(C)]
    struct ProcessIdInformation {
        process_id: *mut std::ffi::c_void,
        image_name: UNICODE_STRING,
    }

    pub(super) fn nt_image_path(pid: u32) -> Option<String> {
        let mut capacity = 260_usize;
        for _ in 0..TABLE_ATTEMPTS {
            // UNICODE_STRING lengths are byte counts in a USHORT.
            let mut buffer = vec![0_u16; capacity];
            let mut info = ProcessIdInformation {
                process_id: pid as usize as *mut _,
                image_name: UNICODE_STRING {
                    Length: 0,
                    MaximumLength: u16::try_from(capacity * 2).ok()?,
                    Buffer: buffer.as_mut_ptr(),
                },
            };
            // SAFETY: the C-layout record and its aligned UTF-16 buffer remain
            // writable for the call. Class 88 queries by PID without a handle.
            let status = unsafe {
                NtQuerySystemInformation(
                    88,
                    (&mut info as *mut ProcessIdInformation).cast(),
                    std::mem::size_of::<ProcessIdInformation>() as u32,
                    std::ptr::null_mut(),
                )
            };
            if status >= 0 {
                let length = usize::from(info.image_name.Length);
                if length == 0 || length % 2 != 0 || length > buffer.len() * 2 {
                    return None;
                }
                return Some(String::from_utf16_lossy(&buffer[..length / 2]));
            }
            if status != STATUS_INFO_LENGTH_MISMATCH {
                return None;
            }
            capacity = capacity
                .saturating_mul(2)
                .max(usize::from(info.image_name.MaximumLength).div_ceil(2))
                .min(32_767);
        }
        None
    }

    pub(super) fn drive_mappings() -> Vec<(String, String)> {
        // A MULTI_SZ drive list has at most 26 drive roots and a final NUL.
        let mut drives = [0_u16; 26 * 4 + 1];
        // SAFETY: the buffer is valid for its supplied length.
        let written =
            unsafe { GetLogicalDriveStringsW(drives.len() as u32, drives.as_mut_ptr()) } as usize;
        if written == 0 || written >= drives.len() {
            return Vec::new();
        }
        let mut mappings = Vec::new();
        for root in drives[..written]
            .split(|value| *value == 0)
            .filter(|root| !root.is_empty())
        {
            let drive = String::from_utf16_lossy(root)
                .trim_end_matches('\\')
                .to_owned();
            let name = drive.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
            let mut capacity = 512;
            for _ in 0..TABLE_ATTEMPTS {
                let mut target = vec![0_u16; capacity];
                // SAFETY: `name` is NUL terminated and `target` is writable.
                let written = unsafe {
                    QueryDosDeviceW(name.as_ptr(), target.as_mut_ptr(), target.len() as u32)
                } as usize;
                if written != 0 {
                    let end = target[..written]
                        .iter()
                        .position(|value| *value == 0)
                        .unwrap_or(written);
                    mappings.push((String::from_utf16_lossy(&target[..end]), drive));
                    break;
                }
                if std::io::Error::last_os_error().raw_os_error()
                    != Some(ERROR_INSUFFICIENT_BUFFER as i32)
                {
                    break;
                }
                capacity *= 2;
            }
        }
        mappings
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn walks_verified_windows_ancestors_nearest_first() {
        let parents = HashMap::from([(40, 30), (30, 20), (20, 4), (50, 40)]);
        let times = HashMap::from([(40, 100), (30, 80), (20, 60), (50, 130)]);
        let origins = |pid| process_origin_pids(pid, 120, &parents, |pid| times.get(&pid).copied());
        assert_eq!(origins(40), [30, 20]);
        assert!(origins(50).is_empty());
        assert!(origins(60).is_empty());
    }

    #[test]
    fn stops_at_a_reused_missing_or_cyclic_windows_parent() {
        let parents = HashMap::from([(40, 30), (30, 20), (20, 40)]);
        let origins = |parent_created| {
            process_origin_pids(40, 200, &parents, |pid| match pid {
                40 | 30 => Some(100),
                20 => parent_created,
                _ => None,
            })
        };
        assert_eq!(origins(Some(101)), [30]);
        assert_eq!(origins(None), [30]);
        assert_eq!(origins(Some(100)), [30, 20]);
    }

    fn table(rows: &[Vec<u8>]) -> Vec<u8> {
        let mut table = u32::try_from(rows.len()).unwrap().to_ne_bytes().to_vec();
        for row in rows {
            table.extend_from_slice(row);
        }
        table
    }

    fn port(value: u16) -> [u8; 4] {
        let [high, low] = value.to_be_bytes();
        [high, low, 0, 0]
    }

    fn tcp4_row(local: [u8; 4], lport: u16, remote: [u8; 4], rport: u16, pid: u32) -> Vec<u8> {
        let mut row = 5_u32.to_ne_bytes().to_vec();
        row.extend_from_slice(&local);
        row.extend_from_slice(&port(lport));
        row.extend_from_slice(&remote);
        row.extend_from_slice(&port(rport));
        row.extend_from_slice(&pid.to_ne_bytes());
        assert_eq!(row.len(), TCP4_ROW);
        row
    }

    fn tcp6_row(local: Ipv6Addr, lport: u16, remote: Ipv6Addr, rport: u16, pid: u32) -> Vec<u8> {
        let mut row = local.octets().to_vec();
        row.extend_from_slice(&0_u32.to_ne_bytes());
        row.extend_from_slice(&port(lport));
        row.extend_from_slice(&remote.octets());
        row.extend_from_slice(&0_u32.to_ne_bytes());
        row.extend_from_slice(&port(rport));
        row.extend_from_slice(&5_u32.to_ne_bytes());
        row.extend_from_slice(&pid.to_ne_bytes());
        assert_eq!(row.len(), TCP6_ROW);
        row
    }

    fn udp4_row(local: [u8; 4], lport: u16, pid: u32) -> Vec<u8> {
        let mut row = local.to_vec();
        row.extend_from_slice(&port(lport));
        row.extend_from_slice(&pid.to_ne_bytes());
        assert_eq!(row.len(), UDP4_ROW);
        row
    }

    fn udp6_row(local: Ipv6Addr, lport: u16, pid: u32) -> Vec<u8> {
        let mut row = local.octets().to_vec();
        row.extend_from_slice(&0_u32.to_ne_bytes());
        row.extend_from_slice(&port(lport));
        row.extend_from_slice(&pid.to_ne_bytes());
        assert_eq!(row.len(), UDP6_ROW);
        row
    }

    fn flow(protocol: TransportProtocol, source: &str, destination: &str) -> LookupFlow {
        LookupFlow {
            protocol,
            source: source.parse().unwrap(),
            destination: destination.parse().unwrap(),
        }
    }

    #[test]
    fn parses_every_owner_table_layout_in_network_byte_order() {
        let v6 = "2001:db8::1".parse::<Ipv6Addr>().unwrap();
        let tcp4 = table(&[tcp4_row([192, 0, 2, 1], 50_000, [198, 51, 100, 7], 443, 42)]);
        assert_eq!(
            parse_table(TransportProtocol::Tcp, Family::V4, &tcp4).unwrap(),
            [OwnedSocket {
                local: "192.0.2.1:50000".parse().unwrap(),
                remote: "198.51.100.7:443".parse().unwrap(),
                pid: 42,
            }]
        );
        let tcp6 = table(&[tcp6_row(v6, 50_001, Ipv6Addr::LOCALHOST, 8443, 43)]);
        assert_eq!(
            parse_table(TransportProtocol::Tcp, Family::V6, &tcp6).unwrap(),
            [OwnedSocket {
                local: "[2001:db8::1]:50001".parse().unwrap(),
                remote: "[::1]:8443".parse().unwrap(),
                pid: 43,
            }]
        );
        let udp4 = table(&[udp4_row([0, 0, 0, 0], 50_002, 44)]);
        assert_eq!(
            parse_table(TransportProtocol::Udp, Family::V4, &udp4).unwrap(),
            [OwnedSocket {
                local: "0.0.0.0:50002".parse().unwrap(),
                remote: "0.0.0.0:0".parse().unwrap(),
                pid: 44,
            }]
        );
        let udp6 = table(&[udp6_row(v6, 50_003, 45)]);
        assert_eq!(
            parse_table(TransportProtocol::Udp, Family::V6, &udp6).unwrap(),
            [OwnedSocket {
                local: "[2001:db8::1]:50003".parse().unwrap(),
                remote: "[::]:0".parse().unwrap(),
                pid: 45,
            }]
        );
    }

    #[test]
    fn rejects_tables_shorter_than_their_row_count() {
        let mut short = table(&[udp4_row([192, 0, 2, 1], 50_000, 7)]);
        short.pop();
        assert!(parse_table(TransportProtocol::Udp, Family::V4, &short).is_none());
        assert!(parse_table(TransportProtocol::Udp, Family::V4, &[1, 0]).is_none());
        let huge = u32::MAX.to_ne_bytes();
        assert!(parse_table(TransportProtocol::Tcp, Family::V6, &huge).is_none());
        assert_eq!(
            parse_table(TransportProtocol::Tcp, Family::V4, &table(&[])).unwrap(),
            []
        );
    }

    #[test]
    fn exact_connection_beats_wildcard_and_orphaned_rows_are_ignored() {
        let flows = [
            flow(
                TransportProtocol::Tcp,
                "192.0.2.1:50000",
                "198.51.100.7:443",
            ),
            flow(TransportProtocol::Udp, "192.0.2.1:50001", "203.0.113.9:53"),
            flow(
                TransportProtocol::Tcp,
                "192.0.2.1:50002",
                "198.51.100.7:443",
            ),
        ];
        let ports = FlowPorts::new(&flows);
        let mut matches = vec![Vec::new(); flows.len()];
        let tcp = parse_table(
            TransportProtocol::Tcp,
            Family::V4,
            &table(&[
                tcp4_row([192, 0, 2, 1], 50_000, [198, 51, 100, 7], 443, 10),
                tcp4_row([192, 0, 2, 1], 50_002, [198, 51, 100, 7], 443, 0),
                // The runtime's accepted side shares no client port.
                tcp4_row([127, 0, 0, 1], 19_000, [192, 0, 2, 1], 50_000, 99),
            ]),
        )
        .unwrap();
        let udp = parse_table(
            TransportProtocol::Udp,
            Family::V4,
            &table(&[
                udp4_row([0, 0, 0, 0], 50_001, 20),
                udp4_row([192, 0, 2, 1], 50_001, 21),
            ]),
        )
        .unwrap();
        add_scores(TransportProtocol::Tcp, &tcp, &flows, &ports, &mut matches);
        add_scores(TransportProtocol::Udp, &udp, &flows, &ports, &mut matches);
        let owners = matches.into_iter().map(select_owner).collect::<Vec<_>>();
        assert_eq!(owners, [Ok(10), Ok(21), Err("not_found")]);
    }

    #[test]
    fn equal_scores_from_different_processes_are_ambiguous() {
        assert_eq!(select_owner(vec![(7, 4), (7, 4), (3, 1)]), Ok(7));
        assert_eq!(select_owner(vec![(7, 4), (8, 4)]), Err("ambiguous_process"));
        assert_eq!(select_owner(Vec::new()), Err("not_found"));
    }

    #[test]
    fn image_names_follow_win32_separators() {
        assert_eq!(
            image_name(r"C:\Program Files\Example\example.exe"),
            Some("example.exe")
        );
        assert_eq!(image_name("example.exe"), Some("example.exe"));
        assert_eq!(image_name(r"C:\Example\"), None);
    }

    #[test]
    fn device_paths_require_a_complete_case_insensitive_volume_prefix() {
        let mappings = vec![(r"\Device\HarddiskVolume1".to_owned(), "C:".to_owned())];
        assert_eq!(
            nt_path_to_win32(
                r"\Device\HarddiskVolume1\Windows\System32\mock-service.exe",
                &mappings
            ),
            Some(r"C:\Windows\System32\mock-service.exe".to_owned())
        );
        assert_eq!(
            nt_path_to_win32(r"\device\HARDDISKVOLUME1\mock-service.exe", &mappings),
            Some(r"C:\mock-service.exe".to_owned())
        );
        for path in [
            r"\Device\HarddiskVolume2\mock-service.exe",
            r"\Device\HarddiskVolume10\mock-service.exe",
        ] {
            assert_eq!(nt_path_to_win32(path, &mappings), None);
            assert_eq!(image_name(path), Some("mock-service.exe"));
        }
    }
}
