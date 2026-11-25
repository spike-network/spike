use super::format_mac_address;
use anyhow::{Result, ensure};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

fn usable_mac(bytes: &[u8]) -> Option<String> {
    let bytes: [u8; 6] = bytes.try_into().ok()?;
    (bytes != [0; 6] && bytes[0] & 1 == 0).then(|| format_mac_address(bytes))
}

fn unique(matches: BTreeSet<String>) -> Option<String> {
    (matches.len() == 1)
        .then(|| matches.into_iter().next())
        .flatten()
}

#[cfg(any(windows, test))]
fn windows_neighbor_reachable(state: i32, flags: u8) -> bool {
    // Keep resolved Probe/Delay/Stale entries as well as Reachable/Permanent.
    (2..=6).contains(&state) && flags & 2 == 0
}

#[cfg(target_os = "macos")]
pub(super) fn lookup_neighbor(source: IpAddr, interfaces: &[String]) -> Result<Option<String>> {
    use anyhow::Context;
    let IpAddr::V4(source) = source else {
        return Ok(None);
    };
    let indexes = interfaces
        .iter()
        .map(|name| {
            let name = std::ffi::CString::new(name.as_str())?;
            let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
            ensure!(index != 0, "resolve gateway neighbor interface index");
            Ok(index as u16)
        })
        .collect::<Result<BTreeSet<_>>>()?;
    let mut mib = [
        libc::CTL_NET,
        libc::PF_ROUTE,
        0,
        libc::AF_INET,
        libc::NET_RT_FLAGS,
        libc::RTF_LLINFO,
    ];
    for _ in 0..3 {
        let mut len = 0;
        if unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                6,
                std::ptr::null_mut(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error()).context("size ARP neighbor table");
        }
        ensure!(
            len <= 16 * 1024 * 1024,
            "ARP neighbor table exceeds lookup limit"
        );
        let mut bytes = vec![0u8; len];
        if unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                6,
                bytes.as_mut_ptr().cast(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        } == 0
        {
            ensure!(len <= bytes.len(), "ARP neighbor table grew beyond buffer");
            bytes.truncate(len);
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs();
            return parse_arp(&bytes, source, &indexes, now);
        }
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ENOMEM) {
            return Err(error).context("read ARP neighbor table");
        }
    }
    anyhow::bail!("ARP neighbor table changed repeatedly")
}

#[cfg(target_os = "macos")]
fn parse_arp(
    mut bytes: &[u8],
    source: Ipv4Addr,
    interfaces: &BTreeSet<u16>,
    now: u64,
) -> Result<Option<String>> {
    let mut matches = BTreeSet::new();
    while !bytes.is_empty() {
        ensure!(
            bytes.len() >= std::mem::size_of::<libc::rt_msghdr>(),
            "short ARP route header"
        );
        let header = unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<libc::rt_msghdr>()) };
        let size = header.rtm_msglen as usize;
        ensure!(
            size >= std::mem::size_of_val(&header) && size <= bytes.len(),
            "invalid ARP route length"
        );
        let (message, rest) = bytes.split_at(size);
        bytes = rest;
        if header.rtm_version != libc::RTM_VERSION as u8
            || !interfaces.contains(&header.rtm_index)
            || header.rtm_flags & (libc::RTF_UP | libc::RTF_LLINFO)
                != (libc::RTF_UP | libc::RTF_LLINFO)
            || header.rtm_flags & (libc::RTF_REJECT | libc::RTF_BLACKHOLE | libc::RTF_GATEWAY) != 0
            || (header.rtm_rmx.rmx_expire != 0
                && (header.rtm_rmx.rmx_expire < 0 || header.rtm_rmx.rmx_expire as u64 <= now))
        {
            continue;
        }
        let mut cursor = std::mem::size_of_val(&header);
        let mut destination = None;
        let mut mac = None;
        for slot in 0..libc::RTAX_MAX {
            if header.rtm_addrs & (1 << slot) == 0 {
                continue;
            }
            ensure!(cursor + 2 <= message.len(), "short ARP sockaddr");
            let length = message[cursor] as usize;
            ensure!(
                length >= 2 && cursor + length <= message.len(),
                "invalid ARP sockaddr length"
            );
            let address = &message[cursor..cursor + length];
            if slot == libc::RTAX_DST && address[1] == libc::AF_INET as u8 && length >= 8 {
                destination = Some(Ipv4Addr::new(
                    address[4], address[5], address[6], address[7],
                ));
            }
            if slot == libc::RTAX_GATEWAY && address[1] == libc::AF_LINK as u8 && length >= 8 {
                let index = u16::from_ne_bytes([address[2], address[3]]);
                let start = 8 + address[5] as usize;
                let end = start + address[6] as usize;
                if interfaces.contains(&index) && index == header.rtm_index && end <= length {
                    mac = usable_mac(&address[start..end]);
                }
            }
            cursor += length.next_multiple_of(4);
        }
        if destination == Some(source)
            && let Some(mac) = mac
        {
            matches.insert(mac);
        }
    }
    Ok(unique(matches))
}

#[cfg(windows)]
pub(super) fn lookup_neighbor(source: IpAddr, interfaces: &[String]) -> Result<Option<String>> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ConvertInterfaceAliasToLuid, ConvertInterfaceLuidToIndex, FreeMibTable, GetIpNetTable2,
        MIB_IPNET_TABLE2,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
    use windows_sys::Win32::Networking::WinSock::AF_INET;
    let IpAddr::V4(source) = source else {
        return Ok(None);
    };
    let mut indexes = BTreeSet::new();
    for interface in interfaces {
        let name: Vec<u16> = interface.encode_utf16().chain(Some(0)).collect();
        let mut luid: NET_LUID_LH = unsafe { std::mem::zeroed() };
        let mut index = 0;
        let error = unsafe { ConvertInterfaceAliasToLuid(name.as_ptr(), &mut luid) };
        ensure!(error == 0, "resolve neighbor interface: OS error {error}");
        let error = unsafe { ConvertInterfaceLuidToIndex(&luid, &mut index) };
        ensure!(
            error == 0,
            "resolve neighbor interface index: OS error {error}"
        );
        indexes.insert(index);
    }
    let mut table: *mut MIB_IPNET_TABLE2 = std::ptr::null_mut();
    let error = unsafe { GetIpNetTable2(AF_INET, &mut table) };
    ensure!(error == 0, "read neighbor table: OS error {error}");
    struct Table(*mut MIB_IPNET_TABLE2);
    impl Drop for Table {
        fn drop(&mut self) {
            unsafe { FreeMibTable(self.0.cast()) };
        }
    }
    let table = Table(table);
    ensure!(!table.0.is_null(), "missing neighbor table");
    let count = unsafe { (*table.0).NumEntries as usize };
    ensure!(count <= 262_144, "neighbor table exceeds lookup limit");
    let rows = unsafe { std::slice::from_raw_parts((*table.0).Table.as_ptr(), count) };
    let mut matches = BTreeSet::new();
    for row in rows {
        if !indexes.contains(&row.InterfaceIndex)
            || row.PhysicalAddressLength != 6
            || !windows_neighbor_reachable(row.State, unsafe { row.Anonymous.Flags })
        {
            continue;
        }
        let address = unsafe { row.Address.Ipv4 };
        if address.sin_family != AF_INET {
            continue;
        }
        let ip = Ipv4Addr::from(unsafe { address.sin_addr.S_un.S_addr }.to_ne_bytes());
        if ip == source
            && let Some(mac) = usable_mac(&row.PhysicalAddress[..6])
        {
            matches.insert(mac);
        }
    }
    Ok(unique(matches))
}

#[cfg(test)]
mod tests;
