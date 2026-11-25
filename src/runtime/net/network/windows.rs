//! Windows default routes, interface media and router ping through IP Helper.
//!
//! Interfaces are named by their alias, which is the friendly name `if_addrs`
//! reports, so diagnostics can match addresses to the default interface.

use super::NetworkType;

const IF_TYPE_IEEE80211: u32 = 71;
const IF_TYPE_WWANPP: u32 = 243;
const IF_TYPE_WWANPP2: u32 = 244;
const IF_TYPE_PROP_VIRTUAL: u32 = 53;
const IF_TYPE_TUNNEL: u32 = 131;

/// Wintun, WireGuard and other VPN adapters; never a physical outlet.
fn is_tunnel_type(if_type: u32) -> bool {
    matches!(if_type, IF_TYPE_PROP_VIRTUAL | IF_TYPE_TUNNEL)
}

fn network_type_for(if_type: u32) -> NetworkType {
    match if_type {
        IF_TYPE_IEEE80211 => NetworkType::Wifi,
        IF_TYPE_WWANPP | IF_TYPE_WWANPP2 => NetworkType::Cellular,
        _ => NetworkType::Wired,
    }
}

/// Whether Windows let Spike read the Wi-Fi network identity. Windows 11
/// hides SSID and BSSID from desktop apps that location privacy blocks.
#[cfg(windows)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WifiAccess {
    Allowed,
    Denied,
}

/// The last answer from the WLAN service; `None` until a Wi-Fi outlet was
/// queried.
#[cfg(windows)]
static WIFI_ACCESS: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

#[cfg(windows)]
pub(crate) fn wifi_access() -> Option<WifiAccess> {
    match WIFI_ACCESS.load(std::sync::atomic::Ordering::Relaxed) {
        1 => Some(WifiAccess::Allowed),
        2 => Some(WifiAccess::Denied),
        _ => None,
    }
}

#[cfg(windows)]
fn record_wifi_access(access: WifiAccess) {
    let value = match access {
        WifiAccess::Allowed => 1,
        WifiAccess::Denied => 2,
    };
    WIFI_ACCESS.store(value, std::sync::atomic::Ordering::Relaxed);
}

/// SSIDs are up to 32 octets with no declared encoding; nearly all are
/// UTF-8, and the rest are shown lossily rather than dropped.
#[cfg_attr(not(windows), allow(dead_code))]
fn decode_ssid(octets: &[u8], length: u32) -> Option<String> {
    let length = usize::try_from(length).ok()?.min(octets.len());
    let ssid = String::from_utf8_lossy(&octets[..length]).into_owned();
    (!ssid.is_empty()).then_some(ssid)
}

/// The colon-separated lowercase form CoreWLAN reports on macOS.
#[cfg_attr(not(windows), allow(dead_code))]
fn format_bssid(octets: [u8; 6]) -> Option<String> {
    (octets != [0; 6]).then(|| {
        octets
            .iter()
            .map(|octet| format!("{octet:02x}"))
            .collect::<Vec<_>>()
            .join(":")
    })
}

#[cfg(windows)]
pub(crate) use system::{default_routes, default_routes_checked, is_tunnel, wifi_identity};
#[cfg(windows)]
pub(super) use system::{network_type, ping_v4};

#[cfg(windows)]
mod system {
    use crate::runtime::network::NetworkType;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, INVALID_HANDLE_VALUE, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ConvertInterfaceAliasToLuid, ConvertInterfaceLuidToAlias, ConvertInterfaceLuidToGuid,
        FreeMibTable, GetIfEntry2, GetIpForwardTable2, GetIpInterfaceEntry, ICMP_ECHO_REPLY,
        IP_SUCCESS, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho, MIB_IF_ROW2,
        MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
    use windows_sys::Win32::NetworkManagement::WiFi::{
        WLAN_API_VERSION_2_0, WLAN_CONNECTION_ATTRIBUTES, WlanCloseHandle, WlanFreeMemory,
        WlanOpenHandle, WlanQueryInterface, wlan_interface_state_connected,
        wlan_intf_opcode_current_connection,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_INET};
    use windows_sys::core::GUID;

    /// `NDIS_IFALIAS_MAXLEN` plus the terminator.
    const ALIAS_CAPACITY: usize = 257;
    const PING_PAYLOAD: [u8; 32] = [0x61; 32];

    /// Default routes with a gateway as `(metric, alias, gateway)`. The
    /// metric is the route metric plus the interface metric, which is how
    /// Windows itself orders them.
    pub(crate) fn default_routes() -> Vec<(u32, String, IpAddr)> {
        default_routes_checked().unwrap_or_default()
    }

    pub(crate) fn default_routes_checked() -> anyhow::Result<Vec<(u32, String, IpAddr)>> {
        let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
        // SAFETY: on success the table is allocated by IP Helper and released
        // with `FreeMibTable` below; `NumEntries` bounds the trailing rows.
        let rows = unsafe {
            let status = GetIpForwardTable2(AF_UNSPEC, &mut table);
            anyhow::ensure!(
                status == NO_ERROR,
                "query Windows default routes failed ({status})"
            );
            anyhow::ensure!(!table.is_null(), "Windows default-route table is null");
            std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize)
        };
        let mut routes = Vec::new();
        for row in rows {
            if row.DestinationPrefix.PrefixLength != 0 || row.Loopback {
                continue;
            }
            let Some(gateway) = address(&row.NextHop).filter(|ip| !ip.is_unspecified()) else {
                continue;
            };
            let Some(alias) = alias(&row.InterfaceLuid) else {
                continue;
            };
            let Some(interface_metric) = interface_metric(&row.InterfaceLuid, &row.NextHop) else {
                continue;
            };
            routes.push((row.Metric.saturating_add(interface_metric), alias, gateway));
        }
        // SAFETY: `table` came from `GetIpForwardTable2`; `rows` is not used
        // after this point.
        unsafe { FreeMibTable(table.cast()) };
        Ok(routes)
    }

    pub(in super::super) fn network_type(alias: &str) -> Option<NetworkType> {
        interface_type(alias).map(super::network_type_for)
    }

    pub(crate) fn is_tunnel(alias: &str) -> bool {
        interface_type(alias).is_some_and(super::is_tunnel_type)
    }

    fn interface_type(alias: &str) -> Option<u32> {
        let alias = alias.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
        // SAFETY: zeroed rows are the documented input; `alias` is a
        // terminated UTF-16 string that outlives the call.
        unsafe {
            let mut luid: NET_LUID_LH = std::mem::zeroed();
            if ConvertInterfaceAliasToLuid(alias.as_ptr(), &mut luid) != NO_ERROR {
                return None;
            }
            let mut row: MIB_IF_ROW2 = std::mem::zeroed();
            row.InterfaceLuid = luid;
            (GetIfEntry2(&mut row) == NO_ERROR).then_some(row.Type)
        }
    }

    /// One ICMP echo through the system ICMP service, which needs no raw
    /// socket privilege. Blocks for at most `timeout_ms`.
    pub(in super::super) fn ping_v4(router: Ipv4Addr, timeout_ms: u32) -> Result<u64, String> {
        // Reply header, echoed payload, ICMP error room and the
        // `IO_STATUS_BLOCK` the service may append, 8-byte aligned.
        let reply_size = std::mem::size_of::<ICMP_ECHO_REPLY>() + PING_PAYLOAD.len() + 8 + 16;
        let mut reply = vec![0u64; reply_size.div_ceil(8)];
        // SAFETY: the handle is closed before returning; the payload and the
        // aligned reply buffer outlive the synchronous call, and a non-zero
        // count means the buffer starts with an `ICMP_ECHO_REPLY`.
        unsafe {
            let handle = IcmpCreateFile();
            if handle == INVALID_HANDLE_VALUE {
                return Err(format!(
                    "open ICMP handle: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let replies = IcmpSendEcho(
                handle,
                u32::from_ne_bytes(router.octets()),
                PING_PAYLOAD.as_ptr().cast(),
                PING_PAYLOAD.len() as u16,
                std::ptr::null(),
                reply.as_mut_ptr().cast(),
                (reply.len() * 8) as u32,
                timeout_ms,
            );
            let error = std::io::Error::last_os_error();
            IcmpCloseHandle(handle);
            if replies == 0 {
                return Err(format!("router ping failed: {error}"));
            }
            let reply = &*reply.as_ptr().cast::<ICMP_ECHO_REPLY>();
            if reply.Status != IP_SUCCESS {
                return Err(format!("router ping failed (IP status {})", reply.Status));
            }
            Ok(u64::from(reply.RoundTripTime))
        }
    }

    fn address(address: &SOCKADDR_INET) -> Option<IpAddr> {
        // SAFETY: `si_family` is shared by both variants and selects the
        // initialized one.
        unsafe {
            match address.si_family {
                AF_INET => Some(IpAddr::V4(Ipv4Addr::from(
                    address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes(),
                ))),
                AF_INET6 => Some(IpAddr::V6(Ipv6Addr::from(address.Ipv6.sin6_addr.u.Byte))),
                _ => None,
            }
        }
    }

    /// SSID and BSSID of the Wi-Fi network `alias` is associated with.
    /// Records whether location privacy hid them. Other media are never
    /// asked, so a wired machine does not meet the location prompt.
    pub(crate) fn wifi_identity(alias: &str) -> (Option<String>, Option<String>) {
        if interface_type(alias) != Some(super::IF_TYPE_IEEE80211) {
            return (None, None);
        }
        let Some(guid) = interface_guid(alias) else {
            return (None, None);
        };
        // SAFETY: the client handle is closed and the returned attributes
        // freed before leaving the block; the attributes are read only when
        // the service returned at least a whole structure.
        unsafe {
            let mut version = 0;
            let mut client = std::ptr::null_mut();
            if WlanOpenHandle(
                WLAN_API_VERSION_2_0,
                std::ptr::null(),
                &mut version,
                &mut client,
            ) != NO_ERROR
            {
                return (None, None);
            }
            let mut size = 0;
            let mut data = std::ptr::null_mut();
            let status = WlanQueryInterface(
                client,
                &guid,
                wlan_intf_opcode_current_connection,
                std::ptr::null(),
                &mut size,
                &mut data,
                std::ptr::null_mut(),
            );
            let identity = match status {
                NO_ERROR => {
                    super::record_wifi_access(super::WifiAccess::Allowed);
                    let attributes = data.cast::<WLAN_CONNECTION_ATTRIBUTES>();
                    if size as usize >= size_of::<WLAN_CONNECTION_ATTRIBUTES>()
                        && (*attributes).isState == wlan_interface_state_connected
                    {
                        let association = &(*attributes).wlanAssociationAttributes;
                        (
                            super::decode_ssid(
                                &association.dot11Ssid.ucSSID,
                                association.dot11Ssid.uSSIDLength,
                            ),
                            super::format_bssid(association.dot11Bssid),
                        )
                    } else {
                        (None, None)
                    }
                }
                ERROR_ACCESS_DENIED => {
                    super::record_wifi_access(super::WifiAccess::Denied);
                    (None, None)
                }
                // Not associated, or the radio is off.
                _ => (None, None),
            };
            if !data.is_null() {
                WlanFreeMemory(data);
            }
            WlanCloseHandle(client, std::ptr::null());
            identity
        }
    }

    fn interface_guid(alias: &str) -> Option<GUID> {
        let alias = alias.encode_utf16().chain(Some(0)).collect::<Vec<_>>();
        // SAFETY: `alias` is terminated and both out-parameters are locals.
        unsafe {
            let mut luid: NET_LUID_LH = std::mem::zeroed();
            if ConvertInterfaceAliasToLuid(alias.as_ptr(), &mut luid) != NO_ERROR {
                return None;
            }
            let mut guid: GUID = std::mem::zeroed();
            (ConvertInterfaceLuidToGuid(&luid, &mut guid) == NO_ERROR).then_some(guid)
        }
    }

    fn alias(luid: &NET_LUID_LH) -> Option<String> {
        let mut buffer = [0u16; ALIAS_CAPACITY];
        // SAFETY: the length passed is the buffer's capacity in characters.
        let status =
            unsafe { ConvertInterfaceLuidToAlias(luid, buffer.as_mut_ptr(), buffer.len()) };
        if status != NO_ERROR {
            return None;
        }
        let end = buffer.iter().position(|&unit| unit == 0)?;
        Some(String::from_utf16_lossy(&buffer[..end])).filter(|alias| !alias.is_empty())
    }

    fn interface_metric(luid: &NET_LUID_LH, next_hop: &SOCKADDR_INET) -> Option<u32> {
        // SAFETY: a zeroed row with the family and LUID set is the documented
        // lookup input; `si_family` is valid for both union variants.
        unsafe {
            let mut row: MIB_IPINTERFACE_ROW = std::mem::zeroed();
            row.Family = next_hop.si_family;
            row.InterfaceLuid = *luid;
            (GetIpInterfaceEntry(&mut row) == NO_ERROR && row.Connected).then_some(row.Metric)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_interface_media_to_network_types() {
        assert_eq!(network_type_for(IF_TYPE_IEEE80211), NetworkType::Wifi);
        assert_eq!(network_type_for(IF_TYPE_WWANPP), NetworkType::Cellular);
        assert_eq!(network_type_for(IF_TYPE_WWANPP2), NetworkType::Cellular);
        // Ethernet, and anything unknown, is treated as wired.
        assert_eq!(network_type_for(6), NetworkType::Wired);
        assert_eq!(network_type_for(0), NetworkType::Wired);
        assert!(is_tunnel_type(IF_TYPE_PROP_VIRTUAL));
        assert!(is_tunnel_type(IF_TYPE_TUNNEL));
        assert!(!is_tunnel_type(IF_TYPE_IEEE80211));
        assert!(!is_tunnel_type(6));
    }

    #[test]
    fn formats_wifi_identity_like_corewlan() {
        let mut octets = [0u8; 32];
        octets[..9].copy_from_slice(b"Mock-WLAN");
        assert_eq!(decode_ssid(&octets, 9).as_deref(), Some("Mock-WLAN"));
        assert_eq!(decode_ssid(&octets, 64).map(|ssid| ssid.len()), Some(32));
        assert_eq!(decode_ssid(&octets, 0), None);
        assert_eq!(
            format_bssid([0x02, 0x00, 0x5e, 0x10, 0x0a, 0xff]).as_deref(),
            Some("02:00:5e:10:0a:ff")
        );
        assert_eq!(format_bssid([0; 6]), None);
    }
}
