//! IP Helper effects: the outlet, the route table, and the adapter's
//! addresses, MTU, metric and DNS server.

use super::wide;
use crate::plan::{ADAPTER_NAME, DNS_SERVER, Prefix, TunPlan};
use crate::session::{Physical, Route};
use anyhow::{Result, bail, ensure};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS, NO_ERROR, WIN32_ERROR,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceAliasToLuid, ConvertInterfaceLuidToGuid, CreateIpForwardEntry2,
    CreateUnicastIpAddressEntry, DNS_INTERFACE_SETTINGS, DNS_INTERFACE_SETTINGS_VERSION1,
    DNS_SETTING_NAMESERVER, DeleteIpForwardEntry2, FreeInterfaceDnsSettings, FreeMibTable,
    GetIfEntry2, GetInterfaceDnsSettings, GetIpForwardTable2, GetIpInterfaceEntry,
    GetUnicastIpAddressTable, InitializeIpForwardEntry, InitializeIpInterfaceEntry,
    InitializeUnicastIpAddressEntry, MIB_IF_ROW2, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2,
    MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW, MIB_UNICASTIPADDRESS_TABLE,
    SetInterfaceDnsSettings, SetIpInterfaceEntry,
};
use windows_sys::Win32::NetworkManagement::Ndis::{IfOperStatusUp, NET_LUID_LH};
use windows_sys::Win32::Networking::WinSock::{
    ADDRESS_FAMILY, AF_INET, AF_INET6, AF_UNSPEC, IpDadStatePreferred, IpSuffixOriginRandom,
    MIB_IPPROTO_NETMGMT, RouterDiscoveryDisabled, SOCKADDR_INET,
};

const IF_TYPE_PROP_VIRTUAL: u32 = 53;
const IF_TYPE_TUNNEL: u32 = 131;
/// Below every automatic metric, so the adapter's routes win equal-prefix
/// ties and the DNS client prefers its server.
const ADAPTER_METRIC: u32 = 1;

fn check(status: WIN32_ERROR, what: &str) -> Result<()> {
    ensure!(
        status == NO_ERROR,
        "{what}: {}",
        std::io::Error::from_raw_os_error(status as i32)
    );
    Ok(())
}

fn net_luid(value: u64) -> NET_LUID_LH {
    NET_LUID_LH { Value: value }
}

fn ipv4_interface(luid: u64) -> Result<Option<MIB_IPINTERFACE_ROW>> {
    let mut row: MIB_IPINTERFACE_ROW = unsafe { std::mem::zeroed() };
    row.Family = AF_INET;
    row.InterfaceLuid = net_luid(luid);
    let status = unsafe { GetIpInterfaceEntry(&mut row) };
    if matches!(status, ERROR_NOT_FOUND | ERROR_FILE_NOT_FOUND) {
        return Ok(None);
    }
    check(status, "read IPv4 interface forwarding")?;
    Ok(Some(row))
}

pub fn ipv4_forwarding(luid: u64) -> Result<Option<bool>> {
    Ok(ipv4_interface(luid)?.map(|row| row.ForwardingEnabled))
}

pub fn set_ipv4_forwarding(luid: u64, enabled: bool) -> Result<()> {
    let mut row =
        ipv4_interface(luid)?.ok_or_else(|| anyhow::anyhow!("IPv4 interface disappeared"))?;
    row.ForwardingEnabled = enabled;
    row.SitePrefixLength = 0;
    check(
        unsafe { SetIpInterfaceEntry(&mut row) },
        "set IPv4 interface forwarding",
    )
}

pub fn luid(alias: &str) -> Result<u64> {
    let alias = wide(alias);
    // SAFETY: `alias` is a terminated UTF-16 string that outlives the call.
    unsafe {
        let mut luid: NET_LUID_LH = std::mem::zeroed();
        let status = ConvertInterfaceAliasToLuid(alias.as_ptr(), &mut luid);
        if status != NO_ERROR {
            bail!("the network interface is no longer available");
        }
        Ok(luid.Value)
    }
}

fn if_row(luid: u64) -> Result<MIB_IF_ROW2> {
    // SAFETY: a zeroed row with the LUID set is the documented input.
    unsafe {
        let mut row: MIB_IF_ROW2 = std::mem::zeroed();
        row.InterfaceLuid = net_luid(luid);
        check(GetIfEntry2(&mut row), "read interface")?;
        Ok(row)
    }
}

fn is_tunnel(luid: u64) -> bool {
    if_row(luid).is_ok_and(|row| matches!(row.Type, IF_TYPE_PROP_VIRTUAL | IF_TYPE_TUNNEL))
}

fn interface_metric(luid: u64, family: ADDRESS_FAMILY) -> Option<u32> {
    // SAFETY: an initialized row with the family and LUID set is the
    // documented lookup input.
    unsafe {
        let mut row: MIB_IPINTERFACE_ROW = std::mem::zeroed();
        InitializeIpInterfaceEntry(&mut row);
        row.Family = family;
        row.InterfaceLuid = net_luid(luid);
        (GetIpInterfaceEntry(&mut row) == NO_ERROR && row.Connected).then_some(row.Metric)
    }
}

pub(super) fn address(address: &SOCKADDR_INET) -> Option<IpAddr> {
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

fn sockaddr(address: IpAddr) -> SOCKADDR_INET {
    // SAFETY: an all-zero socket address is valid; the family selects the
    // variant written next.
    let mut value: SOCKADDR_INET = unsafe { std::mem::zeroed() };
    match address {
        IpAddr::V4(v4) => {
            value.Ipv4.sin_family = AF_INET;
            value.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(v4.octets());
        }
        IpAddr::V6(v6) => {
            value.Ipv6.sin6_family = AF_INET6;
            value.Ipv6.sin6_addr.u.Byte = v6.octets();
        }
    }
    value
}

fn family(address: IpAddr) -> ADDRESS_FAMILY {
    if address.is_ipv4() { AF_INET } else { AF_INET6 }
}

struct ForwardRow {
    route: Route,
    metric: u32,
    loopback: bool,
}

fn forward_rows() -> Result<Vec<ForwardRow>> {
    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    // SAFETY: on success the table is allocated by IP Helper and released
    // with `FreeMibTable`; `NumEntries` bounds the trailing rows.
    unsafe {
        check(GetIpForwardTable2(AF_UNSPEC, &mut table), "read routes")?;
        let rows =
            std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        let routes = rows
            .iter()
            .filter_map(|row| {
                let destination = address(&row.DestinationPrefix.Prefix)?;
                Some(ForwardRow {
                    route: Route {
                        destination: Prefix {
                            address: destination,
                            length: row.DestinationPrefix.PrefixLength,
                        },
                        luid: row.InterfaceLuid.Value,
                        next_hop: address(&row.NextHop)?,
                    },
                    metric: row.Metric,
                    loopback: row.Loopback,
                })
            })
            .collect();
        FreeMibTable(table.cast());
        Ok(routes)
    }
}

pub fn routes() -> Result<Vec<Route>> {
    Ok(forward_rows()?.into_iter().map(|row| row.route).collect())
}

fn forward_row(route: &Route) -> MIB_IPFORWARD_ROW2 {
    // SAFETY: the row is initialized by IP Helper before its fields are set.
    unsafe {
        let mut row: MIB_IPFORWARD_ROW2 = std::mem::zeroed();
        InitializeIpForwardEntry(&mut row);
        row.InterfaceLuid = net_luid(route.luid);
        row.DestinationPrefix.Prefix = sockaddr(route.destination.address);
        row.DestinationPrefix.PrefixLength = route.destination.length;
        row.NextHop = sockaddr(route.next_hop);
        row.Metric = 0;
        row.Protocol = MIB_IPPROTO_NETMGMT;
        row
    }
}

pub fn add_route(route: &Route) -> Result<()> {
    let row = forward_row(route);
    // SAFETY: `row` is a fully initialized route row.
    let status = unsafe { CreateIpForwardEntry2(&row) };
    ensure!(
        status != ERROR_OBJECT_ALREADY_EXISTS,
        "a route for {} appeared during TUN activation",
        route.destination
    );
    check(status, &format!("add route {}", route.destination))
}

pub fn delete_route(route: &Route) -> Result<()> {
    let row = forward_row(route);
    // SAFETY: `row` identifies the route by LUID, prefix and next hop.
    let status = unsafe { DeleteIpForwardEntry2(&row) };
    if status == ERROR_NOT_FOUND {
        return Ok(());
    }
    check(status, &format!("delete route {}", route.destination))
}

/// The outlet must be up and hold the preferred IPv4 default route among
/// interfaces other than this adapter and other tunnels.
pub fn physical(plan: &TunPlan) -> Result<Physical> {
    let luid = luid(&plan.physical_interface)?;
    ensure!(
        if_row(luid)?.OperStatus == IfOperStatusUp,
        "the network interface is not connected"
    );
    let adapter = self::luid(ADAPTER_NAME).ok();
    let mut defaults: Vec<(u32, &Route)> = Vec::new();
    let rows = forward_rows()?;
    for row in &rows {
        let route = &row.route;
        if !route.destination.is_default()
            || row.loopback
            || Some(route.luid) == adapter
            || (route.luid != luid && is_tunnel(route.luid))
        {
            continue;
        }
        let Some(metric) = interface_metric(route.luid, family(route.destination.address)) else {
            continue;
        };
        defaults.push((row.metric.saturating_add(metric), route));
    }
    let best = |ipv4: bool| {
        let candidates = defaults
            .iter()
            .filter(move |(_, route)| route.destination.address.is_ipv4() == ipv4);
        let lowest = candidates.clone().map(|(metric, _)| *metric).min();
        candidates
            .filter(move |(metric, _)| Some(*metric) == lowest)
            .map(|(_, route)| *route)
            .collect::<Vec<_>>()
    };
    let Some(ipv4) = best(true).into_iter().find(|route| route.luid == luid) else {
        bail!("the primary network interface changed");
    };
    let ipv6_gateway = defaults
        .iter()
        .filter(|(_, route)| route.luid == luid && route.destination.address.is_ipv6())
        .min_by_key(|(metric, _)| *metric)
        .map(|(_, route)| route.next_hop);
    Ok(Physical {
        luid,
        ipv4_gateway: ipv4.next_hop,
        ipv6_gateway,
        addresses: stable_addresses(luid)?,
    })
}

/// Addresses that identify the attached network. Temporary IPv6 addresses
/// rotate on their own and do not.
fn stable_addresses(luid: u64) -> Result<BTreeSet<IpAddr>> {
    let mut table: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
    // SAFETY: on success the table is allocated by IP Helper and released
    // with `FreeMibTable`; `NumEntries` bounds the trailing rows.
    unsafe {
        check(
            GetUnicastIpAddressTable(AF_UNSPEC, &mut table),
            "read addresses",
        )?;
        let rows =
            std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        let addresses = rows
            .iter()
            .filter(|row| {
                row.InterfaceLuid.Value == luid && row.SuffixOrigin != IpSuffixOriginRandom
            })
            .filter_map(|row| address(&row.Address))
            .collect();
        FreeMibTable(table.cast());
        Ok(addresses)
    }
}

/// Configures a freshly created adapter. Its IP interfaces can appear a
/// moment after the adapter, so the first lookup is retried briefly.
fn adapter_families(plan: &TunPlan) -> Vec<ADDRESS_FAMILY> {
    let mut families = vec![AF_INET];
    if plan.ipv6_address.is_some() {
        families.push(AF_INET6);
    }
    families
}

pub fn configure_adapter(luid: u64, plan: &TunPlan) -> Result<()> {
    for family in adapter_families(plan) {
        let deadline = Instant::now() + Duration::from_secs(5);
        // SAFETY: the row is initialized by IP Helper, read back for this
        // LUID and family, then written with only documented fields changed.
        unsafe {
            let mut row: MIB_IPINTERFACE_ROW = std::mem::zeroed();
            loop {
                InitializeIpInterfaceEntry(&mut row);
                row.Family = family;
                row.InterfaceLuid = net_luid(luid);
                let status = GetIpInterfaceEntry(&mut row);
                if status == NO_ERROR {
                    break;
                }
                ensure!(
                    status == ERROR_NOT_FOUND && Instant::now() < deadline,
                    "read adapter interface: {}",
                    std::io::Error::from_raw_os_error(status as i32)
                );
                std::thread::sleep(Duration::from_millis(50));
            }
            row.NlMtu = plan.mtu;
            row.UseAutomaticMetric = false;
            row.Metric = ADAPTER_METRIC;
            if family == AF_INET {
                // Required for IPv4 by SetIpInterfaceEntry.
                row.SitePrefixLength = 0;
            } else {
                row.RouterDiscoveryBehavior = RouterDiscoveryDisabled;
                row.DadTransmits = 0;
            }
            check(SetIpInterfaceEntry(&mut row), "configure adapter interface")?;
        }
    }
    let mut addresses = vec![crate::plan::IPV4_ADDRESS];
    if let Some(ipv6) = plan.ipv6_address.as_deref() {
        addresses.push(ipv6);
    }
    for value in addresses {
        let (address, length) = value.split_once('/').expect("validated address");
        let address: IpAddr = address.parse()?;
        // SAFETY: the row is initialized by IP Helper before its fields are set.
        unsafe {
            let mut row: MIB_UNICASTIPADDRESS_ROW = std::mem::zeroed();
            InitializeUnicastIpAddressEntry(&mut row);
            row.InterfaceLuid = net_luid(luid);
            row.Address = sockaddr(address);
            row.OnLinkPrefixLength = length.parse()?;
            row.DadState = IpDadStatePreferred;
            let status = CreateUnicastIpAddressEntry(&row);
            if status != ERROR_OBJECT_ALREADY_EXISTS {
                check(status, "assign adapter address")?;
            }
        }
    }
    let mut server = wide(DNS_SERVER);
    // SAFETY: the GUID lookup writes one GUID; the settings borrow `server`,
    // a terminated string that outlives the call.
    unsafe {
        let mut guid = std::mem::zeroed();
        check(
            ConvertInterfaceLuidToGuid(&net_luid(luid), &mut guid),
            "read adapter GUID",
        )?;
        let mut settings: DNS_INTERFACE_SETTINGS = std::mem::zeroed();
        settings.Version = DNS_INTERFACE_SETTINGS_VERSION1;
        settings.Flags = u64::from(DNS_SETTING_NAMESERVER);
        settings.NameServer = server.as_mut_ptr();
        check(
            SetInterfaceDnsSettings(guid, &settings),
            "set adapter DNS server",
        )?;
    }
    Ok(())
}

/// Reads back what [`configure_adapter`] set that another program can
/// change: the fixed metric of each family and the DNS server.
pub fn adapter_configured(luid: u64, plan: &TunPlan) -> Result<bool> {
    for family in adapter_families(plan) {
        // SAFETY: an initialized row with the family and LUID set is the
        // documented lookup input.
        let row = unsafe {
            let mut row: MIB_IPINTERFACE_ROW = std::mem::zeroed();
            InitializeIpInterfaceEntry(&mut row);
            row.Family = family;
            row.InterfaceLuid = net_luid(luid);
            check(GetIpInterfaceEntry(&mut row), "read adapter interface")?;
            row
        };
        if row.UseAutomaticMetric || row.Metric != ADAPTER_METRIC {
            return Ok(false);
        }
    }
    // SAFETY: the GUID lookup writes one GUID; on success the settings hold
    // a terminated server list owned by IP Helper until they are freed.
    unsafe {
        let mut guid = std::mem::zeroed();
        check(
            ConvertInterfaceLuidToGuid(&net_luid(luid), &mut guid),
            "read adapter GUID",
        )?;
        let mut settings: DNS_INTERFACE_SETTINGS = std::mem::zeroed();
        settings.Version = DNS_INTERFACE_SETTINGS_VERSION1;
        check(
            GetInterfaceDnsSettings(guid, &mut settings),
            "read adapter DNS server",
        )?;
        let servers = if settings.NameServer.is_null() {
            String::new()
        } else {
            String::from_utf16_lossy(std::slice::from_raw_parts(
                settings.NameServer,
                (0..)
                    .take_while(|&i| *settings.NameServer.add(i) != 0)
                    .count(),
            ))
        };
        FreeInterfaceDnsSettings(&mut settings);
        Ok(servers.trim() == DNS_SERVER)
    }
}
