//! Read-only network snapshots, collected outside packet drivers.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug)]
struct Route {
    destination: IpAddr,
    mask: u128,
    prefix: u32,
    interface: u16,
    usable: bool,
}

#[derive(Debug)]
pub(super) struct Snapshot {
    routes: Vec<Route>,
    hosts: Vec<IpAddr>,
    owned: Vec<IpAddr>,
}

impl Snapshot {
    pub(super) fn capture(
        physical: Option<crate::runtime::outbound::InterfaceBinding>,
    ) -> Option<Self> {
        let routes = parse_routes(&crate::runtime::network::macos_route::macos_route_dump().ok()?)?;
        // Use the runtime's capture outlet after TUN routes replace the default,
        // rather than inferring a default route or consulting another runtime.
        let physical = physical?;
        let addresses = if_addrs::get_if_addrs().ok()?;
        let owned = addresses.iter().map(|address| address.ip()).collect();
        let hosts = addresses
            .into_iter()
            .filter(|address| address.name == physical.name())
            .map(|address| address.ip())
            .filter(|ip| {
                super::usable_address(*ip)
                    && match ip {
                        IpAddr::V4(ip) => !ip.is_link_local(),
                        IpAddr::V6(ip) => !ip.is_unicast_link_local(),
                    }
            })
            .collect();
        Some(Self {
            routes,
            hosts,
            owned,
        })
    }

    pub(super) fn host_address(&self, peer: IpAddr, tun: &str) -> Option<IpAddr> {
        let tun = std::ffi::CString::new(tun).ok()?;
        // SAFETY: CString owns a valid NUL-terminated name for the duration of the call.
        let index = unsafe { libc::if_nametoindex(tun.as_ptr()) };
        if index == 0 || self.route_interface(peer)? != index {
            return None;
        }
        self.hosts
            .iter()
            .copied()
            .find(|host| host.is_ipv4() == peer.is_ipv4())
    }

    pub(super) fn retains(&self, peer: IpAddr, host: IpAddr, tun: &str) -> bool {
        let tun = std::ffi::CString::new(tun).ok();
        // SAFETY: a present CString is NUL-terminated and lives across this call.
        let index = tun.map(|tun| unsafe { libc::if_nametoindex(tun.as_ptr()) });
        self.owned.contains(&host)
            && index.is_some_and(|index| index != 0 && self.route_interface(peer) == Some(index))
    }

    #[cfg(test)]
    pub(super) fn empty_for_test() -> Self {
        Self {
            routes: vec![],
            hosts: vec![],
            owned: vec![],
        }
    }

    fn route_interface(&self, peer: IpAddr) -> Option<u32> {
        let mut best: Option<&Route> = None;
        let mut ambiguous = false;
        for route in &self.routes {
            if peer.is_ipv4() != route.destination.is_ipv4()
                || bits(peer) & route.mask != bits(route.destination) & route.mask
            {
                continue;
            }
            match best {
                Some(old) if old.prefix > route.prefix => {}
                Some(old) if old.prefix == route.prefix => {
                    ambiguous |= old.interface != route.interface || !route.usable;
                }
                _ => {
                    best = Some(route);
                    ambiguous = false;
                }
            }
        }
        best.filter(|route| route.usable && !ambiguous)
            .map(|route| u32::from(route.interface))
    }
}

fn bits(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(ip) => u128::from(u32::from(ip)),
        IpAddr::V6(ip) => u128::from(ip),
    }
}

fn address(bytes: &[u8], v4: bool) -> Option<IpAddr> {
    if v4 {
        Some(Ipv4Addr::from(<[u8; 4]>::try_from(bytes.get(4..8)?).ok()?).into())
    } else {
        Some(Ipv6Addr::from(<[u8; 16]>::try_from(bytes.get(8..24)?).ok()?).into())
    }
}

fn parse_routes(mut dump: &[u8]) -> Option<Vec<Route>> {
    use crate::runtime::network::macos_route::macos_route_sockaddr;
    let mut routes = Vec::new();
    while !dump.is_empty() {
        let length = usize::from(u16::from_ne_bytes(dump.get(..2)?.try_into().ok()?));
        if length < std::mem::size_of::<libc::rt_msghdr>() {
            return None;
        }
        let message = dump.get(..length)?;
        dump = dump.get(length..)?;
        if message[2] != libc::RTM_VERSION as u8 {
            return None;
        }
        let flags = i32::from_ne_bytes(message[8..12].try_into().ok()?);
        if flags & libc::RTF_IFSCOPE != 0 {
            continue;
        }
        let addrs = i32::from_ne_bytes(message[12..16].try_into().ok()?);
        let Some(dst) = macos_route_sockaddr(message, addrs, libc::RTAX_DST as usize) else {
            continue;
        };
        let v4 = match i32::from(*dst.get(1)?) {
            libc::AF_INET => true,
            libc::AF_INET6 => false,
            _ => continue,
        };
        let destination = address(dst, v4)?;
        let width = if v4 { 32 } else { 128 };
        let mask = if flags & libc::RTF_HOST != 0 {
            if v4 { u128::from(u32::MAX) } else { u128::MAX }
        } else {
            let raw = macos_route_sockaddr(message, addrs, libc::RTAX_NETMASK as usize)?;
            // BSD netmasks may omit trailing zero bytes and the address family.
            let mut padded = [0u8; 28];
            let declared = usize::from(*raw.first()?);
            let count = declared.min(raw.len()).min(padded.len());
            padded[..count].copy_from_slice(&raw[..count]);
            bits(address(&padded, v4)?)
        };
        let prefix = mask.count_ones();
        let expected = if prefix == 0 {
            0
        } else {
            u128::MAX << (width - prefix)
        };
        let expected = if v4 {
            expected & u128::from(u32::MAX)
        } else {
            expected
        };
        if mask != expected {
            return None;
        }
        routes.push(Route {
            destination,
            mask,
            prefix,
            interface: u16::from_ne_bytes(message[4..6].try_into().ok()?),
            usable: flags & libc::RTF_UP != 0
                && flags & (libc::RTF_REJECT | libc::RTF_BLACKHOLE | libc::RTF_LOCAL) == 0,
        });
    }
    Some(routes)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn route_dump_parses_both_families_and_compact_masks() {
        for v4 in [true, false] {
            let size = if v4 { 16 } else { 28 };
            let aligned = if v4 { 16 } else { 32 };
            let header = std::mem::size_of::<libc::rt_msghdr>();
            let mut bytes = vec![0; header + aligned * 2];
            let length = bytes.len() as u16;
            bytes[..2].copy_from_slice(&length.to_ne_bytes());
            bytes[2] = libc::RTM_VERSION as u8;
            bytes[4..6].copy_from_slice(&7u16.to_ne_bytes());
            bytes[8..12].copy_from_slice(&libc::RTF_UP.to_ne_bytes());
            bytes[12..16].copy_from_slice(&(libc::RTA_DST | libc::RTA_NETMASK).to_ne_bytes());
            bytes[header] = size;
            bytes[header + 1] = if v4 { libc::AF_INET } else { libc::AF_INET6 } as u8;
            let offset = if v4 { 4 } else { 8 };
            let peer: IpAddr = if v4 { "192.0.2.2" } else { "2001:db8::2" }
                .parse()
                .unwrap();
            let raw = match peer {
                IpAddr::V4(ip) => ip.octets().to_vec(),
                IpAddr::V6(ip) => ip.octets().to_vec(),
            };
            bytes[header + offset..header + offset + raw.len()].copy_from_slice(&raw);
            let mask = header + aligned;
            let count = if v4 { 3 } else { 8 };
            bytes[mask] = (offset + count) as u8;
            bytes[mask + offset..mask + offset + count].fill(255);
            let routes = parse_routes(&bytes).unwrap();
            assert_eq!(routes.len(), 1);
            assert_eq!(routes[0].prefix, if v4 { 24 } else { 64 });
            let snapshot = Snapshot {
                routes,
                hosts: vec![],
                owned: vec![],
            };
            assert_eq!(snapshot.route_interface(peer), Some(7));
            let outside = if v4 { "198.51.100.2" } else { "2001:db8:1::2" }
                .parse()
                .unwrap();
            assert_eq!(snapshot.route_interface(outside), None);
        }
    }

    #[test]
    fn longest_route_wins_and_unusable_or_ambiguous_paths_are_rejected() {
        let peer = "192.0.2.2".parse().unwrap();
        let mut snapshot = Snapshot {
            hosts: vec![],
            owned: vec![],
            routes: vec![
                Route {
                    destination: "0.0.0.0".parse().unwrap(),
                    mask: 0,
                    prefix: 0,
                    interface: 1,
                    usable: true,
                },
                Route {
                    destination: "192.0.2.0".parse().unwrap(),
                    mask: u128::from(0xffffff00u32),
                    prefix: 24,
                    interface: 2,
                    usable: true,
                },
            ],
        };
        assert_eq!(snapshot.route_interface(peer), Some(2));
        snapshot.routes[1].usable = false;
        assert_eq!(snapshot.route_interface(peer), None);
        snapshot.routes[1].usable = true;
        snapshot.routes.push(Route {
            destination: peer,
            mask: u128::from(0xffffff00u32),
            prefix: 24,
            interface: 3,
            usable: true,
        });
        assert_eq!(snapshot.route_interface(peer), None);
        assert!(parse_routes(&[0; 4]).is_none());
        assert!(parse_routes(&[]).unwrap().is_empty());
    }
}
