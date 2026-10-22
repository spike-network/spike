//! Pure socket route keys shared by the Windows adapter and offline tests.

use std::net::{IpAddr, SocketAddr};

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub(crate) struct RouteKey {
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub bound_index: u32,
}

impl RouteKey {
    pub(crate) fn new(
        source: SocketAddr,
        destination: SocketAddr,
        bound_index: u32,
    ) -> Option<Self> {
        let source = unmapped(source);
        let destination = unmapped(destination);
        // An IPv6 wildcard is used by dual-stack UDP sockets sending IPv4.
        let source = if source.ip().is_unspecified() && source.is_ipv6() && destination.is_ipv4() {
            SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), source.port())
        } else {
            source
        };
        (source.is_ipv4() == destination.is_ipv4() && !destination.ip().is_unspecified()).then_some(
            Self {
                source,
                destination,
                bound_index,
            },
        )
    }

    pub(crate) fn interface_index(self, route: impl FnOnce(Self) -> Option<u32>) -> Option<u32> {
        let index = if self.bound_index == 0 {
            route(self)
        } else {
            Some(self.bound_index)
        };
        index.filter(|&index| index != 0)
    }
}

fn unmapped(address: SocketAddr) -> SocketAddr {
    match address {
        SocketAddr::V6(address) => address
            .ip()
            .to_ipv4_mapped()
            .map(|ip| SocketAddr::new(ip.into(), address.port()))
            .unwrap_or(SocketAddr::V6(address)),
        address => address,
    }
}

/// IP_UNICAST_IF returns network order; IPV6_UNICAST_IF returns host order.
pub(crate) fn binding_index(raw: u32, ipv4: bool) -> u32 {
    if ipv4 { u32::from_be(raw) } else { raw }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn socket_keys_preserve_source_peer_and_explicit_interface() {
        let source = "192.0.2.1:1234".parse().unwrap();
        let peer = "192.0.2.2:443".parse().unwrap();
        let key = RouteKey::new(source, peer, 7).unwrap();
        assert_eq!(
            (key.source, key.destination, key.bound_index),
            (source, peer, 7)
        );
        assert_ne!(key, RouteKey::new(source, peer, 8).unwrap());
        assert_ne!(
            key,
            RouteKey::new("192.0.2.3:1234".parse().unwrap(), peer, 7).unwrap()
        );
        assert_ne!(
            key,
            RouteKey::new(source, "192.0.2.3:443".parse().unwrap(), 7).unwrap()
        );
    }
    #[test]
    fn dual_stack_keys_normalize_mapped_ipv4_without_dropping_ipv6_scope() {
        let mapped = RouteKey::new(
            "[::ffff:192.0.2.1]:9".parse().unwrap(),
            "[::ffff:192.0.2.2]:53".parse().unwrap(),
            0,
        )
        .unwrap();
        assert_eq!(mapped.source, "192.0.2.1:9".parse().unwrap());
        assert_eq!(mapped.destination, "192.0.2.2:53".parse().unwrap());
        assert!(
            RouteKey::new("[::]:9".parse().unwrap(), mapped.destination, 0)
                .unwrap()
                .source
                .is_ipv4()
        );
        let scoped = RouteKey::new(
            "[2001:db8::1%7]:9".parse().unwrap(),
            "[2001:db8::2%7]:53".parse().unwrap(),
            7,
        )
        .unwrap();
        assert_eq!(scoped.source, "[2001:db8::1%7]:9".parse().unwrap());
        assert!(RouteKey::new(mapped.source, scoped.destination, 0).is_none());
        assert!(RouteKey::new(mapped.source, "0.0.0.0:53".parse().unwrap(), 0).is_none());
    }
    #[test]
    fn interface_binding_byte_order_is_family_specific() {
        assert_eq!(binding_index(7u32.to_be(), true), 7);
        assert_eq!(binding_index(7, false), 7);
        assert_eq!(binding_index(0, true), 0);
    }

    #[test]
    fn explicit_binding_wins_and_route_failure_does_not_invent_an_interface() {
        let key = RouteKey::new(
            "192.0.2.1:9".parse().unwrap(),
            "192.0.2.2:53".parse().unwrap(),
            7,
        )
        .unwrap();
        assert_eq!(
            key.interface_index(|_| panic!("bound sockets do not need a route query")),
            Some(7)
        );
        let key = RouteKey {
            bound_index: 0,
            ..key
        };
        assert_eq!(key.interface_index(|_| Some(9)), Some(9));
        assert_eq!(key.interface_index(|_| None), None);
        assert_eq!(key.interface_index(|_| Some(0)), None);
    }
}
