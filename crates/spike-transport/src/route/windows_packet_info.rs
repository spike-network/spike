//! Bounds-checked Winsock ancillary parsing, runnable without a Windows kernel.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const HEADER: usize = size_of::<usize>() + 8;
const ALIGN: usize = align_of::<usize>();

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct PacketInfo {
    pub index: Option<u32>,
    pub destination: Option<IpAddr>,
    pub traffic_class: Option<u8>,
    pub segment_size: Option<usize>,
}

/// WSAEMSGSIZE consumes the datagram and initializes the copied byte count.
/// Other failures (including WouldBlock) must not produce an observation.
pub(crate) fn consumed(error: Option<i32>) -> Result<bool, i32> {
    match error {
        None => Ok(false),
        Some(10040) => Ok(true),
        Some(error) => Err(error),
    }
}

pub(crate) fn parse(mut control: &[u8], truncated: bool) -> PacketInfo {
    if truncated {
        return PacketInfo::default();
    }
    let mut result = PacketInfo::default();
    while control.len() >= HEADER {
        let length = usize::from_ne_bytes(control[..size_of::<usize>()].try_into().unwrap());
        if length < HEADER || length > control.len() {
            break;
        }
        let level = i32::from_ne_bytes(
            control[size_of::<usize>()..size_of::<usize>() + 4]
                .try_into()
                .unwrap(),
        );
        let kind = i32::from_ne_bytes(control[size_of::<usize>() + 4..HEADER].try_into().unwrap());
        let data = &control[HEADER..length];
        // Windows SDK IN_PKTINFO / IN6_PKTINFO; both packet-info option IDs are 19.
        let parsed = match (level, kind) {
            (0, 19) if data.len() >= 8 => Some((
                u32::from_ne_bytes(data[4..8].try_into().unwrap()),
                IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&data[..4]).unwrap())),
            )),
            (41, 19) if data.len() >= 20 => Some((
                u32::from_ne_bytes(data[16..20].try_into().unwrap()),
                IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&data[..16]).unwrap())),
            )),
            _ => None,
        };
        if let Some((index, destination)) = parsed {
            result.index = (index != 0).then_some(index);
            result.destination = Some(destination);
        }
        // IP_ECN / IPV6_ECN carry a native C int; preserve Quinn's receive ECN.
        if matches!((level, kind), (0 | 41, 50)) && data.len() >= 4 {
            let ecn = i32::from_ne_bytes(data[..4].try_into().unwrap());
            result.traffic_class = u8::try_from(ecn).ok().filter(|&ecn| ecn <= 3);
        }
        // IPPROTO_UDP / UDP_COALESCED_INFO: each original datagram's stride.
        if (level, kind) == (17, 3) && data.len() >= 4 {
            let stride = u32::from_ne_bytes(data[..4].try_into().unwrap()) as usize;
            result.segment_size = (stride != 0).then_some(stride);
        }
        let Some(next) = length
            .checked_add(ALIGN - 1)
            .map(|length| length & !(ALIGN - 1))
        else {
            break;
        };
        if next > control.len() {
            break;
        }
        control = &control[next..];
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(level: i32, kind: i32, data: &[u8]) -> Vec<u8> {
        let length = HEADER + data.len();
        let mut result = Vec::from(length.to_ne_bytes());
        result.extend(level.to_ne_bytes());
        result.extend(kind.to_ne_bytes());
        result.extend(data);
        result.resize((length + ALIGN - 1) & !(ALIGN - 1), 0);
        result
    }

    #[test]
    fn ipv4_ipv6_and_unknown_records_preserve_each_packets_interface() {
        let mut data = vec![192, 0, 2, 1];
        data.extend(7u32.to_ne_bytes());
        let ipv4 = record(0, 19, &data);
        assert_eq!(
            parse(&ipv4, false),
            PacketInfo {
                index: Some(7),
                destination: Some("192.0.2.1".parse().unwrap()),
                traffic_class: None,
                segment_size: None,
            }
        );
        let mut data = "2001:db8::1".parse::<Ipv6Addr>().unwrap().octets().to_vec();
        data.extend(9u32.to_ne_bytes());
        let mut control = record(123, 99, &[]);
        control.extend(record(41, 19, &data));
        assert_eq!(
            parse(&control, false),
            PacketInfo {
                index: Some(9),
                destination: Some("2001:db8::1".parse().unwrap()),
                traffic_class: None,
                segment_size: None,
            }
        );
        assert_eq!(parse(&record(0, 19, &[0; 8]), false).index, None);
        assert_eq!(parse(&ipv4, true), PacketInfo::default());
        control.extend(record(41, 50, &3i32.to_ne_bytes()));
        assert_eq!(parse(&control, false).traffic_class, Some(3));
    }

    #[test]
    fn invalid_lengths_missing_and_short_packet_info_never_guess_an_interface() {
        assert_eq!(parse(&[], false), PacketInfo::default());
        assert_eq!(parse(&record(0, 19, &[0; 7]), false), PacketInfo::default());
        for length in [0, HEADER - 1, usize::MAX] {
            let mut record = record(0, 19, &[0; 8]);
            record[..size_of::<usize>()].copy_from_slice(&length.to_ne_bytes());
            assert_eq!(parse(&record, false), PacketInfo::default());
        }
    }

    #[test]
    fn only_success_and_consumed_truncation_allow_counting() {
        assert_eq!(consumed(None), Ok(false));
        assert_eq!(consumed(Some(10040)), Ok(true));
        for code in [10035, 10004, 10038, 10054] {
            assert_eq!(consumed(Some(code)), Err(code));
        }
    }

    #[test]
    fn coalesced_receive_keeps_datagram_stride_independent_of_ecn_and_packet_info() {
        let mut data = vec![192, 0, 2, 1];
        data.extend(7u32.to_ne_bytes());
        let mut control = record(17, 3, &1200u32.to_ne_bytes());
        control.extend(record(0, 50, &2i32.to_ne_bytes()));
        control.extend(record(0, 19, &data));
        let metadata = parse(&control, false);
        assert_eq!(
            (
                metadata.index,
                metadata.traffic_class,
                metadata.segment_size
            ),
            (Some(7), Some(2), Some(1200))
        );
        assert_eq!(parse(&control, true), PacketInfo::default());
        assert_eq!(
            parse(&record(17, 3, &0u32.to_ne_bytes()), false).segment_size,
            None
        );
        assert_eq!(parse(&record(17, 3, &[1, 2, 3]), false).segment_size, None);
    }

    #[cfg(windows)]
    #[test]
    fn parser_layout_and_tags_match_windows_sdk() {
        use windows_sys::Win32::Networking::WinSock::*;
        assert_eq!(HEADER, size_of::<CMSGHDR>());
        assert_eq!(ALIGN, align_of::<CMSGHDR>());
        assert_eq!(
            (IPPROTO_IP, IP_PKTINFO, IPPROTO_IPV6, IPV6_PKTINFO),
            (0, 19, 41, 19)
        );
        assert_eq!(std::mem::offset_of!(IN_PKTINFO, ipi_ifindex), 4);
        assert_eq!(std::mem::offset_of!(IN6_PKTINFO, ipi6_ifindex), 16);
        assert_eq!((IP_ECN, IPV6_ECN, WSAEMSGSIZE), (50, 50, 10040));
        assert_eq!((IPPROTO_UDP, UDP_COALESCED_INFO), (17, 3));
    }
}
