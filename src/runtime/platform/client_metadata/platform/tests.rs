use super::*;

#[test]
fn windows_neighbor_states_keep_resolved_entries_but_exclude_incomplete_and_unreachable() {
    for state in 0..=7 {
        assert_eq!(
            windows_neighbor_reachable(state, 0),
            (2..=6).contains(&state)
        );
        assert!(!windows_neighbor_reachable(state, 2));
    }
}

#[test]
fn ipv6_neighbor_lookup_returns_unknown_without_resolving_an_interface() {
    assert!(
        lookup_neighbor(
            "2001:db8::5".parse().unwrap(),
            &["mock-no-interface".into()]
        )
        .unwrap()
        .is_none()
    );
}

#[test]
fn neighbor_addresses_must_be_complete_unicast_and_unambiguous() {
    for bytes in [&[][..], &[0; 6], &[255; 6], &[1, 0, 0, 0, 0, 1], &[2; 5]] {
        assert!(usable_mac(bytes).is_none());
    }
    assert_eq!(
        usable_mac(&[2, 0, 0, 0, 0, 5]).as_deref(),
        Some("02:00:00:00:00:05")
    );
    assert!(unique(BTreeSet::new()).is_none());
    assert!(unique(BTreeSet::from(["mock-a".into(), "mock-b".into()])).is_none());
}

#[cfg(target_os = "macos")]
fn arp_entry(index: u16, expire: i32, mac: &[u8]) -> Vec<u8> {
    let mut header: libc::rt_msghdr = unsafe { std::mem::zeroed() };
    header.rtm_version = libc::RTM_VERSION as u8;
    header.rtm_index = index;
    header.rtm_flags = libc::RTF_UP | libc::RTF_LLINFO;
    header.rtm_addrs = (1 << libc::RTAX_DST) | (1 << libc::RTAX_GATEWAY);
    header.rtm_rmx.rmx_expire = expire;
    let mut destination = [0u8; 16];
    destination[0] = 16;
    destination[1] = libc::AF_INET as u8;
    destination[4..8].copy_from_slice(&[192, 0, 2, 5]);
    let length = 8 + 4 + mac.len();
    let mut link = vec![0u8; length.next_multiple_of(4)];
    link[0] = length as u8;
    link[1] = libc::AF_LINK as u8;
    link[2..4].copy_from_slice(&index.to_ne_bytes());
    link[5] = 4;
    link[6] = mac.len() as u8;
    link[8..12].copy_from_slice(b"mock");
    link[12..12 + mac.len()].copy_from_slice(mac);
    header.rtm_msglen = (std::mem::size_of_val(&header) + destination.len() + link.len()) as u16;
    let mut bytes = unsafe {
        std::slice::from_raw_parts(
            (&raw const header).cast::<u8>(),
            std::mem::size_of_val(&header),
        )
    }
    .to_vec();
    bytes.extend_from_slice(&destination);
    bytes.extend_from_slice(&link);
    bytes
}

#[cfg(target_os = "macos")]
#[test]
fn arp_parser_filters_interface_expiry_incomplete_and_conflicting_entries() {
    let ip = Ipv4Addr::new(192, 0, 2, 5);
    let interfaces = BTreeSet::from([3]);
    let valid = arp_entry(3, 1000, &[2, 0, 0, 0, 0, 5]);
    assert_eq!(
        parse_arp(&valid, ip, &interfaces, 200).unwrap().as_deref(),
        Some("02:00:00:00:00:05")
    );
    for entry in [
        arp_entry(4, 1000, &[2, 0, 0, 0, 0, 5]),
        arp_entry(3, 100, &[2, 0, 0, 0, 0, 5]),
        arp_entry(3, -1, &[2, 0, 0, 0, 0, 5]),
        arp_entry(3, 1000, &[]),
    ] {
        assert!(parse_arp(&entry, ip, &interfaces, 200).unwrap().is_none());
    }
    let mut rejected = valid.clone();
    let offset = std::mem::offset_of!(libc::rt_msghdr, rtm_flags);
    rejected[offset..offset + 4]
        .copy_from_slice(&(libc::RTF_UP | libc::RTF_LLINFO | libc::RTF_REJECT).to_ne_bytes());
    assert!(
        parse_arp(&rejected, ip, &interfaces, 200)
            .unwrap()
            .is_none()
    );
    let mut conflict = valid.clone();
    conflict.extend(arp_entry(3, 1000, &[2, 0, 0, 0, 0, 6]));
    assert!(
        parse_arp(&conflict, ip, &interfaces, 200)
            .unwrap()
            .is_none()
    );
    for length in 0..valid.len() {
        let result = parse_arp(&valid[..length], ip, &interfaces, 200);
        assert!(result.is_err() || result.unwrap().is_none());
    }
    assert!(
        parse_arp(&valid, Ipv4Addr::new(192, 0, 2, 6), &interfaces, 200)
            .unwrap()
            .is_none()
    );
}
