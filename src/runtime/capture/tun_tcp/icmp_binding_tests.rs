use super::*;

#[test]
fn icmp_socket_binding_skips_redundant_setsockopt_and_reopens_on_unbind_eperm() {
    use std::cell::Cell;

    let setsockopt_calls = Cell::new(0usize);
    let reopen_calls = Cell::new(0usize);
    let mut socket = BoundIcmpSocket::new(10u32);

    // Repeated `None` bindings on an initially unbound socket must invoke 0 setsockopt calls.
    for _ in 0..5 {
        socket
            .ensure_bound(
                None,
                |_sock, _iface| {
                    setsockopt_calls.set(setsockopt_calls.get() + 1);
                    Ok(())
                },
                || {
                    reopen_calls.set(reopen_calls.get() + 1);
                    Ok(99u32)
                },
            )
            .unwrap();
    }
    assert_eq!(setsockopt_calls.get(), 0);
    assert_eq!(reopen_calls.get(), 0);
    assert_eq!(socket.bound_interface(), None);
    assert_eq!(*socket.socket(), 10);

    // Binding None -> Some("eth0") calls setsockopt once; repeating Some("eth0") calls it 0 more times.
    for _ in 0..4 {
        socket
            .ensure_bound(
                Some("eth0"),
                |sock, iface| {
                    assert_eq!(*sock, 10);
                    assert_eq!(iface, Some("eth0"));
                    setsockopt_calls.set(setsockopt_calls.get() + 1);
                    Ok(())
                },
                || panic!("reopen must not run when binding to a named interface"),
            )
            .unwrap();
    }
    assert_eq!(setsockopt_calls.get(), 1);
    assert_eq!(socket.bound_interface(), Some("eth0"));

    // Failed non-permission rebind to another interface does not reopen or overwrite the tracked binding.
    let err = socket
        .ensure_bound(
            Some("eth1"),
            |_sock, iface| {
                assert_eq!(iface, Some("eth1"));
                setsockopt_calls.set(setsockopt_calls.get() + 1);
                Err(io::Error::from_raw_os_error(libc::ENODEV)).context("mock interface missing")
            },
            || panic!("reopen must not run on non-permission rebind failure"),
        )
        .unwrap_err();
    assert!(err.to_string().contains("mock interface missing"));
    assert_eq!(setsockopt_calls.get(), 2);
    assert_eq!(socket.bound_interface(), Some("eth0"));

    // Unbinding Some("eth0") -> None returning EPERM recreates an unbound socket and clears state.
    socket
        .ensure_bound(
            None,
            |sock, iface| {
                assert_eq!(*sock, 10);
                assert_eq!(iface, None);
                setsockopt_calls.set(setsockopt_calls.get() + 1);
                Err(io::Error::from_raw_os_error(libc::EPERM)).context("mock unbind denied")
            },
            || {
                reopen_calls.set(reopen_calls.get() + 1);
                Ok(20u32)
            },
        )
        .unwrap();
    assert_eq!(setsockopt_calls.get(), 3);
    assert_eq!(reopen_calls.get(), 1);
    assert_eq!(*socket.socket(), 20);
    assert_eq!(socket.bound_interface(), None);

    // Subsequent `None` requests on the reopened unbound socket invoke 0 additional setsockopt calls.
    for _ in 0..3 {
        socket
            .ensure_bound(
                None,
                |_sock, _iface| {
                    setsockopt_calls.set(setsockopt_calls.get() + 1);
                    Ok(())
                },
                || panic!("reopen must not run when already unbound"),
            )
            .unwrap();
    }
    assert_eq!(setsockopt_calls.get(), 3);
    assert_eq!(reopen_calls.get(), 1);
}

#[test]
fn icmp_socket_binding_rebinds_on_ifindex_change_and_send_error_invalidation() {
    use std::cell::Cell;

    let base = Instant::now();
    let current_ifindex = Cell::new(Some(5u32));
    let resolve_calls = Cell::new(0usize);
    let setsockopt_calls = Cell::new(0usize);
    let reopen_calls = Cell::new(0usize);
    let resolve = |name: &str| {
        assert_eq!(name, "ppp0");
        resolve_calls.set(resolve_calls.get() + 1);
        current_ifindex.get()
    };
    let ok_bind = |expected_sock: u32| {
        let setsockopt_calls = &setsockopt_calls;
        move |sock: &u32, iface: Option<&str>| {
            assert_eq!(*sock, expected_sock);
            assert_eq!(iface, Some("ppp0"));
            setsockopt_calls.set(setsockopt_calls.get() + 1);
            Ok(())
        }
    };
    let no_reopen = || -> Result<u32> { panic!("reopen not expected") };
    let mut socket = BoundIcmpSocket::new(10u32);

    // Initial bind resolves ifindex and invokes setsockopt once.
    socket
        .ensure_bound_with(Some("ppp0"), base, resolve, ok_bind(10), no_reopen)
        .unwrap();
    assert_eq!((resolve_calls.get(), setsockopt_calls.get()), (1, 1));
    assert_eq!(socket.bound_interface(), Some("ppp0"));

    // Within 1s, repeated binding to the same name makes 0 resolve and 0 setsockopt calls.
    socket
        .ensure_bound_with(
            Some("ppp0"),
            base + Duration::from_millis(500),
            resolve,
            ok_bind(10),
            no_reopen,
        )
        .unwrap();
    assert_eq!((resolve_calls.get(), setsockopt_calls.get()), (1, 1));

    // After 1s with unchanged ifindex, recheck runs once and skips setsockopt.
    socket
        .ensure_bound_with(
            Some("ppp0"),
            base + Duration::from_secs(1),
            resolve,
            ok_bind(10),
            no_reopen,
        )
        .unwrap();
    assert_eq!((resolve_calls.get(), setsockopt_calls.get()), (2, 1));

    // Same interface name recreated with a new ifindex triggers a rebind cleanly.
    current_ifindex.set(Some(9));
    socket
        .ensure_bound_with(
            Some("ppp0"),
            base + Duration::from_secs(2),
            resolve,
            ok_bind(10),
            no_reopen,
        )
        .unwrap();
    assert_eq!((resolve_calls.get(), setsockopt_calls.get()), (3, 2));
    assert_eq!(socket.bound_interface(), Some("ppp0"));

    // Vanished interface (ifindex becomes 0 / None) forces a rebind attempt rather than a stale hit.
    current_ifindex.set(None);
    let vanish_err = socket
        .ensure_bound_with(
            Some("ppp0"),
            base + Duration::from_secs(3),
            resolve,
            |_, _| {
                setsockopt_calls.set(setsockopt_calls.get() + 1);
                Err(io::Error::from_raw_os_error(libc::ENODEV)).context("ppp0 vanished")
            },
            no_reopen,
        )
        .unwrap_err();
    assert!(vanish_err.to_string().contains("ppp0 vanished"));
    assert_eq!((resolve_calls.get(), setsockopt_calls.get()), (4, 3));

    // Send-error classification separates interface errors from destination-unreachable errors.
    let (os, kind) = (io::Error::from_raw_os_error, io::Error::from);
    for (io_err, is_iface, is_unreach) in [
        (os(libc::ENODEV), true, false),
        (os(libc::ENXIO), true, false),
        (os(libc::EADDRNOTAVAIL), true, false),
        (os(libc::ENETDOWN), true, false),
        (kind(io::ErrorKind::AddrNotAvailable), true, false),
        (kind(io::ErrorKind::NetworkDown), true, false),
        (os(libc::ENETUNREACH), false, true),
        (os(libc::EHOSTUNREACH), false, true),
        (kind(io::ErrorKind::NetworkUnreachable), false, true),
        (kind(io::ErrorKind::HostUnreachable), false, true),
        (os(libc::EINVAL), false, false),
        (os(libc::EAFNOSUPPORT), false, false),
        (os(libc::EAGAIN), false, false),
    ] {
        assert_eq!(is_icmp_destination_unreachable_error(&io_err), is_unreach);
        let err = anyhow::Error::new(io_err).context("send ICMP echo");
        assert_eq!(is_icmp_binding_invalidation_error(&err), is_iface);
    }

    // `invalidate_binding()` after ENODEV forces an immediate rebind even < 1s later.
    current_ifindex.set(Some(9));
    socket.invalidate_binding();
    assert_eq!(socket.bound_interface(), None);
    socket
        .ensure_bound_with(
            Some("ppp0"),
            base + Duration::from_millis(2_100),
            resolve,
            ok_bind(10),
            no_reopen,
        )
        .unwrap();
    assert_eq!((resolve_calls.get(), setsockopt_calls.get()), (5, 4));
    assert_eq!(socket.bound_interface(), Some("ppp0"));

    // After ENXIO invalidation on unprivileged Linux 5.7+, rebind EPERM reopens & binds cleanly.
    current_ifindex.set(Some(12));
    socket.invalidate_binding();
    socket
        .ensure_bound_with(
            Some("ppp0"),
            base + Duration::from_millis(2_200),
            resolve,
            |sock, iface| {
                assert_eq!(iface, Some("ppp0"));
                setsockopt_calls.set(setsockopt_calls.get() + 1);
                if *sock == 10 {
                    Err(io::Error::from_raw_os_error(libc::EPERM)).context("old socket bound")
                } else {
                    assert_eq!(*sock, 20);
                    Ok(())
                }
            },
            || {
                reopen_calls.set(reopen_calls.get() + 1);
                Ok(20u32)
            },
        )
        .unwrap();
    assert_eq!((setsockopt_calls.get(), reopen_calls.get()), (6, 1));
    assert_eq!(*socket.socket(), 20);
    assert_eq!(socket.bound_interface(), Some("ppp0"));

    // Invalidation followed by target = None must still clear kernel binding (reopening on EPERM).
    socket.invalidate_binding();
    socket
        .ensure_bound_with(
            None,
            base + Duration::from_millis(2_300),
            |_| panic!("resolve_ifindex must not run for None"),
            |sock, iface| {
                assert_eq!((*sock, iface), (20, None));
                setsockopt_calls.set(setsockopt_calls.get() + 1);
                Err(io::Error::from_raw_os_error(libc::EPERM)).context("unbind denied")
            },
            || {
                reopen_calls.set(reopen_calls.get() + 1);
                Ok(30u32)
            },
        )
        .unwrap();
    assert_eq!((*socket.socket(), reopen_calls.get()), (30, 2));
    assert_eq!(socket.bound_interface(), None);

    // Invalidating an already-unbound socket keeps repeated `None` at 0 syscalls.
    socket.invalidate_binding();
    socket
        .ensure_bound_with(
            None,
            base + Duration::from_millis(2_400),
            |_| panic!("resolve_ifindex must not run for None"),
            |_, _| panic!("setsockopt must not run when already unbound"),
            no_reopen,
        )
        .unwrap();
}

#[test]
fn icmp_socket_rebind_between_interfaces_reopens_on_eperm_without_corrupting_state() {
    use std::cell::Cell;

    let base = Instant::now();
    let resolve = |name: &str| match name {
        "eth0" => Some(2),
        "eth1" => Some(3),
        _ => None,
    };
    let no_reopen = || -> Result<u32> { panic!("reopen not expected") };

    // Initial bind None -> Some("eth0") returning EPERM must not reopen an already-unbound socket.
    let mut unbound = BoundIcmpSocket::new(1u32);
    let initial_err = unbound
        .ensure_bound_with(
            Some("eth0"),
            base,
            resolve,
            |sock, iface| {
                assert_eq!((*sock, iface), (1, Some("eth0")));
                Err(io::Error::from_raw_os_error(libc::EPERM)).context("initial bind denied")
            },
            no_reopen,
        )
        .unwrap_err();
    assert!(initial_err.to_string().contains("initial bind denied"));
    assert_eq!((*unbound.socket(), unbound.bound_interface()), (1, None));

    // Bind None -> Some("eth0") cleanly.
    let mut socket = BoundIcmpSocket::new(10u32);
    socket
        .ensure_bound_with(Some("eth0"), base, resolve, |_, _| Ok(()), no_reopen)
        .unwrap();
    assert_eq!(
        (*socket.socket(), socket.bound_interface()),
        (10, Some("eth0"))
    );

    // Rebind A -> B returning EPERM reopens, then if binding B on the reopened socket fails,
    // the original socket and cached binding to A remain intact.
    let bind_attempts = Cell::new(0usize);
    let reopen_attempts = Cell::new(0usize);
    let failed_new_bind = socket
        .ensure_bound_with(
            Some("eth1"),
            base + Duration::from_millis(100),
            resolve,
            |sock, iface| {
                assert_eq!(iface, Some("eth1"));
                bind_attempts.set(bind_attempts.get() + 1);
                if *sock == 10 {
                    Err(io::Error::from_raw_os_error(libc::EPERM)).context("rebind denied")
                } else {
                    assert_eq!(*sock, 20);
                    Err(io::Error::from_raw_os_error(libc::ENODEV)).context("eth1 missing")
                }
            },
            || {
                reopen_attempts.set(reopen_attempts.get() + 1);
                Ok(20u32)
            },
        )
        .unwrap_err();
    assert!(failed_new_bind.to_string().contains("eth1"));
    assert_eq!((bind_attempts.get(), reopen_attempts.get()), (2, 1));
    assert_eq!(
        (*socket.socket(), socket.bound_interface()),
        (10, Some("eth0"))
    );

    // Cached `eth0` binding is still valid after the failed A -> B attempt.
    socket
        .ensure_bound_with(
            Some("eth0"),
            base + Duration::from_millis(200),
            resolve,
            |_, _| panic!("cached eth0 binding must remain intact"),
            no_reopen,
        )
        .unwrap();

    // Rebind A -> B where reopen itself fails also leaves cached state untouched.
    let failed_reopen = socket
        .ensure_bound_with(
            Some("eth1"),
            base + Duration::from_millis(250),
            resolve,
            |sock, _| {
                assert_eq!(*sock, 10);
                Err(io::Error::from_raw_os_error(libc::EPERM)).context("rebind denied")
            },
            || Err(io::Error::from_raw_os_error(libc::EMFILE)).context("fd limit reached"),
        )
        .unwrap_err();
    assert!(failed_reopen.to_string().contains("recreate ICMP socket"));
    assert_eq!(
        (*socket.socket(), socket.bound_interface()),
        (10, Some("eth0"))
    );

    // Rebind A -> B returning EPERM reopens a fresh socket and binds it to B when both succeed.
    let succeed_bind_attempts = Cell::new(0usize);
    let succeed_reopen_attempts = Cell::new(0usize);
    socket
        .ensure_bound_with(
            Some("eth1"),
            base + Duration::from_millis(300),
            resolve,
            |sock, iface| {
                assert_eq!(iface, Some("eth1"));
                succeed_bind_attempts.set(succeed_bind_attempts.get() + 1);
                if *sock == 10 {
                    Err(io::Error::from_raw_os_error(libc::EPERM)).context("rebind denied")
                } else {
                    assert_eq!(*sock, 30);
                    Ok(())
                }
            },
            || {
                succeed_reopen_attempts.set(succeed_reopen_attempts.get() + 1);
                Ok(30u32)
            },
        )
        .unwrap();
    assert_eq!(
        (succeed_bind_attempts.get(), succeed_reopen_attempts.get()),
        (2, 1)
    );
    assert_eq!(
        (*socket.socket(), socket.bound_interface()),
        (30, Some("eth1"))
    );

    // Subsequent calls for B hit cache with 0 syscalls.
    socket
        .ensure_bound_with(
            Some("eth1"),
            base + Duration::from_millis(400),
            resolve,
            |_, _| panic!("setsockopt must not run when already bound to eth1"),
            no_reopen,
        )
        .unwrap();
}

#[test]
fn icmp_destination_unreachable_keeps_healthy_binding_and_rebinds_on_change() {
    use std::cell::Cell;

    let (base, ifindex) = (Instant::now(), Cell::new(Some(5u32)));
    let (bind_calls, reopen_calls) = (Cell::new(0usize), Cell::new(0usize));
    let raw = |code| anyhow::Error::new(io::Error::from_raw_os_error(code)).context("send");
    let resolve = |_: &str| ifindex.get();
    let eperm_rebind = |sock: &u32, _: Option<&str>| {
        bind_calls.set(bind_calls.get() + 1);
        (*sock != 10)
            .then_some(())
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EPERM))
            .context("bound")
    };
    let reopen = || {
        reopen_calls.set(reopen_calls.get() + 1);
        Ok(20u32)
    };
    let mut sock = BoundIcmpSocket::new(10u32);
    sock.ensure_bound_with(Some("ppp0"), base, resolve, |_, _| Ok(()), reopen)
        .unwrap();
    let rebind = |s: &mut BoundIcmpSocket<u32>, ms| {
        let at = base + Duration::from_millis(ms);
        s.ensure_bound_with(Some("ppp0"), at, resolve, eperm_rebind, reopen)
            .unwrap();
    };

    // Unchanged ifindex: ENETUNREACH / EHOSTUNREACH never invalidate, rebind, or reopen on EPERM.
    for io_err in [
        io::Error::from_raw_os_error(libc::ENETUNREACH),
        io::Error::from_raw_os_error(libc::EHOSTUNREACH),
        io::Error::from(io::ErrorKind::NetworkUnreachable),
        io::Error::from(io::ErrorKind::HostUnreachable),
    ] {
        sock.handle_send_error_with(&anyhow::Error::new(io_err).context("send"), resolve);
        assert_eq!(sock.bound_interface(), Some("ppp0"));
        rebind(&mut sock, 100);
    }
    rebind(&mut sock, 1_100);
    sock.handle_send_error_with(&raw(libc::EINVAL), |_| panic!("EINVAL skips ifindex"));
    assert_eq!(
        (*sock.socket(), bind_calls.get(), reopen_calls.get()),
        (10, 0, 0)
    );

    // Changed ifindex: ENETUNREACH invalidates and rebinds (reopening on EPERM).
    ifindex.set(Some(9));
    sock.handle_send_error_with(&raw(libc::ENETUNREACH), resolve);
    assert_eq!(sock.bound_interface(), None);
    rebind(&mut sock, 1_200);
    assert_eq!((*sock.socket(), sock.bound_interface()), (20, Some("ppp0")));
    assert_eq!((bind_calls.get(), reopen_calls.get()), (2, 1));

    // Vanished ifindex (None) on EHOSTUNREACH and ENODEV both invalidate immediately.
    ifindex.set(None);
    sock.handle_send_error_with(&raw(libc::EHOSTUNREACH), resolve);
    assert_eq!(sock.bound_interface(), None);
    ifindex.set(Some(11));
    rebind(&mut sock, 1_300);
    sock.handle_send_error_with(&raw(libc::ENODEV), |_| panic!("ENODEV skips ifindex"));
    assert_eq!(sock.bound_interface(), None);
}
