use super::*;
use std::sync::Arc;

#[test]
fn denied_low_source_port_falls_back_and_second_error_is_preserved() {
    let address: SocketAddr = "127.0.0.1:123".parse().unwrap();
    let mut attempts = Vec::new();
    let result = bind_udp_preferred(address, |address| {
        attempts.push(address);
        if address.port() != 0 {
            return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied).into());
        }
        Ok(address)
    })
    .unwrap();
    assert_eq!(attempts, [address, SocketAddr::new(address.ip(), 0)]);
    assert_eq!(result.port(), 0);
    let error = bind_udp_preferred::<()>(address, |address| {
        Err(std::io::Error::from(if address.port() == 0 {
            std::io::ErrorKind::AddrNotAvailable
        } else {
            std::io::ErrorKind::PermissionDenied
        })
        .into())
    })
    .unwrap_err();
    assert_eq!(
        error.downcast_ref::<std::io::Error>().unwrap().kind(),
        std::io::ErrorKind::AddrNotAvailable
    );
    let mut calls = 0;
    assert!(
        bind_udp_preferred::<()>(SocketAddr::new(address.ip(), 0), |_| {
            calls += 1;
            Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied).into())
        })
        .is_err()
    );
    assert_eq!(calls, 1);
}

#[test]
fn tcp_fast_open_override_preserves_leaf_settings_and_pool_identity() {
    for requested in [false, true] {
        let original = DialOptions::default().with_tcp_settings(requested, Some(0xb8));
        for forced in [false, true] {
            let overridden = original.with_tfo_override(Some(forced));
            assert_eq!(overridden.tfo, requested);
            assert_eq!(overridden.effective_tfo(), forced);
            assert_eq!(overridden.tos, Some(0xb8));
            assert_ne!(overridden.physical_identity(), original.physical_identity());
            assert_eq!(
                overridden.with_tfo_override(None).physical_identity(),
                original.physical_identity()
            );
        }
    }
}

#[cfg(any(target_os = "android", target_os = "linux"))]
#[test]
fn linux_multi_candidate_disables_tfo_while_single_candidate_keeps_it() {
    let opts = DialOptions::default().with_tcp_settings(true, None);
    assert!(effective_candidate_dial_opts(opts, 1).effective_tfo());
    assert!(!effective_candidate_dial_opts(opts, 2).effective_tfo());
}

#[cfg(target_os = "macos")]
#[test]
fn macos_forced_tcp_fast_open_uses_only_the_socket_override() {
    use std::os::fd::AsRawFd;
    for value in [None, Some(false), Some(true)] {
        let opts = DialOptions::default()
            .with_tcp_settings(true, None)
            .with_tfo_override(value);
        let socket = configured_tcp_socket("127.0.0.1:9".parse().unwrap(), opts).unwrap();
        let mut enabled: libc::c_int = 0;
        let mut length = std::mem::size_of_val(&enabled) as libc::socklen_t;
        // SAFETY: the owned descriptor and correctly sized output buffer are live.
        let result = unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_TCP,
                TCP_FASTOPEN_FORCE_ENABLE,
                (&mut enabled as *mut libc::c_int).cast(),
                &mut length,
            )
        };
        assert_eq!(result, 0);
        assert_eq!(enabled, i32::from(value == Some(true)));
    }
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn macos_tcp_fast_open_transfers_first_write_and_server_first_without_duplicates() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    for bind in ["127.0.0.1:0", "[::1]:0"] {
        for (force, blocking) in [
            (None, false),
            (Some(true), false),
            (None, true),
            (Some(true), true),
        ] {
            for server_first in [false, true] {
                let listener = tokio::net::TcpListener::bind(bind).await.unwrap();
                let address = listener.local_addr().unwrap();
                let server = tokio::spawn(async move {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    if server_first {
                        stream.write_all(b"banner").await.unwrap();
                    }
                    let mut request = [0; 7];
                    stream.read_exact(&mut request).await.unwrap();
                    assert_eq!(&request, b"request");
                    stream.write_all(b"reply").await.unwrap();
                    let mut extra = [0; 1];
                    assert_eq!(stream.read(&mut extra).await.unwrap(), 0);
                });
                let client = async {
                    let options = DialOptions::default()
                        .with_tcp_settings(true, None)
                        .with_tfo_override(force);
                    let mut stream = if blocking {
                        connect_tcp_candidate_blocking(address, options).await
                    } else {
                        connect_tcp_candidate(address, options).await
                    }
                    .unwrap();
                    if server_first {
                        let mut banner = [0; 6];
                        stream.read_exact(&mut banner).await.unwrap();
                        assert_eq!(&banner, b"banner");
                    }
                    stream.write_all(b"request").await.unwrap();
                    let mut reply = [0; 5];
                    stream.read_exact(&mut reply).await.unwrap();
                    assert_eq!(&reply, b"reply");
                    assert_eq!(stream.peer_addr().unwrap(), address);
                    stream.shutdown().await.unwrap();
                    server.await.unwrap();
                };
                tokio::time::timeout(Duration::from_secs(2), client)
                    .await
                    .unwrap_or_else(|error| {
                        panic!("{bind} force={force:?} server_first={server_first}: {error}")
                    });
            }
        }
    }
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn macos_tcp_fast_open_retries_a_refused_candidate_before_application_io() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    for (bind, force) in [
        ("127.0.0.1:0", None),
        ("[::1]:0", None),
        ("127.0.0.1:0", Some(true)),
        ("[::1]:0", Some(true)),
        ("127.0.0.1:0", Some(false)),
    ] {
        for read_first in [false, true] {
            let listener = tokio::net::TcpListener::bind(bind).await.unwrap();
            let live = listener.local_addr().unwrap();
            let dead = SocketAddr::new(
                if live.is_ipv4() {
                    Ipv6Addr::LOCALHOST.into()
                } else {
                    Ipv4Addr::LOCALHOST.into()
                },
                live.port(),
            );
            let reservation = tokio::net::TcpListener::bind(dead).await.unwrap();
            drop(reservation);
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                if read_first {
                    stream.write_all(b"banner").await.unwrap();
                }
                let mut request = [0; 7];
                stream.read_exact(&mut request).await.unwrap();
                assert_eq!(&request, b"request");
                stream.write_all(b"reply").await.unwrap();
            });
            let attempt = async {
                let connection = connect_candidates(
                    "proxy.example.test",
                    live.port(),
                    vec![dead, live],
                    DialOptions {
                        ipv6: true,
                        ..Default::default()
                    }
                    .with_tcp_settings(true, None)
                    .with_tfo_override(force),
                )
                .await?;
                assert_eq!(connection.peer_addr().unwrap(), live);
                let counters = Arc::new(crate::PhysicalTrafficCounters::default());
                let mut stream = crate::MeteredStream::new(connection, counters.clone());
                if read_first {
                    let mut banner = [0; 6];
                    stream.read_exact(&mut banner).await?;
                    assert_eq!(&banner, b"banner");
                }
                stream
                    .write_all(b"request")
                    .await
                    .context("first application write")?;
                let mut reply = [0; 5];
                stream
                    .read_exact(&mut reply)
                    .await
                    .context("reply read after accepted write")?;
                assert_eq!(&reply, b"reply");
                assert_eq!(stream.get_ref().peer_addr().unwrap(), live);
                assert_eq!(
                    counters.snapshot(),
                    crate::PhysicalTrafficSnapshot {
                        sent_bytes: 7,
                        received_bytes: if read_first { 11 } else { 5 },
                    }
                );
                Ok::<_, anyhow::Error>(())
            };
            let result = tokio::time::timeout(Duration::from_secs(2), attempt).await;
            if !matches!(result, Ok(Ok(()))) {
                server.abort();
            }
            assert!(
                matches!(result, Ok(Ok(()))),
                "read_first={read_first}: {result:?}"
            );
            server.await.unwrap();
        }
    }
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn macos_multi_address_fast_open_reports_all_refusals_before_writes() {
    let first = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let v4 = first.local_addr().unwrap();
    let v6 = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), v4.port());
    let second = tokio::net::TcpListener::bind(v6).await.unwrap();
    drop((first, second));
    let result = tokio::time::timeout(
        Duration::from_secs(2),
        connect_candidates(
            "proxy.example.test",
            v4.port(),
            vec![v6, v4],
            DialOptions {
                ipv6: true,
                ..Default::default()
            }
            .with_tfo_override(Some(true)),
        ),
    )
    .await
    .unwrap()
    .unwrap_err();
    assert_eq!(
        result.downcast_ref::<std::io::Error>().unwrap().kind(),
        std::io::ErrorKind::ConnectionRefused
    );
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn macos_multi_address_fast_open_does_not_retry_a_selected_peer_on_eof() {
    use tokio::io::AsyncReadExt;
    let first = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let v4 = first.local_addr().unwrap();
    let second = tokio::net::TcpListener::bind((Ipv6Addr::LOCALHOST, v4.port()))
        .await
        .unwrap();
    let v6 = second.local_addr().unwrap();
    let mut client = connect_candidates(
        "proxy.example.test",
        v4.port(),
        vec![v4, v6],
        DialOptions {
            ipv6: true,
            ..Default::default()
        }
        .with_tfo_override(Some(true)),
    )
    .await
    .unwrap();
    let (peer, _) = first.accept().await.unwrap();
    assert_eq!(client.peer_addr().unwrap(), v4);
    drop(peer);
    let mut output = [0];
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), client.read(&mut output))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    assert!(futures_util::poll!(Box::pin(second.accept())).is_pending());
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn macos_tcp_fast_open_refused_connections_report_errors_during_io() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    for bind in ["127.0.0.1:0", "[::1]:0"] {
        for read_first in [false, true] {
            let listener = tokio::net::TcpListener::bind(bind).await.unwrap();
            let address = listener.local_addr().unwrap();
            drop(listener);
            let attempt = async {
                let mut stream = connect_tcp_candidate(
                    address,
                    DialOptions::default().with_tcp_settings(true, None),
                )
                .await?;
                if !read_first {
                    stream.write_all(b"request").await?;
                }
                stream.read_u8().await.map(|_| ())
            };
            let error = tokio::time::timeout(Duration::from_secs(2), attempt)
                .await
                .unwrap()
                .unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::ConnectionRefused);
        }
    }
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn macos_tcp_fast_open_handles_backpressure_cancelled_read_and_metering() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let connection = connect_tcp_candidate(
        address,
        DialOptions::default().with_tcp_settings(true, None),
    )
    .await
    .unwrap();
    socket2::SockRef::from(connection.get_ref())
        .set_send_buffer_size(4096)
        .unwrap();
    let counters = Arc::new(crate::PhysicalTrafficCounters::default());
    let mut stream = crate::MeteredStream::new(connection, counters.clone());
    assert_eq!(stream.write(&[]).await.unwrap(), 0);
    assert_eq!(stream.read(&mut []).await.unwrap(), 0);
    assert!(futures_util::poll!(Box::pin(listener.accept())).is_pending());
    let mut byte = [0];
    let mut read = Box::pin(stream.read(&mut byte));
    assert!(futures_util::poll!(&mut read).is_pending());
    drop(read);
    assert_eq!(
        counters.snapshot(),
        crate::PhysicalTrafficSnapshot::default()
    );
    let (mut peer, _) = listener.accept().await.unwrap();
    let payload = vec![0x5a; 1024 * 1024];
    let (backpressured, wait_backpressure) = tokio::sync::oneshot::channel();
    let exchange = async {
        let client = async {
            let first = stream
                .write_vectored(&[
                    std::io::IoSlice::new(&[]),
                    std::io::IoSlice::new(&payload[..2]),
                    std::io::IoSlice::new(&payload[2..4]),
                ])
                .await
                .unwrap();
            assert!((1..=4).contains(&first));
            {
                // The peer reads nothing yet, so the rest cannot fit in the socket buffers.
                let mut rest = std::pin::pin!(stream.write_all(&payload[first..]));
                assert!(futures_util::poll!(rest.as_mut()).is_pending());
                backpressured.send(()).unwrap();
                rest.await.unwrap();
            }
            stream.shutdown().await.unwrap();
            let mut reply = Vec::new();
            stream.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"reply");
        };
        let server = async {
            wait_backpressure.await.unwrap();
            let mut received = Vec::new();
            peer.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, payload);
            peer.write_all(b"reply").await.unwrap();
            peer.shutdown().await.unwrap();
        };
        tokio::join!(client, server);
    };
    tokio::time::timeout(Duration::from_secs(3), exchange)
        .await
        .unwrap();
    assert_eq!(
        counters.snapshot(),
        crate::PhysicalTrafficSnapshot {
            sent_bytes: payload.len() as u64,
            received_bytes: 5
        }
    );
}

#[test]
fn missing_interface_falls_back_only_when_allowed() {
    let missing = "spike-missing-interface";
    let strict = InterfaceBinding::new(missing, false, false).unwrap();
    let error = bind_udp_socket_std(false, DialOptions::default().with_interface(Some(strict)))
        .unwrap_err();
    assert!(error.to_string().contains(missing));

    let fallback = InterfaceBinding::new(missing, true, false).unwrap();
    bind_udp_socket_std(false, DialOptions::default().with_interface(Some(fallback))).unwrap();
}

#[test]
fn loopback_peers_drop_interface_binding() {
    let binding = InterfaceBinding::new("spike-test0", false, false).unwrap();
    let opts = DialOptions::default().with_interface(Some(binding));
    for peer in ["127.0.0.1", "127.8.9.10", "::1", "::ffff:127.0.0.1"] {
        assert_eq!(
            opts.for_peer(peer.parse().unwrap()).interface,
            None,
            "{peer}"
        );
    }
    for peer in ["192.0.2.1", "2001:db8::1"] {
        assert_eq!(
            opts.for_peer(peer.parse().unwrap()).interface,
            Some(binding),
            "{peer}"
        );
    }
}

/// First non-loopback interface reported by the OS, if any.
#[cfg(target_os = "macos")]
fn physical_interface() -> Option<InterfaceBinding> {
    // SAFETY: `if_nameindex` returns a list terminated by a zero entry,
    // which stays valid until the matching `if_freenameindex`.
    unsafe {
        let list = libc::if_nameindex();
        if list.is_null() {
            return None;
        }
        let mut entry = list;
        let mut found = None;
        while (*entry).if_index != 0 {
            let name = std::ffi::CStr::from_ptr((*entry).if_name).to_string_lossy();
            if !name.starts_with("lo") {
                found = InterfaceBinding::new(&name, false, false).ok();
                break;
            }
            entry = entry.add(1);
        }
        libc::if_freenameindex(list);
        found
    }
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn interface_bound_sockets_still_reach_loopback() {
    let Some(binding) = physical_interface() else {
        return;
    };
    let opts = DialOptions::default().with_interface(Some(binding));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    connect_candidates("localhost", target.port(), vec![target], opts)
        .await
        .unwrap();

    let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = receiver.local_addr().unwrap();
    let sender = bind_udp_socket(false, opts.for_peer(target.ip())).unwrap();
    sender.send_to(b"ping", target).await.unwrap();
    let mut buf = [0_u8; 4];
    let (len, _) = receiver.recv_from(&mut buf).await.unwrap();
    assert_eq!(&buf[..len], b"ping");
}

#[cfg(any(
    target_os = "android",
    target_os = "dragonfly",
    target_os = "freebsd",
    target_os = "fuchsia",
    target_os = "linux",
    target_os = "macos",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "cygwin",
    target_os = "illumos"
))]
#[test]
fn udp_socket_applies_tos() {
    let socket = bind_udp_socket_std(
        false,
        DialOptions::default().with_socket_settings(false, Some(0xb8)),
    )
    .unwrap();
    assert_eq!(socket2::SockRef::from(&socket).tos_v4().unwrap(), 0xb8);
}

#[test]
fn ipv6_udp_bind_sets_only_v6_and_coexists_with_ipv4_on_same_port() {
    let v4 = bind_udp_socket_std(false, DialOptions::default()).unwrap();
    let port = v4.local_addr().unwrap().port();
    let v6 = match bind_udp_socket_std_at(
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port),
        DialOptions::default(),
    ) {
        Ok(socket) => socket,
        Err(_) => {
            // Host may not have IPv6 enabled; test wildcard ephemeral bind if supported.
            let Ok(ephemeral) = bind_udp_socket_std(true, DialOptions::default()) else {
                return;
            };
            assert!(socket2::SockRef::from(&ephemeral).only_v6().unwrap());
            return;
        }
    };
    assert!(socket2::SockRef::from(&v6).only_v6().unwrap());
    assert_eq!(v6.local_addr().unwrap().port(), port);
}

#[test]
fn ip_version_filters_and_orders_candidates() {
    let v4: SocketAddr = "192.0.2.1:443".parse().unwrap();
    let v6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
    let candidates = [v4, v6];

    assert_eq!(
        order_dial_candidates(
            candidates
                .into_iter()
                .filter(|address| IpVersion::PreferV6.allows(address.ip(), false)),
            IpVersion::PreferV6,
        ),
        vec![v6, v4]
    );
    assert_eq!(
        order_dial_candidates(
            candidates
                .into_iter()
                .filter(|address| IpVersion::V4Only.allows(address.ip(), true)),
            IpVersion::V4Only,
        ),
        vec![v4]
    );
    assert_eq!(
        order_dial_candidates(
            candidates
                .into_iter()
                .filter(|address| IpVersion::V6Only.allows(address.ip(), false)),
            IpVersion::V6Only,
        ),
        vec![v6]
    );
}

#[cfg(target_os = "macos")]
#[test]
fn macos_blocking_connect_retry_is_limited_to_local_routes() {
    let unreachable = std::io::Error::from_raw_os_error(libc::EHOSTUNREACH);
    let refused = std::io::Error::from_raw_os_error(libc::ECONNREFUSED);

    assert!(should_retry_macos_blocking_connect(
        "10.0.0.1:443".parse().unwrap(),
        &unreachable
    ));
    assert!(should_retry_macos_blocking_connect(
        "[fd00::1]:443".parse().unwrap(),
        &unreachable
    ));
    assert!(!should_retry_macos_blocking_connect(
        "203.0.113.1:443".parse().unwrap(),
        &unreachable
    ));
    assert!(!should_retry_macos_blocking_connect(
        "10.0.0.1:443".parse().unwrap(),
        &refused
    ));
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn macos_blocking_connect_fallback_preserves_tokio_stream() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let accept = tokio::spawn(async move { listener.accept().await.unwrap() });

    let stream = connect_tcp_candidate_blocking(
        address,
        DialOptions {
            timeout: Duration::from_secs(1),
            ..DialOptions::default()
        },
    )
    .await
    .unwrap();

    assert_eq!(stream.peer_addr().unwrap(), address);
    accept.await.unwrap();
}

#[cfg(target_os = "macos")]
#[test]
fn macos_tcp_socket_applies_explicit_ecn_and_leaves_auto_alone() {
    use std::os::fd::AsRawFd;
    fn ecn(mode: EcnMode) -> (libc::c_int, libc::c_int) {
        let socket = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )
        .unwrap();
        let read = |socket: &socket2::Socket| {
            let mut enabled: libc::c_int = -1;
            let mut length = std::mem::size_of_val(&enabled) as libc::socklen_t;
            // SAFETY: the socket descriptor and output pointers remain
            // valid for the call and `length` describes the destination.
            let result = unsafe {
                libc::getsockopt(
                    socket.as_raw_fd(),
                    libc::IPPROTO_TCP,
                    TCP_ENABLE_ECN,
                    (&mut enabled as *mut libc::c_int).cast(),
                    &mut length,
                )
            };
            assert_eq!(result, 0);
            enabled
        };
        let before = read(&socket);
        apply_tcp_socket_settings(&socket, false, DialOptions::default().with_ecn(mode)).unwrap();
        (before, read(&socket))
    }

    let (default, auto) = ecn(EcnMode::Auto);
    assert_eq!(auto, default);
    assert_eq!(ecn(EcnMode::On).1, 1);
    assert_eq!(ecn(EcnMode::Off).1, 0);
}

#[cfg(target_os = "linux")]
#[test]
fn linux_tcp_socket_applies_tfo_and_tos() {
    let socket = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )
    .unwrap();
    let opts = DialOptions::default().with_tcp_settings(true, Some(0xb8));
    apply_tcp_socket_settings(&socket, false, opts).unwrap();
    assert_eq!(socket.tos_v4().unwrap(), 0xb8);

    use std::os::fd::AsRawFd;
    let mut enabled: libc::c_int = 0;
    let mut length = std::mem::size_of_val(&enabled) as libc::socklen_t;
    // SAFETY: the socket descriptor and output pointers remain valid for
    // the call and `length` describes the exact destination buffer.
    let result = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_FASTOPEN_CONNECT,
            (&mut enabled as *mut libc::c_int).cast(),
            &mut length,
        )
    };
    assert_eq!(result, 0);
    assert_eq!(enabled, 1);
}

struct AttemptDrop(Arc<std::sync::atomic::AtomicUsize>);

impl Drop for AttemptDrop {
    fn drop(&mut self) {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

#[test]
fn candidates_preserve_resolver_preference_and_alternate_families() {
    let addresses = interleave_address_families(vec![
        "[2001:db8::1]:443".parse().unwrap(),
        "[2001:db8::2]:443".parse().unwrap(),
        "192.0.2.1:443".parse().unwrap(),
        "192.0.2.2:443".parse().unwrap(),
        "[2001:db8::1]:443".parse().unwrap(),
    ]);

    assert_eq!(
        addresses,
        vec![
            "[2001:db8::1]:443".parse().unwrap(),
            "192.0.2.1:443".parse().unwrap(),
            "[2001:db8::2]:443".parse().unwrap(),
            "192.0.2.2:443".parse().unwrap(),
        ]
    );
}

#[test]
fn family_ordering_dedups_caps_and_drains_the_longer_family() {
    let ip = |text: &str| text.parse::<std::net::IpAddr>().unwrap();
    let order = |values: &[&str], family: usize, total: usize| {
        interleave_families_limited(values.iter().map(|v| ip(v)), |a| a.is_ipv6(), family, total)
    };
    assert_eq!(
        order(&["192.0.2.1", "192.0.2.1", "192.0.2.2", "192.0.2.3"], 32, 2),
        [ip("192.0.2.1"), ip("192.0.2.2")]
    );
    assert_eq!(
        order(
            &["192.0.2.1", "2001:db8::1", "192.0.2.2", "192.0.2.3"],
            32,
            32
        ),
        [
            ip("192.0.2.1"),
            ip("2001:db8::1"),
            ip("192.0.2.2"),
            ip("192.0.2.3")
        ]
    );
    assert_eq!(
        order(&["2001:db8::1", "2001:db8::2"], 1, 32),
        [ip("2001:db8::1")]
    );
    assert!(order(&[], 32, 32).is_empty());
    assert!(order(&["192.0.2.1"], 0, 32).is_empty());
}

#[tokio::test]
async fn candidate_race_never_starts_more_than_the_limit() {
    let candidates = (1..=64)
        .map(|suffix| SocketAddr::new(std::net::Ipv4Addr::new(192, 0, 2, suffix).into(), 443))
        .collect();
    let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let attempt_count = Arc::clone(&attempts);

    let error = race_candidates(candidates, None, move |address| {
        attempt_count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        async move {
            (
                address,
                Err::<SocketAddr, _>(std::io::Error::new(
                    std::io::ErrorKind::ConnectionRefused,
                    "simulated refusal",
                )),
            )
        }
    })
    .await
    .unwrap_err();

    assert_eq!(error.kind(), std::io::ErrorKind::ConnectionRefused);
    assert_eq!(
        attempts.load(std::sync::atomic::Ordering::SeqCst),
        MAX_TCP_DIAL_CANDIDATES
    );
}

#[tokio::test(start_paused = true)]
async fn stalled_first_family_does_not_block_the_other_family() {
    let slow = "[2001:db8::1]:443".parse().unwrap();
    let fast = "192.0.2.1:443".parse().unwrap();
    let started = tokio::time::Instant::now();
    let slow_drops = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let attempt_drops = Arc::clone(&slow_drops);

    let winner = tokio::time::timeout(
        Duration::from_secs(1),
        race_candidates(vec![slow, fast], None, move |address| {
            let attempt_drops = Arc::clone(&attempt_drops);
            async move {
                let _drop = (address == slow).then(|| AttemptDrop(attempt_drops));
                if address == slow {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    (
                        address,
                        Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "simulated stalled address",
                        )),
                    )
                } else {
                    (address, Ok(address))
                }
            }
        }),
    )
    .await
    .expect("alternate family should start before the first attempt times out")
    .unwrap();

    assert_eq!(winner, fast);
    assert!(started.elapsed() >= HAPPY_EYEBALLS_DELAY);
    assert_eq!(
        slow_drops.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "returning the winner must drop the stalled connection future"
    );
}

#[tokio::test(start_paused = true)]
async fn preferred_family_waits_three_seconds_before_alternate() {
    let preferred = "192.0.2.1:443".parse().unwrap();
    let alternate = "[2001:db8::1]:443".parse().unwrap();
    let attempts = Arc::new(std::sync::Mutex::new(Vec::new()));
    let recorded = Arc::clone(&attempts);
    let dial = tokio::spawn(async move {
        race_candidates(
            vec![preferred, alternate],
            Some(PREFERRED_FAMILY_FALLBACK_DELAY),
            move |address| {
                recorded.lock().unwrap().push(address);
                async move {
                    if address == preferred {
                        std::future::pending::<()>().await;
                    }
                    (address, Ok(address))
                }
            },
        )
        .await
    });
    tokio::task::yield_now().await;
    assert_eq!(attempts.lock().unwrap().as_slice(), &[preferred]);
    tokio::time::advance(Duration::from_millis(2_999)).await;
    tokio::task::yield_now().await;
    assert_eq!(attempts.lock().unwrap().as_slice(), &[preferred]);
    tokio::time::advance(Duration::from_millis(1)).await;
    assert_eq!(dial.await.unwrap().unwrap(), alternate);
}

#[tokio::test(start_paused = true)]
async fn alternate_family_candidates_stagger_by_happy_eyeballs_delay_after_fallback() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let preferred: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let alt1: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let alt2: SocketAddr = "[2001:db8::2]:443".parse().unwrap();
        let attempts = Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = Arc::clone(&attempts);
        let dial = tokio::spawn(async move {
            race_candidates(
                vec![preferred, alt1, alt2],
                Some(PREFERRED_FAMILY_FALLBACK_DELAY),
                move |address| {
                    recorded.lock().unwrap().push(address);
                    async move {
                        if address != alt2 {
                            std::future::pending::<()>().await;
                        }
                        (address, Ok(address))
                    }
                },
            )
            .await
        });
        tokio::task::yield_now().await;
        assert_eq!(attempts.lock().unwrap().as_slice(), &[preferred]);

        // After 3s, first alternate starts, but second alternate must stagger by 250ms.
        tokio::time::advance(PREFERRED_FAMILY_FALLBACK_DELAY).await;
        tokio::task::yield_now().await;
        assert_eq!(attempts.lock().unwrap().as_slice(), &[preferred, alt1]);

        tokio::time::advance(Duration::from_millis(249)).await;
        tokio::task::yield_now().await;
        assert_eq!(attempts.lock().unwrap().as_slice(), &[preferred, alt1]);

        tokio::time::advance(Duration::from_millis(1)).await;
        assert_eq!(dial.await.unwrap().unwrap(), alt2);
        assert_eq!(
            attempts.lock().unwrap().as_slice(),
            &[preferred, alt1, alt2]
        );
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn preferred_family_failure_enters_alternate_without_three_second_stall() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let preferred: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let alt1: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let alt2: SocketAddr = "[2001:db8::2]:443".parse().unwrap();
        let attempts = Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = Arc::clone(&attempts);
        let dial = tokio::spawn(async move {
            race_candidates(
                vec![preferred, alt1, alt2],
                Some(PREFERRED_FAMILY_FALLBACK_DELAY),
                move |address| {
                    recorded.lock().unwrap().push(address);
                    async move {
                        if address == preferred {
                            return (
                                address,
                                Err(std::io::Error::new(
                                    std::io::ErrorKind::ConnectionRefused,
                                    "simulated refusal",
                                )),
                            );
                        }
                        if address == alt1 {
                            std::future::pending::<()>().await;
                        }
                        (address, Ok(address))
                    }
                },
            )
            .await
        });
        // Preferred fails immediately -> alt1 starts right away.
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;
        assert_eq!(attempts.lock().unwrap().as_slice(), &[preferred, alt1]);

        // alt2 must start after 250ms, not wait 3 seconds.
        tokio::time::advance(Duration::from_millis(249)).await;
        tokio::task::yield_now().await;
        assert_eq!(attempts.lock().unwrap().as_slice(), &[preferred, alt1]);

        tokio::time::advance(Duration::from_millis(1)).await;
        assert_eq!(dial.await.unwrap().unwrap(), alt2);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn outer_deadline_drops_pending_connection_attempts() {
    let address = "192.0.2.1:443".parse().unwrap();
    let drops = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let attempt_drops = Arc::clone(&drops);

    let result = tokio::time::timeout(
        Duration::from_millis(10),
        race_candidates(vec![address], None, move |address| {
            let attempt_drops = Arc::clone(&attempt_drops);
            async move {
                let _drop = AttemptDrop(attempt_drops);
                std::future::pending::<()>().await;
                (address, Ok(address))
            }
        }),
    )
    .await;

    assert!(result.is_err());
    assert_eq!(drops.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[test]
fn outbound_tcp_socket_enables_best_effort_keepalive() {
    let socket =
        configured_tcp_socket("192.0.2.1:443".parse().unwrap(), DialOptions::default()).unwrap();
    assert!(socket.keepalive().unwrap());
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        assert_eq!(socket.tcp_keepalive_time().unwrap(), TCP_KEEPALIVE_IDLE);
        assert_eq!(
            socket.tcp_keepalive_interval().unwrap(),
            TCP_KEEPALIVE_INTERVAL
        );
    }
}

#[test]
fn outbound_udp_socket_enlarges_buffers_and_ignores_resize_errors() {
    let socket = bind_udp_socket_std(false, DialOptions::default()).unwrap();
    let sock_ref = socket2::SockRef::from(&socket);
    assert!(sock_ref.recv_buffer_size().unwrap() > 0);
    assert!(sock_ref.send_buffer_size().unwrap() > 0);

    // Fallback from 4 MiB to 2 MiB when the first attempt fails.
    let mut attempts = Vec::new();
    enlarge_socket_buffer(
        Ok(65_536),
        |size| {
            attempts.push(size);
            if size == UDP_SOCKET_BUFFER_SIZE {
                Err(std::io::Error::from(std::io::ErrorKind::InvalidInput))
            } else {
                Ok(())
            }
        },
        "SO_RCVBUF",
    );
    assert_eq!(
        attempts,
        [UDP_SOCKET_BUFFER_SIZE, UDP_SOCKET_BUFFER_FALLBACK]
    );

    // Never shrink a buffer already at or above the target.
    let mut called = false;
    enlarge_socket_buffer(
        Ok(UDP_SOCKET_BUFFER_SIZE),
        |_| {
            called = true;
            Ok(())
        },
        "SO_SNDBUF",
    );
    assert!(!called);

    // Ignore OS errors gracefully when all targets fail.
    let mut failed_attempts = Vec::new();
    enlarge_socket_buffer(
        Ok(32_768),
        |size| {
            failed_attempts.push(size);
            Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
        },
        "SO_RCVBUF",
    );
    assert_eq!(
        failed_attempts,
        [UDP_SOCKET_BUFFER_SIZE, UDP_SOCKET_BUFFER_FALLBACK]
    );
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn macos_tcp_fast_open_clears_state_and_forwards_vectored_writes_after_connect() {
    use std::io::IoSlice;
    use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};

    tokio::time::timeout(Duration::from_secs(5), async {
        // Case 1a: single-candidate TFO clears fast_open on poll_write once connected,
        // even before any read occurs.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut peer, _) = listener.accept().await.unwrap();
            let mut first = [0; 5];
            peer.read_exact(&mut first).await.unwrap();
            assert_eq!(&first, b"hello");
            let _ = accepted_tx.send(());
            let mut rest = Vec::new();
            peer.read_to_end(&mut rest).await.unwrap();
            assert_eq!(rest, b"!vec-one|vec-two");
        });

        let mut connection = connect_tcp_candidate(
            address,
            DialOptions::default().with_tcp_settings(true, None),
        )
        .await
        .unwrap();
        assert!(!connection.is_write_vectored());
        connection.write_all(b"hello").await.unwrap();
        accepted_rx.await.unwrap();
        connection.write_all(b"!").await.unwrap();
        assert_eq!(
            connection.is_write_vectored(),
            connection.get_ref().is_write_vectored()
        );
        assert!(connection.is_write_vectored());

        let mut remaining = b"vec-one|vec-two".as_slice();
        let slices = [IoSlice::new(&remaining[..8]), IoSlice::new(&remaining[8..])];
        let written = connection.write_vectored(&slices).await.unwrap();
        assert!(written > 0);
        remaining = &remaining[written..];
        if !remaining.is_empty() {
            connection.write_all(remaining).await.unwrap();
        }
        connection.shutdown().await.unwrap();
        server.await.unwrap();

        // Case 1b: server-first read clears fast_open before any write.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut peer, _) = listener.accept().await.unwrap();
            peer.write_all(b"banner").await.unwrap();
            let mut rest = Vec::new();
            peer.read_to_end(&mut rest).await.unwrap();
            assert_eq!(rest, b"ab");
        });
        let mut connection = connect_tcp_candidate(
            address,
            DialOptions::default().with_tcp_settings(true, None),
        )
        .await
        .unwrap();
        assert!(!connection.is_write_vectored());
        let mut banner = [0; 6];
        connection.read_exact(&mut banner).await.unwrap();
        assert_eq!(&banner, b"banner");
        assert!(connection.is_write_vectored());
        let written = connection
            .write_vectored(&[IoSlice::new(b"a"), IoSlice::new(b"b")])
            .await
            .unwrap();
        assert!(written > 0);
        if written < 2 {
            connection.write_all(&b"ab"[written..]).await.unwrap();
        }
        connection.shutdown().await.unwrap();
        server.await.unwrap();

        // Case 2: multi-candidate TFO clears fast_open via confirm_connected before first write.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live = listener.local_addr().unwrap();
        let dead = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), live.port());
        let reservation = tokio::net::TcpListener::bind(dead).await.unwrap();
        drop(reservation);
        let server = tokio::spawn(async move {
            let (mut peer, _) = listener.accept().await.unwrap();
            let mut received = Vec::new();
            peer.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, b"part1part2");
        });
        let mut connection = connect_candidates(
            "loopback.example.test",
            live.port(),
            vec![dead, live],
            DialOptions {
                ipv6: true,
                ..DialOptions::default()
            }
            .with_tcp_settings(true, None),
        )
        .await
        .unwrap();
        assert!(connection.is_write_vectored());
        let mut remaining = b"part1part2".as_slice();
        let written = connection
            .write_vectored(&[IoSlice::new(&remaining[..5]), IoSlice::new(&remaining[5..])])
            .await
            .unwrap();
        assert!(written > 0);
        remaining = &remaining[written..];
        if !remaining.is_empty() {
            connection.write_all(remaining).await.unwrap();
        }
        connection.shutdown().await.unwrap();
        server.await.unwrap();
    })
    .await
    .unwrap();
}
