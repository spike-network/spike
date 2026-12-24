use super::*;
use std::os::unix::fs::symlink;

fn temp_root(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("spike-{name}-{}", std::process::id()))
}

fn flow(protocol: TransportProtocol, source: &str, destination: &str) -> LookupFlow {
    LookupFlow {
        protocol,
        source: source.parse().unwrap(),
        destination: destination.parse().unwrap(),
    }
}

fn scan_one(proc_root: &Path, flow: LookupFlow) -> ProcessMetadata {
    let mut results = scan_proc(proc_root, &[flow]);
    assert_eq!(results.len(), 1);
    results.remove(0)
}

#[test]
fn prioritizes_a_known_process_without_changing_the_pid_set() {
    let mut pids = vec![7, 42, 9];
    prioritize_pid(&mut pids, 42);
    assert_eq!(pids, vec![42, 7, 9]);

    prioritize_pid(&mut pids, 100);
    assert_eq!(pids, vec![42, 7, 9]);
}

#[test]
fn resolves_ipv4_socket_owner_and_cgroup() {
    let root = temp_root("process-meta");
    let pid = root.join("42");
    std::fs::create_dir_all(root.join("net")).unwrap();
    std::fs::create_dir_all(pid.join("fd")).unwrap();
    std::fs::write(
        root.join("net/tcp"),
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
         0: 0100007F:C001 717100CB:01BB 01 0:0 0:0 0 1000 0 12345\n",
    )
    .unwrap();
    std::fs::write(root.join("net/tcp6"), "header\n").unwrap();
    std::fs::write(
        pid.join("status"),
        "Name:\tmock\nUid:\t1000\t1000\t1000\t1000\n",
    )
    .unwrap();
    std::fs::write(pid.join("comm"), "mock-client\n").unwrap();
    std::fs::write(
        pid.join("cgroup"),
        "0::/system.slice/docker-0123456789abcdef.scope\n",
    )
    .unwrap();
    symlink("socket:[12345]", pid.join("fd/7")).unwrap();
    symlink("/usr/bin/mock-client", pid.join("exe")).unwrap();

    let metadata = scan_one(
        &root,
        flow(
            TransportProtocol::Tcp,
            "127.0.0.1:49153",
            "203.0.113.113:443",
        ),
    );
    assert_eq!(metadata.lookup, "matched");
    assert_eq!(metadata.pid, Some(42));
    assert_eq!(metadata.uid, Some(1000));
    assert_eq!(metadata.name.as_deref(), Some("mock-client"));
    assert_eq!(metadata.path.as_deref(), Some("/usr/bin/mock-client"));
    assert_eq!(
        metadata.cgroup.as_deref(),
        Some("/system.slice/docker-0123456789abcdef.scope")
    );
    assert_eq!(metadata.container.as_deref(), Some("0123456789ab"));
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn udp_wildcard_requires_an_unambiguous_socket() {
    let table = "header\n\
        0: 00000000:C001 00000000:0000 07 0:0 0:0 0 1000 0 10\n\
        1: 00000000:C001 00000000:0000 07 0:0 0:0 0 1000 0 11\n";
    let flows = [flow(
        TransportProtocol::Udp,
        "127.0.0.1:49153",
        "203.0.113.113:53",
    )];
    let mut owners = vec![Vec::new()];
    socket_owners(
        table,
        TransportProtocol::Udp,
        &flows,
        &FlowPorts::new(&flows),
        &mut owners,
    );
    assert_eq!(owners[0].len(), 2);
    assert!(owners[0].iter().all(|owner| owner.score == 1));
}

#[test]
fn socket_owner_uid_does_not_cross_process_boundary() {
    let root = temp_root("process-uid-boundary");
    let pid = root.join("42");
    std::fs::create_dir_all(root.join("net")).unwrap();
    std::fs::create_dir_all(pid.join("fd")).unwrap();
    std::fs::write(
        root.join("net/tcp"),
        "header\n0: 0100007F:C001 717100CB:01BB 01 0:0 0:0 0 1000 0 12345\n",
    )
    .unwrap();
    std::fs::write(root.join("net/tcp6"), "header\n").unwrap();
    std::fs::write(pid.join("status"), "Uid:\t2000\t2000\t2000\t2000\n").unwrap();
    symlink("socket:[12345]", pid.join("fd/7")).unwrap();

    let metadata = scan_one(
        &root,
        flow(
            TransportProtocol::Tcp,
            "127.0.0.1:49153",
            "203.0.113.113:443",
        ),
    );
    assert_eq!(metadata.lookup, "owner_not_found");
    assert_eq!(metadata.uid, Some(1000));
    assert!(metadata.pid.is_none());
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn unreadable_process_fds_report_permission_boundary() {
    use std::os::unix::fs::PermissionsExt;

    let root = temp_root("process-permission-boundary");
    let pid = root.join("42");
    std::fs::create_dir_all(root.join("net")).unwrap();
    std::fs::create_dir_all(pid.join("fd")).unwrap();
    std::fs::write(
        root.join("net/tcp"),
        "header\n0: 0100007F:C001 717100CB:01BB 01 0:0 0:0 0 1000 0 12345\n",
    )
    .unwrap();
    std::fs::write(root.join("net/tcp6"), "header\n").unwrap();
    std::fs::write(pid.join("status"), "Uid:\t1000\t1000\t1000\t1000\n").unwrap();
    std::fs::set_permissions(pid.join("fd"), std::fs::Permissions::from_mode(0o000)).unwrap();

    let metadata = scan_one(
        &root,
        flow(
            TransportProtocol::Tcp,
            "127.0.0.1:49153",
            "203.0.113.113:443",
        ),
    );
    assert_eq!(metadata.lookup, "permission_denied");
    assert!(metadata.pid.is_none());

    std::fs::set_permissions(pid.join("fd"), std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn one_procfs_scan_answers_each_flow_in_order() {
    let root = temp_root("process-batch");
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("net")).unwrap();
    std::fs::write(
        root.join("net/tcp"),
        "header\n\
         0: 0100007F:C001 717100CB:01BB 01 0:0 0:0 0 1000 0 100\n\
         1: 0100007F:C002 717100CB:01BB 01 0:0 0:0 0 1000 0 200\n",
    )
    .unwrap();
    std::fs::write(root.join("net/tcp6"), "header\n").unwrap();
    std::fs::write(
        root.join("net/udp"),
        "header\n0: 0100007F:C001 717100CB:0035 07 0:0 0:0 0 1000 0 300\n",
    )
    .unwrap();
    std::fs::write(root.join("net/udp6"), "header\n").unwrap();
    // Process 42 holds socket 100 twice; 43 and 44 share socket 200.
    for (pid, inodes) in [(42, &[100, 100, 300][..]), (43, &[200]), (44, &[200])] {
        let pid_dir = root.join(pid.to_string());
        std::fs::create_dir_all(pid_dir.join("fd")).unwrap();
        std::fs::write(pid_dir.join("status"), "Uid:\t1000\t1000\t1000\t1000\n").unwrap();
        std::fs::write(pid_dir.join("comm"), format!("client-{pid}\n")).unwrap();
        for (fd, inode) in inodes.iter().enumerate() {
            symlink(
                format!("socket:[{inode}]"),
                pid_dir.join(format!("fd/{fd}")),
            )
            .unwrap();
        }
    }

    let tcp = flow(
        TransportProtocol::Tcp,
        "127.0.0.1:49153",
        "203.0.113.113:443",
    );
    let results = scan_proc(
        &root,
        &[
            tcp,
            flow(
                TransportProtocol::Tcp,
                "127.0.0.1:49154",
                "203.0.113.113:443",
            ),
            flow(
                TransportProtocol::Tcp,
                "127.0.0.1:49155",
                "203.0.113.113:443",
            ),
            flow(
                TransportProtocol::Udp,
                "127.0.0.1:49153",
                "203.0.113.113:53",
            ),
            tcp,
        ],
    );
    let summary = results
        .iter()
        .map(|metadata| (metadata.lookup.as_str(), metadata.pid, metadata.uid))
        .collect::<Vec<_>>();
    assert_eq!(
        summary,
        [
            ("matched", Some(42), Some(1000)),
            ("ambiguous_process", None, Some(1000)),
            ("not_found", None, None),
            ("matched", Some(42), Some(1000)),
            ("matched", Some(42), Some(1000)),
        ]
    );
    assert_eq!(results[0].name.as_deref(), Some("client-42"));
    std::fs::remove_dir_all(root).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn resolves_a_live_socket_from_procfs() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let destination = listener.local_addr().unwrap();
    let stream = std::net::TcpStream::connect(destination).unwrap();
    let source = stream.local_addr().unwrap();
    let _accepted = listener.accept().unwrap();

    let metadata = scan_one(
        Path::new("/proc"),
        LookupFlow {
            protocol: TransportProtocol::Tcp,
            source,
            destination,
        },
    );
    assert_eq!(metadata.lookup, "matched");
    assert_eq!(metadata.pid, Some(std::process::id()));
    assert!(metadata.name.is_some());
    assert!(metadata.path.is_some());
}

#[test]
fn forwarded_and_unsupported_results_are_explicit() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let metadata = runtime.block_on(ProcessMetadataResolver::default().resolve(
        TransportProtocol::Tcp,
        "192.0.2.10:1234".parse().unwrap(),
        "203.0.113.10:443".parse().unwrap(),
        GatewayClientScope::Forwarded,
    ));
    assert_eq!(metadata.lookup, "forwarded");
    assert!(metadata.pid.is_none());
}

#[test]
fn remote_peers_use_forwarded_scope() {
    assert_eq!(
        lookup_scope("192.0.2.10:1234".parse().unwrap()),
        GatewayClientScope::Forwarded
    );
    assert_eq!(
        lookup_scope("127.0.0.1:1234".parse().unwrap()),
        GatewayClientScope::Local
    );
    assert_eq!(
        lookup_scope("[::1]:1234".parse().unwrap()),
        GatewayClientScope::Local
    );
}

#[test]
fn same_host_resolver_skips_remote_clients() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let metadata = runtime.block_on(ProcessMetadataResolver::default().resolve_peer_for_routing(
        true,
        TransportProtocol::Tcp,
        "192.0.2.10:1234".parse().unwrap(),
        "127.0.0.1:1080".parse().unwrap(),
    ));
    assert_eq!(metadata.lookup, "forwarded");
    assert!(metadata.pid.is_none());
}

#[test]
fn parses_darwin_socket_fdinfo_ipv4_tcp() {
    let mut buf = vec![0_u8; SOCKET_FDINFO_SIZE];
    buf[SOI_TYPE..SOI_TYPE + 4].copy_from_slice(&libc::SOCK_STREAM.to_ne_bytes());
    buf[SOI_PROTOCOL..SOI_PROTOCOL + 4].copy_from_slice(&libc::IPPROTO_TCP.to_ne_bytes());
    buf[SOI_FAMILY..SOI_FAMILY + 4].copy_from_slice(&libc::AF_INET.to_ne_bytes());
    buf[SOI_KIND..SOI_KIND + 4].copy_from_slice(&SOCKINFO_TCP.to_ne_bytes());
    store_net_port(&mut buf, SOI_PROTO + INSI_LPORT, 49153);
    store_net_port(&mut buf, SOI_PROTO + INSI_FPORT, 443);
    buf[SOI_PROTO + INSI_VFLAG] = INI_IPV4;
    buf[SOI_PROTO + INSI_LADDR + 12..SOI_PROTO + INSI_LADDR + 16].copy_from_slice(&[127, 0, 0, 1]);
    buf[SOI_PROTO + INSI_FADDR + 12..SOI_PROTO + INSI_FADDR + 16]
        .copy_from_slice(&[203, 0, 113, 113]);

    let (protocol, local, remote) = parse_socket_fdinfo(&buf).unwrap();
    assert_eq!(protocol, TransportProtocol::Tcp);
    assert_eq!(local, "127.0.0.1:49153".parse().unwrap());
    assert_eq!(remote, "203.0.113.113:443".parse().unwrap());

    buf[SOI_TYPE..SOI_TYPE + 4].copy_from_slice(&libc::SOCK_DGRAM.to_ne_bytes());
    assert!(parse_socket_fdinfo(&buf).is_none());
    buf[SOI_PROTOCOL..SOI_PROTOCOL + 4].copy_from_slice(&libc::IPPROTO_UDP.to_ne_bytes());
    assert_eq!(parse_socket_fdinfo(&buf).unwrap().0, TransportProtocol::Udp);
}

#[test]
fn socket_owner_lookup_only_fills_unmatched_flows() {
    let flow = |protocol, source: &str| LookupFlow {
        protocol,
        source: source.parse().unwrap(),
        destination: "198.18.1.4:5223".parse().unwrap(),
    };
    let flows = [
        flow(TransportProtocol::Tcp, "198.18.0.1:63099"),
        flow(TransportProtocol::Tcp, "198.18.0.1:63100"),
        flow(TransportProtocol::Udp, "198.18.0.1:63101"),
    ];
    let mut matches = vec![Vec::new(), vec![(7, 4)], Vec::new()];
    let asked = std::sync::Mutex::new(Vec::new());
    let lookup = |queries: &[SocketOwnerQuery]| {
        asked.lock().unwrap().push(
            queries
                .iter()
                .map(|query| (query.udp, query.source.port()))
                .collect::<Vec<_>>(),
        );
        Ok(queries
            .iter()
            .map(|query| (!query.udp).then_some(581))
            .collect())
    };
    assert!(add_socket_owners(&flows, &mut matches, &lookup));
    assert_eq!(matches, vec![vec![(581, 4)], vec![(7, 4)], Vec::new()]);
    // Every unmatched flow goes to the helper in one call.
    assert_eq!(
        *asked.lock().unwrap(),
        vec![vec![(false, 63099), (true, 63101)]]
    );

    let mut matches = vec![Vec::new(); 3];
    assert!(!add_socket_owners(&flows, &mut matches, &|_| Err(())));
    assert!(matches.iter().all(Vec::is_empty));
    // A short answer cannot be matched to its queries.
    assert!(!add_socket_owners(&flows, &mut matches, &|_| Ok(vec![
        Some(581)
    ])));
    assert!(matches.iter().all(Vec::is_empty));

    let mut matches = vec![vec![(7, 4)]; 3];
    assert!(add_socket_owners(&flows, &mut matches, &|_| unreachable!()));
}

#[cfg(target_os = "macos")]
#[test]
fn other_users_processes_report_permission_denied() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let flows = [LookupFlow {
        protocol: TransportProtocol::Tcp,
        source: "127.0.0.1:9".parse().unwrap(),
        destination: "127.0.0.1:9".parse().unwrap(),
    }];
    let ports = FlowPorts::new(&flows);
    let mut matches = vec![Vec::new()];
    // launchd runs as root.
    assert_eq!(
        process_socket_scores(1, &flows, &ports, &mut matches),
        Err(libc::EPERM)
    );
}

fn store_net_port(buf: &mut [u8], offset: usize, port: u16) {
    let raw = i32::from(u16::to_be(port));
    buf[offset..offset + 4].copy_from_slice(&raw.to_ne_bytes());
}

#[test]
fn linux_origins_follow_parents_up_to_init() {
    let root = temp_root("process-origins");
    let _ = std::fs::remove_dir_all(&root);
    for (pid, comm, stat) in [
        (300, "mock-child", "300 (mock-child) S 200 300 300"),
        (200, "mock app", "200 (mock app) x) S 100 200 200"),
        (100, "mock-shell", "100 (mock-shell) S 1 100 100"),
    ] {
        let dir = root.join(pid.to_string());
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("comm"), format!("{comm}\n")).unwrap();
        std::fs::write(dir.join("stat"), stat).unwrap();
    }
    let origins = linux_process_origins(&root, 300);
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(
        origins
            .iter()
            .map(|origin| origin.name.as_deref())
            .collect::<Vec<_>>(),
        [Some("mock app"), Some("mock-shell")]
    );
}

#[cfg(target_os = "macos")]
#[test]
fn a_launched_child_works_for_this_process() {
    let mut child = std::process::Command::new("/bin/sleep")
        .arg("5")
        .spawn()
        .unwrap();
    let origins = macos_process_origins(child.id());
    let _ = child.kill();
    let _ = child.wait();
    assert!(origins.contains(&std::process::id()), "{origins:?}");
    assert!(!origins.contains(&child.id()));
    assert!(!origins.contains(&1));
    let metadata = macos_process_metadata(std::process::id());
    assert!(
        !metadata
            .origins
            .iter()
            .any(|origin| origin.path == metadata.path)
    );
}

#[cfg(target_os = "macos")]
#[test]
fn resolves_a_live_socket_from_libproc() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let destination = listener.local_addr().unwrap();
    let stream = std::net::TcpStream::connect(destination).unwrap();
    let source = stream.local_addr().unwrap();
    let _accepted = listener.accept().unwrap();

    let mut results = scan_libproc(&[LookupFlow {
        protocol: TransportProtocol::Tcp,
        source,
        destination,
    }]);
    assert_eq!(results.len(), 1);
    let metadata = results.remove(0);
    assert_eq!(metadata.lookup, "matched");
    assert_eq!(metadata.pid, Some(std::process::id()));
    assert!(metadata.name.is_some());
    assert!(metadata.path.is_some());
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn resolves_a_live_same_host_explicit_flow() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let destination = listener.local_addr().unwrap();
    let stream = std::net::TcpStream::connect(destination).unwrap();
    let source = stream.local_addr().unwrap();
    let _accepted = listener.accept().unwrap();

    let runtime = tokio::runtime::Runtime::new().unwrap();
    let metadata = runtime.block_on(ProcessMetadataResolver::default().resolve_peer_for_routing(
        true,
        TransportProtocol::Tcp,
        source,
        destination,
    ));
    assert_eq!(metadata.lookup, "matched");
    assert_eq!(metadata.pid, Some(std::process::id()));
    assert!(metadata.name.is_some());
    assert!(metadata.path.is_some());
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn unobserved_lookup_is_deferred_and_backfills_the_connection() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let destination = listener.local_addr().unwrap();
    let stream = std::net::TcpStream::connect(destination).unwrap();
    let source = stream.local_addr().unwrap();
    let _accepted = listener.accept().unwrap();

    let metadata = ProcessMetadataResolver::default()
        .resolve_peer_for_routing(false, TransportProtocol::Tcp, source, destination)
        .await;
    assert_eq!(metadata.lookup, "pending");

    let log = crate::runtime::stats::ConnectionLog::new(16);
    let connection = log
        .start(
            source.to_string(),
            "example.test".into(),
            443,
            "DIRECT".into(),
            "http",
        )
        .await;
    let recorded = metadata.recorded();
    log.set_process_metadata(connection.id(), recorded.clone())
        .await;
    let mut changes = log.refresh_changes();
    metadata.backfill(&log, connection.id(), &recorded);

    let process = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let (_, live) = log.snapshot_live().await;
            if let Some(process) = live[0].process.clone() {
                break process;
            }
            changes.changed().await.unwrap();
        }
    })
    .await
    .expect("process was not backfilled");
    assert_eq!(process.lookup, "matched");
    assert_eq!(process.pid, Some(std::process::id()));
    assert_eq!(metadata.current().pid, Some(std::process::id()));
    assert!(metadata.recorded().is_some());
}

/// Answer each flow with its client port as the pid.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn port_answers(flows: &[LookupFlow]) -> Vec<ProcessMetadata> {
    flows
        .iter()
        .map(|flow| ProcessMetadata {
            pid: Some(flow.source.port().into()),
            lookup: "matched".into(),
            ..ProcessMetadata::default()
        })
        .collect()
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn spawn_port_lookups(
    queue: &Arc<LookupQueue>,
    ports: std::ops::Range<u16>,
) -> Vec<tokio::task::JoinHandle<ProcessMetadata>> {
    ports
        .map(|port| {
            let queue = Arc::clone(queue);
            let lookup = flow(
                TransportProtocol::Tcp,
                &format!("127.0.0.1:{port}"),
                "203.0.113.113:443",
            );
            tokio::spawn(async move { queue.lookup(lookup).await })
        })
        .collect()
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_scan_answers_every_queued_lookup() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static SCANS: AtomicUsize = AtomicUsize::new(0);
    fn scan(flows: &[LookupFlow]) -> Vec<ProcessMetadata> {
        SCANS.fetch_add(1, Ordering::SeqCst);
        port_answers(flows)
    }

    let queue = Arc::new(LookupQueue::new(scan));
    // With every scanner busy, the lookups queue up for the next scan.
    let scanners = Arc::clone(&queue.scanners)
        .try_acquire_many_owned(PROCESS_LOOKUP_CONCURRENCY as u32)
        .unwrap();
    let lookups = spawn_port_lookups(&queue, 40_000..40_064);
    while queue.waiting().len() < lookups.len() {
        tokio::task::yield_now().await;
    }
    queue.drain(scanners);

    for (port, lookup) in (40_000..).zip(lookups) {
        let metadata = lookup.await.unwrap();
        assert_eq!(
            (metadata.lookup.as_str(), metadata.pid),
            ("matched", Some(port))
        );
    }
    assert_eq!(SCANS.load(Ordering::SeqCst), 1);
    assert_eq!(
        queue.scanners.available_permits(),
        PROCESS_LOOKUP_CONCURRENCY
    );
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_busy_scanner_picks_up_lookups_queued_behind_it() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static SCANS: AtomicUsize = AtomicUsize::new(0);
    static LATCH: ScanLatch = ScanLatch::new();
    fn held_scan(flows: &[LookupFlow]) -> Vec<ProcessMetadata> {
        SCANS.fetch_add(1, Ordering::SeqCst);
        LATCH.wait();
        port_answers(flows)
    }

    // The scan is held on purpose, so the lookup timeout must not race it.
    let queue = Arc::new(LookupQueue::with_timeout(
        held_scan,
        Duration::from_secs(10),
    ));
    // Leave one scanner, then queue lookups while it is mid-scan: none of
    // them can start a scanner, so the busy one has to come back for them.
    let _held = Arc::clone(&queue.scanners)
        .try_acquire_many_owned(PROCESS_LOOKUP_CONCURRENCY as u32 - 1)
        .unwrap();
    let mut lookups = spawn_port_lookups(&queue, 40_000..40_001);
    while SCANS.load(Ordering::SeqCst) == 0 {
        tokio::task::yield_now().await;
    }
    lookups.extend(spawn_port_lookups(&queue, 40_001..40_064));
    while queue.waiting().len() < 63 {
        tokio::task::yield_now().await;
    }
    LATCH.open();

    for (port, lookup) in (40_000..).zip(lookups) {
        let metadata = lookup.await.unwrap();
        assert_eq!(
            (metadata.lookup.as_str(), metadata.pid),
            ("matched", Some(port))
        );
    }
    assert_eq!(SCANS.load(Ordering::SeqCst), 2, "one scan for the backlog");
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn a_full_queue_turns_lookups_away_until_waiters_leave() {
    fn no_scan(_: &[LookupFlow]) -> Vec<ProcessMetadata> {
        unreachable!("every scanner is held by the test")
    }

    let queue = Arc::new(LookupQueue::new(no_scan));
    let _scanners = Arc::clone(&queue.scanners)
        .try_acquire_many_owned(PROCESS_LOOKUP_CONCURRENCY as u32)
        .unwrap();
    let lookup = flow(
        TransportProtocol::Tcp,
        "127.0.0.1:49153",
        "203.0.113.113:443",
    );
    let waiters = (0..MAX_WAITING_LOOKUPS)
        .map(|_| {
            let (taken, scan_started) = oneshot::channel();
            let (reply, answer) = oneshot::channel();
            queue.waiting().push(WaitingLookup {
                flow: lookup,
                taken,
                reply,
            });
            (scan_started, answer)
        })
        .collect::<Vec<_>>();

    let turned_away = queue.lookup(lookup).now_or_never().unwrap();
    assert_eq!(turned_away.lookup, "busy");
    assert_eq!(queue.waiting().len(), MAX_WAITING_LOOKUPS);

    // Lookups that gave up make room for new ones.
    drop(waiters);
    assert!(queue.lookup(lookup).now_or_never().is_none());
    assert_eq!(queue.waiting().len(), 1);
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn one_live_scan_answers_tcp_and_udp_flows() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let tcp_destination = listener.local_addr().unwrap();
    let stream = std::net::TcpStream::connect(tcp_destination).unwrap();
    let _accepted = listener.accept().unwrap();
    let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.connect(peer.local_addr().unwrap()).unwrap();

    let results = scan_local_sockets(&[
        LookupFlow {
            protocol: TransportProtocol::Tcp,
            source: stream.local_addr().unwrap(),
            destination: tcp_destination,
        },
        LookupFlow {
            protocol: TransportProtocol::Udp,
            source: socket.local_addr().unwrap(),
            destination: peer.local_addr().unwrap(),
        },
    ]);
    assert_eq!(results.len(), 2);
    for metadata in results {
        assert_eq!(metadata.lookup, "matched");
        assert_eq!(metadata.pid, Some(std::process::id()));
    }
}

#[tokio::test(start_paused = true)]
async fn local_addresses_are_cached_briefly_and_failures_retry() {
    let cache = LocalAddressCache::new(None);
    let start = tokio::time::Instant::now();
    let loads = std::cell::Cell::new(0);
    let load = |ip: &str| {
        loads.set(loads.get() + 1);
        Some(Arc::from([ip.parse::<IpAddr>().unwrap()]))
    };

    assert!(cached_local_addresses(&cache, start, || None).is_empty());
    let first = cached_local_addresses(&cache, start, || load("192.0.2.1"));
    let cached =
        cached_local_addresses(&cache, start + LOCAL_ADDRESS_TTL / 2, || load("192.0.2.2"));
    assert_eq!(first, cached);
    assert_eq!(loads.get(), 1);

    let refreshed = cached_local_addresses(&cache, start + LOCAL_ADDRESS_TTL, || load("192.0.2.2"));
    assert_eq!(&*refreshed, &["192.0.2.2".parse::<IpAddr>().unwrap()]);
    assert_eq!(loads.get(), 2);
}

#[cfg(unix)]
#[test]
fn linux_process_origins_falls_back_to_exe_filename_when_comm_missing() {
    let root = std::env::temp_dir().join(format!(
        "spike-linux-origins-fallback-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let child = root.join("200");
    let parent = root.join("100");
    std::fs::create_dir_all(&child).unwrap();
    std::fs::create_dir_all(&parent).unwrap();
    std::fs::write(child.join("stat"), "200 (child) S 100 0 0 0 0").unwrap();
    std::fs::write(parent.join("stat"), "100 (parent) S 1 0 0 0 0").unwrap();
    std::fs::write(parent.join("comm"), "   \n").unwrap();
    std::os::unix::fs::symlink("/usr/bin/mock-launcher", parent.join("exe")).unwrap();

    let origins = linux_process_origins(&root, 200);
    assert_eq!(origins.len(), 1);
    assert_eq!(origins[0].name.as_deref(), Some("mock-launcher"));
    assert_eq!(origins[0].path.as_deref(), Some("/usr/bin/mock-launcher"));

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn the_host_attributes_flows_in_order() {
    let flows = [
        flow(
            TransportProtocol::Tcp,
            "198.18.0.1:40001",
            "203.0.113.10:443",
        ),
        flow(
            TransportProtocol::Udp,
            "198.18.0.1:40002",
            "203.0.113.11:53",
        ),
    ];
    set_flow_owner_lookup(None);
    let unknown = scan_host(&flows);
    assert!(
        unknown
            .iter()
            .all(|found| found.lookup == "unsupported_platform")
    );

    set_flow_owner_lookup(Some(Box::new(|queries: &[FlowOwnerQuery]| {
        queries
            .iter()
            .map(|query| {
                (!query.udp).then(|| FlowOwner {
                    uid: Some(10_123),
                    name: Some("mock.app".into()),
                    path: Some(format!(
                        "/data/user/0/mock.app/{}",
                        query.destination.port()
                    )),
                })
            })
            .collect()
    })));
    let found = scan_host(&flows);
    set_flow_owner_lookup(None);
    assert_eq!(found[0].lookup, "host");
    assert_eq!(found[0].uid, Some(10_123));
    assert_eq!(found[0].name.as_deref(), Some("mock.app"));
    assert_eq!(found[0].path.as_deref(), Some("/data/user/0/mock.app/443"));
    assert_eq!(found[1].lookup, "not_found");
    assert_eq!(found[1].name, None);
}
