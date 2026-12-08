use super::*;
use crate::runtime::group::policy_identity_key;
use std::cell::Cell;

fn route_state() -> TransparentUdpRouteState {
    TransparentUdpRouteState {
        identity: TransparentUdpRouteIdentity {
            revision: 7,
            policy: "G".into(),
            leaf_name: "DIRECT".into(),
            leaf_generation: 3,
            smart_group: None,
            smart_target_host: None,
        },
        root_generation: 11,
        group_choices: Vec::new(),
        host: "example.com".into(),
        protocol: "UDP",
        resolved_at: Instant::now(),
    }
}

#[test]
fn route_reuses_leaf_until_revision_or_generation_changes() {
    let mut route = route_state();
    assert!(route.is_fresh(7, 11));
    assert!(route.leaf_is_current(7, "G", 11));

    route.resolved_at = Instant::now() - UDP_ROUTE_CACHE_TTL;
    assert!(!route.is_fresh(7, 11));
    assert!(
        route.leaf_is_current(7, "G", 11),
        "rule TTL must not advance a sticky group cursor"
    );
    assert!(!route.leaf_is_current(8, "G", 11));
    assert!(!route.leaf_is_current(7, "G", 12));
    assert!(!route.leaf_is_current(7, "Other", 11));

    let mut changed_root = route_state();
    changed_root.root_generation = 12;
    assert!(route.same_transport(&changed_root));

    let mut changed_leaf = route_state();
    changed_leaf.identity.leaf_generation = 4;
    assert!(!route.same_transport(&changed_leaf));

    let mut changed_smart_context = route_state();
    changed_smart_context.identity.smart_group = Some("Adaptive".into());
    changed_smart_context.identity.smart_target_host = Some("example.com".into());
    assert!(!route.same_transport(&changed_smart_context));

    let mut mixed_case = route_state();
    mixed_case.identity.policy = policy_identity_key("MixedCaseGroup");
    assert_ne!(
        policy_identity_key("mIXEDcASEgROUP"),
        mixed_case.identity.policy
    );
    assert!(mixed_case.leaf_is_current(7, "MixedCaseGroup", 11));
    assert!(!mixed_case.leaf_is_current(7, "MIXEDCASEGROUP", 11));
}

#[derive(Debug)]
struct TestSession {
    closed: bool,
}

#[test]
fn active_flow_packets_only_probe_the_current_session() {
    const OTHER_SESSIONS: usize = 1_024;
    const PACKETS: usize = 64;

    let active_flow = 0_u32;
    let mut sessions = HashMap::from([(active_flow, TestSession { closed: false })]);
    sessions.extend((1..=OTHER_SESSIONS as u32).map(|flow| {
        (
            flow,
            TestSession {
                closed: flow % 2 == 0,
            },
        )
    }));
    let probes = Cell::new(0);

    for _ in 0..PACKETS {
        assert!(!retire_closed_flow(
            &mut sessions,
            &active_flow,
            |session| {
                probes.set(probes.get() + 1);
                session.closed
            },
            |_| panic!("active session must not be retired"),
        ));
    }

    assert_eq!(probes.get(), PACKETS);
    assert_eq!(sessions.len(), OTHER_SESSIONS + 1);
}

#[test]
fn new_flow_prune_retires_all_closed_sessions() {
    let mut sessions = HashMap::from([
        (1_u32, TestSession { closed: true }),
        (2, TestSession { closed: false }),
        (3, TestSession { closed: true }),
    ]);
    let probes = Cell::new(0);
    let retired = Cell::new(0);

    prune_closed_sessions(
        &mut sessions,
        |session| {
            probes.set(probes.get() + 1);
            session.closed
        },
        |_| retired.set(retired.get() + 1),
    );

    assert_eq!(probes.get(), 3);
    assert_eq!(retired.get(), 2);
    assert_eq!(sessions.len(), 1);
    assert!(sessions.contains_key(&2));
}

#[test]
fn pending_flow_queue_is_bounded() {
    let mut flow = PendingFlow::new();
    for _ in 0..PENDING_QUEUE_MAX {
        flow.queue(vec![0_u8; 8]).unwrap();
    }
    assert!(flow.queue(vec![0_u8; 8]).is_err());
    assert_eq!(flow.queued.len(), PENDING_QUEUE_MAX);
}

#[test]
fn pending_flow_and_task_counts_share_a_global_limit() {
    assert!(ensure_establish_capacity(MAX_PENDING_FLOWS - 1, MAX_PENDING_FLOWS - 1).is_ok());
    assert!(ensure_establish_capacity(MAX_PENDING_FLOWS, 0).is_err());
    assert!(ensure_establish_capacity(0, MAX_PENDING_FLOWS).is_err());
}

#[tokio::test]
async fn pending_flow_operations_have_a_deadline() {
    let outcome = operation_with_timeout(
        Duration::from_millis(1),
        std::future::pending::<Result<()>>(),
    )
    .await;
    assert!(outcome.unwrap_err().to_string().contains("timed out"));
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod process_lookup {
    use super::*;
    use crate::runtime::capture::gateway::GatewayClientScope;
    use crate::runtime::process::{LookupFlow, ProcessMetadata, ProcessMetadataResolver};
    use crate::runtime::snapshot::{RuntimeStores, load_snapshot};
    use std::sync::atomic::{AtomicBool, Ordering};

    static SCAN_RELEASED: AtomicBool = AtomicBool::new(false);

    fn immediate_scan(flows: &[LookupFlow]) -> Vec<ProcessMetadata> {
        let app = ProcessMetadata {
            pid: Some(4242),
            name: Some("scripted-app".into()),
            lookup: "matched".into(),
            ..ProcessMetadata::default()
        };
        vec![app; flows.len()]
    }

    /// Holds the scan until the test releases it, as a slow socket table would.
    fn gated_scan(flows: &[LookupFlow]) -> Vec<ProcessMetadata> {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !SCAN_RELEASED.load(Ordering::Acquire) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        immediate_scan(flows)
    }

    struct ScriptedRuntime {
        root: std::path::PathBuf,
        stores: RuntimeStores,
        snapshot: Arc<crate::runtime::snapshot::RuntimeSnapshot>,
    }

    impl ScriptedRuntime {
        async fn new(rules: &str, scan: fn(&[LookupFlow]) -> Vec<ProcessMetadata>) -> Self {
            let root = std::env::temp_dir()
                .join(format!("spike-udp-establish-{:x}", rand::random::<u64>()));
            std::fs::create_dir_all(&root).unwrap();
            let profile = root.join("profile.conf");
            std::fs::write(&profile, rules).unwrap();
            let directories = crate::runtime::RuntimeDirectories {
                cache_dir: root.join("cache"),
                state_dir: root.join("state"),
                runtime_dir: root.join("run"),
            };
            directories.prepare().unwrap();
            let stores = RuntimeStores::open(&profile, &directories.state_dir).await;
            let mut snapshot = load_snapshot(
                &profile,
                Vec::new(),
                &stores,
                &directories,
                crate::runtime::snapshot::StartupSnapshotOptions::new(
                    &Default::default(),
                    &crate::runtime::listen::ListenerSecurityConfig::new(Default::default(), false),
                    &crate::runtime::stats::RuntimeMetrics::new(),
                ),
            )
            .await
            .unwrap();
            Arc::get_mut(&mut snapshot)
                .expect("snapshot is not shared yet")
                .process_metadata = Arc::new(ProcessMetadataResolver::scripted(
                scan,
                Duration::from_secs(30),
            ));
            Self {
                root,
                stores,
                snapshot,
            }
        }

        async fn establish(&self, conn_log: &Arc<ConnectionLog>) -> EstablishOutcome {
            let (sink, _written) = TunPacketSink::for_test(1500);
            let establish = establish_session(
                TransparentUdpCapture::Tun(sink),
                TransparentUdpFlow {
                    source: "127.0.0.1:40000".parse().unwrap(),
                    destination: "192.0.2.1:9".parse().unwrap(),
                },
                EstablishContext {
                    snapshot: Arc::clone(&self.snapshot)
                        as Arc<dyn crate::runtime::capture::CaptureSnapshot>,
                    conn_log: Arc::clone(conn_log),
                    semaphore: Arc::new(Semaphore::new(1)),
                    idle_timeout: Duration::from_secs(30),
                    client_scope: GatewayClientScope::Local,
                },
                EstablishRequest {
                    protocol: "UDP",
                    previous: None,
                    first_payload: b"ping".to_vec(),
                    quic_sni: None,
                    ingress_interface: 0,
                },
            );
            tokio::time::timeout(Duration::from_secs(5), establish)
                .await
                .expect("establishing waited for the process scan")
                .unwrap()
        }

        async fn close(self) {
            self.stores.fake_ip.prepare_retirement().await.commit();
            std::fs::remove_dir_all(self.root).unwrap();
        }
    }

    #[tokio::test]
    async fn transparent_udp_records_first_packet_protocol_across_route_refresh() {
        let runtime = ScriptedRuntime::new(
            "[Rule]\nPROTOCOL,STUN,DIRECT\nPROTOCOL,QUIC,DIRECT\nFINAL,DIRECT\n",
            immediate_scan,
        )
        .await;
        let conn_log = ConnectionLog::new(16);
        let semaphore = Arc::new(Semaphore::new(4));
        let (sink, _written) = TunPacketSink::for_test(1500);
        let mut table = TransparentUdpSessionTable::new(TransparentUdpCapture::Tun(sink));
        let mut stun = vec![0; 20];
        stun[1] = 1;
        stun[4..8].copy_from_slice(&[0x21, 0x12, 0xa4, 0x42]);
        let packets = [stun, vec![0xc0, 0, 0, 0, 1, 0, 0], b"ordinary".to_vec()];
        let targets = (0..3)
            .map(|_| std::net::UdpSocket::bind("127.0.0.1:0").unwrap())
            .collect::<Vec<_>>();
        for (index, payload) in packets.into_iter().enumerate() {
            let flow = TransparentUdpFlow {
                source: "127.0.0.1:40000".parse().unwrap(),
                destination: targets[index].local_addr().unwrap(),
            };
            for payload in [payload, b"later ordinary packet".to_vec()] {
                table
                    .handle_datagram(
                        flow,
                        payload,
                        crate::runtime::capture::udp_session_table::UdpDatagramContext {
                            snapshot: Arc::clone(&runtime.snapshot) as Arc<dyn CaptureSnapshot>,
                            conn_log: &conn_log,
                            semaphore: &semaphore,
                            idle_timeout: Duration::from_secs(30),
                            client_scope: GatewayClientScope::Local,
                        },
                    )
                    .unwrap();
                let (completed, outcome) =
                    tokio::time::timeout(Duration::from_secs(5), table.establishing.join_next())
                        .await
                        .unwrap()
                        .unwrap()
                        .unwrap();
                assert!(outcome.is_ok(), "{}", outcome.err().unwrap());
                table.apply_establish_outcome(completed, outcome);
                let (_, live) = conn_log.snapshot_live().await;
                let record = live
                    .iter()
                    .find(|row| row.port == flow.destination.port())
                    .unwrap();
                assert_eq!(
                    record.protocol.as_deref(),
                    [Some("STUN"), Some("QUIC"), None][index]
                );
                assert_eq!(
                    record.decision_trace.as_ref().unwrap().rule,
                    ["PROTOCOL#0", "PROTOCOL#1", "FINAL#2"][index]
                );
                assert_eq!(
                    record
                        .decision_trace
                        .as_ref()
                        .unwrap()
                        .rule_value
                        .as_deref(),
                    [Some("STUN"), Some("QUIC"), None][index]
                );
                table.sessions.get_mut(&flow).unwrap().route.resolved_at =
                    Instant::now() - UDP_ROUTE_CACHE_TTL;
            }
        }
        assert_eq!(conn_log.metrics().await.live, 3);
        table.shutdown().await;
        assert_eq!(conn_log.metrics().await.live, 0);
        runtime.close().await;
    }

    #[tokio::test]
    async fn adaptive_quic_blocks_established_packets_and_probes_handshakes() {
        let runtime = ScriptedRuntime::new(
            "[Proxy]\nAdaptive = direct, block-quic=adaptive\n[Rule]\nFINAL,Adaptive\n",
            immediate_scan,
        )
        .await;
        let conn_log = ConnectionLog::new(16);
        let semaphore = Arc::new(Semaphore::new(4));
        let (sink, _written) = TunPacketSink::for_test(1500);
        let mut table = TransparentUdpSessionTable::new(TransparentUdpCapture::Tun(sink));
        let flow = TransparentUdpFlow {
            source: "127.0.0.1:40001".parse().unwrap(),
            destination: "127.0.0.1:443".parse().unwrap(),
        };
        let mut initial = vec![0xc0, 0, 0, 0, 1, 0, 0];
        initial.resize(1200, 0);
        for payload in [vec![0x41, 0x01, 0x02], initial] {
            table
                .handle_datagram(
                    flow,
                    payload,
                    crate::runtime::capture::udp_session_table::UdpDatagramContext {
                        snapshot: Arc::clone(&runtime.snapshot) as Arc<dyn CaptureSnapshot>,
                        conn_log: &conn_log,
                        semaphore: &semaphore,
                        idle_timeout: Duration::from_secs(30),
                        client_scope: GatewayClientScope::Local,
                    },
                )
                .unwrap();
            let (completed, outcome) =
                tokio::time::timeout(Duration::from_secs(5), table.establishing.join_next())
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap();
            assert!(matches!(outcome, Ok(EstablishOutcome::Blocked)));
            table.apply_establish_outcome(completed, outcome);
            assert!(!table.has_state(), "a blocked QUIC flow keeps no state");
        }
        assert_eq!(conn_log.metrics().await.live, 0);
        table.shutdown().await;
        runtime.close().await;
    }

    #[tokio::test]
    async fn split_quic_client_hello_is_gathered_before_routing() {
        let runtime = ScriptedRuntime::new("[Rule]\nFINAL,DIRECT\n", immediate_scan).await;
        let conn_log = ConnectionLog::new(16);
        let semaphore = Arc::new(Semaphore::new(4));
        let (sink, _written) = TunPacketSink::for_test(1500);
        let mut table = TransparentUdpSessionTable::new(TransparentUdpCapture::Tun(sink));
        let flow = TransparentUdpFlow {
            source: "127.0.0.1:40002".parse().unwrap(),
            destination: "127.0.0.1:443".parse().unwrap(),
        };
        let (first, second) = crate::runtime::http_inspect::quic_test_packets::split_initials(1);
        let handle = |table: &mut TransparentUdpSessionTable, payload: &Vec<u8>| {
            table
                .handle_datagram(
                    flow,
                    payload.clone(),
                    crate::runtime::capture::udp_session_table::UdpDatagramContext {
                        snapshot: Arc::clone(&runtime.snapshot) as Arc<dyn CaptureSnapshot>,
                        conn_log: &conn_log,
                        semaphore: &semaphore,
                        idle_timeout: Duration::from_secs(30),
                        client_scope: GatewayClientScope::Local,
                    },
                )
                .unwrap();
        };
        handle(&mut table, &first);
        assert!(table.establishing.is_empty(), "routing waits for the hello");
        assert!(table.pending[&flow].hello.is_some());

        handle(&mut table, &second);
        assert_eq!(table.establishing.len(), 1);
        let pending = &table.pending[&flow];
        assert!(pending.hello.is_none());
        assert_eq!(pending.queued, [first, second]);
        table.shutdown().await;
        runtime.close().await;
    }

    #[tokio::test]
    async fn unobserved_process_lookup_does_not_hold_a_new_flow() {
        let runtime = ScriptedRuntime::new("[Rule]\nFINAL,DIRECT\n", gated_scan).await;
        assert!(!runtime.snapshot.router.observes_process());
        let conn_log = ConnectionLog::new(16);
        let EstablishOutcome::Session(_, session, replies, _) = runtime.establish(&conn_log).await
        else {
            panic!("a DIRECT flow must open a session");
        };
        let (_, live) = conn_log.snapshot_live().await;
        assert!(live[0].process.is_none(), "the scan is still held");

        SCAN_RELEASED.store(true, Ordering::Release);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let recorded = loop {
            let (_, live) = conn_log.snapshot_live().await;
            if let Some(process) = live[0].process.clone() {
                break process;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "process was not backfilled"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        assert_eq!(recorded.pid, Some(4242));
        assert_eq!(recorded.name.as_deref(), Some("scripted-app"));
        session.shutdown().await;
        if let Some(replies) = replies {
            replies.abort();
        }
        runtime.close().await;
    }

    #[tokio::test]
    async fn process_rules_see_the_lookup_before_routing_a_new_flow() {
        let runtime = ScriptedRuntime::new(
            "[Rule]\nPROCESS-NAME,scripted-app,REJECT\nFINAL,DIRECT\n",
            immediate_scan,
        )
        .await;
        let conn_log = ConnectionLog::new(16);
        assert!(
            matches!(
                runtime.establish(&conn_log).await,
                EstablishOutcome::Blocked
            ),
            "the PROCESS-NAME rule must see the scanned process"
        );
        runtime.close().await;
    }

    #[tokio::test]
    async fn established_flow_refreshes_a_stale_route_once_and_keeps_sending() {
        let runtime = ScriptedRuntime::new("[Rule]\nFINAL,DIRECT\n", immediate_scan).await;
        let snapshot = &runtime.snapshot;
        let conn_log = ConnectionLog::new(16);
        let semaphore = Arc::new(Semaphore::new(1));
        let flow = TransparentUdpFlow {
            source: "127.0.0.1:40000".parse().unwrap(),
            destination: "192.0.2.1:9".parse().unwrap(),
        };
        let mut route = route_state();
        route.identity.revision = snapshot.revision;
        route.identity.policy = policy_identity_key("DIRECT");
        route.root_generation = snapshot.engine.policy_generation("DIRECT").unwrap();
        let (tx, mut packets) = mpsc::channel(4);
        let mut table = TransparentUdpSessionTable::new(TransparentUdpCapture::Tproxy(Arc::new(
            TproxyUdpReplyPool::default(),
        )));
        table.sessions.insert(
            flow,
            ManagedSession {
                route,
                outbound: UdpSessionHandle::detached(tx),
                replies: None,
            },
        );
        let send = |table: &mut TransparentUdpSessionTable, payload: &[u8]| {
            table
                .handle_datagram(
                    flow,
                    payload.to_vec(),
                    crate::runtime::capture::udp_session_table::UdpDatagramContext {
                        snapshot: Arc::clone(snapshot) as Arc<dyn CaptureSnapshot>,
                        conn_log: &conn_log,
                        semaphore: &semaphore,
                        idle_timeout: Duration::from_secs(30),
                        client_scope: GatewayClientScope::Local,
                    },
                )
                .unwrap();
        };

        send(&mut table, b"fresh");
        assert!(table.pending.is_empty() && table.establishing.is_empty());
        assert_eq!(
            packets.try_recv().unwrap(),
            ("example.com".to_string(), 9, b"fresh".to_vec())
        );

        table.sessions.get_mut(&flow).unwrap().route.resolved_at =
            Instant::now() - UDP_ROUTE_CACHE_TTL;
        send(&mut table, b"stale");
        send(&mut table, b"again");
        assert!(table.pending.contains_key(&flow));
        assert_eq!(
            table.establishing.len(),
            1,
            "a pending refresh covers later packets of the stale route"
        );
        for payload in [b"stale", b"again"] {
            assert_eq!(
                packets.try_recv().unwrap(),
                ("example.com".to_string(), 9, payload.to_vec()),
                "the current session keeps carrying packets during the refresh"
            );
        }
        table.shutdown().await;
        runtime.close().await;
    }

    #[tokio::test]
    async fn blocked_refresh_removes_and_retires_existing_udp_session() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let runtime = ScriptedRuntime::new("[Rule]\nFINAL,REJECT\n", immediate_scan).await;
            let conn_log = ConnectionLog::new(16);
            let semaphore = Arc::new(Semaphore::new(2));
            let flow = TransparentUdpFlow {
                source: "192.0.2.10:40010".parse().unwrap(),
                destination: "198.51.100.1:443".parse().unwrap(),
            };
            let mut route = route_state();
            route.resolved_at = Instant::now() - UDP_ROUTE_CACHE_TTL;
            let (tx, mut packets) = mpsc::channel(4);
            let mut table = TransparentUdpSessionTable::new(TransparentUdpCapture::Tproxy(
                Arc::new(TproxyUdpReplyPool::default()),
            ));
            table.sessions.insert(
                flow,
                ManagedSession {
                    route,
                    outbound: UdpSessionHandle::detached(tx),
                    replies: None,
                },
            );

            table
                .handle_datagram(
                    flow,
                    b"trigger-refresh".to_vec(),
                    UdpDatagramContext {
                        snapshot: Arc::clone(&runtime.snapshot) as Arc<dyn CaptureSnapshot>,
                        conn_log: &conn_log,
                        semaphore: &semaphore,
                        idle_timeout: Duration::from_secs(30),
                        client_scope: GatewayClientScope::Local,
                    },
                )
                .unwrap();
            let (completed, outcome) = table.establishing.join_next().await.unwrap().unwrap();
            assert!(matches!(outcome, Ok(EstablishOutcome::Blocked)));
            table.apply_establish_outcome(completed, outcome);
            assert!(
                !table.sessions.contains_key(&flow),
                "Blocked refresh must remove the previously active session"
            );
            table.shutdown().await;
            assert!(packets.recv().await.is_some());
            assert!(packets.recv().await.is_none());
            runtime.close().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn full_udp_queue_preserves_session_while_closed_retires_it() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let runtime = ScriptedRuntime::new("[Rule]\nFINAL,DIRECT\n", immediate_scan).await;
            let snapshot = &runtime.snapshot;
            let conn_log = ConnectionLog::new(16);
            let semaphore = Arc::new(Semaphore::new(1));
            let flow = TransparentUdpFlow {
                source: "192.0.2.10:40011".parse().unwrap(),
                destination: "198.51.100.2:443".parse().unwrap(),
            };
            let mut route = route_state();
            route.identity.revision = snapshot.revision;
            route.identity.policy = policy_identity_key("DIRECT");
            route.root_generation = snapshot.engine.policy_generation("DIRECT").unwrap();
            route.host = "mock.example.test".into();
            let (tx, mut packets) = mpsc::channel(1);
            let mut table = TransparentUdpSessionTable::new(TransparentUdpCapture::Tproxy(
                Arc::new(TproxyUdpReplyPool::default()),
            ));
            table.sessions.insert(
                flow,
                ManagedSession {
                    route,
                    outbound: UdpSessionHandle::detached(tx),
                    replies: None,
                },
            );
            let ctx = || UdpDatagramContext {
                snapshot: Arc::clone(snapshot) as Arc<dyn CaptureSnapshot>,
                conn_log: &conn_log,
                semaphore: &semaphore,
                idle_timeout: Duration::from_secs(30),
                client_scope: GatewayClientScope::Local,
            };

            table
                .handle_datagram(flow, b"first".to_vec(), ctx())
                .unwrap();
            // Queue is full (capacity 1): excess datagram drops without retiring the session.
            table
                .handle_datagram(flow, b"dropped-on-full".to_vec(), ctx())
                .unwrap();
            assert!(table.sessions.contains_key(&flow));
            assert_eq!(packets.try_recv().unwrap().2, b"first");
            assert!(packets.try_recv().is_err());

            // Drained queue works again on the same preserved session.
            table
                .handle_datagram(flow, b"after-drain".to_vec(), ctx())
                .unwrap();
            assert_eq!(packets.try_recv().unwrap().2, b"after-drain");

            // Closed receiver retires the session on send_packet error.
            drop(packets);
            assert!(
                table
                    .send_packet(flow, "mock.example.test".into(), 443, b"gone".to_vec())
                    .is_err()
            );
            assert!(!table.sessions.contains_key(&flow));
            table.shutdown().await;
            runtime.close().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn adaptive_quic_refresh_preserves_active_session_and_reject_retires_it() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let adaptive_runtime = ScriptedRuntime::new(
                "[Proxy]\nAdaptive = direct, block-quic=adaptive\n[Rule]\nFINAL,Adaptive\n",
                immediate_scan,
            )
            .await;
            let strict_block_runtime = ScriptedRuntime::new(
                "[Proxy]\nStrict = direct, block-quic=on\n[Rule]\nFINAL,Strict\n",
                immediate_scan,
            )
            .await;
            let reject_runtime =
                ScriptedRuntime::new("[Rule]\nFINAL,REJECT\n", immediate_scan).await;
            let conn_log = ConnectionLog::new(16);
            let semaphore = Arc::new(Semaphore::new(4));
            let flow = TransparentUdpFlow {
                source: "192.0.2.10:40020".parse().unwrap(),
                destination: "198.51.100.77:443".parse().unwrap(),
            };
            // Record an explicit adaptive block against the literal IP host
            // while leaving the session's SNI absent (simulating LRU
            // eviction / host != sni). Refresh must probe the preserved SNI
            // and treat `NotHandshake` as allow rather than killing the live flow.
            crate::runtime::adaptive_quic::detector().note_tcp("198.51.100.77");
            assert_eq!(
                crate::runtime::adaptive_quic::detector().decide("198.51.100.77", true),
                crate::runtime::adaptive_quic::AdaptiveQuicVerdict::Block
            );
            let sni = "media-adaptive-refresh.example.test";
            let policy_key = policy_identity_key("Adaptive");
            let leaf_gen = adaptive_runtime
                .snapshot
                .engine
                .policy_generation("Adaptive")
                .unwrap();
            let mut route = TransparentUdpRouteState {
                identity: TransparentUdpRouteIdentity {
                    revision: adaptive_runtime.snapshot.revision,
                    policy: policy_key,
                    leaf_name: "Adaptive".into(),
                    leaf_generation: leaf_gen,
                    smart_group: None,
                    smart_target_host: None,
                },
                // Force a policy generation mismatch so establish_session
                // skips the leaf_is_current fast path and runs QuicAction::Adaptive.
                root_generation: leaf_gen.wrapping_sub(1),
                group_choices: Vec::new(),
                host: "198.51.100.77".into(),
                protocol: "QUIC",
                resolved_at: Instant::now() - UDP_ROUTE_CACHE_TTL,
            };
            let (tx, mut packets) = mpsc::channel(8);
            let mut table = TransparentUdpSessionTable::new(TransparentUdpCapture::Tproxy(
                Arc::new(TproxyUdpReplyPool::default()),
            ));
            table.sessions.insert(
                flow,
                ManagedSession {
                    route: route.clone(),
                    outbound: UdpSessionHandle::detached(tx),
                    replies: None,
                },
            );
            table.session_quic_snis.insert(flow, sni.into());

            // 1. Adaptive QUIC refresh with host != sni and NotHandshake must keep session alive.
            table
                .handle_datagram(
                    flow,
                    b"active-quic-frame".to_vec(),
                    UdpDatagramContext {
                        snapshot: Arc::clone(&adaptive_runtime.snapshot)
                            as Arc<dyn CaptureSnapshot>,
                        conn_log: &conn_log,
                        semaphore: &semaphore,
                        idle_timeout: Duration::from_secs(30),
                        client_scope: GatewayClientScope::Local,
                    },
                )
                .unwrap();
            let (completed, outcome) = table.establishing.join_next().await.unwrap().unwrap();
            assert!(
                matches!(outcome, Ok(EstablishOutcome::Route(_))),
                "adaptive QUIC refresh must keep the active session alive"
            );
            table.apply_establish_outcome(completed, outcome);
            assert!(table.sessions.contains_key(&flow));
            assert_eq!(
                table.session_quic_snis.get(&flow).map(String::as_str),
                Some(sni)
            );
            assert_eq!(packets.try_recv().unwrap().2, b"active-quic-frame");

            // 2. Refresh to unconditional `block-quic=on` must retire the active session.
            table.sessions.get_mut(&flow).unwrap().route.resolved_at =
                Instant::now() - UDP_ROUTE_CACHE_TTL;
            table
                .handle_datagram(
                    flow,
                    b"trigger-strict-block".to_vec(),
                    UdpDatagramContext {
                        snapshot: Arc::clone(&strict_block_runtime.snapshot)
                            as Arc<dyn CaptureSnapshot>,
                        conn_log: &conn_log,
                        semaphore: &semaphore,
                        idle_timeout: Duration::from_secs(30),
                        client_scope: GatewayClientScope::Local,
                    },
                )
                .unwrap();
            let (completed, outcome) = table.establishing.join_next().await.unwrap().unwrap();
            assert!(matches!(outcome, Ok(EstablishOutcome::Blocked)));
            table.apply_establish_outcome(completed, outcome);
            assert!(!table.sessions.contains_key(&flow));
            assert!(!table.session_quic_snis.contains_key(&flow));

            // 3. Re-insert active session and verify explicit REJECT refresh still retires it.
            let (tx2, _packets2) = mpsc::channel(4);
            route.resolved_at = Instant::now() - UDP_ROUTE_CACHE_TTL;
            table.sessions.insert(
                flow,
                ManagedSession {
                    route,
                    outbound: UdpSessionHandle::detached(tx2),
                    replies: None,
                },
            );
            table.session_quic_snis.insert(flow, sni.into());
            table
                .handle_datagram(
                    flow,
                    b"trigger-reject".to_vec(),
                    UdpDatagramContext {
                        snapshot: Arc::clone(&reject_runtime.snapshot) as Arc<dyn CaptureSnapshot>,
                        conn_log: &conn_log,
                        semaphore: &semaphore,
                        idle_timeout: Duration::from_secs(30),
                        client_scope: GatewayClientScope::Local,
                    },
                )
                .unwrap();
            let (completed, outcome) = table.establishing.join_next().await.unwrap().unwrap();
            assert!(matches!(outcome, Ok(EstablishOutcome::Blocked)));
            table.apply_establish_outcome(completed, outcome);
            assert!(
                !table.sessions.contains_key(&flow),
                "explicit REJECT refresh must retire the active QUIC session"
            );
            assert!(!table.session_quic_snis.contains_key(&flow));

            table.shutdown().await;
            adaptive_runtime.close().await;
            strict_block_runtime.close().await;
            reject_runtime.close().await;
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn incomplete_quic_client_hello_uses_short_assembly_timeout() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let runtime = ScriptedRuntime::new("[Rule]\nFINAL,DIRECT\n", immediate_scan).await;
            let conn_log = ConnectionLog::new(16);
            let semaphore = Arc::new(Semaphore::new(4));
            let (sink, _written) = TunPacketSink::for_test(1500);
            let mut table = TransparentUdpSessionTable::new(TransparentUdpCapture::Tun(sink));
            let target = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let quic_flow = TransparentUdpFlow {
                source: "127.0.0.1:40012".parse().unwrap(),
                destination: target.local_addr().unwrap(),
            };
            let maintain_target = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let maintain_flow = TransparentUdpFlow {
                source: "127.0.0.1:40014".parse().unwrap(),
                destination: maintain_target.local_addr().unwrap(),
            };
            let normal_flow = TransparentUdpFlow {
                source: "192.0.2.10:40013".parse().unwrap(),
                destination: "198.51.100.4:53".parse().unwrap(),
            };
            let (first, _second) =
                crate::runtime::http_inspect::quic_test_packets::split_initials(1);
            let ctx = || UdpDatagramContext {
                snapshot: Arc::clone(&runtime.snapshot) as Arc<dyn CaptureSnapshot>,
                conn_log: &conn_log,
                semaphore: &semaphore,
                idle_timeout: Duration::from_secs(30),
                client_scope: GatewayClientScope::Local,
            };
            table
                .handle_datagram(quic_flow, first.clone(), ctx())
                .unwrap();
            assert!(table.establishing.is_empty());
            assert!(table.pending[&quic_flow].hello.is_some());
            table.pending.insert(normal_flow, PendingFlow::new());
            let aged = Instant::now() - QUIC_HELLO_ASSEMBLY_TIMEOUT - Duration::from_millis(50);
            table.pending.get_mut(&quic_flow).unwrap().started = aged;
            table.pending.get_mut(&normal_flow).unwrap().started = aged;

            // run_next_background fires the hello timeout branch and spawns
            // establishment with quic_sni: None instead of dropping the flow.
            table.run_next_background().await;
            assert_eq!(
                table.establishing.len(),
                1,
                "expired incomplete QUIC ClientHello must spawn establishment"
            );
            assert!(table.pending[&quic_flow].hello.is_none());
            assert_eq!(
                table.pending[&quic_flow].queued,
                std::slice::from_ref(&first)
            );
            assert!(
                table.pending.contains_key(&normal_flow),
                "non-hello pending flow must keep PENDING_FLOW_MAX_AGE"
            );

            // Completing establishment opens the session without SNI and forwards
            // the queued Initial packet to the destination.
            table.run_next_background().await;
            assert!(table.sessions.contains_key(&quic_flow));
            assert!(!table.session_quic_snis.contains_key(&quic_flow));
            let mut received = vec![0_u8; first.len() + 64];
            let len = target.recv(&mut received).await.unwrap();
            assert_eq!(&received[..len], first.as_slice());

            // maintain() must also flush timed-out incomplete hello flows into establishing.
            table
                .handle_datagram(maintain_flow, first.clone(), ctx())
                .unwrap();
            table.pending.get_mut(&maintain_flow).unwrap().started = aged;
            table.maintain();
            assert_eq!(table.establishing.len(), 1);
            assert!(table.pending[&maintain_flow].hello.is_none());
            table.run_next_background().await;
            assert!(table.sessions.contains_key(&maintain_flow));
            let len = maintain_target.recv(&mut received).await.unwrap();
            assert_eq!(&received[..len], first.as_slice());

            table.shutdown().await;
            runtime.close().await;
        })
        .await
        .unwrap();
    }
}

#[test]
fn captured_quic_flows_stay_open_at_least_three_minutes() {
    let configured = Duration::from_secs(120);
    assert_eq!(
        session_idle_timeout("QUIC", configured),
        Duration::from_secs(180)
    );
    assert_eq!(session_idle_timeout("UDP", configured), configured);
    assert_eq!(session_idle_timeout("STUN", configured), configured);
    let long = Duration::from_secs(600);
    assert_eq!(session_idle_timeout("QUIC", long), long);
}
