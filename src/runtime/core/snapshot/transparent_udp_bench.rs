//! One established transparent UDP flow, for the per-packet table path.

use crate::runtime::capture::CaptureSnapshot;
use crate::runtime::capture::gateway::GatewayClientScope;
use crate::runtime::capture::tproxy::TproxyUdpReplyPool;
use crate::runtime::capture::udp_session_table::{
    TransparentUdpCapture, TransparentUdpFlow, TransparentUdpRouteIdentity,
    TransparentUdpRouteState, TransparentUdpSessionTable, UdpDatagramContext,
};
use crate::runtime::group::{UdpGroupChoice, policy_identity_key};
use crate::runtime::snapshot::{RuntimeSnapshot, RuntimeStores, load_snapshot};
use crate::runtime::stats::ConnectionLog;
use crate::runtime::udp_relay::UdpSessionPacket;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{Semaphore, mpsc};

/// Route the flow's session was established on.
#[derive(Debug, Clone, Copy)]
pub enum FlowRoute {
    /// `FINAL,DIRECT`.
    Direct,
    /// `FINAL,Proxy`, a select group holding one proxy.
    Group,
}

/// A table holding one established flow. The fixture drains the session
/// queue in place of the session task, so nothing leaves the process.
pub struct EstablishedFlowFixture {
    runtime: tokio::runtime::Runtime,
    root: PathBuf,
    stores: RuntimeStores,
    snapshot: Arc<RuntimeSnapshot>,
    conn_log: Arc<ConnectionLog>,
    semaphore: Arc<Semaphore>,
    table: TransparentUdpSessionTable,
    packets: mpsc::Receiver<UdpSessionPacket>,
    flow: TransparentUdpFlow,
}

impl EstablishedFlowFixture {
    pub fn new(route: FlowRoute) -> Self {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build transparent UDP benchmark runtime");
        let root =
            std::env::temp_dir().join(format!("spike-udp-table-bench-{:x}", rand::random::<u64>()));
        let directories = crate::runtime::RuntimeDirectories {
            cache_dir: root.join("cache"),
            state_dir: root.join("state"),
            runtime_dir: root.join("run"),
        };
        directories
            .prepare()
            .expect("create benchmark state directories");
        let profile = root.join("profile.conf");
        let (source, policy, leaf_name, group_choices) = match route {
            FlowRoute::Direct => ("[Rule]\nFINAL,DIRECT\n", "DIRECT", "DIRECT", Vec::new()),
            FlowRoute::Group => (
                "[Proxy]\nNode = socks5, 127.0.0.1, 1080\n\
                 [Proxy Group]\nProxy = select, Node\n\
                 [Rule]\nFINAL,Proxy\n",
                "Proxy",
                "Node",
                vec![UdpGroupChoice {
                    group: "Proxy".into(),
                    member: "Node".into(),
                    manual: false,
                }],
            ),
        };
        std::fs::write(&profile, source).expect("write benchmark profile");
        let (stores, snapshot) = runtime.block_on(async {
            let stores = RuntimeStores::open(&profile, &directories.state_dir).await;
            let snapshot = load_snapshot(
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
            .expect("load benchmark profile");
            (stores, snapshot)
        });
        let generation = |policy: &str| {
            snapshot
                .engine
                .policy_generation(policy)
                .expect("benchmark policy exists")
        };
        let route = TransparentUdpRouteState {
            identity: TransparentUdpRouteIdentity {
                revision: snapshot.revision,
                policy: policy_identity_key(policy),
                leaf_name: leaf_name.into(),
                leaf_generation: generation(leaf_name),
                smart_group: None,
                smart_target_host: None,
            },
            root_generation: generation(policy),
            group_choices,
            host: "quic.example.test".into(),
            protocol: "QUIC",
            resolved_at: Instant::now(),
        };
        let flow = TransparentUdpFlow {
            source: "192.0.2.10:40000".parse().expect("benchmark source"),
            destination: "198.51.100.1:443".parse().expect("benchmark destination"),
        };
        let mut table = TransparentUdpSessionTable::new(TransparentUdpCapture::Tproxy(Arc::new(
            TproxyUdpReplyPool::default(),
        )));
        let packets = table.insert_established_bench_session(flow, route);
        Self {
            runtime,
            root,
            stores,
            snapshot,
            conn_log: ConnectionLog::new(16),
            semaphore: Arc::new(Semaphore::new(1)),
            table,
            packets,
            flow,
        }
    }

    /// Hands `packets` datagrams of the flow to the table and takes each one
    /// off the session queue. The payload buffer goes around again, so the
    /// time covers the table and the queue but no payload allocation.
    pub fn forward(&mut self, packets: u64) -> Duration {
        // Routes are re-resolved after `UDP_ROUTE_CACHE_TTL`; one call of a
        // benchmark run stays well inside it.
        self.table.refresh_bench_route_timestamps();
        let _runtime = self.runtime.enter();
        let mut payload = vec![0_u8; 1200];
        let started = Instant::now();
        for _ in 0..packets {
            self.table
                .handle_datagram(
                    self.flow,
                    payload,
                    UdpDatagramContext {
                        snapshot: Arc::clone(&self.snapshot) as Arc<dyn CaptureSnapshot>,
                        conn_log: &self.conn_log,
                        semaphore: &self.semaphore,
                        idle_timeout: Duration::from_secs(60),
                        client_scope: GatewayClientScope::Local,
                    },
                )
                .expect("the established flow takes the packet");
            (_, _, payload) = self
                .packets
                .try_recv()
                .expect("the packet reached the session queue");
        }
        let elapsed = started.elapsed();
        assert!(
            !self.table.has_pending_flows(),
            "the route went stale while measuring"
        );
        elapsed
    }
}

impl Drop for EstablishedFlowFixture {
    fn drop(&mut self) {
        let fake_ip = Arc::clone(&self.stores.fake_ip);
        self.runtime
            .block_on(async move { fake_ip.prepare_retirement().await.commit() });
        let _ = std::fs::remove_dir_all(&self.root);
    }
}
