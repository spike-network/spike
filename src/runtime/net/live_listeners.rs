//! Transactional reuse of data-plane TCP listeners across reloads.

use crate::profile::PortForwardingConfig;
use crate::runtime::observability::readiness::RuntimeReadiness;
use anyhow::{Context, Result};
use arc_swap::ArcSwap;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::task::JoinHandle;
use tracing::{error, info, warn};

const DATA_LISTENER_BACKLOG: i32 = 4096;

fn bind_tcp_listener(address: SocketAddr) -> std::io::Result<TcpListener> {
    let domain = if address.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    #[cfg(not(windows))]
    socket.set_reuse_address(true)?;
    if address.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&SockAddr::from(address))?;
    socket.listen(DATA_LISTENER_BACKLOG)?;
    TcpListener::from_std(socket.into())
}

pub struct AcceptedConnection {
    pub socket: TcpStream,
    pub peer: SocketAddr,
    pub kind: String,
    pub http_auth: Option<crate::runtime::ProxyAuth>,
    pub permit: OwnedSemaphorePermit,
}

pub struct PortForwardAcceptedConnection {
    pub socket: TcpStream,
    pub peer: SocketAddr,
    pub config: PortForwardingConfig,
    pub permit: OwnedSemaphorePermit,
}

struct LiveDataListener {
    config: Arc<ArcSwap<DataListenerConfig>>,
    task: JoinHandle<()>,
}

#[derive(Clone)]
struct DataListenerConfig {
    kind: String,
    http_auth: Option<crate::runtime::ProxyAuth>,
}

struct LiveForward {
    config: Arc<ArcSwap<PortForwardingConfig>>,
    task: JoinHandle<()>,
}

pub struct LiveListenerSet {
    data: BTreeMap<SocketAddr, LiveDataListener>,
    mtproto: Option<(SocketAddr, JoinHandle<()>)>,
    forwards: BTreeMap<SocketAddr, LiveForward>,
    accepted_tx: mpsc::UnboundedSender<AcceptedConnection>,
    port_forward_tx: mpsc::UnboundedSender<PortForwardAcceptedConnection>,
    conn_sem: Arc<Semaphore>,
    readiness: Arc<RuntimeReadiness>,
    stopped: bool,
}

impl LiveListenerSet {
    pub fn new(
        conn_sem: Arc<Semaphore>,
        readiness: Arc<RuntimeReadiness>,
    ) -> (
        Self,
        mpsc::UnboundedReceiver<AcceptedConnection>,
        mpsc::UnboundedReceiver<PortForwardAcceptedConnection>,
    ) {
        let (accepted_tx, accepted_rx) = mpsc::unbounded_channel();
        let (port_forward_tx, port_forward_rx) = mpsc::unbounded_channel();
        (
            Self {
                data: BTreeMap::new(),
                mtproto: None,
                forwards: BTreeMap::new(),
                accepted_tx,
                port_forward_tx,
                conn_sem,
                readiness,
                stopped: false,
            },
            accepted_rx,
            port_forward_rx,
        )
    }

    #[cfg(any(test, feature = "test-support"))]
    pub async fn reconcile(
        &mut self,
        data: Vec<(SocketAddr, &str)>,
        mtproto: Option<SocketAddr>,
        forwards: Vec<PortForwardingConfig>,
    ) -> Result<()> {
        self.reconcile_with_http_auth(data, mtproto, forwards, Vec::new())
            .await
    }

    pub(crate) async fn reconcile_with_http_auth(
        &mut self,
        data: Vec<(SocketAddr, &str)>,
        mtproto: Option<SocketAddr>,
        forwards: Vec<PortForwardingConfig>,
        http_auth: Vec<(SocketAddr, crate::runtime::ProxyAuth)>,
    ) -> Result<()> {
        if self.stopped {
            return Ok(());
        }
        let http_auth: BTreeMap<_, _> = http_auth.into_iter().collect();
        let desired_data: BTreeMap<SocketAddr, DataListenerConfig> = data
            .into_iter()
            .map(|(address, kind)| {
                (
                    address,
                    DataListenerConfig {
                        kind: kind.to_string(),
                        http_auth: if kind == "http" {
                            http_auth.get(&address).cloned()
                        } else {
                            None
                        },
                    },
                )
            })
            .collect();
        let desired_forwards: BTreeMap<SocketAddr, PortForwardingConfig> = forwards
            .into_iter()
            .map(|config| (config.listen, config))
            .collect();

        let mut new_data = Vec::new();
        for (address, config) in &desired_data {
            if self.data.contains_key(address) {
                continue;
            }
            let listener = bind_tcp_listener(*address)
                .with_context(|| format!("bind {address} ({})", config.kind))?;
            new_data.push((*address, config.clone(), listener));
        }

        let mut new_mtproto = None;
        if let Some(address) = mtproto
            && self
                .mtproto
                .as_ref()
                .is_none_or(|(current, _)| *current != address)
        {
            let listener =
                bind_tcp_listener(address).with_context(|| format!("bind MTProto {address}"))?;
            new_mtproto = Some((address, listener));
        }

        let mut new_forwards = Vec::new();
        for (address, config) in &desired_forwards {
            if self.forwards.contains_key(address) {
                continue;
            }
            let listener = bind_tcp_listener(*address)
                .with_context(|| format!("bind port forward {address}"))?;
            new_forwards.push((*address, config.clone(), listener));
        }

        for (address, config, listener) in new_data {
            info!(%address, kind = %config.kind, "spike proxy listening");
            let slot = spawn_data_listener(
                listener,
                config,
                Arc::clone(&self.conn_sem),
                self.accepted_tx.clone(),
                self.readiness.listener_guard(),
            );
            self.data.insert(address, slot);
        }
        for (address, listener) in self.data.iter() {
            if let Some(config) = desired_data.get(address) {
                listener.config.store(Arc::new(config.clone()));
            }
        }
        self.data.retain(|address, slot| {
            if desired_data.contains_key(address) {
                true
            } else {
                info!(%address, "stopping data listener");
                slot.task.abort();
                false
            }
        });

        if let Some((address, listener)) = new_mtproto {
            if let Some((_, task)) = self.mtproto.take() {
                task.abort();
            }
            info!(%address, kind = "mtproto", "spike MTProto (MTProxy) listening");
            self.mtproto = Some((
                address,
                spawn_mtproto_listener(
                    listener,
                    Arc::clone(&self.conn_sem),
                    self.accepted_tx.clone(),
                    self.readiness.listener_guard(),
                ),
            ));
        } else if mtproto.is_none()
            && let Some((address, task)) = self.mtproto.take()
        {
            info!(%address, "stopping MTProto listener");
            task.abort();
        }

        for (address, config, listener) in new_forwards {
            if !address.ip().is_loopback() {
                warn!(
                    listen = %address,
                    host = %config.target_host,
                    port = config.target_port,
                    "unauthenticated TCP port forward is reachable beyond loopback"
                );
            }
            info!(
                listen = %address,
                host = %config.target_host,
                port = config.target_port,
                policy = config.policy.as_deref().unwrap_or("rules"),
                "TCP port forward listening"
            );
            let slot = spawn_forward_listener(
                listener,
                config,
                Arc::clone(&self.conn_sem),
                self.port_forward_tx.clone(),
                self.readiness.listener_guard(),
            );
            self.forwards.insert(address, slot);
        }
        for (address, slot) in &self.forwards {
            if let Some(config) = desired_forwards.get(address) {
                slot.config.store(Arc::new(config.clone()));
            }
        }
        self.forwards.retain(|address, slot| {
            if desired_forwards.contains_key(address) {
                true
            } else {
                info!(%address, "stopping port forward");
                slot.task.abort();
                false
            }
        });

        self.readiness.set_expected_listeners(
            self.data.len() + usize::from(self.mtproto.is_some()) + self.forwards.len(),
        );
        Ok(())
    }

    /// Abort accept loops and drop the sockets so the ports stop accepting
    /// before established connections are drained.
    pub async fn stop_accepting(&mut self) {
        self.stopped = true;
        let mut tasks = Vec::new();
        for (address, slot) in std::mem::take(&mut self.data) {
            info!(%address, "stopping data listener");
            slot.task.abort();
            tasks.push(slot.task);
        }
        if let Some((address, task)) = self.mtproto.take() {
            info!(%address, "stopping MTProto listener");
            task.abort();
            tasks.push(task);
        }
        for (address, slot) in std::mem::take(&mut self.forwards) {
            info!(%address, "stopping port forward");
            slot.task.abort();
            tasks.push(slot.task);
        }
        for task in tasks {
            let _ = task.await;
        }
        self.readiness.set_expected_listeners(0);
    }
}

fn spawn_data_listener(
    listener: TcpListener,
    config: DataListenerConfig,
    sem: Arc<Semaphore>,
    accepted_tx: mpsc::UnboundedSender<AcceptedConnection>,
    readiness_guard: crate::runtime::observability::readiness::RuntimeComponentGuard,
) -> LiveDataListener {
    let config = Arc::new(ArcSwap::from_pointee(config));
    let config_for_task = Arc::clone(&config);
    let task = tokio::spawn(async move {
        let _readiness_guard = readiness_guard;
        let mut err_count = 0u32;
        loop {
            let (socket, peer) = match listener.accept().await {
                Ok(value) => {
                    err_count = 0;
                    value
                }
                Err(error) => {
                    err_count += 1;
                    error!(%error, "accept failed");
                    if err_count >= 10 {
                        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                    }
                    continue;
                }
            };
            let _ = socket.set_nodelay(true);
            let Ok(permit) = sem.clone().try_acquire_owned() else {
                tracing::error_span!(
                    "data_plane",
                    connection = 0_u64,
                    host = "",
                    chain = "",
                    rule = "unmatched"
                )
                .in_scope(|| {
                    tracing::warn!(%peer, "connection limit reached, dropping");
                });
                continue;
            };
            let config = config_for_task.load();
            if accepted_tx
                .send(AcceptedConnection {
                    socket,
                    peer,
                    kind: config.kind.clone(),
                    http_auth: config.http_auth.clone(),
                    permit,
                })
                .is_err()
            {
                return;
            }
        }
    });
    LiveDataListener { config, task }
}

fn spawn_mtproto_listener(
    listener: TcpListener,
    sem: Arc<Semaphore>,
    accepted_tx: mpsc::UnboundedSender<AcceptedConnection>,
    readiness_guard: crate::runtime::observability::readiness::RuntimeComponentGuard,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let _readiness_guard = readiness_guard;
        let mut err_count = 0u32;
        loop {
            let (socket, peer) = match listener.accept().await {
                Ok(value) => {
                    err_count = 0;
                    value
                }
                Err(error) => {
                    err_count += 1;
                    error!(%error, "accept failed");
                    if err_count >= 10 {
                        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                    }
                    continue;
                }
            };
            let _ = socket.set_nodelay(true);
            let Ok(permit) = sem.clone().try_acquire_owned() else {
                tracing::warn!(%peer, "connection limit reached, dropping");
                continue;
            };
            if accepted_tx
                .send(AcceptedConnection {
                    socket,
                    peer,
                    kind: "mtproto".into(),
                    http_auth: None,
                    permit,
                })
                .is_err()
            {
                return;
            }
        }
    })
}

fn spawn_forward_listener(
    listener: TcpListener,
    config: PortForwardingConfig,
    sem: Arc<Semaphore>,
    accepted_tx: mpsc::UnboundedSender<PortForwardAcceptedConnection>,
    readiness_guard: crate::runtime::observability::readiness::RuntimeComponentGuard,
) -> LiveForward {
    let config = Arc::new(ArcSwap::from_pointee(config));
    let config_for_task = Arc::clone(&config);
    let task = tokio::spawn(async move {
        let _readiness_guard = readiness_guard;
        let mut err_count = 0_u32;
        loop {
            let (socket, peer) = match listener.accept().await {
                Ok(value) => {
                    err_count = 0;
                    value
                }
                Err(error) => {
                    let listen = config_for_task.load().listen;
                    err_count += 1;
                    error!(listen = %listen, %error, "port forward accept failed");
                    if err_count >= 10 {
                        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                    }
                    continue;
                }
            };
            let _ = socket.set_nodelay(true);
            let config = config_for_task.load();
            let Ok(permit) = sem.clone().try_acquire_owned() else {
                warn!(%peer, listen = %config.listen, "connection limit reached, dropping port forward");
                continue;
            };
            if accepted_tx
                .send(PortForwardAcceptedConnection {
                    socket,
                    peer,
                    config: (**config).clone(),
                    permit,
                })
                .is_err()
            {
                return;
            }
        }
    });
    LiveForward { config, task }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::observability::readiness::RuntimeReadiness;
    use std::net::Ipv4Addr;
    use tokio::sync::Semaphore;

    fn empty_set() -> LiveListenerSet {
        let (set, _accepted, _forwards) =
            LiveListenerSet::new(Arc::new(Semaphore::new(8)), RuntimeReadiness::new(0, 0));
        set
    }

    #[tokio::test]
    async fn failed_bind_keeps_the_existing_listener() {
        let held = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let occupied = held.local_addr().unwrap();
        let first = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let first_addr = first.local_addr().unwrap();
        drop(first);

        let mut set = empty_set();
        set.reconcile(vec![(first_addr, "http")], None, Vec::new())
            .await
            .unwrap();
        assert_eq!(set.data.len(), 1);

        let error = set
            .reconcile(
                vec![(first_addr, "http"), (occupied, "socks")],
                None,
                Vec::new(),
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains("bind"), "{error:#}");
        assert_eq!(
            set.data.keys().copied().collect::<Vec<_>>(),
            vec![first_addr]
        );
        assert!(
            TcpListener::bind(first_addr).await.is_err(),
            "original listener must remain bound"
        );
        drop(held);
    }

    #[tokio::test]
    async fn adding_a_listener_does_not_rebind_the_existing_one() {
        let first = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let first_addr = first.local_addr().unwrap();
        let second = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let second_addr = second.local_addr().unwrap();
        drop(first);
        drop(second);

        let mut set = empty_set();
        set.reconcile(vec![(first_addr, "http")], None, Vec::new())
            .await
            .unwrap();
        let first_kind = Arc::clone(&set.data.get(&first_addr).unwrap().config);
        set.reconcile(
            vec![(first_addr, "mixed"), (second_addr, "socks")],
            None,
            Vec::new(),
        )
        .await
        .unwrap();
        assert_eq!(set.data.len(), 2);
        assert!(Arc::ptr_eq(
            &first_kind,
            &set.data.get(&first_addr).unwrap().config
        ));
        assert_eq!(first_kind.load().kind, "mixed");
    }

    #[tokio::test]
    async fn listener_auth_rotation_is_captured_at_accept_and_bind_failure_retains_it() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        let held = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let occupied = held.local_addr().unwrap();
        let (mut set, mut accepted, _) =
            LiveListenerSet::new(Arc::new(Semaphore::new(8)), RuntimeReadiness::new(0, 0));
        let first = crate::runtime::ProxyAuth::for_http_listener("mock-first".into());
        let second = crate::runtime::ProxyAuth::for_http_listener("mock-second".into());
        set.reconcile_with_http_auth(
            vec![(address, "http")],
            None,
            vec![],
            vec![(address, first.clone())],
        )
        .await
        .unwrap();
        let _client = TcpStream::connect(address).await.unwrap();
        let original = tokio::time::timeout(std::time::Duration::from_secs(2), accepted.recv())
            .await
            .unwrap()
            .unwrap();
        let slot = Arc::clone(&set.data[&address].config);
        assert!(
            set.reconcile_with_http_auth(
                vec![(address, "http"), (occupied, "socks")],
                None,
                vec![],
                vec![(address, second.clone())]
            )
            .await
            .is_err()
        );
        assert_eq!(slot.load().http_auth, Some(first.clone()));
        set.reconcile_with_http_auth(
            vec![(address, "http")],
            None,
            vec![],
            vec![(address, second.clone())],
        )
        .await
        .unwrap();
        assert!(Arc::ptr_eq(&slot, &set.data[&address].config));
        let _next_client = TcpStream::connect(address).await.unwrap();
        let next = tokio::time::timeout(std::time::Duration::from_secs(2), accepted.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(original.http_auth, Some(first));
        assert_eq!(next.http_auth, Some(second));
        set.reconcile(vec![(address, "mixed")], None, vec![])
            .await
            .unwrap();
        assert!(slot.load().http_auth.is_none());
        set.stop_accepting().await;
    }

    #[tokio::test]
    async fn stop_accepting_closes_the_listen_socket() {
        let first = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = first.local_addr().unwrap();
        drop(first);

        let mut set = empty_set();
        set.reconcile(vec![(address, "http")], None, Vec::new())
            .await
            .unwrap();
        TcpStream::connect(address).await.unwrap();

        set.stop_accepting().await;
        assert!(set.data.is_empty());
        assert!(
            TcpStream::connect(address).await.is_err(),
            "stopped listener must refuse new connections"
        );
        TcpListener::bind(address)
            .await
            .expect("stopped listener must release the port");

        set.reconcile(vec![(address, "http")], None, Vec::new())
            .await
            .unwrap();
        assert!(
            set.data.is_empty(),
            "reconcile after shutdown must not reopen listeners"
        );
    }
}
