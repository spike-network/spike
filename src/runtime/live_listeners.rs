//! Transactional reuse of data-plane TCP listeners across reloads.

use crate::profile::PortForwardingConfig;
use crate::runtime::control::readiness::RuntimeReadiness;
use anyhow::{Context, Result};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::task::JoinHandle;
use tracing::{error, info, warn};

pub(crate) struct AcceptedConnection {
    pub socket: TcpStream,
    pub peer: SocketAddr,
    pub kind: String,
    pub permit: OwnedSemaphorePermit,
}

pub(crate) struct PortForwardAcceptedConnection {
    pub socket: TcpStream,
    pub peer: SocketAddr,
    pub config: PortForwardingConfig,
    pub permit: OwnedSemaphorePermit,
}

struct LiveDataListener {
    kind: Arc<Mutex<String>>,
    task: JoinHandle<()>,
}

struct LiveForward {
    config: Arc<Mutex<PortForwardingConfig>>,
    task: JoinHandle<()>,
}

pub(crate) struct LiveListenerSet {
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
    pub(crate) fn new(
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

    pub(crate) async fn reconcile(
        &mut self,
        data: Vec<(SocketAddr, &str)>,
        mtproto: Option<SocketAddr>,
        forwards: Vec<PortForwardingConfig>,
    ) -> Result<()> {
        if self.stopped {
            return Ok(());
        }
        let desired_data: BTreeMap<SocketAddr, String> = data
            .into_iter()
            .map(|(address, kind)| (address, kind.to_string()))
            .collect();
        let desired_forwards: BTreeMap<SocketAddr, PortForwardingConfig> = forwards
            .into_iter()
            .map(|config| (config.listen, config))
            .collect();

        let mut new_data = Vec::new();
        for (address, kind) in &desired_data {
            if self.data.contains_key(address) {
                continue;
            }
            let listener = TcpListener::bind(*address)
                .await
                .with_context(|| format!("bind {address} ({kind})"))?;
            new_data.push((*address, kind.clone(), listener));
        }

        let mut new_mtproto = None;
        if let Some(address) = mtproto
            && self
                .mtproto
                .as_ref()
                .is_none_or(|(current, _)| *current != address)
        {
            let listener = TcpListener::bind(address)
                .await
                .with_context(|| format!("bind MTProto {address}"))?;
            new_mtproto = Some((address, listener));
        }

        let mut new_forwards = Vec::new();
        for (address, config) in &desired_forwards {
            if self.forwards.contains_key(address) {
                continue;
            }
            let listener = TcpListener::bind(*address)
                .await
                .with_context(|| format!("bind port forward {address}"))?;
            new_forwards.push((*address, config.clone(), listener));
        }

        for (address, kind, listener) in new_data {
            info!(%address, kind = %kind, "spike proxy listening");
            let slot = spawn_data_listener(
                listener,
                kind,
                Arc::clone(&self.conn_sem),
                self.accepted_tx.clone(),
                self.readiness.listener_guard(),
            );
            self.data.insert(address, slot);
        }
        for (address, listener) in self.data.iter() {
            if let Some(kind) = desired_data.get(address) {
                *listener
                    .kind
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = kind.clone();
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
                *slot
                    .config
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = config.clone();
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
    pub(crate) async fn stop_accepting(&mut self) {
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
    kind: String,
    sem: Arc<Semaphore>,
    accepted_tx: mpsc::UnboundedSender<AcceptedConnection>,
    readiness_guard: crate::runtime::control::readiness::RuntimeComponentGuard,
) -> LiveDataListener {
    let kind = Arc::new(Mutex::new(kind));
    let kind_for_task = Arc::clone(&kind);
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
            let kind = kind_for_task
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone();
            if accepted_tx
                .send(AcceptedConnection {
                    socket,
                    peer,
                    kind,
                    permit,
                })
                .is_err()
            {
                return;
            }
        }
    });
    LiveDataListener { kind, task }
}

fn spawn_mtproto_listener(
    listener: TcpListener,
    sem: Arc<Semaphore>,
    accepted_tx: mpsc::UnboundedSender<AcceptedConnection>,
    readiness_guard: crate::runtime::control::readiness::RuntimeComponentGuard,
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
    readiness_guard: crate::runtime::control::readiness::RuntimeComponentGuard,
) -> LiveForward {
    let config = Arc::new(Mutex::new(config));
    let config_for_task = Arc::clone(&config);
    let task = tokio::spawn(async move {
        let _readiness_guard = readiness_guard;
        let mut err_count = 0_u32;
        loop {
            let listen = config_for_task
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .listen;
            let (socket, peer) = match listener.accept().await {
                Ok(value) => {
                    err_count = 0;
                    value
                }
                Err(error) => {
                    err_count += 1;
                    error!(listen = %listen, %error, "port forward accept failed");
                    if err_count >= 10 {
                        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                    }
                    continue;
                }
            };
            let _ = socket.set_nodelay(true);
            let Ok(permit) = sem.clone().try_acquire_owned() else {
                warn!(%peer, listen = %listen, "connection limit reached, dropping port forward");
                continue;
            };
            let config = config_for_task
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone();
            if accepted_tx
                .send(PortForwardAcceptedConnection {
                    socket,
                    peer,
                    config,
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
    use crate::runtime::control::readiness::RuntimeReadiness;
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
        let first_kind = Arc::clone(&set.data.get(&first_addr).unwrap().kind);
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
            &set.data.get(&first_addr).unwrap().kind
        ));
        assert_eq!(*first_kind.lock().unwrap(), "mixed");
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
