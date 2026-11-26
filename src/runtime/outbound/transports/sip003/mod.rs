//! SIP003 external transport plugins for Shadowsocks.
//!
//! A plugin is started on demand, receives the standard `SS_*` environment,
//! and exposes a loopback TCP listener. Concurrent connections for the same
//! policy/configuration share the child process. When an `underlying-proxy`
//! supplied a preconnected stream, a loopback bridge preserves that policy
//! path instead of allowing the child to dial the server directly.

use super::child_lifecycle::ManagedChild;
use anyhow::{Context, Result, bail};
use spike_transport::AnyStream;
use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::process::Stdio;
use std::sync::{Arc, LazyLock, Mutex as StdMutex, Weak};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::Command;
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::task::JoinHandle;
use tracing::{debug, warn};

const START_RETRY_INTERVAL: Duration = Duration::from_millis(10);
const BRIDGE_QUEUE_CAPACITY: usize = 128;
const MAX_BRIDGED_PLUGIN_INSTANCES: usize = 32;

#[cfg(all(test, target_os = "macos"))]
mod traffic_tests;

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
struct PluginKey {
    scope: String,
    executable: String,
    options: Option<String>,
    remote_host: String,
    remote_port: u16,
    bridged: bool,
}

struct BridgedStream {
    stream: AnyStream,
    owner: Weak<()>,
}

struct PluginBridge {
    streams: mpsc::Sender<BridgedStream>,
    task: JoinHandle<()>,
    _permit: OwnedSemaphorePermit,
}

struct PluginInstance {
    local_addr: SocketAddr,
    child: StdMutex<Option<ManagedChild>>,
    bridge: Option<PluginBridge>,
}

impl PluginInstance {
    fn exited(&self) -> Result<Option<std::process::ExitStatus>> {
        self.child
            .lock()
            .map_err(|_| anyhow::anyhow!("SIP003 child lock poisoned"))?
            .as_mut()
            .context("SIP003 child is shutting down")?
            .try_wait()
            .context("query SIP003 plugin status")
    }
}

impl Drop for PluginInstance {
    fn drop(&mut self) {
        if let Some(bridge) = &self.bridge {
            bridge.task.abort();
        }
        if let Ok(child) = self.child.get_mut()
            && let Some(child) = child.take()
        {
            drop(child);
        }
    }
}

struct PluginStream {
    stream: spike_transport::MeteredStream<TcpStream>,
    _instance: Arc<PluginInstance>,
    _bridge_owner: Option<Arc<()>>,
}

impl AsyncRead for PluginStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for PluginStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

static PLUGINS: LazyLock<Mutex<HashMap<PluginKey, Weak<PluginInstance>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static BRIDGED_PLUGIN_LIMIT: LazyLock<Arc<Semaphore>> =
    LazyLock::new(|| Arc::new(Semaphore::new(MAX_BRIDGED_PLUGIN_INSTANCES)));

/// Open one Shadowsocks byte stream through a SIP003 plugin.
pub(crate) async fn connect(
    executable: &str,
    options: Option<&str>,
    remote_host: &str,
    remote_port: u16,
    mut underlying: Option<AnyStream>,
    timeout: Duration,
    scope: &str,
) -> Result<AnyStream> {
    if executable.trim().is_empty() {
        bail!("SIP003 plugin executable is empty");
    }
    let key = PluginKey {
        scope: scope.to_string(),
        executable: executable.to_string(),
        options: options.map(str::to_string),
        remote_host: remote_host.to_string(),
        remote_port,
        bridged: underlying.is_some(),
    };
    let deadline = Instant::now() + timeout;
    let mut last_error = None;

    // A child may have exited between the weak-cache lookup and the local
    // connect. Evict and restart once before surfacing the failure.
    for _ in 0..2 {
        let instance = plugin_instance(&key, deadline).await?;
        match connect_local(&instance, deadline).await {
            Ok(stream) => {
                let mut bridge_owner = None;
                if let Some(remote) = underlying.take() {
                    let bridge = instance
                        .bridge
                        .as_ref()
                        .context("SIP003 chained plugin has no stream bridge")?;
                    let owner = Arc::new(());
                    match send_bridged_stream(
                        &bridge.streams,
                        remote,
                        Arc::downgrade(&owner),
                        deadline,
                    )
                    .await
                    {
                        Ok(()) => {
                            bridge_owner = Some(owner);
                        }
                        Err(BridgedSendError::Closed(remote)) => {
                            underlying = Some(remote);
                            last_error = Some(anyhow::anyhow!("SIP003 stream bridge stopped"));
                            evict(&key, &instance).await;
                            drop(stream);
                            continue;
                        }
                        Err(BridgedSendError::TimedOut) => {
                            evict(&key, &instance).await;
                            drop(stream);
                            bail!("SIP003 stream bridge send timed out");
                        }
                    }
                }
                return Ok(AnyStream::new(PluginStream {
                    stream: spike_transport::TcpTrafficContext::capture().meter(stream),
                    _instance: instance,
                    _bridge_owner: bridge_owner,
                }));
            }
            Err(error) => {
                last_error = Some(error);
                evict(&key, &instance).await;
            }
        }
    }

    Err(last_error.unwrap_or_else(|| anyhow::anyhow!("SIP003 plugin startup failed")))
}

enum BridgedSendError {
    Closed(AnyStream),
    TimedOut,
}

async fn send_bridged_stream(
    sender: &mpsc::Sender<BridgedStream>,
    stream: AnyStream,
    owner: Weak<()>,
    deadline: Instant,
) -> std::result::Result<(), BridgedSendError> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    match tokio::time::timeout(remaining, sender.send(BridgedStream { stream, owner })).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => Err(BridgedSendError::Closed(error.0.stream)),
        Err(_) => Err(BridgedSendError::TimedOut),
    }
}

async fn acquire_bridged_permit(
    limit: &Arc<Semaphore>,
    deadline: Instant,
) -> Result<OwnedSemaphorePermit> {
    if let Ok(permit) = Arc::clone(limit).try_acquire_owned() {
        return Ok(permit);
    }
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        bail!("SIP003 bridged plugin concurrency limit ({MAX_BRIDGED_PLUGIN_INSTANCES}) reached");
    }
    match tokio::time::timeout(remaining, Arc::clone(limit).acquire_owned()).await {
        Ok(Ok(permit)) => Ok(permit),
        Ok(Err(_)) => bail!("SIP003 bridged plugin concurrency limiter closed"),
        Err(_) => bail!(
            "SIP003 bridged plugin concurrency limit ({MAX_BRIDGED_PLUGIN_INSTANCES}) reached before timeout"
        ),
    }
}

async fn plugin_instance(key: &PluginKey, deadline: Instant) -> Result<Arc<PluginInstance>> {
    plugin_instance_with_limit(key, deadline, &BRIDGED_PLUGIN_LIMIT).await
}

async fn plugin_instance_with_limit(
    key: &PluginKey,
    deadline: Instant,
    bridged_limit: &Arc<Semaphore>,
) -> Result<Arc<PluginInstance>> {
    if key.bridged {
        // Isolate bridged (underlying-proxy) requests in a dedicated plugin
        // instance so concurrent or dropped requests can never cross-pair
        // preconnected underlying streams on a shared bridge port, while
        // bounding concurrent bridged processes so bursts cannot exhaust
        // PIDs or file descriptors.
        let permit = acquire_bridged_permit(bridged_limit, deadline).await?;
        return Ok(Arc::new(start_plugin(key, Some(permit)).await?));
    }
    let mut plugins = PLUGINS.lock().await;
    plugins.retain(|_, instance| instance.strong_count() > 0);
    if let Some(instance) = plugins.get(key).and_then(Weak::upgrade) {
        return Ok(instance);
    }
    let instance = Arc::new(start_plugin(key, None).await?);
    plugins.insert(key.clone(), Arc::downgrade(&instance));
    Ok(instance)
}

async fn evict(key: &PluginKey, instance: &Arc<PluginInstance>) {
    let mut plugins = PLUGINS.lock().await;
    if plugins
        .get(key)
        .and_then(Weak::upgrade)
        .is_some_and(|cached| Arc::ptr_eq(&cached, instance))
    {
        plugins.remove(key);
    }
}

async fn start_plugin(
    key: &PluginKey,
    bridged_permit: Option<OwnedSemaphorePermit>,
) -> Result<PluginInstance> {
    let local_port = reserve_loopback_port()?;
    let local_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, local_port));

    let (plugin_remote_host, plugin_remote_port, bridge) = if key.bridged {
        let permit = bridged_permit.context("missing SIP003 bridged plugin permit")?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .context("bind SIP003 underlying bridge")?;
        let bridge_port = listener.local_addr()?.port();
        let (streams, receiver) = mpsc::channel(BRIDGE_QUEUE_CAPACITY);
        let task = crate::runtime::dns::spawn_connector_task(run_bridge(listener, receiver));
        (
            Ipv4Addr::LOCALHOST.to_string(),
            bridge_port,
            Some(PluginBridge {
                streams,
                task,
                _permit: permit,
            }),
        )
    } else {
        (key.remote_host.clone(), key.remote_port, None)
    };

    let mut command = Command::new(&key.executable);
    command
        .kill_on_drop(true)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .env_remove("SS_REMOTE_HOST")
        .env_remove("SS_REMOTE_PORT")
        .env_remove("SS_LOCAL_HOST")
        .env_remove("SS_LOCAL_PORT")
        .env_remove("SS_PLUGIN_OPTIONS")
        .env("SS_REMOTE_HOST", plugin_remote_host)
        .env("SS_REMOTE_PORT", plugin_remote_port.to_string())
        .env("SS_LOCAL_HOST", Ipv4Addr::LOCALHOST.to_string())
        .env("SS_LOCAL_PORT", local_port.to_string());
    if let Some(options) = key.options.as_deref() {
        command.env("SS_PLUGIN_OPTIONS", options);
    }
    let child = ManagedChild::spawn(&mut command, false)
        .with_context(|| format!("start SIP003 plugin `{}`", key.executable))?;
    debug!(plugin = %key.executable, local = %local_addr, bridged = key.bridged, "started SIP003 plugin");

    Ok(PluginInstance {
        local_addr,
        child: StdMutex::new(Some(child)),
        bridge,
    })
}

fn reserve_loopback_port() -> Result<u16> {
    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .context("reserve SIP003 plugin port")?;
    Ok(listener.local_addr()?.port())
}

async fn connect_local(instance: &PluginInstance, deadline: Instant) -> Result<TcpStream> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let connected = tokio::time::timeout(remaining, TcpStream::connect(instance.local_addr))
            .await
            .map_err(|_| anyhow::anyhow!("SIP003 plugin listener startup timed out"))?;
        match connected {
            Ok(stream) => {
                if let Some(status) = instance.exited()? {
                    bail!("SIP003 plugin exited before accepting connections: {status}");
                }
                return Ok(stream);
            }
            Err(error) => {
                if let Some(status) = instance.exited()? {
                    bail!("SIP003 plugin exited before accepting connections: {status}");
                }
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(error).context("SIP003 plugin listener startup timed out");
                }
                tokio::time::sleep(START_RETRY_INTERVAL.min(remaining)).await;
            }
        }
    }
}

async fn run_bridge(listener: TcpListener, mut streams: mpsc::Receiver<BridgedStream>) {
    loop {
        let (plugin, _) = match listener.accept().await {
            Ok(connection) => connection,
            Err(error) => {
                warn!(%error, "SIP003 underlying bridge accept failed");
                return;
            }
        };
        let Some(mut underlying) = recv_live_bridged_stream(&mut streams).await else {
            return;
        };
        let mut plugin = spike_transport::TcpTrafficContext::capture().meter(plugin);
        crate::runtime::dns::spawn_connector_task(async move {
            if let Err(error) = tokio::io::copy_bidirectional(&mut plugin, &mut underlying).await {
                debug!(%error, "SIP003 underlying bridge closed");
            }
        });
    }
}

async fn recv_live_bridged_stream(
    streams: &mut mpsc::Receiver<BridgedStream>,
) -> Option<AnyStream> {
    while let Some(entry) = streams.recv().await {
        if entry.owner.strong_count() > 0 {
            return Some(entry.stream);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn editor_retirement_closes_bridge_and_its_established_relays() {
        let context = crate::runtime::dns::ConnectorDnsContext::new(None);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let (streams, receiver) = mpsc::channel(BRIDGE_QUEUE_CAPACITY);
        let mut worker = None;
        context
            .scope(async {
                worker = Some(crate::runtime::dns::spawn_connector_task(run_bridge(
                    listener, receiver,
                )));
            })
            .await;
        let (underlying, mut peer) = tokio::io::duplex(4096);
        let owner = Arc::new(());
        streams
            .send(BridgedStream {
                stream: AnyStream::new(underlying),
                owner: Arc::downgrade(&owner),
            })
            .await
            .unwrap();
        let mut plugin = TcpStream::connect(address).await.unwrap();
        plugin.write_all(b"mock").await.unwrap();
        let mut received = [0_u8; 4];
        tokio::time::timeout(Duration::from_secs(1), peer.read_exact(&mut received))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&received, b"mock");
        context.retire_tasks(Duration::from_secs(1)).await.unwrap();
        assert!(worker.unwrap().await.unwrap_err().is_cancelled());
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), peer.read(&mut [0]))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), plugin.read(&mut [0]))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        assert!(streams.is_closed());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn connect_local_rejects_exited_plugin_even_when_port_accepts() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let unrelated_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let addr = unrelated_listener.local_addr().unwrap();
            let mut command = Command::new("true");
            command
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .kill_on_drop(true);
            let mut child = ManagedChild::spawn(&mut command, false).unwrap();
            // Wait until the child has definitely exited before calling connect_local.
            let _ = child.wait().await.unwrap();
            let instance = PluginInstance {
                local_addr: addr,
                child: StdMutex::new(Some(child)),
                bridge: None,
            };
            let err = connect_local(&instance, Instant::now() + Duration::from_secs(1))
                .await
                .unwrap_err();
            assert!(
                err.to_string().contains("exited before accepting"),
                "{err:#}"
            );
        })
        .await
        .expect("connect_local exited-child test timed out");
    }

    #[tokio::test]
    async fn run_bridge_skips_dropped_stale_requests_and_pairs_live_stream() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let address = listener.local_addr().unwrap();
            let (streams, receiver) = mpsc::channel(BRIDGE_QUEUE_CAPACITY);
            let worker = tokio::spawn(run_bridge(listener, receiver));

            // Queue a stale request whose owner has already been dropped.
            let (stale_underlying, _stale_peer) = tokio::io::duplex(4096);
            let stale_owner = Arc::new(());
            let stale_weak = Arc::downgrade(&stale_owner);
            drop(stale_owner);
            streams
                .send(BridgedStream {
                    stream: AnyStream::new(stale_underlying),
                    owner: stale_weak,
                })
                .await
                .unwrap();

            // Queue a live request.
            let (live_underlying, mut live_peer) = tokio::io::duplex(4096);
            let live_owner = Arc::new(());
            streams
                .send(BridgedStream {
                    stream: AnyStream::new(live_underlying),
                    owner: Arc::downgrade(&live_owner),
                })
                .await
                .unwrap();

            let mut plugin = TcpStream::connect(address).await.unwrap();
            plugin.write_all(b"live").await.unwrap();
            let mut received = [0u8; 4];
            live_peer.read_exact(&mut received).await.unwrap();
            assert_eq!(&received, b"live");

            worker.abort();
            let _ = worker.await;
        })
        .await
        .expect("stale bridge skip test timed out");
    }

    #[tokio::test]
    async fn send_bridged_stream_times_out_when_queue_is_full() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (tx, _rx) = mpsc::channel(1);
            let owner1 = Arc::new(());
            let (s1, _p1) = tokio::io::duplex(64);
            send_bridged_stream(
                &tx,
                AnyStream::new(s1),
                Arc::downgrade(&owner1),
                Instant::now() + Duration::from_secs(1),
            )
            .await
            .ok()
            .unwrap();

            let owner2 = Arc::new(());
            let (s2, _p2) = tokio::io::duplex(64);
            let res = send_bridged_stream(
                &tx,
                AnyStream::new(s2),
                Arc::downgrade(&owner2),
                Instant::now() + Duration::from_millis(25),
            )
            .await;
            assert!(matches!(res, Err(BridgedSendError::TimedOut)));
        })
        .await
        .expect("bounded bridge send test timed out");
    }

    #[tokio::test]
    async fn bridged_plugin_concurrency_limit_bounds_spawns_and_releases_on_drop() {
        tokio::time::timeout(Duration::from_secs(5), async {
            assert_eq!(MAX_BRIDGED_PLUGIN_INSTANCES, 32);
            let limit = Arc::new(Semaphore::new(2));
            let key = PluginKey {
                scope: "mock-sip003-limit".into(),
                executable: "/nonexistent-mock-sip003-plugin-binary".into(),
                options: None,
                remote_host: "example.test".into(),
                remote_port: 8388,
                bridged: true,
            };

            // A failed bridged plugin spawn must release its permit immediately.
            assert!(
                plugin_instance_with_limit(&key, Instant::now() + Duration::from_secs(1), &limit)
                    .await
                    .is_err()
            );
            assert_eq!(limit.available_permits(), 2);

            // Two active bridged PluginInstances saturate the semaphore.
            let p1 = acquire_bridged_permit(&limit, Instant::now() + Duration::from_secs(1))
                .await
                .unwrap();
            let p2 = acquire_bridged_permit(&limit, Instant::now() + Duration::from_secs(1))
                .await
                .unwrap();
            let (tx1, _rx1) = mpsc::channel(1);
            let (tx2, _rx2) = mpsc::channel(1);
            let inst1 = Arc::new(PluginInstance {
                local_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 1)),
                child: StdMutex::new(None),
                bridge: Some(PluginBridge {
                    streams: tx1,
                    task: tokio::spawn(std::future::pending()),
                    _permit: p1,
                }),
            });
            let inst2 = Arc::new(PluginInstance {
                local_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 2)),
                child: StdMutex::new(None),
                bridge: Some(PluginBridge {
                    streams: tx2,
                    task: tokio::spawn(std::future::pending()),
                    _permit: p2,
                }),
            });
            assert_eq!(limit.available_permits(), 0);

            // A third bridged request blocks and fails with concurrency-limit timeout
            // without attempting to spawn a process.
            let err = plugin_instance_with_limit(
                &key,
                Instant::now() + Duration::from_millis(30),
                &limit,
            )
            .await
            .err()
            .expect("saturated bridged plugin limiter must reject third spawn");
            assert!(err.to_string().contains("concurrency limit"), "{err:#}");

            // Dropping one PluginInstance releases its permit cleanly.
            drop(inst1);
            assert_eq!(limit.available_permits(), 1);
            let p3 = acquire_bridged_permit(&limit, Instant::now() + Duration::from_secs(1))
                .await
                .unwrap();
            drop(p3);
            drop(inst2);
            assert_eq!(limit.available_permits(), 2);
        })
        .await
        .expect("bridged plugin concurrency limit test timed out");
    }
}
