//! SIP003 external transport plugins for Shadowsocks.
//!
//! A plugin is started on demand, receives the standard `SS_*` environment,
//! and exposes a loopback TCP listener. Concurrent connections for the same
//! policy/configuration share the child process. When an `underlying-proxy`
//! supplied a preconnected stream, a loopback bridge preserves that policy
//! path instead of allowing the child to dial the server directly.

use super::child_lifecycle::ManagedChild;
use crate::runtime::stream::AnyStream;
use anyhow::{Context, Result, bail};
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
use tokio::sync::{Mutex, mpsc};
use tokio::task::JoinHandle;
use tracing::{debug, warn};

const START_RETRY_INTERVAL: Duration = Duration::from_millis(10);
const BRIDGE_QUEUE_CAPACITY: usize = 128;

#[cfg(all(test, target_os = "macos"))]
#[path = "sip003_traffic_tests.rs"]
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

struct PluginBridge {
    streams: mpsc::Sender<AnyStream>,
    task: JoinHandle<()>,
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
        let instance = plugin_instance(&key).await?;
        match connect_local(&instance, deadline).await {
            Ok(stream) => {
                if let Some(remote) = underlying.take() {
                    let bridge = instance
                        .bridge
                        .as_ref()
                        .context("SIP003 chained plugin has no stream bridge")?;
                    if let Err(error) = bridge.streams.send(remote).await {
                        underlying = Some(error.0);
                        last_error = Some(anyhow::anyhow!("SIP003 stream bridge stopped"));
                        evict(&key, &instance).await;
                        drop(stream);
                        continue;
                    }
                }
                return Ok(AnyStream::new(PluginStream {
                    stream: spike_transport::TcpTrafficContext::capture().meter(stream),
                    _instance: instance,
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

async fn plugin_instance(key: &PluginKey) -> Result<Arc<PluginInstance>> {
    let mut plugins = PLUGINS.lock().await;
    plugins.retain(|_, instance| instance.strong_count() > 0);
    if let Some(instance) = plugins.get(key).and_then(Weak::upgrade) {
        return Ok(instance);
    }
    let instance = Arc::new(start_plugin(key).await?);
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

async fn start_plugin(key: &PluginKey) -> Result<PluginInstance> {
    let local_port = reserve_loopback_port()?;
    let local_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, local_port));

    let (plugin_remote_host, plugin_remote_port, bridge) = if key.bridged {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .context("bind SIP003 underlying bridge")?;
        let bridge_port = listener.local_addr()?.port();
        let (streams, receiver) = mpsc::channel(BRIDGE_QUEUE_CAPACITY);
        let task = crate::runtime::dns::spawn_connector_task(run_bridge(listener, receiver));
        (
            Ipv4Addr::LOCALHOST.to_string(),
            bridge_port,
            Some(PluginBridge { streams, task }),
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
        match TcpStream::connect(instance.local_addr).await {
            Ok(stream) => return Ok(stream),
            Err(error) => {
                if let Some(status) = instance.exited()? {
                    bail!("SIP003 plugin exited before accepting connections: {status}");
                }
                if Instant::now() >= deadline {
                    return Err(error).context("SIP003 plugin listener startup timed out");
                }
                tokio::time::sleep(START_RETRY_INTERVAL).await;
            }
        }
    }
}

async fn run_bridge(listener: TcpListener, mut streams: mpsc::Receiver<AnyStream>) {
    loop {
        let (plugin, _) = match listener.accept().await {
            Ok(connection) => connection,
            Err(error) => {
                warn!(%error, "SIP003 underlying bridge accept failed");
                return;
            }
        };
        let Some(mut underlying) = streams.recv().await else {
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
        streams.send(AnyStream::new(underlying)).await.unwrap();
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
}
