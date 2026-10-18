//! Surge-compatible external proxy process lifecycle.
//!
//! Each policy starts its configured executable on first use and forwards TCP
//! and optional UDP through the program's loopback SOCKS5 listener. Processes
//! remain scoped to their owning policy engine, restart after an observed exit,
//! and are terminated when the engine is replaced or shuts down.

use super::child_lifecycle::ManagedChild;
use crate::profile::ParsedProxy;
use crate::runtime::RuntimeDirectories;
use crate::runtime::directories::ensure_private_directory;
use crate::runtime::stream::AnyStream;
use anyhow::{Context, Result, bail, ensure};
use std::collections::HashMap;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::process::Command;
use tokio::time::Instant;
use tracing::debug;

const START_RETRY_DELAY: Duration = Duration::from_millis(500);
const START_RETRIES: usize = 6;
const MAX_POOLED_PROCESSES: usize = 64;

#[cfg(all(test, target_os = "macos"))]
#[path = "external_traffic_tests.rs"]
mod traffic_tests;

#[derive(Clone, PartialEq, Eq)]
pub struct ExternalConfig {
    executable: String,
    arguments: Vec<String>,
    local_port: u16,
    addresses: Vec<IpAddr>,
    udp_relay: bool,
    digest: [u8; 32],
}

impl fmt::Debug for ExternalConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ExternalConfig")
            .field("executable", &self.executable)
            .field(
                "arguments",
                &format_args!("<{} values>", self.arguments.len()),
            )
            .field("local_port", &self.local_port)
            .field("addresses", &self.addresses)
            .field("udp_relay", &self.udp_relay)
            .finish()
    }
}

impl ExternalConfig {
    pub(super) fn history_fingerprint(&self) -> [u8; 32] {
        let Self {
            executable,
            arguments,
            local_port,
            addresses,
            udp_relay,
            digest: _,
        } = self;
        super::history::digest(serde_json::json!([
            executable, arguments, local_port, addresses, udp_relay
        ]))
    }

    pub(crate) fn from_parsed(parsed: &ParsedProxy) -> Result<Arc<Self>> {
        let executable = required_scalar(parsed, "exec")?;
        ensure!(
            Path::new(executable).is_absolute(),
            "external exec must be an absolute path"
        );
        let local_port = required_scalar(parsed, "local-port")?
            .parse::<u16>()
            .context("external local-port must be an integer from 1 to 65535")?;
        ensure!(local_port != 0, "external local-port must not be zero");
        let arguments = repeated_values(parsed, "args")
            .map(str::to_string)
            .collect::<Vec<_>>();
        let addresses = repeated_values(parsed, "addresses")
            .map(|value| {
                value
                    .parse::<IpAddr>()
                    .with_context(|| format!("external address `{value}` is not an IP address"))
            })
            .collect::<Result<Vec<_>>>()?;
        let udp_relay = optional_scalar(parsed, "udp-relay")?
            .map(parse_bool)
            .transpose()?
            .unwrap_or(false);
        let digest = config_digest(executable, &arguments, local_port, &addresses, udp_relay);
        Ok(Arc::new(Self {
            executable: executable.to_string(),
            arguments,
            local_port,
            addresses,
            udp_relay,
            digest,
        }))
    }

    pub(crate) fn udp_relay(&self) -> bool {
        self.udp_relay
    }
}

fn explicit_values<'a>(parsed: &'a ParsedProxy, name: &str) -> Vec<&'a str> {
    parsed
        .ordered_params
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
        .collect()
}

fn repeated_values<'a>(parsed: &'a ParsedProxy, name: &str) -> impl Iterator<Item = &'a str> {
    explicit_values(parsed, name).into_iter()
}

fn required_scalar<'a>(parsed: &'a ParsedProxy, name: &str) -> Result<&'a str> {
    optional_scalar(parsed, name)?.with_context(|| format!("external missing {name}"))
}

fn optional_scalar<'a>(parsed: &'a ParsedProxy, name: &str) -> Result<Option<&'a str>> {
    let values = explicit_values(parsed, name);
    ensure!(
        values.len() <= 1,
        "external parameter `{name}` cannot be repeated"
    );
    Ok(values.first().copied())
}

fn parse_bool(value: &str) -> Result<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "true" | "yes" | "on" | "1" => Ok(true),
        "false" | "no" | "off" | "0" => Ok(false),
        _ => bail!("external udp-relay expects a Boolean, got `{value}`"),
    }
}

fn config_digest(
    executable: &str,
    arguments: &[String],
    local_port: u16,
    addresses: &[IpAddr],
    udp_relay: bool,
) -> [u8; 32] {
    let mut digest = blake3::Hasher::new();
    digest.update(executable.as_bytes());
    digest.update(&[0]);
    for argument in arguments {
        digest.update(argument.as_bytes());
        digest.update(&[0]);
    }
    digest.update(&local_port.to_le_bytes());
    digest.update(&[udp_relay as u8]);
    for address in addresses {
        digest.update(address.to_string().as_bytes());
        digest.update(&[0]);
    }
    *digest.finalize().as_bytes()
}

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
struct ProcessKey {
    scope: String,
    config_digest: [u8; 32],
    runtime_directory: PathBuf,
}

pub(crate) struct ExternalProcess {
    local_address: SocketAddr,
    child: Mutex<Option<ManagedChild>>,
    log_path: PathBuf,
}

impl fmt::Debug for ExternalProcess {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ExternalProcess")
            .field("local_address", &self.local_address)
            .field("log_path", &self.log_path)
            .finish_non_exhaustive()
    }
}

impl ExternalProcess {
    fn start(key: &ProcessKey, config: &ExternalConfig) -> Result<Arc<Self>> {
        let local_address = SocketAddr::from((Ipv4Addr::LOCALHOST, config.local_port));
        ensure_local_listener_available(local_address)?;
        let log_directory = key.runtime_directory.join("external");
        ensure_private_directory(&log_directory)?;
        let log_id = process_log_id(key);
        let log_path = log_directory.join(format!("external-{log_id}.log"));
        let (stdout, stderr) = open_process_log(&log_path)?;
        let mut command = Command::new(&config.executable);
        command
            .args(&config.arguments)
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::from(stderr))
            .kill_on_drop(true);
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            command.as_std_mut().process_group(0);
        }
        super::configure_child_parent_death_signal(&mut command);
        let child = ManagedChild::spawn(&mut command, true).with_context(|| {
            format!(
                "start external proxy `{}`; process log: {}",
                config.executable,
                log_path.display()
            )
        })?;
        debug!(
            executable = %config.executable,
            local_port = config.local_port,
            log_path = %log_path.display(),
            "started external proxy process"
        );
        Ok(Arc::new(Self {
            local_address,
            child: Mutex::new(Some(child)),
            log_path,
        }))
    }

    fn exit_status(&self) -> Result<Option<std::process::ExitStatus>> {
        let mut child = self
            .child
            .lock()
            .map_err(|_| anyhow::anyhow!("external process lock poisoned"))?;
        let child = child
            .as_mut()
            .context("external process is shutting down")?;
        child.try_wait().context("inspect external proxy process")
    }

    fn is_closed(&self) -> bool {
        !matches!(self.exit_status(), Ok(None))
    }

    fn terminate(&self) {
        let child = self
            .child
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(child) = child {
            drop(child);
        }
    }

    pub(crate) async fn connect_local(self: &Arc<Self>, timeout: Duration) -> Result<AnyStream> {
        let deadline = Instant::now() + timeout;
        for retry in 0..=START_RETRIES {
            if let Some(status) = self.exit_status()? {
                bail!(
                    "external proxy exited with {status}; process log: {}",
                    self.log_path.display()
                );
            }
            let now = Instant::now();
            ensure!(
                now < deadline,
                "external SOCKS5 listener {} startup timed out; process log: {}",
                self.local_address,
                self.log_path.display()
            );
            match tokio::time::timeout(deadline - now, TcpStream::connect(self.local_address)).await
            {
                Ok(Ok(stream)) => {
                    return Ok(AnyStream::new(OwnedExternalStream {
                        stream: spike_transport::TcpTrafficContext::capture().meter(stream),
                        _process: Arc::clone(self),
                    }));
                }
                Ok(Err(error))
                    if error.kind() == io::ErrorKind::ConnectionRefused
                        && retry < START_RETRIES =>
                {
                    let wake = (Instant::now() + START_RETRY_DELAY).min(deadline);
                    tokio::time::sleep_until(wake).await;
                }
                Ok(Err(error)) => {
                    return Err(error).with_context(|| {
                        format!(
                            "connect external SOCKS5 listener {}; process log: {}",
                            self.local_address,
                            self.log_path.display()
                        )
                    });
                }
                Err(_) => {
                    bail!(
                        "external SOCKS5 listener {} startup timed out; process log: {}",
                        self.local_address,
                        self.log_path.display()
                    );
                }
            }
        }
        unreachable!("external startup retry loop always returns")
    }
}

fn ensure_local_listener_available(address: SocketAddr) -> Result<()> {
    match std::net::TcpListener::bind(address) {
        Ok(listener) => {
            drop(listener);
            Ok(())
        }
        Err(error) if error.kind() == io::ErrorKind::AddrInUse => {
            bail!("external SOCKS5 listener {address} is already in use")
        }
        Err(error) => Err(error)
            .with_context(|| format!("check external SOCKS5 listener availability at {address}")),
    }
}

impl Drop for ExternalProcess {
    fn drop(&mut self) {
        let Ok(child) = self.child.get_mut() else {
            return;
        };
        let Some(child) = child.take() else {
            return;
        };
        drop(child);
    }
}

struct OwnedExternalStream {
    stream: spike_transport::MeteredStream<TcpStream>,
    _process: Arc<ExternalProcess>,
}

impl AsyncRead for OwnedExternalStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(context, buffer)
    }
}

impl AsyncWrite for OwnedExternalStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(context, buffer)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(context)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        context: &mut TaskContext<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(context)
    }
}

static PROCESS_POOL: OnceLock<Mutex<HashMap<ProcessKey, Arc<ExternalProcess>>>> = OnceLock::new();
static PROCESS_LOCKS: OnceLock<Mutex<HashMap<ProcessKey, Weak<tokio::sync::Mutex<()>>>>> =
    OnceLock::new();

fn process_pool() -> &'static Mutex<HashMap<ProcessKey, Arc<ExternalProcess>>> {
    PROCESS_POOL.get_or_init(|| Mutex::new(HashMap::new()))
}

fn process_lock(key: &ProcessKey) -> Arc<tokio::sync::Mutex<()>> {
    let mut locks = PROCESS_LOCKS
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    locks.retain(|_, lock| lock.strong_count() > 0);
    if let Some(lock) = locks.get(key).and_then(Weak::upgrade) {
        return lock;
    }
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    locks.insert(key.clone(), Arc::downgrade(&lock));
    lock
}

fn cached_process(key: &ProcessKey) -> Option<Arc<ExternalProcess>> {
    let mut pool = process_pool()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let removed = pool
        .get(key)
        .is_some_and(|process| process.is_closed())
        .then(|| pool.remove(key))
        .flatten();
    let process = pool.get(key).cloned();
    drop(pool);
    drop(removed);
    process
}

fn invalidate_process(key: &ProcessKey, process: &Arc<ExternalProcess>) {
    let mut pool = process_pool()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let removed = pool
        .get(key)
        .is_some_and(|current| Arc::ptr_eq(current, process))
        .then(|| pool.remove(key))
        .flatten();
    drop(pool);
    drop(removed);
}

pub(crate) async fn process_reused(
    scope: String,
    config: Arc<ExternalConfig>,
    directories: &RuntimeDirectories,
) -> Result<Arc<ExternalProcess>> {
    let key = ProcessKey {
        scope,
        config_digest: config.digest,
        runtime_directory: directories.runtime_dir.clone(),
    };
    if let Some(process) = cached_process(&key) {
        return Ok(process);
    }
    let lock = process_lock(&key);
    let _guard = lock.lock().await;
    if let Some(process) = cached_process(&key) {
        return Ok(process);
    }
    let process = ExternalProcess::start(&key, &config)?;
    let mut pool = process_pool()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let closed = pool
        .iter()
        .filter(|(_, process)| process.is_closed())
        .map(|(key, _)| key.clone())
        .collect::<Vec<_>>();
    let mut removed = closed
        .into_iter()
        .filter_map(|key| pool.remove(&key))
        .collect::<Vec<_>>();
    if pool.len() >= MAX_POOLED_PROCESSES
        && let Some(candidate) = pool.keys().next().cloned()
        && let Some(process) = pool.remove(&candidate)
    {
        removed.push(process);
    }
    pool.insert(key, Arc::clone(&process));
    drop(pool);
    drop(removed);
    Ok(process)
}

pub(crate) async fn dial_reused(
    scope: String,
    config: Arc<ExternalConfig>,
    directories: &RuntimeDirectories,
    target_host: &str,
    target_port: u16,
    timeout: Duration,
) -> Result<AnyStream> {
    let key = ProcessKey {
        scope: scope.clone(),
        config_digest: config.digest,
        runtime_directory: directories.runtime_dir.clone(),
    };
    let process = process_reused(scope.clone(), Arc::clone(&config), directories).await?;
    match dial_process(&process, target_host, target_port, timeout).await {
        Ok(stream) => Ok(stream),
        Err(first_error) => {
            // A supervised proxy can disappear after `try_wait` reports it as
            // live but before (or during) the SOCKS handshake. Discard that
            // generation after any failed dial: a healthy local SOCKS server
            // reports target failures in-band, so restarting it is safe and
            // also prevents the next request from inheriting a stale listener.
            if !process.is_closed() && is_target_rejection(&first_error) {
                return Err(first_error);
            }
            debug!(error = %format_args!("{first_error:#}"), "external proxy dial failed; replacing supervised process");
            invalidate_process(&key, &process);
            process.terminate();
            let retry = process_reused(scope, config, directories)
                .await
                .with_context(|| format!("replace external process after: {first_error:#}"))?;
            let result = dial_process(&retry, target_host, target_port, timeout)
                .await
                .with_context(|| format!("external retry after: {first_error:#}"));
            if result.is_err() {
                invalidate_process(&key, &retry);
            }
            result
        }
    }
}

fn is_target_rejection(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .to_string()
            .starts_with("SOCKS5 connect failed with code ")
    })
}

async fn dial_process(
    process: &Arc<ExternalProcess>,
    target_host: &str,
    target_port: u16,
    timeout: Duration,
) -> Result<AnyStream> {
    let mut stream = process.connect_local(timeout).await?;
    tokio::time::timeout(timeout, async {
        super::socks5_handshake(&mut stream, None, None).await?;
        super::socks5_connect(&mut stream, target_host, target_port).await?;
        Result::<_>::Ok(stream)
    })
    .await
    .with_context(|| format!("external SOCKS5 dial to {target_host}:{target_port} timed out"))?
}

pub(crate) fn clear_process_scopes(prefix: &str) {
    let mut pool = process_pool()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let keys = pool
        .keys()
        .filter(|key| key.scope.starts_with(prefix))
        .cloned()
        .collect::<Vec<_>>();
    let removed = keys
        .into_iter()
        .filter_map(|key| pool.remove(&key))
        .collect::<Vec<_>>();
    drop(pool);
    drop(removed);
    if let Some(locks) = PROCESS_LOCKS.get() {
        locks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .retain(|key, _| !key.scope.starts_with(prefix));
    }
}

pub(crate) fn shutdown_processes() {
    let processes = {
        let mut pool = process_pool()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        pool.drain().map(|(_, process)| process).collect::<Vec<_>>()
    };
    drop(processes);
    if let Some(locks) = PROCESS_LOCKS.get() {
        locks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
    }
}

fn process_log_id(key: &ProcessKey) -> String {
    let mut digest = blake3::Hasher::new();
    digest.update(key.scope.as_bytes());
    digest.update(&key.config_digest);
    hex::encode(&digest.finalize().as_bytes()[..12])
}

fn open_process_log(path: &Path) -> Result<(File, File)> {
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let stdout = options
        .open(path)
        .with_context(|| format!("open external process log {}", path.display()))?;
    let stderr = stdout
        .try_clone()
        .with_context(|| format!("duplicate external process log {}", path.display()))?;
    Ok((stdout, stderr))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::parse_proxy_body;

    // Windows paths need a drive to be absolute.
    const HELPER: &str = if cfg!(windows) {
        "C:/mock-helper"
    } else {
        "/opt/mock-helper"
    };

    #[test]
    fn parses_ordered_external_process_configuration() {
        let parsed = parse_proxy_body(&format!(
            "external, exec={HELPER}, args=first, args=second, local-port=1080, addresses=203.0.113.10, udp-relay=true",
        ))
        .unwrap();
        let config = ExternalConfig::from_parsed(&parsed).unwrap();
        assert_eq!(config.executable, HELPER);
        assert_eq!(config.arguments, ["first", "second"]);
        assert_eq!(config.local_port, 1080);
        assert_eq!(
            config.addresses,
            ["203.0.113.10".parse::<IpAddr>().unwrap()]
        );
        assert!(config.udp_relay);
    }

    #[test]
    fn rejects_ambiguous_or_unsafe_external_configuration() {
        for (body, expected) in [
            (
                "external, exec=relative-helper, local-port=1080".to_owned(),
                "absolute path",
            ),
            (
                format!("external, exec={HELPER}, local-port=0"),
                "must not be zero",
            ),
            (
                format!("external, exec={HELPER}, local-port=1080, local-port=1081"),
                "cannot be repeated",
            ),
            (
                format!("external, exec={HELPER}, local-port=1080, addresses=example.test"),
                "not an IP address",
            ),
        ] {
            let error = ExternalConfig::from_parsed(&parse_proxy_body(&body).unwrap())
                .unwrap_err()
                .to_string();
            assert!(error.contains(expected), "{error}");
        }
    }
}
