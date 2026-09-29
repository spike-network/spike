#![allow(dead_code)]

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
#[cfg(unix)]
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(unix)]
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const MANIFEST_SCHEMA_VERSION: u32 = 1;
const RUN_LABEL: &str = "org.spike.interop.run";
const SERVICE_LABEL: &str = "org.spike.interop.service";
static SERVICE_SEQUENCE: AtomicU64 = AtomicU64::new(1);
static NETWORK_SEQUENCE: AtomicU64 = AtomicU64::new(1);
#[cfg(unix)]
static UDP_PORT_LEASES: OnceLock<Mutex<Vec<fs::File>>> = OnceLock::new();

#[derive(Debug, Deserialize)]
struct ImageManifest {
    schema_version: u32,
    images: BTreeMap<String, ManifestImage>,
}

#[derive(Debug, Deserialize)]
struct ManifestImage {
    version: String,
    platform: String,
    reference: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReferenceImage {
    pub name: String,
    pub version: String,
    pub platform: String,
    pub reference: String,
}

pub fn reference_image(name: &str) -> Result<ReferenceImage> {
    let manifest = load_image_manifest()?;
    let image = manifest
        .images
        .get(name)
        .with_context(|| format!("unknown interop reference image `{name}`"))?;
    validate_digest_reference(&image.reference)?;
    Ok(ReferenceImage {
        name: name.to_string(),
        version: image.version.clone(),
        platform: image.platform.clone(),
        reference: image.reference.clone(),
    })
}

pub fn all_reference_images() -> Result<Vec<ReferenceImage>> {
    let manifest = load_image_manifest()?;
    manifest
        .images
        .into_iter()
        .map(|(name, image)| {
            validate_digest_reference(&image.reference)?;
            Ok(ReferenceImage {
                name,
                version: image.version,
                platform: image.platform,
                reference: image.reference,
            })
        })
        .collect()
}

/// Host UDP port used by container-to-host interop fixtures.
///
/// Dedicated soak hosts may set a fixed port so their firewall can grant the
/// narrowest possible bridge-to-host exception. Normal CI keeps requesting an
/// ephemeral port by leaving the variable unset.
pub fn host_udp_bind_port() -> u16 {
    host_bind_port("SPIKE_INTEROP_HOST_UDP_PORT")
}

/// Host TCP port used by container-to-host interop fixtures.
///
/// This is the TCP counterpart to [`host_udp_bind_port`].
pub fn host_tcp_bind_port() -> u16 {
    host_bind_port("SPIKE_INTEROP_HOST_TCP_PORT")
}

/// Host UDP port used to expose one container service to sibling containers.
///
/// The mapping binds only to the private bridge gateway. Dedicated soak hosts
/// may choose a fixed port for a narrow firewall exception; normal CI asks
/// Docker for an ephemeral port.
pub fn host_udp_forward_port() -> u16 {
    host_bind_port("SPIKE_INTEROP_HOST_UDP_FORWARD_PORT")
}

/// Pick a loopback UDP port that a reference container can publish explicitly.
pub fn reserve_udp_port() -> u16 {
    #[cfg(unix)]
    loop {
        let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = socket.local_addr().unwrap().port();
        match try_acquire_udp_port_lease(port).unwrap() {
            Some(lease) => {
                UDP_PORT_LEASES
                    .get_or_init(|| Mutex::new(Vec::new()))
                    .lock()
                    .unwrap()
                    .push(lease);
                return port;
            }
            None => continue,
        }
    }

    #[cfg(not(unix))]
    std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[cfg(unix)]
pub(crate) fn udp_port_lease_path(port: u16) -> PathBuf {
    std::env::temp_dir()
        .join("spike-interop-port-leases")
        .join(format!("udp-{port}.lock"))
}

#[cfg(unix)]
pub(crate) fn try_acquire_udp_port_lease(port: u16) -> std::io::Result<Option<fs::File>> {
    let path = udp_port_lease_path(port);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let lease = fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(path)?;
    // SAFETY: flock only observes the valid file descriptor owned by `lease`.
    let result = unsafe { libc::flock(lease.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if result == 0 {
        return Ok(Some(lease));
    }
    let error = std::io::Error::last_os_error();
    if error.kind() == ErrorKind::WouldBlock {
        Ok(None)
    } else {
        Err(error)
    }
}

/// Exchange one UDP packet while respecting intentional soak packet loss.
///
/// Ordinary reference tests retain a single attempt. A non-zero netem loss
/// rate permits up to three attempts because UDP relay does not guarantee
/// delivery; every successful response must still be validated by the caller.
pub async fn udp_round_trip_with_loss_retry(
    socket: &tokio::net::UdpSocket,
    destination: SocketAddr,
    packet: &[u8],
    case: &str,
) -> Vec<u8> {
    let lossy = std::env::var("SPIKE_SOAK_NETEM_LOSS_PERCENT")
        .ok()
        .and_then(|value| value.parse::<f64>().ok())
        .is_some_and(|value| value > 0.0);
    let attempts = if lossy { 3 } else { 1 };
    let response_timeout = if lossy {
        Duration::from_secs(5)
    } else {
        Duration::from_secs(10)
    };

    for attempt in 1..=attempts {
        socket.send_to(packet, destination).await.unwrap();
        let mut response = vec![0u8; 65_535];
        match tokio::time::timeout(response_timeout, socket.recv(&mut response)).await {
            Ok(result) => {
                let len = result.unwrap();
                response.truncate(len);
                return response;
            }
            Err(_) if attempt < attempts => continue,
            Err(_) => panic!("{case}: UDP response timed out after {attempts} attempt(s)"),
        }
    }
    unreachable!("UDP retry loop always returns or panics")
}

/// Global Spike TCP idle timeout used by long-lived interop cases.
///
/// The default matches the runtime. Soak campaigns raise it above their
/// protocol-specific idle window so the generic inbound timeout does not mask
/// the transport under test.
pub fn tcp_idle_timeout_seconds() -> String {
    std::env::var("SPIKE_INTEROP_TCP_IDLE_TIMEOUT_SECONDS").unwrap_or_else(|_| "300".to_string())
}

/// Number of independent operations issued by each endurance workload batch.
pub fn soak_concurrency() -> usize {
    usize_from_env("SPIKE_INTEROP_SOAK_CONCURRENCY", 8)
}

/// Number of workload batches executed per mode/transport before advancing.
pub fn soak_iterations() -> usize {
    usize_from_env("SPIKE_INTEROP_SOAK_ITERATIONS", 10)
}

/// Interval between deliberate reference-service restarts in endurance cases.
pub fn soak_restart_every() -> usize {
    usize_from_env("SPIKE_INTEROP_SOAK_RESTART_EVERY", 5)
}

/// Wall-clock interval between reference-service restarts in duration soaks.
pub fn soak_restart_interval() -> Duration {
    Duration::from_secs(u64_from_env(
        "SPIKE_INTEROP_SOAK_RESTART_INTERVAL_SECONDS",
        60,
    ))
}

/// Idle window exercised by protocol endurance cases.
pub fn soak_idle_seconds() -> u64 {
    u64_from_env("SPIKE_INTEROP_IDLE_SECONDS", 2)
}

/// Minimum time that a stability workload keeps the same runtime processes alive.
pub fn soak_duration() -> Option<Duration> {
    let seconds = u64_from_env("SPIKE_INTEROP_SOAK_DURATION_SECONDS", 0);
    (seconds > 0).then(|| Duration::from_secs(seconds))
}

/// Warm-up time excluded from stability resource growth measurements.
pub fn soak_warmup_duration() -> Option<Duration> {
    let seconds = u64_from_env("SPIKE_INTEROP_SOAK_WARMUP_SECONDS", 0);
    (seconds > 0).then(|| Duration::from_secs(seconds))
}

/// Record and hold the idle baseline window used by the Linux resource sampler.
pub async fn begin_soak_resource_baseline() {
    let Ok(marker) = std::env::var("SPIKE_INTEROP_SOAK_BASELINE_MARKER") else {
        return;
    };
    std::fs::write(&marker, b"baseline\n").unwrap();
    tokio::time::sleep(soak_settle_duration()).await;
    std::fs::remove_file(marker).unwrap();
}

/// Record and hold the final idle window before runtime processes are stopped.
pub async fn finish_soak_resource_window() {
    let Ok(marker) = std::env::var("SPIKE_INTEROP_SOAK_FINAL_MARKER") else {
        return;
    };
    std::fs::write(marker, b"final\n").unwrap();
    tokio::time::sleep(soak_settle_duration()).await;
}

/// Shared warm-up, measurement, and resource-window schedule for endurance cases.
pub struct SoakSchedule {
    configured_iterations: usize,
    measurement_duration: Option<Duration>,
    warmup_deadline: Option<tokio::time::Instant>,
    measurement_started: bool,
    workload_deadline: Option<tokio::time::Instant>,
    iterations: usize,
}

impl SoakSchedule {
    pub async fn start() -> Self {
        let warmup_duration = soak_warmup_duration();
        let mut schedule = Self::new(
            soak_iterations(),
            soak_duration(),
            warmup_duration,
            tokio::time::Instant::now(),
        );
        if warmup_duration.is_none() {
            schedule.begin_measurement().await;
        }
        schedule
    }

    fn new(
        configured_iterations: usize,
        measurement_duration: Option<Duration>,
        warmup_duration: Option<Duration>,
        now: tokio::time::Instant,
    ) -> Self {
        Self {
            configured_iterations,
            measurement_duration,
            warmup_deadline: warmup_duration.map(|duration| now + duration),
            measurement_started: false,
            workload_deadline: None,
            iterations: 0,
        }
    }

    pub fn should_run(&self) -> bool {
        let workload_finished = self
            .workload_deadline
            .is_some_and(|deadline| tokio::time::Instant::now() >= deadline)
            || (self.measurement_started
                && self.workload_deadline.is_none()
                && self.iterations >= self.configured_iterations);
        self.iterations == 0 || !workload_finished
    }

    pub fn iteration(&self) -> usize {
        self.iterations
    }

    pub fn complete_iteration(&mut self) {
        self.iterations += 1;
    }

    pub fn has_more_work(&self) -> bool {
        !self.measurement_started
            || self
                .workload_deadline
                .map(|deadline| tokio::time::Instant::now() < deadline)
                .unwrap_or(self.iterations < self.configured_iterations)
    }

    pub async fn begin_measurement_if_ready(&mut self) -> bool {
        let measurement_ready = !self.measurement_started
            && self
                .warmup_deadline
                .is_some_and(|deadline| tokio::time::Instant::now() >= deadline);
        if measurement_ready {
            self.begin_measurement().await;
        }
        measurement_ready
    }

    async fn begin_measurement(&mut self) {
        begin_soak_resource_baseline().await;
        self.measurement_started = true;
        self.workload_deadline = self
            .measurement_duration
            .map(|duration| tokio::time::Instant::now() + duration);
    }

    pub async fn finish(self) {
        assert!(
            self.measurement_started,
            "endurance workload ended before its measurement window"
        );
        finish_soak_resource_window().await;
    }

    #[cfg(test)]
    pub(crate) fn for_test(
        configured_iterations: usize,
        measurement_duration: Option<Duration>,
        warmup_duration: Option<Duration>,
    ) -> Self {
        let mut schedule = Self::new(
            configured_iterations,
            measurement_duration,
            warmup_duration,
            tokio::time::Instant::now(),
        );
        if warmup_duration.is_none() {
            schedule.measurement_started = true;
            schedule.workload_deadline =
                measurement_duration.map(|duration| tokio::time::Instant::now() + duration);
        }
        schedule
    }
}

fn soak_settle_duration() -> Duration {
    Duration::from_secs(u64_from_env("SPIKE_INTEROP_SOAK_SETTLE_SECONDS", 10))
}

fn usize_from_env(variable: &str, default: usize) -> usize {
    std::env::var(variable)
        .ok()
        .map(|value| {
            value
                .parse::<usize>()
                .ok()
                .filter(|value| *value > 0)
                .unwrap_or_else(|| panic!("{variable} must be a positive integer"))
        })
        .unwrap_or(default)
}

fn u64_from_env(variable: &str, default: u64) -> u64 {
    std::env::var(variable)
        .ok()
        .map(|value| {
            value
                .parse::<u64>()
                .ok()
                .filter(|value| *value > 0)
                .unwrap_or_else(|| panic!("{variable} must be a positive integer"))
        })
        .unwrap_or(default)
}

fn host_bind_port(variable: &str) -> u16 {
    std::env::var(variable)
        .ok()
        .map(|value| {
            value
                .parse::<u16>()
                .ok()
                .filter(|port| *port != 0)
                .unwrap_or_else(|| panic!("{variable} must be a non-zero port"))
        })
        .unwrap_or(0)
}

fn load_image_manifest() -> Result<ImageManifest> {
    let path = manifest_dir().join("testdata/interop/images.json");
    let bytes = fs::read(&path).with_context(|| format!("read {}", path.display()))?;
    let manifest: ImageManifest =
        serde_json::from_slice(&bytes).with_context(|| format!("parse {}", path.display()))?;
    ensure!(
        manifest.schema_version == MANIFEST_SCHEMA_VERSION,
        "unsupported interop image manifest schema {}",
        manifest.schema_version
    );
    Ok(manifest)
}

pub fn manifest_dir() -> PathBuf {
    std::env::var_os("SPIKE_INTEROP_MANIFEST_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../.."))
}

pub fn spike_binary() -> PathBuf {
    std::env::var_os("SPIKE_INTEROP_SPIKE_BINARY")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_spike")))
}

fn validate_digest_reference(reference: &str) -> Result<()> {
    let Some((tagged_image, digest)) = reference.split_once("@sha256:") else {
        bail!("interop image must be pinned by sha256 digest: `{reference}`");
    };
    ensure!(
        tagged_image
            .rsplit('/')
            .next()
            .is_some_and(|name| name.contains(':')),
        "interop image must retain a human-readable version tag: `{reference}`"
    );
    ensure!(
        digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "interop image has an invalid sha256 digest: `{reference}`"
    );
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Transport {
    Tcp,
    Udp,
}

impl Transport {
    fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PublishedPort {
    pub container: u16,
    pub transport: Transport,
}

impl PublishedPort {
    pub const fn tcp(container: u16) -> Self {
        Self {
            container,
            transport: Transport::Tcp,
        }
    }

    pub const fn udp(container: u16) -> Self {
        Self {
            container,
            transport: Transport::Udp,
        }
    }

    fn docker_key(self) -> String {
        format!("{}/{}", self.container, self.transport.as_str())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpFamily {
    Ipv4,
    Ipv6,
}

#[derive(Debug)]
pub struct DockerNetwork {
    name: String,
    removed: bool,
}

impl DockerNetwork {
    pub fn start(name: &str, ipv6: bool) -> Result<Self> {
        ensure!(!name.trim().is_empty(), "interop network name is empty");
        ensure_docker_available()?;

        let run_id = interop_run_id();
        let sequence = NETWORK_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let network_name = sanitize_name(&format!("spike-interop-{run_id}-{name}-{sequence}"));
        let mut command = Command::new("docker");
        command.args([
            "network",
            "create",
            "--driver",
            "bridge",
            "--label",
            &format!("{RUN_LABEL}={run_id}"),
            "--label",
            &format!("{SERVICE_LABEL}={name}"),
        ]);
        if ipv6 {
            command.args(["--ipv6", "--subnet", &unique_ipv6_subnet(&run_id, sequence)]);
        }
        command.arg(&network_name);
        let output = command.output().context("create Docker interop network")?;
        ensure_command_success("docker network create", &output)?;

        Ok(Self {
            name: network_name,
            removed: false,
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Return the host-side IPv4 gateway for this specific bridge network.
    ///
    /// Docker's `host-gateway` token resolves to the default bridge gateway,
    /// which is not necessarily reachable from a user-defined bridge when the
    /// host enables strict reverse-path filtering. Interop services that need
    /// to reach a test server bound on the host should use their own network's
    /// gateway instead.
    pub fn host_gateway(&self) -> Result<String> {
        let output = docker_output([
            "network",
            "inspect",
            "--format",
            "{{range .IPAM.Config}}{{println .Gateway}}{{end}}",
            self.name.as_str(),
        ])?;
        ensure_command_success("docker network inspect", &output)?;
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .filter_map(|gateway| gateway.trim().parse::<IpAddr>().ok())
            .find(IpAddr::is_ipv4)
            .map(|gateway| gateway.to_string())
            .with_context(|| format!("Docker network `{}` has no IPv4 gateway", self.name))
    }

    pub fn stop(mut self) -> Result<()> {
        self.remove()
    }

    fn remove(&mut self) -> Result<()> {
        if self.removed {
            return Ok(());
        }
        let output = docker_output(["network", "rm", self.name.as_str()])?;
        ensure_command_success("docker network rm", &output)?;
        self.removed = true;
        Ok(())
    }
}

impl Drop for DockerNetwork {
    fn drop(&mut self) {
        let _ = self.remove();
    }
}

#[derive(Debug)]
pub struct DockerServiceSpec {
    name: String,
    image: ReferenceImage,
    ports: Vec<PublishedPort>,
    host_ports: Vec<(PublishedPort, String, u16)>,
    environment: Vec<(String, String)>,
    read_only_mounts: Vec<(PathBuf, String)>,
    read_write_mounts: Vec<(PathBuf, String)>,
    capabilities: Vec<String>,
    devices: Vec<String>,
    sysctls: Vec<(String, String)>,
    command: Vec<String>,
    network: Option<String>,
    network_aliases: Vec<String>,
    extra_hosts: Vec<(String, String)>,
}

impl DockerServiceSpec {
    pub fn new(name: impl Into<String>, image: ReferenceImage) -> Self {
        Self {
            name: name.into(),
            image,
            ports: Vec::new(),
            host_ports: Vec::new(),
            environment: Vec::new(),
            read_only_mounts: Vec::new(),
            read_write_mounts: Vec::new(),
            capabilities: Vec::new(),
            devices: Vec::new(),
            sysctls: Vec::new(),
            command: Vec::new(),
            network: None,
            network_aliases: Vec::new(),
            extra_hosts: Vec::new(),
        }
    }

    pub fn publish(mut self, port: PublishedPort) -> Self {
        self.ports.push(port);
        self
    }

    pub fn publish_host(
        mut self,
        port: PublishedPort,
        address: impl Into<String>,
        host_port: u16,
    ) -> Self {
        self.host_ports.push((port, address.into(), host_port));
        self
    }

    pub fn environment(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.environment.push((name.into(), value.into()));
        self
    }

    pub fn mount_read_only(
        mut self,
        host: impl Into<PathBuf>,
        container: impl Into<String>,
    ) -> Self {
        self.read_only_mounts.push((host.into(), container.into()));
        self
    }

    pub fn mount_read_write(
        mut self,
        host: impl Into<PathBuf>,
        container: impl Into<String>,
    ) -> Self {
        self.read_write_mounts.push((host.into(), container.into()));
        self
    }

    pub fn capability(mut self, capability: impl Into<String>) -> Self {
        self.capabilities.push(capability.into());
        self
    }

    pub fn device(mut self, device: impl Into<String>) -> Self {
        self.devices.push(device.into());
        self
    }

    pub fn sysctl(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.sysctls.push((name.into(), value.into()));
        self
    }

    pub fn command<I, S>(mut self, command: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.command = command.into_iter().map(Into::into).collect();
        self
    }

    pub fn network(mut self, network: &DockerNetwork) -> Self {
        self.network = Some(network.name().to_string());
        self
    }

    pub fn network_alias(mut self, alias: impl Into<String>) -> Self {
        self.network_aliases.push(alias.into());
        self
    }

    pub fn extra_host(mut self, hostname: impl Into<String>, address: impl Into<String>) -> Self {
        self.extra_hosts.push((hostname.into(), address.into()));
        self
    }
}

#[derive(Debug)]
pub struct DockerService {
    name: String,
    image: ReferenceImage,
    container_id: String,
    ports: BTreeMap<PublishedPort, u16>,
    log_path: PathBuf,
    logs_captured: bool,
    removed: bool,
}

impl DockerService {
    pub fn start(mut spec: DockerServiceSpec) -> Result<Self> {
        ensure!(
            !spec.name.trim().is_empty(),
            "interop service name is empty"
        );
        ensure!(
            !spec.ports.is_empty() || !spec.host_ports.is_empty() || spec.network.is_some(),
            "interop service needs a published port or private network"
        );
        ensure!(
            spec.host_ports.iter().all(|(_, address, _)| {
                address
                    .parse::<IpAddr>()
                    .is_ok_and(|address| !address.is_unspecified())
            }),
            "interop service has an invalid host publish address"
        );
        ensure!(
            spec.network.is_some() || spec.network_aliases.is_empty(),
            "interop service aliases require a private network"
        );
        ensure!(
            spec.network_aliases
                .iter()
                .all(|alias| !alias.trim().is_empty()),
            "interop service has an empty network alias"
        );
        ensure!(
            spec.extra_hosts.iter().all(|(hostname, address)| {
                !hostname.trim().is_empty() && !address.trim().is_empty()
            }),
            "interop service has an empty extra-host value"
        );
        validate_digest_reference(&spec.image.reference)?;
        ensure_docker_image(&spec.image)?;
        reserve_shared_udp_ports(&mut spec);

        let run_id = interop_run_id();
        let sequence = SERVICE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let container_name =
            sanitize_name(&format!("spike-interop-{run_id}-{}-{sequence}", spec.name));
        let log_dir = interop_log_dir();
        fs::create_dir_all(&log_dir)
            .with_context(|| format!("create interop log directory {}", log_dir.display()))?;
        let log_path = log_dir.join(format!("{container_name}.log"));

        let mut command = Command::new("docker");
        command.args([
            "run",
            "--detach",
            "--pull",
            "never",
            "--log-driver",
            "local",
            "--log-opt",
            "max-size=1m",
            "--log-opt",
            "max-file=2",
            "--name",
            &container_name,
            "--platform",
            &spec.image.platform,
            "--label",
            &format!("{RUN_LABEL}={run_id}"),
            "--label",
            &format!("{SERVICE_LABEL}={}", spec.name),
        ]);
        if let Some(network) = &spec.network {
            command.args(["--network", network]);
            for alias in &spec.network_aliases {
                command.args(["--network-alias", alias]);
            }
        }
        for port in &spec.ports {
            command.args([
                "--publish",
                &format!("127.0.0.1::{}/{}", port.container, port.transport.as_str()),
            ]);
        }
        for (port, address, host_port) in &spec.host_ports {
            let host_port = if *host_port == 0 {
                String::new()
            } else {
                host_port.to_string()
            };
            command.args([
                "--publish",
                &format!(
                    "{address}:{host_port}:{}/{}",
                    port.container,
                    port.transport.as_str()
                ),
            ]);
        }
        for (name, value) in &spec.environment {
            command.args(["--env", &format!("{name}={value}")]);
        }
        for (hostname, address) in &spec.extra_hosts {
            command.args(["--add-host", &format!("{hostname}:{address}")]);
        }
        for (host, container) in &spec.read_only_mounts {
            let host = host
                .canonicalize()
                .with_context(|| format!("canonicalize interop mount {}", host.display()))?;
            command.args([
                "--mount",
                &format!("type=bind,src={},dst={container},readonly", host.display()),
            ]);
        }
        for (host, container) in &spec.read_write_mounts {
            let host = host
                .canonicalize()
                .with_context(|| format!("canonicalize interop mount {}", host.display()))?;
            command.args([
                "--mount",
                &format!("type=bind,src={},dst={container}", host.display()),
            ]);
        }
        for capability in &spec.capabilities {
            command.args(["--cap-add", capability]);
        }
        for device in &spec.devices {
            command.args(["--device", device]);
        }
        for (name, value) in &spec.sysctls {
            command.args(["--sysctl", &format!("{name}={value}")]);
        }
        command.arg(&spec.image.reference).args(&spec.command);

        let output = run_container(&mut command, &container_name)?;
        ensure_command_success("docker run", &output)?;
        let container_id = String::from_utf8(output.stdout)
            .context("Docker returned a non-UTF-8 container id")?
            .trim()
            .to_string();
        ensure!(
            !container_id.is_empty(),
            "Docker returned an empty container id"
        );

        let mut service = Self {
            name: spec.name,
            image: spec.image,
            container_id,
            ports: BTreeMap::new(),
            log_path,
            logs_captured: false,
            removed: false,
        };
        for port in spec.ports {
            let host_port = service.resolve_host_port(port)?;
            service.ports.insert(port, host_port);
        }
        for (port, address, _) in spec.host_ports {
            if service.ports.contains_key(&port) {
                continue;
            }
            let host_port = service.resolve_host_port_at(port, &address)?;
            service.ports.insert(port, host_port);
        }
        Ok(service)
    }

    pub fn host_entry_address(&self, hostname: &str) -> Result<IpAddr> {
        ensure!(!hostname.trim().is_empty(), "host entry name is empty");
        let output = docker_output(["exec", self.container_id.as_str(), "cat", "/etc/hosts"])?;
        ensure_command_success("docker exec cat /etc/hosts", &output)?;
        let hosts = String::from_utf8_lossy(&output.stdout);
        hosts
            .lines()
            .filter_map(|line| {
                let mut fields = line.split_whitespace();
                let address = fields.next()?;
                fields
                    .any(|candidate| candidate == hostname)
                    .then_some(address)
            })
            .next()
            .with_context(|| format!("container host entry `{hostname}` is missing"))?
            .parse()
            .with_context(|| format!("container host entry `{hostname}` is not an IP address"))
    }

    pub fn container_id(&self) -> &str {
        &self.container_id
    }

    pub fn refresh_host_ports(&mut self) -> Result<()> {
        let published = self.ports.keys().copied().collect::<Vec<_>>();
        let mut refreshed = BTreeMap::new();
        for port in published {
            refreshed.insert(port, self.resolve_host_port(port)?);
        }
        self.ports = refreshed;
        Ok(())
    }

    pub fn host_port(&self, port: PublishedPort) -> Result<u16> {
        self.ports
            .get(&port)
            .copied()
            .with_context(|| format!("service `{}` does not publish {port:?}", self.name))
    }

    pub fn host_port_at(&self, port: PublishedPort, address: &str) -> Result<u16> {
        self.resolve_host_port_at(port, address)
    }

    pub fn network_address(&self, network: &DockerNetwork, family: IpFamily) -> Result<IpAddr> {
        let output = docker_output(["inspect", self.container_id.as_str()])?;
        ensure_command_success("docker inspect", &output)?;
        let inspect: serde_json::Value =
            serde_json::from_slice(&output.stdout).context("parse docker inspect JSON")?;
        let field = match family {
            IpFamily::Ipv4 => "IPAddress",
            IpFamily::Ipv6 => "GlobalIPv6Address",
        };
        let address = inspect
            .get(0)
            .and_then(|container| container.get("NetworkSettings"))
            .and_then(|settings| settings.get("Networks"))
            .and_then(|networks| networks.get(network.name()))
            .and_then(|details| details.get(field))
            .and_then(serde_json::Value::as_str)
            .filter(|value| !value.is_empty())
            .with_context(|| {
                format!(
                    "service `{}` has no {family:?} address on network `{}`",
                    self.name,
                    network.name()
                )
            })?;
        let address: IpAddr = address
            .parse()
            .with_context(|| format!("invalid Docker network address `{address}`"))?;
        ensure!(
            matches!(
                (family, address),
                (IpFamily::Ipv4, IpAddr::V4(_)) | (IpFamily::Ipv6, IpAddr::V6(_))
            ),
            "Docker returned the wrong address family for `{address}`"
        );
        Ok(address)
    }

    pub fn wait_for_tcp(&self, container_port: u16, timeout: Duration) -> Result<SocketAddr> {
        let host_port = self.host_port(PublishedPort::tcp(container_port))?;
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, host_port));
        let deadline = Instant::now() + timeout;
        loop {
            if tcp_endpoint_is_stable(&address) {
                return Ok(address);
            }
            ensure!(
                self.is_running()?,
                "interop service `{}` exited before TCP {} became ready",
                self.name,
                container_port
            );
            ensure!(
                Instant::now() < deadline,
                "timed out waiting for `{}` on {address}",
                self.name
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Wait for a UDP-published port (QUIC listeners cannot be probed
    /// with a TCP handshake). Polls container state and port mapping,
    /// then settles briefly so the server finishes binding.
    pub fn wait_for_udp(&self, container_port: u16, timeout: Duration) -> Result<SocketAddr> {
        let deadline = Instant::now() + timeout;
        let host_port = loop {
            ensure!(
                self.is_running()?,
                "interop service `{}` exited before UDP {} became ready",
                self.name,
                container_port
            );
            match self.host_port(PublishedPort::udp(container_port)) {
                Ok(port) => break port,
                Err(_) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(error) => {
                    ensure!(
                        Instant::now() < deadline,
                        "timed out waiting for `{}` UDP {container_port}: {error}",
                        self.name
                    );
                }
            }
        };
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, host_port));
        std::thread::sleep(Duration::from_millis(1_500));
        ensure!(
            self.is_running()?,
            "interop service `{}` exited while settling UDP {container_port}",
            self.name
        );
        Ok(address)
    }

    pub fn stop(mut self) -> Result<PathBuf> {
        let stop_result = self.stop_container();
        let log_result = self.capture_logs();
        let remove_result = self.remove_container();
        stop_result?;
        log_result?;
        remove_result?;
        Ok(self.log_path.clone())
    }

    /// Restart the pinned reference container while preserving its identity,
    /// private-network addresses, and published ports.
    pub fn restart(&mut self) -> Result<()> {
        let previous_started_at = self.started_at()?;
        for attempt in 0..3 {
            let output = docker_output(["restart", self.container_id.as_str()])?;
            ensure_command_success("docker restart", &output)?;
            self.refresh_host_ports()?;
            if self.started_at()? != previous_started_at {
                return Ok(());
            }
            if attempt < 2 {
                std::thread::sleep(Duration::from_millis(250));
            }
        }
        bail!(
            "docker restart did not advance the start generation for {}",
            self.container_id
        )
    }

    pub fn started_at(&self) -> Result<String> {
        let output = docker_output([
            "inspect",
            "--format",
            "{{.State.StartedAt}}",
            self.container_id.as_str(),
        ])?;
        ensure_command_success("docker inspect start generation", &output)?;
        String::from_utf8(output.stdout)
            .context("docker inspect start generation returned non-UTF-8 output")
            .map(|value| value.trim().to_string())
    }

    fn resolve_host_port(&self, port: PublishedPort) -> Result<u16> {
        self.resolve_host_port_at(port, "127.0.0.1")
    }

    fn resolve_host_port_at(&self, port: PublishedPort, address: &str) -> Result<u16> {
        let key = port.docker_key();
        let output = docker_output(["port", self.container_id.as_str(), key.as_str()])?;
        ensure_command_success("docker port", &output)?;
        let mappings =
            String::from_utf8(output.stdout).context("docker port output is not UTF-8")?;
        let prefix = format!("{address}:");
        let mapping = mappings
            .lines()
            .find(|line| line.starts_with(&prefix))
            .with_context(|| format!("docker port returned no mapping for {address}"))?;
        let (_, host_port) = mapping
            .rsplit_once(':')
            .with_context(|| format!("unexpected docker port mapping `{mapping}`"))?;
        host_port
            .parse()
            .with_context(|| format!("invalid host port in `{mapping}`"))
    }

    fn is_running(&self) -> Result<bool> {
        let output = docker_output([
            "inspect",
            "--format",
            "{{.State.Running}}",
            self.container_id.as_str(),
        ])?;
        ensure_command_success("docker inspect", &output)?;
        Ok(String::from_utf8_lossy(&output.stdout).trim() == "true")
    }

    fn capture_logs(&mut self) -> Result<()> {
        if self.logs_captured {
            return Ok(());
        }
        let logs = docker_output(["logs", "--timestamps", self.container_id.as_str()])?;
        let inspect = docker_output([
            "inspect",
            "--format",
            "{{json .State}}",
            self.container_id.as_str(),
        ])?;
        let ports = self
            .ports
            .iter()
            .map(|(container, host)| format!("{container:?}=127.0.0.1:{host}"))
            .collect::<Vec<_>>()
            .join(", ");
        let body = format!(
            "service={}\nimage={}\nversion={}\nplatform={}\ncontainer={}\nports={}\n\n--- state ---\n{}\n--- stdout ---\n{}\n--- stderr ---\n{}",
            self.name,
            self.image.reference,
            self.image.version,
            self.image.platform,
            self.container_id,
            ports,
            String::from_utf8_lossy(&inspect.stdout),
            String::from_utf8_lossy(&logs.stdout),
            String::from_utf8_lossy(&logs.stderr),
        );
        fs::write(&self.log_path, body)
            .with_context(|| format!("write interop log {}", self.log_path.display()))?;
        self.logs_captured = true;
        Ok(())
    }

    fn stop_container(&self) -> Result<()> {
        if self.removed {
            return Ok(());
        }
        let output = docker_output(["stop", "--time", "10", self.container_id.as_str()])?;
        ensure_command_success("docker stop", &output)
    }

    fn remove_container(&mut self) -> Result<()> {
        if self.removed {
            return Ok(());
        }
        let output = docker_output(["rm", "--force", self.container_id.as_str()])?;
        ensure_command_success("docker rm --force", &output)?;
        self.removed = true;
        Ok(())
    }
}

fn tcp_endpoint_is_stable(address: &SocketAddr) -> bool {
    // Docker's host-side port proxy can complete a handshake before the
    // container process is ready. Reject connections that immediately close.
    let Ok(stream) = TcpStream::connect_timeout(address, Duration::from_millis(100)) else {
        return false;
    };
    if stream
        .set_read_timeout(Some(Duration::from_millis(100)))
        .is_err()
    {
        return false;
    }

    let mut byte = [0_u8; 1];
    match stream.peek(&mut byte) {
        Ok(0) => false,
        Ok(_) => true,
        Err(error) => matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut),
    }
}

impl Drop for DockerService {
    fn drop(&mut self) {
        let _ = self.capture_logs();
        let _ = self.remove_container();
    }
}

fn ensure_docker_image(image: &ReferenceImage) -> Result<()> {
    ensure_docker_available()?;

    let installed_platform = inspect_docker_image_platform(&image.reference)?;
    if installed_platform.as_deref() == Some(image.platform.as_str()) {
        return Ok(());
    }
    ensure!(
        std::env::var("SPIKE_INTEROP_ALLOW_PULL").as_deref() == Ok("1"),
        "reference image `{}` is not local for platform `{}` (installed platform: {}); pull that platform explicitly or set SPIKE_INTEROP_ALLOW_PULL=1 in the dedicated interop job",
        image.reference,
        image.platform,
        installed_platform.as_deref().unwrap_or("none"),
    );
    let pull = docker_output([
        "pull",
        "--platform",
        image.platform.as_str(),
        image.reference.as_str(),
    ])?;
    ensure_command_success("docker pull", &pull)?;
    let installed_platform = inspect_docker_image_platform(&image.reference)?;
    ensure!(
        installed_platform.as_deref() == Some(image.platform.as_str()),
        "reference image `{}` resolved to platform `{}` after pulling requested platform `{}`",
        image.reference,
        installed_platform.as_deref().unwrap_or("none"),
        image.platform,
    );
    Ok(())
}

fn inspect_docker_image_platform(reference: &str) -> Result<Option<String>> {
    let inspect = docker_output([
        "image",
        "inspect",
        "--format",
        "{{.Os}}/{{.Architecture}}",
        reference,
    ])?;
    if !inspect.status.success() {
        return Ok(None);
    }
    let platform = String::from_utf8(inspect.stdout)
        .context("Docker returned a non-UTF-8 image platform")?
        .trim()
        .to_string();
    ensure!(
        !platform.is_empty(),
        "Docker returned an empty image platform"
    );
    Ok(Some(platform))
}

fn ensure_docker_available() -> Result<()> {
    let version = docker_output(["version", "--format", "{{.Server.Version}}"])
        .context("Docker is required for interop tests")?;
    ensure_command_success("docker version", &version)
}

fn docker_output<I, S>(args: I) -> Result<Output>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    Command::new("docker")
        .args(args)
        .output()
        .context("execute Docker CLI")
}

/// Docker fails to publish one UDP container port on several host addresses
/// when it chooses the host ports itself, so choose them before it runs.
fn reserve_shared_udp_ports(spec: &mut DockerServiceSpec) {
    let published = spec
        .ports
        .iter()
        .chain(spec.host_ports.iter().map(|(port, _, _)| port))
        .copied()
        .filter(|port| port.transport == Transport::Udp)
        .collect::<Vec<_>>();
    let shared = |port: &PublishedPort| published.iter().filter(|other| *other == port).count() > 1;
    let (loopback, ports): (Vec<_>, Vec<_>) = spec.ports.iter().copied().partition(shared);
    let mut host_ports = loopback
        .into_iter()
        .map(|port| (port, Ipv4Addr::LOCALHOST.to_string(), reserve_udp_port()))
        .collect::<Vec<_>>();
    for (port, address, host_port) in std::mem::take(&mut spec.host_ports) {
        let host_port = if host_port == 0 && shared(&port) {
            reserve_udp_port()
        } else {
            host_port
        };
        host_ports.push((port, address, host_port));
    }
    // Loopback mappings stay first so `host_port` keeps resolving them.
    spec.ports = ports;
    spec.host_ports = host_ports;
}

/// Docker picks ephemeral host ports without seeing sockets other host
/// processes hold, so a publish can collide with one; another attempt gets a
/// different port.
const DOCKER_RUN_ATTEMPTS: usize = 3;

fn run_container(command: &mut Command, container_name: &str) -> Result<Output> {
    let mut attempt = 1;
    loop {
        let output = command.output().context("run Docker reference service")?;
        if output.status.success()
            || attempt == DOCKER_RUN_ATTEMPTS
            || !String::from_utf8_lossy(&output.stderr).contains("address already in use")
        {
            return Ok(output);
        }
        // The failed run leaves a created container that still holds the name.
        let removed = docker_output(["rm", "--force", container_name])?;
        ensure_command_success("docker rm after a port conflict", &removed)?;
        attempt += 1;
    }
}

fn ensure_command_success(operation: &str, output: &Output) -> Result<()> {
    ensure!(
        output.status.success(),
        "{operation} failed ({}): {}{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

fn interop_run_id() -> String {
    std::env::var("SPIKE_INTEROP_RUN_ID")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .map(|value| sanitize_name(&value))
        .unwrap_or_else(|| format!("local-{}", std::process::id()))
}

fn interop_log_dir() -> PathBuf {
    std::env::var_os("SPIKE_INTEROP_LOG_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| manifest_dir().join("target/interop-logs"))
}

fn sanitize_name(value: &str) -> String {
    let mut sanitized = value
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-') {
                character.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect::<String>();
    sanitized.truncate(120);
    sanitized.trim_matches(['.', '-', '_']).to_string()
}

fn unique_ipv6_subnet(run_id: &str, sequence: u64) -> String {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in run_id.bytes().chain(sequence.to_le_bytes()) {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let global_id = hash & 0x0000_00ff_ffff_ffff;
    let first = 0xfd00 | ((global_id >> 32) as u16 & 0x00ff);
    let second = (global_id >> 16) as u16;
    let third = global_id as u16;
    let subnet = sequence as u16;
    format!("{first:04x}:{second:04x}:{third:04x}:{subnet:04x}::/64")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn digest_references_are_required() {
        assert!(validate_digest_reference("nginx:latest").is_err());
        assert!(validate_digest_reference("nginx@sha256:abcd").is_err());
        assert!(
            validate_digest_reference(
                "nginx:1.0@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            )
            .is_ok()
        );
    }

    #[test]
    fn udp_ports_published_on_several_addresses_get_explicit_host_ports() {
        let image = ReferenceImage {
            name: "reference".to_string(),
            version: "1".to_string(),
            platform: "linux/amd64".to_string(),
            reference: String::new(),
        };
        let mut spec = DockerServiceSpec::new("shared", image)
            .publish(PublishedPort::tcp(80))
            .publish(PublishedPort::udp(53))
            .publish(PublishedPort::udp(443))
            .publish_host(PublishedPort::udp(443), "172.18.0.1", 0)
            .publish_host(PublishedPort::udp(8443), "172.18.0.1", 0);
        reserve_shared_udp_ports(&mut spec);

        assert_eq!(spec.ports, [PublishedPort::tcp(80), PublishedPort::udp(53)]);
        let [loopback, gateway, single] = spec.host_ports.as_slice() else {
            panic!("unexpected host ports: {:?}", spec.host_ports);
        };
        assert_eq!(
            (loopback.0, loopback.1.as_str()),
            (PublishedPort::udp(443), "127.0.0.1")
        );
        assert_eq!(
            (gateway.0, gateway.1.as_str()),
            (PublishedPort::udp(443), "172.18.0.1")
        );
        assert_ne!(loopback.2, 0);
        assert_ne!(gateway.2, 0);
        assert_ne!(loopback.2, gateway.2);
        assert_eq!(
            single,
            &(PublishedPort::udp(8443), "172.18.0.1".to_string(), 0)
        );
    }

    #[test]
    fn names_are_safe_for_docker() {
        assert_eq!(sanitize_name("GHA / HTTP Proxy #1"), "gha---http-proxy--1");
    }

    #[test]
    fn generated_ipv6_subnets_use_unique_local_space() {
        let subnet = unique_ipv6_subnet("gha-123-1", 7);
        assert!(subnet.starts_with("fd"), "{subnet}");
        assert!(subnet.ends_with(":0007::/64"), "{subnet}");
    }

    #[test]
    fn endurance_defaults_are_non_zero() {
        assert!(soak_concurrency() > 0);
        assert!(soak_iterations() > 0);
        assert!(soak_restart_every() > 0);
    }

    #[test]
    fn tcp_readiness_accepts_a_connection_that_stays_open() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (_stream, _) = listener.accept().unwrap();
            thread::sleep(Duration::from_millis(250));
        });

        assert!(tcp_endpoint_is_stable(&address));
        server.join().unwrap();
    }

    #[test]
    fn tcp_readiness_rejects_a_connection_that_immediately_closes() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            drop(stream);
        });

        assert!(!tcp_endpoint_is_stable(&address));
        server.join().unwrap();
    }
}
