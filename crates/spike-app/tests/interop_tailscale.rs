#![cfg(all(
    feature = "interop-tailscale",
    target_os = "linux",
    target_arch = "x86_64"
))]

#[path = "support/interop.rs"]
mod interop;

use anyhow::{Context, Result, ensure};
use interop::{DockerNetwork, DockerService, DockerServiceSpec, IpFamily, PublishedPort};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

const HEADSCALE_PORT: u16 = 8080;
const DERP_PORT: u16 = 3340;
const TCP_ECHO_PORT: u16 = 18_080;
const UDP_ECHO_PORT: u16 = 18_081;
const EXIT_TARGET: &str = "203.0.113.10";
const PEER_NAME: &str = "reference-peer";
const SPIKE_NAME: &str = "spike-reference";
const PEER_MAGIC_DNS: &str = "reference-peer.tailnet.example.test";

struct TestFiles {
    root: PathBuf,
    headscale_state: PathBuf,
    peer_state: PathBuf,
    spike_state: PathBuf,
    spike_runtime: PathBuf,
    binaries: PathBuf,
    spike_log: PathBuf,
    derp_map: PathBuf,
}

impl TestFiles {
    fn new() -> Self {
        let shared_temp = std::env::var_os("SPIKE_INTEROP_SHARED_TMP")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let root = shared_temp.join(format!(
            "spike-interop-tailscale-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let headscale_state = root.join("headscale");
        let peer_state = root.join("peer");
        let spike_state = root.join("spike-state");
        let spike_runtime = root.join("spike-run");
        let binaries = root.join("bin");
        let log_directory = std::env::var_os("SPIKE_INTEROP_LOG_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| interop::manifest_dir().join("target/interop-logs/tailscale"));
        for directory in [
            &headscale_state,
            &peer_state,
            &spike_state,
            &spike_runtime,
            &binaries,
        ] {
            std::fs::create_dir_all(directory).unwrap();
        }
        std::fs::create_dir_all(&log_directory).unwrap();
        let spike_log = log_directory.join("spike-runtime.log");
        std::fs::File::create(&spike_log).unwrap();
        let derp_map = root.join("derp.yaml");
        Self {
            root,
            headscale_state,
            peer_state,
            spike_state,
            spike_runtime,
            binaries,
            spike_log,
            derp_map,
        }
    }

    fn profile(&self, name: &str, auth_key: &str, control_port: u16) -> PathBuf {
        self.profile_with_options(name, auth_key, control_port, "")
    }

    fn profile_with_options(
        &self,
        name: &str,
        auth_key: &str,
        control_port: u16,
        options: &str,
    ) -> PathBuf {
        let profile = self.root.join(format!("{name}.conf"));
        std::fs::write(
            &profile,
            format!(
                "[Proxy]\n\
                 Reference = tailscale, section-name=reference\n\
                 \n\
                 [Tailscale reference]\n\
                 auth-key = {auth_key}\n\
                 control-url = http://127.0.0.1:{control_port}\n\
                 hostname = spike-reference\n\
                 auto-add-magic-dns-rule = false\n\
                 mtu = 1280\n\
                 {options}\
                 \n\
                 [Rule]\n\
                 FINAL,Reference\n"
            ),
        )
        .unwrap();
        profile
    }

    fn write_derp_map(&self, address: Ipv4Addr) {
        std::fs::write(
            &self.derp_map,
            format!(
                "regions:\n\
                 \x20 900:\n\
                 \x20   regionid: 900\n\
                 \x20   regioncode: interop\n\
                 \x20   regionname: Spike Interop\n\
                 \x20   nodes:\n\
                 \x20     - name: interop-a\n\
                 \x20       regionid: 900\n\
                 \x20       hostname: {address}\n\
                 \x20       ipv4: {address}\n\
                 \x20       ipv6: none\n\
                 \x20       stunport: -1\n\
                 \x20       derpport: {DERP_PORT}\n\
                 \x20       insecurefortests: true\n"
            ),
        )
        .unwrap();
    }
}

impl Drop for TestFiles {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

struct ExtractedBinaries {
    tailscale: PathBuf,
    tailscaled: PathBuf,
}

impl ExtractedBinaries {
    fn extract(image: &interop::ReferenceImage, directory: &Path) -> Result<Self> {
        let name = format!(
            "spike-interop-tailscale-bin-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let create = docker_output([
            "create",
            "--name",
            name.as_str(),
            "--platform",
            image.platform.as_str(),
            image.reference.as_str(),
        ])?;
        ensure_success("docker create Tailscale binary source", &create)?;
        let tailscale = directory.join("tailscale");
        let tailscaled = directory.join("tailscaled");
        let result = (|| -> Result<()> {
            let copy = docker_output([
                "cp",
                &format!("{name}:/usr/local/bin/tailscale"),
                tailscale
                    .to_str()
                    .context("non-UTF-8 Tailscale binary path")?,
            ])?;
            ensure_success("docker cp tailscale", &copy)?;
            let copy = docker_output([
                "cp",
                &format!("{name}:/usr/local/bin/tailscaled"),
                tailscaled
                    .to_str()
                    .context("non-UTF-8 tailscaled binary path")?,
            ])?;
            ensure_success("docker cp tailscaled", &copy)
        })();
        let remove = docker_output(["rm", "--force", name.as_str()]);
        result?;
        ensure_success("docker rm Tailscale binary source", &remove?)?;
        Ok(Self {
            tailscale,
            tailscaled,
        })
    }
}

struct SpikeProcess {
    child: Child,
    http_port: u16,
    socks_port: u16,
}

impl SpikeProcess {
    async fn start(
        profile: &Path,
        files: &TestFiles,
        binaries: &ExtractedBinaries,
        insecure_derp: bool,
    ) -> Self {
        let http_port = reserve_tcp_port();
        let mut socks_port = reserve_tcp_port();
        while socks_port == http_port {
            socks_port = reserve_tcp_port();
        }
        let stdout_log = std::fs::OpenOptions::new()
            .append(true)
            .open(&files.spike_log)
            .unwrap();
        let stderr_log = stdout_log.try_clone().unwrap();
        let mut command = Command::new(interop::spike_binary());
        command
            .args([
                "run",
                "--file",
                profile.to_str().unwrap(),
                "--listen",
                "127.0.0.1",
                "--http-port",
                &http_port.to_string(),
                "--socks-port",
                &socks_port.to_string(),
                "--state-dir",
                files.spike_state.to_str().unwrap(),
                "--runtime-dir",
                files.spike_runtime.to_str().unwrap(),
                "--no-profile-watch",
            ])
            .env("SPIKE_TAILSCALE", &binaries.tailscale)
            .env("SPIKE_TAILSCALED", &binaries.tailscaled)
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout_log))
            .stderr(Stdio::from(stderr_log));
        if insecure_derp {
            command.env("SPIKE_INTEROP_TAILSCALE_INSECURE_DERP", "1");
        }
        let child = command.spawn().unwrap();
        let mut process = Self {
            child,
            http_port,
            socks_port,
        };
        process.wait_until_ready().await;
        process
    }

    fn id(&self) -> u32 {
        self.child.id()
    }

    async fn terminate(&mut self) {
        send_signal(self.id(), libc::SIGTERM);
        for _ in 0..200 {
            if self.child.try_wait().unwrap().is_some() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("Spike did not stop after SIGTERM");
    }

    async fn wait_until_ready(&mut self) {
        for address in [
            SocketAddr::from((Ipv4Addr::LOCALHOST, self.http_port)),
            SocketAddr::from((Ipv4Addr::LOCALHOST, self.socks_port)),
        ] {
            // Startup waits for registration, which takes longer on emulated
            // runners.
            for _ in 0..1_200 {
                if TcpStream::connect(address).await.is_ok() {
                    break;
                }
                if let Some(status) = self.child.try_wait().unwrap() {
                    panic!("Spike exited before Tailscale interop startup: {status}");
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            assert!(
                TcpStream::connect(address).await.is_ok(),
                "Spike listener on {address} did not become ready"
            );
        }
    }
}

impl Drop for SpikeProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires Docker NET_ADMIN and official Tailscale binaries; run in the dedicated Tailscale interop job"]
async fn tailscale_tcp_udp_magic_dns_auth_and_restart_interoperate() {
    let files = TestFiles::new();
    let root = interop::manifest_dir();
    let network = DockerNetwork::start("tailscale", false).unwrap();
    let tailscale_image = interop::reference_image("tailscale").unwrap();
    let derper_binary = std::env::var_os("SPIKE_INTEROP_TAILSCALE_DERPER")
        .map(PathBuf::from)
        .expect("SPIKE_INTEROP_TAILSCALE_DERPER must point to official derper v1.102.2");
    let derper = DockerService::start(
        DockerServiceSpec::new("tailscale-derper", tailscale_image.clone())
            .network(&network)
            .network_alias("derp.example.test")
            .publish(PublishedPort::tcp(DERP_PORT))
            .mount_read_only(&derper_binary, "/usr/local/bin/derper")
            .command(["/usr/local/bin/derper", "--dev", "--stun=false"]),
    )
    .unwrap();
    wait_for_derper(&derper).unwrap();
    let derper_ip = ipv4_address(&derper, &network);
    files.write_derp_map(derper_ip);

    let headscale = DockerService::start(
        DockerServiceSpec::new("headscale", interop::reference_image("headscale").unwrap())
            .network(&network)
            .network_alias("headscale")
            .publish(PublishedPort::tcp(HEADSCALE_PORT))
            .mount_read_only(
                root.join("testdata/interop/headscale-tailscale.yaml"),
                "/etc/headscale/config.yaml",
            )
            .mount_read_only(&files.derp_map, "/etc/headscale/derp-tailscale.yaml")
            .mount_read_write(&files.headscale_state, "/var/lib/headscale")
            .command(["serve"]),
    )
    .unwrap();
    let control_port = headscale
        .wait_for_tcp(HEADSCALE_PORT, Duration::from_secs(30))
        .unwrap()
        .port();
    let user_id = create_headscale_user(&headscale).unwrap();
    let peer_key = create_auth_key(&headscale, user_id).unwrap();
    let spike_key = create_auth_key(&headscale, user_id).unwrap();

    let peer = DockerService::start(
        DockerServiceSpec::new("tailscale-peer", tailscale_image.clone())
            .network(&network)
            .network_alias(PEER_NAME)
            .environment("TS_AUTHKEY", peer_key)
            .environment("TS_STATE_DIR", "/var/lib/tailscale")
            .environment("TS_USERSPACE", "false")
            .environment("TS_DEBUG_FIREWALL_MODE", "nftables")
            .environment("TS_DEBUG_ALWAYS_USE_DERP", "1")
            .environment("TS_DEBUG_USE_DERP_HTTP", "1")
            .environment(
                "TS_EXTRA_ARGS",
                format!(
                    "--login-server=http://headscale:{HEADSCALE_PORT} --hostname={PEER_NAME} --accept-routes=true"
                ),
            )
            .mount_read_write(&files.peer_state, "/var/lib/tailscale")
            .capability("NET_ADMIN")
            .device("/dev/net/tun"),
    )
    .unwrap();
    let peer_ip = wait_for_peer(&peer).unwrap();
    start_echo_servers(&peer).unwrap();
    let binaries = ExtractedBinaries::extract(&tailscale_image, &files.binaries).unwrap();

    let profile = files.profile_with_options(
        "reference",
        &spike_key,
        control_port,
        "advertise-exit-node = true\n",
    );
    let spike = SpikeProcess::start(&profile, &files, &binaries, true).await;
    assert_tcp_round_trip(spike.http_port, &peer_ip, "tailnet IPv4").await;
    assert_tcp_round_trip(spike.http_port, PEER_MAGIC_DNS, "MagicDNS").await;
    start_udp_echo_server(&peer, UDP_ECHO_PORT).unwrap();
    assert_udp_round_trip(spike.socks_port, &peer_ip, UDP_ECHO_PORT).await;
    approve_exit_routes(&headscale, SPIKE_NAME).unwrap();
    // `headscale` is a Docker alias that only the peer's own resolver knows.
    // Once Spike is the exit node, the peer's queries are answered by the
    // resolver on Spike's side, which returns a real NXDOMAIN for it.
    use_exit_node(&peer, "").unwrap();
    assert_peer_lookup(&peer, "headscale", PeerLookup::Answer).await;
    use_exit_node(&peer, SPIKE_NAME).unwrap();
    assert_peer_lookup(&peer, "headscale", PeerLookup::NxDomain).await;
    use_exit_node(&peer, "").unwrap();
    drop(spike);

    let restarted = SpikeProcess::start(&profile, &files, &binaries, true).await;
    assert_tcp_round_trip(restarted.http_port, &peer_ip, "persistent identity restart").await;
    drop(restarted);

    let invalid_profile = files.profile("invalid", "mock-invalid-auth-key", control_port);
    let invalid = SpikeProcess::start(&invalid_profile, &files, &binaries, false).await;
    assert_proxy_failure(invalid.http_port, &peer_ip).await;
    drop(invalid);

    let peer_log = std::fs::read_to_string(peer.stop().unwrap()).unwrap();
    assert!(
        peer_log.contains("tailscale:v1.102.2@sha256:"),
        "{peer_log}"
    );
    let headscale_log = std::fs::read_to_string(headscale.stop().unwrap()).unwrap();
    assert!(
        headscale_log.contains("headscale:0.28.0@sha256:"),
        "{headscale_log}"
    );
    drop(derper);
    network.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "requires Docker NET_ADMIN and an official DERP binary; run only through the opt-in endurance runner"]
async fn tailscale_userspace_endurance() {
    let files = TestFiles::new();
    let root = interop::manifest_dir();
    let network = DockerNetwork::start("tailscale-endurance", false).unwrap();
    let tailscale_image = interop::reference_image("tailscale").unwrap();
    let derper_binary = std::env::var_os("SPIKE_INTEROP_TAILSCALE_DERPER")
        .map(PathBuf::from)
        .expect("SPIKE_INTEROP_TAILSCALE_DERPER must point to official derper v1.102.2");
    let derper = DockerService::start(
        DockerServiceSpec::new("tailscale-endurance-derper", tailscale_image.clone())
            .network(&network)
            .network_alias("derp.example.test")
            .publish(PublishedPort::tcp(DERP_PORT))
            .mount_read_only(&derper_binary, "/usr/local/bin/derper")
            .command(["/usr/local/bin/derper", "--dev", "--stun=false"]),
    )
    .unwrap();
    wait_for_derper(&derper).unwrap();
    let derper_ip = ipv4_address(&derper, &network);
    files.write_derp_map(derper_ip);

    let headscale = DockerService::start(
        DockerServiceSpec::new(
            "tailscale-endurance-headscale",
            interop::reference_image("headscale").unwrap(),
        )
        .network(&network)
        .network_alias("headscale")
        .publish(PublishedPort::tcp(HEADSCALE_PORT))
        .mount_read_only(
            root.join("testdata/interop/headscale-tailscale.yaml"),
            "/etc/headscale/config.yaml",
        )
        .mount_read_only(&files.derp_map, "/etc/headscale/derp-tailscale.yaml")
        .mount_read_write(&files.headscale_state, "/var/lib/headscale")
        .command(["serve"]),
    )
    .unwrap();
    let control_port = headscale
        .wait_for_tcp(HEADSCALE_PORT, Duration::from_secs(30))
        .unwrap()
        .port();
    let user_id = create_headscale_user(&headscale).unwrap();
    let peer_key = create_auth_key(&headscale, user_id).unwrap();
    let spike_key = create_auth_key(&headscale, user_id).unwrap();

    let peer = DockerService::start(
        DockerServiceSpec::new("tailscale-endurance-peer", tailscale_image.clone())
            .network(&network)
            .network_alias(PEER_NAME)
            .environment("TS_AUTHKEY", peer_key)
            .environment("TS_STATE_DIR", "/var/lib/tailscale")
            .environment("TS_USERSPACE", "false")
            .environment("TS_DEBUG_FIREWALL_MODE", "nftables")
            .environment("TS_ROUTES", "0.0.0.0/0,::/0")
            .environment("TS_DEBUG_ALWAYS_USE_DERP", "1")
            .environment("TS_DEBUG_USE_DERP_HTTP", "1")
            .environment(
                "TS_EXTRA_ARGS",
                format!(
                    "--login-server=http://headscale:{HEADSCALE_PORT} --hostname={PEER_NAME} --accept-routes=true"
                ),
            )
            .mount_read_write(&files.peer_state, "/var/lib/tailscale")
            .capability("NET_ADMIN")
            .device("/dev/net/tun")
            .sysctl("net.ipv4.ip_forward", "1")
            .sysctl("net.ipv6.conf.all.forwarding", "1"),
    )
    .unwrap();
    let peer_ip = wait_for_peer(&peer).unwrap();
    add_exit_test_address(&peer).unwrap();
    start_echo_servers(&peer).unwrap();
    approve_exit_routes(&headscale, PEER_NAME).unwrap();

    let binaries = ExtractedBinaries::extract(&tailscale_image, &files.binaries).unwrap();
    let profile = files.profile_with_options(
        "endurance",
        &spike_key,
        control_port,
        "derp-only = true\nexit-node = auto\nidle-keepalive = 3\n",
    );
    let mut spike = SpikeProcess::start(&profile, &files, &binaries, true).await;

    assert_tcp_round_trip(spike.http_port, &peer_ip, "endurance tailnet IPv4").await;
    assert_tcp_round_trip(spike.http_port, PEER_MAGIC_DNS, "endurance MagicDNS").await;
    start_udp_echo_server(&peer, UDP_ECHO_PORT).unwrap();
    assert_udp_round_trip(spike.socks_port, &peer_ip, UDP_ECHO_PORT).await;
    assert_tcp_round_trip(spike.http_port, EXIT_TARGET, "automatic exit node").await;
    assert_derp_relay(&binaries, spike.id(), "interop").await;

    let concurrency = interop::soak_concurrency();
    let restart_every = interop::soak_restart_every();
    let mut restarts = 0usize;
    let initial_identity_count = headscale_node_count(&headscale, "spike-reference").unwrap();
    let mut schedule = interop::SoakSchedule::start().await;
    while schedule.should_run() {
        let iteration = schedule.iteration();
        let mut tasks = tokio::task::JoinSet::new();
        for operation in 0..concurrency {
            let http_port = spike.http_port;
            let target = if operation % 2 == 0 {
                peer_ip.clone()
            } else {
                EXIT_TARGET.to_string()
            };
            tasks.spawn(async move {
                assert_tcp_round_trip(
                    http_port,
                    &target,
                    &format!("Tailscale endurance {iteration}/{operation}"),
                )
                .await;
            });
        }
        while let Some(result) = tasks.join_next().await {
            result.unwrap();
        }
        let udp_port = UDP_ECHO_PORT
            .checked_add(u16::try_from(iteration + 1).expect("soak iteration exceeds UDP ports"))
            .expect("soak iteration exceeds UDP ports");
        start_udp_echo_server(&peer, udp_port).unwrap();
        assert_udp_round_trip(spike.socks_port, &peer_ip, udp_port).await;

        schedule.complete_iteration();
        if schedule.iteration().is_multiple_of(restart_every) && schedule.has_more_work() {
            let old_daemon = wait_for_tailscaled_child(spike.id(), &binaries.tailscaled).await;
            let old_socket = tailscaled_socket(old_daemon);
            send_signal(old_daemon, libc::SIGKILL);
            assert_tcp_round_trip(spike.http_port, &peer_ip, "daemon restart recovery").await;
            wait_for_process_gone(old_daemon).await;
            wait_for_path_gone(&old_socket).await;
            let replacement = wait_for_tailscaled_child(spike.id(), &binaries.tailscaled).await;
            assert_ne!(old_daemon, replacement, "tailscaled was not replaced");
            assert_eq!(
                headscale_node_count(&headscale, "spike-reference").unwrap(),
                initial_identity_count,
                "daemon recovery registered a second identity"
            );
            restarts += 1;
        }
        schedule.begin_measurement_if_ready().await;
    }
    let iterations = schedule.iteration();
    assert!(restarts > 0 || iterations <= restart_every);

    let idle_daemon = wait_for_tailscaled_child(spike.id(), &binaries.tailscaled).await;
    let idle_socket = tailscaled_socket(idle_daemon);
    tokio::time::sleep(Duration::from_millis(4_500)).await;
    wait_for_process_gone(idle_daemon).await;
    assert_tcp_round_trip(spike.http_port, &peer_ip, "idle session recovery").await;
    wait_for_path_gone(&idle_socket).await;
    let active_daemon = wait_for_tailscaled_child(spike.id(), &binaries.tailscaled).await;
    let active_socket = tailscaled_socket(active_daemon);
    assert_ne!(idle_daemon, active_daemon, "idle session was not replaced");

    schedule.finish().await;
    spike.terminate().await;
    wait_for_process_gone(active_daemon).await;
    wait_for_path_gone(&active_socket).await;
    assert_runtime_directory_clean(&files.spike_runtime);
    assert_eq!(
        headscale_node_count(&headscale, "spike-reference").unwrap(),
        initial_identity_count,
        "idle recovery changed the persisted identity"
    );

    let peer_log = std::fs::read_to_string(peer.stop().unwrap()).unwrap();
    assert!(
        peer_log.contains("tailscale:v1.102.2@sha256:"),
        "{peer_log}"
    );
    let derper_log = std::fs::read_to_string(derper.stop().unwrap()).unwrap();
    assert!(
        derper_log.contains("tailscale:v1.102.2@sha256:")
            && derper_log.contains("Running in dev mode"),
        "{derper_log}"
    );
    let headscale_log = std::fs::read_to_string(headscale.stop().unwrap()).unwrap();
    assert!(
        headscale_log.contains("headscale:0.28.0@sha256:"),
        "{headscale_log}"
    );
    network.stop().unwrap();
}

fn create_headscale_user(headscale: &DockerService) -> Result<u64> {
    let output = docker_output([
        "exec",
        headscale.container_id(),
        "headscale",
        "--output",
        "json",
        "users",
        "create",
        "mock-user",
    ])?;
    ensure_success("create Headscale user", &output)?;
    let value: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    value
        .get("id")
        .or_else(|| value.get("ID"))
        .and_then(serde_json::Value::as_u64)
        .context("Headscale user response has no numeric id")
}

fn create_auth_key(headscale: &DockerService, user_id: u64) -> Result<String> {
    let user = user_id.to_string();
    let output = docker_output([
        "exec",
        headscale.container_id(),
        "headscale",
        "--output",
        "json",
        "preauthkeys",
        "create",
        "--user",
        user.as_str(),
        "--reusable",
        "--expiration",
        "1h",
    ])?;
    ensure_success("create Headscale preauth key", &output)?;
    let value: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    value
        .get("key")
        .or_else(|| value.get("Key"))
        .and_then(serde_json::Value::as_str)
        .map(str::to_string)
        .context("Headscale preauth response has no key")
}

fn approve_exit_routes(headscale: &DockerService, peer_name: &str) -> Result<()> {
    let mut node_id = None;
    for _ in 0..300 {
        node_id = headscale_nodes(headscale)?.iter().find_map(|node| {
            if !headscale_node_name(node).is_some_and(|name| name == peer_name)
                || !headscale_node_routes(node, "available_routes").contains(&"0.0.0.0/0")
                || !headscale_node_routes(node, "available_routes").contains(&"::/0")
            {
                return None;
            }
            node.get("id")
                .or_else(|| node.get("ID"))
                .and_then(serde_json::Value::as_u64)
        });
        if node_id.is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let node_id = node_id.with_context(|| {
        format!("Headscale node `{peer_name}` did not advertise both exit routes")
    })?;
    let identifier = node_id.to_string();
    let output = docker_output([
        "exec",
        headscale.container_id(),
        "headscale",
        "nodes",
        "approve-routes",
        "--identifier",
        identifier.as_str(),
        "--routes",
        "0.0.0.0/0,::/0",
    ])?;
    ensure_success("approve Headscale exit routes", &output)
}

/// Routes the reference peer through `exit_node` (empty clears it) and lets
/// it use tailnet DNS, so its queries go to the exit node's resolver.
fn use_exit_node(peer: &DockerService, exit_node: &str) -> Result<()> {
    let selection = format!("--exit-node={exit_node}");
    let mut last = None;
    for _ in 0..100 {
        let output = docker_output([
            "exec",
            peer.container_id(),
            "tailscale",
            "set",
            "--accept-dns=true",
            selection.as_str(),
        ])?;
        if output.status.success() {
            return Ok(());
        }
        last = Some(output);
        std::thread::sleep(Duration::from_millis(200));
    }
    ensure_success("select the reference peer exit node", &last.unwrap())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PeerLookup {
    Answer,
    NxDomain,
}

/// Resolves `name` through the reference peer's tailnet resolver until the
/// outcome is `expected`; DNS configuration reaches the peer asynchronously.
async fn assert_peer_lookup(peer: &DockerService, name: &str, expected: PeerLookup) {
    let mut last = String::new();
    for _ in 0..120 {
        let output = docker_output([
            "exec",
            peer.container_id(),
            "nslookup",
            name,
            "100.100.100.100",
        ])
        .unwrap();
        last = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let answered = output.status.success() && last.contains("Address:");
        let outcome = if answered
            && last
                .lines()
                .filter(|line| line.starts_with("Address:"))
                .count()
                > 1
        {
            Some(PeerLookup::Answer)
        } else if last.contains("NXDOMAIN") {
            Some(PeerLookup::NxDomain)
        } else {
            None
        };
        if outcome == Some(expected) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    panic!("peer lookup of {name} did not end in {expected:?}: {last}");
}

fn headscale_node_count(headscale: &DockerService, name: &str) -> Result<usize> {
    Ok(headscale_nodes(headscale)?
        .iter()
        .filter(|node| headscale_node_name(node).is_some_and(|candidate| candidate == name))
        .count())
}

fn headscale_nodes(headscale: &DockerService) -> Result<Vec<serde_json::Value>> {
    let output = docker_output([
        "exec",
        headscale.container_id(),
        "headscale",
        "--output",
        "json",
        "nodes",
        "list",
    ])?;
    ensure_success("list Headscale nodes", &output)?;
    serde_json::from_slice(&output.stdout).context("parse Headscale node list")
}

fn headscale_node_name(node: &serde_json::Value) -> Option<&str> {
    node.get("givenName")
        .or_else(|| node.get("given_name"))
        .or_else(|| node.get("name"))
        .or_else(|| node.get("Name"))
        .and_then(serde_json::Value::as_str)
        .map(|name| name.split('.').next().unwrap_or(name))
}

fn headscale_node_routes<'a>(node: &'a serde_json::Value, snake_case: &str) -> Vec<&'a str> {
    let camel_case = match snake_case {
        "available_routes" => "availableRoutes",
        _ => snake_case,
    };
    node.get(snake_case)
        .or_else(|| node.get(camel_case))
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(serde_json::Value::as_str)
        .collect()
}

fn wait_for_peer(peer: &DockerService) -> Result<String> {
    for _ in 0..240 {
        let output = docker_output(["exec", peer.container_id(), "tailscale", "status", "--json"])?;
        if output.status.success()
            && let Ok(value) = serde_json::from_slice::<serde_json::Value>(&output.stdout)
            && value
                .get("BackendState")
                .and_then(serde_json::Value::as_str)
                == Some("Running")
            && let Some(address) = value
                .get("TailscaleIPs")
                .and_then(serde_json::Value::as_array)
                .and_then(|addresses| addresses.first())
                .and_then(serde_json::Value::as_str)
        {
            return Ok(address.to_string());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    anyhow::bail!("official Tailscale peer did not become ready")
}

fn start_echo_servers(peer: &DockerService) -> Result<()> {
    let command = format!("nc -l -k -p {TCP_ECHO_PORT} -e cat");
    let output = docker_output([
        "exec",
        "--detach",
        peer.container_id(),
        "/bin/sh",
        "-c",
        command.as_str(),
    ])?;
    ensure_success("start Tailscale peer TCP echo server", &output)
}

fn start_udp_echo_server(peer: &DockerService, port: u16) -> Result<()> {
    let command = format!("nc -u -l -k -p {port} -w 30 -e cat");
    let output = docker_output([
        "exec",
        "--detach",
        peer.container_id(),
        "/bin/sh",
        "-c",
        command.as_str(),
    ])?;
    ensure_success("start Tailscale peer UDP echo server", &output)
}

fn add_exit_test_address(peer: &DockerService) -> Result<()> {
    let output = docker_output([
        "exec",
        peer.container_id(),
        "ip",
        "address",
        "add",
        &format!("{EXIT_TARGET}/32"),
        "dev",
        "lo",
    ])?;
    ensure_success("add synthetic exit-node target address", &output)
}

fn ipv4_address(service: &DockerService, network: &DockerNetwork) -> Ipv4Addr {
    match service.network_address(network, IpFamily::Ipv4).unwrap() {
        IpAddr::V4(address) => address,
        IpAddr::V6(_) => unreachable!(),
    }
}

fn wait_for_derper(derper: &DockerService) -> Result<()> {
    let address = SocketAddr::from((
        Ipv4Addr::LOCALHOST,
        derper.host_port(PublishedPort::tcp(DERP_PORT))?,
    ));
    for _ in 0..400 {
        if std::net::TcpStream::connect_timeout(&address, Duration::from_millis(100)).is_ok() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    anyhow::bail!("DERP listener on {address} did not become ready")
}

async fn assert_derp_relay(binaries: &ExtractedBinaries, spike: u32, region: &str) {
    let daemon = wait_for_tailscaled_child(spike, &binaries.tailscaled).await;
    let socket = tailscaled_socket(daemon);
    let output = Command::new(&binaries.tailscale)
        .arg(format!("--socket={}", socket.display()))
        .args(["status", "--json"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let status: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        status
            .get("Self")
            .and_then(|value| value.get("Relay"))
            .and_then(serde_json::Value::as_str),
        Some(region),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
}

async fn wait_for_tailscaled_child(parent: u32, binary: &Path) -> u32 {
    let expected = std::fs::canonicalize(binary).unwrap();
    for _ in 0..400 {
        for child in direct_children(parent) {
            if std::fs::read_link(format!("/proc/{child}/exe"))
                .ok()
                .and_then(|path| std::fs::canonicalize(path).ok())
                .is_some_and(|path| path == expected)
            {
                return child;
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("tailscaled did not become a direct child of Spike");
}

fn tailscaled_socket(process: u32) -> PathBuf {
    let command_line = std::fs::read(format!("/proc/{process}/cmdline")).unwrap();
    command_line
        .split(|byte| *byte == 0)
        .filter_map(|argument| std::str::from_utf8(argument).ok())
        .find_map(|argument| argument.strip_prefix("--socket="))
        .map(PathBuf::from)
        .unwrap_or_else(|| panic!("tailscaled process {process} has no --socket argument"))
}

fn direct_children(parent: u32) -> Vec<u32> {
    let mut children = std::fs::read_dir(format!("/proc/{parent}/task"))
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .flat_map(|task| {
            std::fs::read_to_string(task.path().join("children"))
                .unwrap_or_default()
                .split_whitespace()
                .filter_map(|value| value.parse().ok())
                .collect::<Vec<u32>>()
        })
        .collect::<Vec<_>>();
    children.sort_unstable();
    children.dedup();
    children
}

async fn wait_for_process_gone(process: u32) {
    for _ in 0..400 {
        if !Path::new(&format!("/proc/{process}")).exists() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("process {process} was not reaped");
}

async fn wait_for_path_gone(path: &Path) {
    for _ in 0..400 {
        if !path.exists() {
            if let Some(parent) = path.parent()
                && parent
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with("spike-ts-"))
            {
                assert!(
                    !parent.exists(),
                    "temporary socket directory remains: {parent:?}"
                );
            }
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("runtime socket remains after session teardown: {path:?}");
}

fn send_signal(process: u32, signal: i32) {
    let process = i32::try_from(process).unwrap();
    // SAFETY: the PID was returned by a child process API or `/proc`, and the
    // signal is a fixed termination signal. The return value is checked.
    let result = unsafe { libc::kill(process, signal) };
    assert_eq!(result, 0, "failed to signal process {process}");
}

fn assert_runtime_directory_clean(runtime: &Path) {
    let leftovers = std::fs::read_dir(runtime)
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.extension().and_then(|value| value.to_str()) == Some("sock")
                || path
                    .file_name()
                    .and_then(|value| value.to_str())
                    .is_some_and(|name| name.starts_with(".auth-"))
        })
        .collect::<Vec<_>>();
    assert!(
        leftovers.is_empty(),
        "runtime artifacts remain: {leftovers:?}"
    );
}

async fn assert_tcp_round_trip(spike_port: u16, target: &str, case: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(45);
    loop {
        match tcp_round_trip(spike_port, target, case).await {
            Ok(()) => return,
            Err(error) if tokio::time::Instant::now() < deadline => {
                eprintln!("{case} is not ready yet: {error:#}");
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            Err(error) => panic!("{case}: {error:#}"),
        }
    }
}

async fn tcp_round_trip(spike_port: u16, target: &str, case: &str) -> Result<()> {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, spike_port))
        .await
        .context("connect Spike HTTP listener")?;
    stream
        .write_all(
            format!(
                "CONNECT {target}:{TCP_ECHO_PORT} HTTP/1.1\r\nHost: {target}:{TCP_ECHO_PORT}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .context("write HTTP CONNECT request")?;
    let head = read_http_head(&mut stream).await;
    ensure!(
        head.starts_with(b"HTTP/1.1 200") || head.starts_with(b"HTTP/1.0 200"),
        "{case}: {}",
        String::from_utf8_lossy(&head)
    );
    let payload = format!("tailscale-{case}-round-trip");
    stream
        .write_all(payload.as_bytes())
        .await
        .context("write TCP echo payload")?;
    let mut response = vec![0_u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut response))
        .await
        .context("TCP echo response timed out")??;
    ensure!(
        response == payload.as_bytes(),
        "{case}: echo payload mismatch"
    );
    Ok(())
}

async fn assert_proxy_failure(spike_port: u16, target: &str) {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, spike_port))
        .await
        .unwrap();
    stream
        .write_all(
            format!(
                "CONNECT {target}:{TCP_ECHO_PORT} HTTP/1.1\r\nHost: {target}:{TCP_ECHO_PORT}\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let head = tokio::time::timeout(Duration::from_secs(25), read_http_head(&mut stream))
        .await
        .unwrap();
    assert!(
        head.starts_with(b"HTTP/1.1 502") || head.starts_with(b"HTTP/1.0 502"),
        "{}",
        String::from_utf8_lossy(&head)
    );
}

async fn assert_udp_round_trip(socks_port: u16, target: &str, target_port: u16) {
    let mut control = TcpStream::connect((Ipv4Addr::LOCALHOST, socks_port))
        .await
        .unwrap();
    control.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut greeting = [0_u8; 2];
    control.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [0x05, 0x00]);
    control
        .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let relay_port = read_socks5_reply_port(&mut control).await;
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let payload = b"tailscale-udp-round-trip";
    let mut packet = vec![0, 0, 0, 0x01];
    packet.extend_from_slice(&target.parse::<Ipv4Addr>().unwrap().octets());
    packet.extend_from_slice(&target_port.to_be_bytes());
    packet.extend_from_slice(payload);
    let mut response = [0_u8; 512];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let length = loop {
        socket
            .send_to(&packet, (Ipv4Addr::LOCALHOST, relay_port))
            .await
            .unwrap();
        match tokio::time::timeout(Duration::from_millis(500), socket.recv_from(&mut response))
            .await
        {
            Ok(Ok((length, _))) => break length,
            Ok(Err(error)) => panic!("Tailscale UDP receive failed: {error}"),
            Err(_) if tokio::time::Instant::now() < deadline => {}
            Err(_) => panic!("Tailscale UDP echo timed out"),
        }
    };
    assert!(length >= payload.len());
    assert_eq!(&response[length - payload.len()..length], payload);
    drop(control);
}

async fn read_socks5_reply_port(control: &mut TcpStream) -> u16 {
    let mut header = [0_u8; 4];
    control.read_exact(&mut header).await.unwrap();
    assert_eq!(&header[..2], &[0x05, 0x00]);
    match header[3] {
        0x01 => {
            let mut address = [0_u8; 4];
            control.read_exact(&mut address).await.unwrap();
        }
        0x04 => {
            let mut address = [0_u8; 16];
            control.read_exact(&mut address).await.unwrap();
        }
        0x03 => {
            let length = control.read_u8().await.unwrap();
            let mut address = vec![0_u8; usize::from(length)];
            control.read_exact(&mut address).await.unwrap();
        }
        value => panic!("unexpected SOCKS5 address type {value}"),
    }
    control.read_u16().await.unwrap()
}

async fn read_http_head(stream: &mut TcpStream) -> Vec<u8> {
    let mut head = Vec::new();
    let mut byte = [0_u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte).await.unwrap();
        head.push(byte[0]);
        assert!(head.len() < 16 * 1024);
    }
    head
}

fn docker_output<I, S>(arguments: I) -> Result<Output>
where
    I: IntoIterator<Item = S>,
    S: AsRef<std::ffi::OsStr>,
{
    Command::new("docker")
        .args(arguments)
        .output()
        .context("execute Docker CLI")
}

fn ensure_success(operation: &str, output: &Output) -> Result<()> {
    ensure!(
        output.status.success(),
        "{operation} failed with {}: {}{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

fn reserve_tcp_port() -> u16 {
    std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}
