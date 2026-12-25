#![cfg(all(
    feature = "interop-external",
    target_os = "linux",
    target_arch = "x86_64"
))]

#[path = "../support/interop.rs"]
mod interop;
#[path = "../support/interop_probes.rs"]
mod interop_probes;

use anyhow::{Context, Result, ensure};
use interop_probes::{
    Socks5UdpAssociation, Socks5UdpTarget, SpikeProcess, TcpEcho, UdpEcho, assert_echo_round_trip,
    open_connect, read_http_head_allow_eof, reserve_tcp_port,
};
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;

struct TestFiles {
    root: PathBuf,
    binary_directory: PathBuf,
    state_directory: PathBuf,
    runtime_directory: PathBuf,
    artifact_directory: PathBuf,
    spike_log: PathBuf,
    process_pids: PathBuf,
}

impl TestFiles {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "spike-interop-external-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let binary_directory = root.join("bin");
        let state_directory = root.join("state");
        let runtime_directory = root.join("run");
        let artifact_directory = std::env::var_os("SPIKE_INTEROP_LOG_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| interop::manifest_dir().join("target/interop-logs/external"));
        for directory in [
            &binary_directory,
            &state_directory,
            &runtime_directory,
            &artifact_directory,
        ] {
            std::fs::create_dir_all(directory).unwrap();
        }
        let spike_log = artifact_directory.join("spike-runtime.log");
        std::fs::File::create(&spike_log).unwrap();
        let process_pids = root.join("external-process-pids.txt");
        std::fs::File::create(&process_pids).unwrap();
        Self {
            root,
            binary_directory,
            state_directory,
            runtime_directory,
            artifact_directory,
            spike_log,
            process_pids,
        }
    }

    fn wrapper(&self) -> PathBuf {
        let path = self.binary_directory.join("external-wrapper");
        std::fs::write(
            &path,
            "#!/bin/sh\n\
             set -eu\n\
             test \"$#\" -eq 3\n\
             sleep 86400 &\n\
             helper_pid=$!\n\
             printf '%s %s\\n' \"$$\" \"$helper_pid\" >> \"$3\"\n\
             printf 'external-wrapper-start\\n'\n\
             sleep 1\n\
             exec \"$1\" -L \"$2\"\n",
        )
        .unwrap();
        let mut permissions = std::fs::metadata(&path).unwrap().permissions();
        permissions.set_mode(0o700);
        std::fs::set_permissions(&path, permissions).unwrap();
        path
    }

    fn profile(&self, wrapper: &Path, reference_binary: &Path, external_port: u16) -> PathBuf {
        let path = self.root.join("external.conf");
        std::fs::write(
            &path,
            format!(
                "[Proxy]\n\
                 Reference = external, exec={}, args={}, args=socks5://127.0.0.1:{external_port}?udp=true&udpBufferSize=65535, args={}, local-port={external_port}, addresses=203.0.113.10, addresses=2001:db8::10, udp-relay=true\n\
                 \n\
                 [Rule]\n\
                 FINAL,Reference\n",
                wrapper.display(),
                reference_binary.display(),
                self.process_pids.display()
            ),
        )
        .unwrap();
        path
    }

    fn preserve_external_logs(&self) -> Result<String> {
        let source = self.runtime_directory.join("external");
        let mut combined = String::new();
        for entry in std::fs::read_dir(&source)
            .with_context(|| format!("read external log directory {}", source.display()))?
        {
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                continue;
            }
            let body = std::fs::read_to_string(entry.path())?;
            combined.push_str(&body);
            std::fs::copy(
                entry.path(),
                self.artifact_directory.join(entry.file_name()),
            )?;
        }
        Ok(combined)
    }
}

impl Drop for TestFiles {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

struct ExtractedGost {
    binary: PathBuf,
}

impl ExtractedGost {
    fn extract(directory: &Path) -> Result<Self> {
        let image = interop::reference_image("gost-standard-proxy")?;
        let name = format!(
            "spike-interop-external-bin-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let mut create_arguments = vec![
            "create".to_string(),
            "--name".to_string(),
            name.clone(),
            "--platform".to_string(),
            image.platform.clone(),
        ];
        if let Ok(run_id) = std::env::var("SPIKE_INTEROP_RUN_ID") {
            create_arguments.extend([
                "--label".to_string(),
                format!("org.spike.interop.run={run_id}"),
            ]);
        }
        create_arguments.push(image.reference);
        let create = docker_output(create_arguments)?;
        ensure_success("docker create GOST binary source", &create)?;

        let binary = directory.join("gost");
        let copy_result = (|| -> Result<()> {
            let copy = docker_output([
                "cp".to_string(),
                format!("{name}:/bin/gost"),
                binary
                    .to_str()
                    .context("non-UTF-8 GOST binary path")?
                    .to_string(),
            ])?;
            ensure_success("docker cp GOST", &copy)
        })();
        let remove_result = docker_output(["rm", "--force", name.as_str()]);
        copy_result?;
        ensure_success("docker rm GOST binary source", &remove_result?)?;

        let version = Command::new(&binary)
            .arg("-V")
            .output()
            .context("execute extracted GOST reference binary")?;
        ensure_success("GOST version", &version)?;
        let version_text = format!(
            "{}{}",
            String::from_utf8_lossy(&version.stdout),
            String::from_utf8_lossy(&version.stderr)
        );
        ensure!(
            version_text.contains("3.2.6"),
            "unexpected GOST version: {version_text}"
        );
        Ok(Self { binary })
    }
}

struct EchoServers {
    tcp_port: u16,
    udp_port: u16,
    _tcp: TcpEcho,
    _udp: UdpEcho,
}

impl EchoServers {
    async fn start() -> Self {
        let tcp = TcpEcho::start().await;
        let udp = UdpEcho::start_loopback().await;
        Self {
            tcp_port: tcp.port,
            udp_port: udp.port,
            _tcp: tcp,
            _udp: udp,
        }
    }
}

impl SpikeProcess {
    async fn start(profile: &Path, files: &TestFiles) -> Self {
        Self::builder(profile.to_path_buf())
            .keep_profile()
            .http()
            .socks()
            .arg("--state-dir")
            .arg(&files.state_directory)
            .arg("--runtime-dir")
            .arg(&files.runtime_directory)
            .combined_log(files.spike_log.clone(), true)
            .startup_label("Spike External interop")
            .spawn()
            .await
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires Docker and Linux process inspection; run in the dedicated External interop job"]
async fn external_tcp_udp_restart_and_shutdown_interoperate() {
    let files = TestFiles::new();
    let reference = ExtractedGost::extract(&files.binary_directory).unwrap();
    let wrapper = files.wrapper();
    let external_port = reserve_tcp_port();
    let profile = files.profile(&wrapper, &reference.binary, external_port);
    let echo = EchoServers::start().await;
    let mut spike = SpikeProcess::start(&profile, &files).await;

    assert_tcp_round_trip(spike.http_port, echo.tcp_port, b"external-first-start").await;
    let first_child = wait_for_reference_child(spike.id(), &reference.binary).await;
    assert_udp_round_trip(spike.socks_port, echo.udp_port).await;

    send_signal(first_child, libc::SIGTERM);
    wait_for_process_exit_or_zombie(first_child).await;
    assert_tcp_round_trip(spike.http_port, echo.tcp_port, b"external-restarted").await;
    let restarted_child = wait_for_reference_child(spike.id(), &reference.binary).await;
    assert_ne!(
        first_child, restarted_child,
        "external process was not replaced"
    );
    assert_udp_round_trip(spike.socks_port, echo.udp_port).await;

    spike.terminate().await;
    wait_for_process_gone(restarted_child).await;
    let external_log = files.preserve_external_logs().unwrap();
    assert!(
        external_log.matches("external-wrapper-start").count() >= 2,
        "external process log did not record both starts: {external_log}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "requires Docker and Linux process inspection; run only through the opt-in endurance runner"]
async fn external_supervisor_endurance() {
    let files = TestFiles::new();
    let reference = ExtractedGost::extract(&files.binary_directory).unwrap();
    let wrapper = files.wrapper();
    let external_port = reserve_tcp_port();
    let profile = files.profile(&wrapper, &reference.binary, external_port);
    let echo = EchoServers::start().await;
    let mut spike = SpikeProcess::start(&profile, &files).await;

    let baseline_fds = process_fd_count(spike.id());
    let concurrency = interop::soak_concurrency();
    let restart_every = interop::soak_restart_every();
    let mut schedule = interop::SoakSchedule::start().await;
    let mut external_generations = Vec::new();

    while schedule.should_run() {
        let iteration = schedule.iteration();
        let mut tcp_tasks = tokio::task::JoinSet::new();
        for operation in 0..concurrency {
            let http_port = spike.http_port;
            let tcp_port = echo.tcp_port;
            tcp_tasks.spawn(async move {
                let payload = format!("external-{iteration}-{operation}");
                assert_tcp_round_trip(http_port, tcp_port, payload.as_bytes()).await;
            });
        }
        while let Some(result) = tcp_tasks.join_next().await {
            result.unwrap();
        }

        let mut udp_tasks = tokio::task::JoinSet::new();
        for _ in 0..concurrency.min(8) {
            let socks_port = spike.socks_port;
            let udp_port = echo.udp_port;
            udp_tasks.spawn(async move {
                assert_udp_round_trip(socks_port, udp_port).await;
            });
        }
        while let Some(result) = udp_tasks.join_next().await {
            result.unwrap();
        }
        schedule.complete_iteration();

        let external = wait_for_reference_child(spike.id(), &reference.binary).await;
        if external_generations.last().copied() != Some(external) {
            external_generations.push(external);
        }
        assert_eq!(
            reference_children(spike.id(), &reference.binary),
            vec![external],
            "concurrent workload started duplicate external processes"
        );

        if schedule.iteration().is_multiple_of(restart_every) && schedule.has_more_work() {
            send_signal(external, libc::SIGKILL);
            wait_for_process_exit_or_zombie(external).await;
            assert_tcp_round_trip(spike.http_port, echo.tcp_port, b"external-crash-recovery").await;
            wait_for_process_gone(external).await;
            let replacement = wait_for_reference_child(spike.id(), &reference.binary).await;
            assert_ne!(external, replacement, "external process was not replaced");
            external_generations.push(replacement);
        }
        schedule.begin_measurement_if_ready().await;
    }

    let iterations = schedule.iteration();
    assert!(
        external_generations.len() > 1 || iterations <= restart_every,
        "endurance campaign did not exercise crash recovery"
    );
    schedule.finish().await;
    let active_external = wait_for_reference_child(spike.id(), &reference.binary).await;
    let tracked_processes = recorded_processes(&files.process_pids);
    let helper_processes = tracked_processes
        .iter()
        .map(|(_, helper)| *helper)
        .collect::<Vec<_>>();
    assert!(
        process_fd_count(spike.id()) <= baseline_fds + 16,
        "Spike FD count grew from {baseline_fds} to {}",
        process_fd_count(spike.id())
    );

    spike.terminate().await;
    wait_for_process_gone(active_external).await;
    for process in tracked_processes.iter().map(|(wrapper, _)| *wrapper) {
        wait_for_process_gone(process).await;
    }
    let external_log = files.preserve_external_logs().unwrap();
    assert_external_runtime_artifacts(&files.runtime_directory);
    assert_eq!(
        external_log.matches("external-wrapper-start").count(),
        recorded_processes(&files.process_pids).len(),
        "each supervised generation must append exactly one start marker"
    );
    assert!(
        helper_processes.iter().all(|pid| !process_is_live(*pid)),
        "external process-group descendants survived shutdown"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires Docker and Linux process inspection; run only through the opt-in endurance runner"]
async fn external_port_conflict_fails_without_leaks() {
    let files = TestFiles::new();
    let reference = ExtractedGost::extract(&files.binary_directory).unwrap();
    let wrapper = files.wrapper();
    let occupied = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let external_port = occupied.local_addr().unwrap().port();
    occupied.set_nonblocking(true).unwrap();
    let occupied = TcpListener::from_std(occupied).unwrap();
    let conflict_task = tokio::spawn(async move {
        while let Ok((stream, _)) = occupied.accept().await {
            drop(stream);
        }
    });
    let profile = files.profile(&wrapper, &reference.binary, external_port);
    let echo = EchoServers::start().await;
    let mut spike = SpikeProcess::start(&profile, &files).await;

    assert_tcp_proxy_failure(spike.http_port, echo.tcp_port).await;
    assert_tcp_proxy_failure(spike.http_port, echo.tcp_port).await;
    assert!(
        recorded_processes(&files.process_pids).is_empty(),
        "a known port conflict must not start the external process"
    );
    spike.terminate().await;
    conflict_task.abort();
    assert!(
        !files.runtime_directory.join("external").exists(),
        "a known port conflict must not create external runtime artifacts"
    );
}

async fn assert_tcp_round_trip(spike_port: u16, target_port: u16, payload: &[u8]) {
    let mut stream = open_connect(spike_port, "127.0.0.1", target_port).await;
    let head = read_http_head_allow_eof(
        &mut stream,
        Duration::from_secs(10),
        "External HTTP CONNECT",
    )
    .await;
    assert!(
        head.starts_with(b"HTTP/1.1 200") || head.starts_with(b"HTTP/1.0 200"),
        "{}",
        String::from_utf8_lossy(&head)
    );
    assert_echo_round_trip(&mut stream, payload, "External TCP relay").await;
}

async fn assert_tcp_proxy_failure(spike_port: u16, target_port: u16) {
    let mut stream = open_connect(spike_port, "127.0.0.1", target_port).await;
    let head = read_http_head_allow_eof(
        &mut stream,
        Duration::from_secs(10),
        "External port-conflict",
    )
    .await;
    assert!(
        head.starts_with(b"HTTP/1.1 502") || head.starts_with(b"HTTP/1.0 502"),
        "{}",
        String::from_utf8_lossy(&head)
    );
}

async fn assert_udp_round_trip(socks_port: u16, target_port: u16) {
    let association = Socks5UdpAssociation::connect(socks_port, "External UDP relay").await;
    association
        .round_trip_payload(
            Socks5UdpTarget::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            target_port,
            b"external-udp-round-trip",
            "External UDP relay",
        )
        .await;
}

async fn wait_for_reference_child(parent: u32, reference_binary: &Path) -> u32 {
    for _ in 0..200 {
        if let Some(child) = reference_children(parent, reference_binary).first() {
            return *child;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("GOST did not become a direct child of Spike");
}

fn reference_children(parent: u32, reference_binary: &Path) -> Vec<u32> {
    let expected = std::fs::canonicalize(reference_binary).unwrap();
    direct_children(parent)
        .into_iter()
        .filter(|child| {
            std::fs::read_link(format!("/proc/{child}/exe"))
                .ok()
                .and_then(|path| std::fs::canonicalize(path).ok())
                .is_some_and(|path| path == expected)
        })
        .collect()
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

async fn wait_for_process_exit_or_zombie(process: u32) {
    for _ in 0..200 {
        let status = std::fs::read_to_string(format!("/proc/{process}/status"));
        if status.is_err()
            || status
                .as_deref()
                .is_ok_and(|body| body.lines().any(|line| line.starts_with("State:\tZ")))
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("external process {process} did not exit after SIGTERM");
}

async fn wait_for_process_gone(process: u32) {
    for _ in 0..200 {
        if !Path::new(&format!("/proc/{process}")).exists() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("external process {process} survived Spike shutdown");
}

fn process_state(process: u32) -> Option<char> {
    let stat = std::fs::read_to_string(format!("/proc/{process}/stat")).ok()?;
    let (_, fields) = stat.rsplit_once(") ")?;
    fields.split_whitespace().next()?.chars().next()
}

fn process_is_live(process: u32) -> bool {
    process_state(process).is_some_and(|state| !matches!(state, 'Z' | 'X'))
}

fn process_fd_count(process: u32) -> usize {
    std::fs::read_dir(format!("/proc/{process}/fd"))
        .unwrap()
        .count()
}

fn recorded_processes(path: &Path) -> Vec<(u32, u32)> {
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|line| {
            let mut fields = line.split_whitespace();
            let wrapper = fields.next().unwrap().parse().unwrap();
            let helper = fields.next().unwrap().parse().unwrap();
            assert!(fields.next().is_none(), "unexpected process record: {line}");
            (wrapper, helper)
        })
        .collect()
}

fn assert_external_runtime_artifacts(runtime: &Path) {
    let external = runtime.join("external");
    let entries = std::fs::read_dir(&external)
        .unwrap()
        .filter_map(Result::ok)
        .collect::<Vec<_>>();
    assert_eq!(
        entries.len(),
        1,
        "unexpected external artifacts: {entries:?}"
    );
    let metadata = entries[0].metadata().unwrap();
    assert!(metadata.is_file());
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
}

fn send_signal(process: u32, signal: i32) {
    let process = i32::try_from(process).unwrap();
    // SAFETY: the PID was returned by a child process API or `/proc`, and the
    // signal is a fixed termination signal. The return value is checked.
    let result = unsafe { libc::kill(process, signal) };
    assert_eq!(result, 0, "failed to signal process {process}");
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
