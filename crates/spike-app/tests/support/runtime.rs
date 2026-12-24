#![allow(dead_code)]

#[path = "events.rs"]
pub mod events;
#[path = "loopback.rs"]
pub mod loopback;
#[path = "spike_binary.rs"]
pub mod spike_binary;
#[path = "temp.rs"]
pub mod temp;

pub use spike_binary::spike_binary;
pub use temp::TempRoot;

use base64::Engine as _;
use p12_keystore::{Certificate, KeyStore, KeyStoreEntry, PrivateKey, PrivateKeyChain};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, KeyUsagePurpose};
use std::ffi::{OsStr, OsString};
use std::io::Read;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
#[cfg(unix)]
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

/// A child inherits open descriptors until exec, so a port reservation dropped
/// while another test spawns can keep its port occupied. Serialize reservations
/// and spawns against this process-wide lock.
static SPAWN_LOCK: Mutex<()> = Mutex::new(());

pub fn spawn_lock() -> MutexGuard<'static, ()> {
    SPAWN_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub fn reserve_port() -> u16 {
    let _guard = spawn_lock();
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

pub fn reserve_ports(count: usize) -> Vec<u16> {
    let _guard = spawn_lock();
    let listeners: Vec<_> = (0..count)
        .map(|_| TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap())
        .collect();
    listeners
        .iter()
        .map(|listener| listener.local_addr().unwrap().port())
        .collect()
}

/// Spike command with cache and state redirected to a private per-process
/// directory under `CARGO_TARGET_TMPDIR` so tests never touch real user dirs.
pub fn spike_command() -> Command {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("xdg-{}", std::process::id()));
    let mut command = Command::new(spike_binary());
    command
        .env("XDG_CACHE_HOME", root.join("cache"))
        .env("XDG_STATE_HOME", root.join("state"));
    command
}

/// Spike command with `XDG_CACHE_HOME`, `XDG_STATE_HOME`, and `XDG_RUNTIME_DIR`
/// directed into `root`.
pub fn spike_command_in(root: &TempRoot) -> Command {
    let mut command = Command::new(spike_binary());
    command
        .env("XDG_CACHE_HOME", root.cache_dir())
        .env("XDG_STATE_HOME", root.state_dir())
        .env("XDG_RUNTIME_DIR", root.runtime_dir());
    command
}

/// Spawns `command` under `spawn_lock()` and returns the raw `Child`.
pub fn spawn_child(command: &mut Command) -> Child {
    let _spawning = spawn_lock();
    command.spawn().unwrap()
}

/// Spawns `command` under `spawn_lock()` with piped stdout/stderr and returns
/// its collected `Output`.
pub fn spike_output(command: &mut Command) -> Output {
    let child = {
        let _spawning = spawn_lock();
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    };
    child.wait_with_output().unwrap()
}

pub fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Runs `probe` until it yields a value. Progress never waits on the clock:
/// each round only yields the thread, and a watchdog turns a state that never
/// settles within `limit` into a failure.
pub fn settle<T>(what: &str, limit: Duration, mut probe: impl FnMut() -> Option<T>) -> T {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::RecvTimeoutError;

    let expired = AtomicBool::new(false);
    let (settled, watched) = std::sync::mpsc::channel::<()>();
    std::thread::scope(|scope| {
        let expired = &expired;
        scope.spawn(move || {
            if let Err(RecvTimeoutError::Timeout) = watched.recv_timeout(limit) {
                expired.store(true, Ordering::Relaxed);
            }
        });
        loop {
            if let Some(value) = probe() {
                drop(settled);
                return value;
            }
            assert!(!expired.load(Ordering::Relaxed), "{what} did not settle");
            std::thread::yield_now();
        }
    })
}

/// Calls `notify` once process `pid` exits, from a thread blocked in
/// `waitid(WNOWAIT)`. The exit is observed without reaping, so the pid stays
/// reserved until its owner calls `wait`.
#[cfg(unix)]
fn on_exit(pid: u32, notify: impl FnOnce() + Send + 'static) {
    std::thread::spawn(move || {
        loop {
            // SAFETY: an all-zero `siginfo_t` is a valid out-parameter.
            let mut info = unsafe { std::mem::zeroed::<libc::siginfo_t>() };
            // SAFETY: `waitid` only writes `info`; WNOWAIT leaves the child unreaped.
            let observed = unsafe {
                libc::waitid(
                    libc::P_PID,
                    pid as libc::id_t,
                    &mut info,
                    libc::WEXITED | libc::WNOWAIT,
                )
            };
            if observed == 0
                || std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted
            {
                break;
            }
        }
        notify();
    });
}

/// Waits up to `limit` for `child` to exit and reaps it; `None` leaves the
/// child running for the caller to kill.
#[cfg(unix)]
pub fn wait_exit(child: &mut Child, limit: Duration) -> Option<ExitStatus> {
    if let Some(status) = child.try_wait().unwrap() {
        return Some(status);
    }
    let (exited, watched) = std::sync::mpsc::channel();
    on_exit(child.id(), move || {
        let _ = exited.send(());
    });
    watched.recv_timeout(limit).ok()?;
    Some(child.wait().unwrap())
}

/// Readiness channel for Spike children. A child receives the socket path as
/// `NOTIFY_SOCKET` and sends `READY=1` once its listeners, control endpoints
/// and capture tasks are serving; an exit watcher adds `EXITED=<pid>` so a
/// child that dies first wakes the waiter too.
#[cfg(unix)]
struct ReadySocket {
    socket: UnixDatagram,
    path: PathBuf,
    _root: TempRoot,
}

#[cfg(unix)]
impl ReadySocket {
    fn bind() -> Self {
        let root = TempRoot::new("ready");
        let path = root.join("notify.sock");
        let socket = UnixDatagram::bind(&path).unwrap();
        Self {
            socket,
            path,
            _root: root,
        }
    }

    fn watch(&self, child: &Child) {
        let pid = child.id();
        let path = self.path.clone();
        on_exit(pid, move || {
            let message = format!("EXITED={pid}");
            let _ = UnixDatagram::unbound()
                .and_then(|socket| socket.send_to(message.as_bytes(), &path));
        });
    }

    /// Discards notifications left by a child that has already been reaped.
    fn discard_pending(&self) {
        self.socket.set_nonblocking(true).unwrap();
        let mut buffer = [0_u8; 512];
        while self.socket.recv(&mut buffer).is_ok() {}
        self.socket.set_nonblocking(false).unwrap();
    }
}

/// Blocks until child `pid` reports readiness; `limit` only bounds a child
/// that neither becomes ready nor exits.
#[cfg(unix)]
fn receive_ready(socket: &UnixDatagram, pid: u32, limit: Duration) -> Result<(), String> {
    socket.set_read_timeout(Some(limit)).unwrap();
    let exited = format!("EXITED={pid}");
    let mut buffer = [0_u8; 512];
    loop {
        let size = socket
            .recv(&mut buffer)
            .map_err(|error| format!("no readiness notification within {limit:?}: {error}"))?;
        for line in buffer[..size].split(|byte| *byte == b'\n') {
            if line == b"READY=1" {
                return Ok(());
            }
            if line == b"STOPPING=1" {
                return Err("stopped before it was ready".into());
            }
            if line == exited.as_bytes() {
                return Err("exited before it was ready".into());
            }
        }
    }
}

/// Process guard that kills and reaps its child on drop.
pub struct ChildGuard {
    child: Option<Child>,
    #[cfg(unix)]
    ready: ReadySocket,
    /// The current child has sent `READY=1`.
    #[cfg(unix)]
    served: bool,
}

impl ChildGuard {
    /// Spawns `command` with a readiness socket, so the `wait_for_*` helpers
    /// block on the child's own notification instead of probing.
    pub fn spawn(command: &mut Command) -> Self {
        let mut guard = Self {
            child: None,
            #[cfg(unix)]
            ready: ReadySocket::bind(),
            #[cfg(unix)]
            served: false,
        };
        guard.launch(command);
        guard
    }

    fn launch(&mut self, command: &mut Command) {
        #[cfg(unix)]
        command.env("NOTIFY_SOCKET", &self.ready.path);
        let child = {
            let _spawning = spawn_lock();
            command.spawn().unwrap()
        };
        #[cfg(unix)]
        {
            self.ready.watch(&child);
            self.served = false;
        }
        self.child = Some(child);
    }

    pub fn spawn_piped_stderr(command: &mut Command) -> Self {
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        Self::spawn(command)
    }

    /// Kills and reaps the current child, then spawns `command` in its place.
    pub fn respawn(&mut self, command: &mut Command) {
        self.kill_and_wait();
        #[cfg(unix)]
        self.ready.discard_pending();
        self.launch(command);
    }

    pub fn child(&self) -> &Child {
        self.child.as_ref().expect("child already taken")
    }

    pub fn child_mut(&mut self) -> &mut Child {
        self.child.as_mut().expect("child already taken")
    }

    pub fn id(&self) -> u32 {
        self.child().id()
    }

    pub fn try_wait(&mut self) -> std::io::Result<Option<ExitStatus>> {
        self.child_mut().try_wait()
    }

    /// Waits for the child's readiness notification, then requires `serving`
    /// to confirm the endpoint the caller depends on.
    pub fn await_ready(
        &mut self,
        what: &str,
        limit: Duration,
        mut serving: impl FnMut() -> bool,
    ) -> Result<(), String> {
        #[cfg(unix)]
        {
            if !self.served {
                receive_ready(&self.ready.socket, self.id(), limit)?;
                self.served = true;
            }
            if serving() {
                Ok(())
            } else {
                Err(format!("reported ready without serving {what}"))
            }
        }
        #[cfg(not(unix))]
        {
            let child = self.child_mut();
            settle(what, limit, || {
                if serving() {
                    return Some(Ok(()));
                }
                child
                    .try_wait()
                    .unwrap()
                    .map(|status| Err(format!("exited with {status}")))
            })
        }
    }

    /// Async form of [`Self::await_ready`] that keeps the caller's runtime free
    /// to drive in-process peers while the child starts.
    pub async fn await_ready_async(
        &mut self,
        what: &str,
        limit: Duration,
        mut serving: impl FnMut() -> bool,
    ) -> Result<(), String> {
        #[cfg(unix)]
        {
            if !self.served {
                let pid = self.id();
                let socket = self.ready.socket.try_clone().unwrap();
                tokio::task::spawn_blocking(move || receive_ready(&socket, pid, limit))
                    .await
                    .unwrap()?;
                self.served = true;
            }
            if serving() {
                Ok(())
            } else {
                Err(format!("reported ready without serving {what}"))
            }
        }
        #[cfg(not(unix))]
        {
            let child = self.child_mut();
            let settled = async {
                loop {
                    if serving() {
                        return Ok(());
                    }
                    if let Some(status) = child.try_wait().unwrap() {
                        return Err(format!("exited with {status}"));
                    }
                    tokio::task::yield_now().await;
                }
            };
            tokio::time::timeout(limit, settled)
                .await
                .unwrap_or_else(|_| Err(format!("{what} did not settle")))
        }
    }

    /// Reaps the child once it exits on its own; a child that outlives
    /// `limit` fails the test with `what`.
    pub fn expect_exit(&mut self, what: &str, limit: Duration) -> ExitStatus {
        #[cfg(unix)]
        let status = wait_exit(self.child_mut(), limit);
        #[cfg(not(unix))]
        let status = {
            let child = self.child_mut();
            Some(settle(what, limit, || child.try_wait().unwrap()))
        };
        status.unwrap_or_else(|| panic!("{what} within {limit:?}"))
    }

    /// Stderr of an exited child, or a note that it is still running.
    pub fn exit_detail(&mut self) -> String {
        match self.child_mut().try_wait().unwrap() {
            Some(status) => format!("exited with {status}: {}", self.read_stderr()),
            None => String::from("still running"),
        }
    }

    pub fn wait_for_tcp(&mut self, addr: impl Into<SocketAddr>, limit: Duration) {
        let addr = addr.into();
        let outcome = self.await_ready(&format!("TCP {addr}"), limit, || {
            TcpStream::connect(addr).is_ok()
        });
        if let Err(reason) = outcome {
            panic!(
                "Spike listener on {addr} did not start: {reason}; {}",
                self.exit_detail()
            );
        }
    }

    pub async fn wait_for_tcp_async(&mut self, addr: impl Into<SocketAddr>, limit: Duration) {
        let addr = addr.into();
        let outcome = self
            .await_ready_async(&format!("TCP {addr}"), limit, || {
                TcpStream::connect(addr).is_ok()
            })
            .await;
        if let Err(reason) = outcome {
            panic!(
                "Spike listener on {addr} did not start: {reason}; {}",
                self.exit_detail()
            );
        }
    }

    #[cfg(unix)]
    pub fn wait_for_socket(&mut self, path: &Path, limit: Duration) {
        let outcome = self.await_ready(&format!("socket {}", path.display()), limit, || {
            UnixStream::connect(path).is_ok()
        });
        if let Err(reason) = outcome {
            panic!(
                "Unix control API at {} did not start: {reason}; {}",
                path.display(),
                self.exit_detail()
            );
        }
    }

    /// Waits for the control API at `base_url` to answer `/spike/status`,
    /// optionally for the given profile.
    pub fn wait_for_status(
        &mut self,
        base_url: &str,
        bearer: Option<&str>,
        expected_profile: Option<&Path>,
        limit: Duration,
    ) {
        let outcome = self.await_ready("status API", limit, || {
            status_reports(base_url, bearer, expected_profile)
        });
        if let Err(reason) = outcome {
            panic!(
                "Spike API at {base_url} did not start: {reason}; {}",
                self.exit_detail()
            );
        }
    }

    pub fn read_stderr(&mut self) -> String {
        let mut out = String::new();
        if let Some(mut pipe) = self.child_mut().stderr.take() {
            let _ = pipe.read_to_string(&mut out);
        }
        out
    }

    pub fn kill_and_wait(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    pub fn kill_and_output(mut self) -> Output {
        let mut child = self.child.take().expect("child already taken");
        let _ = child.kill();
        child.wait_with_output().unwrap()
    }

    pub fn take_logs(&mut self) -> String {
        let mut child = self.child.take().expect("child already taken");
        let _ = child.kill();
        let output = child.wait_with_output().unwrap();
        let mut logs = String::from_utf8_lossy(&output.stdout).into_owned();
        logs.push_str(&String::from_utf8_lossy(&output.stderr));
        logs
    }

    /// Sends `signal` and reaps the child once it exits; a child that outlives
    /// `limit` is killed and the call panics.
    #[cfg(unix)]
    pub fn signal_and_wait(&mut self, signal: libc::c_int, limit: Duration) -> ExitStatus {
        let child = self.child_mut();
        // SAFETY: the child is unreaped, so its pid still names this process.
        let result = unsafe { libc::kill(child.id() as libc::pid_t, signal) };
        assert_eq!(result, 0, "send signal {signal}");
        if let Some(status) = wait_exit(child, limit) {
            return status;
        }
        self.kill_and_wait();
        panic!("Spike did not exit within {limit:?} of signal {signal}");
    }

    #[cfg(unix)]
    pub fn terminate(mut self) {
        let status = self.signal_and_wait(libc::SIGTERM, Duration::from_secs(15));
        let detail = self.read_stderr();
        assert!(status.success(), "{status}: {detail}");
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.kill_and_wait();
    }
}

/// One `/spike/status` request: the API answers successfully and, when given,
/// reports `expected_profile`.
pub fn status_reports(
    base_url: &str,
    bearer: Option<&str>,
    expected_profile: Option<&Path>,
) -> bool {
    let client = reqwest::blocking::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(1))
        .build()
        .unwrap();
    let mut request = client.get(format!("{base_url}/spike/status"));
    if let Some(token) = bearer {
        request = request.bearer_auth(token);
    }
    let Ok(response) = request
        .send()
        .and_then(|response| response.error_for_status())
    else {
        return false;
    };
    let Some(expected) = expected_profile else {
        return true;
    };
    let expected = std::fs::canonicalize(expected).unwrap();
    response
        .bytes()
        .ok()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
        .is_some_and(|status| {
            status["profile"].as_str().is_some_and(|path| {
                std::fs::canonicalize(path).is_ok_and(|actual| actual == expected)
            })
        })
}

pub struct TestCa {
    pub p12_base64: String,
    pub der: Vec<u8>,
}

impl TestCa {
    pub fn reqwest_certificate(&self) -> reqwest::Certificate {
        reqwest::Certificate::from_der(&self.der).unwrap()
    }
}

/// Generates a self-signed test CA packaged as a base64 PKCS#12 keystore and DER cert.
pub fn test_ca(common_name: &str, alias: &str, passphrase: &str) -> TestCa {
    let mut params = CertificateParams::new(vec![common_name.into()]).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
    ];
    let key = KeyPair::generate().unwrap();
    let ca = CertifiedIssuer::self_signed(params, key).unwrap();
    let der = ca.der().to_vec();
    let chain = PrivateKeyChain::new(
        alias,
        PrivateKey::from_der(&ca.key().serialize_der()).unwrap(),
        [Certificate::from_der(ca.der()).unwrap()],
    );
    let mut store = KeyStore::new();
    store.add_entry(alias, KeyStoreEntry::PrivateKeyChain(chain));
    let p12_base64 =
        base64::engine::general_purpose::STANDARD.encode(store.writer(passphrase).write().unwrap());
    TestCa { p12_base64, der }
}

#[derive(Clone, Copy)]
pub enum StderrMode {
    Null,
    Piped,
    Inherit,
    LogFile,
}

#[derive(Clone, Copy)]
pub enum DirMode {
    CliFlags,
    XdgEnv,
    None,
}

#[derive(Clone)]
pub enum ReadyMode {
    ApiTcp,
    ApiAndMixedTcp,
    HttpTcp,
    StatusHttp {
        bearer: Option<String>,
        check_profile: bool,
    },
    #[cfg(unix)]
    UnixSocket,
}

pub struct RunningSpikeBuilder {
    prefix: String,
    root: Option<TempRoot>,
    profile_name: String,
    profile_content: Option<String>,
    profile_path_override: Option<PathBuf>,
    extra_files: Vec<(String, Vec<u8>)>,
    listen: Option<String>,
    mixed_port: Option<Option<u16>>,
    http_port: Option<Option<u16>>,
    socks_port: Option<Option<u16>>,
    api_port: Option<Option<u16>>,
    #[cfg(unix)]
    api_socket: Option<PathBuf>,
    no_profile_watch: bool,
    dir_mode: DirMode,
    cache_dir_override: Option<PathBuf>,
    state_dir_override: Option<PathBuf>,
    runtime_dir_override: Option<PathBuf>,
    extra_args: Vec<OsString>,
    envs: Vec<(OsString, OsString)>,
    env_removes: Vec<OsString>,
    stdout_piped: bool,
    stderr_mode: StderrMode,
    ready_mode: ReadyMode,
    timeout: Duration,
    bearer_password: Option<String>,
}

impl RunningSpikeBuilder {
    pub fn new(prefix: impl Into<String>) -> Self {
        Self {
            prefix: prefix.into(),
            root: None,
            profile_name: "profile.conf".to_string(),
            profile_content: None,
            profile_path_override: None,
            extra_files: Vec::new(),
            listen: Some("127.0.0.1".to_string()),
            mixed_port: Some(None),
            http_port: None,
            socks_port: None,
            api_port: Some(None),
            #[cfg(unix)]
            api_socket: None,
            no_profile_watch: false,
            dir_mode: DirMode::CliFlags,
            cache_dir_override: None,
            state_dir_override: None,
            runtime_dir_override: None,
            extra_args: Vec::new(),
            envs: Vec::new(),
            env_removes: Vec::new(),
            stdout_piped: false,
            stderr_mode: StderrMode::Null,
            ready_mode: ReadyMode::ApiTcp,
            timeout: Duration::from_secs(10),
            bearer_password: None,
        }
    }

    pub fn root(mut self, root: TempRoot) -> Self {
        self.root = Some(root);
        self
    }

    pub fn profile(mut self, content: impl Into<String>) -> Self {
        self.profile_content = Some(content.into());
        self
    }

    pub fn profile_name(mut self, name: impl Into<String>) -> Self {
        self.profile_name = name.into();
        self
    }

    pub fn profile_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.profile_path_override = Some(path.into());
        self
    }

    pub fn file(mut self, relative: impl Into<String>, content: impl AsRef<[u8]>) -> Self {
        self.extra_files
            .push((relative.into(), content.as_ref().to_vec()));
        self
    }

    pub fn listen(mut self, listen: Option<&str>) -> Self {
        self.listen = listen.map(str::to_string);
        self
    }

    pub fn mixed_port(mut self, port: Option<u16>) -> Self {
        self.mixed_port = Some(port);
        self
    }

    pub fn no_mixed_port(mut self) -> Self {
        self.mixed_port = None;
        self
    }

    pub fn http_port(mut self, port: Option<u16>) -> Self {
        self.http_port = Some(port);
        self
    }

    pub fn socks_port(mut self, port: Option<u16>) -> Self {
        self.socks_port = Some(port);
        self
    }

    pub fn api_port(mut self, port: Option<u16>) -> Self {
        self.api_port = Some(port);
        self
    }

    pub fn no_api_port(mut self) -> Self {
        self.api_port = None;
        self
    }

    #[cfg(unix)]
    pub fn api_socket(mut self, path: impl Into<PathBuf>) -> Self {
        self.api_socket = Some(path.into());
        self
    }

    pub fn no_profile_watch(mut self) -> Self {
        self.no_profile_watch = true;
        self
    }

    pub fn dir_mode(mut self, mode: DirMode) -> Self {
        self.dir_mode = mode;
        self
    }

    pub fn cache_dir(mut self, path: impl Into<PathBuf>) -> Self {
        self.cache_dir_override = Some(path.into());
        self
    }

    pub fn state_dir(mut self, path: impl Into<PathBuf>) -> Self {
        self.state_dir_override = Some(path.into());
        self
    }

    pub fn runtime_dir(mut self, path: impl Into<PathBuf>) -> Self {
        self.runtime_dir_override = Some(path.into());
        self
    }

    pub fn arg(mut self, arg: impl AsRef<OsStr>) -> Self {
        self.extra_args.push(arg.as_ref().to_os_string());
        self
    }

    pub fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.extra_args
            .extend(args.into_iter().map(|arg| arg.as_ref().to_os_string()));
        self
    }

    pub fn env(mut self, key: impl AsRef<OsStr>, val: impl AsRef<OsStr>) -> Self {
        self.envs
            .push((key.as_ref().to_os_string(), val.as_ref().to_os_string()));
        self
    }

    pub fn env_remove(mut self, key: impl AsRef<OsStr>) -> Self {
        self.env_removes.push(key.as_ref().to_os_string());
        self
    }

    pub fn stdout_piped(mut self) -> Self {
        self.stdout_piped = true;
        self
    }

    pub fn stderr_mode(mut self, mode: StderrMode) -> Self {
        self.stderr_mode = mode;
        self
    }

    pub fn ready_mode(mut self, mode: ReadyMode) -> Self {
        self.ready_mode = mode;
        self
    }

    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn bearer(mut self, password: impl Into<String>) -> Self {
        self.bearer_password = Some(password.into());
        self
    }

    fn build_instance(self) -> RunningSpike {
        spike_core::runtime::ensure_rustls_provider();
        let root = self.root.unwrap_or_else(|| TempRoot::new(&self.prefix));
        for (relative, content) in &self.extra_files {
            root.write_file(relative, content);
        }
        let profile = if let Some(path) = self.profile_path_override {
            path
        } else {
            let content = self
                .profile_content
                .expect("RunningSpikeBuilder requires profile(...) or profile_path(...)");
            root.write_file(&self.profile_name, content)
        };

        let mut needed_ports = 0usize;
        if matches!(self.mixed_port, Some(None)) {
            needed_ports += 1;
        }
        if matches!(self.http_port, Some(None)) {
            needed_ports += 1;
        }
        if matches!(self.socks_port, Some(None)) {
            needed_ports += 1;
        }
        if matches!(self.api_port, Some(None)) {
            needed_ports += 1;
        }
        let mut reserved = reserve_ports(needed_ports).into_iter();
        let mixed_port = self
            .mixed_port
            .map(|p| p.unwrap_or_else(|| reserved.next().unwrap()));
        let http_port = self
            .http_port
            .map(|p| p.unwrap_or_else(|| reserved.next().unwrap()));
        let socks_port = self
            .socks_port
            .map(|p| p.unwrap_or_else(|| reserved.next().unwrap()));
        let api_port = self
            .api_port
            .map(|p| p.unwrap_or_else(|| reserved.next().unwrap()));

        let cache_dir = self.cache_dir_override.unwrap_or_else(|| root.cache_dir());
        let state_dir = self.state_dir_override.unwrap_or_else(|| root.state_dir());
        let runtime_dir = self
            .runtime_dir_override
            .unwrap_or_else(|| root.runtime_dir());

        let mut command = Command::new(spike_binary());
        command.arg("run").arg("--file").arg(&profile);
        if self.no_profile_watch {
            command.arg("--no-profile-watch");
        }
        if let Some(listen) = &self.listen {
            command.args(["--listen", listen]);
        }
        if let Some(port) = mixed_port {
            command.args(["--mixed-port", &port.to_string()]);
        }
        if let Some(port) = http_port {
            command.args(["--http-port", &port.to_string()]);
        }
        if let Some(port) = socks_port {
            command.args(["--socks-port", &port.to_string()]);
        }
        if let Some(port) = api_port {
            command.args(["--api-port", &port.to_string()]);
        }
        #[cfg(unix)]
        if let Some(socket) = &self.api_socket {
            command.arg("--api-socket").arg(socket);
        }
        match self.dir_mode {
            DirMode::CliFlags => {
                command
                    .arg("--cache-dir")
                    .arg(&cache_dir)
                    .arg("--state-dir")
                    .arg(&state_dir)
                    .arg("--runtime-dir")
                    .arg(&runtime_dir);
            }
            DirMode::XdgEnv => {
                command
                    .env("XDG_CACHE_HOME", &cache_dir)
                    .env("XDG_STATE_HOME", &state_dir)
                    .env("XDG_RUNTIME_DIR", &runtime_dir);
            }
            DirMode::None => {}
        }
        for arg in &self.extra_args {
            command.arg(arg);
        }
        for (key, val) in &self.envs {
            command.env(key, val);
        }
        for key in &self.env_removes {
            command.env_remove(key);
        }
        command.stdin(Stdio::null());
        if self.stdout_piped {
            command.stdout(Stdio::piped());
        } else {
            command.stdout(Stdio::null());
        }

        let stderr_log = match self.stderr_mode {
            StderrMode::Null => {
                command.stderr(Stdio::null());
                None
            }
            StderrMode::Piped => {
                command.stderr(Stdio::piped());
                None
            }
            StderrMode::Inherit => {
                command.stderr(Stdio::inherit());
                None
            }
            StderrMode::LogFile => {
                let log = root.join("stderr.log");
                command.stderr(std::fs::File::create(&log).unwrap());
                Some(log)
            }
        };

        let child = ChildGuard::spawn(&mut command);
        let api_addr = api_port.map(|port| SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
        let mixed_addr = mixed_port.map(|port| SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
        let http_addr = http_port.map(|port| SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
        let socks_addr = socks_port.map(|port| SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
        let base_url = api_addr
            .map(|addr| format!("http://{addr}"))
            .unwrap_or_default();

        RunningSpike {
            child,
            command,
            root,
            profile,
            base_url,
            api_addr,
            mixed_addr,
            http_addr,
            socks_addr,
            #[cfg(unix)]
            socket: self.api_socket,
            stderr_log,
            ready_mode: self.ready_mode,
            timeout: self.timeout,
            bearer_password: self.bearer_password,
        }
    }

    pub fn start(self) -> RunningSpike {
        let mut runtime = self.build_instance();
        runtime.wait_ready();
        runtime
    }

    pub async fn start_async(self) -> RunningSpike {
        let mut runtime = self.build_instance();
        runtime.wait_ready_async().await;
        runtime
    }
}

/// Managed `spike run` child process + isolated temporary root.
///
/// Field order guarantees `child` is killed and reaped before `root` is removed.
pub struct RunningSpike {
    child: ChildGuard,
    command: Command,
    root: TempRoot,
    profile: PathBuf,
    base_url: String,
    api_addr: Option<SocketAddr>,
    mixed_addr: Option<SocketAddr>,
    http_addr: Option<SocketAddr>,
    socks_addr: Option<SocketAddr>,
    #[cfg(unix)]
    socket: Option<PathBuf>,
    stderr_log: Option<PathBuf>,
    ready_mode: ReadyMode,
    timeout: Duration,
    bearer_password: Option<String>,
}

impl RunningSpike {
    pub fn builder(prefix: impl Into<String>) -> RunningSpikeBuilder {
        RunningSpikeBuilder::new(prefix)
    }

    pub fn root(&self) -> &TempRoot {
        &self.root
    }

    pub fn root_path(&self) -> &Path {
        self.root.path()
    }

    pub fn profile_path(&self) -> &Path {
        &self.profile
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn api_addr(&self) -> Option<SocketAddr> {
        self.api_addr
    }

    pub fn mixed_addr(&self) -> Option<SocketAddr> {
        self.mixed_addr
    }

    pub fn http_addr(&self) -> Option<SocketAddr> {
        self.http_addr
    }

    pub fn socks_addr(&self) -> Option<SocketAddr> {
        self.socks_addr
    }

    #[cfg(unix)]
    pub fn socket_path(&self) -> Option<&Path> {
        self.socket.as_deref()
    }

    pub fn child_mut(&mut self) -> &mut Child {
        self.child.child_mut()
    }

    pub fn command_mut(&mut self) -> &mut Command {
        &mut self.command
    }

    pub fn client(&self) -> reqwest::blocking::Client {
        reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(5))
            .no_proxy()
            .build()
            .unwrap()
    }

    pub fn startup_diagnostic(&self) -> String {
        let Some(path) = &self.stderr_log else {
            return String::new();
        };
        let mut bytes = Vec::new();
        if let Err(error) =
            std::fs::File::open(path).and_then(|file| file.take(16 * 1024).read_to_end(&mut bytes))
        {
            return format!("cannot read startup diagnostic: {error}");
        }
        String::from_utf8_lossy(&bytes).into_owned()
    }

    fn early_exit_detail(&mut self) -> String {
        if self.stderr_log.is_some() {
            return self.startup_diagnostic();
        }
        let mut out = String::new();
        if let Some(mut pipe) = self.child.child_mut().stderr.take() {
            let _ = pipe.read_to_string(&mut out);
        }
        if let Some(mut pipe) = self.child.child_mut().stdout.take() {
            let mut stdout = String::new();
            let _ = pipe.read_to_string(&mut stdout);
            if !stdout.is_empty() {
                out = format!("stdout: {stdout}\nstderr: {out}");
            }
        }
        out
    }

    pub fn wait_ready(&mut self) {
        let limit = self.timeout;
        let outcome = match self.ready_mode.clone() {
            ReadyMode::ApiTcp => {
                let addr = self.api_addr.expect("ApiTcp requires api_port");
                self.child
                    .await_ready(&format!("control API on {addr}"), limit, || {
                        TcpStream::connect(addr).is_ok()
                    })
            }
            ReadyMode::ApiAndMixedTcp => {
                let api = self.api_addr.expect("ApiAndMixedTcp requires api_port");
                let mixed = self.mixed_addr.expect("ApiAndMixedTcp requires mixed_port");
                self.child
                    .await_ready(&format!("listeners on {mixed} and {api}"), limit, || {
                        TcpStream::connect(api).is_ok() && TcpStream::connect(mixed).is_ok()
                    })
            }
            ReadyMode::HttpTcp => {
                let addr = self.proxy_ready_addr();
                self.child
                    .await_ready(&format!("HTTP listener on {addr}"), limit, || {
                        TcpStream::connect(addr).is_ok()
                    })
            }
            ReadyMode::StatusHttp {
                bearer,
                check_profile,
            } => {
                let base_url = self.base_url.clone();
                let profile = check_profile.then(|| self.profile.clone());
                self.child
                    .await_ready(&format!("API at {base_url}"), limit, || {
                        status_reports(&base_url, bearer.as_deref(), profile.as_deref())
                    })
            }
            #[cfg(unix)]
            ReadyMode::UnixSocket => {
                let socket = self.socket.clone().expect("UnixSocket requires api_socket");
                self.child.await_ready(
                    &format!("control socket {}", socket.display()),
                    limit,
                    || UnixStream::connect(&socket).is_ok(),
                )
            }
        };
        if let Err(reason) = outcome {
            panic!(
                "Spike did not become ready: {reason}; {}",
                self.failure_detail()
            );
        }
    }

    pub async fn wait_ready_async(&mut self) {
        let addr = match self.ready_mode {
            ReadyMode::HttpTcp => self.proxy_ready_addr(),
            ReadyMode::ApiTcp => self.api_addr.expect("ApiTcp requires api_port"),
            _ => panic!("wait_ready_async supports HttpTcp and ApiTcp"),
        };
        let outcome = self
            .child
            .await_ready_async(&format!("listener on {addr}"), self.timeout, || {
                TcpStream::connect(addr).is_ok()
            })
            .await;
        if let Err(reason) = outcome {
            panic!(
                "Spike did not become ready: {reason}; {}",
                self.failure_detail()
            );
        }
    }

    fn proxy_ready_addr(&self) -> SocketAddr {
        self.socks_addr
            .or(self.http_addr)
            .expect("HttpTcp requires http_port or socks_port")
    }

    /// Startup output of an exited child; a running one keeps its pipes, so
    /// only the stderr log is read.
    fn failure_detail(&mut self) -> String {
        match self.child.try_wait().unwrap() {
            Some(status) => format!("exited with {status}: {}", self.early_exit_detail()),
            None => format!("still running: {}", self.startup_diagnostic()),
        }
    }

    fn respawn(&mut self) {
        self.child.kill_and_wait();
        if let Some(log) = &self.stderr_log {
            self.command.stderr(std::fs::File::create(log).unwrap());
        }
        self.child.respawn(&mut self.command);
    }

    pub fn restart(&mut self) {
        self.respawn();
        self.wait_ready();
    }

    pub fn restart_with_status_check(&mut self, bearer: &str) {
        self.respawn();
        let base_url = self.base_url.clone();
        let outcome = self.child.await_ready("restarted API", self.timeout, || {
            status_reports(&base_url, Some(bearer), None)
        });
        if let Err(reason) = outcome {
            panic!("restart failed: {reason}; {}", self.failure_detail());
        }
    }

    pub fn take_logs(&mut self) -> String {
        self.child.take_logs()
    }

    pub fn stop_with_logs(mut self) -> String {
        self.child.take_logs()
    }

    pub fn cli(&self, args: &[&str]) -> Output {
        let mut command = Command::new(spike_binary());
        command.args(args);
        if !self.base_url.is_empty() {
            command.args(["--url", &self.base_url]);
        }
        if let Some(password) = &self.bearer_password {
            command.args(["--bearer", password]);
        }
        command.output().unwrap()
    }
}
