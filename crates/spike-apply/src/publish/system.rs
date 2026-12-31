//! Router-side effects: the core binary, the init service, UCI and the running process.

use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread::sleep;
use std::time::Duration;

use serde_json::{Value, json};

use crate::journal;
use crate::lease::{self, Lease};
use crate::operation::{Paths, Reply, env_path};
use crate::publication;
use crate::source::uci;

#[path = "update_proxy.rs"]
mod update_proxy;

pub(crate) struct Host<'a> {
    pub(crate) paths: &'a Paths,
    pub(crate) dir: &'a Path,
    pub(crate) lease: Option<&'a Lease<'a>>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Identity {
    generation: String,
    namespace: String,
    gateway: bool,
}

enum Diagnosis {
    Startup,
    Current { gateway: bool },
}

impl Host<'_> {
    fn mutator(&self, program: impl AsRef<std::ffi::OsStr>) -> Command {
        if let Some(lease) = self.lease {
            let mut command = Command::new(current_binary());
            command.arg("_supervise").arg(program);
            lease.pass_to(&mut command);
            command
        } else {
            Command::new(program)
        }
    }

    pub(crate) fn restart_rpcd(&self, root: &Path) -> io::Result<()> {
        self.mutator(root.join("etc/init.d/rpcd"))
            .arg("restart")
            .status()
            .and_then(success)
    }

    fn init(&self) -> Command {
        let mut command = self.mutator(env_path("SPIKE_INIT", "/etc/init.d/spike"));
        let exe = current_binary();
        // Keep nested init calls on this binary in the Rust fixture and after cutover.
        command.env("SPIKE_APPLY", exe);
        command
    }

    fn ctl(&self, binary: Option<&Path>) -> Command {
        let mut command = Command::new(env_path("SPIKE_CTL", "/usr/libexec/spike-ctl"));
        if let Some(binary) = binary {
            command.env("SPIKE_BIN", binary);
        }
        command
    }

    pub(crate) fn render(&self, uci: Option<&Path>) -> io::Result<()> {
        self.render_at(uci, &self.dir.join("candidate.conf"))
    }

    pub(crate) fn render_at(&self, uci: Option<&Path>, candidate: &Path) -> io::Result<()> {
        self.init()
            .arg("render_candidate")
            .arg(candidate)
            .env("SPIKE_CANDIDATE_UCI", uci.unwrap_or_else(|| Path::new("")))
            .stdout(Stdio::from(
                OpenOptions::new()
                    .append(true)
                    .create(true)
                    .mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                    .open(self.dir.join("detail.log"))?,
            ))
            .status()
            .and_then(success)
    }

    pub(crate) fn check(&self, profile: &Path, strict: bool) -> io::Result<()> {
        self.check_at(profile, strict, None)
    }

    pub(crate) fn check_at(
        &self,
        profile: &Path,
        strict: bool,
        binary: Option<&Path>,
    ) -> io::Result<()> {
        let mut command = self.ctl(binary);
        let staged = crate::check_root::Input::new(self.paths, profile)?;
        command.arg("check").arg("-f").arg(staged.path());
        if strict {
            command.args(["--compat-strict", "--compat-partial", "warn"]);
        }
        self.capture(&mut command, "check.json")
    }

    pub(crate) fn plan(&self, frozen: Option<&Path>) -> io::Result<()> {
        self.plan_at(&self.dir.join("candidate.conf"), frozen, None)
    }

    pub(crate) fn plan_at(
        &self,
        candidate: &Path,
        frozen: Option<&Path>,
        binary: Option<&Path>,
    ) -> io::Result<()> {
        let mut command = self.ctl(binary);
        let (kind, report) = match value("capture", frozen, "none").as_str() {
            "tun" => ("capture-plan", "capture-plan.json"),
            "tproxy" => ("tproxy-plan", "tproxy-plan.json"),
            "none" | "" => return Ok(()),
            _ => return Err(io::ErrorKind::InvalidData.into()),
        };
        let staged = crate::check_root::Input::new(self.paths, candidate)?;
        command.arg(kind).arg("-f").arg(staged.path()).arg("--json");
        let gateway = flag(&value("gateway_enabled", frozen, "0"));
        if kind == "tproxy-plan" {
            let mode = value("tproxy_mode", frozen, "managed");
            let port = value("tproxy_port", frozen, "6154");
            command.args(["--port", &port, "--mode", &mode]);
            match mode.as_str() {
                "managed" => {
                    // Match the dedicated DNS listener in the init service.
                    command.args(["--dns-redirect-port", "5353"]);
                }
                "manual" => {}
                _ => return Err(io::ErrorKind::InvalidInput.into()),
            }
        } else {
            command
                .arg("--tun-name")
                .arg(value("tun_name", frozen, "spike0"))
                .arg("--tun-mtu")
                .arg(value("tun_mtu", frozen, "1500"));
            if flag(&value("tun_auto_route", frozen, "1")) {
                command.arg("--tun-auto-route");
            } else if gateway {
                return Err(io::ErrorKind::InvalidInput.into());
            }
        }
        if gateway {
            let interfaces = value("gateway_interface", frozen, "br-lan");
            if interfaces.trim().is_empty() {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            for name in interfaces.split_ascii_whitespace() {
                command.args(["--gateway-interface", name]);
            }
            for cidr in value("gateway_client_cidr", frozen, "").split_ascii_whitespace() {
                command.args(["--gateway-client-cidr", cidr]);
            }
        }
        self.capture(&mut command, report)
    }

    pub(crate) fn doctor(&self, frozen: Option<&Path>) -> io::Result<()> {
        self.doctor_at(&self.dir.join("candidate.conf"), frozen, None)
    }

    pub(crate) fn doctor_at(
        &self,
        candidate: &Path,
        frozen: Option<&Path>,
        binary: Option<&Path>,
    ) -> io::Result<()> {
        self.diagnose(candidate, frozen, binary, Diagnosis::Startup)
    }

    fn diagnose(
        &self,
        profile: &Path,
        frozen: Option<&Path>,
        binary: Option<&Path>,
        diagnosis: Diagnosis,
    ) -> io::Result<()> {
        let mut command = self.ctl(binary);
        let staged = crate::check_root::Input::new(self.paths, profile)?;
        command
            .arg("doctor")
            .arg("-f")
            .arg(staged.path())
            .args(["--json", "--startup-auth-env"])
            .env("SPIKE_PROXY_AUTH", value("proxy_auth", frozen, ""))
            .env_remove("SPIKE_API_TOKEN");
        for (key, argument) in [
            ("listen", "--listen"),
            ("mixed_port", "--mixed-port"),
            ("http_port", "--http-port"),
            ("socks_port", "--socks-port"),
        ] {
            let setting = value(key, frozen, "");
            if !setting.is_empty() {
                command.args([argument, &setting]);
            }
        }
        if flag(&value("api_tcp", frozen, "0")) {
            command
                .arg("--api-port")
                .arg(value("api_port", frozen, "6153"))
                .arg("--api-listen")
                .arg(value("api_listen", frozen, "127.0.0.1"))
                .env("SPIKE_API_TOKEN", value("api_token", frozen, ""));
        } else {
            command.arg("--no-api-tcp");
        }
        if flag(&value("wifi_access", frozen, "0")) {
            command.arg("--wifi-access=true");
            let port = value("wifi_http_port", frozen, "");
            if !port.is_empty() {
                command.args(["--wifi-http-port", &port]);
            }
        }
        let capture = value("capture", frozen, "none");
        let gateway = flag(&value("gateway_enabled", frozen, "0")) && capture != "none";
        if gateway
            && matches!(diagnosis, Diagnosis::Startup)
            && matches!(capture.as_str(), "tun" | "tproxy")
            && flag(&value("ensure_forwarding", frozen, "1"))
        {
            command.arg("--startup-ensure-forwarding");
        }
        if gateway || matches!(diagnosis, Diagnosis::Current { gateway: true }) {
            command.arg("--gateway");
        }
        let owner = if binary.is_none() {
            self.listener_owner()
        } else {
            None
        };
        if let Some((pid, _)) = &owner {
            command.arg("--allow-listener-owner-pid").arg(pid);
        }
        let outcome = self.capture(&mut command, "doctor.json");
        if owner.is_some() && owner != self.listener_owner() {
            let _ = fs::remove_file(self.dir.join("doctor.json"));
            return Err(io::ErrorKind::NotConnected.into());
        }
        outcome
    }

    fn listener_owner(&self) -> Option<(String, Identity)> {
        // A process name alone does not establish service ownership. Bind the
        // executable and command line to the private startup generation.
        let pids = self.pids().ok()?;
        let [pid] = pids.as_slice() else {
            return None;
        };
        let identity = self.identity().ok()?;
        let process = self.paths.proc.join(pid);
        let exe = fs::metadata(process.join("exe")).ok()?;
        let binary = fs::metadata(&self.paths.binary).ok()?;
        if (exe.dev(), exe.ino()) != (binary.dev(), binary.ino()) {
            return None;
        }
        let cmdline = process_bytes(&process.join("cmdline")).ok()?;
        let args: Vec<&[u8]> = cmdline.split(|b| *b == 0).collect();
        let effective = self.paths.etc.join(crate::snapshot::CURRENT_EFFECTIVE);
        if !args.windows(3).any(|a| {
            a == [
                b"run".as_slice(),
                b"--file",
                effective.as_os_str().as_encoded_bytes(),
            ]
        }) || !args.windows(2).any(|a| {
            a == [
                b"--api-client-generation".as_slice(),
                identity.generation.as_bytes(),
            ]
        }) {
            return None;
        }
        Some((pid.to_owned(), identity))
    }

    pub(crate) fn pids(&self) -> io::Result<Vec<String>> {
        publication::runtime_pids(self.paths)
    }

    pub(crate) fn capture_recover(&self, effective: &Path) -> io::Result<()> {
        let mut command = Command::new(&self.paths.binary);
        command
            .arg("--cache-dir")
            .arg(env_path("SPIKE_CACHE", self.paths.etc.join("cache")))
            .arg("--state-dir")
            .arg(&self.paths.state_root)
            .arg("--runtime-dir")
            .arg(runtime_dir())
            .args(["capture-recover", "--file"])
            .arg(effective)
            .arg("--json");
        self.capture(&mut command, "capture-recovery.json")
    }

    pub(crate) fn submit_uci(&self, args: &[&str]) -> io::Result<()> {
        let mut command = self.mutator("uci");
        command.arg("-q").args(args);
        command.status().and_then(success)
    }

    pub(crate) fn revert_enabled(&self) -> io::Result<()> {
        self.submit_uci(&["revert", "spike.main.enabled"])?;
        let output = Command::new("uci")
            .args(["-q", "changes", "spike"])
            .output()?;
        success(output.status)?;
        if enabled_delta(&output.stdout) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(())
    }

    pub(crate) fn sync_subscriptions(&self, uci: &Path) -> io::Result<()> {
        self.init()
            .arg("sync_subscriptions")
            .env("SPIKE_CANDIDATE_UCI", uci)
            .status()
            .and_then(success)
    }

    pub(crate) fn stop(&self) -> io::Result<()> {
        self.init().arg("stop").status().and_then(success)
    }

    pub(crate) fn start_candidate(&self, uci: &Path) -> io::Result<()> {
        self.init()
            .arg("start")
            .env("SPIKE_STARTUP_CONFIG", "candidate")
            .env("SPIKE_CANDIDATE_UCI", uci)
            .env("SPIKE_CANDIDATE_PROFILE", self.dir.join("candidate.conf"))
            .status()
            .and_then(success)
    }

    pub(crate) fn restart_applied(&self) -> io::Result<()> {
        self.init()
            .arg("restart")
            .env("SPIKE_STARTUP_CONFIG", "applied")
            .status()
            .and_then(success)
    }

    pub(crate) fn core_service(&self, action: &str) -> io::Result<()> {
        let mut child = self
            .init()
            .arg(action)
            .env("SPIKE_CORE_TRANSITION", "1")
            .spawn()?;
        let deadline = std::time::Instant::now() + Duration::from_secs(45);
        let group = i32::try_from(child.id()).map_err(|_| io::ErrorKind::InvalidData)?;
        loop {
            if let Some(status) = child.try_wait()? {
                return success(status);
            }
            if std::time::Instant::now() >= deadline {
                // SAFETY: init was launched by the lease holder in its own
                // session. Keep the child unreaped until after both signals.
                unsafe { libc::kill(-group, libc::SIGTERM) };
                sleep(Duration::from_secs(2));
                unsafe { libc::kill(-group, libc::SIGKILL) };
                child.wait()?;
                return Err(io::ErrorKind::TimedOut.into());
            }
            sleep(Duration::from_millis(100));
        }
    }

    pub(crate) fn wait_stopped(&self) -> io::Result<()> {
        self.wait_stopped_mode(true)
    }

    pub(crate) fn core_wait_stopped(&self) -> io::Result<()> {
        self.wait_stopped_mode(false)
    }

    pub(crate) fn wait_stopped_mode(&self, interruptible: bool) -> io::Result<()> {
        for _ in 0..20 {
            if self.pids()?.is_empty() {
                return Ok(());
            }
            poll_tick(interruptible)?;
        }
        Err(io::ErrorKind::TimedOut.into())
    }

    pub(crate) fn wait_ready(&self, frozen: Option<&Path>) -> Result<(), String> {
        self.wait_ready_mode(frozen, true)
    }

    pub(crate) fn core_wait_ready(&self) -> Result<(), String> {
        self.wait_ready_mode(None, false)
    }

    pub(crate) fn wait_ready_mode(
        &self,
        frozen: Option<&Path>,
        interruptible: bool,
    ) -> Result<(), String> {
        for elapsed in 0..bounded(&value("apply_ready_timeout", frozen, "120"), 120, 10, 600) {
            if let Ok(identity) = self.identity()
                && self
                    .api(&identity, "GET", "/spike/ready", "ready.json.tmp")
                    .is_ok()
                && let Ok(ready) = read_json(&self.dir.join("ready.json.tmp"))
                && ready["ok"] == true
                && matches!(ready["status"].as_str(), Some("ready" | "degraded"))
                && self.gateway_ready(&identity).is_ok()
                && fs::rename(self.dir.join("ready.json.tmp"), self.dir.join("ready.json")).is_ok()
            {
                return Ok(());
            }
            if elapsed >= 3 {
                let mut service = Command::new("ubus");
                service.args(["call", "service", "list", "{\"name\":\"spike\"}"]);
                if self.capture(&mut service, "procd.json.tmp").is_ok()
                    && let Ok(value) = read_json(&self.dir.join("procd.json.tmp"))
                {
                    let instance = &value["spike"]["instances"]["spike"];
                    if instance["running"] != true && !instance["exit_code"].is_null() {
                        let _ = fs::rename(
                            self.dir.join("procd.json.tmp"),
                            self.dir.join("procd.json"),
                        );
                        let code = &instance["exit_code"];
                        let numeric = code.to_string();
                        return Err(format!(
                            "Spike exited before readiness (exit code {})",
                            code.as_str().unwrap_or(&numeric)
                        ));
                    }
                }
            }
            if poll_tick(interruptible).is_err() {
                return Err("The apply worker exited unexpectedly".into());
            }
        }
        Err("Spike did not become ready before the deadline".into())
    }

    pub(crate) fn identity(&self) -> io::Result<Identity> {
        let runtime = runtime_dir();
        let stopping = env_path("SPIKE_STOPPING_FILE", runtime.join("service-stopping"));
        if journal::exists(&stopping)? {
            return Err(io::ErrorKind::NotConnected.into());
        }
        let context = json_from(&mut lease::read_regular(
            &runtime.join("service-context.json"),
        )?)?;
        let mut file = lease::read_regular(&runtime.join("control.sock.client.json"))?;
        let metadata = file.metadata()?;
        // SAFETY: geteuid has no side effects or input preconditions.
        if metadata.uid() != unsafe { libc::geteuid() }
            || metadata.mode() & 0o7777 != 0o600
            || metadata.nlink() != 1
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let client = json_from(&mut file)?;
        let generation = context["generation"]
            .as_str()
            .ok_or(io::ErrorKind::InvalidData)?;
        let namespace = client["event_namespace"]
            .as_str()
            .ok_or(io::ErrorKind::InvalidData)?;
        if context["version"] != 1
            || !valid_generation(generation)
            || bit(&context["enabled"]).is_none()
            || bit(&context["gateway_enabled"]).is_none()
            || !matches!(context["capture"].as_str(), Some("none" | "tun" | "tproxy"))
            || !present_string(&context["gateway_interface"])
            || !present_string(&context["tun_name"])
            || client["format"] != "spike-local-control-client"
            || client["schema_version"] != 1
            || client["startup_generation"] != generation
            || client["socket"].as_str().map(Path::new)
                != Some(runtime.join("control.sock").as_path())
            || namespace.len() > 128
            || namespace.is_empty()
            || !namespace
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let gateway = bit(&context["enabled"]) == Some(true)
            && bit(&context["gateway_enabled"]) == Some(true)
            && context["capture"] != "none";
        Ok(Identity {
            generation: generation.into(),
            namespace: namespace.into(),
            gateway,
        })
    }

    fn gateway_ready(&self, identity: &Identity) -> io::Result<()> {
        let runtime = runtime_dir();
        let lock = runtime.join("service-context.lock");
        let guard = lease::read_regular(&lock)?;
        publication::wait_for_lock(&guard)?;
        let bound = guard.metadata()?;
        let named = lease::read_regular(&lock)?.metadata()?;
        if bound.dev() != named.dev() || bound.ino() != named.ino() || self.identity()? != *identity
        {
            return Err(io::ErrorKind::NotConnected.into());
        }
        if identity.gateway {
            let ready = env_path(
                "SPIKE_GATEWAY_GUARD_READY",
                "/run/spike/gateway-guard.ready",
            );
            let mut marker = String::new();
            lease::read_regular(&ready)?
                .take(512)
                .read_to_string(&mut marker)?;
            if marker.trim_end_matches('\n')
                != format!("{} {}", identity.generation, identity.namespace)
            {
                return Err(io::ErrorKind::NotConnected.into());
            }
        }
        Ok(())
    }

    fn api(&self, identity: &Identity, method: &str, url: &str, report: &str) -> io::Result<()> {
        if self.identity()? != *identity {
            return Err(io::ErrorKind::NotConnected.into());
        }
        let program = env_path("SPIKE_API", "/usr/libexec/spike-api");
        let mut command = if method == "POST" {
            self.mutator(program)
        } else {
            Command::new(program)
        };
        command
            .args([method, url])
            .env("SPIKE_RUNTIME_DIR", runtime_dir())
            .env("SPIKE_RUNTIME_GENERATION", &identity.generation)
            .env("SPIKE_RUNTIME_NAMESPACE", &identity.namespace);
        self.capture(&mut command, report)?;
        if self.identity()? != *identity {
            return Err(io::ErrorKind::NotConnected.into());
        }
        Ok(())
    }

    pub(crate) fn preview(&self, identity: &Identity) -> io::Result<bool> {
        let report = "reload-preview.json";
        self.api(identity, "POST", "/spike/reload/preview", report)?;
        let result = read_json(&self.dir.join(report))?;
        if result["ok"] != true {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(result["restart_required"]
            .as_array()
            .is_some_and(|items| !items.is_empty()))
    }

    pub(crate) fn reload(&self, identity: &Identity) -> io::Result<()> {
        self.api(identity, "POST", "/spike/reload", "reload.json")?;
        if read_json(&self.dir.join("reload.json"))?["ok"] != true {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(())
    }

    fn capture(&self, command: &mut Command, target: &str) -> io::Result<()> {
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(self.dir.join(target))?;
        command.stdout(Stdio::from(file)).status().and_then(success)
    }
}

fn process_bytes(path: &Path) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    lease::read_regular(path)?
        .take(65_537)
        .read_to_end(&mut bytes)?;
    if bytes.len() > 65_536 || (!bytes.is_empty() && bytes.last() != Some(&0)) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(bytes)
}

pub(crate) fn doctor(paths: &Paths, gateway: bool) -> Reply {
    let failed = || Reply::error(1, "Could not diagnose the managed configuration");
    if paths.prepare().is_err() {
        return failed();
    }
    let owner = format!("{}-{}", crate::operation::epoch(), std::process::id());
    let _lease = match Lease::acquire(&paths.run, &owner) {
        Ok(lease) => lease,
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
            return Reply::new(
                3,
                json!({"ok":false,"busy":true,"error":"another Spike transition is active"}),
            );
        }
        Err(_) => return failed(),
    };
    let Ok(dir) = tempfile::tempdir_in(&paths.run) else {
        return failed();
    };
    let host = Host {
        paths,
        dir: dir.path(),
        lease: None,
    };
    let Ok(report) = host.doctor_report(gateway) else {
        return failed();
    };
    Reply::new(u8::from(report["ok"] != true), report)
}

impl Host<'_> {
    // procd can start the first generation before an apply snapshot exists.
    // Replay only its listener options, never the mutable desired package.
    fn diagnose_startup(&self, profile: &Path, gateway: bool) -> io::Result<()> {
        let owner = self.listener_owner().ok_or(io::ErrorKind::NotConnected)?;
        let (pid, identity) = &owner;
        let context = read_json(&runtime_dir().join("service-context.json"))?;
        let expected = &context["startup_profile_sha256"];
        let digest = || crate::digest::sha256(lease::read_regular(profile)?);
        if context["generation"] != identity.generation || *expected != digest()? {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let process = self.paths.proc.join(pid);
        let mut command = self.ctl(None);
        command
            .arg("doctor")
            .arg("-f")
            .arg(profile)
            .args([
                "--json",
                "--startup-auth-env",
                "--allow-listener-owner-pid",
                pid,
            ])
            .env_remove("SPIKE_PROXY_AUTH")
            .env_remove("SPIKE_API_TOKEN");
        if identity.gateway || gateway {
            command.arg("--gateway");
        }
        let cmdline = process_bytes(&process.join("cmdline"))?;
        let mut args = cmdline.split(|b| *b == 0);
        let mut control = false;
        while let Some(arg) = args.next() {
            match arg {
                b"--listen" | b"--mixed-port" | b"--http-port" | b"--socks-port"
                | b"--api-listen" | b"--api-port" | b"--wifi-http-port" => {
                    let value = args
                        .next()
                        .filter(|v| !v.is_empty() && v[0] != b'-')
                        .ok_or(io::ErrorKind::InvalidData)?;
                    command
                        .arg(OsStr::from_bytes(arg))
                        .arg(OsStr::from_bytes(value));
                    control |= arg == b"--api-port";
                }
                b"--wifi-access=true" | b"--no-api-tcp" => {
                    command.arg(OsStr::from_bytes(arg));
                    control |= arg == b"--no-api-tcp";
                }
                _ => {}
            }
        }
        if !control {
            return Err(io::ErrorKind::InvalidData.into());
        }
        // The init service supplies authentication separately from argv.
        // Do not log the environment or propagate any other process variables.
        let environment = process_bytes(&process.join("environ"))?;
        for entry in environment.split(|b| *b == 0) {
            for key in ["SPIKE_PROXY_AUTH", "SPIKE_API_TOKEN"] {
                if let Some(value) = entry
                    .strip_prefix(key.as_bytes())
                    .and_then(|v| v.strip_prefix(b"="))
                {
                    command.env(key, OsStr::from_bytes(value));
                }
            }
        }
        if self.listener_owner().as_ref() != Some(&owner) {
            return Err(io::ErrorKind::NotConnected.into());
        }
        let result = self.capture(&mut command, "doctor.json");
        if self.listener_owner().as_ref() != Some(&owner) || *expected != digest()? {
            let _ = fs::remove_file(self.dir.join("doctor.json"));
            return Err(io::ErrorKind::NotConnected.into());
        }
        result
    }

    fn doctor_report(&self, gateway: bool) -> io::Result<Value> {
        let pids = self.pids()?;
        let (source, status) = if pids.is_empty() {
            let input = self.dir.join("spike");
            journal::copy(&self.paths.config, &input, 0o600)?;
            validate_control_api(Some(&input))?;
            self.render(Some(&input))?;
            (
                "candidate",
                self.diagnose(
                    &self.dir.join("candidate.conf"),
                    Some(&input),
                    None,
                    Diagnosis::Current { gateway },
                ),
            )
        } else {
            crate::snapshot::load_baseline(self.paths, self.dir)?;
            let input = self.dir.join("active.uci");
            let effective = self.paths.etc.join(crate::snapshot::CURRENT_EFFECTIVE);
            let applied = self.dir.join(crate::snapshot::EFFECTIVE);
            let status = if !journal::exists(&input)? && !journal::exists(&applied)? {
                self.diagnose_startup(&effective, gateway)
            } else {
                lease::read_regular(&input)?;
                if crate::digest::sha256(lease::read_regular(&effective)?)?
                    != crate::digest::sha256(lease::read_regular(&applied)?)?
                {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                self.diagnose(
                    &effective,
                    Some(&input),
                    None,
                    Diagnosis::Current { gateway },
                )
            };
            ("applied", status)
        };
        let mut report = read_json(&self.dir.join("doctor.json"))?;
        if self.pids()? != pids || !report["ok"].is_boolean() || report["ok"] != status.is_ok() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        report["configuration_source"] = source.into();
        Ok(report)
    }
}

pub(crate) fn validate_control_api(input: Option<&Path>) -> io::Result<()> {
    if flag(&value("api_tcp", input, "0")) {
        let token = value("api_token", input, "");
        if !matches!(
            value("api_listen", input, "127.0.0.1").as_str(),
            "127.0.0.1" | "::1"
        ) || !value("api_port", input, "6153")
            .parse::<u16>()
            .is_ok_and(|p| p != 0)
            || token.is_empty()
            || !token.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
    }
    Ok(())
}

pub(crate) fn preflight(paths: &Paths) -> Reply {
    if paths.prepare().is_err() {
        return Reply::error(1, "preflight directory could not be prepared");
    }
    if lease::is_live(&paths.run) {
        return Reply::new(
            3,
            json!({"ok":false,"busy":true,"error":"another Spike transition is active"}),
        );
    }
    let Ok(dir) = tempfile::tempdir_in(&paths.run) else {
        return Reply::error(1, "preflight directory could not be prepared");
    };
    let host = Host {
        paths,
        dir: dir.path(),
        lease: None,
    };
    // rpcd supplies the calling session's staged package through SPIKE_CONFIG.
    // Pin it once just as for apply, including when invoked from the CLI.
    let input = dir.path().join("spike");
    let frozen = Some(input.as_path());
    let step = if journal::copy(&paths.config, &input, 0o600).is_err()
        || validate_control_api(frozen).is_err()
        || host.render(frozen).is_err()
    {
        "render"
    } else if host
        .check(
            &dir.path().join("candidate.conf"),
            flag(&value("compat_strict", frozen, "0")),
        )
        .is_err()
    {
        "check"
    } else if host.plan(frozen).is_err() {
        "capture"
    } else if host.doctor(frozen).is_err() {
        "doctor"
    } else {
        ""
    };
    let capture = read_json(&dir.path().join("capture-plan.json"))
        .or_else(|_| read_json(&dir.path().join("tproxy-plan.json")))
        .unwrap_or_else(|_| json!({"mode":"none"}));
    let report = |name| read_json(&dir.path().join(name)).unwrap_or(Value::Null);
    Reply::new(
        u8::from(!step.is_empty()),
        json!({
            "ok":step.is_empty(), "failed_step":step, "check":report("check.json"), "capture":capture, "doctor":report("doctor.json")
        }),
    )
}

fn valid_generation(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn bit(value: &Value) -> Option<bool> {
    match (value.as_str(), value.as_u64()) {
        (Some("0"), _) | (_, Some(0)) => Some(false),
        (Some("1"), _) | (_, Some(1)) => Some(true),
        _ => None,
    }
}

fn present_string(value: &Value) -> bool {
    value.as_str().is_some_and(|value| !value.is_empty())
}

fn runtime_dir() -> PathBuf {
    env_path("SPIKE_RUNTIME", "/run/spike")
}

fn current_binary() -> PathBuf {
    std::env::current_exe().unwrap_or_else(|_| PathBuf::from("/usr/libexec/spike-apply"))
}

fn read_json(path: &Path) -> io::Result<Value> {
    Ok(serde_json::from_reader(lease::read_regular(path)?)?)
}

fn json_from(reader: &mut impl Read) -> io::Result<Value> {
    let mut bytes = Vec::new();
    reader.take(65_537).read_to_end(&mut bytes)?;
    if bytes.len() > 65_536 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(serde_json::from_slice(&bytes)?)
}

fn success(code: std::process::ExitStatus) -> io::Result<()> {
    if code.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!("helper exited with {code}")))
    }
}

pub(crate) fn value(key: &str, frozen: Option<&Path>, default: &str) -> String {
    uci(&format!("spike.main.{key}"), frozen).unwrap_or_else(|_| default.to_owned())
}

pub(crate) fn flag(value: &str) -> bool {
    matches!(value, "1" | "yes" | "on" | "true" | "enabled")
}

pub(crate) fn wait_tick() -> io::Result<()> {
    poll_tick(true)
}

fn poll_tick(interruptible: bool) -> io::Result<()> {
    use crate::signal::interrupted;
    if interruptible && interrupted() {
        return Err(io::ErrorKind::Interrupted.into());
    }
    sleep(Duration::from_secs(1));
    if interruptible && interrupted() {
        return Err(io::ErrorKind::Interrupted.into());
    }
    Ok(())
}

fn bounded(input: &str, fallback: u16, min: u16, max: u16) -> u16 {
    if input.len() > 3 || !input.bytes().all(|b| b.is_ascii_digit()) {
        return fallback;
    }
    input
        .parse::<u16>()
        .ok()
        .filter(|value| (min..=max).contains(value))
        .unwrap_or(fallback)
}

pub(crate) fn confirmation_timeout() -> u16 {
    let rollback = uci("luci.apply.rollback", None).unwrap_or_default();
    let holdoff = uci("luci.apply.holdoff", None).unwrap_or_default();
    confirmation_window(&rollback, &holdoff)
}

fn confirmation_window(rollback: &str, holdoff: &str) -> u16 {
    let value = bounded(rollback, 90, 0, 999) + bounded(holdoff, 4, 0, 999) + 15;
    if (30..=300).contains(&value) {
        value
    } else {
        120
    }
}

fn enabled_delta(output: &[u8]) -> bool {
    let mut quoted = false;
    for line in output.split(|&b| b == b'\n') {
        let key = b"spike.main.enabled";
        if !quoted
            && let Some(suffix) = line.strip_prefix(b"-").unwrap_or(line).strip_prefix(key)
            && (suffix.is_empty()
                || [b"=".as_slice(), b"+=", b"-="]
                    .iter()
                    .any(|op| suffix.starts_with(op)))
        {
            return true;
        }
        let mut bytes = line.iter().copied();
        while let Some(byte) = bytes.next() {
            if !quoted && byte == b'\\' {
                bytes.next();
            } else if byte == b'\'' {
                quoted = !quoted;
            }
        }
    }
    quoted
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readiness_and_luci_confirmation_timeouts_keep_legacy_bounds() {
        for (input, expected) in [
            ("120", 120),
            ("10", 10),
            ("600", 600),
            ("9", 120),
            ("601", 120),
            ("", 120),
            ("0x20", 120),
            ("9223372036854775808", 120),
            ("99999999999999999999", 120),
        ] {
            assert_eq!(bounded(input, 120, 10, 600), expected, "{input}");
        }
        for (rollback, holdoff, expected) in [
            ("90", "4", 109),
            ("285", "0", 300),
            ("286", "0", 120),
            ("", "", 109),
            ("99999999999999999999", "4", 109),
            ("90", "99999999999999999999", 109),
        ] {
            assert_eq!(confirmation_window(rollback, holdoff), expected);
        }
    }
}
