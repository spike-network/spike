//! End-to-end contracts for remote section includes.

use serde_json::Value;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

struct TempRoot(PathBuf);

impl TempRoot {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "spike-remote-include-{label}-{}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct IncludeServer {
    address: SocketAddr,
    routes: Arc<Mutex<HashMap<String, String>>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl IncludeServer {
    fn start(routes: &[(&str, &str)]) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let routes = Arc::new(Mutex::new(
            routes
                .iter()
                .map(|(path, body)| ((*path).to_string(), (*body).to_string()))
                .collect(),
        ));
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let thread_routes = Arc::clone(&routes);
        let thread = std::thread::spawn(move || {
            let mut workers = Vec::new();
            while !thread_stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let routes = Arc::clone(&thread_routes);
                        workers.push(std::thread::spawn(move || serve(&mut stream, &routes)));
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(error) => panic!("include server accept failed: {error}"),
                }
                let mut index = 0;
                while index < workers.len() {
                    if workers[index].is_finished() {
                        workers.swap_remove(index).join().unwrap();
                    } else {
                        index += 1;
                    }
                }
            }
            for worker in workers {
                worker.join().unwrap();
            }
        });
        Self {
            address,
            routes,
            stop,
            thread: Some(thread),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.address)
    }

    fn set_body(&self, path: &str, body: &str) {
        self.routes
            .lock()
            .unwrap()
            .insert(path.to_string(), body.to_string());
    }
}

impl Drop for IncludeServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(self.address);
        if let Some(thread) = self.thread.take() {
            thread.join().unwrap();
        }
    }
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn serve(stream: &mut TcpStream, routes: &Mutex<HashMap<String, String>>) {
    stream.set_nonblocking(false).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut request = Vec::new();
    let mut buffer = [0_u8; 1024];
    while !request.windows(4).any(|window| window == b"\r\n\r\n") {
        match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => request.extend_from_slice(&buffer[..read]),
            Err(_) => break,
        }
    }
    let request = String::from_utf8_lossy(&request);
    let target = request
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("/");
    let path = target.split('?').next().unwrap_or(target);
    let body = routes.lock().unwrap().get(path).cloned();
    let (status, body) = body
        .as_deref()
        .map(|body| ("200 OK", body))
        .unwrap_or(("404 Not Found", "not found"));
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes()).unwrap();
    stream.flush().unwrap();
    stream.shutdown(Shutdown::Write).unwrap();
}

fn parse(profile: &Path, root: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_spike"))
        .arg("parse")
        .arg("-f")
        .arg(profile)
        .env("XDG_CACHE_HOME", root.join("cache"))
        .env("XDG_STATE_HOME", root.join("state"))
        .env("HTTP_PROXY", "http://127.0.0.1:9")
        .env("HTTPS_PROXY", "http://127.0.0.1:9")
        .env("ALL_PROXY", "socks5://127.0.0.1:9")
        .env("http_proxy", "http://127.0.0.1:9")
        .env("https_proxy", "http://127.0.0.1:9")
        .env("all_proxy", "socks5://127.0.0.1:9")
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .env_remove("RUST_LOG")
        .output()
        .unwrap()
}

fn reserve_port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn wait_for_listener(runtime: &mut ChildGuard, port: u16) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = runtime.0.try_wait().unwrap() {
            panic!("runtime exited before remote listener started: {status}");
        }
        if TcpStream::connect_timeout(
            &(Ipv4Addr::LOCALHOST, port).into(),
            Duration::from_millis(50),
        )
        .is_ok()
        {
            return;
        }
        assert!(Instant::now() < deadline, "listener {port} did not start");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn assert_success(output: &Output) {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn expire_include_cache(root: &Path) {
    let directory = root.join("cache/spike/include");
    let paths: Vec<_> = std::fs::read_dir(&directory)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "txt"))
        .collect();
    assert_eq!(paths.len(), 2, "unexpected include cache in {directory:?}");
    for path in paths {
        let file = std::fs::OpenOptions::new().write(true).open(path).unwrap();
        file.set_times(std::fs::FileTimes::new().set_modified(UNIX_EPOCH))
            .unwrap();
    }
}

#[cfg(unix)]
fn active_remote_cache(root: &Path) -> PathBuf {
    match std::fs::read(root.join("remote-cache.json")) {
        Ok(bytes) => {
            let pointer: Value = serde_json::from_slice(&bytes).unwrap();
            root.join("remote-generations")
                .join(pointer["generation"].as_str().unwrap())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => root.to_path_buf(),
        Err(error) => panic!("read active remote cache: {error}"),
    }
}

#[test]
fn nested_remote_includes_merge_same_section_and_fall_back_to_stale_cache() {
    const ROOT_SECRET: &str = "root-query-secret";
    const CHILD_SECRET: &str = "child-query-secret";
    const IGNORED_SECRET: &str = "ignored-section-secret";
    let root = TempRoot::new("merge");
    let profile = root.path().join("profile.conf");

    {
        let server = IncludeServer::start(&[
            (
                "/config/root.conf",
                "[Proxy]\n#!include nested.conf?token=child-query-secret\n\
                 Root = http, 127.0.0.1, 8081\n\
                 [Rule]\n#!include ignored.conf?token=ignored-section-secret\n",
            ),
            (
                "/config/nested.conf",
                "[Proxy]\nRemote = http, 127.0.0.1, 8080\n",
            ),
        ]);
        std::fs::write(
            &profile,
            format!(
                "[Proxy]\n#!include {}?token={ROOT_SECRET}\n\
                 [Proxy Group]\nMain = select, Root, Remote\n\
                 [Rule]\nFINAL,Main\n",
                server.url("/config/root.conf")
            ),
        )
        .unwrap();

        let first = parse(&profile, root.path());
        assert_success(&first);
        let json: Value = serde_json::from_slice(&first.stdout).unwrap();
        let proxy = json["sections"]
            .as_array()
            .unwrap()
            .iter()
            .find(|section| section["name"] == "Proxy")
            .unwrap();
        let names: Vec<_> = proxy["entries"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|entry| entry["name"].as_str())
            .collect();
        assert_eq!(names, ["Remote", "Root"]);
        assert_eq!(json["expanded_includes"].as_array().unwrap().len(), 2);
        assert_contains_resource_sources(&first, &[ROOT_SECRET, CHILD_SECRET]);
        assert_no_secrets(&first, &[IGNORED_SECRET]);
    }

    expire_include_cache(root.path());
    let stale = parse(&profile, root.path());
    assert_success(&stale);
    assert_contains_resource_sources(&stale, &[ROOT_SECRET, CHILD_SECRET]);
    assert_no_secrets(&stale, &[IGNORED_SECRET]);
}

#[test]
fn one_remote_document_can_expand_for_multiple_target_sections() {
    let root = TempRoot::new("multi-section");
    let profile = root.path().join("profile.conf");
    let server = IncludeServer::start(&[
        (
            "/shared.conf",
            "[Proxy]\n#!include proxy.conf\n[Rule]\n#!include rules.conf\n",
        ),
        ("/proxy.conf", "[Proxy]\nRemote = http, 127.0.0.1, 8080\n"),
        ("/rules.conf", "[Rule]\nFINAL,DIRECT\n"),
    ]);
    let shared = server.url("/shared.conf");
    std::fs::write(
        &profile,
        format!("[Proxy]\n#!include {shared}\n[Rule]\n#!include {shared}\n"),
    )
    .unwrap();

    let output = parse(&profile, root.path());
    assert_success(&output);
    let json: Value = serde_json::from_slice(&output.stdout).unwrap();
    let sections = json["sections"].as_array().unwrap();
    let proxy = sections
        .iter()
        .find(|section| section["name"] == "Proxy")
        .unwrap();
    assert!(
        proxy["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["name"] == "Remote" && entry["type"] == "named")
    );
    let rule = sections
        .iter()
        .find(|section| section["name"] == "Rule")
        .unwrap();
    assert!(
        rule["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["value"] == "FINAL,DIRECT" && entry["type"] == "list")
    );
}

#[test]
fn runtime_uses_listener_settings_from_a_remote_general_include() {
    let root = TempRoot::new("runtime");
    let profile = root.path().join("profile.conf");
    let mixed_port = reserve_port();
    let general = format!("[General]\nloglevel = error\nmixed-port = {mixed_port}\n");
    let server = IncludeServer::start(&[("/general.conf", general.as_str())]);
    std::fs::write(
        &profile,
        format!(
            "[General]\n#!include {}\n[Rule]\nFINAL,DIRECT\n",
            server.url("/general.conf")
        ),
    )
    .unwrap();

    let child = Command::new(env!("CARGO_BIN_EXE_spike"))
        .arg("run")
        .arg("-f")
        .arg(&profile)
        .env("XDG_CACHE_HOME", root.path().join("cache"))
        .env("XDG_STATE_HOME", root.path().join("state"))
        .env("NO_PROXY", "127.0.0.1,localhost")
        .env("no_proxy", "127.0.0.1,localhost")
        .env_remove("RUST_LOG")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut runtime = ChildGuard(child);
    wait_for_listener(&mut runtime, mixed_port);
}

#[cfg(unix)]
#[test]
fn explicit_writable_roots_keep_a_read_only_profile_tree_clean() {
    use std::os::unix::fs::PermissionsExt;

    let root = TempRoot::new("read-only-profile");
    let config = root.path().join("config");
    let writable = root.path().join("writable");
    std::fs::create_dir_all(&config).unwrap();
    std::fs::create_dir_all(&writable).unwrap();
    let profile = config.join("profile.conf");
    let mixed_port = reserve_port();
    let server = IncludeServer::start(&[
        ("/proxy.conf", "[Proxy]\nRemote = http, 127.0.0.1, 8080\n"),
        ("/policies", "Provider = http, 127.0.0.1, 8081\n"),
        ("/rules", "DOMAIN,blocked.example\n"),
    ]);
    std::fs::write(
        &profile,
        format!(
            "[General]\nmixed-port = {mixed_port}\n\
             [Proxy]\n#!include {}\n\
             [Proxy Group]\nMain = select, DIRECT, Remote, policy-path={}\n\
             [Rule]\nRULE-SET,{},REJECT\nFINAL,Main\n",
            server.url("/proxy.conf"),
            server.url("/policies"),
            server.url("/rules")
        ),
    )
    .unwrap();
    std::fs::set_permissions(&profile, std::fs::Permissions::from_mode(0o444)).unwrap();
    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o555)).unwrap();

    let cache = writable.join("cache");
    let state = writable.join("state");
    let runtime_dir = writable.join("runtime");
    {
        let child = Command::new(env!("CARGO_BIN_EXE_spike"))
            .args(["run", "-f"])
            .arg(&profile)
            .args(["--select", "Main=DIRECT", "--cache-dir"])
            .arg(&cache)
            .arg("--state-dir")
            .arg(&state)
            .arg("--runtime-dir")
            .arg(&runtime_dir)
            .env("XDG_CACHE_HOME", &config)
            .env("XDG_STATE_HOME", &config)
            .env("XDG_RUNTIME_DIR", &config)
            .env("NO_PROXY", "127.0.0.1,localhost")
            .env("no_proxy", "127.0.0.1,localhost")
            .env_remove("RUST_LOG")
            .env_remove("SPIKE_GEOIP_DB")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut spike = ChildGuard(child);
        wait_for_listener(&mut spike, mixed_port);

        for _ in 0..200 {
            let policy_cache = active_remote_cache(&cache).join("policy-path");
            if policy_cache.is_dir()
                && std::fs::read_dir(&policy_cache).is_ok_and(|entries| entries.count() == 1)
            {
                break;
            }
            assert!(spike.0.try_wait().unwrap().is_none(), "Spike exited early");
            std::thread::sleep(Duration::from_millis(25));
        }
        let resources = active_remote_cache(&cache);
        let policy_cache = resources.join("policy-path");
        assert!(policy_cache.is_dir(), "policy-path refresh did not run");

        assert!(resources.join("include").is_dir());
        assert!(state.join("selections").is_dir());
        assert!(runtime_dir.is_dir());
        for path in [&cache, &state, &runtime_dir] {
            assert_eq!(
                std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
        for directory in [
            resources.join("include"),
            resources.join("policy-path"),
            resources.join("ruleset"),
            state.join("selections"),
        ] {
            let files: Vec<_> = std::fs::read_dir(&directory)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .collect();
            assert_eq!(files.len(), 1, "unexpected files in {directory:?}");
            assert_eq!(
                std::fs::metadata(&files[0]).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let config_entries: Vec<_> = std::fs::read_dir(&config)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(config_entries, [std::ffi::OsString::from("profile.conf")]);
    }

    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(&profile, std::fs::Permissions::from_mode(0o644)).unwrap();
}

#[test]
fn remote_include_cycles_report_complete_resource_sources() {
    const ROOT_SECRET: &str = "cycle-root-secret";
    const CHILD_SECRET: &str = "cycle-child-secret";
    let root = TempRoot::new("cycle");
    let profile = root.path().join("profile.conf");
    let server = IncludeServer::start(&[
        (
            "/a.conf",
            "[Proxy]\n#!include b.conf?token=cycle-child-secret\n",
        ),
        (
            "/b.conf",
            "[Proxy]\n#!include a.conf?token=cycle-root-secret\n",
        ),
    ]);
    std::fs::write(
        &profile,
        format!(
            "[Proxy]\n#!include {}?token={ROOT_SECRET}\n",
            server.url("/a.conf")
        ),
    )
    .unwrap();

    let output = parse(&profile, root.path());
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("cyclic remote include"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_contains_resource_sources(&output, &[ROOT_SECRET, CHILD_SECRET]);
}

#[test]
fn remote_include_errors_report_sources_without_echoing_contents() {
    const URL_SECRET: &str = "public-http-secret";
    const BODY_SECRET: &str = "remote-body-secret";
    let root = TempRoot::new("errors");
    let profile = root.path().join("profile.conf");
    std::fs::write(
        &profile,
        format!("[Proxy]\n#!include http://example.com/root.conf?token={URL_SECRET}\n"),
    )
    .unwrap();
    let rejected = parse(&profile, root.path());
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("insecure public HTTP"));
    assert_contains_resource_sources(&rejected, &[URL_SECRET]);

    let server = IncludeServer::start(&[("/bad.conf", "remote-body-secret\n")]);
    std::fs::write(
        &profile,
        format!(
            "[Proxy]\n#!include {}?token={URL_SECRET}\n",
            server.url("/bad.conf")
        ),
    )
    .unwrap();
    let invalid = parse(&profile, root.path());
    assert!(
        !invalid.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&invalid.stdout),
        String::from_utf8_lossy(&invalid.stderr)
    );
    assert!(
        String::from_utf8_lossy(&invalid.stderr).contains("invalid profile syntax"),
        "{}",
        String::from_utf8_lossy(&invalid.stderr)
    );
    assert_contains_resource_sources(&invalid, &[URL_SECRET]);
    assert_no_secrets(&invalid, &[BODY_SECRET]);

    server.set_body("/bad.conf", "[Proxy]\nRecovered = http, 127.0.0.1, 8080\n");
    let recovered = parse(&profile, root.path());
    assert_success(&recovered);
    assert!(String::from_utf8_lossy(&recovered.stdout).contains("Recovered"));
    assert_contains_resource_sources(&recovered, &[URL_SECRET]);
    assert_no_secrets(&recovered, &[BODY_SECRET]);
}

fn assert_contains_resource_sources(output: &Output, identities: &[&str]) {
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    for identity in identities {
        assert!(
            text.contains(identity),
            "output omitted resource `{identity}`"
        );
    }
}

fn assert_no_secrets(output: &Output, secrets: &[&str]) {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    for secret in secrets {
        assert!(!stdout.contains(secret), "stdout leaked `{secret}`");
        assert!(!stderr.contains(secret), "stderr leaked `{secret}`");
    }
}
