//! End-to-end contract for scheduled policy provider refreshes.

use serde_json::Value;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const CONTROL_PASSWORD: &str = "control-secret";
static PROVIDER_REFRESH_TEST_LOCK: Mutex<()> = Mutex::new(());

fn lock_provider_refresh_test() -> std::sync::MutexGuard<'static, ()> {
    PROVIDER_REFRESH_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[derive(Debug)]
struct ProviderResponse {
    policy_body: Vec<u8>,
    rules_body: Vec<u8>,
    script_body: Vec<u8>,
    country_body: Vec<u8>,
    asn_body: Vec<u8>,
    module_body: Vec<u8>,
    map_local_body: Vec<u8>,
}

struct ProviderServer {
    address: SocketAddr,
    response: Arc<Mutex<ProviderResponse>>,
    policy_requests: Arc<AtomicU64>,
    rules_requests: Arc<AtomicU64>,
    include_requests: Arc<AtomicU64>,
    script_requests: Arc<AtomicU64>,
    map_local_requests: Arc<AtomicU64>,
    country_requests: Arc<AtomicU64>,
    asn_requests: Arc<AtomicU64>,
    block_policy_fetches: Arc<AtomicBool>,
    block_rules_fetches: Arc<AtomicBool>,
    request_log: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl ProviderServer {
    fn start(policy_name: &str) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let response = Arc::new(Mutex::new(ProviderResponse {
            policy_body: policy_body(policy_name).into_bytes(),
            rules_body: b"DOMAIN,blocked.example\n".to_vec(),
            script_body: b"true\n".to_vec(),
            country_body: include_bytes!("../../../testdata/fixtures/GeoLite2-Country-Test.mmdb")
                .to_vec(),
            asn_body: include_bytes!("../../../testdata/fixtures/GeoLite2-ASN-Test.mmdb").to_vec(),
            module_body: Vec::new(),
            map_local_body: vec![0, 0xff, b'm', b'a', b'p'],
        }));
        let policy_requests = Arc::new(AtomicU64::new(0));
        let rules_requests = Arc::new(AtomicU64::new(0));
        let include_requests = Arc::new(AtomicU64::new(0));
        let script_requests = Arc::new(AtomicU64::new(0));
        let map_local_requests = Arc::new(AtomicU64::new(0));
        let country_requests = Arc::new(AtomicU64::new(0));
        let asn_requests = Arc::new(AtomicU64::new(0));
        let block_policy_fetches = Arc::new(AtomicBool::new(false));
        let block_rules_fetches = Arc::new(AtomicBool::new(false));
        let request_log = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let thread_response = Arc::clone(&response);
        let thread_requests = Arc::clone(&policy_requests);
        let thread_rules_requests = Arc::clone(&rules_requests);
        let thread_include_requests = Arc::clone(&include_requests);
        let thread_script_requests = Arc::clone(&script_requests);
        let thread_map_local_requests = Arc::clone(&map_local_requests);
        let thread_country_requests = Arc::clone(&country_requests);
        let thread_asn_requests = Arc::clone(&asn_requests);
        let thread_block_policy_fetches = Arc::clone(&block_policy_fetches);
        let thread_block_rules_fetches = Arc::clone(&block_rules_fetches);
        let thread_request_log = Arc::clone(&request_log);
        let thread_stop = Arc::clone(&stop);
        let thread = std::thread::spawn(move || {
            while !thread_stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        // macOS accepts inherit the listener's non-blocking
                        // mode; reads would fail with EAGAIN before request
                        // data arrives.
                        stream.set_nonblocking(false).unwrap();
                        stream
                            .set_read_timeout(Some(Duration::from_secs(2)))
                            .unwrap();
                        let mut bytes = Vec::new();
                        let mut buffer = [0_u8; 1024];
                        while !bytes.windows(4).any(|window| window == b"\r\n\r\n") {
                            match stream.read(&mut buffer) {
                                Ok(0) => break,
                                Ok(read) => bytes.extend_from_slice(&buffer[..read]),
                                Err(_) => break,
                            }
                        }
                        let request = String::from_utf8_lossy(&bytes);
                        let first_line = request.lines().next().unwrap_or("<empty>");
                        let path = first_line.split_whitespace().nth(1).unwrap_or("/");
                        thread_request_log
                            .lock()
                            .unwrap()
                            .push(format!("bytes={} first_line={first_line:?}", bytes.len()));
                        let (status, body) = if path == "/policies" {
                            thread_requests.fetch_add(1, Ordering::Relaxed);
                            while thread_block_policy_fetches.load(Ordering::Relaxed)
                                && !thread_stop.load(Ordering::Relaxed)
                            {
                                std::thread::sleep(Duration::from_millis(10));
                            }
                            let response = thread_response.lock().unwrap();
                            ("200 OK", response.policy_body.clone())
                        } else if path == "/rules" {
                            thread_rules_requests.fetch_add(1, Ordering::Relaxed);
                            while thread_block_rules_fetches.load(Ordering::Relaxed)
                                && !thread_stop.load(Ordering::Relaxed)
                            {
                                std::thread::sleep(Duration::from_millis(10));
                            }
                            let response = thread_response.lock().unwrap();
                            ("200 OK", response.rules_body.clone())
                        } else if path == "/include.conf" {
                            thread_include_requests.fetch_add(1, Ordering::Relaxed);
                            (
                                "200 OK",
                                b"[Host]\nincluded.example.test = 192.0.2.33\n".to_vec(),
                            )
                        } else if path == "/script.js" {
                            thread_script_requests.fetch_add(1, Ordering::Relaxed);
                            (
                                "200 OK",
                                thread_response.lock().unwrap().script_body.clone(),
                            )
                        } else if path == "/map.bin" {
                            thread_map_local_requests.fetch_add(1, Ordering::Relaxed);
                            let body = thread_response.lock().unwrap().map_local_body.clone();
                            if body.is_empty() {
                                ("503 Service Unavailable", b"unavailable".to_vec())
                            } else {
                                ("200 OK", body)
                            }
                        } else if path == "/country.mmdb" {
                            thread_country_requests.fetch_add(1, Ordering::Relaxed);
                            (
                                "200 OK",
                                thread_response.lock().unwrap().country_body.clone(),
                            )
                        } else if path == "/module.sgmodule" {
                            (
                                "200 OK",
                                thread_response.lock().unwrap().module_body.clone(),
                            )
                        } else if path == "/asn.mmdb" {
                            thread_asn_requests.fetch_add(1, Ordering::Relaxed);
                            ("200 OK", thread_response.lock().unwrap().asn_body.clone())
                        } else {
                            ("404 Not Found", b"not found".to_vec())
                        };
                        let reply = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(reply.as_bytes());
                        let _ = stream.write_all(&body);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(error) => panic!("provider server accept failed: {error}"),
                }
            }
        });
        Self {
            address,
            response,
            policy_requests,
            rules_requests,
            include_requests,
            script_requests,
            map_local_requests,
            country_requests,
            asn_requests,
            block_policy_fetches,
            block_rules_fetches,
            request_log,
            stop,
            thread: Some(thread),
        }
    }

    fn requests(&self) -> Vec<String> {
        self.request_log.lock().unwrap().clone()
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.address)
    }

    fn serve_policy(&self, policy_name: &str) {
        self.response.lock().unwrap().policy_body = policy_body(policy_name).into_bytes();
    }

    fn serve_invalid_policy(&self) {
        self.response.lock().unwrap().policy_body = b"invalid provider line\n".to_vec();
    }

    fn serve_rules(&self, domain: &str) {
        self.response.lock().unwrap().rules_body = format!("DOMAIN,{domain}\n").into_bytes();
    }

    fn set_policy_fetch_blocked(&self, blocked: bool) {
        self.block_policy_fetches.store(blocked, Ordering::Relaxed);
    }

    fn set_rules_fetch_blocked(&self, blocked: bool) {
        self.block_rules_fetches.store(blocked, Ordering::Relaxed);
    }

    fn wait_for_policy_request(&self) {
        for _ in 0..240 {
            if self.policy_requests.load(Ordering::Relaxed) > 0 {
                return;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        panic!("timed out waiting for a policy provider request");
    }

    fn wait_for_rules_request_after(&self, previous: u64) {
        for _ in 0..240 {
            if self.rules_requests.load(Ordering::Relaxed) > previous {
                return;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        panic!("timed out waiting for a ruleset provider request");
    }
}

impl Drop for ProviderServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(self.address);
        if let Some(thread) = self.thread.take() {
            thread.join().unwrap();
        }
    }
}

struct ConcurrentProviderServer {
    address: SocketAddr,
    active: Arc<AtomicU64>,
    peak: Arc<AtomicU64>,
    requests: Arc<AtomicU64>,
    blocked: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl ConcurrentProviderServer {
    fn start() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let active = Arc::new(AtomicU64::new(0));
        let peak = Arc::new(AtomicU64::new(0));
        let requests = Arc::new(AtomicU64::new(0));
        let blocked = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));
        let thread_active = Arc::clone(&active);
        let thread_peak = Arc::clone(&peak);
        let thread_requests = Arc::clone(&requests);
        let thread_blocked = Arc::clone(&blocked);
        let thread_stop = Arc::clone(&stop);
        let thread = std::thread::spawn(move || {
            while !thread_stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let active = Arc::clone(&thread_active);
                        let peak = Arc::clone(&thread_peak);
                        let requests = Arc::clone(&thread_requests);
                        let blocked = Arc::clone(&thread_blocked);
                        let stop = Arc::clone(&thread_stop);
                        std::thread::spawn(move || {
                            stream.set_nonblocking(false).unwrap();
                            stream
                                .set_read_timeout(Some(Duration::from_secs(2)))
                                .unwrap();
                            let mut bytes = Vec::new();
                            let mut buffer = [0_u8; 1024];
                            while !bytes.windows(4).any(|window| window == b"\r\n\r\n") {
                                match stream.read(&mut buffer) {
                                    Ok(0) => break,
                                    Ok(read) => bytes.extend_from_slice(&buffer[..read]),
                                    Err(_) => break,
                                }
                            }
                            requests.fetch_add(1, Ordering::Relaxed);
                            let current = active.fetch_add(1, Ordering::Relaxed) + 1;
                            peak.fetch_max(current, Ordering::Relaxed);
                            while blocked.load(Ordering::Relaxed) && !stop.load(Ordering::Relaxed) {
                                std::thread::sleep(Duration::from_millis(5));
                            }
                            let request = String::from_utf8_lossy(&bytes);
                            let path = request.split_whitespace().nth(1).unwrap_or("/");
                            let body: &[u8] = match path {
                                "/country.mmdb" => include_bytes!(
                                    "../../../testdata/fixtures/GeoLite2-Country-Test.mmdb"
                                ),
                                "/asn.mmdb" => include_bytes!(
                                    "../../../testdata/fixtures/GeoLite2-ASN-Test.mmdb"
                                ),
                                _ => b"DOMAIN,parallel.example\n",
                            };
                            let reply = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = stream.write_all(reply.as_bytes());
                            let _ = stream.write_all(body);
                            active.fetch_sub(1, Ordering::Relaxed);
                        });
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("concurrent provider server accept failed: {error}"),
                }
            }
        });
        Self {
            address,
            active,
            peak,
            requests,
            blocked,
            stop,
            thread: Some(thread),
        }
    }

    fn url(&self, index: usize) -> String {
        format!("http://{}/rules/{index}", self.address)
    }

    fn begin_measurement(&self) {
        self.active.store(0, Ordering::Relaxed);
        self.peak.store(0, Ordering::Relaxed);
        self.requests.store(0, Ordering::Relaxed);
        self.blocked.store(true, Ordering::Relaxed);
    }

    fn wait_for_requests(&self, expected: u64) {
        for _ in 0..240 {
            if self.requests.load(Ordering::Relaxed) >= expected {
                return;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        panic!("timed out waiting for {expected} concurrent provider requests");
    }

    fn release(&self) {
        self.blocked.store(false, Ordering::Relaxed);
    }
}

impl Drop for ConcurrentProviderServer {
    fn drop(&mut self) {
        self.blocked.store(false, Ordering::Relaxed);
        self.stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(self.address);
        if let Some(thread) = self.thread.take() {
            thread.join().unwrap();
        }
    }
}

fn policy_body(name: &str) -> String {
    format!("{name} = http, 127.0.0.1, 8080\n")
}

struct RunningSpike {
    child: Option<Child>,
    command: Command,
    root: PathBuf,
    base_url: String,
}

impl RunningSpike {
    fn start(server: &ProviderServer) -> Self {
        Self::start_with_interval(server, 1)
    }

    fn start_with_interval(server: &ProviderServer, update_interval: u64) -> Self {
        Self::start_with_profile(format!(
            "[General]\nloglevel = error\nhttp-api = {CONTROL_PASSWORD}@127.0.0.1:1\n\
                 [Proxy Group]\nRemote = select, policy-path={}, update-interval={update_interval}\n\
                 Ops = select, DIRECT, REJECT\n\
                 [Host]\nRULE-SET:{} = 192.0.2.44\n\
                 [Rule]\nDOMAIN,127.0.0.1,DIRECT\nRULE-SET,{},REJECT\nFINAL,Remote\n",
            server.url("/policies"),
            server.url("/rules"),
            server.url("/rules")
        ))
    }

    fn start_with_profile(profile_contents: String) -> Self {
        Self::start_with_profile_and_files(profile_contents, &[])
    }

    fn start_with_profile_and_files(profile_contents: String, files: &[(&str, &str)]) -> Self {
        let files = files
            .iter()
            .map(|(name, contents)| (*name, contents.as_bytes()))
            .collect::<Vec<_>>();
        Self::start_with_profile_and_binary_files(profile_contents, &files)
    }

    fn start_with_profile_and_binary_files(
        profile_contents: String,
        files: &[(&str, &[u8])],
    ) -> Self {
        spike_core::runtime::ensure_rustls_provider();
        let root = std::env::temp_dir().join(format!(
            "spike-provider-refresh-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        for (name, content) in files {
            let path = root.join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, content).unwrap();
        }
        let profile = root.join("profile.conf");
        std::fs::write(&profile, profile_contents).unwrap();

        let listeners: Vec<_> = (0..2)
            .map(|_| TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap())
            .collect();
        let ports: Vec<_> = listeners
            .iter()
            .map(|listener| listener.local_addr().unwrap().port())
            .collect();
        drop(listeners);
        let api_address = SocketAddr::from((Ipv4Addr::LOCALHOST, ports[1]));
        let mut command = Command::new(env!("CARGO_BIN_EXE_spike"));
        command
            .args([
                "run",
                "--file",
                profile.to_str().unwrap(),
                "--listen",
                "127.0.0.1",
                "--mixed-port",
                &ports[0].to_string(),
                "--api-port",
                &ports[1].to_string(),
                // Tests reload explicitly; the watcher would also reload on
                // sibling .list writes at an uncontrolled time.
                "--no-profile-watch",
            ])
            .env("XDG_CACHE_HOME", root.join("cache"))
            .env("XDG_STATE_HOME", root.join("state"))
            .env("NO_PROXY", "127.0.0.1,localhost")
            .env("no_proxy", "127.0.0.1,localhost")
            .env_remove("RUST_LOG")
            .env_remove("SPIKE_GEOIP_DB")
            .env_remove("SPIKE_ASN_DB")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let child = command.spawn().unwrap();
        let mut runtime = Self {
            child: Some(child),
            command,
            root,
            base_url: format!("http://{api_address}"),
        };
        runtime.wait_ready();
        runtime
    }

    fn wait_ready(&mut self) {
        let api_address = self.base_url.strip_prefix("http://").unwrap();
        for _ in 0..240 {
            if TcpStream::connect(api_address).is_ok() {
                return;
            }
            if let Some(status) = self.child.as_mut().unwrap().try_wait().unwrap() {
                let output = self.child.take().unwrap().wait_with_output().unwrap();
                panic!(
                    "Spike exited before control API startup: {status}\n\
                     stdout: {}\nstderr: {}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr),
                );
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        panic!("Spike control API on {api_address} did not become ready");
    }

    fn restart(&mut self) {
        self.take_logs();
        self.child = Some(self.command.spawn().unwrap());
        self.wait_ready();
    }

    fn cached_resource(&self, namespace: &str) -> Vec<u8> {
        let directory = self.active_cache_root().join(namespace);
        let paths: Vec<_> = std::fs::read_dir(&directory)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.extension().is_some_and(|extension| extension == "txt"))
            .collect();
        assert_eq!(paths.len(), 1, "unexpected resource cache in {directory:?}");
        std::fs::read(&paths[0]).unwrap()
    }

    fn active_cache_root(&self) -> PathBuf {
        let root = self.root.join("cache/spike");
        match std::fs::read(root.join("remote-cache.json")) {
            Ok(bytes) => {
                let pointer: Value = serde_json::from_slice(&bytes).unwrap();
                root.join("remote-generations")
                    .join(pointer["generation"].as_str().unwrap())
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => root,
            Err(error) => panic!("read active cache: {error}"),
        }
    }

    fn status(&self) -> Value {
        self.control_json(&["status"])
    }

    fn groups(&self) -> Value {
        self.control_json(&["group", "list"])
    }

    fn matched_policy(&self, host: &str) -> String {
        let response = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(2))
            .no_proxy()
            .build()
            .unwrap()
            .get(format!("{}/spike/rules/match", self.base_url))
            .query(&[("host", host), ("port", "443")])
            .bearer_auth(CONTROL_PASSWORD)
            .send()
            .unwrap()
            .error_for_status()
            .unwrap()
            .text()
            .unwrap();
        let response: Value = serde_json::from_str(&response).unwrap();
        response["policy"].as_str().unwrap().to_string()
    }

    fn dns_addresses(&self, host: &str) -> Vec<String> {
        let response = self.control_json(&["dns", "query", host]);
        response["addresses"]
            .as_array()
            .unwrap()
            .iter()
            .map(|address| address.as_str().unwrap().to_string())
            .collect()
    }

    fn force_refresh(&self) -> reqwest::blocking::Response {
        self.force_refresh_target(None)
    }

    fn provider_id(&self, type_name: &str) -> String {
        self.provider(type_name)["id"].as_str().unwrap().to_string()
    }

    fn provider(&self, type_name: &str) -> Value {
        self.providers()
            .into_iter()
            .find(|provider| provider["type"] == type_name)
            .unwrap()
    }

    fn providers(&self) -> Vec<Value> {
        let response = reqwest::blocking::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap()
            .get(format!("{}/spike/providers", self.base_url))
            .bearer_auth(CONTROL_PASSWORD)
            .send()
            .unwrap()
            .error_for_status()
            .unwrap()
            .text()
            .unwrap();
        let inventory: Value = serde_json::from_str(&response).unwrap();
        inventory["providers"].as_array().unwrap().clone()
    }

    fn compatible_request(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Value,
    ) -> reqwest::blocking::Response {
        let request = reqwest::blocking::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap()
            .request(method.clone(), format!("{}{path}", self.base_url))
            .header("X-Key", CONTROL_PASSWORD);
        let request = if method == reqwest::Method::POST {
            request
                .header("content-type", "application/json")
                .body(body.to_string())
        } else {
            request
        };
        request.send().unwrap()
    }

    fn compatible_resources(&self) -> Vec<Value> {
        let response =
            self.compatible_json(reqwest::Method::GET, "/v1/external_resources", Value::Null);
        response["defines"].as_array().unwrap().clone()
    }

    fn compatible_json(&self, method: reqwest::Method, path: &str, body: Value) -> Value {
        let response = self
            .compatible_request(method, path, body)
            .error_for_status()
            .unwrap()
            .text()
            .unwrap();
        serde_json::from_str(&response).unwrap()
    }

    fn force_refresh_target(&self, id: Option<&str>) -> reqwest::blocking::Response {
        reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(5))
            .no_proxy()
            .build()
            .unwrap()
            .post(format!("{}/spike/providers/refresh", self.base_url))
            .header("content-type", "application/json")
            .body(serde_json::json!({ "id": id }).to_string())
            .bearer_auth(CONTROL_PASSWORD)
            .send()
            .unwrap()
    }

    fn reload(&self) -> Value {
        reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(2))
            .no_proxy()
            .build()
            .unwrap()
            .post(format!("{}/spike/reload", self.base_url))
            .bearer_auth(CONTROL_PASSWORD)
            .send()
            .unwrap()
            .error_for_status()
            .unwrap()
            .text()
            .map(|body| serde_json::from_str(&body).unwrap())
            .unwrap()
    }

    fn start_refresh_task(&self) -> reqwest::blocking::Response {
        reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(2))
            .no_proxy()
            .build()
            .unwrap()
            .post(format!("{}/spike/provider-refreshes", self.base_url))
            .bearer_auth(CONTROL_PASSWORD)
            .send()
            .unwrap()
    }

    fn refresh_task(&self, id: u64) -> Value {
        reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(2))
            .no_proxy()
            .build()
            .unwrap()
            .get(format!("{}/spike/provider-refreshes/{id}", self.base_url))
            .bearer_auth(CONTROL_PASSWORD)
            .send()
            .unwrap()
            .error_for_status()
            .unwrap()
            .text()
            .map(|body| serde_json::from_str(&body).unwrap())
            .unwrap()
    }

    fn expire_ruleset_cache(&self) {
        let directory = self.active_cache_root().join("ruleset");
        let paths: Vec<_> = std::fs::read_dir(&directory)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.extension().is_some_and(|extension| extension == "txt"))
            .collect();
        assert_eq!(paths.len(), 1, "unexpected ruleset cache in {directory:?}");
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(&paths[0])
            .unwrap();
        file.set_times(std::fs::FileTimes::new().set_modified(SystemTime::UNIX_EPOCH))
            .unwrap();
    }

    fn control_json(&self, command: &[&str]) -> Value {
        let mut args = command.to_vec();
        args.extend_from_slice(&[
            "--url",
            self.base_url.as_str(),
            "--bearer",
            CONTROL_PASSWORD,
            "--json",
        ]);
        let output = Command::new(env!("CARGO_BIN_EXE_spike"))
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", stderr(&output));
        serde_json::from_slice(&output.stdout).unwrap()
    }

    fn take_logs(&mut self) -> String {
        let mut child = self.child.take().unwrap();
        let _ = child.kill();
        let output = child.wait_with_output().unwrap();
        let mut logs = String::from_utf8_lossy(&output.stdout).into_owned();
        logs.push_str(&String::from_utf8_lossy(&output.stderr));
        logs
    }

    fn stop(mut self) -> String {
        self.take_logs()
    }
}

impl Drop for RunningSpike {
    fn drop(&mut self) {
        if let Some(child) = &mut self.child {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn selected_members(groups: &Value) -> Vec<String> {
    groups["groups"][0]["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|member| member.as_str().unwrap().to_string())
        .collect()
}

fn selected_group_member<'a>(groups: &'a Value, name: &str) -> Option<&'a str> {
    groups["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|group| {
            (group["name"] == name)
                .then(|| group["selected"].as_str())
                .flatten()
        })
}

fn wait_for_status(
    runtime: &RunningSpike,
    predicate: impl Fn(&Value) -> bool,
    description: &str,
) -> Value {
    let mut last = Value::Null;
    for _ in 0..240 {
        last = runtime.status();
        if predicate(&last) {
            return last;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("timed out waiting for {description}: {last}");
}

fn wait_for_member(runtime: &mut RunningSpike, server: &ProviderServer, member: &str) -> Value {
    let mut last = Value::Null;
    for _ in 0..240 {
        last = runtime.groups();
        if selected_members(&last) == [member] {
            return last;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let logs = runtime.take_logs();
    panic!(
        "timed out waiting for provider member {member}: {last}\n\
         provider requests: {:?}\nspike logs:\n{logs}",
        server.requests(),
    );
}

#[test]
fn operator_refresh_forces_fetch_and_preserves_revision_on_failure() {
    let _test_guard = lock_provider_refresh_test();
    let server = ProviderServer::start("Node-A");
    let mut runtime = RunningSpike::start_with_interval(&server, 60);
    wait_for_member(&mut runtime, &server, "Node-A");
    let initial_revision = runtime.status()["revision"].as_u64().unwrap();
    assert_eq!(selected_members(&runtime.groups()), ["Node-A"]);
    assert_eq!(runtime.dns_addresses("blocked.example"), ["192.0.2.44"]);

    server.serve_policy("Node-B");
    server.serve_rules("operator.example");
    let refreshed = runtime.force_refresh();
    let refreshed_status = refreshed.status();
    let refreshed_body = refreshed.text().unwrap();
    assert!(
        refreshed_status.is_success(),
        "{refreshed_body}\nprovider requests: {:?}",
        server.requests()
    );
    let refreshed: Value = serde_json::from_str(&refreshed_body).unwrap();
    assert_eq!(refreshed["schema_version"], 1);
    assert_eq!(refreshed["ok"], true);
    let refreshed_revision = refreshed["reload"]["revision"].as_u64().unwrap();
    assert!(refreshed_revision > initial_revision);
    assert_eq!(refreshed["provider_refresh"]["last_result"], "success");
    assert_eq!(selected_members(&runtime.groups()), ["Node-B"]);
    assert_eq!(runtime.matched_policy("operator.example"), "REJECT");
    assert_eq!(runtime.dns_addresses("operator.example"), ["192.0.2.44"]);

    server.serve_invalid_policy();
    server.response.lock().unwrap().rules_body = vec![0xff, 0xfe];
    let failed = runtime.force_refresh();
    assert_eq!(
        failed.status(),
        reqwest::StatusCode::INTERNAL_SERVER_ERROR,
        "provider requests: {:?}",
        server.requests()
    );
    let failed: Value = serde_json::from_str(&failed.text().unwrap()).unwrap();
    assert_eq!(failed["ok"], false);
    assert!(!failed["error"].as_str().unwrap().is_empty());
    let status = runtime.status();
    assert_eq!(status["revision"], refreshed_revision);
    assert_eq!(status["provider_refresh"]["last_result"], "error");
    assert_eq!(selected_members(&runtime.groups()), ["Node-B"]);
    assert_eq!(runtime.dns_addresses("operator.example"), ["192.0.2.44"]);
}

#[test]
fn failed_provider_refresh_preserves_cache_across_reload_and_offline_restart() {
    let _test_guard = lock_provider_refresh_test();
    for targeted in [false, true] {
        for invalid_utf8 in [false, true] {
            let server = ProviderServer::start("Node-A");
            let mut runtime = RunningSpike::start_with_interval(&server, 3600);
            wait_for_member(&mut runtime, &server, "Node-A");
            let before = runtime.cached_resource("policy-path");
            let revision = runtime.status()["revision"].clone();
            if invalid_utf8 {
                server.response.lock().unwrap().policy_body = vec![0xff, 0xfe];
            } else {
                server.serve_invalid_policy();
            }
            let id = runtime.provider_id("policy-group");
            let requests = server.policy_requests.load(Ordering::Relaxed);
            let failed = runtime.force_refresh_target(targeted.then_some(&id));
            assert_eq!(failed.status(), reqwest::StatusCode::INTERNAL_SERVER_ERROR);
            assert!(server.policy_requests.load(Ordering::Relaxed) > requests);
            // A full refresh still activates the rule set that downloaded.
            if targeted {
                assert_eq!(runtime.status()["revision"], revision);
            } else {
                assert!(
                    runtime.status()["revision"].as_u64().unwrap() > revision.as_u64().unwrap()
                );
            }
            assert_eq!(selected_members(&runtime.groups()), ["Node-A"]);
            let policy = runtime.provider("policy-group");
            assert_eq!(policy["refreshing"], false);
            assert!(!policy["last_refresh_error"].as_str().unwrap().is_empty());
            assert_eq!(
                runtime.cached_resource("policy-path"),
                before,
                "failed refresh replaced last-good bytes (targeted={targeted}, invalid_utf8={invalid_utf8})"
            );
            assert_eq!(runtime.reload()["ok"], true);
            assert_eq!(selected_members(&runtime.groups()), ["Node-A"]);
            assert_eq!(runtime.matched_policy("blocked.example"), "REJECT");
            drop(server);
            runtime.restart();
            assert_eq!(selected_members(&runtime.groups()), ["Node-A"]);
            assert_eq!(runtime.matched_policy("blocked.example"), "REJECT");
            assert_eq!(runtime.cached_resource("policy-path"), before);
        }
    }
}

#[test]
fn single_provider_refresh_publishes_only_the_target_without_fetching_other_sources() {
    let _test_guard = lock_provider_refresh_test();
    let server = ProviderServer::start("Node-A");
    let mut runtime = RunningSpike::start_with_interval(&server, 3600);
    wait_for_member(&mut runtime, &server, "Node-A");
    let rules = runtime.cached_resource("ruleset");
    let requests = server.rules_requests.load(Ordering::Relaxed);
    server.serve_policy("Node-B");
    server.response.lock().unwrap().rules_body = vec![0xff, 0xfe];
    let refreshed = runtime.force_refresh_target(Some(&runtime.provider_id("policy-group")));
    assert!(
        refreshed.status().is_success(),
        "{}",
        refreshed.text().unwrap()
    );
    assert_eq!(server.rules_requests.load(Ordering::Relaxed), requests);
    assert_eq!(selected_members(&runtime.groups()), ["Node-B"]);
    assert_eq!(
        runtime.cached_resource("policy-path"),
        policy_body("Node-B").as_bytes()
    );
    assert_eq!(runtime.cached_resource("ruleset"), rules);
    assert_eq!(runtime.reload()["ok"], true);
    assert_eq!(selected_members(&runtime.groups()), ["Node-B"]);
    drop(server);
    runtime.restart();
    assert_eq!(selected_members(&runtime.groups()), ["Node-B"]);
    assert_eq!(runtime.matched_policy("blocked.example"), "REJECT");
}

#[test]
fn local_rule_resources_include_nested_and_host_only_sources_and_support_refresh() {
    let _test_guard = lock_provider_refresh_test();
    let runtime = RunningSpike::start_with_profile_and_files(
        format!(
            "[General]\nloglevel=error\nhttp-api={CONTROL_PASSWORD}@127.0.0.1:1\n\
                 [Host]\nDOMAIN-SET:hosts.list=192.0.2.44\n\
                 [Ruleset Inline]\nDOMAIN,inline.example.test\n\
                 [Rule]\nRULE-SET,rules.list,REJECT\nRULE-SET,Inline,REJECT\n\
                 DOMAIN-SET,domains.list,DIRECT\nFINAL,DIRECT\n"
        ),
        &[
            (
                "rules.list",
                "DOMAIN,blocked.example.test\nRULE-SET,nested.list\n",
            ),
            ("nested.list", "DOMAIN,nested.example.test\n"),
            ("domains.list", "domain.example.test\n"),
            ("hosts.list", "dns.example.test\n"),
        ],
    );
    let providers = runtime.providers();
    assert_eq!(providers.len(), 4);
    for (name, kind) in [
        ("rules.list", "RULE-SET"),
        ("nested.list", "RULE-SET"),
        ("domains.list", "DOMAIN-SET"),
        ("hosts.list", "DOMAIN-SET"),
    ] {
        let source = runtime
            .root
            .join(name)
            .canonicalize()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let row = providers
            .iter()
            .find(|row| row["source"] == source)
            .unwrap();
        assert_eq!(row["type"], "ruleset");
        assert_eq!(row["source_kind"], "local");
        assert_eq!(row["ruleset_types"], serde_json::json!([kind]));
        assert_eq!(row["status"], "ready");
        assert_eq!(row["freshness"], "unmanaged");
        assert_eq!(row["update_interval_seconds"], 0);
    }
    assert_eq!(runtime.status()["provider_refresh"]["enabled"], false);
    assert_eq!(runtime.matched_policy("nested.example.test"), "REJECT");
    assert_eq!(runtime.dns_addresses("dns.example.test"), ["192.0.2.44"]);
    let path = runtime.root.join("nested.list");
    let id = providers
        .iter()
        .find(|row| Path::new(row["source"].as_str().unwrap()).ends_with("nested.list"))
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    std::fs::write(&path, "DOMAIN,changed.example.test\n").unwrap();
    let refreshed = runtime.force_refresh_target(Some(&id));
    assert!(
        refreshed.status().is_success(),
        "{}",
        refreshed.text().unwrap()
    );
    assert_eq!(runtime.matched_policy("nested.example.test"), "DIRECT");
    assert_eq!(runtime.matched_policy("changed.example.test"), "REJECT");
    assert!(runtime.providers().iter().any(|row| row["id"] == id));

    let revision = runtime.status()["revision"].clone();
    std::fs::remove_file(&path).unwrap();
    let failed = runtime.force_refresh_target(Some(&id));
    assert_eq!(failed.status(), reqwest::StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(runtime.status()["revision"], revision);
    assert_eq!(runtime.matched_policy("changed.example.test"), "REJECT");
    std::fs::write(path, "DOMAIN,changed.example.test\n").unwrap();
    std::fs::write(runtime.root.join("hosts.list"), "new-dns.example.test\n").unwrap();
    let refreshed = runtime.force_refresh();
    assert!(
        refreshed.status().is_success(),
        "{}",
        refreshed.text().unwrap()
    );
    assert_eq!(
        runtime.dns_addresses("new-dns.example.test"),
        ["192.0.2.44"]
    );
    assert_eq!(runtime.providers().len(), 4);
}

#[test]
fn geodata_resources_support_targeted_and_all_refresh_with_auto_updates_disabled() {
    let _test_guard = lock_provider_refresh_test();
    let server = ProviderServer::start("Node-A");
    let runtime = RunningSpike::start_with_profile(format!(
        "[General]\nloglevel=error\nhttp-api={CONTROL_PASSWORD}@127.0.0.1:1\n\
         geoip-maxmind-url={}\nasn-maxmind-url={}\ndisable-geoip-db-auto-update=true\n\
         [Rule]\nDOMAIN,127.0.0.1,DIRECT\nRULE-SET,{},REJECT\nFINAL,DIRECT\n",
        server.url("/country.mmdb"),
        server.url("/asn.mmdb"),
        server.url("/rules"),
    ));
    assert_eq!(server.country_requests.load(Ordering::Relaxed), 0);
    assert_eq!(server.asn_requests.load(Ordering::Relaxed), 0);
    for kind in ["geoip", "asn"] {
        let row = runtime.provider(kind);
        assert_eq!(row["source_kind"], "remote");
        assert_eq!(row["status"], "missing");
        assert_eq!(row["update_interval_seconds"], 0);
    }
    let country = runtime.provider("geoip");
    let country_id = country["id"].as_str().unwrap();
    let rules_requests = server.rules_requests.load(Ordering::Relaxed);
    let updated = runtime.force_refresh_target(Some(country_id));
    assert!(updated.status().is_success(), "{}", updated.text().unwrap());
    assert_eq!(server.country_requests.load(Ordering::Relaxed), 1);
    assert_eq!(server.asn_requests.load(Ordering::Relaxed), 0);
    assert_eq!(
        server.rules_requests.load(Ordering::Relaxed),
        rules_requests
    );
    assert_eq!(runtime.provider("geoip")["id"], country["id"]);
    assert_eq!(runtime.provider("geoip")["status"], "ready");
    assert_eq!(runtime.provider("asn")["status"], "missing");
    assert_eq!(runtime.status()["geodata"]["country"]["loaded"], true);

    let cache = runtime.root.join("cache/spike/GeoLite2-Country.mmdb");
    let saved_bytes = std::fs::read(&cache).unwrap();
    let revision = runtime.status()["revision"].clone();
    server.response.lock().unwrap().country_body = b"not a database".to_vec();
    assert_eq!(
        runtime.force_refresh_target(Some(country_id)).status(),
        reqwest::StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(runtime.status()["revision"], revision);
    assert_eq!(std::fs::read(&cache).unwrap(), saved_bytes);
    assert_eq!(runtime.status()["geodata"]["country"]["loaded"], true);

    // A failed country update must not prevent the ASN and rules from becoming active.
    let started = runtime.start_refresh_task();
    assert_eq!(started.status(), reqwest::StatusCode::ACCEPTED);
    let started: Value = serde_json::from_str(&started.text().unwrap()).unwrap();
    assert_eq!(started["provider_results"].as_array().unwrap().len(), 3);
    let deadline = Instant::now() + Duration::from_secs(5);
    let task = loop {
        let task = runtime.refresh_task(started["id"].as_u64().unwrap());
        if task["status"] != "running" {
            break task;
        }
        assert!(Instant::now() < deadline, "refresh timed out");
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(task["status"], "failed", "{task}");
    let results = task["provider_results"].as_array().unwrap();
    assert_eq!(
        results
            .iter()
            .find(|r| r["provider_id"] == country["id"])
            .unwrap()["status"],
        "failed"
    );
    assert_eq!(
        results
            .iter()
            .find(|r| r["provider_id"] == runtime.provider("asn")["id"])
            .unwrap()["status"],
        "succeeded"
    );
    assert_eq!(runtime.provider("asn")["status"], "ready");
    assert_ne!(runtime.status()["revision"], revision);
    assert_eq!(std::fs::read(&cache).unwrap(), saved_bytes);
    assert_eq!(server.asn_requests.load(Ordering::Relaxed), 1);
    assert_eq!(
        server.rules_requests.load(Ordering::Relaxed),
        rules_requests + 1
    );
    server.response.lock().unwrap().country_body = saved_bytes;
    let updated = runtime.force_refresh();
    assert!(updated.status().is_success(), "{}", updated.text().unwrap());
    assert_eq!(runtime.provider("geoip")["status"], "ready");
    assert_eq!(runtime.provider("asn")["status"], "ready");
    let country_requests = server.country_requests.load(Ordering::Relaxed);
    let asn_requests = server.asn_requests.load(Ordering::Relaxed);
    runtime.reload();
    assert_eq!(
        server.country_requests.load(Ordering::Relaxed),
        country_requests
    );
    assert_eq!(server.asn_requests.load(Ordering::Relaxed), asn_requests);
}

#[cfg(feature = "scripting")]
#[test]
fn compatible_resources_list_all_kinds_and_update_only_remote_sources() {
    let _test_guard = lock_provider_refresh_test();
    let server = ProviderServer::start("Node-A");
    let mut runtime = RunningSpike::start_with_profile_and_files(
        format!(
            "[General]\nloglevel=error\nhttp-api={CONTROL_PASSWORD}@127.0.0.1:1\n\
         geoip-maxmind-url={}\nasn-maxmind-url={}\ndisable-geoip-db-auto-update=true\n\
         [Proxy Group]\nRemote=select,policy-path={},update-interval=3600\nLocal=select,policy-path=local.list\n\
         [Host]\n#!include {}\n\
         [Script]\nRemoteScript=type=generic,script-path={}\nLocalScript=type=generic,script-path=local.js\n\
         [Rule]\nRULE-SET,{},REJECT\nDOMAIN-SET,domains.list,REJECT\nFINAL,DIRECT\n",
            server.url("/country.mmdb"),
            server.url("/asn.mmdb"),
            server.url("/policies"),
            server.url("/include.conf"),
            server.url("/script.js"),
            server.url("/rules")
        ),
        &[
            ("local.list", "Local-A=http,127.0.0.1,8080\n"),
            ("local.js", "true\n"),
            ("domains.list", "local.example.test\n"),
        ],
    );
    wait_for_member(&mut runtime, &server, "Node-A");
    wait_for_status(
        &runtime,
        |status| status["provider_refresh"]["refreshing"] == false,
        "initial provider load",
    );
    let rows = runtime.compatible_resources();
    let providers = runtime.providers();
    assert_eq!(rows.len(), 9);
    assert_eq!(
        rows.iter()
            .map(|row| row["type"].as_str().unwrap())
            .collect::<std::collections::BTreeSet<_>>(),
        std::collections::BTreeSet::from([
            "ruleset",
            "domainset",
            "policy-group",
            "script",
            "data"
        ])
    );
    for provider in &providers {
        let row = rows
            .iter()
            .find(|row| row["key"] == provider["id"])
            .unwrap();
        assert_eq!(row["path"], provider["source"]);
        assert_eq!(row["fromModule"], Value::Null);
        assert_eq!(row["ready"], provider["availability"] == "available");
        assert_eq!(row["updating"], false);
        assert!(row.get("error").is_none());
        if provider["source_kind"] == "local" {
            assert_eq!(row["local"], true);
            assert!(row.get("updatedAt").is_none());
        } else {
            assert_eq!(row["local"], false);
            assert_eq!(
                row["updatedAt"],
                provider["last_updated_unix"].as_u64().unwrap_or(0)
            );
        }
    }
    let alias: Value =
        runtime.compatible_json(reqwest::Method::GET, "/external_resources", Value::Null);
    assert_eq!(alias["defines"], serde_json::json!(rows));
    let script: Value = runtime.compatible_json(reqwest::Method::POST, "/v1/scripting/evaluate", serde_json::json!({
        "mock_type": "generic", "script_text": "$httpAPI('GET','/v1/external_resources',{},function(data){$done(data);});"
    }));
    assert_eq!(script["ok"], true, "{script}");
    assert_eq!(script["result"], alias);
    for body in [
        serde_json::json!({}),
        serde_json::json!({"key": 1}),
        serde_json::json!({"key": ""}),
        serde_json::json!({"key": "unknown"}),
    ] {
        assert_eq!(
            runtime
                .compatible_request(reqwest::Method::POST, "/v1/external_resources/update", body)
                .status(),
            reqwest::StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(
        reqwest::blocking::Client::builder()
            .no_proxy()
            .build()
            .unwrap()
            .get(format!(
                "{}/v1/external_resources?x-key={CONTROL_PASSWORD}",
                runtime.base_url
            ))
            .send()
            .unwrap()
            .status(),
        reqwest::StatusCode::UNAUTHORIZED
    );
    let local_id = providers
        .iter()
        .find(|row| row["group"] == "Local")
        .unwrap()["id"]
        .as_str()
        .unwrap();
    let revision = runtime.status()["revision"].clone();
    std::fs::write(
        runtime.root.join("local.list"),
        "Local-B=http,127.0.0.1,8080\n",
    )
    .unwrap();
    let skipped: Value = runtime.compatible_json(
        reqwest::Method::POST,
        "/v1/external_resources/update",
        serde_json::json!({"key": local_id}),
    );
    assert_eq!(skipped, serde_json::json!({}));
    assert_eq!(runtime.status()["revision"], revision);
    let rules_id = providers
        .iter()
        .find(|row| row["type"] == "ruleset" && row["source_kind"] == "remote")
        .unwrap()["id"]
        .as_str()
        .unwrap();
    let previous = server.rules_requests.load(Ordering::Relaxed);
    let updated: Value = runtime.compatible_json(
        reqwest::Method::POST,
        "/v1/external_resources/update",
        serde_json::json!({"key": rules_id}),
    );
    assert_eq!(updated, serde_json::json!({rules_id: "success"}));
    assert_eq!(server.rules_requests.load(Ordering::Relaxed), previous + 1);
    assert_eq!(server.policy_requests.load(Ordering::Relaxed), 1);
    assert_eq!(server.include_requests.load(Ordering::Relaxed), 1);
    assert_eq!(server.script_requests.load(Ordering::Relaxed), 1);
    assert_eq!(server.country_requests.load(Ordering::Relaxed), 0);
    assert_eq!(server.asn_requests.load(Ordering::Relaxed), 0);
    let script: Value = runtime.compatible_json(
        reqwest::Method::POST,
        "/v1/scripting/evaluate",
        serde_json::json!({
            "mock_type": "generic",
            "script_text": format!("$httpAPI('POST','/v1/external_resources/update',{{key:{}}},function(data){{$done(data);}});", serde_json::to_string(rules_id).unwrap())
        }),
    );
    assert_eq!(script["ok"], true, "{script}");
    assert_eq!(script["result"], serde_json::json!({rules_id: "success"}));
    assert_eq!(server.rules_requests.load(Ordering::Relaxed), previous + 2);
    server.serve_policy("Node-B");
    server.serve_rules("updated.example.test");
    server.response.lock().unwrap().country_body = b"invalid database".to_vec();
    let country_id = runtime.provider_id("geoip");
    let all: Value = runtime.compatible_json(
        reqwest::Method::POST,
        "/v1/external_resources/update",
        serde_json::json!({"key": "all"}),
    );
    assert_eq!(all.as_object().unwrap().len(), 6);
    for row in &providers {
        let id = row["id"].as_str().unwrap();
        if row["source_kind"] == "local" {
            assert!(all.get(id).is_none());
        } else if id == country_id {
            assert_ne!(all[id], "success");
        } else {
            assert_eq!(all[id], "success", "{all}");
        }
    }
    assert_eq!(runtime.matched_policy("updated.example.test"), "REJECT");
    assert_eq!(server.rules_requests.load(Ordering::Relaxed), previous + 3);
    assert_eq!(server.include_requests.load(Ordering::Relaxed), 2);
    assert_eq!(server.script_requests.load(Ordering::Relaxed), 2);
    assert_eq!(server.country_requests.load(Ordering::Relaxed), 1);
    assert_eq!(server.asn_requests.load(Ordering::Relaxed), 1);
    let rows = runtime.compatible_resources();
    let failed = rows.iter().find(|row| row["key"] == country_id).unwrap();
    assert_eq!(failed["ready"], false);
    assert_eq!(failed["updatedAt"], 0);
    assert!(failed["error"].is_string());
    assert!(
        rows.iter()
            .filter(|row| row["key"] != country_id)
            .all(|row| row.get("error").is_none())
    );
    let revision = runtime.status()["revision"].clone();
    let occupied = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let profile_path = runtime.root.join("profile.conf");
    let profile = std::fs::read_to_string(&profile_path).unwrap();
    std::fs::write(
        &profile_path,
        format!(
            "{profile}\n[Port Forwarding]\n127.0.0.1:{} service.example.test:443 policy=DIRECT\n",
            occupied.local_addr().unwrap().port()
        ),
    )
    .unwrap();
    let failed: Value = runtime.compatible_json(
        reqwest::Method::POST,
        "/v1/external_resources/update",
        serde_json::json!({"key": "all"}),
    );
    assert_eq!(failed.as_object().unwrap().len(), 6);
    assert!(
        failed
            .as_object()
            .unwrap()
            .values()
            .all(|value| value.is_string() && value != "success"),
        "{failed}"
    );
    assert_eq!(runtime.status()["revision"], revision);
}

#[test]
fn compatible_update_all_skips_local_only_and_empty_inventories() {
    let _test_guard = lock_provider_refresh_test();
    for rules in ["", "DOMAIN-SET:domains.list=192.0.2.1\n"] {
        let runtime = RunningSpike::start_with_profile_and_files(
            format!(
                "[General]\nloglevel=error\nhttp-api={CONTROL_PASSWORD}@127.0.0.1:1\n[Host]\n{rules}[Rule]\nFINAL,DIRECT\n"
            ),
            &[("domains.list", "local.example.test\n")],
        );
        let rows = runtime.compatible_resources();
        assert_eq!(rows.len(), usize::from(!rules.is_empty()));
        assert!(rows.iter().all(|row| row["local"] == true));
        let revision = runtime.status()["revision"].clone();
        std::fs::write(runtime.root.join("domains.list"), "updated.example.test\n").unwrap();
        assert_eq!(
            runtime.compatible_json(
                reqwest::Method::POST,
                "/v1/external_resources/update",
                serde_json::json!({"key":"all"})
            ),
            serde_json::json!({})
        );
        assert_eq!(runtime.status()["revision"], revision);
    }
}

#[test]
fn database_resource_origins_follow_module_precedence_on_reload() {
    let _test_guard = lock_provider_refresh_test();
    let server = ProviderServer::start("Node-A");
    let country_url = server.url("/country.mmdb");
    let asn_url = server.url("/asn.mmdb");
    let profile = format!(
        "[General]\nloglevel=error\nhttp-api={CONTROL_PASSWORD}@127.0.0.1:1\n\
         geoip-maxmind-url={country_url}\nasn-maxmind-url={asn_url}\ndisable-geoip-db-auto-update=true\n\
         [Module]\nAlpha=feature.sgmodule\nBeta=feature.sgmodule\n\
         [Rule]\nFINAL,DIRECT\n"
    );
    let module = format!(
        "#!name=Display title\n[General]\ngeoip-maxmind-url={country_url}\n#!include databases.inc\n"
    );
    let included = format!("[General]\nasn-maxmind-url={asn_url}\n");
    let mut runtime = RunningSpike::start_with_profile_and_files(
        profile.clone(),
        &[("feature.sgmodule", &module), ("databases.inc", &included)],
    );
    let initial = runtime.providers();
    assert_eq!(initial.len(), 2);
    let assert_origins = |providers: &[Value], module: Option<&str>| {
        assert_eq!(providers.len(), 2);
        for (row, previous) in providers.iter().zip(&initial) {
            assert_eq!(row["id"], previous["id"]);
            assert_eq!(row["source"], previous["source"]);
            assert_eq!(row["source_kind"], "remote");
            assert_eq!(row["update_interval_seconds"], 0);
            assert_eq!(
                row["references"],
                serde_json::json!([{"type": "data", "from_module": module}])
            );
        }
    };
    assert_origins(&initial, Some("Beta"));
    assert_eq!(server.country_requests.load(Ordering::Relaxed), 0);
    assert_eq!(server.asn_requests.load(Ordering::Relaxed), 0);
    for kind in ["geoip", "asn"] {
        let row = runtime.provider(kind);
        assert_eq!(row["status"], "missing");
        let updated = runtime.force_refresh_target(row["id"].as_str());
        assert!(updated.status().is_success(), "{}", updated.text().unwrap());
        assert_eq!(runtime.provider(kind)["status"], "ready");
    }
    assert_eq!(server.country_requests.load(Ordering::Relaxed), 1);
    assert_eq!(server.asn_requests.load(Ordering::Relaxed), 1);
    let without_beta = profile.replace("Beta=feature.sgmodule\n", "");
    for (contents, module) in [
        (without_beta.clone(), Some("Alpha")),
        (without_beta.replace("Alpha=feature.sgmodule\n", ""), None),
    ] {
        std::fs::write(runtime.root.join("profile.conf"), contents).unwrap();
        assert_eq!(runtime.reload()["ok"], true);
        assert_origins(&runtime.providers(), module);
        for kind in ["geoip", "asn"] {
            assert_eq!(runtime.provider(kind)["status"], "ready");
        }
        assert_eq!(server.country_requests.load(Ordering::Relaxed), 1);
        assert_eq!(server.asn_requests.load(Ordering::Relaxed), 1);
    }
    runtime.restart();
    assert_origins(&runtime.providers(), None);
    assert_eq!(server.country_requests.load(Ordering::Relaxed), 1);
    assert_eq!(server.asn_requests.load(Ordering::Relaxed), 1);
}

#[test]
fn local_geodata_resources_retain_loaded_paths_and_validate_before_refresh() {
    let _test_guard = lock_provider_refresh_test();
    let runtime = RunningSpike::start_with_profile_and_binary_files(
        format!(
            "[General]\nloglevel=error\nhttp-api={CONTROL_PASSWORD}@127.0.0.1:1\n[Rule]\nFINAL,DIRECT\n"
        ),
        &[
            (
                "cache/spike/GeoLite2-Country.mmdb",
                include_bytes!("../../../testdata/fixtures/GeoLite2-Country-Test.mmdb"),
            ),
            (
                "cache/spike/GeoLite2-ASN.mmdb",
                include_bytes!("../../../testdata/fixtures/GeoLite2-ASN-Test.mmdb"),
            ),
        ],
    );
    assert_eq!(runtime.providers().len(), 2);
    let country = runtime.provider("geoip");
    assert_eq!(country["source_kind"], "local");
    assert_eq!(country["status"], "ready");
    assert_eq!(country["update_interval_seconds"], 0);
    for row in runtime.providers() {
        assert_eq!(
            row["references"],
            serde_json::json!([{"type": "data", "from_module": null}])
        );
    }
    assert_eq!(runtime.status()["provider_refresh"]["enabled"], false);
    let path = runtime
        .root
        .join("cache")
        .join("spike")
        .join("GeoLite2-Country.mmdb");
    assert_eq!(country["source"], path.to_str().unwrap());
    let saved = std::fs::read(&path).unwrap();
    let id = country["id"].as_str().unwrap();
    let revision = runtime.status()["revision"].clone();
    std::fs::write(&path, b"invalid database").unwrap();
    assert_eq!(
        runtime.force_refresh_target(Some(id)).status(),
        reqwest::StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(runtime.status()["revision"], revision);
    assert_eq!(runtime.status()["geodata"]["country"]["loaded"], true);
    std::fs::write(&path, saved).unwrap();
    assert!(runtime.force_refresh_target(Some(id)).status().is_success());
    assert_eq!(runtime.provider("geoip")["id"], country["id"]);
    std::fs::remove_file(&path).unwrap();
    assert_eq!(runtime.provider("geoip")["source"], country["source"]);
    assert_eq!(
        runtime.force_refresh_target(Some(id)).status(),
        reqwest::StatusCode::INTERNAL_SERVER_ERROR
    );
}

#[test]
fn remote_rule_resource_types_are_additive_without_changing_ids_or_download_counts() {
    let _test_guard = lock_provider_refresh_test();
    let server = ProviderServer::start("Node-A");
    server.response.lock().unwrap().rules_body = b"domain.example.test\n".to_vec();
    let profile = format!(
        "[General]\nloglevel=error\nhttp-api={CONTROL_PASSWORD}@127.0.0.1:1\n\
                           [Rule]\nDOMAIN,127.0.0.1,DIRECT\nDOMAIN-SET,{},REJECT,update-interval=3600\nFINAL,DIRECT\n",
        server.url("/rules")
    );
    let runtime = RunningSpike::start_with_profile(profile.clone());
    let row = runtime.provider("ruleset");
    let id = row["id"].clone();
    assert_eq!(row["ruleset_types"], serde_json::json!(["DOMAIN-SET"]));
    assert_eq!(row["source_kind"], "remote");
    assert_eq!(runtime.matched_policy("domain.example.test"), "REJECT");
    server.response.lock().unwrap().rules_body.clear();
    let refreshed = runtime.force_refresh_target(id.as_str());
    assert!(
        refreshed.status().is_success(),
        "{}",
        refreshed.text().unwrap()
    );
    std::fs::write(
        runtime.root.join("profile.conf"),
        profile.replace(
            "FINAL,DIRECT",
            &format!(
                "RULE-SET,{},DIRECT,update-interval=3600\nFINAL,DIRECT",
                server.url("/rules")
            ),
        ),
    )
    .unwrap();
    let requests = server.rules_requests.load(Ordering::Relaxed);
    assert_eq!(runtime.reload()["ok"], true);
    let providers = runtime.providers();
    assert_eq!(providers.len(), 1);
    assert_eq!(providers[0]["id"], id);
    assert_eq!(
        providers[0]["ruleset_types"],
        serde_json::json!(["DOMAIN-SET", "RULE-SET"])
    );
    assert_eq!(server.rules_requests.load(Ordering::Relaxed), requests);
}

#[test]
fn module_rule_references_share_downloads_and_rebuild_ownership_on_reload() {
    let _test_guard = lock_provider_refresh_test();
    let server = ProviderServer::start("Node-A");
    server.response.lock().unwrap().rules_body.clear();
    let url = server.url("/rules");
    let profile = format!(
        "[General]\nloglevel=error\nhttp-api={CONTROL_PASSWORD}@127.0.0.1:1\n\
         [Module]\nAlpha=feature.sgmodule,kind=RULE-SET\nBeta=feature.sgmodule,kind=DOMAIN-SET\n\
         [Rule]\nDOMAIN,127.0.0.1,DIRECT\nRULE-SET,{url},DIRECT,update-interval=3600\nFINAL,DIRECT\n"
    );
    let module = format!(
        "#!name=Display title\n#!arguments=kind:RULE-SET\n\
         [Host]\nDOMAIN-SET:host.list=192.0.2.1\n\
         [Rule]\n{{{{{{kind}}}}}},{url},REJECT,update-interval=3600\n"
    );
    let mut runtime = RunningSpike::start_with_profile_and_files(
        profile.clone(),
        &[
            ("feature.sgmodule", &module),
            ("host.list", "host.example.test\n"),
        ],
    );
    let row = runtime.provider("ruleset");
    // The remote row precedes canonical local dependencies.
    assert_eq!(row["source"], url);
    let id = row["id"].as_str().unwrap().to_owned();
    assert_eq!(
        row["ruleset_types"],
        serde_json::json!(["DOMAIN-SET", "RULE-SET"])
    );
    assert_eq!(
        row["references"],
        serde_json::json!([
            {"type": "domainset", "from_module": "Beta"},
            {"type": "ruleset", "from_module": null},
            {"type": "ruleset", "from_module": "Alpha"},
        ])
    );
    let providers = runtime.providers();
    assert_eq!(providers.len(), 2);
    let host = providers
        .iter()
        .find(|p| p["source_kind"] == "local")
        .unwrap();
    assert_eq!(
        host["references"],
        serde_json::json!([
            {"type": "domainset", "from_module": "Alpha"},
            {"type": "domainset", "from_module": "Beta"},
        ])
    );
    let requests = server.rules_requests.load(Ordering::Relaxed);
    assert_eq!(requests, 1);
    let rows = runtime.compatible_resources();
    let references = rows
        .iter()
        .filter(|row| row["key"] == id)
        .map(|row| serde_json::json!({"type":row["type"], "fromModule":row["fromModule"]}))
        .collect::<Vec<_>>();
    assert_eq!(
        references,
        serde_json::json!([
            {"type":"domainset", "fromModule":"Beta"},
            {"type":"ruleset", "fromModule":null},
            {"type":"ruleset", "fromModule":"Alpha"}
        ])
        .as_array()
        .unwrap()
        .clone()
    );
    assert!(
        runtime
            .force_refresh_target(Some(&id))
            .status()
            .is_success()
    );
    assert_eq!(server.rules_requests.load(Ordering::Relaxed), requests + 1);
    let requests = server.rules_requests.load(Ordering::Relaxed);
    std::fs::write(
        runtime.root.join("profile.conf"),
        profile.replace("Beta=feature.sgmodule,kind=DOMAIN-SET\n", ""),
    )
    .unwrap();
    assert_eq!(runtime.reload()["ok"], true);
    let expected = serde_json::json!([
        {"type": "ruleset", "from_module": null},
        {"type": "ruleset", "from_module": "Alpha"},
    ]);
    assert_eq!(runtime.provider("ruleset")["id"], id);
    assert_eq!(runtime.provider("ruleset")["references"], expected);
    assert_eq!(server.rules_requests.load(Ordering::Relaxed), requests);
    runtime.restart();
    assert_eq!(runtime.provider("ruleset")["references"], expected);
    assert!(
        runtime
            .compatible_resources()
            .iter()
            .all(|row| row["fromModule"] != "Beta")
    );
    assert_eq!(server.rules_requests.load(Ordering::Relaxed), requests);
}

#[cfg(feature = "scripting")]
#[test]
fn module_script_resources_keep_ownership_without_extra_downloads() {
    let _test_guard = lock_provider_refresh_test();
    let server = ProviderServer::start("Node-A");
    let url = server.url("/script.js");
    let profile = format!(
        "[General]\nloglevel=error\nhttp-api={CONTROL_PASSWORD}@127.0.0.1:1\n\
         [Module]\nAlpha=feature.sgmodule,alias=Alpha,interval=3600\nBeta=feature.sgmodule,alias=Beta,interval=7200\n\
         [Script]\nMain=type=generic,script-path={url},script-update-interval=14400\nMainLocal=type=generic,script-path=shared.js\n\
         [Rule]\nFINAL,DIRECT\n"
    );
    let module = format!(
        "#!name=Display title\n#!arguments=alias:Feature,interval:3600\n\
         [Script]\n{{{{{{alias}}}}}}Remote=type=generic,script-path={url},script-update-interval={{{{{{interval}}}}}}\n\
         {{{{{{alias}}}}}}Local=type=generic,script-path=shared.js\n#!include scripts.inc\n"
    );
    let mut runtime = RunningSpike::start_with_profile_and_files(
        profile.clone(),
        &[
            ("feature.sgmodule", &module),
            (
                "scripts.inc",
                "[Script]\nIncluded=type=generic,script-path=included.js\n",
            ),
            ("shared.js", "true\n"),
            ("included.js", "true\n"),
        ],
    );
    let expected = serde_json::json!([
        {"type": "script", "from_module": null},
        {"type": "script", "from_module": "Alpha"},
        {"type": "script", "from_module": "Beta"},
    ]);
    let included = serde_json::json!([
        {"type": "script", "from_module": "Alpha"},
        {"type": "script", "from_module": "Beta"},
    ]);
    let assert_origins = |providers: &[Value], expected: &Value, included: &Value| {
        assert_eq!(providers.len(), 3);
        for row in providers {
            assert_eq!(row["type"], "script");
            assert_eq!(
                &row["references"],
                if row["source"] == "included.js" {
                    included
                } else {
                    expected
                }
            );
        }
    };
    let providers = runtime.providers();
    assert_origins(&providers, &expected, &included);
    let row = providers
        .iter()
        .find(|p| p["source_kind"] == "remote")
        .unwrap();
    let id = row["id"].as_str().unwrap().to_owned();
    assert_eq!(row["source"], url);
    assert_eq!(row["update_interval_seconds"], 3600);
    assert_eq!(runtime.status()["provider_refresh"]["script_providers"], 1);
    let requests = server.script_requests.load(Ordering::Relaxed);
    assert_eq!(requests, 1);
    assert!(
        runtime
            .force_refresh_target(Some(&id))
            .status()
            .is_success()
    );
    assert_eq!(server.script_requests.load(Ordering::Relaxed), requests + 1);
    std::fs::write(
        runtime.root.join("profile.conf"),
        profile.replace("Alpha=feature.sgmodule,alias=Alpha,interval=3600\n", ""),
    )
    .unwrap();
    assert_eq!(runtime.reload()["ok"], true);
    let expected = serde_json::json!([
        {"type": "script", "from_module": null},
        {"type": "script", "from_module": "Beta"},
    ]);
    let included = serde_json::json!([{ "type": "script", "from_module": "Beta" }]);
    assert_origins(&runtime.providers(), &expected, &included);
    assert_eq!(runtime.provider("script")["id"], id);
    assert_eq!(runtime.provider("script")["update_interval_seconds"], 7200);
    assert_eq!(server.script_requests.load(Ordering::Relaxed), requests + 1);
    runtime.restart();
    assert_origins(&runtime.providers(), &expected, &included);
    assert_eq!(server.script_requests.load(Ordering::Relaxed), requests + 1);
}

#[test]
fn remote_map_local_files_are_refreshable_providers() {
    let _test_guard = lock_provider_refresh_test();
    let server = ProviderServer::start("Node-A");
    let url = server.url("/map.bin");
    let mut runtime = RunningSpike::start_with_profile(format!(
        "[General]\nloglevel=error\nhttp-api={CONTROL_PASSWORD}@127.0.0.1:1\n\
         [Map Local]\n\
         ^http://map\\.example\\.test/a data-type=file data=\"{url}\" update-interval=3600\n\
         ^http://map\\.example\\.test/b data-type=file data=\"{url}\" update-interval=600\n\
         [Rule]\nFINAL,DIRECT\n"
    ));
    assert_eq!(server.map_local_requests.load(Ordering::Relaxed), 1);
    let row = runtime.provider("map-local");
    assert_eq!(row["source"], url);
    assert_eq!(row["source_kind"], "remote");
    assert_eq!(row["status"], "ready");
    assert_eq!(row["update_interval_seconds"], 600);
    assert_eq!(
        row["references"],
        serde_json::json!([{ "type": "data", "from_module": null }])
    );
    assert_eq!(
        runtime.status()["provider_refresh"]["map_local_providers"],
        1
    );
    assert_eq!(
        runtime.cached_resource("map-local"),
        [0, 0xff, b'm', b'a', b'p']
    );
    let id = row["id"].as_str().unwrap().to_owned();

    server.response.lock().unwrap().map_local_body = vec![0xfe, b'n', b'e', b'w'];
    let refreshed = runtime.force_refresh_target(Some(&id));
    assert!(
        refreshed.status().is_success(),
        "{}",
        refreshed.text().unwrap()
    );
    assert_eq!(server.map_local_requests.load(Ordering::Relaxed), 2);
    assert_eq!(
        runtime.cached_resource("map-local"),
        [0xfe, b'n', b'e', b'w']
    );
    assert_eq!(runtime.provider_id("map-local"), id);

    let revision = runtime.status()["revision"].clone();
    server.response.lock().unwrap().map_local_body = Vec::new();
    let failed = runtime.force_refresh_target(Some(&id));
    assert_eq!(failed.status(), reqwest::StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(runtime.status()["revision"], revision);
    assert!(runtime.provider("map-local")["last_refresh_error"].is_string());
    assert_eq!(
        runtime.cached_resource("map-local"),
        [0xfe, b'n', b'e', b'w']
    );
    drop(server);
    runtime.restart();
    assert_eq!(
        runtime.cached_resource("map-local"),
        [0xfe, b'n', b'e', b'w']
    );
    assert_eq!(runtime.provider("map-local")["status"], "ready");
}

#[cfg(feature = "scripting")]
#[test]
fn script_refresh_is_targeted_and_preserves_last_good_cache() {
    let _test_guard = lock_provider_refresh_test();
    let server = ProviderServer::start("Node-A");
    let mut runtime = RunningSpike::start_with_profile(format!(
        "[General]\nloglevel=error\nhttp-api={CONTROL_PASSWORD}@127.0.0.1:1\n\
         [Proxy Group]\nRemote = select,policy-path={},update-interval=3600\n\
         [Script]\nGate = type=rule,script-path={},script-update-interval=3600\n\
         [Rule]\nDOMAIN,127.0.0.1,DIRECT\nRULE-SET,{},REJECT\nSCRIPT,Gate,REJECT\nFINAL,DIRECT\n",
        server.url("/policies"),
        server.url("/script.js"),
        server.url("/rules"),
    ));
    wait_for_member(&mut runtime, &server, "Node-A");
    assert_eq!(runtime.status()["provider_refresh"]["script_providers"], 1);
    assert_eq!(runtime.matched_policy("gate.example.test"), "REJECT");
    let id = runtime.provider_id("script");
    let policy_requests = server.policy_requests.load(Ordering::Relaxed);
    let rules_requests = server.rules_requests.load(Ordering::Relaxed);
    let script_requests = server.script_requests.load(Ordering::Relaxed);
    server.response.lock().unwrap().script_body = b"false\n".to_vec();
    let refreshed = runtime.force_refresh_target(Some(&id));
    assert!(
        refreshed.status().is_success(),
        "{}",
        refreshed.text().unwrap()
    );
    assert_eq!(
        server.script_requests.load(Ordering::Relaxed),
        script_requests + 1
    );
    assert_eq!(
        server.policy_requests.load(Ordering::Relaxed),
        policy_requests
    );
    assert_eq!(
        server.rules_requests.load(Ordering::Relaxed),
        rules_requests
    );
    assert_eq!(runtime.provider_id("script"), id);
    assert_eq!(runtime.cached_resource("scripts"), b"false\n");
    assert_eq!(runtime.matched_policy("gate.example.test"), "DIRECT");

    let revision = runtime.status()["revision"].clone();
    server.response.lock().unwrap().script_body = vec![0xff, 0xfe];
    let failed = runtime.force_refresh_target(Some(&id));
    assert_eq!(failed.status(), reqwest::StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(runtime.status()["revision"], revision);
    assert!(runtime.provider("script")["last_refresh_error"].is_string());
    assert_eq!(runtime.cached_resource("scripts"), b"false\n");
    assert_eq!(runtime.reload()["ok"], true);
    assert_eq!(runtime.matched_policy("gate.example.test"), "DIRECT");

    server.response.lock().unwrap().script_body = b"true\n".to_vec();
    let recovered = runtime.force_refresh_target(Some(&id));
    assert!(
        recovered.status().is_success(),
        "{}",
        recovered.text().unwrap()
    );
    assert!(
        runtime
            .provider("script")
            .get("last_refresh_error")
            .is_none()
    );
    assert_eq!(runtime.matched_policy("gate.example.test"), "REJECT");
    drop(server);
    runtime.restart();
    assert_eq!(runtime.matched_policy("gate.example.test"), "REJECT");
    assert_eq!(runtime.cached_resource("scripts"), b"true\n");
}

#[cfg(feature = "scripting")]
#[test]
fn full_refresh_keeps_failed_scripts_and_activates_successful_resources() {
    let _test_guard = lock_provider_refresh_test();
    let server = ProviderServer::start("Node-A");
    let mut runtime = RunningSpike::start_with_profile(format!(
        "[General]\nloglevel=error\nhttp-api={CONTROL_PASSWORD}@127.0.0.1:1\n\
         [Proxy Group]\nRemote = select,policy-path={},update-interval=3600\n\
         [Script]\nGate = type=rule,script-path={},script-update-interval=3600\n\
         [Rule]\nDOMAIN,127.0.0.1,DIRECT\nSCRIPT,Gate,REJECT\nFINAL,DIRECT\n",
        server.url("/policies"),
        server.url("/script.js"),
    ));
    wait_for_member(&mut runtime, &server, "Node-A");
    server.serve_policy("Node-B");
    server.response.lock().unwrap().script_body = vec![0xff, 0xfe];
    let revision = runtime.status()["revision"].as_u64().unwrap();
    let failed = runtime.force_refresh();
    assert_eq!(failed.status(), reqwest::StatusCode::INTERNAL_SERVER_ERROR);
    assert!(runtime.status()["revision"].as_u64().unwrap() > revision);
    assert_eq!(selected_members(&runtime.groups()), ["Node-B"]);
    assert_eq!(runtime.matched_policy("gate.example.test"), "REJECT");
    assert_eq!(runtime.cached_resource("scripts"), b"true\n");
    assert!(runtime.provider("script")["last_refresh_error"].is_string());

    server.serve_invalid_policy();
    server.response.lock().unwrap().script_body = b"false\n".to_vec();
    let script_requests = server.script_requests.load(Ordering::Relaxed);
    let failed = runtime.force_refresh();
    assert_eq!(failed.status(), reqwest::StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        server.script_requests.load(Ordering::Relaxed),
        script_requests + 1
    );
    assert_eq!(selected_members(&runtime.groups()), ["Node-B"]);
    assert_eq!(runtime.matched_policy("gate.example.test"), "DIRECT");
    assert_eq!(runtime.cached_resource("scripts"), b"false\n");
    assert!(
        runtime
            .provider("script")
            .get("last_refresh_error")
            .is_none()
    );
}

#[cfg(feature = "scripting")]
#[test]
fn script_only_profile_refreshes_on_its_declared_interval() {
    let _test_guard = lock_provider_refresh_test();
    let server = ProviderServer::start("Node-A");
    let runtime = RunningSpike::start_with_profile(format!(
        "[General]\nloglevel=error\nhttp-api={CONTROL_PASSWORD}@127.0.0.1:1\n\
         [Script]\nGate = type=rule,script-path={},script-update-interval=1\n\
         [Rule]\nDOMAIN,127.0.0.1,DIRECT\nSCRIPT,Gate,REJECT\nFINAL,DIRECT\n",
        server.url("/script.js"),
    ));
    assert_eq!(runtime.matched_policy("gate.example.test"), "REJECT");
    assert_eq!(runtime.status()["provider_refresh"]["script_providers"], 1);
    server.response.lock().unwrap().script_body = b"false\n".to_vec();
    for _ in 0..240 {
        if runtime.matched_policy("gate.example.test") == "DIRECT" {
            assert!(server.script_requests.load(Ordering::Relaxed) >= 2);
            assert!(runtime.status()["revision"].as_u64().unwrap() > 1);
            assert_eq!(runtime.cached_resource("scripts"), b"false\n");
            return;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    panic!("script-only profile did not refresh: {}", runtime.status());
}

#[test]
fn full_refresh_publishes_valid_downloads_and_keeps_failed_resources() {
    let _test_guard = lock_provider_refresh_test();
    let server = ProviderServer::start("Node-A");
    let mut runtime = RunningSpike::start_with_interval(&server, 3600);
    wait_for_member(&mut runtime, &server, "Node-A");
    let revision = runtime.status()["revision"].as_u64().unwrap();
    let rules = runtime.cached_resource("ruleset");
    server.serve_policy("Node-B");
    server.response.lock().unwrap().rules_body = vec![0xff, 0xfe];
    let failed = runtime.force_refresh();
    assert_eq!(failed.status(), reqwest::StatusCode::INTERNAL_SERVER_ERROR);
    let failed: Value = serde_json::from_str(&failed.text().unwrap()).unwrap();
    assert!(
        failed["error"]
            .as_str()
            .unwrap()
            .contains("1 external resource"),
        "{failed}"
    );
    let status = runtime.status();
    assert!(status["revision"].as_u64().unwrap() > revision);
    assert_eq!(status["provider_refresh"]["last_result"], "error");
    let policy = runtime.provider("policy-group");
    assert!(policy["last_refresh_attempt_unix"].as_u64().is_some());
    assert!(policy.get("last_refresh_error").is_none());
    assert!(runtime.provider("ruleset")["last_refresh_error"].is_string());
    assert_eq!(selected_members(&runtime.groups()), ["Node-B"]);
    assert_eq!(
        runtime.cached_resource("policy-path"),
        policy_body("Node-B").as_bytes()
    );
    assert_eq!(runtime.cached_resource("ruleset"), rules);
    assert_eq!(runtime.reload()["ok"], true);
    assert_eq!(selected_members(&runtime.groups()), ["Node-B"]);
    assert_eq!(runtime.matched_policy("blocked.example"), "REJECT");
    drop(server);
    runtime.restart();
    assert_eq!(selected_members(&runtime.groups()), ["Node-B"]);
    assert_eq!(runtime.matched_policy("blocked.example"), "REJECT");
}

#[test]
fn listener_activation_failure_keeps_the_published_provider_cache() {
    let _test_guard = lock_provider_refresh_test();
    let server = ProviderServer::start("Node-A");
    let mut runtime = RunningSpike::start_with_interval(&server, 3600);
    wait_for_member(&mut runtime, &server, "Node-A");
    let before = runtime.cached_resource("policy-path");
    let revision = runtime.status()["revision"].clone();
    let requests = server.policy_requests.load(Ordering::Relaxed);
    let occupied = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let profile_path = runtime.root.join("profile.conf");
    let profile = std::fs::read_to_string(&profile_path).unwrap();
    std::fs::write(
        &profile_path,
        format!(
            "{profile}\n[Port Forwarding]\n127.0.0.1:{} service.example.test:443 policy=DIRECT\n",
            occupied.local_addr().unwrap().port(),
        ),
    )
    .unwrap();
    server.serve_policy("Node-B");
    let failed = runtime.force_refresh();
    assert_eq!(failed.status(), reqwest::StatusCode::INTERNAL_SERVER_ERROR);
    let error = failed.text().unwrap();
    assert!(error.contains("listener"), "{error}");
    assert!(server.policy_requests.load(Ordering::Relaxed) > requests);
    assert_eq!(runtime.status()["revision"], revision);
    assert_eq!(runtime.cached_resource("policy-path"), before);
    assert_eq!(selected_members(&runtime.groups()), ["Node-A"]);
    std::fs::write(&profile_path, profile).unwrap();
    assert_eq!(runtime.reload()["ok"], true);
    assert_eq!(selected_members(&runtime.groups()), ["Node-A"]);
    drop(server);
    runtime.restart();
    assert_eq!(selected_members(&runtime.groups()), ["Node-A"]);
}

#[test]
fn valid_empty_provider_can_replace_cached_members() {
    let _test_guard = lock_provider_refresh_test();
    let server = ProviderServer::start("Node-A");
    let mut runtime = RunningSpike::start_with_interval(&server, 3600);
    wait_for_member(&mut runtime, &server, "Node-A");
    server.response.lock().unwrap().policy_body = b"# Intentionally empty\n".to_vec();
    let refreshed = runtime.force_refresh();
    assert!(
        refreshed.status().is_success(),
        "{}",
        refreshed.text().unwrap()
    );
    assert!(selected_members(&runtime.groups()).is_empty());
    assert_eq!(
        selected_group_member(&runtime.groups(), "Remote"),
        Some("SUBSTITUTE")
    );
    assert_eq!(
        runtime.cached_resource("policy-path"),
        b"# Intentionally empty\n"
    );
    assert_eq!(runtime.reload()["ok"], true);
    assert!(selected_members(&runtime.groups()).is_empty());
    drop(server);
    runtime.restart();
    assert!(selected_members(&runtime.groups()).is_empty());
    assert_eq!(
        selected_group_member(&runtime.groups(), "Remote"),
        Some("SUBSTITUTE")
    );
}

#[test]
fn asynchronous_operator_refresh_is_owned_by_the_runtime() {
    let _test_guard = lock_provider_refresh_test();
    let server = ProviderServer::start("Node-A");
    let mut runtime = RunningSpike::start_with_interval(&server, 60);
    wait_for_member(&mut runtime, &server, "Node-A");
    let initial_revision = runtime.status()["revision"].as_u64().unwrap();

    server.serve_policy("Node-B");
    let started = runtime.start_refresh_task();
    assert_eq!(started.status(), reqwest::StatusCode::ACCEPTED);
    let started: Value = serde_json::from_str(&started.text().unwrap()).unwrap();
    assert_eq!(started["schema_version"], 3);
    assert_eq!(started["status"], "running");
    let task_namespace = started["task_namespace"].as_str().unwrap().to_owned();
    assert!(!task_namespace.is_empty());
    assert_eq!(started["provider_results"].as_array().unwrap().len(), 2);
    assert!(
        started["provider_results"]
            .as_array()
            .unwrap()
            .iter()
            .all(|result| result["status"] == "pending")
    );
    let task_id = started["id"].as_u64().unwrap();

    let deadline = Instant::now() + Duration::from_secs(10);
    let completed = loop {
        let task = runtime.refresh_task(task_id);
        if task["status"] == "succeeded" {
            break task;
        }
        assert_eq!(task["status"], "running", "{task}");
        assert!(Instant::now() < deadline, "provider refresh task timed out");
        std::thread::sleep(Duration::from_millis(25));
    };
    assert!(completed["completed_at_unix_ms"].as_u64().unwrap() > 0);
    assert_eq!(completed["task_namespace"], task_namespace);
    assert!(completed["revision"].as_u64().unwrap() > initial_revision);
    let refreshed_revision = completed["revision"].as_u64().unwrap();
    assert!(
        completed["provider_results"]
            .as_array()
            .unwrap()
            .iter()
            .all(|result| result["status"] == "succeeded")
    );
    assert_eq!(selected_members(&runtime.groups()), ["Node-B"]);

    server.serve_invalid_policy();
    let failed: Value = serde_json::from_str(
        &runtime
            .start_refresh_task()
            .error_for_status()
            .unwrap()
            .text()
            .unwrap(),
    )
    .unwrap();
    let failed_task_id = failed["id"].as_u64().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let failed = loop {
        let task = runtime.refresh_task(failed_task_id);
        if task["status"] == "failed" {
            break task;
        }
        assert_eq!(task["status"], "running", "{task}");
        assert!(Instant::now() < deadline, "provider refresh task timed out");
        std::thread::sleep(Duration::from_millis(25));
    };
    let results = failed["provider_results"].as_array().unwrap();
    assert_eq!(failed["task_namespace"], task_namespace);
    assert!(results.iter().any(|result| {
        result["provider_id"]
            .as_str()
            .is_some_and(|id| id.starts_with("policy-group-"))
            && result["status"] == "failed"
            && result["error"]
                .as_str()
                .is_some_and(|error| !error.is_empty())
    }));
    assert!(results.iter().any(|result| {
        result["provider_id"]
            .as_str()
            .is_some_and(|id| id.starts_with("ruleset-"))
            && result["status"] == "succeeded"
    }));
    assert!(runtime.status()["revision"].as_u64().unwrap() > refreshed_revision);
    assert_eq!(selected_members(&runtime.groups()), ["Node-B"]);

    runtime.restart();
    server.serve_policy("Node-C");
    let restarted: Value = serde_json::from_str(
        &runtime
            .start_refresh_task()
            .error_for_status()
            .unwrap()
            .text()
            .unwrap(),
    )
    .unwrap();
    assert!(restarted["id"].as_u64().is_some_and(|id| id > 0));
    assert_ne!(restarted["task_namespace"], task_namespace);
}

#[test]
fn provider_refresh_swaps_atomically_backs_off_and_recovers() {
    let _test_guard = lock_provider_refresh_test();
    let server = ProviderServer::start("Node-A");
    let mut runtime = RunningSpike::start(&server);
    wait_for_member(&mut runtime, &server, "Node-A");
    assert_eq!(selected_members(&runtime.groups()), ["Node-A"]);
    let initial = runtime.status();
    assert_eq!(initial["provider_refresh"]["enabled"], true);
    assert_eq!(initial["provider_refresh"]["policy_providers"], 1);
    assert_eq!(initial["provider_refresh"]["ruleset_providers"], 1);
    assert_eq!(initial["provider_refresh"]["interval_seconds"], 1);
    assert_eq!(runtime.matched_policy("blocked.example"), "REJECT");
    assert_eq!(runtime.dns_addresses("blocked.example"), ["192.0.2.44"]);
    assert_eq!(runtime.matched_policy("refreshed.example"), "Remote");

    runtime.expire_ruleset_cache();
    server.serve_rules("refreshed.example");
    server.serve_policy("Node-B");
    wait_for_member(&mut runtime, &server, "Node-B");
    let refreshed = wait_for_status(
        &runtime,
        |status| {
            status["provider_refresh"]["successes_total"].as_u64() >= Some(1)
                && status["provider_refresh"]["refreshing"] != true
                && runtime.matched_policy("blocked.example") == "Remote"
                && runtime.matched_policy("refreshed.example") == "REJECT"
        },
        "successful independent policy and ruleset refreshes",
    );
    assert!(refreshed["revision"].as_u64().unwrap() >= 2);
    assert!(server.policy_requests.load(Ordering::Relaxed) >= 2);
    assert_eq!(runtime.matched_policy("blocked.example"), "Remote");
    assert_eq!(runtime.matched_policy("refreshed.example"), "REJECT");
    assert_eq!(runtime.dns_addresses("refreshed.example"), ["192.0.2.44"]);

    server.serve_invalid_policy();
    let failed = wait_for_status(
        &runtime,
        |status| {
            status["provider_refresh"]["failures_total"].as_u64() >= Some(1)
                && status["provider_refresh"]["backoff_seconds"]
                    .as_u64()
                    .is_some_and(|seconds| seconds >= 2)
        },
        "failed provider refresh with backoff",
    );
    let failed_revision = failed["revision"].as_u64().unwrap();
    let failures_total = failed["provider_refresh"]["failures_total"]
        .as_u64()
        .unwrap();
    assert_eq!(failed["provider_refresh"]["last_result"], "error");
    assert_eq!(failed["provider_refresh"]["consecutive_failures"], 1);
    server.serve_policy("Node-C");
    assert_eq!(selected_members(&runtime.groups()), ["Node-B"]);
    std::thread::sleep(Duration::from_millis(250));
    assert_eq!(runtime.status()["revision"], failed_revision);

    wait_for_member(&mut runtime, &server, "Node-C");
    let recovered = wait_for_status(
        &runtime,
        |status| {
            status["provider_refresh"]["successes_total"].as_u64() >= Some(2)
                && status["provider_refresh"]["consecutive_failures"] == 0
        },
        "provider refresh recovery",
    );
    assert!(recovered["revision"].as_u64().unwrap() > failed_revision);
    assert_eq!(recovered["provider_refresh"]["last_result"], "success");
    assert_eq!(
        recovered["provider_refresh"]["failures_total"],
        failures_total
    );

    let logs = runtime.stop();
    assert!(
        logs.contains("provider refresh failed; keeping previous resources"),
        "{logs}"
    );
}

#[test]
fn operator_refresh_downloads_at_most_ten_resources_concurrently() {
    let _test_guard = lock_provider_refresh_test();
    let server = ConcurrentProviderServer::start();
    let mut profile = format!(
        "[General]\nloglevel=error\nhttp-api={CONTROL_PASSWORD}@127.0.0.1:1\n\
         geoip-maxmind-url=http://{}/country.mmdb\nasn-maxmind-url=http://{}/asn.mmdb\n\
         disable-geoip-db-auto-update=true\n[Rule]\n",
        server.address, server.address,
    );
    for index in 0..9 {
        profile.push_str(&format!(
            "RULE-SET,{},DIRECT,update-interval=60\n",
            server.url(index)
        ));
    }
    profile.push_str("FINAL,DIRECT\n");
    let runtime = RunningSpike::start_with_profile(profile);
    assert_eq!(runtime.providers().len(), 11);

    server.begin_measurement();
    let started = runtime.start_refresh_task();
    assert_eq!(started.status(), reqwest::StatusCode::ACCEPTED);
    let started: Value = serde_json::from_str(&started.text().unwrap()).unwrap();
    let task_id = started["id"].as_u64().unwrap();

    server.wait_for_requests(10);
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(server.requests.load(Ordering::Relaxed), 10);
    assert_eq!(server.peak.load(Ordering::Relaxed), 10);

    let rows = runtime.compatible_resources();
    assert!(rows.iter().all(|row| row["updating"] == true));
    assert!(
        rows.iter()
            .filter(|row| row["type"] == "ruleset")
            .all(|row| row["ready"] == true)
    );
    let joined = runtime.start_refresh_task();
    assert_eq!(joined.status(), reqwest::StatusCode::ACCEPTED);
    let joined: Value = serde_json::from_str(&joined.text().unwrap()).unwrap();
    assert_eq!(joined["provider_results"].as_array().unwrap().len(), 11);
    assert!(
        joined["provider_results"]
            .as_array()
            .unwrap()
            .iter()
            .all(|item| item["joined"] == true)
    );
    server.release();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let task = runtime.refresh_task(task_id);
        if task["status"] == "succeeded" {
            break;
        }
        assert_eq!(task["status"], "running", "{task}");
        assert!(Instant::now() < deadline, "provider refresh task timed out");
        std::thread::sleep(Duration::from_millis(25));
    }
    assert_eq!(server.requests.load(Ordering::Relaxed), 11);
    assert_eq!(server.peak.load(Ordering::Relaxed), 10);
    assert_eq!(runtime.provider("geoip")["status"], "ready");
    assert_eq!(runtime.provider("asn")["status"], "ready");
    let deadline = Instant::now() + Duration::from_secs(10);
    while runtime.refresh_task(joined["id"].as_u64().unwrap())["status"] == "running" {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        server.requests.load(Ordering::Relaxed),
        11,
        "joined request must not fetch again"
    );

    server.begin_measurement();
    let base_url = runtime.base_url.clone();
    let update = std::thread::spawn(move || {
        let response = reqwest::blocking::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap()
            .post(format!("{base_url}/v1/external_resources/update"))
            .header("X-Key", CONTROL_PASSWORD)
            .header("content-type", "application/json")
            .body("{\"key\":\"all\"}")
            .send()
            .unwrap()
            .error_for_status()
            .unwrap()
            .text()
            .unwrap();
        serde_json::from_str::<Value>(&response).unwrap()
    });
    server.wait_for_requests(10);
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(server.requests.load(Ordering::Relaxed), 10);
    assert_eq!(server.peak.load(Ordering::Relaxed), 10);
    server.release();
    let updated = update.join().unwrap();
    assert_eq!(updated.as_object().unwrap().len(), 11);
    assert!(
        updated
            .as_object()
            .unwrap()
            .values()
            .all(|value| value == "success")
    );
    assert_eq!(server.requests.load(Ordering::Relaxed), 11);
    assert_eq!(server.peak.load(Ordering::Relaxed), 10);
}

#[test]
fn provider_refresh_does_not_block_or_overwrite_group_selection() {
    let _test_guard = lock_provider_refresh_test();
    let server = ProviderServer::start("Node-A");
    server.set_policy_fetch_blocked(true);
    let mut runtime = RunningSpike::start_with_interval(&server, 60);
    server.wait_for_policy_request();
    let refreshing = wait_for_status(
        &runtime,
        |status| status["provider_refresh"]["refreshing"] == true,
        "blocked provider refresh",
    );
    assert_eq!(refreshing["revision"], 1);

    let started = Instant::now();
    let selected = runtime.control_json(&["group", "select", "Ops", "REJECT"]);
    let elapsed = started.elapsed();
    assert_eq!(selected["member"], "REJECT");
    assert!(
        elapsed < Duration::from_secs(1),
        "selection waited for provider I/O: {elapsed:?}"
    );

    server.set_policy_fetch_blocked(false);
    wait_for_member(&mut runtime, &server, "Node-A");
    let groups = runtime.groups();
    assert_eq!(selected_group_member(&groups, "Ops"), Some("REJECT"));
}

#[test]
fn ordinary_reload_activates_stale_rules_before_background_refresh() {
    let _test_guard = lock_provider_refresh_test();
    let server = ProviderServer::start("Node-A");
    let mut runtime = RunningSpike::start_with_interval(&server, 3600);
    wait_for_member(&mut runtime, &server, "Node-A");
    assert_eq!(runtime.matched_policy("blocked.example"), "REJECT");

    runtime.expire_ruleset_cache();
    let previous_requests = server.rules_requests.load(Ordering::Relaxed);
    server.set_rules_fetch_blocked(true);
    let started = Instant::now();
    let reloaded = runtime.reload();
    let elapsed = started.elapsed();
    assert_eq!(reloaded["ok"], true);
    assert!(
        elapsed < Duration::from_secs(1),
        "ordinary reload waited for stale ruleset revalidation: {elapsed:?}"
    );
    assert_eq!(runtime.matched_policy("blocked.example"), "REJECT");

    server.wait_for_rules_request_after(previous_requests);
    let refreshing = wait_for_status(
        &runtime,
        |status| status["provider_refresh"]["refreshing"] == true,
        "background ruleset refresh",
    );
    assert!(refreshing["revision"].as_u64().unwrap() >= 2);
    server.set_rules_fetch_blocked(false);
    wait_for_status(
        &runtime,
        |status| status["provider_refresh"]["successes_total"].as_u64() >= Some(1),
        "background ruleset refresh completion",
    );
}

#[test]
fn reinstalling_a_module_by_url_redownloads_its_remote_resources() {
    let _test_guard = lock_provider_refresh_test();
    let server = ProviderServer::start("Node-A");
    server.response.lock().unwrap().module_body = format!(
        "#!name=Mock module\n[Rule]\nRULE-SET,{},REJECT,update-interval=86400\n\
         [Script]\nmock-script = type=cron,cronexp=\"0 3 * * *\",script-path={}\n",
        server.url("/rules"),
        server.url("/script.js")
    )
    .into_bytes();
    let runtime = RunningSpike::start_with_profile(format!(
        "[General]\nloglevel=error\nhttp-api={CONTROL_PASSWORD}@127.0.0.1:1\n[Rule]\nFINAL,DIRECT\n"
    ));
    let install = || {
        let installed = runtime.compatible_json(
            reqwest::Method::POST,
            "/v1/modules",
            serde_json::json!({"name": "Mock", "url": server.url("/module.sgmodule")}),
        );
        assert_eq!(installed["ok"], true, "{installed}");
    };
    let wait = |counter: &AtomicU64, at_least: u64, what: &str| {
        for _ in 0..240 {
            if counter.load(Ordering::Relaxed) >= at_least {
                return;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        panic!("timed out waiting for {what}");
    };

    install();
    wait(&server.rules_requests, 1, "the first rule set download");
    wait(&server.script_requests, 1, "the script download");
    // A first install downloads while it activates and adds no refresh.
    std::thread::sleep(Duration::from_millis(300));
    let rules = server.rules_requests.load(Ordering::Relaxed);
    let scripts = server.script_requests.load(Ordering::Relaxed);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(server.rules_requests.load(Ordering::Relaxed), rules);
    assert_eq!(server.script_requests.load(Ordering::Relaxed), scripts);

    // Cache timestamps have one-second resolution.
    std::thread::sleep(Duration::from_millis(1100));
    install();
    wait(
        &server.rules_requests,
        rules + 1,
        "the rule set download after reinstall",
    );
    wait(
        &server.script_requests,
        scripts + 1,
        "the script download after reinstall",
    );
}
