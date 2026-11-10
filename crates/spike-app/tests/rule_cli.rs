//! End-to-end contract for versioned, read-only runtime route explanations.

use serde_json::Value;
use spike_control_client::{ControlApiClient, ControlAuth};
use spike_control_types::ControlRuleUsage;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const CONTROL_PASSWORD: &str = "control-secret";
static NEXT_ROOT_ID: AtomicU64 = AtomicU64::new(0);
static CORE_INSTANCE_LOCK: Mutex<()> = Mutex::new(());

struct RunningSpike {
    _instance_guard: MutexGuard<'static, ()>,
    child: Child,
    profile: PathBuf,
    writable_root: PathBuf,
    base_url: String,
    mixed_address: SocketAddr,
}

impl RunningSpike {
    fn start() -> Self {
        let instance_guard = CORE_INSTANCE_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let listeners: Vec<_> = (0..2)
            .map(|_| TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap())
            .collect();
        let ports: Vec<_> = listeners
            .iter()
            .map(|listener| listener.local_addr().unwrap().port())
            .collect();
        drop(listeners);

        let unique = format!(
            "{}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            NEXT_ROOT_ID.fetch_add(1, Ordering::Relaxed)
        );
        let profile = std::env::temp_dir().join(format!("spike-rule-cli-{unique}.conf"));
        let writable_root = std::env::temp_dir().join(format!("spike-rule-cli-{unique}"));
        let cache = writable_root.join("cache");
        let state = writable_root.join("state");
        let runtime = writable_root.join("runtime");
        std::fs::create_dir_all(&writable_root).unwrap();
        let startup_log = writable_root.join("startup.log");
        let stderr_file = std::fs::File::create(&startup_log).unwrap();
        std::fs::write(
            &profile,
            format!(
                "[General]\nloglevel = error\nhttp-api = {CONTROL_PASSWORD}@127.0.0.1:1\n\
                 [Proxy]\nExit = http, 127.0.0.1, 8080, underlying-proxy=Foundation\n\
                 Foundation = socks5, 127.0.0.1, 1080\n\
                 [Proxy Group]\nNested = select, Exit\n\
                 [Rule]\nSRC-IP,192.0.2.0/24,Nested\n\
                 DOMAIN,rejected.test,REJECT\n\
                 DOMAIN,direct.test,DIRECT\n\
                 DOMAIN,127.0.0.1,REJECT\n\
                 DOMAIN,alternate.test,REJECT,extended-matching\n\
                 MAC-ADDRESS,02:00:00:00:00:10,REJECT\n\
                 DEVICE-NAME,Gateway*,REJECT\n"
            ),
        )
        .unwrap();

        let mixed_address = SocketAddr::from((Ipv4Addr::LOCALHOST, ports[0]));
        let api_address = SocketAddr::from((Ipv4Addr::LOCALHOST, ports[1]));
        let child = Command::new(env!("CARGO_BIN_EXE_spike"))
            .args([
                "run",
                "--file",
                profile.to_str().unwrap(),
                "--listen",
                "127.0.0.1",
                "--mixed-port",
                &mixed_address.port().to_string(),
                "--api-port",
                &api_address.port().to_string(),
                "--cache-dir",
                cache.to_str().unwrap(),
                "--state-dir",
                state.to_str().unwrap(),
                "--runtime-dir",
                runtime.to_str().unwrap(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr_file))
            .spawn()
            .unwrap();
        let mut running = Self {
            _instance_guard: instance_guard,
            child,
            profile,
            writable_root,
            base_url: format!("http://{api_address}"),
            mixed_address,
        };
        for _ in 0..1200 {
            if TcpStream::connect(api_address).is_ok() {
                return running;
            }
            if let Some(status) = running.child.try_wait().unwrap() {
                let log = std::fs::read_to_string(&startup_log).unwrap_or_default();
                panic!("Spike exited before control API startup: {status}: {log}");
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        let log = std::fs::read_to_string(&startup_log).unwrap_or_default();
        panic!("Spike control API on {api_address} did not become ready: {log}");
    }

    fn rule(&self, args: &[&str], authenticated: bool) -> Output {
        let mut command_args = vec!["rule"];
        command_args.extend_from_slice(args);
        command_args.extend_from_slice(&["--url", self.base_url.as_str()]);
        if authenticated {
            command_args.extend_from_slice(&["--bearer", CONTROL_PASSWORD]);
        }
        Command::new(env!("CARGO_BIN_EXE_spike"))
            .args(command_args)
            .output()
            .unwrap()
    }

    fn http(&self, args: &[&str]) -> Output {
        let mut command_args = vec!["http", "probe"];
        command_args.extend_from_slice(args);
        command_args.extend_from_slice(&[
            "--url",
            self.base_url.as_str(),
            "--bearer",
            CONTROL_PASSWORD,
        ]);
        Command::new(env!("CARGO_BIN_EXE_spike"))
            .args(command_args)
            .output()
            .unwrap()
    }

    fn rule_usage(&self, unused: bool) -> Value {
        let mut args = vec!["dump", "rule-usage", "--json"];
        if unused {
            args.push("--unused");
        }
        args.extend_from_slice(&["--url", &self.base_url, "--bearer", CONTROL_PASSWORD]);
        let output = Command::new(env!("CARGO_BIN_EXE_spike"))
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", stderr(&output));
        serde_json::from_slice(&output.stdout).unwrap()
    }
}

impl Drop for RunningSpike {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.profile);
        let _ = std::fs::remove_dir_all(&self.writable_root);
    }
}

#[test]
fn routed_nat_type_test_uses_live_temporary_protocol_rule() {
    let runtime = RunningSpike::start();
    let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    server
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let port = server.local_addr().unwrap().port();
    let reply = std::thread::spawn(move || {
        let mut buffer = [0u8; 512];
        let (length, peer) = server.recv_from(&mut buffer).unwrap();
        assert_eq!(length, 20);
        let mut response = Vec::from(0x0101u16.to_be_bytes());
        response.extend_from_slice(&12u16.to_be_bytes());
        response.extend_from_slice(&buffer[4..20]);
        response.extend_from_slice(&0x0020u16.to_be_bytes());
        response.extend_from_slice(&8u16.to_be_bytes());
        response.extend_from_slice(&[0, 1]);
        response.extend_from_slice(&(peer.port() ^ 0x2112).to_be_bytes());
        let std::net::IpAddr::V4(ip) = peer.ip() else {
            panic!("expected IPv4 peer");
        };
        for (byte, key) in ip.octets().into_iter().zip([0x21, 0x12, 0xa4, 0x42]) {
            response.push(byte ^ key);
        }
        server.send_to(&response, peer).unwrap();
    });

    let added = runtime.rule(&["temp", "add", "PROTOCOL,STUN,DIRECT"], true);
    assert!(added.status.success(), "{}", stderr(&added));
    let output = Command::new(env!("CARGO_BIN_EXE_spike"))
        .args([
            "test",
            "nat-type",
            "--server",
            &format!("127.0.0.1:{port}"),
            "--url",
            &runtime.base_url,
            "--bearer",
            CONTROL_PASSWORD,
            "--json",
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", stderr(&output));
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["policy"], "DIRECT");
    assert_eq!(result["matched_rule"], "TEMP-PROTOCOL#1");
    assert_eq!(result["nat_type"], "unknown");
    assert_eq!(result["rfc5780_supported"], false);
    assert!(
        result["mapped_address"]
            .as_str()
            .unwrap()
            .starts_with("127.0.0.1:")
    );
    reply.join().unwrap();
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn connect_response(runtime: &RunningSpike, target_port: u16) -> String {
    let mut stream = TcpStream::connect(runtime.mixed_address).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    write!(
        stream,
        "CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\n\r\n"
    )
    .unwrap();
    let mut response = [0u8; 512];
    let size = stream.read(&mut response).unwrap_or(0);
    String::from_utf8_lossy(&response[..size]).into_owned()
}

#[test]
fn http_probe_uses_explicit_policy_and_active_temporary_rule() {
    let runtime = RunningSpike::start();
    let origin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target = format!(
        "http://127.0.0.1:{}/check?x=1",
        origin.local_addr().unwrap().port()
    );
    let server = std::thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = origin.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut request = Vec::new();
            loop {
                let mut chunk = [0; 512];
                let count = stream.read(&mut chunk).unwrap();
                assert!(count > 0);
                request.extend_from_slice(&chunk[..count]);
                if request.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            let request = String::from_utf8(request).unwrap();
            assert!(request.starts_with("HEAD /check?x=1 HTTP/1.1\r\n"));
            assert!(request.contains("\r\nUser-Agent: Spike/"));
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\nX-Probe: yes\r\nConnection: close\r\n\r\n")
                .unwrap();
        }
    });

    let explicit = runtime.http(&[&target, "--policy", "DIRECT", "--json"]);
    assert!(explicit.status.success(), "{}", stderr(&explicit));
    let explicit: Value = serde_json::from_slice(&explicit.stdout).unwrap();
    assert_eq!(explicit["status"], 204);
    assert_eq!(explicit["policy"], "DIRECT");
    assert!(explicit["matched_rule"].is_null());
    assert!(explicit["latency_ms"].as_u64().unwrap() >= 1);
    assert!(
        explicit["headers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|header| { header[0] == "X-Probe" && header[1] == "yes" })
    );

    let rejected = runtime.http(&[&target, "--json"]);
    assert_eq!(rejected.status.code(), Some(1), "{}", stderr(&rejected));
    let rejected: Value = serde_json::from_slice(&rejected.stdout).unwrap();
    assert_eq!(rejected["ok"], false);
    assert_eq!(rejected["policy"], "REJECT");
    assert_eq!(rejected["matched_rule"]["kind"], "DOMAIN");
    assert!(rejected["error"].is_string());
    assert!(rejected["status"].is_null());

    let added = runtime.rule(&["temp", "add", "DOMAIN,127.0.0.1,DIRECT"], true);
    assert!(added.status.success(), "{}", stderr(&added));
    let routed = runtime.http(&[&target, "--json"]);
    assert!(routed.status.success(), "{}", stderr(&routed));
    let routed: Value = serde_json::from_slice(&routed.stdout).unwrap();
    assert_eq!(routed["status"], 204);
    assert_eq!(routed["policy"], "DIRECT");
    assert_eq!(routed["matched_rule"]["kind"], "TEMP-DOMAIN");
    assert!(routed["matched_rule"]["temporary_rule_id"].is_number());
    server.join().unwrap();
}

#[test]
fn rule_match_explains_context_groups_underlying_builtins_and_auth() {
    let runtime = RunningSpike::start();

    let proxied = runtime.rule(
        &[
            "match",
            "service.test",
            "--source",
            "192.0.2.10",
            "--source-port",
            "51000",
            "--protocol",
            "https",
            "--json",
        ],
        true,
    );
    assert!(proxied.status.success(), "{}", stderr(&proxied));
    let proxied: Value = serde_json::from_slice(&proxied.stdout).unwrap();
    assert_eq!(proxied["schema_version"], 2);
    assert_eq!(proxied["ok"], true);
    assert_eq!(proxied["revision"], 1);
    assert_eq!(proxied["context"]["host"], "service.test");
    assert_eq!(proxied["context"]["protocol"], "HTTPS");
    assert_eq!(proxied["context"]["source_ip"], "192.0.2.10");
    assert_eq!(proxied["context"]["source_port"], 51000);
    assert_eq!(proxied["matched_rule"]["id"], "SRC-IP#0");
    assert_eq!(proxied["matched_rule"]["value"], "192.0.2.0/24");
    assert_eq!(proxied["rule_policy"], "Nested");
    assert_eq!(
        proxied["resolution"]["policy_chain"],
        serde_json::json!(["Nested", "Exit", "Foundation"])
    );
    assert_eq!(
        proxied["resolution"]["underlying_chain"],
        serde_json::json!(["Foundation"])
    );
    assert_eq!(proxied["resolution"]["groups"][0]["selected"], "Exit");
    assert_eq!(proxied["resolution"]["final_node"], "Exit");
    assert_eq!(proxied["resolution"]["outbound_type"], "http");

    let explained = runtime.rule(
        &[
            "explain",
            "service.test",
            "--process-name",
            "curl",
            "--process-path",
            "/usr/bin/curl",
            "--process-cgroup",
            "/user.slice",
            "--json",
        ],
        true,
    );
    assert!(explained.status.success(), "{}", stderr(&explained));
    let explained: Value = serde_json::from_slice(&explained.stdout).unwrap();
    assert_eq!(explained["context"]["process_name"], "curl");
    assert_eq!(explained["context"]["process_path"], "/usr/bin/curl");
    assert_eq!(explained["context"]["process_cgroup"], "/user.slice");

    let url_target = runtime.rule(
        &[
            "match",
            "https://service.test:8443/path?q=1",
            "source-address=192.0.2.10",
            "process-path=/usr/bin/curl",
            "port=9443",
            "--json",
        ],
        true,
    );
    assert!(url_target.status.success(), "{}", stderr(&url_target));
    let url_target: Value = serde_json::from_slice(&url_target.stdout).unwrap();
    assert_eq!(url_target["context"]["host"], "service.test");
    assert_eq!(url_target["context"]["port"], 9443);
    assert_eq!(url_target["context"]["protocol"], "HTTPS");
    assert_eq!(
        url_target["context"]["url"],
        "https://service.test:8443/path?q=1"
    );
    assert_eq!(url_target["context"]["source_ip"], "192.0.2.10");
    assert_eq!(url_target["context"]["process_path"], "/usr/bin/curl");
    assert_eq!(url_target["matched_rule"]["id"], "SRC-IP#0");

    let default_url = runtime.rule(&["match", "https://service.test/path", "--json"], true);
    assert!(default_url.status.success(), "{}", stderr(&default_url));
    let default_url: Value = serde_json::from_slice(&default_url.stdout).unwrap();
    assert_eq!(default_url["context"]["port"], 443);
    assert_eq!(default_url["context"]["protocol"], "HTTPS");

    let explicit_port = runtime.rule(
        &[
            "match",
            "http://service.test/path",
            "--port",
            "8081",
            "--json",
        ],
        true,
    );
    assert!(explicit_port.status.success(), "{}", stderr(&explicit_port));
    let explicit_port: Value = serde_json::from_slice(&explicit_port.stdout).unwrap();
    assert_eq!(explicit_port["context"]["port"], 8081);
    assert_eq!(explicit_port["context"]["protocol"], "HTTP");

    let positional_port = runtime.rule(
        &["match", "https://service.test/path", "8080", "--json"],
        true,
    );
    assert!(
        positional_port.status.success(),
        "{}",
        stderr(&positional_port)
    );
    let positional_port: Value = serde_json::from_slice(&positional_port.stdout).unwrap();
    assert_eq!(positional_port["context"]["port"], 8080);

    let by_sni = runtime.rule(
        &["match", "service.test", "sni=alternate.test", "--json"],
        true,
    );
    assert!(by_sni.status.success(), "{}", stderr(&by_sni));
    let by_sni: Value = serde_json::from_slice(&by_sni.stdout).unwrap();
    assert_eq!(by_sni["matched_rule"]["id"], "DOMAIN#4");
    assert_eq!(by_sni["context"]["tls_sni"], "alternate.test");

    let by_host = runtime.rule(
        &[
            "match",
            "service.test",
            "http-host=alternate.test",
            "--json",
        ],
        true,
    );
    assert!(by_host.status.success(), "{}", stderr(&by_host));
    let by_host: Value = serde_json::from_slice(&by_host.stdout).unwrap();
    assert_eq!(by_host["matched_rule"]["id"], "DOMAIN#4");
    assert_eq!(by_host["context"]["http_host"], "alternate.test");

    let by_mac = runtime.rule(
        &[
            "match",
            "service.test",
            "client-mac=02:00:00:00:00:10",
            "--json",
        ],
        true,
    );
    assert!(by_mac.status.success(), "{}", stderr(&by_mac));
    let by_mac: Value = serde_json::from_slice(&by_mac.stdout).unwrap();
    assert_eq!(by_mac["matched_rule"]["id"], "MAC-ADDRESS#5");
    assert_eq!(by_mac["context"]["source_mac"], "02:00:00:00:00:10");

    let by_device = runtime.rule(
        &[
            "match",
            "service.test",
            "device-name=Gateway Client",
            "--json",
        ],
        true,
    );
    assert!(by_device.status.success(), "{}", stderr(&by_device));
    let by_device: Value = serde_json::from_slice(&by_device.stdout).unwrap();
    assert_eq!(by_device["matched_rule"]["id"], "DEVICE-NAME#6");
    assert_eq!(by_device["context"]["source_device"], "Gateway Client");

    let unsupported = runtime.rule(&["match", "service.test", "is-local=on"], true);
    assert!(!unsupported.status.success());
    assert!(stderr(&unsupported).contains("unsupported route context override: is-local"));

    let rejected = runtime.rule(&["match", "rejected.test", "--json"], true);
    assert!(rejected.status.success(), "{}", stderr(&rejected));
    let rejected: Value = serde_json::from_slice(&rejected.stdout).unwrap();
    assert_eq!(rejected["matched_rule"]["id"], "DOMAIN#1");
    assert_eq!(rejected["resolution"]["builtin_action"], "reject");

    let unmatched = runtime.rule(&["match", "unmatched.test", "--json"], true);
    assert!(unmatched.status.success(), "{}", stderr(&unmatched));
    let unmatched: Value = serde_json::from_slice(&unmatched.stdout).unwrap();
    assert_eq!(unmatched["matched_rule"]["id"], "DEFAULT");
    assert_eq!(unmatched["rule_policy"], "DIRECT");
    assert_eq!(unmatched["resolution"]["builtin_action"], "direct");

    let direct = runtime.rule(&["match", "direct.test", "--json"], true);
    assert!(direct.status.success(), "{}", stderr(&direct));
    let direct: Value = serde_json::from_slice(&direct.stdout).unwrap();
    assert_eq!(direct["matched_rule"]["id"], "DOMAIN#2");
    assert_eq!(direct["rule_policy"], "DIRECT");
    assert_eq!(direct["resolution"]["builtin_action"], "direct");

    let text = runtime.rule(&["match", "rejected.test"], true);
    assert!(text.status.success(), "{}", stderr(&text));
    let text = String::from_utf8(text.stdout).unwrap();
    assert!(text.contains("rule: DOMAIN#1 (rejected.test) -> REJECT"));
    assert!(text.contains("action: reject"));

    let unauthorized = runtime.rule(&["match", "unmatched.test", "--json"], false);
    assert_eq!(
        unauthorized.status.code(),
        Some(4),
        "{}",
        stderr(&unauthorized)
    );
}

#[test]
fn temporary_rule_cli_changes_live_route_and_survives_reload() {
    let runtime = RunningSpike::start();
    let add = runtime.rule(
        &["temp", "add", "DOMAIN,rejected.test,DIRECT", "--json"],
        true,
    );
    assert!(add.status.success(), "{}", stderr(&add));
    let added: Value = serde_json::from_slice(&add.stdout).unwrap();
    assert_eq!(added["rules"][0]["id"], 1);

    let performance = Command::new(env!("CARGO_BIN_EXE_spike"))
        .args([
            "dump",
            "performance",
            "--json",
            "--url",
            &runtime.base_url,
            "--bearer",
            CONTROL_PASSWORD,
        ])
        .output()
        .unwrap();
    assert!(performance.status.success(), "{}", stderr(&performance));
    let performance: Value = serde_json::from_slice(&performance.stdout).unwrap();
    assert_eq!(performance["temporary_rule_entries"], 1);
    assert!(
        performance["resident_bytes"]
            .as_u64()
            .is_some_and(|bytes| bytes > 0)
    );
    assert!(
        performance["physical_footprint_bytes"]
            .as_u64()
            .is_some_and(|bytes| bytes > 0)
    );

    let matched = runtime.rule(&["match", "rejected.test", "--json"], true);
    assert!(matched.status.success(), "{}", stderr(&matched));
    let matched: Value = serde_json::from_slice(&matched.stdout).unwrap();
    assert_eq!(matched["matched_rule"]["id"], "TEMP-DOMAIN#1");
    assert_eq!(matched["matched_rule"]["temporary_rule_id"], 1);
    assert_eq!(matched["rule_policy"], "DIRECT");

    let reload = Command::new(env!("CARGO_BIN_EXE_spike"))
        .args([
            "reload",
            "--url",
            &runtime.base_url,
            "--bearer",
            CONTROL_PASSWORD,
        ])
        .output()
        .unwrap();
    assert!(reload.status.success(), "{}", stderr(&reload));
    let matched = runtime.rule(&["match", "rejected.test", "--json"], true);
    assert!(matched.status.success(), "{}", stderr(&matched));
    let matched: Value = serde_json::from_slice(&matched.stdout).unwrap();
    assert_eq!(matched["matched_rule"]["id"], "TEMP-DOMAIN#1");

    let remove = runtime.rule(&["temp", "remove", "1", "--json"], true);
    assert!(remove.status.success(), "{}", stderr(&remove));
    let matched = runtime.rule(&["match", "rejected.test", "--json"], true);
    assert!(matched.status.success(), "{}", stderr(&matched));
    let matched: Value = serde_json::from_slice(&matched.stdout).unwrap();
    assert_eq!(matched["matched_rule"]["id"], "DOMAIN#1");

    let invalid = runtime.rule(&["temp", "add", "DOMAIN,rejected.test,UnknownPolicy"], true);
    assert!(!invalid.status.success());
    let listed = runtime.rule(&["temp", "list", "--json"], true);
    assert!(listed.status.success(), "{}", stderr(&listed));
    let listed: Value = serde_json::from_slice(&listed.stdout).unwrap();
    assert_eq!(listed["rules"].as_array().unwrap().len(), 0);

    let add = runtime.rule(
        &["temp", "add", "DOMAIN,unmatched.test,REJECT", "--json"],
        true,
    );
    assert!(add.status.success(), "{}", stderr(&add));
    let added: Value = serde_json::from_slice(&add.stdout).unwrap();
    assert_eq!(added["rules"][0]["id"], 2);
    let modify = runtime.rule(
        &[
            "temp",
            "modify",
            "2",
            "DOMAIN,rejected.test,DIRECT",
            "--json",
        ],
        true,
    );
    assert!(modify.status.success(), "{}", stderr(&modify));
    let modified: Value = serde_json::from_slice(&modify.stdout).unwrap();
    assert_eq!(modified["rules"][0]["rule"], "DOMAIN,rejected.test,DIRECT");
    let clear = runtime.rule(&["temp", "clear", "--json"], true);
    assert!(clear.status.success(), "{}", stderr(&clear));
    let cleared: Value = serde_json::from_slice(&clear.stdout).unwrap();
    assert_eq!(cleared["rules"].as_array().unwrap().len(), 0);
}

#[test]
fn temporary_rule_controls_real_mixed_proxy_connections() {
    let runtime = RunningSpike::start();
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = target.local_addr().unwrap().port();
    let rule = runtime.rule(&["match", "127.0.0.1", "--json"], true);
    assert!(rule.status.success(), "{}", stderr(&rule));
    let before = runtime.rule_usage(false);
    assert_eq!(before["rules"][3]["id"], "DOMAIN#3");
    assert_eq!(before["rules"][3]["hits"], 0);
    let client = ControlApiClient::new(
        &runtime.base_url,
        Some(ControlAuth::bearer(CONTROL_PASSWORD)),
        Duration::from_secs(2),
    )
    .unwrap();
    let page: ControlRuleUsage = client.get_json("rules/usage?offset=1&limit=1").unwrap();
    assert_eq!(page.offset, 1);
    assert_eq!(page.total, before["rules"].as_array().unwrap().len());
    assert_eq!(page.rules.len(), 1);
    assert_eq!(page.rules[0].id, "DOMAIN#1");
    assert!(!connect_response(&runtime, port).starts_with("HTTP/1.1 200"));
    let after_reject = runtime.rule_usage(false);
    assert_eq!(after_reject["rules"][3]["hits"], 1);

    let add = runtime.rule(&["temp", "add", "DOMAIN,127.0.0.1,DIRECT"], true);
    assert!(add.status.success(), "{}", stderr(&add));
    let response = connect_response(&runtime, port);
    assert!(response.starts_with("HTTP/1.1 200"), "{response:?}");
    let after_direct = runtime.rule_usage(false);
    assert_eq!(after_direct["rules"][0]["id"], "TEMP-DOMAIN#1");
    assert_eq!(after_direct["rules"][0]["hits"], 1);
    assert_eq!(after_direct["rules"][4]["hits"], 1);
    let usage = Command::new(env!("CARGO_BIN_EXE_spike"))
        .args(["dump", "policy-usage", "--json", "--url", &runtime.base_url])
        .args(["--bearer", CONTROL_PASSWORD])
        .output()
        .unwrap();
    assert!(usage.status.success(), "{}", stderr(&usage));
    let usage: Value = serde_json::from_slice(&usage.stdout).unwrap();
    let labels: Vec<_> = usage["policies"]
        .as_array()
        .unwrap()
        .iter()
        .map(|policy| policy["label"].as_str().unwrap())
        .collect();
    assert!(labels.contains(&"DIRECT"), "{usage}");
    assert!(labels.contains(&"REJECT"), "{usage}");
    assert!(
        runtime.rule_usage(true)["rules"]
            .as_array()
            .unwrap()
            .iter()
            .all(|rule| rule["hits"] == 0)
    );
}

#[test]
fn virtual_ip_cli_reports_absent_mapping_without_allocating_one() {
    let runtime = RunningSpike::start();
    let lookup = Command::new(env!("CARGO_BIN_EXE_spike"))
        .args([
            "dump",
            "virtual-ip",
            "Missing.Example.Test.",
            "--json",
            "--url",
            &runtime.base_url,
            "--bearer",
            CONTROL_PASSWORD,
        ])
        .output()
        .unwrap();
    assert!(lookup.status.success(), "{}", stderr(&lookup));
    let result: Value = serde_json::from_slice(&lookup.stdout).unwrap();
    assert_eq!(result["schema_version"], 1);
    assert_eq!(result["revision"], 1);
    assert_eq!(result["query"], "missing.example.test");
    assert_eq!(result["enabled"], false);
    assert!(result["entries"].as_array().unwrap().is_empty());

    let ip_lookup = Command::new(env!("CARGO_BIN_EXE_spike"))
        .args([
            "dump",
            "virtual-ip",
            "127.0.0.1",
            "--json",
            "--url",
            &runtime.base_url,
            "--bearer",
            CONTROL_PASSWORD,
        ])
        .output()
        .unwrap();
    assert!(ip_lookup.status.success(), "{}", stderr(&ip_lookup));
    let ip_result: Value = serde_json::from_slice(&ip_lookup.stdout).unwrap();
    assert_eq!(ip_result["query"], "127.0.0.1");
    assert!(ip_result["entries"].as_array().unwrap().is_empty());

    let invalid = Command::new(env!("CARGO_BIN_EXE_spike"))
        .args([
            "dump",
            "virtual-ip",
            "bad name",
            "--url",
            &runtime.base_url,
            "--bearer",
            CONTROL_PASSWORD,
        ])
        .output()
        .unwrap();
    assert!(!invalid.status.success());
    assert!(stderr(&invalid).contains("unsupported characters"));
}

#[test]
fn geoip_command_uses_the_running_cores_database() {
    let runtime = RunningSpike::start();
    let output = Command::new(env!("CARGO_BIN_EXE_spike"))
        .args([
            "geoip",
            "127.0.0.1",
            "--json",
            "--url",
            &runtime.base_url,
            "--bearer",
            CONTROL_PASSWORD,
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", stderr(&output));
    let lookup: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(lookup["ok"], true);
    assert_eq!(lookup["ip"], "127.0.0.1");
    assert_eq!(lookup["country_code"], Value::Null);

    let version = Command::new(env!("CARGO_BIN_EXE_spike"))
        .args([
            "version",
            "--json",
            "--url",
            &runtime.base_url,
            "--bearer",
            CONTROL_PASSWORD,
        ])
        .output()
        .unwrap();
    assert!(version.status.success(), "{}", stderr(&version));
    let version: Value = serde_json::from_slice(&version.stdout).unwrap();
    assert_eq!(version["core_version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(version["controller_api_version"], 1);
    assert_eq!(version["platform_os"], std::env::consts::OS);
}
