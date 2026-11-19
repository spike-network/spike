//! End-to-end contract for authenticated DNS diagnostics and state flushing.

use serde_json::Value;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Output, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const CONTROL_PASSWORD: &str = "control-secret";
const UPSTREAM_SECRET: &str = "upstream-secret";

struct RunningSpike {
    child: Child,
    profile: PathBuf,
    base_url: String,
}

impl RunningSpike {
    fn start() -> Self {
        let listeners: Vec<_> = (0..2)
            .map(|_| TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap())
            .collect();
        let ports: Vec<_> = listeners
            .iter()
            .map(|listener| listener.local_addr().unwrap().port())
            .collect();
        drop(listeners);

        let profile = std::env::temp_dir().join(format!(
            "spike-dns-cli-{}-{}.conf",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::write(
            &profile,
            format!(
                "[General]\nloglevel = error\nhttp-api = {CONTROL_PASSWORD}@127.0.0.1:1\n\
                 hijack-dns = 127.0.0.1:0\n\
                 dns-server = 192.0.2.53\n\
                 encrypted-dns-server = https://dns-user:{UPSTREAM_SECRET}@192.0.2.53/dns-query\n\
                 [Host]\ncached.test = 203.0.113.7\n\
                 [Rule]\nFINAL,DIRECT\n"
            ),
        )
        .unwrap();

        let mixed_address = SocketAddr::from((Ipv4Addr::LOCALHOST, ports[0]));
        let api_address = SocketAddr::from((Ipv4Addr::LOCALHOST, ports[1]));
        let child = spike_command()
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
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut runtime = Self {
            child,
            profile,
            base_url: format!("http://{api_address}"),
        };
        for _ in 0..200 {
            if TcpStream::connect(api_address).is_ok() {
                return runtime;
            }
            if let Some(status) = runtime.child.try_wait().unwrap() {
                panic!("Spike exited before control API startup: {status}");
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        panic!("Spike control API on {api_address} did not become ready");
    }
}

impl Drop for RunningSpike {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.profile);
    }
}

fn dns_command(base_url: &str, args: &[&str], authenticated: bool) -> Output {
    let mut command_args = vec!["dns"];
    command_args.extend_from_slice(args);
    command_args.extend_from_slice(&["--url", base_url]);
    if authenticated {
        command_args.extend_from_slice(&["--bearer", CONTROL_PASSWORD]);
    }
    spike_command().args(command_args).output().unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn query_json(runtime: &RunningSpike, name: &str, client_mode: bool) -> Value {
    let mut args = vec!["query", name, "--json"];
    if client_mode {
        args.push("--client");
    }
    let output = dns_command(&runtime.base_url, &args, true);
    assert!(output.status.success(), "{}", stderr(&output));
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(!text.contains(CONTROL_PASSWORD));
    assert!(!text.contains(UPSTREAM_SECRET));
    assert!(!text.contains("192.0.2.53"));
    serde_json::from_str(&text).unwrap()
}

#[test]
fn dns_query_and_flush_cover_cache_fake_ip_auth_and_safe_diagnostics() {
    let runtime = RunningSpike::start();

    let first = query_json(&runtime, "CACHED.TEST.", false);
    assert_eq!(first["schema_version"], 1);
    assert_eq!(first["revision"], 1);
    assert_eq!(first["name"], "cached.test");
    assert_eq!(first["qtype"], "ALL");
    assert_eq!(first["mode"], "real");
    assert_eq!(first["source"], "static-host");
    assert_eq!(first["cached"], false);
    assert_eq!(first["addresses"], serde_json::json!(["203.0.113.7"]));
    assert!(first["steps"].as_array().unwrap().iter().all(|step| {
        step.as_object()
            .unwrap()
            .keys()
            .all(|key| matches!(key.as_str(), "stage" | "status" | "latency_ms"))
    }));

    let cached = query_json(&runtime, "cached.test", false);
    assert_eq!(cached["source"], "cache");
    assert_eq!(cached["cached"], true);

    let lookup = dns_command(
        &runtime.base_url,
        &["lookup", "cached.test", "--json"],
        true,
    );
    assert!(lookup.status.success(), "{}", stderr(&lookup));
    let lookup: Value = serde_json::from_slice(&lookup.stdout).unwrap();
    assert_eq!(lookup["source"], "cache");
    assert!(lookup.get("steps").is_none());

    let trace = dns_command(&runtime.base_url, &["trace", "cached.test", "--json"], true);
    assert!(trace.status.success(), "{}", stderr(&trace));
    let trace: Value = serde_json::from_slice(&trace.stdout).unwrap();
    assert!(
        trace["steps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|step| { step["stage"] == "cache" && step["status"] == "hit" })
    );

    let fake = query_json(&runtime, "fake.example.test", true);
    assert_eq!(fake["source"], "fake-ip");
    assert_eq!(fake["mode"], "client");
    let fake_address: IpAddr = fake["addresses"][0].as_str().unwrap().parse().unwrap();
    let IpAddr::V4(fake_address) = fake_address else {
        panic!("fake-IP answer was not IPv4");
    };
    assert_eq!(fake_address.octets()[0], 198);
    assert!(matches!(fake_address.octets()[1], 18 | 19));

    let no_aaaa = dns_command(
        &runtime.base_url,
        &[
            "query",
            "fake.example.test",
            "--type",
            "AAAA",
            "--client",
            "--json",
        ],
        true,
    );
    assert_eq!(no_aaaa.status.code(), Some(1), "{}", stderr(&no_aaaa));
    let no_aaaa: Value = serde_json::from_slice(&no_aaaa.stdout).unwrap();
    assert_eq!(no_aaaa["ok"], false);
    assert_eq!(no_aaaa["qtype"], "AAAA");
    assert_eq!(no_aaaa["addresses"], serde_json::json!([]));
    assert_eq!(no_aaaa["steps"][0]["status"], "aaaa-suppressed");

    let flushed = dns_command(&runtime.base_url, &["flush", "--json"], true);
    assert!(flushed.status.success(), "{}", stderr(&flushed));
    let flushed_text = String::from_utf8(flushed.stdout).unwrap();
    assert!(!flushed_text.contains(CONTROL_PASSWORD));
    assert!(!flushed_text.contains(UPSTREAM_SECRET));
    let flushed: Value = serde_json::from_str(&flushed_text).unwrap();
    assert_eq!(flushed["schema_version"], 1);
    assert_eq!(flushed["ok"], true);
    assert_eq!(flushed["revision"], 1);
    assert!(flushed["cache_entries_removed"].as_u64().unwrap() >= 1);
    assert_eq!(flushed["fake_ip_entries_removed"], 1);
    assert_eq!(flushed["real_ip_mappings_removed"], 0);

    let after_flush = query_json(&runtime, "cached.test", false);
    assert_eq!(after_flush["source"], "static-host");
    assert_eq!(after_flush["cached"], false);
    let established = query_json(&runtime, "cached.test", false);
    assert_eq!(established["cached"], true);

    let unauthorized = dns_command(&runtime.base_url, &["flush", "--json"], false);
    assert_eq!(
        unauthorized.status.code(),
        Some(4),
        "{}",
        stderr(&unauthorized)
    );
    assert!(!stderr(&unauthorized).contains(CONTROL_PASSWORD));
    assert!(!stderr(&unauthorized).contains(UPSTREAM_SECRET));
    let still_cached = query_json(&runtime, "cached.test", false);
    assert_eq!(still_cached["source"], "cache");
    assert_eq!(still_cached["cached"], true);

    let text = dns_command(&runtime.base_url, &["query", "cached.test"], true);
    assert!(text.status.success(), "{}", stderr(&text));
    let text = String::from_utf8(text.stdout).unwrap();
    assert!(text.contains("source: cache\n"), "{text}");
    assert!(
        text.contains("step: cache  status=hit  latency_ms="),
        "{text}"
    );
    assert!(!text.contains(CONTROL_PASSWORD));
    assert!(!text.contains(UPSTREAM_SECRET));
    assert!(!text.contains("192.0.2.53"));

    let text_flush = dns_command(&runtime.base_url, &["flush"], true);
    assert!(text_flush.status.success(), "{}", stderr(&text_flush));
    let text_flush = String::from_utf8(text_flush.stdout).unwrap();
    assert!(text_flush.contains("flush: ok\n"), "{text_flush}");
    assert!(
        text_flush.contains("cache_entries_removed:"),
        "{text_flush}"
    );
    assert!(
        text_flush.contains("fake_ip_entries_removed:"),
        "{text_flush}"
    );
    assert!(
        text_flush.contains("real_ip_mappings_removed:"),
        "{text_flush}"
    );
}

/// Spike command with cache and state redirected to a private per-process
/// directory, so tests never read or write the developer's real directories.
fn spike_command() -> std::process::Command {
    let root = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("xdg-{}", std::process::id()));
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_spike"));
    command
        .env("XDG_CACHE_HOME", root.join("cache"))
        .env("XDG_STATE_HOME", root.join("state"));
    command
}
