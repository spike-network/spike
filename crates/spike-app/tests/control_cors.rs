//! CORS contract for the browser-direct (Zashboard-style) control API.
//!
//! spike-web connects to the control API straight from page scripts with an
//! `Authorization` header, so every response (success, 401, 404, SSE) must
//! carry `Access-Control-Allow-Origin: *` and OPTIONS preflights must pass
//! without credentials. These tests pin the layer order: the CORS layer
//! lives outside `control_guard`, so an unauthenticated preflight gets a 200
//! instead of a 401.

use axum::http::header::HeaderValue;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const CONTROL_PASSWORD: &str = "control-secret";
const TEST_ORIGIN: &str = "http://127.0.0.1:5173";

struct RunningSpike {
    child: Child,
    command: Command,
    root: PathBuf,
    base_url: String,
    mixed_address: SocketAddr,
}

impl RunningSpike {
    fn start() -> Self {
        Self::start_with_password(Some(CONTROL_PASSWORD))
    }

    fn start_with_password(password: Option<&str>) -> Self {
        Self::start_with_cache(password, None)
    }

    fn start_with_cache(password: Option<&str>, cache: Option<&Path>) -> Self {
        spike_core::runtime::ensure_rustls_provider();
        let listeners: Vec<_> = (0..2)
            .map(|_| TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap())
            .collect();
        let ports: Vec<_> = listeners
            .iter()
            .map(|listener| listener.local_addr().unwrap().port())
            .collect();
        drop(listeners);

        // Dedicated directory: spike watches the profile's parent for
        // changes, and a shared temp dir picks up unrelated *.conf
        // writes from other test binaries.
        let root = std::env::temp_dir().join(format!(
            "control-cors-{}-{:032x}",
            std::process::id(),
            rand::random::<u128>()
        ));
        std::fs::create_dir(&root).unwrap();
        let profile = root.join("profile.conf");
        let authentication = password
            .map(|value| format!("{value}@"))
            .unwrap_or_default();
        std::fs::write(
            &profile,
            format!(
                "[General]\nloglevel = error\nhttp-api = {authentication}127.0.0.1:1\n\
                 [Proxy]\nUnused = http, 127.0.0.1, 9, username=user, password=outbound-secret\n\
                 [Rule]\nFINAL,DIRECT\n"
            ),
        )
        .unwrap();

        let mixed_port = ports[0];
        let api_port = ports[1];
        let mut command = Command::new(env!("CARGO_BIN_EXE_spike"));
        command
            .env(
                "XDG_CACHE_HOME",
                cache
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| root.join("cache")),
            )
            .env("XDG_STATE_HOME", root.join("state"))
            .env("XDG_RUNTIME_DIR", root.join("runtime"))
            .args([
                "run",
                "--file",
                profile.to_str().unwrap(),
                "--no-profile-watch",
                "--listen",
                "127.0.0.1",
                "--mixed-port",
                &mixed_port.to_string(),
                "--api-port",
                &api_port.to_string(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(root.join("stderr.log")).unwrap());
        let child = command.spawn().unwrap();
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, api_port));
        let mut runtime = Self {
            child,
            command,
            root,
            base_url: format!("http://{address}"),
            mixed_address: SocketAddr::from((Ipv4Addr::LOCALHOST, mixed_port)),
        };
        for _ in 0..200 {
            if TcpStream::connect(address).is_ok() {
                return runtime;
            }
            if let Some(status) = runtime.child.try_wait().unwrap() {
                panic!(
                    "Spike exited before control API startup: {status}: {}",
                    runtime.startup_diagnostic()
                );
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        panic!("Spike control API on {address} did not become ready");
    }

    fn client(&self) -> reqwest::blocking::Client {
        reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(5))
            .no_proxy()
            .build()
            .unwrap()
    }

    fn startup_diagnostic(&self) -> String {
        let mut bytes = Vec::new();
        if let Err(error) = std::fs::File::open(self.root.join("stderr.log"))
            .and_then(|file| file.take(16 * 1024).read_to_end(&mut bytes))
        {
            return format!("cannot read startup diagnostic: {error}");
        }
        String::from_utf8_lossy(&bytes).into_owned()
    }

    fn restart(&mut self) {
        self.child.kill().unwrap();
        self.child.wait().unwrap();
        self.child = self.command.spawn().unwrap();
        for _ in 0..200 {
            if self
                .client()
                .get(format!("{}/spike/status", self.base_url))
                .bearer_auth(CONTROL_PASSWORD)
                .send()
                .is_ok_and(|response| response.status().is_success())
            {
                return;
            }
            assert!(
                self.child.try_wait().unwrap().is_none(),
                "restart failed: {}",
                self.startup_diagnostic()
            );
            std::thread::sleep(Duration::from_millis(25));
        }
        panic!("restarted daemon did not become ready");
    }
}

impl Drop for RunningSpike {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn allow_origin(response: &reqwest::blocking::Response) -> Option<&HeaderValue> {
    response.headers().get("access-control-allow-origin")
}

#[test]
fn per_network_dns_is_applied_at_startup_reload_and_retained_after_failed_reload() {
    use std::net::UdpSocket;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct Peer {
        stop: Arc<AtomicBool>,
        worker: Option<std::thread::JoinHandle<()>>,
    }
    impl Peer {
        fn spawn(run: impl FnOnce(Arc<AtomicBool>) + Send + 'static) -> Self {
            let stop = Arc::new(AtomicBool::new(false));
            let token = Arc::clone(&stop);
            Self {
                stop,
                worker: Some(std::thread::spawn(move || run(token))),
            }
        }
    }
    impl Drop for Peer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            let _ = self.worker.take().unwrap().join();
        }
    }
    fn question_end(query: &[u8]) -> usize {
        let mut offset = 12;
        while let Some(&len) = query.get(offset) {
            offset += 1;
            if len == 0 {
                break;
            }
            offset += usize::from(len);
        }
        (offset + 4).min(query.len())
    }
    fn answer(query: &[u8], last_octet: u8) -> Vec<u8> {
        let mut response = query[..question_end(query)].to_vec();
        response[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
        response[6..8].copy_from_slice(&1_u16.to_be_bytes());
        response[8..12].fill(0);
        response.extend_from_slice(&[
            0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, last_octet,
        ]);
        response
    }
    fn read_json(response: reqwest::blocking::Response) -> serde_json::Value {
        serde_json::from_str(&response.error_for_status().unwrap().text().unwrap()).unwrap()
    }
    let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    udp.set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let udp_address = udp.local_addr().unwrap();
    let udp_requests = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&udp_requests);
    let _udp_peer = Peer::spawn(move |stop| {
        while !stop.load(Ordering::Relaxed) {
            let mut bytes = [0; 512];
            match udp.recv_from(&mut bytes) {
                Ok((length, peer)) => {
                    count.fetch_add(1, Ordering::Relaxed);
                    udp.send_to(&answer(&bytes[..length], 22), peer).unwrap();
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) => {}
                Err(error) => panic!("DNS fixture receive: {error}"),
            }
        }
    });
    let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    tcp.set_nonblocking(true).unwrap();
    let tcp_address = tcp.local_addr().unwrap();
    let tcp_requests = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&tcp_requests);
    let _tcp_peer = Peer::spawn(move |stop| {
        while !stop.load(Ordering::Relaxed) {
            match tcp.accept() {
                Ok((mut stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_millis(100)))
                        .unwrap();
                    let mut length = [0; 2];
                    stream.read_exact(&mut length).unwrap();
                    let mut query = vec![0; usize::from(u16::from_be_bytes(length))];
                    stream.read_exact(&mut query).unwrap();
                    let response = answer(&query, 21);
                    count.fetch_add(1, Ordering::Relaxed);
                    stream
                        .write_all(&(response.len() as u16).to_be_bytes())
                        .unwrap();
                    stream.write_all(&response).unwrap();
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10))
                }
                Err(error) => panic!("DNS fixture accept: {error}"),
            }
        }
    });
    let mut runtime = RunningSpike::start();
    let profile = runtime.root.join("profile.conf");
    let original = std::fs::read_to_string(&profile).unwrap();
    let base = original.replace("[General]\n", &format!("[General]\nread-etc-hosts=false\nipv6=false\ndns-server={udp_address}\nencrypted-dns-server=tcp://127.0.0.1:9\n"));
    let selected = format!(
        "{base}\n[SSID Setting]\n\"SSID:Mock Network\" encrypted-dns-server=tcp://{tcp_address},suspend=true,tfo-behaviour=force-enabled\nSSID:Other encrypted-dns-server=off\nSSID:Invalid encrypted-dns-server=tls://dns.example.test/private?key=mock-secret\n"
    );
    std::fs::write(&profile, &selected).unwrap();
    runtime
        .command
        .env("SPIKE_SSID", "Mock Network")
        .env("SPIKE_NETWORK_TYPE", "WIFI");
    runtime.restart();
    let client = runtime.client();
    let status = || {
        read_json(
            client
                .get(format!("{}/spike/status", runtime.base_url))
                .bearer_auth(CONTROL_PASSWORD)
                .send()
                .unwrap(),
        )
    };
    let query = |name: &str, expected: &str| {
        let value = read_json(
            client
                .post(format!("{}/spike/dns/query", runtime.base_url))
                .bearer_auth(CONTROL_PASSWORD)
                .header("content-type", "application/json")
                .body(serde_json::to_vec(&serde_json::json!({"name": name, "qtype": "A"})).unwrap())
                .send()
                .unwrap(),
        );
        assert_eq!(value["addresses"], serde_json::json!([expected]), "{value}");
    };
    let reload = || {
        client
            .post(format!("{}/spike/reload", runtime.base_url))
            .bearer_auth(CONTROL_PASSWORD)
            .send()
            .unwrap()
    };
    let first = status();
    assert_eq!(first["network_setting"]["index"], 0);
    assert_eq!(first["network_setting"]["expression"], "SSID:Mock Network");
    assert_eq!(
        first["network_setting"]["encrypted_dns_servers_overridden"],
        true
    );
    assert_eq!(first["network_setting"]["suspend_requested"], true);
    assert_eq!(first["network_setting"]["tfo_behaviour"], "force-enabled");
    query("network.example.test", "203.0.113.21");
    query("network.example.test", "203.0.113.21");
    assert_eq!(tcp_requests.load(Ordering::Relaxed), 1);
    assert_eq!(udp_requests.load(Ordering::Relaxed), 0);
    let context_url = format!("{}/spike/network/context", runtime.base_url);
    assert_eq!(
        client
            .post(&context_url)
            .body("{}")
            .send()
            .unwrap()
            .status(),
        401
    );
    assert_eq!(
        client
            .post(&context_url)
            .bearer_auth(CONTROL_PASSWORD)
            .body("{\"network_type\":\"invalid\"}")
            .send()
            .unwrap()
            .status(),
        400
    );
    let switch = |ssid: &str| {
        client
            .post(&context_url)
            .bearer_auth(CONTROL_PASSWORD)
            .header("content-type", "application/json")
            .body(
                serde_json::to_vec(&serde_json::json!({"ssid":ssid,"network_type":"wifi"}))
                    .unwrap(),
            )
            .send()
            .unwrap()
    };
    // An un-reloaded source edit must not be adopted by a network update.
    std::fs::write(&profile, "invalid profile").unwrap();
    let switched = read_json(switch("Other"));
    assert_eq!(switched["network_setting"]["index"], 1);
    query("network.example.test", "203.0.113.22");
    assert_eq!(read_json(switch("Other"))["revision"], switched["revision"]);
    let failed = switch("Invalid");
    assert!(!failed.status().is_success());
    assert!(!failed.text().unwrap().contains("mock-secret"));
    assert_eq!(status()["revision"], switched["revision"]);
    query("network.example.test", "203.0.113.22");
    read_json(switch("Mock Network"));
    query("network.example.test", "203.0.113.21");
    assert_eq!(
        read_json(
            client
                .delete(&context_url)
                .bearer_auth(CONTROL_PASSWORD)
                .send()
                .unwrap()
        )["network_setting"]["index"],
        0
    );
    let off = selected.replace(
        &format!("tcp://{tcp_address},suspend=true,tfo-behaviour=force-enabled"),
        "off",
    );
    std::fs::write(&profile, &off).unwrap();
    let changed = read_json(reload());
    assert!(
        changed["hot_applied"]
            .as_array()
            .unwrap()
            .iter()
            .any(|field| field["field"] == "snapshot.network_settings")
    );
    query("network.example.test", "203.0.113.22");
    let before_failure = status();
    std::fs::write(
        &profile,
        off.replace(
            "encrypted-dns-server=off",
            "encrypted-dns-server=tls://dns.example.test/private?key=mock-secret",
        ),
    )
    .unwrap();
    assert!(!reload().status().is_success());
    assert_eq!(status()["revision"], before_failure["revision"]);
    query("retained.example.test", "203.0.113.22");
    assert_eq!(
        status()["network_setting"],
        before_failure["network_setting"]
    );
    std::fs::write(
        &profile,
        base.replace(
            "encrypted-dns-server=tcp://127.0.0.1:9",
            "encrypted-dns-server=off",
        ),
    )
    .unwrap();
    reload().error_for_status().unwrap();
    assert!(status().get("network_setting").is_none());
    query("network.example.test", "203.0.113.22");
    runtime.restart();
    let restarted = read_json(
        client
            .post(format!("{}/spike/dns/query", runtime.base_url))
            .bearer_auth(CONTROL_PASSWORD)
            .header("content-type", "application/json")
            .body(r#"{"name":"network.example.test","qtype":"A"}"#)
            .send()
            .unwrap(),
    );
    assert_eq!(restarted["addresses"], serde_json::json!(["203.0.113.22"]));
    assert_eq!(udp_requests.load(Ordering::Relaxed), 5);
}

#[test]
#[cfg(feature = "scripting")]
fn panels_api_checks_intervals_preserves_cache_and_requires_authentication() {
    let mut runtime = RunningSpike::start();
    let client = runtime.client();
    std::fs::write(runtime.root.join("panel.js"),
        "var count=Number($persistentStore.read('panel-count') || '0')+1; $persistentStore.write(String(count),'panel-count'); $done({title:'Updated',content:JSON.stringify({trigger:$trigger,input:$input,count}),style:'info'});"
    ).unwrap();
    let profile = runtime.root.join("profile.conf");
    let source = std::fs::read_to_string(&profile).unwrap();
    std::fs::write(&profile, format!("{source}\n[Panel]\nStatus = title=Initial,content=Fallback,script-name=panel,update-interval=60\nStatic = title=Static\n[Script]\npanel = type=generic,script-path=panel.js\n")).unwrap();
    client
        .post(format!("{}/spike/reload", runtime.base_url))
        .bearer_auth(CONTROL_PASSWORD)
        .send()
        .unwrap()
        .error_for_status()
        .unwrap();
    let list = || {
        let response = client
            .get(format!("{}/spike/panels", runtime.base_url))
            .bearer_auth(CONTROL_PASSWORD)
            .send()
            .unwrap()
            .error_for_status()
            .unwrap();
        serde_json::from_str::<serde_json::Value>(&response.text().unwrap()).unwrap()
    };
    let refresh = |body: &str| {
        let response = client
            .post(format!("{}/spike/panels/Status/refresh", runtime.base_url))
            .bearer_auth(CONTROL_PASSWORD)
            .header("content-type", "application/json")
            .body(body.to_owned())
            .send()
            .unwrap()
            .error_for_status()
            .unwrap();
        serde_json::from_str::<serde_json::Value>(&response.text().unwrap()).unwrap()
    };
    assert_eq!(list()["panels"][0]["title"], "Initial");
    assert_eq!(list()["panels"][0]["refresh_due"], true);
    for (method, path) in [
        (reqwest::Method::GET, "/spike/panels"),
        (reqwest::Method::POST, "/spike/panels/Status/refresh"),
    ] {
        assert_eq!(
            client
                .request(method, format!("{}{path}", runtime.base_url))
                .send()
                .unwrap()
                .status(),
            reqwest::StatusCode::UNAUTHORIZED
        );
    }
    let first = refresh(r#"{"trigger":"auto-interval"}"#);
    assert_eq!(first["ok"], true);
    let value: serde_json::Value =
        serde_json::from_str(first["panel"]["content"].as_str().unwrap()).unwrap();
    assert_eq!(
        value,
        serde_json::json!({"trigger":"auto-interval","input":{"purpose":"panel","position":"policy-selection","panelName":"Status"},"count":1})
    );
    assert_eq!(refresh(r#"{"trigger":"auto-interval"}"#), first);
    let second = refresh("");
    let value: serde_json::Value =
        serde_json::from_str(second["panel"]["content"].as_str().unwrap()).unwrap();
    assert_eq!(value["trigger"], "button");
    assert_eq!(value["count"], 2);
    for body in [
        "invalid",
        r#"{"trigger":"http-api"}"#,
        r#"{"trigger":null}"#,
    ] {
        assert_eq!(
            client
                .post(format!("{}/spike/panels/Status/refresh", runtime.base_url))
                .bearer_auth(CONTROL_PASSWORD)
                .body(body)
                .send()
                .unwrap()
                .status(),
            reqwest::StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(
        client
            .post(format!("{}/spike/panels/Missing/refresh", runtime.base_url))
            .bearer_auth(CONTROL_PASSWORD)
            .send()
            .unwrap()
            .status(),
        reqwest::StatusCode::BAD_REQUEST
    );
    let info: serde_json::Value = serde_json::from_str(
        &client
            .get(format!("{}/spike/api", runtime.base_url))
            .bearer_auth(CONTROL_PASSWORD)
            .send()
            .unwrap()
            .text()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(info["features"]["panels"], 1);
    runtime.restart();
    let restarted: serde_json::Value = serde_json::from_str(
        &client
            .get(format!("{}/spike/panels", runtime.base_url))
            .bearer_auth(CONTROL_PASSWORD)
            .send()
            .unwrap()
            .error_for_status()
            .unwrap()
            .text()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(restarted["panels"][0]["title"], "Initial");
    assert!(restarted["panels"][0]["last_updated_at_unix"].is_null());
}

#[test]
#[cfg(feature = "scripting")]
fn concurrent_panel_refreshes_do_not_duplicate_scripts_or_publish_into_a_new_revision() {
    let runtime = RunningSpike::start();
    let client = runtime.client();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    std::fs::write(runtime.root.join("panel.js"), format!(
        "$httpClient.get('http://{address}/panel',function(error,response,data){{if(error)throw new Error(error);$done({{title:'Updated',content:data}});}});"
    )).unwrap();
    let profile = runtime.root.join("profile.conf");
    let source = format!(
        "{}\n[Panel]\nStatus = title=Initial,script-name=panel,update-interval=60\n[Script]\npanel = type=generic,script-path=panel.js\n",
        std::fs::read_to_string(&profile).unwrap()
    );
    std::fs::write(&profile, &source).unwrap();
    let reload = || {
        client
            .post(format!("{}/spike/reload", runtime.base_url))
            .bearer_auth(CONTROL_PASSWORD)
            .send()
            .unwrap()
            .error_for_status()
            .unwrap()
    };
    reload();
    let (accepted_tx, accepted_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        let server = scope.spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error)
                        if error.kind() == std::io::ErrorKind::WouldBlock
                            && Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(10))
                    }
                    Err(error) => panic!("panel fixture accept: {error}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                stream.read_exact(&mut byte).unwrap();
                request.push(byte[0]);
            }
            accepted_tx.send(()).unwrap();
            release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
                )
                .unwrap();
            assert!(listener.accept().is_err(), "duplicate panel execution");
        });
        let refresh = || {
            let response = client
                .post(format!("{}/spike/panels/Status/refresh", runtime.base_url))
                .bearer_auth(CONTROL_PASSWORD)
                .send()
                .unwrap()
                .error_for_status()
                .unwrap();
            serde_json::from_str::<serde_json::Value>(&response.text().unwrap()).unwrap()
        };
        let pending = scope.spawn(refresh);
        accepted_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let second = refresh();
        assert_eq!(second["panel"]["title"], "Initial");
        assert_eq!(second["panel"]["refreshing"], true);
        std::fs::write(&profile, source.replace("title=Initial", "title=Changed")).unwrap();
        reload();
        release_tx.send(()).unwrap();
        let old = pending.join().unwrap();
        assert_eq!(old["panel"]["title"], "Updated");
        assert_eq!(old["panel"]["content"], "hello");
        let current: serde_json::Value = serde_json::from_str(
            &client
                .get(format!("{}/spike/panels", runtime.base_url))
                .bearer_auth(CONTROL_PASSWORD)
                .send()
                .unwrap()
                .text()
                .unwrap(),
        )
        .unwrap();
        assert!(current["revision"].as_u64().unwrap() > old["revision"].as_u64().unwrap());
        assert_eq!(current["panels"][0]["title"], "Changed");
        assert_eq!(current["panels"][0]["refreshing"], false);
        server.join().unwrap();
    });
}

#[test]
#[cfg(feature = "scripting")]
fn rule_notifications_follow_proxy_requests_and_reach_notification_scripts() {
    let runtime = RunningSpike::start();
    let client = runtime.client();
    std::fs::write(runtime.root.join("notify.js"),
        "var data = JSON.parse($persistentStore.read('notification-data') || '[]');\n\
         data.push($event.data); $persistentStore.write(JSON.stringify(data), 'notification-data'); $done();\n",
    ).unwrap();
    let profile = runtime.root.join("profile.conf");
    let source = std::fs::read_to_string(&profile).unwrap().replace(
        "FINAL,DIRECT",
        "FINAL,REJECT,notification-text=Final matched",
    );
    std::fs::write(&profile, format!(
        "{source}\n[Script]\nNotify = type=event,event-name=notification,script-path=notify.js\n"
    )).unwrap();
    client
        .post(format!("{}/spike/reload", runtime.base_url))
        .bearer_auth(CONTROL_PASSWORD)
        .send()
        .unwrap()
        .error_for_status()
        .unwrap();
    for _ in 0..2 {
        let mut stream = TcpStream::connect(runtime.mixed_address).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream.write_all(b"CONNECT matched.example.test:443 HTTP/1.1\r\nHost: matched.example.test:443\r\n\r\n").unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 403"));
    }
    let events: serde_json::Value = serde_json::from_str(
        &client
            .get(format!(
                "{}/spike/events?kind=rule.notification",
                runtime.base_url
            ))
            .bearer_auth(CONTROL_PASSWORD)
            .send()
            .unwrap()
            .text()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(events["events"].as_array().unwrap().len(), 1);
    let data = events["events"][0]["data"].clone();
    assert_eq!(data["body"], "Final matched");
    assert!(data["rule"].as_str().unwrap().starts_with("FINAL,REJECT"));
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let response: serde_json::Value = serde_json::from_str(&client
            .post(format!("{}/v1/scripting/evaluate", runtime.base_url))
            .bearer_auth(CONTROL_PASSWORD).header("content-type", "application/json")
            .body(r#"{"script_text":"$done(JSON.parse($persistentStore.read('notification-data') || '[]'));"}"#)
            .send().unwrap().text().unwrap()).unwrap();
        if response["result"] == serde_json::json!([data]) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "notification script did not receive expected data: {response}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn policy_metrics_count_live_bytes_survive_reload_and_reset_on_restart() {
    let mut runtime = RunningSpike::start();
    let client = runtime.client();
    let get = |path: &str| {
        client
            .get(format!("{}{path}", runtime.base_url))
            .bearer_auth(CONTROL_PASSWORD)
            .send()
            .unwrap()
            .error_for_status()
            .unwrap()
            .text()
            .unwrap()
    };
    let metrics =
        || serde_json::from_str::<serde_json::Value>(&get("/spike/metrics.json")).unwrap();
    assert_eq!(metrics()["policy_traffic_totals"], serde_json::json!([]));
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut tunnel = TcpStream::connect(runtime.mixed_address).unwrap();
    tunnel
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let request = format!(
        "CONNECT {} HTTP/1.1\r\nHost: {}\r\n\r\n",
        listener.local_addr().unwrap(),
        listener.local_addr().unwrap()
    );
    tunnel.write_all(request.as_bytes()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut remote = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(
                    Instant::now() < deadline,
                    "proxy did not connect to echo listener"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(error) => panic!("echo accept failed: {error}"),
        }
    };
    remote.set_nonblocking(false).unwrap();
    remote
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut header = Vec::new();
    while !header.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        tunnel.read_exact(&mut byte).unwrap();
        header.push(byte[0]);
        assert!(header.len() < 4096);
    }
    assert!(header.starts_with(b"HTTP/1.1 200"));
    client
        .post(format!("{}/spike/network/context", runtime.base_url))
        .bearer_auth(CONTROL_PASSWORD)
        .header("content-type", "application/json")
        .body(r#"{"ssid":"Mock Network","network_type":"wifi"}"#)
        .send()
        .unwrap()
        .error_for_status()
        .unwrap();
    // The replaced engine must not interrupt an established client stream.
    tunnel.write_all(b"ping").unwrap();
    let mut bytes = [0; 4];
    remote.read_exact(&mut bytes).unwrap();
    assert_eq!(&bytes, b"ping");
    remote.write_all(b"pong").unwrap();
    tunnel.read_exact(&mut bytes).unwrap();
    assert_eq!(&bytes, b"pong");
    let live = metrics();
    assert_eq!(live["connections"]["live"], 1);
    let upload = request.len() + 4;
    let download = header.len() + 4;
    let expected =
        serde_json::json!([{"label":"DIRECT", "upload_bytes":upload, "download_bytes":download}]);
    assert_eq!(live["policy_traffic_totals"], expected);
    let text = get("/spike/metrics");
    assert!(text.contains("spike_build_info{"));
    assert!(text.contains("# TYPE spike_policy_upload_bytes_total counter\n"));
    assert!(text.contains(&format!(
        "spike_policy_upload_bytes_total{{policy=\"DIRECT\"}} {upload}\n"
    )));
    assert!(text.contains(&format!(
        "spike_policy_download_bytes_total{{policy=\"DIRECT\"}} {download}\n"
    )));
    let compatible = get("/v1/metrics");
    assert!(compatible.contains("surge_active_requests 1\n"));
    assert!(compatible.contains(&format!(
        "surge_policy_out_bytes_total{{policy=\"DIRECT\"}} {upload}\n"
    )));
    assert!(compatible.contains(&format!(
        "surge_policy_in_bytes_total{{policy=\"DIRECT\"}} {download}\n"
    )));
    #[cfg(target_os = "macos")]
    for (direction, bytes) in [("in", upload + 4), ("out", download + 4)] {
        assert!(
            compatible.contains(&format!(
                "surge_interface_{direction}_bytes_total{{interface=\"lo0\"}} {bytes}\n"
            )),
            "physical I/O counts the inbound handshake and both distinct loopback sockets once: {compatible}"
        );
    }
    client
        .post(format!("{}/spike/reload", runtime.base_url))
        .bearer_auth(CONTROL_PASSWORD)
        .send()
        .unwrap()
        .error_for_status()
        .unwrap();
    assert_eq!(metrics()["policy_traffic_totals"], expected);
    assert!(get("/v1/metrics").contains(&format!(
        "surge_policy_out_bytes_total{{policy=\"DIRECT\"}} {upload}\n"
    )));
    #[cfg(target_os = "macos")]
    assert!(get("/v1/metrics").contains(&format!(
        "surge_interface_out_bytes_total{{interface=\"lo0\"}} {}\n",
        download + 4
    )));
    drop(tunnel);
    drop(remote);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let current = metrics();
        assert_eq!(current["policy_traffic_totals"], expected);
        if current["connections"]["live"] == 0 {
            break;
        }
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(10));
    }
    runtime.restart();
    let response = runtime
        .client()
        .get(format!("{}/spike/metrics.json", runtime.base_url))
        .bearer_auth(CONTROL_PASSWORD)
        .send()
        .unwrap()
        .text()
        .unwrap();
    let restarted: serde_json::Value = serde_json::from_str(&response).unwrap();
    assert_eq!(restarted["policy_traffic_totals"], serde_json::json!([]));
    let text = runtime
        .client()
        .get(format!("{}/v1/metrics", runtime.base_url))
        .bearer_auth(CONTROL_PASSWORD)
        .send()
        .unwrap()
        .text()
        .unwrap();
    assert!(
        !text
            .lines()
            .any(|line| line.starts_with("surge_policy_in_bytes_total{")
                || line.starts_with("surge_policy_out_bytes_total{"))
    );
    assert!(
        !text
            .lines()
            .any(|line| line.starts_with("surge_interface_in_bytes_total{")
                || line.starts_with("surge_interface_out_bytes_total{"))
    );
}

#[test]
#[cfg(target_os = "macos")]
fn interface_metrics_include_rejected_socks_and_mtproto_handshakes_without_request_records() {
    let runtime = RunningSpike::start();
    let reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = reservation.local_addr().unwrap();
    let profile = runtime.root.join("profile.conf");
    let source = std::fs::read_to_string(&profile).unwrap();
    std::fs::write(
        &profile,
        format!(
            "{source}[MTProto]\ninterface=127.0.0.1\nport={}\n\
             secret=000102030405060708090a0b0c0d0e0f\n\
             dc-config-url=http://127.0.0.1:1/dc.json\n",
            address.port()
        ),
    )
    .unwrap();
    drop(reservation);
    let client = runtime.client();
    client
        .post(format!("{}/spike/reload", runtime.base_url))
        .bearer_auth(CONTROL_PASSWORD)
        .send()
        .unwrap()
        .error_for_status()
        .unwrap();

    let mut socks = TcpStream::connect(runtime.mixed_address).unwrap();
    socks
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    socks.write_all(&[5, 1, 2]).unwrap();
    let mut reply = Vec::new();
    socks.read_to_end(&mut reply).unwrap();
    assert_eq!(reply, [5, 255]);

    let mut mtproto = TcpStream::connect(address).unwrap();
    mtproto
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    mtproto.write_all(&[0; 64]).unwrap();
    let mut reply = Vec::new();
    mtproto.read_to_end(&mut reply).unwrap();
    assert!(reply.is_empty());

    let get = |path| {
        client
            .get(format!("{}{path}", runtime.base_url))
            .bearer_auth(CONTROL_PASSWORD)
            .send()
            .unwrap()
            .error_for_status()
            .unwrap()
            .text()
            .unwrap()
    };
    let text = get("/v1/metrics");
    assert!(
        text.contains("surge_interface_in_bytes_total{interface=\"lo0\"} 67\n"),
        "{text}"
    );
    assert!(
        text.contains("surge_interface_out_bytes_total{interface=\"lo0\"} 2\n"),
        "{text}"
    );
    assert!(text.contains("spike_tcp_interface_unattributed_in_bytes_total 0\n"));
    let metrics: serde_json::Value = serde_json::from_str(&get("/spike/metrics.json")).unwrap();
    assert_eq!(metrics["policy_traffic_totals"], serde_json::json!([]));
    assert_eq!(metrics["connections"]["started_total"], 0);
}

#[test]
#[cfg(target_os = "macos")]
fn socks_udp_interface_metrics_count_both_transports_survive_reload_and_reset_on_restart() {
    use std::net::UdpSocket;

    let mut runtime = RunningSpike::start();
    let client = runtime.client();
    let get = |runtime: &RunningSpike| {
        client
            .get(format!("{}/v1/metrics", runtime.base_url))
            .bearer_auth(CONTROL_PASSWORD)
            .send()
            .unwrap()
            .error_for_status()
            .unwrap()
            .text()
            .unwrap()
    };
    let mut control = TcpStream::connect(runtime.mixed_address).unwrap();
    control
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    control.write_all(&[5, 1, 0]).unwrap();
    let mut greeting = [0; 2];
    control.read_exact(&mut greeting).unwrap();
    assert_eq!(greeting, [5, 0]);
    control.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
    let mut associated = [0; 10];
    control.read_exact(&mut associated).unwrap();
    assert_eq!(&associated[..4], &[5, 0, 0, 1]);
    let relay = SocketAddr::from((
        Ipv4Addr::LOCALHOST,
        u16::from_be_bytes([associated[8], associated[9]]),
    ));
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    sender
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let destination = peer.local_addr().unwrap();
    let mut header = vec![0, 0, 0, 1, 127, 0, 0, 1];
    header.extend_from_slice(&destination.port().to_be_bytes());
    let mut sent = 0;
    let mut received = 0;
    let mut ingress_bytes = 0;
    let mut egress_bytes = 0;
    let mut buffer = [0; 4096];
    for payload in [b"one".as_slice(), b"second"] {
        let mut request = header.clone();
        request.extend_from_slice(payload);
        sender.send_to(&request, relay).unwrap();
        ingress_bytes += request.len();
        let (bytes, source) = peer.recv_from(&mut buffer).unwrap();
        assert_eq!(&buffer[..bytes], payload);
        peer.send_to(b"reply", source).unwrap();
        let (bytes, _) = sender.recv_from(&mut buffer).unwrap();
        assert_eq!(&buffer[..10], &header);
        assert_eq!(&buffer[10..bytes], b"reply");
        egress_bytes += bytes;
        sent += payload.len();
        received += 5;
        let text = get(&runtime);
        // Accepted SOCKS framing and DIRECT payloads are distinct sockets.
        for (direction, bytes) in [
            ("in", 13 + received + ingress_bytes),
            ("out", 12 + sent + egress_bytes),
        ] {
            assert!(
                text.contains(&format!(
                    "surge_interface_{direction}_bytes_total{{interface=\"lo0\"}} {bytes}\n"
                )),
                "{text}"
            );
        }
        assert!(text.contains("spike_udp_interface_unattributed_in_bytes_total 0\n"));
        assert!(text.contains("spike_udp_interface_unattributed_out_bytes_total 0\n"));
        client
            .post(format!("{}/spike/reload", runtime.base_url))
            .bearer_auth(CONTROL_PASSWORD)
            .send()
            .unwrap()
            .error_for_status()
            .unwrap();
        assert!(get(&runtime).contains(&format!(
            "surge_interface_out_bytes_total{{interface=\"lo0\"}} {}\n",
            12 + sent + egress_bytes
        )));
    }
    let get_connections = || {
        let metrics: serde_json::Value = serde_json::from_str(
            &client
                .get(format!("{}/spike/metrics.json", runtime.base_url))
                .bearer_auth(CONTROL_PASSWORD)
                .send()
                .unwrap()
                .error_for_status()
                .unwrap()
                .text()
                .unwrap(),
        )
        .unwrap();
        metrics["connections"]["started_total"].as_u64().unwrap()
    };
    let connections_before = get_connections();
    let mut fragmented = header.clone();
    fragmented[2] = 1;
    fragmented.extend_from_slice(b"discarded");
    for rejected in [b"bad".as_slice(), fragmented.as_slice()] {
        sender.send_to(rejected, relay).unwrap();
        ingress_bytes += rejected.len();
    }
    let foreign = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let mut foreign_packet = header.clone();
    foreign_packet.extend_from_slice(b"foreign");
    foreign.send_to(&foreign_packet, relay).unwrap();
    ingress_bytes += foreign_packet.len();
    let expected = format!(
        "surge_interface_in_bytes_total{{interface=\"lo0\"}} {}\n",
        13 + received + ingress_bytes
    );
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let text = get(&runtime);
        if text.contains(&expected) {
            assert!(text.contains(&format!(
                "surge_interface_out_bytes_total{{interface=\"lo0\"}} {}\n",
                12 + sent + egress_bytes
            )));
            for (direction, bytes) in [("upload", sent), ("download", received)] {
                assert!(text.contains(&format!(
                    "spike_policy_{direction}_bytes_total{{policy=\"DIRECT\"}} {bytes}\n"
                )));
            }
            break;
        }
        assert!(Instant::now() < deadline, "{text}");
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(get_connections(), connections_before);
    peer.set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    assert!(matches!(
        peer.recv_from(&mut buffer).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    ));
    drop(control);
    runtime.restart();
    let text = get(&runtime);
    assert!(
        !text
            .lines()
            .any(|line| line.starts_with("surge_interface_in_bytes_total{")
                || line.starts_with("surge_interface_out_bytes_total{")),
        "{text}"
    );
    assert!(text.contains("spike_udp_interface_unattributed_in_bytes_total 0\n"));
}

#[cfg(target_os = "macos")]
#[test]
fn dns_interface_metrics_survive_reload_skip_cache_hits_and_reset_on_restart() {
    use std::net::UdpSocket;
    let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    server
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let address = server.local_addr().unwrap();
    let (wire_tx, wire_rx) = std::sync::mpsc::channel();
    let peer = std::thread::spawn(move || {
        for _ in 0..3 {
            let mut buffer = [0; 512];
            let (length, source) = server.recv_from(&mut buffer).unwrap();
            let mut q_end = 12;
            while let Some(&label_len) = buffer[..length].get(q_end) {
                q_end += 1;
                if label_len == 0 {
                    break;
                }
                q_end += usize::from(label_len);
            }
            let q_end = (q_end + 4).min(length);
            let mut response = buffer[..q_end].to_vec();
            response[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
            response[6..8].copy_from_slice(&1_u16.to_be_bytes());
            response[8..12].fill(0);
            response
                .extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 14]);
            server.send_to(&response, source).unwrap();
            wire_tx.send((length, response.len())).unwrap();
        }
    });
    let mut runtime = RunningSpike::start();
    let client = runtime.client();
    let profile = runtime.root.join("profile.conf");
    let source = std::fs::read_to_string(&profile).unwrap();
    std::fs::write(
        &profile,
        source.replace(
            "[General]\n",
            &format!("[General]\ndns-server = {address}\nipv6 = false\nread-etc-hosts = false\n"),
        ),
    )
    .unwrap();
    let reload = |runtime: &RunningSpike| {
        client
            .post(format!("{}/spike/reload", runtime.base_url))
            .bearer_auth(CONTROL_PASSWORD)
            .send()
            .unwrap()
            .error_for_status()
            .unwrap();
    };
    let metrics = |runtime: &RunningSpike| {
        client
            .get(format!("{}/v1/metrics", runtime.base_url))
            .bearer_auth(CONTROL_PASSWORD)
            .send()
            .unwrap()
            .error_for_status()
            .unwrap()
            .text()
            .unwrap()
    };
    let query = |runtime: &RunningSpike| {
        let response = client
            .post(format!("{}/spike/dns/query", runtime.base_url))
            .bearer_auth(CONTROL_PASSWORD)
            .header("content-type", "application/json")
            .body(
                serde_json::to_vec(&serde_json::json!({"name":"wire.example.test", "qtype":"A"}))
                    .unwrap(),
            )
            .send()
            .unwrap()
            .error_for_status()
            .unwrap()
            .text()
            .unwrap();
        let answer: serde_json::Value = serde_json::from_str(&response).unwrap();
        assert_eq!(answer["addresses"], serde_json::json!(["203.0.113.14"]));
    };
    let assert_counters = |text: &str, sent: usize, received: usize| {
        for (direction, bytes) in [("out", sent), ("in", received)] {
            assert!(
                text.contains(&format!(
                    "surge_interface_{direction}_bytes_total{{interface=\"lo0\"}} {bytes}\n"
                )),
                "{text}"
            );
        }
        assert!(text.contains("spike_udp_interface_unattributed_in_bytes_total 0\n"));
    };
    reload(&runtime);
    query(&runtime);
    let (first_sent, first_received) = wire_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_counters(&metrics(&runtime), first_sent, first_received);
    query(&runtime);
    assert_counters(&metrics(&runtime), first_sent, first_received);
    reload(&runtime);
    assert_counters(&metrics(&runtime), first_sent, first_received);
    query(&runtime);
    let (sent, received) = wire_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_counters(
        &metrics(&runtime),
        first_sent + sent,
        first_received + received,
    );
    runtime.restart();
    assert!(!metrics(&runtime).contains("surge_interface_in_bytes_total{interface=\"lo0\"}"));
    query(&runtime);
    let (sent, received) = wire_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_counters(&metrics(&runtime), sent, received);
    peer.join().unwrap();
}

#[cfg(target_os = "macos")]
#[test]
fn dns_listener_interface_metrics_count_udp_tcp_and_survive_reload() {
    use std::net::UdpSocket;
    let reservation = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = reservation.local_addr().unwrap();
    let udp_reservation = UdpSocket::bind(address).unwrap();
    let mut runtime = RunningSpike::start();
    let client = runtime.client();
    let profile = runtime.root.join("profile.conf");
    let source = std::fs::read_to_string(&profile)
        .unwrap()
        .replace(
            "[General]\n",
            &format!("[General]\nhijack-dns = {address}\nipv6 = false\n"),
        )
        .replace(
            "[Proxy]\n",
            "[Host]\nlistener.example.test = 203.0.113.15\n[Proxy]\n",
        );
    std::fs::write(&profile, source).unwrap();
    drop(udp_reservation);
    drop(reservation);
    let reload = |runtime: &RunningSpike| {
        client
            .post(format!("{}/spike/reload", runtime.base_url))
            .bearer_auth(CONTROL_PASSWORD)
            .send()
            .unwrap()
            .error_for_status()
            .unwrap();
    };
    let metrics = |runtime: &RunningSpike| {
        client
            .get(format!("{}/v1/metrics", runtime.base_url))
            .bearer_auth(CONTROL_PASSWORD)
            .send()
            .unwrap()
            .error_for_status()
            .unwrap()
            .text()
            .unwrap()
    };
    let assert_counters = |runtime: &RunningSpike, sent: usize, received: usize| {
        let text = metrics(runtime);
        for (direction, bytes) in [("out", sent), ("in", received)] {
            assert!(
                text.contains(&format!(
                    "surge_interface_{direction}_bytes_total{{interface=\"lo0\"}} {bytes}\n"
                )),
                "{text}"
            );
        }
        assert!(text.contains("spike_udp_interface_unattributed_in_bytes_total 0\n"));
    };
    reload(&runtime);
    let mut query = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    query.extend_from_slice(b"\x08listener\x07example\x04test\0\0\x01\0\x01");
    let valid_response = |response: &[u8]| {
        assert_eq!(&response[..2], &query[..2]);
        assert_eq!(&response[6..8], &[0, 1]);
        assert_eq!(&response[response.len() - 4..], &[203, 0, 113, 15]);
    };
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut buffer = [0; 512];
    let mut sent = 0;
    let mut received = 0;
    for _ in 0..2 {
        peer.send_to(&query, address).unwrap();
        let (length, source) = peer.recv_from(&mut buffer).unwrap();
        assert_eq!(source, address);
        valid_response(&buffer[..length]);
        sent += length;
        received += query.len();
        assert_counters(&runtime, sent, received);
        reload(&runtime);
        assert_counters(&runtime, sent, received);
    }
    let mut stream = TcpStream::connect(address).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    for _ in 0..2 {
        stream
            .write_all(&(query.len() as u16).to_be_bytes())
            .unwrap();
        stream.write_all(&query).unwrap();
        let mut header = [0; 2];
        stream.read_exact(&mut header).unwrap();
        let length = u16::from_be_bytes(header) as usize;
        stream.read_exact(&mut buffer[..length]).unwrap();
        valid_response(&buffer[..length]);
        sent += length + 2;
        received += query.len() + 2;
        assert_counters(&runtime, sent, received);
    }
    drop(stream);
    runtime.restart();
    assert!(!metrics(&runtime).contains("surge_interface_in_bytes_total{interface=\"lo0\"}"));
    peer.send_to(&query, address).unwrap();
    let (length, _) = peer.recv_from(&mut buffer).unwrap();
    valid_response(&buffer[..length]);
    assert_counters(&runtime, length, query.len());
}

#[test]
fn ip_rewrite_does_not_intercept_explicit_proxy_and_metrics_decode_without_new_field() {
    let runtime = RunningSpike::start();
    let profile = runtime.root.join("profile.conf");
    let mut source = std::fs::read_to_string(&profile).unwrap();
    source.push_str("\n[IP Rewrite]\n0.0.0.0/0 = drop\n::/0 = drop\n");
    std::fs::write(&profile, source).unwrap();
    let reloaded: serde_json::Value = serde_json::from_str(
        &runtime
            .client()
            .post(format!("{}/spike/reload", runtime.base_url))
            .bearer_auth(CONTROL_PASSWORD)
            .send()
            .unwrap()
            .error_for_status()
            .unwrap()
            .text()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(reloaded["classification"], "hot_apply");
    assert!(
        reloaded["hot_applied"]
            .as_array()
            .unwrap()
            .iter()
            .any(|change| change["field"] == "snapshot.ip_rewrite")
    );
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        listener.set_nonblocking(true).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut stream = loop {
            if let Ok((stream, _)) = listener.accept() {
                break stream;
            }
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        };
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut request = [0; 4096];
        assert!(stream.read(&mut request).unwrap() > 0);
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .unwrap();
    });
    let client = reqwest::blocking::Client::builder()
        .proxy(reqwest::Proxy::all(format!("http://{}", runtime.mixed_address)).unwrap())
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    assert_eq!(
        client
            .get(format!("http://{address}/"))
            .send()
            .unwrap()
            .error_for_status()
            .unwrap()
            .text()
            .unwrap(),
        "ok"
    );
    server.join().unwrap();
    let response = runtime
        .client()
        .get(format!("{}/spike/metrics.json", runtime.base_url))
        .bearer_auth(CONTROL_PASSWORD)
        .send()
        .unwrap()
        .text()
        .unwrap();
    let mut value: serde_json::Value = serde_json::from_str(&response).unwrap();
    assert_eq!(
        value["ip_rewrite"],
        serde_json::json!({
            "reflect_packets_total": 0, "reject_packets_total": 0,
            "drop_packets_total": 0, "response_drops_total": 0,
        })
    );
    value.as_object_mut().unwrap().remove("ip_rewrite");
    let old: spike_core::runtime::ControlMetrics = serde_json::from_value(value).unwrap();
    assert_eq!(
        old.ip_rewrite,
        spike_core::runtime::ControlIpRewriteMetrics::default()
    );
}

#[test]
fn compatible_metrics_serve_text_and_limit_query_auth_to_scraping() {
    const PASSWORD: &str = "mock+secret/=";
    let runtime = RunningSpike::start_with_password(Some(PASSWORD));
    let client = runtime.client();
    for path in ["/v1/metrics", "/metrics"] {
        let response = client
            .get(format!("{}{path}", runtime.base_url))
            .query(&[("x-key", PASSWORD)])
            .send()
            .unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(allow_origin(&response).unwrap(), "*");
        assert_eq!(response.headers()["spike-control-api-version"], "1");
        assert_eq!(
            response.headers()["content-type"],
            "text/plain; version=0.0.4; charset=utf-8"
        );
        let text = response.text().unwrap();
        assert!(text.contains("spike_build_info{"));
        assert!(text.contains("surge_build_info{version=\""));
        for name in [
            "surge_active_requests",
            "surge_dns_cache_entries",
            "surge_active_bans",
        ] {
            assert!(text.contains(&format!("{name} 0\n")), "{text}");
        }
        assert!(
            text.lines()
                .find_map(|line| line.strip_prefix("surge_uptime_seconds "))
                .unwrap()
                .parse::<u64>()
                .is_ok()
        );
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        assert!(
            text.lines()
                .find_map(|line| line.strip_prefix("surge_memory_bytes "))
                .unwrap()
                .parse::<u64>()
                .unwrap()
                > 0
        );
        assert!(!text.contains(PASSWORD));
        assert!(!text.contains("outbound-secret"));
        for key in [None, Some("wrong-secret")] {
            let mut request = client.get(format!("{}{path}", runtime.base_url));
            if let Some(key) = key {
                request = request.query(&[("x-key", key)]);
            }
            let response = request.send().unwrap();
            assert_eq!(response.status(), 401);
            assert_eq!(allow_origin(&response).unwrap(), "*");
        }
        assert_eq!(
            client
                .get(format!("{}{path}", runtime.base_url))
                .bearer_auth(PASSWORD)
                .send()
                .unwrap()
                .status(),
            200
        );
    }
    for path in [
        "/spike/metrics",
        "/spike/metrics.json",
        "/spike/status",
        "/v1/policies",
        "/v1/geoip",
    ] {
        assert_eq!(
            client
                .get(format!("{}{path}", runtime.base_url))
                .query(&[("x-key", PASSWORD)])
                .send()
                .unwrap()
                .status(),
            401,
            "{path}"
        );
    }
    for method in [reqwest::Method::POST, reqwest::Method::HEAD] {
        assert_eq!(
            client
                .request(method, format!("{}/v1/metrics", runtime.base_url))
                .query(&[("x-key", PASSWORD)])
                .send()
                .unwrap()
                .status(),
            401
        );
    }
    assert_eq!(
        client
            .get(format!("{}/v1/metrics", runtime.base_url))
            .query(&[("x-key", "wrong-secret"), ("x-key", PASSWORD)])
            .send()
            .unwrap()
            .status(),
        401
    );
    #[cfg(feature = "scripting")]
    {
        let response = client.post(format!("{}/v1/scripting/evaluate", runtime.base_url))
            .bearer_auth(PASSWORD).header("Content-Type", "application/json")
            .body(serde_json::json!({"mock_type":"generic", "script_text":"$httpAPI(\"GET\",\"/v1/metrics\",{},function(data){$done(data);});"}).to_string()).send().unwrap();
        assert_eq!(response.status(), 200);
        let script: serde_json::Value = serde_json::from_str(&response.text().unwrap()).unwrap();
        assert_eq!(script["ok"], true, "{script}");
        assert!(
            script["result"]
                .as_str()
                .unwrap()
                .contains("surge_active_requests 0\n")
        );
    }
}

#[test]
fn passwordless_metrics_preserve_local_host_and_origin_guards() {
    let runtime = RunningSpike::start_with_password(None);
    let client = runtime.client();
    for path in ["/v1/metrics", "/metrics"] {
        let url = format!("{}{path}", runtime.base_url);
        assert_eq!(client.get(&url).send().unwrap().status(), 200);
        assert_eq!(
            client
                .get(&url)
                .header("Origin", &runtime.base_url)
                .send()
                .unwrap()
                .status(),
            200
        );
        assert_eq!(
            client
                .get(&url)
                .header("Origin", "https://untrusted.example.test")
                .send()
                .unwrap()
                .status(),
            403
        );
        assert_eq!(
            client
                .get(&url)
                .header("Host", "untrusted.example.test")
                .send()
                .unwrap()
                .status(),
            421
        );
    }
}

#[test]
fn concurrent_daemons_can_share_a_cache_without_startup_failure() {
    let owner = RunningSpike::start();
    let cache = owner.root.join("cache");
    let runtimes = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(|| RunningSpike::start_with_cache(Some(CONTROL_PASSWORD), Some(&cache)))
            })
            .collect();
        workers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .collect::<Vec<_>>()
    });
    for runtime in runtimes {
        let response = runtime
            .client()
            .get(format!("{}/spike/status", runtime.base_url))
            .bearer_auth(CONTROL_PASSWORD)
            .send()
            .unwrap();
        assert!(response.status().is_success());
    }
}

#[test]
fn event_cursor_recovers_across_real_daemon_restart() {
    use std::io::{BufRead, BufReader};
    let mut runtime = RunningSpike::start();
    let client = runtime.client();
    let snapshot = |path: &str| -> serde_json::Value {
        let response = client
            .get(format!("{}{path}", runtime.base_url))
            .bearer_auth(CONTROL_PASSWORD)
            .send()
            .unwrap();
        serde_json::from_str(&response.text().unwrap()).unwrap()
    };
    let old = snapshot("/spike/events?limit=1")["event_namespace"]
        .as_str()
        .unwrap()
        .to_owned();
    runtime.restart();
    let snapshot = |path: &str| -> serde_json::Value {
        let response = client
            .get(format!("{}{path}", runtime.base_url))
            .bearer_auth(CONTROL_PASSWORD)
            .send()
            .unwrap();
        serde_json::from_str(&response.text().unwrap()).unwrap()
    };
    let set_mode = |mode: &str| {
        assert_eq!(
            client
                .post(format!("{}/v1/outbound", runtime.base_url))
                .bearer_auth(CONTROL_PASSWORD)
                .header("Content-Type", "application/json")
                .body(format!(r#"{{"mode":"{mode}"}}"#))
                .send()
                .unwrap()
                .status(),
            200
        );
    };
    for _ in 0..4 {
        set_mode("direct");
        set_mode("rule");
    }
    let fresh = snapshot("/spike/events?limit=1");
    let namespace = fresh["event_namespace"].as_str().unwrap();
    assert_ne!(old, namespace);
    assert!(fresh["sequence"].as_u64().unwrap() > 1);
    assert_eq!(
        snapshot("/spike/logs?limit=1")["event_namespace"],
        namespace
    );

    for after in [100_000, 1] {
        let response = client
            .get(format!(
                "{}/spike/events/stream?after={after}&namespace={old}",
                runtime.base_url
            ))
            .bearer_auth(CONTROL_PASSWORD)
            .send()
            .unwrap();
        assert_eq!(response.status(), 200);
        let mut lines = BufReader::new(response).lines();
        let mut next_data = || -> serde_json::Value {
            loop {
                let line = lines.next().expect("SSE closed").unwrap();
                if let Some(data) = line.strip_prefix("data: ") {
                    return serde_json::from_str(data).unwrap();
                }
            }
        };
        let hello = next_data();
        assert_eq!(hello["event_namespace"], namespace);
        assert_eq!(hello["reset"], true);
        assert_eq!(hello["resume_after"], 0);
        set_mode("direct");
        let marker = snapshot("/spike/events?limit=1")["sequence"]
            .as_u64()
            .unwrap();
        loop {
            let event = next_data();
            assert_eq!(event["event_namespace"], namespace);
            if event["sequence"] == marker {
                break;
            }
        }
        set_mode("rule");
    }
    let response = snapshot(&format!("/spike/events?after=1&namespace={old}&limit=1000"));
    assert_eq!(response["event_namespace"], namespace);
    assert!(!response["events"].as_array().unwrap().is_empty());
}

#[test]
fn passwordless_tcp_rejects_cross_origin_reads_and_mutations() {
    let runtime = RunningSpike::start_with_password(None);
    let client = runtime.client();
    let endpoint = format!("{}/v1/outbound", runtime.base_url);
    let initial = client.get(&endpoint).send().unwrap().text().unwrap();
    let wrong_scheme = runtime.base_url.replacen("http:", "https:", 1);
    for origin in [
        "https://untrusted.example.test",
        "null",
        TEST_ORIGIN,
        &wrong_scheme,
    ] {
        let response = client
            .get(&endpoint)
            .header("Origin", origin)
            .send()
            .unwrap();
        assert_eq!(response.status(), 403, "origin={origin}");
        let response = client
            .post(&endpoint)
            .header("Origin", origin)
            .header("Content-Type", "application/json")
            .body(r#"{"mode":"direct"}"#)
            .send()
            .unwrap();
        assert_eq!(response.status(), 403, "origin={origin}");
        assert_eq!(
            client.get(&endpoint).send().unwrap().text().unwrap(),
            initial
        );
    }
    let response = client
        .post(&endpoint)
        .header("Origin", &runtime.base_url)
        .header("Content-Type", "application/json")
        .body(r#"{"mode":"direct"}"#)
        .send()
        .unwrap();
    assert_eq!(response.status(), 200);
    let response = client
        .get(&endpoint)
        .header("Origin", &runtime.base_url)
        .send()
        .unwrap();
    assert_eq!(response.status(), 200);
    let body: serde_json::Value = serde_json::from_str(&response.text().unwrap()).unwrap();
    assert_eq!(body["mode"], "direct");
}

#[test]
fn empty_password_keeps_the_passwordless_origin_guard() {
    let runtime = RunningSpike::start_with_password(Some(""));
    let endpoint = format!("{}/v1/outbound", runtime.base_url);
    let response = runtime
        .client()
        .post(&endpoint)
        .header("Origin", "https://untrusted.example.test")
        .basic_auth("", Some(""))
        .header("Content-Type", "application/json")
        .body(r#"{"mode":"direct"}"#)
        .send()
        .unwrap();
    assert_eq!(response.status(), 403);
    let response = runtime
        .client()
        .get(&endpoint)
        .header("Host", "attacker.example.test")
        .send()
        .unwrap();
    assert_eq!(response.status(), 421);
}

#[test]
fn loopback_cross_origin_password_guesses_are_banned_without_banning_native_clients() {
    let runtime = RunningSpike::start();
    let client = runtime.client();
    let endpoint = format!("{}/spike/status", runtime.base_url);
    let guess = |password: &str| {
        client
            .get(&endpoint)
            .header("Origin", "https://untrusted.example.test")
            .bearer_auth(password)
            .send()
            .unwrap()
            .status()
    };
    for _ in 0..4 {
        assert_eq!(guess("wrong-secret"), 401);
    }
    assert_eq!(guess("wrong-secret"), 429);
    assert_eq!(guess(CONTROL_PASSWORD), 429);
    let native = client
        .get(&endpoint)
        .bearer_auth(CONTROL_PASSWORD)
        .send()
        .unwrap();
    assert_eq!(native.status(), 200);
}

#[test]
fn authenticated_cross_origin_mutations_still_require_the_password() {
    let runtime = RunningSpike::start();
    let endpoint = format!("{}/v1/outbound", runtime.base_url);
    for (password, expected) in [("wrong-secret", 401), (CONTROL_PASSWORD, 200)] {
        let response = runtime
            .client()
            .post(&endpoint)
            .header("Origin", TEST_ORIGIN)
            .bearer_auth(password)
            .header("Content-Type", "application/json")
            .body(r#"{"mode":"direct"}"#)
            .send()
            .unwrap();
        assert_eq!(response.status(), expected);
    }
}

/// Layer-order regression: an OPTIONS preflight with no credentials must be
/// short-circuited by the CORS layer before `control_guard` gets to 401 it.
#[test]
fn preflight_bypasses_auth() {
    let runtime = RunningSpike::start();
    let response = runtime
        .client()
        .request(
            reqwest::Method::OPTIONS,
            format!("{}/spike/select", runtime.base_url),
        )
        .header("Origin", TEST_ORIGIN)
        .header("Access-Control-Request-Method", "POST")
        .header(
            "Access-Control-Request-Headers",
            "authorization,content-type",
        )
        .send()
        .unwrap();
    assert_eq!(
        response.status(),
        200,
        "preflight must not hit the auth guard"
    );
    assert_eq!(
        allow_origin(&response).map(HeaderValue::as_bytes),
        Some(b"*".as_slice())
    );
    let allow_methods = response
        .headers()
        .get("access-control-allow-methods")
        .unwrap()
        .to_str()
        .unwrap()
        .to_ascii_lowercase();
    assert!(
        allow_methods
            .split(',')
            .any(|method| method.trim() == "post"),
        "allow-methods must include POST: {allow_methods}"
    );
    let allow_headers = response
        .headers()
        .get("access-control-allow-headers")
        .unwrap()
        .to_str()
        .unwrap()
        .to_ascii_lowercase();
    for requested in ["authorization", "content-type"] {
        assert!(
            allow_headers
                .split(',')
                .any(|header| header.trim() == requested),
            "allow-headers must include {requested} (case-insensitive): {allow_headers}"
        );
    }
}

#[test]
fn cross_origin_authorized_read() {
    let runtime = RunningSpike::start();
    let response = runtime
        .client()
        .get(format!("{}/spike/status", runtime.base_url))
        .header("Origin", TEST_ORIGIN)
        .bearer_auth(CONTROL_PASSWORD)
        .send()
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(
        allow_origin(&response).map(HeaderValue::as_bytes),
        Some(b"*".as_slice())
    );
    let body: serde_json::Value = serde_json::from_str(&response.text().unwrap()).unwrap();
    assert_eq!(body["revision"], 1);
}

/// The connection screen must be able to read "secret rejected" cross-origin,
/// so the CORS header has to ride along on error responses. The 401 itself is
/// status-only (empty body with `WWW-Authenticate`); the frontend maps the
/// status, not a parsed body.
#[test]
fn cross_origin_unauthorized_error_is_readable() {
    let runtime = RunningSpike::start();
    let response = runtime
        .client()
        .get(format!("{}/spike/status", runtime.base_url))
        .header("Origin", TEST_ORIGIN)
        .bearer_auth("definitely-wrong-secret")
        .send()
        .unwrap();
    assert_eq!(response.status(), 401);
    assert_eq!(
        allow_origin(&response).map(HeaderValue::as_bytes),
        Some(b"*".as_slice())
    );
    assert!(response.text().unwrap().is_empty());
}

/// SSE responses are plain tower-http responses on the way out; the CORS
/// headers must be present before the body is consumed.
#[test]
fn sse_stream_response_carries_cors_headers() {
    let runtime = RunningSpike::start();
    let response = runtime
        .client()
        .get(format!("{}/spike/logs/stream?after=0", runtime.base_url))
        .header("Origin", TEST_ORIGIN)
        .bearer_auth(CONTROL_PASSWORD)
        .send()
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(
        allow_origin(&response).map(HeaderValue::as_bytes),
        Some(b"*".as_slice())
    );
    assert_eq!(
        response
            .headers()
            .get("content-type")
            .unwrap()
            .to_str()
            .unwrap(),
        "text/event-stream"
    );
    // Dropping the response closes the stream; no need to drain it.
}

/// The fallback handler must also pass through the CORS layer.
#[test]
fn cors_headers_on_not_found() {
    let runtime = RunningSpike::start();
    let response = runtime
        .client()
        .get(format!("{}/spike/definitely-missing", runtime.base_url))
        .header("Origin", TEST_ORIGIN)
        .bearer_auth(CONTROL_PASSWORD)
        .send()
        .unwrap();
    assert_eq!(response.status(), 404);
    assert_eq!(
        allow_origin(&response).map(HeaderValue::as_bytes),
        Some(b"*".as_slice())
    );
    let body: serde_json::Value = serde_json::from_str(&response.text().unwrap()).unwrap();
    assert_eq!(body["ok"], false);
}
