use super::*;
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::{JoinHandle, JoinSet};

struct Proxies {
    runtime: tokio::runtime::Runtime,
    addresses: Vec<SocketAddr>,
    requests: Arc<Mutex<Vec<(usize, String)>>>,
    tasks: Vec<JoinHandle<()>>,
}

impl Proxies {
    fn start() -> Self {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let listeners = runtime.block_on(async {
            let mut listeners = Vec::new();
            for _ in 0..4 {
                listeners.push(
                    tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                        .await
                        .unwrap(),
                );
            }
            listeners
        });
        let addresses = listeners
            .iter()
            .map(|listener| listener.local_addr().unwrap())
            .collect::<Vec<_>>();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let tasks = listeners.into_iter().enumerate().map(|(index, listener)| {
            let destinations = addresses.clone();
            let requests = Arc::clone(&requests);
            runtime.spawn(async move {
                let mut clients = JoinSet::new();
                loop {
                    tokio::select! {
                        accepted = listener.accept(), if clients.len() < 16 => {
                            let (stream, _) = accepted.unwrap();
                            let destinations = destinations.clone();
                            let requests = Arc::clone(&requests);
                            clients.spawn(async move {
                                tokio::time::timeout(Duration::from_secs(10), serve_proxy(stream, index, destinations, requests)).await.unwrap();
                            });
                        }
                        completed = clients.join_next(), if !clients.is_empty() => {
                            completed.unwrap().unwrap();
                        }
                    }
                }
            })
        }).collect();
        Self {
            runtime,
            addresses,
            requests,
            tasks,
        }
    }

    fn probe_count(&self) -> usize {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, line)| line.starts_with("HEAD http://probe.example.test/"))
            .count()
    }

    fn assert_running(&self) {
        assert!(
            self.tasks.iter().all(|task| !task.is_finished()),
            "proxy fixture failed"
        );
    }
}

impl Drop for Proxies {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
        self.runtime.block_on(async {
            for task in self.tasks.drain(..) {
                let _ = task.await;
            }
        });
    }
}

async fn serve_proxy(
    mut stream: tokio::net::TcpStream,
    index: usize,
    destinations: Vec<SocketAddr>,
    requests: Arc<Mutex<Vec<(usize, String)>>>,
) {
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") {
        assert!(request.len() < 8192);
        request.push(stream.read_u8().await.unwrap());
    }
    let request = String::from_utf8(request).unwrap();
    let line = request.lines().next().unwrap().to_owned();
    {
        let mut requests = requests.lock().unwrap();
        assert!(requests.len() < 1024);
        requests.push((index, line.clone()));
    }
    if line.starts_with("CONNECT ") {
        let address: SocketAddr = line.split_whitespace().nth(1).unwrap().parse().unwrap();
        assert!(address.ip().is_loopback() && destinations.contains(&address));
        let mut upstream = tokio::net::TcpStream::connect(address).await.unwrap();
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .unwrap();
        let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
    } else {
        assert!(
            line.starts_with("HEAD http://probe.example.test/")
                || line.starts_with("HEAD http://request.example.test/")
        );
        stream
            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
    }
}

fn profile(proxies: &Proxies, change: &str) -> String {
    let leaf_port = proxies.addresses[usize::from(change == "endpoint")].port();
    let other_port = proxies.addresses[1].port();
    let relay_a = proxies.addresses[2].port();
    let relay_b = proxies.addresses[3].port();
    let password = if change == "password" {
        "mock-two"
    } else {
        "mock-one"
    };
    let test_path = if change == "test-url" { "two" } else { "one" };
    let underlying = if change == "underlying" {
        "RelayB"
    } else {
        "RelayA"
    };
    let hidden = if change == "hidden" { "true" } else { "false" };
    format!(
        "[General]\nloglevel=error\nhttp-api={CONTROL_PASSWORD}@127.0.0.1:1\ntest-timeout=3\n\
         [Proxy]\nLeaf=http,127.0.0.1,{leaf_port},username=mock-user,password={password},test-url=http://probe.example.test/{test_path}\n\
         Other=http,127.0.0.1,{other_port},test-url=http://probe.example.test/other\n\
         RelayA=http,127.0.0.1,{relay_a}\nRelayB=http,127.0.0.1,{relay_b}\n\
         [Proxy Group]\nGroup=url-test,Leaf,evaluate-before-use=true,interval=3600,hidden={hidden}\n\
         Via=url-test,Leaf,underlying-proxy={underlying},evaluate-before-use=true,interval=3600\n\
         Untouched=url-test,Other,evaluate-before-use=true,interval=3600\n\
         Chosen=select,Leaf,Other\n[Rule]\nFINAL,Via\n"
    )
}

fn get(runtime: &RunningSpike, client: &Client, path: &str) -> Value {
    response_json(
        client
            .get(format!("{}{path}", runtime.base_url))
            .bearer_auth(CONTROL_PASSWORD)
            .send()
            .unwrap()
            .error_for_status()
            .unwrap(),
    )
}

fn post(runtime: &RunningSpike, client: &Client, path: &str, body: Value) -> Value {
    response_json(
        post_json(client, format!("{}{path}", runtime.base_url), body)
            .bearer_auth(CONTROL_PASSWORD)
            .send()
            .unwrap()
            .error_for_status()
            .unwrap(),
    )
}

fn group(groups: &Value, name: &str) -> Value {
    groups["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|group| group["name"] == name)
        .unwrap()
        .clone()
}

fn observation(groups: &Value, name: &str) -> Value {
    let member = &group(groups, name)["member_info"][0];
    serde_json::json!([
        member["last_test_ok"],
        member["last_test_ms"],
        member["last_test_at_unix_ms"]
    ])
}

fn stop_and_flush(runtime: &mut RunningSpike) {
    // The child remains owned and unreaped until after the signal is delivered.
    assert_eq!(
        unsafe { libc::kill(runtime.child.id() as libc::pid_t, libc::SIGTERM) },
        0
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = runtime.child.try_wait().unwrap() {
            assert!(status.success(), "state-flushing shutdown failed: {status}");
            return;
        }
        assert!(
            Instant::now() < deadline,
            "shutdown exceeded fixture deadline"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn check_configuration_history(restart: bool) {
    let proxies = Proxies::start();
    let mut runtime = RunningSpike::start();
    runtime.command.arg("--no-profile-watch");
    runtime.restart();
    let client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let file = runtime.dir.join("profile.conf");
    for change in [
        "unchanged",
        "endpoint",
        "password",
        "underlying",
        "test-url",
        "hidden",
    ] {
        std::fs::write(&file, profile(&proxies, "unchanged")).unwrap();
        assert_eq!(
            post(&runtime, &client, "/spike/reload", serde_json::json!({}))["ok"],
            true
        );
        for name in ["Group", "Via", "Untouched"] {
            let tested = post(
                &runtime,
                &client,
                "/spike/groups/test",
                serde_json::json!({"group":name}),
            );
            assert_eq!(tested["results"][0]["ok"], true, "{name}: {tested}");
        }
        post(
            &runtime,
            &client,
            "/spike/select",
            serde_json::json!({"group":"Chosen","member":"Other"}),
        );
        let before = get(&runtime, &client, "/spike/groups");
        for name in ["Group", "Via", "Untouched"] {
            assert_eq!(
                observation(&before, name)[0],
                true,
                "missing baseline {name}"
            );
            assert!(observation(&before, name)[2].is_number());
        }
        if restart {
            stop_and_flush(&mut runtime);
        }
        std::fs::write(&file, profile(&proxies, change)).unwrap();
        if restart {
            runtime.child = runtime.command.spawn().unwrap();
            runtime.wait_ready();
        } else {
            assert_eq!(
                post(&runtime, &client, "/spike/reload", serde_json::json!({}))["ok"],
                true
            );
        }
        let after = get(&runtime, &client, "/spike/groups");
        assert_eq!(group(&after, "Chosen")["selected"], "Other");
        assert_eq!(
            observation(&after, "Untouched"),
            observation(&before, "Untouched"),
            "{change}: unrelated observation lost"
        );
        let compatible = matches!(change, "unchanged" | "hidden");
        for name in ["Group", "Via"] {
            if compatible || (change == "underlying" && name == "Group") {
                assert_eq!(
                    observation(&after, name),
                    observation(&before, name),
                    "{change}/{name}"
                );
            } else {
                assert_eq!(
                    observation(&after, name),
                    serde_json::json!([null, null, null]),
                    "{change}/{name}: stale observation survived"
                );
            }
        }
        let status = get(&runtime, &client, "/spike/status");
        let mixed = status["listeners"]
            .as_array()
            .unwrap()
            .iter()
            .find(|listener| listener["kind"] == "mixed")
            .unwrap()["address"]
            .as_str()
            .unwrap();
        let data = Client::builder()
            .proxy(reqwest::Proxy::http(format!("http://{mixed}")).unwrap())
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap();
        let count = proxies.probe_count();
        let request_count = proxies.requests.lock().unwrap().len();
        assert_eq!(
            data.head("http://request.example.test/payload")
                .send()
                .unwrap()
                .status(),
            204
        );
        if compatible {
            assert_eq!(
                proxies.probe_count(),
                count,
                "compatible history unexpectedly re-evaluated"
            );
        } else {
            assert!(
                proxies.probe_count() > count,
                "{change}: old interval skipped evaluate-before-use"
            );
            let requests = proxies.requests.lock().unwrap();
            let new = &requests[request_count..];
            let relay = if change == "underlying" { 3 } else { 2 };
            assert!(
                new.iter()
                    .any(|(index, line)| *index == relay && line.starts_with("CONNECT ")),
                "probe/data omitted expected underlying"
            );
            let leaf = usize::from(change == "endpoint");
            let path = if change == "test-url" { "two" } else { "one" };
            assert!(
                new.iter().any(|(index, line)| *index == leaf
                    && line == &format!("HEAD http://probe.example.test/{path} HTTP/1.1")),
                "probe used wrong endpoint or URL: {new:?}"
            );
        }
        assert_eq!(
            observation(&get(&runtime, &client, "/spike/groups"), "Via")[0],
            true
        );
        proxies.assert_running();
    }
    let before = get(&runtime, &client, "/spike/groups");
    std::fs::write(&file, "#!include missing-history-fixture.conf\n").unwrap();
    let rejected = post_json(
        &client,
        format!("{}/spike/reload", runtime.base_url),
        serde_json::json!({}),
    )
    .bearer_auth(CONTROL_PASSWORD)
    .send()
    .unwrap();
    assert_eq!(rejected.status(), 500);
    assert_eq!(response_json(rejected)["ok"], false);
    let after = get(&runtime, &client, "/spike/groups");
    for name in ["Group", "Via", "Untouched"] {
        assert_eq!(
            observation(&after, name),
            observation(&before, name),
            "failed reload changed {name} history"
        );
    }
    assert_eq!(group(&after, "Chosen")["selected"], "Other");
}

#[test]
fn changed_configuration_invalidates_history_on_real_reload() {
    check_configuration_history(false);
}

#[test]
fn changed_configuration_invalidates_history_on_real_restart() {
    check_configuration_history(true);
}
