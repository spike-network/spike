//! End-to-end contract for the `/spike/*` HTTP API compatibility surface.

use reqwest::blocking::Client;
use serde_json::Value;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const CONTROL_PASSWORD: &str = "control-secret";

struct RunningSpike {
    child: Child,
    profile: PathBuf,
    base_url: String,
}

impl RunningSpike {
    fn start() -> Self {
        spike_core::runtime::ensure_rustls_provider();
        let listeners: Vec<_> = (0..2)
            .map(|_| TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap())
            .collect();
        let ports: Vec<_> = listeners
            .iter()
            .map(|listener| listener.local_addr().unwrap().port())
            .collect();
        drop(listeners);
        let mixed_port = ports[0];
        let api_port = ports[1];
        let profile = std::env::temp_dir().join(format!(
            "spike-api-{}-{}.conf",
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
                 [Proxy]\nA = http, 127.0.0.1, 8001\nB = http, 127.0.0.1, 8002\n\
                 [Proxy Group]\nSelect = select, A, B, DIRECT\n\
                 [Rule]\nFINAL,Select\n"
            ),
        )
        .unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_spike"))
            .args([
                "run",
                "--file",
                profile.to_str().unwrap(),
                "--listen",
                "127.0.0.1",
                "--mixed-port",
                &mixed_port.to_string(),
                "--api-port",
                &api_port.to_string(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, api_port));
        let mut runtime = Self {
            child,
            profile,
            base_url: format!("http://{address}"),
        };
        for _ in 0..200 {
            if TcpStream::connect(address).is_ok() {
                return runtime;
            }
            if let Some(status) = runtime.child.try_wait().unwrap() {
                panic!("Spike exited before /spike API startup: {status}");
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        panic!("Spike /spike API did not start on {address}");
    }
}

impl Drop for RunningSpike {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.profile);
    }
}

fn response_json(response: reqwest::blocking::Response) -> Value {
    serde_json::from_reader(response).unwrap()
}

fn post_json(client: &Client, url: String, body: Value) -> reqwest::blocking::RequestBuilder {
    client
        .post(url)
        .header("content-type", "application/json")
        .body(body.to_string())
}

#[test]
fn spike_api_maps_control_state_without_renaming_native_routes() {
    let runtime = RunningSpike::start();
    let client = Client::builder()
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();

    let unauthenticated = client
        .get(format!("{}/spike/outbound", runtime.base_url))
        .send()
        .unwrap();
    assert_eq!(unauthenticated.status(), reqwest::StatusCode::UNAUTHORIZED);

    let outbound = response_json(
        client
            .get(format!("{}/spike/outbound", runtime.base_url))
            .header("X-Key", CONTROL_PASSWORD)
            .send()
            .unwrap(),
    );
    assert_eq!(outbound, serde_json::json!({ "mode": "rule" }));

    let global = response_json(
        post_json(
            &client,
            format!("{}/spike/outbound/global", runtime.base_url),
            serde_json::json!({ "policy": "A" }),
        )
        .header("X-Key", CONTROL_PASSWORD)
        .send()
        .unwrap(),
    );
    assert_eq!(global, serde_json::json!({ "policy": "A" }));

    let outbound = response_json(
        client
            .get(format!("{}/spike/outbound", runtime.base_url))
            .header("X-Key", CONTROL_PASSWORD)
            .send()
            .unwrap(),
    );
    assert_eq!(outbound, serde_json::json!({ "mode": "proxy" }));

    let outbound = response_json(
        post_json(
            &client,
            format!("{}/spike/outbound", runtime.base_url),
            serde_json::json!({ "mode": "rule" }),
        )
        .header("X-Key", CONTROL_PASSWORD)
        .send()
        .unwrap(),
    );
    assert_eq!(outbound, serde_json::json!({ "mode": "rule" }));

    let selected = response_json(
        client
            .get(format!(
                "{}/spike/policy_groups/select?group_name=Select&x-key={CONTROL_PASSWORD}",
                runtime.base_url
            ))
            .send()
            .unwrap(),
    );
    assert_eq!(selected, serde_json::json!({ "policy": "A" }));

    let selected = response_json(
        post_json(
            &client,
            format!("{}/spike/policy_groups/select", runtime.base_url),
            serde_json::json!({ "group_name": "Select", "policy": "B" }),
        )
        .header("X-Key", CONTROL_PASSWORD)
        .send()
        .unwrap(),
    );
    assert_eq!(selected, serde_json::json!({ "policy": "B" }));

    let feature = response_json(
        client
            .get(format!(
                "{}/spike/features/scripting?x-key={CONTROL_PASSWORD}",
                runtime.base_url
            ))
            .send()
            .unwrap(),
    );
    assert_eq!(feature, serde_json::json!({ "enabled": false }));

    let rejected = post_json(
        &client,
        format!("{}/spike/features/system_proxy", runtime.base_url),
        serde_json::json!({ "enabled": true }),
    )
    .header("X-Key", CONTROL_PASSWORD)
    .send()
    .unwrap();
    assert_eq!(rejected.status(), reqwest::StatusCode::BAD_REQUEST);

    let not_found = client
        .get(format!("{}/spike/not-mapped", runtime.base_url))
        .header("X-Key", CONTROL_PASSWORD)
        .send()
        .unwrap();
    assert_eq!(not_found.status(), reqwest::StatusCode::NOT_FOUND);

    let native = response_json(
        client
            .get(format!("{}/outbound", runtime.base_url))
            .bearer_auth(CONTROL_PASSWORD)
            .send()
            .unwrap(),
    );
    assert_eq!(native["schema_version"], 1);
    assert_eq!(native["mode"], "rule");
}
