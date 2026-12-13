#[path = "support/runtime.rs"]
mod runtime;

use runtime::{ChildGuard, TempRoot, reserve_port, spike_command, test_ca};
use std::process::Stdio;
use std::time::Duration;

const PASSWORD: &str = "mock-secret";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn serves_authenticated_https_with_mitm_ca() {
    spike_core::runtime::ensure_rustls_provider();
    let port = reserve_port();
    let ca = test_ca("Spike Test CA", "control-ca", PASSWORD);
    let root = TempRoot::new("spike-control-tls");
    let profile = root.write_profile(format!(
        "[General]\nhttp-api = {PASSWORD}@127.0.0.1:{port}\nhttp-api-tls = true\n\
         [MITM]\nca-p12 = {}\nca-passphrase = {PASSWORD}\n\
         [Rule]\nFINAL,DIRECT\n",
        ca.p12_base64
    ));
    let mut command = spike_command();
    command
        .args([
            "run",
            "--file",
            profile.to_str().unwrap(),
            "--no-profile-watch",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut runtime = ChildGuard::spawn(&mut command);
    let client = reqwest::Client::builder()
        .add_root_certificate(ca.reqwest_certificate())
        .no_proxy()
        .build()
        .unwrap();
    let url = format!("https://127.0.0.1:{port}/health");
    let mut last_error = None;
    for _ in 0..120 {
        match client.get(&url).bearer_auth(PASSWORD).send().await {
            Ok(response) => {
                assert!(response.status().is_success());
                let body = response.text().await.unwrap();
                assert_eq!(
                    serde_json::from_str::<serde_json::Value>(&body).unwrap()["ok"],
                    true
                );
                return;
            }
            Err(error) => {
                last_error = Some(format!("{error:?}"));
                if let Some(status) = runtime.try_wait().unwrap() {
                    panic!("Spike exited before HTTPS startup: {status}");
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }
    }
    panic!("HTTPS control API did not become ready: {last_error:?}");
}
