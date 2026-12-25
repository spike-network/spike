#[path = "../support/runtime.rs"]
mod runtime;

use runtime::{ChildGuard, TempRoot, reserve_ports, spike_command};
use std::net::Ipv4Addr;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn wait_for_listener(runtime: &mut ChildGuard, port: u16) {
    runtime
        .wait_for_tcp_async((Ipv4Addr::LOCALHOST, port), Duration::from_secs(3))
        .await;
}

async fn assert_round_trip(port: u16, payload: &[u8]) {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .await
        .unwrap();
    stream.write_all(payload).await.unwrap();
    let mut response = vec![0_u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response, payload);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forwards_with_fixed_policy_and_rule_matching() {
    spike_core::runtime::ensure_rustls_provider();
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let target_port = target.local_addr().unwrap().port();
    let ports = reserve_ports(4);
    let target_task = tokio::spawn(async move {
        loop {
            let (mut stream, _) = target.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buffer = [0_u8; 64];
                loop {
                    let read = stream.read(&mut buffer).await.unwrap();
                    if read == 0 {
                        return;
                    }
                    stream.write_all(&buffer[..read]).await.unwrap();
                }
            });
        }
    });

    let root = TempRoot::new("spike-port-forward");
    let profile = root.write_profile(format!(
        "[General]\nloglevel = error\nhttp-api=mock-secret@127.0.0.1:1\n\
         [Port Forwarding]\n\
         127.0.0.1:{} 127.0.0.1:{target_port} policy=DIRECT\n\
         127.0.0.1:{} 127.0.0.1:{target_port}\n\
         [Rule]\nDEST-PORT,{target_port},DIRECT\nFINAL,REJECT\n",
        ports[0], ports[1]
    ));
    let mut command = spike_command();
    command
        .args([
            "run",
            "--file",
            profile.to_str().unwrap(),
            "--listen",
            "127.0.0.1",
            "--http-port",
            &ports[2].to_string(),
            "--api-port",
            &ports[3].to_string(),
            "--no-profile-watch",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut runtime = ChildGuard::spawn(&mut command);
    wait_for_listener(&mut runtime, ports[0]).await;
    wait_for_listener(&mut runtime, ports[1]).await;

    assert_round_trip(ports[0], b"fixed policy").await;
    assert_round_trip(ports[1], b"rule selected").await;
    #[cfg(target_os = "macos")]
    {
        let text = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap()
            .get(format!("http://127.0.0.1:{}/v1/metrics", ports[3]))
            .bearer_auth("mock-secret")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .text()
            .await
            .unwrap();
        let expected = 2 * (b"fixed policy".len() + b"rule selected".len());
        for direction in ["in", "out"] {
            assert!(
                text.contains(&format!(
                    "surge_interface_{direction}_bytes_total{{interface=\"lo0\"}} {expected}\n"
                )),
                "each accepted and outbound socket must count once: {text}"
            );
        }
    }
    target_task.abort();
    let _ = target_task.await;
}

#[test]
fn effective_config_lists_port_forward_listener() {
    let ports = reserve_ports(2);
    let root = TempRoot::new("spike-port-forward-effective");
    let profile = root.write_profile(format!(
        "[Port Forwarding]\n127.0.0.1:{} service.example.test:443 policy=DIRECT\n[Rule]\nFINAL,DIRECT\n",
        ports[0]
    ));
    let output = spike_command()
        .args([
            "effective",
            "--file",
            profile.to_str().unwrap(),
            "--listen",
            "127.0.0.1",
            "--http-port",
            &ports[1].to_string(),
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(
        json["listeners"]
            .as_array()
            .unwrap()
            .iter()
            .any(|listener| {
                listener["kind"] == "port-forward"
                    && listener["address"] == format!("127.0.0.1:{}", ports[0])
            })
    );
}
