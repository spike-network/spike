use std::net::{Ipv4Addr, TcpListener as StdTcpListener};
use std::path::PathBuf;
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

struct RunningSpike {
    child: Child,
    profile: PathBuf,
}

impl Drop for RunningSpike {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.profile);
    }
}

fn reserve_ports(count: usize) -> Vec<u16> {
    let listeners: Vec<_> = (0..count)
        .map(|_| StdTcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap())
        .collect();
    listeners
        .iter()
        .map(|listener| listener.local_addr().unwrap().port())
        .collect()
}

async fn wait_for_listener(runtime: &mut RunningSpike, port: u16) {
    for _ in 0..120 {
        if TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .is_ok()
        {
            return;
        }
        if let Some(status) = runtime.child.try_wait().unwrap() {
            panic!("Spike exited before port forward became ready: {status}");
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("port forward on {port} did not become ready");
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

    let profile = std::env::temp_dir().join(format!(
        "spike-port-forward-{}-{}-{}.conf",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
        NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::write(
        &profile,
        format!(
            "[General]\nloglevel = error\nhttp-api=mock-secret@127.0.0.1:1\n\
             [Port Forwarding]\n\
             127.0.0.1:{} 127.0.0.1:{target_port} policy=DIRECT\n\
             127.0.0.1:{} 127.0.0.1:{target_port}\n\
             [Rule]\nDEST-PORT,{target_port},DIRECT\nFINAL,REJECT\n",
            ports[0], ports[1]
        ),
    )
    .unwrap();
    let child = spike_command()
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
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut runtime = RunningSpike { child, profile };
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
    let profile = std::env::temp_dir().join(format!(
        "spike-port-forward-effective-{}-{}-{}.conf",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
        NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::write(
        &profile,
        format!(
            "[Port Forwarding]\n127.0.0.1:{} service.example.test:443 policy=DIRECT\n[Rule]\nFINAL,DIRECT\n",
            ports[0]
        ),
    )
    .unwrap();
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
    let _ = std::fs::remove_file(&profile);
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
