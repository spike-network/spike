//! A control API that cannot bind must fail startup, not leave a running
//! engine without its control plane.

use std::io::Read;
use std::net::{Ipv4Addr, TcpListener};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[test]
fn busy_control_api_port_fails_startup() {
    let held = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let api_port = held.local_addr().unwrap().port();
    let mixed_port = {
        let probe = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        probe.local_addr().unwrap().port()
    };
    let root = std::env::temp_dir().join(format!(
        "control-bind-{}-{:032x}",
        std::process::id(),
        rand::random::<u128>()
    ));
    std::fs::create_dir(&root).unwrap();
    let profile = root.join("profile.conf");
    std::fs::write(
        &profile,
        "[General]\nloglevel = error\n[Rule]\nFINAL,DIRECT\n",
    )
    .unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_spike"))
        .env("XDG_CACHE_HOME", root.join("cache"))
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
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(20);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            let _ = std::fs::remove_dir_all(&root);
            panic!("Spike kept running although its control API port was busy");
        }
        std::thread::sleep(Duration::from_millis(25));
    };
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    drop(held);
    let _ = std::fs::remove_dir_all(&root);
    assert!(!status.success());
    assert!(stderr.contains("bind control API"), "{stderr}");
}
