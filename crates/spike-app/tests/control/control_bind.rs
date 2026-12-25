//! A control API that cannot bind must fail startup, not leave a running
//! engine without its control plane.

#[path = "../support/runtime.rs"]
mod runtime;

use runtime::{ChildGuard, TempRoot, reserve_port, spike_command_in};
use std::net::{Ipv4Addr, TcpListener};
use std::time::Duration;

#[test]
fn busy_control_api_port_fails_startup() {
    let held = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let api_port = held.local_addr().unwrap().port();
    let mixed_port = reserve_port();
    let root = TempRoot::new("control-bind");
    let profile = root.write_profile("[General]\nloglevel = error\n[Rule]\nFINAL,DIRECT\n");
    let mut command = spike_command_in(&root);
    command.args([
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
    ]);
    let mut child = ChildGuard::spawn_piped_stderr(&mut command);

    let status = child.expect_exit(
        "Spike must stop when its control API port is busy",
        Duration::from_secs(20),
    );
    let stderr = child.read_stderr();
    drop(held);
    assert!(!status.success());
    assert!(stderr.contains("bind control API"), "{stderr}");
}
