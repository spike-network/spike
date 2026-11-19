//! End-to-end contract for persistent gateway device-name overrides.

use spike_control_client::{ControlApiClient, ControlAuth};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const CONTROL_PASSWORD: &str = "mock-secret";

struct Fixture {
    root: PathBuf,
    profile: PathBuf,
    state_root: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "spike-device-control-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let profile = root.join("profile.conf");
        std::fs::write(
            &profile,
            format!(
                "[General]\nloglevel = error\nhttp-api = {CONTROL_PASSWORD}@127.0.0.1:1\n\
                 [Device]\nLiving Room = 02:00:00:00:00:10\n\
                 [Rule]\nDEVICE-NAME,Living Room,DIRECT\nFINAL,DIRECT\n"
            ),
        )
        .unwrap();
        Self {
            state_root: root.join("state"),
            profile,
            root,
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

struct RunningSpike {
    child: Child,
    client: ControlApiClient,
}

impl RunningSpike {
    fn start(profile: &Path, state_root: &Path) -> Self {
        let reserved: Vec<_> = (0..2)
            .map(|_| TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap())
            .collect();
        let ports: Vec<_> = reserved
            .iter()
            .map(|listener| listener.local_addr().unwrap().port())
            .collect();
        drop(reserved);
        let api_address = SocketAddr::from((Ipv4Addr::LOCALHOST, ports[1]));
        let child = Command::new(env!("CARGO_BIN_EXE_spike"))
            .args([
                "run",
                "--file",
                profile.to_str().unwrap(),
                "--listen",
                "127.0.0.1",
                "--mixed-port",
                &ports[0].to_string(),
                "--api-port",
                &ports[1].to_string(),
            ])
            .env("XDG_STATE_HOME", state_root)
            .env(
                "XDG_CACHE_HOME",
                std::path::Path::new(state_root).join("cache-home"),
            )
            .env("NO_COLOR", "1")
            .env_remove("RUST_LOG")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let client = ControlApiClient::new(
            &format!("http://{api_address}"),
            Some(ControlAuth::bearer(CONTROL_PASSWORD)),
            Duration::from_secs(2),
        )
        .unwrap();
        let mut running = Self { child, client };
        for _ in 0..200 {
            if TcpStream::connect(api_address).is_ok() && running.client.status().is_ok() {
                return running;
            }
            if let Some(status) = running.child.try_wait().unwrap() {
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
    }
}

#[test]
fn device_overrides_win_survive_reload_and_restart_and_clear_to_profile() {
    let fixture = Fixture::new();
    {
        let running = RunningSpike::start(&fixture.profile, &fixture.state_root);
        let initial = running.client.devices().unwrap();
        assert_eq!(initial.devices.len(), 1);
        assert_eq!(initial.devices[0].name, "Living Room");
        assert_eq!(initial.devices[0].source, "profile");

        let overridden = running
            .client
            .set_device("02:00:00:00:00:10", "Main Room")
            .unwrap();
        assert_eq!(overridden.devices[0].name, "Main Room");
        assert_eq!(overridden.devices[0].source, "override");
        running
            .client
            .set_device("02:00:00:00:00:11", "Office")
            .unwrap();
        assert!(
            running
                .client
                .set_device("02:00:00:00:00:12", "Office")
                .is_err()
        );
        running.client.reload().unwrap();
        assert_eq!(running.client.devices().unwrap().devices.len(), 2);
    }

    {
        let running = RunningSpike::start(&fixture.profile, &fixture.state_root);
        let restored = running.client.devices().unwrap();
        assert_eq!(restored.devices.len(), 2);
        assert_eq!(restored.devices[0].name, "Main Room");
        assert_eq!(restored.devices[0].source, "override");

        let cleared = running.client.clear_device("02:00:00:00:00:10").unwrap();
        assert_eq!(cleared.devices[0].name, "Living Room");
        assert_eq!(cleared.devices[0].source, "profile");
        let cleared = running.client.clear_device("02:00:00:00:00:11").unwrap();
        assert_eq!(cleared.devices.len(), 1);
    }
}
