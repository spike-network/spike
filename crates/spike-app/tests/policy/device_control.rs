//! End-to-end contract for persistent gateway device-name overrides.

#[path = "../support/runtime.rs"]
mod runtime;

use runtime::{DirMode, ReadyMode, RunningSpike as SharedRunningSpike, TempRoot};
use spike_control_client::{ControlApiClient, ControlAuth};
use std::path::{Path, PathBuf};
use std::time::Duration;

const CONTROL_PASSWORD: &str = "mock-secret";

struct Fixture {
    _root: TempRoot,
    profile: PathBuf,
    state_root: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let root = TempRoot::new("spike-device-control");
        let profile = root.write_profile(format!(
            "[General]\nloglevel = error\nhttp-api = {CONTROL_PASSWORD}@127.0.0.1:1\n\
             [Device]\nLiving Room = 02:00:00:00:00:10\n\
             [Rule]\nDEVICE-NAME,Living Room,DIRECT\nFINAL,DIRECT\n"
        ));
        let state_root = root.state_dir();
        Self {
            _root: root,
            profile,
            state_root,
        }
    }
}

struct RunningSpike {
    _runtime: SharedRunningSpike,
    client: ControlApiClient,
}

impl RunningSpike {
    fn start(profile: &Path, state_root: &Path) -> Self {
        let runtime = SharedRunningSpike::builder("spike-device-control-run")
            .profile_path(profile)
            .dir_mode(DirMode::XdgEnv)
            .state_dir(state_root)
            .cache_dir(state_root.join("cache-home"))
            .env("NO_COLOR", "1")
            .env_remove("RUST_LOG")
            .ready_mode(ReadyMode::StatusHttp {
                bearer: Some(CONTROL_PASSWORD.to_string()),
                check_profile: false,
            })
            .start();
        let client = ControlApiClient::new(
            runtime.base_url(),
            Some(ControlAuth::bearer(CONTROL_PASSWORD)),
            Duration::from_secs(2),
        )
        .unwrap();
        Self {
            _runtime: runtime,
            client,
        }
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
