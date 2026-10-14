#![cfg(unix)]

use spike_control_client::ControlApiClient;
use spike_control_types::{CONTROL_LOCAL_CLIENT_FORMAT, ControlLocalClientConfig};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// macOS clocks are microsecond-granular, so parallel tests need a sequence too.
static NEXT_ROOT: AtomicU64 = AtomicU64::new(0);

struct Root(PathBuf);

impl Root {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "spike-client-read-{}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            NEXT_ROOT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn private_client_reader_rejects_untrusted_files_and_never_reports_credentials() {
    let root = Root::new();
    let path = root.0.join("client.json");
    let socket = root.0.join("control.sock");
    let mut config = ControlLocalClientConfig {
        format: CONTROL_LOCAL_CLIENT_FORMAT.into(),
        schema_version: 1,
        socket: socket.clone(),
        process_id: std::process::id(),
        event_namespace: "process-one".into(),
        startup_generation: "startup-one".into(),
        bearer: Some("mock-secret=one".into()),
    };
    let write = |config: &ControlLocalClientConfig| {
        std::fs::write(&path, serde_json::to_vec(config).unwrap()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    };
    let read =
        || ControlApiClient::from_local_config(&path, Some("startup-one"), Duration::from_secs(1));
    write(&config);
    assert_eq!(read().unwrap().unix_socket(), Some(socket.as_path()));
    assert!(!format!("{config:?}").contains("mock-secret"));
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(read().is_err());
    write(&config);
    let linked = root.0.join("linked.json");
    std::fs::hard_link(&path, &linked).unwrap();
    assert!(read().is_err());
    std::fs::remove_file(linked).unwrap();
    let target = root.0.join("target.json");
    std::fs::rename(&path, &target).unwrap();
    symlink(&target, &path).unwrap();
    assert!(read().is_err());
    std::fs::remove_file(&path).unwrap();
    for namespace in ["", "unsafe\nmock-secret"] {
        config.event_namespace = namespace.into();
        write(&config);
        assert!(!read().err().unwrap().to_string().contains("mock-secret"));
    }
    config.event_namespace = "process-one".into();
    config.socket = PathBuf::from("mock-secret");
    write(&config);
    assert!(!read().err().unwrap().to_string().contains("mock-secret"));
    std::fs::write(&path, "mock-secret".repeat(65537)).unwrap();
    assert!(!read().err().unwrap().to_string().contains("mock-secret"));
}

#[cfg(target_os = "macos")]
#[test]
fn mac_app_connection_reader_requires_private_regular_file() {
    let root = Root::new();
    let path = root.0.join("connection.json");
    let token = "a".repeat(64);
    let write = || {
        std::fs::write(&path, format!(r#"{{"port":6153,"token":"{token}"}}"#)).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    };
    let read = || ControlApiClient::from_mac_app_connection(&path, Duration::from_secs(1));

    write();
    assert_eq!(
        read().unwrap().base_url().as_str(),
        "http://127.0.0.1:6153/"
    );
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(read().is_err());
    write();
    let linked = root.0.join("linked.json");
    std::fs::hard_link(&path, &linked).unwrap();
    assert!(read().is_err());
    std::fs::remove_file(linked).unwrap();
    let target = root.0.join("target.json");
    std::fs::rename(&path, &target).unwrap();
    symlink(&target, &path).unwrap();
    assert!(read().is_err());
    std::fs::remove_file(&path).unwrap();
    std::fs::write(&path, format!(r#"{{"port":0,"token":"{token}"}}"#)).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(!read().err().unwrap().to_string().contains(&token));
}
