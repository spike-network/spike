#![cfg(unix)]

use serde_json::Value;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

struct RunningSpike {
    child: Child,
    root: PathBuf,
    socket: PathBuf,
}

impl RunningSpike {
    fn start() -> Self {
        let root = std::env::temp_dir().join(format!(
            "sgc-{}-{:x}",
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
            "[General]\nmixed-port = 0\n[Rule]\nFINAL,DIRECT\n",
        )
        .unwrap();
        let socket = root.join("control.sock");
        let fixtures = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata/fixtures")
            .canonicalize()
            .unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_spike"))
            .args(["run", "--file"])
            .arg(&profile)
            .args(["--mixed-port", "0", "--no-profile-watch", "--api-socket"])
            .arg(&socket)
            .arg("--cache-dir")
            .arg(root.join("cache"))
            .arg("--state-dir")
            .arg(root.join("state"))
            .arg("--runtime-dir")
            .arg(root.join("run"))
            .env(
                "SPIKE_GEOIP_DB",
                fixtures.join("GeoLite2-Country-Test.mmdb"),
            )
            .env("SPIKE_ASN_DB", fixtures.join("GeoLite2-ASN-Test.mmdb"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut runtime = Self {
            child,
            root,
            socket,
        };
        for _ in 0..200 {
            if UnixStream::connect(&runtime.socket).is_ok() {
                return runtime;
            }
            if let Some(status) = runtime.child.try_wait().unwrap() {
                panic!("Spike exited before control socket startup: {status}");
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        panic!("Spike control socket did not become ready");
    }

    fn cli(&self, args: &[&str]) -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_spike"))
            .args(args)
            .arg("--socket")
            .arg(&self.socket)
            .output()
            .unwrap()
    }
}

impl Drop for RunningSpike {
    fn drop(&mut self) {
        if self.child.try_wait().unwrap().is_none() {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[test]
fn geoip_cli_reports_country_and_asn_from_active_runtime() {
    let runtime = RunningSpike::start();

    let asn = runtime.cli(&["geoip", "1.0.0.1", "--raw"]);
    assert!(
        asn.status.success(),
        "{}",
        String::from_utf8_lossy(&asn.stderr)
    );
    let asn: Value = serde_json::from_slice(&asn.stdout).unwrap();
    assert_eq!(asn["asn"], 15169);
    assert_eq!(asn["organization"], "Google Inc.");
    assert_eq!(asn["asn_database_type"], "GeoLite2-ASN");
    assert!(asn["asn_database_build_unix"].as_u64().is_some());

    let country = runtime.cli(&["geoip", "2.125.160.216"]);
    assert!(
        country.status.success(),
        "{}",
        String::from_utf8_lossy(&country.stderr)
    );
    let country = String::from_utf8(country.stdout).unwrap();
    assert!(country.contains("country: GB"));
    assert!(country.contains("database_build: "));
    assert!(country.contains("asn_database_build: "));

    let stop = runtime.cli(&["stop"]);
    assert!(
        stop.status.success(),
        "{}",
        String::from_utf8_lossy(&stop.stderr)
    );
}
