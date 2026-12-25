//! Privileged Linux TUN lifecycle checks, isolated by CI in a network namespace.

#![cfg(target_os = "linux")]

#[path = "../support/tun.rs"]
mod tun;

use serde_json::Value;
use spike_core::runtime::{TunDevice, TunDeviceConfig};
use std::os::fd::AsRawFd;
use std::process::{Command, Output};
use std::thread;
use std::time::Duration;
use tun::{
    RuntimeChild as SharedRuntimeChild, TempRoot as SharedTempRoot, ip_ok, link_exists,
    spike_run_command,
};

const PRIVILEGED_TEST_ENV: &str = "SPIKE_PRIVILEGED_TESTS";

#[derive(Debug, PartialEq, Eq)]
struct LinkState {
    mtu: u64,
    up: bool,
    ipv4_addresses: Vec<String>,
    ipv6_addresses: Vec<String>,
}

struct PersistentLink {
    name: String,
    owned: bool,
}

struct TempRoot(SharedTempRoot);

impl TempRoot {
    fn new() -> Self {
        let root = SharedTempRoot::new("spike-tun-runtime");
        root.write_file(
            "Profile.conf",
            "[General]\nmixed-port = 0\n[Rule]\nFINAL,DIRECT\n",
        );
        Self(root)
    }
}

struct RuntimeChild(SharedRuntimeChild);

impl RuntimeChild {
    fn spawn(root: &TempRoot, name: &str) -> Self {
        let mut command = spike_run_command(&root.0, &root.0.join("Profile.conf"));
        command.args([
            "--tun",
            "--tun-name",
            name,
            "--tun-mtu",
            "1420",
            "--tun-address",
            "198.19.253.1/30",
            "--tun-ipv6-address",
            "fd00:6152:1::1/64",
        ]);
        Self(SharedRuntimeChild::spawn(&mut command, None))
    }

    fn wait_for_link_state(&mut self, name: &str, expected: &LinkState) -> LinkState {
        let mut last_state = None;
        for _ in 0..200 {
            if link_exists(name) {
                let state = link_state(name);
                if &state == expected {
                    return state;
                }
                last_state = Some(state);
            }
            self.0.assert_running(&format!("creating {name}"));
            thread::sleep(Duration::from_millis(10));
        }
        panic!(
            "Spike did not finish configuring TUN link {name}: expected {expected:?}, last observed {last_state:?}"
        );
    }

    fn terminate_and_wait(self) -> Output {
        self.0.terminate_and_wait()
    }
}

impl PersistentLink {
    fn new(name: String) -> Self {
        Self { name, owned: false }
    }

    fn create(&mut self) {
        assert!(!link_exists(&self.name), "test link already exists");
        ip_ok(&["tuntap", "add", "dev", &self.name, "mode", "tun"]);
        self.owned = true;
    }

    fn remove(&mut self) {
        if self.owned && link_exists(&self.name) {
            ip_ok(&["link", "delete", "dev", &self.name]);
        }
        self.owned = false;
    }
}

impl Drop for PersistentLink {
    fn drop(&mut self) {
        if self.owned && link_exists(&self.name) {
            let _ = Command::new("ip")
                .args(["link", "delete", "dev", &self.name])
                .output();
        }
    }
}

fn wait_for_link_removal(name: &str) {
    for _ in 0..100 {
        if !link_exists(name) {
            return;
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("TUN link {name} remained after its queue was closed");
}

fn route_snapshot() -> Vec<String> {
    let output = ip_ok(&["-json", "-4", "route", "show", "table", "all"]);
    let routes: Vec<Value> = serde_json::from_slice(&output.stdout).unwrap();
    let mut routes = routes
        .into_iter()
        .map(|route| serde_json::to_string(&route).unwrap())
        .collect::<Vec<_>>();
    routes.sort_unstable();
    routes
}

fn link_state(name: &str) -> LinkState {
    let links: Vec<Value> =
        serde_json::from_slice(&ip_ok(&["-json", "link", "show", "dev", name]).stdout).unwrap();
    let link = links.first().expect("missing link JSON object");
    let flags = link["flags"]
        .as_array()
        .expect("link flags are not an array");

    let addresses: Vec<Value> =
        serde_json::from_slice(&ip_ok(&["-json", "-4", "address", "show", "dev", name]).stdout)
            .unwrap();
    let mut ipv4_addresses = addresses[0]["addr_info"]
        .as_array()
        .expect("address info is not an array")
        .iter()
        .filter(|address| address["family"] == "inet")
        .map(|address| {
            format!(
                "{}/{}",
                address["local"].as_str().expect("missing local address"),
                address["prefixlen"].as_u64().expect("missing prefix")
            )
        })
        .collect::<Vec<_>>();
    ipv4_addresses.sort_unstable();

    let addresses: Vec<Value> =
        serde_json::from_slice(&ip_ok(&["-json", "-6", "address", "show", "dev", name]).stdout)
            .unwrap();
    let mut ipv6_addresses = addresses[0]["addr_info"]
        .as_array()
        .expect("address info is not an array")
        .iter()
        .filter(|address| address["family"] == "inet6" && address["scope"] == "global")
        .map(|address| {
            format!(
                "{}/{}",
                address["local"].as_str().expect("missing local address"),
                address["prefixlen"].as_u64().expect("missing prefix")
            )
        })
        .collect::<Vec<_>>();
    ipv6_addresses.sort_unstable();

    LinkState {
        mtu: link["mtu"].as_u64().expect("missing link MTU"),
        up: flags.iter().any(|flag| flag == "UP"),
        ipv4_addresses,
        ipv6_addresses,
    }
}

#[test]
#[ignore = "requires /dev/net/tun, iproute2, and CAP_NET_ADMIN in an isolated network namespace"]
fn privileged_tun_device_lifecycle() {
    assert_eq!(
        std::env::var(PRIVILEGED_TEST_ENV).as_deref(),
        Ok("1"),
        "set {PRIVILEGED_TEST_ENV}=1 only inside a disposable network namespace"
    );
    assert!(std::path::Path::new("/dev/net/tun").exists());

    let name = format!("spk{:x}", std::process::id());
    assert!(name.len() <= 15);
    let mut persistent_link = PersistentLink::new(name.clone());
    assert!(!link_exists(&name), "refusing to reuse pre-existing {name}");

    let routes_before_create = route_snapshot();
    let runtime_root = TempRoot::new();
    let mut runtime = RuntimeChild::spawn(&runtime_root, &name);
    let expected = LinkState {
        mtu: 1420,
        up: true,
        ipv4_addresses: vec!["198.19.253.1/30".into()],
        ipv6_addresses: vec!["fd00:6152:1::1/64".into()],
    };
    assert_eq!(runtime.wait_for_link_state(&name, &expected), expected);
    let output = runtime.terminate_and_wait();
    assert!(
        output.status.success(),
        "Spike SIGTERM failed ({}): stdout={} stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    wait_for_link_removal(&name);
    assert_eq!(route_snapshot(), routes_before_create);

    let ephemeral_config = TunDeviceConfig {
        name: name.clone(),
        mtu: 1412,
        ipv4_address: "198.19.254.1/30".parse().unwrap(),
        ipv6_address: Some("fd00:6152:2::1/64".parse().unwrap()),
    };

    let device = TunDevice::open(ephemeral_config.clone()).unwrap();
    assert!(device.created());
    assert_eq!(device.config(), &ephemeral_config);
    assert!(device.as_raw_fd() >= 0);
    assert_eq!(
        link_state(&name),
        LinkState {
            mtu: 1412,
            up: true,
            ipv4_addresses: vec!["198.19.254.1/30".into()],
            ipv6_addresses: vec!["fd00:6152:2::1/64".into()],
        }
    );
    drop(device);
    wait_for_link_removal(&name);
    assert_eq!(route_snapshot(), routes_before_create);

    persistent_link.create();
    ip_ok(&["link", "set", "dev", &name, "mtu", "1400"]);
    ip_ok(&["address", "add", "198.19.254.5/30", "dev", &name]);
    ip_ok(&["-6", "address", "add", "fd00:6152:3::1/64", "dev", &name]);
    ip_ok(&["link", "set", "dev", &name, "up"]);

    let persistent_state = link_state(&name);
    let persistent_routes = route_snapshot();
    let persistent_config = TunDeviceConfig {
        name: name.clone(),
        mtu: 1400,
        ipv4_address: "198.19.254.5/30".parse().unwrap(),
        ipv6_address: Some("fd00:6152:3::1/64".parse().unwrap()),
    };

    let mut mismatched = persistent_config.clone();
    mismatched.mtu = 1401;
    let error = TunDevice::open(mismatched).unwrap_err();
    assert!(format!("{error:#}").contains("does not mutate reused"));
    assert_eq!(link_state(&name), persistent_state);
    assert_eq!(route_snapshot(), persistent_routes);

    let device = TunDevice::open(persistent_config.clone()).unwrap();
    assert!(!device.created());
    assert_eq!(device.config(), &persistent_config);
    drop(device);
    assert!(link_exists(&name));
    assert_eq!(link_state(&name), persistent_state);
    assert_eq!(route_snapshot(), persistent_routes);

    persistent_link.remove();
    wait_for_link_removal(&name);
    assert_eq!(route_snapshot(), routes_before_create);
}
