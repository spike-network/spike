//! Privileged Linux TUN DNS interception checks in a disposable network namespace.

#![cfg(target_os = "linux")]

#[path = "../support/tun.rs"]
mod tun;

use serde_json::Value;
use std::net::{Ipv4Addr, SocketAddr};
use std::process::Output;
use std::time::{Duration, Instant};
use tun::{
    RuntimeChild as SharedRuntimeChild, TempRoot as SharedTempRoot, answer_count,
    dns_query_a as query, dns_tcp_exchange, dns_udp_exchange, first_ipv4_answer, reserve_port,
    spike_run_command, with_edns,
};

const PRIVILEGED_TEST_ENV: &str = "SPIKE_PRIVILEGED_TESTS";
const CAPTURED_DNS_SERVER: Ipv4Addr = Ipv4Addr::new(198, 18, 200, 53);

struct TempRoot(SharedTempRoot);

impl TempRoot {
    fn new(_api_port: u16) -> Self {
        let root = SharedTempRoot::new("spike-tun-dns");
        let large = (1..=80)
            .map(|last| format!("203.0.113.{last}"))
            .collect::<Vec<_>>()
            .join(", ");
        root.write_file(
            "Profile.conf",
            format!(
                "[General]\n\
                 loglevel = info\n\
                 mixed-port = 0\n\
                 hijack-dns = *:53\n\
                 [Host]\n\
                 real.test = 192.0.2.7\n\
                 large.test = {large}\n\
                 [Rule]\n\
                 FINAL,REJECT\n"
            ),
        );
        Self(root)
    }
}

struct RuntimeChild(SharedRuntimeChild);

impl RuntimeChild {
    fn spawn(root: &TempRoot, name: &str, api_port: u16) -> Self {
        let mut command = spike_run_command(&root.0, &root.0.join("Profile.conf"));
        command.args([
            "--api-port",
            &api_port.to_string(),
            "--tun",
            "--tun-name",
            name,
            "--tun-mtu",
            "1500",
            "--tun-address",
            "198.18.0.1/15",
            "--tun-ipv6-address",
            "fd00:6152:7::1/64",
            "--max-connections",
            "4",
            "--shutdown-deadline",
            "5",
        ]);
        let mut runtime = SharedRuntimeChild::spawn(&mut command, Some(api_port));
        runtime.wait_for_api(api_port);
        Self(runtime)
    }

    fn connections(&self) -> Value {
        self.0.connections()
    }

    fn terminate_and_wait(self) -> Output {
        self.0.terminate_and_wait()
    }
}

fn udp_exchange(query: &[u8]) -> Vec<u8> {
    dns_udp_exchange(SocketAddr::from((CAPTURED_DNS_SERVER, 53)), query)
}

fn tcp_exchange(query: &[u8]) -> Vec<u8> {
    dns_tcp_exchange(SocketAddr::from((CAPTURED_DNS_SERVER, 53)), query)
}

fn wait_for_recent_dns(runtime: &RuntimeChild) -> Value {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let snapshot = runtime.connections();
        if let Some(record) = snapshot["recent"]
            .as_array()
            .unwrap()
            .iter()
            .find(|record| record["kind"] == "tun-dns-tcp")
        {
            return record.clone();
        }
        assert!(
            Instant::now() < deadline,
            "TUN DNS TCP flow was not tracked"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
#[ignore = "requires /dev/net/tun, CAP_NET_ADMIN, and port 53 in an isolated Linux network namespace"]
fn privileged_tun_dns_udp_tcp_real_fake_and_truncation() {
    assert_eq!(
        std::env::var(PRIVILEGED_TEST_ENV).as_deref(),
        Ok("1"),
        "set {PRIVILEGED_TEST_ENV}=1 only inside a disposable network namespace"
    );
    assert!(std::path::Path::new("/dev/net/tun").exists());

    let api_port = reserve_port();
    let root = TempRoot::new(api_port);
    let tun_name = format!("spd{:x}", std::process::id());
    assert!(tun_name.len() <= 15);
    let runtime = RuntimeChild::spawn(&root, &tun_name, api_port);

    let fake_query = query("fake.example.test");
    let fake_udp = udp_exchange(&fake_query);
    let fake_tcp = tcp_exchange(&fake_query);
    let fake_ip = first_ipv4_answer(&fake_udp);
    assert_eq!(first_ipv4_answer(&fake_tcp), fake_ip);
    assert_eq!(u32::from(fake_ip) & 0xfffe_0000, 0xc612_0000);

    let real_query = query("real.test");
    assert_eq!(
        first_ipv4_answer(&udp_exchange(&real_query)),
        Ipv4Addr::new(192, 0, 2, 7)
    );
    assert_eq!(
        first_ipv4_answer(&tcp_exchange(&real_query)),
        Ipv4Addr::new(192, 0, 2, 7)
    );

    let large_query = query("large.test");
    let legacy_udp = udp_exchange(&large_query);
    assert!(legacy_udp.len() <= 512);
    assert_ne!(
        u16::from_be_bytes([legacy_udp[2], legacy_udp[3]]) & 0x0200,
        0
    );
    assert_eq!(answer_count(&legacy_udp), 0);

    let edns_udp = udp_exchange(&with_edns(large_query.clone(), 4096));
    assert!(edns_udp.len() > 512);
    assert!(edns_udp.len() <= 1472);
    assert_eq!(answer_count(&edns_udp), 80);
    let tcp = tcp_exchange(&large_query);
    assert!(tcp.len() > 512);
    assert_eq!(answer_count(&tcp), 80);

    let recent = wait_for_recent_dns(&runtime);
    assert_eq!(recent["policy"], "DNS");
    assert_eq!(recent["port"], 53);
    assert_eq!(recent["ok"], true);

    let output = runtime.terminate_and_wait();
    assert!(
        output.status.success(),
        "Spike SIGTERM failed ({}): stdout={} stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
