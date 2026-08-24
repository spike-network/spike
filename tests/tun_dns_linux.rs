//! Privileged Linux TUN DNS interception checks in a disposable network namespace.

#![cfg(target_os = "linux")]

#[path = "support/spike_binary.rs"]
mod test_binary;

use serde_json::Value;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

const PRIVILEGED_TEST_ENV: &str = "SPIKE_PRIVILEGED_TESTS";
const CAPTURED_DNS_SERVER: Ipv4Addr = Ipv4Addr::new(198, 18, 200, 53);

struct TempRoot(PathBuf);

impl TempRoot {
    fn new(api_port: u16) -> Self {
        let path =
            std::env::temp_dir().join(format!("spike-tun-dns-{}-{api_port}", std::process::id()));
        std::fs::create_dir(&path).unwrap();
        let large = (1..=80)
            .map(|last| format!("203.0.113.{last}"))
            .collect::<Vec<_>>()
            .join(", ");
        std::fs::write(
            path.join("Profile.conf"),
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
        )
        .unwrap();
        Self(path)
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct RuntimeChild {
    child: Option<Child>,
    base_url: String,
}

impl RuntimeChild {
    fn spawn(root: &TempRoot, name: &str, api_port: u16) -> Self {
        let child = Command::new(test_binary::spike_binary())
            .arg("--cache-dir")
            .arg(root.0.join("cache"))
            .arg("--state-dir")
            .arg(root.0.join("state"))
            .arg("--runtime-dir")
            .arg(root.0.join("runtime"))
            .args(["run", "--file"])
            .arg(root.0.join("Profile.conf"))
            .args([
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
            ])
            .env("NO_COLOR", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut runtime = Self {
            child: Some(child),
            base_url: format!("http://127.0.0.1:{api_port}"),
        };
        runtime.wait_for_api(api_port);
        runtime
    }

    fn wait_for_api(&mut self, port: u16) {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if TcpStream::connect((Ipv4Addr::LOCALHOST, port)).is_ok() {
                return;
            }
            if let Some(status) = self.child.as_mut().unwrap().try_wait().unwrap() {
                let output = self.child.take().unwrap().wait_with_output().unwrap();
                panic!(
                    "Spike exited before control API startup: {status}: stdout={} stderr={}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            assert!(Instant::now() < deadline, "Spike control API did not start");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn connections(&self) -> Value {
        let output = Command::new(test_binary::spike_binary())
            .args(["connection", "list", "--url", &self.base_url, "--json"])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "connection list failed ({}): stdout={} stderr={}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).unwrap()
    }

    fn terminate_and_wait(mut self) -> Output {
        let child = self.child.as_ref().unwrap();
        // SAFETY: the child PID belongs to this test and remains alive here.
        let result = unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
        assert_eq!(
            result,
            0,
            "send SIGTERM: {}",
            std::io::Error::last_os_error()
        );
        self.child.take().unwrap().wait_with_output().unwrap()
    }
}

impl Drop for RuntimeChild {
    fn drop(&mut self) {
        if std::thread::panicking()
            && let Some(mut child) = self.child.take()
        {
            let _ = child.kill();
            if let Ok(output) = child.wait_with_output() {
                eprintln!(
                    "Spike output after test failure: stdout={} stderr={}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
            }
        } else if let Some(child) = self.child.as_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn reserve_port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn query(name: &str) -> Vec<u8> {
    let mut query = vec![0x51, 0x92, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.extend_from_slice(&[0, 0, 1, 0, 1]);
    query
}

fn with_edns(mut query: Vec<u8>, payload_size: u16) -> Vec<u8> {
    query[10..12].copy_from_slice(&1u16.to_be_bytes());
    query.push(0);
    query.extend_from_slice(&41u16.to_be_bytes());
    query.extend_from_slice(&payload_size.to_be_bytes());
    query.extend_from_slice(&0u32.to_be_bytes());
    query.extend_from_slice(&0u16.to_be_bytes());
    query
}

fn udp_exchange(query: &[u8]) -> Vec<u8> {
    let target = SocketAddr::from((CAPTURED_DNS_SERVER, 53));
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    socket.connect(target).unwrap();
    socket.send(query).unwrap();
    let mut response = vec![0u8; 4096];
    let read = socket.recv(&mut response).unwrap();
    response.truncate(read);
    response
}

fn tcp_exchange(query: &[u8]) -> Vec<u8> {
    let target = SocketAddr::from((CAPTURED_DNS_SERVER, 53));
    let mut stream = TcpStream::connect_timeout(&target, Duration::from_secs(5)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .write_all(&(query.len() as u16).to_be_bytes())
        .unwrap();
    stream.write_all(query).unwrap();
    let mut length = [0u8; 2];
    stream.read_exact(&mut length).unwrap();
    let mut response = vec![0u8; u16::from_be_bytes(length) as usize];
    stream.read_exact(&mut response).unwrap();
    stream.shutdown(Shutdown::Both).unwrap();
    response
}

fn answer_count(message: &[u8]) -> u16 {
    u16::from_be_bytes([message[6], message[7]])
}

fn first_ipv4_answer(message: &[u8]) -> Ipv4Addr {
    assert!(message.len() >= 16);
    Ipv4Addr::new(
        message[message.len() - 4],
        message[message.len() - 3],
        message[message.len() - 2],
        message[message.len() - 1],
    )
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
