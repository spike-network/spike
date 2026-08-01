//! UDP/TCP DNS hijack listener framing, fake/real answers, and truncation.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

struct TempProfile(PathBuf);

impl TempProfile {
    fn new(dns_port: u16) -> Self {
        let path = std::env::temp_dir().join(format!(
            "spike-dns-hijack-{}-{}.conf",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let large = (1..=80)
            .map(|last| format!("203.0.113.{last}"))
            .collect::<Vec<_>>()
            .join(", ");
        std::fs::write(
            &path,
            format!(
                "[General]\n\
                 loglevel = info\n\
                 mixed-port = 0\n\
                 hijack-dns = 127.0.0.1:{dns_port}\n\
                 [Host]\n\
                 real.test = 192.0.2.7\n\
                 large.test = {large}\n\
                 [Rule]\n\
                 FINAL,DIRECT\n"
            ),
        )
        .unwrap();
        Self(path)
    }
}

impl Drop for TempProfile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

struct RuntimeChild {
    child: Option<Child>,
}

impl RuntimeChild {
    fn start(profile: &TempProfile, dns_address: SocketAddr) -> Self {
        let child = Command::new(env!("CARGO_BIN_EXE_spike"))
            .args(["run", "--file"])
            .arg(&profile.0)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut runtime = Self { child: Some(child) };
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if TcpStream::connect(dns_address).is_ok() {
                return runtime;
            }
            if let Some(status) = runtime.child.as_mut().unwrap().try_wait().unwrap() {
                let output = runtime.child.take().unwrap().wait_with_output().unwrap();
                panic!(
                    "Spike exited before DNS startup: {status}: stdout={} stderr={}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            assert!(
                Instant::now() < deadline,
                "DNS hijack listener did not start"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn terminate_and_wait(mut self) -> Output {
        let child = self.child.as_ref().unwrap();
        // SAFETY: the child PID belongs to this test and remains alive here.
        let result = unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
        assert_eq!(result, 0, "send SIGTERM");
        self.child.take().unwrap().wait_with_output().unwrap()
    }
}

impl Drop for RuntimeChild {
    fn drop(&mut self) {
        if let Some(child) = self.child.as_mut() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn reserve_dns_port() -> u16 {
    let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = tcp.local_addr().unwrap().port();
    let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).unwrap();
    drop(udp);
    drop(tcp);
    port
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

fn udp_exchange(address: SocketAddr, query: &[u8]) -> Vec<u8> {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    socket.send_to(query, address).unwrap();
    let mut response = vec![0u8; 4096];
    let (read, peer) = socket.recv_from(&mut response).unwrap();
    assert_eq!(peer, address);
    response.truncate(read);
    response
}

fn tcp_exchange(address: SocketAddr, query: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(5)).unwrap();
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

#[test]
fn udp_and_tcp_hijack_return_fake_real_and_large_answers() {
    let dns_port = reserve_dns_port();
    let dns_address = SocketAddr::from((Ipv4Addr::LOCALHOST, dns_port));
    let profile = TempProfile::new(dns_port);
    let runtime = RuntimeChild::start(&profile, dns_address);

    let fake_query = query("localhost");
    let fake_udp = udp_exchange(dns_address, &fake_query);
    let fake_tcp = tcp_exchange(dns_address, &fake_query);
    let fake_ip = first_ipv4_answer(&fake_udp);
    assert_eq!(first_ipv4_answer(&fake_tcp), fake_ip);
    assert_eq!(u32::from(fake_ip) & 0xfffe_0000, 0xc612_0000);

    let real_query = query("real.test");
    assert_eq!(
        first_ipv4_answer(&udp_exchange(dns_address, &real_query)),
        Ipv4Addr::new(192, 0, 2, 7)
    );
    assert_eq!(
        first_ipv4_answer(&tcp_exchange(dns_address, &real_query)),
        Ipv4Addr::new(192, 0, 2, 7)
    );

    let large_query = query("large.test");
    let legacy_udp = udp_exchange(dns_address, &large_query);
    assert!(legacy_udp.len() <= 512);
    assert_ne!(
        u16::from_be_bytes([legacy_udp[2], legacy_udp[3]]) & 0x0200,
        0
    );
    assert_eq!(answer_count(&legacy_udp), 0);

    let edns_udp = udp_exchange(dns_address, &with_edns(large_query.clone(), 4096));
    assert!(edns_udp.len() > 512);
    assert_eq!(answer_count(&edns_udp), 80);
    let tcp = tcp_exchange(dns_address, &large_query);
    assert!(tcp.len() > 512);
    assert_eq!(answer_count(&tcp), 80);

    let output = runtime.terminate_and_wait();
    assert!(
        output.status.success(),
        "Spike shutdown failed ({}): stdout={} stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
