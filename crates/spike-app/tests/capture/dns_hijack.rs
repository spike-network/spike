//! UDP/TCP DNS hijack listener framing, fake/real answers, and truncation.
//!
//! The runtime is stopped and reloaded with POSIX signals.
#![cfg(unix)]

#[path = "../support/output.rs"]
mod output;
#[path = "../support/tun.rs"]
mod tun;

use output::RuntimeOutput;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::path::PathBuf;
use std::process::{Output, Stdio};
use std::time::Duration;
use tun::{
    RuntimeChild as SharedRuntimeChild, TempRoot, answer_count, dns_query, dns_query_a as query,
    dns_tcp_exchange as tcp_exchange, first_ipv4_answer, spike_command, with_edns,
};

struct TempProfile {
    _root: TempRoot,
    path: PathBuf,
}

impl TempProfile {
    fn new(dns_port: u16) -> Self {
        let root = TempRoot::new("spike-dns-hijack");
        let large = (1..=80)
            .map(|last| format!("203.0.113.{last}"))
            .collect::<Vec<_>>()
            .join(", ");
        let path = root.write_profile(format!(
            "[General]\n\
             loglevel = info\n\
             mixed-port = 0\n\
             hijack-dns = 127.0.0.1:{dns_port}\n\
             [Host]\n\
             real.test = 192.0.2.7\n\
             large.test = {large}\n\
             [Rule]\n\
             FINAL,DIRECT\n"
        ));
        Self { _root: root, path }
    }

    fn with_upstream(dns_port: u16, upstream: SocketAddr) -> Self {
        let root = TempRoot::new("spike-dns-relay");
        let path = root.write_profile(format!(
            "[General]\n\
             loglevel = info\n\
             mixed-port = 0\n\
             hijack-dns = 127.0.0.1:{dns_port}\n\
             dns-server = {upstream}\n\
             read-etc-hosts = false\n\
             [Rule]\n\
             FINAL,DIRECT\n"
        ));
        Self { _root: root, path }
    }

    fn replace_real_address(&self, address: Ipv4Addr) {
        let profile = std::fs::read_to_string(&self.path).unwrap();
        let profile = profile.replace("real.test = 192.0.2.7", &format!("real.test = {address}"));
        std::fs::write(&self.path, profile).unwrap();
    }
}

struct RuntimeChild {
    child: SharedRuntimeChild,
    logs: RuntimeOutput,
}

impl RuntimeChild {
    fn start(profile: &TempProfile, dns_address: SocketAddr) -> Self {
        let mut command = spike_command();
        command
            .args(["run", "--file"])
            .arg(&profile.path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = SharedRuntimeChild::spawn(&mut command, None);
        let stdout = child.child_mut().stdout.take().unwrap();
        let logs = RuntimeOutput::capture(vec![Box::new(stdout)]);
        child.wait_for_tcp(dns_address, "DNS startup", Duration::from_secs(10));
        Self { child, logs }
    }

    /// Stops the runtime; the returned output carries its logs as stdout.
    fn terminate_and_wait(mut self) -> Output {
        let mut output = self.child.terminate_and_wait();
        output.stdout = self.logs.finish().into_bytes();
        output
    }

    /// Reloads through SIGHUP and returns once the runtime logs that the new
    /// snapshot is active.
    fn reload(&mut self) {
        self.child.signal(libc::SIGHUP);
        self.logs.wait_for("runtime reloaded");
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

fn query_type(name: &str, qtype: u16) -> Vec<u8> {
    dns_query(name, 0x5192, qtype)
}

fn question_end(message: &[u8]) -> usize {
    let mut offset = 12;
    while message[offset] != 0 {
        offset += 1 + usize::from(message[offset]);
    }
    offset + 5
}

fn encoded_name(name: &str) -> Vec<u8> {
    let mut encoded = Vec::new();
    for label in name.split('.') {
        encoded.push(label.len() as u8);
        encoded.extend_from_slice(label.as_bytes());
    }
    encoded.push(0);
    encoded
}

fn append_record(message: &mut Vec<u8>, owner: &[u8], record_type: u16, data: &[u8]) {
    message.extend_from_slice(owner);
    message.extend_from_slice(&record_type.to_be_bytes());
    message.extend_from_slice(&1u16.to_be_bytes());
    message.extend_from_slice(&60u32.to_be_bytes());
    message.extend_from_slice(&(data.len() as u16).to_be_bytes());
    message.extend_from_slice(data);
}

fn reference_response(query: &[u8]) -> Vec<u8> {
    let end = question_end(query);
    let qtype = u16::from_be_bytes([query[end - 4], query[end - 3]]);
    let missing = query[12..end].windows(7).any(|part| part == b"missing");
    let flags = if missing { 0x8183u16 } else { 0x8180u16 };
    let mut response = Vec::new();
    response.extend_from_slice(&query[0..2]);
    response.extend_from_slice(&flags.to_be_bytes());
    response.extend_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&u16::from(!missing).to_be_bytes());
    response.extend_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&query[12..end]);

    if !missing {
        let data = match qtype {
            12 => encoded_name("target.example.test"),
            15 => {
                let mut data = 10u16.to_be_bytes().to_vec();
                data.extend_from_slice(&encoded_name("mail.example.test"));
                data
            }
            16 => {
                let mut data = Vec::new();
                for byte in *b"abc" {
                    data.push(200);
                    data.extend(std::iter::repeat_n(byte, 200));
                }
                data
            }
            33 => {
                let mut data = Vec::new();
                data.extend_from_slice(&1u16.to_be_bytes());
                data.extend_from_slice(&5u16.to_be_bytes());
                data.extend_from_slice(&443u16.to_be_bytes());
                data.extend_from_slice(&encoded_name("service.example.test"));
                data
            }
            other => panic!("unsupported reference query type {other}"),
        };
        append_record(&mut response, &[0xc0, 0x0c], qtype, &data);
    }

    let nameserver = encoded_name("ns.example.test");
    append_record(&mut response, &[0xc0, 0x0c], 2, &nameserver);
    append_record(
        &mut response,
        &encoded_name("ns.example.test"),
        1,
        &[192, 0, 2, 53],
    );
    response
}

fn spawn_reference_upstream(
    socket: UdpSocket,
    request_count: usize,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        socket
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut query = vec![0u8; u16::MAX as usize];
        for _ in 0..request_count {
            let (length, peer) = socket.recv_from(&mut query).unwrap();
            let response = reference_response(&query[..length]);
            socket.send_to(&response, peer).unwrap();
        }
    })
}

fn assert_dns_rcode(message: &[u8], rcode: u16) {
    assert_eq!(u16::from_be_bytes([message[2], message[3]]) & 0xf, rcode);
    // NXDOMAIN carries one synthetic SOA so stub resolvers can negative-cache it.
    let authority = u8::from(rcode == 3);
    assert_eq!(&message[6..12], &[0, 0, 0, authority, 0, 0]);
}

fn udp_exchange(address: SocketAddr, query: &[u8]) -> Vec<u8> {
    try_udp_exchange(address, query, Duration::from_secs(5)).unwrap()
}

fn try_udp_exchange(
    address: SocketAddr,
    query: &[u8],
    timeout: Duration,
) -> std::io::Result<Vec<u8>> {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    socket.set_read_timeout(Some(timeout))?;
    socket.send_to(query, address)?;
    let mut response = vec![0u8; 4096];
    let (read, peer) = socket.recv_from(&mut response)?;
    assert_eq!(peer, address);
    response.truncate(read);
    Ok(response)
}

#[test]
fn udp_and_tcp_hijack_return_fake_real_and_large_answers() {
    let dns_port = reserve_dns_port();
    let dns_address = SocketAddr::from((Ipv4Addr::LOCALHOST, dns_port));
    let profile = TempProfile::new(dns_port);
    let mut runtime = RuntimeChild::start(&profile, dns_address);

    let fake_query = query("fake.example.test");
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

    let reloaded_address = Ipv4Addr::new(192, 0, 2, 8);
    profile.replace_real_address(reloaded_address);
    runtime.reload();
    // The reload closes the replaced listeners before it completes.
    let response = udp_exchange(dns_address, &real_query);
    assert_eq!(answer_count(&response), 1);
    assert_eq!(
        first_ipv4_answer(&response),
        reloaded_address,
        "DNS UDP listener did not activate the reloaded resolver"
    );
    assert_eq!(
        first_ipv4_answer(&tcp_exchange(dns_address, &real_query)),
        reloaded_address,
        "DNS TCP listener disappeared or retained the old resolver after reload"
    );

    let output = runtime.terminate_and_wait();
    assert!(
        output.status.success(),
        "Spike shutdown failed ({}): stdout={} stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn udp_and_tcp_hijack_relay_non_address_dns_messages() {
    let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let upstream_address = upstream.local_addr().unwrap();
    let upstream_task = spawn_reference_upstream(upstream, 7);
    let dns_port = reserve_dns_port();
    let dns_address = SocketAddr::from((Ipv4Addr::LOCALHOST, dns_port));
    let profile = TempProfile::with_upstream(dns_port, upstream_address);
    let runtime = RuntimeChild::start(&profile, dns_address);

    let txt = query_type("records.example.test", 16);
    let txt_edns = with_edns(txt.clone(), 4096);
    assert_eq!(
        udp_exchange(dns_address, &txt_edns),
        reference_response(&txt_edns),
        "TXT response lost DNS sections over UDP"
    );

    let mx = query_type("records.example.test", 15);
    assert_eq!(
        tcp_exchange(dns_address, &mx),
        reference_response(&mx),
        "MX response lost DNS sections over TCP"
    );

    let srv = with_edns(query_type("records.example.test", 33), 4096);
    assert_eq!(
        udp_exchange(dns_address, &srv),
        reference_response(&srv),
        "SRV response lost its additional records"
    );

    let ptr = query_type("53.2.0.192.in-addr.arpa", 12);
    assert_eq!(
        tcp_exchange(dns_address, &ptr),
        reference_response(&ptr),
        "PTR response was not relayed"
    );

    let missing = with_edns(query_type("missing.example.test", 16), 4096);
    let missing_response = udp_exchange(dns_address, &missing);
    assert_eq!(missing_response, reference_response(&missing));
    assert_eq!(
        u16::from_be_bytes([missing_response[2], missing_response[3]]) & 0xf,
        3
    );
    assert_eq!(
        u16::from_be_bytes([missing_response[8], missing_response[9]]),
        1
    );
    assert_eq!(
        u16::from_be_bytes([missing_response[10], missing_response[11]]),
        1
    );

    let legacy_txt = udp_exchange(dns_address, &txt);
    assert!(legacy_txt.len() <= 512);
    assert_ne!(
        u16::from_be_bytes([legacy_txt[2], legacy_txt[3]]) & 0x0200,
        0
    );
    assert_eq!(&legacy_txt[6..12], &[0; 6]);
    assert_eq!(
        tcp_exchange(dns_address, &txt),
        reference_response(&txt),
        "TCP listener must retain the complete large TXT response"
    );

    upstream_task.join().unwrap();
    let output = runtime.terminate_and_wait();
    assert!(
        output.status.success(),
        "Spike shutdown failed ({}): stdout={} stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn udp_and_tcp_hijack_enforce_dns_guards_without_upstream_queries() {
    let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let upstream_address = upstream.local_addr().unwrap();
    upstream
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let dns_port = reserve_dns_port();
    let dns_address = SocketAddr::from((Ipv4Addr::LOCALHOST, dns_port));
    let profile = TempProfile::with_upstream(dns_port, upstream_address);
    let runtime = RuntimeChild::start(&profile, dns_address);

    let svcb = query_type("service.example.test", 65);
    assert_dns_rcode(&udp_exchange(dns_address, &svcb), 4);
    assert_dns_rcode(&tcp_exchange(dns_address, &svcb), 4);

    let canary_a = query_type("use-application-dns.net", 1);
    assert_dns_rcode(&udp_exchange(dns_address, &canary_a), 3);
    let canary_txt = query_type("use-application-dns.net", 16);
    assert_dns_rcode(&tcp_exchange(dns_address, &canary_txt), 3);

    let mut request = [0u8; 512];
    assert!(upstream.recv_from(&mut request).is_err());
    let output = runtime.terminate_and_wait();
    assert!(
        output.status.success(),
        "Spike shutdown failed ({}): stdout={} stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}
