#![cfg(feature = "interop-shadowsocks")]

#[path = "support/interop.rs"]
mod interop;

use interop::{DockerNetwork, DockerService, DockerServiceSpec, PublishedPort};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

const ORIGIN_HOST: &str = "origin.test";
const HOST_ECHO_NAME: &str = "host.test";

#[derive(Clone, Copy, Debug)]
struct CipherCase {
    method: &'static str,
    password: &'static str,
    port: u16,
}

const CIPHERS: [CipherCase; 6] = [
    CipherCase {
        method: "aes-128-gcm",
        password: "interop-password",
        port: 8388,
    },
    CipherCase {
        method: "aes-256-gcm",
        password: "interop-password",
        port: 8389,
    },
    CipherCase {
        method: "chacha20-ietf-poly1305",
        password: "interop-password",
        port: 8390,
    },
    CipherCase {
        method: "2022-blake3-aes-128-gcm",
        password: "AAAAAAAAAAAAAAAAAAAAAA==",
        port: 8391,
    },
    CipherCase {
        method: "2022-blake3-aes-256-gcm",
        password: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        port: 8392,
    },
    CipherCase {
        method: "2022-blake3-chacha20-poly1305",
        password: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        port: 8393,
    },
];

const LEGACY_RUST_CIPHERS: [CipherCase; 9] = [
    CipherCase {
        method: "rc4",
        password: "interop-password",
        port: 8395,
    },
    CipherCase {
        method: "rc4-md5",
        password: "interop-password",
        port: 8396,
    },
    CipherCase {
        method: "aes-128-cfb",
        password: "interop-password",
        port: 8397,
    },
    CipherCase {
        method: "aes-192-cfb",
        password: "interop-password",
        port: 8398,
    },
    CipherCase {
        method: "aes-256-cfb",
        password: "interop-password",
        port: 8399,
    },
    CipherCase {
        method: "aes-128-ctr",
        password: "interop-password",
        port: 8400,
    },
    CipherCase {
        method: "aes-192-ctr",
        password: "interop-password",
        port: 8401,
    },
    CipherCase {
        method: "aes-256-ctr",
        password: "interop-password",
        port: 8402,
    },
    CipherCase {
        method: "chacha20-ietf",
        password: "interop-password",
        port: 8403,
    },
];

const LIBEV_CIPHERS: [CipherCase; 3] = [
    CipherCase {
        method: "aes-192-gcm",
        password: "interop-password",
        port: 8408,
    },
    CipherCase {
        method: "salsa20",
        password: "interop-password",
        port: 8404,
    },
    CipherCase {
        method: "chacha20",
        password: "interop-password",
        port: 8405,
    },
];

const NONE_CIPHER: CipherCase = CipherCase {
    method: "none",
    password: "",
    port: 8406,
};

const MULTI_USER_CIPHER: CipherCase = CipherCase {
    method: "2022-blake3-aes-128-gcm",
    password: "AAAAAAAAAAAAAAAAAAAAAA==:AQEBAQEBAQEBAQEBAQEBAQ==",
    port: 8407,
};

struct SpikeProcess {
    child: Child,
    profile: PathBuf,
    http_port: u16,
    socks_port: u16,
}

impl SpikeProcess {
    async fn start(case: CipherCase, server_port: u16, obfs: Option<&str>) -> Self {
        Self::start_profile(write_profile(case, server_port, obfs)).await
    }

    async fn start_sip003(
        case: CipherCase,
        server_port: u16,
        executable: &Path,
        options: &str,
        underlying: bool,
    ) -> Self {
        Self::start_profile(write_sip003_profile(
            case,
            server_port,
            executable,
            options,
            underlying,
        ))
        .await
    }

    async fn start_profile(profile: PathBuf) -> Self {
        let http_port = reserve_tcp_port();
        let mut socks_port = reserve_tcp_port();
        while socks_port == http_port {
            socks_port = reserve_tcp_port();
        }
        let child = Command::new(interop::spike_binary())
            .args([
                "run",
                "--file",
                profile.to_str().unwrap(),
                "--listen",
                "127.0.0.1",
                "--http-port",
                &http_port.to_string(),
                "--socks-port",
                &socks_port.to_string(),
                "--tcp-idle-timeout",
                &interop::tcp_idle_timeout_seconds(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let mut process = Self {
            child,
            profile,
            http_port,
            socks_port,
        };
        process.wait_until_ready().await;
        process
    }

    async fn wait_until_ready(&mut self) {
        let addresses = [
            SocketAddr::from((Ipv4Addr::LOCALHOST, self.http_port)),
            SocketAddr::from((Ipv4Addr::LOCALHOST, self.socks_port)),
        ];
        for address in addresses {
            for _ in 0..200 {
                if TcpStream::connect(address).await.is_ok() {
                    break;
                }
                if let Some(status) = self.child.try_wait().unwrap() {
                    panic!("Spike exited before listener startup: {status}");
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            assert!(
                TcpStream::connect(address).await.is_ok(),
                "Spike listener on {address} did not become ready"
            );
        }
    }
}

impl Drop for SpikeProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.profile);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires Docker; run only in the dedicated Shadowsocks interop job"]
async fn shadowsocks_2017_2022_and_simple_obfs_interoperate() {
    let network = DockerNetwork::start("shadowsocks", false).unwrap();
    let root = interop::manifest_dir();
    let nginx_config = root.join("testdata/interop/nginx-dual-stack.conf");
    let shadowsocks_config = root.join("testdata/interop/shadowsocks-rust.json");

    let origin = DockerService::start(
        DockerServiceSpec::new(
            "shadowsocks-origin",
            interop::reference_image("nginx-smoke").unwrap(),
        )
        .network(&network)
        .network_alias("shadowsocks-endurance.example.test")
        .network_alias(ORIGIN_HOST)
        .mount_read_only(nginx_config, "/etc/nginx/conf.d/default.conf"),
    )
    .unwrap();
    let udp_echo = DockerService::start(
        DockerServiceSpec::new(
            "shadowsocks-udp-echo",
            interop::reference_image("netshoot").unwrap(),
        )
        .network(&network)
        .network_alias(HOST_ECHO_NAME)
        .command([
            "socat",
            "UDP4-RECVFROM:7777,fork,reuseaddr",
            "EXEC:/bin/cat",
        ]),
    )
    .unwrap();
    let udp_echo_address = udp_echo
        .network_address(&network, interop::IpFamily::Ipv4)
        .unwrap();

    let mut server_spec = DockerServiceSpec::new(
        "shadowsocks-server",
        interop::reference_image("shadowsocks-rust").unwrap(),
    )
    .network(&network)
    .network_alias("shadowsocks.test")
    .mount_read_only(shadowsocks_config, "/etc/shadowsocks-rust/config.json");
    for case in CIPHERS.into_iter().chain(LEGACY_RUST_CIPHERS) {
        server_spec = server_spec
            .publish(PublishedPort::tcp(case.port))
            .publish(PublishedPort::udp(case.port));
    }
    server_spec = server_spec
        .publish(PublishedPort::tcp(NONE_CIPHER.port))
        .publish(PublishedPort::udp(NONE_CIPHER.port));
    let shadowsocks = DockerService::start(server_spec).unwrap();
    for case in CIPHERS.into_iter().chain(LEGACY_RUST_CIPHERS) {
        shadowsocks
            .wait_for_tcp(case.port, Duration::from_secs(20))
            .unwrap();
    }
    shadowsocks
        .wait_for_tcp(NONE_CIPHER.port, Duration::from_secs(20))
        .unwrap();

    // xchacha20-ietf-poly1305: shadowsocks-rust removed the method years
    // ago, so use sing-box as the reference server for this one case.
    let singbox = DockerService::start(
        DockerServiceSpec::new("singbox-ss", interop::reference_image("sing-box").unwrap())
            .network(&network)
            .network_alias("singbox.test")
            .publish(PublishedPort::tcp(8394))
            .publish(PublishedPort::udp(8394))
            .mount_read_only(
                root.join("testdata/interop/sing-box-ss.json"),
                "/etc/sing-box/config.json",
            )
            .command(["run", "-c", "/etc/sing-box/config.json"]),
    )
    .unwrap();
    singbox.wait_for_tcp(8394, Duration::from_secs(20)).unwrap();

    let libev = LIBEV_CIPHERS.map(|case| {
        let service = start_libev(&network, case);
        service
            .wait_for_tcp(case.port, Duration::from_secs(20))
            .unwrap();
        service
    });

    let obfs_http = start_simple_obfs(&network, "http", 9000);
    let obfs_tls = start_simple_obfs(&network, "tls", 9001);
    obfs_http
        .wait_for_tcp(9000, Duration::from_secs(20))
        .unwrap();
    obfs_tls
        .wait_for_tcp(9001, Duration::from_secs(20))
        .unwrap();

    let xchacha = CipherCase {
        method: "xchacha20-ietf-poly1305",
        password: "interop-password",
        port: 8394,
    };
    let x_server_port = singbox.host_port(PublishedPort::tcp(8394)).unwrap();
    let x_spike = SpikeProcess::start(xchacha, x_server_port, None).await;
    assert_tcp_round_trip(x_spike.http_port, xchacha.method).await;
    let x_udp_server_port = singbox.host_port(PublishedPort::udp(8394)).unwrap();
    let x_udp_spike = SpikeProcess::start(xchacha, x_udp_server_port, None).await;
    assert_udp_round_trip(x_udp_spike.socks_port, 7777, xchacha.method).await;

    for case in CIPHERS {
        let server_port = shadowsocks
            .host_port(PublishedPort::tcp(case.port))
            .unwrap();
        let spike = SpikeProcess::start(case, server_port, None).await;
        assert_tcp_round_trip(spike.http_port, case.method).await;

        let udp_server_port = shadowsocks
            .host_port(PublishedPort::udp(case.port))
            .unwrap();
        let udp_spike = SpikeProcess::start(case, udp_server_port, None).await;
        assert_udp_round_trip(udp_spike.socks_port, 7777, case.method).await;
    }

    for case in LEGACY_RUST_CIPHERS {
        let server_port = shadowsocks
            .host_port(PublishedPort::tcp(case.port))
            .unwrap();
        let spike = SpikeProcess::start(case, server_port, None).await;
        assert_tcp_round_trip(spike.http_port, case.method).await;

        let udp_server_port = shadowsocks
            .host_port(PublishedPort::udp(case.port))
            .unwrap();
        let udp_spike = SpikeProcess::start(case, udp_server_port, None).await;
        assert_udp_round_trip(udp_spike.socks_port, 7777, case.method).await;
    }

    for (case, service) in LIBEV_CIPHERS.into_iter().zip(&libev) {
        let server_port = service.host_port(PublishedPort::tcp(case.port)).unwrap();
        let spike = SpikeProcess::start(case, server_port, None).await;
        assert_tcp_round_trip(spike.http_port, case.method).await;

        let udp_server_port = service.host_port(PublishedPort::udp(case.port)).unwrap();
        let udp_spike = SpikeProcess::start(case, udp_server_port, None).await;
        assert_udp_round_trip_to(
            udp_spike.socks_port,
            &udp_echo_address.to_string(),
            7777,
            case.method,
        )
        .await;
    }

    let none_server_port = shadowsocks
        .host_port(PublishedPort::tcp(NONE_CIPHER.port))
        .unwrap();
    let none_spike = SpikeProcess::start(NONE_CIPHER, none_server_port, None).await;
    assert_tcp_round_trip(none_spike.http_port, "none without password").await;
    let none_udp_server_port = shadowsocks
        .host_port(PublishedPort::udp(NONE_CIPHER.port))
        .unwrap();
    let none_udp_spike = SpikeProcess::start(NONE_CIPHER, none_udp_server_port, None).await;
    assert_udp_round_trip(none_udp_spike.socks_port, 7777, "none without password").await;

    let obfs_cipher = CIPHERS[0];
    for (mode, service, port) in [("http", &obfs_http, 9000), ("tls", &obfs_tls, 9001)] {
        let server_port = service.host_port(PublishedPort::tcp(port)).unwrap();
        let spike = SpikeProcess::start(obfs_cipher, server_port, Some(mode)).await;
        assert_tcp_round_trip(spike.http_port, &format!("simple-obfs {mode}")).await;
    }

    let sip003 = compile_sip003_plugin();
    let direct_marker = unique_temp_path("sip003-direct", "txt");
    let direct_options = format!("mode=passthrough;marker={}", direct_marker.display());
    let plugin_case = CIPHERS[0];
    let plugin_server_port = shadowsocks
        .host_port(PublishedPort::tcp(plugin_case.port))
        .unwrap();
    let plugin_spike = SpikeProcess::start_sip003(
        plugin_case,
        plugin_server_port,
        &sip003,
        &direct_options,
        false,
    )
    .await;
    assert_tcp_round_trip(plugin_spike.http_port, "SIP003 direct").await;
    drop(plugin_spike);
    let marker = std::fs::read_to_string(&direct_marker).unwrap();
    assert!(
        marker.contains(&format!("remote=127.0.0.1:{plugin_server_port}")),
        "{marker}"
    );
    assert!(
        marker.contains(&format!("options={direct_options}")),
        "{marker}"
    );

    let chained_marker = unique_temp_path("sip003-chained", "txt");
    let chained_options = format!("mode=passthrough;marker={}", chained_marker.display());
    let chained_spike = SpikeProcess::start_sip003(
        plugin_case,
        plugin_server_port,
        &sip003,
        &chained_options,
        true,
    )
    .await;
    assert_tcp_round_trip(chained_spike.http_port, "SIP003 underlying-proxy").await;
    drop(chained_spike);
    assert!(chained_marker.exists());
    let _ = std::fs::remove_file(direct_marker);
    let _ = std::fs::remove_file(chained_marker);
    let _ = std::fs::remove_file(sip003);

    let udp_echo_log = std::fs::read_to_string(udp_echo.stop().unwrap()).unwrap();
    assert!(
        udp_echo_log.contains("nicolaka/netshoot:v0.14@sha256:"),
        "{udp_echo_log}"
    );
    let http_log = std::fs::read_to_string(obfs_http.stop().unwrap()).unwrap();
    assert!(http_log.contains("liaohuqiu/simple-obfs:0.0.2@sha256:"));
    let tls_log = std::fs::read_to_string(obfs_tls.stop().unwrap()).unwrap();
    assert!(tls_log.contains("liaohuqiu/simple-obfs:0.0.2@sha256:"));
    let singbox_log = std::fs::read_to_string(singbox.stop().unwrap()).unwrap();
    assert!(
        singbox_log.contains("sagernet/sing-box:v1.13.12@sha256:"),
        "{singbox_log}"
    );
    let shadowsocks_log = std::fs::read_to_string(shadowsocks.stop().unwrap()).unwrap();
    assert!(shadowsocks_log.contains("ssserver-rust:v1.24.0@sha256:"));
    for service in libev {
        let log = std::fs::read_to_string(service.stop().unwrap()).unwrap();
        assert!(
            log.contains("shadowsocks/shadowsocks-libev:v3.3.5@sha256:"),
            "{log}"
        );
    }
    let origin_log = std::fs::read_to_string(origin.stop().unwrap()).unwrap();
    assert!(origin_log.contains("GET / HTTP/1.1"), "{origin_log}");
    network.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires Docker; run only in the dedicated Shadowsocks interop job"]
async fn shadowsocks_2022_multi_user_interoperates() {
    let network = DockerNetwork::start("shadowsocks-multi-user", false).unwrap();
    let root = interop::manifest_dir();
    let origin = DockerService::start(
        DockerServiceSpec::new(
            "shadowsocks-multi-user-origin",
            interop::reference_image("nginx-smoke").unwrap(),
        )
        .network(&network)
        .network_alias(ORIGIN_HOST)
        .mount_read_only(
            root.join("testdata/interop/nginx-dual-stack.conf"),
            "/etc/nginx/conf.d/default.conf",
        ),
    )
    .unwrap();
    let udp_echo = DockerService::start(
        DockerServiceSpec::new(
            "shadowsocks-multi-user-udp-echo",
            interop::reference_image("netshoot").unwrap(),
        )
        .network(&network)
        .network_alias(HOST_ECHO_NAME)
        .command([
            "socat",
            "UDP4-RECVFROM:7777,fork,reuseaddr",
            "EXEC:/bin/cat",
        ]),
    )
    .unwrap();
    let shadowsocks = DockerService::start(
        DockerServiceSpec::new(
            "shadowsocks-multi-user-server",
            interop::reference_image("shadowsocks-rust").unwrap(),
        )
        .network(&network)
        .publish(PublishedPort::tcp(MULTI_USER_CIPHER.port))
        .publish(PublishedPort::udp(MULTI_USER_CIPHER.port))
        .mount_read_only(
            root.join("testdata/interop/shadowsocks-rust.json"),
            "/etc/shadowsocks-rust/config.json",
        ),
    )
    .unwrap();
    shadowsocks
        .wait_for_tcp(MULTI_USER_CIPHER.port, Duration::from_secs(20))
        .unwrap();

    let server_port = shadowsocks
        .host_port(PublishedPort::tcp(MULTI_USER_CIPHER.port))
        .unwrap();
    let spike = SpikeProcess::start(MULTI_USER_CIPHER, server_port, None).await;
    assert_tcp_round_trip(spike.http_port, "Shadowsocks 2022 multi-user").await;

    let udp_server_port = shadowsocks
        .host_port(PublishedPort::udp(MULTI_USER_CIPHER.port))
        .unwrap();
    let udp_spike = SpikeProcess::start(MULTI_USER_CIPHER, udp_server_port, None).await;
    assert_udp_round_trip(udp_spike.socks_port, 7777, "Shadowsocks 2022 multi-user").await;

    let shadowsocks_log = std::fs::read_to_string(shadowsocks.stop().unwrap()).unwrap();
    assert!(
        shadowsocks_log.contains("ssserver-rust:v1.24.0@sha256:"),
        "{shadowsocks_log}"
    );
    let udp_echo_log = std::fs::read_to_string(udp_echo.stop().unwrap()).unwrap();
    assert!(
        udp_echo_log.contains("nicolaka/netshoot:v0.14@sha256:"),
        "{udp_echo_log}"
    );
    let origin_log = std::fs::read_to_string(origin.stop().unwrap()).unwrap();
    assert!(origin_log.contains("GET / HTTP/1.1"), "{origin_log}");
    network.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "requires Linux and Docker; run only through the opt-in endurance runner"]
async fn shadowsocks_chain_endurance() {
    let network = DockerNetwork::start("shadowsocks-endurance", false).unwrap();
    let root = interop::manifest_dir();
    let origin = DockerService::start(
        DockerServiceSpec::new(
            "shadowsocks-endurance-origin",
            interop::reference_image("nginx-smoke").unwrap(),
        )
        .network(&network)
        .network_alias(ORIGIN_HOST)
        .mount_read_only(
            root.join("testdata/interop/nginx-dual-stack.conf"),
            "/etc/nginx/conf.d/default.conf",
        ),
    )
    .unwrap();
    let udp_echo = DockerService::start(
        DockerServiceSpec::new(
            "shadowsocks-endurance-udp-echo",
            interop::reference_image("netshoot").unwrap(),
        )
        .network(&network)
        .network_alias(HOST_ECHO_NAME)
        .command([
            "socat",
            "UDP4-RECVFROM:7777,fork,reuseaddr",
            "EXEC:/bin/cat",
        ]),
    )
    .unwrap();
    let proxy = DockerService::start(
        DockerServiceSpec::new(
            "shadowsocks-endurance-underlying",
            interop::reference_image("gost-standard-proxy").unwrap(),
        )
        .network(&network)
        .publish(PublishedPort::tcp(8080))
        .publish(PublishedPort::tcp(1081))
        .command([
            "-L",
            "http://spike:interop-password@:8080",
            "-L",
            "socks5+tls://spike:interop-password@:1081?notls=true",
        ]),
    )
    .unwrap();
    let shadowsocks_host_port = reserve_tcp_port();
    let mut shadowsocks = DockerService::start(
        DockerServiceSpec::new(
            "shadowsocks-endurance-server",
            interop::reference_image("shadowsocks-rust").unwrap(),
        )
        .network(&network)
        .network_alias("shadowsocks-endurance.example.test")
        .publish_host(
            PublishedPort::tcp(CIPHERS[0].port),
            "127.0.0.1",
            shadowsocks_host_port,
        )
        .publish_host(
            PublishedPort::udp(CIPHERS[0].port),
            "127.0.0.1",
            shadowsocks_host_port,
        )
        .mount_read_only(
            root.join("testdata/interop/shadowsocks-rust-endurance.json"),
            "/etc/shadowsocks-rust/config.json",
        ),
    )
    .unwrap();
    for port in [8080, 1081] {
        proxy.wait_for_tcp(port, Duration::from_secs(20)).unwrap();
    }
    shadowsocks
        .wait_for_tcp(CIPHERS[0].port, Duration::from_secs(20))
        .unwrap();
    let foundation_port = proxy.host_port(PublishedPort::tcp(8080)).unwrap();
    let process =
        SpikeProcess::start_profile(write_chain_profile(foundation_port, shadowsocks_host_port))
            .await;

    let mut live = open_tcp_tunnel(process.http_port, "Shadowsocks chained idle").await;
    tokio::time::sleep(Duration::from_secs(interop::soak_idle_seconds())).await;
    assert_http_response(&mut live, "Shadowsocks chained idle").await;

    let concurrency = interop::soak_concurrency();
    let restart_every = interop::soak_restart_every();
    let mut schedule = interop::SoakSchedule::start().await;
    let mut restarts = 0usize;
    while schedule.should_run() {
        let iteration = schedule.iteration();
        let mut operations = tokio::task::JoinSet::new();
        for operation in 0..concurrency {
            let port = process.http_port;
            operations.spawn(async move {
                assert_tcp_round_trip(
                    port,
                    &format!("Shadowsocks chained endurance {iteration}/{operation}"),
                )
                .await;
            });
        }
        while let Some(result) = operations.join_next().await {
            result.unwrap();
        }

        let mut udp_operations = tokio::task::JoinSet::new();
        for operation in 0..concurrency.min(8) {
            let socks_port = process.socks_port;
            udp_operations.spawn(async move {
                assert_udp_round_trip(
                    socks_port,
                    7777,
                    &format!("Shadowsocks UDP endurance {iteration}/{operation}"),
                )
                .await;
            });
        }
        while let Some(result) = udp_operations.join_next().await {
            result.unwrap();
        }
        schedule.complete_iteration();

        if schedule.iteration().is_multiple_of(restart_every) && schedule.has_more_work() {
            shadowsocks.restart().unwrap();
            shadowsocks
                .wait_for_tcp(CIPHERS[0].port, Duration::from_secs(20))
                .unwrap();
            assert_tcp_round_trip_eventually(
                process.http_port,
                "Shadowsocks chained restart recovery",
            )
            .await;
            restarts += 1;
        }
        schedule.begin_measurement_if_ready().await;
    }
    let iterations = schedule.iteration();
    assert!(restarts > 0 || iterations <= restart_every);
    schedule.finish().await;

    drop(process);
    let shadowsocks_log = std::fs::read_to_string(shadowsocks.stop().unwrap()).unwrap();
    assert!(
        shadowsocks_log.contains("ssserver-rust:v1.24.0@sha256:"),
        "{shadowsocks_log}"
    );
    let proxy_log = std::fs::read_to_string(proxy.stop().unwrap()).unwrap();
    assert!(
        proxy_log.contains("gogost/gost:3.2.6@sha256:"),
        "{proxy_log}"
    );
    let udp_echo_log = std::fs::read_to_string(udp_echo.stop().unwrap()).unwrap();
    assert!(
        udp_echo_log.contains("nicolaka/netshoot:v0.14@sha256:"),
        "{udp_echo_log}"
    );
    origin.stop().unwrap();
    network.stop().unwrap();
}

fn start_simple_obfs(network: &DockerNetwork, mode: &str, port: u16) -> DockerService {
    DockerService::start(
        DockerServiceSpec::new(
            format!("simple-obfs-{mode}"),
            interop::reference_image("simple-obfs").unwrap(),
        )
        .network(network)
        .publish(PublishedPort::tcp(port))
        .command([
            "obfs-server".to_string(),
            "-s".to_string(),
            "0.0.0.0".to_string(),
            "-p".to_string(),
            port.to_string(),
            "--obfs".to_string(),
            mode.to_string(),
            "-r".to_string(),
            "shadowsocks.test:8388".to_string(),
            "-v".to_string(),
        ]),
    )
    .unwrap()
}

fn start_libev(network: &DockerNetwork, case: CipherCase) -> DockerService {
    DockerService::start(
        DockerServiceSpec::new(
            format!("shadowsocks-libev-{}", case.method),
            interop::reference_image("shadowsocks-libev").unwrap(),
        )
        .network(network)
        .publish(PublishedPort::tcp(case.port))
        .publish(PublishedPort::udp(case.port))
        .command([
            "ss-server".to_string(),
            "-s".to_string(),
            "0.0.0.0".to_string(),
            "-p".to_string(),
            case.port.to_string(),
            "-k".to_string(),
            case.password.to_string(),
            "-m".to_string(),
            case.method.to_string(),
            "-u".to_string(),
            "-v".to_string(),
        ]),
    )
    .unwrap()
}

fn reserve_tcp_port() -> u16 {
    std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn write_profile(case: CipherCase, server_port: u16, obfs: Option<&str>) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "spike-interop-shadowsocks-{}-{}-{}.conf",
        case.method,
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let obfs = obfs
        .map(|mode| format!(", obfs={mode}, obfs-host=www.bing.com"))
        .unwrap_or_default();
    let password = if case.password.is_empty() {
        String::new()
    } else {
        format!(", password={}", case.password)
    };
    std::fs::write(
        &path,
        format!(
            "[Proxy]\n\
             Reference = ss, 127.0.0.1, {server_port}, encrypt-method={}{password}, udp-relay=true{}\n\
             [Rule]\n\
             FINAL,Reference\n",
            case.method, obfs
        ),
    )
    .unwrap();
    path
}

fn write_chain_profile(foundation_port: u16, shadowsocks_host_port: u16) -> PathBuf {
    let path = unique_temp_path("shadowsocks-chain-profile", "conf");
    std::fs::write(
        &path,
        format!(
            "[General]\n\
             loglevel = error\n\
             [Proxy]\n\
             Foundation = http, 127.0.0.1, {foundation_port}, spike, interop-password\n\
             Middle = socks5-tls, 127.0.0.1, 1081, spike, interop-password, sni=localhost, skip-cert-verify=true, underlying-proxy=Foundation\n\
             Reference = ss, shadowsocks-endurance.example.test, 8388, encrypt-method=aes-128-gcm, password=interop-password, underlying-proxy=Middle\n\
             UdpReference = ss, 127.0.0.1, {shadowsocks_host_port}, encrypt-method=aes-128-gcm, password=interop-password, udp-relay=true\n\
             [Rule]\n\
             PROTOCOL,UDP,UdpReference\n\
             FINAL,Reference\n"
        ),
    )
    .unwrap();
    path
}

fn write_sip003_profile(
    case: CipherCase,
    server_port: u16,
    executable: &Path,
    options: &str,
    underlying: bool,
) -> PathBuf {
    let path = unique_temp_path("sip003-profile", "conf");
    let underlying = if underlying {
        ", underlying-proxy=DIRECT"
    } else {
        ""
    };
    std::fs::write(
        &path,
        format!(
            "[Proxy]\n\
             Reference = ss, 127.0.0.1, {server_port}, encrypt-method={}, password={}, plugin={}, plugin-opts={options}{underlying}\n\
             [Rule]\n\
             FINAL,Reference\n",
            case.method,
            case.password,
            executable.display(),
        ),
    )
    .unwrap();
    path
}

fn compile_sip003_plugin() -> PathBuf {
    let root = interop::manifest_dir();
    let bundled = root.join("testdata/interop/bin/sip003-passthrough");
    if bundled.is_file() {
        return bundled;
    }
    let source = root.join("crates/spike-app/tests/support/sip003_passthrough.rs");
    let executable = unique_temp_path("sip003-plugin", std::env::consts::EXE_EXTENSION);
    let status = Command::new("rustc")
        .args(["--edition=2024", "-o"])
        .arg(&executable)
        .arg(source)
        .status()
        .unwrap();
    assert!(status.success(), "compile SIP003 fixture: {status}");
    executable
}

fn unique_temp_path(label: &str, extension: &str) -> PathBuf {
    let suffix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let mut path = std::env::temp_dir().join(format!(
        "spike-interop-{label}-{}-{suffix}",
        std::process::id()
    ));
    if !extension.is_empty() {
        path.set_extension(extension);
    }
    path
}

async fn assert_tcp_round_trip(spike_port: u16, case: &str) {
    let mut stream = open_tcp_tunnel(spike_port, case).await;
    assert_http_response(&mut stream, case).await;
}

async fn assert_tcp_round_trip_eventually(spike_port: u16, case: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let Some(mut stream) = try_open_tcp_tunnel(spike_port, case).await else {
            assert!(
                tokio::time::Instant::now() < deadline,
                "{case}: chain did not recover"
            );
            tokio::time::sleep(Duration::from_millis(250)).await;
            continue;
        };
        assert_http_response(&mut stream, case).await;
        return;
    }
}

async fn open_tcp_tunnel(spike_port: u16, case: &str) -> TcpStream {
    try_open_tcp_tunnel(spike_port, case)
        .await
        .unwrap_or_else(|| panic!("{case}: Spike rejected the tunnel"))
}

async fn try_open_tcp_tunnel(spike_port: u16, _case: &str) -> Option<TcpStream> {
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, spike_port));
    let mut stream = TcpStream::connect(address).await.unwrap();
    stream
        .write_all(
            format!("CONNECT {ORIGIN_HOST}:80 HTTP/1.1\r\nHost: {ORIGIN_HOST}:80\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    let head = read_http_head(&mut stream).await;
    head.starts_with(b"HTTP/1.1 200 Connection Established\r\n")
        .then_some(stream)
}

async fn assert_http_response(stream: &mut TcpStream, case: &str) {
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: origin.test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    let read_result = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if response
                .windows(b"spike-interop\n".len())
                .any(|window| window == b"spike-interop\n")
            {
                return Ok::<(), std::io::Error>(());
            }
            if response.len() > 1024 * 1024 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "origin response exceeded 1 MiB",
                ));
            }
            let mut chunk = [0u8; 4096];
            let read = stream.read(&mut chunk).await?;
            if read == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "origin closed before the expected response body",
                ));
            }
            response.extend_from_slice(&chunk[..read]);
        }
    })
    .await;
    match read_result {
        Ok(Ok(())) => {}
        Ok(Err(error)) => panic!("{case}: {error}: {}", String::from_utf8_lossy(&response)),
        Err(_) => panic!(
            "{case}: origin response timed out: {}",
            String::from_utf8_lossy(&response)
        ),
    }
    assert!(
        response.starts_with(b"HTTP/1.1 200 OK\r\n")
            && response
                .windows(b"spike-interop\n".len())
                .any(|window| window == b"spike-interop\n"),
        "{case}: {}",
        String::from_utf8_lossy(&response)
    );
}

async fn read_http_head(stream: &mut TcpStream) -> Vec<u8> {
    let mut head = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let mut chunk = [0u8; 1024];
            let read = stream.read(&mut chunk).await.unwrap();
            assert!(read > 0, "Spike closed before an HTTP response");
            head.extend_from_slice(&chunk[..read]);
            if head.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
            assert!(head.len() <= 16 * 1024, "Spike response head is too large");
        }
    })
    .await
    .expect("Spike CONNECT response timed out");
    head
}

async fn assert_udp_round_trip(spike_port: u16, echo_port: u16, case: &str) {
    assert_udp_round_trip_to(spike_port, HOST_ECHO_NAME, echo_port, case).await;
}

async fn assert_udp_round_trip_to(spike_port: u16, echo_host: &str, echo_port: u16, case: &str) {
    let mut control = TcpStream::connect((Ipv4Addr::LOCALHOST, spike_port))
        .await
        .unwrap();
    control.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut greeting = [0u8; 2];
    control.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [0x05, 0x00], "{case}: SOCKS5 greeting");

    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let client_port = client.local_addr().unwrap().port();
    let mut associate = vec![0x05, 0x03, 0x00, 0x01, 127, 0, 0, 1];
    associate.extend_from_slice(&client_port.to_be_bytes());
    control.write_all(&associate).await.unwrap();
    let relay_port = read_socks5_reply_port(&mut control, case).await;

    let payload = format!("spike-udp-{case}").into_bytes();
    let mut packet = vec![0x00, 0x00, 0x00];
    if let Ok(address) = echo_host.parse::<Ipv4Addr>() {
        packet.push(0x01);
        packet.extend_from_slice(&address.octets());
    } else {
        packet.extend_from_slice(&[0x03, echo_host.len() as u8]);
        packet.extend_from_slice(echo_host.as_bytes());
    }
    packet.extend_from_slice(&echo_port.to_be_bytes());
    packet.extend_from_slice(&payload);
    client
        .send_to(&packet, (Ipv4Addr::LOCALHOST, relay_port))
        .await
        .unwrap();

    let mut response = vec![0u8; 65_535];
    let len = tokio::time::timeout(Duration::from_secs(10), client.recv(&mut response))
        .await
        .unwrap_or_else(|_| panic!("{case}: UDP response timed out"))
        .unwrap();
    response.truncate(len);
    assert_eq!(
        socks5_udp_payload(&response),
        payload,
        "{case}: UDP payload"
    );
}

async fn read_socks5_reply_port(control: &mut TcpStream, case: &str) -> u16 {
    let mut head = [0u8; 4];
    control.read_exact(&mut head).await.unwrap();
    assert_eq!(head[..3], [0x05, 0x00, 0x00], "{case}: UDP ASSOCIATE");
    match head[3] {
        0x01 => {
            let mut address_and_port = [0u8; 6];
            control.read_exact(&mut address_and_port).await.unwrap();
            u16::from_be_bytes([address_and_port[4], address_and_port[5]])
        }
        0x04 => {
            let mut address_and_port = [0u8; 18];
            control.read_exact(&mut address_and_port).await.unwrap();
            u16::from_be_bytes([address_and_port[16], address_and_port[17]])
        }
        atyp => panic!("{case}: unexpected UDP ASSOCIATE address type {atyp}"),
    }
}

fn socks5_udp_payload(packet: &[u8]) -> Vec<u8> {
    assert!(packet.len() >= 4 && packet[..3] == [0x00, 0x00, 0x00]);
    let address_len = match packet[3] {
        0x01 => 4,
        0x03 => 1 + packet.get(4).copied().unwrap_or_default() as usize,
        0x04 => 16,
        atyp => panic!("unexpected SOCKS5 UDP address type {atyp}"),
    };
    let payload_offset = 4 + address_len + 2;
    assert!(packet.len() >= payload_offset);
    packet[payload_offset..].to_vec()
}
