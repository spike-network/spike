#![cfg(feature = "interop-tests")]

#[path = "../support/interop.rs"]
mod interop;

use interop::{DockerService, DockerServiceSpec, PublishedPort};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::Command;
use std::time::Duration;

#[test]
fn reference_image_inventory_is_digest_pinned() {
    let images = interop::all_reference_images().unwrap();
    assert!(!images.is_empty());
    for image in images {
        assert!(
            image
                .reference
                .contains(&format!(":{}@sha256:", image.version))
        );
        assert_eq!(image.reference.rsplit("@sha256:").next().unwrap().len(), 64);
    }
}

#[cfg(unix)]
#[test]
fn udp_port_leases_are_exclusive_across_file_descriptions() {
    let socket = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = socket.local_addr().unwrap().port();
    let path = interop::udp_port_lease_path(port);

    let first = interop::try_acquire_udp_port_lease(port)
        .unwrap()
        .expect("first lease");
    assert!(
        interop::try_acquire_udp_port_lease(port).unwrap().is_none(),
        "second file description acquired an active lease"
    );
    drop(first);
    let second = interop::try_acquire_udp_port_lease(port)
        .unwrap()
        .expect("lease after release");
    drop(second);
    std::fs::remove_file(path).unwrap();
}

#[tokio::test]
async fn soak_schedule_supports_iterations_and_timed_measurement() {
    let mut iterations = interop::SoakSchedule::for_test(3, None, None);
    for expected in 0..3 {
        assert!(iterations.should_run());
        assert_eq!(iterations.iteration(), expected);
        iterations.complete_iteration();
    }
    assert!(!iterations.should_run());
    iterations.finish().await;

    let mut timed = interop::SoakSchedule::for_test(1, Some(Duration::ZERO), Some(Duration::ZERO));
    assert!(timed.should_run());
    timed.complete_iteration();
    assert!(timed.has_more_work());
    assert!(timed.begin_measurement_if_ready().await);
    assert!(!timed.begin_measurement_if_ready().await);
    assert!(!timed.should_run());
    timed.finish().await;
}

#[test]
#[ignore = "requires Docker; run only in the dedicated interop job"]
fn docker_harness_allocates_ports_captures_logs_and_cleans_up() {
    let image = interop::reference_image("nginx-smoke").unwrap();
    let service = DockerService::start(
        DockerServiceSpec::new("harness-smoke", image).publish(PublishedPort::tcp(80)),
    )
    .unwrap();
    let address = service.wait_for_tcp(80, Duration::from_secs(15)).unwrap();
    let container_id = service.container_id().to_string();

    let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(2)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");

    let log_path = service.stop().unwrap();
    let logs = std::fs::read_to_string(&log_path).unwrap();
    assert!(logs.contains("nginx:1.27.5-alpine@sha256:"), "{logs}");
    assert!(logs.contains("GET / HTTP/1.1"), "{logs}");

    let inspect = Command::new("docker")
        .args(["inspect", &container_id])
        .output()
        .unwrap();
    assert!(
        !inspect.status.success(),
        "container leaked: {container_id}"
    );
}
