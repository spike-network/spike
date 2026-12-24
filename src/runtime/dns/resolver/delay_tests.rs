use super::*;

fn config() -> DnsConfig {
    DnsConfig {
        use_system_resolvers: false,
        read_etc_hosts: false,
        ..Default::default()
    }
}

#[tokio::test]
async fn delay_without_an_upstream_is_an_error() {
    let dns = DnsResolver::new(config());
    assert!(dns.measure_delay().await.is_err());
    assert_eq!(dns.metrics().await.cache_entries, 0);
}

// A blocking task keeps the paused clock from advancing on its own, so the
// only latency is the one the upstream injects before its negative answer.
#[tokio::test(start_paused = true)]
async fn delay_measures_a_negative_response_without_using_the_address_cache() {
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut cfg = config();
    cfg.servers.push(upstream.local_addr().unwrap());
    let dns = DnsResolver::new(cfg);
    let (release, held) = std::sync::mpsc::channel::<()>();
    let hold = tokio::task::spawn_blocking(move || {
        let _ = held.recv();
    });
    let server = tokio::spawn(async move {
        let mut buffer = [0; 512];
        for rcode in [0, 3] {
            let (length, peer) =
                tokio::time::timeout(Duration::from_secs(3), upstream.recv_from(&mut buffer))
                    .await
                    .unwrap()
                    .unwrap();
            let question = parse_dns_question(&buffer[..length]).unwrap();
            let response = if rcode == 0 {
                address_response(&buffer[..length], &question, [192, 0, 2, 10]).unwrap()
            } else {
                tokio::time::advance(Duration::from_millis(30)).await;
                dns_error_response(&buffer[..length], &question, rcode).unwrap()
            };
            upstream.send_to(&response, peer).await.unwrap();
        }
    });
    assert_eq!(
        dns.resolve("dns-delay.invalid").await,
        vec!["192.0.2.10".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(dns.metrics().await.cache_entries, 1);
    let delay = tokio::time::timeout(Duration::from_secs(3), dns.measure_delay())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(delay, 30);
    server.await.unwrap();
    assert_eq!(dns.metrics().await.cache_entries, 1);
    release.send(()).unwrap();
    hold.await.unwrap();
}

#[tokio::test]
async fn delay_rejects_server_failure_instead_of_reporting_success() {
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut cfg = config();
    cfg.servers.push(upstream.local_addr().unwrap());
    let dns = DnsResolver::new(cfg);
    let server = tokio::spawn(async move {
        let mut buffer = [0; 512];
        let (length, peer) = upstream.recv_from(&mut buffer).await.unwrap();
        let question = parse_dns_question(&buffer[..length]).unwrap();
        upstream
            .send_to(
                &dns_error_response(&buffer[..length], &question, 2).unwrap(),
                peer,
            )
            .await
            .unwrap();
    });
    let error = tokio::time::timeout(Duration::from_secs(3), dns.measure_delay())
        .await
        .unwrap()
        .unwrap_err();
    assert!(error.contains("error code 2"));
    server.await.unwrap();
    assert_eq!(dns.metrics().await.cache_entries, 0);
}
