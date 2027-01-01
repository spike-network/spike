//! Criterion micro-benches for the framing/crypto hot paths.
//!
//! Run with: `cargo bench --features bench-internals`

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use spike_core::runtime::bench::{
    connection_log, dashboard, dns_cache, endpoint_dns, event_log, policy, process_lookup, router,
    snell, ss, transparent_udp, tun, udp_direct, vmess,
};
use std::hint::black_box;

const FRAMES: usize = 64;

/// AES-128-GCM keeps the original benchmark IDs, so the regression gate still
/// finds its baselines; ChaCha20-Poly1305 gets IDs of its own.
const AEADS: [(&str, &str); 2] = [("aes-128-gcm", ""), ("chacha20-ietf-poly1305", "_chacha20")];

fn ss_tcp(c: &mut Criterion) {
    let mut group = c.benchmark_group("ss_tcp");
    for (method, suffix) in AEADS {
        for size in [1024usize, 0x3FFF] {
            let payload = vec![0xA5u8; size];
            group.throughput(Throughput::Bytes((size * FRAMES) as u64));
            group.bench_with_input(
                BenchmarkId::new(format!("encrypt{suffix}"), size),
                &payload,
                |b, p| {
                    b.iter(|| ss::tcp_write_frames(method, black_box(p), FRAMES));
                },
            );
            let ciphertext = ss::tcp_ciphertext(method, &payload, FRAMES);
            group.bench_with_input(
                BenchmarkId::new(format!("decrypt{suffix}"), size),
                &ciphertext,
                |b, ct| {
                    b.iter(|| ss::tcp_decrypt_frames(method, black_box(ct)));
                },
            );
        }
    }
    group.finish();
}

fn ss_udp(c: &mut Criterion) {
    let payload = vec![0xA5u8; 1400];
    let mut group = c.benchmark_group("ss_udp");
    group.throughput(Throughput::Bytes(1400));
    group.bench_function("seal_2017", |b| {
        b.iter(|| ss::udp_seal_2017(black_box(&payload)));
    });
    let packet = ss::udp_seal_2017(&payload);
    group.bench_function("open_2017", |b| {
        b.iter(|| ss::udp_open_2017(black_box(&packet)));
    });
    let mut session = ss::ss2022_udp_session();
    group.bench_function("seal_2022", |b| {
        b.iter(|| ss::ss2022_udp_seal(&mut session, black_box(&payload)));
    });
    group.finish();
}

fn vmess_frames(c: &mut Criterion) {
    // Max wire chunk is 0x4000 including the 16-byte AEAD tag.
    let payload = vec![0xA5u8; 16 * 1024 - 16];
    let mut group = c.benchmark_group("vmess");
    group.throughput(Throughput::Bytes((payload.len() * FRAMES) as u64));
    for (security, suffix) in AEADS {
        group.bench_function(format!("encode{suffix}"), |b| {
            b.iter(|| vmess::encode_frames(security, black_box(&payload), FRAMES));
        });
        let wire = vmess::wire_frames(security, &payload, FRAMES);
        group.bench_function(format!("decode{suffix}"), |b| {
            b.iter(|| vmess::decode_frames(security, black_box(wire.clone())));
        });
    }
    group.finish();
}

fn snell_frames(c: &mut Criterion) {
    // One max-size v4/v5 frame per write; v6 splits each write into records
    // sized by its PSK-derived profile.
    let payload = vec![0xA5u8; 0x3FFF];
    let bytes = payload.len() * FRAMES;
    let mut group = c.benchmark_group("snell");
    group.throughput(Throughput::Bytes(bytes as u64));
    group.bench_function("v4_encode", |b| {
        b.iter(|| snell::v4::encode_frames(black_box(&payload), FRAMES));
    });
    let wire = snell::v4::wire_frames(&payload, FRAMES);
    assert_eq!(snell::v4::decode_frames(wire.clone()), bytes);
    group.bench_function("v4_decode", |b| {
        b.iter(|| snell::v4::decode_frames(black_box(wire.clone())));
    });
    group.bench_function("v6_encode", |b| {
        b.iter(|| snell::v6::encode_records(black_box(&payload), FRAMES));
    });
    let wire = snell::v6::wire_records(&payload, FRAMES);
    assert_eq!(snell::v6::decode_records(wire.clone()), bytes);
    group.bench_function("v6_decode", |b| {
        b.iter(|| snell::v6::decode_records(black_box(wire.clone())));
    });
    group.finish();
}

fn router_domains(c: &mut Criterion) {
    let mut group = c.benchmark_group("router_domains");
    for rule_count in [1_000usize, 10_000, 100_000] {
        let table = router::domain_table(rule_count);
        group.bench_with_input(
            BenchmarkId::new("late_hit", rule_count),
            &table,
            |b, table| b.iter(|| router::match_late(black_box(table))),
        );
        group.bench_with_input(
            BenchmarkId::new("miss_to_final", rule_count),
            &table,
            |b, table| b.iter(|| router::match_miss(black_box(table))),
        );
    }
    group.finish();
}

fn wildcard_routing(c: &mut Criterion) {
    let mut group = c.benchmark_group("wildcard_routing");
    for size in [8, 1_000, 10_000] {
        let table = router::WildcardTable::new(size);
        group.bench_function(BenchmarkId::new("host_late_hit", size), |b| {
            b.iter(|| black_box(&table).host_hit());
        });
        group.bench_function(BenchmarkId::new("host_miss", size), |b| {
            b.iter(|| black_box(&table).host_miss());
        });
        group.bench_function(BenchmarkId::new("rule_late_hit", size), |b| {
            b.iter(|| black_box(&table).rule_hit());
        });
        group.bench_function(BenchmarkId::new("route_with_dns", size), |b| {
            b.iter(|| black_box(&table).route_with_dns());
        });
    }
    group.finish();
}

fn router_glob(c: &mut Criterion) {
    let mut group = c.benchmark_group("router_glob");
    let cases = [
        (
            "process_hit",
            "*Helper*",
            "Example Browser Helper (Renderer)",
            false,
        ),
        (
            "process_miss",
            "*Updater*",
            "Example Browser Helper (Renderer)",
            false,
        ),
        (
            "user_agent_hit",
            "ExampleApp/*",
            "ExampleApp/7.12.3 (iPhone; iOS 18.0; Scale/3.00) Network/1.0",
            false,
        ),
        (
            "host_case_hit",
            "*.EXAMPLE.com",
            "api.cdn.example.com",
            true,
        ),
    ];
    for (name, pattern, text, ascii_case_insensitive) in cases {
        group.bench_function(name, |b| {
            b.iter(|| {
                router::glob_match(black_box(pattern), black_box(text), ascii_case_insensitive)
            })
        });
    }
    group.finish();
}

fn router_gateway_rules(c: &mut Criterion) {
    let mut group = c.benchmark_group("router_gateway_rules");
    for rule_count in [1_000usize, 10_000, 100_000] {
        let table = router::gateway_table(rule_count);
        assert_eq!(
            router::match_gateway(&table, router::GatewayMatchCase::DnsFailure),
            "DIRECT"
        );
        for (name, case) in [
            ("domain_late_hit", router::GatewayMatchCase::DomainLateHit),
            ("cidr_late_hit", router::GatewayMatchCase::CidrLateHit),
            ("miss_to_final", router::GatewayMatchCase::MissToFinal),
            ("dns_failure", router::GatewayMatchCase::DnsFailure),
        ] {
            group.bench_with_input(BenchmarkId::new(name, rule_count), &table, |b, table| {
                b.iter(|| router::match_gateway(black_box(table), case))
            });
        }
    }
    group.finish();
}

fn router_address_compatibility(c: &mut Criterion) {
    let mut group = c.benchmark_group("router_address_compatibility");
    for rule_count in [1_000usize, 10_000] {
        let table = router::gateway_table(rule_count);
        for address_count in [2usize, 8] {
            group.bench_with_input(
                BenchmarkId::new(format!("{address_count}_addresses"), rule_count),
                &table,
                |b, table| {
                    b.iter(|| {
                        router::match_gateway_multi_address_miss(black_box(table), address_count)
                    })
                },
            );
        }
    }
    group.finish();
}

fn policy_lookup(c: &mut Criterion) {
    let mut group = c.benchmark_group("policy_lookup");
    for policy_count in [1_000usize, 10_000] {
        let fixture = policy::policy_lookup_fixture(policy_count);
        group.bench_with_input(
            BenchmarkId::new("exact_late_hit", policy_count),
            &fixture,
            |b, fixture| b.iter(|| policy::find_exact(black_box(fixture))),
        );
    }
    group.finish();
}

fn smart_priority(c: &mut Criterion) {
    let mut group = c.benchmark_group("smart_priority");
    for member_count in [16usize, 64] {
        let fixture = policy::smart_priority_fixture(member_count, 8);
        group.bench_with_input(
            BenchmarkId::new("eight_rules", member_count),
            &fixture,
            |b, fixture| b.iter(|| policy::evaluate_smart_priorities(black_box(fixture))),
        );
    }
    group.finish();
}

fn mitm_hosts(c: &mut Criterion) {
    let mut group = c.benchmark_group("mitm_hosts");
    for size in [8, 1000, 10_000] {
        let last = size - 2;
        let raw = std::cell::LazyCell::new(|| {
            let mut raw = (0..=last)
                .map(|id| format!("*.mock-{id}.example.test"))
                .collect::<Vec<_>>();
            raw.push(format!("-blocked.mock-{last}.example.test"));
            raw.join(",")
        });
        let lookup = std::cell::LazyCell::new(|| {
            spike_core::runtime::bench::http_inspect::hostname_matcher(&raw)
        });
        for (name, host, port, sniffed, expected) in [
            (
                "late_hit",
                format!("api.mock-{last}.example.test"),
                443,
                false,
                true,
            ),
            ("miss", "miss.example.test".to_owned(), 443, false, false),
            (
                "sni_exclusion",
                format!("blocked.mock-{last}.example.test"),
                8443,
                true,
                false,
            ),
        ] {
            group.bench_function(BenchmarkId::new(name, size), |b| {
                assert_eq!(lookup(&host, port, sniffed), expected);
                b.iter(|| lookup(black_box(&host), black_box(port), black_box(sniffed)));
            });
        }
    }
    group.finish();
}

fn dashboard_reads(c: &mut Criterion) {
    let mut group = c.benchmark_group("dns_records");
    for count in [32, 4096, 32_768] {
        let read = std::cell::LazyCell::new(|| {
            let read = dashboard::dns_records(count);
            let page: serde_json::Value = serde_json::from_slice(&read()).unwrap();
            let records = page["records"].as_array().unwrap();
            assert_eq!(records.len(), count.min(4096));
            assert_eq!(records[0]["domain"], "mock-00000.example.test");
            assert_eq!(
                records.last().unwrap()["domain"],
                format!("mock-{:05}.example.test", records.len() - 1)
            );
            read
        });
        group.bench_function(BenchmarkId::new("json", count), |b| {
            b.iter(&*read);
        });
    }
    group.finish();

    let mut group = c.benchmark_group("capture_filter");
    for patterns in [0, 1, 16] {
        let poll = std::cell::LazyCell::new(|| {
            let poll = dashboard::connection_poll(1000, patterns);
            let delta = poll(false);
            assert!(!delta.reset && delta.recent.is_empty());
            assert_eq!(
                delta.recent_ids.len(),
                if patterns == 0 { 1000 } else { 500 }
            );
            for _ in 0..2 {
                let alternate = poll(true);
                assert!(!alternate.reset && alternate.recent.is_empty());
                assert_eq!(alternate.recent_ids, delta.recent_ids);
            }
            poll
        });
        group.bench_function(BenchmarkId::new("recent_1000", patterns), |b| {
            b.iter(|| poll(false));
        });
        group.bench_function(BenchmarkId::new("alternating_1000", patterns), |b| {
            b.iter(|| poll(true));
        });
    }
    group.finish();
}

fn connection_log_snapshot(c: &mut Criterion) {
    let mut group = c.benchmark_group("connection_log_snapshot");
    for live_count in [200usize, 2_000, 10_000] {
        let fixture = connection_log::ConnectionLogFixture::new(live_count, 200);
        group.bench_with_input(
            BenchmarkId::new("full_with_recent_200", live_count),
            &fixture,
            |b, fixture| b.iter(|| black_box(fixture.snapshot_checksum())),
        );
        group.bench_with_input(
            BenchmarkId::new("live_only", live_count),
            &fixture,
            |b, fixture| b.iter(|| black_box(fixture.live_snapshot_checksum())),
        );
        group.bench_with_input(
            BenchmarkId::new("recent_200_only", live_count),
            &fixture,
            |b, fixture| b.iter(|| black_box(fixture.recent_snapshot_checksum())),
        );
    }
    group.finish();
}

fn tun_flow_transitions(c: &mut Criterion) {
    let mut group = c.benchmark_group("tun_flow_transitions");
    for flow_count in [200usize, 2_000, 10_000] {
        let fixture = tun::TunTransitionFixture::new(flow_count);
        group.bench_with_input(
            BenchmarkId::from_parameter(flow_count),
            &fixture,
            |b, fixture| b.iter(|| black_box(fixture.scan())),
        );
    }
    group.finish();
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn tun_tcp_transfer(c: &mut Criterion) {
    const BYTES: usize = 1024 * 1024;
    let mut group = c.benchmark_group("tun_tcp_transfer");
    group.throughput(Throughput::Bytes(BYTES as u64));
    let mut fixture = tun::TunTcpLoopback::new();
    group.bench_function("upload", |b| b.iter(|| black_box(fixture.upload(BYTES))));
    group.bench_function("download", |b| {
        b.iter(|| black_box(fixture.download(BYTES)))
    });
    group.finish();
}

/// Upload from a client 20 ms away, as a gateway device on a slow link.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn tun_tcp_upload_rtt(c: &mut Criterion) {
    const BYTES: usize = 1024 * 1024;
    let mut group = c.benchmark_group("tun_tcp_upload_rtt");
    group.throughput(Throughput::Bytes(BYTES as u64));
    group.sample_size(10);
    let mut fixture = tun::TunTcpLoopback::with_one_way_delay(std::time::Duration::from_millis(10));
    group.bench_function("20ms", |b| b.iter(|| black_box(fixture.upload(BYTES))));
    group.finish();
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn tun_tcp_upload_rtt(_: &mut Criterion) {}

/// The loopback fixture needs a Unix socket pair.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn tun_tcp_transfer(_: &mut Criterion) {}

fn tun_udp_reply(c: &mut Criterion) {
    let mut group = c.benchmark_group("tun_udp_reply");
    // One MTU-sized reply, and one that needs fragmenting.
    for size in [1400usize, 3000] {
        let payload = vec![0xA5u8; size];
        group.throughput(Throughput::Bytes(size as u64));
        for (name, ipv6) in [("ipv4", false), ("ipv6", true)] {
            group.bench_with_input(BenchmarkId::new(name, size), &payload, |b, p| {
                b.iter(|| tun::encode_udp_reply(black_box(p), ipv6))
            });
        }
    }
    group.finish();
}

/// One iteration hands one datagram of an established TUN/TPROXY flow to the
/// session table and takes it off the session queue.
fn transparent_udp_packet(c: &mut Criterion) {
    let mut group = c.benchmark_group("transparent_udp_packet");
    for (name, route) in [
        ("direct", transparent_udp::FlowRoute::Direct),
        ("group", transparent_udp::FlowRoute::Group),
    ] {
        let mut fixture = transparent_udp::EstablishedFlowFixture::new(route);
        group.bench_function(name, |b| {
            b.iter_custom(|packets| fixture.forward(packets));
        });
    }
    group.finish();
}

fn connection_log_lifecycle(c: &mut Criterion) {
    connection_log_churn(
        c,
        "connection_log_lifecycle",
        connection_log::ConnectionLifecycleFixture::new,
    );
    connection_log_churn(
        c,
        "connection_log_recorded",
        connection_log::ConnectionLifecycleFixture::recorded,
    );
}

fn connection_log_churn(
    c: &mut Criterion,
    name: &str,
    fixture: fn(usize) -> connection_log::ConnectionLifecycleFixture,
) {
    let mut group = c.benchmark_group(name);
    const CONNECTIONS_PER_WORKER: usize = 64;
    for workers in [1usize, 8] {
        let fixture = fixture(workers);
        group.throughput(Throughput::Elements(
            (workers * CONNECTIONS_PER_WORKER) as u64,
        ));
        group.bench_with_input(
            BenchmarkId::from_parameter(workers),
            &fixture,
            |b, fixture| {
                b.iter(|| {
                    black_box(fixture.churn(workers, CONNECTIONS_PER_WORKER));
                })
            },
        );
    }
    group.finish();
}

/// One iteration relays one chunk in a direction. Each of the N connections
/// relays both directions on two threads, and all of them share the runtime
/// metrics.
fn traffic_accounting(c: &mut Criterion) {
    let mut group = c.benchmark_group("traffic_accounting");
    let fixture = connection_log::traffic::TrafficAccountingFixture::default();
    for connections in [1usize, 2, 4, 8] {
        group.bench_with_input(
            BenchmarkId::from_parameter(connections),
            &connections,
            |b, &connections| {
                b.iter_custom(|chunks| fixture.relay(connections, chunks));
            },
        );
    }
    group.finish();
}

fn dns_cache_eviction(c: &mut Criterion) {
    let mut group = c.benchmark_group("dns_cache_eviction");
    for size in [256usize, 4096, 16_384] {
        for (name, legacy) in [("legacy_heap", true), ("current_scan", false)] {
            let mut fixture = dns_cache::CacheEvictionFixture::new(size);
            group.bench_function(BenchmarkId::new(name, size), |b| {
                b.iter(|| black_box(fixture.evict_and_restore(legacy)));
            });
        }
    }
    group.finish();
}

fn endpoint_dns(c: &mut Criterion) {
    // Only macOS hosts a captured system resolver for helper TUN.
    if !cfg!(target_os = "macos") {
        return;
    }
    let fixture = endpoint_dns::CaptureEndpointFixture::start();
    let mut group = c.benchmark_group("endpoint_dns");
    group.bench_function("capture_hostname", |b| {
        b.iter(|| black_box(fixture.resolve()))
    });
    group.finish();
}

fn process_lookup_burst(c: &mut Criterion) {
    let mut group = c.benchmark_group("process_lookup");
    for flows in [1usize, 16, 64, 256] {
        let fixture = process_lookup::ProcessLookupFixture::new(flows);
        // A lookup that gives up returns early, so print how many found an
        // owner; the timing alone would reward failing fast.
        let matched = fixture.resolve_burst();
        eprintln!("process_lookup/tcp_burst/{flows}: {matched}/{flows} flows matched");
        group.bench_function(BenchmarkId::new("tcp_burst", flows), |b| {
            b.iter(|| black_box(fixture.resolve_burst()))
        });
    }
    group.finish();
}

/// One iteration sends one 64-byte datagram through a DIRECT UDP session to a
/// loopback echo server and receives the echo from the session's reply channel.
fn udp_direct_session(c: &mut Criterion) {
    let mut group = c.benchmark_group("udp_direct_session");
    for (name, destination) in [
        ("ip", udp_direct::Destination::Ip),
        ("static_host", udp_direct::Destination::StaticHost),
    ] {
        let mut fixture = udp_direct::DirectSessionFixture::new(destination);
        group.bench_function(name, |b| {
            b.iter_custom(|datagrams| fixture.round_trips(datagrams));
        });
    }
    group.finish();
}

fn event_log_snapshot(c: &mut Criterion) {
    let mut group = c.benchmark_group("event_log_snapshot");
    for size in [256usize, 4096, 16_384] {
        let fixture = event_log::EventLogFixture::new(size);
        for (case, incremental, mixed) in [
            ("latest_logs", false, false),
            ("incremental_logs", true, false),
            ("latest_mixed", false, true),
        ] {
            for (implementation, legacy) in [("legacy", true), ("current", false)] {
                group.bench_function(
                    BenchmarkId::new(format!("{case}/{implementation}"), size),
                    |b| {
                        b.iter(|| black_box(fixture.snapshot_checksum(legacy, incremental, mixed)));
                    },
                );
            }
        }
    }
    group.finish();
}

criterion_group!(
    benches,
    ss_tcp,
    ss_udp,
    vmess_frames,
    snell_frames,
    router_domains,
    wildcard_routing,
    router_glob,
    router_gateway_rules,
    router_address_compatibility,
    policy_lookup,
    smart_priority,
    mitm_hosts,
    dashboard_reads,
    connection_log_snapshot,
    tun_flow_transitions,
    tun_tcp_transfer,
    tun_tcp_upload_rtt,
    tun_udp_reply,
    transparent_udp_packet,
    udp_direct_session,
    connection_log_lifecycle,
    traffic_accounting,
    dns_cache_eviction,
    endpoint_dns,
    process_lookup_burst,
    event_log_snapshot
);
criterion_main!(benches);
