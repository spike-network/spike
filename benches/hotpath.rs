//! Criterion micro-benches for the framing/crypto hot paths.
//!
//! Run with: `cargo bench --features bench-internals`

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use spike_core::runtime::bench::{router, ss, vmess};
use std::hint::black_box;

const FRAMES: usize = 64;

fn ss_tcp(c: &mut Criterion) {
    let mut group = c.benchmark_group("ss_tcp");
    for size in [1024usize, 0x3FFF] {
        let payload = vec![0xA5u8; size];
        group.throughput(Throughput::Bytes((size * FRAMES) as u64));
        group.bench_with_input(BenchmarkId::new("encrypt", size), &payload, |b, p| {
            b.iter(|| ss::tcp_write_frames(black_box(p), FRAMES));
        });
        let ciphertext = ss::tcp_ciphertext(&payload, FRAMES);
        group.bench_with_input(BenchmarkId::new("decrypt", size), &ciphertext, |b, ct| {
            b.iter(|| ss::tcp_decrypt_frames(black_box(ct)));
        });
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
    group.bench_function("encode", |b| {
        b.iter(|| vmess::encode_frames(black_box(&payload), FRAMES));
    });
    let wire = vmess::wire_frames(&payload, FRAMES);
    group.bench_function("decode", |b| {
        b.iter(|| vmess::decode_frames(black_box(wire.clone())));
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

fn router_gateway_rules(c: &mut Criterion) {
    let mut group = c.benchmark_group("router_gateway_rules");
    for rule_count in [1_000usize, 10_000, 100_000] {
        let table = router::gateway_table(rule_count);
        for (name, case) in [
            ("domain_late_hit", router::GatewayMatchCase::DomainLateHit),
            ("cidr_late_hit", router::GatewayMatchCase::CidrLateHit),
            ("miss_to_final", router::GatewayMatchCase::MissToFinal),
        ] {
            group.bench_with_input(BenchmarkId::new(name, rule_count), &table, |b, table| {
                b.iter(|| router::match_gateway(black_box(table), case))
            });
        }
    }
    group.finish();
}

criterion_group!(
    benches,
    ss_tcp,
    ss_udp,
    vmess_frames,
    router_domains,
    router_gateway_rules
);
criterion_main!(benches);
