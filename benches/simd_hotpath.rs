//! Criterion micro-benchmarks for SIMD and hardware-accelerated hot paths.
//!
//! Run with: `cargo bench --features bench-internals --bench simd_hotpath`

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use spike_core::profile::{split_rule_csv, strip_inline_comment};
use spike_core::runtime::bench::{
    http_inspect, mtproto, quic, router, shadow_tls, snell, ss, tun, vmess, ws,
};
use std::hint::black_box;
use std::io::Write;

const FRAMES: usize = 64;

fn checksum_hotpaths(c: &mut Criterion) {
    let mut group = c.benchmark_group("checksum");
    for size in [20usize, 1400, 16 * 1024] {
        let payload: Vec<u8> = (0..size)
            .map(|i| (i as u8).wrapping_mul(37).wrapping_add(11))
            .collect();
        group.throughput(Throughput::Bytes(size as u64));
        group.bench_with_input(
            BenchmarkId::new("internet_checksum", size),
            &payload,
            |b, p| {
                let pseudo = [0x12u8; 12];
                b.iter(|| tun::internet_checksum(black_box(&[pseudo.as_slice(), p.as_slice()])));
            },
        );
    }

    let partial_template = tun::vnet::build_partial_csum_ipv4_udp(&vec![0xA5u8; 1400]);
    let mut partial_buf = partial_template.clone();
    group.throughput(Throughput::Bytes(1408));
    group.bench_function("vnet_partial_csum/1400", |b| {
        b.iter(|| {
            partial_buf[26..28].copy_from_slice(&partial_template[26..28]);
            tun::vnet::complete_partial_checksum_bench(black_box(&mut partial_buf))
        });
    });

    let gso_v4 = tun::vnet::build_gso_tcpv4(32 * 1024);
    group.throughput(Throughput::Bytes((32 * 1024) as u64));
    group.bench_function("vnet_split_tcpv4/32k", |b| {
        b.iter(|| tun::vnet::split_tcpv4_bench(black_box(&gso_v4), 1460));
    });

    let gso_v6 = tun::vnet::build_gso_tcpv6(32 * 1024);
    group.throughput(Throughput::Bytes((32 * 1024) as u64));
    group.bench_function("vnet_split_tcpv6/32k", |b| {
        b.iter(|| tun::vnet::split_tcpv6_bench(black_box(&gso_v6), 1440));
    });

    for size in [1400usize, 3000] {
        let payload = vec![0xA5u8; size];
        group.throughput(Throughput::Bytes(size as u64));
        for (name, ipv6) in [("ipv4", false), ("ipv6", true)] {
            group.bench_with_input(
                BenchmarkId::new(format!("tun_udp_reply_{name}"), size),
                &payload,
                |b, p| {
                    b.iter(|| tun::encode_udp_reply(black_box(p), ipv6));
                },
            );
        }
    }
    group.finish();
}

fn salamander_hotpaths(c: &mut Criterion) {
    let psk = b"mock-salamander-benchmark-psk";
    let mut group = c.benchmark_group("salamander");
    for size in [1200usize, 1400] {
        let payload = vec![0x5Au8; size];
        let sample = quic::salamander_sample_packet(psk, &payload);
        let mut tx_scratch = Vec::with_capacity(size + 16);
        let mut rx_out = vec![0u8; size];
        group.throughput(Throughput::Bytes(size as u64));
        group.bench_with_input(
            BenchmarkId::new("obfuscate_into", size),
            &payload,
            |b, p| {
                b.iter(|| quic::salamander_obfuscate_into(psk, black_box(p), &mut tx_scratch));
            },
        );
        group.bench_with_input(BenchmarkId::new("deobfuscate", size), &sample, |b, pkt| {
            b.iter(|| quic::salamander_deobfuscate(psk, black_box(pkt), &mut rx_out));
        });
    }
    group.finish();
}

fn ws_mask_hotpaths(c: &mut Criterion) {
    let mut group = c.benchmark_group("ws_mask");
    let mask = [0x37, 0xFA, 0x21, 0x3D];
    for size in [1024usize, 16 * 1024] {
        let mut buf = vec![0x5Au8; size];
        group.throughput(Throughput::Bytes(size as u64));
        group.bench_function(BenchmarkId::new("aligned", size), |b| {
            b.iter(|| ws::apply_mask(black_box(&mut buf), mask, 0));
        });
    }
    let mut unaligned = vec![0x5Au8; 16 * 1024 + 5];
    group.throughput(Throughput::Bytes((16 * 1024) as u64));
    group.bench_function("unaligned/16384", |b| {
        b.iter(|| ws::apply_mask(black_box(&mut unaligned[3..3 + 16 * 1024]), mask, 3));
    });
    group.finish();
}

fn crypto_extra_hotpaths(c: &mut Criterion) {
    let mut group = c.benchmark_group("ss_extra");
    let frame_payload = vec![0xA5u8; 0x3FFF];
    group.throughput(Throughput::Bytes((frame_payload.len() * FRAMES) as u64));
    for (method, label) in [
        ("xchacha20-ietf-poly1305", "xchacha20"),
        ("aes-192-gcm", "aes192_gcm"),
    ] {
        group.bench_function(format!("{label}_tcp_encrypt/16383"), |b| {
            b.iter(|| ss::tcp_write_frames(method, black_box(&frame_payload), FRAMES));
        });
        let ct = ss::tcp_ciphertext(method, &frame_payload, FRAMES);
        group.bench_function(format!("{label}_tcp_decrypt/16383"), |b| {
            b.iter(|| ss::tcp_decrypt_frames(method, black_box(&ct)));
        });
    }

    let udp_payload = vec![0xA5u8; 1400];
    group.throughput(Throughput::Bytes(udp_payload.len() as u64));
    let mut xchacha_session = ss::ss2022_udp_xchacha_session();
    group.bench_function("ss2022_udp_xchacha_seal/1400", |b| {
        b.iter(|| ss::ss2022_udp_seal(&mut xchacha_session, black_box(&udp_payload)));
    });
    let xchacha_open = ss::Ss2022UdpXChaChaOpenFixture::new(&udp_payload);
    group.bench_function("ss2022_udp_xchacha_open/1400", |b| {
        b.iter(|| black_box(&xchacha_open).open());
    });

    let mut stream_buf = vec![0x5Au8; 16 * 1024];
    group.throughput(Throughput::Bytes(stream_buf.len() as u64));
    group.bench_function("aes256_ctr/16384", |b| {
        b.iter(|| ss::stream_cipher_apply("aes-256-ctr", true, black_box(&mut stream_buf)));
    });
    group.bench_function("aes128_cfb_decrypt/16384", |b| {
        b.iter(|| ss::stream_cipher_apply("aes-128-cfb", false, black_box(&mut stream_buf)));
    });
    group.bench_function("aes128_cfb_encrypt/16384", |b| {
        b.iter(|| ss::stream_cipher_apply("aes-128-cfb", true, black_box(&mut stream_buf)));
    });
    group.finish();

    let mut vmess_group = c.benchmark_group("vmess_legacy");
    let mut cfb_buf = vec![0x5Au8; 16 * 1024];
    vmess_group.throughput(Throughput::Bytes(cfb_buf.len() as u64));
    vmess_group.bench_function("cfb128_decrypt/16384", |b| {
        b.iter(|| vmess::cfb128_apply(black_box(&mut cfb_buf), false));
    });
    vmess_group.bench_function("cfb128_encrypt/16384", |b| {
        b.iter(|| vmess::cfb128_apply(black_box(&mut cfb_buf), true));
    });
    vmess_group.finish();

    let mut mtproto_group = c.benchmark_group("mtproto");
    let mut mt_buf = vec![0x5Au8; 16 * 1024];
    mtproto_group.throughput(Throughput::Bytes(mt_buf.len() as u64));
    mtproto_group.bench_function("aes256_ctr/16384", |b| {
        b.iter(|| mtproto::aes256_ctr_apply(black_box(&mut mt_buf)));
    });
    mtproto_group.finish();

    let mut stls_group = c.benchmark_group("shadow_tls");
    let stls_payload = vec![0xA5u8; 16 * 1024];
    let mut signer = shadow_tls::V3RecordHmac::new();
    stls_group.throughput(Throughput::Bytes(stls_payload.len() as u64));
    stls_group.bench_function("v3_record_hmac/16384", |b| {
        b.iter(|| signer.sign_record(black_box(&stls_payload)));
    });
    stls_group.finish();
}

fn content_coding_hotpaths(c: &mut Criterion) {
    let mut raw = Vec::with_capacity(64 * 1024);
    let mut index = 0usize;
    while raw.len() < 64 * 1024 {
        write!(
            &mut raw,
            "{{\"id\":{index},\"host\":\"api-{}.example.test\",\"status\":\"ok\",\"tags\":[\"alpha\",\"beta\",\"gamma\"]}},",
            index % 97
        )
        .unwrap();
        index += 1;
    }
    raw.truncate(64 * 1024);

    let gzip_bytes = {
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(&raw).unwrap();
        enc.finish().unwrap()
    };
    let deflate_bytes = {
        let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(&raw).unwrap();
        enc.finish().unwrap()
    };
    let brotli_bytes = {
        let mut out = Vec::new();
        brotli::BrotliCompress(
            &mut raw.as_slice(),
            &mut out,
            &brotli::enc::BrotliEncoderParams::default(),
        )
        .unwrap();
        out
    };

    let mut group = c.benchmark_group("content_coding");
    group.throughput(Throughput::Bytes(raw.len() as u64));
    let limit = raw.len() * 2;
    group.bench_function("gzip/65536", |b| {
        b.iter(|| http_inspect::decode_content_coding("gzip", black_box(&gzip_bytes), limit));
    });
    group.bench_function("deflate/65536", |b| {
        b.iter(|| http_inspect::decode_content_coding("deflate", black_box(&deflate_bytes), limit));
    });
    group.bench_function("brotli/65536", |b| {
        b.iter(|| http_inspect::decode_content_coding("br", black_box(&brotli_bytes), limit));
    });
    group.finish();
}

fn router_keywords_hotpaths(c: &mut Criterion) {
    let mut group = c.benchmark_group("router_keywords");
    for count in [200usize, 1000] {
        let table = router::keyword_table(count);
        group.bench_with_input(BenchmarkId::new("late_hit", count), &table, |b, t| {
            b.iter(|| router::match_keyword_late(black_box(t)));
        });
        group.bench_with_input(BenchmarkId::new("miss", count), &table, |b, t| {
            b.iter(|| router::match_keyword_miss(black_box(t)));
        });
    }
    group.finish();
}

fn snell_mix_hotpaths(c: &mut Criterion) {
    let mut group = c.benchmark_group("snell_mix");
    let count_buf = vec![0xA5u8; 16 * 1024];
    group.throughput(Throughput::Bytes(count_buf.len() as u64));
    group.bench_function("v4_count_ones/16384", |b| {
        b.iter(|| snell::v4::count_ones(black_box(&count_buf)));
    });

    let mut pad = vec![0x33u8; 2048];
    let mut body = vec![0xCCu8; 2048];
    group.throughput(Throughput::Bytes(pad.len() as u64));
    group.bench_function("v4_swap_padding/2048", |b| {
        b.iter(|| snell::v4::swap_padding_bench(black_box(&mut pad), black_box(&mut body)));
    });
    group.bench_function("v6_mix_stride1/2048", |b| {
        b.iter(|| {
            snell::v6::mix_padding_payload(0, 1, 16, black_box(&mut pad), black_box(&mut body))
        });
    });
    group.bench_function("v6_mix_stride2/2048", |b| {
        b.iter(|| {
            snell::v6::mix_padding_payload(0, 2, 16, black_box(&mut pad), black_box(&mut body))
        });
    });
    group.bench_function("v6_mix_alt_block/2048", |b| {
        b.iter(|| {
            snell::v6::mix_padding_payload(1, 2, 32, black_box(&mut pad), black_box(&mut body))
        });
    });
    group.throughput(Throughput::Elements(1));
    group.bench_function("kdf_argon2id", |b| {
        b.iter(|| snell::kdf_argon2id(black_box(b"mock-snell-psk"), black_box(&[0x11; 16])));
    });
    group.finish();
}

fn http_header_scan_hotpaths(c: &mut Criterion) {
    let mut group = c.benchmark_group("http_header_scan");
    for size in [1024usize, 4096] {
        let mut req = b"GET /api/v1/items?page=1 HTTP/1.1\r\nHost: api.example.test\r\n".to_vec();
        while req.len() + 40 < size {
            req.extend_from_slice(b"X-Header-Padding: 0123456789abcdef0123\r\n");
        }
        req.extend_from_slice(b"\r\n{\"body\":true}");
        group.throughput(Throughput::Bytes(req.len() as u64));
        group.bench_with_input(BenchmarkId::new("find_header_end", size), &req, |b, buf| {
            b.iter(|| http_inspect::find_header_end(black_box(buf)));
        });
    }
    group.finish();
}

fn rule_line_hotpaths(c: &mut Criterion) {
    let mut group = c.benchmark_group("rule_line");
    for (name, line) in [
        ("domain", "DOMAIN-SUFFIX,assets.example.test,Proxy"),
        (
            "url_regex",
            r"URL-REGEX,^https?://([a-z0-9-]+\.)?example\.test/(ads|track)/.*$,REJECT",
        ),
    ] {
        group.throughput(Throughput::Bytes(line.len() as u64));
        group.bench_function(BenchmarkId::new("split_csv", name), |b| {
            b.iter(|| split_rule_csv(black_box(line)));
        });
        group.bench_function(BenchmarkId::new("strip_comment", name), |b| {
            b.iter(|| strip_inline_comment(black_box(line)));
        });
    }
    group.finish();
}

criterion_group!(
    benches,
    checksum_hotpaths,
    salamander_hotpaths,
    ws_mask_hotpaths,
    crypto_extra_hotpaths,
    content_coding_hotpaths,
    router_keywords_hotpaths,
    snell_mix_hotpaths,
    http_header_scan_hotpaths,
    rule_line_hotpaths
);
criterion_main!(benches);
