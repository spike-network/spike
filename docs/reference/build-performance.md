# Build profile performance

This document records a same-machine comparison between the distribution
`release` profile and the developer-oriented `fast-release` profile. It is
evidence for choosing a build profile, not a portable performance promise.

## Method

- Date: 2026-09-03
- Revision: `4377641782a8ddbf89c59977dce3f39e85c065ba`
- History note: this is the non-Markdown-tree equivalent of the measured source;
  commit history was rewritten after the measurement.
- Host: Apple M5 Max, 18 logical CPUs, macOS 27.0 (`aarch64-apple-darwin`)
- Toolchain: Rust 1.97.1, LLVM 22.1.6
- Dependency selection: `--locked`
- Revision metadata: `SPIKE_BUILD_GIT_COMMIT` set to the measured revision and
  `SPIKE_BUILD_GIT_DIRTY=false`

Each compile measurement used an empty, isolated `CARGO_TARGET_DIR`. The two
runtime measurements used the same source revision and Criterion workload;
`release` was saved as the `fat` baseline and `fast-release` was compared with
that baseline.

```bash
cargo +1.97.1 build --locked --release
cargo +1.97.1 build --locked --profile fast-release

cargo +1.97.1 bench --locked --profile release \
  --features bench-internals --bench hotpath -- --save-baseline fat --noplot
cargo +1.97.1 bench --locked --profile fast-release \
  --features bench-internals --bench hotpath -- --baseline fat --noplot
```

## Compile time and binary size

| Profile | Wall time | Stripped binary | Relative result |
|---|---:|---:|---|
| `release` | 138.55 s | 14,845,200 bytes | Distribution baseline |
| `fast-release` | 49.29 s | 22,976,720 bytes | 2.81x faster, 54.8% larger |

`fast-release` reduced clean build wall time by 89.26 seconds, or 64.4%, on
this host. The size increase is 8,131,520 bytes.

## Runtime comparison

The table reports Criterion median time changes for `fast-release` relative
to `release`. Negative values are faster; positive values are slower.

| Benchmark family | Median time change | Interpretation |
|---|---:|---|
| Shadowsocks TCP | -17.3% to -13.7% | Faster |
| Shadowsocks UDP | -14.7% to -9.3% | Faster |
| VMess encode/decode | -18.1% to -17.4% | Faster |
| Domain router | +5.2% to +8.1% | Slower |
| Address-compatible router | +1.2% to +4.8% | Slower |
| Gateway router, excluding one outlier | +0.7% to +7.1% | Slower |
| Case-insensitive policy lookup | +22.2% to +23.2% | Materially slower |
| Smart priority | +0.4% | Effectively unchanged |
| Connection log snapshot/lifecycle | -1.6% to +3.1% | Mixed, small changes |
| TUN flow transitions | +37.9% to +50.1% | Materially slower |

One gateway-domain sample at the 10,000-rule size measured +53.9%, while the
same operation at 1,000 and 100,000 rules measured +5.0% and +7.1%. Treat that
single point as anomalous until an isolated repeated run reproduces it.

The repository performance policy rejected the comparison because both policy
lookup samples exceeded their 15% regression budget, in addition to the
gateway-domain anomaly. This is expected evidence that `fast-release` is not a
substitute for the distribution profile or for release-profile performance
gates.

## Decision

Use `fast-release` for local iteration that needs optimized behavior and a
short feedback loop. Continue to use `release` for shipped binaries, release
qualification, interoperability evidence, and performance regression gates.
The measured runtime changes are workload-dependent, so neither profile should
be described as uniformly faster at runtime.
