# Spike

[English](README.md) | [简体中文](README.zh-CN.md)

[![CI](https://github.com/spike-network/spike/actions/workflows/ci.yml/badge.svg)](https://github.com/spike-network/spike/actions/workflows/ci.yml)
[![Interoperability](https://github.com/spike-network/spike/actions/workflows/interop.yml/badge.svg)](https://github.com/spike-network/spike/actions/workflows/interop.yml)
[![Release](https://github.com/spike-network/spike/actions/workflows/release.yml/badge.svg)](https://github.com/spike-network/spike/actions/workflows/release.yml)

Spike 是 Linux 优先的无头 Surge Profile 运行时。它把已有 Profile 转换为适用于服务器、容器、CI 和网关的代理引擎，并把 CLI 与 Control API 作为一等操作界面。

> **状态：Beta 预发布。** `0.1.0-beta.3` 是当前公开资格验证版本。Linux 数据面和文档声明的出站协议已经具备广泛的自动化与互操作证据，但生产部署仍应以兼容报告和成熟度矩阵为最终事实来源。

## 为什么使用 Spike

- 复用 Surge Profile，不引入第二套策略配置格式。
- 以非特权服务运行 HTTP、SOCKS5 或 mixed 显式代理。
- 在显式启用后通过双栈 TUN 或 TPROXY 接管 Linux 流量。
- 通过稳定 JSON、Unix socket 或认证 TCP Control API、结构化日志、readiness、指标和事务 reload 运维。
- Profile 能力仅部分生效、只解析、不支持、不安全或需要重启时明确报告，而不是静默忽略。

Spike 的目标不是复刻桌面应用。托盘、菜单栏、移动客户端、系统代理管理器和跨平台 GUI 不属于产品范围。

## 能力范围

| 领域 | 当前范围 |
|------|----------|
| Profile | 解析、校验、本地/远程 include、Module、规则集、provider、effective config 和兼容报告 |
| 路由 | 有序规则、DNS 感知匹配、策略组、自动探测、手工 override、嵌套 underlying policy 和路由解释 |
| 入站 | HTTP、SOCKS5、mixed、MTProto、DNS hijack、Linux TUN、Linux TPROXY、gateway forwarding 和 TCP 端口转发 |
| 出站 | DIRECT/REJECT，以及成熟度矩阵中列出的代理、隧道、加密 DNS 和 userspace network 协议 |
| 运维 | status、readiness、reload preview、连接、group、policy、DNS、provider、日志、指标、吞吐测试和内嵌 dashboard |
| 部署 | Linux x86_64/aarch64 静态发布包、hardened systemd 资源和非 root 容器镜像 |

详细能力以 [Profile 兼容性](docs/reference/surge-compatibility.md) 和[协议成熟度](docs/reference/protocol-maturity.md)为准。语法能够解析不代表运行时已经生效。

## 快速开始

构建需要 Rust 1.100.1 和 Node.js 26。内嵌 dashboard 由 `build.rs` 编译。

```bash
cargo build --locked --release

# 校验语法，并报告 Profile 中每项能力的实际运行效果。
target/release/spike check \
  -f testdata/fixtures/synthetic/run-mvp.conf \
  --compat

# 在前台启动 mixed 显式代理。
target/release/spike run \
  -f testdata/fixtures/synthetic/run-mvp.conf \
  --mixed-port 6152

curl --proxy http://127.0.0.1:6152 https://example.com/
```

完整 CLI 以 `spike help` 和 `spike <command> --help` 为准。README 只保留安装、安全边界和主要运维路径，不再复制完整命令手册。

## 安装

### GitHub Release

规范 tag 会发布 `x86_64-unknown-linux-musl` 和 `aarch64-unknown-linux-musl` 静态包。从 [GitHub Releases](https://github.com/spike-network/spike/releases) 下载对应架构和发布元数据，核对 SHA-256，并在部署自动化中固定明确版本。

发布包内容、校验方式和维护者流程见 [Linux 发布物](docs/guides/release.md)。

### 从源码构建

```bash
git clone https://github.com/spike-network/spike.git
cd spike
cargo build --locked --release
target/release/spike --version
```

源码构建同样需要 Node.js 26，因为 web dashboard 会嵌入最终二进制。JavaScript 脚本和 jq body rewrite
默认启用；两者均不使用的受限部署可通过 `cargo build --locked --release --no-default-features`
排除 QuickJS、jaq 及其传递依赖。此类构建遇到 `[Script]` 或 jq body rewrite 配置时会明确拒绝启动。

`spike-app` package 负责 CLI、`crates/spike-app/build.rs` 和内嵌 UI 资源；`spike-core` 与
`spike-profile` 是可独立构建的 library，不需要 Node/npm（`cargo build -p spike-core --lib`、
`cargo test -p spike-profile`）。library caller 如果启用 dashboard，应通过
`run_with_dashboard_assets` 提供静态资源；`run` 继续作为不嵌入应用资源时的兼容 wrapper。

`spike-control-types` 提供版本化的 Control API 数据合同，`spike-control-client` 提供
不依赖 core 或 profile 解析器的同步 HTTP/Unix socket 客户端，可通过
`cargo test -p spike-control-types -p spike-control-client` 独立测试。
原有 `spike_core::runtime` 客户端和 DTO 导出保持兼容，因此 core 暂时仍依赖 client。
旧 status 保留运行时 `GatewayPlan`；独立客户端返回 JSON 字段相同、但没有运行时
编译方法的 `ControlGatewayPlan`。

`spike-transport` 承载共享 stream/datagram I/O、物理 socket 设置、TLS 和 TCP 重传采样，
可通过 `cargo test -p spike-transport` 独立测试，不需要 Node/npm 或 core 的协议依赖。
DNS 解析、路由、Smart 反馈和 Quinn 专用适配器继续留在 core，原有 core transport 路径
保留兼容导出。`test-support` feature 只由 core 的开发依赖启用，普通应用构建不启用。

## 部署

| 模式 | 推荐场景 | 指南 |
|------|----------|------|
| systemd | Linux 主机上的长期显式代理 | [systemd 部署](docs/guides/systemd.md) |
| 容器 | 只读、非 root 显式代理或隔离的 capture namespace | [容器部署](docs/guides/container.md) |
| Linux TUN/TPROXY | 具备显式资源所有权和回滚边界的主机或网关流量接管 | [Linux capture](docs/guides/linux-capture.md) |
| Codex 辅助部署 | preflight、发布物校验、远程原子升级、readiness 和回滚 | [`spike-deploy` skill](.agents/skills/spike-deploy/SKILL.md) |

优先从显式代理模式开始。TUN auto-route 和 managed TPROXY 会修改内核网络状态，必须显式启用。Spike 不修改宿主 forwarding sysctl，并且只回滚当前实例拥有的资源。

macOS 嵌入式 host 通过 `spike_runtime_attach_packet_tunnel` 挂载已连接的 Raw IP fd。旧的 `--packet-tunnel-socket` CLI 参数和非空 `packet_tunnel_socket` 嵌入式配置在校验阶段拒绝；独立 CLI 不负责激活 Network Extension。

## 运行前校验 Profile

```bash
# 拒绝只解析和不支持能力，同时报告部分生效项。
spike check -f profile.conf \
  --compat-strict \
  --compat-partial warn

# 打印脱敏后的最终配置和运行目录。
spike effective -f profile.conf

# 检查 listener、权限、DNS、证书和 Linux capture 前置条件。
spike doctor -f profile.conf
spike doctor -f profile.conf --gateway --json

# 不修改宿主，只预览规范化 capture plan。
spike capture-plan -f profile.conf --json
spike tproxy-plan -f profile.conf --json
```

`#!REQUIREMENT` 和 `//!REQUIREMENT` 目前只保留、不求值，不要依赖它们隔离在 Linux 上不安全的条目。`#!MACOS-ONLY`、`#!IOS-ONLY` 和 `#!TVOS-ONLY` 按当前平台求值：Linux 和 Windows 跳过这三种标记的行，macOS 只保留 `#!MACOS-ONLY`。

## 运行与运维

启动非特权显式代理和本地 Control API：

```bash
spike run \
  -f profile.conf \
  --mixed-port 6152 \
  --api-socket \
  --log-format json

spike status --socket --json
spike group list --socket
spike connection watch --socket --json
spike dns query example.com --socket --json
spike reload --preview --socket --json
spike reload --socket
```

启动参数优先级为：

```text
显式 CLI > SPIKE_* 环境变量 > Profile > 内建默认值
```

环境变量只影响 `run`，不会静默改变 `check`、`effective`、`doctor` 等离线命令。

默认 Unix socket 仅供本机访问，mode 为 `0600`。未认证 TCP Control API 只能绑定 loopback；非 loopback 或 wildcard 必须配置认证。公开数据 listener 同样必须使用共享代理认证或显式 LAN restriction。

原生 API 版本协商见 [Control API](docs/reference/control-api.md)。

## 数据路径

```text
Profile -> parse/include/module -> validate/compat -> RuntimeSnapshot
        -> inbound/capture -> DNS + ordered Router -> Policy Group
        -> underlying chain -> outbound TCP/PolicyDatagram -> relay/statistics

Control API -> 同一 snapshot 和 runtime state
Reload      -> 构建并验证候选 snapshot -> 原子切换或保留旧状态
```

策略变更默认只影响新连接。已建立连接保持原有 chain，除非显式控制操作要求重新测试活跃路由。

## 安全模型

- TLS 证书校验默认开启。
- 远程资源受 SSRF、redirect、timeout 和大小限制保护；除规则列表和 policy-path 列表外，公网地址要求 HTTPS。
- effective config、API 和正常日志会脱敏凭据、私钥、认证 header 与远程 URL 敏感部分。
- Reload 在切换前完整构造候选 snapshot；候选失败时旧 snapshot 继续服务。
- TUN route、nftables、socket、临时文件和子进程尽可能按 owner 事务管理和清理。
- 未知 policy、非法 chain、认证失败或不支持的 UDP 组合不会通过 `DIRECT` fallback 隐藏错误。

暴露 listener 或启用特权 capture 前，应阅读[产品范围](docs/reference/feature-scope.md)、[systemd hardening](docs/guides/systemd.md)和 [Linux capture 所有权](docs/guides/linux-capture.md)。

## 文档

| 主题 | 文档 |
|------|------|
| 文档索引 | [docs/README.md](docs/README.md) |
| 产品范围与非目标 | [docs/reference/feature-scope.md](docs/reference/feature-scope.md) |
| Profile 行为与限制 | [docs/reference/surge-compatibility.md](docs/reference/surge-compatibility.md) |
| 协议支持与证据 | [docs/reference/protocol-maturity.md](docs/reference/protocol-maturity.md) |

## 开发

```bash
cargo fmt --all -- --check
cargo check --workspace --all-targets --all-features
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo nextest run --workspace --profile ci --all-features
cargo test --workspace --doc --all-features
```

未安装 `cargo-nextest` 时使用 `cargo test --workspace --all-targets --all-features`。普通测试不访问公网，也不依赖真实代理凭据。reference interop、Linux 特权 capture 和 soak 测试按文档显式运行。

普通 CI 与互操作 workflow 按当前项目策略保持手工触发。规范 `v*` tag 仍会自动进入 release validation。
