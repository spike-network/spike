# Spike

[English](README.md) · [简体中文](README.zh-CN.md)

[![CI](https://github.com/spike-network/spike/actions/workflows/ci.yml/badge.svg)](https://github.com/spike-network/spike/actions/workflows/ci.yml)
[![Interoperability](https://github.com/spike-network/spike/actions/workflows/interop.yml/badge.svg)](https://github.com/spike-network/spike/actions/workflows/interop.yml)
[![Release](https://github.com/spike-network/spike/actions/workflows/release.yml/badge.svg)](https://github.com/spike-network/spike/actions/workflows/release.yml)

Spike 能在没有桌面环境的 Linux 服务器上运行 Surge 配置。你可以为单个应用提供 HTTP 和 SOCKS5 代理，也可以通过 TUN 或 TPROXY 接管网关流量。用命令行或控制 API 就能检查配置、查明请求命中了哪条规则，还能在保留现有连接的情况下重载规则。

Spike 也能导入 [Clash 和 mihomo 的 YAML 配置](docs/reference/surge-compatibility.md#yaml-配置clash--mihomo-格式)，并对转换时跳过的设置或语义变化给出警告。

**目前处于 Beta 阶段。** 部署前请核对[哪些设置会生效](docs/reference/surge-compatibility.md)，以及[哪些协议做过互操作测试](docs/reference/protocol-maturity.md)。

## 试一条路由规则

[安装 Spike](#安装-spike) 后，在一个空目录里打开终端。这个示例只用两条规则，不需要上游代理账号或 root 权限。

```sh
cat > ./demo.conf <<'EOF'
[Rule]
DOMAIN,blocked.example.test,REJECT
FINAL,DIRECT
EOF

spike check -f ./demo.conf
spike run -f ./demo.conf --listen 127.0.0.1 --mixed-port 6152 \
  --api-socket "$PWD/demo.sock" --no-profile-watch
```

检查通过时会输出 `./demo.conf: OK (0 warning(s))`。让 Spike 在前台运行。HTTP 和 SOCKS5 客户端都可以使用 `127.0.0.1:6152`，只有配置了这个代理的应用才会把流量发给 Spike。

在**同一目录**打开第二个终端，查询引擎会如何处理下面两个目标。这两条命令都不会连接目标服务器。

```sh
spike rule match blocked.example.test 443 --socket "$PWD/demo.sock"
spike rule match other.example.test 443 --socket "$PWD/demo.sock"
```

第一条命令的输出会列出命中的规则，以及它在配置文件中的行号。

```text
rule: DOMAIN#0 (blocked.example.test) -> REJECT
rule-source: ./demo.conf:2
chain: REJECT
action: reject
```

第二个目标命中 `FINAL,DIRECT`，输出 `action: direct`。在第一个终端按 **Ctrl+C** 即可停止 Spike，也可以保持运行，继续[试用热重载](#查看状态与热重载)。

## 安装 Spike

**Linux 预编译包。** 从[同一个 GitHub 发布版本](https://github.com/spike-network/spike/releases)下载适合 x86_64 或 aarch64 的压缩包和 `SHA256SUMS`。先[校验压缩包](docs/guides/release.md#下载与验证)，解压后把 `spike` 放进 `PATH` 包含的目录。随包提供的 `spike-apply` 用于 OpenWrt 软件包集成。文件名带 `-mimalloc` 的压缩包新建连接更快，流量高峰过后占用的内存更多，可先看[两者的对比](docs/guides/release.md#选择内存分配器)再选。

**Windows 和 macOS 命令行。** 从[同一发布版本](https://github.com/spike-network/spike/releases)选择 `pc-windows-msvc` 或 `apple-darwin`。64 位 Intel 和 AMD 处理器选 `x86_64`，Windows on Arm 和 Apple 芯片选 `aarch64`。校验压缩包后，Windows 解压使用 `spike.exe`，macOS 解压使用 `spike`。两者都内置 Web 面板。

稳定版使用 `vX.Y.Z`。GitHub 会将测试版（`vX.Y.Z-beta.N`）和带时间戳的开发版标为预发布。运行 `spike --version` 可核对[版本号和提交](docs/guides/release.md#发布通道)。

**从源码构建。** 仓库指定 Rust 1.100.1，构建内置 Web 面板还需要 Node.js 26 和 npm。以下命令适用于 Linux，假设 `~/.local/bin` 已在 `PATH` 中。

```sh
git clone https://github.com/spike-network/spike.git
cd spike
cargo build --locked --release -p spike-app
install -Dm755 target/release/spike "$HOME/.local/bin/spike"
spike --version
```

如果不需要 JavaScript 脚本引擎和 jq，可在构建命令末尾加上 `--no-default-features`。这样构建的 Spike 仍包含 Web 面板，但会拒绝加载依赖 `[Script]` 或 jq 正文重写的配置。

## 检查自己的配置

将 `./profile.conf` 换成你的配置文件路径。整份 YAML 配置可以用 `spike check -f ./config.yaml` 检查，警告会标出原文件的行号。Spike 不支持将分区编辑结果写回 YAML。

| 任务 | 命令 |
| --- | --- |
| 逐项查看哪些设置生效、部分生效、仅能解析或不支持 | `spike check -f ./profile.conf --compat` |
| 在 CI 中拦截仅能解析或不支持的设置，对部分生效的设置发出警告 | `spike check -f ./profile.conf --compat-strict --compat-partial warn` |
| 查看脱敏后的实际配置 | `spike effective -f ./profile.conf` |
| 检查主机权限、端口和 DNS | `spike doctor -f ./profile.conf` |

即使 `check` 通过，也可能有些设置只被解析、没有实际生效。接入流量前可以用 `--compat` 找出这些设置。

`run` 的设置优先级从高到低依次为命令行参数、`SPIKE_*` 环境变量、配置文件、内置默认值。Spike 保留 `#!REQUIREMENT` 和 `//!REQUIREMENT`，但不会判断条件是否成立。Linux 会跳过带有 `#!MACOS-ONLY`、`#!IOS-ONLY` 或 `#!TVOS-ONLY` 的行。

## 查看状态与热重载

示例用 `--no-profile-watch` 关闭了文件变更自动重载，方便你先预览再应用。把 `./demo.conf` 里的 `blocked.example.test` 改成 `other.example.test`，然后在第二个终端运行以下命令。

```sh
spike status --socket "$PWD/demo.sock"
spike reload --preview --socket "$PWD/demo.sock"
```

预览中应当显示 `classification: hot_apply` 和 `restart_required: none`。现在应用变更，再查一次第一个目标。

```sh
spike reload --socket "$PWD/demo.sock"
spike rule match blocked.example.test 443 --socket "$PWD/demo.sock"
```

这次应当看到 `action: direct`。新连接使用新规则，已有连接默认保留原来的路径。如果新配置校验失败，Spike 会继续使用原配置。

## 控制 API 与 Web 面板

运行 `spike doctor` 时，传入与服务启动时相同的地址、端口及 Wi-Fi 监听选项。根据 TCP 控制是否开启，选择 `--api-listen` 或 `--no-api-tcp`。

使用 `spike run --api-socket --no-api-tcp` 可保留 Unix 套接字及其认证，并关闭 Profile 指定的 TCP 控制监听。

示例通过权限为 `0600` 的 Unix 套接字控制 Spike。要试用 Web 面板，先按 **Ctrl+C** 停止 Spike，把下面这段加到 `./demo.conf`，再执行一次前面的 `spike run` 命令。在本机浏览器中打开 `http://127.0.0.1:16170/`。

```ini
[General]
http-api = 127.0.0.1:16170
http-api-web-dashboard = true
```

面板会实时显示连接。如果配置里有策略组或外部资源，还可以切换策略、单独刷新某一项资源。

此示例没有设置密码，本机其他进程也能通过该 TCP 端口控制引擎。仅在可信主机上使用。远程访问必须配置认证，建议同时使用 TLS。未设置密码时，浏览器只能发起同源请求。

`spike api-info` 显示**本地二进制文件**支持的功能。查询**正在运行的实例**时，用 `GET /spike/api` 查看 API 版本和功能，`GET /spike/ready` 检查就绪状态，`GET /spike/metrics` 获取 Prometheus 指标。认证、版本协商和连接时间线见[控制 API 参考](https://github.com/spike-network/spike/blob/main/docs/reference/control-api.md)。

## 部署到 Linux

| 场景 | 指南 |
| --- | --- |
| 使用独立的系统账号运行代理服务 | [systemd](docs/guides/systemd.md) |
| 在容器里只读挂载配置文件 | [容器部署](docs/guides/container.md) |
| 通过 TUN 或 TPROXY 接管本机或网关流量 | [Linux 流量接管](docs/guides/linux-capture.md) |
| 用 Codex 核验升级包并准备回滚方案 | [部署技能](https://github.com/spike-network/spike/blob/main/.agents/skills/spike-deploy/SKILL.md) |

建议先只监听回环地址。对外开放代理端口时，必须配置代理认证或明确限制为仅允许局域网访问。TUN 自动路由和托管的 TPROXY 会改动路由或防火墙规则，可以先用 `spike capture-plan -f ./profile.conf --json` 或 `spike tproxy-plan -f ./profile.conf --json` 预览。预览时请传入与启动相同的网关接口和客户端网段。TUN 可指定设备名、MTU 和 `--tun-auto-route`，TPROXY 可指定 `--mode` 与 `--dns-redirect-port`。Linux 网关的 IP 转发需由管理员开启。

在 OpenWrt 上，如果已配置启动服务时自动开启 IP 转发，网关预检发现所需的转发项当前关闭时会发出警告。无法读取转发项时，预检仍会失败。启动后，`spike doctor --gateway` 会检查转发是否已实际开启。重定向 IPv6 DNS 前，请确认 `/spike/status` 中的 `gateway.ipv6_forwarding_enabled`（客户端准入）和 `gateway.capture_ipv6_enabled`（实际捕获）均已开启。

## 延伸阅读

- [文档索引](docs/README.md) · [产品范围](https://github.com/spike-network/spike/blob/main/docs/reference/feature-scope.md) · [更新日志](https://github.com/spike-network/spike/blob/main/CHANGELOG.md)
- [规则匹配](https://github.com/spike-network/spike/blob/main/docs/reference/routing.md) · [DNS](https://github.com/spike-network/spike/blob/main/docs/reference/dns.md) · [Smart 策略选择](https://github.com/spike-network/spike/blob/main/docs/reference/smart-selection.md)
- [贡献指南](https://github.com/spike-network/spike/blob/main/CONTRIBUTING.md)介绍各个 crate 的职责、API 数据结构和测试方法。

## 许可证

MIT。
