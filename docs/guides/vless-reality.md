# VLESS REALITY

REALITY 是可选的 VLESS TCP 传输层。它使用服务端 X25519 公钥认证，
不使用普通站点证书作为认证回退。普通 VLESS TCP、TLS 与 WebSocket 保持原行为。

```ini
[Proxy]
Mock Reality = vless, 192.0.2.1, 443, username=mock-user, sni=cover.example.test, reality-public-key=CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk, reality-short-id=0102
```

以上公钥与用户 ID 仅用于演示，必须替换为自己服务器的配置。
`reality-public-key` 接受 32 字节 base64url 公钥（可带一个末尾 `=`）；
`reality-short-id` 接受 0–16 位偶数位十六进制，省略时为全零。
`vless://` 分享链接中的 `security=reality`、`pbk`、`sid`、`fp`、`sni`
映射到这些 Profile 字段（`fp` 按 TLS 链接的通用规则映射为 `client-fingerprint`）；
`type` 可省略或为 `tcp` / `raw`，链接中的 `alpn` 不带入，由 REALITY 固定为 `h2,http/1.1`。
编辑 schema 与兼容报告也提供这些字段。
effective config 会遮盖 short-id 和用户 ID。

ClientHello 使用通用的 `client-fingerprint` 模板。REALITY 总是仿真浏览器：
`auto`（默认）与 `none` 都选择 Apple 26；`chromium-155` 选择 Chromium 155，
旧写法 `chrome`、`chrome133`、`chrome-133` 也映射到 Chromium 155（原 Chrome 133 模板已移除）。
两种模板都发送 X25519MLKEM768 与共享其 X25519 分量的第二份 key share，ALPN 为 `h2,http/1.1`；
两种模板都带 GREASE（cipher、group、版本、key share 及首尾扩展；
HelloRetryRequest 重发时省略 GREASE key share）；
Apple 26 使用固定扩展顺序与 zlib 证书压缩，Chromium 155 另含逐连接扩展置换、
ALPS、Brotli 证书压缩、trust anchor 扩展及额外的 GREASE ECH 扩展。
这是冻结版本的握手仿真，不追踪浏览器更新，不是完整浏览器网络栈，也不是真 ECH。
会话恢复和 0-RTT 关闭，每次连接产生新随机数、密钥和认证 session-id。
认证 session-id 使用精确发送的 ClientHello（session-id 清零）作为 AES-GCM AAD；
服务端合成 Ed25519 证书的 HMAC 以及 TLS CertificateVerify 均必须通过。
握手超时为 15 秒；取消、失败和密钥交换销毁时回收待认证密钥，待处理表最多 2048 项。

只支持 REALITY over TCP、TLS 1.3；VLESS TCP 与按目标的 UDP-over-TCP 使用同一认证层。
直接拨号与已有 underlying stream 共用握手函数；本层也仍可承载后续 stream 协议。
可选 `reality-mldsa65-verify` 接受 base64url 编码的 1952 字节 ML-DSA-65
公钥。配置后，引擎校验服务端证书扩展中的签名，签名绑定两端 Hello 与
REALITY 认证密钥。签名缺失或校验失败会中止握手。分享链接的 `pqv` 对应此字段。

XTLS Vision、gRPC、XHTTP、未知指纹与 REALITY WebSocket 不支持并明确拒绝。
`sni` 必须为 DNS 名；`tls=false`、普通 TLS 跳过证书校验、pin、独立证书验证名、
客户端证书均不能与 REALITY 组合。ALPN 可省略；显式设置时只允许 `h2,http/1.1`。
不匹配的服务器、公钥和认证证书均失败，不提供普通 PKI 回退或明文回退。

## TLS 依赖维护

Cargo 使用仓库内维护的 [rustls 最小补丁](../../vendor/rustls/PATCH.md)，
以官方 crates.io **0.23.46** 发布包为基线，原包 SHA-256、发布 commit 和完整差异均随仓库保存。
该补丁暴露 opt-in ClientHello 重写和 session-id 认证 hook，重写后的报文同时进入 TLS transcript；
hook 拒绝、输出格式错误或修改随机数 / SNI / ALPN / 真实 key share 时直接终止握手，不回退原始报文。
REALITY 设置这两个 hook；普通 TLS 在 `client-fingerprint` 选择模板时只设置 ClientHello 重写 hook，`none`、QUIC 与 ECH 路径不设置。
官方证书签名校验保持不变；仅当发出的 ClientHello 提供过 SCT 或 trust anchor 时才接受对应证书条目扩展（内容忽略），其他未知扩展仍拒绝。
默认 CryptoProvider 仍为 ring；`aws-lc-rs` 仅在 ClientHello 模板（REALITY 与 `client-fingerprint`）的混合密钥交换中调用 ML-KEM 原语，
没有启用其 rustls provider，也没有切换全局 provider。
升级 rustls 时必须同步审查 hook 的 transcript、HRR 和默认空 hook 路径，并重跑下述回归。
Core 作为 path dependency 嵌入其他 Cargo workspace 时，Cargo 不继承依赖仓库的
`[patch.crates-io]`；调用方的 workspace 根清单必须将 `rustls` 指向 `vendor/rustls`
（相对于该 workspace），并同步锁文件。
本次改动仅在 Core 仓库，未修改其他客户端仓库的构建清单。
补丁来源和可重现性可离线核对：`python3 scripts/check-rustls-patch.py`，
或用 `--crate /path/to/rustls-0.23.46.crate` 指定官方发布包。
协议认证参考 [Xray REALITY 实现](https://github.com/XTLS/Xray-core/blob/main/transport/internet/reality/reality.go)。

## 验证边界

默认离线单测使用容量 64 字节的内存双工流，验证真实 ClientHello 字段与认证 AAD、
混合密钥交换、完整认证 TLS 往返、普通证书拒绝、密钥取消清理及超时。
不会访问公网或使用真实节点。

```sh
cargo test -p spike-transport reality --lib
cargo test -p spike-profile reality --lib
```

固定外部 reference 的 opt-in 测试要求自行取得并验证 **Xray v26.11.9** 二进制：

```sh
SPIKE_INTEROP_XRAY_BINARY=/path/to/xray \
  cargo test -p spike-core --lib \
  runtime::outbound::vless::reality_interop::reality_xray_local_tcp_udp_and_wrong_key \
  -- --ignored --exact
```

固定官方发布包清单（v26.11.9）：

| 平台 / 发布包 | SHA-256 |
|---|---|
| macOS arm64 / `Xray-macos-arm64-v8a.zip` | `233f0c66681cd0726f81a6b2b6ed6a5710869e312047b522e46ed53035bebd26` |
| Linux x86_64 / `Xray-linux-64.zip` | `b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82` |

早于 25.5.16 的服务端另有 opt-in 测试，要求 **Xray v25.4.30** 二进制，覆盖范围相同：

```sh
SPIKE_INTEROP_XRAY_LEGACY_BINARY=/path/to/xray \
  cargo test -p spike-core --lib \
  runtime::outbound::vless::reality_interop::reality_legacy_xray_local_tcp_udp_and_wrong_key \
  -- --ignored --exact
```

| 平台 / 发布包（v25.4.30） | SHA-256 |
|---|---|
| macOS arm64 / `Xray-macos-arm64-v8a.zip` | `db5e1eba81e282d93395a6ab322f2179a25ce84fdf71274e05c0e3f8d2ff1be1` |
| Linux x86_64 / `Xray-linux-64.zip` | `09fad7b189dbbb9d9c732c02dd148e00b7e123f743124e6d8c946a5a4009264a` |

本地已用 macOS arm64 发布包验证两个版本；v25.4.30 另用固定的 Linux x86_64 发布包在 Linux x86_64 容器内验证（`--network none`，仅 loopback）。
手动触发的 interop workflow harness job 使用固定 Linux 发布包执行同一测试；
本地已验证 macOS arm64 reference，未在本任务中运行远程 CI。
测试只启动本机 loopback cover TLS、TCP/UDP echo 和 reference 进程，结束后清理。
对 Apple 26 与 Chromium 155 两种模板分别覆盖直接/预连接 stream 的 TCP 与 UDP、多个 TLS record、错误公钥和 short-id 拒绝；
不证明真实节点、公共 cover 站点、完整多级 underlying 选路、长时间 soak 或跨平台运行时互操作。
协议状态保持 **Experimental**。
