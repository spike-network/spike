# Snell v4 over ECH-TLS（Experimental）

```ini
[Proxy]
Mock = snell, example.test, 443, psk=mock-secret, version=4, obfs=ech-tls, obfs-host=front.example.test, ech-config=<standard-base64-ech-config-list>, reuse=true, udp-relay=true
```

将 `ech-config` 替换为服务端提供的标准 Base64 ECHConfigList。仅支持 `version=4`；
缺少配置、编码或算法不受支持，以及设置 `obfs-uri`，都会明确失败。
参考实现中的 path 没有进入数据平面字节，因此不引入路径参数。
`obfs-host` 为内层 SNI 和证书验证名，省略时使用节点 `server`。
ALPN 固定为 `snell-ech/1`。接口绑定和 underlying 链保持原有路径。

默认校验证书链和名称；已有通用 `skip-cert-verify`／`skip-server-cert-verify` 及
`server-cert-fingerprint-sha256` 可用于该 TLS 分支，指纹优先于跳过校验。
`sni`、`server-cert-verify-name`、`alpn` 不替代上述固定 SNI/ALPN 语义，兼容报告中仍标为仅解析。
不接受未确认 ECH 的连接，也不回退为普通 TLS 或明文；受认证的 retry config 最多重拨一次，
且仍通过同一接口绑定和 underlying 拨号工厂。替代配置不写入 Profile。

`reuse=false` 使用 command 1；`reuse=true` 使用 command 5，并在 upload EOF 后发送 zero record，
等待服务端 zero 最多两秒。残留内容、截断、物理 EOF、错误或超时均退役连接。
每节点最多 8 条空闲连接，每物理连接最多使用 32 次，空闲 90 秒后退役；
引擎 scope、节点配置、证书校验、物理拨号和实际 underlying 路径隔离，网络失效及重载清理旧池。

UDP 使用同一 Identity v2 首包和 v4 UDP-over-TCP framing，不使用复用池；
单个封装后数据报不得超过 16383 字节。`udp-relay=false` 可关闭 v1–v5 节点的 UDP 能力，
省略时保留原有按版本选择能力的行为。

限制：stock rustls 将内层 ALPN 同时暴露在外层 ClientHello；不维护私有 TLS 补丁。
当前验收为 RFC HPKE 向量、合成 ECH ClientHello 解密及进程内 mock 数据面测试，
没有使用真实节点，尚未获得外部 reference、长期 soak 或生产互操作证据。
YAML 节点导入只把 `obfs-opts` 的 `http` / `tls` 映射为 `obfs`，不生成 `ech-tls`；该模式须在 profile 中显式书写。

参见 [ECH 传输](../reference/ech-transport.md) 和 [Identity v2](../reference/snell-identity-v2.md)。
