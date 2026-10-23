# ECH 客户端传输

`spike-transport::ech` 提供强制 ECH 的 TLS 1.3 字节流：只使用配置中的真实 ECH，
不发送 GREASE，不回退为普通 TLS 或明文。证书默认沿用共享 TLS 根证书与名称校验。
握手完成必须确认 ECH 已接受，且 ALPN 为 `snell-ech/1`；随后导出 32 字节，
label 为 `EXPORTER-Dler-Snell-Identity-v2`、不带 context。

ECHConfigList 使用标准 Base64，长度及支持的算法必须有效。受认证的服务端拒绝如携带
可支持的 retry config，仅重拨一次；替代配置只保存在该客户端内存中。TLS 配置缓存有界，
键包含完整 ECH 配置及校验策略，不能跨不同 ECH 密钥复用。

HPKE 使用现有 X25519 Rust 实现和 ring 的 HKDF-SHA256／AEAD，支持 AES-128-GCM、
AES-256-GCM 和 ChaCha20-Poly1305，不新增 C/汇编加密库依赖。
离线测试使用 [RFC 9180 附录 A](https://www.rfc-editor.org/rfc/rfc9180.html#appendix-A)
的公开合成向量，以及临时生成的 ECH 密钥解密 ClientHello。

当前 stock rustls 会将内层 ALPN 同时放在 ClientHelloOuter 中，因此该 ALPN 对旁观者可见；
这里不修改或 vendor TLS 库。SNI 仍通过 ECH 加密，外层使用配置的 public name。
这些测试不构成真实服务端互操作或平台网络验收。
