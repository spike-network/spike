# Snell Identity v2 字节流

`spike-snell::ech::EchConn` 接受已经完成 ECH-TLS 校验的流及其 32 字节 exporter。
身份前缀为 `nonce16 | DLSNID02 | identity16 | authentication16`，共 56 字节；
PSK 经 SHA256 标签及两层 HMAC-SHA256 派生，认证绑定 exporter、nonce 与 identity。
nonce 同时作为客户端 v4 record 的盐，不再重复发送盐。

身份前缀和首个加密 record 在一次 transport write 中发送并 flush；初始随机 padding
为 `1..=(0x491 - request_length)`，没有空间时为 0。普通 v4 的盐、padding 和请求格式不变。
TCP 使用 command 1 或可复用的 command 5；UDP ASSOCIATE 使用 `01 06 00`。

首个服务端状态只接受 `00` 成功；`02 code len message` 消费完整拒绝信息并报告 code，
不将任意服务端消息转为用户错误内容。其余状态和截断均失败。等待状态时允许应用上行写入。

可复用连接的 upload EOF 发送 zero record，服务端必须在两秒内返回 zero record。
物理 EOF、残余应用内容、额外输入、记录错误或超时均不满足复用条件。
正常关闭检查可在调用方丢弃逻辑流后异步继续，不阻塞调用线程。
测试使用注入 exporter 的进程内 mock 服务端，不声称真实节点互操作通过。
