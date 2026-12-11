# 协议实现与成熟度

**Snell v4 ECH-TLS：Experimental。** 这一路径独立于下表常规 Snell 的 Stable 证据：
目前仅有 RFC 9180 向量、合成 ECH ClientHello 解密、Identity v2 已知向量、进程内 mock
TCP/UDP、首包与背压、状态解析、zero 关闭超时和有界池生命周期测试。
没有真实服务端、外部 reference、网络劣化、Windows 真机或 soak 证据。
stock rustls 的外层 ClientHello 仍携带应用 ALPN；
见 [ECH-TLS 使用与限制](../guides/snell-ech-tls.md)。

macOS WireGuard peer 的屏幕共享 L3 路径以离线合成包和有界队列回归覆盖：TCP 5900 / UDP 5900–5909 分类、IPv4/IPv6 双向地址与校验和转换、回包分片重组、MTU 错误、流表容量与空闲淘汰、TUN 替换以及条件缺失时保留 loopback relay。系统路由和主接口查询仅做解析测试，未修改真实路由或执行真实屏幕共享；该路径仍需设备验收，不调整协议成熟度。具体准入条件见兼容性表的 `[WireGuard name]` 行。

HTTP/2 完整性补充回归通过 Hyper 内存上游提前关闭 Content-Length 正文，核对缓冲和流式响应的捕获错误、截断标记与客户端 reset，流式保留部分正文；原始 HTTP/2 帧覆盖缺失 :method 的单流错误以及前后正常流继续完成。不覆盖外部 TLS 上游或连接级 HPACK 损坏恢复，不调整成熟度。

WireGuard peer UDP 到本机服务与规则 DIRECT 路径保留空闲的原始源端口，首选端口不可用时回退系统端口；回环测试覆盖 IPv4/IPv6 本机服务，以及真实 UDP session 的 DIRECT 请求、回包和占用回退。另以故障注入覆盖低端口 PermissionDenied 回退及第二次失败错误保留，session 回归用非地址日志验证端口独立传递。这不是外部 WireGuard reference 或部署网络互操作证据，不调整成熟度。

脚本 `$httpClient` 的 IPv6 literal URL 在选路 / 拨号 / TLS 前移除方括号，HTTP Host 保留原 URL authority；沿用策略、IPv6 开关和证书校验。真实隔离 ControlPlane 的 Panel 刷新回归覆盖 IPv4、IPv6、显式 policy 及 temporary policy-descriptor，核对 HTTP 请求路径 / Host 和缓存正文。此证据不覆盖 HTTPS 外部互操作、SYN-data 或安装版 Panels 菜单，不提升协议成熟度。

HTTP/1 无正文响应在正文重写 / requires-body 脚本处理前保持原 framing，避免 HEAD / 304 的表示长度被改成零；响应头重写仍执行。真实 profile 构建及内存转发回归覆盖顺序响应头 / 正文重写、GET 更新长度、HEAD / 304 保留长度、捕获与客户端结果一致，以及下一条响应未被消费。这不是上游 TCP / TLS 转发、HTTP/2 响应重写或原生保存验收，不提升成熟度。

HTTP/2 上游响应处理另有真实 profile、Hyper 内存上游及 h2 双工流回归：GET 顺序执行响应头重写、正文重写和 requires-body 脚本，更新最终长度；HEAD / 304 保留表示长度，以响应头结束流、不发送 DATA，跳过正文处理。捕获状态、头和正文与实际客户端一致，原配置保持。该证据覆盖生产响应处理函数及 HTTP/2 framing，不证明路由 TCP / TLS 上游、完整 MITM 网络往返、原生 GUI 保存或外部互操作，不提升成熟度。

Map Local 的 HEAD 响应在 HTTP/1 与 HTTP/2 路径省略正文，保留表示长度；捕获记录只计实际响应正文。内存 HTTP/1 会话覆盖根文件 / include 重载及旧快照，HTTP/2 双工流覆盖 HEAD / GET 的发送行为。另有 `h2=true` 草稿快照的 TLS / ALPN / HTTP/2 生产入站及捕获回归：GET / HEAD / POST 验证请求头先于 URL、URL 先于正文重写，再命中准确新 URL 的本地映射；捕获核对改写后的请求头、POST 正文及响应状态、长度与实际正文，HEAD 响应无正文，连接正常退役且原配置 / 状态 / 缓存保持。该回归不证明 TCP listener、上游转发、响应重写与映射组合、活动发布或原生 GUI 保存，不提升成熟度。

私有 embedded `inspect_editor_tailscale_pending_count` 只统计最多 32 个私有暂存身份文件（包括未完成写入），不读取身份内容或返回路径，不判定孤儿、不清理、不授予发布权限；此项不改变数据路径或提升成熟度。

未发布 Tailscale 材料的显式清理支持版本 1 普通节点和版本 2 独立副本在发布开始前的准备 / 文件封存阶段：原来源、暂存文件和目录守护保持，新目标 / 缺失依赖仍不存在且没有其他日志共享材料时，持久记录清理决定后删除已登记暂存及身份材料。有文件检查点时决定必须同时绑定该检查点摘要，替换候选与原文备份一起检查和清理；无检查点的未登记文件仍保留。普通节点及两文件 include 图回归覆盖部分候选 / 备份 / 身份删除后重试、错误摘要以及外部修改 / 已发布 / 共享材料拒绝。开始发布后仍拒绝，不接管未知保存结果，不证明完整授权、真实清理中途进程退出、断电或原生窗口验收，不提升成熟度。

> 状态：Beta 预发布，按 2026-08-16 的运行时代码、测试与 CI 复核。
>
> “已实现”表示存在数据路径，不等于已达到生产稳定或与所有服务端实现互通。

节点编辑元数据为 HTTP 类和 SOCKS5 类提供可选用户名 / 密码提示；这是表单信息，不改变认证行为或本矩阵的互操作及成熟度结论。

私有 embedded `inspect_editor_tailscale_publications` 仅桥接已有只读恢复检查，返回不透明 journal ID 与状态，不返回身份材料或接管 / 发布权限。原生客户端可解码观察结果，但未接启动恢复、未知决定收养或自动清理；不改变协议数据路径或提升成熟度。

SSH 编辑器显示既有 180 秒空闲超时默认值，运行时对照测试防止提示漂移，不新增数据路径或互操作结论。

本矩阵服务于 Linux headless 场景的部署决策。配置语法是否被接受、Section 和规则是否生效，另见 [Surge 配置兼容性](surge-compatibility.md)。

## 成熟度定义

Tailscale 当前独立副本保存的完整 mock-daemon 回归已补充并编译：覆盖新来源、授权身份、文件发布、登记、生产候选、实际快照切换及第八条完成记录；另有持久决定后取消 / 丢失调用方的任务所有权、准入保留和最终清理回归。两项完整任务测试在不受限的 macOS 主机上通过；受限 sandbox 中 loopback bind 预检返回 EPERM，不执行保存断言。二者使用 mock daemon，不作为真实账号登录 / 原生保存证据。详见 [身份登记](tailscale-registration.md#current-copy-activation-regression)。

编辑器私钥算法补充（2026-10-07）：同一个显式 opt-in 本机 OpenSSH `10.3p1` 用例已逐一通过加密 Ed25519、ECDSA P-256 / P-384 / P-521、RSA 草稿私钥。每种算法均完整走草稿来源绑定、Keystore 替换、服务器 pin、认证和两轮 HEAD，并验证旧端口未使用、原文件和活动 snapshot / 组状态不变、目标连接及私有目录退役。服务端 host key 仍为 Ed25519，该矩阵只扩展客户端私钥成功链，不证明其他 host-key 算法、逐算法失败 / 恢复 / soak、digest-pinned Linux reference 或原生 GUI 已验收，不提升成熟度或放宽既有配置约束。

编辑器本机 OpenSSH smoke 补充（2026-10-07）：显式 opt-in 的 `editor_ssh_encrypted_draft_interoperates_with_local_openssh` 已对本机 OpenSSH `10.3p1` 通过。完整编辑器会话将有效但未授权的旧 Keystore 私钥替换为加密 Ed25519 草稿，执行服务器 pin、认证和受限 `direct-tcpip` 的两轮 HEAD；旧端口不接收连接，原文件、活动 snapshot 和组状态不变，目标连接与私有目录退役。临时 daemon 只监听 loopback、禁止密码认证及 shell session，仅允许访问测试 origin，结束后退出并清理夹具。初始占位旧私钥被既有来源校验拒绝，改为有效生成密钥后通过，未放松产品约束。该证据不替代 digest-pinned Linux Docker reference、其他算法、失败路径、soak 或 Mac GUI 验收，不提升成熟度；运行方法见 [互操作测试](../guides/interop-testing.md)。

编辑器隔离探测的补充证据（2026-10-07）：完整 `EditorDraftTestSession::test_protocol_from_source_until` 使用未保存 SSH 端口、密码或 Keystore 私钥，与本地 russh 服务执行真实公钥 pin、认证及 `direct-tcpip` 中的两轮 HEAD；错误密码和已保存旧私钥拒绝，Keystore 草稿替换为新私钥后成功，已保存端口不收到连接，结果不回显认证材料。加密 Ed25519 草稿另以 OpenSSH AES-256-CTR / bcrypt 私钥及 Keystore password 成功认证；导入回归覆盖显式 OpenSSH / 自动类型的正确密码成功、缺失和错误密码拒绝，错误不回显路径或私钥材料。探测退役后服务端连接退出，私有临时目录删除，原配置、独立 Keystore 来源、活动 snapshot 身份与组运行状态不变。这是合成服务的编辑器回归，不是新的 OpenSSH reference / soak，也不证明其他密钥算法、Mac GUI 或 WireGuard 成功 RTT；不调整下表成熟度。

WireGuard 编辑器成功 RTT 的补充证据（2026-10-07）：完整测速任务使用独立命名隧道来源的未保存私钥及 peer 修改，与本地 BoringTun 对端完成密码学握手，50 ms 延迟响应被计入返回 RTT。旧 peer / HTTP 测试端口不收到探测，结果不回显密钥，任务退役后私有 runtime 目录为空，关闭任务管理器删除临时根；原配置、隧道来源、活动 snapshot 与组状态不变。这是握手 RTT 和草稿隔离证据，不是内核 WireGuard reference 互操作、实际转发、吞吐或原生 GUI 验收；不调整下表成熟度。

| 等级 | 含义 |
|------|------|
| **Stable** | 目标范围明确，主路径有端到端 CI 覆盖，可作为当前默认路径使用 |
| **Beta** | 常用路径已实现并有自动化测试，但互操作矩阵、异常路径或长期运行验证仍不完整 |
| **Experimental** | 数据路径存在，但协议覆盖、互操作证据或运行边界不足，不建议无人值守依赖 |
| **Parse-only** | Profile schema 接受，但运行时不能建立该类型连接 |
| **Unsupported** | 当前没有可用实现 |

当前 CI 在 Ubuntu 上执行格式、编译、Clippy、单元测试、运行时边界测试和 release build 检查。独立的固定 Ubuntu 24.04 特权 job 在三个 disposable namespace 中连续执行三轮 capture endurance：覆盖 TUN/TPROXY 的真实双栈 TCP、UDP、DNS、ICMP、原目标、UDP 原 source、连接/队列上限、事务 reload、SIGTERM、SIGKILL recovery、manual/managed 模式与零残留；每轮还拒绝残留 capture interface 和 Spike 进程。三 namespace TUN 场景同时覆盖独立转发客户端、默认路由下 provider/DNS/HTTP 出站环路与第二次启动。同一实现的独立 release qualification 持续 3604 秒，完成 284 轮、1988 次 TUN/TPROXY/gateway case，失败数和每次 case 结束后的残留进程数均为零。

协议成熟度采用三类证据：

- **CI reference**：HTTP(S)/SOCKS5(-TLS) 对 GOST `3.2.6`，其中 HTTPS 另覆盖 PKCS#12 客户端证书成功和缺失证书拒绝，External policy 另覆盖该进程的按需启动、TCP/UDP、异常退出重建与 Spike 关闭清理；Shadowsocks 八种 AEAD/2022 cipher 与十一种 legacy stream cipher 对 `shadowsocks-rust v1.24.0`、sing-box `v1.13.12`、shadowsocks-libev `v3.3.5`，simple-obfs 对 `0.0.2`；ShadowTLS v2/v3 strict 对官方 `shadow-tls v0.2.25`；SSH 对 OpenSSH `10.3p1`；WireGuard 对 LinuxServer WireGuard `1.0.20260223-r0-ls120`；Tailscale 对官方 `tailscale v1.102.2` 与 Headscale `0.28.0`；Trojan 对 Trojan-Go `v0.10.6`；plain DNS-over-UDP/TCP、DoH、DoT、DoQ、DoH3 对 AdGuard dnsproxy `v0.83.2`。独立 job 另覆盖 Snell v1-v6（v5 QUIC Proxy Mode 与官方 v6 三种 mode）、h2-connect、Trust Tunnel、MASQUE ordinary CONNECT 与 CONNECT-UDP、VMess AEAD 与 legacy MD5/AES-CFB、Hysteria2、TUIC v4/v5 与 AnyTLS。opt-in Linux soak registry 覆盖上述高级协议、SSH、WireGuard、Tailscale、External、专用 DNS transport，以及 direct-only 的 HTTP/SOCKS5/mixed TCP 与 SOCKS5 UDP 入站；基础代理另以三层 HTTP/SOCKS5-TLS/HTTPS、HTTP/SOCKS5-TLS/Shadowsocks 和 HTTP/ShadowTLS/Shadowsocks 异构链覆盖并发、空闲长连接与重启恢复。runner 统一采样资源，但不在普通 CI 中运行，不能替代部署环境的小时级验证。
- **实现/单元测试**：用于说明数据路径存在，但不会单独促成成熟度晋级。会话缓存、backpressure 与队列上限等资源治理测试也属于这一层；下表明确标记目前只处于这一证据等级的组合。

## 入站协议

内嵌启动选项 `disable_default_mixed_listener` 只抑制无声明时的 mixed 6152 回退，默认关闭；启用时允许零数据监听启动，供宿主后续热添加监听。显式代理、LAN 共享端口推导和控制监听保持。内嵌启停回归不替代协议互操作验收，也不改变下表成熟度。Mac 的完整代理服务开关仍需单独验证。

物理监听编辑新增远程访问范围查询与转换：私有命令只处理 HTTP / SOCKS5 草稿中的 loopback / 非 loopback 地址，保留认证、族和端口，不添加监听、不解除公开访问保护、不解析来源覆盖。关闭再开启不恢复原自定义地址；Mac 总开关与真实参考 GUI 验收未完成，不改变入站协议成熟度。

General 草稿范围预览复用 ListenPlan；只有来源明确且不存在旧别名或 Wi-Fi 分享的非空 canonical 集合可以一并转换。迁移、预览和转换接受宿主 mixed / HTTP / SOCKS / Wi-Fi 端口上下文，按实际运行时优先级规划；拒绝协议、端口、地址族或既有绑定被隐式改变，仅有启动监听而无 canonical 声明时不可编辑。预览单独提示启动 mixed / HTTP / SOCKS 监听缺少访问保护；Wi-Fi 端口不会单独开启分享，分享仍走独立保护并禁止总开关转换。转换走既有物理来源修改器，保留认证和 LAN 保护，不修改启动值、不监听网络、不评估 requirement。仅证明编辑器草稿行为；Mac 上下文接线、原生交互、真实保存及参考行为仍需验收，不提升协议成熟度。

编辑器范围预览新增 unavailable_reason 描述现有准入限制，不返回来源值，不改变监听或入站协议成熟度。

| 入站 | 成熟度 | 已实现 | 主要限制 |
|------|--------|--------|----------|
| HTTP proxy | **Stable** | absolute-form HTTP/`ws`、`CONNECT`、IPv4/IPv6 authority、请求/响应 body framing；同一客户端连接按 HTTP/1.0、HTTP/1.1 与 `Connection` 顺序处理多个请求，每个请求独立路由、记账，Content-Length/chunked 响应可继续复用，close-delimited 响应确定性关闭；HTTP/1.1 Upgrade 只在双方 control header 与所选协议匹配的有效 `101` 后切换为双向 raw relay；`--proxy-auth` 提供共享 Basic Auth；独立 release qualification 持续一小时重复认证 absolute-form/CONNECT、错误认证、并发 session churn 与 live tunnel，最终资源通过稳定性 gate | 不复用到 origin/upstream proxy 的连接；Upgrade 不执行 WebSocket frame inspection；CONNECT 后只做 TCP tunnel；非 loopback bind 必须有共享认证或 LAN restriction |
| SOCKS5 TCP | **Stable** | loopback no-auth 或 `--proxy-auth` username/password `CONNECT`，域名/IPv4/IPv6 目标；独立 release qualification 持续一小时重复认证 CONNECT、错误认证、并发 session churn 与 live tunnel，最终资源通过稳定性 gate | 不支持 GSSAPI、`BIND`；非 loopback bind 必须有共享认证或 LAN restriction |
| mixed TCP | **Stable** | 首字节识别 HTTP / SOCKS5；同一组 CLI 凭据按协议完成 Basic 或 username/password 认证；独立 release qualification 在同一 listener 持续一小时交错运行两种协议、认证拒绝、并发 session churn 与 live tunnel，最终资源通过稳定性 gate | 继承两种入站各自限制 |
| MTProto (MTProxy) TCP | **Stable** | `[MTProto]` 入站；classic/`dd` secret、DC map、规则 `PROTOCOL,MTProto`、AES-256-CTR 双向中继；固定 Telethon `1.42.0` reference 覆盖三种 transport、两种 secret、错误认证、IPv4/IPv6 DC、失败 endpoint rotation 和重连；独立 release qualification 经 300 秒 warm-up 后持续一小时运行并发 churn 与两条 live session，最终资源通过稳定性 gate | 不支持 Fake-TLS `ee…`、middle-proxy/ad-tag；DC 列表依赖 JSON/内置快照 |
| SOCKS5 UDP ASSOCIATE | **Stable** | 来源绑定、会话表、域名/IPv4/IPv6 datagram、按规则选 UDP 出站；经 Shadowsocks、Trojan、VMess、Hysteria2 与 TUIC 参考服务做端到端 CI；独立 release qualification 在 SOCKS5 与 mixed listener 持续一小时重复认证 UDP association 与 session churn，最终资源通过稳定性 gate | 其他 UDP 出站仍按下表成熟度判断 |
| DNS hijack listener | **Stable** | 同端口 UDP/TCP DNS、IPv4 fake pool `198.18.1.1–198.19.255.254`、IPv6 fake prefix `fd00:6152::/96`、30 秒 fake TTL、`always-real-ip`、EDNS/截断和有界请求/连接；IPv4 client transport 只返回 A fake-IP、IPv6 只返回 AAAA，跨族请求为空；A/AAAA lease 以 v3 格式原子持久化且兼容 v1/v2 state，旧 `198.18.0.x` lease 只在剩余租期内恢复；同一实例的并存 generation 共享租约权威，flush 后匿名地址预留到旧租期结束；匹配目的地址的双栈 TUN 与 TPROXY UDP/TCP 会在进程内回答；独立 release qualification 持续 4808 秒覆盖双栈 UDP、短/持久 TCP、fake-IP churn/persistence、并发与长连接，最终资源通过稳定性 gate；新增代际交接/取消/落盘失败及 flush 后重启由 barrier 单元测试与真实 daemon HTTP 回归覆盖 | 只处理进入现有 listener/capture plan 的查询；新增租约交接回归不是一轮新的 Linux privileged soak |
| Linux TUN | **Stable** | 创建/严格复用命名双栈 TUN；把 IPv4/IPv6 TCP/UDP 接入分族 fake-IP/DNS、router、group、outbound、统一限额/idle/kill/统计；两族入站 fragment 按源/目标/标识有界重组并拒绝重叠、冲突或异常片段，IPv6 保留并校验 fragment 前 extension chain；IPv4 出站大 UDP 按 MTU 生成 fragment；默认把 IPv4/IPv6 echo 通过分族 ping socket 直连转发，拒绝 UDP flow 时生成分族 unreachable，`icmp-forwarding=false` 时丢弃 echo；`--tun-auto-route` 事务应用/reload/回滚分族 policy route，以 UID rule 排除 Spike 出站，并以 `iif`/同族 source CIDR 限定显式 IPv4/IPv6 gateway clients；私有 journal 支持 crash recovery；固定 Ubuntu 24.04 特权 job 连续三轮覆盖双栈 forwarded client 的 TCP/UDP/DNS/ICMP、reload、停止、重启、资源边界与零残留 | 需要 `/dev/net/tun` 与相应 capability；ICMP 不经过代理 policy；同 namespace 共享 Spike UID 的其他进程也绕过 capture；gateway interface 必须配合 auto-route；非 root echo forwarding 依赖 `ping_group_range` |
| Linux TPROXY | **Stable** | 独立 transparent IPv4/IPv6 TCP/UDP listener 保留两族原目标、source 与 IPv6 scope；manual 模式可接外部双栈规则；managed 模式用 owner-scoped `inet` nft table 与分族 rule/route 支持原子 reload、精确 rollback、锁与 crash journal，并按 interface/同族 client CIDR 接纳 forwarded client；固定 Ubuntu 24.04 特权 job 连续三轮在 managed、SIGKILL recovery、manual 三阶段验证两族本机与 forwarded client TCP/UDP、reload、资源清理和零残留 | 需要 Linux capability 与 nftables/iproute2；UID exclusion 会排除同 UID 进程；manual owner 必须同步应用计划；外部 firewall manager 的组合仍需部署侧验证 |
| macOS TUN | **Beta** | 动态创建并释放 `utunN`，把 IPv4/IPv6 TCP、UDP、DNS 与 echo ICMP/ICMPv6 接入共享 TUN 数据面；auto-route 使用 owner 标记事务应用 `/1` 与 include/exclude 路由，支持 reload rollback、crash recovery、物理接口出站绑定和 PF_ROUTE 网络变化重绑；本地一小时 stability gate 完成 376 轮、1128 个特权 case，逐 case 检查进程、utun 与受管路由恢复到运行前基线 | 需要 root，auto-route 会暂时修改宿主路由；ICMP 直连而不经过代理 policy；没有自动 macOS CI、System Extension 或 Network Extension 产品封装，不属于 Linux v1 验收平台 |
| IP Rewrite | **Experimental** | 共享 TUN 原始包入口执行 IPv4/IPv6 有序 reflect/reject/drop，先于 fragment 重组、TCP/UDP/ICMP 分流及连接登记；包级回归覆盖校验和、RST/ICMP 格式、原包引用、错误抑制、fragment、IPv6 extension、首条命中、有界返回队列；真实 socket-pair 驱动验证返回与规则热切换，macOS utun framing 回归通过。独立 Linux 网关 IPv4 与 IPv6 实测通过 UDP reflect、UDP/初始 TCP reject、drop、热更新与计数保留、引擎重启归零；IPv6 由另一台物理客户端经 LAN 进入 ARM64 网关的私有 TUN。匹配包始终没有连接记录，临时网络状态清理核对通过 | 只作用于实际路由进 TUN 的流量，显式代理与 TPROXY 不受影响；不继承 TUN 既有 Stable/Beta 的耐久证据，安装版 macOS 传统增强模式已通过 UDP reflect（源/目标端口相同时可回到已连接 socket）、UDP/初始 TCP reject 与 drop，无请求记录且返回队列无丢弃；新动作尚无特权 soak 或 Packet Tunnel 激活验收；手工网关证据范围见 [测试说明](../guides/interop-testing.md#ip-rewrite-manual-ipv6-gateway-validation) |
| Linux redirect | **Unsupported** | — | 不提供 NAT REDIRECT 入站；使用 TPROXY 保留原目标 |
| Gateway forwarding | **Stable** | TUN auto-route 与 TPROXY 共享显式 interface、可选双栈 client CIDR、源 IP/MAC/设备名路由元数据、按地址族的 forwarding startup/reload gate 和有界拒绝日志；没有 interface 时保持 local-only；固定 Ubuntu 24.04 三 namespace endurance 连续三轮覆盖 IPv4/IPv6 转发客户端 TCP/UDP/DNS/ICMP、reload、SIGTERM/SIGKILL recovery、route/nft rollback、第二次启动与残留检查 | Spike 不修改 sysctl，也不替代宿主 FORWARD firewall 或 DHCP；跨 L3 客户端没有 MAC/设备名元数据 |

MTProto 快照构建只读取持久缓存或内置 DC 表，不预先启动后台下载。初始运行时绑定或成功 reload 发布后才挂接正式 policy，并允许按配置规则刷新。动态 loopback HTTP 回归已复现旧代码在后续 Script 依赖失败时仍发起下载；修复后失败候选不请求 / 写缓存，成功激活仍能更新 DC 表。此为本地激活顺序证据，不是新的 reference 互操作或 soak 验收，不改变成熟度。

模块提供的 `[MTProto]` 整段替换主配置或先前模块，不继承遗漏字段，关闭模块后重新加载主配置。真实 CLI / loopback 控制面回归覆盖启停时端口迁移、缺少密钥拒绝及绑定冲突保留旧监听器；缓存编辑校验使用同一替换语义，不下载或启动监听器。模块中的 `[Snell Server]` 同样整段替换，但仍仅解析，不创建入站服务；这些配置装配回归不增加协议互操作或耐久验收声明。

固定 HTTP 和 SOCKS5 端口不会互相 sniff；只有 `mixed-port` 会做协议识别。`http-listen` 与 `socks5-listen` 各自接受逗号分隔的 IPv4 / IPv6 地址列表；省略端口分别使用 6152 / 6153，兼容旧裸端口写法。两个协议的地址独立，允许不同地址使用同一端口。裸端口使用 loopback，显式启动 host 覆盖列表全部地址；协议端口启动覆盖替换该协议列表，另一协议不变。列表按顺序保留，完整 socket 地址仍按 mixed、HTTP、SOCKS5 优先级去重，mixed 的既有共享 host 规则不变；LAN 回退取首项端口，无显式端口仍保留默认 mixed 6152。列表中空项、非 IP literal 或非法端口明确失败，不部分启用，也不在错误里回显值。

HTTP 列表可使用 `mock-user:mock-pass@127.0.0.1:18080` 或不含冒号的完整认证前缀；匹配 Basic 解码后的全部 UTF-8 材料，大小写精确比较，不仅匹配密码，也不对 Base64 字符串做大小写忽略。缺少或错误认证返回 407。显式共享 `--proxy-auth` 优先作用于全部监听；SOCKS5 仍不接受此前缀。认证与有效 HTTP socket 一起绑定，重复地址由首项及既有协议优先级决定；host 覆盖保留认证，端口覆盖或旧端口声明替换列表时清除该列表认证。相同 socket 换凭据随接受连接元数据热更新，已接受连接保留原认证，绑定失败不替换旧元数据。公开 HTTP 监听可由自身认证提供访问保护，其他公开未认证监听仍要求共享认证或 LAN restriction。公开诊断不含凭据，纯地址编辑接口尚不支持此格式；本项不提升协议成熟度，也不宣称已完成参考应用动态互操作或 Mac GUI 验收。

内嵌启动 JSON 的 `listen` 是可选宿主覆盖；省略时沿用 Profile 的各协议地址，不再隐式覆盖为 `127.0.0.1`，没有配置地址的代理仍默认 loopback。显式 `listen` 保留全部数据地址覆盖行为，宿主 dashboard 控制端点独立固定为 loopback。已有公开监听访问保护仍适用；以前被隐式 loopback 覆盖掩盖的未保护公开配置现在会拒绝启动，而不是静默改写地址。

旧 General `interface` / `socks-interface` 接受不含端口的 IPv4 / IPv6 literal，分别配置已有 HTTP / SOCKS 端口的首个监听地址；裸 IPv6 与方括号 IPv6 均接受。它们不启用额外服务或修改 mixed 地址，与现有声明保持原文顺序，启动 host / port 覆盖及公开监听保护仍生效。来源预览同时校验这些字段。独立无条件数值端口（含各协议端口别名）可由私有编辑器 API 转换为规范声明，有接口时配成地址，无接口时保留裸端口以维持 mixed 推导。保留注释 / 换行，不写文件或启动服务；混合、重复、条件及跨来源声明不自动迁移。监听规划回归对比迁移前后数据地址、LAN、显式控制监听及访问保护；不新增协议互操作或成熟度证据。

General 编辑器的来源预览复用上述监听规划和安全报告，提示无 LAN restriction 的公开代理声明；不读取宿主启动认证、不放行保存，也不替代运行时安全校验。含 include、重复或条件服务声明时仍要求完整配置验证，预览不提升协议成熟度。

编辑器迁移补充宿主 mixed 端口上下文，比较迁移前后数据及显式控制监听地址。回归已复现旧实现把宿主额外开启的 mixed 地址从 loopback 移到旧 HTTP 地址；新私有迁移入口在地址不等价时保持原文，等价 loopback 配对仍转换。此项只约束来源草稿规范化，不修改 CLI 默认值、启动覆盖或入站认证，也不增加实际转发或互操作证据。

显式代理监听地址在 Profile reload 时事务迁移，绑定失败保留旧 listener；控制 API 与认证等启动期设置仍需重启。IPv4/IPv6 非 loopback 或 wildcard 显式 listener 必须配置 `--proxy-auth` 或 `proxy-restricted-to-lan=true`；否则 `run`、`effective` 与 `doctor` 都会拒绝该配置。安全检查覆盖每个列表成员，Wi-Fi listener 仍由独立的 LAN-only 来源检查保护。本次地址列表不提高 HTTP / SOCKS5 协议成熟度，也不证明与参考应用的编辑器、每监听认证或转发行为已全部对齐。

`--proxy-auth USERNAME:PASSWORD` 同时覆盖所有数据 listener（含 Wi-Fi/LAN），但认证本身不加密明文 HTTP/SOCKS5 链路，且 CLI 参数可能出现在 shell history / 进程参数中；应配合受控主机、可信网络或外层安全隧道使用。

## macOS 休眠恢复

macOS 使用独立的 IOKit 系统休眠/唤醒通知，不依赖默认路由指纹发生变化。每个实际休眠周期只处理一次唤醒；显示器亮屏本身不触发连接清理。

- 休眠前已登记的非本机直连 TCP/UDP 转发连接会主动取消，让客户端重连；明确为 `DIRECT` 的 loopback/localhost 连接保留。Control API 不在数据面连接表中，不参与清理。
- 休眠和唤醒通知推进复用会话代际。唤醒清理只移除旧代际，不清理新代际；旧拨号迟到写入缓存也不会被新代际复用。缓存仍受各协议既有容量上限约束。
- 保留手动选组及自动组 override，刷新 DNS、网络相关缓存和自动组健康状态；不主动发起全组测速。主动关闭记录为 `end_reason=system_wake`，不计为连接失败。
- 网络尚未可用时，新的拨号仍可能失败，需要客户端重试。这不是应用恢复时延保证，也不改变 MTProto 的地址族配置或路由规则。

现有回归覆盖通知去重、连接取消及并发隔离、AnyTLS 复用代际和手动选择保留；不替代真实合盖、dark wake、Wi-Fi 重连及各协议跨休眠互操作验证。监听注册失败会明确记录错误，路由变化监听仍独立运行。通知接入依据 [Apple IOKit 休眠/唤醒通知说明](https://developer.apple.com/library/archive/qa/qa1340/_index.html)。

## TCP 出站

<!-- capability-inventory:proxy:start -->
| Surge 类型 | 成熟度 | 已实现的主要组合 | 已知限制 |
|------------|--------|------------------|----------|
| `direct` | **Stable** | IPv4/IPv6；系统 hosts；共享连接超时；per-policy `interface` 与 `ip-version` | 不实现移动平台的 hybrid 双接口竞速 |
| `reject` | **Stable** | `[Proxy]` alias、rule/group 内建 `REJECT`；HTTP 403、DNS no-record、SOCKS ruleset-denied、透明连接关闭；50 次/30 秒后有界升级 DROP | 透明 TCP 已在用户态完成握手，无法回到 SYN 阶段生成 Surge Network Extension 的原生 RST |
| `reject-drop` | **Stable** | `[Proxy]` alias 与内建 `REJECT-DROP`；显式 TCP/HTTP 有界静默挂起，DNS/UDP 丢包 | Spike 静默挂起固定 5 秒，不承诺复制 Surge 未公开的内部保持时长 |
| `reject-no-drop` | **Stable** | `[Proxy]` alias 与内建 `REJECT-NO-DROP`；不因普通 50 次阈值升级，pre-matching A 返回 `198.18.0.244`；透明 TCP 保留 100 次/3 秒保护 | TPROXY/SOCKS UDP 无法可靠向原客户端合成 ICMP |
| `reject-tinygif` | **Stable** | `[Proxy]` alias 与内建 `REJECT-TINYGIF`；明文 HTTP 返回 1px 透明 GIF，其他连接关闭；参与 50 次/30 秒升级 | HTTPS CONNECT 无法返回应用层 GIF |
| legacy content `REJECT-*` | **Stable** | 历史 `IMG`/`DICT`/`ARRAY`/`VIDEO`/`NOVIDEO` 明文 HTTP 分别返回 GIF、JSON object/array 与空 MP4；默认 CI 从 Profile rule 经 router 到 HTTP listener 验证完整响应，并覆盖 CONNECT 403 与不自动进入 storm tracker | Spike 兼容扩展，不属于当前 Surge 官方类型；不参与 storm 自动升级 |
| `http` | **Stable** | CONNECT tunnel；明文 HTTP 在 `always-use-connect=false` 时使用 absolute-form 转发；Basic auth；`headers` 覆盖同名握手字段；GOST 参考服务 CI；独立 release qualification 经 300 秒 warm-up 后持续一小时重复三层 HTTP → SOCKS5-TLS → HTTPS 链、并发请求、idle live tunnel、UDP 与 reference restart，最终资源通过稳定性 gate | absolute-form 路径仅适用于显式 HTTP 入站的明文请求；其他 TCP 流量仍使用 CONNECT |
| `https` | **Stable** | TLS 到代理、SNI/ALPN/证书校验或 SHA-256 pin、PKCS#12 客户端证书、CONNECT/absolute-form、Basic auth、自定义 `headers`；可经 `underlying-proxy` 建立本层 TLS；GOST 单向 TLS 与 mTLS 参考服务 CI；独立 release qualification 覆盖 chained TCP、idle 与 restart recovery，最终资源通过稳定性 gate | 与 `http` 相同，只有可识别的明文 HTTP 请求可绕过 CONNECT |
| `socks5` | **Stable** | no-auth 或 username/password、域名/IPv4/IPv6 CONNECT；GOST 参考服务 CI；独立 release qualification 覆盖三层 chained TCP、idle 与 restart recovery，最终资源通过稳定性 gate | 没有 GSSAPI；per-policy 网络接口参数未接线 |
| `socks5-tls` | **Stable** | TLS、SNI、证书校验开关、SOCKS5 auth；可经 `underlying-proxy` 在已有 stream 上建立本层 TLS；GOST 参考服务 CI；独立 release qualification 同时覆盖 chained TCP 与 bounded UDP batches、idle 和 restart recovery，最终资源通过稳定性 gate | 没有 GSSAPI；per-policy 网络接口参数未接线 |
| `ss` | **Stable** | AEAD 2017/2022 TCP；十一种 legacy stream cipher 采用标准连续流格式；十九种加密方法及免密码 `none` 对固定版本 reference server 做 TCP/UDP CI；AES-128-GCM 2022 multi-user EIH 对 `shadowsocks-rust v1.24.0` 做 TCP/UDP reference CI；SS2022 UDP 响应校验时间戳、client session ID，并按 server session 维护有界滑动重放窗；`http` / `tls` simple-obfs 对 `0.0.2` 做 reference CI；SIP003 外部插件按标准 `SS_*` 环境启动、复用并随连接生命周期回收，direct 与 stream `underlying-proxy` 均有进程级 interop；独立 release qualification 经 600 秒 warm-up 后持续一小时重复 HTTP → SOCKS5-TLS → Shadowsocks 链、并发 TCP、bounded UDP、idle live tunnel 与 reference restart，最终资源通过稳定性 gate | legacy stream cipher 已被上游标记为不安全，只用于兼容旧服务；`none` 是明文 relay；ChaCha20 2022 不支持 multi-user EIH；经典 SIP003 只承载 TCP，不能与 built-in obfs 或 `udp-relay` 组合；新增但没有 reference interop 的组合保持 Experimental 证据等级 |
| `trojan` | **Stable** | 完整覆盖 Surge 声明的 TLS、TCP、UDP、WebSocket、SNI 与自定义 WS path/headers 配置面；对 Trojan-Go `v0.10.6` 做 TCP/UDP、经 HTTP `underlying-proxy` 的 16 路 TCP 与 8 路 UDP 并发、live stream 跨 30 秒 CI idle window、同一 Spike 进程跨 reference server 重启恢复、错误密码和证书拒绝 CI；独立 release qualification 在同一组 Spike 进程上持续一小时重复 direct TLS、WebSocket 与 HTTP underlying 的并发 TCP/UDP，并覆盖 idle live stream 和三层 reference restart recovery，最终 FD 与 OS task 回到 baseline，RSS 增长保持在 gate 内 | gRPC 等非 Surge transport 不在兼容目标内 |
| `snell` | **Stable** | 常规 v1-v5 TCP（不包括下述 Experimental ECH-TLS）（省略 `version` 时按 Surge 默认为 v1；v1 ChaCha20-Poly1305，v2/v3 AES-128-GCM，v2 固定 ConnectV2，v4/v5 padded AEAD framing、可选 `reuse` ConnectV2）；默认 v1、显式 v2-v5、v1-v3 HTTP/TLS obfs、v4/v5 reuse/HTTP obfs 与错误 PSK 均对 Mihomo `v1.19.29` 做 CI；v5 会按目标自动识别 QUIC Initial，并以独立 UDP flow 使用 QUIC Proxy Mode，对 OpenSnell `1.0.3` 做 direct 及 Shadowsocks UDP underlying reference CI；v6 TCP 支持 PSK/user-key、`default`/`unshaped`/`unsafe-raw`、按节点/generation/解析后的 underlying 成员路径复用（不按目标主机分池；命中时不重建底层 TCP，陈旧 session 丢弃后只重建一次；逻辑连接保留 `via` 链），哈希固定的官方 `snell-server v6.0.0rc` CI 在三种 mode 下覆盖 direct TCP/UDP/reuse、独立 `udp-port`（TCP 走声明端口、UDP 走另一 listener，关闭端口 fail closed）以及经 GOST `3.2.6` HTTP underlying 的 TCP/UDP；独立 release qualification 将 v1-v5 与 v6 分开，在 300 秒 warm-up 后各持续一小时运行并发 TCP/UDP、reuse、三种 v6 mode、reference restart 与 20 ms delay/0.5% loss，两个 case 的 OS task 均回到 baseline，FD 与单进程 RSS 增长保持在 gate 内；v6 普通及复用写路径均有 transport-backpressure 单元回归，复用池另覆盖跨目标共享 TCP、命中跳过底层和陈旧重建 | v5 配置 stream-only `underlying-proxy` 时回退到 UDP-over-TCP；v6 不支持 QPM（与 Surge 一致）；生产部署仍应按自身链路做长期验证 |
| `anytls` | **Stable** | TLS、认证、多路复用、heartbeat、sing-box UDP-over-TCP v2；`reuse` 默认开启，直连与 chained session 均进入隔离 pool，idle session 的复用 TTL 为 5 分钟并在后续 pool lookup 时惰性淘汰，stream 容量在打开前原子预留，同配置的新 session 创建按 key 协调；入站数据按每 stream 16 帧、每 session 256 帧有界并用 backpressure 保序；对 `anytls-go 0.0.13` 覆盖 TCP/UoT UDP、reuse on/off、单一 authenticated session 承载 32 路 TCP + 8 路 UoT 并发、live stream 跨 30 秒 CI idle window、错误密码、证书拒绝、password-keyed pool 隔离、server restart 后 session 重建，以及经 HTTP `underlying-proxy` 的 TCP/UoT UDP；独立 release qualification 在同一 Spike 进程上持续一小时重复并发 mux/UoT、慢消费者 retirement 与 reference restart recovery，最终 FD 回到 baseline，RSS 和 OS task 增长保持在 gate 内 | 生产部署仍应按自身链路做长期验证 |
| `hysteria2` | **Stable** | QUIC + H3 auth、TCP stream、按 interval 持续切换 UDP 目的端口、Salamander、Gecko、Brutal 带宽参数；TCP dial 复用按作用域/配置隔离、上限 128 的已认证 QUIC session；可作为下层 policy，外层也可经 UDP-capable `underlying-proxy` 建立 QUIC；对 Hysteria `v2.11.0` 覆盖 plain/Salamander TCP/UDP、经 Shadowsocks UDP underlying 的 TCP/UDP、错误认证、证书拒绝、同一 Spike 进程的三次连续 TCP dial 复用一个认证 session、服务端重启后的 session 重建、独立进程的新 session，以及 live TCP tunnel 与重复 UDP session 在反复 hopping 期间通过 30 个一秒间隔检查点；独立 release qualification 在同一 Spike 进程上经 300 秒 warm-up 后持续一小时重复并发 TCP/UDP 与 reference restart，并注入 20 ms delay/0.5% loss，最终 FD 与 OS task 回到 baseline，RSS 增长保持在 gate 内；QUIC session 每秒 keepalive，3 秒未收到服务端任何包即判定失效（握手同此上限，高延迟路径按 3 个 PTO 自动放宽） | 官方参考端不支持 Gecko；生产部署仍应按自身链路做长期验证；启用 hopping 后声明主端口不参与发送 |
| `tuic` | **Stable** | Surge TUIC v4：`token=` 认证（`tuic` 类型无版本参数：有 `token` 即按 v4；无 `token` 而有 `uuid=` 时按 v5 UUID/password 认证并走 `tuic-v5` 同一路径，此时必须提供 `password`）、QUIC TCP stream/datagram、ALPN、按 interval 持续 port hopping；TCP/UDP 共用按作用域/配置隔离、上限 128 的已认证 QUIC session；对 Mihomo `v1.19.29` 覆盖 TCP/UDP、错误 token、证书拒绝、并发及后续 dial 共用一个 QUIC client、经 Shadowsocks UDP underlying 的 TCP/UDP、同一 Spike 进程在 server restart / liveness timeout 后重建 session，以及 live TCP tunnel 在反复双端口 hopping 期间通过 30 个一秒间隔检查点；policy datagram 上将 QUIC MTU 限制为 1200 bytes，避免下层封装导致分片；可作为下层 policy，也可通过 UDP-capable `underlying-proxy` 建立本层 QUIC；独立 release qualification 在 900 秒 warm-up 后持续一小时重复并发 TCP/UDP、reference restart，并注入 20 ms delay/0.5% loss，最终 FD `13→13`、RSS 增长 `13520 KiB`、OS task `5→5`；QUIC session 每秒 keepalive，3 秒未收到服务端任何包即判定失效（握手同此上限，高延迟路径按 3 个 PTO 自动放宽） | release qualification 是 opt-in Linux gate，不在普通 CI 中运行；启用 hopping 后声明主端口不参与发送；生产部署仍应按自身链路做长期验证 |
| `tuic-v5` | **Stable** | Surge TUIC v5：UUID/password、QUIC TCP stream/datagram、ALPN、按 interval 持续 port hopping；TCP/UDP 共用同一有界 authenticated-session cache；对 `tuic-server 2.0.0-dev1` 覆盖 TCP/UDP、错误密码、证书拒绝、并发和后续 dial 共用一个 authenticated session、经 Shadowsocks UDP underlying 的 TCP/UDP、同一 Spike 进程在 server restart / liveness timeout 后重建 session，以及 live TCP tunnel 在反复双端口 hopping 期间通过 30 个一秒间隔检查点；policy datagram 上采用 1200-byte QUIC MTU；独立 release qualification 在 900 秒 warm-up 后持续一小时重复并发 TCP/UDP、reference restart，并注入 20 ms delay/0.5% loss，最终 FD `13→13`、RSS 增长 `2140 KiB`、OS task `5→5`；QUIC session 每秒 keepalive，3 秒未收到服务端任何包即判定失效（握手同此上限，高延迟路径按 3 个 PTO 自动放宽） | release qualification 是 opt-in Linux gate，不在普通 CI 中运行；v4 的通过结果不外推至本路径；生产部署仍应按自身链路做长期验证 |
| `vmess` | **Stable** | alterId=0 AEAD 与 deprecated legacy MD5/AES-128-CFB（`vmess-aead=false`，也是省略参数时的 Surge 默认）；TCP、可选 TLS、WebSocket、AES-128-GCM / ChaCha20-Poly1305；两种认证路径均对 V2Fly Core `v5.41.0` 覆盖 plain TCP、独立 TCP+TLS、TLS WebSocket 和 TCP/UDP，AEAD 另覆盖 16 路 TCP 与 8 路 UDP session 并发、live stream 跨 30 秒 CI idle window、错误 UUID、证书拒绝、新连接、经 HTTP `underlying-proxy` 的 TCP/UDP，以及同一 Spike 进程在 reference server 重启后的恢复；独立 release qualification 经 300 秒 warm-up 后持续一小时保持四个 Spike 进程，按认证与 transport 模式复用 32 路 TCP tunnel 和 UDP association，重复 reference restart，并注入 20 ms delay/0.5% loss；最终 FD 与 OS task 回到 baseline，单进程 RSS 增长保持在 gate 内 | V2Fly v5 reference 端需显式关闭强制 AEAD 才接受 deprecated legacy 路径；生产部署仍应按自身链路做长期验证；gRPC、mKCP 与非 Surge QUIC transport 不在 Surge 兼容目标内 |
| `vless` | **Experimental** | 明文 VLESS 请求（`encryption=none`）；用户 ID 接受 UUID，或按服务端相同规则把 30 字符以内的短 ID 映射为 UUIDv5；TCP、可选 TLS（`tls=true` 或存在 `sni`）、WebSocket 与 `ws-http-upgrade=true` 的 HTTPUpgrade，可经 stream `underlying-proxy` 或 ShadowTLS 建立；响应头惰性剥离，版本错误或提前断开明确报错。可选 [REALITY](../guides/vless-reality.md) 认证 TLS 1.3，ClientHello 使用 Apple 26（默认）或 Chromium 155 模板，含混合 X25519MLKEM768；内存测试覆盖完整认证 TLS、精确 AAD、证书拒绝及取消/超时；opt-in Xray v26.11.9 与 v25.4.30 loopback reference 对两种模板覆盖直接/预连接 stream 的 TCP、UDP 与错误公钥拒绝 | 尚无常规 reference CI 与长时 qualification；REALITY 不支持普通 PKI 回退或 WebSocket；`flow`（Vision）、gRPC、XHTTP 与非 `none` 的 VLESS Encryption 仍明确拒绝，不会静默降级 |
| `h2-connect` | **Stable** | TLS ALPN h2、CONNECT、多路复用 pool、自定义 headers / `max-streams`；stream 容量在发起 CONNECT 前原子预留，同配置的新 session 创建按 key 协调；driver 或 CONNECT transport 失败会淘汰 session 并对新 tunnel 做一次重建；对 GOST `3.2.6` 覆盖认证失败、证书拒绝、header 透传、8 路并发下的 2-stream/session 容量边界、live tunnel 跨 30 秒 CI idle window、同一 Spike 进程在 server restart 后恢复，以及经 HTTP `underlying-proxy` 的并行 tunnel；CONNECT-UDP 另有固定 Go/x-net wire fixture reference CI；支持 `underlying-proxy`；独立 release qualification 将普通 CONNECT 与 CONNECT-UDP 分开，在 300 秒 warm-up 后各持续一小时重复并发 mux/fragmented capsules、容量回收、backpressure 与 reference restart；TCP 和 UDP case 的 OS task 均回到 baseline，UDP FD 回到 baseline，TCP 最终保留的 12 个 FD 受 90 秒 session idle window 约束，单进程 RSS 增长分别为 7368 KiB 与 2012 KiB | chained session 为避免跨 resolved underlying path 误复用而不进入全局 pool；release qualification 是 opt-in Linux gate，不在普通 CI 中运行 |
| `masque` | **Stable** | HTTP/3 ordinary CONNECT TCP、RFC 9298 CONNECT-UDP/RFC 9297 HTTP Datagrams、可选 Basic auth、ALPN 覆盖、TLS 校验/证书 pin/客户端证书、共享 QUIC session pool、按 Quarter Stream ID 分发并发 UDP flow 及 port hopping；对 `quic-go/masque-go v0.4.0` 与独立固定 Go fixture 的 CI 分开报告 TCP/UDP：TCP 覆盖 session 复用、Basic 拒绝、PKCS#12 mTLS、缺失证书拒绝、服务端重启恢复及持续 port hopping，UDP 覆盖多目标复用、重启恢复、Basic 拒绝，以及 TCP/CONNECT-UDP 经 Shadowsocks datagram underlying 的真实链路；独立 release qualification 将 direct H3/port hopping 与 Shadowsocks datagram underlying 分开，在 600 秒 warm-up 后各持续一小时运行 32 路并发 TCP/UDP 和 reference restart，chained case 另注入 20 ms delay/0.5% loss；两项最终 FD 均 `12→12`、OS task 均 `5→5`，单进程 RSS 增长分别为 `5876 KiB` 与 `10652 KiB`；每个 H3 pool 最多保留 16 个 session，默认每个 session 最多 128 个活跃 stream/flow，CONNECT-UDP flow drop 会同步清理 Quarter Stream ID registry；policy transport 使用 1200-byte QUIC MTU；服务端未声明 `H3_DATAGRAM` 时 fail closed；QUIC session 每秒 keepalive，3 秒未收到服务端任何包即判定失效（握手同此上限，高延迟路径按 3 个 PTO 自动放宽） | release qualification 是 opt-in Linux gate，不在普通 CI 中运行；port hopping 不能和 `underlying-proxy` 同时启用；生产部署仍应按自身链路做长期验证 |
| `trust-tunnel` | **Stable** | 默认使用 h2 CONNECT；`h3=true` 使用共享 QUIC session 上的 HTTP/3 CONNECT；两者都保留必填且非空的 username/password Basic auth、headers 与 stream pool；stream 容量在发起 CONNECT 前原子预留，同配置的新 session 创建按 key 协调；driver 或 CONNECT transport 失败会淘汰 session 并对新 tunnel 做一次重建。h3 对 SHA-256 固定的官方 endpoint `v1.0.33` 覆盖共享 QUIC 上 4 路 direct CONNECT、双向 payload、错误凭据与证书拒绝；另经 Shadowsocks datagram `underlying-proxy` 承载 8 路并发 256 KiB stream，验证 `max-streams=4` 的两 session 边界、错误认证、endpoint 重启后重建、1200-byte policy-QUIC MTU 与有界 datagram bridge。h2 对 Mihomo `v1.19.30` 原生 inbound 覆盖认证、错误凭据、证书拒绝、9 路并发下的 3-stream/session 容量边界、live tunnel 跨 30 秒 CI idle window、同一 Spike 进程在 server restart 后恢复，以及经 HTTP `underlying-proxy` 的并行 tunnel；独立 release qualification 将 h2/h3 分开，在 600 秒 warm-up 后各持续一小时重复 32 路并发、live stream、认证拒绝与 reference restart，h2 经 HTTP underlying，h3 经 Shadowsocks datagram underlying 并注入 20 ms delay/0.5% loss；h2 最终 FD `22→20`、OS task `10→10`、最大单进程 RSS 增长 `3036 KiB`，h3 最终 FD `12→11`、OS task `5→5`、RSS 增长 `1700 KiB`；h2 pool 最多 128 个配置 key、每 key 16 个 session，h3 使用共享有界 pool；`client-random-auth-key` / `client-random-prefix` 在 h2 与 h3 的 ClientHello 上生效，派生算法以独立 OpenSSL 计算的向量和本地 TCP/QUIC ClientHello 字节校验 | Trust Tunnel 应用层仍只承载 TCP CONNECT，不支持 UDP relay；client random 规则尚未对开启该规则的官方 endpoint 做 reference 互通；release qualification 是 opt-in Linux gate，不在普通 CI 中运行；生产部署仍应按自身链路做长期验证 |
| `ssh` | **Stable** | RFC 4254 `direct-tcpip`、密码或 `[Keystore]` OpenSSH 私钥认证、服务器公钥 pin、默认 180 秒 idle timeout、同一认证 session 多 channel、direct 与 stream `underlying-proxy`；对 OpenSSH `10.3p1` 覆盖密码/Ed25519 key、错误密码/pin、8 路并发 session reuse、同一 Spike 进程跨 server restart 恢复、活动 channel 跨 idle timeout、idle replacement 和 HTTP underlying；独立 release qualification 在 300 秒 warm-up 后持续一小时重复 direct/HTTP-underlying 多 channel，保持活动 channel 跨 idle timeout，验证真正 idle session replacement 与两个 scope 的 daemon restart 恢复；最终 FD `23→21`、OS task `10→10`、RSS `92528→91204 KiB`，最大单进程 RSS 增长 1576 KiB；pool 始终限制为 256 项且 idle cleanup task 只持 weak session reference | KEX 优先 `mlkem768x25519-sha256`（OpenSSH 10 默认），服务器不支持时回退 `curve25519-sha256`；上述 OpenSSH `10.3p1` 记录早于 ML-KEM 优先，这条默认路径目前只由单算法模拟服务器的握手测试覆盖（ML-KEM 与 curve25519 各一次），尚未重跑 reference interop；cipher 限 AES-GCM、ChaCha20-Poly1305 和 AES-CTR；不支持 UDP；RSA/ECDSA/P-521 key 解析依赖库能力但尚无逐算法 reference interop，legacy DSA key 未启用；release qualification 是 opt-in Linux gate，不在普通 CI 中运行 |
| `wireguard` | **Stable** | BoringTun WireGuard 加应用内 userspace IP stack，不创建宿主接口或路由；TCP 多地址拨号保留解析顺序；对端端口以 RST 拒绝时立即失败但只算目标拒绝，不把该策略在 fallback/url-test/load-balance/smart 组里标为失败，在包含 DNS 的总 deadline 内按剩余候选分配剩余预算，单地址预算同时限制本地绑定重试；每个 UDP association 的目标名称映射最多 1024 项、闲置 5 分钟失效，回包缺失映射时返回 IP；单次隧道 DNS 查询以 3 秒总预算覆盖 UDP 和 TCP 回退读写；隧道 DNS 与主解析器共享 question/IN class/CNAME 归属校验，正缓存遵守相关 CNAME 与地址记录的最小 TTL，TTL 为零不写入正缓存；A/AAAA 并发并复用 500 毫秒可用地址族宽限，各族仍按配置服务器顺序回退；Base64/hex private/public/PSK、IPv4/IPv6 local address、多 peer 最长前缀 `allowed-ips`、keepalive、client-id、MTU、IPv4/IPv6 出站按包独立 fragmentation、隧道 DNS/UDP-to-TCP fallback、TCP/UDP、direct 或 datagram-capable `underlying-proxy`；session 按 policy/config/underlying 作用域复用且全局 cache 严格限制为 128 项；域名 endpoint 每 5 分钟绕过旧 positive cache 重解析，结果不再包含当前地址时会保留 WireGuard crypto state 并重建物理 socket（含地址族切换）；direct endpoint 的 handshake/cookie datagram 使用 AF41 且单次发送后恢复原 traffic class，普通 tunnel data 不继承标记，underlying 传输的物理 QoS 由 underlying policy 决定；无 `dns-server` 且无显式 `test-url` 时向所有 peer 强制发起 handshake，以首个有效 response 的 RTT 作为健康结果，session 初始化最多额外允许 10 秒；Control API/CLI 不启动 idle session 即可报告 lifecycle、active TCP/UDP、transport、peer endpoint、route 数、handshake 状态/年龄和最近错误，且不暴露任何 key material；对 LinuxServer WireGuard reference 覆盖 TCP、UDP、隧道内 DNS、错误客户端密钥、live endpoint DNS replacement、IPv4/IPv6 1300-byte UDP 出站分片和 Shadowsocks UDP underlying；独立 release qualification 在 300 秒 warm-up 后持续一小时运行两个独立 peer 的 direct 与 Shadowsocks datagram underlying 实例，反复覆盖并发 TCP/UDP、隧道 DNS、多 peer 分流、1300-byte IPv4 fragmentation 和 IPv4→IPv6 endpoint replacement；最终 FD 与 OS task 回到 baseline，每进程 RSS 增长保持在 gate 内；userspace netstack 发出完整包，驱动按 tunnel MTU 独立分片，关闭有 pending receive 的 UDP association 不会复用 stale handle | release qualification 是 opt-in Linux gate，不在普通 CI 中运行；不同 peer、MTU 与路由拓扑仍应在部署环境验证 |
| `tailscale` | **Stable** | 每个配置以私有 state/runtime 目录启动官方 `tailscaled --tun=userspace-networking`，经 loopback SOCKS5 承载 TCP/UDP（daemon 对任何拨号失败都回 SOCKS5 失败应答，所以所有候选地址都得到应答时只算目标拒绝，不把策略标为失败；连不上 daemon 或超时仍算策略失败），不创建宿主接口或路由；支持 auth-key/已有 interactive state、自定义 control URL、hostname、DERP-only、确定性 `exit-node=auto`、MTU、idle teardown、持久 identity 和 daemon 失效重建；TCP/UDP 使用同一按 policy generation 隔离的 managed session，graceful shutdown 显式释放 daemon 与 runtime socket，Linux 父死亡信号覆盖异常退出；默认启动 session，从官方 daemon 状态提取 MagicDNS suffix、名称记录与可见 peer 的 IPv4/IPv6 地址，以高优先级动态规则注入 Spike Router 并定期刷新，`auto-add-magic-dns-rule=false` 可关闭；`magic-dns-short-name=true`（默认关闭）时同时解析并路由 suffix 内节点的裸名；tailnet Split DNS 路由按最长后缀匹配并优先经该 policy 查询其 IP 类受限 nameserver（路由中没有 IP 类 nameserver 时，例如只有 DoH 类 resolver 的 app connector 域名，名称交给 daemon 解析），并在状态 `split_dns_routes` 中列出；section `dns-server` 被 tailnet 路由覆盖时通过该 policy 的 SOCKS5 UDP 查询并在截断时同路径 TCP retry，未被覆盖时经设备网络直接查询，TCP/UDP 目标统一使用有界 cache，`prefer-ipv6` 控制双栈地址尝试顺序；`control-url` 用系统 DNS bootstrap 后进入 Router 的 Rule/Direct/Global 模式，解析出的地址参与 IP/GEOIP rule，普通 group/underlying 继续生效，递归选回当前 Tailscale policy 时 fail fast；无 exit node 且无显式 `test-url` 时通过官方 daemon discovery-ping 最多四个在线 peer（direct/active 优先），无 peer 时检查 home DERP；初始化最多额外允许 10 秒且不计入返回 RTT；Control API/CLI 不启动 idle session 即可报告 lifecycle/backend、active connection、transport、exit-node、DERP、MagicDNS 和有界 peer path 状态，且不暴露 auth/key material；非 DIRECT `underlying-proxy` 以独立的本地 HTTP transport bridge 承载 DERP 并强制关闭 direct peer UDP；对官方 Tailscale `v1.102.2` + Headscale `0.28.0` 覆盖 TCP、UDP、MagicDNS、错误 auth 与进程重启；独立 release qualification 经 900 秒 warm-up 后持续一小时强制使用本地 DERP relay，重复并发 TCP/UDP、自动 exit-node、daemon `SIGKILL` 后 identity-preserving 重建、idle 回收和最终 cleanup；最终 FD `12→12`、RSS 增长 `9916 KiB`、OS task `6→6` | 运行时要求安装版本兼容的官方 `tailscaled`/`tailscale`（或设置二进制路径）；动态规则只包含 MagicDNS suffix、peer host address 和开启 `magic-dns-short-name` 时的节点裸名，不自动包含 subnet/default route 或 Split DNS 域名；Split DNS 路由读取依赖 daemon 支持 `dns status --json`，尚无 reference interop；underlying bridge 与原生 probe 尚无独立 reference CI；控制连接的 hostname bootstrap 使用系统 resolver，路由选择后不回退直连；home DERP fallback 上报完整 daemon diagnostic 的耗时，而非裸 wire RTT；release qualification 是 opt-in Linux gate，不在普通 CI 中运行；生产部署仍应按自身链路做长期验证 |
| `external` | **Stable** | `exec`、有序且可重复的 `args`、`local-port` 与 `addresses`；首次使用时以独立进程组直接启动 executable，经 loopback SOCKS5 转发；已占用端口在启动 executable 前 fail fast；listener 拒绝连接时每 500 ms 重试、最多 6 次；失败的本地 SOCKS generation 会被终止并重建，目标明确拒绝不会误触发重建；stdout/stderr 写入私有 runtime log，策略替换或 Spike 关闭时清理整棵子进程树；GOST `3.2.6` reference CI 覆盖延迟启动、TCP、进程重启与关闭清理；独立 release qualification 经 600 秒 warm-up 后持续一小时覆盖并发 TCP/UDP、反复 `SIGKILL` 重建、端口冲突、单实例、FD 上界及进程组/log/runtime artifact 清理，最终资源通过稳定性 gate且无孤儿进程 | `exec` 必须是绝对路径，程序必须自行提供声明端口上的 SOCKS5 服务；不支持 `underlying-proxy` 或 ShadowTLS；跨平台进程管理仍属 best effort；release qualification 是 opt-in Linux gate，不在普通 CI 中运行；Linux capture 以 Spike UID 排除出站，因此会一并绕过同 UID 的其他进程，范围比只排除该子进程更宽 |
<!-- capability-inventory:proxy:end -->

Shadowsocks 的证据按层级拆分如下：

- **reference CI（TCP/UDP）**：`aes-128-gcm`、`aes-192-gcm`、`aes-256-gcm`、`chacha20-ietf-poly1305`（别名 `chacha20-poly1305`）、`xchacha20-ietf-poly1305`（别名 `xchacha20-poly1305`）、三种 `2022-blake3-*` 方法，以及 legacy `rc4`、`rc4-md5`、AES-CFB/CTR、`salsa20`、`chacha20`、`chacha20-ietf`。legacy 方法仅为兼容用途，不具备现代 AEAD 的完整性保护。
- **reference CI（明文）**：`none` 是无盐、无 frame 的明文 relay，按 Surge 语义允许省略 `password=`，TCP/UDP 均对 `shadowsocks-rust v1.24.0` 做 round-trip。
- **进程级 interop（TCP）**：独立编译并启动 SIP003 passthrough process，核对五个标准环境变量和原样 `SS_PLUGIN_OPTIONS`，再分别通过 direct 与 `underlying-proxy=DIRECT` bridge 对 reference Shadowsocks server 做 round-trip。
- **reference CI（multi-user TCP/UDP）**：AES-128-GCM 2022 以 `serverKey:userKey` 生成 extensible identity header，对含 `users[]` 的 `shadowsocks-rust v1.24.0` server 做 round-trip。
- **不支持**：`auto` 不受 Shadowsocks runtime 支持。

macOS `external` 策略连接本地 SOCKS5 子进程的 TCP socket 在握手前捕获既有引擎观察者，后续 I/O 保留同一 owner；TCP 转发与预打开的 UDP control 共用此路径，UDP dispatcher 不重复包裹。握手拒绝保留已读写字节，原进程持有、重试、半关闭与停止逻辑不变。新增隔离回环回归使用合成 SOCKS responder 和自有占位子进程，精确核对握手/正文/拒绝/UDP control 及异作用域后续 I/O；不计子进程自己的远程 I/O，不新增固定 reference、Linux 执行或 soak 证据，不提升成熟度。

Tailscale 的 Core 侧独立 TCP 转发、自定义 DNS 控制及截断重试 socket 也在 SOCKS 握手前捕获当前引擎观察者；转发流后续 I/O 保留 owner 和原会话 lease。自定义 DNS 的 UDP 按 SOCKS 地址封装后的实际字节计量，在报文解析前统计已消费的无效回复；缓存命中不加字节。五项隔离回环回归以合成 SOCKS/DNS responder 和自有占位 child 验证 TCP 正文/半关闭/拒绝、双栈 UDP relay、同服务器 TCP retry、缓存和错误包；原顺序、解析、超时与会话生命周期保持。只证明 Core 到本地 relay 的 socket 计量，不计官方 daemon 自己的 control/WireGuard/DERP 远程 I/O，不新增官方 reference、Linux 或 soak 证据，不提升成熟度。

macOS SIP003 的 Core 到插件本地 TCP 流及插件到 Core underlying bridge 的 accepted socket 也接入现有观察者，分别保留拨号/worker 的计数 owner；已有 underlying 不重新包裹。两个物理 socket 各计实际读写，不计插件自己打开的远程连接；进程复用、队列、半关闭及私有 scope 退役不变。两个新增隔离回环回归使用缓存占位 child 和合成字节流 peer，核对原 owner、instance 持有、两种 socket 计量和 underlying 不重复计算；既有 bridge 退役回归仍通过。这些计量测试不作为新的 SIP003 reference、Linux 或 soak 证据，不提升成熟度。

Tailscale policy HTTP bridge 的 accepted socket 在请求解析前计量，已计量的远程流不重复包装。动态路由预热与原生测速在创建 pooled session 前显式绑定引擎 owner，worker 保留该 owner 与既有私有 connector scope。隔离回环覆盖 control/DERP 分流、CONNECT 提前正文、HTTP 目标改写、半关闭、拒绝请求保留字节及私有 worker 退役；不计官方 daemon 自己打开的远程 socket，不新增官方 reference、Linux 或 soak 证据，不提升成熟度。

## UDP 出站

AnyTLS 配置可省略 `tls` 或显式写 `tls=true`，两种写法使用同一条 TLS 握手路径；`tls=false` 会被校验拒绝。

AnyTLS 的 `obfs=wss-tls` CDN carrier 属于 **Experimental** 扩展，不包含在普通
AnyTLS 的 Stable/reference 资格中。它把原有 TLS → AnyTLS 放入外层经过验证的
TLS → WebSocket，TCP 与 UoT v2 共用 carrier 与有界复用池。当前证据限本地双层
合成证书、SNI/ALPN/HTTP Host/path、证书拒绝、帧背压/控制帧、超时取消、mux/UoT
与字段合同测试；真实 CDN 及固定外部 reference、重启恢复和 soak 尚未验收。

UDP-over-TCP dispatcher 显式传递引擎计量归属，HTTP/2、VMess、AnyTLS、Snell 子任务沿用 connector 的统计及私有测试所有权。新增本机回归精确核对失败 TLS 握手的物理字节，并验证保留 UDP handle 时私有 scope 退役仍关闭握手 socket；不改变 wire、路由、队列或复用作用域，也不增加固定参考互操作、Linux 执行或 soak 证据，不提升协议成熟度。

macOS 共享 UDP 接收观察器可同时返回逐包接口、目的地址和完整 DSCP/ECN 字节；目的地址及 traffic class 沿用调用者开启的 socket 选项，不新增必需选项、不复制 descriptor 或猜测缺失元数据。IPv4/IPv6 真实收包及 IPv6 一字节 / 原生整数 ancillary ABI 回归通过，截断控制信息仍不提供归属。下述 Quinn 接收层复用此元数据基础，不新增 reference interop / Linux / soak 证据，不提升成熟度。

macOS policy-scoped Quinn runtime 在创建原生 UDP socket 时保留引擎观察者，按物理发送成功及每次实际收包计量；混淆/端口跳跃以上不另计，已有 policy datagram 不增加计量层。仍由 Quinn 的 `UdpSocketState` 配置 socket、处理发送及 MTU 能力；当前 Apple 单消息后端的 GSO/GRO 能力不变，非致命发送错误/MTU probe 拒绝不计发送，截断 payload 计已复制字节但不交给 QUIC。接收缺少接口元数据时走原生接收并记无法归属，保留 ECN/目的地址，不猜网卡；独立 write poller 保留 Pending future。真实本机 QUIC 握手/datagram、IPv4/IPv6 精确线量/ECN、失败发送、截断和 fallback 回归通过；Core Hysteria2/TUIC 双栈 fixture 核对实际握手及无效回复字节、引擎隔离、保留 flow handle 时的私有 scope 退役，policy bridge 核对只计一次。DNS 的独立计量见下方 DNS 传输说明；未接入的资源/bootstrap 和外部 daemon 仍不包含，不新增固定协议 reference / Linux / soak 验收，不提升成熟度。

UDP 可由 SOCKS5 `UDP ASSOCIATE`、Linux TUN 或 TPROXY IPv4/IPv6 flow 进入。表中的成熟度只描述 UDP relay，不继承同协议 TCP 的等级。

macOS SOCKS5 UDP association 在地址公布前开启逐包接口元数据，统计协议 / 来源校验前的物理收包及非阻塞回包成功字节。真实 CLI fixture 核对 accepted 与 DIRECT 两个 socket 的精确线量、畸形 / 分片 / 错误来源拒绝、无新增请求记录、重载保留和进程重启归零；发送基础另覆盖 IPv4/IPv6、空包和失败发送。只增加本机计量证据，不新增固定 reference interop、Linux 或耐久执行，也不提高 SOCKS5 成熟度。

macOS Snell v5 原生 QPM socket 已计量加密首包、响应前重建后的封装和建立后的原始 QUIC 包，保留重建的新源端口及原有封装切换，不增加 policy datagram underlying 的重复计量。隔离 IPv4/IPv6 fixture 精确核对服务端实际收发与 socket 替换，另核对 DIRECT underlying；connected 计量基础覆盖取消、空包及失败发送。本机假上游只证明数据路径与计量，不是官方 QPM 协议认证或新增 reference interop / Linux / soak 验收，不提升成熟度。

macOS WireGuard peer worker 在物理 UDP 层计量握手、keepalive、加密数据和被 BoringTun 拒绝的收包；TCP/UDP/native probe 工厂明确传入引擎 owner，policy underlying 不另计，AF41 标记/恢复及池作用域不变。本机回归核对合法 BoringTun mock 握手与 keepalive 的实际线量、无效回复、不同引擎和 direct alias underlying、QoS 恢复；用虚拟时钟与 loopback DNS 验证刷新后 IPv4→IPv6 的真实 socket 收发及连续累计，保留代理端点绕过 Host 映射的约定。只新增隔离计量证据，不是新的官方 WireGuard reference/Linux/soak 验收，不提升成熟度。

| Surge 类型 | UDP 成熟度 | 当前行为与限制 |
|------------|------------|----------------|
| `direct` | **Stable** | 直接 UDP session，支持域名和 IP 目标；TUN fake-IP 普通 datagram、DNS payload 和 idle 回收有特权 namespace E2E；独立 release qualification 在 600 秒 warm-up 后持续一小时重复 32 路并发、session churn 和域名目标 round-trip，最终 FD `15→14`、OS task `6→6`、RSS 增长 `7584 KiB` | release qualification 是 opt-in Linux gate，不在普通 CI 中运行；生产部署仍应按自身链路做长期验证 |
| `socks5`, `socks5-tls` | **Stable** | 通过 SOCKS5 UDP relay；支持可选 auth / TLS 控制连接；两种路径均对 GOST `3.2.6` 做 UDP round-trip CI；独立 release qualification 持续一小时重复 SOCKS5-TLS bounded UDP batches 与 reference restart，最终资源通过稳定性 gate |
| `ss` | **Stable** | 八种 AEAD/2022 与十一种 legacy stream cipher 均经 SOCKS5 `UDP ASSOCIATE` 对固定版本 reference server 做 UDP round-trip CI；AES-128-GCM 2022 multi-user EIH 也有 `shadowsocks-rust v1.24.0` UDP reference CI；SS2022 响应的时间戳、client session ID、多 server session 与 64 包乱序重放窗有单元回归；独立 release qualification 持续一小时重复 AEAD bounded UDP 与 reference restart，最终资源通过稳定性 gate；经典 SIP003 明确 fail closed，不会绕过插件发送 UDP |
| `trojan` | **Stable** | Trojan UDP framing；TLS 与 WebSocket transport 均对 Trojan-Go `v0.10.6` 做 UDP round-trip CI；独立 release qualification 持续一小时重复 direct TLS、WebSocket 与 HTTP-underlying UDP，验证 reference restart recovery，且最终资源使用通过稳定性 gate |
| `hysteria2` | **Stable** | Hysteria2 UDP session、Salamander/Gecko/Brutal 参数；direct plain/Salamander TCP+UDP 及经 Shadowsocks datagram `underlying-proxy` 的 TCP+UDP 均有 reference CI；独立 release qualification 持续一小时重复并发 UDP、reference restart 与 Linux delay/loss 注入，资源增长保持在 gate 内 |
| `tuic` | **Stable** | Surge token/v4 QUIC datagram；direct 及经 Shadowsocks datagram `underlying-proxy` 的 TCP+UDP 有 Mihomo reference CI；独立 release qualification 在 900 秒 warm-up 后持续一小时重复并发 UDP、reference restart 与 20 ms delay/0.5% loss 注入，最终资源使用通过稳定性 gate |
| `tuic-v5` | **Stable** | Surge UUID/password v5 QUIC datagram；direct 及经 Shadowsocks datagram `underlying-proxy` 的 TCP+UDP 有 `tuic-server` reference CI；独立 release qualification 在 900 秒 warm-up 后持续一小时重复并发 UDP、reference restart 与 20 ms delay/0.5% loss 注入，最终资源使用通过稳定性 gate |
| `vmess` | **Stable** | 按目标创建 VMess `CMD=UDP` tunnel；AEAD 与 deprecated legacy MD5/AES-CFB 路径均有 V2Fly Core reference CI，AEAD 另覆盖经 HTTP `underlying-proxy` 的 UDP-over-TCP；独立 release qualification 经 300 秒 warm-up 后持续一小时复用每种模式的 UDP association，重复 reference restart 并注入 20 ms delay/0.5% loss，最终资源使用通过稳定性 gate |
| `vless` | **Experimental** | 按目标创建 VLESS `CMD=UDP` tunnel，每个 datagram 以 2 字节长度前缀成帧，同一会话最多 256 个目标；读写独立运行，半帧不会被取消；本机测试覆盖多目标分流、回包归属与 65535 字节上限；同样可使用 REALITY 认证传输，opt-in Xray v26.11.9 与 v25.4.30 loopback reference 覆盖直接/预连接 stream 的 UDP 回包 | 不支持 XUDP / Mux；尚无常规 reference CI 或长时 qualification |
| `h2-connect` | **Stable** | 配置 `udp-relay=true` 后通过 RFC 9298 CONNECT-UDP；HTTP/2 DATA 承载 RFC 9297 DATAGRAM capsules；固定 Go `1.26.5` / `x/net/http2/hpack v0.55.0` wire fixture reference CI 覆盖 extended CONNECT setting、两目标 session 复用、fragmented capsule、Basic 拒绝、未声明 setting 时 fail closed 与服务端重启后 session 重建；独立 release qualification 在 300 秒 warm-up 后持续一小时重复并发 capsule flow、fragmentation 与 reference restart，最终 FD 与 OS task 回到 baseline，RSS 增长 2012 KiB | release qualification 是 opt-in Linux gate，不在普通 CI 中运行 |
| `masque` | **Stable** | 每个目标使用同一 HTTP/3/QUIC session 上的独立 CONNECT-UDP request stream；QUIC DATAGRAM 携带 Quarter Stream ID、context ID 0 与 UDP payload；对上游 `quic-go/masque-go v0.4.0` 做两个目标及首 flow 复用 reference CI；固定 Go fixture 另覆盖重启恢复、Basic 拒绝，以及经 Shadowsocks datagram underlying 建立 QUIC 后的真实 CONNECT-UDP round-trip；独立 release qualification 分开重复 direct H3 与 Shadowsocks datagram underlying 的 32 路并发 flow、hopping 和 reference restart，并对 chained case 注入 20 ms delay/0.5% loss；两项最终 FD/OS task 都回到 baseline，RSS 增长通过稳定性 gate；未知 context/flow 被丢弃，服务端未声明 `H3_DATAGRAM` 时 fail closed | release qualification 是 opt-in Linux gate，不在普通 CI 中运行；port hopping 不能和 `underlying-proxy` 同时启用；生产部署仍应按自身链路做长期验证 |
| `http`, `https`, `trust-tunnel` | **Unsupported** | Surge 不为这些类型提供 UDP relay |
| `snell` | **Stable** | v3-v5 UDP-over-TCP 对 Mihomo `v1.19.29` 做 round-trip CI，并覆盖独立 `udp-port` 与经 HTTP `underlying-proxy` 的 TCP/UDP；v5 自动识别 QUIC Initial，按目标隔离 native UDP socket 或 policy datagram，并对只开启 QPM 的 OpenSnell `1.0.3` 做 direct 及 Shadowsocks UDP underlying round-trip CI；v6 在哈希固定的官方服务端 CI 中完成三种 mode 的 direct 与 HTTP-underlying UDP-over-TCP round-trip，以及独立 `udp-port` 与关闭端口 fail closed；独立 release qualification 对 v3-v6 UDP 重复并发 round-trip、reference restart 和 Linux delay/loss 注入，最终资源增长通过稳定性 gate | stream-only underlying 上的 v5 QPM 会回退 UDP-over-TCP；生产部署仍应按自身链路做长期验证 |
| `anytls` | **Stable** | sing-box UDP-over-TCP v2 保留 datagram 边界；direct reuse on/off 与经 HTTP `underlying-proxy` 的 chained session 均对 `anytls-go 0.0.13` 做 SOCKS5 `UDP ASSOCIATE` round-trip CI；独立 release qualification 持续一小时重复并发 UoT、慢 TCP logical stream retirement 与 reference restart recovery，且最终资源使用通过稳定性 gate |
| `ssh` | **Unsupported** | 与 Surge 一致，不提供 SSH UDP relay |
| `wireguard` | **Stable** | userspace UDP socket 经 WireGuard 加密后 direct 或通过 datagram-capable `underlying-proxy` 发送；LinuxServer reference CI 覆盖 SOCKS5 `UDP ASSOCIATE`、隧道 DNS、IPv4/IPv6 1300-byte 出站分片和 Shadowsocks UDP underlying；独立一小时 release qualification 对两个 peer 重复 direct/chained UDP、1300-byte IPv4 fragmentation、DNS、endpoint 地址族迁移和 association teardown，关闭时由 socket-generation guard 丢弃 stale pending receive |
| `tailscale` | **Stable** | 通过官方 userspace SOCKS5 UDP ASSOCIATE 保留 datagram 边界；TCP/UDP 共用同一 managed session；Headscale reference CI 覆盖 tailnet UDP round-trip；独立 release qualification 在 relay-only 路径持续一小时重复创建 UDP association，并覆盖持久 identity、idle lifecycle、daemon 失效重建和最终 cleanup，资源使用通过稳定性 gate |
| `external` | **Stable** | 配置 `udp-relay=true` 后通过 external 程序的 SOCKS5 UDP ASSOCIATE 保留 datagram 边界；与 TCP 共用按 policy 隔离的进程；GOST `3.2.6` reference CI 覆盖首次启动与异常退出重建前后的 UDP round-trip；独立 release qualification 持续一小时重复并发 UDP batch、强杀重建与完整 supervisor 清理，最终资源通过稳定性 gate且无孤儿进程 |

SOCKS5、Shadowsocks 与 External 必须显式配置 `udp-relay=true`，h2-connect 也只在该参数为 `true` 时启用 UDP；MASQUE 的 CONNECT-UDP 则自动启用。`underlying-proxy` 会按当前协议需要选择 transport：Shadowsocks、Hysteria2、TUIC 与 MASQUE 的原生 UDP/QUIC 包走 message-preserving policy datagram；TrustTunnel `h3=true` 的 QUIC 也使用该路径。Quinn bridge 每方向最多缓存 256 个包并向上游施加写侧 backpressure，且将 chained QUIC MTU 固定为 1200 bytes。SOCKS5 同时通过 underlying 建立 TCP control 与 UDP relay；External 始终直接连接其本地进程，不参加 recursive chain；Trojan、VMess、Snell 和 AnyTLS 的 UDP-over-TCP 封装走 policy byte stream。Snell v5 会把每个 QUIC 目标拆成独立 QPM transport：直连使用独立 UDP socket，UDP-capable underlying 使用独立 policy datagram，stream-only underlying 则保留 UDP-over-TCP。h2-connect CONNECT-UDP 与 MASQUE 可以作为上层 QUIC/UDP policy 的 datagram transport；MASQUE 也可经另一个 datagram policy 建立自身 QUIC。Shadowsocks 与 Snell 的 `udp-port` 都只替换 UDP 服务端口，TCP 仍使用声明端口。`direct` 只能作为链尾；HTTP(S) 和默认 h2 TrustTunnel 只提供 byte stream，但可以承载 Snell 或 AnyTLS 等 UDP-over-TCP 协议。混合 stream/datagram 链统一限制为最多 64 个 policy/group 节点，并报告循环路径。

当规则或嵌套组最终选到不具备 UDP relay 能力的叶子时，`[General] udp-policy-not-supported-behaviour` 决定全局结果：默认 `REJECT`（与 Surge Mac 6.0+ 一致，避免静默流量泄漏），显式设为 `DIRECT` 才回退直连。SOCKS5 UDP、Linux TUN/TPROXY、DNS follow-outbound 和递归 datagram `underlying-proxy` 走同一判定。

## DNS 传输

`[SSID Setting]` 的首条匹配 DNS 覆盖在启动/重载构造不可变快照时应用，复用既有 DNS transport、证书/接口保护、IPv6 和缓存边界。未声明字段继承，`encrypted-dns-server=off` 清空该字段，选中但无法解析的专用端点拒绝候选。真实隔离 CLI 使用 loopback TCP/UDP 验证启动、缓存命中、覆盖切换、失败保留、移除声明及重启；这不是自动网络切换、Mac suspend/TFO、固定 reference 或新的 Linux/soak 验收，不提升传输成熟度。

Spike 管理的上游在 `ipv6=true` 时并发查询 A/AAAA；一族返回非空地址后最多再等待 500 ms 合并另一族，后者超时或失败时保留已有结果。两族均为空或失败仍按失败处理。该边界覆盖 plain UDP/TCP、DoH/DoH3/DoT/DoQ、interface-bound 查询和 failed-server。正响应共享 4096 项有界 LRU cache，并继续遵循最小 TTL、optimistic refresh、single-flight 与显式 flush。

| 传输 | 成熟度 | 当前行为与限制 |
|------|--------|----------------|
| 系统 resolver fallback | **Stable** | 未配置 `tcp://` 或加密 DNS 时作为最终解析路径；配置专用 endpoint 后仅用于 endpoint bootstrap；系统查询受 5 秒总预算约束，并过滤地址族、去重结果；独立 release qualification 在关闭内建 hosts reader 后持续一小时并发解析、反复建立 DIRECT tunnel，并保持同一进程和长连接跨越完整资源窗口 | 行为和可解析名称依赖宿主系统 |
| Plain DNS over UDP/TCP | **Stable** | IP endpoint 默认走 UDP，未获应答时在发出后 1、2、4 秒以相同 ID 重发，5 秒仍无应答即失败；收到 `TC=1` 时在同一 5 秒预算内向同一上游做 RFC 1035 TCP 重试；`tcp://host[:port]`（默认 53）使用持久 TCP pool、多地址连接和失败重建，并对 AdGuard dnsproxy `v0.83.2` 有 reference CI；配置任一 `tcp://` 后同列 UDP server 仅用于 endpoint bootstrap，target query 不降级；follow-outbound 使用 `PROTOCOL,DNS` 并按 policy generation 隔离 pool；两种传输共享多上游竞速、A/AAAA、缓存和 singleflight；`[Host] server:` 支持多个 plain/专用 endpoint 以及 `system`/`syslib`/`force-syslib`，并复用对应的证书与 policy 边界；Host DOMAIN-SET/RULE-SET 可把 inline/本地/远程 domain rule 原子绑定到静态 IP 或 resolver action；独立 release qualification 分别持续一小时发送并发唯一查询、反复重启 reference，并验证同一 Spike 进程的 UDP exchange 与持久 TCP pool 恢复，最终资源通过稳定性 gate | DNS script mapping 在 scripting 构建中由冷查询与过期刷新共用 dispatcher，已有真实 QuickJS 与本地 UDP fixture 回归，不等同于上游脚本互操作验证；不提供 active endpoint address migration，现有连接失败后按候选和 pool rebuild 路径恢复 |
| DoH | **Stable** | `https://` 上游、证书校验、超时、连接池和同 tier 上游竞速；`encrypted-dns-follow-outbound-mode=true` 时按规则/策略出站、保留同一策略下的 A/AAAA Happy Eyeballs 候选，并按 policy generation 隔离 pool；策略路径通过 ALPN 支持 HTTP/2 与 HTTP/1.1；对 AdGuard dnsproxy `v0.83.2` 有 reference CI；独立 release qualification 持续一小时发送并发唯一查询、反复重启 reference，并验证同一 Spike 进程的 pool 恢复，最终资源通过稳定性 gate | 不提供 active connection migration；endpoint 变化通过候选重试、失效重建或 reload 生效 |
| DoH3 | **Stable** | RFC 8484 POST over RFC 9114 HTTP/3，使用 `h3://host[:port]/path`（默认 UDP/443）、`h3` ALPN、`application/dns-message` 和并发 request stream；复用 QUIC/H3 connection，失效时重建；证书校验、5 秒总预算和同 tier 竞速；follow-outbound 使用 `PROTOCOL,DOH3` 并经 UDP-capable Spike policy datagram 出站，按 policy generation 隔离 session；对 AdGuard dnsproxy `v0.83.2` 有 reference CI；独立 release qualification 在 20 ms delay/0.5% loss 下持续一小时发送并发唯一查询、反复重启 reference，并验证同一 Spike 进程的 session 恢复，最终资源通过稳定性 gate | 多地址按序尝试；尚无 QUIC Happy Eyeballs、0-RTT 或 active connection migration |
| DoT | **Stable** | `tls://host[:port]`、SNI、证书校验、超时、连接池和同 tier 上游竞速；endpoint bootstrap 保留同一策略下的全部 A/AAAA，并以 250 ms 间隔做 Happy Eyeballs；follow-outbound 使用 `PROTOCOL,DOT` 按规则/策略出站，并按 policy generation 隔离 pool；对 AdGuard dnsproxy `v0.83.2` 有 reference CI；独立 release qualification 持续一小时发送并发唯一查询、反复重启 reference，并验证同一 Spike 进程的 TLS pool 恢复，最终资源通过稳定性 gate | 不提供 active connection migration；endpoint 变化通过候选重试、失效重建或 reload 生效 |
| DoQ | **Stable** | RFC 9250 `quic://host[:port]`（默认 UDP/853）、`doq` ALPN、每 query 独立双向流、零事务 ID 与长度 framing；复用 QUIC connection，失效时重建；证书校验、5 秒总预算和同 tier 竞速；follow-outbound 使用 `PROTOCOL,DOQ` 并经 UDP-capable Spike policy datagram 出站，按 policy generation 隔离 session；对 AdGuard dnsproxy `v0.83.2` 有 reference CI；独立 release qualification 在 20 ms delay/0.5% loss 下持续一小时发送并发唯一查询、反复重启 reference，并验证同一 Spike 进程的 session 恢复，最终资源通过稳定性 gate | 多地址按序尝试；尚无 QUIC Happy Eyeballs、0-RTT 或 active connection migration |

macOS DNS resolver 的物理计量绑定到构造时的引擎，不采用调用者的其他引擎统计。明文 UDP、protected/interface-bound DNS、原始消息 relay 及 TCP 重试复用物理 socket 观察；direct TCP/DoT 在 DNS framing/TLS 下计量，direct DoH 在 HTTP/TLS 下面计实际压缩线量，DoQ/DoH3 的原生 Quinn socket 和后台任务保留同一 owner。graph-free bootstrap 只继承计数器，不带父 resolver 的 Host/策略图；私有编辑器使用草稿引擎计数，独立无 owner resolver 不收养 ambient 引擎。缓存命中不增加字节，UDP/TCP 无效回复已读入的字节仍保留；重载保留，新进程归零。本机回归覆盖双栈精确线量、TCP retry/复用、protected/指定接口、真实 DoQ/DoH3、bootstrap/编辑器隔离和取消；真实 CLI/API 核对 cache/reload/restart 累计。上游顺序、缓存、路由、超时和协议参数不变；系统 resolver daemon、未接线资源/其他 bootstrap 及外部进程仍未计量，不冒充全引擎/整机统计，也不新增固定 reference/Linux/soak 证据或提升成熟度。

macOS hijack-dns 的物理 UDP/TCP 监听 socket 也已计量：UDP 在地址公布前准备逐包入站信息，在 DNS 校验/并发准入前计已收字节，回复只计真实成功发送，并串行化共享 socket 的发送和最近出站接口查询。TCP 在 framing/校验下面计实际读写，拒绝空帧时未读尾字节不计。监听与上游为不同 socket，各计一次；TUN/netstack 的内存 DNS 数据面不另加物理计量。新增本机回归覆盖 worker 启动前排队的首包、双栈、持久 TCP、多客户端并发、无效包及满额拒绝、双 socket 累计和异引擎隔离；真实 CLI 核对 UDP/TCP、重载保留与重启归零。Linux 透明原目标及回包逻辑不变，没有新增 Linux privileged / fixed-reference / soak 证据，不提升成熟度；系统 resolver daemon 和其它未接线传输仍不包含。

macOS 原生资源 HTTP 下载现在携带显式引擎 owner，首次 snapshot 的 DIRECT bootstrap 和空 provider 组回退不再漏计；本机模块安装保持 DIRECT 并计入当前引擎。物理计量在 HTTP/TLS 下进行，缓存命中不计、错误响应保留已读字节，重定向保留同一计数 owner；下载合并按 owner 隔离，无 owner 解析不采用 ambient 引擎。连接 driver 继承已有 worker scope；IPv6 URL 解析/TLS 使用不带方括号的主机名，HTTP authority 不变。双栈 plaintext 精确线量、gzip/重定向、HTTP 500、不同 owner 并发及冷 snapshot/缓存复用由本机隔离回归验证；不将这些回归当作 TLS 精确线量、fixed-reference、Linux 执行或 soak 证据，不提升成熟度。系统 curl 回退、系统 resolver daemon、外部进程和其它未接线 bootstrap 仍不覆盖。

受保护 capture DNS 的 UDP 截断重试现也在 TCP framing 前接入物理观察者；保留完整 IPv6 SocketAddr、显式接口、TFO override、原超时和校验逻辑。此前仅覆盖重试成功的回归不能证明 TCP 已计量；新增双栈、三态 TFO、地址/原始消息回归精确核对两种 socket 的字节与 resolver owner 隔离。本机 socket 回归不计 TFO SYN-data、真实特权 capture、固定参考实现或 Linux/soak 验收，不提升成熟度。

共同代理 connector 的受保护 DNS bootstrap 现传入本次拨号的 TFO override；UDP 截断后的 TCP 重试遵守启用/关闭/auto，并保留原物理路径、接口及共享端点缓存。旧 snapshot 视图不被修改。新增 Mac 回环测试读取实际 TCP socket option，覆盖双栈上游与 dns-follow 选择；该证据不是 SYN-data 协商、固定 reference、Linux/soak 或特权 capture 验收，不提升成熟度。

## 代理参数的有效范围

Profile schema 接受的参数多于运行时消费的参数。以下规则适用于所有上表协议：

| 参数族 | 状态 | 当前范围 |
|--------|------|----------|
| `username`, `password`, `psk`, `uuid`, `token`, `encrypt-method` | 🟡 按协议生效 | 只在对应协议分支消费；缺少必需值会在启动时失败 |
| `sni`, `server-cert-verify-name`, `skip-cert-verify` 及已实现别名 | 🟡 按协议生效 | 用于支持 TLS/QUIC 的 HTTP、SOCKS5、Trojan、AnyTLS、Hysteria2、TUIC、VMess、h2 系协议；`server-cert-verify-name` 只改证书验证名并保留独立的 SNI，`sni=off` 会关闭 SNI，而不是发送字面量 `off` |
| `ws`, `ws-path`, `ws-headers`, `ws-http-upgrade` | 🟡 按协议生效 | 仅 Trojan / VMess / VLESS；path 必须以 `/` 开始。`ws-http-upgrade=true` 需配合 `ws=true`，改用 HTTPUpgrade：握手不带 Sec-WebSocket 字段，默认 Host 不带端口，101 之后直接传原始字节、无 WebSocket 帧，拒绝时报告 HTTP 状态码，握手限时 10 秒；UDP 隧道在首个回包前建立失败会结束会话并报告原因；本地 loopback 测试模拟 sing-box（Host 精确匹配、path 前缀、GET、Connection/Upgrade 大小写无关）与 mihomo（无 key 即 raw upgrade、小写响应头、101 后同段数据）的服务端检查，尚无固定 reference interop，也不实现 early data。WebSocket 模式的默认 Host 在非 80/443 端口带端口，IPv6 加方括号。headers 使用竖线分隔、保留普通重复字段及顺序，最后一个 Host 替换默认值；分号保持字面值，旧分号多字段写法需迁移。非法字段与握手控制字段拒绝，不协商扩展或子协议，不展开随机模板 |
| `obfs`, `obfs-host`, `obfs-uri` | 🟡 按协议生效 | Shadowsocks 支持 HTTP/TLS simple-obfs；Snell v1-v3 只接受 HTTP/TLS、v4/v5 只接受 HTTP，以上组合均有 CI reference，v6 对全部 obfs 参数 fail closed；URI 会作为 HTTP obfs 请求路径并拒绝换行/空白注入 |
| Shadowsocks `plugin`, `plugin-opts` | 🟢 TCP 生效 | 按 SIP003 启动单一外部可执行文件，传入 `SS_REMOTE_HOST` / `PORT`、`SS_LOCAL_HOST` / `PORT` 与可选 `SS_PLUGIN_OPTIONS`；同 policy 并发连接共享进程，stream underlying 通过有界 loopback bridge 保持链路；不支持 SIP003u UDP |
| `udp-port` | 🟢 按协议生效 | Shadowsocks 与 Snell 消费，用于替换 UDP 服务端口而不影响 TCP；Snell v1/v2 因协议本身无 UDP relay 而拒绝该用途 |
| `reuse` | 🟡 按协议生效 | Snell v2 固定选择 ConnectV2，v4/v5 由参数选择 ConnectV2，v6 选择 session reuse；AnyTLS 默认开启并复用直连/chained mux session，显式 `reuse=false` 可关闭 |
| VMess `tls`, `vmess-aead` | 🟡 按协议生效 | WebSocket 与 TLS 相互独立；只有 `tls=true` 或存在 `sni` 时启用 TLS。省略或 `vmess-aead=false` 选择 legacy alterId，`true` 选择 AEAD |
| Snell `version`, `mode`, `user-key` | 🟡 按协议生效 | `version` 省略时默认为 v1，也可配置 v1-v6；`mode` 仅允许 v6，旧版本配置会 fail closed；`user-key` 仅由 v6 消费 |
| Hysteria2 带宽/混淆与 QUIC port hopping | 🟡 按协议生效 | Hysteria2 裸带宽值按 Surge 解释为 Mbps；`salamander-password` 与 `gecko-password` 互斥，同时配置会 fail closed；Hysteria2、TUIC 与 MASQUE 均按 `port-hopping-interval`（默认 30 秒）持续轮换发送端口，但 port hopping 与 `underlying-proxy` 互斥 |
| `headers`, `always-use-connect`, `max-streams` | 🟡 按协议生效 | HTTP(S) 使用前两项；h2-connect / trust-tunnel 使用 headers 与 max-streams；header 支持 URL-safe random-string 占位符并替换同名字段 |
| `server-cert-fingerprint-sha256`, `alpn` | 🟡 按协议生效 | 支持 TLS/QUIC 的 HTTP、SOCKS5、Trojan、AnyTLS、Hysteria2、TUIC、VMess 与 h2 系协议会消费；certificate pin 替代标准 X.509 名称与证书链验证，并优先于 `skip-cert-verify` 和 `server-cert-verify-name`，组合使用时 `check --compat` 会把被覆盖参数报告为 partial；未配置 pin 时 `skip-cert-verify` 才会关闭验证 |
| `underlying-proxy` | 🟢 TCP stream / UDP datagram 生效 | `http(s)`、`socks5(-tls)`、SS、Trojan、Snell、AnyTLS、VMess、SSH、Hysteria2、TUIC、h2-connect / trust-tunnel 与 MASQUE 按本层 transport 递归组合；TLS/WS/obfs/h2/SSH/QUIC 均在 underlying transport 上建立。Hysteria2/TUIC/MASQUE 以及 TrustTunnel `h3=true` 的外层 QUIC 需要下一层提供 datagram；前三者的 port hopping 按 Surge 语义不能与 underlying 同时配置。Trojan、VMess、Snell 等 TCP-carried UDP 使用 stream。QUIC policy-datagram bridge 每方向上限 256 包并使用 1200-byte MTU。混合链最多 64 个 policy/group 节点，并显式报告循环路径 |
| `interface`, `allow-other-interface`, `dns-follow-interface` | 🟢 生效 | direct 与会创建物理 TCP/UDP socket 的代理 leaf 会绑定指定接口；接口不存在时仅 `allow-other-interface=true` 回退默认路由；`dns-follow-interface=true` 使该 leaf 的服务端 DNS 查询使用同一接口，已配置的加密 DNS 也经该接口查询。外层 chained policy 不覆盖 underlying leaf 的接口；Tailscale 的 control 与 DERP 连接经该接口建立，peer 流量改走 DERP 中继；WireGuard 明确拒绝该参数 |
| `ip-version` | 🟢 生效 | `dual`、`v4-only`、`v6-only`、`prefer-v4`、`prefer-v6` 均进入 leaf 物理 endpoint 解析与拨号；preferred family 独占前三秒后才启动另一族。显式配置非 `dual` 可启用对应地址族，即使全局 `ipv6=false`；有 `underlying-proxy` 时由底层 policy 解析，外层参数不生效 |
| `tfo`, `tos` | 🟢 Linux 生效；Mac TFO 已接线 | Linux `tfo=true` 在 TCP connect 前启用 `TCP_FASTOPEN_CONNECT`；Mac 使用 `connectx` 延迟握手并处理首次读写、背压和半关闭，不修改宿主 sysctl，不关闭 cookie 校验。TFO 的建连错误可在后续 I/O 返回，socket 初始化成功不等于可达；实际 SYN data 仍取决于系统和对端。Mac loopback 测试不作为固定 reference 或 soak 证据；按网络三态覆盖已接入策略 TCP、DNS TCP/DoT/DoH/截断重试、经策略 datagram 的 DoQ/DoH3，以及网络设置确定后的冷启动资源 DIRECT 引导；网络设置确定前拉取的 include、系统 curl 回退和外部 daemon 不受该覆盖。`tos` 接受十进制或 `0x` 十六进制 0–255，并写入物理 TCP/UDP socket 的 IPv4 TOS / IPv6 traffic class，包含基于该 UDP socket 建立的 QUIC。内核或权限拒绝时错误会指出失败的 socket option；chained policy 仅由真正创建物理 socket 的 leaf 生效 Mac 多地址先按现有有界竞速确认 TCP 再发应用首包，不重放已接受的数据；socket TFO 设置保留，但该路径不使用首写 SYN-data 加速，单地址延迟 TFO 不变。 |
| `ecn` | 🟡 按协议生效 | QUIC 协议的 `auto`/`on` 使用 Quinn ECN 校验，路径反馈异常时自动退回无 ECN；`off` 强制移除发送和接收 ECN metadata。WireGuard 的 `on` 保留隧道内 IP ECN 位，`auto`/`off` 清除并保留 DSCP，但内嵌 TCP stack 尚不协商 ECN；Tailscale 的隔离 userspace daemon 没有 ECN 控制入口，显式 `on` 会告警并回退关闭。基于 TCP 的协议在 macOS 上对物理 TCP socket 显式开启或关闭 TCP ECN，`auto` 保持系统设置；Linux / Windows 只有系统级 TCP ECN 开关，该参数对 TCP socket 无效 |
| `block-quic` | 🟢 透明 UDP 生效 | per-policy `auto/on/off/adaptive` 与全局 `per-policy/all-proxy/all/always-allow` 在 Linux TUN/TPROXY 路径作用于已识别 QUIC；`auto` 允许 DIRECT 与原生 QUIC-capable leaf，对其他支持 UDP 的 leaf 使用按主机名 1 秒探测的 `adaptive`，阻断不支持 UDP 的 proxy。普通 UDP/STUN 不受影响 |
| `hybrid` | 🟠 仅解析 | 不改变当前 socket 或路由行为 |
| `no-error-alert` | 🟠 仅解析 | 编辑器提供布尔选项并保留既有声明；不改变 CLI/API 日志或事件报告行为 |
| `test-url`, `test-timeout`（per-policy） | 🟢 生效 | 节点设置优先于 `[General]` 的探测默认值；自动组 `timeout` 是独立的已测 RTT 候选过滤器，不改变单次探测预算。HTTPS 测速独立校验目标 TLS，握手计入总超时但不计入 HEAD RTT；总超时同步更新健康状态；组内与独立测速共用两轮 HEAD 流程，第二轮失败或超时保留首轮有效 RTT。节点 URL 在构建策略表时校验，必须为合法绝对 HTTP(S) 地址，不接受凭据或零端口，Host 保留非默认端口。WireGuard/Tailscale 同样接受 HTTP/HTTPS `test-url`，显式 URL 经隧道访问，失败不降级到原生探测；WireGuard 无 tunnel DNS 且无显式 URL 时改用原生 peer handshake，Tailscale 无 exit node 且无显式 URL 时改用原生 peer/DERP probe，均不误用全局 URL |
| `test-udp`（per-policy） | 🟢 生效 | 接受 `hostname@IPv4` 并覆盖全局 `proxy-test-udp`；DNS round-trip 经目标 policy 的真实 UDP 路径执行，结果单独进入 group API/CLI，不改变 TCP latency 或自动选路 |
| `client-fingerprint` | 🟢 TCP TLS 生效 | `auto`（默认，当前为 Apple 26）、`apple-26`、`chromium-155` 用冻结模板替换 HTTPS、SOCKS5-TLS、Trojan、AnyTLS（含 CDN 外层）、TLS VMess / VLESS、h2-connect 与 HTTP/2 Trust Tunnel 的 ClientHello，`none` 保留原生报文；本地测试覆盖两种模板的精确报文、HelloRetryRequest、TLS 1.2 / 1.3 完整握手与 REALITY Xray reference。使用模板时关闭会话恢复。QUIC、ShadowTLS 伪装握手与 Snell ECH-TLS 不使用模板；模板不追踪浏览器版本；模板路径的服务端选择 CBC / 3DES、P-521、SHA-1 或 ML-DSA 时握手失败。原生流式 TLS（包括 MITM）支持 P-384 和 P-521 密钥交换；尚无公网站点的长期验证 |
| `client-cert` | 🟢 TLS/QUIC 生效 | 从 `[Keystore]` 按 Surge 的 `type=p12` 或 password 推断规则加载 Base64 PKCS#12，使用可选 password 并向服务端发送完整客户端证书链；HTTPS 对 GOST mTLS reference server 覆盖成功与缺失证书拒绝。共享 rustls 配置同时接入 HTTPS、SOCKS5-TLS、Trojan、AnyTLS、Hysteria2、TUIC v4/v5、TLS VMess、h2-connect 与 Trust Tunnel；未知条目、OpenSSH 类型、错误密码、多个 private-key chain 或非 TLS policy 均 fail closed |
| SSH `private-key`, `idle-timeout`, `server-fingerprint` | 🟢 SSH 生效 | `private-key` 从 `[Keystore]` 加载完整 Base64 OpenSSH 私钥文本并支持可选 key password；`server-fingerprint` 接受一个或多个逗号分隔的 OpenSSH public-key 行并精确 pin；省略 pin 时告警后连接；`idle-timeout` 默认 180 秒且只在 session 无活动 channel 后回收 |
| WireGuard `section-name` 与 `[WireGuard name]` | 🟡 WireGuard 生效 | 加载 private/local address、DNS、MTU 与一个或多个 peer；按最长前缀选 peer，支持 Base64/hex key（私钥也可经 `private-key-keystore-name` 引用 Keystore）、PSK、keepalive、client-id、IPv4/IPv6 TCP/UDP、IP fragmentation、周期 endpoint 重解析和 datagram underlying。peer-to-peer 配置使用原生 handshake RTT，general proxy 配置或显式 plain-HTTP URL 使用标准 HTTP test；Control API/CLI 提供无 key material 的 lifecycle、active socket、transport、endpoint 与 handshake 状态。direct handshake 使用 AF41 且不污染普通 tunnel data；underlying 传输的物理 QoS 由 underlying policy 决定。`ecn=on` 保留隧道内标记，默认清除 ECN 而保留 DSCP；内嵌 TCP stack 尚不协商 TCP ECN；IPv4/IPv6 出站分片对 LinuxServer reference 有 1300-byte UDP CI |
| Tailscale `section-name` 与 `[Tailscale name]` | 🟡 Tailscale 生效 | 启动隔离的官方 userspace daemon，持久化 machine identity，并通过私有 SOCKS5 listener 提供 TCP/UDP；auth-key 不进入命令行且临时文件权限为 `0600`。MTU、DERP-only、exit node、idle keepalive、动态 MagicDNS/peer routes、自定义 resolver、`prefer-ipv6`、按普通 Router/Outbound Mode 选择 `control-url` 路径、原生 peer/DERP probe 及 non-DIRECT DERP bridge 生效；Control API/CLI 提供不含 key material 的 lifecycle/backend、连接、DERP、MagicDNS 与 peer path 状态 |

Tailscale 注册身份的增量实现：runtime snapshot 可按规范配置根、准确 section 和控制 realm 读取私有 version 1 registry，注册 ID 参与 session key 与健康历史；没有记录时保留旧目录和旧 key，损坏记录或缺失注册 state 明确失败。daemon 启动对注册目录复核，并持有到子进程退出确认的独占写入锁；锁描述符仅由指定 daemon 跨 exec 继承，host 关闭描述符后仍由持有它的 child 保留，不泄漏给无关子进程；隔离编辑器不借用该身份。这部分目前仅有临时配置、文件守护、snapshot、mock daemon 参数 / 生命周期及描述符继承回归，未增加真实注册身份互操作或成熟度声明。官方 daemon 是否持续保留继承描述符的崩溃互操作、生产 registry 发布、配置 / 身份联合恢复和 macOS host 崩溃后的 orphan 处理仍待实现，不能用既有 Linux legacy identity 的 Stable 证据替代。详见 [Tailscale registration](tailscale-registration.md)。

编辑器重启只读检查在持久保存或激活决定之后，将全部变更来源恢复到原内容及 inode 的情况报告为 `source_changed`，不再当作待确认提交；混合原文与候选仍报告 `mixed_sources`。此状态分类不执行恢复或身份清理，不增加真实崩溃互操作证据或提升成熟度。

Profile 库提供 Tailscale 物理声明片段的独立节名复制，复用 WireGuard 的保真正文逻辑，不执行 I/O、不复制 daemon state 或注册身份。三项源码回归覆盖字段 / 条件 / CRLF、重复块 / 无尾换行及来源完整性限制；独立登录及身份迁移尚未验收，不增加协议互操作或成熟度证据。

展开声明物化接口复用 WireGuard 算法，两项新增 Profile 回归覆盖内存绑定 include 的展开、字段条件、模块最终值与重复块；条件 include 作用域暂明确拒绝。不代表完整独立复制、身份迁移或真实登录验收完成，成熟度不变。

Tailscale 声明复制已接入 Core 本地与缓存来源计划，沿用完整来源绑定、守护验证及字段增量。Mac 复制入口及表单已使用副本的虚拟正文，真实 FFI 验证草稿及非当前 auth-key 声明保存；不迁移登录身份或启动 daemon。完整授权保存、安装 GUI、真实账号及数据面验收仍未完成，不提升成熟度。模块里的 Tailscale 段仍不支持，条件 include 作用域仍明确拒绝。

交互式登录保存候选回归覆盖原节点 / 独立副本各自带与不带 Keystore 的四种组合，准确核对最终选定的新节及字段、原节不变、发布 / 恢复身份守护与外部修改拒绝。候选准备不启动授权任务，不代表副本完整授权提交已验收；实际模拟授权仍需要可用的 loopback 监听环境。

Profile 的命名隧道引用图规划接口可在内存中复制 WireGuard / Tailscale 的条件 include 图，统一重命名副本各文件的节名、重定向引用并保留原配置。回归覆盖嵌套条件、重复引用、重复节、CRLF、无尾换行和展开字段 / 条件一致性，不执行条件求值或文件写入。该接口尚未接入运行时复制及 Mac 保存事务；现有 inline 复制仍拒绝条件 include，不增加授权或协议成熟度证据。

运行时图规划已复用解除同步的本地 / 远程 include 来源解析，覆盖本地子目录、远程相对 URL、重复引用及缺失来源 / 循环拒绝，不下载或写文件。命名隧道不使用 Rule / Host / Ruleset 的资源重定位；仍需完整来源绑定与多文件草稿 / 保存接入，不能视为原生复制已完成。

Core 草稿组合可把副本节点及逐声明字段改动应用到生成的多文件图，输出已有文件修改与新文件创建两类计划；新文件保留来源，不冒充原文件替换 receipt。两种命名协议的展开回归核对原隧道旧值 / 副本新值和条件保留，条件字段的统一覆盖仍拒绝。该接口未授予来源 / 创建准入或接入 FFI / 原生保存，不提升协议成熟度。

条件图副本的 Core 来源准备已绑定完整缓存命名空间和缓存代，保留未选中的 include 来源，生成根目录旁尚不存在的 `.dconf` 目标；两个文件 / 离线缓存回归覆盖原隧道、无关 Host 来源、远程缓存正文及缓存代变化、旧 binding、托管根和已占用目标拒绝。准备和复核不写配置或身份；该对象仅证明原来源保持，仍缺模块 / 候选语义验证、创建 / 发布 receipt 及 FFI / Mac 保存接入，不提升成熟度。

绑定图来源对象已接入缓存节点来源联合规划，固定原 / 新节名、原节点声明、环境、只读状态、完整引用与新名准入；字段只能改生成副本，不改原隧道文件，组合后再次复核来源。分文件节点回归以展开解析核对旧 / 新 MTU 和节点引用，并覆盖过期 binding、错节、原文件字段改动及来源变化拒绝。联合候选现可在内存展开并应用原模块和独立 WireGuard 模块副本，保留条件及 APPEND / INSERT、展开已绑定参数，再复核完整来源；目标模块 include 图已支持独立文件规划和候选合并，不改普通运行时加载路径。不同目录的嵌套模块回归核对原 / 新值和条件、原依赖变更拒绝。Core 来源准备明确标记生成的模块根及依赖，字段编辑复用模块合并器进行物理值校验，再在完整候选检查最终字段；直接模块 MTU、嵌套依赖 DNS 操作声明编辑均只影响副本，非法合并标量及普通配置中的模块 token 仍拒绝。原文和块前置条件、重复块、条件保留及错误不回显字段值保持。Tailscale 模块仍不支持。创建 / 发布 receipt、FFI / Mac 保存及实际授权仍未完成，不提升成熟度。

命名隧道图的最终候选可冻结为不可变保存准备，复用已有物理文件身份校验，区分原始、全部发布及全部恢复三个阶段；发布回执必须准确覆盖修改与创建文件，恢复后生成文件必须不存在。未编辑来源及缓存代继续保持绑定。私有 FFI 沿用已有图句柄模式，保留来源与最终计划；无效草稿可重试，成功后同一 ID 固定为保存计划，阶段检查不接受客户端替换计划。两层文件创建、恢复及释放的 FFI 回归通过。该接口不写文件、不授权身份发布、不接受缓存代交接，Mac 保存及运行时接入仍待完成，不提升成熟度。

副本保存的加载结果检查另核对实际展开配置、条件作用域及规则资源与冻结的候选 / 原配置一致。私有 FFI 的显式缓存交接仅接受已发布 / 已恢复文件和正文等价的绑定资源后继，返回当前命名空间 binding；默认物理检查仍固定原缓存代。回归验证远程资源原样换代通过、后继正文变化拒绝，以及直接 / 嵌套 WireGuard 模块落盘与恢复后的实际加载一致性。不代表活动 runtime 已采用配置或原生保存接入完成，不提升成熟度。

Core 授权任务可将已退役身份暂存到私有 `pending-v1` 文件，只返回窗口 / 任务绑定的不透明 ID，不写 registry、不激活节点，也不延长授权时限。暂存文件保留内容和 inode 守护，取消 / 失效后的清理继续持有 admission；请求中断的 blocking worker 仍归原 session 所有。五项文件 / owner 准入回归通过；后续环境变更后，完整 mock 授权任务暂存及最终保存准备 / 退役联动通过。该暂存不是 durable publication 或恢复 journal，未接入私有 FFI / 原生 UI，不增加真实授权、崩溃恢复或协议成熟度声明。
| External `exec`, `args`, `local-port`, `addresses`, `udp-relay` | 🟡 External 生效 | `exec` 与 `local-port` 必填；`args`/`addresses` 可重复且保持声明顺序。进程仅在首次使用时启动，退出后按需重建；`addresses` 在 Linux capture plan 中成为精确 `/32` 或 `/128` bypass route；`udp-relay=true` 启用本地 SOCKS5 UDP。参数不会经 shell 展开，stdout/stderr 写入 `${runtime-dir}/external/` 的私有 log；`underlying-proxy` 与 ShadowTLS 明确拒绝 |
| `shadow-tls-password`, `shadow-tls-sni`, `shadow-tls-version` | 🟢 TCP 生效 | 支持 v2（默认）与 v3 strict；在 direct 或 stream `underlying-proxy` 建立的 TCP transport 上完成 camouflage TLS，再承载内层 HTTP(S)、SOCKS5(-TLS)、Shadowsocks、Trojan、Snell、AnyTLS、VMess、SSH 或 h2 系协议；v2 首帧 challenge response、v3 ClientHello/session-id 与逐帧 HMAC 均对官方 `shadow-tls v0.2.25` 做 reference CI。v3 必须配置 `shadow-tls-sni`；QUIC/L3 policy、Shadowsocks SIP003 plugin 与 ShadowTLS 组合会 fail closed。Shadowsocks 原生 UDP 不经过这个 TCP wrapper；使用独立 `udp-port` |

Core-only 最终保存预览将绑定节点 / 命名隧道和可选 Keystore 草稿合成为完整候选，要求最终实际选中的 section、配置根及控制 realm 与授权身份相符，并保持无 auth-key 的交互登录方式。预览保留不可变物理计划及来源校验，不写配置、不发布 registry、不重载 runtime；物理 Published / Restored 校验不是身份发布 receipt。原来源守护向发布阶段的交接、journal 发布 / 恢复阶段、联合回滚 / 恢复及 FFI / 登录窗口仍待完成，本项不提升协议成熟度。

Tailscale Core-only prepare publication 已增加私有 prepared journal：绑定 live owner、授权任务及准确 preview，记录身份 / 计划 / 命名空间摘要、物理原文与候选哈希，不保存官方 state、配置正文或 URL。返回不透明 ID 前同步暂存身份、journal 文件及受守护的目录层级；部分写入失败保留已写前缀清理权，来源或 journal 外部变化后退役拒绝清理并保留身份及 admission。原来源守护仍有效；该准备不写配置 / registry、不重载 runtime，也没有实现发布阶段交接、启动恢复或登录 UI，不能视为保存闭环或提升协议成熟度。

Core-only journal 重启核验可在旧内存 owner 不存在时读取严格 version 1 metadata，只返回 ID / 安全状态；写入者保留 journal 文件独占租约，核验遇到活跃租约只报告 in-use，释放租约不证明事务已孤立。检查私有文件、暂存身份指纹、逻辑目标和物理原文 / 未确认候选 / 混合 / 外部变化，重复核对文件及目录，限制条目 / 读取量并支持取消。相同原文字节但 inode 替换仍是外部变化；候选匹配不构成发布 receipt，核验不校验完整当前命名空间 / 缓存、不清理、不写 registry 或激活身份。六项新增核验及六项 prepared 回归通过；自动启动恢复、安全收养、发布 / 回滚与真实授权 / 崩溃 / GUI 验收仍待完成，不提升成熟度。

Core-only 候选文件 receipt 在原来源仍有效时封存原生发布器的私有临时文件，保留目录及 inode 描述符并绑定准确 preview / journal；文件计数、路径和请求大小有界。发布核验只接受封存 inode，不能用同内容复制品冒充；支持恢复封存时记录的原权限，并拒绝其余权限变化。六项隔离物理文件回归及完整 mock 授权任务联动覆盖别名、半发布、目录替换、损坏候选、退役与原生文件保留；receipt 仅在当前进程存在，不写配置或 registry，不参与重启收养，且没有接入正式发布交接或 FFI / 原生发布器。本项不增加真实授权、崩溃恢复或协议成熟度证据。

原文备份另由 Core-only restore receipt 在写入前封存，候选与恢复角色不能互换。已知回滚后只有整批封存备份 inode、未改依赖及完整命名空间核验通过，才能在原来源身份不再匹配时确认身份 / journal 清理；相同原文字节的外部复制品和半恢复仍拒绝。Core 不执行回滚或删除调用方文件；恢复 receipt 尚未持久化，没有发布交接、重启接管、原生接线或真实授权证据，不提升成熟度。

Core-only 文件检查点可将两组已封存文件的路径 / inode / 权限 / mtime / 内容摘要追加到同一 prepared journal，绑定准确 owner / preview / journal / 两个 receipt，保留原文件锁及部分写入前缀清理权。先同步文件与所在目录，再完整写入并同步有界 journal，复核后才确认；重复请求不能换绑。重启只读核验支持旧记录与双记录流，拒绝结构、绑定、角色及来源集合异常，但尚不核验当前暂存文件或接管所有权，候选内容仍报告未确认。它不持久化文件描述符或授权，不执行发布 / 回滚 / 激活，不提升真实互操作或协议成熟度。

Core-only 文件所有权交接在完整检查点后同步 publishing 意图记录，再切换进程内守护：只接受原 inode / 正文或准确封存候选的前向替换，保留未写候选、原文备份、未改依赖、别名和目录 / 权限验证。中间引用缺口不允许激活；整批候选后必须通过完整字段 / 引用验证。原 runtime / 网络 epoch / 物理网络和资源绑定、身份、journal、取消与原时限继续有效；重载仍使旧绑定失效。发布中退役须完成已知原文恢复才清理身份 / admission。持久 token 只读验证不授予接管权；registry / state 发布、联合回滚执行、reload 交接、崩溃恢复及 FFI / 原生 UI 仍未完成，不提升成熟度。

私有 embedded `editor_tailscale_save` 已桥接身份暂存、最终预览、journal 准备、候选 / 原文备份封存、检查点及文件交接七个操作，继续由 Core 校验 live owner 和各阶段准确绑定。只在私有文档响应返回不可变计划，其余响应只含不透明 ID / token；Debug、嵌套解析与执行错误不返回材料。两项新 transport 回归与完整 122 项 FFI 回归通过，覆盖请求合同和实际 C ABI 拒绝而不改文件 / revision；尚无已授权成功保存的 native / ABI 集成证据。身份正式发布、联合回滚 / reload、崩溃恢复及原生登录 / 保存 UI 仍待完成，不提升协议成熟度。

Core-only 暂定 registry 准备要求准确 owner / task / preview / journal / publishing token 及整批已封存候选；复制已验证官方 state，同步绑定身份摘要、配置计划和存储根的 metadata 意图记录，候选记录独占创建于私有 `.<scope>.pending`，不替换公共选择。协作写入者由文件锁串行化，保留旧记录的 inode / 内容 / 私有权限；旧已编译身份继续可用，新普通编译 / 重载在 pending 期间明确拒绝。候选 binding 独立禁止 runtime state / writer，即使 marker 被外部移除也不能启动。退役须先验证完整配置恢复，再撤销候选 binding 并仅清理自身文件；外部替换保留所有权，部分清理可重试，孤立 pending 阻止新发布者覆盖。重启核验现复核封存的 root / 注册目录、state / marker / 候选 / 原公共记录及配置来源，区分 registration_changed、source_changed、mixed_sources 和完整但未确认的 registration_unconfirmed；兼容两种 version 1 暂定布局，继续只读且不接管或激活。尚未接入 FFI / UI，正式提交、reload / lease 交接和崩溃恢复仍未完成，不提升协议成熟度。

暂定身份可由仍存活的事务签发仅供候选 policy table 编译的私有 binding，固定配置 owner / section / realm、state root、registry / state / pending marker 指纹；弱 lifetime fence 不延长写入锁寿命。事务会持续复核，退役、回滚、文件替换 / 正文 / 权限变化及跨作用域借用均拒绝。候选配置仍不能访问运行时 state 或取得 daemon writer；writer 在创建锁文件前检查 committed gate。新发布器拒绝替换带 pending marker 的旧记录，避免覆盖待恢复事务。本项不实现提交 / reload / 崩溃接管，不增加真实授权或成熟度证据。

Core-only 完整候选预检要求 live owner / task、准确 preview / journal / publishing token、整批封存候选及暂定身份，以不可变最终命名空间构建隔离 snapshot。仅从来源缓存读取依赖，使用私有运行时存储和捕获的物理网络，不下载资源、启动监听或切换活动状态；保留 graph 并关闭 connector admission，重复请求复核同一 snapshot。身份、完整配置、脚本、policy-path、规则集、GeoIP、Map Local 与原时限持续守护；取消 / 网络变化后先退役 editor DNS，再按完整已知恢复执行联合清理。综合 mock 回归覆盖准入拒绝、幂等、最终节点 / Keystore、隔离存储和活动 revision 不变。该预检不能直接提升为活动 runtime，正式提交 / lease / reload 交接、崩溃恢复及 FFI / 原生 UI 仍未完成，不提升成熟度。

候选预检的构建 worker 由任务持有，同一任务最多一个；丢弃请求不释放正在构建的 session，取消 / stop / 原 deadline 只终止调用方等待，退役必须等待该 worker 退出再清理。迟到完成仍须通过原有效期和来源复核，不延长授权；异常中断取消任务并保留清理所有权。暂停构建的 mock 回归覆盖重复准入、请求丢弃、窗口关闭、runtime stop 和到期时存储 / journal / admission 保留，以及整批配置恢复后的清理。本项不增加正式提交、真实授权或成熟度证据。

Core-only runtime commit 准备要求完整候选预检、live owner / task 和准确 preview / journal / publishing token，追加第五条仅含不透明 intent、候选 / namespace / registration 摘要及原 / 下一 runtime revision 的记录。先同步文件及目录，再复核来源和注册材料才返回；重复请求不换绑，部分写入保留原前缀与 session 清理所有权。原期限 / 取消 / runtime / 网络守护继续有效。重启检查兼容旧记录并严格核验第五条，仅报告 runtime_commit_unconfirmed，不接管或激活。尚不移动公共记录、不解除 pending、不提升私有 snapshot 或切换生产状态；正式交接、崩溃恢复及 FFI / 原生保存仍未完成，不增加真实授权或成熟度证据。

Core-only 生产候选准备在同一 intent 下另建完整 graph，读取目标配置的正式状态存储、保持实际目录和 DNS 持久化关联；未激活配置不被选中，私有测试 graph 不被提升。仅使用封存 namespace 与 cache-only 资源，构建前后复核身份 / 内容；脚本禁用、依赖弱绑定，不启动 route warming、listener、hijack 或 daemon writer。候选仅由事务持有，请求中断不放弃 worker / session 所有权，重复请求复用候选；mock 回归检查正式状态文件、活动 revision / stores 不变。公共 registry / runtime 交接、writer 准入、崩溃恢复及 FFI / 原生保存仍未实现，不增加真实账号、GUI 或成熟度证据。

生产候选另持有进程内旧身份绑定交接：弱目录追踪独立编译的历史身份对象，仅捕获准确 storage inode / scope / 原记录 inode / 摘要；只有公共记录为封存的新 inode / 摘要时，才允许旧对象在事务 pending / retired 槽验证原记录。交接释放或 owner 回滚撤销搬移权限，候选仍不允许运行；迟到挂接及重复交接拒绝，另一状态根和同内容换 inode 不获授权。文件 fixture 验证两种槽、多个旧对象、拒绝及撤销；该交接本身不移动公共记录，下述可逆交换阶段另行使用它，仍不执行 runtime swap，不能代替真实 daemon、重启接管或成熟度证据。

Core-only 可逆公共记录交换在完整生产候选与准确 live owner / task / preview / journal / token / intent 下，先同步第六条 `selection_exchange_prepared` metadata，绑定第五条摘要；内部 permit 封存 journal 目录链 / inode / 完整字节及注册守护。macOS 使用 anchored 原子交换或禁止覆盖重命名，Linux 实现对应 `renameat2`；物理布局在后续验证 / sync 前保留，重复调用不反向交换。旧记录保留在 pending 槽，旧编译身份可继续验证，新身份 marker 和 candidate-only 准入仍关闭，活动 revision / profile / stores 不切换。原期限 / 取消 / runtime / network / 完整来源在交换前后复核，取消后要求完整配置恢复再逆向交换，外部替换保留而不删除。重启检查兼容严格六条记录与两种布局，仅报告 `selection_exchange_unconfirmed`，不自动修复或收养。文件 fixture 与完整 mock 任务覆盖真实 macOS 交换、部分 append、guard 拒绝、幂等、关闭准入、精确回滚及取消后联合清理；尚未执行 Linux 文件交换或真实账号 / daemon / 进程崩溃验收。正式准入与 runtime swap、post-commit 生命周期、恢复及原生保存 UI 仍未完成，不增加成熟度声明。

私有 embedded `editor_tailscale_save` 通道已补齐注册准备、完整候选预检、提交意图、生产候选与可逆交换五个阶段，复用 Core 原任务守护，严格要求 owner / task / preview / journal / token 及适用的 intent，不开放超时、状态根或激活标志。十二种请求经 C ABI 拒绝未授权任务，保持配置与 revision 不变，嵌套错误和 Debug 不返回材料。该证据不是实际授权成功保存、原生 UI 接入或生产 runtime 切换验收，不提升成熟度。

生产候选现持有类型化保存计划：非当前配置仅绑定原 runtime revision / profile 与目标路径，不携带激活计划或授予配置切换权限；当前配置保留与普通 reload 共用的进程内激活计划，包括原 / 下一 revision、配置路径、listener / MTProto、原始及候选 startup 私有指纹和 hot / restart-required 分类。授权周期复核及交换拒绝变化计划，认证值即使显示摘要相同也按私有哈希校验；普通 reload 在 fake-IP 准备前后复核，失败进入既有 listener / network 回滚。计划测试及实际 loopback 监听回滚 / 重试证明本地前置校验，不启动生产候选监听器、开放 writer 或提交身份。该计划不写 journal 或返回客户端，不是 durable commit / restart 接管权限；最终激活、提交后 owner、恢复和原生保存仍未完成，不增加成熟度或真实账号 / GUI / Linux 特权网络验收声明。

非当前配置的生产预检不继承活动进程的 MTProto 端口覆盖值：无 `[MTProto]` 的目标保持合法，有该节的目标按自己的端口构建；当前配置重载仍继承原启动覆盖值。完整 mock 发布任务覆盖这两种目标及交换 / 取消后的联合清理，活动配置和覆盖值保持不变；该修复不开放身份准入或完成最终保存，不增加协议成熟度声明。

Core-only 非当前配置最终保存现在消费已交换的注册和准确 `SaveOnly` 计划，在 reload 守护下同步候选配置及父目录，写入第七条 `save_only_committed` 决定；绑定原活动 profile / revision 和第六条摘要，不声称虚拟候选已激活。持久决定的 live permit 将旧 pending 记录移到禁止覆盖的 retired 槽，随后移除新身份 marker；仅重新解析的正式绑定开放 state / writer，准备绑定仍不可运行。旧编译对象独立持有精确 retired inode / 摘要，事务或新快照释放及后续公共选择变化不影响它们，不建立引用环；旧记录 / 身份暂不自动回收。成功任务清理私有产物后报告 `saved`，清理失败报告 `saved_cleanup_required` 且重试不回滚已保存结果；不确定 append 或最终交接失败保留 owner / 产物并要求恢复。重启检查识别严格七条记录并只报告 `save_commit_unconfirmed`，允许已准入官方状态正常变更，不自动修复或收养。文件及完整 mock 任务覆盖本地准入、活动状态不变、守护拒绝、清理和旧对象生命周期；最终 C ABI / UI 保存、当前配置 runtime 激活、不确定决定恢复和旧产物回收仍未完成，不增加真实账号、进程崩溃、Linux 文件执行、GUI 或协议成熟度声明。

私有 embedded 通道现已暴露非当前配置最终保存 `commit_inactive_save`，严格绑定原 owner / task 和 preview / publication / token / intent；十三种请求的 C ABI 拒绝测试保持文件与 revision 不变，执行错误与 Debug 不返回材料。原生准备器在发出最终请求前禁止恢复和重复提交，取消后的有效回执仍保留；丢失响应须查询原任务，只有 `saved` 才清理本地暂存，`saved_cleanup_required` 先重试 Core 清理。两项 FFI 与 28 项 Swift 回归通过，但没有已授权 C ABI 成功或真实 GUI 保存验收。前段所列最终 C ABI 待办已由此补齐 transport；节点窗口接线、当前配置激活及不确定决定恢复仍未完成，不提升协议成熟度。

非当前配置保存的持久 permit 现还在移除 marker 前开放同一份预编译身份绑定：复核 journal、状态根 / 身份目录 inode 和公共记录指纹，加入旧编译绑定目录；同一注册的重复准备共享身份对象。此更新取代上文“准备绑定仍不可运行”的限制，但仅在持久保存完成且 marker 消失后才允许 state / writer，保存仍不激活 graph 或改变活动 revision。文件回归覆盖保存前拒绝、与新解析绑定的 writer 互斥、事务退役后继续访问及下一次替换的原记录守护。当前配置的持久决定、原子 runtime 交接与崩溃恢复仍未完成；该准入不是当前配置激活授权，也不增加协议成熟度证据。

当前配置激活另有 Core-only 持久决定 `runtime_activation_decided`，绑定准确当前 profile、原 / 下一 revision、候选摘要与第五 / 六条 journal 摘要；reload / device 守护下复核唯一生产候选，非当前 SaveOnly 计划拒绝。文件及目录同步后才追加，未知结果保留事务并禁止原文回滚和未完成交接的 journal 删除。此决定不移除 marker、开放 writer、发布 snapshot 或报告 saved；重启检查只报告 `runtime_activation_unconfirmed`，不接管或恢复。文件回归覆盖幂等、混用拒绝、错误 revision / profile / 摘要、未知字段与关闭准入；未知 / 关闭 owner 和已授权非当前计划另有拒绝回归。完整当前授权成功链、正式身份 / snapshot / owner 交接、完成确认记录、FFI / UI 和崩溃恢复仍待完成，不提升协议成熟度。

后续 Core-only `commit_editor_tailscale_current_save` 已补齐 mock 授权成功链：持久决定后由原 blocking worker 继续持有 session / reload / device 守护，调用方取消或退出不撤销提交；正式 permit 准入预编译身份并完成 registry 交接，再将唯一生产 snapshot 移交共享 reload 激活，开启脚本并准备 route / hijack。确认实际 snapshot / stores 后追加第八条 `runtime_activated`，绑定决定摘要、规范化 profile、目标 revision 和候选摘要，才报告 saved 并清理。正常 / 取消 / drop 回归验证实际 loopback listener、正式存储、脚本、清理和完成记录字段 / 摘要 / 重复键拒绝；重启只读检查显示 `runtime_activated_unconfirmed`，不收养或修复。此项取代前段的成功链 / 完成记录缺口，但提交后的故障注入、实际进程崩溃恢复、已授权 FFI 成功与当前配置原生入口仍未完成或未验证，不增加真实账号、GUI、Linux 特权网络或协议成熟度声明。

当前配置最终提交新增四种决定后失败回归：身份准入前来源变化、runtime 切换后来源变化、完成记录追加前 journal 变化、实际候选监听端口被占用。切换前保留准确旧 snapshot / stores，监听失败走共享激活的旧监听集合恢复；切换后保留新 snapshot / listener / scripts，同配置正式 stores 复用。均不报告 saved，保留 admission、journal、私有身份和原文备份为 cleanup_required；取消 / 清理重试 / shutdown 不回滚或删除，释放原内存 owner 后只读检查报告来源变化 / journal 无效 / 激活未确认，仍不改变产物。此证据补齐上述本地文件 / listener 故障缺口，不覆盖进程突然崩溃、断电、部分 append / sync 或 Linux 特权网络回滚；恢复收养、已授权 FFI 成功和当前配置原生入口仍未完成，不提升真实账号、GUI 或协议成熟度声明。

私有 embedded 通道新增当前配置最终提交 `commit_current_save`，与非当前提交采用相同 owner / task / preview / journal / token / intent 字段，直接委托 Core 原任务，不开放状态根、超时或 activation 标志。十四种请求的契约及实际 C ABI 拒绝回归覆盖未知任务、未知 / 已关闭 owner、必需字段、未知字段及材料隐藏，保持配置和 revision 不变。此项补齐当前提交的 transport，不代表已授权 C ABI 成功、原生入口、真实账号或崩溃恢复验收，协议成熟度不变。

私有保存增加 Unix 隔离子进程的已授权 C ABI 成功回归：通过正式工具路径覆盖使用合成 daemon / CLI，不修改全局环境、不使用真实账号或外部服务；完整命名隧道草稿从来源视图读取、授权、暂存、全部保存阶段到原任务 saved 确认均跨实际 C ABI。错 owner 和相反保存目标被拒绝且 revision 不变，随后原正确请求仍可成功；非当前保存保持活动原文与 revision，当前保存仅推进一代 revision。关闭 owner、停止独立 runtime 和正常 fixture 删除也校验完成。此项补齐前述 mock 已授权 ABI 成功缺口，但不证明模拟 daemon 的数据流量、真实账号、原生 GUI、实际进程崩溃恢复或 Linux 特权网络行为，协议成熟度不变。

原生节点窗口已接通当前配置交互登录与保存，工厂固定原 runtime / revision 的 current 或 inactive 目标，复用原 owner / task 的准备、确认及清理；只读来源仍拒绝提供授权工厂。110 项 Swift 专项覆盖两种面板的模拟成功 / 丢失回复确认、实际 embedded 工厂目标、陈旧 / 只读拒绝及三语言目录；不执行真实账号授权、不证明 GUI / 键盘验收或实际崩溃恢复。此项取代上文当前配置原生入口缺口，但不提升协议成熟度。

独立节点图副本新增 Core / 私有 FFI 准备工厂，复用既有新节点名称分配与完整缓存来源绑定，返回已分配的引用定义、来源快照和保留图对象。回归覆盖大小写名称冲突、条件 include、副本最终计划冻结及直接 / 嵌套 WireGuard 模块候选校验；准备不落盘、不启用 runtime 或复制身份。原生保存层另已通过非当前配置保存与实际校验失败回滚，但编辑窗口的虚拟多文件 / 模块表单投影、活动重载与新身份授权仍待接入及验收，不提升协议成熟度。

保留图的私有编辑投影提供根与生成文件的原文、来源、物理声明数量和 Core 模块上下文，不展开引用、不求值条件、不创建文件。原生表单可读取尚未落盘的副本字段，最终校验仍使用 Core 保留图；不接受客户端模块标志改变普通配置校验。实际菜单入口及保存重试生命周期仍需接通，不作为完整 GUI 或协议成熟度证据。

图副本保存的回滚重绑在确认恢复文件身份、全部新文件移除、完整原配置及缓存来源后刷新草稿绑定，保留副本名、生成路径、模块上下文和字段前置条件。私有 FFI 同一 ID 仅在原保存对象仍保留时从冻结计划返回来源状态；旧绑定、未完成恢复和错误引用拒绝，不重新收养已释放对象。直接 / 嵌套模块及正文等价缓存换代后的候选重试通过回归；不代表身份恢复、活动 runtime 交接或协议成熟度提升。

命名隧道复制的统一 Core / 私有 FFI 入口按来源结构返回内联或保留图草稿，不按错误文案回退。普通声明保持内联，条件 include 和 WireGuard 模块 include 进入图路径，准备后再次核对命名空间绑定；不写文件、激活或复制身份。命名副本图现在允许内联基础声明，保留原正文并复制模块 include 树；普通解除同步仍要求目标含 include，不放宽其准入。内联 / 分文件基础配合直接 / 嵌套模块的完整候选、隔离字段编辑、实际落盘、恢复及草稿重绑有回归，条件不求值。真实请求回归覆盖两种协议的普通 / 条件来源及内联 / 分文件基础的嵌套模块选择；Mac 菜单、图副本联合 Keystore 和新身份授权尚未接入，不提升协议成熟度。

图副本和 Keystore 的联合候选规划复用既有按序修改、行重定位、引用重命名及只读来源规则，将尚未落盘的隧道 / 模块文档与已有文件替换分别保留。在同一候选中检查声明、引用、模块字段并列出共享密钥使用者，只排除准确选中节点的来源行；完整绑定和目标不存在仍需复核，不求值条件、不写文件。合成测试覆盖同文件 / 分文件密钥、条件引用 / 嵌套模块、密钥更新后重命名与副本字段编辑、陈旧绑定、已占用目标及托管密钥拒绝。

联合候选可经明确共享修改确认冻结为现有不可变保存计划，完整原始 / 发布 / 恢复守护覆盖节点、密钥及生成文件；完整回滚后刷新两种来源绑定并保留虚拟路径重试。私有 FFI 预览仅返回共享消费者，旧保存请求可选携带 Keystore 和确认，失败不消耗草稿，成功后同一 ID 固定为计划。该接口不写文件、不授予身份发布或活动运行时接管权限；原生端到端保存验收、实际菜单、新身份授权及真实 TLS / 流量验收仍待完成，不提升成熟度。

私有协议测试请求可通过保留图句柄组合节点 / 隧道及可选 Keystore 草稿，由 Core 构建包含虚拟副本、嵌套模块和缓存元数据的隔离命名空间。测试配置保留来源图，持续核对原始来源、缓存代及生成目标不存在，并沿用运行 revision、物理网络和资源守护；句柄不接受与内联复制来源同时使用，冻结 / 释放后不允许新测试借用。该接口不创建副本文件、不激活运行时、不发布身份或求值条件；授权请求暂不接受图句柄，真实 WireGuard 探测、安装版菜单及授权验收仍待完成，不提升成熟度。

## 上线判断

图副本的 Core 身份登记复用原登记准备 / 写入器，要求相同 publishing token、journal、预览及全部封存替换 / 创建物已发布，备份仍暂存；按冻结图计划摘要和原身份 scope / state guard 同步第四条 identity_prepared 记录，部分发布在准备登记前拒绝。临时登记保持未准入，准备绑定不能访问 state / writer；后续最终保存及身份交接才开放正式绑定。决定前恢复不完整或外来修改保留登记，完整恢复后回滚并清理。版本 2 支持七条非当前保存记录或八条当前启用记录。合成身份 / 会话和文件回归不替代完整 live 授权任务、实际账号或 FFI / GUI 验收，不提升成熟度。

候选运行时准备入口已读取图副本的冻结完整命名空间与原图根，复用普通隔离 snapshot 加载及构建后依赖检查；创建物 / 替换文件须全部封存发布，恢复备份仍暂存。文件会话回归验证冻结对象、缺失回执、暂存 / 部分发布拒绝、完整发布接受及退役后拒绝。尚未执行完整已授权图候选构建，不追加 runtime commit、不解除身份准入，也不代表真实授权或成熟度提升。

图副本提交准备复用普通持久写入器，以版本 2 / 冻结图计划摘要绑定临时登记、候选摘要和原 / 下一运行时版本；前后核对封存创建物与替换文件，会话继续检查候选及恢复备份。重复准备保持同一 intent，运行时版本变化不得改绑。生产候选准备复用原 store / 当前与非当前监听覆盖规则，读取同一图根和冻结命名空间；后检查保留原 store、revision、资源和旧身份交接守护。第六条选择意图可持久写入并进行可逆登记交换，创建物、替换及备份在交换前后复核，交换本身不准入身份。临时文件回归验证未完整发布不改日志、重复交换、六条记录、只读 selection_exchange_unconfirmed 及回滚。完整 live 生产候选构建 / 交换、当前配置最终启用和 FFI / GUI 未验证或未实现，不提升成熟度。

非当前图副本保存复用原最终决定 / 身份准入：新增文件及父目录与替换文件一同同步，完整来源与暂存备份验证后追加第七条 save_only_committed；持久决定禁止回滚，正式身份绑定可准入，不切换活动运行时。既有 saved 清理丢弃私有回执而不恢复配置或删除已登记身份，清理失败可重试；完成交接的登记材料已退役，不重复调用底层提交器。文件回归使用实际冻结副本范围的合成身份，验证缺失创建不产生决定、七条记录、正式绑定准入、活动文件正文不变及禁止回滚；重启只读报告 save_commit_unconfirmed。不证明完整 live 保存成功或活动 snapshot 未变，当前启用、自动恢复及 FFI / GUI 仍待完成或验收。

当前图副本提交复用独占生产快照和 ReloadCurrent 计划；新增文件及父目录与替换文件同步后写第七条启用决定，准入仍关闭，随后由原持久 permit 交接身份，再复用普通 runtime 切换、原 revision / store 所有权检查及第八条完成记录。整套创建 / 替换和暂存备份在准入前、发布前及完成记录前复核；持久决定后 worker 不因调用方取消而回滚。文件回归验证创建缺失不产生决定、决定幂等、准入时序、禁止回滚及七条记录；模拟第八条仅验证重启元数据，不执行 snapshot 切换或实际完成写入器。完整 live 图授权 / 构建 / 启用、缓存代交接和 FFI / GUI 仍未验证或未实现，不提升成熟度。

图创建物检查点保存文件 / 目录身份、权限、长度、mtime 与摘要，不含配置正文；复用原 live owner / 任务和时限绑定版本 2 日志。重启只读检查不收养同正文外来 inode，也不自动恢复。当前和非当前的 Core 最终提交接线已有实现，完整已授权 / FFI / GUI 验收仍未完成。旧替换 journal / checkpoint 格式保持，不提升成熟度。

图副本身份保存预览可封存全部新文件候选为进程内物理回执，复用候选文件 / 目录身份检查并匹配不可变计划；发布验证组合封存创建物与已有文件替换回执，恢复验证要求创建物移除并恢复完整原配置。文件回归覆盖错误正文、缺失 / 重复映射、未完成发布、同正文外来 inode 及完整恢复。该物理接口不写入 / 删除或授予身份 / runtime 权限；持久准备日志需另行绑定检查点。真实账号、完整已授权任务、发布阶段转换与 FFI / GUI 接线未验收或未实现，不提升成熟度。

Core 私有图副本身份保存预览从原已授权任务取得保留图，冻结最终节点及可选 Keystore，按实际选中节检查登录身份范围、interactive-login 和无 auth-key；原 owner / permit / 取消 / 时限及前后来源检查保持。该预览只持有不可变候选，不进入仅支持旧文件替换的身份发布路径；图最终身份准入与激活阶段转换、FFI / 原生接线及完整已授权任务验收未完成，不提升成熟度。

不可变命名隧道图保存对象保留最终完整候选，包括离线远程文档及资源元数据；只读候选 Profile 与冻结文件计划时校验的配置一致，不从可变输入重新拼装。该保留不改变文件发布 / 恢复或身份准入，也不提升协议成熟度。

图副本的内部 Tailscale 授权来源检查现可使用保留图验证未落盘声明，核对已分配节名、配置根、namespace binding 和非模块虚拟来源；节点仍须来自相关可写物理 Proxy 来源，原始来源 / 缓存代 / 目标不存在继续复核。文件回归覆盖正确图、缺失图、外来节 / 节点来源及占用目标。授权传输尚未接受图句柄，图创建物仅支持准备日志和物理诊断，不代表真实登录、身份发布或协议成熟度提升。

私有 FFI 授权请求现接受与草稿测试相同的保留图句柄，直接交给 Core；要求依赖草稿且不能同时指定内联副本来源。现有文件回归覆盖有 / 无 Keystore、未知或已冻结句柄及歧义 / 缺失草稿的请求转换。图最终保存传输、原生授权接线和完整 live task 仍待完成或验收，不提升成熟度。

私有图保存传输新增预览、全部文件准备与发布开始操作。Core 原会话保留创建 / 替换 / 恢复回执后写准备日志和完整检查点，沿用原 owner / permit / 绝对时限及清理所有权，不发布文件或准入身份；准备单次使用，未知结果只能对原任务核对或清理，不重放。合成会话文件回归覆盖组合与原分步准备，后续登记 / runtime / commit 复用已有通道。原生图发布和完整授权仍待验收，不提升成熟度。

当前推荐的最小可靠组合是：Linux + 显式 HTTP/SOCKS5/mixed 入站 + `DIRECT`；需要代理时，选择上表标记为 Stable 且已针对目标服务端完成互操作验证的出站。Beta/Experimental 能力应先针对目标环境做真实互操作、断线重连、并发、长连接和适用的 UDP 压测，再进入无人值守服务器或网关。

证书校验默认开启。`skip-cert-verify` 和 `encrypted-dns-skip-cert-verification` 会显著降低链路安全性，不应作为互操作问题的长期解决方案。
