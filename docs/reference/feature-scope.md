# Spike v1 产品范围

> 状态：Current reference
>
> 最后核验：2026-09-07
>
> 目标：Linux headless Surge runtime

## 一句话定位

**Spike 是面向服务器、容器、CI 和网关的 Linux 无头 Surge 配置运行时；CLI / API 一等，GUI 非目标。**

Surge Profile 是策略配置来源，Spike 负责在 Linux 上校验、解释并运行其可支持的子集。产品追求“同一份配置的有效行为可预测”，不追求复制 Surge 的桌面界面、商业体系或所有平台能力。

## 目标用户与任务

| 用户场景 | v1 要完成的任务 |
|----------|-----------------|
| Linux 服务器 | 前台运行并交给 systemd/Kubernetes 管理；安全 reload、观察和控制 |
| 容器 / sidecar | 只读挂载 Profile，以非 root 运行显式代理；需要 TUN 时显式授予最小 capability |
| CI | 校验配置、识别不会生效的能力，并通过稳定退出码/JSON 阻断错误发布 |
| Linux 网关 | 通过 TUN 或 tproxy 接管 TCP/UDP/DNS，沿用同一规则和出站引擎，并可靠回滚路由 |
| Surge 配置维护者 | 尽可能复用 `.conf`、ruleset 和 policy provider，不靠 GUI 完成运行时操作 |

## 产品合同

| 维度 | 决策 |
|------|------|
| 第一平台 | Linux x86_64 / aarch64；功能验收与发布物均以 Linux 为准 |
| 一等界面 | 前台 CLI + 自动化友好的控制 API；本地 Unix socket 和 loopback HTTP 是 v1 目标形态，远程访问通过可信反向代理提供认证 TLS |
| 主配置 | Surge `.conf`；Spike 原生参数只承载进程、权限、目录、资源限制等运维设置 |
| 进程模型 | 前台单进程，由 systemd、容器 runtime 或其他 supervisor 管理；不内置桌面常驻壳 |
| 兼容原则 | 解析、部分生效、仅解析和不支持必须可区分；不允许用“解析成功”暗示可运行 |
| 交付形态 | Linux 单二进制、最小容器镜像、systemd unit、校验和和可追溯构建元数据 |
| 其他平台 | 源码可编译属于 best effort；不承诺 TUN、进程规则、系统代理或发布物对等 |

## v1 范围

| 能力域 | v1 结果 | 当前状态 |
|--------|---------|----------|
| Profile 校验 | 逐项报告有效/降级/仅解析/不支持；提供 CI strict 模式与脱敏 effective config | 逐项 `check --compat`、CI strict 与 `spike effective` 已有 |
| 显式代理 | HTTP、SOCKS5、mixed TCP 和 SOCKS5 UDP 有明确认证、限额、超时与关闭语义；可声明独立 raw TCP 端口转发 | 共享认证、限额/超时、关闭语义已有；明文 HTTP 同一客户端连接可顺序处理多个自带 framing 的请求并逐次路由/记账，无法安全判断响应边界时关闭；HTTP/1.1 Upgrade 在验证双方 control header 与协议选择后进入有界生命周期的 raw relay；HTTP/SOCKS5 TCP 与 Shadowsocks/Trojan UDP 已进入固定参考服务回归；`[Port Forwarding]` 支持固定 policy 或普通规则、双栈目标、连接审计与 startup-only reload 提示 |
| 规则与 group | 核心规则、ruleset/provider、select/url-test/fallback/load-balance/smart/subnet 行为可测试、可解释 | provider/ruleset 已支持带抖动、退避和事务切换的后台刷新；smart 具备固定周期稀疏测速、真实流量评分、站点亲和、跨重启状态与运行时报告；subnet/ssid 在 Linux 使用默认路由/interface 类型和可注入的 Wi-Fi/蜂窝元数据 |
| DNS | UDP、持久 TCP、DoH、DoH3、DoT、DoQ、Host/fake-IP 与 TUN/TPROXY DNS 路径可观察；缓存可控制 | 运行实例可查询安全的解析链并清空 cache/fake-IP；`[Host]` IP mapping 支持有序 wildcard、多地址及有界 alias，`server:` 支持 plain/加密/系统 resolver endpoint、多上游竞速和最长父域后缀，DOMAIN-SET/RULE-SET 可把 inline/本地/远程 domain rule 原子绑定到同样的 Host action；正响应按记录集最小 TTL 缓存，过期值立即返回并 single-flight 后台刷新，失败保留旧值且有指标；fake-IP 分配与反查在同一实例的并存 generation 间共享，热切 Profile 保留现有租约并事务交接状态投影；lease 原子写入 XDG state，在租期内跨 reload/restart 恢复，损坏状态安全丢弃；flush 同步删除映射但持久保留匿名地址预留到旧租期结束，详见 [Fake-IP 租约合同](control-api.md#fake-ip-leases-and-dns-flush)；同名查询 singleflight、tier 内上游竞速、A/AAAA 并行和专用 DNS 连接池已有；plain TCP、DoQ、DoH3 有固定参考服务 CI；专用 DNS endpoint 可按规则/策略出站且失败不降级到普通 UDP/system；`hijack-dns` 提供有界 UDP/TCP listener，截获匹配的双栈 TUN/TPROXY DNS 目的地址，并原样转发非 A/AAAA 的 IN 查询及完整响应 sections |
| 出站协议 | `DIRECT` 与基础代理协议有参考服务端 CI；高级协议按证据标记 Beta/Experimental | HTTP(S)/SOCKS5(-TLS)、Shadowsocks、simple-obfs、Trojan、Snell v1-v6、h2-connect、Trust Tunnel、MASQUE、VMess、Hysteria2、TUIC v4/v5、AnyTLS、SSH、WireGuard、Tailscale 与 External 已有固定参考实现或独立互操作覆盖；完成 endurance 的主路径按矩阵标记 Beta，新增组合不会因仅有单元测试而自动提升成熟度 |
| CLI / API | status、reload、group、connection、DNS、provider、日志、指标、readiness、doctor 都可自动化；文本和 JSON 稳定 | 统一认证 API client、reload preview、异步 group test、手工且有界的 download/upload throughput task、provider list/refresh、连接与 DNS 控制、规则解释、日志/事件 SSE、Prometheus/JSON metrics、Linux `doctor`、只读 `capture-plan` 与同 API 的内嵌 thin dashboard 已有 |
| HTTP 内容捕获 | 显式启用、严格限额、临时存储，并通过同一认证边界查看 | 显式 HTTP 与 MITM 后的 HTTP/1.1、HTTP/2 请求/响应头和有界正文已接入；摘要与流式磁盘正文分层，支持时间/尺寸/数量限制、内存与磁盘过滤器、临时 MITM 主机覆写及 rule `always-capture=<session-name>`，重启清理且不恢复捕获开关；WebSocket frame 尚未接入 |
| 可靠性 | snapshot 事务 reload、reload 变更预览、需重启项提示、SIGTERM、连接排空、资源上限与失败保留旧状态 | snapshot/profile/provider 事务切换、无副作用 preview、可复用 data/MTProto/port-forward listener 热迁移、log filter 原子更新、control/TLS/auth/dashboard 仍报 `restart_required`、宿主托管 TUN 的截获计划变化报 `restart_required` 并由 App 自动重启增强模式、provider 失败退避、SIGINT/SIGTERM 正常退出、数据连接排空、显式代理资源边界与手动 group 选择持久化已有；命名故障矩阵覆盖 reload/provider/DNS/session pool 与特权 capture crash recovery |
| 可观测性 | 结构化日志、readiness、Prometheus、连接/字节/错误/延迟指标 | text/JSON 日志、数据面关联字段、连接表、认证一致的运行时 readiness、低基数 Prometheus/JSON 运行指标、固定清单的有界 session/pool 容量与生命周期计数、provider 刷新计数、连接字节与固定桶延迟分布已有 |
| 容器 / 服务 | 非 root proxy 模式、只读配置、XDG 状态、systemd 和可复现 Linux 发布 | digest-pinned 镜像与 hardened systemd unit 均默认非 root；tag workflow 原生构建静态 x86_64/aarch64 archive，并在完整校验后一起发布 SHA-256、版本元数据与 release notes |
| Linux capture | 双栈 TUN、双栈 TPROXY TCP/UDP/DNS、事务路由与环路防护 | TUN 与 route/scope 可 dry-run；命名双栈 TUN、IPv4/IPv6 TCP/UDP/DNS、A/AAAA fake-IP、分族 fragment 重组、双栈 echo、分族 policy route、UID loop exclusion 和 crash journal 已有；manual 与 managed TPROXY 均保留两族 TCP/UDP 原目标、source 和 IPv6 scope，managed `inet` nft table 与分族 rule/route 支持原子 reload、rollback 和 recovery |
| Linux gateway | nftables TPROXY、原始目标、LAN allowlist、转发检查与可回滚生命周期 | TUN/TPROXY interface/CIDR admission、源客户端元数据、forwarding gate 和有界拒绝日志已有；三 namespace 特权 E2E 覆盖转发客户端与完整生命周期 |

详细的当前事实以 [Surge 配置兼容性](surge-compatibility.md) 和 [协议成熟度](protocol-maturity.md) 为准。

协议兼容边界以 Surge 官方 policy 配置面为准。VMess/Trojan 的 gRPC、mKCP 与非 Surge QUIC transport 不作为 Surge 兼容缺口；Surge 已加入 h2-connect CONNECT-UDP、MASQUE 和 TrustTunnel HTTP/3，因此这些能力按协议成熟度矩阵逐步实现。HTTP(S)、SSH 与 Trust Tunnel UDP relay 仍不在 Surge 的 UDP 配置面。只有当 Spike 自身另立扩展目标，或 Surge 官方配置面继续新增对应能力时，才进入实现 backlog。

## 明确不做

- Windows/macOS 桌面 GUI、系统托盘、菜单栏和“一键系统代理”产品化
- iOS/Android/tvOS App 或平台网络扩展
- 为非 Linux 平台补齐 TUN、网关和进程规则对等能力
- Surge 账号、授权、商店、云同步或官方客户端的像素级克隆
- 面向匿名公网开放的托管代理服务或订阅转换网站
- 把 Dashboard 当作独立前端产品；若未来提供，只是 API 的薄客户端

MITM、URL/Header/Body Rewrite、Map Local、完整 JavaScript、Managed Profile、完整 Module、Tailscale、External runtime 和高级 subnet group 不阻塞 v1。Tailscale 与 External 已作为 Beta 扩展实现，但都不会因此扩大 v1 的稳定性承诺。其余能力只有在核心无头运行时稳定且需求被确认后才重新排期。

## 产品原则

1. **运行事实优先。** 对客文档、`check --compat` 和运行时必须来自同一能力口径；无法证明互操作的协议不能标记 Stable。
2. **安全默认。** 默认绑定 loopback、控制面默认关闭、证书校验默认开启、远程资源受 SSRF/HTTPS/大小/缓存边界约束。
3. **可恢复变更。** Profile、provider、listener、route 和 nftables 变更先验证再切换；失败保留旧状态，并只回滚 Spike 自己创建的资源。
4. **适合 supervisor。** 正确响应 Linux 信号，前台输出结构化状态，健康检查和退出码可用于 systemd/Kubernetes/CI。
5. **资源有界。** 连接、队列、缓存、provider、规则索引和标签基数都必须有默认上限和可观测拒绝路径。
6. **兼容而不伪装。** 不支持的 Surge 语义应明确暴露，不做静默 no-op，也不为追求表面兼容引入平台伪实现。

## v1 发布门槛

当前 v1 工程门槛必须同时满足：

- 当前 reference 中声明的能力均有与其成熟度相匹配的实现和测试证据，未完成能力保持显式 partial、parse-only 或 unsupported。
- Linux x86_64/aarch64 的二进制、镜像和 systemd 路径可从干净环境复现并验证。
- 服务器/容器显式代理和 Linux IPv4 TUN/tproxy 网关的真实 TCP、UDP、DNS、reload、shutdown、restart 和 rollback 路径通过特权 network namespace 自动化验证。
- 核心 Profile 能力的降级在运行前可见；未知或仅解析能力可由 CI strict 模式阻断。
- 远程协议成熟度只随固定参考服务端互操作、错误路径和耐久测试升级；耐久测试由发布门槛之外的 Protocol confidence 阶段独立执行。
- 控制面可在 UDS/loopback 安全运行；远程访问通过可信反向代理提供认证 TLS，v1 不要求内建 TLS listener。

已发布版本及其用户可见变化记录在根目录 `CHANGELOG.md`。后续 RC/Stable
仍按独立发布决策推进；Experimental 协议的耐久测试不能替代 v1 核心路径的
发布资格验证。

## 已冻结的设计问题

`#!REQUIREMENT` 和 `//!REQUIREMENT` 当前只解析/保留，不做运行时求值。该设计在明确版本模型、变量来源、未知条件和安全回退语义前保持冻结；v1 其他工作不得顺带改变它。完整约束见 [Decision 002](../decisions/002-requirement-evaluation.md)。`#!MACOS-ONLY`、`#!IOS-ONLY` 和 `#!TVOS-ONLY` 按当前平台求值，见 [Decision 006](../decisions/006-platform-only-markers.md)。

## 需求变更规则

新增功能只有在直接改善服务器、容器、CI 或 Linux 网关的核心任务时，才可进入 v1。若新增项会扩大平台、GUI、HTTP 调试套件或协议生态范围，应进入 v1 后评估，并先说明它替换了哪个既有优先级，而不是无条件扩张范围。
