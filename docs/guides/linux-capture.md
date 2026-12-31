# Linux capture plan

`spike capture-plan` 把 Profile 中已有的 TUN、route 和 gateway General 设置编译成稳定、可校验的 Linux 计划。它是只读的：不会打开 `/dev/net/tun`，不会创建设备，也不会修改 route、rule、nftables、capability 或 sysctl。

> **安全默认：** 未传 `--gateway-interface` 时，TUN/TPROXY 透明 capture 只接纳本机来源，不向任何物理接口开放 forwarded client。Spike 永不修改 forwarding 或 reverse-path filtering sysctl；显式开放 gateway interface 后，启动和 reload 会按允许的地址族要求 `net.ipv4.ip_forward=1` 和/或 `net.ipv6.conf.all.forwarding=1`。IPv4 TUN Gateway 还要求 `net.ipv4.conf.all.rp_filter` 与现有 TUN interface、或新建 TUN 继承的 `default` 值不是 strict (`1`)。该边界不替代宿主的 FORWARD firewall。

```bash
# 面向人的规范化计划。
spike capture-plan -f /config/profile.conf

# schema v1 JSON；无效计划退出 1，并在 issues 中说明原因。
spike capture-plan -f /config/profile.conf --json

# 同时检查计划和目标 Linux 主机的 TUN/gateway 前置条件。
spike doctor -f /config/profile.conf --gateway --json
```

命令按正常 Profile 加载路径展开本地和远程 `#!include`，因此同样遵守 XDG cache、HTTPS、SSRF、大小和 stale-cache 边界。`#!REQUIREMENT` 与 `//!REQUIREMENT` 仍只被保留、不求值；platform-only marker 与运行时一致，Linux 上三种标记的行都会被跳过。capture compiler 不引入新的条件执行语义。

在 OpenWrt 上，`spike-apply doctor` 优先使用已应用快照。首次启动尚未生成快照时，协调器会核对启动代次、可执行文件、进程参数和生效配置的 SHA-256 摘要。仅使用该进程的监听参数和启动认证环境变量，诊断报告不包含凭据。任何一项核对失败都会停止诊断，避免使用未生效的 UCI 设置。服务停止时才按已保存的设置生成诊断候选。

## 开放 gateway client

### macOS / Windows 托管 TUN（IPv4 P1）

两平台的宿主通过已有 `spike_runtime_request` 调用 `{"command":"set_gateway","enabled":true}`
开启网关，`enabled:false` 关闭；不重启 Core，也不新增 FFI 函数。开关要求托管 TUN 已挂载
（macOS `attach_helper_tun` / Windows `attach_packet_pipe`），网关接口只能取该挂载计划的
`physical_interface`，请求不能自行传接口或 CIDR。卸载 TUN 或开启校验失败都会关闭网关准入。
关闭使用即时准入门，不依赖磁盘上的 Profile 是否仍有效。重新挂载后默认仍为关闭。
物理出口变化时也会先关闭准入；宿主完成新接口的转发设置后，应再次请求开启以重新校验。

宿主特权组件负责开启系统转发以及准备客户端路由、DNS 和防火墙。Core **只读**检查：macOS
要求 `net.inet.ip.forwarding=1`，拒绝 `lo0` / `utun*` 作为网关接口；Windows 使用
`GetIpInterfaceEntry` 检查物理接口与托管 TUN 接口两侧 IPv4 `ForwardingEnabled`。
任一未开时请求返回具体开关/接口的错误；Core 不写 sysctl 或接口转发状态。两平台没有 Linux
`rp_filter`，不执行该检查；Linux 原有 IPv4/IPv6 forwarding 与 rp_filter 检查保持不变。

这一版只接纳转发的 **IPv4** 客户端，不检查或要求 IPv6 转发；转发 IPv6 以
`ipv6-forwarding-not-supported` 拒绝，本机 IPv6 不受影响。macOS 开启 IPv6 forwarding
可能影响 RA 和本机 IPv6 默认路由，因此本版不要求宿主开启它。
`gateway-restricted-to-lan` 沿用下面列出的既有 LAN CIDR 集合，**不是当前接口子网**；
`false` 沿用 unrestricted 来源策略，但 IPv6 转发仍不准入。策略 CIDR 中保留 IPv6 网段不代表
两平台已开放 IPv6 网关。

成功开关直接返回 gateway 对象；`status.gateway` 返回相同结构：`forwarding_enabled`、
`interfaces`、`restricted_to_lan`、`client_restriction`（disabled/lan/explicit/unrestricted）、
`client_cidrs`，新增 `ipv6_forwarding_enabled`（两平台固定 false）和可选 `last_error`。
`last_error` 记录本进程最近一次失败原因，成功开关清除；即使没有挂载 TUN，失败后也可从该字段
读取原因。关闭时 interfaces/client_cidrs 为空、client_restriction=disabled；未挂载且尚无失败
时 gateway 仍可为 null。事件为 `gateway.changed` 和 `gateway.change-failed`。

桌面端运行中挂载 TUN 后，`gateway.capture_ipv6_enabled` 反映已挂载设备是否捕获 IPv6。
仅修改 Profile 而尚未重新挂载时，仍报告原设备的能力。卸载成功后不再报告该设备的捕获能力。
此字段独立于网关的 IPv4 客户端准入。

MAC 仅查询网关物理接口上的现有同二层 IPv4 邻居：macOS 读取 sysctl ARP 表，过滤接口、
到期/拒绝标志和不完整地址；Windows 读取 `GetIpNetTable2`，接受 Probe/Delay/Stale/Reachable/Permanent 且
非 IsUnreachable 的记录。未知、歧义、失效条目保持未知，不主动 ARP 或发网络请求。
IPv6 邻居解析本版不支持。本机来源永远没有 MAC。现有 100ms/4 worker、4096 项有界缓存、
正/负 30/2 秒 TTL 与网络变化清空不变。宿主 helper/服务和真实转发尚需分别集成验收。

### Linux CLI

运行时 `/spike/status` 的 `gateway.capture_ipv6_enabled` 表示实际 TUN 设备或 TPROXY
监听器是否启用了 IPv6。即使 `gateway.ipv6_forwarding_enabled` 为 true，准入网段也可能
包含当前未捕获的地址族。重定向 IPv6 DNS 时应同时确认两项为 true，并按接口和客户端网段
限制来源。旧版 Core 或静态计划省略捕获能力字段，不能据此确认 IPv6 捕获已开启。

TUN auto-route 与 TPROXY 使用同一组 Spike 原生 CLI 边界：

| 参数/配置 | 默认 | 行为 |
|-----------|------|------|
| `--gateway-interface IFACE` | 无 | 可重复或逗号分隔；只有列出的、当前 namespace 中存在且有 IP address 的非-loopback interface 才能把 forwarded client 送入 Spike |
| `--gateway-client-cidr CIDR` | 无 | 可重复或逗号分隔；要求至少一个 interface，并覆盖 Profile 的默认来源集合；bare IPv4/IPv6 分别规范化为 `/32`、`/128`，host bits 被清零 |
| `gateway-restricted-to-lan` | `true` | 仅在已有 interface、但没有显式 CIDR 时生效；`true` 使用 LAN 集合，`false` 使用 `0.0.0.0/0` |

默认 LAN 集合是 RFC 1918、CGNAT、IPv4 link-local，以及 IPv6 ULA/link-local。即使 Profile 设置 `gateway-restricted-to-lan=false`，没有 `--gateway-interface` 仍保持 local-only；`--gateway-client-cidr` 也不能单独开启 forwarding。

```bash
# TUN：interface admission 依赖 Spike 托管的 iif/source policy rules。
spike run -f /config/profile.conf \
  --tun --tun-auto-route \
  --gateway-interface eth0 \
  --gateway-client-cidr 192.168.50.0/24

# TPROXY：dry-run 和 runtime 必须使用相同的 gateway 参数。
spike tproxy-plan -f /config/profile.conf \
  --gateway-interface eth0 \
  --gateway-client-cidr 192.168.50.0/24 --json

spike run -f /config/profile.conf \
  --tproxy-port 6154 --tproxy-mode managed \
  --gateway-interface eth0 \
  --gateway-client-cidr 192.168.50.0/24
```

TUN 的 `--gateway-interface` 必须与 `--tun-auto-route` 同时使用，因为没有托管 ingress policy rule 时 Spike 无法可靠证明原始 interface；TPROXY manual 模式则要求外部 owner 完整应用 `tproxy-plan` 输出的 interface/source guards。CLI interface/CIDR 在进程生命周期内固定；Profile reload 可改变 `gateway-restricted-to-lan`，会先重新校验 forwarding/interface，再事务更新 route 或 managed nft plan，失败时不切换 runtime snapshot。

内核 plan 与运行时各有一层 admission：

- TUN policy rule 只为本机 `iif lo`，以及每个获准 `iif` × source CIDR 建立 capture scope；没有匹配的包不会进入 Spike 的 TUN table。
- TPROXY prerouting 先跳过 host-local/safe destination，再对非 allowlist interface/source 做每秒 10 条的 rate-limited kernel log，并无条件退出 Spike capture chain；日志限速不会让拒绝包落入 transparent listener。
- 数据面仍按地址族验证原始 source；启动前已知的 TUN host address 与现有 interface address 视为本机来源，被错误的外部 rule 投递进来的其他 client 会被丢弃，并产生带 `source`、`destination`、`capture`、拒绝原因和被抑制计数的有界结构化 warning。
- 获准 flow 的原始 source 写入 router `SRC-IP` 元数据和 connection `peer`；TCP debug 日志另记录 `client_scope=local|forwarded`。控制 API `/status` 与 `spike status --json` 暴露当前 effective gateway interface、restriction mode 和 CIDR，但不泄露凭据。

这里的 allowlist 限定“哪些流量可进入 Spike transparent gateway”，不是通用主机防火墙。未匹配 TUN rule 或从 TPROXY chain return 的包仍由后续 Linux routing/firewall 决定；若部署要求禁止直接转发，管理员必须同时配置默认拒绝的 FORWARD policy。Spike 只读取允许来源实际覆盖的地址族对应 forwarding sysctl，并在值不为 `1` 时拒绝启动/reload；IPv4 TUN Gateway 另读取 effective `rp_filter`，strict 模式会因可能丢弃非对称 reply 而拒绝启动。Spike 不会代替管理员改变这些 sysctl。

## TUN 设备生命周期

Linux 上可显式要求 runtime 创建或复用一个命名 TUN：

```bash
# 使用 spike0、MTU 1500、198.18.0.1/15。
spike run -f /config/profile.conf --tun

# Spike 原生运维参数；它们不是 Surge General key。
spike run -f /config/profile.conf --tun \
  --tun-name spike0 \
  --tun-mtu 1500 \
  --tun-address 198.18.0.1/15 \
  --tun-ipv6-address fd00:6152::1/64
```

`--tun-name`、`--tun-mtu`、`--tun-address` 和 `--tun-ipv6-address` 只有与 `--tun` 同时出现才有效。接口名限 1–15 个 ASCII 字母、数字、点、下划线或横线；MTU 范围为 576–65535；地址必须是带 prefix 的 unicast host address。Profile 的 `ipv6-vif=disabled|off` 不配置 IPv6；`auto` 只在当前 namespace 已有非 loopback global IPv6 address 和 default route 时使用 `fd00:6152::1/64`；`always` 总是配置该地址。显式 `--tun-ipv6-address` 覆盖该模式判定。

Spike 直接打开 `/dev/net/tun` 并使用 Linux ioctl 配置设备；配置 IPv6 address 时额外调用 `iproute2`：

- 接口不存在时，Spike 原子创建 non-persistent TUN，依次设置 MTU、IPv4/可选 IPv6 address 和 `UP`。配置失败、正常 shutdown 或进程退出都会关闭 queue FD；kernel 随即删除该接口及其隐式 address routes。
- 同名 persistent TUN 已存在时，Spike 只在它已是 `UP`、MTU 和所需 IPv4/IPv6 address 完全匹配时 attach；不会修改外部管理的接口。runtime 退出后该接口仍保留。
- 同名接口无法 attach、现有配置不匹配、缺少 `/dev/net/tun` 读写权限或当前 network namespace 中缺少有效 `CAP_NET_ADMIN` 时，启动明确失败。

设备 queue 会保持到 runtime shutdown，并读取已由 kernel 路由到其中的 IPv4/IPv6 packet。TCP、UDP、fake A/AAAA 与 DNS hijack 共用现有 policy engine、session/backpressure 和 gateway admission；fake-IP state v2 同时持久化两族 lease，并兼容读取 v1 IPv4 状态。两族入站 fragment 都在进入 transport/router 前按源、目标、标识有界重组：最多同时保留 256 个不完整 datagram 和 4 MiB payload，30 秒超时，拒绝重叠、冲突头、异常长度、嵌套 fragment header 和过深的 IPv6 extension chain；atomic IPv6 fragment 会先规范化。默认 `icmp-forwarding=true` 使用独立 IPv4/IPv6 datagram ping socket 直连转发 echo，不经过 proxy policy；关闭时在入口确定性丢弃。非 root runtime 的 GID 必须包含在该 namespace 的 `net.ipv4.ping_group_range`，否则启动明确失败。REJECT UDP flow 会生成对应地址族的 administratively prohibited，且不重新进入 ICMP echo forwarder。单独使用 `--tun` 仍只提供数据面端点，不会自动接管默认流量；只有下面单独说明的 `--tun-auto-route` 会修改 route/rule。CI 把真实设备、TCP/UDP/DNS/ICMP 数据面和路由生命周期测试标为 ignored，并只在固定 Ubuntu 24.04 runner 的 disposable Linux network namespace 中以特权运行。该 job 连续执行三轮 TUN、managed/manual TPROXY 与 gateway endurance，每轮验证 reload、SIGTERM/SIGKILL recovery、连接/队列边界、capture interface/进程零残留；双 namespace E2E 使用非 Spike UID 验证双栈 echo、关闭语义和 ICMPv6 unreachable，普通单元/CLI 测试不要求 root。独立 release qualification 使用同一组 case 持续 3604 秒，完成 284 轮且无失败、无 case 结束后的残留 Spike 进程。

## 托管双栈路由生命周期

`--tun-auto-route` 是 Spike 原生、显式 opt-in 的运维开关，不是 Surge General key：

```bash
# 使用 table 20260，从 policy-rule priority 10000 开始。
spike run -f /config/profile.conf --tun --tun-auto-route

# 多实例或与宿主规则避让时显式分配不冲突的 table/priority 区间。
spike run -f /config/profile.conf --tun --tun-auto-route \
  --tun-route-table 20261 \
  --tun-route-priority 11000
```

这三个 route 参数都要求同时使用 `--tun`；table 必须是非零且不能是 Linux `default/main/local` 表，起始 priority 必须落在 1–32765，并为每个地址族的一条 UID exclusion，以及每个 local/gateway scope 的全部 include/exclude 和 default rule 留出连续空间。IPv4/IPv6 policy rule priority 属于分离的 kernel 空间，因此同一族内连续、两族可使用相同数值。总 rule 数上限为 1024；每个地址族各自按 interface × 同族 CIDR 建立 scope，笛卡尔积过大或 priority 区间越过 32765 会在修改内核前失败。IPv6 只有在 TUN 设备实际配置 IPv6 address 时安装。实现要求系统安装 `iproute2`；官方容器镜像已包含固定版本的 `ip`。

应用后的内核对象是：

- 每个已启用地址族在专用 table 中一条 `default dev <TUN>` route；
- 每个已启用地址族在起始 priority 上一条 `uidrange <euid>-<euid> lookup main` rule；
- 本机 scope（`iif lo`）中，每个 `tun-included-routes` prefix 一条查专用 table 的 rule，每个 `tun-excluded-routes` / `bypass-tun` prefix 一条查 `main` table 的 rule，最后一条 default 查专用 table；
- 每个获准 gateway interface × source CIDR 重复同一组最长前缀规则，并同时带 `iif` 与 `from` selector；显式 `0.0.0.0/0` 会省略冗余的 `from` selector。

UID rule 占用 `--tun-route-priority` 指定的第一项，具体 prefix 从下一项开始按最长前缀优先分配连续 priority，因此更精确的 include 可以覆盖较宽的 exclude，反之亦然。所有对象使用数值 route protocol `242` 作为 Spike owner tag；启动或 reload 前，目标 table 不得含非当前 journal 所有的 route，目标 priority 也不得被外部 rule 占用。冲突会在修改现有 plan 前明确失败，提示选择其他 table/priority。

Spike 在 `state/linux-routes/` 下按 Profile、network namespace inode 和有效 UID 保存私有 `0600` 原子 journal，并持有同身份的非阻塞进程锁；第二个活跃实例不能把第一个实例的状态误判成 crash。首次应用中途失败会删除已经创建的对象；reload 先 journal 化新旧对象的并集，只有新 plan 完整应用后才切换 runtime snapshot，失败会恢复旧 route plan 和旧 revision。SIGINT/SIGTERM 会在关闭 TUN 前回滚当前 plan；SIGKILL/进程 crash 会由内核释放锁但无法执行清理，同一 Profile 在同一 network namespace 中的下次启动会先按 journal 精确删除残留再幂等重建。若任何清理失败，journal 会保留用于后续恢复。

supervisor 不准备立即重启实例时，可在主进程退出后使用同一有效 UID、network namespace、Profile 路径和 state root 显式恢复：

```bash
spike --state-dir /var/lib/spike capture-recover \
  --file /etc/spike/profile.conf --json
```

该命令同时检查 TUN route 和 managed TPROXY journal，只删除完整通过 owner 校验的对象。运行中的实例仍持有 journal lock，此时命令会明确失败且不改变主机状态。没有 journal 时返回成功的幂等 `not_found`；删除失败时保留 journal 并返回非零。它不会扫描未知 route/rule/nft table，也不会修改 sysctl。

删除操作同时要求 journal 中的完整对象身份与 owner protocol 匹配；Spike 不 flush table、不按宽泛 priority 删除，也不会删除预检发现的外部对象。真实 reload、失败回滚、SIGKILL 恢复、第二次启动和外部 route/rule 保留都在隔离 network namespace CI 中验证。

### 有效 UID 环路排除

Linux policy routing 的 `uidrange` selector 在任何 capture prefix/default rule 之前，把 Spike 当前有效 UID 拥有的 IPv4/IPv6 socket 送回 `main` table。这个边界由 kernel 在路由决策时统一执行，因此覆盖 DIRECT、HTTP/SOCKS/Shadowsocks/Trojan 等代理端点、QUIC 协议、plain/encrypted DNS、provider/ruleset、remote include、GeoIP 下载和 group probe，不依赖每种协议单独记得设置 socket mark。

三 namespace 特权 CI 在默认双栈 capture 已生效后，强制重新下载 policy provider，并从独立 gateway client 发送 IPv4/IPv6 TCP、UDP 与被劫持 DNS；这些路径必须通过 Spike namespace 和 veth peer 完成，并在 reload、SIGTERM 与第二次启动后重复验证。最终双栈 UID rule、route table、journal、veth 与所有 namespace 一起回滚。该测试若移除 UID rule，会因为 provider、DNS 或代理出站重新进入 TUN 而超时。

这个方案的有意边界是“UID”，不是单个 PID：同一 network namespace 内，所有共享 Spike 有效 UID 的本地进程都会绕过 IPv4/IPv6 capture。systemd 应保留专用 `spike` 用户；容器应优先一容器一进程。若以 root 运行，namespace 内所有 UID 0 socket 都会绕过；这对单进程容器通常符合预期，但不适合与其他 root workload 混跑。不同 UID 的本机应用由分族的 `iif lo` scope 捕获；没有 socket UID 的转发流量还必须匹配显式 gateway interface 与同族 source CIDR。双栈 admission 已进入 route/nft/runtime plan，并由独立 forwarded-client namespace 覆盖两族数据路径。

## TPROXY 透明入站

TPROXY 使用独立的 Linux IPv4/IPv6 transparent TCP/UDP listener，不创建 TUN。它与 `--tun` 互斥，并复用相同的 capture route key、DNS/router/group/outbound、连接限额和 reload snapshot。`ipv6-vif=off` 只绑定 IPv4；`auto` 或 `always` 同时绑定 `IPV6_V6ONLY` listener 并生成双栈 kernel plan。

先审计计划，不修改内核：

```bash
# 面向人的 owner、listener、route、nft apply/rollback 步骤和完整脚本。
spike tproxy-plan -f /config/profile.conf --port 6154

# schema v2 JSON，包含 nft family、两族 prefix 和分族 route/rule，适合外部控制器。
spike tproxy-plan -f /config/profile.conf --port 6154 --json
```

计划默认使用 mark `0x0053504b`、local route table `20261`、policy-rule priority `10000` 和 listener port `6154`。`--mark`、`--route-table`、`--rule-priority`、`--port` 与 `--uid` 只改变 dry-run；runtime 对应参数是 `--tproxy-mark`、`--tproxy-route-table`、`--tproxy-rule-priority` 和 `--tproxy-port`。

### Manual 模式（默认）

```bash
spike run -f /config/profile.conf --tproxy-port 6154
```

Spike 只验证计划并绑定 transparent TCP/UDP socket；不会创建、更新或删除 nftables、route、rule。管理员或编排器应先根据 `tproxy-plan` 校验并应用相同参数的 transaction，再启动/放行 listener；停止 Spike 不会撤销外部状态。Profile reload 会切换规则/outbound snapshot，但 manual kernel plan 不会被 Spike 改写，capture prefix 变化必须由外部 owner 同步。

这使现有 nftables 管理器保持唯一写入者，也是 `--tproxy-port` 的安全默认值。不要同时手工应用计划又启用 managed 模式。

### Managed 模式

```bash
spike run -f /config/profile.conf \
  --tproxy-port 6154 \
  --tproxy-mode managed \
  --tproxy-dns-redirect-port 5353
```

managed 模式在 listener 成功绑定后，按以下顺序应用 owner-scoped 状态：

1. 专用 route table 中的 IPv4 `local 0.0.0.0/0 dev lo proto 242`，启用 IPv6 时再加 `local ::/0 dev lo proto 242`；
2. 每个启用地址族各一条完整 mask 的 `fwmark` rule，查同一 local table，protocol 同为 `242`；
3. IPv4-only 使用私有 `table ip spike_<owner>`；双栈使用私有 `table inet spike_<owner>`。table comment 是完整 owner，每条 rule 也带 owner comment；
4. 配置 `--tproxy-dns-redirect-port` 时，同一 owner table 在通用 capture 前将获准的转发 TCP/UDP 53 直接 TPROXY 到具备透明 socket 选项的专用 DNS listener；本机非 Spike UID 的查询仍由 output NAT chain redirect，避免依赖 policy route 把 DNS 回送到 loopback 后再次经过 prerouting。两条路径共享同一个 listener，但不会叠加两个 prerouting base chain。

启动前会要求目标 nft table 不存在、route table 没有外部 route、目标 priority 未被占用，且更早的 policy rule 没有抢先匹配同一 mark。nft 脚本先用 `nft --check` 验证，再作为单个 transaction 应用。Profile reload 只在 owner/table/mark/route 身份不变时，以“删除旧 table + 创建新 table”的一个原子 nft batch 更新 capture prefix；失败保留旧 snapshot 和旧 table。

Spike 在 `state/linux-tproxy/` 下按 Profile、network namespace inode 和有效 UID 保存私有 `0600` journal，并持有非阻塞锁。SIGINT/SIGTERM 先删除 owner comment 完全匹配的 nft table，再删除精确 rule 和 route，之后才关闭 transparent listeners。SIGKILL 无法执行回滚；同一 Profile/state/namespace 的下次启动会先按 journal 验证 owner、清理残留，再重建。Spike 不 flush nft family/table、主路由表或宽泛 priority；owner 不匹配时拒绝删除并保留 journal。

需要在下一次启动前解除异常退出造成的 capture 窗口时，使用上文的 `capture-recover`。必须保持与原实例相同的 Profile 路径、state root、有效 UID 和 network namespace；这也是 procd/systemd hook 不应切换用户或 namespace 的原因。

### 原始目标与环路边界

- TCP 从 accepted socket 的 `local_addr` 取得原目的地址/port；UDP 分别开启 `IP_RECVORIGDSTADDR` / `IPV6_RECVORIGDSTADDR`，并从每个 datagram 的 control message 取得原目标及 IPv6 scope。
- UDP reply 创建 `IP_TRANSPARENT` socket，绑定原目的地址/端口后发回原客户端，所以应用观察到的 source 仍是原目标。原目标端口为 1–1023 时，部署还可能需要 `CAP_NET_BIND_SERVICE`。
- 本机 TCP/UDP 在 nft output route chain 打 mark；Spike 有效 UID 先 return，因此代理、DNS、provider 和 reply socket 不回流。启用专用 DNS redirect 时，本机标准 DNS 先绕过通用 mark，再由 owner-scoped output NAT chain 处理；本机地址、安全地址和显式排除 prefix 仍绕过。这个 UID 边界与 TUN 一样会排除同 namespace 的其他同 UID 进程。
- 转发/入站包在 prerouting 直接执行 TPROXY；没有 socket UID 的流量不会被 UID rule 自动排除。
- prerouting 只允许 loopback 和显式 `--gateway-interface`；非-loopback source 还必须匹配有效 client CIDR。拒绝规则先限速写 kernel log，再无条件 return，因此日志限额不改变 admission。
- loopback、unspecified、link-local、multicast 和 IPv4 Class E 目的始终绕过；其余 prefix 按地址族和最长前缀处理 `tun-included-routes` 与 `tun-excluded-routes`/`bypass-tun`，最后默认 capture 已启用地址族的 TCP/UDP。

transparent socket 需要有效 `CAP_NET_ADMIN` 或 `CAP_NET_RAW`；managed nft/ip lifecycle 需要 `CAP_NET_ADMIN`，并要求 `iproute2` 与 `nftables`。Spike 不修改 forwarding sysctl；显式 gateway interface 会按启用的 capture 地址族与 client CIDR 要求 `net.ipv4.ip_forward=1` 和/或 `net.ipv6.conf.all.forwarding=1`，否则启动失败。interface/同族 CIDR admission 只约束 Spike capture，production gateway 仍需独立的 FORWARD firewall、namespace 和路由审计。

三 namespace 特权 CI 使用无正常服务的 IPv4/IPv6 synthetic 目标，从 UID 65534 本机客户端与独立 forwarded client 经 managed、SIGKILL recovery 和 manual 阶段发送真实 TCP/UDP；peer SOCKS5 服务断言收到两族原目标，客户端断言 UDP source 未改变。forwarded client 还验证显式 ingress interface 与同族 source CIDR guard。测试同时审计 owner table、两族 mark rule/local route、reload 和最终零残留。

## IPv4/IPv6 TCP/UDP 数据路径

`run --tun` 接受重组后的 IPv4/IPv6 TCP 和 UDP；`--tproxy-port` 接受 kernel 已透明投递的两族 TCP/UDP。每个初始 TCP flow 占用与显式代理共享的 `--max-connections` permit。TUN 每个 flow 的发送 buffer 为 16 KiB；接收 buffer 为 256 KiB 并启用 window scaling，让经本机网关、往返时延较高的设备上传时不再被 16 KiB 窗口限速（50 ms RTT 下单连接上限约从 2.6 Mbit/s 提到 42 Mbit/s）。所有加宽的接收 buffer 合计最多 64 MiB，超出后新 flow 回到 16 KiB，直到前面的 flow 关闭；两类 buffer 都有界，并通过 async waker 把 kernel TCP window、TUN queue 和 outbound 的压力向上游传播；TPROXY 使用 Tokio TCP socket 的 kernel backpressure。正常 half-close、控制 API kill、idle timeout、shutdown deadline 和 relay 错误复用同一 relay/统计语义。

UDP 以源/目的四元组建立有界会话；每个新会话同样占用全局 connection permit，并使用 `--udp-session-idle-timeout` 回收；识别为 QUIC 的会话至少保留 180 秒，避免客户端恢复静默连接时换用新源端口，被按地址和端口路由的服务器丢弃。TUN 入站 datagram、会话请求、reply 和 egress queue 均有 256 项上限；TPROXY datagram 由 kernel socket 缓冲。TUN 两族 reply 都保留原始目的地址/port；IPv4 大 reply 会按 MTU 分片，超过 IPv6 MTU 的 reply 当前会明确拒绝。

握手完成后，flow 使用当前 runtime snapshot：

- 目的地址属于 DNS fake-IP pool 时，先反查原域名，再进入现有 pre-matching、router、group 和 outbound；因此 `DOMAIN*` 规则仍可匹配。
- 普通目的 IPv4/IPv6 以 IP host 进入 router，可填充 `SRC-IP`、`DEST-PORT` 和对应的 `PROTOCOL,TCP` / `PROTOCOL,UDP`；透明 TUN 没有虚构的 `IN-PORT`。
- forwarded client 会在配置的 gateway interface 上执行有界 netlink neighbor 查询并填充 `MAC-ADDRESS`；只认同一 L2 上 source/interface/state 一致的可达邻居。未知、跨路由、歧义、超时与本机流量保持不匹配，并通过 `/connections[].client.lookup` 解释原因。
- `[Device]` 可用 `name = 02:00:00:00:00:10` 把规范化 MAC 映射为稳定设备名；名称与 MAC 必须一对一。`DEVICE-NAME` 对有效名称做大小写敏感 glob，`/connections[].client.device_name` 暴露同一快照。`GET /devices` 查看有效来源，`PUT /devices/{mac}` 以 `{"name":"..."}` 设置持久 override，`DELETE /devices/{mac}` 清除并回退 Profile；override 高于 Profile，reload/restart 保留。
- TUN 使用 `kind=tun-tcp` / `tun-udp-session`，TPROXY 使用 `kind=tproxy-tcp` / `tproxy-udp-session`；它们出现在日志与 `/connections` / `spike connection`，复用 control kill、统计和有界 shutdown。

### DNS 劫持

`hijack-dns` 会在每个配置地址的同一端口同时建立 UDP 与 TCP listener，并编译为 TUN/TPROXY 目的匹配。`hijack-dns = *:53` 匹配已进入任一透明数据面的任意 IPv4/IPv6 目的地址 53 端口；精确地址只匹配该地址。应用可继续使用原 DNS server 地址。`--tun-auto-route` 与 managed TPROXY 都用有效 UID 边界让 Spike 自己的 upstream DNS socket 走原网络路径。

当本机 53 已由系统 resolver 占用时，可将 Profile 配成 `hijack-dns = *:5353`，并为 managed TPROXY 增加 `--tproxy-dns-redirect-port 5353`。该参数显式表示标准 DNS 53 到专用 listener 的部署映射，同时覆盖获准的转发查询和本机非 Spike UID 发往非排除目标的查询；本机应用仍可先访问本机 resolver，由 resolver 发出的外部查询再进入映射。端口必须与 transparent listener 不同，Profile 必须提供相同端口的 IPv4 wildcard bind，启用 IPv6 capture 时还必须提供 `[::]:5353`，否则计划 fail closed。manual TPROXY 的 nft owner 在外部，因此不接受该运行参数。

TPROXY 模式下，普通 wildcard UDP listener 与保留原目标地址的 reply socket 必须绑定同一端口；专用 high-port DNS listener 则用短生命周期 transparent reply socket 绑定客户端原先访问的地址与 53 端口。转发查询经 TPROXY 保留原目标，本机 output redirect 查询同时提供原目标与 NAT 后的本地目标；两条路径都恢复客户端观察到的 DNS source。Spike 的 UDP/TCP hijack listeners 使用同 UID reusable sockets，也允许 reload candidate 在旧 snapshot 退出前完成绑定。所有 fallible snapshot dependency 先完成，随后才创建 candidate listeners；原子 swap 后立即终止旧任务。普通 UDP/TCP reload 回归与三 namespace TPROXY 特权测试分别验证新 resolver 接管和双栈 source 合同。

UDP 查询默认遵守 512-byte DNS 边界；带 EDNS 的查询最多使用其声明值、4096-byte 运行时上限与 TUN `MTU - IPv4/UDP header` 三者中的最小值。完整答案放不下时返回只保留 question 的 `TC=1` 响应，不生成 IPv4 fragment。TCP 使用 RFC 1035 两字节长度帧，单连接可处理多个查询，30 秒无输入即关闭；显式 DNS listener 的 UDP 请求与 TCP 连接共享 256 个并发槽，TUN TCP DNS 同时受全局 `--max-connections` 限制。real/fake-IP 与 `always-real-ip` 对两种 transport 一致。plain `dns-server` 上游先使用 UDP，收到通过 transaction ID、opcode 与 question 校验的 `TC=1` 响应后，会在同一 query timeout 内向同一上游用 TCP 重试。

默认 `198.18.0.1/15` address 会让 Linux 自动生成 connected route，所以 resolver 从 `198.18.1.1–198.19.255.254` 分配的 fake-IP 可在同一 network namespace 内重新进入 TUN，并避开 responder 低地址。特权 CI 还把查询发往并未配置成 listener 的 `198.18.x.x:53`，验证 UDP/TCP 目的截获、real/fake-IP、大 UDP 响应的截断/EDNS/MTU 和 TCP 完整响应。

`198.18.0.201` 保留为 TUN 回环测试地址：本机（loopback 或本机地址，含 TUN 自身地址）经 TUN 发往它的 TCP 连接始终 DIRECT 转到 `127.0.0.1` 同端口，不经过规则匹配、不生成请求记录、不计入流量统计，用于在本机运行 iPerf 等吞吐测试时测量 TUN 路径本身；连接 `127.0.0.1` 超过 5 秒或被拒绝时立即关闭并记录 warning。转发来的局域网客户端访问该地址会被拒绝，避免其他设备借此访问宿主 loopback 服务。fake-IP 不分配该地址，旧版 state 中位于该地址的 lease 不会恢复。目前只处理 TCP。

现有 UDP outbound 能力与显式 SOCKS5 `UDP ASSOCIATE` 相同；不支持 UDP 的 policy 会明确丢弃该 flow。TUN 入站 IPv4/IPv6 fragment 会先完成有界重组，出站只为 IPv4 大 datagram 生成 fragment。`--tun-auto-route` 管理的分族 UID rule 会排除 Spike 自己的 DIRECT、代理服务器、DNS、provider 和 remote include socket；管理员只手工添加 default route 而不复用等价 UID/mark 规则时仍可能回流。

## General 映射

| General key | Linux plan 语义 |
|-------------|-----------------|
| `tun-included-routes` | 添加比宽泛 exclusion 更具体、必须进入 TUN/TPROXY 的 prefix |
| `tun-excluded-routes` | 绕过 TUN/TPROXY、保留在原始网络路径的 prefix |
| `bypass-tun` | 旧配置兼容别名；与 `tun-excluded-routes` 合并并去重 |
| `ipv6-vif` | `off`、`auto`、`always`；默认 `off`，非 `off` 时计划包含 `::/0` |
| `include-all-networks` | 保留“防止绑定物理接口绕过 capture”的 scope 意图 |
| `include-local-networks` | 保留“同时 capture 本地网络”的 scope 意图；要求 `include-all-networks=true` |
| `gateway-restricted-to-lan` | 已开放 gateway interface、且没有显式 client CIDR 时的来源边界；安全默认值为 `true` |

`gateway-restricted-to-lan` 不改变显式 HTTP/SOCKS5/mixed listener；这些 listener 只由 `proxy-restricted-to-lan` 控制。Gateway interface/CIDR 是 Spike 原生部署参数，不伪装成 Surge General key。

## 规范化与失败边界

- bare IPv4/IPv6 地址分别规范化为 `/32`、`/128`；CIDR 中的 host bits 会被清零。
- 同一 route list 内的重复 prefix，以及旧/新 exclusion key 间的重复 prefix，会合并为一项。
- 完全相同的 prefix 不能同时 include 和 exclude；这种配置退出 `1`。不同长度的重叠 prefix 保留，后续路由阶段按最长前缀匹配。
- IPv6 route 要求 `ipv6-vif=auto` 或 `ipv6-vif=always`，避免生成包含 IPv6 route 但禁用 IPv6 VIF 的矛盾计划。
- 同一个 key 出现多次时使用最后一个 Profile entry，与当前 General runtime 的 effective-value 行为一致；最后一项无效时报告错误，不回退到更早的值。
- boolean 只接受 `true/false` 及现有兼容写法 `yes/no`、`on/off`、`1/0`。

成功的 JSON 形态如下；数组顺序经过规范化，可供 CI 稳定比较：

```json
{
  "schema_version": 1,
  "ok": true,
  "plan": {
    "ipv4": {
      "default_route": "0.0.0.0/0",
      "included_routes": ["192.168.50.0/24"],
      "excluded_routes": ["10.0.0.0/8"]
    },
    "ipv6": {
      "mode": "off",
      "included_routes": [],
      "excluded_routes": []
    },
    "network_scope": {
      "include_all_networks": false,
      "include_local_networks": false
    },
    "gateway": {
      "restricted_to_lan": true
    }
  },
  "issues": []
}
```

`default_route` 在 IPv6 mode 为 `off` 时省略。失败报告省略 `plan`，并为每项错误给出 General key、Profile line、边界化后的值和原因。

## 当前边界

`capture-plan` 与 `tproxy-plan` 都是只读合同。命名双栈 TUN、IPv4/IPv6 TCP/UDP/DNS/echo 与 fragment 重组、事务 policy route、双栈 interface/同族 CIDR gateway admission，以及保留原目标的 manual/managed 双栈 TPROXY 都已接入。`ipv6-vif=off` 时 TPROXY 使用 IPv4 socket、`table ip` 和一族 route/rule；非 off 时额外创建独立的 `IPV6_V6ONLY` TCP/UDP socket，使用 `table inet` 并事务管理两族 route/rule。UDP 通过 `IPV6_RECVORIGDSTADDR` 恢复目标并保留 scope。本机透明 TCP/UDP 通过有界 `/proc` lookup 提供 process path/name/cgroup；转发客户端通过有界 netlink neighbor lookup 提供同 L2 MAC。两类失败都显式标为 unknown 且不影响路由。General route key 只在显式 `--tun-auto-route` 或 TPROXY plan 中改变内核 capture；回环排除按整个 Spike 有效 UID 生效，同 UID 的其他进程也会绕过 capture，因此在运行时兼容矩阵中仍标记为“部分生效”。
