# DNS resolution and policy

语义依据：[Surge Encrypted DNS](https://manual.nssurge.com/dns/doh.html) 明确规定传统 DNS 在启用 encrypted DNS 后仅用于连通性与 endpoint 域名解析；启用 follow-outbound 后，加密 DNS 连接遵循 outbound mode 与规则。

## Supported configuration

Spike supports the following DNS configuration beyond plain UDP:

| Key | Behavior |
|-----|----------|
| `dns-server=` | IP endpoint 使用 UDP/53（截断时 TCP retry）；`tcp://host[:port]` 使用持久 TCP（默认 53）。一旦出现 `tcp://`，同列 UDP endpoint 仅用于 bootstrap |
| `encrypted-dns-server=` / `doh-server=` | TCP DNS (`tcp://host[:port]`, default :53) + DoH (`https://…`) + DoH3 (`h3://host[:port]/path`, default :443) + DoT (`tls://host[:port]`, bare IP → :853) + DoQ (`quic://host[:port]`, default :853) |
| `encrypted-dns-skip-cert-verification` | DoH / DoH3 / DoT / DoQ skip verify |
| `encrypted-dns-follow-outbound-mode` | `false` 时 TCP DNS/DoH/DoH3/DoT/DoQ 直连；`true` 时 endpoint 按 ordered rules 和当前 policy/group selection 出站 |
| `always-real-ip=` | HostList; hijack never answers fake-IP for matches |
| `hijack-dns=` | `true` → `0.0.0.0:53`; or `ip`, `ip:port`, port-only |
| `[Host]` static | A/AAAA list |
| `[Host] name = server:…` | Per-domain plain, TCP, DoH, DoH3, DoT, DoQ, or system resolver endpoints; comma-separated endpoints race within the mapping |

若配置意图中只有无效的 `tcp://`、DoH、DoH3、DoT 或 DoQ endpoint，target query 直接 fail closed，不得退回 UDP/system。`[Host] server:` 同样原子解析：同一项中任何 endpoint 无效时，该 Host 项整体无效并 fail closed。

`[Host] server:` 的 IP endpoint 默认使用 UDP/53，也可带端口；`tcp://`、`https://`、`h3://`、`tls://` 与 `quic://` 复用全局专用 DNS 的连接池、证书校验、bootstrap 与 `encrypted-dns-follow-outbound-mode` 路由边界。`system` 与 `syslib` 等价：普通显式代理模式使用系统 resolver library，启用 DNS hijack/fake-IP 时改为转发到宿主配置的 nameserver；`force-syslib` 始终调用系统 resolver library。

显式 exact/wildcard Host 项仍按声明顺序首条命中；当没有显式命中时，非 wildcard `server:` 项可作为父域后缀匹配，并选择最长后缀。

`DOMAIN-SET:<source>` 与 `RULE-SET:<source>` Host key 复用 `[Rule]` 的 inline section、本地文件、远程 cache 与 provider refresh 机制，并保留它们在 `[Host]` 中的声明顺序。DOMAIN、DOMAIN-SUFFIX、DOMAIN-KEYWORD 与可解析的 DOMAIN-WILDCARD child rule 可绑定静态 IP 或 `server:` action；IP-CIDR、GEOIP、process 等需要其他请求上下文的 rule 被忽略。远程 provider 只在 Router 和 Host mapping 都完整构建成功后与 candidate snapshot 一起替换；下载或展开失败保留上一个 active snapshot。

## Resolve order (`DnsResolver::resolve`)

1. Literal IP  
2. `[Host]` static  
3. `/etc/hosts` (if enabled)  
4. Domain-specific `server:`  
5. Dedicated upstreams（`tcp://` / DoH / DoH3 / DoT / DoQ，同 tier 竞速）
6. 未配置 dedicated upstream 时：Plain UDP `dns-server`
7. 未配置 dedicated upstream 时：System `lookup_host`

配置 dedicated upstream 后，第 5 步失败即 fail closed。全局 UDP/system resolver 不接收原始 target query；它们只在独立 bootstrap 路径中解析 TCP DNS/DoH/DoH3/DoT/DoQ endpoint。显式 `[Host] name = server:…` 仍作为该域名的定向 override。

## Encrypted endpoint routing

- `encrypted-dns-follow-outbound-mode=false`：保留直接连接行为。
- `true`：先用传统 DNS bootstrap endpoint（仅此用途），再以 endpoint host/port 构造规则上下文。TCP DNS/DoH/DoH3/DoT/DoQ 分别使用 `PROTOCOL,DNS` / `PROTOCOL,DOH` / `PROTOCOL,DOH3` / `PROTOCOL,DOT` / `PROTOCOL,DOQ`；DoH3/DoQ 要求最终 policy 具备 UDP/datagram 能力。
- 匹配结果交给 `PolicyEngine`，因此 select、自动组、manual override 和多层 `underlying-proxy` 都使用当前运行时状态。
- `tcp://` 与 DoT 都使用 RFC 1035 两字节长度 framing；连接跨查询复用，pool entry 按 endpoint、policy 和 generation 隔离，半关闭或超时后重建。
- 经策略建立的 HTTPS DoH tunnel 在同一连接上提供 `h2,http/1.1` ALPN，并按实际协商结果使用 Hyper HTTP/2 或 HTTP/1.1 client；不会为了协议协商重新直连 endpoint。
- DoH3 使用 RFC 8484 POST 与 RFC 9114 `h3` ALPN；每个查询使用独立 HTTP/3 request stream，连接跨查询复用，policy generation 改变或连接失效后重建。
- DoQ 严格使用 RFC 9250 `doq` ALPN、每 query 一个双向 QUIC stream、两字节长度和 wire ID 0；连接跨 query 复用，policy generation 改变或连接失效后重建。策略路径把 QUIC UDP 包交给 message-preserving policy datagram，不旁路到直连。
- endpoint 规则匹配只消费 bootstrap 已得的 IP，不再次调用 `DnsResolver`，从结构上切断 encrypted DNS → rule IP resolve → encrypted DNS 的递归环。
- reload 会重建 resolver，并绑定 candidate snapshot 的 Router、PolicyEngine 与 GeoIP；旧 snapshot 上的在途查询继续使用旧上下文。

Data-plane dial **always** uses real IPs (`resolve` / `resolve_one`).

## DNS delay measurement

`POST /test/dns_delay` measures a fresh wire query through the configured resolver chain. It does not use or populate the runtime address cache. A validated NOERROR or NXDOMAIN response completes the measurement; missing upstreams, transport failures, malformed replies and other response error codes fail visibly instead of reporting a minimum delay. NXDOMAIN is expected for the reserved probe name and still proves a DNS round trip. This measures the selected resolver chain, including configured dedicated / domain-specific routing and fallbacks, rather than each upstream independently.

## Proxy endpoint resolution

只携带 `DialOptions` 的 connector 在每次拨号时解析代理服务器域名（`outbound::resolve_addresses`）。字面 IP 与 `/etc/hosts`（启用时）之后按以下路径解析：

| 场景 | 解析路径 | 答案复用 |
|---|---|---|
| 本进程承载 helper TUN | 向冻结的系统 resolver 快照发 wire 查询；dns-follow 出口使用该接口的 scoped 视图 | 按上游 TTL |
| 无 capture，出口绑定 dns-follow 接口 | 向 `/etc/resolv.conf` 的 nameserver 发查询，socket 绑定到该接口 | 按上游 TTL |
| 其他 | 系统 `lookup_host` | 进程内不缓存，由 OS resolver 负责 |

- 复用 key 为 dns-follow 接口绑定、小写域名和是否请求 IPv6：一条链路的答案不会给绑定到另一条链路的拨号使用，仅 IPv4 的答案也不会满足双栈请求。末尾带点的绝对名与相对名分开保存，因为 search domain 只作用于后者。
- TTL 从查询开始前计时，与 [Decision 005](../decisions/005-dns-response-lifetime.md) 的扣减规则一致。没有 TTL、TTL 为 0、查询期间已过期的答案、空答案和失败都不保存，下一次拨号重新查询。
- helper TUN 的答案随 capture context 保存（跨 reload 仍是同一冻结快照）；无 capture 的接口绑定答案为进程级。两处各最多 1024 项，满时先淘汰已过期项，再淘汰最早过期的一项。
- `POST /spike/dns/flush`、网络变化和系统唤醒都会清空这些答案；清空前已发出的查询不会回填。
- 不做 single-flight：同时未命中的拨号各自查询，与此前每次拨号都查询的行为一致。

## Hijack + fake-IP

- `spawn_hijack_servers` binds UDP listeners from config.  
- Answers via `resolve_for_client`:  
  - `always-real-ip` or static host → real A/AAAA  
  - else fake A from `198.18.0.0/15` (AAAA empty); allocation does not query an upstream. TUN/TPROXY reverse the mapping to the original domain, and rule matching or a DIRECT dial resolves the real address only if that selected path needs it  
- Reload: `ControlPlane::reload` aborts previous `HijackServers` so the port can re-bind.

## Implementation ownership

- `src/runtime/dns.rs` — config, TCP DNS/DoH/DoH3/DoT/DoQ, fake-IP, hijack
- `src/runtime/general.rs` — parse skip-cert; log_deferred no longer defers plain/encrypted DNS  
- `src/runtime/control/mod.rs` — `DnsConfig::from_general`, hijack on snapshot  

## Intentional limits

- No QUIC Happy Eyeballs / 0-RTT / network-change migration  

DNS response TTL behavior is fixed by
[Decision 005](../decisions/005-dns-response-lifetime.md).
