# Ordered rule matching

Runtime matcher: `src/runtime/router.rs`.

## Supported rule types

| Type | Notes |
|------|--------|
| DOMAIN / DOMAIN-SUFFIX / DOMAIN-KEYWORD / DOMAIN-WILDCARD | wildcard supports `*`, `?`, and character classes; `extended-matching` tests the requested host plus available TLS SNI and HTTP Host/`:authority` without changing each rule's own matching semantics |
| DOMAIN-REGEX | Spike extension; Rust `regex` on the lowercased hostname without its trailing dot, unanchored unless the pattern anchors it; not indexed; supports `extended-matching` and `pre-matching`; a pattern that does not compile fails validation, or is left out with a warning inside a RULE-SET |
| GEOSITE | Spike extension; `GEOSITE,CATEGORY[@ATTR...],POLICY` expands, in place, the category of the `[General] geosite-url` database (a `GeoSiteList` protobuf file, URL or local path) into DOMAIN / DOMAIN-SUFFIX / DOMAIN-KEYWORD / DOMAIN-REGEX rules that carry its policy and modifiers; attributes keep only entries that have all of them. Hits count on the GEOSITE line. A missing database or category fails validation, or leaves the item out with a warning inside a RULE-SET; negation, logical nesting, SUB-RULE conditions and temporary rules are rejected |
| IP-CIDR / IP-CIDR6 | `no-resolve`; DNS resolve when needed |
| GEOIP | MaxMind country MMDB |
| IP-ASN | MaxMind ASN MMDB (`GeoDb::asn`) |
| USER-AGENT | glob `*` / `?` |
| URL-REGEX | Rust `regex` on an observed request URL; `extended-matching` also tests URL variants with the host replaced by available TLS SNI and HTTP Host/`:authority` |
| PROCESS-NAME / PROCESS-PATH | glob；进程名、绝对路径及路径前缀在所有平台都不区分 ASCII 大小写；分隔符仍遵循平台规则（Linux/macOS 不把 `\` 当路径分隔符）；Linux/macOS/Windows 本机 TUN/TPROXY 与同机显式代理 TCP/UDP 有界采集，远程/转发客户端无 originating process |
| PROCESS-CGROUP | Spike Linux 扩展；glob 匹配 `/proc/<pid>/cgroup` 路径 |
| MAC-ADDRESS | Linux TUN/TPROXY gateway forwarded client；精确匹配规范化同 L2 neighbor MAC |
| DEVICE-NAME | Linux TUN/TPROXY gateway forwarded client；对 MAC 资产映射后的稳定名称做大小写敏感 glob |
| SRC-IP | peer IP / CIDR |
| SRC-PORT | peer/flow source port when available |
| IN-PORT | listen port when set; accepts single, closed range, or comparison expression |
| DEST-PORT | single, closed range, or comparison expression |
| PROTOCOL | TCP/UDP/HTTP/HTTPS/QUIC/STUN…; TCP covers HTTP(S), UDP covers classified QUIC/STUN |
| HOSTNAME-TYPE | IPv4 / IPv6 literal, dotted DOMAIN, or dotless SIMPLE hostname |
| SUBNET | SSID (env `SPIKE_SSID` / macOS networksetup), TYPE:WIFI/WIRED, CIDR of local IFs |
| SCRIPT | named `[Script]`; bodies: `true`/`false`, `$done(true)`, `spike-eval:host=*.x` |
| AND / OR / NOT | nested `((TYPE,val),…)`；按分支短路，只有无法用现有元数据决定结果时才解析目标 IP |
| SUB-RULE | `SUB-RULE,(CONDITION),LIST` enters `[Sub Rule LIST]` while the single parenthesized condition matches; the list is expanded in place with every enclosing condition attached, and a list that matches nothing falls through to the next rule. A nested SUB-RULE whose condition matches ends its outer list. The rule and its conditions short-circuit, so DNS is resolved only when neither has already failed; these rules are never indexed. RULE-SET / DOMAIN-SET conditions, set items and temporary rules are rejected |
| FINAL | 最后一个启用项兜底；DNS 求值失败会停止普通扫描，可选 `dns-failed` 允许有效 FINAL policy 接管 |

## Inbound request metadata

| Field | HTTP | SOCKS5 | UDP |
|-------|------|--------|-----|
| host/port | ✅ | ✅ | ✅ |
| src_ip / src_port | peer | peer | peer/flow |
| protocol | HTTP/HTTPS | TCP | UDP |
| user_agent | header | — | — |
| url | absolute-form | — | — |
| process name/path/cgroup | — | — | — |

TUN/TPROXY 的本机 TCP/UDP flow 额外通过四元组定位 `/proc/net/{tcp,udp}{,6}` socket inode，再解析 PID、UID、executable 和 cgroup。查找由 4 个 blocking worker 限流且总预算 100 ms；转发客户端、权限不足、歧义、超时和查无结果都作为显式 unknown 原因写入 `/connections`，不会阻塞或改变普通规则求值。规则里没有 `PROCESS-NAME`、`PROCESS-PATH`、`PROCESS-CGROUP` 或 `SCRIPT` 条件时，新的 TCP 连接和 UDP flow 不等待查找，先按其余条件路由；查找在后台完成后补写 `/connections[].process`，补写前该字段为空。容器 ID 只从常见 cgroup scope 做 12 字符非敏感摘要，不读取容器 runtime socket。

TUN/TPROXY 的 forwarded client 另在显式 gateway interface 上以 netlink 查询 neighbor table。查询使用 4 个 blocking worker、100 ms 总预算、4096 项缓存，正/负结果分别保留 30/2 秒并在网络变化时清空；只接收 source IP、interface、可达 NUD state 与 6-byte link address 都一致的唯一结果。`MAC-ADDRESS` 使用大写冒号格式精确匹配，未知值不会被伪造成规则命中；Control API 在 `client.mac_address` 和 `client.lookup` 暴露相同快照。

`[Device]` 以规范化 MAC 为稳定键提供静态 `name = MAC` 映射，持久 Control API override 优先；有效名称与 MAC 都必须一对一。每次 reload 重新构建完整映射，规则求值和 `/connections[].client.device_name` 读取同一 snapshot；未知 MAC 不会生成名称。`DEVICE-NAME` 使用大小写敏感 glob。

## CLI route diagnostics

`spike rule match` and its `rule explain` alias accept a hostname or an HTTP(S)
URL. A URL supplies the host, scheme-derived protocol, default or explicit
port, and full request URL; `--port`, `--protocol`, and `--request-url` override
those defaults. A legacy positional port and trailing `key=value` fields are
also accepted. Supported keys are `hostname`, `dest-port`/`port`, `protocol`,
`source-address`, `source-port`, `listen-port`, `destination-ip`, `user-agent`,
`url`, `sni`, `http-host`, `client-mac`, `device-name`, `process-name`,
`process-path`, and `process-cgroup`. These are applied after named options.
MAC addresses are normalized before matching. `is-local` has no corresponding
router context and fails explicitly rather than being silently ignored.

## Intentional limit

Full JS script runtime for SCRIPT rules (only constant / spike-eval bodies).
