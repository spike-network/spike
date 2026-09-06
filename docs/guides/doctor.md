# Linux 部署诊断

`spike doctor` 用于在启动 Spike 前发现 Linux 主机、容器和未来网关部署中的配置与权限问题。它输出面向人的文本，或供 CI 使用的稳定 JSON；每个 warning/fail 都带修复建议。

## 快速使用

```bash
# 使用 Profile 的监听、DNS 和 API 设置检查显式代理部署。
spike doctor -f /config/profile.conf

# 使用与 run 相同的 listener override，并输出 JSON。
spike doctor -f /config/profile.conf \
  --listen 127.0.0.1 \
  --mixed-port 6152 \
  --json

# 与 run 相同地检查公开 listener 的共享认证覆盖。
spike doctor -f /config/profile.conf \
  --listen 0.0.0.0 \
  --mixed-port 6152 \
  --proxy-auth 'alice:change-me'

# 把 TUN、转发和路由工具作为必需项检查。
spike doctor -f /config/profile.conf --gateway

# 只编译 Profile capture 设置，不探测主机。
spike capture-plan -f /config/profile.conf --json

# 不加载 Profile，只检查默认 listener 和本机前置条件。
spike doctor
```

全局 `--cache-dir`、`--state-dir`、`--runtime-dir` 可放在子命令前后。它们必须是绝对路径，且不能直接使用主 Profile 的所在目录：

```bash
spike doctor -f /config/profile.conf \
  --cache-dir /var/cache/spike \
  --state-dir /var/lib/spike \
  --runtime-dir /run/spike
```

## 结果与退出码

每项检查有四种状态：

| 状态 | 含义 | 对退出码的影响 |
|------|------|----------------|
| `pass` | 当前条件满足 | 无 |
| `warning` | 显式代理仍可运行，但存在安全风险或未来 gateway 前置条件缺失 | 无 |
| `fail` | 当前请求的配置或部署模式不能可靠启动 | 退出 `1` |
| `skipped` | 对当前 Profile、平台或模式不适用 | 无 |

Clap 参数错误和无法建立诊断进程等 CLI 级错误退出 `2`。doctor 报告本身成功生成时，只由其中是否存在 `fail` 决定退出 `0` 或 `1`。

文本输出把修复建议标为 `fix:`：

```text
doctor: FAILED (pass=8 warning=2 fail=1 skipped=9)
[FAIL] port.data: one or more data listeners cannot bind
  detail: mixed tcp://127.0.0.1:6152: Address already in use
  fix: sudo ss -lntp 'sport = :6152'
  fix: stop the process holding port 6152 or configure Spike to use a free port
```

## 检查范围

| Check ID | 检查内容 |
|----------|----------|
| `platform.linux` | 是否在 v1 合同平台 Linux 上运行 |
| `filesystem.profile` | 主 Profile 与本地 include 是否可读；Unix mode 是否会向其他用户暴露凭据 |
| `filesystem.runtime-directories` | cache/state/runtime 是否避开 Profile 所在目录、可创建和写入；Unix mode 是否私有 |
| `profile.validation` | 默认结构、General value、proxy/group/rule schema 和本地 ruleset 校验 |
| `profile.compatibility` | 实际使用项中是否存在 parse-only 或 unsupported runtime capability |
| `port.data` / `port.api` / `port.dns` | 按最终配置临时 bind TCP/UDP，发现占用、地址和低端口权限问题；跨 data/API 冲突也会失败 |
| `data.security` | 非 loopback/wildcard 显式 HTTP/SOCKS5/mixed listener 是否有 `--proxy-auth` 或 `proxy-restricted-to-lan=true`；Wi-Fi listener 继续由固定 LAN guard 保护 |
| `dns.configuration` | plain UDP/TCP DNS、DoH、DoH3、DoT、DoQ 是否产生可运行 endpoint；是否误用明文 HTTP DoH |
| `dns.system-resolver` | 使用 system fallback 时 `/etc/resolv.conf` 是否可读且包含 nameserver |
| `certificate.trust-roots` | Spike 编译时携带的 Mozilla TLS root bundle 是否存在 |
| `certificate.verification` | outbound 或 encrypted DNS 是否配置跳过证书校验；不会输出代理参数或凭据 |
| `api.security` | 非 loopback/wildcard TCP API 是否有非空密码，以及认证后的明文远程暴露；`http-api-tls` 启用时确认 TLS 已生效；Unix socket 依靠文件权限，不受此 TCP gate 影响 |
| `linux.capture-plan` | `--gateway` 时规范化并校验 TUN include/exclude、IPv6 VIF、network scope 与 LAN restriction；其他模式 skipped |
| `linux.tun` | `/dev/net/tun` 是否能以读写方式打开；不会创建 TUN interface |
| `linux.cap-net-bind-service` | 低于 1024 的有效 listener 是否由 root、capability 或内核低端口策略允许 |
| `linux.cap-net-admin` | 进程是否拥有 gateway/TUN 所需 `CAP_NET_ADMIN` |
| `linux.route-table` | `/proc/net/route` 是否可读 |
| `linux.ip-command` / `linux.nft-command` | route 和 tproxy 计划所需工具是否可发现 |
| `linux.ip-forward` | IPv4 forwarding 是否开启 |
| `linux.ipv6-forward` | `--gateway` 且 capture plan 开启 `ipv6-vif` 时，IPv6 forwarding 是否开启；IPv4-only 计划 skipped |
| `linux.rp-filter` | `all` 与新建 TUN 继承的 `default` IPv4 reverse-path filtering 是否为 off/loose；strict 模式会丢弃非对称 TUN gateway reply |

doctor 不发送公网 DNS 查询，也不对代理服务器发起实时 TLS 握手。证书检查关注 Spike 内置 roots 和会关闭校验的配置；DNS 检查关注可执行配置与 system resolver 文件，因此结果可在隔离 CI 中复现。

## 显式代理与 gateway 模式

默认模式以当前可用的显式 HTTP/SOCKS5/mixed runtime 为准。缺少 `/dev/net/tun`、`CAP_NET_ADMIN`、`ip`、`nft` 或 forwarding prerequisite 会显示 warning/skipped，但不会让显式代理的 doctor 失败。

`run`、`effective` 与 `doctor` 共用 listener 安全合同：IPv4/IPv6 loopback 允许无认证 TCP；非 loopback 和 wildcard 显式代理必须有 `--proxy-auth` 或 Profile LAN restriction；非 loopback 和 wildcard 控制 API 必须通过 `http-api = <non-empty-password>@<host>:<port>` 配置认证。缺少这些边界是 fail 而不是 warning。`run` 会在 DNS hijack、显式/TCP control listener、TUN 或 TPROXY 激活前拒绝该配置。

`--gateway` 将这些项提升为 fail，适合验证容器 manifest、systemd capability 和 Linux host 准备情况。它还把 Profile TUN/gateway key 编译为 schema-v1 capture plan；无效 CIDR、include/exclude 精确冲突、矛盾的 IPv6 VIF 设置、scope 依赖，以及 strict IPv4 `rp_filter` 会让 doctor 失败。计划规则与独立命令见 [Linux capture plan](linux-capture.md)。

这仍只是 prerequisite/dry-run gate：`run --tun` 会管理设备并转发已经进入其中的 IPv4/IPv6 TCP/UDP，`--tun-auto-route` 才事务安装 route；`run --tproxy-port` 会绑定 transparent TCP/UDP，默认由外部 owner 应用 `tproxy-plan`，显式 `--tproxy-mode managed` 才事务安装 nft 与每族 rule/route。两条路径都会按 `hijack-dns` 截获匹配的 UDP/TCP DNS，并以有效 UID 排除 Spike 自身出站。doctor 会同时探测 DNS UDP/TCP bind，但 doctor、`capture-plan` 和 `tproxy-plan` 都不会执行 `modprobe`、`setcap`、`sysctl` 或改变内核。`doctor --gateway` 是包含 TUN、forwarding、non-strict IPv4 `rp_filter`、ip 和 nft 的保守 gateway 前置条件集合；当 capture plan 开启 `ipv6-vif` 时，IPv6 forwarding 也成为 required check。doctor 不接收 runtime 的 `--gateway-interface`，具体双栈 interface/CIDR admission 会由 `run` 在启动和 reload 时再验证。IPv4 TUN Gateway 启动会同时检查 `all` 与现有 TUN interface、或新建 TUN 继承的 `default` `rp_filter`，strict 模式明确失败；纯 TPROXY 部署不依赖该 TUN 检查，仍应结合带相同 gateway 参数的 `tproxy-plan` 与实际最小 capability 启动验证。

doctor 会短暂 bind 最终 TCP/UDP 地址并立即释放，因此它能发现检查当时的冲突，但不能消除 doctor 结束与 `spike run` 启动之间的端口竞争。它会创建并写入探针到配置的 writable roots，然后删除探针；加载包含 remote `#!include` 的 Profile 时会遵循正常的 HTTPS/SSRF/cache/stale 策略。Profile 和本地 include 本身只读。

## JSON 与 CI

`--json` 当前输出 schema v2；只有 `--gateway` 成功加载 Profile 或使用内建默认 Profile 时，才包含 `capture_plan`：

```json
{
  "schema_version": 2,
  "ok": true,
  "platform": "linux",
  "profile": "/config/profile.conf",
  "gateway": true,
  "capture_plan": {
    "schema_version": 1,
    "ok": true,
    "plan": {
      "ipv4": {
        "default_route": "0.0.0.0/0",
        "included_routes": [],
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
      "gateway": { "restricted_to_lan": true }
    },
    "issues": []
  },
  "summary": {
    "passed": 13,
    "warnings": 3,
    "failures": 0,
    "skipped": 4
  },
  "checks": [
    {
      "id": "linux.capture-plan",
      "category": "linux",
      "status": "pass",
      "summary": "TUN and gateway settings compile into a valid dry-run plan",
      "details": ["ipv4.default=0.0.0.0/0", "ipv4.exclude=10.0.0.0/8"]
    }
  ]
}
```

`checks[].id`、status 名称和顶层字段是自动化合同；计数等于对应 status 的 check 数量。warning/fail 一定包含非空 `remediation`，而 `details` 只提供诊断上下文。CI 通常直接使用退出码，也可进一步限制 warning：

```bash
# 任何 fail 阻断部署。
spike doctor -f /config/profile.conf --json > doctor.json

# 组织策略要求 warning 也为零。
jq -e '.ok and .summary.warnings == 0' doctor.json

# Gateway manifest 必须满足 Linux capture 前置条件。
spike doctor -f /config/profile.conf --gateway --json > doctor-gateway.json
```
