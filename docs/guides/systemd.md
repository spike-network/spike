# systemd 部署

Spike 提供面向普通显式代理的 hardened system service。默认 unit 以前台进程运行 `/usr/local/bin/spike`，使用固定的非登录 `spike` system user，并由 systemd 创建私有 cache、state 与 runtime 目录。`Type=notify` 只在 runtime snapshot、listeners 和 capture tasks 全部 ready 后完成启动；shutdown 会在撤销 capture hook 前发送 `STOPPING=1`。其他 Unix 平台上的 supervisor 只要把 `NOTIFY_SOCKET` 指向文件系统 datagram socket，也会收到同样的通知；抽象 `@` 地址只在 Linux 上可用。它不需要 root、Linux capability、TUN 设备或 route/nft 修改权限。

该 unit 以 systemd 247 及以上为基线，并在 Ubuntu 24.04 CI 中执行真实的 start、reload、restart、异常恢复和 stop 测试。桌面 user service、TUN/TPROXY 与网关不属于默认 unit 的合同，必须使用下方显式 drop-in。

## 运行日志

CLI 向标准输出写日志，由 journald 收集，不主动创建日志文件。

## 安装

先构建 release binary，再安装 system user、配置目录声明、Profile 和 unit：

```bash
cargo build --package spike-app --locked --release

sudo install -Dm0644 packaging/systemd/spike.sysusers \
  /usr/local/lib/sysusers.d/spike.conf
sudo systemd-sysusers /usr/local/lib/sysusers.d/spike.conf

sudo install -Dm0644 packaging/systemd/spike.tmpfiles \
  /usr/local/lib/tmpfiles.d/spike.conf
sudo systemd-tmpfiles --create /usr/local/lib/tmpfiles.d/spike.conf

sudo install -Dm0755 target/release/spike /usr/local/bin/spike
sudo install -m0640 -o root -g spike profile.conf /etc/spike/profile.conf
sudo install -Dm0644 packaging/systemd/spike.service \
  /etc/systemd/system/spike.service

sudo systemd-analyze verify /etc/systemd/system/spike.service
sudo systemctl daemon-reload
sudo systemctl enable --now spike.service
```

`/etc/spike` 由 tmpfiles 声明为 `root:spike`、mode `0750`，Profile 建议保持 `root:spike`、mode `0640`。这让运行用户可以 reload 含凭据的 Profile，而其他本机用户不能读取。本地 include、policy/ruleset 和显式 GeoIP 文件也必须位于 `spike` 可读、`ProtectHome=yes` 可见的只读系统路径。不要把这些文件改为 world-readable，也不要把代理/API 凭据放进 unit 或环境变量。

默认路径如下：

| 用途 | 路径 | 所有权与生命周期 |
|------|------|------------------|
| Binary | `/usr/local/bin/spike` | root 管理，只读执行 |
| Profile | `/etc/spike/profile.conf` | `root:spike`、`0640`，只读 |
| Cache | `/var/cache/spike` | `spike:spike`、`0700`，跨重启保留 |
| State | `/var/lib/spike` | `spike:spike`、`0700`，跨重启保留 |
| Runtime | `/run/spike` | `spike:spike`、`0700`，包含 mode `0600` 的 `control.sock`，stop 时移除 |

unit 通过 Spike 的绝对 `--cache-dir`、`--state-dir`、`--runtime-dir` 参数使用这些 systemd-managed 目录，不依赖 system user 的 home 或交互登录环境。默认 `--api-socket` 在 `/run/spike/control.sock` 启用仅 `spike` 用户可访问的完整控制 API，不开放 TCP 管理端口。管理员可以用同一运行身份执行：

```bash
sudo -u spike /usr/local/bin/spike --runtime-dir /run/spike status --socket
sudo -u spike /usr/local/bin/spike --runtime-dir /run/spike reload --socket
```

需要让可信运维组访问时，在 drop-in 中显式使用 `--api-socket-mode 0660`，并把服务的 primary `Group=` 与 `RuntimeDirectory` ownership 一并调整为专用运维组；不要用 `0666` 代替身份管理。active socket、symlink 和普通文件会让启动失败，只有连接被拒绝的 stale socket 会被替换。正常 stop 或后续 listener 启动失败会清理本进程创建且 inode 仍匹配的 socket。

## 生命周期

常用操作：

```bash
systemctl status spike.service
journalctl --unit spike.service --follow
sudo systemctl reload spike.service
sudo systemctl restart spike.service
sudo systemctl stop spike.service
```

`Type=simple` 让 systemd 直接跟踪 Spike 前台进程。`systemctl reload` 向 main PID 发送 `SIGHUP`，Spike 事务式构建并切换新 snapshot；reload 失败时旧 snapshot 继续服务。发送信号本身是异步的，应在 journal 中确认 `runtime reloaded`，或通过默认 Unix control socket 用 `spike status` 检查 revision。

正常 stop 使用 `SIGTERM`。Spike 先停止 accept、关闭已空闲至少 1 秒的连接，再按默认 10 秒 deadline 排空最近仍有流量的连接；重复的终止信号会立即取消剩余连接。unit 的 `TimeoutStopSec=20s` 为它保留额外收尾时间。若 drop-in 把 `--shutdown-deadline` 调高，必须同时把 `TimeoutStopSec` 设得更大。`KillMode=mixed` 只在 stop timeout 后清理残留进程。

`Restart=on-failure` 会恢复 crash、非零退出和异常信号退出，但不会撤销显式 `systemctl stop`。5 秒 restart delay 与每 60 秒最多 5 次启动可避免错误 Profile 持续忙循环。

## 自定义运行参数

不要直接编辑仓库 unit。使用 drop-in 清空并重写 `ExecStart`，同时保留三个受管目录：

```bash
sudo systemctl edit spike.service
```

例如改用 JSON 日志和 30 秒 drain：

```ini
[Service]
ExecStart=
ExecStart=/usr/local/bin/spike --cache-dir /var/cache/spike --state-dir /var/lib/spike --runtime-dir /run/spike run --file /etc/spike/profile.conf --api-socket --log-format json --shutdown-deadline 30
TimeoutStopSec=40s
```

保存后执行 `sudo systemctl daemon-reload && sudo systemctl restart spike.service`。Profile 路径若改变，仍应位于 `ProtectHome=yes` 可见的系统配置位置，并保持只读及最小权限。

### WireGuard TCP 内存预算

WireGuard 用户态 TCP netstack 按 `effective_ram / 16` 自动推导进程级缓冲总预算，默认钳位在 `32 MiB`–`512 MiB`（无法读取内存时回退 `64 MiB`）。Spike 探测宿主内存时优先读取 `/proc/meminfo` `MemTotal`；虽然默认 unit 启用了 `ProcSubset=pid`（会隐藏 `/proc/meminfo`），Spike 会自动回退到 `sysinfo(2)`（已由 `SystemCallFilter=@system-service` 允许）获取宿主总内存，同时仍通过 `/proc/self/cgroup` 与 `/sys/fs/cgroup` 沿祖先链读取 cgroup 限额并取两者较小值。cgroup 探测同时支持 cgroup v2（`memory.max` 与 `memory.high`）和 cgroup v1（`memory.limit_in_bytes` 与 `memory.stat` 中的 `hierarchical_memory_limit`），因此在 drop-in 中设置 `MemoryMax=` 或仅设置 `MemoryHigh=` 都会自动收缩预算。

各内存档位的缓冲与并发单调扩展：`< 2 GiB`（预算 `< 128 MiB`）使用 `128 KiB` outbound / `64 KiB` inbound 缓冲；`2`–`4 GiB`（`128`–`256 MiB`）在保持 `480` 条 outbound 并发不变的前提下将缓冲平滑放大至 `256 KiB` / `128 KiB`；`> 4 GiB` 在大缓冲下继续扩展 outbound 并发（`8 GiB` 及以上达 `992` 条）。因此在 `3`–`7 GiB` 区间内，先用新增预算提升单流吞吐，再提升并发上限。所有档位都为 inbound 固定保留 `64` 条保底连接（`8`–`16 MiB`），保底用满后最多非阻塞借用 outbound 池的 `25%`，避免 peer-access 流量耗尽 outbound 容量。

需要显式覆写预算时，可在 drop-in 中设置 `SPIKE_WIREGUARD_TCP_BUFFER_BUDGET_MIB`（正整数 MiB，有效值钳位在 `32`–`1024` MiB；`0` 或非法值记录 `warn` 并回退自动探测）：

```ini
[Service]
MemoryHigh=2G
MemoryMax=2G
Environment=SPIKE_WIREGUARD_TCP_BUFFER_BUDGET_MIB=256
```

常规部署仅设置 `MemoryHigh=`/`MemoryMax=` 即可依赖自动缩放，仅在高并发或大窗口调优时额外指定环境变量。首次初始化 WireGuard netstack 时，journald 会记录 `info` 日志 `initialized WireGuard TCP buffer budget`（包含 `source`、宿主与 cgroup 限额、`inbound_borrow_cap_bytes`、缓冲尺寸与 `max_outbound_streams` / `guaranteed_inbound_streams` / `max_inbound_streams`），可用 `journalctl --unit spike.service | grep 'initialized WireGuard TCP buffer budget'` 核对生效值。

## 安全边界与端口

默认 unit 使用空的 capability bounding/ambient set、`NoNewPrivileges=yes`、`PrivateDevices=yes`、只读系统与 home 隔离、私有临时目录、受限 `/proc`、address-family allowlist 和 system-call allowlist。Spike 只能写 systemd 明确创建的三个目录。默认 mixed port 6152 不需要特权。

确实需要监听 1–1023 端口时，仅在审查后用 drop-in 授予 `CAP_NET_BIND_SERVICE`：

```ini
[Service]
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
```

不要为普通代理添加 `CAP_NET_ADMIN`、关闭 `PrivateDevices` 或使用 root。

### 启用 TUN IPv4 TCP/UDP 与可选路由

当前 `run --tun` 创建或复用命名 TUN，并转发已经进入设备的无分片 IPv4 TCP/UDP；默认仍不添加 route/rule/nft。需要启用或验证这一边界时，用 drop-in 明确开放单个设备和 `CAP_NET_ADMIN`，并重写 `ExecStart`：

```ini
[Service]
ExecStart=
ExecStart=/usr/local/bin/spike --cache-dir /var/cache/spike --state-dir /var/lib/spike --runtime-dir /run/spike run --file /etc/spike/profile.conf --api-socket --tun
ExecStopPost=/usr/local/bin/spike --state-dir /var/lib/spike capture-recover --file /etc/spike/profile.conf
PrivateDevices=no
DevicePolicy=closed
DeviceAllow=/dev/net/tun rw
CapabilityBoundingSet=CAP_NET_ADMIN
AmbientCapabilities=CAP_NET_ADMIN
```

`spike` user 不需要改成 root。启动前运行 `sudo -u spike /usr/local/bin/spike doctor -f /etc/spike/profile.conf --gateway` 并不能继承 unit 的 ambient capability；应在服务启动日志或等价的 systemd transient test 中验证有效权限。新建 non-persistent TUN 会在正常 stop、启动后续阶段失败或进程 crash 关闭 FD 时由 kernel 删除；严格匹配后复用的外部 persistent TUN 不会被 Spike 改写或删除。

需要事务式安装 Profile 的 IPv4 capture plan 时，可在 `ExecStart` 末尾追加 `--tun-auto-route`。它依赖 `iproute2`，默认使用 table `20260`、priority `10000`，并把 crash recovery journal 写入 `StateDirectory=spike`；可用 `--tun-route-table` / `--tun-route-priority` 为多实例划分范围。reload 失败恢复旧 plan，正常 stop 删除 Spike 创建的对象，SIGKILL 后由同一 unit 的重启先清残留再幂等应用；外部对象不会被 flush。

把服务用作 LAN gateway 时，必须同时追加 `--tun-auto-route --gateway-interface <LAN_IFACE>`；可重复追加 `--gateway-client-cidr <CIDR>` 收窄来源。没有 interface 时仍是 local-only；interface 存在但没有显式 CIDR 时，`gateway-restricted-to-lan=true` 的默认双栈 LAN 集合生效。Spike 会在启动/reload 验证 interface 存在，并按启用的 capture 地址族与 client CIDR 要求 `net.ipv4.ip_forward=1` 和/或 `net.ipv6.conf.all.forwarding=1`，但不会修改 sysctl，也不配置宿主 FORWARD firewall。保留专用 `spike` system user 会让代理端点、DNS 和 provider/include 下载绕过 capture；但同 namespace 内共享该 UID 的任何其他进程也会被排除，不应复用这个运行账号。

### 启用 TPROXY IPv4/IPv6 TCP/UDP

TPROXY 不需要关闭 `PrivateDevices`，也不需要 `/dev/net/tun`。transparent listener 需要有效 `CAP_NET_ADMIN` 或 `CAP_NET_RAW`；managed nft/rule/route 必须使用 `CAP_NET_ADMIN`。以下 drop-in 保留专用非 root `spike` 用户，并让 Spike 成为 owner：

```ini
[Service]
ExecStart=
ExecStart=/usr/local/bin/spike --cache-dir /var/cache/spike --state-dir /var/lib/spike --runtime-dir /run/spike run --file /etc/spike/profile.conf --api-socket --tproxy-port 6154 --tproxy-mode managed
ExecStopPost=/usr/local/bin/spike --state-dir /var/lib/spike capture-recover --file /etc/spike/profile.conf
CapabilityBoundingSet=CAP_NET_ADMIN
AmbientCapabilities=CAP_NET_ADMIN
```

默认 `--tproxy-port` 是 manual 模式，只绑定 transparent socket，不修改内核；可由已有 nft 管理器应用 `spike tproxy-plan` 的 JSON/脚本。manual stop 不删除外部规则，Profile 中 capture prefix 变化也必须由外部 owner 同步。managed 模式要求 `iproute2` 与 `nftables`，在 `/var/lib/spike/linux-tproxy/` 保存私有 recovery journal，reload 原子替换 owner table，SIGTERM 在停 listener 前精确回滚，SIGKILL 后由 `Restart=on-failure` 的下一次启动恢复。

多实例必须使用不同的 `--tproxy-mark`、`--tproxy-route-table`、`--tproxy-rule-priority` 和 state directory。1–1023 的 listener 或 UDP 原目标还可能需要 `CAP_NET_BIND_SERVICE`。TUN 的双栈 echo 转发使用 Linux datagram ping socket；非 root service 的 GID 必须包含在 `net.ipv4.ping_group_range`。Profile 的 `ipv6-vif=off` 保持 IPv4-only；非 off 时 managed 模式使用 `table inet` 和分族 rule/route。用作 gateway 时必须在 `ExecStart` 追加显式 `--gateway-interface` 和可选双栈 `--gateway-client-cidr`，并预先启用所需地址族的 forwarding sysctl。Managed nft plan 会拒绝 Spike capture 范围外的 interface/source 并记录限速日志，但不会替代宿主 FORWARD firewall；仍应先在隔离 network namespace 验证。

`ExecStopPost` 在正常停止时是无状态 no-op，在主进程异常退出且没有立即重启时会精确恢复 journal 中的受管 route/nft 资源。它继承 unit 的 `User=`、network namespace 和 capability，必须与 `ExecStart` 使用完全相同的 Profile 路径与 state root。OpenWrt procd 可在确认主进程已退出后调用同一命令；若实例仍在运行，journal lock 会阻止误清理。

## 卸载与数据保留

先停止并禁用，再删除这组明确安装的文件：

```bash
sudo systemctl disable --now spike.service
sudo rm -f /etc/systemd/system/spike.service
sudo rm -f /usr/local/lib/sysusers.d/spike.conf
sudo rm -f /usr/local/lib/tmpfiles.d/spike.conf
sudo rm -f /usr/local/bin/spike
sudo systemctl daemon-reload
```

stop 会自动移除 `/run/spike`。Profile、cache、state 和 system user 默认保留，便于升级或重装；需要 purge 时，应在移除 unit 前、确认不再需要数据后使用 `systemctl clean --what=cache,state spike.service`，再单独处理 `/etc/spike/profile.conf`。

默认显式代理 unit 没有 `CAP_NET_ADMIN`、看不到宿主设备，也没有任何 route/nft lifecycle hook；启动、停止和卸载都不会创建或遗留系统路由。只有管理员明确安装上述 TUN/TPROXY drop-in 并选择 managed 参数时，Spike 才承担对应 route/nft 的事务式应用、正常回滚和 crash recovery。
