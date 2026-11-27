# 容器部署

Spike 提供一个可从仓库根目录构建的 multi-stage 镜像。builder 使用与 `Cargo.toml` 一致的 Rust 1.99.0，最终层基于 Debian bookworm slim；两个 Docker Official Image 都同时固定可读 tag 和多架构 manifest digest，BuildKit Dockerfile frontend 也固定 digest。

最终镜像只复制 strip 后的 `spike` 二进制，不包含 Cargo、编译器或源码。默认以固定 UID/GID `65532:65532` 运行，PID 1 直接执行 Spike 并接收 `SIGTERM`，不经过 shell wrapper。

## 构建

```bash
docker build \
  --build-arg VERSION=0.1.0-beta.2 \
  --build-arg REVISION="$(git rev-parse HEAD)" \
  --tag spike:local \
  .
```

基础镜像 digest 是供应链输入，不应只把 tag 改到新版本。升级时需同时核对 Docker Official Image 的多架构 index、更新 tag/digest，并运行下文的 read-only smoke test。

## 显式代理：非 root + 只读 rootfs

默认命令等价于：

```text
spike run --file /config/profile.conf
```

默认只在容器 loopback 上监听。容器需要把显式代理发布到宿主机时，必须显式改为 `0.0.0.0`，并同时提供 `--proxy-auth`，或在 Profile 中设置 `proxy-restricted-to-lan=true`；否则 Spike 会在绑定任何 listener 或启用 capture 前拒绝启动。下面的基线使用共享认证，并且只把端口发布到宿主机 loopback：

```bash
docker volume create spike-cache
docker volume create spike-state
docker volume create spike-runtime

export SPIKE_PROXY_AUTH='alice:replace-with-a-strong-password'

docker run --rm \
  --name spike \
  --read-only \
  --cap-drop ALL \
  --security-opt no-new-privileges=true \
  --mount type=bind,src="$(pwd)/profile.conf",dst=/config/profile.conf,readonly \
  --mount type=volume,src=spike-cache,dst=/var/cache/spike \
  --mount type=volume,src=spike-state,dst=/var/lib/spike \
  --mount type=volume,src=spike-runtime,dst=/run/spike \
  --publish 127.0.0.1:6152:6152 \
  spike:local \
  run --file /config/profile.conf --listen 0.0.0.0 \
  --proxy-auth "${SPIKE_PROXY_AUTH:?}"
```

若 Profile 已启用 `proxy-restricted-to-lan=true`，可以省略 `--proxy-auth`；Wi-Fi/LAN share listener 继续使用其固定的 LAN 来源检查。认证凭据会出现在容器进程参数中，应由受控部署环境注入，不要写入镜像或公开 manifest。

Dockerfile 已声明三个 writable volume；显式命名是为了让 cache/state 生命周期可控，并使 `/run/spike` 在只读 rootfs 下仍可写。容器内环境映射如下：

| 用途 | 环境与有效目录 | 建议生命周期 |
|------|----------------|--------------|
| remote cache / GeoIP | `XDG_CACHE_HOME=/var/cache` → `/var/cache/spike` | 可删除、可跨重启复用 |
| group selection state | `XDG_STATE_HOME=/var/lib` → `/var/lib/spike` | 持久化 |
| transient runtime | `XDG_RUNTIME_DIR=/run` → `/run/spike` | 临时 volume |

若改用 host bind directory，宿主机必须预先把三个目录授予 UID/GID 65532，且 mode 建议为 `0700`。不要让 cache/state/runtime mount 指向 `/config`。在启用 SELinux 的宿主机上，还需按运行环境为 bind mount 添加合适的私有 relabel。

通过镜像名后的参数可完整替换默认 `CMD`，但无需重复 entrypoint：

```bash
docker run --rm ... spike:local \
  run -f /config/profile.conf --listen 0.0.0.0 --http-port 8080 \
  --proxy-auth "${SPIKE_PROXY_AUTH:?}"
```

## HEALTHCHECK

内置 HEALTHCHECK 验证容器 PID 1 仍是 `/usr/local/bin/spike`。它不依赖某个 Profile 固定 data/API 端口，因此用户修改 listener 或关闭控制 API时不会产生假阴性；间隔 30 秒、超时 3 秒、启动宽限 5 秒、连续失败 3 次标记 unhealthy。

这是进程 liveness，不是数据面 readiness。运行时 readiness 由控制 API 的 `GET /ready` 提供；它验证事务 snapshot、预期数据 listener、TUN/TPROXY capture 任务和 shutdown 状态。`200` 表示 `ready` 或仍可服务的 `degraded`，`503` 表示 `not_ready`。远程 provider 刷新失败只会在旧 snapshot 继续服务时标记 `degraded`，不会让编排器重启进程。该路由与其他控制 API 使用完全相同的 Bearer/Basic 认证。

从同一可信网络 namespace 或运维容器探测时，可以使用：

```bash
curl --fail --silent --show-error \
  --header "Authorization: Bearer ${SPIKE_API_SECRET:?}" \
  http://127.0.0.1:6170/ready
```

Spike 的最小镜像不内置 curl，内置 Docker `HEALTHCHECK` 因此仍只检查 PID 1 liveness。不要把 `/health` 用作 Kubernetes readinessProbe：它有意在 listener 尚未就绪或正在关闭时继续返回存活。

## Kubernetes readinessProbe

Kubernetes 的原生 HTTP probe 从 kubelet 访问 Pod IP，因此控制 API 必须监听非 loopback 地址。Spike 要求这种 TCP API 配置携带非空密码；namespace、NetworkPolicy 或“仅供 Pod 内使用”的约定不能替代该启动门槛。

```yaml
ports:
  - name: control
    containerPort: 6170
readinessProbe:
  httpGet:
    path: /ready
    port: control
    httpHeaders:
      - name: Authorization
        value: Bearer <deployment-injected-password>
  periodSeconds: 5
  timeoutSeconds: 2
  failureThreshold: 3
```

Kubernetes `httpGet.httpHeaders.value` 不能直接引用 Secret；不要把长期凭据硬编码进公开 manifest。应由受控部署模板注入受限凭据，或使用带 curl/wget 的同 Pod probe sidecar 从 loopback/Unix socket 发起认证请求。不要把控制 API 发布成 Service、NodePort 或公网端口；它目前仍是明文 HTTP。

`startupProbe` 可以使用相同的 `/ready` 路径和更宽松的失败阈值；`livenessProbe` 应继续采用 PID/进程检查，避免暂时的 listener 或 capture 故障触发破坏性的重启循环。

## TUN / TPROXY 权限

当前镜像默认丢弃全部 Linux capabilities，显式 HTTP/SOCKS5/mixed 代理不需要 root。不要使用 `--privileged`。

启用 TUN 设备生命周期时，最小 Docker 授权形态为：

```bash
docker run --rm \
  --read-only \
  --user 0:65532 \
  --cap-drop ALL \
  --cap-add NET_ADMIN \
  --security-opt no-new-privileges=true \
  --device /dev/net/tun:/dev/net/tun \
  ... \
  spike:local \
  run -f /config/profile.conf --tun
```

默认示例不会修改 route。若要让 Spike 事务式安装 Profile 的 capture plan，在最后追加 `--tun-auto-route`；配置 TUN IPv6 address 时会同时安装分族的 IPv6 route/rule。镜像内已包含固定版本 `iproute2`，默认使用 route table `20260` 和 policy-rule priority `10000`。多实例必须通过 `--tun-route-table` / `--tun-route-priority` 分配互不冲突的范围，并分别持久化 `/var/lib/spike`，以便 crash 后恢复 journal。

不要使用 `--privileged`。Docker 对镜像默认 UID 65532 执行 `--cap-add NET_ADMIN` 时只扩大 bounding set，不会自动给进程 effective capability；所以上述 Docker CLI 示例显式覆盖为 UID 0，但仍 drop `ALL`、只加 `NET_ADMIN` 并启用 `no-new-privileges`。如果部署平台能为非零 UID 安全注入 ambient/effective `CAP_NET_ADMIN`，可以保留 65532；必须从容器内验证 `CapEff` 或实际启动结果，不能只根据 manifest 推断。

只有 listener 或 TPROXY UDP 原目标使用 1–1023 端口时才额外添加 `--cap-add NET_BIND_SERVICE`；默认 6152/6154 不需要。Kubernetes 应继续使用 `readOnlyRootFilesystem: true`、drop `ALL` 后仅 add `NET_ADMIN`，并通过 device plugin 或受控 runtime 暴露 `/dev/net/tun`；`runAsNonRoot`/`runAsUser` 的选择取决于该 runtime 是否真的把 capability 赋给非零 UID。`spike doctor --gateway` 可核对部署后的 capability 和设备访问。

`run --tun` 会创建 non-persistent `spike0`、设置 MTU 1500 和 `198.18.0.1/15`，或按 `--tun-name`、`--tun-mtu`、`--tun-address` 覆盖。`ipv6-vif=auto|always` 可按宿主能力配置默认 `fd00:6152::1/64`，`--tun-ipv6-address` 可显式覆盖。容器退出会关闭 FD 并删除 Spike 新建的接口及其隐式 address routes；预先创建的 persistent TUN 只有在所需 IPv4/IPv6 配置完全匹配时才会复用，且退出后保留。

Spike 会读取已进入该设备的 IPv4/IPv6 TCP/UDP，并接入现有 DNS、规则、group 和 outbound；`hijack-dns` 可截获两族匹配的 UDP/TCP DNS，fake A/AAAA 映射会分别持久化。两族入站 fragment 都会在进入 transport/router 前有界重组，拒绝重叠和异常片段。默认开启的 `icmp-forwarding` 还会用 Linux IPv4/IPv6 datagram ping socket 直连转发 echo；非 root runtime 的 GID 必须落在宿主或该 network namespace 的 `net.ipv4.ping_group_range` 中，否则 TUN 启动明确失败。以 `spike doctor -f /config/profile.conf --gateway` 检查宿主环境时，缺失 TUN、`CAP_NET_ADMIN`、forwarding、`ip` 或 `nft` 会失败。镜像固定安装 `iproute2 6.1.0-3` 与 `nftables 1.0.6-2+deb12u2`。

`--tun-auto-route` 会在容器所在 network namespace 中接管默认 IPv4 流量，而不是宿主 namespace。正常退出和 reload 会事务回滚，SIGKILL 后由同一 Profile、state volume、namespace 中的下次启动恢复；外部 route/rule 不会被 flush。托管路由的第一条 rule 会把 Spike 有效 UID 的 IPv4 socket 送回 `main` table，统一覆盖代理端点、DNS、provider/include 下载与 probe。这是 UID 边界：以 root 运行时，同 namespace 的所有 UID 0 socket 也会绕过 capture，因此应保持一容器一进程。

### TPROXY

TPROXY 不需要 `/dev/net/tun`，但 transparent socket 至少需要有效 `NET_ADMIN` 或 `NET_RAW`；managed 模式修改 nft/rule/route，所以推荐只授予 `NET_ADMIN`。先用默认 manual 模式让外部网络控制器持有 kernel state：

```bash
docker run --rm \
  --read-only \
  --user 0:65532 \
  --cap-drop ALL \
  --cap-add NET_ADMIN \
  --security-opt no-new-privileges=true \
  ... \
  spike:local \
  run -f /config/profile.conf --tproxy-port 6154
```

只有明确让 Spike 成为该 namespace 的 nft owner 时才追加 `--tproxy-mode managed`。managed 模式创建一个带唯一 comment 的私有 nft table，并为每个启用地址族创建一条完整 mark rule 和一个 local route；`ipv6-vif=off` 使用 `table ip`，非 off 使用双栈 `table inet`。reload 原子替换 table，SIGTERM 精确回滚，SIGKILL 后从 `/var/lib/spike/linux-tproxy/` journal 恢复。多实例必须分配不同的 `--tproxy-mark`、`--tproxy-route-table` 和 `--tproxy-rule-priority`，并使用独立 state volume。

默认 bridge 容器只改变自己的 network namespace；它不会透明接管宿主或其他容器的流量。将 TPROXY 用作宿主网关通常需要经过审查的 host networking 或显式把 veth/转发流量送入该 namespace，这会扩大 nft 影响范围。必须追加 `--gateway-interface <IFACE>` 才会接纳 forwarded client；可用重复的双栈 `--gateway-client-cidr` 收窄来源，runtime 还按启用的 capture 地址族与 client CIDR 要求该 namespace 的 `net.ipv4.ip_forward=1` 和/或 `net.ipv6.conf.all.forwarding=1`。这些边界限制 Spike capture，不替代宿主 FORWARD firewall；不要为此使用 `--privileged`。

## WireGuard TCP 内存预算

WireGuard 用户态 TCP netstack 按 `effective_ram / 16` 自动推导进程级缓冲总预算，默认钳位在 `32 MiB`–`512 MiB`（无法读取内存时回退 `64 MiB`）。在 Linux 容器中，`effective_ram` 取宿主机 `/proc/meminfo` `MemTotal` 与沿 `/proc/self/cgroup` 祖先链读取到的 cgroup 限额的较小值，同时支持 cgroup v2（`memory.max`、`memory.high`）和 cgroup v1（`memory.limit_in_bytes` 与 `memory.stat` 中的 `hierarchical_memory_limit`），配置 Docker `--memory` 或 Kubernetes `resources.limits.memory` 后不会按宿主机总内存过分配。

缓冲大小与并发数随有效内存单调扩展：

- `< 2 GiB`（预算 `< 128 MiB`）：outbound/inbound 单连接收发缓冲分别为 `128 KiB` / `64 KiB`，inbound 固定保留 `64` 条保底连接（`8 MiB`），其余归 outbound 池（`512 MiB` 内存下 `96` 条，`1 GiB` 下 `224` 条）。
- `2`–`4 GiB`（预算 `128`–`256 MiB`）：保持 `480` 条 outbound 与 `64` 条 inbound 保底并发不变，单连接缓冲按 `4 KiB` 对齐平滑放大至 `256 KiB` / `128 KiB`（inbound 保留池同步升至 `16 MiB`）。
- `> 4 GiB`（预算 `> 256 MiB`）：维持 `256 KiB` / `128 KiB` 缓冲与 `64` 条 inbound 保底，并继续扩展 outbound 并发（`8 GiB` 及以上为 `992` 条）。在 `3`–`7 GiB` 区间内，`3`–`4 GiB` 优先换取更高单流窗口吞吐，`5`–`7 GiB` 再以大缓冲向上扩展并发。
- 任一档位下，inbound 用满 `64` 条保底后最多非阻塞借用 outbound 池的 `25%`，确保 outbound 至少保留 `75%` 容量。

如需针对特定并发或大带宽场景手动覆写预算，可注入环境变量 `SPIKE_WIREGUARD_TCP_BUFFER_BUDGET_MIB`（正整数 MiB，有效值钳位在 `32`–`1024` MiB；设为 `1024` 时 outbound 可达 `2016` 条并发；`0`、负数或非数字值会记录 `warn` 并回退自动探测）：

```bash
docker run --rm \
  --env SPIKE_WIREGUARD_TCP_BUFFER_BUDGET_MIB=256 \
  ... \
  spike:local run --file /config/profile.conf
```

首次初始化 WireGuard netstack 时，Spike 会输出一条 `info` 日志 `initialized WireGuard TCP buffer budget`，记录来源（`auto`/`env`）、宿主机与 cgroup 内存探测值、各池字节数（含 `inbound_borrow_cap_bytes`）、单连接缓冲大小以及 `max_outbound_streams`、`guaranteed_inbound_streams`、`max_inbound_streams`，便于在容器启动日志中直接核对生效配额。

## 验证镜像合同

CI 会构建镜像并验证：

- 默认用户为 `65532:65532`；
- `HEALTHCHECK` 与 `SIGTERM` metadata 存在；
- `--read-only --cap-drop ALL --security-opt no-new-privileges=true` 下能启动；
- `/tmp` 等 rootfs 路径不可写，而三个 XDG volume 可写；
- 固定 Profile 以只读 bind mount 加载。

本地可复用同一约束运行：

```bash
docker build --tag spike:smoke .
docker run --detach --name spike-smoke \
  --read-only --cap-drop ALL --security-opt no-new-privileges=true \
  --mount type=bind,src="$(pwd)/testdata/fixtures/synthetic/run-mvp.conf",dst=/config/profile.conf,readonly \
  spike:smoke
docker inspect --format '{{.State.Health.Status}}' spike-smoke
docker exec spike-smoke id
docker rm --force spike-smoke
```
