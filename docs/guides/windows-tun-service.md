# Windows TUN service

`spike-service.exe`（crate `spike-win-service`）是 Windows 增强模式的特权
组件，以 LocalSystem 服务 `SpikeTun` 运行。它只负责 Wintun 网卡、路由和
系统 DNS 接管；规则、DNS 解析和出站仍全部在应用进程内的 Spike Core 中执行。

## 安装布局

服务、应用与驱动库必须位于同一个管理员可写、普通用户只读的目录（例如
`C:\Program Files\Spike`）：

| 文件 | 说明 |
|------|------|
| `Spike.exe` | 应用；服务只接受该路径下同一文件发起的会话请求 |
| `spike-service.exe` | 服务 |
| `wintun.dll` | Wintun 0.14.x 签名驱动库；只从服务目录或 System32 加载 |

```powershell
spike-service.exe install     # 安装或更新服务路径并启动（需管理员）
spike-service.exe stop        # 停止服务并等待网络恢复
spike-service.exe uninstall   # 停止并删除服务
spike-service.exe debug       # 开发用：前台运行，回车停止
```

升级顺序为 `stop` → 替换文件 → `install`。

`install` 会先检查服务目录和其中已存在的上述文件：所有者必须是 SYSTEM、
Administrators 或 TrustedInstaller，且 DACL 不向其他主体授予写入、删除或改权限
（仅继承项不计）；否则拒绝注册服务。应用可在请求提权前调用
`spike_win_service::windows::layout::check` 提前给出说明。

## 会话合同

控制管道为 `\\.\pipe\spike-tun-service`，每条消息是 4 字节大端长度加一个
JSON 值。除 `version` 外，调用方进程映像必须与服务目录中的 `Spike.exe` 是
同一文件（卷序列号与文件 ID 相同）。应用连接后必须用
`GetNamedPipeServerProcessId` 确认对端是正在运行的 `SpikeTun` 服务。

1. `prepare`：重新校验 Core 生成的 TUN plan，确认物理出口持有首选 IPv4
   默认路由，创建 `Spike` 网卡（MTU、地址、接口 metric 1、DNS
   `198.18.0.2`），把数据管道的一端复制进应用进程。此时不改路由和 DNS。
2. 应用把该句柄交给 Core 的 packet pipe attach。
3. `activate`：先把要添加的物理侧排除路由写入恢复日志
   `HKLM\SOFTWARE\Spike\Service\Recovery`，再添加路由，然后写入本地 NRPT
   catch-all 规则。任一步失败都会回滚；回滚失败时报告 `recovery_failed`。
4. `validate`：确认数据桥仍在运行、物理网络未变化、日志中的路由和 NRPT
   规则仍在。失败时应用应重启增强模式。
5. `stop`，或控制连接因任何原因关闭：删除日志中记录的路由和 NRPT 规则，
   然后关闭网卡；网卡上的地址和路由随之消失。

TUN 内的 ICMP/ICMPv6 echo 由应用进程内的 Core 用 ICMP helper API
（`IcmpSendEcho2Ex` / `Icmp6SendEcho2`）以物理出口的首选地址为源发送，
因此不会回到 Spike 网卡；不经过代理策略。

SUBNET 规则与分组所需的 SSID/BSSID 由 Core 通过 WLAN API 读取默认出口
（仅 Wi-Fi 网卡）的当前关联；WLAN 关联、断开和漫游通知与 IP Helper 通知一起
触发网络变化。Windows 11 的定位隐私关闭时 WLAN API 返回拒绝，SSID/BSSID
保持未知，`network_summary` 报告 `wifi_access: denied` 并给出警告，应用可据此
引导用户打开“设置 › 隐私和安全性 › 位置”。环境变量 `SPIKE_SSID` /
`SPIKE_BSSID` 仍优先。

已有接口（局域网或其他 VPN）上已存在的同前缀排除路由会被保留，既不重复
添加也不记入日志。存在组策略下发的 NRPT 规则时，本地规则会被系统忽略，
服务改为只依赖网卡 DNS 与 metric，`activate` 返回 `adapter_only`。

## 日志

服务把启动、停止、会话准备/激活/结束、拒绝的请求及失败原因写入“Windows
日志 › 应用程序”，来源为 `SpikeTun`（`install` 注册，`uninstall` 删除；消息
文件借用系统自带 .NET Framework 4.8 的 `EventLogMessages.dll`）。周期性
`validate` 只在失败时记录。日志不含配置内容，但路由失败的原因会带出该路由
前缀（例如代理服务器的排除路由），分享日志前需留意。`debug` 模式同时输出
到控制台。

```powershell
Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='SpikeTun'} -MaxEvents 50
```

## 崩溃恢复

服务启动时先按恢复日志清理残留路由和 NRPT 规则；日志未能清理时拒绝新会话，
并在下一次请求或服务重启时重试。服务被终止时网卡由系统随句柄一起移除；
服务配置了失败后 1/5/30 秒自动重启，以便尽快执行恢复。

## 验证状态

- 会话事务、回滚、日志与路由规划的单元测试在任意平台运行：
  `cargo test -p spike-win-service`。
- Windows 代码路径以 `cargo xwin clippy --target x86_64-pc-windows-msvc`
  编译检查；CI 的 `Windows cross-check` 任务在 Linux runner 上执行同一检查。
- 真实 Windows 主机上的网卡创建、路由、NRPT 生效与清理、崩溃恢复和
  吞吐仍需单独验收，结论不能由编译检查替代。
