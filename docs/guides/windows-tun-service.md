# Windows TUN service

`spike-service.exe`（crate `spike-win-service`）是 Windows 增强模式的特权
组件，以 LocalSystem 服务 `SpikeTun` 运行。它只负责 Wintun 网卡、路由和
系统 DNS 接管及会话内 IPv4 网关转发；规则、DNS 解析和出站仍全部在应用进程内的 Spike Core 中执行。

协议 v2 增加会话内的 IPv4 网关转发，不修改 IPv6 forwarding 或 RA。应用先查询 `version`
确认协议至少为 2，再发送 `{"command":"set_gateway","enabled":true}`；旧服务可继续处理
已有命令，网关请求在客户端明确报告需要更新服务，不发送未知命令或断开现有会话。
网关请求仍绑定已认证的原会话连接，不接受接口名、LUID 或其他任意系统设置。

开启要求会话已 `activate`，并复核物理网络。服务读取物理出口和 Wintun 接口的 IPv4
`ForwardingEnabled`：原本开启的视为他人所有，不修改也不记录；其余先把 LUID 追加到同一
`HKLM\SOFTWARE\Spike\Service\Recovery` 日志的 `forwarding` 数组并 flush，再开启并读回确认。
系统调用使用 GetIpInterfaceEntry/SetIpInterfaceEntry，保留其他接口属性。
回复 `{"result":"gateway","enabled":true}` 表示本会话的网关转发准备完成。

`enabled:false` 恢复本会话记录的转发，返回 gateway/false；他人原本开启的接口仍保持开启，
因此该回执不是对系统全局 forwarding 的宣称。网关开关失败仅回滚网关记录，不结束 TUN 会话。
恢复失败保留剩余日志可重试；关闭会话、连接断开、停止服务与服务重启均先恢复这些记录，
接口已消失或已关闭视为已恢复。旧日志没有 forwarding 字段时按空数组读取。
应用的数据准入顺序为：服务开启转发 → Core `set_gateway(true)`；关闭则相反。Core 开启失败时
应用应关闭服务转发，增强模式继续工作。新服务会话默认不开网关。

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
