# Surge 配置兼容性

> 状态：Beta 预发布，按 2026-08-16 的运行时代码与官方手册快照复核。
>
> 本文描述“配置写进去后是否会影响 Spike 运行时”，不是 Surge 官方能力清单。

Snell v4 的 `obfs=ech-tls` 是独立的 Experimental 数据平面扩展，不在普通 Snell 的 Stable 互操作承诺内。
仅支持版本 4 与有效 ECHConfigList；`obfs-host` 为 SNI 和验证名（默认 server），拒绝 `obfs-uri`。
固定 TLS 1.3／ALPN、Identity v2、UDP 和有界复用已接线，未执行真实节点互操作；
详见 [Snell ECH-TLS 使用与限制](../guides/snell-ech-tls.md)。

| 扩展参数 | 兼容状态 | 行为与证据 |
|---|---|---|
| `ech-config` | 🟡 部分生效 | 仅 Snell v4 ECH-TLS 使用标准 Base64 ECHConfigList；实现有离线向量和 mock 测试，外层 ALPN 可见，外部互操作未确认 |

MITM 的 HTTP/2 路径在上游正文提前结束时将捕获记录标为失败、响应正文截断，并重置该响应流，不发送正常 END_STREAM；流式路径保留已收到的正文前缀。可解码但缺失必需伪头的畸形请求由 h2 重置该 stream，同连接其他请求继续处理；连接级帧或 HPACK 解码错误仍按 h2 的连接错误处理，不伪装为可恢复请求。

私有托管配置转换的图计划支持没有 include 的单文件根：内部 seed 保留原根正文且不创建额外分离文件，沿用完整来源 / 缓存绑定、检查点、提交及撤销核验。普通解除同步仍拒绝空 section 选择；托管根存在 include 时也不能用空列表绕过物化。此项只补齐编辑事务的计划范围，不改变 Profile 展开、条件冻结或数据面行为，不代表真实崩溃 / 断电恢复已验收。

私有节点编辑元数据 `optional_credentials` 为 HTTP / HTTPS / HTTP/2 CONNECT / MASQUE / SOCKS5 / SOCKS5-TLS 标识可选的用户名和密码，为 SSH 标识可选的密码，仅供空白表单提示。SSH 用户名仍必填，密码或私钥仍必须提供其一。元数据不填入凭证、不更改声明或认证校验；其他协议不从语法必填列表反向推断凭证可选性。

SSH 节点编辑元数据提示空闲超时默认 180 秒，与现有运行时默认一致；仅用于未声明字段的提示，不写入配置或覆盖显式值。

带 `ip-version` 编辑字段的节点，其私有编辑元数据提示默认 `dual`（IPv4 和 IPv6），与现有出站策略默认一致；不为没有该控件的类型添加提示，不写入缺省参数或覆盖显式空值 / 策略。此项不改变全局 IPv6 开关或实际选址行为。

私有策略组编辑元数据 `group_schema.creation_types` 提供新建组的六种规范类型；`types` 仍包含 `ssid`、`url` 旧版别名，供现有声明编辑和保留。该元数据只区分新建表单候选，不改变 Profile 解析、校验、序列化或运行时对旧版类型的支持。

`group_schema.types[].primary_parameters` 标识各类型编辑器的常用字段，供薄客户端将其余字段放入高级区域。手动组为 hidden / underlying-proxy；自动测速、故障转移、负载均衡分别包含其测试控制，no-alert 只在前两者的常用区域；Smart 为 hidden / underlying-proxy / policy-priority / evaluate-before-use；Subnet 为 hidden / default，旧版别名复用对应分类。分类参考 [Surge 自动测速](https://manual.nssurge.com/policy-groups/url-test.html)、[负载均衡](https://manual.nssurge.com/policy-groups/load-balance.html)、[Smart](https://manual.nssurge.com/policy-groups/smart.html) 和 [Subnet](https://manual.nssurge.com/policy-groups/subnet.html) 文档，仅表达编辑强调程度，不是有效性或运行能力清单：全部原 schema、显式高级值、重复及未知参数仍由既有 codec 保留，不移除 Spike 自身支持的历史参数或扩展。

`group_schema.parameter_defaults` 为外部策略的 `update-interval` 提供默认 86400 秒的显示提示，与 runtime 共享默认常量。提示不写入配置，也不覆盖显式值；省略该参数仍采用默认周期，不表示停止自动更新。

`group_schema.types[].editor_parameters` 指定各类型表单自动提供的字段。Subnet 与旧版 SSID 只提供 default / cellular / hidden / icon-url，不自动生成普通组的外部来源、测速或代理链字段；网络条件仍是有序参数。其他类型沿用原类型字段与通用字段。该清单不删除已有声明，也不改变解析、序列化、校验或运行时语义。

私有 `group_member_selection {definition}` 为新建组的成员步骤返回 `can_continue`：要求成员的类型须至少声明一个成员，或启用 include-all-proxies、非空 include-other-group / policy-path 来源；Subnet 不要求成员。检查不加载来源、不保证筛选后的成员数量或引用有效性，也不发布配置。现有 Profile 空组警告及 runtime 回退行为不变，最终保存仍执行原校验。

私有 `group_network_conditions {definition}` 返回 Subnet / SSID 的有序条件、原参数索引和 `supported`，保留重复表达式；default / cellular / hidden / icon-url 是普通参数，其余键按现有运行时规则分类为网络条件。`replace_group_network_conditions {definition,conditions}` 接受完整的表达式 / 策略列表，用于新增、删除、编辑和排序：复用原条件位置，超出的条件追加在末尾，普通参数的值与相对顺序、组类型原文及成员保持。表达式复用现有校验，拒绝空策略和无法无损序列化的字段；策略存在性仍由最终来源保存校验。这些离线接口不求值网络条件、不写文件或重载，其他类型拒绝条件替换；不构成 Mac 原生列表或真实保存验收证据。

Spike 接受 Surge 风格的 `.conf` / `.sgmodule` 语法，但“能解析”不等于“已实现”。部署前应先运行：

```bash
spike check -f profile.conf --compat
```

当前 `--compat` 报告会对 Profile 实际使用的 directive、section、`[General]` key、rule 与 modifier、group 与参数、proxy type 与参数输出 `active`、`partial`、`parse-only` 或 `unsupported`，并附来源与原因。本文提供完整能力基线，机器报告只列当前 Profile 实际使用项。

`check --compat` 的 JSON 也包含校验警告总数 `validation_warning_count` 和前 64 项 `validation_warnings`。每项只有行号 `line`（没有行号时为 null）和分类 `code`（`yaml_conversion` 或 `profile_warning`）。警告不改变退出码。调用方应分别检查校验警告和能力摘要。

CI 可让非运行能力直接导致检查失败，并单独决定如何处理部分支持项：

```bash
# parse-only / unsupported 返回 1；partial 只告警
spike check -f profile.conf --compat-strict --compat-partial warn

# partial 也返回 1
spike check -f profile.conf --compat-strict --compat-partial error
```

`--compat-partial` 可取 `ignore`（默认）、`warn` 或 `error`。不传这些严格选项时，现有 `check` 的退出行为不变；单独使用 `--compat` 只打印 JSON 报告。严格检查不会改变 requirement 标记仍然“只解析、不求值”的行为；platform-only 标记按当前平台求值，报告为生效。

若要在部署前查看最终监听、DNS、outbound、group 选择、展开后的本地规则、provider 与运行参数，可输出稳定的脱敏 JSON：

```bash
spike effective -f profile.conf --select PROXY=HK
```

该命令接受 `--listen`、主要代理/API 端口、`--proxy-auth` 和 `--select` 覆盖，但不会 bind 端口或启动 provider 后台刷新。它会执行与 `run` 相同的公开 listener 安全 gate，因此也会拒绝无认证/无限制的非 loopback 配置。它会按正常 Profile 加载路径获取尚无 fresh cache 的远程 `#!include`。schema v7 同时列出最终 cache/state/runtime 目录与包含 MTProto 在内的有效 TCP listener。password、PSK、token、UUID、private key 和认证 header 显示为 `<redacted>`，远程 URL 只保留无凭据的 origin；控制面与入站认证只报告是否配置，不输出凭据。

部署到 Linux 前可运行 `spike doctor -f profile.conf`，同时验证 Profile/include 权限、实际 listener 端口和访问边界、DNS、TLS 校验、API 暴露和 Linux 运行前置条件；公开显式代理的检查可传与 `run` 相同的 `--proxy-auth`。`--json` 提供稳定 schema v2，`--gateway` 将 TUN/转发依赖提升为必需检查并嵌入 capture dry-run。`spike capture-plan -f profile.conf` 可单独输出规范化的 schema-v1 TUN/gateway 设置。两者都不会改变 route、nftables、capability 或 sysctl，完整边界见 [Linux 部署诊断](../guides/doctor.md)与 [Linux capture plan](../guides/linux-capture.md)。

## 状态定义

| 状态 | 含义 |
|------|------|
| ✅ 生效 | 已解析、校验，并进入当前运行时主路径；只因平台或产品形态取不到的上下文（如未解密 HTTPS 没有 URL、跨三层网关没有邻居 MAC）在说明中注明，不再计为部分生效 |
| 🟡 部分生效 | 常用路径可用，但仍有可补的实现缺口或设计冻结项；清单见[剩余部分生效项](#remaining-partial) |
| 🟠 仅解析 | AST / schema 接受或保留，运行时不会执行对应语义 |
| ❌ 不支持 | 当前不接受，或没有可用的解析与运行路径 |

运行时状态只回答“配置是否生效”，不回答“为什么不生效、以后是否应该实现”。对 🟠/❌ 项目还要看独立的差异归因：

| 差异归因 | 是否属于实现 backlog | 含义 |
|----------|----------------------|------|
| 实现缺口 | 是 | Linux headless / CLI / API 场景同样需要，但当前缺少解析、元数据或运行路径 |
| 范围延期 | 候选 | 技术上适合 headless runtime，但不在当前产品范围；只有重新排期后才成为承诺 |
| 平台不适用 | 否 | 语义依赖 Apple Network Extension、蜂窝网络、系统代理或 macOS/iOS 专有状态，Linux 没有等价运行合同 |
| 产品形态不适用 | 否 | 语义属于 GUI、应用安装/托管、通知、账号或设备生命周期；Spike 的一等界面是 CLI/API，并由 supervisor 管理 |
| 设计冻结 | 否 | 需求仍保留，但求值模型、安全回退或版本来源尚未定稿；冻结期间不得顺带实现 |
| 条件性无效 | 否 | 参数只在特定协议、group 类型或配套开关下有效；应修改配置组合，而不是补 runtime |
| 历史兼容 | 否 | 已废弃、已从当前官方手册移除或仅为旧 Profile 保留；接受它不代表继续复制旧行为 |
| 未知扩展 | 待确认 | 当前手册与 registry 都无法给出稳定语义；默认保留诊断，并由 strict check 阻断 |

### 仅解析与不支持项目的处置

下面是归因的规范清单。后续能力表仍以“生效状态”为主；出现 🟠/❌ 时，以本节判断它是应实现的缺口，还是明确的平台/产品边界。

| 配置面 | 当前状态 | 差异归因 | 处置 |
|--------|----------|----------|------|
| Module 元数据 `#!name` / `#!desc` / `#!system` / `#!arguments` | 🟡 部分生效 | 当前范围 | `.sgmodule` overlay 保留元数据；Control API 返回名称、描述、参数表说明 `#!arguments-desc`、参数默认值与实例覆盖，并返回模块类型、全部 `#!` 头字段、参数名、文件修改时间，以及按已存参数加载后各 section 的生效行（或加载错误）；`GET /modules/detail` 与 `spike module show` 额外返回源码；`spike module list` 每行列出生效状态、名称、来源、类型、被遮蔽标记、`#!version`、修改时间、各 section 加载后的行数（或加载错误）与描述。支持 Surge 当前 `name:default` 加 `{{{name}}}` 写法，也保留 legacy query-string 加 `%name%`；仅替换已声明的大小写敏感参数，未声明占位符和 URL percent 编码保持字面。已安装及本地实例覆盖持久化且可事务式设置或重置；Profile 显式参数优先。运行时加载跳过 `#!system` 未列出当前平台的模块（仅 macOS 构建匹配 `mac`），编辑器仍保留全部模块；`#!requirement` 继续只保留不求值 |
| `#!REQUIREMENT` / `//!REQUIREMENT` | 🟠 仅解析 | 设计冻结 | 保留原文但不求值；在版本变量、未知条件和 fail-closed 语义确定前不进入 backlog |
| `#!MACOS-ONLY` / `#!IOS-ONLY` / `#!TVOS-ONLY` | ✅ 生效 | 当前范围 | 运行时按当前平台跳过不适用的 entry 与 include；macOS 保留 MACOS-ONLY，Linux / Windows 三者都跳过。`parse` 与编辑器仍保留全部行 |
| Module 本地叠加、`%APPEND%` / `%INSERT%` / 参数替换 | ✅ 生效 | 当前范围 | Spike headless 使用 Profile 中显式 `[Module]` enable list 加载同目录树内 `.sgmodule`，并叠加 XDG state 中独立启用的本地实例和已安装远程模块；支持 General/MITM/WireGuard 覆盖或插入/追加，以及 Rule/Script/URL Rewrite/IP Rewrite/Header Rewrite/Host/Panel/Ruleset 前插。MTProto 与仅解析的 Snell Server 整段替换，不继承被覆盖段的字段；后加载模块优先。普通 module rule 仍只允许内置 policy；`#!spike-managed-client-policy=true` 是供受控管理面生成 LAN `SRC-IP` 规则的 Spike 扩展，最终目标 policy 继续由完整 Profile validation 校验。官方同样没有模块签名/信任机制 |
| `#!MANAGED-CONFIG` | ✅ 生效 | 当前范围 | 解析 URL/`interval`/`strict` 并后台有界拉取；成功后校验托管行并原子写回后 reload。下载使用实例缓存目录，不提前写入；根正文随候选资源缓存代和运行快照发布，验证或加载失败保留已发布缓存。候选校验正常完成、失败或任务取消均清理临时候选文件；启动和更新前回收超过 24 小时的残留候选。写回前在根文件旁记录回滚日志，若进程在写回与缓存代发布之间崩溃，下次加载按已发布缓存判断：缓存与根正文一致则保留新正文，否则恢复写回前正文。`#!FORBIDDEN-AUTO-UPGRADE` 见 Profile 元数据表 |
| `[URL Rewrite]`、`[Header Rewrite]` | ✅ 生效 | 当前范围 | HTTP 引擎路径按官方顺序先 Header Rewrite 再 URL Rewrite 再 Body Rewrite 再 Script；HTTPS 仅在 MITM 解密后生效。以 `^` 开头并固定主机名的 URL 模式（如 `^https?://api\.example\.test/`，含 Map Local、Body Rewrite 与 Script `pattern`）对其他主机的请求直接跳过，不运行正则 |
| `[Body Rewrite]` | ✅ 生效 | 当前范围 | UTF-8 regex 与 jq 请求/响应改写在 HTTP 引擎路径生效，读入与改写结果的上限为请求 32 MiB、响应 10 MiB（与官方 macOS 上限一致），结果超限时跳过该次替换；可匹配空串的正则与超过 64 KiB 的替换文本在加载时报错；请求体与响应体都会先合并 chunked 并解除 gzip / deflate / br / zstd 编码后改写，以未编码体和 Content-Length 转发，其他编码、解码失败或超限时原样透传；请求体带 `Expect: 100-continue` 时由 Spike 先回 100 Continue 再读取；非法 JSON 或空 jq 输出保留原文；字段可用双引号或单引号包裹含空格的内容，双引号内只有 `\\` 与 `\"` 是转义（`\d` 等正则转义原样保留），单引号内无转义；jq 表达式必须是单个字段，含空格时须加引号，未加引号会在加载时报错而不是截断 |
| `[Map Local]` | ✅ 生效 | 当前范围 | 支持 text / tiny-gif / base64 / 本地 file / 远程 HTTP(S) `data=`，单项 15 MiB 上限（与官方 iOS/tvOS 文件上限一致）；相对路径相对 Profile 目录。模块与远程 include 声明的本地文件只能是 Profile 目录内的相对路径，符号链接也不能指向目录外。远程文件在 snapshot 加载时按 policy 拉取并缓存，失败 fail closed；远程文件的 `update-interval` 与规则集语义一致（默认 86400 秒，`0` 使用默认周期，负数关闭自动更新，只在缓存缺失时下载），本地与内联数据忽略该参数 |
| `[MITM]` 的 HTTPS 解密语义 | ✅ 生效 | 当前范围 | `hostname` 命中的 HTTP CONNECT、SOCKS 域名 CONNECT、以及 SOCKS IP / TUN / TPROXY 在有界 ClientHello SNI 或 HTTP Host peek 后的流量会用配置 CA 签发站点证书并解密 HTTP/1.1 或 HTTP/2；`auto-quic-block`（默认 true）会丢弃命中 hostname 的透明/SOCKS QUIC。进程内 HTTP capture 会话可记录显式 HTTP 与已解密 HTTPS 的请求/响应头和有界正文，并可用临时 MITM 主机列表扩展捕获范围；无 `hostname` 时 CA 仍只供 Control API TLS 使用 |
| `[Script]` 的完整 JavaScript runtime | ✅ 生效 | 当前范围 | QuickJS-NG 执行 rule / http-request / http-response / dns / cron / event / generic；`requires-body` 会把请求/响应体交给脚本。`$environment` / `$script` / `$network` / `$argument` / `$intent` / `$done` / `$httpClient`（含 `policy-descriptor`）/ `$httpAPI`（进程内 Surge 兼容面，支持 `/v1/*` 与无版本路径，不走网络鉴权）/ `$persistentStore` / `$notification` / `$utils`（含 `ungzip`）/ `$surge` 已提供。事件支持 `network-changed`、`notification`、`engine-started`、`profile-reloaded`；启动只触发一次启动事件，成功提交重载后触发重载事件，失败不触发。通知发布为 `script.notification` 控制事件并触发通知脚本（含 `script-options`）；通知脚本调用 `$notification.post` 会抛异常（与官方防循环限制一致），原生通知投递仍由宿主接入。事件按序通过最多 64 项的队列执行，满队列丢弃并记录警告。`POST /v1/scripting/evaluate` 可求值有界 `script_text`（`mock_type` 默认 cron，`$trigger=http-api`）。`POST /v1/scripting/cron/evaluate` 按名立即执行已配置 cron 脚本。`engine=jsc/webview` 是 Apple 平台的引擎选择，Spike 各平台统一使用单一引擎；Mac-only 的 Enhanced/Cellular 开关返回 false |
| `[SSID Setting]` | ✅ 生效 | 当前范围 | 启动/重载及网络身份更新按首条匹配应用 DNS 覆盖；Mac 已接入物理网络通知和显式授权入口，Wi-Fi 名称受定位权限限制；策略 TCP、DNS TCP/DoT/DoH/截断重试、经策略的 DoQ/DoH3 及冷启动资源引导已应用 TFO 三态覆盖；Mac 已接入系统代理/接管暂停与恢复，保留用户开关及显式监听；`cellular-fallback` 仅 iOS 有效，平台不适用 |
| `[Testing]` throughput 参数 | ✅ 生效 | 当前范围 | 支持手工 download/upload、按 policy 出站、并发/时长/body 上限、取消以及 API/SSE 进度；不自动后台消耗流量 |
| `[Snell Server]` | 🟠 仅解析 | 范围延期 | 出站 Snell v1-v6 已实现；内建入站 server 不在当前 runtime 范围 |
| `[Panel]` | 🟡 部分生效 | 当前范围 | 原生 Control API / 内嵌 FFI 提供静态内容、按需 generic 脚本刷新与进程内结果缓存；间隔只在客户端请求或展示面板时检查，与官方“仅在用户打开策略选择视图时自动更新”的语义一致，不后台轮询；失败保留旧内容；结果缓存在进程重启后清零。Mac 提供 Panels 子菜单，headless 客户端自行展示；内嵌 dashboard 不自行执行脚本 |
| `[Ponte]` | 🟠 仅解析 | 产品形态不适用 | 依赖应用向导、设备身份和 iCloud 管理的 mesh 不属于 CLI/API runtime |
| `[DHCP]` | 🟠 仅解析 | 产品形态不适用 | Linux 网关使用独立 DHCP 服务；Spike 不接管地址租约生命周期 |
| `[Replica]` 与 General `replica` | 🟠 仅解析 | 历史兼容 | 旧 HTTP capture 配置已不在当前官方 section 清单中 |
| 未知 section | 🟠 仅解析 | 未知扩展 | 默认保留并告警；`check --strict` 拒绝，补齐 registry 后才能决定方向 |
| General `exclude-simple-hostnames` | ✅ 生效 | 平台相关 | Mac 与 Windows 开启系统代理时按当前 Profile 设置是否排除简单主机名，默认 false；重载后重新应用。Linux 不接管桌面系统代理，不改变 policy routing |
| General 当前 iOS/Network Extension 键 | 🟠 仅解析 | 平台不适用 | 包括 `allow-hotspot-access`、`wifi-assist`、`all-hybrid`、`compatibility-mode`、`auto-suspend`、`include-all-networks`、`include-local-networks`、`include-apns`、`include-cellular-services`、`hide-vpn-icon` |
| General 当前 macOS 系统集成键 | 🟠 仅解析 | 平台不适用 | Linux 不管理系统代理；`set-system-socks-proxy` 的有效值提供给 Mac 宿主（默认 true），不改变 SOCKS listener；`subnet-exp-wifi-always-match` 仍仅保留 |
| General 旧代理监听地址 | ✅ 生效 | 当前范围 | `interface` 与 `socks-interface` 接受 IPv4 / IPv6 literal，分别设置已有 HTTP / SOCKS 端口的地址，不开启额外服务或改变 mixed 地址；与规范监听声明按原文顺序覆盖首个地址，启动 host / port 覆盖仍生效。公开监听仍要求认证或 LAN 限制。私有编辑器迁移独立、无条件的数值端口（可选接口）为 `http-listen` / `socks5-listen`，保留注释和换行；含 mixed、同协议多个端口别名 / 规范声明、重复、条件、多 General 或 General include 时不自动迁移，完整命名空间迁移尚未实现 |
| General 旧平台键 | 🟠 仅解析 | 历史兼容 | `bypass-system`、`all-networks`、`use-default-policy-if-wifi-not-primary`、`proxy-settings-interface`、`show-primary-interface-changed-notification`、`network-framework` 仅供旧 Profile 通过解析 |
| General `debug-cpu-usage` / `debug-memory-usage` | 🟠 仅解析 | 产品形态不适用 | 使用 metrics、结构化日志和标准 Linux profiler，不复制客户端 support mode |
| group `no-alert` / `icon-url` | 🟠 仅解析 | 产品形态不适用 | 不驱动通知或客户端图标；`hidden` 因影响 API/UI 可见性而完整生效 |
| legacy group `url` 参数 | 🟠 仅解析 | 历史兼容 | 使用 policy `test-url`，再回退 General `proxy-test-url` / `internet-test-url` |
| smart `interval` 及不具备 probe 语义的 group interval | 🟠 仅解析 | 条件性无效 | smart 固定 5 分钟；select/subnet 等类型不调度自动 probe |
| provider/filter 参数缺少 `policy-path` / include source，或被更高优先级 filter 覆盖 | 🟠 仅解析 | 条件性无效 | 补齐依赖参数或移除被覆盖的参数 |
| proxy `no-error-alert` | 🟠 仅解析 | 产品形态不适用 | CLI/API 通过日志与事件报告错误，不产生客户端弹窗；编辑器提供 `true` / `false` 选项，未编辑的旧拼写保持原文，不改变运行能力 |
| proxy `hybrid` | 🟠 仅解析 | 平台不适用 | iOS 同时使用 Wi-Fi/蜂窝的连接模式在 Linux 没有等价合同 |
| TLS/credential/obfs/WebSocket/UDP/port-hopping 参数用于不匹配的 proxy 组合 | 🟠 仅解析 | 条件性无效 | `check --compat` 按每个实际 proxy definition 给出原因；应修正协议或配套开关 |
| rule `force-remote-dns` | 🟠 仅解析 | 历史兼容 | 早期版本用于把 fake IP 限定在标记的主机名，现已移除 |
| rule `notification-text` / `notification-interval` | ✅ 生效 | 当前范围 | 实际使用规则时发布 `rule.notification` 并触发 `notification` 脚本事件；默认同一规则每 300 秒最多一次，0 不节流。RULE-SET / DOMAIN-SET 的展开成员共用声明的节流状态。Linux 提供事件，Spike Mac 在系统通知权限允许时投递通知；诊断和编辑器测试不投递 |
| rule `always-capture=<session-name>` | ✅ 生效 | 当前范围 | 命中规则的 HTTP 请求即使在全局捕获关闭时也会写入命名会话；会话名随记录通过 Control API 返回 |
| rule `payload-format=text` | ✅ 生效（Spike 扩展） | 当前范围 | 只用于 RULE-SET 的本地文件与远程资源：按每行一项的 payload 列表读取，YAML 配置转换 text 格式的 rule provider 时写出，见下文 `RULE-SET`；其他值校验报错，用于 DOMAIN-SET 时按未知参数告警 |

<a id="remaining-partial"></a>
### 剩余部分生效项

平台或产品形态无法提供上下文的能力已按 ✅ 记录并在说明中注明边界。仍为 🟡 的只有以下几类：

| 项目 | 归因 | 剩余内容 |
|------|------|----------|
| Module `#!requirement` | 设计冻结 | 元数据保留但不求值；`#!system` 已按构建平台求值 |
| `[Panel]` | 实现缺口 | 结果缓存在进程重启后清零；官方保留上次结果直至下次刷新 |
| External、`bypass-tun` / `tun-excluded-routes` / `tun-included-routes` | 实现缺口 | Linux capture 以整个 Spike 有效 UID 排除回环，同 UID 的其他进程也绕过 capture；可改为按 cgroup 或 fwmark 精确排除 |
| `[General]`、`[Proxy]`、`[Proxy Group]`、`[Rule]` 汇总行 | 汇总 | 状态跟随下方各键、类型与参数表中的 🟠/❌/🟡 项，本身不是独立待办 |

编辑器迁移接受可选宿主 `mixed_port_override`，复用运行时规划比较前后数据地址和显式控制地址；不能保持地址时返回原文。此上下文用于保留宿主额外开启的 mixed 监听，不修改启动覆盖或授权配置。每协议独立数值端口支持 HTTP 的 `port` / `http-port` / `http-listen-port` 与 SOCKS5 的 `socks-port` / `socks5-port` / `socks-listen-port`：有接口时配成地址，无接口时保留裸端口，避免改动 mixed 地址推导。同协议多个端口别名、规范声明、条件 / 来源歧义及配置 mixed 声明不迁移。等价的 loopback 配对仍可迁移；私有 API 不写文件或启动服务，Mac 保存调用方仍负责来源绑定与发布。

除非表格明确写明，本文的“生效”承诺 Linux 上现有的显式 HTTP / SOCKS5 / mixed 入站；`run --tun` 与 `run --tproxy-port` 可把捕获的 IPv4/IPv6 TCP/UDP 接入相同规则与出站路径，并按 `hijack-dns` 截获匹配的 UDP/TCP 查询。`--tun-auto-route` 可托管分族 TUN policy route；TPROXY 支持外部 owner 的 manual 双栈模式和 Spike owner 的 managed 双栈 nft/rule/route。两种路径都用有效 UID 排除自身出站；`--gateway-interface` 与可选 `--gateway-client-cidr` 可显式开放 IPv4/IPv6 forwarded client，并在启动/reload 时按地址族检查内核 forwarding。

CI 会逐项比较 schema、capability registry 与本文的 General key / group type / rule inventory，并同时核对 [协议成熟度](protocol-maturity.md)中的 proxy type inventory。新增、删除或调整状态时必须同步对应矩阵；校验只解析带边界标记的表格，不依赖整篇文档快照。

## 文档指令与组合能力

| 指令或能力 | 状态 | 当前行为与限制 |
|------------|------|----------------|
| `#`、`;`、`//` 整行注释 | ✅ 生效 | 解析时忽略；`parse --keep-comments` 可保留 section 内注释 |
| 行尾注释 | ✅ 生效 | 分隔符前必须有空白，避免截断 `http://` 等值 |
| section 内本地 `#!include` | ✅ 生效 | 展开同名 section；限制在主配置目录树内，检查缺失文件、循环和最大深度 |
| 单 section 读取/替换（CLI） | ✅ 生效 | `spike-cli profile section -f <profile> <SECTION> [--replace FILE\|-]` 在本机文件上操作：section 正文只有一条本地 `#!include` 时进入被包含文件（可多级），只改写持有该 section 的文件，其余文件不变；缺失的 section 追加到该文件；混合条目与 include、多个或远程 include、同文件重复 section、托管配置均拒绝替换。替换前以新文本解析完整 Profile，保留换行风格与 section 间空行，经临时文件原子替换；写入后需 `spike-cli reload` 生效 |
| section 内远程 `#!include http(s)://…` | ✅ 生效 | 安全下载并只遍历/合并同名 section；远程嵌套相对父 URL 解析，不读取本地文件；检查循环、深度、文档数和总大小 |
| `[Ruleset *]` / `[WireGuard *]` / `[Tailscale *]` 分离引用 | ✅ 生效（Core） | include-only 通配段按引用顺序导入所有同类命名段，不导入无关段；保留定义文件、行号及 entry 来源。导入名称之间或与主配置已有声明冲突时加载失败；普通 include 的同名合并不变。远程嵌套、cache-only 和刷新沿用已有资源边界，本地物理来源目录可按具体名称遍历通配引用。共享远程文档三类段的强制刷新/仅缓存读取回归确认新值与本地独立段不互相覆盖；Mac 已有编辑/删除写回及本地共享嵌套依赖回归，完整多语言界面和远程关联更新验收仍待完成 |
| 顶层 `#!name=`、`#!desc=`、`#!system=`、`#!arguments=` 等 Module 元数据 | 🟡 部分生效 | 本地 module overlay 保留元数据；`#!arguments=name:default,name2` 在 overlay 前替换 `{{{name}}}`，缺省默认值为空；legacy query-string 加 `%name%` 同样接受。新语法默认值不做 percent 解码，可含冒号；`#!arguments-desc` 通过模块列表返回。运行时按构建平台求值 `#!system`；`#!requirement` 不求值 |
| 行首/行尾 `#!REQUIREMENT …` | 🟠 仅解析 | **设计冻结**：条件文本随 entry 保留；运行时求值暂不执行 |
| 行尾 `//!REQUIREMENT …` | 🟠 仅解析 | **设计冻结**：规范化为 requirement 并保留；不求值 |
| `#!MACOS-ONLY`、`#!IOS-ONLY`、`#!TVOS-ONLY` | ✅ 生效 | 运行时、`check`、`effective` 及采集计划解析时跳过标记平台与当前平台不符的 entry 和 include 行（不读取被跳过的 include 目标）；macOS 保留 MACOS-ONLY 并跳过 IOS/TVOS-ONLY，Linux / Windows 三者都跳过。Module 叠加与远程 include 同样过滤。`parse` 与编辑器保留全部行及标记，写回不丢失；编辑器候选与发布命名空间只做 entry 级过滤 |
| 本地 Module 叠加 | ✅ 生效 | Spike headless 使用 Profile 中显式 `[Module]` enable list 加载同目录树内 `.sgmodule`，按声明顺序叠加后移除 `[Module]` 控制 section；远程 URL 必须先经 Control API 安装到 state 目录；按 URL 安装或重装（包括同一 URL）激活后，立即在后台重新下载该模块引用的远程 RULE-SET / DOMAIN-SET 与脚本，激活过程中刚下载的资源不重复下载，下载失败记录在对应资源上、不回滚安装。普通 module rule 与官方一致只接受内置 policy；带 `#!spike-managed-client-policy=true` 的受控本地 module 可引用完整 Profile 中的 policy，未知引用在最终 validation 阶段失败 |
| `%APPEND%`、`%INSERT%`、Module 参数替换 | ✅ 生效 | General/MITM/WireGuard 键支持 override/append/insert；Rule/Script/URL Rewrite/IP Rewrite/Header Rewrite/Host/Panel/Ruleset 行前插；参数支持当前 `name:default` / `{{{name}}}` 与 legacy query-string / `%name%` 两种写法，依次来自 module 已声明默认值、对应来源的实例覆盖、`[Module]` 行的显式 `key=value` 覆盖。未声明参数不替换。本地实例按文件路径独立持久化，启停与参数修改通过 Control API 事务完成，不改写 Profile。本地源码导入与编辑支持指纹前置条件、候选校验及重载回滚；导入不覆盖文件且默认不启用 |
| `#!MANAGED-CONFIG` / Managed Profile | ✅ 生效 | HTTPS 或 loopback HTTP URL；默认 86400 秒间隔；`strict=true` 时失败不使用过期缓存；缺少托管行则降为本地 Profile；更新中途崩溃时下次加载按已发布缓存保留或回滚根文件，并回收残留候选 |
| `#!FORBIDDEN-AUTO-UPGRADE` | ❌ 不支持 | **产品形态不适用**：Spike 不执行客户端 Profile 自动升级，也不会把 `url-test` / `load-balance` 自动改写为 `smart`；该声明要禁止的优化（当前仅 `smart-group`）本来就不会发生，因此不需要求值 |

> 注意：含 `#!REQUIREMENT` 条件的条目目前仍会进入运行时。设计确认前，不应依赖 requirement 条件隔离不适用的配置；需要按平台隔离时使用 platform-only 标记。

include 路径解析先分离行条件：前置 `#!REQUIREMENT`、尾随 `#!REQUIREMENT` / `//!REQUIREMENT` 及平台标记不再成为文件名或 URL 的一部分。未展开的 include 原始行保留条件拼写；运行时解析跳过平台不符的 include；其余本地及绑定远程 include 按冻结行为展开，不求值 requirement 条件。解析器为选中 section 的 include 条件保留物理文件与行号、section 名与参数、父条件索引及展开条目的有序物理位置；重复引用保留重复位置，无条件中间 include 不截断父条件，模块合并重定位父索引。未展开、未解析或无匹配 section 的 include 不产生展开条目位置。这是解析阶段来源记录，不表示模块覆盖后条目仍有效，也不是写回条件表达式的许可。兼容性报告对 requirement 条件在展开前后均返回仅解析提示，对 platform-only 标记返回生效，均不输出条件表达式。该信息不增加公开 Profile JSON 字段；条件继承的无损序列化尚未实现，因此独立副本 / 解除关联的物化仍拒绝条件化 include，不能把来源记录当作无损物化已完成。

## YAML 配置（Clash / mihomo 格式）

运行时加载 Profile 的入口（启动与重载、`spike-cli check` / `effective` / `parse` / `capture-plan` / `tproxy-plan` / `doctor`、控制面的配置检查、差异与导出）也接受整份 YAML 配置：第一行有效内容（跳过空行、`#` 注释、`---` 与 `%` 指令）是顶格的 `键:` 时，先把整份配置转换为 Profile 文本，再走普通解析、校验与运行时构建。转换后的条目保留 YAML 中的行号；每个被省略或改变语义的设置都是一条带 YAML 行号与所属 section 的警告，`check` 列出全部，运行时日志记录前 16 条并给出剩余数量。导出（脱敏）输出转换后的 Profile 文本。分区编辑与原地改写（`profile section --replace`、Mac / Windows 的 section 编辑器）不读取 YAML 配置，按“section 外内容”拒绝，因为转换结果无法写回原文件。整份编辑原文的请求按转换后的 Profile 检查 YAML 配置：`document_info` 返回 `yaml_config: true` 与空的 `sections`，语法错误给出 YAML 行号；`validate_document_edit` 拒绝转换失败或带来新错误的改动；`file_editor_namespace_info`、`validate_cached_document`（含规则与节点数摘要）和 `validate_cached_document_edit` 照常读取它。Profile 文件夹里的 YAML 配置照常参与文件操作：删除或改名其他 Profile 时会读取它，它本身可以删除或改名；它引用的文件（`proxy-providers` / `rule-providers` 的 `path`）受保护，删除时列为被引用，改名时因为 YAML 中的引用无法改写而拒绝并说明原因。从文件导入（`plan_profile_import`）接受 `.conf`、`.yaml`、`.yml`，按转换后的 Profile 收集本地依赖（`file` 类 provider 的 `path`；`http` 类的缓存 `path` 不收集）；`.yaml` / `.yml` 原文不变地以同名 `.conf` 安装，因为命名 Profile 都是 `.conf` 文件，若配置自身的依赖已占用这个名称则拒绝导入。从 URL 安装同样接受 YAML 配置，文件名去掉 URL 末段的 `.conf`、`.yaml` 或 `.yml` 后加 `.conf`。YAML 配置一般不带 `#!MANAGED-CONFIG`，这时安装后不会自动更新，需要重新下载；安装后预取远程 include 时 YAML 配置没有可预取的内容。原则是不静默改变语义：无法对应的设置被省略并告警；无法转换的策略被省略，引用它的规则改为 `REJECT`，不会改走其他出口。

YAML 配置、节点列表和规则集的锚点与别名共用解析限制。展开后最多嵌套 256 层，每份文档最多构造 200 万个值（含锚点缓存与别名副本），复制的标量文本合计最多 32 MiB。超限会在复制前给出所在行的错误。

托管更新只识别 YAML 首个配置键之前顶格的 `#!MANAGED-CONFIG` 指令，支持文件开头的 BOM。转换、检查更新和创建本地副本使用相同的判定。正文注释及多行字符串中的同名内容不会开启托管更新。

导入与配置文件操作会跟踪 `sub-rules` 内的本地规则集。YAML 和 text 格式的 payload 都是叶子资源，内容不会再被当成嵌套文件引用。配置作为自身的节点来源时，保留的原名与安装后的文件分别计入 128 个文件、32 MiB 总量限制。`file_errors` 同样接受 YAML 整份配置。

YAML 逻辑规则（包括文本 payload）最多嵌套 16 层。子规则列表独立使用规则集的深度上限（默认 16），条件复制也计入展开预算。正则量词、字符类与转义中的逗号保留在模式内，名为 `no-resolve` 等修饰符的策略与列表仍按名称处理。`type: file` 的规则集不能用 HTTP(S) 地址代替本地路径。

整份 YAML 至少要有一个可识别的配置键。只有错误消息或 `payload` 的文档不能作为直连配置安装。`proxy-providers` 和 `rule-providers` 的 `http` 来源必须填写有效的 HTTP(S) 地址，`file` 来源不能指向 HTTP(S)。名称去掉首尾空白后重复的节点来源只保留第一个并告警。

解析 `dns.nameserver`、`default-nameserver` 和 `nameserver-policy` 的服务器地址时，警告只报告选项或格式问题，不回显地址、路径、参数或片段。

转换过程中，生成的配置行与警告文本合计不得超过 32 MiB，单份配置仍按原有 8 MiB 上限检查。内联节点来源的临时节点数据与正则改名的中间结果受单份配置大小约束。转换总量超限会拒绝整份配置，单个来源无法转换则按不可用来源处理并告警。

`include-all-proxies` 会在显式成员后按配置中的节点声明顺序补入节点，运行时与生效配置预览一致。多个外部节点列表重名时，按来源组声明顺序分配名称，后续冲突项使用组名前缀。

| YAML 设置 | 转换结果与限制 |
|-----------|----------------|
| `port` / `socks-port` / `mixed-port` | `http-listen` / `socks5-listen` / `mixed-port`。未开 `allow-lan` 时监听 `127.0.0.1`；开启时监听 `bind-address`（缺省或 `*` 为全部地址，IPv6 加方括号，非 IP 告警后用全部地址），并写出 `proxy-restricted-to-lan = true`（Spike 的局域网监听要求限制在私有地址或设置密码）。只有 `mixed-port` 时它仍在回环地址上，开启 `allow-lan` 会告警 |
| `log-level` | `debug` → `verbose`，`info` → `info`，`warning` / `error` → `warning`，`silent` 告警后用 `warning` |
| `ipv6` | `ipv6` |
| `mode` | 只支持 `rule`；`global` / `direct` 告警，规则照常生效 |
| `geox-url` | `mmdb` → `geoip-maxmind-url`，`asn` → `asn-maxmind-url`，`geosite` → `geosite-url`，其余告警。配置自身的 `rules`、`sub-rules` 或 inline provider 用到 `GEOSITE` 而没有设置 `geosite` 时，写入默认的 meta-rules-dat `geosite.dat` 地址并提示；只有远程 provider 用到 `GEOSITE` 时不会自动写入 |
| `dns.enable: false` | 整个 `dns` 块不读取，使用系统解析器 |
| `dns.nameserver` | IP、`IP:端口`、`udp://` → `dns-server`；`system` 原样；`tcp://`、`tls://`、`https://`、`http://`、`h3://`、`quic://` → `encrypted-dns-server`。URL 后的 `#…` 选项告警后去掉；`dhcp://` 等其他形式告警后省略。同时列出加密与明文服务器时，明文服务器只用于解析加密服务器的主机名（告警） |
| `dns.default-nameserver` | 有加密服务器时并入 `dns-server` 作为引导解析；`nameserver` 没有可用服务器时作为查询服务器；否则不起作用。非 IP 条目告警后省略 |
| `dns.respect-rules` | `encrypted-dns-follow-outbound-mode = true`；只有明文服务器时告警（明文查询直接发出） |
| `dns.fake-ip-filter` | `always-real-ip`：`+.example.com` 展开为 `example.com, *.example.com`，`.example.com` 为 `*.example.com`；含 `:` 或 `,` 的条目告警后省略。`fake-ip-filter-mode: whitelist` 不支持，告警后整个列表省略；`enhanced-mode` 不是 `fake-ip` 时告警 |
| `dns.nameserver-policy` | 每个域名键（可逗号分隔多个）成为 `[Host]` 的 `域名 = server:服务器列表`（键的写法同上展开，服务器形式同 `nameserver`，不可用的服务器告警后省略）；`geosite:` / `rule-set:` 键告警后省略 |
| `dns.use-hosts` / `dns.use-system-hosts` | `use-hosts: false` 时顶层 `hosts` 告警后省略；`use-system-hosts: false` → `read-etc-hosts = false` |
| `hosts` | `[Host]`，地址列表写成逗号分隔，值为域名时是别名；精确名称在前，通配名称按长度从长到短（YAML 查找取最接近的匹配，`[Host]` 按顺序首个匹配），位于 `nameserver-policy` 生成的条目之前 |
| 其余 `dns` 键 | `fallback`、`fallback-filter`、`proxy-server-nameserver`、`direct-nameserver`、`fake-ip-range`、`ipv6`、`listen` 等告警后省略 |
| `proxies` | 按上文 YAML 节点导入规则转换为 `[Proxy]`；另外支持 `wireguard`：`private-key`、`ip` / `ipv6`（去掉前缀长度）→ `self-ip` / `self-ip-v6`，`mtu`，`dns` 仅在 `remote-dns-resolve` 时写为 `dns-server`，`persistent-keepalive`，单个对端字段或 `peers` 列表（`public-key`、`pre-shared-key`、`allowed-ips`（缺省全部地址）、`reserved` → `client-id`），生成 `[WireGuard 名称]` 段与 `名称 = wireguard, section-name=名称`；`amnezia-wg-option` 拒绝。`dialer-proxy` 可指向节点或组，写为 `underlying-proxy`；指向的策略不可用时该节点省略。无法转换的节点省略并告警 |
| 名称 | `=` 与控制字符替换为空格；`,`、`"`、`'` 与会开始注释的 `#`、`;`、`//` 换成全角字符；转换后重名的加 ` 2`、` 3` 后缀并告警。名为 `DIRECT`、`REJECT`、`REJECT-DROP`、`PASS`、`COMPATIBLE` 或在 YAML 中重复的节点与组省略并告警 |
| `proxy-providers` | `http`（`url`，`interval` → `update-interval`）与 `file`（`path`，相对配置所在目录）成为隐藏的 `select` 组，`policy-path` 指向该列表，按上文 `policy-path` 的 YAML 列表规则加载；`filter` / `exclude-filter` → `policy-regex-filter`；`override.additional-prefix` → `external-policy-name-prefix`，`override.dialer-proxy` → `external-policy-modifier="underlying-proxy=…"`；`health-check` 与 `http` 的缓存 `path` 不需要，忽略；其余 `override` 键告警。`inline` 的 `payload` 节点按 `proxies` 的规则写入 `[Proxy]`，隐藏的 `select` 组直接列出这些节点；与 YAML 一致按原名筛选：`exclude-type`（`|` 分隔，不区分大小写）、`exclude-filter`，再按 `filter` 的各个表达式依次挑选，同名节点只取第一个；provider 的 `dialer-proxy` 与 `override` 的 `tfo`、`mptcp`、`udp`、`udp-over-tcp`、`up`、`down`、`dialer-proxy`、`skip-cert-verify`、`interface-name`、`routing-mark`、`ip-version` 写入每个节点后再转换，`override.proxy-name`（按顺序正则替换）、`additional-prefix`、`additional-suffix` 改名，转换后重名的加数字后缀并告警；这些节点不能在组的 `proxies` 中按名称引用，`include-all-proxies` 也不包含它们（存在 inline 节点时，组改为按 `filter` / `exclude-filter` 筛选后逐个列出顶层节点）。非法的正则使 provider 省略；没有可用节点的 provider 省略并告警，引用它的组按不可用成员处理 |
| `proxy-groups` 类型 | `select`、`url-test`、`fallback`、`load-balance`；其他类型成为 `select, REJECT` 并告警。`relay` 按 `proxies` 顺序逐跳连接（第一个最靠近客户端），转为 `underlying-proxy` 链：组本身选择最后一个成员并以前一跳为底层，中间每一跳生成隐藏的 `select` 组（`组名 hop N`，N 为该成员在链中的位置），选择该成员并以更前一跳为底层；`DIRECT` 与 `COMPATIBLE` 成员跳过，全部跳过时为 `select, DIRECT`，只剩一个成员时直接选择它。组级 `underlying-proxy` 只作用于直接的节点成员，因此只有第一跳可以是组，后续成员是组时该组拒绝并告警；成员不可用、为 `REJECT` / `PASS` 或重复出现，以及使用 `use`、`include-all*`、`filter` / `exclude-filter` / `exclude-type` 时同样拒绝并告警；第二跳起的节点自身的 `dialer-proxy` 被链替代，`url` / `interval` / `timeout` / `lazy` 忽略 |
| `proxy-groups` 成员 | `proxies` 按名称引用（`DIRECT`、`REJECT`、`REJECT-DROP` 为内建策略，`COMPATIBLE` 为 `REJECT`，`PASS` 与不可用成员省略并告警）；`use` → `include-other-group`；`include-all` → `include-all-proxies=true` 加全部 provider；`include-all-proxies`、`include-all-providers` 同理。`filter` / `exclude-filter`（反引号分隔多个表达式）→ `policy-regex-filter`，与 YAML 一致只筛选 `use` / `include-all` 带来的成员。没有任何成员的组写为 `REJECT` 成员并告警 |
| `proxy-groups` 参数 | `url`、`interval`、`timeout`（毫秒，向上取整为秒）、`tolerance`（`url-test`）、`hidden`、`icon` → `icon-url`；`load-balance` 的 `strategy` 缺省或 `consistent-hashing` / `sticky-sessions` → `persistent=true`，`round-robin` 不加；`lazy` 忽略；其余键告警 |
| `rule-providers` | `behavior` 须为 `domain`、`ipcidr` 或 `classical`（各项按自身写法读取，见上文 RULE-SET 的 YAML payload 列表）。`http`（`url`，`interval` → `update-interval`，缺省或 `0` 使用默认周期）成为远程 RULE-SET，`file`（`path`，相对配置所在目录）成为本地 RULE-SET；两者支持 `yaml` 与 `text` 格式，`text` 在引用行写出 `payload-format=text`，按每行一项读取（见上文 RULE-SET），`mrs` 格式的 provider 告警后省略；`inline` 的 `payload` 逐项转换为 `[Ruleset 名称]` 段（名称只保留字母、数字、`-`、`_`，与内置的 `SYSTEM` / `LAN` 和其他段区分），不能转换的项告警后省略，没有可用项时引用它的规则永不命中，直接省略。`http` 的缓存 `path` 不需要，忽略；`proxy`、`size-limit`、`header` 等其余键告警后忽略 |
| `rules` 原样 | `DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`DOMAIN-WILDCARD`、`DOMAIN-REGEX`、`IP-CIDR`、`IP-CIDR6`、`IP-ASN`、`GEOIP`、`PROCESS-NAME`、`PROCESS-PATH`；IP 类保留 `no-resolve`。`DOMAIN-REGEX` 的模式含 `,`、`(`、`)`、`=` 或引号时加引号写入（有单引号时用双引号并转义 `\` 与 `"`）；Spike 的正则不支持环视和反向引用，无法编译的模式告警后省略 |
| `rules` 改写 | `MATCH` → `FINAL`（之后的规则不会生效，告警后省略；没有 `MATCH` 时追加 `FINAL,DIRECT`）；`GEOIP,LAN` → `RULE-SET,LAN`；`RULE-SET,名称` 指向对应的 provider，`http` 的 `update-interval` 写在策略之后，保留 `no-resolve`，provider 未定义或已省略时规则告警后省略（两者都不能出现在逻辑规则内）；`SRC-IP-CIDR` → `SRC-IP`；`DST-PORT` → `DEST-PORT`，`SRC-PORT` / `IN-PORT` 原样，`/` 分隔的端口列表改写为 `OR`；`NETWORK` → `PROTOCOL`；`AND` / `OR` / `NOT` 逐个子规则转换，任一子规则不支持则整条省略 |
| `sub-rules` | 每个列表成为一个 `[Sub Rule 名称]` 段，名称中字母、数字、`-`、`_` 以外的字符替换为 `-`，重名时追加序号，保证不区分大小写地互不重复。列表内的项按 `rules` 的方式转换，`MATCH` → `FINAL`，其后的项告警后省略；列表不追加 `FINAL`。所有项都被省略的列表仍写出空段，引用它的 SUB-RULE 照常生效。不是列表的值告警后省略 |
| `rules` 中的 `GEOSITE` | `GEOSITE,分类[@属性...],目标` 原样写入，也可作为 `sub-rules` 与 inline provider 的项。`!` 取反的分类、AND / OR / NOT 与 SUB-RULE 条件中的 `GEOSITE` 告警后省略 |
| `rules` 中的 `SUB-RULE` | `SUB-RULE,(条件),名称` 指向对应的 `[Sub Rule]` 段，条件按逻辑规则的子规则转换（`NETWORK` → `PROTOCOL` 等）。条件为 `RULE-SET`、无法转换，或名称未定义、所指列表已省略时，规则告警后省略 |
| `rules` 省略 | `IP-SUFFIX`、`SRC-GEOIP`、`SRC-IP-ASN`、`SRC-IP-SUFFIX`、`IN-TYPE`、`IN-USER`、`IN-NAME`、`UID`、`DSCP`、`*-REGEX` 及带 `src` 选项的规则告警后省略；目标为 `PASS` 的规则不影响匹配，直接省略；目标不可用的规则改为 `REJECT` 并告警 |
| 其他顶层键 | `external-controller`、`secret`、`tun`、`sniffer`、`profile` 等告警后忽略；转换不会开启系统代理、TUN 或 DNS 劫持 |

## Section 兼容性

模块加载器在参数替换和 include 展开后，将启用声明的实例名保留在实际配置项上；
它不是 `#!name` 展示标题，也不从来源文件名反查。同一个物理文件被主配置和多个
模块引用时，每次引用分别保留归属，文件和行号不变；键覆盖后的配置项保留最后
贡献该项的模块实例。候选/计划来源也使用相同加载路径，不写回文件。该内部标记
不增加公开 Profile JSON 字段，不改变 REQUIREMENT 的冻结行为。
规则资源展开及原生 provider 清单已接入这个标记，按实际引用保留格式与模块归属的
配对关系；嵌套文件/URL 继承引用者，命名内联规则集使用自身定义的归属，Host-only
来源也保留归属。同源仍共享一个资源 ID 与下载，重载重新计算引用关系。文件脚本
在实际加载时也捕获定义项的实例归属（含本地 include），同源聚合保留各自归属及
最短更新间隔；运行时和编辑器加载保持一致。数据库下载来源采用最终生效的
General URL 配置项归属（含本地 include），被覆盖的配置不生成额外引用；没有下载
URL 的本地、缓存或内置数据库归属为 null。重载重新计算来源，不改变加载和下载
行为。这些仍是原生清单信息，不能视为兼容资源 API 已提供 `fromModule`。

| Section | 状态 | 当前行为与限制 |
|---------|------|----------------|
| `[General]` | 🟡 部分生效 | 仅下方列出的运行时键生效；其他已知键可能只是校验白名单 |
| `[Proxy]` | 🟡 部分生效 | 支持的类型与参数见 [协议成熟度](protocol-maturity.md)；schema 接受范围大于运行时范围 |
| `[Proxy Group]` | 🟡 部分生效 | `select`、`url-test`、`fallback`、`load-balance`、`smart`、`subnet`/`ssid` 可运行；部分参数仍按下表注明降级 |
| `[Rule]` | 🟡 部分生效 | 首条命中生效；规则类型及上下文限制见下表 |
| `[Host]` | ✅ 生效 | IP mapping 支持声明顺序首条命中、`*`/`?` whole-host wildcard、多 A/AAAA 与单跳 alias（含无空格 `a=b`、大小写与尾点规范化）；alias 目标直接交给上游解析，不再匹配 `[Host]`，因此通配符可指向自身区域内的名称且不会循环，非法目标 fail closed。`target, server:dns` 用该条 server 解析唯一目标，`IP, server:dns` 直接返回该 IP；多个目标与 `server:` 组合 fail closed。`server:` 支持可选端口的 IP、`tcp://`/DoH/DoH3/DoT/DoQ、多 endpoint 竞速及 `system`/`syslib`/`force-syslib`；显式 exact/wildcard 保留声明顺序，父域 server fallback 取最长后缀。`DOMAIN-SET:`/`RULE-SET:` 支持 inline、本地和远程资源，可绑定静态 IP、alias（含 `target, server:dns`，与单域名 alias 同样单跳，集合内每个域名都映射到该目标，`use-local-host-item-for-proxy` 对其同样生效）或 `server:` action，不支持 `script:`；只消费 domain child rule，与 rule provider 在同一 snapshot 内原子刷新。启用 scripting 时，`script:name` 在冷查询、flush 后查询及过期刷新中调用同名 dns 脚本；同名并发查询共享一次执行，受 DNS admission 和脚本超时/并发上限约束；地址与指定 server 结果按同一缓存规则处理。空结果回退到普通解析；脚本错误或指定 server 无可用答案也保留当前 fallback 行为，诊断步骤显示失败。WireGuard 与 Tailscale 会话内部的目标域名解析也先应用 `[Host]`，再用会话自己的 DNS（顺序：`[Host]` 优先，其次 Tailscale 的 MagicDNS / Split DNS / `dns-server` 或 WireGuard 的 `dns-server`）：静态 IP 直接作为解析结果（WireGuard 仍丢弃隧道无法路由的地址，全部不可路由时报错）；alias 为单跳，目标交给会话自己的 DNS 解析，不再匹配 `[Host]`，在没有 DNS 的 Tailscale 会话中目标名交给 daemon；`target, server:dns` 与 `server:` 经该条自带的 server 查询（走主 resolver，不在隧道内），无答案时回退到会话 DNS。选择该顺序是因为 `[Host]` 是用户显式的按域名覆盖，且与主 resolver 一致；alias 目标留在会话 DNS 中，避免查询泄漏到隧道之外。`script:` 条目不在会话内执行，按未映射处理；非法条目 fail closed；`[Host]` 与 `server:` 的答案不写入会话 DNS 缓存。端口转发的目标保持原样 |
| `[Device]` | ✅ 生效（Spike 扩展） | 网关设备映射，使用 `name = MAC-ADDRESS` 建立一对一静态资产映射；名称与 MAC 重复会在 check/启动阶段拒绝。Linux TUN/TPROXY 与 macOS/Windows 托管 TUN 的 IPv4 网关可用。Control API 的持久 override 优先于 Profile，reload/restart 后恢复；未知 MAC 不产生设备名 |
| `[Ruleset Name]` | ✅ 生效 | 可由 `RULE-SET` / `DOMAIN-SET` 引用并展开，含嵌套深度与循环检查 |
| `[Sub Rule Name]` | ✅ 生效（Spike 扩展） | 由 `SUB-RULE,(条件),Name` 进入的规则列表（承接 mihomo `sub-rules`）：条件命中时按顺序首条命中列表内规则，列表无一命中则继续匹配 SUB-RULE 之后的规则。列表内的 `FINAL` 命中即决定，但只属于该列表：既不影响 `[Rule]` 的有效 FINAL，也不能代替 `[Rule]` 缺少的 FINAL。列表可含 RULE-SET / DOMAIN-SET 与嵌套 SUB-RULE；嵌套 SUB-RULE 条件命中而其列表无一命中时，外层列表就此结束，与 mihomo 一致。名称不区分大小写；缺名、重名、引用未定义的列表及循环引用报错，列表内规则不能带 `pre-matching`。策略改名同步列表内规则，SUB-RULE 行的列表名不随策略改名。编辑器没有该段的结构化编辑，只能按文本编辑 |
| `[Script]` | ✅ 生效 | QuickJS-NG 执行已声明脚本。`script-path` 可为本地或远程资源；本地文件缺失或无法读取时不阻止配置加载：加载时记录一次 `Failed to load script` 告警，资源列表显示 missing，该脚本每次触发都按无结果处理（HTTP 请求/响应原样放行、`SCRIPT` 规则不匹配、DNS 脚本回落到常规解析、cron/event 记为失败），补齐文件后重新加载配置生效；远程脚本在没有可用缓存时仍使加载失败；`requires-body` 会缓冲请求/响应体并允许脚本改写，`max-size` 默认 10 MiB（官方 macOS 默认值）、最大 32 MiB，等待或正在运行的 HTTP 脚本所持 body 合计上限 128 MiB，超出时跳过该脚本并记录警告、消息原样放行（响应体与 Body Rewrite 相同：合并 chunked、解除 gzip / deflate / br / zstd 编码后交给脚本，无法解码时透传并跳过脚本；请求体同样处理 chunked、压缩体与 `Expect: 100-continue`，无法解码的请求体透传且脚本拿不到 body；超限请求 fail closed、超限响应跳过脚本）。`requires-body` 的 http-response 脚本还可读取 `$response.trailers`（与 headers 同格式，无 trailer 时为空对象），`$done` 返回 `trailers` 会替换整个 trailer 段；缓冲后的 HTTP/1.1 响应带 trailer 时改用 chunked 发送（HTTP/1.0 客户端丢弃 trailer），HTTP/2 以 trailer 帧结束。http-request 脚本用 `$done({response: {…, trailers}})` 返回模拟响应时，HTTP/2 客户端在 body 后收到 trailer 帧（gRPC 模拟可返回 `grpc-status` / `grpc-message`），抓包记录同样保存这些 trailer；HTTP/1 客户端收到的模拟响应不带 trailer。`engine=jsc/webview/auto` 是 Apple 平台的引擎选择，只解析，运行时是单一引擎。内置全局对象已提供，`$httpAPI` 调用 Surge 兼容控制面；`POST /v1/scripting/evaluate` 可求值临时 `script_text`；Spike 原生控制面在 `/spike/*`。FFI 配置编辑器可读取绑定本地声明的源码并生成带 SHA-256 冲突检查与配置源快照的编辑计划（8 MiB 上限）；仅编译校验语法，不执行脚本或写文件；包含托管源的配置上下文只读，远程源码尚不支持此文件编辑接口 |
| `[URL Rewrite]` | ✅ 生效 | 支持 `header` / `302` / `307` / `reject`；按完整 URL、Host 头重建 URL 和连接主机名匹配；`header` 模式只应用首条命中；非法 `http`/`https`/`ws` 替换会被丢弃 |
| `[IP Rewrite]` | ✅ 生效（TUN 路径） | IPv4/IPv6 地址及 CIDR 按原顺序首条命中，在传统 TUN / Packet Tunnel 共享入口、重组及 TCP/UDP 分流前执行 `reflect` / `reject` / `drop`；模块按声明顺序前插。reflect 只交换源/目标 IP 并更新 IPv4 头校验和，保留传输字段；TCP SYN reject 回 RST，其余回 ICMP/ICMPv6 administratively prohibited，遵守错误报文抑制规则。命中不产生请求记录，只记录当前引擎计数；重载保留、重启归零。只有实际路由进 TUN 的目标生效，显式代理和 TPROXY 不受影响。条件继续保留不求值；新增动作的成熟度仍为 Experimental，未完成特权耐久测试 |
| `[Header Rewrite]` | ✅ 生效 | 支持 `http-request`/`http-response` 的 add/del/replace/replace-regex；改写 `Content-Length`/`Transfer-Encoding` 会显式失败 |
| `[Body Rewrite]` | ✅ 生效 | UTF-8 regex 与 jq 改写请求/响应 body，读入与结果上限为请求 32 MiB、响应 10 MiB（与官方 macOS 上限一致），可匹配空串的正则与超过 64 KiB 的替换文本在加载时报错；请求/响应体合并 chunked 并解除 gzip / deflate / br / zstd 编码后改写，以未编码体转发，其他编码、解码失败或超限时原样透传；`Expect: 100-continue` 请求由 Spike 先回 100 Continue。非法 JSON 或空 jq 输出保留原文；字段可用双引号或单引号包裹含空格的内容，双引号内只有 `\\` 与 `\"` 是转义（`\d` 等正则转义原样保留），单引号内无转义；jq 表达式必须是单个字段，含空格时须加引号，未加引号会在加载时报错而不是截断 |
| `[Map Local]` | ✅ 生效 | 命中后跳过出站并返回映射响应；支持 `text` / `tiny-gif` / `base64` / 本地 `file` / 远程 HTTP(S) `data=`，单项 15 MiB 上限（与官方 iOS/tvOS 文件上限一致）。HTTP/1 与 HTTP/2 的 HEAD 响应保留映射正文长度，但不发送或捕获正文。远程文件在启动与 reload 时按 policy 拉取并写入 remote cache，失败则拒绝该 snapshot；缓存按 `update-interval` 判断是否过期，并作为 `map-local` provider 进入后台刷新、`/providers` 清单和单项刷新 |
| `[MITM]` | ✅ 生效 | `enabled` 可在保留 CA 与主机列表时关闭解密。`hostname` 命中的 HTTP CONNECT、SOCKS 域名 CONNECT、以及 SOCKS IP / Linux TUN/TPROXY 在有界 ClientHello SNI 或 HTTP Host peek 后的流量会签发站点证书并解密（HTTP/1.1，`h2=true` 时可协商 HTTP/2），每个请求按解密后的 URL 与 UA 重新匹配规则，随后走 URL/Header Rewrite。嗅探到的 TLS SNI 匹配裸 hostname 时不要求 dest 为 443。Host List 支持 `<ip-address>` / `<ipv4-address>` / `<ipv6-address>` / `<simple-hostname>`。`auto-quic-block` 默认 true，按 dest hostname / fake-IP 域名或 QUIC Initial 中的 ClientHello SNI 丢弃透明/SOCKS QUIC 以便客户端回退 TCP；跨多个 Initial 包的 ClientHello（QUIC v1/v2 与 draft-29 至 32，含包内乱序 CRYPTO 帧与合并包）会先在有界窗口内重组（最多 8 个数据报、16 KiB，SOCKS 路径最多暂存 1 秒）再判定。`h2=true` 时客户端 ALPN 宣告 `h2` 与 `http/1.1`。谈成 HTTP/1.1 时 origin 不发 h2 ALPN；谈成 HTTP/2 时 origin 宣告 `h2` 与 `http/1.1`，按握手结果用 HTTP/2 或回落 HTTP/1.1。TLS 握手成功后客户端未发请求即断开时记录 certificate pinning 提示。`skip-server-cert-verify`、`hostname-disabled`、`client-source-address` 已生效。`server-certificates = <hostname>:<Keystore 条目>, ...` 让列出的主机（可用通配，按书写顺序取首个匹配，大小写不敏感）改用 `[Keystore]` p12 中的证书链和私钥，而不是 CA 签发的叶子证书，适合公开受信证书；是否解密仍由 `hostname` 决定，仍需配置 CA。条目缺失、不是可用 p12、密钥与证书不符或写法不是 `hostname:item` 时配置加载失败；Keystore 校验、引用检查与重命名同步覆盖该键。无 `hostname` 时 CA 仍可供 Control API TLS 使用 |
| `[Panel]` | 🟡 部分生效 | `title/content/style/icon/icon-color/script-name/update-interval` 解析和校验；`GET /spike/panels` 返回声明顺序内容，`POST /spike/panels/{name}/refresh` 执行 generic 脚本，传入 panel `$input` 与 `button` / `auto-interval` `$trigger`。结果要求 title，其余展示字段可省略；失败保留最近成功内容并报告 error。同一面板并发刷新合并，无关重载保留缓存，面板或脚本配置/正文变化恢复静态内容；进程重启清零（官方保留上次结果直至下次刷新）。内嵌 `panels` / `refresh_panel` 命令复用同一实现。Module 中的 `[Panel]` 与其引用的 `[Script]` 一起按声明顺序前插，与 Profile 面板同名时按重复名报错。Mac 子菜单打开时检查到期，支持手动刷新、SF Symbol/状态颜色及长文本滚动，不增加后台计时器；与官方“仅在打开策略选择视图时自动更新”一致 |
| `[Keystore]` | ✅ 生效 | `p12` 条目可由 TLS/QUIC policy 的 `client-cert` 加载，也可由 `[MITM] ca-keystore-name` 作为 Control API TLS 与 HTTP CONNECT MITM 的签发 CA；省略 `type` 时按 password 推断。`openssh-private-key` 条目可由 SSH policy 的 `private-key` 加载并支持可选 key password。`wireguard-private-key` 条目的 `base64=` 保存 32 字节 WireGuard 私钥（Base64 或 64 位 hex），由 `[WireGuard name]` 的 `private-key-keystore-name` 加载；不接受 password 或全零密钥 |
| `[WireGuard name]` | ✅ 生效 | `wireguard, section-name=…` 会加载 section 并建立应用内 TCP/UDP tunnel；私钥由 `private-key` 直接填写，或由 `private-key-keystore-name` 按大小写不敏感名称引用 `wireguard-private-key` Keystore 条目，两者必须且只能设置一个，引用缺失或类型不符时启动失败，错误不含密钥，也不回显 `private-key-keystore-name` 的值（以防误把密钥填入该键）；`dns-server` 只接受经隧道可达的地址：`system` 不再生效，含该项的 profile 仍能加载但忽略它并记录警告，编辑器拒绝写入；没有可用 `dns-server` 时，域名目标的错误会提示在 section 中设置 `dns-server`。支持多 peer 路由、IP fragmentation、隧道 DNS、PSK/keepalive/client-id、endpoint 周期重解析、peer-to-peer 原生 handshake RTT、direct handshake AF41、无 key material 的 runtime/peer status 和 datagram `underlying-proxy`。未配置 `dns-server` 时视为只到达私有网络：`/policies` 的 `test_capabilities` 关闭外部 IP、NAT 类型与带宽测试，这些测试及目标不在非默认 `allowed-ips` 路由内的 UDP 测试立即返回 `supported: false` 的明确错误。本机或被接管设备经 TUN/TPROXY 发往本节点 `self-ip` / `self-ip-v6` 53 端口的 UDP/TCP DNS 由 Spike DNS 直接应答，不送入隧道。IPv4/IPv6 出站分片对 LinuxServer reference 有 1300-byte UDP CI。`allow-peer-access`（兼容旧名 `accept-incoming`）默认关闭；开启后 peer 经隧道发起的 TCP/UDP 由 Spike 接收：发往 `self-ip` / `self-ip-v6` 的连接转到本机 loopback 同端口，发往其 53 端口的 DNS 由 Spike DNS 应答，其他目的地址按 forwarded 客户端经 Spike 规则匹配并进入请求列表；源地址不在该 peer `allowed-ips` 内的包丢弃，未配置 keepalive 的 peer 默认 25 秒，session 随配置加载启动。`listen-port`（0–65535，0 为随机端口）让本节点在该 UDP 端口等待 peer 连入并隐含开启 peer access，此时忽略 `underlying-proxy`；同一 section 的 peer 共用一个双栈 socket，按 handshake 公钥与接收索引区分，公钥必须互不相同；只有设置 `listen-port` 时 peer 才可省略 `endpoint`，其地址取自首个通过认证的 handshake 并随 peer 漫游更新，状态中 transport 为 `listen`、endpoint 为 `dynamic`。macOS 有 L3 直通例外，端口由 `peer-passthrough-ports` 指定（逗号分隔的端口与 `起-止` 范围，同时用于 TCP 与 UDP，非法端口、反向范围或空项使加载失败；未设置或为空时为 Screen Sharing 的 TCP 5900 / UDP 5900–5909，设置后完全替代默认值，修改它会重建 session）：发往本节点隧道地址的这些端口，在本运行时拥有活动 TUN、物理接口同地址族地址可用且系统到 peer 的回程路由确实指向该 TUN 时，保留 peer 源地址，目的改为宿主地址后注入内核；回包在普通 TUN 流处理前按协议和双端地址/端口翻译回隧道源地址并交给原 WireGuard session。后台仅在 TUN 注册或网络/物理接口失效时用进程内只读接口刷新快照，合并在途请求，不轮询、不启动子进程；包处理不等待查询。已有流保持路径，刷新后仅删除宿主地址已不属于本机或 peer 回程已不进 TUN 的直通流。新流在快照未就绪时暂用 relay 且不记录决定；TCP 仅在 SYN 且无 ACK 时固定新决定，未知中途包保持 relay。快照可用时正负决定都缓存至空闲过期。流表最多 1024 项，TCP 空闲 30 分钟、UDP 沿用会话 idle timeout；TUN 撤销/替换清除旧流，session 或映射冲突不抢占。回包在空反向表时直接跳过解析，仅命中映射后才校验传输层 checksum。超 MTU 的 IPv4 DF / IPv6 返回 fragmentation-needed / packet-too-big，IPv4 非 DF 使用既有分片器。缺少上述条件或流表已满时仍用原 loopback relay；常见的 LAN bypass / 更具体物理路由可能让私网 peer 回程不进 TUN，此时会回退，Core 不新增或覆盖系统路由。本机从直通端口发往某 peer 的流量，在该 peer 已有一条直通流时同样直通：源地址改为本节点隧道地址后交给原 session（TCP 仅以 SYN 且无 ACK 新建，UDP 空闲 60 秒），peer 回包按已有流送回宿主；尚无直通流的 peer 不受影响。其他平台及由官方 daemon 处理的 Tailscale peer access 不使用此例外。只通过离线合成包、队列和生命周期测试，真实屏幕共享验收由设备测试确认。入站与 `listen-port` 仅由单元与合成 Noise 对端回归覆盖，尚无 reference 互操作。Profile 重载时，若该 policy 行（含测试与拨号参数）、对应 section（引用 Keystore 时含解析出的私钥）和 `underlying-proxy` 链（链上各 policy 行及 group 设置与成员，不含当前选择）均未变化，运行中的 session 由新配置继续使用而不重新握手，其他 `[Proxy]` / `[Proxy Group]` 改动不影响它；新配置生效后，endpoint 重解析改用新的 DNS，`underlying-proxy` datagram 经新的 policy 逐个 peer 重新打开；某个 peer 重开失败时停止，该 peer 与其余 peer 沿用原 transport，不再为剩余 peer 发起连接 |
| `[Tailscale name]` | ✅ 生效 | `tailscale, section-name=…` 会启动隔离的官方 userspace daemon，通过 loopback SOCKS5 提供 TCP/UDP、MagicDNS、持久 identity、DERP-only/exit-node/idle lifecycle 与 DERP underlying bridge；绑定接口的 DIRECT underlying 或策略自身的 `interface` 使 control 与 DERP 连接经该接口建立，peer 流量改走 DERP；`auto-add-magic-dns-rule` 默认把动态 MagicDNS suffix 和可见 peer 双栈地址注入 Router 并随 daemon 状态刷新；`magic-dns-short-name=true`（默认关闭）时，本 tailnet MagicDNS suffix 下节点的裸名（如 `nas.<suffix>` 的 `nas`）在该 policy 内解析为节点 tailnet 地址，并作为精确域名（不含子域）加入同一组动态规则；与某个完整 MagicDNS 名相同的裸名让给完整名，没有 suffix 时不生成裸名，修改它会重建 session；默认关闭是因为节点名会接管局域网中的同名主机；tailnet DNS 配置中的 Split DNS 路由（`tailscale dns status`，旧 daemon 不支持时保留上次结果）对匹配域名及其子域优先于 `dns-server`，经该 policy 查询其 IP 类受限 nameserver；路由中没有 IP 类 nameserver 时（例如只有 DoH 类 resolver 的 app connector 域名）名称交给 daemon 解析，路由列在状态的 `split_dns_routes` 中且不自动加入 Router 规则；`dns-server` 中被 peer、subnet route 或 exit node 覆盖的地址经该 policy 查询，未被覆盖的地址经设备网络直接查询（session 首次读到 daemon 状态前一律经该 policy），只有 Split DNS（App Connector）nameserver 无法经 tailnet 到达时才列入状态的 `unreachable_dns_servers` 并告警，`prefer-ipv6` 控制 TCP/UDP 双栈目标顺序；`control-url` 的系统 bootstrap 地址进入 Router 的 Rule/Direct/Global 与普通 policy chain，递归选择会拒绝；无 exit node/显式 URL 时使用官方 daemon 的 peer/DERP 原生 probe；无 exit node 时只能到达 tailnet，`/policies` 的 `test_capabilities` 关闭外部 IP、NAT 类型与带宽测试，这些测试及目标不在 tailnet 地址段的 UDP 测试立即返回 `supported: false` 的明确错误而不等待超时；本机或被接管设备经 TUN/TPROXY 发往运行中 session 自身 tailnet 地址 53 端口的 UDP/TCP DNS 由 Spike DNS 直接应答，不交给 daemon（地址取自 daemon 状态，session 启动并刷新状态后生效）；`/policies` 与 `spike policy list` 提供无 key material 的 lifecycle、transport、exit-node、DERP 与 peer path 状态。`allow-peer-access`（兼容旧名 `accept-incoming`）默认关闭，此时 daemon 以 shields-up 拒绝 peer 发起的连接；开启、`advertise-exit-node=true` 或设置 `advertise-routes`（逗号分隔网段，拒绝主机位和默认路由）时接受 peer 入站，session 随配置加载启动且不受 idle-keepalive 回收。入站**部分生效**：由官方 daemon 处理，发往本节点 tailnet 地址的 TCP/UDP 转到本机 loopback，subnet/exit 流量由 daemon 直接转发；不经 Spike 规则、不进入请求列表，tailnet 地址 53 端口的 DNS 也不由 Spike DNS 应答；把本节点用作 exit node 的设备，其 DNS 查询由该 daemon 按宿主系统 resolver 应答（Headscale reference 验证可解析），同样不经 Spike DNS，tailnet ACL 由控制端下发并由 daemon 执行。`dns-server` 中的 `system` 同样被忽略并记录警告（编辑器拒绝写入）；未设置 `dns-server` 且非 Split DNS 的域名由 daemon 解析，拨号失败的错误会注明这一点并提示设置 `dns-server`。`peer-passthrough-ports` 按 WireGuard 规则校验后不生效（记录警告）：daemon 已把 peer 连接交给本机服务。控制端拒绝或判定过期的 `auth-key` 成为持续告警：状态中的 `auth_warning` 为 `rejected` / `expired`，并发出 `tailscale.auth-warning` 事件和日志（Logbook），直到该节点重新注册成功（`tailscale.authorized`）；只保存判定，不保存 CLI 原文。Profile 重载时，若该 policy 行、对应 section 和 `underlying-proxy` 链均未变化（判定方式同 WireGuard），运行中的 daemon 与登录由新配置继续使用；新配置生效后，DERP / control 新连接改经新的 policy，MagicDNS 路由转入新的 Router，已建立的连接保持原路径 |
| `[SSID Setting]` | ✅ 生效 | 启动/重载及网络身份更新按首条匹配应用 DNS 覆盖；Mac 已接入物理网络通知和显式授权入口，Wi-Fi 名称受定位权限限制；策略 TCP、DNS TCP/DoT/DoH/截断重试、经策略的 DoQ/DoH3 及冷启动资源引导已应用 TFO 三态覆盖；Mac 已接入系统代理/接管暂停与恢复，保留用户开关及显式监听；`cellular-fallback` 仅 iOS 有效，平台不适用 |
| `[Testing]` | ✅ 生效 | `download-url` / `upload-url`、对应 `-proxy` URL、并发、时长与上传 body 上限可作为显式 throughput task 默认值；CLI/Control API 必须由用户手工发起并指定 policy，运行时施加独立的全局任务、连接、时长与 4 GiB 硬上限，支持取消与 SSE 进度；不实现自动后台测速 |
| `[Snell Server]` | 🟠 仅解析 | **范围延期**：当前按 unknown section 保留，`check --strict` 会拒绝；模块可以整段替换此配置，但不创建 Snell 入站 server，出站 Snell v1-v6 支持不受影响 |
| `[Ponte]` | 🟠 仅解析 | **产品形态不适用**：当前按 unknown section 保留，`check --strict` 会拒绝；不实现由应用、设备身份和 iCloud 管理的 mesh 生命周期 |
| `[DHCP]` | 🟠 仅解析 | **产品形态不适用**：当前按 unknown section 保留，`check --strict` 会拒绝；Linux 网关将地址租约交给独立 DHCP 服务 |
| `[Replica]` | 🟠 仅解析 | **历史兼容**：保留旧 section，不提供流量复制/HTTP capture runtime |
| `[MTProto]` | ✅ 生效 | 对齐 [Surge MTProto 手册](https://manual.nssurge.com/features/mtproto.html)：secret/`dd`、严格 IPv4|IPv6 DC 选择、static/media/tcpo/secret flags、失败轮转、30 天 DC 缓存刷新（**更新请求走 profile 规则/策略**）、`PROTOCOL,MTProto`；不支持 Fake-TLS `ee…` |
| `[Port Forwarding]` | ✅ 生效 | 每行 `<listen-address:port> <target-host:port> [policy=<name>]` 创建独立 raw TCP listener；显式 policy 固定出站，否则使用普通规则。双栈目标、全局连接上限、TCP idle、连接日志/kill 与优雅排空生效；listener 无应用层认证，非 loopback 暴露会告警；配置 reload 后标记需重启 |
| 未知 section | 🟠 仅解析 | **未知扩展**：默认保留并警告；`check --strict` 将其视为错误；运行时忽略 |

Panel 等 generic 脚本的 `$httpClient` 支持 IPv6 literal URL：选路、拨号与 TLS 使用不含方括号的 IP，HTTP Host 仍保留 URL authority 的方括号；普通选路、显式 policy 与 `policy-descriptor` 共用该处理，不绕过全局 IPv6 或证书校验。IPv4/IPv6 回环 Panel 刷新回归核对真实 HTTP Host 和结果缓存，不作为 HTTPS 外部互操作或安装版菜单验收。

`$httpClient` 将 URL userinfo 中的用户名和密码先作 percent-decode，再生成 Basic Authorization；显式 Authorization 头优先，选路及实际请求不携带 URL userinfo。响应按 Content-Encoding 逆序、有界解码 gzip/deflate/br/zstd；编码未知、压缩内容损坏或解压超过响应体上限时回调 error，data 为 null，不将原始压缩字节作为成功正文。HEAD、204、304 的无正文响应不解压。

HTTPS 请求通过 ALPN 优先协商 HTTP/2、回退 HTTP/1.1，因此可直接调用 gRPC 端点。回调的 response 对象除 `status` 和 `headers` 外还带 `trailers`，格式与 `headers` 相同（开启完整头模式时同为 field/value 数组）；HTTP/2 trailer 帧与 HTTP/1.1 chunked trailer 都会读取，可用 `response.trailers['grpc-status']` 判断 gRPC 结果，无 trailer 时为空对象。走 HTTP/2 时，`Host` 头作为 `:authority`，`Connection`、`Keep-Alive`、`Proxy-Connection`、`Transfer-Encoding`、`Upgrade` 等 HTTP/2 禁止的连接级头会被丢弃。

私有配置编辑接口提供 DHCP 的三个租期秒数字段和两个布尔字段。`dhcp_schema` 返回仅用于源码编辑的字段与能力提示，不从文档示例推测缺省值；`dhcp_entries` / `update_dhcp_source` 保留物理行号、条件、注释、CRLF、未知字段及其他 section。租期必须为正整数秒数，布尔值为 `true` / `false`；只有明确、唯一且不带条件的字段参与最短 / 默认 / 最长租期顺序校验，不求值平台或 Requirement 条件，也不推测重复声明的有效值。`validate_dhcp_file` 展开本地来源复核，缺失 include 或无效字段明确失败；原生来源事务在保存后失败时回滚。DHCP 仍按 unknown section 保留，能力状态仍是仅解析，该编辑入口不创建监听、分配租约或提供 DHCP 服务。

私有源码编辑接口 `snell_server_schema` / `snell_server_entries` / `update_snell_server_source` 提供 `[Snell Server]` 的监听 IP、端口、PSK、版本和模式；PSK 标为敏感字段，版本与模式的可选值由 Core schema 给出。仅支持文档定义的版本 `1` / `6`、模式 `default` / `unshaped` / `unsafe-raw`；版本省略的默认值为 `1`，不将缺省值自动写入文件。片段编辑保留未知字段、条件、注释和行尾；显式且无条件的版本 / 模式组合必须兼容，带条件或重复的版本不被求值。`validate_snell_server_file` 展开本地来源后检查跨来源组合，完整配置没有版本声明时才使用 v1 默认值检查 mode 的 v6 要求，缺失来源明确失败。该入口只检查已声明字段及其组合，不宣称未完整配置的片段可运行；能力保持 unknown section / 仅解析，不创建入站监听或运行 Snell server。

FFI 的 `script_editor_environment` 提供七种脚本类型的模拟 JSON 环境。运行时 `script_editor_evaluate` 用现有执行引擎运行未保存草稿，设置 `$trigger=editor`，可传 request/response/domain/event/cronexp/intent/input、argument、超时、声明与名称；声明只用于保留 body-mode flags，不读取脚本文件。源码与模拟 JSON 各限 256 KiB，超时 0.1–30 秒，结果限 1 MiB；控制台输出按本次运行收集，不写全局日志，限 128 条/64 KiB/单条 4 KiB，超限显式标记。不会保存源码，但脚本仍可使用正常 host API 及其副作用。此接口不增加脚本引擎种类或解除条件求值冻结。

源码编辑接口的 `kind` 区分 `local` 文件和 Spike 扩展的 `inline` 源码。内联编辑保留声明名称、条件、注释、顺序及换行，只更新当前物理行的代码；保存的代码必须仍是单行且保留原脚本类型，不能借源码编辑切换成文件引用。内联常量使用 rule 类型，普通内联 JavaScript 使用 generic 类型；错误的参数声明不会因为 argument 中出现 JavaScript 标记而回退成可执行代码。计划不写文件，客户端仍须完整展开校验和事务重载，失败回滚。源码可能包含敏感数据，仅供本地编辑器使用，不公开到 Control API 或日志。

运行时 FFI 的 `read_remote_script_source` 可查看绑定本地声明的远程脚本，返回 `kind=remote`、只读源码及 SHA-256；需要活动 Core，沿用活动路由和脚本缓存，优先使用已有缓存，缺失时有界下载（8 MiB、默认 30 秒），不创建或更新缓存、不执行代码。查看前后验证本地 include 图及完整源快照，声明或其他来源变化会拒绝结果。`script_entries` 的 `inspection.source_kind` 由 Core 区分 local/inline/remote。该命令仅供本地编辑器，不公开到 Control API；诊断对资源 URL 脱敏，返回源码与原始 URL 不能记录日志。远程服务器上的源码不能直接保存。

本地编辑器 FFI 的 `plan_script_source_copy` 将已查看的远程、本地或内联源码另存为新的本地脚本，返回声明来源的完整快照修改计划和独立 `creations`，不写文件、不执行代码。远程复制保存的是已查看的源码，不重新下载；原文须匹配查看时的 SHA-256，声明须仍绑定原 URL。本地及内联源码还须匹配当前文件内容和路径。Core 保留名称、脚本类型、参数顺序和重复参数、条件及注释，将 script-path 改为绝对本地路径；内联转文件支持多行代码。目标必须尚不存在（包括符号链接），父目录须存在；托管声明不可转换。客户端须以独占创建方式保存新文件并完整校验、事务重载，失败时恢复声明并仅删除本次创建且内容未变的文件。

MITM 原始配置编辑通过 FFI 的 `mitm_schema`、`mitm_entries`、`update_mitm_values` 和 `update_mitm_entry_values` 提供。编辑保留物理行、注释、条件声明和换行；平面字段拒绝覆盖重复或带条件的键，逐声明编辑使用原始行前置条件。Schema 标记 `ca-p12` 和 `ca-passphrase` 为敏感字段，读取结果不得记录到日志。编辑接口只检查语法与布尔值形状，不展开 include、不求值条件、不验证证书有效性；保存与激活仍须走完整配置校验和 runtime 事务。此接口不增加 MITM 数据面的兼容能力。

`mitm_source_configuration` 返回源码的 MITM 字段、主机列表和禁用列表，与 runtime 共用第一段 MITM、段内最后一条同名键的优先级及默认值。它不展开来源或叠加模块，不代表活动 snapshot 的有效状态，也不求值条件；调用方先解析本地 detached 来源，重复或带条件的键仍须逐声明编辑。返回包含私有 CA 数据，禁止用于日志或未遮蔽展示。

`file_section_source` 支持多个本地来源的只读 MITM 展示，保留 include 顺序、条件声明和各段 MITM 的边界。该合成源码只能用于查看，不能写回配置文件。

本地编辑器 FFI 的 `file_section_sources` 提供 section 的物理来源目录、相对展示路径、逐来源只读状态和完整文件快照。`has_section` 标记来源是否含精确匹配的物理 header，区分空段和仅含通配引用的主配置。按本地 include 顺序遍历，去重物理文件，但通过符号链接引用时仍沿用逻辑父目录解析相对 include；限制在 profile 目录内，检查循环、深度、128 个文件和 32 MiB 总量，读取结束后核对路径绑定及内容。远程 include 仅报告存在，不下载；缺少匹配 section 或本地文件时明确失败。托管元数据保护自身与通过它引用的子来源，不将独立的兄弟来源变为只读。Mac 脚本编辑器保留合并只读预览，并可切换到具体物理文件使用原始行号编辑、查看源码及另存本地脚本；保存须重新验证来源成员关系，以所有来源快照保护事务并完整校验、重载，失败回滚。来源目录本身不写文件、不求值条件，不公开到 Control API，快照不得记录日志。

私有 `delete_named_section` 接受 `source`、`section` 和 `name`，仅支持 Ruleset、WireGuard、Tailscale 的具体名称，返回删除目标物理段后的 `source`。同名重复物理段一并移除，其他段、顶层元数据和行尾逐字保留；托管文件、缺失目标、大小写冲突和通配容器拒绝。它不展开 include、不写文件、不改引用或删除隧道身份。客户端发布须绑定来源快照、校验完整配置和引用，并在失败时恢复；精确 include 沿用既有匹配及规则片段语义，不改为通配可选项。

私有 `rule_resource_error_ids` 使用本地及完整离线缓存的模块/include 命名空间，复用规则、命名 Ruleset 和 Host 集合的资源展开，返回错误正文的 SHA-256 标识。它不下载、不写来源或返回原始诊断。删除命名 Ruleset 前后比较这些标识，可拒绝新增的失效引用，同时保留无关既有错误；不能仅使用不展开规则资源的通用声明校验来判断删除合法性。

缓存编辑器的 Ruleset 资源遍历跳过 `[Ruleset *]` 导入容器，不将 `*` 当作具体规则集名称。删除子来源最后一个 Ruleset 后，根文件仍可保留空通配引用；缓存读取和删除后引用检查继续生效，不因该容器本身误报来源变化。具体命名 Ruleset、Host 集合和实际规则引用仍按原规则展开及校验。

私有命名段名称读取同时返回 `items:[{name,sources:[{kind,display}]}]`，名称及顺序与既有 `names` 一致。来源来自同一已展开 AST 的物理 header、条目和模块归属，不重新读取运行配置文件；空通配导入段保留其 header 来源。`profile` 表示主配置，`local` 表示本地 include 文件，展示相对路径（树外只展示文件名）；`remote` 只展示主机，不输出 URL path/query 或凭据；`module` 使用条目实际模块实例名，空模块段未保留实例名时仅标记模块，不猜文件名，也不改变原有 AST 来源或 binding。合并段可有多个来源，该展示信息不授予写入权限；来源浏览器与保存事务继续使用原有只读及归属检查。缓存读取仍须完整离线命名空间与 binding，活动读取仍绑定 revision。

WireGuard 的本地多来源表单可按命名 section 切换物理文件。`update_wireguard_source` 的可选 `fragment` 模式仍校验本文件声明的字段及 peer，但允许必需字段在其他来源；保存事务必须调用 `validate_wireguard_file` 展开配置后复用 runtime 校验完整命名配置，失败回滚。默认完整源码编辑继续要求本文件包含完整配置。这两个接口不启动隧道、不访问网络、不求值条件，错误不返回字段值或文件路径。

WireGuard peer 访问本机服务或经规则 DIRECT 转发 UDP 时，先尝试绑定客户端原始源端口；首选端口不可用（包括端口占用或低端口权限不足）时回退系统分配端口，回退也失败才返回错误。源端口由 WireGuard capture 分支显式传入，不从日志字段推断。IPv4/IPv6 保留原地址族，DIRECT 仍应用配置的物理接口和流量类别，不抢占现有 socket，也不改变代理策略或其底层传输端口。

`file_mitm_ca_material` 是本地编辑器专用的 FFI 读取接口，展开本地 include 后复用 runtime 的 CA 解析，支持内联证书及 Keystore 引用，引用错误不会回退到内联材料。无证书声明时返回空材料；不下载远程来源、不叠加模块、不求值条件。结果包含私钥归档和密码，禁止记录日志或公开到控制 API。macOS 客户端可用其检查证书、导出公钥证书及按用户操作安装信任，不改写 Keystore 引用。`generate_mitm_ca` 在宿主没有系统工具时生成新的自签 CA（RSA-2048 / SHA-256，十年有效，随机密码；按连接签发的叶证书仍用 ECDSA P-256），返回可写入 `ca-p12` / `ca-passphrase` 的材料和证书描述；`inspect_mitm_ca` 按数据面相同的方式校验材料并返回通用名、DER、SHA-1 / SHA-256 指纹及有效期，供 Windows 客户端安装和查询证书存储中的信任。两者都不写文件、不修改信任存储，材料同样禁止记录日志。

重写与映射的本地编辑接口覆盖 URL Rewrite、Header Rewrite、Body Rewrite、Map Local 和 Port Forwarding。`rewrite_entries` 保留物理行、条件声明和段落边界，并报告各条规则的引擎语法错误；`edit_rewrite_entry` 提供新增、更新、复制、删除和段内排序，使用原始行前置条件，更新保留声明旁的注释和条件。复制可在保存前修改规则正文并保留原注释及条件。条目报告 `comment`（行尾注释正文，按解析器规则识别）与 `comment_delimiter`（`//`、`#`、`;` 或 null）以及 `disabled`；`include_disabled: true` 时额外列出引擎语法可接受的 `#` 注释声明（`disabled: true`，识别基于语法，宽松的段落可能把普通注释识别为声明）。新增、更新与复制接受可选 `comment`：缺省或 null 保留，空字符串删除，其他文本写为行尾 `// 注释`；更新只替换规则正文。`set_enabled` 以 `# ` 停用或恢复单条声明，带条件的声明不能停用；其他操作不改动已停用行，删除可作用于停用行。`validate_rewrite_body` 复用数据面解析器，只检查单条语法，不读取本地映射文件、不下载 URL、不执行 jq，也不校验跨配置的策略引用。保存仍必须校验完整展开配置，包括端口转发策略和监听冲突，并走重载事务。`rewrite_source_configuration` 共用 General 默认值与优先级，不叠加模块或求值条件。`file_section_source` 支持这五类规则的本地合成只读视图，保留重复段边界；这些接口不改变引擎的兼容能力。

`rewrite_form_schema`、`new_rewrite_form`、`parse_rewrite_form` 和 `serialize_rewrite_form` 为这五类规则提供结构化字段、模式选项及语法往返校验。Body Rewrite 替换对和 Map Local 重复参数保留顺序，修改映射字段只更新该参数最后一次声明。jq 模式仅在编译启用对应 feature 时提供。这些接口不执行规则、不读取映射文件、不下载资源，也不替代保存时的完整配置校验。表单及序列化声明可能包含敏感请求头或响应数据，禁止记录日志。

同一组行式编辑、结构化表单及本地/缓存来源查看接口也接受 `IP Rewrite`：表单包含目标地址/CIDR 与三种动作，复用 Core 地址解析器校验。原始行前置条件、托管来源只读、注释、平台条件与行尾保留规则不变；无效地址或动作在完整 Profile 校验中带物理文件和行号报告。保存成功发布新快照后，共享 TUN 入口读取新规则；编辑接口本身不处理 IP 包。目标须先经现有路由设置进入 TUN，被排除的本地目标需要相应 `tun-included-routes`，不会自动新增或抢占路由。

Keystore 本地编辑接口复用运行时的条目解析、参数名大小写优先级和省略类型推断，保留重复参数、未知参数、条件、注释及行尾。条目可新增、更新、复制和删除；已有名称固定，不自动改写引用。`file_errors` 额外检查展开配置中的 TLS `client-cert`、SSH `private-key`、WireGuard `private-key-keystore-name`、MITM `ca-keystore-name` 与 `server-certificates` 引用及类型，仍不求值条件或导入私钥。客户端保存需完整展开校验并在失败时回滚。显式文件导入限制为 1 MiB 的本地普通文件，由 Core 读取、识别和校验证书链/私钥及密码，再返回 Base64 定义，WireGuard 私钥不支持文件导入；不下载材料、不安装信任、不改变运行时数据面能力。所有返回值及声明属于敏感本地编辑数据，禁止日志或公开到控制 API。

独立的 `plan_file_keystore_rename` 本地接口可规划跨本地 include 的安全重命名，同步更新当前配置使用的 Keystore 声明、TLS `client-cert`、SSH `private-key`、WireGuard `private-key-keystore-name`、MITM `ca-keystore-name` 和 `server-certificates` 条目，保留声明顺序、材料和条件。未被 include 选中的段不修改；远程资源、模块、脚本及其他配置的引用需单独检查。计划不写文件，包含所有来源的原始快照用于冲突检测；客户端保存后需完整配置校验和运行时重载，失败回滚。返回文档含私密材料，禁止日志或公开到 Control API。

配置文件重命名的本地计划按完整本地模块命名空间区分命名规则集与物理路径。模块参数复用加载器的默认值解码、声明覆盖优先级和文本展开；单参数文件模板可以同步修改实际来源：默认值更新最后一个有效 `#!arguments` 查询项，显式覆盖只更新对应 `[Module]` 声明的最后一次赋值。保留模板、其他参数、注释和行尾，候选值从模板的字面前后缀推导；无关参数与命名规则集不阻止直接引用迁移。候选逐实例展开，与仅迁移目标文件字段的预期结果核对；参数同时改变其他字段、多参数拼接、参数链、共享物理来源冲突及无法往返的声明会明确拒绝。待改名配置自身的参数化引用同样迁移。完整远程命名空间和已安装模块目录的参数尚未接入；计划不下载、不写文件、不求值条件，客户端仍须执行带快照守护的文件事务、完整校验和失败回滚。

资源依赖发现的共享内部入口可接收调用方绑定的完整命名空间、本地声明投影和物理配置快照。只扫描本地投影的资源路径，命名 Ruleset 优先级及嵌套本地列表引用使用完整命名空间；远程 include 声明不能放入本地投影，避免把远程相对路径误当作本地文件。入口复核快照、保留逻辑路径及已有本地模块展开行为，限制 128 个来源、单文档 8 MiB 和总正文 32 MiB，不下载或写文件。调用方仍负责命名空间 / 投影 / 快照绑定；缓存适配使用此入口发现本地及已解析模块依赖，移动后守护和 Mac 文件事务尚未接入，不能据此宣称完整缓存文件重命名已支持。

共享文件改名规划器 `plan_resolved_profile_rename` 接受每个配置根及活动 / 启动绑定对应的来源快照、完整命名空间、模块声明和只读文档。路径改写与共享来源合并按该根的命名优先级进行，再逐根复核合并结果；最后检查文件身份、原文及目标冲突。只读路径先规范化，禁止移动只读目标或修改只读正文；只读文档中的本地路径引用也会阻止改名。远程文档的 include 路径保留远端语义，不当作本地同名文件。只读模块的显式参数覆盖可在可写声明中迁移，必须修改默认值或直接字段时仍拒绝。调用方须绑定并重查远程、缓存、模块目录等外部输入；当前公共本地接口保留本地加载器，缓存规划和移动后校验的私有 FFI 入口见下文。

私有 `plan_cached_profile_rename` 与 `validate_cached_profile_rename_plan` 提供缓存文件改名计划及写入前复核。计划包含普通改名计划和所有配置根 / 活动 / 启动来源的 `namespace_bindings`；配置列表、正文、缓存 generation 或模块目录变化均拒绝旧计划。模块展开保留目录实例参数、本地来源参数和声明覆盖的优先级，没有物理声明行的目录启用模块也参与逐实例核对。缓存、已安装模块及远程 include 保持只读，未知引用与无法迁移的参数明确失败；失败不返回原始声明或远程 URL。接口只读取既有缓存，不下载、不写文件、不创建缓存目录或运行时；namespace 总编码量限制 64 MiB，计划编码量限制 60 MiB，大计划可通过 64 MiB 的 FFI 复核请求往返。

`validate_cached_profile_rename_result` 在原生移动后核对目录身份、精确配置根列表、原路径消失及目标路径、每份计划文档的预期正文和事务记录的文件身份。未修改文档必须保留原 inode；原子替换过的文档使用原生事务在写入时记录的新身份，调用方不能仅在校验时采信磁盘上的任意身份。每个配置根的 `namespace_guards` 规范化旧 / 新路径，仅排除计划内移动或改写正文的指纹，保留来源路径集合、其余输入指纹、缓存 generation 和模块索引，并拒绝完整缓存配置中的新增错误。校验结束重新读取所有绑定和文件，可在运行 / 启动绑定发布前重复调用；失败返回安全的通用错误。Core 不移动或回滚文件，原生客户端仍负责事务、取消、运行 / 启动迁移以及外部并发保护；该接口本身不代表 Mac 或真实 GUI 的端到端验收。

共享物理来源会合并相同提案、未变化提案与独立物理行上的改动。同一 `#!arguments` 行中独立键的默认值改动也可合并：每个提案必须能由既有参数编辑器逐字重建，保留重复键、编码键、其他查询项及行尾；同一键的不同值、格式或其他内容变化仍拒绝，不采用覆盖顺序决定结果。合并后重新核对所有配置根的物理字段和逐模块实例展开结果，包括参数被声明覆盖的实例。不能把其他配置的命名规则集重新绑定为文件，也不能通过共享模块间接修改托管来源；合并产生的受影响配置也纳入重载清单。模块列表中的 include 保留，参数读取及编辑定位到物理声明，由完整展开配置负责校验兄弟来源。快照、文件列表、活动及启动绑定、大小限制与无写入规划保持不变。

私有 `linked_document_sections` / `linked_document_copy` 接口提供本地关联副本的 section 选择与源码生成。选择按 section 类型及命名参数区分，重复物理块只生成一次原文件引用；其他 section 原文、注释和行尾保留，副本移除托管标记。原文件必须与副本位于同一目录，引用文件名必须能完整往返 include 语法；未选中段的已有分离引用、陈旧或重复的选择明确拒绝。已选中段可包含分离引用，因为其正文由原文件引用取代，不会复制或展开继承内容。生成器不读写文件、不下载资源、不改变普通 include 的同名策略语义、不求值条件。调用方必须绑定原文件身份和内容、使用无覆盖创建、完整展开校验并处理失败回滚。该接口不代表远程原配置更新、解除 section 同步或完整原生界面对照已经完成。

`linked_document_edit_plan` 规划托管配置的本地编辑副本，默认选择现有 Proxy、Rule、Proxy Group 段继续同步。命名 section 按类型与名称绑定，新增 section 也可作为本地编辑目标；空或重复目标、不能往返的 section 身份、无效托管元数据及已有分离引用均拒绝。`linked_document_copy` 携带 `editable_sections` 时由 Core 检查编辑目标没有继续同步，避免创建后仍只读的副本；此参数缺省时保持普通关联副本创建行为。该源码接口不更新托管原配置，也不解除已有关联文件的同步。

Core 的隐藏 Rust 编辑接口 `plan_cached_profile_unlink` 可准备解除单段关联的根文件替换计划，不下载、写入或激活配置。物化使用应用模块前的完整 include 图与绑定原始正文，保留声明顺序、重复命名身份和声明注释；模块覆盖仍保持外部来源。Rule / Host / Ruleset 的相对资源引用复用运行时解析器，必要时重定位到根文件可正确解析的路径，并比较完整规则展开结果。普通 include 行内注释在保留注释的展开 AST 中携带原来源位置，解除关联时转成展开内容之前的独立注释行；嵌套、重复、空段落及多路径引用保持各引用点顺序，多路径注释只保留一次。选中 section 的条件 include（包括展开为空的祖先条件）目前明确拒绝；仅为其他 section 加载的来源中未选中的同名条件段不阻止物化。实际目标来源仍检查绑定原文，完整命名空间和依赖复核不变，不改变条件求值冻结行为。

物理来源目录 `file_section_sources` 的 `can_unlink` 由 Core 根据根文件所有权及精确 section 类型 / 名称返回：只有非托管根文件的目标段仍含 include 时为 true，普通本地段、其他命名身份和未转换托管根文件为 false。该字段表示可请求解除关联计划，不授权写入，也不保证缓存、标注或资源验证一定通过；客户端必须使用完整计划与发布守护。

`verify_cached_profile_unlink` 校验发布前根文件的内容 / 身份及全部旧依赖，发布后要求调用方提供原子替换文件的设备 / inode 身份，并核对候选配置与规则资源。`verify_cached_profile_unlink_publication` 用于运行时重载之后：允许缓存代际变化，但旧物理来源仍须保留且未变化，新代际中的对应缓存正文也须一致，当前加载图和规则展开必须匹配候选。来源 / 模块 / 本地资源变化、新出现的同名资源遮蔽及缓存代际在校验途中改变都拒绝；缓存回收导致旧来源丢失也拒绝。文件替换、失败回滚和运行时重载由调用方负责。私有 `spike_profile_editor_request` 提供同名三项命令：计划参数为 `path` / `cache_dir` / 可选 `installed_dir` / `section:{name,arg}` / 可选 `expected_binding`，校验参数为完整 `plan` 和可选发布前 / 必需重载后的 `published_identity:[dev,ino]`，返回 `{valid,binding}`。计划内含私有正文，不得记录日志；嵌套未知字段和超限请求拒绝。Mac 来源选择器已接入确认、受保护的根文件发布 / 回滚和活动配置重载，成功后显式选中可编辑根文件。合成本地配置测试覆盖保存、后续编辑、取消、旧来源变化、文件回滚和真实隔离运行时重载；真实原生窗口及远程更新仍待验收，不能据这些测试宣称完整对齐。

`linked_managed_document_copy` 是托管上游关联层的独立生成接口：同步 section 的引用由 Core 从有效 `MANAGED-CONFIG` 元数据读取，不接受调用方提供的替代 URL。本地独立段、注释、行尾和条件保留，副本移除托管标记；编辑目标仍同步、引用不能完整往返 include 语法、无效 URL、未同步段的已有分离引用及陈旧选择均拒绝。生成不下载、不安装、不验证上游内容；调用方须使用完整缓存命名空间绑定及候选校验后才能发布。Mac 托管转换已接入生成、缓存初始化及原生文件事务；此生成接口自身不提供自动更新或解除同步，缓存绑定的托管物化流程仍保留其独立限制。

远程 include 的后台计划独立于编辑器正文保留开关，只记录实际成功加载的 URL 与刷新间隔，包括可达嵌套文档。`provider_refresh.include_providers` 及 Prometheus `spike_provider_sources{kind="include"}` 报告其数量；旧 JSON 缺少该字段时按零解码。仅含远程关联、没有节点或规则 provider 的配置也启用刷新；成功发布后按新配置重新计算计划，移除关联即移出该计划。此调度不更新本地 include 原文件，也不创建 Mac 的关联副本。

私有宿主通知 `resume_resource_schedulers` 让托管配置及 provider 的等待任务按经过的墙钟时间复核原刷新 / 重试期限，返回空对象。到期任务继续既有更新流程，未到期只等待剩余时间；通知不重置退避、不强制下载或修改配置。该通知不进入公开 Control API / CLI，也不改变配置变更通知的重新规划行为。自动化通过暂停 Tokio 时钟并单独推进墙钟模拟休眠，不作为真实机器休眠和网络恢复验收。

私有 `validate_cached_document` 使用缓存展开本地 / 远程 include 和已安装模块，复用 `file_errors` 的声明、策略、Keystore、规则脚本及 Host DNS 脚本引用检查。成功返回来源内容与缓存环境的绑定，可用 `expected_binding` 拒绝配置、依赖或缓存 generation 变化；验证后再次复核绑定。缺失缓存、无效声明或引用明确拒绝，私有错误不返回订阅 URL 或原始诊断。该接口不下载、不写缓存、不启动数据面；沿用文件编辑校验的边界，不校验外部 ruleset 内容或证明运行时可激活，也不独立发布候选文件。

成功结果的 `summary.rule_declarations` 统计展开来源中的 `[Rule]` 列表声明，`summary.proxies` 统计 `[Proxy]` 中不同名称的节点。包括本地 include、已缓存远程 include 及已安装模块，不展开外部 ruleset 成员，不求值平台条件；这些数字不是当前运行时生效规则数。无法完整加载或通过声明校验时不返回部分统计。

`initialize_managed_linked_document` 校验同目录候选文件与 Core 生成的托管关联层完全一致，并复核原文件内容。URL 的 include 缓存缺失时，在暂存 generation 内用已下载原文件初始化并保留原文件修改时间，不把旧下载误判为刚更新；缓存已存在时保留其内容，不用旧原文件覆盖。完整缓存编辑校验及再次来源复核成功后才发布缓存 generation，失败丢弃暂存内容并保留已发布缓存。接口不访问网络、不修改原文件或候选文件，不激活配置；未选择同步 section 时只验证、不发布缓存。调用方仍须无覆盖创建候选、复核文件身份并在失败时仅清理自己创建的文件。缓存发布与原生文件创建是两项事务，不构成跨进程原子操作；后续文件事务失败时，已验证的缓存可保留。Mac 转换已接入该接口，后续保存使用缓存编辑守护。

初始化缓存的键使用与 include loader 相同的 URL 归一化方式，保留配置中的原始引用写法。已有缓存仅验证并返回当前绑定，不发布无变化的 generation；若等待写锁期间其他操作已初始化同一 URL，也复用已有缓存。这样不会因单纯创建副本而使其他缓存编辑绑定无故失效。

私有 `validate_cached_document_edit` 为原生保存事务提供缓存命名空间守护。首次调用返回完整配置来源绑定、依赖守护及不含原始诊断的错误标识；后续调用要求守护不变且没有新增错误，允许修复已有错误。本次实际写入的本地配置文档仅从内容指纹比较中排除，来源集合仍参与守护；其余本地配置 / include / module 文档、远程 include / ruleset 缓存、缓存 generation 和已安装模块索引均保持绑定。不能排除无关文件、符号链接、缓存或已安装模块文档，配置来源图改变也会拒绝。接口仅缓存读取、不下载、不写文件、不激活配置；调用方须检查被编辑文件原内容与身份、保存后内容并在失败时回滚。该守护不构成跨进程原子操作，也不扩展外部 ruleset 业务校验范围；本地 ruleset 成员及脚本正文仍由各自资源事务守护，不属于配置文档排除范围。Mac 来源保存及策略 / Keystore 改名已接入，文件重命名仍需独立补齐。

私有 `validate_cached_section` 复用本地文件编辑的业务校验，在已缓存展开的完整配置中检查 WireGuard、Tailscale、MTProto、Testing、DHCP、Snell Server、Ponte 和命名 Ruleset。包括跨来源的必需字段、地址族 / peer 路由、登录方式、重复字段、租期范围、传输模式与策略引用；命名规则集使用已缓存远程成员展开，缺失缓存明确拒绝。接口支持完整来源绑定及校验后再次复核，业务校验失败仅返回通用错误，不返回原始诊断。它不下载资源、不启动隧道 / listener / 登录 / 测速或脚本，也不改变平台条件求值。原有文件接口调用相同的配置级校验，保持本地行为；Mac 绑定来源保存按命名空间分类调用缓存接口，并在发布前再次复核来源绑定。

私有 `file_editor_namespace_info` 检查本地展开后的远程 include、模块声明，以及已安装或当前目录内启用的本地模块，返回是否需要缓存命名空间校验。它不解析模块正文、不下载、不创建缓存或模块目录，不返回来源 URL；普通本地配置可继续使用原文件校验。这个结果仅用于选择校验入口，不是来源绑定或保存授权；调用方在保存后须复核判断，不能因为首次判断为本地而跳过之后出现的缓存依赖。

现有运行时对同名 Keystore 条目的取值有所区别：TLS/SSH 使用最后条目（不同大小写的名称冲突会失败）；MITM 使用第一个大小写不敏感匹配项，并要求非空归档密码。编辑器引用检查分别复用这些规则，不改变这一运行时行为。

本地策略重命名同时更新 `[Ponte]` 的 `client-proxy-name` 单策略和 `server-proxy-name` 逗号分隔策略列表，包括当前配置实际使用的本地 include 来源。保留条件、注释、未知字段和未被引用的段落；不能安全解析的服务端列表会拒绝整个重命名计划。该行为仅维护源码引用，不实现 Ponte 服务、iCloud 设备管理或 Full Cone UDP 验证。

策略改名规划还会检查候选命名空间中的 Ponte 引用：最后一个同名策略消失后，仍有有效字段引用旧名称时拒绝计划，包括缓存规划中的只读远程或模块字段。另有同名声明时保留其引用，不求值平台条件。无关的已有错误、未知字段及已有语法无效字段保持原样；这个检查只阻止本次策略移除新引入的缺失引用，不宣称所有 Ponte 配置均有效。本地删除规划复用相同检查，但只检查已展开的本地命名空间。共享 `plan_resolved_file_policy_delete` 接受调用方已绑定的完整命名空间及可写来源快照，删除一个物理声明；只读来源仍有同名声明时不清理本地 Ponte 引用，最后一个声明消失时只清理可写来源，并拒绝剩余的只读 Ponte 或其他策略引用。它保留物理行号和行尾，不写文件；调用方必须绑定并再次复核完整来源。

私有 `plan_cached_file_policy_delete` 将共享删除规划接入缓存命名空间，复用缓存改名的来源筛选及保护：只允许配置目录内的普通可写本地文件，拒绝托管祖先、模块、缓存、无关文件及符号链接选择。请求绑定配置来源、缓存正文、generation 和模块目录，规划后再次复核依赖，返回全部可写来源快照和 `namespace_binding`。缺失缓存及只读引用冲突明确失败，不下载、不写配置、不启动数据面；失败消息不返回策略名称或远程 URL。原生客户端必须在写入前匹配绑定并使用整批文件事务，写入后仍需完整来源校验与失败回滚。

私有 `plan_cached_file_entry_rename` 在缓存展开的完整命名空间中规划策略或 Keystore 改名，只修改配置目录内可写的本地配置及 include。远程和模块来源参与冲突与引用校验但不修改；改名会引入新的只读来源引用错误时拒绝。托管祖先、缓存、模块、无关文件及符号链接选择保持只读。计划包含原文快照和 `namespace_binding`，生成后再次复核完整绑定；缓存正文、generation、本地来源或模块索引变化使旧绑定失效。展开后仍保留远程和模块来源的外部引用确认标记，不能据缓存引用检查推断脚本或其他配置均已检查。接口不下载、不写文件、不启动运行时；客户端仍须在写入前复核绑定，并使用配置保存守护、原文与身份检查及失败回滚。现有本地改名接口保持原行为。Mac 预览与保存已按命名空间选择规划接口，保存时重新规划、写入前比较绑定，并复用配置保存守护与失败回滚；本地计划不能在命名空间变为缓存模式后直接发布。文件重命名和完整缓存删除规划不属于本接口范围，真实 GUI 对照仍待验收。

私有编辑接口 `ponte_schema` / `ponte_entries` / `update_ponte_source` 提供 `[Ponte]` 的两个策略引用字段，保留未知字段、条件、注释和行尾。客户端字段要求单个非空策略名称，服务端字段要求非空逗号分隔策略列表；包含逗号的名称须使用引号。片段编辑只校验字段形状，`validate_ponte_file` 展开本地来源后检查引用策略是否存在，不下载资源、不求值条件。该编辑功能不启动 Ponte，不提供设备向导、iCloud 管理或 Full Cone UDP 验证。

`plan_file_policy_delete` 本地编辑接口规划删除单个节点或分组声明，并同步当前配置实际使用的本地来源中的 Ponte 引用。只有完整本地配置不再有同名声明时才清理引用；客户端字段删除，服务端列表移除对应成员，空列表删除，保留普通注释、剩余成员的条件、行尾、未知字段和未使用的 section，不留下孤立条件指令。条件只保留、不求值。计划包含全部本地来源快照，不写文件；陈旧声明、托管来源、无法解析的引用列表及新产生的路由引用错误会拒绝计划。客户端以整批文件事务保存并重载，失败回滚。远程资源、模块、脚本及其他配置的引用不被修改，需单独检查。离线单文件节点与分组删除入口也清理本文件的 Ponte 引用，但不展开其他来源。

本地编辑器提供 `[SSID Setting]` 的有序声明与结构化表单接口：`ssid_setting_schema`、`ssid_setting_entries`、`parse_ssid_setting`、`serialize_ssid_setting`、`ssid_setting_form_values`、`update_ssid_setting_form` 和 `edit_ssid_setting_entry`。表单覆盖网络表达式、暂停、Mac 计费网络、iOS cellular fallback、TFO 行为及两类 DNS 列表；仅保存配置，不应用网络变化 override。字段保留重复参数及未知参数，逐参数更新以原始索引及值绑定；参数注入、陈旧索引和语义不一致的序列化会拒绝。新增、编辑、复制、删除及段内排序保留条件、注释和行尾，不能跨 include 或重复 section 排序；旧的无效声明可显示及删除，不能通过表单新增无效声明。源码保存拒绝新产生的无效声明，不读取网络身份、访问 DNS 服务器或求值条件；编辑操作本身不应用运行时覆盖。表达式复用已有子网形状检查，并保留文档中的裸 IP / MAC 旧格式；这些编辑器检查不改变现有 SUBNET 规则或分组的数据面匹配行为。

Profile 库另提供 `SsidSettings` 的声明编译与首条匹配查询，使用与 SUBNET 规则、分组相同的网络表达式实现。多个块及展开 include 按原声明顺序匹配，只取首条，不合并后续匹配条目；同一条内重复参数取末值。DNS 字段未声明表示继承，`encrypted-dns-server=off` 表示显式清空加密 DNS，不能与未声明混同。完整配置校验会为无效声明报告原始文件和行号；`include-all-networks=true` 时若有条目声明 `suspend=true`，校验给出一条警告并注明条目数，只统计实际生效的条目，注释掉或停用的行不计入。编译、匹配和校验不读取网络、不访问 DNS、不应用覆盖、不求值条件；运行时在启动、重载和网络更新时绑定匹配结果，应用两类 DNS 覆盖并在 status.network_setting 报告条目，没有命中则使用全局设置。加密端点使用既有 transport 解析器，选中的无效端点明确失败，不退回全局 DNS；保留 IPv6、Host、证书验证、DNS-follow-outbound 和保护接口设置。快照原子激活，失败保留旧状态，设置及身份变化纳入脱敏 reload 指纹。Core 身份捕获仍支持 SPIKE_SSID / SPIKE_BSSID；主机可通过实例接口提供身份。Mac 已接入物理网络通知和 CoreWLAN 可用身份，未授权时 SSID/BSSID 保持未知。通用设置提供显式授权和系统设置入口，权限变化会重新读取身份；不在启动时请求授权，不启动定位更新或读取坐标。实际系统授予/撤销仍待验收。suspend_requested / tfo_behaviour 仍报告请求值，不表示暂停或实际协商出 SYN data。TFO 三态作用于新建的策略物理 TCP 和自身管理的 DNS TCP/DoT/DoH、截断重试、经策略 datagram 的 DoQ/DoH3、绑定引导视图，以及网络设置确定后的冷启动资源 DIRECT 引导；网络设置确定前拉取的 include、系统 curl 回退和外部 daemon 不受覆盖；auto/未声明/不匹配恢复原 leaf 值，force-enabled/force-disabled 覆盖 leaf 值，Mac 强制启用只绕过当前 socket 的启发式退避，不修改系统 sysctl 或关闭 cookie 校验。切换和普通重载使用同一覆盖，旧快照和已建连接不被修改；不同覆盖不共用旧传输或健康身份。Mac 按 suspend_requested 撤销系统代理和流量接管，保留用户开关、Core 与显式监听；启动先读选中设置再接管，退出暂停网络后按用户意愿恢复，捕获恢复失败沿用有界退避。界面区分正在暂停与已完成清理，host-feature 仍报告实际状态；真实跨网络/特权接管验收、计费网络的真实热点验收及 iOS cellular fallback 仍待完成，能力状态保持 Partial。

计费网络模式（`cellular-mode`）由运行时持有：当前网络命中的 SSID Setting 声明 `cellular-mode=true` 时，网络切入该条目自动开启，离开时仅在仍处于自动开启状态时关闭；用户在此期间手动开关会清除自动标记，之后不随网络改变。功能开关 `cellular_mode` 可手动开关，status.metered_mode 报告开启状态、是否自动、允许进程列表和累计拒绝数，status.network_setting.cellular_mode_requested 只表示配置请求。开启时，所有客户端入站（TUN TCP/UDP、HTTP/SOCKS、端口转发、MTProto）在 skip-proxy、pre-matching 和规则之前检查进程路径：路径等于允许项或位于其目录（如 .app 包内的辅助进程）才继续，否则以 `CELLULAR-MODE` 规则名 REJECT；无法归属进程的流量（网关转发、局域网客户端、查询失败）一律拒绝。开启期间路由会等待进程查询。允许列表由宿主经 FFI `set_metered_mode_allowed_processes` 提供，只接受绝对路径，最多 256 项、每项 4096 字节，失败保留旧列表。运行时自身流量（DNS 上游、资源下载、脚本 `$httpClient`）不受限制；只有经过增强模式或系统代理的流量才会被拦截，绕过这两者的应用不受控制。状态不持久化，运行时重启后从关闭开始并按当前网络重新判断。脚本 `$surge.setCellularModeEnabled` 仍返回 false。

## `[Proxy]` 值级兼容边界

物理 TCP leaf 的 `tfo=true` 支持 Linux 的 `TCP_FASTOPEN_CONNECT` 和 macOS 的 `connectx` 延迟握手；Windows 只有 ConnectEx 能携带 SYN data，异步连接不经过它，因此按普通握手建连，不因该参数失败。Mac 首次读取会先启动握手，不等待尚不存在的可读事件；写入处理未完成握手的返回值，半关闭等待 socket 建连完成。连接错误可在后续 I/O 返回，创建传输成功不保证对端可达，实际 SYN data 取决于系统开关、cookie 和对端支持。不修改宿主 sysctl，不关闭 cookie 校验；套链只在创建物理 socket 的 leaf 应用。已有流量计数与 socket 归属保留，DoT 在 TLS 握手成功后读取实际对端地址。Mac 双栈 loopback、背压、取消读取、半关闭和 TLS 回归不是固定 reference / wire-level / soak 验收；`[SSID Setting]` 的三态覆盖已接入策略 TCP 与自身管理的 DNS TCP/DoT/DoH、截断重试、经策略的 DoQ/DoH3、绑定引导视图及冷启动资源引导；网络设置确定前的 include 拉取、系统 curl 回退和外部 daemon 不受覆盖。 Mac 多地址先通过有界竞速确认 TCP 再发首包，不重放已接受的应用数据；TFO socket 设置保留，但该路径不使用首写 SYN-data 加速，单地址延迟 TFO 不变。

快照构造器传入的网络身份还会绑定到 SUBNET/CELLULAR-RADIO/CELLULAR-CARRIER 规则及子网分组，包括逻辑规则、pre-matching、临时规则和测速选择。DNS 覆盖与这些匹配使用同一份快照输入；两个运行时/候选不会经全局环境变量互相覆盖。显式请求级网络身份仍优先，未提供快照身份的调用仍采用原有进程网络捕获。普通候选重载保留已绑定身份，编辑器物理视图冻结并复核身份，避免诊断草稿退回另一个网络。身份变化以不含原始网络名称的 `snapshot.network_context` 指纹参与重载预览/激活检查。原生 POST `/network/context` 和 FFI `set_network_context` 从已加载配置构造网络候选，不读取未重载源码或下载资源；失败保留旧快照，相同身份不递增 revision。成功更新触发 network-changed 而非 profile-reloaded，保留加载时间、选择、脚本开关和存储。Core 平台网络事件自动重新绑定捕获身份；主机提供的身份在 DELETE 接口/FFI null 重置前优先，不被缺少 Wi-Fi 名称的 Core 捕获覆盖。身份不持久化；Mac 观察器独立于窗口，在增强模式启动前提交初始身份，后续串行合并更新，重启绑定新实例，唤醒/重载可重试失败身份。仅读取系统允许提供的信息，不扫描网络、不请求外网 IP、不周期轮询。Mac 已接入暂停/恢复系统代理与接管，保留用户开关和显式监听；真实授予/撤销与跨网络/特权接管验收、TFO 未归属路径及实际协商和计费网络真实验收仍待完成，不表示第 14 项完成。

WireGuard 本地表单接口使用 `wireguard_schema` 和 `wireguard_entries {source,name}` 读取精确命名段；`parse_wireguard_peers` / `serialize_wireguard_peers` 复用运行时 peer 解析并检查语义往返。`update_wireguard_source` 保留其他命名段、未修改 peer 声明、注释、条件和换行，平面字段使用旧值前置条件，重复或带条件字段使用原始行前置条件逐条编辑。保存前复用运行时检查密钥、隧道地址、peer 参数和 DNS 地址族及路由覆盖，不创建 socket、不下载资源、不求值条件。未展开 include 和重复同名段不能直接编辑；`document_info` 提供段参数，`file_section_source` 可用 `arg` 选择本地展开只读视图，`validate_section_edit` 用同一参数约束写入边界。`private-key-keystore-name` 与 `private-key` 互斥；单个 section 校验只检查名称格式，所引用条目可在其他文件，由完整展开校验检查存在和类型。私有 `file_wireguard_private_key_names` 与 Keystore 预览的 `wireguard_private_key_names` 只返回最终类型为 `wireguard-private-key` 的名称，不返回密钥；大小写名称冲突、缺失及未解析远程来源明确失败。完整展开配置校验和事务重载仍由调用方执行。返回数据含私钥与预共享密钥，仅供本地编辑器使用，禁止日志或公开到控制 API；此接口不改变 WireGuard 数据面能力。

Profile 库的 `copy_wireguard_profile_fragment` 在内存中复制指定命名段，仅改写 section header 的身份，保留正文中的重复声明、多个 peer、条件、未知字段、显式空值、注释及原始行尾。重复同名块按源顺序保留；已有目标名（大小写不敏感）、同名复制、非法名称、缺失段和超过 8 MiB 的源、名称或输出草稿明确拒绝。含 detached include 的片段须先由绑定完整来源的调用方展开，不能直接生成仍共享 include 的“独立”副本。这是独立复制物化和 Mac 草稿保存使用的底层能力；它不访问文件、下载资源或启动隧道，完整命名空间避让、来源身份、可写目标及事务校验仍由上层负责，真实 GUI 对齐验收仍待完成。

`copy_tailscale_profile_fragment` 复用同一物理声明复制逻辑，保留 Tailscale 原始字段、条件、注释、重复同名块和行尾，只改节名。该 Profile 库函数不访问文件或注册身份，不复制官方 daemon state，不迁移既有登录；完整事务及 Mac 入口仍由上层实现。auth-key 等配置声明按原文保留，不能把源码复制视为新身份的授权成功。已有 WireGuard 入口及错误语义保持。

`materialize_tailscale_profile_fragment` 接受保留注释的展开 Profile 和调用方绑定的原始文档，复用 WireGuard 的段边界、原始声明及模块最终值物化算法；纯内存执行，不读取文件或下载。未展开声明明确拒绝；目标段的条件 include 作用域暂不能保真，明确拒绝而非丢弃或求值。已有字段条件原文保留。调用方仍须核对完整来源、命名空间与文件身份。它不复制注册记录或登录状态。

运行时 `prepare_copied_named_tunnel_proxy` 及本地 / 缓存复制计划支持 Tailscale 配置声明，按相同节类型检查原节点、目标节名和引用冲突，从绑定来源重新生成正文；不接受客户端提供的复制正文。副本附加至可写根文件，include 声明展开后不再共享，字段增量与新节点合成同一守护计划。远程来源只使用缓存，仍复核整个模块 / 缓存命名空间；模块包含 `[Tailscale]` 继续按现有规则拒绝。计划不读取或复制登录 state、注册身份或启动隧道，不授予授权保存权限；Mac 独立复制入口和实际新身份授权保存尚未验收。

私有 `wireguard_blocks` 为重复同名段提供逐段原始正文、header 行号和 header 原文，不合并段边界。`update_wireguard_source` 及命名隧道保存计划可接受 `blocks` 增量，每段用原始 header 行号 / 原文定位，声明行号相对于该段正文；同段重复修改、跨段声明、header 变化、客户端提供复制正文及与整段增量混用明确拒绝。修改倒序应用，因此前段增删字段不会改变后段的原始定位。整份文档再做托管只读与语义校验；完整来源按运行时规则检查第一个匹配段，修改的后段独立检查字段但不要求补齐非活动隧道。其他段、未修改声明、未知字段、条件和 CRLF 保留，条件仍不求值。最多 128 段及 8 MiB 来源 / 输出；原有不带段定位的平面字段接口继续拒绝重复同名段。返回正文含隧道密钥，仅供私有编辑器，不用于日志或公开控制 API，不访问文件、不下载或启动隧道。

私有 `prepare_copied_named_tunnel_proxy` 使用完整命名空间分配新引用，返回原引用身份、实际目标路径和同窗表单所需的虚拟目标正文；预览不写文件。`plan_bound_copied_named_tunnel_proxy_edit` 只接受重复节点的原始行、绑定、原引用和字段增量，由 Core 重新读取原节点及来源，再生成独立 section 和节点的同一文档批次；不接受客户端提供的复制正文。无字段修改也复制整个片段；有修改时原始行前置条件针对虚拟正文，真实文件 fingerprint 仍针对未修改原文。副本目标不得已有 section 或其他节点引用，大小写不敏感的冲突同样拒绝；原节点与隧道身份、正文或 namespace 改变会拒绝旧草稿。计划沿用来源验证和守护回滚重绑定，完整配置业务校验、活动重载及事务发布仍是调用方职责。响应含敏感隧道材料，仅供私有原生编辑器使用，不能写入日志。Mac 复制入口已使用该草稿和计划，控件及事务测试覆盖保存 / 取消 / 回滚；完整复制功能的真实 GUI 验收仍未完成。

复制物化支持本地多层 include，以及完整离线缓存中的远程字段和模块参数、覆盖、`%APPEND%` / `%INSERT%` 合并值。`materialize_wireguard_profile_fragment` 在内存中保留展开后的声明顺序、重复键 / peer、条件及同名段边界，重新解析核对每个段的键、值和条件；不把后续同名段并入运行时使用的第一段。能定位到物理正文的字段保留空值、拼写、缩进、注释与行尾，模块合并仅改写实际值。展开会移除 include 引用及其 header 边界，物理来源之间的空白并不承诺逐字节还原；原来源正文完全不被修改。保留注释的模块读取使用物理路径和完整展开正文的 SHA-256 标识区分来源实例，同一文件以不同参数多次加载时可独立定位值和注释；即使字段值相同但注释不同，也不混用来源。该标识仅绑定编辑器内存正文，不作为文件路径读取，默认运行时 AST、合并值和条件冻结行为不变。缺失缓存、未展开 include，以及超过 128 个来源、32 MiB 来源或 8 MiB 输出时明确拒绝。未知字段或无效值可保留为草稿，但完整配置发布仍按现有 WireGuard 校验拒绝。`plan_cached_copied_named_tunnel_proxy_edit` 绑定整个缓存命名空间，沿用现有发布、重载和回滚重绑定校验；接口不会下载、写缓存、启动隧道或登录。

Proxy type 的整体成熟度、TCP/UDP 组合与 reference interop 证据见[协议成熟度](protocol-maturity.md)。以下项目容易因“参数能解析”而误判，`check --compat` 会按实际值分类：

私有 `import_share_links` 编辑接口把逐行粘贴的 `ss://`（SIP002、明文 userinfo 与旧式整段 Base64，及 simple-obfs 插件）、`vmess://`（Base64 JSON 与 URI 形式）、`trojan://` 和 `vless://` 分享链接转换为 `名称 = 定义` 的节点行；整段 Base64 订阅正文也可直接粘贴。`type=ws` 映射为 `ws=true`，`type=httpupgrade` 映射为 `ws=true, ws-http-upgrade=true`，`host` 写入 `ws-headers=Host:…`，`security=tls` 的 `sni`、`alpn` 与 `allowInsecure` 分别映射为对应 TLS 参数。TLS 链接（含 REALITY）的 `fp` 或 `clientFingerprint` 映射为 `client-fingerprint`：先精确匹配 `auto` / `none` / `apple-26` / `chromium-155`，否则去掉 `hello` 前缀、取第一个 `_` 之前的浏览器名，`chrome`、`edge`、`360`、`qq`、`android` 为 `chromium-155`，`safari`、`ios` 为 `apple-26`，`firefox`、`golang`、`random` 系列与 `unsafe` 为默认 `auto`（不写出），其他值按行报错。VLESS `security=reality` 导入 `pbk`、`sid` 与 `sni`，只接受 TCP（`type` 省略、`tcp` 或 `raw`）；链接中的 `alpn` 不带入，由 REALITY 固定为 `h2,http/1.1`。每条结果都再经运行时解析复核：gRPC、XHTTP、mKCP 等传输，VLESS `flow` 与非 `none` 的 encryption，以及其他 SS 插件会按行报出原因，不会生成丢失语义的节点。该接口只返回转换结果，不写入配置文件。

`import_share_links` 也接受 YAML 配置（Clash / mihomo 格式）：顶层有 `proxies:` 行的文本按 YAML 1.2 解析，只读取 `proxies` 列表，其他键忽略；每个节点按其在文件中的行号单独报告结果，被忽略的选项写入该结果的 `warnings`。支持锚点、别名与 `<<` 合并；重复键、多文档、语法错误和节点总数超过 200 万（含别名展开）都作为整份文本的错误报出。节点名中的 `=` 与控制字符替换为空格。映射如下：`ss`（`cipher`、`udp`，`obfs` 插件的 `mode` / `host`，`shadow-tls` 插件 v2 / v3 的 `host` / `password` / `version`，及其 `skip-cert-verify`、`fingerprint`（证书 SHA-256）与 `alpn`）、`vmess`（`uuid`，`alterId` 为 0 时 `vmess-aead=true`，`cipher` 同 vmess 链接）、`vless`（`uuid`，`encryption` 只接受 `none`，`reality-opts` 的 `public-key` / `short-id` 仅限 TCP 且需 `servername`）、`trojan`、`snell`（`psk`、`version` 1–5、`obfs-opts` 的 `http` / `tls`，v3 及以上写出显式 `udp-relay`）、`http`（`tls` 为 `https`，`headers`）、`socks5`（`tls` 为 `socks5-tls`）、`hysteria2`（`ports` 为 `port-hopping`，`hop-interval`、`up` / `down` 带宽，`salamander` 混淆）、`tuic`（`token` 为 v4，`uuid` + `password` 为 v5；`ip` 作为拨号地址、原 `server` 作为 SNI）、`anytls` 与 `ssh`（用户名、密码）。共通选项：`network: ws` 与 `ws-opts`（`path`、`headers`、`v2ray-http-upgrade`），`tls`、`servername` / `sni`、`skip-cert-verify`、`alpn`、`fingerprint`（证书 SHA-256）、`client-fingerprint`（取值同分享链接），`tfo`、`interface-name`、`ip-version`，`dialer-proxy` 写为 `underlying-proxy`。以下情况拒绝该节点并说明原因，不生成丢失语义的定义：未支持的类型（如 `ssr`、`hysteria`、`wireguard` 单节点；整份 YAML 配置中的 `wireguard` 见“YAML 配置”一节）与 `direct`，gRPC / H2 / HTTP 传输，VLESS `flow`，其他 SS 插件与 shadow-tls v1，`udp-over-tcp`、`routing-mark`、`authenticated-length`，自定义 CA 或客户端证书（`ca`、`certificate`、`private-key`），启用的 `ech-opts`，TUIC `disable-sni` 与非 `native` 的 UDP 中继模式，SSH `private-key` / `host-key`。启用的 `smux` 与 `mptcp`、WebSocket early data、QUIC / TUIC 调优参数、AnyTLS 会话参数及其他未知键被忽略并写入 `warnings`（取值为 `false` 的选项视同未写）。结果与分享链接一样再经运行时解析复核。

私有 `shareable_proxy_line` 编辑接口按名称返回 `[Proxy]` 节点的完整配置行（含密码等凭证，供"复制代理行"使用），可粘贴到其他配置的 `[Proxy]` 段，或经 `import_share_links` 作为分享链接导入：不带 scheme 的 `名称 = 定义` 行按节点行解析，注释与条件注解不带入，结果同样经运行时复核。只在本地来源中查找节点；托管配置（根配置或声明该节点的文件带 `#!MANAGED-CONFIG`）与仅由远程 include 声明的节点不提供。WireGuard、Tailscale、`external`、DIRECT / REJECT 系列，以及使用 Keystore 条目（`client-cert`，或 SSH 的 `private-key`）的节点依赖所在配置，不生成也不导入这类行，并说明原因。

私有 `mixed_section_entries {path,section}` 与 `plan_mixed_section_edit {path,section,mutation}` 让自身条目与本地 `#!include` 混合的 `[Proxy]` / `[Proxy Group]` 段保持可编辑。列表按展开后的配置顺序返回各条目及其物理文件（规范路径与相对展示路径）和原始行；任一来源为远程 include、托管配置（`#!MANAGED-CONFIG`）或文件权限只读时整段返回 `editable=false` 与原因，规划同样拒绝。`mutation.kind` 为 `update` / `duplicate` / `delete` 时以物理文件、行号和原始行定位，原始行变化即拒绝；编辑写回条目所在文件，新增与复制写入主配置的同名段，注释留在原文件。新名称在完整展开配置中检查唯一，删除复用跨文件引用检查，候选结果须通过完整配置校验。计划返回该段全部本地来源的原文与新正文，不写文件；客户端须以多文件事务写入并重载。目录可写性不在检查之内，写入失败由保存事务报告。

私有 `proxy_schema` 编辑接口为已核对的 HTTP / HTTPS / VMess 返回 `editor_parameters` 与 `advanced_editor_parameters`。HTTP 主表单不补 TLS 字段，HTTPS / VMess 保留 TLS 编辑入口，VMess 只补 username ID、不补未使用的 password；ShadowTLS 在更多设置中可编辑。已有声明（包括重复、未知与不适用字段）仍由编辑器保留并显示，不通过字段清单删除。其他协议暂返回空元数据并使用既有表单；这些字段仅控制展示，不改变 parser、校验、兼容状态或运行时能力。

SOCKS5 / SOCKS5-TLS / Trojan / AnyTLS 的字段清单也按协议文档与运行时消费核对：SOCKS5 系列补可选用户名与密码，TLS 字段仅在 SOCKS5-TLS 展示；Trojan / AnyTLS 只补密码凭证且保留 TLS 设置。Trojan 不补运行时未消费的 `udp-relay`，UDP 自动可用；AnyTLS 提供 `reuse`、`udp-relay` 及显式 CDN 扩展字段（见下文）。SOCKS5-TLS 不补未消费的 `skip-server-cert-verify` 别名，保留有效的 `skip-cert-verify`。

AnyTLS 始终使用 TLS。配置中可以省略 `tls`，也可以写 `tls=true`；关闭 TLS 或填写无效布尔值会报配置错误。结构化表单仍提供 `sni` 等 TLS 参数。

### AnyTLS CDN 扩展（非上游兼容承诺）

`obfs=wss-tls` 是 Spike 的 opt-in 扩展：

```ini
[Proxy]
Mock CDN = anytls, 203.0.113.11, 443, password=mock-secret, sni=origin.example.test, obfs=wss-tls, obfs-host=cdn.example.test, obfs-uri=/carrier?route=1&mode=tls, reuse=true, udp-relay=true
```

链路为 TCP → 外层 TLS → HTTP/1.1 WebSocket → 内层 TLS → AnyTLS，
不是明文 AnyTLS over WSS。`server` 只决定 TCP 目标，允许预解析 IP；
`obfs-host` 独立决定外层 SNI、证书名和 HTTP Host，不能被该 IP 或内层 `sni` 覆盖。
外层固定只提供 `http/1.1` ALPN，使用标准证书验证；内层默认空 ALPN，继续消费原有
SNI、验证名、pin、client-cert 和显式验证开关，内层选项不会继承到外层。

CDN 模式必须同时有非空 `obfs-host` 和 `obfs-uri`。URI 必须为 `/` 开头的 HTTP path，
可含 query，按原文发送，不做路径归一化；hostname 不含端口。
未知模式、残缺字段、孤立 host/path、非法 HTTP 字符均明确拒绝，不降级为 plain。
完全省略这三个字段保持普通 TLS → AnyTLS；`reuse` 默认 true，`udp-relay`
省略时保持原 UDP 能力，显式 false 时禁用。直连、stream underlying 和作为其他协议的
underlying 共用 byte-stream carrier；UoT v2 仍在 SYNACK 前发送 request early data。
池键隔离封装模式、host/path、内层 TLS、物理网络身份、underlying 和 runtime scope。
原始配置和数据面保留完整 URI；`effective` 与 carrier Debug 输出隐藏 URI，避免暴露
私有 carrier path/query。

当前扩展的证据为本地合成证书 wire/状态机测试及跨项目 raw fixture；
不代表真实 CDN、远端部署或该扩展的固定外部 reference 互操作通过。

私有节点 schema 为每种协议提供 `parameter_choices`，VMess 的 `encrypt-method` 候选仅包含 `aes-128-gcm` 和 `chacha20-ietf-poly1305`，Shadowsocks 排除仅供 VMess 使用的 `auto`、保留已有 cipher 及 `none`，其他参数沿用通用候选。Shadowsocks 主字段仅提供密码凭证，不补用户名或普通 TLS 字段；SIP003 插件及 ShadowTLS 在更多设置中编辑。根级通用候选保留，旧客户端可以继续读取；该元数据不改变 parser 或运行时取值，已有其他值应由客户端原样显示和保留。

私有 `proxy_editor_presentation` 接受未完成的节点草稿，只返回字段与选项、不回传凭证或启动运行时。Snell 提供 PSK、1–6 版本选择和 ShadowTLS 高级设置，不补用户名、密码或普通 TLS。版本省略时按 v1 展示，显式非法版本不回退到 v1；同名重复及大小写变体遵循运行时的参数 map 优先级。v1–v3 提供 HTTP / TLS 混淆，v4 提供 HTTP / ECH-TLS，v5 只提供 HTTP，v6 不补混淆字段；连接复用在 v4–v6 提供，UDP 端口在 v3–v6 提供，mode / user-key 只在 v6 提供。已有不适用声明仍须由客户端显示和保留；字段变化不自动改写或删除配置，不改变运行时或条件求值。

SSH 节点编辑提供用户名、密码、Keystore 私钥引用、空闲超时及服务端指纹，不默认补普通 TLS、ShadowTLS 或 UDP 字段。私有 `file_ssh_private_key_names` 展开本地来源后只返回最终类型为 `openssh-private-key` 的名称，不返回私钥材料或密码；大小写名称冲突、缺失及未解析远程来源明确失败。已有不适用字段仍显示和保留，运行时认证优先级与验证规则不改变。

`tuic` 类型没有版本参数：带 `token` 时按 v4；无 `token` 而带 `uuid` 时按 v5（需要 `password`），与 `tuic-v5` 相同。TUIC 节点编辑分别提供 v4 的 token 与 v5 的 UUID / 密码，不默认补用户名、UDP 开关、TLS 开关或 ShadowTLS；保留 QUIC/TLS 字段及跳端口参数，ALPN 字段清单不重复。私有 schema 的 `default_values` 提供展示用 `alpn=h3`、跳端口间隔 30 秒，不自动写入草稿；已有字段、旧别名、重复和未知声明仍须由客户端保留。该元数据不改变协议版本、认证优先级、跳端口与 underlying-proxy 的互斥校验或运行时行为。

Hysteria 2 节点编辑提供密码、下载带宽、Salamander / Gecko 密码、QUIC/TLS 及跳端口字段；上传带宽是 Core 扩展，放入高级字段。不默认补用户名、UDP / TLS 开关或 ShadowTLS。展示默认值为 ALPN `h3`、跳端口间隔 30 秒，不推测带宽默认值，也不自动写入草稿；已有字段及冲突的两种混淆声明仍保留。混淆与跳端口 / 代理链的互斥校验、带宽解析和运行时行为没有修改。

HTTP/2 CONNECT 编辑提供可选用户名 / 密码、请求头、最大流数及 TLS 字段；不提供 TLS 或 always-use-connect 开关。UDP relay 是 Core 扩展，与 ShadowTLS 参数同列高级字段；已有声明仍保留。最大流数展示默认值为 3，不自动写入草稿，不改变认证、复用或 UDP 与 ShadowTLS 的互斥规则。

TrustTunnel 编辑提供必需用户名 / 密码、请求头、最大流数、client random 认证密钥与前缀及 TLS 字段，不默认补 UDP、TLS 开关或其他协议凭证。Core 扩展 `h3` 放入高级字段，已有声明仍保留；最大流数展示默认值为 3，不自动写入草稿。认证校验、HTTP/2 / HTTP/3 选择和运行时行为没有修改。

DIRECT 及四种 REJECT 别名编辑只主动提供通用出口与测试字段，不提供服务器、代理凭证、TLS / ShadowTLS、代理链及仅适用于代理或 iOS 的参数。已有非默认字段仍须显示并保留；该展示清单不改变 parser、校验或运行时能力，不推测新的默认值。

external 策略编辑提供执行路径、SOCKS5 本地端口、参数、地址及 UDP relay，不默认提供普通代理凭证、TLS 或 ShadowTLS。私有 schema 的 `repeatable_parameters` 标明 `args` 与 `addresses` 可按声明顺序增减；其他协议返回空清单。该元数据不执行外部程序、不解析 shell 参数，也不改变现有 scalar 重复、端口及 IP 地址校验或进程生命周期。

WireGuard / Tailscale 节点编辑提供命名 section 引用及通用测试、代理链、出口字段，不默认提供服务器、代理凭证或普通 TLS / ShadowTLS 字段；接口绑定字段仅 Tailscale 提供。已有声明仍须保留；该字段清单不改变命名 section 查找、运行时校验、认证或隧道行为。

私有 `prepare_new_named_tunnel_proxy` 为没有 section-name 参数的新节点草稿分配内部引用：按协议使用 WireGuard / Tailscale，发生名称冲突时添加数字后缀，完整缓存命名空间中的本地、远程和受支持的已安装模块名称以不区分大小写的方式参与避让。已有节点引用也参与避让，包括尚未声明的 section，避免新建意外接管旧节点；无法解析节点时拒绝分配。返回节点定义及本地可写来源：纯本地配置使用物理来源绑定，含远程或模块的配置使用完整缓存 namespace 绑定，两种上下文互斥，返回前均复核用于分配名称的命名空间。缺失缓存、陈旧输入及只读节点来源明确拒绝，显式空引用也不能被自动覆盖。接口不写文件、不下载、不预留名称、不启动 runtime，取消不创建 section；保存仍须经过对应来源的组合计划、完整校验和受保护的批量发布。名称生成不改变已有节点引用或复制节点的所有权，也不求值条件。

私有 `plan_named_tunnel_proxy_edit` 将新增、编辑或复制节点与命名隧道字段草稿合成为同一文档批次。请求携带未修改的原文快照和各物理来源的字段前置条件；Core 按节点实际生效的 section-name 编辑隧道，保留其他文档、条件、注释、原始协议写法及行尾。同文件隧道增删字段后按原始节点序号与完整声明重新定位，避免陈旧行号改错节点。它仅在内存中进行片段校验和生成计划，不读取或写入文件、不验证来源归属、文件身份、只读状态或完整展开配置；调用方必须在发布前绑定完整来源目录、确认可写及共享引用影响，再通过多文件事务与完整校验发布，失败整体回滚。该接口是同窗编辑的底层草稿组合能力，不代表完整编辑流程已验收。

`named_tunnel_proxy_sources` 为本地物理来源返回原文快照、只读标记、文件 SHA-256 / 身份、共享节点和绑定值；沿用实际生效的 section-name，不求值条件。完整本地配置额外绑定其他配置来源和本地规则资源正文，根文件不变也不能忽略依赖变化。`plan_bound_named_tunnel_proxy_edit` 保存前重新遍历磁盘来源并核对绑定，只从当前配置的可写来源生成节点 / 隧道组合计划；改动共享隧道字段需显式确认，源内容或同内容文件身份变化均拒绝陈旧草稿。模块、远程 include 或无法解析的节点会使 `references_complete=false`，此本地入口不能批准隧道字段修改；完整缓存 / 运行命名空间尚待接入。读取及规划不下载、不写文件、不启动隧道或登录流程；计划返回的文件身份仍须用于原生批量事务，候选完整校验、保存前最终复核和失败回滚由发布流程负责。Mac 已接入本地同窗 UI，真实保存 / 取消与完整来源对齐仍须分别验收。

`rebind_named_tunnel_proxy_sources_after_rollback` 供发布方在自己的受文件身份保护的批量回滚成功后恢复草稿绑定。请求必须携带原计划、事务实际记录的回滚后身份和原窗口绑定；Core 仅允许计划中改动的文档改变身份，全部文档必须恢复原文，其他配置与规则资源的正文、身份及逻辑路径指向必须不变。重新发现的完整来源目录在还原这些身份后还须匹配原绑定，防止切换配置、引用、权限或共享节点范围；返回前再次复核来源。它不执行回滚或批准外部替换，也不代表候选完整校验或活动运行时恢复成功。窗口可保留字段草稿后更正并重试，无须放宽普通陈旧绑定保护。

`cached_named_tunnel_proxy_context` 从一个绑定的完整缓存命名空间读取实际生效的 WireGuard / Tailscale 引用、共享节点列表和合并的隧道 section 视图；本地 include、已缓存远程 include 及受支持的已安装模块一起参与发现。共享节点保留物理行、条件与稳定来源 ID，远程来源摘要隐藏 URL 凭据、路径和查询参数，完整来源原文仍遵循 section 读取接口的私有数据边界。无法解析的节点使引用范围标记不完整；缺失或无效缓存、旧绑定和模块变化明确失败，返回前再次复核整个命名空间。读取不下载、不写缓存、不执行条件、不启动隧道或登录。该接口仅提供上下文，不批准物理来源写入，也不替代保存计划、发布复核或原生表单接线，本地入口的写保护保持。

`cached_named_tunnel_proxy_sources` 将已有本地节点 / 隧道物理来源目录与完整缓存上下文绑定，缓存及模块声明参与共享引用和依赖复核，但不获得物理写权限。`plan_cached_named_tunnel_proxy_edit` 重读绑定来源并生成本地批量计划及完整缓存配置守护，远程共享节点同样要求确认，引用范围不完整、托管来源和缓存文件不能通过该入口修改。`verify_cached_named_tunnel_proxy_edit` 在写入前复核原命名空间，写入后仅接受事务记录的实际新文件身份；未改动的缓存、模块、配置与规则资源必须仍匹配，完整配置不能引入新错误，合并后的隧道字段也须通过专用校验。接口不写文件、不下载、不发布运行配置；原生发布方仍须执行受保护的多文件事务与回滚。Mac 同窗表单与发布接线、真实保存 / 取消及运行快照来源需单独验收；已安装模块及远程隧道物理字段不包含在本地可写目录中。

私有节点呈现接口的 `effective_section_name` 返回 WireGuard / Tailscale 实际生效的 section 引用，沿用运行时参数优先级：同一键的最后声明胜出，大小写不同的键按原始键排序取首个匹配。有效空引用或未声明引用返回空结果，不回退到其他重复声明；其他协议不提供命名 section 引用。该元数据不校验目标存在性，也不改写草稿。

`cached_named_tunnel_proxy_sources` 的 `read_only_tunnel_sources` 单独提供远程、模块及外部来源的只读字段投影。远程摘要只显示主机名，模块按实际实例参数展开并保留合并操作；`tunnel_view.source` 则展示合并后的实际字段值，不把 `%APPEND%` 等操作标记误作有效值。这些展示投影允许规范化空白，物理原文和写计划仍保持原字节。发现和返回期间复核完整缓存绑定，不下载、不写入、不求值条件，展示投影不获得写权限。

WireGuard 同窗本地来源允许使用片段读写接口保留 section 内的 include。`wireguard_entries` 默认仍拒绝未展开 include，只有显式 `fragment=true` 的读取返回本地字段；片段写入校验字段值和前置条件，保留 include、注释及行尾，并拒绝重复命名 section。片段通过不代表完整隧道可运行，完整来源校验仍拒绝未展开 include，保存计划必须对绑定的实际合并配置继续校验。

活动同窗保存的运行时重载会发布新缓存 generation。发布前仍使用严格 generation 守护；私有 `verify_cached_named_tunnel_proxy_edit_publication` 在重载后使用单独的 `publication_guard_binding`，仅允许远程 include / ruleset 缓存路径和物理身份变化，正文 SHA-256、完整来源集合、本地未编辑文件身份 / 正文、模块索引和模块文档必须保持一致。请求必须携带实际发布文件身份，完整配置及隧道专用校验继续执行。受保护回滚并恢复运行时后，`rebind_cached_named_tunnel_proxy_sources_after_rollback` 的显式 `runtime_reloaded=true` 使用同一发布守护重绑定旧草稿；默认仍保留严格 generation 校验。它们不执行文件写入或 runtime 重载，也不保证跨进程原子性。

远程只读视图使用已绑定缓存的物理原文，外部本地只读视图使用对应文件原文，不从模块合并后的 AST 反推原声明。即使模块覆盖远程来源的全部字段，该远程来源仍按加载器记录的实际 section 引入范围显示；不把同一远程文件中未引入的其他 section 混入来源列表。合并有效视图继续反映最终覆盖和追加结果。

`rebind_cached_named_tunnel_proxy_sources_after_rollback` 复核发布方自己的恢复后文件身份和全部计划原文，以缓存保存守护验证未改动的缓存、模块、配置及资源，再重新发现请求表单的完整引用范围。复核原窗口 binding 时只还原本次事务修改文件的历史身份及原缓存 namespace binding，保留每份表单各自的来源目录，支持同一窗口缓存多个不同引用的草稿；全部匹配后返回当前新绑定，且返回前再次复核恢复状态和缓存守护。陈旧或不完整恢复记录、外部编辑、同内容替换及引用范围变化均拒绝。它不执行回滚，也不批准外部文件替换或运行时恢复；原生缓存发布和表单接线需单独验收。

WireGuard peer 表单的 `fields` 使用运行时大小写优先级，`parameters` 保留有序重复参数。修改某字段仅更新实际生效的声明，删除字段则移除其所有大小写变体；未修改参数不因表单规范化而改变取值。

MASQUE 节点编辑提供可选用户名 / 密码和 TLS 字段，端口跳跃范围与间隔置于更多设置；不主动提供普通 UDP relay、TLS 开关、其他协议凭证或不支持的 ShadowTLS。跳端口间隔默认提示 30 秒，与现有运行时默认一致，不写入未声明参数。原有字段和重复声明继续保留；该元数据不改变认证、QUIC、ECN、代理链或数据路径。

| 类型或参数 | 状态 | 当前行为与限制 |
|------------|------|----------------|
| Shadowsocks `encrypt-method` | ✅ 生效 | 八种 AEAD/2022、十一种 legacy stream 方法及免密码 `none` 已有 TCP/UDP reference CI。legacy 方法缺少现代完整性保护，仅用于兼容旧服务，`none` 不提供加密；覆盖官方列出的全部方法 |
| Shadowsocks 2022 multi-user | ✅ TCP/UDP 生效 | AES-128-GCM 2022 的 `password=serverKey:userKey` 会启用 extensible identity header，并对 `shadowsocks-rust v1.24.0` multi-user reference server 做 TCP/UDP round-trip CI；ChaCha20 2022 不支持 EIH，非法密钥组合在 check/启动阶段拒绝 |
| Shadowsocks SIP003 `plugin` / `plugin-opts` | ✅ TCP 生效 | 作为 Spike 扩展按 SIP003 标准环境启动外部进程，同 policy 连接共享进程；direct 与 stream `underlying-proxy` 均有进程级 interop。经典 SIP003 不承载 UDP，且不能与内建 `obfs` 叠加 |
| External `exec` / `local-port` / `args` / `addresses` / `udp-relay` | 🟡 部分生效 | 首次使用时直接启动绝对路径 executable，并经其 loopback SOCKS5 转发；重复 `args`/`addresses` 保持声明顺序。已占用的 `local-port` 在启动 executable 前拒绝；listener 每 500 ms 重试、最多 6 次；本地 SOCKS 异常会终止旧 generation 并重建，策略销毁时终止整个进程组；stdout/stderr 写入私有 runtime log。`addresses` 成为 Linux capture 的精确 bypass route，`udp-relay=true` 启用 SOCKS5 UDP；GOST reference CI 和 opt-in soak 覆盖并发 TCP/UDP、反复重建、端口冲突、FD 与进程组/log/runtime artifact 清理。`underlying-proxy`/ShadowTLS 不支持（与官方一致：external 进程自身的流量总走 DIRECT）；Linux 以整个 Spike UID 排除 capture，范围比仅排除该进程及 descendants 更宽（待改为精确排除） |
| WireGuard `section-name` | ✅ 生效 | 引用 `[WireGuard name]` 并启用 userspace WireGuard TCP/UDP runtime；direct 与 Shadowsocks UDP underlying 均有 LinuxServer reference CI，原生 handshake test 和结构化 runtime/peer status 已生效，部署验证要求见协议成熟度矩阵 |
| Snell `version` / `mode` / `user-key` | ✅ 生效 | `version` 可省略并按 Surge 默认为 v1，也可显式选择 v1-v6；`mode=default|unshaped|unsafe-raw` 仅允许 v6，旧版本配置会 fail closed；v1-v3 obfs 只接受 HTTP/TLS，v4 额外支持 Experimental ECH-TLS（见下文），v4/v5 常规混淆只接受 HTTP，v6 拒绝全部 obfs 参数；v1-v3 使用 legacy AEAD framing，v2 固定 ConnectV2；v5 UDP 自动识别 QUIC Initial，直连或经 UDP-capable underlying 使用 QUIC Proxy Mode，stream-only underlying 回退 UDP-over-TCP；v6 消费可选 `user-key` 并支持 `reuse`，UDP 在写出隧道请求后立即发送数据报，隧道回复随首个回包读取，不再多等一个往返；三种 mode 的 TCP 与 UDP-over-TCP 均有 direct 及 HTTP `underlying-proxy` reference CI |
| VMess `vmess-aead` | ✅ 生效 | `true` 选择 AEAD；省略或 `false` 按 Surge 默认选择 deprecated legacy MD5/AES-CFB。两条路径均已对 V2Fly Core 做 TCP、TLS、WebSocket 与 UDP reference CI；AEAD 另覆盖经 HTTP `underlying-proxy` 的 TCP 与 UDP-over-TCP |
| VLESS `username` / `uuid` / `encryption` / `tls` | 🟡 部分生效 | `username` 或 `uuid` 填用户 ID（UUID 或 30 字符以内的短 ID）；`tls=true` 或存在 `sni` 时启用 TLS；`encryption` 只接受 `none`。TCP 与按目标的 UDP tunnel 可用；`flow`（含 XTLS Vision）、`grpc`、`xhttp` 等参数仍明确拒绝 |
| VLESS `reality-public-key` / `reality-short-id` | ✅ 生效（Experimental） | `reality-public-key` 启用认证 TLS 1.3，要求 DNS 名 `sni`；公钥为 32 字节 base64url X25519 公钥，short-id 为不超过 16 位的偶数位十六进制，可省略或为空。ClientHello 使用下文 `client-fingerprint` 的模板：`auto`（默认）与 `none` 都选择 Apple 26，`chromium-155` 及旧写法 `chrome` / `chrome133` / `chrome-133` 选择 Chromium 155；原 Chrome 133 模板已移除。两种模板均发送混合 X25519MLKEM768 和 X25519 key share。ALPN 固定为 `h2,http/1.1`，可省略或显式给出该列表。TCP 与 UDP-over-TCP 共用该认证层，支持 stream underlying。拒绝 WebSocket、`tls=false`、普通 TLS 跳过校验/证书 pin/验证名/客户端证书和未知 fingerprint；错误公钥/认证证书不会降级到普通 TLS。协议、依赖和验证边界见 [REALITY 指南](../guides/vless-reality.md) |
| VLESS `reality-mldsa65-verify` | ✅ 生效（Experimental） | 可选 base64url ML-DSA-65 公钥，要求 REALITY；校验绑定握手的证书扩展签名，签名缺失或不符即失败。分享链接 `pqv` 映射为此字段 |
| Trojan / VMess / VLESS `ws-headers` | ✅ 按 WebSocket 生效 | 使用 `Name:value\|Name:value` 的竖线分隔语法，保留普通字段的顺序、重复声明和空值；最后一个大小写不敏感的 Host 替换默认 Host。分号属于字段值，不作分隔，旧分号多字段写法必须迁移为竖线；例如 `Host:a;X-Test:b` 是单个 Host 值。无随机模板展开。非法 HTTP 字段、CR/LF/NUL、空 Host 和握手控制字段（Connection、Upgrade、Sec-WebSocket-Key/Version/Extensions/Protocol）明确拒绝；当前不协商扩展或子协议 |
| Trojan / VMess / VLESS `ws-http-upgrade` | ✅ 按 WebSocket 生效 | 仅在 `ws=true` 时生效，否则只解析。握手仍为 `GET` + `Upgrade: websocket` + `Connection: Upgrade`，不发送 Sec-WebSocket-Key/Version，也不校验 Accept；默认 Host 只含主机名、不带端口（IPv6 加方括号），与 sing-box / Xray 客户端一致，以通过服务端的 Host 精确匹配；收到 101 后直接传原始字节，与响应同段到达的数据原样交给上层；非 101 响应报告其 HTTP 状态码；WebSocket 与 HTTPUpgrade 握手均限时 10 秒。VMess/VLESS UDP 会话在尚未收到任何回包前，若某个目的地的隧道建立失败（拨号、TLS、升级或协议握手），整个会话以该错误结束，UDP 转发测试与 NAT 类型测试立即报告原因而非等待超时；已有回包后单个目的地失败仍只关闭该目的地。path（含 query）原样发送，不实现 early data。path 与 headers 规则同 WebSocket |
| h2-connect `udp-relay` | ✅ 生效 | `true` 启用 RFC 9298 CONNECT-UDP，HTTP/2 DATA 承载 RFC 9297 DATAGRAM capsules；固定 Go/x-net wire fixture reference CI 覆盖 extended CONNECT negotiation、双目标 session 复用、fragmented capsules、认证拒绝、缺少 setting 时 fail closed 与服务端重启后重建 |
| TrustTunnel `h3` | ✅ 生效 | `true` 使用共享 QUIC session 上的 HTTP/3 CONNECT；默认仍为 HTTP/2。两种 transport 都保留 Basic auth、headers 和 stream pool 语义；HTTP/3 对 SHA-256 固定的官方 endpoint `v1.0.33` 覆盖 direct 4 路并发 CONNECT、双向 payload、错误凭据与证书拒绝，并经 Shadowsocks datagram `underlying-proxy` 覆盖 8 路并发大 payload、session 容量边界、错误认证与 endpoint 重启后重建。h2/h3 独立 release qualification 均在 600 秒 warm-up 后持续一小时重复 32 路并发、live stream 与 reference restart，h3 另注入 20 ms delay/0.5% loss，最终资源增长通过稳定性 gate。底层 datagram 只用于承载 H3/QUIC，Trust Tunnel 本身不因此获得 UDP relay 能力 |
| TrustTunnel `client-random-auth-key` / `client-random-prefix` | ✅ 生效 | 供 TrustTunnel endpoint 按 TLS client random 放行客户端，HTTP/2 与 `h3=true` 的 HTTP/3 都作用于 ClientHello random，可与 `client-fingerprint` 模板同用。`client-random-prefix` 取 `prefix` 或 `prefix/mask` 十六进制，各不超过 32 字节且长度为偶数，mask 须与 prefix 等长；random 前若干字节取 prefix，mask 为 0 的位保留随机值，无 mask 时全部固定。`client-random-auth-key` 为非空偶数长度十六进制；每个连接取 16 字节随机 nonce，以 HKDF-SHA256（auth key 为 secret、nonce 为 salt、info `tls13 encryption context`）派生 16 字节 AES-128 key，加密 SHA-256(SNI) 前 16 字节，random 为 nonce 与密文拼接。auth key 需要 SNI：`sni=off` / 空值，或服务器为 IP 地址且未设 `sni` 时启动即报错。两者同时设置时报错，因为服务端校验 auth key 时忽略 prefix；非法值报 ``The value of `…` is invalid.``，`h2-connect` 上为未知参数。auth key 不出现在日志与调试输出中；控制面返回的脱敏 profile 遮盖两者的值（Tailscale `auth-key` 同样遮盖） |
| MASQUE | ✅ 生效 | 普通 HTTP/3 CONNECT 多路复用 TCP；UDP 自动使用 RFC 9298 CONNECT-UDP 与 RFC 9297 HTTP Datagrams，无需 `udp-relay` 参数。独立 reference CI 分开覆盖 TCP/UDP：ordinary CONNECT 含 session 复用、Basic 拒绝、PKCS#12 mTLS、缺失证书拒绝、服务端重启恢复与 port hopping；CONNECT-UDP 含双目标复用、重启恢复、Basic 拒绝，以及 TCP/UDP 经 Shadowsocks datagram underlying 的真实链路。服务端未声明 `H3_DATAGRAM` 时 fail closed；port hopping 与 underlying 互斥 |
| `server-cert-verify-name` | ✅ 按 TLS/QUIC 类型生效 | 将证书验证名与 `sni` 分离；支持 HTTPS、SOCKS5-TLS、Trojan、AnyTLS、Hysteria2、TUIC、TLS VMess 与 h2 系协议。非 TLS proxy 上只解析、不生效 |
| `client-fingerprint` | ✅ 按 TCP TLS 类型生效 | 取值 `auto`（默认）、`none`、`apple-26`、`chromium-155`，大小写不敏感；`chrome`、`chrome133`、`chrome-133` 是 `chromium-155` 的旧写法，其他值在启动时拒绝。`auto` 当前选择 Apple 26，`none` 保留原生 rustls ClientHello。作用于 HTTPS、SOCKS5-TLS、Trojan、AnyTLS（含 CDN 外层 TLS）、TLS VMess / VLESS、h2-connect 与 HTTP/2 Trust Tunnel，直连与 chained 握手相同。模板冻结 cipher、group、签名算法、扩展顺序和证书压缩，并在 cipher、group、版本、key share（HelloRetryRequest 重发时省略）及首尾扩展处插入 GREASE；两者差异为 Apple 26 使用固定扩展顺序与 zlib，Chromium 155 使用 Brotli，另含逐连接扩展置换、ALPS、trust anchor 扩展及额外的 GREASE ECH 扩展，不追踪浏览器新版本；随机数、SNI、ALPN 和真实 key share 仍由握手决定。使用模板时关闭会话恢复；服务端若选择 rustls 无法完成的模板项（CBC / 3DES、P-521、SHA-1 或 ML-DSA 签名）会握手失败，不回退原生报文。改为非默认值会使该节点的测速历史重新计算。QUIC（Hysteria2、TUIC、MASQUE、`h3=true` 的 Trust Tunnel）、ShadowTLS 伪装握手、Snell ECH-TLS 与明文 policy 只解析、不生效 |
| `client-cert` / PKCS#12 | ✅ 按 TLS/QUIC 类型生效 | 名称按大小写不敏感方式引用 `[Keystore]` 的 `p12` 条目；支持显式 `type=p12` 和 Surge 的 password 推断、可选空 password，并复用到直接或 chained TLS/QUIC 握手。错误 Base64、密码、条目类型、歧义 keychain 与非 TLS policy 均在启动时拒绝；HTTPS 已有 GOST mTLS reference CI |
| ShadowTLS v2/v3 | ✅ TCP 生效 | `shadow-tls-password` 启用 wrapper，`shadow-tls-version` 默认为 2，v3 要求非空 `shadow-tls-sni`；支持 direct 与 stream `underlying-proxy`，并对官方 `shadow-tls v0.2.25` 覆盖 v2/v3 strict、正确密码 round-trip 和错误密码 origin isolation。QUIC/L3 policy 与 SIP003 plugin 组合会在启动时拒绝，不会明文降级 |

## `[General]` 键

内嵌宿主可通过启动 JSON `disable_default_mixed_listener=true` 抑制没有代理监听声明时的 mixed 6152 自动回退，并允许零数据监听启动，随后可通过 reload 添加监听。默认 `false`，CLI 行为不变；实际监听、effective 和 reload 候选沿用同一策略。此选项不关闭显式 mixed / HTTP / SOCKS5、LAN 共享或控制监听器，不改变 Profile 优先级和条件求值，也不等同于完整代理服务禁用。Mac 是否传入该选项由宿主集成决定，不能仅凭此接口认定 Mac 的启停已对齐。

内嵌 JSON 省略 `listen` 时保留 Profile 监听地址，显式传入时才覆盖所有代理地址；未指定地址仍使用 loopback，宿主 dashboard 控制端点也保持 loopback。公开地址未配置认证或 LAN restriction 时拒绝启动，此调整不放宽访问保护，也不改变独立 CLI 的启动覆盖语义。

私有编辑接口 `general_service_preview {source}` 为物理 General 草稿返回 `state`、`listener_source` 和 `notices`，不返回地址或密码，不下载、不写文件或启动监听器。复用运行时控制器解析与优先级：HTTP API 和远端控制器共用一个监听器，`http-api` 优先；HTTPS / Web Dashboard 在该来源没有控制监听器时返回依赖提示。代理声明复用监听规划和安全报告；公开 mixed / HTTP / SOCKS 缺少 `proxy-restricted-to-lan` 时返回 `public_proxy_needs_access_guard` 提示，不假定存在启动认证。覆盖 canonical 列表、旧端口及 LAN 声明；Wi-Fi 独立 LAN 保护不误报为未保护显式监听。未展开 include、重复 section / 服务键及条件声明不推断监听选择，非法旧值返回不完整状态。预览只针对当前来源，不包括父来源、已安装模块、启动覆盖、实际认证或 dashboard 资源可用性，不能替代完整保存校验。控制监听设置仍在进程启动时应用；代理监听沿用已有 reload 路径，预览不改变这些约束或条件求值冻结行为。

私有 FFI 编辑接口 `parse_controller_access` 复用运行时解析，将控制器配置拆为监听地址、端口与密码；空值返回未启用。`serialize_controller_access` 接受独立字段，要求端口为 1–65535，并检查解析往返与 Profile 单行表示，拒绝换行、分隔符或注释导致的语义变化。错误不包含字段值。返回密码仅用于本地编辑，不得记录日志或公开到控制 API；接口不监听端口，不改变认证、绑定安全限制、优先级或启动时生效规则。未修改配置仍由来源编辑层保留原文。

私有 FFI 编辑接口 `proxy_listen_entries {protocol,value}` 和 `serialize_proxy_listen_entries {protocol,baseline,addresses}` 使用 `HTTP` / `SOCKS5` 协议名，复用监听地址校验。列表保留地址原文、顺序、重复项和省略端口的写法；列表未修改时返回完整 baseline 原文。每行只接受一个地址，错误不包含地址或凭据。空列表表示移除该声明，不表示禁用默认 mixed listener；接口不解析别名的有效覆盖关系、不发布配置或启动监听器，也不支持每监听器 HTTP 密码前缀。

`general_service_preview` 现将 HTTP 每监听认证计入该地址的访问保护；不会因此保护同列表里的其他未认证地址，也不会保护同 socket 上优先生效的 mixed listener。其余公开监听仍按原有共享认证 / LAN 限制规则校验。预览仍无法得知进程启动时的共享认证。

私有 FFI `proxy_listener_fields {protocol,value}` 返回物理行的 `{address,credential}`，完整 HTTP 认证前缀与地址分离，不规范化地址的原始写法。`serialize_proxy_listener_fields {protocol,baseline,listeners}` 保留未修改的完整 baseline；修改后按列表顺序序列化并复核 Profile 单行往返，拒绝字段分隔符或注释改变语义。空列表移除声明，不代表关闭默认 mixed；SOCKS5 拒绝非空 credential。认证字段仅用于本地安全编辑，不得日志记录或公开到诊断。两个命令均不写文件或激活监听，不改变旧的纯地址编辑接口限制；Mac 安全表单接线和原生验收仍待完成。

同一行中的键具有相同状态。未出现在下表、但被当前 schema 接受的键，不应被推断为已支持。

私有编辑命令 `proxy_listener_remote_access {protocol,value}` 只描述物理 HTTP / SOCKS5 列表：无声明为 absent，全部 loopback 为 disabled，全部非 loopback 为 enabled，两种并存为 mixed。它不代表完整配置或进程的有效远程访问状态。`set_proxy_listener_remote_access {protocol,baseline,enabled}` 开启时将 loopback 转换为同族 wildcard，保留已有非 loopback；关闭时将非 loopback 转换为同族 localhost，保留已有 loopback。端口及省略端口、认证、顺序和重复项保留，不创建监听或改动访问保护；无转换时返回 baseline 原文。关闭后重新开启不恢复先前的自定义绑定地址。完整来源、别名、启动覆盖及最终发布校验仍由上层负责；Mac 总开关接线与参考 GUI 行为尚未验收。

`general_proxy_remote_access {source,mixed_port_override?,startup_overrides?}` 将范围预览提升到物理 General 草稿，由运行时 ListenPlan 描述所有数据监听的 loopback / 非 loopback 状态。仅无来源 / 条件 / 重复声明歧义、无旧监听别名、无 Wi-Fi 分享且非空的 canonical 集合可编辑；允许由 canonical 地址推导的配置 mixed 端口及宿主端口覆盖，但仅有启动监听而无 canonical 声明时不可编辑。未知来源状态为 null，不声称有效监听范围；startup_needs_access_guard 提示宿主 mixed / HTTP / SOCKS 监听缺少访问保护，端口覆盖会沿用运行时规则清除物理 HTTP 列表的认证。`set_general_proxy_remote_access {source,mixed_port_override?,startup_overrides?,enabled}` 使用同一准入判断，一次性生成 HTTP / SOCKS5 两类物理修改，保留注释、CRLF、键拼写及保护配置；检查最终监听保持协议、端口、地址族及应有的范围转换，拒绝监听合并或隐式重绑定。不写文件或激活监听，没有声明时不凭空创建默认端口；最终保存仍需完整配置和运行时校验。上层只读状态另行限制，宿主 host / 认证 / 模块和参考 GUI 验收不由此接口证明。

三个草稿接口（迁移、范围预览、范围转换）均接受可选 `startup_overrides`，包含 `mixed_port`、`http_port`、`socks_port`、`wifi_http_port`、`wifi_socks_port`。嵌套 `mixed_port` 优先于兼容字段 `mixed_port_override`；其余按实际运行时端口优先级规划，Wi-Fi 端口覆盖不会单独开启分享。Wi-Fi 分享保留独立访问保护，不计入普通公开监听警告，并继续禁止总开关转换。迁移核对相同上下文下的数据 / 控制地址，不等价则返回原文。覆盖值不写入物理来源，不改变安全默认；Mac 传入完整上下文和真实运行验收仍需单独核对。

转换前后核对运行时去重后的端口 / 协议布局。若不同 IP 的同端口监听会合并为同一 socket，明确拒绝，要求单独编辑地址，不因总开关转换丢掉协议或认证绑定。

HTTP 与 SSH 节点的编辑字段元数据将 `test-timeout`、`test-udp`、`hybrid`、`ecn` 列入高级设置，基础表单保留测试 URL、接口、IP 版本、TOS 及连接选项；SSH 的凭据、私钥、闲置超时和服务器指纹仍在基础字段中。这些字段仍可解析和编辑，参数支持状态、默认值及运行时行为不变。客户端须保留既有和未保存的高级值，不因收起表单删除参数；其他协议的字段分层不由此调整。

范围预览的 `unavailable_reason` 在可编辑时为 null，否则按现有准入返回 needs_sources / needs_declarations / invalid_values / no_listeners / derived_listener / legacy_declarations / lan_sharing。派生监听包含没有 canonical 声明的配置 mixed 或启动监听；原因不包含地址、凭据或来源正文。此字段仅供客户端说明禁用状态，不改变监听、转换准入、只读所有权或保存校验。

<!-- capability-inventory:general:start -->
| 状态 | 键 | 当前行为与限制 |
|------|----|----------------|
| ✅ 生效 | `mixed-port` | mixed HTTP + SOCKS5 监听端口 |
| ✅ 生效 | `port`, `http-port`, `http-listen-port` | HTTP 单端口别名；保留既有声明顺序优先级 |
| ✅ 生效 | `interface`, `socks-interface` | 独立 HTTP / SOCKS 旧端口地址；IPv4 / IPv6 literal，启动 host 覆盖优先；编辑草稿支持独立无条件配对的迁移，复杂声明保持原文 |
| ✅ 生效 | `http-listen` | 逗号分隔的独立 HTTP 地址列表；IPv4 / IPv6 literal，省略端口使用 6152，兼容裸端口；可用完整 `credential@` 前缀配置每监听 Basic 认证，显式共享 `--proxy-auth` 优先。凭据更新可热应用，诊断只展示认证状态；纯地址编辑接口仍不支持凭据 |
| ✅ 生效 | `socks-port`, `socks5-port`, `socks-listen-port` | SOCKS5 单端口别名；保留既有声明顺序优先级 |
| ✅ 生效 | `socks5-listen` | 逗号分隔的独立 SOCKS5 地址列表；IPv4 / IPv6 literal，省略端口使用 6153，兼容裸端口；认证仍走共享 proxy-auth，不接受密码前缀 |
| ✅ 生效 | `loglevel` | 进程启动时设置日志级别；热重载不重建日志 filter |
| ✅ 生效 | `log-file-size-limit` | 运行日志文件上限（MB，正整数），对所有日志级别生效，启动和热重载时应用；未设置时沿用内置上限（普通 200 MB、verbose 400 MB）；超限后写入标记并停止写入本进程日志文件 |
| ✅ 生效 | `ipv6` | 控制 DNS/出站是否使用 IPv6；透明 capture 的 interface 模式由 `ipv6-vif` 单独控制 |
| ✅ 生效 | `dns-server` | IP endpoint 使用 UDP，并在截断响应后向同一 endpoint 做 TCP retry；`tcp://`、DoH、DoH3、DoT 与 DoQ URL 按 legacy migration 进入 dedicated DNS 引擎。键缺失时使用 system resolver；键存在时只在列表显式含 `system` 才把系统 DNS 纳入，普通 upstream 失败不会隐式泄漏查询；单标签主机名和 `.local` 是系统解析例外，分别保留 search domain 与 NSS/mDNS，且不会泄漏到普通/dedicated upstream；单标签末尾 `.` 抑制 search-domain 语义。`ipv6=false` 丢弃 IPv6 server，重复 endpoint 去重；`ipv6=true` 时 A/AAAA 并发，一族成功后只额外等待 500 ms，另一族超时或失败不会丢弃已有答案。出现任一 dedicated URL 后，同列 UDP/system endpoint 只用于 hostname bootstrap；URL 无效时 fail closed。A/AAAA 正响应按 answer record set 的最小 TTL 进入 4096 项有界 LRU cache；过期值立即返回并后台 single-flight refresh，刷新失败继续保留旧值且通过 metrics 可观察 |
| ✅ 生效 | `dns-failed-server` | 接受与普通 DNS 一致的 IP UDP endpoint 和 `tcp://host[:port]`；仅在 `[Host] server:`、普通 DNS 与 system 链均无可用地址后查询。专用加密 DNS 已配置时保持 fail closed，不向此明文 fallback 泄漏；`spike dns query` 的 steps 以 `failed-server` 阶段区分 `success`、`miss`、`failed`、`blocked-encrypted` 与未配置状态 |
| ✅ 生效 | `encrypted-dns-server`, `doh-server` | TCP DNS / DoH / DoH3 / DoT / DoQ 上游；TCP DNS 使用 `tcp://host[:port]`（默认 TCP/53），DoH3 使用 `h3://host[:port]/path`（默认 UDP/443），DoQ 使用 `quic://host[:port]`（默认 UDP/853）；无可运行 endpoint 时 fail closed 而非降级到 UDP/system DNS |
| ✅ 生效 | `encrypted-dns-skip-cert-verification`, `doh-skip-cert-verification` | 关闭加密 DNS 证书校验；legacy DoH 键映射到同一字段，仅应在受控环境使用 |
| ✅ 生效 | `encrypted-dns-follow-outbound-mode`, `doh-follow-outbound-mode` | `true` 时 TCP DNS / DoH / DoH3 / DoT / DoQ endpoint 按规则和当前策略组选择出站；legacy DoH 键映射到同一字段。TCP DNS 使用 `PROTOCOL,DNS`，DoH3/DoQ 要求最终 policy 具备 UDP/datagram 能力；endpoint 域名 bootstrap 不进入专用 DNS 上游，避免递归 |
| ✅ 生效 | `always-real-ip` | 命中的域名返回真实地址，并按客户端 IP 建立有界的 60 秒域名映射供透明 TCP/UDP 路由恢复；`*` 选择全局 `redir-host` 等价模式，带排除或局部列表保留 fake-IP 与真实地址混合行为 |
| ✅ 生效 | `allow-dns-svcb` | 默认对 SVCB/HTTPS type 65 返回 NOTIMP，避免 IP hint 绕过 fake-IP；设为 `true` 后按正常 DNS 上游链原样转发；`use-application-dns.net` 始终由 UDP/TCP DNS responder 返回 NXDOMAIN |
| ✅ 生效 | `skip-proxy` | 匹配精确主机、`*.` 域名后缀、IP 或 CIDR 时在有序规则和 `pre-matching` 前返回 `DIRECT`；`spike run --disable-skip-proxy` 可关闭该 bypass |
| ✅ 生效 | `exclude-simple-hostnames` | Mac 与 Windows 系统代理应用当前 Profile 值，默认 false；Linux 不适用，不改变 policy routing |
| ✅ 生效 | `proxy-test-url`, `internet-test-url`, `test-timeout` | 策略组健康检查默认值；URL 支持 HTTP/HTTPS，节点 `test-url` 优先。TLS 握手计入总超时但不计入 HTTP RTT，默认仍使用 HTTP；WireGuard/Tailscale 的原生探测条件不变。Hysteria 2、TUIC、MASQUE 和 HTTP/3 Trust Tunnel 使用节点或 General 显式 `test-timeout` 扩展 QUIC 握手的本地空闲预算，节点值优先，默认仍为 3 秒；QUIC 协商的空闲预算也随之变化，仍受对端配置约束 |
| ✅ 生效 | `http-api`, `external-controller-access` | 启用控制 API；`http-api` 优先，可携带密码；同一 listener 在 `/spike/*` 暴露 Spike 原生路由，并在 `/v1/*` 与无版本路径暴露 Surge 兼容控制面。兼容面已映射 feature/outbound/policy list/detail/test（`GET /v1/policies?include_external=true` 另返回 `external-policies`，按加载顺序列出 policy-path 导入节点的 `name`、所属 `group` 与 `identifier`；identifier 即该节点在运行策略表中的唯一名称，同名冲突时为 `组名/节点名`，可直接作为 `$httpClient` 的 `policy`；默认 `policies` 列表本身已包含这些节点）、group select、requests、profile list/check/switch/redacted export（`GET /v1/profiles/current?sensitive=0`、`/spike/profiles/current` 与 `/spike/profiles/diff` 中，`[General]` 的 `http-api`/`external-controller-access` 密钥、`http-listen`/`socks5-listen` 每个地址的凭据和 `wifi-access-http-auth` 显示为 `<redacted>`，监听地址保留可读，这些行的行尾注释被移除；password、PSK、WireGuard `preshared-key`、token、UUID、private key 等字段（含 `shadow-tls-password` 这类带前缀的键）无论 `=` 两侧是否有空格都显示为 `<redacted>`，带引号的值整段遮蔽到闭合引号（跳过 `\"` 转义），位于引号文本（如脚本 `argument`）内的密钥字段遮蔽该段文本的剩余部分，`[Keystore]` 的 `base64=` 材料与 `[MITM]` 的 `ca-p12`/`ca-passphrase` 同样遮蔽；`sensitive=1` 被拒绝）、reload、DNS cache/flush/delay、GeoIP 国家/ASN/组织与数据库日期查询、module 安装/开关/卸载、events/rules/traffic/log-level（`GET /v1/traffic/speed` 以 `downloadSpeedHistory`/`uploadSpeedHistory` 返回最近 60 个速率采样，约每秒一个，调度延迟时一个点覆盖更长的窗口；单位字节/秒，旧点在前，启动时以 60 个 0 填满；`in`/`out` 为最新一个点） 与脚本列表/`script_text`/cron 求值；GeoIP 缺失结果为 null，非法 IP 返回 400，脚本与 CLI 复用同一查询；用户发起的兼容 group select 默认重测相关活跃路由并请求取消不匹配连接，原生 `/spike/*` 可用 `retest_active:false` 显式保留；后台 url-test、Smart 观察和 probe 不隐式取消连接；device management、MITM CA download 与 stop 仍显式 unsupported；非 loopback/wildcard TCP bind 必须有非空密码，否则启动前 fail-closed |
| ✅ 生效 | `http-api-web-dashboard` | 在 API 根路径和 `/assets/*` 提供内嵌的 spike-web 薄客户端；业务能力仍来自同一 Control API，不把 GUI 作为独立产品面 |
| ✅ 生效 | `proxy-restricted-to-lan` | 将显式代理入站限制为 loopback / 私网来源；公开 bind 没有该限制且没有 `--proxy-auth` 时启动前 fail-closed |
| ✅ 生效 | `show-error-page`, `show-error-page-for-reject` | 控制显式 HTTP 入站的错误响应 body |
| ✅ 生效 | `geoip-maxmind-url`, `asn-maxmind-url`, `disable-geoip-db-auto-update` | 加载/控制 MaxMind 国家与 ASN MMDB 下载，接受原始 MMDB、gzip MMDB 和包含对应 `GeoLite2-Country.mmdb` / `GeoLite2-ASN.mmdb` 的 tar / tar.gz；仅在内存读取目标普通文件，不展开归档到磁盘。下载及解码后的总内容上限均为 100 MiB，解码和 MMDB 校验成功后才原子替换缓存。国家 / ASN 自动更新按缓存修改时间采用七天周期，缓存缺失或 reader 未加载时立即安排后台尝试；订阅和规则资源周期不变。原生清单以 `geoip` / `asn` 列出配置的下载来源或实际加载的本地文件（含只读内置库）；禁用自动更新仍保留清单并抑制后台重试。独立 `POST /spike/geoip/update`、单项 provider 更新和同步/异步全部更新均允许自动更新关闭时显式刷新；全部更新共用最多 10 项并发队列和逐项结果，不再遗漏数据库。单项更新不拉取其他资源，本地库先校验再重读，不改写源文件。下载后从缓存 reload，激活失败保留旧运行快照但不回滚已写入数据库缓存。Mac 两个常规编辑入口已接入状态与手动更新，安装版真实下载 / 激活仍待验收，见 [Control API 契约](control-api.md#geodata-status) |
| ✅ 生效（Spike 扩展） | `geosite-url` | `GEOSITE` 规则读取的域名数据库（protobuf `GeoSiteList` 格式的 `geosite.dat`），可以是 HTTP(S) URL 或本地路径（相对路径按 Profile 目录解析）；重复设置时取最后一个。远程数据库与 RULE-SET 共用缓存、下载上限（512 MiB）、进度报告和默认 86400 秒后台刷新，并出现在 provider 清单中；同一来源不能同时作为 RULE-SET 或 DOMAIN-SET。数据库无法解码时启动 / reload 失败，未加载时校验给出提示并跳过展开 |
| ✅ 生效 | `allow-wifi-access`, `wifi-access-http-port`, `wifi-access-socks5-port`, `wifi-access-http-auth` | 在 Linux 上作为额外 LAN 监听使用；Profile auth 是 Wi-Fi HTTP 回退，CLI `--proxy-auth` 可统一覆盖 HTTP、SOCKS5、mixed 与 LAN listener |
| ✅ 生效 | `read-etc-hosts` | DNS 查询优先读取系统 hosts 文件 |
| ✅ 生效 | `use-local-host-item-for-proxy` | 开启后，经代理策略发出的 TCP/UDP 请求按第一个命中的 `[Host]` 条目（含通配符与 IP set 绑定）改写在线协议中的最终目标：IP 地址映射在其地址中随机选择一个，不按 `ipv6` 设置过滤地址族（与参考实现一致；普通 DNS 解析结果仍受 `ipv6` 设置约束）；alias（含 `target, server:dns` 形式）原样发送目标域名交由远端解析，不再匹配 `[Host]`。规则匹配、group 选择、连接记录、HTTP `Host` 头与 MITM 上游 SNI 仍使用原始域名。仅有 `server:` 或 script 的条目不改写，且作为第一个命中项时也会阻止后续条目生效；DIRECT 不受影响（本地解析已遵循 `[Host]`）；关闭时仍将原域名交给远端解析。参考实现只改写 TCP 目标，spike 有意对 UDP 同样生效，使同一域名的 TCP 与 UDP（如 QUIC 与回退的 TCP）去往同一目的地 |
| ✅ 生效 | `hijack-dns` | 同一地址/端口启动有界 UDP/TCP DNS listener；`*:53` 等 wildcard 会截获已进入 TUN 或 manual TPROXY 的任意 IPv4/IPv6 目的地址同端口查询，精确地址只截获精确目的；普通 fake A/AAAA 不预先查询真实地址，TTL 为 30 秒，IPv4 pool 为 `198.18.1.1–198.19.255.254`，IPv4 client transport 只返回 A fake-IP、IPv6 只返回 AAAA，跨族请求为空且不分配 lease。lease 原子持久化到 XDG state v3 并兼容读取 v1/v2 state，旧 `198.18.0.x` lease 仅在剩余租期内恢复；成功复用续租一小时，同一运行实例的新旧 generation 共享分配与反查，热切 Profile 保留当前租约并在激活时交接持久投影，落盘失败保留旧运行时。有效 lease 在租期/容量内跨 reload/restart 恢复，损坏状态安全丢弃。真实地址回答按来源客户端隔离并在固定 8192 项容量内保留 60 秒，同一客户端共享 IP 的最新 DNS 回答确定性覆盖旧域名；DNS flush 同步删除 cache、fake-IP 与 real-IP mapping，但把旧 fake 地址作为匿名预留持久保留到原租期结束，仍占同一有界容量，避免立即复用客户端缓存地址。TUN/TPROXY 恢复域名时 fake-IP 隐藏合成地址，real-IP mapping 同时保留真实目标 IP 供有序 IP 规则使用；TXT、MX、SRV、PTR 等其他 IN 查询按 `[Host] server:`、专用 DNS、普通 DNS、system 的既有优先级原样转发，保留 rcode、authority/additional、EDNS 与截断语义；内核 capture 只在原生 `--tun-auto-route` 或 TPROXY plan 中显式启用 |
| ✅ 生效 | `udp-policy-not-supported-behaviour` | 最终策略叶子不支持 UDP relay 时，`REJECT` 明确拒绝（Surge Mac 6.0 起的安全默认值），`DIRECT` 显式回退直连；SOCKS5 UDP、TUN、TPROXY、DNS follow-outbound 与递归 datagram `underlying-proxy` 共用同一行为 |
| ✅ 生效 | `gateway-restricted-to-lan` | 只控制透明 gateway 在已显式允许 interface、但未传 `--gateway-client-cidr` 时的默认来源：`true`（默认）使用既有 LAN CIDR 集合（不是当前子网），`false` 使用 unrestricted 来源；不影响显式 HTTP/SOCKS5/mixed listener。macOS/Windows 已挂载托管 TUN 可经 `set_gateway` 热开关，只开放 IPv4，不要求 IPv6 forwarding；状态公开准入、限制与最近错误，卸载即关闭；宿主特权组件负责转发开关与路由。Windows TUN 服务协议 v2 仅为活跃会话准备物理口和 Wintun 的 IPv4 forwarding，先记录后修改，只恢复自有修改（含会话退出和服务重启恢复） |
| ✅ 生效 | `full-header-mode` | 只影响明文 absolute-form HTTP 转发；不解密 CONNECT 内的 HTTPS。官方当前手册未列此 General 键，作为历史兼容保留；脚本的 `full-header-mode` 参数另行生效 |
| ✅ 生效 | `always-raw-tcp-hosts`, `always-raw-tcp-keywords`, `force-http-engine-hosts` | `always-raw-tcp` 会跳过 MITM/HTTP 引擎（含 SOCKS 与透明 peek）；`force-http-engine-hosts` 会把匹配的明文 HTTP（显式 HTTP、SOCKS、TUN/TPROXY peek）送进 HTTP 引擎，从不解密 TLS |
| ✅ 生效 | `http-rewrite-enabled` | Spike 扩展；默认 `true`。设为 `false` 时停用 URL/Header/Body Rewrite 与 Map Local，但不改变 `[MITM] enabled` 的独立解密状态 |
| 🟡 部分生效 | `bypass-tun`, `tun-excluded-routes`, `tun-included-routes` | 由 `capture-plan`/`tproxy-plan`/`doctor --gateway` 规范化和校验；在 `--tun-auto-route` 下成为分族的 IPv4/IPv6 policy rule，在 TPROXY plan 中成为 `inet` nft capture/return rule 与分族 local route/rule；两者均支持按 interface 与同族 client CIDR 限定 gateway，并排除 Spike 有效 UID；同 UID 的其他进程也绕过 capture（待改为精确排除）。macOS 传统 TUN 按同一 plan 安装分族路由 |
| ✅ 生效 | `block-quic` | `per-policy`、`all-proxy`、`all`、`always-allow` 会在 Linux TUN/TPROXY 透明 UDP 路径对识别出的 QUIC 流量执行；443 端口上的 DTLS、WireGuard、STUN 等非 QUIC UDP 不视为 QUIC，不受影响。策略级 `block-quic` 接受 `auto`、`on`、`off`、`adaptive`：`adaptive` 先拦截新 QUIC 握手（Initial 包）并观察 1 秒，期间出现到同一主机名（目的域名或 TLS SNI）的 TCP 连接则继续拦截，否则此后放行该主机的 QUIC；已建立连接的包不触发探测而是直接拦截，促使应用重新握手；判定结果按主机名缓存（上限 200 条）。`auto` 对 DIRECT 放行，对支持 UDP 的代理使用 `adaptive`，对不支持 UDP 的代理拦截；Hysteria2、TUIC、MASQUE、WireGuard、Tailscale 与开启 UDP relay 的 h2 CONNECT 这类原生转发 QUIC 的策略在 `auto` 下直接放行，属 Spike 扩展。显式 HTTP/SOCKS 入站无法观察原始 UDP，因此不参与此项 |
| ✅ 生效 | `proxy-test-udp` | 接受 `hostname@IPv4`，经每个目标 policy 向该地址的 53/UDP 发起 DNS A 查询；结果与 TCP 延迟、可用性和自动组选择分开记录，并由 Control API/CLI 返回 |
| 🟠 仅解析 | `replica` | **历史兼容**：保留旧 HTTP capture 配置，没有流量复制阶段 |
| ✅ 生效 | `http-api-tls` | TCP Control API 使用 TLS 1.2/1.3；由 `[MITM] ca-p12` 或 `ca-keystore-name` 中的 CA 为实际监听 IP 签发服务证书。启用但 CA 缺失/无效时启动 fail closed；Unix socket 不套 TLS；CA 变化属于 restart-required |
| ✅ 生效 | `udp-priority` | 默认开启；Linux TUN 的共享 packet writer 在 TCP/UDP 同时积压时按最多连续 8 个 UDP、随后至少 1 个 TCP 的有界调度发送，降低 UDP 排队延迟且不饿死 TCP；`false` 保留单 FIFO 行为，TPROXY 与显式 UDP 因 socket/task 独立而无需额外调度 |
| ✅ 生效 | `icmp-forwarding` | 默认开启；Linux 与 macOS TUN 对 IPv4/IPv6 echo request 使用分族 ping socket 直连转发，Windows TUN 经 ICMP helper API 从物理出口地址转发（单次 4 秒超时，最多 64 个在途），关闭时确定性丢弃；不经过代理 policy。拒绝 UDP flow 所需的 ICMP/ICMPv6 unreachable 会返回原客户端 |
| ✅ 生效 | Outbound Mode | Control API/CLI 可在进程内原子切换 `rule`、`direct`、`global`；所有显式/透明入站、端口转发、follow-outbound DNS 与 provider fetch 共享同一 Router 决策；兼容 reload 保留状态，global policy 消失时安全回退 `rule` |
| ✅ 生效 | `ipv6-vif` | `disabled`/legacy `off`、`auto`、`always` 控制 Linux TUN IPv6 address/route，并控制 TPROXY 是否启用 IPv6 listener、`inet` capture rule 与 IPv6 local route/rule；TUN `auto` 要求 namespace 已有 global IPv6 address/default route，CLI 可显式 override。IPv6 TCP/UDP/DNS/fragment/echo 与 forwarded gateway admission 已进入数据面；macOS 传统 TUN 按同一 plan 决定是否分配 IPv6 地址与路由 |
| 🟠 仅解析 | `bypass-system`, `proxy-settings-interface`, `show-primary-interface-changed-notification`, `network-framework`, `use-default-policy-if-wifi-not-primary` | **历史兼容**：旧 Apple 平台键可通过解析，但不属于当前 Linux runtime 目标 |
| 🟠 仅解析 | `set-system-socks-proxy`, `subnet-exp-wifi-always-match` | **Linux 平台不适用**：前者提供默认 true 的有效值给 Mac 宿主；false 只关闭系统 SOCKS 设置，不关闭 listener；后者仍仅保留 |
| 🟠 仅解析 | `wifi-assist`, `all-hybrid`, `allow-hotspot-access`, `compatibility-mode`, `auto-suspend`, `include-all-networks`, `include-local-networks`, `include-apns`, `include-cellular-services`, `hide-vpn-icon` | **平台不适用**：iOS Network Extension、蜂窝或状态栏语义没有 Linux 等价合同；`include-all/local-networks` 仅出现在只读 Linux plan，不进入数据面 |
| 🟠 仅解析 | legacy `all-networks` | **历史兼容**：接受旧 iOS Profile，但不建立 tunnel scope |
| 🟠 仅解析 | `debug-cpu-usage`, `debug-memory-usage` | **产品形态不适用**：不复制客户端 support mode；使用 metrics、结构化日志和标准 profiler |
<!-- capability-inventory:general:end -->

兼容 Prometheus metrics 目前**部分生效**：GET `/v1/metrics` 与 `/metrics` 返回纯文本，保留原生 `spike_*`，提供 `surge_build_info`、uptime、memory、active requests、DNS cache、active bans 及 policy in/out 指标。策略字节沿用连接入口策略计数（含入站握手/封装），重载及配置切换保留、引擎重启归零，不来自持久化流量历史。Mac memory 使用进程 physical footprint，Linux 使用 resident bytes，不可读时不伪造 0。仅这两个 GET 路径接受单个 `x-key` 查询参数，其他端点保持 header 鉴权；普通脚本返回同一文本字符串，私有编辑器拒绝访问活动实例。Mac 的 `surge_interface_in/out_bytes_total{interface}` 现已计量共同 connector 上由策略引擎创建的物理出站 TCP，以及 HTTP/SOCKS、MTProto 和端口转发的 accepted TCP，使用 OS 最近出站网卡、在 TLS/代理封装以下计数，跨多层链路不重复累计；重载及配置切换保留，重启归零。accepted 和 outbound 是不同 socket，同网卡时各计实际读写；握手和被拒绝请求已读入的字节也计入，不依赖请求记录。Control API 和内存 TUN/netstack 不作为 accepted 物理 TCP 计量。DIRECT、原生 Shadowsocks 和 SOCKS5 UDP 会话（含作为 datagram underlying）也已计量，发送使用 OS 最近出站网卡，接收使用逐包入站网卡信息，不把最近发送的网卡当成收包网卡；引擎归属显式传入会话，按物理封装后的字节计一次。Shadowsocks/SOCKS5 在解密或解析前计量，无效回复丢弃不抹去已收到的物理字节，经已有 policy datagram 承载时不增加重复计量层。SOCKS5 新建的 TCP 控制连接在 TLS 下计量，已有 underlying stream 不重复包裹；Core 到 Tailscale/外部 helper 的 SOCKS UDP 包也复用这一计量路径。`external` 策略连接本地子进程的 TCP（含预打开 UDP control）在 SOCKS 握手前计量，并在后续 I/O 保留原 owner；UDP dispatcher 不重复包裹。Tailscale 的 Core 侧 TCP 转发、自定义 DNS control/UDP/TCP retry 也已计量，转发保留 owner 和会话 lease，无效回复保留已读字节，DNS 缓存命中不计；不包含官方 daemon 自己的远程 I/O。**仅覆盖部分传输路径**：其他未接入的代理 UDP、未绑定策略作用域的 Quinn / DNS / 资源 / bootstrap、外部 daemon 与其他平台尚未接入，不代表引擎完整网卡总量。最多保留 128 个接口标签，无法归属的 UDP 与 TCP 字节进入分开的原生诊断计数，不以默认网卡或宿主整机统计替代。完整指标与采集配置见 [Control API contract](control-api.md#scraping-compatible-metrics)。

SOCKS5 UDP 入站也已接入：端口公布之前准备逐包接口元数据，在来源绑定、封装解析和队列准入前计实际收包；畸形、分片或不属于该关联的包仍丢弃、不新建请求，但不抹去物理收包字节。回包沿用原来的非阻塞写/拥塞丢弃，只计成功写入的地址封装字节，不把逻辑 payload 再计一次。accepted 与 outbound 为不同 socket，各计实际字节；不改变系统流量历史或策略计数语义。

常规编辑的 IPv6 DNS 回归覆盖根文件及 General include：使用 `update_general_profile_values` 开启 / 关闭 `ipv6` 并正常重载，以合成双栈 Host / 别名实际查询 A / AAAA。新快照返回新族配置，首次查询不复用旧缓存，重复查询命中新缓存；保留的旧快照及其缓存继续遵循原值。含未知 FINAL 策略的重载失败时活动 revision 与 DNS 回答保持。该测试无监听和外部 DNS，不证明系统 DNS、上游查询、出站连接或 Mac 保存事务 / GUI 验收，也不改变兼容状态。

按周期的流量记录**部分生效**：`spike-cli dump traffic-stat-records <today|this-month|last-month> [--json]` 与 `GET /spike/traffic-stat-records/{period}` 返回该周期已结束连接按 host 与策略合并的上传/下载字节，按总量降序。策略取规则匹配到的入口策略（与 traffic overview 排行一致）；每个周期最多 4096 条，之后新组合并入 `Other`。记录随流量历史持久化，跨日清空 today，跨月把本月转为上月，中间跳过的月份不保留旧数据。连接记录不携带出站网卡，因此**不按网卡拆分**；网卡维度见上方 `surge_interface_*` 指标。

UDP-over-TCP 会话现显式设置引擎统计归属；HTTP/2 CONNECT-UDP、VMess、AnyTLS 与 Snell 子任务通过已有 connector 上下文继承物理 TCP 计量及私有测试退役。TLS / 协议封装以下计一次，失败握手已读写字节也计入；不按逻辑 UDP payload 重复累加。本项不覆盖原生 Quinn socket，不改变上述部分生效边界。

DNS 上下文的继承适配器同时捕获当前 TCP/UDP 统计所有者，不再把继承操作当成新私有作用域而清空归属；父任务退出后仍保留，嵌套工作结束后恢复调用者的归属。新建编辑器私有作用域仍隔离活动引擎统计，worker 准入与退役不变。异步、阻塞捕获、不同所有者和私有隔离均由真实回环读写验证，不扩大未接线 socket 的计量范围。

Snell v5 原生 QPM 的 connected UDP socket 现显式保留引擎所有者，实际发送的加密首包、响应前新 socket 的封装及建立后原始包均计量；每次重建在发包前启用逐包入站信息。底层为 policy datagram 时仍只计已有物理层一次。此项不是 Quinn 适配，不改变上述其他 QUIC / UDP、外部 daemon、DNS / 资源及非 Mac 的部分覆盖限制。

WireGuard Direct peer 的 TCP、UDP 和原生测速会话工厂现传入同一引擎计量 owner，握手、keepalive 与加密数据在原始 connected UDP socket 上计量；解密器拒绝收到的包不抹去物理字节。DNS 刷新替换端点时重新绑定计量器/逐包元数据，保留累计值、原来的 AF41 握手标记与恢复、session pool 作用域及准入。policy underlying 只计已有物理层，隧道内内存 netstack 不另计；未进入 policy 的端点 DNS/其他 bootstrap 仍不包含，不改变整体部分生效状态。

macOS Hysteria2、TUIC 和 H3 的共同原生 Quinn socket 已在 UDP 物理层计量，并捕获实际引擎的观察者，内部任务继续继承现有私有 scope 准入/退役；混淆、端口跳跃和 TLS 以上不另计，policy datagram underlying 不重复计量。只计真实成功发送，保留 Quinn 的非致命发送错误语义；逐包接收保留 ECN/目的地址，无法确认接口时进入 UDP 诊断计数。当前 Apple 单消息后端的分片及 GSO/GRO 能力不变。DNS/资源/bootstrap 的未绑定作用域、外部 daemon、其他未接入路径和非 Mac 平台仍未覆盖，不代表整机或整个引擎的完整网卡总量。

macOS DNS resolver 现绑定自己的引擎统计，不采用调用者的其他引擎 owner。明文 UDP、protected/指定接口 DNS、raw message relay、TCP 重试、direct TCP/DoT/direct DoH 及 DoQ/DoH3 共用物理观察者；缓存命中不加字节，无效回复已读入的字节不抹去。graph-free bootstrap 保留父计数器但不带 Host/策略图，私有编辑器用草稿引擎的独立计数，独立无 owner resolver 不收养 ambient 引擎。重载保留累计，重启归零；上游顺序、缓存、路由、超时和证书验证语义不变。系统 resolver daemon I/O、系统 curl 回退、其他未接线 bootstrap、外部进程和非 Mac 平台仍不覆盖。

原生 HTTP 资源下载也绑定明确的引擎计数器，包括首次 snapshot 的 DIRECT bootstrap、空 provider 组的 DIRECT 回退及本机模块安装。计数发生在 HTTP/TLS 下面，gzip 按压缩线量计算，HTTP 错误不抹去已读字节；缓存命中不增加字节，重定向每跳仍按原规则重新选路。同一资源的并发下载不跨计数 owner 合并，独立无 owner 的解析不收养调用者的活动引擎；连接 worker 保留原有私有作用域。IPv6 URL 主机名在解析和 TLS 前移除方括号，HTTP authority 保留方括号。该覆盖不包含系统 curl 的 socket 或系统 DNS daemon，不代表完整引擎/整机网卡总量。

受保护 capture DNS 的 UDP 截断 TCP 重试也已在 framing 前包装物理观察者，保持原接口、完整 IPv6 SocketAddr 和 TFO override；resolver owner 不被调用者的其他引擎替换。新增双栈、三态 TFO、地址/原始消息回归精确核对 UDP 与 TCP 字节。此前重试成功的测试未验证 TCP 计量，不作为旧版本该部分已覆盖的证据；此次回环测试不计真实特权 capture 或 SYN-data 验收。

共同代理 connector 的受保护 DNS bootstrap 也沿用本次 `DialOptions.tfo_override`，而非旧 DNS 视图保存的值；启用、关闭和 auto 均作用于截断后的 TCP socket。覆盖视图共享原物理路径和端点缓存，不修改原快照；缓存命中不重新解析。Mac 回环回归通过实际 socket option 核对双栈上游、dns-follow 接口与三态切换，不代表 SYN-data、真实网络切换或特权 capture 已验收。

SIP003 的 Core 侧本地 TCP 流和 accepted underlying bridge 也分别计量，保留原计数 owner；已有 underlying 不重复包裹。进程持有/复用、队列与半关闭不变；不把本地连接的字节当成插件远程 I/O。隔离回环只验证此计量和私有 bridge 退役，不计新的外部插件互操作或 soak。

Tailscale policy HTTP bridge 的 accepted socket 也在 CONNECT/HTTP 解析前计量，已有远程流不重复包裹。动态路由预热和原生测速创建 session 前显式绑定引擎 owner，bridge worker 保留 owner 与原私有 scope；请求改写、路由、半关闭及退役不变。隔离回环覆盖双栈上游、control/DERP 分流、提前正文及拒绝请求；不包含官方 daemon 自己的远程 socket，也不代表完整引擎/整机网卡总量。

hijack-dns 的实际 UDP/TCP 监听 socket 现计入物理网卡统计，明确使用其 resolver 的引擎 owner。macOS 在 UDP 地址公布前准备元数据；Linux UDP 查询按同一 packet-info 中的到达网卡计入，透明回包源地址非本机、无法按回包 socket 查路由，因此回复计在查询的到达网卡上（路由不对称时可能与实际出口不同）。DNS 校验或并发满额丢弃不抹去已收字节；macOS 共享 socket 的回复发送/归属查询串行化；两平台都只计成功写入。TCP 在校验前计已读 framing/body 和实际回复，未读数据不计。监听与上游为不同物理 socket，各计一次；TUN/netstack 内存路径不另计，DNS 语义、并发上限及 Linux 透明回包不变。Linux TPROXY 透明捕获自身的客户端侧 socket 同样计入：接受的 TCP 双向按回到客户端的路由归属（透明 socket 去掉非本机源地址后查询）；UDP 监听启用 packet-info，每个数据报在网关授权与会话准入前按到达网卡计入，会话回包只计成功写入、按透明回包 socket 到客户端的路由归属，监听自行应答的 DNS 回包计在查询的到达网卡上；代理或 DIRECT 出站是另一物理 socket，各计一次。完整覆盖仍受上述 direct DoH、系统/外部 daemon 和其他未接线传输限制。

### 节点服务器域名解析

运行时传入当前 DNS 快照的节点拨号使用与普通真实地址查询相同的 `[Host]` 声明顺序、
通配符、静态 IP、alias 和 `server:` 上游；无匹配项时使用该快照的全局 DNS 链，包含
专用加密上游。结果保留原有 TTL 缓存、地址族限制和绑定接口约束，不使用 fake-IP。
TCP、HTTP forward 与 Core 管理的 UDP connector 共享该作用域，异步传输 worker 继承
原快照；reload 后的新请求不会借用另一个快照的解析器。WireGuard 定期重解析也遵循
`[Host]`，但不复用旧正响应。`dns-follow-interface` 下的显式 Host DNS 保持物理接口绑定；
无 Host 覆盖时，已配置加密 DNS 则经该接口查询加密上游（含其 bootstrap），否则使用接口系统 DNS 视图。已有 underlying 传输不重复在本地解析后级
节点域名；加密 DNS 自身的 bootstrap 继续使用原有独立视图，不能重新进入父解析链。
仅携带 DialOptions、没有配置快照的独立 connector 保留原有受保护系统解析路径。

## `[Proxy Group]`

### Group 类型

<!-- capability-inventory:group:start -->
| 类型或参数 | 状态 | 当前行为与限制 |
|------------|------|----------------|
| `select` | ✅ 生效 | 默认/首成员选择，可由启动参数或控制 API 切换；有效选择通过 XDG state 在 reload/restart 后恢复 |
| `url-test` / `url` | ✅ 生效 | HTTP `HEAD` 探测，支持 `interval`、按已测 RTT 过滤候选的 `timeout`、`tolerance`、`evaluate-before-use`；单次探测预算只取 per-policy / `[General] test-timeout`；connector 就绪后计时发首次 HEAD，若响应允许 keep-alive 再发第二次（对齐 Surge `Start second test`），**上报第二次 RTT**；第二次有界超时（约 `5×` 首次 RTT，夹在 800 ms–5 s）失败/超时则回退首次 RTT；任意 HTTP 状态均算成功；health/winner 与手工 override 都可跨重启恢复 |
| `fallback` | ✅ 生效 | 按健康状态、组 `timeout` RTT 过滤和成员顺序回退；`evaluate-before-use=true` 会在 TCP/HTTP/UDP 首次选路前等待一轮共享并行探测；health 与手工 override 都可跨重启恢复，override 清除前失败也不自动换成员 |
| `load-balance` | ✅ 生效 | 非持久模式从当前通过健康状态与组 `timeout` RTT 过滤的成员均匀随机选择；没有合格成员时使用全部成员；`evaluate-before-use=true` 会在 TCP/HTTP/UDP 首次选路前等待一轮共享并行探测；`persistent=true` 使用有界 host 粘滞表；可持久化手工 override，清除前跳过 balancing |
| 嵌套组测速 | ✅ 生效 | 嵌套 `select` / `subnet` 通过当前成员测试；自动组展开候选与默认成员。父组测量子组自身的路径；派生成员 `Name (via Relay)` 与原策略分别测速，同名叶子的不同有效路径不合并；仅向兼容路径传播结果，`load-balance` 对可用成员 RTT 取均值。只测到部分候选时不刷新子组周期；后台轮测与控制 API 使用同一目标语义 |
| Linux 网络变化 | ✅ 生效 | 通过 route netlink 监听 link/address/route 变化，250 ms 防抖后清理真实 DNS cache、real-IP domain mapping 与 DNS 连接池、自动组健康/粘滞状态和长连接会话；手工组选择与 fake-IP lease 保留；`/status` 显示计数和最近事件 |
| `subnet` / `ssid` | ✅ 生效 | 条件按声明顺序首个命中；支持 `SSID`（区分大小写 glob）、`BSSID`（不区分大小写 glob）、`ROUTER`（默认网关 IP）、`TYPE:WIFI/WIRED/CELLULAR`、`MCCMNC` 与 legacy bare 条件；deprecated `cellular=` 在 cellular 网络上优先于普通条件，未命中使用 `default`。Linux 自动读取默认路由/interface 类型，Wi-Fi/蜂窝元数据可由 `SPIKE_SSID`、`SPIKE_BSSID`、`SPIKE_NETWORK_TYPE`、`SPIKE_MCCMNC` 注入；netlink 网络变化会失效选择与长连接，手工 override 保留至清除；Windows 从 WLAN 服务读取默认出口的 SSID/BSSID，关联与漫游变化触发重新选择，定位权限关闭时保持未知 |
| `smart` | ✅ 生效 | 使用真实流量首包延迟、应用层失败 EWMA，以及真实 TCP socket 的重传增量评分（Linux `TCP_INFO`、macOS `TCP_CONNECTION_INFO` 按段/包计数；Windows `SIO_TCP_INFO` 只提供字节数，按 MSS 换算为估计段数）；重传率按 Surge 文档约每 1% 增加 50 ms，Control API/metrics 分别公开样本来源与计数。其他平台、QUIC、复用 session 或无法取得 socket 的 transport 显式报告降级且不伪造零丢包；约 1 小时站点亲和（目的地按主机记录，Google 各国搜索域名与 YouTube 等 Google 服务域名合为一个站点）、使用频率衰减和 `policy-priority` 参与评分；TCP 流按每段下行突发的首个 MiB 计时，同一目的地记录到的最快值为基线（不慢于基线的新值刷新它，24 小时未刷新则失效，下一次计时成为新基线；无基线时不判慢），同一成员 10 分钟内连续三次达到至少 2 秒且不低于基线 4 倍时，该成员对此目的地记为失败、新连接不再优先选它（30 分钟内第二个成员也如此则视为目的地本身慢，重置基线），规则见 [Smart 选路与失败恢复](smart-selection.md#slow-transfers)；首次发送后 3 秒无任何 TCP/UDP 响应会记为失败并影响后续连接；客户端从未写入的 TCP 连接（如浏览器预连接）上的读错误或 EOF 不计入失败；即使空闲也固定每 5 分钟复测，超过 12 个成员时后台轮次只测 most-used 与 least-recently-tested 子集，手工测试仍覆盖全部；TCP/HTTP 支持自适应 backup connector；health、评分、使用频率、winner、未过期站点亲和及手工 override 均有界持久化；官方未公开的内部决策细节无法逐项复制，Windows 重传只能按字节估算段数，均属平台或信息边界 |
| 空组与循环组 | ✅ 生效 | 没有可用成员的组回退到 `DIRECT`，路由与日志节点标记为 `SUBSTITUTE`，并按组只告警一次；适用于静态空组及暂时为空的 provider 组。循环组记录完整路径后以 `FAILED` 标记的 reject 策略处理，TCP/HTTP/UDP 和路由解释语义一致；合同见 [Decision 003](../decisions/003-policy-group-failure-semantics.md) |
<!-- capability-inventory:group:end -->

Smart 的候选与重试顺序见 [Smart 选路与失败恢复](smart-selection.md)：近优候选、其他/未知候选、最近一次可用性测试失败的候选分层打散；连接失败只提高评分并记入目的地记录，不直接降入末层。底层出口变化仍会失效旧路径观测，但重新变成未知的候选不会抢占已有健康首选。TCP/HTTP 无有效历史时 500 ms 启动备选，后续按 `1/2/4/8/16/32` 倍间隔继续尝试，明确失败则立即尝试下一项；总 deadline 和严格手工 override 保持。采样历史存储、随机序列及平台重传能力不宣称与其他实现逐项相同。

### Group 组合与参数

| 类型或参数 | 状态 | 当前行为与限制 |
|------------|------|----------------|
| 嵌套 group | ✅ 生效 | 支持递归解析，并限制最大深度 |
| 参数值引号 | ✅ 生效 | 参数值两侧的空白不计入值；用一对双引号包裹时保留引号内的首尾空格，例如 `external-policy-name-prefix="[Remote] "`；`policy-regex-filter` / `policy-path-regex-filter` 引号内的空格同样属于正则。引号不成对时按旧规则去掉引号和空白。成员名仍去掉首尾空白 |
| `include-all-proxies` | ✅ 生效 | 展开叶子策略 |
| `include-other-group` | ✅ 生效 | 仅展开被引用组的成员，支持前向引用与多级传递展开；被引用组为空或 provider 尚未就绪时不注入组名占位 |
| group `url` | 🟠 仅解析 | **历史兼容**：保留旧 Profile 语法但不参与测速；使用每个 policy 的 `test-url`，未设置时回退到 `[General] proxy-test-url` / `internet-test-url` |
| `policy-regex-filter`, `policy-path-regex-filter` | ✅ 生效 | 目标语义对齐 Surge Mac `NSRegularExpression`（ICU）：**部分匹配**、默认区分大小写、支持 look-around / `\x{…}` Unicode 转义 / 内联 `(?i)` 等常见 profile 写法；实现为 `fancy-regex`（非逐位复刻 ICU，极少数 ICU 专有写法可能仍有差异）；非法模式**不匹配任何名称**（不再回退到子串匹配） |
| `policy-path` 本地/远程 | ✅ 生效 | 本地文件在启动/重载时加载；远程 URL 在**启动与普通热重载**时只读已有缓存（不发起网络），无缓存或成功加载为空时该组使用 `DIRECT/SUBSTITUTE`，与 Surge Mac 一致（官方同样先启动、空组以 SUBSTITUTE 代替，再自动下载缺失资源，只是额外弹出外部资源窗口；Spike 通过 `GET /providers` 的 `missing`/`refreshing` 暴露该状态）；缓存缺失时后台调度立即拉取（不加抖动），成功后发布新 snapshot；**后台调度**与控制面 `POST /providers/refresh`（全部或按 `id` 单条）会强制拉取；下载/解析失败的资源保留上次缓存，全部刷新时同批成功的资源照常激活，单条刷新失败则保留旧 snapshot；指向完整 profile 时只读取其中的 `[Proxy]` 段，其余段落不解析也不校验；与内建策略同名的条目（如订阅中的 `DIRECT = direct`）被跳过，不成为组成员；也接受 YAML 配置（Clash / mihomo 格式）的顶层 `proxies` 列表，按上文 YAML 节点导入的规则转换，`proxies: []` 或空值是合法的空列表，语法错误、`proxies` 不是列表或没有顶层 `proxies` 键时按格式错误处理；无法转换的节点先经内建名与 `policy-regex-filter` 过滤，再逐个跳过并计入 skipped、写入告警日志；`dialer-proxy` 在此处不支持（组可能给节点改名），请改用组的 `underlying-proxy`；被忽略的选项按列表去重，每个列表最多记录 16 条告警 |
| `update-interval` | ✅ 生效 | URL `policy-path` 的缓存新鲜度和后台刷新周期；默认 86400 秒，`0` 或无法解析的值使用默认周期，负数关闭自动刷新（缓存缺失时仍下载一次），调度器增加有界抖动 |
| `external-policy-name-prefix`, `external-policy-modifier` | ✅ 生效 | 导入 `policy-path` 时应用（如 `underlying-proxy=…` 注入到每条导入代理） |
| group `underlying-proxy` | ✅ 生效 | 作用于该组的直接代理成员，来源包括显式列出、`policy-path`、`include-all-proxies` 与 `include-other-group`。每个成员显示为派生策略 `Name (via Relay)`，有独立的测速、统计和选择；组的值覆盖成员自身的 `underlying-proxy`（包括 `external-policy-modifier` 注入的值）。嵌套组不受影响，按自己的配置运行；`DIRECT` / `REJECT` 保持原样。只想让部分成员走链路时，把它们放进带 `underlying-proxy` 的子组。`subnet` 组不支持该参数；组以自身为 underlying、引用未知策略、派生名与已有策略重名或链路成环时显式报错。TCP、UDP、健康探测、路由解释和 Control API 使用同一语义。**迁移**：旧版本让最外层组覆盖嵌套组内的叶子，现在不再穿透；依赖该行为的配置需在子组上声明。已保存的选择若是原成员名，会自动对应到派生成员。 |
| smart `interval` | 🟠 仅解析 | **条件性无效**：smart 固定每 5 分钟复测，配置值不生效 |
| smart `policy-priority` | ✅ 生效 | 按配置顺序应用首个匹配的 `REGEX:FACTOR`；与 `policy-regex-filter` 共用 fancy-regex 语义：默认区分大小写、支持 look-around、Unicode `\\x{…}` 与内联 `(?i)`。factor 必须为有限正数，`0`、负数、非有限数和无效正则会在 check/启动阶段拒绝；单值最多 64 KiB、256 条规则，单条 regex 最多 4 KiB |
| smart 成员/嵌套约束 | ✅ 生效 | `DIRECT` / `REJECT*` 与显式 group 成员按 Smart 语义静默忽略，未知名称仍作为配置错误；可通过 `include-other-group` 导入其他组的叶子成员；smart 也不能作为 `url-test`、`fallback`、`load-balance` 的显式成员 |
| 回避策略（Avoid） | ✅ 生效 | 运行时标记，不写入 Profile：`url-test`、`fallback`、`load-balance`、`smart` 在仍有其他可用成员时跳过被回避的策略，没有其他可用成员时仍会使用它；回避某个策略也覆盖其派生成员 `Name (via Relay)`。`select` / `subnet` 组、手工 override 和规则直接引用不受影响。集合在 reload 后保留仍存在的策略名，core 重启后清空；通过 `GET`/`POST /spike/policies/avoided` 与 `spike-cli policy avoid list\|add\|remove\|clear` 管理，组成员的 `member_info.avoided` 标出受影响成员 |
| `hidden` | ✅ 生效 | Control API 按 Profile 顺序返回全部组并携带 `hidden` 标志；内嵌 UI 默认过滤隐藏组，用户可通过 “Show all groups” 显示全部 |
| `category` | ✅ 生效 | 作为纯展示元数据保留并通过 Control API 的 group `category` 字段公开；Mac 状态栏与 Windows 托盘、策略页按配置顺序展示可见策略组，category 子菜单放在该分类首个策略组的位置，分类内部保留配置顺序；不影响路由、选择或测速语义 |
| `no-alert`, `icon-url` | 🟠 仅解析 | **产品形态不适用**：不产生客户端通知或图标，不影响 CLI/API 运行时 |

## `[Rule]`

规则按配置顺序线性匹配，第一条命中即返回。解析成功仍可能因当前入站没有所需上下文而永不命中。

<!-- capability-inventory:rule:start -->
| 规则 | 状态 | 当前行为与限制 |
|------|------|----------------|
| `DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `DOMAIN-WILDCARD` | ✅ 生效 | 域名匹配；wildcard 支持 `*`、`?` 与 `[...]` character class，且忽略大小写与 hostname 尾部 root dot |
| `DOMAIN-REGEX` | ✅ 生效（Spike 扩展） | 用 Rust `regex` 语法匹配 hostname（已转小写、去掉尾部 root dot），未锚定时命中任意子串；模式本身区分大小写，不支持环视和反向引用。不进入域名索引，按声明顺序与其他规则一起求值；支持 `extended-matching`、`pre-matching`、逻辑规则与 RULE-SET 成员。无法编译的模式在 check/启动时报错，RULE-SET 成员则告警后省略该项。用于承接 YAML 配置的同名规则 |
| `GEOSITE` | ✅ 生效（Spike 扩展） | `GEOSITE,分类[@属性...],策略` 在展开时把 `[General] geosite-url` 数据库中该分类（不区分大小写）的条目原位铺开：Full → `DOMAIN`、Domain → `DOMAIN-SUFFIX`、Plain → `DOMAIN-KEYWORD`、Regex → `DOMAIN-REGEX`，每条继承策略与修饰符（支持 `extended-matching`、`pre-matching`）。`@属性` 只保留同时带有全部属性的条目。命中时请求记录报告 GEOSITE 行和命中的数据库条目（条目没有行号），命中数计入 GEOSITE 行。未设置 `geosite-url`、分类不存在时报错，RULE-SET 成员中则告警后省略该项；分类没有条目时告警；无法编译的正则条目告警后省略。不支持 `!` 取反，不能嵌套在 AND / OR / NOT 中，不能作为 SUB-RULE 条件，临时规则拒绝。`[Host]` 的 RULE-SET 映射展开 GEOSITE 时忽略正则条目。用于承接 YAML 配置的同名规则 |
| `IP-CIDR`, `IP-CIDR6` | ✅ 生效 | 可按需先解析目标域名；支持 `no-resolve` |
| `GEOIP`, `IP-ASN` | ✅ 生效 | 需要可用的 Country / ASN MMDB；支持大小写不敏感的 `UNKNOWN`（规则集内可省略 policy），仅在对应数据库已加载且查询为空时命中；缺库和未解析域名不算 UNKNOWN，沿用 DNS / `no-resolve` 行为 |
| `USER-AGENT` | ✅ 生效 | 显式 HTTP 请求、CONNECT header 以及进入 HTTP 引擎的请求（MITM 解密后的 HTTPS、强制进入 HTTP 引擎的明文 HTTP）可提供 UA，后者逐请求重新匹配；`*`/`?` glob 大小写敏感。未进入 HTTP 引擎的 SOCKS5 / 透明 TCP 及 UDP 无此上下文 |
| `URL-REGEX` | ✅ 生效 | 明文 HTTP 测试完整 URL；MITM 解密后的 HTTPS 请求按解密 URL（`https://…`）逐请求匹配，与官方一致；未解密的 HTTPS 没有 URL；`extended-matching` 可将 URL host 替换为已观察到的 TLS SNI 或 HTTP Host/`:authority`，无 URL 上下文时不伪造匹配 |
| `PROCESS-NAME`, `PROCESS-PATH` | ✅ 生效 | Linux/macOS/Windows 本机 TUN/TPROXY 以及同机显式 HTTP/SOCKS/mixed/MTProto/端口转发 TCP/UDP 通过有界 lookup 填充（Linux `/proc`，macOS libproc，Windows IP Helper owner-PID 表）；`PROCESS-NAME` 按 value 形态执行 basename glob、绝对路径 glob 或末尾 `/` 路径前缀，`PROCESS-PATH` 是 Spike 扩展；名称及路径在所有平台不区分 ASCII 大小写，但分隔符仍遵循平台规则。远程/转发客户端、其他平台、权限不足或歧义时不命中，unknown 原因可在 `/connections` 观察 |
| `PROCESS-CGROUP` | ✅ 生效（Spike 扩展） | Linux 本机透明流量可按大小写敏感的 cgroup path glob 匹配，并在连接 API 给出 PID/UID/cgroup/container 摘要；不是标准 profile rule |
| `PROCESS-NAME,...,include-children` | ✅ 生效 | 除连接所属进程外，也匹配可确认的父进程链。macOS 额外匹配系统归属到 App 的 XPC 等服务，Linux 读取 `/proc`，Windows 读取进程快照并检查创建时间以排除已复用的父 PID。独立启动的共享系统服务没有可靠的 App 归属时仍按服务自身匹配。 |
| `MAC-ADDRESS` | ✅ 生效 | forwarded client 在配置的 gateway interface 上执行 100 ms、4 worker 有界邻居查询：Linux 使用 netlink；macOS 使用 sysctl ARP 表，Windows 使用 GetIpNetTable2（后两者本版仅 IPv4）。只接受 source IP、interface 和有效可达状态一致的 6-byte 单播地址，规范化为大写冒号格式。跨 L3、未知、歧义、失效、超时与本机流量不命中；结果及原因由 `/connections[].client` 暴露，正/负缓存分别在 30/2 秒过期并随网络变化清空 |
| `DEVICE-NAME` | ✅ 生效 | 对 `[Device]` 与 Control API override 合成的有效设备名执行大小写敏感 `*`/`?` glob；只在 forwarded gateway flow 已解析出 MAC 时命中（macOS/Windows P1 仅 IPv4）。规则与 `/connections[].client.device_name` 使用同一原子快照；`GET /devices` 列出来源，`PUT`/`DELETE /devices/{mac}` 设置或清除持久 override |
| `SRC-IP` | ✅ 生效 | 使用显式代理客户端的 peer IP |
| `SRC-PORT` | ✅ 生效 | 使用 HTTP/SOCKS/mixed/MTProto 客户端 peer port，以及 TUN/TPROXY TCP/UDP flow source port；缺少该元数据时不命中 |
| `IN-PORT` | ✅ 生效 | 匹配 HTTP、SOCKS5、mixed 与 Wi-Fi/LAN 显式入站的本地监听端口 |
| `DEST-PORT` | ✅ 生效 | 匹配目标端口或端口集合；`SRC-PORT` / `IN-PORT` / `DEST-PORT` 均支持单端口、闭区间和 `>` / `<` / `>=` / `<=` |
| `PROTOCOL` | ✅ 生效 | 当前上下文提供 TCP / UDP / HTTP / HTTPS / MTProto 等标签；UDP 首包以有界 header 校验识别 STUN 与 QUIC，未知流量保持 UDP，且 `PROTOCOL,UDP` 覆盖两者；透明与 SOCKS5 UDP 请求记录显示同一识别结果，普通 UDP 不附加标签。SOCKS5 多目标会话按识别协议分别复用，避免混合协议记录；follow-outbound 的内部 TCP DNS、DoH、DoH3、DoT、DoQ 请求分别提供 `DNS`、`DOH`、`DOH3`、`DOT`、`DOQ` |
| `HOSTNAME-TYPE` | ✅ 生效 | 精确区分 `IPv4`、`IPv6`、`DOMAIN` 与 `SIMPLE`；transparent fake-IP 或 client-scoped real-IP mapping 恢复为域名后按恢复后的 hostname 分类 |
| `CELLULAR-RADIO`, `CELLULAR-CARRIER` | ✅ 生效 | 分别对 `SPIKE_CELLULAR_RADIO` 与 `SPIKE_MCCMNC` 注入的 Linux 网络快照匹配；radio 值保持规范大小写，carrier 使用 MCC+MNC 数字。网络类型为 Wi-Fi 时不命中；Spike 不伪造宿主无法提供的蜂窝元数据；桌面平台没有蜂窝上下文，属平台限制 |
| `SUBNET` | ✅ 生效 | 与 subnet group 共用 SSID/BSSID/router/type/MCCMNC/bare expression 引擎；Linux 自动读取默认路由与 interface 类型，SSID/BSSID/蜂窝类型和 carrier 可通过 `SPIKE_SSID`、`SPIKE_BSSID`、`SPIKE_NETWORK_TYPE`、`SPIKE_MCCMNC` 注入。Windows 自动读取 Wi-Fi 出口的 SSID/BSSID（受定位权限限制）。Linux 无法像移动平台一样自行取得全部 Wi-Fi/蜂窝元数据，需由宿主注入，属平台限制 |
| `SCRIPT` | ✅ 生效 | 执行同名 JavaScript，`$done({matched})` 决定是否命中；常量 true/false 与 `spike-eval:` 仍可用。`$httpAPI` 在运行时 control plane 已绑定时可用；脚本失败视为不命中 |
| `RULE-SET`, `DOMAIN-SET` | ✅ 生效 | 支持 inline、本地文件、远程 HTTP(S) 缓存加载及内建 `SYSTEM` / `LAN` 展开；普通启动/reload 对已有缓存立即构造 snapshot，过期项随后由后台事务刷新，冷缓存仍在激活前同步获取；远程资源默认每 86400 秒后台刷新，引用行可用 `update-interval` 覆盖。`LAN` 完整生效，`SYSTEM` 受下述入站元数据限制。`/spike/rules/match`、`/spike/rules/explain` 与 `spike rule match` 返回命中规则的来源（Profile 文件和行，或添加它的模块），并按最内层优先列出各级 set 中命中的条目。外部 RULE-SET 文件成员行与配置内 `[Ruleset]` 一样去掉空白后的 `//`、`#`、`;` 行内注释；判断不识别引号，值内空白后的这些字符同样视为注释开始。首个非空、非注释行是 `payload:` 的本地或远程 RULE-SET 按 YAML payload 列表（Clash / mihomo rule provider 的 yaml 格式）读取，逐项转换：`+.x` → `DOMAIN-SUFFIX,x`，`.x` → `DOMAIN-WILDCARD,*.x`，其余域名 → `DOMAIN`（域名只能含字母、数字、`-`、`_` 与 `.`，带端口、引号等其他字符的项不是域名，告警后省略），地址或地址段 → `IP-CIDR` / `IP-CIDR6`（单个地址补全 /32、/128），带逗号的项按无目标规则转换（规则改写同上文 YAML 配置的 `rules`，可带 `no-resolve`）；没有等价规则的项（如只匹配一级的 `*.x`）告警后省略；`GEOSITE,分类` 项按 `[General] geosite-url` 的数据库展开，check 逐条列出，运行时日志去重后最多记录 16 条；列表无法读取时整个 RULE-SET 失败。成员行号是 YAML 行号。引用行带 `payload-format=text`（Spike 扩展，值不区分大小写）时，本地或远程 RULE-SET 按每行一项的 payload 列表（rule provider 的 text 格式）读取，不再按首行判断：每行去掉首尾空白，跳过空行和以 `#`、`//` 开头的行，不去引号，也没有行尾注释，各项按上述规则转换，行号为文件行号；内置集合和 `[Ruleset]` 段引用不读取该参数并告警。DOMAIN-SET 不读 payload 列表，mrs 格式的 provider 文件不支持 |
| `AND`, `OR`, `NOT` | ✅ 生效 | 按声明顺序短路求值；只有现有元数据无法决定结果且仍依赖目标 IP 时才触发 DNS。子条件自身的 `no-resolve` 生效，RULE-SET 引用行强制的修饰符会递归进入嵌套逻辑条件。请求备注只列出实际参与命中的子规则（AND 全部子条件、OR 命中的那一项，NOT 只列自身），不列未命中分支 |
| `SUB-RULE` | ✅ 生效（Spike 扩展） | `SUB-RULE,(条件),列表名` 进入 `[Sub Rule 列表名]`。条件是括号内的一条规则，可以是 AND / OR / NOT 与带 `no-resolve` 的 IP 类规则，不能是 RULE-SET、DOMAIN-SET、FINAL 或 SUB-RULE；行尾修饰符没有作用，告警后忽略。列表在展开时原位铺开，每条规则带上从外到内的全部条件，嵌套 SUB-RULE 之后的项再加上该条件的 NOT。求值时先判断规则本身再判断条件，任一方已确定不命中就不解析 DNS；这些规则不进入域名 / IP 索引。命中时请求记录报告列表内实际命中的规则，按声明统计的命中数计入 SUB-RULE 行。规则集成员中的 SUB-RULE 告警后省略，临时规则拒绝。用于承接 YAML 配置的同名规则 |
| `FINAL` | ✅ 生效 | 最后一个启用的 FINAL 是有效兜底，之前的 FINAL 不截断后续规则；DNS 求值失败会立即停止普通规则扫描，仅 `dns-failed` 能让有效 FINAL policy 接管，且该标记不会把 FINAL 限制为仅 DNS 失败时匹配 |
<!-- capability-inventory:rule:end -->

当前官方规则面还有下列未注册能力；它们不是“未知版本自动兼容”，而是明确差距：

| 规则或参数 | 状态 | 差异归因与当前行为 |
|------------|------|--------------------|
| `notification-text`, `notification-interval` | ✅ 生效 | 实际命中发布规则通知及通知脚本事件，包含 FINAL、pre-matching 和临时规则；默认 300 秒，非负整数秒，0 不节流。当前快照内同一规则共享间隔，重载或重启重置，不持久化。Mac 投递系统通知，Linux 消费 events；未知参数仍保持原有诊断行为 |
| `always-capture=<session-name>` | ✅ 生效 | 命中规则的 HTTP 请求即使在全局捕获关闭时也会写入命名会话；会话名随记录通过 Control API 返回 |

规则字段按位置解析：TYPE 之后依次是 VALUE 和 POLICY（`FINAL` 只有 POLICY），其后的字段都是参数；`RULE-SET` / `DOMAIN-SET` 的成员行没有 POLICY，从第三个字段起都是参数，引用行的 POLICY 填入 VALUE 之后。未加引号的逗号总会切分字段，参数不会并入 VALUE 或 POLICY。规则字段支持双引号和单引号保护逗号；双引号内的 `\"` 与 `\\` 按 Profile 转义规则还原，因此带逗号的 `URL-REGEX`、policy 名和 `key=value` 参数不会改变字段边界。未闭合引号在 check/启动阶段报错，不会静默编译成另一条规则。

规则修饰符中，`no-resolve`、`dns-failed`，以及 `DOMAIN` / `DOMAIN-SUFFIX` / `DOMAIN-KEYWORD` / `DOMAIN-WILDCARD` / `DOMAIN-REGEX` / `URL-REGEX` 的 `extended-matching` 会影响运行时。该修饰符保持各规则自身的 exact、suffix、keyword、wildcard 或 regex 语义，同时增加已观察到的 TLS SNI 与 HTTP Host/`:authority` 候选；在 `RULE-SET` / `DOMAIN-SET` 引用行上会传播到兼容的子规则，并递归进入逻辑条件，set 内任一 domain rule 显式启用时也会对该 set 的所有 domain rule 生效。`SCRIPT` 的 `requires-resolve` 会在执行脚本前触发一次普通 DNS 求值并填充 `$request.dnsResult`。远程 `RULE-SET` / `DOMAIN-SET` 引用行的 `update-interval=<秒>` 会同时控制缓存新鲜度与后台刷新；`0` 视为未设置并使用默认周期，负数关闭自动刷新，同一 URL 被多次引用时采用最短的已启用周期。`pre-matching` 会把允许的 domain/IP/source/port/subnet/logical/set rule 抽取为保持原顺序的最高优先级 REJECT 列表，在 DNS responder 与 TCP 建连前仅用当时已有元数据求值；逻辑表达式会使用已知分支短路，未知的目标 IP 分支不会触发 DNS，也不会掩盖其他已命中分支。DNS listener、TUN 与 TPROXY 会同时提供真实来源 IP/端口；规则不在普通 rule pass 中重复求值。`force-remote-dns` 属于**历史兼容**。其他未注册的修饰符和 `key=value` 参数会被忽略：校验给出 warning，`check --compat` 报告 unsupported，不会被描述为已生效。

内建 `LAN` 按当前公开清单展开为 `.local`、私网、loopback、CGNAT、link-local、协议特殊用途/文档地址、IPv4 multicast，以及 IPv6 ULA/link-local 规则；除非引用行带 `no-resolve`，IP 子规则会触发 DNS 求值。内建 `SYSTEM` 按当前公开清单展开为 Apple 域名和 `trustd` / `netbiosd` 进程规则，其中域名规则可完整运行，进程规则在 Linux/macOS 同机流量（含显式代理与透明 capture）能提供进程元数据时生效，远程或转发客户端不命中。因此 `check --compat` 将 `LAN` 报告为 `active`，将 `SYSTEM` 报告为 `partial`，不会再把任一内建集静默编译为 no-op。

策略名称区分大小写：定义、去重以及规则、策略组成员和其他字段中的引用都按精确名称比较，`Proxy` 与 `proxy` 可以并存，规则中的 `direct` 不会解析为 `DIRECT`。`[Proxy]` 中恰为 `DIRECT` 的条目（如 `DIRECT = direct`）被忽略，保留内建策略；其他内建策略名称（如 `REJECT`）出现在 `[Proxy]`，或任一内建策略名称出现在 `[Proxy Group]` 时加载失败。`direct`、`Direct` 等大小写变体是普通名称。同一精确名称同时用于节点和策略组同样被拒绝。

Surge 官方的 `REJECT`、`REJECT-DROP`、`REJECT-NO-DROP` 与 `REJECT-TINYGIF` 均可作为 rule policy、group member，也可用 `[Proxy]` 的小写 type 建立别名。显式 HTTP 分别返回 403、静默挂起后关闭、永不升级的 403，以及 1px 透明 GIF；普通 `REJECT`/`REJECT-TINYGIF` 同一 hostname 在 30 秒内达到 50 次后升级为静默丢弃。静默挂起固定为 5 秒，且现有连接上限与每 hostname 采样上限共同保证资源有界。

`pre-matching` DNS 分别返回空答案、静默丢弃和 `198.18.0.244` sink；空答案与 `use-application-dns.net` NXDOMAIN 回显问题、RD/CD 标志并在 authority 段附带一条以查询名为 owner 的合成 SOA（TTL 与 minimum 均为 60 秒），上游返回的 A/AAAA 空答案同样附带 SOA，TTL 取缓存剩余时间且不超过 300 秒；SERVFAIL/NOTIMP 不附带 SOA；Linux TUN UDP 对非 DROP 变体生成 ICMPv4 Administratively Prohibited，DROP/频率升级则丢包。透明 TCP 在用户态已经完成握手后无法回到 SYN 阶段制造与 Surge Network Extension 完全相同的 RST/丢包，Spike 会立即关闭非 DROP 连接，并仅对 DROP 使用上述有界静默时序；`REJECT-NO-DROP` 仍应用 Surge 的 3 秒 100 次保护阈值。SOCKS CONNECT 对 `REJECT`/`REJECT-NO-DROP` 返回 ruleset denied，内容型变体按非 HTTP 连接关闭；SOCKS UDP 与 Linux TPROXY UDP 的 API 无法可靠向原客户端合成 ICMP，只执行对应丢包并保留类型化诊断。

历史 Surge-like 配置中的 `REJECT-IMG`、`REJECT-DICT`、`REJECT-ARRAY`、`REJECT-VIDEO` 与 `REJECT-NOVIDEO` 仍作为 Spike 兼容扩展保留；显式 HTTP 分别返回 GIF、`{}`、`[]` 和空 `video/mp4`，CONNECT 统一返回 403。默认 CI 从 Profile rule 经 router 到 HTTP listener 验证完整响应，并证明这些扩展不进入 storm tracker。它们不属于当前 Surge 官方内建清单，也不触发 Surge 的 REJECT storm 自动升级。

## 远程资源行为

Core 的 `plan_cached_profile_materialization` 可对本地根已有的多个分离 section 生成联合物化正文，复用来源绑定的 unlink 规划。各段落必须使用相同根身份、完整命名空间及缓存代，最多 128 段，累计保留正文限 64 MiB；联合候选再次校验声明与展开规则资源，复核全部旧输入。注释、换行及声明条件保留，Rule / Host / Ruleset 的本地规则资源沿用既有路径重定位，模块覆盖不固化进正文，模块变化会使计划失效。计划字段私有、不提供序列化；正文只供后续规划，复核不是文件发布许可。接口不写来源、不发布缓存或运行时。托管原件、条件化 include 及既有 unlink 不支持的 section 仍明确拒绝；这不是任意资源路径迁移、完整副本事务或 UI 功能已完成的声明。

私有编辑器 FFI 的 `prepare_cached_linked_copy` 要求原件完整来源 binding 和同步 section 列表，为同目录副本返回正文及相同 binding。非托管原件只联合物化不再同步的分离段落，选中的段落直接改为同步原文件；选中段内已有条件 include 不展开为副本文本，其条件通过原文件继续保留，不求值。其余段落保留独立正文，没有分离引用时沿用原有源码复制。托管分离原件仍复用托管规划器的全独立候选及完整来源复核，再应用原文件名同步选择；副本移除托管标记，不使用上游 URL，也不初始化或发布上游缓存。这与编辑转换生成上游关联层的接口不同。原文件名由 Core 推导，不接受客户端指定引用。准备前后复核完整来源与根正文，不写文件、创建缓存或激活配置；调用方仍须约束同目录、独占创建，校验副本及原件 binding，并在失败时仅清理自有副本。规则资源沿用物化路径重定位；Policy / Script / Map Local 资源保持根目录基准，同目录约束不可放宽为任意目录复制。独立段的条件化 include、托管分离原件的条件化 include 和不支持物化的段落仍明确拒绝；此接口不公开到 Control API。

Core 的 `plan_cached_managed_linked_copy` 单独准备托管分离原件的本地编辑层及初始上游快照正文。要求完整原件 binding、同步与可编辑 section 列表、普通本地根文件；计划字段私有且不提供序列化。它先在模块覆盖前物化全部分离段落，保留注释、换行与声明条件并重定位规则资源，再用原件托管 URL 生成选中段落的同步引用；正在编辑的段落不能继续同步。以物化正文作为虚拟远程上游重新解析关联层，检查完整声明及展开规则资源一致；模块仍由目录提供，不固化进正文。`verify_cached_managed_linked_copy` 重新规划并对比根身份、完整来源 binding、依赖身份 / 正文及候选内容；来源、离线远程缓存或模块改变会拒绝。该准备不写原件、不发布文件或缓存、不联网、不激活 runtime；初始快照不能直接作为实际上游缓存覆盖许可。条件化 include 和既有物化不支持的段落仍拒绝，不求值 REQUIREMENT 或平台条件。

`prepare_cached_managed_linked_cache` 绑定上述私有计划及原生调用方已经创建的同目录候选文件，必须匹配精确正文和设备 / inode 身份。已有上游缓存保持原文与修改时间，不覆盖；全部取消同步时不初始化上游缓存。仅缺失且仍需同步时创建私有缓存代，以物化正文独占创建初始快照并沿用原件修改时间；在私有代中复核原件和候选、生成两份新 binding，避免旧式缓存迁移时再次读取旧根造成自锁。准备对象字段私有、不提供序列化；丢弃或提交前校验失败只删除本次私有缓存代，不删除候选、原件或外部缓存。`commit` 在复核文件位置 / 身份 / 正文、旧上游缓存及依赖后发布缓存代，返回只读的双 binding 交接结果；复制的原缓存输入也须保持完整原字节。它不写配置、不激活 runtime、不授予候选文件发布许可。原生调用方仍负责候选文件所有权、发布后双 binding 校验及失败清理；交接后的完整竞态和恢复仍待实现。

隐藏来源文本接口 `linked_managed_profile_graph_copy` 为已准备的独立来源图生成托管编辑层：同步段引用有效托管 URL，其余段保留 `.dconf` 引用、条件及换行；正在编辑的段不能同步。它不读取或绑定来源，不生成上游快照，不发布文件或缓存。调用方仍须联合准备来源图及缓存种子；下述私有来源图 FFI 经 Rust 准备调用此接口，Mac 条件化 include 的保存接线仍未完成。普通 source-only 托管复制继续拒绝未物化的独立分离来源，条件只保留不求值。

隐藏 Rust `prepare_cached_managed_profile_graph` 绑定有效托管原件的完整缓存命名空间，联合准备独立本地段和另一份上游种子图。两份图使用不同副本引用，编辑本地独立段不会通过种子引用影响同步段；种子子文件返回的是相对于托管 URL 解析的虚拟远程路径，不是本地创建路径。既有来源图规划承担条件保留及规则资源重定位，候选按实际本地 / 虚拟远程命名空间重新解析，复核声明、include 条件及展开规则资源；模块仍单独应用，联合文本限 32 MiB。`verify_cached_managed_profile_graph` 保留原件、依赖身份、缓存代和候选检查，不重新随机生成路径。准备不写文件、不创建种子缓存、不联网、不激活 runtime，不提供规划序列化或发布许可。缓存交接和私有 FFI 见下文；Mac 条件化托管保存尚未接入，多文件发布 / 恢复仍由后续原生事务负责。

私有 FFI 的 `prepare_cached_managed_linked_copy` 接受嵌套 `request`，包含原件路径、缓存 / 模块目录、同步及可编辑段落、完整 `expected_binding`；返回 Core 生成的候选正文和相同 binding，不创建文件或缓存。`initialize_bound_managed_linked_document` 使用相同请求、已创建候选的路径和设备 / inode，再规划并校验正文后执行上述缓存交接，返回原件与候选的新 binding。请求不接受客户端生成的正文或上游快照；缺失 binding、额外字段、错误候选身份及旧缓存代 binding 均拒绝。这两个接口不公开到 Control API，不激活配置。段落选项检查允许列出托管分离来源，但不替代绑定规划的创建许可；默认同步排除当前可编辑段落，调用方显式选择编辑目标同步仍拒绝。旧 source-only 复制接口继续拒绝分离来源。

共享运行快照在策略资源加载及规则展开完成后，检查每条已编译规则的策略目标是否存在于实际策略表。检查包括 FINAL、逻辑组合规则及展开的规则集；可引用已加载的 policy-path 节点，不以根配置的静态名称列表代替运行命名空间。未知目标阻止启动或候选快照构建，重载及资源更新保留旧快照，不等待流量命中后才报错。错误仅报告规则序号，不回显目标名称或规则正文。脚本在执行时动态返回的策略仍遵循执行期校验；此项不是完整 Profile 语义校验或所有脚本结果的预验证。

策略资源及 include-other-group 展开后，快照构建也检查全部策略组成员是否存在于实际策略表，在身份绑定和运行状态恢复之前拒绝未知成员。已加载的外部节点、内置策略及其他策略组仍可按精确名称引用；不新增策略组循环限制，也不把资源展开前的静态列表作为准入依据。错误不回显成员名称。此项覆盖启动、重载、资源更新及共用构建器的编辑预览，不代表全部 Profile 语义或真实远程更新 / GUI 已验收。

脚本加载后、路由器绑定脚本执行器前，快照构建检查已编译 SCRIPT 条件引用的脚本存在且类型为 rule，包括展开的规则集以及 AND / OR / NOT 内部条件。沿用实际脚本运行时的大小写匹配，不执行脚本，也不预测脚本动态返回的策略；错误仅报告规则序号，不回显脚本名称或源码。此项不替代 DNS Host 脚本引用校验、真实远程更新或 GUI 验收。

同一阶段检查普通 / 通配 Host 映射所引用的脚本存在且类型为 dns。使用 DNS 配置的实际映射列表和脚本运行时的大小写查找，不执行脚本，不把脚本结果或网络可用性当成声明校验。缺失或类型错误阻止候选构建，错误仅报告映射序号。Host 集合使用 `DOMAIN-SET:` / `RULE-SET:` 语法，目前只支持地址或指定解析器动作，不支持脚本或别名；编辑检查与运行展开共用相同限制，不能把普通域名的动作支持推断为集合动作支持。此前集合脚本测试误用逗号，未实际展开集合，该证据已撤回；更正回归使用冒号、每个集合两项，并断言展开数量及不支持动作拒绝。普通静态地址、别名和指定解析器映射不受影响；实际脚本执行、真实关联更新和 GUI 验收仍需分别验证。

候选快照的无网络执行回归另行验证 Host DNS 脚本：通过完整编辑器草稿装配加载已修改脚本，实际解析通配域名、指向脚本映射的别名及静态地址；脚本的 persistentStore 写入不改变活动状态目录。缺失引用候选被拒绝后，旧快照及已准备候选的未缓存查询仍使用各自加载的脚本，释放候选后私有存储可清理。这不是 DNS 上游访问、活动快照发布、真实关联资源更新或 GUI 保存验收的证据，也不在声明校验时执行脚本。

HTTP 草稿的无网络快照回归使用内存候选正文，实际调用 URL 重定向、请求头添加、响应体正则替换及 Map Local 响应解析，核对状态码和含零字节的二进制正文。候选冻结映射文件内容，准备后的修改和删除不改变已加载响应；非法正文正则拒绝新的候选，原配置文件、源状态 / 缓存及旧快照输出保持。General 的 `http-rewrite-enabled=false` 候选关闭这四类处理，不要求已停用的映射文件存在，释放候选后私有目录可清理。此项不证明实际 HTTP 传输、MITM 证书与 TLS 握手、捕获、活动发布或原生 GUI 保存完成。

活动重载回归通过同一重写编辑接口修改根文件及逐节 include 文件，再执行正常 ControlPlane 重载；核对新活动快照的 URL 重定向、请求 / 响应头、请求 / 响应正文和文本 Map Local 状态码及正文均使用新值，原快照继续使用原值。无效 URL 正则的重载失败保留原活动快照及执行结果，include 保存不改变根文件。测试关闭默认代理监听并直接调用生产执行函数，不提供 TCP / HTTP 传输、Mac 保存事务或 GUI 验收证据；不改变上述兼容范围。

另有活动重载后的 HTTP 入站回归：用内存双工通道执行生产 HTTP 检查会话，分别收到完整 307 重定向及 203 本地映射响应；捕获记录验证改写后的请求 URL、请求头、请求正文和映射响应正文。根文件及逐节 include 更新后，新活动快照使用新值，旧快照继续返回旧值，include 根文件不变。该测试不打开监听端口、不连接上游，不覆盖 TCP listener、上游 HTTP / TLS 转发、响应重写与 Map Local 的组合或 Mac 保存事务 / GUI，不提升协议成熟度。

MITM 候选另有内存双工通道的 TLS / HTTP 入站回归：从完整草稿快照取得新 PKCS#12 CA 及 hostname，通过正常入站选择、证书签发、Rustls 客户端证书 / 主机名校验和 HTTP/1.1 ALPN 完成握手，再发送请求并核对完整 Map Local 响应。旧、新快照各自只接受对应 CA，错误 CA 明确以证书校验错误拒绝；错误 CA 口令阻止新候选构建，之后旧快照与已准备候选仍可完成各自加密交换。另以同一草稿的 `h2=true` 候选实际协商 h2，通过生产入站执行 GET / HEAD，核对映射状态码、表示长度、实际正文及捕获记录；HEAD 的实际 / 捕获正文均为零字节。客户端发送 TLS 关闭通知并等待服务端退役，源配置 / 状态 / 缓存不变，私有目录可清理。快照构建的 HTTP 配置加载失败统一标为 `load HTTP inspection`，内层保留具体解析或加载原因，不再把 MITM 或重写错误误标为 Map Local。信任根仅存在于测试客户端内存，不安装系统证书；该证据不包括 TCP listener、上游 TLS 验证、响应重写与映射的组合、活动发布或原生 GUI 保存。

本地编辑器的共用解析入口 `parse_file_with_bound_sources` 可将内存中的本地候选配置与调用方已取得的远程 include 文档一起展开，用于完整命名空间上的保存校验。它不写文件、不联网，缺失的远程输入明确失败；未提供候选文本的本地文件仍遵循普通解析器的读取及目录边界规则。来源、条件、声明顺序、循环、深度及大小检查沿用同一解析器，远程相对引用不能从本地候选集合解析。此入口本身不验证缓存 binding、运行 revision 或事务身份，调用方必须先绑定输入并在发布前复核；原生编辑器的完整远程命名空间来源选择与保存事务仍需接入，不能据此宣称已可编辑远程配置。

副本规划专用入口 `parse_planned_profile` 允许绝对路径的根文件及 include 仅存在于调用方提供的内存候选中，不创建文件。新文件使用已存在父目录的规范路径，沿用目录边界、循环、深度、大小、条件保留及重复声明顺序检查；缺失候选、缺失父目录或未绑定远程文档明确失败。普通解析和绑定来源入口仍要求本地文件已存在。此入口只验证候选展开，不验证发布所有权、缓存 binding 或事务身份，也不表示条件 Linked Profiles 的复制、保存与回滚已实现。

来源文本层的 `plan_linked_section_graph` 根据调用方已解析的物理 include 目标与副本路径，仅复制选中 section 可达的来源图；根文件的其他 section 保持原字节，子文件保留选中 section 的重复块、空块、注释及换行。重定向只替换 include 路径，保留前置或尾部条件、旧式 `//!REQUIREMENT` 和重复引用顺序；共享后代仍检查最长路径的深度，循环、陈旧行、缺失输入和副本路径冲突明确失败。此层不读取或写入文件、不验证目标绑定、不迁移规则等资源路径，也不验证完整候选语义。运行事务层仍须完成来源绑定、资源迁移、候选展开及多文件发布 / 回滚，条件配置复制尚未接入原生界面。

Core 的 `prepare_cached_profile_section_graph` 从现有缓存绑定取得原始 include 图，再按共用解析器的本地路径及远程相对 URL 规则解析目标，生成同目录的 `.dconf` 候选副本路径。准备对象保留私有来源正文、命名空间 binding 和缓存 generation；准备完成及显式复核时重读原来源，内容或 generation 变化使旧准备失效。此流程不下载、不创建副本、不返回序列化发布许可，也未接入 FFI / UI；其来源复核不替代资源路径迁移、完整候选语义检查或多文件发布身份与回滚校验。

该准备流程对复制的 `[Rule]`、`[Host]` 与命名 `[Ruleset]` 行复用扁平解除关联的资源迁移逻辑：只在副本位置会改变本地 RULE-SET / DOMAIN-SET 指向时改写引用，保留条件、注释及逻辑 symlink 路径；内置、命名、绝对及远程 URL 引用保持。规则资源沿用现有文件解析和根目录 fallback，不把远程 include 中的相对规则资源转换为 URL。副本中的 include 及其条件不由资源迁移修改，单文档与整体正文大小限制继续保持。此项不涵盖其他 section 的资源迁移、完整候选与模块语义验证、资源发布身份或多文件事务；不能据此认为条件配置复制已可发布。

准备对象还在内存中展开全部候选来源，核对 include 条件图，应用既有模块，并检查没有新增命名空间错误及规则资源展开变化。比较既有诊断时将副本位置映射回原始物理行，避免原有重复声明仅因文件名改变被当成新错误；实际候选位置和重复声明规则不变。候选摘要、规则展开摘要及依赖指纹保留在私有准备对象中，`verify_cached_profile_section_graph` 重做来源与候选检查；资源正文或模块变化使旧预览失效，模块覆盖不写进副本正文。此项只证明命名空间与规则资源预览，不证明其他运行时资源、网络行为、发布文件身份或重载 / 回滚完成，仍不提供 FFI / UI 发布许可。

`verify_section_graph_files` 另行检查物理发布阶段：准备对象捕获原根文件的内容与 dev/inode；Original 阶段要求根文件匹配且新副本不存在，Published 阶段要求所有改变文件的完整身份集合、根文件及每个普通副本的预期内容和身份，Restored 阶段要求恢复根文件匹配调用方记录的身份且全部新副本已移除。根文件沿用共用来源事务守护，新文件不以空正文冒充不存在；路径变化、缺失身份、内容变化或同内容的外部 inode 替换均失败。此函数不写入或删除文件，不授权清理，不验证原依赖、已发布命名空间或 runtime reload；它也不令多文件写入变成原子事务。发布 / 回滚协调、缓存与命名空间交接及 FFI / UI 接线仍需完成。

`verify_section_graph_publication` 在物理身份通过后重新加载实际落盘的命名空间，核对候选摘要、include 条件摘要及规则资源展开，并在前后复核原依赖；已经解除引用的上游来源仍受保护。该入口要求原 cache generation，`verify_section_graph_cache_handoff` 另允许相关缓存依赖字节相同的后继 generation；当前 generation 在整个检查期间必须稳定。`verify_section_graph_restoration` 对恢复后的根文件、已清理副本和原配置摘要作同样检查，返回当前来源 binding，不要求恢复文件继续使用旧 inode。候选中的远程来源显示名与运行加载器使用同一脱敏函数，原始 URL 仍用于私有来源 / 缓存绑定。所有入口只检查文件和缓存加载结果，不执行发布、清理、重载或回滚，不证明活动 runtime revision、网络效果或 FFI / UI 保存已经完成。

静态编辑器 FFI 提供 `prepare_cached_profile_section_graph` / `verify_cached_profile_section_graph` / `release_cached_profile_section_graph`：Core 在进程内保留最多八个私有准备对象，返回句柄、根文档、新文件正文、原来源及根身份给原生事务调用方。校验按句柄重用原准备对象，不从客户端 JSON 重建依赖；原始、发布、缓存交接和恢复阶段复用上述检查。宿主在成功、失败或取消后显式释放，释放不写文件；发布与恢复返回当前 binding。来源图准备与单文件解除关联共用普通根文件及缓存 / 模块目录保护，校验 section 名称与参数，托管根配置须先转换，所选根 section 必须仍含 include；这些拒绝均发生在生成副本前，不修改来源。`prepare_cached_profile_section_unlink` 从原始来源图的所选 section 条件范围选择计划：普通 include 返回既有 inline 计划，有条件的 include 返回 graph 准备对象，两次加载使用同一来源 binding；模块覆盖不参与此选择，不求值条件。该接口不表示已完成 UI 发布或活动 runtime 验收，私有正文不得记录到日志或偏好。

隐藏 Rust 接口 `prepare_cached_profile_sections_graph` 联合准备多个不同 section 的来源图，单段入口复用它。各段使用同一完整原命名空间，副本路径按 section 分开，即使共享上游也不混入其他段；复用单段条件保留和 Rule / Host / Ruleset 资源迁移，再校验整个候选的声明、条件和规则资源。来源文本层 `merge_linked_section_graphs` 只合并同一原根的物理行改动，冲突行、重复副本路径及总大小超限拒绝；运行准备逐段合成，不累积所有根正文副本。现有发布、缓存交接和恢复校验可复用联合准备对象，仍要求全部新副本的完整身份与恢复时全部副本不存在。该流程不写文件、不求值条件，不改变托管及受保护根目录边界；目前仍是原根文件的候选替换，不是创建新配置文件的独立副本事务，多段 FFI / Mac 入口及新根来源绑定尚未接线。

隐藏 Rust 接口 `prepare_cached_profile_graph_copy` 为同目录的新 `.conf` 准备完全独立的 include 来源图：联合复制原根全部含 include 的 section，在新根路径重新展开候选，保留条件、物理行和资源路径语义。`verify_cached_profile_graph_copy` 要求原根及依赖不变；Original / Restored 阶段要求新根与全部 `.dconf` 不存在，Published 阶段要求这些独占创建文件的完整身份集合、预期正文和实际加载命名空间一致，并返回新根 binding。同内容的外部 inode 替换、依赖正文变化、已有目标或不完整身份集合均拒绝。恢复不替换原根，不接受原根恢复身份；接口不写入、删除或激活文件。此入口仅支持全部独立的非托管来源图，不提供部分同步复制、缓存 generation 交接、崩溃恢复或清理授权；无 include 的普通复制仍走已有路径。

静态编辑器 FFI 另提供 `prepare_cached_profile_graph_copy` / `verify_cached_profile_graph_copy` / `release_cached_profile_graph_copy`。Core 在进程内保留最多八个私有独立副本准备对象，返回句柄、新根路径与正文以及 `.dconf` 创建列表；原来源和依赖不由客户端重建。阶段校验复用 Rust 入口，原始 / 恢复返回原 binding，发布返回新 binding；同时传发布和恢复身份明确拒绝，释放幂等且不写文件。此接口与原根替换的单段解除关联句柄分开，宿主须在成功、失败或取消后释放，不得记录私有正文。Mac 的关联副本入口在全部取消同步且原件为非托管 include 图时已接入：复用独占创建事务，子文件先于新根发布，身份来自创建事务，取消时按身份和正文清理全部创建文件。用户界面返回所选配置目录下的路径，Core 校验继续使用规范路径；不改变原件、启动配置或激活 runtime。实际保存、独立子文件编辑、上游变化不跟随和取消清理已有回归，完整 GUI、部分同步条件复制、托管转换、缓存交接及崩溃恢复仍待完成。

独立副本的目标父目录先规范化再与原目录比较，接受指向同一目录的本地路径别名；准备返回规范目录下的新根路径。跨目录、相对目标和已有目标仍拒绝，不通过路径别名放宽创建边界。

隐藏 Rust `prepare_cached_managed_profile_graph_seed` 为仍有同步段且缺少上游缓存的托管来源图准备私有 generation，复用单文件托管复制的独占缓存写入函数，将上游正文及所有虚拟远程子文档写入 include 缓存并同步文件，沿用原根修改时间。已有上游缓存不覆盖，全独立副本不准备种子；这两种情况返回空准备结果，不表示已验证实际缓存命名空间。准备对象的 `verify` 检查原根身份、原依赖、复制缓存字节、旧上游仍不存在及全部种子正文；持有 writer 时不从旧目录获取 reader，避免自锁。放弃对象只移除私有 generation，不修改原配置或本地副本。

种子准备对象的 `commit` 接受新根和全部独立子文件的发布身份，复用完整文件集合检查，再从私有 generation 实际加载并校验原配置和候选配置的声明、条件摘要及候选规则资源摘要。提交前核对原来源、种子、创建文件和实际缓存依赖，沿用既有 generation 的目录同步及单指针发布，返回原配置和新配置在该缓存代的 binding。它只提交缓存，不激活 runtime、不删除配置文件；失败只丢弃私有 generation，文件清理由原生保存事务负责。此入口目前仅处理缺失上游缓存的种子分支。

隐藏 Rust `verify_cached_managed_profile_graph_existing_cache` 为已有上游缓存或全独立副本检查完整创建身份，并实际从当前缓存加载原配置及新配置。同步段使用已有上游的真实内容，不以准备时的种子替代；全独立副本额外核对准备时的配置和条件摘要。返回两份配置的 binding，`cache_changed=false`，不写缓存、不激活 runtime、不删除文件；缺失或无效上游、文件集合及正文变化明确失败。提交后的失败恢复、Mac 保存及崩溃恢复仍待接入，不将这些底层检查计作完整 GUI 保存或运行时验收。

隐藏 Rust `verify_cached_managed_profile_graph_cache_handoff` 使用缓存交接返回的 binding 验证正式缓存：Published 要求新根及全部独立子文件仍具有发布身份和预期正文，并验证新配置的实际 binding；Restored 要求新文件全部不存在。两阶段均核对保留原件的身份、原依赖、原配置实际 binding 和配置 / 条件摘要，最终确认缓存代未切换。它不执行文件清理、不回退缓存指针、不激活或验证 runtime。恢复后可以保留已提交的种子缓存，因为保留原件仍使用自己的来源；取消与失败恢复协调器、Mac 保存及崩溃恢复尚未接入。

隐藏 Rust `commit_cached_managed_profile_graph` 在原生事务已创建全部文件后，使用 Published 阶段检查准备缓存，再统一选择缺失上游的种子提交、已有上游的实际绑定或全独立副本绑定。缓存写锁仅在此 Core 调用内持有，无需原生界面跨文件创建步骤保存写锁。成功返回缓存交接结果，调用方继续负责后续阶段验证及按文件身份清理；失败不删除已创建文件，不激活 runtime。此前在创建文件前准备种子的入口保持原有行为。此统一入口已通过下述私有 FFI 提供，Mac 保存及崩溃恢复尚未接入。

静态编辑器私有 FFI 提供 `prepare_cached_managed_profile_graph`、`commit_cached_managed_profile_graph`、`verify_cached_managed_profile_graph` 和 `release_cached_managed_profile_graph` 命令。准备绑定完整请求及目标，在 Core 保留最多八个进程内私有规划，原生端只取得句柄和待创建文件正文。提交按句柄串行，缓存交接结果先留在 Core 再执行交接后检查；重复提交验证并返回同一结果，不重复发布。验证的 Published / Restored 参数不能同时出现；提交前复用物理阶段检查，提交后使用保留的缓存交接结果检查。释放幂等，但不删除文件、不清理缓存或恢复运行时；原生调用方必须先完成文件事务。Mac 已接入创建、提交及当前进程内的受保护恢复，持久日志和崩溃恢复尚未完成。

Rust 来源图准备对象及缓存交接结果支持内部序列化往返，保留物理身份、来源正文、缓存绑定、依赖及命名空间摘要。读回的对象仍必须通过对应 Original / Published / Restored 检查，不因可读回而取得发布或删除权限。这不是稳定公共磁盘格式或完整恢复日志；私有 FFI 检查点入口见下文。序列化正文可能包含凭据，只能进入私有存储，不得记录到日志、偏好或对客响应；最终事务决定、Mac 重启收养与实际 App 崩溃验收仍未完成。

Unix 隐藏 Rust `save_prepared_managed_graph_checkpoint` / `load_prepared_managed_graph_checkpoint` 提供准备阶段私有检查点：写入前及读回后均验证完整 Original 阶段，版本为 1，记录上限 128 MiB。调用方提供已有绝对路径私有目录；共用写入器先独占创建同目录 0600 的 `.checkpoint-<32位小写十六进制>.tmp`，正文写完并同步后，用目录句柄无覆盖硬链接到最终记录名并同步目录。临时文件清理失败不撤销已持久发布的完整记录。最终文件不会暴露写到一半的正文，已有记录不覆盖；读取拒绝非私有文件、不支持版本和无效 JSON，格式错误不返回私有正文。中途退出可能留下未完成临时文件，不能据此创建或删除配置文件。单独子进程在临时正文写到一半、完整正文已同步及最终目录已同步三个边界直接退出，父进程确认最终记录缺失或完整、旧记录不变和 0600 权限；这不是断电验收。该检查点只保存准备规划，不保存发布文件身份、缓存提交凭据或最终决定；FFI / Mac 保存及恢复接线见下文。

Unix 隐藏 Rust `save_published_managed_graph_checkpoint` / `load_published_managed_graph_checkpoint` 另存发布阶段记录，沿用上述私有存储约束，不覆盖准备记录。记录包含规划、完整创建文件的路径 / 物理身份及可选的成功缓存交接凭据；写入前和读回后分别复用提交前 Published 核验或提交后 cache-handoff 核验，不把缺少凭据的记录推断为已提交。相同正文但被外部替换的文件仍拒绝，读回不修改配置、缓存或原件，也不自动删除文件。FFI 接线见下文，Mac 尚未使用检查点。此快照入口没有文件逐项创建日志、缓存提交前记录、恢复扫描或跨进程 / 崩溃验收；提交后凭据未写入的窗口需使用下述写前记录入口，不能仅凭快照宣称自动恢复完成。

Unix 隐藏 Rust `commit_cached_managed_profile_graph_with_checkpoint` 提供提交前持久记录路径：在缓存 writer lease 内核验完整创建身份及私有候选，准备并同步新缓存代后，将预期缓存代和交接凭据独占写入私有记录并同步，再次核验文件 / 来源 / 缓存输入，然后切换缓存指针。记录写入失败不会发布缓存，原有不带记录的提交入口不要求检查点。`load_managed_graph_cache_commit_checkpoint` 仅依据记录的原缓存代 / 预期缓存代核验 Pending 或 Committed，Pending 不返回成功凭据；不相关缓存代、来源变化或文件身份变化均拒绝，不自动继续、回滚、删除或激活配置。无需新缓存代的分支记录已经核验的原缓存交接结果。合成配置子进程回归在切换前 / 后直接 exit、跳过析构，再由父进程核验 Pending / Committed；这是提交边界进程退出证据，不是实际 App 崩溃或断电验收。此路径不依赖提交后追加凭据，FFI 接线见下文，但尚未接 Mac，也没有逐项创建日志、完整恢复决定或恢复扫描。前述单独保存发布记录入口仍是提交后快照，不具备此写前记录保证。

Unix 私有 FFI 已提供 `save_cached_managed_profile_graph_checkpoint`，以及按 `kind=prepared|creating|published|cache_commit` 核验读回的 `restore_cached_managed_profile_graph_checkpoint`。读回核验成功才分配新的进程内句柄，返回阶段和已记录的创建身份；仍沿用最多 8 个保留图、显式 release、完整来源核验和撤销后缓存交接检查，不自动删除、激活或授予原生文件所有权。提交命令接受可选 `checkpoint` 路径，省略保持原行为，提供时使用写前记录入口；已提交的同句柄重试不能改用另一检查点路径。不同阶段记录不能混用，Pending 导入不带成功缓存凭据。FFI JSON 回归覆盖独立 / 同步 / 既有缓存分支、释放旧句柄后读回、Pending / Committed、同路径提交重试及撤销核验。Mac 保存流程已接入下述逐项日志，启动扫描和完整恢复决策仍未完成。

隐藏 Rust `verify_cached_managed_profile_graph_creation` 核验创建中的完整已记录子集：只接受计划内唯一身份，已记录文件须匹配身份 / 正文，未记录目标须不存在，同时复核原配置、缓存及完整私有候选，不发布缓存。Unix `save_managed_graph_creation_checkpoint` / `load_managed_graph_creation_checkpoint` 沿用私有版本化独占存储，将该子集作为 creating 记录保存 / 读回；FFI 保存传 `creating=true` 且提供 `published` 身份数组，读回使用 `kind=creating`。已提交句柄不能回到创建阶段。两条缓存分支回归覆盖零个至全部文件的记录、部分状态不能提交缓存、未知 / 重复身份、未记录文件出现、正文变化及同内容 inode 替换拒绝；FFI 在每次创建后释放旧句柄再读回。文件创建与记录写入仍非共同原子动作，未记录的现存文件不会被收养；原生逐项保存接线见下文，尚无启动续建 / 清理或该阶段真实进程退出验收。

Unix 隐藏 Rust `verify_cached_managed_profile_graph_rollback` 及 `save_managed_graph_rollback_checkpoint` / `load_managed_graph_rollback_checkpoint` 提供单独的 restoring 阶段记录，沿用私有独占存储。记录保留完整已知创建身份及可选成功缓存凭据；读回允许记录内的文件已删除，尚存文件须匹配原身份 / 正文，未记录计划目标须不存在，未知或重复身份拒绝。无缓存交接凭据时核验原缓存与完整私有候选；有凭据时复核原来源、缓存绑定与原命名空间，不要求已撤销的候选完整可加载。检查不删除文件、不回拨已提交缓存、不激活 runtime。合成回归覆盖独立 / 同步两分支的提交前 / 后逐项删除和读回、删除完成后的 Restored 核验、原配置变化、未知缺失路径和同正文身份替换拒绝。撤销阶段实际进程退出 / 断电仍未验收。

Unix 隐藏 Rust `save_managed_graph_publication_checkpoint` / `load_managed_graph_publication_checkpoint` 提供独立的 publishing 阶段写前记录，沿用私有版本化独占存储。原生调用方先持有已写好暂存文件的物理身份，再记录计划目标与该身份，后续须将同一文件发布到目标；Core 不创建、链接或删除暂存文件。记录内目标允许尚不存在，存在时必须匹配身份 / 正文；未记录目标必须不存在，同时复核原来源、缓存和完整私有候选。不能当作已创建证明或成功缓存交接凭据；创建阶段旧记录仍要求已记录文件存在，两种格式不能混用。合成两分支回归覆盖目标尚不存在时读回、同 inode 硬链接发布后读回、同内容其他 inode / 正文变化 / 未记录目标 / 原来源变化拒绝、独占重写拒绝，以及文件未齐时缓存提交拒绝。不发布缓存或激活 runtime。FFI 与 Mac 托管复制接线见下文。

私有 FFI 保存检查点命令接受可选 `publishing=true` 与暂存文件对应的目标身份，读回使用 `kind=publishing`。creating / publishing / restoring 只能选择一个阶段；已提交或撤销中的句柄不能进入 publishing。核验读回后分配新句柄，`checkpoint_phase=publishing`、`published` 数组保留记录身份，其中目标仍可能不存在，不包含成功缓存凭据。缺少实际发布文件的句柄仍不能提交；正常创建、缓存提交及撤销核验入口不变，省略 publishing 保留旧请求。六项 JSON 回归覆盖原有四条图缓存路径，以及独立 / 同步的暂存→记录→释放旧句柄→缺少目标时读回→同 inode 发布→再次读回→创建 / 提交 / 撤销流程，包含既有缓存分支、同内容外部 inode、错误阶段及提前提交拒绝。入口不创建或删除文件，原生发布由下述 Mac 文件事务负责。

撤销记录的保存只核验计划内文件的物理所有权，不要求原来源仍未变化。严格的 `load_managed_graph_rollback_checkpoint` 保留上述原来源 / 缓存绑定检查；另有 `load_managed_graph_rollback_cleanup_checkpoint` 仅核验记录内尚存文件的身份 / 正文及未记录目标不存在，供清理 App 自己创建的文件使用。原来源变化不能阻止这种清理，但清理成功不证明旧绑定有效，也不回拨缓存或激活配置。回归覆盖提交前 / 后原来源变化时保存清理记录、严格绑定读回拒绝、物理清理读回成功及残留目标拒绝。

私有 FFI 保存检查点命令另接受可选 `restoring=true` 与已记录身份，读回使用 `kind=restoring`，采用上述物理清理核验。不能同时指定 creating 和 restoring；成功写入后句柄进入撤销阶段，不得重新提交或切回创建 / 发布阶段。相同路径重试核验既有记录，不重写身份集合，换路径拒绝；读回保留成功缓存凭据并分配新句柄。`verify_cached_managed_profile_graph_rollback` 要求句柄已有撤销记录，仅核验全部计划目标已删除，返回 `valid` 而不返回绑定证明。原有完整绑定 verify 不变。JSON 回归覆盖独立 / 同步 / 既有缓存分支、逐项删除后释放旧句柄并读回、清理完成与原绑定分别核验、同路径重试及阶段 / 路径拒绝。省略 restoring 保持旧请求格式，入口不执行原生删除或启动恢复。

Unix `begin_managed_graph_checkpoint_rollback` 及私有 FFI `begin_cached_managed_profile_graph_checkpoint_rollback {path,kind,restoring}` 从选定的 prepared / creating / publishing / published / cache_commit 记录写入新的 restoring 决定。它只读取该类型的完整私有版本 1 记录，核验计划内尚存文件的精确身份 / 正文及未记录目标不存在，不要求旧来源或缓存仍有效；不推断缓存是否提交，不保留或授予成功缓存凭据。正式记录损坏、版本 / 类型错误、未知目标或外部文件替换仍拒绝，不回退旧记录；新的决定独占保存，FFI 返回只能撤销的句柄，不允许提交或切回创建 / 发布。原有严格阶段导入和完整绑定验证不变。Mac 在选定最新记录的严格导入失败时使用这一明确撤销入口，先核验暂存目录，不修改来源 / 缓存；因此撤销意图前来源 / 缓存混合变化不再必然阻止自有文件清理。该行为补齐下文早期流程描述中的混合输入缺口，不代表损坏正式记录修复、未知文件收养或实际 App 崩溃验收。

Mac `ProfileManagedGraphJournal` 已接入托管来源图复制的实际保存流程：状态目录中的私有 UUID 日志先保存 Prepared。在目标目录旁独占创建私有暂存目录，同步目录项并记录目录身份；文件先写入并同步到暂存目录，再保存 Publishing 身份，随后以无覆盖硬链接发布同一文件、同步目标目录并移除暂存文件，最后保存 Creating。缓存提交采用写前记录入口。恢复扫描选择最新步数，同一步 Creating 优先于 Publishing，不回退损坏最新记录。记录失败沿用批量撤销；恢复失败时日志随保留的恢复对象留存，成功重试后清理。最终原生检查通过后写接受标记，或撤销及 Core 核验完成后写恢复标记；完成标记先持久写入，核验暂存目录身份后仅清理已知私有暂存文件与检查点，最后移除标记 / 日志目录，清理失败不反向撤销已完成操作。未知文件或替换目录保留，不递归清理。普通无日志复制路径不变，原配置和启动配置不变，不激活 runtime。启动 runtime 或首次创建关联副本前扫描日志，核验并撤销未完成任务；有效完成标记只触发日志清理，不能重新撤销已接受配置。恢复失败保留现场并阻止该次启动，不进入增强模式降级分支，恢复成功在同一 AppModel 内复用。Swift→真实 Core 非窗口回归覆盖逐项读回、记录失败、成功 / 取消清理、原来源变更后的自有文件清理、启动恢复、文件 / 暂存目录替换保护和发布后的身份 / 0600 权限。独立 XCTest 进程在原有六个记录边界及暂存完成、Publishing 已写但未发布、已发布但 Creating 未写三个间隙直接 exit；父进程从磁盘恢复，跳过子进程析构。不是实际 App 崩溃 / 断电验收；暂存目录创建到目录标记之间可能遗留空目录，损坏最新记录及撤销意图前来源 / 缓存混合变化仍保留并报错，外部文件系统的硬链接支持尚未验收。早期段落中关于 Mac 未接线的前置状态由本流程补齐，不代表完整恢复目标已完成。

托管来源图准备同样绑定同目录的新 `.conf` 目标，在新根路径解析候选而不替换原根。隐藏 Rust `verify_cached_managed_profile_graph_phase` 复用独立副本的完整创建身份检查：Original / Restored 要求新根及独立子文件全部不存在，Published 要求完整且唯一的身份集合、普通文件及预期正文；恢复不替换原根，不接受原根恢复身份。各阶段继续复核原来源、缓存代以及私有本地 / 虚拟远程种子候选。同内容的外部 inode 替换和恢复残留文件均拒绝，检查不删除文件。回归覆盖全独立、部分同步及全部 include 同步的图。此入口只验证文件与私有候选，不发布种子缓存，也不验证实际落盘配置的缓存 / runtime 绑定；正式缓存交接另有上述 Rust 和私有 FFI 入口，Mac 保存、多文件事务及崩溃恢复仍未完成。

隐藏 Rust 接口 `prepare_cached_linked_graph_copy` 进一步接受同步段选择：仅为未选择且含 include 的段生成独立 `.dconf`，选择段复用关联副本的原件引用重写；候选在新根路径联合展开并复核条件图、声明及规则资源。非空同步选择沿用普通关联副本的有效原件要求，不把重写后的物理行号当成已有错误定位；来源文本层 `linked_profile_graph_copy` 仅供已绑定来源图的调用方使用，普通 `linked_profile_copy` 仍拒绝未物化的独立 include。完整创建身份与原依赖守护、发布和恢复检查继续共用独立副本入口。此流程要求至少一个独立 include 段，全部同步或无独立 include 时仍用普通关联复制；不写文件，不求值条件。静态 FFI 的 `prepare_cached_profile_graph_copy` 已接受可选 `sections` 同步选择，省略或空数组保留全独立行为，私有句柄及 verify / release 格式不变。JSON 请求回归验证上游更新只影响同步 Proxy 而独立 General 不变，发布期间依赖变化拒绝、清理恢复及原件不变。Mac 已将同步选择传给 Core 并接入既有来源图创建事务；独立 General 的实际文件编辑、同步 Proxy 跟随原件、取消清理和依赖变化拒绝已有回归，不改变原件、启动配置或激活 runtime。托管条件转换、缓存交接、崩溃恢复和完整 GUI 验收继续待补。

异步运行加载器以共享规则展开器逐层发现可达的 RULE-SET / DOMAIN-SET，包括本地外部列表、命名 Ruleset 和 Host 绑定内部的远程引用，再通过现有远程缓存与安全策略加载。每轮最多并行 8 个来源；每次加载最多 128 个远程文档、合计 512 MiB、单个规则资源 128 MiB；展开深度仍有界，不限制展开条数，展开文本及来源累计限 1 GiB。重复 URL 只加载一次，更新间隔按所有可达引用合并：取最短启用间隔，只有全部引用禁用时才禁用。运行快照保存这份依赖清单，资源列表、手工更新与自动更新计划使用相同清单，不重新从当前磁盘推断运行资源。循环、深度、大小、抓取或展开失败均阻止候选配置发布；不会临时 DIRECT，也不改变远程列表禁止引用本地或内置列表的边界。同步离线展开与编辑器缓存预览不发起下载。

本地配置编辑器的 DOMAIN-SET 接口支持逐条新增、修改、删除与排序，保留注释、空行和换行；普通域名与前导点后缀条目复用引擎的转换方式，CIDR 是 Spike 的既有扩展。新条目拒绝规则字段、注释注入、无效 CIDR 和不支持的匹配类型；已有未知条目保留供修复，不改变运行时对既有资源的解析策略。文件上限为 128 MiB，不限制条目数量。

私有 FFI 的 `read_domain_set_resource` 绑定 `[Rule]`、命名 `[Ruleset]` 或 `[Host]` 中的物理 DOMAIN-SET 声明，沿用引擎相对路径解析；返回原文、逐条模型、只读状态及包含本地配置来源的指纹。Host 引用类型由 Core 解析并通过 `host_entries.resource_type` 返回，读取和修改列表不会改写 DNS 映射值或求值条件。`plan_domain_set_resource_edit` 验证原声明、资源路径与指纹，返回全来源快照和资源修改计划，不写文件、不联网。托管声明或资源只读，远程资源不能冒充本地文件，配置文档不能作为域名集改写。调用方负责完整展开校验、事务发布及失败回滚；该接口不增加数据面兼容能力，也不公开资源原文到 Control API 或日志。

`read_rule_resource` / `plan_rule_resource_edit` 共用上述来源绑定，并支持本地 RULE-SET；返回 `resource_type` 区分逐行域名与无 section 的规则成员。`ruleset_resource_entries` / `edit_ruleset_resource_entry` 提供后者的类型化增删改及排序；成员行空白后的 `//`、`#`、`;` 行内注释不计入成员，单独以 `comment` 返回，`ruleset_entries` 对配置内命名 `[Ruleset]` 同样返回；新增或修改可传入 `comment` 设置注释，空字符串清除，省略则保持，修改沿用原分隔符，新注释写作 ` // …`，仅剩分隔符的空注释也可用空字符串去掉，停用的 `#` 成员不就地修改，只改成员时注释原样保留，只改注释时成员原样保留；`ruleset_resource_disabled_entries` / `set_ruleset_resource_entry_enabled` 把单条成员原位改为 `#` 注释行以停用，或去掉标记恢复，可解析为成员的 `#` 行可直接删除，其余注释不受影响；成员继承引用处策略，保留修饰参数、注释、空行、CRLF 与未知旧行，不引入成员级策略、FINAL、pre-matching、条件或 section。新增条目沿用 Core 规则校验。列表同样使用 128 MiB 字节预算，不限制成员数量；读取可展示待修复的未知行，保存还需通过完整配置校验，不能据此声称运行时会跳过无效规则。规则展开器可使用只读本地候选内容覆盖，不改写磁盘或下载资源；计划把原列表和候选列表涉及的本地嵌套依赖加入事务，外部变化使旧绑定失效。内置及命名规则集继续优先于同名磁盘文件，远程资源的内容不由此接口验证。YAML payload 列表按转换后的规则逐项列出（行号为 YAML 行号，省略的项带原因），只能整体编辑原文，逐条增删改、停用会被拒绝，以免破坏 YAML 结构；资源接口不读取引用行的 `payload-format`，每行一项的列表按普通规则成员列出，域名与地址项显示为无法解析；文件改名时 payload 列表不含文件引用。

`read_nested_rule_resource` / `plan_nested_rule_resource_edit` 从上述物理声明沿最多 16 个父级选择逐层导航本地及命名子资源。每级绑定父路径、内容 binding、行号及原始行，Core 解析相对路径并拒绝循环、配置文件作为普通资源、陈旧声明及错误命名空间；托管祖先的只读状态向下传递，内置列表只读。读取返回资源文档及 Core 生成的选择链；显式读取 `refresh=true` 可在路径与声明不变时刷新 binding，保存计划始终复核原 binding，不接受刷新绕过。保存计划包含配置、所有祖先及原始 / 候选本地依赖，不写磁盘、不下载。远程子资源在此物理接口明确拒绝，不能错误回退同名文件；运行及缓存视图通过下述快照读取接口导航，本地祖先到缓存后代使用独立的绑定桥接接口。

命名引用优先于同名文件，资源文档增加可选 `ruleset_name`，成员使用命名 Ruleset 编辑语义，保留条件、原始 CRLF 与其他 section。唯一无未展开 include 的本地来源保留完整物理原文并允许按目标名称保存；模块或合并来源返回只读投影，不猜测可写文件。同文件中的不同命名 section 可继续导航，循环以路径和名称共同识别；保存依赖覆盖命名成员原始及候选本地引用，命名空间或旧依赖改变使原 binding 失效。`validate_ruleset_source_edit` 为 section 编辑和资源计划共用的边界校验，拒绝修改其他 section / metadata 或新增无效成员。运行及缓存视图中的命名引用从对应 profile 快照读取，不读取磁盘来替换运行内容，也不下载；直接从资源面板选择命名合并视图的物理来源仍需客户端接入。

Host 的 `RULE-SET:` / `DOMAIN-SET:` URL 可包含查询参数中的 `=`，引用前缀后也可保留空白；带空白的赋值分隔符负责分开资源地址与 DNS 映射值。解析器与原生编辑的字段定位共用分隔符规则，修改映射值或 URL 时保留注释、条件与行尾；普通域名映射的无空白赋值语法保持原样。

`read_rule_resource_sources` 从本地资源引用及祖先选择链读取命名来源清单，核对当前资源路径和 binding；显式选择的物理来源必须属于该规则集的来源目录，托管声明或祖先不能通过来源切换获得写权限。来源选择以 `source_path`、零行号及空原文进入同一导航链，之后仍可逐层打开本地成员引用。合并投影保持只读；选择物理文件后只修改其命名 section，不删除其他文件或模块贡献。`plan_rule_resource_source_edit` 及带来源选择的普通嵌套资源计划共用事务与命名边界验证，拒绝无关来源、陈旧绑定、循环、缺失资源和其他 section / metadata 修改。候选配置从绑定的本地源文本展开，保留 include 来源及其他贡献，新增 include 与规则依赖也纳入复核和事务；不写临时配置、不下载或求值条件。运行 / 缓存快照入口明确拒绝物理来源选择；完整远程命名空间中的本地来源编辑仍需后续接入。

资源读取接口也可查看 `SYSTEM` / `LAN` 内置规则集，直接返回 Core 展开器使用的无策略成员，路径标记为 `builtin:SYSTEM` / `builtin:LAN`、类型为 `RULE-SET` 且始终只读。大小写匹配与优先级沿用展开器，同名命名 Ruleset 或文件不会遮蔽内置列表；来源声明和配置快照仍需核对，编辑计划明确拒绝保存。该查看路径不读同名磁盘资源、不下载或修改列表。

私有嵌入命令 `read_profile_rule_resource` 按活动配置路径、revision、section / 命名参数、可选远程来源 ID 及所选声明的行号 / 原文读取当前运行快照的远程 RULE-SET / DOMAIN-SET 原文。运行快照保留加载器实际使用的文本，单资源最多 128 MiB、合计最多 512 MiB；超过保留上限时仅原文预览明确失败，不改变选路或 DNS 的既有加载行为。读取不访问磁盘或联网，缓存删除及未加载的磁盘修改不影响当前快照。声明可附带最多 16 个 `selections`，每级核对父路径、内容 binding、行号及原文，逐层查看命名、保留的远程及内置资源；子文档 binding 包含祖先链，循环或陈旧选择明确失败。命名优先级与普通读取一致；本地路径不能从快照入口读取，必须选物理来源。

`read_cached_profile_rule_resource` 使用运行时自己的目录；静态 `cached_rule_resource` 可在不启动运行时的情况下查看本机已有缓存。两者绑定 section 预览的指纹，固定缓存 generation 的读租约，并支持同样的逐层选择链；来源指纹包含命名成员及已缓存列表中递归引用的远程资源内容、文件身份和缺失状态，最多 512 个来源 / 512 MiB，读取后重新核对整条链和配置来源，generation 或缓存变化会拒绝旧绑定。物理声明的读取另校验来源文件属于该配置，不能通过传入任意 URL 或文件路径读取无关资源。读取不创建缓存、不下载、不写入、不运行脚本或 DNS 查询；缺失缓存明确失败。返回原文保留注释、空行与行尾，路径仅为不透明资源标识，始终只读；远程回复不生成重复的成员数组，内置回复保留类型化条目。原文仅供私有编辑器使用，不进入公共 Control API、effective config 或日志。

静态 `cached_local_rule_resource` 先核对物理根声明、本地祖先选择链及最终远程成员，再从固定缓存 generation 读取只读后代。命名物理来源选择也可进入该链，祖先仍沿用本地编辑语义。返回文档、桥接 binding 及规范化本地选择链；后续打开远程、命名或内置子资源须复用该 binding。桥接指纹额外覆盖最终远程 URL 及递归缓存依赖，即使该 URL 只出现在外部本地列表中；读取后复核祖先、完整资源指纹及 generation，变化明确失败。总选择链最多 16 级，继承缓存预览的来源与大小上限，不创建或下载缓存、不写入、不求值条件。本地根命名空间仍须可完整解析；该路径是源文件与缓存的组合，不代表不可变运行快照，也不允许从远程后代读取本地文件或写回远程来源。

私有运行命令 `read_profile_local_rule_resource` 接受活动 `profile_path`、必填 `expected_revision`、可选桥接 `expected_binding` 和相同的本地 / 后代选择链。它复核物理根声明及本地祖先后，仅从该 revision 保留的远程原文和命名空间读取只读后代，不读取缓存、不下载或写回。桥接 binding 包含物理祖先、运行路径与 revision；读取后再次复核本地祖先，后续导航复用同一 binding 与 revision。Core 重载、活动配置切换、祖先或声明变化均明确拒绝陈旧导航；缓存删除不影响远程快照内容。该路径仍需要本地根命名空间可完整解析，不等于完整远程命名空间中的本地编辑，也不允许快照后代反向打开物理本地文件。

命名 Ruleset 从 include 或本地模块合并成员时，展开保留每个成员的物理来源；其本地资源引用与普通 Rule 一样优先在成员声明文件所在目录解析，再回退到根配置目录。没有物理来源的内存声明沿用引用处路径。配置编辑器、完整配置校验与运行时使用同一个解析路径，不因进入命名规则集而丢失来源。

| 资源 | 状态 | 当前行为与限制 |
|------|------|----------------|
| 远程 `RULE-SET` / `DOMAIN-SET` | ✅ 生效 | 支持 HTTPS 和 HTTP（含公网 HTTP，与官方一致），仍拒绝 URL 凭证、fragment、链路本地与云元数据地址，重定向不能从 HTTPS 降级到 HTTP；单次规则资源下载上限 128 MiB（其他资源保留原预算）；启动时允许有界 stale cache，默认每 86400 秒刷新，引用行可用 `update-interval` 覆盖，`0` 使用默认周期，负数关闭自动刷新；有活动 snapshot 后按当前规则、分组选择和 underlying 链下载 |
| 远程 `policy-path` | ✅ 生效 | 与规则集使用同一安全下载和缓存边界，同样接受公网 HTTP；启动/普通 reload **只读缓存**；缓存缺失时后台立即拉取，到期后由后台按 `update-interval` 强制拉取，或由运维调用 `POST /providers/refresh`（可带 `{"id"}` 只刷一条）触发；下载经活动 snapshot 的 Spike policy，URL 命中资源所属组时也使用该组当前已激活的成员 |
| 远程 `#!include` | ✅ 生效 | 与其他远程资源共用 HTTPS/SSRF/redirect/cache/stale 边界；单文档上限 8 MiB、一次展开最多 128 个文档/32 MiB、默认深度 32；语法无效的文档不保留 fresh cache；实际加载的可达文档纳入 provider 自动刷新，托管文档采用其 interval，其余默认 24 小时；强制 provider 刷新绕过 fresh cache，嵌套引用沿用相同刷新及失败回退策略 |
| 后台刷新 | ✅ 生效 | 按 cache age 调度并加入有界抖动；每次只下载缓存缺失或已超过各自 interval 的远程资源（关闭自动刷新的规则集和 `policy-path` 仅在缺失时下载），GeoIP/ASN 数据库到期后单独下载；远程 `script-path` 同样按声明的 `script-update-interval`（默认 86400 秒，`0` 使用默认周期，负数关闭）刷新，共用 URL 时取最短周期，只有脚本的配置也会调度；远程 Map Local 文件按 `update-interval` 以相同规则刷新；成功的资源先进入候选缓存代，snapshot 验证及启用准备成功后整体发布；单个资源失败只保留该资源的旧缓存，不阻塞其他资源，并指数退避后只重试仍到期的资源；snapshot 构建失败保留旧 revision 和已发布缓存；`/status.provider_refresh` 暴露 enabled、计数（含 `script_providers`、`map_local_providers`）、refreshing、last_result 与累计 attempts/successes/failures |
| 外部资源清单 API | ✅ 生效 | `GET /providers` 列出当前 profile 的 policy-path / 本地及远程规则资源 / 远程 include / 文件脚本 / 远程 Map Local 文件 / 国家与 ASN 数据库：`type`、`source`、`source_kind`、`group`（若有）、`status`（`ready`/`missing`/`refreshing`）、`last_updated_unix`（缓存/本地文件 mtime）、`update_interval_seconds`（`0` 表示无自动下载），以及本进程内该资源最近一次刷新的 `last_refresh_attempt_unix` / `last_refresh_error`（可选，成功后无 error）；规则资源保留原生 `type=ruleset` 与既有远程 ID，可选 `ruleset_types` 数组表达 `RULE-SET` / `DOMAIN-SET`，同一来源不重复下载，包含嵌套及 Host-only 来源，内联/内置集合不列，本地路径取实际加载的规范路径；脚本 `type=script` 按来源合并，内联不列，下载或 UTF-8 失败保留旧缓存；远程 Map Local `data=` 文件 `type=map-local` 按 URL 合并，`references.type=data`，本地、文本及内联映射不列，下载失败保留旧缓存；数据库 `type=geoip` / `asn` 列出配置的远程 URL 或捕获的本地加载路径，禁用自动更新仍可显式刷新，下载解码与 MMDB 验证失败保留缓存；`refreshing` 只标记正在刷新的远程批次；本地资源显式刷新沿用校验和重载，不改写源文件；同步/异步全部更新包含数据库，最多并发 10 项并逐项报告；成功刷新响应可附带最新 `providers` 清单供 UI 更新 “Last updated”；兼容 `GET /v1/external_resources` 返回五类资源及成对模块来源，`POST /v1/external_resources/update` 单项或 `all` 仅更新远程资源，复用同一并发与激活流程，按 key 返回 success/错误，本地或空清单返回空对象、未知 key 为 400、刷新占用为 409；普通 `$httpAPI` 同步支持，私有编辑器不回退到活动实例 |

热重载和后台资源刷新都采用 snapshot 交换。Profile、远程 include 或 ruleset 等关键依赖失败时旧 snapshot 继续服务；后台/手动 provider 下载或解析失败的资源保留上次缓存，同批成功的资源照常激活，全部失败时保留旧 snapshot；成功得到空列表则激活空组并由数据面使用 `DIRECT/SUBSTITUTE`。启动和普通重载不会对远程 `policy-path` 发起网络请求，只读取已有缓存；无缓存时该组同样使用 `DIRECT/SUBSTITUTE`，后台刷新立即拉取缺失缓存，也可调用 `POST /providers/refresh` 恢复。远程 include、provider、ruleset 和 GeoIP 在活动 snapshot 存在时使用其 Router / PolicyEngine，重定向逐跳重新匹配；首次 snapshot 完成前走 Spike `DIRECT` bootstrap。若 provider 的下载规则指向等待该 provider 填充的空组，该请求也走相同替代路径；显式 `REJECT` 和可解析但连接失败的代理不会降级直连。显式代理、MTProto 和 Port Forwarding 的监听地址可在 reload 时事务迁移：先绑定新 socket，失败则保留旧 listener。控制 API 的 TCP/TLS/认证、dashboard、Wi-Fi HTTP 认证仍只在进程启动时计算，修改这些配置会列入 `restart_required`。Core 自管路由（`--tun-auto-route`、托管 TPROXY）时 reload 直接增量应用截获路由差异；TUN 由 App 或 Packet Tunnel 托管时，`tun-included-routes`、`tun-excluded-routes`、`bypass-tun`、External 代理地址与 `ipv6-vif` 组成的截获计划在启动截获时固定；改变它的 reload 照常激活新 snapshot，并在 `restart_required` 中列出 `capture.tun_plan`、在 `/status` 中设置 `capture_restart_required`，Mac App 随即自动重启增强模式按新计划重建路由，重启前系统路由仍按旧计划。截获计划本身无效时 reload 仍整体拒绝；重新挂载的计划与活动 profile 不一致时挂载失败。Profile `loglevel` 在没有 CLI 覆盖时可原子替换日志 filter。

所有远程 cache、GeoIP 下载、持久选择和未来 transient artifact 都与 Profile 目录分离。`--cache-dir`、`--state-dir`、`--runtime-dir` 接受绝对路径并覆盖 XDG/平台默认值；因此主 Profile 和本地 include 可从只读 mount 加载。`run` 会在解析 Profile 前创建并验证三个 writable root，普通显式代理端口不要求 root 权限。

内嵌宿主可另传只读 `bundled_geodata` Country / ASN 文件：显式环境文件覆盖优先，其次现有缓存，缓存缺失才读取随包资源；下载仍写原缓存 / 文件覆盖目标，不改写包资源。宿主输入在普通重载和编辑器隔离快照中保持，草稿守护绑定实际来源并拒绝来源变化。该输入能力不提供正式数据库、默认更新 URL 或真实下载 / 安装版验收，见 [Geodata 状态与宿主输入](control-api.md#geodata-status)。
