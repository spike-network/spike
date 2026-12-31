import {
  createContext,
  type ReactNode,
  useContext,
  useEffect,
  useLayoutEffect,
  useMemo,
  useState,
} from "react";
import { translateError, translateErrorCode } from "../lib/error-messages";
import { chineseControlLabel } from "./control-labels";
import { connectionFailureReason } from "./connection-presentation";

export type Language = "en" | "zh-CN";

const LANGUAGE_STORAGE_KEY = "spike.eui.language";
const LOCALIZED_ATTRIBUTES = ["aria-label", "data-tooltip", "placeholder", "title"] as const;

const zhCN: Record<string, string> = {
  "SPIKE CONTROL /": "SPIKE 控制台 /",
  OVERVIEW: "总览",
  GROUPS: "策略组",
  CONNECTIONS: "连接",
  CONFIG: "配置",
  LOGS: "运行日志",
  EVENTS: "运行事件",
  DIAGNOSTICS: "诊断",
  PANELS: "信息面板",
  Managed: "托管",
  strict: "严格",
  relaxed: "宽松",
  Stale: "已过期",
  "POLICY-GROUP": "策略组",
  RULESET: "规则集",
  INCLUDE: "引用文件",
  SCRIPT: "脚本",
  DOMAINSET: "域名集",
  "MAP-LOCAL": "本地映射",
  "Runtime log entry": "运行日志条目",
  "Runtime event": "运行事件",
  "The core hit an internal error and stopped": "引擎遇到内部错误，已停止运行。",
  "Runtime configuration reloaded": "引擎配置已重载",
  "Runtime configuration reload failed": "引擎配置重载失败",
  "Provider refresh started": "开始刷新外部资源",
  "Provider refresh completed": "外部资源刷新完成",
  "Policy group selection changed": "策略组选择已更改",
  "Policy group resumed automatic selection": "策略组已恢复自动选择",
  "Policy group test completed": "策略组测试完成",
  "DNS cache flushed": "DNS 缓存已清空",
  "Network environment changed": "网络环境已变化",
  "Outbound mode changed": "出站模式已更改",
  "Outbound mode fell back to rule routing": "出站模式已回退至规则模式",
  "Tailscale auth key needs attention": "请检查 Tailscale 授权密钥",
  "Tailscale node authorized": "Tailscale 节点已授权",
  "LAN device override changed": "局域网设备覆盖设置已更改",
  "Runtime feature changed": "引擎功能已更改",
  "Virtual network interface stopped accepting packets": "虚拟网络接口已停止接收数据包",
  "Script log entry": "脚本日志条目",
  "Script notification": "脚本通知",
  "Rule matched": "已匹配规则",
  "Open overview": "打开总览",
  "Open groups": "打开策略组",
  "Open config": "打开配置",
  "Open providers": "打开外部资源",
  "Open connections": "打开连接",
  "Open diagnostics": "打开诊断",
  "Open logs": "打开日志",
  Cancel: "取消",
  "Reload preview": "重载预览",
  "Preview checks the active profile without applying changes. Reload profile is a separate action.":
    "预览只检查当前配置，不应用更改。重新加载 Profile 是独立操作。",
  "Preview reload": "预览重载",
  "Previewing…": "正在预览…",
  "No changes": "无更改",
  "Hot update": "热更新",
  "Restart required": "需要重启",
  "Hot update and restart required": "包含热更新和需重启项",
  "Invalid candidate": "候选配置无效",
  Field: "字段",
  Before: "更改前",
  After: "更改后",
  "Current revision": "当前版本",
  "Candidate revision": "候选版本",
  "Runtime identity unavailable. Refresh status before previewing.":
    "无法确认运行时身份，请刷新状态后再预览。",
  "Profile changed. Refresh status and run the preview again.":
    "配置已变化，请刷新状态后重新预览。",
  "Unable to preview reload. Check the active profile and try again.":
    "无法预览重载，请检查当前配置后重试。",
  "The revision limit was reached. Restart the engine before reloading.":
    "已达到版本编号上限，请重启引擎后再重载。",
  "The candidate profile could not be validated. Check the configuration before reloading.":
    "无法校验候选配置，请检查配置后再重载。",
  "Cross-group tests": "跨组测速",
  "Test matching groups": "测试匹配的组",
  "Cancel batch": "取消批量测速",
  "Retry status": "重试查询状态",
  "Reload group catalog": "重新读取组目录",
  "{done} of {total} groups processed": "已处理 {done}/{total} 个组",
  "Stop observing this batch? An accepted test may continue in Core.":
    "停止观察此批测试？已接受的测试可能继续在引擎中运行。",
  "Tests each matching group in full, one group at a time. Closing this page stops the queue; an accepted test may continue in Core.":
    "依次测试每个匹配组的全部成员。关闭此页会停止后续排队，已接受的测试可能继续在引擎中运行。",
  "Could not bind batch tests to this runtime. Reload the group catalog.":
    "无法绑定当前运行时的批量测试，请重新读取组目录。",
  "Batch runtime changed. Reload the group catalog before testing.":
    "批量测试的运行时已变化，请重新读取组目录后再测试。",
  "Unable to confirm this group test. Retry status or stop observing.":
    "无法确认此组测试的状态，请重试查询或停止观察。",
  "Group test start is unconfirmed. Check recent tasks before starting again.":
    "组测试的启动结果尚未确认，请先检查最近任务再重新启动。",
  "Unable to confirm cancellation. Retry Cancel or inspect task status.":
    "无法确认取消结果，请重试取消或检查任务状态。",
  Download: "下载",
  Upload: "上传",
  Direction: "方向",
  Queued: "排队中",
  Running: "运行中",
  Completed: "已完成",
  Cancelled: "已取消",
  "Policy throughput test": "策略吞吐测试",
  TRANSFER: "传输",
  "Measure bounded transfer throughput using the configured Testing URL. Tests continue in Core when this page closes.":
    "使用配置中 Testing 的 URL 进行有界吞吐测试。关闭此页后，测试仍在 Core 中继续。",
  "Transfer direction": "传输方向",
  "Throughput policy": "吞吐测试策略",
  "Start throughput test": "开始吞吐测试",
  "Cancel throughput test": "取消吞吐测试",
  "Starting throughput test…": "正在启动吞吐测试…",
  "Cancellation will be sent when the task starts.": "任务启动后将发送取消请求。",
  "Unable to read throughput tasks. Retry checks status only.":
    "无法读取吞吐任务，重试只查询状态。",
  "Start result is unconfirmed. Check recent tasks before starting again.":
    "启动结果尚未确认，请先查看最近任务，再考虑重新启动。",
  "Unable to start throughput test. Check the policy, runtime and configured Testing URL.":
    "无法启动吞吐测试，请检查策略、运行时及 Testing URL 配置。",
  "Unable to observe throughput test. Check status to resume; no test is resubmitted.":
    "无法观察吞吐测试，请查询状态以恢复观察，不会重新提交测试。",
  "Cancellation is unconfirmed. Check task status before retrying.":
    "取消结果尚未确认，请先查询任务状态再重试。",
  "Forget the unconfirmed start? This does not cancel or confirm any Core task.":
    "忘记未确认的启动请求？这不会取消或确认任何 Core 任务。",
  "Forget unconfirmed start": "忘记未确认的启动请求",
  "Throughput progress": "吞吐测试进度",
  "Transferred bytes": "已传输字节",
  "Throughput test failed. Check the policy and configured Testing URL.":
    "吞吐测试失败，请检查策略及 Testing URL 配置。",
  "Check task status": "查询任务状态",
  "Recent throughput tests": "最近的吞吐测试",
  "Reload recent tests": "重新读取最近任务",
  "Reading throughput tasks…": "正在读取吞吐任务…",
  "No recent throughput tests": "没有最近的吞吐测试",
  "Observe throughput task {id}": "观察吞吐任务 {id}",
  Observe: "观察",
  "Stop observing this task? It may continue in Core.":
    "停止观察此任务？任务可能仍在 Core 中继续。",
  Panels: "信息面板",
  "Information panels": "信息面板",
  "Reload panel list": "重新读取面板列表",
  "Read-only information from the active profile. Refresh runs only the selected panel script.":
    "当前配置的只读信息。刷新只运行所选面板的脚本。",
  "Loading panels…": "正在读取面板…",
  "Unable to load panels. Retry the status query.": "无法读取面板，请重试状态查询。",
  "Panel refresh failed. Previous content is retained.": "面板刷新失败，已保留原有内容。",
  "No panels configured": "未配置面板",
  "Refresh panel {name}": "刷新面板 {name}",
  "Panel refresh needs a runtime identity. Reload the panel list to retry.":
    "面板刷新需要验证运行时身份，请重新读取面板列表后重试。",
  Pause: "暂停",
  Resume: "继续",
  PAUSED: "已暂停",
  "Export JSONL": "导出 JSONL",
  "Export Text": "导出文本",
  "Exclude keyword": "排除关键词",
  "Exclude message, target, or fields": "排除消息、目标或字段",
  "Event time order": "事件时间顺序",
  "Filter events": "筛选事件",
  "Event severity": "事件严重性",
  "Unable to export the selected records.": "无法导出选定的记录。",
  "Source port": "来源端口",
  "Process name": "进程名称",
  "Process path": "进程路径",
  "Process cgroup": "进程控制组",
  "Add only the request metadata needed by your rules.": "仅补充规则匹配所需的请求元数据。",
  "Connection details": "连接详情",
  Process: "进程",
  Container: "容器",
  "Process lookup": "进程查询",
  "Group decisions": "分组决策",
  "Phase timings": "阶段耗时",
  "Phase timings unavailable": "此连接没有阶段耗时记录",
  "Rule evaluation (including DNS)": "规则评估（含 DNS）",
  "Establishing outbound connection": "建立出站连接",
  Started: "开始时间",
  "Connection lifetime": "连接存续时间",
  "Event timeline": "事件时间线",
  "Event timeline unavailable": "此连接没有事件时间线",
  "Connection filters": "连接筛选",
  "Filter connections": "筛选连接",
  "Filter host, client, policy or kind": "筛选主机、客户端、策略或类型",
  "Connection state": "连接状态",
  "All connections": "全部连接",
  "Failed connections": "失败连接",
  "{shown} of {total} connections": "显示 {shown} / {total} 个连接",
  "Runtime readiness": "运行就绪检查",
  "Readiness checks are unavailable on this runtime.": "当前运行时不支持就绪检查。",
  "Unable to read readiness checks. Retry the status query.": "无法读取就绪检查，请重试状态查询。",
  "Not ready": "未就绪",
  Degraded: "已降级",
  "Checking…": "正在检查…",
  "Active / Expected": "活动 / 预期",
  Check: "检查项",
  Reason: "原因",
  "Available profiles": "可用配置文件",
  "Unable to load profiles. Retry the profile list.": "无法读取配置文件列表，请重试。",
  "Retry profile list": "重试配置列表",
  "Module update status checks paused. Check again to continue.":
    "模块更新状态查询已暂停，请重新检查以继续。",
  "Unable to check module updates. Retry the status query.": "无法查询模块更新，请重试状态查询。",
  "Module update result is unconfirmed. Check again before submitting changes.":
    "模块更新结果尚未确认，请重新检查后再提交更改。",
  "Module task storage is unavailable. No new update was submitted.":
    "模块任务存储不可用，未提交新的更新。",
  "Module update failed. Inspect the current module and runtime state.":
    "模块更新失败，请检查当前模块和运行状态。",
  "Module update was not accepted.": "模块更新请求未被接受。",
  "A module update is already in progress.": "已有模块更新正在进行。",
  "Submitting module update…": "正在提交模块更新…",
  "Updating modules…": "正在更新模块…",
  "Module update completed.": "模块更新已完成。",
  "Module update failed.": "模块更新失败。",
  "Module update result is unconfirmed.": "模块更新结果尚未确认。",
  "Check again": "重新检查",
  "Stop observing": "停止观察",
  "Stop observing this unconfirmed module update? This does not cancel an engine operation.":
    "停止观察这个结果尚未确认的模块更新？此操作不会取消引擎任务。",
  "Waiting…": "等待中…",
  Updated: "已更新",
  "Update All": "全部更新",
  OPERATIONS: "运行事件",
  "Bounded event timeline": "有界事件时间线",
  "Filter category, kind, or summary": "筛选分类、类型或摘要",
  "All severities": "全部严重性",
  Info: "信息",
  Warning: "警告",
  "No operational events match this filter.": "没有匹配筛选条件的运行事件。",
  "This action is not supported by this UI.": "此界面不支持该操作。",
  "Session pool metrics": "会话池指标",
  "Operational events": "运行事件",
  Events: "运行事件",
  "Rule mode": "规则模式",
  "Direct mode": "直连模式",
  "Global mode": "全局模式",
  "Flush every cached DNS answer and fake-IP mapping in the active runtime? Existing traffic stays open, but future lookups must resolve again.":
    "清除当前运行时的所有 DNS 缓存结果和 fake-IP 映射？现有连接保持打开，后续查询需要重新解析。",
  "rule {rule}": "规则 {rule}",
  "{count} records": "{count} 条记录",
  "{count} members": "{count} 个成员",
  "{count} shown": "显示 {count} 个",
  "{count} pools": "{count} 个池",
  "{count} steps": "{count} 步",
  "{count} hops": "{count} 跳",
  "{count} total": "共 {count} 个",
  "revision {revision}": "版本 {revision}",
  "Updated {time}": "更新于 {time}",
  "Loaded {time} · revision {revision}": "加载于 {time} · 版本 {revision}",
  "{down} down · {up} up lifetime": "累计下载 {down} · 上传 {up}",
  " · sampled {time}": " · 采样于 {time}",
  "{finished} finished / {started} started": "完成 {finished} / 开始 {started}",
  "{count} / seq {sequence}": "{count} / 序号 {sequence}",
  "{queued} queued / {running} running": "排队 {queued} / 运行 {running}",
  "{done} done / {failed} failed": "完成 {done} / 失败 {failed}",
  "{down} down / {up} up": "下载 {down} / 上传 {up}",
  "{keys}/{maxKeys} keys · {sessions} sessions · {perKey}/key":
    "{keys}/{maxKeys} 个键 · {sessions} 个会话 · 每键 {perKey} 个",
  "{policies} policy · {rulesets} ruleset": "{policies} 个策略资源 · {rulesets} 个规则集",
  " · last {result}": " · 上次刷新{result}",
  "Refresh task #{id}: {status}": "刷新任务 #{id}：{status}",
  "Refresh task is no longer available. Check provider status.":
    "刷新任务已不存在，请检查资源状态。",
  "Unable to query refresh task. Retrying; the task may still be running.":
    "暂时无法查询刷新任务，正在重试；任务可能仍在运行。",
  "Check status": "检查状态",
  "Unable to query refresh task. Check status; the task may still be running.":
    "暂时无法查询刷新任务，请检查状态；任务可能仍在运行。",
  "Too many unresolved refresh requests. Check status before starting another update.":
    "尚未确认结果的刷新请求过多，请先检查状态再开始更新。",
  "Provider refresh failed": "资源刷新失败",
  "Updating resources: {completed}/{total}": "正在更新资源：{completed}/{total}",
  "Updating resources…": "正在更新资源…",
  "Updating {completed}/{total}": "更新中 {completed}/{total}",
  "{failed} resources failed; active configuration unchanged.":
    "{failed} 个资源更新失败，当前运行配置未改变。",
  "Provider refresh failed; active configuration unchanged.": "资源更新失败，当前运行配置未改变。",
  "All resources updated.": "全部资源已更新。",
  Appearance: "外观",
  System: "跟随系统",
  Light: "浅色",
  Dark: "深色",
  "Opening the control console…": "正在打开控制台…",
  "LOCAL MANAGEMENT PLANE": "本地管理平面",
  "Connect to spike": "连接 Spike",
  "Enter the Control API address and secret. Your browser talks to spike-core directly — nothing is stored on a server.":
    "输入 Control API 地址和密钥。浏览器将直接连接 spike-core，不会向其他服务器保存数据。",
  "Control API base URL": "Control API 基础 URL",
  "Control API secret": "Control API 密钥",
  "Optional when the core has no password": "core 未设置密码时可留空",
  Connect: "连接",
  "Connecting to spike Control API…": "正在连接 Spike Control API…",
  "LOCAL SECRET": "本地密钥",
  "Secret stored in this browser · localStorage": "密钥仅保存在当前浏览器 · localStorage",
  "Control sections": "控制台栏目",
  Overview: "总览",
  "Policy groups": "策略组",
  Connections: "连接",
  Diagnostics: "诊断",
  Config: "配置",
  "Runtime logs": "运行日志",
  "Runtime unavailable": "运行时不可用",
  "Runtime connected": "运行时已连接",
  "Awaiting snapshot": "等待快照",
  Disconnect: "断开连接",
  "Profile and modules": "Profile 与模块",
  Refresh: "刷新",
  "Refreshing…": "刷新中…",
  "Reload profile": "重新加载 Profile",
  "Reloading…": "重新加载中…",
  "Control link interrupted": "控制连接已中断",
  "Change connection": "更改连接",
  "CONTROL SURFACE": "控制界面",
  "NO SNAPSHOT": "暂无快照",
  "Waiting for spike-core": "等待 spike-core",
  "Start spike with its Control API enabled, then check the sidecar configuration.":
    "请启用 Spike 的 Control API，然后检查配套配置。",
  "Try again": "重试",
  "OPERATIONAL SNAPSHOT": "运行快照",
  REVISION: "版本",
  "Live throughput": "实时吞吐",
  DOWNLOAD: "下载",
  UPLOAD: "上传",
  "Runtime metrics": "运行指标",
  "Live connections": "实时连接",
  "Connection success": "连接成功率",
  "Recent success": "近期成功率",
  "DNS cache": "DNS 缓存",
  "Routing rules": "路由规则",
  "Runtime uptime": "运行时长",
  "GEOIP database loaded": "GEOIP 数据库已加载",
  "GEOIP database absent": "GEOIP 数据库未加载",
  "PROCESS-LOCAL COUNTERS": "进程内计数器",
  "Runtime activity": "运行活动",
  "Kill requests": "终止请求",
  "Events retained": "保留事件",
  "Probe queue": "测速队列",
  "Probe outcomes": "测速结果",
  "Cancelled probes": "已取消测速",
  "Lifetime traffic": "累计流量",
  "BOUNDED SESSION REUSE": "有界会话复用",
  "Session pools": "会话池",
  Pool: "池",
  Occupancy: "占用",
  Active: "活跃",
  "Reuse / miss": "复用 / 未命中",
  "Created / rebuilt / evicted": "创建 / 重建 / 淘汰",
  Failures: "失败",
  "TRAFFIC DISTRIBUTION": "流量分布",
  "Connections by policy": "按策略统计连接",
  "No connection history yet.": "暂无连接历史。",
  "RUNTIME SHAPE": "运行形态",
  "Capture & resolution": "流量捕获与解析",
  Gateway: "网关",
  Forwarding: "转发中",
  "Local only": "仅本机",
  Interfaces: "接口",
  "Not exposed": "未公开",
  "DNS upstreams": "DNS 上游",
  Profile: "Profile",
  "Outbound mode": "出站模式",
  "RUNTIME ROUTING MODE": "运行时路由模式",
  Mode: "模式",
  Rule: "规则",
  Direct: "直连",
  Global: "全局",
  unavailable: "不可用",
  "Global policy": "全局策略",
  "No policies exposed": "没有可用策略",
  "Rule mode evaluates the profile, Direct bypasses rules with DIRECT, and Global sends new routing decisions to the selected policy. Existing connections keep their current path.":
    "规则模式按 Profile 求值；直连模式使用 DIRECT 绕过规则；全局模式把新的路由决策交给所选策略。现有连接保持原路径。",
  "This core does not expose /spike/outbound yet; upgrade spike-core to switch runtime modes from the dashboard.":
    "当前 core 尚未提供 /spike/outbound；升级 spike-core 后才能在控制台切换运行模式。",
  "REMOTE PROVIDERS": "远程资源",
  "Refresh in progress": "正在刷新",
  "Provider sources": "资源来源",
  Attempts: "尝试次数",
  Successful: "成功",
  Failed: "失败",
  "Next attempt": "下次尝试",
  Manual: "手动",
  "External resources": "外部资源",
  "Load resources from other files or URLs": "从其他文件或 URL 加载资源",
  "Loading providers…": "正在加载资源…",
  Type: "类型",
  "Last updated": "最后更新",
  Path: "路径",
  Status: "状态",
  Actions: "操作",
  "All listed resources are ready.": "列出的资源均已就绪。",
  "No external resources configured.": "未配置外部资源。",
  "Not cached yet": "尚未缓存",
  Update: "更新",
  "Show not-ready only": "仅显示未就绪项",
  "Updating…": "更新中…",
  "Update all": "全部更新",
  Done: "完成",
  Ready: "就绪",
  Missing: "缺失",
  Updating: "更新中",
  Fetched: "已获取",
  "Update failed": "更新失败",
  Skipped: "已跳过",
  "Download timed out": "下载超时",
  "just now": "刚刚",
  "Group visibility": "策略组显示方式",
  Search: "搜索",
  "Group or member": "策略组或成员",
  Hidden: "隐藏组",
  Hide: "隐藏",
  Smart: "智能",
  Select: "手动选择",
  "URL-Test": "自动测速",
  Fallback: "故障转移",
  "Load-Balance": "负载均衡",
  Other: "其他",
  Unknown: "未知",
  OK: "成功",
  "Show all": "全部显示",
  Expand: "展开",
  "Expand all": "全部展开",
  "Collapse all": "全部收起",
  Remember: "记住状态",
  "Jump to policy group": "跳转到策略组",
  "No policy group or member matches this search.": "没有匹配搜索条件的策略组或成员。",
  "Selected manually": "手工选择",
  "Configured default": "配置默认值",
  "First usable member": "首个可用成员",
  "Network condition": "网络条件",
  "First available member": "首个健康成员",
  "Retrying in order": "按顺序重试",
  "Latency test winner": "延迟测速胜者",
  "Latest smart choice": "最近智能选择",
  "Chosen per connection": "按连接选择",
  "Empty group substitute": "空组替代项",
  "Cycle substitute": "循环替代项",
  "No usable member": "无可用成员",
  "No policy groups are visible in this hidden-group mode.": "当前隐藏组显示模式下没有可见策略组。",
  "No policy groups in the active profile.": "当前 Profile 中没有策略组。",
  override: "手动覆盖",
  Pinned: "已固定",
  "Resume automatic": "恢复自动",
  "Resume automatic selection": "恢复自动选择",
  "Click to resume automatic selection": "点击恢复自动选择",
  hidden: "已隐藏",
  "No active member": "没有活动成员",
  "Cancellation requested": "已请求取消",
  "Completed with probe failures": "任务完成，但存在测速失败",
  "Probe task finished": "测速任务已完成",
  "Testing all members": "正在测试全部成员",
  "Testing…": "测试中…",
  "Test all": "全部测速",
  "Test latency": "测试延迟",
  "Unpin override": "取消固定",
  "Pin override": "固定此线路",
  "LIVE NOW": "当前活动",
  "Active TCP/UDP sessions": "活动 TCP/UDP 会话",
  RECENT: "近期",
  "Bounded runtime history": "有界运行历史",
  SEQUENCE: "序列号",
  "Atomic snapshot counter": "原子快照计数",
  "Live sessions": "活动会话",
  "Recent history": "近期历史",
  "Latest connections": "最新连接",
  "CONNECTION FLOW": "连接流",
  Destination: "目标",
  Policy: "策略",
  Kind: "类型",
  Duration: "时长",
  Traffic: "流量",
  Speed: "速度",
  Stopping: "正在终止",
  Terminate: "终止",
  live: "活动",
  complete: "完成",
  failed: "失败",
  "Traffic will appear here as it flows through spike.": "流量经过 Spike 后将在这里显示。",
  "No connections in this snapshot.": "当前快照中没有连接。",
  "ROUTE EXPLANATION": "路由解释",
  "Trace the active policy path": "追踪当前策略路径",
  "Read-only preview from spike-core. No connection or group state is changed.":
    "来自 spike-core 的只读预览，不会改变连接或策略组状态。",
  "SCHEMA V1": "SCHEMA V1",
  Host: "主机",
  Port: "端口",
  Protocol: "协议",
  "Request context": "请求上下文",
  "Add only the metadata needed by SRC-IP, IN-PORT, IP, URL or USER-AGENT rules.":
    "仅添加 SRC-IP、IN-PORT、IP、URL 或 USER-AGENT 规则所需的元数据。",
  "Source / client IP": "来源 / 客户端 IP",
  "Inbound port": "入站端口",
  Optional: "可选",
  "Destination IP": "目标 IP",
  "Resolved address": "已解析地址",
  "User agent": "用户代理",
  "Optional matcher context": "可选匹配上下文",
  "Explaining…": "解释中…",
  "Explain route": "解释路由",
  "DNS DIAGNOSTICS": "DNS 诊断",
  "Inspect active resolution": "检查当前解析",
  "Query the current snapshot and inspect its safe stage report.":
    "查询当前快照并检查其安全的阶段报告。",
  Name: "名称",
  Record: "记录类型",
  "Client / fake-IP path": "客户端 / fake-IP 路径",
  "Resolving…": "解析中…",
  "Query DNS": "查询 DNS",
  "Cache dump and delay": "缓存转储与延迟",
  "Bounded dump of live answers, plus a resolver delay probe. Flush still only clears cache and fake-IP mappings.":
    "有界转储当前解析结果并探测解析器延迟。清理操作仍只会清除缓存和 fake-IP 映射。",
  "Dumping…": "转储中…",
  "Dump cache": "转储缓存",
  "Measuring…": "测量中…",
  "Measure delay": "测量延迟",
  "Flushing…": "清理中…",
  "Flush DNS cache": "清理 DNS 缓存",
  Domain: "域名",
  Address: "地址",
  Expires: "过期时间",
  "POLICY PROBE": "策略探测",
  "Test known policies by URL": "通过 URL 测试已知策略",
  "Probes up to 16 known leaves or groups. Unknown names fail the whole request. This does not change group health.":
    "最多探测 16 个已知叶子节点或策略组。未知名称会使整个请求失败，且此操作不会改变策略组健康状态。",
  "Probe URL": "探测 URL",
  Policies: "策略",
  "No policies reported by this core.": "core 未报告任何策略。",
  "Probing…": "探测中…",
  "Probe selected": "探测所选策略",
  Result: "结果",
  Latency: "延迟",
  Error: "错误",
  Unresolved: "未解析",
  resolved: "已解析",
  unresolved: "未解析",
  "no answer": "无应答",
  "No outbound type": "没有出站类型",
  "Matched rule": "匹配规则",
  "Rule policy": "规则策略",
  "active router result": "当前路由结果",
  "Policy chain": "策略链",
  "Underlying chain": "底层代理链",
  "No underlying proxy": "没有底层代理",
  "Group selections": "策略组选择",
  "The rule resolves without a policy group.": "该规则无需策略组即可完成解析。",
  "Normalized request context": "规范化请求上下文",
  "No resolved policies": "没有已解析策略",
  "CACHE HIT": "缓存命中",
  "LIVE LOOKUP": "实时查询",
  "No addresses returned.": "未返回地址。",
  "No resolution stages reported.": "未报告解析阶段。",
  "LEGACY CORE": "旧版 CORE",
  "This spike-core version has no runtime log API": "此版本 spike-core 没有运行日志 API",
  "Upgrade spike-core to enable structured history and the resumable live stream.":
    "升级 spike-core 以启用结构化历史和可恢复的实时日志流。",
  "spike-core / structured runtime logs": "spike-core / 结构化运行日志",
  LIVE: "实时",
  RECONNECTING: "重连中",
  POLLING: "轮询",
  IDLE: "空闲",
  Keyword: "关键字",
  "Filter time, level, target, message, or fields": "筛选时间、级别、目标、消息或字段",
  Match: "匹配方式",
  "Log filter mode": "日志筛选方式",
  Include: "包含",
  Exclude: "排除",
  Order: "顺序",
  "Log time order": "日志时间顺序",
  "Newest first": "时间降序",
  "Oldest first": "时间升序",
  "Reset filter": "重置筛选",
  "Clear view": "清空视图",
  Clear: "清除",
  "No log entries in the retained runtime window.": "保留的运行时窗口中没有日志。",
  "No log entries match this keyword.": "没有匹配该关键字的日志。",
  "Active profile": "当前 Profile",
  "ACTIVE PROFILE": "当前 PROFILE",
  "Switching…": "切换中…",
  Switch: "切换",
  "PROFILE EXPORT": "PROFILE 导出",
  "Redacted current document": "当前脱敏文档",
  "Secrets stay redacted. Unredacted export is rejected by core.":
    "密钥始终保持脱敏，core 会拒绝未脱敏导出。",
  Copy: "复制",
  MODULES: "模块",
  "Installed overlays": "已安装覆盖模块",
  "Remote modules live in XDG state. Toggle or uninstall, then the runtime reloads.":
    "远程模块保存在 XDG 状态目录中；启停或卸载后运行时会重新加载。",
  "HTTPS or loopback URL": "HTTPS 或回环地址 URL",
  "Installing…": "安装中…",
  Install: "安装",
  Source: "来源",
  Enabled: "已启用",
  on: "开启",
  off: "关闭",
  Disable: "禁用",
  Enable: "启用",
  Uninstall: "卸载",
  "No installed modules.": "没有已安装模块。",
  SCRIPTS: "脚本",
  mock_type: "模拟触发类型",
  script_text: "脚本内容",
  "Evaluate configured or temporary scripts": "执行已配置或临时脚本",
  "Named evaluate and cron-by-name use the current snapshot. Temporary text is not written to disk.":
    "按名称执行和按名称运行 cron 均使用当前快照；临时脚本文本不会写入磁盘。",
  Schedule: "计划",
  Evaluate: "执行",
  "Run cron": "运行 cron",
  "No configured scripts.": "没有已配置脚本。",
  "Evaluating…": "执行中…",
  "Evaluate text": "执行文本",
};

interface I18nContextValue {
  language: Language;
  setLanguage: (language: Language) => void;
}

const I18nContext = createContext<I18nContextValue | null>(null);
const textState = new WeakMap<Text, { source: string; rendered: string }>();
const attributeState = new WeakMap<Element, Map<string, { source: string; rendered: string }>>();

export function preferredLanguage(languages: readonly string[]): Language {
  return languages.some((language) => language.toLowerCase().startsWith("zh")) ? "zh-CN" : "en";
}

function initialLanguage(): Language {
  if (typeof window === "undefined") return "en";
  try {
    const stored = window.localStorage.getItem(LANGUAGE_STORAGE_KEY);
    if (stored === "en" || stored === "zh-CN") return stored;
  } catch {
    // Storage can be unavailable in hardened browser contexts.
  }
  return preferredLanguage(
    navigator.languages?.length ? navigator.languages : [navigator.language],
  );
}

function translatePattern(value: string): string | null {
  const labels: Record<string, string> = {
    Status: "状态",
    Availability: "可用性",
    Freshness: "新鲜度",
    Error: "错误",
    Type: "类型",
    Source: "来源",
    Path: "路径",
    Group: "策略组",
    "Last updated": "最后更新",
    "Update interval": "更新间隔",
  };
  const field = value.match(/^([^:]+): (.*)$/u);
  if (field && Object.hasOwn(labels, field[1])) {
    const [, key, raw] = field;
    let label = raw;
    if (key === "Status" || key === "Type") label = Object.hasOwn(zhCN, raw) ? zhCN[raw] : raw;
    if (["Availability", "Freshness", "Source", "Last updated"].includes(key))
      label = chineseControlLabel(raw);
    if (key === "Error") label = translateError(raw) ?? raw;
    return `${labels[key]}：${label}`;
  }
  const replacements: Array<[RegExp, string]> = [
    [/^(\d+) fake-IP \/ (\d+) real-IP mappings$/u, "$1 个 fake-IP / $2 个真实 IP 映射"],
    [/^Terminate live connection #(.+)\?$/u, "终止活跃连接 #$1？"],
    [/^· (\d+) hidden by profile$/u, "· Profile 隐藏 $1 个"],
    [/^sequence (.+)$/u, "序号 $1"],
    [/^resolved (.+)$/u, "已解析 $1"],
    [/^· underlying (.+)$/u, "· 底层链路 $1"],
    [/^Last result: (.+) — click to retest$/u, "上次结果：$1 — 点击重新测速"],
    [
      /^Flushed (\d+) cached address entries, (\d+) fake-IP mappings, and (\d+) real-IP mappings at revision (.+)\.$/u,
      "已在版本 $4 清除 $1 个地址缓存条目、$2 个 fake-IP 映射和 $3 个真实 IP 映射。",
    ],
    [/^Revision (.+)$/u, "版本 $1"],
    [/^revision (.+)$/u, "版本 $1"],
    [/^Updated (.+)$/u, "更新于 $1"],
    [/^Loaded (.+) · revision (.+)$/u, "加载于 $1 · 版本 $2"],
    [/^(\d+) records?$/u, "$1 条记录"],
    [/^(\d+) members?$/u, "$1 个成员"],
    [/^(\d+) total$/u, "共 $1 个"],
    [/^(\d+) steps?$/u, "$1 步"],
    [/^(\d+) hops?$/u, "$1 跳"],
    [/^(\d+) started since launch$/u, "启动以来共开始 $1 个"],
    [/^(\d+) failed · lifetime$/u, "累计失败 $1 个"],
    [/^(\d+) retained records$/u, "保留 $1 条记录"],
    [/^(\d+) fake-IP entries$/u, "$1 个 fake-IP 条目"],
    [/^(\d+) outbound nodes$/u, "$1 个出站节点"],
    [/^started (.+)$/u, "启动于 $1"],
    [/^(\d+) policy · (\d+) ruleset$/u, "$1 个策略 · $2 个规则集"],
    [/^(\d+) policy · (\d+) ruleset · last (.+)$/u, "$1 个策略 · $2 个规则集 · 上次结果 $3"],
    [/^Testing (.+)$/u, "正在测试 $1"],
    [/^Use (.+) in (.+)$/u, "在 $2 中使用 $1"],
    [/^Unpin (.+)$/u, "取消固定 $1"],
    [/^Pin (.+)$/u, "固定 $1"],
    [/^Test (.+)$/u, "测试 $1"],
    [/^Retest (.+) \(last (.+)\)$/u, "重新测试 $1（上次 $2）"],
    [/^Group test (.+)$/u, "策略组测试：$1"],
    [/^Delay (.+) ms$/u, "延迟 $1 ms"],
    [/^Resolver delay (.+) ms\.$/u, "解析器延迟 $1 ms。"],
    [
      /^Flushed (\d+) cached address entries and (\d+) fake-IP mappings at revision (.+)\.$/u,
      "已在版本 $3 清除 $1 个地址缓存条目和 $2 个 fake-IP 映射。",
    ],
    [/^Loaded (\d+) cached answers \(bounded dump\)\.$/u, "已加载 $1 条缓存结果（有界转储）。"],
    [/^Refresh task #(\d+): (.+)$/u, "刷新任务 #$1：$2"],
    [/^Download timed out \((.+)\)$/u, "下载超时（$1）"],
    [/^(\d+) minutes? ago$/u, "$1 分钟前"],
    [/^(\d+) hours? ago$/u, "$1 小时前"],
    [/^(\d+) days? ago$/u, "$1 天前"],
  ];
  for (const [pattern, replacement] of replacements) {
    if (pattern.test(value)) return value.replace(pattern, replacement);
  }
  return null;
}

export function translate(source: string, language: Language): string {
  if (language === "en") return source;
  if (
    source.includes("\n") &&
    /^(Status|Availability|Freshness|Type|Source|Path|Group|Last updated|Update interval):/mu.test(
      source,
    )
  ) {
    return source
      .split("\n")
      .map((line) => translate(line, language))
      .join("\n");
  }
  const leading = source.match(/^\s*/u)?.[0] ?? "";
  const trailing = source.match(/\s*$/u)?.[0] ?? "";
  const normalized = source.replace(/\s+/gu, " ").trim();
  if (!normalized) return source;
  const translated = Object.hasOwn(zhCN, normalized)
    ? zhCN[normalized]
    : (translateError(normalized) ?? translatePattern(normalized));
  return translated == null ? source : `${leading}${translated}${trailing}`;
}

function skipped(node: Node): boolean {
  const element = node instanceof Element ? node : (node.parentElement ?? undefined);
  return Boolean(element?.closest("code, pre, script, style, textarea, [data-i18n-ignore]"));
}

export function formatMessage(
  source: string,
  values: Record<string, string | number>,
  language: Language,
): string {
  const template = language === "zh-CN" && Object.hasOwn(zhCN, source) ? zhCN[source] : source;
  return template.replace(/\{(\w+)\}/g, (placeholder, key: string) =>
    Object.hasOwn(values, key) ? String(values[key]) : placeholder,
  );
}

export function Message({
  text,
  values,
}: {
  text: string;
  values: Record<string, string | number>;
}) {
  const context = useContext(I18nContext);
  return <span data-i18n-ignore>{formatMessage(text, values, context?.language ?? "en")}</span>;
}

const unchanged = (value: string) => value;
const translateChinese = (value: string) => translate(value, "zh-CN");

export function useTranslate() {
  return useContext(I18nContext)?.language === "zh-CN" ? translateChinese : unchanged;
}

export function useControlLabel() {
  return useContext(I18nContext)?.language === "zh-CN" ? chineseControlLabel : unchanged;
}

export function useErrorText() {
  const language = useContext(I18nContext)?.language ?? "en";
  return (message: string, code?: string | null, args?: unknown) => {
    const localized = language === "zh-CN" ? translateErrorCode(code, args) : undefined;
    const text =
      localized ??
      message
        .split("\n")
        .map((line) => translate(line, language))
        .join("\n");
    return connectionFailureReason(text);
  };
}

export function ErrorText({
  error,
  code,
  args,
}: {
  error: string | Error;
  code?: string | null;
  args?: unknown;
}) {
  const format = useErrorText();
  const message = typeof error === "string" ? error : error.message;
  if (error instanceof Error && "code" in error && typeof error.code === "string") {
    code = error.code;
    if ("args" in error) args = error.args;
  }
  return <span data-i18n-ignore>{format(message, code, args)}</span>;
}

function localizeText(node: Text, language: Language) {
  if (skipped(node)) return;
  const current = node.data;
  let state = textState.get(node);
  if (!state) {
    state = { source: current, rendered: current };
    textState.set(node, state);
  } else if (current !== state.rendered) {
    state.source = current;
  }
  const rendered = translate(state.source, language);
  state.rendered = rendered;
  if (node.data !== rendered) node.data = rendered;
}

function localizeAttribute(
  element: Element,
  name: (typeof LOCALIZED_ATTRIBUTES)[number],
  language: Language,
) {
  if (skipped(element)) return;
  const current = element.getAttribute(name);
  if (current == null) return;
  let attributes = attributeState.get(element);
  if (!attributes) {
    attributes = new Map();
    attributeState.set(element, attributes);
  }
  let state = attributes.get(name);
  if (!state) {
    state = { source: current, rendered: current };
    attributes.set(name, state);
  } else if (current !== state.rendered) {
    state.source = current;
  }
  const rendered = translate(state.source, language);
  state.rendered = rendered;
  if (current !== rendered) element.setAttribute(name, rendered);
}

function localizeTree(root: Node, language: Language) {
  if (root instanceof Text) {
    localizeText(root, language);
    return;
  }
  if (root instanceof Element) {
    if (skipped(root)) return;
    for (const name of LOCALIZED_ATTRIBUTES) {
      localizeAttribute(root, name, language);
    }
  }
  for (const child of root.childNodes) localizeTree(child, language);
}

function DocumentLocalizer({ language }: { language: Language }) {
  useLayoutEffect(() => {
    document.documentElement.lang = language;
    localizeTree(document.body, language);
    const observer = new MutationObserver((mutations) => {
      for (const mutation of mutations) {
        if (mutation.type === "characterData") {
          localizeText(mutation.target as Text, language);
        } else if (mutation.type === "attributes") {
          const name = mutation.attributeName;
          if (
            name &&
            LOCALIZED_ATTRIBUTES.includes(name as (typeof LOCALIZED_ATTRIBUTES)[number])
          ) {
            localizeAttribute(
              mutation.target as Element,
              name as (typeof LOCALIZED_ATTRIBUTES)[number],
              language,
            );
          }
        } else {
          for (const node of mutation.addedNodes) localizeTree(node, language);
        }
      }
    });
    observer.observe(document.body, {
      attributeFilter: [...LOCALIZED_ATTRIBUTES],
      attributes: true,
      characterData: true,
      childList: true,
      subtree: true,
    });
    return () => observer.disconnect();
  }, [language]);
  return null;
}

export function I18nProvider({ children }: { children: ReactNode }) {
  const [language, setLanguageState] = useState<Language>(initialLanguage);
  const value = useMemo<I18nContextValue>(
    () => ({
      language,
      setLanguage: (next) => {
        setLanguageState(next);
        try {
          window.localStorage.setItem(LANGUAGE_STORAGE_KEY, next);
        } catch {
          // Keep the in-memory choice when storage is unavailable.
        }
      },
    }),
    [language],
  );

  useEffect(() => {
    document.documentElement.lang = language;
  }, [language]);

  return (
    <I18nContext.Provider value={value}>
      {children}
      <DocumentLocalizer language={language} />
    </I18nContext.Provider>
  );
}

export function LanguageSwitcher({ compact = false }: { compact?: boolean }) {
  const context = useContext(I18nContext);
  if (!context) throw new Error("LanguageSwitcher requires I18nProvider");
  const { language, setLanguage } = context;
  const label = language === "zh-CN" ? "界面语言" : "Interface language";
  return (
    <div
      className={`language-switcher${compact ? " compact" : ""}`}
      role="group"
      aria-label={label}
    >
      {!compact && <span className="language-switcher-label">{label}</span>}
      <div className="language-switcher-options">
        <button
          type="button"
          className={language === "zh-CN" ? "active" : ""}
          aria-pressed={language === "zh-CN"}
          onClick={() => setLanguage("zh-CN")}
        >
          中文
        </button>
        <button
          type="button"
          className={language === "en" ? "active" : ""}
          aria-pressed={language === "en"}
          onClick={() => setLanguage("en")}
        >
          EN
        </button>
      </div>
    </div>
  );
}
