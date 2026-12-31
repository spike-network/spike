// Stable codes and named arguments are defined in docs/reference/error-codes.md.
// A status record can carry the same code as a request but omit all arguments.
const codes: Record<string, [string, ...string[]]> = {
  network_unavailable: ["没有可用的物理网络"],
  provider_refresh_disabled: ["尚未配置远程策略或规则集资源"],
  provider_refresh_not_found: ["找不到要更新的资源"],
  provider_refresh_task_not_found: ["刷新任务已不存在，请检查资源状态", "id"],
  "provider_refresh.incomplete": ["部分外部资源未更新", "count"],
  "profile.document_too_large": ["配置文件过大", "limit", "line"],
  "profile.content_outside_section": ["配置内容不在任何分区内", "line"],
  "profile.include_outside_section": ["#!include 不在任何分区内", "line"],
  "profile.include_not_found": ["找不到引用的文件", "line"],
  "profile.include_cycle": ["文件存在循环引用", "line"],
  "profile.include_escapes_base": ["引用的文件位于配置目录之外", "line"],
  "profile.include_depth_exceeded": ["文件引用层数过多", "max", "line"],
  "profile.remote_include_unavailable": ["尚未下载引用的远程文件", "line"],
  "profile.section_line_invalid": ["配置行格式无效", "section", "line"],
  "profile.section_key_unknown": ["未知的配置项", "section", "key", "line"],
  "profile.section_key_duplicate": ["配置项重复", "section", "key", "line"],
  "profile.section_value_invalid": ["配置项的值无效", "section", "key", "line"],
  "profile.device_duplicate": ["设备已定义", "device", "line"],
  "profile.device_mac_invalid": ["[Device] 中的 MAC 地址无效", "line"],
  "profile.proxy_invalid": ["代理配置无效", "proxy"],
  "profile.group_invalid": ["策略组配置无效", "group"],
  "profile.group_member_unavailable": ["策略组引用了不可用的策略", "group", "member"],
  "profile.smart_group_member_unknown": ["智能策略组引用了未知代理", "group", "member"],
  "profile.smart_group_in_auto_group": ["自动测速组不能包含智能策略组", "group", "member"],
  "profile.include_other_group_unknown": ["include-other-group 引用了未定义的策略组", "group"],
  "profile.include_other_group_cycle": ["include-other-group 存在循环引用", "cycle"],
  "profile.underlying_proxy_cycle": ["底层代理存在循环引用", "cycle"],
  "profile.policy_path_failed": ["无法加载 policy-path 资源", "count"],
  "profile.rule_policy_unavailable": ["规则引用了不可用的策略", "line", "module", "policy"],
  "profile.rule_script_unavailable": ["规则引用了不可用的脚本", "line", "module", "script"],
  "profile.ruleset_load_failed": ["无法加载远程规则集", "count"],
  "profile.ruleset_unfetched": ["尚未下载远程规则集", "count"],
  "profile.ruleset_invalid": ["规则集展开失败", "count"],
  "editor.document_invalid": ["配置包含无效的声明或引用", "count"],
  "core.panicked": ["引擎发生内部错误，已停止运行。"],
  "core.poisoned": ["引擎因内部错误停止运行，请重启应用。"],
  "net.timeout": ["操作超时"],
  "net.connection_refused": ["连接被拒绝"],
  "net.connection_reset": ["连接被重置"],
  "net.dns_failed": ["无法解析域名"],
  "net.tls_failed": ["TLS 握手失败"],
  "net.auth_failed": ["身份验证失败"],
  "net.udp_unsupported": ["此策略不支持 UDP"],
  "policy.tailscale_private_only": ["未配置出口节点时，Tailscale 只能访问同一网络中的设备。"],
  "policy.wireguard_private_only": ["未配置 dns-server 时，WireGuard 只能访问其私有网络。"],
};

const labels: Record<string, string> = {
  id: "任务",
  count: "数量",
  limit: "字节上限",
  max: "层数上限",
  line: "行号",
  section: "分区",
  key: "配置项",
  device: "设备",
  proxy: "代理",
  group: "策略组",
  member: "成员",
  cycle: "引用链",
  module: "模块",
  policy: "策略",
  script: "脚本",
};

/** Never interpolate the server's message, arbitrary fields or an entire configuration line. */
export function translateErrorCode(code?: string | null, args?: unknown): string | undefined {
  if (typeof code !== "string" || !Object.hasOwn(codes, code)) return;
  const [message, ...keys] = codes[code];
  if (!args || typeof args !== "object" || Array.isArray(args)) return message;
  const details: string[] = [];
  for (const key of keys) {
    if (!Object.hasOwn(args, key)) continue;
    const value = (args as Record<string, unknown>)[key];
    if (typeof value !== "string" || !value || value.length > 128) continue;
    if (
      /:\/\/|[\r\n]|\bBearer\s+|\b(?:password|passwd|psk|auth[_-]?key|token|secret|authorization)\s*[:=]/iu.test(
        value,
      )
    )
      continue;
    if (/^(id|count|limit|max|line)$/u.test(key) && !/^\d+$/u.test(value)) continue;
    details.push(`${labels[key]}：${value}`);
  }
  return details.length ? `${message}（${details.join("，")}）` : message;
}

const messages: Record<string, string> = {
  "spike rejected the connection secret (HTTP 401)": "连接密钥无效（HTTP 401）",
  "Control API rejected the connection secret": "控制 API 拒绝了连接密钥",
  "spike Control API timed out; core may be busy": "控制 API 请求超时，引擎可能正忙。",
  "Unable to connect to spike": "无法连接到 Spike",
  "Invalid API URL": "API 地址无效",
  "The API URL must use http: or https:": "API 地址必须使用 HTTP 或 HTTPS。",
  "The API URL must not include credentials, a query string, or a fragment":
    "API 地址不能包含凭据、查询参数或片段。",
  "invalid Control API contract": "控制 API 返回的接口信息无效",
  "unsupported Control API contract": "当前控制 API 版本不受支持",
  "embedded UI uses native /spike APIs only": "内置界面仅支持原生 /spike 接口",
  "Invalid readiness response": "就绪检查响应无效",
  "Unable to load logs": "无法加载日志",
  "Unable to load events": "无法加载事件",
  "Unable to load runtime": "无法加载引擎状态",
  "Unable to update group test": "无法更新策略组测速状态",
  "Operation failed": "操作失败",
  "Unable to switch profile": "无法切换配置文件",
  "Unable to export profile": "无法导出配置文件",
  "Unable to list modules": "无法获取模块列表",
  "Unable to list scripts": "无法获取脚本列表",
  "Module update failed": "模块更新失败",
  "Script evaluation failed": "脚本执行失败",
  "Clipboard is unavailable": "剪贴板不可用",
  "Failed to load providers": "无法加载外部资源",
  "Core restarted before the refresh outcome was known. Check provider status.":
    "引擎已重启，无法确认刷新结果。请检查资源状态。",
  "Core returned a refresh task without process identity.":
    "刷新任务缺少引擎实例标识，无法跟踪进度。请检查资源状态。",
  "Invalid route context": "路由参数无效",
  "Unable to explain route": "无法分析路由",
  "Invalid DNS query": "DNS 查询参数无效",
  "Unable to query DNS": "无法查询 DNS",
  "Unable to flush DNS state": "无法清理 DNS 缓存",
  "Unable to dump DNS cache": "无法导出 DNS 缓存",
  "Unable to measure DNS delay": "无法测量 DNS 延迟",
  "Select at least one known policy": "请至少选择一项已有策略",
  "Unable to probe policies": "无法探测策略",
  "protocol must be an alphanumeric tag": "协议名只能包含字母、数字和连字符",
  "qtype must be A or AAAA": "记录类型必须为 A 或 AAAA",
  "client must be a boolean": "客户端模式必须是布尔值",
};

const fields: Record<string, string> = {
  host: "主机名",
  port: "端口",
  protocol: "协议",
  source_ip: "来源 IP",
  source_port: "来源端口",
  in_port: "入站端口",
  destination_ip: "目标 IP",
  user_agent: "用户代理",
  url: "URL",
  process_name: "进程名称",
  process_path: "进程路径",
  process_cgroup: "进程控制组",
  name: "域名",
};

/** Only match the API client's own messages. Unknown server text stays untouched. */
export function translateError(text: string): string | undefined {
  if (Object.hasOwn(messages, text)) return messages[text];
  if (/^Cannot reach spike at .+ — is the runtime running and CORS enabled\?$/u.test(text))
    return "无法连接到 Spike。请检查引擎是否正在运行，并确认已启用跨域访问（CORS）。";
  const example = /^Enter a valid API URL such as (https?:\/\/[\w.-]+:\d+)$/u.exec(text);
  if (example) return `请输入有效的 API 地址，例如 ${example[1]}。`;
  const feature = /^missing Control API feature: ([a-z_]+)$/u.exec(text);
  if (feature) return `控制 API 缺少功能：${feature[1]}`;
  const http = /^Control API returned HTTP (\d{3})$/u.exec(text);
  if (http) return `控制 API 返回 HTTP ${http[1]}`;
  const stream = /^Stream failed \((\d{3})\)$/u.exec(text);
  if (stream) return `数据流请求失败（HTTP ${stream[1]}）`;

  const separator = text.indexOf(" ");
  if (separator < 1) return;
  const field = text.slice(0, separator);
  if (!Object.hasOwn(fields, field)) return;
  const name = fields[field].replace(/([A-Z])$/u, "$1 ");
  const reason = text.slice(separator + 1);
  if (reason === "must be a string") return `${name}必须是字符串`;
  if (reason === "must be an integer from 1 to 65535") return `${name}必须是 1 到 65535 的整数`;
  if (reason === "must be an IPv4 or IPv6 address") return `${name}必须是 IPv4 或 IPv6 地址`;
  if (reason === "contains invalid characters") return `${name}包含无效字符`;
  const length = /^must contain 1–(\d+) characters$/u.exec(reason);
  if (length) return `${name}长度必须为 1 到 ${length[1]} 个字符`;
}
