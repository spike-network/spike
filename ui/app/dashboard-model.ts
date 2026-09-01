import {
  type ControlDnsFlush,
  type ControlDnsQuery,
  type ControlEvent,
  type ControlGroupTestResult,
  type ControlGroupTestStatus,
  type ControlGroupTestTask,
  type ControlLogEntry,
  type ControlPolicies,
  type ControlProvider,
  type ControlRouteContext,
  type ControlRouteExplanation,
  type Group,
  type GroupMemberInfo,
} from "@/lib/spike-api";

export type ExternalProvider = ControlProvider;
export type ProbeResult = ControlGroupTestResult;
export type GroupTestStatus = ControlGroupTestStatus;
export type GroupTestTask = ControlGroupTestTask;
export type LogEntry = ControlLogEntry;
export type OperationalEvent = ControlEvent;
export type RouteContext = ControlRouteContext;
export type RouteExplanation = ControlRouteExplanation;
export type DnsQueryResult = ControlDnsQuery;
export type DnsFlushResult = ControlDnsFlush;

export type RuntimeModeChoice = "rule" | "direct" | "global";

export const GROUP_SELECTION_BASIS_LABELS: Record<string, string> = {
  manual_override: "Selected manually",
  configured_default: "Configured default",
  first_usable_member: "First usable member",
  network_condition: "Network condition",
  first_available_member: "First available member",
  retry_first_member: "Retrying in order",
  url_test_winner: "Latency test winner",
  last_smart_selection: "Latest smart choice",
  per_connection_preview: "Chosen per connection",
  empty_group_substitute: "Empty group substitute",
  cycle_substitute: "Cycle substitute",
  unavailable: "No usable member",
};

export function groupSelectionBasisLabel(basis?: string | null): string | null {
  return basis ? (GROUP_SELECTION_BASIS_LABELS[basis] ?? null) : null;
}

export interface GroupTestActionResponse {
  mode: "async" | "legacy";
  task?: GroupTestTask;
  results?: ProbeResult[];
}

export type Tab =
  | "overview"
  | "groups"
  | "connections"
  | "diagnostics"
  | "config"
  | "events"
  | "logs";
export type ConnectionPhase = "boot" | "setup" | "connecting" | "connected";

export function shortProfile(path: string): string {
  return path.split(/[\\/]/).filter(Boolean).at(-1) ?? path;
}

export function dateTime(value: string | number, milliseconds = false): string {
  const date = new Date(
    typeof value === "number" ? value * (milliseconds ? 1 : 1000) : value,
  );
  if (Number.isNaN(date.valueOf())) return "—";
  return new Intl.DateTimeFormat(undefined, {
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  }).format(date);
}

export function duration(value?: number): string {
  if (value === undefined) return "live";
  if (value < 1000) return `${value} ms`;
  if (value < 60_000) return `${(value / 1000).toFixed(1)} s`;
  return `${Math.floor(value / 60_000)}m ${Math.round((value % 60_000) / 1000)}s`;
}

export function formatByteCount(bytes?: number): string {
  const value = Number.isFinite(bytes) ? Math.max(0, Number(bytes)) : 0;
  if (value < 1024) return `${Math.round(value)} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KB`;
  if (value < 1024 * 1024 * 1024) {
    return `${(value / (1024 * 1024)).toFixed(1)} MB`;
  }
  return `${(value / (1024 * 1024 * 1024)).toFixed(1)} GB`;
}

export function formatRate(bytesPerSecond?: number): string {
  return `${formatByteCount(bytesPerSecond)}/s`;
}

export function latencyClass(latency?: number | null): string {
  if (latency === undefined || latency === null) return "latency-none";
  if (latency < 180) return "latency-good";
  if (latency < 500) return "latency-fair";
  return "latency-slow";
}

/** Display labels for protocol / nested-group kinds (product typography, not raw slugs). */
export function formatMemberType(type: string): string {
  switch (type.toLowerCase()) {
    case "shadowsocks":
    case "ss":
      return "SS";
    case "trojan":
      return "Trojan";
    case "snell":
      return "Snell";
    case "vmess":
      return "VMess";
    case "http":
      return "HTTP";
    case "https":
      return "HTTPS";
    case "socks5":
      return "SOCKS5";
    case "socks5-tls":
      return "SOCKS5-TLS";
    case "hysteria2":
      return "Hysteria2";
    case "tuic":
    case "tuic-v5":
      return "TUIC";
    case "anytls":
      return "AnyTLS";
    case "h2-connect":
      return "H2";
    case "ssh":
      return "SSH";
    case "wireguard":
      return "WireGuard";
    case "tailscale":
      return "Tailscale";
    case "external":
      return "External";
    case "tcp":
      return "TCP";
    case "udp":
      return "UDP";
    case "direct":
      return "DIRECT";
    case "reject":
      return "REJECT";
    case "select":
      return "Select";
    case "url-test":
    case "urltest":
    case "url":
      return "URL-Test";
    case "fallback":
      return "Fallback";
    case "load-balance":
    case "loadbalance":
      return "Load-Balance";
    case "smart":
      return "Smart";
    case "other":
      return "Other";
    case "unknown":
      return "Unknown";
    default:
      return titleCaseType(type);
  }
}

/** Title-case unknown hyphenated type slugs (`foo_bar` → `Foo-Bar`). */
export function titleCaseType(type: string): string {
  return type
    .split(/[-_\s]+/u)
    .filter(Boolean)
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1).toLowerCase())
    .join("-");
}

export function memberTypeLabel(info?: GroupMemberInfo): string | null {
  if (!info?.type) return null;
  const type = formatMemberType(info.type);
  return info.udp ? `${type}/UDP` : type;
}

export function isTerminalGroupTest(status: GroupTestStatus): boolean {
  return ["completed", "cancelled", "failed"].includes(status);
}

export function outboundModeLabel(mode: RuntimeModeChoice): string {
  switch (mode) {
    case "rule":
      return "Rule";
    case "direct":
      return "Direct";
    case "global":
      return "Global";
  }
}

export function outboundPolicyNames(
  policies: ControlPolicies | null,
  groups: Group[],
  rememberedPolicy?: string | null,
): string[] {
  const names = new Set<string>();
  if (rememberedPolicy) names.add(rememberedPolicy);
  if (policies?.policies.length) {
    for (const policy of policies.policies) names.add(policy.name);
    return [...names];
  }
  for (const group of groups) {
    names.add(group.name);
    for (const member of group.members) names.add(member);
  }
  return [...names];
}

/** Merge probe rows by member name (incoming wins). */
export function mergeProbeResultsByMember(
  existing: ProbeResult[],
  incoming: ProbeResult[],
): ProbeResult[] {
  const map = new Map(existing.map((result) => [result.member, result]));
  for (const result of incoming) {
    map.set(result.member, result);
  }
  return Array.from(map.values());
}

/** Restore the core's in-memory probe snapshots after a page reconnect. */
export function mergePersistedProbeResults(
  current: Record<string, ProbeResult[]>,
  groups: Group[],
): Record<string, ProbeResult[]> {
  let next = current;
  for (const group of groups) {
    const persisted = (group.member_info ?? [])
      .filter((info) => typeof info.last_test_ok === "boolean")
      .map((info) => ({
        member: info.name,
        ok: info.last_test_ok === true,
        latency_ms: info.last_test_ms ?? null,
        error: null,
      }));
    if (!persisted.length) continue;
    if (next === current) next = { ...current };
    next[group.name] = mergeProbeResultsByMember(
      next[group.name] ?? [],
      persisted,
    );
  }
  return next;
}

/**
 * Apply probe results to every group that lists those members (leaf policies).
 * Nested-group Test all expands to leaves in the core; this fans the leaf RTT
 * onto SG / FCLD / OIXC / … panels that share those leaves.
 */
export function fanOutProbeResults(
  current: Record<string, ProbeResult[]>,
  targetGroup: string,
  results: ProbeResult[],
  member: string | undefined,
  groups: Group[],
): Record<string, ProbeResult[]> {
  if (!results.length) return current;
  const next: Record<string, ProbeResult[]> = { ...current };

  // Always keep a copy on the tested group (may be expanded leaves not listed
  // as direct members — still useful for bookkeeping / derived lookups).
  next[targetGroup] = member
    ? mergeProbeResultsByMember(
        (next[targetGroup] ?? []).filter((item) => item.member !== member),
        results,
      )
    : mergeProbeResultsByMember(next[targetGroup] ?? [], results);

  for (const group of groups) {
    if (group.name === targetGroup) continue;
    const relevant = results.filter((result) =>
      group.members.some((name) => name === result.member),
    );
    if (!relevant.length) continue;
    next[group.name] = mergeProbeResultsByMember(
      next[group.name] ?? [],
      relevant,
    );
  }
  return next;
}

/**
 * Resolve the probe row for a member through arbitrarily nested groups. Use
 * each group's selected route first, then its best successful descendant.
 */
export function resolveMemberProbeResult(
  member: string,
  resultMap: Map<string, ProbeResult>,
  groups: Group[],
  probeResults: Record<string, ProbeResult[]>,
  visited: ReadonlySet<string> = new Set(),
): ProbeResult | undefined {
  const direct = resultMap.get(member);
  if (direct) return direct;

  const nested = groups.find(
    (group) => group.name.toLocaleLowerCase() === member.toLocaleLowerCase(),
  );
  if (!nested) return undefined;
  const identity = nested.name.toLocaleLowerCase();
  if (visited.has(identity)) return undefined;
  const nextVisited = new Set(visited);
  nextVisited.add(identity);

  const nestedMap = new Map(
    (probeResults[nested.name] ?? []).map((result) => [result.member, result]),
  );
  if (nested.selected) {
    const selected = resolveMemberProbeResult(
      nested.selected,
      nestedMap,
      groups,
      probeResults,
      nextVisited,
    );
    if (selected) return selected;
  }

  let best: ProbeResult | undefined;
  for (const name of nested.members) {
    const result = resolveMemberProbeResult(
      name,
      nestedMap,
      groups,
      probeResults,
      nextVisited,
    );
    if (!result) continue;
    if (result.ok && result.latency_ms != null) {
      if (
        !best ||
        !best.ok ||
        best.latency_ms == null ||
        result.latency_ms < best.latency_ms
      ) {
        best = result;
      }
    } else if (!best) {
      best = result;
    }
  }
  return best;
}
