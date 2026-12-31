interface ProbeSample {
  member: string;
  paths?: string[][];
  tested_at_unix_ms?: number | null;
}

interface GroupTestSnapshot {
  id: number;
  revision: number;
  task_namespace?: string;
  update_sequence?: number;
  created_at_unix_ms?: number;
  status: string;
  completed: number;
}

interface GroupShape {
  name: string;
  members: string[];
  member_info?: { name: string }[];
}

const TERMINAL_GROUP_TEST_STATUSES = new Set(["completed", "cancelled", "failed"]);

export function mergeProbeResultsByMember<T extends ProbeSample>(
  existing: T[],
  incoming: T[],
): T[] {
  const map = new Map(existing.map((result) => [result.member, result]));
  for (const result of incoming) {
    const previous = map.get(result.member);
    const previousAt = previous?.tested_at_unix_ms;
    const incomingAt = result.tested_at_unix_ms;
    if (
      previous &&
      typeof previousAt === "number" &&
      typeof incomingAt === "number" &&
      incomingAt < previousAt
    ) {
      continue;
    }
    map.set(result.member, result);
  }
  return Array.from(map.values());
}

export function fanOutProbeResults<T extends ProbeSample>(
  current: Record<string, T[]>,
  targetGroup: string,
  results: T[],
  member: string | undefined,
  groups: GroupShape[],
): Record<string, T[]> {
  const authoritative = new Set(
    groups.find((group) => group.name === targetGroup)?.member_info?.map((info) => info.name),
  );
  results = results.filter(
    (result) => isDirectGroupProbeResult(targetGroup, result) && !authoritative.has(result.member),
  );
  if (!results.length) return current;
  const next: Record<string, T[]> = { ...current };
  next[targetGroup] = member
    ? mergeProbeResultsByMember(
        (next[targetGroup] ?? []).filter((item) => item.member !== member),
        results,
      )
    : mergeProbeResultsByMember(next[targetGroup] ?? [], results);
  return next;
}

export function isDirectGroupProbeResult(group: string, result: ProbeSample): boolean {
  if (result.paths === undefined) return true;
  return (
    Array.isArray(result.paths) &&
    result.paths.some(
      (path) =>
        Array.isArray(path) && path.length === 2 && path[0] === group && path[1] === result.member,
    )
  );
}

export function resolveMemberProbeResult<T extends ProbeSample>(
  member: string,
  resultMap: Map<string, T>,
  _groups: GroupShape[],
  _probeResults: Record<string, T[]>,
  _visited: ReadonlySet<string> = new Set(),
): T | undefined {
  return resultMap.get(member);
}

export function shouldAcceptGroupTask<T extends GroupTestSnapshot>(
  previous: T | undefined,
  incoming: T,
): boolean {
  if (!previous) return true;
  const previousNamespace = previous.task_namespace || "";
  const incomingNamespace = incoming.task_namespace || "";
  if (previousNamespace && incomingNamespace && previousNamespace !== incomingNamespace) {
    return (incoming.created_at_unix_ms ?? 0) >= (previous.created_at_unix_ms ?? 0);
  }
  if (incoming.revision !== previous.revision) return incoming.revision > previous.revision;
  if (incoming.id !== previous.id) return incoming.id > previous.id;
  const previousSequence = previous.update_sequence ?? 0;
  const incomingSequence = incoming.update_sequence ?? 0;
  if (previousSequence || incomingSequence) return incomingSequence >= previousSequence;
  if (
    TERMINAL_GROUP_TEST_STATUSES.has(previous.status) &&
    !TERMINAL_GROUP_TEST_STATUSES.has(incoming.status)
  ) {
    return false;
  }
  return incoming.completed >= previous.completed;
}
