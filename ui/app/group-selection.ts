export type GroupMemberAction = "select" | "auto" | "none";

interface GroupSelectionState {
  kind: string;
  selected?: string | null;
  override_member?: string | null;
}

export function isAutomaticGroupKind(kind: string): boolean {
  return ["url-test", "fallback", "load-balance", "smart", "subnet"].includes(kind);
}

export function groupMemberAction(group: GroupSelectionState, member: string): GroupMemberAction {
  if (
    !["select", "other", "url-test", "fallback", "load-balance", "smart", "subnet"].includes(
      group.kind,
    )
  ) {
    return "none";
  }
  if (isAutomaticGroupKind(group.kind) && group.override_member === member) return "auto";
  if (!isAutomaticGroupKind(group.kind) && group.selected === member) return "none";
  return "select";
}
