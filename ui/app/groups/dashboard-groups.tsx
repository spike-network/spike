import { Message, useControlLabel, useErrorText } from "../i18n";
import { memo, useEffect, useMemo, useRef, useState } from "react";
import { type Group } from "@/lib/spike-api";
import {
  type GroupTestTask,
  type ProbeResult,
  dateTime,
  formatMemberType,
  groupSelectionBasisLabel,
  isTerminalGroupTest,
  latencyClass,
  memberTypeLabel,
  memberInfoProbeResult,
  resolveMemberProbeResult,
} from "../dashboard-model";
import { groupMemberAction, isAutomaticGroupKind } from "./group-selection";
import { GroupBatchControl } from "./dashboard-group-batch";
import type { ConnectionConfig } from "@/lib/connection";

function policyGroupDomId(name: string) {
  return `policy-group-${encodeURIComponent(name)}`;
}

function PinIcon() {
  return <span className="pin-symbol" aria-hidden="true" />;
}

type HiddenGroupsMode = "hide" | "smart" | "show";
type GroupExpandMode = "smart" | "expand-all" | "collapse-all" | "remember";

const HIDDEN_GROUPS_MODE_KEY = "spike.eui.hidden-groups-mode";
const GROUP_EXPAND_MODE_KEY = "spike.eui.group-expand-mode";
const GROUP_EXPAND_STATES_KEY = "spike.eui.group-expand-states";

function storedChoice<T extends string>(key: string, allowed: readonly T[], fallback: T): T {
  try {
    const value = window.localStorage.getItem(key) as T | null;
    return value && allowed.includes(value) ? value : fallback;
  } catch {
    return fallback;
  }
}

function storedExpandStates(): Record<string, boolean> {
  try {
    const value = JSON.parse(
      window.localStorage.getItem(GROUP_EXPAND_STATES_KEY) ?? "{}",
    ) as unknown;
    if (!value || typeof value !== "object" || Array.isArray(value)) return {};
    return Object.fromEntries(
      Object.entries(value).filter(
        (entry): entry is [string, boolean] => typeof entry[1] === "boolean",
      ),
    );
  } catch {
    return {};
  }
}

function persistChoice(key: string, value: string) {
  try {
    window.localStorage.setItem(key, value);
  } catch {
    // Private browsing or a locked-down webview may reject persistence.
  }
}

function persistExpandStates(states: Record<string, boolean>) {
  try {
    window.localStorage.setItem(GROUP_EXPAND_STATES_KEY, JSON.stringify(states));
  } catch {
    // Keep the in-memory interaction functional when storage is unavailable.
  }
}

function selectedGroupMember(group?: Group): string {
  return (group?.override_member || group?.selected || "").trim();
}

function groupsForHiddenMode(groups: Group[], mode: HiddenGroupsMode): Group[] {
  if (mode === "show") return groups;
  const byName = new Map(groups.map((group) => [group.name, group]));
  const visible = new Set(groups.filter((group) => !group.hidden).map((group) => group.name));
  if (mode === "smart") {
    const queue = [...visible];
    while (queue.length > 0) {
      const selected = selectedGroupMember(byName.get(queue.pop()!));
      const child = byName.get(selected);
      if (!child?.hidden || visible.has(child.name)) continue;
      visible.add(child.name);
      queue.push(child.name);
    }
  }
  return groups.filter((group) => visible.has(group.name));
}

function groupsForSearch(groups: Group[], search: string): Group[] {
  const needle = search.trim().toLocaleLowerCase();
  if (!needle) return groups;
  return groups.flatMap((group) => {
    if (group.name.toLocaleLowerCase().includes(needle)) return [group];
    const members = group.members.filter((member) => member.toLocaleLowerCase().includes(needle));
    if (members.length === 0) return [];
    const matchingMembers = new Set(members);
    return [
      {
        ...group,
        members,
        member_info: group.member_info?.filter((info) => matchingMembers.has(info.name)),
      },
    ];
  });
}

export const GroupsView = memo(function GroupsView({
  groups,
  probeResults,
  tasks,
  busy,
  onSelect,
  onAuto,
  onTest,
  onCancel,
  connection,
  revision,
  onTask,
}: {
  groups: Group[];
  probeResults: Record<string, ProbeResult[]>;
  tasks: Record<string, GroupTestTask>;
  busy: string;
  onSelect: (group: string, member: string) => Promise<void>;
  onAuto: (group: string) => Promise<void>;
  onTest: (group: string, member?: string) => Promise<void>;
  onCancel: (task: GroupTestTask) => Promise<void>;
  connection?: ConnectionConfig;
  revision?: number;
  onTask?: (task: GroupTestTask) => unknown;
}) {
  const [reservedGroups, setReservedGroups] = useState<string[]>([]);
  const [hiddenMode, setHiddenMode] = useState<HiddenGroupsMode>(() =>
    storedChoice(HIDDEN_GROUPS_MODE_KEY, ["hide", "smart", "show"], "hide"),
  );
  const [expandMode, setExpandMode] = useState<GroupExpandMode>(() =>
    storedChoice(
      GROUP_EXPAND_MODE_KEY,
      ["smart", "expand-all", "collapse-all", "remember"],
      "smart",
    ),
  );
  const [search, setSearch] = useState("");
  const [focusRequest, setFocusRequest] = useState<{
    name: string;
    token: number;
  } | null>(null);
  const [activeJump, setActiveJump] = useState<string | null>(null);
  const toolbarRef = useRef<HTMLElement>(null);
  const hiddenCount = groups.filter((group) => group.hidden === true).length;
  const hiddenFilteredGroups = useMemo(
    () => groupsForHiddenMode(groups, hiddenMode),
    [groups, hiddenMode],
  );
  const visibleGroups = useMemo(
    () => groupsForSearch(hiddenFilteredGroups, search),
    [hiddenFilteredGroups, search],
  );

  const updateHiddenMode = (mode: HiddenGroupsMode) => {
    setHiddenMode(mode);
    persistChoice(HIDDEN_GROUPS_MODE_KEY, mode);
  };
  const updateExpandMode = (mode: GroupExpandMode) => {
    setExpandMode(mode);
    persistChoice(GROUP_EXPAND_MODE_KEY, mode);
  };

  // Keep card scroll offset in sync with the sticky toolbar height so jumps
  // and free scrolling never hide a group header under the chip bar.
  useEffect(() => {
    const toolbar = toolbarRef.current;
    if (!toolbar) return;

    const applyOffset = () => {
      const height = Math.ceil(toolbar.getBoundingClientRect().height);
      document.documentElement.style.setProperty("--group-toolbar-offset", `${height + 12}px`);
    };

    applyOffset();
    const observer = new ResizeObserver(applyOffset);
    observer.observe(toolbar);
    return () => {
      observer.disconnect();
      document.documentElement.style.removeProperty("--group-toolbar-offset");
    };
  }, [visibleGroups.length, hiddenMode, search]);

  const jumpToGroup = (name: string) => {
    setActiveJump(name);
    // Like a manual card toggle, an explicit jump overrides the default mode.
    updateExpandMode("remember");
    // A counter also distinguishes repeated clicks within the same clock tick.
    setFocusRequest((current) => ({ name, token: (current?.token ?? 0) + 1 }));
  };

  return (
    <div className="groups-view">
      <section className="group-toolbar" aria-label="Group visibility" ref={toolbarRef}>
        <div className="group-toolbar-top">
          <div>
            <strong>Policy groups</strong>
            <span>
              <Message text="{count} shown" values={{ count: visibleGroups.length }} />
              {hiddenCount > 0 ? ` · ${hiddenCount} hidden by profile` : ""}
            </span>
          </div>
          <div className="group-toolbar-controls">
            <label>
              <span>Search</span>
              <input
                type="search"
                value={search}
                placeholder="Group or member"
                onChange={(event) => setSearch(event.target.value)}
              />
            </label>
            <label>
              <span>Hidden</span>
              <select
                value={hiddenMode}
                disabled={hiddenCount === 0}
                onChange={(event) => updateHiddenMode(event.target.value as HiddenGroupsMode)}
              >
                <option value="hide">Hide</option>
                <option value="smart">Smart</option>
                <option value="show">Show all</option>
              </select>
            </label>
            <label>
              <span>Expand</span>
              <select
                value={expandMode}
                onChange={(event) => updateExpandMode(event.target.value as GroupExpandMode)}
              >
                <option value="smart">Smart</option>
                <option value="expand-all">Expand all</option>
                <option value="collapse-all">Collapse all</option>
                <option value="remember">Remember</option>
              </select>
            </label>
          </div>
        </div>
        {connection && revision !== undefined && onTask && (
          <GroupBatchControl
            connection={connection}
            revision={revision}
            names={visibleGroups.map((group) => group.name)}
            tasks={tasks}
            onTask={onTask}
            onReserved={setReservedGroups}
          />
        )}
        {visibleGroups.length > 0 && (
          <nav className="group-jump-list" aria-label="Jump to policy group">
            {visibleGroups.map((group) => (
              <button
                key={group.name}
                type="button"
                className={`group-jump-item${
                  activeJump === group.name ? " is-active" : ""
                }${group.hidden ? " is-hidden" : ""}`}
                title={group.selected ? `${group.name} · ${group.selected}` : group.name}
                data-i18n-ignore
                onClick={() => jumpToGroup(group.name)}
              >
                <span className="group-jump-name" data-i18n-ignore>
                  {group.name}
                </span>
                {group.selected && (
                  <span className="group-jump-selected" data-i18n-ignore>
                    {group.selected}
                  </span>
                )}
              </button>
            ))}
          </nav>
        )}
      </section>
      <GroupGrid
        groups={visibleGroups}
        allGroups={groups}
        probeResults={probeResults}
        tasks={tasks}
        busy={busy}
        focusRequest={focusRequest}
        expandMode={expandMode}
        searchActive={search.trim().length > 0}
        onExpandModeChange={updateExpandMode}
        onSelect={onSelect}
        onAuto={onAuto}
        onTest={onTest}
        onCancel={onCancel}
        reservedGroups={reservedGroups}
        emptyMessage={
          search.trim()
            ? "No policy group or member matches this search."
            : hiddenCount > 0
              ? "No policy groups are visible in this hidden-group mode."
              : "No policy groups in the active profile."
        }
      />
    </div>
  );
});

function GroupGrid({
  groups,
  allGroups,
  probeResults,
  tasks,
  busy,
  focusRequest,
  expandMode,
  searchActive,
  onExpandModeChange,
  onSelect,
  onAuto,
  onTest,
  onCancel,
  emptyMessage,
  reservedGroups,
}: {
  groups: Group[];
  /** Full profile groups (including hidden) for nested member result lookup. */
  allGroups: Group[];
  probeResults: Record<string, ProbeResult[]>;
  tasks: Record<string, GroupTestTask>;
  busy: string;
  focusRequest: { name: string; token: number } | null;
  expandMode: GroupExpandMode;
  searchActive: boolean;
  onExpandModeChange: (mode: GroupExpandMode) => void;
  onSelect: (group: string, member: string) => Promise<void>;
  onAuto: (group: string) => Promise<void>;
  onTest: (group: string, member?: string) => Promise<void>;
  onCancel: (task: GroupTestTask) => Promise<void>;
  emptyMessage: string;
  reservedGroups: string[];
}) {
  const [expandedGroups, setExpandedGroups] = useState<Record<string, boolean>>(storedExpandStates);
  const [highlightedGroup, setHighlightedGroup] = useState<string | null>(null);
  const gridRef = useRef<HTMLDivElement>(null);
  const label = useControlLabel();
  const errorText = useErrorText();
  const groupLayoutKey = groups.map((group) => group.name).join("\u0000");
  const focusToken = focusRequest?.token ?? null;
  const focusName = focusRequest?.name ?? null;

  useEffect(() => {
    // Depend only on the click token — never on `groups`/poll snapshots,
    // otherwise free scrolling gets yanked back to the last jump target.
    if (focusToken == null || !focusName) return;

    // Force open: jump always expands the group body (`hidden={!expanded}`).
    // Intentional derived-state sync driven by a token change; the compiler
    // rule cannot model the focusRequest -> expanded dependency.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    setExpandedGroups((current) => ({
      ...current,
      [focusName]: true,
    }));
    // Highlight only after scroll settles — never during motion.
    setHighlightedGroup(null);

    let cancelled = false;
    let highlightStart = 0;
    let highlightTimer = 0;
    let scrollFallbackTimer = 0;
    let onScrollEnd: (() => void) | null = null;

    const startHighlight = () => {
      if (cancelled) return;
      // Retrigger CSS flash even when jumping to the same group again.
      setHighlightedGroup(null);
      highlightStart = window.requestAnimationFrame(() => {
        if (!cancelled) setHighlightedGroup(focusName);
      });
      // Match group-card-locate (0.45s): hold ~0.2s then fade out.
      highlightTimer = window.setTimeout(() => {
        setHighlightedGroup((current) => (current === focusName ? null : current));
      }, 450);
    };

    const scrollToGroup = () => {
      if (cancelled) return;
      const card = document.getElementById(policyGroupDomId(focusName));
      if (!card) {
        startHighlight();
        return;
      }
      const toolbar = document.querySelector(".group-toolbar");
      const offset =
        (toolbar instanceof HTMLElement ? toolbar.getBoundingClientRect().height : 0) + 12;
      const top = Math.max(0, window.scrollY + card.getBoundingClientRect().top - offset);
      const distance = Math.abs(window.scrollY - top);

      // Already in place: flash immediately.
      if (distance < 2) {
        startHighlight();
        return;
      }

      onScrollEnd = () => {
        onScrollEnd = null;
        window.clearTimeout(scrollFallbackTimer);
        startHighlight();
      };
      window.addEventListener("scrollend", onScrollEnd, { once: true });
      // Fallback when scrollend is missing or never fires.
      scrollFallbackTimer = window.setTimeout(
        () => {
          if (onScrollEnd) {
            window.removeEventListener("scrollend", onScrollEnd);
            onScrollEnd = null;
          }
          startHighlight();
        },
        Math.min(900, 280 + distance * 0.4),
      );

      window.scrollTo({ top, behavior: "smooth" });
    };

    // Expand paint → masonry ResizeObserver layout → then scroll once.
    const scrollTimer = window.setTimeout(scrollToGroup, 120);

    return () => {
      cancelled = true;
      window.cancelAnimationFrame(highlightStart);
      window.clearTimeout(scrollTimer);
      window.clearTimeout(scrollFallbackTimer);
      window.clearTimeout(highlightTimer);
      if (onScrollEnd) {
        window.removeEventListener("scrollend", onScrollEnd);
        onScrollEnd = null;
      }
    };
  }, [focusToken, focusName]);

  useEffect(() => {
    const grid = gridRef.current;
    if (!grid) return;

    let animationFrame = 0;
    const cards = Array.from(grid.querySelectorAll<HTMLElement>(":scope > .group-card"));

    const layout = () => {
      animationFrame = 0;
      if (!cards.length) {
        grid.classList.remove("masonry-ready");
        grid.style.removeProperty("height");
        return;
      }

      const gridStyle = getComputedStyle(grid);
      const configuredColumns = Number.parseInt(gridStyle.getPropertyValue("--group-columns"), 10);
      const columns = Math.max(
        1,
        Math.min(cards.length, Number.isFinite(configuredColumns) ? configuredColumns : 1),
      );
      const gap = Number.parseFloat(gridStyle.getPropertyValue("--group-gap")) || 14;
      const top = Number.parseFloat(gridStyle.paddingTop) || 0;
      const cardWidth = (grid.clientWidth - gap * (columns - 1)) / columns;

      for (const card of cards) {
        card.style.width = `${cardWidth}px`;
      }

      const columnHeights = Array.from({ length: columns }, () => top);
      for (const card of cards) {
        const shortestHeight = Math.min(...columnHeights);
        const column = columnHeights.indexOf(shortestHeight);
        const x = column * (cardWidth + gap);
        const y = columnHeights[column];
        card.style.transform = `translate3d(${x}px, ${y}px, 0)`;
        columnHeights[column] = y + card.getBoundingClientRect().height + gap;
      }

      grid.style.height = `${Math.max(...columnHeights) - gap}px`;
      grid.classList.add("masonry-ready");
    };

    const scheduleLayout = () => {
      if (animationFrame) cancelAnimationFrame(animationFrame);
      animationFrame = requestAnimationFrame(layout);
    };
    const resizeObserver = new ResizeObserver(scheduleLayout);
    resizeObserver.observe(grid);
    for (const card of cards) resizeObserver.observe(card);
    scheduleLayout();

    return () => {
      if (animationFrame) cancelAnimationFrame(animationFrame);
      resizeObserver.disconnect();
      grid.classList.remove("masonry-ready");
      grid.style.removeProperty("height");
      for (const card of cards) {
        card.style.removeProperty("transform");
        card.style.removeProperty("width");
      }
    };
  }, [groupLayoutKey]);

  return (
    <div className="group-grid" ref={gridRef}>
      {groups.map((group) => {
        const automatic = isAutomaticGroupKind(group.kind);
        const selectionBasis = groupSelectionBasisLabel(group.selection_basis);
        const canSelect = ["select", "other", "url-test", "fallback", "smart"].includes(group.kind);
        const selectionBusy =
          busy.startsWith(`select:${group.name}:`) || busy === `auto:${group.name}`;
        const expanded = searchActive
          ? true
          : expandMode === "expand-all"
            ? true
            : expandMode === "collapse-all"
              ? false
              : expandMode === "remember"
                ? (expandedGroups[group.name] ?? group.members.length <= 8)
                : group.members.length <= 8;
        const resultMap = new Map(
          (probeResults[group.name] ?? []).map((result) => [result.member, result]),
        );
        const memberInfo = new Map(group.member_info?.map((info) => [info.name, info]));
        const task = tasks[group.name];
        const taskActive = task && !isTerminalGroupTest(task.status);
        const progress = task?.total
          ? Math.min(100, Math.round((task.completed / task.total) * 100))
          : 0;
        return (
          <article
            className={`group-card ${expanded ? "expanded" : "collapsed"}${
              highlightedGroup === group.name ? " is-highlighted" : ""
            }`}
            id={policyGroupDomId(group.name)}
            key={group.name}
          >
            <header>
              <button
                className="group-summary"
                type="button"
                aria-expanded={expanded}
                aria-controls={`group-members-${group.name}`}
                onClick={() => {
                  const next = { ...expandedGroups, [group.name]: !expanded };
                  setExpandedGroups(next);
                  persistExpandStates(next);
                  if (expandMode !== "remember") onExpandModeChange("remember");
                }}
              >
                <span className="group-chevron" aria-hidden="true" />
                <div className="group-heading">
                  <div className="group-title-line">
                    <h2 title={group.name} data-i18n-ignore>
                      {group.name}
                    </h2>
                    <div className="group-badges">
                      <span className="kind-badge">{formatMemberType(group.kind)}</span>
                      {group.override_member && (
                        <span className="override-badge">
                          <PinIcon /> Pinned
                        </span>
                      )}
                      {group.hidden && <span className="hidden-badge">hidden</span>}
                    </div>
                  </div>
                  <p className="group-current">
                    <strong
                      title={group.selected ?? undefined}
                      data-i18n-ignore={group.selected ? true : undefined}
                    >
                      {group.selected ?? "No active member"}
                    </strong>
                    {selectionBasis && <span>{selectionBasis}</span>}
                    <Message text="{count} members" values={{ count: group.members.length }} />
                  </p>
                </div>
              </button>
              <div className="group-header-actions">
                {automatic && group.override_member && (
                  <button
                    type="button"
                    className="button secondary small resume-auto-button"
                    onClick={() => void onAuto(group.name)}
                    disabled={selectionBusy}
                    title="Resume automatic selection"
                  >
                    {busy === `auto:${group.name}` ? "…" : "↺"}
                    <span>Resume automatic</span>
                  </button>
                )}
                {task && (
                  <div
                    className={`group-test-inline task-${task.status}`}
                    title={
                      task.error
                        ? errorText(task.error, task.error_code)
                        : task.cancel_requested
                          ? "Cancellation requested"
                          : task.member
                            ? `Testing ${task.member}`
                            : isTerminalGroupTest(task.status)
                              ? task.result_ok === false
                                ? "Completed with probe failures"
                                : "Probe task finished"
                              : "Testing all members"
                    }
                  >
                    <span className="task-status" data-i18n-ignore>
                      {label(task.status)}
                    </span>
                    <span className="group-test-count">
                      {task.completed}/{task.total}
                    </span>
                    <div
                      className="group-test-track"
                      role="progressbar"
                      aria-label={`Group test ${label(task.status)}`}
                      aria-valuemin={0}
                      aria-valuemax={task.total}
                      aria-valuenow={task.completed}
                    >
                      <span style={{ width: `${progress}%` }} />
                    </div>
                    {taskActive && !task.cancel_requested && (
                      <button
                        type="button"
                        className="probe-button cancel-probe"
                        onClick={() => void onCancel(task)}
                        disabled={busy === `cancel-test:${task.id}`}
                      >
                        {busy === `cancel-test:${task.id}` ? "…" : "✕"}
                      </button>
                    )}
                  </div>
                )}
                <button
                  className="button secondary small"
                  onClick={() => void onTest(group.name)}
                  disabled={
                    Boolean(taskActive) ||
                    reservedGroups.includes(group.name) ||
                    busy.startsWith(`test:${group.name}:`)
                  }
                >
                  {busy === `test:${group.name}:*` ? "Testing…" : "Test all"}
                </button>
              </div>
            </header>
            <div className="group-body" id={`group-members-${group.name}`} hidden={!expanded}>
              <div className="member-list">
                {expanded &&
                  group.members.map((member) => {
                    const info = memberInfo.get(member);
                    const result = info
                      ? memberInfoProbeResult(info)
                      : resolveMemberProbeResult(member, resultMap, allGroups, probeResults);
                    const typeLabel = memberTypeLabel(info);
                    const testedAtUnixMs =
                      result?.tested_at_unix_ms ?? info?.last_test_at_unix_ms ?? null;
                    const testedAt = testedAtUnixMs ? dateTime(testedAtUnixMs, true) : null;
                    const overridden = group.override_member === member;
                    const active = group.selected === member;
                    const memberAction = groupMemberAction(group, member);
                    const testing = busy === `test:${group.name}:${member}`;
                    const latencyLabel =
                      result?.ok === false
                        ? "F"
                        : result?.latency_ms != null
                          ? `${result.latency_ms}`
                          : null;
                    const udpOk = result?.udp_ok ?? info?.last_udp_test_ok;
                    const udpLatency = result?.udp_latency_ms ?? info?.last_udp_test_ms;
                    const udpLabel =
                      udpOk === true
                        ? ` · UDP ${udpLatency != null ? `${udpLatency} ms` : "ok"}`
                        : udpOk === false
                          ? " · UDP failed"
                          : "";
                    const lastResultTitle =
                      latencyLabel != null
                        ? `Last result: ${latencyLabel}${result?.ok === false ? "" : " ms"}${udpLabel}${testedAt ? ` · ${testedAt}` : ""} — click to retest`
                        : "Test latency";
                    return (
                      <div
                        className={`member-row ${active ? "selected" : ""} ${overridden ? "overridden" : ""} ${memberAction !== "none" && !selectionBusy ? "clickable" : ""}`}
                        key={member}
                        role={memberAction !== "none" ? "button" : undefined}
                        tabIndex={memberAction !== "none" && !selectionBusy ? 0 : undefined}
                        aria-pressed={memberAction !== "none" ? active || overridden : undefined}
                        aria-label={
                          memberAction === "auto"
                            ? "Resume automatic selection"
                            : canSelect
                              ? `Use ${member} in ${group.name}`
                              : member
                        }
                        title={overridden ? "Click to resume automatic selection" : undefined}
                        onClick={() => {
                          if (!canSelect || selectionBusy) return;
                          if (memberAction === "auto") void onAuto(group.name);
                          else if (memberAction === "select") void onSelect(group.name, member);
                        }}
                        onKeyDown={(event) => {
                          if (!canSelect || selectionBusy) return;
                          if (event.key !== "Enter" && event.key !== " ") return;
                          event.preventDefault();
                          if (memberAction === "auto") void onAuto(group.name);
                          else if (memberAction === "select") void onSelect(group.name, member);
                        }}
                      >
                        <div className="member-name">
                          <span className="member-selection-marker" aria-hidden="true">
                            {overridden && <PinIcon />}
                          </span>
                          <strong title={member} data-i18n-ignore>
                            {member}
                          </strong>
                        </div>
                        <div className="member-meta">
                          {typeLabel ? (
                            <span className="member-type" title={typeLabel}>
                              {typeLabel}
                            </span>
                          ) : (
                            <span className="member-type member-type-empty" />
                          )}
                          <div
                            className="member-meta-right"
                            onClick={(event) => event.stopPropagation()}
                            onKeyDown={(event) => event.stopPropagation()}
                          >
                            <button
                              type="button"
                              className={[
                                "icon-button",
                                "test-button",
                                testing ? "testing" : "",
                                latencyLabel != null
                                  ? `has-result ${result?.ok === false ? "latency-failed" : latencyClass(result?.latency_ms)}`
                                  : "",
                              ]
                                .filter(Boolean)
                                .join(" ")}
                              onClick={() => void onTest(group.name, member)}
                              disabled={
                                Boolean(taskActive) ||
                                testing ||
                                reservedGroups.includes(group.name)
                              }
                              aria-label={
                                latencyLabel != null
                                  ? `Retest ${member} (last ${latencyLabel}${result?.ok === false ? "" : " ms"})`
                                  : `Test ${member}`
                              }
                              title={
                                result?.error
                                  ? errorText(result.error, result.error_code)
                                  : lastResultTitle
                              }
                            >
                              {testing ? "…" : latencyLabel != null ? latencyLabel : "⚡"}
                            </button>
                          </div>
                        </div>
                      </div>
                    );
                  })}
              </div>
            </div>
          </article>
        );
      })}
      {!groups.length && <div className="empty-inline">{emptyMessage}</div>}
    </div>
  );
}
