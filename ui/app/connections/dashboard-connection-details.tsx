import { useState } from "react";
import { type Connection } from "@/lib/spike-api";
import { duration } from "@/lib/duration";
import { dateTime } from "../dashboard-model";
import { connectionFailureReason } from "../connection-presentation";
import { useControlLabel } from "../i18n";

const phaseNames: Record<string, string> = {
  rule_dns: "Rule evaluation (including DNS)",
  establish: "Establishing outbound connection",
  active: "Active",
};

export function ConnectionDetails({
  connection,
  live,
  expanded: savedExpanded,
  onExpandedChange,
}: {
  connection: Connection;
  live: boolean;
  expanded?: boolean;
  onExpandedChange?: (expanded: boolean) => void;
}) {
  const [localExpanded, setLocalExpanded] = useState(false);
  const expanded = savedExpanded ?? localExpanded;
  const setExpanded = onExpandedChange ?? setLocalExpanded;
  const process = connection.process;
  const label = useControlLabel();
  const steps = connection.decision_trace?.route.group_steps ?? [];
  const timeline = connection.timeline ?? [];
  const phases = timeline.filter(
    (event) => event.phase && Number.isFinite(event.duration_us) && event.duration_us! >= 0,
  );
  const established = timeline.findLast((event) => event.phase === "establish");
  const activeUs =
    live &&
    established &&
    connection.duration_ms != null &&
    !phases.some((event) => event.phase === "active")
      ? Math.max(0, connection.duration_ms * 1000 - established.elapsed_us)
      : undefined;
  return (
    <details className="connection-details" open={expanded}>
      <summary
        onClick={(event) => {
          event.preventDefault();
          setExpanded(!expanded);
        }}
      >
        Connection details
      </summary>
      {expanded && (
        <div>
          <dl>
            {process?.name && (
              <>
                <dt>Process</dt>
                <dd data-i18n-ignore>{process.name}</dd>
              </>
            )}
            {process?.pid != null && (
              <>
                <dt>PID</dt>
                <dd data-i18n-ignore>{process.pid}</dd>
              </>
            )}
            {process?.path && (
              <>
                <dt>Path</dt>
                <dd data-i18n-ignore>{process.path}</dd>
              </>
            )}
            {process?.container && (
              <>
                <dt>Container</dt>
                <dd data-i18n-ignore>{process.container}</dd>
              </>
            )}
            {process?.lookup && (
              <>
                <dt>Process lookup</dt>
                <dd data-i18n-ignore>{label(process.lookup)}</dd>
              </>
            )}
            <dt>Started</dt>
            <dd data-i18n-ignore>{dateTime(connection.started_unix_ms, true)}</dd>
            {connection.duration_ms != null && (
              <>
                <dt>Connection lifetime</dt>
                <dd data-i18n-ignore>{duration(connection.duration_ms)}</dd>
              </>
            )}
          </dl>
          {steps.length > 0 && (
            <>
              <strong>Group decisions</strong>
              <ol>
                {steps.map((step, index) => (
                  <li key={index}>
                    <span data-i18n-ignore>
                      {step.group} → {step.selected}
                      {step.stage ? ` (${label(step.stage)})` : ""}
                    </span>
                    {step.manual === true && (
                      <>
                        {" "}
                        · <span>Pinned</span>
                      </>
                    )}
                  </li>
                ))}
              </ol>
            </>
          )}
          <strong>Phase timings</strong>
          {phases.length || activeUs != null ? (
            <dl>
              {phases.map((event, index) => (
                <div key={index}>
                  <dt>
                    {Object.hasOwn(phaseNames, event.phase!)
                      ? phaseNames[event.phase!]
                      : event.phase}
                  </dt>
                  <dd data-i18n-ignore>{(event.duration_us! / 1000).toFixed(1)} ms</dd>
                </div>
              ))}
              {activeUs != null && Number.isFinite(activeUs) && (
                <div>
                  <dt>Active</dt>
                  <dd data-i18n-ignore>{(activeUs / 1000).toFixed(1)} ms</dd>
                </div>
              )}
            </dl>
          ) : (
            <p>Phase timings unavailable</p>
          )}
          <strong>Event timeline</strong>
          {timeline.length ? (
            <ol>
              {timeline.map((event, index) => (
                <li key={index} data-i18n-ignore>
                  {dateTime(connection.started_unix_ms + event.elapsed_us / 1000, true)} (+
                  {event.elapsed_us} µs) [{event.category}] {event.message}
                </li>
              ))}
            </ol>
          ) : (
            <p>Event timeline unavailable</p>
          )}
          {connection.end_reason && (
            <p data-i18n-ignore>{connectionFailureReason(connection.end_reason)}</p>
          )}
        </div>
      )}
    </details>
  );
}
