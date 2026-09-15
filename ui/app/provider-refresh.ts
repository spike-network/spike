import { type ControlProviderRefreshTask } from "@/lib/spike-api";

export type ProviderTaskDisplayStatus =
  | "refreshing"
  | "refresh_succeeded"
  | "update_failed"
  | "skipped";

export function providerTaskResult(task: ControlProviderRefreshTask | null, providerId: string) {
  return task?.provider_results?.find((result) => result.provider_id === providerId) ?? null;
}

export function providerTaskProgress(task: ControlProviderRefreshTask | null) {
  const results = task?.provider_id
    ? (task.provider_results ?? []).filter((result) => result.provider_id === task.provider_id)
    : (task?.provider_results ?? []);
  return {
    completed: results.filter((result) => result.status !== "pending").length,
    failed: results.filter((result) => result.status === "failed").length,
    total: results.length,
  };
}

export function providerTaskDisplayStatus(
  task: ControlProviderRefreshTask | null,
  providerId: string,
): ProviderTaskDisplayStatus | null {
  if (task?.provider_id && task.provider_id !== providerId) return null;
  const result = providerTaskResult(task, providerId);
  if (!result || task?.status === "succeeded") return null;
  if (result.status === "failed") return "update_failed";
  if (result.status === "succeeded") return "refresh_succeeded";
  if (result.status === "skipped" && task?.status !== "running") return "skipped";
  if (result.status === "pending" && task?.status === "running") return "refreshing";
  return null;
}

export function providerRefreshError(task: ControlProviderRefreshTask | null, providerId: string) {
  if (task?.provider_id && task.provider_id !== providerId) return "";
  const result = providerTaskResult(task, providerId);
  return result?.status === "failed" ? (result.error ?? "Provider refresh failed") : "";
}

export function summarizeProviderRefreshError(error: string, maximumLength = 72) {
  const message = String(error || "Provider refresh failed")
    .replace(/\s+/g, " ")
    .trim();
  const http = message.match(/\bHTTP\s+\d{3}\b[^;]*/i);
  if (http) return truncate(http[0], maximumLength);
  const timeout = message.match(/timed out after\s+([^:;,]+)/i);
  if (timeout) return `Download timed out (${timeout[1].trim()})`;
  if (/deadline has elapsed/i.test(message)) return "Download timed out";
  const causes = message.split(/:\s+/).filter(Boolean);
  return truncate(causes.at(-1) ?? message, maximumLength);
}

function truncate(value: string, maximumLength: number) {
  return value.length <= maximumLength
    ? value
    : `${value.slice(0, Math.max(1, maximumLength - 1)).trimEnd()}…`;
}
