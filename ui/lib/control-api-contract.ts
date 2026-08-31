export const CONTROL_API_VERSION = 1;
export const CONTROL_API_VERSION_HEADER = "Spike-Control-Api-Version";

export interface ControlApiInfo {
  schema_version: 1;
  ok: true;
  api_version: 1;
  minimum_supported_api_version: 1;
  features: Record<string, number>;
}

const REQUIRED_FEATURES = [
  "connection_decision_trace",
  "group_test_tasks",
  "operational_event_metadata",
  "provider_refresh_tasks",
  "reload_preview",
  "runtime_event_stream",
  "runtime_log_stream",
  "session_pool_metrics",
] as const;

export function validateControlApiInfo(value: unknown): ControlApiInfo {
  if (!value || typeof value !== "object")
    throw new Error("invalid Control API contract");
  const info = value as Partial<ControlApiInfo>;
  if (
    info.schema_version !== 1 ||
    info.ok !== true ||
    info.api_version !== CONTROL_API_VERSION ||
    info.minimum_supported_api_version !== 1 ||
    !info.features ||
    typeof info.features !== "object"
  ) {
    throw new Error("unsupported Control API contract");
  }
  for (const feature of REQUIRED_FEATURES) {
    if (
      !Number.isInteger(info.features[feature]) ||
      info.features[feature] < 1
    ) {
      throw new Error(`missing Control API feature: ${feature}`);
    }
  }
  return info as ControlApiInfo;
}
