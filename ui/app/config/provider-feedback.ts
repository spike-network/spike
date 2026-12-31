import type { ControlProvider } from "@/lib/spike-api";

export function providerIsRefreshing(provider: ControlProvider) {
  return provider.refresh_state != null
    ? provider.refresh_state !== "idle"
    : provider.refreshing === true || provider.status === "refreshing";
}

export class ProviderFeedback {
  private observations = new Map<
    string,
    {
      source: string;
      active: boolean;
      success: number | undefined;
      until: number;
    }
  >();

  requested(rows: ControlProvider[], ids: string[]) {
    for (const row of rows.filter((row) => ids.includes(row.id))) {
      const previous = this.observations.get(row.id);
      this.observations.set(row.id, {
        source: row.source,
        active: true,
        success:
          previous?.source === row.source
            ? previous.success
            : row.last_successful_activation_unix_ms,
        until: 0,
      });
    }
  }

  observe(rows: ControlProvider[], now: number) {
    const ids = new Set(rows.map((row) => row.id));
    for (const id of this.observations.keys()) {
      if (!ids.has(id)) this.observations.delete(id);
    }
    for (const row of rows) {
      const active = providerIsRefreshing(row);
      const success = row.last_successful_activation_unix_ms;
      const previous = this.observations.get(row.id);
      const observation =
        previous?.source === row.source
          ? previous
          : { source: row.source, active, success, until: 0 };
      if (
        !active &&
        observation.active &&
        !row.last_refresh_error &&
        success != null &&
        success > (observation.success ?? 0)
      ) {
        observation.until = now + 3000;
      }
      if (active || row.last_refresh_error) observation.until = 0;
      observation.active = active;
      observation.success = success;
      this.observations.set(row.id, observation);
    }
  }

  updated(id: string, now: number) {
    return (this.observations.get(id)?.until ?? 0) > now;
  }

  nextExpiry(now: number) {
    const deadlines = [...this.observations.values()]
      .map((row) => row.until)
      .filter((time) => time > now);
    return deadlines.length ? Math.min(...deadlines) : null;
  }
}
