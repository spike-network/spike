/**
 * A byte count in the desktop menu bar meter's form: 1024-based from KB up,
 * at most three significant digits and no trailing zeros.
 */
export function formatCompactBytes(bytes?: number, separator = "", suffix = ""): string {
  const units = ["KB", "MB", "GB", "TB", "PB", "EB"];
  let amount = (Number.isFinite(bytes) ? Math.max(0, Number(bytes)) : 0) / 1024;
  let unit = 0;
  while (unit < units.length - 1 && amount >= 1024) {
    amount /= 1024;
    unit++;
  }
  while (unit < units.length - 1 && Math.round(amount) >= 1000) {
    amount /= 1024;
    unit++;
  }
  const number = amount.toFixed(amount >= 100 ? 0 : 1).replace(/\.0$/, "");
  return `${number}${separator}${units[unit]}${suffix}`;
}

/** Bytes per second in the desktop menu bar meter's form. */
export function formatRate(bytesPerSecond?: number): string {
  return formatCompactBytes(bytesPerSecond, " ", "/s");
}

export interface ConnectionRate {
  upload: number;
  download: number;
}

/** Upload and download as the desktop connection lists show them, e.g. `↑34.3MB ↓345MB`. */
export function formatTraffic(upload?: number, download?: number): string {
  return `↑${formatCompactBytes(upload)} ↓${formatCompactBytes(download)}`;
}

/** Upload and download speed, `—` when unknown. An idle live connection shows nothing. */
export function formatSpeed(rate: ConnectionRate | undefined, live: boolean): string {
  if (!rate) return "—";
  if (live && rate.upload === 0 && rate.download === 0) return "";
  return `↑${formatCompactBytes(rate.upload, "", "/s")} ↓${formatCompactBytes(rate.download, "", "/s")}`;
}

/** The average speed over a duration, or nothing when the duration is empty. */
export function averageRate(
  upload: number | undefined,
  download: number | undefined,
  milliseconds: number | undefined,
): ConnectionRate | undefined {
  if (!milliseconds || milliseconds <= 0) return undefined;
  const seconds = milliseconds / 1000;
  return {
    upload: Math.round((upload ?? 0) / seconds),
    download: Math.round((download ?? 0) / seconds),
  };
}

interface Counted {
  id: number;
  started_unix_ms: number;
  upload_bytes?: number;
  download_bytes?: number;
}

/**
 * Live connection speeds from the byte counts of successive snapshots. A
 * connection first seen in a snapshot is credited with its average since it opened.
 */
export class ConnectionRateTracker {
  private totals = new Map<number, { upload: number; download: number }>();
  private sampledAt: number | null = null;
  private rates = new Map<number, ConnectionRate>();

  update(live: Counted[], now: number): Map<number, ConnectionRate> {
    const elapsed = this.sampledAt === null ? 0 : (now - this.sampledAt) / 1000;
    // A repeated snapshot at the same instant keeps the speeds already shown.
    if (this.sampledAt !== null && elapsed <= 0) return this.rates;
    const rates = new Map<number, ConnectionRate>();
    for (const item of live) {
      const upload = item.upload_bytes ?? 0;
      const download = item.download_bytes ?? 0;
      const previous = this.totals.get(item.id);
      const rate =
        previous && elapsed > 0
          ? {
              upload: Math.round(Math.max(0, upload - previous.upload) / elapsed),
              download: Math.round(Math.max(0, download - previous.download) / elapsed),
            }
          : averageRate(upload, download, Math.max(0, now - item.started_unix_ms));
      if (rate) rates.set(item.id, rate);
    }
    this.totals = new Map(
      live.map((item) => [
        item.id,
        { upload: item.upload_bytes ?? 0, download: item.download_bytes ?? 0 },
      ]),
    );
    this.sampledAt = now;
    this.rates = rates;
    return rates;
  }
}
