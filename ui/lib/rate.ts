/**
 * Bytes per second in the desktop menu bar meter's form: 1024-based from KB up,
 * at most three significant digits and no trailing zeros.
 */
export function formatRate(bytesPerSecond?: number): string {
  const units = ["KB", "MB", "GB", "TB", "PB", "EB"];
  let amount = (Number.isFinite(bytesPerSecond) ? Math.max(0, Number(bytesPerSecond)) : 0) / 1024;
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
  return `${number} ${units[unit]}/s`;
}
