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
