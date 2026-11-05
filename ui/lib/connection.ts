/**
 * Browser-side connection configuration for the spike Control API
 * (Zashboard-style direct access). The API base URL and secret are entered
 * in the UI, stored in localStorage, and only saved after a successful
 * handshake.
 */

export interface ConnectionConfig {
  baseUrl: string;
  secret: string;
}

const STORAGE_KEY = "spike-web:connection:v1";

export const DEFAULT_BASE_URL = "http://127.0.0.1:6170";

/**
 * The Control API serves the embedded console at its root, so a page loaded
 * over HTTP(S) defaults to its own origin; other pages use the local default.
 */
export function defaultBaseUrl(location: Pick<Location, "protocol" | "origin">): string {
  return location.protocol === "http:" || location.protocol === "https:"
    ? location.origin
    : DEFAULT_BASE_URL;
}

/**
 * Validate and normalize a user-entered Control API URL. Allows a path
 * prefix (reverse-proxy friendly) but rejects credentials, query strings
 * and fragments; strips trailing slashes so `baseUrl + "/spike/status"`
 * joins cleanly.
 */
export function normalizeBaseUrl(raw: string): string {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new Error("Enter a valid API URL such as http://127.0.0.1:6170");
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new Error("The API URL must use http: or https:");
  }
  if (url.username || url.password || url.search || url.hash) {
    throw new Error("The API URL must not include credentials, a query string, or a fragment");
  }
  const path = url.pathname.replace(/\/+$/u, "");
  return `${url.origin}${path}`;
}

/** Read the stored connection, or null when unset, unparseable or invalid. */
export function loadConnection(): ConnectionConfig | null {
  if (typeof window === "undefined") return null;
  let raw: string | null = null;
  try {
    raw = window.localStorage.getItem(STORAGE_KEY);
  } catch {
    return null;
  }
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (typeof parsed !== "object" || parsed === null) return null;
    const { baseUrl, secret } = parsed as {
      baseUrl?: unknown;
      secret?: unknown;
    };
    if (typeof baseUrl !== "string" || typeof secret !== "string") return null;
    const normalized = normalizeBaseUrl(baseUrl);
    return { baseUrl: normalized, secret };
  } catch {
    return null;
  }
}

/** Persist the connection. Call only after a successful handshake. */
export function saveConnection(config: ConnectionConfig): void {
  if (typeof window === "undefined") return;
  window.localStorage.setItem(STORAGE_KEY, JSON.stringify(config));
}

/** Forget the connection (Disconnect). */
export function clearConnection(): void {
  if (typeof window === "undefined") return;
  window.localStorage.removeItem(STORAGE_KEY);
}
