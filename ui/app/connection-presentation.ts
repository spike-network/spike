/** Keep runtime diagnostics readable without carrying URL credentials or tokens into the table. */
export function connectionFailureReason(error?: string): string {
  if (!error) return "";
  const safe = error
    .slice(0, 4096)
    .replace(/\b([a-z][a-z\d+.-]*):\/\/[^\s<>"']+/gi, (address, scheme: string) => {
      try {
        const url = new URL(address);
        // Share links may carry credentials in the authority itself, so only keep a host
        // that was separated from userinfo.
        if (!/^(?:https?|wss?|socks5?h?)$/i.test(scheme)) {
          return url.username && url.host ? `${scheme}://${url.host}` : `${scheme}://[redacted]`;
        }
        url.username = "";
        url.password = "";
        url.search = "";
        url.hash = "";
        return url.toString();
      } catch {
        return "[redacted address]";
      }
    })
    .replace(/\b(?:proxy-)?authorization\s*:\s*[^\r\n]*/gi, "Authorization: [redacted]")
    .replace(
      /\b(password|passwd|psk|auth[_-]?key|token|secret)\s*[:=]\s*(?:"[^"]*"|'[^']*'|\S+)/gi,
      "$1=[redacted]",
    )
    // eslint-disable-next-line no-control-regex -- Runtime text may contain terminal control bytes.
    .replace(/[\u0000-\u001f\u007f-\u009f]/g, " ")
    .trim();
  return safe.length > 512 ? `${safe.slice(0, 512)}…` : safe;
}
