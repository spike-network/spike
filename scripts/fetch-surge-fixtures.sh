#!/usr/bin/env bash
# Fetch code examples from the official Surge manual into testdata/fixtures/official/snippets.
# Network required. Idempotent.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="${TMPDIR:-/tmp}/spike-surge-scrape-$$"
SNIPPETS="$ROOT/testdata/fixtures/official/snippets"
mkdir -p "$TMP" "$SNIPPETS"

PAGES=(
  overview/configuration.html
  overview/quick-start.html
  policy/proxy.html
  policy/parameters.html
  policy/built-in.html
  policy/wireguard.html
  policy/ssh.html
  policy-group/group.html
  policy-group/url-test.html
  policy-group/fallback.html
  policy-group/load-balance.html
  policy-group/subnet.html
  rule.html
  rule/domain-based.html
  rule/ip-based.html
  rule/http.html
  rule/process.html
  rule/logical-rule.html
  rule/subnet.html
  rule/misc-rule.html
  rule/ruleset.html
  rule/final.html
  dns/dns-override.html
  dns/local-dns-mapping.html
  http-processing.html
  http-processing/mitm.html
  http-processing/url-rewrite.html
  http-processing/header-rewrite.html
  http-processing/body-rewrite.html
  http-processing/mock.html
  scripting/common.html
  others/module.html
  others/misc-options.html
  others/panel.html
  others/host-list.html
)

echo "Downloading manual pages…"
for path in "${PAGES[@]}"; do
  out="$TMP/$(echo "$path" | tr '/' '_')"
  code=$(curl -sL -o "$out" -w "%{http_code}" "https://manual.nssurge.com/$path" || true)
  echo "  $code $path"
done

python3 - "$TMP" "$SNIPPETS" <<'PY'
import hashlib, html, json, pathlib, re, sys
from html.parser import HTMLParser

class CodeExtractor(HTMLParser):
    def __init__(self):
        super().__init__()
        self.in_pre = False
        self.depth = 0
        self.blocks = []
        self._cur = []
    def handle_starttag(self, tag, attrs):
        if tag == "pre":
            self.in_pre = True
            self.depth += 1
            self._cur = []
    def handle_endtag(self, tag):
        if tag == "pre" and self.in_pre:
            self.depth -= 1
            if self.depth <= 0:
                self.in_pre = False
                text = html.unescape("".join(self._cur)).replace("\xa0", " ")
                if text.strip():
                    self.blocks.append(text)
    def handle_data(self, data):
        if self.in_pre:
            self._cur.append(data)

src, dst = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
markers = (
    "[General]", "[Proxy]", "[Proxy Group]", "[Rule]", "[Host]", "[MITM]",
    "[Script]", "[URL Rewrite]", "[Header Rewrite]", "[Body Rewrite]",
    "[Panel]", "[WireGuard", "DOMAIN-SUFFIX", "DOMAIN,", "IP-CIDR", "GEOIP",
    "FINAL,", "url-test", "fallback", "socks5", "trojan", "#!include",
    "#!name", "hostname =", "dns-server", "ss,", "vmess", "snell", "select,",
)
manifest = []
for f in sorted(src.iterdir()):
    if not f.is_file():
        continue
    raw = f.read_text(errors="ignore")
    raw = re.sub(r"<script[\s\S]*?</script>", "", raw, flags=re.I)
    p = CodeExtractor()
    try:
        p.feed(raw)
    except Exception as e:
        print("parse error", f.name, e)
        continue
    page = f.name
    if page.endswith(".html"):
        stem = page[: -len(".html")]
        parts = stem.split("_", 1)
        url_path = parts[0] + "/" + parts[1] + ".html" if len(parts) == 2 else page
    else:
        url_path = page
    url = "https://manual.nssurge.com/" + url_path
    for i, b in enumerate(p.blocks):
        if not any(m in b for m in markers):
            lines = [ln for ln in b.splitlines() if ln.strip()]
            if not (len(lines) >= 2 and sum("=" in ln for ln in lines) >= 2):
                continue
        body = b.replace("\r\n", "\n").rstrip() + "\n"
        name = f"{f.name}__{i:02d}.txt"
        (dst / name).write_text(body)
        manifest.append({
            "file": name,
            "source": url,
            "bytes": len(body),
            "sha256": hashlib.sha256(body.encode()).hexdigest()[:16],
            "preview": body.strip().splitlines()[0][:100],
        })

man_path = dst.parent / "MANIFEST.json"
man_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n")
print(f"wrote {len(manifest)} snippets → {dst}")
PY

rm -rf "$TMP"
echo "Done."
