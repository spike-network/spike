# MTProto inbound

Aligned with Surge manual:  
https://manual.nssurge.com/others/mtproto.html  
(iOS 5.21.0+ / Mac 6.8.0+)

## Scope

Surge (and Spike) act as an **incoming MTProxy** for Telegram clients. Not a
general HTTP/SOCKS proxy. Telegram end-to-end encryption is untouched; Spike
only handles the obfuscated transport, DC mapping, and rule/policy dial.

## Configuration (`[MTProto]`)

Only **one** section / listener per profile.

```ini
[MTProto]
interface = 127.0.0.1
port = 5753
secret = 0123456789abcdef0123456789abcdef
# secret = dd…   # keep dd when pasting into Telegram
ipv6 = false
# dc-config-url = https://raw.githubusercontent.com/surge-networks/MTProtoDCConfigGenerator/refs/heads/main/mtproto-dc-config.json
```

| Field | Required | Default | Spike behaviour |
|-------|----------|---------|-----------------|
| `interface` | yes | — | Bind address; `*`/`any` → `0.0.0.0` (Linux; iOS would rewrite 0.0.0.0→127.0.0.1) |
| `port` | yes unless `run --mtproto-port` is set | — | TCP 1–65535; `SPIKE_MTPROTO_PORT` provides the same startup override |
| `secret` | yes | — | 32 hex, or `dd`+32 hex. **`ee…` rejected** |
| `ipv6` | no | `false` | **Only** IPv6 DC endpoints when true; **only** IPv4 when false (no family fallback) |
| `dc-config-url` | no | Surge default URL | HTTP(S) JSON mapping; changing URL forces refresh |

Generate secret: `openssl rand -hex 16`.

Client links:

```
tg://proxy?server=proxy.example.test&port=5753&secret=0123456789abcdef0123456789abcdef
https://t.me/proxy?server=proxy.example.test&port=5753&secret=0123456789abcdef0123456789abcdef
```

## Rule evaluation (Surge §4)

After DC resolve, Spike builds a normal TCP request to the **mapped IP:port**
with `PROTOCOL=MTProto` (tag `MTPROTO`).

Recommended:

```ini
[Rule]
PROTOCOL,MTProto,DIRECT
# or IP-CIDR / GEOIP / Telegram IP rulesets
FINAL,Proxy
```

Target is almost always an IP, not a hostname.

## DC resolution (Surge §5)

Client embeds a signed DC id in the MTProxy init:

- `+2` → general DC 2  
- `-2` → media DC 2  
- `+10000` offset → test servers  

Algorithm:

1. Drop `tcpo_only` (flag 4) and per-endpoint secret (flag 1024 / `secret` field).  
2. General request: drop media-only (flag 2).  
3. Media request: prefer media-only when any exist; else remaining.  
4. Prefer `static` (flag 16), keep config order.  
5. Family filter: only IPv4 or only IPv6 per `ipv6=`.  
6. Pick first remaining.  
7. On dial/handshake failure, or remote DC EOF/read error before the first relayed byte, **mark** the endpoint failed for that signed DC; client close/cancel and later relay errors do not poison endpoint health.  
8. When all failed, clear marks and restart from the first.

Home-DC is **not** forced: each connection’s requested DC is honored.

## DC cache & updates (Surge §6–§7)

1. Load persistent `{cache}/mtproto/dc-config.json` if valid.  
2. Else use bundled snapshot.  
3. Connections resolve from in-memory map immediately.  
4. If no file or mtime older than **30 days** (or source URL changed), start **one** non-blocking HTTP update.  
5. Valid `version: 1` JSON ≤ 256 KiB replaces memory + disk.  
6. Failures leave the current map unchanged.

JSON option fields: `id`, `ip`, `port`, optional `flags`, optional `secret` (not selected).

## Connection model (Surge §11)

- One client TCP → one DC TCP (no pool/mux across clients).  
- The signed DC selector is consumed by Spike; the direct DC obfuscated handshake
  carries only the transport tag and leaves the remaining nonce tail random.
- AES-CTR streaming; payload length unchanged.  
- Request record style: `203.0.113.10:443 (Telegram DC 2 Static)` plus note  
  `Incoming proxy protocol: MTProto, DC ID: 2 (general), mapped address: …`

## Code

| Piece | Path |
|-------|------|
| Crypto + DC + handler | `src/runtime/inbound/mtproto.rs` |
| Bind / accept | `src/runtime/engine.rs` |
| Snapshot load | `src/runtime/control/mod.rs` |
| `PROTOCOL,MTProto` | `src/runtime/router.rs`, `src/profile/rule_schema.rs` |

## DC update via profile policy (Surge §6)

Refresh is **not** a system-direct `reqwest` GET. Like Surge’s `SGHTTPClient` +
`PolicyName` / `PolicyDescriptor`:

1. Parse `dc-config-url` → host/port/`HTTP`|`HTTPS`  
2. Bootstrap host IP with **system DNS only** (no encrypted-DNS recursion)  
3. `Router::match_meta_without_resolve` → policy  
4. `PolicyEngine::dial_with_ip` through that policy  
5. TLS if HTTPS, then HTTP/1.1 GET on the stream (body ≤ 256 KiB)  
6. Invalid/failed update keeps the current in-memory + on-disk map  

Log line style: `Surge internal request to host (MTProto DC config)`.

## Documented limits

| Item | Notes |
|------|--------|
| Fake-TLS `ee…` | Not supported (same as Surge) |
| Process metadata | Same as other remote inbounds: no remote process id |
| Hot-reload listen bind | Port/interface still process-start bind; secret/map refresh with snapshot |
| iOS `0.0.0.0` rewrite | N/A on Linux product stance |
| Request record UI | DC update is logged; not always a full connection-log row like Surge Dashboard |

## Run a manual check

```bash
spike run -f profile.conf
# Telegram → server/port/secret from [MTProto]
```
