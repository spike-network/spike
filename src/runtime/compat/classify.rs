use super::*;

use CapabilityStatus::{Active, ParseOnly, Partial, Unsupported};

const SECTION_SPECS: &[CapabilitySpec] = &[
    spec(
        &["general"],
        Partial,
        "only the documented runtime key subset affects execution",
    ),
    spec(
        &["proxy"],
        Partial,
        "runtime support depends on each proxy type and its parameters",
    ),
    spec(
        &["proxy group"],
        Partial,
        "core group types run while advanced groups and parameters degrade",
    ),
    spec(
        &["rule"],
        Partial,
        "rule behavior depends on metadata available from the current inbound",
    ),
    spec(
        &["host"],
        Active,
        "ordered static/server mappings and domain-only RULE-SET or DOMAIN-SET bindings are implemented; set bindings support addresses, aliases (including `target, server:dns`) or resolvers, not scripts; with scripting enabled, ordinary/wildcard DNS script actions share bounded singleflight dispatch for cold queries and cache refreshes",
    ),
    spec(
        &["device"],
        Active,
        "static MAC-keyed gateway device names are active on Linux transparent traffic and macOS/Windows IPv4 managed TUN gateways; persistent overrides are available through the Control API",
    ),
    spec(
        &["ruleset"],
        Active,
        "inline rulesets are expanded when referenced by a rule; wildcard detached includes import named sections with physical origins and reject duplicate names",
    ),
    spec(
        &["sub rule"],
        Active,
        "named rule lists entered by SUB-RULE; list items match in order only while the SUB-RULE condition matches, and a list that matches nothing falls through to the next rule",
    ),
    spec(
        &["script"],
        Active,
        "JavaScript runs in a bounded QuickJS-NG sandbox with network-changed, engine-started, profile-reloaded and notification events; file-backed scripts support individual, batch and scheduled resource refreshes; notification handlers cannot post notifications; $httpAPI invokes the in-process Surge-compatible control surface without network credentials; the Apple-only engine choice is parsed and a single engine runs on every platform",
    ),
    spec(
        &["module"],
        Partial,
        "local and catalog-enabled .sgmodule overlays are applied before validation; MTProto and parse-only Snell Server replace their entire sections, without inheriting earlier keys; IP Rewrite lines are prepended in module declaration order; declared case-sensitive parameters support name:default with triple-brace placeholders and legacy query-string defaults with percent placeholders; undeclared placeholders remain literal; the Control API exposes arguments-desc and supports installed module management, source-scoped local enable states and persistent parameters, and transactional local source imports and edits; runtime loads skip modules whose #!system lists only other platforms; requirement metadata is retained without evaluation",
    ),
    spec(
        &["mtproto"],
        Active,
        "Telegram MTProxy inbound: secret auth, DC map, PROTOCOL,MTProto, AES-CTR relay",
    ),
    spec(
        &["port forwarding"],
        Active,
        "raw TCP listeners forward through a fixed policy or normal rule matching",
    ),
    spec(
        &["keystore"],
        Active,
        "PKCS#12 entries provide TLS client certificates and the MITM signing CA, OpenSSH keys authenticate SSH policies, and WireGuard private keys back private-key-keystore-name",
    ),
    spec(
        &["wireguard"],
        Active,
        "WireGuard sections configure the userspace TCP/UDP policy runtime, with the private key inline or from a wireguard-private-key Keystore item; wildcard detached includes import named sections with physical origins and reject duplicate names",
    ),
    spec(
        &["tailscale"],
        Active,
        "Tailscale sections configure an isolated official userspace daemon for TCP/UDP policies; wildcard detached includes import named sections with physical origins and reject duplicate names",
    ),
    spec(
        &["mitm"],
        Active,
        "decrypts matching HTTP CONNECT, SOCKS CONNECT, and peeked transparent TCP hostnames; HTTP/1.1 and optional HTTP/2 MITM apply URL/Header/Body Rewrite and Map Local and route each decrypted request by URL and User-Agent; auto-quic-block drops matching dest-host or QUIC Initial SNI",
    ),
    spec(
        &["url rewrite"],
        Active,
        "rewrites, redirects, or rejects HTTP-engine URLs, including MITM-decrypted HTTPS",
    ),
    spec(
        &["ip rewrite"],
        Active,
        "ordered IPv4/IPv6 reflect, reject and drop actions run at TUN ingress before flow creation; only destinations routed into TUN are affected, not explicit proxy or TPROXY traffic; process-local action counters survive reload but reset on engine restart",
    ),
    spec(
        &["header rewrite"],
        Active,
        "adds, deletes, or replaces HTTP request and response headers on the HTTP engine path",
    ),
    spec(
        &["body rewrite"],
        Active,
        "regex and jq request/response rewrites apply on the HTTP engine path with 32 MiB request and 10 MiB response bounds",
    ),
    spec(
        &["map local"],
        Active,
        "returns text, tiny-gif, base64, local file, or cached remote file responses on the HTTP engine path; remote files refresh by update-interval",
    ),
    spec(
        &["panel"],
        Partial,
        "static content and on-demand generic script results are available through the native Control API and embedded commands; refresh intervals are checked on request, with cached content retained on failure; the macOS host supplies a Panels submenu, while headless clients render their own presentation",
    ),
    spec(
        &["ssid setting"],
        Active,
        "ordered per-network DNS and TFO overrides apply at startup, reload, Core network events and identity updates; TFO covers policy TCP and owned DNS TCP/DoT/direct DoH, UDP truncation retries and bound/captured connector bootstrap views, but not all unowned bootstrap paths; status reports requested values, not negotiated TFO; Mac Wi-Fi identifiers require OS authorization; the Mac host suspends and restores system proxy/capture without stopping explicit listeners, preserving user preferences; cellular-fallback applies only on iOS",
    ),
    spec(
        &["replica"],
        ParseOnly,
        "legacy HTTP capture configuration is preserved but is not a current compatibility target",
    ),
    spec(
        &["ponte"],
        ParseOnly,
        "the app- and iCloud-managed device mesh is outside the CLI/API product shape",
    ),
    spec(
        &["testing"],
        Active,
        "bounded download/upload throughput tasks are available through the CLI and Control API",
    ),
    spec(
        &["dhcp"],
        ParseOnly,
        "the desktop gateway DHCP service is delegated to Linux service infrastructure",
    ),
    spec(
        &["snell server"],
        ParseOnly,
        "the built-in inbound Snell server is not implemented in the current runtime scope",
    ),
];

pub(super) const GENERAL_SPECS: &[CapabilitySpec] = &[
    spec(
        &["interface", "socks-interface"],
        Active,
        "sets the IP literal for the corresponding legacy HTTP or SOCKS proxy port; startup host overrides still apply",
    ),
    spec(
        &["http-listen"],
        Active,
        "configures HTTP IP listeners with optional per-listener Basic credentials; explicit shared proxy authentication takes precedence",
    ),
    spec(
        &["socks5-listen"],
        Active,
        "configures a protocol-specific comma-separated IP listener list; per-listener credentials are unsupported, use shared proxy authentication",
    ),
    spec(
        &[
            "mixed-port",
            "port",
            "http-port",
            "http-listen-port",
            "socks-port",
            "socks5-port",
            "socks-listen-port",
        ],
        Active,
        "configures an explicit proxy listener at process start",
    ),
    spec(
        &["loglevel"],
        Active,
        "sets the logging filter when the process starts",
    ),
    spec(
        &["log-file-size-limit"],
        Active,
        "caps the runtime log file in MB for every log level; applied at start and on reload",
    ),
    spec(
        &["ipv6"],
        Active,
        "controls IPv6 use in DNS and outbound connection resolution",
    ),
    spec(
        &["ipv6-vif"],
        Active,
        "configures Linux TUN IPv6 addressing and TPROXY IPv6 listeners plus TCP/UDP/DNS, fake IPs, fragments, ICMPv6, family-scoped policy routing, and fail-closed forwarded-client admission in disabled/off, auto, or always mode; the macOS traditional TUN plan uses the same mode for its IPv6 address and routes; privileged three-namespace tests cover forwarded IPv4 and IPv6 clients",
    ),
    spec(
        &["dns-server"],
        Active,
        "configures plain UDP endpoints or persistent tcp:// DNS upstreams for destinations and snapshot-bound proxy endpoints, following ordered Host overrides",
    ),
    spec(
        &["encrypted-dns-server", "doh-server"],
        Active,
        "configures TCP DNS, DoH, DoH3, DoT, or DoQ upstreams for destinations and snapshot-bound proxy endpoints without a Host override",
    ),
    spec(
        &[
            "encrypted-dns-skip-cert-verification",
            "doh-skip-cert-verification",
        ],
        Active,
        "controls certificate verification for encrypted DNS",
    ),
    spec(
        &[
            "encrypted-dns-follow-outbound-mode",
            "doh-follow-outbound-mode",
        ],
        Active,
        "routes TCP DNS, DoH, DoH3, DoT, and DoQ endpoint connections through ordered rules and policies",
    ),
    spec(
        &["always-real-ip"],
        Active,
        "excludes matching domains from fake-IP allocation",
    ),
    spec(
        &["allow-dns-svcb"],
        Active,
        "permits SVCB/HTTPS type 65 relay; the default DNS responder returns NOTIMP",
    ),
    spec(
        &["skip-proxy"],
        Active,
        "bypasses ordered policy rules with DIRECT; run --disable-skip-proxy disables the bypass",
    ),
    spec(
        &["exclude-simple-hostnames"],
        Active,
        "the macOS and Windows hosts apply the active profile value to the system proxy; defaults to false; Linux has no desktop system-proxy integration and policy routing is unchanged",
    ),
    spec(
        &["proxy-test-url", "internet-test-url", "test-timeout"],
        Active,
        "configures proxy-group health probes",
    ),
    spec(
        &["proxy-test-udp"],
        Active,
        "configures policy UDP relay health checks using a DNS round-trip",
    ),
    spec(
        &[
            "http-api",
            "external-controller-access",
            "http-api-web-dashboard",
        ],
        Active,
        "configures the opt-in control API at process start, including native and compatible active-database GeoIP lookups",
    ),
    spec(
        &["geosite-url"],
        Active,
        "names the domain database GEOSITE rules expand from; remote databases are cached and refreshed like rule sets",
    ),
    spec(
        &["proxy-restricted-to-lan"],
        Active,
        "restricts explicit proxy clients to loopback and private networks",
    ),
    spec(
        &["show-error-page", "show-error-page-for-reject"],
        Active,
        "controls explicit HTTP proxy error bodies",
    ),
    spec(
        &[
            "geoip-maxmind-url",
            "asn-maxmind-url",
            "disable-geoip-db-auto-update",
        ],
        Active,
        "configures MaxMind database loading, provider inventory, explicit updates and weekly automatic refresh",
    ),
    spec(
        &[
            "allow-wifi-access",
            "wifi-access-http-port",
            "wifi-access-socks5-port",
            "wifi-access-http-auth",
        ],
        Active,
        "configures extra LAN-facing explicit proxy listeners",
    ),
    spec(
        &["read-etc-hosts"],
        Active,
        "consults the operating system hosts file during resolution",
    ),
    spec(
        &["use-local-host-item-for-proxy"],
        Active,
        "encodes a randomly selected direct [Host] IP mapping as the final proxy target while preserving the original hostname for routing",
    ),
    spec(
        &["dns-failed-server"],
        Active,
        "tries configured plain UDP/TCP fallback endpoints only after the normal resolver chain fails, while dedicated encrypted DNS remains fail closed",
    ),
    spec(
        &["hijack-dns"],
        Active,
        "serves bounded UDP/TCP DNS and intercepts matching IPv4/IPv6 TUN and TPROXY destinations; Fake-IP leases share one allocator across live generations, and flushed addresses remain reserved until lease expiry",
    ),
    spec(
        &["http-api-tls"],
        Active,
        "serves the TCP control API over TLS with an address certificate signed by the configured [MITM] CA",
    ),
    spec(
        &["gateway-restricted-to-lan"],
        Active,
        "defaults transparent gateway interfaces to LAN source CIDRs; explicit proxy listeners use proxy-restricted-to-lan instead",
    ),
    spec(
        &["full-header-mode"],
        Active,
        "legacy key that preserves hop-by-hop headers on plain absolute-form HTTP only",
    ),
    spec(
        &["always-raw-tcp-hosts", "always-raw-tcp-keywords"],
        Active,
        "skips MITM and the HTTP engine on matching hosts, including SOCKS and transparent peek",
    ),
    spec(
        &["force-http-engine-hosts"],
        Active,
        "forces matching cleartext TCP through the HTTP engine on explicit HTTP, SOCKS, and transparent peek; never decrypts TLS",
    ),
    spec(
        &["http-rewrite-enabled"],
        Active,
        "enables or disables URL, header, body, and Map Local processing without changing MITM decryption",
    ),
    spec(
        &["bypass-tun", "tun-excluded-routes", "tun-included-routes"],
        Partial,
        "applies to opt-in IPv4/IPv6 policy routes under --tun-auto-route and to manual/managed TPROXY nftables plans, both with effective-UID loop exclusion",
    ),
    spec(
        &["udp-policy-not-supported-behaviour"],
        Active,
        "uses REJECT (the safe default) or DIRECT when SOCKS5, TUN, TPROXY, DNS follow-outbound, or a recursive datagram chain resolves to a policy without UDP relay",
    ),
    spec(
        &["udp-priority"],
        Active,
        "uses a bounded 8:1 UDP/TCP scheduler on the shared Linux TUN egress writer",
    ),
    spec(
        &["block-quic"],
        Active,
        "drops classified QUIC datagrams on transparent TUN and TPROXY paths according to the global and resolved leaf policy modes",
    ),
    spec(
        &["icmp-forwarding"],
        Active,
        "forwards IPv4 and IPv6 echo requests captured by Linux or macOS TUN through family-specific direct ping sockets; ICMP does not traverse proxy policies",
    ),
    spec(
        &["replica"],
        ParseOnly,
        "legacy HTTP capture configuration is preserved but is not a current compatibility target",
    ),
    spec(
        &[
            "bypass-system",
            "all-networks",
            "proxy-settings-interface",
            "show-primary-interface-changed-notification",
            "network-framework",
            "use-default-policy-if-wifi-not-primary",
        ],
        ParseOnly,
        "legacy Apple-platform setting is accepted for older shared profiles but has no Linux runtime effect",
    ),
    spec(
        &[
            "wifi-assist",
            "all-hybrid",
            "allow-hotspot-access",
            "compatibility-mode",
            "auto-suspend",
            "include-all-networks",
            "include-local-networks",
            "include-apns",
            "include-cellular-services",
            "hide-vpn-icon",
        ],
        ParseOnly,
        "iOS Network Extension or cellular behavior has no Linux runtime equivalent",
    ),
    spec(
        &["set-system-socks-proxy"],
        ParseOnly,
        "parsed for the macOS host system-proxy settings; the Linux headless runtime does not manage system proxies",
    ),
    spec(
        &["subnet-exp-wifi-always-match"],
        ParseOnly,
        "macOS system-proxy or primary-Wi-Fi integration is not part of the Linux headless runtime",
    ),
    spec(
        &["debug-cpu-usage", "debug-memory-usage"],
        ParseOnly,
        "client support diagnostics are replaced by standard headless metrics and profiling tools",
    ),
];

pub(super) const RULE_SPECS: &[CapabilitySpec] = &[
    spec(
        &[
            "DOMAIN",
            "DOMAIN-SUFFIX",
            "DOMAIN-KEYWORD",
            "DOMAIN-WILDCARD",
            "DOMAIN-REGEX",
            "IP-CIDR",
            "IP-CIDR6",
            "SRC-IP",
            "SRC-PORT",
            "DEST-PORT",
            "PROTOCOL",
            "HOSTNAME-TYPE",
            "AND",
            "OR",
            "NOT",
            "FINAL",
        ],
        Active,
        "matched by the current ordered router",
    ),
    spec(
        &["SUB-RULE"],
        Active,
        "enters a [Sub Rule NAME] list when its single parenthesized condition matches; RULE-SET and DOMAIN-SET conditions, set items and temporary rules are rejected",
    ),
    spec(
        &["GEOSITE"],
        Active,
        "expands a category of the [General] geosite-url domain database into DOMAIN, DOMAIN-SUFFIX, DOMAIN-KEYWORD and DOMAIN-REGEX rules; @attribute filters are supported, negated categories, logical nesting, SUB-RULE conditions and temporary rules are rejected",
    ),
    spec(
        &["GEOIP", "IP-ASN"],
        Active,
        "matcher supports UNKNOWN for empty results from a loaded compatible MaxMind database; unresolved domains still follow DNS and no-resolve semantics",
    ),
    spec(
        &["USER-AGENT", "URL-REGEX"],
        Active,
        "full metadata is available for explicit HTTP and HTTP-engine requests, including MITM-decrypted HTTPS; other SOCKS, transparent TCP, and UDP flows have none",
    ),
    spec(
        &["SUBNET"],
        Active,
        "uses the current Linux interface snapshot plus optional injected Wi-Fi and cellular metadata; Windows reads the Wi-Fi SSID/BSSID subject to location permission",
    ),
    spec(
        &["CELLULAR-RADIO", "CELLULAR-CARRIER"],
        Active,
        "matches injected Linux cellular metadata and does not fabricate unavailable platform state",
    ),
    spec(
        &["SCRIPT"],
        Active,
        "evaluates the named JavaScript rule script; failure is treated as a non-match",
    ),
    spec(
        &["RULE-SET", "DOMAIN-SET"],
        Active,
        "inline, local and cached remote sets load through validated snapshots; provider inventory preserves actual reference types and nested or Host-only sources",
    ),
    spec(
        &["PROCESS-NAME", "PROCESS-PATH", "PROCESS-CGROUP"],
        Active,
        "same-host Linux, macOS and Windows TCP/UDP flows receive bounded best-effort process metadata; forwarded clients and PROCESS-CGROUP outside Linux stay unknown",
    ),
    spec(
        &["MAC-ADDRESS"],
        Active,
        "Linux transparent and macOS/Windows IPv4 managed TUN gateway traffic receives bounded same-L2 neighbor metadata; local, routed, and unavailable neighbors do not match",
    ),
    spec(
        &["DEVICE-NAME"],
        Active,
        "gateway traffic can match case-sensitive device-name globs after same-L2 MAC resolution and profile/API mapping; macOS/Windows managed TUN gateways support IPv4 only",
    ),
    spec(
        &["IN-PORT"],
        Active,
        "matches the local HTTP, SOCKS5, mixed, or LAN listener port",
    ),
];

pub(super) const GROUP_SPECS: &[CapabilitySpec] = &[
    spec(
        &["select"],
        Active,
        "selects the configured or first available member",
    ),
    spec(
        &["url-test", "url"],
        Active,
        "HTTP HEAD health selection and bounded persistent health state are implemented",
    ),
    spec(
        &["fallback"],
        Active,
        "ordered health fallback and bounded persistent health state are implemented",
    ),
    spec(
        &["load-balance"],
        Active,
        "uniform random selection among healthy members and bounded host persistence are implemented",
    ),
    spec(
        &["smart"],
        Active,
        "real-traffic scoring, site affinity, adaptive backup connectors, policy priority, fixed-schedule sparse probes, and bounded persistent runtime history are implemented; undisclosed upstream scoring internals are approximated",
    ),
    spec(
        &["subnet", "ssid"],
        Active,
        "ordered SSID/BSSID/router/type/carrier matching and temporary manual override are implemented",
    ),
];

pub(super) const PROXY_SPECS: &[CapabilitySpec] = &[
    spec(
        &["direct"],
        Active,
        "direct TCP and UDP forwarding are implemented",
    ),
    spec(
        &["reject", "reject-drop", "reject-no-drop", "reject-tinygif"],
        Active,
        "built-in REJECT alias preserves its response and drop semantics",
    ),
    spec(
        &["trojan"],
        Active,
        "TLS, TCP, UDP, WebSocket, chaining, and recovery paths are qualified",
    ),
    spec(
        &["anytls"],
        Active,
        "plain TLS, multiplexed TCP, UoT UDP, chaining and recovery are qualified; the opt-in CDN carrier is experimental with local wire tests only",
    ),
    spec(
        &["hysteria2"],
        Active,
        "QUIC TCP/UDP, authentication, chaining, recovery, and impaired-network paths are qualified",
    ),
    spec(
        &["tuic", "tuic-v5"],
        Active,
        "QUIC TCP/UDP, authentication, session reuse, chaining, recovery, hopping, impaired-network, and endurance paths are qualified",
    ),
    spec(
        &["vmess"],
        Active,
        "AEAD and legacy TCP/UDP, TLS, WebSocket, chaining, recovery, and impaired-network paths are qualified",
    ),
    spec(
        &["vless"],
        Partial,
        "TCP and per-destination UDP support plain TCP, TLS, WebSocket, HTTPUpgrade and chaining; REALITY uses authenticated TLS 1.3 and the selected Apple 26 or Chromium 155 ClientHello template; Vision, gRPC and XHTTP are rejected",
    ),
    spec(
        &["snell"],
        Active,
        "v1-v6 TCP, v3-v6 UDP, obfuscation, reuse, chaining, recovery, and impaired-network paths are qualified",
    ),
    spec(
        &["wireguard"],
        Active,
        "userspace TCP/UDP, DNS, fragmentation, chaining, endpoint migration, and recovery paths are qualified",
    ),
    spec(
        &["tailscale"],
        Active,
        "userspace TCP/UDP, MagicDNS, relay-only and exit-node routing, persistent identity, daemon and idle recovery, cleanup, and endurance paths are qualified",
    ),
    spec(
        &["h2-connect"],
        Active,
        "multiplexed TCP and CONNECT-UDP, authentication, chaining, recovery, backpressure, and endurance paths are qualified",
    ),
    spec(
        &["masque"],
        Active,
        "HTTP/3 CONNECT TCP/UDP, authentication, chaining, hopping, recovery, impaired-network, and endurance paths are qualified",
    ),
    spec(
        &["ssh"],
        Active,
        "multiplexed channels, password and key authentication, host pinning, chaining, idle lifecycle, recovery, and endurance paths are qualified",
    ),
    spec(
        &["http", "https", "socks5", "socks5-tls"],
        Active,
        "TCP, authentication, TLS, chaining, UDP relay, idle lifecycle, recovery, and endurance paths are qualified",
    ),
    spec(
        &["ss"],
        Active,
        "2017/2022 and legacy TCP/UDP, obfuscation, plugins, chaining, recovery, and endurance paths are qualified",
    ),
    spec(
        &["external"],
        Active,
        "supervised TCP/UDP, restart recovery, conflict rejection, process-group cleanup, and endurance paths are qualified",
    ),
    spec(
        &["trust-tunnel"],
        Active,
        "HTTP/2 and HTTP/3 authentication, capacity, direct and chained transports, restart recovery, and endurance paths are qualified",
    ),
];

pub(super) const PROXY_PARAMETER_SPECS: &[CapabilitySpec] = &[
    spec(
        &[
            "interface",
            "allow-other-interface",
            "dns-follow-interface",
            "ip-version",
            "tfo",
            "tos",
            "block-quic",
            "test-url",
            "test-timeout",
            "test-udp",
            "underlying-proxy",
            "server-cert-verify-name",
            "always-use-connect",
            "headers",
            "max-streams",
            "skip-common-name-verify",
            "password",
            "obfs-host",
            "obfs-uri",
            "plugin",
            "plugin-opts",
            "udp-port",
            "psk",
            "reuse",
            "mode",
            "user-key",
            "username",
            "ws",
            "ws-path",
            "ws-headers",
            "ws-http-upgrade",
            "tls",
            "reality-public-key",
            "reality-mldsa65-verify",
            "reality-short-id",
            "client-fingerprint",
            "h3",
            "client-random-auth-key",
            "client-random-prefix",
            "token",
            "port-hopping",
            "port-hopping-interval",
            "uuid",
            "download-bandwidth",
            "upload-bandwidth",
            "salamander-password",
            "gecko-password",
            "private-key",
            "idle-timeout",
            "server-fingerprint",
            "exec",
            "local-port",
            "addresses",
            "args",
        ],
        Active,
        "parameter is consumed by at least one supported proxy runtime path",
    ),
    spec(
        &[
            "ecn",
            "skip-cert-verify",
            "skip-server-cert-verify",
            "sni",
            "server-cert-fingerprint-sha256",
            "alpn",
            "client-cert",
            "shadow-tls-password",
            "shadow-tls-sni",
            "shadow-tls-version",
            "udp-relay",
            "encrypt-method",
            "obfs",
            "ech-config",
            "version",
            "vmess-aead",
            "encryption",
            "section-name",
        ],
        Partial,
        "parameter is consumed only for the documented proxy types or value subset",
    ),
    spec(
        &["no-error-alert", "hybrid"],
        ParseOnly,
        "parameter is accepted by the proxy schema but not consumed by the runtime",
    ),
];

pub(super) const GROUP_PARAMETER_SPECS: &[CapabilitySpec] = &[
    spec(
        &[
            "include-all-proxies",
            "include-other-group",
            "policy-regex-filter",
            "policy-path",
            "policy-path-regex-filter",
            "external-policy-modifier",
            "external-policy-name-prefix",
            "update-interval",
            "hidden",
            "category",
            "interval",
            "timeout",
            "evaluate-before-use",
            "underlying-proxy",
            "tolerance",
            "persistent",
            "default",
            "cellular",
            "policy-priority",
        ],
        Active,
        "parameter is consumed by the current proxy-group runtime",
    ),
    spec(
        &["no-alert", "icon-url", "url"],
        ParseOnly,
        "parameter is accepted by the proxy-group schema but not consumed by the runtime",
    ),
];

pub(super) const RULE_MODIFIER_SPECS: &[CapabilitySpec] = &[
    spec(
        &[
            "no-resolve",
            "extended-matching",
            "dns-failed",
            "pre-matching",
            // Processes working for an app are known on macOS and Linux, not Windows.
            "include-children",
        ],
        Active,
        "modifier is consumed by the ordered router for supported rule types",
    ),
    spec(
        &["requires-resolve"],
        Partial,
        "modifier is consumed with documented rule-context limitations",
    ),
    spec(
        &["force-remote-dns"],
        ParseOnly,
        "modifier is parsed but not consumed by the ordered router",
    ),
];

fn lookup_spec(specs: &[CapabilitySpec], name: &str) -> Option<Classification> {
    specs.iter().find_map(|spec| {
        spec.names
            .iter()
            .any(|candidate| candidate.eq_ignore_ascii_case(name))
            .then_some(classified(spec.status, spec.reason))
    })
}

pub(super) fn section_classification(name: &str, kind: SectionKind) -> Classification {
    lookup_spec(SECTION_SPECS, name).unwrap_or_else(|| {
        if kind == SectionKind::Unknown {
            parse_only("unknown section is preserved for diagnostics and ignored at runtime")
        } else {
            unsupported("section has no registered runtime capability")
        }
    })
}

pub(super) fn general_key_classification(name: &str) -> Classification {
    lookup_spec(GENERAL_SPECS, name).unwrap_or_else(|| {
        if lookup_general_key(name).is_some() {
            unsupported(MISSING_REGISTRY_ENTRY)
        } else {
            unsupported("unknown General key is ignored by the runtime")
        }
    })
}

pub(super) fn rule_classification(name: &str) -> Classification {
    lookup_spec(RULE_SPECS, name).unwrap_or_else(|| {
        if lookup_rule_type(name).is_some() {
            unsupported(MISSING_REGISTRY_ENTRY)
        } else {
            unsupported("unknown rule type is skipped by the runtime")
        }
    })
}

pub(super) fn group_classification(name: &str) -> Classification {
    lookup_spec(GROUP_SPECS, name).unwrap_or_else(|| {
        if lookup_group_type(name).is_some() {
            unsupported(MISSING_REGISTRY_ENTRY)
        } else {
            unsupported("unknown group type has no runtime selector")
        }
    })
}

pub(super) fn proxy_type_classification(name: &str) -> Classification {
    lookup_spec(PROXY_SPECS, name).unwrap_or_else(|| {
        if lookup_proxy_type(name).is_some() {
            unsupported(MISSING_REGISTRY_ENTRY)
        } else {
            unsupported("unknown proxy type has no runtime dialer")
        }
    })
}

pub(super) fn proxy_parameter_inventory_classification(name: &str) -> Classification {
    lookup_spec(PROXY_PARAMETER_SPECS, name).unwrap_or_else(|| unsupported(MISSING_REGISTRY_ENTRY))
}

pub(super) fn proxy_parameter_classification(
    proxy: &crate::profile::ParsedProxy,
    name: &str,
    value: &str,
) -> Classification {
    let proxy_type = proxy.type_name.to_ascii_lowercase();
    let proxy_type = proxy_type.as_str();
    let registered = proxy_parameter_inventory_classification(name);
    if registered.reason == MISSING_REGISTRY_ENTRY {
        return unsupported("unknown proxy parameter has no registered runtime semantics");
    }
    if registered.status == Unsupported {
        return registered;
    }

    if !proxy_parameter_allowed_for_type(proxy_type, name) {
        return unsupported("parameter is not valid for this proxy type");
    }

    let proxy_type_status = proxy_type_classification(proxy_type);
    if proxy_type_status.status == Unsupported {
        return unsupported(
            "parameter belongs to a proxy type without a registered runtime dialer",
        );
    }
    if proxy_type_status.status == ParseOnly {
        return parse_only("parameter is accepted, but its proxy type has no runtime dialer");
    }

    match name {
        "url" => parse_only(
            "legacy group url is ignored; use per-policy test-url or General proxy-test-url",
        ),
        "interface" if proxy_type == "wireguard" => unsupported(
            "userspace layer-3 policies do not bind their transport to a host interface",
        ),
        "interface" if proxy_type == "tailscale" => active(
            "routes control and DERP connections through the interface; peer traffic is relayed over DERP",
        ),
        "interface" => active("binds physical TCP and UDP sockets created by this policy leaf"),
        "allow-other-interface" | "dns-follow-interface"
            if !proxy_param_nonempty(proxy, "interface") =>
        {
            unsupported("parameter requires a non-empty interface setting")
        }
        "allow-other-interface" => {
            active("allows the default route only when the configured interface is unavailable")
        }
        "dns-follow-interface" => active(
            "binds proxy endpoint DNS queries, including configured encrypted DNS, to the policy interface",
        ),
        "ip-version" if proxy_param_nonempty(proxy, "underlying-proxy") => active(
            "accepted but intentionally inactive because the underlying policy owns endpoint resolution",
        ),
        "ip-version" => active(
            "controls address-family filtering and preferred-family connection racing for this policy",
        ),
        "tfo" => active(
            "enables client TCP Fast Open on physical TCP sockets created by this policy on Linux and macOS, while Windows connects with a regular handshake; the handshake can be deferred until I/O and still depends on OS and peer support",
        ),
        "tos" => {
            active("sets the IPv4 TOS or IPv6 traffic-class byte on physical TCP and UDP sockets")
        }
        "ecn"
            if matches!(
                proxy_type,
                "hysteria2" | "tuic" | "tuic-v5" | "masque" | "trust-tunnel"
            ) =>
        {
            active(
                "enables Quinn ECN validation with automatic path fallback, or removes ECN metadata when disabled",
            )
        }
        "ecn" if proxy_type == "wireguard" => partial(
            "preserves or clears tunneled IP ECN markings; the embedded TCP stack does not yet negotiate TCP ECN",
        ),
        "ecn" if proxy_type == "tailscale" => partial(
            "the isolated userspace daemon keeps ECN disabled; an explicit enable request emits a fallback diagnostic",
        ),
        "ecn" if cfg!(target_os = "macos") => active(
            "turns TCP ECN on or off for physical TCP sockets created by this policy; auto keeps the system setting",
        ),
        "ecn" => partial(
            "this platform only has a system-wide TCP ECN setting, so the per-policy value has no effect on TCP sockets",
        ),
        "block-quic" => active(
            "controls classified QUIC datagrams after this policy is resolved on transparent UDP paths",
        ),
        "test-udp" => match crate::runtime::general::UdpProbeTarget::parse(value) {
            Ok(_) => active("overrides the UDP DNS round-trip endpoint for this policy"),
            Err(_) => unsupported("UDP probe target must use hostname@IPv4 syntax"),
        },
        "no-error-alert" => {
            parse_only("client alert presentation is not part of the CLI/API product shape")
        }
        "hybrid" => parse_only(
            "iOS simultaneous Wi-Fi and cellular dialing has no Linux runtime equivalent",
        ),
        "test-url" => active(
            "configures an HTTP or HTTPS probe URL, including for WireGuard and Tailscale; origin TLS is verified independently and excluded from HTTP RTT",
        ),
        "test-timeout" => active("configures health probing for this proxy policy"),
        "section-name" if proxy_type == "wireguard" => {
            active("selects the [WireGuard name] section used by the userspace tunnel")
        }
        "section-name" if proxy_type == "tailscale" => {
            active("selects the [Tailscale name] section used by the isolated userspace daemon")
        }
        "exec" | "local-port" | "args" if proxy_type == "external" => {
            active("configures the policy-scoped external SOCKS5 process lifecycle")
        }
        "addresses" if proxy_type == "external" => {
            active("adds exact IPv4/IPv6 bypass routes to the Linux capture plan")
        }
        "underlying-proxy" if proxy_type == "external" => {
            unsupported("external processes always originate outside the recursive policy chain")
        }
        "underlying-proxy" if proxy_type == "direct" || value.trim().is_empty() => unsupported(
            "DIRECT cannot wrap an underlying policy and an empty chain target has no runtime meaning",
        ),
        "underlying-proxy"
            if matches!(proxy_type, "hysteria2" | "tuic" | "tuic-v5" | "masque")
                && proxy_param_nonempty(proxy, "port-hopping") =>
        {
            unsupported("Surge forbids combining QUIC port hopping with an underlying proxy")
        }
        "underlying-proxy" => active("builds the recursive TCP and datagram policy chain"),
        "skip-cert-verify" | "skip-server-cert-verify" | "server-cert-verify-name"
            if proxy_uses_tls_parameter(proxy, name)
                && proxy_param_nonempty(proxy, "server-cert-fingerprint-sha256") =>
        {
            partial(
                "certificate fingerprint pinning takes precedence, so this parameter does not affect certificate verification",
            )
        }
        "server-cert-fingerprint-sha256" if proxy_uses_tls_parameter(proxy, name) => active(
            "pins the leaf certificate SHA-256 fingerprint instead of performing standard X.509 name and chain validation",
        ),
        "skip-cert-verify"
        | "skip-server-cert-verify"
        | "sni"
        | "server-cert-fingerprint-sha256"
        | "server-cert-verify-name"
        | "alpn" => {
            if proxy_uses_tls_parameter(proxy, name) {
                active("parameter is consumed by this TLS-capable proxy dialer")
            } else {
                parse_only("parameter is accepted but this proxy type has no matching TLS wrapper")
            }
        }
        "client-cert" if value.trim().is_empty() => {
            unsupported("client-cert must name a PKCS#12 item from [Keystore]")
        }
        "client-cert" => {
            if proxy_uses_tls_parameter(proxy, name) {
                active("loads a PKCS#12 identity from [Keystore] for mutual TLS")
            } else {
                unsupported("client-cert is valid only for a TLS- or QUIC-capable proxy")
            }
        }
        "shadow-tls-password" | "shadow-tls-sni" | "shadow-tls-version" => {
            active("configures the ShadowTLS v2/v3 wrapper for this TCP proxy policy")
        }
        "username" => {
            if matches!(
                proxy_type,
                "http"
                    | "https"
                    | "h2-connect"
                    | "masque"
                    | "socks5"
                    | "socks5-tls"
                    | "vmess"
                    | "vless"
                    | "trust-tunnel"
                    | "tuic-v5"
                    | "ssh"
            ) {
                registered
            } else {
                parse_only("credential parameter is accepted but not read by this proxy dialer")
            }
        }
        "password" => {
            if matches!(
                proxy_type,
                "http"
                    | "https"
                    | "h2-connect"
                    | "masque"
                    | "socks5"
                    | "socks5-tls"
                    | "ss"
                    | "trojan"
                    | "anytls"
                    | "hysteria2"
                    | "trust-tunnel"
                    | "tuic-v5"
                    | "ssh"
            ) || (proxy_type == "tuic"
                && proxy_param_nonempty(proxy, "uuid")
                && !proxy_param_nonempty(proxy, "token"))
            {
                registered
            } else {
                parse_only("credential parameter is accepted but not read by this proxy dialer")
            }
        }
        "tls" if proxy_type == "anytls" => match proxy.validate_anytls_tls() {
            Ok(()) => active("AnyTLS always uses TLS"),
            Err(message) => unsupported(message),
        },
        "udp-relay" => {
            if proxy_type == "ss" && proxy_param_nonempty(proxy, "plugin") {
                unsupported("classic SIP003 plugins carry TCP only")
            } else if matches!(
                proxy_type,
                "socks5" | "socks5-tls" | "ss" | "external" | "h2-connect" | "anytls"
            ) || (proxy_type == "snell" && proxy_param(proxy, "version") != Some("6"))
            {
                active("flag enables this proxy dialer's datagram relay path")
            } else {
                parse_only(
                    "proxy datagram support is selected by the runtime capability, not this flag",
                )
            }
        }
        "encrypt-method" => encrypt_method_classification(proxy_type, value),
        "obfs" => obfs_classification(proxy, value),
        "ech-config" => partial("selects an ECHConfigList for experimental Snell v4 ECH-TLS"),
        "obfs-host" => {
            if proxy_has_active_obfs(proxy) {
                active("configures the host used by the selected obfuscation transport")
            } else {
                parse_only("obfs-host is not consumed without an active obfuscation transport")
            }
        }
        "obfs-uri" => {
            if proxy_has_http_obfs(proxy) || proxy_has_anytls_cdn(proxy) {
                active("configures the request path used by the HTTP or WebSocket carrier")
            } else {
                parse_only("obfs-uri is only consumed when obfs=http")
            }
        }
        "plugin" => {
            active("starts the configured SIP003 executable and tunnels Shadowsocks TCP through it")
        }
        "plugin-opts" => {
            if proxy_param_nonempty(proxy, "plugin") {
                active("passes the opaque option string through SS_PLUGIN_OPTIONS")
            } else {
                unsupported("plugin-opts has no effect without a SIP003 plugin executable")
            }
        }
        "ws-path" | "ws-headers" | "ws-http-upgrade" => {
            if proxy_param_truthy(proxy, "ws") {
                active("parameter configures the enabled WebSocket transport")
            } else {
                parse_only("WebSocket transport parameter is not consumed unless ws is enabled")
            }
        }
        "port-hopping" if proxy_param_nonempty(proxy, "underlying-proxy") => {
            unsupported("Surge forbids combining QUIC port hopping with an underlying proxy")
        }
        "port-hopping-interval"
            if proxy_param_nonempty(proxy, "port-hopping")
                && proxy_param_nonempty(proxy, "underlying-proxy") =>
        {
            unsupported(
                "the configured port-hopping schedule belongs to an invalid underlying-proxy combination",
            )
        }
        "port-hopping-interval" => {
            if proxy_param_nonempty(proxy, "port-hopping") {
                active("configures the enabled port-hopping schedule")
            } else {
                parse_only("port-hopping-interval is not consumed without port-hopping")
            }
        }
        "udp-port" => {
            if proxy_type == "snell"
                && proxy_param(proxy, "version")
                    .is_some_and(|version| matches!(version, "3" | "4" | "5" | "6"))
            {
                active("overrides the Snell UDP relay server port")
            } else if proxy_type == "ss" && proxy_param_truthy(proxy, "udp-relay") {
                active("overrides the enabled Shadowsocks UDP relay server port")
            } else if proxy_type == "snell" {
                unsupported("Snell versions 1 and 2 do not support UDP relay")
            } else {
                parse_only("udp-port is not consumed while UDP relay is disabled")
            }
        }
        "version" => {
            if proxy_type == "snell" && matches!(value.trim(), "1" | "2" | "3" | "4" | "5" | "6") {
                active("selects an implemented Snell wire version")
            } else {
                unsupported("requested Snell version has no compatible runtime wire implementation")
            }
        }
        "reality-public-key" | "reality-short-id" | "reality-mldsa65-verify"
            if proxy_type == "vless" =>
        {
            active("authenticates REALITY TLS; ordinary TLS certificate fallback is rejected")
        }
        "reality-public-key" | "reality-short-id" | "reality-mldsa65-verify" => {
            unsupported("REALITY authentication parameters require a VLESS policy")
        }
        "client-fingerprint" => {
            let quic = matches!(proxy_type, "hysteria2" | "tuic" | "tuic-v5" | "masque")
                || proxy_type == "trust-tunnel" && proxy_param_truthy(proxy, "h3");
            if crate::runtime::outbound::ClientFingerprint::parse(value).is_err() {
                unsupported("unknown ClientHello template; the policy fails to load")
            } else if quic {
                parse_only("QUIC handshakes keep the native ClientHello")
            } else if proxy_type == "vless" && proxy_param(proxy, "reality-public-key").is_some()
                || proxy_uses_tls_parameter(proxy, name)
            {
                active("shapes the TLS ClientHello with the selected browser template")
            } else if proxy_type == "snell"
                && proxy_obfs_mode(proxy).is_some_and(|mode| mode.eq_ignore_ascii_case("ech-tls"))
            {
                parse_only("Snell ECH-TLS keeps the native ClientHello that ECH encrypts")
            } else {
                parse_only("parameter is accepted but this proxy has no TLS handshake to shape")
            }
        }
        "encryption" => {
            if value.trim().eq_ignore_ascii_case("none") {
                active("keeps the plain VLESS request the dialer implements")
            } else {
                unsupported("VLESS Encryption is not implemented; only none is accepted")
            }
        }
        "vmess-aead" => match value.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" | "on" => active("selects the implemented VMess AEAD wire format"),
            "false" | "0" | "no" | "off" => {
                active("selects the implemented legacy VMess MD5/AES-CFB wire format")
            }
            _ => unsupported("VMess AEAD selection is not a recognized boolean"),
        },
        "h3" => match value.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" | "on" => {
                active("selects the implemented HTTP/3 TrustTunnel transport")
            }
            "false" | "0" | "no" | "off" => {
                active("keeps the default HTTP/2 TrustTunnel transport")
            }
            _ => unsupported("TrustTunnel HTTP/3 selection is not a recognized boolean"),
        },
        _ => registered,
    }
}

fn encrypt_method_classification(proxy_type: &str, value: &str) -> Classification {
    let value = value.trim().to_ascii_lowercase();
    let supported = match proxy_type {
        "ss" => matches!(
            value.as_str(),
            "aes-128-gcm"
                | "aes-192-gcm"
                | "aes-256-gcm"
                | "chacha20-ietf-poly1305"
                | "chacha20-poly1305"
                | "xchacha20-ietf-poly1305"
                | "xchacha20-poly1305"
                | "2022-blake3-aes-128-gcm"
                | "2022-blake3-aes-256-gcm"
                | "2022-blake3-chacha20-poly1305"
                | "rc4"
                | "rc4-md5"
                | "aes-128-cfb"
                | "aes-192-cfb"
                | "aes-256-cfb"
                | "aes-128-ctr"
                | "aes-192-ctr"
                | "aes-256-ctr"
                | "salsa20"
                | "chacha20"
                | "chacha20-ietf"
                | "none"
        ),
        "vmess" => matches!(
            value.as_str(),
            "auto" | "aes-128-gcm" | "chacha20-poly1305" | "chacha20-ietf-poly1305" | "chacha20"
        ),
        _ => false,
    };
    if supported {
        active("selects a cipher implemented by this proxy dialer")
    } else {
        unsupported("requested cipher is not implemented by this proxy dialer")
    }
}

fn obfs_classification(proxy: &crate::profile::ParsedProxy, value: &str) -> Classification {
    let proxy_type = proxy.type_name.to_ascii_lowercase();
    let value = value.trim().to_ascii_lowercase();
    if proxy_type == "anytls" && value == "wss-tls" {
        return active(
            "opt-in CDN extension: verified outer TLS, WebSocket and inner TLS before AnyTLS",
        );
    }
    if proxy_type == "snell" && value == "ech-tls" {
        return partial(
            "v4 ECH-TLS is implemented; stock TLS exposes the application ALPN in the outer hello",
        );
    }
    let snell_legacy_tls = proxy_type == "snell"
        && value == "tls"
        && proxy_param(proxy, "version").is_some_and(|version| matches!(version, "1" | "2" | "3"));
    if (proxy_type == "ss" && matches!(value.as_str(), "http" | "tls"))
        || (proxy_type == "snell" && value == "http")
        || snell_legacy_tls
    {
        active("selects an obfuscation mode implemented by this proxy dialer")
    } else {
        unsupported("requested obfuscation mode is not implemented by this proxy dialer")
    }
}

fn proxy_parameter_allowed_for_type(proxy_type: &str, name: &str) -> bool {
    if COMMON_PROXY_PARAMS
        .iter()
        .any(|parameter| parameter.eq_ignore_ascii_case(name))
        || matches!(name, "username" | "password")
    {
        return true;
    }
    lookup_proxy_type(proxy_type).is_some_and(|schema| {
        schema
            .required_params
            .iter()
            .chain(schema.optional_params.iter())
            .any(|parameter| parameter.eq_ignore_ascii_case(name))
    })
}

fn proxy_uses_tls_parameter(proxy: &crate::profile::ParsedProxy, name: &str) -> bool {
    let proxy_type = proxy.type_name.to_ascii_lowercase();
    let proxy_type = proxy_type.as_str();
    if proxy_type == "snell" {
        return proxy_obfs_mode(proxy).is_some_and(|value| value.eq_ignore_ascii_case("ech-tls"))
            && matches!(
                name,
                "skip-cert-verify" | "skip-server-cert-verify" | "server-cert-fingerprint-sha256"
            );
    }
    if name == "skip-server-cert-verify" && proxy_type == "socks5-tls" {
        return false;
    }
    if matches!(proxy_type, "vmess" | "vless") {
        return name == "sni"
            || proxy_param(proxy, "sni").is_some()
            || proxy_param_truthy(proxy, "tls");
    }
    matches!(
        proxy_type,
        "https"
            | "h2-connect"
            | "masque"
            | "socks5-tls"
            | "trojan"
            | "vmess"
            | "anytls"
            | "hysteria2"
            | "tuic"
            | "tuic-v5"
            | "trust-tunnel"
    )
}

fn proxy_param<'a>(proxy: &'a crate::profile::ParsedProxy, name: &str) -> Option<&'a str> {
    proxy
        .params
        .iter()
        .find(|(parameter, _)| parameter.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

fn proxy_param_truthy(proxy: &crate::profile::ParsedProxy, name: &str) -> bool {
    proxy_param(proxy, name).is_some_and(|value| {
        matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "true" | "1" | "yes" | "on"
        )
    })
}

fn proxy_param_nonempty(proxy: &crate::profile::ParsedProxy, name: &str) -> bool {
    proxy_param(proxy, name).is_some_and(|value| !value.trim().is_empty())
}

pub(super) fn proxy_obfs_mode(proxy: &crate::profile::ParsedProxy) -> Option<&str> {
    proxy_param(proxy, "obfs")
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

fn proxy_has_active_obfs(proxy: &crate::profile::ParsedProxy) -> bool {
    if proxy_has_anytls_cdn(proxy) {
        return true;
    }
    let proxy_type = proxy.type_name.to_ascii_lowercase();
    proxy_obfs_mode(proxy).is_some_and(|mode| {
        (proxy_type == "ss" && matches!(mode.to_ascii_lowercase().as_str(), "http" | "tls"))
            || (proxy_type == "snell"
                && matches!(mode.to_ascii_lowercase().as_str(), "http" | "ech-tls"))
    })
}

fn proxy_has_anytls_cdn(proxy: &crate::profile::ParsedProxy) -> bool {
    proxy.type_name.eq_ignore_ascii_case("anytls")
        && proxy_obfs_mode(proxy).is_some_and(|mode| mode.eq_ignore_ascii_case("wss-tls"))
}

fn proxy_has_http_obfs(proxy: &crate::profile::ParsedProxy) -> bool {
    matches!(
        proxy.type_name.to_ascii_lowercase().as_str(),
        "ss" | "snell"
    ) && proxy_obfs_mode(proxy).is_some_and(|mode| mode.eq_ignore_ascii_case("http"))
}

pub(super) fn group_parameter_inventory_classification(name: &str) -> Classification {
    lookup_spec(GROUP_PARAMETER_SPECS, name).unwrap_or_else(|| unsupported(MISSING_REGISTRY_ENTRY))
}

pub(super) fn group_parameter_classification(
    group: &crate::profile::ParsedGroup,
    name: &str,
    value: &str,
) -> Classification {
    let group_type = group.type_name.to_ascii_lowercase();
    let group_type = group_type.as_str();
    let parameter = name.to_ascii_lowercase();
    if matches!(group_type, "subnet" | "ssid")
        && !matches!(
            parameter.as_str(),
            "default" | "cellular" | "hidden" | "category" | "icon-url"
        )
    {
        return active(
            "network condition is evaluated in declaration order against the current network snapshot",
        );
    }
    if name.contains(':') {
        return parse_only(
            "network condition mapping is preserved but advanced group selection is not implemented",
        );
    }

    let registered = group_parameter_inventory_classification(name);
    if registered.reason == MISSING_REGISTRY_ENTRY {
        return unsupported("unknown proxy-group parameter has no registered runtime semantics");
    }
    if !group_parameter_allowed_for_type(group_type, name) {
        return unsupported("parameter is not valid for this proxy-group type");
    }
    if group_classification(group_type).status == Unsupported {
        return unsupported("parameter belongs to an unknown proxy-group type");
    }

    match name {
        "no-alert" | "icon-url" => parse_only(
            "client notification and icon presentation are not part of the CLI/API product shape",
        ),
        "url" => parse_only(
            "legacy group-level test URL is preserved; current probes use per-policy or General test URLs",
        ),
        "underlying-proxy" if value.trim().is_empty() => {
            unsupported("empty underlying-proxy cannot identify an underlying policy")
        }
        "underlying-proxy" => active(
            "applies the underlying policy to concrete proxy members selected through this group",
        ),
        "evaluate-before-use" if matches!(group_type, "url-test" | "url" | "smart") => {
            active("controls synchronous first-use probing for this automatic group")
        }
        "evaluate-before-use" => parse_only(
            "parameter is conditionally inapplicable because this group type has no first-use probe semantics",
        ),
        "interval"
            if matches!(group_type, "fallback" | "load-balance")
                && group_param_truthy(group, "evaluate-before-use") =>
        {
            parse_only(
                "parameter combination is conditionally inactive because this group has no synchronous first-use probe path",
            )
        }
        "interval" if group_type == "smart" => parse_only(
            "parameter is not part of Smart scheduling; Smart groups use a fixed five-minute schedule",
        ),
        "interval" if matches!(group_type, "url-test" | "url" | "fallback" | "load-balance") => {
            active("configures this automatic group's background or first-use probe interval")
        }
        "interval" => parse_only(
            "parameter is conditionally inapplicable because this group type does not schedule probes",
        ),
        "policy-path" if value.trim().is_empty() => {
            unsupported("empty policy-path cannot load a provider")
        }
        "policy-path" if looks_like_url(value) => partial(
            "remote provider loading is cache-first; asynchronous refresh publishes validated cache generations and preserves last-good data on failure",
        ),
        "policy-path" => active("local provider file is loaded when the policy table is built"),
        "policy-regex-filter" => {
            if group_param_truthy(group, "include-all-proxies")
                || group_has_policy_path(group)
                || group_has_include_other_group(group)
            {
                registered
            } else {
                parse_only(
                    "filter is conditionally inactive without include-all-proxies, include-other-group, or policy-path",
                )
            }
        }
        "policy-path-regex-filter" if group_param(group, "policy-regex-filter").is_some() => {
            parse_only("parameter is conditionally shadowed by policy-regex-filter")
        }
        "policy-path-regex-filter" => provider_parameter_classification(
            group,
            Active,
            "provider filter uses NSRegularExpression-compatible matching",
        ),
        "external-policy-modifier" | "external-policy-name-prefix" => {
            provider_parameter_classification(
                group,
                Active,
                "parameter transforms entries imported from policy-path",
            )
        }
        "update-interval" => {
            if group_remote_policy_path(group) {
                active("configures remote policy-path cache freshness and refresh scheduling")
            } else {
                parse_only("parameter is conditionally inactive without a remote policy-path")
            }
        }
        "include-other-group" if value.trim().trim_matches('"').trim().is_empty() => {
            parse_only("empty include-other-group is accepted but imports no members")
        }
        _ => registered,
    }
}

fn group_parameter_allowed_for_type(group_type: &str, name: &str) -> bool {
    if COMMON_GROUP_PARAMS
        .iter()
        .any(|parameter| parameter.eq_ignore_ascii_case(name))
    {
        return true;
    }
    lookup_group_type(group_type).is_some_and(|schema| {
        schema
            .params
            .iter()
            .any(|parameter| parameter.eq_ignore_ascii_case(name))
    })
}

fn group_param<'a>(group: &'a crate::profile::ParsedGroup, name: &str) -> Option<&'a str> {
    group
        .params
        .iter()
        .find(|(parameter, _)| parameter.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

fn group_param_truthy(group: &crate::profile::ParsedGroup, name: &str) -> bool {
    group_param(group, name).is_some_and(|value| {
        matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "true" | "1" | "yes" | "on"
        )
    })
}

fn group_has_policy_path(group: &crate::profile::ParsedGroup) -> bool {
    group_param(group, "policy-path").is_some_and(|value| !value.trim().is_empty())
}

fn group_has_include_other_group(group: &crate::profile::ParsedGroup) -> bool {
    group_param(group, "include-other-group").is_some_and(|value| {
        value
            .trim()
            .trim_matches('"')
            .split(',')
            .any(|name| !name.trim().trim_matches('"').trim().is_empty())
    })
}

fn group_remote_policy_path(group: &crate::profile::ParsedGroup) -> bool {
    group_param(group, "policy-path").is_some_and(looks_like_url)
}

fn provider_parameter_classification(
    group: &crate::profile::ParsedGroup,
    active_status: CapabilityStatus,
    active_reason: &'static str,
) -> Classification {
    if group_has_policy_path(group) {
        classified(active_status, active_reason)
    } else {
        parse_only("provider parameter is conditionally inactive without policy-path")
    }
}

pub(super) fn rule_modifier_inventory_classification(name: &str) -> Classification {
    lookup_spec(RULE_MODIFIER_SPECS, name).unwrap_or_else(|| unsupported(MISSING_REGISTRY_ENTRY))
}

pub(super) fn rule_modifier_classification(rule_type: &str, name: &str) -> Classification {
    let registered = rule_modifier_inventory_classification(name);
    if registered.reason == MISSING_REGISTRY_ENTRY {
        return unsupported("unknown rule modifier has no registered runtime semantics");
    }
    match name {
        "no-resolve" | "extended-matching" if matches!(rule_type, "DOMAIN-SET" | "RULE-SET") => {
            partial(
                "modifier is propagated to expanded set entries and only affects compatible child rules",
            )
        }
        "no-resolve" if matches!(rule_type, "IP-CIDR" | "IP-CIDR6" | "GEOIP" | "IP-ASN") => {
            registered
        }
        "extended-matching"
            if matches!(
                rule_type,
                "DOMAIN"
                    | "DOMAIN-SUFFIX"
                    | "DOMAIN-KEYWORD"
                    | "DOMAIN-WILDCARD"
                    | "DOMAIN-REGEX"
                    | "GEOSITE"
                    | "URL-REGEX"
            ) =>
        {
            registered
        }
        "dns-failed" if rule_type == "FINAL" => registered,
        "include-children" if rule_type == "PROCESS-NAME" => registered,
        "pre-matching"
            if matches!(
                rule_type,
                "DOMAIN"
                    | "DOMAIN-SUFFIX"
                    | "DOMAIN-KEYWORD"
                    | "DOMAIN-WILDCARD"
                    | "DOMAIN-REGEX"
                    | "GEOSITE"
                    | "IP-CIDR"
                    | "IP-CIDR6"
                    | "GEOIP"
                    | "IP-ASN"
                    | "SRC-IP"
                    | "SRC-PORT"
                    | "DEST-PORT"
                    | "SUBNET"
                    | "RULE-SET"
                    | "DOMAIN-SET"
                    | "AND"
                    | "OR"
                    | "NOT"
            ) =>
        {
            registered
        }
        "force-remote-dns" => parse_only(
            "legacy fake-IP routing modifier is preserved but is not a current compatibility target",
        ),
        _ => parse_only(
            "modifier is accepted on this rule line but has no runtime effect in this context",
        ),
    }
}
