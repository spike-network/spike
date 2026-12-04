use super::*;

pub(super) fn section_classification(name: &str, kind: SectionKind) -> Classification {
    match name.to_ascii_lowercase().as_str() {
        "general" => classified(
            CapabilityStatus::Partial,
            "only the documented runtime key subset affects execution",
        ),
        "proxy" => classified(
            CapabilityStatus::Partial,
            "runtime support depends on each proxy type and its parameters",
        ),
        "proxy group" => classified(
            CapabilityStatus::Partial,
            "core group types run while advanced groups and parameters degrade",
        ),
        "rule" => classified(
            CapabilityStatus::Partial,
            "rule behavior depends on metadata available from the current inbound",
        ),
        "host" => classified(
            CapabilityStatus::Active,
            "ordered static/server mappings and domain-only RULE-SET or DOMAIN-SET bindings are implemented; set bindings support addresses, aliases (including `target, server:dns`) or resolvers, not scripts; with scripting enabled, ordinary/wildcard DNS script actions share bounded singleflight dispatch for cold queries and cache refreshes",
        ),
        "device" => classified(
            CapabilityStatus::Active,
            "static MAC-keyed gateway device names are active on Linux transparent traffic and macOS/Windows IPv4 managed TUN gateways; persistent overrides are available through the Control API",
        ),
        "ruleset" => classified(
            CapabilityStatus::Active,
            "inline rulesets are expanded when referenced by a rule; wildcard detached includes import named sections with physical origins and reject duplicate names",
        ),
        "script" => classified(
            CapabilityStatus::Active,
            "JavaScript runs in a bounded QuickJS-NG sandbox with network-changed, engine-started, profile-reloaded and notification events; file-backed scripts support individual, batch and scheduled resource refreshes; notification handlers cannot post notifications; $httpAPI invokes the in-process Surge-compatible control surface without network credentials; the Apple-only engine choice is parsed and a single engine runs on every platform",
        ),
        "module" => classified(
            CapabilityStatus::Partial,
            "local and catalog-enabled .sgmodule overlays are applied before validation; MTProto and parse-only Snell Server replace their entire sections, without inheriting earlier keys; IP Rewrite lines are prepended in module declaration order; declared case-sensitive parameters support name:default with triple-brace placeholders and legacy query-string defaults with percent placeholders; undeclared placeholders remain literal; the Control API exposes arguments-desc and supports installed module management, source-scoped local enable states and persistent parameters, and transactional local source imports and edits; runtime loads skip modules whose #!system lists only other platforms; requirement metadata is retained without evaluation",
        ),
        "mtproto" => classified(
            CapabilityStatus::Active,
            "Telegram MTProxy inbound: secret auth, DC map, PROTOCOL,MTProto, AES-CTR relay",
        ),
        "port forwarding" => classified(
            CapabilityStatus::Active,
            "raw TCP listeners forward through a fixed policy or normal rule matching",
        ),
        "keystore" => classified(
            CapabilityStatus::Active,
            "PKCS#12 entries provide TLS client certificates and the MITM signing CA, OpenSSH keys authenticate SSH policies, and WireGuard private keys back private-key-keystore-name",
        ),
        "wireguard" => classified(
            CapabilityStatus::Active,
            "WireGuard sections configure the userspace TCP/UDP policy runtime, with the private key inline or from a wireguard-private-key Keystore item; wildcard detached includes import named sections with physical origins and reject duplicate names",
        ),
        "tailscale" => classified(
            CapabilityStatus::Active,
            "Tailscale sections configure an isolated official userspace daemon for TCP/UDP policies; wildcard detached includes import named sections with physical origins and reject duplicate names",
        ),
        "mitm" => classified(
            CapabilityStatus::Active,
            "decrypts matching HTTP CONNECT, SOCKS CONNECT, and peeked transparent TCP hostnames; HTTP/1.1 and optional HTTP/2 MITM apply URL/Header/Body Rewrite and Map Local and route each decrypted request by URL and User-Agent; auto-quic-block drops matching dest-host or QUIC Initial SNI",
        ),
        "url rewrite" => classified(
            CapabilityStatus::Active,
            "rewrites, redirects, or rejects HTTP-engine URLs, including MITM-decrypted HTTPS",
        ),
        "ip rewrite" => classified(
            CapabilityStatus::Active,
            "ordered IPv4/IPv6 reflect, reject and drop actions run at TUN ingress before flow creation; only destinations routed into TUN are affected, not explicit proxy or TPROXY traffic; process-local action counters survive reload but reset on engine restart",
        ),
        "header rewrite" => classified(
            CapabilityStatus::Active,
            "adds, deletes, or replaces HTTP request and response headers on the HTTP engine path",
        ),
        "body rewrite" => classified(
            CapabilityStatus::Active,
            "regex and jq request/response rewrites apply on the HTTP engine path with 32 MiB request and 10 MiB response bounds",
        ),
        "map local" => classified(
            CapabilityStatus::Active,
            "returns text, tiny-gif, base64, local file, or cached remote file responses on the HTTP engine path; remote files refresh by update-interval",
        ),
        "panel" => classified(
            CapabilityStatus::Partial,
            "static content and on-demand generic script results are available through the native Control API and embedded commands; refresh intervals are checked on request, with cached content retained on failure; the macOS host supplies a Panels submenu, while headless clients render their own presentation",
        ),
        "ssid setting" => classified(
            CapabilityStatus::Active,
            "ordered per-network DNS and TFO overrides apply at startup, reload, Core network events and identity updates; TFO covers policy TCP and owned DNS TCP/DoT/direct DoH, UDP truncation retries and bound/captured connector bootstrap views, but not all unowned bootstrap paths; status reports requested values, not negotiated TFO; Mac Wi-Fi identifiers require OS authorization; the Mac host suspends and restores system proxy/capture without stopping explicit listeners, preserving user preferences; cellular-fallback applies only on iOS",
        ),
        "replica" => classified(
            CapabilityStatus::ParseOnly,
            "legacy HTTP capture configuration is preserved but is not a current compatibility target",
        ),
        "ponte" => classified(
            CapabilityStatus::ParseOnly,
            "the app- and iCloud-managed device mesh is outside the CLI/API product shape",
        ),
        "testing" => classified(
            CapabilityStatus::Active,
            "bounded download/upload throughput tasks are available through the CLI and Control API",
        ),
        "dhcp" => classified(
            CapabilityStatus::ParseOnly,
            "the desktop gateway DHCP service is delegated to Linux service infrastructure",
        ),
        "snell server" => classified(
            CapabilityStatus::ParseOnly,
            "the built-in inbound Snell server is not implemented in the current runtime scope",
        ),
        _ if kind == SectionKind::Unknown => classified(
            CapabilityStatus::ParseOnly,
            "unknown section is preserved for diagnostics and ignored at runtime",
        ),
        _ => classified(
            CapabilityStatus::Unsupported,
            "section has no registered runtime capability",
        ),
    }
}

pub(super) fn general_key_classification(name: &str) -> Classification {
    match name.to_ascii_lowercase().as_str() {
        "interface" | "socks-interface" => classified(
            CapabilityStatus::Active,
            "sets the IP literal for the corresponding legacy HTTP or SOCKS proxy port; startup host overrides still apply",
        ),
        "http-listen" => classified(
            CapabilityStatus::Active,
            "configures HTTP IP listeners with optional per-listener Basic credentials; explicit shared proxy authentication takes precedence",
        ),
        "socks5-listen" => classified(
            CapabilityStatus::Active,
            "configures a protocol-specific comma-separated IP listener list; per-listener credentials are unsupported, use shared proxy authentication",
        ),
        "mixed-port" | "port" | "http-port" | "http-listen-port" | "socks-port" | "socks5-port"
        | "socks-listen-port" => classified(
            CapabilityStatus::Active,
            "configures an explicit proxy listener at process start",
        ),
        "loglevel" => classified(
            CapabilityStatus::Active,
            "sets the logging filter when the process starts",
        ),
        "log-file-size-limit" => classified(
            CapabilityStatus::Active,
            "caps the runtime log file in MB for every log level; applied at start and on reload",
        ),
        "ipv6" => classified(
            CapabilityStatus::Active,
            "controls IPv6 use in DNS and outbound connection resolution",
        ),
        "ipv6-vif" => classified(
            CapabilityStatus::Active,
            "configures Linux TUN IPv6 addressing and TPROXY IPv6 listeners plus TCP/UDP/DNS, fake IPs, fragments, ICMPv6, family-scoped policy routing, and fail-closed forwarded-client admission in disabled/off, auto, or always mode; the macOS traditional TUN plan uses the same mode for its IPv6 address and routes; privileged three-namespace tests cover forwarded IPv4 and IPv6 clients",
        ),
        "dns-server" => classified(
            CapabilityStatus::Active,
            "configures plain UDP endpoints or persistent tcp:// DNS upstreams for destinations and snapshot-bound proxy endpoints, following ordered Host overrides",
        ),
        "encrypted-dns-server" | "doh-server" => classified(
            CapabilityStatus::Active,
            "configures TCP DNS, DoH, DoH3, DoT, or DoQ upstreams for destinations and snapshot-bound proxy endpoints without a Host override",
        ),
        "encrypted-dns-skip-cert-verification" | "doh-skip-cert-verification" => classified(
            CapabilityStatus::Active,
            "controls certificate verification for encrypted DNS",
        ),
        "encrypted-dns-follow-outbound-mode" | "doh-follow-outbound-mode" => classified(
            CapabilityStatus::Active,
            "routes TCP DNS, DoH, DoH3, DoT, and DoQ endpoint connections through ordered rules and policies",
        ),
        "always-real-ip" => classified(
            CapabilityStatus::Active,
            "excludes matching domains from fake-IP allocation",
        ),
        "allow-dns-svcb" => classified(
            CapabilityStatus::Active,
            "permits SVCB/HTTPS type 65 relay; the default DNS responder returns NOTIMP",
        ),
        "skip-proxy" => classified(
            CapabilityStatus::Active,
            "bypasses ordered policy rules with DIRECT; run --disable-skip-proxy disables the bypass",
        ),
        "exclude-simple-hostnames" => classified(
            CapabilityStatus::Active,
            "the macOS and Windows hosts apply the active profile value to the system proxy; defaults to false; Linux has no desktop system-proxy integration and policy routing is unchanged",
        ),
        "proxy-test-url" | "internet-test-url" | "test-timeout" => classified(
            CapabilityStatus::Active,
            "configures proxy-group health probes",
        ),
        "proxy-test-udp" => classified(
            CapabilityStatus::Active,
            "configures policy UDP relay health checks using a DNS round-trip",
        ),
        "http-api" | "external-controller-access" | "http-api-web-dashboard" => classified(
            CapabilityStatus::Active,
            "configures the opt-in control API at process start, including native and compatible active-database GeoIP lookups",
        ),
        "proxy-restricted-to-lan" => classified(
            CapabilityStatus::Active,
            "restricts explicit proxy clients to loopback and private networks",
        ),
        "show-error-page" | "show-error-page-for-reject" => classified(
            CapabilityStatus::Active,
            "controls explicit HTTP proxy error bodies",
        ),
        "geoip-maxmind-url" | "asn-maxmind-url" | "disable-geoip-db-auto-update" => classified(
            CapabilityStatus::Active,
            "configures MaxMind database loading, provider inventory, explicit updates and weekly automatic refresh",
        ),
        "allow-wifi-access"
        | "wifi-access-http-port"
        | "wifi-access-socks5-port"
        | "wifi-access-http-auth" => classified(
            CapabilityStatus::Active,
            "configures extra LAN-facing explicit proxy listeners",
        ),
        "read-etc-hosts" => classified(
            CapabilityStatus::Active,
            "consults the operating system hosts file during resolution",
        ),
        "use-local-host-item-for-proxy" => classified(
            CapabilityStatus::Active,
            "encodes a randomly selected direct [Host] IP mapping as the final proxy target while preserving the original hostname for routing",
        ),
        "dns-failed-server" => classified(
            CapabilityStatus::Active,
            "tries configured plain UDP/TCP fallback endpoints only after the normal resolver chain fails, while dedicated encrypted DNS remains fail closed",
        ),
        "hijack-dns" => classified(
            CapabilityStatus::Active,
            "serves bounded UDP/TCP DNS and intercepts matching IPv4/IPv6 TUN and TPROXY destinations; Fake-IP leases share one allocator across live generations, and flushed addresses remain reserved until lease expiry",
        ),
        "http-api-tls" => classified(
            CapabilityStatus::Active,
            "serves the TCP control API over TLS with an address certificate signed by the configured [MITM] CA",
        ),
        "gateway-restricted-to-lan" => classified(
            CapabilityStatus::Active,
            "defaults transparent gateway interfaces to LAN source CIDRs; explicit proxy listeners use proxy-restricted-to-lan instead",
        ),
        "full-header-mode" => classified(
            CapabilityStatus::Active,
            "legacy key that preserves hop-by-hop headers on plain absolute-form HTTP only",
        ),
        "always-raw-tcp-hosts" | "always-raw-tcp-keywords" => classified(
            CapabilityStatus::Active,
            "skips MITM and the HTTP engine on matching hosts, including SOCKS and transparent peek",
        ),
        "force-http-engine-hosts" => classified(
            CapabilityStatus::Active,
            "forces matching cleartext TCP through the HTTP engine on explicit HTTP, SOCKS, and transparent peek; never decrypts TLS",
        ),
        "http-rewrite-enabled" => classified(
            CapabilityStatus::Active,
            "enables or disables URL, header, body, and Map Local processing without changing MITM decryption",
        ),
        "bypass-tun" | "tun-excluded-routes" | "tun-included-routes" => classified(
            CapabilityStatus::Partial,
            "applies to opt-in IPv4/IPv6 policy routes under --tun-auto-route and to manual/managed TPROXY nftables plans, both with effective-UID loop exclusion",
        ),
        "udp-policy-not-supported-behaviour" => classified(
            CapabilityStatus::Active,
            "uses REJECT (the safe default) or DIRECT when SOCKS5, TUN, TPROXY, DNS follow-outbound, or a recursive datagram chain resolves to a policy without UDP relay",
        ),
        "udp-priority" => classified(
            CapabilityStatus::Active,
            "uses a bounded 8:1 UDP/TCP scheduler on the shared Linux TUN egress writer",
        ),
        "block-quic" => classified(
            CapabilityStatus::Active,
            "drops classified QUIC datagrams on transparent TUN and TPROXY paths according to the global and resolved leaf policy modes",
        ),
        "icmp-forwarding" => classified(
            CapabilityStatus::Active,
            "forwards IPv4 and IPv6 echo requests captured by Linux or macOS TUN through family-specific direct ping sockets; ICMP does not traverse proxy policies",
        ),
        "replica" => classified(
            CapabilityStatus::ParseOnly,
            "legacy HTTP capture configuration is preserved but is not a current compatibility target",
        ),
        "bypass-system"
        | "all-networks"
        | "proxy-settings-interface"
        | "show-primary-interface-changed-notification"
        | "network-framework"
        | "use-default-policy-if-wifi-not-primary" => classified(
            CapabilityStatus::ParseOnly,
            "legacy Apple-platform setting is accepted for older shared profiles but has no Linux runtime effect",
        ),
        "wifi-assist"
        | "all-hybrid"
        | "allow-hotspot-access"
        | "compatibility-mode"
        | "auto-suspend"
        | "include-all-networks"
        | "include-local-networks"
        | "include-apns"
        | "include-cellular-services"
        | "hide-vpn-icon" => classified(
            CapabilityStatus::ParseOnly,
            "iOS Network Extension or cellular behavior has no Linux runtime equivalent",
        ),
        "set-system-socks-proxy" => classified(
            CapabilityStatus::ParseOnly,
            "parsed for the macOS host system-proxy settings; the Linux headless runtime does not manage system proxies",
        ),
        "subnet-exp-wifi-always-match" => classified(
            CapabilityStatus::ParseOnly,
            "macOS system-proxy or primary-Wi-Fi integration is not part of the Linux headless runtime",
        ),
        "debug-cpu-usage" | "debug-memory-usage" => classified(
            CapabilityStatus::ParseOnly,
            "client support diagnostics are replaced by standard headless metrics and profiling tools",
        ),
        _ if lookup_general_key(name).is_some() => {
            classified(CapabilityStatus::Unsupported, MISSING_REGISTRY_ENTRY)
        }
        _ => classified(
            CapabilityStatus::Unsupported,
            "unknown General key is ignored by the runtime",
        ),
    }
}

pub(super) fn rule_classification(name: &str) -> Classification {
    match name.to_ascii_uppercase().as_str() {
        "DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-KEYWORD" | "DOMAIN-WILDCARD" | "IP-CIDR"
        | "IP-CIDR6" | "SRC-IP" | "SRC-PORT" | "DEST-PORT" | "PROTOCOL" | "HOSTNAME-TYPE"
        | "AND" | "OR" | "NOT" | "FINAL" => classified(
            CapabilityStatus::Active,
            "matched by the current ordered router",
        ),
        "GEOIP" | "IP-ASN" => classified(
            CapabilityStatus::Active,
            "matcher supports UNKNOWN for empty results from a loaded compatible MaxMind database; unresolved domains still follow DNS and no-resolve semantics",
        ),
        "USER-AGENT" | "URL-REGEX" => classified(
            CapabilityStatus::Active,
            "full metadata is available for explicit HTTP and HTTP-engine requests, including MITM-decrypted HTTPS; other SOCKS, transparent TCP, and UDP flows have none",
        ),
        "SUBNET" => classified(
            CapabilityStatus::Active,
            "uses the current Linux interface snapshot plus optional injected Wi-Fi and cellular metadata; Windows reads the Wi-Fi SSID/BSSID subject to location permission",
        ),
        "CELLULAR-RADIO" | "CELLULAR-CARRIER" => classified(
            CapabilityStatus::Active,
            "matches injected Linux cellular metadata and does not fabricate unavailable platform state",
        ),
        "SCRIPT" => classified(
            CapabilityStatus::Active,
            "evaluates the named JavaScript rule script; failure is treated as a non-match",
        ),
        "RULE-SET" | "DOMAIN-SET" => classified(
            CapabilityStatus::Active,
            "inline, local and cached remote sets load through validated snapshots; provider inventory preserves actual reference types and nested or Host-only sources",
        ),
        "PROCESS-NAME" | "PROCESS-PATH" | "PROCESS-CGROUP" => classified(
            CapabilityStatus::Active,
            "same-host Linux, macOS and Windows TCP/UDP flows receive bounded best-effort process metadata; forwarded clients and PROCESS-CGROUP outside Linux stay unknown",
        ),
        "MAC-ADDRESS" => classified(
            CapabilityStatus::Active,
            "Linux transparent and macOS/Windows IPv4 managed TUN gateway traffic receives bounded same-L2 neighbor metadata; local, routed, and unavailable neighbors do not match",
        ),
        "DEVICE-NAME" => classified(
            CapabilityStatus::Active,
            "gateway traffic can match case-sensitive device-name globs after same-L2 MAC resolution and profile/API mapping; macOS/Windows managed TUN gateways support IPv4 only",
        ),
        "IN-PORT" => classified(
            CapabilityStatus::Active,
            "matches the local HTTP, SOCKS5, mixed, or LAN listener port",
        ),
        _ if lookup_rule_type(name).is_some() => {
            classified(CapabilityStatus::Unsupported, MISSING_REGISTRY_ENTRY)
        }
        _ => classified(
            CapabilityStatus::Unsupported,
            "unknown rule type is skipped by the runtime",
        ),
    }
}

pub(super) fn group_classification(name: &str) -> Classification {
    match name.to_ascii_lowercase().as_str() {
        "select" => classified(
            CapabilityStatus::Active,
            "selects the configured or first available member",
        ),
        "url-test" | "url" => classified(
            CapabilityStatus::Active,
            "HTTP HEAD health selection and bounded persistent health state are implemented",
        ),
        "fallback" => classified(
            CapabilityStatus::Active,
            "ordered health fallback and bounded persistent health state are implemented",
        ),
        "load-balance" => classified(
            CapabilityStatus::Active,
            "uniform random selection among healthy members and bounded host persistence are implemented",
        ),
        "smart" => classified(
            CapabilityStatus::Active,
            "real-traffic scoring, site affinity, adaptive backup connectors, policy priority, fixed-schedule sparse probes, and bounded persistent runtime history are implemented; undisclosed upstream scoring internals are approximated",
        ),
        "subnet" | "ssid" => classified(
            CapabilityStatus::Active,
            "ordered SSID/BSSID/router/type/carrier matching and temporary manual override are implemented",
        ),
        _ if lookup_group_type(name).is_some() => {
            classified(CapabilityStatus::Unsupported, MISSING_REGISTRY_ENTRY)
        }
        _ => classified(
            CapabilityStatus::Unsupported,
            "unknown group type has no runtime selector",
        ),
    }
}

pub(super) fn proxy_type_classification(name: &str) -> Classification {
    match name.to_ascii_lowercase().as_str() {
        "direct" => classified(
            CapabilityStatus::Active,
            "direct TCP and UDP forwarding are implemented",
        ),
        "reject" | "reject-drop" | "reject-no-drop" | "reject-tinygif" => classified(
            CapabilityStatus::Active,
            "built-in REJECT alias preserves its response and drop semantics",
        ),
        "trojan" => classified(
            CapabilityStatus::Active,
            "TLS, TCP, UDP, WebSocket, chaining, and recovery paths are qualified",
        ),
        "anytls" => classified(
            CapabilityStatus::Active,
            "plain TLS, multiplexed TCP, UoT UDP, chaining and recovery are qualified; the opt-in CDN carrier is experimental with local wire tests only",
        ),
        "hysteria2" => classified(
            CapabilityStatus::Active,
            "QUIC TCP/UDP, authentication, chaining, recovery, and impaired-network paths are qualified",
        ),
        "tuic" | "tuic-v5" => classified(
            CapabilityStatus::Active,
            "QUIC TCP/UDP, authentication, session reuse, chaining, recovery, hopping, impaired-network, and endurance paths are qualified",
        ),
        "vmess" => classified(
            CapabilityStatus::Active,
            "AEAD and legacy TCP/UDP, TLS, WebSocket, chaining, recovery, and impaired-network paths are qualified",
        ),
        "vless" => classified(
            CapabilityStatus::Partial,
            "TCP and per-destination UDP support plain TCP, TLS, WebSocket, HTTPUpgrade and chaining; REALITY uses authenticated TLS 1.3 and the selected Apple 26 or Chromium 155 ClientHello template; Vision, gRPC and XHTTP are rejected",
        ),
        "snell" => classified(
            CapabilityStatus::Active,
            "v1-v6 TCP, v3-v6 UDP, obfuscation, reuse, chaining, recovery, and impaired-network paths are qualified",
        ),
        "wireguard" => classified(
            CapabilityStatus::Active,
            "userspace TCP/UDP, DNS, fragmentation, chaining, endpoint migration, and recovery paths are qualified",
        ),
        "tailscale" => classified(
            CapabilityStatus::Active,
            "userspace TCP/UDP, MagicDNS, relay-only and exit-node routing, persistent identity, daemon and idle recovery, cleanup, and endurance paths are qualified",
        ),
        "h2-connect" => classified(
            CapabilityStatus::Active,
            "multiplexed TCP and CONNECT-UDP, authentication, chaining, recovery, backpressure, and endurance paths are qualified",
        ),
        "masque" => classified(
            CapabilityStatus::Active,
            "HTTP/3 CONNECT TCP/UDP, authentication, chaining, hopping, recovery, impaired-network, and endurance paths are qualified",
        ),
        "ssh" => classified(
            CapabilityStatus::Active,
            "multiplexed channels, password and key authentication, host pinning, chaining, idle lifecycle, recovery, and endurance paths are qualified",
        ),
        "http" | "https" | "socks5" | "socks5-tls" => classified(
            CapabilityStatus::Active,
            "TCP, authentication, TLS, chaining, UDP relay, idle lifecycle, recovery, and endurance paths are qualified",
        ),
        "ss" => classified(
            CapabilityStatus::Active,
            "2017/2022 and legacy TCP/UDP, obfuscation, plugins, chaining, recovery, and endurance paths are qualified",
        ),
        "external" => classified(
            CapabilityStatus::Active,
            "supervised TCP/UDP, restart recovery, conflict rejection, process-group cleanup, and endurance paths are qualified",
        ),
        "trust-tunnel" => classified(
            CapabilityStatus::Active,
            "HTTP/2 and HTTP/3 authentication, capacity, direct and chained transports, restart recovery, and endurance paths are qualified",
        ),
        _ if lookup_proxy_type(name).is_some() => {
            classified(CapabilityStatus::Unsupported, MISSING_REGISTRY_ENTRY)
        }
        _ => classified(
            CapabilityStatus::Unsupported,
            "unknown proxy type has no runtime dialer",
        ),
    }
}

pub(super) fn proxy_parameter_inventory_classification(name: &str) -> Classification {
    registration_classification(
        PROXY_PARAMETER_CAPABILITIES,
        name,
        "parameter is consumed by at least one supported proxy runtime path",
        "parameter is consumed only for the documented proxy types or value subset",
        "parameter is accepted by the proxy schema but not consumed by the runtime",
        "parameter requests a feature that the runtime rejects instead of silently ignoring",
    )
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
        return classified(
            CapabilityStatus::Unsupported,
            "unknown proxy parameter has no registered runtime semantics",
        );
    }
    if registered.status == CapabilityStatus::Unsupported {
        return registered;
    }

    if !proxy_parameter_allowed_for_type(proxy_type, name) {
        return classified(
            CapabilityStatus::Unsupported,
            "parameter is not valid for this proxy type",
        );
    }

    let proxy_type_status = proxy_type_classification(proxy_type);
    if proxy_type_status.status == CapabilityStatus::Unsupported {
        return classified(
            CapabilityStatus::Unsupported,
            "parameter belongs to a proxy type without a registered runtime dialer",
        );
    }
    if proxy_type_status.status == CapabilityStatus::ParseOnly {
        return classified(
            CapabilityStatus::ParseOnly,
            "parameter is accepted, but its proxy type has no runtime dialer",
        );
    }

    match name {
        "url" => classified(
            CapabilityStatus::ParseOnly,
            "legacy group url is ignored; use per-policy test-url or General proxy-test-url",
        ),
        "interface" if proxy_type == "wireguard" => classified(
            CapabilityStatus::Unsupported,
            "userspace layer-3 policies do not bind their transport to a host interface",
        ),
        "interface" if proxy_type == "tailscale" => classified(
            CapabilityStatus::Active,
            "routes control and DERP connections through the interface; peer traffic is relayed over DERP",
        ),
        "interface" => classified(
            CapabilityStatus::Active,
            "binds physical TCP and UDP sockets created by this policy leaf",
        ),
        "allow-other-interface" | "dns-follow-interface"
            if !proxy_param_nonempty(proxy, "interface") =>
        {
            classified(
                CapabilityStatus::Unsupported,
                "parameter requires a non-empty interface setting",
            )
        }
        "allow-other-interface" => classified(
            CapabilityStatus::Active,
            "allows the default route only when the configured interface is unavailable",
        ),
        "dns-follow-interface" => classified(
            CapabilityStatus::Active,
            "binds proxy endpoint DNS queries, including configured encrypted DNS, to the policy interface",
        ),
        "ip-version" if proxy_param_nonempty(proxy, "underlying-proxy") => classified(
            CapabilityStatus::Active,
            "accepted but intentionally inactive because the underlying policy owns endpoint resolution",
        ),
        "ip-version" => classified(
            CapabilityStatus::Active,
            "controls address-family filtering and preferred-family connection racing for this policy",
        ),
        "tfo" => classified(
            CapabilityStatus::Active,
            "enables client TCP Fast Open on physical TCP sockets created by this policy on Linux and macOS, while Windows connects with a regular handshake; the handshake can be deferred until I/O and still depends on OS and peer support",
        ),
        "tos" => classified(
            CapabilityStatus::Active,
            "sets the IPv4 TOS or IPv6 traffic-class byte on physical TCP and UDP sockets",
        ),
        "ecn"
            if matches!(
                proxy_type,
                "hysteria2" | "tuic" | "tuic-v5" | "masque" | "trust-tunnel"
            ) =>
        {
            classified(
                CapabilityStatus::Active,
                "enables Quinn ECN validation with automatic path fallback, or removes ECN metadata when disabled",
            )
        }
        "ecn" if proxy_type == "wireguard" => classified(
            CapabilityStatus::Partial,
            "preserves or clears tunneled IP ECN markings; the embedded TCP stack does not yet negotiate TCP ECN",
        ),
        "ecn" if proxy_type == "tailscale" => classified(
            CapabilityStatus::Partial,
            "the isolated userspace daemon keeps ECN disabled; an explicit enable request emits a fallback diagnostic",
        ),
        "ecn" if cfg!(target_os = "macos") => classified(
            CapabilityStatus::Active,
            "turns TCP ECN on or off for physical TCP sockets created by this policy; auto keeps the system setting",
        ),
        "ecn" => classified(
            CapabilityStatus::Partial,
            "this platform only has a system-wide TCP ECN setting, so the per-policy value has no effect on TCP sockets",
        ),
        "block-quic" => classified(
            CapabilityStatus::Active,
            "controls classified QUIC datagrams after this policy is resolved on transparent UDP paths",
        ),
        "test-udp" => match crate::runtime::general::UdpProbeTarget::parse(value) {
            Ok(_) => classified(
                CapabilityStatus::Active,
                "overrides the UDP DNS round-trip endpoint for this policy",
            ),
            Err(_) => classified(
                CapabilityStatus::Unsupported,
                "UDP probe target must use hostname@IPv4 syntax",
            ),
        },
        "no-error-alert" => classified(
            CapabilityStatus::ParseOnly,
            "client alert presentation is not part of the CLI/API product shape",
        ),
        "hybrid" => classified(
            CapabilityStatus::ParseOnly,
            "iOS simultaneous Wi-Fi and cellular dialing has no Linux runtime equivalent",
        ),
        "test-url" => classified(
            CapabilityStatus::Active,
            "configures an HTTP or HTTPS probe URL, including for WireGuard and Tailscale; origin TLS is verified independently and excluded from HTTP RTT",
        ),
        "test-timeout" => classified(
            CapabilityStatus::Active,
            "configures health probing for this proxy policy",
        ),
        "section-name" if proxy_type == "wireguard" => classified(
            CapabilityStatus::Active,
            "selects the [WireGuard name] section used by the userspace tunnel",
        ),
        "section-name" if proxy_type == "tailscale" => classified(
            CapabilityStatus::Active,
            "selects the [Tailscale name] section used by the isolated userspace daemon",
        ),
        "exec" | "local-port" | "args" if proxy_type == "external" => classified(
            CapabilityStatus::Active,
            "configures the policy-scoped external SOCKS5 process lifecycle",
        ),
        "addresses" if proxy_type == "external" => classified(
            CapabilityStatus::Active,
            "adds exact IPv4/IPv6 bypass routes to the Linux capture plan",
        ),
        "underlying-proxy" if proxy_type == "external" => classified(
            CapabilityStatus::Unsupported,
            "external processes always originate outside the recursive policy chain",
        ),
        "underlying-proxy" if proxy_type == "direct" || value.trim().is_empty() => classified(
            CapabilityStatus::Unsupported,
            "DIRECT cannot wrap an underlying policy and an empty chain target has no runtime meaning",
        ),
        "underlying-proxy"
            if matches!(proxy_type, "hysteria2" | "tuic" | "tuic-v5" | "masque")
                && proxy_param_nonempty(proxy, "port-hopping") =>
        {
            classified(
                CapabilityStatus::Unsupported,
                "Surge forbids combining QUIC port hopping with an underlying proxy",
            )
        }
        "underlying-proxy" => classified(
            CapabilityStatus::Active,
            "builds the recursive TCP and datagram policy chain",
        ),
        "skip-cert-verify" | "skip-server-cert-verify" | "server-cert-verify-name"
            if proxy_uses_tls_parameter(proxy, name)
                && proxy_param_nonempty(proxy, "server-cert-fingerprint-sha256") =>
        {
            classified(
                CapabilityStatus::Partial,
                "certificate fingerprint pinning takes precedence, so this parameter does not affect certificate verification",
            )
        }
        "server-cert-fingerprint-sha256" if proxy_uses_tls_parameter(proxy, name) => classified(
            CapabilityStatus::Active,
            "pins the leaf certificate SHA-256 fingerprint instead of performing standard X.509 name and chain validation",
        ),
        "skip-cert-verify"
        | "skip-server-cert-verify"
        | "sni"
        | "server-cert-fingerprint-sha256"
        | "server-cert-verify-name"
        | "alpn" => {
            if proxy_uses_tls_parameter(proxy, name) {
                classified(
                    CapabilityStatus::Active,
                    "parameter is consumed by this TLS-capable proxy dialer",
                )
            } else {
                classified(
                    CapabilityStatus::ParseOnly,
                    "parameter is accepted but this proxy type has no matching TLS wrapper",
                )
            }
        }
        "client-cert" if value.trim().is_empty() => classified(
            CapabilityStatus::Unsupported,
            "client-cert must name a PKCS#12 item from [Keystore]",
        ),
        "client-cert" => {
            if proxy_uses_tls_parameter(proxy, name) {
                classified(
                    CapabilityStatus::Active,
                    "loads a PKCS#12 identity from [Keystore] for mutual TLS",
                )
            } else {
                classified(
                    CapabilityStatus::Unsupported,
                    "client-cert is valid only for a TLS- or QUIC-capable proxy",
                )
            }
        }
        "shadow-tls-password" | "shadow-tls-sni" | "shadow-tls-version" => classified(
            CapabilityStatus::Active,
            "configures the ShadowTLS v2/v3 wrapper for this TCP proxy policy",
        ),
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
                classified(
                    CapabilityStatus::ParseOnly,
                    "credential parameter is accepted but not read by this proxy dialer",
                )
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
                classified(
                    CapabilityStatus::ParseOnly,
                    "credential parameter is accepted but not read by this proxy dialer",
                )
            }
        }
        "tls" if proxy_type == "anytls" => match proxy.validate_anytls_tls() {
            Ok(()) => classified(CapabilityStatus::Active, "AnyTLS always uses TLS"),
            Err(message) => classified(CapabilityStatus::Unsupported, message),
        },
        "udp-relay" => {
            if proxy_type == "ss" && proxy_param_nonempty(proxy, "plugin") {
                classified(
                    CapabilityStatus::Unsupported,
                    "classic SIP003 plugins carry TCP only",
                )
            } else if matches!(
                proxy_type,
                "socks5" | "socks5-tls" | "ss" | "external" | "h2-connect" | "anytls"
            ) || (proxy_type == "snell" && proxy_param(proxy, "version") != Some("6"))
            {
                classified(
                    CapabilityStatus::Active,
                    "flag enables this proxy dialer's datagram relay path",
                )
            } else {
                classified(
                    CapabilityStatus::ParseOnly,
                    "proxy datagram support is selected by the runtime capability, not this flag",
                )
            }
        }
        "encrypt-method" => encrypt_method_classification(proxy_type, value),
        "obfs" => obfs_classification(proxy, value),
        "ech-config" => classified(
            CapabilityStatus::Partial,
            "selects an ECHConfigList for experimental Snell v4 ECH-TLS",
        ),
        "obfs-host" => {
            if proxy_has_active_obfs(proxy) {
                classified(
                    CapabilityStatus::Active,
                    "configures the host used by the selected obfuscation transport",
                )
            } else {
                classified(
                    CapabilityStatus::ParseOnly,
                    "obfs-host is not consumed without an active obfuscation transport",
                )
            }
        }
        "obfs-uri" => {
            if proxy_has_http_obfs(proxy) || proxy_has_anytls_cdn(proxy) {
                classified(
                    CapabilityStatus::Active,
                    "configures the request path used by the HTTP or WebSocket carrier",
                )
            } else {
                classified(
                    CapabilityStatus::ParseOnly,
                    "obfs-uri is only consumed when obfs=http",
                )
            }
        }
        "plugin" => classified(
            CapabilityStatus::Active,
            "starts the configured SIP003 executable and tunnels Shadowsocks TCP through it",
        ),
        "plugin-opts" => {
            if proxy_param_nonempty(proxy, "plugin") {
                classified(
                    CapabilityStatus::Active,
                    "passes the opaque option string through SS_PLUGIN_OPTIONS",
                )
            } else {
                classified(
                    CapabilityStatus::Unsupported,
                    "plugin-opts has no effect without a SIP003 plugin executable",
                )
            }
        }
        "ws-path" | "ws-headers" | "ws-http-upgrade" => {
            if proxy_param_truthy(proxy, "ws") {
                classified(
                    CapabilityStatus::Active,
                    "parameter configures the enabled WebSocket transport",
                )
            } else {
                classified(
                    CapabilityStatus::ParseOnly,
                    "WebSocket transport parameter is not consumed unless ws is enabled",
                )
            }
        }
        "port-hopping" if proxy_param_nonempty(proxy, "underlying-proxy") => classified(
            CapabilityStatus::Unsupported,
            "Surge forbids combining QUIC port hopping with an underlying proxy",
        ),
        "port-hopping-interval"
            if proxy_param_nonempty(proxy, "port-hopping")
                && proxy_param_nonempty(proxy, "underlying-proxy") =>
        {
            classified(
                CapabilityStatus::Unsupported,
                "the configured port-hopping schedule belongs to an invalid underlying-proxy combination",
            )
        }
        "port-hopping-interval" => {
            if proxy_param_nonempty(proxy, "port-hopping") {
                classified(
                    CapabilityStatus::Active,
                    "configures the enabled port-hopping schedule",
                )
            } else {
                classified(
                    CapabilityStatus::ParseOnly,
                    "port-hopping-interval is not consumed without port-hopping",
                )
            }
        }
        "udp-port" => {
            if proxy_type == "snell"
                && proxy_param(proxy, "version")
                    .is_some_and(|version| matches!(version, "3" | "4" | "5" | "6"))
            {
                classified(
                    CapabilityStatus::Active,
                    "overrides the Snell UDP relay server port",
                )
            } else if proxy_type == "ss" && proxy_param_truthy(proxy, "udp-relay") {
                classified(
                    CapabilityStatus::Active,
                    "overrides the enabled Shadowsocks UDP relay server port",
                )
            } else if proxy_type == "snell" {
                classified(
                    CapabilityStatus::Unsupported,
                    "Snell versions 1 and 2 do not support UDP relay",
                )
            } else {
                classified(
                    CapabilityStatus::ParseOnly,
                    "udp-port is not consumed while UDP relay is disabled",
                )
            }
        }
        "version" => {
            if proxy_type == "snell" && matches!(value.trim(), "1" | "2" | "3" | "4" | "5" | "6") {
                classified(
                    CapabilityStatus::Active,
                    "selects an implemented Snell wire version",
                )
            } else {
                classified(
                    CapabilityStatus::Unsupported,
                    "requested Snell version has no compatible runtime wire implementation",
                )
            }
        }
        "reality-public-key" | "reality-short-id" | "reality-mldsa65-verify"
            if proxy_type == "vless" =>
        {
            classified(
                CapabilityStatus::Active,
                "authenticates REALITY TLS; ordinary TLS certificate fallback is rejected",
            )
        }
        "reality-public-key" | "reality-short-id" | "reality-mldsa65-verify" => classified(
            CapabilityStatus::Unsupported,
            "REALITY authentication parameters require a VLESS policy",
        ),
        "client-fingerprint" => {
            let quic = matches!(proxy_type, "hysteria2" | "tuic" | "tuic-v5" | "masque")
                || proxy_type == "trust-tunnel" && proxy_param_truthy(proxy, "h3");
            if crate::runtime::outbound::ClientFingerprint::parse(value).is_err() {
                classified(
                    CapabilityStatus::Unsupported,
                    "unknown ClientHello template; the policy fails to load",
                )
            } else if quic {
                classified(
                    CapabilityStatus::ParseOnly,
                    "QUIC handshakes keep the native ClientHello",
                )
            } else if proxy_type == "vless" && proxy_param(proxy, "reality-public-key").is_some()
                || proxy_uses_tls_parameter(proxy, name)
            {
                classified(
                    CapabilityStatus::Active,
                    "shapes the TLS ClientHello with the selected browser template",
                )
            } else if proxy_type == "snell"
                && proxy_obfs_mode(proxy).is_some_and(|mode| mode.eq_ignore_ascii_case("ech-tls"))
            {
                classified(
                    CapabilityStatus::ParseOnly,
                    "Snell ECH-TLS keeps the native ClientHello that ECH encrypts",
                )
            } else {
                classified(
                    CapabilityStatus::ParseOnly,
                    "parameter is accepted but this proxy has no TLS handshake to shape",
                )
            }
        }
        "encryption" => {
            if value.trim().eq_ignore_ascii_case("none") {
                classified(
                    CapabilityStatus::Active,
                    "keeps the plain VLESS request the dialer implements",
                )
            } else {
                classified(
                    CapabilityStatus::Unsupported,
                    "VLESS Encryption is not implemented; only none is accepted",
                )
            }
        }
        "vmess-aead" => match value.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" | "on" => classified(
                CapabilityStatus::Active,
                "selects the implemented VMess AEAD wire format",
            ),
            "false" | "0" | "no" | "off" => classified(
                CapabilityStatus::Active,
                "selects the implemented legacy VMess MD5/AES-CFB wire format",
            ),
            _ => classified(
                CapabilityStatus::Unsupported,
                "VMess AEAD selection is not a recognized boolean",
            ),
        },
        "h3" => match value.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" | "on" => classified(
                CapabilityStatus::Active,
                "selects the implemented HTTP/3 TrustTunnel transport",
            ),
            "false" | "0" | "no" | "off" => classified(
                CapabilityStatus::Active,
                "keeps the default HTTP/2 TrustTunnel transport",
            ),
            _ => classified(
                CapabilityStatus::Unsupported,
                "TrustTunnel HTTP/3 selection is not a recognized boolean",
            ),
        },
        _ => registered,
    }
}

fn encrypt_method_classification(proxy_type: &str, value: &str) -> Classification {
    let value = value.trim().to_ascii_lowercase();
    let active = match proxy_type {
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
    if active {
        classified(
            CapabilityStatus::Active,
            "selects a cipher implemented by this proxy dialer",
        )
    } else {
        classified(
            CapabilityStatus::Unsupported,
            "requested cipher is not implemented by this proxy dialer",
        )
    }
}

fn obfs_classification(proxy: &crate::profile::ParsedProxy, value: &str) -> Classification {
    let proxy_type = proxy.type_name.to_ascii_lowercase();
    let value = value.trim().to_ascii_lowercase();
    if proxy_type == "anytls" && value == "wss-tls" {
        return classified(
            CapabilityStatus::Active,
            "opt-in CDN extension: verified outer TLS, WebSocket and inner TLS before AnyTLS",
        );
    }
    if proxy_type == "snell" && value == "ech-tls" {
        return classified(
            CapabilityStatus::Partial,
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
        classified(
            CapabilityStatus::Active,
            "selects an obfuscation mode implemented by this proxy dialer",
        )
    } else {
        classified(
            CapabilityStatus::Unsupported,
            "requested obfuscation mode is not implemented by this proxy dialer",
        )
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
    registration_classification(
        GROUP_PARAMETER_CAPABILITIES,
        name,
        "parameter is consumed by the current proxy-group runtime",
        "parameter is consumed with documented matching or provider limitations",
        "parameter is accepted by the proxy-group schema but not consumed by the runtime",
        "parameter has no usable proxy-group runtime semantics",
    )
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
        return classified(
            CapabilityStatus::Active,
            "network condition is evaluated in declaration order against the current network snapshot",
        );
    }
    if name.contains(':') {
        return classified(
            CapabilityStatus::ParseOnly,
            "network condition mapping is preserved but advanced group selection is not implemented",
        );
    }

    let registered = group_parameter_inventory_classification(name);
    if registered.reason == MISSING_REGISTRY_ENTRY {
        return classified(
            CapabilityStatus::Unsupported,
            "unknown proxy-group parameter has no registered runtime semantics",
        );
    }
    if !group_parameter_allowed_for_type(group_type, name) {
        return classified(
            CapabilityStatus::Unsupported,
            "parameter is not valid for this proxy-group type",
        );
    }
    if group_classification(group_type).status == CapabilityStatus::Unsupported {
        return classified(
            CapabilityStatus::Unsupported,
            "parameter belongs to an unknown proxy-group type",
        );
    }

    match name {
        "no-alert" | "icon-url" => classified(
            CapabilityStatus::ParseOnly,
            "client notification and icon presentation are not part of the CLI/API product shape",
        ),
        "url" => classified(
            CapabilityStatus::ParseOnly,
            "legacy group-level test URL is preserved; current probes use per-policy or General test URLs",
        ),
        "underlying-proxy" if value.trim().is_empty() => classified(
            CapabilityStatus::Unsupported,
            "empty underlying-proxy cannot identify an underlying policy",
        ),
        "underlying-proxy" => classified(
            CapabilityStatus::Active,
            "applies the underlying policy to concrete proxy members selected through this group",
        ),
        "evaluate-before-use" if matches!(group_type, "url-test" | "url" | "smart") => classified(
            CapabilityStatus::Active,
            "controls synchronous first-use probing for this automatic group",
        ),
        "evaluate-before-use" => classified(
            CapabilityStatus::ParseOnly,
            "parameter is conditionally inapplicable because this group type has no first-use probe semantics",
        ),
        "interval"
            if matches!(group_type, "fallback" | "load-balance")
                && group_param_truthy(group, "evaluate-before-use") =>
        {
            classified(
                CapabilityStatus::ParseOnly,
                "parameter combination is conditionally inactive because this group has no synchronous first-use probe path",
            )
        }
        "interval" if group_type == "smart" => classified(
            CapabilityStatus::ParseOnly,
            "parameter is not part of Smart scheduling; Smart groups use a fixed five-minute schedule",
        ),
        "interval" if matches!(group_type, "url-test" | "url" | "fallback" | "load-balance") => {
            classified(
                CapabilityStatus::Active,
                "configures this automatic group's background or first-use probe interval",
            )
        }
        "interval" => classified(
            CapabilityStatus::ParseOnly,
            "parameter is conditionally inapplicable because this group type does not schedule probes",
        ),
        "policy-path" if value.trim().is_empty() => classified(
            CapabilityStatus::Unsupported,
            "empty policy-path cannot load a provider",
        ),
        "policy-path" if looks_like_url(value) => classified(
            CapabilityStatus::Partial,
            "remote provider loading is cache-first; asynchronous refresh publishes validated cache generations and preserves last-good data on failure",
        ),
        "policy-path" => classified(
            CapabilityStatus::Active,
            "local provider file is loaded when the policy table is built",
        ),
        "policy-regex-filter" => {
            if group_param_truthy(group, "include-all-proxies")
                || group_has_policy_path(group)
                || group_has_include_other_group(group)
            {
                registered
            } else {
                classified(
                    CapabilityStatus::ParseOnly,
                    "filter is conditionally inactive without include-all-proxies, include-other-group, or policy-path",
                )
            }
        }
        "policy-path-regex-filter" if group_param(group, "policy-regex-filter").is_some() => {
            classified(
                CapabilityStatus::ParseOnly,
                "parameter is conditionally shadowed by policy-regex-filter",
            )
        }
        "policy-path-regex-filter" => provider_parameter_classification(
            group,
            CapabilityStatus::Active,
            "provider filter uses NSRegularExpression-compatible matching",
        ),
        "external-policy-modifier" | "external-policy-name-prefix" => {
            provider_parameter_classification(
                group,
                CapabilityStatus::Active,
                "parameter transforms entries imported from policy-path",
            )
        }
        "update-interval" => {
            if group_remote_policy_path(group) {
                classified(
                    CapabilityStatus::Active,
                    "configures remote policy-path cache freshness and refresh scheduling",
                )
            } else {
                classified(
                    CapabilityStatus::ParseOnly,
                    "parameter is conditionally inactive without a remote policy-path",
                )
            }
        }
        "include-other-group" if value.trim().trim_matches('"').trim().is_empty() => classified(
            CapabilityStatus::ParseOnly,
            "empty include-other-group is accepted but imports no members",
        ),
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
        classified(
            CapabilityStatus::ParseOnly,
            "provider parameter is conditionally inactive without policy-path",
        )
    }
}

pub(super) fn rule_modifier_inventory_classification(name: &str) -> Classification {
    registration_classification(
        RULE_MODIFIER_CAPABILITIES,
        name,
        "modifier is consumed by the ordered router for supported rule types",
        "modifier is consumed with documented rule-context limitations",
        "modifier is parsed but not consumed by the ordered router",
        "modifier has no registered rule runtime semantics",
    )
}

pub(super) fn rule_modifier_classification(rule_type: &str, name: &str) -> Classification {
    let registered = rule_modifier_inventory_classification(name);
    if registered.reason == MISSING_REGISTRY_ENTRY {
        return classified(
            CapabilityStatus::Unsupported,
            "unknown rule modifier has no registered runtime semantics",
        );
    }
    match name {
        "no-resolve" | "extended-matching" if matches!(rule_type, "DOMAIN-SET" | "RULE-SET") => {
            classified(
                CapabilityStatus::Partial,
                "modifier is propagated to expanded set entries and only affects compatible child rules",
            )
        }
        "no-resolve" if matches!(rule_type, "IP-CIDR" | "IP-CIDR6" | "GEOIP" | "IP-ASN") => {
            registered
        }
        "extended-matching"
            if matches!(
                rule_type,
                "DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-KEYWORD" | "DOMAIN-WILDCARD" | "URL-REGEX"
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
        "force-remote-dns" => classified(
            CapabilityStatus::ParseOnly,
            "legacy fake-IP routing modifier is preserved but is not a current compatibility target",
        ),
        _ => classified(
            CapabilityStatus::ParseOnly,
            "modifier is accepted on this rule line but has no runtime effect in this context",
        ),
    }
}

fn registration_classification(
    registrations: &[CapabilityRegistration],
    name: &str,
    active_reason: &'static str,
    partial_reason: &'static str,
    parse_only_reason: &'static str,
    unsupported_reason: &'static str,
) -> Classification {
    let Some(registration) = registrations
        .iter()
        .find(|registration| registration.name.eq_ignore_ascii_case(name))
    else {
        return classified(CapabilityStatus::Unsupported, MISSING_REGISTRY_ENTRY);
    };
    let reason = match registration.status {
        CapabilityStatus::Active => active_reason,
        CapabilityStatus::Partial => partial_reason,
        CapabilityStatus::ParseOnly => parse_only_reason,
        CapabilityStatus::Unsupported => unsupported_reason,
    };
    classified(registration.status, reason)
}
