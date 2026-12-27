//! Converts a whole YAML configuration into profile text.
//!
//! Each setting keeps its meaning or is reported: one without a counterpart
//! is left out with a note at its line. A policy that cannot be converted is
//! left out, and rules that name it reject instead of taking another path.

use super::fields::Fields;
use super::output::{Converted, GENERAL, Output, field_error, fits_line, line_of};
use super::yaml::{self, Node, YamlError};
use super::{dns, group, rule, rule_set};
use std::net::IpAddr;

/// The domain database YAML configurations read `GEOSITE` rules from when
/// `geox-url.geosite` is not set.
const DEFAULT_GEOSITE_URL: &str =
    "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geosite.dat";

/// Whether `text` is a YAML configuration rather than a profile.
///
/// Its first line that is not blank, a comment or a document marker starts
/// a mapping key at the left margin. A profile starts with a section header
/// or a comment, so only the first such line is looked at.
pub fn is_yaml_config(text: &str) -> bool {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    for line in text.lines() {
        let line = line.trim_end();
        let content = line.trim_start();
        if content.is_empty()
            || content.starts_with('#')
            || line == "---"
            || line.starts_with("--- ")
            || line.starts_with('%')
        {
            continue;
        }
        return line.len() == content.len() && starts_with_key(line);
    }
    false
}

fn starts_with_key(line: &str) -> bool {
    let rest = if let Some(quoted) = line.strip_prefix('"') {
        quoted.split_once('"').map(|(_, rest)| rest)
    } else if let Some(quoted) = line.strip_prefix('\'') {
        quoted.split_once('\'').map(|(_, rest)| rest)
    } else {
        let end = line
            .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
            .unwrap_or(line.len());
        (end > 0).then(|| &line[end..])
    };
    rest.and_then(|rest| rest.strip_prefix(':'))
        .is_some_and(|rest| rest.is_empty() || rest.starts_with([' ', '\t']))
}

/// Converts a YAML configuration into profile text.
pub(crate) fn convert_config(text: &str) -> Result<Converted, YamlError> {
    let root = yaml::load(text)?.ok_or_else(|| YamlError {
        line: 1,
        message: "the configuration is empty".into(),
    })?;
    let mut top = Fields::new(&root, "").map_err(|_| YamlError {
        line: root.line,
        message: format!(
            "a YAML configuration must be a mapping, not {}",
            root.kind_name()
        ),
    })?;
    let mut out = Output::new();
    let geosite_set = general(&mut top, &root, &mut out)?;
    dns::convert(&mut top, &root, &mut out)?;
    let names = group::convert(&mut top, &mut out)?;
    let rule_sets = rule_set::convert(&mut top, &mut out)?;
    rule::convert(
        &mut top,
        &root,
        &names,
        &|name| rule_sets.rule(name),
        &mut out,
    )?;
    if let Some(line) = out.geosite().filter(|_| !geosite_set) {
        out.push(
            GENERAL,
            line,
            format!("geosite-url = {DEFAULT_GEOSITE_URL}"),
        );
        out.note(
            line,
            GENERAL,
            "`geox-url.geosite` is not set; `GEOSITE` rules read the default database",
        );
    }
    // A subscription error or a rule payload can itself be a YAML mapping.
    // Do not install it as an otherwise empty profile ending in FINAL,DIRECT.
    if !top.has_recognized_key() {
        return Err(YamlError {
            line: root.line,
            message: "no recognized configuration settings in this YAML document".into(),
        });
    }
    for (line, message) in top.unread() {
        out.note(line, GENERAL, message);
    }
    Ok(out.finish())
}

/// Listeners, logging and databases; whether `geox-url.geosite` is set.
fn general(top: &mut Fields<'_>, root: &Node, out: &mut Output) -> Result<bool, YamlError> {
    let allow_lan = top
        .flag("allow-lan")
        .map_err(field_error(root, "allow-lan"))?;
    let bind = top
        .nonempty("bind-address")
        .map_err(field_error(root, "bind-address"))?;
    let host = if allow_lan {
        match bind.map(str::trim) {
            None | Some("*") => "0.0.0.0".to_string(),
            Some(address) => match address.parse::<IpAddr>() {
                Ok(IpAddr::V6(address)) => format!("[{address}]"),
                Ok(address) => address.to_string(),
                Err(_) => {
                    out.note(
                        line_of(root, "bind-address"),
                        GENERAL,
                        "`bind-address` is not an IP address; the listeners use all addresses",
                    );
                    "0.0.0.0".to_string()
                }
            },
        }
    } else {
        "127.0.0.1".to_string()
    };
    let http = top.port("port").map_err(field_error(root, "port"))?;
    let socks = top
        .port("socks-port")
        .map_err(field_error(root, "socks-port"))?;
    let mixed = top
        .port("mixed-port")
        .map_err(field_error(root, "mixed-port"))?;
    if let Some(port) = http {
        out.push(
            GENERAL,
            line_of(root, "port"),
            format!("http-listen = {host}:{port}"),
        );
    }
    if let Some(port) = socks {
        out.push(
            GENERAL,
            line_of(root, "socks-port"),
            format!("socks5-listen = {host}:{port}"),
        );
    }
    if let Some(port) = mixed {
        out.push(
            GENERAL,
            line_of(root, "mixed-port"),
            format!("mixed-port = {port}"),
        );
        if allow_lan && http.is_none() && socks.is_none() {
            out.note(
                line_of(root, "mixed-port"),
                GENERAL,
                "`allow-lan` does not apply to `mixed-port`, which stays on the loopback address; \
                 set `port` or `socks-port` for access from the LAN",
            );
        }
    }
    if allow_lan && (http.is_some() || socks.is_some()) {
        // Spike refuses a LAN listener without a password unless it only
        // serves private addresses, which is what `allow-lan` is used for.
        out.push(
            GENERAL,
            line_of(root, "allow-lan"),
            "proxy-restricted-to-lan = true".into(),
        );
    }
    if let Some(level) = top
        .nonempty("log-level")
        .map_err(field_error(root, "log-level"))?
    {
        let line = line_of(root, "log-level");
        let level = match level.trim().to_ascii_lowercase().as_str() {
            "debug" => Some("verbose"),
            "info" => Some("info"),
            "warning" | "error" => Some("warning"),
            "silent" => {
                out.note(
                    line,
                    GENERAL,
                    "`log-level: silent` is not supported; warnings are logged",
                );
                Some("warning")
            }
            other => {
                out.note(
                    line,
                    GENERAL,
                    format!("unknown `log-level` `{other}` is ignored"),
                );
                None
            }
        };
        if let Some(level) = level {
            out.push(GENERAL, line, format!("loglevel = {level}"));
        }
    }
    if let Some(ipv6) = top.bool("ipv6").map_err(field_error(root, "ipv6"))? {
        out.push(GENERAL, line_of(root, "ipv6"), format!("ipv6 = {ipv6}"));
    }
    if let Some(mode) = top.nonempty("mode").map_err(field_error(root, "mode"))?
        && !mode.trim().eq_ignore_ascii_case("rule")
    {
        out.note(
            line_of(root, "mode"),
            GENERAL,
            format!("`mode: {}` is not supported; the rules apply", mode.trim()),
        );
    }
    let geox = root.get("geox-url");
    let mut geosite_set = false;
    if let Some(mut urls) = top
        .map("geox-url", "geox-url.")
        .map_err(field_error(root, "geox-url"))?
    {
        for (key, setting) in [
            ("mmdb", "geoip-maxmind-url"),
            ("asn", "asn-maxmind-url"),
            ("geosite", "geosite-url"),
        ] {
            let url = urls.nonempty(key).map_err(|message| YamlError {
                line: geox.map_or(1, |node| line_of(node, key)),
                message,
            })?;
            if let Some(url) = url {
                geosite_set |= key == "geosite";
                let line = geox.map_or(1, |node| line_of(node, key));
                let entry = format!("{setting} = {}", url.trim());
                if fits_line(&entry) {
                    out.push(GENERAL, line, entry);
                } else {
                    out.note(
                        line,
                        GENERAL,
                        format!("the `geox-url.{key}` URL cannot be written to a profile line"),
                    );
                }
            }
        }
        for (line, message) in urls.unread() {
            out.note(line, GENERAL, message);
        }
    }
    Ok(geosite_set)
}

#[cfg(test)]
mod tests {
    use super::super::output::{GROUP, PROXY, RULE};
    use super::*;

    const SAMPLE: &str = r#"# mock configuration
mixed-port: 7890
allow-lan: false
mode: rule
log-level: info
ipv6: true
external-controller: 127.0.0.1:9090
dns:
  enable: true
  ipv6: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-filter:
    - "*.lan"
    - +.example.test
  default-nameserver: [192.0.2.53]
  nameserver:
    - https://dns.example.test/dns-query
    - tls://192.0.2.54:853
  nameserver-policy:
    "+.corp.example.test": [192.0.2.55, "tls://192.0.2.56:853"]
hosts:
  router.example.test: 192.0.2.1
proxies:
  - {name: "HK 01", type: ss, server: 203.0.113.1, port: 8388, cipher: aes-128-gcm, password: mock-pass, udp: true}
  - name: "JP, 02"
    type: trojan
    server: 203.0.113.2
    port: 443
    password: mock-secret
    sni: example.test
    dialer-proxy: "HK 01"
  - name: WG
    type: wireguard
    server: 203.0.113.3
    port: 51820
    ip: 10.0.0.2/32
    private-key: bW9jay1wcml2YXRlLWtleS1tb2NrLXByaXZhdGUta2V5
    public-key: bW9jay1wdWJsaWMta2V5LW1vY2stcHVibGljLWtleS0x
  - {name: Broken, type: unknown-kind, server: 203.0.113.4, port: 1}
proxy-providers:
  sub:
    type: http
    url: https://example.test/sub.yaml
    interval: 3600
    path: ./providers/sub.yaml
    health-check: {enable: true, url: https://example.test/generate_204, interval: 300}
    override:
      additional-prefix: "[sub] "
proxy-groups:
  - name: Proxy
    type: select
    proxies: [Auto, "HK 01", "JP, 02", WG, Broken, DIRECT]
    use: [sub]
  - name: Auto
    type: url-test
    proxies: ["HK 01", "JP, 02"]
    url: https://example.test/generate_204
    interval: 300
    tolerance: 50
    timeout: 2500
    lazy: true
  - name: Balance
    type: load-balance
    use: [sub]
    filter: "HK`JP"
    exclude-filter: "test"
    strategy: round-robin
  - name: Chain
    type: relay
    proxies: ["HK 01", WG]
rules:
  - DOMAIN-SUFFIX,example.test,Proxy
  - DOMAIN,direct.example.test,DIRECT
  - GEOSITE,example,Proxy
  - IP-CIDR,192.0.2.0/24,Auto,no-resolve
  - GEOIP,LAN,DIRECT
  - DST-PORT,22/2222,REJECT
  - AND,((NETWORK,UDP),(DST-PORT,443)),REJECT
  - DOMAIN-KEYWORD,mock,Missing
  - DOMAIN,pass.example.test,PASS
  - MATCH,Proxy
  - DOMAIN,late.example.test,DIRECT
"#;

    const EXPECTED: &str = r#"[General]
mixed-port = 7890
loglevel = info
ipv6 = true
dns-server = 192.0.2.53
encrypted-dns-server = https://dns.example.test/dns-query, tls://192.0.2.54:853
always-real-ip = *.lan, example.test, *.example.test
geosite-url = https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geosite.dat
[Proxy]
HK 01 = ss, 203.0.113.1, 8388, encrypt-method=aes-128-gcm, password=mock-pass, udp-relay=true
JP， 02 = trojan, 203.0.113.2, 443, password=mock-secret, sni=example.test, underlying-proxy=HK 01
WG = wireguard, section-name=WG
[Proxy Group]
Proxy = select, Auto, HK 01, JP， 02, WG, DIRECT, include-other-group=sub
Auto = url-test, HK 01, JP， 02, url=https://example.test/generate_204, interval=300, timeout=3, tolerance=50
Balance = load-balance, include-other-group=sub, policy-regex-filter=^(?!.*(?:(?:test)))(?=.*(?:(?:HK)|(?:JP)))
Chain = select, WG, underlying-proxy=HK 01
sub = select, policy-path=https://example.test/sub.yaml, update-interval=3600, external-policy-name-prefix="[sub] ", hidden=true
[Rule]
DOMAIN-SUFFIX,example.test,Proxy
DOMAIN,direct.example.test,DIRECT
GEOSITE,example,Proxy
IP-CIDR,192.0.2.0/24,Auto,no-resolve
RULE-SET,LAN,DIRECT
OR,((DEST-PORT,22),(DEST-PORT,2222)),REJECT
AND,((PROTOCOL,UDP),(DEST-PORT,443)),REJECT
DOMAIN-KEYWORD,mock,REJECT
FINAL,Proxy
[Host]
router.example.test = 192.0.2.1
corp.example.test = server:192.0.2.55, tls://192.0.2.56:853
*.corp.example.test = server:192.0.2.55, tls://192.0.2.56:853
[WireGuard WG]
private-key = bW9jay1wcml2YXRlLWtleS1tb2NrLXByaXZhdGUta2V5
self-ip = 10.0.0.2
peer = (public-key=bW9jay1wdWJsaWMta2V5LW1vY2stcHVibGljLWtleS0x, allowed-ips="0.0.0.0/0, ::/0", endpoint=203.0.113.3:51820)
"#;

    #[test]
    fn converts_a_whole_configuration() {
        let converted = convert_config(SAMPLE).unwrap();
        assert_eq!(converted.text, EXPECTED);
        let notes: Vec<_> = converted
            .notes
            .iter()
            .map(|note| (note.line, note.section, note.message.as_str()))
            .collect();
        assert_eq!(
            notes,
            [
                (
                    7,
                    GENERAL,
                    "the `external-controller` option is not supported and is ignored"
                ),
                (
                    10,
                    GENERAL,
                    "the `dns.ipv6` option is not supported and is ignored"
                ),
                (
                    12,
                    GENERAL,
                    "the `dns.fake-ip-range` option is not supported and is ignored"
                ),
                (
                    26,
                    PROXY,
                    "the proxy `JP, 02` is named `JP， 02` in the profile"
                ),
                (
                    40,
                    PROXY,
                    "the proxy `Broken` is left out: the `unknown-kind` proxy type is not supported"
                ),
                (
                    51,
                    GROUP,
                    "proxy group `Proxy`: the member `Broken` is not available and is left out"
                ),
                (
                    75,
                    GENERAL,
                    "`geox-url.geosite` is not set; `GEOSITE` rules read the default database"
                ),
                (
                    80,
                    RULE,
                    "rule `DOMAIN-KEYWORD,mock,Missing`: the target `Missing` is not available; the rule rejects"
                ),
                (83, RULE, "rules after `MATCH` never apply and are left out"),
            ]
        );
    }

    #[test]
    fn converts_rule_providers_into_rule_sets() {
        let sample = r#"rule-providers:
  remote:
    type: http
    behavior: domain
    url: "https://rules.example.test/ads,list.yaml"
    path: ./ruleset/ads.yaml
    interval: 86400
    proxy: DIRECT
  local:
    type: file
    behavior: ipcidr
    path: ./ruleset/lan.yaml
  bare:
    type: file
    behavior: classical
    path: LAN
  inline list:
    type: inline
    behavior: classical
    payload:
      - DOMAIN-SUFFIX,example.test
      - DST-PORT,8080
      - GEOSITE,mock
  empty:
    type: inline
    behavior: domain
    payload:
      - "*.one.example.test"
  text:
    type: http
    behavior: domain
    format: text
    url: https://rules.example.test/ads.txt
    interval: 3600
  local text:
    type: file
    behavior: classical
    format: TEXT
    path: ./ruleset/local.list
  binary:
    type: http
    behavior: domain
    format: mrs
    url: https://rules.example.test/ads.mrs
  odd:
    type: file
    behavior: unknown
    path: ./odd.yaml
rules:
  - RULE-SET,remote,REJECT
  - RULE-SET,local,DIRECT,no-resolve
  - RULE-SET,bare,DIRECT
  - RULE-SET,inline list,DIRECT
  - RULE-SET,empty,DIRECT
  - RULE-SET,text,REJECT
  - RULE-SET,local text,DIRECT
  - RULE-SET,binary,REJECT
  - RULE-SET,missing,REJECT
  - AND,((RULE-SET,local),(NETWORK,UDP)),REJECT
  - MATCH,DIRECT
"#;
        let converted = convert_config(sample).unwrap();
        assert_eq!(
            converted.text,
            "[General]\n\
             geosite-url = https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/geosite.dat\n\
             [Rule]\n\
             RULE-SET,\"https://rules.example.test/ads,list.yaml\",REJECT,update-interval=86400\n\
             RULE-SET,./ruleset/lan.yaml,DIRECT,no-resolve\n\
             RULE-SET,./LAN,DIRECT\n\
             RULE-SET,inline-list,DIRECT\n\
             RULE-SET,https://rules.example.test/ads.txt,REJECT,update-interval=3600,payload-format=text\n\
             RULE-SET,./ruleset/local.list,DIRECT,payload-format=text\n\
             FINAL,DIRECT\n\
             [Ruleset inline-list]\n\
             DOMAIN-SUFFIX,example.test\n\
             DEST-PORT,8080\n\
             GEOSITE,mock\n"
        );
        let notes: Vec<_> = converted
            .notes
            .iter()
            .map(|note| (note.line, note.message.as_str()))
            .collect();
        assert_eq!(
            notes,
            [
                (
                    8,
                    "rule provider `remote`: the `proxy` option is not supported and is ignored"
                ),
                (
                    23,
                    "`geox-url.geosite` is not set; `GEOSITE` rules read the default database"
                ),
                (
                    28,
                    "rule provider `empty`: the item is left out: `*.one.example.test` is not supported"
                ),
                (
                    40,
                    "the rule provider `binary` is left out: the `mrs` format is not supported"
                ),
                (
                    45,
                    "the rule provider `odd` is left out: the `unknown` behavior is not supported"
                ),
                (
                    57,
                    "the rule `RULE-SET,binary,REJECT` is left out: the rule provider `binary` is left out"
                ),
                (
                    58,
                    "the rule `RULE-SET,missing,REJECT` is left out: the rule provider `missing` is not defined"
                ),
                (
                    59,
                    "the rule `AND,((RULE-SET,local),(NETWORK,UDP)),REJECT` is left out: `RULE-SET` is supported only as a rule of its own"
                ),
            ]
        );
    }

    #[test]
    fn converts_inline_proxy_providers() {
        let sample = r#"proxies:
  - {name: Relay, type: socks5, server: 192.0.2.1, port: 1080}
proxy-providers:
  mine:
    type: inline
    filter: "HK`JP"
    exclude-filter: test
    exclude-type: http|vmess
    dialer-proxy: Missing
    override:
      dialer-proxy: Relay
      additional-prefix: "[m] "
      additional-suffix: " +"
      udp: true
      up: 10
      proxy-name:
        - {pattern: '0(\d)', target: '$1'}
      override-expr: mock
    health-check: {enable: true, url: https://example.test/generate_204}
    payload:
      - {name: JP 01, type: ss, server: 203.0.113.1, port: 8388, cipher: aes-128-gcm, password: mock-pass}
      - {name: HK 02, type: ss, server: 203.0.113.2, port: 8388, cipher: aes-128-gcm, password: mock-pass, mptcp: true}
      - {name: HK test, type: ss, server: 203.0.113.3, port: 8388, cipher: aes-128-gcm, password: mock-pass}
      - {name: HK web, type: HTTP, server: 203.0.113.4, port: 8080}
      - {name: JP 01, type: ss, server: 203.0.113.5, port: 8388, cipher: aes-128-gcm, password: mock-pass}
      - {type: ss, server: 203.0.113.6, port: 8388, cipher: aes-128-gcm, password: mock-pass}
      - {name: HK bad, type: unknown-kind, server: 203.0.113.7, port: 1}
  empty:
    type: inline
    filter: none
    payload:
      - {name: JP 03, type: ss, server: 203.0.113.8, port: 8388, cipher: aes-128-gcm, password: mock-pass}
  local:
    type: inline
    payload:
      - {name: Chained, type: socks5, server: 192.0.2.2, port: 1080, dialer-proxy: Gone}
      - {name: Relay, type: socks5, server: 192.0.2.3, port: 1080}
proxy-groups:
  - {name: All, type: select, include-all-proxies: true, filter: Re}
  - {name: Use, type: select, use: [mine, empty], filter: HK}
  - {name: Every, type: select, include-all: true}
rules:
  - MATCH,All
"#;
        let converted = convert_config(sample).unwrap();
        assert_eq!(
            converted.text,
            "[Proxy]\n\
             Relay = socks5, 192.0.2.1, 1080\n\
             [m] HK 2 + = ss, 203.0.113.2, 8388, encrypt-method=aes-128-gcm, password=mock-pass, udp-relay=true, underlying-proxy=Relay\n\
             [m] JP 1 + = ss, 203.0.113.1, 8388, encrypt-method=aes-128-gcm, password=mock-pass, udp-relay=true, underlying-proxy=Relay\n\
             Relay 2 = socks5, 192.0.2.3, 1080\n\
             [Proxy Group]\n\
             All = select, Relay\n\
             Use = select, include-other-group=mine, policy-regex-filter=(?:HK)\n\
             Every = select, Relay, include-other-group=\"local, mine\"\n\
             mine = select, [m] HK 2 +, [m] JP 1 +, hidden=true\n\
             local = select, Relay 2, hidden=true\n\
             [Rule]\n\
             FINAL,All\n"
        );
        let notes: Vec<_> = converted
            .notes
            .iter()
            .map(|note| (note.line, note.section, note.message.as_str()))
            .collect();
        assert_eq!(
            notes,
            [
                (
                    18,
                    GROUP,
                    "proxy provider `mine`: the `override.override-expr` option is not supported and is ignored"
                ),
                (
                    22,
                    PROXY,
                    "proxy provider `mine`: proxy `HK 02`: Multipath TCP (`mptcp`) is not supported; plain TCP is used"
                ),
                (
                    22,
                    PROXY,
                    "proxy provider `mine`: the `up` option is not supported and is ignored"
                ),
                (
                    25,
                    PROXY,
                    "proxy provider `mine`: the name `JP 01` is used twice; the proxy is left out"
                ),
                (
                    26,
                    PROXY,
                    "proxy provider `mine`: a proxy without a name is left out"
                ),
                (
                    27,
                    PROXY,
                    "proxy provider `mine`: the proxy `HK bad` is left out: the `unknown-kind` proxy type is not supported"
                ),
                (
                    28,
                    GROUP,
                    "the proxy provider `empty` is left out: no proxy is available"
                ),
                (
                    36,
                    PROXY,
                    "proxy provider `local`: the proxy `Chained` is left out: its `dialer-proxy` `Gone` is not available"
                ),
                (
                    37,
                    PROXY,
                    "proxy provider `local`: the proxy `Relay` is named `Relay 2` in the profile"
                ),
                (
                    40,
                    GROUP,
                    "proxy group `Use`: the proxy provider `empty` is not available and is left out"
                ),
            ]
        );
    }

    #[test]
    fn converts_relay_groups_to_underlying_chains() {
        let sample = r#"proxies:
  - {name: A, type: socks5, server: 192.0.2.1, port: 1080}
  - {name: B, type: socks5, server: 192.0.2.2, port: 1080, dialer-proxy: A}
  - {name: C, type: socks5, server: 192.0.2.3, port: 1080}
  - {name: D, type: socks5, server: 192.0.2.4, port: 1080}
proxy-groups:
  - {name: Pick, type: select, proxies: [A, C]}
  - name: Long
    type: relay
    proxies: [Pick, DIRECT, B, C, D]
    url: https://example.test/generate_204
    interval: 300
    hidden: true
    disable-udp: true
  - {name: Short, type: relay, proxies: [COMPATIBLE, D]}
  - {name: Bare, type: relay, proxies: [DIRECT]}
  - {name: Nested, type: relay, proxies: [A, Pick]}
  - {name: Twice, type: relay, proxies: [A, A]}
  - {name: Lost, type: relay, proxies: [A, Missing]}
  - {name: Drop, type: relay, proxies: [A, REJECT]}
  - {name: Mixed, type: relay, proxies: [A], use: [sub]}
  - {name: Every, type: relay, proxies: [A], include-all-proxies: true}
  - {name: Empty, type: relay}
  - {name: Long hop 2, type: select, proxies: [A]}
rules:
  - MATCH,Long
"#;
        let converted = convert_config(sample).unwrap();
        assert_eq!(
            converted.text,
            "[Proxy]\n\
             A = socks5, 192.0.2.1, 1080\n\
             B = socks5, 192.0.2.2, 1080, underlying-proxy=A\n\
             C = socks5, 192.0.2.3, 1080\n\
             D = socks5, 192.0.2.4, 1080\n\
             [Proxy Group]\n\
             Pick = select, A, C\n\
             Long = select, D, underlying-proxy=Long hop 3, hidden=true\n\
             Long hop 2 2 = select, B, underlying-proxy=Pick, hidden=true\n\
             Long hop 3 = select, C, underlying-proxy=Long hop 2 2, hidden=true\n\
             Short = select, D\n\
             Bare = select, DIRECT\n\
             Nested = select, REJECT\n\
             Twice = select, REJECT\n\
             Lost = select, REJECT\n\
             Drop = select, REJECT\n\
             Mixed = select, REJECT\n\
             Every = select, REJECT\n\
             Empty = select, REJECT\n\
             Long hop 2 = select, A\n\
             [Rule]\n\
             FINAL,Long\n"
        );
        let notes: Vec<_> = converted
            .notes
            .iter()
            .map(|note| (note.line, note.message.as_str()))
            .collect();
        assert_eq!(
            notes,
            [
                (
                    14,
                    "proxy group `Long`: the `disable-udp` option is not supported and is ignored"
                ),
                (
                    17,
                    "the proxy group `Nested` rejects: the member `Pick` is a group; only the first hop of a `relay` group can be one"
                ),
                (
                    18,
                    "the proxy group `Twice` rejects: the member `A` is listed twice"
                ),
                (
                    19,
                    "the proxy group `Lost` rejects: the member `Missing` is not available"
                ),
                (
                    20,
                    "the proxy group `Drop` rejects: the member `REJECT` rejects every connection"
                ),
                (
                    21,
                    "the proxy group `Mixed` rejects: `use` is not supported in a `relay` group"
                ),
                (
                    22,
                    "the proxy group `Every` rejects: `include-all-proxies` is not supported in a `relay` group"
                ),
                (
                    23,
                    "the proxy group `Empty` rejects: the group has no members"
                ),
            ]
        );

        let options = crate::profile::ParseOptions {
            yaml_config: true,
            ..Default::default()
        };
        let profile = crate::profile::parse_str(sample, &options).unwrap();
        let report = crate::profile::validate(&profile, &Default::default());
        assert!(report.ok(), "{:?}", report.diagnostics);
    }

    #[test]
    fn converts_domain_regex_rules() {
        let sample = r#"proxies:
  - {name: Proxy, type: socks5, server: 192.0.2.1, port: 1080}
rule-providers:
  patterns:
    type: inline
    behavior: classical
    payload:
      - DOMAIN-REGEX,^img[0-9]+\.example\.test$
      - DOMAIN-REGEX,^(?=x)
rules:
  - DOMAIN-REGEX,^ad[0-9]+\.example\.test$,REJECT
  - DOMAIN-REGEX,^(www|api)\.example\.test$,Proxy
  - DOMAIN-REGEX,^it's\.example\.test$,Proxy
  - AND,((DOMAIN-REGEX,^(a|b)\.example\.test$),(NETWORK,UDP)),REJECT
  - DOMAIN-REGEX,(?<=a)b,Proxy
  - RULE-SET,patterns,Proxy
  - MATCH,DIRECT
"#;
        let converted = convert_config(sample).unwrap();
        let rules = converted
            .text
            .split_once("[Rule]\n")
            .map(|(_, rules)| rules)
            .unwrap();
        assert_eq!(
            rules,
            "DOMAIN-REGEX,^ad[0-9]+\\.example\\.test$,REJECT\n\
             DOMAIN-REGEX,'^(www|api)\\.example\\.test$',Proxy\n\
             DOMAIN-REGEX,\"^it's\\\\.example\\\\.test$\",Proxy\n\
             AND,((DOMAIN-REGEX,'^(a|b)\\.example\\.test$'),(PROTOCOL,UDP)),REJECT\n\
             RULE-SET,patterns,Proxy\n\
             FINAL,DIRECT\n\
             [Ruleset patterns]\n\
             DOMAIN-REGEX,^img[0-9]+\\.example\\.test$\n"
        );
        let notes: Vec<_> = converted
            .notes
            .iter()
            .map(|note| (note.line, note.message.as_str()))
            .collect();
        assert_eq!(
            notes,
            [
                (
                    9,
                    "rule provider `patterns`: the item is left out: DOMAIN-REGEX pattern `^(?=x)` is not a valid regular expression: look-around, including look-ahead and look-behind, is not supported"
                ),
                (
                    15,
                    "the rule `DOMAIN-REGEX,(?<=a)b,Proxy` is left out: DOMAIN-REGEX pattern `(?<=a)b` is not a valid regular expression: look-around, including look-ahead and look-behind, is not supported"
                ),
            ]
        );

        let options = crate::profile::ParseOptions {
            yaml_config: true,
            ..Default::default()
        };
        let profile = crate::profile::parse_str(sample, &options).unwrap();
        let report = crate::profile::validate(&profile, &Default::default());
        assert!(report.ok(), "{:?}", report.diagnostics);
        let patterns: Vec<_> = profile
            .sections_named("Rule")
            .flat_map(|section| &section.entries)
            .filter_map(|entry| match entry {
                crate::profile::Entry::List { value, .. } => {
                    crate::profile::parse_rule_line(value).ok()
                }
                _ => None,
            })
            .filter(|rule| rule.rtype == "DOMAIN-REGEX")
            .filter_map(|rule| rule.value)
            .collect();
        assert_eq!(
            patterns,
            [
                r"^ad[0-9]+\.example\.test$",
                r"^(www|api)\.example\.test$",
                r"^it's\.example\.test$",
            ]
        );
    }

    #[test]
    fn converts_sub_rule_lists() {
        let sample = r#"proxies:
  - {name: Proxy, type: socks5, server: 192.0.2.1, port: 1080}
sub-rules:
  media list:
    - DOMAIN-SUFFIX,video.example.test,Proxy
    - SUB-RULE,(DST-PORT,443),secure
    - IN-TYPE,HTTP,Proxy
    - MATCH,DIRECT
    - DOMAIN,late.example.test,Proxy
  secure:
    - IP-CIDR,192.0.2.0/24,Proxy,no-resolve
  empty:
    - IN-TYPE,HTTP,Proxy
  broken: text
rules:
  - SUB-RULE,(AND,((DOMAIN-SUFFIX,example.test),(NETWORK,TCP))),media list
  - SUB-RULE,(NETWORK,UDP),empty
  - SUB-RULE,(NETWORK,UDP),missing
  - SUB-RULE,(RULE-SET,ads),secure
  - MATCH,Proxy
"#;
        let converted = convert_config(sample).unwrap();
        let rules = converted
            .text
            .split_once("[Rule]\n")
            .map(|(_, rules)| rules)
            .unwrap();
        assert_eq!(
            rules,
            "SUB-RULE,(AND,((DOMAIN-SUFFIX,example.test),(PROTOCOL,TCP))),media-list\n\
             SUB-RULE,(PROTOCOL,UDP),empty\n\
             FINAL,Proxy\n\
             [Sub Rule media-list]\n\
             DOMAIN-SUFFIX,video.example.test,Proxy\n\
             SUB-RULE,(DEST-PORT,443),secure\n\
             FINAL,DIRECT\n\
             [Sub Rule secure]\n\
             IP-CIDR,192.0.2.0/24,Proxy,no-resolve\n\
             [Sub Rule empty]\n"
        );
        let notes: Vec<_> = converted
            .notes
            .iter()
            .map(|note| (note.line, note.section, note.message.as_str()))
            .collect();
        assert_eq!(
            notes,
            [
                (
                    7,
                    "Sub Rule",
                    "sub-rule list `media list`: the rule `IN-TYPE,HTTP,Proxy` is left out: `IN-TYPE` rules are not supported"
                ),
                (
                    9,
                    "Sub Rule",
                    "sub-rule list `media list`: rules after `MATCH` never apply and are left out"
                ),
                (
                    13,
                    "Sub Rule",
                    "sub-rule list `empty`: the rule `IN-TYPE,HTTP,Proxy` is left out: `IN-TYPE` rules are not supported"
                ),
                (
                    14,
                    "Sub Rule",
                    "the sub-rule list `broken` must be a list, not a scalar; it is left out"
                ),
                (
                    18,
                    "Rule",
                    "the rule `SUB-RULE,(NETWORK,UDP),missing` is left out: the sub-rule list `missing` is not defined"
                ),
                (
                    19,
                    "Rule",
                    "the rule `SUB-RULE,(RULE-SET,ads),secure` is left out: `RULE-SET` is supported only as a rule of its own"
                ),
            ]
        );

        let options = crate::profile::ParseOptions {
            yaml_config: true,
            ..Default::default()
        };
        let profile = crate::profile::parse_str(sample, &options).unwrap();
        let report = crate::profile::validate(&profile, &Default::default());
        assert!(report.ok(), "{:?}", report.diagnostics);
        let expanded = crate::profile::expand_profile_rules(&profile, &Default::default());
        let guards: Vec<_> = expanded
            .rules
            .iter()
            .map(|rule| {
                (
                    rule.line,
                    rule.guard
                        .as_ref()
                        .map_or(0, |guard| guard.conditions.len()),
                )
            })
            .collect();
        // Rules keep their YAML lines; the nested list adds a condition.
        assert_eq!(
            guards,
            [(Some(5), 1), (Some(11), 2), (Some(8), 2), (Some(20), 0)]
        );
    }

    #[test]
    fn converts_geosite_rules() {
        use crate::profile::{ExpandOptions, GeoSiteDatabase, GeoSiteKind, encode_geosite_list};
        let sample = r#"geox-url:
  geosite: https://rules.example.test/geosite.dat
sub-rules:
  media:
    - GEOSITE,video@ads,REJECT
rule-providers:
  inline:
    type: inline
    behavior: classical
    payload:
      - GEOSITE,mock
rules:
  - GEOSITE,Example,DIRECT
  - GEOSITE,!example,DIRECT
  - GEOSITE,,DIRECT
  - AND,((GEOSITE,example),(NETWORK,UDP)),REJECT
  - SUB-RULE,(GEOSITE,example),media
  - SUB-RULE,(NETWORK,TCP),media
  - RULE-SET,inline,DIRECT
  - MATCH,DIRECT
"#;
        let converted = convert_config(sample).unwrap();
        assert_eq!(
            converted.text,
            "[General]\n\
             geosite-url = https://rules.example.test/geosite.dat\n\
             [Rule]\n\
             GEOSITE,Example,DIRECT\n\
             SUB-RULE,(PROTOCOL,TCP),media\n\
             RULE-SET,inline,DIRECT\n\
             FINAL,DIRECT\n\
             [Ruleset inline]\n\
             GEOSITE,mock\n\
             [Sub Rule media]\n\
             GEOSITE,video@ads,REJECT\n"
        );
        let notes: Vec<_> = converted
            .notes
            .iter()
            .map(|note| (note.line, note.message.as_str()))
            .collect();
        assert_eq!(
            notes,
            [
                (
                    14,
                    "the rule `GEOSITE,!example,DIRECT` is left out: negated `GEOSITE` categories are not supported"
                ),
                (
                    15,
                    "the rule `GEOSITE,,DIRECT` is left out: GEOSITE `` has no category"
                ),
                (
                    16,
                    "the rule `AND,((GEOSITE,example),(NETWORK,UDP)),REJECT` is left out: `GEOSITE` is supported only as a rule of its own"
                ),
                (
                    17,
                    "the rule `SUB-RULE,(GEOSITE,example),media` is left out: `GEOSITE` is supported only as a rule of its own"
                ),
            ]
        );

        // The converted rules read the categories of the configured database.
        let profile = crate::profile::parse_str(
            sample,
            &crate::profile::ParseOptions {
                yaml_config: true,
                ..Default::default()
            },
        )
        .unwrap();
        let report = crate::profile::validate(&profile, &Default::default());
        assert!(report.ok(), "{:?}", report.diagnostics);
        let database = encode_geosite_list(&[
            ("EXAMPLE", &[(GeoSiteKind::Suffix, "example.test", &[])]),
            (
                "video",
                &[
                    (GeoSiteKind::Full, "ads.video.example.test", &["ads"]),
                    (GeoSiteKind::Full, "video.example.test", &[]),
                ],
            ),
            ("mock", &[(GeoSiteKind::Keyword, "mock", &[])]),
        ]);
        let options = ExpandOptions {
            geosite: [(
                "https://rules.example.test/geosite.dat".to_string(),
                GeoSiteDatabase::decode(database).unwrap(),
            )]
            .into(),
            ..Default::default()
        };
        let expanded = crate::profile::expand_profile_rules(&profile, &options);
        assert!(
            expanded
                .diagnostics
                .iter()
                .all(|diagnostic| diagnostic.severity != crate::profile::Severity::Error),
            "{:?}",
            expanded.diagnostics
        );
        let rules: Vec<_> = expanded
            .rules
            .iter()
            .map(|rule| (rule.line, rule.rule.raw.as_str()))
            .collect();
        assert_eq!(
            rules,
            [
                (Some(13), "DOMAIN-SUFFIX,example.test,DIRECT"),
                (Some(5), "DOMAIN,ads.video.example.test,REJECT"),
                (Some(11), "DOMAIN-KEYWORD,mock,DIRECT"),
                (Some(20), "FINAL,DIRECT"),
            ]
        );
    }

    #[test]
    fn loads_as_a_profile_with_source_lines_and_notes() {
        let options = crate::profile::ParseOptions {
            yaml_config: true,
            ..Default::default()
        };
        let profile = crate::profile::parse_str(SAMPLE, &options).unwrap();
        let lines: Vec<_> = profile
            .sections
            .iter()
            .map(|section| {
                (
                    section.name.as_str(),
                    section.line,
                    section.entries[0].line(),
                )
            })
            .collect();
        assert_eq!(
            lines,
            [
                ("General", 2, 2),
                ("Proxy", 25, 25),
                ("Proxy Group", 51, 51),
                ("Rule", 73, 73),
                ("Host", 23, 23),
                ("WireGuard", 33, 33),
            ]
        );
        let report = crate::profile::validate(&profile, &Default::default());
        assert!(report.ok(), "{:?}", report.diagnostics);
        let warnings = report
            .diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.severity == crate::profile::Severity::Warning)
            .count();
        assert_eq!(warnings, 9);

        // Editors write profiles back, so they do not read the configuration.
        let error = crate::profile::parse_str(SAMPLE, &Default::default()).unwrap_err();
        assert!(error.to_string().contains(":2:"), "{error}");
        // Exports show the profile a configuration loads as.
        let small = "mixed-port: 7890\nproxies:\n  - {name: A, type: http, server: 192.0.2.1, port: 80}\nproxy-groups:\n  - {name: G, type: select, proxies: [A], interval: 0}\nrules: [\"MATCH,G\"]\n";
        assert_eq!(
            crate::profile::profile_text(small).unwrap(),
            "[General]\nmixed-port = 7890\n[Proxy]\nA = http, 192.0.2.1, 80\n[Proxy Group]\nG = select, A\n[Rule]\nFINAL,G\n"
        );
        assert_eq!(
            crate::profile::profile_text("[Rule]\nFINAL,DIRECT\n").unwrap(),
            "[Rule]\nFINAL,DIRECT\n"
        );
    }

    #[test]
    fn detects_configurations_by_their_first_line() {
        for text in [
            "port: 7890\n",
            "\u{feff}# comment\n---\nproxies:\n",
            "'mixed-port': 7890",
            "dns:\n  enable: true\n",
        ] {
            assert!(is_yaml_config(text), "{text:?}");
        }
        for text in [
            "[General]\nloglevel = notify\n",
            "#!MANAGED-CONFIG https://example.test/a.conf\n[Rule]\n",
            "  port: 7890\n",
            "http-listen = 0.0.0.0:6152\n",
            "port:7890\n",
            "",
        ] {
            assert!(!is_yaml_config(text), "{text:?}");
        }
    }

    #[test]
    fn rejects_other_yaml_mappings_instead_of_fabricating_a_direct_profile() {
        for text in [
            "error: mock-secret",
            "payload: [example.test]",
            "status: false",
        ] {
            let err = convert_config(text).err().unwrap();
            assert!(err.message.contains("no recognized configuration"));
            assert!(!err.message.contains("mock-secret"));
        }
        assert!(convert_config("mock-extra: true\nproxies: []").is_ok());
        assert!(convert_config("rules: []").is_ok());
    }

    #[test]
    fn listeners_follow_allow_lan() {
        let text = |yaml: &str| convert_config(yaml).unwrap().text;
        assert_eq!(
            text("port: 7890\nsocks-port: 7891\nmixed-port: 7892\n"),
            "[General]\nhttp-listen = 127.0.0.1:7890\nsocks5-listen = 127.0.0.1:7891\nmixed-port = 7892\n[Rule]\nFINAL,DIRECT\n"
        );
        assert_eq!(
            text("allow-lan: true\nbind-address: \"::1\"\nport: 7890\n"),
            "[General]\nhttp-listen = [::1]:7890\nproxy-restricted-to-lan = true\n[Rule]\nFINAL,DIRECT\n"
        );
        let converted =
            convert_config("allow-lan: true\nmixed-port: 7890\nlog-level: silent\n").unwrap();
        assert_eq!(converted.notes.len(), 2);
        assert!(convert_config("- a\n").is_err());
        assert!(convert_config("port: [1]\n").is_err());
    }
}
