//! Comment and requirement-line helpers for Surge profiles.
//!
//! Rules (from https://manual.nssurge.com/overview/configuration.html):
//! - Full-line comments start with `#`, `;`, or `//`
//! - `#!…` is a **directive**, not a comment
//! - Inline comments require **at least one whitespace** before `#`, `;`, or `//`
//!   so `http://example.com` is not truncated

/// Strip an inline comment. Returns `(code, optional_comment_including_delimiter)`.
pub fn strip_inline_comment(line: &str) -> (&str, Option<&str>) {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        // //
        // Note: `//!REQUIREMENT ...` is a special end-of-line requirement form
        // (older Surge clients treat it as a normal // comment). Do NOT strip it
        // here — `split_requirement` handles it.
        if bytes[i] == b'/'
            && i + 1 < bytes.len()
            && bytes[i + 1] == b'/'
            && i > 0
            && is_ascii_space(bytes[i - 1])
        {
            let rest = &line[i..];
            if rest.len() >= 3
                && rest.as_bytes()[2] == b'!'
                && rest.to_ascii_lowercase().starts_with("//!requirement")
            {
                i += 1;
                continue;
            }
            let code = line[..i].trim_end();
            return (code, Some(line[i..].trim()));
        }
        // #
        // Do not treat `#!…` directives (REQUIREMENT / platform-only) as comments.
        if bytes[i] == b'#' && i > 0 && is_ascii_space(bytes[i - 1]) {
            if i + 1 < bytes.len() && bytes[i + 1] == b'!' {
                i += 1;
                continue;
            }
            let code = line[..i].trim_end();
            return (code, Some(line[i..].trim()));
        }
        // ;
        if bytes[i] == b';' && i > 0 && is_ascii_space(bytes[i - 1]) {
            let code = line[..i].trim_end();
            return (code, Some(line[i..].trim()));
        }
        i += 1;
    }
    (line, None)
}

#[inline]
fn is_ascii_space(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

/// True when a trimmed line is a pure comment (not a `#!` directive).
pub fn is_full_line_comment(trimmed: &str) -> bool {
    if trimmed.is_empty() {
        return true;
    }
    if trimmed.starts_with("#!") {
        return false;
    }
    trimmed.starts_with('#') || trimmed.starts_with(';') || trimmed.starts_with("//")
}

/// Split leading/trailing requirement markers from a logical line.
///
/// Supported forms:
/// - `DOMAIN,x,REJECT #!MACOS-ONLY`
/// - `Group = url, a, b #!REQUIREMENT CORE_VERSION<22`
/// - `#!REQUIREMENT CORE_VERSION>=22 Group = smart, a, b`
/// - `Group = url, a, b //!REQUIREMENT CORE_VERSION<22`
pub fn split_requirement(line: &str) -> (String, Option<String>) {
    let trimmed = line.trim();

    // Leading #!REQUIREMENT EXPR rest
    let upper_prefix = "#!REQUIREMENT";
    if trimmed.len() >= upper_prefix.len()
        && trimmed
            .get(..upper_prefix.len())
            .is_some_and(|s| s.eq_ignore_ascii_case(upper_prefix))
    {
        let rest = trimmed[upper_prefix.len()..].trim_start();
        if let Some((expr, code)) = split_leading_requirement(rest) {
            return (code, Some(format!("#!REQUIREMENT {expr}")));
        }
        return (String::new(), Some(format!("#!REQUIREMENT {rest}")));
    }

    // Trailing //!REQUIREMENT … (older clients treat //! as // comment)
    if let Some(idx) = find_trailing_marker(trimmed, "//!REQUIREMENT") {
        let code = trimmed[..idx].trim_end().to_string();
        let req = format!(
            "#!REQUIREMENT {}",
            trimmed[idx + "//!REQUIREMENT".len()..].trim()
        );
        return (code, Some(req));
    }
    if let Some(idx) = find_trailing_marker(trimmed, "//!requirement") {
        let code = trimmed[..idx].trim_end().to_string();
        let req = format!(
            "#!REQUIREMENT {}",
            trimmed[idx + "//!requirement".len()..].trim()
        );
        return (code, Some(req));
    }

    // Trailing #!REQUIREMENT / platform-only markers
    for marker in [
        "#!REQUIREMENT",
        "#!requirement",
        "#!MACOS-ONLY",
        "#!macos-only",
        "#!IOS-ONLY",
        "#!ios-only",
        "#!TVOS-ONLY",
        "#!tvos-only",
    ] {
        if let Some(idx) = find_trailing_marker(trimmed, marker) {
            let code = trimmed[..idx].trim_end().to_string();
            let req = trimmed[idx..].trim().to_string();
            // Normalize requirement keyword casing for REQUIREMENT form
            let req = if req.to_ascii_lowercase().starts_with("#!requirement") {
                format!("#!REQUIREMENT {}", req["#!requirement".len()..].trim())
            } else if req.eq_ignore_ascii_case("#!MACOS-ONLY") {
                "#!MACOS-ONLY".to_string()
            } else if req.eq_ignore_ascii_case("#!IOS-ONLY") {
                "#!IOS-ONLY".to_string()
            } else if req.eq_ignore_ascii_case("#!TVOS-ONLY") {
                "#!TVOS-ONLY".to_string()
            } else {
                req
            };
            return (code, Some(req));
        }
    }

    (trimmed.to_string(), None)
}

/// Whether a platform-only marker keeps its line off the running platform.
///
/// macOS keeps `#!MACOS-ONLY` lines; no supported platform keeps `#!IOS-ONLY`
/// or `#!TVOS-ONLY` lines. `#!REQUIREMENT` expressions are not evaluated and
/// never exclude a line.
pub fn requirement_excludes_current_platform(requirement: &str) -> bool {
    match requirement {
        "#!MACOS-ONLY" => !cfg!(target_os = "macos"),
        "#!IOS-ONLY" | "#!TVOS-ONLY" => true,
        _ => false,
    }
}

fn find_trailing_marker(s: &str, marker: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let m = marker.as_bytes();
    if m.is_empty() || bytes.len() < m.len() {
        return None;
    }
    // case-sensitive search first for //! forms; for #! use ascii case-insensitive
    let lower_s = s.to_ascii_lowercase();
    let lower_m = marker.to_ascii_lowercase();
    if let Some(idx) = lower_s.rfind(&lower_m)
        && (idx == 0 || is_ascii_space(bytes[idx - 1]))
    {
        return Some(idx);
    }
    None
}

fn split_leading_requirement(rest: &str) -> Option<(String, String)> {
    if let Some(idx) = index_config_start(rest) {
        let expr = rest[..idx].trim().to_string();
        let code = rest[idx..].trim().to_string();
        if !code.is_empty() {
            return Some((expr, code));
        }
    }
    None
}

fn index_config_start(s: &str) -> Option<usize> {
    let lower = s.to_ascii_lowercase();
    if let Some((index, _)) = lower.match_indices("#!include").find(|(index, marker)| {
        (*index == 0 || is_ascii_space(s.as_bytes()[index - 1]))
            && s.as_bytes()
                .get(index + marker.len())
                .is_none_or(|byte| is_ascii_space(*byte))
    }) {
        return Some(index);
    }
    // Named entry: " = "
    if let Some(eq) = s.find(" = ") {
        // Walk back to the start of the key token
        let before = &s[..eq];
        let key_start = before
            .rfind(|c: char| c.is_ascii_whitespace())
            .map(|i| i + 1)
            .unwrap_or(0);
        if key_start > 0 {
            return Some(key_start);
        }
        // If expression is empty-ish, still ok
        if key_start == 0 && eq > 0 {
            // entire thing might be "KEY = value" with no expr — treat as no leading req body
            return None;
        }
    }

    const RULE_PREFIXES: &[&str] = &[
        "DOMAIN-SUFFIX,",
        "DOMAIN-KEYWORD,",
        "DOMAIN-WILDCARD,",
        "DOMAIN-REGEX,",
        "DOMAIN-SET,",
        "GEOSITE,",
        "DOMAIN,",
        "IP-CIDR6,",
        "IP-CIDR,",
        "GEOIP,",
        "IP-ASN,",
        "USER-AGENT,",
        "URL-REGEX,",
        "PROCESS-NAME,",
        "PROCESS-PATH,",
        "PROCESS-CGROUP,",
        "MAC-ADDRESS,",
        "DEVICE-NAME,",
        "SRC-IP,",
        "SRC-PORT,",
        "IN-PORT,",
        "DEST-PORT,",
        "PROTOCOL,",
        "HOSTNAME-TYPE,",
        "SUBNET,",
        "SCRIPT,",
        "RULE-SET,",
        "AND,",
        "OR,",
        "NOT,",
        "SUB-RULE,",
        "FINAL,",
    ];
    let up = s.to_ascii_uppercase();
    let mut best: Option<usize> = None;
    for p in RULE_PREFIXES {
        if let Some(idx) = up.find(p) {
            best = Some(best.map_or(idx, |b| b.min(idx)));
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_not_comment() {
        let (code, c) =
            strip_inline_comment("proxy-test-url = http://www.gstatic.com/generate_204");
        assert!(c.is_none());
        assert!(code.contains("http://"));
    }

    #[test]
    fn inline_hash_comment() {
        let (code, c) = strip_inline_comment("dns-server = 8.8.8.8 # note");
        assert_eq!(code, "dns-server = 8.8.8.8");
        assert_eq!(c, Some("# note"));
    }

    #[test]
    fn inline_slash_comment() {
        let (code, c) = strip_inline_comment("dns-server = 8.8.8.8 // note");
        assert_eq!(code, "dns-server = 8.8.8.8");
        assert_eq!(c, Some("// note"));
    }

    #[test]
    fn macos_only_requirement() {
        let (code, req) = split_requirement("DOMAIN,reject.com,REJECT #!MACOS-ONLY");
        assert_eq!(code, "DOMAIN,reject.com,REJECT");
        assert_eq!(req.as_deref(), Some("#!MACOS-ONLY"));
    }

    #[test]
    fn leading_requirement() {
        let (code, req) =
            split_requirement("#!REQUIREMENT CORE_VERSION>=22 Group = smart, policyA, policyB");
        assert_eq!(code, "Group = smart, policyA, policyB");
        assert_eq!(req.as_deref(), Some("#!REQUIREMENT CORE_VERSION>=22"));
    }

    #[test]
    fn platform_only_requirements_follow_the_build_target() {
        assert_eq!(
            requirement_excludes_current_platform("#!MACOS-ONLY"),
            !cfg!(target_os = "macos")
        );
        assert!(requirement_excludes_current_platform("#!IOS-ONLY"));
        assert!(requirement_excludes_current_platform("#!TVOS-ONLY"));
        assert!(!requirement_excludes_current_platform(
            "#!REQUIREMENT CORE_VERSION>=22"
        ));
    }
}
