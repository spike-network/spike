//! Parse `[Script]` / `[Scripting]` declarations.

use anyhow::{Context, Result, bail};
use regex::Regex;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::profile::{Entry, Profile};
use crate::runtime::provider::remote_cache::{
    self, RemoteCacheOptions, RemoteFetchPolicy, looks_like_url,
};

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_UPDATE_INTERVAL: Duration = Duration::from_secs(86_400);
const DEFAULT_MAX_BODY: usize = 1024 * 1024;
const HARD_MAX_BODY: usize = 32 * 1024 * 1024;
const MAX_REGEX_SIZE: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScriptKind {
    HttpRequest,
    HttpResponse,
    Rule,
    Dns,
    Event,
    Cron,
    Generic,
}

impl ScriptKind {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::HttpRequest => "http-request",
            Self::HttpResponse => "http-response",
            Self::Rule => "rule",
            Self::Dns => "dns",
            Self::Event => "event",
            Self::Cron => "cron",
            Self::Generic => "generic",
        }
    }

    fn parse(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "http-request" => Ok(Self::HttpRequest),
            "http-response" => Ok(Self::HttpResponse),
            "rule" => Ok(Self::Rule),
            "dns" => Ok(Self::Dns),
            "event" => Ok(Self::Event),
            "cron" => Ok(Self::Cron),
            "generic" | "" => Ok(Self::Generic),
            other => bail!("unknown script type `{other}`"),
        }
    }

    /// HTTP API `mock_type`: empty defaults to cron.
    pub(crate) fn parse_mock(value: &str) -> Result<Self> {
        if value.trim().is_empty() {
            return Ok(Self::Cron);
        }
        Self::parse(value)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScriptEnginePref {
    Auto,
    Jsc,
    WebView,
}

impl ScriptEnginePref {
    fn parse(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "auto" | "" => Ok(Self::Auto),
            "jsc" => Ok(Self::Jsc),
            "webview" => Ok(Self::WebView),
            other => bail!("unknown script engine `{other}`"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ScriptBody {
    Constant(bool),
    SpikeEval(String),
    JavaScript { source: String, origin: String },
}

#[derive(Debug, Clone)]
pub(crate) struct ScriptDefinition {
    pub name: String,
    pub kind: ScriptKind,
    pub body: ScriptBody,
    pub timeout: Duration,
    pub argument: Option<String>,
    #[allow(dead_code)]
    pub engine: ScriptEnginePref,
    #[allow(dead_code)]
    pub debug: bool,
    pub pattern: Option<Regex>,
    pub requires_body: bool,
    pub max_size: usize,
    pub binary_body_mode: bool,
    pub full_header_mode: bool,
    pub cronexp: Option<String>,
    pub event_name: Option<String>,
    #[allow(dead_code)]
    pub local_path: Option<PathBuf>,
}

impl ScriptDefinition {
    pub(crate) fn temporary(source: String, kind: ScriptKind, timeout: Duration) -> Result<Self> {
        const MAX_SCRIPT_TEXT: usize = 256 * 1024;
        if source.len() > MAX_SCRIPT_TEXT {
            bail!("script_text exceeds {MAX_SCRIPT_TEXT} bytes");
        }
        if source.trim().is_empty() {
            bail!("script_text is required");
        }
        Ok(Self {
            name: "<script_text>".into(),
            kind,
            body: ScriptBody::JavaScript {
                source,
                origin: "http-api".into(),
            },
            timeout,
            argument: None,
            engine: ScriptEnginePref::Auto,
            debug: false,
            pattern: None,
            requires_body: false,
            max_size: DEFAULT_MAX_BODY,
            binary_body_mode: false,
            full_header_mode: false,
            cronexp: (kind == ScriptKind::Cron).then(|| "* * * * *".into()),
            event_name: None,
            local_path: None,
        })
    }

    pub(crate) fn matches_url(&self, url: &str) -> bool {
        self.pattern
            .as_ref()
            .is_some_and(|pattern| pattern.is_match(url))
    }
}

pub(crate) async fn load_scripts(
    profile: &Profile,
    base_dir: &Path,
    cache_opts: &RemoteCacheOptions,
    fetch_policy: &RemoteFetchPolicy,
) -> Result<Vec<ScriptDefinition>> {
    let mut scripts = Vec::new();
    for section in profile.sections.iter().filter(|section| {
        section.name.eq_ignore_ascii_case("Script")
            || section.name.eq_ignore_ascii_case("Scripting")
    }) {
        for entry in &section.entries {
            let Entry::Named {
                name, body, line, ..
            } = entry
            else {
                continue;
            };
            if name.trim().is_empty() {
                continue;
            }
            scripts.push(
                load_definition(name, body, base_dir, cache_opts, fetch_policy)
                    .await
                    .with_context(|| format!("script `{name}` on line {line}"))?,
            );
        }
    }
    Ok(scripts)
}

async fn load_definition(
    name: &str,
    raw: &str,
    base_dir: &Path,
    cache_opts: &RemoteCacheOptions,
    fetch_policy: &RemoteFetchPolicy,
) -> Result<ScriptDefinition> {
    let raw = raw.trim();
    if raw.is_empty() {
        bail!("script body is empty");
    }
    if let Some(body) = constant_body(raw) {
        return Ok(ScriptDefinition {
            name: name.to_string(),
            kind: ScriptKind::Rule,
            body,
            timeout: DEFAULT_TIMEOUT,
            argument: None,
            engine: ScriptEnginePref::Auto,
            debug: false,
            pattern: None,
            requires_body: false,
            max_size: DEFAULT_MAX_BODY,
            binary_body_mode: false,
            full_header_mode: false,
            cronexp: None,
            event_name: None,
            local_path: None,
        });
    }

    let params = parse_parameters(raw)?;
    let kind = ScriptKind::parse(params.get("type").map(String::as_str).unwrap_or(""))?;
    let timeout = parse_timeout(params.get("timeout").map(String::as_str))?;
    let argument = params.get("argument").cloned();
    let engine = ScriptEnginePref::parse(params.get("engine").map(String::as_str).unwrap_or(""))?;
    let debug = parse_bool(params.get("debug").map(String::as_str), false)?;
    let requires_body = parse_bool(params.get("requires-body").map(String::as_str), false)?;
    let max_size = parse_max_size(params.get("max-size").map(String::as_str))?;
    let binary_body_mode = parse_bool(params.get("binary-body-mode").map(String::as_str), false)?;
    let full_header_mode = parse_bool(params.get("full-header-mode").map(String::as_str), false)?;
    let cronexp = params.get("cronexp").cloned();
    let event_name = params.get("event-name").cloned();
    let update_interval = params
        .get("script-update-interval")
        .map(|value| parse_update_interval(value))
        .transpose()?
        .unwrap_or(DEFAULT_UPDATE_INTERVAL);
    let pattern = match params.get("pattern").map(String::as_str).or(params
        .get("_value")
        .map(String::as_str)
        .filter(|_| matches!(kind, ScriptKind::HttpRequest | ScriptKind::HttpResponse)))
    {
        Some(pattern) => Some(compile_regex(pattern)?),
        None if matches!(kind, ScriptKind::HttpRequest | ScriptKind::HttpResponse) => {
            bail!("http-request/http-response scripts require pattern")
        }
        None => None,
    };
    if kind == ScriptKind::Cron && cronexp.as_ref().is_none_or(|value| value.trim().is_empty()) {
        bail!("cron scripts require cronexp");
    }
    if kind == ScriptKind::Event
        && event_name
            .as_ref()
            .is_none_or(|value| value.trim().is_empty())
    {
        bail!("event scripts require event-name");
    }

    let (body, local_path) = if let Some(path) = params.get("script-path") {
        load_script_source(path, base_dir, update_interval, cache_opts, fetch_policy).await?
    } else if looks_like_javascript(raw) {
        (
            ScriptBody::JavaScript {
                source: raw.to_string(),
                origin: format!("inline:{name}"),
            },
            None,
        )
    } else {
        bail!("script-path is required");
    };

    Ok(ScriptDefinition {
        name: name.to_string(),
        kind,
        body,
        timeout,
        argument,
        engine,
        debug,
        pattern,
        requires_body,
        max_size,
        binary_body_mode,
        full_header_mode,
        cronexp,
        event_name,
        local_path,
    })
}

async fn load_script_source(
    path: &str,
    base_dir: &Path,
    update_interval: Duration,
    cache_opts: &RemoteCacheOptions,
    fetch_policy: &RemoteFetchPolicy,
) -> Result<(ScriptBody, Option<PathBuf>)> {
    let (source, resolved) = remote_cache::load_text_with_policy(
        path,
        base_dir,
        "scripts",
        "script",
        update_interval,
        cache_opts,
        fetch_policy,
    )
    .await
    .with_context(|| {
        if looks_like_url(path) {
            format!(
                "load remote script {}",
                crate::runtime::display_remote_resource(path)
            )
        } else {
            format!("load script `{path}`")
        }
    })?;
    if let Some(body) = constant_body(source.trim()) {
        return Ok((body, (!looks_like_url(path)).then_some(resolved)));
    }
    Ok((
        ScriptBody::JavaScript {
            source,
            origin: if looks_like_url(path) {
                crate::runtime::display_remote_resource(path)
            } else {
                resolved.display().to_string()
            },
        },
        (!looks_like_url(path)).then_some(resolved),
    ))
}

/// List DNS declarations using the same parameter grammar, without loading sources.
pub fn dns_script_names(profile: &Profile) -> Vec<String> {
    let mut names = Vec::new();
    for section in profile
        .sections
        .iter()
        .filter(|section| matches!(section.name.as_str(), "Script" | "Scripting"))
    {
        for entry in &section.entries {
            let (name, body) = match entry {
                Entry::Named { name, body, .. } => (name, body),
                Entry::KeyValue { key, value, .. } => (key, value),
                _ => continue,
            };
            if let Ok(params) = parse_parameters(body)
                && params.get("type").is_some_and(|kind| {
                    ScriptKind::parse(kind).is_ok_and(|kind| kind == ScriptKind::Dns)
                })
                && !names.contains(name)
            {
                names.push(name.clone());
            }
        }
    }
    names
}

fn constant_body(raw: &str) -> Option<ScriptBody> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("spike-eval:") {
        return Some(ScriptBody::SpikeEval(rest.to_string()));
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower == "true"
        || lower == "$done(true)"
        || lower == "$done(true);"
        || lower == "return true"
        || lower == "return true;"
    {
        return Some(ScriptBody::Constant(true));
    }
    if lower == "false"
        || lower == "$done(false)"
        || lower == "$done(false);"
        || lower == "return false"
        || lower == "return false;"
    {
        return Some(ScriptBody::Constant(false));
    }
    None
}

fn looks_like_javascript(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    lower.contains("$done")
        || lower.contains("function")
        || lower.contains("const ")
        || lower.contains("let ")
        || lower.contains("=>")
}

fn parse_parameters(raw: &str) -> Result<BTreeMap<String, String>> {
    let mut params = BTreeMap::new();
    let (head, tail) = split_legacy(raw);
    if let Some(head) = head {
        let mut parts = head.splitn(3, char::is_whitespace);
        if let Some(kind) = parts.next() {
            params.insert("type".into(), kind.to_string());
        }
        if let Some(value) = parts.next() {
            params.insert("_value".into(), value.to_string());
        }
        parse_kv_list(parts.next().unwrap_or(""), &mut params)?;
        parse_kv_list(tail, &mut params)?;
    } else {
        parse_kv_list(raw, &mut params)?;
    }
    Ok(params)
}

fn split_legacy(raw: &str) -> (Option<&str>, &str) {
    let first = raw.split_whitespace().next().unwrap_or("");
    if matches!(
        first.to_ascii_lowercase().as_str(),
        "http-request" | "http-response" | "rule" | "dns" | "event" | "cron" | "generic"
    ) && !raw.contains('=')
        || first.eq_ignore_ascii_case("http-request")
        || first.eq_ignore_ascii_case("http-response")
    {
        if raw.contains('=') && raw.to_ascii_lowercase().starts_with("type=") {
            return (None, raw);
        }
        if first.eq_ignore_ascii_case("http-request")
            || first.eq_ignore_ascii_case("http-response")
            || first.eq_ignore_ascii_case("cron")
            || first.eq_ignore_ascii_case("event")
            || first.eq_ignore_ascii_case("rule")
            || first.eq_ignore_ascii_case("dns")
            || first.eq_ignore_ascii_case("generic")
        {
            return (Some(raw), "");
        }
    }
    (None, raw)
}

fn parse_kv_list(raw: &str, params: &mut BTreeMap<String, String>) -> Result<()> {
    if raw.trim().is_empty() {
        return Ok(());
    }
    let mut current = String::new();
    let mut quoted = None::<char>;
    for ch in raw.chars() {
        match (quoted, ch) {
            (None, ',') => {
                take_kv(&current, params)?;
                current.clear();
            }
            (None, '"' | '\'') => {
                quoted = Some(ch);
                current.push(ch);
            }
            (Some(mark), ch) if ch == mark => {
                quoted = None;
                current.push(ch);
            }
            _ => current.push(ch),
        }
    }
    take_kv(&current, params)?;
    Ok(())
}

fn take_kv(token: &str, params: &mut BTreeMap<String, String>) -> Result<()> {
    let token = token.trim();
    if token.is_empty() {
        return Ok(());
    }
    let Some((key, value)) = token.split_once('=') else {
        bail!("script parameter `{token}` is not key=value");
    };
    let key = key.trim().to_ascii_lowercase();
    if key.is_empty() {
        bail!("script parameter is missing a name");
    }
    params.insert(key, unquote(value.trim()));
    Ok(())
}

fn unquote(value: &str) -> String {
    if (value.starts_with('"') && value.ends_with('"') && value.len() >= 2)
        || (value.starts_with('\'') && value.ends_with('\'') && value.len() >= 2)
    {
        value[1..value.len() - 1].to_string()
    } else {
        value.to_string()
    }
}

fn parse_timeout(value: Option<&str>) -> Result<Duration> {
    let Some(value) = value else {
        return Ok(DEFAULT_TIMEOUT);
    };
    let seconds: f64 = value
        .parse()
        .with_context(|| format!("invalid script timeout `{value}`"))?;
    if seconds <= 0.0 {
        bail!("script timeout must be positive");
    }
    Ok(Duration::from_secs_f64(seconds.min(24.0 * 3600.0)))
}

fn parse_update_interval(value: &str) -> Result<Duration> {
    let seconds: i64 = value
        .parse()
        .with_context(|| format!("invalid script-update-interval `{value}`"))?;
    if seconds < 0 {
        return Ok(Duration::from_secs(u64::MAX / 4));
    }
    Ok(Duration::from_secs(seconds.max(1) as u64))
}

fn parse_max_size(value: Option<&str>) -> Result<usize> {
    let Some(value) = value else {
        return Ok(DEFAULT_MAX_BODY);
    };
    let parsed: i64 = value
        .parse()
        .with_context(|| format!("invalid max-size `{value}`"))?;
    if parsed < 0 {
        return Ok(HARD_MAX_BODY);
    }
    Ok((parsed as usize).min(HARD_MAX_BODY))
}

fn parse_bool(value: Option<&str>, default: bool) -> Result<bool> {
    let Some(value) = value else {
        return Ok(default);
    };
    match value.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        other => bail!("invalid boolean `{other}`"),
    }
}

fn compile_regex(pattern: &str) -> Result<Regex> {
    regex::RegexBuilder::new(pattern)
        .size_limit(MAX_REGEX_SIZE)
        .dfa_size_limit(MAX_REGEX_SIZE)
        .build()
        .with_context(|| format!("invalid script pattern `{pattern}`"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{ParseOptions, parse_str};

    #[tokio::test]
    async fn parses_named_http_script_and_inline_rule_constant() {
        let dir = std::env::temp_dir().join(format!(
            "spike-script-parse-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("req.js");
        std::fs::write(&path, "$done({abort:true});\n").unwrap();
        let profile = parse_str(
            &format!(
                "[Script]\n\
                 block = type=http-request,pattern=^https://ads\\.example\\.test,script-path={},requires-body=true\n\
                 allow = true\n",
                path.display()
            ),
            &ParseOptions::default(),
        )
        .unwrap();
        let scripts = load_scripts(
            &profile,
            &dir,
            &RemoteCacheOptions {
                cache_writes: false,
                allow_stale_on_error: false,
                ..RemoteCacheOptions::default()
            },
            &RemoteFetchPolicy::default(),
        )
        .await
        .unwrap();
        assert_eq!(scripts[0].kind, ScriptKind::HttpRequest);
        assert!(scripts[0].requires_body);
        assert!(matches!(scripts[0].body, ScriptBody::JavaScript { .. }));
        assert_eq!(scripts[1].kind, ScriptKind::Rule);
        assert_eq!(scripts[1].body, ScriptBody::Constant(true));
        let _ = std::fs::remove_dir_all(dir);
    }
}
