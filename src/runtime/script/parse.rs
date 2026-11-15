//! Parse `[Script]` / `[Scripting]` declarations.

use crate::runtime::url_pattern::UrlPattern;
use anyhow::{Context, Result, bail};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tracing::warn;

use crate::profile::{Entry, Profile};
use crate::runtime::provider::remote_cache::{
    self, RemoteCacheOptions, RemoteFetchPolicy, looks_like_url,
};

pub const SCRIPT_DEFAULT_TIMEOUT_SECS: u64 = 5;
pub const SCRIPT_DEFAULT_UPDATE_INTERVAL_SECS: u64 = 86_400;
pub const SCRIPT_DEFAULT_MAX_BODY: usize = 10 * 1024 * 1024;
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(SCRIPT_DEFAULT_TIMEOUT_SECS);
const DEFAULT_UPDATE_INTERVAL: Duration = Duration::from_secs(SCRIPT_DEFAULT_UPDATE_INTERVAL_SECS);
const DEFAULT_MAX_BODY: usize = SCRIPT_DEFAULT_MAX_BODY;
const HARD_MAX_BODY: usize = 32 * 1024 * 1024;
const MAX_REGEX_SIZE: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScriptEditorDefinition {
    pub parameters: Vec<[String; 2]>,
    pub raw_body: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScriptEditorInspection {
    pub definition: ScriptEditorDefinition,
    pub kind: &'static str,
    pub fields: BTreeMap<String, String>,
    pub source: Option<String>,
    pub source_kind: &'static str,
}

/// Inspect declarations without reading script files or evaluating JavaScript.
pub fn inspect_script_declaration(raw: &str) -> Result<ScriptEditorInspection> {
    if raw.trim().is_empty() || raw.contains(['\r', '\n', '\0']) {
        bail!("script declaration must be nonempty single-line text");
    }
    if constant_body(raw).is_some() {
        return Ok(ScriptEditorInspection {
            definition: ScriptEditorDefinition {
                parameters: Vec::new(),
                raw_body: Some(raw.into()),
            },
            kind: "rule",
            fields: BTreeMap::new(),
            source: None,
            source_kind: "inline",
        });
    }
    let options = parse_script_options(raw)?;
    if let Some(expression) = &options.cronexp {
        parse_cron(expression).map_err(|_| anyhow::anyhow!("invalid cron expression"))?;
    }
    let source = options.params.get("script-path").cloned();
    if source.as_ref().is_some_and(|path| path.trim().is_empty())
        || (source.is_none() && !looks_like_javascript(raw))
    {
        bail!("script-path is required");
    }
    let mut fields = options.params;
    fields
        .entry("type".into())
        .or_insert_with(|| options.kind.as_str().into());
    if matches!(
        options.kind,
        ScriptKind::HttpRequest | ScriptKind::HttpResponse
    ) && !fields.contains_key("pattern")
        && let Some(value) = fields.get("_value").cloned()
    {
        fields.insert("pattern".into(), value);
    }
    let definition = if source.is_none() {
        ScriptEditorDefinition {
            parameters: Vec::new(),
            raw_body: Some(raw.into()),
        }
    } else {
        ScriptEditorDefinition {
            parameters: parse_ordered_parameters(raw)?,
            raw_body: None,
        }
    };
    Ok(ScriptEditorInspection {
        definition,
        kind: options.kind.as_str(),
        fields,
        source_kind: match source.as_deref() {
            Some(path) if looks_like_url(path) => "remote",
            Some(_) => "local",
            None => "inline",
        },
        source,
    })
}

pub fn serialize_script_editor_definition(definition: &ScriptEditorDefinition) -> Result<String> {
    if let Some(raw) = &definition.raw_body {
        if !definition.parameters.is_empty() {
            bail!("raw script declarations cannot also contain parameters");
        }
        inspect_script_declaration(raw)?;
        crate::profile::serialize_script_source_definition(
            &crate::profile::ScriptSourceDefinition {
                name: "Example".into(),
                body: raw.clone(),
            },
        )
        .map_err(|error| anyhow::anyhow!(error))?;
        return Ok(raw.clone());
    }
    let mut tokens = Vec::new();
    for [key, value] in &definition.parameters {
        if key.is_empty()
            || key.trim() != key
            || key.contains([',', '=', '\r', '\n', '\0', '"', '\'', '#', ';'])
            || value.contains(['\r', '\n', '\0'])
        {
            bail!("invalid script parameter name or multiline value");
        }
        let encoded = if value.contains([',', '#', ';', '"', '\'']) || value.trim() != value {
            if !value.contains('"') {
                format!("\"{value}\"")
            } else if !value.contains('\'') {
                format!("'{value}'")
            } else {
                bail!("script value cannot be quoted without changing its meaning");
            }
        } else {
            value.clone()
        };
        tokens.push(format!("{key}={encoded}"));
    }
    let body = tokens.join(",");
    if parse_ordered_parameters(&body)? != definition.parameters {
        bail!("script fields cannot be represented without changing their meaning");
    }
    inspect_script_declaration(&body)?;
    let projection =
        crate::profile::script_profile_entries(&format!("[Script]\nExample = {body}\n"))
            .map_err(|error| anyhow::anyhow!(error))?;
    if projection.len() != 1
        || projection[0].definition.body != body
        || projection[0].requirement.is_some()
    {
        bail!("script fields cannot introduce comments or conditions");
    }
    Ok(body)
}

/// Five-field cron, still accepting the `0/10` step shorthand older parsers allowed.
pub(super) fn parse_cron(expression: &str) -> Result<croner::Cron, croner::errors::CronError> {
    croner::parser::CronParser::builder()
        .seconds(croner::parser::Seconds::Disallowed)
        .sloppy_ranges(true)
        .build()
        .parse(expression)
}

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
    JavaScript {
        source: String,
        origin: String,
    },
    /// A local `script-path` that could not be read when the profile loaded.
    Unavailable {
        error: String,
    },
}

#[derive(Debug, Clone)]
pub(crate) struct ScriptSourceContent {
    pub hash: blake3::Hash,
    pub bytes: usize,
}

#[derive(Debug, Clone)]
pub(crate) struct ScriptResource {
    pub source: String,
    pub module: Option<String>,
    pub update_interval: Duration,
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
    pub pattern: Option<UrlPattern>,
    pub requires_body: bool,
    pub max_size: usize,
    pub binary_body_mode: bool,
    pub full_header_mode: bool,
    pub cronexp: Option<String>,
    pub event_name: Option<String>,
    #[allow(dead_code)]
    pub local_path: Option<PathBuf>,
    pub source_content: Option<ScriptSourceContent>,
    pub resource: Option<ScriptResource>,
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
            source_content: None,
            resource: None,
        })
    }

    pub(crate) fn load_error(&self) -> Option<&str> {
        match &self.body {
            ScriptBody::Unavailable { error } => Some(error),
            _ => None,
        }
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
    load_scripts_inner(profile, base_dir, cache_opts, fetch_policy, false).await
}

pub(crate) async fn load_editor_scripts(
    profile: &Profile,
    base_dir: &Path,
    cache_opts: &RemoteCacheOptions,
    fetch_policy: &RemoteFetchPolicy,
) -> Result<Vec<ScriptDefinition>> {
    load_scripts_inner(profile, base_dir, cache_opts, fetch_policy, true).await
}

async fn load_scripts_inner(
    profile: &Profile,
    base_dir: &Path,
    cache_opts: &RemoteCacheOptions,
    fetch_policy: &RemoteFetchPolicy,
    editor: bool,
) -> Result<Vec<ScriptDefinition>> {
    let mut scripts = Vec::new();
    let mut total_bytes = 0usize;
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
            if editor {
                anyhow::ensure!(scripts.len() < 512, "Editor scripts exceed the count limit");
            }
            let mut definition = load_definition(name, body, base_dir, cache_opts, fetch_policy)
                .await
                .with_context(|| format!("script `{name}` on line {line}"))?;
            if let Some(resource) = &mut definition.resource {
                resource.module = entry.module().map(str::to_owned);
            }
            if editor {
                let bytes = definition
                    .source_content
                    .as_ref()
                    .map_or(body.len(), |source| source.bytes);
                total_bytes = total_bytes
                    .checked_add(bytes)
                    .context("Editor script size overflow")?;
                anyhow::ensure!(
                    total_bytes <= 64 * 1024 * 1024,
                    "Editor scripts exceed the size limit"
                );
            }
            scripts.push(definition);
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
            source_content: None,
            resource: None,
        });
    }

    let ParsedScriptOptions {
        params,
        kind,
        timeout,
        argument,
        engine,
        debug,
        requires_body,
        max_size,
        binary_body_mode,
        full_header_mode,
        cronexp,
        event_name,
        update_interval,
        pattern,
    } = parse_script_options(raw)?;

    let (body, local_path, source_content) = if let Some(path) = params.get("script-path") {
        match load_script_source(path, base_dir, update_interval, cache_opts, fetch_policy).await {
            Ok(loaded) => loaded,
            // An unreadable local file disables only this script; the rest of the
            // profile keeps working and each invocation reports the failure.
            Err(error) if !looks_like_url(path) => {
                let error = format!("{error:#}");
                warn!(script = %name, error = %error, "Failed to load script");
                (
                    ScriptBody::Unavailable { error },
                    Some(remote_cache::resolve_local(base_dir, path)),
                    None,
                )
            }
            Err(error) => return Err(error),
        }
    } else if looks_like_javascript(raw) {
        (
            ScriptBody::JavaScript {
                source: raw.to_string(),
                origin: format!("inline:{name}"),
            },
            None,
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
        source_content,
        resource: params.get("script-path").map(|source| ScriptResource {
            source: source.clone(),
            module: None,
            update_interval,
        }),
    })
}

struct ParsedScriptOptions {
    params: BTreeMap<String, String>,
    kind: ScriptKind,
    timeout: Duration,
    argument: Option<String>,
    engine: ScriptEnginePref,
    debug: bool,
    requires_body: bool,
    max_size: usize,
    binary_body_mode: bool,
    full_header_mode: bool,
    cronexp: Option<String>,
    event_name: Option<String>,
    update_interval: Duration,
    pattern: Option<UrlPattern>,
}

fn parse_script_options(raw: &str) -> Result<ParsedScriptOptions> {
    let params = match parse_parameters(raw) {
        Ok(params) => params,
        Err(_) if is_inline_javascript(raw) => BTreeMap::new(),
        Err(error) => return Err(error),
    };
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
        Some(pattern) => Some(UrlPattern::new(compile_regex(pattern)?)),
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

    Ok(ParsedScriptOptions {
        params,
        kind,
        timeout,
        argument,
        engine,
        debug,
        requires_body,
        max_size,
        binary_body_mode,
        full_header_mode,
        cronexp,
        event_name,
        update_interval,
        pattern,
    })
}

async fn load_script_source(
    path: &str,
    base_dir: &Path,
    update_interval: Duration,
    cache_opts: &RemoteCacheOptions,
    fetch_policy: &RemoteFetchPolicy,
) -> Result<(ScriptBody, Option<PathBuf>, Option<ScriptSourceContent>)> {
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
    let content = Some(ScriptSourceContent {
        hash: blake3::hash(source.as_bytes()),
        bytes: source.len(),
    });
    if let Some(body) = constant_body(source.trim()) {
        return Ok((body, (!looks_like_url(path)).then_some(resolved), content));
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
        content,
    ))
}

/// List DNS declarations using the same parameter grammar, without loading sources.
pub fn dns_script_names(profile: &Profile) -> Vec<String> {
    let mut names = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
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
            if name.trim().is_empty() || !seen.insert(name.to_ascii_lowercase()) {
                continue;
            }
            if let Ok(params) = parse_parameters(body)
                && params.get("type").is_some_and(|kind| {
                    ScriptKind::parse(kind).is_ok_and(|kind| kind == ScriptKind::Dns)
                })
            {
                names.push(name.clone());
            }
        }
    }
    names
}

#[cfg(test)]
mod editor_tests {
    use super::*;

    #[test]
    fn editor_codec_preserves_order_repetitions_quotes_and_legacy_semantics() {
        for body in [
            "type=dns,script-path=resolver.js,argument=\"one,two\",argument='three=four',timeout=2.5",
            "type=cron,cronexp=\"0 5,17 * * *\",script-path=cron.js",
            "http-response ^https://example.test script-path=response.js,requires-body=yes",
            "true",
            "const result = true; $done(result);",
        ] {
            let info = inspect_script_declaration(body).unwrap();
            let encoded = serialize_script_editor_definition(&info.definition).unwrap();
            let roundtrip = inspect_script_declaration(&encoded).unwrap();
            assert_eq!(roundtrip.kind, info.kind);
            assert_eq!(roundtrip.fields, info.fields);
            assert_eq!(roundtrip.definition, info.definition);
        }
        let info = inspect_script_declaration(
            "type=dns,script-path=resolver.js,argument=first,argument=last",
        )
        .unwrap();
        assert_eq!(
            info.definition
                .parameters
                .iter()
                .filter(|pair| pair[0] == "argument")
                .count(),
            2
        );
        assert_eq!(info.fields["argument"], "last");
    }

    #[test]
    fn inspector_validates_metadata_without_reading_or_running_sources() {
        for body in [
            "type=unknown,script-path=missing.js",
            "type=dns,script-path=",
            "type=http-request,script-path=missing.js",
            "type=http-request,pattern=[,script-path=missing.js",
            "type=cron,cronexp=invalid,script-path=missing.js",
            "type=event,script-path=missing.js",
            "type=dns,script-path=missing.js,requires-body=invalid",
        ] {
            assert!(inspect_script_declaration(body).is_err(), "accepted {body}");
        }
        assert!(inspect_script_declaration("type=event,event-name=network-changed,script-path=https://scripts.example.test/event.js").is_ok());
        let profile = crate::profile::parse_str("[Script]\nFirst = type=cron,cronexp=\"* * * * *\",script-path=missing.js\nFIRST = type=dns,script-path=missing.js\nResolver = type=dns,script-path=missing.js\nresolver = type=dns,script-path=other.js\n",&crate::profile::ParseOptions::default()).unwrap();
        assert_eq!(dns_script_names(&profile), ["Resolver"]);
    }

    #[tokio::test]
    async fn inline_javascript_and_malformed_parameter_declarations_remain_distinct() {
        for body in [
            "$done({});",
            "const value = 1; $done({value});",
            "function run() { $done({}); } run();",
        ] {
            let inspection = inspect_script_declaration(body).unwrap();
            assert_eq!(inspection.kind, "generic");
            assert_eq!(inspection.definition.raw_body.as_deref(), Some(body));
            let source = format!("[Script]\nExample = {body}\n");
            let profile =
                crate::profile::parse_str(&source, &crate::profile::ParseOptions::default())
                    .unwrap();
            let scripts = load_scripts(
                &profile,
                Path::new("."),
                &RemoteCacheOptions {
                    cache_writes: false,
                    ..Default::default()
                },
                &RemoteFetchPolicy::default(),
            )
            .await
            .unwrap();
            assert_eq!(scripts.len(), 1);
            assert!(
                matches!(&scripts[0].body, ScriptBody::JavaScript { source, .. } if source == body)
            );
        }
        for body in [
            "type=generic,argument='$done({});',broken",
            "script-path=missing.js,argument='$done({});',broken",
            "http-request ^https://example.test script-path=missing.js,argument='$done({});',broken",
        ] {
            assert!(inspect_script_declaration(body).is_err());
        }
    }
}

pub(super) fn editor_options(raw: &str) -> Result<(bool, bool, Option<String>)> {
    let options = parse_script_options(raw)?;
    Ok((
        options.binary_body_mode,
        options.full_header_mode,
        options.event_name,
    ))
}

pub(super) fn constant_body(raw: &str) -> Option<ScriptBody> {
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

fn is_inline_javascript(raw: &str) -> bool {
    // A malformed parameter/legacy declaration must not turn into executable
    // JavaScript just because an argument happens to contain `$done`.
    let parameter_head = raw.split_once('=').is_some_and(|(key, _)| {
        let key = key.trim();
        !key.is_empty()
            && key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    });
    looks_like_javascript(raw) && !parameter_head && split_legacy(raw).0.is_none()
}

fn parse_parameters(raw: &str) -> Result<BTreeMap<String, String>> {
    Ok(parse_ordered_parameters(raw)?
        .into_iter()
        .map(|[key, value]| (key.to_ascii_lowercase(), value))
        .collect())
}

fn parse_ordered_parameters(raw: &str) -> Result<Vec<[String; 2]>> {
    let mut params = Vec::new();
    let (head, tail) = split_legacy(raw);
    if let Some(head) = head {
        let mut parts = head.splitn(3, char::is_whitespace);
        if let Some(kind) = parts.next() {
            params.push(["type".into(), kind.to_string()]);
        }
        if let Some(value) = parts.next() {
            params.push(["_value".into(), value.to_string()]);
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

fn parse_kv_list(raw: &str, params: &mut Vec<[String; 2]>) -> Result<()> {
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

fn take_kv(token: &str, params: &mut Vec<[String; 2]>) -> Result<()> {
    let token = token.trim();
    if token.is_empty() {
        return Ok(());
    }
    let Some((key, value)) = token.split_once('=') else {
        bail!("script parameter `{token}` is not key=value");
    };
    let key = key.trim();
    if key.is_empty() {
        bail!("script parameter is missing a name");
    }
    params.push([key.to_string(), unquote(value.trim())]);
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

pub(super) fn parse_update_interval(value: &str) -> Result<Duration> {
    let seconds: i64 = value
        .parse()
        .with_context(|| format!("invalid script-update-interval `{value}`"))?;
    Ok(match seconds {
        // Zero means "not set" and uses the default; negative stops automatic refresh.
        0 => DEFAULT_UPDATE_INTERVAL,
        1.. => Duration::from_secs(seconds.unsigned_abs()),
        _ => Duration::from_secs(u64::MAX / 4),
    })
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

    #[test]
    fn zero_update_interval_uses_the_default_period() {
        assert_eq!(parse_update_interval("0").unwrap(), DEFAULT_UPDATE_INTERVAL);
        assert_eq!(
            parse_update_interval("60").unwrap(),
            Duration::from_secs(60)
        );
        assert_eq!(
            parse_update_interval("-1").unwrap(),
            Duration::from_secs(u64::MAX / 4)
        );
        assert!(parse_update_interval("daily").is_err());
    }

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
