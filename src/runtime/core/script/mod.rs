//! Bounded JavaScript scripting compatible with the public Surge script surface.

mod editor;
mod editor_logs;
#[cfg(feature = "scripting")]
mod engine;
#[cfg(not(feature = "scripting"))]
#[path = "engine_disabled.rs"]
mod engine;
#[cfg(feature = "scripting")]
mod http_client;
#[cfg_attr(not(feature = "scripting"), allow(dead_code))]
mod parse;
mod source_binding;
mod source_editor;
pub use source_binding::read_editor_script_binding;
#[cfg_attr(not(feature = "scripting"), allow(dead_code))]
mod store;

use crate::profile::Profile;
use crate::runtime::provider::remote_cache::{RemoteCacheOptions, RemoteFetchPolicy};
use anyhow::{Context, Result, bail};
use base64::Engine as _;
use serde_json::{Map, Value};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime};
use tracing::{debug, warn};

pub use editor::{
    ScriptEditorEvaluationRequest, ScriptEditorEvaluationResult, script_editor_mock_environment,
};
pub use engine::ScriptFeature;
pub(crate) use engine::{ScriptInput, ScriptOutput, ScriptRuntime, next_request_id};
pub use parse::{
    SCRIPT_DEFAULT_MAX_BODY, SCRIPT_DEFAULT_TIMEOUT_SECS, SCRIPT_DEFAULT_UPDATE_INTERVAL_SECS,
    ScriptEditorDefinition, ScriptEditorInspection, dns_script_names, inspect_script_declaration,
    serialize_script_editor_definition,
};
pub(crate) use parse::{ScriptDefinition, ScriptKind, load_scripts};
pub(crate) use source_editor::read_remote_script_source;
pub use source_editor::{
    ScriptSourceCopyPlan, ScriptSourceCopyRequest, ScriptSourceDocument, ScriptSourceEditPlan,
    ScriptSourceReadRequest, plan_script_source_copy, plan_script_source_edit, read_script_source,
    validate_script_source_syntax,
};
pub(crate) use store::ScriptStore;

#[cfg(feature = "scripting")]
pub(super) const MAX_BINARY_BODY_BYTES: usize = 4 * 1024 * 1024;

pub(crate) use crate::runtime::router::{
    DnsScriptResult, HttpScriptRequestResult, HttpScriptResponseResult, MockHttpResponse,
};

/// Bodies held by HTTP scripts that are waiting for a session or running.
/// Past this budget a script is skipped and the message passes unchanged, so a
/// burst of large bodies cannot exhaust memory.
const MAX_SCRIPT_BODY_BYTES: usize = 128 * 1024 * 1024;

static SCRIPT_BODY_BYTES: AtomicUsize = AtomicUsize::new(0);

/// A share of the script body budget, returned when dropped.
struct BodyReservation<'a> {
    counter: &'a AtomicUsize,
    bytes: usize,
}

impl<'a> BodyReservation<'a> {
    fn reserve(counter: &'a AtomicUsize, bytes: usize, limit: usize) -> Option<Self> {
        let mut current = counter.load(Ordering::Relaxed);
        loop {
            let next = current.checked_add(bytes).filter(|next| *next <= limit)?;
            match counter.compare_exchange_weak(current, next, Ordering::AcqRel, Ordering::Relaxed)
            {
                Ok(_) => return Some(Self { counter, bytes }),
                Err(actual) => current = actual,
            }
        }
    }
}

impl Drop for BodyReservation<'_> {
    fn drop(&mut self) {
        self.counter.fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

fn reserve_script_body(
    script: &ScriptDefinition,
    body: Option<&[u8]>,
) -> Option<BodyReservation<'static>> {
    let bytes = body.map_or(0, <[u8]>::len);
    let reservation = BodyReservation::reserve(&SCRIPT_BODY_BYTES, bytes, MAX_SCRIPT_BODY_BYTES);
    if reservation.is_none() {
        warn!(
            script = %script.name,
            bytes,
            "Script skipped: bodies waiting for scripts exceed 128 MB"
        );
    }
    reservation
}

impl ScriptRuntime {
    pub(crate) async fn load(
        profile: &Profile,
        base_dir: &Path,
        store: Arc<ScriptStore>,
        cache_opts: &RemoteCacheOptions,
        fetch_policy: &RemoteFetchPolicy,
        generation: u64,
    ) -> Result<Arc<Self>> {
        Self::load_with_mode(
            profile,
            base_dir,
            store,
            cache_opts,
            fetch_policy,
            generation,
            false,
        )
        .await
    }

    pub(crate) async fn load_for_editor(
        profile: &Profile,
        base_dir: &Path,
        store: Arc<ScriptStore>,
        cache_opts: &RemoteCacheOptions,
        fetch_policy: &RemoteFetchPolicy,
        generation: u64,
    ) -> Result<Arc<Self>> {
        Self::load_with_mode(
            profile,
            base_dir,
            store,
            cache_opts,
            fetch_policy,
            generation,
            true,
        )
        .await
    }

    async fn load_with_mode(
        profile: &Profile,
        base_dir: &Path,
        store: Arc<ScriptStore>,
        cache_opts: &RemoteCacheOptions,
        fetch_policy: &RemoteFetchPolicy,
        generation: u64,
        editor: bool,
    ) -> Result<Arc<Self>> {
        #[cfg(not(feature = "scripting"))]
        if profile.sections.iter().any(|section| {
            (section.name.eq_ignore_ascii_case("Script")
                || section.name.eq_ignore_ascii_case("Scripting"))
                && !section.entries.is_empty()
        }) {
            bail!("JavaScript scripting support is disabled in this build");
        }
        let scripts = if editor {
            parse::load_editor_scripts(profile, base_dir, cache_opts, fetch_policy).await?
        } else {
            load_scripts(profile, base_dir, cache_opts, fetch_policy).await?
        };
        Ok(Arc::new(Self::new(scripts, store, generation)))
    }

    pub(crate) async fn run_http_request(
        &self,
        url: &str,
        method: &str,
        headers: &[(String, String)],
        body: Option<&[u8]>,
    ) -> Result<Option<HttpScriptRequestResult>> {
        let Some(script) = self.first_matching(ScriptKind::HttpRequest, url) else {
            return Ok(None);
        };
        if let Some(error) = script.load_error() {
            // Like a script that finishes without a result, the message passes unchanged.
            debug!(script = %script.name, error, "Failed to load script");
            return Ok(None);
        }
        let Some(_reservation) = reserve_script_body(script, body) else {
            return Ok(None);
        };
        let input = ScriptInput {
            request: Some(http_request_object(
                url,
                method,
                headers,
                body,
                script.full_header_mode,
                script.binary_body_mode,
            )),
            ..ScriptInput::default()
        };
        let output = self.evaluate(script, input).await?;
        Ok(Some(parse_http_request_result(
            url,
            headers,
            body,
            script,
            &output.value,
        )?))
    }

    pub(crate) async fn run_http_response(
        &self,
        url: &str,
        status: u16,
        headers: &[(String, String)],
        body: Option<&[u8]>,
        trailers: &[(String, String)],
    ) -> Result<Option<HttpScriptResponseResult>> {
        let Some(script) = self.first_matching(ScriptKind::HttpResponse, url) else {
            return Ok(None);
        };
        if let Some(error) = script.load_error() {
            // Like a script that finishes without a result, the message passes unchanged.
            debug!(script = %script.name, error, "Failed to load script");
            return Ok(None);
        }
        let Some(_reservation) = reserve_script_body(script, body) else {
            return Ok(None);
        };
        let mut response = http_response_object(
            status,
            headers,
            body,
            script.full_header_mode,
            script.binary_body_mode,
        );
        if script.requires_body
            && let Value::Object(object) = &mut response
        {
            object.insert(
                "trailers".into(),
                encode_headers(trailers, script.full_header_mode),
            );
        }
        let input = ScriptInput {
            request: Some(serde_json::json!({ "url": url, "id": next_request_id() })),
            response: Some(response),
            ..ScriptInput::default()
        };
        let output = self.evaluate(script, input).await?;
        Ok(Some(parse_http_response_result(script, &output.value)?))
    }

    pub(crate) async fn run_dns(
        &self,
        name: &str,
        domain: &str,
    ) -> Result<Option<DnsScriptResult>> {
        let Some(script) = self.find(name) else {
            bail!("DNS script `{name}` is not defined");
        };
        if script.kind != ScriptKind::Dns {
            bail!("script `{name}` is not a dns script");
        }
        let output = self
            .evaluate(
                script,
                ScriptInput {
                    domain: Some(domain.to_string()),
                    ..ScriptInput::default()
                },
            )
            .await?;
        parse_dns_result(&output.value)
    }

    pub async fn evaluate_text(
        &self,
        source: &str,
        mock_type: &str,
        timeout: Option<Duration>,
    ) -> Result<ScriptOutput> {
        const MAX_EVAL_TIMEOUT: Duration = Duration::from_secs(30);
        let kind = ScriptKind::parse_mock(mock_type)?;
        let timeout = timeout
            .unwrap_or(Duration::from_secs(5))
            .min(MAX_EVAL_TIMEOUT);
        let script = ScriptDefinition::temporary(source.to_string(), kind, timeout)?;
        let input = ScriptInput {
            trigger: Some("http-api".into()),
            cronexp: script.cronexp.clone(),
            allow_notification: true,
            ..ScriptInput::default()
        };
        self.evaluate(&script, input).await
    }

    pub(crate) async fn run_named(
        &self,
        name: &str,
        trigger: Option<&str>,
        extra: ScriptInput,
    ) -> Result<ScriptOutput> {
        let script = self
            .find(name)
            .with_context(|| format!("script `{name}` is not defined"))?;
        let mut input = extra;
        input.trigger = trigger.map(ToOwned::to_owned);
        if script.kind == ScriptKind::Cron {
            input.cronexp = script.cronexp.clone();
        }
        input.allow_notification = script
            .event_name
            .as_deref()
            .is_none_or(|name| !name.eq_ignore_ascii_case("notification"));
        self.evaluate(script, input).await
    }

    pub(crate) fn has_event(&self, event_name: &str) -> bool {
        self.definitions().iter().any(|script| {
            script.kind == ScriptKind::Event
                && script
                    .event_name
                    .as_deref()
                    .is_some_and(|name| name.eq_ignore_ascii_case(event_name))
        })
    }

    pub(crate) async fn fire_event(&self, event_name: &str, data: Value) {
        let targets: Vec<ScriptDefinition> = self
            .definitions()
            .iter()
            .filter(|script| {
                script.kind == ScriptKind::Event
                    && script
                        .event_name
                        .as_deref()
                        .is_some_and(|name| name.eq_ignore_ascii_case(event_name))
            })
            .cloned()
            .collect();
        for script in targets {
            let input = ScriptInput {
                event: Some(serde_json::json!({ "name": event_name, "data": data })),
                allow_notification: !event_name.eq_ignore_ascii_case("notification"),
                ..ScriptInput::default()
            };
            if let Err(error) = self.evaluate(&script, input).await {
                warn!(script = %script.name, error = %error, "event script failed");
            }
        }
    }

    pub(crate) async fn fire_due_crons(&self, now: SystemTime) {
        for script in self.definitions() {
            if script.kind != ScriptKind::Cron {
                continue;
            }
            let Some(expr) = script.cronexp.as_deref() else {
                continue;
            };
            if !cron_is_due(expr, now) {
                continue;
            }
            let input = ScriptInput {
                cronexp: Some(expr.to_string()),
                allow_notification: true,
                ..ScriptInput::default()
            };
            if let Err(error) = self.evaluate(script, input).await {
                warn!(script = %script.name, error = %error, "cron script failed");
            }
        }
    }
}

/// Whole-second slot that `fire_due_crons` evaluates at most once.
pub(crate) fn current_cron_slot(now: SystemTime) -> u64 {
    now.duration_since(SystemTime::UNIX_EPOCH)
        .map(|value| value.as_secs())
        .unwrap_or(0)
}

fn cron_is_due(expr: &str, now: SystemTime) -> bool {
    let Ok(schedule) = parse::parse_cron(expr) else {
        debug!(expr, "invalid cron expression");
        return false;
    };
    use jiff_croner::{SignedDuration, Timestamp, tz::TimeZone};
    let Ok(timestamp) = Timestamp::try_from(now) else {
        return false;
    };
    let Ok(previous) = timestamp.checked_sub(SignedDuration::from_secs(1)) else {
        return false;
    };
    schedule
        .find_next_occurrence(&previous.to_zoned(TimeZone::UTC), false)
        .ok()
        .is_some_and(|next| next.timestamp().as_second() == timestamp.as_second())
}

fn http_request_object(
    url: &str,
    method: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
    full_header: bool,
    binary_body: bool,
) -> Value {
    let mut object = Map::new();
    object.insert("url".into(), Value::String(url.to_string()));
    object.insert("method".into(), Value::String(method.to_string()));
    object.insert("id".into(), Value::String(next_request_id()));
    object.insert("headers".into(), encode_headers(headers, full_header));
    if let Some(body) = body.filter(|body| !body.is_empty()) {
        object.insert("body".into(), encode_body(body, binary_body));
    }
    Value::Object(object)
}

fn http_response_object(
    status: u16,
    headers: &[(String, String)],
    body: Option<&[u8]>,
    full_header: bool,
    binary_body: bool,
) -> Value {
    let mut object = Map::new();
    object.insert("status".into(), Value::from(status));
    object.insert("headers".into(), encode_headers(headers, full_header));
    if let Some(body) = body {
        object.insert("body".into(), encode_body(body, binary_body));
    }
    Value::Object(object)
}

fn encode_headers(headers: &[(String, String)], full: bool) -> Value {
    if full {
        Value::Array(
            headers
                .iter()
                .map(|(name, value)| serde_json::json!({ "field": name, "value": value }))
                .collect(),
        )
    } else {
        let mut object = Map::new();
        for (name, value) in headers {
            object.insert(name.clone(), Value::String(value.clone()));
        }
        Value::Object(object)
    }
}

pub(super) fn encode_body(body: &[u8], binary: bool) -> Value {
    if binary {
        serde_json::json!({
            "__spike_binary_base64": base64::engine::general_purpose::STANDARD.encode(body)
        })
    } else {
        Value::String(String::from_utf8_lossy(body).into_owned())
    }
}

fn parse_http_request_result(
    url: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
    script: &ScriptDefinition,
    value: &Value,
) -> Result<HttpScriptRequestResult> {
    if value.get("abort").and_then(Value::as_bool) == Some(true) {
        return Ok(HttpScriptRequestResult {
            url: url.to_string(),
            headers: headers.to_vec(),
            body: body.map(ToOwned::to_owned),
            abort: true,
            response: None,
        });
    }
    let next_url = value
        .get("url")
        .and_then(Value::as_str)
        .unwrap_or(url)
        .to_string();
    let next_headers = value
        .get("headers")
        .map(decode_headers)
        .transpose()?
        .unwrap_or_else(|| headers.to_vec());
    let next_body = if script.requires_body {
        value
            .get("body")
            .map(decode_body)
            .transpose()?
            .or_else(|| body.map(ToOwned::to_owned))
    } else {
        body.map(ToOwned::to_owned)
    };
    let response = value.get("response").map(parse_mock_response).transpose()?;
    Ok(HttpScriptRequestResult {
        url: next_url,
        headers: next_headers,
        body: next_body,
        abort: false,
        response,
    })
}

fn parse_http_response_result(
    script: &ScriptDefinition,
    value: &Value,
) -> Result<HttpScriptResponseResult> {
    if !script.requires_body && value.get("body").is_some() {
        bail!("http-response script returned a body without requires-body");
    }
    Ok(HttpScriptResponseResult {
        status: value
            .get("status")
            .and_then(Value::as_u64)
            .map(|status| status as u16),
        headers: value.get("headers").map(decode_headers).transpose()?,
        body: if script.requires_body {
            value.get("body").map(decode_body).transpose()?
        } else {
            None
        },
        trailers: if script.requires_body {
            value.get("trailers").map(decode_headers).transpose()?
        } else {
            None
        },
        abort: value.get("abort").and_then(Value::as_bool) == Some(true),
    })
}

fn parse_mock_response(value: &Value) -> Result<MockHttpResponse> {
    Ok(MockHttpResponse {
        status: value.get("status").and_then(Value::as_u64).unwrap_or(200) as u16,
        headers: value
            .get("headers")
            .map(decode_headers)
            .transpose()?
            .unwrap_or_default(),
        body: value
            .get("body")
            .map(decode_body)
            .transpose()?
            .unwrap_or_default(),
        trailers: value
            .get("trailers")
            .map(decode_headers)
            .transpose()?
            .unwrap_or_default(),
    })
}

fn parse_dns_result(value: &Value) -> Result<Option<DnsScriptResult>> {
    if value.as_object().is_some_and(Map::is_empty) {
        return Ok(None);
    }
    let ttl = value
        .get("ttl")
        .and_then(Value::as_u64)
        .map(Duration::from_secs);
    if let Some(address) = value.get("address").and_then(Value::as_str) {
        return Ok(Some(DnsScriptResult {
            addresses: Some(vec![address.parse()?]),
            servers: None,
            ttl,
        }));
    }
    if let Some(addresses) = value.get("addresses").and_then(Value::as_array) {
        let parsed = addresses
            .iter()
            .filter_map(Value::as_str)
            .map(|item| item.parse())
            .collect::<std::result::Result<Vec<_>, _>>()?;
        return Ok(Some(DnsScriptResult {
            addresses: Some(parsed),
            servers: None,
            ttl,
        }));
    }
    if let Some(server) = value.get("server").and_then(Value::as_str) {
        return Ok(Some(DnsScriptResult {
            addresses: None,
            servers: Some(vec![server.to_string()]),
            ttl,
        }));
    }
    if let Some(servers) = value.get("servers").and_then(Value::as_array) {
        return Ok(Some(DnsScriptResult {
            addresses: None,
            servers: Some(
                servers
                    .iter()
                    .filter_map(Value::as_str)
                    .map(ToOwned::to_owned)
                    .collect(),
            ),
            ttl,
        }));
    }
    Ok(None)
}

fn decode_headers(value: &Value) -> Result<Vec<(String, String)>> {
    match value {
        Value::Object(map) => Ok(map
            .iter()
            .map(|(name, value)| {
                (
                    name.clone(),
                    value.as_str().unwrap_or(&value.to_string()).to_string(),
                )
            })
            .collect()),
        Value::Array(items) => items
            .iter()
            .map(|item| {
                let field = item
                    .get("field")
                    .and_then(Value::as_str)
                    .context("header field is missing")?;
                let value = item
                    .get("value")
                    .and_then(Value::as_str)
                    .context("header value is missing")?;
                Ok((field.to_string(), value.to_string()))
            })
            .collect(),
        _ => bail!("headers must be an object or an array of field/value pairs"),
    }
}

/// Inverse of `encode_body`: binary bodies come back from `$done` in the same
/// base64 envelope they went in with.
pub(super) fn decode_body(value: &Value) -> Result<Vec<u8>> {
    if let Some(encoded) = binary_envelope(value) {
        return base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .context("script returned an invalid binary body");
    }
    Ok(match value {
        Value::String(text) => text.as_bytes().to_vec(),
        Value::Array(items) => items
            .iter()
            .filter_map(Value::as_u64)
            .map(|byte| byte as u8)
            .collect(),
        other => other.to_string().into_bytes(),
    })
}

pub(super) fn binary_envelope(value: &Value) -> Option<&str> {
    let object = value.as_object()?;
    if object.len() != 1 {
        return None;
    }
    object.get("__spike_binary_base64")?.as_str()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{ParseOptions, parse_str};

    #[test]
    fn script_bodies_past_the_budget_are_refused_until_released() {
        let counter = AtomicUsize::new(0);
        let first = BodyReservation::reserve(&counter, 96, 128).unwrap();
        assert!(BodyReservation::reserve(&counter, 64, 128).is_none());
        let second = BodyReservation::reserve(&counter, 32, 128).unwrap();
        assert_eq!(counter.load(Ordering::Relaxed), 128);
        assert!(BodyReservation::reserve(&counter, 1, 128).is_none());
        // A message without a body still runs when the budget is full.
        assert!(BodyReservation::reserve(&counter, 0, 128).is_some());
        drop(first);
        assert!(BodyReservation::reserve(&counter, 64, 128).is_some());
        drop(second);
        assert_eq!(counter.load(Ordering::Relaxed), 0);
    }
    use crate::runtime::provider::remote_cache::RemoteCacheOptions;
    use crate::runtime::router::RequestMeta;

    #[tokio::test(flavor = "multi_thread")]
    async fn javascript_rule_script_returns_matched() {
        let dir = std::env::temp_dir().join(format!(
            "spike-script-js-{}",
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("rule.js"),
            "$done({matched: $request.hostname === 'hit.example.test'});\n",
        )
        .unwrap();
        let profile = parse_str(
            &format!(
                "[Script]\ncheck = type=rule,script-path={}/rule.js\n",
                dir.display()
            ),
            &ParseOptions::default(),
        )
        .unwrap();
        let store = ScriptStore::open(&dir).unwrap();
        let runtime = ScriptRuntime::load(
            &profile,
            &dir,
            store,
            &RemoteCacheOptions {
                cache_writes: false,
                allow_stale_on_error: false,
                ..RemoteCacheOptions::default()
            },
            &RemoteFetchPolicy::default(),
            1,
        )
        .await
        .unwrap();
        let meta = RequestMeta {
            host: "hit.example.test".into(),
            port: 443,
            ..Default::default()
        };
        let script = runtime.find("check").unwrap();
        let output = runtime
            .evaluate(
                script,
                ScriptInput {
                    request: Some(serde_json::json!({
                        "hostname": meta.host,
                    })),
                    ..ScriptInput::default()
                },
            )
            .await
            .unwrap_or_else(|error| panic!("{error:#}"));
        assert_eq!(output.value.get("matched"), Some(&serde_json::json!(true)));
        assert_eq!(runtime.evaluate_rule_blocking("check", &meta), Some(true));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn http_request_script_reads_and_replaces_body() {
        let dir = std::env::temp_dir().join(format!(
            "spike-script-req-{}",
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("req.js"),
            "if ($request.body !== 'hello') { $done({abort:true}); }\n\
             $done({body: 'got:' + $request.body});\n",
        )
        .unwrap();
        let profile = parse_str(
            &format!(
                "[Script]\n\
                 rewrite = type=http-request,pattern=^http://mock\\.example\\.test/,script-path={}/req.js,requires-body=true\n",
                dir.display()
            ),
            &ParseOptions::default(),
        )
        .unwrap();
        let store = ScriptStore::open(&dir).unwrap();
        let runtime = ScriptRuntime::load(
            &profile,
            &dir,
            store,
            &RemoteCacheOptions {
                cache_writes: false,
                allow_stale_on_error: false,
                ..RemoteCacheOptions::default()
            },
            &RemoteFetchPolicy::default(),
            1,
        )
        .await
        .unwrap();
        let result = runtime
            .run_http_request(
                "http://mock.example.test/post",
                "POST",
                &[("Content-Type".into(), "text/plain".into())],
                Some(b"hello"),
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(result.body.as_deref(), Some(b"got:hello".as_slice()));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn http_request_script_mock_response_keeps_its_trailers() {
        let dir = std::env::temp_dir().join(format!(
            "spike-script-mock-trailers-{}",
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("req.js"),
            "$done({response: {status: 200, headers: {'content-type': 'application/grpc'}, \
             body: '', trailers: {'grpc-status': '12', 'grpc-message': 'mock'}}});\n",
        )
        .unwrap();
        let profile = parse_str(
            &format!(
                "[Script]\n\
                 rewrite = type=http-request,pattern=^https://mock\\.example\\.test/,script-path={}/req.js\n",
                dir.display()
            ),
            &ParseOptions::default(),
        )
        .unwrap();
        let store = ScriptStore::open(&dir).unwrap();
        let runtime = ScriptRuntime::load(
            &profile,
            &dir,
            store,
            &RemoteCacheOptions {
                cache_writes: false,
                allow_stale_on_error: false,
                ..RemoteCacheOptions::default()
            },
            &RemoteFetchPolicy::default(),
            1,
        )
        .await
        .unwrap();
        let result = runtime
            .run_http_request("https://mock.example.test/svc/Method", "POST", &[], None)
            .await
            .unwrap()
            .unwrap();
        let response = result.response.expect("mock response");
        assert_eq!(response.status, 200);
        let mut trailers = response.trailers;
        trailers.sort();
        assert_eq!(
            trailers,
            vec![
                ("grpc-message".to_string(), "mock".to_string()),
                ("grpc-status".to_string(), "12".to_string()),
            ]
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn missing_local_script_file_leaves_the_profile_and_traffic_untouched() {
        let dir = std::env::temp_dir().join(format!(
            "spike-script-missing-{}",
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let options = RemoteCacheOptions {
            cache_dir: dir.join("cache"),
            cache_only: true,
            cache_writes: false,
            allow_stale_on_error: false,
            ..RemoteCacheOptions::default()
        };
        let profile = parse_str(
            "[Script]\n\
             request = type=http-request,pattern=^http://mock\\.example\\.test/,script-path=missing/req.js,requires-body=true\n\
             response = type=http-response,pattern=^http://mock\\.example\\.test/,script-path=missing/resp.js\n\
             check = type=rule,script-path=missing/rule.js\n\
             allow = true\n",
            &ParseOptions::default(),
        )
        .unwrap();
        let store = ScriptStore::open(&dir).unwrap();
        let runtime = ScriptRuntime::load(
            &profile,
            &dir,
            store,
            &options,
            &RemoteFetchPolicy::default(),
            1,
        )
        .await
        .unwrap();
        assert!(
            runtime
                .run_http_request("http://mock.example.test/post", "POST", &[], Some(b"hi"))
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            runtime
                .run_http_response("http://mock.example.test/post", 200, &[], Some(b"hi"), &[])
                .await
                .unwrap()
                .is_none()
        );
        let meta = RequestMeta::default();
        assert_eq!(runtime.evaluate_rule_blocking("check", &meta), Some(false));
        assert_eq!(runtime.evaluate_rule_blocking("allow", &meta), Some(true));
        let error = runtime
            .evaluate(runtime.find("request").unwrap(), ScriptInput::default())
            .await
            .unwrap_err()
            .to_string();
        assert!(error.starts_with("Failed to load script: load script `missing/req.js`"));

        // A remote source without any copy still fails the load.
        let profile = parse_str(
            "[Script]\nremote = type=generic,script-path=https://scripts.example.test/a.js\n",
            &ParseOptions::default(),
        )
        .unwrap();
        let store = ScriptStore::open(&dir).unwrap();
        assert!(
            ScriptRuntime::load(
                &profile,
                &dir,
                store,
                &options,
                &RemoteFetchPolicy::default(),
                1
            )
            .await
            .is_err()
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn requires_body_response_scripts_read_and_replace_trailers() {
        let dir = std::env::temp_dir().join(format!(
            "spike-script-trailers-{:032x}",
            rand::random::<u128>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("trailers.js"),
            "$done({trailers: {'grpc-status': '0', 'X-Seen': String($response.trailers['grpc-message'])}});\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("headers.js"),
            "$done({headers: {'X-Seen': String($response.trailers)}, trailers: {'X-Ignored': '1'}});\n",
        )
        .unwrap();
        let profile = parse_str(
            &format!(
                "[Script]\n\
                 body = type=http-response,pattern=^https://body\\.example\\.test/,script-path={0}/trailers.js,requires-body=true\n\
                 head = type=http-response,pattern=^https://head\\.example\\.test/,script-path={0}/headers.js\n",
                dir.display()
            ),
            &ParseOptions::default(),
        )
        .unwrap();
        let store = ScriptStore::open(&dir).unwrap();
        let runtime = ScriptRuntime::load(
            &profile,
            &dir,
            store,
            &RemoteCacheOptions {
                cache_writes: false,
                allow_stale_on_error: false,
                ..RemoteCacheOptions::default()
            },
            &RemoteFetchPolicy::default(),
            1,
        )
        .await
        .unwrap();
        let origin = [("grpc-message".to_string(), "mock".to_string())];
        let result = runtime
            .run_http_response(
                "https://body.example.test/rpc",
                200,
                &[],
                Some(b""),
                &origin,
            )
            .await
            .unwrap()
            .unwrap();
        let mut trailers = result.trailers.unwrap();
        trailers.sort();
        assert_eq!(
            trailers,
            [
                ("X-Seen".to_string(), "mock".to_string()),
                ("grpc-status".to_string(), "0".to_string())
            ]
        );
        let result = runtime
            .run_http_response("https://head.example.test/rpc", 200, &[], None, &origin)
            .await
            .unwrap()
            .unwrap();
        assert!(result.trailers.is_none());
        assert_eq!(
            result.headers.unwrap(),
            [("X-Seen".to_string(), "undefined".to_string())]
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn binary_response_body_at_the_default_limit_round_trips() {
        let dir = std::env::temp_dir().join(format!(
            "spike-script-binary-{}",
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("binary.js"),
            "var body = $response.body;\n\
             if (!(body instanceof Uint8Array)) { $done({abort:true}); }\n\
             body[0] ^= 0xff;\n\
             $done({body: $request.url.endsWith('/view') ? body.subarray(1, 4) : body.buffer});\n",
        )
        .unwrap();
        let profile = parse_str(
            &format!(
                "[Script]\n\
                 binary = type=http-response,pattern=^https://media\\.example\\.test/,script-path={}/binary.js,requires-body=true,binary-body-mode=true,timeout=60\n",
                dir.display()
            ),
            &ParseOptions::default(),
        )
        .unwrap();
        let store = ScriptStore::open(&dir).unwrap();
        let runtime = ScriptRuntime::load(
            &profile,
            &dir,
            store,
            &RemoteCacheOptions {
                cache_writes: false,
                allow_stale_on_error: false,
                ..RemoteCacheOptions::default()
            },
            &RemoteFetchPolicy::default(),
            1,
        )
        .await
        .unwrap();
        let body: Vec<u8> = (0..SCRIPT_DEFAULT_MAX_BODY)
            .map(|index| (index % 251) as u8)
            .collect();
        let result = runtime
            .run_http_response(
                "https://media.example.test/full",
                200,
                &[],
                Some(&body),
                &[],
            )
            .await
            .unwrap()
            .unwrap();
        let mut expected = body.clone();
        expected[0] ^= 0xff;
        assert!(result.body.as_deref() == Some(expected.as_slice()));

        let result = runtime
            .run_http_response(
                "https://media.example.test/view",
                200,
                &[],
                Some(&body),
                &[],
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(result.body.as_deref(), Some(&body[1..4]));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn script_host_globals_include_intent_and_ungzip() {
        use flate2::Compression;
        use flate2::write::GzEncoder;
        use std::io::Write;

        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(b"hello").unwrap();
        let gz = encoder.finish().unwrap();
        let bytes = gz
            .iter()
            .map(|byte| byte.to_string())
            .collect::<Vec<_>>()
            .join(",");

        let dir = std::env::temp_dir().join(format!(
            "spike-script-globals-{}",
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("globals.js"),
            format!(
                "var inflated = $utils.ungzip(new Uint8Array([{bytes}]));\n\
                 $notification.post('title', 'sub', 'body', {{action:'open-url', url:'https://example.test'}});\n\
                 $done({{\n\
                   intent: $intent.parameter,\n\
                   system: $environment.system,\n\
                   unzipped: inflated ? new TextDecoder().decode(inflated) : null,\n\
                   capture: $surge.setHTTPCaptureEnabled(true)\n\
                 }});\n"
            ),
        )
        .unwrap();
        let profile = parse_str(
            &format!(
                "[Script]\n\
                 probe = type=generic,script-path={}/globals.js\n",
                dir.display()
            ),
            &ParseOptions::default(),
        )
        .unwrap();
        let store = ScriptStore::open(&dir).unwrap();
        let runtime = ScriptRuntime::load(
            &profile,
            &dir,
            store,
            &RemoteCacheOptions {
                cache_writes: false,
                allow_stale_on_error: false,
                ..RemoteCacheOptions::default()
            },
            &RemoteFetchPolicy::default(),
            1,
        )
        .await
        .unwrap();
        let output = runtime
            .run_named("probe", Some("editor"), ScriptInput::default())
            .await
            .unwrap();
        assert_eq!(output.value.get("intent"), Some(&Value::Null));
        assert_eq!(
            output.value.get("system"),
            Some(&Value::String(std::env::consts::OS.to_string()))
        );
        assert_eq!(
            output.value.get("unzipped"),
            Some(&Value::String("hello".into()))
        );
        assert_eq!(output.value.get("capture"), Some(&Value::Bool(true)));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn http_api_requires_control_plane() {
        let dir = std::env::temp_dir().join(format!(
            "spike-script-httpapi-unready-{}",
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("api.js"),
            "$httpAPI('GET', '/v1/outbound', {}, function(result) { $done(result); });\n",
        )
        .unwrap();
        let profile = parse_str(
            &format!(
                "[Script]\napi = type=generic,script-path={}/api.js\n",
                dir.display()
            ),
            &ParseOptions::default(),
        )
        .unwrap();
        let store = ScriptStore::open(&dir).unwrap();
        let runtime = ScriptRuntime::load(
            &profile,
            &dir,
            store,
            &RemoteCacheOptions {
                cache_writes: false,
                allow_stale_on_error: false,
                ..RemoteCacheOptions::default()
            },
            &RemoteFetchPolicy::default(),
            1,
        )
        .await
        .unwrap();
        let error = runtime
            .run_named("api", Some("test"), ScriptInput::default())
            .await
            .unwrap_err();
        assert!(
            format!("{error:#}")
                .contains("$httpAPI is unavailable before the control plane is ready")
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn evaluates_temporary_script_text() {
        let dir = std::env::temp_dir().join(format!(
            "spike-script-text-{}",
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let profile = parse_str("[Rule]\nFINAL,DIRECT\n", &ParseOptions::default()).unwrap();
        let store = ScriptStore::open(&dir).unwrap();
        let runtime = ScriptRuntime::load(
            &profile,
            &dir,
            store,
            &RemoteCacheOptions {
                cache_writes: false,
                allow_stale_on_error: false,
                ..RemoteCacheOptions::default()
            },
            &RemoteFetchPolicy::default(),
            1,
        )
        .await
        .unwrap();
        let output = runtime
            .evaluate_text(
                "$done({trigger: $trigger, type: typeof $cronexp});",
                "",
                None,
            )
            .await
            .unwrap();
        assert_eq!(
            output.value.get("trigger"),
            Some(&Value::String("http-api".into()))
        );
        assert_eq!(
            output.value.get("type"),
            Some(&Value::String("string".into()))
        );
        let error = runtime
            .evaluate_text("", "cron", None)
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("script_text is required"), "{error}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn cron_schedules_are_five_fields_and_keep_the_step_shorthand() {
        // 2026-01-01T00:10:00Z
        let at =
            |seconds: u64| std::time::UNIX_EPOCH + Duration::from_secs(1_767_225_600 + seconds);
        assert!(cron_is_due("*/5 * * * *", at(600)));
        assert!(cron_is_due("0/10 * * * *", at(600)));
        assert!(!cron_is_due("0/10 * * * *", at(660)));
        assert!(!cron_is_due("0 */5 * * * *", at(600)));
        assert!(parse::parse_cron("not a schedule").is_err());
    }
}
