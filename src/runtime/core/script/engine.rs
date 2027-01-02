//! QuickJS-NG session: host shims, timeout, heap limit, and `$done`.

use super::http_client::{self, ScriptHttpRequest};
use super::parse::{ScriptBody, ScriptDefinition, ScriptKind};
use super::store::ScriptStore;
use crate::runtime::dns::DnsResolver;
use crate::runtime::geoip::GeoDb;
use crate::runtime::group::PolicyEngine;
use crate::runtime::network;
use crate::runtime::observability::events::RuntimeEventLog;
use crate::runtime::router::{OutboundMode, RequestMeta, Router};
use anyhow::{Context, Result, bail};
use base64::Engine as _;
use rquickjs::{
    CatchResultExt, Context as JsContext, Ctx, Exception, Function, Object as JsObject,
    Runtime as JsRuntime, TypedArray, qjs,
};
use serde_json::{Map, Value};
use std::cell::RefCell;
use std::collections::HashMap;
use std::ffi::CStr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
// Deadlines share the runtime clock with the admission and session timeouts.
use tokio::sync::Semaphore;
use tokio::time::Instant;
use tracing::{debug, info, warn};

const MAX_HEAP: usize = 16 * 1024 * 1024;
/// Heap allowed per byte of `max-size` on top of `MAX_HEAP`. Returning a body
/// at the limit holds its decoded bytes alongside three base64 copies, each a
/// third larger: the one `$done` keeps, and the quoted and serialized ones
/// `JSON.stringify` builds from it.
const BODY_HEAP_FACTOR: usize = 5;
const MAX_STACK: usize = 256 * 1024;
const MAX_CONCURRENT: usize = 8;
const MAX_HTTP_IN_FLIGHT: usize = 20;
const MAX_BYTECODE_CACHE_ENTRIES: usize = 256;
const MAX_HTTP_API_BODY: usize = 1024 * 1024;
const MAX_TIMERS: usize = 64;
/// Script log and logbook records stay in the recent event ring, so each
/// text field is bounded.
const MAX_RECORD_TEXT: usize = 64 * 1024;
const MAX_NESTED_SESSIONS: u32 = 3;
const PRELUDE: &str = r#"
var __spike = { done: null, jobs: [], callbacks: Object.create(null), nextId: 1,
  timers: Object.create(null), timerCount: 0, fatal: null };
function __spike_to_u8(value) {
  if (!value) return null;
  if (value instanceof Uint8Array) return value;
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  if (value.buffer instanceof ArrayBuffer && typeof value.byteLength === 'number') {
    return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  }
  return null;
}
function __spike_bytes(value) {
  var u8 = __spike_to_u8(value);
  if (u8 !== null) return {__spike_binary_base64: __spike_base64_encode(u8)};
  return value;
}
function __spike_decode_base64(value) {
  return __spike_base64_decode(value);
}
function __spike_restore_binary(value) {
  if (!value || typeof value !== 'object') return value;
  if (typeof value.__spike_binary_base64 === 'string') {
    return __spike_decode_base64(value.__spike_binary_base64);
  }
  if (Array.isArray(value)) {
    for (var i = 0; i < value.length; i++) value[i] = __spike_restore_binary(value[i]);
  } else {
    Object.keys(value).forEach(function(key) {
      value[key] = __spike_restore_binary(value[key]);
    });
  }
  return value;
}
function $done(value) {
  if (__spike.done !== null) return;
  if (value && typeof value === 'object') {
    if (value.body !== undefined) {
      var u8 = __spike_to_u8(value.body);
      if (u8 !== null) {
        var marker = {__spike_binary_slot: 0};
        try { value.body = marker; } catch (_) {}
        if (value.body !== marker) {
          value = Object.assign({}, value);
          value.body = marker;
        }
        __spike_stash_binary(0, u8);
      }
    }
    if (value.response && typeof value.response === 'object' && value.response.body !== undefined) {
      var ru8 = __spike_to_u8(value.response.body);
      if (ru8 !== null) {
        var rmarker = {__spike_binary_slot: 1};
        try { value.response.body = rmarker; } catch (_) {}
        if (value.response.body !== rmarker) {
          var respCopy = Object.assign({}, value.response);
          respCopy.body = rmarker;
          try { value.response = respCopy; } catch (_) {}
          if (value.response !== respCopy) {
            value = Object.assign({}, value);
            value.response = respCopy;
          }
        }
        __spike_stash_binary(1, ru8);
      }
    }
  }
  __spike.done = (value === undefined) ? {} : value;
}
function __spike_push(job, callback) {
  var id = __spike.nextId++;
  if (typeof callback === 'function') __spike.callbacks[id] = callback;
  job.id = id;
  __spike.jobs.push(job);
  return id;
}
function __spike_drain() {
  var jobs = __spike.jobs.filter(function(job) {
    return job.kind !== 'timer' || __spike.timers[job.id] === true;
  });
  __spike.jobs = [];
  return JSON.stringify(jobs);
}
function __spike_invoke(id, argsJson) {
  var callback = __spike.callbacks[id];
  delete __spike.callbacks[id];
  if (typeof callback === 'function') {
    callback.apply(null, __spike_restore_binary(JSON.parse(argsJson)));
  }
}
function __spike_result() {
  return __spike.done === null ? null : JSON.stringify(__spike.done);
}
function __spike_http(method, opts, cb) {
  if (opts && typeof opts === 'object' && opts.body && typeof opts.body === 'object') {
    var copy = {};
    Object.keys(opts).forEach(function(key) { copy[key] = opts[key]; });
    copy.body = __spike_bytes(opts.body);
    opts = copy;
  }
  return __spike_push({kind:'http', method: method, opts: opts}, cb);
}
var $httpClient = {
  get: function(opts, cb) { return __spike_http('GET', opts, cb); },
  post: function(opts, cb) { return __spike_http('POST', opts, cb); },
  put: function(opts, cb) { return __spike_http('PUT', opts, cb); },
  delete: function(opts, cb) { return __spike_http('DELETE', opts, cb); },
  head: function(opts, cb) { return __spike_http('HEAD', opts, cb); },
  options: function(opts, cb) { return __spike_http('OPTIONS', opts, cb); },
  patch: function(opts, cb) { return __spike_http('PATCH', opts, cb); }
};
function $httpAPI(method, path, body, callback) {
  if (typeof body === 'function' && callback === undefined) {
    callback = body;
    body = {};
  }
  if (body === undefined || body === null) body = {};
  return __spike_push({kind:'http_api', method: String(method || ''), path: String(path || ''), body: body}, callback);
}
function setTimeout(fn, delay) {
  if (__spike.timerCount >= 64) {
    // Catching the error does not keep the script running.
    __spike.fatal = 'more than 64 timers are pending';
    throw new Error(__spike.fatal);
  }
  var ms = Number(delay) || 0;
  if (ms < 0) ms = 0;
  if (ms > 86400000) ms = 86400000;
  ms = Math.floor(ms);
  var args = Array.prototype.slice.call(arguments, 2);
  var id = __spike_push({kind:'timer', delay: ms}, function() {
    __spike_release_timer(id);
    if (typeof fn === 'function') fn.apply(null, args);
  });
  __spike.timers[id] = true;
  __spike.timerCount++;
  return id;
}
function __spike_release_timer(id) {
  if (__spike.timers[id]) {
    delete __spike.timers[id];
    __spike.timerCount--;
  }
}
function clearTimeout(id) {
  if (!__spike.timers[id]) return;
  __spike_release_timer(id);
  delete __spike.callbacks[id];
}
function __spike_timer_live(id) {
  return __spike.timers[id] === true;
}
function __spike_fatal() {
  return __spike.fatal === null ? '' : String(__spike.fatal);
}
if (typeof TextDecoder === 'undefined') {
  globalThis.TextDecoder = function TextDecoder() {};
  globalThis.TextDecoder.prototype.decode = function(bytes) {
    var arr = bytes instanceof Uint8Array ? bytes : (bytes && bytes.buffer)
      ? new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength)
      : Uint8Array.from(bytes || []);
    var out = '';
    for (var i = 0; i < arr.length; ) {
      var c = arr[i++];
      if (c < 0x80) out += String.fromCharCode(c);
      else if (c < 0xe0) out += String.fromCharCode(((c & 0x1f) << 6) | (arr[i++] & 0x3f));
      else if (c < 0xf0) out += String.fromCharCode(((c & 0x0f) << 12) | ((arr[i++] & 0x3f) << 6) | (arr[i++] & 0x3f));
      else {
        var cp = ((c & 0x07) << 18) | ((arr[i++] & 0x3f) << 12) | ((arr[i++] & 0x3f) << 6) | (arr[i++] & 0x3f);
        cp -= 0x10000;
        out += String.fromCharCode(0xd800 + (cp >> 10), 0xdc00 + (cp & 0x3ff));
      }
    }
    return out;
  };
}
if (typeof TextEncoder === 'undefined') {
  globalThis.TextEncoder = function TextEncoder() {};
  globalThis.TextEncoder.prototype.encode = function(text) {
    var s = unescape(encodeURIComponent(String(text)));
    var out = new Uint8Array(s.length);
    for (var i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
    return out;
  };
}
"#;

const HOST_PRELUDE: &str = r#"
function __spike_call(op, payload) {
  var body = payload || {};
  body.op = op;
  var raw = __spike_cmd(JSON.stringify(body));
  if (!raw) return null;
  try { return JSON.parse(raw); } catch (e) { return raw; }
}
var $persistentStore = {
  read: function(key) { return __spike_call('store_read', {key: key}); },
  write: function(data, key) { return !!__spike_call('store_write', {key: key, data: data}); }
};
var $notification = {
  post: function(title, subtitle, body, options) {
    if (!__spike_allow_notification) throw new Error('notification event scripts cannot post notifications');
    __spike_call('notify', {title: title, subtitle: subtitle, body: body, options: options || {}});
  }
};
function __spike_log_text(items) {
  return Array.prototype.map.call(items, function(item) {
    if (item instanceof Error) {
      return String(item);
    }
    if (item !== null && typeof item === 'object') {
      try {
        var json = JSON.stringify(item);
        if (json !== undefined) return json;
      } catch (e) {}
    }
    return String(item);
  }).join(' ');
}
var console = { log: function() {
  __spike_call('log', {message: __spike_log_text(arguments)});
}};
var $utils = {
  geoip: function(ip) { return __spike_call('geoip', {ip: String(ip)}); },
  ipasn: function(ip) { return __spike_call('ipasn', {ip: String(ip)}); },
  ipaso: function(ip) { return __spike_call('ipaso', {ip: String(ip)}); },
  ungzip: function(bytes) {
    var u8 = __spike_to_u8(bytes);
    if (u8 !== null) return __spike_ungzip_raw(u8);
    if (Array.isArray(bytes)) return __spike_ungzip_raw(Uint8Array.from(bytes));
    return null;
  }
};
var $surge = {
  setSelectGroupPolicy: function(group, policy) { return !!__spike_call('set_group', {group: String(group), policy: String(policy)}); },
  selectGroupDetails: function() { return __spike_call('group_details', {}) || {groups:{}, decisions:{}}; },
  retestGroup: function(group, cb) { return __spike_push({kind:'retest', group: String(group)}, cb); },
  setOutboundMode: function(mode) { return !!__spike_call('set_mode', {mode: String(mode)}); },
  setHTTPCaptureEnabled: function(enabled) { return !!__spike_call('set_capture', {enabled: !!enabled}); },
  setRewriteEnabled: function(enabled) { return !!__spike_call('set_rewrite', {enabled: !!enabled}); },
  setEnhancedModeEnabled: function() { return false; },
  setCellularModeEnabled: function() { return false; },
  logbook: function(content) { __spike_call('logbook', {content: String(content)}); }
};
"#;

#[derive(Debug, Clone, Default)]
pub(crate) struct ScriptInput {
    pub trigger: Option<String>,
    pub request: Option<Value>,
    pub response: Option<Value>,
    pub request_binary_body: Option<Vec<u8>>,
    pub response_binary_body: Option<Vec<u8>>,
    pub native_binary_output: bool,
    pub domain: Option<String>,
    pub event: Option<Value>,
    pub cronexp: Option<String>,
    pub intent: Option<Value>,
    pub input: Option<Value>,
    pub allow_notification: bool,
    pub editor_logs: Option<Arc<Mutex<super::editor_logs::EditorLogs>>>,
    pub deadline: Option<Instant>,
}

#[derive(Debug, Clone, Default)]
pub struct ScriptOutput {
    pub value: Value,
    pub binary_body: Option<Vec<u8>>,
    pub response_binary_body: Option<Vec<u8>>,
}

#[derive(Clone, Default)]
struct ScriptDeps {
    events: Option<Arc<RuntimeEventLog>>,
    router: Option<Arc<Router>>,
    engine: Option<Arc<PolicyEngine>>,
    dns: Option<Arc<DnsResolver>>,
    geoip: Option<Arc<GeoDb>>,
    control_plane: Option<Weak<dyn crate::runtime::control_hooks::ControlHooks>>,
    editor: Option<EditorScriptDeps>,
    runtime: Option<RuntimeScriptDeps>,
}

#[derive(Clone)]
struct RuntimeScriptDeps {
    router: Weak<Router>,
    engine: Weak<PolicyEngine>,
    dns: Weak<DnsResolver>,
}

#[derive(Clone)]
struct EditorScriptDeps {
    router: Weak<Router>,
    engine: Weak<PolicyEngine>,
    dns: Weak<DnsResolver>,
    outbound_lock: Arc<tokio::sync::Mutex<()>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScriptFeature {
    Execution,
    Rewrite,
    Capture,
}

#[derive(Clone)]
pub struct ScriptRuntime {
    scripts: Arc<Vec<super::parse::ScriptDefinition>>,
    store: Arc<ScriptStore>,
    deps: Arc<Mutex<ScriptDeps>>,
    permits: Arc<Semaphore>,
    http_permits: Arc<Semaphore>,
    rewrite_enabled: Arc<AtomicBool>,
    capture_enabled: Arc<AtomicBool>,
    enabled: Arc<AtomicBool>,
    generation: u64,
}

impl std::fmt::Debug for ScriptRuntime {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ScriptRuntime")
            .field("scripts", &self.scripts.len())
            .field("generation", &self.generation)
            .finish()
    }
}

impl crate::runtime::router::RuleScriptEvaluator for ScriptRuntime {
    fn evaluate_rule_blocking(&self, name: &str, meta: &RequestMeta) -> Option<bool> {
        ScriptRuntime::evaluate_rule_blocking(self, name, meta)
    }

    fn fork_for_editor(&self) -> Arc<dyn crate::runtime::router::RuleScriptEvaluator> {
        ScriptRuntime::fork_for_editor(self)
    }

    fn rewrite_enabled(&self) -> bool {
        ScriptRuntime::rewrite_enabled(self)
    }

    fn match_http_script(
        &self,
        is_response: bool,
        url: &str,
    ) -> Option<crate::runtime::router::MatchedHttpScript> {
        let kind = if is_response {
            ScriptKind::HttpResponse
        } else {
            ScriptKind::HttpRequest
        };
        self.first_matching(kind, url)
            .map(|script| crate::runtime::router::MatchedHttpScript {
                name: script.name.clone(),
                requires_body: script.requires_body,
                max_size: script.max_size,
            })
    }

    fn run_http_request<'a>(
        &'a self,
        url: &'a str,
        method: &'a str,
        headers: &'a [(String, String)],
        body: Option<&'a [u8]>,
    ) -> crate::runtime::router::BoxScriptFuture<
        'a,
        Result<Option<crate::runtime::router::HttpScriptRequestResult>>,
    > {
        Box::pin(ScriptRuntime::run_http_request(
            self, url, method, headers, body,
        ))
    }

    fn run_http_response<'a>(
        &'a self,
        url: &'a str,
        status: u16,
        headers: &'a [(String, String)],
        body: Option<&'a [u8]>,
        trailers: &'a [(String, String)],
    ) -> crate::runtime::router::BoxScriptFuture<
        'a,
        Result<Option<crate::runtime::router::HttpScriptResponseResult>>,
    > {
        Box::pin(ScriptRuntime::run_http_response(
            self, url, status, headers, body, trailers,
        ))
    }

    fn run_dns<'a>(
        &'a self,
        script: &'a str,
        domain: &'a str,
    ) -> crate::runtime::router::BoxScriptFuture<
        'a,
        Result<Option<crate::runtime::router::DnsScriptResult>>,
    > {
        Box::pin(ScriptRuntime::run_dns(self, script, domain))
    }

    #[cfg(test)]
    fn as_any_arc(self: Arc<Self>) -> Arc<dyn std::any::Any + Send + Sync> {
        self
    }
}

impl crate::runtime::http_api::editor::EditorScripts for ScriptRuntime {
    fn has_scripts(&self) -> bool {
        !self.scripts.is_empty()
    }

    fn enabled(&self) -> bool {
        ScriptRuntime::enabled(self)
    }

    fn set_enabled(&self, enabled: bool) {
        ScriptRuntime::set_enabled(self, enabled);
    }
}

impl ScriptRuntime {
    pub fn persistent_store(&self) -> &Arc<ScriptStore> {
        &self.store
    }

    pub(crate) fn open_or_reuse_store(
        previous: Option<&Self>,
        state_dir: &std::path::Path,
    ) -> Result<Arc<ScriptStore>> {
        match previous {
            Some(previous) => Ok(Arc::clone(&previous.store)),
            None => ScriptStore::open(state_dir),
        }
    }

    pub(crate) fn script_resources(
        &self,
    ) -> Vec<crate::runtime::provider::refresh::ScriptResource> {
        self.scripts
            .iter()
            .filter_map(|script| script.resource.clone())
            .collect()
    }

    pub(crate) fn has_configured_scripts(&self) -> bool {
        !self.scripts.is_empty()
    }

    pub(crate) fn summary_json(&self) -> Vec<Value> {
        self.scripts
            .iter()
            .map(|script| {
                serde_json::json!({
                    "name": script.name,
                    "type": script.kind.as_str(),
                    "timeout_ms": script.timeout.as_millis(),
                    "cronexp": script.cronexp,
                    "event_name": script.event_name,
                })
            })
            .collect()
    }

    pub fn set_feature(&self, feature: ScriptFeature, enabled: bool) {
        match feature {
            ScriptFeature::Execution => self.enabled.store(enabled, Ordering::Relaxed),
            ScriptFeature::Rewrite => self.rewrite_enabled.store(enabled, Ordering::Relaxed),
            ScriptFeature::Capture => self.capture_enabled.store(enabled, Ordering::Relaxed),
        }
    }

    pub fn source_content_binding(&self) -> blake3::Hash {
        super::source_binding::loaded_script_binding(self.scripts.as_slice())
    }

    pub(crate) fn new(
        scripts: Vec<super::parse::ScriptDefinition>,
        store: Arc<ScriptStore>,
        generation: u64,
    ) -> Self {
        Self {
            scripts: Arc::new(scripts),
            store,
            deps: Arc::new(Mutex::new(ScriptDeps::default())),
            permits: Arc::new(Semaphore::new(MAX_CONCURRENT)),
            http_permits: Arc::new(Semaphore::new(MAX_HTTP_IN_FLIGHT)),
            rewrite_enabled: Arc::new(AtomicBool::new(true)),
            capture_enabled: Arc::new(AtomicBool::new(false)),
            enabled: Arc::new(AtomicBool::new(true)),
            generation,
        }
    }

    pub(crate) fn fork_for_editor(&self) -> Arc<Self> {
        let fork = Self::new(
            self.scripts.as_ref().clone(),
            self.store.fork_for_editor(),
            self.generation,
        );
        fork.set_enabled(self.enabled());
        fork.set_rewrite_enabled(self.rewrite_enabled());
        fork.set_capture_enabled(self.capture_enabled());
        Arc::new(fork)
    }

    pub(crate) fn fork_for_network(&self, generation: u64) -> Arc<Self> {
        let mut fork = Self::new(
            self.scripts.as_ref().clone(),
            Arc::clone(&self.store),
            generation,
        );
        fork.permits = Arc::clone(&self.permits);
        fork.http_permits = Arc::clone(&self.http_permits);
        fork.enabled = Arc::clone(&self.enabled);
        fork.rewrite_enabled = Arc::clone(&self.rewrite_enabled);
        fork.capture_enabled = Arc::clone(&self.capture_enabled);
        Arc::new(fork)
    }

    pub(crate) fn attach(
        &self,
        router: Arc<Router>,
        engine: Arc<PolicyEngine>,
        dns: Arc<DnsResolver>,
        geoip: Arc<GeoDb>,
        events: Arc<RuntimeEventLog>,
        control_plane: Option<Weak<dyn crate::runtime::control_hooks::ControlHooks>>,
    ) {
        *self.deps.lock().unwrap_or_else(|error| error.into_inner()) = ScriptDeps {
            events: Some(events),
            geoip: Some(geoip),
            control_plane,
            runtime: Some(RuntimeScriptDeps {
                router: Arc::downgrade(&router),
                engine: Arc::downgrade(&engine),
                dns: Arc::downgrade(&dns),
            }),
            ..ScriptDeps::default()
        };
    }

    pub(crate) fn attach_for_editor(
        &self,
        router: &Arc<Router>,
        engine: &Arc<PolicyEngine>,
        dns: &Arc<DnsResolver>,
        geoip: Arc<GeoDb>,
    ) {
        *self.deps.lock().unwrap_or_else(|error| error.into_inner()) = ScriptDeps {
            events: Some(RuntimeEventLog::new(64)),
            geoip: Some(geoip),
            editor: Some(EditorScriptDeps {
                router: Arc::downgrade(router),
                engine: Arc::downgrade(engine),
                dns: Arc::downgrade(dns),
                outbound_lock: Arc::new(tokio::sync::Mutex::new(())),
            }),
            ..ScriptDeps::default()
        };
    }

    fn deps(&self) -> Result<ScriptDeps> {
        let mut deps = self
            .deps
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        if let Some(runtime) = &deps.runtime {
            deps.router = Some(
                runtime
                    .router
                    .upgrade()
                    .context("Script router is retired")?,
            );
            deps.engine = Some(
                runtime
                    .engine
                    .upgrade()
                    .context("Script engine is retired")?,
            );
            deps.dns = Some(runtime.dns.upgrade().context("Script DNS is retired")?);
        }
        if let Some(editor) = &deps.editor {
            deps.router = Some(
                editor
                    .router
                    .upgrade()
                    .context("Editor script router is retired")?,
            );
            deps.engine = Some(
                editor
                    .engine
                    .upgrade()
                    .context("Editor script engine is retired")?,
            );
            deps.dns = Some(
                editor
                    .dns
                    .upgrade()
                    .context("Editor script DNS is retired")?,
            );
        }
        Ok(deps)
    }

    pub(crate) fn definitions(&self) -> &[ScriptDefinition] {
        &self.scripts
    }

    pub(crate) fn rewrite_enabled(&self) -> bool {
        self.rewrite_enabled.load(Ordering::Relaxed)
    }

    pub(crate) fn set_rewrite_enabled(&self, enabled: bool) {
        self.rewrite_enabled.store(enabled, Ordering::Relaxed);
    }

    pub(crate) fn capture_enabled(&self) -> bool {
        self.capture_enabled.load(Ordering::Relaxed)
    }

    pub(crate) fn set_capture_enabled(&self, enabled: bool) {
        self.capture_enabled.store(enabled, Ordering::Relaxed);
    }

    pub fn enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Relaxed);
    }

    pub(crate) fn find(&self, name: &str) -> Option<&ScriptDefinition> {
        self.scripts
            .iter()
            .find(|script| script.name.eq_ignore_ascii_case(name))
    }

    pub(crate) fn first_matching(&self, kind: ScriptKind, url: &str) -> Option<&ScriptDefinition> {
        if !self.enabled() {
            return None;
        }
        self.scripts
            .iter()
            .find(|script| script.kind == kind && script.matches_url(url))
    }

    pub(crate) fn evaluate_rule_blocking(&self, name: &str, meta: &RequestMeta) -> Option<bool> {
        if !self.enabled() {
            return None;
        }
        let script = self.find(name)?;
        match &script.body {
            ScriptBody::Constant(value) => Some(*value),
            ScriptBody::SpikeEval(spec) => Some(spike_eval(spec, meta)),
            ScriptBody::Unavailable { error } => {
                debug!(script = %script.name, error = %error, "Failed to load script");
                Some(false)
            }
            ScriptBody::JavaScript { .. } => {
                let input = ScriptInput {
                    request: Some(rule_request(meta)),
                    ..ScriptInput::default()
                };
                match block_on_script(self.clone(), script.clone(), input) {
                    Ok(output) => Some(
                        output
                            .value
                            .get("matched")
                            .and_then(Value::as_bool)
                            .unwrap_or(false),
                    ),
                    Err(error) => {
                        warn!(script = %script.name, error = %error, "SCRIPT rule failed");
                        Some(false)
                    }
                }
            }
        }
    }

    pub(crate) async fn evaluate(
        &self,
        script: &ScriptDefinition,
        input: ScriptInput,
    ) -> Result<ScriptOutput> {
        if !self.enabled() {
            bail!("scripting is disabled");
        }
        if let Some(error) = script.load_error() {
            bail!("Failed to load script: {error}");
        }
        // Pin this invocation before admission can await; retained scripts alone
        // must not keep an entire retired routing graph alive.
        let deps = self.deps()?;
        let timeout = input
            .deadline
            .map(|deadline| deadline.saturating_duration_since(Instant::now()))
            .unwrap_or(script.timeout);
        if timeout.is_zero() {
            bail!("script timed out");
        }
        let permit =
            match tokio::time::timeout(timeout, Arc::clone(&self.permits).acquire_owned()).await {
                Ok(Ok(permit)) => permit,
                Ok(Err(_)) => bail!("script runtime closed"),
                Err(_) => bail!("script `{}` timed out waiting for a session", script.name),
            };
        let runtime = self.clone();
        let script = script.clone();
        // Editor sessions share one deadline across admission and execution.
        let timeout = input
            .deadline
            .map(|deadline| deadline.saturating_duration_since(Instant::now()))
            .unwrap_or(timeout);
        if timeout.is_zero() {
            bail!("script timed out");
        }
        // The worker stops at the same deadline the caller waits for, so a
        // timed-out session releases its permit instead of running on.
        let mut input = input;
        input
            .deadline
            .get_or_insert_with(|| Instant::now() + timeout);
        let result = tokio::time::timeout(
            timeout,
            spawn_blocking_with_permit(permit, move || run_session(runtime, script, input, deps))?,
        )
        .await;
        match result {
            Ok(Ok(result)) => result,
            Ok(Err(error)) => Err(error).context("script worker"),
            Err(_) => bail!("script timed out"),
        }
    }
}

fn spawn_blocking_with_permit<T, F>(
    permit: tokio::sync::OwnedSemaphorePermit,
    task: F,
) -> Result<tokio::task::JoinHandle<T>>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    crate::runtime::dns::spawn_connector_blocking(move || {
        let _permit = permit;
        task()
    })
}

thread_local! {
    /// Depth and deadline of the script sessions running on this thread.
    static ACTIVE_SESSION: std::cell::Cell<Option<(u32, Instant)>> =
        const { std::cell::Cell::new(None) };
    /// Thread-local warm QuickJS runtime reused across invocations on the same
    /// worker thread. Taken out for the duration of a session so nested rules
    /// never double-borrow it.
    static POOLED_JS_RUNTIME: RefCell<Option<JsRuntime>> = const { RefCell::new(None) };
}

fn take_pooled_runtime() -> Result<JsRuntime> {
    if let Some(rt) = POOLED_JS_RUNTIME.with(|slot| slot.borrow_mut().take()) {
        return Ok(rt);
    }
    JsRuntime::new().context("create JavaScript runtime")
}

fn return_pooled_runtime(rt: JsRuntime) {
    rt.set_interrupt_handler(None);
    // Drop the runtime instead of pooling if unhandled Promise jobs remain,
    // since pending QuickJS job entries can retain the dropped context and buffers.
    if rt.is_job_pending() {
        return;
    }
    rt.set_memory_limit(MAX_HEAP);
    rt.run_gc();
    POOLED_JS_RUNTIME.with(|slot| {
        let mut guard = slot.borrow_mut();
        if guard.is_none() {
            *guard = Some(rt);
        }
    });
}

fn compile_global_bytecode(ctx: &Ctx<'_>, source: &str, filename: &CStr) -> Option<Arc<[u8]>> {
    let c_source = std::ffi::CString::new(source).ok()?;
    // SAFETY: c_source and filename are valid NUL-terminated strings;
    // JS_EVAL_FLAG_COMPILE_ONLY compiles sloppy-mode global code without
    // executing it and returns a bytecode function object owned by `ctx`.
    let compiled = unsafe {
        let raw = qjs::JS_Eval(
            ctx.as_raw().as_ptr(),
            c_source.as_ptr(),
            c_source.as_bytes().len() as _,
            filename.as_ptr(),
            (qjs::JS_EVAL_TYPE_GLOBAL | qjs::JS_EVAL_FLAG_COMPILE_ONLY) as i32,
        );
        rquickjs::Value::from_raw(ctx.clone(), raw)
    };
    if compiled.is_exception() {
        let _ = ctx.catch();
        return None;
    }
    let mut len = std::mem::MaybeUninit::uninit();
    // SAFETY: compiled is a live QuickJS value owned by `ctx`.
    let buf = unsafe {
        qjs::JS_WriteObject(
            ctx.as_raw().as_ptr(),
            len.as_mut_ptr(),
            compiled.as_raw(),
            qjs::JS_WRITE_OBJ_BYTECODE as i32,
        )
    };
    if buf.is_null() {
        let _ = ctx.catch();
        return None;
    }
    let len = unsafe { len.assume_init() };
    // SAFETY: JS_WriteObject allocated `len` initialized bytes using js_malloc.
    let bytes: Arc<[u8]> = unsafe { std::slice::from_raw_parts(buf, len as usize) }.into();
    // SAFETY: buf was returned by JS_WriteObject on this context.
    unsafe { qjs::js_free(ctx.as_raw().as_ptr(), buf.cast()) };
    Some(bytes)
}

fn eval_bytecode(ctx: &Ctx<'_>, bytecode: &[u8]) -> Result<()> {
    // SAFETY: bytecode was serialized by JS_WriteObject(JS_WRITE_OBJ_BYTECODE)
    // in this same QuickJS build. JS_READ_OBJ_BYTECODE copies needed data into
    // `ctx` so `bytecode` need not outlive this call.
    let loaded = unsafe {
        let raw = qjs::JS_ReadObject(
            ctx.as_raw().as_ptr(),
            bytecode.as_ptr(),
            bytecode.len() as _,
            qjs::JS_READ_OBJ_BYTECODE as i32,
        );
        rquickjs::Value::from_raw(ctx.clone(), raw)
    };
    if loaded.is_exception() {
        return Err(rquickjs::Error::Exception)
            .catch(ctx)
            .map_err(|error| anyhow::anyhow!("{error}"));
    }
    // SAFETY: JS_EvalFunction consumes one reference to the function object, so
    // duplicate `loaded` first and let `loaded` drop cleanly afterward.
    let raw_result = unsafe {
        let dup = qjs::JS_DupValue(ctx.as_raw().as_ptr(), loaded.as_raw());
        qjs::JS_EvalFunction(ctx.as_raw().as_ptr(), dup)
    };
    let result = unsafe { rquickjs::Value::from_raw(ctx.clone(), raw_result) };
    if result.is_exception() {
        return Err(rquickjs::Error::Exception)
            .catch(ctx)
            .map_err(|error| anyhow::anyhow!("{error}"));
    }
    Ok(())
}

fn prelude_bytecode(ctx: &Ctx<'_>) -> Option<Arc<[u8]>> {
    static CACHE: OnceLock<Option<Arc<[u8]>>> = OnceLock::new();
    CACHE
        .get_or_init(|| compile_global_bytecode(ctx, PRELUDE, c"spike-prelude.js"))
        .clone()
}

fn host_prelude_bytecode(ctx: &Ctx<'_>) -> Option<Arc<[u8]>> {
    static CACHE: OnceLock<Option<Arc<[u8]>>> = OnceLock::new();
    CACHE
        .get_or_init(|| compile_global_bytecode(ctx, HOST_PRELUDE, c"spike-host-prelude.js"))
        .clone()
}

type BytecodeCache = RwLock<HashMap<[u8; 32], Arc<[u8]>>>;

fn user_script_bytecode(ctx: &Ctx<'_>, source: &str) -> Option<Arc<[u8]>> {
    static CACHE: OnceLock<BytecodeCache> = OnceLock::new();
    let cache = CACHE.get_or_init(|| RwLock::new(HashMap::new()));
    let hash = *blake3::hash(source.as_bytes()).as_bytes();
    if let Ok(guard) = cache.read()
        && let Some(bytes) = guard.get(&hash)
    {
        return Some(Arc::clone(bytes));
    }
    let compiled = compile_global_bytecode(ctx, source, c"eval_script")?;
    if let Ok(mut guard) = cache.write() {
        if guard.len() >= MAX_BYTECODE_CACHE_ENTRIES {
            guard.clear();
        }
        guard.insert(hash, Arc::clone(&compiled));
    }
    Some(compiled)
}

#[derive(Default)]
struct StashedBodies {
    body: Option<Vec<u8>>,
    response_body: Option<Vec<u8>>,
}

struct SessionScope {
    previous: Option<(u32, Instant)>,
}

impl SessionScope {
    fn enter(deadline: Instant) -> Self {
        let previous = ACTIVE_SESSION.get();
        let depth = previous.map_or(1, |(depth, _)| depth + 1);
        ACTIVE_SESSION.set(Some((depth, deadline)));
        Self { previous }
    }
}

impl Drop for SessionScope {
    fn drop(&mut self) {
        ACTIVE_SESSION.set(self.previous);
    }
}

fn block_on_script(
    runtime: ScriptRuntime,
    script: ScriptDefinition,
    mut input: ScriptInput,
) -> Result<ScriptOutput> {
    // A SCRIPT rule reached while a session routes its own `$httpClient`
    // request runs inline on that session's thread and permit. Waiting for
    // another permit would stall once every session does the same.
    if let Some((depth, outer_deadline)) = ACTIVE_SESSION.get() {
        if depth >= MAX_NESTED_SESSIONS {
            bail!("script `{}` is nested too deeply", script.name);
        }
        let own = input
            .deadline
            .unwrap_or_else(|| Instant::now() + script.timeout);
        input.deadline = Some(own.min(outer_deadline));
        let deps = runtime.deps()?;
        return run_session(runtime, script, input, deps);
    }
    match tokio::runtime::Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(|| handle.block_on(runtime.evaluate(&script, input)))
        }
        _ => {
            let deps = runtime.deps()?;
            run_session(runtime, script, input, deps)
        }
    }
}

fn run_session(
    runtime: ScriptRuntime,
    script: ScriptDefinition,
    input: ScriptInput,
    deps: ScriptDeps,
) -> Result<ScriptOutput> {
    let handle = tokio::runtime::Handle::try_current().ok();
    let deadline = input
        .deadline
        .unwrap_or_else(|| Instant::now() + script.timeout);
    if Instant::now() >= deadline {
        bail!("script timed out");
    }
    let _scope = SessionScope::enter(deadline);
    let rt = take_pooled_runtime()?;
    rt.set_memory_limit(session_heap_limit(&script));
    rt.set_max_stack_size(MAX_STACK);
    let interrupt = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&interrupt);
    rt.set_interrupt_handler(Some(Box::new(move || {
        flag.load(Ordering::Relaxed) || Instant::now() >= deadline
    })));
    let stashed_bodies = Arc::new(Mutex::new(StashedBodies::default()));
    let host_slot = Arc::new(Mutex::new(Some(BoundHost {
        host: HostBindings {
            store: Arc::clone(&runtime.store),
            default_key: script.name.clone(),
            script_name: script.name.clone(),
            events: deps.events.clone(),
            router: deps.router.clone(),
            engine: deps.engine.clone(),
            geoip: deps.geoip.clone(),
            rewrite_enabled: Arc::clone(&runtime.rewrite_enabled),
            capture_enabled: Arc::clone(&runtime.capture_enabled),
            editor: deps.editor.is_some(),
        },
        editor_logs: input.editor_logs.clone(),
        control_plane: deps.control_plane.clone(),
    })));
    let native_binary_output = input.native_binary_output;
    let session_result = (|| -> Result<ScriptOutput> {
        let ctx = JsContext::full(&rt).context("create JavaScript context")?;

        ctx.with(|ctx| -> Result<()> {
            // Refresh the QuickJS stack watermark for the current stack frame
            // before executing JS inside a reused thread-local runtime.
            unsafe {
                qjs::JS_UpdateStackTop(qjs::JS_GetRuntime(ctx.as_raw().as_ptr()));
            }
            bind_binary(&ctx, Arc::clone(&stashed_bodies))?;
            if let Some(bytecode) = prelude_bytecode(&ctx) {
                eval_bytecode(&ctx, &bytecode)
                    .map_err(|error| anyhow::anyhow!("script prelude: {error}"))?;
            } else {
                ctx.eval::<(), _>(PRELUDE)
                    .catch(&ctx)
                    .map_err(|error| anyhow::anyhow!("script prelude: {error}"))?;
            }
            inject_globals(&ctx, &script, &input)?;
            if let Err(error) = bind_host(
                &ctx,
                Arc::clone(&host_slot),
                script.kind != ScriptKind::Event || input.allow_notification,
            ) {
                return Err(error.context("bind script host"));
            }
            if let ScriptBody::JavaScript { source, .. } = &script.body {
                let eval_result = if let Some(bytecode) = user_script_bytecode(&ctx, source) {
                    eval_bytecode(&ctx, &bytecode)
                } else {
                    ctx.eval_with_options::<(), _>(source.as_str(), user_script_eval_options())
                        .catch(&ctx)
                        .map_err(|error| anyhow::anyhow!("{error}"))
                };
                if let Err(error) = eval_result {
                    interrupt.store(true, Ordering::Relaxed);
                    return Err(anyhow::anyhow!("script body: {error}"));
                }
            }
            Ok(())
        })?;
        check_fatal(&ctx)?;
        // Timers fire in due order and run concurrently with each other.
        let mut timers =
            std::collections::BinaryHeap::<std::cmp::Reverse<(Instant, u64, u64)>>::new();
        let mut timer_sequence = 0_u64;

        loop {
            if Instant::now() >= deadline {
                interrupt.store(true, Ordering::Relaxed);
                bail!("script `{}` timed out", script.name);
            }
            let jobs = ctx
                .with(|ctx| ctx.eval::<String, _>("__spike_drain()"))
                .map_err(|error| anyhow::anyhow!("{error}"))?;
            let jobs: Vec<Value> = serde_json::from_str(&jobs).unwrap_or_default();
            if jobs.is_empty() {
                let Some(std::cmp::Reverse((due, _, id))) = timers.pop() else {
                    break;
                };
                if !timer_live(&ctx, id)? {
                    continue;
                }
                let wait = due
                    .saturating_duration_since(Instant::now())
                    .min(deadline.saturating_duration_since(Instant::now()));
                if let Some(handle) = &handle {
                    handle.block_on(tokio::time::sleep(wait));
                } else {
                    std::thread::sleep(wait);
                }
                if Instant::now() >= deadline {
                    continue;
                }
                invoke(&ctx, id, &Value::Array(Vec::new()))?;
                continue;
            }
            if jobs.len() > MAX_HTTP_IN_FLIGHT + MAX_TIMERS {
                bail!("script `{}` queued too many host jobs", script.name);
            }
            for job in jobs {
                let kind = job.get("kind").and_then(Value::as_str).unwrap_or("");
                let id = job.get("id").and_then(Value::as_u64).unwrap_or(0);
                match kind {
                    "http" => {
                        let mut request = parse_http_job(&job, script.timeout)?;
                        request.timeout = request
                            .timeout
                            .min(deadline.saturating_duration_since(Instant::now()));
                        let _permit = runtime
                            .http_permits
                            .try_acquire()
                            .map_err(|_| anyhow::anyhow!("$httpClient concurrency limit"))?;
                        let Some(handle) = &handle else {
                            bail!("$httpClient requires the async runtime");
                        };
                        let response = handle.block_on(http_client::execute(
                            request,
                            deps.router.as_ref(),
                            deps.engine.as_ref(),
                            deps.dns.as_ref(),
                            deps.geoip.as_ref(),
                        ));
                        let args = serde_json::json!([
                            response.error,
                            {
                                "status": response.status,
                                "headers": response.headers,
                                "trailers": response.trailers
                            },
                            response.data
                        ]);
                        invoke(&ctx, id, &args)?;
                    }
                    "http_api" => {
                        let request = parse_http_api_job(&job)?;
                        let _permit = runtime
                            .http_permits
                            .try_acquire()
                            .map_err(|_| anyhow::anyhow!("$httpAPI concurrency limit"))?;
                        let Some(handle) = &handle else {
                            bail!("$httpAPI requires the async runtime");
                        };
                        if let Some(editor) = &deps.editor {
                            let context = crate::runtime::http_api::editor::EditorHttpApi {
                                router: deps
                                    .router
                                    .as_deref()
                                    .context("Editor script router is unavailable")?,
                                engine: deps
                                    .engine
                                    .as_ref()
                                    .context("Editor script engine is unavailable")?,
                                dns: deps
                                    .dns
                                    .as_ref()
                                    .context("Editor script DNS is unavailable")?,
                                geoip: deps
                                    .geoip
                                    .as_deref()
                                    .context("Editor script GeoIP is unavailable")?,
                                scripts: &runtime,
                                events: deps
                                    .events
                                    .as_deref()
                                    .context("Editor script events are unavailable")?,
                                outbound_lock: &editor.outbound_lock,
                            };
                            let response = handle.block_on(async {
                                tokio::time::timeout(
                                    deadline.saturating_duration_since(Instant::now()),
                                    context.call(&request.method, &request.path, request.body),
                                )
                                .await
                                .context("Editor script control API timed out")?
                            })?;
                            invoke(&ctx, id, &serde_json::json!([response]))?;
                            continue;
                        }
                        let Some(plane) = deps.control_plane.as_ref().and_then(Weak::upgrade)
                        else {
                            bail!("$httpAPI is unavailable before the control plane is ready");
                        };
                        let response = handle.block_on(async {
                            tokio::time::timeout(
                                deadline.saturating_duration_since(Instant::now()),
                                plane.call_http_api(request.method, request.path, request.body),
                            )
                            .await
                            .context("$httpAPI timed out")?
                        })?;
                        invoke(&ctx, id, &serde_json::json!([response]))?;
                    }
                    "timer" => {
                        let delay = job.get("delay").and_then(Value::as_u64).unwrap_or(0);
                        let due = Instant::now() + Duration::from_millis(delay);
                        timers.push(std::cmp::Reverse((due, timer_sequence, id)));
                        timer_sequence += 1;
                    }
                    "retest" => {
                        let group = job
                            .get("group")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        let result = if let (Some(handle), Some(engine)) = (&handle, &deps.engine) {
                            let retest = handle.block_on(tokio::time::timeout(
                                deadline.saturating_duration_since(Instant::now()),
                                engine.test_group(&group, None, deps.dns.clone()),
                            ));
                            match retest
                                .unwrap_or_else(|_| Err(anyhow::anyhow!("retest timed out")))
                            {
                                Ok(results) => serde_json::json!([{
                                    "availablePolicyNames": results
                                        .into_iter()
                                        .filter(|item| item.ok)
                                        .map(|item| item.member)
                                        .collect::<Vec<_>>()
                                }]),
                                Err(error) => {
                                    serde_json::json!([{ "error": format!("{error:#}") }])
                                }
                            }
                        } else {
                            serde_json::json!([{ "error": "retest is unavailable" }])
                        };
                        invoke(&ctx, id, &result)?;
                    }
                    other => bail!("unknown host job `{other}`"),
                }
            }
        }

        let raw = ctx
            .with(|ctx| {
                ctx.eval::<String, _>("var __r = __spike_result(); __r === null ? \"\" : __r")
            })
            .map_err(|error| anyhow::anyhow!("{error}"))?;
        if raw.is_empty() {
            bail!("script `{}` did not call $done()", script.name);
        }
        let mut value = serde_json::from_str(&raw).unwrap_or(Value::Object(Map::new()));
        let mut stashed = stashed_bodies
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let has_body_marker = value
            .get("body")
            .is_some_and(|field| is_binary_slot_marker(field, 0));
        let has_response_body_marker = value
            .get("response")
            .and_then(|response| response.get("body"))
            .is_some_and(|field| is_binary_slot_marker(field, 1));
        let stashed_body = has_body_marker.then(|| stashed.body.take()).flatten();
        let stashed_response_body = has_response_body_marker
            .then(|| stashed.response_body.take())
            .flatten();
        let (binary_body, response_binary_body) = if native_binary_output {
            if stashed_body.is_some()
                && let Some(object) = value.as_object_mut()
            {
                object.remove("body");
            }
            if stashed_response_body.is_some()
                && let Some(response) = value.get_mut("response").and_then(Value::as_object_mut)
            {
                response.remove("body");
            }
            (stashed_body, stashed_response_body)
        } else {
            if let Some(bytes) = stashed_body
                && let Some(object) = value.as_object_mut()
            {
                object.insert("body".into(), super::encode_body(&bytes, true));
            }
            if let Some(bytes) = stashed_response_body
                && let Some(response) = value.get_mut("response").and_then(Value::as_object_mut)
            {
                response.insert("body".into(), super::encode_body(&bytes, true));
            }
            (None, None)
        };
        Ok(ScriptOutput {
            value,
            binary_body,
            response_binary_body,
        })
    })();
    // Deterministically release all pinned runtime/editor dependencies before
    // returning the pooled JsRuntime so retired routing graphs drop at once.
    drop(
        host_slot
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .take(),
    );
    if !interrupt.load(Ordering::Relaxed) && Instant::now() < deadline && session_result.is_ok() {
        return_pooled_runtime(rt);
    } else {
        rt.set_interrupt_handler(None);
    }
    session_result
}

fn invoke(ctx: &JsContext, id: u64, args: &Value) -> Result<()> {
    let payload = serde_json::to_string(args)?;
    ctx.with(|ctx| {
        let invoke = ctx
            .globals()
            .get::<_, Function>("__spike_invoke")
            .map_err(|error| anyhow::anyhow!("{error}"))?;
        // An exception in a timer or host callback ends the script.
        invoke
            .call::<_, ()>((id, payload))
            .catch(&ctx)
            .map_err(|error| anyhow::anyhow!("script callback: {error}"))
    })?;
    check_fatal(ctx)
}

/// Stops the script after a limit violation, even when the script caught the
/// error thrown at the call site.
fn check_fatal(ctx: &JsContext) -> Result<()> {
    let fatal = ctx
        .with(|ctx| ctx.eval::<String, _>("__spike_fatal()"))
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    if fatal.is_empty() {
        Ok(())
    } else {
        Err(anyhow::anyhow!("script stopped: {fatal}"))
    }
}

/// User scripts run as sloppy-mode global code, as shared scripts expect;
/// for example, assigning an undeclared name creates a global.
fn user_script_eval_options() -> rquickjs::context::EvalOptions {
    let mut options = rquickjs::context::EvalOptions::default();
    options.strict = false;
    options
}

fn timer_live(ctx: &JsContext, id: u64) -> Result<bool> {
    ctx.with(|ctx| {
        ctx.globals()
            .get::<_, Function>("__spike_timer_live")
            .and_then(|live| live.call::<_, bool>((id,)))
            .map_err(|error| anyhow::anyhow!("{error}"))
    })
}

fn static_environment_json() -> &'static str {
    static ENV_JSON: OnceLock<String> = OnceLock::new();
    ENV_JSON.get_or_init(|| {
        serde_json::json!({
            "system": std::env::consts::OS,
            "surge-build": crate::VERSION,
            "surge-version": crate::VERSION,
            "language": std::env::var("LANG").unwrap_or_else(|_| "C".into()),
            "device-model": std::env::consts::ARCH,
            "spike-version": crate::VERSION,
        })
        .to_string()
    })
}

fn inject_globals(ctx: &Ctx<'_>, script: &ScriptDefinition, input: &ScriptInput) -> Result<()> {
    let start = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|value| value.as_secs_f64())
        .unwrap_or(0.0);
    let session = format!("{:08x}", rand::random::<u32>());
    let network = network_object();
    let script_info = serde_json::json!({
        "name": script.name,
        "type": script.kind.as_str(),
        "startTime": start,
        "sessionID": session,
        "binaryBodyMode": script.binary_body_mode,
    });
    set_raw_json_global(ctx, "$environment", static_environment_json())?;
    set_json_global(ctx, "$network", &network)?;
    set_json_global(ctx, "$script", &script_info)?;
    if let Some(argument) = &script.argument {
        ctx.globals()
            .set("$argument", argument.as_str())
            .map_err(|error| anyhow::anyhow!("bind $argument: {error}"))?;
    }
    if let Some(trigger) = &input.trigger {
        ctx.globals()
            .set("$trigger", trigger.as_str())
            .map_err(|error| anyhow::anyhow!("bind $trigger: {error}"))?;
    }
    if let Some(request) = &input.request {
        set_json_global(ctx, "$request", request)?;
    }
    if let Some(response) = &input.response {
        set_json_global(ctx, "$response", response)?;
    }
    if let Some(bytes) = &input.request_binary_body
        && let Ok(request) = ctx.globals().get::<_, JsObject>("$request")
    {
        let array = TypedArray::<u8>::new_copy(ctx.clone(), bytes.as_slice())
            .map_err(|error| anyhow::anyhow!("inject $request.body: {error}"))?;
        request
            .set("body", array)
            .map_err(|error| anyhow::anyhow!("bind $request.body: {error}"))?;
    }
    if let Some(bytes) = &input.response_binary_body
        && let Ok(response) = ctx.globals().get::<_, JsObject>("$response")
    {
        let array = TypedArray::<u8>::new_copy(ctx.clone(), bytes.as_slice())
            .map_err(|error| anyhow::anyhow!("inject $response.body: {error}"))?;
        response
            .set("body", array)
            .map_err(|error| anyhow::anyhow!("bind $response.body: {error}"))?;
    }
    if let Some(domain) = &input.domain {
        ctx.globals()
            .set("$domain", domain.as_str())
            .map_err(|error| anyhow::anyhow!("bind $domain: {error}"))?;
    }
    if let Some(event) = &input.event {
        set_json_global(ctx, "$event", event)?;
    }
    if let Some(cronexp) = &input.cronexp {
        ctx.globals()
            .set("$cronexp", cronexp.as_str())
            .map_err(|error| anyhow::anyhow!("bind $cronexp: {error}"))?;
    }
    if let Some(intent) = &input.intent {
        set_json_global(ctx, "$intent", intent)?;
    } else {
        set_raw_json_global(ctx, "$intent", r#"{"parameter":null}"#)?;
    }
    if let Some(panel) = &input.input {
        set_json_global(ctx, "$input", panel)?;
    }
    let needs_legacy_restore = input
        .request
        .as_ref()
        .and_then(|v| v.get("body"))
        .is_some_and(|b| b.is_object() || b.is_array())
        || input
            .response
            .as_ref()
            .and_then(|v| v.get("body"))
            .is_some_and(|b| b.is_object() || b.is_array());
    if needs_legacy_restore {
        ctx.eval::<(), _>(
            r#"
            if (typeof $request === 'object' && $request && $request.body !== undefined) {
              $request.body = __spike_restore_binary($request.body);
              if (Array.isArray($request.body)) $request.body = Uint8Array.from($request.body);
            }
            if (typeof $response === 'object' && $response && $response.body !== undefined) {
              $response.body = __spike_restore_binary($response.body);
              if (Array.isArray($response.body)) $response.body = Uint8Array.from($response.body);
            }
            "#,
        )
        .catch(ctx)
        .map_err(|error| anyhow::anyhow!("promote binary bodies: {error}"))?;
    }
    Ok(())
}

fn session_heap_limit(script: &ScriptDefinition) -> usize {
    if script.requires_body {
        MAX_HEAP.saturating_add(script.max_size.saturating_mul(BODY_HEAP_FACTOR))
    } else {
        MAX_HEAP
    }
}

/// Bind native binary transfer helpers: direct TypedArray stashing for `$done`
/// and `$utils.ungzip`, plus base64 helpers for legacy JSON envelopes (`$httpClient`).
fn bind_binary(ctx: &Ctx<'_>, stashed: Arc<Mutex<StashedBodies>>) -> Result<()> {
    let globals = ctx.globals();
    globals
        .set(
            "__spike_base64_encode",
            Function::new(ctx.clone(), base64_encode)
                .map_err(|error| anyhow::anyhow!("create base64 encoder: {error}"))?,
        )
        .map_err(|error| anyhow::anyhow!("bind base64 encoder: {error}"))?;
    globals
        .set(
            "__spike_base64_decode",
            Function::new(ctx.clone(), base64_decode)
                .map_err(|error| anyhow::anyhow!("create base64 decoder: {error}"))?,
        )
        .map_err(|error| anyhow::anyhow!("bind base64 decoder: {error}"))?;
    globals
        .set(
            "__spike_stash_binary",
            Function::new(
                ctx.clone(),
                move |ctx: Ctx<'_>, slot: u8, bytes: TypedArray<'_, u8>| -> rquickjs::Result<()> {
                    // SAFETY: no JavaScript runs while the borrowed bytes are copied.
                    let Some(slice) = (unsafe { bytes.as_bytes() }) else {
                        return Err(Exception::throw_type(
                            &ctx,
                            "binary body buffer is detached",
                        ));
                    };
                    let mut guard = stashed.lock().unwrap_or_else(|error| error.into_inner());
                    match slot {
                        0 => guard.body = Some(slice.to_vec()),
                        1 => guard.response_body = Some(slice.to_vec()),
                        _ => {}
                    }
                    Ok(())
                },
            )
            .map_err(|error| anyhow::anyhow!("create binary stash helper: {error}"))?,
        )
        .map_err(|error| anyhow::anyhow!("bind binary stash helper: {error}"))?;
    globals
        .set(
            "__spike_ungzip_raw",
            Function::new(ctx.clone(), ungzip_raw)
                .map_err(|error| anyhow::anyhow!("create ungzip helper: {error}"))?,
        )
        .map_err(|error| anyhow::anyhow!("bind ungzip helper: {error}"))?;
    Ok(())
}

fn is_binary_slot_marker(value: &Value, expected_slot: u64) -> bool {
    let Some(object) = value.as_object() else {
        return false;
    };
    object.len() == 1
        && object.get("__spike_binary_slot").and_then(Value::as_u64) == Some(expected_slot)
}

fn ungzip_raw<'js>(
    ctx: Ctx<'js>,
    bytes: TypedArray<'js, u8>,
) -> rquickjs::Result<rquickjs::Value<'js>> {
    // SAFETY: no JavaScript runs while the borrowed bytes are read.
    let Some(slice) = (unsafe { bytes.as_bytes() }) else {
        return Err(Exception::throw_type(
            &ctx,
            "binary body buffer is detached",
        ));
    };
    let Some(decoded) = ungzip_bytes(slice) else {
        return Ok(rquickjs::Value::new_null(ctx));
    };
    Ok(TypedArray::new_copy(ctx, decoded)?.into_value())
}

fn base64_encode<'js>(ctx: Ctx<'js>, bytes: TypedArray<'js, u8>) -> rquickjs::Result<String> {
    // SAFETY: no JavaScript runs while the borrowed bytes are encoded.
    let Some(encoded) = (unsafe { bytes.as_bytes() })
        .map(|bytes| base64::engine::general_purpose::STANDARD.encode(bytes))
    else {
        return Err(Exception::throw_type(
            &ctx,
            "binary body buffer is detached",
        ));
    };
    Ok(encoded)
}

fn base64_decode<'js>(ctx: Ctx<'js>, encoded: String) -> rquickjs::Result<TypedArray<'js, u8>> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|error| Exception::throw_type(&ctx, &format!("invalid base64 body: {error}")))?;
    TypedArray::new_copy(ctx, bytes)
}

fn set_json_global(ctx: &Ctx<'_>, name: &str, value: &Value) -> Result<()> {
    let json = serde_json::to_string(value)?;
    set_raw_json_global(ctx, name, &json)
}

fn set_raw_json_global(ctx: &Ctx<'_>, name: &str, json: &str) -> Result<()> {
    let parsed = ctx
        .json_parse(json)
        .catch(ctx)
        .map_err(|error| anyhow::anyhow!("inject {name}: {error}"))?;
    ctx.globals()
        .set(name, parsed)
        .map_err(|error| anyhow::anyhow!("bind {name}: {error}"))
}

/// Runtime services a script session reaches through `__spike_cmd`.
struct HostBindings {
    store: Arc<ScriptStore>,
    default_key: String,
    script_name: String,
    events: Option<Arc<RuntimeEventLog>>,
    router: Option<Arc<Router>>,
    engine: Option<Arc<PolicyEngine>>,
    geoip: Option<Arc<GeoDb>>,
    rewrite_enabled: Arc<AtomicBool>,
    capture_enabled: Arc<AtomicBool>,
    editor: bool,
}

struct BoundHost {
    host: HostBindings,
    editor_logs: Option<Arc<Mutex<super::editor_logs::EditorLogs>>>,
    control_plane: Option<Weak<dyn crate::runtime::control_hooks::ControlHooks>>,
}

fn bind_host(
    ctx: &Ctx<'_>,
    host_slot: Arc<Mutex<Option<BoundHost>>>,
    allow_notification: bool,
) -> Result<()> {
    let globals = ctx.globals();
    globals
        .set("__spike_allow_notification", allow_notification)
        .map_err(|error| anyhow::anyhow!("bind notification permission: {error}"))?;
    globals
        .set(
            "__spike_cmd",
            Function::new(ctx.clone(), {
                move |payload: String| -> String {
                    let guard = host_slot.lock().unwrap_or_else(|error| error.into_inner());
                    let Some(bound) = guard.as_ref() else {
                        return "null".into();
                    };
                    let host = &bound.host;
                    if !host.editor
                        && let Some(plane) = bound.control_plane.as_ref().and_then(Weak::upgrade)
                        && let Ok(value) = serde_json::from_str::<Value>(&payload)
                        && value.get("op").and_then(Value::as_str) == Some("notify")
                    {
                        let mut data = Map::new();
                        for field in ["title", "subtitle", "body"] {
                            if let Some(value) = value.get(field) {
                                data.insert(field.into(), value.clone());
                            }
                        }
                        data.insert(
                            "identifier".into(),
                            Value::String(format!("spike-script-{:032x}", rand::random::<u128>())),
                        );
                        if let Some(options) = value.get("options") {
                            data.insert("script-options".into(), options.clone());
                        }
                        plane.post_script_notification(Value::Object(data));
                    }
                    if let Some(logs) = &bound.editor_logs
                        && let Ok(value) = serde_json::from_str::<Value>(&payload)
                        && value.get("op").and_then(Value::as_str) == Some("log")
                    {
                        logs.lock()
                            .unwrap_or_else(|error| error.into_inner())
                            .push(value.get("message").and_then(Value::as_str).unwrap_or(""));
                        // Editor console output stays local to this invocation.
                        return "null".into();
                    }
                    dispatch_host_cmd(&payload, host)
                }
            })
            .map_err(|error| anyhow::anyhow!("create host cmd: {error}"))?,
        )
        .map_err(|error| anyhow::anyhow!("bind host cmd: {error}"))?;
    if let Some(bytecode) = host_prelude_bytecode(ctx) {
        eval_bytecode(ctx, &bytecode).map_err(|error| anyhow::anyhow!("host prelude: {error}"))?;
    } else {
        ctx.eval::<(), _>(HOST_PRELUDE)
            .catch(ctx)
            .map_err(|error| anyhow::anyhow!("host prelude: {error}"))?;
    }
    Ok(())
}

fn dispatch_host_cmd(payload: &str, host: &HostBindings) -> String {
    let store = &*host.store;
    let default_key = host.default_key.as_str();
    let rewrite_enabled = &*host.rewrite_enabled;
    let capture_enabled = &*host.capture_enabled;
    let router = host.router.as_ref();
    let engine = host.engine.as_ref();
    let events = host.events.as_ref();
    let geoip = host.geoip.as_ref();
    let script_name = host.script_name.as_str();
    let editor = host.editor;
    let Ok(value) = serde_json::from_str::<Value>(payload) else {
        return "null".into();
    };
    match value.get("op").and_then(Value::as_str).unwrap_or("") {
        "store_read" => {
            let key = value
                .get("key")
                .and_then(Value::as_str)
                .unwrap_or(default_key);
            serde_json::to_string(&store.read(key)).unwrap_or_else(|_| "null".into())
        }
        "store_write" => {
            let key = value
                .get("key")
                .and_then(Value::as_str)
                .unwrap_or(default_key);
            let data = value.get("data");
            let ok = match data {
                None | Some(Value::Null) => store.write(key, None).is_ok(),
                Some(Value::String(text)) => store.write(key, Some(text)).unwrap_or(false),
                Some(other) => store.write(key, Some(&other.to_string())).unwrap_or(false),
            };
            if ok { "true".into() } else { "false".into() }
        }
        "log" | "notify" | "logbook" => {
            let message = value
                .get("message")
                .or_else(|| value.get("content"))
                .or_else(|| value.get("title"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let text = bounded_record_text(message);
            if !editor {
                info!(script = %script_name, "{text}");
            }
            if let Some(events) = events {
                let mut payload = serde_json::Map::new();
                payload.insert("script".into(), Value::String(script_name.to_string()));
                payload.insert("content".into(), Value::String(text));
                for field in ["subtitle", "body"] {
                    if let Some(field_value) = value.get(field) {
                        let field_value = match field_value.as_str() {
                            Some(text) => Value::String(bounded_record_text(text)),
                            None => field_value.clone(),
                        };
                        payload.insert(field.into(), field_value);
                    }
                }
                if let Some(options) = value.get("options") {
                    payload.insert("options".into(), options.clone());
                }
                events.publish("script.log", Value::Object(payload));
            }
            "null".into()
        }
        "ungzip" => {
            let Some(bytes) = value
                .get("bytes")
                .filter(|bytes| bytes.is_array() || super::binary_envelope(bytes).is_some())
            else {
                return "null".into();
            };
            let Ok(raw) = super::decode_body(bytes) else {
                return "null".into();
            };
            match ungzip_bytes(&raw) {
                Some(decoded) => serde_json::to_string(&super::encode_body(&decoded, true))
                    .unwrap_or_else(|_| "null".into()),
                None => "null".into(),
            }
        }
        "set_capture" => {
            let enabled = value
                .get("enabled")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            capture_enabled.store(enabled, Ordering::Relaxed);
            "true".into()
        }
        "geoip" => value
            .get("ip")
            .and_then(Value::as_str)
            .and_then(|ip| ip.parse().ok())
            .and_then(|ip| geoip.and_then(|db| db.country_code(ip)))
            .map(|code| format!("\"{code}\""))
            .unwrap_or_else(|| "null".into()),
        "ipasn" => value
            .get("ip")
            .and_then(Value::as_str)
            .and_then(|ip| ip.parse().ok())
            .and_then(|ip| geoip.and_then(|db| db.asn(ip)))
            .map(|asn| asn.to_string())
            .unwrap_or_else(|| "null".into()),
        "ipaso" => value
            .get("ip")
            .and_then(Value::as_str)
            .and_then(|ip| ip.parse().ok())
            .and_then(|ip| geoip.and_then(|db| db.aso(ip)))
            .map(|name| serde_json::to_string(&name).unwrap_or_else(|_| "null".into()))
            .unwrap_or_else(|| "null".into()),
        "set_rewrite" => {
            let enabled = value
                .get("enabled")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            rewrite_enabled.store(enabled, Ordering::Relaxed);
            "true".into()
        }
        "set_mode" => {
            let Some(router) = router else {
                return "false".into();
            };
            match value.get("mode").and_then(Value::as_str).unwrap_or("") {
                "direct" => {
                    router.set_outbound_mode(OutboundMode::Direct, None);
                    "true".into()
                }
                "rule" => {
                    router.set_outbound_mode(OutboundMode::Rule, None);
                    "true".into()
                }
                "global-proxy" => {
                    let (_, current) = router.outbound_mode();
                    if current.is_none() {
                        return "false".into();
                    }
                    router.set_outbound_mode(OutboundMode::Global, current);
                    "true".into()
                }
                _ => "false".into(),
            }
        }
        "set_group" => {
            let Some(engine) = engine else {
                return "false".into();
            };
            let group = value.get("group").and_then(Value::as_str).unwrap_or("");
            let policy = value.get("policy").and_then(Value::as_str).unwrap_or("");
            match tokio::runtime::Handle::try_current() {
                Ok(handle) => {
                    if handle.block_on(engine.select_member(group, policy)).is_ok() {
                        "true".into()
                    } else {
                        "false".into()
                    }
                }
                Err(_) => "false".into(),
            }
        }
        "group_details" => {
            let Some(engine) = engine else {
                return "{\"groups\":{},\"decisions\":{}}".into();
            };
            let handle = tokio::runtime::Handle::try_current().ok();
            let mut groups = Map::new();
            let mut decisions = Map::new();
            for group in engine.group_values() {
                if !matches!(group.kind, crate::runtime::policy::GroupKind::Select) {
                    continue;
                }
                groups.insert(
                    group.name.clone(),
                    Value::Array(
                        group
                            .members
                            .iter()
                            .map(|member| Value::String(member.clone()))
                            .collect(),
                    ),
                );
                let selected = handle.as_ref().and_then(|handle| {
                    handle.block_on(async {
                        engine
                            .current_override(&group.name)
                            .await
                            .or_else(|| group.members.first().cloned())
                    })
                });
                if let Some(selected) = selected {
                    decisions.insert(group.name.clone(), Value::String(selected));
                }
            }
            serde_json::to_string(&serde_json::json!({
                "groups": groups,
                "decisions": decisions
            }))
            .unwrap_or_else(|_| "{}".into())
        }
        _ => "null".into(),
    }
}

fn bounded_record_text(text: &str) -> String {
    if text.len() <= MAX_RECORD_TEXT {
        return text.to_string();
    }
    let mut bounded = text[..text.floor_char_boundary(MAX_RECORD_TEXT)].to_string();
    bounded.push('…');
    bounded
}

struct ScriptHttpApiRequest {
    method: String,
    path: String,
    body: Value,
}

fn parse_http_api_job(job: &Value) -> Result<ScriptHttpApiRequest> {
    let method = job
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_uppercase();
    if method.is_empty() {
        bail!("$httpAPI method is required");
    }
    let path = job
        .get("path")
        .and_then(Value::as_str)
        .context("$httpAPI path is required")?
        .trim()
        .to_string();
    if !path.starts_with('/') {
        bail!("$httpAPI path must start with /");
    }
    let body = job.get("body").cloned().unwrap_or(Value::Null);
    let encoded = serde_json::to_vec(&body).context("encode $httpAPI body")?;
    if encoded.len() > MAX_HTTP_API_BODY {
        bail!("$httpAPI body exceeds {MAX_HTTP_API_BODY} bytes");
    }
    Ok(ScriptHttpApiRequest { method, path, body })
}

fn parse_http_job(job: &Value, default_timeout: Duration) -> Result<ScriptHttpRequest> {
    let method = job
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or("GET")
        .to_string();
    let opts = job.get("opts").cloned().unwrap_or(Value::Null);
    let (
        url,
        mut headers,
        body,
        timeout,
        policy,
        insecure,
        auto_redirect,
        binary_mode,
        full_header_mode,
    ) = match opts {
        Value::String(url) => (
            url,
            Vec::new(),
            None,
            default_timeout,
            None,
            false,
            true,
            false,
            false,
        ),
        Value::Object(map) => {
            let url = map
                .get("url")
                .and_then(Value::as_str)
                .context("$httpClient options require url")?
                .to_string();
            let headers = match map.get("headers") {
                Some(Value::Object(headers)) => headers
                    .iter()
                    .map(|(name, value)| {
                        (
                            name.clone(),
                            value.as_str().unwrap_or(&value.to_string()).to_string(),
                        )
                    })
                    .collect(),
                _ => Vec::new(),
            };
            let body = map
                .get("body")
                .map(|value| match value {
                    Value::String(text) => Ok(text.as_bytes().to_vec()),
                    value if super::binary_envelope(value).is_some() => super::decode_body(value),
                    Value::Object(_) | Value::Array(_) => {
                        Ok(serde_json::to_vec(value).unwrap_or_default())
                    }
                    other => Ok(other.to_string().into_bytes()),
                })
                .transpose()?;
            let timeout = map
                .get("timeout")
                .and_then(Value::as_f64)
                .map(|seconds| Duration::from_secs_f64(seconds.max(0.1)))
                .unwrap_or(default_timeout);
            let policy = map
                .get("policy")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let insecure = map
                .get("insecure")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let auto_redirect = map
                .get("auto-redirect")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let binary_mode = map
                .get("binary-mode")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let full_header_mode = map
                .get("full-header-mode")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            (
                url,
                headers,
                body,
                timeout,
                policy,
                insecure,
                auto_redirect,
                binary_mode,
                full_header_mode,
            )
        }
        _ => bail!("invalid $httpClient options"),
    };
    let policy_descriptor = job
        .get("opts")
        .and_then(Value::as_object)
        .and_then(|map| map.get("policy-descriptor"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    if let Some(Value::Object(map)) = job.get("opts")
        && map.get("body").is_some_and(Value::is_object)
        && !headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("content-type"))
    {
        headers.push(("Content-Type".into(), "application/json".into()));
    }
    Ok(ScriptHttpRequest {
        method,
        url,
        headers,
        body,
        timeout,
        policy,
        policy_descriptor,
        insecure,
        auto_redirect,
        binary_mode,
        full_header_mode,
    })
}

const MAX_UNGZIP: usize = 16 * 1024 * 1024;

fn ungzip_bytes(data: &[u8]) -> Option<Vec<u8>> {
    use flate2::read::GzDecoder;
    use std::io::Read;
    // Stop one byte past the limit, so a small bomb cannot inflate unbounded.
    let mut decoder = GzDecoder::new(data).take(MAX_UNGZIP as u64 + 1);
    let mut decoded = Vec::new();
    decoder.read_to_end(&mut decoded).ok()?;
    if decoded.len() > MAX_UNGZIP {
        return None;
    }
    Some(decoded)
}

fn network_object() -> Value {
    let snapshot = network::current();
    let router = snapshot
        .routers
        .first()
        .map(ToString::to_string)
        .unwrap_or_default();
    serde_json::json!({
        "wifi": {
            "ssid": snapshot.ssid,
            "bssid": snapshot.bssid,
        },
        "v4": {
            "primaryAddress": null,
            "primaryInterface": null,
            "primaryRouter": router,
        },
        "v6": {
            "primaryAddress": null,
            "primaryInterface": null,
        },
        "dns": [],
        "cellular-data": {
            "carrier": snapshot.mccmnc,
            "radio": snapshot.cellular_radio,
        },
    })
}

fn rule_request(meta: &RequestMeta) -> Value {
    serde_json::json!({
        "hostname": meta.host,
        "destPort": meta.port,
        "sourcePort": meta.src_port,
        "protocol": meta.protocol,
        "processPath": meta.process_path,
        "userAgent": meta.user_agent,
        "url": meta.url,
        "sourceIP": meta.src_ip.map(|ip| ip.to_string()),
        "listenPort": meta.in_port,
        "dnsResult": {
            "v4Addresses": meta.ip.filter(std::net::IpAddr::is_ipv4).map(|ip| vec![ip.to_string()]).unwrap_or_default(),
            "v6Addresses": meta.ip.filter(std::net::IpAddr::is_ipv6).map(|ip| vec![ip.to_string()]).unwrap_or_default(),
        }
    })
}

fn spike_eval(spec: &str, meta: &RequestMeta) -> bool {
    for part in spec.split(';') {
        let Some((key, value)) = part.split_once('=') else {
            continue;
        };
        match key.trim() {
            "host" if host_glob(value.trim(), &meta.host) => {
                return true;
            }
            "port" if value.trim().parse::<u16>().ok() == Some(meta.port) => {
                return true;
            }
            _ => {}
        }
    }
    false
}

fn host_glob(pattern: &str, text: &str) -> bool {
    let pattern = pattern.to_ascii_lowercase();
    let text = text.to_ascii_lowercase();
    let mut chars = pattern.chars().peekable();
    let mut rest = text.as_str();
    while let Some(item) = chars.next() {
        match item {
            '*' => {
                if chars.peek().is_none() {
                    return true;
                }
                let next: String = chars.by_ref().take_while(|ch| *ch != '*').collect();
                if next.is_empty() {
                    continue;
                }
                if let Some(index) = rest.find(&next) {
                    rest = &rest[index + next.len()..];
                } else {
                    return false;
                }
            }
            '?' => {
                let mut chars = rest.chars();
                if chars.next().is_none() {
                    return false;
                }
                rest = chars.as_str();
            }
            other => {
                if let Some(stripped) = rest.strip_prefix(other) {
                    rest = stripped;
                } else {
                    return false;
                }
            }
        }
    }
    rest.is_empty()
}

static SESSION: AtomicU64 = AtomicU64::new(1);

pub(crate) fn next_request_id() -> String {
    format!("s{:x}", SESSION.fetch_add(1, Ordering::Relaxed))
}

#[cfg(test)]
mod behavior_tests;

#[cfg(test)]
mod permit_tests;
