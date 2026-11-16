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
    CatchResultExt, Context as JsContext, Ctx, Exception, Function, Runtime as JsRuntime,
    TypedArray,
};
use serde_json::{Map, Value};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::Semaphore;
use tracing::{debug, info, warn};

const MAX_HEAP: usize = 16 * 1024 * 1024;
/// Heap allowed per byte of `max-size` on top of `MAX_HEAP`, so a body at the
/// limit fits with its encoded copy, a decoded copy, and the returned result.
const BODY_HEAP_FACTOR: usize = 4;
const MAX_STACK: usize = 256 * 1024;
const MAX_CONCURRENT: usize = 4;
const MAX_HTTP_IN_FLIGHT: usize = 20;
const MAX_HTTP_API_BODY: usize = 1024 * 1024;
const MAX_TIMERS: usize = 64;
/// Script log and logbook records stay in the recent event ring, so each
/// text field is bounded.
const MAX_RECORD_TEXT: usize = 64 * 1024;
const MAX_NESTED_SESSIONS: u32 = 3;
const PRELUDE: &str = r#"
var __spike = { done: null, jobs: [], callbacks: Object.create(null), nextId: 1, timerCount: 0 };
function __spike_bytes(value) {
  if (!value) return value;
  if (value instanceof ArrayBuffer) value = new Uint8Array(value);
  else if (!(value instanceof Uint8Array) && value.buffer instanceof ArrayBuffer
      && typeof value.byteLength === 'number') {
    value = new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  }
  if (value instanceof Uint8Array) return {__spike_binary_base64: __spike_base64_encode(value)};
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
    if (value.body !== undefined) value.body = __spike_bytes(value.body);
    if (value.response && value.response.body !== undefined) {
      value.response.body = __spike_bytes(value.response.body);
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
  var jobs = __spike.jobs;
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
  if (__spike.timerCount >= 64) throw new Error('too many timers');
  __spike.timerCount++;
  var ms = Number(delay) || 0;
  if (ms < 0) ms = 0;
  if (ms > 86400000) ms = 86400000;
  return __spike_push({kind:'timer', delay: ms}, fn);
}
function clearTimeout(id) {
  delete __spike.callbacks[id];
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

#[derive(Debug, Clone, Default)]
pub(crate) struct ScriptInput {
    pub trigger: Option<String>,
    pub request: Option<Value>,
    pub response: Option<Value>,
    pub domain: Option<String>,
    pub event: Option<Value>,
    pub cronexp: Option<String>,
    pub intent: Option<Value>,
    pub input: Option<Value>,
    pub allow_notification: bool,
    pub editor_logs: Option<Arc<Mutex<super::editor::EditorLogs>>>,
    pub deadline: Option<Instant>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct ScriptOutput {
    pub value: Value,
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

#[derive(Clone)]
pub(crate) struct ScriptRuntime {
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
    pub(crate) fn persistent_store(&self) -> &Arc<ScriptStore> {
        &self.store
    }

    pub(crate) fn source_content_binding(&self) -> blake3::Hash {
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

    pub(crate) fn enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    pub(crate) fn set_enabled(&self, enabled: bool) {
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
    let rt = JsRuntime::new().context("create JavaScript runtime")?;
    rt.set_memory_limit(session_heap_limit(&script));
    rt.set_max_stack_size(MAX_STACK);
    let interrupt = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&interrupt);
    rt.set_interrupt_handler(Some(Box::new(move || {
        flag.load(Ordering::Relaxed) || Instant::now() >= deadline
    })));
    let ctx = JsContext::full(&rt).context("create JavaScript context")?;
    let store = Arc::clone(&runtime.store);
    let default_key = script.name.clone();
    let script_name = script.name.clone();
    let events = deps.events.clone();
    let router = deps.router.clone();
    let engine = deps.engine.clone();
    let geoip = deps.geoip.clone();
    let rewrite_enabled = Arc::clone(&runtime.rewrite_enabled);
    let capture_enabled = Arc::clone(&runtime.capture_enabled);

    ctx.with(|ctx| -> Result<()> {
        bind_binary(&ctx)?;
        ctx.eval::<(), _>(PRELUDE)
            .catch(&ctx)
            .map_err(|error| anyhow::anyhow!("script prelude: {error}"))?;
        inject_globals(&ctx, &script, &input)?;
        if let Err(error) = bind_host(
            &ctx,
            store,
            default_key,
            script_name,
            events,
            router,
            engine,
            geoip,
            rewrite_enabled,
            capture_enabled,
            input.editor_logs.clone(),
            deps.editor.is_some(),
            script.kind != ScriptKind::Event || input.allow_notification,
            deps.control_plane.clone(),
        ) {
            return Err(error.context("bind script host"));
        }
        if let ScriptBody::JavaScript { source, .. } = &script.body
            && let Err(error) = ctx.eval::<(), _>(source.as_str()).catch(&ctx)
        {
            interrupt.store(true, Ordering::Relaxed);
            return Err(anyhow::anyhow!("script body: {error}"));
        }
        Ok(())
    })?;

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
            break;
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
                    let Some(plane) = deps.control_plane.as_ref().and_then(Weak::upgrade) else {
                        bail!("$httpAPI is unavailable before the control plane is ready");
                    };
                    let response = handle.block_on(plane.call_http_api(
                        request.method,
                        request.path,
                        request.body,
                    ))?;
                    invoke(&ctx, id, &serde_json::json!([response]))?;
                }
                "timer" => {
                    let delay = job.get("delay").and_then(Value::as_u64).unwrap_or(0);
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    let wait = Duration::from_millis(delay).min(remaining);
                    if let Some(handle) = &handle {
                        handle.block_on(tokio::time::sleep(wait));
                    } else {
                        std::thread::sleep(wait);
                    }
                    invoke(&ctx, id, &Value::Array(Vec::new()))?;
                }
                "retest" => {
                    let group = job
                        .get("group")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let result = if let (Some(handle), Some(engine)) = (&handle, &deps.engine) {
                        match handle.block_on(engine.test_group(&group, None, deps.dns.clone())) {
                            Ok(results) => serde_json::json!([{
                                "availablePolicyNames": results
                                    .into_iter()
                                    .filter(|item| item.ok)
                                    .map(|item| item.member)
                                    .collect::<Vec<_>>()
                            }]),
                            Err(error) => serde_json::json!([{ "error": format!("{error:#}") }]),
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
        .with(|ctx| ctx.eval::<String, _>("var __r = __spike_result(); __r === null ? \"\" : __r"))
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    if raw.is_empty() {
        bail!("script `{}` did not call $done()", script.name);
    }
    let value = serde_json::from_str(&raw).unwrap_or(Value::Object(Map::new()));
    Ok(ScriptOutput { value })
}

fn invoke(ctx: &JsContext, id: u64, args: &Value) -> Result<()> {
    let payload = serde_json::to_string(args)?;
    ctx.with(|ctx| {
        let invoke = ctx
            .globals()
            .get::<_, Function>("__spike_invoke")
            .map_err(|error| anyhow::anyhow!("{error}"))?;
        invoke
            .call::<_, ()>((id, payload))
            .map_err(|error| anyhow::anyhow!("{error}"))
    })
}

fn inject_globals(ctx: &Ctx<'_>, script: &ScriptDefinition, input: &ScriptInput) -> Result<()> {
    let start = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|value| value.as_secs_f64())
        .unwrap_or(0.0);
    let session = format!("{:08x}", rand::random::<u32>());
    let environment = serde_json::json!({
        "system": std::env::consts::OS,
        "surge-build": env!("CARGO_PKG_VERSION"),
        "surge-version": env!("CARGO_PKG_VERSION"),
        "language": std::env::var("LANG").unwrap_or_else(|_| "C".into()),
        "device-model": std::env::consts::ARCH,
        "spike-version": env!("CARGO_PKG_VERSION"),
    });
    let network = network_object();
    let script_info = serde_json::json!({
        "name": script.name,
        "type": script.kind.as_str(),
        "startTime": start,
        "sessionID": session,
        "binaryBodyMode": script.binary_body_mode,
    });
    eval_json(ctx, "$environment", &environment)?;
    eval_json(ctx, "$network", &network)?;
    eval_json(ctx, "$script", &script_info)?;
    if let Some(argument) = &script.argument {
        eval_json(ctx, "$argument", &Value::String(argument.clone()))?;
    }
    if let Some(trigger) = &input.trigger {
        eval_json(ctx, "$trigger", &Value::String(trigger.clone()))?;
    }
    if let Some(request) = &input.request {
        eval_json(ctx, "$request", request)?;
    }
    if let Some(response) = &input.response {
        eval_json(ctx, "$response", response)?;
    }
    if let Some(domain) = &input.domain {
        eval_json(ctx, "$domain", &Value::String(domain.clone()))?;
    }
    if let Some(event) = &input.event {
        eval_json(ctx, "$event", event)?;
    }
    if let Some(cronexp) = &input.cronexp {
        eval_json(ctx, "$cronexp", &Value::String(cronexp.clone()))?;
    }
    eval_json(
        ctx,
        "$intent",
        input
            .intent
            .as_ref()
            .unwrap_or(&serde_json::json!({ "parameter": null })),
    )?;
    if let Some(panel) = &input.input {
        eval_json(ctx, "$input", panel)?;
    }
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
    Ok(())
}

fn session_heap_limit(script: &ScriptDefinition) -> usize {
    if script.requires_body {
        MAX_HEAP.saturating_add(script.max_size.saturating_mul(BODY_HEAP_FACTOR))
    } else {
        MAX_HEAP
    }
}

/// Binary bodies cross the host boundary as base64; converting natively keeps
/// a body from turning into one JavaScript number per byte.
fn bind_binary(ctx: &Ctx<'_>) -> Result<()> {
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
    Ok(())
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

fn eval_json(ctx: &Ctx<'_>, name: &str, value: &Value) -> Result<()> {
    let json = serde_json::to_string(value)?;
    ctx.eval::<(), _>(format!("globalThis[{:?}] = {json};", name).as_str())
        .catch(ctx)
        .map_err(|error| anyhow::anyhow!("inject {name}: {error}"))
}

#[allow(clippy::too_many_arguments)]
fn bind_host(
    ctx: &Ctx<'_>,
    store: Arc<ScriptStore>,
    default_key: String,
    script_name: String,
    events: Option<Arc<RuntimeEventLog>>,
    router: Option<Arc<Router>>,
    engine: Option<Arc<PolicyEngine>>,
    geoip: Option<Arc<GeoDb>>,
    rewrite_enabled: Arc<AtomicBool>,
    capture_enabled: Arc<AtomicBool>,
    editor_logs: Option<Arc<Mutex<super::editor::EditorLogs>>>,
    editor: bool,
    allow_notification: bool,
    control_plane: Option<Weak<dyn crate::runtime::control_hooks::ControlHooks>>,
) -> Result<()> {
    let globals = ctx.globals();
    globals
        .set("__spike_allow_notification", allow_notification)
        .map_err(|error| anyhow::anyhow!("bind notification permission: {error}"))?;
    globals
        .set(
            "__spike_cmd",
            Function::new(ctx.clone(), {
                let store = Arc::clone(&store);
                let default_key = default_key.clone();
                let rewrite_enabled = Arc::clone(&rewrite_enabled);
                let capture_enabled = Arc::clone(&capture_enabled);
                let router = router.clone();
                let engine = engine.clone();
                let events = events.clone();
                let script_name = script_name.clone();
                let geoip = geoip.clone();
                move |payload: String| -> String {
                    if !editor
                        && let Some(plane) = control_plane.as_ref().and_then(Weak::upgrade)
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
                    if let Some(logs) = &editor_logs
                        && let Ok(value) = serde_json::from_str::<Value>(&payload)
                        && value.get("op").and_then(Value::as_str) == Some("log")
                    {
                        logs.lock()
                            .unwrap_or_else(|error| error.into_inner())
                            .push(value.get("message").and_then(Value::as_str).unwrap_or(""));
                        // Editor console output stays local to this invocation.
                        return "null".into();
                    }
                    dispatch_host_cmd(
                        &payload,
                        &store,
                        &default_key,
                        &rewrite_enabled,
                        &capture_enabled,
                        router.as_ref(),
                        engine.as_ref(),
                        events.as_ref(),
                        geoip.as_ref(),
                        &script_name,
                        editor,
                    )
                }
            })
            .map_err(|error| anyhow::anyhow!("create host cmd: {error}"))?,
        )
        .map_err(|error| anyhow::anyhow!("bind host cmd: {error}"))?;
    ctx.eval::<(), _>(
        r#"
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
        var console = { log: function() {
          __spike_call('log', {message: Array.prototype.map.call(arguments, function(item){
            return typeof item === 'object' ? JSON.stringify(item) : String(item);
          }).join(' ')});
        }};
        var $utils = {
          geoip: function(ip) { return __spike_call('geoip', {ip: String(ip)}); },
          ipasn: function(ip) { return __spike_call('ipasn', {ip: String(ip)}); },
          ipaso: function(ip) { return __spike_call('ipaso', {ip: String(ip)}); },
          ungzip: function(bytes) {
            var result = __spike_call('ungzip', {bytes: __spike_bytes(bytes)});
            return result ? __spike_restore_binary(result) : null;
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
        "#,
    )
    .catch(ctx)
    .map_err(|error| anyhow::anyhow!("host prelude: {error}"))?;
    let _ = geoip;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn dispatch_host_cmd(
    payload: &str,
    store: &ScriptStore,
    default_key: &str,
    rewrite_enabled: &AtomicBool,
    capture_enabled: &AtomicBool,
    router: Option<&Arc<Router>>,
    engine: Option<&Arc<PolicyEngine>>,
    events: Option<&Arc<RuntimeEventLog>>,
    geoip: Option<&Arc<GeoDb>>,
    script_name: &str,
    editor: bool,
) -> String {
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
            for group in engine.table().groups.values() {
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

#[allow(dead_code)]
fn bind_utils(ctx: &Ctx<'_>, geoip: Option<Arc<GeoDb>>) -> Result<()> {
    let geo_country = geoip.clone();
    ctx.globals()
        .set(
            "__spike_geoip",
            rquickjs::function::Func::from(move |ip: String| {
                ip.parse()
                    .ok()
                    .and_then(|ip| geo_country.as_ref()?.country_code(ip))
            }),
        )
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    let geo_asn = geoip.clone();
    ctx.globals()
        .set(
            "__spike_ipasn",
            rquickjs::function::Func::from(move |ip: String| {
                ip.parse()
                    .ok()
                    .and_then(|ip| geo_asn.as_ref()?.asn(ip))
                    .map(|asn| asn.to_string())
            }),
        )
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    let geo_aso = geoip;
    ctx.globals()
        .set(
            "__spike_ipaso",
            rquickjs::function::Func::from(move |ip: String| {
                ip.parse().ok().and_then(|ip| geo_aso.as_ref()?.aso(ip))
            }),
        )
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    ctx.eval::<(), _>(
        r#"
        var $utils = {
          geoip: function(ip) { return __spike_geoip(String(ip)); },
          ipasn: function(ip) { return __spike_ipasn(String(ip)); },
          ipaso: function(ip) { return __spike_ipaso(String(ip)); },
          ungzip: function(bytes) { return null; }
        };
        "#,
    )
    .map_err(|error| anyhow::anyhow!("{error}"))
}

#[allow(dead_code)]
fn bind_surge(
    ctx: &Ctx<'_>,
    router: Option<Arc<Router>>,
    engine: Option<Arc<PolicyEngine>>,
    rewrite_enabled: Arc<AtomicBool>,
    events: Option<Arc<RuntimeEventLog>>,
    script_name: String,
) -> Result<()> {
    let router_select = router.clone();
    let engine_select = engine.clone();
    ctx.globals()
        .set(
            "__spike_set_group",
            rquickjs::function::Func::from(move |group: String, policy: String| {
                let Some(engine) = engine_select.clone() else {
                    return false;
                };
                match tokio::runtime::Handle::try_current() {
                    Ok(handle) => handle
                        .block_on(engine.select_member(&group, &policy))
                        .is_ok(),
                    Err(_) => false,
                }
            }),
        )
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    let engine_details = engine.clone();
    ctx.globals()
        .set(
            "__spike_group_details",
            rquickjs::function::Func::from(move || {
                let Some(engine) = engine_details.clone() else {
                    return "{}".to_string();
                };
                let handle = tokio::runtime::Handle::try_current().ok();
                let mut groups = Map::new();
                let mut decisions = Map::new();
                for group in engine.table().groups.values() {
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
            }),
        )
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    let router_mode = router.clone();
    ctx.globals()
        .set(
            "__spike_set_mode",
            rquickjs::function::Func::from(move |mode: String| {
                let Some(router) = router_mode.clone() else {
                    return false;
                };
                match mode.as_str() {
                    "direct" => {
                        router.set_outbound_mode(OutboundMode::Direct, None);
                        true
                    }
                    "rule" => {
                        router.set_outbound_mode(OutboundMode::Rule, None);
                        true
                    }
                    "global-proxy" => {
                        let (_, current) = router.outbound_mode();
                        if current.is_none() {
                            return false;
                        }
                        router.set_outbound_mode(OutboundMode::Global, current);
                        true
                    }
                    _ => false,
                }
            }),
        )
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    ctx.globals()
        .set(
            "__spike_set_rewrite",
            rquickjs::function::Func::from(move |enabled: bool| {
                rewrite_enabled.store(enabled, Ordering::Relaxed);
                true
            }),
        )
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    let logbook_events = events;
    let logbook_name = script_name;
    ctx.globals()
        .set(
            "__spike_logbook",
            rquickjs::function::Func::from(move |content: String| {
                if let Some(events) = &logbook_events {
                    events.publish(
                        "script.logbook",
                        serde_json::json!({
                            "script": logbook_name,
                            "content": bounded_record_text(&content),
                        }),
                    );
                }
            }),
        )
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    ctx.eval::<(), _>(
        r#"
        var $surge = {
          setSelectGroupPolicy: function(group, policy) { return __spike_set_group(String(group), String(policy)); },
          selectGroupDetails: function() { return JSON.parse(__spike_group_details()); },
          retestGroup: function(group, cb) { return __spike_push({kind:'retest', group: String(group)}, cb); },
          setOutboundMode: function(mode) { return __spike_set_mode(String(mode)); },
          setHTTPCaptureEnabled: function() { return false; },
          setRewriteEnabled: function(enabled) { return __spike_set_rewrite(!!enabled); },
          setEnhancedModeEnabled: function() { return false; },
          setCellularModeEnabled: function() { return false; },
          logbook: function(content) { __spike_logbook(String(content)); }
        };
        "#,
    )
    .map_err(|error| anyhow::anyhow!("{error}"))?;
    let _ = router_select;
    Ok(())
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
mod permit_tests {
    use super::*;

    #[test]
    fn script_records_bound_text_on_character_boundaries() {
        let dir = std::env::temp_dir().join(format!("spike-script-records-{}", next_request_id()));
        std::fs::create_dir_all(&dir).unwrap();
        let store = ScriptStore::open(&dir).unwrap();
        let events = RuntimeEventLog::new(64);
        let long = format!("a{}", "界".repeat(MAX_RECORD_TEXT));
        let payload = serde_json::json!({
            "op": "notify", "title": long, "subtitle": long, "body": long
        });
        let flags = (AtomicBool::new(false), AtomicBool::new(false));
        let result = dispatch_host_cmd(
            &payload.to_string(),
            &store,
            "mock",
            &flags.0,
            &flags.1,
            None,
            None,
            Some(&events),
            None,
            "Mock",
            false,
        );
        assert_eq!(result, "null");
        let records = events.script_records(None, 10, false);
        for field in ["content", "subtitle", "body"] {
            let text = records.events[0].data[field].as_str().unwrap();
            assert!(text.len() <= MAX_RECORD_TEXT + '…'.len_utf8());
            assert!(text.ends_with('…'));
        }
        assert_eq!(bounded_record_text("short"), "short");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn http_client_binary_bodies_are_sent_as_bytes() {
        let job = serde_json::json!({
            "method": "POST",
            "opts": {
                "url": "https://upload.example.test/",
                "body": { "__spike_binary_base64": "AAEC/w==" }
            }
        });
        let request = parse_http_job(&job, Duration::from_secs(5)).unwrap();
        assert_eq!(request.body.as_deref(), Some([0, 1, 2, 255].as_slice()));
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn runtime_script_invocation_pins_dependencies_across_admission_wait() {
        let harness = EditorHarness::new().await;
        let scripts = Arc::clone(&harness.source_scripts);
        scripts.attach(
            Arc::clone(&harness.source_router),
            Arc::clone(&harness.source),
            Arc::clone(&harness.source_dns),
            GeoDb::empty(),
            Arc::clone(&harness.source_events),
            None,
        );
        let router = Arc::downgrade(&harness.source_router);
        let dns = Arc::downgrade(&harness.source_dns);
        let held = Arc::clone(&scripts.permits)
            .acquire_many_owned(MAX_CONCURRENT as u32)
            .await
            .unwrap();
        let invocation = scripts.evaluate_text("$done({pinned: true});", "", None);
        tokio::pin!(invocation);
        tokio::select! {
            biased;
            result = &mut invocation => panic!("Invocation bypassed admission: {result:?}"),
            _ = std::future::ready(()) => {}
        }
        drop(harness);
        assert!(router.upgrade().is_some());
        assert!(dns.upgrade().is_some());
        drop(held);
        let output = invocation.await.unwrap();
        assert_eq!(output.value["pinned"], true);
        assert!(router.upgrade().is_none());
        assert!(dns.upgrade().is_none());
        let error = scripts
            .evaluate_text("$done({});", "", None)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("Script router is retired"));
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn nested_rule_script_runs_inline_without_another_permit() {
        let mut rule = ScriptDefinition::temporary(
            "$done({matched: $request.hostname === 'hit.example.test'});".into(),
            ScriptKind::Rule,
            Duration::from_secs(5),
        )
        .unwrap();
        rule.name = "check".into();
        let harness = EditorHarness::with_scripts(vec![rule]).await;
        let scripts = Arc::clone(&harness.source_scripts);
        scripts.attach(
            Arc::clone(&harness.source_router),
            Arc::clone(&harness.source),
            Arc::clone(&harness.source_dns),
            GeoDb::empty(),
            Arc::clone(&harness.source_events),
            None,
        );
        // Every session is busy, as when each one routes its own request.
        let held = Arc::clone(&scripts.permits)
            .acquire_many_owned(MAX_CONCURRENT as u32)
            .await
            .unwrap();
        let meta = RequestMeta {
            host: "hit.example.test".into(),
            port: 443,
            ..Default::default()
        };
        let nested = Arc::clone(&scripts);
        let (matched, elapsed, too_deep) = tokio::task::spawn_blocking(move || {
            let started = Instant::now();
            let _outer = SessionScope::enter(Instant::now() + Duration::from_secs(5));
            let matched = nested.evaluate_rule_blocking("check", &meta);
            let elapsed = started.elapsed();
            let _deeper: Vec<_> = (1..MAX_NESTED_SESSIONS)
                .map(|_| SessionScope::enter(Instant::now() + Duration::from_secs(5)))
                .collect();
            (
                matched,
                elapsed,
                nested.evaluate_rule_blocking("check", &meta),
            )
        })
        .await
        .unwrap();
        drop(held);
        assert_eq!(matched, Some(true));
        assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
        assert_eq!(too_deep, Some(false));
        assert_eq!(ACTIVE_SESSION.get(), None);
    }

    #[cfg(unix)]
    struct EditorHarness {
        source: Arc<PolicyEngine>,
        source_scripts: Arc<ScriptRuntime>,
        source_events: Arc<RuntimeEventLog>,
        source_router: Arc<Router>,
        source_dns: Arc<DnsResolver>,
        source_fake_store: Option<Arc<crate::runtime::state::FakeIpStore>>,
        engine: Arc<PolicyEngine>,
        router: Arc<Router>,
        dns: Arc<DnsResolver>,
        scripts: Arc<ScriptRuntime>,
        owner: crate::runtime::ProxyEditorStorage,
        fixture: crate::runtime::editor_storage::tests::Fixture,
    }

    #[cfg(unix)]
    impl EditorHarness {
        async fn new() -> Self {
            Self::with_scripts(Vec::new()).await
        }

        async fn with_scripts(definitions: Vec<ScriptDefinition>) -> Self {
            Self::with_context(
                definitions,
                crate::runtime::dns::DnsConfig {
                    use_system_resolvers: false,
                    read_etc_hosts: false,
                    servers: Vec::new(),
                    ..Default::default()
                },
                false,
            )
            .await
        }

        async fn with_context(
            definitions: Vec<ScriptDefinition>,
            dns_config: crate::runtime::dns::DnsConfig,
            persistent_fake_ip: bool,
        ) -> Self {
            Self::with_probe_context(
                definitions,
                dns_config,
                persistent_fake_ip,
                "http://127.0.0.1:9/",
                "direct",
            )
            .await
        }

        async fn with_probe_context(
            definitions: Vec<ScriptDefinition>,
            dns_config: crate::runtime::dns::DnsConfig,
            persistent_fake_ip: bool,
            test_url: &str,
            draft: &str,
        ) -> Self {
            use crate::runtime::policy::PolicyTable;
            use crate::runtime::stats::RuntimeMetrics;
            let fixture = crate::runtime::editor_storage::tests::Fixture::new();
            let profile = crate::profile::parse_str(
                &format!("[General]\nproxy-test-url = {test_url}\n[Proxy]\nA = direct\nB = reject\n[Proxy Group]\nPick = select,A,B\n[Rule]\nFINAL,Pick\n"),
                &Default::default(),
            ).unwrap();
            let source = PolicyEngine::with_runtime_context(
                PolicyTable::from_profile(&profile).unwrap(),
                crate::runtime::outbound::DialOptions::default(),
                RuntimeMetrics::new(),
                fixture.active.clone(),
            );
            source.select_member("Pick", "A").await.unwrap();
            let store = ScriptStore::open(&fixture.active.state_dir).unwrap();
            store.write("decision", Some("mock-active")).unwrap();
            let source_scripts = Arc::new(ScriptRuntime::new(definitions, store, 1));
            let source_events = RuntimeEventLog::new(64);
            source_scripts.deps.lock().unwrap().events = Some(Arc::clone(&source_events));
            let source_router = Arc::new(Router::from_profile(&profile, fixture.parent.clone()));
            source_router.attach_scripts(Arc::clone(&source_scripts));
            let source_fake_store = if persistent_fake_ip {
                Some(
                    crate::runtime::state::FakeIpStore::open(
                        &fixture.parent.join("mock-profile.conf"),
                        &fixture.active.state_dir,
                    )
                    .await,
                )
            } else {
                None
            };
            let source_dns = if let Some(store) = &source_fake_store {
                DnsResolver::new_persistent_with_outbound(
                    dns_config,
                    Arc::clone(&source_router),
                    Arc::clone(&source),
                    GeoDb::empty(),
                    Arc::clone(store),
                    None,
                )
                .await
            } else {
                DnsResolver::new_with_outbound(
                    dns_config,
                    Arc::clone(&source_router),
                    Arc::clone(&source),
                    GeoDb::empty(),
                )
            };
            let owner =
                crate::runtime::ProxyEditorStorage::create(&fixture.parent, &fixture.active)
                    .unwrap();
            let (engine, _) = source
                .fork_proxy_editor_draft_with_storage(
                    &crate::profile::parse_proxy_definition(draft).unwrap(),
                    &profile,
                    owner.lease().unwrap(),
                )
                .await
                .unwrap();
            let (router, dns) = source_dns
                .fork_proxy_editor_context(Arc::clone(&engine))
                .unwrap();
            let scripts = router.current_script_runtime().unwrap();
            Self {
                source,
                source_scripts,
                source_events,
                source_router,
                source_dns,
                source_fake_store,
                engine,
                router,
                dns,
                scripts,
                owner,
                fixture,
            }
        }

        async fn evaluate(&self, code: String) -> Result<ScriptOutput> {
            let definition =
                ScriptDefinition::temporary(code, ScriptKind::Generic, Duration::from_secs(2))?;
            self.dns
                .scope_proxy_editor_connectors(
                    self.scripts.evaluate(&definition, ScriptInput::default()),
                )
                .await?
        }
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn editor_script_http_api_geoip_uses_only_private_databases() {
        let harness = EditorHarness::new().await;
        let database = GeoDb::open(
            &std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("testdata/fixtures/GeoLite2-Country-Test.mmdb"),
        )
        .unwrap();
        assert_eq!(
            database
                .country_code("2.125.160.216".parse().unwrap())
                .as_deref(),
            Some("GB")
        );
        harness.source_scripts.deps.lock().unwrap().geoip = Some(Arc::clone(&database));
        let code = "$httpAPI('GET','/v1/geoip?ip=2.125.160.216',{},function(v){$done({lookup:v,utils:$utils.geoip('2.125.160.216')});});";
        let empty = harness.evaluate(code.into()).await.unwrap().value;
        assert!(empty["lookup"]["country"].is_null());
        assert!(empty["lookup"]["geoip-db-date"].is_null());
        assert!(empty["utils"].is_null());
        harness.scripts.deps.lock().unwrap().geoip = Some(database);
        let loaded = harness.evaluate(code.into()).await.unwrap().value;
        assert_eq!(loaded["lookup"]["country"], "GB");
        assert!(loaded["lookup"]["geoip-db-date"].as_u64().is_some());
        assert_eq!(loaded["utils"], "GB");
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn editor_script_dependencies_isolate_mutations_and_release_the_session_graph() {
        let mut harness = EditorHarness::new().await;
        let store_path = harness.fixture.active.state_dir.join("script-store.json");
        let original_disk = std::fs::read(&store_path).unwrap();
        let output = harness
            .evaluate(
                "var selected = $surge.setSelectGroupPolicy('Pick', 'B');\n\
             var mode = $surge.setOutboundMode('direct');\n\
             $persistentStore.write('mock-private', 'decision');\n\
             console.log('mock-private-log');\n\
             $notification.post('mock-private-notification', '', 'mock-body');\n\
             $done({selected:selected, mode:mode});"
                    .into(),
            )
            .await
            .unwrap();
        assert_eq!(output.value["selected"], true);
        assert_eq!(output.value["mode"], true);
        assert_eq!(
            harness.engine.current_selection("Pick").await.as_deref(),
            Some("B")
        );
        assert_eq!(
            harness.source.current_selection("Pick").await.as_deref(),
            Some("A")
        );
        assert_eq!(harness.router.outbound_mode().0, OutboundMode::Direct);
        assert_eq!(harness.source_router.outbound_mode().0, OutboundMode::Rule);
        assert_eq!(
            harness.scripts.store.read("decision").as_deref(),
            Some("mock-private")
        );
        assert_eq!(
            harness.source_scripts.store.read("decision").as_deref(),
            Some("mock-active")
        );
        assert_eq!(std::fs::read(&store_path).unwrap(), original_disk);
        assert_eq!(harness.source_events.metrics().0, 0);
        let deps = harness.scripts.deps().unwrap();
        assert_eq!(deps.events.as_ref().unwrap().metrics().0, 2);
        assert!(!Arc::ptr_eq(
            deps.events.as_ref().unwrap(),
            &harness.source_events
        ));
        assert!(Arc::ptr_eq(deps.engine.as_ref().unwrap(), &harness.engine));
        assert!(Arc::ptr_eq(deps.router.as_ref().unwrap(), &harness.router));
        assert!(Arc::ptr_eq(deps.dns.as_ref().unwrap(), &harness.dns));
        assert!(deps.control_plane.is_none());
        drop(deps);
        harness
            .dns
            .retire_proxy_editor_tasks(Duration::from_secs(1))
            .await
            .unwrap();
        harness
            .dns
            .retire_proxy_editor_children(Duration::from_secs(1))
            .await
            .unwrap();
        let engine = Arc::downgrade(&harness.engine);
        let router = Arc::downgrade(&harness.router);
        let dns = Arc::downgrade(&harness.dns);
        drop(harness.engine);
        drop(harness.dns);
        drop(harness.router);
        assert!(engine.upgrade().is_none());
        assert!(router.upgrade().is_none());
        assert!(dns.upgrade().is_none());
        let late = ScriptDefinition::temporary(
            "$persistentStore.write('mock-late', 'decision'); $done({});".into(),
            ScriptKind::Generic,
            Duration::from_secs(1),
        )
        .unwrap();
        let error = harness
            .scripts
            .evaluate(&late, ScriptInput::default())
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("retired"));
        assert_eq!(
            harness.scripts.store.read("decision").as_deref(),
            Some("mock-private")
        );
        // A retained script object cannot keep the filesystem lease alive.
        harness.owner.cleanup().unwrap();
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn editor_script_http_uses_private_policy_choices_and_owned_connectors() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let harness = EditorHarness::new().await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url =
            serde_json::to_string(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        let code = format!(
            "$httpClient.get({url}, function(e,r,d) {{$done({{error:e||null,status:r.status,trailers:r&&r.trailers,data:d}});}});"
        );
        harness.engine.select_member("Pick", "B").await.unwrap();
        let rejected = harness.evaluate(code.clone()).await.unwrap();
        assert!(!rejected.value["error"].is_null());
        assert!(
            tokio::time::timeout(Duration::from_millis(10), listener.accept())
                .await
                .is_err()
        );
        harness.engine.select_member("Pick", "A").await.unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.windows(4).any(|part| part == b"\r\n\r\n") {
                let mut buffer = [0; 1024];
                let size = stream.read(&mut buffer).await.unwrap();
                assert!(size > 0 && request.len() + size <= 16384);
                request.extend_from_slice(&buffer[..size]);
            }
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n\
                      9\r\nmock-body\r\n0\r\ngrpc-status: 0\r\n\r\n",
                )
                .await
                .unwrap();
        });
        let response = harness.evaluate(code).await.unwrap();
        assert!(response.value["error"].is_null());
        assert_eq!(response.value["status"], 200);
        assert_eq!(response.value["data"], "mock-body");
        assert_eq!(response.value["trailers"]["grpc-status"], "0");
        assert_eq!(
            harness.source.current_selection("Pick").await.as_deref(),
            Some("A")
        );
        tokio::time::timeout(Duration::from_secs(1), server)
            .await
            .unwrap()
            .unwrap();
        harness
            .dns
            .retire_proxy_editor_tasks(Duration::from_secs(1))
            .await
            .unwrap();
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn editor_script_probes_use_the_draft_endpoint_and_private_group_state() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let url = format!("http://{address}/probe");
        let draft = format!(
            "http,127.0.0.1,{},username=mock-user,password=mock-pass",
            address.port()
        );
        let harness = EditorHarness::with_probe_context(
            Vec::new(),
            crate::runtime::dns::DnsConfig {
                use_system_resolvers: false,
                read_etc_hosts: false,
                ..Default::default()
            },
            false,
            &url,
            &draft,
        )
        .await;
        let draft_name = harness
            .engine
            .table()
            .leaves
            .keys()
            .find(|name| !harness.source.table().leaves.contains_key(*name))
            .unwrap()
            .clone();
        let server = tokio::spawn(async move {
            let mut requests = Vec::new();
            for _ in 0..2 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    let byte = socket.read_u8().await.unwrap();
                    request.push(byte);
                    assert!(request.len() <= 8192);
                }
                requests.push(String::from_utf8(request).unwrap());
                socket
                    .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                    .await
                    .unwrap();
            }
            requests
        });
        let output = harness.evaluate(format!(r#"
            $httpAPI('POST','/v1/policies/test',{{policy_names:['{draft_name}','B']}},function(policies) {{
              $httpAPI('POST','/policy_groups/test',{{group_name:'Pick'}},function(group) {{
                $httpAPI('GET','/policy_groups/test_results',{{}},function(results) {{
                  $done({{policies:policies,group:group,results:results}});
                }});
              }});
            }});"#)).await.unwrap();
        assert_eq!(output.value["policies"]["ok"], false);
        assert_eq!(output.value["policies"]["results"][0]["policy"], draft_name);
        assert_eq!(output.value["policies"]["results"][0]["ok"], true);
        assert_eq!(output.value["policies"]["results"][1]["ok"], false);
        assert_eq!(output.value["group"]["available"], serde_json::json!(["A"]));
        let results = output.value["group"]["results"].as_array().unwrap();
        assert_eq!(results.len(), 2);
        assert!(
            results.iter().any(|r| r["member"] == "A"
                && r["ok"] == true
                && r["tested_at_unix_ms"].is_number())
        );
        assert_eq!(output.value["results"]["results"]["Pick"]["A"]["ok"], true);
        assert_eq!(output.value["results"]["results"]["Pick"]["B"]["ok"], false);
        assert!(
            harness
                .source
                .group_probe_snapshots(harness.source.table().find_group("Pick").unwrap())
                .await
                .is_empty()
        );
        assert_eq!(
            harness.source.current_selection("Pick").await.as_deref(),
            Some("A")
        );
        assert_eq!(harness.source_events.metrics().0, 0);
        assert_eq!(
            harness.scripts.deps().unwrap().events.unwrap().metrics().0,
            1
        );
        let requests = tokio::time::timeout(Duration::from_secs(3), server)
            .await
            .unwrap()
            .unwrap();
        let auth = requests[0]
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(name, _)| name.eq_ignore_ascii_case("proxy-authorization"))
            .unwrap()
            .1
            .trim();
        assert_eq!(auth, "Basic bW9jay11c2VyOm1vY2stcGFzcw==");
        assert!(
            !requests[1]
                .to_ascii_lowercase()
                .contains("proxy-authorization")
        );
        harness
            .dns
            .retire_proxy_editor_tasks(Duration::from_secs(2))
            .await
            .unwrap();
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn editor_script_probe_deadline_releases_the_stalled_connection() {
        use tokio::io::AsyncReadExt;
        let harness = EditorHarness::new().await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (accepted, receiving) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(socket.read_u8().await.unwrap());
                assert!(request.len() <= 8192);
            }
            accepted.send(()).unwrap();
            let mut byte = [0];
            socket.read(&mut byte).await.unwrap()
        });
        let definition = ScriptDefinition::temporary(format!(
            "$httpAPI('POST','/policies/test',{{policy_names:['A'],url:'http://{address}/probe'}},function(v){{$done(v);}});"
        ), ScriptKind::Generic, Duration::from_millis(500)).unwrap();
        let scripts = Arc::clone(&harness.scripts);
        let dns = Arc::clone(&harness.dns);
        let evaluation = tokio::spawn(async move {
            dns.scope_proxy_editor_connectors(scripts.evaluate(&definition, ScriptInput::default()))
                .await
        });
        tokio::time::timeout(Duration::from_secs(3), receiving)
            .await
            .unwrap()
            .unwrap();
        let result = tokio::time::timeout(Duration::from_secs(3), evaluation)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(format!("{:#}", result.unwrap_err()).contains("timed out"));
        harness
            .dns
            .retire_proxy_editor_tasks(Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(3), server)
                .await
                .unwrap()
                .unwrap(),
            0
        );
        assert_eq!(harness.source_events.metrics().0, 0);
        assert_eq!(
            harness.scripts.deps().unwrap().events.unwrap().metrics().0,
            0
        );
        assert!(
            harness
                .source
                .group_probe_snapshots(harness.source.table().find_group("Pick").unwrap())
                .await
                .is_empty()
        );
        assert!(
            harness
                .engine
                .group_probe_snapshots(harness.engine.table().find_group("Pick").unwrap())
                .await
                .is_empty()
        );
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn editor_script_probe_parameter_errors_do_not_mutate_state() {
        let harness = EditorHarness::new().await;
        let output = harness.evaluate(r#"
            $httpAPI('POST','/policies/test',{},function(missing) {
              $httpAPI('POST','/policies/test',{policy_names:['not-present']},function(unknown) {
                $httpAPI('POST','/policies/test',{policy_names:['B','b']},function(duplicate) {
                  $httpAPI('POST','/policies/test',{policy_names:['B'],url:'invalid'},function(url) {
                    $httpAPI('POST','/policy_groups/test',{},function(group) {
                      $httpAPI('POST','/policy_groups/test',{group_name:'not-present'},function(unknownGroup) {
                        $done([missing,unknown,duplicate,url,group,unknownGroup]);
                      });
                    });
                  });
                });
              });
            });"#.into()).await.unwrap();
        for value in output.value.as_array().unwrap() {
            assert_eq!(value["ok"], false);
            assert!(
                value["error"]
                    .as_str()
                    .is_some_and(|error| !error.is_empty())
            );
        }
        for engine in [&harness.source, &harness.engine] {
            assert!(
                engine
                    .group_probe_snapshots(engine.table().find_group("Pick").unwrap())
                    .await
                    .is_empty()
            );
            assert_eq!(engine.current_selection("Pick").await.as_deref(), Some("A"));
        }
        assert_eq!(harness.source_events.metrics().0, 0);
        assert_eq!(
            harness.scripts.deps().unwrap().events.unwrap().metrics().0,
            0
        );
        harness
            .dns
            .retire_proxy_editor_tasks(Duration::from_secs(2))
            .await
            .unwrap();
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn editor_script_policy_views_use_the_private_table_and_test_results() {
        let harness = EditorHarness::new().await;
        let draft_name = harness
            .engine
            .table()
            .leaves
            .keys()
            .find(|name| !harness.source.table().leaves.contains_key(*name))
            .unwrap()
            .clone();
        let output = harness.evaluate(format!(r#"
            $httpAPI('GET', '/v1/policies', {{}}, function(list) {{
              $httpAPI('GET', '/policies/detail?policy_name={draft_name}', {{}}, function(detail) {{
                $httpAPI('GET', '/policies/detail', {{}}, function(missing) {{
                  $httpAPI('GET', '/policies/detail', {{policy_name:'not-present'}}, function(unknown) {{
                    $done({{list:list,detail:detail,missing:missing,unknown:unknown}});
                  }});
                }});
              }});
            }});"#)).await.unwrap();
        let mut names = harness
            .engine
            .table()
            .leaves
            .keys()
            .cloned()
            .collect::<Vec<_>>();
        names.sort_by(|left, right| {
            left.to_ascii_lowercase()
                .cmp(&right.to_ascii_lowercase())
                .then_with(|| left.cmp(right))
        });
        assert_eq!(output.value["list"]["policies"], serde_json::json!(names));
        let details = output.value["list"]["details"].as_array().unwrap();
        assert_eq!(details.len(), names.len());
        for detail in details {
            let leaf = &harness.engine.table().leaves[detail["name"].as_str().unwrap()];
            assert_eq!(detail["type"], leaf.outbound.kind());
            assert_eq!(detail["udp"], leaf.outbound.udp_capable());
        }
        assert_eq!(output.value["detail"]["policy"]["name"], draft_name);
        assert_eq!(output.value["detail"]["policy"]["type"], "direct");
        assert_eq!(output.value["missing"]["ok"], false);
        assert_eq!(output.value["unknown"]["ok"], false);

        // REJECT proves recording and projection without accessing an external endpoint.
        let active = harness
            .source
            .test_group("Pick", Some("B"), Some(Arc::clone(&harness.source_dns)))
            .await
            .unwrap();
        assert!(!active[0].ok);
        let empty = harness
            .evaluate(
                "$httpAPI('GET','/policy_groups/test_results',{},function(v){$done(v);});".into(),
            )
            .await
            .unwrap();
        assert_eq!(empty.value["results"]["Pick"], serde_json::json!({}));
        harness
            .dns
            .scope_proxy_editor_connectors(harness.engine.test_group(
                "Pick",
                Some("B"),
                Some(Arc::clone(&harness.dns)),
            ))
            .await
            .unwrap()
            .unwrap();
        let active_group = harness.source.table().find_group("Pick").unwrap();
        let active_before = harness.source.group_probe_snapshots(active_group).await;
        let output = harness
            .evaluate(
                "$httpAPI('GET','/v1/policy_groups/test_results',{},function(v){$done(v);});"
                    .into(),
            )
            .await
            .unwrap();
        assert_eq!(output.value["results"]["Pick"]["B"]["ok"], false);
        let private = harness
            .engine
            .group_probe_snapshots(harness.engine.table().find_group("Pick").unwrap())
            .await;
        assert_eq!(
            output.value["results"]["Pick"]["B"]["updated_at"],
            private["B"].checked_at_unix_ms
        );
        assert!(
            output.value["results"]["Pick"]["B"]["updated_at"]
                .as_u64()
                .is_some()
        );
        let active_after = harness.source.group_probe_snapshots(active_group).await;
        assert_eq!(active_before.len(), active_after.len());
        for (name, before) in active_before {
            let after = &active_after[&name];
            assert_eq!(
                (before.ok, before.latency_ms, before.checked_at_unix_ms),
                (after.ok, after.latency_ms, after.checked_at_unix_ms)
            );
        }
        assert_eq!(harness.source_events.metrics().0, 0);
        harness
            .dns
            .retire_proxy_editor_tasks(Duration::from_secs(2))
            .await
            .unwrap();
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn editor_script_dns_api_flushes_only_private_cache_and_mappings() {
        use crate::runtime::dns::DnsConfig;
        use crate::runtime::general::HostList;
        use std::net::{IpAddr, Ipv4Addr};
        let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut config = DnsConfig {
            servers: vec![upstream.local_addr().unwrap()],
            use_system_resolvers: false,
            read_etc_hosts: false,
            fake_ip_enabled: true,
            always_real_ip: HostList::parse("real.example.test"),
            ..Default::default()
        };
        config.static_hosts.insert(
            "real.example.test".into(),
            vec!["192.0.2.10".parse().unwrap()],
        );
        let harness = EditorHarness::with_context(Vec::new(), config, true).await;
        let server = tokio::spawn(async move {
            let mut buffer = [0; 512];
            for last in [1, 2, 3] {
                let (length, peer) =
                    tokio::time::timeout(Duration::from_secs(3), upstream.recv_from(&mut buffer))
                        .await
                        .unwrap()
                        .unwrap();
                if last == 3 {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                upstream
                    .send_to(
                        &crate::runtime::dns::a_response_with_ttl(
                            &buffer[..length],
                            Ipv4Addr::new(192, 0, 2, last),
                            300,
                        ),
                        peer,
                    )
                    .await
                    .unwrap();
            }
        });
        for (dns, last) in [(&harness.source_dns, 1), (&harness.dns, 2)] {
            let resolved =
                tokio::time::timeout(Duration::from_secs(3), dns.resolve("cached.example.test"))
                    .await
                    .unwrap();
            assert_eq!(resolved, vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, last))]);
            let query = crate::runtime::dns::build_query("real.example.test", 1).unwrap();
            assert!(
                crate::runtime::dns::answer_query_for_client(
                    dns,
                    &query,
                    None,
                    Some("127.0.0.1:0".parse().unwrap())
                )
                .await
                .unwrap()
                .is_some()
            );
        }
        let active_fake = harness
            .source_dns
            .resolve_for_client("active-fake.example.test", 1)
            .await;
        let private_fake = harness
            .dns
            .resolve_for_client("private-fake.example.test", 1)
            .await;
        assert_eq!(active_fake.len(), 1);
        assert_eq!(private_fake.len(), 1);
        let store = harness.source_fake_store.as_ref().unwrap();
        store.flush().await.unwrap();
        let persisted = store.snapshot().await;
        let disk = std::fs::read(store.path()).unwrap();
        let active_before = harness.source_dns.metrics().await;
        let private_before = harness.dns.metrics().await;
        assert!(private_before.cache_entries > 0);
        assert!(private_before.fake_ip_entries > 0);
        assert!(private_before.real_ip_mappings > 0);
        let output = harness
            .evaluate(
                r#"
            $httpAPI('GET', '/v1/dns', {}, function(before) {
              $httpAPI('POST', '/dns/flush', {}, function(flushed) {
                $httpAPI('GET', '/dns', {}, function(after) {
                  $httpAPI('POST', '/v1/test/dns_delay', {}, function(delay) {
                    $done({before:before,flushed:flushed,after:after,delay:delay});
                  });
                });
              });
            });"#
                    .into(),
            )
            .await
            .unwrap();
        let cache = output.value["before"]["dnsCache"].as_array().unwrap();
        let entry = cache
            .iter()
            .find(|entry| entry["domain"] == "cached.example.test")
            .unwrap();
        assert_eq!(entry["address"], serde_json::json!(["192.0.2.2"]));
        assert!(entry["expires"].as_u64().is_some());
        assert_eq!(output.value["flushed"]["ok"], true);
        assert_eq!(
            output.value["flushed"]["cache_entries_removed"],
            private_before.cache_entries
        );
        assert_eq!(
            output.value["flushed"]["fake_ip_entries_removed"],
            private_before.fake_ip_entries
        );
        assert_eq!(
            output.value["flushed"]["real_ip_mappings_removed"],
            private_before.real_ip_mappings
        );
        assert!(output.value["flushed"].get("revision").is_none());
        assert!(
            output.value["after"]["dnsCache"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        assert!(
            output.value["after"]["records"]
                .as_array()
                .unwrap()
                .iter()
                .any(|record| record["kind"] == "local" && record["domain"] == "real.example.test")
        );
        assert!(
            output.value["delay"]["delay"]
                .as_u64()
                .is_some_and(|delay| delay >= 1)
        );
        tokio::time::timeout(Duration::from_secs(3), server)
            .await
            .unwrap()
            .unwrap();
        let active_after = harness.source_dns.metrics().await;
        assert_eq!(active_after.cache_entries, active_before.cache_entries);
        assert_eq!(active_after.fake_ip_entries, active_before.fake_ip_entries);
        assert_eq!(
            active_after.real_ip_mappings,
            active_before.real_ip_mappings
        );
        assert_eq!(
            harness.source_dns.resolve("cached.example.test").await,
            vec!["192.0.2.1".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(
            harness
                .source_dns
                .fake_ip_domain(active_fake[0])
                .await
                .as_deref(),
            Some("active-fake.example.test")
        );
        assert_eq!(store.snapshot().await, persisted);
        assert_eq!(std::fs::read(store.path()).unwrap(), disk);
        assert_eq!(harness.source_events.metrics().0, 0);
        assert_eq!(
            harness.scripts.deps().unwrap().events.unwrap().metrics().0,
            1
        );
        harness
            .dns
            .retire_proxy_editor_tasks(Duration::from_secs(2))
            .await
            .unwrap();
        store.prepare_retirement().await.commit();
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn editor_script_dns_api_reports_unavailable_private_upstreams() {
        let harness = EditorHarness::new().await;
        let output = harness
            .evaluate(
                r#"
            $httpAPI('POST', '/test/dns_delay', {}, function(delay) {
              $httpAPI('GET', '/dns', {}, function(dns) {$done({delay:delay,dns:dns});});
            });"#
                    .into(),
            )
            .await
            .unwrap();
        assert_eq!(output.value["delay"]["ok"], false);
        assert!(
            output.value["delay"]["error"]
                .as_str()
                .is_some_and(|error| !error.is_empty())
        );
        assert!(
            output.value["dns"]["dnsCache"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        assert!(
            output.value["dns"]["records"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        assert_eq!(harness.source_dns.metrics().await.cache_entries, 0);
        assert_eq!(harness.source_events.metrics().0, 0);
        harness
            .dns
            .retire_proxy_editor_tasks(Duration::from_secs(1))
            .await
            .unwrap();
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn editor_script_control_api_revalidates_storage_without_an_outer_scope() {
        let harness = EditorHarness::new().await;
        let cache = harness.engine.runtime_directories().cache_dir.clone();
        let held = cache.with_file_name("held-cache");
        std::fs::rename(&cache, &held).unwrap();
        crate::runtime::directories::ensure_private_directory(&cache).unwrap();
        let definition = ScriptDefinition::temporary(
            "$httpAPI('POST','/outbound',{mode:'direct'},function(v){$done(v);});".into(),
            ScriptKind::Generic,
            Duration::from_secs(2),
        )
        .unwrap();
        let result = harness
            .scripts
            .evaluate(&definition, ScriptInput::default())
            .await;
        std::fs::remove_dir(&cache).unwrap();
        std::fs::rename(&held, &cache).unwrap();
        assert!(
            format!("{:#}", result.unwrap_err())
                .contains("Editor storage directory identity changed")
        );
        assert_eq!(harness.router.outbound_mode(), (OutboundMode::Rule, None));
        assert_eq!(
            harness.source_router.outbound_mode(),
            (OutboundMode::Rule, None)
        );
        assert_eq!(
            harness.scripts.deps().unwrap().events.unwrap().metrics().0,
            0
        );
        harness
            .dns
            .retire_proxy_editor_tasks(Duration::from_secs(1))
            .await
            .unwrap();
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn editor_script_control_api_uses_private_routing_and_feature_state() {
        let definition = ScriptDefinition::temporary(
            "$done({});".into(),
            ScriptKind::Generic,
            Duration::from_secs(1),
        )
        .unwrap();
        let harness = EditorHarness::with_scripts(vec![definition]).await;
        let disk =
            std::fs::read(harness.fixture.active.state_dir.join("script-store.json")).unwrap();
        let output = harness.evaluate(
            r#"var result = {};
            $httpAPI(' post ', '/v1/policy_groups/select', {group_name:'Pick',policy:'B'}, function(v){result.selection=v;});
            $httpAPI('GET', '/policy_groups/select?group_name=%50ick', {}, function(v){result.selected=v;});
            $httpAPI('GET', '/policy_groups', {}, function(v){result.groups=v;});
            $httpAPI('POST', '/v1/outbound/global', {policy:' pick '}, function(v){result.global=v;});
            $httpAPI('GET', '/outbound', {}, function(v){result.outbound=v;});
            $httpAPI('GET', '/v1/outbound/global', {}, function(v){result.remembered=v;});
            $httpAPI('POST', '/features/scripting', {enabled:true}, function(v){result.scriptingEnabled=v;});
            $httpAPI('POST', '/features/scripting', {enabled:false}, function(v){result.scripting=v;});
            $httpAPI('GET', '/features/scripting', {}, function(v){result.scriptingRead=v;$done(result);});"#.into()
        ).await.unwrap();
        assert_eq!(output.value["selection"]["policy"], "B");
        assert_eq!(output.value["selected"]["policy"], "B");
        assert_eq!(output.value["groups"]["policy_groups"][0]["policy"], "B");
        assert_eq!(output.value["global"]["policy"], "Pick");
        assert_eq!(output.value["remembered"]["policy"], "Pick");
        assert_eq!(output.value["outbound"]["mode"], "proxy");
        assert_eq!(output.value["scripting"]["enabled"], false);
        assert_eq!(output.value["scriptingEnabled"]["enabled"], true);
        assert_eq!(output.value["scriptingRead"]["enabled"], false);
        assert_eq!(
            harness.router.outbound_mode(),
            (OutboundMode::Global, Some("Pick".into()))
        );
        assert_eq!(
            harness.source_router.outbound_mode(),
            (OutboundMode::Rule, None)
        );
        assert_eq!(
            harness.source.current_selection("Pick").await.as_deref(),
            Some("A")
        );
        assert!(harness.source_scripts.enabled());
        assert!(harness.source_scripts.rewrite_enabled());
        assert!(!harness.source_scripts.capture_enabled());
        assert_eq!(harness.source_events.metrics().0, 0);
        assert_eq!(
            std::fs::read(harness.fixture.active.state_dir.join("script-store.json")).unwrap(),
            disk
        );
        harness
            .dns
            .retire_proxy_editor_tasks(Duration::from_secs(1))
            .await
            .unwrap();
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn editor_script_control_api_invalid_parameters_preserve_private_state() {
        let harness = EditorHarness::new().await;
        let output = harness.evaluate(
            r#"var result = [];
            function keep(v){result.push(v);}
            $httpAPI('POST', '/outbound', {mode:'proxy'}, keep);
            $httpAPI('POST', '/outbound/global', {policy:'missing'}, keep);
            $httpAPI('POST', '/outbound', {mode:'direct',policy:'missing'}, keep);
            $httpAPI('POST', '/outbound', {mode:'invalid'}, keep);
            $httpAPI('POST', '/policy_groups/select', {group_name:'Pick',policy:'missing'}, keep);
            $httpAPI('GET', '/policy_groups/select', {}, keep);
            $httpAPI('POST', '/features/scripting', {enabled:true}, keep);
            $httpAPI('POST', '/features/scripting', {enabled:'true'}, function(v){result.push(v);$done(result);});"#.into()
        ).await.unwrap();
        let values = output.value.as_array().unwrap();
        assert_eq!(values.len(), 8);
        for value in values {
            assert_eq!(value["ok"], false);
            assert!(
                value["error"]
                    .as_str()
                    .is_some_and(|message| !message.is_empty())
            );
        }
        assert_eq!(harness.router.outbound_mode(), (OutboundMode::Rule, None));
        assert_eq!(
            harness.engine.current_selection("Pick").await.as_deref(),
            Some("A")
        );
        assert!(!harness.scripts.capture_enabled());
        assert!(harness.scripts.enabled());
        assert_eq!(
            harness.scripts.deps().unwrap().events.unwrap().metrics().0,
            0
        );
        harness
            .dns
            .retire_proxy_editor_tasks(Duration::from_secs(1))
            .await
            .unwrap();
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn editor_script_control_api_deadline_cancels_waiting_mutations() {
        let harness = EditorHarness::new().await;
        let lock = harness
            .scripts
            .deps()
            .unwrap()
            .editor
            .unwrap()
            .outbound_lock;
        let guard = lock.lock().await;
        let definition = ScriptDefinition::temporary(
            "$httpAPI('POST','/outbound',{mode:'direct'},function(v){$done(v);});".into(),
            ScriptKind::Generic,
            Duration::from_secs(1),
        )
        .unwrap();
        let error = tokio::time::timeout(
            Duration::from_secs(3),
            harness
                .dns
                .scope_proxy_editor_connectors(harness.scripts.evaluate(
                    &definition,
                    ScriptInput {
                        deadline: Some(Instant::now() + Duration::from_secs(1)),
                        ..ScriptInput::default()
                    },
                )),
        )
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
        assert!(format!("{error:#}").contains("timed out"));
        harness
            .dns
            .retire_proxy_editor_tasks(Duration::from_secs(2))
            .await
            .unwrap();
        drop(guard);
        assert_eq!(harness.router.outbound_mode(), (OutboundMode::Rule, None));
        assert_eq!(
            harness.source_router.outbound_mode(),
            (OutboundMode::Rule, None)
        );
        assert_eq!(
            harness.scripts.deps().unwrap().events.unwrap().metrics().0,
            0
        );
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn editor_script_control_api_does_not_fall_back_to_an_active_plane() {
        let harness = EditorHarness::new().await;
        for path in ["/v1/external_resources", "/v1/metrics", "/metrics"] {
            let path = serde_json::to_string(path).unwrap();
            let error = harness
                .evaluate(format!(
                    "$httpAPI('GET',{path},{{}},function(v){{$done(v);}});"
                ))
                .await
                .unwrap_err();
            assert!(format!("{error:#}").contains("unsupported editor $httpAPI route"));
        }
        for path in [
            "/profiles/reload",
            "/external_resources/update",
            "/profiles/switch",
            "/stop",
            "/log/level",
            "/features/system_proxy",
            "/features/enhanced_mode",
            "/features/mitm",
            "/features/rewrite",
            "/features/capture",
            "/modules",
            "/v1evil/outbound",
        ] {
            let path = serde_json::to_string(path).unwrap();
            let error = harness.evaluate(format!("$httpAPI('POST',{path},{{mode:'direct',enabled:true}},function(v){{$done(v);}});")).await.unwrap_err();
            assert!(format!("{error:#}").contains("unsupported editor $httpAPI route"));
        }
        assert_eq!(harness.router.outbound_mode().0, OutboundMode::Rule);
        assert_eq!(harness.source_router.outbound_mode().0, OutboundMode::Rule);
        assert_eq!(harness.source_events.metrics().0, 0);
        harness
            .dns
            .retire_proxy_editor_tasks(Duration::from_secs(1))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn editor_script_fork_preserves_source_and_store_without_active_dependencies() {
        let root = std::env::temp_dir().join(format!(
            "spike-editor-script-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let store = ScriptStore::open(&root).unwrap();
        store.write("decision", Some("mock-original")).unwrap();
        let original_disk = std::fs::read(root.join("script-store.json")).unwrap();
        let definition = ScriptDefinition::temporary(
            "var before = $persistentStore.read('decision');\n\
             $persistentStore.write('mock-edited', 'decision');\n\
             $done({before: before, after: $persistentStore.read('decision')});"
                .into(),
            ScriptKind::Generic,
            Duration::from_secs(2),
        )
        .unwrap();
        let source = ScriptRuntime::new(vec![definition], store, 17);
        source.set_enabled(false);
        source.set_rewrite_enabled(false);
        source.set_capture_enabled(true);
        let source_router = Arc::new(Router::from_profile(
            &crate::profile::parse_str("[Rule]\nFINAL,DIRECT\n", &Default::default()).unwrap(),
            root.clone(),
        ));
        source.deps.lock().unwrap().router = Some(Arc::clone(&source_router));
        let held = Arc::clone(&source.permits).acquire_owned().await.unwrap();
        let fork = source.fork_for_editor();
        assert_eq!(fork.generation, 17);
        assert!(!fork.enabled());
        assert!(!fork.rewrite_enabled());
        assert!(fork.capture_enabled());
        assert_eq!(fork.permits.available_permits(), MAX_CONCURRENT);
        assert!(!Arc::ptr_eq(&source.http_permits, &fork.http_permits));
        let deps = fork.deps().unwrap();
        assert!(deps.router.is_none());
        assert!(deps.engine.is_none());
        assert!(deps.dns.is_none());
        assert!(deps.geoip.is_none());
        assert!(deps.events.is_none());
        assert!(deps.control_plane.is_none());
        fork.set_enabled(true);
        fork.set_rewrite_enabled(true);
        fork.set_capture_enabled(false);
        let output = fork
            .evaluate(&fork.definitions()[0], ScriptInput::default())
            .await
            .unwrap();
        assert_eq!(output.value["before"], "mock-original");
        assert_eq!(output.value["after"], "mock-edited");
        assert_eq!(
            source.store.read("decision").as_deref(),
            Some("mock-original")
        );
        assert_eq!(
            std::fs::read(root.join("script-store.json")).unwrap(),
            original_disk
        );
        assert!(!source.enabled());
        assert!(!source.rewrite_enabled());
        assert!(source.capture_enabled());
        assert!(Arc::ptr_eq(
            &source.deps().unwrap().router.unwrap(),
            &source_router
        ));
        drop(held);
        std::fs::remove_dir_all(&root).unwrap();
        fork.store
            .write("decision", Some("mock-memory-only"))
            .unwrap();
        assert!(!root.exists());
        assert!(fork.store.write("invalid/key", Some("mock-value")).is_err());
        assert!(
            fork.store
                .write("decision", Some(&"x".repeat(4 * 1024 * 1024 + 1)))
                .is_err()
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn editor_connector_context_reaches_script_blocking_worker_and_nested_runtime() {
        use crate::runtime::dns::ConnectorDnsContext;
        let context = ConnectorDnsContext::new(None);
        let expected = Arc::clone(&context);
        let permits = Arc::new(Semaphore::new(1));
        let permit = permits.acquire_owned().await.unwrap();
        let handle = tokio::runtime::Handle::current();
        let mut worker = None;
        context
            .scope(async {
                worker = Some(
                    spawn_blocking_with_permit(permit, move || {
                        assert!(Arc::ptr_eq(
                            &ConnectorDnsContext::current().unwrap(),
                            &expected
                        ));
                        handle.block_on(async {
                            let expected = Arc::clone(&expected);
                            crate::runtime::dns::spawn_connector_task(
                                crate::runtime::dns::inherit_connector_dns(async move {
                                    assert!(Arc::ptr_eq(
                                        &ConnectorDnsContext::current().unwrap(),
                                        &expected
                                    ));
                                }),
                            )
                            .await
                            .unwrap();
                        });
                    })
                    .unwrap(),
                );
            })
            .await;
        worker.unwrap().await.unwrap();
        assert!(ConnectorDnsContext::current().is_none());
        tokio::task::spawn_blocking(|| {
            assert!(ConnectorDnsContext::current().is_none());
        })
        .await
        .unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn timed_out_blocking_worker_keeps_its_permit_until_exit() {
        let permits = Arc::new(Semaphore::new(1));
        let permit = Arc::clone(&permits).acquire_owned().await.unwrap();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let worker = spawn_blocking_with_permit(permit, move || {
            let _ = started_tx.send(());
            release_rx.recv().unwrap();
        })
        .unwrap();
        started_rx.await.unwrap();

        assert!(
            tokio::time::timeout(Duration::from_millis(10), worker)
                .await
                .is_err()
        );
        assert_eq!(permits.available_permits(), 0);

        release_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            while permits.available_permits() == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    #[test]
    fn ungzip_stops_at_the_size_limit() {
        use flate2::{Compression, write::GzEncoder};
        use std::io::Write;
        let gzip = |len: usize| {
            let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
            encoder.write_all(&vec![0_u8; len]).unwrap();
            encoder.finish().unwrap()
        };
        assert_eq!(
            ungzip_bytes(&gzip(MAX_UNGZIP)).map(|v| v.len()),
            Some(MAX_UNGZIP)
        );
        assert!(ungzip_bytes(&gzip(MAX_UNGZIP * 4)).is_none());
    }
}
