use super::{ScriptDefinition, ScriptInput, ScriptKind, ScriptRuntime};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ScriptEditorEvaluationRequest {
    pub script_text: String,
    pub mock_type: String,
    pub mock_json: String,
    pub timeout: f64,
    pub argument: Option<String>,
    pub declaration: Option<String>,
    pub name: Option<String>,
}

impl std::fmt::Debug for ScriptEditorEvaluationRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ScriptEditorEvaluationRequest")
            .finish_non_exhaustive()
    }
}

#[derive(Serialize)]
pub struct ScriptEditorEvaluationResult {
    pub ok: bool,
    pub result: Option<Value>,
    pub result_json: Option<String>,
    pub error: Option<String>,
    pub logs: Vec<String>,
    pub logs_truncated: bool,
    pub duration_ms: u64,
}

#[derive(Debug, Default)]
#[cfg_attr(not(feature = "scripting"), allow(dead_code))]
pub(crate) struct EditorLogs {
    messages: Vec<String>,
    bytes: usize,
    truncated: bool,
}

impl EditorLogs {
    #[cfg_attr(not(feature = "scripting"), allow(dead_code))]
    pub(super) fn push(&mut self, message: &str) {
        if self.messages.len() >= 128 || self.bytes >= 64 * 1024 {
            self.truncated = true;
            return;
        }
        let available = (64 * 1024 - self.bytes).min(4096);
        let mut end = message.len().min(available);
        while !message.is_char_boundary(end) {
            end -= 1;
        }
        self.truncated |= end != message.len();
        self.bytes += end;
        self.messages.push(message[..end].into());
    }
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct MockEnvironment {
    request: Option<Value>,
    response: Option<Value>,
    domain: Option<String>,
    event: Option<Value>,
    cronexp: Option<String>,
    intent: Option<Value>,
    input: Option<Value>,
}

pub fn script_editor_mock_environment(kind: &str, declaration: Option<&str>) -> Result<Value> {
    let mut environment = match ScriptKind::parse_mock(kind)? {
        ScriptKind::HttpRequest => {
            json!({"request":{"url":"https://example.test/","method":"GET","headers":{},"body":""}})
        }
        ScriptKind::HttpResponse => {
            json!({"request":{"url":"https://example.test/","method":"GET","headers":{}},"response":{"status":200,"headers":{},"body":""}})
        }
        ScriptKind::Dns => json!({"domain":"example.test"}),
        ScriptKind::Rule => {
            json!({"request":{"hostname":"example.test","destPort":443,"protocol":"tcp"}})
        }
        ScriptKind::Cron => json!({"cronexp":"* * * * *"}),
        ScriptKind::Event => json!({"event":{"name":"network-changed","data":{}}}),
        ScriptKind::Generic => json!({"input":{},"intent":{"parameter":""}}),
    };
    if let Some(declaration) = declaration {
        ensure!(
            declaration.len() <= 16 * 1024,
            "editor declaration exceeds 16 KiB"
        );
        let (binary, full, event_name) = super::parse::editor_options(declaration)?;
        if let Some(event_name) = event_name
            && let Some(event) = environment.get_mut("event")
        {
            event["name"] = json!(event_name);
            if event_name.eq_ignore_ascii_case("notification") {
                event["data"] = json!({"title":"Example","subtitle":"","body":"Example notification","identifier":"mock-notification","script-options":{}});
            }
        }
        for key in ["request", "response"] {
            if let Some(object) = environment.get_mut(key).and_then(Value::as_object_mut) {
                if full && object.contains_key("headers") {
                    object.insert("headers".into(), json!([]));
                }
                if binary && object.contains_key("body") {
                    object.insert("body".into(), json!([]));
                }
            }
        }
    }
    Ok(environment)
}

impl ScriptRuntime {
    pub(crate) async fn evaluate_editor(
        &self,
        request: ScriptEditorEvaluationRequest,
    ) -> Result<ScriptEditorEvaluationResult> {
        ensure!(
            request.timeout.is_finite() && (0.1..=30.0).contains(&request.timeout),
            "editor timeout must be between 0.1 and 30 seconds"
        );
        ensure!(
            request.mock_json.len() <= 256 * 1024,
            "editor mock input exceeds 256 KiB"
        );
        ensure!(
            request
                .argument
                .as_ref()
                .is_none_or(|argument| argument.len() <= 16 * 1024),
            "editor argument exceeds 16 KiB"
        );
        let mock: MockEnvironment = serde_json::from_str(&request.mock_json).map_err(|_| {
            anyhow::anyhow!(
                "editor mock input must be a JSON object with supported environment fields"
            )
        })?;
        for value in [&mock.request, &mock.response, &mock.event, &mock.intent]
            .into_iter()
            .flatten()
        {
            ensure!(
                value.is_object(),
                "editor request, response, event and intent must be JSON objects"
            );
        }
        let kind = ScriptKind::parse_mock(&request.mock_type)?;
        let mut script = ScriptDefinition::temporary(
            request.script_text,
            kind,
            Duration::from_secs_f64(request.timeout),
        )?;
        script.argument = request.argument;
        if let Some(declaration) = request.declaration {
            ensure!(
                declaration.len() <= 16 * 1024,
                "editor declaration exceeds 16 KiB"
            );
            let (binary, full, event_name) = super::parse::editor_options(&declaration)?;
            script.binary_body_mode = binary;
            script.full_header_mode = full;
            script.event_name = event_name;
        }
        if let Some(name) = request.name {
            ensure!(
                !name.is_empty() && name.len() <= 512 && !name.contains(['\n', '\r', '\0']),
                "invalid editor script name"
            );
            script.name = name;
        }
        let logs = Arc::new(Mutex::new(EditorLogs::default()));
        let start = Instant::now();
        let allow_notification = kind != ScriptKind::Event
            || !script
                .event_name
                .as_deref()
                .or_else(|| mock.event.as_ref()?.get("name")?.as_str())
                .is_some_and(|name| name.eq_ignore_ascii_case("notification"));
        let input = ScriptInput {
            trigger: Some("editor".into()),
            request: mock.request,
            response: mock.response,
            domain: mock.domain,
            event: mock.event,
            cronexp: mock.cronexp.or(script.cronexp.clone()),
            intent: mock.intent,
            input: mock.input,
            allow_notification,
            editor_logs: Some(Arc::clone(&logs)),
            deadline: Some(start + script.timeout),
        };
        let output = self.evaluate(&script, input).await.and_then(|output| {
            ensure!(
                serde_json::to_vec(&output.value)?.len() <= 1024 * 1024,
                "editor result exceeds 1 MiB"
            );
            Ok(output.value)
        });
        let logs = logs.lock().unwrap_or_else(|error| error.into_inner());
        Ok(ScriptEditorEvaluationResult {
            ok: output.is_ok(),
            result: output.as_ref().ok().cloned(),
            result_json: output.as_ref().ok().map(|value| {
                let pretty = serde_json::to_string_pretty(value).unwrap_or_default();
                if pretty.len() <= 1024 * 1024 {
                    pretty
                } else {
                    value.to_string()
                }
            }),
            error: output
                .err()
                .map(|error| format!("{error:#}").chars().take(8192).collect()),
            logs: logs.messages.clone(),
            logs_truncated: logs.truncated,
            duration_ms: start.elapsed().as_millis().min(u64::MAX as u128) as u64,
        })
    }
}

#[cfg(all(test, feature = "scripting"))]
mod tests {
    use super::*;
    use crate::runtime::script::store;

    struct Fixture(std::path::PathBuf);
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    async fn runtime() -> (Fixture, Arc<ScriptRuntime>) {
        let fixture = Fixture(std::env::temp_dir().join(format!(
            "spike-editor-eval-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        )));
        std::fs::create_dir(&fixture.0).unwrap();
        let profile = crate::profile::parse_str(
            "[Rule]\nFINAL,DIRECT\n",
            &crate::profile::ParseOptions::default(),
        )
        .unwrap();
        let store = store::ScriptStore::open(&fixture.0).unwrap();
        let runtime = ScriptRuntime::load(
            &profile,
            &fixture.0,
            store,
            &crate::runtime::provider::remote_cache::RemoteCacheOptions {
                cache_writes: false,
                ..Default::default()
            },
            &crate::runtime::provider::remote_cache::RemoteFetchPolicy::default(),
            1,
        )
        .await
        .unwrap();
        (fixture, runtime)
    }

    fn request(kind: &str, text: &str) -> ScriptEditorEvaluationRequest {
        ScriptEditorEvaluationRequest {
            script_text: text.into(),
            mock_type: kind.into(),
            mock_json: script_editor_mock_environment(kind, None)
                .unwrap()
                .to_string(),
            timeout: 1.0,
            argument: Some("mock-argument".into()),
            declaration: None,
            name: None,
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn event_mock_environment_tracks_declaration_and_notification_permission() {
        let (_fixture, runtime) = runtime().await;
        for name in [
            "network-changed",
            "notification",
            "engine-started",
            "profile-reloaded",
        ] {
            let declaration = format!("type=event,event-name={name},script-path=event.js");
            let environment = script_editor_mock_environment("event", Some(&declaration)).unwrap();
            assert_eq!(environment["event"]["name"], name);
            assert!(environment["event"]["data"].is_object());
            let mut evaluation = request("event", "$done($event);");
            evaluation.mock_json = environment.to_string();
            evaluation.declaration = Some(declaration.clone());
            let result = runtime.evaluate_editor(evaluation).await.unwrap();
            assert!(result.ok, "{:?}", result.error);
            assert_eq!(result.result.unwrap(), environment["event"]);
            let mut evaluation = request(
                "event",
                "$notification.post('Example', '', 'Example body'); $done();",
            );
            evaluation.mock_json = environment.to_string();
            evaluation.declaration = Some(declaration);
            let result = runtime.evaluate_editor(evaluation).await.unwrap();
            assert_eq!(result.ok, name != "notification");
            if name == "notification" {
                assert!(result.error.unwrap().contains("cannot post notifications"));
            }
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn evaluates_all_mock_types_with_editor_trigger_argument_and_isolated_logs() {
        let (_fixture, runtime) = runtime().await;
        for kind in [
            "http-request",
            "http-response",
            "rule",
            "dns",
            "cron",
            "event",
            "generic",
        ] {
            let result = runtime.evaluate_editor(request(kind, "console.log('first', {value:1}); $done({trigger:$trigger,type:$script.type,argument:$argument});")).await.unwrap();
            assert!(result.ok, "{:?}", result.error);
            assert_eq!(
                result.result.unwrap(),
                json!({"trigger":"editor","type":kind,"argument":"mock-argument"})
            );
            assert_eq!(result.logs, ["first {\"value\":1}"]);
            assert!(!result.logs_truncated);
        }
        let result = runtime
            .evaluate_editor(request(
                "http-response",
                "$done({url:$request.url,status:$response.status,body:$response.body});",
            ))
            .await
            .unwrap();
        assert_eq!(
            result.result.unwrap(),
            json!({"url":"https://example.test/","status":200,"body":""})
        );
        assert!(result.logs.is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn failures_keep_logs_and_runaway_scripts_terminate() {
        let (_fixture, runtime) = runtime().await;
        for text in [
            "console.log('before error'); throw new Error('mock-error');",
            "console.log('before error'); while (true) {}",
        ] {
            let mut input = request("generic", text);
            input.timeout = 0.1;
            let result = runtime.evaluate_editor(input).await.unwrap();
            assert!(!result.ok);
            assert!(result.error.is_some());
            assert!(result.result.is_none());
            assert_eq!(result.logs, ["before error"]);
        }
        let result = runtime
            .evaluate_editor(request(
                "generic",
                "for(let i=0;i<1000;i++) console.log('x'.repeat(4096)); $done({});",
            ))
            .await
            .unwrap();
        assert!(result.ok);
        assert!(result.logs_truncated);
        assert!(result.logs.iter().map(String::len).sum::<usize>() <= 64 * 1024);
        let result = runtime
            .evaluate_editor(request("generic", "$done('x'.repeat(1048577));"))
            .await
            .unwrap();
        assert!(!result.ok);
        assert!(result.error.unwrap().contains("result exceeds 1 MiB"));
        assert!(result.result.is_none());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn body_modes_use_the_same_declaration_parser_and_binary_mock_globals() {
        let (_fixture, runtime) = runtime().await;
        let declaration = "type=http-response,pattern=^https://example.test/,script-path=missing.js,binary-body-mode=YES,full-header-mode=on";
        let environment =
            script_editor_mock_environment("http-response", Some(declaration)).unwrap();
        assert_eq!(environment["response"]["headers"], json!([]));
        assert_eq!(environment["response"]["body"], json!([]));
        let mut input = request(
            "http-response",
            "$done({binary:$script.binaryBodyMode,body:$response.body instanceof Uint8Array,headers:Array.isArray($response.headers)});",
        );
        input.mock_json = environment.to_string();
        input.declaration = Some(declaration.into());
        let result = runtime.evaluate_editor(input).await.unwrap();
        assert_eq!(
            result.result.unwrap(),
            json!({"binary":true,"body":true,"headers":true})
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn rejects_invalid_environment_limits_and_timeout_before_execution() {
        let (_fixture, runtime) = runtime().await;
        for mock in [
            "[]",
            "{\"request\":1}",
            "{\"trigger\":\"other\"}",
            "{\"domain\":{}}",
            "mock-secret",
        ] {
            let mut input = request("dns", "$done({});");
            input.mock_json = mock.into();
            let error = runtime
                .evaluate_editor(input)
                .await
                .err()
                .unwrap()
                .to_string();
            assert!(!error.contains("mock-secret"));
        }
        for timeout in [0.0, f64::NAN, f64::INFINITY, 30.1] {
            let mut input = request("generic", "$done({});");
            input.timeout = timeout;
            assert!(runtime.evaluate_editor(input).await.is_err());
        }
        let mut input = request("generic", "$done({});");
        input.mock_json = " ".repeat(256 * 1024 + 1);
        assert!(runtime.evaluate_editor(input).await.is_err());
        let mut input = request("generic", "$done({});");
        input.script_text = " ".repeat(256 * 1024 + 1);
        assert!(runtime.evaluate_editor(input).await.is_err());
        let mut input = request("generic", "$done({});");
        input.argument = Some("mock-secret".into());
        assert!(!format!("{input:?}").contains("mock-secret"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn expired_editor_deadlines_do_not_run_the_script() {
        let (_fixture, runtime) = runtime().await;
        let script = ScriptDefinition::temporary(
            "console.log('must not run'); $done({});".into(),
            ScriptKind::Generic,
            Duration::from_secs(1),
        )
        .unwrap();
        let logs = Arc::new(Mutex::new(EditorLogs::default()));
        let input = ScriptInput {
            deadline: Some(Instant::now() - Duration::from_secs(1)),
            editor_logs: Some(Arc::clone(&logs)),
            ..Default::default()
        };
        assert!(runtime.evaluate(&script, input).await.is_err());
        assert!(logs.lock().unwrap().messages.is_empty());
    }
}
