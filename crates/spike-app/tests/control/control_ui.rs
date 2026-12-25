//! Embedded spike-web SPA contract (`http-api-web-dashboard`).
//!
//! When the dashboard is enabled, `GET /` serves the negotiated SPA
//! shell and `/assets/{name}` serves its build assets. The shell must be
//! browsable without credentials (a browser navigation cannot carry an
//! `Authorization` header; the secret is entered in the UI and stored in
//! localStorage), while every Control API call still requires auth.

#[path = "../support/runtime.rs"]
mod runtime;

use runtime::{DirMode, RunningSpike as SharedRunningSpike};
use std::io::Read;
use std::time::Duration;

const CONTROL_PASSWORD: &str = "control-secret";

struct RunningSpike {
    _inner: SharedRunningSpike,
    base_url: String,
}

impl RunningSpike {
    fn start(dashboard: bool, password: bool) -> Self {
        Self::start_with_token(dashboard, password, None)
    }

    fn start_with_token(dashboard: bool, password: bool, api_token: Option<&str>) -> Self {
        let http_api = if password {
            format!("{CONTROL_PASSWORD}@127.0.0.1:1")
        } else {
            "127.0.0.1:1".to_string()
        };
        let web_dashboard = if dashboard {
            "http-api-web-dashboard = true\n"
        } else {
            ""
        };
        let mut builder = SharedRunningSpike::builder("control-ui")
            .profile(format!(
                "[General]\nloglevel = error\nhttp-api = {http_api}\n{web_dashboard}\
                 [Proxy]\nUnused = http, 127.0.0.1, 9, username=user, password=outbound-secret\n\
                 [Rule]\nFINAL,DIRECT\n"
            ))
            .no_profile_watch()
            .dir_mode(DirMode::XdgEnv);
        if let Some(api_token) = api_token {
            builder = builder.env("SPIKE_API_TOKEN", api_token);
        }
        let inner = builder.start();
        let base_url = inner.base_url().to_string();
        Self {
            _inner: inner,
            base_url,
        }
    }

    fn client(&self) -> reqwest::blocking::Client {
        reqwest::blocking::Client::builder()
            .gzip(false)
            .timeout(Duration::from_secs(5))
            .no_proxy()
            .build()
            .unwrap()
    }
}

#[test]
fn environment_api_token_replaces_profile_credential() {
    const EPHEMERAL_TOKEN: &str = "ephemeral-control-token";
    let runtime = RunningSpike::start_with_token(false, true, Some(EPHEMERAL_TOKEN));
    let endpoint = format!("{}/spike/status", runtime.base_url);

    let profile_credential = runtime
        .client()
        .get(&endpoint)
        .header("Authorization", format!("Bearer {CONTROL_PASSWORD}"))
        .send()
        .unwrap();
    assert_eq!(profile_credential.status(), 401);

    let ephemeral_credential = runtime
        .client()
        .get(&endpoint)
        .header("Authorization", format!("Bearer {EPHEMERAL_TOKEN}"))
        .send()
        .unwrap();
    assert_eq!(ephemeral_credential.status(), 200);

    let reload = runtime
        .client()
        .post(format!("{}/spike/reload", runtime.base_url))
        .header("Authorization", format!("Bearer {EPHEMERAL_TOKEN}"))
        .send()
        .unwrap();
    assert_eq!(reload.status(), 200);
    let after_reload = runtime
        .client()
        .get(endpoint)
        .header("Authorization", format!("Bearer {EPHEMERAL_TOKEN}"))
        .send()
        .unwrap();
    assert_eq!(after_reload.status(), 200);
}

fn decode_br(bytes: &[u8]) -> Vec<u8> {
    let mut decoder = brotli_decompressor::Decompressor::new(bytes, 8192);
    let mut out = Vec::new();
    decoder.read_to_end(&mut out).unwrap();
    out
}

#[test]
fn ui_encoding_negotiation_preserves_every_asset_for_plain_http_clients() {
    let runtime = RunningSpike::start(true, true);
    let client = runtime.client();
    for path in ["/", "/assets/ui.js", "/assets/ui.css"] {
        let url = format!("{}{path}", runtime.base_url);
        let compressed = client
            .get(&url)
            .header("Accept-Encoding", "br")
            .send()
            .unwrap();
        assert_eq!(compressed.status(), 200);
        assert_eq!(compressed.headers()["Content-Encoding"], "br");
        let expected = decode_br(&compressed.bytes().unwrap());
        for (accept, brotli, acceptable) in [
            (None, false, true),
            (Some(""), false, true),
            (Some("gzip, deflate"), false, true),
            (Some("br;q=0"), false, true),
            (Some("br;q=0, *;q=1"), false, true),
            (Some("BR;Q=1"), true, true),
            (Some("*;q=1"), true, true),
            (Some("br;q=0.5, identity;q=0.2"), true, true),
            (Some("br;q=invalid"), false, true),
            (Some("*;q=0"), false, false),
            (Some("br;q=0, identity;q=0"), false, false),
        ] {
            let mut request = client.get(&url);
            if let Some(accept) = accept {
                request = request.header("Accept-Encoding", accept);
            }
            let response = request.send().unwrap();
            assert_eq!(response.headers()["Vary"], "Accept-Encoding");
            if !acceptable {
                assert_eq!(response.status(), 406, "{path}: {accept:?}");
                continue;
            }
            assert_eq!(response.status(), 200, "{path}: {accept:?}");
            assert_eq!(
                response
                    .headers()
                    .get("Content-Encoding")
                    .map(|value| value.to_str().unwrap()),
                brotli.then_some("br"),
                "{path}: {accept:?}"
            );
            let bytes = response.bytes().unwrap();
            let actual = if brotli {
                decode_br(&bytes)
            } else {
                bytes.to_vec()
            };
            assert_eq!(actual, expected, "{path}: {accept:?}");
        }
    }
}

/// Dashboard on + password set: the SPA shell and assets are browsable
/// without credentials, but Control API calls still 401.
#[test]
fn ui_shell_and_assets_are_public_but_api_stays_authed() {
    let runtime = RunningSpike::start(true, true);

    let index = runtime
        .client()
        .get(runtime.base_url.clone())
        .header("accept-encoding", "br")
        .send()
        .unwrap();
    assert_eq!(index.status(), 200, "GET / must serve the SPA shell");
    assert_eq!(
        index.headers().get("content-encoding").unwrap(),
        "br",
        "payloads are brotli-precompressed"
    );
    assert!(
        index
            .headers()
            .get("content-type")
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("text/html")
    );
    let html = String::from_utf8(decode_br(&index.bytes().unwrap())).unwrap();
    assert!(html.contains("<title>Spike Control</title>"));
    assert!(html.contains("id=\"root\""));
    assert!(html.contains("assets/ui.js"));

    let js = runtime
        .client()
        .get(format!("{}/assets/ui.js", runtime.base_url))
        .header("accept-encoding", "br")
        .send()
        .unwrap();
    assert_eq!(js.status(), 200, "build asset must be served");
    assert_eq!(js.headers().get("content-encoding").unwrap(), "br");
    let js_bytes = decode_br(&js.bytes().unwrap());
    let js_text = String::from_utf8_lossy(&js_bytes);
    assert!(
        js_text.contains("createRoot"),
        "decoded JS must be real app code"
    );
    assert!(
        js_text.contains("spike-web"),
        "decoded JS references the app"
    );
    assert!(
        js_text.contains("Live throughput") && js_text.contains("DOWNLOAD"),
        "embedded dashboard must include the live throughput strip"
    );

    let css = runtime
        .client()
        .get(format!("{}/assets/ui.css", runtime.base_url))
        .header("accept-encoding", "br")
        .send()
        .unwrap();
    assert_eq!(css.status(), 200);
    assert_eq!(css.headers().get("content-encoding").unwrap(), "br");
    let css_bytes = decode_br(&css.bytes().unwrap());
    let css_text = String::from_utf8_lossy(&css_bytes);
    assert!(
        css_text.contains("throughput-strip"),
        "embedded CSS must include the throughput strip"
    );

    // Unknown asset → 404, not the SPA fallback.
    let missing = runtime
        .client()
        .get(format!("{}/assets/nope.js", runtime.base_url))
        .send()
        .unwrap();
    assert_eq!(missing.status(), 404);

    // Control API still requires credentials even with the dashboard on.
    let status = runtime
        .client()
        .get(format!("{}/spike/status", runtime.base_url))
        .send()
        .unwrap();
    assert_eq!(status.status(), 401, "API must stay behind auth");
    let status = runtime
        .client()
        .get(format!("{}/spike/status", runtime.base_url))
        .header("Authorization", format!("Bearer {CONTROL_PASSWORD}"))
        .send()
        .unwrap();
    assert_eq!(status.status(), 200, "authorized API call succeeds");
}

/// Dashboard disabled: `GET /` keeps the old JSON status behavior.
#[test]
fn dashboard_disabled_serves_status_json() {
    let runtime = RunningSpike::start(false, false);
    let response = runtime
        .client()
        .get(runtime.base_url.clone())
        .send()
        .unwrap();
    assert_eq!(response.status(), 200);
    let content_type = response
        .headers()
        .get("content-type")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(content_type.contains("application/json"), "{content_type}");
    assert_eq!(response.headers().get("content-encoding"), None);
}

/// Dashboard on without a password: shell serves, matching the previous
/// no-password local dashboard behavior.
#[test]
fn ui_serves_without_any_password() {
    let runtime = RunningSpike::start(true, false);
    let index = runtime
        .client()
        .get(runtime.base_url.clone())
        .send()
        .unwrap();
    assert_eq!(index.status(), 200);
    assert_eq!(index.headers().get("content-encoding"), None);
    let html = index.text().unwrap();
    assert!(html.contains("assets/ui.js"));
}
