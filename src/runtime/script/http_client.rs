//! `$httpClient` requests routed through the active policy engine.

use super::{MAX_BINARY_BODY_BYTES, encode_body};
use anyhow::{Context, Result, bail};
use base64::Engine as _;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request};
use hyper_util::rt::TokioIo;
use serde_json::{Map, Value};
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use crate::runtime::dns::DnsResolver;
use crate::runtime::geoip::GeoDb;
use crate::runtime::group::PolicyEngine;
use crate::runtime::inbound::resolve_policy_meta;
use crate::runtime::router::{RequestMeta, Router};

const MAX_BODY: usize = 32 * 1024 * 1024;
const MAX_REDIRECTS: usize = 5;

#[derive(Debug, Clone)]
pub(crate) struct ScriptHttpRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
    pub timeout: Duration,
    pub policy: Option<String>,
    pub policy_descriptor: Option<String>,
    pub insecure: bool,
    pub auto_redirect: bool,
    pub binary_mode: bool,
    pub full_header_mode: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct ScriptHttpResponse {
    pub error: Option<String>,
    pub status: u16,
    pub headers: Value,
    /// Trailer section, shaped like `headers`; empty when the response had none.
    pub trailers: Value,
    pub data: Value,
}

pub(crate) async fn execute(
    request: ScriptHttpRequest,
    router: Option<&Arc<Router>>,
    engine: Option<&Arc<PolicyEngine>>,
    dns: Option<&Arc<DnsResolver>>,
    geoip: Option<&Arc<GeoDb>>,
) -> ScriptHttpResponse {
    let timeout = request.timeout;
    match with_request_timeout(timeout, execute_inner(request, router, engine, dns, geoip)).await {
        Ok(response) => response,
        Err(error) => ScriptHttpResponse {
            error: Some(format!("{error:#}")),
            status: 0,
            headers: Value::Null,
            trailers: Value::Null,
            data: Value::Null,
        },
    }
}

async fn with_request_timeout<T, F>(timeout: Duration, future: F) -> Result<T>
where
    F: Future<Output = Result<T>>,
{
    tokio::time::timeout(timeout, future)
        .await
        .context("$httpClient timed out")?
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn execute_inner(
    request: ScriptHttpRequest,
    router: Option<&Arc<Router>>,
    engine: Option<&Arc<PolicyEngine>>,
    dns: Option<&Arc<DnsResolver>>,
    geoip: Option<&Arc<GeoDb>>,
) -> Result<ScriptHttpResponse> {
    let mut url = reqwest::Url::parse(&request.url).context("invalid $httpClient URL")?;
    if !matches!(url.scheme(), "http" | "https") {
        bail!("$httpClient URL must be http or https");
    }
    let mut hops = 0;
    loop {
        let response = exchange(&request, &url, router, engine, dns, geoip).await?;
        if request.auto_redirect
            && hops < MAX_REDIRECTS
            && matches!(response.status, 301 | 302 | 303 | 307 | 308)
        {
            let Some(location) = header_value(&response.headers, "location") else {
                return Ok(response);
            };
            let next = url
                .join(&location)
                .context("invalid $httpClient redirect Location")?;
            if url.scheme() == "https" && next.scheme() == "http" {
                bail!("$httpClient redirect cannot downgrade from HTTPS");
            }
            url = next;
            hops += 1;
            continue;
        }
        return Ok(response);
    }
}

async fn exchange(
    request: &ScriptHttpRequest,
    url: &reqwest::Url,
    router: Option<&Arc<Router>>,
    engine: Option<&Arc<PolicyEngine>>,
    dns: Option<&Arc<DnsResolver>>,
    geoip: Option<&Arc<GeoDb>>,
) -> Result<ScriptHttpResponse> {
    let (url, authorization) = prepare_url(url, &request.headers)?;
    let authority_host = url.host_str().context("$httpClient URL has no host")?;
    let host = authority_host.trim_start_matches('[').trim_end_matches(']');
    let port = url
        .port_or_known_default()
        .context("$httpClient URL has no port")?;
    let https = url.scheme() == "https";
    let policy = resolve_policy(
        request.policy.as_deref(),
        host,
        port,
        https,
        url.as_str(),
        router,
        dns,
        geoip,
    )
    .await?;
    let Some(engine) = engine else {
        bail!("$httpClient is unavailable before the policy engine is ready");
    };
    if crate::runtime::general::GeneralSettings::is_reject_policy(&policy) {
        bail!("$httpClient blocked by policy `{policy}`");
    }
    let stream = if let Some(descriptor) = request.policy_descriptor.as_deref() {
        let leaf = crate::runtime::policy::leaf_from_proxy_body(descriptor)
            .context("invalid $httpClient policy-descriptor")?;
        engine
            .dial_temporary_leaf(
                &leaf,
                host,
                port,
                crate::runtime::outbound::ResolvedAddresses::Unresolved,
                dns.cloned(),
            )
            .await
            .context("dial $httpClient via policy-descriptor")?
    } else {
        engine
            .dial_with_resolution(
                &policy,
                host,
                port,
                crate::runtime::outbound::ResolvedAddresses::Unresolved,
                dns.cloned(),
                None,
            )
            .await
            .with_context(|| format!("dial $httpClient via `{policy}`"))?
    };
    // gRPC endpoints only speak HTTP/2, so HTTPS offers it ahead of HTTP/1.1.
    let (stream, http2) = if https {
        let (stream, negotiated) = crate::runtime::transport::tls::wrap_tls_stream_negotiated(
            stream,
            host,
            Some(host),
            request.insecure,
            &["h2".into(), "http/1.1".into()],
        )
        .await?;
        (stream, negotiated.as_deref() == Some(b"h2"))
    } else {
        (stream, false)
    };
    let path = match url.query() {
        Some(query) => format!("{}?{query}", url.path()),
        None => url.path().to_string(),
    };
    let mut host_header = if (https && port == 443) || (!https && port == 80) {
        authority_host.to_string()
    } else {
        format!("{authority_host}:{port}")
    };
    if http2
        && let Some((_, value)) = request
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("host"))
    {
        host_header = value.clone();
    }
    let path = if path.is_empty() { "/" } else { path.as_str() };
    let method = request
        .method
        .parse::<Method>()
        .with_context(|| format!("invalid HTTP method `{}`", request.method))?;
    let mut builder = if http2 {
        Request::builder()
            .method(method)
            .version(hyper::Version::HTTP_2)
            .uri(format!("https://{host_header}{path}"))
    } else {
        Request::builder()
            .method(method)
            .uri(path)
            .header(hyper::header::HOST, host_header)
            .header(hyper::header::CONNECTION, "close")
    };
    if !request
        .headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("user-agent"))
    {
        builder = builder.header(
            hyper::header::USER_AGENT,
            format!("spike/{}", env!("CARGO_PKG_VERSION")),
        );
    }
    for (name, value) in &request.headers {
        if http2 && is_connection_specific(name) {
            continue;
        }
        builder = builder.header(name.as_str(), value.as_str());
    }
    if let Some(authorization) = authorization {
        builder = builder.header(hyper::header::AUTHORIZATION, authorization);
    }
    let body = request.body.clone().unwrap_or_default();
    if body.len() > MAX_BODY {
        bail!("$httpClient request body exceeds {MAX_BODY} bytes");
    }
    if !body.is_empty()
        && !request
            .headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("content-length"))
    {
        builder = builder.header(hyper::header::CONTENT_LENGTH, body.len() as u64);
    }
    let request_msg = builder
        .body(Full::new(Bytes::from(body)))
        .context("build $httpClient request")?;
    let (response, _connection) = if http2 {
        let (mut sender, connection) = hyper::client::conn::http2::handshake(
            hyper_util::rt::TokioExecutor::new(),
            TokioIo::new(stream),
        )
        .await
        .context("$httpClient HTTP/2 handshake")?;
        let connection = AbortOnDrop(crate::runtime::dns::spawn_connector_task(async move {
            let _ = connection.await;
        }));
        let response = sender
            .send_request(request_msg)
            .await
            .context("$httpClient response")?;
        (response, connection)
    } else {
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .context("$httpClient HTTP handshake")?;
        let connection = AbortOnDrop(crate::runtime::dns::spawn_connector_task(async move {
            let _ = connection.await;
        }));
        let response = sender
            .send_request(request_msg)
            .await
            .context("$httpClient response")?;
        (response, connection)
    };
    let status = response.status().as_u16();
    let header_map = response.headers().clone();
    let body_limit = if request.binary_mode {
        MAX_BINARY_BODY_BYTES
    } else {
        MAX_BODY
    };
    let mut body = Vec::new();
    let mut trailers = hyper::HeaderMap::new();
    let mut incoming = response.into_body();
    while let Some(frame) = incoming.frame().await {
        let frame = frame.context("$httpClient body")?;
        match frame.into_data() {
            Ok(data) => {
                if body.len().saturating_add(data.len()) > body_limit {
                    bail!("$httpClient response exceeds {body_limit} bytes");
                }
                body.extend_from_slice(&data);
            }
            Err(frame) => {
                if let Ok(section) = frame.into_trailers() {
                    trailers.extend(section);
                }
            }
        }
    }
    let body = if request.method.eq_ignore_ascii_case("HEAD") || matches!(status, 204 | 304) {
        body
    } else {
        decode_response_body(&header_map, &body, body_limit)?
    };
    Ok(ScriptHttpResponse {
        error: None,
        status,
        headers: encode_headers(&header_map, request.full_header_mode),
        trailers: encode_headers(&trailers, request.full_header_mode),
        data: encode_body(&body, request.binary_mode),
    })
}

/// Fields HTTP/2 forbids (RFC 9113 section 8.2.2); the authority comes from the URL or `Host`.
fn is_connection_specific(name: &str) -> bool {
    [
        "connection",
        "host",
        "keep-alive",
        "proxy-connection",
        "transfer-encoding",
        "upgrade",
    ]
    .iter()
    .any(|field| name.eq_ignore_ascii_case(field))
}

fn prepare_url(
    url: &reqwest::Url,
    headers: &[(String, String)],
) -> Result<(reqwest::Url, Option<String>)> {
    let mut clean = url.clone();
    let authorization = if (!url.username().is_empty() || url.password().is_some())
        && !headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("authorization"))
    {
        let mut credentials =
            percent_encoding::percent_decode_str(url.username()).collect::<Vec<_>>();
        credentials.push(b':');
        credentials.extend(percent_encoding::percent_decode_str(
            url.password().unwrap_or_default(),
        ));
        Some(format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(credentials)
        ))
    } else {
        None
    };
    clean
        .set_username("")
        .map_err(|_| anyhow::anyhow!("invalid $httpClient URL authority"))?;
    clean
        .set_password(None)
        .map_err(|_| anyhow::anyhow!("invalid $httpClient URL authority"))?;
    Ok((clean, authorization))
}

fn decode_response_body(headers: &hyper::HeaderMap, body: &[u8], limit: usize) -> Result<Vec<u8>> {
    let codings = headers
        .get_all(hyper::header::CONTENT_ENCODING)
        .iter()
        .map(|value| {
            value
                .to_str()
                .context("invalid $httpClient content encoding")
        })
        .collect::<Result<Vec<_>>>()?
        .join(",");
    crate::runtime::http_inspect::content_coding::decode(&codings, body, limit)
        .context("$httpClient response content decoding failed")
}

#[allow(clippy::too_many_arguments)]
async fn resolve_policy(
    explicit: Option<&str>,
    host: &str,
    port: u16,
    https: bool,
    url: &str,
    router: Option<&Arc<Router>>,
    dns: Option<&Arc<DnsResolver>>,
    geoip: Option<&Arc<GeoDb>>,
) -> Result<String> {
    if let Some(policy) = explicit {
        if policy.trim().is_empty() {
            bail!("$httpClient policy is empty");
        }
        return Ok(policy.to_string());
    }
    let Some(router) = router else {
        return Ok("DIRECT".into());
    };
    let Some(dns) = dns else {
        return Ok("DIRECT".into());
    };
    let Some(geoip) = geoip else {
        return Ok("DIRECT".into());
    };
    let meta = RequestMeta {
        host: host.to_string(),
        port,
        protocol: Some(if https { "HTTPS".into() } else { "HTTP".into() }),
        url: Some(url.to_string()),
        ..Default::default()
    };
    Ok(
        resolve_policy_meta(&Default::default(), router, dns, geoip, meta)
            .await
            .policy,
    )
}

fn encode_headers(headers: &hyper::HeaderMap, full: bool) -> Value {
    if full {
        Value::Array(
            headers
                .iter()
                .map(|(name, value)| {
                    Value::Object(Map::from_iter([
                        ("field".into(), Value::String(name.as_str().to_string())),
                        (
                            "value".into(),
                            Value::String(String::from_utf8_lossy(value.as_bytes()).into_owned()),
                        ),
                    ]))
                })
                .collect(),
        )
    } else {
        let mut object = Map::new();
        for (name, value) in headers {
            object.insert(
                name.as_str().to_string(),
                Value::String(String::from_utf8_lossy(value.as_bytes()).into_owned()),
            );
        }
        Value::Object(object)
    }
}

fn header_value(headers: &Value, name: &str) -> Option<String> {
    match headers {
        Value::Object(map) => map.iter().find_map(|(key, value)| {
            key.eq_ignore_ascii_case(name)
                .then(|| value.as_str().map(ToOwned::to_owned))
                .flatten()
        }),
        Value::Array(items) => items.iter().find_map(|item| {
            let field = item.get("field")?.as_str()?;
            field
                .eq_ignore_ascii_case(name)
                .then(|| item.get("value")?.as_str().map(ToOwned::to_owned))
                .flatten()
        }),
        _ => None,
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod timeout_tests {
    use super::*;

    #[tokio::test]
    async fn request_timeout_covers_a_stalled_future() {
        let result = with_request_timeout(
            Duration::from_millis(10),
            std::future::pending::<Result<()>>(),
        )
        .await;
        assert!(format!("{:#}", result.unwrap_err()).contains("$httpClient timed out"));
    }

    #[tokio::test]
    async fn dropping_connection_guard_aborts_driver() {
        struct DropSignal(Option<tokio::sync::oneshot::Sender<()>>);

        impl Drop for DropSignal {
            fn drop(&mut self) {
                if let Some(sender) = self.0.take() {
                    let _ = sender.send(());
                }
            }
        }

        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (dropped_tx, dropped_rx) = tokio::sync::oneshot::channel();
        let driver = AbortOnDrop(crate::runtime::dns::spawn_connector_task(async move {
            let _signal = DropSignal(Some(dropped_tx));
            let _ = started_tx.send(());
            std::future::pending::<()>().await;
        }));
        started_rx.await.unwrap();
        drop(driver);
        tokio::time::timeout(Duration::from_secs(1), dropped_rx)
            .await
            .unwrap()
            .unwrap();
    }

    #[test]
    fn binary_body_crosses_the_js_boundary_as_compact_base64() {
        let body = vec![0x5a; 1024];
        let encoded = encode_body(&body, true);
        let base64 = encoded
            .get("__spike_binary_base64")
            .and_then(Value::as_str)
            .unwrap();
        assert!(base64.len() < body.len() * 2);
    }
}
