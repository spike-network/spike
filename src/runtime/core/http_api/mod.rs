//! HTTP API handlers over data-plane objects.
//!
//! The control plane serves these routes for the active runtime, and the
//! script runtime calls them directly for `$httpAPI` in isolated editor
//! contexts. Nothing here depends on the control plane.

pub(crate) mod context;
#[cfg(feature = "scripting")]
pub(crate) mod editor;

use serde_json::Value;
use std::collections::BTreeMap;

pub(crate) const MAX_CONTROL_BODY_BYTES: usize = 1024 * 1024;

pub(crate) fn control_error_value(error: impl Into<String>) -> Value {
    serde_json::json!({ "ok": false, "error": error.into() })
}

/// `{ok:false, error, code?, args?}` for a failed request: `error` is the full
/// English chain, `code` and `args` come from the innermost coded error.
pub(crate) fn anyhow_error_value(error: &anyhow::Error) -> Value {
    let mut value = control_error_value(format!("{error:#}"));
    if let Some(detail) = crate::runtime::user_error::error_detail(error) {
        value["code"] = detail.code.into();
        if !detail.args.is_empty() {
            value["args"] = serde_json::json!(detail.args);
        }
    }
    value
}

#[cfg_attr(not(feature = "scripting"), allow(dead_code))]
pub(crate) fn split_http_api_path(path: &str) -> (&str, Option<&str>) {
    match path.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (path, None),
    }
}

#[cfg_attr(not(feature = "scripting"), allow(dead_code))]
pub(crate) fn normalize_surge_http_api_route(route: &str) -> &str {
    route
        .strip_prefix("/v1")
        .filter(|suffix| suffix.is_empty() || suffix.starts_with('/'))
        .unwrap_or(route)
}

pub(crate) fn parse_http_api_query(query: Option<&str>) -> BTreeMap<String, String> {
    query
        .unwrap_or_default()
        .split('&')
        .filter_map(|part| {
            let (key, value) = part.split_once('=')?;
            Some((decode_query_component(key), decode_query_component(value)))
        })
        .collect()
}

fn decode_query_component(value: &str) -> String {
    let mut out = Vec::with_capacity(value.len());
    let bytes = value.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            b'%' if index + 2 < bytes.len() => {
                let high = (bytes[index + 1] as char).to_digit(16);
                let low = (bytes[index + 2] as char).to_digit(16);
                if let (Some(high), Some(low)) = (high, low) {
                    out.push(((high << 4) | low) as u8);
                    index += 3;
                } else {
                    out.push(bytes[index]);
                    index += 1;
                }
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg_attr(not(feature = "scripting"), allow(dead_code))]
pub(crate) fn http_api_param(
    body: &Value,
    query: &BTreeMap<String, String>,
    key: &str,
) -> Option<String> {
    query
        .get(key)
        .cloned()
        .or_else(|| body.get(key)?.as_str().map(str::to_owned))
}

pub(crate) fn spike_outbound_mode(mode: crate::runtime::router::OutboundMode) -> &'static str {
    match mode {
        crate::runtime::router::OutboundMode::Direct => "direct",
        crate::runtime::router::OutboundMode::Global => "proxy",
        crate::runtime::router::OutboundMode::Rule => "rule",
    }
}

pub(crate) fn parse_spike_outbound_mode(
    value: &str,
) -> Option<crate::runtime::router::OutboundMode> {
    match value.trim().to_ascii_lowercase().as_str() {
        "direct" => Some(crate::runtime::router::OutboundMode::Direct),
        "proxy" | "global" => Some(crate::runtime::router::OutboundMode::Global),
        "rule" => Some(crate::runtime::router::OutboundMode::Rule),
        _ => None,
    }
}
