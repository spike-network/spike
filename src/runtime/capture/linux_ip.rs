//! Shared Linux `ip` (iproute2) command execution and JSON parsing helpers.
#![cfg(target_os = "linux")]

use anyhow::{Context, Result, ensure};
use serde::de::DeserializeOwned;
use std::process::{Command, Output};

pub(crate) const MAX_COMMAND_OUTPUT_BYTES: usize = 1024 * 1024;

pub(crate) fn invoke_ip(arguments: &[String]) -> Result<Output> {
    Command::new("ip")
        .env("LC_ALL", "C")
        .args(arguments)
        .output()
        .with_context(|| format!("run ip {} (install iproute2)", arguments.join(" ")))
}

pub(crate) fn run_ip(arguments: &[String]) -> Result<Output> {
    let output = invoke_ip(arguments)?;
    ensure_command_success("ip", arguments, &output)?;
    Ok(output)
}

pub(crate) fn ensure_command_success(
    program: &str,
    arguments: &[String],
    output: &Output,
) -> Result<()> {
    ensure!(
        output.stdout.len() <= MAX_COMMAND_OUTPUT_BYTES
            && output.stderr.len() <= MAX_COMMAND_OUTPUT_BYTES,
        "{program} output exceeded {MAX_COMMAND_OUTPUT_BYTES} bytes"
    );
    ensure!(
        output.status.success(),
        "{program} {} failed ({}): stdout={} stderr={}",
        arguments.join(" "),
        output.status,
        bounded_output(&output.stdout),
        bounded_output(&output.stderr)
    );
    Ok(())
}

pub(crate) fn parse_bounded_json<T: DeserializeOwned>(bytes: &[u8], context: &str) -> Result<T> {
    ensure!(
        bytes.len() <= MAX_COMMAND_OUTPUT_BYTES,
        "{context} exceeds {MAX_COMMAND_OUTPUT_BYTES} bytes"
    );
    serde_json::from_slice(bytes).with_context(|| format!("parse {context}"))
}

pub(crate) fn bounded_output(bytes: &[u8]) -> String {
    String::from_utf8_lossy(&bytes[..bytes.len().min(4096)])
        .trim()
        .to_string()
}

pub(crate) fn list_route_table_json(arguments: &[String]) -> Result<Vec<serde_json::Value>> {
    let output = invoke_ip(arguments)?;
    if !output.status.success()
        && output.status.code() == Some(2)
        && bounded_output(&output.stderr).contains("FIB table does not exist")
    {
        return Ok(Vec::new());
    }
    ensure_command_success("ip", arguments, &output)?;
    parse_bounded_json(&output.stdout, &format!("ip {} JSON", arguments.join(" ")))
}

pub(crate) fn numeric_value(value: Option<&serde_json::Value>) -> Option<u32> {
    value.and_then(|value| match value {
        serde_json::Value::Number(number) => {
            number.as_u64().and_then(|value| value.try_into().ok())
        }
        serde_json::Value::String(value) => parse_u32_auto(value),
        _ => None,
    })
}

pub(crate) fn table_value(value: Option<&serde_json::Value>) -> Option<u32> {
    match value? {
        serde_json::Value::Number(number) => number.as_u64()?.try_into().ok(),
        serde_json::Value::String(value) if value == "main" => Some(254),
        serde_json::Value::String(value) if value == "local" => Some(255),
        serde_json::Value::String(value) if value == "default" => Some(253),
        serde_json::Value::String(value) => parse_u32_auto(value),
        _ => None,
    }
}

fn parse_u32_auto(value: &str) -> Option<u32> {
    value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .map_or_else(
            || value.parse().ok(),
            |hex| u32::from_str_radix(hex, 16).ok(),
        )
}
