use super::{ControlClientArgs, raw_requested, report_control_error};
use anyhow::Result;
use clap::Args;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

#[derive(Args, Debug)]
pub(super) struct DiagnosticsArgs {
    #[command(flatten)]
    client: ControlClientArgs,
    /// Emit one JSON event per line
    #[arg(long)]
    json: bool,
}

struct Reporter {
    raw: bool,
    failures: usize,
}

impl Reporter {
    fn event(&self, event: Value) {
        if self.raw {
            println!("{event}");
        } else if let Some(stage) = event["start"].as_str() {
            println!("\n{stage}");
        } else if let Some(message) = event["output"].as_str() {
            let icon = event["icon"].as_str().unwrap_or("info");
            println!("  [{icon}] {message}");
        }
        let _ = std::io::stdout().flush();
    }

    fn start(&self, stage: &str) {
        self.event(json!({ "start": stage }));
    }

    fn item(&mut self, icon: &str, message: impl AsRef<str>) {
        if icon == "error" {
            self.failures += 1;
        }
        self.event(json!({ "icon": icon, "output": message.as_ref() }));
    }

    fn finish(&self) -> ExitCode {
        if self.raw {
            self.event(json!({ "result": "complete", "failures": self.failures }));
        } else {
            println!("\nComplete: {} failure(s)", self.failures);
        }
        if self.failures == 0 {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(1)
        }
    }
}

pub(super) fn run(args: DiagnosticsArgs, runtime_dir: &Path) -> Result<ExitCode> {
    let mut client_args = args.client;
    client_args.timeout.get_or_insert(120);
    let client = match client_args.into_client(runtime_dir) {
        Ok(client) => client,
        Err(error) => return Ok(report_control_error(error)),
    };
    let mut report = Reporter {
        raw: raw_requested(args.json),
        failures: 0,
    };

    report.start("Configuration");
    match client.get_json::<Value>("status") {
        Ok(status) if status["ok"] == true => {
            let profile = status["profile"].as_str().unwrap_or("unknown");
            report.item("ok", format!("Active profile: {profile}"));
            if let Some(name) = Path::new(profile)
                .extension()
                .filter(|extension| *extension == "conf")
                .and_then(|_| Path::new(profile).file_stem())
                .and_then(|stem| stem.to_str())
            {
                match client.post_json_body::<Value, _>("profiles/check", &json!({ "name": name }))
                {
                    Ok(check) if check.get("error").is_some_and(Value::is_null) => {
                        report.item("ok", "Profile check passed")
                    }
                    Ok(check) => report.item("error", format!("Profile check: {}", check["error"])),
                    Err(error) => report.item("error", format!("Profile check: {error}")),
                }
            }
        }
        Ok(status) => report.item("error", format!("Runtime status: {status}")),
        Err(error) => {
            report.item("error", format!("Runtime status: {error}"));
            return Ok(report.finish());
        }
    }

    report.start("Network configuration");
    match client.get_json::<Value>("summary") {
        Ok(summary) if summary["ok"] != false => {
            for (label, key) in [
                ("Interfaces", "interfaces"),
                ("Routers", "routers"),
                ("DNS servers", "dns_servers"),
            ] {
                let values = summary[key]
                    .as_array()
                    .map(|items| {
                        items
                            .iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join(", ")
                    })
                    .unwrap_or_default();
                report.item(
                    if values.is_empty() { "warning" } else { "ok" },
                    format!(
                        "{label}: {}",
                        if values.is_empty() { "none" } else { &values }
                    ),
                );
            }
            if let Some(warnings) = summary["warnings"].as_array() {
                for warning in warnings.iter().filter_map(Value::as_str) {
                    report.item("warning", warning);
                }
            }
        }
        Ok(summary) => report.item("error", format!("Network summary: {summary}")),
        Err(error) => report.item("error", format!("Network summary: {error}")),
    }

    report.start("IPv4 router");
    match client.post_json_body::<Value, _>("network/test-v4-router", &json!({})) {
        Ok(result) if result["ok"] == true => {
            match (result["router"].as_str(), result["ping"].as_u64()) {
                (Some(router), Some(ping)) => report.item("ok", format!("{router}: {ping} ms")),
                _ => report.item("error", "Router result is missing an address or RTT"),
            }
        }
        Ok(result) => report.item("error", diagnostic_error(&result)),
        Err(error) => report.item("error", error.to_string()),
    }

    for (stage, path) in [
        ("DNS", "network/test-dns"),
        ("Encrypted DNS", "network/test-encrypted-dns"),
    ] {
        report.start(stage);
        match client.post_json_body::<Value, _>(path, &json!({})) {
            Ok(result) => report_dns(&mut report, &result),
            Err(error) => report.item("error", error.to_string()),
        }
    }

    let direct_policies = match client.get_json::<Value>("policies") {
        Ok(inventory) => inventory["policies"]
            .as_array()
            .map(|policies| {
                policies
                    .iter()
                    .filter(|policy| {
                        policy["type"]
                            .as_str()
                            .is_some_and(|kind| kind.eq_ignore_ascii_case("direct"))
                    })
                    .filter_map(|policy| policy["name"].as_str().map(str::to_owned))
                    .collect::<BTreeSet<_>>()
            })
            .unwrap_or_default(),
        Err(error) => {
            report.item("warning", format!("Policy inventory: {error}"));
            BTreeSet::new()
        }
    };
    match client.post_json_body::<Value, _>("policies/test-all", &json!({})) {
        Ok(result) => report_http_policies(&mut report, &result, &direct_policies),
        Err(error) => {
            report.start("Direct policy");
            report.item("error", error.to_string());
        }
    }

    report.start("UDP relay");
    match client.post_json_body::<Value, _>("policies/test-all-udp", &json!({})) {
        Ok(result) => report_policies(&mut report, &result, "UDP"),
        Err(error) => report.item("error", error.to_string()),
    }
    Ok(report.finish())
}

fn report_http_policies(report: &mut Reporter, result: &Value, direct: &BTreeSet<String>) {
    let Some(results) = result["results"].as_array() else {
        report.start("Direct policy");
        report.item("error", diagnostic_error(result));
        return;
    };
    report.start("Direct policy");
    let direct_results = results
        .iter()
        .filter(|entry| {
            entry["policy"]
                .as_str()
                .is_some_and(|name| direct.contains(name) || name.eq_ignore_ascii_case("DIRECT"))
        })
        .cloned()
        .collect::<Vec<_>>();
    report_policies(report, &json!({ "results": direct_results }), "direct");
    report.start("Proxy policies");
    let proxy_results = results
        .iter()
        .filter(|entry| {
            entry["policy"]
                .as_str()
                .is_none_or(|name| !direct.contains(name) && !name.eq_ignore_ascii_case("DIRECT"))
        })
        .cloned()
        .collect::<Vec<_>>();
    report_policies(report, &json!({ "results": proxy_results }), "proxy");
}

fn report_dns(report: &mut Reporter, result: &Value) {
    let Some(delays) = result["delay"].as_object() else {
        report.item("error", diagnostic_error(result));
        return;
    };
    let Some(errors) = result["errors"].as_object() else {
        report.item("error", diagnostic_error(result));
        return;
    };
    if delays.is_empty() && errors.is_empty() {
        report.item(
            if result["ok"] == false {
                "error"
            } else {
                "warning"
            },
            if result["ok"] == false {
                "DNS test failed without endpoint details"
            } else {
                "No upstreams configured"
            },
        );
    }
    for (server, delay) in delays {
        if let Some(micros) = delay.as_u64() {
            report.item("ok", format!("{server}: {:.2} ms", micros as f64 / 1_000.0));
        } else {
            report.item("error", format!("{server}: invalid delay"));
        }
    }
    for (server, error) in errors {
        report.item(
            "error",
            format!("{server}: {}", error.as_str().unwrap_or("failed")),
        );
    }
}

fn report_policies(report: &mut Reporter, result: &Value, protocol: &str) {
    let Some(results) = result["results"].as_array() else {
        report.item("error", diagnostic_error(result));
        return;
    };
    if results.is_empty() {
        report.item(
            if result["ok"] == false {
                "error"
            } else {
                "warning"
            },
            if result["ok"] == false {
                format!("{protocol} policy test failed without results")
            } else {
                format!("No {protocol} policies to test")
            },
        );
    }
    for result in results {
        let name = result["policy"].as_str().unwrap_or("unknown");
        if result["ok"] == true {
            if let Some(latency) = result["latency_ms"].as_u64() {
                report.item("ok", format!("{name}: {latency} ms"));
            } else {
                report.item("error", format!("{name}: missing latency"));
            }
        } else {
            report.item("error", format!("{name}: {}", diagnostic_error(result)));
        }
    }
}

fn diagnostic_error(result: &Value) -> String {
    result["error"]
        .as_str()
        .unwrap_or("diagnostic failed")
        .to_owned()
}
