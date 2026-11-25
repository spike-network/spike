use super::{
    QueryArgs, describe_module, describe_module_line, run_profile_diff, run_value,
    urlencoding_query,
};
use crate::{ControlClientArgs, raw_requested, report_control_error};
use anyhow::{Context, Result};
use clap::{Args, Subcommand};
use serde_json::{Value, json};
use spike_control_client::{ControlApiClient, ControlClientError};
use spike_control_types::{
    ControlHttpProbeRequest, ControlLogs, ControlModuleUpdateRequest, ControlModuleUpdateStatus,
    ControlModuleUpdateTask, ControlModuleUpdateTasks, ControlProviderRefreshRequest,
    ControlProviderRefreshTaskStatus, ControlTrafficOverview,
};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

type JsonRequest = Box<dyn FnOnce(&ControlApiClient) -> Result<Value, ControlClientError>>;

#[derive(Subcommand, Debug)]
pub(crate) enum ProfileCmd {
    /// List profiles known to the running instance
    List(QueryArgs),
    /// Print the active profile text
    Current(QueryArgs),
    /// Compare the original profile with the effective profile after modules
    Diff(QueryArgs),
    /// Validate a named profile without switching
    Check {
        name: String,
        #[command(flatten)]
        query: QueryArgs,
    },
    /// Validate and activate a named profile
    Switch {
        name: String,
        #[command(flatten)]
        query: QueryArgs,
    },
    /// Print or replace one section in the local file that holds it
    Section {
        /// Profile file; a section whose body is one local #!include is edited there
        #[arg(short = 'f', long = "file")]
        file: PathBuf,
        /// Section name, for example "Rule" or "WireGuard office"
        section: String,
        /// Replace the section body with this file's text ("-" reads stdin)
        #[arg(long, value_name = "FILE")]
        replace: Option<PathBuf>,
    },
}

#[derive(Subcommand, Debug)]
pub(crate) enum ModuleCmd {
    /// List available and enabled modules
    List(QueryArgs),
    /// Show one module's headers, arguments, loaded sections and source text
    Show {
        name: String,
        /// Pick `installed` or `local` when both kinds share the name
        #[arg(long, value_parser = ["installed", "local"])]
        source: Option<String>,
        #[command(flatten)]
        query: QueryArgs,
    },
    /// Enable one or more modules
    Enable(ModuleChangeArgs),
    /// Disable one or more modules
    Disable(ModuleChangeArgs),
    /// Inspect an asynchronous module update by task ID
    Task {
        id: String,
        /// Expected runtime namespace from the scheduled task
        #[arg(long)]
        namespace: Option<String>,
        #[command(flatten)]
        query: QueryArgs,
    },
}

#[derive(Args, Debug)]
pub(crate) struct ModuleChangeArgs {
    #[arg(required = true)]
    names: Vec<String>,
    /// Return after scheduling instead of waiting for activation
    #[arg(long)]
    no_follow: bool,
    #[command(flatten)]
    query: QueryArgs,
}

#[derive(Subcommand, Debug)]
pub(crate) enum ResourceCmd {
    /// List external policy and ruleset resources
    List(QueryArgs),
    /// Refresh one resource by ID, or all resources when omitted
    Update {
        id: Option<String>,
        /// Return after scheduling instead of waiting for activation
        #[arg(long)]
        no_follow: bool,
        #[command(flatten)]
        query: QueryArgs,
    },
    /// Inspect an asynchronous resource update by task ID
    Task {
        id: u64,
        /// Expected runtime namespace from the scheduled task
        #[arg(long)]
        namespace: Option<String>,
        #[command(flatten)]
        query: QueryArgs,
    },
}

#[derive(Subcommand, Debug)]
pub(crate) enum ScriptCmd {
    /// List configured scripts
    List(QueryArgs),
    /// Run a configured cron script by name
    Run {
        name: String,
        #[command(flatten)]
        query: QueryArgs,
    },
}

#[derive(Subcommand, Debug)]
pub(crate) enum LogCmd {
    /// Read recent runtime log entries
    List {
        #[arg(long, default_value_t = 100, value_parser = clap::value_parser!(u64).range(1..=1000))]
        limit: u64,
        #[command(flatten)]
        query: QueryArgs,
    },
    /// Poll new runtime log entries until interrupted
    Watch {
        #[arg(long, default_value_t = 1000, value_parser = clap::value_parser!(u64).range(100..))]
        interval: u64,
        /// Stop after this many polls; zero keeps watching
        #[arg(long, default_value_t = 0)]
        count: usize,
        #[command(flatten)]
        query: QueryArgs,
    },
}

#[derive(Subcommand, Debug)]
pub(crate) enum WatchCmd {
    /// Show upload and download rates computed from runtime traffic counters
    Speed {
        #[arg(long, default_value_t = 1000, value_parser = clap::value_parser!(u64).range(100..))]
        interval: u64,
        /// Stop after this many rate samples; zero keeps watching
        #[arg(long, default_value_t = 0)]
        count: usize,
        #[command(flatten)]
        query: QueryArgs,
    },
}

#[derive(Subcommand, Debug)]
pub(crate) enum HttpCmd {
    /// Send one HTTP HEAD through a policy or the active rules
    Probe {
        target: String,
        #[arg(long)]
        policy: Option<String>,
        #[command(flatten)]
        query: QueryArgs,
    },
}

fn run_http(command: HttpCmd, runtime_dir: &Path) -> Result<ExitCode> {
    match command {
        HttpCmd::Probe {
            target,
            policy,
            query,
        } => {
            let timeout_seconds = query
                .client
                .timeout
                .unwrap_or(5)
                .saturating_sub(1)
                .clamp(1, 30);
            let client = match query.client.into_client(runtime_dir) {
                Ok(client) => client,
                Err(error) => return Ok(report_control_error(error)),
            };
            let result = match client.http_probe(&ControlHttpProbeRequest {
                url: target,
                policy,
                timeout_seconds: Some(timeout_seconds),
            }) {
                Ok(result) => result,
                Err(error) => return Ok(report_control_error(error)),
            };
            if raw_requested(query.json) {
                println!("{}", serde_json::to_string_pretty(&result)?);
            } else {
                println!("policy: {}", result.policy);
                if let Some(rule) = &result.matched_rule {
                    println!("matched_rule: {}", rule.id);
                }
                if let Some(status) = result.status {
                    println!("status: {status}");
                }
                if let Some(latency_ms) = result.latency_ms {
                    println!("latency_ms: {latency_ms}");
                }
                for (name, value) in &result.headers {
                    println!("{name}: {value}");
                }
                if let Some(error) = &result.error {
                    eprintln!("probe failed: {error}");
                }
            }
            Ok(if result.ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            })
        }
    }
}

#[derive(Subcommand, Debug)]
pub(crate) enum TemporaryRuleCmd {
    /// List active temporary rules
    List(QueryArgs),
    /// Prepend a runtime rule ahead of profile rules
    Add {
        rule: String,
        #[command(flatten)]
        query: QueryArgs,
    },
    /// Replace a temporary rule without changing its position
    Modify {
        id: u64,
        rule: String,
        #[command(flatten)]
        query: QueryArgs,
    },
    /// Remove a temporary rule by ID
    Remove {
        id: u64,
        #[command(flatten)]
        query: QueryArgs,
    },
    /// Remove all temporary rules
    Clear(QueryArgs),
}

fn run_temporary_rule(command: TemporaryRuleCmd, runtime_dir: &Path) -> Result<ExitCode> {
    let (query, request): (QueryArgs, JsonRequest) = match command {
        TemporaryRuleCmd::List(query) => (query, Box::new(|client| client.get_json("rules/temp"))),
        TemporaryRuleCmd::Add { rule, query } => (
            query,
            Box::new(move |client| client.post_json_body("rules/temp", &json!({"rule": rule}))),
        ),
        TemporaryRuleCmd::Modify { id, rule, query } => (
            query,
            Box::new(move |client| {
                client.put_json_body(&format!("rules/temp/{id}"), &json!({"rule": rule}))
            }),
        ),
        TemporaryRuleCmd::Remove { id, query } => (
            query,
            Box::new(move |client| client.delete_json(&format!("rules/temp/{id}"))),
        ),
        TemporaryRuleCmd::Clear(query) => {
            (query, Box::new(|client| client.delete_json("rules/temp")))
        }
    };
    run_value(query, runtime_dir, request, |value| {
        value["rules"].as_array().map_or_else(
            || value.to_string(),
            |rules| {
                rules
                    .iter()
                    .map(|rule| format!("{}\t{}", rule["id"], rule["rule"].as_str().unwrap_or("?")))
                    .collect::<Vec<_>>()
                    .join("\n")
            },
        )
    })
}

fn run_profile_section(file: &Path, section: &str, replace: Option<&Path>) -> Result<ExitCode> {
    use spike_core::profile::{
        MAX_PROFILE_DOCUMENT_BYTES, locate_profile_section, plan_profile_section_replacement,
    };
    let Some(replace) = replace else {
        return Ok(match locate_profile_section(file, section) {
            Ok(located) => match located.body {
                Some(body) => {
                    eprintln!("# {}", located.path.display());
                    print!("{body}");
                    ExitCode::SUCCESS
                }
                None => {
                    eprintln!("section not found: [{section}]");
                    ExitCode::FAILURE
                }
            },
            Err(error) => {
                eprintln!("{error}");
                ExitCode::FAILURE
            }
        });
    };
    let body = if replace == Path::new("-") {
        read_bounded_section_input(std::io::stdin(), MAX_PROFILE_DOCUMENT_BYTES)?
    } else {
        let input = std::fs::File::open(replace)
            .with_context(|| format!("cannot read {}", replace.display()))?;
        read_bounded_section_input(input, MAX_PROFILE_DOCUMENT_BYTES)
            .with_context(|| format!("cannot read {}", replace.display()))?
    };
    let plan = match plan_profile_section_replacement(file, section, &body) {
        Ok(plan) => plan,
        Err(error) => {
            eprintln!("{error}");
            return Ok(ExitCode::FAILURE);
        }
    };
    write_replacing(&plan.path, &plan.text)?;
    println!("updated {}", plan.path.display());
    Ok(ExitCode::SUCCESS)
}

fn read_bounded_section_input(mut reader: impl std::io::Read, limit: usize) -> Result<String> {
    use std::io::Read;
    let mut body = String::with_capacity(limit.min(64 * 1024));
    reader
        .by_ref()
        .take(limit.saturating_add(1) as u64)
        .read_to_string(&mut body)?;
    if body.len() > limit {
        anyhow::bail!("section input exceeds {limit} bytes");
    }
    Ok(body)
}

/// Replace `path` through a sibling temporary file, keeping its permissions.
fn write_replacing(path: &Path, text: &str) -> Result<()> {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEMP_NONCE: AtomicU64 = AtomicU64::new(0);

    let path = &path
        .canonicalize()
        .with_context(|| format!("cannot open {}", path.display()))?;
    let name = path
        .file_name()
        .context("profile path has no file name")?
        .to_string_lossy();
    let permissions = std::fs::metadata(path)?.permissions();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    let nonce = TEMP_NONCE.fetch_add(1, Ordering::Relaxed);
    let temporary = path.with_file_name(format!(
        ".{name}.{}.{nanos:x}.{nonce}.tmp",
        std::process::id()
    ));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        options
            .mode(permissions.mode() & 0o777)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let mut file = options
        .open(&temporary)
        .with_context(|| format!("cannot write {}", path.display()))?;
    let written = (|| -> std::io::Result<()> {
        file.write_all(text.as_bytes())?;
        file.set_permissions(permissions)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temporary, path)
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    written.with_context(|| format!("cannot write {}", path.display()))
}

fn run_profile(command: ProfileCmd, runtime_dir: &Path) -> Result<ExitCode> {
    match command {
        ProfileCmd::Section {
            file,
            section,
            replace,
        } => run_profile_section(&file, &section, replace.as_deref()),
        ProfileCmd::List(query) => run_value(
            query,
            runtime_dir,
            |client| client.get_json("profiles"),
            |value| {
                value["profiles"].as_array().map_or_else(
                    || value.to_string(),
                    |profiles| {
                        profiles
                            .iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join("\n")
                    },
                )
            },
        ),
        ProfileCmd::Current(query) => run_value(
            query,
            runtime_dir,
            |client| client.get_json("profiles/current"),
            |value| value["profile"].as_str().unwrap_or("").to_owned(),
        ),
        ProfileCmd::Diff(query) => run_profile_diff(query, runtime_dir),
        ProfileCmd::Check { name, query } => run_value(
            query,
            runtime_dir,
            |client| client.post_json_body("profiles/check", &json!({"name": name})),
            |_| format!("{name}: valid"),
        ),
        ProfileCmd::Switch { name, query } => run_value(
            query,
            runtime_dir,
            |client| client.post_json_body("profiles/switch", &json!({"name": name})),
            |value| format!("active profile: {name} (revision {})", value["revision"]),
        ),
    }
}

fn run_module(command: ModuleCmd, runtime_dir: &Path) -> Result<ExitCode> {
    match command {
        ModuleCmd::List(query) => run_value(
            query,
            runtime_dir,
            |client| client.get_json("modules"),
            |value| {
                if let Some(modules) = value["modules"].as_array() {
                    return modules
                        .iter()
                        .map(describe_module_line)
                        .collect::<Vec<_>>()
                        .join("\n");
                }
                let enabled = value["enabled"].as_array();
                value["available"].as_array().map_or_else(
                    || value.to_string(),
                    |names| {
                        names
                            .iter()
                            .filter_map(Value::as_str)
                            .map(|name| {
                                let active = enabled.is_some_and(|items| {
                                    items.iter().any(|item| item.as_str() == Some(name))
                                });
                                format!("{} {name}", if active { "[on] " } else { "[off]" })
                            })
                            .collect::<Vec<_>>()
                            .join("\n")
                    },
                )
            },
        ),
        ModuleCmd::Show {
            name,
            source,
            query,
        } => run_value(
            query,
            runtime_dir,
            |client| {
                let mut path = format!("modules/detail?name={}", urlencoding_query(&name));
                if let Some(source) = source {
                    path.push_str("&source=");
                    path.push_str(&source);
                }
                client.get_json(&path)
            },
            |value| describe_module(&value["module"]),
        ),
        ModuleCmd::Enable(args) => change_modules(args, runtime_dir, true),
        ModuleCmd::Disable(args) => change_modules(args, runtime_dir, false),
        ModuleCmd::Task {
            id,
            namespace,
            query,
        } => {
            if !id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
            {
                eprintln!("invalid module task ID");
                return Ok(ExitCode::from(1));
            }
            let json = query.json;
            let client = match query.client.into_client(runtime_dir) {
                Ok(client) => client,
                Err(error) => return Ok(report_control_error(error)),
            };
            let task: ControlModuleUpdateTask =
                match client.get_json(&format!("module-updates/{id}")) {
                    Ok(task) => task,
                    Err(error) => return Ok(report_control_error(error)),
                };
            if namespace.is_some_and(|expected| expected != task.task_namespace) {
                eprintln!("module task belongs to a different runtime namespace");
                return Ok(ExitCode::from(1));
            }
            if raw_requested(json) {
                println!("{}", serde_json::to_string_pretty(&task)?);
            } else {
                println!(
                    "module update {}: {:?} ({})",
                    task.id, task.status, task.task_namespace
                );
                if let Some(error) = &task.error {
                    eprintln!("{error}");
                }
            }
            Ok(if task.status == ControlModuleUpdateStatus::Failed {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            })
        }
    }
}

fn change_modules(args: ModuleChangeArgs, runtime_dir: &Path, enabled: bool) -> Result<ExitCode> {
    let client = match args.query.client.into_client(runtime_dir) {
        Ok(client) => client,
        Err(error) => return Ok(report_control_error(error)),
    };
    let task_list: ControlModuleUpdateTasks = match client.get_json("module-updates") {
        Ok(tasks) => tasks,
        Err(error) => return Ok(report_control_error(error)),
    };
    let changes: serde_json::Map<String, Value> = args
        .names
        .into_iter()
        .map(|name| (name, Value::Bool(enabled)))
        .collect();
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let request = ControlModuleUpdateRequest {
        id: format!("cli-{}-{nonce}", std::process::id()),
        task_namespace: task_list.task_namespace.clone(),
        changes: Value::Object(changes),
    };
    let mut task: ControlModuleUpdateTask = match client.post_json_body("module-updates", &request)
    {
        Ok(task) => task,
        Err(error) => return Ok(report_control_error(error)),
    };
    if task.id != request.id || task.task_namespace != request.task_namespace {
        eprintln!("module update response has an unexpected task identity");
        return Ok(ExitCode::from(1));
    }
    if !args.no_follow {
        let started = Instant::now();
        while task.status == ControlModuleUpdateStatus::Running
            && started.elapsed() < Duration::from_secs(120)
        {
            thread::sleep(Duration::from_millis(250));
            task = match client.get_json(&format!("module-updates/{}", request.id)) {
                Ok(task) => task,
                Err(error) => return Ok(report_control_error(error)),
            };
            if task.task_namespace != request.task_namespace {
                eprintln!("module update outcome is unknown after runtime restart");
                return Ok(ExitCode::from(1));
            }
        }
    }
    if raw_requested(args.query.json) {
        println!("{}", serde_json::to_string_pretty(&task)?);
    } else {
        println!("module update {}: {:?}", task.id, task.status);
        if let Some(error) = &task.error {
            eprintln!("{error}");
        }
    }
    Ok(
        if !args.no_follow && task.status == ControlModuleUpdateStatus::Running {
            eprintln!(
                "module update is still running; query task {} for the outcome",
                task.id
            );
            ExitCode::from(1)
        } else if task.status == ControlModuleUpdateStatus::Failed {
            ExitCode::from(1)
        } else {
            ExitCode::SUCCESS
        },
    )
}

fn run_resource(command: ResourceCmd, runtime_dir: &Path) -> Result<ExitCode> {
    match command {
        ResourceCmd::List(query) => run_value(
            query,
            runtime_dir,
            |client| client.get_json("providers"),
            |value| {
                value["providers"].as_array().map_or_else(
                    || value.to_string(),
                    |items| {
                        items
                            .iter()
                            .map(|item| {
                                format!(
                                    "{}\t{}\t{}",
                                    item["status"].as_str().unwrap_or("?"),
                                    item["id"].as_str().unwrap_or("?"),
                                    item["source"].as_str().unwrap_or("?"),
                                )
                            })
                            .collect::<Vec<_>>()
                            .join("\n")
                    },
                )
            },
        ),
        ResourceCmd::Update {
            id,
            no_follow,
            query,
        } => {
            let client = match query.client.into_client(runtime_dir) {
                Ok(client) => client,
                Err(error) => return Ok(report_control_error(error)),
            };
            let request = ControlProviderRefreshRequest {
                id: id.filter(|value| value != "all"),
                ids: None,
            };
            let mut task = match client.start_provider_refresh_task(&request) {
                Ok(task) => task,
                Err(error) => return Ok(report_control_error(error)),
            };
            if !no_follow {
                let started = Instant::now();
                while task.status == ControlProviderRefreshTaskStatus::Running
                    && started.elapsed() < Duration::from_secs(120)
                {
                    thread::sleep(Duration::from_millis(250));
                    let next = match client.provider_refresh_task(task.id) {
                        Ok(task) => task,
                        Err(error) => return Ok(report_control_error(error)),
                    };
                    if next.task_namespace != task.task_namespace {
                        eprintln!("resource update outcome is unknown after runtime restart");
                        return Ok(ExitCode::from(1));
                    }
                    task = next;
                }
            }
            if raw_requested(query.json) {
                println!("{}", serde_json::to_string_pretty(&task)?);
            } else {
                println!("resource update {}: {:?}", task.id, task.status);
                for result in &task.provider_results {
                    println!("  {}: {:?}", result.provider_id, result.status);
                }
                if let Some(error) = &task.error {
                    eprintln!("{error}");
                }
            }
            Ok(
                if !no_follow && task.status == ControlProviderRefreshTaskStatus::Running {
                    eprintln!(
                        "resource update is still running; query task {} for the outcome",
                        task.id
                    );
                    ExitCode::from(1)
                } else if task.status == ControlProviderRefreshTaskStatus::Failed {
                    ExitCode::from(1)
                } else {
                    ExitCode::SUCCESS
                },
            )
        }
        ResourceCmd::Task {
            id,
            namespace,
            query,
        } => {
            let json = query.json;
            let client = match query.client.into_client(runtime_dir) {
                Ok(client) => client,
                Err(error) => return Ok(report_control_error(error)),
            };
            let task = match client.provider_refresh_task(id) {
                Ok(task) => task,
                Err(error) => return Ok(report_control_error(error)),
            };
            if namespace.is_some_and(|expected| expected != task.task_namespace) {
                eprintln!("resource task belongs to a different runtime namespace");
                return Ok(ExitCode::from(1));
            }
            if raw_requested(json) {
                println!("{}", serde_json::to_string_pretty(&task)?);
            } else {
                println!(
                    "resource update {}: {:?} ({})",
                    task.id, task.status, task.task_namespace
                );
                for result in &task.provider_results {
                    println!("  {}: {:?}", result.provider_id, result.status);
                }
                if let Some(error) = &task.error {
                    eprintln!("{error}");
                }
            }
            Ok(if task.status == ControlProviderRefreshTaskStatus::Failed {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            })
        }
    }
}

fn run_script(command: ScriptCmd, runtime_dir: &Path) -> Result<ExitCode> {
    match command {
        ScriptCmd::List(query) => run_value(
            query,
            runtime_dir,
            |client| client.get_json("scripts"),
            |value| {
                value["scripts"].as_array().map_or_else(
                    || value.to_string(),
                    |scripts| {
                        scripts
                            .iter()
                            .map(|script| {
                                format!(
                                    "{}\t{}",
                                    script["type"].as_str().unwrap_or("?"),
                                    script["name"].as_str().unwrap_or("?"),
                                )
                            })
                            .collect::<Vec<_>>()
                            .join("\n")
                    },
                )
            },
        ),
        ScriptCmd::Run { name, query } => run_value(
            query,
            runtime_dir,
            |client| client.post_json_body("scripts/cron/evaluate", &json!({"script_name": name})),
            |value| serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string()),
        ),
    }
}

fn run_set_log_level(
    level: &str,
    client: ControlClientArgs,
    json_output: bool,
    runtime_dir: &Path,
) -> Result<ExitCode> {
    match client.into_client(runtime_dir).and_then(|client| {
        client.post_json_body::<Value, _>("logs/level", &json!({"level": level}))
    }) {
        Ok(value) => {
            if raw_requested(json_output) {
                println!("{}", serde_json::to_string_pretty(&value)?);
            } else {
                println!("log level: {}", value["level"].as_str().unwrap_or(level));
            }
            Ok(ExitCode::SUCCESS)
        }
        Err(error) => Ok(report_control_error(error)),
    }
}

fn run_log(command: LogCmd, runtime_dir: &Path) -> Result<ExitCode> {
    match command {
        LogCmd::List { limit, query } => {
            let json = query.json;
            let client = match query.client.into_client(runtime_dir) {
                Ok(client) => client,
                Err(error) => return Ok(report_control_error(error)),
            };
            let logs: ControlLogs = match client.get_json(&format!("logs?limit={limit}")) {
                Ok(logs) => logs,
                Err(error) => return Ok(report_control_error(error)),
            };
            if raw_requested(json) {
                println!("{}", serde_json::to_string_pretty(&logs)?);
            } else {
                for entry in logs.entries {
                    println!("{}\t{}\t{}", entry.level, entry.target, entry.message);
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        LogCmd::Watch {
            interval,
            count,
            query,
        } => {
            let json = query.json;
            let client = match query.client.into_client(runtime_dir) {
                Ok(client) => client,
                Err(error) => return Ok(report_control_error(error)),
            };
            let mut after = 0;
            let mut namespace = String::new();
            let mut polls = 0;
            loop {
                let path = if namespace.is_empty() {
                    format!("logs?after={after}&limit=500")
                } else {
                    format!("logs?after={after}&namespace={namespace}&limit=500")
                };
                let logs: ControlLogs = match client.get_json(&path) {
                    Ok(logs) => logs,
                    Err(error) => return Ok(report_control_error(error)),
                };
                if !namespace.is_empty() && logs.event_namespace != namespace {
                    eprintln!("Spike restarted; resuming from the new log namespace");
                }
                if logs.truncated {
                    eprintln!("older log entries were evicted before this poll");
                }
                namespace = logs.event_namespace;
                after = logs.next_sequence;
                for entry in logs.entries {
                    if raw_requested(json) {
                        println!("{}", serde_json::to_string(&entry)?);
                    } else {
                        println!("{}\t{}\t{}", entry.level, entry.target, entry.message);
                    }
                }
                polls += 1;
                if count != 0 && polls >= count {
                    return Ok(ExitCode::SUCCESS);
                }
                thread::sleep(Duration::from_millis(interval));
            }
        }
    }
}

fn run_watch(command: WatchCmd, runtime_dir: &Path) -> Result<ExitCode> {
    match command {
        WatchCmd::Speed {
            interval,
            count,
            query,
        } => {
            let json = query.json;
            let client = match query.client.into_client(runtime_dir) {
                Ok(client) => client,
                Err(error) => return Ok(report_control_error(error)),
            };
            let mut previous: ControlTrafficOverview = match client.traffic_overview() {
                Ok(overview) => overview,
                Err(error) => return Ok(report_control_error(error)),
            };
            let mut samples = 0;
            loop {
                thread::sleep(Duration::from_millis(interval));
                let next = match client.traffic_overview() {
                    Ok(overview) => overview,
                    Err(error) => return Ok(report_control_error(error)),
                };
                let elapsed_ms = next
                    .sampled_at_unix_ms
                    .saturating_sub(previous.sampled_at_unix_ms);
                let up = next
                    .session
                    .upload_bytes
                    .saturating_sub(previous.session.upload_bytes);
                let down = next
                    .session
                    .download_bytes
                    .saturating_sub(previous.session.download_bytes);
                let up_rate = up
                    .saturating_mul(1_000)
                    .checked_div(elapsed_ms)
                    .unwrap_or(0);
                let down_rate = down
                    .saturating_mul(1_000)
                    .checked_div(elapsed_ms)
                    .unwrap_or(0);
                if raw_requested(json) {
                    println!(
                        "{}",
                        json!({
                            "sampled_at_unix_ms": next.sampled_at_unix_ms,
                            "upload_bytes_per_second": up_rate,
                            "download_bytes_per_second": down_rate,
                        })
                    );
                } else {
                    println!(
                        "up {}  down {}",
                        format_rate(up_rate),
                        format_rate(down_rate)
                    );
                }
                previous = next;
                samples += 1;
                if count != 0 && samples >= count {
                    return Ok(ExitCode::SUCCESS);
                }
            }
        }
    }
}

fn format_rate(bytes: u64) -> String {
    let (value, unit) = if bytes >= 1_000_000_000 {
        (bytes as f64 / 1_000_000_000.0, "GB/s")
    } else if bytes >= 1_000_000 {
        (bytes as f64 / 1_000_000.0, "MB/s")
    } else if bytes >= 1_000 {
        (bytes as f64 / 1_000.0, "KB/s")
    } else {
        (bytes as f64, "B/s")
    };
    format!("{value:.1} {unit}")
}

pub(crate) enum ResourceAction {
    Profile(ProfileCmd),
    Module(ModuleCmd),
    Resource(ResourceCmd),
    Script(ScriptCmd),
    Log(LogCmd),
    SetLogLevel {
        level: &'static str,
        client: ControlClientArgs,
        json: bool,
    },
    Watch(WatchCmd),
    Http(HttpCmd),
    TemporaryRule(TemporaryRuleCmd),
}

pub(crate) fn run_resource_action(action: ResourceAction, runtime_dir: &Path) -> Result<ExitCode> {
    match action {
        ResourceAction::Profile(command) => run_profile(command, runtime_dir),
        ResourceAction::Module(command) => run_module(command, runtime_dir),
        ResourceAction::Resource(command) => run_resource(command, runtime_dir),
        ResourceAction::Script(command) => run_script(command, runtime_dir),
        ResourceAction::Log(command) => run_log(command, runtime_dir),
        ResourceAction::SetLogLevel {
            level,
            client,
            json,
        } => run_set_log_level(level, client, json, runtime_dir),
        ResourceAction::Watch(command) => run_watch(command, runtime_dir),
        ResourceAction::Http(command) => run_http(command, runtime_dir),
        ResourceAction::TemporaryRule(command) => run_temporary_rule(command, runtime_dir),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn write_replacing_preserves_permissions_and_rejects_oversized_section_input() {
        let dir = std::env::temp_dir().join(format!(
            "spike-management-cli-replace-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("mock.conf");
        std::fs::write(&target, "[Rule]\nFINAL,DIRECT\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        super::write_replacing(&target, "[Rule]\nFINAL,REJECT\n").unwrap();
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            "[Rule]\nFINAL,REJECT\n"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(
            super::read_bounded_section_input(&b"ok"[..], 2).unwrap(),
            "ok"
        );
        assert!(super::read_bounded_section_input(&b"too-long"[..], 2).is_err());
    }
}
