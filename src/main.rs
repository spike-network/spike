//! Spike CLI.

use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};
use spike_core::profile::{ParseOptions, Severity, ValidateOptions, parse_file, validate};
use spike_core::runtime::{
    CapabilityCategory, CapabilityFinding, CapabilityStatus, CompatReport, DEFAULT_MAX_CONNECTIONS,
    DEFAULT_MAX_CONTROL_CONNECTIONS, DEFAULT_SHUTDOWN_DEADLINE, DEFAULT_TCP_IDLE_TIMEOUT,
    DEFAULT_UDP_SESSION_IDLE_TIMEOUT, EffectiveConfigOptions, ProxyAuth, RunOptions, RuntimeLimits,
    effective_config, run as runtime_run,
};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

#[derive(Parser, Debug)]
#[command(
    name = "spike",
    version,
    about = "Linux headless runtime for Surge profiles"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Parse a profile and print the AST as JSON
    Parse {
        #[arg(short = 'f', long = "file")]
        file: PathBuf,
        #[arg(long)]
        no_includes: bool,
        #[arg(long)]
        keep_comments: bool,
    },
    /// Parse and validate a profile
    Check {
        #[arg(short = 'f', long = "file")]
        file: PathBuf,
        #[arg(long)]
        no_includes: bool,
        #[arg(long)]
        require_final: bool,
        #[arg(long)]
        strict: bool,
        #[arg(long)]
        strict_general: bool,
        #[arg(long)]
        strict_general_values: bool,
        #[arg(long)]
        no_general_check: bool,
        #[arg(long)]
        no_proxy_schema: bool,
        #[arg(long)]
        strict_proxy_types: bool,
        #[arg(long)]
        soft_proxy_schema: bool,
        #[arg(long)]
        dump: bool,
        /// Print runtime compatibility report (what runs vs parse-only)
        #[arg(long)]
        compat: bool,
        /// Fail when the effective profile uses parse-only or unsupported capabilities
        #[arg(long)]
        compat_strict: bool,
        /// How partial runtime capabilities affect diagnostics and the exit code
        #[arg(long, value_enum, default_value_t = CompatPartialPolicy::Ignore)]
        compat_partial: CompatPartialPolicy,
    },
    /// Print the redacted effective runtime configuration as JSON
    Effective {
        #[arg(short = 'f', long = "file")]
        file: PathBuf,
        /// Listen address (default 127.0.0.1)
        #[arg(long, default_value = "127.0.0.1")]
        listen: String,
        /// Mixed port override
        #[arg(long)]
        mixed_port: Option<u16>,
        /// HTTP proxy port override
        #[arg(long)]
        http_port: Option<u16>,
        /// SOCKS5 port override
        #[arg(long)]
        socks_port: Option<u16>,
        /// Control API port override
        #[arg(long)]
        api_port: Option<u16>,
        /// Shared HTTP Basic / SOCKS5 credentials (`USERNAME:PASSWORD`)
        #[arg(long, value_name = "USERNAME:PASSWORD")]
        proxy_auth: Option<ProxyAuth>,
        #[command(flatten)]
        limits: RuntimeLimitArgs,
        /// Select group member: `--select PROXY=HK` (repeatable)
        #[arg(long = "select", value_name = "GROUP=MEMBER")]
        selects: Vec<String>,
    },
    /// Run the headless proxy runtime using a profile
    Run {
        #[arg(short = 'f', long = "file")]
        file: PathBuf,
        /// Listen address (default 127.0.0.1)
        #[arg(long, default_value = "127.0.0.1")]
        listen: String,
        /// Mixed port override (default: conf mixed-port / 6152)
        #[arg(long)]
        mixed_port: Option<u16>,
        /// HTTP proxy port override (also reads conf `port` / `http-port`)
        #[arg(long)]
        http_port: Option<u16>,
        /// SOCKS5 port override (also reads conf `socks-port`)
        #[arg(long)]
        socks_port: Option<u16>,
        /// Control API port (disabled unless CLI or profile enables it)
        #[arg(long)]
        api_port: Option<u16>,
        /// Shared HTTP Basic / SOCKS5 credentials (`USERNAME:PASSWORD`)
        #[arg(long, value_name = "USERNAME:PASSWORD")]
        proxy_auth: Option<ProxyAuth>,
        #[command(flatten)]
        limits: RuntimeLimitArgs,
        /// Select group member at start: `--select PROXY=HK` (repeatable)
        #[arg(long = "select", value_name = "GROUP=MEMBER")]
        selects: Vec<String>,
    },
    /// List proxy groups from a profile
    Group {
        #[command(subcommand)]
        command: GroupCmd,
    },
    /// Fetch live/recent connections from a running spike API
    Connections {
        /// API base URL (default http://127.0.0.1:6153)
        #[arg(long, default_value = "http://127.0.0.1:6153")]
        url: String,
    },
}

#[derive(Args, Clone, Copy, Debug)]
struct RuntimeLimitArgs {
    /// Maximum concurrent data connections
    #[arg(long, value_name = "COUNT", default_value_t = DEFAULT_MAX_CONNECTIONS)]
    max_connections: usize,
    /// Maximum concurrent control API connections
    #[arg(
        long,
        value_name = "COUNT",
        default_value_t = DEFAULT_MAX_CONTROL_CONNECTIONS
    )]
    max_control_connections: usize,
    /// Close a TCP data connection after this many idle seconds
    #[arg(
        long,
        value_name = "SECONDS",
        default_value_t = DEFAULT_TCP_IDLE_TIMEOUT.as_secs()
    )]
    tcp_idle_timeout: u64,
    /// Close an idle SOCKS5 UDP outbound session after this many seconds
    #[arg(
        long,
        value_name = "SECONDS",
        default_value_t = DEFAULT_UDP_SESSION_IDLE_TIMEOUT.as_secs()
    )]
    udp_session_idle_timeout: u64,
    /// Wait this many seconds for active data connections during shutdown
    #[arg(
        long,
        value_name = "SECONDS",
        default_value_t = DEFAULT_SHUTDOWN_DEADLINE.as_secs()
    )]
    shutdown_deadline: u64,
}

impl RuntimeLimitArgs {
    fn into_limits(self) -> Result<RuntimeLimits> {
        let limits = RuntimeLimits {
            max_connections: self.max_connections,
            max_control_connections: self.max_control_connections,
            tcp_idle_timeout: Duration::from_secs(self.tcp_idle_timeout),
            udp_session_idle_timeout: Duration::from_secs(self.udp_session_idle_timeout),
            shutdown_deadline: Duration::from_secs(self.shutdown_deadline),
        };
        limits.validate()?;
        Ok(limits)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum CompatPartialPolicy {
    Ignore,
    Warn,
    Error,
}

#[derive(Clone, Copy, Debug)]
enum CompatDiagnosticSeverity {
    Warning,
    Error,
}

#[derive(Default)]
struct CompatDiagnosticCounts {
    warning_count: usize,
    error_count: usize,
}

#[derive(Subcommand, Debug)]
enum GroupCmd {
    /// List groups and members (loads policy-path)
    List {
        #[arg(short = 'f', long = "file")]
        file: PathBuf,
        /// Force re-fetch remote policy-path
        #[arg(long)]
        refresh: bool,
    },
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<ExitCode> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Parse {
            file,
            no_includes,
            keep_comments,
        } => {
            let opts = ParseOptions {
                expand_includes: !no_includes,
                keep_comments,
                ..Default::default()
            };
            let profile =
                parse_file(&file, &opts).with_context(|| format!("parse {}", file.display()))?;
            println!("{}", serde_json::to_string_pretty(&profile)?);
            Ok(ExitCode::SUCCESS)
        }
        Commands::Check {
            file,
            no_includes,
            require_final,
            strict,
            strict_general,
            strict_general_values,
            no_general_check,
            no_proxy_schema,
            strict_proxy_types,
            soft_proxy_schema,
            dump,
            compat,
            compat_strict,
            compat_partial,
        } => {
            let opts = ParseOptions {
                expand_includes: !no_includes,
                ..Default::default()
            };
            let profile = match parse_file(&file, &opts) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("{}: parse error: {e}", file.display());
                    return Ok(ExitCode::from(1));
                }
            };

            let vopts = ValidateOptions {
                strict_unknown_sections: strict,
                require_final,
                check_general_keys: !no_general_check,
                strict_general_keys: strict_general,
                strict_general_values,
                check_proxy_schema: !no_proxy_schema,
                strict_proxy_types,
                strict_proxy_schema: !soft_proxy_schema,
                ..Default::default()
            };
            let report = validate(&profile, &vopts);

            for d in &report.diagnostics {
                let loc = match (d.file.as_ref(), d.line) {
                    (Some(f), Some(l)) => format!("{}:{l}: ", f.display()),
                    (None, Some(l)) => format!("{l}: "),
                    (Some(f), None) => format!("{}: ", f.display()),
                    (None, None) => String::new(),
                };
                let tag = match d.severity {
                    Severity::Error => "error",
                    Severity::Warning => "warning",
                    Severity::Info => "info",
                };
                eprintln!("{loc}{tag}: {}", d.message);
            }

            let compat_report =
                (compat || compat_strict || compat_partial != CompatPartialPolicy::Ignore)
                    .then(|| spike_core::runtime::compat_report(&profile, &file));
            let compat_counts = compat_report
                .as_ref()
                .map(|report| emit_compat_diagnostics(report, compat_strict, compat_partial))
                .unwrap_or_default();

            if compat && let Some(report) = &compat_report {
                println!("{}", serde_json::to_string_pretty(report)?);
            }

            let error_count = report.error_count + compat_counts.error_count;
            let warning_count = report.warning_count + compat_counts.warning_count;

            if error_count == 0 {
                eprintln!("{}: OK ({} warning(s))", file.display(), warning_count);
                if dump {
                    println!("{}", serde_json::to_string_pretty(&profile)?);
                }
                Ok(ExitCode::SUCCESS)
            } else {
                eprintln!(
                    "{}: FAILED ({} error(s), {} warning(s))",
                    file.display(),
                    error_count,
                    warning_count
                );
                if dump {
                    println!("{}", serde_json::to_string_pretty(&profile)?);
                }
                Ok(ExitCode::from(1))
            }
        }
        Commands::Effective {
            file,
            listen,
            mixed_port,
            http_port,
            socks_port,
            api_port,
            proxy_auth,
            limits,
            selects,
        } => {
            let profile = parse_file(
                &file,
                &ParseOptions {
                    expand_includes: true,
                    ..Default::default()
                },
            )
            .with_context(|| format!("parse {}", file.display()))?;
            let config = effective_config(
                &profile,
                &file,
                &EffectiveConfigOptions {
                    listen,
                    mixed_port,
                    http_port,
                    socks_port,
                    api_port,
                    proxy_auth,
                    limits: limits.into_limits()?,
                    selects: parse_selects(selects)?,
                },
            )?;
            println!("{}", serde_json::to_string_pretty(&config)?);
            Ok(ExitCode::SUCCESS)
        }
        Commands::Run {
            file,
            listen,
            mixed_port,
            http_port,
            socks_port,
            api_port,
            proxy_auth,
            limits,
            selects,
        } => {
            // Tracing is initialised inside runtime after reading [General] loglevel.
            let parsed_selects = parse_selects(selects)?;

            let rt = tokio::runtime::Runtime::new()?;
            rt.block_on(runtime_run(RunOptions {
                profile: file,
                listen,
                mixed_port,
                http_port,
                socks_port,
                api_port,
                proxy_auth,
                limits: limits.into_limits()?,
                selects: parsed_selects,
            }))?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Connections { url } => {
            let endpoint = if url.contains("/connections") {
                url
            } else {
                format!("{}/connections", url.trim_end_matches('/'))
            };
            let body = reqwest::blocking::get(&endpoint)
                .with_context(|| format!("GET {endpoint}"))?
                .error_for_status()?
                .text()?;
            // pretty-print if JSON
            match serde_json::from_str::<serde_json::Value>(&body) {
                Ok(v) => println!("{}", serde_json::to_string_pretty(&v)?),
                Err(_) => println!("{body}"),
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Group {
            command: GroupCmd::List { file, refresh },
        } => {
            let profile = parse_file(
                &file,
                &ParseOptions {
                    expand_includes: true,
                    ..Default::default()
                },
            )?;
            let base_dir = file
                .parent()
                .map(|p| p.to_path_buf())
                .unwrap_or_else(|| PathBuf::from("."));
            let mut table = spike_core::runtime::PolicyTable::from_profile(&profile)?;
            let rt = tokio::runtime::Runtime::new()?;
            let report = rt.block_on(table.load_policy_paths(
                &profile,
                spike_core::runtime::PolicyPathLoadOptions {
                    base_dir,
                    force_refresh: refresh,
                    ..Default::default()
                },
            ))?;
            for s in &report.sources {
                eprintln!("info: {s}");
            }
            for e in &report.errors {
                eprintln!("error: {e}");
            }
            // stable order for display
            let mut names: Vec<_> = table.groups.keys().cloned().collect();
            names.sort();
            for name in names {
                let g = &table.groups[&name];
                let path_note = g
                    .policy_path
                    .as_ref()
                    .map(|p| {
                        let display = if p.to_ascii_lowercase().starts_with("http://")
                            || p.to_ascii_lowercase().starts_with("https://")
                        {
                            spike_core::runtime::redact_remote_url(p)
                        } else {
                            p.clone()
                        };
                        format!("  policy-path={display}")
                    })
                    .unwrap_or_default();
                println!(
                    "{name}  type={}  members={} [{}]{}",
                    format!("{:?}", g.kind).to_ascii_lowercase(),
                    g.members.len(),
                    if g.members.len() > 8 {
                        format!(
                            "{}, … (+{} more)",
                            g.members[..8].join(", "),
                            g.members.len() - 8
                        )
                    } else {
                        g.members.join(", ")
                    },
                    path_note
                );
            }
            if table.groups.is_empty() {
                eprintln!("(no proxy groups)");
            }
            eprintln!(
                "leaves={}  policy-path proxies_added={}",
                table.leaves.len(),
                report.proxies_added
            );
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn parse_selects(selects: Vec<String>) -> Result<Vec<(String, String)>> {
    selects
        .into_iter()
        .map(|select| {
            let (group, member) = select
                .split_once('=')
                .with_context(|| format!("--select expects GROUP=MEMBER, got `{select}`"))?;
            Ok((group.trim().to_string(), member.trim().to_string()))
        })
        .collect()
}

fn emit_compat_diagnostics(
    report: &CompatReport,
    strict: bool,
    partial: CompatPartialPolicy,
) -> CompatDiagnosticCounts {
    let mut counts = CompatDiagnosticCounts::default();
    for finding in &report.capabilities {
        let severity = match finding.status {
            CapabilityStatus::ParseOnly | CapabilityStatus::Unsupported if strict => {
                Some(CompatDiagnosticSeverity::Error)
            }
            CapabilityStatus::Partial => match partial {
                CompatPartialPolicy::Ignore => None,
                CompatPartialPolicy::Warn => Some(CompatDiagnosticSeverity::Warning),
                CompatPartialPolicy::Error => Some(CompatDiagnosticSeverity::Error),
            },
            _ => None,
        };
        let Some(severity) = severity else {
            continue;
        };

        match severity {
            CompatDiagnosticSeverity::Warning => counts.warning_count += 1,
            CompatDiagnosticSeverity::Error => counts.error_count += 1,
        }
        print_compat_diagnostic(finding, severity);
    }
    counts
}

fn print_compat_diagnostic(finding: &CapabilityFinding, severity: CompatDiagnosticSeverity) {
    let location = match (&finding.source, finding.line) {
        (Some(source), Some(line)) => format!("{source}:{line}: "),
        (Some(source), None) => format!("{source}: "),
        (None, Some(line)) => format!("{line}: "),
        (None, None) => String::new(),
    };
    let severity = match severity {
        CompatDiagnosticSeverity::Warning => "warning",
        CompatDiagnosticSeverity::Error => "error",
    };
    let category = match finding.category {
        CapabilityCategory::Directive => "directive",
        CapabilityCategory::Section => "section",
        CapabilityCategory::GeneralKey => "General key",
        CapabilityCategory::Rule => "rule",
        CapabilityCategory::Group => "group",
        CapabilityCategory::ProxyType => "proxy type",
    };
    let subject = finding
        .subject
        .as_deref()
        .map(|subject| format!(" ({subject})"))
        .unwrap_or_default();
    eprintln!(
        "{location}compat {severity}: {category} `{}`{subject}: {}",
        finding.name, finding.reason
    );
}
