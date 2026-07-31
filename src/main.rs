//! Spike CLI — phase 0: profile parse & check.

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use spike::profile::{
    parse_file, validate, ParseOptions, Severity, ValidateOptions,
};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser, Debug)]
#[command(
    name = "spike",
    version,
    about = "Cross-platform Surge-compatible proxy engine (phase 0: profile check)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Parse a profile and print the AST as JSON
    Parse {
        /// Profile path (.conf / .sgmodule / .dconf)
        #[arg(short = 'f', long = "file")]
        file: PathBuf,
        /// Do not expand local #!include
        #[arg(long)]
        no_includes: bool,
        /// Keep full-line comments in the AST
        #[arg(long)]
        keep_comments: bool,
    },
    /// Parse and validate a profile (syntax + structural checks)
    Check {
        /// Profile path
        #[arg(short = 'f', long = "file")]
        file: PathBuf,
        /// Do not expand local #!include
        #[arg(long)]
        no_includes: bool,
        /// Treat missing FINAL as error
        #[arg(long)]
        require_final: bool,
        /// Treat unknown sections as errors
        #[arg(long)]
        strict: bool,
        /// Treat unknown [General] keys as errors
        #[arg(long)]
        strict_general: bool,
        /// Treat invalid [General] values as errors
        #[arg(long)]
        strict_general_values: bool,
        /// Skip [General] key whitelist checks
        #[arg(long)]
        no_general_check: bool,
        /// Skip [Proxy] protocol schema checks
        #[arg(long)]
        no_proxy_schema: bool,
        /// Treat unknown proxy types as errors
        #[arg(long)]
        strict_proxy_types: bool,
        /// Treat proxy schema issues as warnings (default: errors for required/params)
        #[arg(long)]
        soft_proxy_schema: bool,
        /// Print AST JSON after a successful check
        #[arg(long)]
        dump: bool,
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
            let profile = parse_file(&file, &opts)
                .with_context(|| format!("parse {}", file.display()))?;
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

            if report.ok() {
                eprintln!(
                    "{}: OK ({} warning(s))",
                    file.display(),
                    report.warning_count
                );
                if dump {
                    println!("{}", serde_json::to_string_pretty(&profile)?);
                }
                Ok(ExitCode::SUCCESS)
            } else {
                eprintln!(
                    "{}: FAILED ({} error(s), {} warning(s))",
                    file.display(),
                    report.error_count,
                    report.warning_count
                );
                if dump {
                    // still allow inspecting AST
                    println!("{}", serde_json::to_string_pretty(&profile)?);
                }
                Ok(ExitCode::from(1))
            }
        }
    }
}

