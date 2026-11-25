use super::{Cli, DirectoryArgs};
use anyhow::Result;
use clap::{CommandFactory, Parser, error::ErrorKind};
use rustyline::completion::{Completer, Pair};
use rustyline::error::ReadlineError;
use rustyline::highlight::Highlighter;
use rustyline::hint::Hinter;
use rustyline::history::MemHistory;
use rustyline::validate::Validator;
use rustyline::{Config, Context, Editor, Helper};
use std::process::ExitCode;

pub(super) fn run_interactive(
    directories: DirectoryArgs,
    mut dispatch: impl FnMut(Cli) -> Result<ExitCode>,
) -> Result<ExitCode> {
    let mut editor = Editor::<CommandCompletion, MemHistory>::with_history(
        Config::default(),
        MemHistory::new(),
    )?;
    editor.set_helper(Some(CommandCompletion));
    loop {
        let line = match editor.readline("spike> ") {
            Ok(line) => line,
            Err(ReadlineError::Interrupted) => continue,
            Err(ReadlineError::Eof) => break,
            Err(error) => return Err(error.into()),
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if matches!(trimmed, "exit" | "quit") {
            break;
        }
        let Some(words) = shlex::split(trimmed) else {
            eprintln!("error: unmatched quote in command");
            continue;
        };
        if words.iter().any(|word| word == "--password-stdin") {
            eprintln!("error: --password-stdin is not available in interactive mode");
            continue;
        }
        if !contains_secret(&words) {
            editor.add_history_entry(trimmed)?;
        }
        let mut arguments = Vec::with_capacity(words.len() + 1);
        arguments.push("spike".to_owned());
        arguments.extend(words);
        let mut cli = match Cli::try_parse_from(arguments) {
            Ok(cli) => cli,
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
                ) =>
            {
                print!("{error}");
                continue;
            }
            Err(error) => {
                eprint!("{error}");
                continue;
            }
        };
        if cli.directories.cache_dir.is_none() {
            cli.directories.cache_dir = directories.cache_dir.clone();
        }
        if cli.directories.state_dir.is_none() {
            cli.directories.state_dir = directories.state_dir.clone();
        }
        if cli.directories.runtime_dir.is_none() {
            cli.directories.runtime_dir = directories.runtime_dir.clone();
        }
        if let Err(error) = dispatch(cli) {
            eprintln!("error: {error:#}");
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn contains_secret(words: &[String]) -> bool {
    words.iter().any(|word| {
        let flag = word.split_once('=').map_or(word.as_str(), |(flag, _)| flag);
        matches!(
            flag,
            "--bearer" | "--basic" | "--password-stdin" | "--api-token" | "--proxy-auth"
        )
    })
}

struct CommandCompletion;

impl Completer for CommandCompletion {
    type Candidate = Pair;

    fn complete(
        &self,
        line: &str,
        pos: usize,
        _context: &Context<'_>,
    ) -> rustyline::Result<(usize, Vec<Pair>)> {
        let before = &line[..pos];
        let start = before
            .char_indices()
            .rev()
            .find(|(_, ch)| ch.is_whitespace())
            .map_or(0, |(index, ch)| index + ch.len_utf8());
        let prefix = &before[start..];
        let Some(words) = shlex::split(&before[..start]) else {
            return Ok((start, Vec::new()));
        };
        let mut command = Cli::command();
        for word in words {
            let Some(next) = command
                .get_subcommands()
                .find(|subcommand| subcommand.get_name() == word)
                .cloned()
            else {
                return Ok((start, Vec::new()));
            };
            command = next;
        }
        let mut candidates = command
            .get_subcommands()
            .map(|subcommand| subcommand.get_name())
            .filter(|name| name.starts_with(prefix))
            .map(|name| Pair {
                display: name.to_owned(),
                replacement: name.to_owned(),
            })
            .collect::<Vec<_>>();
        if start == 0 {
            candidates.extend(
                ["exit", "quit"]
                    .into_iter()
                    .filter(|name| name.starts_with(prefix))
                    .map(|name| Pair {
                        display: name.into(),
                        replacement: name.into(),
                    }),
            );
        }
        Ok((start, candidates))
    }
}

impl Hinter for CommandCompletion {
    type Hint = String;
}

impl Highlighter for CommandCompletion {}
impl Validator for CommandCompletion {}
impl Helper for CommandCompletion {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn completes_top_level_and_nested_commands() {
        let history = MemHistory::new();
        let context = Context::new(&history);
        let completer = CommandCompletion;
        let (start, candidates) = completer.complete("dev", 3, &context).unwrap();
        assert_eq!(start, 0);
        assert!(
            candidates
                .iter()
                .any(|candidate| candidate.replacement == "device")
        );

        let (start, candidates) = completer.complete("device l", 8, &context).unwrap();
        assert_eq!(start, 7);
        assert!(
            candidates
                .iter()
                .any(|candidate| candidate.replacement == "list")
        );
    }

    #[test]
    fn credential_flags_do_not_enter_history() {
        assert!(contains_secret(&[
            "status".into(),
            "--bearer=secret".into()
        ]));
        assert!(contains_secret(&[
            "run".into(),
            "--api-token".into(),
            "secret".into()
        ]));
        assert!(!contains_secret(&["status".into(), "--raw".into()]));
    }
}
