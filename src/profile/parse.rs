//! Surge profile parser.

use crate::profile::ast::{
    Entry, Meta, Profile, Section, SectionKind, classify_section, split_section_header,
};
use crate::profile::comment::{is_full_line_comment, split_requirement, strip_inline_comment};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;

/// Parser options.
#[derive(Debug, Clone)]
pub struct ParseOptions {
    /// Expand `#!include` (local files only in phase 0).
    pub expand_includes: bool,
    /// Base directory for relative includes. Defaults to parent of the main file.
    pub base_dir: Option<PathBuf>,
    /// Preserve full-line comments as entries.
    pub keep_comments: bool,
    /// Maximum include depth to prevent cycles.
    pub max_include_depth: usize,
}

impl Default for ParseOptions {
    fn default() -> Self {
        Self {
            expand_includes: true,
            base_dir: None,
            keep_comments: false,
            max_include_depth: 32,
        }
    }
}

/// Parse error.
#[derive(Debug, Error)]
pub enum ParseError {
    #[error("{file}:{line}: {message}")]
    At {
        file: String,
        line: usize,
        message: String,
    },
    #[error("{0}")]
    Message(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

impl ParseError {
    fn at(file: &Path, line: usize, message: impl Into<String>) -> Self {
        Self::At {
            file: file.display().to_string(),
            line,
            message: message.into(),
        }
    }
}

/// Parse a profile from a UTF-8 string (no includes resolved unless base_dir set).
pub fn parse_str(input: &str, options: &ParseOptions) -> Result<Profile, ParseError> {
    let fake = PathBuf::from("<string>");
    let base = options
        .base_dir
        .clone()
        .unwrap_or_else(|| PathBuf::from("."));
    let mut ctx = Context {
        options: options.clone(),
        base_dir: base,
        expanded: Vec::new(),
        stack: HashSet::new(),
    };
    ctx.parse_document(input, &fake, 0)
}

/// Parse a profile file from disk.
pub fn parse_file(path: impl AsRef<Path>, options: &ParseOptions) -> Result<Profile, ParseError> {
    let path = path.as_ref();
    let text = fs::read_to_string(path)?;
    let base = options
        .base_dir
        .clone()
        .or_else(|| path.parent().map(|p| p.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."));
    let mut opts = options.clone();
    opts.base_dir = Some(base.clone());
    let mut ctx = Context {
        options: opts,
        base_dir: base,
        expanded: Vec::new(),
        stack: HashSet::new(),
    };
    // Seed the cycle-detection stack with the entry file
    if let Ok(canon) = path.canonicalize() {
        ctx.stack.insert(canon);
    }
    let mut profile = ctx.parse_document(&text, path, 0)?;
    profile.path = Some(path.to_path_buf());
    Ok(profile)
}

struct Context {
    options: ParseOptions,
    base_dir: PathBuf,
    expanded: Vec<PathBuf>,
    stack: HashSet<PathBuf>,
}

impl Context {
    fn parse_document(
        &mut self,
        input: &str,
        file: &Path,
        depth: usize,
    ) -> Result<Profile, ParseError> {
        let mut profile = Profile {
            path: None,
            meta: Vec::new(),
            sections: Vec::new(),
            expanded_includes: Vec::new(),
        };

        let mut current: Option<Section> = None;
        let file_owned = file.to_path_buf();

        for (idx, raw_line) in input.lines().enumerate() {
            let line_no = idx + 1;
            let trimmed = raw_line.trim();

            // Empty lines
            if trimmed.is_empty() {
                continue;
            }

            // Full-line comments (# / ; / //) — not #! directives
            if is_full_line_comment(trimmed) {
                if self.options.keep_comments
                    && let Some(sec) = current.as_mut()
                {
                    sec.entries.push(Entry::Comment {
                        text: trimmed.to_string(),
                        line: line_no,
                        file: Some(file_owned.clone()),
                    });
                }
                continue;
            }

            // Section header
            if let Some(header) = parse_section_header(trimmed) {
                if let Some(sec) = current.take() {
                    profile.sections.push(sec);
                }
                let (name, arg) = split_section_header(&header);
                let kind = classify_section(&name);
                current = Some(Section {
                    raw_name: header,
                    name,
                    arg,
                    kind,
                    entries: Vec::new(),
                    line: line_no,
                    file: Some(file_owned.clone()),
                });
                continue;
            }

            let (code_part, _) = strip_inline_comment(trimmed);
            let code_part = code_part.trim();
            if code_part.is_empty() {
                continue;
            }

            // Top-level module metadata: #!name= / #!desc= / …
            if current.is_none()
                && let Some(meta) = parse_meta_directive(code_part, line_no, &file_owned)
            {
                profile.meta.push(meta);
                continue;
            }

            // #!include inside a section
            if let Some(paths) = parse_include_directive(code_part) {
                let sec = current.as_mut().ok_or_else(|| {
                    ParseError::at(file, line_no, "#!include outside of any section")
                })?;

                if self.options.expand_includes {
                    self.expand_include(sec, &paths, file, line_no, depth, &file_owned, code_part)?;
                } else {
                    sec.entries.push(Entry::Include {
                        paths,
                        line: line_no,
                        file: Some(file_owned.clone()),
                        raw: code_part.to_string(),
                    });
                }
                continue;
            }

            let (code, requirement) = split_requirement(code_part);
            let code = code.trim();
            if code.is_empty() {
                continue;
            }

            // After splitting requirement, the remainder might be #!include
            if let Some(paths) = parse_include_directive(code) {
                let sec = current.as_mut().ok_or_else(|| {
                    ParseError::at(file, line_no, "#!include outside of any section")
                })?;
                if self.options.expand_includes {
                    self.expand_include(sec, &paths, file, line_no, depth, &file_owned, code_part)?;
                } else {
                    sec.entries.push(Entry::Include {
                        paths,
                        line: line_no,
                        file: Some(file_owned.clone()),
                        raw: code_part.to_string(),
                    });
                }
                continue;
            }

            let sec = current.as_mut().ok_or_else(|| {
                ParseError::at(
                    file,
                    line_no,
                    format!("content outside of any section: {code}"),
                )
            })?;

            let entry =
                entry_for_section(sec.kind, code, requirement, line_no, &file_owned, code_part)?;
            sec.entries.push(entry);
        }

        if let Some(sec) = current.take() {
            profile.sections.push(sec);
        }

        profile.expanded_includes = self.expanded.clone();
        Ok(profile)
    }

    #[allow(clippy::too_many_arguments)]
    fn expand_include(
        &mut self,
        section: &mut Section,
        paths: &[String],
        parent_file: &Path,
        line_no: usize,
        depth: usize,
        file_owned: &Path,
        raw: &str,
    ) -> Result<(), ParseError> {
        if depth >= self.options.max_include_depth {
            return Err(ParseError::at(
                parent_file,
                line_no,
                format!(
                    "include depth exceeded (max {})",
                    self.options.max_include_depth
                ),
            ));
        }

        for path_str in paths {
            // Remote includes: record but do not fetch in phase 0
            if looks_like_url(path_str) {
                section.entries.push(Entry::Include {
                    paths: vec![path_str.clone()],
                    line: line_no,
                    file: Some(file_owned.to_path_buf()),
                    raw: raw.to_string(),
                });
                continue;
            }

            let resolved = resolve_include_path(&self.base_dir, parent_file, path_str);
            let canonical = resolved.canonicalize().unwrap_or_else(|_| resolved.clone());

            // Confine includes to the base directory tree
            let base_canonical = self
                .base_dir
                .canonicalize()
                .unwrap_or_else(|_| self.base_dir.clone());
            if !canonical.starts_with(&base_canonical) {
                return Err(ParseError::at(
                    parent_file,
                    line_no,
                    format!(
                        "include escapes base directory: {}",
                        resolved.display()
                    ),
                ));
            }

            if self.stack.contains(&canonical) {
                return Err(ParseError::at(
                    parent_file,
                    line_no,
                    format!("cyclic include: {}", resolved.display()),
                ));
            }

            if !resolved.exists() {
                return Err(ParseError::at(
                    parent_file,
                    line_no,
                    format!(
                        "include not found: {} (resolved {})",
                        path_str,
                        resolved.display()
                    ),
                ));
            }

            let text = fs::read_to_string(&resolved)?;
            self.stack.insert(canonical.clone());
            self.expanded.push(resolved.clone());

            let included = self.parse_document(&text, &resolved, depth + 1)?;
            self.stack.remove(&canonical);

            // Merge matching sections' entries into the current section.
            // Per Surge docs: included file contains section declaration(s).
            let mut matched = false;
            for inc_sec in included.sections {
                if inc_sec.name.eq_ignore_ascii_case(&section.name) && inc_sec.arg == section.arg {
                    section.entries.extend(inc_sec.entries);
                    matched = true;
                }
            }
            // Module meta from includes is ignored for section merge.
            if !matched {
                // If the file had no matching section, still OK if it was empty;
                // warn by inserting a comment-like include marker.
                section.entries.push(Entry::Include {
                    paths: vec![path_str.clone()],
                    line: line_no,
                    file: Some(file_owned.to_path_buf()),
                    raw: format!(
                        "#!include {}  # warning: no matching [{}] section in included file",
                        path_str, section.name
                    ),
                });
            }

            // Also keep top-level meta from modules if any
            let _ = included.meta;
        }
        Ok(())
    }
}

fn looks_like_url(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower.starts_with("http://") || lower.starts_with("https://")
}

fn resolve_include_path(base_dir: &Path, parent_file: &Path, path_str: &str) -> PathBuf {
    let p = Path::new(path_str);
    if p.is_absolute() {
        // Confine absolute paths to base_dir
        return base_dir.join(p.strip_prefix("/").unwrap_or(p));
    }
    // Prefer relative to parent file's directory
    let candidate = if let Some(parent) = parent_file.parent() {
        if parent.as_os_str().is_empty() || parent_file == Path::new("<string>") {
            base_dir.join(p)
        } else {
            parent.join(p)
        }
    } else {
        base_dir.join(p)
    };
    candidate
}

fn parse_section_header(trimmed: &str) -> Option<String> {
    if !trimmed.starts_with('[') {
        return None;
    }
    // Allow trailing inline comment already stripped by caller? We get raw trimmed.
    let (code, _) = strip_inline_comment(trimmed);
    let code = code.trim();
    if !code.starts_with('[') {
        return None;
    }
    let end = code.find(']')?;
    // Nothing (except whitespace) after ]
    let rest = code[end + 1..].trim();
    if !rest.is_empty() {
        // e.g. [Rule] something — not a pure header; treat as not a header
        // Actually Surge might not allow this. Reject as header.
        return None;
    }
    let inner = code[1..end].trim();
    if inner.is_empty() {
        return None;
    }
    Some(inner.to_string())
}

fn parse_include_directive(code: &str) -> Option<Vec<String>> {
    let trimmed = code.trim();
    let lower = trimmed.to_ascii_lowercase();
    if !lower.starts_with("#!include") {
        return None;
    }
    let rest = trimmed["#!include".len()..].trim();
    // rest may start with optional whitespace already trimmed
    if rest.is_empty() {
        return Some(Vec::new());
    }
    let paths = rest
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    Some(paths)
}

fn parse_meta_directive(trimmed: &str, line: usize, file: &Path) -> Option<Meta> {
    // #!name=...  #!desc=...  #!system=...  #!arguments=...  #!requirement=...
    let body = trimmed.trim_start_matches("#!");
    let (key, value) = body.split_once('=')?;
    let key = key.trim();
    // Don't treat #!include / #!REQUIREMENT as meta
    if key.eq_ignore_ascii_case("include") || key.eq_ignore_ascii_case("REQUIREMENT") {
        return None;
    }
    if key.eq_ignore_ascii_case("MACOS-ONLY")
        || key.eq_ignore_ascii_case("IOS-ONLY")
        || key.eq_ignore_ascii_case("TVOS-ONLY")
    {
        return None;
    }
    Some(Meta {
        key: key.to_string(),
        value: value.trim().to_string(),
        line,
        file: Some(file.to_path_buf()),
    })
}

fn entry_for_section(
    kind: SectionKind,
    code: &str,
    requirement: Option<String>,
    line: usize,
    file: &Path,
    raw: &str,
) -> Result<Entry, ParseError> {
    let file = Some(file.to_path_buf());
    let raw = raw.to_string();

    // Prefer key = value / name = body when present
    if let Some((left, right)) = split_kv(code) {
        return Ok(match kind {
            SectionKind::KeyValue => Entry::KeyValue {
                key: left,
                value: right,
                requirement,
                line,
                file,
                raw,
            },
            SectionKind::Named | SectionKind::Unknown => Entry::Named {
                name: left,
                body: right,
                requirement,
                line,
                file,
                raw,
            },
            SectionKind::Ordered => {
                // Ordered sections usually don't use kv, but RULE-SET inline etc. may.
                // Keep as list line to preserve exact rule text.
                Entry::List {
                    value: code.to_string(),
                    requirement,
                    line,
                    file,
                    raw,
                }
            }
        });
    }

    // No '=' form
    match kind {
        SectionKind::Ordered | SectionKind::Unknown => Ok(Entry::List {
            value: code.to_string(),
            requirement,
            line,
            file,
            raw,
        }),
        SectionKind::KeyValue | SectionKind::Named => Ok(Entry::List {
            // tolerate bare lines
            value: code.to_string(),
            requirement,
            line,
            file,
            raw,
        }),
    }
}

/// Split on the first `=` that is used as key/value separator.
/// Surge uses `key = value` with optional spaces around `=`.
fn split_kv(code: &str) -> Option<(String, String)> {
    let eq = code.find('=')?;
    let key = code[..eq].trim();
    let value = code[eq + 1..].trim();
    if key.is_empty() {
        return None;
    }
    // Avoid treating `==` comparison-only lines as kv — still ok for config
    Some((key.to_string(), value.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_quick_start() {
        let input = r#"
[General]
dns-server = system, 1.1.1.1, 8.8.8.8

[Proxy]
ProxyA = https, proxy.example.com, 443, username, password

[Proxy Group]
Proxy = select, ProxyA, DIRECT

[Rule]
DOMAIN-SUFFIX,example.com,Proxy
GEOIP,CN,DIRECT
FINAL,Proxy
"#;
        let profile = parse_str(input, &ParseOptions::default()).unwrap();
        assert_eq!(profile.sections.len(), 4);
        assert!(profile.first_section("Proxy").is_some());
        assert_eq!(profile.proxy_names().len(), 1);
        assert!(profile.group_names().contains_key("Proxy"));
    }

    #[test]
    fn section_case_insensitive() {
        let input = "[general]\ndns-server = 1.1.1.1\n[rule]\nFINAL,DIRECT\n";
        let profile = parse_str(input, &ParseOptions::default()).unwrap();
        assert_eq!(profile.sections[0].name, "General");
        assert_eq!(profile.sections[1].name, "Rule");
    }

    #[test]
    fn wireguard_section_arg() {
        let input = r#"
[WireGuard office-wg]
private-key = abc
self-ip = 10.20.0.2
"#;
        let profile = parse_str(input, &ParseOptions::default()).unwrap();
        let s = &profile.sections[0];
        assert_eq!(s.name, "WireGuard");
        assert_eq!(s.arg.as_deref(), Some("office-wg"));
        assert!(matches!(s.entries[0], Entry::KeyValue { .. }));
    }
}
