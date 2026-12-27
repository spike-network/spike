//! Surge profile parser.

use crate::profile::Diagnostic;
use crate::profile::ast::{
    Entry, IncludeRequirement, Meta, Profile, Section, SectionKind, classify_section,
    split_section_header,
};
use crate::profile::comment::{
    is_full_line_comment, requirement_excludes_current_platform, split_requirement,
    strip_inline_comment,
};
use spike_control_types::error::{ErrorCode, UserError, codes};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use thiserror::Error;

pub const MAX_PROFILE_DOCUMENT_BYTES: usize = 8 * 1024 * 1024;
pub(in crate::profile) const MAX_PROFILE_EXPANDED_BYTES: usize = 32 * 1024 * 1024;

/// Parser options.
#[derive(Debug, Clone)]
pub struct ParseOptions {
    /// Expand local `#!include` files and any remote documents supplied by the runtime loader.
    pub expand_includes: bool,
    /// Base directory for relative includes. Defaults to parent of the main file.
    pub base_dir: Option<PathBuf>,
    /// Preserve full-line comments as entries.
    pub keep_comments: bool,
    /// Maximum include depth to prevent cycles.
    pub max_include_depth: usize,
    /// Skip lines and includes whose platform-only marker excludes the running
    /// platform, as the runtime does. Editors keep the default and see every line.
    pub current_platform_only: bool,
    /// Read a root document written as a YAML configuration (`proxies`,
    /// `proxy-groups`, `rules`, ...) as the profile it converts to. Runtime
    /// loaders opt in. Editors keep the default, which rejects such a document
    /// as before, because the converted profile cannot be written back to it.
    pub yaml_config: bool,
}

#[derive(Debug, Clone)]
#[doc(hidden)]
pub struct RemoteIncludeDocument {
    pub source: PathBuf,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum IncludeIdentity {
    Local(PathBuf),
    Remote(String),
}

impl Default for ParseOptions {
    fn default() -> Self {
        Self {
            expand_includes: true,
            base_dir: None,
            keep_comments: false,
            max_include_depth: 32,
            current_platform_only: false,
            yaml_config: false,
        }
    }
}

impl ParseOptions {
    /// Parse one physical document without expanding `#!include` directives.
    pub fn physical() -> Self {
        Self {
            expand_includes: false,
            ..Default::default()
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
    /// A user-caused failure with a stable code; `error` carries `line`.
    /// `detail` is English-only context, such as an include path, that is
    /// kept out of the code's arguments.
    #[error("{file}:{line}: {error}{}", detail_suffix(.detail.as_deref()))]
    Coded {
        file: String,
        line: usize,
        error: UserError,
        detail: Option<String>,
    },
    #[error("{0}")]
    Message(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

fn detail_suffix(detail: Option<&str>) -> String {
    detail
        .map(|detail| format!(": {detail}"))
        .unwrap_or_default()
}

impl ParseError {
    fn at(file: &Path, line: usize, message: impl Into<String>) -> Self {
        Self::At {
            file: file.display().to_string(),
            line,
            message: message.into(),
        }
    }

    /// The same error at the line `map` gives for its line.
    fn with_line(self, map: impl Fn(usize) -> usize) -> Self {
        match self {
            Self::At {
                file,
                line,
                message,
            } => Self::At {
                file,
                line: map(line),
                message,
            },
            Self::Coded {
                file,
                line,
                error,
                detail,
            } => Self::Coded {
                file,
                line: map(line),
                error: error.arg("line", map(line)),
                detail,
            },
            other => other,
        }
    }

    fn coded(file: &Path, line: usize, code: &'static ErrorCode) -> Self {
        Self::coded_with(file, line, UserError::new(code))
    }

    fn coded_with(file: &Path, line: usize, error: UserError) -> Self {
        Self::Coded {
            file: file.display().to_string(),
            line,
            error: error.arg("line", line),
            detail: None,
        }
    }

    fn coded_detail(
        file: &Path,
        line: usize,
        code: &'static ErrorCode,
        detail: impl Into<String>,
    ) -> Self {
        match Self::coded(file, line, code) {
            Self::Coded {
                file, line, error, ..
            } => Self::Coded {
                file,
                line,
                error,
                detail: Some(detail.into()),
            },
            _ => unreachable!("coded builds a coded error"),
        }
    }

    /// Source line of the failure, when known.
    pub fn line(&self) -> Option<usize> {
        match self {
            Self::At { line, .. } | Self::Coded { line, .. } => Some(*line),
            Self::Message(_) | Self::Io(_) => None,
        }
    }

    /// The stable user error code and arguments, when this failure has one.
    pub fn user_error(&self) -> Option<&UserError> {
        match self {
            Self::Coded { error, .. } => Some(error),
            _ => None,
        }
    }

    /// The same failure attributed to `file`.
    pub fn in_file(self, file: &Path) -> Self {
        let file = file.display().to_string();
        match self {
            Self::At { line, message, .. } => Self::At {
                file,
                line,
                message,
            },
            Self::Coded {
                line,
                error,
                detail,
                ..
            } => Self::Coded {
                file,
                line,
                error,
                detail,
            },
            Self::Message(message) => Self::At {
                file,
                line: 1,
                message,
            },
            Self::Io(error) => Self::At {
                file,
                line: 1,
                message: error.to_string(),
            },
        }
    }
}

/// Parse a single physical profile string without expanding `#!include` directives.
pub fn parse_physical_str(input: &str) -> Result<Profile, ParseError> {
    parse_str(input, &ParseOptions::physical())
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
        include_requirements: Vec::new(),
        stack: HashSet::new(),
        remote_includes: HashMap::new(),
        local_sources: HashMap::new(),
        allow_planned_sources: false,
        resolve_remote_includes: false,
        expanded_bytes: 0,
    };
    ctx.parse_document(input, &fake, 0, None, None, None)
}

/// The profile text a document loads as: a YAML configuration converts to
/// profile syntax, and any other document is returned as written.
pub fn profile_text(input: &str) -> Result<std::borrow::Cow<'_, str>, ParseError> {
    if !crate::profile::clash::is_yaml_config(input) {
        return Ok(std::borrow::Cow::Borrowed(input));
    }
    let converted = crate::profile::clash::convert_config(input).map_err(|error| {
        ParseError::at(
            Path::new("<string>"),
            error.line,
            format!("YAML configuration: {}", error.message),
        )
    })?;
    Ok(std::borrow::Cow::Owned(converted.text))
}

/// Parse a profile file from disk.
pub fn parse_file(path: impl AsRef<Path>, options: &ParseOptions) -> Result<Profile, ParseError> {
    parse_file_with_local_sources(path.as_ref(), options, HashMap::new())
}

/// Expand a candidate from bound local source text without writing it to disk.
/// Unlisted files retain the ordinary parser's path and include restrictions.
pub fn parse_file_with_local_sources(
    path: &Path,
    options: &ParseOptions,
    local_sources: HashMap<PathBuf, String>,
) -> Result<Profile, ParseError> {
    parse_file_from_sources(path, options, local_sources, HashMap::new(), false, false)
}

/// Expand a local candidate against already bound remote documents, without
/// writing files or fetching missing inputs. Unresolved remote includes fail.
pub fn parse_file_with_bound_sources(
    path: &Path,
    options: &ParseOptions,
    local_sources: HashMap<PathBuf, String>,
    remote_includes: HashMap<String, RemoteIncludeDocument>,
) -> Result<Profile, ParseError> {
    parse_file_from_sources(path, options, local_sources, remote_includes, true, false)
}

/// Preview a graph containing planned, not-yet-created local files without writes.
/// The root is absolute; local source keys use canonical paths, or a canonical
/// existing parent plus the new filename. Unlisted missing files still fail.
/// This does not verify publication ownership or any source file identity.
#[doc(hidden)]
pub fn parse_planned_profile(
    path: &Path,
    options: &ParseOptions,
    local_sources: HashMap<PathBuf, String>,
    remote_includes: HashMap<String, RemoteIncludeDocument>,
) -> Result<Profile, ParseError> {
    if !path.is_absolute() {
        return Err(ParseError::at(
            path,
            1,
            "Planned profile root must be absolute",
        ));
    }
    parse_file_from_sources(path, options, local_sources, remote_includes, true, true)
}

fn parse_file_from_sources(
    path: &Path,
    options: &ParseOptions,
    local_sources: HashMap<PathBuf, String>,
    remote_includes: HashMap<String, RemoteIncludeDocument>,
    resolve_remote_includes: bool,
    allow_planned_sources: bool,
) -> Result<Profile, ParseError> {
    let text = read_local_source(path, &local_sources, allow_planned_sources)?;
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
        include_requirements: Vec::new(),
        stack: HashSet::new(),
        remote_includes,
        local_sources,
        allow_planned_sources,
        resolve_remote_includes,
        expanded_bytes: 0,
    };
    // Seed the cycle-detection stack with the entry file
    if let Ok(canon) = local_source_identity(path, allow_planned_sources) {
        ctx.stack.insert(IncludeIdentity::Local(canon));
    }
    let mut profile = ctx.parse_document(&text, path, 0, None, None, None)?;
    profile.path = Some(path.to_path_buf());
    Ok(profile)
}

pub fn parse_file_with_remote_includes(
    path: &Path,
    options: &ParseOptions,
    remote_includes: HashMap<String, RemoteIncludeDocument>,
) -> Result<Profile, ParseError> {
    parse_file_with_bound_sources(path, options, HashMap::new(), remote_includes)
}

struct Context {
    options: ParseOptions,
    base_dir: PathBuf,
    expanded: Vec<PathBuf>,
    include_requirements: Vec<IncludeRequirement>,
    stack: HashSet<IncludeIdentity>,
    remote_includes: HashMap<String, RemoteIncludeDocument>,
    local_sources: HashMap<PathBuf, String>,
    allow_planned_sources: bool,
    resolve_remote_includes: bool,
    expanded_bytes: usize,
}

#[derive(Clone, Copy)]
struct IncludeSite<'a> {
    file: &'a Path,
    line: usize,
    depth: usize,
    raw: &'a str,
    remote_parent: Option<&'a str>,
    requirement_index: Option<usize>,
    conditional_scope: Option<usize>,
}

#[derive(Clone)]
struct IncludeSection {
    name: String,
    arg: Option<String>,
}

impl IncludeSection {
    fn from_section(section: &Section) -> Self {
        Self {
            name: section.name.clone(),
            arg: section.arg.clone(),
        }
    }

    fn matches(&self, section: &Section) -> bool {
        self.name.eq_ignore_ascii_case(&section.name)
            && (self.arg == section.arg
                || (self.arg.as_deref() == Some("*")
                    && matches!(self.name.as_str(), "Ruleset" | "WireGuard" | "Tailscale")
                    && section.arg.as_deref().is_some_and(|name| !name.is_empty())))
    }
}

impl Context {
    /// Parses the profile a YAML configuration converts to, with the lines
    /// and file of the YAML source.
    fn parse_yaml_config(&mut self, input: &str, file: &Path) -> Result<Profile, ParseError> {
        let converted = crate::profile::clash::convert_config(input).map_err(|error| {
            ParseError::at(
                file,
                error.line,
                format!("YAML configuration: {}", error.message),
            )
        })?;
        // The converted text stands in for the source in the size budget.
        self.expanded_bytes -= input.len();
        let source_line = |line: usize| {
            line.checked_sub(1)
                .and_then(|index| converted.lines.get(index))
                .copied()
                .unwrap_or(1)
        };
        let mut profile = self
            .parse_document(&converted.text, file, 0, None, None, None)
            .map_err(|error| error.with_line(source_line))?;
        profile.meta = yaml_metadata(input, file);
        for section in &mut profile.sections {
            section.line = source_line(section.line);
            for entry in &mut section.entries {
                entry.set_line(source_line(entry.line()));
            }
        }
        profile.conversion_notes = converted
            .notes
            .into_iter()
            .map(|note| {
                Diagnostic::warning(
                    note.message,
                    Some(note.line),
                    Some(file.to_path_buf()),
                    Some(note.section),
                )
            })
            .collect();
        Ok(profile)
    }

    fn parse_document(
        &mut self,
        input: &str,
        file: &Path,
        depth: usize,
        remote_parent: Option<&str>,
        include_section: Option<&IncludeSection>,
        conditional_scope: Option<usize>,
    ) -> Result<Profile, ParseError> {
        if input.len() > MAX_PROFILE_DOCUMENT_BYTES {
            return Err(ParseError::coded_with(
                file,
                1,
                UserError::new(&codes::PROFILE_DOCUMENT_TOO_LARGE)
                    .arg("limit", MAX_PROFILE_DOCUMENT_BYTES),
            ));
        }
        self.expanded_bytes = self
            .expanded_bytes
            .checked_add(input.len())
            .ok_or_else(|| ParseError::at(file, 1, "expanded profile size overflow"))?;
        if self.expanded_bytes > MAX_PROFILE_EXPANDED_BYTES {
            return Err(ParseError::coded_with(
                file,
                1,
                UserError::new(&codes::PROFILE_DOCUMENT_TOO_LARGE)
                    .arg("limit", MAX_PROFILE_EXPANDED_BYTES),
            ));
        }
        if depth == 0 && self.options.yaml_config && crate::profile::clash::is_yaml_config(input) {
            return self.parse_yaml_config(input, file);
        }
        let mut profile = Profile {
            path: None,
            meta: Vec::new(),
            sections: Vec::new(),
            expanded_includes: Vec::new(),
            include_requirements: Vec::new(),
            conversion_notes: Vec::new(),
        };

        let mut current: Option<Section> = None;
        let mut imported = Vec::new();
        let mut wildcard_names = HashSet::new();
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
                    finish_section(&mut profile, sec, &mut imported, &mut wildcard_names);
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

            let (code_part, inline_comment) = if current
                .as_ref()
                .is_some_and(|section| section.name.eq_ignore_ascii_case("Panel"))
            {
                crate::profile::panel::strip_panel_comment(trimmed)
            } else {
                strip_inline_comment(trimmed)
            };
            let code_part = code_part.trim();
            if code_part.is_empty() {
                continue;
            }

            // Top-level module / managed metadata: #!name= / #!MANAGED-CONFIG …
            if current.is_none()
                && let Some(meta) = parse_meta_directive(code_part, line_no, &file_owned)
            {
                profile.meta.push(meta);
                continue;
            }

            let (code, requirement) = split_requirement(code_part);
            let code = code.trim();
            if code.is_empty()
                || (self.options.current_platform_only
                    && requirement
                        .as_deref()
                        .is_some_and(requirement_excludes_current_platform))
            {
                continue;
            }

            // Preserve conditional include spelling without evaluating the condition.
            if let Some(paths) = parse_include_directive(code) {
                let sec = current.as_mut().ok_or_else(|| {
                    ParseError::coded(file, line_no, &codes::PROFILE_INCLUDE_OUTSIDE_SECTION)
                })?;
                let requirement_index = if include_section.is_none_or(|target| target.matches(sec))
                    && let Some(requirement) = requirement
                {
                    let index = self.include_requirements.len();
                    self.include_requirements.push(IncludeRequirement {
                        requirement,
                        line: line_no,
                        file: file_owned.clone(),
                        section: sec.name.clone(),
                        section_arg: sec.arg.clone(),
                        parent: conditional_scope,
                        entries: Vec::new(),
                    });
                    Some(index)
                } else {
                    None
                };
                if self.options.expand_includes
                    && include_section.is_none_or(|target| target.matches(sec))
                {
                    if self.options.keep_comments
                        && let Some(comment) = inline_comment
                    {
                        sec.entries.push(Entry::Comment {
                            text: comment.to_string(),
                            line: line_no,
                            file: Some(file_owned.clone()),
                        });
                    }
                    self.expand_include(
                        sec,
                        &mut imported,
                        &paths,
                        IncludeSite {
                            file,
                            line: line_no,
                            depth,
                            raw: code_part,
                            remote_parent,
                            requirement_index,
                            conditional_scope: requirement_index.or(conditional_scope),
                        },
                    )?;
                } else {
                    sec.entries.push(Entry::Include {
                        module: None,
                        paths,
                        line: line_no,
                        file: Some(file_owned.clone()),
                        raw: code_part.to_string(),
                    });
                }
                continue;
            }

            let sec = current.as_mut().ok_or_else(|| {
                ParseError::coded(file, line_no, &codes::PROFILE_CONTENT_OUTSIDE_SECTION)
            })?;

            if sec.is_named_wildcard() {
                return Err(ParseError::at(
                    file,
                    line_no,
                    "wildcard named sections only accept include directives",
                ));
            }

            let entry = entry_for_section(sec, code, requirement, line_no, &file_owned, code_part)?;
            sec.entries.push(entry);
        }

        if let Some(sec) = current.take() {
            finish_section(&mut profile, sec, &mut imported, &mut wildcard_names);
        }
        let mut seen = HashSet::new();
        for section in &profile.sections {
            let identity = section_identity(section);
            if wildcard_names.contains(&identity) && !seen.insert(identity) {
                return Err(ParseError::at(
                    section.file.as_deref().unwrap_or(file),
                    section.line,
                    format!("duplicate wildcard-imported section [{}]", section.raw_name),
                ));
            }
        }

        // Entries are pushed one at a time; drop the growth slack, which is
        // large for profiles with many inline rules.
        for section in &mut profile.sections {
            section.entries.shrink_to_fit();
        }
        profile.sections.shrink_to_fit();
        profile.expanded_includes = self.expanded.clone();
        profile.include_requirements = self.include_requirements.clone();
        Ok(profile)
    }

    fn expand_include(
        &mut self,
        section: &mut Section,
        imported: &mut Vec<Section>,
        paths: &[String],
        site: IncludeSite<'_>,
    ) -> Result<(), ParseError> {
        if site.depth >= self.options.max_include_depth {
            return Err(ParseError::coded_with(
                site.file,
                site.line,
                UserError::new(&codes::PROFILE_INCLUDE_DEPTH_EXCEEDED)
                    .arg("max", self.options.max_include_depth),
            ));
        }

        for path_str in paths {
            let is_remote = looks_like_url(path_str) || site.remote_parent.is_some();
            if is_remote {
                if !self.resolve_remote_includes {
                    record_include(section, path_str, site);
                    continue;
                }
                let url = resolve_remote_include_url(site.remote_parent, path_str).map_err(
                    |message| {
                        ParseError::at(
                            site.file,
                            site.line,
                            format!("invalid remote include: {message}"),
                        )
                    },
                )?;
                let document = self.remote_includes.get(&url).cloned().ok_or_else(|| {
                    ParseError::coded(
                        site.file,
                        site.line,
                        &codes::PROFILE_REMOTE_INCLUDE_UNAVAILABLE,
                    )
                })?;
                let identity = IncludeIdentity::Remote(url.clone());
                if self.stack.contains(&identity) {
                    return Err(ParseError::at(
                        site.file,
                        site.line,
                        format!("cyclic remote include: {}", document.source.display()),
                    ));
                }

                self.stack.insert(identity.clone());
                self.expanded.push(document.source.clone());
                let include_section = IncludeSection::from_section(section);
                let included = self.parse_document(
                    &document.text,
                    &document.source,
                    site.depth + 1,
                    Some(&url),
                    Some(&include_section),
                    site.conditional_scope,
                )?;
                self.stack.remove(&identity);
                merge_matching_section(
                    section,
                    imported,
                    included,
                    path_str,
                    site,
                    Some(&document.source),
                    site.requirement_index
                        .map(|index| &mut self.include_requirements[index]),
                );
                continue;
            }

            let resolved = resolve_include_path(&self.base_dir, site.file, path_str);
            let canonical = local_source_identity(&resolved, self.allow_planned_sources)
                .unwrap_or_else(|_| resolved.clone());

            // Confine includes to the base directory tree
            let base_canonical = self
                .base_dir
                .canonicalize()
                .unwrap_or_else(|_| self.base_dir.clone());
            if !canonical.starts_with(&base_canonical) {
                return Err(ParseError::coded_detail(
                    site.file,
                    site.line,
                    &codes::PROFILE_INCLUDE_ESCAPES_BASE,
                    path_str,
                ));
            }

            let identity = IncludeIdentity::Local(canonical.clone());
            if self.stack.contains(&identity) {
                return Err(ParseError::coded_detail(
                    site.file,
                    site.line,
                    &codes::PROFILE_INCLUDE_CYCLE,
                    path_str,
                ));
            }

            if !resolved.exists()
                && !(self.allow_planned_sources && self.local_sources.contains_key(&canonical))
            {
                return Err(ParseError::coded_detail(
                    site.file,
                    site.line,
                    &codes::PROFILE_INCLUDE_NOT_FOUND,
                    path_str,
                ));
            }

            let text =
                read_local_source(&resolved, &self.local_sources, self.allow_planned_sources)?;
            self.stack.insert(identity.clone());
            self.expanded.push(resolved.clone());

            let include_section = IncludeSection::from_section(section);
            let included = self.parse_document(
                &text,
                &resolved,
                site.depth + 1,
                None,
                Some(&include_section),
                site.conditional_scope,
            )?;
            self.stack.remove(&identity);
            merge_matching_section(
                section,
                imported,
                included,
                path_str,
                site,
                None,
                site.requirement_index
                    .map(|index| &mut self.include_requirements[index]),
            );
        }
        Ok(())
    }
}

fn finish_section(
    profile: &mut Profile,
    section: Section,
    imported: &mut Vec<Section>,
    wildcard_names: &mut HashSet<(String, Option<String>)>,
) {
    if !section.is_named_wildcard() || !section.entries.is_empty() {
        profile.sections.push(section);
    }
    for section in imported.drain(..) {
        if !section.is_named_wildcard() {
            wildcard_names.insert(section_identity(&section));
        }
        profile.sections.push(section);
    }
}

fn section_identity(section: &Section) -> (String, Option<String>) {
    (
        section.name.clone(),
        section.arg.as_ref().map(|name| name.to_ascii_lowercase()),
    )
}

fn local_source_identity(path: &Path, allow_planned: bool) -> std::io::Result<PathBuf> {
    match path.canonicalize() {
        Err(error)
            if allow_planned
                && error.kind() == std::io::ErrorKind::NotFound
                && fs::symlink_metadata(path)
                    .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
        {
            let parent = path.parent().ok_or(error)?;
            let filename = path.file_name().ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Planned source filename is missing",
                )
            })?;
            Ok(parent.canonicalize()?.join(filename))
        }
        result => result,
    }
}

fn read_local_source(
    path: &Path,
    sources: &HashMap<PathBuf, String>,
    allow_planned: bool,
) -> std::io::Result<String> {
    if !sources.is_empty()
        && let Some(source) = sources.get(&local_source_identity(path, allow_planned)?)
    {
        if source.len() > MAX_PROFILE_DOCUMENT_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "profile document exceeds size limit",
            ));
        }
        return Ok(source.clone());
    }
    read_bounded_text(path, MAX_PROFILE_DOCUMENT_BYTES)
}

pub(crate) fn read_bounded_text(path: &Path, max_bytes: usize) -> std::io::Result<String> {
    let mut text = String::with_capacity(max_bytes.min(64 * 1024));
    fs::File::open(path)?
        .take(max_bytes.saturating_add(1) as u64)
        .read_to_string(&mut text)?;
    if text.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("input exceeds {max_bytes} bytes"),
        ));
    }
    Ok(text)
}

fn record_include(section: &mut Section, path: &str, site: IncludeSite<'_>) {
    section.entries.push(Entry::Include {
        module: None,
        paths: vec![path.to_string()],
        line: site.line,
        file: Some(site.file.to_path_buf()),
        raw: site.raw.to_string(),
    });
}

fn merge_matching_section(
    section: &mut Section,
    imported: &mut Vec<Section>,
    included: Profile,
    path: &str,
    site: IncludeSite<'_>,
    remote_source: Option<&Path>,
    mut requirement: Option<&mut IncludeRequirement>,
) {
    let mut matched = false;
    let selector = IncludeSection::from_section(section);
    for included_section in included.sections {
        if !selector.matches(&included_section) {
            continue;
        }
        if included_section.is_named_wildcard() {
            if section.is_named_wildcard() {
                imported.push(included_section);
                matched = true;
            }
            continue;
        }
        if let Some(requirement) = requirement.as_mut() {
            requirement.entries.extend(
                included_section
                    .entries
                    .iter()
                    .filter_map(|entry| entry.file().map(|file| (file.clone(), entry.line()))),
            );
        }
        if section.is_named_wildcard() {
            imported.push(included_section);
        } else {
            section.entries.extend(included_section.entries);
        }
        matched = true;
    }
    if !matched {
        let display = remote_source
            .map(|source| source.display().to_string())
            .unwrap_or_else(|| path.to_string());
        let include = if remote_source.is_some() {
            format!("#!include {display}")
        } else {
            site.raw.to_string()
        };
        section.entries.push(Entry::Include {
            module: None,
            paths: vec![display.clone()],
            line: site.line,
            file: Some(site.file.to_path_buf()),
            raw: format!(
                "{include}  # warning: no matching [{}] section in included document {display}",
                section.name
            ),
        });
    }
}

#[cfg(test)]
mod wildcard_tests;

pub fn resolve_remote_include_url(parent: Option<&str>, path: &str) -> Result<String, String> {
    let url = match parent {
        Some(parent) => url::Url::parse(parent)
            .map_err(|_| "invalid parent URL".to_string())?
            .join(path)
            .map_err(|_| "invalid relative URL".to_string())?,
        None => url::Url::parse(path).map_err(|_| "invalid URL".to_string())?,
    };
    if !matches!(url.scheme(), "http" | "https") {
        return Err("URL scheme must be HTTP or HTTPS".to_string());
    }
    Ok(url.to_string())
}

pub(in crate::profile) fn looks_like_url(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower.starts_with("http://") || lower.starts_with("https://")
}

pub fn resolve_include_path(base_dir: &Path, parent_file: &Path, path_str: &str) -> PathBuf {
    let p = Path::new(path_str);
    if p.has_root() {
        // Confine rooted paths to base_dir; on Windows `/name` has a root but
        // no drive, and a drive path stays outside and fails confinement.
        return base_dir.join(p.strip_prefix("/").unwrap_or(p));
    }
    // Prefer relative to parent file's directory
    if let Some(parent) = parent_file.parent() {
        if parent.as_os_str().is_empty() || parent_file == Path::new("<string>") {
            base_dir.join(p)
        } else {
            parent.join(p)
        }
    } else {
        base_dir.join(p)
    }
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

/// Only an explicit, unindented header in the YAML preamble opts into
/// managed updates. Later comments and block scalar contents are data.
pub(super) fn yaml_managed_headers(source: &str) -> impl Iterator<Item = (usize, &str)> {
    source
        .strip_prefix('\u{feff}')
        .unwrap_or(source)
        .lines()
        .enumerate()
        .take_while(|(_, line)| {
            let line = line.trim();
            line.is_empty()
                || line.starts_with(['#', '%'])
                || line == "---"
                || line.starts_with("--- ")
        })
        .filter_map(|(index, raw)| {
            let line = strip_inline_comment(raw.strip_prefix("#!")?).0;
            let (key, value) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
            key.eq_ignore_ascii_case("MANAGED-CONFIG")
                .then_some((index + 1, value.trim()))
        })
}

fn yaml_metadata(source: &str, file: &Path) -> Vec<Meta> {
    yaml_managed_headers(source)
        .map(|(line, value)| Meta {
            key: "MANAGED-CONFIG".into(),
            value: value.to_string(),
            line,
            file: Some(file.to_path_buf()),
        })
        .collect()
}

/// Read metadata without parsing sections or resolving includes, even if other
/// lines have syntax errors. Uses the same directive lexer as the full parser.
pub fn profile_source_metadata(source: &str) -> Result<Vec<Meta>, String> {
    if source.len() > MAX_PROFILE_DOCUMENT_BYTES {
        return Err(format!(
            "profile document exceeds {MAX_PROFILE_DOCUMENT_BYTES} bytes"
        ));
    }
    if crate::profile::clash::is_yaml_config(source) {
        return Ok(yaml_metadata(source, Path::new("<string>")));
    }
    Ok(source
        .lines()
        .enumerate()
        .filter_map(|(index, raw)| {
            let code = crate::profile::strip_inline_comment(raw.trim()).0.trim();
            code.starts_with("#!")
                .then(|| parse_meta_directive(code, index + 1, Path::new("<string>")))
                .flatten()
        })
        .collect())
}

fn parse_meta_directive(trimmed: &str, line: usize, file: &Path) -> Option<Meta> {
    // #!name=...  #!desc=...  #!system=...  #!arguments=...  #!requirement=...
    let body = trimmed.trim_start_matches("#!");
    // Module metadata uses REQUIREMENT=; line conditions use REQUIREMENT EXPR.
    if body
        .get(.."REQUIREMENT".len())
        .is_some_and(|key| key.eq_ignore_ascii_case("REQUIREMENT"))
        && let Some(rest) = body.get("REQUIREMENT".len()..)
        && rest.starts_with(char::is_whitespace)
        && !rest.trim_start().starts_with('=')
    {
        return None;
    }
    if let Some(rest) = body
        .strip_prefix("MANAGED-CONFIG")
        .or_else(|| body.strip_prefix("managed-config"))
    {
        return Some(Meta {
            key: "MANAGED-CONFIG".into(),
            value: rest.trim().to_string(),
            line,
            file: Some(file.to_path_buf()),
        });
    }
    let (key, value) = body.split_once('=')?;
    let key = key.trim();
    // Include directives are source links rather than module metadata.
    if key.eq_ignore_ascii_case("include") {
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
    section: &Section,
    code: &str,
    requirement: Option<String>,
    line: usize,
    file: &Path,
    raw: &str,
) -> Result<Entry, ParseError> {
    let file = Some(file.to_path_buf());
    let raw = raw.to_string();

    // Prefer key = value / name = body when present
    let assignment = if section.name == "Host" {
        host_mapping_equals(code).and_then(|equals| split_kv_at(code, equals))
    } else {
        split_kv(code)
    };
    if let Some((left, right)) = assignment {
        return Ok(match section.kind {
            SectionKind::KeyValue => Entry::KeyValue {
                module: None,
                key: left,
                value: right,
                requirement,
                line,
                file,
                raw,
            },
            SectionKind::Named | SectionKind::Unknown => Entry::Named {
                module: None,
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
                    module: None,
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
    match section.kind {
        SectionKind::Ordered | SectionKind::Unknown => Ok(Entry::List {
            module: None,
            value: code.to_string(),
            requirement,
            line,
            file,
            raw,
        }),
        SectionKind::KeyValue | SectionKind::Named => Ok(Entry::List {
            module: None,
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
    split_kv_at(code, eq)
}

/// Parse a `[Host]` key such as `RULE-SET:path` or `DOMAIN-SET:https://...`.
pub fn host_set_reference(name: &str) -> Option<(&'static str, &str)> {
    let name = name.trim();
    for set_type in ["RULE-SET", "DOMAIN-SET"] {
        let Some((prefix, reference)) = name.split_once(':') else {
            continue;
        };
        if prefix.eq_ignore_ascii_case(set_type) {
            return Some((set_type, reference.trim()));
        }
    }
    None
}

pub(in crate::profile) fn host_mapping_equals(code: &str) -> Option<usize> {
    // An unquoted resource reference may contain '='. The spaced
    // assignment delimiter separates it from the DNS mapping value.
    if host_set_reference(code).is_some()
        && let Some((equals, _)) = code.char_indices().find(|(index, character)| {
            *character == '='
                && (code[..*index].ends_with(char::is_whitespace)
                    || code[*index + 1..].starts_with(char::is_whitespace))
        })
    {
        return Some(equals);
    }
    code.find('=')
}

fn split_kv_at(code: &str, eq: usize) -> Option<(String, String)> {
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

    /// Writes a profile into the shared temporary directory, where include
    /// tests refer to siblings by file name. The process id separates test
    /// processes and the sequence separates calls; `fs::write` replaces any
    /// file a previous process with the same id left behind.
    fn temp_profile(contents: &str) -> PathBuf {
        static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "spike-remote-include-parser-{}-{}.conf",
            std::process::id(),
            SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        ));
        fs::write(&path, contents).unwrap();
        path
    }

    #[test]
    fn parsed_sections_keep_no_entry_growth_slack() {
        let mut text = String::from("[Rule]\n");
        for index in 0..1_000 {
            text.push_str(&format!("DOMAIN-SUFFIX,mock-{index}.example.test,DIRECT\n"));
        }
        text.push_str("FINAL,DIRECT\n");
        let profile = parse_str(&text, &ParseOptions::default()).unwrap();
        assert_eq!(profile.sections.capacity(), profile.sections.len());
        let rules = profile.sections_named("Rule").next().unwrap();
        assert_eq!(rules.entries.len(), 1_001);
        assert_eq!(rules.entries.capacity(), rules.entries.len());
    }

    #[test]
    fn conditional_includes_parse_paths_and_preserve_physical_annotations() {
        let child = temp_profile("[Rule]\nDOMAIN,child.example.test,REJECT #!MACOS-ONLY\n");
        let name = child.file_name().unwrap().to_str().unwrap();
        for directive in [
            format!("#!include {name} #!MACOS-ONLY"),
            format!("#!include {name} #!IOS-ONLY"),
            format!("#!include {name} #!TVOS-ONLY"),
            format!("#!include {name} #!REQUIREMENT CORE_VERSION<0"),
            format!("#!include {name} //!REQUIREMENT CORE_VERSION<0"),
            format!("#!REQUIREMENT CORE_VERSION<0 #!include {name}"),
            format!("#!REQUIREMENT \"CORE_VERSION<0 AND SYSTEM=='Other'\" #!include {name}"),
        ] {
            let text = format!("[Rule]\n{directive}\nFINAL,DIRECT\n");
            let root = temp_profile(&text);
            let physical = parse_file(&root, &ParseOptions::physical()).unwrap();
            assert!(matches!(
                &physical.sections[0].entries[0],
                Entry::Include { paths, raw, line: 2, .. }
                    if paths == &[name.to_string()] && raw == &directive
            ));
            // Conditions remain unevaluated, including a deliberately false expression.
            let expanded = parse_file(&root, &ParseOptions::default()).unwrap();
            assert_eq!(expanded.expanded_includes, std::slice::from_ref(&child));
            for profile in [&physical, &expanded] {
                assert_eq!(profile.include_requirements.len(), 1);
                let condition = &profile.include_requirements[0];
                assert_eq!(condition.file, root);
                assert_eq!(condition.line, 2);
                assert_eq!(
                    condition.requirement,
                    split_requirement(&directive).1.unwrap()
                );
            }
            assert_eq!(expanded.sections[0].entries.len(), 2);
            assert!(matches!(
                &expanded.sections[0].entries[0],
                Entry::List { value, requirement, file, .. }
                    if value == "DOMAIN,child.example.test,REJECT"
                        && requirement.as_deref() == Some("#!MACOS-ONLY")
                        && file.as_ref() == Some(&child)
            ));
            assert_eq!(fs::read_to_string(&root).unwrap(), text);
            fs::remove_file(root).unwrap();
        }
        fs::remove_file(child).unwrap();
    }

    #[test]
    fn nested_include_conditions_follow_selected_sections_and_directive_occurrences() {
        let leaf = temp_profile("[Rule]\nDOMAIN,leaf.example.test,REJECT\n");
        let leaf_name = leaf.file_name().unwrap().to_str().unwrap();
        let child = temp_profile(&format!(
            "[General]\n#!include missing.conf #!IOS-ONLY\n[Rule]\n#!include {leaf_name},{leaf_name} #!TVOS-ONLY\n"
        ));
        let child_name = child.file_name().unwrap().to_str().unwrap();
        let root = temp_profile(&format!(
            "[Rule]\n#!include {child_name} #!MACOS-ONLY\n#!include {child_name} #!REQUIREMENT CORE_VERSION<0\n"
        ));
        let profile = parse_file(&root, &ParseOptions::default()).unwrap();
        assert_eq!(profile.sections[0].entries.len(), 4);
        assert_eq!(profile.include_requirements.len(), 4);
        assert_eq!(
            profile
                .include_requirements
                .iter()
                .map(|r| r.parent)
                .collect::<Vec<_>>(),
            [None, Some(0), None, Some(2)]
        );
        for scope in &profile.include_requirements {
            assert_eq!(scope.section, "Rule");
            assert_eq!(scope.section_arg, None);
            assert_eq!(scope.entries, [(leaf.clone(), 2), (leaf.clone(), 2)]);
        }
        assert_eq!(
            profile
                .include_requirements
                .iter()
                .map(|r| (r.file.as_path(), r.line, r.requirement.as_str()))
                .collect::<Vec<_>>(),
            [
                (root.as_path(), 2, "#!MACOS-ONLY"),
                (child.as_path(), 4, "#!TVOS-ONLY"),
                (root.as_path(), 3, "#!REQUIREMENT CORE_VERSION<0"),
                (child.as_path(), 4, "#!TVOS-ONLY"),
            ]
        );
        for path in [root, child, leaf] {
            fs::remove_file(path).unwrap();
        }
    }

    #[test]
    fn conditional_remote_includes_use_bound_urls_without_annotation_suffixes() {
        let url = "https://config.example.test/base.conf";
        let text = format!("[Rule]\n#!include {url} #!IOS-ONLY # source note\nFINAL,DIRECT\n");
        let root = temp_profile(&text);
        let options = ParseOptions {
            keep_comments: true,
            ..Default::default()
        };
        let unresolved = parse_file(&root, &options).unwrap();
        assert!(matches!(
            &unresolved.sections[0].entries[1],
            Entry::Include { paths, raw, .. }
                if paths == &[url.to_string()] && raw.ends_with("#!IOS-ONLY")
        ));
        let source = root.with_extension("cached");
        let expanded = parse_file_with_bound_sources(
            &root,
            &options,
            HashMap::new(),
            HashMap::from([(
                url.into(),
                RemoteIncludeDocument {
                    source: source.clone(),
                    text: "[Rule]\nDOMAIN,remote.example.test,REJECT\n".into(),
                },
            )]),
        )
        .unwrap();
        assert_eq!(expanded.expanded_includes, std::slice::from_ref(&source));
        assert!(unresolved.include_requirements[0].entries.is_empty());
        assert_eq!(expanded.include_requirements[0].entries, [(source, 2)]);
        for profile in [&unresolved, &expanded] {
            assert_eq!(profile.include_requirements.len(), 1);
            assert_eq!(profile.include_requirements[0].requirement, "#!IOS-ONLY");
            assert_eq!(profile.include_requirements[0].file, root);
            assert_eq!(profile.include_requirements[0].line, 2);
        }
        assert_eq!(expanded.sections[0].entries.len(), 3);
        assert!(
            matches!(&expanded.sections[0].entries[0], Entry::Comment { text, .. } if text == "# source note")
        );
        assert!(
            matches!(&expanded.sections[0].entries[1], Entry::List { value, .. } if value == "DOMAIN,remote.example.test,REJECT")
        );
        fs::remove_file(root).unwrap();
    }

    #[test]
    fn conditional_scope_survives_unconditional_named_section_includes() {
        let leaf = temp_profile("[WireGuard Selected]\nmtu=1280\n[WireGuard Other]\nmtu=1400\n");
        let leaf_name = leaf.file_name().unwrap().to_str().unwrap();
        let middle = temp_profile(&format!(
            "[WireGuard Selected]\n#!include {leaf_name} #!IOS-ONLY\n"
        ));
        let middle_name = middle.file_name().unwrap().to_str().unwrap();
        let child = temp_profile(&format!("[WireGuard Selected]\n#!include {middle_name}\n"));
        let child_name = child.file_name().unwrap().to_str().unwrap();
        let root = temp_profile(&format!(
            "[WireGuard Selected]\n#!include {child_name} #!MACOS-ONLY\nmtu=1500\n"
        ));
        let profile = parse_file(&root, &ParseOptions::default()).unwrap();
        let scopes = &profile.include_requirements;
        assert_eq!(scopes.len(), 2);
        assert_eq!(scopes[0].parent, None);
        assert_eq!(scopes[1].parent, Some(0));
        for scope in scopes {
            assert_eq!(scope.section, "WireGuard");
            assert_eq!(scope.section_arg.as_deref(), Some("Selected"));
            assert_eq!(scope.entries, [(leaf.clone(), 2)]);
        }
        assert_eq!(profile.sections[0].entries.len(), 2);
        for path in [root, child, middle, leaf] {
            fs::remove_file(path).unwrap();
        }
    }

    #[test]
    fn current_platform_only_skips_entries_and_includes_for_other_platforms() {
        let leaf = temp_profile("[Rule]\nDOMAIN,leaf.example.test,REJECT\n");
        let leaf_name = leaf.file_name().unwrap().to_str().unwrap();
        let root = temp_profile(&format!(
            "[Rule]\n#!include {leaf_name} #!IOS-ONLY\n\
             DOMAIN,ios.example.test,REJECT #!IOS-ONLY\n\
             DOMAIN,tvos.example.test,REJECT #!TVOS-ONLY\n\
             DOMAIN,mac.example.test,REJECT #!MACOS-ONLY\n\
             #!REQUIREMENT CORE_VERSION>=22 DOMAIN,core.example.test,REJECT\n\
             FINAL,DIRECT\n"
        ));
        let values = |profile: &Profile| {
            profile.sections[0]
                .entries
                .iter()
                .filter_map(|entry| match entry {
                    Entry::List { value, .. } => Some(value.clone()),
                    _ => None,
                })
                .collect::<Vec<_>>()
        };

        let editor = parse_file(&root, &ParseOptions::default()).unwrap();
        assert_eq!(values(&editor).len(), 6);
        assert_eq!(editor.include_requirements.len(), 1);

        let runtime = parse_file(
            &root,
            &ParseOptions {
                current_platform_only: true,
                ..Default::default()
            },
        )
        .unwrap();
        let mut expected = Vec::new();
        if cfg!(target_os = "macos") {
            expected.push("DOMAIN,mac.example.test,REJECT".to_string());
        }
        expected.extend([
            "DOMAIN,core.example.test,REJECT".to_string(),
            "FINAL,DIRECT".to_string(),
        ]);
        assert_eq!(values(&runtime), expected);
        assert!(runtime.include_requirements.is_empty());
        assert!(runtime.expanded_includes.is_empty());

        // Entry-level filtering keeps expanded include bodies; include scopes
        // are only dropped while parsing.
        let mut retained = editor;
        retained.retain_current_platform();
        expected.insert(0, "DOMAIN,leaf.example.test,REJECT".to_string());
        assert_eq!(values(&retained), expected);
        for path in [root, leaf] {
            fs::remove_file(path).unwrap();
        }
    }

    #[test]
    fn rejects_oversized_profile_before_parsing() {
        let path = temp_profile(&"x".repeat(MAX_PROFILE_DOCUMENT_BYTES + 1));
        let error = parse_file(&path, &ParseOptions::default()).unwrap_err();
        fs::remove_file(path).unwrap();

        assert!(error.to_string().contains("input exceeds 8388608 bytes"));
    }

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

    #[test]
    fn expands_nested_remote_documents_into_matching_section() {
        let profile_path =
            temp_profile("[Proxy]\n#!include https://example.test/config/root.conf?token=secret\n");
        let root_url =
            resolve_remote_include_url(None, "https://example.test/config/root.conf?token=secret")
                .unwrap();
        let nested_url = resolve_remote_include_url(Some(&root_url), "nested.conf").unwrap();
        let mut documents = HashMap::new();
        documents.insert(
            root_url,
            RemoteIncludeDocument {
                source: PathBuf::from("https://example.test/<redacted>?<redacted>"),
                text: "[Proxy]\n#!include nested.conf\n".to_string(),
            },
        );
        documents.insert(
            nested_url,
            RemoteIncludeDocument {
                source: PathBuf::from("https://example.test/<redacted>"),
                text: "[Proxy]\nRemote = http, 127.0.0.1, 8080\n".to_string(),
            },
        );

        let profile =
            parse_file_with_remote_includes(&profile_path, &ParseOptions::default(), documents)
                .unwrap();
        let proxy = profile.first_section("Proxy").unwrap();
        assert!(
            proxy
                .entries
                .iter()
                .any(|entry| matches!(entry, Entry::Named { name, .. } if name == "Remote"))
        );
        assert_eq!(profile.expanded_includes.len(), 2);
        assert!(
            profile
                .expanded_includes
                .iter()
                .all(|source| !source.to_string_lossy().contains("secret"))
        );
        fs::remove_file(profile_path).unwrap();
    }

    #[test]
    fn bound_candidate_combines_local_changes_and_remote_namespace_without_writes() {
        let child_original = "[Ruleset Shared]\r\nDOMAIN,original.example.test\r\n";
        let child = temp_profile(child_original);
        let remote = "https://config.example.test/base.conf";
        let nested = "https://config.example.test/child.conf";
        let original = format!(
            "[Ruleset Shared]\n#!include {}\n#!include {remote}\n[Rule]\nRULE-SET,Shared,REJECT\nFINAL,DIRECT\n",
            child.file_name().unwrap().to_str().unwrap()
        );
        let root = temp_profile(&original);
        let candidate =
            "[Ruleset Shared]\r\nDOMAIN,changed.example.test #!MACOS-ONLY # retained\r\n";
        let documents = HashMap::from([
            (remote.into(), RemoteIncludeDocument {
                source: PathBuf::from("https://config.example.test/REDACTED"),
                text: "[Ruleset Shared]\nDOMAIN,remote.example.test\n#!include child.conf\n[Ruleset Unused]\nDOMAIN,unused.example.test\n".into(),
            }),
            (nested.into(), RemoteIncludeDocument {
                source: PathBuf::from("https://config.example.test/REDACTED-child"),
                text: "[Ruleset Shared]\nDOMAIN,nested.example.test\n".into(),
            }),
        ]);
        let parsed = parse_file_with_bound_sources(
            &root,
            &ParseOptions::default(),
            HashMap::from([
                (child.canonicalize().unwrap(), candidate.into()),
                (
                    root.canonicalize().unwrap(),
                    original.replace("FINAL,DIRECT", "FINAL,REJECT"),
                ),
            ]),
            documents,
        )
        .unwrap();
        let entries: Vec<_> = parsed
            .sections_named("Ruleset")
            .flat_map(|section| &section.entries)
            .collect();
        let values: Vec<_> = entries
            .iter()
            .filter_map(|entry| match entry {
                Entry::List { value, .. } => Some(value.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(
            values,
            [
                "DOMAIN,changed.example.test",
                "DOMAIN,remote.example.test",
                "DOMAIN,nested.example.test"
            ]
        );
        assert!(
            matches!(entries[0], Entry::List { requirement: Some(_), file: Some(file), .. } if file == &child)
        );
        assert!(
            parsed
                .sections_named("Rule")
                .flat_map(|section| &section.entries)
                .any(|entry| matches!(entry, Entry::List { value, .. } if value == "FINAL,REJECT"))
        );
        assert_eq!(fs::read_to_string(&root).unwrap(), original);
        assert_eq!(fs::read_to_string(&child).unwrap(), child_original);
        fs::remove_file(root).unwrap();
        fs::remove_file(child).unwrap();
    }

    #[test]
    fn planned_graph_expands_new_files_and_preserves_conditions_without_writes() {
        let directory = crate::profile::TestDir::canonical("planned-profile");
        let root = directory.join("Root.conf");
        let child = directory.join("Child.conf");
        let leaf = directory.join("Leaf.conf");
        let sources = HashMap::from([
            (
                root.clone(),
                "[Rule]\n#!include Child.conf,Child.conf #!MACOS-ONLY\nFINAL,DIRECT\n".into(),
            ),
            (
                child.clone(),
                "[Rule]\n#!include Leaf.conf #!REQUIREMENT CORE_VERSION<0\n".into(),
            ),
            (
                leaf.clone(),
                "[Rule]\r\nDOMAIN,planned.example.test,REJECT #!IOS-ONLY\r\n".into(),
            ),
        ]);
        let profile = parse_planned_profile(
            &root,
            &ParseOptions::default(),
            sources.clone(),
            HashMap::new(),
        )
        .unwrap();
        assert_eq!(profile.sections[0].entries.len(), 3);
        assert_eq!(
            profile.expanded_includes,
            [child.clone(), leaf.clone(), child, leaf.clone()]
        );
        assert_eq!(
            profile
                .include_requirements
                .iter()
                .map(|scope| scope.parent)
                .collect::<Vec<_>>(),
            [None, Some(0), Some(0)]
        );
        assert_eq!(
            profile.include_requirements[0].entries,
            [(leaf.clone(), 2), (leaf, 2)]
        );
        assert_eq!(
            profile.sections[0].entries[0].requirement(),
            Some("#!IOS-ONLY")
        );
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 0);
        assert!(
            parse_file_with_bound_sources(
                &root,
                &ParseOptions::default(),
                sources.clone(),
                HashMap::new()
            )
            .is_err()
        );
        assert!(
            parse_file_with_local_sources(&root, &ParseOptions::default(), sources.clone())
                .is_err()
        );
        assert!(parse_file(&root, &ParseOptions::default()).is_err());
        fs::write(&root, &sources[&root]).unwrap();
        assert!(
            parse_file_with_bound_sources(
                &root,
                &ParseOptions::default(),
                sources.clone(),
                HashMap::new()
            )
            .is_err()
        );
        assert!(
            parse_file_with_local_sources(&root, &ParseOptions::default(), sources.clone())
                .is_err()
        );
        let existing_root = parse_planned_profile(
            &root,
            &ParseOptions::default(),
            sources.clone(),
            HashMap::new(),
        )
        .unwrap();
        assert_eq!(existing_root.sections[0].entries.len(), 3);
        assert_eq!(fs::read_to_string(&root).unwrap(), sources[&root]);
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
    }

    #[test]
    fn planned_graph_retains_missing_source_cycle_and_confinement_checks() {
        let directory = crate::profile::TestDir::canonical("planned-boundaries");
        let root = directory.join("Root.conf");
        let child = directory.join("Child.conf");
        for (root_text, child_text, message) in [
            (
                "[Rule]\n#!include Missing.conf\n",
                "[Rule]\nFINAL,DIRECT\n",
                "was not found",
            ),
            (
                "[Rule]\n#!include Child.conf\n",
                "[Rule]\n#!include Root.conf\n",
                "The include creates a cycle",
            ),
            (
                "[Rule]\n#!include ../Outside.conf\n",
                "[Rule]\nFINAL,DIRECT\n",
                "is outside the profile directory",
            ),
        ] {
            let sources = HashMap::from([
                (root.clone(), root_text.into()),
                (child.clone(), child_text.into()),
                (
                    directory.path().parent().unwrap().join("Outside.conf"),
                    "[Rule]\nFINAL,DIRECT\n".into(),
                ),
            ]);
            let error =
                parse_planned_profile(&root, &ParseOptions::default(), sources, HashMap::new())
                    .unwrap_err()
                    .to_string();
            assert!(error.contains(message), "{error}");
        }
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 0);
    }

    #[test]
    fn planned_graph_requires_existing_parents_and_bound_remote_documents() {
        let directory = crate::profile::TestDir::canonical("planned-inputs");
        let root = directory.join("Root.conf");
        let remote = "https://config.example.test/remote.conf";
        let sources = HashMap::from([(root.clone(), format!("[Rule]\n#!include {remote}\n"))]);
        let document = RemoteIncludeDocument {
            source: directory.join("Remote.cached"),
            text: "[Rule]\nFINAL,DIRECT\n".into(),
        };
        let profile = parse_planned_profile(
            &root,
            &ParseOptions::default(),
            sources.clone(),
            HashMap::from([(remote.into(), document)]),
        )
        .unwrap();
        assert_eq!(profile.sections[0].entries.len(), 1);
        assert!(
            parse_planned_profile(&root, &ParseOptions::default(), sources, HashMap::new())
                .is_err()
        );
        let sources = HashMap::from([
            (
                root.clone(),
                "[Rule]\n#!include MissingDirectory/Child.conf\n".into(),
            ),
            (
                directory.join("MissingDirectory/Child.conf"),
                "[Rule]\nFINAL,DIRECT\n".into(),
            ),
        ]);
        assert!(
            parse_planned_profile(&root, &ParseOptions::default(), sources, HashMap::new())
                .is_err()
        );
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn planned_graph_detects_cycles_through_existing_directory_aliases() {
        let directory = crate::profile::TestDir::canonical("planned-alias");
        std::os::unix::fs::symlink(".", directory.join("Alias")).unwrap();
        let root = directory.join("Root.conf");
        let error = parse_planned_profile(
            &root,
            &ParseOptions::default(),
            HashMap::from([(root.clone(), "[Rule]\n#!include Alias/Root.conf\n".into())]),
            HashMap::new(),
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("The include creates a cycle"), "{error}");
        assert!(!root.exists());
    }

    #[test]
    fn bound_candidate_requires_remote_inputs_and_keeps_remote_relative_paths_remote() {
        let child = temp_profile("[Rule]\nDOMAIN,local.example.test,REJECT\n");
        let root =
            temp_profile("[Rule]\n#!include https://config.example.test/base.conf\nFINAL,DIRECT\n");
        let local = HashMap::from([(
            child.canonicalize().unwrap(),
            "[Rule]\nDOMAIN,candidate.example.test,REJECT\n".into(),
        )]);
        let error = parse_file_with_bound_sources(
            &root,
            &ParseOptions::default(),
            local.clone(),
            HashMap::new(),
        )
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("remote include has not been downloaded")
        );
        let documents = HashMap::from([(
            "https://config.example.test/base.conf".into(),
            RemoteIncludeDocument {
                source: PathBuf::from("https://config.example.test/REDACTED"),
                text: format!(
                    "[Rule]\n#!include {}\n",
                    child.file_name().unwrap().to_str().unwrap()
                ),
            },
        )]);
        let error =
            parse_file_with_bound_sources(&root, &ParseOptions::default(), local, documents)
                .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("remote include has not been downloaded")
        );
        let unresolved =
            parse_file_with_local_sources(&root, &ParseOptions::default(), HashMap::new()).unwrap();
        assert!(
            unresolved
                .sections_named("Rule")
                .flat_map(|section| &section.entries)
                .any(|entry| matches!(entry, Entry::Include { .. }))
        );
        fs::remove_file(root).unwrap();
        fs::remove_file(child).unwrap();
    }

    #[test]
    fn bound_candidate_keeps_local_cycle_and_size_guards() {
        let child = temp_profile("[Rule]\nDOMAIN,local.example.test,REJECT\n");
        let root = temp_profile(&format!(
            "[Rule]\n#!include {}\n",
            child.file_name().unwrap().to_str().unwrap()
        ));
        let candidate = format!(
            "[Rule]\n#!include {}\n",
            root.file_name().unwrap().to_str().unwrap()
        );
        let error = parse_file_with_bound_sources(
            &root,
            &ParseOptions::default(),
            HashMap::from([(child.canonicalize().unwrap(), candidate)]),
            HashMap::new(),
        )
        .unwrap_err();
        assert!(error.to_string().contains("The include creates a cycle"));
        let error = parse_file_with_bound_sources(
            &root,
            &ParseOptions::default(),
            HashMap::from([(
                root.canonicalize().unwrap(),
                "x".repeat(MAX_PROFILE_DOCUMENT_BYTES + 1),
            )]),
            HashMap::new(),
        )
        .unwrap_err();
        assert!(error.to_string().contains("size limit"));
        fs::remove_file(root).unwrap();
        fs::remove_file(child).unwrap();
    }

    #[test]
    fn detects_remote_cycles_and_depth() {
        let profile_path = temp_profile("[Rule]\n#!include https://example.test/a.conf\n");
        let a = resolve_remote_include_url(None, "https://example.test/a.conf").unwrap();
        let b = resolve_remote_include_url(Some(&a), "b.conf").unwrap();
        let documents = HashMap::from([
            (
                a,
                RemoteIncludeDocument {
                    source: PathBuf::from("https://example.test/a.conf"),
                    text: "[Rule]\n#!include b.conf\n".to_string(),
                },
            ),
            (
                b,
                RemoteIncludeDocument {
                    source: PathBuf::from("https://example.test/b.conf"),
                    text: "[Rule]\n#!include a.conf\n".to_string(),
                },
            ),
        ]);
        let cycle = parse_file_with_remote_includes(
            &profile_path,
            &ParseOptions::default(),
            documents.clone(),
        )
        .unwrap_err();
        assert!(cycle.to_string().contains("cyclic remote include"));

        let depth = parse_file_with_remote_includes(
            &profile_path,
            &ParseOptions {
                max_include_depth: 1,
                ..Default::default()
            },
            documents,
        )
        .unwrap_err();
        assert!(depth.to_string().contains("levels deep"));
        let coded = depth.user_error().unwrap();
        assert_eq!(coded.code(), "profile.include_depth_exceeded");
        assert_eq!(coded.args()["max"], "1");
        fs::remove_file(profile_path).unwrap();
    }
}
