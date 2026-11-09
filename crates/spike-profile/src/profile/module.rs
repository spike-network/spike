//! `.sgmodule` overlay support for headless profile loading.
//!
//! Surge stores the enabled module list outside of the profile.  Spike's
//! headless runtime uses a small, explicit `[Module]` section in the base
//! profile as the reproducible enable list.  Each entry is `Name = file.sgmodule`
//! with optional comma-separated `key=value` argument overrides.  Remote URLs
//! and catalog-enabled installs resolve from the XDG module directory, never
//! from the Profile directory.

use crate::profile::ast::{Entry, Meta, Profile, Section};
use crate::profile::parse::{ParseError, ParseOptions, parse_str, read_bounded_text};
use crate::profile::rule_schema::{parse_rule_line, unquote_token};
use crate::profile::{classify_section, normalize_section_name, split_rule_csv};
use serde::Serialize;
use std::collections::BTreeMap;
#[cfg(test)]
use std::fs;
use std::path::{Path, PathBuf};

const MODULE_SECTION: &str = "Module";
const MAX_MODULES_PER_PROFILE: usize = 64;
const MAX_MODULE_BYTES: usize = 1024 * 1024;
const MAX_MODULE_TOTAL_BYTES: usize = 8 * 1024 * 1024;

pub type ModuleInstanceArguments = BTreeMap<String, BTreeMap<String, String>>;
pub type ModuleSourceArguments = BTreeMap<PathBuf, BTreeMap<String, String>>;
pub type ModuleSourceOverrides = BTreeMap<PathBuf, String>;

#[derive(Debug, Clone)]
pub struct ModuleResolvedSource {
    pub name: String,
    pub path: PathBuf,
}

pub struct ModuleResolvedDeclaration {
    pub source: ModuleResolvedSource,
    pub arguments: BTreeMap<String, String>,
    pub line: usize,
    pub file: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ModuleSourceInfo {
    pub name: Option<String>,
    pub description: Option<String>,
    pub arguments_description: Option<String>,
    pub system: Option<String>,
    pub requirement: Option<String>,
    pub arguments: BTreeMap<String, String>,
    /// Argument names in declaration order.
    pub argument_names: Vec<String>,
    /// Every `#!` header field in source order, repeated keys included.
    pub headers: Vec<ModuleHeaderField>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ModuleHeaderField {
    pub key: String,
    pub value: String,
}

/// Inspect metadata without expanding includes, loading resources, or evaluating requirements.
pub fn inspect_module_source(source: &str) -> Result<ModuleSourceInfo, ParseError> {
    if source.len() > MAX_MODULE_BYTES {
        return Err(ParseError::Message(
            "module exceeds the 1 MiB size limit".into(),
        ));
    }
    let profile = parse_str(
        source,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )?;
    let value = |key: &str| {
        profile
            .meta
            .iter()
            .rev()
            .find(|item| item.key.eq_ignore_ascii_case(key))
            .map(|item| item.value.clone())
    };
    Ok(ModuleSourceInfo {
        name: value("name"),
        description: value("desc"),
        arguments_description: value("arguments-desc"),
        system: value("system"),
        requirement: value("requirement"),
        arguments: module_default_arguments(&profile.meta)?,
        argument_names: module_argument_names(&profile.meta)?,
        headers: profile
            .meta
            .iter()
            .map(|item| ModuleHeaderField {
                key: item.key.clone(),
                value: item.value.clone(),
            })
            .collect(),
    })
}

/// Whether a module's `#!system` value restricts it to other platforms.
///
/// The value lists platforms separated by commas or spaces. Only macOS builds
/// match `mac` / `macos`; an empty value places no restriction.
fn module_system_excludes_current_platform(system: &str) -> bool {
    let mut platforms = system
        .split([',', ' '])
        .map(str::trim)
        .filter(|platform| !platform.is_empty())
        .peekable();
    platforms.peek().is_some()
        && !platforms.any(|platform| {
            cfg!(target_os = "macos")
                && (platform.eq_ignore_ascii_case("mac") || platform.eq_ignore_ascii_case("macos"))
        })
}

pub fn validate_module_argument_overrides(
    arguments: &BTreeMap<String, String>,
) -> Result<(), ParseError> {
    if arguments.len() > 64
        || arguments
            .iter()
            .map(|(key, value)| key.len().saturating_add(value.len()))
            .sum::<usize>()
            > 64 * 1024
    {
        return Err(ParseError::Message(
            "module argument overrides exceed the size limit".into(),
        ));
    }
    for (key, value) in arguments {
        validate_argument_key(key, None, 0)?;
        if value.contains('\0') {
            return Err(ParseError::Message(
                "module argument values cannot contain NUL".into(),
            ));
        }
    }
    Ok(())
}

/// Apply local `.sgmodule` files declared in the profile's `[Module]` section.
///
/// This function intentionally does not evaluate `#!requirement`, `#!system`, or
/// platform-only directives.  Metadata is preserved on the parsed module and
/// argument defaults are used only for text substitution before the module is
/// merged.
pub fn apply_profile_modules_with_installs(
    profile: Profile,
    profile_path: &Path,
    options: &ParseOptions,
    installed_dir: Option<&Path>,
) -> Result<Profile, ParseError> {
    apply_profile_modules_with_arguments(
        profile,
        profile_path,
        options,
        installed_dir,
        &BTreeMap::new(),
    )
}

pub fn apply_profile_modules_with_arguments(
    profile: Profile,
    profile_path: &Path,
    options: &ParseOptions,
    installed_dir: Option<&Path>,
    instance_arguments: &ModuleInstanceArguments,
) -> Result<Profile, ParseError> {
    apply_profile_modules_with_source_arguments(
        profile,
        profile_path,
        options,
        installed_dir,
        instance_arguments,
        &BTreeMap::new(),
    )
}

pub fn apply_profile_modules_with_source_arguments(
    profile: Profile,
    profile_path: &Path,
    options: &ParseOptions,
    installed_dir: Option<&Path>,
    instance_arguments: &ModuleInstanceArguments,
    source_arguments: &ModuleSourceArguments,
) -> Result<Profile, ParseError> {
    apply_profile_modules_with_sources(
        profile,
        profile_path,
        options,
        installed_dir,
        instance_arguments,
        source_arguments,
        &BTreeMap::new(),
    )
}

pub fn apply_profile_modules_with_sources(
    profile: Profile,
    profile_path: &Path,
    options: &ParseOptions,
    installed_dir: Option<&Path>,
    instance_arguments: &ModuleInstanceArguments,
    source_arguments: &ModuleSourceArguments,
    source_overrides: &ModuleSourceOverrides,
) -> Result<Profile, ParseError> {
    Ok(load_profile_modules(
        profile,
        profile_path,
        options,
        installed_dir,
        false,
        instance_arguments,
        source_arguments,
        source_overrides,
        false,
    )?
    .0)
}

/// Apply candidate modules with not-yet-created local include sources.
/// Runtime loading continues to use `apply_profile_modules_with_sources`.
#[doc(hidden)]
pub fn apply_profile_modules_with_planned_sources(
    profile: Profile,
    profile_path: &Path,
    options: &ParseOptions,
    installed_dir: Option<&Path>,
    instance_arguments: &ModuleInstanceArguments,
    source_arguments: &ModuleSourceArguments,
    sources: &ModuleSourceOverrides,
) -> Result<Profile, ParseError> {
    Ok(load_profile_modules(
        profile,
        profile_path,
        options,
        installed_dir,
        false,
        instance_arguments,
        source_arguments,
        sources,
        true,
    )?
    .0)
}

/// Expand local modules for offline import discovery. Remote enable entries
/// remain in the source documents and are never fetched or read from installs.
pub fn profile_local_module_import(
    profile: Profile,
    profile_path: &Path,
    options: &ParseOptions,
) -> Result<(Profile, Vec<PathBuf>), ParseError> {
    load_profile_modules(
        profile,
        profile_path,
        options,
        None,
        true,
        &BTreeMap::new(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        false,
    )
}

/// Whether offline expansion leaves module definitions unresolved.
pub fn profile_has_remote_modules(profile: &Profile) -> Result<bool, ParseError> {
    Ok(module_references(profile)?
        .iter()
        .any(|reference| looks_like_url(&reference.path)))
}

#[allow(clippy::too_many_arguments)]
fn load_profile_modules(
    mut profile: Profile,
    profile_path: &Path,
    options: &ParseOptions,
    installed_dir: Option<&Path>,
    local_only: bool,
    instance_arguments: &ModuleInstanceArguments,
    source_arguments: &ModuleSourceArguments,
    source_overrides: &ModuleSourceOverrides,
    planned_sources: bool,
) -> Result<(Profile, Vec<PathBuf>), ParseError> {
    let mut sources = Vec::new();
    let references = module_references(&profile)?;
    if references.is_empty() {
        return Ok((profile, sources));
    }
    if references.len() > MAX_MODULES_PER_PROFILE {
        return Err(ParseError::Message(format!(
            "module limit exceeded ({MAX_MODULES_PER_PROFILE})"
        )));
    }

    let base_dir = options
        .base_dir
        .clone()
        .or_else(|| profile_path.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."));
    let base_canonical = base_dir.canonicalize().unwrap_or_else(|_| base_dir.clone());
    let mut total_bytes = 0usize;
    let mut prepend_offsets = BTreeMap::new();

    // The enable list is an input-control surface, not part of the effective
    // Surge profile consumed by runtime validators/builders.
    profile
        .sections
        .retain(|section| !section.name.eq_ignore_ascii_case(MODULE_SECTION));

    for reference in references {
        if local_only && looks_like_url(&reference.path) {
            continue;
        }
        let module_path =
            resolve_module_path(&base_dir, &base_canonical, installed_dir, &reference)?;
        let source_key = module_path
            .canonicalize()
            .unwrap_or_else(|_| module_path.clone());
        let text = if let Some(text) = source_overrides.get(&source_key) {
            if text.len() > MAX_MODULE_BYTES {
                return Err(ParseError::Message(
                    "module source exceeds the size limit".into(),
                ));
            }
            text.clone()
        } else {
            read_bounded_text(&module_path, MAX_MODULE_BYTES).map_err(|error| ParseError::At {
                file: reference.file_display(),
                line: reference.line,
                message: format!("failed to read module {}: {error}", module_path.display()),
            })?
        };
        total_bytes = total_bytes
            .checked_add(text.len())
            .ok_or_else(|| ParseError::Message("module total size overflow".to_string()))?;
        if total_bytes > MAX_MODULE_TOTAL_BYTES {
            return Err(ParseError::At {
                file: module_path.display().to_string(),
                line: 1,
                message: format!("enabled modules exceed {MAX_MODULE_TOTAL_BYTES} bytes in total"),
            });
        }

        if options.current_platform_only
            && inspect_module_source(&text)
                .ok()
                .and_then(|info| info.system)
                .is_some_and(|system| module_system_excludes_current_platform(&system))
        {
            if local_only {
                sources.push(module_path);
            }
            continue;
        }

        let mut arguments = BTreeMap::new();
        if installed_module_path(installed_dir, &reference.name).as_ref() == Some(&module_path)
            && let Some(overrides) = instance_arguments.get(&reference.name)
        {
            validate_module_argument_overrides(overrides)?;
            arguments.extend(overrides.clone());
        }
        if let Some(overrides) = module_path
            .canonicalize()
            .ok()
            .and_then(|path| source_arguments.get(&path))
        {
            validate_module_argument_overrides(overrides)?;
            arguments.extend(overrides.clone());
        }
        arguments.extend(reference.arguments.clone());
        let mut module = if planned_sources {
            parse_planned_module_source_with_arguments(
                &text,
                &module_path,
                options,
                &arguments,
                source_overrides
                    .iter()
                    .map(|(path, text)| (path.clone(), text.clone()))
                    .collect(),
            )?
        } else {
            parse_module_source_with_arguments(&text, &module_path, options, &arguments)?
        };
        for entry in module
            .sections
            .iter_mut()
            .flat_map(|section| &mut section.entries)
        {
            entry.set_module(&reference.name);
        }
        if local_only {
            sources.push(module_path);
            sources.extend(module.expanded_includes.iter().cloned());
        }
        merge_module_with_offsets(&mut profile, module, &mut prepend_offsets)?;
    }

    Ok((profile, sources))
}

pub fn parse_module_source_with_arguments(
    text: &str,
    path: &Path,
    options: &ParseOptions,
    overrides: &BTreeMap<String, String>,
) -> Result<Profile, ParseError> {
    let expanded = expand_module_source_arguments(text, path, options, overrides)?;
    let module = parse_str(
        &expanded,
        &ParseOptions {
            base_dir: path.parent().map(Path::to_path_buf),
            ..options.clone()
        },
    )
    .map_err(|error| module_parse_error(path, error))?;
    finish_module_source(module, path, Path::new("<string>"), &expanded, options)
}

/// Parse a module candidate and its supplied local include documents without
/// creating files. Only the module root receives module argument expansion,
/// matching the ordinary loader. Source binding and publication are external.
#[doc(hidden)]
pub fn parse_planned_module_source_with_arguments(
    text: &str,
    path: &Path,
    options: &ParseOptions,
    overrides: &BTreeMap<String, String>,
    mut sources: std::collections::HashMap<PathBuf, String>,
) -> Result<Profile, ParseError> {
    let expanded = expand_module_source_arguments(text, path, options, overrides)?;
    sources.insert(path.to_path_buf(), expanded.clone());
    let module = super::parse::parse_planned_profile(
        path,
        &ParseOptions {
            base_dir: path.parent().map(Path::to_path_buf),
            ..options.clone()
        },
        sources,
        Default::default(),
    )
    .map_err(|error| module_parse_error(path, error))?;
    finish_module_source(module, path, path, &expanded, options)
}

fn finish_module_source(
    mut module: Profile,
    path: &Path,
    root_origin: &Path,
    expanded: &str,
    options: &ParseOptions,
) -> Result<Profile, ParseError> {
    // Editor loads distinguish expansions of the same physical module. Default
    // runtime loads keep their existing AST and binding representation unchanged.
    module.path = None;
    let physical_origin = PathBuf::from("<string>");
    for meta in &mut module.meta {
        if meta.file.as_deref() == Some(root_origin) {
            meta.file = Some(physical_origin.clone());
        }
    }
    for scope in &mut module.include_requirements {
        if scope.file == root_origin {
            scope.file = physical_origin.clone();
        }
        for (file, _) in &mut scope.entries {
            if file == root_origin {
                *file = physical_origin.clone();
            }
        }
    }
    let origin = if options.keep_comments {
        module_editor_source_origin(path, expanded)
    } else {
        physical_origin
    };
    for section in &mut module.sections {
        if section.file.as_deref() == Some(root_origin) {
            section.file = Some(origin.clone());
        }
        for entry in &mut section.entries {
            let file = match entry {
                Entry::KeyValue { file, .. }
                | Entry::Named { file, .. }
                | Entry::List { file, .. }
                | Entry::Include { file, .. }
                | Entry::Comment { file, .. } => file,
            };
            if file.as_deref() == Some(root_origin) {
                *file = Some(origin.clone());
            }
        }
    }
    validate_module_sections(&module, is_spike_managed_policy_module(&module))?;
    Ok(module)
}

/// Opaque, editor-only provenance for one expanded module document. This is not
/// a filesystem path: callers must bind it to the expanded text, never read it.
/// Identical expansions share an origin; differing values or annotations do not.
pub fn module_editor_source_origin(path: &Path, expanded: &str) -> PathBuf {
    use sha2::{Digest, Sha256};
    let mut digest = Sha256::new();
    let path_bytes = path.as_os_str().as_encoded_bytes();
    digest.update((path_bytes.len() as u64).to_be_bytes());
    digest.update(path_bytes);
    digest.update(expanded.as_bytes());
    let hex: String = digest
        .finalize()
        .iter()
        .flat_map(|byte| {
            [
                char::from(b"0123456789abcdef"[(byte >> 4) as usize]),
                char::from(b"0123456789abcdef"[(byte & 15) as usize]),
            ]
        })
        .collect();
    PathBuf::from(format!("<module-editor:{hex}>"))
}

/// Expand metadata defaults and explicit overrides without loading includes.
/// Editors can inspect physical fields using the runtime's substitution rules.
pub fn expand_module_source_arguments(
    text: &str,
    path: &Path,
    options: &ParseOptions,
    overrides: &BTreeMap<String, String>,
) -> Result<String, ParseError> {
    if text.len() > MAX_MODULE_BYTES {
        return Err(ParseError::Message(
            "module source exceeds the size limit".into(),
        ));
    }
    validate_module_argument_overrides(overrides)?;
    let discovery = parse_str(
        text,
        &ParseOptions {
            expand_includes: false,
            ..options.clone()
        },
    )
    .map_err(|error| module_parse_error(path, error))?;
    let mut arguments = module_default_arguments(&discovery.meta)?;
    for (key, value) in &mut arguments {
        if let Some(value_override) = overrides.get(key) {
            *value = value_override.clone();
        }
    }
    Ok(substitute_module_arguments(text, &arguments))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ModuleReference {
    name: String,
    path: String,
    arguments: BTreeMap<String, String>,
    line: usize,
    file: Option<PathBuf>,
}

impl ModuleReference {
    fn file_display(&self) -> String {
        self.file
            .as_ref()
            .map(|file| file.display().to_string())
            .unwrap_or_else(|| "<module-list>".to_string())
    }
}

fn module_references(profile: &Profile) -> Result<Vec<ModuleReference>, ParseError> {
    let mut references = Vec::new();
    for section in profile.sections_named(MODULE_SECTION) {
        for entry in &section.entries {
            match entry {
                Entry::Named {
                    name,
                    body,
                    line,
                    file,
                    ..
                } => {
                    let fields = split_rule_csv(body).map_err(|error| ParseError::At {
                        file: file
                            .as_ref()
                            .map(|path| path.display().to_string())
                            .unwrap_or_else(|| "<module-list>".to_string()),
                        line: *line,
                        message: format!("invalid module entry `{name}`: {error}"),
                    })?;
                    let Some(path) = fields
                        .first()
                        .map(|value| value.trim())
                        .filter(|value| !value.is_empty())
                    else {
                        return Err(ParseError::At {
                            file: file
                                .as_ref()
                                .map(|path| path.display().to_string())
                                .unwrap_or_else(|| "<module-list>".to_string()),
                            line: *line,
                            message: format!("module `{name}` is missing a .sgmodule path"),
                        });
                    };
                    let mut arguments = BTreeMap::new();
                    for field in fields.iter().skip(1) {
                        let (key, value) = parse_argument_assignment(field, file.as_ref(), *line)?;
                        arguments.insert(key, value);
                    }
                    references.push(ModuleReference {
                        name: name.clone(),
                        path: unquote_token(path),
                        arguments,
                        line: *line,
                        file: file.clone(),
                    });
                }
                Entry::List { line, file, .. }
                | Entry::KeyValue { line, file, .. }
                | Entry::Include { line, file, .. }
                | Entry::Comment { line, file, .. } => {
                    return Err(ParseError::At {
                        file: file
                            .as_ref()
                            .map(|path| path.display().to_string())
                            .unwrap_or_else(|| "<module-list>".to_string()),
                        line: *line,
                        message: "[Module] entries must use `Name = file.sgmodule[, key=value]`"
                            .to_string(),
                    });
                }
            }
        }
    }
    Ok(references)
}

fn resolve_module_path(
    base_dir: &Path,
    base_canonical: &Path,
    installed_dir: Option<&Path>,
    reference: &ModuleReference,
) -> Result<PathBuf, ParseError> {
    if looks_like_url(&reference.path) {
        if let Some(installed) = installed_module_path(installed_dir, &reference.name) {
            return Ok(installed);
        }
        return Err(ParseError::At {
            file: reference.file_display(),
            line: reference.line,
            message: format!(
                "module `{}` uses remote URL {}; install it through the control API first",
                reference.name,
                display_resource_url(&reference.path)
            ),
        });
    }
    let path = Path::new(&reference.path);
    if path.extension().and_then(|value| value.to_str()) != Some("sgmodule") {
        return Err(ParseError::At {
            file: reference.file_display(),
            line: reference.line,
            message: format!(
                "module `{}` must reference a .sgmodule file",
                reference.name
            ),
        });
    }
    // `/name` is relative to the profile folder; on Windows it has a root but
    // no drive, so it is not absolute.
    let relative = if path.has_root() {
        path.strip_prefix("/").unwrap_or(path)
    } else {
        path
    };
    let mut depth = 0usize;
    let mut lexically_escapes = false;
    for component in relative.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::Normal(_) => depth += 1,
            std::path::Component::ParentDir if depth == 0 => {
                lexically_escapes = true;
                break;
            }
            std::path::Component::ParentDir => depth -= 1,
            std::path::Component::RootDir | std::path::Component::Prefix(_) => {
                lexically_escapes = true;
                break;
            }
        }
    }
    let resolved = base_dir.join(relative);
    let canonical = resolved
        .canonicalize()
        .unwrap_or_else(|_| base_canonical.join(relative));
    if resolved.is_file() && !lexically_escapes && canonical.starts_with(base_canonical) {
        return Ok(resolved);
    }
    if let Some(installed) = installed_module_path(installed_dir, &reference.name) {
        return Ok(installed);
    }
    if lexically_escapes || !canonical.starts_with(base_canonical) {
        return Err(ParseError::At {
            file: reference.file_display(),
            line: reference.line,
            message: format!("module `{}` escapes profile directory", reference.name),
        });
    }
    Ok(resolved)
}

pub fn profile_module_names(profile: &Profile) -> Result<Vec<String>, ParseError> {
    Ok(module_references(profile)?
        .into_iter()
        .map(|reference| reference.name)
        .collect())
}

pub fn resolve_profile_module_sources(
    profile: &Profile,
    profile_path: &Path,
    options: &ParseOptions,
    installed_dir: Option<&Path>,
) -> Result<Vec<ModuleResolvedSource>, ParseError> {
    Ok(resolve_profile_module_sources_with_arguments(
        profile,
        profile_path,
        options,
        installed_dir,
    )?
    .into_iter()
    .map(|declaration| declaration.source)
    .collect())
}

/// Resolve declarations and their explicit overrides. Catalog overrides are
/// separate inputs; callers must apply those before declaration overrides.
pub fn resolve_profile_module_sources_with_arguments(
    profile: &Profile,
    profile_path: &Path,
    options: &ParseOptions,
    installed_dir: Option<&Path>,
) -> Result<Vec<ModuleResolvedDeclaration>, ParseError> {
    let references = module_references(profile)?;
    if references.len() > MAX_MODULES_PER_PROFILE {
        return Err(ParseError::Message("module source limit exceeded".into()));
    }
    let base = options
        .base_dir
        .clone()
        .or_else(|| profile_path.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."));
    let canonical = base.canonicalize().unwrap_or_else(|_| base.clone());
    references
        .into_iter()
        .map(|reference| {
            let path = resolve_module_path(&base, &canonical, installed_dir, &reference)?;
            Ok(ModuleResolvedDeclaration {
                source: ModuleResolvedSource {
                    name: reference.name,
                    path,
                },
                arguments: reference.arguments,
                line: reference.line,
                file: reference.file,
            })
        })
        .collect()
}

fn installed_module_path(installed_dir: Option<&Path>, name: &str) -> Option<PathBuf> {
    let dir = installed_dir?;
    let candidate = dir.join(format!("{name}.sgmodule"));
    candidate.is_file().then_some(candidate)
}

fn module_parse_error(path: &Path, error: ParseError) -> ParseError {
    match error {
        ParseError::At { line, message, .. } => ParseError::At {
            file: path.display().to_string(),
            line,
            message,
        },
        ParseError::Message(message) => ParseError::At {
            file: path.display().to_string(),
            line: 1,
            message,
        },
        ParseError::Io(error) => ParseError::At {
            file: path.display().to_string(),
            line: 1,
            message: error.to_string(),
        },
    }
}

fn module_default_arguments(meta: &[Meta]) -> Result<BTreeMap<String, String>, ParseError> {
    let mut arguments = BTreeMap::new();
    for item in meta {
        if item.key.eq_ignore_ascii_case("arguments") {
            let query = is_query_argument_list(&item.value);
            for pair in item
                .value
                .split(if query { '&' } else { ',' })
                .filter(|value| !value.trim().is_empty())
            {
                let (key, value) =
                    parse_default_argument(pair, query, item.file.as_ref(), item.line)?;
                arguments.insert(key, value);
            }
        }
    }
    Ok(arguments)
}

fn module_argument_names(meta: &[Meta]) -> Result<Vec<String>, ParseError> {
    let mut names = Vec::new();
    for item in meta {
        if item.key.eq_ignore_ascii_case("arguments") {
            let query = is_query_argument_list(&item.value);
            for pair in item
                .value
                .split(if query { '&' } else { ',' })
                .filter(|value| !value.trim().is_empty())
            {
                let (key, _) = parse_default_argument(pair, query, item.file.as_ref(), item.line)?;
                if !names.contains(&key) {
                    names.push(key);
                }
            }
        }
    }
    Ok(names)
}

fn is_query_argument_list(value: &str) -> bool {
    let first = value.split(',').next().unwrap_or_default();
    value.contains('&')
        || first
            .find('=')
            .is_some_and(|equals| first.find(':').is_none_or(|colon| equals < colon))
}

fn parse_default_argument(
    pair: &str,
    query: bool,
    file: Option<&PathBuf>,
    line: usize,
) -> Result<(String, String), ParseError> {
    if query {
        parse_query_pair(pair, file, line)
    } else {
        let (key, value) = pair.split_once(':').unwrap_or((pair, ""));
        Ok((
            validate_argument_key(key.trim(), file, line)?,
            value.trim().to_string(),
        ))
    }
}

/// Update the last physical default for a decoded key without rewriting other
/// parameters, metadata, comments, or line endings.
pub fn update_module_default_argument(
    source: &str,
    key: &str,
    value: &str,
) -> anyhow::Result<String> {
    use anyhow::{anyhow, ensure};
    ensure!(
        source.len() <= MAX_MODULE_BYTES,
        "Module source exceeds the size limit"
    );
    validate_module_argument_overrides(&BTreeMap::from([(key.to_string(), value.to_string())]))?;
    let options = ParseOptions {
        expand_includes: false,
        ..Default::default()
    };
    let parsed = parse_str(source, &options)?;
    let mut selected = None;
    for meta in &parsed.meta {
        if meta.key.eq_ignore_ascii_case("arguments") {
            let query = is_query_argument_list(&meta.value);
            let separator = if query { '=' } else { ':' };
            let mut offset = 0;
            for pair in meta.value.split(if query { '&' } else { ',' }) {
                if !pair.trim().is_empty()
                    && parse_default_argument(pair, query, None, meta.line)?.0 == key
                {
                    let start = pair
                        .find(separator)
                        .map(|index| index + 1)
                        .unwrap_or(pair.len());
                    selected = Some((
                        meta,
                        offset + start,
                        offset + pair.len(),
                        pair.contains(separator),
                        query,
                    ));
                }
                offset += pair.len() + 1;
            }
        }
    }
    let (meta, start, end, has_separator, query) =
        selected.ok_or_else(|| anyhow!("Module argument default changed"))?;
    let mut encoded = if query {
        url::form_urlencoded::byte_serialize(value.as_bytes()).collect::<String>()
    } else {
        ensure!(
            !value.contains([',', '\r', '\n']) && value.trim() == value,
            "Module argument default cannot contain commas, newlines, or surrounding whitespace"
        );
        value.to_string()
    };
    if !has_separator {
        encoded.insert(0, if query { '=' } else { ':' });
    }
    let mut expected = meta.value.clone();
    expected.replace_range(start..end, &encoded);
    let mut lines: Vec<_> = source.split_inclusive('\n').map(str::to_string).collect();
    let raw = lines
        .get(meta.line - 1)
        .ok_or_else(|| anyhow!("Module argument default moved"))?;
    for (offset, _) in raw.match_indices(&meta.value) {
        let mut candidate = raw.clone();
        candidate.replace_range(offset + start..offset + end, &encoded);
        let single = parse_str(&candidate, &options)?;
        if single.meta.len() == 1
            && single.meta[0].key == meta.key
            && single.meta[0].value == expected
        {
            lines[meta.line - 1] = candidate;
            let updated = lines.concat();
            ensure!(
                updated.len() <= MAX_MODULE_BYTES,
                "Module source exceeds the size limit"
            );
            let mut expected_arguments = module_default_arguments(&parsed.meta)?;
            expected_arguments.insert(key.to_string(), value.to_string());
            ensure!(
                module_default_arguments(&parse_str(&updated, &options)?.meta)?
                    == expected_arguments,
                "Module argument default could not be edited safely"
            );
            return Ok(updated);
        }
    }
    Err(anyhow!(
        "Module argument default could not be edited safely"
    ))
}

/// Update the last explicit assignment on one bound declaration.
pub fn update_module_declaration_argument(
    source: &str,
    line: usize,
    key: &str,
    value: &str,
) -> anyhow::Result<String> {
    use anyhow::{anyhow, ensure};
    ensure!(
        source.len() <= 8 * 1024 * 1024 && !value.contains(['\r', '\n', '\0']),
        "Module declaration exceeds the edit limits"
    );
    validate_module_argument_overrides(&BTreeMap::from([(key.to_string(), value.to_string())]))?;
    let options = ParseOptions {
        expand_includes: false,
        ..Default::default()
    };
    let parsed = parse_str(source, &options)?;
    let mut expected = physical_module_declarations(&parsed)?;
    let reference = expected
        .iter_mut()
        .find(|entry| entry.line == line)
        .ok_or_else(|| anyhow!("Module declaration changed"))?;
    ensure!(
        reference.arguments.contains_key(key),
        "Module argument assignment changed"
    );
    reference
        .arguments
        .insert(key.to_string(), value.to_string());
    let body = parsed
        .sections_named(MODULE_SECTION)
        .flat_map(|section| &section.entries)
        .find_map(|entry| match entry {
            Entry::Named { body, line: at, .. } if *at == line => Some(body),
            _ => None,
        })
        .ok_or_else(|| anyhow!("Module declaration moved"))?;
    let fields = split_rule_csv(body).map_err(|_| anyhow!("Cannot inspect module declaration"))?;
    let field = fields
        .iter()
        .skip(1)
        .rev()
        .find(|field| {
            parse_argument_assignment(field, None, line).is_ok_and(|(name, _)| name == key)
        })
        .ok_or_else(|| anyhow!("Module argument assignment changed"))?;
    let field_start = field.as_ptr() as usize - body.as_ptr() as usize;
    let (_, old) = field
        .split_once('=')
        .ok_or_else(|| anyhow!("Module argument assignment changed"))?;
    let start = field_start + field.len() - old.trim_start().len();
    let end = start + old.trim().len();
    let lines: Vec<_> = source.split_inclusive('\n').map(str::to_string).collect();
    let index = line
        .checked_sub(1)
        .ok_or_else(|| anyhow!("Module declaration moved"))?;
    let raw = lines
        .get(index)
        .ok_or_else(|| anyhow!("Module declaration moved"))?;
    for (offset, _) in raw.match_indices(body) {
        let mut candidate = raw.clone();
        candidate.replace_range(offset + start..offset + end, value);
        let mut updated = lines.clone();
        updated[index] = candidate;
        let updated = updated.concat();
        if updated.len() > 8 * 1024 * 1024 {
            continue;
        }
        if let Ok(parsed) = parse_str(&updated, &options)
            && physical_module_declarations(&parsed).is_ok_and(|references| references == expected)
        {
            return Ok(updated);
        }
    }
    Err(anyhow!(
        "Module argument assignment could not be edited safely"
    ))
}

fn physical_module_declarations(profile: &Profile) -> Result<Vec<ModuleReference>, ParseError> {
    let mut physical = profile.clone();
    physical
        .sections
        .retain(|section| section.name == MODULE_SECTION);
    for section in &mut physical.sections {
        section
            .entries
            .retain(|entry| matches!(entry, Entry::Named { .. }));
    }
    module_references(&physical)
}

/// Read one physical declaration without resolving its sibling includes.
/// The caller must separately validate the complete expanded namespace.
pub fn read_module_declaration_arguments(
    source: &str,
    line: usize,
) -> anyhow::Result<BTreeMap<String, String>> {
    anyhow::ensure!(
        source.len() <= 8 * 1024 * 1024,
        "Module declaration exceeds the edit limits"
    );
    let parsed = parse_str(
        source,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )?;
    physical_module_declarations(&parsed)?
        .into_iter()
        .find(|reference| reference.line == line)
        .map(|reference| reference.arguments)
        .ok_or_else(|| anyhow::anyhow!("Module declaration changed"))
}

fn parse_argument_assignment(
    value: &str,
    file: Option<&PathBuf>,
    line: usize,
) -> Result<(String, String), ParseError> {
    let (key, value) = value.split_once('=').ok_or_else(|| ParseError::At {
        file: file
            .map(|path| path.display().to_string())
            .unwrap_or_else(|| "<module-list>".to_string()),
        line,
        message: format!("module argument `{value}` must use key=value"),
    })?;
    let key = validate_argument_key(key.trim(), file, line)?;
    Ok((key, value.trim().to_string()))
}

fn parse_query_pair(
    pair: &str,
    file: Option<&PathBuf>,
    line: usize,
) -> Result<(String, String), ParseError> {
    let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
    let key = percent_decode(key).map_err(|message| ParseError::At {
        file: file
            .map(|path| path.display().to_string())
            .unwrap_or_else(|| "<module>".to_string()),
        line,
        message,
    })?;
    let value = percent_decode(value).map_err(|message| ParseError::At {
        file: file
            .map(|path| path.display().to_string())
            .unwrap_or_else(|| "<module>".to_string()),
        line,
        message,
    })?;
    let key = validate_argument_key(&key, file, line)?;
    Ok((key, value))
}

fn validate_argument_key(
    key: &str,
    file: Option<&PathBuf>,
    line: usize,
) -> Result<String, ParseError> {
    if key.is_empty()
        || !key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        || key.eq_ignore_ascii_case("APPEND")
        || key.eq_ignore_ascii_case("INSERT")
    {
        return Err(ParseError::At {
            file: file
                .map(|path| path.display().to_string())
                .unwrap_or_else(|| "<module>".to_string()),
            line,
            message: format!("invalid module argument name `{key}`"),
        });
    }
    Ok(key.to_string())
}

/// Current and legacy placeholders for a case-sensitive parameter name.
pub fn module_argument_placeholders(key: &str) -> [String; 2] {
    [format!("{{{{{{{key}}}}}}}"), format!("%{key}%")]
}

fn substitute_module_arguments(text: &str, arguments: &BTreeMap<String, String>) -> String {
    let mut out = text.to_string();
    for (key, value) in arguments {
        for placeholder in module_argument_placeholders(key) {
            out = out.replace(&placeholder, value);
        }
    }
    out
}

fn is_spike_managed_policy_module(module: &Profile) -> bool {
    module.meta.iter().any(|item| {
        item.key.eq_ignore_ascii_case("spike-managed-client-policy")
            && matches!(
                item.value.trim().to_ascii_lowercase().as_str(),
                "1" | "true"
            )
    })
}

fn validate_module_sections(
    module: &Profile,
    allow_profile_policies: bool,
) -> Result<(), ParseError> {
    for section in &module.sections {
        if section.name.eq_ignore_ascii_case("Proxy")
            || section.name.eq_ignore_ascii_case("Proxy Group")
        {
            return Err(section_error(
                section,
                "modules cannot adjust [Proxy] or [Proxy Group] sections",
            ));
        }
        if section.name.eq_ignore_ascii_case(MODULE_SECTION) {
            return Err(section_error(
                section,
                "nested [Module] sections are not supported in .sgmodule files",
            ));
        }
        if section.name.eq_ignore_ascii_case("MITM") {
            for entry in &section.entries {
                if let Entry::KeyValue {
                    key, line, file, ..
                } = entry
                    && !key.eq_ignore_ascii_case("hostname")
                    && !key.eq_ignore_ascii_case("skip-server-cert-verify")
                {
                    return Err(ParseError::At {
                        file: file
                            .as_ref()
                            .map(|path| path.display().to_string())
                            .unwrap_or_else(|| "<module>".to_string()),
                        line: *line,
                        message: format!(
                            "modules may only adjust MITM hostname and skip-server-cert-verify, not `{key}`"
                        ),
                    });
                }
            }
        }
        if section.name.eq_ignore_ascii_case("Rule") {
            for entry in &section.entries {
                if let Entry::List {
                    value, line, file, ..
                } = entry
                {
                    let rule = parse_rule_line(value).map_err(|error| ParseError::At {
                        file: file
                            .as_ref()
                            .map(|path| path.display().to_string())
                            .unwrap_or_else(|| "<module>".to_string()),
                        line: *line,
                        message: error,
                    })?;
                    let policy = rule.policy.as_deref().unwrap_or("");
                    if !allow_profile_policies && !matches_internal_rule_policy(policy) {
                        return Err(ParseError::At {
                            file: file
                                .as_ref()
                                .map(|path| path.display().to_string())
                                .unwrap_or_else(|| "<module>".to_string()),
                            line: *line,
                            message: format!(
                                "module rule policy `{policy}` is not allowed; use DIRECT, REJECT, or REJECT-TINYGIF"
                            ),
                        });
                    }
                }
            }
        }
        if !is_supported_module_section(section) {
            return Err(section_error(
                section,
                format!("section [{}] is not supported in modules", section.raw_name),
            ));
        }
    }
    Ok(())
}

fn is_supported_module_section(section: &Section) -> bool {
    if section.name.eq_ignore_ascii_case("General")
        || section.name.eq_ignore_ascii_case("MITM")
        || section.name.eq_ignore_ascii_case("WireGuard")
        || section.name.eq_ignore_ascii_case("Ruleset")
        || section.name.eq_ignore_ascii_case("Rule")
        || section.name.eq_ignore_ascii_case("Script")
        || section.name.eq_ignore_ascii_case("URL Rewrite")
        || section.name.eq_ignore_ascii_case("IP Rewrite")
        || section.name.eq_ignore_ascii_case("Header Rewrite")
        || section.name.eq_ignore_ascii_case("Host")
        || section.name.eq_ignore_ascii_case("Panel")
        || is_whole_section_replacement(section)
    {
        return true;
    }
    false
}

fn matches_internal_rule_policy(policy: &str) -> bool {
    policy.eq_ignore_ascii_case("DIRECT")
        || policy.eq_ignore_ascii_case("REJECT")
        || policy.eq_ignore_ascii_case("REJECT-TINYGIF")
}

fn section_error(section: &Section, message: impl Into<String>) -> ParseError {
    ParseError::At {
        file: section
            .file
            .as_ref()
            .map(|path| path.display().to_string())
            .unwrap_or_else(|| "<module>".to_string()),
        line: section.line,
        message: message.into(),
    }
}

#[cfg(test)]
fn merge_module(profile: &mut Profile, module: Profile) -> Result<(), ParseError> {
    merge_module_with_offsets(profile, module, &mut BTreeMap::new())
}

/// Apply one parsed module layer without file access or argument expansion.
#[doc(hidden)]
pub fn apply_module_layer(mut profile: Profile, module: Profile) -> Result<Profile, ParseError> {
    validate_module_sections(&module, is_spike_managed_policy_module(&module))?;
    merge_module_with_offsets(&mut profile, module, &mut BTreeMap::new())?;
    Ok(profile)
}

fn merge_module_with_offsets(
    profile: &mut Profile,
    module: Profile,
    prepend_offsets: &mut BTreeMap<(String, Option<String>), usize>,
) -> Result<(), ParseError> {
    // Remove earlier layers once, preserving all blocks of this module's section.
    profile.sections.retain(|existing| {
        !is_whole_section_replacement(existing)
            || !module
                .sections
                .iter()
                .any(|section| section.name.eq_ignore_ascii_case(&existing.name))
    });
    let requirement_offset = profile.include_requirements.len();
    profile
        .include_requirements
        .extend(
            module
                .include_requirements
                .into_iter()
                .map(|mut requirement| {
                    requirement.parent = requirement.parent.map(|index| index + requirement_offset);
                    requirement
                }),
        );
    for section in module.sections {
        if is_whole_section_replacement(&section) {
            profile.sections.push(section);
        } else if is_key_value_merge_section(&section) {
            merge_key_value_section(profile, section)?;
        } else {
            prepend_section_entries(profile, section, prepend_offsets);
        }
    }
    Ok(())
}

fn is_whole_section_replacement(section: &Section) -> bool {
    section.name.eq_ignore_ascii_case("MTProto")
        || section.name.eq_ignore_ascii_case("Snell Server")
}

fn is_key_value_merge_section(section: &Section) -> bool {
    section.name.eq_ignore_ascii_case("General")
        || section.name.eq_ignore_ascii_case("MITM")
        || section.name.eq_ignore_ascii_case("WireGuard")
}

fn merge_key_value_section(
    profile: &mut Profile,
    module_section: Section,
) -> Result<(), ParseError> {
    let section_name = module_section.name.clone();
    let target = ensure_section(profile, &module_section);
    for entry in module_section.entries {
        if matches!(entry, Entry::Comment { .. }) {
            target.entries.push(entry);
            continue;
        }
        let (key, value, requirement, line, file, raw, module) = match entry {
            Entry::KeyValue {
                key,
                value,
                requirement,
                line,
                file,
                raw,
                module,
            } => (key, value, requirement, line, file, raw, module),
            unsupported => {
                return Err(ParseError::At {
                    file: unsupported
                        .file()
                        .map(|path| path.display().to_string())
                        .unwrap_or_else(|| "<module>".to_string()),
                    line: unsupported.line(),
                    message: format!(
                        "[{section_name}] module entries must use `key = value` syntax"
                    ),
                });
            }
        };
        let op = MergeValue::parse(&value);
        let existing_index = target.entries.iter().rposition(|entry| match entry {
            Entry::KeyValue { key: existing, .. } => existing.eq_ignore_ascii_case(&key),
            _ => false,
        });
        let merged_value = match (op, existing_index) {
            (MergeValue::Override(value), _) => value.to_string(),
            (MergeValue::Append(value), Some(index)) => {
                let existing = key_value_at(&target.entries[index]);
                append_value(existing, value)
            }
            (MergeValue::Insert(value), Some(index)) => {
                let existing = key_value_at(&target.entries[index]);
                insert_value(value, existing)
            }
            (MergeValue::Append(value) | MergeValue::Insert(value), None) => value.to_string(),
        };
        let new_entry = Entry::KeyValue {
            module,
            key,
            value: merged_value,
            requirement,
            line,
            file,
            raw,
        };
        if let Some(index) = existing_index {
            target.entries[index] = new_entry;
        } else {
            target.entries.push(new_entry);
        }
    }
    Ok(())
}

fn prepend_section_entries(
    profile: &mut Profile,
    module_section: Section,
    prepend_offsets: &mut BTreeMap<(String, Option<String>), usize>,
) {
    let key = (
        normalize_section_name(&module_section.name).to_ascii_lowercase(),
        module_section.arg.clone(),
    );
    let offset = prepend_offsets.entry(key).or_default();
    let target = ensure_section(profile, &module_section);
    let added = module_section.entries.len();
    target
        .entries
        .splice(*offset..*offset, module_section.entries);
    *offset += added;
}

fn ensure_section<'a>(profile: &'a mut Profile, section: &Section) -> &'a mut Section {
    if let Some(index) = profile.sections.iter().position(|existing| {
        existing.name.eq_ignore_ascii_case(&section.name) && existing.arg == section.arg
    }) {
        return &mut profile.sections[index];
    }
    profile.sections.push(Section {
        raw_name: section.raw_name.clone(),
        name: normalize_section_name(&section.name),
        arg: section.arg.clone(),
        kind: classify_section(&section.name),
        entries: Vec::new(),
        line: section.line,
        file: section.file.clone(),
    });
    profile.sections.last_mut().expect("just pushed section")
}

#[derive(Debug, Clone, Copy)]
enum MergeValue<'a> {
    Override(&'a str),
    Append(&'a str),
    Insert(&'a str),
}

impl<'a> MergeValue<'a> {
    fn parse(value: &'a str) -> Self {
        let trimmed = value.trim_start();
        if let Some(rest) = strip_merge_token(trimmed, "%APPEND%") {
            Self::Append(rest.trim_start())
        } else if let Some(rest) = strip_merge_token(trimmed, "%INSERT%") {
            Self::Insert(rest.trim_start())
        } else {
            Self::Override(value)
        }
    }
}

fn strip_merge_token<'a>(value: &'a str, token: &str) -> Option<&'a str> {
    if value.len() >= token.len() && value[..token.len()].eq_ignore_ascii_case(token) {
        Some(&value[token.len()..])
    } else {
        None
    }
}

fn key_value_at(entry: &Entry) -> &str {
    match entry {
        Entry::KeyValue { value, .. } => value,
        _ => "",
    }
}

fn append_value(existing: &str, addition: &str) -> String {
    if existing.trim().is_empty() {
        addition.to_string()
    } else if addition.trim().is_empty() {
        existing.to_string()
    } else {
        format!("{}, {}", existing.trim_end(), addition.trim_start())
    }
}

fn insert_value(addition: &str, existing: &str) -> String {
    if existing.trim().is_empty() {
        addition.to_string()
    } else if addition.trim().is_empty() {
        existing.to_string()
    } else {
        format!("{}, {}", addition.trim_end(), existing.trim_start())
    }
}

fn percent_decode(input: &str) -> Result<String, String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            b'%' => {
                if index + 2 >= bytes.len() {
                    return Err("invalid percent escape in module arguments".to_string());
                }
                let hi = hex(bytes[index + 1])?;
                let lo = hex(bytes[index + 2])?;
                out.push((hi << 4) | lo);
                index += 3;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| "module arguments must be UTF-8".to_string())
}

fn hex(byte: u8) -> Result<u8, String> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err("invalid percent escape in module arguments".to_string()),
    }
}

fn looks_like_url(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    lower.starts_with("http://") || lower.starts_with("https://")
}

fn display_resource_url(value: &str) -> String {
    value.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn planned_module_expands_nested_sources_without_files() {
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let dir = Cleanup(temp_dir("planned-includes").canonicalize().unwrap());
        let module = dir.0.join("Copy.sgmodule");
        let child = dir.0.join("child.conf");
        let leaf = dir.0.join("leaf.conf");
        let text = "#!arguments=mtu=1280\n[WireGuard Copy]\nmtu = %mtu% #!MACOS-ONLY\n#!include child.conf #!IOS-ONLY\n";
        let child_text =
            "[WireGuard Copy]\ndns-server = %APPEND% 192.0.2.1\n#!include leaf.conf #!TVOS-ONLY\n";
        let leaf_text = "[WireGuard Copy]\ndns-server = %INSERT% 192.0.2.2\n";
        let sources = std::collections::HashMap::from([
            (child.clone(), child_text.to_string()),
            (leaf.clone(), leaf_text.to_string()),
        ]);
        let arguments = BTreeMap::from([("mtu".to_string(), "1300".to_string())]);
        let options = ParseOptions {
            keep_comments: true,
            ..Default::default()
        };
        let planned = parse_planned_module_source_with_arguments(
            text,
            &module,
            &options,
            &arguments,
            sources.clone(),
        )
        .unwrap();
        assert!(!module.exists() && !child.exists() && !leaf.exists());
        assert_eq!(planned.include_requirements[1].parent, Some(0));
        assert_eq!(planned.include_requirements[0].requirement, "#!IOS-ONLY");
        assert_eq!(planned.include_requirements[1].requirement, "#!TVOS-ONLY");
        assert_eq!(
            planned.sections[0].file.as_ref(),
            Some(&module_editor_source_origin(
                &module,
                &expand_module_source_arguments(text, &module, &options, &arguments).unwrap()
            ))
        );
        let values = |profile: &Profile| {
            profile
                .sections
                .iter()
                .flat_map(|section| &section.entries)
                .filter_map(|entry| match entry {
                    Entry::KeyValue {
                        key,
                        value,
                        requirement,
                        ..
                    } => Some((key.clone(), value.clone(), requirement.clone())),
                    _ => None,
                })
                .collect::<Vec<_>>()
        };
        assert!(
            values(&planned)
                .iter()
                .any(|(key, value, _)| key == "mtu" && value == "1300")
        );
        let mut missing = sources.clone();
        missing.remove(&leaf);
        assert!(
            parse_planned_module_source_with_arguments(
                text, &module, &options, &arguments, missing
            )
            .is_err()
        );
        assert!(
            parse_planned_module_source_with_arguments(
                "[Tailscale Copy]\nmtu = 1280\n",
                &module,
                &options,
                &BTreeMap::new(),
                sources.clone()
            )
            .is_err()
        );
        let mut cycle = sources;
        cycle.insert(
            leaf.clone(),
            "[WireGuard Copy]\n#!include child.conf\n".into(),
        );
        assert!(
            parse_planned_module_source_with_arguments(text, &module, &options, &arguments, cycle)
                .is_err()
        );
        fs::write(&module, text).unwrap();
        fs::write(&child, child_text).unwrap();
        fs::write(&leaf, leaf_text).unwrap();
        let ordinary =
            parse_module_source_with_arguments(text, &module, &options, &arguments).unwrap();
        assert_eq!(format!("{planned:?}"), format!("{ordinary:?}"));
        assert_eq!(values(&planned), values(&ordinary));
        assert_eq!(
            planned
                .include_requirements
                .iter()
                .map(|scope| (&scope.requirement, scope.parent))
                .collect::<Vec<_>>(),
            ordinary
                .include_requirements
                .iter()
                .map(|scope| (&scope.requirement, scope.parent))
                .collect::<Vec<_>>()
        );
        let options = ParseOptions::default();
        let planned = parse_planned_module_source_with_arguments(
            text,
            &module,
            &options,
            &arguments,
            std::collections::HashMap::from([
                (child, child_text.to_string()),
                (leaf, leaf_text.to_string()),
            ]),
        )
        .unwrap();
        let ordinary =
            parse_module_source_with_arguments(text, &module, &options, &arguments).unwrap();
        assert_eq!(format!("{planned:?}"), format!("{ordinary:?}"));
    }

    #[test]
    fn module_merge_retains_include_condition_diagnostics() {
        let options = ParseOptions {
            expand_includes: false,
            ..Default::default()
        };
        let mut profile =
            parse_str("[Rule]\n#!include root.conf #!MACOS-ONLY\n", &options).unwrap();
        let module = parse_str("[Rule]\n#!include module.conf #!IOS-ONLY\n", &options).unwrap();
        merge_module(&mut profile, module).unwrap();
        assert_eq!(
            profile
                .include_requirements
                .iter()
                .map(|r| r.requirement.as_str())
                .collect::<Vec<_>>(),
            ["#!MACOS-ONLY", "#!IOS-ONLY"]
        );
    }

    #[test]
    fn module_merge_rebases_nested_include_condition_parents() {
        let dir = temp_dir("include-scope");
        let root = dir.join("root.conf");
        let module = dir.join("module.conf");
        let child = dir.join("child.conf");
        let leaf = dir.join("leaf.conf");
        fs::write(&root, "[Rule]\n#!include leaf.conf #!MACOS-ONLY\n").unwrap();
        fs::write(&module, "[Rule]\n#!include child.conf #!IOS-ONLY\n").unwrap();
        fs::write(&child, "[Rule]\n#!include leaf.conf #!TVOS-ONLY\n").unwrap();
        fs::write(&leaf, "[Rule]\nFINAL,DIRECT\n").unwrap();
        let options = ParseOptions::default();
        let mut profile = parse_file(&root, &options).unwrap();
        let module = parse_file(&module, &options).unwrap();
        assert_eq!(module.include_requirements[1].parent, Some(0));
        merge_module(&mut profile, module).unwrap();
        assert_eq!(
            profile
                .include_requirements
                .iter()
                .map(|r| r.parent)
                .collect::<Vec<_>>(),
            [None, None, Some(1)]
        );
        for scope in &profile.include_requirements {
            assert_eq!(scope.entries, [(leaf.clone(), 2)]);
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn source_info_preserves_conditions_and_decodes_parameter_defaults_without_expansion() {
        let info = inspect_module_source("#!name=Example\n#!desc=Mock module\n#!system=ios\n#!requirement=CORE_VERSION>=99999\n#!arguments=host=ads.example.test&value=one%2Ctwo%3Dthree&empty=\n[Script]\n#!include missing.dconf\n").unwrap();
        assert_eq!(info.name.as_deref(), Some("Example"));
        assert_eq!(info.system.as_deref(), Some("ios"));
        assert_eq!(info.requirement.as_deref(), Some("CORE_VERSION>=99999"));
        assert_eq!(info.arguments["value"], "one,two=three");
        assert_eq!(info.arguments["empty"], "");
        assert_eq!(info.argument_names, ["host", "value", "empty"]);
        assert_eq!(
            info.headers
                .iter()
                .map(|field| (field.key.as_str(), field.value.as_str()))
                .collect::<Vec<_>>(),
            [
                ("name", "Example"),
                ("desc", "Mock module"),
                ("system", "ios"),
                ("requirement", "CORE_VERSION>=99999"),
                (
                    "arguments",
                    "host=ads.example.test&value=one%2Ctwo%3Dthree&empty="
                ),
            ]
        );
        let conditional = "#!requirement = CORE_VERSION>=99999\n#!REQUIREMENT CORE_VERSION>=1\n[Script]\n#!REQUIREMENT CORE_VERSION>=99999 Example = true\n";
        let parsed = parse_str(conditional, &ParseOptions::default()).unwrap();
        assert_eq!(parsed.meta.len(), 1);
        assert_eq!(
            inspect_module_source(conditional)
                .unwrap()
                .requirement
                .as_deref(),
            Some("CORE_VERSION>=99999")
        );
        assert!(
            matches!(&parsed.first_section("Script").unwrap().entries[0], Entry::Named{requirement:Some(condition),..} if condition == "#!REQUIREMENT CORE_VERSION>=99999")
        );
        for arguments in [
            BTreeMap::from([("APPEND".into(), "value".into())]),
            BTreeMap::from([("bad-key".into(), "value".into())]),
            BTreeMap::from([("value".into(), "\0".into())]),
            BTreeMap::from([("value".into(), "x".repeat(64 * 1024))]),
        ] {
            assert!(validate_module_argument_overrides(&arguments).is_err());
        }
    }
    use crate::profile::{Entry, ParseOptions, parse_file};

    #[test]
    fn current_arguments_preserve_literal_values_and_replace_only_declared_names() {
        let source = "#!arguments= host : default.example.test , url:https://assets.example.test:8443/%E4%B8%AD,empty\n#!arguments-desc=Choose a host\n[Host]\n{{{host}}} = 192.0.2.1\n%host% = 192.0.2.2\n[Script]\nMock = type=generic,script-path={{{url}}},argument=\"{{{empty}}} {{{missing}}} %missing% {{{HOST}}}\"\n";
        let info = inspect_module_source(source).unwrap();
        assert_eq!(info.arguments_description.as_deref(), Some("Choose a host"));
        assert_eq!(info.arguments["host"], "default.example.test");
        assert_eq!(
            info.arguments["url"],
            "https://assets.example.test:8443/%E4%B8%AD"
        );
        assert_eq!(info.arguments["empty"], "");
        let expanded = expand_module_source_arguments(
            source,
            Path::new("Module.sgmodule"),
            &ParseOptions::default(),
            &BTreeMap::from([
                ("host".into(), "override.example.test".into()),
                ("missing".into(), "ignored".into()),
            ]),
        )
        .unwrap();
        assert!(expanded.contains("override.example.test = 192.0.2.1"));
        assert!(expanded.contains("override.example.test = 192.0.2.2"));
        assert!(expanded.contains("script-path=https://assets.example.test:8443/%E4%B8%AD"));
        assert!(expanded.contains("argument=\" {{{missing}}} %missing% {{{HOST}}}\""));
        parse_module_source_with_arguments(
            source,
            Path::new("Module.sgmodule"),
            &ParseOptions::default(),
            &BTreeMap::new(),
        )
        .unwrap();
        assert_eq!(
            module_argument_placeholders("host"),
            ["{{{host}}}", "%host%"]
        );
    }

    #[test]
    fn current_argument_edits_preserve_other_defaults_and_line_endings() {
        let source = "#!arguments=path:Shadow.conf\r\n#!arguments=path:Old.conf, url:https://assets.example.test:8443/%E4%B8%AD,empty\r\n[Rule]\r\nRULE-SET,{{{path}}},DIRECT\r\n";
        let updated = update_module_default_argument(source, "path", "New.conf").unwrap();
        assert_eq!(
            updated,
            source.replacen("path:Old.conf", "path:New.conf", 1)
        );
        assert_eq!(
            inspect_module_source(&updated).unwrap().arguments["path"],
            "New.conf"
        );
        assert_eq!(
            update_module_default_argument(source, "empty", "https://a.example.test:8443/x")
                .unwrap(),
            source.replacen(",empty\r\n", ",empty:https://a.example.test:8443/x\r\n", 1)
        );
        for value in ["one,two", "one\ntwo", "one\rtwo", " leading", "trailing "] {
            assert!(
                update_module_default_argument(source, "path", value).is_err(),
                "{value}"
            );
        }
    }

    #[test]
    fn argument_syntax_detection_retains_legacy_query_decoding() {
        for source in [
            "#!arguments=url=https://a.example.test:8443/x\n",
            "#!arguments=url=https%3A%2F%2Fa.example.test%3A8443%2Fx&empty=\n",
        ] {
            assert_eq!(
                inspect_module_source(source).unwrap().arguments["url"],
                "https://a.example.test:8443/x"
            );
        }
        let info =
            inspect_module_source("#!arguments=url:https://a.example.test/x?q=value,empty\n")
                .unwrap();
        assert_eq!(info.arguments["url"], "https://a.example.test/x?q=value");
    }

    #[test]
    fn argument_source_updates_preserve_duplicate_defaults_and_encoded_pairs() {
        let source = "#!arguments=path=Shadow.conf\r\n#!arguments=%70ath=Old+Name.conf&other=keep%2Bvalue\r\n[Rule]\r\nRULE-SET,%path%,DIRECT # keep\r\n";
        let updated = update_module_default_argument(source, "path", "New Name.conf").unwrap();
        assert_eq!(
            updated,
            "#!arguments=path=Shadow.conf\r\n#!arguments=%70ath=New+Name.conf&other=keep%2Bvalue\r\n[Rule]\r\nRULE-SET,%path%,DIRECT # keep\r\n"
        );
        assert_eq!(
            inspect_module_source(&updated).unwrap().arguments["path"],
            "New Name.conf"
        );
        assert_eq!(
            update_module_default_argument("#!arguments=empty\n", "empty", "new").unwrap(),
            "#!arguments=empty:new\n"
        );
        assert!(update_module_default_argument(source, "missing", "new").is_err());
    }

    #[test]
    fn declaration_argument_updates_target_last_assignment_and_keep_other_tokens() {
        let source = "[Module]\r\nOld.conf = Rules.sgmodule, path=Shadow.conf, path = Old.conf, other=Old.conf # Old.conf\r\nOther = Other.sgmodule, path=Old.conf\r\n";
        let updated = update_module_declaration_argument(source, 2, "path", "New.conf").unwrap();
        assert_eq!(
            updated,
            "[Module]\r\nOld.conf = Rules.sgmodule, path=Shadow.conf, path = New.conf, other=Old.conf # Old.conf\r\nOther = Other.sgmodule, path=Old.conf\r\n"
        );
        for value in [
            "New.conf,extra=value",
            "New.conf # hidden",
            "New.conf\n[Rule]",
        ] {
            assert!(
                update_module_declaration_argument(source, 2, "path", value).is_err(),
                "{value}"
            );
        }
        assert!(update_module_declaration_argument(source, 1, "path", "New.conf").is_err());
    }

    #[test]
    fn physical_declaration_access_does_not_resolve_sibling_includes() {
        let source =
            "[Module]\n#!include missing.conf\nHere = Local.sgmodule, path=Old.conf # keep\n";
        assert_eq!(
            read_module_declaration_arguments(source, 3).unwrap()["path"],
            "Old.conf"
        );
        let updated = update_module_declaration_argument(source, 3, "path", "New.conf").unwrap();
        assert_eq!(
            updated,
            "[Module]\n#!include missing.conf\nHere = Local.sgmodule, path=New.conf # keep\n"
        );
        assert_eq!(
            read_module_declaration_arguments(&updated, 3).unwrap()["path"],
            "New.conf"
        );
        assert!(read_module_declaration_arguments(source, 2).is_err());
    }
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(name: &str) -> PathBuf {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("spike-module-{name}-{unique}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn key_value<'a>(profile: &'a Profile, section: &str, key: &str) -> &'a str {
        profile
            .first_section(section)
            .unwrap_or_else(|| panic!("missing section {section}"))
            .entries
            .iter()
            .find_map(|entry| match entry {
                Entry::KeyValue {
                    key: existing,
                    value,
                    ..
                } if existing.eq_ignore_ascii_case(key) => Some(value.as_str()),
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing key {key}"))
    }

    fn list_values<'a>(profile: &'a Profile, section: &str) -> Vec<&'a str> {
        profile
            .first_section(section)
            .unwrap_or_else(|| panic!("missing section {section}"))
            .entries
            .iter()
            .filter_map(|entry| match entry {
                Entry::List { value, .. } => Some(value.as_str()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn editor_module_origins_distinguish_equal_values_with_different_annotations() {
        let path = Path::new("Feature.sgmodule");
        let text = "#!arguments=label=default\r\n[WireGuard shared]\r\nmtu = 1340 # %label%\r\n";
        let options = ParseOptions {
            keep_comments: true,
            expand_includes: false,
            ..Default::default()
        };
        let mut origins = Vec::new();
        let mut documents = Vec::new();
        let mut merged = parse_str("[WireGuard shared]\r\nmtu = 1280\r\n", &options).unwrap();
        for label in ["first", "second"] {
            let arguments = BTreeMap::from([("label".into(), label.into())]);
            let expanded =
                expand_module_source_arguments(text, path, &options, &arguments).unwrap();
            let parsed =
                parse_module_source_with_arguments(text, path, &options, &arguments).unwrap();
            let origin = module_editor_source_origin(path, &expanded);
            let section = parsed.first_section("WireGuard").unwrap();
            assert_eq!(section.file.as_ref(), Some(&origin));
            assert!(
                section
                    .entries
                    .iter()
                    .all(|entry| entry.file() == Some(&origin))
            );
            let runtime = parse_module_source_with_arguments(
                text,
                path,
                &ParseOptions::default(),
                &arguments,
            )
            .unwrap();
            assert_eq!(
                runtime.first_section("WireGuard").unwrap().file.as_deref(),
                Some(Path::new("<string>"))
            );
            origins.push(origin.clone());
            documents.push(super::super::PolicyFileEdit {
                path: origin,
                original: expanded.clone(),
                source: expanded,
            });
            merge_module(&mut merged, parsed).unwrap();
        }
        assert_ne!(origins[0], origins[1]);
        let copy = super::super::materialize_wireguard_profile_fragment(
            &merged,
            &documents,
            "shared",
            "Independent",
        )
        .unwrap();
        assert!(copy.contains("mtu = 1340 # second\r\n"));
        assert!(!copy.contains("# first"));
    }

    #[test]
    fn comment_preserving_key_value_modules_match_runtime_values() {
        let base = "[WireGuard shared]\n# root\nmtu = 1280\ndns-server = 192.0.2.1\n[General]\nloglevel = notify\n[MITM]\nhostname = api.example.test\n";
        let overlay = "[WireGuard shared]\n# module\nmtu = 1300 # override\ndns-server = %APPEND% 192.0.2.2\n[General]\n# general\nloglevel = debug\n[MITM]\n# mitm\nhostname = %INSERT% ads.example.test\n";
        let mut outputs = Vec::new();
        for keep_comments in [false, true] {
            let options = ParseOptions {
                keep_comments,
                expand_includes: false,
                ..Default::default()
            };
            let mut profile = parse_str(base, &options).unwrap();
            merge_module(&mut profile, parse_str(overlay, &options).unwrap()).unwrap();
            if keep_comments {
                assert!(profile.sections.iter().all(|section| {
                    section
                        .entries
                        .iter()
                        .any(|entry| matches!(entry, Entry::Comment { .. }))
                }));
                for section in &mut profile.sections {
                    section
                        .entries
                        .retain(|entry| !matches!(entry, Entry::Comment { .. }));
                }
            }
            outputs.push(format!("{profile:?}"));
        }
        assert_eq!(outputs[0], outputs[1]);
    }

    #[test]
    fn key_value_module_sections_reject_bare_entries() {
        let options = ParseOptions {
            expand_includes: false,
            ..Default::default()
        };
        let mut profile = parse_str("[General]\nloglevel = notify\n", &options).unwrap();
        let module = parse_str("[General]\nunsupported bare entry\n", &options).unwrap();

        let error = merge_module(&mut profile, module).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("[General] module entries must use `key = value` syntax")
        );
    }

    #[test]
    fn loaded_entries_keep_module_instance_ownership_across_shared_includes_and_overrides() {
        let dir = temp_dir("entry-provenance");
        let profile_path = dir.join("profile.conf");
        let shared = dir.join("shared.inc");
        fs::write(
            &shared,
            "[Rule]\nRULE-SET,https://sets.example.test/shared.list,DIRECT\n",
        )
        .unwrap();
        fs::write(
            dir.join("feature.sgmodule"),
            "#!name=Display title\n#!arguments=scope:default\n#!MACOS-ONLY\n\
             [General]\ngeoip-maxmind-url=https://geo.example.test/{{{scope}}}.mmdb\n\
             [Script]\n{{{scope}}}=generic,script-path=https://scripts.example.test/shared.js\n\
             [Rule]\n#!include shared.inc\n",
        )
        .unwrap();
        fs::write(
            &profile_path,
            "[General]\ngeoip-maxmind-url=https://geo.example.test/base.mmdb\nskip-proxy=local.example.test\n\
             [Module]\nAlpha=feature.sgmodule,scope=alpha\nBeta=feature.sgmodule,scope=beta\n\
             [Rule]\n#!include shared.inc\nFINAL,DIRECT\n",
        ).unwrap();
        let options = ParseOptions::default();
        let parsed = parse_file(&profile_path, &options).unwrap();
        assert!(
            parsed
                .sections
                .iter()
                .flat_map(|s| &s.entries)
                .all(|entry| entry.module().is_none())
        );
        let applied =
            apply_profile_modules_with_installs(parsed, &profile_path, &options, None).unwrap();
        let rules = &applied.first_section("Rule").unwrap().entries;
        assert_eq!(
            rules.iter().map(Entry::module).collect::<Vec<_>>(),
            [Some("Alpha"), Some("Beta"), None, None]
        );
        for entry in &rules[..3] {
            assert_eq!(entry.file(), Some(&shared));
            assert_eq!(entry.line(), 2);
        }
        let general = &applied.first_section("General").unwrap().entries;
        assert_eq!(general[0].module(), Some("Beta"));
        assert_eq!(
            key_value(&applied, "General", "geoip-maxmind-url"),
            "https://geo.example.test/beta.mmdb"
        );
        assert_eq!(general[1].module(), None);
        let scripts = &applied.first_section("Script").unwrap().entries;
        assert_eq!(
            scripts.iter().map(Entry::module).collect::<Vec<_>>(),
            [Some("Alpha"), Some("Beta")]
        );
        let clone = applied.clone();
        assert_eq!(
            clone.first_section("Rule").unwrap().entries[0].module(),
            Some("Alpha")
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn planned_module_sources_keep_instance_ownership_without_rewriting_files() {
        let dir = temp_dir("planned-entry-provenance").canonicalize().unwrap();
        let profile_path = dir.join("profile.conf");
        let module_path = dir.join("feature.sgmodule");
        let original = "[General]\nloglevel=warn\n[Rule]\nDOMAIN,old.example.test,DIRECT\n";
        fs::write(&module_path, original).unwrap();
        fs::write(
            &profile_path,
            "[Module]\nAlias=feature.sgmodule\n[Rule]\nFINAL,DIRECT\n",
        )
        .unwrap();
        let options = ParseOptions {
            keep_comments: true,
            ..Default::default()
        };
        let parsed = parse_file(&profile_path, &options).unwrap();
        let include = dir.join("planned.inc");
        let sources = BTreeMap::from([
            (
                module_path.canonicalize().unwrap(),
                "#!REQUIREMENT IOS\n[General]\nloglevel=debug\n[Rule]\n#!include planned.inc\n"
                    .into(),
            ),
            (
                include.clone(),
                "[Rule]\nDOMAIN,planned.example.test,DIRECT\n".into(),
            ),
        ]);
        let applied = apply_profile_modules_with_planned_sources(
            parsed,
            &profile_path,
            &options,
            None,
            &BTreeMap::new(),
            &BTreeMap::new(),
            &sources,
        )
        .unwrap();
        assert_eq!(
            applied.first_section("General").unwrap().entries[0].module(),
            Some("Alias")
        );
        let rules = &applied.first_section("Rule").unwrap().entries;
        assert_eq!(rules[0].module(), Some("Alias"));
        assert_eq!(rules[0].file(), Some(&include));
        assert_eq!(rules[1].module(), None);
        assert_eq!(key_value(&applied, "General", "loglevel"), "debug");
        assert_eq!(fs::read_to_string(&module_path).unwrap(), original);
        assert!(!include.exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn local_module_overlays_key_values_and_prepends_rules() {
        let dir = temp_dir("overlay");
        let profile_path = dir.join("profile.conf");
        fs::write(
            dir.join("feature.sgmodule"),
            "#!name=Feature\n\
             #!arguments=host=ads.example.test\n\
             [General]\n\
             always-real-ip = %APPEND% %host%\n\
             [MITM]\n\
             hostname = %INSERT% %host%\n\
             [Rule]\n\
             DOMAIN,%host%,REJECT\n",
        )
        .unwrap();
        fs::write(
            &profile_path,
            "[General]\n\
             always-real-ip = api.example.test\n\
             [MITM]\n\
             hostname = base.example.test\n\
             [Module]\n\
             Feature = feature.sgmodule, host=blocked.example.test\n\
             [Rule]\n\
             FINAL,DIRECT\n",
        )
        .unwrap();

        let parsed = parse_file(&profile_path, &ParseOptions::default()).unwrap();
        let applied = apply_profile_modules_with_installs(
            parsed,
            &profile_path,
            &ParseOptions::default(),
            None,
        )
        .unwrap();

        assert!(applied.first_section("Module").is_none());
        assert_eq!(
            key_value(&applied, "General", "always-real-ip"),
            "api.example.test, blocked.example.test"
        );
        assert_eq!(
            key_value(&applied, "MITM", "hostname"),
            "blocked.example.test, base.example.test"
        );
        assert_eq!(
            list_values(&applied, "Rule"),
            vec!["DOMAIN,blocked.example.test,REJECT", "FINAL,DIRECT"]
        );
    }

    #[test]
    fn module_system_matches_only_the_build_platform() {
        let mac = cfg!(target_os = "macos");
        assert_eq!(module_system_excludes_current_platform("mac"), !mac);
        assert_eq!(module_system_excludes_current_platform("macOS, ios"), !mac);
        assert!(module_system_excludes_current_platform("ios"));
        assert!(module_system_excludes_current_platform("tvos"));
        assert!(!module_system_excludes_current_platform(" "));
    }

    #[test]
    fn runtime_loads_skip_modules_for_other_systems() {
        let dir = temp_dir("system");
        let profile_path = dir.join("profile.conf");
        fs::write(
            dir.join("ios.sgmodule"),
            "#!system=ios\n[Rule]\nDOMAIN,ios.example.test,REJECT\n[Unsupported]\nkey = value\n",
        )
        .unwrap();
        fs::write(
            dir.join("mac.sgmodule"),
            "#!system=mac\n[Rule]\nDOMAIN,mac.example.test,REJECT\n",
        )
        .unwrap();
        fs::write(
            dir.join("any.sgmodule"),
            "[Rule]\nDOMAIN,any.example.test,REJECT\n",
        )
        .unwrap();
        fs::write(
            &profile_path,
            "[Module]\nIOS = ios.sgmodule\nMac = mac.sgmodule\nAny = any.sgmodule\n\
             [Rule]\nFINAL,DIRECT\n",
        )
        .unwrap();
        let options = ParseOptions {
            current_platform_only: true,
            ..Default::default()
        };

        let parsed = parse_file(&profile_path, &options).unwrap();
        let applied =
            apply_profile_modules_with_installs(parsed, &profile_path, &options, None).unwrap();
        let mut expected = Vec::new();
        if cfg!(target_os = "macos") {
            expected.push("DOMAIN,mac.example.test,REJECT");
        }
        expected.extend(["DOMAIN,any.example.test,REJECT", "FINAL,DIRECT"]);
        assert_eq!(list_values(&applied, "Rule"), expected);

        // Editors keep every module, so the invalid iOS module still fails.
        let parsed = parse_file(&profile_path, &ParseOptions::default()).unwrap();
        assert!(
            apply_profile_modules_with_installs(
                parsed,
                &profile_path,
                &ParseOptions::default(),
                None
            )
            .is_err()
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn multiple_modules_prepend_in_declaration_order() {
        let options = ParseOptions {
            expand_includes: false,
            ..Default::default()
        };
        let mut profile = parse_str(
            "[General]\nloglevel = notify\n[Rule]\nFINAL,DIRECT\n",
            &options,
        )
        .unwrap();
        let first = parse_str(
            "[General]\nloglevel = info\n[Rule]\nDOMAIN,first.example.test,REJECT\n",
            &options,
        )
        .unwrap();
        let second = parse_str(
            "[General]\nloglevel = debug\n[Rule]\nDOMAIN,second.example.test,REJECT\n",
            &options,
        )
        .unwrap();
        let mut prepend_offsets = BTreeMap::new();

        merge_module_with_offsets(&mut profile, first, &mut prepend_offsets).unwrap();
        merge_module_with_offsets(&mut profile, second, &mut prepend_offsets).unwrap();

        assert_eq!(key_value(&profile, "General", "loglevel"), "debug");
        assert_eq!(
            list_values(&profile, "Rule"),
            vec![
                "DOMAIN,first.example.test,REJECT",
                "DOMAIN,second.example.test,REJECT",
                "FINAL,DIRECT"
            ]
        );
    }

    #[test]
    fn ip_rewrite_modules_prepend_in_declaration_order_and_preserve_ownership() {
        let options = ParseOptions::default();
        let mut profile = parse_str(
            "[IP Rewrite]\n203.0.113.0/24 = drop\n[Rule]\nFINAL,DIRECT\n",
            &options,
        )
        .unwrap();
        let mut first =
            parse_str("[IP Rewrite]\n203.0.113.1 = reflect #!IOS-ONLY\n", &options).unwrap();
        let mut second = parse_str("[IP Rewrite]\n203.0.113.1 = reject\n", &options).unwrap();
        for entry in first.sections.iter_mut().flat_map(|s| &mut s.entries) {
            entry.set_module("First");
        }
        for entry in second.sections.iter_mut().flat_map(|s| &mut s.entries) {
            entry.set_module("Second");
        }
        validate_module_sections(&first, false).unwrap();
        validate_module_sections(&second, false).unwrap();
        let mut offsets = BTreeMap::new();
        merge_module_with_offsets(&mut profile, first, &mut offsets).unwrap();
        merge_module_with_offsets(&mut profile, second, &mut offsets).unwrap();
        assert_eq!(
            list_values(&profile, "IP Rewrite"),
            vec![
                "203.0.113.1 = reflect",
                "203.0.113.1 = reject",
                "203.0.113.0/24 = drop"
            ]
        );
        let entries = &profile.first_section("IP Rewrite").unwrap().entries;
        assert_eq!(entries[0].module(), Some("First"));
        assert_eq!(entries[0].requirement(), Some("#!IOS-ONLY"));
        assert_eq!(entries[1].module(), Some("Second"));
        assert_eq!(entries[2].module(), None);
        let rules = crate::profile::IpRewriteRules::from_profile(&profile).unwrap();
        assert_eq!(
            rules.action_for("203.0.113.1".parse().unwrap()),
            Some(crate::profile::IpRewriteAction::Reflect)
        );
        assert_eq!(
            rules.action_for("203.0.113.2".parse().unwrap()),
            Some(crate::profile::IpRewriteAction::Drop)
        );
    }

    #[test]
    fn panel_modules_prepend_with_their_scripts() {
        let options = ParseOptions::default();
        let mut profile = parse_str(
            "[Panel]\nprofile-panel = title=Profile, content=Static\n[Rule]\nFINAL,DIRECT\n",
            &options,
        )
        .unwrap();
        let mut module = parse_str(
            "[Panel]\nmodule-panel = script-name=module-script, update-interval=60\n\
             [Script]\nmodule-script = type=generic,script-path=module.js\n",
            &options,
        )
        .unwrap();
        for entry in module.sections.iter_mut().flat_map(|s| &mut s.entries) {
            entry.set_module("Panels");
        }
        validate_module_sections(&module, false).unwrap();
        merge_module_with_offsets(&mut profile, module, &mut BTreeMap::new()).unwrap();
        let panels = crate::profile::PanelDefinition::from_profile(&profile).unwrap();
        let names: Vec<_> = panels.iter().map(|panel| panel.name.as_str()).collect();
        assert_eq!(names, ["module-panel", "profile-panel"]);
        assert_eq!(panels[0].script_name.as_deref(), Some("module-script"));
        let entries = &profile.first_section("Panel").unwrap().entries;
        assert_eq!(entries[0].module(), Some("Panels"));
        assert!(profile.first_section("Script").is_some());
    }

    #[test]
    fn server_module_sections_replace_earlier_layers_without_inheriting_keys() {
        let options = ParseOptions::default();
        let base = parse_str(
            "[General]\nloglevel = error\n[MTProto]\ninterface = 127.0.0.1\nport = 1083\nsecret = mock-secret\n[Snell Server]\nport = 6160\npsk = mock-psk\nversion = 1\n[Rule]\nFINAL,DIRECT\n",
            &options,
        ).unwrap();
        let first = parse_str(
            "[MTProto]\nport = 1084\n[Snell Server]\nversion = 6\nmode = unshaped\n",
            &options,
        )
        .unwrap();
        let applied = apply_module_layer(base, first).unwrap();
        for name in ["MTProto", "Snell Server"] {
            assert_eq!(
                applied.sections.iter().filter(|s| s.name == name).count(),
                1
            );
            assert!(applied.first_section(name).unwrap().entries.iter().all(|entry| {
                !matches!(entry, Entry::KeyValue {key, ..} if key == "secret" || key == "psk" || key == "interface")
                    && !matches!(entry, Entry::Named {name, ..} if name == "psk" || name == "port")
            }));
        }
        assert_eq!(key_value(&applied, "MTProto", "port"), "1084");
        let snell_fields = |profile: &Profile| {
            profile
                .first_section("Snell Server")
                .unwrap()
                .entries
                .iter()
                .filter_map(|entry| match entry {
                    Entry::Named { name, body, .. } => Some((name.clone(), body.clone())),
                    _ => None,
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(
            snell_fields(&applied),
            vec![
                ("version".into(), "6".into()),
                ("mode".into(), "unshaped".into())
            ]
        );
        assert_eq!(key_value(&applied, "General", "loglevel"), "error");
        assert_eq!(list_values(&applied, "Rule"), vec!["FINAL,DIRECT"]);

        let second = parse_str("[mtproto]\n[Snell Server]\nport = 6161\n", &options).unwrap();
        let replaced = apply_module_layer(applied, second).unwrap();
        assert!(
            replaced
                .first_section("MTProto")
                .unwrap()
                .entries
                .is_empty()
        );
        assert_eq!(
            snell_fields(&replaced),
            vec![("port".into(), "6161".into())]
        );
        assert_eq!(
            replaced
                .first_section("Snell Server")
                .unwrap()
                .entries
                .len(),
            1
        );
    }

    #[test]
    fn server_module_replacement_retains_repeated_blocks_and_annotations() {
        let options = ParseOptions {
            keep_comments: true,
            ..Default::default()
        };
        let base = parse_str(
            "[MTProto]\nport = 1083\n[MTProto]\nsecret = mock-old\n",
            &options,
        )
        .unwrap();
        let module = parse_str(
            "[MTProto]\n# retained comment\ninterface = 127.0.0.1 #!MACOS-ONLY\n[MTProto]\nport = 1084 #!REQUIREMENT CORE_VERSION>=99999\nsecret = mock-new\n",
            &options,
        ).unwrap();
        let expected = module.sections.clone();
        let applied = apply_module_layer(base, module).unwrap();
        assert_eq!(applied.sections.len(), expected.len());
        for (actual, expected) in applied.sections.iter().zip(expected) {
            assert_eq!(actual.raw_name, expected.raw_name);
            assert_eq!(actual.line, expected.line);
            assert_eq!(actual.file, expected.file);
            assert_eq!(actual.entries.len(), expected.entries.len());
            for (actual, expected) in actual.entries.iter().zip(&expected.entries) {
                assert_eq!(actual.file(), expected.file());
                assert_eq!(actual.line(), expected.line());
                assert_eq!(actual.requirement(), expected.requirement());
                match (actual, expected) {
                    (
                        Entry::KeyValue {
                            key, value, raw, ..
                        },
                        Entry::KeyValue {
                            key: expected_key,
                            value: expected_value,
                            raw: expected_raw,
                            ..
                        },
                    ) => {
                        assert_eq!(
                            (key, value, raw),
                            (expected_key, expected_value, expected_raw)
                        );
                    }
                    (
                        Entry::Comment { text, .. },
                        Entry::Comment {
                            text: expected_text,
                            ..
                        },
                    ) => assert_eq!(text, expected_text),
                    _ => panic!("unexpected replacement entry"),
                }
            }
        }
    }

    #[test]
    fn managed_client_policy_module_can_reference_profile_policies() {
        let dir = temp_dir("managed-client-policy");
        let profile_path = dir.join("profile.conf");
        fs::write(
            dir.join("Spike-LAN-Client-Policies.sgmodule"),
            "#!spike-managed-client-policy=true\n[Rule]\nSRC-IP,192.0.2.8/32,Proxy\n",
        )
        .unwrap();
        fs::write(
            &profile_path,
            "[Proxy]\nEdge = direct\n[Proxy Group]\nProxy = select, Edge\n[Module]\nSpike-LAN-Client-Policies = Spike-LAN-Client-Policies.sgmodule\n[Rule]\nFINAL,DIRECT\n",
        )
        .unwrap();

        let parsed = parse_file(&profile_path, &ParseOptions::default()).unwrap();
        let applied = apply_profile_modules_with_installs(
            parsed,
            &profile_path,
            &ParseOptions::default(),
            None,
        )
        .unwrap();
        assert_eq!(
            list_values(&applied, "Rule"),
            vec!["SRC-IP,192.0.2.8/32,Proxy", "FINAL,DIRECT"]
        );
    }

    #[test]
    fn rejects_proxy_sections_and_non_internal_rule_policies() {
        let dir = temp_dir("reject");
        let profile_path = dir.join("profile.conf");
        fs::write(
            &profile_path,
            "[Module]\nBad = bad.sgmodule\nBadRule = bad-rule.sgmodule\n[Rule]\nFINAL,DIRECT\n",
        )
        .unwrap();
        fs::write(
            dir.join("bad.sgmodule"),
            "[Proxy]\nA = http, proxy.example.test, 8080\n",
        )
        .unwrap();
        fs::write(
            dir.join("bad-rule.sgmodule"),
            "[Rule]\nDOMAIN,ads.example.test,Proxy\n",
        )
        .unwrap();
        let parsed = parse_file(&profile_path, &ParseOptions::default()).unwrap();
        let error = apply_profile_modules_with_installs(
            parsed,
            &profile_path,
            &ParseOptions::default(),
            None,
        )
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("modules cannot adjust [Proxy]"),
            "unexpected error: {error}"
        );

        fs::write(
            &profile_path,
            "[Module]\nBadRule = bad-rule.sgmodule\n[Rule]\nFINAL,DIRECT\n",
        )
        .unwrap();
        let parsed = parse_file(&profile_path, &ParseOptions::default()).unwrap();
        let error = apply_profile_modules_with_installs(
            parsed,
            &profile_path,
            &ParseOptions::default(),
            None,
        )
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("module rule policy `Proxy` is not allowed"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn rejects_remote_and_escaping_modules() {
        let dir = temp_dir("path");
        let profile_path = dir.join("profile.conf");
        fs::write(
            &profile_path,
            "[Module]\nRemote = https://modules.example.test/a.sgmodule\n[Rule]\nFINAL,DIRECT\n",
        )
        .unwrap();
        let parsed = parse_file(&profile_path, &ParseOptions::default()).unwrap();
        let error = apply_profile_modules_with_installs(
            parsed,
            &profile_path,
            &ParseOptions::default(),
            None,
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("remote URL"), "unexpected error: {error}");

        fs::write(
            &profile_path,
            "[Module]\nEscape = ../outside.sgmodule\n[Rule]\nFINAL,DIRECT\n",
        )
        .unwrap();
        let parsed = parse_file(&profile_path, &ParseOptions::default()).unwrap();
        let error = apply_profile_modules_with_installs(
            parsed,
            &profile_path,
            &ParseOptions::default(),
            None,
        )
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("escapes profile directory"),
            "unexpected error: {error}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn missing_module_in_a_linked_profile_directory_is_not_an_escape() {
        let dir = temp_dir("linked");
        fs::create_dir(dir.join("real")).unwrap();
        std::os::unix::fs::symlink(dir.join("real"), dir.join("link")).unwrap();
        let profile_path = dir.join("link").join("profile.conf");
        fs::write(
            &profile_path,
            "[Module]\nMissing = missing.sgmodule\n[Rule]\nFINAL,DIRECT\n",
        )
        .unwrap();
        let parsed = parse_file(&profile_path, &ParseOptions::default()).unwrap();
        let error = apply_profile_modules_with_installs(
            parsed,
            &profile_path,
            &ParseOptions::default(),
            None,
        )
        .unwrap_err()
        .to_string();
        fs::remove_dir_all(&dir).unwrap();
        assert!(
            error.contains("failed to read module"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn installed_remote_module_overlays_from_state_dir() {
        let dir = temp_dir("installed");
        let installed = dir.join("state");
        fs::create_dir_all(&installed).unwrap();
        let profile_path = dir.join("profile.conf");
        fs::write(
            &profile_path,
            "[Module]\nRemote = https://modules.example.test/a.sgmodule\n[Rule]\nFINAL,DIRECT\n",
        )
        .unwrap();
        fs::write(
            installed.join("Remote.sgmodule"),
            "[Rule]\nDOMAIN,ads.example.test,REJECT\n",
        )
        .unwrap();

        let parsed = parse_file(&profile_path, &ParseOptions::default()).unwrap();
        let applied = apply_profile_modules_with_installs(
            parsed,
            &profile_path,
            &ParseOptions::default(),
            Some(installed.as_path()),
        )
        .unwrap();
        assert_eq!(
            list_values(&applied, "Rule"),
            vec!["DOMAIN,ads.example.test,REJECT", "FINAL,DIRECT"]
        );
        assert_eq!(
            applied
                .first_section("Rule")
                .unwrap()
                .entries
                .iter()
                .map(Entry::module)
                .collect::<Vec<_>>(),
            [Some("Remote"), None]
        );
        fs::remove_dir_all(dir).unwrap();
    }
}
