//! Lossless structural proxy editing shared by native clients.

use crate::profile::line_ops::{
    delete_physical_line, detect_newline, line_offset, replace_body_preserving_annotations,
};
use crate::profile::{
    BUILTIN_POLICIES, Entry, ProxyDefinition, ProxyLayout, lookup_proxy_type, parse_physical_str,
    parse_proxy_body,
};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyFileEdit {
    pub path: PathBuf,
    pub original: String,
    pub source: String,
}

impl std::fmt::Debug for PolicyFileEdit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PolicyFileEdit")
            .field("path", &self.path)
            .field("original_bytes", &self.original.len())
            .field("source_bytes", &self.source.len())
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProxyProfileEntry {
    pub line: usize,
    pub name: String,
    pub body: String,
    pub raw_line: String,
    pub requirement: Option<String>,
    pub definition: Option<ProxyDefinition>,
    pub error: Option<String>,
}

pub(in crate::profile) struct NamedPolicySpec<D> {
    pub section: &'static str,
    pub label: &'static str,
    pub validate_mutations: bool,
    pub underlying_proxy_delete_error: &'static str,
    pub parse: fn(&str) -> Result<D, String>,
    pub serialize: fn(&D) -> Result<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::profile) struct NamedPolicyEntry<D> {
    pub line: usize,
    pub name: String,
    pub body: String,
    pub raw_line: String,
    pub requirement: Option<String>,
    pub definition: Option<D>,
    pub error: Option<String>,
}

impl<D: PartialEq> NamedPolicySpec<D> {
    pub(in crate::profile) fn entries(
        &self,
        source: &str,
    ) -> Result<Vec<NamedPolicyEntry<D>>, String> {
        let profile = parse_physical_str(source).map_err(|error| error.to_string())?;
        let lines: Vec<_> = source.split_inclusive('\n').collect();
        let mut entries = Vec::new();
        for section in profile.sections_named(self.section) {
            for entry in &section.entries {
                if let Entry::Named {
                    name,
                    body,
                    requirement,
                    line,
                    ..
                } = entry
                {
                    let (definition, error) = match (self.parse)(body) {
                        Ok(definition) => (Some(definition), None),
                        Err(error) => (None, Some(error)),
                    };
                    entries.push(NamedPolicyEntry {
                        line: *line,
                        name: name.clone(),
                        body: body.clone(),
                        raw_line: lines
                            .get(line - 1)
                            .ok_or_else(|| format!("{} source line is missing", self.label))?
                            .to_string(),
                        requirement: requirement.clone(),
                        definition,
                        error,
                    });
                }
            }
        }
        Ok(entries)
    }

    fn checked_entry(
        &self,
        source: &str,
        line: usize,
        expected_raw_line: &str,
    ) -> Result<NamedPolicyEntry<D>, String> {
        let selected = self
            .entries(source)?
            .into_iter()
            .find(|entry| entry.line == line)
            .ok_or_else(|| {
                format!(
                    "{} declaration moved or was removed; reopen the editor",
                    self.label
                )
            })?;
        if selected.raw_line != expected_raw_line {
            return Err(format!(
                "{} declaration changed outside the editor; reopen the editor",
                self.label
            ));
        }
        Ok(selected)
    }

    fn replace(
        &self,
        source: &str,
        line: usize,
        expected_raw_line: &str,
        definition: &D,
    ) -> Result<String, String> {
        let entries = self.entries(source)?;
        let selected = entries
            .iter()
            .find(|entry| entry.line == line)
            .ok_or_else(|| {
                format!(
                    "{} declaration moved or was removed; reopen the editor",
                    self.label
                )
            })?;
        if selected.raw_line != expected_raw_line {
            return Err(format!(
                "{} declaration changed outside the editor; reopen the editor",
                self.label
            ));
        }
        if selected.definition.as_ref() == Some(definition) {
            return Ok(source.to_string());
        }
        let body = (self.serialize)(definition)?;
        // A short body may also occur in the name or an annotation. Reparse each
        // candidate to prove that only the selected definition changed meaning.
        replace_body_preserving_annotations(
            source,
            line,
            &selected.raw_line,
            &selected.body,
            &body,
            |candidate| {
                let Ok(updated) = self.entries(candidate) else {
                    return Ok(false);
                };
                Ok(updated.len() == entries.len()
                    && updated.iter().zip(&entries).all(|(new, old)| {
                        if old.line == line {
                            new.line == old.line
                                && new.name == old.name
                                && new.requirement == old.requirement
                                && new.definition.as_ref() == Some(definition)
                        } else {
                            new == old
                        }
                    }))
            },
            &format!(
                "{} source cannot be edited without changing its annotations",
                self.label
            ),
        )
    }

    pub(in crate::profile) fn update(
        &self,
        source: &str,
        line: usize,
        expected_raw_line: &str,
        definition: &D,
    ) -> Result<String, String> {
        let result = self.replace(source, line, expected_raw_line, definition)?;
        if self.validate_mutations && result != source {
            validate_physical_local_edit(source, &result)?;
        }
        Ok(result)
    }

    pub(in crate::profile) fn add(
        &self,
        source: &str,
        name: &str,
        definition: &D,
    ) -> Result<String, String> {
        validate_new_policy_name(source, name)?;
        let body = (self.serialize)(definition)?;
        let newline = detect_newline(source);
        let declaration = format!("{name} = {body}{newline}");
        let parsed = self.entries(&format!("[{}]{newline}{declaration}", self.section))?;
        if parsed.len() != 1
            || parsed[0].name != name
            || parsed[0].requirement.is_some()
            || parsed[0].definition.as_ref() != Some(definition)
        {
            return Err(format!(
                "{} name or fields cannot be represented without changing their meaning",
                self.label
            ));
        }
        let result = insert_profile_declaration(source, self.section, &declaration)?;
        // Reparse the whole candidate before exposing it to the file transaction.
        let added = self.entries(&result)?;
        if !added
            .iter()
            .any(|entry| entry.name == name && entry.definition.as_ref() == Some(definition))
        {
            return Err(format!(
                "{} insertion did not produce the expected declaration",
                self.label
            ));
        }
        if self.validate_mutations {
            validate_physical_local_edit(source, &result)?;
        }
        Ok(result)
    }

    pub(in crate::profile) fn duplicate(
        &self,
        source: &str,
        line: usize,
        expected_raw_line: &str,
        name: &str,
        definition: &D,
    ) -> Result<String, String> {
        validate_new_policy_name(source, name)?;
        let selected = self.checked_entry(source, line, expected_raw_line)?;
        let newline = if selected.raw_line.ends_with("\r\n") {
            "\r\n"
        } else {
            "\n"
        };
        let header = format!("[{}]{newline}", self.section);
        for mut copy in renamed_declaration_candidates(
            &selected.raw_line,
            &selected.name,
            &selected.body,
            selected.requirement.as_deref(),
            name,
        ) {
            if !copy.ends_with('\n') {
                copy.push_str(newline);
            }
            let document = format!("{header}{copy}");
            let Ok(rows) = self.entries(&document) else {
                continue;
            };
            if rows.len() != 1
                || rows[0].name != name
                || rows[0].body != selected.body
                || rows[0].requirement != selected.requirement
            {
                continue;
            }
            let updated = self.replace(&document, 2, &rows[0].raw_line, definition)?;
            let declaration = updated
                .strip_prefix(&header)
                .ok_or("duplicate header changed")?;
            let offset = line_offset(source, line + 1);
            let prefix = if source[..offset].ends_with('\n') {
                ""
            } else {
                newline
            };
            let mut result = source.to_string();
            result.insert_str(offset, &format!("{prefix}{declaration}"));
            self.entries(&result)?;
            if self.validate_mutations {
                validate_physical_local_edit(source, &result)?;
            }
            return Ok(result);
        }
        Err(format!(
            "{} source cannot be duplicated without changing its annotations",
            self.label
        ))
    }

    pub(in crate::profile) fn delete(
        &self,
        source: &str,
        line: usize,
        expected_raw_line: &str,
    ) -> Result<String, String> {
        let selected = self.checked_entry(source, line, expected_raw_line)?;
        let mut result = delete_physical_line(source, line, &selected.raw_line);
        let original = parse_physical_str(source).map_err(|error| error.to_string())?;
        let mut candidate = parse_physical_str(&result).map_err(|error| error.to_string())?;
        if !candidate
            .all_policy_names()
            .iter()
            .any(|name| name == &selected.name)
        {
            result = crate::profile::ponte_editor::remove_policy_references(
                &result,
                &selected.name,
                None,
            )?
            .0;
            candidate = parse_physical_str(&result).map_err(|error| error.to_string())?;
            for entry in proxy_profile_entries(&result)? {
                if let Some(definition) = entry.definition
                    && definition.parameters.iter().any(|(key, value)| {
                        key.eq_ignore_ascii_case("underlying-proxy") && value == &selected.name
                    })
                {
                    return Err(self.underlying_proxy_delete_error.into());
                }
            }
        }
        validate_local_edit(&original, &candidate)?;
        Ok(result)
    }
}

fn validate_physical_local_edit(source: &str, candidate: &str) -> Result<(), String> {
    let original = parse_physical_str(source).map_err(|error| error.to_string())?;
    let profile = parse_physical_str(candidate).map_err(|error| error.to_string())?;
    validate_local_edit(&original, &profile)
}

pub(in crate::profile) const PROXY_POLICY_SPEC: NamedPolicySpec<ProxyDefinition> =
    NamedPolicySpec {
        section: "Proxy",
        label: "proxy",
        validate_mutations: false,
        underlying_proxy_delete_error: "cannot delete proxy: another proxy uses it as underlying-proxy",
        parse: parse_proxy_definition,
        serialize: serialize_proxy_definition,
    };

/// Read only declarations in this source. Includes are retained, never opened.
pub fn proxy_profile_entries(source: &str) -> Result<Vec<ProxyProfileEntry>, String> {
    Ok(PROXY_POLICY_SPEC
        .entries(source)?
        .into_iter()
        .map(|entry| ProxyProfileEntry {
            line: entry.line,
            name: entry.name,
            body: entry.body,
            raw_line: entry.raw_line,
            requirement: entry.requirement,
            definition: entry.definition,
            error: entry.error,
        })
        .collect())
}

/// Replace one declaration while preserving its name, annotations and line ending.
/// The raw-line precondition prevents overwriting an edit made outside the editor.
pub fn update_proxy_profile_entry(
    source: &str,
    line: usize,
    expected_raw_line: &str,
    definition: &ProxyDefinition,
) -> Result<String, String> {
    PROXY_POLICY_SPEC.update(source, line, expected_raw_line, definition)
}

pub(in crate::profile) fn validate_new_policy_name(source: &str, name: &str) -> Result<(), String> {
    let profile = parse_physical_str(source).map_err(|error| error.to_string())?;
    validate_policy_name(&profile, name, None)
}

pub(in crate::profile) fn validate_policy_name(
    profile: &crate::profile::Profile,
    name: &str,
    except: Option<&str>,
) -> Result<(), String> {
    if name.is_empty() || name.trim() != name || name.contains(['\r', '\n', '\0', '=']) {
        return Err("policy name must be nonempty single-line text without '='".into());
    }
    if BUILTIN_POLICIES.contains(&name) {
        return Err("policy name conflicts with a built-in policy".into());
    }
    if profile
        .sections
        .iter()
        .filter(|section| matches!(section.name.as_str(), "Proxy" | "Proxy Group"))
        .flat_map(|section| &section.entries)
        .any(|entry| {
            matches!(entry, Entry::Named { name: existing, .. } if existing == name
            && !except.is_some_and(|old| existing == old))
        })
    {
        return Err("policy name conflicts with an existing policy".into());
    }
    Ok(())
}

/// Insert into the first local Proxy section, creating one when absent.
pub fn add_proxy_profile_entry(
    source: &str,
    name: &str,
    definition: &ProxyDefinition,
) -> Result<String, String> {
    PROXY_POLICY_SPEC.add(source, name, definition)
}

pub(in crate::profile) fn insert_profile_declaration(
    source: &str,
    section_name: &str,
    declaration: &str,
) -> Result<String, String> {
    insert_named_profile_declaration(source, section_name, None, declaration)
}

pub(in crate::profile) fn insert_named_profile_declaration(
    source: &str,
    section_name: &str,
    arg: Option<&str>,
    declaration: &str,
) -> Result<String, String> {
    let newline = detect_newline(source);
    let profile = parse_physical_str(source).map_err(|error| error.to_string())?;
    let mut result = source.to_string();
    if let Some(index) = profile
        .sections
        .iter()
        .position(|section| section.name == section_name && section.arg.as_deref() == arg)
    {
        let mut offset = profile
            .sections
            .get(index + 1)
            .map_or(source.len(), |section| line_offset(source, section.line));
        // Keep blank lines separating this section from the next one below the new declaration.
        let body_start = line_offset(source, profile.sections[index].line + 1);
        while offset > body_start && source[..offset].ends_with('\n') {
            let start = source[..offset - 1].rfind('\n').map_or(0, |end| end + 1);
            if start < body_start || !source[start..offset].trim().is_empty() {
                break;
            }
            offset = start;
        }
        let prefix = if offset > 0 && !source[..offset].ends_with('\n') {
            newline
        } else {
            ""
        };
        result.insert_str(offset, &format!("{prefix}{declaration}"));
    } else if arg.is_some() && !profile.sections.is_empty() {
        // Keep separators inside the new section, so scoped edits can verify
        // that every byte outside it (including the preamble) is unchanged.
        let offset = line_offset(source, profile.sections[0].line);
        let header = format!("{section_name} {}", arg.unwrap_or_default());
        result.insert_str(
            offset,
            &format!("[{header}]{newline}{declaration}{newline}"),
        );
    } else {
        if !result.is_empty() {
            if !result.ends_with('\n') {
                result.push_str(newline);
            }
            if arg.is_none() {
                result.push_str(newline);
            }
        }
        let header = arg.map_or_else(
            || section_name.to_string(),
            |arg| format!("{section_name} {arg}"),
        );
        result.push_str(&format!("[{header}]{newline}{declaration}"));
    }
    Ok(result)
}

/// Duplicate one physical declaration, retaining its annotations and order.
pub fn duplicate_proxy_profile_entry(
    source: &str,
    line: usize,
    expected_raw_line: &str,
    name: &str,
    definition: &ProxyDefinition,
) -> Result<String, String> {
    PROXY_POLICY_SPEC.duplicate(source, line, expected_raw_line, name, definition)
}

pub(in crate::profile) fn renamed_declaration_candidates<'a>(
    raw_line: &'a str,
    old_name: &'a str,
    body: &'a str,
    requirement: Option<&'a str>,
    name: &'a str,
) -> impl Iterator<Item = String> + 'a {
    let renamed = raw_line.match_indices(old_name).map(move |(start, _)| {
        let mut copy = raw_line.to_string();
        copy.replace_range(start..start + old_name.len(), name);
        copy
    });
    // A leading requirement has no delimiter before a multiword name. Use the
    // equivalent trailing form for the copy when retaining that form is ambiguous.
    let trailing = raw_line
        .match_indices(body)
        .filter(move |_| {
            raw_line
                .trim_start()
                .to_ascii_lowercase()
                .starts_with("#!requirement")
                && requirement.is_some()
        })
        .map(move |(start, _)| {
            let indent_length = raw_line.len() - raw_line.trim_start().len();
            format!(
                "{}{name} = {} {}{}",
                &raw_line[..indent_length],
                body,
                requirement.unwrap_or_default(),
                &raw_line[start + body.len()..]
            )
        });
    renamed.chain(trailing)
}

pub(in crate::profile) fn line_matches(
    section: &str,
    raw: &str,
    name: Option<&str>,
    value: &str,
    requirement: Option<&str>,
) -> bool {
    let Ok(profile) = parse_physical_str(&format!("[{section}]\n{raw}")) else {
        return false;
    };
    let entries: Vec<_> = profile
        .sections
        .iter()
        .flat_map(|section| &section.entries)
        .collect();
    if entries.len() != 1 {
        return false;
    }
    if let Some((actual_name, actual_value)) = entries[0].kv_or_named() {
        return Some(actual_name) == name
            && actual_value == value
            && entries[0].requirement() == requirement;
    }
    matches!(
        entries[0],
        Entry::List {
            value: actual_value,
            requirement: actual_requirement,
            ..
        } if name.is_none()
            && actual_value == value
            && actual_requirement.as_deref() == requirement
    )
}

pub(in crate::profile) fn replace_line_value(
    section: &str,
    raw: &str,
    old: &str,
    value: &str,
    name: Option<&str>,
    requirement: Option<&str>,
) -> Result<String, String> {
    for (start, _) in raw.match_indices(old) {
        let mut candidate = raw.to_string();
        candidate.replace_range(start..start + old.len(), value);
        if line_matches(section, &candidate, name, value, requirement) {
            return Ok(candidate);
        }
    }
    Err("policy reference cannot be updated without changing its annotations".into())
}

/// Minimal editable document using runtime defaults and direct final routing.
pub fn new_profile_source() -> &'static str {
    "[General]\nloglevel = info\n\n[Proxy]\n\n[Proxy Group]\n\n[Rule]\nFINAL,DIRECT\n"
}

/// Make an editable local copy, retaining detached sources and annotations.
pub fn local_profile_copy(source: &str) -> Result<String, String> {
    let managed_lines: std::collections::BTreeSet<_> =
        crate::profile::profile_source_metadata(source)?
            .iter()
            .filter(|meta| meta.key.eq_ignore_ascii_case("MANAGED-CONFIG"))
            .map(|meta| meta.line)
            .collect();
    Ok(source
        .split_inclusive('\n')
        .enumerate()
        .filter(|(index, _)| !managed_lines.contains(&(index + 1)))
        .map(|(_, raw)| raw)
        .collect())
}

/// Validate a complete local source edit without resolving external documents.
pub fn validate_profile_source_edit(original: &str, source: &str) -> Result<(), String> {
    validate_source_edit(original, source, true, false)
}

/// Validate physical Testing declarations; callers must validate the expanded
/// file before publishing, since includes are not available in this view.
pub fn validate_testing_source_edit(original: &str, source: &str) -> Result<(), String> {
    validate_source_edit(original, source, true, true)
}

pub(in crate::profile) fn validate_source_edit(
    original: &str,
    source: &str,
    check_rule_policies: bool,
    local_testing_sources: bool,
) -> Result<(), String> {
    if crate::profile::profile_source_metadata(original)?
        .iter()
        .any(|meta| meta.key.eq_ignore_ascii_case("MANAGED-CONFIG"))
    {
        return Err("managed profiles are read-only; create a local copy first".into());
    }
    let mut candidate = parse_physical_str(source).map_err(|error| error.to_string())?;
    // A malformed original has no reliable semantic baseline; a repair must
    // pass validation against an empty document rather than retain old errors.
    let mut original = parse_physical_str(original)
        .or_else(|_| parse_physical_str(""))
        .map_err(|error| error.to_string())?;
    if local_testing_sources {
        for profile in [&mut original, &mut candidate] {
            for section in profile
                .sections
                .iter_mut()
                .filter(|section| section.name == "Testing")
            {
                section
                    .entries
                    .retain(|entry| !matches!(entry, crate::profile::Entry::Include { .. }));
            }
        }
    }
    validate_local_edit_with_policies(&original, &candidate, check_rule_policies)?;
    if crate::profile::parse_port_forwarding(&original).is_ok() {
        crate::profile::parse_port_forwarding(&candidate).map_err(|error| error.to_string())?;
    }
    Ok(())
}

pub(in crate::profile) fn validate_local_edit(
    original: &crate::profile::Profile,
    candidate: &crate::profile::Profile,
) -> Result<(), String> {
    validate_local_edit_with_policies(original, candidate, true)
}

fn validate_local_edit_with_policies(
    original: &crate::profile::Profile,
    candidate: &crate::profile::Profile,
    check_rule_policies: bool,
) -> Result<(), String> {
    let validation = crate::profile::ValidateOptions {
        check_rulesets: false,
        check_rule_policies,
        strict_rule_types: !check_rule_policies,
        strict_rule_schema: !check_rule_policies,
        ..Default::default()
    };
    let previous = crate::profile::validate(original, &validation);
    for diagnostic in crate::profile::validate(candidate, &validation).diagnostics {
        if diagnostic.severity == crate::profile::Severity::Error
            && !previous
                .diagnostics
                .iter()
                .any(|old| old.severity == diagnostic.severity && old.message == diagnostic.message)
        {
            return Err(format!(
                "profile edit would invalidate configuration: {}",
                diagnostic.message
            ));
        }
    }
    Ok(())
}

pub fn parse_proxy_definition(body: &str) -> Result<ProxyDefinition, String> {
    let parsed = parse_proxy_body(body)?;
    Ok(ProxyDefinition {
        protocol: parsed.type_name,
        server: parsed.server,
        port: parsed.port,
        positional: parsed.positional,
        parameters: parsed.ordered_params,
    })
}

/// Render using the parser's quoting rules, without discarding unknown params.
/// This checks structural fidelity; full profile validation remains separate.
pub fn serialize_proxy_definition(definition: &ProxyDefinition) -> Result<String, String> {
    let layout = lookup_proxy_type(&definition.protocol)
        .map_or(ProxyLayout::ServerPort, |schema| schema.layout);
    if definition.protocol.trim().is_empty() {
        return Err("proxy protocol must not be empty".into());
    }
    if definition.port.is_some() && definition.server.is_none() {
        return Err("proxy port requires a server".into());
    }
    if layout != ProxyLayout::ServerPort
        && (definition.server.is_some() || definition.port.is_some())
    {
        return Err("this proxy protocol does not use server/port fields".into());
    }
    let mut tokens = vec![encode_token(&definition.protocol)?];
    if let Some(server) = &definition.server {
        tokens.push(encode_token(server)?);
    }
    if let Some(port) = definition.port {
        tokens.push(port.to_string());
    }
    for positional in &definition.positional {
        tokens.push(encode_token(positional)?);
    }
    for (key, value) in &definition.parameters {
        if key.is_empty() {
            return Err("proxy parameter name must not be empty".into());
        }
        tokens.push(format!("{}={}", encode_token(key)?, encode_token(value)?));
    }
    let body = tokens.join(", ");
    if parse_proxy_definition(&body)? != *definition {
        return Err("proxy fields cannot be represented without changing their meaning".into());
    }
    Ok(body)
}

/// Split the inline comment of a physical line (without line ending) into its
/// text and delimiter: `"//"`, `"#"` or `";"`.
pub(in crate::profile) fn line_comment(content: &str) -> (Option<String>, Option<&'static str>) {
    let (_, note) = crate::profile::strip_inline_comment(content);
    let Some(note) = note else {
        return (None, None);
    };
    let (delimiter, text) = if let Some(text) = note.strip_prefix("//") {
        ("//", text)
    } else if let Some(text) = note.strip_prefix('#') {
        ("#", text)
    } else if let Some(text) = note.strip_prefix(';') {
        (";", text)
    } else {
        return (None, None);
    };
    (Some(text.trim().to_string()), Some(delimiter))
}

/// The requested comment of an update when it differs from `current`. `""`
/// also removes a delimiter left without text.
pub(in crate::profile) fn comment_change<'a>(
    requested: Option<&'a str>,
    current: Option<&str>,
) -> Option<&'a str> {
    requested.filter(|comment| Some(comment.trim()).filter(|text| !text.is_empty()) != current)
}

/// Set the inline comment of a physical line (without line ending), keeping
/// its delimiter, or `//` for a line without one. `""` removes the comment.
pub(in crate::profile) fn replace_inline_comment(
    content: &str,
    comment: &str,
) -> Result<String, String> {
    if comment.contains(['\r', '\n', '\0']) {
        return Err("comments must be single-line text".into());
    }
    let code = crate::profile::strip_inline_comment(content).0.trim_end();
    let comment = comment.trim();
    if comment.is_empty() {
        return Ok(code.to_string());
    }
    let delimiter = line_comment(content).1.unwrap_or("//");
    let line = format!("{code} {delimiter} {comment}");
    let (kept, note) = crate::profile::strip_inline_comment(&line);
    if kept != code || note != Some(&line[code.len() + 1..]) {
        return Err("comment cannot be kept after this declaration".into());
    }
    Ok(line)
}

/// Appends a ` // note` inline comment to a serialized list declaration body.
pub(in crate::profile) fn with_inline_comment(
    body: &str,
    comment: Option<&str>,
) -> Result<String, String> {
    let Some(comment) = comment.map(str::trim).filter(|comment| !comment.is_empty()) else {
        return Ok(body.to_string());
    };
    if comment.contains(['\r', '\n', '\0']) {
        return Err("comments must be single-line text".into());
    }
    let line = format!("{body} // {comment}");
    let (code, note) = crate::profile::strip_inline_comment(&line);
    if code != body || note != Some(&line[body.len() + 1..]) {
        return Err("comment cannot be kept after this declaration".into());
    }
    Ok(line)
}

pub fn encode_token(value: &str) -> Result<String, String> {
    if value.contains(['\r', '\n', '\0']) {
        return Err("proxy fields must be single-line text without NUL bytes".into());
    }
    if value.is_empty()
        || value.trim() != value
        || value.contains([',', '=', '"', '\'', '\\', '#', ';'])
    {
        Ok(format!(
            "\"{}\"",
            value.replace('\\', "\\\\").replace('"', "\\\"")
        ))
    } else {
        Ok(value.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{Entry, ParseOptions, parse_str};

    #[test]
    fn malformed_source_repair_requires_valid_candidate_and_bounded_original() {
        let original = "[Rule\r\nFINAL,DIRECT\r\n";
        assert!(parse_str(original, &ParseOptions::default()).is_err());
        validate_profile_source_edit(original, "[Rule]\r\nFINAL,DIRECT\r\n").unwrap();
        for candidate in [
            original,
            "[Rule]\nFINAL,Missing\n",
            "[Port Forwarding]\nbad\n",
        ] {
            assert!(validate_profile_source_edit(original, candidate).is_err());
        }
        let oversized = "x".repeat(8 * 1024 * 1024 + 1);
        assert!(validate_profile_source_edit(&oversized, "[Rule]\nFINAL,DIRECT\n").is_err());
    }

    #[test]
    fn malformed_managed_source_remains_read_only_and_copy_preserves_bytes() {
        let directive = "#!MANAGED-CONFIG https://config.example.test/profile\r\n";
        let source = format!(
            "[Rule\r\n{directive}# #!MANAGED-CONFIG keep\r\n[Proxy]\r\n#!include missing.dconf\r\n"
        );
        assert!(validate_profile_source_edit(&source, "[Rule]\nFINAL,DIRECT\n").is_err());
        let copy = local_profile_copy(&source).unwrap();
        assert_eq!(copy, source.replace(directive, ""));
        let meta = crate::profile::profile_source_metadata(&source).unwrap();
        assert_eq!(meta.len(), 1);
        assert_eq!(meta[0].line, 2);
        assert!(
            crate::profile::profile_source_metadata(&copy)
                .unwrap()
                .is_empty()
        );
        validate_profile_source_edit(&copy, "[Rule]\nFINAL,DIRECT\n").unwrap();
    }

    #[test]
    fn insertion_preserves_existing_bytes_and_rejects_name_collisions() {
        let definition = parse_proxy_definition("http, proxy.example.test, 8080").unwrap();
        let source =
            "[General]\r\nloglevel = info\r\n[Proxy]\r\nOld = direct\r\n[Rule]\r\nFINAL,Old\r\n";
        let added = add_proxy_profile_entry(source, "New", &definition).unwrap();
        assert_eq!(
            added,
            source.replace("[Rule]", "New = http, proxy.example.test, 8080\r\n[Rule]")
        );
        assert!(add_proxy_profile_entry(&added, "New", &definition).is_err());
        assert!(add_proxy_profile_entry(source, "DIRECT", &definition).is_err());
        assert!(add_proxy_profile_entry(source, "REJECT", &definition).is_err());
        assert!(
            add_proxy_profile_entry(
                "[Proxy Group]\nGroup = select,DIRECT\n",
                "Group",
                &definition
            )
            .is_err()
        );
        // Policy names are case-sensitive, so case variants are new names.
        assert!(add_proxy_profile_entry(&added, "new", &definition).is_ok());
        assert!(add_proxy_profile_entry(source, "direct", &definition).is_ok());
        assert!(
            add_proxy_profile_entry(
                "[Proxy Group]\nGroup = select,DIRECT\n",
                "group",
                &definition
            )
            .is_ok()
        );
        for name in [
            "",
            "bad\nname",
            "bad=name",
            "# comment",
            "Node #!MACOS-ONLY",
        ] {
            assert!(
                add_proxy_profile_entry(source, name, &definition).is_err(),
                "accepted {name:?}"
            );
        }
        let empty = add_proxy_profile_entry("", "Example", &definition).unwrap();
        assert_eq!(empty, "[Proxy]\nExample = http, proxy.example.test, 8080\n");
        let missing =
            add_proxy_profile_entry("[Rule]\nFINAL,DIRECT", "Example", &definition).unwrap();
        assert!(missing.starts_with("[Rule]\nFINAL,DIRECT\n\n[Proxy]\n"));
    }

    #[test]
    fn insertion_stays_above_blank_lines_separating_sections() {
        let definition = parse_proxy_definition("http, proxy.example.test, 8080").unwrap();
        let source = "[Proxy]\r\nOld = direct\r\n\r\n \r\n[Rule]\r\nFINAL,Old\r\n";
        assert_eq!(
            add_proxy_profile_entry(source, "New", &definition).unwrap(),
            "[Proxy]\r\nOld = direct\r\nNew = http, proxy.example.test, 8080\r\n\r\n \r\n[Rule]\r\nFINAL,Old\r\n"
        );
        let last = "[Rule]\nFINAL,DIRECT\n[Proxy]\nOld = direct\n\n";
        assert_eq!(
            add_proxy_profile_entry(last, "New", &definition).unwrap(),
            "[Rule]\nFINAL,DIRECT\n[Proxy]\nOld = direct\nNew = http, proxy.example.test, 8080\n\n"
        );
        let empty_section = "[Proxy]\n\n[Rule]\nFINAL,DIRECT\n";
        assert_eq!(
            add_proxy_profile_entry(empty_section, "New", &definition).unwrap(),
            "[Proxy]\nNew = http, proxy.example.test, 8080\n\n[Rule]\nFINAL,DIRECT\n"
        );
    }

    #[test]
    fn duplication_preserves_annotations_and_checks_for_external_edits() {
        let source = "[Proxy]\r\n#!REQUIREMENT CORE_VERSION>=22 Example = http, proxy.example.test, 8080 # keep\r\n[Rule]\r\nFINAL,Example\r\n";
        let row = proxy_profile_entries(source).unwrap().remove(0);
        let mut definition = row.definition.unwrap();
        definition.port = Some(8888);
        let copy = duplicate_proxy_profile_entry(
            source,
            row.line,
            &row.raw_line,
            "Example Copy",
            &definition,
        )
        .unwrap();
        assert_eq!(copy, source.replace("[Rule]", "Example Copy = http, proxy.example.test, 8888 #!REQUIREMENT CORE_VERSION>=22 # keep\r\n[Rule]"));
        let rows = proxy_profile_entries(&copy).unwrap();
        assert_eq!(rows[1].requirement, rows[0].requirement);
        let compact = duplicate_proxy_profile_entry(
            source,
            row.line,
            &row.raw_line,
            "CompactCopy",
            &definition,
        )
        .unwrap();
        assert!(compact.contains(
            "#!REQUIREMENT CORE_VERSION>=22 CompactCopy = http, proxy.example.test, 8888 # keep\r\n"
        ));
        assert!(
            duplicate_proxy_profile_entry(source, row.line, "changed", "Copy", &definition)
                .is_err()
        );
        assert!(
            duplicate_proxy_profile_entry(source, row.line, &row.raw_line, "Example", &definition)
                .is_err()
        );
        assert!(
            duplicate_proxy_profile_entry(source, row.line, &row.raw_line, "example", &definition)
                .is_ok()
        );
    }

    #[test]
    fn source_edit_preserves_conditional_duplicates_comments_and_crlf() {
        let source = "# note\r\n[Proxy]\r\n  Example = http, proxy.example.test, 8080 # keep me\r\nExample = http, other.example.test, 8080 #!MACOS-ONLY\r\n#!REQUIREMENT CORE_VERSION>=22 Conditional = direct\r\n[Rule]\r\nFINAL,Example\r\n";
        let entries = proxy_profile_entries(source).unwrap();
        assert_eq!(entries.len(), 3);
        let mut definition = entries[1].definition.clone().unwrap();
        definition.port = Some(8888);
        let updated =
            update_proxy_profile_entry(source, entries[1].line, &entries[1].raw_line, &definition)
                .unwrap();
        assert_eq!(
            updated,
            source.replace("other.example.test, 8080", "other.example.test, 8888")
        );
        let mut conditional = entries[2].definition.clone().unwrap();
        conditional
            .parameters
            .push(("interface".into(), "en0".into()));
        let updated =
            update_proxy_profile_entry(source, entries[2].line, &entries[2].raw_line, &conditional)
                .unwrap();
        assert_eq!(
            updated,
            source.replace(
                "Conditional = direct",
                "Conditional = direct, interface=en0"
            )
        );
    }

    #[test]
    fn source_edit_ignores_includes_and_rejects_conflicts() {
        let source =
            "[Proxy]\n#!include /missing/mock.conf\nExample = direct\n[Rule]\nFINAL,Example\n";
        let entries = proxy_profile_entries(source).unwrap();
        assert_eq!(entries.len(), 1);
        let mut definition = entries[0].definition.clone().unwrap();
        definition
            .parameters
            .push(("interface".into(), "en0".into()));
        assert!(
            update_proxy_profile_entry(source, entries[0].line, "Example = reject\n", &definition)
                .is_err()
        );
        let changed = source.replace("Example = direct", "Example = reject");
        assert!(
            update_proxy_profile_entry(
                &changed,
                entries[0].line,
                &entries[0].raw_line,
                &definition
            )
            .is_err()
        );
    }

    #[test]
    fn source_edit_does_not_replace_a_short_body_inside_the_name() {
        let source = "[Proxy]\ndirect-node = direct # direct note";
        let entry = proxy_profile_entries(source).unwrap().remove(0);
        let mut definition = entry.definition.unwrap();
        definition.protocol = "reject".into();
        assert_eq!(
            update_proxy_profile_entry(source, entry.line, &entry.raw_line, &definition).unwrap(),
            "[Proxy]\ndirect-node = reject # direct note"
        );
    }

    #[test]
    fn edits_preserve_quotes_positionals_and_duplicate_parameters() {
        for source in [
            r#"http, proxy.example.test, 8080, "mock,user", "mock=pass", headers="X-Test: one,two""#,
            r#"external, exec="/opt/mock tool", local-port=8080, args="one,two", args="three=four""#,
            r#"snell, proxy.example.test, 443, psk="mock\\secret\"quoted", version=6"#,
            "wireguard, section-name=Example, test-timeout=5",
            "direct, interface=en0",
        ] {
            let parsed = parse_proxy_definition(source).unwrap();
            let rendered = serialize_proxy_definition(&parsed).unwrap();
            assert_eq!(parse_proxy_definition(&rendered).unwrap(), parsed);
        }
        let mut parsed = parse_proxy_definition(
            "http, old.example.test, 8080, mock-user, mock-pass, custom=keep",
        )
        .unwrap();
        parsed.server = Some("new.example.test".into());
        parsed.port = Some(8888);
        let rendered = serialize_proxy_definition(&parsed).unwrap();
        assert_eq!(
            rendered,
            "http, new.example.test, 8888, mock-user, mock-pass, custom=keep"
        );
    }

    #[test]
    fn quoted_comment_characters_survive_full_profile_parsing() {
        let definition = ProxyDefinition {
            protocol: "http".into(),
            server: Some("proxy.example.test".into()),
            port: Some(8080),
            positional: vec!["".into(), "mock#pass;word".into()],
            parameters: vec![("headers".into(), " X-Test: mock,value ".into())],
        };
        let body = serialize_proxy_definition(&definition).unwrap();
        let profile = parse_str(
            &format!("[Proxy]\nExample = {body}\n"),
            &ParseOptions::default(),
        )
        .unwrap();
        let entry = &profile.sections[0].entries[0];
        let Entry::Named { body, .. } = entry else {
            panic!("expected proxy entry")
        };
        assert_eq!(parse_proxy_definition(body).unwrap(), definition);
    }

    #[test]
    fn rejects_injection_and_ambiguous_layout_without_silently_dropping_fields() {
        let original = parse_proxy_definition("http, proxy.example.test, 8080").unwrap();
        let mut definition = original.clone();
        definition
            .parameters
            .push(("password".into(), "mock\n[Rule]\nFINAL,REJECT".into()));
        assert!(serialize_proxy_definition(&definition).is_err());
        definition = original.clone();
        definition.server = None;
        assert!(serialize_proxy_definition(&definition).is_err());
        definition = original.clone();
        definition.protocol = "wireguard".into();
        assert!(serialize_proxy_definition(&definition).is_err());
        definition = original;
        definition.port = None;
        definition.positional.push("443".into());
        assert!(serialize_proxy_definition(&definition).is_err());
    }
}
