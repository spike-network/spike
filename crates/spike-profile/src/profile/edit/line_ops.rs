//! Shared lossless physical-line primitives and parameterized key/value section editing.

use crate::profile::{Entry, ParseOptions, Profile, parse_physical_str, parse_str};

pub(in crate::profile) fn detect_newline(source: &str) -> &'static str {
    if source.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    }
}

/// Byte offset of the start of 1-based physical `line`.
pub(in crate::profile) fn line_offset(source: &str, line: usize) -> usize {
    source
        .split_inclusive('\n')
        .take(line.saturating_sub(1))
        .map(str::len)
        .sum()
}

/// Split a physical line into `(content_without_ending, line_ending)`.
pub(in crate::profile) fn split_line_ending(raw: &str) -> (&str, &str) {
    let content = raw.trim_end_matches(['\r', '\n']);
    (content, &raw[content.len()..])
}

pub(in crate::profile) fn delete_physical_line(source: &str, line: usize, raw: &str) -> String {
    let offset = line_offset(source, line);
    let mut result = source.to_string();
    result.replace_range(offset..offset + raw.len(), "");
    result
}

pub(in crate::profile) fn insert_line_before(
    source: &str,
    line: usize,
    declaration: &str,
) -> String {
    let mut result = source.to_string();
    result.insert_str(line_offset(source, line), declaration);
    result
}

/// Swap the contents of two 1-based physical lines while keeping each line
/// ending (`\r\n`, `\n`, or EOF) attached to its original line index.
pub(in crate::profile) fn swap_physical_lines(
    source: &str,
    line_a: usize,
    line_b: usize,
) -> String {
    let mut lines: Vec<String> = source.split_inclusive('\n').map(str::to_string).collect();
    let (content_a, ending_a) = split_line_ending(&lines[line_a - 1]);
    let (content_b, ending_b) = split_line_ending(&lines[line_b - 1]);
    let new_a = format!("{content_b}{ending_a}");
    let new_b = format!("{content_a}{ending_b}");
    lines[line_a - 1] = new_a;
    lines[line_b - 1] = new_b;
    lines.concat()
}

pub(in crate::profile) fn check_document_size(source: &str) -> Result<(), String> {
    if source.len() > crate::profile::document::MAX_PROFILE_DOCUMENT_BYTES {
        return Err("edited profile exceeds the document size limit".into());
    }
    Ok(())
}

/// Replace `old_body` on 1-based physical `line`, scanning every match in
/// `raw_line` until `matches_expected` proves annotations and other rows stayed intact.
pub(in crate::profile) fn replace_body_preserving_annotations(
    source: &str,
    line: usize,
    raw_line: &str,
    old_body: &str,
    new_body: &str,
    mut matches_expected: impl FnMut(&str) -> Result<bool, String>,
    failure_message: &str,
) -> Result<String, String> {
    let offset = line_offset(source, line);
    for (start, _) in raw_line.match_indices(old_body) {
        let mut candidate = source.to_string();
        candidate.replace_range(offset + start..offset + start + old_body.len(), new_body);
        if matches_expected(&candidate)? {
            return Ok(candidate);
        }
    }
    Err(failure_message.into())
}

pub(in crate::profile) struct KvSectionSpec {
    pub label: &'static str,
    pub sections: &'static [&'static str],
    pub probe_section: &'static str,
    pub find_equals: fn(&str) -> Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::profile) struct KvSectionEntry {
    pub line: usize,
    pub section_line: usize,
    pub section: String,
    pub raw_line: String,
    pub requirement: Option<String>,
    pub name: String,
    pub value: String,
}

impl KvSectionSpec {
    pub(in crate::profile) fn entries(&self, source: &str) -> Result<Vec<KvSectionEntry>, String> {
        let profile = parse_physical_str(source).map_err(|error| error.to_string())?;
        let lines: Vec<_> = source.split_inclusive('\n').collect();
        let mut entries = Vec::new();
        for section in profile.sections.iter().filter(|section| {
            self.sections
                .iter()
                .any(|name| section.name.eq_ignore_ascii_case(name))
        }) {
            for entry in &section.entries {
                let Some((name, value)) = entry.kv_or_named() else {
                    continue;
                };
                let line = entry.line();
                entries.push(KvSectionEntry {
                    line,
                    section_line: section.line,
                    section: section.name.clone(),
                    raw_line: lines
                        .get(line - 1)
                        .ok_or_else(|| format!("{} source line is missing", self.label))?
                        .to_string(),
                    requirement: entry.requirement().map(str::to_string),
                    name: name.to_string(),
                    value: value.to_string(),
                });
            }
        }
        Ok(entries)
    }

    pub(in crate::profile) fn serialize(&self, name: &str, value: &str) -> Result<String, String> {
        if name.trim().is_empty()
            || value.trim().is_empty()
            || name.contains(['\r', '\n', '\0'])
            || value.contains(['\r', '\n', '\0'])
        {
            return Err(format!(
                "{} name and value must be nonempty single-line text",
                self.label
            ));
        }
        let body = format!("{name} = {value}");
        let entries = self.entries(&format!("[{}]\n{body}\n", self.probe_section))?;
        if entries.len() != 1
            || entries[0].name != name
            || entries[0].value != value
            || entries[0].requirement.is_some()
        {
            return Err(format!(
                "{} fields cannot introduce comments, conditions or other declarations",
                self.label
            ));
        }
        Ok(body)
    }

    fn selected<'a>(
        &self,
        entries: &'a [KvSectionEntry],
        line: usize,
        raw: &str,
    ) -> Result<&'a KvSectionEntry, String> {
        entries
            .iter()
            .find(|entry| entry.line == line && entry.raw_line == raw)
            .ok_or_else(|| {
                format!(
                    "{} entry changed outside the editor; reopen the editor",
                    self.label
                )
            })
    }

    fn checked(&self, source: String) -> Result<String, String> {
        check_document_size(&source)?;
        self.entries(&source)?;
        Ok(source)
    }

    pub(in crate::profile) fn update(
        &self,
        source: &str,
        line: usize,
        raw: &str,
        name: &str,
        value: &str,
    ) -> Result<String, String> {
        validate_profile_source_edit(source, source)?;
        self.serialize(name, value)?;
        let entries = self.entries(source)?;
        let entry = self.selected(&entries, line, raw)?;
        if entry.name == name && entry.value == value {
            return Ok(source.into());
        }
        let (content, _) = split_line_ending(raw);
        let code = crate::profile::strip_inline_comment(content).0.trim();
        let (declaration, _) = crate::profile::comment::split_requirement(code);
        let declaration_start = if code.starts_with(&declaration) {
            0
        } else if code.ends_with(&declaration) {
            code.len() - declaration.len()
        } else {
            return Err(format!(
                "{} declaration moved outside the editor",
                self.label
            ));
        };
        let offset = code.as_ptr() as usize - content.as_ptr() as usize + declaration_start;
        let equals = (self.find_equals)(&declaration)
            .ok_or_else(|| format!("{} declaration is missing '='", self.label))?;
        let name_start = offset
            + declaration[..equals]
                .find(&entry.name)
                .ok_or_else(|| format!("{} name moved outside the editor", self.label))?;
        let value_start = offset
            + equals
            + 1
            + declaration[equals + 1..]
                .find(&entry.value)
                .ok_or_else(|| format!("{} value moved outside the editor", self.label))?;
        let mut updated_line = raw.to_string();
        updated_line.replace_range(value_start..value_start + entry.value.len(), value);
        updated_line.replace_range(name_start..name_start + entry.name.len(), name);
        let mut lines: Vec<_> = source.split_inclusive('\n').map(str::to_string).collect();
        lines[line - 1] = updated_line;
        let result = self.checked(lines.concat())?;
        let updated = self.entries(&result)?;
        if updated.len() != entries.len()
            || !updated.iter().zip(&entries).all(|(new, old)| {
                if old.line == line {
                    new.line == old.line
                        && new.section_line == old.section_line
                        && new.requirement == old.requirement
                        && new.name == name
                        && new.value == value
                } else {
                    new == old
                }
            })
        {
            return Err(format!(
                "{} edit would change annotations or other declarations",
                self.label
            ));
        }
        Ok(result)
    }

    pub(in crate::profile) fn add(
        &self,
        source: &str,
        name: &str,
        value: &str,
        section: &str,
        before: Option<(usize, &str)>,
        anchor_mismatch_error: Option<&str>,
    ) -> Result<String, String> {
        validate_profile_source_edit(source, source)?;
        let body = self.serialize(name, value)?;
        let declaration = format!("{body}{}", detect_newline(source));
        let result = if let Some((line, raw)) = before {
            let entries = self.entries(source)?;
            let anchor = self.selected(&entries, line, raw)?;
            if let Some(error) = anchor_mismatch_error
                && anchor.section != section
            {
                return Err(error.into());
            }
            insert_line_before(source, line, &declaration)
        } else {
            insert_profile_declaration(source, section, &declaration)?
        };
        self.checked(result)
    }

    pub(in crate::profile) fn delete(
        &self,
        source: &str,
        line: usize,
        raw: &str,
    ) -> Result<String, String> {
        validate_profile_source_edit(source, source)?;
        let entries = self.entries(source)?;
        self.selected(&entries, line, raw)?;
        self.checked(delete_physical_line(source, line, raw))
    }

    pub(in crate::profile) fn move_entry(
        &self,
        source: &str,
        line: usize,
        raw: &str,
        direction: i32,
    ) -> Result<String, String> {
        validate_profile_source_edit(source, source)?;
        if !matches!(direction, -1 | 1) {
            return Err(format!("{} move direction must be -1 or 1", self.label));
        }
        let entries = self.entries(source)?;
        let entry = self.selected(&entries, line, raw)?;
        let index = entries
            .iter()
            .position(|candidate| candidate.line == line)
            .ok_or_else(|| format!("{} entry is missing", self.label))?;
        let target = index
            .checked_add_signed(direction as isize)
            .and_then(|index| entries.get(index))
            .filter(|target| target.section_line == entry.section_line)
            .ok_or_else(|| {
                format!(
                    "{} entries cannot be moved across section boundaries",
                    self.label
                )
            })?;
        self.checked(swap_physical_lines(source, entry.line, target.line))
    }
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

/// Validate a complete local source edit without resolving external documents.
pub fn validate_profile_source_edit(original: &str, source: &str) -> Result<(), String> {
    validate_source_edit(original, source, true, false)
}

/// [`validate_profile_source_edit`] for the text of a whole document, where a
/// YAML configuration is checked as the profile it converts to.
pub fn validate_document_source_edit(original: &str, source: &str) -> Result<(), String> {
    let options = ParseOptions {
        yaml_config: true,
        ..ParseOptions::physical()
    };
    validate_source_edit_with(original, source, true, false, &options)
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
    validate_source_edit_with(
        original,
        source,
        check_rule_policies,
        local_testing_sources,
        &ParseOptions::physical(),
    )
}

fn validate_source_edit_with(
    original: &str,
    source: &str,
    check_rule_policies: bool,
    local_testing_sources: bool,
    options: &ParseOptions,
) -> Result<(), String> {
    let parse = |text: &str| -> Result<Profile, String> {
        parse_str(text, options).map_err(|error| error.to_string())
    };
    if crate::profile::profile_source_metadata(original)?
        .iter()
        .any(|meta| meta.key.eq_ignore_ascii_case("MANAGED-CONFIG"))
    {
        return Err("managed profiles are read-only; create a local copy first".into());
    }
    let mut candidate = parse(source)?;
    // A malformed original has no reliable semantic baseline; a repair must
    // pass validation against an empty document rather than retain old errors.
    let mut original = parse(original).or_else(|_| parse(""))?;
    if local_testing_sources {
        for profile in [&mut original, &mut candidate] {
            for section in profile
                .sections
                .iter_mut()
                .filter(|section| section.name == "Testing")
            {
                section
                    .entries
                    .retain(|entry| !matches!(entry, Entry::Include { .. }));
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
