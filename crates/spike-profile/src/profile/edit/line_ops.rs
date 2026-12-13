//! Shared lossless physical-line primitives and parameterized key/value section editing.

use crate::profile::parse_physical_str;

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
    if source.len() > crate::profile::parse::MAX_PROFILE_DOCUMENT_BYTES {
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
        crate::profile::validate_profile_source_edit(source, source)?;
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
        crate::profile::validate_profile_source_edit(source, source)?;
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
            crate::profile::base::insert_profile_declaration(source, section, &declaration)?
        };
        self.checked(result)
    }

    pub(in crate::profile) fn delete(
        &self,
        source: &str,
        line: usize,
        raw: &str,
    ) -> Result<String, String> {
        crate::profile::validate_profile_source_edit(source, source)?;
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
        crate::profile::validate_profile_source_edit(source, source)?;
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
