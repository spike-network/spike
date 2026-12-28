//! The profile text a YAML configuration converts to, written section by
//! section with the YAML line of each line, and the notes on what changed.

use std::collections::{HashMap, HashSet};

use super::yaml::{Node, YamlError};
use crate::profile::comment::strip_inline_comment;
use crate::profile::document::MAX_PROFILE_EXPANDED_BYTES;

/// Profile text converted from a YAML configuration.
pub(crate) struct Converted {
    pub text: String,
    /// The YAML line of each profile line, in order.
    pub lines: Vec<usize>,
    pub notes: Vec<Note>,
}

/// A setting the conversion left out or changed.
pub(crate) struct Note {
    pub line: usize,
    /// The profile section the setting belongs to.
    pub section: &'static str,
    pub message: String,
}

pub(super) const GENERAL: &str = "General";
pub(super) const PROXY: &str = "Proxy";
pub(super) const GROUP: &str = "Proxy Group";
pub(super) const RULE: &str = "Rule";
pub(super) const SUB_RULE: &str = "Sub Rule";
pub(super) const HOST: &str = "Host";

struct Section {
    name: String,
    /// The YAML line of a section written even when it has no lines.
    header: Option<usize>,
    lines: Vec<(usize, String)>,
}

/// The profile being written, with the YAML line of each line.
pub(super) struct Output {
    sections: Vec<Section>,
    indices: HashMap<String, usize>,
    // A small source can repeat a long URL, name or warning many times.
    remaining: usize,
    overflow: Option<usize>,
    notes: Vec<Note>,
    /// The YAML line of the first `GEOSITE` rule or rule set item.
    geosite: Option<usize>,
}

impl Output {
    pub(super) fn new() -> Self {
        let mut out = Self {
            sections: Vec::new(),
            indices: HashMap::new(),
            remaining: MAX_PROFILE_EXPANDED_BYTES,
            overflow: None,
            notes: Vec::new(),
            geosite: None,
        };
        for name in [GENERAL, PROXY, GROUP, RULE, HOST] {
            out.section(name);
        }
        out
    }

    fn section(&mut self, name: &str) -> &mut Section {
        if let Some(&index) = self.indices.get(name) {
            return &mut self.sections[index];
        }
        self.indices.insert(name.into(), self.sections.len());
        self.sections.push_mut(Section {
            name: name.into(),
            header: None,
            lines: Vec::new(),
        })
    }

    fn reserve(&mut self, line: usize, bytes: usize) -> bool {
        if let Some(rest) = self.remaining.checked_sub(bytes) {
            self.remaining = rest;
            true
        } else {
            self.overflow.get_or_insert(line);
            self.remaining = 0;
            false
        }
    }

    /// Stop producers early. No partial output may reach the profile parser.
    pub(super) fn check(&self) -> Result<(), YamlError> {
        if let Some(line) = self.overflow {
            return Err(YamlError {
                line,
                message: format!("YAML conversion exceeds {MAX_PROFILE_EXPANDED_BYTES} bytes"),
            });
        }
        Ok(())
    }

    /// Adds a line to a section; a section not seen before follows the others.
    pub(super) fn push(&mut self, section: &str, line: usize, text: String) {
        if !self.reserve(line, text.len() + 1) {
            return;
        }
        if section != GENERAL && text.starts_with("GEOSITE,") {
            self.geosite.get_or_insert(line);
        }
        self.section(section).lines.push((line, text));
    }

    /// Adds a section that is written even if no line is added to it.
    pub(super) fn open(&mut self, section: &str, line: usize) {
        self.section(section).header.get_or_insert(line);
    }

    /// The YAML line of the first `GEOSITE` rule or rule set item written.
    pub(super) fn geosite(&self) -> Option<usize> {
        self.geosite
    }

    pub(super) fn note(&mut self, line: usize, section: &'static str, message: impl Into<String>) {
        let message = message.into();
        if self.reserve(line, message.len()) {
            self.notes.push(Note {
                line,
                section,
                message,
            });
        }
    }

    pub(super) fn finish(self) -> Result<Converted, YamlError> {
        self.check()?;
        let mut text = String::new();
        let mut lines = Vec::new();
        for section in self.sections {
            let Some(first) = section
                .header
                .or_else(|| section.lines.first().map(|&(line, _)| line))
            else {
                continue;
            };
            text.push('[');
            text.push_str(&section.name);
            text.push_str("]\n");
            lines.push(first);
            for (line, entry) in section.lines {
                text.push_str(&entry);
                text.push('\n');
                lines.push(line);
            }
        }
        let mut notes = self.notes;
        notes.sort_by_key(|note| note.line);
        Ok(Converted { text, lines, notes })
    }
}

/// A section argument made from a YAML name: letters, digits, `-` and `_`,
/// distinct, ignoring case, from `reserved` and the names already `taken`.
pub(super) fn section_name(
    name: &str,
    fallback: &str,
    reserved: &[&str],
    taken: &mut HashSet<String>,
) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let base = match cleaned.trim_matches('-') {
        "" => fallback.to_string(),
        base => base.to_string(),
    };
    let mut candidate = base.clone();
    let mut count = 2;
    while taken.contains(&candidate.to_lowercase())
        || reserved
            .iter()
            .any(|name| name.eq_ignore_ascii_case(&candidate))
    {
        candidate = format!("{base}-{count}");
        count += 1;
    }
    taken.insert(candidate.to_lowercase());
    candidate
}

/// Whether a profile line keeps all of `text`: it is a single line and no
/// part of it reads as a comment.
pub(super) fn fits_line(text: &str) -> bool {
    !text.contains(['\r', '\n']) && strip_inline_comment(text).1.is_none()
}

/// The error for field `key` of `node`, at the field's line.
pub(super) fn field_error<'a>(
    node: &'a Node,
    key: &'a str,
) -> impl FnOnce(String) -> YamlError + 'a {
    move |message| YamlError {
        line: line_of(node, key),
        message,
    }
}

/// The line of field `key` of `node`, or of `node` when it has no such field.
pub(super) fn line_of(node: &Node, key: &str) -> usize {
    node.entries()
        .and_then(|entries| entries.iter().find(|(name, _)| name.scalar() == Some(key)))
        .map_or(node.line, |(name, _)| name.line)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conversion_never_returns_a_partial_profile_after_overflow() {
        let mut out = Output::new();
        out.remaining = 8;
        out.push(RULE, 1, "a".into());
        out.note(2, RULE, "123456");
        assert!(out.check().is_ok());
        out.push(RULE, 3, "FINAL,DIRECT".into());
        out.note(4, RULE, "extra");
        assert_eq!(out.notes.len(), 1);
        assert_eq!(out.finish().err().unwrap().line, 3);
    }
}
