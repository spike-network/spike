//! The profile text a YAML configuration converts to, written section by
//! section with the YAML line of each line, and the notes on what changed.

use std::collections::HashSet;

use super::yaml::{Node, YamlError};
use crate::profile::comment::strip_inline_comment;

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
    notes: Vec<Note>,
    /// The YAML line of the first `GEOSITE` rule or rule set item.
    geosite: Option<usize>,
}

impl Output {
    pub(super) fn new() -> Self {
        Self {
            sections: [GENERAL, PROXY, GROUP, RULE, HOST]
                .map(|name| Section {
                    name: name.into(),
                    header: None,
                    lines: Vec::new(),
                })
                .into(),
            notes: Vec::new(),
            geosite: None,
        }
    }

    /// Adds a line to a section; a section not seen before follows the others.
    pub(super) fn push(&mut self, section: &str, line: usize, text: String) {
        if section != GENERAL && text.starts_with("GEOSITE,") {
            self.geosite.get_or_insert(line);
        }
        match self.sections.iter_mut().find(|known| known.name == section) {
            Some(known) => known.lines.push((line, text)),
            None => self.sections.push(Section {
                name: section.into(),
                header: None,
                lines: vec![(line, text)],
            }),
        }
    }

    /// Adds a section that is written even if no line is added to it.
    pub(super) fn open(&mut self, section: &str, line: usize) {
        match self.sections.iter_mut().find(|known| known.name == section) {
            Some(known) => known.header = Some(known.header.unwrap_or(line)),
            None => self.sections.push(Section {
                name: section.into(),
                header: Some(line),
                lines: Vec::new(),
            }),
        }
    }

    /// The YAML line of the first `GEOSITE` rule or rule set item written.
    pub(super) fn geosite(&self) -> Option<usize> {
        self.geosite
    }

    pub(super) fn note(&mut self, line: usize, section: &'static str, message: impl Into<String>) {
        self.notes.push(Note {
            line,
            section,
            message: message.into(),
        });
    }

    pub(super) fn finish(self) -> Converted {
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
        Converted { text, lines, notes }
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
