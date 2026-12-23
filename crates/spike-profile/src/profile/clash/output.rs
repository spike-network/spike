//! The profile text a YAML configuration converts to, written section by
//! section with the YAML line of each line, and the notes on what changed.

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
pub(super) const HOST: &str = "Host";

struct Section {
    name: String,
    lines: Vec<(usize, String)>,
}

/// The profile being written, with the YAML line of each line.
pub(super) struct Output {
    sections: Vec<Section>,
    notes: Vec<Note>,
}

impl Output {
    pub(super) fn new() -> Self {
        Self {
            sections: [GENERAL, PROXY, GROUP, RULE, HOST]
                .map(|name| Section {
                    name: name.into(),
                    lines: Vec::new(),
                })
                .into(),
            notes: Vec::new(),
        }
    }

    /// Adds a line to a section; a section not seen before follows the others.
    pub(super) fn push(&mut self, section: &str, line: usize, text: String) {
        match self.sections.iter_mut().find(|known| known.name == section) {
            Some(known) => known.lines.push((line, text)),
            None => self.sections.push(Section {
                name: section.into(),
                lines: vec![(line, text)],
            }),
        }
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
            let Some(&(first, _)) = section.lines.first() else {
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
