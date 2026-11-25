//! Physical declarations for HTTP rewrites, mappings and port forwarding.

use crate::profile::{Entry, ParseOptions, parse_str};
use serde::{Deserialize, Serialize};

pub const REWRITE_EDITOR_SECTIONS: &[&str] = &[
    "URL Rewrite",
    "IP Rewrite",
    "Header Rewrite",
    "Body Rewrite",
    "Map Local",
    "Port Forwarding",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RewriteProfileEntry {
    pub line: usize,
    pub section_line: usize,
    pub body: String,
    pub raw_line: String,
    pub requirement: Option<String>,
    /// Trailing inline comment text without its delimiter, using the same
    /// rules as the profile parser (whitespace before `#`, `;` or `//`).
    pub comment: Option<String>,
    /// Delimiter of [`Self::comment`]: `"//"`, `"#"` or `";"`.
    pub comment_delimiter: Option<&'static str>,
    /// A `#`-commented line that parses as one plain entry of the section.
    /// Only listed by [`rewrite_profile_entries_with_disabled`]; the runtime
    /// editor additionally requires the engine grammar to accept it.
    pub disabled: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum RewriteProfileMutation {
    Update {
        line: usize,
        expected_raw_line: String,
        body: String,
        /// Absent or null keeps the current comment; `""` removes it.
        #[serde(default)]
        comment: Option<String>,
    },
    Add {
        body: String,
        before_line: Option<usize>,
        expected_raw_line: Option<String>,
        #[serde(default)]
        comment: Option<String>,
    },
    Delete {
        line: usize,
        expected_raw_line: String,
    },
    Duplicate {
        line: usize,
        expected_raw_line: String,
        body: Option<String>,
        /// Absent or null copies the source comment; `""` drops it.
        #[serde(default)]
        comment: Option<String>,
    },
    Move {
        line: usize,
        expected_raw_line: String,
        direction: i32,
    },
    /// Comment out an active declaration with `#`, or restore a disabled one.
    SetEnabled {
        line: usize,
        expected_raw_line: String,
        enabled: bool,
    },
}

/// Split the inline comment of a physical line (without line ending).
fn line_comment(content: &str) -> (Option<String>, Option<&'static str>) {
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

fn line_content(raw: &str) -> &str {
    raw.trim_end_matches(['\r', '\n'])
}

/// Like [`rewrite_profile_entries`], plus `#`-commented declarations
/// (`disabled: true`) in physical order so editors can show and re-enable them.
pub fn rewrite_profile_entries_with_disabled(
    source: &str,
    section: &str,
) -> Result<Vec<RewriteProfileEntry>, String> {
    let mut entries = rewrite_profile_entries(source, section)?;
    entries.extend(disabled_profile_entries(source, section)?);
    entries.sort_by_key(|entry| entry.line);
    Ok(entries)
}

/// The declaration a `#`-commented line would restore, if it is exactly one
/// plain entry of `section`.
fn disabled_declaration(section: &str, content: &str) -> Option<String> {
    let trimmed = content.trim_start();
    let rest = trimmed.strip_prefix('#')?;
    if rest.starts_with('!') {
        return None;
    }
    let restored = format!(
        "{}{}",
        &content[..content.len() - trimmed.len()],
        rest.strip_prefix(' ').unwrap_or(rest)
    );
    let candidate = restored.trim();
    if candidate.is_empty() || candidate.starts_with('#') || candidate.starts_with('[') {
        return None;
    }
    let entries = ordered_profile_entries(&format!("[{section}]\n{candidate}\n"), section).ok()?;
    (entries.len() == 1 && entries[0].requirement.is_none()).then_some(restored)
}

fn disabled_profile_entries(
    source: &str,
    section: &str,
) -> Result<Vec<RewriteProfileEntry>, String> {
    let profile = parse_str(
        source,
        &ParseOptions {
            expand_includes: false,
            keep_comments: true,
            ..Default::default()
        },
    )
    .map_err(|error| error.to_string())?;
    let lines: Vec<_> = source.split_inclusive('\n').collect();
    let mut entries = Vec::new();
    for block in profile.sections_named(section) {
        for entry in &block.entries {
            let Entry::Comment { line, .. } = entry else {
                continue;
            };
            let Some(raw) = lines.get(line - 1) else {
                continue;
            };
            let Some(restored) = disabled_declaration(section, line_content(raw)) else {
                continue;
            };
            let parsed =
                ordered_profile_entries(&format!("[{section}]\n{}\n", restored.trim()), section)?;
            let (comment, comment_delimiter) = line_comment(&restored);
            entries.push(RewriteProfileEntry {
                line: *line,
                section_line: block.line,
                body: parsed[0].body.clone(),
                raw_line: raw.to_string(),
                requirement: None,
                comment,
                comment_delimiter,
                disabled: true,
            });
        }
    }
    Ok(entries)
}

/// Replace the trailing comment of one physical line, keeping its
/// declaration, annotations and line ending. `""` removes the comment.
fn replace_line_comment(source: &str, line: usize, comment: &str) -> Result<String, String> {
    if comment.contains(['\r', '\n', '\0']) {
        return Err("comments must be single-line text".into());
    }
    let comment = comment.trim();
    let mut lines: Vec<String> = source.split_inclusive('\n').map(str::to_string).collect();
    let raw = lines
        .get(line - 1)
        .ok_or("rewrite source line is missing")?;
    let content = line_content(raw);
    let ending = raw[content.len()..].to_string();
    let code = crate::profile::strip_inline_comment(content)
        .0
        .trim_end()
        .to_string();
    let updated = if comment.is_empty() {
        code.clone()
    } else {
        let updated = format!("{code} // {comment}");
        let (kept, note) = crate::profile::strip_inline_comment(&updated);
        if kept != code || note != Some(&updated[code.len() + 1..]) {
            return Err("comment cannot be kept after this declaration".into());
        }
        updated
    };
    lines[line - 1] = format!("{updated}{ending}");
    Ok(lines.concat())
}

/// Apply an optional comment change to `line`, verifying that the line's
/// declaration and annotations are unchanged.
fn apply_comment(
    source: &str,
    section: &str,
    line: usize,
    comment: Option<&str>,
) -> Result<String, String> {
    let Some(comment) = comment else {
        return Ok(source.to_string());
    };
    let before = ordered_profile_entries(source, section)?;
    let updated = replace_line_comment(source, line, comment)?;
    let after = ordered_profile_entries(&updated, section)?;
    let same = before.len() == after.len()
        && before.iter().zip(&after).all(|(old, new)| {
            old.line == new.line
                && old.section_line == new.section_line
                && old.body == new.body
                && old.requirement == new.requirement
        });
    if !same {
        return Err("comment cannot be kept after this declaration".into());
    }
    Ok(updated)
}

pub fn rewrite_profile_entries(
    source: &str,
    section: &str,
) -> Result<Vec<RewriteProfileEntry>, String> {
    if !REWRITE_EDITOR_SECTIONS.contains(&section) {
        return Err("unsupported rewrite editor section".into());
    }
    ordered_profile_entries(source, section)
}

pub(in crate::profile) fn ordered_profile_entries(
    source: &str,
    section: &str,
) -> Result<Vec<RewriteProfileEntry>, String> {
    if !REWRITE_EDITOR_SECTIONS.contains(&section) && section != "SSID Setting" {
        return Err("unsupported ordered editor section".into());
    }
    let profile = parse_str(
        source,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .map_err(|error| error.to_string())?;
    let lines: Vec<_> = source.split_inclusive('\n').collect();
    let mut entries = Vec::new();
    for block in profile.sections_named(section) {
        for entry in &block.entries {
            if let Entry::List {
                value,
                line,
                requirement,
                ..
            } = entry
            {
                let raw_line = lines
                    .get(line - 1)
                    .ok_or("rewrite source line is missing")?
                    .to_string();
                let (comment, comment_delimiter) = line_comment(line_content(&raw_line));
                entries.push(RewriteProfileEntry {
                    line: *line,
                    section_line: block.line,
                    body: value.clone(),
                    raw_line,
                    requirement: requirement.clone(),
                    comment,
                    comment_delimiter,
                    disabled: false,
                });
            }
        }
    }
    Ok(entries)
}

fn check_body(section: &str, body: &str) -> Result<(), String> {
    if body.trim() != body || body.is_empty() || body.contains(['\r', '\n', '\0']) {
        return Err("rewrite body must be nonempty single-line text".into());
    }
    let entries = ordered_profile_entries(&format!("[{section}]\n{body}\n"), section)?;
    if entries.len() != 1 || entries[0].body != body || entries[0].requirement.is_some() {
        return Err(
            "rewrite body cannot introduce comments, conditions or other declarations".into(),
        );
    }
    Ok(())
}

fn selected<'a>(
    entries: &'a [RewriteProfileEntry],
    line: usize,
    raw: &str,
) -> Result<&'a RewriteProfileEntry, String> {
    entries
        .iter()
        .find(|entry| entry.line == line && entry.raw_line == raw)
        .ok_or_else(|| "rewrite changed outside the editor; reopen the editor".into())
}

fn offset(source: &str, line: usize) -> usize {
    source
        .split_inclusive('\n')
        .take(line - 1)
        .map(str::len)
        .sum()
}

pub fn edit_rewrite_profile_entry(
    source: &str,
    section: &str,
    mutation: &RewriteProfileMutation,
) -> Result<String, String> {
    if !REWRITE_EDITOR_SECTIONS.contains(&section) {
        return Err("unsupported rewrite editor section".into());
    }
    edit_ordered_profile_entry(source, section, mutation)
}

pub(in crate::profile) fn edit_ordered_profile_entry(
    source: &str,
    section: &str,
    mutation: &RewriteProfileMutation,
) -> Result<String, String> {
    crate::profile::validate_profile_source_edit(source, source)?;
    let entries = ordered_profile_entries(source, section)?;
    let newline = if source.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let result = match mutation {
        RewriteProfileMutation::Update {
            line,
            expected_raw_line,
            body,
            comment,
        } => {
            let entry = selected(&entries, *line, expected_raw_line)?;
            if entry.body == *body {
                if comment.is_none() {
                    return Ok(source.into());
                }
                apply_comment(source, section, *line, comment.as_deref())?
            } else {
                check_body(section, body)?;
                // Match only the declaration slice that preserves every annotation.
                let mut replacement = None;
                for (start, _) in expected_raw_line.match_indices(&entry.body) {
                    let mut candidate = source.to_string();
                    let start = offset(source, *line) + start;
                    candidate.replace_range(start..start + entry.body.len(), body);
                    let Ok(updated) = ordered_profile_entries(&candidate, section) else {
                        continue;
                    };
                    if updated.len() == entries.len()
                        && updated.iter().zip(&entries).all(|(new, old)| {
                            if old.line == *line {
                                new.line == old.line
                                    && new.section_line == old.section_line
                                    && new.requirement == old.requirement
                                    && new.body == *body
                            } else {
                                new == old
                            }
                        })
                    {
                        replacement = Some(candidate);
                        break;
                    }
                }
                let replaced = replacement
                    .ok_or("rewrite cannot be changed without altering its annotations")?;
                apply_comment(&replaced, section, *line, comment.as_deref())?
            }
        }
        RewriteProfileMutation::Add {
            body,
            before_line,
            expected_raw_line,
            comment,
        } => {
            check_body(section, body)?;
            let declaration = format!(
                "{}{newline}",
                crate::profile::base::with_inline_comment(body, comment.as_deref())?
            );
            match (before_line, expected_raw_line) {
                (Some(line), Some(raw)) => {
                    selected(&entries, *line, raw)?;
                    let mut result = source.to_string();
                    result.insert_str(offset(source, *line), &declaration);
                    result
                }
                (None, None) => {
                    crate::profile::base::insert_profile_declaration(source, section, &declaration)?
                }
                _ => {
                    return Err(
                        "rewrite insertion requires both an anchor line and raw declaration".into(),
                    );
                }
            }
        }
        RewriteProfileMutation::Delete {
            line,
            expected_raw_line,
        } => {
            let disabled = if REWRITE_EDITOR_SECTIONS.contains(&section) {
                disabled_profile_entries(source, section)?
            } else {
                Vec::new()
            };
            let entry = entries
                .iter()
                .chain(&disabled)
                .find(|entry| entry.line == *line && entry.raw_line == *expected_raw_line)
                .ok_or("rewrite changed outside the editor; reopen the editor")?;
            let start = offset(source, *line);
            let mut result = source.to_string();
            result.replace_range(start..start + entry.raw_line.len(), "");
            result
        }
        RewriteProfileMutation::Duplicate {
            line,
            expected_raw_line,
            body,
            comment,
        } => {
            let entry = selected(&entries, *line, expected_raw_line)?;
            let raw = if body.is_some() || comment.is_some() {
                let updated = edit_ordered_profile_entry(
                    source,
                    section,
                    &RewriteProfileMutation::Update {
                        line: *line,
                        expected_raw_line: expected_raw_line.clone(),
                        body: body.clone().unwrap_or_else(|| entry.body.clone()),
                        comment: comment.clone(),
                    },
                )?;
                ordered_profile_entries(&updated, section)?
                    .into_iter()
                    .find(|entry| entry.line == *line)
                    .ok_or("duplicate rewrite source is missing")?
                    .raw_line
            } else {
                entry.raw_line.clone()
            };
            let mut result = source.to_string();
            let raw = format!("{}{newline}", raw.trim_end_matches(['\r', '\n']));
            result.insert_str(offset(source, *line), &raw);
            result
        }
        RewriteProfileMutation::Move {
            line,
            expected_raw_line,
            direction,
        } => {
            if ![-1, 1].contains(direction) {
                return Err("rewrite move direction must be -1 or 1".into());
            }
            let entry = selected(&entries, *line, expected_raw_line)?;
            let index = entries
                .iter()
                .position(|candidate| candidate.line == *line)
                .ok_or("rewrite is missing")?;
            let destination = index
                .checked_add_signed(*direction as isize)
                .ok_or("rewrite is already at the boundary")?;
            let target = entries
                .get(destination)
                .filter(|target| target.section_line == entry.section_line)
                .ok_or("rewrites cannot be moved across section boundaries")?;
            let profile = parse_str(
                source,
                &ParseOptions {
                    expand_includes: false,
                    ..Default::default()
                },
            )
            .map_err(|error| error.to_string())?;
            let minimum = entry.line.min(target.line);
            let maximum = entry.line.max(target.line);
            if section == "SSID Setting"
                && profile
                    .sections
                    .iter()
                    .flat_map(|block| &block.entries)
                    .any(|entry| {
                        matches!(entry, Entry::Include { .. })
                            && entry.line() > minimum
                            && entry.line() < maximum
                    })
            {
                return Err(
                    "ordered declarations cannot be moved across include boundaries".into(),
                );
            }
            let mut lines: Vec<String> = source.split_inclusive('\n').map(str::to_string).collect();
            let content = |raw: &str| raw.trim_end_matches(['\r', '\n']).to_string();
            lines[entry.line - 1] = format!(
                "{}{}",
                content(&target.raw_line),
                &entry.raw_line[content(&entry.raw_line).len()..]
            );
            lines[target.line - 1] = format!(
                "{}{}",
                content(&entry.raw_line),
                &target.raw_line[content(&target.raw_line).len()..]
            );
            lines.concat()
        }
        RewriteProfileMutation::SetEnabled {
            line,
            expected_raw_line,
            enabled,
        } => {
            if !REWRITE_EDITOR_SECTIONS.contains(&section) {
                return Err("this section does not support disabled declarations".into());
            }
            let mut lines: Vec<String> = source.split_inclusive('\n').map(str::to_string).collect();
            if *enabled {
                let disabled = disabled_profile_entries(source, section)?;
                let entry = disabled
                    .iter()
                    .find(|entry| entry.line == *line && entry.raw_line == *expected_raw_line);
                let Some(entry) = entry else {
                    if entries
                        .iter()
                        .any(|entry| entry.line == *line && entry.raw_line == *expected_raw_line)
                    {
                        return Ok(source.into());
                    }
                    return Err("rewrite changed outside the editor; reopen the editor".into());
                };
                let content = line_content(&entry.raw_line);
                let restored = disabled_declaration(section, content)
                    .ok_or("disabled rewrite cannot be restored")?;
                lines[*line - 1] = format!("{restored}{}", &entry.raw_line[content.len()..]);
            } else {
                if disabled_profile_entries(source, section)?
                    .iter()
                    .any(|entry| entry.line == *line && entry.raw_line == *expected_raw_line)
                {
                    return Ok(source.into());
                }
                let entry = selected(&entries, *line, expected_raw_line)?;
                if entry.requirement.is_some() {
                    return Err("rewrites with conditions cannot be disabled".into());
                }
                let content = line_content(&entry.raw_line);
                let indent = content.len() - content.trim_start().len();
                lines[*line - 1] = format!(
                    "{}# {}{}",
                    &content[..indent],
                    &content[indent..],
                    &entry.raw_line[content.len()..]
                );
            }
            let result = lines.concat();
            let expected = if *enabled {
                entries.len() + 1
            } else {
                entries.len() - 1
            };
            if ordered_profile_entries(&result, section)?.len() != expected {
                return Err("rewrite cannot be toggled without changing other declarations".into());
            }
            result
        }
    };
    if result.len() > crate::profile::parse::MAX_PROFILE_DOCUMENT_BYTES {
        return Err("edited profile exceeds the document size limit".into());
    }
    ordered_profile_entries(&result, section)?;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edits_preserve_annotations_crlf_detached_references_and_other_blocks() {
        let source = "# keep\r\n[URL Rewrite]\r\n  ^https://example.test/old _ reject #!MACOS-ONLY # note\r\n#!include Extra.dconf\r\n# between\r\n^https://example.test/next _ reject\r\n[Rule]\r\nFINAL,DIRECT";
        let entries = rewrite_profile_entries(source, "URL Rewrite").unwrap();
        let entry = &entries[0];
        let update = RewriteProfileMutation::Update {
            line: entry.line,
            expected_raw_line: entry.raw_line.clone(),
            body: "^https://example.test/new _ reject".into(),
            comment: None,
        };
        assert_eq!(
            edit_rewrite_profile_entry(source, "URL Rewrite", &update).unwrap(),
            source.replace("/old", "/new")
        );
        let duplicate = RewriteProfileMutation::Duplicate {
            line: entry.line,
            expected_raw_line: entry.raw_line.clone(),
            body: None,
            comment: None,
        };
        assert_eq!(
            edit_rewrite_profile_entry(source, "URL Rewrite", &duplicate)
                .unwrap()
                .matches("#!MACOS-ONLY # note")
                .count(),
            2
        );
        let moved = edit_rewrite_profile_entry(
            source,
            "URL Rewrite",
            &RewriteProfileMutation::Move {
                line: entry.line,
                expected_raw_line: entry.raw_line.clone(),
                direction: 1,
            },
        )
        .unwrap();
        assert!(moved.contains("#!include Extra.dconf\r\n# between\r\n  ^https://example.test/old _ reject #!MACOS-ONLY # note\r\n"));
        assert!(moved.ends_with("FINAL,DIRECT"));
        let deleted = edit_rewrite_profile_entry(
            source,
            "URL Rewrite",
            &RewriteProfileMutation::Delete {
                line: entry.line,
                expected_raw_line: entry.raw_line.clone(),
            },
        )
        .unwrap();
        assert_eq!(deleted, source.replace(&entry.raw_line, ""));
    }

    #[test]
    fn reports_and_edits_inline_comments() {
        let source = "[URL Rewrite]\n^https://example.test/a _ reject # hash note\n^https://example.test/b _ reject // slash note\n^https://example.test/c _ reject ; semi note\n^https://example.test/d _ reject #!MACOS-ONLY\n^https://example.test/e _ reject\r\n";
        let entries = rewrite_profile_entries(source, "URL Rewrite").unwrap();
        let comments: Vec<_> = entries
            .iter()
            .map(|entry| (entry.comment.as_deref(), entry.comment_delimiter))
            .collect();
        assert_eq!(
            comments,
            [
                (Some("hash note"), Some("#")),
                (Some("slash note"), Some("//")),
                (Some("semi note"), Some(";")),
                (None, None),
                (None, None),
            ]
        );
        assert!(entries.iter().all(|entry| !entry.disabled));

        let update = |entry: &RewriteProfileEntry, body: &str, comment: Option<&str>| {
            edit_rewrite_profile_entry(
                source,
                "URL Rewrite",
                &RewriteProfileMutation::Update {
                    line: entry.line,
                    expected_raw_line: entry.raw_line.clone(),
                    body: body.into(),
                    comment: comment.map(str::to_string),
                },
            )
        };
        // Absent keeps the comment and changes only the body.
        assert_eq!(
            update(&entries[0], "^https://example.test/z _ reject", None).unwrap(),
            source.replace("/a _", "/z _")
        );
        // A new comment is written as a trailing `//` comment.
        assert_eq!(
            update(&entries[0], &entries[0].body, Some("fresh")).unwrap(),
            source.replace("# hash note", "// fresh")
        );
        // An empty comment removes it; CRLF and conditions survive.
        assert_eq!(
            update(&entries[1], &entries[1].body, Some("")).unwrap(),
            source.replace(" // slash note", "")
        );
        assert_eq!(
            update(&entries[3], &entries[3].body, Some("cond")).unwrap(),
            source.replace("#!MACOS-ONLY\n", "#!MACOS-ONLY // cond\n")
        );
        assert_eq!(
            update(&entries[4], "^https://example.test/f _ reject", Some("new")).unwrap(),
            source.replace("/e _ reject\r\n", "/f _ reject // new\r\n")
        );
        assert!(update(&entries[4], &entries[4].body, Some("two\nlines")).is_err());

        let added = edit_rewrite_profile_entry(
            source,
            "URL Rewrite",
            &RewriteProfileMutation::Add {
                body: "^https://example.test/g _ reject".into(),
                before_line: Some(entries[0].line),
                expected_raw_line: Some(entries[0].raw_line.clone()),
                comment: Some("added".into()),
            },
        )
        .unwrap();
        assert!(added.contains(
            "[URL Rewrite]\n^https://example.test/g _ reject // added\r\n^https://example.test/a"
        ));

        let duplicated = edit_rewrite_profile_entry(
            source,
            "URL Rewrite",
            &RewriteProfileMutation::Duplicate {
                line: entries[0].line,
                expected_raw_line: entries[0].raw_line.clone(),
                body: None,
                comment: Some(String::new()),
            },
        )
        .unwrap();
        assert!(duplicated.contains(
            "^https://example.test/a _ reject\r\n^https://example.test/a _ reject # hash note\n"
        ));
    }

    #[test]
    fn lists_and_toggles_disabled_declarations() {
        let source = "[URL Rewrite]\n# ^https://example.test/off _ reject // why\n# plain prose comment\n#!include Extra.dconf\n^https://example.test/on _ reject\n[Rule]\n# DOMAIN,example.test,DIRECT\nFINAL,DIRECT\n";
        assert_eq!(
            rewrite_profile_entries(source, "URL Rewrite")
                .unwrap()
                .len(),
            1
        );
        let mut entries = rewrite_profile_entries_with_disabled(source, "URL Rewrite").unwrap();
        // Profile syntax cannot tell prose from a declaration; the engine
        // grammar filter in the runtime editor drops such candidates.
        assert_eq!(entries.len(), 3);
        assert_eq!(entries.remove(1).body, "plain prose comment");
        let off = &entries[0];
        assert!(off.disabled);
        assert_eq!(off.line, 2);
        assert_eq!(off.body, "^https://example.test/off _ reject");
        assert_eq!(off.comment.as_deref(), Some("why"));
        assert_eq!(off.comment_delimiter, Some("//"));
        let on = &entries[1];
        assert!(!on.disabled);

        // Ordinary edits never touch disabled lines.
        assert!(
            edit_rewrite_profile_entry(
                source,
                "URL Rewrite",
                &RewriteProfileMutation::Update {
                    line: off.line,
                    expected_raw_line: off.raw_line.clone(),
                    body: "^https://example.test/x _ reject".into(),
                    comment: None,
                },
            )
            .is_err()
        );
        let toggle = |entry: &RewriteProfileEntry, enabled: bool| {
            edit_rewrite_profile_entry(
                source,
                "URL Rewrite",
                &RewriteProfileMutation::SetEnabled {
                    line: entry.line,
                    expected_raw_line: entry.raw_line.clone(),
                    enabled,
                },
            )
            .unwrap()
        };
        assert_eq!(
            toggle(off, true),
            source.replace("# ^https://example.test/off", "^https://example.test/off")
        );
        assert_eq!(
            toggle(on, false),
            source.replace("\n^https://example.test/on", "\n# ^https://example.test/on")
        );
        assert_eq!(toggle(off, false), source);
        assert_eq!(toggle(on, true), source);
        let deleted = edit_rewrite_profile_entry(
            source,
            "URL Rewrite",
            &RewriteProfileMutation::Delete {
                line: off.line,
                expected_raw_line: off.raw_line.clone(),
            },
        )
        .unwrap();
        assert_eq!(deleted, source.replace(&off.raw_line, ""));
        let conditional = "[URL Rewrite]\n^https://example.test/c _ reject #!MACOS-ONLY\n";
        let entry = &rewrite_profile_entries(conditional, "URL Rewrite").unwrap()[0];
        assert!(
            edit_rewrite_profile_entry(
                conditional,
                "URL Rewrite",
                &RewriteProfileMutation::SetEnabled {
                    line: entry.line,
                    expected_raw_line: entry.raw_line.clone(),
                    enabled: false,
                },
            )
            .is_err()
        );
    }

    #[test]
    fn guards_mutations_and_section_boundaries() {
        for section in REWRITE_EDITOR_SECTIONS {
            let source = format!("[{section}]\nfirst\n[{section}]\nsecond");
            let entries = rewrite_profile_entries(&source, section).unwrap();
            assert!(
                edit_rewrite_profile_entry(
                    &source,
                    section,
                    &RewriteProfileMutation::Move {
                        line: 2,
                        expected_raw_line: entries[0].raw_line.clone(),
                        direction: 1
                    }
                )
                .is_err()
            );
            assert!(
                edit_rewrite_profile_entry(
                    &source,
                    section,
                    &RewriteProfileMutation::Delete {
                        line: 2,
                        expected_raw_line: "stale".into()
                    }
                )
                .is_err()
            );
            for body in [
                "value\n[Rule]",
                "value # comment",
                "value #!MACOS-ONLY",
                "#!include Extra.dconf",
                "",
            ] {
                assert!(
                    edit_rewrite_profile_entry(
                        &source,
                        section,
                        &RewriteProfileMutation::Add {
                            body: body.into(),
                            before_line: None,
                            expected_raw_line: None,
                            comment: None,
                        }
                    )
                    .is_err()
                );
            }
            let managed = format!("#!MANAGED-CONFIG https://example.test/profile\n{source}");
            assert!(
                edit_rewrite_profile_entry(
                    &managed,
                    section,
                    &RewriteProfileMutation::Delete {
                        line: 3,
                        expected_raw_line: "first\n".into()
                    }
                )
                .is_err()
            );
        }
        assert!(rewrite_profile_entries("[Rule]\nFINAL,DIRECT", "Rule").is_err());
    }
}
