//! Physical declarations for HTTP rewrites, mappings and port forwarding.

use super::{Entry, ParseOptions, parse_str};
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
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum RewriteProfileMutation {
    Update {
        line: usize,
        expected_raw_line: String,
        body: String,
    },
    Add {
        body: String,
        before_line: Option<usize>,
        expected_raw_line: Option<String>,
    },
    Delete {
        line: usize,
        expected_raw_line: String,
    },
    Duplicate {
        line: usize,
        expected_raw_line: String,
        body: Option<String>,
    },
    Move {
        line: usize,
        expected_raw_line: String,
        direction: i32,
    },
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

pub(super) fn ordered_profile_entries(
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
                entries.push(RewriteProfileEntry {
                    line: *line,
                    section_line: block.line,
                    body: value.clone(),
                    raw_line: lines
                        .get(line - 1)
                        .ok_or("rewrite source line is missing")?
                        .to_string(),
                    requirement: requirement.clone(),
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

pub(super) fn edit_ordered_profile_entry(
    source: &str,
    section: &str,
    mutation: &RewriteProfileMutation,
) -> Result<String, String> {
    super::validate_profile_source_edit(source, source)?;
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
        } => {
            let entry = selected(&entries, *line, expected_raw_line)?;
            if entry.body == *body {
                return Ok(source.into());
            }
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
            replacement.ok_or("rewrite cannot be changed without altering its annotations")?
        }
        RewriteProfileMutation::Add {
            body,
            before_line,
            expected_raw_line,
        } => {
            check_body(section, body)?;
            let declaration = format!("{body}{newline}");
            match (before_line, expected_raw_line) {
                (Some(line), Some(raw)) => {
                    selected(&entries, *line, raw)?;
                    let mut result = source.to_string();
                    result.insert_str(offset(source, *line), &declaration);
                    result
                }
                (None, None) => {
                    super::editor::insert_profile_declaration(source, section, &declaration)?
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
            let entry = selected(&entries, *line, expected_raw_line)?;
            let start = offset(source, *line);
            let mut result = source.to_string();
            result.replace_range(start..start + entry.raw_line.len(), "");
            result
        }
        RewriteProfileMutation::Duplicate {
            line,
            expected_raw_line,
            body,
        } => {
            let entry = selected(&entries, *line, expected_raw_line)?;
            let raw = if let Some(body) = body {
                let updated = edit_ordered_profile_entry(
                    source,
                    section,
                    &RewriteProfileMutation::Update {
                        line: *line,
                        expected_raw_line: expected_raw_line.clone(),
                        body: body.clone(),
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
    };
    if result.len() > super::parse::MAX_PROFILE_DOCUMENT_BYTES {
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
        };
        assert_eq!(
            edit_rewrite_profile_entry(source, "URL Rewrite", &update).unwrap(),
            source.replace("/old", "/new")
        );
        let duplicate = RewriteProfileMutation::Duplicate {
            line: entry.line,
            expected_raw_line: entry.raw_line.clone(),
            body: None,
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
                            expected_raw_line: None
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
