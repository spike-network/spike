//! Physical edits of external RULE-SET text without synthetic profile sections.

use crate::profile::base::{
    comment_change, line_comment, replace_inline_comment, with_inline_comment,
};
use crate::profile::{
    DomainSetEntry, RulesetDefinition, RulesetProfileMutation, parse_ruleset_definition,
    serialize_ruleset_definition, strip_inline_comment,
};

pub fn ruleset_resource_entries(source: &str) -> Result<Vec<DomainSetEntry>, String> {
    if source.len() > crate::profile::ruleset::DEFAULT_MAX_RULESET_SOURCE_BYTES
        || source.contains('\0')
    {
        return Err("ruleset resource exceeds the size limit or contains NUL bytes".into());
    }
    if crate::profile::clash::is_payload(source) {
        return payload_entries(source);
    }
    let mut entries = Vec::new();
    for (index, raw) in source.split_inclusive('\n').enumerate() {
        let body = raw.trim();
        if body.is_empty() || body.starts_with(['#', ';']) || body.starts_with("//") {
            continue;
        }
        let member = strip_inline_comment(body).0;
        let parsed = parse_ruleset_definition(member).and_then(|definition| {
            serialize_ruleset_definition(&definition)?;
            Ok(definition)
        });
        entries.push(DomainSetEntry {
            line: index + 1,
            raw_line: raw.to_owned(),
            value: member.to_owned(),
            rule_type: parsed
                .as_ref()
                .ok()
                .map(|definition| definition.rule_type.clone()),
            error: parsed.as_ref().err().cloned(),
            definition: parsed.ok(),
            comment: line_comment(body).0,
        });
    }
    Ok(entries)
}

/// The items of a YAML payload list, each as the rule it reads as; an item
/// without one carries why it is left out.
fn payload_entries(source: &str) -> Result<Vec<DomainSetEntry>, String> {
    let members = crate::profile::clash::payload_members(source)
        .map_err(|error| format!("line {}: {}", error.line, error.message))?;
    let lines: Vec<&str> = source.split_inclusive('\n').collect();
    Ok(members
        .into_iter()
        .map(|member| {
            let raw_line = lines.get(member.line - 1).copied().unwrap_or_default();
            let (value, parsed) = match member.body {
                Ok(body) => {
                    let parsed = parse_ruleset_definition(&body).and_then(|definition| {
                        serialize_ruleset_definition(&definition)?;
                        Ok(definition)
                    });
                    (body, parsed)
                }
                Err(reason) => (raw_line.trim().to_owned(), Err(reason)),
            };
            DomainSetEntry {
                line: member.line,
                raw_line: raw_line.to_owned(),
                value,
                rule_type: parsed
                    .as_ref()
                    .ok()
                    .map(|definition| definition.rule_type.clone()),
                error: parsed.as_ref().err().cloned(),
                definition: parsed.ok(),
                comment: None,
            }
        })
        .collect())
}

/// Entry edits rewrite lines, which would break a payload list's YAML.
fn reject_payload(source: &str) -> Result<(), String> {
    if crate::profile::clash::is_payload(source) {
        return Err("YAML payload lists cannot be edited entry by entry".into());
    }
    Ok(())
}

/// Rules kept behind `#` in a RULE-SET resource. `value` is the rule without
/// the marker or its inline comment; other comments are not listed. A YAML
/// payload list has none: its `#` lines are comments.
pub fn ruleset_resource_disabled_entries(source: &str) -> Result<Vec<DomainSetEntry>, String> {
    ruleset_resource_entries(source)?;
    if crate::profile::clash::is_payload(source) {
        return Ok(Vec::new());
    }
    Ok(source
        .split_inclusive('\n')
        .enumerate()
        .filter_map(|(index, raw)| {
            let (definition, comment) = disabled_ruleset_rule(raw)?;
            Some(DomainSetEntry {
                line: index + 1,
                raw_line: raw.to_owned(),
                value: serialize_ruleset_definition(&definition).ok()?,
                rule_type: Some(definition.rule_type.clone()),
                error: None,
                definition: Some(definition),
                comment,
            })
        })
        .collect())
}

fn disabled_ruleset_rule(raw: &str) -> Option<(RulesetDefinition, Option<String>)> {
    let body = raw.trim().strip_prefix('#')?.trim_start();
    let definition = parse_ruleset_definition(strip_inline_comment(body).0).ok()?;
    serialize_ruleset_definition(&definition).ok()?;
    Some((definition, line_comment(body).0))
}

/// Comments a RULE-SET member out with `#`, or restores a member disabled
/// that way. Other lines are left byte for byte.
pub fn set_ruleset_resource_entry_enabled(
    source: &str,
    line: usize,
    expected_raw_line: &str,
    enabled: bool,
) -> Result<String, String> {
    reject_payload(source)?;
    let entries = ruleset_resource_entries(source)?;
    let disabled = ruleset_resource_disabled_entries(source)?;
    let stale = || "ruleset source changed; reload before editing".to_owned();
    let mut lines: Vec<String> = source.split_inclusive('\n').map(str::to_owned).collect();
    let selected = if enabled { &disabled } else { &entries }
        .iter()
        .find(|entry| entry.line == line && entry.raw_line == expected_raw_line)
        .ok_or_else(stale)?;
    let definition = selected
        .definition
        .clone()
        .ok_or("unknown rules cannot be disabled")?;
    let raw = &mut lines[line - 1];
    let indentation = raw.len() - raw.trim_start().len();
    if enabled {
        let body = &raw[indentation + 1..];
        let spaces = body.len() - body.trim_start_matches([' ', '\t']).len();
        raw.replace_range(indentation..indentation + 1 + spaces, "");
    } else {
        raw.insert(indentation, '#');
    }
    let result = lines.concat();
    let toggled = if enabled {
        ruleset_resource_entries(&result)?
    } else {
        ruleset_resource_disabled_entries(&result)?
    }
    .iter()
    .any(|entry| entry.line == line && entry.definition.as_ref() == Some(&definition));
    if !toggled {
        return Err("rule cannot be toggled without altering its text".into());
    }
    Ok(result)
}

pub fn edit_ruleset_resource_entry(
    source: &str,
    mutation: RulesetProfileMutation,
) -> Result<String, String> {
    use crate::profile::line_ops::{detect_newline, split_line_ending, swap_physical_lines};
    reject_payload(source)?;
    let entries = ruleset_resource_entries(source)?;
    let mut lines: Vec<String> = source.split_inclusive('\n').map(str::to_owned).collect();
    let checked = |line: usize, raw: &str| {
        entries
            .iter()
            .position(|entry| entry.line == line && entry.raw_line == raw)
            .ok_or_else(|| "ruleset source changed; reload before editing".to_owned())
    };
    // Disabled members can anchor an insertion and be deleted like active ones.
    let disabled = ruleset_resource_disabled_entries(source)?;
    let listed = |line: usize, raw: &str| {
        disabled
            .iter()
            .any(|entry| entry.line == line && entry.raw_line == raw)
            || checked(line, raw).is_ok()
    };
    let newline = detect_newline(source);
    let result = match mutation {
        RulesetProfileMutation::Add {
            definition,
            before_line,
            expected_raw_line,
            comment,
        } => {
            let body = with_inline_comment(
                &serialize_ruleset_definition(&definition)?,
                comment.as_deref(),
            )?;
            let index = match (before_line, expected_raw_line) {
                (Some(line), Some(raw)) => {
                    if !listed(line, &raw) {
                        return Err("ruleset source changed; reload before editing".into());
                    }
                    line - 1
                }
                (None, None) => lines.len(),
                _ => {
                    return Err(
                        "ruleset insertion requires both line and source precondition".into(),
                    );
                }
            };
            if index == lines.len()
                && let Some(last) = lines.last_mut()
                && !last.ends_with('\n')
            {
                last.push_str(newline);
            }
            lines.insert(index, format!("{body}{newline}"));
            lines.concat()
        }
        RulesetProfileMutation::Update {
            line,
            expected_raw_line,
            definition,
            comment,
        } => {
            let entry = &entries[checked(line, &expected_raw_line)?];
            let same_definition = entry.definition.as_ref() == Some(&definition);
            let comment = comment_change(comment.as_deref(), entry.comment.as_deref());
            if same_definition && comment.is_none() {
                return Ok(source.to_owned());
            }
            let old = &lines[line - 1];
            let (content, ending) = split_line_ending(old);
            let member = content.trim_start_matches([' ', '\t']);
            let indentation = &content[..content.len() - member.len()];
            let code = strip_inline_comment(member).0;
            // The member and its comment change independently; what is kept stays byte for byte.
            let body = if same_definition {
                code.to_owned()
            } else {
                serialize_ruleset_definition(&definition)?
            };
            let mut updated = format!("{indentation}{body}{}", &member[code.len()..]);
            if let Some(comment) = comment {
                updated = replace_inline_comment(&updated, comment)?;
            }
            let expected = comment.map_or(entry.comment.clone(), |comment| {
                Some(comment.trim().to_owned()).filter(|comment| !comment.is_empty())
            });
            updated.push_str(ending);
            lines[line - 1] = updated;
            let result = lines.concat();
            if !ruleset_resource_entries(&result)?.iter().any(|entry| {
                entry.line == line
                    && entry.definition.as_ref() == Some(&definition)
                    && entry.comment == expected
            }) {
                return Err("comment cannot be kept after this declaration".into());
            }
            return Ok(result);
        }
        RulesetProfileMutation::Delete {
            line,
            expected_raw_line,
        } => {
            if !listed(line, &expected_raw_line) {
                return Err("ruleset source changed; reload before editing".into());
            }
            lines.remove(line - 1);
            lines.concat()
        }
        RulesetProfileMutation::Move {
            line,
            expected_raw_line,
            direction,
        } => {
            let index = checked(line, &expected_raw_line)?;
            if !matches!(direction, -1 | 1) {
                return Err("ruleset move direction must be -1 or 1".into());
            }
            let other = index
                .checked_add_signed(direction as isize)
                .filter(|index| *index < entries.len())
                .ok_or("ruleset member is at the boundary")?;
            swap_physical_lines(source, line, entries[other].line)
        }
    };
    ruleset_resource_entries(&result)?;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_payload_lists_list_as_rule_lines() {
        // The resource alone does not say it is read one item per line.
        let source = "+.example.test\n192.0.2.0/24\nexample.test\nDOMAIN-KEYWORD,mock\n";
        let listed: Vec<_> = ruleset_resource_entries(source)
            .unwrap()
            .into_iter()
            .map(|entry| (entry.line, entry.error.is_some()))
            .collect();
        assert_eq!(listed, [(1, true), (2, true), (3, true), (4, false)]);
    }

    #[test]
    fn payload_lists_list_their_items_and_refuse_entry_edits() {
        let source =
            "# mock\npayload:\n  - '+.example.test'\n  - '*.one.example.test'\n  - DST-PORT,443\n";
        let entries = ruleset_resource_entries(source).unwrap();
        let listed: Vec<_> = entries
            .iter()
            .map(|entry| (entry.line, entry.value.as_str(), entry.error.is_some()))
            .collect();
        assert_eq!(
            listed,
            [
                (3, "DOMAIN-SUFFIX,example.test", false),
                (4, "- '*.one.example.test'", true),
                (5, "DEST-PORT,443", false),
            ]
        );
        assert_eq!(entries[0].raw_line, "  - '+.example.test'\n");
        assert!(
            ruleset_resource_disabled_entries(source)
                .unwrap()
                .is_empty()
        );
        assert!(
            set_ruleset_resource_entry_enabled(source, 3, &entries[0].raw_line, false).is_err()
        );
        assert!(
            ruleset_resource_entries("payload: example.test\n")
                .unwrap_err()
                .starts_with("line 1:")
        );
    }

    #[test]
    fn plain_entries_and_edits_preserve_physical_text_and_reject_injection() {
        let source = "# retained\r\n  DOMAIN,one.example.test,extended-matching\r\n; comment\r\nIP-CIDR,192.0.2.0/24,no-resolve\r\n[Host]\r\nUNKNOWN,old";
        let entries = ruleset_resource_entries(source).unwrap();
        assert_eq!(entries.len(), 4);
        assert_eq!(
            entries[0].definition.as_ref().unwrap().modifiers,
            ["extended-matching"]
        );
        assert!(entries[2].error.is_some());
        assert!(entries[3].error.is_some());
        let updated = edit_ruleset_resource_entry(
            source,
            RulesetProfileMutation::Update {
                line: 2,
                expected_raw_line: entries[0].raw_line.clone(),
                definition: parse_ruleset_definition("DOMAIN,new.example.test,extended-matching")
                    .unwrap(),
                comment: None,
            },
        )
        .unwrap();
        assert_eq!(
            updated,
            source.replace("one.example.test", "new.example.test")
        );
        let moved = edit_ruleset_resource_entry(
            source,
            RulesetProfileMutation::Move {
                line: 6,
                expected_raw_line: entries[3].raw_line.clone(),
                direction: -1,
            },
        )
        .unwrap();
        assert!(moved.ends_with("UNKNOWN,old\r\n[Host]"));
        let deleted = edit_ruleset_resource_entry(
            source,
            RulesetProfileMutation::Delete {
                line: 5,
                expected_raw_line: entries[2].raw_line.clone(),
            },
        )
        .unwrap();
        assert!(!deleted.contains("[Host]"));
        for body in [
            "DOMAIN,example.test,DIRECT",
            "FINAL,DIRECT",
            "DOMAIN,example.test,pre-matching",
            "DOMAIN,example.test #!MACOS-ONLY",
            "DOMAIN,example.test\n[Host]",
        ] {
            assert!(
                parse_ruleset_definition(body)
                    .and_then(|definition| serialize_ruleset_definition(&definition))
                    .is_err()
            );
        }
        let mut stale = entries[0].raw_line.clone();
        stale.push(' ');
        assert!(
            edit_ruleset_resource_entry(
                source,
                RulesetProfileMutation::Delete {
                    line: 2,
                    expected_raw_line: stale
                }
            )
            .is_err()
        );
    }

    #[test]
    fn members_disable_as_comments_and_restore_in_place() {
        let source = "# Example services\r\n  DOMAIN,a.example.test,extended-matching\r\n#  DOMAIN-SUFFIX,b.example.test\r\n# not a rule\r\nIP-CIDR,192.0.2.0/24,no-resolve";
        let disabled = ruleset_resource_disabled_entries(source).unwrap();
        assert_eq!(
            disabled
                .iter()
                .map(|entry| (entry.line, entry.value.as_str()))
                .collect::<Vec<_>>(),
            [(3, "DOMAIN-SUFFIX,b.example.test")]
        );
        assert_eq!(ruleset_resource_entries(source).unwrap().len(), 2);

        let enabled =
            set_ruleset_resource_entry_enabled(source, 3, &disabled[0].raw_line, true).unwrap();
        assert_eq!(enabled, source.replace("#  DOMAIN-SUFFIX", "DOMAIN-SUFFIX"));
        let entries = ruleset_resource_entries(source).unwrap();
        let off =
            set_ruleset_resource_entry_enabled(source, 2, &entries[0].raw_line, false).unwrap();
        assert_eq!(off, source.replace("  DOMAIN,a", "  #DOMAIN,a"));
        let back = ruleset_resource_disabled_entries(&off).unwrap();
        assert_eq!(
            set_ruleset_resource_entry_enabled(&off, 2, &back[0].raw_line, true).unwrap(),
            source
        );
        let last =
            set_ruleset_resource_entry_enabled(source, 5, &entries[1].raw_line, false).unwrap();
        assert!(last.ends_with("\r\n#IP-CIDR,192.0.2.0/24,no-resolve"));

        for (line, raw, enabled) in [
            (1, "# Example services\r\n", true),
            (4, "# not a rule\r\n", true),
            (3, disabled[0].raw_line.as_str(), false),
            (2, entries[0].raw_line.as_str(), true),
            (2, "changed", false),
        ] {
            assert!(set_ruleset_resource_entry_enabled(source, line, raw, enabled).is_err());
        }
        let invalid = "UNKNOWN,old\n";
        assert!(set_ruleset_resource_entry_enabled(invalid, 1, invalid, false).is_err());

        let deleted = edit_ruleset_resource_entry(
            source,
            RulesetProfileMutation::Delete {
                line: 3,
                expected_raw_line: disabled[0].raw_line.clone(),
            },
        )
        .unwrap();
        assert_eq!(
            deleted,
            source.replace("#  DOMAIN-SUFFIX,b.example.test\r\n", "")
        );
        let inserted = edit_ruleset_resource_entry(
            source,
            RulesetProfileMutation::Add {
                definition: parse_ruleset_definition("DOMAIN,c.example.test").unwrap(),
                before_line: Some(3),
                expected_raw_line: Some(disabled[0].raw_line.clone()),
                comment: None,
            },
        )
        .unwrap();
        assert_eq!(
            inserted,
            source.replace(
                "#  DOMAIN-SUFFIX",
                "DOMAIN,c.example.test\r\n#  DOMAIN-SUFFIX"
            )
        );
        assert!(
            edit_ruleset_resource_entry(
                source,
                RulesetProfileMutation::Delete {
                    line: 4,
                    expected_raw_line: "# not a rule\r\n".into(),
                },
            )
            .is_err()
        );
    }

    #[test]
    fn member_comments_are_listed_and_edited_in_place() {
        let source = "DOMAIN,one.example.test  // one\r\n  #DOMAIN,two.example.test # two\r\nIP-CIDR,192.0.2.0/24,no-resolve\r\nUNKNOWN,old ; three\r\nDOMAIN,\"five.example.test\" // five\r\nDOMAIN,six.example.test //\r\n";
        let entries = ruleset_resource_entries(source).unwrap();
        assert_eq!(
            entries
                .iter()
                .map(|entry| (entry.line, entry.value.as_str(), entry.comment.as_deref()))
                .collect::<Vec<_>>(),
            [
                (1, "DOMAIN,one.example.test", Some("one")),
                (3, "IP-CIDR,192.0.2.0/24,no-resolve", None),
                (4, "UNKNOWN,old", Some("three")),
                (5, "DOMAIN,\"five.example.test\"", Some("five")),
                (6, "DOMAIN,six.example.test", Some("")),
            ]
        );
        let disabled = ruleset_resource_disabled_entries(source).unwrap();
        assert_eq!(
            (disabled[0].value.as_str(), disabled[0].comment.as_deref()),
            ("DOMAIN,two.example.test", Some("two"))
        );
        let update = |index: usize, definition: &str, comment: Option<&str>| {
            edit_ruleset_resource_entry(
                source,
                RulesetProfileMutation::Update {
                    line: entries[index].line,
                    expected_raw_line: entries[index].raw_line.clone(),
                    definition: parse_ruleset_definition(definition).unwrap(),
                    comment: comment.map(str::to_owned),
                },
            )
        };
        let one = "DOMAIN,one.example.test  // one";
        for (index, definition, comment, from, to) in [
            // A new member keeps the comment and its spacing.
            (
                0,
                "DOMAIN,new.example.test",
                None,
                one,
                "DOMAIN,new.example.test  // one",
            ),
            (
                0,
                "DOMAIN,one.example.test",
                Some(" changed "),
                one,
                "DOMAIN,one.example.test // changed",
            ),
            (
                0,
                "DOMAIN,one.example.test",
                Some(""),
                one,
                "DOMAIN,one.example.test",
            ),
            (0, "DOMAIN,one.example.test", Some("one"), one, one),
            // A comment change keeps the member as written.
            (
                3,
                "DOMAIN,five.example.test",
                Some("changed"),
                "// five",
                "// changed",
            ),
            (
                1,
                "IP-CIDR,192.0.2.0/24,no-resolve",
                Some("added"),
                "no-resolve",
                "no-resolve // added",
            ),
            // An undecodable member is replaced and keeps its delimiter.
            (
                2,
                "DOMAIN,fixed.example.test",
                None,
                "UNKNOWN,old ; three",
                "DOMAIN,fixed.example.test ; three",
            ),
            (
                2,
                "DOMAIN,fixed.example.test",
                Some("fixed"),
                "UNKNOWN,old ; three",
                "DOMAIN,fixed.example.test ; fixed",
            ),
            // A delimiter left without text is still removed.
            (
                4,
                "DOMAIN,six.example.test",
                Some(""),
                "DOMAIN,six.example.test //",
                "DOMAIN,six.example.test",
            ),
        ] {
            assert_eq!(
                update(index, definition, comment).unwrap(),
                source.replace(from, to),
                "{definition} {comment:?}"
            );
        }
        assert!(update(0, "DOMAIN,one.example.test", Some("two\nlines")).is_err());

        let added = edit_ruleset_resource_entry(
            source,
            RulesetProfileMutation::Add {
                definition: parse_ruleset_definition("DOMAIN,added.example.test").unwrap(),
                before_line: None,
                expected_raw_line: None,
                comment: Some("new".into()),
            },
        )
        .unwrap();
        assert_eq!(
            added,
            format!("{source}DOMAIN,added.example.test // new\r\n")
        );

        // Commented members disable and restore with their comments.
        let off =
            set_ruleset_resource_entry_enabled(source, 1, &entries[0].raw_line, false).unwrap();
        assert_eq!(off, format!("#{source}"));
        let on =
            set_ruleset_resource_entry_enabled(source, 2, &disabled[0].raw_line, true).unwrap();
        assert_eq!(on, source.replace("#DOMAIN,two", "DOMAIN,two"));
        assert_eq!(
            ruleset_resource_entries(&on).unwrap()[1].comment.as_deref(),
            Some("two")
        );
    }
}
