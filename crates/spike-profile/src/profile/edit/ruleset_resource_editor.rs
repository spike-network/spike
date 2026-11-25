//! Physical edits of external RULE-SET text without synthetic profile sections.

use crate::profile::{
    DomainSetEntry, RulesetDefinition, RulesetProfileMutation, parse_ruleset_definition,
    serialize_ruleset_definition,
};

pub fn ruleset_resource_entries(source: &str) -> Result<Vec<DomainSetEntry>, String> {
    if source.len() > crate::profile::ruleset::DEFAULT_MAX_RULESET_SOURCE_BYTES
        || source.contains('\0')
    {
        return Err("ruleset resource exceeds the size limit or contains NUL bytes".into());
    }
    let mut entries = Vec::new();
    for (index, raw) in source.split_inclusive('\n').enumerate() {
        let body = raw.trim();
        if body.is_empty() || body.starts_with(['#', ';']) || body.starts_with("//") {
            continue;
        }
        let parsed = parse_ruleset_definition(body).and_then(|definition| {
            serialize_ruleset_definition(&definition)?;
            Ok(definition)
        });
        entries.push(DomainSetEntry {
            line: index + 1,
            raw_line: raw.to_owned(),
            value: body.to_owned(),
            rule_type: parsed
                .as_ref()
                .ok()
                .map(|definition| definition.rule_type.clone()),
            error: parsed.as_ref().err().cloned(),
            definition: parsed.ok(),
        });
    }
    Ok(entries)
}

/// Rules kept behind `#` in a RULE-SET resource. `value` is the rule without
/// the marker; other comments are not listed.
pub fn ruleset_resource_disabled_entries(source: &str) -> Result<Vec<DomainSetEntry>, String> {
    ruleset_resource_entries(source)?;
    Ok(source
        .split_inclusive('\n')
        .enumerate()
        .filter_map(|(index, raw)| {
            let definition = disabled_ruleset_rule(raw)?;
            Some(DomainSetEntry {
                line: index + 1,
                raw_line: raw.to_owned(),
                value: serialize_ruleset_definition(&definition).ok()?,
                rule_type: Some(definition.rule_type.clone()),
                error: None,
                definition: Some(definition),
            })
        })
        .collect())
}

fn disabled_ruleset_rule(raw: &str) -> Option<RulesetDefinition> {
    let body = raw.trim().strip_prefix('#')?.trim_start();
    let definition = parse_ruleset_definition(body).ok()?;
    serialize_ruleset_definition(&definition).ok()?;
    Some(definition)
}

/// Comments a RULE-SET member out with `#`, or restores a member disabled
/// that way. Other lines are left byte for byte.
pub fn set_ruleset_resource_entry_enabled(
    source: &str,
    line: usize,
    expected_raw_line: &str,
    enabled: bool,
) -> Result<String, String> {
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
    let newline = if source.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let ending = |text: &str| {
        if text.ends_with("\r\n") {
            "\r\n"
        } else if text.ends_with('\n') {
            "\n"
        } else {
            ""
        }
    };
    match mutation {
        RulesetProfileMutation::Add {
            definition,
            before_line,
            expected_raw_line,
            comment,
        } => {
            if comment.is_some_and(|comment| !comment.trim().is_empty()) {
                return Err("ruleset files do not keep inline comments".into());
            }
            let body = serialize_ruleset_definition(&definition)?;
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
        }
        RulesetProfileMutation::Update {
            line,
            expected_raw_line,
            definition,
        } => {
            let index = checked(line, &expected_raw_line)?;
            if entries[index].definition.as_ref() == Some(&definition) {
                return Ok(source.to_owned());
            }
            let body = serialize_ruleset_definition(&definition)?;
            let old = &lines[line - 1];
            let indentation: String = old
                .chars()
                .take_while(|c| matches!(c, ' ' | '\t'))
                .collect();
            lines[line - 1] = format!("{indentation}{body}{}", ending(old));
        }
        RulesetProfileMutation::Delete {
            line,
            expected_raw_line,
        } => {
            if !listed(line, &expected_raw_line) {
                return Err("ruleset source changed; reload before editing".into());
            }
            lines.remove(line - 1);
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
            let a = line - 1;
            let b = entries[other].line - 1;
            let first = format!(
                "{}{}",
                lines[b].trim_end_matches(['\r', '\n']),
                ending(&lines[a])
            );
            let second = format!(
                "{}{}",
                lines[a].trim_end_matches(['\r', '\n']),
                ending(&lines[b])
            );
            lines[a] = first;
            lines[b] = second;
        }
    }
    let result = lines.concat();
    ruleset_resource_entries(&result)?;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
