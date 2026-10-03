//! Physical edits of external RULE-SET text without synthetic profile sections.

use super::{
    DomainSetEntry, RulesetProfileMutation, parse_ruleset_definition, serialize_ruleset_definition,
};

pub fn ruleset_resource_entries(source: &str) -> Result<Vec<DomainSetEntry>, String> {
    if source.len() > 8 * 1024 * 1024 || source.contains('\0') {
        return Err("ruleset resource exceeds the size limit or contains NUL bytes".into());
    }
    let mut entries = Vec::new();
    for (index, raw) in source.split_inclusive('\n').enumerate() {
        let body = raw.trim();
        if body.is_empty() || body.starts_with(['#', ';']) || body.starts_with("//") {
            continue;
        }
        if entries.len() >= 1_000_000 {
            return Err("ruleset resource has too many entries".into());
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
        } => {
            let body = serialize_ruleset_definition(&definition)?;
            let index = match (before_line, expected_raw_line) {
                (Some(line), Some(raw)) => {
                    checked(line, &raw)?;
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
            checked(line, &expected_raw_line)?;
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
}
