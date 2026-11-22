//! Source-only WireGuard editing and shared named-tunnel declaration copying.
//! Runtime validation precedes publishing a complete configuration.

use super::{Entry, ParseOptions, parse_str};
use serde::Serialize;

#[derive(Serialize)]
pub struct WireGuardEditorBlock {
    pub header_line: usize,
    pub header_raw: String,
    pub source: String,
    #[serde(skip)]
    pub start: usize,
    #[serde(skip)]
    pub end: usize,
}

/// Isolated physical blocks for private editors. Sources may contain keys and
/// must not be logged. Byte ranges only apply to the supplied source snapshot.
pub fn wireguard_editor_blocks(
    source: &str,
    name: &str,
    fragment: bool,
) -> Result<Vec<WireGuardEditorBlock>, String> {
    if source.len() > 8 * 1024 * 1024 || name.len() > 8 * 1024 * 1024 {
        return Err("WireGuard source exceeds the size limit".into());
    }
    check_named_editor_target("", "WireGuard", name, true)?;
    let parsed = parse_str(
        source,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .map_err(|_| "Invalid WireGuard source syntax")?;
    let lines: Vec<_> = source.split_inclusive('\n').collect();
    let mut offsets = Vec::with_capacity(lines.len() + 1);
    offsets.push(0);
    for line in &lines {
        offsets.push(offsets.last().unwrap() + line.len());
    }
    let mut blocks = Vec::new();
    for (index, section) in parsed.sections.iter().enumerate() {
        if section.name != "WireGuard" || section.arg.as_deref() != Some(name) {
            continue;
        }
        if blocks.len() == 128 {
            return Err("WireGuard blocks exceed the section limit".into());
        }
        let start = offsets[section.line - 1];
        let end = parsed
            .sections
            .get(index + 1)
            .map_or(source.len(), |next| offsets[next.line - 1]);
        let block = &source[start..end];
        check_named_editor_target(block, "WireGuard", name, fragment)?;
        blocks.push(WireGuardEditorBlock {
            header_line: section.line,
            header_raw: lines[section.line - 1]
                .trim_end_matches(['\r', '\n'])
                .to_string(),
            source: block.to_string(),
            start,
            end,
        });
    }
    Ok(blocks)
}

/// Materialize the expanded declarations, retaining block boundaries and raw
/// annotations. The caller supplies the bound source texts; this performs no I/O.
pub fn materialize_wireguard_profile_fragment(
    profile: &super::Profile,
    documents: &[super::PolicyFileEdit],
    original_name: &str,
    new_name: &str,
) -> Result<String, String> {
    materialize_named_profile_fragment(profile, documents, "WireGuard", original_name, new_name)
}

pub(super) fn materialize_named_profile_fragment(
    profile: &super::Profile,
    documents: &[super::PolicyFileEdit],
    section_name: &str,
    original_name: &str,
    new_name: &str,
) -> Result<String, String> {
    let entries = match section_name {
        "WireGuard" => super::wireguard_profile_entries,
        "Tailscale" => super::tailscale_profile_entries,
        _ => unreachable!("named tunnel materialization"),
    };
    let update = match section_name {
        "WireGuard" => super::update_wireguard_profile_entry_values,
        "Tailscale" => super::update_tailscale_profile_entry_values,
        _ => unreachable!("named tunnel materialization"),
    };
    const LIMIT: usize = 8 * 1024 * 1024;
    if original_name.len() > LIMIT
        || new_name.len() > LIMIT
        || documents.len() > 128
        || documents
            .iter()
            .map(|document| document.original.len())
            .sum::<usize>()
            > 32 * 1024 * 1024
    {
        return Err(format!("{section_name} copy sources exceed the size limit"));
    }
    let source_lines: std::collections::BTreeMap<_, Vec<_>> = documents
        .iter()
        .map(|document| {
            (
                &document.path,
                document.original.split_inclusive('\n').collect(),
            )
        })
        .collect();
    check_named_editor_target("", section_name, original_name, true)?;
    check_named_editor_target("", section_name, new_name, true)?;
    if original_name.eq_ignore_ascii_case(new_name)
        || profile.sections_named(section_name).any(|block| {
            block
                .arg
                .as_deref()
                .is_some_and(|name| name.eq_ignore_ascii_case(new_name))
        })
    {
        return Err(format!(
            "{section_name} copy requires an unused independent name"
        ));
    }
    let mut output = String::new();
    let mut expected = Vec::new();
    for block in profile
        .sections_named(section_name)
        .filter(|block| block.arg.as_deref() == Some(original_name))
    {
        let physical_line = |file: Option<&std::path::PathBuf>, line: usize| {
            source_lines.get(file?)?.get(line.checked_sub(1)?).copied()
        };
        let header = physical_line(block.file.as_ref(), block.line)
            .and_then(|line| {
                let parsed = parse_str(
                    line,
                    &ParseOptions {
                        expand_includes: false,
                        ..Default::default()
                    },
                )
                .ok()?;
                let section = parsed.sections.first()?;
                (section.name == section_name && section.arg.as_deref() == Some(original_name))
                    .then_some(line)
            })
            .map(str::to_string)
            .unwrap_or_else(|| format!("[{section_name} {original_name}]\n"));
        let copied_header =
            copy_named_profile_fragment(&header, section_name, original_name, new_name)?;
        if output
            .len()
            .saturating_add(copied_header.len())
            .saturating_add(1)
            > LIMIT
        {
            return Err(format!("{section_name} copy draft exceeds the size limit"));
        }
        if !output.is_empty() && !output.ends_with('\n') {
            output.push('\n');
        }
        output.push_str(&copied_header);
        if !output.ends_with('\n') && !block.entries.is_empty() {
            output.push('\n');
        }
        let mut values = Vec::new();
        for entry in &block.entries {
            let physical = physical_line(entry.file(), entry.line());
            if let Some(lines) = entry.file().and_then(|file| source_lines.get(file)) {
                let end = entry.line().saturating_sub(1).min(lines.len());
                let start = lines[..end]
                    .iter()
                    .rposition(|line| !line.trim().is_empty())
                    .map_or(0, |index| index + 1);
                for blank in &lines[start..end] {
                    if output.len().saturating_add(blank.len()) > LIMIT {
                        return Err(format!("{section_name} copy draft exceeds the size limit"));
                    }
                    output.push_str(blank);
                }
            }
            let raw = match entry {
                Entry::KeyValue {
                    key,
                    value,
                    requirement,
                    raw,
                    ..
                } => {
                    let row = physical
                        .filter(|line| {
                            super::comment::strip_inline_comment(line.trim()).0.trim() == raw.trim()
                        })
                        .unwrap_or(raw);
                    if row
                        .len()
                        .saturating_add(new_name.len())
                        .saturating_add(value.len())
                        > LIMIT
                    {
                        return Err(format!(
                            "{section_name} copy declaration exceeds the size limit"
                        ));
                    }
                    let row_source = format!("[{section_name} {new_name}]\n{row}");
                    let parsed = entries(&row_source, new_name)?;
                    let field = parsed
                        .first()
                        .filter(|_| parsed.len() == 1)
                        .ok_or_else(|| format!("{section_name} copy declaration is invalid"))?;
                    if field.key != *key || field.requirement != *requirement {
                        return Err(format!(
                            "{section_name} copy declaration annotations changed"
                        ));
                    }
                    values.push((key.clone(), value.clone(), requirement.clone()));
                    if field.value == *value {
                        row.to_string()
                    } else {
                        let updated = update(
                            &row_source,
                            new_name,
                            &[super::ProfileEntryValueChange {
                                line: field.line,
                                expected_raw_line: field.raw_line.clone(),
                                value: value.clone(),
                            }],
                        )?;
                        updated
                            .split_once('\n')
                            .ok_or_else(|| format!("{section_name} copy declaration is missing"))?
                            .1
                            .to_string()
                    }
                }
                Entry::Comment { text, .. } => physical
                    .filter(|line| line.trim() == text.trim())
                    .unwrap_or(text)
                    .to_string(),
                _ => {
                    return Err(format!(
                        "{section_name} copy requires fully expanded declarations"
                    ));
                }
            };
            if output.len().saturating_add(raw.len()).saturating_add(1) > LIMIT {
                return Err(format!("{section_name} copy draft exceeds the size limit"));
            }
            if !output.ends_with('\n') {
                output.push('\n');
            }
            output.push_str(&raw);
        }
        if let Some(last) = block.entries.last()
            && let Some(lines) = last.file().and_then(|file| source_lines.get(file))
        {
            for blank in lines
                .iter()
                .skip(last.line())
                .take_while(|line| line.trim().is_empty())
            {
                if output.len().saturating_add(blank.len()) > LIMIT {
                    return Err(format!("{section_name} copy draft exceeds the size limit"));
                }
                output.push_str(blank);
            }
        }
        expected.push(values);
    }
    if expected.is_empty() || output.len() > LIMIT {
        return Err(format!(
            "{section_name} copy section is missing or exceeds the size limit"
        ));
    }
    let parsed = parse_str(
        &output,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .map_err(|_| format!("{section_name} copy cannot be reparsed"))?;
    let actual: Vec<_> = parsed
        .sections_named(section_name)
        .filter(|block| block.arg.as_deref() == Some(new_name))
        .map(|block| {
            block
                .entries
                .iter()
                .filter_map(|entry| match entry {
                    Entry::KeyValue {
                        key,
                        value,
                        requirement,
                        ..
                    } => Some((key.clone(), value.clone(), requirement.clone())),
                    _ => None,
                })
                .collect::<Vec<_>>()
        })
        .collect();
    if actual != expected || parsed.sections.len() != expected.len() || !parsed.meta.is_empty() {
        return Err(format!(
            "{section_name} copy changes expanded declaration semantics"
        ));
    }
    Ok(output)
}

#[derive(Clone, Copy, Serialize)]
pub struct WireGuardEditorKeySpec {
    pub key: &'static str,
    pub kind: &'static str,
    pub sensitive: bool,
    pub default_value: &'static str,
}

pub const WIREGUARD_EDITOR_KEYS: &[WireGuardEditorKeySpec] = &[
    WireGuardEditorKeySpec {
        key: "private-key",
        kind: "string",
        sensitive: true,
        default_value: "",
    },
    WireGuardEditorKeySpec {
        key: "self-ip",
        kind: "string",
        sensitive: false,
        default_value: "",
    },
    WireGuardEditorKeySpec {
        key: "self-ip-v6",
        kind: "string",
        sensitive: false,
        default_value: "",
    },
    WireGuardEditorKeySpec {
        key: "dns-server",
        kind: "string",
        sensitive: false,
        default_value: "",
    },
    WireGuardEditorKeySpec {
        key: "prefer-ipv6",
        kind: "bool",
        sensitive: false,
        default_value: "false",
    },
    WireGuardEditorKeySpec {
        key: "mtu",
        kind: "integer",
        sensitive: false,
        default_value: "1280",
    },
    WireGuardEditorKeySpec {
        key: "allow-peer-access",
        kind: "bool",
        sensitive: false,
        default_value: "false",
    },
    WireGuardEditorKeySpec {
        key: "listen-port",
        kind: "integer",
        sensitive: false,
        default_value: "",
    },
    WireGuardEditorKeySpec {
        key: "peer",
        kind: "peers",
        sensitive: true,
        default_value: "",
    },
];

/// Copy physical declarations into a standalone draft, changing only their
/// header identities. Detached content must be materialized by the caller from
/// a bound complete namespace before it can become an independent tunnel.
pub fn copy_wireguard_profile_fragment(
    source: &str,
    original_name: &str,
    new_name: &str,
) -> Result<String, String> {
    copy_named_profile_fragment(source, "WireGuard", original_name, new_name)
}

pub(super) fn copy_named_profile_fragment(
    source: &str,
    section_name: &str,
    original_name: &str,
    new_name: &str,
) -> Result<String, String> {
    copy_named_profile_fragment_kind(source, section_name, original_name, new_name, false)
}

pub(super) fn copy_named_profile_graph_fragment(
    source: &str,
    section_name: &str,
    original_name: &str,
    new_name: &str,
) -> Result<String, String> {
    copy_named_profile_fragment_kind(source, section_name, original_name, new_name, true)
}

fn copy_named_profile_fragment_kind(
    source: &str,
    section_name: &str,
    original_name: &str,
    new_name: &str,
    allow_includes: bool,
) -> Result<String, String> {
    const LIMIT: usize = 8 * 1024 * 1024;
    if source.len() > LIMIT || original_name.len() > LIMIT || new_name.len() > LIMIT {
        return Err(format!("{section_name} copy source exceeds the size limit"));
    }
    check_named_editor_target("", section_name, original_name, true)?;
    check_named_editor_target("", section_name, new_name, true)?;
    if original_name.eq_ignore_ascii_case(new_name) {
        return Err(format!(
            "{section_name} copy requires an independent section name"
        ));
    }
    let options = ParseOptions {
        expand_includes: false,
        ..Default::default()
    };
    let parsed = parse_str(source, &options)
        .map_err(|_| format!("Cannot inspect the {section_name} copy source"))?;
    if parsed.sections_named(section_name).any(|section| {
        section
            .arg
            .as_ref()
            .is_some_and(|name| name.eq_ignore_ascii_case(new_name))
    }) {
        return Err(format!(
            "{section_name} copy section name is already in use"
        ));
    }
    let lines: Vec<_> = source.split_inclusive('\n').collect();
    let mut result = String::new();
    for (index, section) in parsed.sections.iter().enumerate() {
        if section.name != section_name || section.arg.as_deref() != Some(original_name) {
            continue;
        }
        if !allow_includes
            && section
                .entries
                .iter()
                .any(|entry| matches!(entry, Entry::Include { .. }))
        {
            return Err(format!(
                "{section_name} copy requires materialized detached content"
            ));
        }
        let start = section.line - 1;
        let end = parsed
            .sections
            .get(index + 1)
            .map_or(lines.len(), |next| next.line - 1);
        let missing_header = || format!("{section_name} copy header is missing");
        let header = lines.get(start).ok_or_else(missing_header)?;
        let header_start = header.find('[').ok_or_else(missing_header)?;
        let header_end = header[header_start..]
            .find(']')
            .ok_or_else(missing_header)?
            + header_start;
        let mut copied_header = header.to_string();
        copied_header.replace_range(
            header_start + 1..header_end,
            &format!("{section_name} {new_name}"),
        );
        let probe = parse_str(&copied_header, &options)
            .map_err(|_| format!("Cannot preserve the {section_name} copy header"))?;
        if probe.sections.len() != 1
            || probe.sections[0].name != section_name
            || probe.sections[0].arg.as_deref() != Some(new_name)
            || !probe.sections[0].entries.is_empty()
        {
            return Err(format!("Cannot preserve the {section_name} copy header"));
        }
        if !result.is_empty() && !result.ends_with('\n') {
            result.push('\n');
        }
        let body_bytes: usize = lines[start + 1..end].iter().map(|line| line.len()).sum();
        if result
            .len()
            .saturating_add(copied_header.len())
            .saturating_add(body_bytes)
            > LIMIT
        {
            return Err(format!("{section_name} copy draft exceeds the size limit"));
        }
        result.push_str(&copied_header);
        result.extend(lines[start + 1..end].iter().copied());
    }
    if result.is_empty() {
        return Err(format!("{section_name} copy section is missing"));
    }
    Ok(result)
}

pub(super) fn check_wireguard_editor_target(source: &str, name: &str) -> Result<(), String> {
    check_named_editor_target(source, "WireGuard", name, false)
}

pub(super) fn check_named_editor_target(
    source: &str,
    section: &str,
    name: &str,
    allow_includes: bool,
) -> Result<(), String> {
    let options = ParseOptions {
        expand_includes: false,
        ..Default::default()
    };
    let header = parse_str(&format!("[{section} {name}]\n"), &options)
        .map_err(|_| format!("invalid {section} section name"))?;
    if name.is_empty()
        || name.contains(['\r', '\n', '\0', '[', ']'])
        || header.sections.len() != 1
        || header.sections[0].name != section
        || header.sections[0].arg.as_deref() != Some(name)
        || !header.sections[0].entries.is_empty()
    {
        return Err(format!("invalid {section} section name"));
    }
    let profile =
        parse_str(source, &options).map_err(|_| format!("invalid {section} source syntax"))?;
    let sections: Vec<_> = profile
        .sections_named(section)
        .filter(|section| section.arg.as_deref() == Some(name))
        .collect();
    if sections.len() > 1 {
        return Err(format!(
            "{section} section has repeated headers; edit the configuration text"
        ));
    }
    if !allow_includes
        && sections.iter().any(|section| {
            section
                .entries
                .iter()
                .any(|entry| matches!(entry, Entry::Include { .. }))
        })
    {
        return Err(format!(
            "{section} section has detached content; edit its source file"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::PolicyFileEdit;

    #[test]
    fn editor_blocks_preserve_physical_boundaries_and_detached_guards() {
        let source = "# keep\r\n[WireGuard shared] # first\r\nmtu = 1280\r\n[General]\r\nloglevel = info\r\n[WireGuard other]\r\nmtu = 1200\r\n[WireGuard shared] # second\r\n#!include Missing.conf\r\n";
        let blocks = wireguard_editor_blocks(source, "shared", true).unwrap();
        assert_eq!(blocks.len(), 2);
        assert_eq!(blocks[0].header_line, 2);
        assert_eq!(blocks[1].header_line, 8);
        assert_eq!(blocks[0].header_raw, "[WireGuard shared] # first");
        assert_eq!(
            blocks[0].source,
            "[WireGuard shared] # first\r\nmtu = 1280\r\n"
        );
        for block in blocks {
            assert_eq!(block.source, source[block.start..block.end]);
        }
        assert!(wireguard_editor_blocks(source, "shared", false).is_err());
        assert!(wireguard_editor_blocks(source, "bad]\n[General", true).is_err());
        assert!(
            wireguard_editor_blocks("", "shared", true)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn materialization_keeps_block_boundaries_annotations_and_merged_values() {
        let source = "[WireGuard Original] # header\r\n\r\n  MTU\t= 1280 # keep\r\n# before peers\r\npeer = (public-key=mock-one) #!MACOS-ONLY\r\npeer = (public-key=mock-two)\r\nunknown =\r\n[WireGuard Original]\r\nmtu = 999";
        let path = std::path::PathBuf::from("/mock/Source.conf");
        let mut parsed = parse_str(
            source,
            &ParseOptions {
                keep_comments: true,
                ..Default::default()
            },
        )
        .unwrap();
        for block in &mut parsed.sections {
            block.file = Some(path.clone());
            for entry in &mut block.entries {
                match entry {
                    Entry::KeyValue { file, .. } | Entry::Comment { file, .. } => {
                        *file = Some(path.clone())
                    }
                    _ => unreachable!(),
                }
            }
        }
        let documents = vec![PolicyFileEdit {
            path,
            original: source.into(),
            source: source.into(),
        }];
        let copied =
            materialize_wireguard_profile_fragment(&parsed, &documents, "Original", "Independent")
                .unwrap();
        assert_eq!(
            copied,
            source.replace("[WireGuard Original]", "[WireGuard Independent]")
        );

        if let Entry::KeyValue {
            value, raw, file, ..
        } = &mut parsed.sections[0].entries[0]
        {
            *value = "1300".into();
            *raw = "MTU = %APPEND% 1300 # module annotation".into();
            *file = None;
        } else {
            panic!("expected field");
        }
        let copied =
            materialize_wireguard_profile_fragment(&parsed, &documents, "Original", "Independent")
                .unwrap();
        assert!(copied.contains("MTU = 1300 # module annotation"));
        assert!(!copied.contains("%APPEND%"));
        let reparsed = parse_str(&copied, &ParseOptions::default()).unwrap();
        assert_eq!(reparsed.sections.len(), 2);
        assert!(
            matches!(&reparsed.sections[1].entries[0], Entry::KeyValue { value, .. } if value == "999")
        );
        assert!(
            materialize_wireguard_profile_fragment(&parsed, &documents, "Original", "Original")
                .is_err()
        );
        parsed.sections[0].entries.push(Entry::Include {
            module: None,
            paths: vec!["missing.conf".into()],
            line: 1,
            file: None,
            raw: "#!include missing.conf".into(),
        });
        assert!(
            materialize_wireguard_profile_fragment(&parsed, &documents, "Original", "Independent")
                .is_err()
        );
    }

    use crate::profile::*;

    #[test]
    fn independent_copy_preserves_all_declarations_and_raw_body() {
        let source = "# original profile\r\n[WireGuard Original] # header note\r\nprivate-key = mock-secret\r\n  MTU\t= 1280 # keep\r\nmtu = 1300 #!REQUIREMENT mock-condition\r\npeer = (public-key=mock-key, endpoint=peer.example.test:51820, custom=)\r\npeer = (public-key=mock-other, preshared-key=mock-secret) #!MACOS-ONLY\r\nunknown = \r\n# trailing comment\r\n[Rule]\r\nFINAL,DIRECT";
        let copied = copy_wireguard_profile_fragment(source, "Original", "Independent").unwrap();
        let body = source
            .split_once("[WireGuard Original]")
            .unwrap()
            .1
            .split_once("[Rule]")
            .unwrap()
            .0;
        assert_eq!(copied, format!("[WireGuard Independent]{body}"));
        let old = wireguard_profile_entries(source, "Original").unwrap();
        let new = wireguard_profile_entries(&copied, "Independent").unwrap();
        assert_eq!(old.len(), new.len());
        for (old, new) in old.iter().zip(&new) {
            assert_eq!(old.key, new.key);
            assert_eq!(old.value, new.value);
            assert_eq!(old.requirement, new.requirement);
            assert_eq!(old.raw_line, new.raw_line);
        }
        assert!(copied.ends_with("# trailing comment\r\n"));
        assert!(!copied.contains("FINAL"));
        assert_eq!(
            wireguard_profile_entries(source, "Original").unwrap().len(),
            old.len()
        );
        let combined = format!("{source}\r\n{copied}");
        let independent_entries = wireguard_profile_entries(&combined, "Independent").unwrap();
        let changed = update_wireguard_profile_entry_values(
            &combined,
            "Independent",
            &[ProfileEntryValueChange {
                line: independent_entries[1].line,
                expected_raw_line: independent_entries[1].raw_line.clone(),
                value: "1420".into(),
            }],
        )
        .unwrap();
        assert!(changed.starts_with(source));
        assert_eq!(
            wireguard_profile_entries(&changed, "Original")
                .unwrap()
                .iter()
                .map(|entry| &entry.raw_line)
                .collect::<Vec<_>>(),
            old.iter().map(|entry| &entry.raw_line).collect::<Vec<_>>()
        );
        assert_eq!(
            wireguard_profile_entries(&changed, "Independent").unwrap()[1].value,
            "1420"
        );
    }

    #[test]
    fn independent_copy_keeps_repeated_blocks_and_missing_final_newline() {
        let source = "[WireGuard Original]\nmtu = 1280\n[Host]\nexample.test = 203.0.113.1\n[WireGuard Other]\nmtu = 1400\n[WireGuard Original]\npeer = (public-key=mock-key)";
        let copied = copy_wireguard_profile_fragment(source, "Original", "Independent").unwrap();
        assert_eq!(
            copied,
            "[WireGuard Independent]\nmtu = 1280\n[WireGuard Independent]\npeer = (public-key=mock-key)"
        );
        let parsed = parse_str(&copied, &ParseOptions::default()).unwrap();
        assert_eq!(parsed.sections.len(), 2);
        assert!(
            parsed
                .sections
                .iter()
                .all(|section| section.arg.as_deref() == Some("Independent"))
        );
    }

    #[test]
    fn independent_copy_rejects_shared_names_injection_and_detached_content() {
        let source = "[WireGuard Original]\nmtu = 1280\n[WireGuard independent]\nmtu = 1300\n";
        for name in [
            "original",
            "Independent",
            "",
            "Bad]\n[Rule",
            " bad",
            "bad\0name",
        ] {
            assert!(copy_wireguard_profile_fragment(source, "Original", name).is_err());
        }
        assert!(copy_wireguard_profile_fragment(source, "Missing", "New").is_err());
        let detached = "[WireGuard Original]\n#!include Missing.dconf\n";
        assert!(
            copy_wireguard_profile_fragment(detached, "Original", "New")
                .unwrap_err()
                .contains("materialized")
        );
        let oversized = " ".repeat(8 * 1024 * 1024 + 1);
        assert!(
            copy_wireguard_profile_fragment(&oversized, "Original", "New")
                .unwrap_err()
                .contains("size limit")
        );
        let repeated = "[WireGuard Original]\nmtu = 1280\n[WireGuard Original]\nmtu = 1300\n";
        let long_name = "a".repeat(4 * 1024 * 1024);
        assert!(
            copy_wireguard_profile_fragment(repeated, "Original", &long_name)
                .unwrap_err()
                .contains("draft exceeds the size limit")
        );
    }

    #[test]
    fn named_edits_preserve_other_sections_peers_and_annotations() {
        let source = "# keep\r\n[WireGuard first]\r\nmtu = 1200\r\n[WireGuard second]\r\n  MTU\t= 1280 # note\r\npeer = (public-key=mock-key) #!MACOS-ONLY\r\npeer = (public-key=mock-other)\r\n[Rule]\r\nFINAL,DIRECT";
        let updated = update_wireguard_profile_values(
            source,
            "second",
            &[ProfileValueChange {
                key: "mtu".into(),
                expected_value: "1280".into(),
                value: Some("1300".into()),
            }],
        )
        .unwrap();
        assert_eq!(updated, source.replacen("1280", "1300", 1));
        let entries = wireguard_profile_entries(source, "second").unwrap();
        assert_eq!(entries.len(), 3);
        let updated = update_wireguard_profile_entry_values(
            source,
            "second",
            &[ProfileEntryValueChange {
                line: entries[1].line,
                expected_raw_line: entries[1].raw_line.clone(),
                value: "(public-key=mock-updated)".into(),
            }],
        )
        .unwrap();
        assert_eq!(updated, source.replacen("mock-key", "mock-updated", 1));
        assert!(
            update_wireguard_profile_values(
                source,
                "second",
                &[ProfileValueChange {
                    key: "peer".into(),
                    expected_value: entries[1].value.clone(),
                    value: Some("(public-key=mock-updated)".into()),
                }]
            )
            .is_err()
        );
    }

    #[test]
    fn inserts_into_exact_named_section_and_can_create_a_new_section() {
        let source = "[WireGuard first]\nmtu = 1200\n[WireGuard second]\nself-ip = 192.0.2.2\n[Rule]\nFINAL,DIRECT";
        let changes = [ProfileValueChange {
            key: "mtu".into(),
            expected_value: "".into(),
            value: Some("1280".into()),
        }];
        let updated = update_wireguard_profile_values(source, "second", &changes).unwrap();
        assert_eq!(updated, source.replace("[Rule]", "mtu = 1280\n[Rule]"));
        let new = update_wireguard_profile_values(source, "third", &changes).unwrap();
        assert_eq!(new, format!("[WireGuard third]\nmtu = 1280\n\n{source}"));
    }

    #[test]
    fn rejects_ambiguous_detached_stale_and_injected_edits() {
        for source in [
            "[WireGuard test]\n[WireGuard test]\n",
            "[WireGuard test]\n#!include file.conf\n",
        ] {
            assert!(wireguard_profile_entries(source, "test").is_err());
        }
        let source = "[WireGuard test]\nmtu = 1280\n";
        for name in ["", "test]\n[Rule", "test # hidden", " test"] {
            assert!(wireguard_profile_entries(source, name).is_err());
        }
        for (expected, value) in [
            ("1200", "1300"),
            ("1280", "1300 # note"),
            ("1280", "1300 #!IOS-ONLY"),
            ("1280", "1300\n[Rule]"),
        ] {
            assert!(
                update_wireguard_profile_values(
                    source,
                    "test",
                    &[ProfileValueChange {
                        key: "mtu".into(),
                        expected_value: expected.into(),
                        value: Some(value.into()),
                    }]
                )
                .is_err()
            );
        }
    }
}
