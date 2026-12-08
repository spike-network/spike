//! Physical-line key/value edits for native forms, without expanding other files.

use crate::profile::{Entry, ParseOptions, check_general_value, lookup_general_key, parse_str};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Serialize)]
pub struct ProfileKeyValueEntry {
    pub key: String,
    pub value: String,
    pub line: usize,
    pub raw_line: String,
    pub requirement: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileValueChange {
    pub key: String,
    /// Empty also represents an absent field in the flat form.
    pub expected_value: String,
    /// None removes the declaration, retaining any inline comment.
    pub value: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileEntryValueChange {
    pub line: usize,
    pub expected_raw_line: String,
    pub value: String,
}

pub type GeneralProfileEntry = ProfileKeyValueEntry;
pub type GeneralValueChange = ProfileValueChange;
pub type GeneralEntryValueChange = ProfileEntryValueChange;

#[derive(Clone, Copy)]
enum EditableSection<'a> {
    General,
    Mitm,
    Mtproto,
    Testing,
    Dhcp,
    SnellServer,
    Ponte,
    WireGuard(&'a str),
    Tailscale(&'a str),
}

impl<'a> EditableSection<'a> {
    fn name(self) -> &'static str {
        match self {
            Self::General => "General",
            Self::Mitm => "MITM",
            Self::Mtproto => "MTProto",
            Self::Testing => "Testing",
            Self::Dhcp => "DHCP",
            Self::SnellServer => "Snell Server",
            Self::Ponte => "Ponte",
            Self::WireGuard(_) => "WireGuard",
            Self::Tailscale(_) => "Tailscale",
        }
    }

    fn arg(self) -> Option<&'a str> {
        match self {
            Self::WireGuard(name) | Self::Tailscale(name) => Some(name),
            _ => None,
        }
    }

    fn header(self) -> String {
        self.arg().map_or_else(
            || self.name().to_string(),
            |arg| format!("{} {arg}", self.name()),
        )
    }

    fn check_value(self, key: &str, value: &str) -> Result<(), String> {
        if value.contains(['\r', '\n', '\0']) {
            return Err(format!("{} values must be single-line text", self.name()));
        }
        match self {
            Self::General => {
                let spec = lookup_general_key(key)
                    .ok_or_else(|| format!("unknown General key `{key}`"))?;
                if let Some(error) = check_general_value(spec, value) {
                    return Err(error);
                }
            }
            Self::Mitm => crate::profile::section_keys::check_mitm_editor_value(key, value)?,
            Self::WireGuard(_) => self.check_key(key)?,
            Self::Mtproto => self.check_key(key)?,
            Self::Tailscale(_) => self.check_key(key)?,
            Self::Testing => self.check_key(key)?,
            Self::Dhcp => self.check_key(key)?,
            Self::SnellServer => self.check_key(key)?,
            Self::Ponte => self.check_key(key)?,
        }
        Ok(())
    }

    fn check_key(self, key: &str) -> Result<(), String> {
        let known = match self {
            Self::General => lookup_general_key(key).is_some(),
            Self::Mitm => crate::profile::section_keys::MITM_EDITOR_KEYS
                .iter()
                .any(|spec| spec.key.eq_ignore_ascii_case(key)),
            Self::WireGuard(_) => crate::profile::section_keys::WIREGUARD_EDITOR_KEYS
                .iter()
                .any(|spec| spec.key.eq_ignore_ascii_case(key)),
            Self::Mtproto => ["interface", "port", "secret", "ipv6", "dc-config-url"]
                .iter()
                .any(|known| known.eq_ignore_ascii_case(key)),
            Self::Tailscale(_) => crate::profile::section_keys::TAILSCALE_EDITOR_KEYS
                .iter()
                .any(|spec| spec.key.eq_ignore_ascii_case(key)),
            Self::Testing => crate::profile::section_keys::TESTING_EDITOR_KEYS
                .iter()
                .any(|known| known.eq_ignore_ascii_case(key)),
            Self::Dhcp => crate::profile::section_keys::DHCP_EDITOR_KEYS
                .iter()
                .any(|known| known.eq_ignore_ascii_case(key)),
            Self::SnellServer => crate::profile::section_keys::SNELL_SERVER_EDITOR_KEYS
                .iter()
                .any(|known| known.eq_ignore_ascii_case(key)),
            Self::Ponte => crate::profile::section_keys::PONTE_EDITOR_KEYS
                .iter()
                .any(|known| known.eq_ignore_ascii_case(key)),
        };
        if known {
            Ok(())
        } else {
            Err(format!("unknown {} key `{key}`", self.name()))
        }
    }

    fn validate_source_edit(self, original: &str, source: &str) -> Result<(), String> {
        if matches!(self, Self::Testing) {
            crate::profile::base::validate_testing_source_edit(original, source)
        } else {
            crate::profile::base::validate_profile_source_edit(original, source)
        }
    }
}

pub fn update_general_profile_entry_values(
    source: &str,
    changes: &[GeneralEntryValueChange],
) -> Result<String, String> {
    update_entry_values(source, changes, EditableSection::General)
}

pub fn update_mitm_profile_entry_values(
    source: &str,
    changes: &[ProfileEntryValueChange],
) -> Result<String, String> {
    update_entry_values(source, changes, EditableSection::Mitm)
}

fn update_entry_values(
    source: &str,
    changes: &[ProfileEntryValueChange],
    section: EditableSection<'_>,
) -> Result<String, String> {
    let name = section.name();
    let entries = key_value_entries(source, section)?;
    let mut changed_lines = BTreeSet::new();
    let mut lines: Vec<String> = source.split_inclusive('\n').map(str::to_string).collect();
    let mut result_bytes = source.len();
    for change in changes {
        if !changed_lines.insert(change.line) {
            return Err(format!(
                "{name} edit contains the same declaration more than once"
            ));
        }
        let entry = entries
            .iter()
            .find(|entry| entry.line == change.line)
            .ok_or_else(|| {
                format!("{name} declaration changed outside the editor; reopen the editor")
            })?;
        if entry.raw_line != change.expected_raw_line {
            return Err(format!(
                "{name} declaration changed outside the editor; reopen the editor"
            ));
        }
        section.check_value(&entry.key, &change.value)?;
        let updated = if change.value == entry.value {
            entry.raw_line.clone()
        } else {
            replace_value(entry, &change.value, section)?
        };
        reserve_size(&mut result_bytes, entry.raw_line.len(), updated.len())?;
        lines[entry.line - 1] = updated;
    }
    let result = lines.concat();
    section.validate_source_edit(source, &result)?;
    Ok(result)
}

pub fn general_profile_entries(source: &str) -> Result<Vec<GeneralProfileEntry>, String> {
    key_value_entries(source, EditableSection::General)
}

pub fn mitm_profile_entries(source: &str) -> Result<Vec<ProfileKeyValueEntry>, String> {
    key_value_entries(source, EditableSection::Mitm)
}

pub fn mtproto_profile_entries(source: &str) -> Result<Vec<ProfileKeyValueEntry>, String> {
    key_value_entries(source, EditableSection::Mtproto)
}

pub fn testing_profile_entries(source: &str) -> Result<Vec<ProfileKeyValueEntry>, String> {
    key_value_entries(source, EditableSection::Testing)
}

pub fn dhcp_profile_entries(source: &str) -> Result<Vec<ProfileKeyValueEntry>, String> {
    key_value_entries(source, EditableSection::Dhcp)
}

pub fn snell_server_profile_entries(source: &str) -> Result<Vec<ProfileKeyValueEntry>, String> {
    key_value_entries(source, EditableSection::SnellServer)
}

pub fn ponte_profile_entries(source: &str) -> Result<Vec<ProfileKeyValueEntry>, String> {
    key_value_entries(source, EditableSection::Ponte)
}

pub(in crate::profile) fn update_ponte_profile_values(
    source: &str,
    changes: &[ProfileValueChange],
) -> Result<String, String> {
    update_values(source, changes, EditableSection::Ponte)
}

pub(in crate::profile) fn update_ponte_profile_entry_values(
    source: &str,
    changes: &[ProfileEntryValueChange],
) -> Result<String, String> {
    update_entry_values(source, changes, EditableSection::Ponte)
}

pub(in crate::profile) fn update_snell_server_profile_values(
    source: &str,
    changes: &[ProfileValueChange],
) -> Result<String, String> {
    update_values(source, changes, EditableSection::SnellServer)
}

pub(in crate::profile) fn update_snell_server_profile_entry_values(
    source: &str,
    changes: &[ProfileEntryValueChange],
) -> Result<String, String> {
    update_entry_values(source, changes, EditableSection::SnellServer)
}

pub fn update_dhcp_profile_values(
    source: &str,
    changes: &[ProfileValueChange],
) -> Result<String, String> {
    update_values(source, changes, EditableSection::Dhcp)
}

pub fn update_dhcp_profile_entry_values(
    source: &str,
    changes: &[ProfileEntryValueChange],
) -> Result<String, String> {
    update_entry_values(source, changes, EditableSection::Dhcp)
}

pub fn update_testing_profile_values(
    source: &str,
    changes: &[ProfileValueChange],
) -> Result<String, String> {
    update_values(source, changes, EditableSection::Testing)
}

pub fn update_testing_profile_entry_values(
    source: &str,
    changes: &[ProfileEntryValueChange],
) -> Result<String, String> {
    update_entry_values(source, changes, EditableSection::Testing)
}

pub fn update_mtproto_profile_values(
    source: &str,
    changes: &[ProfileValueChange],
) -> Result<String, String> {
    update_values(source, changes, EditableSection::Mtproto)
}

pub fn update_mtproto_profile_entry_values(
    source: &str,
    changes: &[ProfileEntryValueChange],
) -> Result<String, String> {
    update_entry_values(source, changes, EditableSection::Mtproto)
}

pub fn wireguard_profile_entries(
    source: &str,
    name: &str,
) -> Result<Vec<ProfileKeyValueEntry>, String> {
    crate::profile::section_keys::check_wireguard_editor_target(source, name)?;
    key_value_entries(source, EditableSection::WireGuard(name))
}

pub fn wireguard_fragment_entries(
    source: &str,
    name: &str,
) -> Result<Vec<ProfileKeyValueEntry>, String> {
    crate::profile::section_keys::check_named_editor_target(source, "WireGuard", name, true)?;
    key_value_entries(source, EditableSection::WireGuard(name))
}

pub fn update_wireguard_fragment_values(
    source: &str,
    name: &str,
    changes: &[ProfileValueChange],
) -> Result<String, String> {
    crate::profile::section_keys::check_named_editor_target(source, "WireGuard", name, true)?;
    update_values(source, changes, EditableSection::WireGuard(name))
}

pub fn update_wireguard_fragment_entry_values(
    source: &str,
    name: &str,
    changes: &[ProfileEntryValueChange],
) -> Result<String, String> {
    crate::profile::section_keys::check_named_editor_target(source, "WireGuard", name, true)?;
    update_entry_values(source, changes, EditableSection::WireGuard(name))
}

pub fn tailscale_profile_entries(
    source: &str,
    name: &str,
) -> Result<Vec<ProfileKeyValueEntry>, String> {
    crate::profile::section_keys::check_named_editor_target(source, "Tailscale", name, true)?;
    key_value_entries(source, EditableSection::Tailscale(name))
}

pub fn update_tailscale_profile_values(
    source: &str,
    name: &str,
    changes: &[ProfileValueChange],
) -> Result<String, String> {
    crate::profile::section_keys::check_named_editor_target(source, "Tailscale", name, true)?;
    update_values(source, changes, EditableSection::Tailscale(name))
}

pub fn update_tailscale_profile_entry_values(
    source: &str,
    name: &str,
    changes: &[ProfileEntryValueChange],
) -> Result<String, String> {
    crate::profile::section_keys::check_named_editor_target(source, "Tailscale", name, true)?;
    update_entry_values(source, changes, EditableSection::Tailscale(name))
}

pub fn update_wireguard_profile_values(
    source: &str,
    name: &str,
    changes: &[ProfileValueChange],
) -> Result<String, String> {
    crate::profile::section_keys::check_wireguard_editor_target(source, name)?;
    update_values(source, changes, EditableSection::WireGuard(name))
}

pub fn update_wireguard_profile_entry_values(
    source: &str,
    name: &str,
    changes: &[ProfileEntryValueChange],
) -> Result<String, String> {
    crate::profile::section_keys::check_wireguard_editor_target(source, name)?;
    update_entry_values(source, changes, EditableSection::WireGuard(name))
}

fn key_value_entries(
    source: &str,
    target: EditableSection<'_>,
) -> Result<Vec<ProfileKeyValueEntry>, String> {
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
    for section in profile
        .sections
        .iter()
        .filter(|section| section.name == target.name() && section.arg.as_deref() == target.arg())
    {
        for entry in &section.entries {
            let fields = match entry {
                Entry::KeyValue {
                    key,
                    value,
                    line,
                    requirement,
                    ..
                } => Some((key, value, line, requirement)),
                Entry::Named {
                    name,
                    body,
                    line,
                    requirement,
                    ..
                } if matches!(
                    target,
                    EditableSection::Dhcp | EditableSection::SnellServer | EditableSection::Ponte
                ) =>
                {
                    Some((name, body, line, requirement))
                }
                _ => None,
            };
            if let Some((key, value, line, requirement)) = fields {
                entries.push(GeneralProfileEntry {
                    key: key.clone(),
                    value: value.clone(),
                    line: *line,
                    raw_line: lines
                        .get(line - 1)
                        .ok_or("profile source line is missing")?
                        .to_string(),
                    requirement: requirement.clone(),
                });
            }
        }
    }
    Ok(entries)
}

pub fn update_general_profile_values(
    source: &str,
    changes: &[GeneralValueChange],
) -> Result<String, String> {
    update_values(source, changes, EditableSection::General)
}

/// Normalize independent, unconditional numeric legacy listeners in an editor draft.
/// Complex declarations remain physical source edits, not inferred flat settings.
pub fn migrate_general_proxy_listeners(source: &str) -> Result<String, String> {
    let profile = parse_str(
        source,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .map_err(|error| error.to_string())?;
    let sections: Vec<_> = profile
        .sections
        .iter()
        .filter(|section| section.name == "General")
        .collect();
    if sections.len() != 1
        || sections[0]
            .entries
            .iter()
            .any(|entry| matches!(entry, Entry::Include { .. }))
    {
        return Ok(source.to_string());
    }
    let entries = general_profile_entries(source)?;
    if entries
        .iter()
        .any(|entry| entry.key.eq_ignore_ascii_case("mixed-port"))
    {
        return Ok(source.to_string());
    }
    let mut changes = Vec::new();
    for (interface, port_keys, canonical) in [
        (
            "interface",
            &["port", "http-port", "http-listen-port"][..],
            "http-listen",
        ),
        (
            "socks-interface",
            &["socks-port", "socks5-port", "socks-listen-port"][..],
            "socks5-listen",
        ),
    ] {
        if entries
            .iter()
            .any(|entry| entry.key.eq_ignore_ascii_case(canonical))
        {
            continue;
        }
        let addresses: Vec<_> = entries
            .iter()
            .filter(|entry| entry.key.eq_ignore_ascii_case(interface))
            .collect();
        let ports: Vec<_> = entries
            .iter()
            .filter(|entry| {
                port_keys
                    .iter()
                    .any(|key| entry.key.eq_ignore_ascii_case(key))
            })
            .collect();
        let [port_entry] = ports.as_slice() else {
            continue;
        };
        if addresses.len() > 1 || port_entry.requirement.is_some() {
            continue;
        }
        let Ok(port_number) = port_entry.value.trim().parse::<u16>() else {
            continue;
        };
        let value = if let Some(address) = addresses.first() {
            if address.requirement.is_some()
                || check_general_value(
                    lookup_general_key(interface).expect("registered interface"),
                    &address.value,
                )
                .is_some()
            {
                continue;
            }
            let value = address.value.trim();
            let literal = value
                .strip_prefix('[')
                .and_then(|value| value.strip_suffix(']'))
                .unwrap_or(value);
            let ip = literal
                .parse::<std::net::IpAddr>()
                .map_err(|_| "invalid proxy interface")?;
            std::net::SocketAddr::new(ip, port_number).to_string()
        } else {
            port_number.to_string()
        };
        changes.push(GeneralValueChange {
            key: canonical.to_string(),
            expected_value: String::new(),
            value: Some(value),
        });
        for entry in addresses
            .iter()
            .copied()
            .chain(std::iter::once(*port_entry))
        {
            changes.push(GeneralValueChange {
                key: entry.key.clone(),
                expected_value: entry.value.clone(),
                value: None,
            });
        }
    }
    if changes.is_empty() {
        Ok(source.to_string())
    } else {
        update_general_profile_values(source, &changes)
    }
}

pub fn update_mitm_profile_values(
    source: &str,
    changes: &[ProfileValueChange],
) -> Result<String, String> {
    update_values(source, changes, EditableSection::Mitm)
}

fn update_values(
    source: &str,
    changes: &[ProfileValueChange],
    section: EditableSection<'_>,
) -> Result<String, String> {
    let name = section.name();
    let entries = key_value_entries(source, section)?;
    let mut keys = BTreeSet::new();
    let mut lines: Vec<String> = source.split_inclusive('\n').map(str::to_string).collect();
    let mut additions = Vec::new();
    let mut result_bytes = source.len();
    for change in changes {
        let key = change.key.to_ascii_lowercase();
        if !keys.insert(key.clone()) {
            return Err(format!("{name} edit contains the same key more than once"));
        }
        section.check_key(&key)?;
        if let Some(value) = &change.value {
            section.check_value(&key, value)?;
        }
        let matches: Vec<_> = entries
            .iter()
            .filter(|entry| entry.key.eq_ignore_ascii_case(&key))
            .collect();
        if matches.len() > 1 || matches.iter().any(|entry| entry.requirement.is_some()) {
            return Err(format!(
                "{name} key `{key}` has conditional or repeated declarations; edit these declarations in the text editor"
            ));
        }
        if matches.first().map_or("", |entry| entry.value.as_str()) != change.expected_value {
            return Err(format!(
                "{name} key `{key}` changed outside the editor; reopen the editor"
            ));
        }
        if let Some(entry) = matches.first() {
            if let Some(value) = &change.value
                && value != &entry.value
            {
                let extra = usize::from(
                    entry.value.is_empty()
                        && crate::profile::strip_inline_comment(
                            entry.raw_line.trim_end_matches(['\r', '\n']),
                        )
                        .1
                        .is_some(),
                );
                reserve_size(
                    &mut result_bytes,
                    entry.value.len(),
                    value.len().saturating_add(extra),
                )?;
            }
            let updated = match &change.value {
                Some(value) if value == &entry.value => entry.raw_line.clone(),
                Some(value) => replace_value(entry, value, section)?,
                None => retained_comment(&entry.raw_line),
            };
            if change.value.is_none() {
                reserve_size(&mut result_bytes, entry.raw_line.len(), updated.len())?;
            }
            lines[entry.line - 1] = updated;
        } else if let Some(value) = &change.value {
            reserve_size(
                &mut result_bytes,
                0,
                key.len().saturating_add(value.len()).saturating_add(20),
            )?;
            additions.push(format!("{key} = {value}"));
        }
    }
    let mut result = lines.concat();
    let newline = if source.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    for addition in additions {
        result = crate::profile::base::insert_named_profile_declaration(
            &result,
            name,
            section.arg(),
            &format!("{addition}{newline}"),
        )?;
    }
    if result.len() > crate::profile::parse::MAX_PROFILE_DOCUMENT_BYTES {
        return Err("edited profile exceeds the document size limit".into());
    }
    // Verify every requested logical value: comments or directives in a value
    // must not silently change how the new declaration is interpreted.
    let updated_entries = key_value_entries(&result, section)?;
    for change in changes {
        let matches: Vec<_> = updated_entries
            .iter()
            .filter(|entry| entry.key.eq_ignore_ascii_case(&change.key))
            .collect();
        match &change.value {
            Some(value)
                if matches.len() == 1
                    && matches[0].value == *value
                    && matches[0].requirement.is_none() => {}
            None if matches.is_empty() => {}
            _ => {
                return Err(format!(
                    "{name} edit cannot be represented without changing its meaning"
                ));
            }
        }
    }
    section.validate_source_edit(source, &result)?;
    Ok(result)
}

fn reserve_size(bytes: &mut usize, old: usize, new: usize) -> Result<(), String> {
    *bytes = bytes
        .checked_sub(old)
        .and_then(|bytes| bytes.checked_add(new))
        .filter(|bytes| *bytes <= crate::profile::parse::MAX_PROFILE_DOCUMENT_BYTES)
        .ok_or("edited profile exceeds the document size limit")?;
    Ok(())
}

fn replace_value(
    entry: &ProfileKeyValueEntry,
    value: &str,
    section: EditableSection<'_>,
) -> Result<String, String> {
    let content = entry.raw_line.trim_end_matches(['\r', '\n']);
    let code_part = crate::profile::strip_inline_comment(content).0.trim();
    let (declaration, _) = crate::profile::comment::split_requirement(code_part);
    // Locate '=' in the declaration, not in a leading requirement expression.
    let code_offset = if code_part.starts_with(&declaration) {
        0
    } else if code_part.ends_with(&declaration) {
        code_part.len() - declaration.len()
    } else {
        return Err("profile declaration moved outside the editor".into());
    };
    let after_equals = code_part.as_ptr() as usize - content.as_ptr() as usize
        + code_offset
        + declaration
            .find('=')
            .ok_or("profile declaration is missing '='")?
        + 1;
    let start = if entry.value.is_empty() {
        after_equals
            + entry.raw_line[after_equals..]
                .bytes()
                .take_while(|byte| matches!(byte, b' ' | b'\t'))
                .count()
    } else {
        after_equals
            + entry.raw_line[after_equals..]
                .find(&entry.value)
                .ok_or("profile value moved outside the editor")?
    };
    let mut result = entry.raw_line.clone();
    let replacement = if entry.value.is_empty() && start < content.len() {
        format!("{value} ")
    } else {
        value.to_string()
    };
    result.replace_range(start..start + entry.value.len(), &replacement);
    let entries = key_value_entries(&format!("[{}]\n{result}", section.header()), section)?;
    if entries.len() != 1
        || entries[0].key != entry.key
        || entries[0].value != value
        || entries[0].requirement != entry.requirement
    {
        return Err("profile value cannot be changed without altering its annotations".into());
    }
    Ok(result)
}

pub(in crate::profile) fn retained_comment(raw: &str) -> String {
    let content = raw.trim_end_matches(['\r', '\n']);
    let Some(comment) = crate::profile::strip_inline_comment(content).1 else {
        return String::new();
    };
    let start = comment.as_ptr() as usize - content.as_ptr() as usize;
    let indent = content.len() - content.trim_start().len();
    format!(
        "{}{}{}",
        &content[..indent],
        &content[start..],
        &raw[content.len()..]
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_listener_migration_preserves_comments_newlines_and_other_sections() {
        let source = "# original\r\n[General]\r\nINTERFACE = 127.0.0.2 # address\r\nport = 18080 # port\r\nsocks-interface=[::1]\r\nsocks-port=18081\r\ndns-server=system\r\n[Rule]\r\nFINAL,DIRECT";
        let migrated = migrate_general_proxy_listeners(source).unwrap();
        let entries = general_profile_entries(&migrated).unwrap();
        assert_eq!(
            entries
                .iter()
                .map(|entry| (entry.key.as_str(), entry.value.as_str()))
                .collect::<Vec<_>>(),
            vec![
                ("dns-server", "system"),
                ("http-listen", "127.0.0.2:18080"),
                ("socks5-listen", "[::1]:18081")
            ]
        );
        assert!(migrated.contains("# address\r\n"));
        assert!(migrated.contains("# port\r\n"));
        assert!(migrated.starts_with("# original\r\n[General]\r\n"));
        assert!(migrated.ends_with("[Rule]\r\nFINAL,DIRECT"));
        assert!(!migrated.replace("\r\n", "").contains('\n'));
        assert_eq!(
            migrate_general_proxy_listeners(&migrated).unwrap(),
            migrated
        );
    }

    #[test]
    fn legacy_numeric_aliases_migrate_with_or_without_an_interface() {
        for (interface, canonical, aliases) in [
            (
                "interface",
                "http-listen",
                ["port", "http-port", "http-listen-port"],
            ),
            (
                "socks-interface",
                "socks5-listen",
                ["socks-port", "socks5-port", "socks-listen-port"],
            ),
        ] {
            for alias in aliases {
                for address in [None, Some("127.0.0.2"), Some("[::1]")] {
                    let binding = address
                        .map(|ip| format!("{interface}={ip}\r\n"))
                        .unwrap_or_default();
                    let source = format!(
                        "[General]\r\n{binding}{alias}=18080 # keep\r\n[Rule]\r\nFINAL,DIRECT"
                    );
                    let migrated = migrate_general_proxy_listeners(&source).unwrap();
                    let entries = general_profile_entries(&migrated).unwrap();
                    assert_eq!(entries.len(), 1);
                    assert_eq!(entries[0].key, canonical);
                    assert_eq!(
                        entries[0].value,
                        address
                            .map(|ip| format!("{ip}:18080"))
                            .unwrap_or("18080".into())
                    );
                    assert!(migrated.contains("# keep\r\n"));
                    assert!(migrated.ends_with("[Rule]\r\nFINAL,DIRECT"));
                    assert!(!migrated.replace("\r\n", "").contains('\n'));
                    assert_eq!(
                        migrate_general_proxy_listeners(&migrated).unwrap(),
                        migrated
                    );
                }
            }
        }
    }

    #[test]
    fn legacy_listener_migration_leaves_ambiguous_and_incomplete_sources_unchanged() {
        for declarations in [
            "interface=127.0.0.1\n",
            "interface=127.0.0.1\nport=18080\nmixed-port=18082\n",
            "interface=127.0.0.1\nport=18080\nhttp-port=18081\n",
            "interface=127.0.0.1\nport=18080\nhttp-listen=127.0.0.2:18081\n",
            "interface=127.0.0.1 #!MACOS-ONLY\nport=18080\n",
            "interface=127.0.0.1\nport=18080\nPORT=18081\n",
            "interface=invalid\nport=18080\n",
            "interface=127.0.0.1\nport=65536\n",
            "http-port=127.0.0.1:18080\n",
            "http-listen-port=18080 #!MACOS-ONLY\n",
            "socks5-port=18080\nsocks-listen-port=18081\n",
            "socks-interface=[::1]\nSOCKS-INTERFACE=[::]\nsocks5-port=18080\n",
            "interface=127.0.0.1\nport=18080\n#!include Other.conf\n",
            "interface=127.0.0.1\nport=18080\n[General]\ndns-server=system\n",
        ] {
            let source = format!("[General]\n{declarations}");
            assert_eq!(migrate_general_proxy_listeners(&source).unwrap(), source);
        }
    }

    #[test]
    fn declaration_edits_keep_repeated_keys_conditions_and_physical_lines() {
        let source = "# keep\r\n[General]\r\n  IPV6\t= false  #!MACOS-ONLY\r\nipv6 = true #!IOS-ONLY\r\n[General]\r\ntest-timeout = 5 //!REQUIREMENT VERSION >= 5\r\n[Rule]\r\nFINAL,DIRECT";
        let entries = general_profile_entries(source).unwrap();
        let change = |index: usize, value: &str| GeneralEntryValueChange {
            line: entries[index].line,
            expected_raw_line: entries[index].raw_line.clone(),
            value: value.into(),
        };
        let updated =
            update_general_profile_entry_values(source, &[change(0, "true"), change(2, "10")])
                .unwrap();
        assert_eq!(
            updated,
            source
                .replacen("false", "true", 1)
                .replace("test-timeout = 5", "test-timeout = 10")
        );
        let updated_entries = general_profile_entries(&updated).unwrap();
        for (before, after) in entries.iter().zip(&updated_entries) {
            assert_eq!(before.line, after.line);
            assert_eq!(before.key, after.key);
            assert_eq!(before.requirement, after.requirement);
        }
        assert_eq!(updated_entries.len(), entries.len());
        assert!(
            update_general_profile_entry_values(source, &[change(0, "true"), change(1, "invalid")])
                .is_err()
        );
        assert!(
            update_general_profile_entry_values(source, &[change(0, "true"), change(0, "false")])
                .is_err()
        );
        assert!(
            update_general_profile_entry_values(
                &source.replace("  #!MACOS-ONLY", " # changed"),
                &[change(0, "true")]
            )
            .is_err()
        );
        let managed = format!("#!MANAGED-CONFIG https://config.example.test/profile\r\n{source}");
        let managed_entry = &general_profile_entries(&managed).unwrap()[0];
        assert!(
            update_general_profile_entry_values(
                &managed,
                &[GeneralEntryValueChange {
                    line: managed_entry.line,
                    expected_raw_line: managed_entry.raw_line.clone(),
                    value: "true".into()
                }]
            )
            .is_err()
        );
        let leading = "[General]\n#!REQUIREMENT CORE_VERSION>=22 test-timeout = 22 # note\n";
        let entry = &general_profile_entries(leading).unwrap()[0];
        assert_eq!(
            update_general_profile_entry_values(
                leading,
                &[GeneralEntryValueChange {
                    line: entry.line,
                    expected_raw_line: entry.raw_line.clone(),
                    value: "10".into()
                }]
            )
            .unwrap(),
            leading.replace("test-timeout = 22", "test-timeout = 10")
        );
    }

    #[test]
    fn declaration_value_changes_cannot_inject_annotations_or_new_sections() {
        let source = "[General]\ndns-server = system # note\ndns-server = system\n";
        let entry = &general_profile_entries(source).unwrap()[0];
        for value in [
            "system\n[Rule]",
            "system #!IOS-ONLY",
            "system\0",
            "system # new comment",
        ] {
            assert!(
                update_general_profile_entry_values(
                    source,
                    &[GeneralEntryValueChange {
                        line: entry.line,
                        expected_raw_line: entry.raw_line.clone(),
                        value: value.into()
                    }]
                )
                .is_err()
            );
        }
    }

    fn change(key: &str, expected: &str, value: Option<&str>) -> GeneralValueChange {
        GeneralValueChange {
            key: key.into(),
            expected_value: expected.into(),
            value: value.map(str::to_string),
        }
    }

    #[test]
    fn updates_only_values_and_preserves_case_spacing_comments_and_line_endings() {
        let source = "# keep\r\n[General]\r\n  IPV6\t= false  # keep this note  \r\nloglevel = info\r\n[Rule]\r\nFINAL,DIRECT";
        let updated =
            update_general_profile_values(source, &[change("ipv6", "false", Some("true"))])
                .unwrap();
        assert_eq!(updated, source.replacen("false", "true", 1));
        let removed =
            update_general_profile_values(source, &[change("ipv6", "false", None)]).unwrap();
        assert_eq!(
            removed,
            source.replace(
                "  IPV6\t= false  # keep this note  \r\n",
                "  # keep this note  \r\n"
            )
        );
        assert_eq!(update_general_profile_values(source, &[]).unwrap(), source);
    }

    #[test]
    fn inserts_into_missing_or_existing_sections_and_preserves_other_changes() {
        let source = "[Rule]\r\nFINAL,DIRECT";
        let updated =
            update_general_profile_values(source, &[change("ipv6", "", Some("false"))]).unwrap();
        assert!(updated.ends_with("[General]\r\nipv6 = false\r\n"));
        let source = "[General]\ntest-timeout = 10 # edited elsewhere\n[Rule]\nFINAL,DIRECT\n";
        let updated =
            update_general_profile_values(source, &[change("ipv6", "", Some("true"))]).unwrap();
        assert!(updated.contains("test-timeout = 10 # edited elsewhere\n"));
        assert!(updated.contains("ipv6 = true\n[Rule]"));
        let source = "[General]\ndns-server = # default\n";
        assert_eq!(
            update_general_profile_values(source, &[change("dns-server", "", Some("system"))])
                .unwrap(),
            "[General]\ndns-server = system # default\n"
        );
    }

    #[test]
    fn removals_and_additions_leave_comments_where_they_were() {
        let source = "[General]\n# Logging\nloglevel = notify # verbose while testing\n\
                      # Network\nipv6 = false\n\n[Rule]\nFINAL,DIRECT\n";
        let updated = update_general_profile_values(
            source,
            &[
                change("loglevel", "notify", None),
                change("ipv6", "false", Some("true")),
                change("test-timeout", "", Some("5")),
            ],
        )
        .unwrap();
        assert_eq!(
            updated,
            "[General]\n# Logging\n# verbose while testing\n# Network\nipv6 = true\n\
             test-timeout = 5\n\n[Rule]\nFINAL,DIRECT\n"
        );
        // Turning the option back on later adds it without moving the comments.
        let restored =
            update_general_profile_values(&updated, &[change("loglevel", "", Some("notify"))])
                .unwrap();
        assert_eq!(
            restored,
            "[General]\n# Logging\n# verbose while testing\n# Network\nipv6 = true\n\
             test-timeout = 5\nloglevel = notify\n\n[Rule]\nFINAL,DIRECT\n"
        );
    }

    #[test]
    fn rejects_conflicts_ambiguous_edits_and_syntax_injection_without_returning_source() {
        let source = "[General]\nipv6 = false\ntest-timeout = 5\n";
        assert!(
            update_general_profile_values(
                source,
                &[
                    change("ipv6", "false", Some("true")),
                    change("test-timeout", "old", Some("10"))
                ]
            )
            .is_err()
        );
        assert!(
            update_general_profile_values(source, &[change("ipv6", "false", Some("invalid"))])
                .is_err()
        );
        assert!(
            update_general_profile_values(
                source,
                &[change("dns-server", "", Some("system\n[Rule]"))]
            )
            .is_err()
        );
        assert!(
            update_general_profile_values(
                source,
                &[change("dns-server", "", Some("system # not a value"))]
            )
            .is_err()
        );
        assert!(
            update_general_profile_values(
                source,
                &[
                    change("ipv6", "false", Some("true")),
                    change("IPV6", "false", None)
                ]
            )
            .is_err()
        );
        for source in [
            "[General]\nipv6 = false #!MACOS-ONLY\n",
            "[General]\nipv6 = false\nIPV6 = true\n",
        ] {
            assert!(
                update_general_profile_values(source, &[change("ipv6", "false", Some("true"))])
                    .is_err()
            );
        }
    }
}
