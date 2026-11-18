//! Lossless structural proxy editing shared by native clients.

use super::{
    BUILTIN_POLICIES, Entry, ParseOptions, ProxyLayout, lookup_proxy_type, parse_proxy_body,
    parse_str,
};
use serde::{Deserialize, Serialize};

/// Editable proxy parts. Ordered parameters retain duplicate declarations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyDefinition {
    pub protocol: String,
    pub server: Option<String>,
    pub port: Option<u16>,
    pub positional: Vec<String>,
    pub parameters: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProxyProfileEntry {
    pub line: usize,
    pub name: String,
    pub body: String,
    pub raw_line: String,
    pub requirement: Option<String>,
    pub definition: Option<ProxyDefinition>,
    pub error: Option<String>,
}

/// Read only declarations in this source. Includes are retained, never opened.
pub fn proxy_profile_entries(source: &str) -> Result<Vec<ProxyProfileEntry>, String> {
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
        .filter(|section| section.name == "Proxy")
    {
        for entry in &section.entries {
            if let Entry::Named {
                name,
                body,
                requirement,
                line,
                ..
            } = entry
            {
                let parsed = parse_proxy_definition(body);
                let (definition, error) = match parsed {
                    Ok(definition) => (Some(definition), None),
                    Err(error) => (None, Some(error)),
                };
                entries.push(ProxyProfileEntry {
                    line: *line,
                    name: name.clone(),
                    body: body.clone(),
                    raw_line: lines
                        .get(line - 1)
                        .ok_or("proxy source line is missing")?
                        .to_string(),
                    requirement: requirement.clone(),
                    definition,
                    error,
                });
            }
        }
    }
    Ok(entries)
}

/// Replace one declaration while preserving its name, annotations and line ending.
/// The raw-line precondition prevents overwriting an edit made outside the editor.
pub fn update_proxy_profile_entry(
    source: &str,
    line: usize,
    expected_raw_line: &str,
    definition: &ProxyDefinition,
) -> Result<String, String> {
    let entries = proxy_profile_entries(source)?;
    let selected = entries
        .iter()
        .find(|entry| entry.line == line)
        .ok_or("proxy declaration moved or was removed; reopen the editor")?;
    if selected.raw_line != expected_raw_line {
        return Err("proxy declaration changed outside the editor; reopen the editor".into());
    }
    if selected.definition.as_ref() == Some(definition) {
        return Ok(source.to_string());
    }
    let body = serialize_proxy_definition(definition)?;
    let offset: usize = source
        .split_inclusive('\n')
        .take(line - 1)
        .map(str::len)
        .sum();
    // A short body may also occur in the name or an annotation. Reparse each
    // candidate to prove that only the selected definition changed meaning.
    for (start, _) in selected.raw_line.match_indices(&selected.body) {
        let mut candidate = source.to_string();
        candidate.replace_range(offset + start..offset + start + selected.body.len(), &body);
        let Ok(updated) = proxy_profile_entries(&candidate) else {
            continue;
        };
        if updated.len() == entries.len()
            && updated.iter().zip(&entries).all(|(new, old)| {
                if old.line == line {
                    new.line == old.line
                        && new.name == old.name
                        && new.requirement == old.requirement
                        && new.definition.as_ref() == Some(definition)
                } else {
                    new == old
                }
            })
        {
            return Ok(candidate);
        }
    }
    Err("proxy source cannot be edited without changing its annotations".into())
}

pub(super) fn validate_new_policy_name(source: &str, name: &str) -> Result<(), String> {
    let profile = parse_str(
        source,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .map_err(|error| error.to_string())?;
    validate_policy_name(&profile, name, None)
}

pub(super) fn validate_policy_name(
    profile: &super::Profile,
    name: &str,
    except: Option<&str>,
) -> Result<(), String> {
    if name.is_empty() || name.trim() != name || name.contains(['\r', '\n', '\0', '=']) {
        return Err("policy name must be nonempty single-line text without '='".into());
    }
    if BUILTIN_POLICIES.contains(&name) {
        return Err("policy name conflicts with a built-in policy".into());
    }
    if profile
        .sections
        .iter()
        .filter(|section| matches!(section.name.as_str(), "Proxy" | "Proxy Group"))
        .flat_map(|section| &section.entries)
        .any(|entry| {
            matches!(entry, Entry::Named { name: existing, .. } if existing == name
            && !except.is_some_and(|old| existing == old))
        })
    {
        return Err("policy name conflicts with an existing policy".into());
    }
    Ok(())
}

/// Insert into the first local Proxy section, creating one when absent.
pub fn add_proxy_profile_entry(
    source: &str,
    name: &str,
    definition: &ProxyDefinition,
) -> Result<String, String> {
    validate_new_policy_name(source, name)?;
    let body = serialize_proxy_definition(definition)?;
    let newline = if source.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let declaration = format!("{name} = {body}{newline}");
    let parsed = proxy_profile_entries(&format!("[Proxy]{newline}{declaration}"))?;
    if parsed.len() != 1
        || parsed[0].name != name
        || parsed[0].requirement.is_some()
        || parsed[0].definition.as_ref() != Some(definition)
    {
        return Err(
            "proxy name or fields cannot be represented without changing their meaning".into(),
        );
    }
    let result = insert_profile_declaration(source, "Proxy", &declaration)?;
    // Reparse the whole candidate before exposing it to the file transaction.
    let added = proxy_profile_entries(&result)?;
    if !added
        .iter()
        .any(|entry| entry.name == name && entry.definition.as_ref() == Some(definition))
    {
        return Err("proxy insertion did not produce the expected declaration".into());
    }
    Ok(result)
}

pub(super) fn insert_profile_declaration(
    source: &str,
    section_name: &str,
    declaration: &str,
) -> Result<String, String> {
    insert_named_profile_declaration(source, section_name, None, declaration)
}

pub(super) fn insert_named_profile_declaration(
    source: &str,
    section_name: &str,
    arg: Option<&str>,
    declaration: &str,
) -> Result<String, String> {
    let newline = if source.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let profile = parse_str(
        source,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .map_err(|error| error.to_string())?;
    let mut result = source.to_string();
    if let Some(index) = profile
        .sections
        .iter()
        .position(|section| section.name == section_name && section.arg.as_deref() == arg)
    {
        let line_offset =
            |line: usize| -> usize { source.split_inclusive('\n').take(line).map(str::len).sum() };
        let mut offset = profile
            .sections
            .get(index + 1)
            .map_or(source.len(), |section| line_offset(section.line - 1));
        // Keep blank lines separating this section from the next one below the new declaration.
        let body_start = line_offset(profile.sections[index].line);
        while offset > body_start && source[..offset].ends_with('\n') {
            let start = source[..offset - 1].rfind('\n').map_or(0, |end| end + 1);
            if start < body_start || !source[start..offset].trim().is_empty() {
                break;
            }
            offset = start;
        }
        let prefix = if offset > 0 && !source[..offset].ends_with('\n') {
            newline
        } else {
            ""
        };
        result.insert_str(offset, &format!("{prefix}{declaration}"));
    } else if arg.is_some() && !profile.sections.is_empty() {
        // Keep separators inside the new section, so scoped edits can verify
        // that every byte outside it (including the preamble) is unchanged.
        let offset: usize = source
            .split_inclusive('\n')
            .take(profile.sections[0].line - 1)
            .map(str::len)
            .sum();
        let header = format!("{section_name} {}", arg.unwrap_or_default());
        result.insert_str(
            offset,
            &format!("[{header}]{newline}{declaration}{newline}"),
        );
    } else {
        if !result.is_empty() {
            if !result.ends_with('\n') {
                result.push_str(newline);
            }
            if arg.is_none() {
                result.push_str(newline);
            }
        }
        let header = arg.map_or_else(
            || section_name.to_string(),
            |arg| format!("{section_name} {arg}"),
        );
        result.push_str(&format!("[{header}]{newline}{declaration}"));
    }
    Ok(result)
}

/// Duplicate one physical declaration, retaining its annotations and order.
pub fn duplicate_proxy_profile_entry(
    source: &str,
    line: usize,
    expected_raw_line: &str,
    name: &str,
    definition: &ProxyDefinition,
) -> Result<String, String> {
    validate_new_policy_name(source, name)?;
    let selected = proxy_profile_entries(source)?
        .into_iter()
        .find(|entry| entry.line == line)
        .ok_or("proxy declaration moved or was removed; reopen the editor")?;
    if selected.raw_line != expected_raw_line {
        return Err("proxy declaration changed outside the editor; reopen the editor".into());
    }
    let newline = if selected.raw_line.ends_with("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let header = format!("[Proxy]{newline}");
    for mut copy in renamed_declaration_candidates(
        &selected.raw_line,
        &selected.name,
        &selected.body,
        selected.requirement.as_deref(),
        name,
    ) {
        if !copy.ends_with('\n') {
            copy.push_str(newline);
        }
        let document = format!("{header}{copy}");
        let Ok(rows) = proxy_profile_entries(&document) else {
            continue;
        };
        if rows.len() != 1
            || rows[0].name != name
            || rows[0].body != selected.body
            || rows[0].requirement != selected.requirement
        {
            continue;
        }
        let updated = update_proxy_profile_entry(&document, 2, &rows[0].raw_line, definition)?;
        let declaration = updated
            .strip_prefix(&header)
            .ok_or("duplicate header changed")?;
        let offset: usize = source.split_inclusive('\n').take(line).map(str::len).sum();
        let prefix = if source[..offset].ends_with('\n') {
            ""
        } else {
            newline
        };
        let mut result = source.to_string();
        result.insert_str(offset, &format!("{prefix}{declaration}"));
        proxy_profile_entries(&result)?;
        return Ok(result);
    }
    Err("proxy source cannot be duplicated without changing its annotations".into())
}

pub(super) fn renamed_declaration_candidates<'a>(
    raw_line: &'a str,
    old_name: &'a str,
    body: &'a str,
    requirement: Option<&'a str>,
    name: &'a str,
) -> impl Iterator<Item = String> + 'a {
    let renamed = raw_line.match_indices(old_name).map(move |(start, _)| {
        let mut copy = raw_line.to_string();
        copy.replace_range(start..start + old_name.len(), name);
        copy
    });
    // A leading requirement has no delimiter before a multiword name. Use the
    // equivalent trailing form for the copy when retaining that form is ambiguous.
    let trailing = raw_line
        .match_indices(body)
        .filter(move |_| {
            raw_line
                .trim_start()
                .to_ascii_lowercase()
                .starts_with("#!requirement")
                && requirement.is_some()
        })
        .map(move |(start, _)| {
            let indent_length = raw_line.len() - raw_line.trim_start().len();
            format!(
                "{}{name} = {} {}{}",
                &raw_line[..indent_length],
                body,
                requirement.unwrap_or_default(),
                &raw_line[start + body.len()..]
            )
        });
    renamed.chain(trailing)
}

/// Remove only the selected declaration, rejecting newly invalid local references.
/// Includes and external resources are never opened by this offline editor.
pub fn delete_proxy_profile_entry(
    source: &str,
    line: usize,
    expected_raw_line: &str,
) -> Result<String, String> {
    let selected = proxy_profile_entries(source)?
        .into_iter()
        .find(|entry| entry.line == line)
        .ok_or("proxy declaration moved or was removed; reopen the editor")?;
    if selected.raw_line != expected_raw_line {
        return Err("proxy declaration changed outside the editor; reopen the editor".into());
    }
    let offset: usize = source
        .split_inclusive('\n')
        .take(line - 1)
        .map(str::len)
        .sum();
    let mut result = source.to_string();
    result.replace_range(offset..offset + selected.raw_line.len(), "");
    proxy_profile_entries(&result)?;
    let options = ParseOptions {
        expand_includes: false,
        ..Default::default()
    };
    let original = parse_str(source, &options).map_err(|error| error.to_string())?;
    let mut candidate = parse_str(&result, &options).map_err(|error| error.to_string())?;
    if !candidate
        .all_policy_names()
        .iter()
        .any(|name| name == &selected.name)
    {
        result = super::ponte_editor::remove_policy_references(&result, &selected.name, None)?.0;
        candidate = parse_str(&result, &options).map_err(|error| error.to_string())?;
        for entry in proxy_profile_entries(&result)? {
            if let Some(definition) = entry.definition
                && definition.parameters.iter().any(|(key, value)| {
                    key.eq_ignore_ascii_case("underlying-proxy") && value == &selected.name
                })
            {
                return Err(
                    "cannot delete proxy: another proxy uses it as underlying-proxy".into(),
                );
            }
        }
    }
    validate_local_edit(&original, &candidate)?;
    Ok(result)
}

/// Minimal editable document using runtime defaults and direct final routing.
pub fn new_profile_source() -> &'static str {
    "[General]\nloglevel = info\n\n[Proxy]\n\n[Proxy Group]\n\n[Rule]\nFINAL,DIRECT\n"
}

/// Make an editable local copy, retaining detached sources and annotations.
pub fn local_profile_copy(source: &str) -> Result<String, String> {
    let managed_lines: std::collections::BTreeSet<_> = super::profile_source_metadata(source)?
        .iter()
        .filter(|meta| meta.key.eq_ignore_ascii_case("MANAGED-CONFIG"))
        .map(|meta| meta.line)
        .collect();
    Ok(source
        .split_inclusive('\n')
        .enumerate()
        .filter(|(index, _)| !managed_lines.contains(&(index + 1)))
        .map(|(_, raw)| raw)
        .collect())
}

/// Validate a complete local source edit without resolving external documents.
pub fn validate_profile_source_edit(original: &str, source: &str) -> Result<(), String> {
    validate_source_edit(original, source, true, false)
}

/// Validate physical Testing declarations; callers must validate the expanded
/// file before publishing, since includes are not available in this view.
pub fn validate_testing_source_edit(original: &str, source: &str) -> Result<(), String> {
    validate_source_edit(original, source, true, true)
}

/// Validate local rule syntax; callers must validate the expanded file's policy graph.
pub fn validate_rule_source_edit(original: &str, source: &str) -> Result<(), String> {
    validate_source_edit(original, source, false, false)?;
    // Apply the editor's serialization checks to changed bodies without
    // evaluating their conditions or rejecting unchanged legacy declarations.
    let previous = super::rule_profile_entries(original)?;
    for entry in super::rule_profile_entries(source)? {
        if !previous.iter().any(|old| old.body == entry.body) {
            let definition = entry.definition.ok_or_else(|| {
                entry
                    .error
                    .unwrap_or_else(|| "invalid rule declaration".into())
            })?;
            super::serialize_rule_definition(&definition)?;
        }
    }
    Ok(())
}

fn validate_source_edit(
    original: &str,
    source: &str,
    check_rule_policies: bool,
    local_testing_sources: bool,
) -> Result<(), String> {
    if super::profile_source_metadata(original)?
        .iter()
        .any(|meta| meta.key.eq_ignore_ascii_case("MANAGED-CONFIG"))
    {
        return Err("managed profiles are read-only; create a local copy first".into());
    }
    let options = ParseOptions {
        expand_includes: false,
        ..Default::default()
    };
    let mut candidate = parse_str(source, &options).map_err(|error| error.to_string())?;
    // A malformed original has no reliable semantic baseline; a repair must
    // pass validation against an empty document rather than retain old errors.
    let mut original = parse_str(original, &options)
        .or_else(|_| parse_str("", &options))
        .map_err(|error| error.to_string())?;
    if local_testing_sources {
        for profile in [&mut original, &mut candidate] {
            for section in profile
                .sections
                .iter_mut()
                .filter(|section| section.name == "Testing")
            {
                section
                    .entries
                    .retain(|entry| !matches!(entry, super::Entry::Include { .. }));
            }
        }
    }
    validate_local_edit_with_policies(&original, &candidate, check_rule_policies)?;
    if super::parse_port_forwarding(&original).is_ok() {
        super::parse_port_forwarding(&candidate).map_err(|error| error.to_string())?;
    }
    Ok(())
}

pub(super) fn validate_local_edit(
    original: &super::Profile,
    candidate: &super::Profile,
) -> Result<(), String> {
    validate_local_edit_with_policies(original, candidate, true)
}

fn validate_local_edit_with_policies(
    original: &super::Profile,
    candidate: &super::Profile,
    check_rule_policies: bool,
) -> Result<(), String> {
    let validation = super::ValidateOptions {
        check_rulesets: false,
        check_rule_policies,
        strict_rule_types: !check_rule_policies,
        strict_rule_schema: !check_rule_policies,
        ..Default::default()
    };
    let previous = super::validate(original, &validation);
    for diagnostic in super::validate(candidate, &validation).diagnostics {
        if diagnostic.severity == super::Severity::Error
            && !previous
                .diagnostics
                .iter()
                .any(|old| old.severity == diagnostic.severity && old.message == diagnostic.message)
        {
            return Err(format!(
                "profile edit would invalidate configuration: {}",
                diagnostic.message
            ));
        }
    }
    Ok(())
}

pub fn parse_proxy_definition(body: &str) -> Result<ProxyDefinition, String> {
    let parsed = parse_proxy_body(body)?;
    Ok(ProxyDefinition {
        protocol: parsed.type_name,
        server: parsed.server,
        port: parsed.port,
        positional: parsed.positional,
        parameters: parsed.ordered_params,
    })
}

/// Render using the parser's quoting rules, without discarding unknown params.
/// This checks structural fidelity; full profile validation remains separate.
pub fn serialize_proxy_definition(definition: &ProxyDefinition) -> Result<String, String> {
    let layout = lookup_proxy_type(&definition.protocol)
        .map_or(ProxyLayout::ServerPort, |schema| schema.layout);
    if definition.protocol.trim().is_empty() {
        return Err("proxy protocol must not be empty".into());
    }
    if definition.port.is_some() && definition.server.is_none() {
        return Err("proxy port requires a server".into());
    }
    if layout != ProxyLayout::ServerPort
        && (definition.server.is_some() || definition.port.is_some())
    {
        return Err("this proxy protocol does not use server/port fields".into());
    }
    let mut tokens = vec![encode_token(&definition.protocol)?];
    if let Some(server) = &definition.server {
        tokens.push(encode_token(server)?);
    }
    if let Some(port) = definition.port {
        tokens.push(port.to_string());
    }
    for positional in &definition.positional {
        tokens.push(encode_token(positional)?);
    }
    for (key, value) in &definition.parameters {
        if key.is_empty() {
            return Err("proxy parameter name must not be empty".into());
        }
        tokens.push(format!("{}={}", encode_token(key)?, encode_token(value)?));
    }
    let body = tokens.join(", ");
    if parse_proxy_definition(&body)? != *definition {
        return Err("proxy fields cannot be represented without changing their meaning".into());
    }
    Ok(body)
}

/// Appends a ` // note` inline comment to a serialized list declaration body.
pub(super) fn with_inline_comment(body: &str, comment: Option<&str>) -> Result<String, String> {
    let Some(comment) = comment.map(str::trim).filter(|comment| !comment.is_empty()) else {
        return Ok(body.to_string());
    };
    if comment.contains(['\r', '\n', '\0']) {
        return Err("comments must be single-line text".into());
    }
    let line = format!("{body} // {comment}");
    let (code, note) = super::strip_inline_comment(&line);
    if code != body || note != Some(&line[body.len() + 1..]) {
        return Err("comment cannot be kept after this declaration".into());
    }
    Ok(line)
}

pub fn encode_token(value: &str) -> Result<String, String> {
    if value.contains(['\r', '\n', '\0']) {
        return Err("proxy fields must be single-line text without NUL bytes".into());
    }
    if value.is_empty()
        || value.trim() != value
        || value.contains([',', '=', '"', '\'', '\\', '#', ';'])
    {
        Ok(format!(
            "\"{}\"",
            value.replace('\\', "\\\\").replace('"', "\\\"")
        ))
    } else {
        Ok(value.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{Entry, ParseOptions, parse_str};

    #[test]
    fn malformed_source_repair_requires_valid_candidate_and_bounded_original() {
        let original = "[Rule\r\nFINAL,DIRECT\r\n";
        assert!(parse_str(original, &ParseOptions::default()).is_err());
        validate_profile_source_edit(original, "[Rule]\r\nFINAL,DIRECT\r\n").unwrap();
        for candidate in [
            original,
            "[Rule]\nFINAL,Missing\n",
            "[Port Forwarding]\nbad\n",
        ] {
            assert!(validate_profile_source_edit(original, candidate).is_err());
        }
        let oversized = "x".repeat(8 * 1024 * 1024 + 1);
        assert!(validate_profile_source_edit(&oversized, "[Rule]\nFINAL,DIRECT\n").is_err());
    }

    #[test]
    fn malformed_managed_source_remains_read_only_and_copy_preserves_bytes() {
        let directive = "#!MANAGED-CONFIG https://config.example.test/profile\r\n";
        let source = format!(
            "[Rule\r\n{directive}# #!MANAGED-CONFIG keep\r\n[Proxy]\r\n#!include missing.dconf\r\n"
        );
        assert!(validate_profile_source_edit(&source, "[Rule]\nFINAL,DIRECT\n").is_err());
        let copy = local_profile_copy(&source).unwrap();
        assert_eq!(copy, source.replace(directive, ""));
        let meta = crate::profile::profile_source_metadata(&source).unwrap();
        assert_eq!(meta.len(), 1);
        assert_eq!(meta[0].line, 2);
        assert!(
            crate::profile::profile_source_metadata(&copy)
                .unwrap()
                .is_empty()
        );
        validate_profile_source_edit(&copy, "[Rule]\nFINAL,DIRECT\n").unwrap();
    }

    #[test]
    fn insertion_preserves_existing_bytes_and_rejects_name_collisions() {
        let definition = parse_proxy_definition("http, proxy.example.test, 8080").unwrap();
        let source =
            "[General]\r\nloglevel = info\r\n[Proxy]\r\nOld = direct\r\n[Rule]\r\nFINAL,Old\r\n";
        let added = add_proxy_profile_entry(source, "New", &definition).unwrap();
        assert_eq!(
            added,
            source.replace("[Rule]", "New = http, proxy.example.test, 8080\r\n[Rule]")
        );
        assert!(add_proxy_profile_entry(&added, "New", &definition).is_err());
        assert!(add_proxy_profile_entry(source, "DIRECT", &definition).is_err());
        assert!(add_proxy_profile_entry(source, "REJECT", &definition).is_err());
        assert!(
            add_proxy_profile_entry(
                "[Proxy Group]\nGroup = select,DIRECT\n",
                "Group",
                &definition
            )
            .is_err()
        );
        // Policy names are case-sensitive, so case variants are new names.
        assert!(add_proxy_profile_entry(&added, "new", &definition).is_ok());
        assert!(add_proxy_profile_entry(source, "direct", &definition).is_ok());
        assert!(
            add_proxy_profile_entry(
                "[Proxy Group]\nGroup = select,DIRECT\n",
                "group",
                &definition
            )
            .is_ok()
        );
        for name in [
            "",
            "bad\nname",
            "bad=name",
            "# comment",
            "Node #!MACOS-ONLY",
        ] {
            assert!(
                add_proxy_profile_entry(source, name, &definition).is_err(),
                "accepted {name:?}"
            );
        }
        let empty = add_proxy_profile_entry("", "Example", &definition).unwrap();
        assert_eq!(empty, "[Proxy]\nExample = http, proxy.example.test, 8080\n");
        let missing =
            add_proxy_profile_entry("[Rule]\nFINAL,DIRECT", "Example", &definition).unwrap();
        assert!(missing.starts_with("[Rule]\nFINAL,DIRECT\n\n[Proxy]\n"));
    }

    #[test]
    fn insertion_stays_above_blank_lines_separating_sections() {
        let definition = parse_proxy_definition("http, proxy.example.test, 8080").unwrap();
        let source = "[Proxy]\r\nOld = direct\r\n\r\n \r\n[Rule]\r\nFINAL,Old\r\n";
        assert_eq!(
            add_proxy_profile_entry(source, "New", &definition).unwrap(),
            "[Proxy]\r\nOld = direct\r\nNew = http, proxy.example.test, 8080\r\n\r\n \r\n[Rule]\r\nFINAL,Old\r\n"
        );
        let last = "[Rule]\nFINAL,DIRECT\n[Proxy]\nOld = direct\n\n";
        assert_eq!(
            add_proxy_profile_entry(last, "New", &definition).unwrap(),
            "[Rule]\nFINAL,DIRECT\n[Proxy]\nOld = direct\nNew = http, proxy.example.test, 8080\n\n"
        );
        let empty_section = "[Proxy]\n\n[Rule]\nFINAL,DIRECT\n";
        assert_eq!(
            add_proxy_profile_entry(empty_section, "New", &definition).unwrap(),
            "[Proxy]\nNew = http, proxy.example.test, 8080\n\n[Rule]\nFINAL,DIRECT\n"
        );
    }

    #[test]
    fn duplication_preserves_annotations_and_checks_for_external_edits() {
        let source = "[Proxy]\r\n#!REQUIREMENT CORE_VERSION>=22 Example = http, proxy.example.test, 8080 # keep\r\n[Rule]\r\nFINAL,Example\r\n";
        let row = proxy_profile_entries(source).unwrap().remove(0);
        let mut definition = row.definition.unwrap();
        definition.port = Some(8888);
        let copy = duplicate_proxy_profile_entry(
            source,
            row.line,
            &row.raw_line,
            "Example Copy",
            &definition,
        )
        .unwrap();
        assert_eq!(copy, source.replace("[Rule]", "Example Copy = http, proxy.example.test, 8888 #!REQUIREMENT CORE_VERSION>=22 # keep\r\n[Rule]"));
        let rows = proxy_profile_entries(&copy).unwrap();
        assert_eq!(rows[1].requirement, rows[0].requirement);
        let compact = duplicate_proxy_profile_entry(
            source,
            row.line,
            &row.raw_line,
            "CompactCopy",
            &definition,
        )
        .unwrap();
        assert!(compact.contains(
            "#!REQUIREMENT CORE_VERSION>=22 CompactCopy = http, proxy.example.test, 8888 # keep\r\n"
        ));
        assert!(
            duplicate_proxy_profile_entry(source, row.line, "changed", "Copy", &definition)
                .is_err()
        );
        assert!(
            duplicate_proxy_profile_entry(source, row.line, &row.raw_line, "Example", &definition)
                .is_err()
        );
        assert!(
            duplicate_proxy_profile_entry(source, row.line, &row.raw_line, "example", &definition)
                .is_ok()
        );
    }

    #[test]
    fn deletion_rejects_new_broken_references_without_rejecting_existing_errors() {
        for reference in [
            "[Proxy Group]\nGroup = select, Example\n",
            "[Rule]\nFINAL,Example\n",
            "[Proxy]\nOther = http, proxy.example.test, 8080, underlying-proxy=Example\n",
        ] {
            let source = format!("[Proxy]\nExample = direct\n{reference}");
            let row = proxy_profile_entries(&source).unwrap().remove(0);
            assert!(
                delete_proxy_profile_entry(&source, row.line, &row.raw_line).is_err(),
                "accepted deletion with reference: {reference}"
            );
        }
        let source = "[Proxy]\nUnused = direct\n[Proxy Group]\nGroup = select, Missing\n";
        let row = proxy_profile_entries(source).unwrap().remove(0);
        assert!(delete_proxy_profile_entry(source, row.line, &row.raw_line).is_ok());
    }

    #[test]
    fn deletion_targets_one_conditional_declaration_and_retains_other_lines() {
        let source = "[Proxy]\n# note\nExample = direct\nExample = reject #!MACOS-ONLY\n[Rule]\nFINAL,Example\n";
        let row = proxy_profile_entries(source).unwrap().remove(1);
        let deleted = delete_proxy_profile_entry(source, row.line, &row.raw_line).unwrap();
        assert_eq!(
            deleted,
            source.replace("Example = reject #!MACOS-ONLY\n", "")
        );
        assert!(delete_proxy_profile_entry(source, row.line, "changed").is_err());
        let eof = "[Proxy]\nExample = direct";
        assert_eq!(
            delete_proxy_profile_entry(eof, 2, "Example = direct").unwrap(),
            "[Proxy]\n"
        );
    }

    #[test]
    fn source_edit_preserves_conditional_duplicates_comments_and_crlf() {
        let source = "# note\r\n[Proxy]\r\n  Example = http, proxy.example.test, 8080 # keep me\r\nExample = http, other.example.test, 8080 #!MACOS-ONLY\r\n#!REQUIREMENT CORE_VERSION>=22 Conditional = direct\r\n[Rule]\r\nFINAL,Example\r\n";
        let entries = proxy_profile_entries(source).unwrap();
        assert_eq!(entries.len(), 3);
        let mut definition = entries[1].definition.clone().unwrap();
        definition.port = Some(8888);
        let updated =
            update_proxy_profile_entry(source, entries[1].line, &entries[1].raw_line, &definition)
                .unwrap();
        assert_eq!(
            updated,
            source.replace("other.example.test, 8080", "other.example.test, 8888")
        );
        let mut conditional = entries[2].definition.clone().unwrap();
        conditional
            .parameters
            .push(("interface".into(), "en0".into()));
        let updated =
            update_proxy_profile_entry(source, entries[2].line, &entries[2].raw_line, &conditional)
                .unwrap();
        assert_eq!(
            updated,
            source.replace(
                "Conditional = direct",
                "Conditional = direct, interface=en0"
            )
        );
    }

    #[test]
    fn source_edit_ignores_includes_and_rejects_conflicts() {
        let source =
            "[Proxy]\n#!include /missing/mock.conf\nExample = direct\n[Rule]\nFINAL,Example\n";
        let entries = proxy_profile_entries(source).unwrap();
        assert_eq!(entries.len(), 1);
        let mut definition = entries[0].definition.clone().unwrap();
        definition
            .parameters
            .push(("interface".into(), "en0".into()));
        assert!(
            update_proxy_profile_entry(source, entries[0].line, "Example = reject\n", &definition)
                .is_err()
        );
        let changed = source.replace("Example = direct", "Example = reject");
        assert!(
            update_proxy_profile_entry(
                &changed,
                entries[0].line,
                &entries[0].raw_line,
                &definition
            )
            .is_err()
        );
    }

    #[test]
    fn source_edit_does_not_replace_a_short_body_inside_the_name() {
        let source = "[Proxy]\ndirect-node = direct # direct note";
        let entry = proxy_profile_entries(source).unwrap().remove(0);
        let mut definition = entry.definition.unwrap();
        definition.protocol = "reject".into();
        assert_eq!(
            update_proxy_profile_entry(source, entry.line, &entry.raw_line, &definition).unwrap(),
            "[Proxy]\ndirect-node = reject # direct note"
        );
    }

    #[test]
    fn edits_preserve_quotes_positionals_and_duplicate_parameters() {
        for source in [
            r#"http, proxy.example.test, 8080, "mock,user", "mock=pass", headers="X-Test: one,two""#,
            r#"external, exec="/opt/mock tool", local-port=8080, args="one,two", args="three=four""#,
            r#"snell, proxy.example.test, 443, psk="mock\\secret\"quoted", version=6"#,
            "wireguard, section-name=Example, test-timeout=5",
            "direct, interface=en0",
        ] {
            let parsed = parse_proxy_definition(source).unwrap();
            let rendered = serialize_proxy_definition(&parsed).unwrap();
            assert_eq!(parse_proxy_definition(&rendered).unwrap(), parsed);
        }
        let mut parsed = parse_proxy_definition(
            "http, old.example.test, 8080, mock-user, mock-pass, custom=keep",
        )
        .unwrap();
        parsed.server = Some("new.example.test".into());
        parsed.port = Some(8888);
        let rendered = serialize_proxy_definition(&parsed).unwrap();
        assert_eq!(
            rendered,
            "http, new.example.test, 8888, mock-user, mock-pass, custom=keep"
        );
    }

    #[test]
    fn quoted_comment_characters_survive_full_profile_parsing() {
        let definition = ProxyDefinition {
            protocol: "http".into(),
            server: Some("proxy.example.test".into()),
            port: Some(8080),
            positional: vec!["".into(), "mock#pass;word".into()],
            parameters: vec![("headers".into(), " X-Test: mock,value ".into())],
        };
        let body = serialize_proxy_definition(&definition).unwrap();
        let profile = parse_str(
            &format!("[Proxy]\nExample = {body}\n"),
            &ParseOptions::default(),
        )
        .unwrap();
        let entry = &profile.sections[0].entries[0];
        let Entry::Named { body, .. } = entry else {
            panic!("expected proxy entry")
        };
        assert_eq!(parse_proxy_definition(body).unwrap(), definition);
    }

    #[test]
    fn rejects_injection_and_ambiguous_layout_without_silently_dropping_fields() {
        let original = parse_proxy_definition("http, proxy.example.test, 8080").unwrap();
        let mut definition = original.clone();
        definition
            .parameters
            .push(("password".into(), "mock\n[Rule]\nFINAL,REJECT".into()));
        assert!(serialize_proxy_definition(&definition).is_err());
        definition = original.clone();
        definition.server = None;
        assert!(serialize_proxy_definition(&definition).is_err());
        definition = original.clone();
        definition.protocol = "wireguard".into();
        assert!(serialize_proxy_definition(&definition).is_err());
        definition = original;
        definition.port = None;
        definition.positional.push("443".into());
        assert!(serialize_proxy_definition(&definition).is_err());
    }
}
