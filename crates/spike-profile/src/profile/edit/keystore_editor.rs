//! Local Keystore declarations. Key material must never be logged.

use crate::profile::{Entry, ParseOptions, Profile, parse_proxy_body, parse_str};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeystoreKind {
    P12,
    OpensshPrivateKey,
    WireguardPrivateKey,
}

/// Decode a WireGuard key written as standard Base64 or 64 hexadecimal digits.
pub fn decode_wireguard_key(value: &str) -> Option<[u8; 32]> {
    use base64::Engine;
    let value = value.trim().trim_matches('"');
    if value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        let mut key = [0; 32];
        for (byte, pair) in key.iter_mut().zip(value.as_bytes().chunks(2)) {
            *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
        }
        return Some(key);
    }
    base64::engine::general_purpose::STANDARD
        .decode(value)
        .ok()?
        .try_into()
        .ok()
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeystoreDefinition {
    pub parameters: Vec<(String, String)>,
}

#[derive(PartialEq, Eq)]
pub struct ResolvedKeystoreDefinition {
    pub kind: KeystoreKind,
    pub base64: String,
    pub password: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeystoreReferenceChange {
    pub item_name: String,
    pub owner_name: String,
    pub section: String,
    pub parameter: String,
    pub file: Option<std::path::PathBuf>,
    pub line: usize,
    pub requirement: Option<String>,
}

/// Report candidate consumers whose effective material differs from the saved
/// namespace. This neither evaluates conditions nor exposes private material.
/// Node consumers use the last matching item; MITM uses the first matching item.
pub fn keystore_reference_changes(
    original: &Profile,
    candidate: &Profile,
) -> Result<Vec<KeystoreReferenceChange>, String> {
    let index = |profile: &Profile| {
        let mut nodes = BTreeMap::new();
        let mut mitm = BTreeMap::new();
        for section in profile.sections_named("Keystore") {
            for entry in &section.entries {
                if let Entry::Named { name, body, .. } = entry {
                    let key = name.to_ascii_lowercase();
                    nodes.insert(key.clone(), resolve_keystore_definition(body).ok());
                    mitm.entry(key).or_insert_with(|| {
                        resolve_mitm_keystore_material(profile, name).ok().map(
                            |(base64, password)| ResolvedKeystoreDefinition {
                                kind: KeystoreKind::P12,
                                base64,
                                password: Some(password),
                            },
                        )
                    });
                }
            }
        }
        (nodes, mitm)
    };
    let original_material = index(original);
    let candidate_material = index(candidate);
    let mut changes = Vec::new();
    for section in &candidate.sections {
        for entry in &section.entries {
            let mut inspect = |owner: &str, parameter: &str, item: &str, mitm: bool| {
                let (original, candidate) = if mitm {
                    (&original_material.1, &candidate_material.1)
                } else {
                    (&original_material.0, &candidate_material.0)
                };
                let key = item.trim().to_ascii_lowercase();
                if original.get(&key).and_then(Option::as_ref)
                    != candidate.get(&key).and_then(Option::as_ref)
                {
                    changes.push(KeystoreReferenceChange {
                        item_name: item.trim().into(),
                        owner_name: owner.into(),
                        section: section.name.clone(),
                        parameter: parameter.into(),
                        file: entry.file().cloned(),
                        line: entry.line(),
                        requirement: entry.requirement().map(str::to_owned),
                    });
                }
            };
            match entry {
                Entry::Named { name, body, .. } if section.name == "Proxy" => {
                    let proxy = parse_proxy_body(body)
                        .map_err(|_| "Keystore references cannot be completely inspected")?;
                    for parameter in ["client-cert", "private-key"] {
                        if parameter == "private-key"
                            && !proxy.type_name.eq_ignore_ascii_case("ssh")
                        {
                            continue;
                        }
                        if let Some((_, value)) = proxy
                            .params
                            .iter()
                            .find(|(key, _)| key.eq_ignore_ascii_case(parameter))
                        {
                            inspect(name, parameter, value, false);
                        }
                    }
                }
                Entry::KeyValue { key, value, .. }
                    if section.name == "WireGuard"
                        && key.eq_ignore_ascii_case("private-key-keystore-name") =>
                {
                    inspect(
                        section.arg.as_deref().unwrap_or_default(),
                        "private-key-keystore-name",
                        value,
                        false,
                    );
                }
                Entry::KeyValue { key, value, .. }
                    if section.name == "MITM" && key.eq_ignore_ascii_case("ca-keystore-name") =>
                {
                    inspect("MITM", "ca-keystore-name", value, true);
                }
                Entry::KeyValue { key, value, .. }
                    if section.name == "MITM"
                        && key.eq_ignore_ascii_case("server-certificates") =>
                {
                    let entries = crate::profile::parse_mitm_server_certificates(value)
                        .map_err(|_| "Keystore references cannot be completely inspected")?;
                    for entry in entries {
                        inspect("MITM", "server-certificates", &entry.item, true);
                    }
                }
                _ => {}
            }
        }
    }
    Ok(changes)
}

#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct KeystoreProfileEntry {
    pub line: usize,
    pub section_line: usize,
    pub name: String,
    pub body: String,
    pub raw_line: String,
    pub requirement: Option<String>,
    pub definition: Option<KeystoreDefinition>,
    pub kind: Option<KeystoreKind>,
    pub error: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum KeystoreProfileMutation {
    Update {
        line: usize,
        expected_raw_line: String,
        definition: KeystoreDefinition,
    },
    Add {
        name: String,
        definition: KeystoreDefinition,
    },
    Duplicate {
        line: usize,
        expected_raw_line: String,
        name: String,
        definition: KeystoreDefinition,
    },
    Delete {
        line: usize,
        expected_raw_line: String,
    },
}

pub fn resolve_keystore_definition(body: &str) -> Result<ResolvedKeystoreDefinition, String> {
    let parsed = parse_proxy_body(&format!("direct,{body}"))
        .map_err(|_| "invalid Keystore parameter syntax")?;
    if !parsed.positional.is_empty() {
        return Err("Keystore contains a value without a parameter name".into());
    }
    let parameter = |key: &str| {
        parsed
            .params
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(key))
            .map(|(_, value)| value.clone())
    };
    let password = parameter("password");
    let kind = match parameter("type").as_deref().map(str::trim) {
        Some(value) if value.eq_ignore_ascii_case("p12") => KeystoreKind::P12,
        Some(value) if value.eq_ignore_ascii_case("openssh-private-key") => {
            KeystoreKind::OpensshPrivateKey
        }
        Some(value) if value.eq_ignore_ascii_case("wireguard-private-key") => {
            KeystoreKind::WireguardPrivateKey
        }
        Some(_) => return Err("Keystore has unsupported type".into()),
        None if password.is_some() => KeystoreKind::P12,
        None => KeystoreKind::OpensshPrivateKey,
    };
    let base64 = parameter("base64")
        .filter(|value| !value.trim().is_empty())
        .ok_or("Keystore is missing base64")?;
    if kind == KeystoreKind::WireguardPrivateKey {
        // The key itself is the item material, so a password has no use.
        if password.is_some() {
            return Err("Keystore WireGuard private key does not use password".into());
        }
        if decode_wireguard_key(&base64).is_none_or(|key| key == [0; 32]) {
            return Err("Keystore base64 must be a WireGuard private key".into());
        }
    }
    Ok(ResolvedKeystoreDefinition {
        kind,
        base64,
        password,
    })
}

pub fn parse_keystore_definition(body: &str) -> Result<KeystoreDefinition, String> {
    resolve_keystore_definition(body)?;
    let parsed = parse_proxy_body(&format!("direct,{body}"))
        .map_err(|_| "invalid Keystore parameter syntax")?;
    Ok(KeystoreDefinition {
        parameters: parsed.ordered_params,
    })
}

pub fn serialize_keystore_definition(definition: &KeystoreDefinition) -> Result<String, String> {
    let proxy = crate::profile::ProxyDefinition {
        protocol: "direct".into(),
        server: None,
        port: None,
        positional: Vec::new(),
        parameters: definition.parameters.clone(),
    };
    let serialized = crate::profile::serialize_proxy_definition(&proxy)
        .map_err(|_| "Keystore parameters cannot be represented without changing their meaning")?;
    let body = serialized
        .strip_prefix("direct, ")
        .ok_or("Keystore is missing parameters")?;
    let parsed = parse_keystore_definition(body)?;
    if parsed != *definition {
        return Err("Keystore parameters changed during serialization".into());
    }
    Ok(body.into())
}

pub fn keystore_form_values(
    definition: &KeystoreDefinition,
) -> Result<BTreeMap<String, String>, String> {
    let proxy = crate::profile::ProxyDefinition {
        protocol: "direct".into(),
        server: None,
        port: None,
        positional: Vec::new(),
        parameters: definition.parameters.clone(),
    };
    let body = crate::profile::serialize_proxy_definition(&proxy)
        .map_err(|_| "invalid Keystore fields")?;
    let parsed = parse_proxy_body(&body).map_err(|_| "invalid Keystore fields")?;
    Ok(["type", "base64", "password"]
        .into_iter()
        .filter_map(|key| {
            parsed
                .params
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case(key))
                .map(|(_, value)| (key.to_string(), value.clone()))
        })
        .collect())
}

pub fn update_keystore_form_values(
    definition: &KeystoreDefinition,
    changes: &BTreeMap<String, Option<String>>,
) -> Result<KeystoreDefinition, String> {
    let mut result = definition.clone();
    for (key, value) in changes {
        if !matches!(key.as_str(), "type" | "base64" | "password") {
            return Err("unknown Keystore field".into());
        }
        if let Some(value) = value {
            let spelling = result
                .parameters
                .iter()
                .filter(|(name, _)| name.eq_ignore_ascii_case(key))
                .map(|(name, _)| name.clone())
                .min()
                .unwrap_or_else(|| key.clone());
            if let Some((_, current)) = result
                .parameters
                .iter_mut()
                .rev()
                .find(|(name, _)| *name == spelling)
            {
                *current = value.clone();
            } else {
                result.parameters.push((spelling, value.clone()));
            }
        } else {
            result
                .parameters
                .retain(|(name, _)| !name.eq_ignore_ascii_case(key));
        }
    }
    serialize_keystore_definition(&result)?;
    Ok(result)
}

pub fn keystore_profile_entries(source: &str) -> Result<Vec<KeystoreProfileEntry>, String> {
    let profile = parse_str(
        source,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )
    .map_err(|_| "unable to parse Keystore source")?;
    let lines: Vec<_> = source.split_inclusive('\n').collect();
    let mut entries = Vec::new();
    for section in profile.sections_named("Keystore") {
        for entry in &section.entries {
            if let Entry::Named {
                name,
                body,
                line,
                requirement,
                ..
            } = entry
            {
                let definition = parse_keystore_definition(body);
                let kind = resolve_keystore_definition(body).ok().map(|item| item.kind);
                entries.push(KeystoreProfileEntry {
                    line: *line,
                    section_line: section.line,
                    name: name.clone(),
                    body: body.clone(),
                    raw_line: lines
                        .get(line - 1)
                        .ok_or("Keystore source line is missing")?
                        .to_string(),
                    requirement: requirement.clone(),
                    kind,
                    error: definition.as_ref().err().cloned(),
                    definition: definition.ok(),
                });
            }
        }
    }
    Ok(entries)
}

fn declaration(name: &str, definition: &KeystoreDefinition) -> Result<String, String> {
    let body = serialize_keystore_definition(definition)?;
    let result = format!("{name} = {body}");
    let entries = keystore_profile_entries(&format!("[Keystore]\n{result}\n"))?;
    if name.trim().is_empty()
        || name.contains(['\r', '\n', '\0'])
        || entries.len() != 1
        || entries[0].name != name
        || entries[0].definition.as_ref() != Some(definition)
        || entries[0].requirement.is_some()
    {
        return Err(
            "Keystore fields cannot introduce comments, conditions or other declarations".into(),
        );
    }
    Ok(result)
}

pub(in crate::profile) fn validate_keystore_name(
    profile: &Profile,
    name: &str,
    except: &str,
) -> Result<(), String> {
    let definition = KeystoreDefinition {
        parameters: vec![("base64".into(), "bW9jaw==".into())],
    };
    declaration(name, &definition)?;
    if profile
        .sections_named("Keystore")
        .flat_map(|section| &section.entries)
        .any(|entry| {
            matches!(entry, Entry::Named { name: existing, .. }
            if existing.eq_ignore_ascii_case(name) && !existing.eq_ignore_ascii_case(except))
        })
    {
        return Err("Keystore name already exists".into());
    }
    Ok(())
}

pub fn edit_keystore_profile_entry(
    source: &str,
    mutation: &KeystoreProfileMutation,
) -> Result<String, String> {
    crate::profile::validate_profile_source_edit(source, source)?;
    let entries = keystore_profile_entries(source)?;
    let selected = |line, raw: &str| {
        entries
            .iter()
            .find(|entry| entry.line == line && entry.raw_line == raw)
            .ok_or_else(|| "Keystore changed outside the editor; reopen the editor".to_string())
    };
    let newline = if source.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let offset = |line| {
        source
            .split_inclusive('\n')
            .take(line - 1)
            .map(str::len)
            .sum::<usize>()
    };
    let mut result = source.to_string();
    match mutation {
        KeystoreProfileMutation::Update {
            line,
            expected_raw_line,
            definition,
        } => {
            let entry = selected(*line, expected_raw_line)?;
            if entry.definition.as_ref() == Some(definition) {
                return Ok(result);
            }
            declaration(&entry.name, definition)?;
            let body = serialize_keystore_definition(definition)?;
            let mut replacement = None;
            for (start, _) in expected_raw_line.match_indices(&entry.body) {
                let mut candidate = source.to_string();
                let start = offset(*line) + start;
                candidate.replace_range(start..start + entry.body.len(), &body);
                if let Ok(updated) = keystore_profile_entries(&candidate)
                    && updated.len() == entries.len()
                    && updated.iter().zip(&entries).all(|(new, old)| {
                        if old.line == *line {
                            new.name == old.name
                                && new.line == old.line
                                && new.section_line == old.section_line
                                && new.requirement == old.requirement
                                && new.definition.as_ref() == Some(definition)
                        } else {
                            new == old
                        }
                    })
                {
                    replacement = Some(candidate);
                    break;
                }
            }
            result = replacement
                .ok_or("Keystore edit would change annotations or other declarations")?;
        }
        KeystoreProfileMutation::Add { name, definition }
        | KeystoreProfileMutation::Duplicate {
            name, definition, ..
        } => {
            if entries
                .iter()
                .any(|entry| entry.name.eq_ignore_ascii_case(name))
            {
                return Err("Keystore name already exists".into());
            }
            let body = declaration(name, definition)?;
            if let KeystoreProfileMutation::Duplicate {
                line,
                expected_raw_line,
                ..
            } = mutation
            {
                let entry = selected(*line, expected_raw_line)?;
                // Copy annotations as parsed directives, preserving the exact suffix bytes.
                let code = crate::profile::strip_inline_comment(
                    entry.raw_line.trim_end_matches(['\r', '\n']),
                )
                .0
                .trim();
                let (code, _) = crate::profile::comment::split_requirement(code);
                let declaration_start = entry
                    .raw_line
                    .find(&code)
                    .ok_or("Keystore declaration is missing")?;
                let equals = code
                    .find('=')
                    .ok_or("Keystore declaration is missing '='")?;
                let name_start = declaration_start
                    + code[..equals]
                        .find(&entry.name)
                        .ok_or("Keystore name is missing")?;
                let body_start = declaration_start
                    + equals
                    + 1
                    + code[equals + 1..]
                        .find(&entry.body)
                        .ok_or("Keystore body is missing")?;
                let mut raw = entry.raw_line.trim_end_matches(['\r', '\n']).to_string();
                raw.replace_range(
                    body_start..body_start + entry.body.len(),
                    &serialize_keystore_definition(definition)?,
                );
                raw.replace_range(name_start..name_start + entry.name.len(), name);
                result.insert_str(offset(*line), &format!("{raw}{newline}"));
            } else {
                result = crate::profile::base::insert_profile_declaration(
                    source,
                    "Keystore",
                    &format!("{body}{newline}"),
                )?;
            }
        }
        KeystoreProfileMutation::Delete {
            line,
            expected_raw_line,
        } => {
            let entry = selected(*line, expected_raw_line)?;
            let start = offset(*line);
            result.replace_range(start..start + entry.raw_line.len(), "");
        }
    }
    if result.len() > crate::profile::parse::MAX_PROFILE_DOCUMENT_BYTES {
        return Err("edited profile exceeds the document size limit".into());
    }
    keystore_profile_entries(&result)?;
    Ok(result)
}

/// Check references without importing private keys, reading files, or evaluating conditions.
pub fn keystore_reference_errors(profile: &Profile) -> Vec<String> {
    let mut items = BTreeMap::<String, (String, KeystoreKind)>::new();
    let mut errors = Vec::new();
    for section in profile.sections_named("Keystore") {
        for entry in &section.entries {
            if let Entry::Named { name, body, .. } = entry {
                match resolve_keystore_definition(body) {
                    Ok(item) => {
                        let key = name.to_ascii_lowercase();
                        if let Some((previous, _)) = items.get(&key)
                            && previous != name
                        {
                            errors.push(format!(
                                "Keystore item name collision: `{name}` conflicts with `{previous}`"
                            ));
                        }
                        items.insert(key, (name.clone(), item.kind));
                    }
                    Err(_) => errors.push(format!("invalid Keystore declaration `{name}`")),
                }
            }
        }
    }
    let mut reference = |name: &str, kind: KeystoreKind, owner: &str| {
        if items
            .get(&name.trim().to_ascii_lowercase())
            .map(|(_, actual)| *actual)
            != Some(kind)
        {
            errors.push(format!(
                "{owner} references an undefined or incompatible Keystore item"
            ));
        }
    };
    for section in profile.sections_named("Proxy") {
        for entry in &section.entries {
            if let Entry::Named { name, body, .. } = entry
                && let Ok(proxy) = parse_proxy_body(body)
            {
                let parameter = |key: &str| {
                    proxy
                        .params
                        .iter()
                        .find(|(name, _)| name.eq_ignore_ascii_case(key))
                        .map(|(_, value)| value)
                };
                if let Some(item) = parameter("client-cert") {
                    reference(
                        item,
                        KeystoreKind::P12,
                        &format!("proxy `{name}` client-cert"),
                    );
                }
                if proxy.type_name.eq_ignore_ascii_case("ssh")
                    && let Some(item) = parameter("private-key")
                {
                    reference(
                        item,
                        KeystoreKind::OpensshPrivateKey,
                        &format!("proxy `{name}` private-key"),
                    );
                }
            }
        }
    }
    for section in profile.sections_named("WireGuard") {
        for entry in &section.entries {
            if let Entry::KeyValue { key, value, .. } = entry
                && key.eq_ignore_ascii_case("private-key-keystore-name")
            {
                reference(
                    value,
                    KeystoreKind::WireguardPrivateKey,
                    &format!(
                        "WireGuard `{}` private-key-keystore-name",
                        section.arg.as_deref().unwrap_or_default()
                    ),
                );
            }
        }
    }
    let settings = crate::profile::MitmProfileSettings::from_profile(profile);
    if let Some(item) = settings
        .as_ref()
        .and_then(|settings| settings.ca_keystore_name.as_ref())
        && resolve_mitm_keystore_material(profile, item.trim()).is_err()
    {
        errors.push(
            "MITM ca-keystore-name references an undefined or incompatible Keystore item".into(),
        );
    }
    if let Some(value) = settings.and_then(|settings| settings.server_certificates) {
        match crate::profile::parse_mitm_server_certificates(&value) {
            Ok(entries) => {
                for entry in entries {
                    if resolve_mitm_keystore_material(profile, &entry.item).is_err() {
                        errors.push(format!(
                            "MITM server-certificates for `{}` references an undefined or incompatible Keystore item",
                            entry.hostname
                        ));
                    }
                }
            }
            Err(error) => errors.push(error),
        }
    }
    errors
}

/// MITM uses the first matching item and requires a nonempty archive password.
pub fn resolve_mitm_keystore_material(
    profile: &Profile,
    name: &str,
) -> Result<(String, String), String> {
    if name.is_empty() {
        return Err("[MITM] ca-keystore-name must not be empty".into());
    }
    for section in profile.sections_named("Keystore") {
        for entry in &section.entries {
            if let Entry::Named {
                name: item_name,
                body,
                ..
            } = entry
                && item_name.eq_ignore_ascii_case(name)
            {
                let parsed = parse_proxy_body(&format!("direct,{body}"))
                    .map_err(|_| "invalid CA Keystore parameter syntax")?;
                let value = |wanted: &str| {
                    parsed
                        .params
                        .iter()
                        .find(|(key, _)| key.eq_ignore_ascii_case(wanted))
                        .map(|(_, value)| value.clone())
                };
                if value("type").is_some_and(|kind| !kind.eq_ignore_ascii_case("p12")) {
                    return Err("[MITM] ca-keystore-name must reference a p12 item".into());
                }
                let encoded = value("base64")
                    .filter(|value| !value.trim().is_empty())
                    .ok_or("CA keystore item is missing base64")?;
                let password = value("password")
                    .filter(|value| !value.is_empty())
                    .ok_or("CA keystore item is missing password")?;
                return Ok((encoded, password));
            }
        }
    }
    Err("[MITM] ca-keystore-name references unknown item".into())
}

/// Collect validated `[Keystore]` definitions keyed by ASCII-lowercased name,
/// keeping the last declaration for identical names and rejecting case-only
/// collisions.
pub fn collect_keystore_definitions(
    profile: &Profile,
) -> Result<std::collections::HashMap<String, (String, ResolvedKeystoreDefinition)>, String> {
    let mut items: std::collections::HashMap<String, (String, ResolvedKeystoreDefinition)> =
        std::collections::HashMap::new();
    for section in profile.sections_named("Keystore") {
        for entry in &section.entries {
            let Entry::Named { name, body, .. } = entry else {
                continue;
            };
            let parsed = resolve_keystore_definition(body)
                .map_err(|error| format!("keystore item `{name}`: {error}"))?;
            let folded = name.to_ascii_lowercase();
            if let Some((existing, _)) = items.get(&folded)
                && existing != name
            {
                return Err(format!(
                    "keystore item name collision: `{name}` conflicts with `{existing}`"
                ));
            }
            items.insert(folded, (name.clone(), parsed));
        }
    }
    Ok(items)
}

/// Resolve a WireGuard section's `private-key-keystore-name` from the same
/// profile's `[Keystore]` items, with the runtime's last-declaration lookup.
pub fn resolve_wireguard_keystore_private_key(
    profile: &Profile,
    name: &str,
) -> Result<[u8; 32], String> {
    let items = collect_keystore_definitions(profile)?;
    let name = name.trim();
    if name.is_empty() {
        return Err("private-key-keystore-name must name a [Keystore] item".into());
    }
    // The name is not echoed: a key pasted into the wrong field would be.
    let (_, item) = items
        .get(&name.to_ascii_lowercase())
        .ok_or_else(|| "private-key-keystore-name references no [Keystore] item".to_string())?;
    if item.kind != KeystoreKind::WireguardPrivateKey {
        return Err(
            "private-key-keystore-name must reference a wireguard-private-key keystore item".into(),
        );
    }
    crate::profile::decode_wireguard_key(&item.base64).ok_or_else(|| {
        "private-key-keystore-name references an invalid WireGuard private key".into()
    })
}

/// Whether the profile's `[Keystore]` items are all valid, as the runtime reads them.
pub fn keystore_definitions_valid(profile: &Profile) -> bool {
    collect_keystore_definitions(profile).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reference_changes_follow_node_last_and_mitm_first_material() {
        let source = "[Keystore]\nCA = type=p12,base64=Zmlyc3Q=,password=mock-pass\nCA = type=p12,base64=bGFzdA==,password=mock-pass\n[Proxy]\nTLS = https,tls.example.test,443,client-cert=ca //!REQUIREMENT mock-condition\nUnused = http,http.example.test,80,private-key=CA\n[MITM]\nca-keystore-name = CA\n";
        let original = parse_str(source, &ParseOptions::default()).unwrap();
        let first = parse_str(
            &source.replace("Zmlyc3Q=", "Y2hhbmdlZA=="),
            &ParseOptions::default(),
        )
        .unwrap();
        let changes = keystore_reference_changes(&original, &first).unwrap();
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].section, "MITM");
        let last = parse_str(
            &source.replace("bGFzdA==", "Y2hhbmdlZA=="),
            &ParseOptions::default(),
        )
        .unwrap();
        let changes = keystore_reference_changes(&original, &last).unwrap();
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].owner_name, "TLS");
        assert_eq!(changes[0].parameter, "client-cert");
        assert_eq!(
            changes[0].requirement.as_deref(),
            Some("#!REQUIREMENT mock-condition")
        );
        let annotation = parse_str(
            &source.replace("password=mock-pass", "password=mock-pass,unused=mock-value"),
            &ParseOptions::default(),
        )
        .unwrap();
        assert!(
            keystore_reference_changes(&original, &annotation)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn reference_changes_include_ssh_and_do_not_expose_material() {
        let source = "[Keystore]\nKey = type=openssh-private-key,base64=bW9jaw==\n[Proxy]\nShell = ssh,ssh.example.test,22,username=mock-user,private-key=key\nUnused = http,http.example.test,80,private-key=Key\n";
        let original = parse_str(source, &ParseOptions::default()).unwrap();
        let candidate = parse_str(
            &source.replace("bW9jaw==", "bW9jay1uZXc="),
            &ParseOptions::default(),
        )
        .unwrap();
        let changes = keystore_reference_changes(&original, &candidate).unwrap();
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].owner_name, "Shell");
        assert_eq!(changes[0].parameter, "private-key");
        assert!(
            keystore_reference_changes(&original, &original)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn shares_runtime_inference_and_preserves_ordered_parameters() {
        for (body, expected) in [
            ("base64=bW9jaw==", KeystoreKind::OpensshPrivateKey),
            ("base64=bW9jaw==, password=", KeystoreKind::P12),
            (
                "type=P12, base64=first, base64=bW9jaw==, password=mock-secret, future=keep",
                KeystoreKind::P12,
            ),
            (
                "TYPE=openssh-private-key, BASE64=bW9jaw==, PASSWORD=mock-secret",
                KeystoreKind::OpensshPrivateKey,
            ),
        ] {
            let definition = parse_keystore_definition(body).unwrap();
            let serialized = serialize_keystore_definition(&definition).unwrap();
            assert!(parse_keystore_definition(&serialized).unwrap() == definition);
            assert!(resolve_keystore_definition(&serialized).unwrap().kind == expected);
        }
        let material = resolve_keystore_definition("base64=first, base64=last").unwrap();
        assert_eq!(material.base64, "last");
        for body in [
            "",
            "password=mock-secret",
            "type=unsupported,base64=mock-secret",
            "mock-secret",
        ] {
            let error = parse_keystore_definition(body).err().unwrap();
            assert!(!error.contains("mock-secret"));
        }
    }

    #[test]
    fn form_edits_match_runtime_case_precedence_and_retain_unknown_parameters() {
        let definition = parse_keystore_definition(
            "BASE64=winner,base64=other,password=first,password=last,future=keep",
        )
        .unwrap();
        assert_eq!(
            keystore_form_values(&definition).unwrap()["base64"],
            "winner"
        );
        let updated = update_keystore_form_values(
            &definition,
            &BTreeMap::from([("base64".into(), Some("new".into()))]),
        )
        .unwrap();
        assert_eq!(keystore_form_values(&updated).unwrap()["base64"], "new");
        assert!(
            updated
                .parameters
                .contains(&("base64".into(), "other".into()))
        );
        assert!(
            updated
                .parameters
                .contains(&("future".into(), "keep".into()))
        );
        let removed =
            update_keystore_form_values(&updated, &BTreeMap::from([("password".into(), None)]))
                .unwrap();
        assert!(
            !keystore_form_values(&removed)
                .unwrap()
                .contains_key("password")
        );
        assert!(
            resolve_keystore_definition(&serialize_keystore_definition(&removed).unwrap())
                .unwrap()
                .kind
                == KeystoreKind::OpensshPrivateKey
        );
    }

    #[test]
    fn mutations_preserve_annotations_and_reject_stale_or_injected_fields() {
        let source = "# keep\r\n[Keystore]\r\n  Mock = base64=bW9jaw==,password=old #!MACOS-ONLY # note\r\n#!include Extra.dconf\r\n[Rule]\r\nFINAL,DIRECT";
        let entry = keystore_profile_entries(source).unwrap().remove(0);
        let definition = parse_keystore_definition("base64=bW9jaw==,password=new").unwrap();
        let updated = edit_keystore_profile_entry(
            source,
            &KeystoreProfileMutation::Update {
                line: entry.line,
                expected_raw_line: entry.raw_line.clone(),
                definition: definition.clone(),
            },
        )
        .unwrap();
        assert!(updated.contains("  Mock = "));
        assert!(updated.contains("password=new #!MACOS-ONLY # note\r\n"));
        assert!(
            keystore_profile_entries(&updated).unwrap()[0]
                .definition
                .as_ref()
                == Some(&definition)
        );
        assert!(updated.ends_with("FINAL,DIRECT"));
        let duplicate = edit_keystore_profile_entry(
            source,
            &KeystoreProfileMutation::Duplicate {
                line: entry.line,
                expected_raw_line: entry.raw_line.clone(),
                name: "Copy".into(),
                definition: definition.clone(),
            },
        )
        .unwrap();
        assert!(duplicate.contains("  Copy = "));
        assert_eq!(duplicate.matches("#!MACOS-ONLY # note\r\n").count(), 2);
        assert!(
            keystore_profile_entries(&duplicate).unwrap()[0]
                .definition
                .as_ref()
                == Some(&definition)
        );
        let deleted = edit_keystore_profile_entry(
            source,
            &KeystoreProfileMutation::Delete {
                line: entry.line,
                expected_raw_line: entry.raw_line.clone(),
            },
        )
        .unwrap();
        assert_eq!(deleted, source.replace(&entry.raw_line, ""));
        assert!(
            edit_keystore_profile_entry(
                source,
                &KeystoreProfileMutation::Delete {
                    line: entry.line,
                    expected_raw_line: "stale".into()
                }
            )
            .is_err()
        );
        for name in [
            "mock",
            "",
            "Other # comment",
            "Other\n[Rule]",
            "Other #!MACOS-ONLY",
        ] {
            assert!(
                edit_keystore_profile_entry(
                    source,
                    &KeystoreProfileMutation::Add {
                        name: name.into(),
                        definition: definition.clone()
                    }
                )
                .is_err()
            );
        }
        let mut injected = definition.clone();
        injected
            .parameters
            .push(("password".into(), "mock\n[Rule]".into()));
        assert!(serialize_keystore_definition(&injected).is_err());
        let managed = format!("#!MANAGED-CONFIG https://example.test/profile\n{source}");
        assert!(
            edit_keystore_profile_entry(
                &managed,
                &KeystoreProfileMutation::Add {
                    name: "New".into(),
                    definition
                }
            )
            .is_err()
        );
    }

    #[test]
    fn referenced_material_must_exist_and_match_its_role() {
        let source = "[Keystore]\nMockCA = type=p12,base64=bW9jaw==,password=mock-secret\nMockKey = type=openssh-private-key,base64=bW9jaw==\n[MITM]\nca-keystore-name = mockca\n[Proxy]\nTLS = https,example.test,443,client-cert=MOCKCA\nSSH = ssh,example.test,22,username=mock-user,private-key=mockkey\n";
        let errors = |source: &str| {
            keystore_reference_errors(&parse_str(source, &ParseOptions::default()).unwrap())
        };
        assert!(errors(source).is_empty());
        assert_eq!(
            errors(&source.replace("client-cert=MOCKCA", "client-cert=MockKey")).len(),
            1
        );
        assert_eq!(
            errors(&source.replace("password=mock-secret", "password=")).len(),
            1
        );
        let duplicate =
            format!("{source}[Keystore]\nMockCA = type=openssh-private-key,base64=other\n");
        assert_eq!(errors(&duplicate).len(), 1);
        assert_eq!(
            resolve_mitm_keystore_material(
                &parse_str(&duplicate, &ParseOptions::default()).unwrap(),
                "mockca"
            )
            .unwrap()
            .0,
            "bW9jaw=="
        );
        assert_eq!(
            errors(&source.replace(
                "MockCA = type=p12,base64=bW9jaw==,password=mock-secret\n",
                ""
            ))
            .len(),
            2
        );
        assert_eq!(
            errors(&source.replace(
                "MockCA =",
                "MockCA = type=p12,base64=bW9jaw==,password=mock-secret\nmockca ="
            ))
            .len(),
            1
        );
    }

    #[test]
    fn wireguard_private_key_items_hold_the_key_and_back_section_references() {
        use base64::Engine;
        let key = base64::engine::general_purpose::STANDARD.encode([1; 32]);
        for body in [
            format!("type=wireguard-private-key,base64={key}"),
            format!("TYPE=WireGuard-Private-Key, BASE64={}", "01".repeat(32)),
        ] {
            let resolved = resolve_keystore_definition(&body).unwrap();
            assert!(resolved.kind == KeystoreKind::WireguardPrivateKey);
            assert_eq!(decode_wireguard_key(&resolved.base64), Some([1; 32]));
        }
        let zero = base64::engine::general_purpose::STANDARD.encode([0; 32]);
        for (body, expected) in [
            (
                format!("type=wireguard-private-key,base64={key},password=mock-secret"),
                "does not use password",
            ),
            (
                "type=wireguard-private-key,base64=bW9jaw==".into(),
                "must be a WireGuard private key",
            ),
            (
                format!("type=wireguard-private-key,base64={zero}"),
                "must be a WireGuard private key",
            ),
            ("type=wireguard-private-key".into(), "missing base64"),
        ] {
            let error = resolve_keystore_definition(&body).err().unwrap();
            assert!(error.contains(expected), "{error}");
            assert!(!error.contains("mock-secret"));
        }

        let source = format!(
            "[Keystore]\nTunnelKey = type=wireguard-private-key,base64={key}\nMockKey = type=openssh-private-key,base64=bW9jaw==\n[WireGuard mock-tunnel]\nprivate-key-keystore-name = tunnelkey\n"
        );
        let profile = |source: &str| parse_str(source, &ParseOptions::default()).unwrap();
        let errors = |source: &str| keystore_reference_errors(&profile(source));
        assert!(errors(&source).is_empty());
        for broken in [
            source.replace("= tunnelkey", "= MockKey"),
            source.replace("= tunnelkey", "= MissingKey"),
            source.replace("= tunnelkey", "= "),
        ] {
            let errors = errors(&broken);
            assert_eq!(errors.len(), 1, "{errors:?}");
            assert!(errors[0].contains("mock-tunnel"), "{errors:?}");
        }

        let changed = source.replace(&key, &"02".repeat(32));
        let changes = keystore_reference_changes(&profile(&source), &profile(&changed)).unwrap();
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].section, "WireGuard");
        assert_eq!(changes[0].owner_name, "mock-tunnel");
        assert_eq!(changes[0].parameter, "private-key-keystore-name");
        assert_eq!(changes[0].item_name, "tunnelkey");
        assert!(
            keystore_reference_changes(&profile(&source), &profile(&source))
                .unwrap()
                .is_empty()
        );
    }
}
