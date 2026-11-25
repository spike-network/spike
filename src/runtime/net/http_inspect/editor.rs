//! Offline editor validation reuses the HTTP engine's parsers without fetching data.

use crate::profile::{ParseOptions, RewriteProfileEntry, RewriteProfileMutation, parse_str};
use anyhow::{Context, Result, anyhow};
use serde::Serialize;
use std::path::Path;

#[derive(Debug, Serialize)]
pub struct RewriteEditorEntry {
    #[serde(flatten)]
    pub entry: RewriteProfileEntry,
    pub error: Option<String>,
}

pub fn validate_rewrite_editor_body(section: &str, body: &str) -> Result<()> {
    let source = format!("[{section}]\n{body}\n");
    let entries =
        crate::profile::rewrite_profile_entries(&source, section).map_err(|e| anyhow!(e))?;
    anyhow::ensure!(
        entries.len() == 1 && entries[0].body == body && entries[0].requirement.is_none(),
        "rewrite body cannot introduce comments, conditions or other declarations"
    );
    let profile = parse_str(
        &source,
        &ParseOptions {
            expand_includes: false,
            ..Default::default()
        },
    )?;
    match section {
        "URL Rewrite" | "Header Rewrite" => {
            super::rewrite::RewriteRules::from_profile(&profile)?;
        }
        "Body Rewrite" => {
            super::body::BodyRewriteRules::from_profile(&profile)?;
        }
        "Map Local" => {
            super::map_local::MapLocalRules::from_profile(&profile, Path::new("."))?;
        }
        "Port Forwarding" => {
            crate::profile::parse_port_forwarding_definition(body)?;
        }
        "IP Rewrite" => {
            crate::profile::parse_ip_rewrite_definition(body).map_err(anyhow::Error::msg)?;
        }
        _ => anyhow::bail!("unsupported rewrite editor section"),
    }
    Ok(())
}

pub fn rewrite_editor_entries(source: &str, section: &str) -> Result<Vec<RewriteEditorEntry>> {
    with_errors(
        section,
        crate::profile::rewrite_profile_entries(source, section),
    )
}

/// Active entries plus `#`-commented declarations (`disabled: true`) that the
/// engine grammar accepts; other comment lines are not listed.
pub fn rewrite_editor_entries_with_disabled(
    source: &str,
    section: &str,
) -> Result<Vec<RewriteEditorEntry>> {
    let mut entries = with_errors(
        section,
        crate::profile::rewrite_profile_entries_with_disabled(source, section),
    )?;
    entries.retain(|entry| !entry.entry.disabled || entry.error.is_none());
    Ok(entries)
}

fn with_errors(
    section: &str,
    entries: Result<Vec<RewriteProfileEntry>, String>,
) -> Result<Vec<RewriteEditorEntry>> {
    Ok(entries
        .map_err(|e| anyhow!(e))?
        .into_iter()
        .map(|entry| {
            let error = validate_rewrite_editor_body(section, &entry.body)
                .err()
                .map(|e| format!("{e:#}"));
            RewriteEditorEntry { entry, error }
        })
        .collect())
}

pub fn edit_rewrite_editor_entry(
    source: &str,
    section: &str,
    mutation: &RewriteProfileMutation,
) -> Result<String> {
    match mutation {
        RewriteProfileMutation::Update { body, .. } | RewriteProfileMutation::Add { body, .. } => {
            validate_rewrite_editor_body(section, body)?;
        }
        RewriteProfileMutation::Duplicate {
            line,
            expected_raw_line,
            body,
            ..
        } => {
            let entries =
                crate::profile::rewrite_profile_entries(source, section).map_err(|e| anyhow!(e))?;
            let entry = entries
                .iter()
                .find(|entry| entry.line == *line && entry.raw_line == *expected_raw_line)
                .ok_or_else(|| anyhow!("rewrite changed outside the editor; reopen the editor"))?;
            validate_rewrite_editor_body(section, body.as_deref().unwrap_or(&entry.body))?;
        }
        RewriteProfileMutation::SetEnabled {
            line,
            expected_raw_line,
            enabled: true,
        } => {
            // Restoring a declaration must pass the same engine grammar as adding it.
            if let Some(entry) =
                crate::profile::rewrite_profile_entries_with_disabled(source, section)
                    .map_err(|e| anyhow!(e))?
                    .into_iter()
                    .find(|entry| {
                        entry.disabled
                            && entry.line == *line
                            && entry.raw_line == *expected_raw_line
                    })
            {
                validate_rewrite_editor_body(section, &entry.body)
                    .context("disabled rewrite cannot be restored")?;
            }
        }
        _ => {}
    }
    crate::profile::edit_rewrite_profile_entry(source, section, mutation).map_err(|e| anyhow!(e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uses_runtime_grammar_without_fetching_files_or_running_jq() {
        for (section, body) in [
            ("IP Rewrite", "192.0.2.1 = reflect"),
            ("IP Rewrite", "2001:db8::/32 = drop"),
            (
                "URL Rewrite",
                "^https://example.test/old https://example.test/new 307",
            ),
            (
                "Header Rewrite",
                "http-response ^https://example.test header-replace-regex Server old new",
            ),
            (
                "Body Rewrite",
                "http-response ^https://example.test old new next last",
            ),
            (
                "Body Rewrite",
                "http-response-jq ^https://example.test '.value = 1'",
            ),
            (
                "Map Local",
                "^https://example.test data-type=file data=not-present.json",
            ),
            (
                "Map Local",
                "^https://example.test data-type=file data=https://example.test/mock.json",
            ),
            (
                "Map Local",
                "^https://example.test data-type=text data=\"\" status-code=503",
            ),
            (
                "Port Forwarding",
                "127.0.0.1:12345 example.test:443 policy=Mock",
            ),
        ] {
            validate_rewrite_editor_body(section, body).unwrap();
        }
        for (section, body) in [
            ("IP Rewrite", "192.0.2.1/33 = reflect"),
            ("IP Rewrite", "192.0.2.1 = pass"),
            ("URL Rewrite", "[ _ reject"),
            ("URL Rewrite", "^https://example.test"),
            (
                "Header Rewrite",
                "^https://example.test unknown-action Server",
            ),
            (
                "Body Rewrite",
                "http-response ^https://example.test missing",
            ),
            (
                "Map Local",
                "^https://example.test data-type=base64 data=invalid",
            ),
            (
                "Map Local",
                "^https://example.test data-type=tiny-gif status-code=100",
            ),
            ("Port Forwarding", "127.0.0.1:0 example.test:443"),
        ] {
            assert!(
                validate_rewrite_editor_body(section, body).is_err(),
                "{section}: {body}"
            );
        }
        let entries = rewrite_editor_entries("[URL Rewrite]\n[ _ reject\n", "URL Rewrite").unwrap();
        assert!(entries[0].error.is_some());
    }
}
