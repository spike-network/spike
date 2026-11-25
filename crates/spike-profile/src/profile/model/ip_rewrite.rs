//! Ordered destination-address actions, independent of proxy routing.

use crate::profile::{Diagnostic, Entry, Profile, Severity};
use ipnet::IpNet;
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpRewriteAction {
    Reflect,
    Reject,
    Drop,
}

impl IpRewriteAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Reflect => "reflect",
            Self::Reject => "reject",
            Self::Drop => "drop",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpRewriteRule {
    pub destination: IpNet,
    pub action: IpRewriteAction,
}

pub fn parse_ip_rewrite_definition(body: &str) -> Result<IpRewriteRule, String> {
    let (destination, action) = body
        .split_once('=')
        .ok_or("IP Rewrite requires an address or CIDR followed by '=' and an action")?;
    let destination = destination.trim();
    let destination = destination
        .parse::<IpNet>()
        .or_else(|_| destination.parse::<IpAddr>().map(IpNet::from))
        .map_err(|_| "IP Rewrite destination must be an IPv4/IPv6 address or CIDR")?;
    let action = match action.trim().to_ascii_lowercase().as_str() {
        "reflect" => IpRewriteAction::Reflect,
        "reject" => IpRewriteAction::Reject,
        "drop" => IpRewriteAction::Drop,
        _ => return Err("IP Rewrite action must be reflect, reject or drop".into()),
    };
    Ok(IpRewriteRule {
        destination,
        action,
    })
}

#[derive(Debug, Clone, Default)]
pub struct IpRewriteRules(Vec<IpRewriteRule>);

impl IpRewriteRules {
    pub fn iter(&self) -> impl Iterator<Item = &IpRewriteRule> {
        self.0.iter()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn from_profile(profile: &Profile) -> Result<Self, String> {
        let rules = profile
            .sections_named("IP Rewrite")
            .flat_map(|section| &section.entries)
            .filter_map(|entry| match entry {
                Entry::List { value, .. } => Some(parse_ip_rewrite_definition(value)),
                _ => None,
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self(rules))
    }

    pub fn action_for(&self, destination: IpAddr) -> Option<IpRewriteAction> {
        self.0
            .iter()
            .find(|rule| rule.destination.contains(&destination))
            .map(|rule| rule.action)
    }
}

pub(in crate::profile) fn validate_ip_rewrite(profile: &Profile) -> Vec<Diagnostic> {
    profile
        .sections_named("IP Rewrite")
        .flat_map(|section| &section.entries)
        .filter_map(|entry| {
            let Entry::List { value, .. } = entry else {
                return None;
            };
            parse_ip_rewrite_definition(value)
                .err()
                .map(|message| Diagnostic {
                    severity: Severity::Error,
                    message,
                    line: Some(entry.line()),
                    file: entry.file().cloned(),
                    section: Some("IP Rewrite".into()),
                })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{ParseOptions, parse_str};

    #[test]
    fn destination_grammar_accepts_both_families_without_accepting_invalid_actions() {
        for value in [
            "192.0.2.1 = reflect",
            "203.0.113.0/24 = reject",
            "2001:db8::/32 = drop",
            "::1 = ReFlEcT",
            "0.0.0.0/0 = drop",
            "::/0 = reject",
        ] {
            parse_ip_rewrite_definition(value).unwrap();
        }
        for value in [
            "192.0.2.1",
            "192.0.2.1/33 = drop",
            "2001:db8::/129 = drop",
            "localhost = reflect",
            "192.0.2.1 = pass",
            "192.0.2.1 =",
            "= drop",
            "192.0.2.1 = reflect = drop",
            "192.0.2.1 = drop, reject",
        ] {
            assert!(parse_ip_rewrite_definition(value).is_err(), "{value}");
        }
    }

    #[test]
    fn first_matching_declaration_wins_across_blocks_without_evaluating_conditions() {
        let profile = parse_str("[ip rewrite]\n192.0.2.1 = reflect #!IOS-ONLY\n192.0.2.0/24 = reject\n[IP Rewrite]\n192.0.2.1 = drop\n2001:db8::/32 = drop #!REQUIREMENT CORE_VERSION>=99999\n", &ParseOptions::default()).unwrap();
        let rules = IpRewriteRules::from_profile(&profile).unwrap();
        assert_eq!(
            rules.action_for("192.0.2.1".parse().unwrap()),
            Some(IpRewriteAction::Reflect)
        );
        assert_eq!(
            rules.action_for("192.0.2.2".parse().unwrap()),
            Some(IpRewriteAction::Reject)
        );
        assert_eq!(
            rules.action_for("2001:db8::1".parse().unwrap()),
            Some(IpRewriteAction::Drop)
        );
        assert_eq!(rules.action_for("203.0.113.1".parse().unwrap()), None);
        assert!(validate_ip_rewrite(&profile).is_empty());
    }

    #[test]
    fn included_rules_keep_order_and_physical_sources_in_validation_and_editor_views() {
        struct Fixture(std::path::PathBuf);
        impl Drop for Fixture {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let fixture = Fixture(
            std::env::temp_dir().join(format!("spike-ip-rewrite-{:032x}", rand::random::<u128>())),
        );
        std::fs::create_dir(&fixture.0).unwrap();
        let root = fixture.0.join("Example.conf");
        let child = fixture.0.join("Extra.dconf");
        std::fs::write(&root, "[IP Rewrite]\n192.0.2.1 = reflect\n#!include Extra.dconf #!IOS-ONLY\n192.0.2.0/24 = drop\n[Rule]\nFINAL,DIRECT\n").unwrap();
        std::fs::write(&child, "[IP Rewrite]\n192.0.2.2 = reject\n").unwrap();
        let profile = crate::profile::parse_file(&root, &ParseOptions::default()).unwrap();
        let rules = IpRewriteRules::from_profile(&profile).unwrap();
        assert_eq!(
            rules.action_for("192.0.2.2".parse().unwrap()),
            Some(IpRewriteAction::Reject)
        );
        assert!(
            crate::profile::validate(&profile, &crate::profile::ValidateOptions::default()).ok()
        );
        let view = crate::profile::profile_section_view_source(&profile, "IP Rewrite", None, None)
            .unwrap();
        assert!(view.contains("192.0.2.2 = reject"));
        let catalog =
            crate::profile::profile_section_source_catalog(&root, "IP Rewrite", None).unwrap();
        assert_eq!(catalog.sources.len(), 2);
        assert!(
            catalog
                .sources
                .iter()
                .any(|source| source.path == child.canonicalize().unwrap()
                    && source.local_declarations == 1)
        );
        std::fs::write(&child, "[IP Rewrite]\n192.0.2.2 = invalid-action\n").unwrap();
        let profile = crate::profile::parse_file(&root, &ParseOptions::default()).unwrap();
        let report =
            crate::profile::validate(&profile, &crate::profile::ValidateOptions::default());
        let error = report
            .diagnostics
            .iter()
            .find(|diagnostic| {
                diagnostic.section.as_deref() == Some("IP Rewrite")
                    && diagnostic.severity == Severity::Error
            })
            .unwrap();
        assert_eq!(error.line, Some(2));
        assert_eq!(error.file.as_deref(), Some(child.as_path()));
        assert!(!report.ok());
    }

    #[test]
    fn invalid_declarations_report_physical_locations_without_echoing_values() {
        let profile = parse_str(
            "[IP Rewrite]\nnot-an-address = reflect\n192.0.2.1 = mock-secret\n",
            &ParseOptions::default(),
        )
        .unwrap();
        let diagnostics = validate_ip_rewrite(&profile);
        assert_eq!(diagnostics.len(), 2);
        assert_eq!(diagnostics[0].line, Some(2));
        assert_eq!(diagnostics[1].line, Some(3));
        assert!(
            diagnostics
                .iter()
                .all(|diagnostic| diagnostic.severity == Severity::Error
                    && diagnostic.file.is_some()
                    && !diagnostic.message.contains("mock-secret"))
        );
        assert!(IpRewriteRules::from_profile(&profile).is_err());
    }
}
