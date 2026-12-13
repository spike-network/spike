//! Lossless physical-line Host edits. Runtime mapping validation belongs to Core.

use crate::profile::line_ops::KvSectionSpec;
use serde::{Deserialize, Serialize};

const HOST_SPEC: KvSectionSpec = KvSectionSpec {
    label: "Host",
    sections: &["Host"],
    probe_section: "Host",
    find_equals: crate::profile::parse::host_mapping_equals,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostDefinition {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HostProfileEntry {
    pub line: usize,
    pub section_line: usize,
    pub raw_line: String,
    pub requirement: Option<String>,
    pub definition: HostDefinition,
}

pub fn host_profile_entries(source: &str) -> Result<Vec<HostProfileEntry>, String> {
    Ok(HOST_SPEC
        .entries(source)?
        .into_iter()
        .map(|entry| HostProfileEntry {
            line: entry.line,
            section_line: entry.section_line,
            raw_line: entry.raw_line,
            requirement: entry.requirement,
            definition: HostDefinition {
                name: entry.name,
                value: entry.value,
            },
        })
        .collect())
}

pub fn serialize_host_definition(definition: &HostDefinition) -> Result<String, String> {
    HOST_SPEC.serialize(&definition.name, &definition.value)
}

pub fn update_host_profile_entry(
    source: &str,
    line: usize,
    raw: &str,
    definition: &HostDefinition,
) -> Result<String, String> {
    HOST_SPEC.update(source, line, raw, &definition.name, &definition.value)
}

pub fn add_host_profile_entry(
    source: &str,
    definition: &HostDefinition,
    before: Option<(usize, &str)>,
) -> Result<String, String> {
    HOST_SPEC.add(
        source,
        &definition.name,
        &definition.value,
        "Host",
        before,
        None,
    )
}

pub fn delete_host_profile_entry(source: &str, line: usize, raw: &str) -> Result<String, String> {
    HOST_SPEC.delete(source, line, raw)
}

pub fn move_host_profile_entry(
    source: &str,
    line: usize,
    raw: &str,
    direction: i32,
) -> Result<String, String> {
    HOST_SPEC.move_entry(source, line, raw, direction)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resource_url_queries_preserve_assignment_and_lossless_updates() {
        for (kind, space) in [
            ("RULE-SET", ""),
            ("DOMAIN-SET", ""),
            ("RULE-SET", " "),
            ("DOMAIN-SET", " "),
        ] {
            let name = format!(
                "{kind}:{space}https://resource.example.test/list?token=mock-secret&format=plain"
            );
            let source = format!("[Host]\r\n  {name}\t= server:system #!MACOS-ONLY # retained\r\n");
            let entry = host_profile_entries(&source).unwrap().remove(0);
            assert_eq!(entry.definition.name, name);
            assert_eq!(entry.definition.value, "server:system");
            let updated = HostDefinition {
                name: name.clone(),
                value: "192.0.2.1".into(),
            };
            assert_eq!(
                serialize_host_definition(&updated).unwrap(),
                format!("{name} = 192.0.2.1")
            );
            assert_eq!(
                update_host_profile_entry(&source, entry.line, &entry.raw_line, &updated).unwrap(),
                source.replace("server:system", "192.0.2.1")
            );
            let renamed = HostDefinition {
                name: name.replace("format=plain", "format=text"),
                value: entry.definition.value.clone(),
            };
            assert_eq!(
                update_host_profile_entry(&source, entry.line, &entry.raw_line, &renamed).unwrap(),
                source.replace("format=plain", "format=text")
            );
        }
    }

    #[test]
    fn source_edits_preserve_duplicate_names_conditions_comments_and_crlf() {
        let source = "# keep\r\n[Host]\r\n  example.test\t= 192.0.2.1  #!MACOS-ONLY # note\r\n# stationary\r\nexample.test = server:system //!REQUIREMENT VERSION >= 5\r\n[Rule]\r\nFINAL,DIRECT";
        let entries = host_profile_entries(source).unwrap();
        let definition = HostDefinition {
            name: "*.example.test".into(),
            value: "192.0.2.2, 2001:db8::1".into(),
        };
        let updated =
            update_host_profile_entry(source, entries[0].line, &entries[0].raw_line, &definition)
                .unwrap();
        assert_eq!(
            updated,
            source
                .replacen("example.test", "*.example.test", 1)
                .replacen("192.0.2.1", "192.0.2.2, 2001:db8::1", 1)
        );
        assert!(
            update_host_profile_entry(&updated, entries[0].line, &entries[0].raw_line, &definition)
                .is_err()
        );
        let moved =
            move_host_profile_entry(source, entries[0].line, &entries[0].raw_line, 1).unwrap();
        assert!(moved.contains(
            "server:system //!REQUIREMENT VERSION >= 5\r\n# stationary\r\n  example.test"
        ));
        assert!(
            delete_host_profile_entry(source, entries[0].line, &entries[0].raw_line)
                .unwrap()
                .contains("# stationary\r\nexample.test = server:system")
        );
        assert!(
            add_host_profile_entry(
                source,
                &definition,
                Some((entries[0].line, &entries[0].raw_line))
            )
            .unwrap()
            .contains("[Host]\r\n*.example.test = 192.0.2.2, 2001:db8::1\r\n  example.test")
        );
        let leading = "[Host]\n#!REQUIREMENT VERSION >= 5 example.test = 192.0.2.1\n";
        let entry = &host_profile_entries(leading).unwrap()[0];
        assert!(
            update_host_profile_entry(leading, entry.line, &entry.raw_line, &definition)
                .unwrap()
                .contains("VERSION >= 5 *.example.test = 192.0.2.2")
        );
    }

    #[test]
    fn serialization_injection_managed_and_move_boundaries_are_guarded() {
        for definition in [
            HostDefinition {
                name: "example.test\n[Rule]".into(),
                value: "192.0.2.1".into(),
            },
            HostDefinition {
                name: "example.test".into(),
                value: "192.0.2.1 # note".into(),
            },
        ] {
            assert!(serialize_host_definition(&definition).is_err());
        }
        let definition = HostDefinition {
            name: "example.test".into(),
            value: "server:system".into(),
        };
        assert!(
            add_host_profile_entry(
                "#!MANAGED-CONFIG https://config.example.test/profile\n[Host]\n",
                &definition,
                None
            )
            .is_err()
        );
        let source =
            "[Host]\nfirst.example.test = 192.0.2.1\n[Host]\nlast.example.test = 192.0.2.2";
        let entries = host_profile_entries(source).unwrap();
        assert!(move_host_profile_entry(source, entries[0].line, &entries[0].raw_line, 1).is_err());
        assert!(
            add_host_profile_entry("", &definition, None)
                .unwrap()
                .contains("[Host]\nexample.test = server:system\n")
        );
    }
}
