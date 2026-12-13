//! Lossless physical-line Script edits. Declaration validation belongs to Core.

use crate::profile::line_ops::KvSectionSpec;
use serde::{Deserialize, Serialize};

const SCRIPT_SPEC: KvSectionSpec = KvSectionSpec {
    label: "Script",
    sections: &["Script", "Scripting"],
    probe_section: "Script",
    find_equals: |declaration| declaration.find('='),
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScriptSourceDefinition {
    pub name: String,
    pub body: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScriptProfileEntry {
    pub line: usize,
    pub section_line: usize,
    pub section: String,
    pub raw_line: String,
    pub requirement: Option<String>,
    pub definition: ScriptSourceDefinition,
}

pub fn script_profile_entries(source: &str) -> Result<Vec<ScriptProfileEntry>, String> {
    Ok(SCRIPT_SPEC
        .entries(source)?
        .into_iter()
        .map(|entry| ScriptProfileEntry {
            line: entry.line,
            section_line: entry.section_line,
            section: entry.section,
            raw_line: entry.raw_line,
            requirement: entry.requirement,
            definition: ScriptSourceDefinition {
                name: entry.name,
                body: entry.value,
            },
        })
        .collect())
}

pub fn serialize_script_source_definition(
    definition: &ScriptSourceDefinition,
) -> Result<String, String> {
    SCRIPT_SPEC.serialize(&definition.name, &definition.body)
}

pub fn update_script_profile_entry(
    source: &str,
    line: usize,
    raw: &str,
    definition: &ScriptSourceDefinition,
) -> Result<String, String> {
    SCRIPT_SPEC.update(source, line, raw, &definition.name, &definition.body)
}

pub fn add_script_profile_entry(
    source: &str,
    definition: &ScriptSourceDefinition,
    section: &str,
    before: Option<(usize, &str)>,
) -> Result<String, String> {
    if !matches!(section, "Script" | "Scripting") {
        return Err("unknown script section".into());
    }
    SCRIPT_SPEC.add(
        source,
        &definition.name,
        &definition.body,
        section,
        before,
        Some("script insertion anchor belongs to another section"),
    )
}

pub fn delete_script_profile_entry(source: &str, line: usize, raw: &str) -> Result<String, String> {
    SCRIPT_SPEC.delete(source, line, raw)
}

pub fn move_script_profile_entry(
    source: &str,
    line: usize,
    raw: &str,
    direction: i32,
) -> Result<String, String> {
    SCRIPT_SPEC.move_entry(source, line, raw, direction)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn physical_script_edits_preserve_alias_sections_conditions_and_annotations() {
        let source = "# keep\r\n[Script]\r\n  Resolver\t= type=dns,script-path=resolver.js  #!MACOS-ONLY # note\r\n# stationary\r\nResolver = type=rule,script-path=rule.js //!REQUIREMENT VERSION >= 5\r\n[Scripting]\r\nLegacy = http-request ^https://example.test script-path=request.js\r\n[Rule]\r\nFINAL,DIRECT";
        let entries = script_profile_entries(source).unwrap();
        assert_eq!(entries[2].section, "Scripting");
        let definition = ScriptSourceDefinition {
            name: "Resolver".into(),
            body: "type=dns,script-path=updated.js".into(),
        };
        let updated =
            update_script_profile_entry(source, entries[0].line, &entries[0].raw_line, &definition)
                .unwrap();
        assert_eq!(
            updated,
            source.replace("script-path=resolver.js", "script-path=updated.js")
        );
        assert!(
            update_script_profile_entry(
                &updated,
                entries[0].line,
                &entries[0].raw_line,
                &definition
            )
            .is_err()
        );
        let moved =
            move_script_profile_entry(source, entries[0].line, &entries[0].raw_line, 1).unwrap();
        assert!(moved.contains("VERSION >= 5\r\n# stationary\r\n  Resolver"));
        assert!(
            move_script_profile_entry(source, entries[1].line, &entries[1].raw_line, 1).is_err()
        );
        assert!(
            add_script_profile_entry(
                source,
                &definition,
                "Scripting",
                Some((entries[0].line, &entries[0].raw_line))
            )
            .is_err()
        );
        assert!(
            add_script_profile_entry("", &definition, "Scripting", None)
                .unwrap()
                .starts_with("[Scripting]")
        );
        assert!(
            delete_script_profile_entry(source, entries[0].line, &entries[0].raw_line)
                .unwrap()
                .contains("# stationary\r\nResolver = type=rule")
        );
        let bad = ScriptSourceDefinition {
            name: "Example".into(),
            body: "type=dns,script-path=x.js # annotation".into(),
        };
        assert!(serialize_script_source_definition(&bad).is_err());
        assert!(
            add_script_profile_entry(
                "#!MANAGED-CONFIG https://config.example.test/profile\n[Script]\n",
                &definition,
                "Script",
                None
            )
            .is_err()
        );
    }
}
