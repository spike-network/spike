use anyhow::{Result, anyhow, ensure};
use serde::Deserialize;
use serde_json::{Value, json};
use spike_core::profile::{
    COMMON_GROUP_PARAMS, COMMON_PROXY_PARAMS, GENERAL_KEYS, GROUP_TYPES, GeneralPlatform,
    GeneralValueChange, GeneralValueKind, GroupDefinition, PROXY_TYPES, ParseOptions,
    ProxyDefinition, ProxyLayout, add_group_profile_entry, add_proxy_profile_entry,
    check_general_value, delete_group_profile_entry, delete_proxy_profile_entry,
    duplicate_group_profile_entry, duplicate_proxy_profile_entry, general_profile_entries,
    group_profile_entries, local_profile_copy, lookup_general_key, new_profile_source,
    parse_group_definition, parse_proxy_definition, parse_str, proxy_parameter_choices,
    proxy_profile_entries, rename_policy_profile_entries, serialize_group_definition,
    serialize_proxy_definition, update_general_profile_values, update_group_profile_entry,
    update_proxy_profile_entry, validate_profile_source_edit,
};

#[derive(Deserialize)]
#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    GeneralEntries {
        source: String,
    },
    UpdateGeneralValues {
        source: String,
        changes: Vec<GeneralValueChange>,
    },
    GeneralSchema {},
    ValidateGeneralValues {
        values: std::collections::BTreeMap<String, String>,
        source: Option<String>,
    },
    NewDocument {},
    LocalDocumentCopy {
        source: String,
    },
    ValidateDocumentEdit {
        original: String,
        source: String,
    },
    DocumentInfo {
        source: String,
    },
    PreviewPolicyRename {
        source: String,
        line: usize,
        expected_raw_line: String,
        name: String,
    },
    RenamePolicy {
        source: String,
        line: usize,
        expected_raw_line: String,
        name: String,
        #[serde(default)]
        allow_external_references: bool,
    },
    AddGroupEntry {
        source: String,
        name: String,
        definition: GroupDefinition,
    },
    DuplicateGroupEntry {
        source: String,
        line: usize,
        expected_raw_line: String,
        name: String,
        definition: GroupDefinition,
    },
    DeleteGroupEntry {
        source: String,
        line: usize,
        expected_raw_line: String,
    },
    GroupSchema {},
    ParseGroup {
        body: String,
    },
    SerializeGroup {
        definition: GroupDefinition,
    },
    GroupEntries {
        source: String,
    },
    UpdateGroupEntry {
        source: String,
        line: usize,
        expected_raw_line: String,
        definition: GroupDefinition,
    },
    ProxySchema {},
    ParseProxy {
        body: String,
    },
    SerializeProxy {
        definition: ProxyDefinition,
    },
    ProxyEntries {
        source: String,
    },
    UpdateProxyEntry {
        source: String,
        line: usize,
        expected_raw_line: String,
        definition: ProxyDefinition,
    },
    AddProxyEntry {
        source: String,
        name: String,
        definition: ProxyDefinition,
    },
    DuplicateProxyEntry {
        source: String,
        line: usize,
        expected_raw_line: String,
        name: String,
        definition: ProxyDefinition,
    },
    DeleteProxyEntry {
        source: String,
        line: usize,
        expected_raw_line: String,
    },
}

pub(super) fn request(source: &str) -> Result<Value> {
    ensure!(
        source.len() <= 1024 * 1024,
        "profile editor request is too large"
    );
    match serde_json::from_str::<Request>(source)? {
        Request::GeneralEntries { source } => {
            let entries = general_profile_entries(&source).map_err(|error| anyhow!(error))?;
            Ok(json!({ "entries": entries }))
        }
        Request::UpdateGeneralValues { source, changes } => {
            let source =
                update_general_profile_values(&source, &changes).map_err(|error| anyhow!(error))?;
            Ok(json!({ "source": source }))
        }
        Request::GeneralSchema {} => {
            use spike_core::runtime::{CapabilityCategory, capability_inventory};
            let inventory = capability_inventory();
            let fields: Vec<_> = GENERAL_KEYS.iter().map(|spec| {
                let (kind, choices) = match spec.kind {
                    GeneralValueKind::Bool => ("bool", vec!["true", "false"]),
                    GeneralValueKind::Integer => ("integer", vec![]),
                    GeneralValueKind::String => ("string", vec![]),
                    GeneralValueKind::Enum(choices) => ("enum", choices.to_vec()),
                };
                let platform = match spec.platform {
                    GeneralPlatform::All => "all", GeneralPlatform::Ios => "ios", GeneralPlatform::Mac => "mac",
                };
                let capability = inventory.iter().find(|item| item.category == CapabilityCategory::GeneralKey && item.name == spec.name);
                json!({ "key": spec.name, "kind": kind, "choices": choices, "platform": platform,
                    "status": capability.map(|item| item.status), "reason": capability.map(|item| item.reason) })
            }).collect();
            Ok(json!({ "fields": fields }))
        }
        Request::ValidateGeneralValues { values, source } => {
            if let Some(source) = source {
                let profile = parse_str(
                    &source,
                    &ParseOptions {
                        expand_includes: false,
                        ..Default::default()
                    },
                )?;
                for key in values.keys() {
                    let entries: Vec<_> = profile.sections.iter().filter(|section| section.name == "General")
                        .flat_map(|section| &section.entries).filter(|entry| matches!(entry,
                            spike_core::profile::Entry::KeyValue { key: existing, .. } if existing.eq_ignore_ascii_case(key))).collect();
                    ensure!(
                        entries.len() <= 1
                            && !entries.iter().any(|entry| matches!(
                                entry,
                                spike_core::profile::Entry::KeyValue {
                                    requirement: Some(_),
                                    ..
                                }
                            )),
                        "General key `{key}` has conditional or repeated declarations; edit these declarations in the text editor"
                    );
                }
            }
            for (key, value) in values {
                let spec = lookup_general_key(&key)
                    .ok_or_else(|| anyhow!("unknown General key `{key}`"))?;
                if !value.is_empty()
                    && let Some(error) = check_general_value(spec, &value)
                {
                    return Err(anyhow!(error));
                }
            }
            Ok(json!({ "valid": true }))
        }
        Request::NewDocument {} => Ok(json!({ "source": new_profile_source() })),
        Request::LocalDocumentCopy { source } => {
            let source = local_profile_copy(&source).map_err(|error| anyhow!(error))?;
            Ok(json!({ "source": source }))
        }
        Request::ValidateDocumentEdit { original, source } => {
            validate_profile_source_edit(&original, &source).map_err(|error| anyhow!(error))?;
            Ok(json!({ "valid": true }))
        }
        Request::DocumentInfo { source } => {
            let profile = parse_str(
                &source,
                &ParseOptions {
                    expand_includes: false,
                    ..Default::default()
                },
            )?;
            let managed = profile
                .meta
                .iter()
                .any(|meta| meta.key.eq_ignore_ascii_case("MANAGED-CONFIG"));
            Ok(json!({ "managed": managed }))
        }
        Request::PreviewPolicyRename {
            source,
            line,
            expected_raw_line,
            name,
        } => {
            let result = rename_policy_profile_entries(&source, line, &expected_raw_line, &name)
                .map_err(|error| anyhow!(error))?;
            Ok(serde_json::to_value(result)?)
        }
        Request::RenamePolicy {
            source,
            line,
            expected_raw_line,
            name,
            allow_external_references,
        } => {
            let result = rename_policy_profile_entries(&source, line, &expected_raw_line, &name)
                .map_err(|error| anyhow!(error))?;
            ensure!(
                !result.external_references || allow_external_references || result.source == source,
                "renaming requires acknowledgement that external documents and scripts are not updated"
            );
            Ok(serde_json::to_value(result)?)
        }
        Request::AddGroupEntry {
            source,
            name,
            definition,
        } => Ok(json!({
            "source": add_group_profile_entry(&source, &name, &definition).map_err(|error| anyhow!(error))?,
        })),
        Request::DuplicateGroupEntry {
            source,
            line,
            expected_raw_line,
            name,
            definition,
        } => Ok(json!({
            "source": duplicate_group_profile_entry(&source, line, &expected_raw_line, &name, &definition).map_err(|error| anyhow!(error))?,
        })),
        Request::DeleteGroupEntry {
            source,
            line,
            expected_raw_line,
        } => Ok(json!({
            "source": delete_group_profile_entry(&source, line, &expected_raw_line).map_err(|error| anyhow!(error))?,
        })),
        Request::GroupSchema {} => Ok(json!({
            "types": GROUP_TYPES.iter().map(|schema| json!({
                "name": schema.name,
                "parameters": schema.params,
                "requires_member": schema.requires_member,
            })).collect::<Vec<_>>(),
            "common_parameters": COMMON_GROUP_PARAMS,
            "parameter_choices": (["include-all-proxies", "hidden", "no-alert", "evaluate-before-use", "persistent"]
                .into_iter().map(|key| (key, ["true", "false"]))
                .collect::<std::collections::BTreeMap<_, _>>()),
        })),
        Request::ParseGroup { body } => Ok(serde_json::to_value(
            parse_group_definition(&body).map_err(|error| anyhow!(error))?,
        )?),
        Request::SerializeGroup { definition } => Ok(json!({
            "body": serialize_group_definition(&definition).map_err(|error| anyhow!(error))?,
        })),
        Request::GroupEntries { source } => {
            let profile = parse_str(
                &source,
                &ParseOptions {
                    expand_includes: false,
                    ..Default::default()
                },
            )?;
            Ok(json!({
                "entries": group_profile_entries(&source).map_err(|error| anyhow!(error))?,
                "policies": profile.all_policy_names(),
            }))
        }
        Request::UpdateGroupEntry {
            source,
            line,
            expected_raw_line,
            definition,
        } => Ok(json!({
            "source": update_group_profile_entry(&source, line, &expected_raw_line, &definition)
                .map_err(|error| anyhow!(error))?,
        })),
        Request::ProxySchema {} => Ok(json!({
            "types": PROXY_TYPES.iter().map(|schema| json!({
                "name": schema.name,
                "layout": match schema.layout {
                    ProxyLayout::ServerPort => "server_port",
                    ProxyLayout::ParamsOnly => "params_only",
                    ProxyLayout::TypeOnly => "type_only",
                },
                "required_parameters": schema.required_params,
                "optional_parameters": schema.optional_params,
                "supports_udp_flag": schema.supports_udp_flag,
            })).collect::<Vec<_>>(),
            "common_parameters": COMMON_PROXY_PARAMS,
            "credential_parameters": ["username", "password"],
            "parameter_choices": PROXY_TYPES.iter()
                .flat_map(|schema| schema.required_params.iter().chain(schema.optional_params.iter()))
                .chain(COMMON_PROXY_PARAMS.iter())
                .filter_map(|key| proxy_parameter_choices(key).map(|choices| (*key, choices)))
                .collect::<std::collections::BTreeMap<_, _>>(),
        })),
        Request::ParseProxy { body } => {
            let definition = parse_proxy_definition(&body).map_err(|error| anyhow!(error))?;
            Ok(serde_json::to_value(definition)?)
        }
        Request::SerializeProxy { definition } => {
            let body = serialize_proxy_definition(&definition).map_err(|error| anyhow!(error))?;
            Ok(json!({ "body": body }))
        }
        Request::ProxyEntries { source } => {
            let entries = proxy_profile_entries(&source).map_err(|error| anyhow!(error))?;
            Ok(json!({ "entries": entries }))
        }
        Request::UpdateProxyEntry {
            source,
            line,
            expected_raw_line,
            definition,
        } => {
            let source = update_proxy_profile_entry(&source, line, &expected_raw_line, &definition)
                .map_err(|error| anyhow!(error))?;
            Ok(json!({ "source": source }))
        }
        Request::AddProxyEntry {
            source,
            name,
            definition,
        } => {
            let source = add_proxy_profile_entry(&source, &name, &definition)
                .map_err(|error| anyhow!(error))?;
            Ok(json!({ "source": source }))
        }
        Request::DuplicateProxyEntry {
            source,
            line,
            expected_raw_line,
            name,
            definition,
        } => {
            let source = duplicate_proxy_profile_entry(
                &source,
                line,
                &expected_raw_line,
                &name,
                &definition,
            )
            .map_err(|error| anyhow!(error))?;
            Ok(json!({ "source": source }))
        }
        Request::DeleteProxyEntry {
            source,
            line,
            expected_raw_line,
        } => {
            let source = delete_proxy_profile_entry(&source, line, &expected_raw_line)
                .map_err(|error| anyhow!(error))?;
            Ok(json!({ "source": source }))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn general_source_requests_preserve_comments_and_guard_changed_values() {
        let source = "[General]\r\nDNS-Server = system # keep\r\n[Rule]\r\nFINAL,DIRECT";
        let entries =
            request(&json!({ "command": "general_entries", "source": source }).to_string())
                .unwrap();
        assert_eq!(entries["entries"][0]["value"], "system");
        assert_eq!(
            entries["entries"][0]["raw_line"],
            "DNS-Server = system # keep\r\n"
        );
        let change =
            json!({ "key": "dns-server", "expected_value": "system", "value": "192.0.2.53" });
        let mut input =
            json!({ "command": "update_general_values", "source": source, "changes": [change] });
        assert_eq!(
            request(&input.to_string()).unwrap()["source"],
            source.replace("system", "192.0.2.53")
        );
        input["changes"][0]["expected_value"] = json!("changed");
        assert!(request(&input.to_string()).is_err());
    }

    #[test]
    fn general_form_validation_preserves_conditional_and_repeated_declarations() {
        for source in [
            "[General]\nipv6 = false #!MACOS-ONLY\n",
            "[General]\n#!REQUIREMENT CORE_VERSION>=22 ipv6 = false\n",
            "[General]\nipv6 = false\nIPV6 = true\n",
        ] {
            assert!(request(&json!({ "command": "validate_general_values", "source": source, "values": {"ipv6":"true"} }).to_string()).is_err());
            assert!(request(&json!({ "command": "validate_general_values", "source": source, "values": {"loglevel":"info"} }).to_string()).is_ok());
        }
    }

    #[test]
    fn general_schema_matches_core_types_and_declared_capabilities() {
        let result = request(r#"{"command":"general_schema"}"#).unwrap();
        let fields = result["fields"].as_array().unwrap();
        assert_eq!(fields.len(), GENERAL_KEYS.len());
        for spec in GENERAL_KEYS {
            let field = fields
                .iter()
                .find(|field| field["key"] == spec.name)
                .unwrap();
            assert!(field["status"].is_string());
            assert!(field["reason"].is_string());
        }
        assert_eq!(
            fields
                .iter()
                .find(|field| field["key"] == "loglevel")
                .unwrap()["choices"],
            json!(["verbose", "info", "notify", "warning"])
        );
        assert_eq!(
            fields
                .iter()
                .find(|field| field["key"] == "debug-cpu-usage")
                .unwrap()["status"],
            "parse-only"
        );
        for values in [
            json!({"ipv6":"invalid"}),
            json!({"test-timeout":"five"}),
            json!({"loglevel":"invalid"}),
            json!({"unknown":"true"}),
        ] {
            assert!(
                request(
                    &json!({ "command": "validate_general_values", "values": values }).to_string()
                )
                .is_err()
            );
        }
        assert!(request(&json!({ "command": "validate_general_values", "values": { "ipv6":"false", "loglevel":"notify", "test-timeout":"5", "dns-server":"" } }).to_string()).is_ok());
    }

    #[test]
    fn document_creation_and_local_copy_preserve_unrelated_source() {
        let created = request(r#"{"command":"new_document"}"#).unwrap();
        let source = created["source"].as_str().unwrap();
        validate_profile_source_edit("", source).unwrap();
        assert!(source.contains("FINAL,DIRECT"));
        let source = "#!name=Example\r\n#!MANAGED-CONFIG https://config.example.test/profile interval=60\r\n#!managed-config https://config.example.test/other\r\n# #!MANAGED-CONFIG keep comment\r\n[Proxy]\r\n#!include detached.dconf\r\n[Proxy Group]\r\nGroup = select,DIRECT #!MACOS-ONLY\r\n[Rule]\r\nFINAL,Group";
        let copy =
            request(&json!({ "command": "local_document_copy", "source": source }).to_string())
                .unwrap();
        let copy = copy["source"].as_str().unwrap();
        let expected = source
            .replace(
                "#!MANAGED-CONFIG https://config.example.test/profile interval=60\r\n",
                "",
            )
            .replace("#!managed-config https://config.example.test/other\r\n", "");
        assert_eq!(copy, expected);
        assert_eq!(
            request(&json!({ "command": "document_info", "source": copy }).to_string()).unwrap()["managed"],
            false
        );
        assert_eq!(local_profile_copy(copy).unwrap(), copy);
    }

    #[test]
    fn document_edit_validation_rejects_new_errors_and_preserves_existing_external_references() {
        let original = "[Proxy Group]\nGroup = select,DIRECT\n[Rule]\nFINAL,Group\n";
        for source in [
            original.replace("FINAL,Group", "FINAL,Missing"),
            original.replace("select,DIRECT", "select,Missing"),
            "[Proxy]\nBroken = http, proxy.example.test\n".into(),
        ] {
            assert!(request(&json!({ "command": "validate_document_edit", "original": original, "source": source }).to_string()).is_err());
        }
        let external = "[Proxy]\n#!include missing.example.test\n[Rule]\nFINAL,External\n";
        let result = request(&json!({ "command": "validate_document_edit", "original": external, "source": format!("{external}# keep\n") }).to_string()).unwrap();
        assert_eq!(result, json!({ "valid": true }));
        let source = original.replace("select,DIRECT", "select,DIRECT,REJECT");
        assert!(request(&json!({ "command": "validate_document_edit", "original": original, "source": source }).to_string()).is_ok());
    }

    #[test]
    fn document_info_identifies_managed_metadata_without_loading_resources() {
        for source in [
            "#!MANAGED-CONFIG https://config.example.test/profile\n[Rule]\nFINAL,DIRECT\n",
            "#!managed-config https://config.example.test/profile\n[Proxy]\n#!include missing.example.test\n",
        ] {
            let result =
                request(&json!({ "command": "document_info", "source": source }).to_string())
                    .unwrap();
            assert_eq!(result, json!({ "managed": true }));
            assert!(!result.to_string().contains("config.example.test"));
        }
        let result = request(&json!({ "command": "document_info", "source": "# note: #!MANAGED-CONFIG\n[Rule]\nFINAL,DIRECT\n" }).to_string()).unwrap();
        assert_eq!(result, json!({ "managed": false }));
    }

    #[test]
    fn policy_rename_preview_and_external_acknowledgement_are_separate() {
        let source = "[Proxy]\nOld = direct\n[Rule]\n#!include missing.example.test\nFINAL,Old\n";
        let mut input = json!({ "command": "preview_policy_rename", "source": source, "line": 2,
            "expected_raw_line": "Old = direct\n", "name": "New" });
        let preview = request(&input.to_string()).unwrap();
        assert_eq!(preview["external_references"], true);
        assert_eq!(preview["declarations_changed"], 1);
        input["command"] = json!("rename_policy");
        assert!(request(&input.to_string()).is_err());
        input["allow_external_references"] = json!(true);
        assert_eq!(request(&input.to_string()).unwrap(), preview);
        input["expected_raw_line"] = json!("changed");
        assert!(request(&input.to_string()).is_err());
    }

    #[test]
    fn group_mutation_requests_add_duplicate_delete_and_reject_references() {
        let definition = request(r#"{"command":"parse_group","body":"select,DIRECT"}"#).unwrap();
        let added = request(
            &json!({ "command": "add_group_entry", "source": "",
            "name": "Example", "definition": definition })
            .to_string(),
        )
        .unwrap();
        let rows =
            request(&json!({ "command": "group_entries", "source": added["source"] }).to_string())
                .unwrap();
        let row = &rows["entries"][0];
        let copied = request(
            &json!({ "command": "duplicate_group_entry", "source": added["source"],
            "line": row["line"], "expected_raw_line": row["raw_line"], "name": "Copy",
            "definition": row["definition"] })
            .to_string(),
        )
        .unwrap();
        let rows =
            request(&json!({ "command": "group_entries", "source": copied["source"] }).to_string())
                .unwrap();
        let copy = &rows["entries"][1];
        let delete = json!({ "command": "delete_group_entry", "source": copied["source"],
            "line": copy["line"], "expected_raw_line": copy["raw_line"] });
        let deleted = request(&delete.to_string()).unwrap();
        assert_eq!(deleted["source"], added["source"]);
        let mut referenced = delete;
        referenced["source"] = json!(format!(
            "{}[Rule]\nFINAL,Copy\n",
            copied["source"].as_str().unwrap()
        ));
        assert!(request(&referenced.to_string()).is_err());
    }

    #[test]
    fn group_requests_expose_schema_and_preserve_source_annotations() {
        let schema = request(r#"{"command":"group_schema"}"#).unwrap();
        assert_eq!(schema["types"].as_array().unwrap().len(), GROUP_TYPES.len());
        let source = "[Proxy Group]\nGroup = select, DIRECT # keep\n";
        let rows =
            request(&json!({ "command": "group_entries", "source": source }).to_string()).unwrap();
        let row = &rows["entries"][0];
        let mut definition = row["definition"].clone();
        definition["members"] = json!(["DIRECT", "REJECT"]);
        let rendered =
            request(&json!({ "command": "serialize_group", "definition": definition }).to_string())
                .unwrap();
        let parsed =
            request(&json!({ "command": "parse_group", "body": rendered["body"] }).to_string())
                .unwrap();
        assert_eq!(parsed, definition);
        let updated = request(
            &json!({ "command": "update_group_entry", "source": source,
            "line": row["line"], "expected_raw_line": row["raw_line"], "definition": definition })
            .to_string(),
        )
        .unwrap();
        assert_eq!(
            updated["source"],
            source.replace("select, DIRECT", "select, DIRECT, REJECT")
        );
    }

    #[test]
    fn exposes_schema_and_round_trips_ordered_parameters_without_runtime() {
        let schema = request(r#"{"command":"proxy_schema"}"#).unwrap();
        let types = schema["types"].as_array().unwrap();
        assert_eq!(types.len(), PROXY_TYPES.len());
        assert!(
            types
                .iter()
                .any(|entry| entry["name"] == "wireguard" && entry["layout"] == "params_only")
        );
        let definition = request(
            &json!({
                "command": "parse_proxy",
                "body": "external, exec=/opt/mock, local-port=8080, args=one, args=two",
            })
            .to_string(),
        )
        .unwrap();
        assert_eq!(definition["parameters"].as_array().unwrap().len(), 4);
        let rendered =
            request(&json!({ "command": "serialize_proxy", "definition": definition }).to_string())
                .unwrap();
        assert_eq!(
            rendered["body"],
            "external, exec=/opt/mock, local-port=8080, args=one, args=two"
        );
    }

    #[test]
    fn rejects_unknown_requests_and_oversized_input() {
        assert!(request(r#"{"command":"proxy_schema","unknown":true}"#).is_err());
        assert!(request(r#"{"command":"run"}"#).is_err());
        assert!(request(&" ".repeat(1024 * 1024 + 1)).is_err());
    }

    #[test]
    fn source_requests_preserve_annotation_and_enforce_the_raw_line_precondition() {
        let source = "[Proxy]\nExample = http, proxy.example.test, 8080 # note\n";
        let rows =
            request(&json!({ "command": "proxy_entries", "source": source }).to_string()).unwrap();
        let entry = &rows["entries"][0];
        let mut definition = entry["definition"].clone();
        definition["port"] = json!(8888);
        let mut update = json!({
            "command": "update_proxy_entry", "source": source,
            "line": entry["line"], "expected_raw_line": entry["raw_line"], "definition": definition,
        });
        let changed = request(&update.to_string()).unwrap();
        assert_eq!(changed["source"], source.replace("8080", "8888"));
        update["expected_raw_line"] = json!("changed");
        assert!(request(&update.to_string()).is_err());
    }

    #[test]
    fn source_mutation_requests_add_duplicate_and_delete() {
        let definition = request(r#"{"command":"parse_proxy","body":"direct"}"#).unwrap();
        let added = request(
            &json!({ "command": "add_proxy_entry", "source": "",
            "name": "Example", "definition": definition })
            .to_string(),
        )
        .unwrap();
        let rows =
            request(&json!({ "command": "proxy_entries", "source": added["source"] }).to_string())
                .unwrap();
        let row = &rows["entries"][0];
        let copied = request(
            &json!({ "command": "duplicate_proxy_entry", "source": added["source"],
            "line": row["line"], "expected_raw_line": row["raw_line"], "name": "Copy",
            "definition": row["definition"] })
            .to_string(),
        )
        .unwrap();
        let rows =
            request(&json!({ "command": "proxy_entries", "source": copied["source"] }).to_string())
                .unwrap();
        let copy = &rows["entries"][1];
        let deleted = request(
            &json!({ "command": "delete_proxy_entry", "source": copied["source"],
            "line": copy["line"], "expected_raw_line": copy["raw_line"] })
            .to_string(),
        )
        .unwrap();
        assert_eq!(deleted["source"], added["source"]);
    }
}
