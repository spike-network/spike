use super::Request;
use anyhow::{Result, anyhow, ensure};
use serde_json::{Value, json};
use spike_core::profile::{
    GENERAL_KEYS, GeneralPlatform, GeneralValueKind, ParseOptions, check_general_value,
    general_profile_entries, local_profile_copy, lookup_general_key, new_profile_source, parse_str,
    update_general_profile_entry_values, update_general_profile_values,
    validate_profile_source_edit,
};

pub(super) enum SectionDispatch {
    Done(Value),
    Continue(Box<Request>),
}

pub(super) fn dispatch(request: Request) -> Result<SectionDispatch> {
    let result: Result<Value> = match request {
        Request::DomainSetSchema {} => {
            let types: Vec<_> = ["DOMAIN", "DOMAIN-SUFFIX", "IP-CIDR", "IP-CIDR6"].into_iter().map(|name| json!({"name":name,"requires_value":true,"logical":false,"modifiers":[]})).collect();
            Ok(json!({"types": types, "flags": []}))
        }
        Request::SerializeDomainSet { definition } => Ok(
            json!({"body": spike_core::profile::serialize_domain_set_definition(&definition).map_err(|error| anyhow!(error))?}),
        ),
        Request::DomainSetEntries { source } => Ok(
            json!({"entries": spike_core::profile::domain_set_entries(&source).map_err(|error| anyhow!(error))?}),
        ),
        Request::EditDomainSetEntry { source, mutation } => Ok(
            json!({"source": spike_core::profile::edit_domain_set_entry(&source, mutation).map_err(|error| anyhow!(error))?}),
        ),
        Request::ReadDomainSetResource { request } => Ok(serde_json::to_value(
            crate::read_domain_set_resource(request)?,
        )?),
        Request::PlanDomainSetResourceEdit { request } => Ok(serde_json::to_value(
            crate::plan_domain_set_resource_edit(request)?,
        )?),
        Request::RulesetResourceEntries { source } => Ok(
            json!({"entries": spike_core::profile::ruleset_resource_entries(&source).map_err(|error| anyhow!(error))?}),
        ),
        Request::EditRulesetResourceEntry { source, mutation } => Ok(
            json!({"source": spike_core::profile::edit_ruleset_resource_entry(&source, mutation).map_err(|error| anyhow!(error))?}),
        ),
        Request::RulesetResourceDisabledEntries { source } => Ok(
            json!({"entries": spike_core::profile::ruleset_resource_disabled_entries(&source).map_err(|error| anyhow!(error))?}),
        ),
        Request::SetRulesetResourceEntryEnabled {
            source,
            line,
            expected_raw_line,
            enabled,
        } => Ok(
            json!({"source": spike_core::profile::set_ruleset_resource_entry_enabled(&source, line, &expected_raw_line, enabled).map_err(|error| anyhow!(error))?}),
        ),
        Request::ReadRuleResource { request } => {
            Ok(serde_json::to_value(crate::read_rule_resource(request)?)?)
        }
        Request::PlanRuleResourceEdit { request } => Ok(serde_json::to_value(
            crate::plan_rule_resource_edit(request)?,
        )?),
        Request::ReadNestedRuleResource { request } => Ok(serde_json::to_value(
            crate::read_nested_rule_resource(request)?,
        )?),
        Request::PlanNestedRuleResourceEdit { request } => Ok(serde_json::to_value(
            crate::plan_nested_rule_resource_edit(request)?,
        )?),
        Request::ReadRuleResourceSources { request } => Ok(serde_json::to_value(
            crate::read_rule_resource_sources(request)?,
        )?),
        Request::PlanRuleResourceSourceEdit { request } => Ok(serde_json::to_value(
            crate::plan_rule_resource_source_edit(request)?,
        )?),
        Request::ImportKeystoreFile {
            path,
            kind,
            password,
        } => Ok(serde_json::to_value(
            spike_core::runtime::import_keystore_file(&path, &kind, password)?,
        )?),
        Request::KeystoreFormValues { definition } => Ok(serde_json::to_value(
            spike_core::profile::keystore_form_values(&definition)
                .map_err(|error| anyhow!(error))?,
        )?),
        Request::UpdateKeystoreFields {
            definition,
            changes,
        } => Ok(serde_json::to_value(
            spike_core::profile::update_keystore_form_values(&definition, &changes)
                .map_err(|error| anyhow!(error))?,
        )?),
        Request::KeystoreEntries { source } => Ok(
            json!({"entries": spike_core::profile::keystore_profile_entries(&source).map_err(|error| anyhow!(error))?}),
        ),
        Request::ParseKeystoreDefinition { body } => Ok(serde_json::to_value(
            spike_core::profile::parse_keystore_definition(&body)
                .map_err(|error| anyhow!(error))?,
        )?),
        Request::SerializeKeystoreDefinition { definition } => Ok(
            json!({"body": spike_core::profile::serialize_keystore_definition(&definition).map_err(|error| anyhow!(error))?}),
        ),
        Request::EditKeystoreEntry { source, mutation } => Ok(
            json!({"source": spike_core::profile::edit_keystore_profile_entry(&source, &mutation).map_err(|error| anyhow!(error))?}),
        ),
        Request::RewriteFormSchema { section } => {
            Ok(json!({"fields": spike_core::runtime::rewrite_form_schema(&section)?}))
        }
        Request::NewRewriteForm { section } => Ok(serde_json::to_value(
            spike_core::runtime::new_rewrite_form_definition(&section)?,
        )?),
        Request::ParseRewriteForm { section, body } => Ok(serde_json::to_value(
            spike_core::runtime::parse_rewrite_form_definition(&section, &body)?,
        )?),
        Request::SerializeRewriteForm {
            section,
            definition,
        } => Ok(
            json!({"body": spike_core::runtime::serialize_rewrite_form_definition(&section, &definition)?}),
        ),
        Request::RewriteSourceConfiguration { source } => {
            let profile = parse_str(
                &source,
                &ParseOptions {
                    expand_includes: false,
                    ..Default::default()
                },
            )?;
            Ok(
                json!({"enabled": spike_core::runtime::GeneralSettings::from_profile(&profile).http_rewrite_enabled}),
            )
        }
        Request::RewriteEntries {
            source,
            section,
            include_disabled,
        } => Ok(json!({"entries": if include_disabled {
            spike_core::runtime::rewrite_editor_entries_with_disabled(&source, &section)?
        } else {
            spike_core::runtime::rewrite_editor_entries(&source, &section)?
        }})),
        Request::ValidateRewriteBody { section, body } => {
            spike_core::runtime::validate_rewrite_editor_body(&section, &body)?;
            Ok(json!({"valid":true}))
        }
        Request::EditRewriteEntry {
            source,
            section,
            mutation,
        } => Ok(
            json!({"source": spike_core::runtime::edit_rewrite_editor_entry(&source, &section, &mutation)?}),
        ),
        Request::ScriptEditorEnvironment {
            mock_type,
            declaration,
        } => Ok(
            json!({"mock_json":serde_json::to_string_pretty(&spike_core::runtime::script_editor_mock_environment(&mock_type, declaration.as_deref())?)?}),
        ),
        Request::ReadScriptSource {
            path,
            source_path,
            line,
            expected_raw_line,
        } => Ok(serde_json::to_value(
            spike_core::runtime::read_script_source(&path, &source_path, line, &expected_raw_line)?,
        )?),
        Request::PlanScriptSourceEdit {
            path,
            source_path,
            line,
            expected_raw_line,
            expected_sha256,
            expected_script_path,
            content,
        } => Ok(serde_json::to_value(
            spike_core::runtime::plan_script_source_edit(
                &path,
                &source_path,
                line,
                &expected_raw_line,
                &expected_script_path,
                &expected_sha256,
                &content,
            )?,
        )?),
        Request::PlanScriptSourceCopy { request } => Ok(serde_json::to_value(
            spike_core::runtime::plan_script_source_copy(request)?,
        )?),
        Request::ValidateScriptSourceSyntax { content } => {
            spike_core::runtime::validate_script_source_syntax(&content)?;
            Ok(json!({"valid":true}))
        }
        Request::MitmSourceConfiguration { source } => {
            let profile = parse_str(
                &source,
                &ParseOptions {
                    expand_includes: false,
                    ..Default::default()
                },
            )?;
            let settings = spike_core::profile::MitmProfileSettings::from_profile(&profile);
            let hosts = |value: Option<&str>| -> Vec<String> {
                value
                    .unwrap_or("")
                    .split(',')
                    .map(str::trim)
                    .filter(|item| !item.is_empty())
                    .map(str::to_string)
                    .collect()
            };
            Ok(json!({
                "settings": settings.as_ref(),
                "hostnames": hosts(settings.as_ref().and_then(|value| value.hostname.as_deref())),
                "disabled_hostnames": hosts(settings.as_ref().and_then(|value| value.hostname_disabled.as_deref())),
            }))
        }
        Request::FileMitmCaMaterial { path } => {
            let profile = spike_core::profile::parse_file(&path, &ParseOptions::default())?;
            ensure!(
                ["MITM", "Keystore"]
                    .iter()
                    .all(|name| profile.sections_named(name).all(|section| section
                        .entries
                        .iter()
                        .all(|entry| !matches!(
                            entry,
                            spike_core::profile::Entry::Include { .. }
                        )))),
                "CA source has unresolved or missing include content"
            );
            let configured = spike_core::profile::MitmProfileSettings::from_profile(&profile)
                .is_some_and(|settings| {
                    settings.ca_keystore_name.is_some() || settings.ca_p12.is_some()
                });
            let material = if configured {
                Some(spike_core::runtime::load_mitm_ca_material(&profile)?)
            } else {
                None
            };
            Ok(json!({"material": material}))
        }
        Request::GenerateMitmCa {} => {
            let material = spike_core::runtime::generate_mitm_ca()?;
            let certificate = spike_core::runtime::inspect_mitm_ca(&material)?;
            Ok(json!({"material": material, "certificate": certificate}))
        }
        Request::InspectMitmCa { material } => Ok(json!({
            "certificate": spike_core::runtime::inspect_mitm_ca(&material)?
        })),
        Request::TailscaleSchema {} => {
            Ok(json!({ "fields": spike_core::profile::TAILSCALE_EDITOR_KEYS }))
        }
        Request::TailscaleEntries { source, name } => Ok(json!({
            "entries": spike_core::profile::tailscale_profile_entries(&source, &name)
                .map_err(|_| anyhow!("Invalid Tailscale source declarations or section name"))?
        })),
        Request::UpdateTailscaleSource {
            source,
            name,
            changes,
            declarations,
            fragment,
        } => Ok(json!({
            "source": crate::update_tailscale_editor_source(&source, &name, &changes, &declarations, fragment)?
        })),
        Request::ValidateTailscaleFile { path, name } => {
            crate::validate_tailscale_editor_file(std::path::Path::new(&path), &name)?;
            Ok(json!({ "valid": true }))
        }
        Request::DhcpSchema {} => Ok(json!({"fields": spike_core::profile::dhcp_editor_fields(),
            "notice": "DHCP settings are saved, but Spike does not run a DHCP service."})),
        Request::SnellServerSchema {} => Ok(
            json!({"fields": spike_core::profile::snell_server_editor_fields(),
            "notice": "Snell Server settings are saved, but Spike does not run a Snell server."}),
        ),
        Request::SsidSettingSchema {} => Ok(
            json!({"fields": spike_core::profile::ssid_setting_editor_fields(),
            "notice":"Subnet settings are saved, but Spike does not apply per-network overrides."}),
        ),
        Request::SsidSettingEntries { source } => Ok(
            json!({"entries": spike_core::profile::ssid_setting_profile_entries(&source).map_err(|error| anyhow!(error))?}),
        ),
        Request::ParseSsidSetting { body } => Ok(serde_json::to_value(
            spike_core::profile::parse_ssid_setting_definition(&body)
                .map_err(|error| anyhow!(error))?,
        )?),
        Request::SerializeSsidSetting { definition } => Ok(
            json!({"body":spike_core::profile::serialize_ssid_setting_definition(&definition).map_err(|error| anyhow!(error))?}),
        ),
        Request::SsidSettingFormValues { definition } => {
            Ok(json!({"values":spike_core::profile::ssid_setting_form_values(&definition)}))
        }
        Request::UpdateSsidSettingForm {
            definition,
            changes,
        } => Ok(serde_json::to_value(
            spike_core::profile::update_ssid_setting_form_values(&definition, &changes)
                .map_err(|error| anyhow!(error))?,
        )?),
        Request::EditSsidSettingEntry { source, mutation } => Ok(
            json!({"source":spike_core::profile::edit_ssid_setting_profile_entry(&source, &mutation).map_err(|error| anyhow!(error))?}),
        ),
        Request::PonteSchema {} => Ok(json!({"fields": spike_core::profile::ponte_editor_fields(),
            "notice": "Ponte settings are saved, but Spike does not run Ponte or verify Full Cone UDP."})),
        Request::PonteEntries { source } => Ok(
            json!({"entries": spike_core::profile::ponte_profile_entries(&source)
            .map_err(|_| anyhow!("Invalid Ponte source declarations"))?}),
        ),
        Request::UpdatePonteSource {
            source,
            changes,
            declarations,
        } => Ok(json!({"source":
            spike_core::profile::update_ponte_editor_source(&source, &changes, &declarations).map_err(|error| anyhow!(error))?})),
        Request::ValidatePonteFile { path } => {
            spike_core::profile::validate_ponte_editor_file(std::path::Path::new(&path))
                .map_err(|error| anyhow!(error))?;
            Ok(json!({"valid":true}))
        }
        Request::SnellServerEntries { source } => Ok(
            json!({"entries": spike_core::profile::snell_server_profile_entries(&source)
            .map_err(|_| anyhow!("Invalid Snell Server source declarations"))?}),
        ),
        Request::UpdateSnellServerSource {
            source,
            changes,
            declarations,
        } => Ok(json!({"source":
            spike_core::profile::update_snell_server_editor_source(&source, &changes, &declarations).map_err(|error| anyhow!(error))?})),
        Request::ValidateSnellServerFile { path } => {
            spike_core::profile::validate_snell_server_editor_file(std::path::Path::new(&path))
                .map_err(|error| anyhow!(error))?;
            Ok(json!({"valid":true}))
        }
        Request::DhcpEntries { source } => Ok(
            json!({"entries": spike_core::profile::dhcp_profile_entries(&source)
            .map_err(|_| anyhow!("Invalid DHCP source declarations"))?}),
        ),
        Request::UpdateDhcpSource {
            source,
            changes,
            declarations,
        } => Ok(json!({"source":
            spike_core::profile::update_dhcp_editor_source(&source, &changes, &declarations).map_err(|error| anyhow!(error))?})),
        Request::ValidateDhcpFile { path } => {
            spike_core::profile::validate_dhcp_editor_file(std::path::Path::new(&path))
                .map_err(|error| anyhow!(error))?;
            Ok(json!({"valid":true}))
        }
        Request::TestingSchema {} => {
            Ok(json!({"fields": spike_core::profile::testing_editor_fields()}))
        }
        Request::TestingEntries { source } => Ok(json!({
            "entries": spike_core::profile::testing_profile_entries(&source)
                .map_err(|_| anyhow!("Invalid Testing source declarations"))?
        })),
        Request::UpdateTestingSource {
            source,
            changes,
            declarations,
            fragment,
        } => Ok(json!({
            "source": spike_core::profile::update_testing_editor_source(&source, &changes, &declarations, fragment).map_err(|error| anyhow!(error))?
        })),
        Request::ValidateTestingFile { path } => {
            spike_core::profile::validate_testing_editor_file(std::path::Path::new(&path))
                .map_err(|error| anyhow!(error))?;
            Ok(json!({"valid": true}))
        }
        Request::MtprotoSchema {} => Ok(json!({
            "fields": crate::MTPROTO_EDITOR_FIELDS
        })),
        Request::MtprotoEntries { source } => Ok(json!({
            "entries": spike_core::profile::mtproto_profile_entries(&source)
                .map_err(|_| anyhow!("Invalid MTProto source declarations"))?
        })),
        Request::UpdateMtprotoSource {
            source,
            changes,
            declarations,
            fragment,
        } => Ok(json!({
            "source": crate::update_mtproto_editor_source(
                &source, &changes, &declarations, fragment
            )?
        })),
        Request::ValidateMtprotoFile { path } => {
            crate::validate_mtproto_editor_file(std::path::Path::new(&path))?;
            Ok(json!({"valid": true}))
        }
        Request::WireguardSchema {} => Ok(json!({
            "fields": spike_core::profile::WIREGUARD_EDITOR_KEYS,
            "peer_fields": [
                {"key":"public-key","kind":"string","sensitive":false,"required":true},
                {"key":"allowed-ips","kind":"string","sensitive":false,"required":true},
                {"key":"endpoint","kind":"string","sensitive":false,"required":true},
                {"key":"preshared-key","kind":"string","sensitive":true,"required":false},
                {"key":"keepalive","kind":"integer","sensitive":false,"required":false},
                {"key":"client-id","kind":"string","sensitive":false,"required":false}
            ]
        })),
        Request::WireguardEntries {
            source,
            name,
            fragment,
        } => Ok(json!({
            "entries": (if fragment { spike_core::profile::wireguard_fragment_entries(&source, &name) }
                else { spike_core::profile::wireguard_profile_entries(&source, &name) }).map_err(|error| anyhow!(error))?
        })),
        Request::WireguardBlocks {
            source,
            name,
            fragment,
        } => Ok(json!({
            "blocks": spike_core::profile::wireguard_editor_blocks(&source, &name, fragment).map_err(|error| anyhow!(error))?
        })),
        Request::ParseWireguardPeers { value } => Ok(json!({
            "peers": spike_core::runtime::parse_wireguard_editor_peers(&value)?
        })),
        Request::SerializeWireguardPeers { peers } => Ok(json!({
            "value": spike_core::runtime::serialize_wireguard_editor_peers(&peers)?
        })),
        Request::UpdateWireguardSource {
            source,
            name,
            changes,
            declarations,
            blocks,
            fragment,
        } => Ok(json!({
            "source": spike_core::runtime::update_wireguard_editor_draft(&source, &name,
                &changes, &declarations, &blocks, fragment)?
        })),
        Request::ValidateWireguardFile { path, name } => {
            spike_core::runtime::validate_wireguard_editor_file(
                std::path::Path::new(&path),
                &name,
            )?;
            Ok(json!({"valid": true}))
        }
        Request::MitmSchema {} => Ok(json!({ "fields": spike_core::profile::MITM_EDITOR_KEYS })),
        Request::MitmEntries { source } => {
            let entries = spike_core::profile::mitm_profile_entries(&source)
                .map_err(|error| anyhow!(error))?;
            Ok(json!({ "entries": entries }))
        }
        Request::UpdateMitmValues { source, changes } => {
            let source = spike_core::profile::update_mitm_profile_values(&source, &changes)
                .map_err(|error| anyhow!(error))?;
            Ok(json!({ "source": source }))
        }
        Request::UpdateMitmEntryValues { source, changes } => {
            let source = spike_core::profile::update_mitm_profile_entry_values(&source, &changes)
                .map_err(|error| anyhow!(error))?;
            Ok(json!({ "source": source }))
        }
        Request::ModuleSourceInfo { source } => Ok(serde_json::to_value(
            spike_core::profile::inspect_module_source(&source)?,
        )?),
        Request::ScriptEntries { source, section } => {
            ensure!(
                section
                    .as_ref()
                    .is_none_or(|section| matches!(section.as_str(), "Script" | "Scripting")),
                "unknown script section"
            );
            let mut entries = Vec::new();
            for entry in spike_core::profile::script_profile_entries(&source)
                .map_err(|error| anyhow!(error))?
            {
                if section
                    .as_ref()
                    .is_some_and(|section| *section != entry.section)
                {
                    continue;
                }
                let inspection =
                    spike_core::runtime::inspect_script_declaration(&entry.definition.body);
                let mut value = serde_json::to_value(entry)?;
                value["inspection"] = inspection
                    .as_ref()
                    .map_or(Value::Null, |result| json!(result));
                value["error"] = inspection
                    .err()
                    .map_or(Value::Null, |error| json!(error.to_string()));
                entries.push(value);
            }
            Ok(json!({"entries":entries}))
        }
        Request::ScriptSchema {} => {
            let timeout = spike_core::runtime::SCRIPT_DEFAULT_TIMEOUT_SECS.to_string();
            let interval = spike_core::runtime::SCRIPT_DEFAULT_UPDATE_INTERVAL_SECS.to_string();
            let max_body = spike_core::runtime::SCRIPT_DEFAULT_MAX_BODY.to_string();
            let fields = [
                ("script-path", "text", "", vec![], "active"),
                ("pattern", "text", "", vec![], "active"),
                ("cronexp", "text", "", vec![], "active"),
                ("event-name", "choice", "", vec!["network-changed", "notification", "engine-started", "profile-reloaded"], "active"),
                ("timeout", "number", timeout.as_str(), vec![], "active"),
                ("script-update-interval", "integer", interval.as_str(), vec![], "active"),
                ("argument", "text", "", vec![], "active"),
                ("requires-body", "boolean", "false", vec![], "active"),
                ("max-size", "integer", max_body.as_str(), vec![], "active"),
                ("binary-body-mode", "boolean", "false", vec![], "active"),
                ("full-header-mode", "boolean", "false", vec![], "active"),
                ("engine", "choice", "auto", vec!["auto", "jsc", "webview"], "preserved"),
                ("debug", "boolean", "false", vec![], "preserved"),
            ].into_iter().map(|(key, kind, default, choices, capability)| json!({"key":key,"kind":kind,"default_value":default,"choices":choices,"capability":capability})).collect::<Vec<_>>();
            Ok(
                json!({"types":["http-request","http-response","rule","dns","event","cron","generic"],"fields":fields}),
            )
        }
        Request::SerializeScript { definition } => Ok(
            json!({"body":spike_core::runtime::serialize_script_editor_definition(&definition)?}),
        ),
        Request::UpdateScriptEntry {
            source,
            line,
            expected_raw_line,
            name,
            definition,
        } => {
            let entries = spike_core::profile::script_profile_entries(&source)
                .map_err(|error| anyhow!(error))?;
            let entry = entries
                .iter()
                .find(|entry| entry.line == line && entry.raw_line == expected_raw_line)
                .ok_or_else(|| {
                    anyhow!("Script entry changed outside the editor; reopen the editor")
                })?;
            if entry.definition.name == name
                && ((definition.parameters.is_empty()
                    && definition.raw_body.as_deref() == Some(entry.definition.body.as_str()))
                    || spike_core::runtime::inspect_script_declaration(&entry.definition.body)
                        .is_ok_and(|info| info.definition == definition))
            {
                validate_profile_source_edit(&source, &source).map_err(|error| anyhow!(error))?;
                return Ok(SectionDispatch::Done(json!({"source":source})));
            }
            let body = spike_core::runtime::serialize_script_editor_definition(&definition)?;
            Ok(
                json!({"source": spike_core::profile::update_script_profile_entry(&source,line,&expected_raw_line,&spike_core::profile::ScriptSourceDefinition {name,body}).map_err(|error| anyhow!(error))?}),
            )
        }
        Request::AddScriptEntry {
            source,
            name,
            definition,
            section,
            before_line,
            expected_raw_line,
        } => {
            ensure!(
                before_line.is_some() == expected_raw_line.is_some(),
                "script insertion requires both anchor line and raw line"
            );
            let body = spike_core::runtime::serialize_script_editor_definition(&definition)?;
            let entries = spike_core::profile::script_profile_entries(&source)
                .map_err(|error| anyhow!(error))?;
            ensure!(
                !entries
                    .iter()
                    .any(|entry| entry.definition.name.eq_ignore_ascii_case(&name)),
                "script name already exists in this source"
            );
            Ok(
                json!({"source": spike_core::profile::add_script_profile_entry(&source,&spike_core::profile::ScriptSourceDefinition {name,body},&section,before_line.zip(expected_raw_line.as_deref())).map_err(|error| anyhow!(error))?}),
            )
        }
        Request::DeleteScriptEntry {
            source,
            line,
            expected_raw_line,
        } => Ok(
            json!({"source":spike_core::profile::delete_script_profile_entry(&source,line,&expected_raw_line).map_err(|error| anyhow!(error))?}),
        ),
        Request::MoveScriptEntry {
            source,
            line,
            expected_raw_line,
            direction,
        } => Ok(
            json!({"source":spike_core::profile::move_script_profile_entry(&source,line,&expected_raw_line,direction).map_err(|error| anyhow!(error))?}),
        ),
        Request::HostEntries { source } => {
            let mut entries = Vec::new();
            for entry in spike_core::profile::host_profile_entries(&source)
                .map_err(|error| anyhow!(error))?
            {
                let kind = spike_core::runtime::inspect_host_mapping(
                    &entry.definition.name,
                    &entry.definition.value,
                );
                let resource_type = spike_core::profile::host_set_reference(&entry.definition.name)
                    .map(|(set_type, _)| set_type);
                let resource_type = resource_type.map_or(Value::Null, |set_type| json!(set_type));
                let mut value = serde_json::to_value(entry)?;
                value["resource_type"] = resource_type;
                value["kind"] = kind.as_ref().map_or(Value::Null, |kind| json!(kind));
                value["error"] = kind
                    .err()
                    .map_or(Value::Null, |error| json!(error.to_string()));
                entries.push(value);
            }
            Ok(json!({"entries": entries}))
        }
        Request::SerializeHost { definition } => {
            let kind =
                spike_core::runtime::inspect_host_mapping(&definition.name, &definition.value)?;
            Ok(
                json!({"body": spike_core::profile::serialize_host_definition(&definition).map_err(|error| anyhow!(error))?, "kind": kind}),
            )
        }
        Request::UpdateHostEntry {
            source,
            line,
            expected_raw_line,
            definition,
        } => {
            spike_core::runtime::inspect_host_mapping(&definition.name, &definition.value)?;
            Ok(
                json!({"source": spike_core::profile::update_host_profile_entry(&source, line, &expected_raw_line, &definition).map_err(|error| anyhow!(error))?}),
            )
        }
        Request::AddHostEntry {
            source,
            definition,
            before_line,
            expected_raw_line,
        } => {
            ensure!(
                before_line.is_some() == expected_raw_line.is_some(),
                "Host insertion requires both anchor line and raw line"
            );
            spike_core::runtime::inspect_host_mapping(&definition.name, &definition.value)?;
            Ok(
                json!({"source": spike_core::profile::add_host_profile_entry(&source, &definition, before_line.zip(expected_raw_line.as_deref())).map_err(|error| anyhow!(error))?}),
            )
        }
        Request::DeleteHostEntry {
            source,
            line,
            expected_raw_line,
        } => Ok(
            json!({"source": spike_core::profile::delete_host_profile_entry(&source, line, &expected_raw_line).map_err(|error| anyhow!(error))?}),
        ),
        Request::MoveHostEntry {
            source,
            line,
            expected_raw_line,
            direction,
        } => Ok(
            json!({"source": spike_core::profile::move_host_profile_entry(&source, line, &expected_raw_line, direction).map_err(|error| anyhow!(error))?}),
        ),
        Request::RuleEntries { source } => Ok(
            json!({ "entries": spike_core::profile::rule_profile_entries(&source).map_err(|error| anyhow!(error))? }),
        ),
        Request::RulesetEntries { source, name } => Ok(json!({ "entries":
            spike_core::profile::ruleset_profile_entries(&source, &name).map_err(|error| anyhow!(error))? })),
        Request::RulesetSchema {} => {
            let types: Vec<_> = spike_core::profile::RULE_TYPES.iter().filter(|schema|
                !matches!(schema.arity, spike_core::profile::RuleArity::Final | spike_core::profile::RuleArity::PolicyOnly)
            ).map(|schema| json!({ "name": schema.name, "requires_value": true,
                "logical": matches!(schema.arity, spike_core::profile::RuleArity::Logical),
                "modifiers": schema.modifiers.iter().filter(|flag| !flag.eq_ignore_ascii_case("pre-matching")).collect::<Vec<_>>() })).collect();
            let flags: Vec<_> = spike_core::profile::FLAG_MODIFIERS
                .iter()
                .filter(|flag| {
                    !flag.eq_ignore_ascii_case("pre-matching")
                        && !flag.eq_ignore_ascii_case("dns-failed")
                })
                .collect();
            Ok(json!({ "types": types, "flags": flags }))
        }
        Request::SerializeRuleset { definition } => Ok(json!({ "body":
            spike_core::profile::serialize_ruleset_definition(&definition).map_err(|error| anyhow!(error))? })),
        Request::EditRulesetEntry {
            source,
            name,
            mutation,
        } => Ok(json!({ "source":
            spike_core::profile::edit_ruleset_profile_entry(&source, &name, &mutation).map_err(|error| anyhow!(error))? })),
        Request::ValidateRulesetFile {
            path,
            name,
            installed_dir,
        } => {
            spike_core::profile::validate_ruleset_file(&path, &name, installed_dir.as_deref())
                .map_err(|error| anyhow!(error))?;
            Ok(json!({ "valid": true }))
        }
        Request::RuleSchema {} => {
            let types: Vec<_> = spike_core::profile::RULE_TYPES.iter().map(|schema| json!({ "name": schema.name,
                "requires_value": !matches!(schema.arity, spike_core::profile::RuleArity::Final | spike_core::profile::RuleArity::PolicyOnly),
                "logical": matches!(schema.arity, spike_core::profile::RuleArity::Logical), "modifiers": schema.modifiers })).collect();
            Ok(json!({ "types": types, "flags": spike_core::profile::FLAG_MODIFIERS }))
        }
        Request::RuleModifiers { body } => Ok(
            json!({ "modifiers": spike_core::profile::parse_rule_modifiers(&body).map_err(|error| anyhow!(error))? }),
        ),
        Request::SerializeRule { definition } => Ok(
            json!({ "body": spike_core::profile::serialize_rule_definition(&definition).map_err(|error| anyhow!(error))? }),
        ),
        Request::UpdateRuleEntry {
            source,
            line,
            expected_raw_line,
            definition,
        } => Ok(
            json!({ "source": spike_core::profile::update_rule_profile_entry(&source, line, &expected_raw_line, &definition).map_err(|error| anyhow!(error))? }),
        ),
        Request::AddRuleEntry {
            source,
            definition,
            before_line,
            expected_raw_line,
            comment,
        } => {
            ensure!(
                before_line.is_some() == expected_raw_line.is_some(),
                "rule insertion requires both anchor line and raw line"
            );
            Ok(
                json!({ "source": spike_core::profile::add_rule_profile_entry(&source, &definition, before_line.zip(expected_raw_line.as_deref()), comment.as_deref()).map_err(|error| anyhow!(error))? }),
            )
        }
        Request::DeleteRuleEntry {
            source,
            line,
            expected_raw_line,
        } => Ok(
            json!({ "source": spike_core::profile::delete_rule_profile_entry(&source, line, &expected_raw_line).map_err(|error| anyhow!(error))? }),
        ),
        Request::MoveRuleEntry {
            source,
            line,
            expected_raw_line,
            direction,
        } => Ok(
            json!({ "source": spike_core::profile::move_rule_profile_entry(&source, line, &expected_raw_line, direction).map_err(|error| anyhow!(error))? }),
        ),
        Request::RuleNotes { source } => Ok(
            json!({ "notes": spike_core::profile::rule_profile_notes(&source).map_err(|error| anyhow!(error))? }),
        ),
        Request::SetRuleEntryEnabled {
            source,
            line,
            expected_raw_line,
            enabled,
        } => Ok(
            json!({ "source": spike_core::profile::set_rule_profile_entry_enabled(&source, line, &expected_raw_line, enabled).map_err(|error| anyhow!(error))? }),
        ),
        Request::GeneralEntries { source } => {
            let entries = general_profile_entries(&source).map_err(|error| anyhow!(error))?;
            Ok(json!({ "entries": entries }))
        }
        Request::MigrateGeneralProxyListeners {
            source,
            mixed_port_override,
            startup_overrides,
        } => {
            let mut overrides = startup_overrides.unwrap_or_default();
            overrides.mixed_port = overrides.mixed_port.or(mixed_port_override);
            let source = crate::migrate_general_proxy_listeners_with_overrides_for_editor(
                &source, &overrides,
            )
            .map_err(|error| anyhow!(error))?;
            Ok(json!({ "source": source }))
        }
        Request::GeneralProxyRemoteAccess {
            source,
            mixed_port_override,
            startup_overrides,
        } => {
            let mut overrides = startup_overrides.unwrap_or_default();
            overrides.mixed_port = overrides.mixed_port.or(mixed_port_override);
            Ok(serde_json::to_value(
                crate::preview_general_proxy_remote_access_with_overrides_for_editor(
                    &source, &overrides,
                )
                .map_err(|error| anyhow!(error))?,
            )?)
        }
        Request::SetGeneralProxyRemoteAccess {
            source,
            mixed_port_override,
            startup_overrides,
            enabled,
        } => {
            let mut overrides = startup_overrides.unwrap_or_default();
            overrides.mixed_port = overrides.mixed_port.or(mixed_port_override);
            Ok(
                json!({"source": crate::set_general_proxy_remote_access_with_overrides_for_editor(&source, &overrides, enabled).map_err(|error| anyhow!(error))?}),
            )
        }
        Request::UpdateGeneralValues { source, changes } => {
            let source =
                update_general_profile_values(&source, &changes).map_err(|error| anyhow!(error))?;
            Ok(json!({ "source": source }))
        }
        Request::ParseControllerAccess { value } => {
            let access = spike_core::runtime::ControllerAccess::parse(&value);
            ensure!(
                value.trim().is_empty() || access.is_some(),
                "invalid controller access configuration"
            );
            Ok(json!({ "access": access.map(|access| json!({
                "host": access.host, "port": access.port.to_string(),
                "password": access.password.unwrap_or_default()
            })) }))
        }
        Request::ProxyListenEntries { protocol, value } => Ok(json!({"addresses":
            spike_core::profile::proxy_listen_entries(protocol, &value).map_err(|error| anyhow!(error))?})),
        Request::SerializeProxyListenEntries {
            protocol,
            baseline,
            addresses,
        } => Ok(json!({"value":
            spike_core::profile::serialize_proxy_listen_entries(protocol, &baseline, &addresses).map_err(|error| anyhow!(error))?})),
        Request::ProxyListenerFields { protocol, value } => Ok(json!({"listeners":
            spike_core::profile::proxy_listener_fields(protocol, &value).map_err(|error| anyhow!(error))?})),
        Request::SerializeProxyListenerFields {
            protocol,
            baseline,
            listeners,
        } => Ok(json!({"value":
            spike_core::profile::serialize_proxy_listener_fields(protocol, &baseline, &listeners).map_err(|error| anyhow!(error))?})),
        Request::ProxyListenerRemoteAccess { protocol, value } => Ok(json!({"state":
            spike_core::profile::proxy_listener_remote_access(protocol, &value).map_err(|error| anyhow!(error))?})),
        Request::SetProxyListenerRemoteAccess {
            protocol,
            baseline,
            enabled,
        } => Ok(json!({"value":
            spike_core::profile::set_proxy_listener_remote_access(protocol, &baseline, enabled).map_err(|error| anyhow!(error))?})),
        Request::SerializeControllerAccess {
            host,
            port,
            password,
        } => {
            let port = port
                .parse::<u16>()
                .map_err(|_| anyhow!("controller port must be between 1 and 65535"))?;
            ensure!(port != 0, "controller port must be between 1 and 65535");
            ensure!(
                !host.is_empty() && host == host.trim() && !host.contains(['@', '\r', '\n']),
                "invalid controller listen address"
            );
            ensure!(
                password == password.trim() && !password.contains(['@', '\r', '\n']),
                "controller password contains an unsupported separator"
            );
            let endpoint = format!("{host}:{port}");
            let value = if password.is_empty() {
                endpoint
            } else {
                format!("{password}@{endpoint}")
            };
            let parsed = spike_core::runtime::ControllerAccess::parse(&value)
                .ok_or_else(|| anyhow!("invalid controller access configuration"))?;
            ensure!(
                parsed.host == host
                    && parsed.port == port
                    && parsed.password.as_deref().unwrap_or_default() == password,
                "invalid controller access configuration"
            );
            // Reject values that the profile parser would reinterpret as comments or declarations.
            let entries = general_profile_entries(&format!("[General]\nhttp-api = {value}\n"))
                .map_err(|_| {
                    anyhow!("controller configuration cannot be represented on one profile line")
                })?;
            ensure!(
                entries.len() == 1 && entries[0].value == value && entries[0].requirement.is_none(),
                "controller configuration cannot be represented on one profile line"
            );
            Ok(json!({ "value": value }))
        }
        Request::GeneralServicePreview { source } => {
            let profile = parse_str(
                &source,
                &ParseOptions {
                    expand_includes: false,
                    ..Default::default()
                },
            )
            .map_err(|_| anyhow!("Service settings could not be previewed"))?;
            Ok(serde_json::to_value(crate::preview_general_services(
                &profile,
            ))?)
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
        Request::UpdateGeneralEntryValues { source, changes } => {
            let source = update_general_profile_entry_values(&source, &changes)
                .map_err(|error| anyhow!(error))?;
            Ok(json!({ "source": source }))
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
        Request::LinkedDocumentSections { source } => Ok(json!({
            "sections": spike_core::profile::linked_profile_sections(&source).map_err(|error| anyhow!(error))?
        })),
        Request::LinkedDocumentCopy {
            source,
            reference,
            sections,
            editable_sections,
        } => Ok(json!({
            "source": match editable_sections {
                Some(editable) => spike_core::profile::linked_profile_edit_copy(&source, &reference, &sections, &editable),
                None => spike_core::profile::linked_profile_copy(&source, &reference, &sections),
            }.map_err(|error| anyhow!(error))?
        })),
        Request::LinkedDocumentEditPlan {
            source,
            editable_sections,
        } => Ok(serde_json::to_value(
            spike_core::profile::linked_profile_edit_plan(&source, &editable_sections)
                .map_err(|error| anyhow!(error))?,
        )?),
        Request::LinkedManagedDocumentCopy {
            source,
            sections,
            editable_sections,
        } => Ok(json!({
            "source": spike_core::profile::linked_managed_profile_edit_copy(
                &source, &sections, &editable_sections,
            ).map_err(|error| anyhow!(error))?
        })),
        Request::ValidateDocumentEdit { original, source } => {
            validate_profile_source_edit(&original, &source).map_err(|error| anyhow!(error))?;
            Ok(json!({ "valid": true }))
        }
        Request::DeleteNamedSection {
            source,
            section,
            name,
        } => Ok(json!({
            "source": spike_core::profile::delete_named_profile_section(&source, &section, &name)
                .map_err(|error| anyhow!(error))?
        })),
        Request::ValidateSectionEdit {
            original,
            source,
            section,
            arg,
        } => {
            ensure!(
                matches!(
                    section.as_str(),
                    "General"
                        | "Proxy"
                        | "Proxy Group"
                        | "Rule"
                        | "Host"
                        | "Script"
                        | "Scripting"
                        | "MITM"
                        | "MTProto"
                        | "Testing"
                        | "DHCP"
                        | "Snell Server"
                        | "Ponte"
                        | "SSID Setting"
                        | "Keystore"
                        | "URL Rewrite"
                        | "IP Rewrite"
                        | "Header Rewrite"
                        | "Body Rewrite"
                        | "Map Local"
                        | "Port Forwarding"
                        | "WireGuard"
                        | "Tailscale"
                        | "Ruleset"
                ),
                "unknown editable section"
            );
            ensure!(
                matches!(section.as_str(), "WireGuard" | "Tailscale" | "Ruleset") || arg.is_none(),
                "Only named section edits accept a section name"
            );
            if section == "WireGuard" {
                spike_core::profile::wireguard_profile_entries(
                    "",
                    arg.as_deref()
                        .ok_or_else(|| anyhow!("WireGuard edits require a section name"))?,
                )
                .map_err(|error| anyhow!(error))?;
            }
            if section == "Tailscale" {
                spike_core::profile::tailscale_profile_entries(
                    "",
                    arg.as_deref()
                        .ok_or_else(|| anyhow!("Tailscale edits require a section name"))?,
                )
                .map_err(|_| anyhow!("Invalid Tailscale section name"))?;
            }
            if section == "Ruleset" {
                let name = arg
                    .as_deref()
                    .ok_or_else(|| anyhow!("Ruleset edits require a section name"))?;
                spike_core::profile::validate_ruleset_source_edit(&original, &source, name)
                    .map_err(|error| anyhow!(error))?;
                return Ok(SectionDispatch::Done(json!({ "valid": true })));
            }
            let outside_section = |source: &str| -> Result<Value> {
                let profile = parse_str(
                    source,
                    &ParseOptions {
                        expand_includes: false,
                        ..Default::default()
                    },
                )?;
                let lines: Vec<_> = source.split_inclusive('\n').collect();
                let mut result = String::new();
                let first = profile
                    .sections
                    .first()
                    .map_or(lines.len(), |section| section.line - 1);
                result.extend(lines[..first].iter().copied());
                for (index, block) in profile.sections.iter().enumerate() {
                    if block.name == section && block.arg == arg {
                        continue;
                    }
                    let end = profile
                        .sections
                        .get(index + 1)
                        .map_or(lines.len(), |next| next.line - 1);
                    result.extend(lines[block.line - 1..end].iter().copied());
                }
                let metadata: Vec<_> = profile
                    .meta
                    .iter()
                    .map(|meta| (&meta.key, &meta.value))
                    .collect();
                Ok(json!({ "outside": result, "metadata": metadata }))
            };
            let before = outside_section(&original)?;
            let after = outside_section(&source)?;
            // Appending a first named section to a comment-only file may need
            // one newline to terminate its last physical line. Permit only
            // that delimiter, retaining all original bytes and metadata.
            let first_named_section_delimiter =
                matches!(section.as_str(), "WireGuard" | "Tailscale" | "Ruleset")
                    && before["outside"].as_str() == Some(original.as_str())
                    && !original.is_empty()
                    && !original.ends_with('\n')
                    && before["metadata"] == after["metadata"]
                    && after["outside"].as_str().is_some_and(|outside| {
                        outside == format!("{original}\n") || outside == format!("{original}\r\n")
                    });
            ensure!(
                before == after || first_named_section_delimiter,
                "section edit would change other sections or profile metadata"
            );
            if section == "Rule" {
                spike_core::profile::validate_rule_source_edit(&original, &source)
                    .map_err(|error| anyhow!(error))?;
            } else if section == "Testing" {
                spike_core::profile::validate_testing_source_edit(&original, &source)
                    .map_err(|_| anyhow!("Invalid Testing section edit"))?;
            } else if section == "DHCP" {
                spike_core::profile::update_dhcp_editor_source(&source, &[], &[])
                    .map_err(|error| anyhow!(error))?;
                validate_profile_source_edit(&original, &source).map_err(|error| anyhow!(error))?;
            } else if section == "Snell Server" {
                spike_core::profile::update_snell_server_editor_source(&source, &[], &[])
                    .map_err(|error| anyhow!(error))?;
                validate_profile_source_edit(&original, &source).map_err(|error| anyhow!(error))?;
            } else if section == "Ponte" {
                spike_core::profile::update_ponte_editor_source(&source, &[], &[])
                    .map_err(|error| anyhow!(error))?;
                validate_profile_source_edit(&original, &source).map_err(|error| anyhow!(error))?;
            } else if section == "SSID Setting" {
                spike_core::profile::validate_ssid_setting_source_edit(&original, &source)
                    .map_err(|error| anyhow!(error))?;
            } else {
                validate_profile_source_edit(&original, &source).map_err(|error| anyhow!(error))?;
            }
            Ok(json!({ "valid": true }))
        }
        other => return Ok(SectionDispatch::Continue(Box::new(other))),
    };
    Ok(SectionDispatch::Done(result?))
}
