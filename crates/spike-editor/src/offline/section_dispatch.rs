use super::{Request, str_err};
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

fn general_listener_overrides(
    mixed_port_override: Option<u16>,
    startup_overrides: Option<crate::GeneralProxyListenerOverrides>,
) -> crate::GeneralProxyListenerOverrides {
    let mut overrides = startup_overrides.unwrap_or_default();
    overrides.mixed_port = overrides.mixed_port.or(mixed_port_override);
    overrides
}

macro_rules! section_crud_arms {
    (
        $req:expr;
        $(
            $schema:ident => ($fields:expr, $notice:literal),
            $entries:ident => ($entries_fn:path, $entries_err:literal),
            $update:ident => $update_fn:path,
            $validate:ident => $validate_fn:path;
        )*
    ) => {
        match $req {
            $(
                Request::$schema {} => return Ok(SectionDispatch::Done(json!({
                    "fields": $fields,
                    "notice": $notice,
                }))),
                Request::$entries { source } => return Ok(SectionDispatch::Done(json!({
                    "entries": $entries_fn(&source).map_err(|_| anyhow!($entries_err))?,
                }))),
                Request::$update { source, changes, declarations } => {
                    return Ok(SectionDispatch::Done(json!({
                        "source": str_err($update_fn(&source, &changes, &declarations))?,
                    })));
                }
                Request::$validate { path } => {
                    str_err($validate_fn(std::path::Path::new(&path)))?;
                    return Ok(SectionDispatch::Done(json!({ "valid": true })));
                }
            )*
            other => other,
        }
    };
}

macro_rules! sync_dispatch {
    (
        $req:expr;
        $(
            $variant:ident { $($pat:tt)* } => $kind:ident $(($key:literal))? : $body:expr;
        )*
    ) => {
        match $req {
            $(
                Request::$variant { $($pat)* } => {
                    return Ok(SectionDispatch::Done(sync_dispatch!(@wrap $kind $(($key))? : $body)));
                }
            )*
            other => other,
        }
    };
    (@wrap val : $body:expr) => { serde_json::to_value($body)? };
    (@wrap valid : $body:expr) => {{ $body; json!({ "valid": true }) }};
    (@wrap key($k:literal) : $body:expr) => { json!({ $k: $body }) };
}

pub(super) fn dispatch(request: Request) -> Result<SectionDispatch> {
    let request = section_crud_arms!(request;
        DhcpSchema => (spike_core::profile::dhcp_editor_fields(), "DHCP settings are saved, but Spike does not run a DHCP service."),
        DhcpEntries => (spike_core::profile::dhcp_profile_entries, "Invalid DHCP source declarations"),
        UpdateDhcpSource => spike_core::profile::update_dhcp_editor_source,
        ValidateDhcpFile => spike_core::profile::validate_dhcp_editor_file;

        SnellServerSchema => (spike_core::profile::snell_server_editor_fields(), "Snell Server settings are saved, but Spike does not run a Snell server."),
        SnellServerEntries => (spike_core::profile::snell_server_profile_entries, "Invalid Snell Server source declarations"),
        UpdateSnellServerSource => spike_core::profile::update_snell_server_editor_source,
        ValidateSnellServerFile => spike_core::profile::validate_snell_server_editor_file;

        PonteSchema => (spike_core::profile::ponte_editor_fields(), "Ponte settings are saved, but Spike does not run Ponte or verify Full Cone UDP."),
        PonteEntries => (spike_core::profile::ponte_profile_entries, "Invalid Ponte source declarations"),
        UpdatePonteSource => spike_core::profile::update_ponte_editor_source,
        ValidatePonteFile => spike_core::profile::validate_ponte_editor_file;
    );

    let request = sync_dispatch!(request;
        SerializeDomainSet { definition } => key("body"): str_err(spike_core::profile::serialize_domain_set_definition(&definition))?;
        DomainSetEntries { source } => key("entries"): str_err(spike_core::profile::domain_set_entries(&source))?;
        EditDomainSetEntry { source, mutation } => key("source"): str_err(spike_core::profile::edit_domain_set_entry(&source, mutation))?;
        ReadDomainSetResource { request } => val: crate::read_domain_set_resource(request)?;
        PlanDomainSetResourceEdit { request } => val: crate::plan_domain_set_resource_edit(request)?;
        RulesetResourceEntries { source } => key("entries"): str_err(spike_core::profile::ruleset_resource_entries(&source))?;
        EditRulesetResourceEntry { source, mutation } => key("source"): str_err(spike_core::profile::edit_ruleset_resource_entry(&source, mutation))?;
        RulesetResourceDisabledEntries { source } => key("entries"): str_err(spike_core::profile::ruleset_resource_disabled_entries(&source))?;
        SetRulesetResourceEntryEnabled { source, line, expected_raw_line, enabled } => key("source"): str_err(spike_core::profile::set_ruleset_resource_entry_enabled(&source, line, &expected_raw_line, enabled))?;
        ReadRuleResource { request } => val: crate::read_rule_resource(request)?;
        PlanRuleResourceEdit { request } => val: crate::plan_rule_resource_edit(request)?;
        ReadNestedRuleResource { request } => val: crate::read_nested_rule_resource(request)?;
        PlanNestedRuleResourceEdit { request } => val: crate::plan_nested_rule_resource_edit(request)?;
        ReadRuleResourceSources { request } => val: crate::read_rule_resource_sources(request)?;
        PlanRuleResourceSourceEdit { request } => val: crate::plan_rule_resource_source_edit(request)?;

        ImportKeystoreFile { path, kind, password } => val: spike_core::runtime::import_keystore_file(&path, &kind, password)?;
        KeystoreFormValues { definition } => val: str_err(spike_core::profile::keystore_form_values(&definition))?;
        UpdateKeystoreFields { definition, changes } => val: str_err(spike_core::profile::update_keystore_form_values(&definition, &changes))?;
        KeystoreEntries { source } => key("entries"): str_err(spike_core::profile::keystore_profile_entries(&source))?;
        ParseKeystoreDefinition { body } => val: str_err(spike_core::profile::parse_keystore_definition(&body))?;
        SerializeKeystoreDefinition { definition } => key("body"): str_err(spike_core::profile::serialize_keystore_definition(&definition))?;
        EditKeystoreEntry { source, mutation } => key("source"): str_err(spike_core::profile::edit_keystore_profile_entry(&source, &mutation))?;

        RewriteFormSchema { section } => key("fields"): spike_core::runtime::rewrite_form_schema(&section)?;
        NewRewriteForm { section } => val: spike_core::runtime::new_rewrite_form_definition(&section)?;
        ParseRewriteForm { section, body } => val: spike_core::runtime::parse_rewrite_form_definition(&section, &body)?;
        SerializeRewriteForm { section, definition } => key("body"): spike_core::runtime::serialize_rewrite_form_definition(&section, &definition)?;
        RewriteEntries { source, section, include_disabled } => key("entries"): if include_disabled {
            spike_core::runtime::rewrite_editor_entries_with_disabled(&source, &section)?
        } else {
            spike_core::runtime::rewrite_editor_entries(&source, &section)?
        };
        ValidateRewriteBody { section, body } => valid: spike_core::runtime::validate_rewrite_editor_body(&section, &body)?;
        EditRewriteEntry { source, section, mutation } => key("source"): spike_core::runtime::edit_rewrite_editor_entry(&source, &section, &mutation)?;

        ScriptEditorEnvironment { mock_type, declaration } => key("mock_json"): serde_json::to_string_pretty(
            &spike_core::runtime::script_editor_mock_environment(&mock_type, declaration.as_deref())?,
        )?;
        ReadScriptSource { path, source_path, line, expected_raw_line } => val: spike_core::runtime::read_script_source(&path, &source_path, line, &expected_raw_line)?;
        PlanScriptSourceEdit { path, source_path, line, expected_raw_line, expected_sha256, expected_script_path, content } => val: spike_core::runtime::plan_script_source_edit(
            &path, &source_path, line, &expected_raw_line, &expected_script_path, &expected_sha256, &content,
        )?;
        PlanScriptSourceCopy { request } => val: spike_core::runtime::plan_script_source_copy(request)?;
        ValidateScriptSourceSyntax { content } => valid: spike_core::runtime::validate_script_source_syntax(&content)?;
        InspectMitmCa { material } => key("certificate"): spike_core::runtime::inspect_mitm_ca(&material)?;

        TailscaleSchema {} => key("fields"): spike_core::profile::TAILSCALE_EDITOR_KEYS;
        TailscaleEntries { source, name } => key("entries"): spike_core::profile::tailscale_profile_entries(&source, &name)
            .map_err(|_| anyhow!("Invalid Tailscale source declarations or section name"))?;
        UpdateTailscaleSource { source, name, changes, declarations, fragment } => key("source"): crate::update_tailscale_editor_source(&source, &name, &changes, &declarations, fragment)?;
        ValidateTailscaleFile { path, name } => valid: crate::validate_tailscale_editor_file(std::path::Path::new(&path), &name)?;

        SsidSettingEntries { source } => key("entries"): str_err(spike_core::profile::ssid_setting_profile_entries(&source))?;
        ParseSsidSetting { body } => val: str_err(spike_core::profile::parse_ssid_setting_definition(&body))?;
        SerializeSsidSetting { definition } => key("body"): str_err(spike_core::profile::serialize_ssid_setting_definition(&definition))?;
        SsidSettingFormValues { definition } => key("values"): spike_core::profile::ssid_setting_form_values(&definition);
        UpdateSsidSettingForm { definition, changes } => val: str_err(spike_core::profile::update_ssid_setting_form_values(&definition, &changes))?;
        EditSsidSettingEntry { source, mutation } => key("source"): str_err(spike_core::profile::edit_ssid_setting_profile_entry(&source, &mutation))?;

        TestingSchema {} => key("fields"): spike_core::profile::testing_editor_fields();
        TestingEntries { source } => key("entries"): spike_core::profile::testing_profile_entries(&source)
            .map_err(|_| anyhow!("Invalid Testing source declarations"))?;
        UpdateTestingSource { source, changes, declarations, fragment } => key("source"): str_err(spike_core::profile::update_testing_editor_source(&source, &changes, &declarations, fragment))?;
        ValidateTestingFile { path } => valid: str_err(spike_core::profile::validate_testing_editor_file(std::path::Path::new(&path)))?;

        MtprotoSchema {} => key("fields"): crate::MTPROTO_EDITOR_FIELDS;
        MtprotoEntries { source } => key("entries"): spike_core::profile::mtproto_profile_entries(&source)
            .map_err(|_| anyhow!("Invalid MTProto source declarations"))?;
        UpdateMtprotoSource { source, changes, declarations, fragment } => key("source"): crate::update_mtproto_editor_source(&source, &changes, &declarations, fragment)?;
        ValidateMtprotoFile { path } => valid: crate::validate_mtproto_editor_file(std::path::Path::new(&path))?;

        WireguardEntries { source, name, fragment } => key("entries"): str_err(if fragment {
            spike_core::profile::wireguard_fragment_entries(&source, &name)
        } else {
            spike_core::profile::wireguard_profile_entries(&source, &name)
        })?;
        WireguardBlocks { source, name, fragment } => key("blocks"): str_err(spike_core::profile::wireguard_editor_blocks(&source, &name, fragment))?;
        ParseWireguardPeers { value } => key("peers"): spike_core::runtime::parse_wireguard_editor_peers(&value)?;
        SerializeWireguardPeers { peers } => key("value"): spike_core::runtime::serialize_wireguard_editor_peers(&peers)?;
        UpdateWireguardSource { source, name, changes, declarations, blocks, fragment } => key("source"): spike_core::runtime::update_wireguard_editor_draft(&source, &name, &changes, &declarations, &blocks, fragment)?;
        ValidateWireguardFile { path, name } => valid: spike_core::runtime::validate_wireguard_editor_file(std::path::Path::new(&path), &name)?;

        MitmSchema {} => key("fields"): spike_core::profile::MITM_EDITOR_KEYS;
        MitmEntries { source } => key("entries"): str_err(spike_core::profile::mitm_profile_entries(&source))?;
        UpdateMitmValues { source, changes } => key("source"): str_err(spike_core::profile::update_mitm_profile_values(&source, &changes))?;
        UpdateMitmEntryValues { source, changes } => key("source"): str_err(spike_core::profile::update_mitm_profile_entry_values(&source, &changes))?;
        ModuleSourceInfo { source } => val: spike_core::profile::inspect_module_source(&source)?;

        SerializeScript { definition } => key("body"): spike_core::runtime::serialize_script_editor_definition(&definition)?;
        DeleteScriptEntry { source, line, expected_raw_line } => key("source"): str_err(spike_core::profile::delete_script_profile_entry(&source, line, &expected_raw_line))?;
        MoveScriptEntry { source, line, expected_raw_line, direction } => key("source"): str_err(spike_core::profile::move_script_profile_entry(&source, line, &expected_raw_line, direction))?;

        DeleteHostEntry { source, line, expected_raw_line } => key("source"): str_err(spike_core::profile::delete_host_profile_entry(&source, line, &expected_raw_line))?;
        MoveHostEntry { source, line, expected_raw_line, direction } => key("source"): str_err(spike_core::profile::move_host_profile_entry(&source, line, &expected_raw_line, direction))?;

        RuleEntries { source } => key("entries"): str_err(spike_core::profile::rule_profile_entries(&source))?;
        RulesetEntries { source, name } => key("entries"): str_err(spike_core::profile::ruleset_profile_entries(&source, &name))?;
        SerializeRuleset { definition } => key("body"): str_err(spike_core::profile::serialize_ruleset_definition(&definition))?;
        EditRulesetEntry { source, name, mutation } => key("source"): str_err(spike_core::profile::edit_ruleset_profile_entry(&source, &name, &mutation))?;
        ValidateRulesetFile { path, name, installed_dir } => valid: str_err(spike_core::profile::validate_ruleset_file(&path, &name, installed_dir.as_deref()))?;
        RuleModifiers { body } => key("modifiers"): str_err(spike_core::profile::parse_rule_modifiers(&body))?;
        SerializeRule { definition } => key("body"): str_err(spike_core::profile::serialize_rule_definition(&definition))?;
        UpdateRuleEntry { source, line, expected_raw_line, definition } => key("source"): str_err(spike_core::profile::update_rule_profile_entry(&source, line, &expected_raw_line, &definition))?;
        DeleteRuleEntry { source, line, expected_raw_line } => key("source"): str_err(spike_core::profile::delete_rule_profile_entry(&source, line, &expected_raw_line))?;
        MoveRuleEntry { source, line, expected_raw_line, direction } => key("source"): str_err(spike_core::profile::move_rule_profile_entry(&source, line, &expected_raw_line, direction))?;
        RuleNotes { source } => key("notes"): str_err(spike_core::profile::rule_profile_notes(&source))?;
        SetRuleEntryEnabled { source, line, expected_raw_line, enabled } => key("source"): str_err(spike_core::profile::set_rule_profile_entry_enabled(&source, line, &expected_raw_line, enabled))?;

        GeneralEntries { source } => key("entries"): str_err(general_profile_entries(&source))?;
        MigrateGeneralProxyListeners { source, mixed_port_override, startup_overrides } => key("source"): str_err(
            crate::migrate_general_proxy_listeners_with_overrides_for_editor(
                &source,
                &general_listener_overrides(mixed_port_override, startup_overrides),
            ),
        )?;
        GeneralProxyRemoteAccess { source, mixed_port_override, startup_overrides } => val: str_err(
            crate::preview_general_proxy_remote_access_with_overrides_for_editor(
                &source,
                &general_listener_overrides(mixed_port_override, startup_overrides),
            ),
        )?;
        SetGeneralProxyRemoteAccess { source, mixed_port_override, startup_overrides, enabled } => key("source"): str_err(
            crate::set_general_proxy_remote_access_with_overrides_for_editor(
                &source,
                &general_listener_overrides(mixed_port_override, startup_overrides),
                enabled,
            ),
        )?;
        UpdateGeneralValues { source, changes } => key("source"): str_err(update_general_profile_values(&source, &changes))?;
        UpdateGeneralEntryValues { source, changes } => key("source"): str_err(update_general_profile_entry_values(&source, &changes))?;

        ProxyListenEntries { protocol, value } => key("addresses"): str_err(spike_core::profile::proxy_listen_entries(protocol, &value))?;
        SerializeProxyListenEntries { protocol, baseline, addresses } => key("value"): str_err(spike_core::profile::serialize_proxy_listen_entries(protocol, &baseline, &addresses))?;
        ProxyListenerFields { protocol, value } => key("listeners"): str_err(spike_core::profile::proxy_listener_fields(protocol, &value))?;
        SerializeProxyListenerFields { protocol, baseline, listeners } => key("value"): str_err(spike_core::profile::serialize_proxy_listener_fields(protocol, &baseline, &listeners))?;
        ProxyListenerRemoteAccess { protocol, value } => key("state"): str_err(spike_core::profile::proxy_listener_remote_access(protocol, &value))?;
        SetProxyListenerRemoteAccess { protocol, baseline, enabled } => key("value"): str_err(spike_core::profile::set_proxy_listener_remote_access(protocol, &baseline, enabled))?;

        NewDocument {} => key("source"): new_profile_source();
        LocalDocumentCopy { source } => key("source"): str_err(local_profile_copy(&source))?;
        LinkedDocumentSections { source } => key("sections"): str_err(spike_core::profile::linked_profile_sections(&source))?;
        LinkedDocumentCopy { source, reference, sections, editable_sections } => key("source"): str_err(match editable_sections {
            Some(editable) => spike_core::profile::linked_profile_edit_copy(&source, &reference, &sections, &editable),
            None => spike_core::profile::linked_profile_copy(&source, &reference, &sections),
        })?;
        LinkedDocumentEditPlan { source, editable_sections } => val: str_err(spike_core::profile::linked_profile_edit_plan(&source, &editable_sections))?;
        LinkedManagedDocumentCopy { source, sections, editable_sections } => key("source"): str_err(spike_core::profile::linked_managed_profile_edit_copy(&source, &sections, &editable_sections))?;
        ValidateDocumentEdit { original, source } => valid: str_err(validate_profile_source_edit(&original, &source))?;
        DeleteNamedSection { source, section, name } => key("source"): str_err(spike_core::profile::delete_named_profile_section(&source, &section, &name))?;
    );

    let result: Result<Value> = match request {
        Request::DomainSetSchema {} => {
            let types: Vec<_> = ["DOMAIN", "DOMAIN-SUFFIX", "IP-CIDR", "IP-CIDR6"]
                .into_iter()
                .map(|name| {
                    json!({"name":name,"requires_value":true,"logical":false,"modifiers":[]})
                })
                .collect();
            Ok(json!({"types": types, "flags": []}))
        }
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
        Request::SsidSettingSchema {} => Ok(
            json!({"fields": spike_core::profile::ssid_setting_editor_fields(),
            "notice":"Subnet settings are saved, but Spike does not apply per-network overrides."}),
        ),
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
        Request::ScriptEntries { source, section } => {
            ensure!(
                section
                    .as_ref()
                    .is_none_or(|section| matches!(section.as_str(), "Script" | "Scripting")),
                "unknown script section"
            );
            let mut entries = Vec::new();
            for entry in str_err(spike_core::profile::script_profile_entries(&source))? {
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
        Request::UpdateScriptEntry {
            source,
            line,
            expected_raw_line,
            name,
            definition,
        } => {
            let entries = str_err(spike_core::profile::script_profile_entries(&source))?;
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
                str_err(validate_profile_source_edit(&source, &source))?;
                return Ok(SectionDispatch::Done(json!({"source":source})));
            }
            let body = spike_core::runtime::serialize_script_editor_definition(&definition)?;
            Ok(
                json!({"source": str_err(spike_core::profile::update_script_profile_entry(&source, line, &expected_raw_line, &spike_core::profile::ScriptSourceDefinition { name, body }))?}),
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
            let entries = str_err(spike_core::profile::script_profile_entries(&source))?;
            ensure!(
                !entries
                    .iter()
                    .any(|entry| entry.definition.name.eq_ignore_ascii_case(&name)),
                "script name already exists in this source"
            );
            Ok(
                json!({"source": str_err(spike_core::profile::add_script_profile_entry(&source, &spike_core::profile::ScriptSourceDefinition { name, body }, &section, before_line.zip(expected_raw_line.as_deref())))?}),
            )
        }
        Request::HostEntries { source } => {
            let mut entries = Vec::new();
            for entry in str_err(spike_core::profile::host_profile_entries(&source))? {
                let kind = spike_core::runtime::inspect_host_mapping(
                    &entry.definition.name,
                    &entry.definition.value,
                );
                let resource_type = spike_core::profile::host_set_reference(&entry.definition.name)
                    .map(|(set_type, _)| set_type)
                    .map_or(Value::Null, |set_type| json!(set_type));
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
                json!({"body": str_err(spike_core::profile::serialize_host_definition(&definition))?, "kind": kind}),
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
                json!({"source": str_err(spike_core::profile::update_host_profile_entry(&source, line, &expected_raw_line, &definition))?}),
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
                json!({"source": str_err(spike_core::profile::add_host_profile_entry(&source, &definition, before_line.zip(expected_raw_line.as_deref())))?}),
            )
        }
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
        Request::RuleSchema {} => {
            let types: Vec<_> = spike_core::profile::RULE_TYPES.iter().map(|schema| json!({ "name": schema.name,
                "requires_value": !matches!(schema.arity, spike_core::profile::RuleArity::Final | spike_core::profile::RuleArity::PolicyOnly),
                "logical": matches!(schema.arity, spike_core::profile::RuleArity::Logical), "modifiers": schema.modifiers })).collect();
            Ok(json!({ "types": types, "flags": spike_core::profile::FLAG_MODIFIERS }))
        }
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
                json!({ "source": str_err(spike_core::profile::add_rule_profile_entry(&source, &definition, before_line.zip(expected_raw_line.as_deref()), comment.as_deref()))? }),
            )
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
                str_err(spike_core::profile::wireguard_profile_entries(
                    "",
                    arg.as_deref()
                        .ok_or_else(|| anyhow!("WireGuard edits require a section name"))?,
                ))?;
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
                str_err(spike_core::profile::validate_ruleset_source_edit(
                    &original, &source, name,
                ))?;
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
            match section.as_str() {
                "Rule" => str_err(spike_core::profile::validate_rule_source_edit(
                    &original, &source,
                ))?,
                "Testing" => spike_core::profile::validate_testing_source_edit(&original, &source)
                    .map_err(|_| anyhow!("Invalid Testing section edit"))?,
                "DHCP" => {
                    str_err(spike_core::profile::update_dhcp_editor_source(
                        &source,
                        &[],
                        &[],
                    ))?;
                    str_err(validate_profile_source_edit(&original, &source))?;
                }
                "Snell Server" => {
                    str_err(spike_core::profile::update_snell_server_editor_source(
                        &source,
                        &[],
                        &[],
                    ))?;
                    str_err(validate_profile_source_edit(&original, &source))?;
                }
                "Ponte" => {
                    str_err(spike_core::profile::update_ponte_editor_source(
                        &source,
                        &[],
                        &[],
                    ))?;
                    str_err(validate_profile_source_edit(&original, &source))?;
                }
                "SSID Setting" => str_err(spike_core::profile::validate_ssid_setting_source_edit(
                    &original, &source,
                ))?,
                _ => str_err(validate_profile_source_edit(&original, &source))?,
            }
            Ok(json!({ "valid": true }))
        }
        other => return Ok(SectionDispatch::Continue(Box::new(other))),
    };
    Ok(SectionDispatch::Done(result?))
}
