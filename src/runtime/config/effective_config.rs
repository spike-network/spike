//! Stable, redacted view of the configuration consumed by the runtime.

use crate::profile::{
    BUILTIN_RULESETS, Entry, ExpandOptions, Profile, Severity, expand_profile_rules,
    parse_group_body, parse_proxy_body, parse_rule_line,
};
use crate::runtime::compat::{CapabilityCategory, CapabilityStatus, capability_registry};
use crate::runtime::dns::{DnsConfig, EncryptedUpstream};
use crate::runtime::general::{GeneralSettings, HostList, LogLevel, SkipPattern};
use crate::runtime::listen::{ListenPlan, ListenerOverrides};
use crate::runtime::policy::{GroupDef, GroupKind, group_def_from_parsed};
use crate::runtime::provider::remote_cache;
use crate::runtime::{ProxyAuth, RuntimeDirectories, RuntimeLimits, outbound};
use anyhow::{Context, Result, bail};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::path::Path;

pub const EFFECTIVE_CONFIG_SCHEMA_VERSION: u32 = 9;
const REDACTED: &str = "<redacted>";

#[derive(Clone, Default)]
pub struct EffectiveConfigOptions {
    pub listen: Option<String>,
    pub mixed_port: Option<u16>,
    pub disable_default_mixed_listener: bool,
    pub http_port: Option<u16>,
    pub socks_port: Option<u16>,
    pub api_port: Option<u16>,
    pub api_listen: Option<String>,
    pub api_token: Option<String>,
    pub disable_control_listener: bool,
    pub control_socket: bool,
    pub disable_control_web_dashboard: bool,
    pub disable_control_tls: bool,
    pub wifi_access: Option<bool>,
    pub wifi_http_port: Option<u16>,
    pub wifi_socks_port: Option<u16>,
    pub mtproto_port: Option<u16>,
    pub proxy_auth: Option<ProxyAuth>,
    pub limits: RuntimeLimits,
    pub selects: Vec<(String, String)>,
    pub directories: RuntimeDirectories,
}

#[derive(Debug, Serialize)]
pub struct EffectiveConfig {
    pub schema_version: u32,
    pub profile: String,
    pub directories: EffectiveDirectories,
    pub listeners: Vec<EffectiveListener>,
    pub dns: EffectiveDns,
    pub outbounds: Vec<EffectiveOutbound>,
    pub groups: Vec<EffectiveGroup>,
    pub rules: Vec<EffectiveRule>,
    pub providers: EffectiveProviders,
    pub runtime: EffectiveRuntime,
}

#[derive(Debug, Serialize)]
pub struct EffectiveDirectories {
    pub cache: String,
    pub state: String,
    pub runtime: String,
}

#[derive(Debug, Serialize)]
pub struct EffectiveListener {
    pub kind: String,
    pub address: String,
    pub authentication: String,
}

#[derive(Debug, Serialize)]
pub struct EffectiveDns {
    pub enhanced_mode: String,
    pub plain_servers: Vec<String>,
    pub failed_servers: Vec<String>,
    pub encrypted_servers: Vec<EffectiveEncryptedDns>,
    pub skip_certificate_verification: bool,
    pub follow_outbound: bool,
    pub read_etc_hosts: bool,
    pub ipv6: bool,
    pub static_hosts: BTreeMap<String, Vec<String>>,
    pub domain_servers: BTreeMap<String, Vec<String>>,
    pub always_real_ip: Vec<String>,
    pub fake_ip_enabled: bool,
    pub hijack_listeners: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct EffectiveEncryptedDns {
    pub kind: String,
    pub endpoint: String,
}

#[derive(Debug, Serialize)]
pub struct EffectiveOutbound {
    pub name: String,
    #[serde(rename = "type")]
    pub type_name: String,
    pub runtime_status: CapabilityStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    pub authentication: String,
    pub parameters: BTreeMap<String, String>,
}

#[derive(Debug, Serialize)]
pub struct EffectiveGroup {
    pub name: String,
    #[serde(rename = "type")]
    pub type_name: String,
    pub members: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selected_member: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub underlying_proxy: Option<String>,
    pub interval_ms: u64,
    pub timeout_ms: Option<u64>,
    pub tolerance_ms: u64,
    pub evaluate_before_use: bool,
    pub persistent: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub test_url: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub policy_priority: Vec<EffectiveSmartPriority>,
}

#[derive(Debug, Serialize)]
pub struct EffectiveSmartPriority {
    pub pattern: String,
    pub adjustment: f64,
}

#[derive(Debug, Serialize)]
pub struct EffectiveRule {
    pub index: usize,
    #[serde(rename = "type")]
    pub type_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
    pub flags: Vec<String>,
    pub parameters: BTreeMap<String, String>,
    pub origin: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
}

#[derive(Debug, Serialize)]
pub struct EffectiveProviders {
    pub policy: Vec<EffectivePolicyProvider>,
    pub rules: Vec<EffectiveRuleProvider>,
}

#[derive(Debug, Serialize)]
pub struct EffectivePolicyProvider {
    pub group: String,
    pub source_kind: String,
    pub source: String,
    pub update_interval_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub filter: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name_prefix: Option<String>,
    pub modifier_configured: bool,
    pub load: String,
}

#[derive(Debug, Serialize)]
pub struct EffectiveRuleProvider {
    #[serde(rename = "type")]
    pub type_name: String,
    pub source_kind: String,
    pub source: String,
    pub policy: String,
    pub load: String,
}

#[derive(Debug, Serialize)]
pub struct EffectiveRuntime {
    pub log_level: String,
    pub ipv6: bool,
    pub read_etc_hosts: bool,
    pub use_local_host_item_for_proxy: bool,
    pub max_connections: usize,
    pub max_control_connections: usize,
    pub tcp_idle_timeout_ms: u64,
    pub udp_session_idle_timeout_ms: u64,
    pub udp_policy_not_supported_behaviour: String,
    pub udp_priority: bool,
    pub icmp_forwarding: bool,
    pub shutdown_deadline_ms: u64,
    pub dial_timeout_ms: u64,
    pub proxy_restricted_to_lan: bool,
    pub gateway_restricted_to_lan: bool,
    pub exclude_simple_hostnames: bool,
    pub set_system_socks_proxy: bool,
    pub skip_proxy: Vec<String>,
    pub show_error_page: bool,
    pub show_error_page_for_reject: bool,
    pub full_header_mode: bool,
    pub always_raw_tcp_hosts: Vec<String>,
    pub always_raw_tcp_keywords: Vec<String>,
    pub force_http_engine_hosts: Vec<String>,
    pub proxy_test_url: String,
    pub test_timeout_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub geoip_database: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asn_database: Option<String>,
    pub geoip_auto_update: bool,
}

pub fn effective_config(
    profile: &Profile,
    path: &Path,
    options: &EffectiveConfigOptions,
) -> Result<EffectiveConfig> {
    options.limits.validate()?;
    let general = GeneralSettings::from_profile(profile);
    let plan = ListenPlan::from_profile_and_startup(
        profile,
        &ListenerOverrides {
            host: options.listen.clone(),
            mixed_port: options.mixed_port,
            disable_default_mixed_listener: options.disable_default_mixed_listener,
            http_port: options.http_port,
            socks_port: options.socks_port,
            api_port: options.api_port,
            api_host: options.api_listen.clone(),
            api_token: options.api_token.clone(),
            disable_control_listener: options.disable_control_listener,
            control_socket: options.control_socket,
            disable_control_web_dashboard: options.disable_control_web_dashboard,
            disable_control_tls: options.disable_control_tls,
            wifi_access: options.wifi_access,
            wifi_http_port: options.wifi_http_port,
            wifi_socks_port: options.wifi_socks_port,
        },
    );
    plan.validate_security(
        options.proxy_auth.is_some(),
        general.proxy_restricted_to_lan,
    )?;
    let dns = DnsConfig::from_general(profile, &general);
    let groups = compile_groups(profile)?;
    validate_selections(&groups, &options.selects)?;
    let rule_report = expand_rules(profile, path)?;

    Ok(EffectiveConfig {
        schema_version: EFFECTIVE_CONFIG_SCHEMA_VERSION,
        profile: path.display().to_string(),
        directories: EffectiveDirectories {
            cache: options.directories.cache_dir.display().to_string(),
            state: options.directories.state_dir.display().to_string(),
            runtime: options.directories.runtime_dir.display().to_string(),
        },
        listeners: effective_listeners(
            &plan,
            profile,
            options.proxy_auth.is_some(),
            options.mtproto_port,
        )?,
        dns: effective_dns(&dns),
        outbounds: effective_outbounds(profile)?,
        groups: effective_groups(&groups, &options.selects),
        rules: effective_rules(&rule_report),
        providers: EffectiveProviders {
            policy: effective_policy_providers(&groups),
            rules: effective_rule_providers(profile),
        },
        runtime: effective_runtime(&general, &options.limits),
    })
}

fn effective_listeners(
    plan: &ListenPlan,
    profile: &Profile,
    shared_auth: bool,
    mtproto_port: Option<u16>,
) -> Result<Vec<EffectiveListener>> {
    let mut listeners: Vec<_> = plan
        .data_addrs()
        .into_iter()
        .map(|(address, kind)| EffectiveListener {
            kind: kind.into(),
            address: address.to_string(),
            authentication: listener_authentication(kind, address, plan, shared_auth).into(),
        })
        .collect();
    if let Some(port) = plan.api_port {
        listeners.push(EffectiveListener {
            kind: if plan.api_tls {
                "control-api-tls"
            } else {
                "control-api"
            }
            .into(),
            address: format_host_port(&plan.api_host, port),
            authentication: if plan.has_api_password() {
                "password"
            } else {
                "none"
            }
            .into(),
        });
    }
    if let Some(config) = crate::runtime::inbound::mtproto::MtprotoConfig::from_profile_with_port(
        profile,
        mtproto_port,
    )? {
        listeners.push(EffectiveListener {
            kind: "mtproto".into(),
            address: config.listen_addr()?.to_string(),
            authentication: "secret".into(),
        });
    }
    listeners.extend(
        crate::profile::parse_port_forwarding(profile)?
            .into_iter()
            .map(|config| EffectiveListener {
                kind: "port-forward".into(),
                address: config.listen.to_string(),
                authentication: "none".into(),
            }),
    );
    Ok(listeners)
}

fn listener_authentication(
    kind: &str,
    address: std::net::SocketAddr,
    plan: &ListenPlan,
    shared_auth: bool,
) -> &'static str {
    if shared_auth {
        return match kind {
            "mixed" => "http-basic+socks5-username-password",
            "http" | "wifi-http" => "basic",
            "socks" | "wifi-socks" => "username-password",
            _ => "none",
        };
    }
    if (kind == "wifi-http" && plan.has_wifi_http_auth())
        || (kind == "http"
            && plan
                .http_credentials()
                .iter()
                .any(|(authenticated, _)| *authenticated == address))
    {
        "basic"
    } else {
        "none"
    }
}

fn effective_dns(config: &DnsConfig) -> EffectiveDns {
    let mut plain_servers: Vec<_> = config.servers.iter().map(ToString::to_string).collect();
    plain_servers.sort();
    let mut failed_servers = config
        .failed_servers
        .iter()
        .map(|server| match server {
            crate::runtime::dns::DnsFallbackUpstream::Udp(address) => address.to_string(),
            crate::runtime::dns::DnsFallbackUpstream::Tcp { host, port } => {
                format!("tcp://{}", format_host_port(&redact_endpoint(host), *port))
            }
        })
        .collect::<Vec<_>>();
    failed_servers.sort();
    let encrypted_servers = config
        .encrypted
        .iter()
        .map(|server| match server {
            EncryptedUpstream::Tcp { host, port } => EffectiveEncryptedDns {
                kind: "tcp".into(),
                endpoint: format!("tcp://{}", format_host_port(&redact_endpoint(host), *port)),
            },
            EncryptedUpstream::Doh { url } => EffectiveEncryptedDns {
                kind: "doh".into(),
                endpoint: redact_url(url),
            },
            EncryptedUpstream::Doh3 { url } => EffectiveEncryptedDns {
                kind: "doh3".into(),
                endpoint: redact_url(url),
            },
            EncryptedUpstream::Dot { addr, sni } => EffectiveEncryptedDns {
                kind: "dot".into(),
                endpoint: format!(
                    "tls://{}",
                    format_host_port(&redact_endpoint(sni), addr.port())
                ),
            },
            EncryptedUpstream::Doq { host, port } => EffectiveEncryptedDns {
                kind: "doq".into(),
                endpoint: format!("quic://{}", format_host_port(&redact_endpoint(host), *port)),
            },
        })
        .collect();
    let static_hosts = config
        .static_hosts
        .iter()
        .map(|(host, addresses)| {
            let mut addresses: Vec<_> = addresses.iter().map(ToString::to_string).collect();
            addresses.sort();
            (host.clone(), addresses)
        })
        .collect();
    let domain_servers = config
        .domain_servers
        .iter()
        .map(|(host, servers)| {
            let mut servers: Vec<_> = servers.iter().map(ToString::to_string).collect();
            servers.sort();
            (host.clone(), servers)
        })
        .collect();
    let mut hijack_listeners: Vec<_> = config
        .hijack_binds
        .iter()
        .map(ToString::to_string)
        .collect();
    hijack_listeners.sort();

    EffectiveDns {
        enhanced_mode: config.enhanced_mode().into(),
        plain_servers,
        failed_servers,
        encrypted_servers,
        skip_certificate_verification: config.skip_cert_verify,
        follow_outbound: config.follow_outbound,
        read_etc_hosts: config.read_etc_hosts,
        ipv6: config.ipv6,
        static_hosts,
        domain_servers,
        always_real_ip: host_list_strings(&config.always_real_ip),
        fake_ip_enabled: config.fake_ip_enabled,
        hijack_listeners,
    }
}

fn effective_outbounds(profile: &Profile) -> Result<Vec<EffectiveOutbound>> {
    let statuses: HashMap<String, CapabilityStatus> = capability_registry(profile)
        .into_iter()
        .filter(|finding| finding.category == CapabilityCategory::ProxyType)
        .filter_map(|finding| finding.subject.map(|subject| (subject, finding.status)))
        .collect();
    let mut outbounds = Vec::new();
    for section in profile.sections_named("Proxy") {
        for entry in &section.entries {
            let Entry::Named { name, body, .. } = entry else {
                continue;
            };
            let parsed = parse_proxy_body(body)
                .map_err(anyhow::Error::msg)
                .with_context(|| format!("proxy `{name}`"))?;
            let mut parameters = BTreeMap::new();
            let mut has_credentials = false;
            if let Some(username) = parsed.positional.first() {
                let username = redact_parameter("username", username);
                has_credentials |= username == REDACTED;
                parameters.insert("username".into(), username);
            }
            if parsed.positional.len() > 1 {
                parameters.insert("password".into(), REDACTED.into());
                has_credentials = true;
            }
            if parsed.positional.len() > 2 {
                parameters.insert("additional-positional".into(), REDACTED.into());
                has_credentials = true;
            }
            for (key, value) in parsed.params {
                let key = key.to_ascii_lowercase();
                if parsed.type_name.eq_ignore_ascii_case("anytls") && key == "obfs-uri" {
                    has_credentials = true;
                    parameters.insert(key, REDACTED.into());
                    continue;
                }
                if is_sensitive_value(&key, &value) {
                    has_credentials = true;
                }
                parameters.insert(key.clone(), redact_parameter(&key, &value));
            }
            outbounds.push(EffectiveOutbound {
                name: name.clone(),
                type_name: parsed.type_name.to_ascii_lowercase(),
                runtime_status: statuses
                    .get(name)
                    .copied()
                    .unwrap_or(CapabilityStatus::Unsupported),
                server: parsed.server.map(|server| redact_endpoint(&server)),
                port: parsed.port,
                authentication: if has_credentials {
                    "configured"
                } else {
                    "none"
                }
                .into(),
                parameters,
            });
        }
    }
    outbounds.sort_by(|left, right| left.name.cmp(&right.name));
    Ok(outbounds)
}

fn compile_groups(profile: &Profile) -> Result<HashMap<String, GroupDef>> {
    let leaf_names = crate::runtime::policy::declared_proxy_names(profile);
    let mut groups = HashMap::new();
    for section in profile.sections_named("Proxy Group") {
        for entry in &section.entries {
            let Entry::Named { name, body, .. } = entry else {
                continue;
            };
            let parsed = parse_group_body(body)
                .map_err(anyhow::Error::msg)
                .with_context(|| format!("proxy group `{name}`"))?;
            let group = group_def_from_parsed(name, &parsed, &leaf_names)?;
            groups.insert(name.clone(), group);
        }
    }
    crate::runtime::policy::expand_group_definitions(&mut groups)?;
    Ok(groups)
}

fn validate_selections(
    groups: &HashMap<String, GroupDef>,
    selections: &[(String, String)],
) -> Result<()> {
    for (group_name, member) in selections {
        let group = groups
            .values()
            .find(|group| group.name == *group_name)
            .with_context(|| format!("unknown group `{group_name}`"))?;
        if !group.kind.supports_manual_selection() {
            bail!(
                "policy group `{}` ({}) does not support manual selection",
                group.name,
                group.kind.as_str()
            );
        }
        if !group.members.iter().any(|candidate| candidate == member)
            && !group
                .default_member
                .as_ref()
                .is_some_and(|candidate| candidate == member)
        {
            bail!("`{member}` is not a member of group `{group_name}`");
        }
    }
    Ok(())
}

fn effective_groups(
    groups: &HashMap<String, GroupDef>,
    selections: &[(String, String)],
) -> Vec<EffectiveGroup> {
    let mut groups: Vec<_> = groups
        .values()
        .map(|group| {
            let override_member = selections
                .iter()
                .rev()
                .find(|(name, _)| name == &group.name)
                .map(|(_, member)| member.clone());
            let selected_member = if group.members.is_empty() && group.default_member.is_none() {
                Some("SUBSTITUTE".into())
            } else {
                match group.kind {
                    GroupKind::Select
                    | GroupKind::Subnet
                    | GroupKind::Other
                    | GroupKind::UrlTest
                    | GroupKind::Fallback
                    | GroupKind::LoadBalance
                    | GroupKind::Smart => override_member
                        .or_else(|| group.default_member.clone())
                        .or_else(|| group.members.first().cloned()),
                }
            };
            EffectiveGroup {
                name: group.name.clone(),
                type_name: group_kind_name(group.kind).into(),
                members: group.members.clone(),
                selected_member,
                underlying_proxy: group.underlying.clone(),
                interval_ms: duration_ms(group.interval),
                timeout_ms: group.timeout.map(duration_ms),
                tolerance_ms: group.tolerance_ms,
                evaluate_before_use: group.evaluate_before_use,
                persistent: group.persistent,
                test_url: None,
                policy_priority: group
                    .smart_priorities
                    .iter()
                    .map(|rule| EffectiveSmartPriority {
                        pattern: rule.pattern.clone(),
                        adjustment: rule.adjustment,
                    })
                    .collect(),
            }
        })
        .collect();
    groups.sort_by(|left, right| left.name.cmp(&right.name));
    groups
}

fn expand_rules(profile: &Profile, path: &Path) -> Result<crate::profile::ExpandReport> {
    let base_dir = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let report = expand_profile_rules(
        profile,
        &ExpandOptions {
            base_dir: base_dir.to_path_buf(),
            expand_local: true,
            max_depth: 16,
            remote_texts: HashMap::new(),
            ..Default::default()
        },
    );
    let errors: Vec<_> = report
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.severity == Severity::Error)
        .map(|diagnostic| diagnostic.message.clone())
        .collect();
    if !errors.is_empty() {
        bail!("effective rule expansion failed: {}", errors.join("; "));
    }
    Ok(report)
}

fn effective_rules(report: &crate::profile::ExpandReport) -> Vec<EffectiveRule> {
    report
        .rules
        .iter()
        .enumerate()
        .map(|(index, expanded)| {
            let rule = &expanded.rule;
            let mut parameters = BTreeMap::new();
            for (key, value) in &rule.params {
                let key = key.to_ascii_lowercase();
                parameters.insert(key.clone(), redact_parameter(&key, value));
            }
            EffectiveRule {
                index: index + 1,
                type_name: rule.rtype.to_ascii_uppercase(),
                value: rule
                    .value
                    .as_deref()
                    .map(|value| redact_rule_value(&rule.rtype, value)),
                policy: rule.policy.clone(),
                flags: rule.flags.clone(),
                parameters,
                origin: redact_origin(&expanded.origin),
                source: expanded.file.as_ref().map(display_path),
                line: expanded.line,
            }
        })
        .collect()
}

fn effective_policy_providers(groups: &HashMap<String, GroupDef>) -> Vec<EffectivePolicyProvider> {
    let mut providers: Vec<_> = groups
        .values()
        .filter_map(|group| {
            let source = group.policy_path.as_deref()?;
            Some(EffectivePolicyProvider {
                group: group.name.clone(),
                source_kind: if remote_cache::looks_like_url(source) {
                    "remote"
                } else {
                    "local"
                }
                .into(),
                source: display_resource_if_url(source),
                update_interval_ms: group.policy_path_update_interval.map_or(0, duration_ms),
                filter: group.policy_regex_filter.clone(),
                name_prefix: group.external_policy_name_prefix.clone(),
                modifier_configured: group.external_policy_modifier.is_some(),
                load: "startup-or-reload".into(),
            })
        })
        .collect();
    providers.sort_by(|left, right| left.group.cmp(&right.group));
    providers
}

fn effective_rule_providers(profile: &Profile) -> Vec<EffectiveRuleProvider> {
    let inline_names: BTreeSet<_> = profile
        .sections_named("Ruleset")
        .filter_map(|section| section.arg.as_deref())
        .map(|name| name.to_ascii_lowercase())
        .collect();
    let mut providers = Vec::new();
    let rule_sections = profile
        .sections_named("Rule")
        .chain(profile.sections_named("Sub Rule"));
    for section in rule_sections {
        for entry in &section.entries {
            let Entry::List { value, .. } = entry else {
                continue;
            };
            let Ok(rule) = parse_rule_line(value) else {
                continue;
            };
            if !matches!(
                rule.rtype.to_ascii_uppercase().as_str(),
                "RULE-SET" | "DOMAIN-SET"
            ) {
                continue;
            }
            let Some(source) = rule.value else {
                continue;
            };
            let (source_kind, load) = if remote_cache::looks_like_url(&source) {
                ("remote", "startup-or-reload")
            } else if BUILTIN_RULESETS
                .iter()
                .any(|builtin| builtin.eq_ignore_ascii_case(&source))
            {
                ("builtin", "builtin")
            } else if inline_names.contains(&source.to_ascii_lowercase()) {
                ("inline", "expanded")
            } else {
                ("local", "expanded")
            };
            providers.push(EffectiveRuleProvider {
                type_name: rule.rtype.to_ascii_uppercase(),
                source_kind: source_kind.into(),
                source: display_resource_if_url(&source),
                policy: rule.policy.unwrap_or_default(),
                load: load.into(),
            });
        }
    }
    for section in profile.sections_named("Host") {
        for entry in &section.entries {
            let name = match entry {
                Entry::Named { name, .. } | Entry::KeyValue { key: name, .. } => name,
                _ => continue,
            };
            let Some((set_type, source)) = crate::profile::host_set_reference(name) else {
                continue;
            };
            let (source_kind, load) = if remote_cache::looks_like_url(source) {
                ("remote", "startup-or-reload")
            } else if BUILTIN_RULESETS
                .iter()
                .any(|builtin| builtin.eq_ignore_ascii_case(source))
            {
                ("builtin", "builtin")
            } else if inline_names.contains(&source.to_ascii_lowercase()) {
                ("inline", "expanded")
            } else {
                ("local", "expanded")
            };
            providers.push(EffectiveRuleProvider {
                type_name: format!("HOST-{set_type}"),
                source_kind: source_kind.into(),
                source: display_resource_if_url(source),
                policy: String::new(),
                load: load.into(),
            });
        }
    }
    providers
}

fn effective_runtime(general: &GeneralSettings, limits: &RuntimeLimits) -> EffectiveRuntime {
    let dial = outbound::DialOptions::default();
    EffectiveRuntime {
        log_level: log_level_name(general.loglevel).into(),
        ipv6: general.ipv6,
        read_etc_hosts: general.read_etc_hosts,
        use_local_host_item_for_proxy: general.use_local_host_item_for_proxy,
        max_connections: limits.max_connections,
        max_control_connections: limits.max_control_connections,
        tcp_idle_timeout_ms: duration_ms(limits.tcp_idle_timeout),
        udp_session_idle_timeout_ms: duration_ms(limits.udp_session_idle_timeout),
        udp_policy_not_supported_behaviour: general
            .udp_policy_not_supported_behaviour
            .as_str()
            .into(),
        udp_priority: general.udp_priority,
        icmp_forwarding: general.icmp_forwarding,
        shutdown_deadline_ms: duration_ms(limits.shutdown_deadline),
        dial_timeout_ms: duration_ms(dial.timeout),
        proxy_restricted_to_lan: general.proxy_restricted_to_lan,
        gateway_restricted_to_lan: general.gateway_restricted_to_lan,
        exclude_simple_hostnames: general.exclude_simple_hostnames,
        set_system_socks_proxy: general.set_system_socks_proxy,
        skip_proxy: general
            .skip_proxy
            .iter()
            .map(SkipPattern::to_config_string)
            .collect(),
        show_error_page: general.show_error_page,
        show_error_page_for_reject: general.show_error_page_for_reject,
        full_header_mode: general.full_header_mode,
        always_raw_tcp_hosts: host_list_strings(&general.always_raw_tcp_hosts),
        always_raw_tcp_keywords: general.always_raw_tcp_keywords.clone(),
        force_http_engine_hosts: host_list_strings(&general.force_http_engine_hosts),
        proxy_test_url: redact_if_url(general.effective_proxy_test_url()),
        test_timeout_ms: duration_ms(general.test_timeout),
        geoip_database: general
            .geoip_maxmind_url
            .as_deref()
            .map(display_resource_if_url),
        asn_database: general
            .asn_maxmind_url
            .as_deref()
            .map(display_resource_if_url),
        geoip_auto_update: !general.disable_geoip_db_auto_update,
    }
}

fn group_kind_name(kind: GroupKind) -> &'static str {
    match kind {
        GroupKind::Select => "select",
        GroupKind::UrlTest => "url-test",
        GroupKind::Fallback => "fallback",
        GroupKind::LoadBalance => "load-balance",
        GroupKind::Smart => "smart",
        GroupKind::Subnet => "subnet",
        GroupKind::Other => "other",
    }
}

fn log_level_name(level: LogLevel) -> &'static str {
    match level {
        LogLevel::Verbose => "verbose",
        LogLevel::Info => "info",
        LogLevel::Notify => "notify",
        LogLevel::Warning => "warning",
    }
}

fn host_list_strings(list: &HostList) -> Vec<String> {
    list.entries
        .iter()
        .map(|entry| {
            let mut value = entry.pattern.to_config_string();
            if entry.exclude {
                value.insert(0, '-');
            }
            if let Some(port) = entry.port {
                value = if value.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv6()) {
                    format!("[{value}]:{port}")
                } else {
                    format!("{value}:{port}")
                };
            }
            value
        })
        .collect()
}

pub(crate) fn redact_profile_text(text: &str) -> String {
    let mut general = false;
    let mut keystore = false;
    text.lines()
        .map(|line| {
            let trimmed = crate::profile::strip_inline_comment(line.trim()).0.trim();
            if let Some(name) = trimmed
                .strip_prefix('[')
                .and_then(|rest| rest.strip_suffix(']'))
            {
                general = name.trim().eq_ignore_ascii_case("General");
                keystore = name.trim().eq_ignore_ascii_case("Keystore");
            }
            let line = general
                .then(|| redact_general_credentials(line))
                .flatten()
                .unwrap_or_else(|| redact_profile_line(line));
            if keystore {
                // Keystore material may be an unprotected private key.
                redact_inline_assignment(&line, "base64")
            } else {
                line
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Masks the credential of a `[General]` key that carries one. Listen
/// addresses stay readable; a trailing comment is dropped because it may
/// repeat the credential.
fn redact_general_credentials(line: &str) -> Option<String> {
    let code = crate::profile::strip_inline_comment(line).0.trim_end();
    let eq = code.find('=')?;
    let value = &code[eq + 1..];
    let prefix = &code[..eq + 1 + value.len() - value.trim_start().len()];
    let value = value.trim_start();
    let masked = match code[..eq].trim().to_ascii_lowercase().as_str() {
        "http-api" | "external-controller-access" => match value.rfind('@') {
            Some(at) => format!("{REDACTED}{}", &value[at..]),
            None => value.to_owned(),
        },
        "http-listen" | "socks5-listen" => value
            .split(',')
            .map(|entry| match entry.rfind('@') {
                Some(at) => {
                    let lead = &entry[..entry.len() - entry.trim_start().len()];
                    format!("{lead}{REDACTED}{}", &entry[at..])
                }
                None => entry.to_owned(),
            })
            .collect::<Vec<_>>()
            .join(","),
        "wifi-access-http-auth" if !value.is_empty() => REDACTED.to_owned(),
        _ => return None,
    };
    Some(format!("{prefix}{masked}"))
}

fn redact_profile_line(line: &str) -> String {
    let mut redacted = line.to_string();
    for key in [
        "password",
        "passwd",
        "psk",
        "preshared-key",
        "token",
        "uuid",
        "reality-short-id",
        "private-key",
        "secret",
        "authorization",
        // A [MITM] CA archive holds the CA's private key.
        "ca-p12",
        "passphrase",
        // Tailscale and TrustTunnel keys, and the TrustTunnel admission prefix.
        "auth-key",
        "client-random-prefix",
    ] {
        redacted = redact_inline_assignment(&redacted, key);
    }
    if remote_cache::looks_like_url(line) || line.to_ascii_lowercase().contains("managed-config") {
        return remote_cache::redact_remote_url(&redacted);
    }
    redacted
}

/// Masks the value of every `key=value` assignment whose key ends with `key`
/// in `line`, including `key = value` with spaces around `=`. A prefixed key
/// such as `shadow-tls-password` is masked too; `private-key-keystore-name`
/// is not, because `-` rather than `=` follows `private-key`. A quoted value
/// runs to its closing quote, past backslash-escaped quotes. An assignment
/// inside quoted text, such as a script argument, masks the rest of that
/// text. Otherwise a value ends at a comma or whitespace, or at `)` inside a
/// parenthesised list such as a WireGuard peer.
fn redact_inline_assignment(line: &str, key: &str) -> String {
    let lower = line.to_ascii_lowercase();
    let mut redacted = String::with_capacity(line.len());
    let mut copied = 0;
    let mut search = 0;
    while let Some(found) = lower[search..].find(key) {
        search += found + key.len();
        let Some(after_eq) = line[search..]
            .trim_start_matches([' ', '\t'])
            .strip_prefix('=')
        else {
            continue;
        };
        let value_at = line.len() - after_eq.trim_start_matches([' ', '\t']).len();
        let value = &line[value_at..];
        let (enclosing, listed) = assignment_context(line, value_at);
        let end = if let Some(open) = enclosing {
            closing_quote(line, open).unwrap_or(line.len())
        } else if value.starts_with('"') {
            closing_quote(line, value_at).map_or(line.len(), |index| index + 1)
        } else {
            let ends: &[char] = if listed {
                &[',', ' ', '\t', ')']
            } else {
                &[',', ' ', '\t']
            };
            value
                .find(ends)
                .map_or(line.len(), |index| value_at + index)
        };
        if end == value_at {
            continue;
        }
        redacted.push_str(&line[copied..value_at]);
        redacted.push_str("<redacted>");
        copied = end;
        search = end;
    }
    redacted.push_str(&line[copied..]);
    redacted
}

/// Returns where `at` sits in `line`: the opening quote of the quoted text
/// that contains it, if any, and whether it is inside a parenthesised list.
/// Parentheses count only after the line's first `=`, so one in a name does
/// not open a list, and neither do those inside quotes.
fn assignment_context(line: &str, at: usize) -> (Option<usize>, bool) {
    let mut quote = None;
    let mut escaped = false;
    let mut declared = false;
    let mut depth = 0usize;
    for (index, byte) in line.bytes().enumerate().take(at) {
        if quote.is_some() {
            match byte {
                _ if escaped => escaped = false,
                b'\\' => escaped = true,
                b'"' => quote = None,
                _ => {}
            }
            continue;
        }
        match byte {
            b'"' => quote = Some(index),
            b'=' => declared = true,
            b'(' if declared => depth += 1,
            b')' if declared => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    (quote, depth > 0)
}

/// Returns the index of the quote that closes the quoted text opening at
/// `open`, skipping backslash-escaped characters.
fn closing_quote(line: &str, open: usize) -> Option<usize> {
    let mut escaped = false;
    for (index, byte) in line.bytes().enumerate().skip(open + 1) {
        match byte {
            _ if escaped => escaped = false,
            b'\\' => escaped = true,
            b'"' => return Some(index),
            _ => {}
        }
    }
    None
}

fn redact_parameter(key: &str, value: &str) -> String {
    if is_sensitive_value(key, value) {
        REDACTED.into()
    } else {
        redact_if_url(value)
    }
}

fn is_sensitive_value(key: &str, value: &str) -> bool {
    is_sensitive_key(key) || looks_like_uuid(value) || contains_inline_secret(value)
}

fn is_sensitive_key(key: &str) -> bool {
    let key = key.to_ascii_lowercase().replace('_', "-");
    key.contains("password")
        || key == "psk"
        || key.ends_with("-psk")
        || key.contains("token")
        || key.contains("private-key")
        || key.contains("secret")
        || key == "uuid"
        || key == "reality-short-id"
        || key.contains("headers")
        || key.contains("authorization")
        || key.contains("cookie")
        || key == "args"
        || key.ends_with("-auth")
        || key.contains("auth-key")
        // A TrustTunnel endpoint admits clients by this prefix.
        || key == "client-random-prefix"
}

fn contains_inline_secret(value: &str) -> bool {
    let value = value.to_ascii_lowercase();
    [
        "token=",
        "password=",
        "passwd=",
        "psk=",
        "private-key=",
        "authorization:",
        "bearer ",
        "cookie:",
    ]
    .iter()
    .any(|marker| value.contains(marker))
}

fn looks_like_uuid(value: &str) -> bool {
    let value = value.trim();
    value.len() == 36
        && value.as_bytes().get(8) == Some(&b'-')
        && value.as_bytes().get(13) == Some(&b'-')
        && value.as_bytes().get(18) == Some(&b'-')
        && value.as_bytes().get(23) == Some(&b'-')
        && value
            .chars()
            .all(|character| character == '-' || character.is_ascii_hexdigit())
}

fn redact_rule_value(rule_type: &str, value: &str) -> String {
    if matches!(
        rule_type.to_ascii_uppercase().as_str(),
        "RULE-SET" | "DOMAIN-SET"
    ) {
        return display_resource_if_url(value);
    }
    if rule_type.eq_ignore_ascii_case("URL-REGEX")
        || contains_inline_secret(value)
        || looks_like_uuid(value)
    {
        REDACTED.into()
    } else {
        redact_if_url(value)
    }
}

fn redact_endpoint(value: &str) -> String {
    if value.contains('@') || contains_inline_secret(value) || looks_like_uuid(value) {
        REDACTED.into()
    } else {
        redact_if_url(value)
    }
}

fn redact_if_url(value: &str) -> String {
    if remote_cache::looks_like_url(value) {
        redact_url(value)
    } else {
        value.to_string()
    }
}

fn display_resource_if_url(value: &str) -> String {
    if remote_cache::looks_like_url(value) {
        remote_cache::display_remote_resource(value)
    } else {
        value.to_string()
    }
}

fn redact_url(value: &str) -> String {
    remote_cache::redact_remote_url(value)
}

fn redact_origin(origin: &str) -> String {
    origin
        .strip_prefix("remote:")
        .map(|url| format!("remote:{}", display_resource_if_url(url)))
        .unwrap_or_else(|| origin.to_string())
}

fn format_host_port(host: &str, port: u16) -> String {
    let host = host.trim_matches(['[', ']']);
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn duration_ms(duration: std::time::Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

fn display_path(path: impl AsRef<Path>) -> String {
    path.as_ref().display().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{ParseOptions, parse_file};
    use std::path::PathBuf;

    #[test]
    fn yaml_group_members_follow_declaration_order_in_preview_and_runtime() {
        let profile = crate::profile::parse_str(
            r#"proxies:
  - {name: mock-z, type: http, server: 192.0.2.1, port: 80}
  - {name: mock-a, type: http, server: 192.0.2.2, port: 80}
  - {name: mock-b, type: http, server: 192.0.2.3, port: 80}
proxy-groups:
  - {name: mock-group, type: select, proxies: [mock-b], include-all-proxies: true}
rules: ["MATCH,mock-group"]
"#,
            &ParseOptions {
                yaml_config: true,
                ..Default::default()
            },
        )
        .unwrap();
        let expected = ["mock-b", "mock-z", "mock-a"];
        assert_eq!(
            compile_groups(&profile).unwrap()["mock-group"].members,
            expected
        );
        let table = crate::runtime::policy::PolicyTable::from_profile(&profile).unwrap();
        assert_eq!(table.find_group("mock-group").unwrap().members, expected);
    }

    #[test]
    fn effective_http_listener_authentication_is_per_address_and_redacted() {
        let profile = crate::profile::parse_str("[General]\nhttp-listen=mock-secret@127.0.0.1:18080,127.0.0.1:18081\n[Rule]\nFINAL,DIRECT\n", &ParseOptions::default()).unwrap();
        let plan = ListenPlan::from_profile_and_overrides(&profile, None, None, None, None, None);
        let listeners = effective_listeners(&plan, &profile, false, None).unwrap();
        assert_eq!(listeners[0].authentication, "basic");
        assert_eq!(listeners[1].authentication, "none");
        assert!(
            !serde_json::to_string(&listeners)
                .unwrap()
                .contains("mock-secret")
        );
        let shared = effective_listeners(&plan, &profile, true, None).unwrap();
        assert!(
            shared
                .iter()
                .all(|listener| listener.authentication == "basic")
        );
    }

    #[test]
    fn profile_text_masks_general_credentials_and_keeps_addresses() {
        let text = "[General]\n\
            http-api = mock-secret@127.0.0.1:6170 # mock-secret\n\
            external-controller-access=mock-secret@0.0.0.0:6171\n\
            http-listen = mock-user:mock-pass@0.0.0.0:18080, 127.0.0.1:18081,mock-secret@[::]:18082\n\
            socks5-listen = 127.0.0.1:18083 // local only\n\
            wifi-access-http-auth = mock-user:mock-pass\n\
            loglevel = notify # kept\n\
            [Proxy]\n\
            http-api-node = http, 192.0.2.1, 8080, username=mock-user, password=mock-pass\n\
            [Rule]\n\
            FINAL,DIRECT";
        let redacted = redact_profile_text(text);
        assert!(!redacted.contains("mock-secret"), "{redacted}");
        assert!(!redacted.contains("mock-pass"), "{redacted}");
        assert_eq!(
            redacted.lines().collect::<Vec<_>>()[1..6],
            [
                "http-api = <redacted>@127.0.0.1:6170",
                "external-controller-access=<redacted>@0.0.0.0:6171",
                "http-listen = <redacted>@0.0.0.0:18080, 127.0.0.1:18081,<redacted>@[::]:18082",
                "socks5-listen = 127.0.0.1:18083",
                "wifi-access-http-auth = <redacted>",
            ]
        );
        assert!(redacted.contains("loglevel = notify # kept"));
        assert!(redacted.contains("username=mock-user, password=<redacted>"));
        assert_eq!(
            redact_profile_text("[Proxy]\nhttp-listen = mock-secret@example.test"),
            "[Proxy]\nhttp-listen = mock-secret@example.test"
        );
    }

    #[test]
    fn effective_config_respects_default_mixed_suppression() {
        let profile = crate::profile::parse_str(
            "[General]\nhttp-api=mock-secret@127.0.0.1:18080\n[Rule]\nFINAL,DIRECT\n",
            &ParseOptions::default(),
        )
        .unwrap();
        let path = Path::new("profile.example.test.conf");
        let default = effective_config(&profile, path, &EffectiveConfigOptions::default()).unwrap();
        assert!(
            default
                .listeners
                .iter()
                .any(|listener| listener.kind == "mixed")
        );
        let suppressed = effective_config(
            &profile,
            path,
            &EffectiveConfigOptions {
                disable_default_mixed_listener: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(suppressed.listeners.len(), 1);
        assert_eq!(suppressed.listeners[0].kind, "control-api");
    }

    #[test]
    fn sensitive_keys_are_redacted() {
        for key in [
            "password",
            "shadow-tls-password",
            "psk",
            "token",
            "private-key",
            "uuid",
            "reality-short-id",
            "ws-headers",
            "args",
            "auth-key",
            "client-random-auth-key",
            "client-random-prefix",
        ] {
            assert_eq!(redact_parameter(key, "top-secret"), REDACTED);
        }
        assert_eq!(
            redact_parameter("username", "0233d11c-15a4-47d3-ade3-48ffca0ce119"),
            REDACTED
        );
        assert_eq!(
            redact_parameter("ws-path", "/socket?token=top-secret"),
            REDACTED
        );
        assert_eq!(
            redact_profile_text("[Proxy]\nMock = vless, 192.0.2.1, 443, reality-short-id=0102"),
            "[Proxy]\nMock = vless, 192.0.2.1, 443, reality-short-id=<redacted>"
        );
        assert_eq!(
            redact_profile_text(
                "[Proxy]\nMock = trust-tunnel, 192.0.2.1, 443, client-random-prefix=a1b2/ff00"
            ),
            "[Proxy]\nMock = trust-tunnel, 192.0.2.1, 443, client-random-prefix=<redacted>"
        );
    }

    #[test]
    fn effective_dns_reports_dedicated_endpoints() {
        let config = DnsConfig {
            encrypted: vec![
                EncryptedUpstream::Tcp {
                    host: "dns.example".into(),
                    port: 5353,
                },
                EncryptedUpstream::Doq {
                    host: "2001:db8::53".into(),
                    port: 8853,
                },
                EncryptedUpstream::Doh3 {
                    url: "h3://dns.example/dns-query".into(),
                },
            ],
            ..Default::default()
        };
        let effective = effective_dns(&config);
        assert_eq!(effective.encrypted_servers.len(), 3);
        assert_eq!(effective.encrypted_servers[0].kind, "tcp");
        assert_eq!(
            effective.encrypted_servers[0].endpoint,
            "tcp://dns.example:5353"
        );
        assert_eq!(effective.encrypted_servers[1].kind, "doq");
        assert_eq!(
            effective.encrypted_servers[1].endpoint,
            "quic://[2001:db8::53]:8853"
        );
        assert_eq!(effective.encrypted_servers[2].kind, "doh3");
        assert_eq!(
            effective.encrypted_servers[2].endpoint,
            "h3://dns.example/REDACTED"
        );
    }

    #[test]
    fn effective_configuration_preserves_resources_and_redacts_credentials() {
        let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("testdata")
            .join("fixtures")
            .join("synthetic")
            .join("effective-config.conf");
        let profile = parse_file(&fixture, &ParseOptions::default()).unwrap();
        let config = effective_config(
            &profile,
            &fixture,
            &EffectiveConfigOptions {
                selects: vec![("Main".into(), "Direct".into())],
                directories: RuntimeDirectories {
                    cache_dir: PathBuf::from("/var/cache/spike"),
                    state_dir: PathBuf::from("/var/lib/spike"),
                    runtime_dir: PathBuf::from("/run/spike"),
                },
                ..Default::default()
            },
        )
        .unwrap();
        let actual = serde_json::to_string_pretty(&config).unwrap();
        for secret in [
            "control-secret",
            "wifi-secret",
            "dns-user",
            "dns-password",
            "dns-token",
            "positional-secret",
            "ss-secret",
            "snell-secret",
            "tuic-secret",
            "private-secret",
            "header-secret",
            "0233d11c-15a4-47d3-ade3-48ffca0ce119",
            "modifier-secret",
        ] {
            assert!(!actual.contains(secret), "effective JSON leaked `{secret}`");
        }
        for resource in [
            "https://geo.example/db?token=geoip-token",
            "https://provider-user:provider-password@provider.example/list?token=provider-token",
            "https://rules-user:rules-password@rules.example/rules-token",
        ] {
            assert!(
                actual.contains(resource),
                "effective JSON omitted resource identity `{resource}`"
            );
        }
        assert!(actual.contains(REDACTED));

        // JSON escapes Windows separators, so match the encoded fixture folder.
        let folder = format!(
            "{}{}",
            fixture.parent().unwrap().display(),
            std::path::MAIN_SEPARATOR
        );
        let folder = serde_json::to_string(&folder).unwrap();
        let normalized = actual.replace(
            folder.trim_matches('"'),
            "<workspace>/testdata/fixtures/synthetic/",
        );
        let expected = include_str!("../../../testdata/snapshots/effective-config.json").trim();
        assert_eq!(normalized, expected);
    }

    #[test]
    fn profile_text_masks_keystore_material_and_spaced_keys() {
        let text = "[Keystore]\n\
            mock-wg = type=wireguard-private-key, base64=bW9jay13Zy1rZXk=\n\
            mock-p12 = type=p12, base64=bW9jay1wMTI=, password=mock-pass\n\
            [WireGuard mock]\n\
            private-key = bW9jay1pbmxpbmU=\n\
            private-key-keystore-name = mock-wg\n\
            peer = (public-key = bW9jay1wdWI=, preshared-key = bW9jay1wc2s=), (public-key = bW9jay1wdWI=, preshared-key=bW9jay1wc2sy)\n\
            [Proxy]\n\
            mock-ssh = ssh, 192.0.2.1, 22, username=mock-user, private-key=mock-ssh-key\n\
            [Script]\n\
            mock = type=generic, script-path=mock.js, argument=base64=kept";
        let redacted = redact_profile_text(text);
        for secret in [
            "bW9jay13Zy1rZXk=",
            "bW9jay1wMTI=",
            "mock-pass",
            "bW9jay1pbmxpbmU=",
            "bW9jay1wc2s=",
            "bW9jay1wc2sy",
            "mock-ssh-key",
        ] {
            assert!(!redacted.contains(secret), "{secret} leaked:\n{redacted}");
        }
        assert!(redacted.contains("mock-wg = type=wireguard-private-key, base64=<redacted>"));
        assert!(redacted.contains("\nprivate-key = <redacted>\n"));
        assert!(redacted.contains("private-key-keystore-name = mock-wg"));
        assert!(redacted.contains(
            "peer = (public-key = bW9jay1wdWI=, preshared-key = <redacted>), (public-key = bW9jay1wdWI=, preshared-key=<redacted>)\n"
        ));
        assert!(redacted.contains("argument=base64=kept"));
    }

    #[test]
    fn profile_text_masks_prefixed_quoted_and_mixed_case_keys() {
        let text = "[KEYSTORE]\n\
            # mock-old = type=p12, Base64 = bW9jay1jb21tZW50\n\
            mock-p12 = type=p12, Base64 = bW9jay11cHBlcg== # mock-note\n\
            [Proxy]\n\
            mock-snell = snell, 192.0.2.1, 443, psk=mock-psk, shadow-tls-password=mock-shadow-secret\n\
            mock-hy = hysteria2, 192.0.2.2, 443, Obfs-Password = mock-obfs-secret, password=\"mock quoted\"\n\
            [WireGuard mock]\n\
            Private-Key = bW9jay1taXhlZA==\n\
            [Script]\n\
            mock = type=generic, script-path=mock.js, argument=base64=kept";
        let redacted = redact_profile_text(text);
        for secret in [
            "bW9jay1jb21tZW50",
            "bW9jay11cHBlcg==",
            "mock-psk",
            "mock-shadow-secret",
            "mock-obfs-secret",
            "mock quoted",
            "quoted",
            "bW9jay1taXhlZA==",
        ] {
            assert!(!redacted.contains(secret), "{secret} leaked:\n{redacted}");
        }
        assert!(redacted.contains("Base64 = <redacted> # mock-note"));
        assert!(redacted.contains("shadow-tls-password=<redacted>\n"));
        assert!(redacted.contains("Obfs-Password = <redacted>, password=<redacted>\n"));
        assert!(redacted.contains("\nPrivate-Key = <redacted>\n"));
        // Leaving [Keystore] stops masking base64 material.
        assert!(redacted.contains("argument=base64=kept"));
    }

    #[test]
    fn profile_text_masks_escaped_and_nested_quoted_secrets() {
        let text = "[Proxy]\n\
            mock-ss = ss, 192.0.2.3, 443, password=\"mock\\\"escaped tail\", encrypt-method=aes-128-gcm\n\
            mock (HK = ss, 192.0.2.4, 443, password=mock)paren-tail\n\
            [Script]\n\
            mock = type=generic, script-path=mock.js, argument=\"token=mock nested-tail, user=(a\"";
        let redacted = redact_profile_text(text);
        for secret in ["escaped", "paren-tail", "nested-tail"] {
            assert!(!redacted.contains(secret), "{secret} leaked:\n{redacted}");
        }
        assert!(redacted.contains("password=<redacted>, encrypt-method=aes-128-gcm\n"));
        assert!(redacted.contains("mock (HK = ss, 192.0.2.4, 443, password=<redacted>\n"));
        assert!(redacted.ends_with("argument=\"token=<redacted>\""));
    }

    #[test]
    fn profile_text_masks_the_mitm_ca_archive_and_passphrase() {
        let text = "[MITM]\n\
            hostname = example.test\n\
            ca-passphrase = mock-ca-pass\n\
            CA-P12 = bW9jay1jYS1wMTI=\n";
        let redacted = redact_profile_text(text);
        assert_eq!(
            redacted,
            "[MITM]\nhostname = example.test\nca-passphrase = <redacted>\nCA-P12 = <redacted>"
        );
    }

    #[test]
    fn redact_profile_text_handles_commented_general_header_and_comma_passwords() {
        let source = "\
[General] # base
http-api = mock,part1,pass@127.0.0.1:6171 # repeat mock,part1
external-controller-access = secret,with,commas@127.0.0.1:6172
http-listen = mock-user:mock-pass@127.0.0.1:6152, 127.0.0.1:6153
";
        let redacted = redact_profile_text(source);
        assert!(
            !redacted.contains("mock,part1")
                && !redacted.contains("pass@")
                && !redacted.contains("secret,with")
                && !redacted.contains("mock-user")
                && !redacted.contains("mock-pass"),
            "redaction leaked credential:\n{redacted}"
        );
        assert!(redacted.contains("http-api = <redacted>@127.0.0.1:6171"));
        assert!(redacted.contains("external-controller-access = <redacted>@127.0.0.1:6172"));
        assert!(redacted.contains("http-listen = <redacted>@127.0.0.1:6152, 127.0.0.1:6153"));
    }
}

#[cfg(test)]
mod anytls_cdn_contract_tests {
    use super::*;
    use crate::profile::{ParseOptions, parse_str};
    #[test]
    fn anytls_cdn_effective_preserves_carrier_and_redacts_credentials() {
        let raw = include_str!(
            "../../../crates/spike-profile/src/profile/proxy_schema/anytls-raw-provider.txt"
        );
        let profile = parse_str(&format!("[Proxy]\n{raw}"), &ParseOptions::default()).unwrap();
        let outbounds = effective_outbounds(&profile).unwrap();
        assert_eq!(outbounds.len(), 2);
        let cdn = outbounds
            .iter()
            .find(|outbound| outbound.name == "CDN AnyTLS")
            .unwrap();
        assert_eq!(cdn.parameters["obfs"], "wss-tls");
        assert_eq!(cdn.parameters["obfs-host"], "cdn.example.test");
        assert_eq!(cdn.parameters["obfs-uri"], REDACTED);
        assert_eq!(cdn.parameters["sni"], "origin.example.test");
        assert_eq!(cdn.parameters["password"], REDACTED);
        assert_eq!(
            redact_parameter("obfs-uri", "/carrier?token=mock-secret"),
            REDACTED
        );
    }
}
