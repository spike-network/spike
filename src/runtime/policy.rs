//! Runtime policy table: leaf outbounds + proxy groups.

use crate::profile::{
    BUILTIN_POLICIES, Entry, Profile, is_builtin_reject_policy, parse_group_body, parse_proxy_body,
};
use crate::runtime::general::UdpProbeTarget;
use crate::runtime::network::NetworkExpression;
use crate::runtime::outbound::Outbound;
use crate::runtime::outbound::shadow_tls::{ShadowTlsConfig, ShadowTlsVersion};
use crate::runtime::outbound::ss::SsMethod;
use crate::runtime::outbound::ssh::{SshAuth, SshConfig};
use crate::runtime::outbound::trojan::TlsClientIdentity;
use crate::runtime::provider::remote_cache;
use anyhow::{Context, Result, bail};
use base64::Engine as _;
use futures_util::stream::{self, StreamExt};
use p12_keystore::{KeyStore, KeyStoreEntry, Pkcs12ImportPolicy};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

const POLICY_PATH_LOAD_CONCURRENCY: usize = 8;
pub const SMART_PROBE_INTERVAL: Duration = Duration::from_secs(5 * 60);

#[cfg(test)]
pub(crate) fn test_ca_pkcs12(password: &str) -> (String, Vec<u8>) {
    let mut params = rcgen::CertificateParams::new(vec!["Spike Test CA".into()]).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::DigitalSignature,
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    let key = rcgen::KeyPair::generate().unwrap();
    let ca = rcgen::CertifiedIssuer::self_signed(params, key).unwrap();
    let private_key = p12_keystore::PrivateKey::from_der(&ca.key().serialize_der()).unwrap();
    let certificate = p12_keystore::Certificate::from_der(ca.der()).unwrap();
    let chain = p12_keystore::PrivateKeyChain::new("control-ca", private_key, [certificate]);
    let mut store = p12_keystore::KeyStore::new();
    store.add_entry(
        "control-ca",
        p12_keystore::KeyStoreEntry::PrivateKeyChain(chain),
    );
    let encoded =
        base64::engine::general_purpose::STANDARD.encode(store.writer(password).write().unwrap());
    (encoded, ca.der().to_vec())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupKind {
    Select,
    UrlTest,
    Fallback,
    LoadBalance,
    Smart,
    Subnet,
    /// Unknown group type -- runtime uses default or first member.
    Other,
}

impl GroupKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Select => "select",
            Self::UrlTest => "url-test",
            Self::Fallback => "fallback",
            Self::LoadBalance => "load-balance",
            Self::Smart => "smart",
            Self::Subnet => "subnet",
            Self::Other => "other",
        }
    }

    pub(crate) fn supports_manual_selection(self) -> bool {
        true
    }

    pub(crate) fn supports_manual_override(self) -> bool {
        matches!(
            self,
            Self::UrlTest | Self::Fallback | Self::LoadBalance | Self::Smart | Self::Subnet
        )
    }
}

#[derive(Debug, Clone)]
pub struct SmartPriorityRule {
    pub pattern: String,
    pub adjustment: f64,
    matcher: Arc<fancy_regex::Regex>,
}

impl PartialEq for SmartPriorityRule {
    fn eq(&self, other: &Self) -> bool {
        self.pattern == other.pattern && self.adjustment == other.adjustment
    }
}

#[derive(Debug, Clone)]
pub struct GroupDef {
    pub name: String,
    pub kind: GroupKind,
    pub members: Vec<String>,
    /// Hide this group from controller UIs unless the operator asks to see all groups.
    pub hidden: bool,
    /// Members owned by this group before `include-other-group` expansion.
    direct_members: Vec<String>,
    /// Groups whose members are imported into this group.
    include_other_groups: Vec<String>,
    pub interval: Duration,
    /// Optional maximum accepted probe score for automatic groups.
    ///
    /// This is deliberately separate from the per-policy/global
    /// `test-timeout` wall-clock budget.
    pub timeout: Option<Duration>,
    pub tolerance_ms: u64,
    pub evaluate_before_use: bool,
    pub persistent: bool,
    pub default_member: Option<String>,
    /// Ordered network-expression mappings for a subnet/ssid group.
    pub(crate) subnet_conditions: Vec<(NetworkExpression, String)>,
    /// Underlying policy applied to concrete proxy members selected through this group.
    pub underlying: Option<String>,
    /// External policy list URL or local path.
    pub policy_path: Option<String>,
    pub policy_path_update_interval: Duration,
    pub policy_regex_filter: Option<String>,
    pub external_policy_name_prefix: Option<String>,
    pub external_policy_modifier: Option<String>,
    /// Ordered `policy-priority` regex rules. The first matching rule wins.
    pub smart_priorities: Vec<SmartPriorityRule>,
}

impl GroupDef {
    pub fn smart_priority_adjustment(&self, member: &str) -> f64 {
        self.smart_priorities
            .iter()
            .find(|rule| rule.matcher.is_match(member).unwrap_or(false))
            .map_or(1.0, |rule| rule.adjustment)
    }
}

/// A leaf policy: concrete outbound plus optional chain (`underlying-proxy`).
#[derive(Debug, Clone)]
pub struct LeafPolicy {
    pub outbound: Outbound,
    /// Optional physical network interface for sockets created by this leaf.
    /// Outer policies do not override an `underlying-proxy` leaf's binding.
    pub interface: Option<crate::runtime::outbound::InterfaceBinding>,
    /// Address family selection for this leaf's own physical endpoint.
    pub ip_version: crate::runtime::outbound::IpVersion,
    pub tfo: bool,
    pub tos: Option<u8>,
    pub ecn: crate::runtime::outbound::EcnMode,
    pub block_quic: crate::runtime::outbound::BlockQuicMode,
    /// Optional ShadowTLS v2/v3 camouflage layer around this TCP policy.
    pub shadow_tls: Option<ShadowTlsConfig>,
    /// Dial the proxy server via this policy name first (Surge `underlying-proxy`).
    pub underlying: Option<String>,
    /// Optional per-policy probe URL (`test-url`).
    pub test_url: Option<String>,
    /// Optional per-policy probe timeout (`test-timeout`).
    pub test_timeout: Option<Duration>,
    /// Optional per-policy DNS round-trip endpoint (`test-udp`).
    pub test_udp: Option<UdpProbeTarget>,
}

impl From<Outbound> for LeafPolicy {
    fn from(outbound: Outbound) -> Self {
        Self {
            outbound,
            interface: None,
            ip_version: crate::runtime::outbound::IpVersion::Dual,
            tfo: false,
            tos: None,
            ecn: crate::runtime::outbound::EcnMode::Auto,
            block_quic: crate::runtime::outbound::BlockQuicMode::Auto,
            shadow_tls: None,
            underlying: None,
            test_url: None,
            test_timeout: None,
            test_udp: None,
        }
    }
}

impl LeafPolicy {
    pub(crate) fn physical_dial_options(
        &self,
        base: crate::runtime::outbound::DialOptions,
    ) -> crate::runtime::outbound::DialOptions {
        base.with_interface(self.interface.or(base.interface))
            .with_ip_version(self.ip_version)
            .with_tcp_settings(self.tfo, self.tos)
            .with_ecn(self.ecn)
    }
}

/// Compiled policy universe for the data plane.
#[derive(Debug, Clone)]
pub struct PolicyTable {
    pub leaves: HashMap<String, LeafPolicy>,
    pub groups: HashMap<String, GroupDef>,
    /// Canonical group names in `[Proxy Group]` declaration order.
    pub group_order: Vec<String>,
    /// From `[General] proxy-test-url` / `internet-test-url`.
    pub proxy_test_url: String,
    pub test_timeout: Duration,
    pub proxy_test_udp: Option<UdpProbeTarget>,
    pub(crate) udp_policy_not_supported_behaviour:
        crate::runtime::general::UdpPolicyNotSupportedBehaviour,
    keystore: KeystoreStore,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeystoreItemKind {
    Pkcs12,
    OpensshPrivateKey,
}

struct KeystoreItem {
    name: String,
    kind: KeystoreItemKind,
    base64: String,
    password: Option<String>,
    client_identity: OnceLock<std::result::Result<Arc<TlsClientIdentity>, String>>,
    ssh_private_key: OnceLock<std::result::Result<Arc<russh::keys::PrivateKey>, String>>,
}

#[derive(Clone, Default)]
struct KeystoreStore {
    items: Arc<HashMap<String, Arc<KeystoreItem>>>,
}

impl fmt::Debug for KeystoreStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("KeystoreStore")
            .field("item_count", &self.items.len())
            .finish()
    }
}

impl KeystoreStore {
    fn from_profile(profile: &Profile) -> Result<Self> {
        let mut items: HashMap<String, Arc<KeystoreItem>> = HashMap::new();
        for section in profile.sections_named("Keystore") {
            for entry in &section.entries {
                let Entry::Named { name, body, .. } = entry else {
                    continue;
                };
                let synthetic = if body.trim().is_empty() {
                    "direct".to_string()
                } else {
                    format!("direct,{body}")
                };
                let parsed = parse_proxy_body(&synthetic)
                    .map_err(|error| anyhow::anyhow!(error))
                    .with_context(|| format!("keystore item `{name}`"))?;
                if !parsed.positional.is_empty() {
                    bail!("keystore item `{name}` contains a value without a parameter name");
                }

                let explicit_kind = param_str(&parsed, "type");
                let kind = match explicit_kind.as_deref().map(str::trim) {
                    Some(value) if value.eq_ignore_ascii_case("p12") => KeystoreItemKind::Pkcs12,
                    Some(value) if value.eq_ignore_ascii_case("openssh-private-key") => {
                        KeystoreItemKind::OpensshPrivateKey
                    }
                    Some(value) => {
                        bail!("keystore item `{name}` has unsupported type `{value}`")
                    }
                    None if param_str(&parsed, "password").is_some() => KeystoreItemKind::Pkcs12,
                    None => KeystoreItemKind::OpensshPrivateKey,
                };
                let encoded = param_str(&parsed, "base64")
                    .filter(|value| !value.trim().is_empty())
                    .ok_or_else(|| anyhow::anyhow!("keystore item `{name}` is missing base64"))?;
                let folded = name.to_ascii_lowercase();
                if let Some(existing) = items.get(&folded)
                    && existing.name != *name
                {
                    bail!(
                        "keystore item name collision: `{name}` conflicts with `{}`",
                        existing.name
                    );
                }
                items.insert(
                    folded,
                    Arc::new(KeystoreItem {
                        name: name.clone(),
                        kind,
                        base64: encoded,
                        password: param_str(&parsed, "password"),
                        client_identity: OnceLock::new(),
                        ssh_private_key: OnceLock::new(),
                    }),
                );
            }
        }
        Ok(Self {
            items: Arc::new(items),
        })
    }

    fn client_identity(&self, name: &str) -> Result<Arc<TlsClientIdentity>> {
        let name = name.trim();
        if name.is_empty() {
            bail!("client-cert must name a [Keystore] item");
        }
        let item = self.items.get(&name.to_ascii_lowercase()).ok_or_else(|| {
            anyhow::anyhow!("client-cert references unknown keystore item `{name}`")
        })?;
        if item.kind != KeystoreItemKind::Pkcs12 {
            bail!(
                "client-cert `{}` must reference a p12 keystore item",
                item.name
            );
        }
        item.client_identity
            .get_or_init(|| decode_pkcs12_identity(item))
            .clone()
            .map_err(|reason| anyhow::anyhow!("client-cert `{}`: {reason}", item.name))
    }

    fn ssh_private_key(&self, name: &str) -> Result<Arc<russh::keys::PrivateKey>> {
        let name = name.trim();
        if name.is_empty() {
            bail!("private-key must name a [Keystore] item");
        }
        let item = self.items.get(&name.to_ascii_lowercase()).ok_or_else(|| {
            anyhow::anyhow!("private-key references unknown keystore item `{name}`")
        })?;
        if item.kind != KeystoreItemKind::OpensshPrivateKey {
            bail!(
                "private-key `{}` must reference an openssh-private-key keystore item",
                item.name
            );
        }
        item.ssh_private_key
            .get_or_init(|| decode_ssh_private_key(item))
            .clone()
            .map_err(|reason| anyhow::anyhow!("private-key `{}`: {reason}", item.name))
    }
}

fn decode_ssh_private_key(
    item: &KeystoreItem,
) -> std::result::Result<Arc<russh::keys::PrivateKey>, String> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(item.base64.trim())
        .map_err(|_| "base64 data is invalid".to_string())?;
    let encoded = std::str::from_utf8(&bytes)
        .map_err(|_| "OpenSSH private key is not UTF-8 text".to_string())?;
    russh::keys::decode_secret_key(encoded, item.password.as_deref())
        .map(Arc::new)
        .map_err(|_| "OpenSSH private key or password is invalid".to_string())
}

fn decode_pkcs12_identity(
    item: &KeystoreItem,
) -> std::result::Result<Arc<TlsClientIdentity>, String> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(item.base64.trim())
        .map_err(|_| "base64 data is invalid".to_string())?;
    let keystore = KeyStore::from_pkcs12(
        &bytes,
        item.password.as_deref().unwrap_or(""),
        Pkcs12ImportPolicy::Strict,
    )
    .map_err(|_| "PKCS#12 data or password is invalid".to_string())?;
    let mut keychains = keystore.entries().filter_map(|(_, entry)| match entry {
        KeyStoreEntry::PrivateKeyChain(chain) => Some(chain),
        _ => None,
    });
    let chain = keychains
        .next()
        .ok_or_else(|| "PKCS#12 contains no private-key certificate chain".to_string())?;
    if keychains.next().is_some() {
        return Err("PKCS#12 contains more than one private-key certificate chain".to_string());
    }
    let certificates = chain
        .certs()
        .iter()
        .map(|certificate| certificate.as_der().to_vec())
        .collect();
    TlsClientIdentity::from_pkcs8_der(certificates, chain.key().as_der().to_vec())
        .map(Arc::new)
        .map_err(|_| "PKCS#12 client identity is incomplete".to_string())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PolicyNameKind {
    Builtin,
    Proxy,
    Group,
}

impl PolicyNameKind {
    fn description(self) -> &'static str {
        match self {
            Self::Builtin => "built-in policy",
            Self::Proxy => "[Proxy] entry",
            Self::Group => "[Proxy Group] entry",
        }
    }
}

struct RegisteredPolicyName {
    spelling: String,
    kind: PolicyNameKind,
}

fn register_policy_name(
    names: &mut HashMap<String, RegisteredPolicyName>,
    name: &str,
    kind: PolicyNameKind,
) -> Result<()> {
    let folded = name.to_ascii_lowercase();
    let Some(existing) = names.get(&folded) else {
        names.insert(
            folded,
            RegisteredPolicyName {
                spelling: name.to_string(),
                kind,
            },
        );
        return Ok(());
    };

    // Preserve the existing handling for exact repeated entries within one
    // section. Profile validation reports ordinary duplicates, while exact
    // requirement-conditional definitions are intentionally accepted.
    if existing.kind == kind && existing.spelling == name {
        return Ok(());
    }

    bail!(
        "policy name collision: {} `{}` conflicts with {} `{}`; policy names are ASCII case-insensitive",
        kind.description(),
        name,
        existing.kind.description(),
        existing.spelling,
    )
}

impl PolicyTable {
    pub fn from_profile(profile: &Profile) -> Result<Self> {
        let keystore = KeystoreStore::from_profile(profile)?;
        let mut policy_names = HashMap::new();
        let mut leaves: HashMap<String, LeafPolicy> = HashMap::new();
        for name in BUILTIN_POLICIES {
            register_policy_name(&mut policy_names, name, PolicyNameKind::Builtin)?;
            let outbound = if name.eq_ignore_ascii_case("DIRECT") {
                Outbound::Direct
            } else if let Some(policy) = crate::runtime::reject::RejectPolicy::from_name(name) {
                Outbound::Reject(policy)
            } else {
                bail!("built-in policy `{name}` has no runtime mapping");
            };
            leaves.insert((*name).into(), outbound.into());
        }

        for section in profile.sections_named("Proxy") {
            for entry in &section.entries {
                if let Entry::Named { name, body, .. } = entry {
                    register_policy_name(&mut policy_names, name, PolicyNameKind::Proxy)?;
                    let leaf = leaf_from_proxy_body_with_keystore(body, &keystore, Some(profile))
                        .with_context(|| format!("proxy `{name}`"))?;
                    leaves.insert(name.clone(), leaf);
                }
            }
        }

        // Expand include-all-proxies etc. when building groups
        let leaf_names: Vec<String> = leaves
            .keys()
            .filter(|k| {
                !k.eq_ignore_ascii_case("DIRECT") && !k.to_ascii_uppercase().starts_with("REJECT")
            })
            .cloned()
            .collect();

        let mut groups: HashMap<String, GroupDef> = HashMap::new();
        let mut group_order = Vec::new();
        for section in profile.sections_named("Proxy Group") {
            for entry in &section.entries {
                if let Entry::Named { name, body, .. } = entry {
                    register_policy_name(&mut policy_names, name, PolicyNameKind::Group)?;
                    let g = parse_group_body(body).map_err(|e| anyhow::anyhow!(e))?;
                    let def = group_def_from_parsed(name, &g, &leaf_names)?;
                    if !groups.contains_key(name) {
                        group_order.push(name.clone());
                    }
                    groups.insert(name.clone(), def);
                }
            }
        }

        let general = crate::runtime::general::GeneralSettings::from_profile(profile);
        let proxy_test_url = general.effective_proxy_test_url().to_string();
        let test_timeout = general.test_timeout;
        let proxy_test_udp = general.proxy_test_udp.clone();
        let udp_policy_not_supported_behaviour = general.udp_policy_not_supported_behaviour;

        let mut table = Self {
            leaves,
            groups,
            group_order,
            proxy_test_url,
            test_timeout,
            proxy_test_udp,
            udp_policy_not_supported_behaviour,
            keystore,
        };
        table.validate_compiled_policy_names()?;
        table.reexpand_include_other_groups()?;
        table.validate_smart_group_constraints()?;
        table.validate_underlying_chains()?;
        Ok(table)
    }

    pub fn has_policy(&self, name: &str) -> bool {
        self.find_leaf(name).is_some() || self.find_group(name).is_some()
    }

    /// Return the profile spelling for a case-insensitive policy lookup.
    pub(crate) fn canonical_policy_name(&self, name: &str) -> Option<String> {
        if let Some(group) = self.find_group(name) {
            return Some(group.name.clone());
        }
        self.leaves
            .keys()
            .find(|candidate| candidate.eq_ignore_ascii_case(name))
            .cloned()
    }

    pub fn find_leaf(&self, name: &str) -> Option<&LeafPolicy> {
        self.leaves.get(name).or_else(|| {
            self.leaves
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v)
        })
    }

    pub fn find_group(&self, name: &str) -> Option<&GroupDef> {
        self.groups.get(name).or_else(|| {
            self.groups
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v)
        })
    }

    /// All leaf policy names (for include-all-proxies expansion helpers).
    pub fn leaf_names(&self) -> impl Iterator<Item = &String> {
        self.leaves.keys()
    }

    /// Fetch/parse each group's `policy-path` and inject proxies as leaves + members.
    ///
    /// After all policy-paths load, re-expands `include-other-group` so nested
    /// aggregator groups pick up newly imported members.
    pub async fn load_policy_paths(
        &mut self,
        profile: &Profile,
        opts: crate::runtime::provider::policy_path::PolicyPathLoadOptions,
    ) -> Result<PolicyPathReport> {
        self.load_policy_paths_with_policy(
            profile,
            opts,
            &crate::runtime::provider::remote_cache::RemoteFetchPolicy::default(),
        )
        .await
    }

    pub(crate) async fn load_policy_paths_with_policy(
        &mut self,
        _profile: &Profile,
        opts: crate::runtime::provider::policy_path::PolicyPathLoadOptions,
        fetch_policy: &crate::runtime::provider::remote_cache::RemoteFetchPolicy,
    ) -> Result<PolicyPathReport> {
        use crate::runtime::provider::policy_path::{
            apply_external_modifiers, load_policy_path_text_with_policy, name_matches_filter,
            parse_policy_list, policy_list_is_malformed, uniquify_name,
        };

        let mut report = PolicyPathReport::default();

        // Snapshot groups that need loading (name + path meta)
        let to_load: Vec<(String, GroupDef)> = self
            .groups
            .iter()
            .filter(|(_, g)| g.policy_path.is_some())
            .map(|(n, g)| (n.clone(), g.clone()))
            .collect();

        let load_opts = &opts;
        let loads = stream::iter(to_load.into_iter().filter_map(move |(group_name, gdef)| {
            let path = gdef.policy_path.clone()?;
            Some(async move {
                let display_path = if remote_cache::looks_like_url(&path) {
                    remote_cache::redact_remote_url(&path)
                } else {
                    path.clone()
                };
                let result = load_policy_path_text_with_policy(
                    &path,
                    gdef.policy_path_update_interval,
                    load_opts,
                    fetch_policy,
                )
                .await;
                (group_name, gdef, display_path, result)
            })
        }))
        .buffered(POLICY_PATH_LOAD_CONCURRENCY)
        .collect::<Vec<_>>()
        .await;

        let mut known_names: HashSet<String> = self
            .leaves
            .keys()
            .chain(self.groups.keys())
            .map(|name| name.to_ascii_lowercase())
            .collect();
        let mut direct_member_names: HashMap<String, HashSet<String>> = self
            .groups
            .iter()
            .map(|(name, group)| {
                (
                    name.clone(),
                    group
                        .direct_members
                        .iter()
                        .map(|member| member.to_ascii_lowercase())
                        .collect(),
                )
            })
            .collect();

        for (group_name, gdef, display_path, result) in loads {
            match result {
                Ok((text, source)) => {
                    let list = parse_policy_list(&text);
                    if list.is_empty() && policy_list_is_malformed(&text) {
                        report.errors.push(format!(
                            "{group_name}: {display_path}: provider returned a malformed policy list"
                        ));
                        continue;
                    }
                    let mut added = 0usize;
                    for ext in list {
                        if !name_matches_filter(&ext.name, gdef.policy_regex_filter.as_deref()) {
                            continue;
                        }
                        let (mut name, body) = apply_external_modifiers(
                            &ext.name,
                            &ext.body,
                            gdef.external_policy_name_prefix.as_deref(),
                            gdef.external_policy_modifier.as_deref(),
                        );
                        let exists =
                            |candidate: &str| known_names.contains(&candidate.to_ascii_lowercase());
                        // Prefer group-scoped rename over " #2" when names collide across lists
                        if exists(&name) {
                            let scoped = format!("{group_name}/{name}");
                            name = if exists(&scoped) {
                                uniquify_name(&scoped, &exists)
                            } else {
                                scoped
                            };
                        }
                        match leaf_from_proxy_body_with_keystore(&body, &self.keystore, None) {
                            Ok(ob) => {
                                self.leaves.insert(name.clone(), ob);
                                known_names.insert(name.to_ascii_lowercase());
                                if let Some(g) = self.groups.get_mut(&group_name)
                                    && direct_member_names
                                        .entry(group_name.clone())
                                        .or_default()
                                        .insert(name.to_ascii_lowercase())
                                {
                                    g.direct_members.push(name.clone());
                                }
                                added += 1;
                            }
                            Err(e) => {
                                report.skipped_lines += 1;
                                tracing::warn!(
                                    group = %group_name,
                                    proxy = %name,
                                    error = %e,
                                    "skip unsupported external proxy"
                                );
                            }
                        }
                    }
                    report.groups_loaded += 1;
                    report.proxies_added += added;
                    report.sources.push(format!(
                        "{group_name} <- {} (+{added} from {})",
                        display_path,
                        source.display()
                    ));
                    tracing::info!(
                        group = %group_name,
                        path = %display_path,
                        added,
                        "policy-path loaded"
                    );
                }
                Err(e) => {
                    report
                        .errors
                        .push(format!("{group_name}: {display_path}: {e:#}"));
                    tracing::error!(group = %group_name, path = %display_path, error = %e, "policy-path load failed");
                }
            }
        }

        // Keep dynamic provider injection under the same global namespace
        // invariant as statically configured leaves and groups.
        self.validate_compiled_policy_names()?;

        // Re-expand include-other-group now that remote members exist
        self.reexpand_include_other_groups()?;
        self.validate_smart_group_constraints()?;
        self.validate_underlying_chains()?;

        Ok(report)
    }

    fn reexpand_include_other_groups(&mut self) -> Result<()> {
        expand_group_definitions(&mut self.groups)
    }

    fn validate_compiled_policy_names(&self) -> Result<()> {
        let mut names = HashMap::new();
        let mut leaves = self.leaves.keys().collect::<Vec<_>>();
        leaves.sort_by_key(|name| name.to_ascii_lowercase());
        for name in leaves {
            register_policy_name(&mut names, name, PolicyNameKind::Proxy)?;
        }
        let mut groups = self.groups.keys().collect::<Vec<_>>();
        groups.sort_by_key(|name| name.to_ascii_lowercase());
        for name in groups {
            register_policy_name(&mut names, name, PolicyNameKind::Group)?;
        }
        for group in self.groups.values() {
            if let Some(underlying) = group.underlying.as_deref()
                && self.find_leaf(underlying).is_none()
                && self.find_group(underlying).is_none()
            {
                bail!(
                    "proxy group `{}` references unknown underlying policy `{underlying}`",
                    group.name
                );
            }
        }
        for (name, leaf) in &self.leaves {
            if let Some(underlying) = leaf.underlying.as_deref()
                && self.find_leaf(underlying).is_none()
                && self.find_group(underlying).is_none()
            {
                bail!("proxy `{name}` references unknown underlying policy `{underlying}`");
            }
        }
        Ok(())
    }

    /// Reject unconditional leaf underlying-proxy cycles. Cycles that depend
    /// on a group member are validated at selection/probe time instead.
    fn validate_underlying_chains(&self) -> Result<()> {
        let mut roots = self
            .leaves
            .iter()
            .filter(|(_, leaf)| leaf.underlying.is_some())
            .map(|(name, _)| name.clone())
            .collect::<Vec<_>>();
        roots.sort_by_key(|name| name.to_ascii_lowercase());

        for root in roots {
            self.validate_underlying_path(&root, None, false, false, false, &mut Vec::new())?;
        }
        Ok(())
    }

    pub(crate) fn validate_group_member_underlying(
        &self,
        group_name: &str,
        member: &str,
    ) -> Result<()> {
        let group = self
            .find_group(group_name)
            .with_context(|| format!("unknown group `{group_name}`"))?;
        let mut path = vec![(group.name.clone(), false, false)];
        self.validate_underlying_path(
            member,
            group.underlying.as_deref(),
            false,
            true,
            true,
            &mut path,
        )
        .with_context(|| {
            format!(
                "member `{member}` of group `{}` has an invalid effective underlying chain",
                group.name
            )
        })
    }

    fn validate_underlying_path(
        &self,
        policy: &str,
        inherited_underlying: Option<&str>,
        via_underlying: bool,
        via_group_member: bool,
        reject_member_cycles: bool,
        path: &mut Vec<(String, bool, bool)>,
    ) -> Result<()> {
        let canonical = self
            .canonical_policy_name(policy)
            .with_context(|| format!("unknown policy `{policy}` in underlying chain"))?;
        if let Some(cycle_start) = path
            .iter()
            .position(|(visited, _, _)| visited.eq_ignore_ascii_case(&canonical))
        {
            let cycle_uses_underlying = via_underlying
                || path[cycle_start.saturating_add(1)..]
                    .iter()
                    .any(|(_, edge_uses_underlying, _)| *edge_uses_underlying);
            let cycle_uses_group_member = via_group_member
                || path[cycle_start.saturating_add(1)..]
                    .iter()
                    .any(|(_, _, edge_uses_group_member)| *edge_uses_group_member);
            if cycle_uses_underlying && (reject_member_cycles || !cycle_uses_group_member) {
                let mut cycle = path[cycle_start..]
                    .iter()
                    .map(|(name, _, _)| name.as_str())
                    .collect::<Vec<_>>();
                cycle.push(&canonical);
                bail!(
                    "policy underlying-proxy cycle detected: {}",
                    cycle.join(" -> ")
                );
            }
            return Ok(());
        }

        path.push((canonical.clone(), via_underlying, via_group_member));
        let result = if let Some(leaf) = self.find_leaf(&canonical) {
            if matches!(leaf.outbound, Outbound::Direct | Outbound::Reject(_)) {
                Ok(())
            } else if let Some(underlying) = inherited_underlying.or(leaf.underlying.as_deref()) {
                self.validate_underlying_path(
                    underlying,
                    None,
                    true,
                    false,
                    reject_member_cycles,
                    path,
                )
            } else {
                Ok(())
            }
        } else if let Some(group) = self.find_group(&canonical) {
            let effective_underlying = inherited_underlying.or(group.underlying.as_deref());
            let mut members = HashSet::new();
            let members = group
                .members
                .iter()
                .chain(group.default_member.iter())
                .filter(|member| members.insert(member.to_ascii_lowercase()))
                .collect::<Vec<_>>();
            let mut first_error = None;
            let mut has_valid_member = members.is_empty();
            for member in members {
                match self.validate_underlying_path(
                    member,
                    effective_underlying,
                    false,
                    true,
                    reject_member_cycles,
                    path,
                ) {
                    Ok(()) => {
                        has_valid_member = true;
                        break;
                    }
                    Err(error) if first_error.is_none() => first_error = Some(error),
                    Err(_) => {}
                }
            }
            if has_valid_member {
                Ok(())
            } else {
                Err(first_error.expect("non-empty policy group must produce a validation error"))
            }
        } else {
            unreachable!("canonical policy must resolve to a leaf or group")
        };
        path.pop();
        result
    }

    fn validate_smart_group_constraints(&mut self) -> Result<()> {
        let group_names = self
            .groups
            .keys()
            .map(|name| name.to_ascii_lowercase())
            .collect::<HashSet<_>>();
        let leaf_names = self
            .leaves
            .keys()
            .map(|name| name.to_ascii_lowercase())
            .collect::<HashSet<_>>();

        for group in self
            .groups
            .values_mut()
            .filter(|group| group.kind == GroupKind::Smart)
        {
            let mut usable = Vec::with_capacity(group.members.len());
            for member in std::mem::take(&mut group.members) {
                let normalized = member.to_ascii_lowercase();
                if group_names.contains(&normalized)
                    || member.eq_ignore_ascii_case("DIRECT")
                    || is_builtin_reject_policy(&member)
                {
                    continue;
                }
                if !leaf_names.contains(&normalized) {
                    bail!(
                        "smart policy group `{}` references unknown leaf policy `{member}`",
                        group.name
                    );
                }
                usable.push(member);
            }
            group.members = usable;
        }

        for group in self.groups.values().filter(|group| {
            matches!(
                group.kind,
                GroupKind::UrlTest | GroupKind::Fallback | GroupKind::LoadBalance
            )
        }) {
            for member in &group.members {
                if self
                    .find_group(member)
                    .is_some_and(|child| child.kind == GroupKind::Smart)
                {
                    bail!(
                        "smart policy group `{member}` cannot be a member of automatic testing group `{}`",
                        group.name
                    );
                }
            }
        }
        Ok(())
    }
}

pub(super) fn expand_group_definitions(groups: &mut HashMap<String, GroupDef>) -> Result<()> {
    let mut expanded = HashMap::new();
    for name in groups.keys() {
        expand_group_members(name, groups, &mut expanded, &mut Vec::new())?;
    }
    for (name, members) in expanded {
        if let Some(group) = groups.get_mut(&name) {
            group.members = members;
        }
    }
    Ok(())
}

fn expand_group_members(
    name: &str,
    groups: &HashMap<String, GroupDef>,
    expanded: &mut HashMap<String, Vec<String>>,
    stack: &mut Vec<String>,
) -> Result<Vec<String>> {
    let Some((canonical_name, group)) = groups
        .iter()
        .find(|(candidate, _)| candidate.eq_ignore_ascii_case(name))
    else {
        bail!("include-other-group references undefined policy group `{name}`");
    };
    if let Some(members) = expanded.get(canonical_name) {
        return Ok(members.clone());
    }
    if let Some(cycle_start) = stack
        .iter()
        .position(|candidate| candidate.eq_ignore_ascii_case(canonical_name))
    {
        let mut cycle = stack[cycle_start..].to_vec();
        cycle.push(canonical_name.clone());
        bail!("include-other-group cycle detected: {}", cycle.join(" -> "));
    }

    let direct_members = group.direct_members.clone();
    let included_groups = group.include_other_groups.clone();
    let filter = group.policy_regex_filter.clone();
    stack.push(canonical_name.clone());

    let mut members = direct_members;
    for included_name in included_groups {
        let included_members = expand_group_members(&included_name, groups, expanded, stack)
            .with_context(|| {
                format!("proxy group `{canonical_name}` include-other-group `{included_name}`")
            })?;
        for member in included_members {
            if !crate::runtime::provider::policy_path::name_matches_filter(
                &member,
                filter.as_deref(),
            ) {
                continue;
            }
            if !members
                .iter()
                .any(|candidate| candidate.eq_ignore_ascii_case(&member))
            {
                members.push(member);
            }
        }
    }

    stack.pop();
    expanded.insert(canonical_name.clone(), members.clone());
    Ok(members)
}

/// Summary of policy-path loading.
#[derive(Debug, Clone, Default)]
pub struct PolicyPathReport {
    pub groups_loaded: usize,
    pub proxies_added: usize,
    pub skipped_lines: usize,
    pub sources: Vec<String>,
    pub errors: Vec<String>,
}

impl PolicyPathReport {
    pub fn ok(&self) -> bool {
        self.errors.is_empty()
    }
}

pub(super) fn group_def_from_parsed(
    name: &str,
    g: &crate::profile::ParsedGroup,
    leaf_names: &[String],
) -> Result<GroupDef> {
    let kind = match g.type_name.to_ascii_lowercase().as_str() {
        "select" => GroupKind::Select,
        "url-test" | "url" => GroupKind::UrlTest,
        "fallback" => GroupKind::Fallback,
        "load-balance" => GroupKind::LoadBalance,
        "smart" => GroupKind::Smart,
        "subnet" | "ssid" => GroupKind::Subnet,
        other => {
            tracing::warn!(group = %name, %other, "unknown group type; using Other");
            GroupKind::Other
        }
    };

    let mut members = g.members.clone();
    let mut subnet_conditions = if kind == GroupKind::Subnet {
        g.ordered_params
            .iter()
            .filter(|(key, _)| {
                key.contains(':')
                    || !matches!(
                        key.to_ascii_lowercase().as_str(),
                        "default" | "hidden" | "icon-url" | "cellular"
                    )
            })
            .map(|(expression, member)| {
                NetworkExpression::parse(expression)
                    .map(|expression| (expression, member.clone()))
                    .map_err(anyhow::Error::msg)
                    .with_context(|| {
                        format!("proxy group `{name}` has invalid subnet condition `{expression}`")
                    })
            })
            .collect::<Result<Vec<_>>>()?
    } else {
        Vec::new()
    };
    if kind == GroupKind::Subnet
        && let Some(cellular) = param(&g.params, "cellular")
    {
        subnet_conditions.insert(
            0,
            (
                NetworkExpression::Type(crate::runtime::network::NetworkType::Cellular),
                cellular.to_string(),
            ),
        );
    }
    if kind == GroupKind::Subnet {
        for (_, member) in &subnet_conditions {
            if !members
                .iter()
                .any(|candidate| candidate.eq_ignore_ascii_case(member))
            {
                members.push(member.clone());
            }
        }
        if let Some(cellular) = param(&g.params, "cellular")
            && !members
                .iter()
                .any(|candidate| candidate.eq_ignore_ascii_case(cellular))
        {
            members.push(cellular.to_string());
        }
        if let Some(default) = param(&g.params, "default")
            && !members
                .iter()
                .any(|candidate| candidate.eq_ignore_ascii_case(default))
        {
            members.push(default.to_string());
        }
    }

    // include-all-proxies=true
    if param_true(&g.params, "include-all-proxies") {
        let filter = param(&g.params, "policy-regex-filter");
        for ln in leaf_names {
            if members.iter().any(|m| m.eq_ignore_ascii_case(ln)) {
                continue;
            }
            if let Some(re) = filter
                && !simple_regex_match(re, ln)
            {
                continue;
            }
            members.push(ln.clone());
        }
    }

    let include_other_groups = param(&g.params, "include-other-group")
        .map(|raw| {
            raw.trim()
                .trim_matches('"')
                .split(',')
                .map(|group| group.trim().trim_matches('"').trim().to_string())
                .filter(|group| !group.is_empty())
                .collect()
        })
        .unwrap_or_default();

    let interval = if kind == GroupKind::Smart {
        SMART_PROBE_INTERVAL
    } else {
        param(&g.params, "interval")
            .and_then(|s| s.parse::<u64>().ok())
            .map(Duration::from_secs)
            .unwrap_or(Duration::from_secs(600))
    };
    let timeout = param(&g.params, "timeout")
        .and_then(|s| s.parse::<u64>().ok())
        .map(Duration::from_secs);
    let tolerance_ms = param(&g.params, "tolerance")
        .and_then(|s| s.parse().ok())
        .unwrap_or(100);
    let evaluate_before_use = param_true(&g.params, "evaluate-before-use");
    let persistent = param_true(&g.params, "persistent");
    let hidden = param_true(&g.params, "hidden");
    let default_member = param(&g.params, "default").map(|s| s.to_string());
    let underlying = param(&g.params, "underlying-proxy").map(str::to_string);
    let policy_path = param(&g.params, "policy-path").map(|s| s.to_string());
    // update-interval applies to policy-path refresh; default 24h
    let policy_path_update_interval = param(&g.params, "update-interval")
        .and_then(|s| s.parse::<u64>().ok())
        .map(Duration::from_secs)
        .unwrap_or(Duration::from_secs(86400));
    let policy_regex_filter = param(&g.params, "policy-regex-filter")
        .or_else(|| param(&g.params, "policy-path-regex-filter"))
        .map(|s| s.to_string());
    let external_policy_name_prefix =
        param(&g.params, "external-policy-name-prefix").map(|s| s.to_string());
    let external_policy_modifier =
        param(&g.params, "external-policy-modifier").map(|s| s.to_string());
    let smart_priorities = param(&g.params, "policy-priority")
        .map(parse_smart_priorities)
        .transpose()?
        .unwrap_or_default();

    // policy-path / include-* may leave members empty until remote load — OK for MVP
    Ok(GroupDef {
        name: name.to_string(),
        kind,
        direct_members: members.clone(),
        members,
        hidden,
        include_other_groups,
        interval,
        timeout,
        tolerance_ms,
        evaluate_before_use,
        persistent,
        default_member,
        subnet_conditions,
        underlying,
        policy_path,
        policy_path_update_interval,
        policy_regex_filter,
        external_policy_name_prefix,
        external_policy_modifier,
        smart_priorities,
    })
}

fn parse_smart_priorities(value: &str) -> Result<Vec<SmartPriorityRule>> {
    value
        .split(';')
        .map(str::trim)
        .filter(|rule| !rule.is_empty())
        .map(|rule| {
            let (pattern, adjustment) = rule
                .rsplit_once(':')
                .with_context(|| format!("invalid policy-priority rule `{rule}`"))?;
            let pattern = pattern.trim();
            let adjustment = adjustment
                .trim()
                .parse::<f64>()
                .with_context(|| format!("invalid policy-priority adjustment in `{rule}`"))?;
            if pattern.is_empty() || !adjustment.is_finite() || adjustment <= 0.0 {
                bail!("invalid policy-priority rule `{rule}`");
            }
            let matcher = fancy_regex::Regex::new(pattern)
                .map_err(|_| anyhow::anyhow!("invalid policy-priority rule `{rule}`"))?;
            Ok(SmartPriorityRule {
                pattern: pattern.to_string(),
                adjustment,
                matcher: Arc::new(matcher),
            })
        })
        .collect()
}

fn param<'a>(params: &'a BTreeMap<String, String>, key: &str) -> Option<&'a str> {
    params
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.as_str())
}

fn param_true(params: &BTreeMap<String, String>, key: &str) -> bool {
    param(params, key)
        .is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "true" | "yes" | "on" | "1"))
}

/// Extremely small subset: `^...` prefix / contains / full match without a regex crate.
fn simple_regex_match(pattern: &str, text: &str) -> bool {
    let p = pattern.trim();
    if p == ".*" || p == "*" {
        return true;
    }
    // treat as substring if no anchors
    if let Some(inner) = p.strip_prefix('^').and_then(|s| s.strip_suffix('$')) {
        return text.eq_ignore_ascii_case(inner);
    }
    if let Some(inner) = p.strip_prefix('^') {
        return text
            .to_ascii_lowercase()
            .starts_with(&inner.to_ascii_lowercase());
    }
    if let Some(inner) = p.strip_suffix('$') {
        return text
            .to_ascii_lowercase()
            .ends_with(&inner.to_ascii_lowercase());
    }
    text.to_ascii_lowercase().contains(&p.to_ascii_lowercase())
}

/// Parse proxy body into leaf (outbound + optional underlying-proxy).
pub fn leaf_from_proxy_body(body: &str) -> Result<LeafPolicy> {
    leaf_from_proxy_body_with_keystore(body, &KeystoreStore::default(), None)
}

fn leaf_from_proxy_body_with_keystore(
    body: &str,
    keystore: &KeystoreStore,
    profile: Option<&Profile>,
) -> Result<LeafPolicy> {
    let p = parse_proxy_body(body).map_err(|e| anyhow::anyhow!(e))?;
    let underlying = p
        .params
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("underlying-proxy"))
        .map(|(_, v)| v.trim().trim_matches('"').to_string())
        .filter(|s| !s.is_empty());
    if underlying.is_some()
        && matches!(
            p.type_name.to_ascii_lowercase().as_str(),
            "hysteria2" | "tuic" | "tuic-v5" | "masque"
        )
        && param_str(&p, "port-hopping").is_some_and(|value| !value.trim().is_empty())
    {
        bail!(
            "{} port-hopping cannot be combined with underlying-proxy",
            p.type_name
        );
    }
    let test_url = param_str(&p, "test-url").filter(|value| !value.is_empty());
    let test_timeout = match param_str(&p, "test-timeout") {
        Some(value) => Some(
            crate::runtime::general::parse_duration_secs(&value)
                .with_context(|| format!("invalid test-timeout `{value}`"))?,
        ),
        None => None,
    };
    let test_udp = param_str(&p, "test-udp")
        .map(|value| {
            UdpProbeTarget::parse(&value)
                .map_err(|error| anyhow::anyhow!("invalid test-udp `{value}`: {error}"))
        })
        .transpose()?;
    let interface = match param_str(&p, "interface") {
        Some(name) => Some(crate::runtime::outbound::InterfaceBinding::new(
            name.trim().trim_matches('"'),
            param_bool_or(&p, &["allow-other-interface"], false),
            param_bool_or(&p, &["dns-follow-interface"], false),
        )?),
        None => {
            if param_bool_or(&p, &["allow-other-interface"], false)
                || param_bool_or(&p, &["dns-follow-interface"], false)
            {
                bail!("allow-other-interface and dns-follow-interface require interface");
            }
            None
        }
    };
    let ip_version = param_str(&p, "ip-version")
        .map(|value| crate::runtime::outbound::IpVersion::parse(&value))
        .transpose()?
        .unwrap_or_default();
    let tfo = param_bool_or(&p, &["tfo"], false);
    let tos = param_str(&p, "tos")
        .map(|value| parse_tos(&value))
        .transpose()?;
    let ecn = param_str(&p, "ecn")
        .map(|value| crate::runtime::outbound::EcnMode::parse(&value))
        .transpose()?
        .unwrap_or_default();
    let block_quic = param_str(&p, "block-quic")
        .map(|value| crate::runtime::outbound::BlockQuicMode::parse(&value))
        .transpose()?
        .unwrap_or_default();
    let outbound = outbound_from_parsed(&p, keystore, profile)?;
    if matches!(outbound, Outbound::WireGuard(_) | Outbound::Tailscale(_))
        && test_url
            .as_deref()
            .is_some_and(|url| !url.starts_with("http://"))
    {
        bail!("layer-3 policy test-url must use plain HTTP");
    }
    if interface.is_some() && matches!(outbound, Outbound::WireGuard(_) | Outbound::Tailscale(_)) {
        bail!(
            "interface binding is not supported by {} policies",
            p.type_name
        );
    }
    let shadow_tls = shadow_tls_from_parsed(&p, &outbound)?;
    if shadow_tls.is_some()
        && matches!(
            outbound,
            Outbound::H2Connect {
                udp_relay: true,
                ..
            }
        )
    {
        bail!("h2-connect udp-relay cannot be combined with ShadowTLS");
    }
    Ok(LeafPolicy {
        outbound,
        interface,
        ip_version,
        tfo,
        tos,
        ecn,
        block_quic,
        shadow_tls,
        underlying,
        test_url,
        test_timeout,
        test_udp,
    })
}

/// Back-compat helper used by tests.
pub fn outbound_from_proxy_body(body: &str) -> Result<Outbound> {
    Ok(leaf_from_proxy_body(body)?.outbound)
}

/// Validate and build one proxy body with the profile's `[Keystore]` context.
///
/// The compatibility report uses this path for `client-cert` policies so it
/// does not incorrectly classify a valid PKCS#12 reference as unsupported.
pub(crate) fn outbound_from_proxy_body_with_profile(
    body: &str,
    profile: &Profile,
) -> Result<Outbound> {
    let keystore = KeystoreStore::from_profile(profile)?;
    Ok(leaf_from_proxy_body_with_keystore(body, &keystore, Some(profile))?.outbound)
}

#[cfg(test)]
pub(crate) fn test_client_pkcs12(password: &str) -> String {
    use base64::Engine as _;

    let certified = rcgen::generate_simple_self_signed(vec!["client.example.test".into()]).unwrap();
    let private_key =
        p12_keystore::PrivateKey::from_der(&certified.signing_key.serialize_der()).unwrap();
    let certificate = p12_keystore::Certificate::from_der(certified.cert.der()).unwrap();
    let chain = p12_keystore::PrivateKeyChain::new("client", private_key, [certificate]);
    let mut store = p12_keystore::KeyStore::new();
    store.add_entry(
        "client",
        p12_keystore::KeyStoreEntry::PrivateKeyChain(chain),
    );
    base64::engine::general_purpose::STANDARD.encode(store.writer(password).write().unwrap())
}

fn param_bool(p: &crate::profile::ParsedProxy, keys: &[&str]) -> bool {
    param_bool_or(p, keys, false)
}

fn parse_tos(value: &str) -> Result<u8> {
    let value = value.trim();
    if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        u8::from_str_radix(hex, 16).with_context(|| format!("invalid hexadecimal tos `{value}`"))
    } else {
        value
            .parse::<u8>()
            .with_context(|| format!("invalid decimal tos `{value}`; expected 0 through 255"))
    }
}

fn param_bool_or(p: &crate::profile::ParsedProxy, keys: &[&str], default: bool) -> bool {
    p.params
        .iter()
        .find(|(k, _)| keys.iter().any(|x| k.eq_ignore_ascii_case(x)))
        .map(|(_, v)| matches!(v.to_ascii_lowercase().as_str(), "true" | "1" | "yes" | "on"))
        .unwrap_or(default)
}

fn param_bool_strict(p: &crate::profile::ParsedProxy, key: &str) -> Result<Option<bool>> {
    let Some(value) = param_str(p, key) else {
        return Ok(None);
    };
    match value.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Ok(Some(true)),
        "false" | "0" | "no" | "off" => Ok(Some(false)),
        _ => bail!("invalid boolean `{value}` for `{key}`"),
    }
}

fn param_str(p: &crate::profile::ParsedProxy, key: &str) -> Option<String> {
    p.params
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.clone())
}

fn tls_alpn(p: &crate::profile::ParsedProxy) -> Vec<String> {
    param_str(p, "alpn")
        .map(|value| {
            value
                .split([',', ';', '|'])
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn tls_fingerprint(p: &crate::profile::ParsedProxy) -> Result<Option<[u8; 32]>> {
    let Some(value) = param_str(p, "server-cert-fingerprint-sha256") else {
        return Ok(None);
    };
    let compact: String = value
        .chars()
        .filter(|character| *character != ':')
        .collect();
    let bytes = hex::decode(&compact)
        .with_context(|| "server-cert-fingerprint-sha256 must be hexadecimal")?;
    let fingerprint: [u8; 32] = bytes.try_into().map_err(|bytes: Vec<u8>| {
        anyhow::anyhow!(
            "server-cert-fingerprint-sha256 must contain 32 bytes, got {}",
            bytes.len()
        )
    })?;
    Ok(Some(fingerprint))
}

fn shadow_tls_from_parsed(
    p: &crate::profile::ParsedProxy,
    outbound: &Outbound,
) -> Result<Option<ShadowTlsConfig>> {
    let password = param_str(p, "shadow-tls-password");
    let sni = param_str(p, "shadow-tls-sni")
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty());
    let version = param_str(p, "shadow-tls-version");
    if password.is_none() && sni.is_none() && version.is_none() {
        return Ok(None);
    }
    let password = password
        .filter(|value| !value.is_empty())
        .context("ShadowTLS requires a non-empty shadow-tls-password")?;
    let version = match version.as_deref().map(str::trim).unwrap_or("2") {
        "2" => ShadowTlsVersion::V2,
        "3" => ShadowTlsVersion::V3,
        value => bail!("unsupported shadow-tls-version `{value}`; expected 2 or 3"),
    };
    if version == ShadowTlsVersion::V3
        && sni
            .as_deref()
            .is_none_or(|value| value.eq_ignore_ascii_case("off"))
    {
        bail!("ShadowTLS v3 requires a hostname in shadow-tls-sni");
    }
    if outbound.proxy_endpoint().is_none() {
        bail!(
            "ShadowTLS cannot wrap `{}` because it has no TCP proxy endpoint",
            p.type_name
        );
    }
    if matches!(
        outbound,
        Outbound::Shadowsocks {
            plugin: Some(_),
            ..
        }
    ) {
        bail!("ShadowTLS cannot be combined with a Shadowsocks SIP003 plugin");
    }
    Ok(Some(ShadowTlsConfig::new(
        password,
        sni,
        version,
        param_bool(p, &["skip-cert-verify", "skip-server-cert-verify"]),
        tls_fingerprint(p)?,
        tls_alpn(p),
        param_str(p, "server-cert-verify-name"),
    )))
}

fn outbound_from_parsed(
    p: &crate::profile::ParsedProxy,
    keystore: &KeystoreStore,
    profile: Option<&Profile>,
) -> Result<Outbound> {
    let t = p.type_name.to_ascii_lowercase();
    let uses_tls = match t.as_str() {
        "https" | "socks5-tls" | "trojan" | "anytls" | "hysteria2" | "tuic" | "tuic-v5"
        | "h2-connect" | "trust-tunnel" | "masque" => true,
        "vmess" => param_str(p, "sni").is_some() || param_bool(p, &["tls"]),
        _ => false,
    };
    let client_identity = match param_str(p, "client-cert") {
        Some(name) if uses_tls => Some(keystore.client_identity(&name)?),
        Some(_) => bail!(
            "client-cert is only valid for a TLS or QUIC policy, not `{}`",
            p.type_name
        ),
        None => None,
    };
    match t.as_str() {
        "direct" => Ok(Outbound::Direct),
        "reject" | "reject-drop" | "reject-no-drop" | "reject-tinygif" => Ok(Outbound::Reject(
            crate::runtime::reject::RejectPolicy::from_proxy_type(&t)
                .expect("matched REJECT alias type must have a policy mapping"),
        )),
        "http" | "https" => {
            let tls = t == "https";
            Ok(Outbound::Http {
                server: p
                    .server
                    .clone()
                    .ok_or_else(|| anyhow::anyhow!("missing server"))?,
                port: p.port.ok_or_else(|| anyhow::anyhow!("missing port"))?,
                username: param_str(p, "username").or_else(|| p.positional.first().cloned()),
                password: param_str(p, "password").or_else(|| p.positional.get(1).cloned()),
                tls,
                sni: param_str(p, "sni"),
                skip_cert_verify: param_bool(p, &["skip-cert-verify", "skip-server-cert-verify"]),
                server_cert_fingerprint_sha256: tls_fingerprint(p)?,
                alpn: tls_alpn(p),
                client_identity: client_identity.clone(),
                server_cert_verify_name: param_str(p, "server-cert-verify-name"),
                always_use_connect: param_bool(p, &["always-use-connect"]),
                headers: param_str(p, "headers"),
            })
        }
        "socks5" | "socks5-tls" => {
            let tls = t == "socks5-tls";
            Ok(Outbound::Socks5 {
                server: p
                    .server
                    .clone()
                    .ok_or_else(|| anyhow::anyhow!("missing server"))?,
                port: p.port.ok_or_else(|| anyhow::anyhow!("missing port"))?,
                username: param_str(p, "username").or_else(|| p.positional.first().cloned()),
                password: param_str(p, "password").or_else(|| p.positional.get(1).cloned()),
                tls,
                sni: param_str(p, "sni"),
                skip_cert_verify: param_bool(p, &["skip-cert-verify", "skip-common-name-verify"]),
                server_cert_fingerprint_sha256: tls_fingerprint(p)?,
                alpn: tls_alpn(p),
                client_identity: client_identity.clone(),
                server_cert_verify_name: param_str(p, "server-cert-verify-name"),
                udp_relay: param_bool(p, &["udp-relay"]),
            })
        }
        "ss" => {
            let method = param_str(p, "encrypt-method")
                .ok_or_else(|| anyhow::anyhow!("ss missing encrypt-method"))?;
            let parsed_method = SsMethod::parse(&method)?;
            // `none` requires no password; every other method does.
            let password = if parsed_method == SsMethod::None {
                param_str(p, "password").unwrap_or_default()
            } else {
                param_str(p, "password").ok_or_else(|| anyhow::anyhow!("ss missing password"))?
            };
            let udp_port = param_str(p, "udp-port")
                .map(|value| {
                    value
                        .parse::<u16>()
                        .with_context(|| format!("invalid Shadowsocks udp-port `{value}`"))
                        .and_then(|port| {
                            if port == 0 {
                                bail!("Shadowsocks udp-port must be between 1 and 65535");
                            }
                            Ok(port)
                        })
                })
                .transpose()?;
            let plugin = param_str(p, "plugin");
            let plugin_opts = param_str(p, "plugin-opts");
            if plugin
                .as_deref()
                .is_some_and(|value| value.trim().is_empty())
            {
                bail!("Shadowsocks SIP003 plugin executable must not be empty");
            }
            if plugin_opts.is_some() && plugin.is_none() {
                bail!("Shadowsocks plugin-opts requires plugin");
            }
            if plugin.is_some() && param_str(p, "obfs").is_some() {
                bail!("Shadowsocks SIP003 plugin cannot be combined with built-in obfs");
            }
            if plugin.is_some() && param_bool(p, &["udp-relay"]) {
                bail!("classic Shadowsocks SIP003 plugins do not carry UDP");
            }
            Ok(Outbound::Shadowsocks {
                server: p
                    .server
                    .clone()
                    .ok_or_else(|| anyhow::anyhow!("missing server"))?,
                port: p.port.ok_or_else(|| anyhow::anyhow!("missing port"))?,
                method: parsed_method,
                password,
                obfs: param_str(p, "obfs"),
                obfs_host: param_str(p, "obfs-host"),
                obfs_uri: param_str(p, "obfs-uri"),
                plugin,
                plugin_opts,
                udp_port,
                udp_relay: param_bool(p, &["udp-relay"]),
            })
        }
        "trojan" => {
            let password = param_str(p, "password")
                .ok_or_else(|| anyhow::anyhow!("trojan missing password"))?;
            let ws = param_bool(p, &["ws"]);
            Ok(Outbound::Trojan {
                server: p
                    .server
                    .clone()
                    .ok_or_else(|| anyhow::anyhow!("missing server"))?,
                port: p.port.ok_or_else(|| anyhow::anyhow!("missing port"))?,
                password,
                sni: param_str(p, "sni"),
                skip_cert_verify: param_bool(p, &["skip-cert-verify", "skip-server-cert-verify"]),
                server_cert_fingerprint_sha256: tls_fingerprint(p)?,
                alpn: tls_alpn(p),
                client_identity: client_identity.clone(),
                server_cert_verify_name: param_str(p, "server-cert-verify-name"),
                ws,
                ws_path: param_str(p, "ws-path"),
                ws_headers: param_str(p, "ws-headers"),
            })
        }
        "snell" => {
            let psk = param_str(p, "psk").ok_or_else(|| anyhow::anyhow!("snell missing psk"))?;
            let version_value = param_str(p, "version").unwrap_or_else(|| "1".to_string());
            let version = version_value
                .parse::<u8>()
                .with_context(|| format!("invalid Snell version `{version_value}`"))?;
            let server = p
                .server
                .clone()
                .ok_or_else(|| anyhow::anyhow!("missing server"))?;
            let port = p.port.ok_or_else(|| anyhow::anyhow!("missing port"))?;
            let udp_port = param_str(p, "udp-port")
                .map(|value| {
                    value
                        .parse::<u16>()
                        .with_context(|| format!("invalid Snell udp-port `{value}`"))
                        .and_then(|port| {
                            if port == 0 {
                                bail!("Snell udp-port must be between 1 and 65535");
                            }
                            Ok(port)
                        })
                })
                .transpose()?;
            let user_key = param_str(p, "user-key").unwrap_or_default();
            let mode_value = param_str(p, "mode");
            if version != 6 && mode_value.is_some() {
                bail!("Snell mode is only supported by v6, not version {version}");
            }
            let obfs = param_str(p, "obfs");
            if version == 6
                && (obfs.is_some()
                    || param_str(p, "obfs-host").is_some()
                    || param_str(p, "obfs-uri").is_some())
            {
                bail!("Snell v6 does not support obfuscation parameters");
            }
            if let Some(mode) = obfs.as_deref() {
                if version <= 3 && !matches!(mode.to_ascii_lowercase().as_str(), "http" | "tls") {
                    bail!("Snell v1-v3 obfs expects `http` or `tls`, got `{mode}`");
                }
                if matches!(version, 4 | 5) {
                    if mode.eq_ignore_ascii_case("tls") {
                        bail!(
                            "Snell version {version} does not support TLS obfuscating (Surge rejects obfs=tls on v4/v5)"
                        );
                    }
                    if !mode.eq_ignore_ascii_case("http") {
                        bail!("Snell obfs only supports `http`, got `{mode}`");
                    }
                }
            }
            match version {
                1..=3 => {
                    // v1: chacha20-poly1305; v2/v3: aes-128-gcm (SS AEAD-2017
                    // framing). v2 always reuses; v1/v3 never do. Surge allows
                    // http/tls obfs on v1-v3.
                    let reuse = version == 2;
                    let obfs_host = param_str(p, "obfs-host");
                    let obfs_uri = param_str(p, "obfs-uri");
                    Ok(Outbound::Snell {
                        server,
                        port,
                        udp_port,
                        psk,
                        version,
                        reuse,
                        obfs,
                        obfs_host,
                        obfs_uri,
                    })
                }
                4 | 5 => {
                    let reuse = param_bool_strict(p, "reuse")?.unwrap_or(false);
                    let obfs_host = param_str(p, "obfs-host");
                    let obfs_uri = param_str(p, "obfs-uri");
                    Ok(Outbound::Snell {
                        server,
                        port,
                        udp_port,
                        psk,
                        version,
                        reuse,
                        obfs,
                        obfs_host,
                        obfs_uri,
                    })
                }
                6 => {
                    let mode_value = mode_value.unwrap_or_else(|| "default".to_string());
                    let mode = crate::runtime::outbound::snell::v6::Mode::parse(&mode_value)
                        .ok_or_else(|| {
                            anyhow::anyhow!(
                                "Snell v6 mode must be `default`, `unshaped` or `unsafe-raw`, got `{mode_value}`"
                            )
                        })?;
                    Ok(Outbound::SnellV6 {
                        server,
                        port,
                        udp_port,
                        psk,
                        user_key,
                        mode,
                        reuse: param_bool_strict(p, "reuse")?.unwrap_or(false),
                    })
                }
                _ => {
                    bail!("unsupported Snell version `{version}`; Spike implements v1 through v6")
                }
            }
        }
        "anytls" => {
            let password = param_str(p, "password")
                .ok_or_else(|| anyhow::anyhow!("anytls missing password"))?;
            Ok(Outbound::AnyTls {
                server: p
                    .server
                    .clone()
                    .ok_or_else(|| anyhow::anyhow!("missing server"))?,
                port: p.port.ok_or_else(|| anyhow::anyhow!("missing port"))?,
                password,
                sni: param_str(p, "sni"),
                skip_cert_verify: param_bool(p, &["skip-cert-verify", "skip-server-cert-verify"]),
                server_cert_fingerprint_sha256: tls_fingerprint(p)?,
                alpn: tls_alpn(p),
                client_identity: client_identity.clone(),
                server_cert_verify_name: param_str(p, "server-cert-verify-name"),
                reuse: param_bool_or(p, &["reuse"], true),
            })
        }
        "hysteria2" => {
            let password = param_str(p, "password")
                .ok_or_else(|| anyhow::anyhow!("hysteria2 missing password"))?;
            let salamander = param_str(p, "salamander-password");
            let gecko = param_str(p, "gecko-password");
            if salamander.is_some() && gecko.is_some() {
                bail!("hysteria2 salamander-password and gecko-password are mutually exclusive");
            }
            let hopping_interval = param_str(p, "port-hopping-interval");
            let port_hopping = param_str(p, "port-hopping")
                .map(|value| {
                    crate::runtime::outbound::port_hopping::PortHoppingConfig::parse(
                        &value,
                        hopping_interval.as_deref(),
                    )
                })
                .transpose()?;
            Ok(Outbound::Hysteria2 {
                server: p
                    .server
                    .clone()
                    .ok_or_else(|| anyhow::anyhow!("missing server"))?,
                port: p.port.ok_or_else(|| anyhow::anyhow!("missing port"))?,
                password,
                sni: param_str(p, "sni"),
                skip_cert_verify: param_bool(p, &["skip-cert-verify", "skip-server-cert-verify"]),
                server_cert_fingerprint_sha256: tls_fingerprint(p)?,
                alpn: tls_alpn(p),
                client_identity: client_identity.clone(),
                server_cert_verify_name: param_str(p, "server-cert-verify-name"),
                port_hopping,
                salamander,
                gecko,
                download_bandwidth: param_str(p, "download-bandwidth"),
                upload_bandwidth: param_str(p, "upload-bandwidth"),
            })
        }
        "h2-connect" | "trust-tunnel" => {
            let trust = p.type_name.eq_ignore_ascii_case("trust-tunnel");
            let h3 = param_bool_strict(p, "h3")?.unwrap_or(false);
            if h3 && !trust {
                bail!("h3 is only supported by trust-tunnel");
            }
            if trust && param_bool(p, &["udp-relay"]) {
                bail!("trust-tunnel does not support udp-relay");
            }
            let mut username = param_str(p, "username");
            let mut password = param_str(p, "password");
            if trust {
                username = Some(
                    username
                        .filter(|value| !value.is_empty())
                        .ok_or_else(|| anyhow::anyhow!("trust-tunnel missing username"))?,
                );
                password = Some(
                    password
                        .filter(|value| !value.is_empty())
                        .ok_or_else(|| anyhow::anyhow!("trust-tunnel missing password"))?,
                );
            }
            Ok(Outbound::H2Connect {
                server: p
                    .server
                    .clone()
                    .ok_or_else(|| anyhow::anyhow!("missing server"))?,
                port: p.port.ok_or_else(|| anyhow::anyhow!("missing port"))?,
                username,
                password,
                sni: param_str(p, "sni"),
                skip_cert_verify: param_bool(p, &["skip-cert-verify", "skip-server-cert-verify"]),
                server_cert_fingerprint_sha256: tls_fingerprint(p)?,
                alpn: tls_alpn(p),
                client_identity: client_identity.clone(),
                server_cert_verify_name: param_str(p, "server-cert-verify-name"),
                headers: param_str(p, "headers"),
                max_streams: crate::runtime::outbound::h2_connect::parse_max_streams(
                    param_str(p, "max-streams").as_deref(),
                ),
                udp_relay: !trust && param_bool(p, &["udp-relay"]),
                trust_tunnel: trust,
                h3,
            })
        }
        "masque" => {
            let hopping_interval = param_str(p, "port-hopping-interval");
            let port_hopping = param_str(p, "port-hopping")
                .map(|value| {
                    crate::runtime::outbound::port_hopping::PortHoppingConfig::parse(
                        &value,
                        hopping_interval.as_deref(),
                    )
                })
                .transpose()?;
            Ok(Outbound::Masque {
                server: p
                    .server
                    .clone()
                    .ok_or_else(|| anyhow::anyhow!("missing server"))?,
                port: p.port.ok_or_else(|| anyhow::anyhow!("missing port"))?,
                username: param_str(p, "username"),
                password: param_str(p, "password"),
                sni: param_str(p, "sni"),
                skip_cert_verify: param_bool(p, &["skip-cert-verify", "skip-server-cert-verify"]),
                server_cert_fingerprint_sha256: tls_fingerprint(p)?,
                alpn: tls_alpn(p),
                client_identity: client_identity.clone(),
                server_cert_verify_name: param_str(p, "server-cert-verify-name"),
                port_hopping,
            })
        }
        "vmess" => {
            // Surge defaults vmess-aead to false (legacy alterId handshake).
            let aead = param_bool_strict(p, "vmess-aead")?.unwrap_or(false);
            let uuid = param_str(p, "username")
                .ok_or_else(|| anyhow::anyhow!("vmess missing username (uuid)"))?;
            let security = crate::runtime::outbound::vmess::VmessSecurity::parse(
                param_str(p, "encrypt-method").as_deref().unwrap_or("auto"),
            );
            let sni = param_str(p, "sni");
            let ws = param_bool(p, &["ws"]);
            // WebSocket and TLS are independent transports. Surge only uses
            // TLS when TLS parameters request it; `ws=true` can mean plain WS.
            let tls = sni.is_some() || param_bool(p, &["tls"]);
            Ok(Outbound::Vmess {
                server: p
                    .server
                    .clone()
                    .ok_or_else(|| anyhow::anyhow!("missing server"))?,
                port: p.port.ok_or_else(|| anyhow::anyhow!("missing port"))?,
                uuid,
                security,
                tls,
                sni,
                skip_cert_verify: param_bool(p, &["skip-cert-verify", "skip-server-cert-verify"]),
                server_cert_fingerprint_sha256: tls_fingerprint(p)?,
                alpn: tls_alpn(p),
                client_identity: client_identity.clone(),
                server_cert_verify_name: param_str(p, "server-cert-verify-name"),
                aead,
                ws,
                ws_path: param_str(p, "ws-path"),
                ws_headers: param_str(p, "ws-headers"),
            })
        }
        "tuic" | "tuic-v5" => {
            let is_v5 = t == "tuic-v5";
            let (token, uuid, password) = if is_v5 {
                (
                    None,
                    Some(
                        param_str(p, "uuid")
                            .or_else(|| param_str(p, "username"))
                            .ok_or_else(|| anyhow::anyhow!("tuic-v5 requires uuid="))?,
                    ),
                    Some(
                        param_str(p, "password")
                            .ok_or_else(|| anyhow::anyhow!("tuic-v5 requires password="))?,
                    ),
                )
            } else {
                (
                    Some(
                        param_str(p, "token")
                            .ok_or_else(|| anyhow::anyhow!("tuic requires token="))?,
                    ),
                    None,
                    None,
                )
            };
            let alpn = tls_alpn(p);
            let hopping_interval = param_str(p, "port-hopping-interval");
            let port_hopping = param_str(p, "port-hopping")
                .map(|value| {
                    crate::runtime::outbound::port_hopping::PortHoppingConfig::parse(
                        &value,
                        hopping_interval.as_deref(),
                    )
                })
                .transpose()?;
            Ok(Outbound::Tuic {
                server: p
                    .server
                    .clone()
                    .ok_or_else(|| anyhow::anyhow!("missing server"))?,
                port: p.port.ok_or_else(|| anyhow::anyhow!("missing port"))?,
                token,
                uuid,
                password,
                sni: param_str(p, "sni"),
                skip_cert_verify: param_bool(p, &["skip-cert-verify", "skip-server-cert-verify"]),
                server_cert_fingerprint_sha256: tls_fingerprint(p)?,
                alpn,
                client_identity,
                server_cert_verify_name: param_str(p, "server-cert-verify-name"),
                port_hopping,
            })
        }
        "ssh" => {
            let username = param_str(p, "username")
                .filter(|value| !value.is_empty())
                .context("ssh missing username")?;
            let auth = if let Some(key_name) = param_str(p, "private-key") {
                SshAuth::PrivateKey(keystore.ssh_private_key(&key_name)?)
            } else {
                SshAuth::Password(
                    param_str(p, "password")
                        .filter(|value| !value.is_empty())
                        .context("ssh requires a non-empty password or private-key")?,
                )
            };
            Ok(Outbound::Ssh(SshConfig {
                server: p
                    .server
                    .clone()
                    .ok_or_else(|| anyhow::anyhow!("missing server"))?,
                port: p.port.ok_or_else(|| anyhow::anyhow!("missing port"))?,
                username,
                auth,
                idle_timeout: SshConfig::idle_timeout(param_str(p, "idle-timeout").as_deref())?,
                server_fingerprints: crate::runtime::outbound::ssh::parse_server_fingerprints(
                    param_str(p, "server-fingerprint").as_deref(),
                )?,
            }))
        }
        "wireguard" => {
            let section_name = param_str(p, "section-name")
                .filter(|value| !value.is_empty())
                .context("wireguard missing section-name")?;
            let profile = profile.context(
                "wireguard runtime construction requires its referenced profile section",
            )?;
            Ok(Outbound::WireGuard(
                crate::runtime::outbound::wireguard::config_from_profile(profile, &section_name)?,
            ))
        }
        "tailscale" => {
            let section_name = param_str(p, "section-name")
                .filter(|value| !value.is_empty())
                .context("tailscale missing section-name")?;
            let profile = profile.context(
                "tailscale runtime construction requires its referenced profile section",
            )?;
            Ok(Outbound::Tailscale(
                crate::runtime::outbound::tailscale::config_from_profile(profile, &section_name)?,
            ))
        }
        "external" => Ok(Outbound::External(
            crate::runtime::outbound::external::ExternalConfig::from_parsed(p)?,
        )),
        other => bail!("runtime does not support proxy type `{other}` yet"),
    }
}

/// Dedup helper for tests.
#[allow(dead_code)]
pub fn unique_members(members: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for m in members {
        if seen.insert(m.to_ascii_lowercase()) {
            out.push(m.clone());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{ParseOptions, parse_str};

    #[test]
    fn builtin_reject_aliases_preserve_their_variant() {
        let profile = parse_str(
            "[Proxy]\nOff = reject\nSilent = reject-drop\nRetry = reject-no-drop\nPixel = reject-tinygif\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let table = PolicyTable::from_profile(&profile).unwrap();
        for (name, expected) in [
            ("Off", crate::runtime::reject::RejectPolicy::Reject),
            ("Silent", crate::runtime::reject::RejectPolicy::Drop),
            ("Retry", crate::runtime::reject::RejectPolicy::NoDrop),
            ("Pixel", crate::runtime::reject::RejectPolicy::TinyGif),
        ] {
            assert!(matches!(
                table.find_leaf(name).unwrap().outbound,
                Outbound::Reject(actual) if actual == expected
            ));
        }
    }

    #[test]
    fn vmess_parsed() {
        let leaf = leaf_from_proxy_body(
            "vmess, 1.2.3.4, 443, username=0233d11c-15a4-47d3-ade3-48ffca0ce119, encrypt-method=auto, sni=www.example.com, skip-cert-verify=true",
        )
        .unwrap();
        match leaf.outbound {
            Outbound::Vmess {
                server,
                port,
                uuid,
                tls,
                sni,
                skip_cert_verify,
                ..
            } => {
                assert_eq!(server, "1.2.3.4");
                assert_eq!(port, 443);
                assert!(uuid.contains("0233d11c"));
                assert!(tls);
                assert_eq!(sni.as_deref(), Some("www.example.com"));
                assert!(skip_cert_verify);
            }
            _ => panic!("expected vmess"),
        }
    }

    #[test]
    fn vmess_websocket_does_not_imply_tls_and_aead_is_opt_in() {
        match outbound_from_proxy_body(
            "vmess, 1.2.3.4, 80, username=0233d11c-15a4-47d3-ade3-48ffca0ce119, ws=true, vmess-aead=true",
        )
        .unwrap()
        {
            Outbound::Vmess { tls, ws, .. } => {
                assert!(!tls);
                assert!(ws);
            }
            _ => panic!("expected vmess"),
        }

        // vmess-aead=false selects the legacy alterId handshake.
        match outbound_from_proxy_body(
            "vmess, 1.2.3.4, 80, username=0233d11c-15a4-47d3-ade3-48ffca0ce119, vmess-aead=false",
        )
        .unwrap()
        {
            Outbound::Vmess { aead, .. } => assert!(!aead),
            _ => panic!("expected vmess"),
        }
        // Omitted vmess-aead defaults to legacy (Surge semantics).
        match outbound_from_proxy_body(
            "vmess, 1.2.3.4, 80, username=0233d11c-15a4-47d3-ade3-48ffca0ce119",
        )
        .unwrap()
        {
            Outbound::Vmess { aead, .. } => assert!(!aead),
            _ => panic!("expected vmess"),
        }
        assert!(
            outbound_from_proxy_body(
                "vmess, 1.2.3.4, 80, username=0233d11c-15a4-47d3-ade3-48ffca0ce119, vmess-aead=maybe"
            )
            .unwrap_err()
            .to_string()
            .contains("invalid boolean")
        );
    }

    #[test]
    fn common_tls_parameters_are_parsed_and_dangerous_gaps_fail_closed() {
        let fingerprint = "11:".repeat(31) + "11";
        let outbound = outbound_from_proxy_body(&format!(
            "https, proxy.example, 443, server-cert-fingerprint-sha256={fingerprint}, alpn=http/1.1"
        ))
        .unwrap();
        match outbound {
            Outbound::Http {
                server_cert_fingerprint_sha256,
                alpn,
                ..
            } => {
                assert_eq!(server_cert_fingerprint_sha256, Some([0x11; 32]));
                assert_eq!(alpn, ["http/1.1"]);
            }
            _ => panic!("expected HTTPS outbound"),
        }

        let outbound = outbound_from_proxy_body(
            "https, proxy.example, 443, sni=cdn.example.com, server-cert-verify-name=origin.example.com",
        )
        .unwrap();
        match outbound {
            Outbound::Http {
                sni,
                server_cert_verify_name,
                ..
            } => {
                assert_eq!(sni.as_deref(), Some("cdn.example.com"));
                assert_eq!(
                    server_cert_verify_name.as_deref(),
                    Some("origin.example.com")
                );
            }
            _ => panic!("expected HTTPS outbound"),
        }

        assert!(
            outbound_from_proxy_body(
                "https, proxy.example, 443, server-cert-fingerprint-sha256=abcd"
            )
            .unwrap_err()
            .to_string()
            .contains("must contain 32 bytes")
        );
        assert!(
            outbound_from_proxy_body("https, proxy.example, 443, client-cert=my-cert")
                .unwrap_err()
                .to_string()
                .contains("client-cert")
        );
        let shadow = leaf_from_proxy_body(
            "snell, proxy.example, 443, psk=mock-secret, version=4, shadow-tls-password=mock-shadow-secret, shadow-tls-version=3, shadow-tls-sni=camouflage.example.test",
        )
        .unwrap();
        assert_eq!(
            shadow.shadow_tls.as_ref().unwrap().version(),
            ShadowTlsVersion::V3
        );
        let debug = format!("{:?}", shadow.shadow_tls);
        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains("mock-shadow-secret"));
        assert!(
            leaf_from_proxy_body(
                "snell, proxy.example, 443, psk=mock-secret, version=4, shadow-tls-password=mock-shadow-secret, shadow-tls-version=3"
            )
            .unwrap_err()
            .to_string()
            .contains("requires a hostname")
        );
        assert!(
            leaf_from_proxy_body(
                "hysteria2, proxy.example, 443, password=mock-secret, shadow-tls-password=mock-shadow-secret"
            )
            .unwrap_err()
            .to_string()
            .contains("no TCP proxy endpoint")
        );
    }

    #[test]
    fn client_cert_loads_pkcs12_from_keystore_and_builds_tls_config() {
        let encoded = test_client_pkcs12("mock-pass");
        let profile = parse_str(
            &format!(
                "[Proxy]\nSecure = https, proxy.example.test, 443, skip-cert-verify=true, client-cert=Client Identity\n\
                 [Keystore]\nClient Identity = base64={encoded}, password=mock-pass\n"
            ),
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let table = PolicyTable::from_profile(&profile).unwrap();
        let identity = match &table.find_leaf("Secure").unwrap().outbound {
            Outbound::Http {
                client_identity: Some(identity),
                ..
            } => identity,
            other => panic!("expected HTTPS client identity, got {other:?}"),
        };
        crate::runtime::outbound::trojan::cached_tls_config_alpn_with_identity(
            true,
            None,
            &[],
            None,
            false,
            Some(identity),
        )
        .unwrap();
        let debug = format!("{:?}", table.find_leaf("Secure").unwrap().outbound);
        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains(&encoded));
    }

    #[test]
    fn client_cert_rejects_wrong_keystore_type_password_and_plain_transport() {
        let encoded = test_client_pkcs12("mock-pass");
        for (source, expected) in [
            (
                format!(
                    "[Proxy]\nSecure = https, proxy.example.test, 443, client-cert=Client\n\
                     [Keystore]\nClient = type=openssh-private-key, base64={encoded}\n"
                ),
                "must reference a p12",
            ),
            (
                format!(
                    "[Proxy]\nSecure = https, proxy.example.test, 443, client-cert=Client\n\
                     [Keystore]\nClient = type=p12, base64={encoded}, password=wrong-pass\n"
                ),
                "PKCS#12 data or password is invalid",
            ),
            (
                format!(
                    "[Proxy]\nPlain = http, proxy.example.test, 80, client-cert=Client\n\
                     [Keystore]\nClient = type=p12, base64={encoded}, password=mock-pass\n"
                ),
                "only valid for a TLS or QUIC policy",
            ),
        ] {
            let profile = parse_str(
                &source,
                &ParseOptions {
                    expand_includes: false,
                    ..Default::default()
                },
            )
            .unwrap();
            let error = PolicyTable::from_profile(&profile).unwrap_err();
            assert!(
                format!("{error:#}").contains(expected),
                "unexpected error: {error:#}"
            );
        }
    }

    #[test]
    fn ssh_password_and_private_key_profiles_build_runtime_outbounds() {
        let password = outbound_from_proxy_body(
            "ssh, proxy.example.test, 22, username=mock-user, password=mock-pass, idle-timeout=45",
        )
        .unwrap();
        match password {
            Outbound::Ssh(config) => {
                assert_eq!(config.username, "mock-user");
                assert_eq!(config.idle_timeout, Duration::from_secs(45));
                assert!(matches!(config.auth, SshAuth::Password(_)));
                let debug = format!("{config:?}");
                assert!(debug.contains("<redacted>"));
                assert!(!debug.contains("mock-pass"));
            }
            other => panic!("expected SSH outbound, got {other:?}"),
        }

        let key =
            russh::keys::PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519)
                .unwrap();
        let encoded = base64::engine::general_purpose::STANDARD.encode(
            key.to_openssh(russh::keys::ssh_key::LineEnding::LF)
                .unwrap()
                .as_bytes(),
        );
        let profile = parse_str(
            &format!(
                "[Proxy]\nSecure Shell = ssh, proxy.example.test, 22, username=mock-user, private-key=Client Key\n\
                 [Keystore]\nClient Key = type=openssh-private-key, base64={encoded}\n"
            ),
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let table = PolicyTable::from_profile(&profile).unwrap();
        match &table.find_leaf("Secure Shell").unwrap().outbound {
            Outbound::Ssh(config) => {
                assert!(matches!(config.auth, SshAuth::PrivateKey(_)));
                assert_eq!(config.idle_timeout, Duration::from_secs(180));
            }
            other => panic!("expected SSH outbound, got {other:?}"),
        }
    }

    #[test]
    fn ssh_rejects_invalid_key_timeout_and_fingerprint_configuration() {
        for (source, expected) in [
            (
                "[Proxy]\nSecure Shell = ssh, proxy.example.test, 22, username=mock-user, private-key=Missing\n",
                "unknown keystore item",
            ),
            (
                "[Proxy]\nSecure Shell = ssh, proxy.example.test, 22, username=mock-user, private-key=Client\n[Keystore]\nClient = type=p12, base64=bW9jaw==, password=mock-pass\n",
                "must reference an openssh-private-key",
            ),
            (
                "[Proxy]\nSecure Shell = ssh, proxy.example.test, 22, username=mock-user, password=mock-pass, idle-timeout=0\n",
                "must be greater than zero",
            ),
            (
                "[Proxy]\nSecure Shell = ssh, proxy.example.test, 22, username=mock-user, password=mock-pass, server-fingerprint=ssh-ed25519 invalid\n",
                "invalid public key",
            ),
        ] {
            let profile = parse_str(
                source,
                &ParseOptions {
                    expand_includes: false,
                    ..Default::default()
                },
            )
            .unwrap();
            let error = PolicyTable::from_profile(&profile).unwrap_err();
            assert!(
                format!("{error:#}").contains(expected),
                "unexpected error: {error:#}"
            );
        }
    }

    #[test]
    fn tuic_token_parsed() {
        let leaf = leaf_from_proxy_body(
            "tuic, 1.2.3.4, 443, token=secret, alpn=h3, skip-cert-verify=true",
        )
        .unwrap();
        match leaf.outbound {
            Outbound::Tuic {
                token,
                alpn,
                skip_cert_verify,
                ..
            } => {
                assert_eq!(token.as_deref(), Some("secret"));
                assert_eq!(alpn, vec!["h3".to_string()]);
                assert!(skip_cert_verify);
            }
            _ => panic!("expected tuic"),
        }

        assert!(
            outbound_from_proxy_body(
                "tuic, 1.2.3.4, 443, uuid=00000000-0000-0000-0000-000000000000, password=secret"
            )
            .unwrap_err()
            .to_string()
            .contains("requires token")
        );
        match outbound_from_proxy_body(
            "tuic-v5, 1.2.3.4, 443, uuid=00000000-0000-0000-0000-000000000000, password=secret",
        )
        .unwrap()
        {
            Outbound::Tuic {
                token,
                uuid,
                password,
                ..
            } => {
                assert!(token.is_none());
                assert!(uuid.is_some());
                assert_eq!(password.as_deref(), Some("secret"));
            }
            _ => panic!("expected tuic-v5"),
        }
    }

    #[test]
    fn hysteria2_parsed() {
        let leaf = leaf_from_proxy_body(
            "hysteria2, 1.2.3.4, 443, password=secret, skip-cert-verify=true, sni=www.example.com, port-hopping=28000;29000-29001, port-hopping-interval=15",
        )
        .unwrap();
        match leaf.outbound {
            Outbound::Hysteria2 {
                server,
                port,
                password,
                sni,
                skip_cert_verify,
                port_hopping,
                ..
            } => {
                assert_eq!(server, "1.2.3.4");
                assert_eq!(port, 443);
                assert_eq!(password, "secret");
                assert_eq!(sni.as_deref(), Some("www.example.com"));
                assert!(skip_cert_verify);
                let port_hopping = port_hopping.expect("port hopping");
                assert_eq!(port_hopping.ports(), &[28000, 29000, 29001]);
                assert_eq!(port_hopping.interval(), Duration::from_secs(15));
            }
            _ => panic!("expected hysteria2"),
        }
        let error = outbound_from_proxy_body(
            "hysteria2, 192.0.2.1, 443, password=mock-pass, salamander-password=mock-secret, gecko-password=mock-secret",
        )
        .unwrap_err();
        assert!(
            error.to_string().contains("mutually exclusive"),
            "{error:#}"
        );
    }

    #[test]
    fn quic_port_hopping_rejects_underlying_proxy() {
        for body in [
            "hysteria2, 192.0.2.1, 443, password=mock-pass, port-hopping=8443;9443, underlying-proxy=Relay",
            "tuic, 192.0.2.1, 443, token=mock-token, port-hopping=8443;9443, underlying-proxy=Relay",
            "tuic-v5, 192.0.2.1, 443, uuid=00000000-0000-0000-0000-000000000000, password=mock-pass, port-hopping=8443;9443, underlying-proxy=Relay",
            "masque, proxy.example.test, 443, port-hopping=8443;9443, underlying-proxy=Relay",
        ] {
            let error = leaf_from_proxy_body(body).unwrap_err();
            assert!(
                error.to_string().contains("cannot be combined"),
                "{body}: {error:#}"
            );
        }
        assert!(
            leaf_from_proxy_body(
                "hysteria2, 192.0.2.1, 443, password=mock-pass, port-hopping=8443;9443"
            )
            .is_ok()
        );
        assert!(
            leaf_from_proxy_body("tuic, 192.0.2.1, 443, token=mock-token, underlying-proxy=Relay")
                .is_ok()
        );
        assert!(
            leaf_from_proxy_body("masque, proxy.example.test, 443, port-hopping=8443;9443").is_ok()
        );
        assert!(
            leaf_from_proxy_body("masque, proxy.example.test, 443, underlying-proxy=Relay").is_ok()
        );
    }

    #[test]
    fn anytls_parsed() {
        let leaf = leaf_from_proxy_body(
            "anytls, example.com, 443, password=secret, skip-cert-verify=true",
        )
        .unwrap();
        match leaf.outbound {
            Outbound::AnyTls {
                server,
                port,
                password,
                skip_cert_verify,
                reuse,
                ..
            } => {
                assert_eq!(server, "example.com");
                assert_eq!(port, 443);
                assert_eq!(password, "secret");
                assert!(skip_cert_verify);
                assert!(reuse);
            }
            _ => panic!("expected anytls"),
        }

        match outbound_from_proxy_body("anytls, example.com, 443, password=secret, reuse=false")
            .unwrap()
        {
            Outbound::AnyTls { reuse, .. } => assert!(!reuse),
            _ => panic!("expected anytls"),
        }
    }

    #[test]
    fn snell_parsed() {
        let leaf = leaf_from_proxy_body(
            "snell, 1.2.3.4, 11280, psk=secret, version=4, reuse=true, obfs=http, obfs-host=cdn.example.com, obfs-uri=/camouflage, udp-port=11281",
        )
        .unwrap();
        match leaf.outbound {
            Outbound::Snell {
                server,
                port,
                udp_port,
                psk,
                version,
                reuse,
                obfs,
                obfs_host,
                obfs_uri,
            } => {
                assert_eq!(server, "1.2.3.4");
                assert_eq!(port, 11280);
                assert_eq!(udp_port, Some(11281));
                assert_eq!(psk, "secret");
                assert_eq!(version, 4);
                assert!(reuse);
                assert_eq!(obfs.as_deref(), Some("http"));
                assert_eq!(obfs_host.as_deref(), Some("cdn.example.com"));
                assert_eq!(obfs_uri.as_deref(), Some("/camouflage"));
            }
            _ => panic!("expected snell"),
        }

        assert!(matches!(
            outbound_from_proxy_body("snell, 1.2.3.4, 11280, psk=secret, version=5").unwrap(),
            Outbound::Snell { version: 5, .. }
        ));
        assert!(matches!(
            outbound_from_proxy_body("snell, 1.2.3.4, 11280, psk=secret").unwrap(),
            Outbound::Snell {
                version: 1,
                reuse: false,
                ..
            }
        ));
    }

    #[test]
    fn snell_rejects_incompatible_versions_and_options() {
        // Surge allows v5+reuse; Spike runtime shares the v4/v5 wire path.
        let v5_reuse =
            outbound_from_proxy_body("snell, 1.2.3.4, 11280, psk=secret, version=5, reuse=true")
                .unwrap();
        assert!(matches!(
            v5_reuse,
            Outbound::Snell {
                version: 5,
                reuse: true,
                ..
            }
        ));

        // v6 resolves to the SnellV6 outbound with mode/user-key.
        let v6 = outbound_from_proxy_body(
            "snell, 1.2.3.4, 11280, psk=secret, version=6, mode=unshaped, udp-port=11281",
        )
        .unwrap();
        assert!(matches!(
            v6,
            Outbound::SnellV6 {
                mode: crate::runtime::outbound::snell::v6::Mode::Unshaped,
                udp_port: Some(11281),
                ..
            }
        ));

        for (body, expected) in [
            (
                "snell, 1.2.3.4, 11280, psk=secret, version=latest",
                "invalid Snell version",
            ),
            (
                "snell, 1.2.3.4, 11280, psk=secret, version=6, mode=bogus",
                "must be `default`, `unshaped` or `unsafe-raw`",
            ),
            (
                "snell, 1.2.3.4, 11280, psk=secret, mode=unshaped",
                "only supported by v6",
            ),
            (
                "snell, 1.2.3.4, 11280, psk=secret, version=5, mode=unshaped",
                "only supported by v6",
            ),
            (
                "snell, 1.2.3.4, 11280, psk=secret, obfs=ws",
                "expects `http` or `tls`",
            ),
            (
                "snell, 1.2.3.4, 11280, psk=secret, version=6, obfs=http",
                "does not support obfuscation parameters",
            ),
            (
                "snell, 1.2.3.4, 11280, psk=secret, version=6, obfs-host=cdn.example.com",
                "does not support obfuscation parameters",
            ),
            (
                "snell, 1.2.3.4, 11280, psk=secret, version=4, udp-port=0",
                "must be between 1 and 65535",
            ),
            (
                "snell, 1.2.3.4, 11280, psk=secret, version=4, obfs=tls",
                "does not support TLS obfuscating",
            ),
            (
                "snell, 1.2.3.4, 11280, psk=secret, version=5, obfs=tls",
                "does not support TLS obfuscating",
            ),
            (
                "snell, 1.2.3.4, 11280, psk=secret, version=4, obfs=ws",
                "only supports `http`",
            ),
        ] {
            let error = outbound_from_proxy_body(body).unwrap_err();
            assert!(
                error.to_string().contains(expected),
                "unexpected error for `{body}`: {error:#}"
            );
        }
    }

    #[test]
    fn unknown_leaf_underlying_policy_is_rejected() {
        let profile = parse_str(
            "[Proxy]\nEntry = socks5, proxy.example.test, 1080, underlying-proxy=Missing\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();

        let error = PolicyTable::from_profile(&profile).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("references unknown underlying policy `Missing`"),
            "unexpected error: {error:#}"
        );
    }

    #[test]
    fn conditional_underlying_cycle_is_rejected_for_the_group_member_only() {
        let profile = parse_str(
            "[Proxy]\nEntry = socks5, entry.example.test, 1080, underlying-proxy=Relay\nExit = socks5, exit.example.test, 1080\n[Proxy Group]\nRelay = select, Entry, Exit\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();

        let table = PolicyTable::from_profile(&profile).unwrap();
        let error = table
            .validate_group_member_underlying("Relay", "Entry")
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("Relay -> Entry -> Relay"),
            "unexpected error: {error:#}"
        );
    }

    #[test]
    fn conditional_underlying_cycle_does_not_reject_safe_nested_group_route() {
        let profile = parse_str(
            "[Proxy]\nExit = snell, exit.example.test, 443, psk=mock-secret, version=5, underlying-proxy=Relay\nLoop = socks5, loop.example.test, 1080, underlying-proxy=Relay\nEntry = socks5, entry.example.test, 1080\n[Proxy Group]\nRelay = select, Loop, Entry\nDestination = select, Exit\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();

        let table = PolicyTable::from_profile(&profile).unwrap();
        table
            .validate_group_member_underlying("Destination", "Exit")
            .unwrap();
        let error = table
            .validate_group_member_underlying("Relay", "Loop")
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("Relay -> Loop -> Relay"),
            "unexpected error: {error:#}"
        );
    }

    #[test]
    fn group_underlying_cycle_is_rejected_for_the_group_member_only() {
        let profile = parse_str(
            "[Proxy]\nEntry = socks5, entry.example.test, 1080\n[Proxy Group]\nRelay = select, Entry, underlying-proxy=Relay\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();

        let table = PolicyTable::from_profile(&profile).unwrap();
        let error = table
            .validate_group_member_underlying("Relay", "Entry")
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("Relay -> Entry -> Relay"),
            "unexpected error: {error:#}"
        );
    }

    #[test]
    fn underlying_validation_preserves_pure_group_cycle_contract() {
        let profile = parse_str(
            "[Proxy]\nEntry = socks5, entry.example.test, 1080, underlying-proxy=Outer\n[Proxy Group]\nOuter = select, First\nFirst = select, Second\nSecond = select, First\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();

        assert!(PolicyTable::from_profile(&profile).is_ok());
    }

    #[test]
    fn underlying_proxy_parsed() {
        let leaf = leaf_from_proxy_body(
            "ss, 1.2.3.4, 8388, encrypt-method=aes-128-gcm, password=x, udp-port=8389, underlying-proxy=Relay",
        )
        .unwrap();
        assert_eq!(leaf.underlying.as_deref(), Some("Relay"));
        match leaf.outbound {
            Outbound::Shadowsocks {
                server,
                port,
                udp_port,
                ..
            } => {
                assert_eq!(server, "1.2.3.4");
                assert_eq!(port, 8388);
                assert_eq!(udp_port, Some(8389));
            }
            _ => panic!("expected ss"),
        }
    }

    #[test]
    fn interface_binding_parameters_are_compiled() {
        let leaf = leaf_from_proxy_body(
            "direct, interface=eth0, allow-other-interface=true, dns-follow-interface=true",
        )
        .unwrap();
        let binding = leaf.interface.unwrap();
        assert_eq!(binding.name(), "eth0");
        assert!(binding.allow_other());
        assert!(binding.dns_follow());

        let error = leaf_from_proxy_body("direct, dns-follow-interface=true").unwrap_err();
        assert!(error.to_string().contains("require interface"));
    }

    #[test]
    fn ip_version_parameter_is_compiled_per_policy() {
        let leaf =
            leaf_from_proxy_body("http, proxy.example.test, 8080, ip-version=prefer-v6").unwrap();
        assert_eq!(
            leaf.ip_version,
            crate::runtime::outbound::IpVersion::PreferV6
        );
        assert_eq!(
            leaf_from_proxy_body("direct").unwrap().ip_version,
            crate::runtime::outbound::IpVersion::Dual
        );
    }

    #[test]
    fn tcp_socket_parameters_are_compiled() {
        let leaf = leaf_from_proxy_body("direct, tfo=true, tos=0xb8").unwrap();
        assert!(leaf.tfo);
        assert_eq!(leaf.tos, Some(184));
        assert_eq!(
            leaf_from_proxy_body("direct, tos=255").unwrap().tos,
            Some(255)
        );
        for body in ["direct, tos=256", "direct, tos=-1", "direct, tos=0x100"] {
            assert!(leaf_from_proxy_body(body).is_err(), "{body}");
        }
    }

    #[test]
    fn leaf_socket_settings_apply_only_to_its_physical_dial() {
        let outer = leaf_from_proxy_body(
            "http, proxy.example.test, 8080, underlying-proxy=Entry, interface=en1, tfo=true, tos=16",
        )
        .unwrap();
        let entry = leaf_from_proxy_body("direct, tfo=false, tos=32").unwrap();
        let capture_interface =
            crate::runtime::outbound::InterfaceBinding::new("en0", false, true).unwrap();
        let base = crate::runtime::outbound::DialOptions::default()
            .with_interface(Some(capture_interface));
        let outer_options = outer.physical_dial_options(base);
        let entry_options = entry.physical_dial_options(base);
        assert!(outer_options.tfo);
        assert_eq!(outer_options.tos, Some(16));
        assert_eq!(outer_options.interface.unwrap().name(), "en1");
        assert!(!entry_options.tfo);
        assert_eq!(entry_options.tos, Some(32));
        assert_eq!(entry_options.interface, Some(capture_interface));
    }

    #[test]
    fn trust_tunnel_requires_credentials_while_h2_connect_does_not() {
        for body in [
            "trust-tunnel, 192.0.2.1, 443",
            "trust-tunnel, 192.0.2.1, 443, username=mock-user",
            "trust-tunnel, 192.0.2.1, 443, password=mock-pass",
            "trust-tunnel, 192.0.2.1, 443, username=, password=mock-pass",
            "trust-tunnel, 192.0.2.1, 443, username=mock-user, password=",
        ] {
            assert!(outbound_from_proxy_body(body).is_err(), "{body}");
        }

        assert!(matches!(
            outbound_from_proxy_body(
                "trust-tunnel, 192.0.2.1, 443, username=mock-user, password=mock-pass"
            )
            .unwrap(),
            Outbound::H2Connect {
                username: Some(ref username),
                password: Some(ref password),
                trust_tunnel: true,
                h3: false,
                ..
            } if username == "mock-user" && password == "mock-pass"
        ));
        assert!(matches!(
            outbound_from_proxy_body("h2-connect, 192.0.2.1, 443").unwrap(),
            Outbound::H2Connect {
                username: None,
                password: None,
                trust_tunnel: false,
                h3: false,
                ..
            }
        ));
    }

    #[test]
    fn h2_connect_udp_relay_is_explicit_and_excludes_trust_tunnel() {
        assert!(matches!(
            outbound_from_proxy_body("h2-connect, proxy.example.test, 443, udp-relay=true")
                .unwrap(),
            Outbound::H2Connect {
                udp_relay: true,
                trust_tunnel: false,
                h3: false,
                ..
            }
        ));
        assert!(matches!(
            outbound_from_proxy_body("h2-connect, proxy.example.test, 443").unwrap(),
            Outbound::H2Connect {
                udp_relay: false,
                trust_tunnel: false,
                h3: false,
                ..
            }
        ));
        assert!(outbound_from_proxy_body(
            "trust-tunnel, proxy.example.test, 443, username=mock-user, password=mock-pass, udp-relay=true"
        )
        .is_err());
        assert!(leaf_from_proxy_body(
            "h2-connect, proxy.example.test, 443, udp-relay=true, shadow-tls-password=mock-secret, shadow-tls-sni=cover.example.test"
        )
        .is_err());
    }

    #[test]
    fn trust_tunnel_h3_is_explicit_and_type_scoped() {
        assert!(matches!(
            outbound_from_proxy_body(
                "trust-tunnel, proxy.example.test, 443, username=mock-user, password=mock-pass, h3=true"
            )
            .unwrap(),
            Outbound::H2Connect {
                trust_tunnel: true,
                h3: true,
                ..
            }
        ));
        assert!(matches!(
            outbound_from_proxy_body(
                "trust-tunnel, proxy.example.test, 443, username=mock-user, password=mock-pass"
            )
            .unwrap(),
            Outbound::H2Connect {
                trust_tunnel: true,
                h3: false,
                ..
            }
        ));
        assert!(outbound_from_proxy_body(
            "trust-tunnel, proxy.example.test, 443, username=mock-user, password=mock-pass, h3=maybe"
        )
        .is_err());
        assert!(outbound_from_proxy_body("h2-connect, proxy.example.test, 443, h3=true").is_err());
    }

    #[test]
    fn sip003_plugin_is_parsed_and_rejects_unsupported_stacking() {
        let leaf = leaf_from_proxy_body(
            "ss, 192.0.2.1, 8388, encrypt-method=aes-128-gcm, password=mock-secret, plugin=mock-plugin, plugin-opts=mode=ws",
        )
        .unwrap();
        match leaf.outbound {
            Outbound::Shadowsocks {
                plugin,
                plugin_opts,
                ..
            } => {
                assert_eq!(plugin.as_deref(), Some("mock-plugin"));
                assert_eq!(plugin_opts.as_deref(), Some("mode=ws"));
            }
            _ => panic!("expected Shadowsocks"),
        }

        for body in [
            "ss, 192.0.2.1, 8388, encrypt-method=aes-128-gcm, password=mock-secret, plugin-opts=mode=ws",
            "ss, 192.0.2.1, 8388, encrypt-method=aes-128-gcm, password=mock-secret, plugin=mock-plugin, obfs=http",
            "ss, 192.0.2.1, 8388, encrypt-method=aes-128-gcm, password=mock-secret, plugin=mock-plugin, udp-relay=true",
        ] {
            assert!(outbound_from_proxy_body(body).is_err(), "{body}");
        }
    }

    #[test]
    fn per_policy_probe_settings_are_parsed() {
        let leaf = leaf_from_proxy_body(
            "http, 1.2.3.4, 8080, test-url=https://probe.example.test/204, test-timeout=45, test-udp=dns.example.test@203.0.113.53",
        )
        .unwrap();
        assert_eq!(
            leaf.test_url.as_deref(),
            Some("https://probe.example.test/204")
        );
        assert_eq!(leaf.test_timeout, Some(Duration::from_secs(45)));
        assert_eq!(
            leaf.test_udp
                .as_ref()
                .map(|target| target.hostname.as_str()),
            Some("dns.example.test")
        );
    }

    #[test]
    fn invalid_per_policy_probe_timeout_is_rejected() {
        let error =
            leaf_from_proxy_body("http, 1.2.3.4, 8080, test-timeout=eventually").unwrap_err();
        assert!(error.to_string().contains("invalid test-timeout"));
    }

    #[test]
    fn layer3_test_url_requires_plain_http() {
        for (url, accepted) in [
            ("http://probe.example.test/", true),
            ("https://probe.example.test/", false),
        ] {
            let profile = parse_str(
                &format!(
                    "[Proxy]\nTailnet = tailscale, section-name=mock-tailnet, test-url={url}\n[Tailscale mock-tailnet]\nauth-key=mock-secret\n"
                ),
                &ParseOptions {
                    expand_includes: false,
                    ..Default::default()
                },
            )
            .unwrap();
            assert_eq!(
                PolicyTable::from_profile(&profile).is_ok(),
                accepted,
                "{url}"
            );

            let profile = parse_str(
                &format!(
                    "[Proxy]\nTunnel = wireguard, section-name=mock-tunnel, test-url={url}\n\
                     [WireGuard mock-tunnel]\n\
                     private-key=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\n\
                     self-ip=192.0.2.2\n\
                     peer=(public-key=AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=, allowed-ips=192.0.2.0/24, endpoint=203.0.113.2:51820)\n"
                ),
                &ParseOptions {
                    expand_includes: false,
                    ..Default::default()
                },
            )
            .unwrap();
            assert_eq!(
                PolicyTable::from_profile(&profile).is_ok(),
                accepted,
                "{url}"
            );
        }
    }

    #[test]
    fn invalid_per_policy_udp_probe_target_is_rejected() {
        let error =
            leaf_from_proxy_body("http, 1.2.3.4, 8080, test-udp=dns.example.test@2001:db8::53")
                .unwrap_err();
        assert!(error.to_string().contains("invalid test-udp"));
    }

    #[test]
    fn policy_table_rejects_case_insensitive_name_collisions() {
        for (source, expected_names) in [
            (
                "[Proxy]\nShared = http, 127.0.0.1, 8000\n[Proxy Group]\nShared = select, DIRECT\n",
                ("Shared", "Shared"),
            ),
            (
                "[Proxy]\nShared = http, 127.0.0.1, 8000\n[Proxy Group]\nshared = select, DIRECT\n",
                ("Shared", "shared"),
            ),
            (
                "[Proxy]\nNode = http, 127.0.0.1, 8000\nnode = http, 127.0.0.1, 8001\n",
                ("Node", "node"),
            ),
            (
                "[Proxy Group]\nGroup = select, DIRECT\ngroup = select, DIRECT\n",
                ("Group", "group"),
            ),
            (
                "[Proxy]\ndirect = http, 127.0.0.1, 8000\n",
                ("DIRECT", "direct"),
            ),
        ] {
            let profile = parse_str(
                source,
                &ParseOptions {
                    expand_includes: false,
                    ..Default::default()
                },
            )
            .unwrap();
            let error = PolicyTable::from_profile(&profile).unwrap_err().to_string();
            assert!(error.contains("policy name collision"), "{error}");
            assert!(error.contains(expected_names.0), "{error}");
            assert!(error.contains(expected_names.1), "{error}");
            assert!(error.contains("ASCII case-insensitive"), "{error}");
        }
    }

    #[test]
    fn exact_same_namespace_names_keep_existing_last_wins_behavior() {
        let profile = parse_str(
            r#"
[Proxy]
Node = http, first.example, 8000
Node = http, second.example, 8001
[Proxy Group]
Group = select, DIRECT
Group = select, Node
"#,
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();

        let table = PolicyTable::from_profile(&profile).unwrap();
        assert!(matches!(
            &table.find_leaf("Node").unwrap().outbound,
            Outbound::Http { server, port, .. }
                if server == "second.example" && *port == 8001
        ));
        assert_eq!(table.find_group("Group").unwrap().members, ["Node"]);
        assert_eq!(table.group_order, ["Group"]);
    }

    #[test]
    fn compile_select_group() {
        let p = parse_str(
            r#"
[Proxy]
A = http, 1.1.1.1, 80
B = socks5, 1.1.1.1, 1080
[Proxy Group]
G = select, A, B
[Rule]
FINAL,G
"#,
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let table = PolicyTable::from_profile(&p).unwrap();
        let g = table.find_group("G").unwrap();
        assert_eq!(g.kind, GroupKind::Select);
        assert_eq!(g.members, vec!["A", "B"]);
    }

    #[test]
    fn compile_subnet_group_preserves_condition_order_and_members() {
        let profile = parse_str(
            r#"
[Proxy]
Wifi = http, wifi.example.test, 8080
Office = http, office.example.test, 8080
Mobile = http, mobile.example.test, 8080
Fallback = http, fallback.example.test, 8080
[Proxy Group]
Network = subnet, default=Fallback, cellular=Mobile, TYPE:WIFI=Wifi, SSID:Office-*=Office
[Rule]
FINAL,Network
"#,
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let table = PolicyTable::from_profile(&profile).unwrap();
        let group = table.find_group("Network").unwrap();
        assert_eq!(group.kind, GroupKind::Subnet);
        assert_eq!(group.members, ["Mobile", "Wifi", "Office", "Fallback"]);
        assert_eq!(group.default_member.as_deref(), Some("Fallback"));
        assert!(matches!(
            group.subnet_conditions[0].0,
            NetworkExpression::Type(crate::runtime::network::NetworkType::Cellular)
        ));
        assert!(matches!(
            group.subnet_conditions[1].0,
            NetworkExpression::Type(crate::runtime::network::NetworkType::Wifi)
        ));
        assert!(matches!(
            &group.subnet_conditions[2].0,
            NetworkExpression::Ssid(pattern) if pattern == "Office-*"
        ));
    }

    #[test]
    fn include_all_proxies() {
        let p = parse_str(
            r#"
[Proxy]
HK = http, 1.1.1.1, 80
US = http, 1.1.1.1, 81
[Proxy Group]
Auto = url-test, include-all-proxies=true, interval=60, tolerance=50
[Rule]
FINAL,Auto
"#,
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let table = PolicyTable::from_profile(&p).unwrap();
        let g = table.find_group("Auto").unwrap();
        assert_eq!(g.kind, GroupKind::UrlTest);
        assert!(g.members.iter().any(|m| m == "HK"));
        assert!(g.members.iter().any(|m| m == "US"));
        assert_eq!(g.interval, Duration::from_secs(60));
        assert_eq!(g.tolerance_ms, 50);
    }

    #[test]
    fn smart_group_parses_ordered_policy_filter_priorities() {
        let profile = parse_str(
            r#"
[Proxy]
HK Premium = http, 127.0.0.1, 8080
US Standard = http, 127.0.0.1, 8081
[Proxy Group]
Adaptive = smart, HK Premium, US Standard, policy-priority="^(?!US)HK:0.5;(?i)Standard$:1.5"
"#,
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();

        let table = PolicyTable::from_profile(&profile).unwrap();
        let group = table.find_group("Adaptive").unwrap();
        assert_eq!(group.kind, GroupKind::Smart);
        assert_eq!(group.smart_priorities.len(), 2);
        assert_eq!(group.smart_priority_adjustment("HK Premium"), 0.5);
        assert_eq!(group.smart_priority_adjustment("US STANDARD"), 1.5);
        assert_eq!(group.smart_priority_adjustment("hk premium"), 1.0);
        assert_eq!(group.smart_priority_adjustment("other"), 1.0);

        let cloned = group.smart_priorities[0].clone();
        assert!(Arc::ptr_eq(
            &group.smart_priorities[0].matcher,
            &cloned.matcher
        ));
    }

    #[test]
    fn smart_include_other_group_flattens_forward_references_and_filters_members() {
        let profile = parse_str(
            r#"
[Proxy]
🇯🇵 FCLD 01 = http, 127.0.0.1, 8080
🇺🇸 FCLD 01 = http, 127.0.0.1, 8081
[Proxy Group]
🇯🇵 All = smart, include-other-group="🇯🇵 FCLD"
🇯🇵 FCLD = smart, include-other-group="☁️ FCLD", policy-regex-filter=🇯🇵
☁️ FCLD = select, 🇯🇵 FCLD 01, 🇺🇸 FCLD 01
"#,
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();

        let table = PolicyTable::from_profile(&profile).unwrap();
        assert_eq!(table.find_group("🇯🇵 FCLD").unwrap().members, ["🇯🇵 FCLD 01"]);
        assert_eq!(table.find_group("🇯🇵 All").unwrap().members, ["🇯🇵 FCLD 01"]);
    }

    #[test]
    fn smart_include_other_group_leaves_pending_provider_empty() {
        let profile = parse_str(
            r#"
[Proxy Group]
🇯🇵 FCLD = smart, include-other-group="☁️ FCLD", policy-regex-filter=🇯🇵
☁️ FCLD = select, policy-path=https://provider.example.test/fcld.list
"#,
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();

        let table = PolicyTable::from_profile(&profile).unwrap();
        assert!(table.find_group("🇯🇵 FCLD").unwrap().members.is_empty());
    }

    #[tokio::test]
    async fn smart_include_other_group_expands_members_after_policy_path_load() {
        let profile = parse_str(
            r#"
[Proxy Group]
Filtered = smart, include-other-group=Provider, policy-regex-filter=NodeA
Provider = select, policy-path=policy-path/nodes.list
"#,
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let mut table = PolicyTable::from_profile(&profile).unwrap();
        assert!(table.find_group("Filtered").unwrap().members.is_empty());

        let fixture_dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/fixtures/synthetic");
        let report = table
            .load_policy_paths(
                &profile,
                crate::runtime::provider::policy_path::PolicyPathLoadOptions {
                    base_dir: fixture_dir,
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        assert!(report.ok());
        assert_eq!(report.proxies_added, 2);
        assert_eq!(table.find_group("Filtered").unwrap().members, ["NodeA"]);
    }

    #[tokio::test]
    async fn policy_paths_load_concurrently_before_ordered_injection() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use tokio::sync::Notify;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let arrived = Arc::new(AtomicUsize::new(0));
        let notify = Arc::new(Notify::new());
        tokio::spawn({
            let arrived = arrived.clone();
            let notify = notify.clone();
            async move {
                for index in 0..2 {
                    let (mut socket, _) = listener.accept().await.unwrap();
                    let arrived = arrived.clone();
                    let notify = notify.clone();
                    tokio::spawn(async move {
                        let mut request = [0u8; 1024];
                        assert!(socket.read(&mut request).await.unwrap() > 0);
                        arrived.fetch_add(1, Ordering::SeqCst);
                        notify.notify_waiters();
                        loop {
                            let notified = notify.notified();
                            if arrived.load(Ordering::SeqCst) == 2 {
                                break;
                            }
                            notified.await;
                        }
                        let body =
                            format!("Mock Node {index} = http, proxy-{index}.example.test, 8080\n");
                        let response = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        socket.write_all(response.as_bytes()).await.unwrap();
                    });
                }
            }
        });

        let profile = parse_str(
            &format!(
                "[Proxy Group]\nOne = select, policy-path=http://{address}/one.list\n\
                 Two = select, policy-path=http://{address}/two.list\n"
            ),
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let mut table = PolicyTable::from_profile(&profile).unwrap();
        let opts = crate::runtime::provider::policy_path::PolicyPathLoadOptions {
            cache_dir: std::env::temp_dir().join(format!(
                "spike-policy-path-parallel-{}",
                rand::random::<u64>()
            )),
            force_refresh: true,
            allow_stale_on_error: false,
            timeout: Duration::from_secs(2),
            ..Default::default()
        };

        let report = tokio::time::timeout(
            Duration::from_secs(3),
            table.load_policy_paths(&profile, opts),
        )
        .await
        .expect("parallel policy-path loading stalled")
        .unwrap();
        assert!(report.ok());
        assert_eq!(report.groups_loaded, 2);
        assert_eq!(report.proxies_added, 2);
        assert_eq!(arrived.load(Ordering::SeqCst), 2);
        assert!(table.find_leaf("Mock Node 0").is_some());
        assert!(table.find_leaf("Mock Node 1").is_some());
    }

    #[tokio::test]
    async fn policy_path_names_are_scoped_away_from_case_insensitive_group_collisions() {
        let profile = parse_str(
            r#"
[Proxy Group]
nodea = select, DIRECT
Provider = select, policy-path=policy-path/nodes.list
"#,
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let mut table = PolicyTable::from_profile(&profile).unwrap();
        let fixture_dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/fixtures/synthetic");

        let report = table
            .load_policy_paths(
                &profile,
                crate::runtime::provider::policy_path::PolicyPathLoadOptions {
                    base_dir: fixture_dir,
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        assert!(report.ok());
        assert!(table.find_leaf("Provider/NodeA").is_some());
        assert!(
            table
                .find_group("Provider")
                .unwrap()
                .members
                .iter()
                .any(|member| member == "Provider/NodeA")
        );
        table.validate_compiled_policy_names().unwrap();
    }

    #[test]
    fn include_other_group_preserves_separately_declared_group_member() {
        let profile = parse_str(
            r#"
[Proxy]
A = http, 127.0.0.1, 8080
[Proxy Group]
Source = select, A
Target = select, Source, include-other-group=Source
"#,
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();

        let table = PolicyTable::from_profile(&profile).unwrap();
        assert_eq!(table.find_group("Target").unwrap().members, ["Source", "A"]);
    }

    #[test]
    fn smart_group_ignores_internal_and_nested_members() {
        let profile = parse_str(
            r#"
[Proxy]
A = http, 127.0.0.1, 8080
[Proxy Group]
Child = select, A
Adaptive = smart, DIRECT, Child, REJECT, A
"#,
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();

        let table = PolicyTable::from_profile(&profile).unwrap();
        assert_eq!(table.find_group("Adaptive").unwrap().members, ["A"]);
    }

    #[test]
    fn smart_group_still_rejects_unknown_members() {
        let profile = parse_str(
            "[Proxy]\nA = http, 127.0.0.1, 8080\n[Proxy Group]\nAdaptive = smart, A, Missing\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let error = PolicyTable::from_profile(&profile).unwrap_err();
        assert!(error.to_string().contains("unknown leaf policy `Missing`"));
    }

    #[test]
    fn masque_parses_tcp_and_udp_transport_parameters() {
        let outbound = outbound_from_proxy_body(
            "masque, proxy.example.test, 443, username=mock-user, password=mock-pass, alpn=h3, port-hopping=5443;6443, port-hopping-interval=15",
        )
        .unwrap();
        match &outbound {
            Outbound::Masque {
                server,
                port,
                username,
                password,
                alpn,
                port_hopping: Some(hopping),
                ..
            } => {
                assert_eq!(server, "proxy.example.test");
                assert_eq!(*port, 443);
                assert_eq!(username.as_deref(), Some("mock-user"));
                assert_eq!(password.as_deref(), Some("mock-pass"));
                assert_eq!(alpn, &["h3"]);
                assert_eq!(hopping.ports(), &[5443, 6443]);
                assert_eq!(hopping.interval(), std::time::Duration::from_secs(15));
            }
            _ => panic!("expected MASQUE outbound"),
        }
        assert!(outbound.udp_capable());
    }

    #[test]
    fn automatic_groups_reject_smart_children() {
        let profile = parse_str(
            r#"
[Proxy]
A = http, 127.0.0.1, 8080
B = http, 127.0.0.1, 8081
[Proxy Group]
Adaptive = smart, A, B
Automatic = fallback, Adaptive
"#,
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let error = PolicyTable::from_profile(&profile).unwrap_err();
        assert!(error.to_string().contains("automatic testing group"));
    }
}
