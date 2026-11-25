//! Runtime policy table: leaf outbounds + proxy groups.

use crate::profile::{
    BUILTIN_POLICIES, Entry, Profile, is_builtin_reject_policy, parse_group_body, parse_proxy_body,
};
use crate::runtime::general::{GlobalBlockQuicMode, QuicAction, UdpProbeTarget};
use crate::runtime::network::NetworkExpression;
use crate::runtime::outbound::Outbound;
use crate::runtime::outbound::shadow_tls::{ShadowTlsConfig, ShadowTlsVersion};
use crate::runtime::outbound::ss::SsMethod;
use crate::runtime::outbound::ssh::{SshAuth, SshConfig};
use crate::runtime::provider::refresh::{
    ProviderRefreshProgress, bounded_provider_refresh_item_error, provider_id,
};
use crate::runtime::provider::remote_cache;
use crate::runtime::transport::tls::TlsClientIdentity;
use crate::runtime::user_error::{UserError, UserErrorContext, codes};
use crate::runtime::{ControlProviderRefreshItem, ControlProviderRefreshItemStatus};
use anyhow::{Context, Result, bail, ensure};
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

    /// Automatic kinds choose a member themselves, so they honor avoidance.
    pub(crate) fn honors_avoidance(self) -> bool {
        matches!(
            self,
            Self::UrlTest | Self::Fallback | Self::LoadBalance | Self::Smart
        )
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
    /// Optional controller-facing category used to group related policies.
    pub category: Option<String>,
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
    pub(crate) subnet_network: Option<Arc<crate::profile::SubnetNetwork>>,
    /// Declared group-level `underlying-proxy`. The table applies it by
    /// replacing direct proxy members with derived leaves.
    pub underlying: Option<String>,
    /// External policy list URL or local path.
    pub policy_path: Option<String>,
    /// `None` when a negative `update-interval` disables automatic refresh.
    pub policy_path_update_interval: Option<Duration>,
    pub policy_regex_filter: Option<String>,
    pub external_policy_name_prefix: Option<String>,
    pub external_policy_modifier: Option<String>,
    /// Ordered `policy-priority` regex rules. The first matching rule wins.
    pub smart_priorities: Vec<SmartPriorityRule>,
    smart_priority_adjustments: OnceLock<HashMap<String, f64>>,
}

impl GroupDef {
    pub fn smart_priority_adjustment(&self, member: &str) -> f64 {
        let adjustments = self.smart_priority_adjustments.get_or_init(|| {
            self.members
                .iter()
                .map(|member| {
                    (
                        member.clone(),
                        self.uncached_smart_priority_adjustment(member),
                    )
                })
                .collect()
        });
        if let Some(adjustment) = adjustments.get(member) {
            return *adjustment;
        }
        self.uncached_smart_priority_adjustment(member)
    }

    fn uncached_smart_priority_adjustment(&self, member: &str) -> f64 {
        self.smart_priorities
            .iter()
            .find(|rule| rule.matcher.is_match(member).unwrap_or(false))
            .map_or(1.0, |rule| rule.adjustment)
    }
}

#[cfg(feature = "bench-internals")]
#[doc(hidden)]
pub mod bench {
    use super::*;
    use crate::profile::{ParseOptions, parse_str};

    pub struct PolicyLookupFixture {
        table: PolicyTable,
        lookup: String,
    }

    pub fn policy_lookup_fixture(policy_count: usize) -> PolicyLookupFixture {
        let mut source = String::from("[Proxy]\n");
        for index in 0..policy_count {
            source.push_str(&format!(
                "Node{index:05} = http, 127.0.0.1, {}\n",
                10_000 + index % 50_000
            ));
        }
        let profile = parse_str(
            &source,
            &ParseOptions {
                expand_includes: false,
                ..ParseOptions::default()
            },
        )
        .expect("benchmark profile parses");
        PolicyLookupFixture {
            table: PolicyTable::from_profile(&profile).expect("benchmark policy table builds"),
            lookup: format!("Node{:05}", policy_count.saturating_sub(1)),
        }
    }

    pub fn find_exact(fixture: &PolicyLookupFixture) -> bool {
        fixture.table.find_leaf(&fixture.lookup).is_some()
    }

    pub struct SmartPriorityFixture {
        table: PolicyTable,
        members: Vec<String>,
    }

    pub fn smart_priority_fixture(member_count: usize, rule_count: usize) -> SmartPriorityFixture {
        let members = (0..member_count)
            .map(|index| format!("Node{index:05}"))
            .collect::<Vec<_>>();
        let mut source = String::from("[Proxy]\n");
        for (index, member) in members.iter().enumerate() {
            source.push_str(&format!(
                "{member} = http, 127.0.0.1, {}\n",
                10_000 + index % 50_000
            ));
        }
        let priorities = (0..rule_count)
            .map(|index| format!("^missing-{index}$:1.1"))
            .collect::<Vec<_>>()
            .join(";");
        source.push_str("[Proxy Group]\nAdaptive = smart");
        for member in &members {
            source.push_str(", ");
            source.push_str(member);
        }
        source.push_str(&format!(", policy-priority=\"{priorities}\"\n"));
        let profile = parse_str(
            &source,
            &ParseOptions {
                expand_includes: false,
                ..ParseOptions::default()
            },
        )
        .expect("benchmark profile parses");
        SmartPriorityFixture {
            table: PolicyTable::from_profile(&profile).expect("benchmark policy table builds"),
            members,
        }
    }

    pub fn evaluate_smart_priorities(fixture: &SmartPriorityFixture) -> f64 {
        let group = fixture
            .table
            .find_group("Adaptive")
            .expect("benchmark smart group exists");
        fixture
            .members
            .iter()
            .map(|member| group.smart_priority_adjustment(member))
            .sum()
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
    pub shadow_tls: Option<Box<ShadowTlsConfig>>,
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
            .with_socket_settings(self.tfo, self.tos)
            .with_ecn(self.ecn)
    }

    /// What the transparent UDP path does with a QUIC flow to this leaf.
    pub(crate) fn quic_action(&self, mode: GlobalBlockQuicMode) -> QuicAction {
        use crate::runtime::outbound::BlockQuicMode;
        match mode {
            GlobalBlockQuicMode::All => QuicAction::Block,
            GlobalBlockQuicMode::AlwaysAllow => QuicAction::Allow,
            GlobalBlockQuicMode::AllProxy
                if !matches!(self.outbound, Outbound::Direct | Outbound::Reject(_)) =>
            {
                QuicAction::Block
            }
            GlobalBlockQuicMode::AllProxy => QuicAction::Allow,
            GlobalBlockQuicMode::PerPolicy => match self.block_quic {
                BlockQuicMode::On => QuicAction::Block,
                BlockQuicMode::Off => QuicAction::Allow,
                BlockQuicMode::Adaptive => QuicAction::Adaptive,
                BlockQuicMode::Auto if self.outbound.quic_forwarding_suitable() => {
                    QuicAction::Allow
                }
                BlockQuicMode::Auto if self.outbound.udp_capable() => QuicAction::Adaptive,
                BlockQuicMode::Auto => QuicAction::Block,
            },
        }
    }

    /// Only flows sniffed as QUIC are subject to `block-quic`.
    pub(crate) fn transparent_udp_quic_action(
        &self,
        mode: GlobalBlockQuicMode,
        protocol: &str,
    ) -> QuicAction {
        if protocol.eq_ignore_ascii_case("QUIC") {
            self.quic_action(mode)
        } else {
            QuicAction::Allow
        }
    }
}

/// Origin of a leaf derived from a group-level `underlying-proxy`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DerivedLeaf {
    /// Canonical name of the member policy.
    pub base: String,
    /// Canonical name of the group's underlying policy.
    pub via: String,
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
    policy_path_binding: blake3::Hash,
    /// Leaves named `Name (via Relay)`, keyed by their canonical name.
    derived_leaves: HashMap<String, DerivedLeaf>,
    /// Leaves loaded from `policy-path` sources with their group, in load order.
    external_leaves: Vec<(String, String)>,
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
                let parsed = crate::profile::resolve_keystore_definition(body)
                    .map_err(|error| anyhow::anyhow!(error))
                    .with_context(|| format!("keystore item `{name}`"))?;
                let kind = match parsed.kind {
                    crate::profile::KeystoreKind::P12 => KeystoreItemKind::Pkcs12,
                    crate::profile::KeystoreKind::OpensshPrivateKey => {
                        KeystoreItemKind::OpensshPrivateKey
                    }
                };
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
                        base64: parsed.base64,
                        password: parsed.password,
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

/// Local editor import. Validate material before exposing an editable definition.
pub fn import_keystore_file(
    path: &str,
    kind: &str,
    password: Option<String>,
) -> Result<crate::profile::KeystoreDefinition> {
    use std::io::Read;
    const MAX_IMPORT_BYTES: u64 = 1024 * 1024;
    let item_kind = match kind {
        "p12" | "auto" => KeystoreItemKind::Pkcs12,
        "openssh-private-key" => KeystoreItemKind::OpensshPrivateKey,
        _ => bail!("unsupported Keystore import type"),
    };
    if !std::fs::metadata(path)
        .map_err(|_| anyhow::anyhow!("unable to inspect Keystore import file"))?
        .is_file()
    {
        bail!("Keystore import requires a regular file");
    }
    let file = std::fs::File::open(path)
        .map_err(|_| anyhow::anyhow!("unable to open Keystore import file"))?;
    if !file
        .metadata()
        .map_err(|_| anyhow::anyhow!("unable to inspect Keystore import file"))?
        .is_file()
    {
        bail!("Keystore import requires a regular file");
    }
    let mut data = Vec::new();
    file.take(MAX_IMPORT_BYTES + 1)
        .read_to_end(&mut data)
        .map_err(|_| anyhow::anyhow!("unable to read Keystore import file"))?;
    if data.is_empty() || data.len() as u64 > MAX_IMPORT_BYTES {
        bail!("Keystore import file must be between 1 byte and 1 MiB");
    }
    let encoded = base64::engine::general_purpose::STANDARD.encode(data);
    let mut item = KeystoreItem {
        name: "import".into(),
        kind: item_kind,
        base64: encoded.clone(),
        password: password.clone(),
        client_identity: OnceLock::new(),
        ssh_private_key: OnceLock::new(),
    };
    if kind == "auto" && decode_pkcs12_identity(&item).is_err() {
        item.kind = KeystoreItemKind::OpensshPrivateKey;
    }
    match item.kind {
        KeystoreItemKind::Pkcs12 => {
            decode_pkcs12_identity(&item)
                .map_err(|_| anyhow::anyhow!("invalid PKCS#12 identity or passphrase"))?;
        }
        KeystoreItemKind::OpensshPrivateKey => {
            decode_ssh_private_key(&item)
                .map_err(|_| anyhow::anyhow!("invalid or unsupported OpenSSH private key"))?;
        }
    }
    let resolved_kind = match item.kind {
        KeystoreItemKind::Pkcs12 => "p12",
        KeystoreItemKind::OpensshPrivateKey => "openssh-private-key",
    };
    let mut parameters = vec![
        ("type".into(), resolved_kind.into()),
        ("base64".into(), encoded),
    ];
    if let Some(password) = password {
        parameters.push(("password".into(), password));
    }
    Ok(crate::profile::KeystoreDefinition { parameters })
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
    let Some(existing) = names.get(name) else {
        names.insert(
            name.to_string(),
            RegisteredPolicyName {
                spelling: name.to_string(),
                kind,
            },
        );
        return Ok(());
    };

    // Names are case-sensitive, so only an exact repeat collides. Preserve
    // the existing handling for repeated entries within one section. Profile
    // validation reports ordinary duplicates, while exact
    // requirement-conditional definitions are intentionally accepted.
    if existing.kind == kind {
        return Ok(());
    }

    bail!(
        "policy name collision: {} `{}` conflicts with {} `{}`",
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
            let outbound = if *name == "DIRECT" {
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
                    // A `[Proxy]` entry named exactly `DIRECT` restates the
                    // built-in policy and is ignored; the built-in stays.
                    if name == "DIRECT" {
                        continue;
                    }
                    register_policy_name(&mut policy_names, name, PolicyNameKind::Proxy)?;
                    let leaf = leaf_from_proxy_body_with_keystore(body, &keystore, Some(profile))
                        .user_context(|| {
                        UserError::new(&codes::PROFILE_PROXY_INVALID).arg("proxy", name)
                    })?;
                    leaves.insert(name.clone(), leaf);
                }
            }
        }

        // Expand include-all-proxies etc. when building groups
        let leaf_names: Vec<String> = leaves
            .keys()
            .filter(|k| !BUILTIN_POLICIES.contains(&k.as_str()))
            .cloned()
            .collect();

        let mut groups: HashMap<String, GroupDef> = HashMap::new();
        let mut group_order = Vec::new();
        for section in profile.sections_named("Proxy Group") {
            for entry in &section.entries {
                if let Entry::Named { name, body, .. } = entry {
                    register_policy_name(&mut policy_names, name, PolicyNameKind::Group)?;
                    let group_error =
                        || UserError::new(&codes::PROFILE_GROUP_INVALID).arg("group", name);
                    let g = parse_group_body(body)
                        .map_err(|e| anyhow::anyhow!(e))
                        .user_context(group_error)?;
                    let def =
                        group_def_from_parsed(name, &g, &leaf_names).user_context(group_error)?;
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
            policy_path_binding: policy_path_content_binding(&BTreeMap::new()),
            derived_leaves: HashMap::new(),
            external_leaves: Vec::new(),
        };
        table.validate_compiled_policy_names()?;
        table.reexpand_include_other_groups()?;
        table.validate_smart_group_constraints()?;
        table.derive_group_underlying_members()?;
        table.validate_underlying_chains()?;
        Ok(table)
    }

    pub fn has_policy(&self, name: &str) -> bool {
        self.find_leaf(name).is_some() || self.find_group(name).is_some()
    }

    // Resource policies and include-other-group members must be expanded first.
    pub(crate) fn validate_group_policy_references(&self) -> Result<()> {
        // Report the first failure in profile order so the message is stable.
        let mut groups = self.groups.values().collect::<Vec<_>>();
        groups.sort_by_cached_key(|group| {
            (
                self.group_order
                    .iter()
                    .position(|name| name == &group.name)
                    .unwrap_or(usize::MAX),
                group.name.clone(),
            )
        });
        for group in groups {
            if let Some(member) = group.members.iter().find(|member| !self.has_policy(member)) {
                return Err(UserError::new(&codes::PROFILE_GROUP_MEMBER_UNAVAILABLE)
                    .arg("group", &group.name)
                    .arg("member", member)
                    .into());
            }
        }
        Ok(())
    }

    pub(crate) fn bind_registered_tailscale_identities(
        &mut self,
        owner: &std::path::Path,
        state_root: &std::path::Path,
    ) -> Result<()> {
        self.bind_registered_tailscale_identities_for_candidate(owner, state_root, None)
    }

    pub(crate) fn bind_registered_tailscale_identities_for_candidate(
        &mut self,
        owner: &std::path::Path,
        state_root: &std::path::Path,
        prepared: Option<&crate::runtime::outbound::tailscale::publication::registration::PreparedIdentityBinding>,
    ) -> Result<()> {
        if let Some(prepared) = prepared {
            prepared.verify(state_root)?;
        }
        let mut bindings = HashMap::new();
        for leaf in self.leaves.values_mut() {
            if let Outbound::Tailscale(config) = &mut leaf.outbound {
                let key = config.history_fingerprint();
                let bound = match bindings.get(&key) {
                    Some(bound) => Arc::clone(bound),
                    None => {
                        let bound = if let Some(prepared) = prepared
                            && prepared.matches_scope(owner, config)?
                        {
                            prepared.bind(owner, config, state_root)?
                        } else {
                            config.with_registered_identity(owner, state_root)?
                        };
                        bindings.insert(key, Arc::clone(&bound));
                        bound
                    }
                };
                *config = bound;
            }
        }
        if let Some(prepared) = prepared {
            prepared.verify(state_root)?;
        }
        Ok(())
    }

    /// Compile an independent editor target in this already-loaded namespace.
    ///
    /// `profile` supplies the bound effective Keystore and named-tunnel draft
    /// sections. The caller must verify its source/revision binding. Existing
    /// policies, provider members and group membership remain the dependency
    /// namespace; the draft is never substituted for a saved same-name node or
    /// inserted into include-all-proxies groups. No resources are loaded and
    /// no engine, network session or writable runtime directory is created.
    /// The returned table still requires an isolated test-session lifecycle;
    /// it must not be published as a runtime snapshot.
    pub fn with_proxy_editor_draft(
        &self,
        definition: &crate::profile::ProxyDefinition,
        profile: &Profile,
    ) -> Result<(Self, String)> {
        let body = crate::profile::serialize_proxy_definition(definition)
            .map_err(|error| anyhow::anyhow!(error))?;
        let keystore = KeystoreStore::from_profile(profile)?;
        let leaf = leaf_from_proxy_body_with_keystore(&body, &keystore, Some(profile))?;
        let mut ordinal = 0usize;
        let name = loop {
            let candidate = format!("__spike_editor_draft_{ordinal}");
            if !self.has_policy(&candidate) {
                break candidate;
            }
            ordinal += 1;
        };
        let mut table = self.clone();
        table.leaves.insert(name.clone(), leaf);
        table.validate_underlying_path(&name, false, false, false, &mut Vec::new())?;
        Ok((table, name))
    }

    /// Return the profile spelling of a policy. Names are case-sensitive.
    pub(crate) fn canonical_policy_name(&self, name: &str) -> Option<String> {
        if let Some(group) = self.find_group(name) {
            return Some(group.name.clone());
        }
        self.leaves
            .get_key_value(name)
            .map(|(name, _)| name.clone())
    }

    /// Whether `address` is this node's own address inside a WireGuard tunnel
    /// of this profile or a running Tailscale session.
    pub(crate) fn is_tunnel_self_address(&self, address: std::net::IpAddr) -> bool {
        let address = address.to_canonical();
        self.leaves.values().any(|leaf| match &leaf.outbound {
            Outbound::WireGuard(config) => config.is_self_address(address),
            _ => false,
        }) || crate::runtime::outbound::tailscale::is_session_self_address(address)
    }

    /// DNS sent to this node's own WireGuard or Tailscale address is answered
    /// by the resolver: the tunnel would otherwise carry it to a peer, or to
    /// the tunnel daemon, which refuses it.
    pub(crate) fn is_tunnel_self_dns(&self, destination: std::net::SocketAddr) -> bool {
        destination.port() == 53 && self.is_tunnel_self_address(destination.ip())
    }

    /// Policy names are case-sensitive: `direct` is not `DIRECT`.
    pub fn find_leaf(&self, name: &str) -> Option<&LeafPolicy> {
        self.leaves.get(name)
    }

    pub fn find_group(&self, name: &str) -> Option<&GroupDef> {
        self.groups.get(name)
    }

    /// All leaf policy names (for include-all-proxies expansion helpers).
    pub fn leaf_names(&self) -> impl Iterator<Item = &String> {
        self.leaves.keys()
    }

    pub fn group_count(&self) -> usize {
        self.groups.len()
    }

    pub fn leaf_count(&self) -> usize {
        self.leaves.len()
    }

    pub fn has_groups(&self) -> bool {
        !self.groups.is_empty()
    }

    pub fn sorted_group_names(&self) -> Vec<String> {
        let mut names = self.groups.keys().cloned().collect::<Vec<_>>();
        names.sort();
        names
    }

    pub(crate) fn group_values(&self) -> impl Iterator<Item = &GroupDef> {
        self.groups.values()
    }

    pub(crate) fn ordered_groups(&self) -> impl Iterator<Item = &GroupDef> {
        self.group_order
            .iter()
            .filter_map(|name| self.groups.get(name))
    }

    pub(crate) fn leaf_entries(&self) -> impl Iterator<Item = (&String, &LeafPolicy)> {
        self.leaves.iter()
    }

    pub(crate) fn policy_names(&self) -> impl Iterator<Item = &str> {
        self.leaves
            .keys()
            .chain(self.groups.keys())
            .map(String::as_str)
    }

    pub(crate) fn leaf_key(&self, name: &str) -> Option<&str> {
        self.leaves.get_key_value(name).map(|(key, _)| key.as_str())
    }

    pub(crate) fn find_leaf_entry(&self, name: &str) -> Option<(&String, &LeafPolicy)> {
        self.leaves
            .get_key_value(name)
            .or_else(|| self.leaves.iter().find(|(key, _)| key.as_str() == name))
    }

    pub(crate) fn udp_capable_leaf_names(&self) -> Vec<String> {
        self.leaves
            .iter()
            .filter(|(_, leaf)| leaf.outbound.udp_capable())
            .map(|(name, _)| name.clone())
            .collect()
    }

    pub(crate) fn tunnel_leaf_names(&self) -> Vec<&str> {
        self.leaves
            .iter()
            .filter(|(_, leaf)| {
                matches!(
                    leaf.outbound,
                    Outbound::WireGuard(_) | Outbound::Tailscale(_)
                )
            })
            .map(|(policy, _)| policy.as_str())
            .collect()
    }

    pub(crate) fn set_subnet_network(
        &mut self,
        network: Option<Arc<crate::profile::SubnetNetwork>>,
    ) {
        for group in self.groups.values_mut() {
            group.subnet_network = network.clone();
        }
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
            None,
        )
        .await
    }

    pub(crate) async fn load_policy_paths_with_policy(
        &mut self,
        _profile: &Profile,
        opts: crate::runtime::provider::policy_path::PolicyPathLoadOptions,
        fetch_policy: &crate::runtime::provider::remote_cache::RemoteFetchPolicy,
        progress: Option<&ProviderRefreshProgress>,
    ) -> Result<PolicyPathReport> {
        self.load_policy_paths_inner(opts, fetch_policy, progress, false)
            .await
    }

    pub(crate) async fn load_editor_policy_paths(
        &mut self,
        opts: crate::runtime::provider::policy_path::PolicyPathLoadOptions,
        fetch_policy: &crate::runtime::provider::remote_cache::RemoteFetchPolicy,
    ) -> Result<PolicyPathReport> {
        self.load_policy_paths_inner(opts, fetch_policy, None, true)
            .await
    }

    /// Leaves loaded from `policy-path` sources, each with the group that
    /// loaded it.
    pub(crate) fn external_leaves(&self) -> &[(String, String)] {
        &self.external_leaves
    }

    pub fn policy_path_content_binding(&self) -> blake3::Hash {
        self.policy_path_binding
    }

    async fn load_policy_paths_inner(
        &mut self,
        opts: crate::runtime::provider::policy_path::PolicyPathLoadOptions,
        fetch_policy: &crate::runtime::provider::remote_cache::RemoteFetchPolicy,
        progress: Option<&ProviderRefreshProgress>,
        editor: bool,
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

        if editor && to_load.len() > 512 {
            bail!("Editor policy sources exceed the count limit");
        }

        let load_opts = &opts;
        let mut pending = stream::iter(to_load.into_iter().filter_map(move |(group_name, gdef)| {
            let path = gdef.policy_path.clone()?;
            Some(async move {
                let display_path = if remote_cache::looks_like_url(&path) {
                    remote_cache::display_remote_resource(&path)
                } else {
                    path.clone()
                };
                let result = load_policy_path_text_with_policy(
                    &path,
                    gdef.policy_path_update_interval.unwrap_or(Duration::MAX),
                    load_opts,
                    fetch_policy,
                )
                .await;
                if let Ok((text, _)) = &result && policy_list_is_malformed(text)
                    && let Some(generation) = &fetch_policy.cache_generation {
                    generation.provider_loads().record("policy-path", &path,
                        Some("Provider returned a malformed policy list.".into()));
                }
                if let Some(progress) = progress {
                    let (status, error) = match &result {
                        Ok((text, _)) if policy_list_is_malformed(text) => (
                            ControlProviderRefreshItemStatus::Failed,
                            Some(bounded_provider_refresh_item_error(format!(
                                "{group_name}: {display_path}: provider returned a malformed policy list"
                            ))),
                        ),
                        Ok(_) => (ControlProviderRefreshItemStatus::Succeeded, None),
                        Err(error) => (
                            ControlProviderRefreshItemStatus::Failed,
                            Some(bounded_provider_refresh_item_error(format!(
                                "{group_name}: {display_path}: {error:#}"
                            ))),
                        ),
                    };
                    progress(ControlProviderRefreshItem {
                        joined: false,
                        provider_id: provider_id("policy-group", &group_name, &path),
                        status,
                        error_code: result
                            .as_ref()
                            .err()
                            .and_then(crate::runtime::user_error::status_error_code),
                        error,
                    });
                }
                (group_name, gdef, display_path, result)
            })
        }))
        .buffered(POLICY_PATH_LOAD_CONCURRENCY);
        let mut loads = Vec::new();
        let mut source_bytes = 0usize;
        while let Some(load) = pending.next().await {
            if editor && let Ok((text, _)) = &load.3 {
                source_bytes = source_bytes.saturating_add(text.len());
                if source_bytes > 64 * 1024 * 1024 {
                    bail!("Editor policy sources exceed the size limit");
                }
            }
            loads.push(load);
        }
        let mut contents = BTreeMap::new();

        let mut known_names: HashSet<String> = self
            .leaves
            .keys()
            .chain(self.groups.keys())
            .cloned()
            .collect();
        let mut direct_member_names: HashMap<String, HashSet<String>> = self
            .groups
            .iter()
            .map(|(name, group)| (name.clone(), group.direct_members.iter().cloned().collect()))
            .collect();
        let mut next_name_suffixes = HashMap::new();

        for (group_name, gdef, display_path, result) in loads {
            match result {
                Ok((text, source)) => {
                    contents.insert(
                        group_name.clone(),
                        (blake3::hash(text.as_bytes()), text.len()),
                    );
                    let list = parse_policy_list(&text);
                    if list.is_empty() && policy_list_is_malformed(&text) {
                        report.errors.push(format!(
                            "{group_name}: {display_path}: provider returned a malformed policy list"
                        ));
                        continue;
                    }
                    let mut added = 0usize;
                    for ext in list {
                        // Subscriptions often restate built-in policies such as
                        // `DIRECT = direct`; those stay built-in, not members.
                        // Names are case-sensitive, so `direct` is a member.
                        if BUILTIN_POLICIES.contains(&ext.name.trim()) {
                            continue;
                        }
                        if !name_matches_filter(&ext.name, gdef.policy_regex_filter.as_deref()) {
                            continue;
                        }
                        let (mut name, body) = apply_external_modifiers(
                            &ext.name,
                            &ext.body,
                            gdef.external_policy_name_prefix.as_deref(),
                            gdef.external_policy_modifier.as_deref(),
                        );
                        let exists = |candidate: &str| known_names.contains(candidate);
                        // Prefer group-scoped rename over " #2" when names collide across lists
                        if exists(&name) {
                            let scoped = format!("{group_name}/{name}");
                            name = if exists(&scoped) {
                                uniquify_name(&scoped, &exists, &mut next_name_suffixes)
                            } else {
                                scoped
                            };
                        }
                        match leaf_from_proxy_body_with_keystore(&body, &self.keystore, None) {
                            Ok(ob) => {
                                self.leaves.insert(name.clone(), ob);
                                known_names.insert(name.clone());
                                self.external_leaves
                                    .push((name.clone(), group_name.clone()));
                                if let Some(g) = self.groups.get_mut(&group_name)
                                    && direct_member_names
                                        .entry(group_name.clone())
                                        .or_default()
                                        .insert(name.clone())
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

        self.policy_path_binding = policy_path_content_binding(&contents);

        // Keep dynamic provider injection under the same global namespace
        // invariant as statically configured leaves and groups.
        self.validate_compiled_policy_names()?;

        // Re-expand include-other-group now that remote members exist
        self.reexpand_include_other_groups()?;
        self.validate_smart_group_constraints()?;
        self.derive_group_underlying_members()?;
        self.validate_underlying_chains()?;

        Ok(report)
    }

    fn reexpand_include_other_groups(&mut self) -> Result<()> {
        expand_group_definitions(&mut self.groups)
    }

    /// Replace each proxy member of a group that declares `underlying-proxy`
    /// with a derived `Name (via Relay)` leaf carrying the group's value,
    /// which overrides the member's own one. Nested groups, DIRECT and REJECT
    /// keep their names and paths. Members must already be expanded from the
    /// groups' own declarations.
    fn derive_group_underlying_members(&mut self) -> Result<()> {
        // Reloading policy-path content derives again from declared names.
        let previous = std::mem::take(&mut self.derived_leaves);
        for group in self.groups.values_mut() {
            for member in group
                .members
                .iter_mut()
                .chain(group.default_member.iter_mut())
            {
                if let Some(origin) = previous.get(member.as_str()) {
                    member.clone_from(&origin.base);
                }
            }
        }
        for name in previous.into_keys() {
            self.leaves.remove(&name);
        }

        let mut group_names = self
            .groups
            .values()
            .filter(|group| group.underlying.is_some())
            .map(|group| group.name.clone())
            .collect::<Vec<_>>();
        group_names.sort();
        let mut derived = HashMap::new();
        for group_name in group_names {
            let group = &self.groups[&group_name];
            let underlying = group.underlying.as_deref().unwrap_or_default();
            ensure!(
                group.kind != GroupKind::Subnet,
                "subnet policy group `{group_name}` does not support underlying-proxy"
            );
            let via = self.canonical_policy_name(underlying).with_context(|| {
                format!(
                    "proxy group `{group_name}` references unknown underlying policy `{underlying}`"
                )
            })?;
            ensure!(
                via != group_name,
                "proxy group `{group_name}` cannot use itself as underlying-proxy"
            );
            let mut renamed = HashMap::new();
            for member in group.members.iter().chain(group.default_member.iter()) {
                let Some(leaf) = self.find_leaf(member) else {
                    continue;
                };
                if matches!(leaf.outbound, Outbound::Direct | Outbound::Reject(_)) {
                    continue;
                }
                let base = self
                    .canonical_policy_name(member)
                    .unwrap_or_else(|| member.clone());
                let name = format!("{base} (via {via})");
                let mut leaf = leaf.clone();
                leaf.underlying = Some(via.clone());
                renamed.insert(member.clone(), name.clone());
                derived.entry(name).or_insert_with(|| {
                    (
                        leaf,
                        DerivedLeaf {
                            base,
                            via: via.clone(),
                        },
                    )
                });
            }
            let group = self
                .groups
                .get_mut(&group_name)
                .expect("derived group name comes from the table");
            for member in group
                .members
                .iter_mut()
                .chain(group.default_member.iter_mut())
            {
                if let Some(name) = renamed.get(member) {
                    member.clone_from(name);
                }
            }
        }

        let mut names = derived.keys().cloned().collect::<Vec<_>>();
        names.sort();
        for name in names {
            ensure!(
                !self.has_policy(&name),
                "derived policy `{name}` conflicts with an existing policy"
            );
            let (leaf, origin) = derived.remove(&name).expect("name comes from the map");
            self.leaves.insert(name.clone(), leaf);
            self.derived_leaves.insert(name, origin);
        }
        Ok(())
    }

    /// Origin of a leaf derived from a group-level `underlying-proxy`.
    pub(crate) fn derived_leaf(&self, name: &str) -> Option<&DerivedLeaf> {
        let canonical = self.canonical_policy_name(name)?;
        self.derived_leaves.get(&canonical)
    }

    /// The member of `group` named `requested`. A declared policy name also
    /// finds the member derived from it, so selections and tests written
    /// before the group declared underlying-proxy keep working.
    pub(crate) fn group_member(&self, group: &GroupDef, requested: &str) -> Option<String> {
        let mut members = group.members.iter().chain(group.default_member.iter());
        if let Some(member) = members.clone().find(|member| *member == requested) {
            return Some(member.clone());
        }
        group.underlying.as_ref()?;
        members
            .find(|member| {
                self.derived_leaf(member)
                    .is_some_and(|origin| origin.base == requested)
            })
            .cloned()
    }

    fn validate_compiled_policy_names(&self) -> Result<()> {
        let mut names = HashMap::new();
        let mut leaves = self.leaves.keys().collect::<Vec<_>>();
        leaves.sort();
        for name in leaves {
            register_policy_name(&mut names, name, PolicyNameKind::Proxy)?;
        }
        let mut groups = self.groups.keys().collect::<Vec<_>>();
        groups.sort();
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
        roots.sort();

        for root in roots {
            self.validate_underlying_path(&root, false, false, false, &mut Vec::new())?;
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
        self.validate_underlying_path(member, false, true, true, &mut path)
            .with_context(|| {
                format!(
                    "member `{member}` of group `{}` has an invalid effective underlying chain",
                    group.name
                )
            })
    }

    pub(crate) fn validate_probe_leaf_underlying(
        &self,
        member: &str,
        membership_path: &[String],
    ) -> Result<()> {
        let mut path = membership_path
            .iter()
            .take(membership_path.len().saturating_sub(1))
            .map(|name| (name.clone(), false, false))
            .collect();
        self.validate_underlying_path(member, false, true, true, &mut path)
    }

    fn validate_underlying_path(
        &self,
        policy: &str,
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
            .position(|(visited, _, _)| *visited == canonical)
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
                return Err(UserError::new(&codes::PROFILE_UNDERLYING_PROXY_CYCLE)
                    .arg("cycle", cycle.join(" -> "))
                    .into());
            }
            return Ok(());
        }

        path.push((canonical.clone(), via_underlying, via_group_member));
        let result = if let Some(leaf) = self.find_leaf(&canonical) {
            if matches!(leaf.outbound, Outbound::Direct | Outbound::Reject(_)) {
                Ok(())
            } else if let Some(underlying) = leaf.underlying.as_deref() {
                self.validate_underlying_path(underlying, true, false, reject_member_cycles, path)
            } else {
                Ok(())
            }
        } else if let Some(group) = self.find_group(&canonical) {
            let mut members = HashSet::new();
            let members = group
                .members
                .iter()
                .chain(group.default_member.iter())
                .filter(|member| members.insert(member.as_str()))
                .collect::<Vec<_>>();
            let mut first_error = None;
            let mut has_valid_member = members.is_empty();
            for member in members {
                match self.validate_underlying_path(member, false, true, reject_member_cycles, path)
                {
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
        let group_names = self.groups.keys().cloned().collect::<HashSet<_>>();
        let leaf_names = self.leaves.keys().cloned().collect::<HashSet<_>>();

        for group in self
            .groups
            .values_mut()
            .filter(|group| group.kind == GroupKind::Smart)
        {
            let mut usable = Vec::with_capacity(group.members.len());
            for member in std::mem::take(&mut group.members) {
                if group_names.contains(&member)
                    || member == "DIRECT"
                    || is_builtin_reject_policy(&member)
                {
                    continue;
                }
                if !leaf_names.contains(&member) {
                    return Err(UserError::new(&codes::PROFILE_SMART_GROUP_MEMBER_UNKNOWN)
                        .arg("group", &group.name)
                        .arg("member", member)
                        .into());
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
                    return Err(UserError::new(&codes::PROFILE_SMART_GROUP_IN_AUTO_GROUP)
                        .arg("group", &group.name)
                        .arg("member", member)
                        .into());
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
    let Some((canonical_name, group)) = groups.get_key_value(name) else {
        return Err(UserError::new(&codes::PROFILE_INCLUDE_OTHER_GROUP_UNKNOWN)
            .arg("group", name)
            .into());
    };
    if let Some(members) = expanded.get(canonical_name) {
        return Ok(members.clone());
    }
    if let Some(cycle_start) = stack
        .iter()
        .position(|candidate| candidate == canonical_name)
    {
        let mut cycle = stack[cycle_start..].to_vec();
        cycle.push(canonical_name.clone());
        return Err(UserError::new(&codes::PROFILE_INCLUDE_OTHER_GROUP_CYCLE)
            .arg("cycle", cycle.join(" -> "))
            .into());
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
            if !members.contains(&member) {
                members.push(member);
            }
        }
    }

    stack.pop();
    expanded.insert(canonical_name.clone(), members.clone());
    Ok(members)
}

// Canonical group ordering avoids HashMap iteration affecting observations.
fn policy_path_content_binding(contents: &BTreeMap<String, (blake3::Hash, usize)>) -> blake3::Hash {
    let mut hash = blake3::Hasher::new();
    hash.update(b"spike-editor-policy-path-v1");
    hash.update(&(contents.len() as u64).to_le_bytes());
    for (name, (content, bytes)) in contents {
        hash.update(&(name.len() as u64).to_le_bytes());
        hash.update(name.as_bytes());
        hash.update(content.as_bytes());
        hash.update(&(*bytes as u64).to_le_bytes());
    }
    hash.finalize()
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
            .filter(|(key, _)| crate::profile::is_subnet_condition_parameter(key))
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
            if !members.contains(member) {
                members.push(member.clone());
            }
        }
        if let Some(cellular) = param(&g.params, "cellular")
            && !members.iter().any(|candidate| candidate == cellular)
        {
            members.push(cellular.to_string());
        }
        if let Some(default) = param(&g.params, "default")
            && !members.iter().any(|candidate| candidate == default)
        {
            members.push(default.to_string());
        }
    }

    // include-all-proxies=true
    if param_true(&g.params, "include-all-proxies") {
        let filter = param(&g.params, "policy-regex-filter");
        for ln in leaf_names {
            if members.contains(ln) {
                continue;
            }
            if !crate::runtime::provider::policy_path::name_matches_filter(ln, filter) {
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
    let category = param(&g.params, "category")
        .map(str::trim)
        .filter(|category| !category.is_empty())
        .map(str::to_string);
    let default_member = param(&g.params, "default").map(|s| s.to_string());
    let underlying = param(&g.params, "underlying-proxy").map(str::to_string);
    let policy_path = param(&g.params, "policy-path").map(|s| s.to_string());
    // update-interval applies to policy-path refresh. Zero or an unreadable
    // value means the 24h default; a negative value disables automatic refresh.
    let default_interval =
        Duration::from_secs(crate::profile::DEFAULT_POLICY_PATH_UPDATE_INTERVAL_SECONDS);
    let policy_path_update_interval =
        match param(&g.params, "update-interval").and_then(|s| s.trim().parse::<i64>().ok()) {
            Some(seconds @ 1..) => Some(Duration::from_secs(seconds.unsigned_abs())),
            Some(..=-1) => None,
            _ => Some(default_interval),
        };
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
        category,
        include_other_groups,
        interval,
        timeout,
        tolerance_ms,
        evaluate_before_use,
        persistent,
        default_member,
        subnet_conditions,
        subnet_network: None,
        underlying,
        policy_path,
        policy_path_update_interval,
        policy_regex_filter,
        external_policy_name_prefix,
        external_policy_modifier,
        smart_priorities,
        smart_priority_adjustments: OnceLock::new(),
    })
}

fn parse_smart_priorities(value: &str) -> Result<Vec<SmartPriorityRule>> {
    crate::profile::policy_priority::compile_policy_priority(value)
        .map_err(anyhow::Error::msg)
        .map(|rules| {
            rules
                .into_iter()
                .map(|rule| SmartPriorityRule {
                    pattern: rule.pattern,
                    adjustment: rule.adjustment,
                    matcher: rule.matcher,
                })
                .collect()
        })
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
    if let Some(url) = &test_url {
        crate::runtime::url_pattern::validate_probe_url(url).context("invalid policy test-url")?;
    }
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
    let mut outbound = outbound_from_parsed(&p, keystore, profile)?;
    if let (Some(_), Outbound::Tailscale(config)) = (interface, &mut outbound) {
        Arc::make_mut(config).bound_interface = true;
    }
    if interface.is_some() && matches!(outbound, Outbound::WireGuard(_)) {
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
        shadow_tls: shadow_tls.map(Box::new),
        underlying,
        test_url,
        test_timeout,
        test_udp,
    })
}

/// Imports share links and keeps only the definitions the dialers accept, so
/// a link the runtime would refuse is reported instead of saved.
pub fn import_share_links(text: &str) -> Vec<crate::profile::ShareLinkImport> {
    let mut imports = crate::profile::import_share_links(text);
    for import in &mut imports {
        if let Some(proxy) = &import.proxy
            && let Err(error) = outbound_from_proxy_body(&proxy.definition)
        {
            import.error = Some(format!("{error:#}"));
            import.proxy = None;
        }
    }
    imports
}

impl PolicyTable {
    pub(crate) fn effective_udp_test_target<'a>(
        &'a self,
        leaf: &'a LeafPolicy,
    ) -> Option<&'a crate::runtime::general::UdpProbeTarget> {
        leaf.test_udp.as_ref().or(self.proxy_test_udp.as_ref())
    }

    pub(crate) fn configured_udp_test_target(
        &self,
        name: &str,
    ) -> Option<&crate::runtime::general::UdpProbeTarget> {
        self.find_leaf(name)
            .and_then(|leaf| leaf.test_udp.as_ref())
            .or(self.proxy_test_udp.as_ref())
    }

    pub(crate) fn refresh_specs(
        &self,
    ) -> Vec<crate::runtime::provider::refresh::PolicyGroupRefreshSpec> {
        self.groups
            .values()
            .filter_map(|group| {
                let policy_path = group.policy_path.clone()?;
                Some(crate::runtime::provider::refresh::PolicyGroupRefreshSpec {
                    name: group.name.clone(),
                    policy_path,
                    update_interval: group.policy_path_update_interval,
                })
            })
            .collect()
    }
}

/// Cache-only observations through the same loader and compiler as the draft.
/// Keep the generation pinned across both reads; no runtime is constructed.
pub async fn read_editor_policy_path_binding(
    profile: &Profile,
    base_dir: &std::path::Path,
    cache_root: &std::path::Path,
) -> Result<blake3::Hash> {
    let unavailable =
        || anyhow::anyhow!("Editor policy sources are unavailable or invalid; reload the sources");
    let lease = crate::runtime::provider::cache_generation::CacheRead::open(cache_root)
        .await
        .map_err(|_| unavailable())?;
    let opts = crate::runtime::provider::policy_path::PolicyPathLoadOptions {
        base_dir: base_dir.to_owned(),
        cache_dir: lease.root.join("policy-path"),
        cache_only: true,
        allow_stale_on_error: false,
        ..Default::default()
    };
    let mut policy = crate::runtime::provider::remote_cache::RemoteFetchPolicy::default();
    policy.pinned_cache = true;
    let mut bindings = Vec::with_capacity(2);
    for _ in 0..2 {
        let mut table = PolicyTable::from_profile(profile).map_err(|_| unavailable())?;
        let report = table
            .load_editor_policy_paths(opts.clone(), &policy)
            .await
            .map_err(|_| unavailable())?;
        anyhow::ensure!(
            report.ok() && report.skipped_lines == 0,
            "Editor policy sources are unavailable or invalid; reload the sources"
        );
        bindings.push(table.policy_path_content_binding());
    }
    anyhow::ensure!(
        bindings[0] == bindings[1],
        "Editor policy sources changed; reload the sources"
    );
    Ok(bindings[0])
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

#[cfg(any(test, feature = "test-support"))]
pub fn test_client_pkcs12(password: &str) -> String {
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
        "vmess" | "vless" => param_str(p, "sni").is_some() || param_bool(p, &["tls"]),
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
                ws_http_upgrade: ws && param_bool(p, &["ws-http-upgrade"]),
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
            let ech_config = param_str(p, "ech-config");
            let ech = obfs
                .as_deref()
                .is_some_and(|mode| mode.eq_ignore_ascii_case("ech-tls"));
            if ech {
                if version != 4 {
                    bail!("Snell ech-tls requires version=4");
                }
                if param_str(p, "obfs-uri").is_some() {
                    bail!("Snell ech-tls does not support obfs-uri");
                }
                let config = ech_config
                    .as_deref()
                    .context("Snell ech-tls requires ech-config")?;
                spike_transport::ech::EchClient::new(config)?;
            } else if ech_config.is_some() {
                bail!("Snell ech-config requires obfs=ech-tls");
            }
            let ech_config = ech_config
                .map(|encoded| {
                    Ok::<_, anyhow::Error>(crate::runtime::outbound::snell::ech::Config {
                        encoded,
                        skip_verify: param_bool(
                            p,
                            &["skip-cert-verify", "skip-server-cert-verify"],
                        ),
                        fingerprint: tls_fingerprint(p)?,
                    })
                })
                .transpose()?;
            if version == 6
                && (obfs.is_some()
                    || param_str(p, "obfs-host").is_some()
                    || param_str(p, "obfs-uri").is_some())
            {
                bail!("Snell v6 does not support obfuscation parameters");
            }
            if let Some(mode) = obfs.as_deref().filter(|_| !ech) {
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
                        ech_config,
                        udp_relay: param_bool_strict(p, "udp-relay")?.unwrap_or(true),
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
                        ech_config,
                        udp_relay: param_bool_strict(p, "udp-relay")?.unwrap_or(true),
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
            p.validate_anytls_tls().map_err(anyhow::Error::msg)?;
            let password = param_str(p, "password")
                .ok_or_else(|| anyhow::anyhow!("anytls missing password"))?;
            let cdn = crate::profile::AnyTlsCdn::parse(
                param_str(p, "obfs").as_deref(),
                param_str(p, "obfs-host").as_deref(),
                param_str(p, "obfs-uri").as_deref(),
            )
            .map_err(anyhow::Error::msg)?;
            Ok(Outbound::AnyTls {
                server: p
                    .server
                    .clone()
                    .ok_or_else(|| anyhow::anyhow!("missing server"))?,
                port: p.port.ok_or_else(|| anyhow::anyhow!("missing port"))?,
                password,
                cdn,
                udp_relay: param_bool_strict(p, "udp-relay")?.unwrap_or(true),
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
                ws_http_upgrade: ws && param_bool(p, &["ws-http-upgrade"]),
            })
        }
        "vless" => {
            for name in ["flow", "grpc", "grpc-service-name", "xhttp", "xhttp-path"] {
                if param_str(p, name).is_some_and(|value| !value.is_empty() && value != "false") {
                    bail!("vless `{name}` is not supported yet");
                }
            }
            if let Some(encryption) = param_str(p, "encryption")
                && !encryption.eq_ignore_ascii_case("none")
            {
                bail!("vless encryption `{encryption}` is not supported; use none");
            }
            let user = param_str(p, "username")
                .or_else(|| param_str(p, "uuid"))
                .ok_or_else(|| anyhow::anyhow!("vless missing username (uuid)"))?;
            let ws = param_bool(p, &["ws"]);
            let reality = if let Some(key) = param_str(p, "reality-public-key") {
                anyhow::ensure!(!ws, "REALITY does not support WebSocket carriers");
                anyhow::ensure!(
                    !param_bool(p, &["skip-cert-verify", "skip-server-cert-verify"])
                        && tls_fingerprint(p)?.is_none()
                        && client_identity.is_none()
                        && param_str(p, "server-cert-verify-name").is_none(),
                    "REALITY cannot be combined with ordinary TLS verification options"
                );
                anyhow::ensure!(
                    param_str(p, "tls").is_none() || param_bool(p, &["tls"]),
                    "REALITY requires TLS"
                );
                anyhow::ensure!(
                    tls_alpn(p).is_empty() || tls_alpn(p) == ["h2", "http/1.1"],
                    "REALITY Chrome requires alpn=h2,http/1.1"
                );
                Some(spike_transport::reality::RealityConfig::new(
                    &param_str(p, "sni").context("REALITY requires sni")?,
                    &key,
                    &param_str(p, "reality-short-id").unwrap_or_default(),
                    &param_str(p, "client-fingerprint").unwrap_or_else(|| "chrome".into()),
                )?)
            } else {
                anyhow::ensure!(
                    param_str(p, "reality-short-id").is_none()
                        && param_str(p, "client-fingerprint").is_none(),
                    "REALITY parameters require reality-public-key"
                );
                None
            };
            Ok(Outbound::Vless(Box::new(
                crate::runtime::outbound::vless::VlessConfig {
                    reality,
                    server: p
                        .server
                        .clone()
                        .ok_or_else(|| anyhow::anyhow!("missing server"))?,
                    port: p.port.ok_or_else(|| anyhow::anyhow!("missing port"))?,
                    id: crate::runtime::outbound::vless::parse_user_id(&user)?,
                    tls: uses_tls,
                    sni: param_str(p, "sni"),
                    skip_cert_verify: param_bool(
                        p,
                        &["skip-cert-verify", "skip-server-cert-verify"],
                    ),
                    server_cert_fingerprint_sha256: tls_fingerprint(p)?,
                    alpn: tls_alpn(p),
                    client_identity: client_identity.clone(),
                    server_cert_verify_name: param_str(p, "server-cert-verify-name"),
                    ws,
                    ws_path: param_str(p, "ws-path"),
                    ws_headers: param_str(p, "ws-headers"),
                    ws_http_upgrade: ws && param_bool(p, &["ws-http-upgrade"]),
                },
            )))
        }
        "tuic" | "tuic-v5" => {
            // `tuic` carries no version parameter: a token selects v4, and a
            // UUID without a token selects v5.
            let is_v5 = t == "tuic-v5"
                || (param_str(p, "token").is_none() && param_str(p, "uuid").is_some());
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
                            .ok_or_else(|| anyhow::anyhow!("{t} v5 requires password="))?,
                    ),
                )
            } else {
                (
                    Some(param_str(p, "token").ok_or_else(|| {
                        anyhow::anyhow!("tuic requires token= or uuid= with password=")
                    })?),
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

#[cfg(test)]
mod tests;
