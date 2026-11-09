//! Configuration identities are computed once per engine, not on dial/flush paths.

use super::*;
use serde_json::{Value, json};
use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};

type Fingerprint = [u8; 32];
type Context = (String, Option<String>);

pub(super) struct HistoryIdentities {
    groups: HashMap<String, Arc<ConfigurationIdentity>>,
    members: HashMap<String, Arc<ConfigurationIdentity>>,
    routes: HashMap<ProbeRouteIdentity, Arc<ConfigurationIdentity>>,
    probe_transport_groups: HashSet<String>,
}

struct ConfigurationIdentity {
    fingerprint: Fingerprint,
    manual_groups: Vec<String>,
}

pub(super) struct BoundHistoryIdentities<'a> {
    configuration: &'a HistoryIdentities,
    selected: HashMap<String, String>,
    fingerprints: RefCell<HashMap<Fingerprint, Fingerprint>>,
}

fn digest(value: &Value) -> Fingerprint {
    let mut hash = blake3::Hasher::new_derive_key("spike group history v1");
    hash.update(&serde_json::to_vec(value).expect("JSON value serialization"));
    *hash.finalize().as_bytes()
}

impl HistoryIdentities {
    pub(super) fn new<'a>(
        table: &PolicyTable,
        options: outbound::DialOptions,
        routes: impl Iterator<Item = &'a ProbeRouteIdentity>,
    ) -> Self {
        let mut leaves = HashMap::new();
        let settings = group_settings_index(table);
        let mut cached = HashMap::<Context, Option<Arc<ConfigurationIdentity>>>::new();
        let mut identity = |name: &str, underlying: Option<&str>| {
            let context = effective_context(
                table,
                (
                    policy_identity_key(name),
                    underlying.map(policy_identity_key),
                ),
            )?;
            cached
                .entry(context.clone())
                .or_insert_with(|| {
                    graph_fingerprint(table, options, &mut leaves, &settings, context).map(Arc::new)
                })
                .clone()
        };
        let mut result = Self {
            groups: HashMap::new(),
            members: HashMap::new(),
            routes: HashMap::new(),
            probe_transport_groups: HashSet::new(),
        };
        for group in table.groups.values() {
            if let Some(fingerprint) = identity(&group.name, None) {
                result
                    .groups
                    .insert(policy_identity_key(&group.name), fingerprint);
            }
            for member in group.members.iter().chain(group.default_member.iter()) {
                if let Some(fingerprint) = identity(member, None) {
                    result.members.insert(
                        health_key(
                            &policy_identity_key(&group.name),
                            &policy_identity_key(member),
                        ),
                        fingerprint,
                    );
                }
            }
        }
        for route in routes {
            if let Some(fingerprint) = identity(&route.leaf, route.underlying_entry.as_deref()) {
                result.probe_transport_groups.extend(
                    fingerprint
                        .manual_groups
                        .iter()
                        .filter_map(|name| table.find_group(name).map(|group| group.name.clone())),
                );
                result.routes.insert(route.clone(), fingerprint);
            }
        }
        result
    }

    pub(super) fn is_probe_transport_group(&self, canonical_name: &str) -> bool {
        self.probe_transport_groups.contains(canonical_name)
    }

    pub(super) fn bind(&self, state: &GroupRuntimeState) -> BoundHistoryIdentities<'_> {
        BoundHistoryIdentities {
            configuration: self,
            selected: state
                .selected
                .iter()
                .map(|(group, member)| (policy_identity_key(group), policy_identity_key(member)))
                .collect(),
            fingerprints: RefCell::new(HashMap::new()),
        }
    }
}

impl BoundHistoryIdentities<'_> {
    fn fingerprint(&self, identity: &ConfigurationIdentity) -> Fingerprint {
        *self
            .fingerprints
            .borrow_mut()
            .entry(identity.fingerprint)
            .or_insert_with(|| {
                let selections = identity
                    .manual_groups
                    .iter()
                    .filter_map(|group| self.selected.get(group).map(|member| (group, member)))
                    .collect::<Vec<_>>();
                if selections.is_empty() {
                    identity.fingerprint
                } else {
                    digest(&json!([identity.fingerprint, selections]))
                }
            })
    }

    pub(super) fn route(&self, route: &ProbeRouteIdentity) -> Option<Fingerprint> {
        self.configuration
            .routes
            .get(route)
            .map(|identity| self.fingerprint(identity))
    }

    pub(super) fn group(&self, name: &str) -> Option<Fingerprint> {
        self.configuration
            .groups
            .get(&policy_identity_key(name))
            .map(|identity| self.fingerprint(identity))
    }

    pub(super) fn member(&self, group: &str, member: &str) -> Option<Fingerprint> {
        self.configuration
            .members
            .get(&health_key(
                &policy_identity_key(group),
                &policy_identity_key(member),
            ))
            .map(|identity| self.fingerprint(identity))
    }

    pub(super) fn compatible_member(
        &self,
        previous: &Self,
        group: &GroupDef,
        previous_group: &GroupDef,
        member: &str,
        previous_member: &str,
    ) -> bool {
        self.member(&group.name, member).is_some_and(|fingerprint| {
            Some(fingerprint) == previous.member(&previous_group.name, previous_member)
        })
    }
}

/// Identity of each policy line together with its effective underlying
/// chain, without group selections.
pub(super) fn transport_fingerprints(
    table: &PolicyTable,
    options: outbound::DialOptions,
    policies: &[&str],
) -> Vec<Option<Fingerprint>> {
    let settings = group_settings_index(table);
    let mut leaves = HashMap::new();
    policies
        .iter()
        .map(|policy| {
            graph_fingerprint(
                table,
                options,
                &mut leaves,
                &settings,
                (policy_identity_key(policy), None),
            )
            .map(|identity| identity.fingerprint)
        })
        .collect()
}

fn group_settings_index(table: &PolicyTable) -> HashMap<String, Fingerprint> {
    table
        .groups
        .values()
        .map(|group| {
            (
                policy_identity_key(&group.name),
                digest(&group_settings(group)),
            )
        })
        .collect()
}

fn graph_fingerprint(
    table: &PolicyTable,
    options: outbound::DialOptions,
    leaves: &mut HashMap<String, Option<Fingerprint>>,
    settings: &HashMap<String, Fingerprint>,
    root: Context,
) -> Option<ConfigurationIdentity> {
    let root = effective_context(table, root)?;
    let mut queue = VecDeque::from([root.clone()]);
    let mut records = BTreeMap::<Context, Value>::new();
    while let Some(context) = queue.pop_front() {
        let (name, inherited) = effective_context(table, context)?;
        let key = (name.clone(), inherited.clone());
        if records.contains_key(&key) {
            continue;
        }
        // A finite context graph retains cycles without recursively hashing them.
        // Excessive graphs cannot prove compatibility, so they restore no history.
        if records.len() >= 65_536 {
            return None;
        }
        if let Some(group) = table.find_group(&name) {
            records.insert(key, json!(["group", settings.get(&name)?, inherited]));
            for member in group.members.iter().chain(group.default_member.iter()) {
                queue.push_back((policy_identity_key(member), None));
            }
        } else {
            let leaf = table.find_leaf(&name)?;
            let fingerprint = (*leaves
                .entry(name.clone())
                .or_insert_with(|| leaf_fingerprint(table, leaf, options)))?;
            let underlying = inherited;
            records.insert(key, json!(["leaf", fingerprint, underlying]));
            if let Some(underlying) = underlying {
                queue.push_back((underlying, None));
            }
        }
    }
    let manual_groups = records
        .keys()
        .filter_map(|(name, _)| table.find_group(name).map(|_| name.clone()))
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    Some(ConfigurationIdentity {
        fingerprint: digest(&json!([root, records.into_iter().collect::<Vec<_>>()])),
        manual_groups,
    })
}

fn effective_context(table: &PolicyTable, (name, inherited): Context) -> Option<Context> {
    let underlying = if table.find_group(&name).is_some() {
        // Group-level underlying-proxy is carried by derived member leaves.
        None
    } else {
        let leaf = table.find_leaf(&name)?;
        if matches!(leaf.outbound, Outbound::Direct | Outbound::Reject(_)) {
            None
        } else {
            inherited.or_else(|| leaf.underlying.as_deref().map(policy_identity_key))
        }
    };
    Some((name, underlying))
}

fn group_settings(group: &GroupDef) -> Value {
    use crate::runtime::network::{NetworkExpression as E, NetworkType as T};
    let conditions = group
        .subnet_conditions
        .iter()
        .map(|(condition, member)| {
            let condition = match condition {
                E::Ssid(value) => json!(["ssid", value]),
                E::Bssid(value) => json!(["bssid", value]),
                E::Router(value) => json!(["router", value]),
                E::MccMnc(value) => json!(["mccmnc", value]),
                E::Bare(value) => json!(["bare", value]),
                E::Type(value) => json!([
                    "type",
                    match value {
                        T::Wifi => "wifi",
                        T::Wired => "wired",
                        T::Cellular => "cellular",
                    }
                ]),
            };
            json!([condition, policy_identity_key(member)])
        })
        .collect::<Vec<_>>();
    let members = group
        .members
        .iter()
        .map(|member| {
            json!([
                policy_identity_key(member),
                group.smart_priority_adjustment(member)
            ])
        })
        .collect::<Vec<_>>();
    json!([
        group.kind.as_str(),
        members,
        group.default_member.as_deref().map(|member| json!([
            policy_identity_key(member),
            group.smart_priority_adjustment(member)
        ])),
        group.interval,
        group.timeout,
        group.tolerance_ms,
        group.evaluate_before_use,
        group.persistent,
        conditions
    ])
}

fn leaf_fingerprint(
    table: &PolicyTable,
    leaf: &LeafPolicy,
    base: outbound::DialOptions,
) -> Option<Fingerprint> {
    let LeafPolicy {
        outbound,
        interface: _,
        ip_version: _,
        tfo: _,
        tos: _,
        ecn: _,
        block_quic,
        shadow_tls,
        underlying: _,
        test_url,
        test_timeout,
        test_udp,
    } = leaf;
    let options = leaf.physical_dial_options(base);
    let udp = test_udp
        .as_ref()
        .or(table.proxy_test_udp.as_ref())
        .map(|target| json!([target.hostname, target.server]));
    let block_quic = match block_quic {
        outbound::BlockQuicMode::Auto => "auto",
        outbound::BlockQuicMode::On => "on",
        outbound::BlockQuicMode::Off => "off",
        outbound::BlockQuicMode::Adaptive => "adaptive",
    };
    Some(digest(&json!([
        outbound.history_fingerprint()?,
        dial_options(options),
        block_quic,
        shadow_tls
            .as_ref()
            .map(|config| config.history_fingerprint()),
        test_url.as_ref().unwrap_or(&table.proxy_test_url),
        test_timeout.unwrap_or(table.test_timeout),
        udp
    ])))
}

fn dial_options(options: outbound::DialOptions) -> Value {
    use outbound::{EcnMode, IpVersion};
    let outbound::DialOptions {
        ipv6,
        read_etc_hosts,
        timeout,
        interface,
        ip_version,
        tfo,
        tfo_override,
        tos,
        ecn,
    } = options;
    let interface = interface
        .map(|binding| json!([binding.name(), binding.allow_other(), binding.dns_follow()]));
    let ip_version = match ip_version {
        IpVersion::Dual => "dual",
        IpVersion::V4Only => "v4",
        IpVersion::V6Only => "v6",
        IpVersion::PreferV4 => "prefer-v4",
        IpVersion::PreferV6 => "prefer-v6",
    };
    let ecn = match ecn {
        EcnMode::Auto => "auto",
        EcnMode::On => "on",
        EcnMode::Off => "off",
    };
    let base = json!([
        ipv6,
        read_etc_hosts,
        timeout,
        interface,
        ip_version,
        tfo,
        tos,
        ecn
    ]);
    match tfo_override {
        None => base,
        Some(value) => json!([base, {"tfo_override": value}]),
    }
}

/// A saved parent summary cannot stand in for a missing contextual leaf sample.
pub(super) fn invalidate_missing_probe_history(
    engine: &PolicyEngine,
    state: &mut GroupRuntimeState,
) {
    let table = engine.table();
    let mut incomplete = Vec::new();
    let mut projection = ProbeProjection::new(&engine.probe_projection, state);
    for group in table.groups.values() {
        for member in group.members.iter().chain(group.default_member.iter()) {
            if state
                .health
                .get(&health_key(&group.name, member))
                .is_some_and(|health| health.last_probe.is_some())
                && contextual_member_probe_health(table, group, member, &mut projection)
                    .is_none_or(|health| health.last_probe.is_none())
            {
                incomplete.push((group.name.clone(), member.clone()));
            }
        }
    }
    let mut queue = VecDeque::new();
    for (group, member) in incomplete {
        state.health.remove(&health_key(&group, &member));
        queue.push_back(policy_identity_key(&group));
    }
    let mut visited = HashSet::new();
    while let Some(key) = queue.pop_front() {
        if !visited.insert(key.clone()) {
            continue;
        }
        let Some(group) = table.find_group(&key) else {
            continue;
        };
        state.last_eval.remove(&group.name);
        state.url_test_winner.remove(&group.name);
        state.smart_last_selected.remove(&group.name);
        for parent in engine.group_dependents.get(&key).into_iter().flatten() {
            if let Some(parent_group) = table.find_group(parent) {
                for member in parent_group
                    .members
                    .iter()
                    .chain(parent_group.default_member.iter())
                {
                    if member.eq_ignore_ascii_case(&group.name) {
                        state.health.remove(&health_key(&parent_group.name, member));
                    }
                }
            }
            queue.push_back(parent.clone());
        }
    }
}

#[cfg(test)]
mod dial_identity_tests {
    use super::*;

    #[test]
    fn default_tfo_override_keeps_the_existing_history_representation() {
        assert_eq!(
            dial_options(outbound::DialOptions::default()),
            json!([
                false, true, {"secs": 10, "nanos": 0}, null, "dual", false, null, "auto"
            ])
        );
    }

    #[test]
    fn forced_tfo_changes_identity_and_auto_restores_the_original() {
        for leaf_tfo in [true, false] {
            let options = outbound::DialOptions::default().with_tcp_settings(leaf_tfo, None);
            let original = dial_options(options);
            for forced in [true, false] {
                let overridden = options.with_tfo_override(Some(forced));
                assert_ne!(dial_options(overridden), original);
                assert_eq!(dial_options(overridden.with_tfo_override(None)), original);
            }
        }
    }
}

#[cfg(test)]
mod transport_fingerprint_tests {
    use super::*;
    use crate::profile::{ParseOptions, parse_str};

    fn fingerprint(other: &str, leaf: &str, hop: &str, relay: &str) -> Option<Fingerprint> {
        let profile = parse_str(
            &format!(
                "[WireGuard Mock]\n\
                 private-key = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\n\
                 self-ip = 192.0.2.2\n\
                 peer = (public-key = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=, allowed-ips = 192.0.2.0/24, endpoint = 203.0.113.2:51820)\n\
                 [Proxy]\n\
                 Other = socks5, 127.0.0.1, {other}\n\
                 Hop = socks5, 127.0.0.1, {hop}, udp-relay=true\n\
                 Leaf = wireguard, section-name=Mock, underlying-proxy=Relay{leaf}\n\
                 [Proxy Group]\n\
                 Relay = select, Hop{relay}\n"
            ),
            &ParseOptions::default(),
        )
        .unwrap();
        let table = PolicyTable::from_profile(&profile).unwrap();
        transport_fingerprints(&table, outbound::DialOptions::default(), &["Leaf"])
            .pop()
            .flatten()
    }

    #[test]
    fn transport_fingerprint_follows_the_policy_line_and_its_underlying_chain() {
        let original = fingerprint("1080", "", "1090", "");
        assert!(original.is_some());
        assert_eq!(fingerprint("1081", "", "1090", ""), original);
        for edited in [
            fingerprint("1080", ", test-timeout=3", "1090", ""),
            fingerprint("1080", "", "1091", ""),
            fingerprint("1080", "", "1090", ", Other"),
        ] {
            assert_ne!(edited, original);
        }
    }
}
