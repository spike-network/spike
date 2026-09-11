use super::*;

const MAX_PROBE_PATHS: usize = 65_536;

#[derive(Debug, Clone)]
pub(crate) struct ProbeTarget {
    pub(crate) member: String,
    pub(crate) leaf: LeafPolicy,
    pub(in crate::runtime::group) route: ProbeRouteIdentity,
    pub(in crate::runtime::group) network_epoch: u64,
    pub(in crate::runtime::group) transport_revision: u64,
    pub(in crate::runtime::group) automatic_transport_revision: u64,
    /// Membership paths ending in this leaf, sharing one effective transport.
    pub(crate) paths: Vec<Vec<String>>,
    pub(crate) validation_error: Option<String>,
}

impl ProbeTarget {
    pub(in crate::runtime::group) fn invalidation_reason(
        &self,
        state: &GroupRuntimeState,
    ) -> Option<&'static str> {
        if self.network_epoch != state.network_epoch {
            Some("network changed")
        } else if self.transport_revision != state.probe_route_revision(&self.route) {
            Some("underlying selection changed")
        } else if self.automatic_transport_revision
            != state.automatic_probe_route_revision(&self.route)
        {
            Some("automatic underlying selection changed")
        } else {
            None
        }
    }
}

pub(in crate::runtime::group) fn collect_group_probe_targets(
    table: &PolicyTable,
    state: &GroupRuntimeState,
    group: &GroupDef,
    names: &[String],
) -> Result<Vec<ProbeTarget>> {
    let mut collector = TargetCollector {
        table,
        state,
        targets: Vec::new(),
        identities: HashMap::new(),
        path: vec![group.name.clone()],
        remaining: MAX_PROBE_PATHS,
    };
    collector.visit_names(
        names.iter().map(String::as_str),
        group.underlying.as_deref(),
    )?;
    Ok(collector.targets)
}

struct TargetCollector<'a> {
    table: &'a PolicyTable,
    state: &'a GroupRuntimeState,
    targets: Vec<ProbeTarget>,
    identities: HashMap<ProbeRouteIdentity, usize>,
    path: Vec<String>,
    remaining: usize,
}

impl TargetCollector<'_> {
    fn visit_names<'a>(
        &mut self,
        names: impl Iterator<Item = &'a str>,
        inherited_underlying: Option<&str>,
    ) -> Result<()> {
        // Canonical sibling deduplication makes every collected membership path
        // unique, including a default already present among the candidates.
        let mut seen = HashSet::new();
        for name in names {
            let canonical = canonical_policy_name(self.table, name).unwrap_or(name);
            if seen.insert(policy_identity_key(canonical)) {
                self.visit(name, inherited_underlying)?;
            }
        }
        Ok(())
    }

    fn visit(&mut self, name: &str, inherited_underlying: Option<&str>) -> Result<()> {
        ensure!(
            self.remaining > 0,
            "group probe expansion exceeds {MAX_PROBE_PATHS} path steps"
        );
        self.remaining -= 1;
        ensure!(
            self.path.len() < usize::from(MAX_POLICY_CHAIN_HOPS),
            "group probe path exceeds hop limit"
        );
        ensure!(
            !self
                .path
                .iter()
                .any(|ancestor| ancestor.eq_ignore_ascii_case(name)),
            "group probe path contains a cycle at `{name}`"
        );
        if let Some(group) = self.table.find_group(name) {
            self.path.push(group.name.clone());
            let underlying = inherited_underlying.or(group.underlying.as_deref());
            if matches!(
                group.kind,
                GroupKind::Select | GroupKind::Subnet | GroupKind::Other
            ) {
                if let Some(member) = current_probe_choice(group, self.state) {
                    self.visit(&member, underlying)?;
                }
            } else {
                self.visit_names(
                    group
                        .members
                        .iter()
                        .chain(group.default_member.iter())
                        .map(String::as_str),
                    underlying,
                )?;
            }
            self.path.pop();
            return Ok(());
        }
        let member = canonical_policy_name(self.table, name)
            .with_context(|| format!("unknown probe policy `{name}`"))?;
        let mut leaf = self
            .table
            .find_leaf(member)
            .cloned()
            .with_context(|| format!("probe policy `{member}` is not a leaf"))?;
        if matches!(leaf.outbound, Outbound::Direct | Outbound::Reject(_)) {
            leaf.underlying = None;
        } else if let Some(underlying) = inherited_underlying {
            leaf.underlying = Some(underlying.to_string());
        }
        let route = ProbeRouteIdentity {
            leaf: policy_identity_key(member),
            underlying_entry: leaf.underlying.as_deref().map(policy_identity_key),
        };
        let mut path = self.path.clone();
        path.push(member.to_string());
        let validation_error = self
            .table
            .validate_probe_leaf_underlying(member, leaf.underlying.as_deref(), &path)
            .err()
            .map(|error| probe_error_detail(&error));
        if validation_error.is_none()
            && let Some(index) = self.identities.get(&route)
        {
            self.targets[*index].paths.push(path);
        } else {
            if validation_error.is_none() {
                self.identities.insert(route.clone(), self.targets.len());
            }
            self.targets.push(ProbeTarget {
                member: member.to_string(),
                leaf,
                transport_revision: self.state.probe_route_revision(&route),
                automatic_transport_revision: self.state.automatic_probe_route_revision(&route),
                route,
                network_epoch: self.state.network_epoch,
                paths: vec![path],
                validation_error,
            });
        }
        Ok(())
    }
}
