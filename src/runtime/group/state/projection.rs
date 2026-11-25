use super::*;

const MAX_DEPENDENCIES: usize = 65_536;
const MAX_CACHED_PROJECTIONS: usize = 4096;

/// Immutable, conservative reachability used only to prove cache-key equivalence.
/// Running out of preparation space disables caching, never truncates a result.
pub(super) struct ProjectionPlan {
    ids: HashMap<String, usize>,
    shared: HashSet<usize>,
    dependencies: HashMap<usize, HashSet<usize>>,
}

impl ProjectionPlan {
    pub(super) fn new(table: &PolicyTable) -> Self {
        Self::with_budget(table, MAX_DEPENDENCIES)
    }

    pub(super) fn with_budget(table: &PolicyTable, budget: usize) -> Self {
        let mut names = table
            .leaves
            .keys()
            .chain(table.groups.keys())
            .collect::<Vec<_>>();
        names.sort_unstable();
        let ids = names
            .iter()
            .enumerate()
            .map(|(id, name)| (policy_identity_key(name), id))
            .collect::<HashMap<_, _>>();
        let mut edges = vec![Vec::new(); names.len()];
        let mut incoming = vec![0usize; names.len()];
        for (id, name) in names.iter().enumerate() {
            if let Some(group) = table.find_group(name) {
                for member in group.members.iter().chain(group.default_member.iter()) {
                    if let Some(&child) = ids.get(&policy_identity_key(member)) {
                        edges[id].push(child);
                        incoming[child] += 1;
                    }
                }
            } else if let Some(child) = table
                .find_leaf(name)
                .and_then(|leaf| leaf.underlying.as_deref())
                .and_then(|name| ids.get(&policy_identity_key(name)))
            {
                edges[id].push(*child);
            }
        }
        let shared = incoming
            .iter()
            .enumerate()
            .filter(|(id, count)| **count > 1 && table.find_group(names[*id]).is_some())
            .map(|(id, _)| id)
            .collect::<HashSet<_>>();
        if shared.is_empty() || budget == 0 {
            return Self {
                ids: HashMap::new(),
                shared: HashSet::new(),
                dependencies: HashMap::new(),
            };
        }
        let mut roots = shared.iter().copied().collect::<Vec<_>>();
        roots.sort_unstable();
        let mut dependencies = HashMap::new();
        let mut remaining_entries = budget;
        let mut remaining_steps = budget.saturating_mul(4);
        for root in roots {
            let mut reached = HashSet::new();
            let mut pending = vec![root];
            let mut complete = true;
            while let Some(id) = pending.pop() {
                if remaining_steps == 0 {
                    complete = false;
                    break;
                }
                remaining_steps -= 1;
                if reached.insert(id) {
                    if reached.len() > remaining_entries {
                        complete = false;
                        break;
                    }
                    if edges[id].len() > remaining_steps.saturating_sub(pending.len()) {
                        complete = false;
                        break;
                    }
                    pending.extend(edges[id].iter().copied());
                }
            }
            if complete {
                remaining_entries -= reached.len();
                dependencies.insert(root, reached);
            }
        }
        Self {
            ids,
            shared,
            dependencies,
        }
    }
}

#[derive(Hash, PartialEq, Eq)]
pub(super) struct ProjectionKey {
    group: usize,
    depth: usize,
    ancestors: Vec<usize>,
}

/// Constructed per immutable state read, never retained across state mutations.
pub(super) struct ProbeProjection<'a> {
    plan: &'a ProjectionPlan,
    pub(super) state: &'a GroupRuntimeState,
    cached: HashMap<ProjectionKey, Option<MemberHealth>>,
    #[cfg(test)]
    pub(super) computed_groups: usize,
}

impl<'a> ProbeProjection<'a> {
    pub(super) fn new(plan: &'a ProjectionPlan, state: &'a GroupRuntimeState) -> Self {
        Self {
            plan,
            state,
            cached: HashMap::new(),
            #[cfg(test)]
            computed_groups: 0,
        }
    }

    pub(super) fn key(&self, group: &str, visiting: &[String]) -> Option<ProjectionKey> {
        let id = *self.plan.ids.get(&policy_identity_key(group))?;
        if !self.plan.shared.contains(&id) {
            return None;
        }
        let dependencies = self.plan.dependencies.get(&id)?;
        // Only ancestors reachable through membership or a member's underlying
        // can affect cycle validation below this group. Keep those, in order.
        let ancestors = visiting
            .iter()
            .filter_map(|name| {
                let id = *self.plan.ids.get(&policy_identity_key(name))?;
                dependencies.contains(&id).then_some(id)
            })
            .collect();
        Some(ProjectionKey {
            group: id,
            depth: visiting.len(),
            ancestors,
        })
    }

    pub(super) fn lookup_or_miss(
        &mut self,
        key: Option<&ProjectionKey>,
    ) -> Option<Option<MemberHealth>> {
        if let Some(hit) = key.and_then(|key| self.cached.get(key)).cloned() {
            return Some(hit);
        }
        #[cfg(test)]
        {
            self.computed_groups += 1;
        }
        None
    }

    #[cfg(test)]
    pub(super) fn get(&self, key: &ProjectionKey) -> Option<Option<MemberHealth>> {
        self.cached.get(key).cloned()
    }

    pub(super) fn insert(&mut self, key: ProjectionKey, value: Option<MemberHealth>) {
        if self.cached.len() < MAX_CACHED_PROJECTIONS {
            self.cached.insert(key, value);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn projection_cache_storage_is_bounded_without_replacing_existing_results() {
        let plan = ProjectionPlan {
            ids: HashMap::new(),
            shared: HashSet::new(),
            dependencies: HashMap::new(),
        };
        let state = GroupRuntimeState::default();
        let mut cache = ProbeProjection::new(&plan, &state);
        let key = |group| ProjectionKey {
            group,
            depth: 1,
            ancestors: Vec::new(),
        };
        for group in 0..MAX_CACHED_PROJECTIONS + 1 {
            cache.insert(key(group), None);
        }
        assert_eq!(cache.cached.len(), MAX_CACHED_PROJECTIONS);
        assert!(cache.get(&key(0)).is_some());
        assert!(cache.get(&key(MAX_CACHED_PROJECTIONS)).is_none());
    }
}
