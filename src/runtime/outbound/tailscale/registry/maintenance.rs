//! Owner-confirmed retirement of unused identities and profile rename aliases.
//!
//! Every operation holds the publication writer lock and refuses while a
//! publication journal or preparation exists. Live compiled bindings and
//! daemon writer locks always keep their identity.

use super::{Anchor, ExclusiveLock, Record, handoff, lock_writer, valid_hex};
use crate::runtime::outbound::tailscale::{TailscaleConfig, hex_prefix, identity::IdentityScope};
use crate::runtime::private_fs::{Inspect as _, PrivateOpen as _};
use anyhow::{Result, anyhow, ensure};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::io::{self, Write};
use std::path::Path;

/// Registry scope name of `owner`, which need not exist yet.
pub fn scope_name(owner: &Path, config: &TailscaleConfig) -> Result<String> {
    let owner = match owner.canonicalize() {
        Ok(owner) => owner,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let name = owner
                .file_name()
                .ok_or_else(|| anyhow!("Identity configuration is unavailable"))?;
            owner
                .parent()
                .ok_or_else(|| anyhow!("Identity configuration is unavailable"))?
                .canonicalize()
                .map_err(|_| anyhow!("Identity configuration is unavailable"))?
                .join(name)
        }
        Err(_) => return Err(anyhow!("Identity configuration is unavailable")),
    };
    Ok(hex_prefix(
        &IdentityScope::canonical(&owner, &config.section_name, &config.control_url)?.0,
        64,
    ))
}

/// Whether any registry record or registered identity exists.
pub fn populated(state_root: &Path) -> Result<bool> {
    let Some((_, tail, registry)) = open(state_root)? else {
        return Ok(false);
    };
    for entry in registry.entries()? {
        if entry?.file_name() != "spike-publication.lock" {
            return Ok(true);
        }
    }
    Ok(match tail.child("registered-v1")? {
        Some(identities) => identities.entries()?.next().is_some(),
        None => false,
    })
}

#[derive(Debug, PartialEq, Eq)]
pub struct Unused {
    pub identities: usize,
    pub records: usize,
    pub plan: String,
}

struct Plan {
    records: Vec<String>,
    leftovers: Vec<String>,
    identities: Vec<(String, Option<ExclusiveLock>)>,
}

impl Plan {
    fn empty() -> Self {
        Self {
            records: Vec::new(),
            leftovers: Vec::new(),
            identities: Vec::new(),
        }
    }

    fn summary(&self) -> Unused {
        let mut digest = Sha256::new();
        for (kind, name) in self
            .records
            .iter()
            .map(|name| ("record", name))
            .chain(self.leftovers.iter().map(|name| ("leftover", name)))
            .chain(self.identities.iter().map(|(name, _)| ("identity", name)))
        {
            digest.update(kind.as_bytes());
            digest.update([0]);
            digest.update(name.as_bytes());
            digest.update([0]);
        }
        Unused {
            identities: self.identities.len(),
            records: self.records.len(),
            plan: hex::encode(digest.finalize()),
        }
    }
}

/// Counts identities and records no scope in `referenced` can select.
pub fn inspect_unused(state_root: &Path, referenced: &BTreeSet<String>) -> Result<Unused> {
    let Some(maintenance) = Maintenance::lock(state_root)? else {
        return Ok(Plan::empty().summary());
    };
    Ok(maintenance.plan(referenced)?.summary())
}

/// Removes exactly the unused set `plan` was inspected for.
pub fn reclaim_unused(
    state_root: &Path,
    referenced: &BTreeSet<String>,
    plan: &str,
) -> Result<Unused> {
    let Some(maintenance) = Maintenance::lock(state_root)? else {
        ensure!(
            Plan::empty().summary().plan == plan,
            "Unused Tailscale logins changed; review them again"
        );
        return Ok(Plan::empty().summary());
    };
    let selected = maintenance.plan(referenced)?;
    let summary = selected.summary();
    ensure!(
        summary.plan == plan,
        "Unused Tailscale logins changed; review them again"
    );
    maintenance.reclaim(&selected)?;
    Ok(summary)
}

/// Selects each `(from, to)` source identity under its destination scope too.
pub fn link(state_root: &Path, pairs: &[(String, String)]) -> Result<usize> {
    let Some(maintenance) = Maintenance::lock(state_root)? else {
        return Ok(0);
    };
    let live = handoff::live_selections();
    let mut linked = 0;
    for (from, to) in pairs {
        ensure!(
            valid_hex(from, 64) && valid_hex(to, 64),
            "Identity scope is invalid"
        );
        let Some((source, _)) = maintenance.record(&format!("{from}.json"))? else {
            continue;
        };
        let target = format!("{to}.json");
        if let Some((current, _)) = maintenance.record(&target)? {
            if current.identity == source.identity {
                continue;
            }
            ensure!(
                !live
                    .iter()
                    .any(|(_, identity)| *identity == current.identity),
                "Destination Tailscale login is in use"
            );
        }
        maintenance.write(
            &target,
            &Record {
                version: 1,
                scope: to.clone(),
                identity: source.identity,
            },
        )?;
        linked += 1;
    }
    Ok(linked)
}

/// Removes each `(keep, drop)` alias whose identity `keep` still selects.
pub fn unlink(state_root: &Path, pairs: &[(String, String)]) -> Result<usize> {
    let Some(maintenance) = Maintenance::lock(state_root)? else {
        return Ok(0);
    };
    maintenance.unlink_pairs(pairs)
}

fn open(state_root: &Path) -> Result<Option<(Anchor, Anchor, Anchor)>> {
    let root = match std::fs::OpenOptions::new()
        .read(true)
        .directory()
        .open(state_root)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(anyhow!("Identity storage unavailable or unsafe")),
    };
    let root_path = state_root
        .canonicalize()
        .map_err(|_| anyhow!("Identity storage unavailable"))?;
    let root = Anchor::from_file(root_path, cap_std::fs::File::from_std(root))?;
    root.verify()?;
    let Some(tail) = root.child("tailscale")? else {
        return Ok(None);
    };
    let Some(registry) = tail.child("registry-v1")? else {
        return Ok(None);
    };
    tail.verify()?;
    registry.verify()?;
    Ok(Some((root, tail, registry)))
}

struct Maintenance {
    _root: Anchor,
    registry: Anchor,
    identities: Option<Anchor>,
    _lock: ExclusiveLock,
}

enum Entry {
    Lock,
    Record,
    Leftover,
}

fn classify(name: &str) -> Result<Entry> {
    if name == "spike-publication.lock" {
        return Ok(Entry::Lock);
    }
    if name
        .strip_suffix(".json")
        .is_some_and(|scope| valid_hex(scope, 64))
    {
        return Ok(Entry::Record);
    }
    if let Some(rest) = name
        .strip_prefix('.')
        .and_then(|rest| rest.strip_suffix(".retired"))
        && let Some((scope, transaction)) = rest.split_once('.')
        && valid_hex(scope, 64)
        && valid_hex(transaction, 32)
    {
        return Ok(Entry::Record);
    }
    if name
        .strip_prefix('.')
        .and_then(|rest| rest.strip_suffix(".alias"))
        .is_some_and(|id| valid_hex(id, 32))
    {
        return Ok(Entry::Leftover);
    }
    Err(anyhow!(
        "Identity registry has an unfinished publication; recover it first"
    ))
}

impl Maintenance {
    fn lock(state_root: &Path) -> Result<Option<Self>> {
        let Some((root, tail, registry)) = open(state_root)? else {
            return Ok(None);
        };
        let lock = lock_writer(&registry)?;
        if let Some(journal) = tail.child("transactions-v1")? {
            ensure!(
                journal.entries()?.next().is_none(),
                "Tailscale login publication needs recovery first"
            );
        }
        for entry in registry.entries()? {
            let name = entry?
                .file_name()
                .into_string()
                .map_err(|_| anyhow!("Unexpected identity registry entry"))?;
            classify(&name)?;
        }
        let identities = tail.child("registered-v1")?;
        Ok(Some(Self {
            _root: root,
            registry,
            identities,
            _lock: lock,
        }))
    }

    fn record(&self, name: &str) -> Result<Option<(Record, super::RecordFingerprint)>> {
        self.registry.read_record(name)
    }

    fn reclaim(&self, selected: &Plan) -> Result<()> {
        for name in selected.records.iter().chain(&selected.leftovers) {
            self.registry.verify()?;
            self.registry.remove_file(name)?;
        }
        self.registry.sync()?;
        if let Some(identities) = &self.identities {
            for (name, _writer) in &selected.identities {
                identities.verify()?;
                identities.remove_dir_all(name)?;
            }
            identities.sync()?;
        }
        Ok(())
    }

    fn unlink_pairs(&self, pairs: &[(String, String)]) -> Result<usize> {
        let live = handoff::live_selections();
        let mut removed = 0;
        for (keep, drop) in pairs {
            ensure!(
                valid_hex(keep, 64) && valid_hex(drop, 64),
                "Identity scope is invalid"
            );
            let name = format!("{drop}.json");
            let (Some((kept, _)), Some((dropped, _))) =
                (self.record(&format!("{keep}.json"))?, self.record(&name)?)
            else {
                continue;
            };
            // A runtime still compiled for the old owner keeps its record until
            // unused logins are reclaimed.
            if kept.identity != dropped.identity || live.iter().any(|(record, _)| *record == name) {
                continue;
            }
            self.registry.verify()?;
            self.registry.remove_file(&name)?;
            removed += 1;
        }
        self.registry.sync()?;
        Ok(removed)
    }

    fn write(&self, name: &str, record: &Record) -> Result<()> {
        let temporary = format!(".{:032x}.alias", rand::random::<u128>());
        self.registry.verify()?;
        let mut file = self
            .registry
            .open_with(
                &temporary,
                cap_std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .owner_only()
                    .no_follow(),
            )
            .map_err(|_| anyhow!("Identity registry unavailable"))?;
        file.write_all(&serde_json::to_vec(record)?)?;
        file.sync_all()?;
        self.registry.verify()?;
        self.registry.rename_entry(&temporary, name)?;
        self.registry.sync()?;
        ensure!(
            self.record(name)?
                .is_some_and(|(written, _)| written.identity == record.identity),
            "Identity registry changed"
        );
        Ok(())
    }

    fn plan(&self, referenced: &BTreeSet<String>) -> Result<Plan> {
        let live: BTreeSet<String> = handoff::live_selections()
            .into_iter()
            .map(|(_, identity)| identity)
            .collect();
        let mut plan = Plan::empty();
        let mut kept = BTreeSet::new();
        for entry in self.registry.entries()? {
            let name = entry?
                .file_name()
                .into_string()
                .map_err(|_| anyhow!("Unexpected identity registry entry"))?;
            match classify(&name)? {
                Entry::Lock => {}
                Entry::Leftover => plan.leftovers.push(name),
                Entry::Record => {
                    let (record, _) = self
                        .record(&name)?
                        .ok_or_else(|| anyhow!("Identity registry changed"))?;
                    ensure!(
                        name.trim_start_matches('.').starts_with(&record.scope),
                        "Identity registry scope mismatch"
                    );
                    let selectable = name.ends_with(".json") && referenced.contains(&record.scope);
                    if selectable || live.contains(&record.identity) {
                        kept.insert(record.identity);
                    } else {
                        plan.records.push(name);
                    }
                }
            }
        }
        if let Some(identities) = &self.identities {
            identities.verify()?;
            for entry in identities.entries()? {
                let Ok(name) = entry?.file_name().into_string() else {
                    continue;
                };
                if !valid_hex(&name, 32) || kept.contains(&name) || live.contains(&name) {
                    continue;
                }
                let Some(identity) = identities.child(&name)? else {
                    continue;
                };
                ensure!(
                    identity.is_entry_missing("spike-pending-publication"),
                    "Tailscale login publication needs recovery first"
                );
                match writer(&identity)? {
                    Writer::Held => continue,
                    Writer::Free(lock) => plan.identities.push((name, lock)),
                }
            }
        }
        plan.records.sort();
        plan.leftovers.sort();
        plan.identities.sort_by(|left, right| left.0.cmp(&right.0));
        Ok(plan)
    }
}

enum Writer {
    Held,
    Free(Option<ExclusiveLock>),
}

/// Holds an identity's daemon writer lock so no daemon can start on it.
fn writer(identity: &Anchor) -> Result<Writer> {
    let file = match identity.open_with(
        "spike-writer.lock",
        cap_std::fs::OpenOptions::new().read(true).no_follow(),
    ) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Writer::Free(None)),
        Err(_) => return Err(anyhow!("Identity writer lock unavailable")),
    };
    ensure!(file.stat()?.is_file(), "Identity writer lock is unsafe");
    let Some(file) = ExclusiveLock::try_take(file) else {
        return Ok(Writer::Held);
    };
    let held = file.stat()?;
    let named = identity.stat_at("spike-writer.lock")?;
    ensure!(
        named.dev() == held.dev() && named.ino() == held.ino(),
        "Identity writer lock changed"
    );
    Ok(Writer::Free(Some(file)))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::runtime::editor_storage::tests::Fixture;
    use crate::runtime::outbound::tailscale::config_from_profile;
    use crate::runtime::outbound::tailscale::registry::resolve;
    use crate::runtime::outbound::tailscale::registry::tests::install_fixture;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::Arc;

    fn config() -> Arc<TailscaleConfig> {
        let profile = crate::profile::parse_str(
            "[Tailscale mock-tailnet]\ninteractive-login=true\ncontrol-url=https://control.example.test\n",
            &crate::profile::ParseOptions::default(),
        )
        .unwrap();
        config_from_profile(&profile, "mock-tailnet").unwrap()
    }

    fn owner(fixture: &Fixture, name: &str) -> PathBuf {
        let path = fixture.parent.join(name);
        std::fs::write(&path, "mock-profile").unwrap();
        path
    }

    fn registry(fixture: &Fixture) -> PathBuf {
        fixture.active.state_dir.join("tailscale/registry-v1")
    }

    fn identities(fixture: &Fixture) -> PathBuf {
        fixture.active.state_dir.join("tailscale/registered-v1")
    }

    #[test]
    fn reclaims_only_logins_no_profile_or_live_binding_selects() {
        let fixture = Fixture::new();
        let config = config();
        let kept = owner(&fixture, "Kept.conf");
        let removed = owner(&fixture, "Removed.conf");
        let live = owner(&fixture, "Live.conf");
        let state = &fixture.active.state_dir;
        let (kept_record, kept_identity) =
            install_fixture(&kept, &config, state, "a0000000000000000000000000000001");
        install_fixture(&removed, &config, state, "a0000000000000000000000000000002");
        install_fixture(&live, &config, state, "a0000000000000000000000000000003");
        // A login replaced by a later publication keeps its retired record.
        let scope = scope_name(&kept, &config).unwrap();
        let (retired, _) =
            install_fixture(&kept, &config, state, "a0000000000000000000000000000004");
        std::fs::rename(
            &retired,
            registry(&fixture).join(format!(".{scope}.{}.retired", "b".repeat(32))),
        )
        .unwrap();
        install_fixture(&kept, &config, state, "a0000000000000000000000000000001");
        let leftover = registry(&fixture).join(format!(".{}.alias", "c".repeat(32)));
        std::fs::write(&leftover, b"{").unwrap();
        let running = identities(&fixture).join("a0000000000000000000000000000005");
        std::fs::create_dir(&running).unwrap();
        std::fs::set_permissions(&running, std::fs::Permissions::from_mode(0o700)).unwrap();
        let daemon = std::fs::File::create(running.join("spike-writer.lock")).unwrap();
        assert_eq!(
            unsafe { libc::flock(daemon.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        let binding = Arc::new(
            resolve(&live, &config.section_name, &config.control_url, state)
                .unwrap()
                .unwrap(),
        );
        binding.track().unwrap();

        let referenced = BTreeSet::from([scope.clone()]);
        let unused = inspect_unused(state, &referenced).unwrap();
        assert_eq!((unused.identities, unused.records), (2, 2));
        assert!(reclaim_unused(state, &referenced, &"0".repeat(64)).is_err());
        assert!(
            identities(&fixture)
                .join("a0000000000000000000000000000002")
                .exists()
        );
        assert_eq!(
            reclaim_unused(state, &referenced, &unused.plan).unwrap(),
            unused
        );
        for id in [
            "a0000000000000000000000000000002",
            "a0000000000000000000000000000004",
        ] {
            assert!(!identities(&fixture).join(id).exists(), "{id} kept");
        }
        assert!(kept_record.exists() && kept_identity.exists() && running.exists());
        assert!(!leftover.exists());
        assert!(binding.state_directory(state).is_ok());
        assert!(
            resolve(&kept, &config.section_name, &config.control_url, state)
                .unwrap()
                .is_some()
        );
        assert!(
            resolve(&removed, &config.section_name, &config.control_url, state)
                .unwrap()
                .is_none()
        );
        let remaining = inspect_unused(state, &referenced).unwrap();
        assert_eq!((remaining.identities, remaining.records), (0, 0));
        drop(binding);
        // The daemon is a process of its own, so no fork here may keep its lock.
        assert_eq!(unsafe { libc::flock(daemon.as_raw_fd(), libc::LOCK_UN) }, 0);
        drop(daemon);
        let released = inspect_unused(state, &referenced).unwrap();
        assert_eq!((released.identities, released.records), (2, 1));
    }

    #[test]
    fn maintenance_refuses_unfinished_publication() {
        for kind in ["journal", "pending", "marker"] {
            let fixture = Fixture::new();
            let config = config();
            let owner = owner(&fixture, "Owner.conf");
            let state = &fixture.active.state_dir;
            let (_, identity) =
                install_fixture(&owner, &config, state, "a0000000000000000000000000000011");
            let scope = scope_name(&owner, &config).unwrap();
            match kind {
                "journal" => {
                    let journal = state.join("tailscale/transactions-v1");
                    std::fs::create_dir(&journal).unwrap();
                    std::fs::set_permissions(&journal, std::fs::Permissions::from_mode(0o700))
                        .unwrap();
                    std::fs::write(journal.join(format!("{}.json", "d".repeat(32))), b"").unwrap();
                }
                "pending" => {
                    std::fs::write(registry(&fixture).join(format!(".{scope}.pending")), b"{}")
                        .unwrap()
                }
                _ => std::fs::write(identity.join("spike-pending-publication"), b"pending-v1\n")
                    .unwrap(),
            }
            let referenced = BTreeSet::new();
            assert!(inspect_unused(state, &referenced).is_err(), "{kind}");
            assert!(identity.exists());
            if kind != "marker" {
                let other = fixture.parent.join("Other.conf");
                let pair = [(scope.clone(), scope_name(&other, &config).unwrap())];
                assert!(link(state, &pair).is_err(), "{kind}");
            }
        }
    }

    #[test]
    fn renamed_owner_keeps_its_login_and_retires_the_previous_alias() {
        let fixture = Fixture::new();
        let config = config();
        let state = &fixture.active.state_dir;
        let old = owner(&fixture, "Old.conf");
        let (old_record, identity) =
            install_fixture(&old, &config, state, "a0000000000000000000000000000021");
        let from = scope_name(&old, &config).unwrap();
        let new = fixture.parent.join("new.conf");
        let to = scope_name(&new, &config).unwrap();
        std::fs::rename(&old, &new).unwrap();
        assert_eq!(scope_name(&new, &config).unwrap(), to);
        assert_eq!(scope_name(&old, &config).unwrap(), from);
        assert!(
            resolve(&new, &config.section_name, &config.control_url, state)
                .unwrap()
                .is_none()
        );

        assert_eq!(link(state, &[(from.clone(), to.clone())]).unwrap(), 1);
        assert_eq!(link(state, &[(from.clone(), to.clone())]).unwrap(), 0);
        let renamed = resolve(&new, &config.section_name, &config.control_url, state)
            .unwrap()
            .unwrap();
        assert_eq!(renamed.state_directory(state).unwrap(), identity);
        let alias = registry(&fixture).join(format!("{to}.json"));
        let mode = std::fs::metadata(&alias).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);

        // The previous runtime still selects the old record.
        std::fs::rename(&new, &old).unwrap();
        let previous = Arc::new(
            resolve(&old, &config.section_name, &config.control_url, state)
                .unwrap()
                .unwrap(),
        );
        previous.track().unwrap();
        std::fs::rename(&old, &new).unwrap();
        assert_eq!(unlink(state, &[(to.clone(), from.clone())]).unwrap(), 0);
        assert!(old_record.exists());
        drop(previous);
        assert_eq!(unlink(state, &[(to.clone(), from.clone())]).unwrap(), 1);
        assert!(!old_record.exists());
        assert!(renamed.state_directory(state).is_ok());
        let unused = inspect_unused(state, &BTreeSet::from([to.clone()])).unwrap();
        assert_eq!((unused.identities, unused.records), (0, 0));
    }

    #[test]
    fn rename_rollback_retires_only_the_alias_it_linked() {
        let fixture = Fixture::new();
        let config = config();
        let state = &fixture.active.state_dir;
        let old = owner(&fixture, "Old.conf");
        let (old_record, _) =
            install_fixture(&old, &config, state, "a0000000000000000000000000000031");
        let new = fixture.parent.join("New.conf");
        let from = scope_name(&old, &config).unwrap();
        let to = scope_name(&new, &config).unwrap();
        let foreign = owner(&fixture, "Foreign.conf");
        install_fixture(&foreign, &config, state, "a0000000000000000000000000000032");
        let unrelated = scope_name(&foreign, &config).unwrap();
        assert_eq!(link(state, &[(from.clone(), to.clone())]).unwrap(), 1);
        assert_eq!(
            unlink(state, &[(from.clone(), unrelated.clone())]).unwrap(),
            0
        );
        assert_eq!(unlink(state, &[(from.clone(), to.clone())]).unwrap(), 1);
        assert!(old_record.exists());
        assert!(!registry(&fixture).join(format!("{to}.json")).exists());
        assert!(
            registry(&fixture)
                .join(format!("{unrelated}.json"))
                .exists()
        );
        assert!(
            resolve(&old, &config.section_name, &config.control_url, state)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn maintenance_without_registry_creates_nothing() {
        let fixture = Fixture::new();
        let state = &fixture.active.state_dir;
        assert!(!populated(state).unwrap());
        let unused = inspect_unused(state, &BTreeSet::new()).unwrap();
        assert_eq!((unused.identities, unused.records), (0, 0));
        assert_eq!(
            reclaim_unused(state, &BTreeSet::new(), &unused.plan).unwrap(),
            unused
        );
        assert_eq!(link(state, &[("e".repeat(64), "f".repeat(64))]).unwrap(), 0);
        assert!(!state.join("tailscale").exists());
    }
}
