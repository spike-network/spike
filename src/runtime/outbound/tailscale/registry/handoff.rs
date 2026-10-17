//! Live compiled bindings may follow only a transaction-pinned record relocation.

use super::{RecordFingerprint, RegisteredIdentity, read_record};
use crate::runtime::outbound::tailscale::publication::registration::RegistrationGuard;
use crate::runtime::private_fs::{Inspect as _, InspectAt as _};
use anyhow::{Result, anyhow, ensure};
use std::sync::{Arc, Mutex, Weak};

static COMPILED: Mutex<Vec<Weak<RegisteredIdentity>>> = Mutex::new(Vec::new());

pub(super) struct Relocation {
    owner: Weak<()>,
    replacement: RecordFingerprint,
    alternatives: [String; 2],
    committed: std::sync::atomic::AtomicBool,
}

pub(super) enum RelocationBinding {
    Prepared(Weak<Relocation>),
    Committed(Arc<Relocation>),
}

impl RelocationBinding {
    fn upgrade(&self) -> Option<Arc<Relocation>> {
        match self {
            Self::Prepared(binding) => binding.upgrade(),
            Self::Committed(binding) => Some(Arc::clone(binding)),
        }
    }
}

pub(in crate::runtime) struct PreviousSelectionHandoff {
    relocation: Arc<Relocation>,
    bindings: Vec<Arc<RegisteredIdentity>>,
}

pub(super) fn track(identity: &Arc<RegisteredIdentity>) -> Result<()> {
    if identity.is_candidate_only() {
        return Ok(());
    }
    let mut compiled = COMPILED.lock().unwrap_or_else(|error| error.into_inner());
    compiled.retain(|binding| binding.strong_count() > 0);
    // Publication admission and the catalogue snapshot cannot miss a binding
    // resolved before pending appeared but attached after handoff preparation.
    ensure!(
        identity.anchors[2]
            .dir
            .stat_at(format!(
                ".{}.pending",
                identity.selected_record_name().trim_end_matches(".json")
            ))
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
            && super::exchange_settled(
                &identity.anchors[2],
                identity.public_record_name.trim_end_matches(".json")
            ),
        "Identity publication began before compilation completed"
    );
    identity.state_directory(&identity.anchors[0].path)?;
    let binding = Arc::downgrade(identity);
    if !compiled.iter().any(|existing| existing.ptr_eq(&binding)) {
        compiled.push(binding);
    }
    Ok(())
}

/// Public record and identity directory names held by live compiled bindings.
pub(super) fn live_selections() -> Vec<(String, String)> {
    let mut compiled = COMPILED.lock().unwrap_or_else(|error| error.into_inner());
    compiled.retain(|binding| binding.strong_count() > 0);
    compiled
        .iter()
        .filter_map(Weak::upgrade)
        .map(|identity| {
            let directory = identity.anchors[4]
                .path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or_default()
                .to_owned();
            (identity.public_record_name.clone(), directory)
        })
        .collect()
}

pub(super) fn admit_committed(
    identity: &Arc<RegisteredIdentity>,
    permit: &super::super::publication::CommittedIdentityPermit,
) -> Result<()> {
    let mut compiled = COMPILED.lock().unwrap_or_else(|error| error.into_inner());
    permit.verify_journal()?;
    let guard = permit.registration();
    let root = identity.anchors[0].dir.stat()?;
    let directory = identity.anchors[4].dir.stat()?;
    ensure!(
        identity.candidate_only
            && identity.record_name == format!(".{}.pending", guard.scope)
            && identity.public_record_name == format!("{}.json", guard.scope)
            && [root.dev(), root.ino()] == guard.storage_inode
            && [directory.dev(), directory.ino()] == guard.directory_inode
            && [identity.record.inode.0, identity.record.inode.1] == guard.candidate.inode
            && hex::encode(identity.record.digest) == guard.candidate.sha256,
        "Committed candidate identity binding changed"
    );
    if identity.is_candidate_only() {
        identity.verify_exchanged_prepared(&identity.anchors[0].path, guard)?;
    } else {
        identity.checked_state_directory_at(
            &identity.anchors[0].path,
            true,
            Some(&identity.public_record_name),
        )?;
    }
    permit.verify_journal()?;
    compiled.retain(|binding| binding.strong_count() > 0);
    let binding = Arc::downgrade(identity);
    if !compiled.iter().any(|existing| existing.ptr_eq(&binding)) {
        compiled.push(binding);
    }
    // The pending marker still prevents writers until registration finalization.
    identity
        .candidate_admitted
        .store(true, std::sync::atomic::Ordering::Release);
    Ok(())
}

impl PreviousSelectionHandoff {
    pub(in crate::runtime::outbound::tailscale) fn verify_owner(
        &self,
        owner: &Arc<()>,
    ) -> Result<()> {
        ensure!(
            self.relocation.owner.ptr_eq(&Arc::downgrade(owner)),
            "Identity handoff belongs to another registration"
        );
        self.verify()
    }
    pub(in crate::runtime::outbound::tailscale) fn prepare(
        owner: &Arc<()>,
        guard: &RegistrationGuard,
    ) -> Result<Self> {
        let replacement = RecordFingerprint {
            inode: (guard.candidate.inode[0], guard.candidate.inode[1]),
            digest: hex::decode(&guard.candidate.sha256)?
                .try_into()
                .map_err(|_| anyhow!("Invalid replacement digest"))?,
        };
        let relocation = Arc::new(Relocation {
            owner: Arc::downgrade(owner),
            replacement,
            alternatives: [
                format!(".{}.pending", guard.scope),
                format!(".{}.{}.retired", guard.scope, guard.transaction),
            ],
            committed: std::sync::atomic::AtomicBool::new(false),
        });
        let observed = {
            let mut compiled = COMPILED.lock().unwrap_or_else(|error| error.into_inner());
            compiled.retain(|binding| binding.strong_count() > 0);
            compiled
                .iter()
                .filter_map(Weak::upgrade)
                .collect::<Vec<_>>()
        };
        let mut bindings = Vec::new();
        if let Some(previous) = &guard.previous {
            let fingerprint = RecordFingerprint {
                inode: (previous.inode[0], previous.inode[1]),
                digest: hex::decode(&previous.sha256)?
                    .try_into()
                    .map_err(|_| anyhow!("Invalid previous digest"))?,
            };
            for binding in observed {
                let root = binding.anchors[0].dir.stat()?;
                if [root.dev(), root.ino()] == guard.storage_inode
                    && binding.selected_record_name() == format!("{}.json", guard.scope)
                    && binding.record == fingerprint
                {
                    binding.state_directory(&binding.anchors[0].path)?;
                    let mut attached = binding
                        .selection_handoff
                        .lock()
                        .unwrap_or_else(|error| error.into_inner());
                    ensure!(
                        attached
                            .as_ref()
                            .and_then(RelocationBinding::upgrade)
                            .is_none(),
                        "Compiled identity already has a live handoff"
                    );
                    *attached = Some(RelocationBinding::Prepared(Arc::downgrade(&relocation)));
                    drop(attached);
                    bindings.push(binding);
                }
            }
        }
        let result = Self {
            relocation,
            bindings,
        };
        result.verify()?;
        Ok(result)
    }

    pub(in crate::runtime) fn verify(&self) -> Result<()> {
        let _owner = if self
            .relocation
            .committed
            .load(std::sync::atomic::Ordering::Acquire)
        {
            None
        } else {
            Some(
                self.relocation
                    .owner
                    .upgrade()
                    .ok_or_else(|| anyhow!("Identity handoff owner retired"))?,
            )
        };
        for binding in &self.bindings {
            let attached = binding
                .selection_handoff
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .as_ref()
                .and_then(RelocationBinding::upgrade);
            ensure!(
                attached
                    .as_ref()
                    .is_some_and(|attached| Arc::ptr_eq(attached, &self.relocation)),
                "Identity handoff binding changed"
            );
            binding.state_directory(&binding.anchors[0].path)?;
        }
        Ok(())
    }

    pub(in crate::runtime::outbound::tailscale) fn retain_committed(
        &self,
        owner: &Arc<()>,
    ) -> Result<()> {
        self.verify_owner(owner)?;
        for binding in &self.bindings {
            ensure!(
                read_record(&binding.anchors[2].dir, &self.relocation.alternatives[1])?
                    .is_some_and(|(_, fingerprint)| fingerprint == binding.record),
                "Committed identity relocation changed"
            );
        }
        // Old identities own only the relocation, never the bindings vector.
        // Connections can outlive both the transaction and its new snapshot.
        for binding in &self.bindings {
            *binding
                .selection_handoff
                .lock()
                .unwrap_or_else(|error| error.into_inner()) =
                Some(RelocationBinding::Committed(Arc::clone(&self.relocation)));
        }
        self.relocation
            .committed
            .store(true, std::sync::atomic::Ordering::Release);
        Ok(())
    }

    #[cfg(test)]
    pub(in crate::runtime::outbound::tailscale) fn binding_count(&self) -> usize {
        self.bindings.len()
    }
}

impl RegisteredIdentity {
    pub(super) fn verify_record_selection(&self) -> Result<()> {
        let current = read_record(&self.anchors[2].dir, self.selected_record_name())?
            .map(|(_, fingerprint)| fingerprint);
        if current.as_ref() == Some(&self.record) {
            return Ok(());
        }
        let relocation = self
            .selection_handoff
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .as_ref()
            .and_then(RelocationBinding::upgrade)
            .ok_or_else(|| anyhow!("Identity registry changed after compilation"))?;
        if relocation
            .committed
            .load(std::sync::atomic::Ordering::Acquire)
        {
            ensure!(
                !self.is_candidate_only()
                    && read_record(&self.anchors[2].dir, &relocation.alternatives[1])?
                        .is_some_and(|(_, fingerprint)| fingerprint == self.record),
                "Committed identity relocation changed"
            );
            return Ok(());
        }
        let _owner = relocation
            .owner
            .upgrade()
            .ok_or_else(|| anyhow!("Identity handoff owner retired"))?;
        ensure!(
            !self.is_candidate_only() && current.as_ref() == Some(&relocation.replacement),
            "Identity handoff replacement changed"
        );
        for name in &relocation.alternatives {
            if read_record(&self.anchors[2].dir, name)?
                .is_some_and(|(_, fingerprint)| fingerprint == self.record)
            {
                return Ok(());
            }
        }
        Err(anyhow!("Identity handoff previous record changed"))
    }
}
