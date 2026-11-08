//! Identity side of the publication journal: provisional registrations and the
//! permits a committed journal hands to the registry. The profile files the
//! journal publishes are handled by `runtime::editor::tailscale_publication`.

use super::registry::Anchor;
use crate::runtime::private_fs::{self, Inspect as _, InspectAt as _, PrivateOpen as _, Stat};
use anyhow::{Result, anyhow, ensure};
use std::io::Read;

pub(crate) const MAX_JOURNAL_BYTES: usize = 1024 * 1024;

pub(crate) mod registration;

pub(crate) struct CommittedIdentityPermit {
    pub(in crate::runtime) journal: SelectionExchangePermit,
}

pub(crate) struct SelectionExchangePermit {
    pub(in crate::runtime) owner: std::sync::Weak<()>,
    pub(in crate::runtime) anchors: Vec<Anchor>,
    pub(in crate::runtime) name: String,
    pub(in crate::runtime) inode: (u64, u64),
    pub(in crate::runtime) bytes: Vec<u8>,
    pub(in crate::runtime) registration: registration::RegistrationGuard,
}

impl SelectionExchangePermit {
    pub(in crate::runtime) fn verify(
        &self,
        registration: &registration::Registration,
    ) -> Result<()> {
        let _owner = self
            .owner
            .upgrade()
            .ok_or_else(|| anyhow!("Selection journal owner retired"))?;
        verify_journal_snapshot(
            &self.anchors,
            &self.name,
            self.inode,
            &self.bytes,
            self.bytes.len(),
        )?;
        registration.verify_checkpoint(&self.registration)
    }
}

impl CommittedIdentityPermit {
    pub(in crate::runtime) fn verify_journal(&self) -> Result<()> {
        let journal = &self.journal;
        let _owner = journal
            .owner
            .upgrade()
            .ok_or_else(|| anyhow!("Save journal owner retired"))?;
        verify_journal_snapshot(
            &journal.anchors,
            &journal.name,
            journal.inode,
            &journal.bytes,
            journal.bytes.len(),
        )
    }

    pub(in crate::runtime) fn registration(&self) -> &registration::RegistrationGuard {
        &self.journal.registration
    }
}

/// Confirm the journal file still holds exactly the bytes its owner wrote.
pub(crate) fn verify_journal_snapshot(
    anchors: &[Anchor],
    name: &str,
    inode: (u64, u64),
    expected: &[u8],
    written: usize,
) -> Result<()> {
    for anchor in anchors {
        anchor.verify()?;
    }
    let directory = &anchors.last().expect("journal directory").dir;
    let mut options = cap_std::fs::OpenOptions::new();
    options.read(true).no_follow();
    let mut file = directory
        .open_with(name, &options)
        .map_err(|_| anyhow!("Identity publication journal changed"))?;
    let before = file.stat()?;
    let safe = |metadata: &Stat| {
        metadata.is_file()
            && metadata.uid() == private_fs::current_owner()
            && metadata.mode() & 0o077 == 0
            && metadata.nlink() == 1
            && metadata.len() as usize == written
            && (metadata.dev(), metadata.ino()) == inode
    };
    ensure!(
        safe(&before),
        "Identity publication journal metadata changed"
    );
    let mut bytes = Vec::new();
    (&mut file)
        .take((MAX_JOURNAL_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| anyhow!("Read identity publication journal failed"))?;
    let after = file.stat()?;
    let named = directory.stat_at(name)?;
    ensure!(
        safe(&after)
            && safe(&named)
            && before.modified()? == after.modified()?
            && before.mode() == after.mode()
            && bytes == expected[..written],
        "Identity publication journal changed"
    );
    for anchor in anchors {
        anchor.verify()?;
    }
    Ok(())
}
