//! Reversible selection exchange and durable saved-identity admission.
use crate::runtime::outbound::tailscale::publication::{
    CommittedIdentityPermit, SelectionExchangePermit,
};

use super::*;

#[cfg(unix)]
fn rename_selection(directory: &Anchor, source: &str, target: &str, exchange: bool) -> Result<()> {
    use std::os::fd::AsRawFd as _;
    directory.verify()?;
    let source = std::ffi::CString::new(source)?;
    let target = std::ffi::CString::new(target)?;
    let fd = directory.dir.as_raw_fd();
    #[cfg(target_os = "macos")]
    let result = unsafe {
        libc::renameatx_np(
            fd,
            source.as_ptr(),
            fd,
            target.as_ptr(),
            if exchange {
                libc::RENAME_SWAP
            } else {
                libc::RENAME_EXCL
            },
        )
    };
    #[cfg(target_os = "linux")]
    let result = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            fd,
            source.as_ptr(),
            fd,
            target.as_ptr(),
            if exchange {
                libc::RENAME_EXCHANGE
            } else {
                libc::RENAME_NOREPLACE
            },
        )
    };
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (fd, source, target, exchange);
        Err(anyhow!("Atomic identity selection exchange is unsupported"))
    }
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        ensure!(result == 0, "Atomic identity selection exchange failed");
        Ok(())
    }
}

/// Windows has no atomic exchange of two names. The target stays reachable
/// under the scope's transient exchange name until the source has moved over
/// it; readers refuse the scope while that name exists, and an interrupted
/// exchange is settled before the next one and by recovery.
#[cfg(windows)]
fn rename_selection(directory: &Anchor, source: &str, target: &str, exchange: bool) -> Result<()> {
    use crate::runtime::outbound::tailscale::registry::{exchange_name, settle_exchange};
    use crate::runtime::private_fs::rename_no_replace;
    let scope_of = |name: &str| {
        name.strip_suffix(".json")
            .or_else(|| name.strip_prefix('.')?.split('.').next())
            .filter(|scope| hex(scope, 64))
            .map(str::to_owned)
            .ok_or_else(|| anyhow!("Identity selection name is invalid"))
    };
    let scope = scope_of(target)?;
    ensure!(
        scope_of(source)? == scope,
        "Identity selection names differ in scope"
    );
    directory.verify()?;
    settle_exchange(directory, &scope)?;
    let dir = &directory.dir;
    if !exchange {
        rename_no_replace(dir, source, target)
            .map_err(|_| anyhow!("Identity selection rename failed"))?;
        return Ok(());
    }
    let temporary = exchange_name(&scope);
    dir.hard_link(target, dir, &temporary)
        .map_err(|_| anyhow!("Identity selection exchange failed"))?;
    if dir.rename(source, dir, target).is_err() {
        let _ = dir.remove_file(&temporary);
        return Err(anyhow!("Identity selection exchange failed"));
    }
    if rename_no_replace(dir, &temporary, source).is_err() {
        // Undo the move; whatever remains is settled to one complete layout.
        let _ = rename_no_replace(dir, target, source)
            .and_then(|()| rename_no_replace(dir, &temporary, target));
        return Err(anyhow!("Identity selection exchange failed"));
    }
    Ok(())
}

impl Registration {
    pub fn fence_save_rollback(&mut self) -> Result<()> {
        self.verify_exchanged()?;
        self.save_decided = true;
        Ok(())
    }
    pub fn verify_exchanged(&self) -> Result<()> {
        ensure!(
            self.selection_exchanged
                .load(std::sync::atomic::Ordering::Acquire)
                && self
                    .candidate
                    .as_ref()
                    .is_some_and(|file| file.name == self.record_name),
            "Save selection has not been exchanged"
        );
        self.verify()
    }

    pub fn finalize_committed_identity(
        &mut self,
        permit: &CommittedIdentityPermit,
        handoff: &PreviousSelectionHandoff,
    ) -> Result<()> {
        permit.verify_journal()?;
        self.verify_exchanged()?;
        self.verify_checkpoint(permit.registration())?;
        handoff.verify_owner(&self.lifetime)?;
        self.save_decided = true;
        if let Some(identity) = self
            .prepared_identity
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .as_ref()
        {
            identity.admit_committed(permit.registration(), || permit.verify_journal())?;
        }
        let scope = self.record_name.trim_end_matches(".json");
        let pending = format!(".{scope}.pending");
        let retired = format!(".{scope}.{}.retired", self.transaction);
        if let Some(previous) = self.previous.as_mut() {
            if previous.name != retired {
                ensure!(previous.name == pending, "Previous save selection changed");
                rename_selection(&self.anchors[2], &previous.name, &retired, false)?;
                previous.name = retired;
            }
            previous.verify(&self.anchors[2])?;
        }
        self.anchors[2].sync()?;
        ensure!(
            self.anchors[2]
                .dir
                .stat_at(&pending)
                .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound),
            "Saved selection still has a pending entry"
        );
        handoff.retain_committed(&self.lifetime)?;
        permit.verify_journal()?;
        self.verify()?;
        self.marker
            .as_mut()
            .ok_or_else(|| anyhow!("Save marker missing"))?
            .discard(&self.anchors[4])?;
        // Writers may start as soon as the marker disappears. Never require the
        // authorized state's old bytes after admission, or delete it on failure.
        for anchor in self.anchors.iter().rev() {
            anchor.sync()?;
            anchor.verify()?;
        }
        self.candidate
            .as_ref()
            .expect("verified candidate")
            .verify(&self.anchors[2])?;
        if let Some(previous) = &self.previous {
            previous.verify(&self.anchors[2])?;
        }
        ensure!(
            self.anchors[4]
                .dir
                .stat_at("spike-pending-publication")
                .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound),
            "Saved identity marker reappeared"
        );
        permit.verify_journal()
    }

    pub fn exchange_selection(
        &mut self,
        permit: &SelectionExchangePermit,
        handoff: &PreviousSelectionHandoff,
        check: &dyn Fn() -> Result<()>,
    ) -> Result<()> {
        permit.verify_journal()?;
        self.verify_checkpoint(&permit.registration)?;
        handoff.verify_owner(&self.lifetime)?;
        check()?;
        if !self
            .selection_exchanged
            .load(std::sync::atomic::Ordering::Acquire)
        {
            let candidate = self
                .candidate
                .as_mut()
                .ok_or_else(|| anyhow!("Selection candidate missing"))?;
            if let Some(previous) = self.previous.as_mut() {
                rename_selection(&self.anchors[2], &candidate.name, &previous.name, true)?;
                std::mem::swap(&mut candidate.name, &mut previous.name);
            } else {
                rename_selection(&self.anchors[2], &candidate.name, &self.record_name, false)?;
                candidate.name = self.record_name.clone();
            }
            // Preserve the physical layout before any fallible verification/sync.
            self.selection_exchanged
                .store(true, std::sync::atomic::Ordering::Release);
        }
        self.verify()?;
        for anchor in self.anchors.iter().rev() {
            anchor.sync()?;
        }
        permit.verify_journal()?;
        self.verify_checkpoint(&permit.registration)?;
        handoff.verify_owner(&self.lifetime)?;
        check()
    }

    pub(super) fn restore_selection(&mut self) -> Result<()> {
        self.verify()?;
        let candidate = self
            .candidate
            .as_mut()
            .ok_or_else(|| anyhow!("Selection candidate missing"))?;
        if let Some(previous) = self.previous.as_mut() {
            rename_selection(&self.anchors[2], &candidate.name, &previous.name, true)?;
            std::mem::swap(&mut candidate.name, &mut previous.name);
        } else {
            let pending = format!(".{}.pending", self.record_name.trim_end_matches(".json"));
            rename_selection(&self.anchors[2], &candidate.name, &pending, false)?;
            candidate.name = pending;
        }
        self.selection_exchanged
            .store(false, std::sync::atomic::Ordering::Release);
        self.verify()?;
        for anchor in self.anchors.iter().rev() {
            anchor.sync()?;
        }
        self.verify()
    }
}
