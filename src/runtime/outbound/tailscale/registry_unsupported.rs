//! Registered login identities live in the POSIX private storage of
//! `registry.rs`. Other platforms cannot create one, so no configuration ever
//! binds an identity and profile maintenance sees an empty registry.

use super::TailscaleConfig;
use anyhow::Result;
use std::path::{Path, PathBuf};

pub(super) enum RegisteredIdentity {}

impl RegisteredIdentity {
    pub(super) fn binding(&self) -> [u8; 32] {
        match *self {}
    }

    pub(super) fn track(self: &std::sync::Arc<Self>) -> Result<()> {
        match **self {}
    }

    pub(super) fn state_directory(&self, _state_root: &Path) -> Result<PathBuf> {
        match *self {}
    }

    pub(super) fn acquire_writer(&self) -> Result<IdentityWriter> {
        match *self {}
    }
}

pub(super) enum IdentityWriter {}

impl IdentityWriter {
    pub(super) fn inherit_in(&self, _command: &mut tokio::process::Command) {
        match *self {}
    }

    pub(super) fn into_cleanup(self) -> super::ChildExitCleanup {
        match self {}
    }
}

pub(super) fn resolve(
    _owner: &Path,
    _config: &TailscaleConfig,
    _state_root: &Path,
) -> Result<Option<RegisteredIdentity>> {
    Ok(None)
}

pub(crate) mod maintenance {
    use super::super::TailscaleConfig;
    use anyhow::{Result, bail, ensure};
    use sha2::{Digest, Sha256};
    use std::collections::BTreeSet;
    use std::path::Path;

    pub(crate) struct Unused {
        pub(crate) identities: usize,
        pub(crate) records: usize,
        pub(crate) plan: String,
    }

    /// Same digest as the POSIX registry's empty plan, so a plan inspected on
    /// one platform never silently matches a different set on another.
    fn empty() -> Unused {
        Unused {
            identities: 0,
            records: 0,
            plan: hex::encode(Sha256::new().finalize()),
        }
    }

    pub(crate) fn scope_name(_owner: &Path, _config: &TailscaleConfig) -> Result<String> {
        bail!("Tailscale login identities are not supported on this platform")
    }

    pub(crate) fn populated(_state_root: &Path) -> Result<bool> {
        Ok(false)
    }

    pub(crate) fn inspect_unused(
        _state_root: &Path,
        _referenced: &BTreeSet<String>,
    ) -> Result<Unused> {
        Ok(empty())
    }

    pub(crate) fn reclaim_unused(
        _state_root: &Path,
        _referenced: &BTreeSet<String>,
        plan: &str,
    ) -> Result<Unused> {
        let empty = empty();
        ensure!(
            empty.plan == plan,
            "Unused Tailscale logins changed; review them again"
        );
        Ok(empty)
    }

    pub(crate) fn link(_state_root: &Path, _pairs: &[(String, String)]) -> Result<usize> {
        Ok(0)
    }

    pub(crate) fn unlink(_state_root: &Path, _pairs: &[(String, String)]) -> Result<usize> {
        Ok(0)
    }
}
