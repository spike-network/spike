//! Unpublished official state. Only the authorization owner may retire it.

use super::{identity::AuthorizedIdentity, registry::Anchor};
use crate::runtime::private_fs::{self, Inspect as _, PrivateOpen as _, Stat};
use anyhow::{Result, anyhow, ensure};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::path::Path;

const MAX_STATE_BYTES: u64 = 16 * 1024 * 1024;

pub fn inspect_pending_count(
    state_root: &Path,
    cancel: &tokio_util::sync::CancellationToken,
) -> Result<usize> {
    ensure!(
        !cancel.is_cancelled(),
        "Identity staging inspection cancelled"
    );
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .directory()
        .open(state_root)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(_) => return Err(anyhow!("Identity staging storage unavailable")),
    };
    let root = Anchor::from_file(
        state_root.canonicalize()?,
        cap_std::fs::File::from_std(file),
    )?;
    root.verify()?;
    let Some(tail) = root.child("tailscale")? else {
        return Ok(0);
    };
    tail.verify()?;
    let Some(pending) = tail.child("pending-v1")? else {
        return Ok(0);
    };
    pending.verify()?;
    let mut count = 0;
    for entry in pending.entries()? {
        ensure!(
            !cancel.is_cancelled(),
            "Identity staging inspection cancelled"
        );
        ensure!(count < 32, "Identity staging count exceeds the limit");
        let name = entry?.file_name();
        let valid_name = name
            .to_str()
            .and_then(|name| name.strip_suffix(".state"))
            .is_some_and(|id| {
                id.len() == 32
                    && id
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            });
        ensure!(valid_name, "Unexpected identity staging entry");
        let metadata = pending.stat_at(&name)?;
        ensure!(
            metadata.is_file()
                && metadata.uid() == private_fs::current_owner()
                && metadata.mode() & 0o777 == 0o600
                && metadata.nlink() == 1
                && metadata.len() <= MAX_STATE_BYTES,
            "Invalid identity staging entry"
        );
        count += 1;
    }
    for anchor in [&root, &tail, &pending] {
        anchor.verify()?;
    }
    ensure!(
        !cancel.is_cancelled(),
        "Identity staging inspection cancelled"
    );
    Ok(count)
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StagedIdentityGuard {
    pub id: String,
    pub inode: [u64; 2],
    pub length: u64,
    pub sha256: String,
}

pub struct StagedIdentity {
    anchors: Vec<Anchor>,
    id: String,
    name: String,
    file: cap_std::fs::File,
    inode: (u64, u64),
    length: u64,
    digest: [u8; 32],
    complete: bool,
    cleaned: bool,
}

impl StagedIdentity {
    pub fn publication_guard(&self, state_root: &Path) -> Result<StagedIdentityGuard> {
        self.anchors
            .first()
            .expect("staging root")
            .verify_path(state_root)?;
        self.id()?;
        self.file
            .sync_all()
            .map_err(|_| anyhow!("Sync staged identity failed"))?;
        for anchor in self.anchors.iter().rev() {
            anchor.sync()?;
        }
        self.verify_file()?;
        Ok(StagedIdentityGuard {
            id: self.id.clone(),
            inode: [self.inode.0, self.inode.1],
            length: self.length,
            sha256: hex::encode(self.digest),
        })
    }

    /// Stage `source` into `slot` and return the staged id. A ready copy is
    /// reused; an unfinished one is retired first. A copy that fails to
    /// populate stays in `slot` so its owner can still retire it.
    pub fn stage_into<'a>(
        slot: &'a mut Option<Self>,
        state_root: &Path,
        source: &AuthorizedIdentity,
    ) -> Result<&'a str> {
        if let Some(unfinished) = slot.as_mut().filter(|staged| !staged.is_ready()) {
            unfinished.discard()?;
            *slot = None;
        }
        if slot.is_none() {
            slot.insert(Self::create(state_root)?).populate(source)?;
        }
        slot.as_ref().expect("staged identity").id()
    }

    fn create(state_root: &Path) -> Result<Self> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .directory()
            .open(state_root)
            .map_err(|_| anyhow!("Identity staging storage unavailable"))?;
        let root = Anchor::from_file(
            state_root
                .canonicalize()
                .map_err(|_| anyhow!("Identity staging storage unavailable"))?,
            cap_std::fs::File::from_std(file),
        )?;
        root.verify()?;
        let mut anchors = vec![root];
        for name in ["tailscale", "pending-v1"] {
            let parent = anchors.last().expect("staging parent");
            match parent.create_private_child(name) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(_) => return Err(anyhow!("Identity staging directory unavailable")),
            }
            let child = parent
                .child(name)?
                .ok_or_else(|| anyhow!("Identity staging directory disappeared"))?;
            child.verify()?;
            anchors.push(child);
        }
        for anchor in &anchors {
            anchor.verify()?;
        }
        let id = format!("{:032x}", rand::random::<u128>());
        let name = format!("{id}.state");
        let mut options = cap_std::fs::OpenOptions::new();
        options
            .read(true)
            .write(true)
            .create_new(true)
            .owner_only()
            .no_follow();
        let file = anchors
            .last()
            .expect("staging directory")
            .open_with(&name, &options)
            .map_err(|_| anyhow!("Create private staged identity failed"))?;
        let metadata = file
            .stat()
            .map_err(|_| anyhow!("Inspect staged identity failed"))?;
        Ok(Self {
            anchors,
            id,
            name,
            file,
            inode: (metadata.dev(), metadata.ino()),
            length: 0,
            digest: Sha256::digest([]).into(),
            complete: false,
            cleaned: false,
        })
    }

    fn populate(&mut self, source: &AuthorizedIdentity) -> Result<()> {
        ensure!(
            !self.cleaned && !self.complete && self.length == 0,
            "Identity staging already used"
        );
        self.verify_file()?;
        let bytes = source.read_verified_state()?;
        let mut written = 0;
        let result = (|| -> Result<()> {
            while written < bytes.len() {
                let count = self
                    .file
                    .write(&bytes[written..])
                    .map_err(|_| anyhow!("Write staged identity failed"))?;
                ensure!(count > 0, "Write staged identity made no progress");
                written += count;
            }
            self.file
                .sync_all()
                .map_err(|_| anyhow!("Sync staged identity failed"))?;
            Ok(())
        })();
        // Keep an exact prefix guard even after disk-full or sync failure.
        self.length = written as u64;
        self.digest = Sha256::digest(&bytes[..written]).into();
        result?;
        self.verify_file()?;
        self.complete = true;
        Ok(())
    }

    pub fn id(&self) -> Result<&str> {
        ensure!(
            self.complete && !self.cleaned,
            "Staged identity is not ready"
        );
        self.verify_file()?;
        Ok(&self.id)
    }

    fn is_ready(&self) -> bool {
        self.complete && !self.cleaned
    }

    pub(super) fn read_verified_state(&self) -> Result<Vec<u8>> {
        self.id()?;
        let file = self.anchors.last().expect("staging directory").open_with(
            &self.name,
            cap_std::fs::OpenOptions::new().read(true).no_follow(),
        )?;
        let metadata = file.stat()?;
        ensure!(
            (metadata.dev(), metadata.ino()) == self.inode,
            "Staged identity changed"
        );
        let mut bytes = Vec::new();
        file.take(MAX_STATE_BYTES + 1).read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() as u64 == self.length
                && <[u8; 32]>::from(Sha256::digest(&bytes)) == self.digest,
            "Staged identity changed during copy"
        );
        self.verify_file()?;
        Ok(bytes)
    }

    pub fn verify_file(&self) -> Result<()> {
        ensure!(!self.cleaned, "Staged identity has been retired");
        for anchor in &self.anchors {
            anchor.verify()?;
        }
        let directory = self.anchors.last().expect("staging directory");
        let mut options = cap_std::fs::OpenOptions::new();
        options.read(true).no_follow();
        let mut file = directory
            .open_with(&self.name, &options)
            .map_err(|_| anyhow!("Staged identity unavailable or changed"))?;
        let before = file
            .stat()
            .map_err(|_| anyhow!("Inspect staged identity failed"))?;
        let safe = |metadata: &Stat| {
            metadata.is_file()
                && metadata.uid() == private_fs::current_owner()
                && metadata.mode() & 0o077 == 0
                && metadata.nlink() == 1
                && metadata.len() == self.length
                && metadata.len() <= MAX_STATE_BYTES
                && (metadata.dev(), metadata.ino()) == self.inode
        };
        ensure!(safe(&before), "Staged identity metadata changed");
        let mut digest = Sha256::new();
        let mut remaining = (&mut file).take(MAX_STATE_BYTES + 1);
        let mut buffer = [0u8; 8192];
        let mut length = 0;
        loop {
            let count = remaining
                .read(&mut buffer)
                .map_err(|_| anyhow!("Read staged identity failed"))?;
            if count == 0 {
                break;
            }
            length += count as u64;
            ensure!(
                length <= MAX_STATE_BYTES,
                "Staged identity exceeds its limit"
            );
            digest.update(&buffer[..count]);
        }
        let after = file
            .stat()
            .map_err(|_| anyhow!("Inspect staged identity failed"))?;
        let named = directory
            .stat_at(&self.name)
            .map_err(|_| anyhow!("Staged identity name changed"))?;
        ensure!(
            safe(&after)
                && safe(&named)
                && before.modified()? == after.modified()?
                && before.mode() == after.mode()
                && length == self.length
                && <[u8; 32]>::from(digest.finalize()) == self.digest,
            "Staged identity changed"
        );
        for anchor in &self.anchors {
            anchor.verify()?;
        }
        Ok(())
    }

    pub fn discard(&mut self) -> Result<()> {
        if self.cleaned {
            return Ok(());
        }
        self.verify_file()?;
        self.anchors
            .last()
            .expect("staging directory")
            .remove_file(&self.name)
            .map_err(|_| anyhow!("Retire staged identity failed"))?;
        self.cleaned = true;
        Ok(())
    }
}

#[cfg(all(unix, any(test, feature = "test-support")))]
pub mod fixtures {
    use super::*;
    use crate::runtime::ProxyEditorStorage;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    /// Owner profile shared by publication tests on both sides of the editor.
    pub const PUBLICATION_PROFILE: &str = "[Proxy]\nLocal = tailscale,section-name=mock-tailnet\n[Keystore]\nSaved = type=openssh-private-key,base64=bW9jaw==\n[Tailscale mock-tailnet]\ninteractive-login=true\ncontrol-url=https://control.example.test\nhostname=mock-before\n[Rule]\nFINAL,DIRECT\n";

    pub fn stage_identity(
        storage: &ProxyEditorStorage,
        state_root: &Path,
        owner: &Path,
        profile: &crate::profile::Profile,
        section: &str,
    ) -> (AuthorizedIdentity, StagedIdentity) {
        let config =
            crate::runtime::outbound::tailscale::config_from_profile(profile, section).unwrap();
        let lease = storage.lease().unwrap();
        let directory = lease.directories().state_dir.join("tailscale").join(
            crate::runtime::outbound::tailscale::hex_prefix(&config.identity_digest, 32),
        );
        crate::runtime::directories::ensure_private_directory(&directory).unwrap();
        let state = directory.join("tailscaled.state");
        std::fs::write(&state, b"mock-private-state").unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o600)).unwrap();
        let identity = AuthorizedIdentity::capture(owner, &config, lease).unwrap();
        let mut staged = StagedIdentity::create(state_root).unwrap();
        staged.populate(&identity).unwrap();
        (identity, staged)
    }
}

#[cfg(all(test, unix))]
pub(crate) mod tests {
    use super::*;
    use crate::runtime::outbound::tailscale::{config_from_profile, hex_prefix};
    use crate::runtime::{ProxyEditorStorage, editor_storage::tests::Fixture};
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::PathBuf;

    pub(crate) use super::fixtures::{PUBLICATION_PROFILE, stage_identity};

    /// Owner profile, storage and an authorized identity staged for publication.
    pub(crate) fn staged_fixture(
        fixture: &Fixture,
    ) -> (
        ProxyEditorStorage,
        AuthorizedIdentity,
        StagedIdentity,
        PathBuf,
        String,
    ) {
        let owner = fixture.parent.join("Owner.conf");
        std::fs::write(&owner, PUBLICATION_PROFILE).unwrap();
        let profile = crate::profile::parse_str(
            PUBLICATION_PROFILE,
            &crate::profile::ParseOptions::default(),
        )
        .unwrap();
        let storage = ProxyEditorStorage::create(&fixture.parent, &fixture.active).unwrap();
        let (identity, staged) = stage_identity(
            &storage,
            &fixture.active.state_dir,
            &owner,
            &profile,
            "mock-tailnet",
        );
        (storage, identity, staged, owner, PUBLICATION_PROFILE.into())
    }

    #[test]
    fn pending_inventory_counts_unpublished_files_without_mutation() {
        let fixture = Fixture::new();
        let cancel = tokio_util::sync::CancellationToken::new();
        assert_eq!(
            inspect_pending_count(&fixture.active.state_dir, &cancel).unwrap(),
            0
        );
        let mut stage = StagedIdentity::create(&fixture.active.state_dir).unwrap();
        let path = fixture
            .active
            .state_dir
            .join("tailscale/pending-v1")
            .join(&stage.name);
        let before = std::fs::metadata(&path).unwrap();
        assert_eq!(
            inspect_pending_count(&fixture.active.state_dir, &cancel).unwrap(),
            1
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"");
        use std::os::unix::fs::MetadataExt as _;
        assert_eq!(std::fs::metadata(&path).unwrap().ino(), before.ino());
        assert!(
            !fixture
                .active
                .state_dir
                .join("tailscale/transactions-v1")
                .exists()
        );
        stage.discard().unwrap();
        assert_eq!(
            inspect_pending_count(&fixture.active.state_dir, &cancel).unwrap(),
            0
        );
        cancel.cancel();
        assert!(inspect_pending_count(&fixture.parent.join("missing"), &cancel).is_err());
    }

    #[test]
    fn pending_inventory_rejects_unknown_entries_and_excess_without_cleanup() {
        let fixture = Fixture::new();
        let cancel = tokio_util::sync::CancellationToken::new();
        let mut stage = StagedIdentity::create(&fixture.active.state_dir).unwrap();
        let pending = fixture.active.state_dir.join("tailscale/pending-v1");
        let foreign = pending.join("unknown");
        std::fs::write(&foreign, b"mock-foreign").unwrap();
        assert!(inspect_pending_count(&fixture.active.state_dir, &cancel).is_err());
        assert_eq!(std::fs::read(&foreign).unwrap(), b"mock-foreign");
        std::fs::remove_file(&foreign).unwrap();
        let mut stages = (0..32)
            .map(|_| StagedIdentity::create(&fixture.active.state_dir).unwrap())
            .collect::<Vec<_>>();
        assert!(inspect_pending_count(&fixture.active.state_dir, &cancel).is_err());
        assert_eq!(std::fs::read_dir(&pending).unwrap().count(), 33);
        for item in &mut stages {
            item.discard().unwrap();
        }
        stage.discard().unwrap();
    }

    fn source(fixture: &Fixture) -> (ProxyEditorStorage, AuthorizedIdentity, std::path::PathBuf) {
        let owner = fixture.parent.join("Owner.conf");
        std::fs::write(&owner, "mock-profile").unwrap();
        let profile = crate::profile::parse_str(
            "[Tailscale mock-tailnet]\ninteractive-login=true\ncontrol-url=https://control.example.test\n",
            &crate::profile::ParseOptions::default(),
        ).unwrap();
        let config = config_from_profile(&profile, "mock-tailnet").unwrap();
        let storage = ProxyEditorStorage::create(&fixture.parent, &fixture.active).unwrap();
        let lease = storage.lease().unwrap();
        let directory = lease
            .directories()
            .state_dir
            .join("tailscale")
            .join(hex_prefix(&config.identity_digest, 32));
        crate::runtime::directories::ensure_private_directory(&directory).unwrap();
        let path = directory.join("tailscaled.state");
        std::fs::write(&path, b"mock-private-state").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        (
            storage,
            AuthorizedIdentity::capture(&owner, &config, lease).unwrap(),
            path,
        )
    }

    #[test]
    fn staging_identity_is_private_independent_and_never_publishes_registry() {
        let fixture = Fixture::new();
        let (mut storage, identity, original) = source(&fixture);
        let mut stage = StagedIdentity::create(&fixture.active.state_dir).unwrap();
        assert!(stage.id().is_err());
        stage.populate(&identity).unwrap();
        let id = stage.id().unwrap().to_string();
        assert_eq!(id.len(), 32);
        let path = fixture
            .active
            .state_dir
            .join("tailscale/pending-v1")
            .join(format!("{id}.state"));
        assert_eq!(std::fs::read(&path).unwrap(), b"mock-private-state");
        use std::os::unix::fs::MetadataExt as _;
        assert_ne!(
            std::fs::metadata(&original).unwrap().ino(),
            std::fs::metadata(&path).unwrap().ino()
        );
        assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        assert!(
            !fixture
                .active
                .state_dir
                .join("tailscale/registry-v1")
                .exists()
        );
        assert!(
            !fixture
                .active
                .state_dir
                .join("tailscale/registered-v1")
                .exists()
        );
        assert!(storage.cleanup().is_err());
        assert!(stage.populate(&identity).is_err());
        stage.discard().unwrap();
        stage.discard().unwrap();
        assert!(stage.id().is_err());
        assert!(!path.exists());
        assert_eq!(std::fs::read(&original).unwrap(), b"mock-private-state");
        drop(identity);
        storage.cleanup().unwrap();
    }

    #[test]
    fn staging_identity_rejects_changed_source_without_copying_or_publishing() {
        let fixture = Fixture::new();
        let (mut storage, identity, original) = source(&fixture);
        let mut stage = StagedIdentity::create(&fixture.active.state_dir).unwrap();
        std::fs::write(&original, b"mock-changed-state").unwrap();
        assert!(stage.populate(&identity).is_err());
        assert_eq!(stage.file.metadata().unwrap().len(), 0);
        assert!(stage.id().is_err());
        stage.discard().unwrap();
        assert_eq!(std::fs::read(&original).unwrap(), b"mock-changed-state");
        drop(identity);
        storage.cleanup().unwrap();
    }

    #[test]
    fn staging_identity_preserves_replaced_or_modified_artifacts_and_allows_restored_cleanup() {
        for kind in [
            "contents",
            "inode",
            "symlink",
            "hardlink",
            "public",
            "directory",
        ] {
            let fixture = Fixture::new();
            let (mut storage, identity, _) = source(&fixture);
            let mut stage = StagedIdentity::create(&fixture.active.state_dir).unwrap();
            stage.populate(&identity).unwrap();
            let directory = fixture.active.state_dir.join("tailscale/pending-v1");
            let path = directory.join(&stage.name);
            let held = directory.join("held.state");
            match kind {
                "contents" => std::fs::write(&path, b"mock-changed-state").unwrap(),
                "public" => {
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap()
                }
                "hardlink" => std::fs::hard_link(&path, &held).unwrap(),
                _ => {
                    std::fs::rename(&path, &held).unwrap();
                    match kind {
                        "inode" => {
                            std::fs::write(&path, b"mock-private-state").unwrap();
                            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                                .unwrap();
                        }
                        "symlink" => symlink(&held, &path).unwrap(),
                        "directory" => std::fs::create_dir(&path).unwrap(),
                        _ => unreachable!(),
                    }
                }
            }
            assert!(stage.id().is_err(), "accepted {kind}");
            assert!(stage.discard().is_err(), "deleted {kind}");
            assert!(std::fs::symlink_metadata(&path).is_ok());
            match kind {
                "contents" => std::fs::write(&path, b"mock-private-state").unwrap(),
                "public" => {
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap()
                }
                "hardlink" => std::fs::remove_file(&held).unwrap(),
                _ => {
                    if kind == "directory" {
                        std::fs::remove_dir(&path).unwrap();
                    } else {
                        std::fs::remove_file(&path).unwrap();
                    }
                    std::fs::rename(&held, &path).unwrap();
                }
            }
            stage.discard().unwrap();
            drop(identity);
            storage.cleanup().unwrap();
        }
    }

    #[test]
    fn staging_identity_rejects_unsafe_directory_and_retains_cleanup_after_write_failure() {
        let fixture = Fixture::new();
        let (mut storage, identity, _) = source(&fixture);
        let mut stage = StagedIdentity::create(&fixture.active.state_dir).unwrap();
        let directory = &stage.anchors.last().unwrap().dir;
        stage.file = directory.open(&stage.name).unwrap();
        assert!(stage.populate(&identity).is_err());
        stage.discard().unwrap();
        let pending = fixture.active.state_dir.join("tailscale/pending-v1");
        std::fs::remove_dir(&pending).unwrap();
        symlink(&fixture.parent, &pending).unwrap();
        assert!(StagedIdentity::create(&fixture.active.state_dir).is_err());
        assert!(
            std::fs::symlink_metadata(&pending)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        drop(identity);
        storage.cleanup().unwrap();
    }
}
