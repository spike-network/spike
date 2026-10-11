//! Private, retired draft identity binding for subsequent publication.

use super::TailscaleConfig;
use crate::runtime::ProxyEditorStorageLease;
use anyhow::{Context, Result, ensure};
use cap_std::fs::{MetadataExt, OpenOptionsExt};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::path::Path;

const MAX_IDENTITY_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Clone, PartialEq, Eq)]
pub(super) struct IdentityScope(pub(super) [u8; 32]);

impl IdentityScope {
    pub(super) fn new(owner: &Path, config: &TailscaleConfig) -> Result<Self> {
        let owner = owner
            .canonicalize()
            .map_err(|_| anyhow::anyhow!("Identity configuration is unavailable"))?;
        Self::canonical(&owner, config)
    }

    /// Scope of an owner path that is already canonical, which need not exist.
    pub(super) fn canonical(owner: &Path, config: &TailscaleConfig) -> Result<Self> {
        let realm = config
            .control_url
            .parse::<http::Uri>()
            .map_err(|_| anyhow::anyhow!("Identity control realm is invalid"))?;
        ensure!(
            matches!(realm.scheme_str(), Some("http" | "https")) && realm.host().is_some(),
            "Identity control realm is invalid"
        );
        let scheme = realm.scheme_str().expect("validated scheme");
        let realm = format!(
            "{}://{}:{}{}",
            scheme,
            realm.host().expect("validated host").to_ascii_lowercase(),
            realm
                .port_u16()
                .unwrap_or(if scheme == "https" { 443 } else { 80 }),
            realm.path_and_query().map_or("/", |path| path.as_str())
        );
        let mut digest = Sha256::new();
        digest.update(b"spike-tailscale-editor-identity-v1\0");
        for value in [
            owner.as_os_str().as_encoded_bytes(),
            config.section_name.as_bytes(),
            realm.as_bytes(),
        ] {
            digest.update((value.len() as u64).to_le_bytes());
            digest.update(value);
        }
        Ok(Self(digest.finalize().into()))
    }
}

/// Holds no exportable state bytes, paths, URL or serializable identity receipt.
pub(crate) struct AuthorizedIdentity {
    scope: IdentityScope,
    directory: String,
    storage: ProxyEditorStorageLease,
    fingerprint: IdentityFingerprint,
}

#[derive(PartialEq, Eq)]
struct IdentityFingerprint {
    directory: (u64, u64),
    file: (u64, u64),
    digest: [u8; 32],
}

impl AuthorizedIdentity {
    pub(crate) fn scope_digest(&self) -> [u8; 32] {
        self.scope.0
    }

    pub(super) fn read_verified_state(&self) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        let fingerprint = inspect_into(&self.storage, &self.directory, Some(&mut bytes))?;
        ensure!(
            fingerprint == self.fingerprint,
            "Draft identity changed after authorization"
        );
        Ok(bytes)
    }

    pub(super) fn capture(
        owner: &Path,
        config: &TailscaleConfig,
        storage: ProxyEditorStorageLease,
    ) -> Result<Self> {
        let directory = super::hex_prefix(&config.identity_digest, 32);
        let fingerprint = inspect(&storage, &directory)?;
        Ok(Self {
            scope: IdentityScope::new(owner, config)?,
            directory,
            storage,
            fingerprint,
        })
    }

    pub(crate) fn verify(&self, owner: &Path, config: &TailscaleConfig) -> Result<()> {
        ensure!(
            self.scope == IdentityScope::new(owner, config)?,
            "Draft identity scope changed"
        );
        let fingerprint = inspect(&self.storage, &self.directory)?;
        ensure!(
            fingerprint == self.fingerprint,
            "Draft identity changed after authorization"
        );
        Ok(())
    }
}

fn inspect(storage: &ProxyEditorStorageLease, identity: &str) -> Result<IdentityFingerprint> {
    inspect_into(storage, identity, None)
}

fn inspect_into(
    storage: &ProxyEditorStorageLease,
    identity: &str,
    mut output: Option<&mut dyn Write>,
) -> Result<IdentityFingerprint> {
    let directory = storage.open_tailscale_identity(identity)?;
    let directory_metadata = directory.dir_metadata()?;
    let mut options = cap_std::fs::OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    let mut file = directory
        .open_with("tailscaled.state", &options)
        .context("Open retired draft identity")?;
    let before = file.metadata()?;
    ensure!(
        before.is_file()
            && before.uid() == unsafe { libc::geteuid() }
            && before.mode() & 0o077 == 0
            && before.nlink() == 1
            && before.len() > 0
            && before.len() <= MAX_IDENTITY_BYTES,
        "Retired draft identity is missing, unsafe or oversized"
    );
    let mut digest = Sha256::new();
    let mut remaining = (&mut file).take(MAX_IDENTITY_BYTES + 1);
    let mut buffer = [0u8; 8192];
    let mut length = 0u64;
    loop {
        let read = remaining
            .read(&mut buffer)
            .context("Read retired draft identity")?;
        if read == 0 {
            break;
        }
        length += read as u64;
        ensure!(
            length <= MAX_IDENTITY_BYTES,
            "Retired draft identity exceeds its limit"
        );
        digest.update(&buffer[..read]);
        if let Some(output) = &mut output {
            output
                .write_all(&buffer[..read])
                .context("Retain verified draft identity")?;
        }
    }
    let after = file.metadata()?;
    let named = directory.symlink_metadata("tailscaled.state")?;
    ensure!(
        length == before.len()
            && before.dev() == after.dev()
            && before.ino() == after.ino()
            && before.len() == after.len()
            && before.mode() == after.mode()
            && before.uid() == after.uid()
            && before.nlink() == after.nlink()
            && before.modified()? == after.modified()?
            && named.is_file()
            && named.dev() == after.dev()
            && named.ino() == after.ino(),
        "Retired draft identity changed while reading"
    );
    storage.verify()?;
    Ok(IdentityFingerprint {
        directory: (directory_metadata.dev(), directory_metadata.ino()),
        file: (after.dev(), after.ino()),
        digest: digest.finalize().into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::{ProxyEditorStorage, editor_storage::tests::Fixture};
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt, symlink};
    use std::sync::Arc;

    fn config(name: &str, realm: &str) -> Arc<TailscaleConfig> {
        let profile = crate::profile::parse_str(
            &format!("[Tailscale {name}]\ninteractive-login=true\ncontrol-url={realm}\n"),
            &crate::profile::ParseOptions::default(),
        )
        .unwrap();
        super::super::config_from_profile(&profile, name).unwrap()
    }

    fn write_identity(path: &Path) {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .unwrap();
        file.write_all(b"mock-private-identity").unwrap();
    }

    #[test]
    fn retired_identity_scope_separates_owners_sections_and_control_realms() {
        let fixture = Fixture::new();
        let owner = fixture.parent.join("Owner.conf");
        let other = fixture.parent.join("Other.conf");
        std::fs::write(&owner, "mock-profile").unwrap();
        std::fs::write(&other, "mock-profile").unwrap();
        let baseline = config(
            "mock-tunnel",
            "https://control.example.test/service?tenant=mock-a",
        );
        let scope = IdentityScope::new(&owner, &baseline).unwrap();
        let alias = fixture.parent.join("Alias.conf");
        symlink(&owner, &alias).unwrap();
        assert!(scope == IdentityScope::new(&alias, &baseline).unwrap());
        assert!(
            scope
                == IdentityScope::new(
                    &owner,
                    &config(
                        "mock-tunnel",
                        "https://CONTROL.example.test:443/service?tenant=mock-a"
                    )
                )
                .unwrap()
        );
        assert!(scope != IdentityScope::new(&other, &baseline).unwrap());
        for (name, realm) in [
            (
                "other-tunnel",
                "https://control.example.test/service?tenant=mock-a",
            ),
            (
                "mock-tunnel",
                "http://control.example.test/service?tenant=mock-a",
            ),
            (
                "mock-tunnel",
                "https://control.example.test:8443/service?tenant=mock-a",
            ),
            (
                "mock-tunnel",
                "https://other.example.test/service?tenant=mock-a",
            ),
            (
                "mock-tunnel",
                "https://control.example.test/other?tenant=mock-a",
            ),
            (
                "mock-tunnel",
                "https://control.example.test/service?tenant=mock-b",
            ),
            (
                "mock-tunnel",
                "https://control.example.test/other/../service?tenant=mock-a",
            ),
        ] {
            assert!(scope != IdentityScope::new(&owner, &config(name, realm)).unwrap());
        }
    }

    #[test]
    fn retired_identity_pins_file_contents_and_storage_until_release() {
        let fixture = Fixture::new();
        let owner = fixture.parent.join("Owner.conf");
        std::fs::write(&owner, "mock-profile").unwrap();
        let config = config("mock-tunnel", "https://control.example.test");
        let mut storage = ProxyEditorStorage::create(&fixture.parent, &fixture.active).unwrap();
        let lease = storage.lease().unwrap();
        let directory = lease
            .directories()
            .state_dir
            .join("tailscale")
            .join(super::super::hex_prefix(&config.identity_digest, 32));
        crate::runtime::directories::ensure_private_directory(&directory).unwrap();
        let path = directory.join("tailscaled.state");
        write_identity(&path);
        let identity = AuthorizedIdentity::capture(&owner, &config, lease).unwrap();
        identity.verify(&owner, &config).unwrap();
        assert!(storage.cleanup().is_err());
        std::fs::write(&path, b"mock-modified-identity").unwrap();
        assert!(identity.verify(&owner, &config).is_err());
        std::fs::write(&path, b"mock-private-identity").unwrap();
        identity.verify(&owner, &config).unwrap();
        let held = directory.join("held.state");
        std::fs::rename(&path, &held).unwrap();
        write_identity(&path);
        assert!(identity.verify(&owner, &config).is_err());
        std::fs::remove_file(&path).unwrap();
        std::fs::rename(&held, &path).unwrap();
        identity.verify(&owner, &config).unwrap();
        drop(identity);
        storage.cleanup().unwrap();
    }

    #[test]
    fn retired_identity_rejects_missing_unsafe_or_oversized_state_without_deleting_it() {
        for kind in [
            "missing",
            "empty",
            "public",
            "symlink",
            "hardlink",
            "oversized",
            "directory",
            "parent-symlink",
        ] {
            let fixture = Fixture::new();
            let owner = fixture.parent.join("Owner.conf");
            std::fs::write(&owner, "mock-profile").unwrap();
            let config = config("mock-tunnel", "https://control.example.test");
            let mut storage = ProxyEditorStorage::create(&fixture.parent, &fixture.active).unwrap();
            let lease = storage.lease().unwrap();
            let tail = lease.directories().state_dir.join("tailscale");
            let directory = tail.join(super::super::hex_prefix(&config.identity_digest, 32));
            crate::runtime::directories::ensure_private_directory(&directory).unwrap();
            let path = directory.join("tailscaled.state");
            if kind != "missing" {
                write_identity(&path);
            }
            match kind {
                "empty" => std::fs::write(&path, b"").unwrap(),
                "public" => {
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap()
                }
                "symlink" => {
                    std::fs::remove_file(&path).unwrap();
                    symlink(&owner, &path).unwrap();
                }
                "hardlink" => std::fs::hard_link(&path, directory.join("alias.state")).unwrap(),
                "oversized" => std::fs::OpenOptions::new()
                    .write(true)
                    .open(&path)
                    .unwrap()
                    .set_len(MAX_IDENTITY_BYTES + 1)
                    .unwrap(),
                "directory" => {
                    std::fs::remove_file(&path).unwrap();
                    std::fs::create_dir(&path).unwrap();
                }
                "parent-symlink" => {
                    let external = fixture.parent.join("external");
                    std::fs::rename(&tail, &external).unwrap();
                    symlink(&external, &tail).unwrap();
                }
                _ => {}
            }
            let result = AuthorizedIdentity::capture(&owner, &config, lease);
            assert!(result.is_err(), "accepted {kind}");
            assert_eq!(std::fs::read_to_string(&owner).unwrap(), "mock-profile");
            if kind != "missing" {
                assert!(std::fs::symlink_metadata(&path).is_ok());
            }
            storage.cleanup().unwrap();
        }
    }
}
