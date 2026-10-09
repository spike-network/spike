//! Guarded provisional registry publication. No activation or crash adoption.

pub(in crate::runtime) use super::super::registry::PreviousSelectionHandoff;
use super::super::{
    registry::{Anchor, Record},
    staging::StagedIdentity,
};
use anyhow::{Result, anyhow, ensure};
use cap_std::fs::{DirBuilder, DirBuilderExt, MetadataExt, OpenOptionsExt};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    io::{Read, Write},
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt as _},
    path::Path,
    sync::{Arc, Weak},
};

mod selection;

/// Compile authority only. Runtime state access still requires committed publication.
/// The weak lifetime fence cannot keep the transaction or its writer lock alive.
#[derive(Clone)]
pub(crate) struct PreparedIdentityBinding {
    lifetime: Weak<()>,
    exchanged: Weak<std::sync::atomic::AtomicBool>,
    guard: RegistrationGuard,
    identity: Arc<super::super::registry::RegisteredIdentity>,
}

impl PreparedIdentityBinding {
    pub(crate) fn verify(&self, state_root: &Path) -> Result<()> {
        let _live = self
            .lifetime
            .upgrade()
            .ok_or_else(|| anyhow!("Prepared identity owner retired"))?;
        let exchanged = self
            .exchanged
            .upgrade()
            .ok_or_else(|| anyhow!("Prepared selection owner retired"))?;
        if exchanged.load(std::sync::atomic::Ordering::Acquire) {
            self.identity
                .verify_exchanged_prepared(state_root, &self.guard)
        } else {
            self.identity.verify_prepared(state_root, &self.guard)
        }
    }

    pub(crate) fn matches_scope(
        &self,
        owner: &Path,
        config: &super::super::TailscaleConfig,
    ) -> Result<bool> {
        Ok(
            hex::encode(super::super::identity::IdentityScope::new(owner, config)?.0)
                == self.guard.scope,
        )
    }

    pub(crate) fn bind(
        &self,
        owner: &Path,
        config: &super::super::TailscaleConfig,
        state_root: &Path,
    ) -> Result<Arc<super::super::TailscaleConfig>> {
        ensure!(
            self.matches_scope(owner, config)?,
            "Prepared identity scope changed"
        );
        self.verify(state_root)?;
        let mut candidate = config.clone();
        candidate.attach_registered_identity(Arc::clone(&self.identity))?;
        self.verify(state_root)?;
        Ok(Arc::new(candidate))
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::runtime::outbound::tailscale) struct FileGuard {
    pub(in crate::runtime::outbound::tailscale) inode: [u64; 2],
    pub(in crate::runtime::outbound::tailscale) length: u64,
    pub(in crate::runtime::outbound::tailscale) sha256: String,
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::runtime::editor_storage::tests::Fixture;
    use crate::runtime::outbound::tailscale::{config_from_profile, registry};
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt};

    pub(crate) fn assert_unadmitted(
        config: &super::super::super::TailscaleConfig,
        directories: &crate::runtime::RuntimeDirectories,
    ) {
        assert!(config.state_directory(directories).is_err());
        assert!(
            config
                .registered_identity
                .as_ref()
                .unwrap()
                .acquire_writer()
                .is_err()
        );
    }

    fn private_write(path: &Path, bytes: &[u8]) {
        std::fs::write(path, bytes).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    #[tokio::test]
    async fn previous_runtime_handoff_preserves_all_compiled_bindings_only_for_pinned_relocation() {
        let fixture = Fixture::new();
        let (mut storage, identity, mut staged, _, owner, text) =
            super::super::tests::prepared_fixture(&fixture).await;
        let profile =
            crate::profile::parse_str(&text, &crate::profile::ParseOptions::default()).unwrap();
        let config = config_from_profile(&profile, "mock-tailnet").unwrap();
        registry::tests::install_fixture(
            &owner,
            &config,
            &fixture.active.state_dir,
            &"2".repeat(32),
        );
        let first = config
            .with_registered_identity(&owner, &fixture.active.state_dir)
            .unwrap();
        let second = config
            .with_registered_identity(&owner, &fixture.active.state_dir)
            .unwrap();
        assert!(!Arc::ptr_eq(
            first.registered_identity.as_ref().unwrap(),
            second.registered_identity.as_ref().unwrap()
        ));
        let old_directory = first.state_directory(&fixture.active).unwrap();
        let late_identity = registry::resolve(&owner, &config, &fixture.active.state_dir)
            .unwrap()
            .unwrap();
        let other_root = fixture.parent.join("other-state");
        crate::runtime::directories::ensure_private_directory(&other_root).unwrap();
        registry::tests::install_fixture(&owner, &config, &other_root, &"2".repeat(32));
        let other = config
            .with_registered_identity(&owner, &other_root)
            .unwrap();
        let scope = hex::encode(identity.scope_digest());
        let transaction = "1".repeat(32);
        let mut registration =
            Registration::create(&fixture.active.state_dir, &scope, &transaction).unwrap();
        registration.populate(&staged).unwrap();
        registration.publish().unwrap();
        let mut late_config = config.as_ref().clone();
        assert!(
            late_config
                .attach_registered_identity(Arc::new(late_identity))
                .is_err()
        );
        let prepared = registration
            .prepare_runtime_binding(&owner, &config, &fixture.active.state_dir)
            .unwrap();
        let candidate = prepared
            .bind(&owner, &config, &fixture.active.state_dir)
            .unwrap();
        let handoff = registration.prepare_previous_runtime_handoff().unwrap();
        assert_eq!(handoff.binding_count(), 2);
        assert!(registration.prepare_previous_runtime_handoff().is_err());
        let registry_dir = fixture.active.state_dir.join("tailscale/registry-v1");
        let public = registry_dir.join(format!("{scope}.json"));
        let pending = registry_dir.join(format!(".{scope}.pending"));
        let retired = registry_dir.join(format!(".{scope}.{transaction}.retired"));
        let old_bytes = std::fs::read(&public).unwrap();
        let replacement_bytes = std::fs::read(&pending).unwrap();
        std::fs::rename(&public, &retired).unwrap();
        std::fs::rename(&pending, &public).unwrap();
        handoff.verify().unwrap();
        std::fs::rename(&retired, &pending).unwrap();
        handoff.verify().unwrap();
        assert_eq!(
            first.state_directory(&fixture.active).unwrap(),
            old_directory
        );
        std::fs::rename(&pending, &retired).unwrap();
        for old in [&first, &second] {
            assert_eq!(old.state_directory(&fixture.active).unwrap(), old_directory);
            drop(
                old.registered_identity
                    .as_ref()
                    .unwrap()
                    .acquire_writer()
                    .unwrap(),
            );
        }
        assert!(candidate.state_directory(&fixture.active).is_err());
        assert!(
            config
                .with_registered_identity(&owner, &fixture.active.state_dir)
                .is_err()
        );
        other
            .registered_identity
            .as_ref()
            .unwrap()
            .state_directory(&other_root)
            .unwrap();
        for path in [&retired, &public] {
            let held = path.with_extension("held");
            std::fs::rename(path, &held).unwrap();
            private_write(path, &std::fs::read(&held).unwrap());
            assert!(handoff.verify().is_err());
            assert!(first.state_directory(&fixture.active).is_err());
            std::fs::remove_file(path).unwrap();
            std::fs::rename(held, path).unwrap();
            handoff.verify().unwrap();
        }
        assert_eq!(std::fs::read(&retired).unwrap(), old_bytes);
        assert_eq!(std::fs::read(&public).unwrap(), replacement_bytes);
        drop(handoff);
        assert!(first.state_directory(&fixture.active).is_err());
        std::fs::rename(&public, &pending).unwrap();
        std::fs::rename(&retired, &public).unwrap();
        assert_eq!(
            first.state_directory(&fixture.active).unwrap(),
            old_directory
        );
        let handoff = registration.prepare_previous_runtime_handoff().unwrap();
        assert_eq!(handoff.binding_count(), 2);
        registration.rollback().unwrap();
        assert!(handoff.verify().is_err());
        assert_eq!(
            second.state_directory(&fixture.active).unwrap(),
            old_directory
        );
        drop(handoff);
        registration.discard().unwrap();
        staged.discard().unwrap();
        drop(identity);
        storage.cleanup().unwrap();
    }

    #[tokio::test]
    async fn provisional_registration_preserves_live_identity_and_legacy_selection() {
        for previous in [true, false] {
            let fixture = Fixture::new();
            let (mut storage, identity, mut staged, _, owner, text) =
                super::super::tests::prepared_fixture(&fixture).await;
            let profile =
                crate::profile::parse_str(&text, &crate::profile::ParseOptions::default()).unwrap();
            let config = config_from_profile(&profile, "mock-tailnet").unwrap();
            if previous {
                registry::tests::install_fixture(
                    &owner,
                    &config,
                    &fixture.active.state_dir,
                    &"2".repeat(32),
                );
            }
            let active = config
                .with_registered_identity(&owner, &fixture.active.state_dir)
                .unwrap();
            let original_directory = active.state_directory(&fixture.active).unwrap();
            let original_key = active.history_fingerprint();
            let writer = active
                .registered_identity
                .as_ref()
                .map(|identity| identity.acquire_writer())
                .transpose()
                .unwrap();
            let scope = hex::encode(identity.scope_digest());
            let mut registration =
                Registration::create(&fixture.active.state_dir, &scope, &"1".repeat(32)).unwrap();
            registration.populate(&staged).unwrap();
            registration.publish().unwrap();
            assert_eq!(
                active.state_directory(&fixture.active).unwrap(),
                original_directory
            );
            assert!(
                config
                    .with_registered_identity(&owner, &fixture.active.state_dir)
                    .is_err()
            );
            drop(writer);
            if let Some(identity) = &active.registered_identity {
                drop(identity.acquire_writer().unwrap());
            }
            let prepared = registration
                .prepare_runtime_binding(&owner, &config, &fixture.active.state_dir)
                .unwrap();
            let candidate = prepared
                .bind(&owner, &config, &fixture.active.state_dir)
                .unwrap();
            assert_ne!(candidate.history_fingerprint(), original_key);
            assert!(candidate.state_directory(&fixture.active).is_err());
            let directory = fixture
                .active
                .state_dir
                .join("tailscale/registered-v1")
                .join(&registration.id);
            let marker = directory.join("spike-pending-publication");
            let held = directory.join("mock-held-marker");
            std::fs::rename(&marker, &held).unwrap();
            assert!(candidate.state_directory(&fixture.active).is_err());
            assert!(
                candidate
                    .registered_identity
                    .as_ref()
                    .unwrap()
                    .acquire_writer()
                    .is_err()
            );
            assert!(!directory.join("spike-writer.lock").exists());
            assert!(prepared.verify(&fixture.active.state_dir).is_err());
            std::fs::rename(&held, &marker).unwrap();
            prepared.verify(&fixture.active.state_dir).unwrap();
            registration.rollback().unwrap();
            registration.discard().unwrap();
            assert_eq!(
                active.state_directory(&fixture.active).unwrap(),
                original_directory
            );
            let reloaded = config
                .with_registered_identity(&owner, &fixture.active.state_dir)
                .unwrap();
            assert_eq!(reloaded.history_fingerprint(), original_key);
            staged.discard().unwrap();
            drop(identity);
            storage.cleanup().unwrap();
        }
    }

    #[tokio::test]
    async fn private_preparation_rejects_foreign_public_selection_without_overwriting_it() {
        for previous in [false, true] {
            let fixture = Fixture::new();
            let (mut storage, identity, mut staged, _, owner, text) =
                super::super::tests::prepared_fixture(&fixture).await;
            let profile =
                crate::profile::parse_str(&text, &crate::profile::ParseOptions::default()).unwrap();
            let config = config_from_profile(&profile, "mock-tailnet").unwrap();
            if previous {
                registry::tests::install_fixture(
                    &owner,
                    &config,
                    &fixture.active.state_dir,
                    &"2".repeat(32),
                );
            }
            let scope = hex::encode(identity.scope_digest());
            let mut registration =
                Registration::create(&fixture.active.state_dir, &scope, &"1".repeat(32)).unwrap();
            registration.populate(&staged).unwrap();
            registration.publish().unwrap();
            let prepared = registration
                .prepare_runtime_binding(&owner, &config, &fixture.active.state_dir)
                .unwrap();
            let public = fixture
                .active
                .state_dir
                .join("tailscale/registry-v1")
                .join(format!("{scope}.json"));
            let held = public.with_extension("mock-held");
            if previous {
                std::fs::rename(&public, &held).unwrap();
            }
            let foreign = serde_json::to_vec(&Record {
                version: 1,
                scope,
                identity: "3".repeat(32),
            })
            .unwrap();
            private_write(&public, &foreign);
            assert!(registration.verify().is_err());
            assert!(prepared.verify(&fixture.active.state_dir).is_err());
            assert!(registration.rollback().is_err());
            assert!(registration.discard().is_err());
            assert_eq!(std::fs::read(&public).unwrap(), foreign);
            std::fs::remove_file(&public).unwrap();
            if previous {
                std::fs::rename(&held, &public).unwrap();
            }
            prepared.verify(&fixture.active.state_dir).unwrap();
            registration.rollback().unwrap();
            registration.discard().unwrap();
            staged.discard().unwrap();
            drop(identity);
            storage.cleanup().unwrap();
        }
    }

    #[tokio::test]
    async fn registration_preserves_previous_record_and_blocks_pending_activation() {
        for previous_mode in [None, Some(0o600), Some(0o400)] {
            let previous = previous_mode.is_some();
            let fixture = Fixture::new();
            let (mut storage, identity, mut staged, _, owner, _) =
                super::super::tests::prepared_fixture(&fixture).await;
            let scope = hex::encode(identity.scope_digest());
            let tail = fixture.active.state_dir.join("tailscale");
            let record = tail.join("registry-v1").join(format!("{scope}.json"));
            let old_id = "2".repeat(32);
            let old_state = tail
                .join("registered-v1")
                .join(&old_id)
                .join("tailscaled.state");
            let mut old_inode = None;
            if previous {
                crate::runtime::directories::ensure_private_directory(record.parent().unwrap())
                    .unwrap();
                crate::runtime::directories::ensure_private_directory(old_state.parent().unwrap())
                    .unwrap();
                private_write(&old_state, b"mock-old-state");
                private_write(
                    &record,
                    &serde_json::to_vec(&Record {
                        version: 1,
                        scope: scope.clone(),
                        identity: old_id.clone(),
                    })
                    .unwrap(),
                );
                std::fs::set_permissions(
                    &record,
                    std::fs::Permissions::from_mode(previous_mode.unwrap()),
                )
                .unwrap();
                old_inode = Some(std::fs::metadata(&record).unwrap().ino());
            }
            let mut registration =
                Registration::create(&fixture.active.state_dir, &scope, &"1".repeat(32)).unwrap();
            assert!(
                Registration::create(&fixture.active.state_dir, &scope, &"3".repeat(32)).is_err()
            );
            registration.populate(&staged).unwrap();
            let checkpoint = registration.checkpoint().unwrap();
            registration.verify_checkpoint(&checkpoint).unwrap();
            assert_eq!(
                checkpoint.state.sha256,
                staged
                    .publication_guard(&fixture.active.state_dir)
                    .unwrap()
                    .sha256
            );
            assert_eq!(record.exists(), previous);
            registration.publish().unwrap();
            registration.publish().unwrap();
            registration.verify_checkpoint(&checkpoint).unwrap();
            assert_eq!(record.exists(), previous);
            let pending = record.parent().unwrap().join(format!(".{scope}.pending"));
            let published: Record =
                serde_json::from_slice(&std::fs::read(&pending).unwrap()).unwrap();
            assert_eq!(published.identity, registration.id);
            let config = config_from_profile(
                &crate::profile::parse_str(
                    &std::fs::read_to_string(&owner).unwrap(),
                    &crate::profile::ParseOptions::default(),
                )
                .unwrap(),
                "mock-tailnet",
            )
            .unwrap();
            assert!(registry::resolve(&owner, &config, &fixture.active.state_dir).is_err());
            let prepared = registration
                .prepare_runtime_binding(&owner, &config, &fixture.active.state_dir)
                .unwrap();
            let candidate = prepared
                .bind(&owner, &config, &fixture.active.state_dir)
                .unwrap();
            assert_ne!(
                candidate.history_fingerprint(),
                config.history_fingerprint()
            );
            assert!(candidate.state_directory(&fixture.active).is_err());
            assert!(
                candidate
                    .registered_identity
                    .as_ref()
                    .unwrap()
                    .acquire_writer()
                    .is_err()
            );
            let profile = crate::profile::parse_str(
                &std::fs::read_to_string(&owner).unwrap(),
                &crate::profile::ParseOptions::default(),
            )
            .unwrap();
            let mut table = crate::runtime::policy::PolicyTable::from_profile(&profile).unwrap();
            assert!(
                table
                    .bind_registered_tailscale_identities(&owner, &fixture.active.state_dir)
                    .is_err()
            );
            let mut table = crate::runtime::policy::PolicyTable::from_profile(&profile).unwrap();
            table
                .bind_registered_tailscale_identities_for_candidate(
                    &owner,
                    &fixture.active.state_dir,
                    Some(&prepared),
                )
                .unwrap();
            let crate::runtime::outbound::Outbound::Tailscale(bound) =
                &table.find_leaf("Local").unwrap().outbound
            else {
                panic!("expected Tailscale candidate")
            };
            assert_eq!(bound.history_fingerprint(), candidate.history_fingerprint());
            assert!(bound.state_directory(&fixture.active).is_err());
            assert!(registration.discard().is_err());
            let new_dir = tail.join("registered-v1").join(&registration.id);
            assert_eq!(
                std::fs::read(new_dir.join("tailscaled.state")).unwrap(),
                b"mock-private-state"
            );
            registration.rollback().unwrap();
            registration.rollback().unwrap();
            assert!(
                prepared
                    .bind(&owner, &config, &fixture.active.state_dir)
                    .is_err()
            );
            if previous {
                assert_eq!(
                    std::fs::metadata(&record).unwrap().ino(),
                    old_inode.unwrap()
                );
                assert_eq!(
                    std::fs::metadata(&record).unwrap().mode() & 0o7777,
                    previous_mode.unwrap()
                );
                assert_eq!(std::fs::read(&old_state).unwrap(), b"mock-old-state");
            } else {
                assert!(!record.exists());
            }
            assert!(registry::resolve(&owner, &config, &fixture.active.state_dir).is_err());
            registration.discard().unwrap();
            registration.discard().unwrap();
            assert_eq!(
                registry::resolve(&owner, &config, &fixture.active.state_dir)
                    .unwrap()
                    .is_some(),
                previous
            );
            assert!(!new_dir.exists());
            drop(registration);
            staged.discard().unwrap();
            drop(identity);
            storage.cleanup().unwrap();
        }
    }

    #[tokio::test]
    async fn prepared_binding_rejects_scope_substitution_and_outliving_publication_owner() {
        let fixture = Fixture::new();
        let (mut storage, identity, mut staged, _, owner, text) =
            super::super::tests::prepared_fixture(&fixture).await;
        let config = config_from_profile(
            &crate::profile::parse_str(&text, &crate::profile::ParseOptions::default()).unwrap(),
            "mock-tailnet",
        )
        .unwrap();
        let scope = hex::encode(identity.scope_digest());
        let mut registration =
            Registration::create(&fixture.active.state_dir, &scope, &"1".repeat(32)).unwrap();
        registration.populate(&staged).unwrap();
        assert!(
            registration
                .prepare_runtime_binding(&owner, &config, &fixture.active.state_dir)
                .is_err()
        );
        registration.publish().unwrap();
        let prepared = registration
            .prepare_runtime_binding(&owner, &config, &fixture.active.state_dir)
            .unwrap();
        let other_owner = fixture.parent.join("Other.conf");
        private_write(&other_owner, text.as_bytes());
        assert!(
            prepared
                .bind(&other_owner, &config, &fixture.active.state_dir)
                .is_err()
        );
        for (changed, section) in [
            (
                text.replace("control.example.test", "other-control.example.test"),
                "mock-tailnet",
            ),
            (
                text.replace("mock-tailnet", "other-tailnet"),
                "other-tailnet",
            ),
            (
                text.replace("interactive-login=true", "auth-key=mock-key"),
                "mock-tailnet",
            ),
        ] {
            let profile =
                crate::profile::parse_str(&changed, &crate::profile::ParseOptions::default())
                    .unwrap();
            let changed = config_from_profile(&profile, section).unwrap();
            assert!(
                prepared
                    .bind(&owner, &changed, &fixture.active.state_dir)
                    .is_err()
            );
        }
        let other_root = fixture.parent.join("other-state");
        crate::runtime::directories::ensure_private_directory(&other_root).unwrap();
        assert!(prepared.bind(&owner, &config, &other_root).is_err());
        let copied = prepared
            .bind(&owner, &config, &fixture.active.state_dir)
            .unwrap();
        assert!(
            prepared
                .bind(&owner, &copied, &fixture.active.state_dir)
                .is_err()
        );
        drop(registration);
        assert!(
            prepared
                .bind(&owner, &config, &fixture.active.state_dir)
                .is_err()
        );
        assert!(prepared.verify(&fixture.active.state_dir).is_err());
        assert!(copied.state_directory(&fixture.active).is_err());
        assert!(Registration::create(&fixture.active.state_dir, &scope, &"2".repeat(32)).is_err());
        // The fixture owns pending artifacts; dropping authority never cleans them.
        assert!(
            fixture
                .active
                .state_dir
                .join("tailscale/registry-v1")
                .join(format!(".{scope}.pending"))
                .exists()
        );
        staged.discard().unwrap();
        drop(identity);
        storage.cleanup().unwrap();
    }

    #[tokio::test]
    async fn registration_rejects_foreign_record_state_marker_and_directory_changes() {
        for changed in ["record", "state", "marker", "mode", "hardlink", "directory"] {
            let fixture = Fixture::new();
            let (mut storage, identity, mut staged, _, owner, text) =
                super::super::tests::prepared_fixture(&fixture).await;
            let scope = hex::encode(identity.scope_digest());
            let mut registration =
                Registration::create(&fixture.active.state_dir, &scope, &"1".repeat(32)).unwrap();
            registration.populate(&staged).unwrap();
            registration.publish().unwrap();
            let config = config_from_profile(
                &crate::profile::parse_str(&text, &crate::profile::ParseOptions::default())
                    .unwrap(),
                "mock-tailnet",
            )
            .unwrap();
            let prepared = registration
                .prepare_runtime_binding(&owner, &config, &fixture.active.state_dir)
                .unwrap();
            let tail = fixture.active.state_dir.join("tailscale");
            let record = tail.join("registry-v1").join(format!(".{scope}.pending"));
            let directory = tail.join("registered-v1").join(&registration.id);
            let target = match changed {
                "record" => record.clone(),
                "marker" => directory.join("spike-pending-publication"),
                _ => directory.join("tailscaled.state"),
            };
            let held = target.with_extension("held");
            let bytes = std::fs::read(&target).unwrap();
            let directory_mode = std::fs::metadata(&directory).unwrap().mode();
            match changed {
                "mode" => std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644))
                    .unwrap(),
                "hardlink" => std::fs::hard_link(&target, &held).unwrap(),
                "directory" => {
                    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o755))
                        .unwrap()
                }
                _ => {
                    std::fs::rename(&target, &held).unwrap();
                    private_write(&target, &bytes);
                }
            }
            assert!(registration.verify().is_err(), "accepted {changed}");
            assert!(
                prepared
                    .bind(&owner, &config, &fixture.active.state_dir)
                    .is_err(),
                "compiled {changed}"
            );
            assert!(registration.rollback().is_err(), "restored over {changed}");
            assert!(registration.discard().is_err(), "discarded {changed}");
            assert_eq!(std::fs::read(&target).unwrap(), bytes);
            match changed {
                "mode" => std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600))
                    .unwrap(),
                "hardlink" => std::fs::remove_file(&held).unwrap(),
                "directory" => std::fs::set_permissions(
                    &directory,
                    std::fs::Permissions::from_mode(directory_mode),
                )
                .unwrap(),
                _ => {
                    std::fs::remove_file(&target).unwrap();
                    std::fs::rename(&held, &target).unwrap();
                }
            }
            prepared.verify(&fixture.active.state_dir).unwrap();
            let state = directory.join("tailscaled.state");
            let state_bytes = std::fs::read(&state).unwrap();
            std::fs::write(&state, b"mock-altered-state").unwrap();
            assert!(prepared.verify(&fixture.active.state_dir).is_err());
            std::fs::write(&state, state_bytes).unwrap();
            prepared.verify(&fixture.active.state_dir).unwrap();
            registration.rollback().unwrap();
            registration.discard().unwrap();
            drop(registration);
            staged.discard().unwrap();
            drop(identity);
            storage.cleanup().unwrap();
        }
    }

    #[tokio::test]
    async fn registration_cleanup_retries_partial_retirement_and_never_removes_foreign_entries() {
        let fixture = Fixture::new();
        let (mut storage, identity, mut staged, _, _, _) =
            super::super::tests::prepared_fixture(&fixture).await;
        let scope = hex::encode(identity.scope_digest());
        let mut registration =
            Registration::create(&fixture.active.state_dir, &scope, &"1".repeat(32)).unwrap();
        registration.populate(&staged).unwrap();
        let directory = fixture
            .active
            .state_dir
            .join("tailscale/registered-v1")
            .join(&registration.id);
        let foreign = directory.join("mock-foreign-marker");
        private_write(&foreign, b"mock-preserve");
        assert!(registration.discard().is_err());
        assert_eq!(std::fs::read(&foreign).unwrap(), b"mock-preserve");
        registration.rollback().unwrap();
        std::fs::remove_file(&foreign).unwrap();
        registration.discard().unwrap();
        assert!(!directory.exists());
        drop(registration);
        staged.discard().unwrap();
        drop(identity);
        storage.cleanup().unwrap();
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::runtime::outbound::tailscale) struct RegistrationGuard {
    pub(in crate::runtime::outbound::tailscale) transaction: String,
    pub(in crate::runtime::outbound::tailscale) storage_inode: [u64; 2],
    pub(in crate::runtime::outbound::tailscale) scope: String,
    pub(in crate::runtime::outbound::tailscale) identity: String,
    pub(in crate::runtime::outbound::tailscale) directory_inode: [u64; 2],
    pub(in crate::runtime::outbound::tailscale) directory_mode: u32,
    pub(in crate::runtime::outbound::tailscale) state: FileGuard,
    pub(in crate::runtime::outbound::tailscale) marker: FileGuard,
    pub(in crate::runtime::outbound::tailscale) candidate: FileGuard,
    pub(in crate::runtime::outbound::tailscale) previous: Option<FileGuard>,
}

struct File {
    name: String,
    handle: cap_std::fs::File,
    inode: [u64; 2],
    mode: u32,
    bytes: Vec<u8>,
    removed: bool,
}

impl File {
    fn create(anchor: &Anchor, name: String) -> Result<Self> {
        anchor.verify()?;
        let handle = anchor.dir.open_with(
            &name,
            cap_std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC),
        )?;
        let info = handle.metadata()?;
        Ok(Self {
            name,
            handle,
            inode: [info.dev(), info.ino()],
            mode: info.mode() & 0o7777,
            bytes: Vec::new(),
            removed: false,
        })
    }

    fn previous(anchor: &Anchor, name: String, scope: &str) -> Result<Option<Self>> {
        anchor.verify()?;
        let mut handle = match anchor.dir.open_with(
            &name,
            cap_std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC),
        ) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(anyhow!("Previous identity registry unavailable")),
        };
        let info = handle.metadata()?;
        ensure!(
            info.is_file() && info.mode() & 0o077 == 0 && info.len() > 0 && info.len() <= 1024,
            "Previous identity registry is invalid"
        );
        let mut bytes = Vec::new();
        (&mut handle).take(1025).read_to_end(&mut bytes)?;
        let record: Record = serde_json::from_slice(&bytes)
            .map_err(|_| anyhow!("Previous identity registry is invalid"))?;
        ensure!(
            record.version == 1 && record.scope == scope && hex(&record.identity, 32),
            "Previous identity registry binding is invalid"
        );
        let file = Self {
            name,
            handle,
            inode: [info.dev(), info.ino()],
            mode: info.mode() & 0o7777,
            bytes,
            removed: false,
        };
        file.verify(anchor)?;
        Ok(Some(file))
    }

    fn populate(&mut self, anchor: &Anchor, bytes: &[u8]) -> Result<()> {
        ensure!(
            self.bytes.is_empty() && !bytes.is_empty(),
            "Registration file already populated"
        );
        self.verify(anchor)?;
        while self.bytes.len() < bytes.len() {
            let count = self.handle.write(&bytes[self.bytes.len()..])?;
            ensure!(count > 0, "Registration write made no progress");
            self.bytes
                .extend_from_slice(&bytes[self.bytes.len()..self.bytes.len() + count]);
        }
        self.handle.sync_all()?;
        anchor.sync()?;
        self.verify(anchor)
    }

    fn guard(&self) -> FileGuard {
        FileGuard {
            inode: self.inode,
            length: self.bytes.len() as u64,
            sha256: hex::encode(Sha256::digest(&self.bytes)),
        }
    }

    fn verify(&self, anchor: &Anchor) -> Result<()> {
        ensure!(!self.removed, "Registration file was retired");
        anchor.verify()?;
        let safe = |info: &cap_std::fs::Metadata| {
            info.is_file()
                && info.uid() == unsafe { libc::geteuid() }
                && info.mode() & 0o7777 == self.mode
                && info.mode() & 0o077 == 0
                && info.nlink() == 1
                && [info.dev(), info.ino()] == self.inode
                && info.len() == self.bytes.len() as u64
        };
        let mut observed = anchor.dir.open_with(
            &self.name,
            cap_std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC),
        )?;
        let before = observed.metadata()?;
        ensure!(
            safe(&before) && safe(&self.handle.metadata()?),
            "Registration file changed"
        );
        let mut digest = Sha256::new();
        let mut limit = (&mut observed).take(self.bytes.len() as u64 + 1);
        let mut length = 0;
        let mut buffer = [0u8; 8192];
        loop {
            let count = limit.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            length += count;
            digest.update(&buffer[..count]);
        }
        let after = observed.metadata()?;
        ensure!(
            length == self.bytes.len()
                && <[u8; 32]>::from(digest.finalize())
                    == <[u8; 32]>::from(Sha256::digest(&self.bytes))
                && safe(&after)
                && safe(&self.handle.metadata()?)
                && safe(&anchor.dir.symlink_metadata(&self.name)?)
                && before.modified()? == after.modified()?,
            "Registration contents changed"
        );
        anchor.verify()
    }

    fn discard(&mut self, anchor: &Anchor) -> Result<()> {
        if !self.removed {
            self.verify(anchor)?;
            anchor.dir.remove_file(&self.name)?;
            self.removed = true;
        }
        anchor.sync()
    }
}

pub(super) fn hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn child(parent: &Anchor, name: &str, exclusive: bool) -> Result<Anchor> {
    parent.verify()?;
    let mut builder = DirBuilder::new();
    builder.mode(0o700);
    match parent.dir.create_dir_with(name, &builder) {
        Ok(()) => {}
        Err(error) if !exclusive && error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(_) => return Err(anyhow!("Registration directory unavailable")),
    }
    let child = parent
        .child(name)?
        .ok_or_else(|| anyhow!("Registration directory disappeared"))?;
    child.verify()?;
    parent.sync()?;
    Ok(child)
}

/// Only a live journal owner may prepare a candidate; public selection is untouched.
/// Drop releases locks but never removes unacknowledged artifacts.
pub(crate) struct Registration {
    lifetime: Arc<()>,
    anchors: Vec<Anchor>,
    lock: cap_std::fs::File,
    id: String,
    transaction: String,
    record_name: String,
    state: Option<File>,
    marker: Option<File>,
    candidate: Option<File>,
    previous: Option<File>,
    ready: bool,
    published: bool,
    restored: bool,
    cleaned: bool,
    directory_removed: bool,
    selection_exchanged: Arc<std::sync::atomic::AtomicBool>,
    save_decided: bool,
    prepared_identity: std::sync::Mutex<Option<Arc<super::super::registry::RegisteredIdentity>>>,
}

impl Registration {
    pub(in crate::runtime) fn prepare_previous_runtime_handoff(
        &self,
    ) -> Result<super::super::registry::PreviousSelectionHandoff> {
        ensure!(
            self.ready && self.published && !self.restored,
            "Registration is not ready for runtime handoff"
        );
        self.verify()?;
        let handoff = super::super::registry::PreviousSelectionHandoff::prepare(
            &self.lifetime,
            &self.guard()?,
        )?;
        self.verify()?;
        Ok(handoff)
    }

    pub(crate) fn prepare_runtime_binding(
        &self,
        owner: &Path,
        config: &super::super::TailscaleConfig,
        state_root: &Path,
    ) -> Result<PreparedIdentityBinding> {
        ensure!(
            self.ready
                && self.published
                && !self.restored
                && !self
                    .selection_exchanged
                    .load(std::sync::atomic::Ordering::Acquire),
            "Registration is not provisionally published"
        );
        self.verify()?;
        let guard = self.guard()?;
        let scope = super::super::identity::IdentityScope::new(owner, config)?;
        ensure!(
            hex::encode(scope.0) == guard.scope,
            "Prepared identity scope changed"
        );
        let mut prepared = self
            .prepared_identity
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let identity = match prepared.as_ref() {
            Some(identity) => Arc::clone(identity),
            None => {
                let identity = Arc::new(
                    super::super::registry::resolve_prepared(owner, config, state_root, &guard)?
                        .ok_or_else(|| anyhow!("Prepared identity registry missing"))?,
                );
                *prepared = Some(Arc::clone(&identity));
                identity
            }
        };
        identity.verify_prepared(state_root, &guard)?;
        self.verify()?;
        Ok(PreparedIdentityBinding {
            lifetime: Arc::downgrade(&self.lifetime),
            exchanged: Arc::downgrade(&self.selection_exchanged),
            guard,
            identity,
        })
    }

    pub(crate) fn is_ready(&self) -> bool {
        self.ready && !self.cleaned
    }
    pub(crate) fn create(state_root: &Path, scope: &str, transaction: &str) -> Result<Self> {
        ensure!(
            hex(scope, 64) && hex(transaction, 32),
            "Registration binding is invalid"
        );
        let root = Anchor::from_file(
            state_root.canonicalize()?,
            cap_std::fs::File::from_std(
                std::fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                    .open(state_root)?,
            ),
        )?;
        root.verify()?;
        let tail = child(&root, "tailscale", false)?;
        let registry = child(&tail, "registry-v1", false)?;
        let lock = registry.dir.open_with(
            "spike-publication.lock",
            cap_std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC),
        )?;
        let info = lock.metadata()?;
        let named = registry.dir.symlink_metadata("spike-publication.lock")?;
        ensure!(
            info.is_file()
                && info.uid() == unsafe { libc::geteuid() }
                && info.mode() & 0o7777 == 0o600
                && info.nlink() == 1
                && info.len() == 0
                && info.dev() == named.dev()
                && info.ino() == named.ino(),
            "Registry writer lock is unsafe"
        );
        ensure!(
            unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0,
            "Registry writer is already in use"
        );
        let record_name = format!("{scope}.json");
        let previous = File::previous(&registry, record_name.clone(), scope)?;
        ensure!(
            registry
                .dir
                .symlink_metadata(format!(".{scope}.pending"))
                .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound),
            "Previous identity preparation needs recovery"
        );
        let identities = child(&tail, "registered-v1", false)?;
        if let Some(previous) = &previous {
            let record: Record = serde_json::from_slice(&previous.bytes)
                .map_err(|_| anyhow!("Previous identity registry is invalid"))?;
            let identity = identities
                .child(&record.identity)?
                .ok_or_else(|| anyhow!("Previous registered identity missing"))?;
            identity.verify()?;
            ensure!(
                identity
                    .dir
                    .symlink_metadata("spike-pending-publication")
                    .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound),
                "Previous identity publication needs recovery"
            );
            previous.verify(&registry)?;
        }
        let id = format!("{:032x}", rand::random::<u128>());
        let identity = child(&identities, &id, true)?;
        Ok(Self {
            lifetime: Arc::new(()),
            anchors: vec![root, tail, registry, identities, identity],
            lock,
            id,
            transaction: transaction.into(),
            record_name,
            state: None,
            marker: None,
            candidate: None,
            previous,
            ready: false,
            published: false,
            restored: false,
            cleaned: false,
            directory_removed: false,
            selection_exchanged: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            save_decided: false,
            prepared_identity: std::sync::Mutex::new(None),
        })
    }

    pub(crate) fn populate(&mut self, staged: &StagedIdentity) -> Result<()> {
        ensure!(
            !self.ready && self.state.is_none() && !self.cleaned,
            "Registration already prepared"
        );
        let bytes = staged.read_verified_state()?;
        let identity = &self.anchors[4];
        self.marker = Some(File::create(identity, "spike-pending-publication".into())?);
        self.marker
            .as_mut()
            .expect("owned marker")
            .populate(identity, b"pending-v1\n")?;
        self.state = Some(File::create(identity, "tailscaled.state".into())?);
        self.state
            .as_mut()
            .expect("owned state")
            .populate(identity, &bytes)?;
        let record = Record {
            version: 1,
            scope: self.record_name.trim_end_matches(".json").into(),
            identity: self.id.clone(),
        };
        self.candidate = Some(File::create(
            &self.anchors[2],
            format!(".{}.pending", record.scope),
        )?);
        self.candidate
            .as_mut()
            .expect("owned record")
            .populate(&self.anchors[2], &serde_json::to_vec(&record)?)?;
        self.verify()?;
        self.ready = true;
        Ok(())
    }

    pub(crate) fn verify(&self) -> Result<()> {
        ensure!(!self.cleaned, "Registration was retired");
        for anchor in &self.anchors {
            anchor.verify()?;
        }
        let held = self.lock.metadata()?;
        let named = self.anchors[2]
            .dir
            .symlink_metadata("spike-publication.lock")?;
        ensure!(
            held.is_file()
                && held.uid() == unsafe { libc::geteuid() }
                && held.mode() & 0o7777 == 0o600
                && held.nlink() == 1
                && held.len() == 0
                && held.dev() == named.dev()
                && held.ino() == named.ino(),
            "Registry writer lock changed"
        );
        for file in [&self.state, &self.marker].into_iter().flatten() {
            file.verify(&self.anchors[4])?;
        }
        for file in [&self.candidate, &self.previous].into_iter().flatten() {
            file.verify(&self.anchors[2])?;
        }
        if self.previous.is_none() {
            let absent = if self
                .selection_exchanged
                .load(std::sync::atomic::Ordering::Acquire)
            {
                format!(".{}.pending", self.record_name.trim_end_matches(".json"))
            } else {
                self.record_name.clone()
            };
            ensure!(
                self.anchors[2]
                    .dir
                    .symlink_metadata(&absent)
                    .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound),
                "Registry target appeared"
            );
        }
        Ok(())
    }

    pub(super) fn checkpoint(&self) -> Result<RegistrationGuard> {
        ensure!(
            self.ready && !self.published && !self.restored,
            "Registration is not prepared"
        );
        self.guard()
    }

    fn guard(&self) -> Result<RegistrationGuard> {
        self.verify()?;
        for anchor in self.anchors.iter().rev() {
            anchor.sync()?;
        }
        let directory = self.anchors[4].dir.dir_metadata()?;
        let root = self.anchors[0].dir.dir_metadata()?;
        Ok(RegistrationGuard {
            transaction: self.transaction.clone(),
            storage_inode: [root.dev(), root.ino()],
            scope: self.record_name.trim_end_matches(".json").into(),
            identity: self.id.clone(),
            directory_inode: [directory.dev(), directory.ino()],
            directory_mode: directory.mode(),
            state: self.state.as_ref().expect("owned state").guard(),
            marker: self.marker.as_ref().expect("owned marker").guard(),
            candidate: self.candidate.as_ref().expect("owned record").guard(),
            previous: self.previous.as_ref().map(File::guard),
        })
    }

    pub(super) fn verify_checkpoint(&self, expected: &RegistrationGuard) -> Result<()> {
        ensure!(
            self.ready && !self.restored && self.guard()? == *expected,
            "Registration checkpoint changed"
        );
        Ok(())
    }

    fn verify_previous(&self) -> Result<()> {
        for anchor in &self.anchors[..4] {
            anchor.verify()?;
        }
        if let Some(previous) = &self.previous {
            previous.verify(&self.anchors[2])?;
        } else {
            ensure!(
                self.anchors[2]
                    .dir
                    .symlink_metadata(&self.record_name)
                    .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound),
                "Previous registry target changed"
            );
        }
        Ok(())
    }

    pub(super) fn publish(&mut self) -> Result<()> {
        ensure!(
            self.ready && !self.restored,
            "Registration cannot be published"
        );
        self.verify()?;
        // Preparation is visible only through a live typed binding. The public
        // record must remain unchanged until the runtime commit boundary.
        self.published = true;
        self.anchors[2].sync()?;
        self.verify()
    }

    pub(crate) fn rollback(&mut self) -> Result<()> {
        ensure!(!self.save_decided, "Saved identity cannot be rolled back");
        if !self.published {
            self.verify_previous()?;
            return self.anchors[2].sync();
        }
        self.verify()?;
        if self
            .selection_exchanged
            .load(std::sync::atomic::Ordering::Acquire)
        {
            self.restore_selection()?;
        }
        if self.published && !self.restored {
            self.restored = true;
            self.published = false;
            self.lifetime = Arc::new(());
        }
        self.anchors[2].sync()?;
        self.verify()
    }

    pub(crate) fn discard(&mut self) -> Result<()> {
        ensure!(!self.save_decided, "Saved identity cannot be discarded");
        if self.cleaned {
            return Ok(());
        }
        ensure!(!self.published, "Published registration needs rollback");
        self.verify_previous()?;
        for anchor in &self.anchors[..4] {
            anchor.verify()?;
        }
        if !self.directory_removed {
            // Never delete the previous public record; only this transaction's files.
            for file in [&mut self.state, &mut self.marker].into_iter().flatten() {
                file.discard(&self.anchors[4])?;
            }
            if let Some(candidate) = &mut self.candidate {
                candidate.discard(&self.anchors[2])?;
            }
            self.anchors[4].verify()?;
            self.anchors[3].dir.remove_dir(&self.id)?;
            self.directory_removed = true;
        }
        self.anchors[3].sync()?;
        self.cleaned = true;
        Ok(())
    }
}
