//! Current-profile decisions, committed identity admission and activation receipts.

use super::*;

impl PreparedPublication {
    pub(in crate::runtime) fn finalize_runtime_identity(
        &mut self,
        registration: &mut registration::Registration,
        handoff: &registration::PreviousSelectionHandoff,
        plan: &impl files::FilePlan,
        candidates: &files::SealedFiles,
    ) -> Result<()> {
        ensure!(
            self.runtime_activation.is_some() && self.save_only.is_none(),
            "Current activation decision missing"
        );
        self.verify()?;
        candidates.published_sources(plan)?;
        let checkpoint: RegistrationCheckpoint =
            serde_json::from_slice(self.registration.as_ref().expect("decided registration"))?;
        let permit = CommittedIdentityPermit {
            journal: SelectionExchangePermit {
                owner: std::sync::Arc::downgrade(&self.lifetime),
                anchors: self
                    .anchors
                    .iter()
                    .map(Anchor::try_clone)
                    .collect::<Result<_>>()?,
                name: self.name.clone(),
                inode: self.inode,
                bytes: self.bytes.clone(),
                registration: checkpoint.registration,
            },
        };
        registration.finalize_committed_identity(&permit, handoff)?;
        candidates.published_sources(plan)?;
        permit.verify_journal()?;
        self.runtime_identity_ready = true;
        Ok(())
    }

    pub(crate) fn record_runtime_activation(
        &mut self,
        active: &crate::runtime::snapshot::RuntimeSnapshot,
    ) -> Result<String> {
        ensure!(
            self.runtime_identity_ready,
            "Current identity handoff is incomplete"
        );
        let decision: RuntimeActivationDecisionRecord = serde_json::from_slice(
            self.runtime_activation
                .as_ref()
                .ok_or_else(|| anyhow!("Current activation decision missing"))?,
        )?;
        let record = RuntimeActivatedRecord {
            phase: "runtime_activated".into(),
            id: self.id.clone(),
            preview: decision.preview.clone(),
            intent: decision.intent.clone(),
            decision_sha256: hex::encode(Sha256::digest(serde_json::to_vec(&decision)?)),
            active_profile: active
                .profile_path
                .canonicalize()
                .map_err(|_| anyhow!("Activated profile unavailable"))?,
            active_revision: active.revision,
            candidate_profile_sha256: hex::encode(Sha256::digest(serde_json::to_vec(
                active.profile.as_ref(),
            )?)),
        };
        recovery::validate_runtime_activated(&decision, &record)?;
        let mut bytes = vec![b'\n'];
        bytes.extend(serde_json::to_vec(&record)?);
        if let Some(expected) = &self.runtime_activated {
            ensure!(expected == &bytes, "Activated runtime receipt changed");
        } else {
            ensure!(
                self.bytes.len() + bytes.len() <= MAX_JOURNAL_BYTES,
                "Activation receipt exceeds journal limit"
            );
            self.bytes.extend_from_slice(&bytes);
            self.runtime_activated = Some(bytes);
        }
        self.write_pending_metadata()?;
        self.runtime_activated_ready = true;
        Ok(record.intent)
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::runtime) fn decide_runtime_activation(
        &mut self,
        registration: &mut registration::Registration,
        handoff: &registration::PreviousSelectionHandoff,
        plan: &impl files::FilePlan,
        candidates: &files::SealedFiles,
        active: (&Path, u64),
        check: &dyn Fn() -> Result<()>,
    ) -> Result<String> {
        check()?;
        ensure!(
            self.save_only.is_none(),
            "Inactive save decision already exists"
        );
        ensure!(
            self.selection_exchange_ready,
            "Activation selection is not exchanged"
        );
        candidates.published_sources(plan)?;
        let prepared = serde_json::Deserializer::from_slice(&self.bytes)
            .into_iter::<PreparedRecord>()
            .next()
            .ok_or_else(|| anyhow!("Activation preparation missing"))??;
        let commit: RuntimeCommitRecord = serde_json::from_slice(
            self.runtime_commit
                .as_ref()
                .ok_or_else(|| anyhow!("Activation intent missing"))?,
        )?;
        let exchange: SelectionExchangeRecord =
            serde_json::from_slice(self.selection_exchange.as_ref().expect("verified exchange"))?;
        let checkpoint: RegistrationCheckpoint = serde_json::from_slice(
            self.registration
                .as_ref()
                .ok_or_else(|| anyhow!("Activation registration missing"))?,
        )?;
        registration.verify_checkpoint(&checkpoint.registration)?;
        registration.verify_exchanged()?;
        handoff.verify()?;
        let record = RuntimeActivationDecisionRecord {
            phase: "runtime_activation_decided".into(),
            id: self.id.clone(),
            preview: exchange.preview.clone(),
            intent: exchange.intent.clone(),
            selection_exchange_sha256: hex::encode(Sha256::digest(serde_json::to_vec(&exchange)?)),
            runtime_commit_sha256: hex::encode(Sha256::digest(serde_json::to_vec(&commit)?)),
            active_profile: active
                .0
                .canonicalize()
                .map_err(|_| anyhow!("Activation profile unavailable"))?,
            active_revision: active.1,
            target_revision: commit.target_revision,
            candidate_profile_sha256: commit.candidate_profile_sha256.clone(),
        };
        recovery::validate_runtime_activation_decision(&prepared, &commit, &exchange, &record)?;
        let mut bytes = vec![b'\n'];
        bytes.extend(serde_json::to_vec(&record)?);
        if let Some(expected) = &self.runtime_activation {
            ensure!(expected == &bytes, "Activation decision is already bound");
        } else {
            ensure!(
                self.bytes.len() + bytes.len() <= MAX_JOURNAL_BYTES,
                "Activation decision exceeds journal limit"
            );
            check()?;
            candidates.sync_published_sources(plan)?;
            check()?;
            registration.fence_save_rollback()?;
            self.bytes.extend_from_slice(&bytes);
            self.runtime_activation = Some(bytes);
        }
        self.write_pending_metadata()?;
        // Retain the marker and candidate-only binding. A separate completed
        // handoff must prove admission and runtime publication, not this intent.
        candidates.published_sources(plan)?;
        registration.verify_exchanged()?;
        Ok(record.intent)
    }

    pub(in crate::runtime) fn decide_copy_runtime_activation(
        &mut self,
        registration: &mut registration::Registration,
        handoff: &registration::PreviousSelectionHandoff,
        plan: &crate::runtime::editor::profile_unlink_transaction::PreparedNamedTunnelCopySave,
        files: (&creations::SealedCreations, &files::SealedFiles),
        active: (&Path, u64),
        check: &dyn Fn() -> Result<()>,
    ) -> Result<String> {
        let (creations, candidates) = files;
        check()?;
        creations.sync_published_sources()?;
        let guarded_check = || {
            check()?;
            creations.published_sources()?;
            Ok(())
        };
        let intent = self.decide_runtime_activation(
            registration,
            handoff,
            &plan.replacement_file_plan(),
            candidates,
            active,
            &guarded_check,
        )?;
        creations.published_sources()?;
        Ok(intent)
    }

    pub(in crate::runtime) fn finalize_copy_runtime_identity(
        &mut self,
        registration: &mut registration::Registration,
        handoff: &registration::PreviousSelectionHandoff,
        plan: &crate::runtime::editor::profile_unlink_transaction::PreparedNamedTunnelCopySave,
        files: (&creations::SealedCreations, &files::SealedFiles),
    ) -> Result<()> {
        let (creations, candidates) = files;
        creations.published_sources()?;
        self.finalize_runtime_identity(
            registration,
            handoff,
            &plan.replacement_file_plan(),
            candidates,
        )?;
        creations.published_sources()?;
        Ok(())
    }
}
