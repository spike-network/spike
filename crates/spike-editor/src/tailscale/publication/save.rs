//! Durable inactive-profile decisions precede irreversible identity admission.

use super::*;

impl PreparedPublication {
    pub(crate) fn has_save_decision(&self) -> bool {
        self.save_only.is_some() || self.runtime_activation.is_some()
    }
    pub(crate) fn finish_saved(&mut self) -> Result<()> {
        ensure!(
            self.save_only_complete || self.runtime_activated_ready,
            "Saved journal has no completed identity handoff"
        );
        self.discard()
    }
    pub(crate) fn commit_save_only(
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
            self.runtime_activation.is_none(),
            "Runtime activation decision already exists"
        );
        ensure!(
            self.selection_exchange_ready,
            "Save selection is not exchanged"
        );
        candidates.published_sources(plan)?;
        let prepared = self.prepared_record("Save preparation missing")?;
        let commit: RuntimeCommitRecord = serde_json::from_slice(
            self.runtime_commit
                .as_ref()
                .ok_or_else(|| anyhow!("Save intent missing"))?,
        )?;
        let exchange: SelectionExchangeRecord =
            serde_json::from_slice(self.selection_exchange.as_ref().expect("verified exchange"))?;
        let checkpoint: RegistrationCheckpoint = serde_json::from_slice(
            self.registration
                .as_ref()
                .ok_or_else(|| anyhow!("Save registration missing"))?,
        )?;
        registration.verify_checkpoint(&checkpoint.registration)?;
        registration.verify_exchanged()?;
        handoff.verify()?;
        let record = SaveOnlyRecord {
            phase: "save_only_committed".into(),
            id: self.id.clone(),
            preview: exchange.preview.clone(),
            intent: exchange.intent.clone(),
            selection_exchange_sha256: hex::encode(Sha256::digest(serde_json::to_vec(&exchange)?)),
            active_profile: active.0.to_path_buf(),
            active_revision: active.1,
        };
        recovery::validate_save_only(&prepared, &commit, &exchange, &record)?;
        self.append_journal_slot(
            JournalSlot::SaveOnly,
            &record,
            "Save decision is already bound",
            "Save decision exceeds journal limit",
            || {
                check()?;
                candidates.sync_published_sources(plan)?;
                check()?;
                registration.fence_save_rollback()
            },
        )?;
        self.write_pending_metadata()?;
        // Once this decision is durable, cancellation cannot turn it into rollback.
        self.finalize_identity_handoff(
            registration,
            handoff,
            plan,
            candidates,
            checkpoint.registration,
        )?;
        self.save_only_complete = true;
        Ok(record.intent)
    }

    pub(crate) fn commit_copy_save_only(
        &mut self,
        registration: &mut registration::Registration,
        handoff: &registration::PreviousSelectionHandoff,
        plan: &crate::unlink::transaction::PreparedNamedTunnelCopySave,
        files: (&creations::SealedCreations, &files::SealedFiles),
        active: (&Path, u64),
        check: &dyn Fn() -> Result<()>,
    ) -> Result<String> {
        let (creations, candidates) = files;
        self.with_copy_creations_synced(creations, check, |publication, guarded_check| {
            publication.commit_save_only(
                registration,
                handoff,
                &plan.replacement_file_plan(),
                candidates,
                active,
                guarded_check,
            )
        })
    }
}
