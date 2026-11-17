//! Private save transport; Core retains all ownership and semantics.

use anyhow::{Result, anyhow, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use spike_core::runtime::editor::profile_section_preview::{
    EditorKeystoreDraft, EditorProxySaveDraft,
};
use spike_core::runtime::{
    ControlPlane, EditorControl, EditorTailscaleCandidateFile, EditorTailscaleSaveRejection,
};
use std::sync::Arc;

#[derive(Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum Operation {
    StageIdentity {
        owner: String,
        id: String,
    },
    PreparePreview {
        owner: String,
        id: String,
        node: Box<EditorProxySaveDraft>,
        keystore: Option<EditorKeystoreDraft>,
        acknowledge_shared_references: bool,
    },
    PreparePublication {
        owner: String,
        id: String,
        preview_id: String,
    },
    PrepareCopyPreview {
        owner: String,
        id: String,
        node: Box<
            spike_core::runtime::editor::named_tunnel_proxy_sources::BoundNamedTunnelProxyDraft,
        >,
        keystore: Option<EditorKeystoreDraft>,
        acknowledge_shared_references: bool,
    },
    PrepareCopyFiles {
        owner: String,
        id: String,
        preview_id: String,
        creations: Vec<EditorTailscaleCandidateFile>,
        candidates: Vec<EditorTailscaleCandidateFile>,
        restores: Vec<EditorTailscaleCandidateFile>,
    },
    BeginCopyFiles {
        owner: String,
        id: String,
        preview_id: String,
        publication_id: String,
        receipt_id: String,
    },
    SealCandidates {
        owner: String,
        id: String,
        preview_id: String,
        publication_id: String,
        files: Vec<EditorTailscaleCandidateFile>,
    },
    SealRestores {
        owner: String,
        id: String,
        preview_id: String,
        publication_id: String,
        files: Vec<EditorTailscaleCandidateFile>,
    },
    Checkpoint {
        owner: String,
        id: String,
        preview_id: String,
        publication_id: String,
        candidate_id: String,
        restore_id: String,
    },
    BeginFiles {
        owner: String,
        id: String,
        preview_id: String,
        publication_id: String,
        candidate_id: String,
        restore_id: String,
    },
    PrepareRegistration {
        owner: String,
        id: String,
        preview_id: String,
        publication_id: String,
        token: String,
    },
    PrepareCandidateRuntime {
        owner: String,
        id: String,
        preview_id: String,
        publication_id: String,
        token: String,
    },
    PrepareRuntimeCommit {
        owner: String,
        id: String,
        preview_id: String,
        publication_id: String,
        token: String,
    },
    PrepareProductionRuntime {
        owner: String,
        id: String,
        preview_id: String,
        publication_id: String,
        token: String,
        intent: String,
    },
    ExchangeRegistrationSelection {
        owner: String,
        id: String,
        preview_id: String,
        publication_id: String,
        token: String,
        intent: String,
    },
    CommitInactiveSave {
        owner: String,
        id: String,
        preview_id: String,
        publication_id: String,
        token: String,
        intent: String,
    },
    CommitCurrentSave {
        owner: String,
        id: String,
        preview_id: String,
        publication_id: String,
        token: String,
        intent: String,
    },
}

pub struct Request(Operation);

impl Serialize for Request {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Request {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        Operation::deserialize(deserializer)
            .map(Self)
            .map_err(|_| serde::de::Error::custom("Invalid editor save request"))
    }
}

impl std::fmt::Debug for Request {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("EditorPublicationRequest { .. }")
    }
}

impl Request {
    pub(super) async fn execute(self, plane: &Arc<ControlPlane>) -> Result<Value> {
        Box::pin(self.execute_inner(plane))
            .await
            .map_err(
                |error| match error.downcast_ref::<EditorTailscaleSaveRejection>() {
                    Some(rejection) => anyhow!("{rejection}"),
                    None => anyhow!("Editor save operation unavailable or changed"),
                },
            )
    }

    async fn execute_inner(self, plane: &Arc<ControlPlane>) -> Result<Value> {
        match self.0 {
            Operation::PrepareCopyPreview {
                owner,
                id,
                node,
                keystore,
                acknowledge_shared_references,
            } => {
                let preview = Box::pin(
                    EditorControl::new(plane).prepare_editor_tailscale_copy_save_preview(
                        &owner,
                        &id,
                        *node,
                        keystore,
                        acknowledge_shared_references,
                    ),
                )
                .await?;
                let prepared = preview.plan();
                let plan = prepared.plan();
                let plan = json!({"documents":plan.edit.documents,
                    "creations":plan.new_documents.iter().map(|document|
                        json!({"path":document.path,"source":document.source})).collect::<Vec<_>>(),
                    "fingerprints":prepared.fingerprints(),"section":plan.edit.section,
                    "name":plan.edit.name,"shared_references":prepared.shared_references()});
                let bytes = serde_json::to_vec(&plan)?;
                ensure!(
                    bytes.len() <= 60 * 1024 * 1024,
                    "Editor save preview exceeds its limit"
                );
                Ok(json!({"id":preview.id,"plan":plan}))
            }
            Operation::PrepareCopyFiles {
                owner,
                id,
                preview_id,
                creations,
                candidates,
                restores,
            } => {
                let (publication, receipt) = Box::pin(
                    EditorControl::new(plane).prepare_editor_tailscale_copy_files(
                        &owner,
                        &id,
                        &preview_id,
                        (creations, candidates, restores),
                    ),
                )
                .await?;
                Ok(json!({"id":publication,"receipt_id":receipt}))
            }
            Operation::BeginCopyFiles {
                owner,
                id,
                preview_id,
                publication_id,
                receipt_id,
            } => {
                let token = Box::pin(
                    EditorControl::new(plane).begin_editor_tailscale_copy_file_publication(
                        &owner,
                        &id,
                        &preview_id,
                        &publication_id,
                        &receipt_id,
                    ),
                )
                .await?;
                Ok(json!({"token":token}))
            }
            Operation::StageIdentity { owner, id } => {
                let staged = Box::pin(
                    EditorControl::new(plane).stage_editor_tailscale_identity(&owner, &id),
                )
                .await?;
                Ok(json!({"id": staged.id}))
            }
            Operation::PreparePreview {
                owner,
                id,
                node,
                keystore,
                acknowledge_shared_references,
            } => {
                let preview = Box::pin(
                    EditorControl::new(plane).prepare_editor_tailscale_save_preview(
                        &owner,
                        &id,
                        *node,
                        keystore,
                        acknowledge_shared_references,
                    ),
                )
                .await?;
                // This private document channel intentionally carries the plan;
                // task summaries and receipt responses never carry its materials.
                let bytes = serde_json::to_vec(preview.plan())?;
                ensure!(
                    bytes.len() <= 60 * 1024 * 1024,
                    "Editor save preview exceeds its limit"
                );
                let plan: Value = serde_json::from_slice(&bytes)?;
                Ok(json!({"id": preview.id, "plan": plan}))
            }
            Operation::PreparePublication {
                owner,
                id,
                preview_id,
            } => {
                let journal = Box::pin(
                    EditorControl::new(plane).prepare_editor_tailscale_publication(
                        &owner,
                        &id,
                        &preview_id,
                    ),
                )
                .await?;
                Ok(json!({"id": journal.id}))
            }
            Operation::SealCandidates {
                owner,
                id,
                preview_id,
                publication_id,
                files,
            } => {
                let receipt = Box::pin(
                    EditorControl::new(plane).seal_editor_tailscale_candidate_files(
                        &owner,
                        &id,
                        &preview_id,
                        &publication_id,
                        files,
                    ),
                )
                .await?;
                Ok(json!({"id": receipt.id}))
            }
            Operation::SealRestores {
                owner,
                id,
                preview_id,
                publication_id,
                files,
            } => {
                let receipt = Box::pin(
                    EditorControl::new(plane).seal_editor_tailscale_restore_files(
                        &owner,
                        &id,
                        &preview_id,
                        &publication_id,
                        files,
                    ),
                )
                .await?;
                Ok(json!({"id": receipt.id}))
            }
            Operation::Checkpoint {
                owner,
                id,
                preview_id,
                publication_id,
                candidate_id,
                restore_id,
            } => {
                let journal = Box::pin(
                    EditorControl::new(plane).checkpoint_editor_tailscale_publication_files(
                        &owner,
                        &id,
                        &preview_id,
                        &publication_id,
                        &candidate_id,
                        &restore_id,
                    ),
                )
                .await?;
                Ok(json!({"id": journal.id}))
            }
            Operation::BeginFiles {
                owner,
                id,
                preview_id,
                publication_id,
                candidate_id,
                restore_id,
            } => {
                let token = Box::pin(
                    EditorControl::new(plane).begin_editor_tailscale_file_publication(
                        &owner,
                        &id,
                        &preview_id,
                        &publication_id,
                        &candidate_id,
                        &restore_id,
                    ),
                )
                .await?;
                Ok(json!({"token": token}))
            }
            Operation::PrepareRegistration {
                owner,
                id,
                preview_id,
                publication_id,
                token,
            } => {
                let receipt = Box::pin(
                    EditorControl::new(plane).publish_editor_tailscale_registration(
                        &owner,
                        &id,
                        &preview_id,
                        &publication_id,
                        &token,
                    ),
                )
                .await?;
                Ok(json!({"id": receipt.id}))
            }
            Operation::PrepareCandidateRuntime {
                owner,
                id,
                preview_id,
                publication_id,
                token,
            } => {
                let receipt = Box::pin(
                    EditorControl::new(plane).prepare_editor_tailscale_candidate_runtime(
                        &owner,
                        &id,
                        &preview_id,
                        &publication_id,
                        &token,
                    ),
                )
                .await?;
                Ok(json!({"id": receipt.id}))
            }
            Operation::PrepareRuntimeCommit {
                owner,
                id,
                preview_id,
                publication_id,
                token,
            } => {
                let intent = Box::pin(
                    EditorControl::new(plane).prepare_editor_tailscale_runtime_commit(
                        &owner,
                        &id,
                        &preview_id,
                        &publication_id,
                        &token,
                    ),
                )
                .await?;
                Ok(json!({"id": intent}))
            }
            Operation::PrepareProductionRuntime {
                owner,
                id,
                preview_id,
                publication_id,
                token,
                intent,
            } => {
                let receipt = Box::pin(
                    EditorControl::new(plane).prepare_editor_tailscale_production_runtime(
                        &owner,
                        &id,
                        &preview_id,
                        &publication_id,
                        &token,
                        &intent,
                    ),
                )
                .await?;
                Ok(json!({"id": receipt.id}))
            }
            Operation::ExchangeRegistrationSelection {
                owner,
                id,
                preview_id,
                publication_id,
                token,
                intent,
            } => {
                let receipt = Box::pin(
                    EditorControl::new(plane).exchange_editor_tailscale_registration_selection(
                        &owner,
                        &id,
                        &preview_id,
                        &publication_id,
                        &token,
                        &intent,
                    ),
                )
                .await?;
                Ok(json!({"id": receipt}))
            }
            Operation::CommitInactiveSave {
                owner,
                id,
                preview_id,
                publication_id,
                token,
                intent,
            } => {
                let receipt = Box::pin(
                    EditorControl::new(plane).commit_editor_tailscale_inactive_save(
                        &owner,
                        &id,
                        &preview_id,
                        &publication_id,
                        &token,
                        &intent,
                    ),
                )
                .await?;
                Ok(json!({"id": receipt}))
            }
            Operation::CommitCurrentSave {
                owner,
                id,
                preview_id,
                publication_id,
                token,
                intent,
            } => {
                let receipt = Box::pin(
                    EditorControl::new(plane).commit_editor_tailscale_current_save(
                        &owner,
                        &id,
                        &preview_id,
                        &publication_id,
                        &token,
                        &intent,
                    ),
                )
                .await?;
                Ok(json!({"id": receipt}))
            }
        }
    }
}
