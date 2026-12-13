//! Private save transport; Core retains all ownership and semantics.

use anyhow::{Result, anyhow, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use spike_core::runtime::ControlPlane;
use spike_editor::named_tunnel::sources::BoundNamedTunnelProxyDraft;
use spike_editor::section::preview::{EditorKeystoreDraft, EditorProxySaveDraft};
use spike_editor::{EditorControl, EditorTailscaleCandidateFile, EditorTailscaleSaveRejection};
use std::sync::Arc;

const MAX_PREVIEW_BYTES: usize = 60 * 1024 * 1024;

fn bounded_preview_json(id: impl Serialize, plan_bytes: Vec<u8>) -> Result<Value> {
    ensure!(
        plan_bytes.len() <= MAX_PREVIEW_BYTES,
        "Editor save preview exceeds its limit"
    );
    let plan: Value = serde_json::from_slice(&plan_bytes)?;
    Ok(json!({ "id": id, "plan": plan }))
}

macro_rules! editor_publication_ops {
    (
        |$editor:ident, $owner:ident, $id:ident| {
            $(
                $variant:ident { $($field:ident : $ty:ty),* $(,)? }
                => $call:expr => $res:pat => $body:expr
            ),* $(,)?
        }
    ) => {
        #[derive(Serialize, Deserialize)]
        #[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
        enum Operation {
            $(
                $variant {
                    owner: String,
                    id: String,
                    $($field: $ty),*
                }
            ),*
        }

        impl Request {
            async fn execute_inner(self, plane: &Arc<ControlPlane>) -> Result<Value> {
                let $editor = EditorControl::new(plane);
                match self.0 {
                    $(
                        Operation::$variant { owner: $owner, id: $id, $($field),* } => {
                            let $res = Box::pin($call).await?;
                            $body
                        }
                    ),*
                }
            }
        }
    };
}

editor_publication_ops!(|editor, owner, id| {
    StageIdentity {}
        => editor.stage_editor_tailscale_identity(&owner, &id)
        => staged => Ok(json!({ "id": staged.id })),
    PreparePreview {
        node: Box<EditorProxySaveDraft>,
        keystore: Option<EditorKeystoreDraft>,
        acknowledge_shared_references: bool,
    }
        => editor.prepare_editor_tailscale_save_preview(
            &owner,
            &id,
            *node,
            keystore,
            acknowledge_shared_references,
        )
        // This private document channel intentionally carries the plan;
        // task summaries and receipt responses never carry its materials.
        => preview => bounded_preview_json(&preview.id, serde_json::to_vec(preview.plan())?),
    PreparePublication { preview_id: String }
        => editor.prepare_editor_tailscale_publication(&owner, &id, &preview_id)
        => journal => Ok(json!({ "id": journal.id })),
    PrepareCopyPreview {
        node: Box<BoundNamedTunnelProxyDraft>,
        keystore: Option<EditorKeystoreDraft>,
        acknowledge_shared_references: bool,
    }
        => editor.prepare_editor_tailscale_copy_save_preview(
            &owner,
            &id,
            *node,
            keystore,
            acknowledge_shared_references,
        )
        => preview => bounded_preview_json(
            &preview.id,
            serde_json::to_vec(&preview.plan().preview_json(None))?,
        ),
    PrepareCopyFiles {
        preview_id: String,
        creations: Vec<EditorTailscaleCandidateFile>,
        candidates: Vec<EditorTailscaleCandidateFile>,
        restores: Vec<EditorTailscaleCandidateFile>,
    }
        => editor.prepare_editor_tailscale_copy_files(
            &owner,
            &id,
            &preview_id,
            (creations, candidates, restores),
        )
        => (publication, receipt) => Ok(json!({ "id": publication, "receipt_id": receipt })),
    BeginCopyFiles { preview_id: String, publication_id: String, receipt_id: String }
        => editor.begin_editor_tailscale_copy_file_publication(
            &owner,
            &id,
            &preview_id,
            &publication_id,
            &receipt_id,
        )
        => token => Ok(json!({ "token": token })),
    SealCandidates {
        preview_id: String,
        publication_id: String,
        files: Vec<EditorTailscaleCandidateFile>,
    }
        => editor.seal_editor_tailscale_candidate_files(
            &owner,
            &id,
            &preview_id,
            &publication_id,
            files,
        )
        => receipt => Ok(json!({ "id": receipt.id })),
    SealRestores {
        preview_id: String,
        publication_id: String,
        files: Vec<EditorTailscaleCandidateFile>,
    }
        => editor.seal_editor_tailscale_restore_files(
            &owner,
            &id,
            &preview_id,
            &publication_id,
            files,
        )
        => receipt => Ok(json!({ "id": receipt.id })),
    Checkpoint {
        preview_id: String,
        publication_id: String,
        candidate_id: String,
        restore_id: String,
    }
        => editor.checkpoint_editor_tailscale_publication_files(
            &owner,
            &id,
            &preview_id,
            &publication_id,
            &candidate_id,
            &restore_id,
        )
        => journal => Ok(json!({ "id": journal.id })),
    BeginFiles {
        preview_id: String,
        publication_id: String,
        candidate_id: String,
        restore_id: String,
    }
        => editor.begin_editor_tailscale_file_publication(
            &owner,
            &id,
            &preview_id,
            &publication_id,
            &candidate_id,
            &restore_id,
        )
        => token => Ok(json!({ "token": token })),
    PrepareRegistration { preview_id: String, publication_id: String, token: String }
        => editor.publish_editor_tailscale_registration(
            &owner,
            &id,
            &preview_id,
            &publication_id,
            &token,
        )
        => receipt => Ok(json!({ "id": receipt.id })),
    PrepareCandidateRuntime { preview_id: String, publication_id: String, token: String }
        => editor.prepare_editor_tailscale_candidate_runtime(
            &owner,
            &id,
            &preview_id,
            &publication_id,
            &token,
        )
        => receipt => Ok(json!({ "id": receipt.id })),
    PrepareRuntimeCommit { preview_id: String, publication_id: String, token: String }
        => editor.prepare_editor_tailscale_runtime_commit(
            &owner,
            &id,
            &preview_id,
            &publication_id,
            &token,
        )
        => intent => Ok(json!({ "id": intent })),
    PrepareProductionRuntime {
        preview_id: String,
        publication_id: String,
        token: String,
        intent: String,
    }
        => editor.prepare_editor_tailscale_production_runtime(
            &owner,
            &id,
            &preview_id,
            &publication_id,
            &token,
            &intent,
        )
        => receipt => Ok(json!({ "id": receipt.id })),
    ExchangeRegistrationSelection {
        preview_id: String,
        publication_id: String,
        token: String,
        intent: String,
    }
        => editor.exchange_editor_tailscale_registration_selection(
            &owner,
            &id,
            &preview_id,
            &publication_id,
            &token,
            &intent,
        )
        => receipt => Ok(json!({ "id": receipt })),
    CommitInactiveSave {
        preview_id: String,
        publication_id: String,
        token: String,
        intent: String,
    }
        => editor.commit_editor_tailscale_inactive_save(
            &owner,
            &id,
            &preview_id,
            &publication_id,
            &token,
            &intent,
        )
        => receipt => Ok(json!({ "id": receipt })),
    CommitCurrentSave {
        preview_id: String,
        publication_id: String,
        token: String,
        intent: String,
    }
        => editor.commit_editor_tailscale_current_save(
            &owner,
            &id,
            &preview_id,
            &publication_id,
            &token,
            &intent,
        )
        => receipt => Ok(json!({ "id": receipt })),
});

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
}
