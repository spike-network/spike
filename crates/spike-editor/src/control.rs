//! Editor-facing operations on a running control plane.
//!
//! The control plane exposes a small `#[doc(hidden)]` surface for this layer;
//! everything else the editor needs is implemented here on top of it.

use crate::runtime::ControlPlane;
use std::sync::Arc;

mod editor_test;
mod profile_section_view;

pub use editor_test::EditorTestInputs;
pub use editor_test::{
    EditorDraftConfiguration, EditorDraftDependencies, EditorDraftTestRequest,
    EditorDraftTestSession, EditorDraftTestSource, EditorDraftTestTask, EditorDraftTestTaskStatus,
    EditorHttpProbeResult, EditorProtocolProbeResult, EditorUdpProbeResult,
};
pub use editor_test::{
    EditorPreparedTailscalePublication, EditorStagedTailscaleIdentity,
    EditorTailscaleAuthorizationProgress, EditorTailscaleAuthorizationRequest,
    EditorTailscaleAuthorizationSession, EditorTailscaleAuthorizationStage,
    EditorTailscaleAuthorizationTask, EditorTailscaleAuthorizationTaskStatus,
    EditorTailscaleAuthorizationTaskView, EditorTailscaleCandidateFile,
    EditorTailscaleCopyCreationCheckpoint, EditorTailscaleCopyCreationReceipt,
    EditorTailscaleCopyFileReceipt, EditorTailscaleCopySavePreview, EditorTailscaleFileReceipt,
    EditorTailscaleJournalInspection, EditorTailscaleJournalState, EditorTailscaleRestoreReceipt,
    EditorTailscaleSavePreview, EditorTailscaleSaveRejection,
};

/// Handle for editor operations. It shares the control plane it was created
/// from and holds no state of its own.
#[derive(Clone)]
pub struct EditorControl {
    plane: Arc<ControlPlane>,
}

impl EditorControl {
    pub fn new(plane: &Arc<ControlPlane>) -> Self {
        Self {
            plane: Arc::clone(plane),
        }
    }
}

impl From<Arc<ControlPlane>> for EditorControl {
    fn from(plane: Arc<ControlPlane>) -> Self {
        Self { plane }
    }
}

impl From<EditorControl> for Arc<ControlPlane> {
    fn from(control: EditorControl) -> Self {
        control.plane
    }
}

impl AsRef<ControlPlane> for EditorControl {
    fn as_ref(&self) -> &ControlPlane {
        &self.plane
    }
}
