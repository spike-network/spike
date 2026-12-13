//! Retain Core copy preparations across native draft and file-transaction calls.

use super::{PreparationStore, StoreLabels, creations_json};
use crate::unlink::transaction::{CachedNamedTunnelCopyGraphSources, PreparedNamedTunnelCopySave};
use anyhow::Result;
use serde_json::{Value, json};
use std::sync::Arc;

static PREPARATIONS: PreparationStore<Preparation> = PreparationStore::new(StoreLabels {
    unavailable: "Copy store unavailable",
    full: "Too many retained tunnel copy preparations",
    exhausted: "Copy ID exhausted",
    missing: "Tunnel copy sources are no longer available",
});

enum Preparation {
    Sources(Arc<CachedNamedTunnelCopyGraphSources>),
    Save(Arc<PreparedNamedTunnelCopySave>),
}

pub(super) fn retain(prepared: CachedNamedTunnelCopyGraphSources) -> Result<Value> {
    let editor_sources = prepared.editor_sources()?;
    PREPARATIONS.insert(|id| {
        let result = json!({
            "id": id,
            "document": prepared.graph().root,
            "creations": creations_json(&prepared.graph().new_documents),
            "source_documents": prepared.source_documents(),
            "namespace_binding": prepared.namespace_binding(),
            "editor_sources": editor_sources,
        });
        (Preparation::Sources(Arc::new(prepared)), result)
    })
}

pub(super) fn sources(id: u64) -> Result<Arc<CachedNamedTunnelCopyGraphSources>> {
    PREPARATIONS.get_mapped(
        id,
        |entry| match entry {
            Preparation::Sources(sources) => Some(sources.clone()),
            Preparation::Save(_) => None,
        },
        "Tunnel copy sources are no longer available",
    )
}

pub(super) fn freeze(
    id: u64,
    sources: &Arc<CachedNamedTunnelCopyGraphSources>,
    prepared: PreparedNamedTunnelCopySave,
) -> Result<Value> {
    PREPARATIONS.replace_if(
        id,
        |entry| matches!(entry, Preparation::Sources(current) if Arc::ptr_eq(current, sources)),
        || {
            let result = prepared.preview_json(Some(id));
            (Preparation::Save(Arc::new(prepared)), result)
        },
        "Tunnel copy sources were released or already frozen",
    )
}

pub(super) fn save(id: u64) -> Result<Arc<PreparedNamedTunnelCopySave>> {
    PREPARATIONS.get_mapped(
        id,
        |entry| match entry {
            Preparation::Save(prepared) => Some(prepared.clone()),
            Preparation::Sources(_) => None,
        },
        "Tunnel copy save preparation is unavailable",
    )
}

pub(super) fn rebind(
    id: u64,
    previous: &Arc<PreparedNamedTunnelCopySave>,
    fresh: CachedNamedTunnelCopyGraphSources,
) -> Result<()> {
    PREPARATIONS.replace_if(
        id,
        |entry| matches!(entry, Preparation::Save(current) if Arc::ptr_eq(current, previous)),
        || (Preparation::Sources(Arc::new(fresh)), ()),
        "Tunnel copy save was released or already rebound",
    )
}

pub(super) fn release(id: u64) -> Result<Value> {
    PREPARATIONS.remove(id)
}
