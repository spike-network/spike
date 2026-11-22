//! Retain Core copy preparations across native draft and file-transaction calls.

use crate::profile_unlink_transaction::{
    CachedNamedTunnelCopyGraphSources, PreparedNamedTunnelCopySave,
};
use anyhow::{Result, anyhow, ensure};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::{Arc, LazyLock, Mutex};

static PREPARATIONS: LazyLock<Mutex<Preparations>> = LazyLock::new(Mutex::default);

#[derive(Default)]
struct Preparations {
    next: u64,
    entries: BTreeMap<u64, Preparation>,
}

enum Preparation {
    Sources(Arc<CachedNamedTunnelCopyGraphSources>),
    Save(Arc<PreparedNamedTunnelCopySave>),
}

pub(super) fn retain(prepared: CachedNamedTunnelCopyGraphSources) -> Result<Value> {
    let editor_sources = prepared.editor_sources()?;
    let mut store = PREPARATIONS
        .lock()
        .map_err(|_| anyhow!("Copy store unavailable"))?;
    ensure!(
        store.entries.len() < 8,
        "Too many retained tunnel copy preparations"
    );
    let id = store
        .next
        .checked_add(1)
        .ok_or_else(|| anyhow!("Copy ID exhausted"))?;
    let result = json!({
        "id":id,
        "document":prepared.graph().root,
        "creations":prepared.graph().new_documents.iter().map(|document|
            json!({"path":document.path,"source":document.source})).collect::<Vec<_>>(),
        "source_documents":prepared.source_documents(),
        "namespace_binding":prepared.namespace_binding(),
        "editor_sources":editor_sources,
    });
    store.next = id;
    store
        .entries
        .insert(id, Preparation::Sources(Arc::new(prepared)));
    Ok(result)
}

pub(super) fn sources(id: u64) -> Result<Arc<CachedNamedTunnelCopyGraphSources>> {
    let store = PREPARATIONS
        .lock()
        .map_err(|_| anyhow!("Copy store unavailable"))?;
    match store.entries.get(&id) {
        Some(Preparation::Sources(sources)) => Ok(sources.clone()),
        _ => Err(anyhow!("Tunnel copy sources are no longer available")),
    }
}

pub(super) fn freeze(
    id: u64,
    sources: &Arc<CachedNamedTunnelCopyGraphSources>,
    prepared: PreparedNamedTunnelCopySave,
) -> Result<Value> {
    let mut store = PREPARATIONS
        .lock()
        .map_err(|_| anyhow!("Copy store unavailable"))?;
    ensure!(
        matches!(store.entries.get(&id), Some(Preparation::Sources(current)) if Arc::ptr_eq(current, sources)),
        "Tunnel copy sources were released or already frozen"
    );
    let plan = prepared.plan();
    let result = json!({
        "id":id, "documents":plan.edit.documents,
        "creations":plan.new_documents.iter().map(|document|
            json!({"path":document.path,"source":document.source})).collect::<Vec<_>>(),
        "fingerprints":prepared.fingerprints(),
        "section":plan.edit.section, "name":plan.edit.name,
        "shared_references":prepared.shared_references(),
    });
    store
        .entries
        .insert(id, Preparation::Save(Arc::new(prepared)));
    Ok(result)
}

pub(super) fn save(id: u64) -> Result<Arc<PreparedNamedTunnelCopySave>> {
    let store = PREPARATIONS
        .lock()
        .map_err(|_| anyhow!("Copy store unavailable"))?;
    match store.entries.get(&id) {
        Some(Preparation::Save(prepared)) => Ok(prepared.clone()),
        _ => Err(anyhow!("Tunnel copy save preparation is unavailable")),
    }
}

pub(super) fn rebind(
    id: u64,
    previous: &Arc<PreparedNamedTunnelCopySave>,
    fresh: CachedNamedTunnelCopyGraphSources,
) -> Result<()> {
    let mut store = PREPARATIONS
        .lock()
        .map_err(|_| anyhow!("Copy store unavailable"))?;
    ensure!(
        matches!(store.entries.get(&id), Some(Preparation::Save(current)) if Arc::ptr_eq(current, previous)),
        "Tunnel copy save was released or already rebound"
    );
    store
        .entries
        .insert(id, Preparation::Sources(Arc::new(fresh)));
    Ok(())
}

pub(super) fn release(id: u64) -> Result<Value> {
    PREPARATIONS
        .lock()
        .map_err(|_| anyhow!("Copy store unavailable"))?
        .entries
        .remove(&id);
    Ok(json!({"released":true}))
}
