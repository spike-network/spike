use anyhow::{Result, anyhow, ensure};
use serde_json::{Value, json};
use spike_core::runtime::profile_source_edit::ProfileSourceEditPhase;
use spike_core::runtime::profile_unlink_transaction::{
    self as graph, CachedManagedProfileGraphPreparation, ManagedLinkedCacheReceipt,
};
use std::collections::BTreeMap;
use std::sync::{Arc, LazyLock, Mutex};

static PREPARATIONS: LazyLock<Mutex<Preparations>> = LazyLock::new(Mutex::default);

#[derive(Default)]
struct Preparations {
    next: u64,
    entries: BTreeMap<u64, Arc<tokio::sync::Mutex<Preparation>>>,
}

pub(super) struct Preparation {
    plan: CachedManagedProfileGraphPreparation,
    receipt: Option<ManagedLinkedCacheReceipt>,
}

pub(super) fn retain(plan: CachedManagedProfileGraphPreparation) -> Result<Value> {
    let mut store = PREPARATIONS
        .lock()
        .map_err(|_| anyhow!("Managed graph store unavailable"))?;
    ensure!(store.entries.len() < 8, "Too many retained managed graphs");
    let id = store
        .next
        .checked_add(1)
        .ok_or_else(|| anyhow!("Managed graph ID exhausted"))?;
    let result = json!({
        "id": id,
        "document": {"path": plan.target(), "source": plan.source()},
        "creations": plan.creations().iter().map(|document| json!({"path": document.path, "source": document.source})).collect::<Vec<_>>(),
    });
    store.next = id;
    store.entries.insert(
        id,
        Arc::new(tokio::sync::Mutex::new(Preparation {
            plan,
            receipt: None,
        })),
    );
    Ok(result)
}

pub(super) fn get(id: u64) -> Result<Arc<tokio::sync::Mutex<Preparation>>> {
    PREPARATIONS
        .lock()
        .map_err(|_| anyhow!("Managed graph store unavailable"))?
        .entries
        .get(&id)
        .cloned()
        .ok_or_else(|| anyhow!("Managed graph preparation was released"))
}

pub(super) fn release(id: u64) -> Result<Value> {
    PREPARATIONS
        .lock()
        .map_err(|_| anyhow!("Managed graph store unavailable"))?
        .entries
        .remove(&id);
    Ok(json!({"released": true}))
}

impl Preparation {
    pub(super) async fn commit(
        &mut self,
        published: &[spike_core::runtime::profile_source_edit::PublishedProfileSource],
    ) -> Result<Value> {
        if self.receipt.is_none() {
            // Retain the receipt before any further await: committed cache
            // state must remain available for later cleanup verification.
            self.receipt = Some(
                Box::pin(graph::commit_cached_managed_profile_graph(
                    &self.plan, published,
                ))
                .await?,
            );
        }
        let receipt = self
            .receipt
            .as_ref()
            .ok_or_else(|| anyhow!("Managed cache receipt is missing"))?;
        graph::verify_cached_managed_profile_graph_cache_handoff(
            &self.plan,
            receipt,
            ProfileSourceEditPhase::Published(published),
        )
        .await?;
        Ok(
            json!({"binding": receipt.candidate_binding(), "original_binding": receipt.original_binding(), "cache_changed": receipt.cache_changed()}),
        )
    }

    pub(super) async fn verify(&self, phase: ProfileSourceEditPhase<'_>) -> Result<Value> {
        if let Some(receipt) = &self.receipt {
            let published = matches!(phase, ProfileSourceEditPhase::Published(_));
            graph::verify_cached_managed_profile_graph_cache_handoff(&self.plan, receipt, phase)
                .await?;
            let binding = if published {
                receipt.candidate_binding()
            } else {
                receipt.original_binding()
            };
            Ok(json!({"valid": true, "binding": binding}))
        } else {
            graph::verify_cached_managed_profile_graph_phase(&self.plan, phase).await?;
            Ok(json!({"valid": true}))
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::MetadataExt;

    struct Fixture(std::path::PathBuf, Option<u64>);

    impl Drop for Fixture {
        fn drop(&mut self) {
            if let Some(id) = self.1 {
                let _ = release(id);
            }
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn request(input: Value) -> Result<Value> {
        super::super::request(&input.to_string())
    }

    #[test]
    fn managed_graph_requests_commit_missing_and_existing_cache_and_verify_cleanup() {
        verify_requests(true);
    }

    #[test]
    fn managed_graph_requests_keep_independent_copy_without_seed_cache() {
        verify_requests(false);
    }

    fn verify_requests(synchronized: bool) {
        let directory = std::env::temp_dir().join(format!(
            "spike-managed-graph-ffi-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        let mut fixture = Fixture(directory.canonicalize().unwrap(), None);
        let path = fixture.0.join("Original.conf");
        let cache = fixture.0.join("cache");
        let target = directory.join("Copy.conf");
        std::fs::create_dir(&cache).unwrap();
        let source = "#!MANAGED-CONFIG https://profiles.example.test/managed\n[General]\n#!include Child.conf #!MACOS-ONLY\n[Proxy]\n#!include Child.conf #!IOS-ONLY\n[Rule]\nFINAL,One\n";
        std::fs::write(&path, source).unwrap();
        std::fs::write(
            fixture.0.join("Child.conf"),
            "[General]\nloglevel = info\n[Proxy]\nOne = direct\n",
        )
        .unwrap();
        for round in 0..if synchronized { 2 } else { 1 } {
            let checked = request(
                json!({"command":"validate_cached_document", "path":path, "cache_dir":cache}),
            )
            .unwrap();
            let input = json!({"command":"prepare_cached_managed_profile_graph", "target":target,
                "request":{"path":path,"cache_dir":cache,"sections":if synchronized { json!([{"name":"Proxy"}]) } else { json!([]) },
                "editable_sections":[{"name":"General"}],"expected_binding":checked["binding"]}});
            let mut stale = input.clone();
            stale["request"]["expected_binding"] = json!("stale");
            assert!(request(stale).is_err());
            let plan = request(input).unwrap();
            let id = plan["id"].as_u64().unwrap();
            fixture.1 = Some(id);
            request(json!({"command":"verify_cached_managed_profile_graph", "id":id})).unwrap();
            assert!(
                request(
                    json!({"command":"commit_cached_managed_profile_graph", "id":id,"published":[]})
                )
                .is_err()
            );
            let files = plan["creations"]
                .as_array()
                .unwrap()
                .iter()
                .chain(std::iter::once(&plan["document"]));
            let mut published = Vec::new();
            for document in files {
                let destination = std::path::PathBuf::from(document["path"].as_str().unwrap());
                let mut file = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&destination)
                    .unwrap();
                file.write_all(document["source"].as_str().unwrap().as_bytes())
                    .unwrap();
                file.sync_all().unwrap();
                let metadata = file.metadata().unwrap();
                published
                    .push(json!({"path":destination,"identity":[metadata.dev(),metadata.ino()]}));
            }
            request(json!({"command":"verify_cached_managed_profile_graph","id":id,"published":published})).unwrap();
            let committed = request(json!({"command":"commit_cached_managed_profile_graph","id":id,"published":published})).unwrap();
            assert_eq!(committed["cache_changed"], synchronized && round == 0);
            assert_eq!(request(json!({"command":"commit_cached_managed_profile_graph","id":id,"published":published})).unwrap(), committed);
            assert_eq!(request(json!({"command":"verify_cached_managed_profile_graph","id":id,"published":published})).unwrap()["binding"], committed["binding"]);
            assert!(
                request(
                    json!({"command":"verify_cached_managed_profile_graph","id":id,"restored":[]})
                )
                .is_err()
            );
            assert!(request(json!({"command":"verify_cached_managed_profile_graph","id":id,"published":published,"restored":[]})).is_err());
            for file in &published {
                std::fs::remove_file(file["path"].as_str().unwrap()).unwrap();
            }
            assert_eq!(
                request(
                    json!({"command":"verify_cached_managed_profile_graph","id":id,"restored":[]})
                )
                .unwrap()["binding"],
                committed["original_binding"]
            );
            assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
            request(json!({"command":"release_cached_managed_profile_graph","id":id})).unwrap();
            assert!(
                request(json!({"command":"verify_cached_managed_profile_graph","id":id})).is_err()
            );
            request(json!({"command":"release_cached_managed_profile_graph","id":id})).unwrap();
            fixture.1 = None;
        }
    }
}
