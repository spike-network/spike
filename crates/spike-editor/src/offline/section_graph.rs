use super::{PreparationStore, StoreLabels, creations_json};
use crate::unlink::transaction::CachedProfileSectionGraphPreparation;
use anyhow::Result;
use serde_json::{Value, json};
use std::sync::Arc;

// The host releases each preparation after publication or cancellation.
static PREPARATIONS: PreparationStore<Arc<CachedProfileSectionGraphPreparation>> =
    PreparationStore::new(StoreLabels {
        unavailable: "Section graph store unavailable",
        full: "Too many retained section graph preparations",
        exhausted: "Section graph ID exhausted",
        missing: "Section graph preparation was released",
    });

pub(super) fn retain(prepared: CachedProfileSectionGraphPreparation) -> Result<Value> {
    PREPARATIONS.insert(|id| {
        let graph = prepared.graph();
        let result = json!({
            "id": id,
            "document": graph.root,
            "creations": creations_json(&graph.new_documents),
            "source_documents": prepared.source_documents(),
            "root_fingerprint": prepared.root_fingerprint(),
        });
        (Arc::new(prepared), result)
    })
}

pub(super) fn get(id: u64) -> Result<Arc<CachedProfileSectionGraphPreparation>> {
    PREPARATIONS.get(id)
}

pub(super) fn release(id: u64) -> Result<Value> {
    PREPARATIONS.remove(id)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    #[test]
    fn section_graph_requests_retain_verify_restore_and_release() {
        struct Cleanup(std::path::PathBuf, Option<u64>);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                if let Some(id) = self.1 {
                    let _ = release(id);
                }
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let directory = std::env::temp_dir().join(format!(
            "spike-graph-ffi-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        let mut fixture = Cleanup(directory.canonicalize().unwrap(), None);
        let path = fixture.0.join("Linked.conf");
        let upstream = fixture.0.join("Original.conf");
        let cache = fixture.0.join("cache");
        std::fs::create_dir(&cache).unwrap();
        let source = "[Proxy]\n#!include Original.conf #!MACOS-ONLY\n[Rule]\nFINAL,One\n";
        let original = "[Proxy]\nOne = direct\n";
        std::fs::write(&path, source).unwrap();
        std::fs::write(&upstream, original).unwrap();
        let request = |input: Value| crate::offline::request(&input.to_string());
        let routed = request(json!({"command":"prepare_cached_profile_section_unlink",
            "path":path,"cache_dir":cache,"section":{"name":"Proxy"}}))
        .unwrap();
        assert_eq!(routed["kind"], "graph");
        release(routed["graph"]["id"].as_u64().unwrap()).unwrap();
        let plan = request(json!({"command":"prepare_cached_profile_section_graph",
            "path":path,"cache_dir":cache,"section":{"name":"Proxy"}}))
        .unwrap();
        let id = plan["id"].as_u64().unwrap();
        fixture.1 = Some(id);
        assert_eq!(plan["creations"].as_array().unwrap().len(), 1);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
        assert!(
            plan["document"]["source"]
                .as_str()
                .unwrap()
                .contains("#!MACOS-ONLY")
        );
        request(json!({"command":"verify_cached_profile_section_graph","id":id})).unwrap();
        assert!(request(json!({"command":"verify_cached_profile_section_graph","id":id,"cache_handoff":true})).is_err());
        let receipt = |path: &std::path::Path| {
            let metadata = std::fs::metadata(path).unwrap();
            json!({"path":path,"identity":[metadata.dev(),metadata.ino()]})
        };
        let stage = fixture.0.join("Publication.tmp");
        std::fs::write(&stage, plan["document"]["source"].as_str().unwrap()).unwrap();
        std::fs::rename(&stage, &path).unwrap();
        let mut published = vec![receipt(&path)];
        for creation in plan["creations"].as_array().unwrap() {
            let copy = std::path::Path::new(creation["path"].as_str().unwrap());
            std::fs::write(copy, creation["source"].as_str().unwrap()).unwrap();
            published.push(receipt(copy));
        }
        let checked = request(
            json!({"command":"verify_cached_profile_section_graph","id":id,"published":published}),
        )
        .unwrap();
        assert_eq!(checked["valid"], true);
        assert!(checked["binding"].is_string());
        assert!(request(json!({"command":"verify_cached_profile_section_graph","id":id,"published":published,"restored":[]})).is_err());
        assert!(
            request(
                json!({"command":"verify_cached_profile_section_graph","id":id,"published":[]})
            )
            .is_err()
        );
        request(json!({"command":"verify_cached_profile_section_graph","id":id,"published":published,"cache_handoff":true})).unwrap();
        std::fs::write(&stage, source).unwrap();
        std::fs::rename(&stage, &path).unwrap();
        for creation in plan["creations"].as_array().unwrap() {
            std::fs::remove_file(creation["path"].as_str().unwrap()).unwrap();
        }
        request(json!({"command":"verify_cached_profile_section_graph","id":id,"restored":[receipt(&path)]})).unwrap();
        assert_eq!(std::fs::read_to_string(upstream).unwrap(), original);
        std::fs::write(&path, source.replace(" #!MACOS-ONLY", "")).unwrap();
        let routed = request(json!({"command":"prepare_cached_profile_section_unlink",
            "path":path,"cache_dir":cache,"section":{"name":"Proxy"}}))
        .unwrap();
        assert_eq!(routed["kind"], "inline");
        assert!(
            !routed["inline"]["document"]["source"]
                .as_str()
                .unwrap()
                .contains("#!include")
        );
        request(json!({"command":"release_cached_profile_section_graph","id":id})).unwrap();
        assert!(request(json!({"command":"verify_cached_profile_section_graph","id":id})).is_err());
        request(json!({"command":"release_cached_profile_section_graph","id":id})).unwrap();
    }
}
