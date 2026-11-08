//! Retain Core copy preparations across native draft and file-transaction calls.

use anyhow::{Result, anyhow, ensure};
use serde_json::{Value, json};
use spike_core::runtime::editor::profile_unlink_transaction::{
    CachedNamedTunnelCopyGraphSources, PreparedNamedTunnelCopySave,
};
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

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;
    use std::path::{Path, PathBuf};

    struct Fixture(PathBuf, Option<u64>);
    impl Drop for Fixture {
        fn drop(&mut self) {
            if let Some(id) = self.1 {
                let _ = release(id);
            }
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn identity(path: &Path) -> Value {
        let metadata = std::fs::metadata(path).unwrap();
        json!({"path":path,"identity":[metadata.dev(),metadata.ino()]})
    }

    #[test]
    fn named_tunnel_copy_keystore_requests_confirm_publish_restore_and_retry() {
        let directory = std::env::temp_dir().join(format!(
            "spike-copy-keys-ffi-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        let mut fixture = Fixture(directory.canonicalize().unwrap(), None);
        let root = fixture.0.join("Example.conf");
        let child = fixture.0.join("Original.conf");
        let keys = fixture.0.join("Keys.conf");
        let cache = fixture.0.join("cache");
        let original = "[Proxy]\nOriginal = tailscale,section-name=Original\nShared = https,tls.example.test,443,client-cert=CA\n[Tailscale Original]\n#!include Original.conf #!IOS-ONLY\n[Keystore]\n#!include Keys.conf\n[Rule]\nFINAL,DIRECT\n";
        let key_source = "[Keystore]\nCA = type=p12,base64=bW9jaw==,password=mock-pass\n";
        std::fs::write(&root, original).unwrap();
        std::fs::write(&child, "[Tailscale Original]\nmtu = 1280\n").unwrap();
        std::fs::write(&keys, key_source).unwrap();
        let request = |value: Value| super::super::request(&value.to_string());
        let entry = spike_core::profile::proxy_profile_entries(original)
            .unwrap()
            .remove(0);
        let key = spike_core::profile::keystore_profile_entries(key_source)
            .unwrap()
            .remove(0);
        let allocated = request(json!({"command":"prepare_named_tunnel_proxy_copy", "path":root,"proxy_path":root,"cache_dir":cache,"definition":entry.definition})).unwrap();
        assert_eq!(allocated["kind"], "graph");
        let id = allocated["graph"]["id"].as_u64().unwrap();
        fixture.1 = Some(id);
        let mut draft = json!({"profile_path":root,"proxy_path":root,"expected_binding":allocated["sources"]["sources"]["binding"],
            "mutation":{"kind":"duplicate","line":entry.line,"expected_raw_line":entry.raw_line,"name":"Copy","definition":allocated["definition"]},"tunnel_sources":[]});
        let mut keystore = json!({"expected_binding":allocated["sources"]["namespace_binding"],"sources":[{"path":keys,"original":key_source,
            "mutations":[{"operation":"update","line":key.line,"expected_raw_line":key.raw_line,
                "definition":{"parameters":[["type","p12"],["base64","bW9jaw=="],["password","mock-next"]]}}]}],"steps":[]});
        let preview_input = json!({"command":"preview_cached_named_tunnel_copy_keystore","id":id,"draft":draft,"keystore":keystore});
        let probe = json!({"path":root,"expected_binding":allocated["sources"]["namespace_binding"],"expected_revision":7,
            "definition":allocated["definition"],"timeout_ms":1000,"named_tunnel_draft":draft,"named_tunnel_copy_graph":id,"keystore_draft":keystore});
        let mut authorization = probe.clone();
        authorization.as_object_mut().unwrap().remove("timeout_ms");
        authorization["owner"] = json!("mock-owner");
        authorization["source_path"] = json!(root);
        for with_keys in [false, true] {
            let mut input = authorization.clone();
            if !with_keys {
                input.as_object_mut().unwrap().remove("keystore_draft");
            }
            let parsed: crate::EditorAuthorizationRequest = serde_json::from_value(input).unwrap();
            assert!(!format!("{parsed:?}").contains("mock-next"));
            let converted = parsed.into_core().unwrap();
            let dependency = converted.named_tunnel_draft.unwrap();
            assert!(Arc::ptr_eq(
                dependency.copy_graph.as_ref().unwrap(),
                &sources(id).unwrap()
            ));
            assert!(dependency.original_name.is_none());
            assert_eq!(converted.keystore_draft.is_some(), with_keys);
            let mut input = probe.clone();
            if !with_keys {
                input.as_object_mut().unwrap().remove("keystore_draft");
            }
            let parsed: crate::EditorDraftProbeRequest = serde_json::from_value(input).unwrap();
            assert!(!format!("{parsed:?}").contains("mock-next"));
            let converted = parsed.into_core().unwrap();
            let dependency = converted.named_tunnel_draft.unwrap();
            assert!(Arc::ptr_eq(
                dependency.copy_graph.as_ref().unwrap(),
                &sources(id).unwrap()
            ));
            assert!(dependency.original_name.is_none());
            assert_eq!(converted.keystore_draft.is_some(), with_keys);
            assert!(
                serde_json::to_value(dependency)
                    .unwrap()
                    .get("copy_graph")
                    .is_none()
            );
        }
        for variant in ["origin", "missing_draft", "unknown_graph"] {
            let mut input = authorization.clone();
            match variant {
                "origin" => input["named_tunnel_copy_origin"] = json!("mock-original"),
                "missing_draft" => {
                    input.as_object_mut().unwrap().remove("named_tunnel_draft");
                }
                _ => input["named_tunnel_copy_graph"] = json!(u64::MAX),
            }
            assert!(
                serde_json::from_value::<crate::EditorAuthorizationRequest>(input)
                    .unwrap()
                    .into_core()
                    .is_err()
            );
            let mut input = probe.clone();
            match variant {
                "origin" => input["named_tunnel_copy_origin"] = json!("mock-original"),
                "missing_draft" => {
                    input.as_object_mut().unwrap().remove("named_tunnel_draft");
                }
                _ => input["named_tunnel_copy_graph"] = json!(u64::MAX),
            }
            assert!(
                serde_json::from_value::<crate::EditorDraftProbeRequest>(input)
                    .unwrap()
                    .into_core()
                    .is_err()
            );
        }
        let preview = request(preview_input.clone()).unwrap();
        assert_eq!(preview["shared_references"].as_array().unwrap().len(), 1);
        assert_eq!(preview["shared_references"][0]["owner_name"], "Shared");
        assert!(!preview.to_string().contains("mock-next"));
        let freeze = json!({"command":"prepare_cached_named_tunnel_copy_save","id":id,"draft":draft,"keystore":keystore});
        assert!(request(freeze.clone()).is_err());
        assert_eq!(request(preview_input.clone()).unwrap(), preview);
        let mut confirmed = freeze;
        confirmed["acknowledge_shared_keystore"] = json!(true);
        let plan = request(confirmed.clone()).unwrap();
        assert!(
            serde_json::from_value::<crate::EditorAuthorizationRequest>(authorization)
                .unwrap()
                .into_core()
                .is_err()
        );
        assert!(
            serde_json::from_value::<crate::EditorDraftProbeRequest>(probe)
                .unwrap()
                .into_core()
                .is_err()
        );
        assert_eq!(plan["shared_references"], preview["shared_references"]);
        assert!(request(confirmed).is_err());
        assert!(request(preview_input).is_err());
        request(json!({"command":"verify_cached_named_tunnel_copy_save","id":id})).unwrap();
        let documents = plan["documents"].as_array().unwrap();
        let creations = plan["creations"].as_array().unwrap();
        let _root_handle = std::fs::File::open(&root).unwrap();
        let _keys_handle = std::fs::File::open(&keys).unwrap();
        let mut published = Vec::new();
        for document in creations.iter().chain(documents) {
            if document.get("original") == document.get("source") {
                continue;
            }
            let path = Path::new(document["path"].as_str().unwrap());
            std::fs::write(path, document["source"].as_str().unwrap()).unwrap();
            published.push(identity(path));
        }
        let incomplete: Vec<_> = published
            .iter()
            .filter(|receipt| receipt["path"] != json!(keys))
            .cloned()
            .collect();
        assert!(request(json!({"command":"verify_cached_named_tunnel_copy_save","id":id,"published":incomplete})).is_err());
        request(
            json!({"command":"verify_cached_named_tunnel_copy_save","id":id,"published":published}),
        )
        .unwrap();
        let mut restored = Vec::new();
        for document in documents {
            if document["original"] == document["source"] {
                continue;
            }
            let path = Path::new(document["path"].as_str().unwrap());
            let replacement = path.with_extension("restored");
            std::fs::write(&replacement, document["original"].as_str().unwrap()).unwrap();
            std::fs::rename(replacement, path).unwrap();
            restored.push(identity(path));
        }
        assert!(request(json!({"command":"verify_cached_named_tunnel_copy_save","id":id,"restored":restored})).is_err());
        for document in creations {
            std::fs::remove_file(document["path"].as_str().unwrap()).unwrap();
        }
        request(
            json!({"command":"verify_cached_named_tunnel_copy_save","id":id,"restored":restored}),
        )
        .unwrap();
        let rebound = request(json!({"command":"rebind_named_tunnel_copy_after_rollback","id":id,"proxy_path":root,"definition":allocated["definition"],"restored":restored})).unwrap();
        draft["expected_binding"] = rebound["sources"]["binding"].clone();
        keystore["expected_binding"] = rebound["namespace_binding"].clone();
        let retried = request(json!({"command":"prepare_cached_named_tunnel_copy_save","id":id,"draft":draft,"keystore":keystore,"acknowledge_shared_keystore":true})).unwrap();
        assert_eq!(retried["id"], id);
        assert_eq!(retried["creations"], plan["creations"]);
        assert_eq!(std::fs::read_to_string(&root).unwrap(), original);
        assert_eq!(std::fs::read_to_string(&keys).unwrap(), key_source);
    }

    #[test]
    fn named_tunnel_copy_requests_freeze_verify_restore_and_release() {
        let directory = std::env::temp_dir().join(format!(
            "spike-tunnel-copy-ffi-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        let mut fixture = Fixture(directory.canonicalize().unwrap(), None);
        let root = fixture.0.join("Example.conf");
        let child = fixture.0.join("Original.conf");
        let leaf = fixture.0.join("Leaf.conf");
        let cache = fixture.0.join("cache");
        let original = "[Proxy]\nExample = tailscale,section-name=Original\n[Tailscale Original]\n#!include Original.conf #!MACOS-ONLY\n[Tailscale tailscale]\nmtu = 1200\n[Rule]\nFINAL,DIRECT\n";
        let child_source = "[Tailscale Original]\n#!include Leaf.conf\n";
        std::fs::write(&root, original).unwrap();
        std::fs::write(&child, child_source).unwrap();
        std::fs::write(&leaf, "[Tailscale Original]\nmtu = 1280\n").unwrap();
        let request = |value: Value| super::super::request(&value.to_string());
        let allocated = request(json!({"command":"prepare_copied_named_tunnel_proxy_graph",
            "path":root,"proxy_path":root,"cache_dir":cache,
            "definition":{"protocol":"tailscale","positional":[],"parameters":[["section-name","Original"]]}}))
        .unwrap();
        let allocated_id = allocated["graph"]["id"].as_u64().unwrap();
        fixture.1 = Some(allocated_id);
        assert_eq!(allocated["sources"]["sources"]["name"], "Tailscale 2");
        assert_eq!(
            allocated["definition"]["parameters"],
            json!([["section-name", "Tailscale 2"]])
        );
        assert_eq!(allocated["graph"]["creations"].as_array().unwrap().len(), 2);
        let editor_sources = allocated["graph"]["editor_sources"].as_array().unwrap();
        assert_eq!(editor_sources.len(), 3);
        assert!(
            editor_sources
                .iter()
                .all(|source| source["module"] == false)
        );
        assert!(
            editor_sources
                .iter()
                .any(|source| source["local_declarations"] == 1 && source["origin"] == json!(leaf))
        );
        assert_eq!(
            allocated["graph"]["namespace_binding"],
            allocated["sources"]["namespace_binding"]
        );
        for document in allocated["graph"]["creations"].as_array().unwrap() {
            assert!(!Path::new(document["path"].as_str().unwrap()).exists());
        }
        assert_eq!(std::fs::read_to_string(&root).unwrap(), original);
        let entry = spike_core::profile::proxy_profile_entries(original)
            .unwrap()
            .remove(0);
        let allocated_plan = request(json!({"command":"prepare_cached_named_tunnel_copy_save",
            "id":allocated_id,"draft":{"profile_path":root,"proxy_path":root,
            "expected_binding":allocated["sources"]["sources"]["binding"],
            "mutation":{"kind":"duplicate","line":entry.line,"expected_raw_line":entry.raw_line,
                "name":"Allocated Copy","definition":allocated["definition"]},"tunnel_sources":[]}}))
        .unwrap();
        assert_eq!(allocated_plan["name"], "Tailscale 2");
        assert_eq!(allocated_plan["creations"], allocated["graph"]["creations"]);
        request(json!({"command":"verify_cached_named_tunnel_copy_save","id":allocated_id}))
            .unwrap();
        release(allocated_id).unwrap();
        fixture.1 = None;
        let definition = json!({"protocol":"tailscale","positional":[],"parameters":[["section-name","Independent"]]});
        let snapshot = request(json!({"command":"cached_named_tunnel_proxy_sources",
            "path":root,"proxy_path":root,"cache_dir":cache,"definition":definition}))
        .unwrap();
        let graph = request(json!({"command":"prepare_cached_named_tunnel_copy_graph",
            "path":root,"cache_dir":cache,"section":{"name":"Tailscale","arg":"Original"},
            "new_name":"Independent","expected_binding":snapshot["namespace_binding"]}))
        .unwrap();
        let id = graph["id"].as_u64().unwrap();
        fixture.1 = Some(id);
        assert_eq!(graph["creations"].as_array().unwrap().len(), 2);
        assert!(
            request(json!({"command":"verify_cached_named_tunnel_copy_save","id":id})).is_err()
        );
        let mut draft = json!({"profile_path":root,"proxy_path":root,
            "expected_binding":"stale", "mutation":{"kind":"duplicate",
                "line":entry.line,"expected_raw_line":entry.raw_line,"name":"Copy","definition":definition},
            "tunnel_sources":[]});
        assert!(
            request(
                json!({"command":"prepare_cached_named_tunnel_copy_save","id":id,"draft":draft})
            )
            .is_err()
        );
        draft["expected_binding"] = snapshot["sources"]["binding"].clone();
        let plan = request(
            json!({"command":"prepare_cached_named_tunnel_copy_save","id":id,"draft":draft}),
        )
        .unwrap();
        assert_eq!(plan["id"], id);
        assert_eq!(plan["section"], "Tailscale");
        assert_eq!(plan["name"], "Independent");
        assert_eq!(plan["creations"], graph["creations"]);
        assert!(
            plan["fingerprints"]
                .as_array()
                .unwrap()
                .iter()
                .all(|file| file["identity"].as_array().unwrap().len() == 2)
        );
        assert!(
            request(
                json!({"command":"prepare_cached_named_tunnel_copy_save","id":id,"draft":draft})
            )
            .is_err()
        );
        request(json!({"command":"verify_cached_named_tunnel_copy_save","id":id})).unwrap();
        assert!(request(json!({"command":"verify_cached_named_tunnel_copy_save","id":id,"cache_handoff":true})).is_err());
        let documents = plan["documents"].as_array().unwrap();
        let creations = plan["creations"].as_array().unwrap();
        let _original_handle = std::fs::File::open(&root).unwrap();
        let mut published = Vec::new();
        for document in creations.iter().chain(documents) {
            if document.get("original") == document.get("source") {
                continue;
            }
            let path = Path::new(document["path"].as_str().unwrap());
            std::fs::write(path, document["source"].as_str().unwrap()).unwrap();
            published.push(identity(path));
        }
        request(
            json!({"command":"verify_cached_named_tunnel_copy_save","id":id,"published":published}),
        )
        .unwrap();
        assert!(
            request(
                json!({"command":"verify_cached_named_tunnel_copy_save","id":id,
            "published":published,"restored":[]})
            )
            .is_err()
        );
        assert!(
            request(json!({"command":"verify_cached_named_tunnel_copy_save","id":id})).is_err()
        );
        let mut restored = Vec::new();
        for document in documents {
            if document["original"] == document["source"] {
                continue;
            }
            let path = Path::new(document["path"].as_str().unwrap());
            let replacement = path.with_extension("restored");
            std::fs::write(&replacement, document["original"].as_str().unwrap()).unwrap();
            std::fs::rename(replacement, path).unwrap();
            restored.push(identity(path));
        }
        assert!(request(json!({"command":"verify_cached_named_tunnel_copy_save","id":id,"restored":restored})).is_err());
        let rebind = json!({"command":"rebind_named_tunnel_copy_after_rollback","id":id,
            "proxy_path":root,"definition":definition,"restored":restored});
        assert!(request(rebind.clone()).is_err());
        for document in creations {
            std::fs::remove_file(document["path"].as_str().unwrap()).unwrap();
        }
        request(
            json!({"command":"verify_cached_named_tunnel_copy_save","id":id,"restored":restored}),
        )
        .unwrap();
        let result = request(json!({"command":"verify_cached_named_tunnel_copy_save","id":id,"restored":restored,"cache_handoff":true})).unwrap();
        assert!(
            result["binding"]
                .as_str()
                .is_some_and(|binding| !binding.is_empty())
        );
        assert_eq!(std::fs::read_to_string(&root).unwrap(), original);
        assert_eq!(std::fs::read_to_string(&child).unwrap(), child_source);
        let mut wrong_reference = rebind.clone();
        wrong_reference["definition"]["parameters"] = json!([["section-name", "Other"]]);
        assert!(request(wrong_reference).is_err());
        let fresh = request(rebind.clone()).unwrap();
        assert_ne!(fresh["sources"]["binding"], snapshot["sources"]["binding"]);
        assert!(request(rebind).is_err());
        assert!(
            request(json!({"command":"verify_cached_named_tunnel_copy_save","id":id})).is_err()
        );
        assert!(
            request(
                json!({"command":"prepare_cached_named_tunnel_copy_save","id":id,"draft":draft})
            )
            .is_err()
        );
        draft["expected_binding"] = fresh["sources"]["binding"].clone();
        let copied_leaf = creations
            .iter()
            .find(|document| document["source"].as_str().unwrap().contains("mtu = 1280"))
            .unwrap();
        draft["tunnel_sources"] = json!([{"path":copied_leaf["path"],"section":"Tailscale","name":"Independent",
            "changes":[{"key":"mtu","expected_value":"1280","value":"1300"}],"declarations":[]}]);
        let retried = request(
            json!({"command":"prepare_cached_named_tunnel_copy_save","id":id,"draft":draft}),
        )
        .unwrap();
        assert_eq!(retried["id"], id);
        assert_eq!(
            retried["creations"]
                .as_array()
                .unwrap()
                .iter()
                .map(|document| &document["path"])
                .collect::<Vec<_>>(),
            creations
                .iter()
                .map(|document| &document["path"])
                .collect::<Vec<_>>()
        );
        assert!(
            retried["creations"]
                .as_array()
                .unwrap()
                .iter()
                .any(|document| document["path"] == copied_leaf["path"]
                    && document["source"].as_str().unwrap().contains("mtu = 1300"))
        );
        request(json!({"command":"verify_cached_named_tunnel_copy_save","id":id})).unwrap();
        request(json!({"command":"release_cached_named_tunnel_copy","id":id})).unwrap();
        assert!(request(json!({"command":"verify_cached_named_tunnel_copy_save","id":id,"restored":restored})).is_err());
        request(json!({"command":"release_cached_named_tunnel_copy","id":id})).unwrap();
    }
}
