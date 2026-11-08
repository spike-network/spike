use anyhow::{Result, anyhow, ensure};
use serde_json::{Value, json};
use spike_core::runtime::editor::profile_unlink_transaction::CachedProfileGraphCopyPreparation;
use std::collections::BTreeMap;
use std::sync::{Arc, LazyLock, Mutex};

// Independent copies never replace the original root; retain their own phase guard.
static PREPARATIONS: LazyLock<Mutex<Preparations>> = LazyLock::new(Mutex::default);

#[derive(Default)]
struct Preparations {
    next: u64,
    entries: BTreeMap<u64, Arc<CachedProfileGraphCopyPreparation>>,
}

pub(super) fn retain(prepared: CachedProfileGraphCopyPreparation) -> Result<Value> {
    let mut store = PREPARATIONS
        .lock()
        .map_err(|_| anyhow!("Graph copy store unavailable"))?;
    ensure!(store.entries.len() < 8, "Too many retained graph copies");
    let id = store
        .next
        .checked_add(1)
        .ok_or_else(|| anyhow!("Graph copy ID exhausted"))?;
    store.next = id;
    let result = json!({
        "id":id,
        "document":{"path":prepared.target(),"source":prepared.source()},
        "creations":prepared.creations().iter().map(|document|
            json!({"path":document.path,"source":document.source})).collect::<Vec<_>>(),
    });
    store.entries.insert(id, Arc::new(prepared));
    Ok(result)
}

pub(super) fn get(id: u64) -> Result<Arc<CachedProfileGraphCopyPreparation>> {
    PREPARATIONS
        .lock()
        .map_err(|_| anyhow!("Graph copy store unavailable"))?
        .entries
        .get(&id)
        .cloned()
        .ok_or_else(|| anyhow!("Graph copy preparation was released"))
}

pub(super) fn release(id: u64) -> Result<Value> {
    PREPARATIONS
        .lock()
        .map_err(|_| anyhow!("Graph copy store unavailable"))?
        .entries
        .remove(&id);
    Ok(json!({"released":true}))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::MetadataExt;

    #[test]
    fn graph_copy_requests_verify_created_root_restore_and_release() {
        verify_graph_copy_requests(false);
    }

    #[test]
    fn graph_copy_requests_keep_selected_sections_synchronized() {
        verify_graph_copy_requests(true);
    }

    fn verify_graph_copy_requests(synchronized_proxy: bool) {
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
            "spike-copy-ffi-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            crate::tests::NEXT_TEST_ROOT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir(&directory).unwrap();
        let mut fixture = Cleanup(directory.canonicalize().unwrap(), None);
        let path = fixture.0.join("Original.conf");
        let upstream = fixture.0.join("Nodes.dconf");
        let target = directory.join("Independent.conf");
        let cache = fixture.0.join("cache");
        std::fs::create_dir(&cache).unwrap();
        let source = "[General]\n#!include Nodes.dconf #!IOS-ONLY\n[Proxy]\n#!include Nodes.dconf #!MACOS-ONLY\n[Rule]\nFINAL,One\n";
        let nodes = "[General]\nloglevel = info\n[Proxy]\nOne = direct\n";
        std::fs::write(&path, source).unwrap();
        std::fs::write(&upstream, nodes).unwrap();
        let request = |input: Value| super::super::request(&input.to_string());
        let mut input = json!({"command":"prepare_cached_profile_graph_copy","path":path,"target":target,"cache_dir":cache});
        if synchronized_proxy {
            input["sections"] = json!([{"name":"Proxy"}]);
        }
        assert!(request(json!({"command":"prepare_cached_profile_graph_copy","path":path,"target":target,"cache_dir":cache,"expected_binding":"stale"})).is_err());
        let plan = request(input.clone()).unwrap();
        let id = plan["id"].as_u64().unwrap();
        fixture.1 = Some(id);
        assert_eq!(
            plan["document"]["path"],
            fixture.0.join("Independent.conf").to_str().unwrap()
        );
        assert_eq!(
            plan["creations"].as_array().unwrap().len(),
            if synchronized_proxy { 1 } else { 2 }
        );
        assert!(!target.exists());
        let original_binding = request(
            json!({"command":"verify_cached_profile_graph_copy","id":id}),
        )
        .unwrap()["binding"]
            .clone();
        let mut receipts = Vec::new();
        for document in plan["creations"]
            .as_array()
            .unwrap()
            .iter()
            .chain(std::iter::once(&plan["document"]))
        {
            let file_path = std::path::Path::new(document["path"].as_str().unwrap());
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(file_path)
                .unwrap();
            file.write_all(document["source"].as_str().unwrap().as_bytes())
                .unwrap();
            let metadata = file.metadata().unwrap();
            receipts.push(json!({"path":file_path,"identity":[metadata.dev(),metadata.ino()]}));
        }
        let published = request(
            json!({"command":"verify_cached_profile_graph_copy","id":id,"published":receipts}),
        )
        .unwrap();
        assert_eq!(published["valid"], true);
        assert_ne!(published["binding"], original_binding);
        std::fs::write(
            &upstream,
            nodes
                .replace("One = direct", "One = reject")
                .replace("loglevel = info", "loglevel = warning"),
        )
        .unwrap();
        let loaded =
            spike_core::profile::parse_file(&target, &spike_core::profile::ParseOptions::default())
                .unwrap();
        let proxy = loaded
            .sections
            .iter()
            .find(|section| section.name == "Proxy")
            .unwrap();
        let expected = if synchronized_proxy {
            "reject"
        } else {
            "direct"
        };
        assert!(
            matches!(&proxy.entries[0], spike_core::profile::Entry::Named { body, .. } if body == expected)
        );
        let general = loaded
            .sections
            .iter()
            .find(|section| section.name == "General")
            .unwrap();
        assert!(
            matches!(&general.entries[0], spike_core::profile::Entry::KeyValue { value, .. } if value == "info")
        );
        assert!(
            request(
                json!({"command":"verify_cached_profile_graph_copy","id":id,"published":receipts})
            )
            .is_err()
        );
        std::fs::write(&upstream, nodes).unwrap();
        request(json!({"command":"verify_cached_profile_graph_copy","id":id,"published":receipts}))
            .unwrap();
        assert!(
            request(json!({"command":"verify_cached_profile_graph_copy","id":id,"published":[]}))
                .is_err()
        );
        assert!(request(json!({"command":"verify_cached_profile_graph_copy","id":id,"published":receipts,"restored":[]})).is_err());
        assert!(
            request(json!({"command":"verify_cached_profile_graph_copy","id":id,"restored":[]}))
                .is_err()
        );
        assert!(request(input).is_err());
        for receipt in &receipts {
            std::fs::remove_file(receipt["path"].as_str().unwrap()).unwrap();
        }
        let restored =
            request(json!({"command":"verify_cached_profile_graph_copy","id":id,"restored":[]}))
                .unwrap();
        assert_eq!(restored["binding"], original_binding);
        assert_eq!(std::fs::read_to_string(path).unwrap(), source);
        assert_eq!(std::fs::read_to_string(upstream).unwrap(), nodes);
        request(json!({"command":"release_cached_profile_graph_copy","id":id})).unwrap();
        assert!(request(json!({"command":"verify_cached_profile_graph_copy","id":id})).is_err());
        request(json!({"command":"release_cached_profile_graph_copy","id":id})).unwrap();
    }
}
