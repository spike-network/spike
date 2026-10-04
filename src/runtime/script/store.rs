//! Bounded `$persistentStore` backed by XDG state.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

const SCHEMA_VERSION: u32 = 1;
const MAX_VALUE_BYTES: usize = 4 * 1024 * 1024;
const MAX_ENTRIES: usize = 4_096;
const MAX_FILE_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug)]
pub(crate) struct ScriptStore {
    path: Option<PathBuf>,
    state: Mutex<BTreeMap<String, String>>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct StoreFile {
    schema_version: u32,
    #[serde(default)]
    values: BTreeMap<String, String>,
}

impl ScriptStore {
    pub(crate) fn open(state_dir: &std::path::Path) -> Result<Arc<Self>> {
        let path = state_dir.join("script-store.json");
        let values = match fs::read(&path) {
            Ok(bytes) if bytes.len() > MAX_FILE_BYTES => {
                tracing::warn!(
                    path = %path.display(),
                    "script store exceeds {} bytes; starting empty",
                    MAX_FILE_BYTES
                );
                BTreeMap::new()
            }
            Ok(bytes) => match serde_json::from_slice::<StoreFile>(&bytes) {
                Ok(file) if file.schema_version == SCHEMA_VERSION => file.values,
                Ok(_) | Err(_) => {
                    tracing::warn!(path = %path.display(), "script store ignored");
                    BTreeMap::new()
                }
            },
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(error) => {
                return Err(error).with_context(|| format!("read {}", path.display()));
            }
        };
        Ok(Arc::new(Self {
            path: Some(path),
            state: Mutex::new(values),
        }))
    }

    pub(crate) fn fork_for_editor(&self) -> Arc<Self> {
        Arc::new(Self {
            path: None,
            state: Mutex::new(
                self.state
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .clone(),
            ),
        })
    }

    pub(crate) fn read(&self, key: &str) -> Option<String> {
        self.state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .get(key)
            .cloned()
    }

    pub(crate) fn write(&self, key: &str, value: Option<&str>) -> Result<bool> {
        if key.is_empty() || key.contains(['/', '\\', '\0']) {
            bail!("persistent store key must be a plain name");
        }
        if let Some(value) = value
            && value.len() > MAX_VALUE_BYTES
        {
            bail!("persistent store value exceeds {MAX_VALUE_BYTES} bytes");
        }
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let mut next = state.clone();
        match value {
            None => {
                next.remove(key);
            }
            Some(value) => {
                if !next.contains_key(key) && next.len() >= MAX_ENTRIES {
                    bail!("persistent store exceeds {MAX_ENTRIES} entries");
                }
                next.insert(key.to_string(), value.to_string());
            }
        }
        persist(self.path.as_deref(), &next)?;
        *state = next;
        Ok(true)
    }
}

fn persist(path: Option<&std::path::Path>, values: &BTreeMap<String, String>) -> Result<()> {
    let payload = serde_json::to_vec_pretty(&StoreFile {
        schema_version: SCHEMA_VERSION,
        values: values.clone(),
    })?;
    if payload.len() > MAX_FILE_BYTES {
        bail!("persistent store file would exceed {MAX_FILE_BYTES} bytes");
    }
    let Some(path) = path else {
        return Ok(());
    };
    if let Some(parent) = path.parent() {
        crate::runtime::directories::ensure_private_directory(parent)?;
    }
    let tmp = path.with_extension("json.tmp");
    {
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp)
            .with_context(|| format!("create {}", tmp.display()))?;
        file.write_all(&payload)?;
        file.sync_all()?;
    }
    fs::rename(&tmp, path).with_context(|| format!("replace {}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn editor_store_fork_enforces_total_size_without_creating_storage() {
        let dir = std::env::temp_dir().join(format!(
            "spike-editor-store-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let source = ScriptStore::open(&dir).unwrap();
        let fork = source.fork_for_editor();
        let value = "x".repeat(3 * 1024 * 1024);
        fork.write("one", Some(&value)).unwrap();
        fork.write("two", Some(&value)).unwrap();
        assert!(fork.write("three", Some(&value)).is_err());
        assert_eq!(fork.read("three"), None);
        assert_eq!(fork.read("two").as_deref(), Some(value.as_str()));
        assert_eq!(source.read("one"), None);
        assert!(!dir.exists());
    }

    #[test]
    fn rejects_path_separators_and_oversize_values() {
        let dir = std::env::temp_dir().join(format!(
            "spike-script-store-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let store = ScriptStore::open(&dir).unwrap();
        assert!(store.write("a/b", Some("1")).is_err());
        assert!(
            store
                .write("ok", Some(&"x".repeat(MAX_VALUE_BYTES + 1)))
                .is_err()
        );
        assert!(store.write("ok", Some("hello")).unwrap());
        assert_eq!(store.read("ok").as_deref(), Some("hello"));
        assert!(store.write("ok", None).unwrap());
        assert_eq!(store.read("ok"), None);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn failed_oversize_persist_does_not_change_memory_or_disk() {
        let dir = std::env::temp_dir().join(format!(
            "spike-script-store-transaction-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let store = ScriptStore::open(&dir).unwrap();
        let value = "x".repeat(MAX_VALUE_BYTES);
        let mut rejected = false;
        for index in 0..MAX_ENTRIES {
            let key = format!("entry-{index}");
            let before = std::fs::read(store.path.as_ref().unwrap()).unwrap_or_default();
            match store.write(&key, Some(&value)) {
                Ok(true) => {}
                Ok(false) => panic!("store unexpectedly rejected a valid key"),
                Err(error) => {
                    assert!(format!("{error:#}").contains("would exceed"));
                    assert_eq!(store.read(&key), None);
                    assert_eq!(
                        std::fs::read(store.path.as_ref().unwrap()).unwrap_or_default(),
                        before
                    );
                    rejected = true;
                    break;
                }
            }
        }
        assert!(rejected, "store never reached its file-size limit");
        let _ = std::fs::remove_dir_all(dir);
    }
}
