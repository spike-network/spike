//! Persistent runtime state stored outside the Surge Profile directory.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex};
use tokio::sync::Mutex;

const SELECTION_STATE_SCHEMA_VERSION: u32 = 1;
const MAX_SELECTION_STATE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Default, Serialize, Deserialize)]
struct SelectionStateFile {
    schema_version: u32,
    #[serde(default)]
    selections: BTreeMap<String, String>,
}

#[derive(Debug)]
pub(crate) struct SelectionStore {
    path: PathBuf,
    selections: Mutex<BTreeMap<String, String>>,
    load_warning: StdMutex<Option<String>>,
}

impl SelectionStore {
    pub(crate) async fn open(profile: &Path) -> Arc<Self> {
        Self::open_at(profile, default_state_root()).await
    }

    async fn open_at(profile: &Path, state_root: PathBuf) -> Arc<Self> {
        let path = selection_state_path(profile, &state_root);
        let (selections, load_warning) = match read_selection_state(&path).await {
            Ok(selections) => (selections, None),
            Err(error) => (BTreeMap::new(), Some(format!("{error:#}"))),
        };
        Arc::new(Self {
            path,
            selections: Mutex::new(selections),
            load_warning: StdMutex::new(load_warning),
        })
    }

    pub(crate) fn take_load_warning(&self) -> Option<String> {
        self.load_warning
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
    }

    pub(crate) async fn snapshot(&self) -> BTreeMap<String, String> {
        self.selections.lock().await.clone()
    }

    pub(crate) async fn set(&self, group: String, member: String) -> Result<()> {
        let mut state = self.selections.lock().await;
        let mut next = state.clone();
        next.insert(group, member);
        write_selection_state(&self.path, &next).await?;
        *state = next;
        Ok(())
    }

    pub(crate) async fn replace(&self, next: BTreeMap<String, String>) -> Result<()> {
        let mut state = self.selections.lock().await;
        if *state == next {
            return Ok(());
        }
        write_selection_state(&self.path, &next).await?;
        *state = next;
        Ok(())
    }
}

fn default_state_root() -> PathBuf {
    if let Some(root) = std::env::var_os("XDG_STATE_HOME") {
        let root = PathBuf::from(root);
        if root.is_absolute() {
            return root.join("spike");
        }
    }
    if let Some(project) = directories::ProjectDirs::from("dev", "spike", "spike") {
        if let Some(state) = project.state_dir() {
            return state.to_path_buf();
        }
        return project.data_local_dir().join("state");
    }
    PathBuf::from(".spike-state")
}

fn selection_state_path(profile: &Path, state_root: &Path) -> PathBuf {
    let identity = std::fs::canonicalize(profile).unwrap_or_else(|_| profile.to_path_buf());
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"spike-group-selection-v1\0");
    hasher.update(identity.to_string_lossy().as_bytes());
    state_root
        .join("selections")
        .join(format!("{}.json", hasher.finalize().to_hex()))
}

async fn read_selection_state(path: &Path) -> Result<BTreeMap<String, String>> {
    let bytes = match tokio::fs::read(path).await {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(error) => return Err(error).with_context(|| format!("read {}", path.display())),
    };
    if bytes.len() > MAX_SELECTION_STATE_BYTES {
        bail!(
            "selection state {} is too large ({} bytes, max {MAX_SELECTION_STATE_BYTES})",
            path.display(),
            bytes.len()
        );
    }
    let state: SelectionStateFile = serde_json::from_slice(&bytes)
        .with_context(|| format!("parse selection state {}", path.display()))?;
    if state.schema_version != SELECTION_STATE_SCHEMA_VERSION {
        bail!(
            "selection state {} has unsupported schema version {}",
            path.display(),
            state.schema_version
        );
    }
    Ok(state.selections)
}

async fn write_selection_state(path: &Path, selections: &BTreeMap<String, String>) -> Result<()> {
    let mut bytes = serde_json::to_vec_pretty(&SelectionStateFile {
        schema_version: SELECTION_STATE_SCHEMA_VERSION,
        selections: selections.clone(),
    })?;
    bytes.push(b'\n');
    if bytes.len() > MAX_SELECTION_STATE_BYTES {
        bail!("selection state exceeds {MAX_SELECTION_STATE_BYTES} bytes");
    }
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || write_selection_state_sync(&path, &bytes))
        .await
        .context("selection state writer task failed")?
}

fn write_selection_state_sync(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .context("selection state path has no parent directory")?;
    let mut directory = std::fs::DirBuilder::new();
    directory.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        directory.mode(0o700);
    }
    directory
        .create(parent)
        .with_context(|| format!("create selection state directory {}", parent.display()))?;

    let filename = path
        .file_name()
        .and_then(|name| name.to_str())
        .context("selection state filename is not valid UTF-8")?;
    let temp = parent.join(format!(
        ".{filename}.tmp-{}-{:016x}",
        std::process::id(),
        rand::random::<u64>()
    ));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let result = (|| -> Result<()> {
        let mut file = options
            .open(&temp)
            .with_context(|| format!("create temporary selection state {}", temp.display()))?;
        file.write_all(bytes)
            .with_context(|| format!("write temporary selection state {}", temp.display()))?;
        file.sync_all()
            .with_context(|| format!("sync temporary selection state {}", temp.display()))?;
        std::fs::rename(&temp, path).with_context(|| {
            format!(
                "replace selection state {} with {}",
                path.display(),
                temp.display()
            )
        })?;
        if let Ok(directory) = std::fs::File::open(parent) {
            let _ = directory.sync_all();
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_root(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "spike-selection-state-{name}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    #[tokio::test]
    async fn selection_state_is_atomic_private_and_reloadable() {
        let root = temp_root("roundtrip");
        let profile = root.join("profile.conf");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(&profile, "[Rule]\nFINAL,DIRECT\n").unwrap();
        let store = SelectionStore::open_at(&profile, root.join("state")).await;
        store.set("Ops".into(), "REJECT".into()).await.unwrap();
        store.set("Other".into(), "DIRECT".into()).await.unwrap();

        let bytes = std::fs::read(&store.path).unwrap();
        let decoded: SelectionStateFile = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(decoded.schema_version, SELECTION_STATE_SCHEMA_VERSION);
        assert_eq!(decoded.selections["Ops"], "REJECT");
        assert_eq!(decoded.selections["Other"], "DIRECT");
        let leftovers: Vec<_> = std::fs::read_dir(store.path.parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .filter(|name| name.to_string_lossy().contains(".tmp-"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "temporary files remain: {leftovers:?}"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&store.path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }

        let reopened = SelectionStore::open_at(&profile, root.join("state")).await;
        assert_eq!(reopened.snapshot().await, decoded.selections);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn corrupt_or_incompatible_state_warns_and_falls_back_empty() {
        let root = temp_root("invalid");
        let profile = root.join("profile.conf");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(&profile, "[Rule]\nFINAL,DIRECT\n").unwrap();
        let path = selection_state_path(&profile, &root.join("state"));
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, br#"{"schema_version":99,"selections":{}}"#).unwrap();

        let store = SelectionStore::open_at(&profile, root.join("state")).await;
        assert!(store.snapshot().await.is_empty());
        assert!(
            store
                .take_load_warning()
                .unwrap()
                .contains("unsupported schema version 99")
        );
        assert!(store.take_load_warning().is_none());
        std::fs::remove_dir_all(root).unwrap();
    }
}
