//! XDG-aware writable directories for the headless runtime.

use anyhow::{Context, Result, bail};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DirectoryOverrides {
    pub cache_dir: Option<PathBuf>,
    pub state_dir: Option<PathBuf>,
    pub runtime_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeDirectories {
    pub cache_dir: PathBuf,
    pub state_dir: PathBuf,
    pub runtime_dir: PathBuf,
}

impl RuntimeDirectories {
    /// The session owner must retain these directories until scoped children
    /// have exited. Validation is not a filesystem lease against later changes.
    pub(crate) fn validate_editor_isolation(&self, active: &Self) -> Result<()> {
        fn roots(directories: &RuntimeDirectories) -> Result<Vec<PathBuf>> {
            [
                &directories.cache_dir,
                &directories.state_dir,
                &directories.runtime_dir,
            ]
            .into_iter()
            .map(|path| {
                anyhow::ensure!(
                    path.is_absolute(),
                    "Editor runtime directories must be absolute"
                );
                path.canonicalize()
                    .context("Runtime directory is unavailable")
            })
            .collect()
        }
        let active = roots(active)?;
        let isolated = roots(self)?;
        for (index, path) in isolated.iter().enumerate() {
            let metadata =
                std::fs::metadata(path).context("Editor runtime directory is unavailable")?;
            anyhow::ensure!(
                metadata.is_dir(),
                "Editor runtime storage must be directories"
            );
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                anyhow::ensure!(
                    metadata.mode() & 0o077 == 0 && metadata.uid() == unsafe { libc::geteuid() },
                    "Editor runtime directories must be private and owned by the current user"
                );
            }
            #[cfg(windows)]
            {
                use crate::runtime::editor::editor_storage::windows::{is_private, open_directory};
                let directory =
                    open_directory(path).context("Editor runtime directory is unavailable")?;
                anyhow::ensure!(
                    is_private(&directory).unwrap_or(false),
                    "Editor runtime directories must be private and owned by the current user"
                );
            }
            for other in active.iter().chain(isolated[..index].iter()) {
                anyhow::ensure!(
                    !path.starts_with(other) && !other.starts_with(path),
                    "Editor runtime directories must not overlap active or other editor storage"
                );
            }
        }
        Ok(())
    }

    pub fn resolve(overrides: DirectoryOverrides) -> Result<Self> {
        Ok(Self {
            cache_dir: explicit_or_default(overrides.cache_dir, default_cache_dir, "cache")?,
            state_dir: explicit_or_default(overrides.state_dir, default_state_dir, "state")?,
            runtime_dir: explicit_or_default(
                overrides.runtime_dir,
                default_runtime_dir,
                "runtime",
            )?,
        })
    }

    pub(crate) fn prepare(&self) -> Result<()> {
        probe_writable_directory(&self.cache_dir)
            .with_context(|| format!("prepare cache directory {}", self.cache_dir.display()))?;
        probe_writable_directory(&self.state_dir)
            .with_context(|| format!("prepare state directory {}", self.state_dir.display()))?;
        probe_writable_directory(&self.runtime_dir)
            .with_context(|| format!("prepare runtime directory {}", self.runtime_dir.display()))
    }

    pub fn validate_for_profile(&self, profile: &Path) -> Result<()> {
        let parent = profile
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let profile_dir = absolute_or_canonical(parent)?;
        for (kind, path) in [
            ("cache", &self.cache_dir),
            ("state", &self.state_dir),
            ("runtime", &self.runtime_dir),
        ] {
            if absolute_or_canonical(path)? == profile_dir {
                bail!(
                    "{kind} directory must not be the Profile directory: {}",
                    profile_dir.display()
                );
            }
        }
        Ok(())
    }
}

impl Default for RuntimeDirectories {
    fn default() -> Self {
        Self {
            cache_dir: default_cache_dir(),
            state_dir: default_state_dir(),
            runtime_dir: default_runtime_dir(),
        }
    }
}

fn explicit_or_default(
    explicit: Option<PathBuf>,
    fallback: impl FnOnce() -> PathBuf,
    kind: &str,
) -> Result<PathBuf> {
    let Some(path) = explicit else {
        return Ok(fallback());
    };
    if !path.is_absolute() {
        bail!(
            "{kind} directory override must be an absolute path: {}",
            path.display()
        );
    }
    Ok(path)
}

fn default_cache_dir() -> PathBuf {
    if let Some(path) = xdg_app_dir("XDG_CACHE_HOME") {
        return path;
    }
    directories::ProjectDirs::from("dev", "spike", "spike")
        .map(|project| project.cache_dir().to_path_buf())
        .unwrap_or_else(|| fallback_root().join("cache"))
}

fn default_state_dir() -> PathBuf {
    if let Some(path) = xdg_app_dir("XDG_STATE_HOME") {
        return path;
    }
    if let Some(project) = directories::ProjectDirs::from("dev", "spike", "spike") {
        return project
            .state_dir()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| project.data_local_dir().join("state"));
    }
    fallback_root().join("state")
}

fn default_runtime_dir() -> PathBuf {
    if let Some(path) = xdg_app_dir("XDG_RUNTIME_DIR") {
        return path;
    }
    directories::ProjectDirs::from("dev", "spike", "spike")
        .and_then(|project| project.runtime_dir().map(Path::to_path_buf))
        .unwrap_or_else(|| fallback_root().join("runtime"))
}

fn xdg_app_dir(variable: &str) -> Option<PathBuf> {
    let root = PathBuf::from(std::env::var_os(variable)?);
    root.is_absolute().then(|| root.join("spike"))
}

fn fallback_root() -> PathBuf {
    let mut identity = blake3::Hasher::new();
    if let Some(base) = directories::BaseDirs::new() {
        identity.update(base.home_dir().to_string_lossy().as_bytes());
        #[cfg(unix)]
        if let Ok(metadata) = std::fs::metadata(base.home_dir()) {
            use std::os::unix::fs::MetadataExt;
            identity.update(&metadata.uid().to_le_bytes());
        }
    } else {
        identity.update(format!("process:{}", std::process::id()).as_bytes());
    }
    let digest = identity.finalize().to_hex().to_string();
    std::env::temp_dir().join(format!("spike-{}", &digest[..16]))
}

pub(crate) use spike_state::directory::ensure_private_directory;

pub(crate) fn probe_writable_directory(path: &Path) -> Result<()> {
    ensure_private_directory(path)?;
    let probe = path.join(format!(
        ".spike-write-probe-{}-{:016x}",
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
    let file = options
        .open(&probe)
        .with_context(|| format!("verify {} is writable", path.display()))?;
    drop(file);
    std::fs::remove_file(&probe)
        .with_context(|| format!("remove writability probe {}", probe.display()))
}

fn absolute_or_canonical(path: &Path) -> Result<PathBuf> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .context("resolve current directory")?
            .join(path)
    };
    let mut normalized = PathBuf::new();
    for component in absolute.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    let mut existing = normalized.as_path();
    let mut suffix = Vec::new();
    loop {
        if let Ok(mut canonical) = std::fs::canonicalize(existing) {
            for component in suffix.iter().rev() {
                canonical.push(component);
            }
            return Ok(canonical);
        }
        let Some(name) = existing.file_name() else {
            return Ok(normalized);
        };
        suffix.push(name.to_os_string());
        let Some(parent) = existing.parent() else {
            return Ok(normalized);
        };
        existing = parent;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_path(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "spike-directories-{label}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    #[test]
    fn explicit_directories_must_be_absolute() {
        let error = RuntimeDirectories::resolve(DirectoryOverrides {
            cache_dir: Some(PathBuf::from("relative-cache")),
            ..Default::default()
        })
        .unwrap_err();
        assert!(error.to_string().contains("must be an absolute path"));
    }

    #[test]
    fn prepare_creates_private_directory_roots() {
        let root = temp_path("prepare");
        let directories = RuntimeDirectories::resolve(DirectoryOverrides {
            cache_dir: Some(root.join("cache")),
            state_dir: Some(root.join("state")),
            runtime_dir: Some(root.join("runtime")),
        })
        .unwrap();
        directories.prepare().unwrap();
        assert!(directories.cache_dir.is_dir());
        assert!(directories.state_dir.is_dir());
        assert!(directories.runtime_dir.is_dir());

        #[cfg(unix)]
        for path in [
            &directories.cache_dir,
            &directories.state_dir,
            &directories.runtime_dir,
        ] {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn runtime_directories_must_not_equal_profile_directory() {
        let root = temp_path("profile-tree");
        let profile = root.join("config").join("Profile.conf");
        let directories = RuntimeDirectories {
            cache_dir: root.join("config"),
            state_dir: root.join("state"),
            runtime_dir: root.join("runtime"),
        };
        let error = directories.validate_for_profile(&profile).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("must not be the Profile directory")
        );
    }
}
