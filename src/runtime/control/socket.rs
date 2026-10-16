//! Safe lifecycle for the local control API Unix socket.

#[cfg(unix)]
use anyhow::Context;
use anyhow::{Result, bail};
use std::path::{Path, PathBuf};

pub const DEFAULT_CONTROL_SOCKET_MODE: u32 = 0o600;
pub const DEFAULT_CONTROL_SOCKET_NAME: &str = "control.sock";

#[cfg(unix)]
mod client_config;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlSocketConfig {
    pub path: PathBuf,
    pub mode: u32,
    pub client_config_generation: Option<String>,
}

impl ControlSocketConfig {
    pub fn new(path: PathBuf, mode: u32) -> Result<Self> {
        if !path.is_absolute() {
            bail!(
                "control API socket path must be absolute: {}",
                path.display()
            );
        }
        if path.file_name().is_none() {
            bail!("control API socket path must name a socket file");
        }
        if mode & !0o777 != 0 || mode & 0o600 != 0o600 {
            bail!("control API socket mode must grant owner read/write and stay within 0777");
        }
        Ok(Self {
            path,
            mode,
            client_config_generation: None,
        })
    }

    pub fn in_runtime_dir(runtime_dir: &Path, mode: u32) -> Result<Self> {
        Self::new(runtime_dir.join(DEFAULT_CONTROL_SOCKET_NAME), mode)
    }

    pub fn with_client_config(mut self, generation: String) -> Result<Self> {
        if generation.len() > 128
            || !generation
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
        {
            bail!("control client generation must contain at most 128 ASCII identifier characters");
        }
        self.client_config_generation = Some(generation);
        Ok(self)
    }
}

#[cfg(unix)]
mod unix {
    use super::*;
    use crate::runtime::directories::ensure_private_directory;
    use std::fs::Permissions;
    use std::io;
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    use tokio::net::{UnixListener, UnixStream};

    #[derive(Debug)]
    struct OwnedSocketPath {
        path: PathBuf,
        device: u64,
        inode: u64,
    }

    impl OwnedSocketPath {
        fn capture(path: PathBuf) -> Result<Self> {
            let metadata = std::fs::symlink_metadata(&path)
                .with_context(|| format!("inspect control API socket {}", path.display()))?;
            if !metadata.file_type().is_socket() {
                bail!(
                    "control API socket path is not a socket after creation: {}",
                    path.display()
                );
            }
            Ok(Self {
                path,
                device: metadata.dev(),
                inode: metadata.ino(),
            })
        }

        fn still_owned(&self) -> bool {
            std::fs::symlink_metadata(&self.path).is_ok_and(|metadata| {
                metadata.file_type().is_socket()
                    && metadata.dev() == self.device
                    && metadata.ino() == self.inode
            })
        }
    }

    impl Drop for OwnedSocketPath {
        fn drop(&mut self) {
            if self.still_owned()
                && let Err(error) = std::fs::remove_file(&self.path)
                && error.kind() != io::ErrorKind::NotFound
            {
                tracing::warn!(
                    path = %self.path.display(),
                    %error,
                    "cannot remove owned control API socket"
                );
            }
        }
    }

    struct TemporarySocketPath(OwnedSocketPath);

    impl TemporarySocketPath {
        fn bind(parent: &Path) -> Result<(UnixListener, Self)> {
            for _ in 0..16 {
                let path = parent.join(format!(".spk-{:08x}.sock", rand::random::<u32>()));
                match UnixListener::bind(&path) {
                    Ok(listener) => {
                        let owned = OwnedSocketPath::capture(path)?;
                        return Ok((listener, Self(owned)));
                    }
                    Err(error) if error.kind() == io::ErrorKind::AddrInUse => continue,
                    Err(error) => {
                        return Err(error).context("bind temporary control API Unix socket");
                    }
                }
            }
            bail!("cannot allocate a unique temporary control API socket path")
        }
    }

    fn reject_or_remove_existing(path: &Path) -> Result<()> {
        let metadata = match std::fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("inspect control API socket {}", path.display()));
            }
        };
        if !metadata.file_type().is_socket() {
            bail!(
                "refusing to replace non-socket control API path {}",
                path.display()
            );
        }

        match std::os::unix::net::UnixStream::connect(path) {
            Ok(_) => bail!("control API socket is already active at {}", path.display()),
            Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "refusing to replace unverifiable control API socket {}",
                        path.display()
                    )
                });
            }
        }

        let current = std::fs::symlink_metadata(path)
            .with_context(|| format!("reinspect stale control API socket {}", path.display()))?;
        if !current.file_type().is_socket()
            || current.dev() != metadata.dev()
            || current.ino() != metadata.ino()
        {
            bail!(
                "control API socket changed while checking stale state: {}",
                path.display()
            );
        }
        std::fs::remove_file(path)
            .with_context(|| format!("remove stale control API socket {}", path.display()))
    }

    #[derive(Debug)]
    pub struct ControlUnixListener {
        listener: UnixListener,
        _owned: OwnedSocketPath,
        client_config: Option<super::client_config::OwnedClientConfig>,
    }

    impl ControlUnixListener {
        pub async fn bind(config: &ControlSocketConfig) -> Result<Self> {
            let parent = config.path.parent().with_context(|| {
                format!(
                    "control API socket has no parent directory: {}",
                    config.path.display()
                )
            })?;
            ensure_private_directory(parent).with_context(|| {
                format!("prepare control API socket directory {}", parent.display())
            })?;
            reject_or_remove_existing(&config.path)?;

            let (listener, temporary) = TemporarySocketPath::bind(parent)?;
            std::fs::set_permissions(&temporary.0.path, Permissions::from_mode(config.mode))
                .with_context(|| {
                    format!(
                        "set control API socket mode {:04o} on {}",
                        config.mode,
                        temporary.0.path.display()
                    )
                })?;

            // `link(2)` publishes the already-permissioned socket without replacing
            // anything that may have appeared at the final path after the stale check.
            std::fs::hard_link(&temporary.0.path, &config.path).with_context(|| {
                format!(
                    "publish control API socket without replacing {}",
                    config.path.display()
                )
            })?;
            let owned = OwnedSocketPath {
                path: config.path.clone(),
                device: temporary.0.device,
                inode: temporary.0.inode,
            };
            if !owned.still_owned() {
                bail!(
                    "control API socket changed while publishing {}",
                    config.path.display()
                );
            }
            drop(temporary);

            Ok(Self {
                listener,
                _owned: owned,
                client_config: None,
            })
        }

        pub fn publish_client_config(
            &mut self,
            generation: &str,
            event_namespace: &str,
            password: Option<&str>,
        ) -> Result<()> {
            if !self._owned.still_owned() || self.client_config.is_some() {
                bail!("control client configuration requires a newly owned socket");
            }
            self.client_config = Some(super::client_config::OwnedClientConfig::publish(
                &self._owned.path,
                generation,
                event_namespace,
                password,
            )?);
            Ok(())
        }

        pub async fn accept(&self) -> io::Result<(UnixStream, tokio::net::unix::SocketAddr)> {
            self.listener.accept().await
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::os::unix::fs::PermissionsExt;

        fn temporary_root() -> PathBuf {
            PathBuf::from("/tmp").join(format!(
                "spk-{}-{:08x}",
                std::process::id(),
                rand::random::<u32>()
            ))
        }

        #[tokio::test]
        async fn publishes_with_requested_mode_and_cleans_owned_path() {
            let root = temporary_root();
            let path = root.join("control.sock");
            let config = ControlSocketConfig::new(path.clone(), 0o660).unwrap();
            let listener = ControlUnixListener::bind(&config).await.unwrap();
            let mode = std::fs::symlink_metadata(&path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o660);
            UnixStream::connect(&path).await.unwrap();
            drop(listener);
            assert!(!path.exists());
            std::fs::remove_dir(root).unwrap();
        }

        #[tokio::test]
        async fn cleanup_does_not_remove_replacement_path() {
            let root = temporary_root();
            let path = root.join("control.sock");
            let moved = root.join("owned.sock");
            let listener =
                ControlUnixListener::bind(&ControlSocketConfig::new(path.clone(), 0o600).unwrap())
                    .await
                    .unwrap();
            std::fs::rename(&path, &moved).unwrap();
            std::fs::write(&path, "operator-owned").unwrap();
            drop(listener);
            assert_eq!(std::fs::read_to_string(&path).unwrap(), "operator-owned");
            std::fs::remove_file(path).unwrap();
            std::fs::remove_file(moved).unwrap();
            std::fs::remove_dir(root).unwrap();
        }
    }
}

#[cfg(unix)]
pub use unix::ControlUnixListener;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socket_config_requires_absolute_path_and_owner_access() {
        assert!(ControlSocketConfig::new(PathBuf::from("control.sock"), 0o600).is_err());
        assert!(ControlSocketConfig::new(PathBuf::from("/run/spike/control.sock"), 0o060).is_err());
        assert!(ControlSocketConfig::new(PathBuf::from("/run/spike/control.sock"), 0o600).is_ok());
        assert!(ControlSocketConfig::new(PathBuf::from("/run/spike/control.sock"), 0o660).is_ok());
    }
}
