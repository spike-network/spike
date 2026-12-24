//! Shared state-journal persistence, locking, address-family, and CIDR prefix helpers
//! for Linux TUN auto-route, Linux managed TPROXY, and macOS TUN routes.

use anyhow::{Context, Result, ensure};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::fmt;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::str::FromStr;

#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, serde::Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum AddressFamily {
    #[default]
    Ipv4,
    Ipv6,
}

impl AddressFamily {
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn ip_flag(self) -> &'static str {
        match self {
            Self::Ipv4 => "-4",
            Self::Ipv6 => "-6",
        }
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn default_prefix(self) -> &'static str {
        match self {
            Self::Ipv4 => "0.0.0.0/0",
            Self::Ipv6 => "::/0",
        }
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn route_flag(self) -> &'static str {
        match self {
            Self::Ipv4 => "-inet",
            Self::Ipv6 => "-inet6",
        }
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn netstat_name(self) -> &'static str {
        match self {
            Self::Ipv4 => "inet",
            Self::Ipv6 => "inet6",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct IpPrefix {
    network: IpAddr,
    prefix: u8,
}

impl IpPrefix {
    pub(crate) const IPV4_DEFAULT: Self = Self {
        network: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        prefix: 0,
    };

    pub(crate) const IPV6_DEFAULT: Self = Self {
        network: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        prefix: 0,
    };

    #[cfg(target_os = "macos")]
    pub(crate) const IPV4_LOW_HALF: Self = Self {
        network: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        prefix: 1,
    };

    #[cfg(target_os = "macos")]
    pub(crate) const IPV4_HIGH_HALF: Self = Self {
        network: IpAddr::V4(Ipv4Addr::new(128, 0, 0, 0)),
        prefix: 1,
    };

    #[cfg(target_os = "macos")]
    pub(crate) const IPV6_LOW_HALF: Self = Self {
        network: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        prefix: 1,
    };

    #[cfg(target_os = "macos")]
    pub(crate) const IPV6_HIGH_HALF: Self = Self {
        network: IpAddr::V6(Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0)),
        prefix: 1,
    };

    pub(crate) fn family(self) -> AddressFamily {
        match self.network {
            IpAddr::V4(_) => AddressFamily::Ipv4,
            IpAddr::V6(_) => AddressFamily::Ipv6,
        }
    }

    pub(crate) fn prefix(self) -> u8 {
        self.prefix
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn is_default(self) -> bool {
        self.prefix == 0
    }
}

impl FromStr for IpPrefix {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        let (address, prefix) = value
            .trim()
            .split_once('/')
            .context("managed route must use IP CIDR notation")?;
        let address = address
            .parse::<IpAddr>()
            .with_context(|| format!("managed route `{value}` is not an IP address"))?;
        let prefix = prefix
            .parse::<u8>()
            .with_context(|| format!("managed route `{value}` has an invalid prefix"))?;
        let max_prefix = if address.is_ipv4() { 32 } else { 128 };
        ensure!(
            prefix <= max_prefix,
            "managed route prefix exceeds {max_prefix}"
        );
        let canonical = match address {
            IpAddr::V4(address) => {
                let mask = if prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - prefix)
                };
                IpAddr::V4(Ipv4Addr::from(u32::from(address) & mask))
            }
            IpAddr::V6(address) => {
                let mask = if prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - prefix)
                };
                IpAddr::V6(Ipv6Addr::from(u128::from(address) & mask))
            }
        };
        ensure!(
            canonical == address,
            "managed route `{value}` is not canonical"
        );
        Ok(Self {
            network: canonical,
            prefix,
        })
    }
}

impl fmt::Display for IpPrefix {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}/{}", self.network, self.prefix)
    }
}

pub(crate) fn ensure_valid_interface(interface: &str, context: &str) -> Result<()> {
    ensure!(
        !interface.is_empty()
            && interface.len() < 16
            && !interface.starts_with('-')
            && interface
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.')),
        "{context} contains an invalid interface name"
    );
    Ok(())
}

#[cfg_attr(target_os = "android", allow(dead_code))]
#[cfg(unix)]
pub(crate) fn effective_uid() -> u32 {
    // SAFETY: geteuid has no preconditions and does not mutate process state.
    unsafe { libc::geteuid() }
}

#[cfg(target_os = "linux")]
pub(crate) fn network_namespace_inode() -> Result<u64> {
    use std::os::unix::fs::MetadataExt;
    Ok(std::fs::metadata("/proc/self/ns/net")
        .context("inspect current Linux network namespace")?
        .ino())
}

#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub(crate) fn linux_scoped_state_path(
    profile: &Path,
    state_root: &Path,
    subdir: &str,
    domain_salt: &[u8],
    namespace_inode: u64,
    effective_uid: u32,
) -> PathBuf {
    let identity = std::fs::canonicalize(profile).unwrap_or_else(|_| profile.to_path_buf());
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain_salt);
    hasher.update(identity.to_string_lossy().as_bytes());
    hasher.update(&namespace_inode.to_le_bytes());
    hasher.update(&effective_uid.to_le_bytes());
    state_root
        .join(subdir)
        .join(format!("{}.json", hasher.finalize().to_hex()))
}

#[cfg_attr(target_os = "android", allow(dead_code))]
#[cfg(unix)]
pub(crate) fn open_private(path: &Path, create: bool) -> Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;

    let mut options = std::fs::OpenOptions::new();
    options
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    if create {
        options.create(true);
    }
    options
        .open(path)
        .with_context(|| format!("open `{}`", path.display()))
}

#[cfg_attr(target_os = "android", allow(dead_code))]
#[cfg(unix)]
pub(crate) fn acquire_state_lock(
    state_path: &Path,
    expected_uid: u32,
    label: &str,
) -> Result<std::fs::File> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::MetadataExt;

    let parent = state_path
        .parent()
        .with_context(|| format!("{label} state path has no parent"))?;
    crate::runtime::directories::ensure_private_directory(parent)?;
    let lock_path = state_path.with_extension("lock");
    let file = open_private(&lock_path, true)
        .with_context(|| format!("open {label} lock {}", lock_path.display()))?;
    let metadata = file
        .metadata()
        .with_context(|| format!("inspect {label} lock {}", lock_path.display()))?;
    ensure!(
        metadata.file_type().is_file(),
        "{label} lock {} is not a regular file",
        lock_path.display()
    );
    ensure!(
        metadata.uid() == expected_uid,
        "{label} lock {} is not owned by the effective uid",
        lock_path.display()
    );
    ensure!(
        metadata.mode() & 0o077 == 0,
        "{label} lock {} is accessible by group or other users",
        lock_path.display()
    );
    // SAFETY: flock only reads the valid file descriptor and does not outlive it.
    let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if result != 0 {
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::WouldBlock {
            anyhow::bail!(
                "another Spike process owns {label} state {}",
                state_path.display()
            );
        }
        return Err(error).with_context(|| format!("lock {label} state {}", state_path.display()));
    }
    Ok(file)
}

pub(crate) fn read_json_journal<T: DeserializeOwned>(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<Option<T>> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("inspect {}", path.display())),
    };
    ensure!(
        metadata.file_type().is_file(),
        "{label} {} is not a regular file",
        path.display()
    );
    ensure!(
        metadata.len() as usize <= max_bytes,
        "{label} {} exceeds {max_bytes} bytes",
        path.display()
    );
    let bytes = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
    let journal: T =
        serde_json::from_slice(&bytes).with_context(|| format!("parse {}", path.display()))?;
    Ok(Some(journal))
}

#[cfg(target_os = "macos")]
pub(crate) fn read_private_json_journal<T: DeserializeOwned>(
    path: &Path,
    expected_uid: u32,
    max_bytes: usize,
    label: &str,
) -> Result<Option<T>> {
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;

    let file = match open_private(path, false) {
        Ok(file) => file,
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
        {
            return Ok(None);
        }
        Err(error) => return Err(error),
    };
    let metadata = file
        .metadata()
        .with_context(|| format!("inspect {label}"))?;
    ensure!(
        metadata.uid() == expected_uid && metadata.is_file(),
        "{label} has unsafe ownership or type"
    );
    ensure!(
        metadata.len() <= max_bytes as u64,
        "{label} exceeds the size limit"
    );
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take((max_bytes + 1) as u64)
        .read_to_end(&mut bytes)
        .with_context(|| format!("read {label}"))?;
    ensure!(bytes.len() <= max_bytes, "{label} exceeds the size limit");
    let journal: T = serde_json::from_slice(&bytes).with_context(|| format!("parse {label}"))?;
    Ok(Some(journal))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ParentSync {
    BestEffort,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    Strict,
}

pub(crate) fn write_json_journal<T: Serialize>(
    path: &Path,
    journal: &T,
    max_bytes: usize,
    pretty: bool,
    label: &str,
    parent_sync: ParentSync,
) -> Result<()> {
    write_json_journal_with_sync(path, journal, max_bytes, pretty, label, |parent| {
        apply_parent_sync(parent, parent_sync, label)
    })
}

fn write_json_journal_with_sync<T: Serialize>(
    path: &Path,
    journal: &T,
    max_bytes: usize,
    pretty: bool,
    label: &str,
    sync: impl FnOnce(&Path) -> Result<()>,
) -> Result<()> {
    let mut bytes = if pretty {
        let mut encoded = serde_json::to_vec_pretty(journal)?;
        encoded.push(b'\n');
        encoded
    } else {
        serde_json::to_vec(journal).with_context(|| format!("serialize {label}"))?
    };
    ensure!(
        bytes.len() <= max_bytes,
        "{label} exceeds {max_bytes} bytes"
    );
    let parent = path
        .parent()
        .with_context(|| format!("{label} path has no parent"))?;
    crate::runtime::directories::ensure_private_directory(parent)?;
    let filename = path
        .file_name()
        .and_then(|name| name.to_str())
        .with_context(|| format!("{label} filename is not valid UTF-8"))?;
    let temporary = parent.join(format!(
        ".{filename}.tmp-{}-{:016x}",
        std::process::id(),
        rand::random::<u64>()
    ));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    }
    let result = (|| -> Result<()> {
        let mut file = options
            .open(&temporary)
            .with_context(|| format!("create {}", temporary.display()))?;
        file.write_all(&bytes)
            .with_context(|| format!("write {}", temporary.display()))?;
        file.sync_all()
            .with_context(|| format!("sync {}", temporary.display()))?;
        std::fs::rename(&temporary, path).with_context(|| format!("replace {}", path.display()))?;
        sync(parent)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    // Keep `bytes` live until after write_all.
    let _ = &mut bytes;
    result
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn remove_state_file(path: &Path) -> Result<()> {
    remove_state_file_with_sync(path, |parent| {
        if let Some(parent) = parent {
            sync_parent(parent);
        }
        Ok(())
    })
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn remove_state_file_strict(path: &Path, label: &str) -> Result<()> {
    remove_state_file_with_sync(path, |parent| {
        let parent = parent.context("state path has no parent")?;
        sync_parent_strict(parent, label)
    })
}

fn remove_state_file_with_sync(
    path: &Path,
    sync: impl FnOnce(Option<&Path>) -> Result<()>,
) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => {
            sync(path.parent())?;
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("remove {}", path.display())),
    }
}

fn apply_parent_sync(parent: &Path, mode: ParentSync, label: &str) -> Result<()> {
    match mode {
        ParentSync::BestEffort => {
            sync_parent(parent);
            Ok(())
        }
        ParentSync::Strict => sync_parent_strict(parent, label),
    }
}

pub(crate) fn sync_parent(parent: &Path) {
    if let Ok(directory) = std::fs::File::open(parent) {
        let _ = directory.sync_all();
    }
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn sync_parent_strict(parent: &Path, label: &str) -> Result<()> {
    let dir_label = label.strip_suffix(" journal").unwrap_or(label);
    std::fs::File::open(parent)
        .with_context(|| format!("open {dir_label} state directory"))?
        .sync_all()
        .with_context(|| format!("sync {dir_label} state directory"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn test_temp_dir(prefix: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "spike-state-journal-{prefix}-{}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn sync_parent_strict_propagates_open_failure() {
        let missing = test_temp_dir("missing-parent").join("does-not-exist");
        let err = sync_parent_strict(&missing, "macOS route journal").unwrap_err();
        assert!(
            format!("{err:#}").contains("open macOS route state directory"),
            "unexpected error: {err:#}"
        );
        let _ = std::fs::remove_dir_all(missing.parent().unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn sync_parent_strict_propagates_sync_failure() {
        // `/dev/null` opens cleanly but rejects fsync with EINVAL on Unix.
        let err = sync_parent_strict(Path::new("/dev/null"), "macOS route journal").unwrap_err();
        assert!(
            format!("{err:#}").contains("sync macOS route state directory"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn journal_write_and_remove_propagate_injected_parent_sync_failure() {
        let dir = test_temp_dir("injected-sync");
        let path = dir.join("route.json");

        let write_err = write_json_journal_with_sync(
            &path,
            &serde_json::json!({"ok": true}),
            4096,
            false,
            "macOS route journal",
            |_| anyhow::bail!("injected parent sync failure"),
        )
        .unwrap_err();
        assert!(format!("{write_err:#}").contains("injected parent sync failure"));

        let remove_err = remove_state_file_with_sync(&path, |_| {
            anyhow::bail!("injected remove parent sync failure")
        })
        .unwrap_err();
        assert!(format!("{remove_err:#}").contains("injected remove parent sync failure"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
