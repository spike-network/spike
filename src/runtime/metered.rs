//! Metered network mode: while enabled, only allowed local processes may open
//! new client connections. Flows without an attributed process, including
//! forwarded and remote clients, are refused. Runtime-owned traffic such as
//! DNS upstreams and resource downloads does not pass this gate.
//!
//! The current network's `cellular-mode` turns the mode on when the network
//! becomes current and off when it stops being current, unless the operator
//! changed the mode in between.

use anyhow::{Result, ensure};
use arc_swap::ArcSwap;
use std::borrow::Cow;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

const MAX_ALLOWED_PROCESS_PATHS: usize = 256;
const MAX_PROCESS_PATH_BYTES: usize = 4_096;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct MeteredState {
    enabled: bool,
    automatic: bool,
    network_requested: bool,
    allowed: Arc<[String]>,
    /// `allowed` in the form `PathStyle::key` compares.
    keys: Arc<[String]>,
}

/// A change caused by the current network rather than the operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MeteredTransition {
    Enabled,
    Disabled,
}

#[derive(Debug, Default)]
pub(crate) struct MeteredMode {
    state: ArcSwap<MeteredState>,
    /// Serialises read-modify-write updates; readers only load `state`.
    update: std::sync::Mutex<()>,
    rejected: AtomicU64,
}

impl MeteredMode {
    pub(crate) fn enabled(&self) -> bool {
        self.state.load().enabled
    }

    /// Whether a flow from `process_path` may open a connection now.
    pub(crate) fn allows(&self, process_path: Option<&str>) -> bool {
        let state = self.state.load();
        if !state.enabled {
            return true;
        }
        let allowed = process_path.is_some_and(|path| {
            let path = HOST_PATHS.key(path);
            state
                .keys
                .iter()
                .any(|entry| HOST_PATHS.contains(entry, &path))
        });
        if !allowed {
            self.rejected.fetch_add(1, Ordering::Relaxed);
        }
        allowed
    }

    pub(crate) fn set_enabled(&self, enabled: bool) {
        self.modify(|state| {
            state.enabled = enabled;
            state.automatic = false;
        });
    }

    pub(crate) fn set_allowed_process_paths(&self, paths: Vec<String>) -> Result<()> {
        let (allowed, keys) = HOST_PATHS.normalize_all(paths)?;
        self.modify(|state| {
            state.allowed = allowed.into();
            state.keys = keys.into();
        });
        Ok(())
    }

    /// Follow the current network's request. Only an edge changes the mode,
    /// so an operator choice made on this network stays until it is left.
    pub(crate) fn observe_network(&self, requested: bool) -> Option<MeteredTransition> {
        let mut transition = None;
        self.modify(|state| {
            if requested == state.network_requested {
                return;
            }
            state.network_requested = requested;
            if requested && !state.enabled {
                state.enabled = true;
                state.automatic = true;
                transition = Some(MeteredTransition::Enabled);
            } else if !requested && state.automatic {
                state.enabled = false;
                state.automatic = false;
                transition = Some(MeteredTransition::Disabled);
            }
        });
        transition
    }

    pub(crate) fn status(&self) -> crate::runtime::ControlMeteredMode {
        let state = self.state.load();
        crate::runtime::ControlMeteredMode {
            enabled: state.enabled,
            automatic: state.automatic,
            allowed_process_paths: state.allowed.to_vec(),
            rejected_connections: self.rejected.load(Ordering::Relaxed),
        }
    }

    fn modify(&self, change: impl FnOnce(&mut MeteredState)) {
        let _guard = self
            .update
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut next = self.state.load().as_ref().clone();
        change(&mut next);
        self.state.store(Arc::new(next));
    }
}

/// Process paths follow the host's conventions. Windows paths take either
/// separator, compare case-insensitively, and are rooted at a drive or a UNC
/// share.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PathStyle {
    Posix,
    Windows,
}

const HOST_PATHS: PathStyle = if cfg!(windows) {
    PathStyle::Windows
} else {
    PathStyle::Posix
};

impl PathStyle {
    fn separator(self) -> char {
        match self {
            Self::Posix => '/',
            Self::Windows => '\\',
        }
    }

    /// Validated, de-duplicated entries for display, and their match keys.
    fn normalize_all(self, paths: Vec<String>) -> Result<(Vec<String>, Vec<String>)> {
        ensure!(
            paths.len() <= MAX_ALLOWED_PROCESS_PATHS,
            "at most {MAX_ALLOWED_PROCESS_PATHS} allowed process paths are supported"
        );
        let mut allowed = Vec::with_capacity(paths.len());
        let mut keys = Vec::with_capacity(paths.len());
        for path in paths {
            ensure!(
                self.is_absolute(&path) && path.len() <= MAX_PROCESS_PATH_BYTES,
                "allowed process paths must be absolute and at most {MAX_PROCESS_PATH_BYTES} bytes"
            );
            ensure!(
                !path.contains('\0'),
                "allowed process paths must not contain NUL"
            );
            let path = self.trim(&path);
            let key = self.key(&path).into_owned();
            if !keys.contains(&key) {
                allowed.push(path);
                keys.push(key);
            }
        }
        Ok((allowed, keys))
    }

    fn is_absolute(self, path: &str) -> bool {
        match self {
            Self::Posix => path.starts_with('/'),
            Self::Windows => match path.as_bytes() {
                [drive, b':', b'\\' | b'/', ..] => drive.is_ascii_alphabetic(),
                [b'\\' | b'/', b'\\' | b'/', host, ..] => !matches!(host, b'\\' | b'/'),
                _ => false,
            },
        }
    }

    /// Native separators without trailing ones, except at a root.
    fn trim(self, path: &str) -> String {
        let path = match self {
            Self::Posix => Cow::Borrowed(path),
            Self::Windows => Cow::Owned(path.replace('/', "\\")),
        };
        let trimmed = path.trim_end_matches(self.separator());
        match self {
            Self::Posix if trimmed.is_empty() => "/".into(),
            Self::Windows if trimmed.len() == 2 && trimmed.ends_with(':') => format!("{trimmed}\\"),
            _ => trimmed.into(),
        }
    }

    fn key(self, path: &str) -> Cow<'_, str> {
        match self {
            Self::Posix => Cow::Borrowed(path),
            Self::Windows => Cow::Owned(path.replace('/', "\\").to_lowercase()),
        }
    }

    /// An entry allows its exact executable or anything inside it, so an
    /// application bundle or directory also covers its helpers. Both sides
    /// are keys.
    fn contains(self, entry: &str, path: &str) -> bool {
        if entry.ends_with(self.separator()) {
            return path.starts_with(entry);
        }
        path.strip_prefix(entry)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(self.separator()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_mode_allows_everything_without_counting() {
        let mode = MeteredMode::default();
        assert!(mode.allows(None));
        assert!(mode.allows(Some("/usr/bin/mock")));
        assert_eq!(mode.status().rejected_connections, 0);
    }

    #[cfg(unix)]
    #[test]
    fn enabled_mode_allows_listed_executables_and_bundle_contents_only() {
        let mode = MeteredMode::default();
        mode.set_allowed_process_paths(vec![
            "/Applications/Mock.app/".into(),
            "/usr/bin/mock-tool".into(),
            "/usr/bin/mock-tool".into(),
        ])
        .unwrap();
        mode.set_enabled(true);
        assert!(mode.allows(Some("/Applications/Mock.app/Contents/MacOS/Mock")));
        assert!(mode.allows(Some(
            "/Applications/Mock.app/Contents/Frameworks/Mock Helper.app/Contents/MacOS/Mock Helper"
        )));
        assert!(mode.allows(Some("/usr/bin/mock-tool")));
        assert!(!mode.allows(Some("/Applications/Mock.app.other/Contents/MacOS/Mock")));
        assert!(!mode.allows(Some("/usr/bin/mock-tool-2")));
        assert!(!mode.allows(None));
        let status = mode.status();
        assert_eq!(
            status.allowed_process_paths,
            vec!["/Applications/Mock.app", "/usr/bin/mock-tool"]
        );
        assert_eq!(status.rejected_connections, 3);
    }

    #[test]
    fn allowed_paths_must_be_bounded_absolute_paths() {
        let mode = MeteredMode::default();
        assert!(
            mode.set_allowed_process_paths(vec!["mock-tool".into()])
                .is_err()
        );
        assert!(
            mode.set_allowed_process_paths(vec![format!("/{}", "a".repeat(4_096))])
                .is_err()
        );
        assert!(
            mode.set_allowed_process_paths(vec!["/usr/bin/mock\0".into()])
                .is_err()
        );
        assert!(
            mode.set_allowed_process_paths(vec!["/usr/bin/mock".into(); 257])
                .is_err()
        );
        assert!(mode.status().allowed_process_paths.is_empty());
    }

    #[test]
    fn windows_paths_match_case_insensitively_under_drive_and_share_roots() {
        let windows = PathStyle::Windows;
        let (allowed, keys) = windows
            .normalize_all(vec![
                r"C:\Program Files\Mock\".into(),
                "c:/program files/mock".into(),
                r"D:\".into(),
                r"\\fileserver.example.test\tools\mock-tool.exe".into(),
            ])
            .unwrap();
        assert_eq!(
            allowed,
            vec![
                r"C:\Program Files\Mock",
                r"D:\",
                r"\\fileserver.example.test\tools\mock-tool.exe"
            ]
        );
        let allows = |path: &str| {
            let path = windows.key(path);
            keys.iter().any(|entry| windows.contains(entry, &path))
        };
        assert!(allows(r"C:\PROGRAM FILES\Mock\bin\mock.exe"));
        assert!(allows(r"C:\Program Files\Mock"));
        assert!(allows(r"d:\games\mock.exe"));
        assert!(allows(r"\\FileServer.example.test\tools\mock-tool.exe"));
        assert!(!allows(r"C:\Program Files\Mock Other\mock.exe"));
        assert!(!allows(r"E:\mock.exe"));
        assert!(!allows(
            r"\\fileserver.example.test\tools\mock-tool.exe.bak"
        ));

        for relative in [
            r"mock.exe",
            r"C:mock.exe",
            r"\mock.exe",
            r"\\\mock",
            "/usr/bin/mock",
        ] {
            assert!(
                windows.normalize_all(vec![relative.into()]).is_err(),
                "{relative}"
            );
        }
        assert!(
            PathStyle::Posix
                .normalize_all(vec![r"C:\Program Files\Mock".into()])
                .is_err()
        );
    }

    #[test]
    fn network_edges_toggle_only_automatic_state() {
        let mode = MeteredMode::default();
        assert_eq!(mode.observe_network(true), Some(MeteredTransition::Enabled));
        assert!(mode.status().automatic);
        // Repeated reports of the same network change nothing.
        assert_eq!(mode.observe_network(true), None);
        assert_eq!(
            mode.observe_network(false),
            Some(MeteredTransition::Disabled)
        );
        assert!(!mode.enabled());

        // Turning the mode off on a metered network sticks until it is left.
        mode.observe_network(true);
        mode.set_enabled(false);
        assert_eq!(mode.observe_network(true), None);
        assert!(!mode.enabled());
        assert_eq!(mode.observe_network(false), None);
        assert_eq!(mode.observe_network(true), Some(MeteredTransition::Enabled));

        // An operator-enabled mode survives leaving a metered network.
        mode.set_enabled(true);
        assert_eq!(mode.observe_network(false), None);
        assert!(mode.enabled());
        assert!(!mode.status().automatic);
        // Arriving while already enabled keeps the operator's choice.
        assert_eq!(mode.observe_network(true), None);
        assert!(!mode.status().automatic);
    }
}
