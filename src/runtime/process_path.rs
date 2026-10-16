//! Conventions of the executable paths that process attribution reports.
//! Windows paths take either separator, compare case-insensitively, and are
//! rooted at a drive or a UNC share.

use std::borrow::Cow;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PathStyle {
    Posix,
    Windows,
}

pub(crate) const HOST_PATHS: PathStyle = if cfg!(windows) {
    PathStyle::Windows
} else {
    PathStyle::Posix
};

impl PathStyle {
    pub(crate) fn separator(self) -> char {
        match self {
            Self::Posix => '/',
            Self::Windows => '\\',
        }
    }

    pub(crate) fn is_separator(self, character: char) -> bool {
        character == '/' || (self == Self::Windows && character == '\\')
    }

    /// Whether two characters of a name or path compare equal.
    pub(crate) fn same(self, first: char, second: char) -> bool {
        match self {
            Self::Posix => first == second,
            Self::Windows => {
                (self.is_separator(first) && self.is_separator(second))
                    || first.to_lowercase().eq(second.to_lowercase())
            }
        }
    }

    pub(crate) fn starts_with(self, path: &str, prefix: &str) -> bool {
        match self {
            Self::Posix => path.starts_with(prefix),
            Self::Windows => {
                let mut path = path.chars();
                prefix
                    .chars()
                    .all(|unit| path.next().is_some_and(|other| self.same(unit, other)))
            }
        }
    }

    pub(crate) fn is_absolute(self, path: &str) -> bool {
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
    pub(crate) fn trim(self, path: &str) -> String {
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

    pub(crate) fn key(self, path: &str) -> Cow<'_, str> {
        match self {
            Self::Posix => Cow::Borrowed(path),
            Self::Windows => Cow::Owned(path.replace('/', "\\").to_lowercase()),
        }
    }

    /// An entry allows its exact executable or anything inside it, so an
    /// application bundle or directory also covers its helpers. Both sides
    /// are keys.
    pub(crate) fn contains(self, entry: &str, path: &str) -> bool {
        if entry.ends_with(self.separator()) {
            return path.starts_with(entry);
        }
        path.strip_prefix(entry)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(self.separator()))
    }
}
