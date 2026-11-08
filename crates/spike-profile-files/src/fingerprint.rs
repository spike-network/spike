//! Content and identity fingerprints that bind file actions to the sources
//! they were planned against.

use crate::read::read_file;
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use spike_fs::identity::path_identity;
use std::path::{Path, PathBuf};

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileFileFingerprint {
    pub path: PathBuf,
    pub sha256: String,
    pub identity: Option<[u64; 2]>,
}

/// Sorted `.conf` roots of a configuration directory, bounded and without symlinks.
pub fn roots(directory: &Path) -> Result<Vec<PathBuf>> {
    let mut result = Vec::new();
    for (index, entry) in std::fs::read_dir(directory)?.enumerate() {
        ensure!(
            index < 4096,
            "configuration directory exceeds the entry limit"
        );
        let entry = entry?;
        if entry
            .path()
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("conf"))
        {
            ensure!(
                entry.file_type()?.is_file(),
                "configuration root must be a regular file without a symlink"
            );
            result.push(entry.path());
            ensure!(
                result.len() <= 128,
                "configuration directory exceeds the profile limit"
            );
        }
    }
    result.sort();
    Ok(result)
}

pub fn fingerprint(path: &Path, expected: Option<&[u8]>) -> Result<ProfileFileFingerprint> {
    let bytes = read_file(path)?;
    ensure!(
        expected.is_none_or(|expected| bytes == expected),
        "configuration sources changed; reopen the file action"
    );
    Ok(ProfileFileFingerprint {
        path: path.to_path_buf(),
        sha256: hex::encode(Sha256::digest(&bytes)),
        identity: path_identity(path)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scratch::Scratch;

    #[test]
    fn fingerprints_bind_content_and_identity() {
        let scratch = Scratch::new();
        let path = scratch.write("Example.conf", b"[General]\n");
        let planned = fingerprint(&path, Some(b"[General]\n")).unwrap();
        assert_eq!(planned.sha256, hex::encode(Sha256::digest(b"[General]\n")));
        assert!(planned.identity.is_some());
        assert!(fingerprint(&path, Some(b"[Rule]\n")).is_err());
        let replacement = scratch.write("Replacement.conf", b"[General]\n");
        std::fs::rename(&replacement, &path).unwrap();
        assert!(fingerprint(&path, None).unwrap() != planned);
    }

    #[test]
    fn roots_are_sorted_conf_files() {
        let scratch = Scratch::new();
        let second = scratch.write("b.conf", b"");
        let first = scratch.write("A.CONF", b"");
        scratch.write("notes.txt", b"");
        assert_eq!(roots(scratch.path()).unwrap(), vec![first, second]);
        std::fs::create_dir(scratch.path().join("nested.conf")).unwrap();
        assert!(roots(scratch.path()).is_err());
    }
}
