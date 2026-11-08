//! Bounded reads of profile files and their local dependencies.

use anyhow::{Context, Result, ensure};
use std::io::Read;
use std::path::Path;

/// Upper bound on a single profile or local dependency file.
pub const MAX_FILE_BYTES: u64 = 8 * 1024 * 1024;

/// Read a regular file of at most [`MAX_FILE_BYTES`].
pub fn read_file(path: &Path) -> Result<Vec<u8>> {
    read_file_with_limit(path, MAX_FILE_BYTES)
}

/// Read a regular rule resource file within the rule-set source limit.
pub fn read_rule_resource_file(path: &Path) -> Result<Vec<u8>> {
    read_file_with_limit(
        path,
        spike_profile::profile::DEFAULT_MAX_RULESET_SOURCE_BYTES as u64,
    )
}

fn read_file_with_limit(path: &Path, limit: u64) -> Result<Vec<u8>> {
    ensure!(
        std::fs::metadata(path)?.is_file(),
        "import dependency is not a regular file"
    );
    let file = std::fs::File::open(path).context("import dependency is unreadable")?;
    ensure!(
        file.metadata()?.is_file(),
        "import dependency is not a regular file"
    );
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= limit,
        "import dependency exceeds the {limit} byte limit"
    );
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scratch::Scratch;

    #[test]
    fn reads_regular_files_up_to_the_limit() {
        let scratch = Scratch::new();
        let path = scratch.write("Example.conf", b"[General]\n");
        assert_eq!(read_file_with_limit(&path, 10).unwrap(), b"[General]\n");
        let error = read_file_with_limit(&path, 9).unwrap_err().to_string();
        assert!(error.contains("exceeds the 9 byte limit"), "{error}");
        assert!(read_file(scratch.path()).is_err());
        assert!(read_file(&scratch.path().join("Missing.conf")).is_err());
    }
}
