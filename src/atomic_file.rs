use std::io;
use std::path::Path;
use std::time::{Duration, SystemTime};

const STALE_ATOMIC_TEMP_AGE: Duration = Duration::from_secs(24 * 60 * 60);
const MAX_TEMP_ENTRIES_SCANNED: usize = 1024;

pub(crate) fn cleanup_stale_temps(parent: &Path, prefix: &str, suffix: &str) -> io::Result<usize> {
    cleanup_stale_temps_older_than(parent, prefix, suffix, STALE_ATOMIC_TEMP_AGE)
}

fn cleanup_stale_temps_older_than(
    parent: &Path,
    prefix: &str,
    suffix: &str,
    stale_after: Duration,
) -> io::Result<usize> {
    let now = SystemTime::now();
    let mut removed = 0;
    for entry in std::fs::read_dir(parent)?.take(MAX_TEMP_ENTRIES_SCANNED) {
        let Ok(entry) = entry else { continue };
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if !name.starts_with(prefix) || !name.ends_with(suffix) {
            continue;
        }
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if !file_type.is_file() && !file_type.is_symlink() {
            continue;
        }
        let Ok(modified) = entry.metadata().and_then(|metadata| metadata.modified()) else {
            continue;
        };
        if now
            .duration_since(modified)
            .is_ok_and(|age| age >= stale_after)
            && std::fs::remove_file(entry.path()).is_ok()
        {
            removed += 1;
        }
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleanup_is_bounded_to_the_target_pattern() {
        let root = std::env::temp_dir().join(format!(
            "spike-stale-atomic-temp-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let stale = root.join(".state.json.tmp-old");
        let unrelated = root.join(".other.json.tmp-old");
        std::fs::write(&stale, b"stale").unwrap();
        std::fs::write(&unrelated, b"keep").unwrap();

        assert_eq!(
            cleanup_stale_temps_older_than(&root, ".state.json.tmp-", "", Duration::ZERO,).unwrap(),
            1
        );
        assert!(!stale.exists());
        assert!(unrelated.exists());
        std::fs::remove_dir_all(root).unwrap();
    }
}
