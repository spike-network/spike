//! Guardrail: real subscription hosts/credentials must never enter the repo.
//!
//! Temporary local debugging with real nodes is fine — keep it untracked
//! (e.g. `*.conf`, `scratch/`) and never commit it.

use std::fs;
use std::path::{Path, PathBuf};

/// Banned markers assembled at runtime so this file does not contain the
/// raw secret strings as contiguous literals in the tree scan.
fn banned_markers() -> Vec<String> {
    vec![
        // former subscription CDN / node domain fragments
        format!("{}{}", "xna", "2.net"),
        format!("{}{}", "misdn.", "stream"),
        format!("{}{}", "misaka.", "io"),
        // password that was briefly in a unit test (rotated/scrubbed from history)
        format!("{}{}", "fpwi", "4bjn"),
    ]
}

fn collect_text_files(root: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for ent in entries.flatten() {
        let path = ent.path();
        let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if name == "target" || name == ".git" {
            continue;
        }
        if path.is_dir() {
            collect_text_files(&path, out);
            continue;
        }
        let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");
        if matches!(
            ext,
            "rs" | "md" | "toml" | "txt" | "list" | "json" | "yml" | "yaml" | "sh" | "lock"
        ) {
            out.push(path);
        }
    }
}

#[test]
fn source_tree_has_no_banned_subscription_markers() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let self_path = PathBuf::from(file!());
    // file! may be relative; normalize against manifest
    let self_abs = root.join("tests/no_secrets_in_vcs.rs");

    let mut files = Vec::new();
    collect_text_files(&root, &mut files);
    assert!(!files.is_empty(), "expected to scan source files");

    let banned = banned_markers();
    let mut hits = Vec::new();
    for path in files {
        // Do not flag this guard file itself.
        if path == self_abs || path.ends_with("tests/no_secrets_in_vcs.rs") {
            continue;
        }
        // notes that document the policy may mention the rule without secrets;
        // still scan them for actual domain fragments.
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        for ban in &banned {
            if text.contains(ban) {
                hits.push(format!("{}: contains banned marker", path.display()));
            }
        }
    }

    assert!(
        hits.is_empty(),
        "banned real-node markers found in versioned sources (use mocks only; real nodes must stay untracked):\n{}",
        hits.join("\n")
    );

    // silence unused warning if file! path differs
    let _ = self_path;
}
