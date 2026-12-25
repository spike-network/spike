//! Guardrail: real subscription hosts/credentials must never enter the repo.
//!
//! Temporary local debugging with real nodes is fine — keep it untracked
//! (e.g. `*.conf`, `scratch/`) and never commit it.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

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

fn should_scan(path: &Path) -> bool {
    let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");
    matches!(
        ext,
        "rs" | "md"
            | "toml"
            | "txt"
            | "list"
            | "json"
            | "yml"
            | "yaml"
            | "sh"
            | "lock"
            | "conf"
            | "dconf"
            | "sgmodule"
            | "spp"
    )
}

fn collect_versioned_text_files(root: &Path) -> Vec<PathBuf> {
    let output = Command::new("git")
        .args(["ls-files", "-z", "--cached", "--"])
        .current_dir(root)
        .output()
        .expect("run git ls-files for secret guard");
    assert!(
        output.status.success(),
        "git ls-files failed for secret guard: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    String::from_utf8(output.stdout)
        .expect("tracked paths must be UTF-8")
        .split('\0')
        .filter(|path| !path.is_empty())
        .map(|path| root.join(path))
        .filter(|path| should_scan(path))
        .collect()
}

#[test]
fn source_tree_has_no_banned_subscription_markers() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let self_abs = root.join("tests/ci/no_secrets_in_vcs.rs");

    let files = collect_versioned_text_files(&root);
    assert!(!files.is_empty(), "expected to scan source files");

    let banned = banned_markers();
    let mut hits = Vec::new();
    for path in files {
        // Do not flag this guard file itself.
        if path == self_abs || path.ends_with("tests/ci/no_secrets_in_vcs.rs") {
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
}

#[test]
fn profile_formats_are_in_the_secret_scan() {
    for path in [
        "profile.conf",
        "include.dconf",
        "module.sgmodule",
        "subscription.spp",
    ] {
        assert!(should_scan(Path::new(path)), "did not scan {path}");
    }
}
