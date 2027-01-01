//! Build the embedded spike-web SPA on demand.
//!
//! This script rebuilds the compressed payloads under Cargo's `OUT_DIR` from
//! the workspace `ui/` sources whenever the SPA fingerprint changes or the
//! payloads are missing. Node (>= 26) is required on the build machine for
//! the Vite step; Brotli compression itself runs in-process.
//!
//! The fingerprint is a content hash of the `ui/` sources, so touching any
//! file under `ui/` (excluding `node_modules`/`dist`) triggers a rebuild.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

const BINARY_INPUTS: &[&str] = &[
    "Cargo.toml",
    "Cargo.lock",
    "crates/spike-app/Cargo.toml",
    "crates/spike-app/build.rs",
    "crates/spike-app/src",
    "crates/spike-control-client/Cargo.toml",
    "crates/spike-control-client/src",
    "crates/spike-control-types/Cargo.toml",
    "crates/spike-control-types/src",
    "crates/spike-transport/Cargo.toml",
    "crates/spike-transport/src",
    "crates/protocols/spike-shadowsocks/Cargo.toml",
    "crates/protocols/spike-shadowsocks/src",
    "crates/protocols/spike-vmess/Cargo.toml",
    "crates/protocols/spike-vmess/src",
    "crates/protocols/spike-snell/Cargo.toml",
    "crates/protocols/spike-snell/src",
    "crates/protocols/spike-trojan/Cargo.toml",
    "crates/protocols/spike-trojan/src",
    "crates/protocols/spike-anytls/Cargo.toml",
    "crates/protocols/spike-anytls/src",
    "crates/protocols/spike-quic/Cargo.toml",
    "crates/protocols/spike-quic/src",
    "crates/spike-state/Cargo.toml",
    "crates/spike-state/src",
    "crates/spike-fs/Cargo.toml",
    "crates/spike-fs/src",
    "crates/spike-profile-files/Cargo.toml",
    "crates/spike-profile-files/src",
    "src",
    "crates/spike-profile",
];
const DIRTY_BINARY_INPUTS: &[&str] = &[
    "Cargo.toml",
    "Cargo.lock",
    "crates/spike-app/Cargo.toml",
    "crates/spike-app/build.rs",
    "crates/spike-app/src",
    "crates/spike-control-client/Cargo.toml",
    "crates/spike-control-client/src",
    "crates/spike-control-types/Cargo.toml",
    "crates/spike-control-types/src",
    "crates/spike-transport/Cargo.toml",
    "crates/spike-transport/src",
    "crates/protocols/spike-shadowsocks/Cargo.toml",
    "crates/protocols/spike-shadowsocks/src",
    "crates/protocols/spike-vmess/Cargo.toml",
    "crates/protocols/spike-vmess/src",
    "crates/protocols/spike-snell/Cargo.toml",
    "crates/protocols/spike-snell/src",
    "crates/protocols/spike-trojan/Cargo.toml",
    "crates/protocols/spike-trojan/src",
    "crates/protocols/spike-anytls/Cargo.toml",
    "crates/protocols/spike-anytls/src",
    "crates/protocols/spike-quic/Cargo.toml",
    "crates/protocols/spike-quic/src",
    "crates/spike-state/Cargo.toml",
    "crates/spike-state/src",
    "crates/spike-fs/Cargo.toml",
    "crates/spike-fs/src",
    "crates/spike-profile-files/Cargo.toml",
    "crates/spike-profile-files/src",
    "src",
    "ui",
    "crates/spike-profile",
];

/// Windows gives the main thread 1 MiB, which the CLI's large command
/// dispatch frame overflows in debug builds; match the 8 MiB Unix default.
fn emit_windows_stack() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    match std::env::var("CARGO_CFG_TARGET_ENV").as_deref() {
        Ok("msvc") => println!("cargo:rustc-link-arg-bins=/STACK:8388608"),
        Ok("gnu") => println!("cargo:rustc-link-arg-bins=-Wl,--stack,8388608"),
        _ => {}
    }
}

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("manifest dir"));
    let root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("spike-app must live under crates/")
        .to_path_buf();
    emit_git_version(&root);
    emit_windows_stack();

    let ui_dir = root.join("ui");
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR")).join("ui");

    println!(
        "cargo:rerun-if-changed={}",
        ui_dir.join("package.json").display()
    );
    if !ui_dir.join("package.json").exists() {
        println!("cargo:warning=ui/ sources missing; the web dashboard will not be embedded");
        return;
    }
    watch_ui_sources(&ui_dir);

    let fingerprint = ui_fingerprint(&ui_dir);
    let manifest = out_dir.join("manifest.txt");
    let up_to_date = out_dir.join("index.html.br").exists()
        && out_dir.join("assets/ui.js.br").exists()
        && out_dir.join("assets/ui.css.br").exists()
        && out_dir.join("index.html").exists()
        && out_dir.join("assets/ui.js").exists()
        && out_dir.join("assets/ui.css").exists()
        && std::fs::read_to_string(&manifest).ok().as_deref() == Some(fingerprint.as_str());
    if up_to_date {
        return;
    }

    println!("cargo:warning=rebuilding embedded spike-web SPA (ui/ changed)");
    ensure_ui_dependencies(&ui_dir);
    npm(&ui_dir, &["run", "build"]);

    let dist = ui_dir.join("dist");
    std::fs::create_dir_all(out_dir.join("assets")).expect("create output dir");
    for (src, dst) in [
        ("index.html", "index.html.br"),
        ("assets/ui.js", "assets/ui.js.br"),
        ("assets/ui.css", "assets/ui.css.br"),
    ] {
        let data = std::fs::read(dist.join(src))
            .unwrap_or_else(|e| panic!("missing ui build output {src}: {e}"));
        let compressed = compress_brotli(&data);
        std::fs::write(out_dir.join(src), &data).unwrap_or_else(|e| panic!("write {src}: {e}"));
        std::fs::write(out_dir.join(dst), compressed)
            .unwrap_or_else(|e| panic!("write {dst}: {e}"));
    }
    std::fs::write(manifest, fingerprint).expect("write manifest");
}

/// Expose the exact source revision used by Clap's `-V`/`--version` output.
///
/// The dirty suffix describes inputs that can change the produced binary, not
/// unrelated documentation or tests. Builders without Git metadata inject the
/// commit and optional dirty state explicitly.
fn emit_git_version(root: &Path) {
    println!("cargo:rerun-if-env-changed=SPIKE_BUILD_GIT_COMMIT");
    println!("cargo:rerun-if-env-changed=SPIKE_BUILD_GIT_DIRTY");
    let injected_dirty = injected_dirty_state();
    if let Some(commit) = std::env::var("SPIKE_BUILD_GIT_COMMIT")
        .ok()
        .and_then(|value| short_commit_id(&value))
    {
        let revision = revision_with_dirty(commit, injected_dirty.unwrap_or(false));
        println!("cargo:rustc-env=SPIKE_BUILD_GIT_REVISION={revision}");
        return;
    }
    watch_binary_inputs(root);
    watch_git_revision(root);

    let commit = git_output(root, &["rev-parse", "--short=8", "HEAD"])
        .and_then(|value| short_commit_id(&value));
    let dirty = injected_dirty.unwrap_or_else(|| git_binary_inputs_are_dirty(root));
    let revision = revision_with_dirty(commit.unwrap_or_else(|| "unknown".to_string()), dirty);
    println!("cargo:rustc-env=SPIKE_BUILD_GIT_REVISION={revision}");
}

fn watch_binary_inputs(root: &Path) {
    for path in BINARY_INPUTS {
        let path = root.join(path);
        if path.exists() {
            println!("cargo:rerun-if-changed={}", path.display());
        }
    }
}

fn watch_git_revision(root: &Path) {
    if let Some(path) = git_output(root, &["rev-parse", "--git-path", "HEAD"]) {
        println!("cargo:rerun-if-changed={}", root.join(path).display());
    }
    if let Some(reference) = git_output(root, &["symbolic-ref", "-q", "HEAD"])
        && let Some(path) = git_output(root, &["rev-parse", "--git-path", &reference])
    {
        println!("cargo:rerun-if-changed={}", root.join(path).display());
    }
}

fn injected_dirty_state() -> Option<bool> {
    let value = std::env::var("SPIKE_BUILD_GIT_DIRTY").ok()?;
    match value.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" => Some(true),
        "0" | "false" | "no" => Some(false),
        _ => panic!("SPIKE_BUILD_GIT_DIRTY must be true/false or 1/0"),
    }
}

fn git_binary_inputs_are_dirty(root: &Path) -> bool {
    let output = Command::new("git")
        .args(["status", "--porcelain=v1", "--untracked-files=no", "--"])
        .args(DIRTY_BINARY_INPUTS)
        .current_dir(root)
        .output();
    output.is_ok_and(|output| output.status.success() && !output.stdout.is_empty())
}

fn revision_with_dirty(mut revision: String, dirty: bool) -> String {
    if dirty {
        revision.push_str("-dirty");
    }
    revision
}

fn git_output(root: &Path, args: &[&str]) -> Option<String> {
    let output = Command::new("git")
        .args(args)
        .current_dir(root)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8(output.stdout)
        .ok()
        .map(|value| value.trim().to_string())
}

fn short_commit_id(value: &str) -> Option<String> {
    let value = value.trim();
    if !(7..=40).contains(&value.len()) || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    Some(value[..value.len().min(8)].to_string())
}

/// Run a deterministic dependency install unless the last successful `npm ci`
/// used the current manifest and lockfile. The stamp lives inside
/// `node_modules`, so `npm ci` removes it before reinstalling and an interrupted
/// install can never be mistaken for a complete tree.
fn ensure_ui_dependencies(ui_dir: &Path) {
    let node_modules = ui_dir.join("node_modules");
    let stamp = node_modules.join(".spike-npm-ci-complete");
    let fingerprint = ui_dependency_fingerprint(ui_dir);
    let ready = node_modules.is_dir()
        && std::fs::read_to_string(&stamp).ok().as_deref() == Some(fingerprint.as_str());
    if ready {
        return;
    }

    match std::fs::remove_file(&stamp) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => panic!("remove stale UI dependency stamp: {error}"),
    }
    npm(ui_dir, &["ci", "--no-audit", "--no-fund"]);
    std::fs::write(&stamp, fingerprint).expect("write UI dependency stamp");
}

fn ui_dependency_fingerprint(ui_dir: &Path) -> String {
    let mut hasher = DefaultHasher::new();
    for name in ["package.json", "package-lock.json"] {
        name.hash(&mut hasher);
        let data = std::fs::read(ui_dir.join(name))
            .unwrap_or_else(|error| panic!("read ui/{name}: {error}"));
        data.hash(&mut hasher);
    }
    format!("{:016x}", hasher.finish())
}

/// Watch source entries without subscribing to generated `node_modules` and `dist` trees.
fn watch_ui_sources(ui_dir: &Path) {
    let mut entries: Vec<_> = match std::fs::read_dir(ui_dir) {
        Ok(entries) => entries.filter_map(Result::ok).collect(),
        Err(_) => return,
    };
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let name = entry.file_name();
        if name == "node_modules" || name == "dist" || name == ".git" {
            continue;
        }
        println!("cargo:rerun-if-changed={}", entry.path().display());
    }
}

/// Content fingerprint of the `ui/` sources (skips `node_modules`/`dist`).
fn ui_fingerprint(ui_dir: &Path) -> String {
    let mut hasher = DefaultHasher::new();
    walk_ui(ui_dir, ui_dir, &mut hasher);
    format!("{:016x}", hasher.finish())
}

fn walk_ui(root: &Path, dir: &Path, hasher: &mut DefaultHasher) {
    let mut entries: Vec<_> = match std::fs::read_dir(dir) {
        Ok(entries) => entries.filter_map(Result::ok).collect(),
        Err(_) => return,
    };
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let path = entry.path();
        let name = entry.file_name();
        if name == "node_modules" || name == "dist" || name == ".git" {
            continue;
        }
        if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            walk_ui(root, &path, hasher);
            continue;
        }
        let rel = path.strip_prefix(root).unwrap_or(&path);
        rel.hash(hasher);
        if let Ok(mut file) = std::fs::File::open(&path) {
            let mut buf = Vec::new();
            if file.read_to_end(&mut buf).is_ok() {
                buf.hash(hasher);
            }
        }
    }
}

fn compress_brotli(data: &[u8]) -> Vec<u8> {
    let params = brotli::enc::BrotliEncoderParams {
        quality: 11,
        ..Default::default()
    };
    let mut out = Vec::new();
    brotli::BrotliCompress(&mut std::io::Cursor::new(data), &mut out, &params)
        .expect("brotli compression");
    out
}

fn npm(dir: &Path, args: &[&str]) {
    // npm is a command script on Windows. Select it for the build host.
    let program = if cfg!(windows) { "npm.cmd" } else { "npm" };
    let status = Command::new(program)
        .args(args)
        .current_dir(dir)
        .status()
        .unwrap_or_else(|e| panic!("failed to run {program}: {e} (Node >= 26 required)"));
    assert!(status.success(), "{program} exited with {status}");
}
