#![cfg(feature = "interop-mtproto")]

#[path = "../../support/interop.rs"]
mod interop;

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;

const TELETHON_VERSION: &str = "1.42.0";

fn reference_root() -> PathBuf {
    std::env::var_os("SPIKE_INTEROP_TELETHON_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| interop::manifest_dir().join("testdata/interop/telethon-reference"))
}

fn python_path(reference: &Path) -> OsString {
    let mut paths = vec![reference.to_path_buf()];
    if let Some(existing) = std::env::var_os("PYTHONPATH") {
        paths.extend(std::env::split_paths(&existing));
    }
    std::env::join_paths(paths).unwrap()
}

fn run_reference(mode: &str) {
    let root = interop::manifest_dir();
    let reference = reference_root();
    assert!(
        reference.join("telethon/version.py").is_file(),
        "Telethon {TELETHON_VERSION} reference is unavailable at {}; install the hash-locked requirements or use the prebuilt soak bundle",
        reference.display()
    );
    let output =
        Command::new(std::env::var_os("SPIKE_INTEROP_PYTHON").unwrap_or_else(|| "python3".into()))
            .arg(root.join("testdata/interop/mtproto_reference.py"))
            .args([
                "--mode",
                mode,
                "--spike",
                interop::spike_binary().to_str().unwrap(),
            ])
            .env("PYTHONPATH", python_path(&reference))
            .output()
            .unwrap();
    assert!(
        output.status.success(),
        "MTProto reference fixture failed ({:?})\nstdout:\n{}\nstderr:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("Telethon 1.42.0"),
        "reference did not report its pinned version: {}",
        String::from_utf8_lossy(&output.stdout)
    );
}

#[test]
fn mtproto_reference_inventory_is_hash_locked() {
    let requirements = std::fs::read_to_string(
        interop::manifest_dir().join("testdata/interop/mtproto-requirements.txt"),
    )
    .unwrap();
    for package in [
        "Telethon==1.42.0",
        "pyaes==1.6.1",
        "rsa==4.9.1",
        "pyasn1==0.6.4",
    ] {
        let line = requirements
            .lines()
            .find(|line| line.starts_with(package))
            .unwrap_or_else(|| panic!("missing reference pin for {package}"));
        assert!(line.contains("--hash=sha256:"), "{line}");
    }
}

#[test]
#[ignore = "requires the hash-locked Telethon reference distribution"]
fn mtproto_reference_client_interoperates() {
    run_reference("smoke");
}

#[test]
#[ignore = "run only through the opt-in endurance runner"]
fn mtproto_inbound_endurance() {
    run_reference("endurance");
}
