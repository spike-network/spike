//! End-to-end checks for compatibility-policy exit codes.

use std::path::PathBuf;
use std::process::{Command, Output};

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("testdata/fixtures/synthetic")
        .join(name)
}

fn check(name: &str, extra_args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_spike"))
        .arg("check")
        .arg("-f")
        .arg(fixture(name))
        .args(extra_args)
        .output()
        .unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn default_check_still_allows_unsupported_capabilities() {
    let output = check("unknown-general-key.conf", &[]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(!stderr(&output).contains("compat error:"));
}

#[test]
fn strict_compat_fails_on_unsupported_capabilities() {
    let output = check("unknown-general-key.conf", &["--compat-strict"]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(
        stderr(&output)
            .contains("compat error: General key `this-key-does-not-exist`: unknown General key"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn strict_compat_fails_on_parse_only_capabilities() {
    let output = check("bad-general-value.conf", &["--compat-strict"]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(
        stderr(&output).contains(
            "compat error: General key `block-quic`: known schema key is accepted but not consumed"
        ),
        "{}",
        stderr(&output)
    );
}

#[test]
fn strict_compat_allows_active_and_partial_capabilities() {
    let output = check("run-mvp.conf", &["--compat-strict"]);
    assert!(output.status.success(), "{}", stderr(&output));
}

#[test]
fn partial_capabilities_can_warn_without_failing() {
    let output = check("run-mvp.conf", &["--compat-partial", "warn"]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(stderr(&output).contains("compat warning: section `General`"));
}

#[test]
fn partial_capabilities_can_fail_the_check() {
    let output = check("run-mvp.conf", &["--compat-partial", "error"]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(stderr(&output).contains("compat error: section `General`"));
}
