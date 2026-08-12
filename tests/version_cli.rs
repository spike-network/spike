//! CLI contract for source revision metadata.

use std::process::Command;

#[test]
fn version_reports_package_and_git_revision() {
    let output = Command::new(env!("CARGO_BIN_EXE_spike"))
        .arg("-V")
        .output()
        .expect("run spike -V");
    assert!(output.status.success());

    let revision = env!("SPIKE_BUILD_GIT_REVISION");
    assert_eq!(
        String::from_utf8(output.stdout).expect("version output is UTF-8"),
        format!("spike {} ({revision})\n", env!("CARGO_PKG_VERSION"))
    );

    let commit = revision.strip_suffix("-dirty").unwrap_or(revision);
    assert!(
        commit == "unknown"
            || (commit.len() == 8 && commit.bytes().all(|byte| byte.is_ascii_hexdigit())),
        "unexpected Git revision `{revision}`"
    );
}
