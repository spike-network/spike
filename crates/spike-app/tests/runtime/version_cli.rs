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
    let version = option_env!("SPIKE_RELEASE_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"));
    assert_eq!(
        String::from_utf8(output.stdout).expect("version output is UTF-8"),
        format!("spike {version} ({revision})\n")
    );

    let commit = revision.strip_suffix("-dirty").unwrap_or(revision);
    assert!(
        commit == "unknown"
            || (commit.len() == 8 && commit.bytes().all(|byte| byte.is_ascii_hexdigit())),
        "unexpected Git revision `{revision}`"
    );
}

#[test]
fn api_info_reports_local_capabilities_without_runtime_side_effects() {
    let root = std::env::temp_dir().join(format!(
        "spike-api-info-{}-{:032x}",
        std::process::id(),
        rand::random::<u128>()
    ));
    let output = Command::new(env!("CARGO_BIN_EXE_spike"))
        .args(["--cache-dir", root.join("cache").to_str().unwrap()])
        .args(["--state-dir", root.join("state").to_str().unwrap()])
        .args(["--runtime-dir", root.join("runtime").to_str().unwrap()])
        .arg("api-info")
        .output()
        .expect("run spike api-info");
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let info: spike_control_types::ControlApiInfo = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(info, spike_control_types::ControlApiInfo::current());
    assert_eq!(info.features["client_policy_read_lease"], 1);
    let local: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let replaced = cfg!(all(feature = "mimalloc", target_os = "linux"));
    assert_eq!(
        local["allocator"],
        if replaced { "mimalloc" } else { "system" }
    );
    assert!(
        !root.exists(),
        "offline discovery must not create runtime files"
    );
}
