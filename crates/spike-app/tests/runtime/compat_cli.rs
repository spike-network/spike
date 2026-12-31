//! End-to-end checks for compatibility-policy exit codes.

#[path = "../support/runtime.rs"]
mod runtime;

use runtime::{spike_binary, stderr};
use std::path::PathBuf;
use std::process::{Command, Output};

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/fixtures/synthetic")
        .join(name)
}

fn check(name: &str, extra_args: &[&str]) -> Output {
    Command::new(spike_binary())
        .arg("check")
        .arg("-f")
        .arg(fixture(name))
        .args(extra_args)
        .output()
        .unwrap()
}

#[test]
fn default_check_still_allows_unsupported_capabilities() {
    let output = check("unknown-general-key.conf", &[]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(!stderr(&output).contains("compat error:"));
}

#[test]
fn compat_exposes_bounded_warning_locations_without_profile_values() {
    let root = runtime::TempRoot::new("mock-compat");
    let file = root.join("mock.conf");
    let check = |source: &str| {
        std::fs::write(&file, source).unwrap();
        let output = runtime::spike_command_in(&root)
            .args(["check", "--compat", "-f"])
            .arg(&file)
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", stderr(&output));
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()
    };
    let yaml = check("rules:\n  - MATCH,mock-missing\n");
    assert_eq!(yaml["validation_warning_count"], 1);
    assert_eq!(
        yaml["validation_warnings"],
        serde_json::json!([{"code":"yaml_conversion","line":2}])
    );
    let empty = check("");
    assert_eq!(empty["validation_warnings"][0]["code"], "profile_warning");
    let many = check(&format!(
        "rules:\n{}  - MATCH,DIRECT\n",
        "  - DOMAIN,example.test,mock-missing\n".repeat(70)
    ));
    assert_eq!(many["validation_warning_count"], 70);
    assert_eq!(many["validation_warnings"].as_array().unwrap().len(), 64);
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
fn strict_compat_allows_active_general_keys_with_invalid_runtime_values() {
    let output = check("bad-general-value.conf", &["--compat-strict"]);
    assert!(output.status.success(), "{}", stderr(&output));
}

#[test]
fn strict_compat_allows_active_and_partial_capabilities() {
    let output = check("run-mvp.conf", &["--compat-strict"]);
    assert!(output.status.success(), "{}", stderr(&output));
}

#[test]
fn strict_compat_rejects_inapplicable_parameters_and_parse_only_modifiers() {
    let output = check("compat-parameters.conf", &["--compat-strict"]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(
        !stderr(&output).contains("proxy parameter `ecn`"),
        "{}",
        stderr(&output)
    );
    assert!(
        stderr(&output).contains(
            "compat error: rule modifier `force-remote-dns` (IP-CIDR): legacy fake-IP routing modifier is preserved but is not a current compatibility target"
        ),
        "{}",
        stderr(&output)
    );
}

#[test]
fn partial_parameter_policy_controls_parameter_diagnostics() {
    let output = check("compat-parameters.conf", &["--compat-partial", "error"]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    // policy-regex-filter is Active; remote policy-path remains Partial and is
    // promoted to a hard error under --compat-partial=error.
    assert!(
        stderr(&output).contains(
            "compat error: group parameter `policy-path` (Auto): remote provider loading is cache-first; asynchronous refresh publishes validated cache generations and preserves last-good data on failure"
        ),
        "{}",
        stderr(&output)
    );
}

#[test]
fn compat_json_includes_active_parameter_occurrences() {
    let output = check("compat-parameters.conf", &["--compat"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(
        report["capabilities"]
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| {
                finding["category"] == "group-parameter"
                    && finding["name"] == "hidden"
                    && finding["status"] == "active"
            })
    );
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

#[test]
fn subnet_settings_validate_values_and_report_active_runtime_support() {
    struct Fixture(PathBuf);
    impl Drop for Fixture {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).unwrap();
        }
    }
    let fixture = Fixture(std::env::temp_dir().join(format!(
        "spike-subnet-check-{:032x}",
        rand::random::<u128>()
    )));
    std::fs::create_dir(&fixture.0).unwrap();
    let profile = fixture.0.join("Profile.conf");
    let check = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_spike"))
            .args(["check", "-f"])
            .arg(&profile)
            .args(args)
            .output()
            .unwrap()
    };
    std::fs::write(&profile, "[SSID Setting]\nTYPE:WIFI dns-server=system,encrypted-dns-server=off,suspend=false,tfo-behaviour=auto\n[Rule]\nFINAL,DIRECT\n").unwrap();
    let output = check(&["--compat"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(
        report["capabilities"]
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| {
                finding["category"] == "section"
                    && finding["name"] == "SSID Setting"
                    && finding["status"] == "active"
            })
    );
    let output = check(&["--compat-strict"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let output = check(&["--compat-partial", "error"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(!stderr(&output).contains("section `SSID Setting`"));
    for parameter in [
        "dns-server=mock-secret",
        "encrypted-dns-server=http://mock-secret.example.test/private",
        "suspend=mock-secret",
        "tfo-behaviour=mock-secret",
    ] {
        std::fs::write(
            &profile,
            format!("[SSID Setting]\nTYPE:WIFI {parameter}\n[Rule]\nFINAL,DIRECT\n"),
        )
        .unwrap();
        let output = check(&[]);
        assert_eq!(output.status.code(), Some(1));
        assert!(stderr(&output).contains("Invalid subnet setting parameter"));
        assert!(!stderr(&output).contains("mock-secret"));
        assert!(!String::from_utf8_lossy(&output.stdout).contains("mock-secret"));
    }
}
