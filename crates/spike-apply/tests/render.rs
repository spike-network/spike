#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

#[test]
fn renders_private_ini_from_yaml_and_preserves_input() {
    let root = tempfile::tempdir().unwrap();
    let input = root.path().join("source.conf");
    let output = root.path().join(".stage");
    for (text, valid) in [
        ("rules:\n  - MATCH,DIRECT\n", true),
        (
            "[Proxy]\nhttp-listen = direct\n[Rule]\nFINAL,http-listen\n",
            true,
        ),
        ("rules: [mock-secret\n", false),
    ] {
        fs::write(&input, text).unwrap();
        let result = Command::new(env!("CARGO_BIN_EXE_spike-apply"))
            .arg("profile-text")
            .arg(&input)
            .arg(&output)
            .output()
            .unwrap();
        assert_eq!(result.status.success(), valid);
        assert!(result.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&result.stderr).contains("mock-secret"));
        assert_eq!(fs::read_to_string(&input).unwrap(), text);
        if valid {
            let rendered = fs::read_to_string(&output).unwrap();
            if text.starts_with('[') {
                assert_eq!(rendered, text);
            } else {
                assert!(rendered.contains("FINAL,DIRECT"), "{rendered}");
            }
            assert_eq!(
                fs::metadata(&output).unwrap().permissions().mode() & 0o777,
                0o600
            );
            fs::remove_file(&output).unwrap();
        } else {
            assert!(!output.exists());
        }
    }
}

#[test]
fn local_render_uses_the_engine_limit_not_the_upload_limit() {
    let root = tempfile::tempdir().unwrap();
    let input = root.path().join("source.conf");
    let output = root.path().join(".stage");
    let render = || {
        Command::new(env!("CARGO_BIN_EXE_spike-apply"))
            .arg("profile-text")
            .arg(&input)
            .arg(&output)
            .output()
            .unwrap()
            .status
            .success()
    };
    let original = "# mock\n".repeat(320_000);
    fs::write(&input, &original).unwrap();
    assert!(render());
    fs::write(
        &input,
        " ".repeat(spike_profile::profile::MAX_PROFILE_DOCUMENT_BYTES + 1),
    )
    .unwrap();
    assert!(!render());
    assert_eq!(fs::read_to_string(&output).unwrap(), original);
}
