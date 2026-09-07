use spike_profile::profile::{ExpandOptions, ParseOptions, expand_profile_rules, parse_str};
use std::fs;

#[test]
fn remote_ruleset_cannot_expand_a_local_file_reference() {
    let remote_url = "https://provider.example.test/rules.list";
    let temp_dir = std::env::temp_dir().join(format!(
        "spike-remote-ruleset-security-{}",
        std::process::id()
    ));
    fs::create_dir_all(&temp_dir).unwrap();
    let local_path = temp_dir.join("private.list");
    fs::write(&local_path, "DOMAIN,private.example.test\n").unwrap();

    let profile = parse_str(
        &format!("[Rule]\nRULE-SET,{remote_url},REJECT\n"),
        &ParseOptions::default(),
    )
    .unwrap();
    let mut options = ExpandOptions {
        base_dir: temp_dir.clone(),
        ..ExpandOptions::default()
    };
    options.remote_texts.insert(
        remote_url.to_string(),
        format!("RULE-SET,{}", local_path.display()),
    );

    let report = expand_profile_rules(&profile, &options);

    assert!(report.loaded_files.is_empty());
    assert!(
        report
            .rules
            .iter()
            .all(|expanded| { expanded.rule.value.as_deref() != Some("private.example.test") })
    );
    assert!(
        report
            .diagnostics
            .iter()
            .any(|diagnostic| { diagnostic.message.contains("cannot reference local set") })
    );

    fs::remove_dir_all(temp_dir).unwrap();
}
