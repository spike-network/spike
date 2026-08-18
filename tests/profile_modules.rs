//! Profile-local `.sgmodule` overlay tests.

use spike_core::profile::{Entry, ParseOptions};
use spike_core::runtime::load_profile_with_modules;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(name: &str) -> PathBuf {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("spike-profile-module-{name}-{unique}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn rule_values(profile: &spike_core::profile::Profile) -> Vec<&str> {
    profile
        .first_section("Rule")
        .expect("Rule section")
        .entries
        .iter()
        .filter_map(|entry| match entry {
            Entry::List { value, .. } => Some(value.as_str()),
            _ => None,
        })
        .collect()
}

#[test]
fn runtime_loader_applies_local_modules_before_validation() {
    let dir = temp_dir("runtime");
    let cache = dir.join("cache");
    fs::create_dir_all(&cache).unwrap();
    fs::write(
        dir.join("rewrite.sgmodule"),
        "#!name=Rewrite Example\n\
         #!desc=Module fixture with mock hosts\n\
         #!arguments=host=ads.example.test\n\
         [General]\n\
         always-real-ip = %APPEND% %host%\n\
         [URL Rewrite]\n\
         ^https://%host%/old https://%host%/new 302\n\
         [Rule]\n\
         DOMAIN,%host%,REJECT\n",
    )
    .unwrap();
    let profile_path = dir.join("profile.conf");
    fs::write(
        &profile_path,
        "[General]\n\
         always-real-ip = api.example.test\n\
         [Module]\n\
         Rewrite = rewrite.sgmodule, host=blocked.example.test\n\
         [Rule]\n\
         FINAL,DIRECT\n",
    )
    .unwrap();

    let runtime = tokio::runtime::Runtime::new().unwrap();
    let profile = runtime
        .block_on(load_profile_with_modules(
            &profile_path,
            &ParseOptions::default(),
            &cache,
            None,
        ))
        .unwrap();

    assert!(profile.first_section("Module").is_none());
    let general = profile.first_section("General").unwrap();
    let always_real_ip = general
        .entries
        .iter()
        .find_map(|entry| match entry {
            Entry::KeyValue { key, value, .. } if key == "always-real-ip" => Some(value.as_str()),
            _ => None,
        })
        .unwrap();
    assert_eq!(always_real_ip, "api.example.test, blocked.example.test");
    assert_eq!(
        rule_values(&profile),
        vec!["DOMAIN,blocked.example.test,REJECT", "FINAL,DIRECT"]
    );
    let rewrite = profile.first_section("URL Rewrite").unwrap();
    assert!(rewrite.entries.iter().any(|entry| match entry {
        Entry::List { value, .. } => value.contains("blocked.example.test"),
        _ => false,
    }));
}

#[test]
fn runtime_loader_applies_enabled_installed_modules() {
    let dir = temp_dir("installed-runtime");
    let cache = dir.join("cache");
    let state = dir.join("state");
    fs::create_dir_all(&cache).unwrap();
    fs::create_dir_all(state.join("modules")).unwrap();
    fs::write(
        state.join("modules/Ads.sgmodule"),
        "[Rule]\nDOMAIN,ads.example.test,REJECT\n",
    )
    .unwrap();
    fs::write(
        state.join("modules/index.json"),
        r#"{"modules":[{"name":"Ads","url":"https://modules.example.test/ads.sgmodule","file":"Ads.sgmodule","enabled":true}]}"#,
    )
    .unwrap();
    let profile_path = dir.join("profile.conf");
    let installed = state.join("modules");
    fs::write(&profile_path, "[Rule]\nFINAL,DIRECT\n").unwrap();

    let runtime = tokio::runtime::Runtime::new().unwrap();
    let profile = runtime
        .block_on(load_profile_with_modules(
            &profile_path,
            &ParseOptions::default(),
            &cache,
            Some(installed.as_path()),
        ))
        .unwrap();
    assert_eq!(
        rule_values(&profile),
        vec!["DOMAIN,ads.example.test,REJECT", "FINAL,DIRECT"]
    );
}
