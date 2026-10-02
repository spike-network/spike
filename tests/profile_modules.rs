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
    fs::write(
        dir.join("Ads.sgmodule"),
        "[Rule]\nDOMAIN,local.example.test,REJECT\n",
    )
    .unwrap();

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

#[test]
fn local_instance_arguments_preserve_explicit_precedence_and_source_identity() {
    let dir = temp_dir("local-instances");
    let profile_path = dir.join("profile.conf");
    let module = dir.join("Feature,One.sgmodule");
    let installed = dir.join("state/modules");
    fs::create_dir_all(&installed).unwrap();
    fs::write(
        &module,
        "#!arguments=host=default.example.test\n[Rule]\nDOMAIN,%host%,REJECT\n",
    )
    .unwrap();
    let key = module
        .canonicalize()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    fs::write(installed.join("index.json"), serde_json::json!({"modules":[],"local_instances":{key:{"enabled":true,"arguments":{"host":"instance.example.test"}}}}).to_string()).unwrap();
    fs::write(&profile_path, "[Rule]\nFINAL,DIRECT\n").unwrap();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let load = || {
        runtime.block_on(load_profile_with_modules(
            &profile_path,
            &ParseOptions::default(),
            &dir.join("cache"),
            Some(&installed),
        ))
    };
    assert_eq!(
        rule_values(&load().unwrap()),
        vec!["DOMAIN,instance.example.test,REJECT", "FINAL,DIRECT"]
    );
    fs::write(&profile_path, "[Module]\nAlias = \"Feature,One.sgmodule\",host=explicit.example.test\n[Rule]\nFINAL,DIRECT\n").unwrap();
    assert_eq!(
        rule_values(&load().unwrap()),
        vec!["DOMAIN,explicit.example.test,REJECT", "FINAL,DIRECT"]
    );
    fs::write(
        &profile_path,
        "[Module]\nAlias = \"Feature,One.sgmodule\"\n[Rule]\nFINAL,DIRECT\n",
    )
    .unwrap();
    assert_eq!(
        rule_values(&load().unwrap()),
        vec!["DOMAIN,instance.example.test,REJECT", "FINAL,DIRECT"]
    );
    fs::write(&profile_path, "[Rule]\nFINAL,DIRECT\n").unwrap();
    fs::remove_file(module).unwrap();
    assert!(load().is_err());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn runtime_module_arguments_layer_defaults_instances_and_explicit_declarations() {
    let dir = temp_dir("arguments");
    let cache = dir.join("cache");
    fs::create_dir_all(&cache).unwrap();
    let profile_path = dir.join("profile.conf");
    let installed = dir.join("state/modules");
    fs::create_dir_all(&installed).unwrap();
    fs::write(installed.join("Example.sgmodule"), "#!arguments=host=default.example.test&label=default\n#!system=ios\n#!requirement=CORE_VERSION>=99999\n[Host]\n%host% = 192.0.2.1\n[Script]\nExample = type=generic,script-path=missing.js,argument=\"%label%\"\n").unwrap();
    let set_arguments = |arguments: serde_json::Value| {
        fs::write(installed.join("index.json"),serde_json::json!({"modules":[{"name":"Example","file":"Example.sgmodule","url":"https://modules.example.test/example.sgmodule","enabled":true,"arguments":arguments}]}).to_string()).unwrap()
    };
    set_arguments(serde_json::json!({"host":"instance.example.test","label":"one,two=three"}));
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let load = || {
        runtime
            .block_on(load_profile_with_modules(
                &profile_path,
                &ParseOptions::default(),
                &cache,
                Some(&installed),
            ))
            .unwrap()
    };
    fs::write(&profile_path, "[Rule]\nFINAL,DIRECT\n").unwrap();
    let profile = load();
    assert!(
        profile
            .first_section("Host")
            .unwrap()
            .entries
            .iter()
            .any(|entry| matches!(entry,Entry::Named{name,..} if name=="instance.example.test"))
    );
    assert!(profile.first_section("Script").unwrap().entries.iter().any(
        |entry| matches!(entry,Entry::Named{body,..} if body.contains("argument=\"one,two=three\""))
    ));
    fs::write(&profile_path,"[Module]\nExample = https://modules.example.test/example.sgmodule, host=profile.example.test\n[Rule]\nFINAL,DIRECT\n").unwrap();
    let profile = load();
    assert!(
        profile
            .first_section("Host")
            .unwrap()
            .entries
            .iter()
            .any(|entry| matches!(entry,Entry::Named{name,..} if name=="profile.example.test"))
    );
    fs::write(
        dir.join("Example.sgmodule"),
        "[Host]\nlocal.example.test = 192.0.2.2\n",
    )
    .unwrap();
    fs::write(
        &profile_path,
        "[Module]\nExample = Example.sgmodule\n[Rule]\nFINAL,DIRECT\n",
    )
    .unwrap();
    let profile = load();
    assert!(
        profile
            .first_section("Host")
            .unwrap()
            .entries
            .iter()
            .any(|entry| matches!(entry,Entry::Named{name,..} if name=="local.example.test"))
    );
    fs::remove_file(dir.join("Example.sgmodule")).unwrap();
    fs::write(&profile_path, "[Rule]\nFINAL,DIRECT\n").unwrap();
    set_arguments(serde_json::json!({}));
    let profile = load();
    assert!(
        profile
            .first_section("Host")
            .unwrap()
            .entries
            .iter()
            .any(|entry| matches!(entry,Entry::Named{name,..} if name=="default.example.test"))
    );
    fs::remove_dir_all(dir).unwrap();
}
