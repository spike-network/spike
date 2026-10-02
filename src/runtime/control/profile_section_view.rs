use super::ControlPlane;
use crate::profile::{Profile, profile_section_view_source};
use anyhow::{Result, anyhow, ensure};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

impl ControlPlane {
    pub async fn read_cached_profile_section_view(
        &self,
        profile_path: &Path,
        section: &str,
        arg: Option<&str>,
        expected_binding: Option<&str>,
    ) -> Result<Value> {
        crate::runtime::profile_section_preview::read_cached_section_view(
            profile_path,
            &self.directories.cache_dir,
            Some(&self.directories.state_dir.join("modules")),
            section,
            arg,
            expected_binding,
        )
        .await
    }

    /// Private embedded editor read. The immutable, loaded profile is the only
    /// source; this command never fetches resources or opens cache files.
    pub async fn read_profile_section_view(
        &self,
        expected_profile: &Path,
        expected_revision: Option<u64>,
        section: &str,
        arg: Option<&str>,
    ) -> Result<Value> {
        let _guard = self.reload_lock.lock().await;
        let snapshot = self.state.load_full();
        ensure!(
            self.active_profile_path() == expected_profile
                && snapshot.profile_path == expected_profile,
            "Active configuration changed; retry the operation"
        );
        ensure!(
            expected_revision.is_none_or(|revision| revision == snapshot.revision),
            "Loaded configuration changed; reload the sources"
        );
        loaded_section_view(
            &snapshot.profile,
            &snapshot.profile_path,
            snapshot.revision,
            section,
            arg,
        )
    }
}

pub(crate) fn loaded_section_view(
    profile: &Profile,
    path: &Path,
    revision: u64,
    section: &str,
    arg: Option<&str>,
) -> Result<Value> {
    let source =
        profile_section_view_source(profile, section, arg, None).map_err(|error| anyhow!(error))?;
    let mut origins = Vec::<PathBuf>::new();
    let mut seen = BTreeSet::new();
    for block in profile
        .sections_named(section)
        .filter(|block| block.arg.as_deref() == arg)
    {
        for entry in &block.entries {
            if let Some(origin) = entry.file().filter(|path| {
                crate::runtime::provider::remote_cache::looks_like_url(&path.to_string_lossy())
            }) && seen.insert(origin.clone())
            {
                ensure!(
                    origins.len() < 128,
                    "Loaded section exceeds the remote source limit"
                );
                origins.push(origin.clone());
            }
        }
    }
    let mut remote_sources = Vec::new();
    for (index, origin) in origins.iter().enumerate() {
        let raw = origin.to_string_lossy();
        let host = reqwest::Url::parse(&raw)
            .ok()
            .and_then(|url| url.host_str().map(str::to_owned))
            .unwrap_or_default();
        let id = hex::encode(Sha256::digest(raw.as_bytes()));
        let source = profile_section_view_source(profile, section, arg, Some(origin))
            .map_err(|error| anyhow!(error))?;
        remote_sources
            .push(json!({"id":id,"host":host,"index":index + 1,"read_only":true,"source":source}));
    }
    let value = json!({"kind":"loaded","profile_path":path,"revision":revision,"section":section,"arg":arg,
        "source":source,"policies":profile.all_policy_names(),"dns_script_names":crate::runtime::dns_script_names(profile),"remote_sources":remote_sources});
    ensure!(
        serde_json::to_vec(&value)?.len() <= 60 * 1024 * 1024,
        "Loaded section view exceeds the size limit"
    );
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{ParseOptions, RemoteIncludeDocument, parse_file_with_remote_includes};
    use std::collections::HashMap;

    #[test]
    fn loaded_mixed_and_nested_remote_views_preserve_order_and_requirements() {
        let root =
            std::env::temp_dir().join(format!("spike-loaded-section-{}", rand::random::<u64>()));
        std::fs::create_dir(&root).unwrap();
        let path = root.join("Profile.conf");
        std::fs::write(&path, "[Host]\nlocal.example.test = 192.0.2.1\n#!include https://config.example.test/main?token=mock-secret\nlast.example.test = 192.0.2.4\n").unwrap();
        let profile = parse_file_with_remote_includes(&path, &ParseOptions::default(), HashMap::from([
            ("https://config.example.test/main?token=mock-secret".into(), RemoteIncludeDocument {
                source: PathBuf::from("https://config.example.test/main?token=mock-secret"),
                text: "[Host]\nfirst.example.test = 192.0.2.2 #!MACOS-ONLY\n#!include nested\n[Proxy]\nUnused = direct\n".into(),
            }),
            ("https://config.example.test/nested".into(), RemoteIncludeDocument {
                source: PathBuf::from("https://config.example.test/nested"),
                text: "[Host]\nnested.example.test = 192.0.2.3\n".into(),
            }),
        ])).unwrap();
        // A loaded read must remain independent of subsequent disk changes.
        std::fs::remove_dir_all(root).unwrap();
        let result = loaded_section_view(&profile, &path, 7, "Host", None).unwrap();
        assert_eq!(result["revision"], 7);
        assert_eq!(
            result["source"],
            "[Host]\nlocal.example.test = 192.0.2.1\nfirst.example.test = 192.0.2.2 #!MACOS-ONLY\nnested.example.test = 192.0.2.3\nlast.example.test = 192.0.2.4\n"
        );
        let sources = result["remote_sources"].as_array().unwrap();
        assert_eq!(sources.len(), 2);
        assert_eq!(sources[0]["host"], "config.example.test");
        assert_eq!(sources[0]["id"].as_str().unwrap().len(), 64);
        assert_ne!(sources[0]["id"], sources[1]["id"]);
        assert_eq!(sources[0]["read_only"], true);
        assert!(
            sources[0]["source"]
                .as_str()
                .unwrap()
                .contains("#!MACOS-ONLY")
        );
        assert!(!sources[0].to_string().contains("mock-secret"));
        assert!(!sources[0]["source"].as_str().unwrap().contains("Unused"));
        assert!(loaded_section_view(&profile, &path, 7, "Host", Some("bad")).is_err());
        assert!(loaded_section_view(&profile, &path, 7, "Host]\n[Proxy", None).is_err());
    }
}
