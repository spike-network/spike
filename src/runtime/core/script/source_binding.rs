//! Private editor bindings for loaded script contents, without execution.

use super::parse::{ScriptBody, ScriptDefinition, load_editor_scripts};
use crate::profile::Profile;
use crate::runtime::provider::cache_generation::CacheRead;
use crate::runtime::provider::remote_cache::{RemoteCacheOptions, RemoteFetchPolicy};
use anyhow::{Result, ensure};
use std::path::Path;

pub(super) fn loaded_script_binding(scripts: &[ScriptDefinition]) -> blake3::Hash {
    let mut hash = blake3::Hasher::new();
    hash.update(b"spike-editor-scripts-v1");
    hash.update(&(scripts.len() as u64).to_le_bytes());
    let field = |hash: &mut blake3::Hasher, value: &[u8]| {
        hash.update(&(value.len() as u64).to_le_bytes());
        hash.update(value);
    };
    for script in scripts {
        field(&mut hash, script.name.as_bytes());
        field(&mut hash, script.kind.as_str().as_bytes());
        if let Some(source) = &script.source_content {
            hash.update(&[1]);
            hash.update(source.hash.as_bytes());
            hash.update(&(source.bytes as u64).to_le_bytes());
        } else {
            hash.update(&[0]);
        }
        match &script.body {
            ScriptBody::Constant(value) => {
                hash.update(&[0, u8::from(*value)]);
            }
            ScriptBody::SpikeEval(source) => {
                hash.update(&[1]);
                field(&mut hash, source.as_bytes());
            }
            ScriptBody::JavaScript { source, origin } => {
                hash.update(&[2]);
                field(&mut hash, source.as_bytes());
                field(&mut hash, origin.as_bytes());
            }
            ScriptBody::Unavailable { error } => {
                hash.update(&[3]);
                field(&mut hash, error.as_bytes());
            }
        }
    }
    hash.finalize()
}

pub async fn read_editor_script_binding(
    profile: &Profile,
    base_dir: &Path,
    cache_root: &Path,
) -> Result<blake3::Hash> {
    #[cfg(not(feature = "scripting"))]
    ensure!(
        !profile.sections.iter().any(|section| {
            (section.name.eq_ignore_ascii_case("Script")
                || section.name.eq_ignore_ascii_case("Scripting"))
                && !section.entries.is_empty()
        }),
        "Editor scripts are unsupported in this build"
    );
    let unavailable =
        || anyhow::anyhow!("Editor script sources are unavailable or invalid; reload the sources");
    let lease = CacheRead::open(cache_root)
        .await
        .map_err(|_| unavailable())?;
    let options = RemoteCacheOptions {
        cache_dir: lease.root.clone(),
        cache_only: true,
        cache_writes: false,
        allow_stale_on_error: false,
        redact_resource_urls: true,
        ..Default::default()
    };
    let mut policy = RemoteFetchPolicy::default();
    policy.pinned_cache = true;
    let first = loaded_script_binding(
        &load_editor_scripts(profile, base_dir, &options, &policy)
            .await
            .map_err(|_| unavailable())?,
    );
    let second = loaded_script_binding(
        &load_editor_scripts(profile, base_dir, &options, &policy)
            .await
            .map_err(|_| unavailable())?,
    );
    ensure!(
        first == second,
        "Editor script sources changed; reload the sources"
    );
    Ok(first)
}

#[cfg(all(test, feature = "scripting"))]
mod tests {
    use super::*;
    use crate::runtime::script::parse;

    struct Fixture(std::path::PathBuf);
    impl Fixture {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!(
                "spike-script-bindings-{:032x}",
                rand::random::<u128>()
            ));
            crate::runtime::directories::ensure_private_directory(&root).unwrap();
            Self(root)
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[tokio::test]
    async fn script_bindings_distinguish_raw_constants_and_loaded_runtime_contents() {
        let fixture = Fixture::new();
        let path = fixture.0.join("Local.js");
        std::fs::write(&path, "true\n").unwrap();
        let mut profile = crate::profile::parse_str(
            "[Script]\nLocal = type=generic,script-path=Local.js\n",
            &Default::default(),
        )
        .unwrap();
        let crate::profile::Entry::Named { module, .. } = &mut profile.sections[0].entries[0]
        else {
            unreachable!();
        };
        *module = Some("Alpha".into());
        let cache = fixture.0.join("cache");
        let first = read_editor_script_binding(&profile, &fixture.0, &cache)
            .await
            .unwrap();
        std::fs::write(&path, " true \n").unwrap();
        let second = read_editor_script_binding(&profile, &fixture.0, &cache)
            .await
            .unwrap();
        assert_ne!(first, second);
        let scripts = load_editor_scripts(
            &profile,
            &fixture.0,
            &RemoteCacheOptions {
                cache_dir: cache.clone(),
                cache_only: true,
                cache_writes: false,
                ..Default::default()
            },
            &RemoteFetchPolicy::default(),
        )
        .await
        .unwrap();
        assert!(matches!(scripts[0].body, ScriptBody::Constant(true)));
        assert_eq!(
            scripts[0].resource.as_ref().unwrap().module.as_deref(),
            Some("Alpha")
        );
        let runtime_scripts = parse::load_scripts(
            &profile,
            &fixture.0,
            &RemoteCacheOptions {
                cache_dir: cache.clone(),
                cache_only: true,
                cache_writes: false,
                ..Default::default()
            },
            &RemoteFetchPolicy::default(),
        )
        .await
        .unwrap();
        assert_eq!(
            runtime_scripts[0].resource.as_ref().unwrap().module,
            scripts[0].resource.as_ref().unwrap().module
        );
        assert_eq!(loaded_script_binding(&scripts), second);
        assert!(!cache.exists());
    }

    #[tokio::test]
    async fn editor_script_binding_bounds_count_and_raw_source_total() {
        let fixture = Fixture::new();
        let cache = fixture.0.join("cache");
        let declarations = (0..513)
            .map(|index| format!("Inline{index} = true\n"))
            .collect::<String>();
        let profile =
            crate::profile::parse_str(&format!("[Script]\n{declarations}"), &Default::default())
                .unwrap();
        let options = RemoteCacheOptions {
            cache_dir: cache.clone(),
            cache_only: true,
            cache_writes: false,
            ..Default::default()
        };
        let policy = RemoteFetchPolicy::default();
        let error = load_editor_scripts(&profile, &fixture.0, &options, &policy)
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("count limit"));
        assert_eq!(
            parse::load_scripts(&profile, &fixture.0, &options, &policy)
                .await
                .unwrap()
                .len(),
            513
        );
        assert!(
            read_editor_script_binding(&profile, &fixture.0, &cache)
                .await
                .is_err()
        );
        let url = "https://scripts.example.test/source?token=mock-secret";
        std::fs::create_dir_all(cache.join("scripts")).unwrap();
        let mut content = "true".to_owned();
        content.extend(std::iter::repeat_n(' ', 8 * 1024 * 1024 - content.len()));
        std::fs::write(
            crate::runtime::provider::remote_cache::cache_file(&cache, "scripts", url),
            &content,
        )
        .unwrap();
        let declarations = (0..9)
            .map(|index| format!("Remote{index} = type=generic,script-path={url}\n"))
            .collect::<String>();
        let profile =
            crate::profile::parse_str(&format!("[Script]\n{declarations}"), &Default::default())
                .unwrap();
        let error = read_editor_script_binding(&profile, &fixture.0, &cache)
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(!error.contains("mock-secret"));
        assert!(!error.contains("scripts.example.test"));
        let error = load_editor_scripts(&profile, &fixture.0, &options, &policy)
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("size limit"));
        assert_eq!(
            std::fs::read(crate::runtime::provider::remote_cache::cache_file(
                &cache, "scripts", url
            ))
            .unwrap(),
            content.as_bytes()
        );
    }
}
