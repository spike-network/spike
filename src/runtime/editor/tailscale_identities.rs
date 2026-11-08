//! Profile-scoped maintenance of published Tailscale login identities.
//!
//! Profiles are read from cache only. A profile that cannot be read refuses
//! the whole operation rather than treating its logins as unused.

use super::profile_section_preview::load_cached_sources;
use crate::runtime::outbound::tailscale::{config_from_profile, maintenance};
use anyhow::Result;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

#[derive(Debug, PartialEq, Eq, serde::Serialize)]
pub struct UnusedTailscaleIdentities {
    pub identities: usize,
    pub records: usize,
    pub plan: String,
}

impl From<maintenance::Unused> for UnusedTailscaleIdentities {
    fn from(unused: maintenance::Unused) -> Self {
        Self {
            identities: unused.identities,
            records: unused.records,
            plan: unused.plan,
        }
    }
}

/// Scope names of every Tailscale section `path` declares, owned by `path`
/// and by `other`.
async fn scopes(
    path: &Path,
    other: Option<&Path>,
    cache_dir: &Path,
    installed_dir: Option<&Path>,
) -> Result<Vec<(String, Option<String>)>> {
    let sources = load_cached_sources(path, cache_dir, installed_dir, None).await?;
    let profile = &sources.loaded.profile;
    profile
        .sections_named("Tailscale")
        .filter_map(|section| section.arg.as_deref())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(|name| {
            let config = config_from_profile(profile, name)?;
            Ok((
                maintenance::scope_name(&sources.root, &config)?,
                other
                    .map(|other| maintenance::scope_name(other, &config))
                    .transpose()?,
            ))
        })
        .collect()
}

async fn referenced(
    profiles: &[PathBuf],
    cache_dir: &Path,
    installed_dir: Option<&Path>,
) -> Result<BTreeSet<String>> {
    let mut referenced = BTreeSet::new();
    for path in profiles {
        for (scope, _) in scopes(path, None, cache_dir, installed_dir).await? {
            referenced.insert(scope);
        }
    }
    Ok(referenced)
}

/// Logins no Tailscale section of `profiles` can select.
pub async fn inspect_unused_tailscale_identities(
    state_dir: &Path,
    cache_dir: &Path,
    installed_dir: Option<&Path>,
    profiles: &[PathBuf],
) -> Result<UnusedTailscaleIdentities> {
    let referenced = if maintenance::populated(state_dir)? {
        referenced(profiles, cache_dir, installed_dir).await?
    } else {
        BTreeSet::new()
    };
    Ok(maintenance::inspect_unused(state_dir, &referenced)?.into())
}

/// Removes the unused logins `plan` was inspected for.
pub async fn reclaim_unused_tailscale_identities(
    state_dir: &Path,
    cache_dir: &Path,
    installed_dir: Option<&Path>,
    profiles: &[PathBuf],
    plan: &str,
) -> Result<UnusedTailscaleIdentities> {
    let referenced = if maintenance::populated(state_dir)? {
        referenced(profiles, cache_dir, installed_dir).await?
    } else {
        BTreeSet::new()
    };
    Ok(maintenance::reclaim_unused(state_dir, &referenced, plan)?.into())
}

/// Lets the profile just renamed from `from` to `to` keep its logins.
pub async fn link_renamed_tailscale_identities(
    state_dir: &Path,
    cache_dir: &Path,
    installed_dir: Option<&Path>,
    from: &Path,
    to: &Path,
) -> Result<usize> {
    if !maintenance::populated(state_dir)? {
        return Ok(0);
    }
    let pairs: Vec<_> = scopes(to, Some(from), cache_dir, installed_dir)
        .await?
        .into_iter()
        .filter_map(|(to, from)| Some((from?, to)))
        .collect();
    maintenance::link(state_dir, &pairs)
}

/// Retires the login aliases of `dropped` that the profile at `kept` selects.
pub async fn unlink_renamed_tailscale_identities(
    state_dir: &Path,
    cache_dir: &Path,
    installed_dir: Option<&Path>,
    kept: &Path,
    dropped: &Path,
) -> Result<usize> {
    if !maintenance::populated(state_dir)? {
        return Ok(0);
    }
    let pairs: Vec<_> = scopes(kept, Some(dropped), cache_dir, installed_dir)
        .await?
        .into_iter()
        .filter_map(|(kept, dropped)| Some((kept, dropped?)))
        .collect();
    maintenance::unlink(state_dir, &pairs)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::runtime::editor::editor_storage::tests::Fixture;
    use crate::runtime::outbound::tailscale::install_mock_registered_identity;

    const SECTION: &str = "[Tailscale mock-tailnet]\ninteractive-login=true\ncontrol-url=https://control.example.test\n";

    fn profile(fixture: &Fixture, name: &str) -> PathBuf {
        let path = fixture.parent.join(name);
        std::fs::write(&path, SECTION).unwrap();
        path
    }

    fn install(fixture: &Fixture, owner: &Path, id: &str) -> PathBuf {
        let parsed =
            crate::profile::parse_str(SECTION, &crate::profile::ParseOptions::default()).unwrap();
        let config = config_from_profile(&parsed, "mock-tailnet").unwrap();
        install_mock_registered_identity(owner, &config, &fixture.active.state_dir, id).1
    }

    #[tokio::test]
    async fn renamed_profile_keeps_its_login_and_only_unused_logins_are_reclaimed() {
        let fixture = Fixture::new();
        let (state, cache) = (&fixture.active.state_dir, &fixture.active.cache_dir);
        let old = profile(&fixture, "Old.conf");
        let spare = profile(&fixture, "Spare.conf");
        let gone = profile(&fixture, "Gone.conf");
        let kept = install(&fixture, &old, "a0000000000000000000000000000041");
        let unused = install(&fixture, &gone, "a0000000000000000000000000000042");
        std::fs::remove_file(&gone).unwrap();

        let new = fixture.parent.join("New.conf");
        std::fs::rename(&old, &new).unwrap();
        assert_eq!(
            link_renamed_tailscale_identities(state, cache, None, &old, &new)
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            unlink_renamed_tailscale_identities(state, cache, None, &new, &old)
                .await
                .unwrap(),
            1
        );
        let profiles = vec![new.clone(), spare.clone()];
        let inspected = inspect_unused_tailscale_identities(state, cache, None, &profiles)
            .await
            .unwrap();
        assert_eq!((inspected.identities, inspected.records), (1, 1));
        assert!(
            inspect_unused_tailscale_identities(state, cache, None, std::slice::from_ref(&gone))
                .await
                .is_err()
        );
        let reclaimed =
            reclaim_unused_tailscale_identities(state, cache, None, &profiles, &inspected.plan)
                .await
                .unwrap();
        assert_eq!(reclaimed, inspected);
        assert!(kept.exists() && !unused.exists());
    }
}
