//! Release discovery and the local (network-free) update view.
use std::io;
use std::path::PathBuf;

use semver::Version;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::configuration::{IoMessage, Session, check_interrupted};
use crate::lease::{read_line, read_regular};
use crate::operation::{Paths, Reply, ResultState, epoch};
use crate::private_file::{directory, sibling_write};
use crate::product::{Product, luci_root, newer};
use crate::release::{self, Metadata, Transfer};

impl Product {
    fn cache(self, paths: &Paths) -> PathBuf {
        paths.run.join(format!("{}-updates.json", self.name()))
    }

    fn installed(self, paths: &Paths) -> String {
        match self {
            Self::Core => release::binary_version(&paths.binary)
                .ok()
                .and_then(|line| {
                    line.strip_prefix("spike ")?
                        .split_once(' ')
                        .map(|p| p.0.to_owned())
                }),
            Self::Luci => read_line(&luci_root().join("usr/share/spike/luci-version")).ok(),
            Self::Apply => Some(crate::VERSION.to_owned()),
        }
        .filter(|v| v.len() <= 96 && Version::parse(v).is_ok())
        .unwrap_or_default()
    }

    fn view(self, paths: &Paths) -> Value {
        let channel = self.channel();
        let installed = self.installed(paths);
        let cache: Check = read_regular(&self.cache(paths))
            .ok()
            .and_then(|file| serde_json::from_reader::<_, Check>(file).ok())
            .filter(|c| c.channel == channel)
            .unwrap_or_default();
        let available = self
            .allowed(&channel, &cache.latest)
            .is_ok_and(|latest| newer(&latest, &installed));
        json!({
            "installed": installed, "channel":channel, "checked_at":cache.checked_at,
            "latest":cache.latest, "available":available, "published_at":cache.published_at,
            "notes":cache.notes, "failed":cache.failed, "prepared":self.prepared(paths,&channel),
            "recovery_pending": paths.journal_present(&format!("{}/recovery", self.name())).unwrap_or(true),
            "rollback_available": match self {
                Self::Core => read_regular(&crate::core_journal::slot_path(paths)).is_ok(),
                Self::Luci => paths.state.join("luci/rollback").is_dir(),
                Self::Apply => crate::coordinator::rollback_available(paths),
            }
        })
    }
}

#[derive(Default, Serialize, Deserialize)]
struct Check {
    channel: String,
    checked_at: u64,
    latest: String,
    published_at: String,
    notes: String,
    failed: bool,
}

pub(crate) fn status(paths: &Paths) -> Reply {
    Reply::new(
        0,
        json!({"ok":true, "core":Product::Core.view(paths), "luci":Product::Luci.view(paths),
            "apply":Product::Apply.view(paths)}),
    )
}

pub(crate) fn check(session: &mut Session<'_>) -> Result<(), String> {
    const ERROR: &str = "Update check failed";
    session.progress("checking_updates", "Checking for updates")?;
    let dir = session.work_path("core");
    directory(&dir).message(ERROR)?;
    let mut failed = false;
    // Both native programs ship in one archive. Scan the repository only once,
    // even when their selected channels differ.
    for products in [&[Product::Core, Product::Apply][..], &[Product::Luci][..]] {
        check_interrupted()?;
        let mut checks: Vec<_> = products
            .iter()
            .copied()
            .map(|product| {
                (
                    product,
                    Check {
                        channel: product.channel(),
                        checked_at: epoch(),
                        ..Check::default()
                    },
                )
            })
            .filter(|(_, check)| check.channel != "manual")
            .collect();
        if checks.is_empty() {
            continue;
        }
        let unavailable = discover(session, &mut checks).is_err();
        for (product, mut entry) in checks {
            check_interrupted()?;
            if unavailable || !matches!(entry.channel.as_str(), "stable" | "beta" | "dev") {
                entry = Check {
                    channel: entry.channel,
                    checked_at: entry.checked_at,
                    failed: true,
                    ..Check::default()
                };
                failed = true;
            }
            sibling_write(
                &product.cache(session.paths()),
                &serde_json::to_vec(&entry)
                    .map_err(io::Error::from)
                    .message(ERROR)?,
            )
            .message(ERROR)?;
        }
    }
    check_interrupted()?;
    if failed {
        return Err(ERROR.into());
    }
    session.terminal("checked", ResultState::Succeeded, "Update check completed");
    Ok(())
}

fn discover(session: &Session<'_>, checks: &mut [(Product, Check)]) -> io::Result<()> {
    let product = checks[0].0;
    let targets = checks
        .iter()
        .map(|(kind, _)| kind.target(session.paths()))
        .collect::<Option<Vec<_>>>()
        .ok_or(io::ErrorKind::Unsupported)?;
    let dir = session.work_path("core");
    let transfer = Transfer::new()?;
    let listing = dir.join("releases.json");
    // A bounded scan must not report a partial catalogue as authoritative.
    for page in 1..=10 {
        let url = format!(
            "{}/repos/{}/releases?per_page=50&page={page}",
            release::API,
            product.repo()
        );
        transfer.fetch(
            session,
            &url,
            &listing,
            4 << 20,
            30,
            "application/vnd.github+json",
        )?;
        let entries: Vec<Metadata> = release::decode(&listing)?;
        let last = entries.len() < 50;
        for entry in entries {
            let Some(version) = entry.tag_name.strip_prefix('v') else {
                continue;
            };
            if entry.draft {
                continue;
            }
            for ((kind, result), target) in checks.iter_mut().zip(&targets) {
                let Ok(parsed) = kind.allowed(&result.channel, version) else {
                    continue;
                };
                if entry.prerelease != Some(!parsed.pre.is_empty())
                    || !newer(&parsed, &result.latest)
                    || !entry.installable(*kind, &kind.package(version, target))
                {
                    continue;
                }
                result.latest = version.into();
                result.published_at = entry
                    .published_at
                    .as_deref()
                    .unwrap_or_default()
                    .chars()
                    .take(32)
                    .collect();
                result.notes = entry
                    .body
                    .as_deref()
                    .unwrap_or_default()
                    .chars()
                    .take(1024)
                    .collect();
            }
        }
        if last {
            return Ok(());
        }
    }
    Err(io::ErrorKind::InvalidData.into())
}
