//! LuCI-only bundles. Never unpack an archive into the live filesystem.
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use flate2::read::GzDecoder;

use crate::configuration::{IoMessage, Session};
use crate::digest::sha256;
use crate::journal::{self, exists};
use crate::lease::{read_line, read_regular};
use crate::operation::{Paths, Record, ResultState, valid_id};
use crate::private_file::{directory, durable_write, remove, unlink};
use crate::product::{Product, luci_root};
use crate::{release, signal};

const PREFLIGHT: &str = "LuCI preflight failed";
const RECOVERY: &str = "LuCI recovery is required";
const RESTORED: &str = "LuCI installation failed; previous files restored";
const VERSION: &str = "usr/share/spike/luci-version";
const RPC: &str = "usr/share/rpcd/ucode/luci.spike";
const REQUIRED: &[&str] = &[
    VERSION,
    RPC,
    "usr/lib/lua/luci/i18n/spike.zh-cn.lmo",
    "usr/share/rpcd/acl.d/luci-app-spike.json",
    "usr/share/luci/menu.d/luci-app-spike.json",
    "usr/share/ucitrack/luci-app-spike.json",
    "www/luci-static/resources/tools/spike.js",
    "www/luci-static/resources/view/spike/core.js",
    "www/luci-static/resources/spike.css",
    "www/luci-static/resources/design-tokens.css",
];
const MAX_FILES: usize = 192;
const MAX_FILE: u64 = 2 << 20;
const MAX_TOTAL: u64 = 12 << 20;

// None represents a file absent before an update, to be removed on rollback.
type Files = BTreeMap<String, Option<Vec<u8>>>;
type Index = BTreeMap<String, Option<String>>;

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

fn permitted(name: &str) -> bool {
    if REQUIRED.contains(&name) {
        return true;
    }
    let Some(stem) = name
        .strip_suffix(".js")
        .and_then(|s| s.strip_prefix("www/luci-static/resources/"))
        .and_then(|s| {
            s.strip_prefix("view/spike/")
                .or_else(|| s.strip_prefix("tools/spike_"))
        })
    else {
        return false;
    };
    !stem.is_empty()
        && stem.len() <= 96
        && stem
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn candidate(archive: &Path, version: &str, work: &Path) -> io::Result<Files> {
    let prefix = format!("luci-app-spike-v{version}-all/");
    let mut tar = tar::Archive::new(GzDecoder::new(read_regular(archive)?).take(MAX_TOTAL + 1));
    let mut files = Files::new();
    for entry in tar.entries()?.raw(true) {
        let mut entry = entry?;
        let path = entry.path_bytes();
        let name = std::str::from_utf8(&path)
            .ok()
            .and_then(|p| p.strip_prefix(&prefix))
            .ok_or_else(invalid)?
            .to_owned();
        if !permitted(&name)
            || !entry.header().entry_type().is_file()
            || !(1..=MAX_FILE).contains(&entry.size())
            || files.len() >= MAX_FILES
            || files.contains_key(&name)
        {
            return Err(invalid());
        }
        let mut bytes = Vec::new();
        entry.read_to_end(&mut bytes)?;
        if bytes.len() as u64 != entry.size() {
            return Err(invalid());
        }
        if name.ends_with(".json")
            && !serde_json::from_slice::<serde_json::Value>(&bytes)?.is_object()
        {
            return Err(invalid());
        }
        files.insert(name, Some(bytes));
    }
    let mut reader = tar.into_inner();
    io::copy(&mut reader, &mut io::sink())?;
    if reader.limit() == 0
        || !REQUIRED.iter().all(|key| files.contains_key(*key))
        || files[VERSION].as_deref() != Some(format!("{version}\n").as_bytes())
    {
        return Err(invalid());
    }
    let script = work.join("luci.spike");
    crate::private_file::sibling_write(&script, files[RPC].as_deref().ok_or_else(invalid)?)?;
    let compiled = Command::new("ucode")
        .args(["-c", "-o", "/dev/null"])
        .arg(&script)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    remove(&script)?;
    if !compiled.success() {
        return Err(invalid());
    }
    Ok(files)
}

// Walk only allowlisted relative components and refuse symlinked parents.
// Public asset directories are never chmod'ed as private coordinator state.
fn destination(root: &Path, name: &str, create: bool) -> io::Result<PathBuf> {
    if !permitted(name) {
        return Err(invalid());
    }
    let mut dir = root.to_path_buf();
    let mut parts = name.split('/').peekable();
    while let Some(part) = parts.next() {
        dir.push(part);
        match fs::symlink_metadata(&dir) {
            Ok(meta) if parts.peek().is_some() && meta.is_dir() => {}
            Ok(meta) if parts.peek().is_none() && meta.is_file() => {}
            Ok(_) => return Err(invalid()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if create && parts.peek().is_some() {
                    fs::create_dir(&dir)?;
                    File::open(dir.parent().ok_or_else(invalid)?)?.sync_all()?;
                }
            }
            Err(e) => return Err(e),
        }
    }
    Ok(dir)
}

fn read_asset(path: &Path, budget: &mut u64) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    read_regular(path)?
        .take(MAX_FILE + 1)
        .read_to_end(&mut bytes)?;
    let size = bytes.len() as u64;
    if size > MAX_FILE || size > *budget {
        return Err(invalid());
    }
    *budget -= size;
    Ok(bytes)
}

fn snapshot(root: &Path, files: &Files) -> io::Result<Files> {
    read_regular(&destination(root, RPC, false)?)?;
    let mut budget = MAX_TOTAL;
    files
        .keys()
        .map(|name| {
            let path = destination(root, name, false)?;
            let data = exists(&path)?
                .then(|| read_asset(&path, &mut budget))
                .transpose()?;
            Ok((name.clone(), data))
        })
        .collect()
}

fn backup(session: &Session<'_>, dir: &Path, files: &Files) -> io::Result<()> {
    let stage = journal::staging(dir)?;
    journal::write(stage.path(), "operation-id", session.operation_id())?;
    journal::write(stage.path(), "action", session.action())?;
    let mut index = Index::new();
    for (i, (name, data)) in files.iter().enumerate() {
        let hash = if let Some(data) = data {
            durable_write(&stage.path().join(i.to_string()), data, 0o600)?;
            Some(sha256(&data[..])?)
        } else {
            None
        };
        index.insert(name.clone(), hash);
    }
    let bytes = serde_json::to_vec(&index)?;
    durable_write(&stage.path().join("files.json"), &bytes, 0o600)?;
    journal::write(stage.path(), "sha256", &sha256(&bytes[..])?)?;
    journal::publish_dir(stage, &dir.join("recovery"))
}

fn restore(dir: &Path) -> io::Result<Files> {
    if !fs::symlink_metadata(dir)?.is_dir() {
        return Err(invalid());
    }
    let mut budget = MAX_TOTAL;
    let bytes = read_asset(&dir.join("files.json"), &mut budget)?;
    if sha256(&bytes[..])? != crate::lease::read_line(&dir.join("sha256"))? {
        return Err(invalid());
    }
    let index: Index = serde_json::from_slice(&bytes)?;
    if index.len() > MAX_FILES
        || !REQUIRED.iter().all(|name| index.contains_key(*name))
        || index[RPC].is_none()
    {
        return Err(invalid());
    }
    let mut budget = MAX_TOTAL;
    index
        .into_iter()
        .enumerate()
        .map(|(i, (name, hash))| {
            if !permitted(&name) {
                return Err(invalid());
            }
            let data = if let Some(expected) = hash {
                let data = read_asset(&dir.join(i.to_string()), &mut budget)?;
                if sha256(&data[..])? != expected {
                    return Err(invalid());
                }
                Some(data)
            } else {
                None
            };
            Ok((name, data))
        })
        .collect()
}

fn refresh(session: &Session<'_>, root: &Path) -> io::Result<()> {
    let tmp = root.join("tmp");
    for entry in fs::read_dir(&tmp)? {
        let entry = entry?;
        if entry
            .file_name()
            .as_encoded_bytes()
            .starts_with(b"luci-indexcache")
            && entry.file_type()?.is_file()
        {
            remove(&entry.path())?;
        }
    }
    remove(&tmp.join("luci-modulecache"))?;
    session.restart_rpcd(root)?;
    if !Command::new("ubus")
        .args(["-t", "10", "wait_for", "luci.spike"])
        .status()?
        .success()
        || !Command::new("ubus")
            .args(["-t", "5", "call", "luci.spike", "version"])
            .stdout(Stdio::null())
            .status()?
            .success()
    {
        return Err(invalid());
    }
    Ok(())
}

fn publish(session: &Session<'_>, root: &Path, files: &Files) -> io::Result<()> {
    for (name, bytes) in files {
        let path = destination(root, name, bytes.is_some())?;
        match bytes {
            Some(data) => durable_write(&path, data, 0o644)?,
            None => unlink(&path)?,
        }
    }
    refresh(session, root)
}

// A recovery journal without a marker still describes an uncommitted mutation.
// Once settled, only status publication and slot rotation may be retried.
struct Receipt {
    owner: Option<(String, String)>,
    restored: Option<String>,
}

impl Receipt {
    fn read(dir: &Path) -> io::Result<Option<Self>> {
        if !fs::symlink_metadata(dir)?.is_dir() {
            return Err(invalid());
        }
        let field = |name: &str| read_line(&dir.join(name));
        let owner = if exists(&dir.join("operation-id"))? || exists(&dir.join("action"))? {
            let id = field("operation-id")?;
            let action = field("action")?;
            if !valid_id(&id) || !matches!(action.as_str(), "luci-install" | "luci-rollback") {
                return Err(invalid());
            }
            Some((id, action))
        } else {
            // Older coordinators saved just the files and their checksums.
            None
        };
        let committed = exists(&dir.join("committed"))?;
        let restored = if exists(&dir.join("restored"))? {
            let id = field("restored")?;
            if committed || !valid_id(&id) {
                return Err(invalid());
            }
            Some(id)
        } else if committed {
            let (id, _) = owner.as_ref().ok_or_else(invalid)?;
            if field("committed")? != *id {
                return Err(invalid());
            }
            None
        } else {
            return Ok(None);
        };
        Ok(Some(Self { owner, restored }))
    }

    fn terminal(
        &self,
        id: &str,
        action: &str,
    ) -> Option<(&'static str, ResultState, &'static str)> {
        if let Some((_, expected)) = self.owner.as_ref().filter(|(owner, _)| owner == id) {
            if action != expected {
                return None;
            }
            if self.restored.is_some() {
                return Some(("rolled_back", ResultState::Failed, RESTORED));
            }
        } else if self.restored.as_deref() != Some(id) || action != "luci-rollback" {
            return None;
        }
        let message = if action == "luci-rollback" {
            "LuCI rolled back successfully"
        } else {
            "LuCI installed successfully"
        };
        Some(("committed", ResultState::Succeeded, message))
    }

    fn outcome(&self, record: &Record) -> Option<Record> {
        let (phase, state, message) = self.terminal(&record.operation_id, &record.action)?;
        let mut result = record.clone();
        result.phase = phase.into();
        result.result = state;
        result.message = message.into();
        Some(result)
    }

    fn finish(&self, session: &mut Session<'_>, dir: &Path) -> io::Result<()> {
        let owner = self.owner.as_ref().map(|(id, _)| id.as_str());
        let (phase, result, message) = self
            .terminal(session.operation_id(), session.action())
            .unwrap_or((
                "committed",
                ResultState::Succeeded,
                "The completed LuCI transition was finalized",
            ));
        session.terminal(phase, result, message);
        // Preserve any interrupted owner's outcome before retiring its proof.
        // The volatile operation directory may already have gone away on reboot.
        for id in owner.into_iter().chain(self.restored.as_deref()) {
            let state = session.paths().operations().join(id).join("state.json");
            if id != session.operation_id() && exists(&state)? {
                let previous = Record::read(&state, id)?;
                if previous.result == ResultState::Running {
                    self.outcome(&previous).ok_or_else(invalid)?.write(&state)?;
                }
            }
        }
        session.write_terminal()?;
        if self.restored.is_some() {
            journal::clear(&dir.join("recovery"))
        } else {
            let _ = Product::Luci.clear(session.paths());
            rotate(dir)
        }
    }
}

pub(crate) fn outcome(paths: &Paths, record: &Record) -> Option<Record> {
    if !matches!(record.action.as_str(), "luci-install" | "luci-rollback") {
        return None;
    }
    ["luci/recovery", "luci/rollback"].iter().find_map(|slot| {
        Receipt::read(&paths.state.join(slot))
            .ok()??
            .outcome(record)
    })
}

fn rotate(dir: &Path) -> io::Result<()> {
    let previous = dir.join("previous");
    let rollback = dir.join("rollback");
    let parent = File::open(dir)?;
    if exists(&rollback)? {
        if exists(&previous)? {
            return Err(invalid());
        }
        fs::rename(&rollback, &previous)?;
    }
    // A retry between these renames finds the committed recovery journal
    // and the previous slot. Keep both until the promotion is durable.
    parent.sync_all()?;
    fs::rename(dir.join("recovery"), &rollback)?;
    parent.sync_all()?;
    if exists(&previous)? {
        journal::clear(&previous)?;
    }
    Ok(())
}

fn settle(session: &mut Session<'_>, dir: &Path, marker: &str) -> io::Result<()> {
    let recovery = dir.join("recovery");
    journal::write(&recovery, marker, session.operation_id())?;
    Receipt::read(&recovery)?
        .ok_or_else(invalid)?
        .finish(session, dir)
}

pub(crate) fn run(session: &mut Session<'_>, action: &str, argument: &str) -> Result<(), String> {
    let root = luci_root();
    let paths = session.paths();
    let dir = paths.state.join("luci");
    directory(&dir)
        .and_then(|()| File::open(&paths.state)?.sync_all())
        .and_then(|()| journal::discard_staging(&dir))
        .message(PREFLIGHT)?;
    let recovery = dir.join("recovery");
    let rollback = dir.join("rollback");
    if exists(&recovery).message(RECOVERY)? {
        if action != "luci-rollback" {
            return Err(RECOVERY.into());
        }
        if let Some(receipt) = Receipt::read(&recovery).message(RECOVERY)? {
            // Never retire a preserved rollback in favour of damaged files.
            if receipt.restored.is_none() {
                restore(&recovery).message(RECOVERY)?;
            }
            return receipt.finish(session, &dir).message(RECOVERY);
        }
        let previous = restore(&recovery).message(RECOVERY)?;
        publish(session, &root, &previous).message(RECOVERY)?;
        return settle(session, &dir, "restored").message(RECOVERY);
    }
    let retired = dir.join("previous");
    if exists(&retired).message(RECOVERY)? {
        // A crash after promotion may have left the previous slot behind.
        restore(&rollback).message(RECOVERY)?;
        File::open(&dir)
            .and_then(|parent| parent.sync_all())
            .message(RECOVERY)?;
        journal::clear(&retired).message(RECOVERY)?;
    }
    let (files, previous) = if action == "luci-rollback" {
        let files = restore(&rollback).message("LuCI rollback is unavailable")?;
        let previous = snapshot(&root, &files).message(PREFLIGHT)?;
        (files, previous)
    } else {
        let (version, archive) = if let Some(version) = argument.strip_prefix("prepared:") {
            (version, Product::Luci.verified(paths, version)?)
        } else {
            Product::Luci.clear(paths).message(PREFLIGHT)?;
            let (_, path) = release::verified_archive(session, Product::Luci, argument)?;
            (argument, path)
        };
        session.progress("validating_luci", "Validating the LuCI update")?;
        let files = candidate(&archive, version, &session.work_path("")).message(PREFLIGHT)?;
        let previous = snapshot(&root, &files).message(PREFLIGHT)?;
        if action == "luci-prepare" {
            return Product::Luci.save(session, version, &archive);
        }
        (files, previous)
    };
    session.progress("installing_luci", "Installing LuCI files")?;
    backup(session, &dir, &previous).message(PREFLIGHT)?;
    // The recovery name stays authoritative until every asset has landed and
    // the management object answers again. A killed worker can be retried.
    if publish(session, &root, &files).is_err() || signal::interrupted() {
        publish(session, &root, &previous).message(RECOVERY)?;
        return settle(session, &dir, "restored").message(RECOVERY);
    }
    settle(session, &dir, "committed").message(RECOVERY)
}
