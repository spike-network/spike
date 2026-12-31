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
use crate::lease::read_regular;
use crate::operation::ResultState;
use crate::private_file::{directory, durable_write, remove, unlink};
use crate::updates::{Product, luci_root};
use crate::{release, signal};

const PREFLIGHT: &str = "LuCI preflight failed";
const RECOVERY: &str = "LuCI recovery is required";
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

fn backup(dir: &Path, files: &Files) -> io::Result<()> {
    let stage = journal::staging(dir)?;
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

fn refresh(root: &Path) -> io::Result<()> {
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
    let restarted = Command::new(root.join("etc/init.d/rpcd"))
        .arg("restart")
        .status()?;
    if !restarted.success()
        || !Command::new("ubus")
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

fn publish(root: &Path, files: &Files) -> io::Result<()> {
    for (name, bytes) in files {
        let path = destination(root, name, bytes.is_some())?;
        match bytes {
            Some(data) => durable_write(&path, data, 0o644)?,
            None => unlink(&path)?,
        }
    }
    refresh(root)
}

pub(crate) fn run(session: &mut Session<'_>, action: &str, argument: &str) -> Result<(), String> {
    let root = luci_root();
    let paths = session.paths();
    let dir = paths.state.join("luci");
    directory(&dir)
        .and_then(|()| journal::discard_staging(&dir))
        .message(PREFLIGHT)?;
    let recovery = dir.join("recovery");
    let rollback = dir.join("rollback");
    if exists(&recovery).message(RECOVERY)? {
        if action != "luci-rollback" {
            return Err(RECOVERY.into());
        }
        let previous = restore(&recovery).message(RECOVERY)?;
        publish(&root, &previous)
            .and_then(|()| journal::clear(&recovery))
            .message(RECOVERY)?;
        session.terminal(
            "committed",
            ResultState::Succeeded,
            "LuCI rolled back successfully",
        );
        return Ok(());
    }
    let (files, previous) = if action == "luci-rollback" {
        let files = restore(&rollback).message("LuCI rollback is unavailable")?;
        let previous = snapshot(&root, &files).message(PREFLIGHT)?;
        (files, previous)
    } else {
        let (version, archive) = if let Some(version) = argument.strip_prefix("prepared:") {
            (version, Product::Luci.verified(paths, version)?)
        } else {
            session.load().message(PREFLIGHT)?;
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
    backup(&dir, &previous).message(PREFLIGHT)?;
    // The recovery name stays authoritative until every asset has landed and
    // the management object answers again. A killed worker can be retried.
    let install = || -> io::Result<()> {
        publish(&root, &files)?;
        if signal::interrupted() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if exists(&rollback)? {
            journal::clear(&rollback)?
        }
        fs::rename(&recovery, &rollback)
    };
    if install().is_err() {
        publish(&root, &previous)
            .and_then(|()| journal::clear(&recovery))
            .message(RECOVERY)?;
        return Err("LuCI installation failed; previous files restored".into());
    }
    File::open(&dir)
        .and_then(|f| f.sync_all())
        .message(RECOVERY)?;
    let _ = Product::Luci.clear(paths);
    session.terminal(
        "committed",
        ResultState::Succeeded,
        if action == "luci-rollback" {
            "LuCI rolled back successfully"
        } else {
            "LuCI installed successfully"
        },
    );
    Ok(())
}
