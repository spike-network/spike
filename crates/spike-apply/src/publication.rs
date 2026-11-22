use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::Command;
use std::thread::sleep;
use std::time::Duration;

use serde_json::Value;

use crate::digest::sha256;
use crate::lease::{lock, read_line, read_regular};
use crate::operation::Paths;
use crate::private_file::directory;
use crate::snapshot::{store_name, valid_digest, validate_pair};

pub(crate) const CURRENT_MODULE: &str = ".client-policy.current.sgmodule";
pub(crate) const MAX_MODULE: u64 = 1 << 20;

pub(crate) fn supports_leases(paths: &Paths) -> bool {
    if !binary_supports_leases(&paths.binary) {
        return false;
    }
    let Ok(before) = runtime_pids(paths) else {
        return false;
    };
    before
        .iter()
        .all(|pid| binary_supports_leases(&paths.proc.join(pid).join("exe")))
        && runtime_pids(paths).is_ok_and(|after| after == before)
}

fn binary_supports_leases(path: &Path) -> bool {
    Command::new(path)
        .arg("api-info")
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| serde_json::from_slice::<Value>(&output.stdout).ok())
        .is_some_and(|info| info["ok"] == true && info["features"]["client_policy_read_lease"] == 1)
}

pub(crate) fn runtime_pids(paths: &Paths) -> io::Result<Vec<String>> {
    let output = Command::new("pidof").arg("spike").output()?;
    let shell = fs::canonicalize("/bin/sh").ok();
    let bytes = String::from_utf8_lossy(&output.stdout);
    let mut pids = Vec::new();
    for pid in bytes.split_ascii_whitespace() {
        if !pid.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let path = paths.proc.join(pid).join("exe");
        let exe = fs::read_link(&path).ok();
        let is_script = exe.as_ref().is_some_and(|exe| {
            shell.as_ref().is_some_and(|shell| {
                exe == shell || fs::canonicalize(&path).as_ref().ok() == Some(shell)
            }) || exe
                .file_name()
                .is_some_and(|name| name == "busybox" || name == "ash")
        });
        if !is_script {
            pids.push(pid.to_owned());
        }
    }
    pids.sort_unstable();
    Ok(pids)
}

pub(crate) fn publish(module: &Path, root: &Path, version: u8) -> io::Result<String> {
    let store = root.join(store_name(version));
    let _guard = store_lock(&store, version)?;
    install(&store, &read_module(module)?)
}

pub(crate) fn activate(paths: &Paths, profile: Option<&Path>, module: &Path) -> io::Result<()> {
    let lock_dir = paths.etc.join(".spike-publication");
    let _publication = writer(&lock_dir, "writer.lock", 1)?;
    remove_staging(&lock_dir, &[".pending-main", ".pending-module"])?;
    let (version, incoming) = profile
        .map(|profile| validate_pair(profile, module))
        .transpose()?
        .unwrap_or((0, None));
    let effective = paths.etc.join("effective.conf");
    let current_module = paths.etc.join(CURRENT_MODULE);
    if let Some(bytes) = optional_module(module)? {
        let store = paths.etc.join(store_name(version));
        let _guard = store_lock(&store, version)?;
        if version == 1 && supports_leases(paths) {
            collect(&store, &effective, incoming.as_deref())?;
        }
        let digest = install(&store, &bytes)?;
        if incoming.is_some_and(|expected| expected != digest) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        publish_file(&lock_dir.join(".pending-module"), &current_module, &*bytes)?;
    } else {
        unlink(&current_module)?;
    }
    replace_effective(profile, &effective, &lock_dir.join(".pending-main"))
}

fn replace_effective(source: Option<&Path>, target: &Path, stage: &Path) -> io::Result<()> {
    if let Some(source) = source {
        publish_file(stage, target, read_regular(source)?)
    } else {
        unlink(target)
    }
}

// Callers serialize access to the staging slot and discard remnants before use.
fn publish_file(stage: &Path, target: &Path, mut source: impl Read) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(stage)?;
    let result = io::copy(&mut source, &mut file)
        .and_then(|_| file.sync_all())
        .and_then(|()| fs::rename(stage, target));
    if result.is_err() {
        let _ = unlink(stage);
    }
    result?;
    let parent = target.parent().ok_or(io::ErrorKind::InvalidInput)?;
    File::open(parent)?.sync_all()?;
    if let Some(stage_parent) = stage
        .parent()
        .filter(|stage_parent| *stage_parent != parent)
    {
        File::open(stage_parent)?.sync_all()?;
    }
    Ok(())
}

pub(crate) fn unlink(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => File::open(path.parent().ok_or(io::ErrorKind::InvalidInput)?)?.sync_all(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn collect(store: &Path, effective: &Path, incoming: Option<&str>) -> io::Result<()> {
    let current = match read_regular(effective) {
        Ok(mut file) => {
            let mut text = String::new();
            file.read_to_string(&mut text)?;
            let version = text
                .lines()
                .find_map(|line| line.strip_prefix("# spike-client-policy-store-version: "));
            let digest = text
                .lines()
                .find_map(|line| line.strip_prefix("# spike-client-policy-sha256: "));
            if version == Some("1") {
                let digest = digest
                    .filter(|digest| valid_digest(digest))
                    .ok_or(io::ErrorKind::InvalidData)?;
                validate_pair(effective, &store.join(format!("{digest}.sgmodule")))?;
                Some(digest.to_owned())
            } else if text.contains(".spike-client-policies-v1/") {
                return Err(io::ErrorKind::InvalidData.into());
            } else {
                None
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error),
    };
    let readers = read_regular(&store.join("readers.lock"))?;
    match lock(&readers) {
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(()),
        Err(error) => return Err(error),
        Ok(()) => {}
    }
    for entry in entries(store)? {
        let name = entry.file_name();
        let name = name
            .to_str()
            .and_then(|name| name.strip_suffix(".sgmodule"))
            .filter(|digest| valid_digest(digest))
            .ok_or(io::ErrorKind::InvalidData)?;
        if !entry.file_type()?.is_file() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if Some(name) != current.as_deref() && Some(name) != incoming {
            unlink(&entry.path())?;
        }
    }
    Ok(())
}

fn install(store: &Path, bytes: &[u8]) -> io::Result<String> {
    let digest = sha256(bytes)?;
    let target = store.join(format!("{digest}.sgmodule"));
    match read_regular(&target) {
        Ok(file) => {
            let mut stored = Vec::new();
            file.take(MAX_MODULE + 1).read_to_end(&mut stored)?;
            if stored != bytes {
                return Err(io::ErrorKind::InvalidData.into());
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            if entries(store)?.len() >= 64 {
                eprintln!(
                    "generated client-policy version capacity reached; retained versions were not evicted"
                );
                return Err(io::ErrorKind::StorageFull.into());
            }
            publish_file(&store.join(".publish.pending"), &target, bytes)?;
        }
        Err(error) => return Err(error),
    }
    Ok(digest)
}

fn entries(store: &Path) -> io::Result<Vec<fs::DirEntry>> {
    fs::read_dir(store)?
        .filter_map(|entry| match entry {
            Ok(entry)
                if entry
                    .path()
                    .extension()
                    .is_some_and(|ext| ext == "sgmodule") =>
            {
                Some(Ok(entry))
            }
            Ok(_) => None,
            Err(error) => Some(Err(error)),
        })
        .collect()
}

fn optional_module(path: &Path) -> io::Result<Option<Vec<u8>>> {
    match read_module(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn read_module(path: &Path) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    read_regular(path)?
        .take(MAX_MODULE + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_MODULE {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(bytes)
}

fn store_lock(store: &Path, version: u8) -> io::Result<File> {
    let file = writer_lock(store, ".publisher.lock")?;
    if version == 1 {
        let readers = store.join("readers.lock");
        if missing(&readers)? {
            if !missing(&store.join(".initialized"))? || !entries(store)?.is_empty() {
                return Err(io::ErrorKind::InvalidData.into());
            }
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(readers)?
                .sync_all()?;
        } else {
            read_regular(&readers)?;
        }
    }
    initialize(store, version)?;
    for entry in fs::read_dir(store)? {
        let entry = entry?;
        if entry.file_name().to_string_lossy().starts_with(".publish.") {
            unlink(&entry.path())?;
        }
    }
    remove_staging(store, &[".pending-main", ".pending-module"])?;
    Ok(file)
}

fn remove_staging(directory: &Path, names: &[&str]) -> io::Result<()> {
    for name in names {
        unlink(&directory.join(name))?;
    }
    Ok(())
}

fn writer(dir: &Path, name: &str, version: u8) -> io::Result<File> {
    let file = writer_lock(dir, name)?;
    initialize(dir, version)?;
    Ok(file)
}

fn writer_lock(dir: &Path, name: &str) -> io::Result<File> {
    directory(dir)?;
    let path = dir.join(name);
    if !missing(&dir.join(".initialized"))? && missing(&path)? {
        return Err(io::ErrorKind::InvalidData.into());
    }
    wait_lock(&path)
}

pub(crate) fn wait_lock(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    wait_for_lock(&file)?;
    Ok(file)
}

pub(crate) fn wait_for_lock(file: &File) -> io::Result<()> {
    for retry in 0..=10 {
        match lock(file) {
            Ok(()) => return Ok(()),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock && retry != 10 => {
                sleep(Duration::from_secs(1))
            }
            Err(error) => return Err(error),
        }
    }
    unreachable!("the final attempt returns")
}

fn initialize(dir: &Path, version: u8) -> io::Result<()> {
    let marker = dir.join(".initialized");
    match read_line(&marker) {
        Ok(value) if value == version.to_string() => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let stage = dir.join(".pending-initialization");
            unlink(&stage)?;
            publish_file(&stage, &marker, format!("{version}\n").as_bytes())
        }
        _ => Err(io::ErrorKind::InvalidData.into()),
    }
}

fn missing(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(false),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(true),
        Err(error) => Err(error),
    }
}
