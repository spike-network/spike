use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::digest::sha256;
use crate::lease::{read_line, read_regular};
use crate::operation::{Paths, Record, ResultState, valid_id};
use crate::private_file::{directory, durable_copy, durable_write, remove};

pub(crate) struct Config {
    pub(crate) dir: PathBuf,
    pub(crate) owner: String,
    pub(crate) action: String,
    pub(crate) started: u64,
    pub(crate) running: bool,
    pub(crate) mutation: bool,
    pub(crate) runtime: bool,
    pub(crate) version: u8,
    active: String,
}

impl Config {
    pub(crate) fn prepare(
        paths: &Paths,
        baseline: &Path,
        record: &Record,
        running: bool,
    ) -> io::Result<Self> {
        let target = paths.state.join("configuration-recovery");
        if exists(&target)? {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        let stage = staging(&paths.state)?;
        let saved = stage.path().join("baseline");
        directory(&saved)?;
        for name in BASELINE {
            let source = baseline.join(name);
            if exists(&source)? {
                copy(&source, &saved.join(name), 0o600)?;
            }
        }
        if !exists(&saved.join("active.uci"))? {
            if running {
                return Err(io::ErrorKind::InvalidData.into());
            }
            copy(&paths.config, &saved.join("active.uci"), 0o600)?;
        }
        let active = active_identity(paths)?;
        let identity = baseline_identity(&saved, false)?;
        for (key, value) in [
            ("version", "2".into()),
            ("operation-id", record.operation_id.clone()),
            ("action", record.action.clone()),
            ("started-at", record.started_at.to_string()),
            ("was-running", u8::from(running).to_string()),
            ("profile-root", paths.etc.to_string_lossy().into_owned()),
            ("config-path", paths.config.to_string_lossy().into_owned()),
            ("active-identity", active),
            ("baseline-identity", identity),
        ] {
            write(stage.path(), key, &value)?;
        }
        publish_dir(stage, &target)?;
        Self::read(paths)
    }

    pub(crate) fn read(paths: &Paths) -> io::Result<Self> {
        let dir = paths.state.join("configuration-recovery");
        if !fs::symlink_metadata(&dir)?.is_dir() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let field = |name: &str| read_line(&dir.join(name));
        let version = version(&dir)?;
        let owner = field("operation-id")?;
        let action = field("action")?;
        let started = field("started-at")?
            .parse()
            .map_err(|_| io::ErrorKind::InvalidData)?;
        let running = bool_field(&dir, "was-running")?;
        let active = field("active-identity")?;
        if !valid_id(&owner)
            || !is_configuration(&action)
            || Path::new(&field("profile-root")?) != paths.etc
            || Path::new(&field("config-path")?) != paths.config
            || field("baseline-identity")? != baseline_identity(&dir.join("baseline"), false)?
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mutation = valid_marker(&dir, "mutation-intent", &owner)?;
        let runtime = valid_marker(&dir, "runtime-intent", &owner)?;
        if runtime && !mutation {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let journal = Self {
            dir,
            owner,
            action,
            started,
            running,
            mutation,
            runtime,
            version,
            active,
        };
        journal.receipt()?;
        Ok(journal)
    }

    pub(crate) fn mark_mutation(&mut self) -> io::Result<()> {
        write(&self.dir, "mutation-intent", &self.owner)?;
        self.mutation = true;
        Ok(())
    }

    pub(crate) fn mark_runtime(&mut self) -> io::Result<()> {
        write(&self.dir, "runtime-intent", &self.owner)?;
        self.runtime = true;
        Ok(())
    }

    pub(crate) fn baseline_dir(&self) -> PathBuf {
        self.dir.join("baseline")
    }

    pub(crate) fn verify_identity(&self, paths: &Paths) -> io::Result<()> {
        if self.active != active_identity(paths)? {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(())
    }

    pub(crate) fn receipt(&self) -> io::Result<Option<Record>> {
        let path = self.dir.join("settled.json");
        let file = match read_regular(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let record: Record = serde_json::from_reader(file)?;
        if !valid_id(&record.operation_id) || !configuration_receipt(self, &record) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(Some(record))
    }

    pub(crate) fn settle(&self, record: &Record) -> io::Result<()> {
        durable_write(
            &self.dir.join("settled.json"),
            &serde_json::to_vec(record)?,
            0o600,
        )
    }
}

pub(crate) fn active_identity(paths: &Paths) -> io::Result<String> {
    match read_regular(&paths.state.join("active.snapshot")) {
        Ok(file) => Ok(format!("snapshot:{}", sha256(file)?)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            Ok(format!("legacy:{}", baseline_identity(&paths.state, true)?))
        }
        Err(error) => Err(error),
    }
}

pub(crate) const BASELINE: [&str; 5] = [
    "active.uci",
    "active.effective.conf",
    "active.client-policy.sgmodule",
    "active.fingerprint",
    "active.source.fingerprint",
];

pub(crate) fn is_configuration(action: &str) -> bool {
    matches!(
        action,
        "apply" | "start" | "stop" | "restart" | "reload" | "uci-apply"
    )
}

pub(crate) fn version(dir: &Path) -> io::Result<u8> {
    let path = dir.join("version");
    let value = match read_line(&path) {
        Ok(value) => value,
        Err(error) if error.kind() == io::ErrorKind::NotFound => "1".into(),
        Err(error) => return Err(error),
    };
    match value.as_str() {
        "1" if !exists(&dir.join("candidate.uci"))? => Ok(1),
        "2" => Ok(2),
        _ => Err(io::ErrorKind::InvalidData.into()),
    }
}

pub(crate) fn valid_marker(dir: &Path, name: &str, owner: &str) -> io::Result<bool> {
    match read_line(&dir.join(name)) {
        Ok(value) if value == owner => Ok(true),
        Ok(_) => Err(io::ErrorKind::InvalidData.into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

pub(crate) fn bool_field(dir: &Path, field: &str) -> io::Result<bool> {
    match read_line(&dir.join(field))?.as_str() {
        "0" => Ok(false),
        "1" => Ok(true),
        _ => Err(io::ErrorKind::InvalidData.into()),
    }
}

// Both package activation and online replacement call this under the same lease.
pub(crate) fn recovery_pending(paths: &Paths) -> io::Result<bool> {
    let legacy = paths.state_root.join("control");
    for state in [&paths.state, &legacy] {
        for name in [
            "core/recovery",
            "luci/recovery",
            "configuration-recovery",
            "profile-recovery",
        ] {
            if exists(&state.join(name))? {
                return Ok(true);
            }
        }
    }
    exists(&paths.etc.join("core/recovery"))
}

pub(crate) fn exists(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

pub(crate) fn write(dir: &Path, name: &str, value: &str) -> io::Result<()> {
    let target = dir.join(name);
    if exists(&target)? && !fs::symlink_metadata(&target)?.is_file() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    durable_write(&target, format!("{value}\n").as_bytes(), 0o600)
}

pub(crate) fn copy(source: &Path, target: &Path, mode: u32) -> io::Result<()> {
    durable_copy(target, read_regular(source)?, mode)
}

pub(crate) fn publish_dir(stage: tempfile::TempDir, target: &Path) -> io::Result<()> {
    File::open(stage.path())?.sync_all()?;
    fs::rename(stage.path(), target)?;
    File::open(target.parent().ok_or(io::ErrorKind::InvalidInput)?)?.sync_all()
}

pub(crate) fn clear(path: &Path) -> io::Result<()> {
    // Rename the entire journal out of its authoritative name before recursive
    // deletion, so a power cut cannot expose half of an already-settled log.
    let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let garbage = staging(parent)?;
    let retired = garbage.path().join("retired");
    fs::rename(path, &retired)?;
    File::open(garbage.path())?.sync_all()?;
    File::open(parent)?.sync_all()?;
    remove(&retired)
}

const STAGING_PREFIX: &str = ".spike-apply-stage-";

pub(crate) fn staging(root: &Path) -> io::Result<tempfile::TempDir> {
    tempfile::Builder::new()
        .prefix(STAGING_PREFIX)
        .tempdir_in(root)
}

pub(crate) fn discard_staging(root: &Path) -> io::Result<()> {
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        if entry
            .file_name()
            .to_string_lossy()
            .starts_with(STAGING_PREFIX)
        {
            remove(&entry.path())?;
        }
    }
    Ok(())
}

pub(crate) fn configuration_receipt(journal: &crate::journal::Config, settled: &Record) -> bool {
    if !journal.mutation || !settled.valid_action_taken() {
        return false;
    }
    let committed = settled.phase == "committed" && settled.result == ResultState::Succeeded;
    let rolled_back = settled.phase == "rolled_back" && settled.result == ResultState::Failed;
    if settled.operation_id == journal.owner {
        settled.action == journal.action
            && (rolled_back || (journal.action == "restart" && committed))
    } else {
        settled.action == "config-recover" && committed
    }
}

pub(crate) fn baseline_identity(dir: &Path, allow_empty: bool) -> io::Result<String> {
    if !fs::symlink_metadata(dir)?.is_dir() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut hashes = String::new();
    for name in BASELINE {
        let path = dir.join(name);
        if (name == "active.uci" && !allow_empty) || exists(&path)? {
            use std::fmt::Write;
            let hash = sha256(read_regular(&path)?)?;
            let _ = writeln!(hashes, "{hash}  {name}");
        }
    }
    if hashes.is_empty() {
        hashes.push('\n');
    }
    Ok(hex::encode(Sha256::digest(hashes)))
}

/// Recovery journal for one Profile file mutation.
pub(crate) struct Profile {
    pub(crate) dir: PathBuf,
    pub(crate) owner: String,
    pub(crate) target: PathBuf,
    pub(crate) had: bool,
    pub(crate) runtime: bool,
    pub(crate) running: bool,
    pub(crate) legacy: bool,
    pub(crate) mutation: bool,
    pub(crate) committed: bool,
    pub(crate) restored: Option<String>,
}

impl Profile {
    pub(crate) fn prepare(
        paths: &Paths,
        owner: &str,
        frozen: Option<&Path>,
        running: bool,
        name: &str,
        runtime: bool,
    ) -> io::Result<Self> {
        let root = paths.etc.join("profiles");
        if !fs::symlink_metadata(&root)?.is_dir() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let target = root.join(name);
        let dir = paths.state.join("profile-recovery");
        if exists(&dir)? {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        let stage = staging(&paths.state)?;
        let had = exists(&target)?;
        if had {
            copy(&target, &stage.path().join("previous.conf"), 0o600)?;
        }
        for (name, value) in [
            ("version", "2".into()),
            ("operation-id", owner.into()),
            ("profile-name", name.into()),
            ("profile-root", root.to_string_lossy().into_owned()),
            ("had-profile", u8::from(had).to_string()),
            ("runtime", u8::from(runtime).to_string()),
            ("was-running", u8::from(running).to_string()),
        ] {
            write(stage.path(), name, &value)?;
        }
        if let Some(input) = frozen {
            copy(input, &stage.path().join("candidate.uci"), 0o600)?;
        }
        publish_dir(stage, &dir)?;
        Self::read(paths)
    }

    pub(crate) fn read(paths: &Paths) -> io::Result<Self> {
        let dir = paths.state.join("profile-recovery");
        if !fs::symlink_metadata(&dir)?.is_dir() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let legacy = version(&dir)? == 1;
        let owner = read_line(&dir.join("operation-id"))?;
        let name = read_line(&dir.join("profile-name"))?;
        let root = paths.etc.join("profiles");
        if !valid_id(&owner)
            || !valid_profile_name(&name)
            || Path::new(&read_line(&dir.join("profile-root"))?) != root
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let had = bool_field(&dir, "had-profile")?;
        if had {
            read_regular(&dir.join("previous.conf"))?;
        }
        let mutation = valid_marker(&dir, "mutation-intent", &owner)?;
        let committed = valid_marker(&dir, "committed", &owner)?;
        let restored = match read_line(&dir.join("restored")) {
            Ok(value) if valid_id(&value) => Some(value),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            _ => return Err(io::ErrorKind::InvalidData.into()),
        };
        if (committed || restored.is_some()) && !mutation {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let runtime = bool_field(&dir, "runtime")?;
        let running = bool_field(&dir, "was-running")?;
        Ok(Self {
            dir,
            owner,
            target: root.join(name),
            had,
            runtime,
            running,
            legacy,
            mutation,
            committed,
            restored,
        })
    }

    pub(crate) fn restore(&self) -> io::Result<()> {
        if !self
            .target
            .parent()
            .is_some_and(|path| fs::symlink_metadata(path).is_ok_and(|meta| meta.is_dir()))
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if self.had {
            copy(&self.dir.join("previous.conf"), &self.target, 0o640)
        } else {
            crate::private_file::unlink(&self.target)
        }
    }

    pub(crate) fn mark(&self, name: &str, id: &str) -> io::Result<()> {
        write(&self.dir, name, id)
    }
}

pub(crate) fn valid_profile_name(name: &str) -> bool {
    name.ends_with(".conf")
        && !name.starts_with('.')
        && !name.contains("..")
        && !name.ends_with(".conf.conf")
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}
