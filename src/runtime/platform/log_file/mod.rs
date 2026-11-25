//! Process-lifetime runtime log file; failures disable writing without tracing recursively.
use arc_swap::ArcSwapOption;
use jiff::ZonedDateTime;
use serde_json::Value;
use std::{
    collections::BTreeMap,
    fs::{self, File, Metadata, OpenOptions},
    io::{self, Write},
    path::Path,
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, SystemTime},
};

const RETENTION: Duration = Duration::from_secs(7 * 24 * 60 * 60);
const LIMIT_MARKER: &str = "LOG FILE EXCEEDED THE SIZE LIMIT!\n";

#[derive(Clone, Copy)]
struct Caps {
    normal: u64,
    verbose: u64,
}
impl Default for Caps {
    fn default() -> Self {
        Self {
            normal: 200 * 1024 * 1024,
            verbose: 400 * 1024 * 1024,
        }
    }
}

#[derive(Default)]
struct LogLimits {
    verbose: bool,
    /// Profile override in bytes; zero keeps the built-in caps.
    size_limit: u64,
}

#[derive(Default)]
pub(crate) struct RuntimeLogFiles {
    sink: ArcSwapOption<RuntimeLogFile>,
    initialized: OnceLock<()>,
    limits: Mutex<LogLimits>,
}

impl RuntimeLogFiles {
    pub(crate) fn install(&self, directory: Option<&Path>, verbose: bool) -> Vec<String> {
        self.install_at(directory, verbose, ZonedDateTime::now(), Caps::default())
    }

    fn install_at(
        &self,
        directory: Option<&Path>,
        verbose: bool,
        now: ZonedDateTime,
        caps: Caps,
    ) -> Vec<String> {
        let mut deleted = Vec::new();
        if let Some(directory) = directory {
            self.initialized.get_or_init(|| {
                let sink = match RuntimeLogFile::open(directory, now, caps) {
                    Ok((sink, removed)) => {
                        deleted = removed;
                        sink
                    }
                    Err(_) => RuntimeLogFile::disabled(caps),
                };
                self.sink.store(Some(Arc::new(sink)));
            });
        }
        self.set_verbose(verbose);
        deleted
    }

    pub(crate) fn set_verbose(&self, verbose: bool) {
        self.limits
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .verbose = verbose;
    }

    /// Override both caps with `megabytes`, or restore the built-in caps.
    pub(crate) fn set_size_limit(&self, megabytes: Option<u64>) {
        let bytes = megabytes.map_or(0, |mb| mb.saturating_mul(1024 * 1024));
        self.limits
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .size_limit = bytes;
    }

    pub(crate) fn write(
        &self,
        level: &str,
        target: &str,
        message: &str,
        fields: &BTreeMap<String, Value>,
    ) {
        if let Some(sink) = self.sink.load_full() {
            let (size_limit, verbose) = {
                let limits = self
                    .limits
                    .lock()
                    .unwrap_or_else(|error| error.into_inner());
                (limits.size_limit, limits.verbose)
            };
            sink.write_at(
                ZonedDateTime::now(),
                level,
                target,
                message,
                fields,
                size_limit,
                verbose,
            );
        }
    }
}

struct RuntimeLogFile {
    state: Mutex<Option<(File, u64)>>,
    caps: Caps,
}

impl RuntimeLogFile {
    fn disabled(caps: Caps) -> Self {
        Self {
            state: Mutex::new(None),
            caps,
        }
    }

    fn open(directory: &Path, now: ZonedDateTime, caps: Caps) -> io::Result<(Self, Vec<String>)> {
        Self::open_with_retention(
            directory,
            now,
            caps,
            |_, meta| meta.created().or_else(|_| meta.modified()),
            |path| fs::remove_file(path),
        )
    }

    fn open_with_retention(
        directory: &Path,
        now: ZonedDateTime,
        caps: Caps,
        timestamp: impl Fn(&Path, &Metadata) -> io::Result<SystemTime>,
        remove: impl Fn(&Path) -> io::Result<()>,
    ) -> io::Result<(Self, Vec<String>)> {
        fs::create_dir_all(directory)?;
        let system_time = SystemTime::try_from(now.timestamp()).map_err(io::Error::other)?;
        let deleted = remove_old_logs(directory, system_time, timestamp, remove);
        let name = format!("Spike-{}.log", now.strftime("%Y-%m-%d-%H%M%S"));
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(directory.join(name))?;
        let bytes = file.metadata()?.len();
        let mut sink = Self::disabled(caps);
        sink.state = Mutex::new(Some((file, bytes)));
        Ok((sink, deleted))
    }

    #[allow(clippy::too_many_arguments)]
    fn write_at(
        &self,
        now: ZonedDateTime,
        level: &str,
        target: &str,
        message: &str,
        fields: &BTreeMap<String, Value>,
        size_limit: u64,
        verbose: bool,
    ) {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let Some((file, bytes)) = state.as_mut() else {
            return;
        };
        let mut line = format!(
            "{} {level} [{target}] {message}",
            now.strftime("%Y-%m-%d %H:%M:%S%.6f")
        );
        for (key, value) in fields {
            let value = match value {
                Value::String(value) => value.clone(),
                value => value.to_string(),
            };
            line.push_str(&format!(" {key}={value}"));
        }
        line.push('\n');
        let cap = if size_limit > 0 {
            size_limit
        } else if verbose {
            self.caps.verbose
        } else {
            self.caps.normal
        };
        if bytes.saturating_add(line.len() as u64) > cap {
            let _ = file
                .write_all(LIMIT_MARKER.as_bytes())
                .and_then(|()| file.flush());
            *state = None;
        } else if file
            .write_all(line.as_bytes())
            .and_then(|()| file.flush())
            .is_err()
        {
            *state = None;
        } else {
            *bytes += line.len() as u64;
        }
    }
}

fn remove_old_logs(
    directory: &Path,
    now: SystemTime,
    timestamp: impl Fn(&Path, &Metadata) -> io::Result<SystemTime>,
    remove: impl Fn(&Path) -> io::Result<()>,
) -> Vec<String> {
    let mut deleted = Vec::new();
    let Ok(entries) = fs::read_dir(directory) else {
        return deleted;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(metadata) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !metadata.is_file() || path.extension().is_none_or(|ext| ext != "log") {
            continue;
        }
        let Ok(date) = timestamp(&path, &metadata) else {
            continue;
        };
        if now.duration_since(date).is_ok_and(|age| age > RETENTION) && remove(&path).is_ok() {
            deleted.push(entry.file_name().to_string_lossy().into_owned());
        }
    }
    deleted
}

#[cfg(test)]
mod tests;
