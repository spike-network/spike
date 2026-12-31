use std::collections::{HashSet, VecDeque};
use std::fs;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::digest::sha256;
use crate::lease::read_regular;
use crate::operation::Paths;

pub(crate) fn uci(key: &str, frozen: Option<&Path>) -> io::Result<String> {
    let mut command = Command::new("uci");
    command.args(["-q", "get"]);
    let file;
    if let Some(frozen) = frozen {
        file = read_regular(frozen)?;
        let fd = file.as_raw_fd();
        let key = key
            .strip_prefix("spike.")
            .ok_or(io::ErrorKind::InvalidInput)?;
        let dir = if Path::new("/proc/self/fd").is_dir() {
            "/proc/self/fd"
        } else {
            "/dev/fd"
        };
        // This absolute-file UCI lookup excludes package overrides and deltas.
        command.arg(format!("{dir}/{fd}.{key}"));
        // SAFETY: file owns fd across spawn; fcntl is async signal safe.
        unsafe {
            command.pre_exec(move || {
                if libc::fcntl(fd, libc::F_SETFD, 0) == -1 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
    } else {
        command.arg(key);
    }
    let output = command.output()?;
    if !output.status.success() {
        return Err(io::ErrorKind::NotFound.into());
    }
    Ok(String::from_utf8_lossy(&output.stdout)
        .trim_end_matches('\n')
        .into())
}

/// Convert the input before OpenWrt applies its INI-only listener overrides.
/// Never send configuration content or parse diagnostics to a terminal.
pub(crate) fn profile_text(input: &Path, output: &Path) -> io::Result<()> {
    use std::io::Read;
    let mut source = String::new();
    read_regular(input)?
        .take(2_097_153)
        .read_to_string(&mut source)?;
    if source.len() > 2_097_152 || input == output {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let text =
        spike_profile::profile::profile_text(&source).map_err(|_| io::ErrorKind::InvalidData)?;
    crate::private_file::sibling_write(output, text.as_bytes())
}

pub(crate) fn fingerprint(paths: &Paths, frozen: Option<&Path>) -> io::Result<String> {
    let profile = uci("spike.main.profile", frozen).unwrap_or_else(|_| "example.conf".into());
    let profile = Path::new(&profile)
        .file_name()
        .ok_or(io::ErrorKind::InvalidInput)?;
    let profile_root = canonical(&paths.etc.join("profiles"))?;
    let module_root = canonical(&paths.state_root.join("modules")).ok();
    let mut queue = VecDeque::from([paths.etc.join("profiles").join(profile)]);
    let mut seen = HashSet::new();
    let mut manifest = Vec::new();
    while let Some(path) = queue.pop_front() {
        let Ok(path) = canonical(&path) else {
            manifest.push(format!("missing\t{}\n", path.display()));
            continue;
        };
        if !path.starts_with(&profile_root)
            && !module_root
                .as_ref()
                .is_some_and(|root| path.starts_with(root))
        {
            continue;
        }
        if !seen.insert(path.clone()) {
            continue;
        }
        if !path.is_file() {
            manifest.push(format!("missing\t{}\n", path.display()));
            continue;
        }
        let bytes = fs::read(&path)?;
        manifest.push(format!(
            "file\t{}\t{}\n",
            path.display(),
            sha256(bytes.as_slice())?
        ));
        let mut section = String::new();
        let content = String::from_utf8_lossy(&bytes);
        for line in content.split_terminator('\n') {
            let line = line.trim_start_matches([' ', '\t']);
            let lower = line.to_ascii_lowercase();
            if let Some((name, _)) = lower
                .strip_prefix('[')
                .and_then(|line| line.split_once(']'))
                && !name.is_empty()
            {
                section = name.trim_matches([' ', '\t']).into();
            }
            if let Some(at) = lower.find("#!include") {
                for value in line[at + "#!include".len()..].split(',').map(trim_space) {
                    if !value.is_empty() && !is_remote(value) {
                        let root = path.parent().ok_or(io::ErrorKind::InvalidData)?;
                        queue.push_back(local_path(value, &profile_root, root));
                    }
                }
            }
            if section == "module"
                && !line.starts_with(['#', ';'])
                && let Some((name, value)) = line.split_once('=')
            {
                let name = trim_space(name);
                let value = trim_space(value.split(',').next().unwrap_or_default());
                if !name.is_empty()
                    && !value.is_empty()
                    && name
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
                {
                    if is_remote(value) {
                        let module = paths
                            .state_root
                            .join("modules")
                            .join(format!("{name}.sgmodule"));
                        queue.push_back(module);
                    } else {
                        queue.push_back(local_path(value, &profile_root, &profile_root));
                    }
                }
            }
        }
    }
    manifest.sort_unstable();
    sha256(manifest.into_iter().collect::<String>().as_bytes())
}

fn canonical(path: &Path) -> io::Result<PathBuf> {
    match fs::canonicalize(path) {
        Ok(path) => Ok(path),
        Err(error) if error.kind() == io::ErrorKind::NotFound && !path.is_symlink() => {
            let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
            Ok(
                fs::canonicalize(parent)?
                    .join(path.file_name().ok_or(io::ErrorKind::InvalidInput)?),
            )
        }
        Err(error) => Err(error),
    }
}

fn local_path(value: &str, profile_root: &Path, parent: &Path) -> PathBuf {
    value
        .strip_prefix('/')
        .map_or_else(|| parent.join(value), |value| profile_root.join(value))
}

fn trim_space(value: &str) -> &str {
    value.trim_matches([' ', '\t'])
}

fn is_remote(value: &str) -> bool {
    value.starts_with("http://") || value.starts_with("https://")
}
