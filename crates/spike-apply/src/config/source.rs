use std::collections::{HashSet, VecDeque};
use std::fs;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::digest::sha256;
use crate::lease::read_regular;
use crate::operation::Paths;

pub(crate) fn uci(key: &str, frozen: Option<&Path>) -> io::Result<String> {
    uci_output(Some(key), frozen)
}

pub(crate) fn subscription_sections(frozen: &Path) -> io::Result<Vec<String>> {
    // -X prints stable IDs even for anonymous sections. Ignore option lines
    // and never include the output (which can contain secrets) in errors.
    let listing = uci_output(None, Some(frozen))?;
    let mut result = Vec::new();
    for line in listing.lines() {
        if let Some(section) = line
            .strip_suffix("=subscription")
            .and_then(|line| line.split_once('.').map(|(_, key)| key))
            && crate::proof::valid_section(section)
        {
            result.push(section.to_owned());
        }
    }
    Ok(result)
}

fn uci_output(key: Option<&str>, frozen: Option<&Path>) -> io::Result<String> {
    let mut command = Command::new("uci");
    command.arg("-q");
    if key.is_some() {
        command.arg("get");
    } else {
        command.args(["-X", "show"]);
    }
    let file;
    if let Some(frozen) = frozen {
        file = read_regular(frozen)?;
        let fd = file.as_raw_fd();
        let dir = if Path::new("/proc/self/fd").is_dir() {
            "/proc/self/fd"
        } else {
            "/dev/fd"
        };
        // This absolute-file UCI lookup excludes package overrides and deltas.
        let mut path = format!("{dir}/{fd}");
        if let Some(key) = key {
            path.push_str(
                key.strip_prefix("spike")
                    .filter(|v| v.starts_with('.'))
                    .ok_or(io::ErrorKind::InvalidInput)?,
            );
        }
        command.arg(path);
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
        command.arg(key.ok_or(io::ErrorKind::InvalidInput)?);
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
    use spike_profile::profile::MAX_PROFILE_DOCUMENT_BYTES;
    use std::io::Read;
    let mut source = String::new();
    read_regular(input)?
        .take(MAX_PROFILE_DOCUMENT_BYTES as u64 + 1)
        .read_to_string(&mut source)?;
    if source.len() > MAX_PROFILE_DOCUMENT_BYTES || input == output {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let text =
        spike_profile::profile::profile_text(&source).map_err(|_| io::ErrorKind::InvalidData)?;
    crate::private_file::sibling_write(output, text.as_bytes())
}

#[derive(PartialEq, Eq)]
pub(crate) struct Fingerprint {
    pub(crate) digest: String,
    pub(crate) has_external_sources: bool,
}

pub(crate) fn fingerprint(paths: &Paths, frozen: Option<&Path>) -> io::Result<Fingerprint> {
    let profile = uci("spike.main.profile", frozen).unwrap_or_else(|_| "example.conf".into());
    let profile = Path::new(&profile)
        .file_name()
        .ok_or(io::ErrorKind::InvalidInput)?;
    let profile_root = canonical(&paths.etc.join("profiles"))?;
    let module_root = canonical(&paths.state_root.join("modules")).ok();
    let mut queue = VecDeque::from([paths.etc.join("profiles").join(profile)]);
    let mut seen = HashSet::new();
    let mut manifest = Vec::new();
    let mut has_external_sources = false;
    while let Some(logical) = queue.pop_front() {
        let Ok(path) = canonical(&logical) else {
            manifest.push(format!("missing\t{}\n", logical.display()));
            continue;
        };
        if !path.starts_with(&profile_root)
            && !module_root
                .as_ref()
                .is_some_and(|root| path.starts_with(root))
        {
            // Never open a file outside the managed trees. Stat detects common
            // changes during validation but cannot cover nested dependencies.
            has_external_sources = true;
            if let Ok(meta) = fs::metadata(&path) {
                manifest.push(format!(
                    "external\t{}\t{}:{}:{}:{}:{}:{}:{}\n",
                    path.display(),
                    meta.dev(),
                    meta.ino(),
                    meta.len(),
                    meta.mtime(),
                    meta.mtime_nsec(),
                    meta.ctime(),
                    meta.ctime_nsec()
                ));
            }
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
        // Keep invalid drafts fingerprintable for stop/recovery. Validation
        // rejects a conversion failure before any new profile is activated.
        let content = spike_profile::profile::profile_text(&content).unwrap_or((&*content).into());
        for line in content.trim_start_matches('\u{feff}').lines() {
            let raw = line.trim();
            if raw.is_empty() || spike_profile::profile::is_full_line_comment(raw) {
                continue;
            }
            let code = spike_profile::profile::strip_inline_comment(raw).0;
            let (text, _) = spike_profile::profile::split_requirement(code);
            let line = text.trim();
            let lower = line.to_ascii_lowercase();
            if let Some((name, _)) = lower
                .strip_prefix('[')
                .and_then(|line| line.split_once(']'))
                && !name.is_empty()
            {
                section = name.trim_matches([' ', '\t']).into();
            }
            if lower.starts_with("#!include") {
                for value in line["#!include".len()..].split(',').map(trim_space) {
                    if !value.is_empty() && !is_remote(value) {
                        let root = logical.parent().ok_or(io::ErrorKind::InvalidData)?;
                        queue.push_back(local_path(value, &profile_root, root));
                    }
                }
            }
            if line.starts_with(['#', ';']) {
                continue;
            }
            if section == "proxy group"
                && let Some((_, body)) = line.split_once('=')
                && let Ok(group) = spike_profile::profile::parse_group_body(body)
            {
                for (key, value) in group.ordered_params {
                    if key.eq_ignore_ascii_case("policy-path") && !is_remote(&value) {
                        queue.push_back(profile_root.join(value));
                    }
                }
            }
            if lower
                .split_once(',')
                .is_some_and(|(kind, _)| matches!(kind.trim_end(), "rule-set" | "domain-set"))
                && let Ok(rule) = spike_profile::profile::parse_rule_line(line)
                && let Some(reference) = rule.value
                && !is_remote(&reference)
                && !reference.eq_ignore_ascii_case("SYSTEM")
            {
                let resolved = spike_profile::profile::resolve_ruleset_local_path(
                    &profile_root,
                    Some(&logical),
                    &reference,
                );
                queue.push_back(resolved);
            }
            if section == "module"
                && let Some((name, value)) = line.split_once('=')
            {
                let name = trim_space(name);
                let Some(value) = spike_profile::profile::split_rule_csv(value)
                    .ok()
                    .and_then(|fields| {
                        fields
                            .first()
                            .map(|v| spike_profile::profile::unquote_token(v))
                    })
                    .filter(|value| !value.is_empty())
                else {
                    continue;
                };
                if !is_remote(&value) {
                    let local = local_path(&value, &profile_root, &profile_root);
                    let found = local.is_file()
                        && canonical(&local).is_ok_and(|path| path.starts_with(&profile_root));
                    queue.push_back(local);
                    if found {
                        continue;
                    }
                }
                if !name.is_empty()
                    && name
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
                {
                    queue.push_back(
                        paths
                            .state_root
                            .join("modules")
                            .join(format!("{name}.sgmodule")),
                    );
                }
            }
        }
    }
    manifest.sort_unstable();
    Ok(Fingerprint {
        digest: sha256(manifest.into_iter().collect::<String>().as_bytes())?,
        has_external_sources,
    })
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
