use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use crate::lease::read_regular;
use crate::operation::Paths;
use crate::proof::sha256;

pub(crate) const REQUIRED: [&str; 3] = [
    "active.uci",
    "active.fingerprint",
    "active.source.fingerprint",
];
pub(crate) const MODULE: &str = "active.client-policy.sgmodule";
pub(crate) const EFFECTIVE: &str = "active.effective.conf";

pub(crate) fn read(paths: &Paths, target: &Path) -> io::Result<()> {
    if !fs::symlink_metadata(target)?.is_dir() || fs::read_dir(target)?.next().is_some() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let staging = tempfile::tempdir_in(target)?;
    let archive = paths.state.join("active.snapshot");
    match read_regular(&archive) {
        Ok(file) => unpack(file, staging.path())?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            for name in REQUIRED.into_iter().chain([EFFECTIVE]) {
                match read_regular(&paths.state.join(name)) {
                    Ok(mut file) => copy_member(&mut file, &staging.path().join(name))?,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error),
                }
            }
        }
        Err(error) => return Err(error),
    }
    validate_pair_if_present(staging.path())?;
    for entry in fs::read_dir(staging.path())? {
        let entry = entry?;
        fs::rename(entry.path(), target.join(entry.file_name()))?;
    }
    Ok(())
}

pub(crate) fn unpack(file: File, directory: &Path) -> io::Result<()> {
    // All members come from the same pinned file, even across a concurrent rename.
    let mut archive = tar::Archive::new(file);
    let mut seen = BTreeSet::new();
    for entry in archive.entries()? {
        let mut entry = entry?;
        let name = String::from_utf8(entry.path_bytes().into_owned())
            .map_err(|_| io::ErrorKind::InvalidData)?;
        if !allowed(&name) || !entry.header().entry_type().is_file() || !seen.insert(name.clone()) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        copy_member(&mut entry, &directory.join(name))?;
    }
    if !REQUIRED.iter().all(|name| seen.contains(*name)) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(())
}

fn allowed(name: &str) -> bool {
    REQUIRED.contains(&name)
        || matches!(
            name,
            EFFECTIVE
                | MODULE
                | "active.operation.json"
                | "active.subscription.json"
                | "active.subscription.previous.conf"
                | "active.subscription.etag"
                | "active.subscription.last_modified"
                | "active.subscription.upload"
                | "active.subscription.download"
                | "active.subscription.total"
                | "active.subscription.expire"
        )
}

fn copy_member(source: &mut impl io::Read, target: &Path) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(target)?;
    io::copy(source, &mut file)?;
    Ok(())
}

pub(crate) fn validate_pair_if_present(directory: &Path) -> io::Result<()> {
    let profile = directory.join(EFFECTIVE);
    match fs::symlink_metadata(&profile) {
        Ok(_) => validate_pair(&profile, &directory.join(MODULE)).map(|_| ()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

pub(crate) fn validate_pair(profile: &Path, module: &Path) -> io::Result<(u8, Option<String>)> {
    use std::io::Read;
    let mut raw = Vec::new();
    read_regular(profile)?.read_to_end(&mut raw)?;
    let contents = String::from_utf8_lossy(&raw);
    let attribute = |key: &str| {
        contents
            .split_terminator('\n')
            .filter_map(|line| line.strip_prefix(key))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let version = match attribute("# spike-client-policy-store-version: ").trim_end_matches('\n') {
        "" => 0,
        "1" => 1,
        _ => return Err(io::ErrorKind::InvalidData.into()),
    };
    let digest = attribute("# spike-client-policy-sha256: ");
    let digest = digest.trim_end_matches('\n');
    if digest.is_empty() && version == 0 {
        return Ok((0, None));
    }
    if !valid_digest(digest) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let store = format!("{}/", store_name(version));
    let include = format!("Spike-LAN-Client-Policies-{digest} = {store}{digest}.sgmodule");
    if contents
        .split_terminator('\n')
        .filter(|line| *line == include)
        .count()
        != 1
        || contents
            .split_terminator('\n')
            .filter(|line| line.contains(&store))
            .count()
            != 1
        || sha256(read_regular(module)?)? != digest
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok((version, Some(digest.into())))
}

pub(crate) fn store_name(version: u8) -> &'static str {
    if version == 0 {
        ".spike-client-policies"
    } else {
        ".spike-client-policies-v1"
    }
}

pub(crate) fn valid_digest(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
