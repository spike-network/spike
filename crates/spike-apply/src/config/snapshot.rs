use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use crate::digest::sha256;
use crate::lease::read_regular;
use crate::operation::Paths;

pub(crate) const REQUIRED: [&str; 3] = [
    "active.uci",
    "active.fingerprint",
    "active.source.fingerprint",
];
pub(crate) const MODULE: &str = "active.client-policy.sgmodule";
pub(crate) const EFFECTIVE: &str = "active.effective.conf";
pub(crate) const CURRENT_EFFECTIVE: &str = "profiles/.spike-effective";
/// Module the client policy publisher keeps current beside the snapshot.
pub(crate) const CURRENT_MODULE: &str = ".client-policy.current.sgmodule";

pub(crate) fn read(paths: &Paths, target: &Path) -> io::Result<()> {
    if !fs::symlink_metadata(target)?.is_dir() || fs::read_dir(target)?.next().is_some() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let staging = tempfile::tempdir_in(target)?;
    let archive = paths.state.join("active.snapshot");
    match read_regular(&archive) {
        Ok(file) => unpack(file, staging.path())?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            for name in REQUIRED.into_iter().chain([EFFECTIVE, MODULE]) {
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

pub(crate) fn load_baseline(paths: &Paths, target: &Path) -> io::Result<()> {
    use std::io::Read;
    crate::private_file::directory(target)?;
    read(paths, target)?;
    let effective = target.join(EFFECTIVE);
    if target.join(MODULE).exists() || !effective.is_file() {
        return Ok(());
    }
    let mut raw = Vec::new();
    read_regular(&effective)?.read_to_end(&mut raw)?;
    let text = String::from_utf8_lossy(&raw);
    if text.lines().any(|line| {
        line.split_once('=')
            .is_some_and(|(name, _)| name.trim() == "Spike-LAN-Client-Policies")
    }) {
        let old = paths
            .state_root
            .join("modules/Spike-LAN-Client-Policies.sgmodule");
        copy_member(&mut read_regular(&old)?, &target.join(MODULE))?;
    }
    Ok(())
}

pub(crate) fn publish(
    paths: &Paths,
    input: &Path,
    startup: &str,
    sources: &str,
    record: &crate::operation::Record,
    subscription: Option<&Path>,
) -> io::Result<()> {
    let stage = crate::journal::staging(&paths.state)?;
    let archive = stage.path().join("snapshot");
    let mut writer = tar::Builder::new(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&archive)?,
    );
    append(&mut writer, "active.uci", read_regular(input)?)?;
    for (name, value) in [
        ("active.fingerprint", startup),
        ("active.source.fingerprint", sources),
    ] {
        let bytes = format!("{value}\n");
        append_bytes(&mut writer, name, bytes.as_bytes())?;
    }
    for (name, source) in [(EFFECTIVE, CURRENT_EFFECTIVE), (MODULE, CURRENT_MODULE)] {
        match read_regular(&paths.etc.join(source)) {
            Ok(file) => append(&mut writer, name, file)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    append_bytes(
        &mut writer,
        "active.operation.json",
        &serde_json::to_vec(record)?,
    )?;
    if let Some(subscription) = subscription {
        append(
            &mut writer,
            "active.subscription.json",
            read_regular(&subscription.join("active.subscription.json"))?,
        )?;
        for entry in fs::read_dir(subscription)? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_str().ok_or(io::ErrorKind::InvalidData)?;
            if name != "active.subscription.json" {
                if !name.starts_with("active.subscription.") || !allowed(name) {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                append(&mut writer, name, read_regular(&entry.path())?)?;
            }
        }
    }
    writer.into_inner()?.sync_all()?;

    let verify = tempfile::tempdir_in(stage.path())?;
    unpack(read_regular(&archive)?, verify.path())?;
    validate_pair_if_present(verify.path())?;
    let target = paths.state.join("active.snapshot");
    match fs::symlink_metadata(&target) {
        Ok(meta) if !meta.is_file() => return Err(io::ErrorKind::InvalidData.into()),
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    fs::rename(&archive, target)?;
    ensure_durable(paths)
}

pub(crate) fn ensure_durable(paths: &Paths) -> io::Result<()> {
    read_regular(&paths.state.join("active.snapshot"))?.sync_all()?;
    File::open(&paths.state)?.sync_all()?;
    // Preserve the existing global flush after publishing a boot snapshot.
    if !std::process::Command::new("sync").status()?.success() {
        return Err(io::Error::other("active snapshot sync failed"));
    }
    Ok(())
}

fn append(writer: &mut tar::Builder<File>, name: &str, source: File) -> io::Result<()> {
    let size = source.metadata()?.len();
    writer.append_data(&mut header(size), name, source)
}

fn append_bytes(writer: &mut tar::Builder<File>, name: &str, bytes: &[u8]) -> io::Result<()> {
    writer.append_data(&mut header(bytes.len() as u64), name, bytes)
}

fn header(size: u64) -> tar::Header {
    let mut header = tar::Header::new_ustar();
    header.set_mode(0o600);
    header.set_size(size);
    header.set_cksum();
    header
}

#[cfg(test)]
mod tests {
    use super::*;

    fn archive(path: &Path, generation: &[u8]) -> tar::Builder<File> {
        let mut writer = tar::Builder::new(File::create(path).unwrap());
        for name in REQUIRED.into_iter().chain([EFFECTIVE]) {
            append_bytes(&mut writer, name, generation).unwrap();
        }
        writer
    }

    #[test]
    fn a_replaced_archive_does_not_mix_the_pinned_snapshot_generations() {
        let root = tempfile::tempdir().unwrap();
        let snapshot = root.path().join("active.snapshot");
        archive(&snapshot, b"mock-original").finish().unwrap();
        let pinned = read_regular(&snapshot).unwrap();

        let next = root.path().join("active.next");
        archive(&next, b"mock-replacement").finish().unwrap();
        fs::rename(next, &snapshot).unwrap();

        let target = tempfile::tempdir().unwrap();
        unpack(pinned, target.path()).unwrap();
        for name in REQUIRED.into_iter().chain([EFFECTIVE]) {
            assert_eq!(
                fs::read(target.path().join(name)).unwrap(),
                b"mock-original"
            );
        }
    }

    #[test]
    fn invalid_members_cannot_publish_a_partial_snapshot_or_fall_back_to_legacy_files() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        let paths = Paths {
            run: root.join("run"),
            state: root.join("state"),
            config: root.join("config"),
            etc: root.join("etc"),
            state_root: root.join("state-root"),
            binary: root.join("spike"),
            proc: root.join("proc"),
        };
        fs::create_dir(&paths.state).unwrap();
        fs::write(paths.state.join("active.uci"), b"mock-legacy").unwrap();
        let snapshot = paths.state.join("active.snapshot");
        let destination = tempfile::tempdir().unwrap();
        for (name, kind) in [
            ("active.uci", tar::EntryType::Regular),
            ("mock-unexpected", tar::EntryType::Regular),
            (MODULE, tar::EntryType::Symlink),
            (MODULE, tar::EntryType::Link),
        ] {
            let mut writer = archive(&snapshot, b"mock-current");
            let mut member = header(0);
            member.set_entry_type(kind);
            if !kind.is_file() {
                member.set_link_name("active.uci").unwrap();
            }
            writer.append_data(&mut member, name, io::empty()).unwrap();
            writer.finish().unwrap();

            let error = read(&paths, destination.path()).unwrap_err();
            assert_eq!(
                error.kind(),
                io::ErrorKind::InvalidData,
                "{name:?} {kind:?}"
            );
            assert!(fs::read_dir(destination.path()).unwrap().next().is_none());
        }
    }
}
