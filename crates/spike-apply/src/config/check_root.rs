//! Present a staged document to Core beside the profile it will replace.
//! Transaction files remain private and never become include targets.
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

use tempfile::NamedTempFile;

use crate::lease::read_regular;
use crate::operation::Paths;
use crate::snapshot::{CURRENT_MODULE, store_name, validate_pair};

pub(crate) const EFFECTIVE: &str = "profiles/.spike-effective";

pub(crate) fn profiles(paths: &Paths) -> io::Result<PathBuf> {
    let root = paths.etc.join("profiles");
    match fs::DirBuilder::new().mode(0o750).create(&root) {
        Ok(()) => (),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
        Err(error) => return Err(error),
    }
    if !fs::symlink_metadata(&root)?.is_dir() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(root)
}

pub(crate) struct Input {
    path: PathBuf,
    _files: Vec<NamedTempFile>,
}

impl Input {
    pub(crate) fn new(paths: &Paths, input: &Path) -> io::Result<Self> {
        let root = profiles(paths)?;
        let mut files = Vec::new();
        if input.parent() == Some(&root) {
            return Ok(Self {
                path: input.to_owned(),
                _files: files,
            });
        }
        let mut temporary = tempfile::Builder::new()
            .prefix(".spike-check-")
            .tempfile_in(&root)?;
        let module = input.with_file_name(CURRENT_MODULE);
        if matches!(
            input.file_name().and_then(|s| s.to_str()),
            Some("candidate.conf" | "core-candidate.conf")
        ) && let (version, Some(digest)) = validate_pair(input, &module)?
        {
            // The generated module is not live yet. Validate a private copy
            // without consuming a permanent store slot or replacing a live file.
            let mut staged = tempfile::Builder::new()
                .prefix(".spike-check-")
                .suffix(".sgmodule")
                .tempfile_in(&root)?;
            io::copy(&mut read_regular(&module)?, &mut staged)?;
            let name = staged.path().file_name().unwrap().to_str().unwrap();
            let generated = format!("{}/{digest}.sgmodule", store_name(version));
            let source = io::read_to_string(read_regular(input)?)?;
            temporary.write_all(source.replacen(&generated, name, 1).as_bytes())?;
            files.push(staged);
        } else {
            io::copy(&mut read_regular(input)?, &mut temporary)?;
        }
        let path = temporary.path().to_owned();
        files.push(temporary);
        Ok(Self {
            path,
            _files: files,
        })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}
