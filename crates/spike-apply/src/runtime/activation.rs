use std::fs;
use std::io;
use std::path::Path;

use serde_json::json;

use crate::lease::{Lease, read_regular};
use crate::operation::{Paths, Reply, epoch};

pub(crate) fn activate(paths: &Paths, destination: &Path) -> Reply {
    if !destination.is_absolute() || destination.file_name().is_none() {
        return Reply::error(2, "invalid coordinator destination");
    }
    if paths.prepare().is_err() {
        return Reply::error(
            1,
            "coordinator activation directories could not be prepared",
        );
    }
    let owner = format!("{}-{}", epoch(), std::process::id());
    let _lease = match Lease::acquire(&paths.run, &owner) {
        Ok(lease) => lease,
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
            return Reply::new(
                3,
                json!({"ok":false,"busy":true,"error":"another Spike transition is active"}),
            );
        }
        Err(_) => return Reply::error(1, "coordinator activation could not acquire the lease"),
    };
    let legacy = paths.state_root.join("control");
    for state in [&paths.state, &legacy] {
        for name in [
            "core/recovery",
            "configuration-recovery",
            "profile-recovery",
        ] {
            match crate::journal::exists(&state.join(name)) {
                Ok(false) => {}
                Ok(true) => {
                    return Reply::new(
                        4,
                        json!({
                            "ok":false,"recovery_required":true,
                            "error":"finish Spike recovery before activating a new coordinator",
                        }),
                    );
                }
                Err(_) => {
                    return Reply::error(
                        1,
                        "coordinator activation could not inspect recovery state",
                    );
                }
            }
        }
    }
    match replace_self(destination) {
        Ok(()) => Reply::new(0, json!({"ok":true})),
        Err(_) => Reply::error(1, "coordinator activation failed"),
    }
}

fn replace_self(destination: &Path) -> io::Result<()> {
    match fs::symlink_metadata(destination) {
        Ok(metadata) if !metadata.is_file() => return Err(io::ErrorKind::InvalidData.into()),
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    let executable = std::env::current_exe()?;
    crate::private_file::durable_copy(destination, read_regular(&executable)?, 0o755)
}
