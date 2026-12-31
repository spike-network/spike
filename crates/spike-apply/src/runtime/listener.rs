//! Bind diagnostics, reloads and release downloads to the running service.
use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

use crate::operation::{Paths, env_path};
use crate::{journal, lease, publication};

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Identity {
    pub(crate) generation: String,
    namespace: String,
    pub(crate) gateway: bool,
}

impl Identity {
    pub(crate) fn current() -> io::Result<Self> {
        let runtime = runtime_dir();
        let stopping = env_path("SPIKE_STOPPING_FILE", runtime.join("service-stopping"));
        if journal::exists(&stopping)? {
            return Err(io::ErrorKind::NotConnected.into());
        }
        let context = json_from(&mut lease::read_regular(
            &runtime.join("service-context.json"),
        )?)?;
        let mut file = lease::read_regular(&runtime.join("control.sock.client.json"))?;
        let metadata = file.metadata()?;
        // SAFETY: geteuid has no side effects or input preconditions.
        if metadata.uid() != unsafe { libc::geteuid() }
            || metadata.mode() & 0o7777 != 0o600
            || metadata.nlink() != 1
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let client = json_from(&mut file)?;
        let generation = context["generation"]
            .as_str()
            .ok_or(io::ErrorKind::InvalidData)?;
        let namespace = client["event_namespace"]
            .as_str()
            .ok_or(io::ErrorKind::InvalidData)?;
        if context["version"] != 1
            || !valid_generation(generation)
            || bit(&context["enabled"]).is_none()
            || bit(&context["gateway_enabled"]).is_none()
            || !matches!(context["capture"].as_str(), Some("none" | "tun" | "tproxy"))
            || !present_string(&context["gateway_interface"])
            || !present_string(&context["tun_name"])
            || client["format"] != "spike-local-control-client"
            || client["schema_version"] != 1
            || client["startup_generation"] != generation
            || client["socket"].as_str().map(Path::new)
                != Some(runtime.join("control.sock").as_path())
            || namespace.len() > 128
            || namespace.is_empty()
            || !namespace
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let gateway = bit(&context["enabled"]) == Some(true)
            && bit(&context["gateway_enabled"]) == Some(true)
            && context["capture"] != "none";
        Ok(Identity {
            generation: generation.into(),
            namespace: namespace.into(),
            gateway,
        })
    }

    pub(crate) fn gateway_ready(&self) -> io::Result<()> {
        let runtime = runtime_dir();
        let lock = runtime.join("service-context.lock");
        let guard = lease::read_regular(&lock)?;
        publication::wait_for_lock(&guard)?;
        let bound = guard.metadata()?;
        let named = lease::read_regular(&lock)?.metadata()?;
        if bound.dev() != named.dev() || bound.ino() != named.ino() || Self::current()? != *self {
            return Err(io::ErrorKind::NotConnected.into());
        }
        if self.gateway {
            let ready = env_path(
                "SPIKE_GATEWAY_GUARD_READY",
                "/run/spike/gateway-guard.ready",
            );
            let mut marker = String::new();
            lease::read_regular(&ready)?
                .take(512)
                .read_to_string(&mut marker)?;
            if marker.trim_end_matches('\n') != format!("{} {}", self.generation, self.namespace) {
                return Err(io::ErrorKind::NotConnected.into());
            }
        }
        Ok(())
    }

    pub(crate) fn bind_api(&self, command: &mut Command) {
        command
            .env("SPIKE_RUNTIME_DIR", runtime_dir())
            .env("SPIKE_RUNTIME_GENERATION", &self.generation)
            .env("SPIKE_RUNTIME_NAMESPACE", &self.namespace);
    }
}

pub(crate) fn owner(paths: &Paths) -> Option<(String, Identity)> {
    // A process name alone does not establish service ownership. Bind the
    // executable and command line to the private startup generation.
    let pids = publication::runtime_pids(paths).ok()?;
    let [pid] = pids.as_slice() else {
        return None;
    };
    let identity = Identity::current().ok()?;
    let process = paths.proc.join(pid);
    let exe = fs::metadata(process.join("exe")).ok()?;
    let binary = fs::metadata(&paths.binary).ok()?;
    if (exe.dev(), exe.ino()) != (binary.dev(), binary.ino()) {
        return None;
    }
    let cmdline = process_bytes(&process.join("cmdline")).ok()?;
    let args: Vec<&[u8]> = cmdline.split(|b| *b == 0).collect();
    let effective = paths.etc.join(crate::snapshot::CURRENT_EFFECTIVE);
    if !args.windows(3).any(|a| {
        a == [
            b"run".as_slice(),
            b"--file",
            effective.as_os_str().as_encoded_bytes(),
        ]
    }) || !args.windows(2).any(|a| {
        a == [
            b"--api-client-generation".as_slice(),
            identity.generation.as_bytes(),
        ]
    }) {
        return None;
    }
    Some((pid.to_owned(), identity))
}

pub(crate) fn process_bytes(path: &Path) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    lease::read_regular(path)?
        .take(65_537)
        .read_to_end(&mut bytes)?;
    if bytes.len() > 65_536 || (!bytes.is_empty() && bytes.last() != Some(&0)) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(bytes)
}

fn valid_generation(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn bit(value: &Value) -> Option<bool> {
    match (value.as_str(), value.as_u64()) {
        (Some("0"), _) | (_, Some(0)) => Some(false),
        (Some("1"), _) | (_, Some(1)) => Some(true),
        _ => None,
    }
}

fn present_string(value: &Value) -> bool {
    value.as_str().is_some_and(|value| !value.is_empty())
}

pub(crate) fn runtime_dir() -> PathBuf {
    env_path("SPIKE_RUNTIME", "/run/spike")
}

fn json_from(reader: &mut impl Read) -> io::Result<Value> {
    let mut bytes = Vec::new();
    reader.take(65_537).read_to_end(&mut bytes)?;
    if bytes.len() > 65_536 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(serde_json::from_slice(&bytes)?)
}
