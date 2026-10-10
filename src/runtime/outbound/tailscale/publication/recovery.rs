//! Restart inspection and explicit unpublished cleanup. Content matches never grant publication authority.

use super::{
    FileCheckpoint, MAX_JOURNAL_BYTES, PreparedRecord, PublishingRecord, RegistrationCheckpoint,
    RuntimeActivatedRecord, RuntimeActivationDecisionRecord, RuntimeCommitRecord, SaveOnlyRecord,
    SelectionExchangeRecord,
};
use crate::runtime::outbound::tailscale::registry::Anchor;
use anyhow::{Result, anyhow, ensure};
use cap_std::fs::{MetadataExt, OpenOptionsExt};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;
use tokio_util::sync::CancellationToken;

#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EditorTailscaleJournalState {
    InUse,
    InvalidJournal,
    IdentityChanged,
    OriginalSources,
    CandidateSourcesUnconfirmed,
    MixedSources,
    SourceChanged,
    RegistrationChanged,
    RegistrationUnconfirmed,
    RuntimeCommitUnconfirmed,
    SelectionExchangeUnconfirmed,
    SaveCommitUnconfirmed,
    RuntimeActivationUnconfirmed,
    RuntimeActivatedUnconfirmed,
}

#[doc(hidden)]
#[derive(Debug, serde::Serialize)]
pub struct EditorTailscaleJournalInspection {
    pub id: String,
    pub state: EditorTailscaleJournalState,
    pub can_discard_unpublished: bool,
}

struct Budget<'a> {
    remaining: u64,
    cancel: &'a CancellationToken,
}

impl Budget<'_> {
    fn consume(&mut self, bytes: u64) -> Result<()> {
        ensure!(
            !self.cancel.is_cancelled(),
            "Publication inspection cancelled"
        );
        let Some(remaining) = self.remaining.checked_sub(bytes) else {
            self.remaining = 0;
            return Err(anyhow!("Publication inspection exceeds the read limit"));
        };
        self.remaining = remaining;
        Ok(())
    }
}

#[derive(PartialEq, Eq)]
struct Observation {
    inode: [u64; 2],
    sha256: String,
}

fn hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub(super) fn validate(record: &PreparedRecord, id: &str) -> Result<()> {
    ensure!(
        ((record.version == 1
            && record.creations.is_empty()
            && record.absent_dependencies.is_empty()
            && record.copy_candidate_sha256.is_none())
            || (record.version == 2
                && record
                    .copy_candidate_sha256
                    .as_ref()
                    .is_some_and(|value| hex(value, 64))))
            && record.phase == "prepared"
            && record.id == id
            && hex(&record.preview, 32)
            && hex(&record.scope, 64)
            && hex(&record.plan_sha256, 64)
            && hex(&record.namespace_binding, 64)
            && hex(&record.generation_guard, 64)
            && hex(&record.publication_guard, 64)
            && hex(&record.staged.id, 32)
            && hex(&record.staged.sha256, 64)
            && record.staged.length > 0
            && record.staged.length <= 16 * 1024 * 1024
            && record.profile_path.is_absolute()
            && record.cache_dir.is_absolute()
            && record
                .installed_dir
                .as_ref()
                .is_none_or(|path| path.is_absolute())
            && !record.section.is_empty()
            && !record.section.contains(['\n', '\r', '\0'])
            && !record.sources.is_empty()
            && record.sources.len() <= 1024,
        "Invalid publication journal binding"
    );
    let mut paths = BTreeSet::new();
    let mut targets = BTreeMap::new();
    for source in &record.sources {
        ensure!(
            source.path.is_absolute()
                && source.target.is_absolute()
                && hex(&source.original_sha256, 64)
                && hex(&source.candidate_sha256, 64)
                && paths.insert(&source.path),
            "Invalid publication source binding"
        );
        let guard = (
            source.original_identity,
            &source.original_sha256,
            &source.candidate_sha256,
        );
        if let Some(previous) = targets.insert(&source.target, guard) {
            ensure!(previous == guard, "Conflicting publication source aliases");
        }
    }
    ensure!(
        record.sources.iter().any(
            |source| source.path == record.profile_path && source.target == record.profile_path
        ),
        "Publication root is missing"
    );
    ensure!(
        record.creations.len() <= 256 && record.absent_dependencies.len() <= 1024,
        "Copy journal exceeds the source limit"
    );
    let mut creation_paths = BTreeSet::new();
    let mut creation_inodes = BTreeSet::new();
    let original_inodes: BTreeSet<_> = record
        .sources
        .iter()
        .map(|source| source.original_identity)
        .collect();
    for creation in &record.creations {
        ensure!(
            creation.target.is_absolute()
                && creation.path.is_absolute()
                && creation.path.parent() == creation.target.parent()
                && creation.path != creation.target
                && !paths.contains(&creation.target)
                && !targets.contains_key(&creation.target)
                && !paths.contains(&creation.path)
                && !targets.contains_key(&creation.path)
                && creation_paths.insert(&creation.target)
                && creation_paths.insert(&creation.path)
                && !original_inodes.contains(&creation.inode)
                && creation_inodes.insert(creation.inode)
                && hex(&creation.sha256, 64)
                && creation.length <= 64 * 1024 * 1024
                && creation.mode & 0o170000 == 0o100000
                && creation.mode & 0o077 == 0
                && creation.directory_mode & 0o170000 == 0o040000
                && creation.directory_mode & 0o022 == 0,
            "Invalid creation checkpoint binding"
        );
    }
    let mut absent = BTreeSet::new();
    for path in &record.absent_dependencies {
        ensure!(
            path.is_absolute()
                && absent.insert(path)
                && !paths.contains(path)
                && !targets.contains_key(path)
                && !creation_paths.contains(path),
            "Invalid absent dependency binding"
        );
    }
    Ok(())
}

struct DecodedJournal {
    record: PreparedRecord,
    checkpoint: Option<FileCheckpoint>,
    registration: Option<RegistrationCheckpoint>,
    runtime_commit: Option<RuntimeCommitRecord>,
    selection_exchange: Option<SelectionExchangeRecord>,
    save_only: Option<SaveOnlyRecord>,
    runtime_activation: Option<RuntimeActivationDecisionRecord>,
    runtime_activated: Option<RuntimeActivatedRecord>,
    discarding: bool,
    publishing: bool,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct DiscardUnpublishedRecord {
    phase: String,
    id: String,
    prepared_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    checkpoint_sha256: Option<String>,
}

fn is_discard(bytes: &[u8]) -> Result<bool> {
    Ok(serde_json::Deserializer::from_slice(bytes)
        .into_iter::<serde_json::Value>()
        .next()
        .transpose()?
        .is_some_and(|value| {
            value.get("phase").and_then(serde_json::Value::as_str) == Some("discard_unpublished")
        }))
}

fn decode_discard(
    record: PreparedRecord,
    checkpoint: Option<FileCheckpoint>,
    bytes: &[u8],
) -> Result<DecodedJournal> {
    let discard: DiscardUnpublishedRecord = serde_json::from_slice(bytes)?;
    ensure!(
        discard.id == record.id
            && discard.prepared_sha256 == hex::encode(Sha256::digest(serde_json::to_vec(&record)?))
            && discard.checkpoint_sha256
                == checkpoint
                    .as_ref()
                    .map(|checkpoint| {
                        serde_json::to_vec(checkpoint)
                            .map(|bytes| hex::encode(Sha256::digest(bytes)))
                    })
                    .transpose()?,
        "Invalid unpublished discard decision"
    );
    Ok(DecodedJournal {
        record,
        checkpoint,
        registration: None,
        runtime_commit: None,
        selection_exchange: None,
        save_only: None,
        runtime_activation: None,
        runtime_activated: None,
        discarding: true,
        publishing: false,
    })
}

fn decode(bytes: &[u8], id: &str) -> Result<DecodedJournal> {
    let mut registration_checkpoint = None;
    let mut runtime_commit = None;
    let mut selection_exchange = None;
    let mut save_only = None;
    let mut runtime_activation = None;
    let mut runtime_activated = None;
    let mut publishing_started = false;
    let mut records = serde_json::Deserializer::from_slice(bytes).into_iter::<PreparedRecord>();
    let record = records
        .next()
        .ok_or_else(|| anyhow!("Empty publication journal"))??;
    validate(&record, id)?;
    let remaining = &bytes[records.byte_offset()..];
    if is_discard(remaining)? {
        return decode_discard(record, None, remaining);
    }
    let checkpoint = if remaining.iter().all(u8::is_ascii_whitespace) {
        None
    } else {
        let mut checkpoints =
            serde_json::Deserializer::from_slice(remaining).into_iter::<FileCheckpoint>();
        let checkpoint = checkpoints
            .next()
            .ok_or_else(|| anyhow!("Missing file checkpoint"))??;
        validate_checkpoint(&record, &checkpoint)?;
        let transition = &remaining[checkpoints.byte_offset()..];
        if is_discard(transition)? {
            return decode_discard(record, Some(checkpoint), transition);
        }
        if !transition.iter().all(u8::is_ascii_whitespace) {
            let mut transitions =
                serde_json::Deserializer::from_slice(transition).into_iter::<PublishingRecord>();
            let publishing = transitions
                .next()
                .ok_or_else(|| anyhow!("Publication transition missing"))??;
            ensure!(
                publishing.phase == "publishing"
                    && publishing.id == record.id
                    && publishing.preview == record.preview
                    && publishing.plan_sha256 == record.plan_sha256
                    && hex(&publishing.token, 32),
                "Invalid publication transition"
            );
            publishing_started = true;
            let remaining = &transition[transitions.byte_offset()..];
            if !remaining.iter().all(u8::is_ascii_whitespace) {
                let mut registrations = serde_json::Deserializer::from_slice(remaining)
                    .into_iter::<RegistrationCheckpoint>();
                let registration = registrations
                    .next()
                    .ok_or_else(|| anyhow!("Registration checkpoint missing"))??;
                ensure!(
                    registration.id == record.id
                        && registration.preview == record.preview
                        && registration.token == publishing.token,
                    "Invalid registration checkpoint binding"
                );
                validate_registration(&record.scope, &registration)?;
                ensure!(
                    registration.registration.state.length == record.staged.length
                        && registration.registration.state.sha256 == record.staged.sha256,
                    "Registration state does not match authorized identity"
                );
                let remaining = &remaining[registrations.byte_offset()..];
                if !remaining.iter().all(u8::is_ascii_whitespace) {
                    let mut commits = serde_json::Deserializer::from_slice(remaining)
                        .into_iter::<RuntimeCommitRecord>();
                    let commit = commits
                        .next()
                        .ok_or_else(|| anyhow!("Runtime commit missing"))??;
                    validate_runtime_commit(&record, &registration, &commit)?;
                    let remaining = &remaining[commits.byte_offset()..];
                    if !remaining.iter().all(u8::is_ascii_whitespace) {
                        let mut exchanges = serde_json::Deserializer::from_slice(remaining)
                            .into_iter::<SelectionExchangeRecord>();
                        let exchange = exchanges
                            .next()
                            .ok_or_else(|| anyhow!("Selection exchange missing"))??;
                        validate_selection_exchange(&commit, &exchange)?;
                        let remaining = &remaining[exchanges.byte_offset()..];
                        if !remaining.iter().all(u8::is_ascii_whitespace) {
                            let mut decisions = serde_json::Deserializer::from_slice(remaining)
                                .into_iter::<serde_json::Value>();
                            let decision = decisions
                                .next()
                                .ok_or_else(|| anyhow!("Activation decision missing"))??;
                            if decision.get("phase").and_then(serde_json::Value::as_str)
                                == Some("runtime_activation_decided")
                            {
                                let activation =
                                    serde_json::from_slice(&remaining[..decisions.byte_offset()])?;
                                validate_runtime_activation_decision(
                                    &record,
                                    &commit,
                                    &exchange,
                                    &activation,
                                )?;
                                let completed = &remaining[decisions.byte_offset()..];
                                if !completed.iter().all(u8::is_ascii_whitespace) {
                                    let activated = serde_json::from_slice(completed)?;
                                    validate_runtime_activated(&activation, &activated)?;
                                    runtime_activated = Some(activated);
                                }
                                runtime_activation = Some(activation);
                            } else {
                                let saved = serde_json::from_slice(remaining)?;
                                validate_save_only(&record, &commit, &exchange, &saved)?;
                                save_only = Some(saved);
                            }
                        }
                        selection_exchange = Some(exchange);
                    }
                    runtime_commit = Some(commit);
                }
                registration_checkpoint = Some(registration);
            }
        }
        Some(checkpoint)
    };
    Ok(DecodedJournal {
        record,
        checkpoint,
        registration: registration_checkpoint,
        runtime_commit,
        selection_exchange,
        save_only,
        runtime_activation,
        runtime_activated,
        discarding: false,
        publishing: publishing_started,
    })
}

#[cfg(test)]
pub(crate) fn validate_activated_journal_for_test(bytes: &[u8], id: &str) -> Result<()> {
    ensure!(
        decode(bytes, id)?.runtime_activated.is_some(),
        "Activation receipt missing"
    );
    Ok(())
}

pub(super) fn validate_runtime_activated(
    decision: &RuntimeActivationDecisionRecord,
    activated: &RuntimeActivatedRecord,
) -> Result<()> {
    ensure!(
        activated.phase == "runtime_activated"
            && activated.id == decision.id
            && activated.preview == decision.preview
            && activated.intent == decision.intent
            && activated.decision_sha256
                == hex::encode(Sha256::digest(serde_json::to_vec(decision)?))
            && activated.active_profile == decision.active_profile
            && activated.active_revision == decision.target_revision
            && activated.candidate_profile_sha256 == decision.candidate_profile_sha256,
        "Invalid activated runtime receipt"
    );
    Ok(())
}

pub(super) fn validate_runtime_activation_decision(
    prepared: &PreparedRecord,
    commit: &RuntimeCommitRecord,
    exchange: &SelectionExchangeRecord,
    activation: &RuntimeActivationDecisionRecord,
) -> Result<()> {
    ensure!(
        activation.phase == "runtime_activation_decided"
            && activation.id == prepared.id
            && activation.preview == exchange.preview
            && activation.intent == exchange.intent
            && activation.selection_exchange_sha256
                == hex::encode(Sha256::digest(serde_json::to_vec(exchange)?))
            && activation.runtime_commit_sha256
                == hex::encode(Sha256::digest(serde_json::to_vec(commit)?))
            && activation.active_profile == prepared.profile_path
            && activation.active_revision == commit.runtime_revision
            && activation.target_revision == commit.target_revision
            && activation.candidate_profile_sha256 == commit.candidate_profile_sha256,
        "Invalid current-profile activation decision"
    );
    Ok(())
}

pub(super) fn validate_save_only(
    prepared: &PreparedRecord,
    commit: &RuntimeCommitRecord,
    exchange: &SelectionExchangeRecord,
    saved: &SaveOnlyRecord,
) -> Result<()> {
    ensure!(
        saved.phase == "save_only_committed"
            && saved.id == prepared.id
            && saved.preview == exchange.preview
            && saved.intent == exchange.intent
            && saved.selection_exchange_sha256
                == hex::encode(Sha256::digest(serde_json::to_vec(exchange)?))
            && saved.active_profile.is_absolute()
            && saved.active_profile != prepared.profile_path
            && saved.active_revision == commit.runtime_revision,
        "Invalid inactive save decision"
    );
    Ok(())
}

pub(super) fn validate_selection_exchange(
    commit: &RuntimeCommitRecord,
    exchange: &SelectionExchangeRecord,
) -> Result<()> {
    ensure!(
        exchange.phase == "selection_exchange_prepared"
            && exchange.id == commit.id
            && exchange.preview == commit.preview
            && exchange.intent == commit.intent
            && exchange.runtime_commit_sha256
                == hex::encode(Sha256::digest(serde_json::to_vec(commit)?)),
        "Invalid selection exchange binding"
    );
    Ok(())
}

pub(super) fn validate_runtime_commit(
    prepared: &PreparedRecord,
    registration: &RegistrationCheckpoint,
    commit: &RuntimeCommitRecord,
) -> Result<()> {
    ensure!(
        commit.phase == "runtime_commit_prepared"
            && commit.id == prepared.id
            && commit.preview == prepared.preview
            && commit.token == registration.token
            && hex(&commit.intent, 32)
            && commit.registration_sha256
                == hex::encode(Sha256::digest(serde_json::to_vec(registration)?))
            && commit.namespace_binding == prepared.namespace_binding
            && hex(&commit.candidate_profile_sha256, 64)
            && commit.runtime_revision > 0
            && commit.runtime_revision.checked_add(1) == Some(commit.target_revision),
        "Invalid runtime commit preparation"
    );
    Ok(())
}

pub(super) fn validate_registration(
    scope: &str,
    checkpoint: &RegistrationCheckpoint,
) -> Result<()> {
    let registration = &checkpoint.registration;
    ensure!(
        checkpoint.phase == "identity_prepared"
            && registration.transaction == checkpoint.id
            && registration.scope == scope
            && hex(&registration.identity, 32)
            && hex(&checkpoint.id, 32)
            && hex(&checkpoint.preview, 32)
            && hex(&checkpoint.token, 32),
        "Invalid registration checkpoint"
    );
    ensure!(
        registration.directory_mode & 0o170000 == 0o040000
            && registration.directory_mode & 0o077 == 0,
        "Invalid registered identity directory"
    );
    for (file, limit) in [
        (&registration.state, 16 * 1024 * 1024),
        (&registration.candidate, 1024),
        (&registration.marker, 1024),
    ] {
        ensure!(
            file.length > 0 && file.length <= limit && hex(&file.sha256, 64),
            "Invalid registration artifact guard"
        );
    }
    if let Some(previous) = &registration.previous {
        ensure!(
            previous.length > 0
                && previous.length <= 1024
                && hex(&previous.sha256, 64)
                && previous.inode != registration.candidate.inode,
            "Invalid previous registration guard"
        );
    }
    Ok(())
}

pub(super) fn validate_checkpoint(
    record: &PreparedRecord,
    checkpoint: &FileCheckpoint,
) -> Result<()> {
    ensure!(
        checkpoint.phase == "files_sealed"
            && checkpoint.id == record.id
            && checkpoint.preview == record.preview
            && checkpoint.plan_sha256 == record.plan_sha256,
        "Invalid file checkpoint binding"
    );
    let changed: BTreeMap<_, _> = record
        .sources
        .iter()
        .filter(|source| source.original_sha256 != source.candidate_sha256)
        .map(|source| (&source.target, source))
        .collect();
    ensure!(
        changed.len() <= 256,
        "File checkpoint exceeds the target limit"
    );
    let original_paths: BTreeSet<_> = record
        .sources
        .iter()
        .flat_map(|source| [&source.path, &source.target])
        .collect();
    let original_inodes: BTreeSet<_> = record
        .sources
        .iter()
        .map(|source| source.original_identity)
        .collect();
    let mut paths: BTreeSet<_> = record
        .creations
        .iter()
        .flat_map(|file| [&file.path, &file.target])
        .chain(record.absent_dependencies.iter())
        .collect();
    let mut inodes: BTreeSet<_> = record.creations.iter().map(|file| file.inode).collect();
    for (files, restore) in [
        (&checkpoint.candidates, false),
        (&checkpoint.restores, true),
    ] {
        let mapping: BTreeMap<_, _> = files.iter().map(|file| (&file.target, file)).collect();
        ensure!(
            files.len() == changed.len()
                && mapping.len() == files.len()
                && mapping.keys().eq(changed.keys()),
            "Invalid checkpoint target set"
        );
        for file in files {
            let source = changed[&file.target];
            ensure!(
                file.path.is_absolute()
                    && file.path.parent() == file.target.parent()
                    && file.path.as_os_str().as_encoded_bytes().len() <= 4096
                    && file.target.as_os_str().as_encoded_bytes().len() <= 4096
                    && !original_paths.contains(&file.path)
                    && paths.insert(&file.path)
                    && !original_inodes.contains(&file.inode)
                    && inodes.insert(file.inode)
                    && file.length <= 64 * 1024 * 1024
                    && file.mode & 0o170000 == 0o100000
                    && file.mode & 0o077 == 0
                    && file.original_mode & 0o170000 == 0o100000
                    && file.directory_mode & 0o170000 == 0o040000
                    && file.directory_mode & 0o022 == 0
                    && file.sha256.as_str()
                        == if restore {
                            source.original_sha256.as_str()
                        } else {
                            source.candidate_sha256.as_str()
                        },
                "Invalid checkpoint file guard"
            );
        }
    }
    let candidates: BTreeMap<_, _> = checkpoint
        .candidates
        .iter()
        .map(|file| (&file.target, file))
        .collect();
    for restore in &checkpoint.restores {
        let candidate = candidates[&restore.target];
        ensure!(
            candidate.directory_inode == restore.directory_inode
                && candidate.directory_mode == restore.directory_mode
                && candidate.original_mode == restore.original_mode,
            "Conflicting checkpoint directory or source guards"
        );
    }
    Ok(())
}

fn read(
    file: &mut cap_std::fs::File,
    limit: u64,
    budget: &mut Budget<'_>,
    collect: bool,
) -> Result<(Observation, Vec<u8>)> {
    let before = file.metadata()?;
    ensure!(
        before.is_file() && before.len() <= limit,
        "Publication file is invalid or oversized"
    );
    budget.consume(before.len())?;
    let mut bytes = Vec::new();
    let mut digest = Sha256::new();
    let mut buffer = [0u8; 8192];
    let mut length = 0u64;
    loop {
        ensure!(
            !budget.cancel.is_cancelled(),
            "Publication inspection cancelled"
        );
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        length += count as u64;
        ensure!(
            length <= before.len(),
            "Publication file changed during inspection"
        );
        digest.update(&buffer[..count]);
        if collect {
            bytes.extend_from_slice(&buffer[..count]);
        }
    }
    let after = file.metadata()?;
    ensure!(
        length == before.len()
            && before.len() == after.len()
            && before.dev() == after.dev()
            && before.ino() == after.ino()
            && before.modified()? == after.modified()?
            && before.mode() == after.mode()
            && before.uid() == after.uid()
            && before.nlink() == after.nlink(),
        "Publication file changed during inspection"
    );
    Ok((
        Observation {
            inode: [after.dev(), after.ino()],
            sha256: hex::encode(digest.finalize()),
        },
        bytes,
    ))
}

fn private_file(anchor: &Anchor, name: &str, limit: u64) -> Result<cap_std::fs::File> {
    anchor.verify()?;
    let mut options = cap_std::fs::OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    let file = anchor.dir.open_with(name, &options)?;
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file()
            && metadata.uid() == unsafe { libc::geteuid() }
            && metadata.mode() & 0o077 == 0
            && metadata.nlink() == 1
            && metadata.len() <= limit,
        "Publication artifact is unsafe"
    );
    let named = anchor.dir.symlink_metadata(name)?;
    ensure!(
        named.is_file() && named.dev() == metadata.dev() && named.ino() == metadata.ino(),
        "Publication artifact changed"
    );
    Ok(file)
}

fn registration_artifacts(
    anchors: &[Anchor],
    checkpoint: &RegistrationCheckpoint,
    budget: &mut Budget<'_>,
    allow_exchange: bool,
    allow_saved: bool,
) -> Result<()> {
    let guard = &checkpoint.registration;
    let root = anchors[0].dir.dir_metadata()?;
    ensure!(
        [root.dev(), root.ino()] == guard.storage_inode,
        "Registration storage changed"
    );
    let registry = anchors[1]
        .child("registry-v1")?
        .ok_or_else(|| anyhow!("Registration registry missing"))?;
    let identities = anchors[1]
        .child("registered-v1")?
        .ok_or_else(|| anyhow!("Registered identities missing"))?;
    let identity = identities
        .child(&guard.identity)?
        .ok_or_else(|| anyhow!("Registered identity missing"))?;
    let verify_directory = || -> Result<()> {
        let metadata = identity.dir.dir_metadata()?;
        ensure!(
            [metadata.dev(), metadata.ino()] == guard.directory_inode
                && metadata.mode() == guard.directory_mode,
            "Registered identity directory changed"
        );
        let mut count = 0;
        for entry in identity.dir.entries()? {
            count += 1;
            ensure!(
                count <= if allow_saved { 3 } else { 2 },
                "Unexpected registered identity entry"
            );
            let name = entry?.file_name();
            ensure!(
                name == "tailscaled.state"
                    || name == "spike-pending-publication"
                    || (allow_saved && name == "spike-writer.lock"),
                "Unexpected registered identity entry"
            );
        }
        Ok(())
    };
    verify_directory()?;
    let mut verify_file = |anchor: &Anchor,
                           name: &str,
                           expected: &super::registration::FileGuard,
                           limit: u64|
     -> Result<()> {
        let mut file = private_file(anchor, name, limit)?;
        ensure!(
            file.metadata()?.len() == expected.length,
            "Registration artifact length changed"
        );
        let (observed, _) = read(&mut file, limit, budget, false)?;
        let held = file.metadata()?;
        let named = anchor.dir.symlink_metadata(name)?;
        ensure!(
            observed.inode == expected.inode
                && observed.sha256 == expected.sha256
                && named.is_file()
                && [named.dev(), named.ino()] == observed.inode
                && named.len() == expected.length
                && named.uid() == held.uid()
                && named.mode() == held.mode()
                && named.nlink() == held.nlink(),
            "Registration artifact changed"
        );
        anchor.verify()
    };
    let admitted = allow_saved
        && identity
            .dir
            .symlink_metadata("spike-pending-publication")
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound);
    if admitted {
        // Committed official state is mutable; a changed content hash is not
        // permission to discard a live identity or undo the save decision.
        private_file(&identity, "tailscaled.state", 16 * 1024 * 1024)?;
    } else {
        verify_file(
            &identity,
            "tailscaled.state",
            &guard.state,
            16 * 1024 * 1024,
        )?;
        verify_file(&identity, "spike-pending-publication", &guard.marker, 1024)?;
    }
    let pending = format!(".{}.pending", guard.scope);
    let public = format!("{}.json", guard.scope);
    let exchanged = allow_exchange
        && registry
            .dir
            .symlink_metadata(&public)
            .is_ok_and(|metadata| [metadata.dev(), metadata.ino()] == guard.candidate.inode);
    ensure!(!allow_saved || exchanged, "Saved public selection changed");
    // Version-1 journals also exist from the earlier public-record preparation.
    // Recognize that layout only through exact sealed artifact fingerprints.
    let private = match registry.dir.symlink_metadata(&pending) {
        Ok(_) => true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => return Err(error.into()),
    };
    verify_file(
        &registry,
        if private && !exchanged {
            &pending
        } else {
            &public
        },
        &guard.candidate,
        1024,
    )?;
    if let Some(previous) = &guard.previous {
        let displaced = format!(".{}.new", guard.identity);
        let retired = format!(".{}.{}.retired", guard.scope, guard.transaction);
        verify_file(
            &registry,
            if allow_saved && !private {
                &retired
            } else if exchanged {
                &pending
            } else if private {
                &public
            } else {
                &displaced
            },
            previous,
            1024,
        )?;
        ensure!(
            !admitted || !private,
            "Admitted identity retains a pending selection"
        );
    } else if private && !exchanged {
        ensure!(
            registry
                .dir
                .symlink_metadata(&public)
                .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound),
            "Public registration appeared"
        );
    } else if exchanged {
        ensure!(
            registry
                .dir
                .symlink_metadata(&pending)
                .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound),
            "Unexpected pending registration after exchange"
        );
    }
    verify_directory()?;
    for anchor in anchors.iter().chain([&registry, &identities, &identity]) {
        anchor.verify()?;
    }
    Ok(())
}

fn sources(record: &PreparedRecord, budget: &mut Budget<'_>) -> Result<Vec<Observation>> {
    record
        .sources
        .iter()
        .map(|source| {
            ensure!(
                source.path.canonicalize().ok().as_ref() == Some(&source.target),
                "Publication source target changed"
            );
            let file = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
                .open(&source.target)?;
            let mut file = cap_std::fs::File::from_std(file);
            let (observed, _) = read(&mut file, 64 * 1024 * 1024, budget, false)?;
            use std::os::unix::fs::MetadataExt as _;
            let named = std::fs::symlink_metadata(&source.target)?;
            ensure!(
                named.is_file()
                    && observed.inode == [named.dev(), named.ino()]
                    && source.path.canonicalize().ok().as_ref() == Some(&source.target),
                "Publication source changed"
            );
            Ok(observed)
        })
        .collect()
}

fn creation_sources(
    record: &PreparedRecord,
    budget: &mut Budget<'_>,
    discarding: bool,
    remove: bool,
) -> Result<Vec<Option<Observation>>> {
    for path in &record.absent_dependencies {
        ensure!(
            std::fs::symlink_metadata(path)
                .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound),
            "Absent copy dependency appeared"
        );
    }
    record
        .creations
        .iter()
        .map(|guard| guarded_artifact(guard, budget, discarding, remove, false))
        .collect()
}

fn guarded_artifact(
    guard: &super::SealedCreationGuard,
    budget: &mut Budget<'_>,
    discarding: bool,
    remove: bool,
    staging_only: bool,
) -> Result<Option<Observation>> {
    let parent = guard
        .target
        .parent()
        .ok_or_else(|| anyhow!("Creation directory missing"))?;
    ensure!(
        parent.canonicalize()? == parent,
        "Creation directory is not physical"
    );
    let directory = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(parent)?;
    let directory = cap_std::fs::Dir::from_std_file(directory);
    let verify_directory = || -> Result<()> {
        let observed = directory.dir_metadata()?;
        let reopened = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(parent)?;
        let reopened = cap_std::fs::Dir::from_std_file(reopened).dir_metadata()?;
        ensure!(
            [observed.dev(), observed.ino()] == guard.directory_inode
                && [reopened.dev(), reopened.ino()] == guard.directory_inode
                && observed.mode() == guard.directory_mode
                && reopened.mode() == guard.directory_mode
                && observed.uid() == unsafe { libc::geteuid() }
                && reopened.uid() == observed.uid(),
            "Creation directory changed"
        );
        Ok(())
    };
    verify_directory()?;
    let target = guard
        .target
        .file_name()
        .ok_or_else(|| anyhow!("Creation target missing"))?;
    let published = !staging_only
        && match directory.symlink_metadata(target) {
            Ok(_) => true,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(error) => return Err(error.into()),
        };
    ensure!(!remove || !published, "Copy creation has been published");
    let name = if published {
        target
    } else {
        guard
            .path
            .file_name()
            .ok_or_else(|| anyhow!("Creation candidate missing"))?
    };
    let mut options = cap_std::fs::OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    let mut file = match directory.open_with(name, &options) {
        Ok(file) => file,
        Err(error) if discarding && !published && error.kind() == std::io::ErrorKind::NotFound => {
            if !staging_only {
                ensure!(
                    directory
                        .symlink_metadata(target)
                        .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound),
                    "Creation target appeared during inspection"
                );
            }
            verify_directory()?;
            if remove {
                directory.try_clone()?.into_std_file().sync_all()?;
            }
            return Ok(None);
        }
        Err(error) => return Err(error.into()),
    };
    let verify_file = |metadata: cap_std::fs::Metadata| -> Result<()> {
        ensure!(
            metadata.is_file()
                && [metadata.dev(), metadata.ino()] == guard.inode
                && metadata.mode() == guard.mode
                && metadata.uid() == unsafe { libc::geteuid() }
                && metadata.nlink() == 1
                && metadata.len() == guard.length
                && metadata.modified()?.into_std() == guard.modified,
            "Creation candidate changed"
        );
        Ok(())
    };
    verify_file(file.metadata()?)?;
    let observed = read(&mut file, 64 * 1024 * 1024, budget, false)?.0;
    ensure!(
        observed.inode == guard.inode && observed.sha256 == guard.sha256,
        "Creation contents changed"
    );
    verify_file(file.metadata()?)?;
    verify_file(directory.symlink_metadata(name)?)?;
    if !published && !staging_only {
        ensure!(
            directory
                .symlink_metadata(target)
                .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound),
            "Creation target appeared during inspection"
        );
    }
    verify_directory()?;
    if remove {
        budget.consume(0)?;
        directory.remove_file(name)?;
        directory.try_clone()?.into_std_file().sync_all()?;
        verify_directory()?;
    }
    Ok((published || staging_only).then_some(observed))
}

fn checkpoint_artifacts(
    checkpoint: &FileCheckpoint,
    budget: &mut Budget<'_>,
    discarding: bool,
    remove: bool,
) -> Result<()> {
    for file in checkpoint.candidates.iter().chain(&checkpoint.restores) {
        let guard = super::SealedCreationGuard {
            target: file.target.clone(),
            path: file.path.clone(),
            directory_inode: file.directory_inode,
            directory_mode: file.directory_mode,
            inode: file.inode,
            length: file.length,
            modified: file.modified,
            mode: file.mode,
            sha256: file.sha256.clone(),
        };
        guarded_artifact(&guard, budget, discarding, remove, true)?;
    }
    Ok(())
}

fn inspect(
    anchors: &[Anchor],
    id: &str,
    budget: &mut Budget<'_>,
) -> Result<EditorTailscaleJournalState> {
    use EditorTailscaleJournalState::*;
    let journal = &anchors[2];
    let name = format!("{id}.json");
    let Ok(mut file) = private_file(journal, &name, MAX_JOURNAL_BYTES as u64) else {
        return Ok(InvalidJournal);
    };
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let error = std::io::Error::last_os_error();
        return Ok(if error.kind() == std::io::ErrorKind::WouldBlock {
            InUse
        } else {
            InvalidJournal
        });
    }
    // The creator populates its journal under this lock, so an empty one it no
    // longer holds was abandoned before recording any preparation.
    if file.metadata().is_ok_and(|metadata| metadata.len() == 0) {
        return Ok(OriginalSources);
    }
    let (fingerprint, bytes) = match read(&mut file, MAX_JOURNAL_BYTES as u64, budget, true) {
        Ok(value) => value,
        Err(error) if budget.cancel.is_cancelled() || budget.remaining == 0 => return Err(error),
        Err(_) => return Ok(InvalidJournal),
    };
    let DecodedJournal {
        record,
        checkpoint,
        registration,
        runtime_commit,
        selection_exchange,
        save_only,
        runtime_activation,
        runtime_activated,
        discarding,
        publishing: _,
    } = match decode(&bytes, id) {
        Ok(record) => record,
        Err(_) => return Ok(InvalidJournal),
    };
    let verify_identity = |budget: &mut Budget<'_>| -> Result<()> {
        let pending = anchors[1]
            .child("pending-v1")?
            .ok_or_else(|| anyhow!("Pending identities missing"))?;
        if discarding
            && pending
                .dir
                .symlink_metadata(format!("{}.state", record.staged.id))
                .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        {
            pending.verify()?;
            return Ok(());
        }
        let mut state = private_file(
            &pending,
            &format!("{}.state", record.staged.id),
            16 * 1024 * 1024,
        )?;
        ensure!(
            state.metadata()?.len() == record.staged.length,
            "Pending identity changed"
        );
        let (observed, _) = read(&mut state, 16 * 1024 * 1024, budget, false)?;
        ensure!(
            observed.inode == record.staged.inode && observed.sha256 == record.staged.sha256,
            "Pending identity changed"
        );
        let named = pending
            .dir
            .symlink_metadata(format!("{}.state", record.staged.id))?;
        ensure!(
            named.is_file() && [named.dev(), named.ino()] == observed.inode,
            "Pending identity name changed"
        );
        pending.verify()?;
        Ok(())
    };
    if let Err(error) = verify_identity(budget) {
        if budget.cancel.is_cancelled() || budget.remaining == 0 {
            return Err(error);
        }
        return Ok(IdentityChanged);
    }
    if let Some(checkpoint) = &registration
        && let Err(error) = registration_artifacts(
            anchors,
            checkpoint,
            budget,
            selection_exchange.is_some(),
            save_only.is_some() || runtime_activation.is_some(),
        )
    {
        if budget.cancel.is_cancelled() || budget.remaining == 0 {
            return Err(error);
        }
        return Ok(RegistrationChanged);
    }
    let observed = match sources(&record, budget) {
        Ok(value) => value,
        Err(error) if budget.cancel.is_cancelled() || budget.remaining == 0 => return Err(error),
        Err(_) => return Ok(SourceChanged),
    };
    let mut original = false;
    let mut candidate = false;
    let creations = match creation_sources(&record, budget, discarding, false) {
        Ok(value) => value,
        Err(error) if budget.cancel.is_cancelled() || budget.remaining == 0 => return Err(error),
        Err(_) => return Ok(SourceChanged),
    };
    for creation in &creations {
        if creation.is_some() {
            candidate = true;
        } else {
            original = true;
        }
    }
    for (source, observed) in record.sources.iter().zip(&observed) {
        let restored = checkpoint.as_ref().is_some_and(|checkpoint| {
            checkpoint.restores.iter().any(|restore| {
                restore.target == source.target
                    && restore.inode == observed.inode
                    && restore.sha256 == observed.sha256
            })
        });
        if observed.sha256 == source.original_sha256
            && (observed.inode == source.original_identity || restored)
        {
            original |= source.original_sha256 != source.candidate_sha256;
        } else if source.original_sha256 != source.candidate_sha256
            && observed.sha256 == source.candidate_sha256
            && checkpoint.as_ref().is_none_or(|checkpoint| {
                checkpoint.candidates.iter().any(|candidate| {
                    candidate.target == source.target
                        && candidate.inode == observed.inode
                        && candidate.sha256 == observed.sha256
                })
            })
        {
            candidate = true;
        } else {
            return Ok(SourceChanged);
        }
    }
    if sources(&record, budget)? != observed {
        return Ok(SourceChanged);
    }
    if creation_sources(&record, budget, discarding, false)? != creations {
        return Ok(SourceChanged);
    }
    if let Err(error) = verify_identity(budget) {
        if budget.cancel.is_cancelled() || budget.remaining == 0 {
            return Err(error);
        }
        return Ok(IdentityChanged);
    }
    if let Some(checkpoint) = &registration
        && let Err(error) = registration_artifacts(
            anchors,
            checkpoint,
            budget,
            selection_exchange.is_some(),
            save_only.is_some() || runtime_activation.is_some(),
        )
    {
        if budget.cancel.is_cancelled() || budget.remaining == 0 {
            return Err(error);
        }
        return Ok(RegistrationChanged);
    }
    let mut reopened = private_file(journal, &name, MAX_JOURNAL_BYTES as u64)?;
    if read(&mut reopened, MAX_JOURNAL_BYTES as u64, budget, false)?.0 != fingerprint {
        return Ok(InvalidJournal);
    }
    for anchor in anchors {
        anchor.verify()?;
    }
    Ok(match (original, candidate) {
        (_, true) if discarding => SourceChanged,
        (true, true) => MixedSources,
        (true, false) if save_only.is_some() || runtime_activation.is_some() => SourceChanged,
        _ if save_only.is_some() => SaveCommitUnconfirmed,
        _ if runtime_activated.is_some() => RuntimeActivatedUnconfirmed,
        _ if runtime_activation.is_some() => RuntimeActivationUnconfirmed,
        _ if selection_exchange.is_some() => SelectionExchangeUnconfirmed,
        _ if runtime_commit.is_some() => RuntimeCommitUnconfirmed,
        _ if registration.is_some() => RegistrationUnconfirmed,
        (_, false) => OriginalSources,
        (false, true) => CandidateSourcesUnconfirmed,
    })
}

fn open_anchors(state_root: &Path) -> Result<Option<Vec<Anchor>>> {
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(state_root)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(anyhow!("Publication storage unavailable")),
    };
    let root = Anchor::from_file(
        state_root.canonicalize()?,
        cap_std::fs::File::from_std(file),
    )?;
    root.verify()?;
    let Some(tail) = root.child("tailscale")? else {
        return Ok(None);
    };
    tail.verify()?;
    let Some(journal) = tail.child("transactions-v1")? else {
        return Ok(None);
    };
    journal.verify()?;
    Ok(Some(vec![root, tail, journal]))
}

pub(crate) fn discard_unpublished(
    state_root: &Path,
    id: &str,
    cancel: &CancellationToken,
) -> Result<bool> {
    ensure!(hex(id, 32), "Invalid publication journal ID");
    let Some(anchors) = open_anchors(state_root)? else {
        return Ok(false);
    };
    let mut budget = Budget {
        remaining: 256 * 1024 * 1024,
        cancel,
    };
    discard_unpublished_in(&anchors, id, &mut budget, true)
}

fn staging_references(decoded: &DecodedJournal) -> Vec<(&Path, [u64; 2])> {
    decoded
        .record
        .creations
        .iter()
        .map(|file| (file.path.as_path(), file.inode))
        .chain(decoded.checkpoint.iter().flat_map(|checkpoint| {
            checkpoint
                .candidates
                .iter()
                .chain(&checkpoint.restores)
                .map(|file| (file.path.as_path(), file.inode))
        }))
        .collect()
}

fn discard_unpublished_in(
    anchors: &[Anchor],
    id: &str,
    budget: &mut Budget<'_>,
    execute: bool,
) -> Result<bool> {
    let journal = &anchors[2];
    let name = format!("{id}.json");
    if journal
        .dir
        .symlink_metadata(&name)
        .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
    {
        return Ok(false);
    }
    let mut file = private_file(journal, &name, MAX_JOURNAL_BYTES as u64)?;
    ensure!(
        unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0,
        "Publication journal is in use"
    );
    let (observed, mut bytes) = read(&mut file, MAX_JOURNAL_BYTES as u64, budget, true)?;
    if bytes.is_empty() {
        // Abandoned before population: no source, staging file or identity
        // was ever bound to it.
        super::PreparedPublication::verify_snapshot(
            anchors,
            &name,
            (observed.inode[0], observed.inode[1]),
            &bytes,
            0,
        )?;
        if execute {
            journal.dir.remove_file(&name)?;
            journal.sync()?;
        }
        return Ok(true);
    }
    let decoded = decode(&bytes, id)?;
    ensure!(
        !decoded.publishing,
        "Publication has advanced beyond unpublished preparation"
    );
    let record = &decoded.record;
    let verify_original = |budget: &mut Budget<'_>| -> Result<()> {
        let observed = sources(record, budget)?;
        ensure!(
            record
                .sources
                .iter()
                .zip(observed)
                .all(
                    |(source, observed)| source.original_identity == observed.inode
                        && source.original_sha256 == observed.sha256
                ),
            "Unpublished configuration sources changed"
        );
        Ok(())
    };
    verify_original(budget)?;
    if let Some(checkpoint) = &decoded.checkpoint {
        checkpoint_artifacts(checkpoint, budget, decoded.discarding, false)?;
    }
    ensure!(
        creation_sources(record, budget, decoded.discarding, false)?
            .iter()
            .all(Option::is_none),
        "Copy creation has been published"
    );
    let references = staging_references(&decoded);
    // A retained preparation may be referenced by another attempt after restart.
    for (index, entry) in journal.dir.entries()?.enumerate() {
        ensure!(index < 32, "Publication journal count exceeds the limit");
        let other_name = entry?
            .file_name()
            .into_string()
            .map_err(|_| anyhow!("Unexpected publication journal entry"))?;
        if other_name == name {
            continue;
        }
        let other_id = other_name
            .strip_suffix(".json")
            .filter(|id| hex(id, 32))
            .ok_or_else(|| anyhow!("Unexpected publication journal entry"))?;
        let mut other = private_file(journal, &other_name, MAX_JOURNAL_BYTES as u64)?;
        let (_, other_bytes) = read(&mut other, MAX_JOURNAL_BYTES as u64, budget, true)?;
        if other_bytes.is_empty() {
            continue;
        }
        let other = decode(&other_bytes, other_id)?;
        let other_references = staging_references(&other);
        ensure!(
            other.record.staged.id != record.staged.id,
            "Pending identity is referenced by another publication"
        );
        ensure!(
            !references.iter().any(|(path, inode)| {
                other_references
                    .iter()
                    .any(|(other_path, other_inode)| path == other_path || inode == other_inode)
            }),
            "Staging file is referenced by another publication"
        );
    }
    let pending = anchors[1]
        .child("pending-v1")?
        .ok_or_else(|| anyhow!("Pending identities missing"))?;
    let state_name = format!("{}.state", record.staged.id);
    let verify_pending = |budget: &mut Budget<'_>, allow_absent: bool| -> Result<bool> {
        if allow_absent
            && pending
                .dir
                .symlink_metadata(&state_name)
                .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        {
            pending.verify()?;
            return Ok(false);
        }
        let mut state = private_file(&pending, &state_name, 16 * 1024 * 1024)?;
        ensure!(
            state.metadata()?.len() == record.staged.length,
            "Pending identity changed"
        );
        let (observed, _) = read(&mut state, 16 * 1024 * 1024, budget, false)?;
        ensure!(
            observed.inode == record.staged.inode && observed.sha256 == record.staged.sha256,
            "Pending identity changed"
        );
        let named = pending.dir.symlink_metadata(&state_name)?;
        ensure!(
            named.is_file() && [named.dev(), named.ino()] == observed.inode,
            "Pending identity name changed"
        );
        pending.verify()?;
        Ok(true)
    };
    verify_pending(budget, decoded.discarding)?;
    super::PreparedPublication::verify_snapshot(
        anchors,
        &name,
        (observed.inode[0], observed.inode[1]),
        &bytes,
        bytes.len(),
    )?;
    if !execute {
        return Ok(true);
    }
    if !decoded.discarding {
        let decision = DiscardUnpublishedRecord {
            phase: "discard_unpublished".into(),
            id: id.to_owned(),
            prepared_sha256: hex::encode(Sha256::digest(serde_json::to_vec(record)?)),
            checkpoint_sha256: decoded
                .checkpoint
                .as_ref()
                .map(|checkpoint| {
                    serde_json::to_vec(checkpoint).map(|bytes| hex::encode(Sha256::digest(bytes)))
                })
                .transpose()?,
        };
        let mut suffix = vec![b'\n'];
        suffix.extend(serde_json::to_vec(&decision)?);
        ensure!(
            bytes.len() + suffix.len() <= MAX_JOURNAL_BYTES,
            "Discard decision exceeds journal limit"
        );
        let mut options = cap_std::fs::OpenOptions::new();
        options
            .append(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
        let mut writer = journal.dir.open_with(&name, &options)?;
        let metadata = writer.metadata()?;
        ensure!(
            [metadata.dev(), metadata.ino()] == observed.inode,
            "Publication journal changed"
        );
        std::io::Write::write_all(&mut writer, &suffix)?;
        writer.sync_all()?;
        bytes.extend(suffix);
    }
    // A retry must also make a previously observed decision durable before deletion.
    file.sync_all()?;
    journal.sync()?;
    verify_original(budget)?;
    super::PreparedPublication::verify_snapshot(
        anchors,
        &name,
        (observed.inode[0], observed.inode[1]),
        &bytes,
        bytes.len(),
    )?;
    creation_sources(record, budget, true, true)?;
    if let Some(checkpoint) = &decoded.checkpoint {
        checkpoint_artifacts(checkpoint, budget, true, true)?;
    }
    if verify_pending(budget, true)? {
        pending.dir.remove_file(&state_name)?;
    }
    // Complete directory durability even when a prior attempt already removed the state.
    pending.sync()?;
    super::PreparedPublication::verify_snapshot(
        anchors,
        &name,
        (observed.inode[0], observed.inode[1]),
        &bytes,
        bytes.len(),
    )?;
    journal.dir.remove_file(&name)?;
    journal.sync()?;
    Ok(true)
}

pub(crate) fn inspect_all(
    state_root: &Path,
    cancel: &CancellationToken,
) -> Result<Vec<EditorTailscaleJournalInspection>> {
    ensure!(!cancel.is_cancelled(), "Publication inspection cancelled");
    let Some(anchors) = open_anchors(state_root)? else {
        return Ok(Vec::new());
    };
    let journal = &anchors[2];
    let mut ids = Vec::new();
    for entry in journal.dir.entries()? {
        ensure!(
            ids.len() < 32,
            "Publication journal count exceeds the limit"
        );
        let name = entry?
            .file_name()
            .into_string()
            .map_err(|_| anyhow!("Unexpected publication journal entry"))?;
        let id = name
            .strip_suffix(".json")
            .filter(|id| hex(id, 32))
            .ok_or_else(|| anyhow!("Unexpected publication journal entry"))?;
        ids.push(id.to_owned());
    }
    ids.sort();
    let mut budget = Budget {
        remaining: 256 * 1024 * 1024,
        cancel,
    };
    let inspections = ids
        .into_iter()
        .map(|id| {
            budget.consume(0)?;
            let state = inspect(&anchors, &id, &mut budget)?;
            let can_discard_unpublished = if state == EditorTailscaleJournalState::OriginalSources {
                match discard_unpublished_in(&anchors, &id, &mut budget, false) {
                    Ok(value) => value,
                    Err(error) if budget.cancel.is_cancelled() || budget.remaining == 0 => {
                        return Err(error);
                    }
                    Err(_) => false,
                }
            } else {
                false
            };
            Ok(EditorTailscaleJournalInspection {
                id,
                state,
                can_discard_unpublished,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    for anchor in &anchors {
        anchor.verify()?;
    }
    ensure!(!cancel.is_cancelled(), "Publication inspection cancelled");
    Ok(inspections)
}

#[cfg(test)]
mod tests {
    use super::super::{
        PreparedPublication,
        tests::{prepared_fixture, released},
    };
    use super::*;
    use crate::runtime::editor_storage::tests::Fixture;
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt, PermissionsExt, symlink};

    #[tokio::test]
    async fn restart_inspection_classifies_prepared_copy_creations_without_adoption() {
        copy_lifecycle(CopyOutcome::Rollback).await;
    }

    #[tokio::test]
    async fn inactive_copy_save_is_durable_and_cannot_be_rolled_back() {
        copy_lifecycle(CopyOutcome::Save).await;
    }

    #[tokio::test]
    async fn current_copy_decision_precedes_identity_admission() {
        copy_lifecycle(CopyOutcome::Activate).await;
    }

    #[tokio::test]
    async fn unpublished_copy_cleanup_removes_only_recorded_materials() {
        copy_lifecycle(CopyOutcome::Discard(CopyDiscard::Prepared)).await;
    }

    #[tokio::test]
    async fn unpublished_copy_cleanup_resumes_a_durable_partial_discard() {
        copy_lifecycle(CopyOutcome::Discard(CopyDiscard::Interrupted)).await;
    }

    #[tokio::test]
    async fn unpublished_sealed_copy_cleanup_removes_all_recorded_staging() {
        copy_lifecycle(CopyOutcome::Discard(CopyDiscard::Sealed)).await;
    }

    #[tokio::test]
    async fn unpublished_sealed_copy_cleanup_resumes_partial_staging_or_identity_removal() {
        for case in [
            CopyDiscard::SealedInterrupted,
            CopyDiscard::SealedIdentityRemoved,
        ] {
            copy_lifecycle(CopyOutcome::Discard(case)).await;
        }
    }

    #[tokio::test]
    async fn unpublished_sealed_copy_cleanup_rejects_foreign_backup_and_unbound_decision() {
        for case in [
            CopyDiscard::SealedForeign,
            CopyDiscard::SealedInvalidDecision,
        ] {
            copy_lifecycle(CopyOutcome::Discard(case)).await;
        }
    }

    #[tokio::test]
    async fn unpublished_sealed_copy_cleanup_rejects_missing_or_shared_staging() {
        for case in [CopyDiscard::SealedMissing, CopyDiscard::SealedShared] {
            copy_lifecycle(CopyOutcome::Discard(case)).await;
        }
    }

    #[tokio::test]
    async fn unpublished_copy_cleanup_rejects_changed_or_published_materials() {
        for case in [
            CopyDiscard::Missing,
            CopyDiscard::Foreign,
            CopyDiscard::Published,
            CopyDiscard::SourceChanged,
            CopyDiscard::Shared,
        ] {
            copy_lifecycle(CopyOutcome::Discard(case)).await;
        }
    }

    enum CopyOutcome {
        Rollback,
        Save,
        Activate,
        Discard(CopyDiscard),
    }

    enum CopyDiscard {
        Prepared,
        Interrupted,
        Missing,
        Foreign,
        Published,
        SourceChanged,
        Shared,
        Sealed,
        SealedInterrupted,
        SealedIdentityRemoved,
        SealedForeign,
        SealedInvalidDecision,
        SealedMissing,
        SealedShared,
    }

    async fn copy_lifecycle(outcome: CopyOutcome) {
        use crate::runtime::named_tunnel_proxy_editor::ProxyDraftMutation;
        use crate::runtime::named_tunnel_proxy_sources::BoundNamedTunnelProxyDraft;
        use EditorTailscaleJournalState::*;
        let fixture = Fixture::new();
        let (mut storage, old_identity, mut old_stage, _, owner, _) =
            prepared_fixture(&fixture).await;
        let original = "[Proxy]\nOriginal = tailscale,section-name=Original\n[Tailscale Original]\n#!include Tunnel.conf #!MACOS-ONLY\n[Rule]\nFINAL,DIRECT\n";
        std::fs::write(&owner, original).unwrap();
        std::fs::write(owner.parent().unwrap().join("Tunnel.conf"), "[Tailscale Original]\ninteractive-login=true\ncontrol-url=https://control.example.test\n").unwrap();
        if matches!(outcome, CopyOutcome::Discard(_)) {
            std::fs::write(
                owner.parent().unwrap().join("Tunnel.conf"),
                "[Tailscale Original]\n#!include Realm.conf\ninteractive-login=true\n",
            )
            .unwrap();
            std::fs::write(
                owner.parent().unwrap().join("Realm.conf"),
                "[Tailscale Original]\ncontrol-url=https://control.example.test\n",
            )
            .unwrap();
        }
        let entry = crate::profile::proxy_profile_entries(original)
            .unwrap()
            .remove(0);
        let prepared =
            crate::runtime::profile_unlink_transaction::prepare_copied_named_tunnel_proxy_graph(
                &owner,
                &owner,
                &fixture.parent.join("copy-cache"),
                None,
                entry.definition.unwrap(),
            )
            .await
            .unwrap();
        let save = std::sync::Arc::new(prepared.graph)
            .prepare_node_save(BoundNamedTunnelProxyDraft {
                profile_path: owner.clone(),
                proxy_path: owner.clone(),
                installed_dir: None,
                expected_binding: prepared.sources.sources.binding,
                mutation: ProxyDraftMutation::Duplicate {
                    line: entry.line,
                    expected_raw_line: entry.raw_line,
                    name: "Copy".into(),
                    definition: prepared.definition,
                },
                tunnel_sources: Vec::new(),
                acknowledge_shared_references: false,
            })
            .await
            .unwrap();
        old_stage.discard().unwrap();
        drop(old_identity);
        let (identity, mut staged) = super::super::tests::stage_identity(
            &storage,
            &fixture.active.state_dir,
            &owner,
            save.candidate_profile(),
            &save.plan().edit.name,
        );
        let document = &save.plan().new_documents[0];
        let candidate = document.path.with_extension("candidate");
        let private = |path: &std::path::Path, source: &str| {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .unwrap();
            std::io::Write::write_all(&mut file, source.as_bytes()).unwrap();
        };
        let creation_inputs = save
            .plan()
            .new_documents
            .iter()
            .map(|doc| {
                let path = doc.path.with_extension("candidate");
                private(&path, &doc.source);
                super::super::files::EditorTailscaleCandidateFile {
                    target: doc.path.clone(),
                    path,
                }
            })
            .collect::<Vec<_>>();
        let files =
            super::super::creations::SealedCreations::seal(&save, &creation_inputs).unwrap();
        let guards = files.checkpoint_guards().unwrap();
        let replacement_plan = save.replacement_file_plan();
        let stage_replacements = |restore: bool| {
            save.plan()
                .edit
                .documents
                .iter()
                .filter(|doc| doc.original != doc.source)
                .map(|doc| {
                    let path =
                        doc.path
                            .with_extension(if restore { "restore" } else { "replacement" });
                    let mut file = std::fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .open(&path)
                        .unwrap();
                    std::io::Write::write_all(
                        &mut file,
                        if restore {
                            doc.original.as_bytes()
                        } else {
                            doc.source.as_bytes()
                        },
                    )
                    .unwrap();
                    super::super::files::EditorTailscaleCandidateFile {
                        target: doc.path.clone(),
                        path,
                    }
                })
                .collect::<Vec<_>>()
        };
        let candidate_inputs = stage_replacements(false);
        let restore_inputs = stage_replacements(true);
        let replacements =
            super::super::files::SealedFiles::seal(&replacement_plan, &candidate_inputs).unwrap();
        let restores =
            super::super::files::SealedFiles::seal_restore(&replacement_plan, &restore_inputs)
                .unwrap();
        let mut journal = PreparedPublication::create_copy(
            &fixture.active.state_dir,
            &staged,
            identity.scope_digest(),
            &"1".repeat(32),
            &save,
            &guards,
        )
        .unwrap();
        journal.populate().unwrap();
        if let CopyOutcome::Discard(case) = outcome {
            let sealed = matches!(
                case,
                CopyDiscard::Sealed
                    | CopyDiscard::SealedInterrupted
                    | CopyDiscard::SealedIdentityRemoved
                    | CopyDiscard::SealedForeign
                    | CopyDiscard::SealedInvalidDecision
                    | CopyDiscard::SealedMissing
                    | CopyDiscard::SealedShared
            );
            if sealed {
                journal
                    .checkpoint_copy_files(
                        &"1".repeat(32),
                        &save,
                        &guards,
                        &replacements,
                        &restores,
                    )
                    .unwrap();
            }
            assert_eq!(creation_inputs.len(), 2);
            let id = journal.id.clone();
            let journal_path = fixture
                .active
                .state_dir
                .join("tailscale/transactions-v1")
                .join(format!("{id}.json"));
            let pending_path = fixture
                .active
                .state_dir
                .join("tailscale/pending-v1")
                .join(format!("{}.state", staged.id().unwrap()));
            assert_eq!(held(&fixture), InUse);
            drop(journal);
            assert!(released(&fixture)[0].can_discard_unpublished);
            let accepted = matches!(
                case,
                CopyDiscard::Prepared
                    | CopyDiscard::Interrupted
                    | CopyDiscard::Sealed
                    | CopyDiscard::SealedInterrupted
                    | CopyDiscard::SealedIdentityRemoved
            );
            match case {
                CopyDiscard::Prepared | CopyDiscard::Sealed => {}
                CopyDiscard::Interrupted
                | CopyDiscard::SealedInterrupted
                | CopyDiscard::SealedIdentityRemoved
                | CopyDiscard::SealedInvalidDecision => {
                    let bytes = std::fs::read(&journal_path).unwrap();
                    let decoded = decode(&bytes, &id).unwrap();
                    let record = &decoded.record;
                    let decision = DiscardUnpublishedRecord {
                        phase: "discard_unpublished".into(),
                        id: id.clone(),
                        prepared_sha256: hex::encode(Sha256::digest(
                            serde_json::to_vec(record).unwrap(),
                        )),
                        checkpoint_sha256: decoded.checkpoint.as_ref().map(|checkpoint| {
                            if matches!(case, CopyDiscard::SealedInvalidDecision) {
                                "0".repeat(64)
                            } else {
                                hex::encode(Sha256::digest(serde_json::to_vec(checkpoint).unwrap()))
                            }
                        }),
                    };
                    let mut writer = std::fs::OpenOptions::new()
                        .append(true)
                        .open(&journal_path)
                        .unwrap();
                    std::io::Write::write_all(&mut writer, b"\n").unwrap();
                    std::io::Write::write_all(&mut writer, &serde_json::to_vec(&decision).unwrap())
                        .unwrap();
                    writer.sync_all().unwrap();
                    if matches!(case, CopyDiscard::SealedInvalidDecision) {
                        assert_eq!(state(&fixture), InvalidJournal);
                    } else {
                        std::fs::remove_file(&candidate).unwrap();
                        if sealed {
                            std::fs::remove_file(&candidate_inputs[0].path).unwrap();
                            std::fs::remove_file(&restore_inputs[0].path).unwrap();
                        }
                        if matches!(case, CopyDiscard::SealedIdentityRemoved) {
                            std::fs::remove_file(&pending_path).unwrap();
                        }
                        assert_eq!(state(&fixture), OriginalSources);
                    }
                }
                CopyDiscard::SealedForeign => {
                    let path = &restore_inputs[0].path;
                    let contents = std::fs::read_to_string(path).unwrap();
                    std::fs::rename(path, path.with_extension("foreign-backup")).unwrap();
                    private(path, &contents);
                }
                CopyDiscard::SealedMissing => {
                    std::fs::remove_file(&restore_inputs[0].path).unwrap()
                }
                CopyDiscard::Missing => std::fs::remove_file(&candidate).unwrap(),
                CopyDiscard::Foreign => {
                    std::fs::rename(&candidate, candidate.with_extension("foreign-old")).unwrap();
                    private(&candidate, &document.source);
                }
                CopyDiscard::Published => {
                    std::fs::rename(&candidate, &document.path).unwrap();
                }
                CopyDiscard::SourceChanged => std::fs::write(&owner, "changed").unwrap(),
                CopyDiscard::Shared | CopyDiscard::SealedShared => {
                    let bytes = std::fs::read(&journal_path).unwrap();
                    let mut decoded = decode(&bytes, &id).unwrap();
                    decoded.record.id = "2".repeat(32);
                    decoded.record.staged.id = "3".repeat(32);
                    if sealed {
                        decoded.record.creations.clear();
                        decoded.checkpoint.as_mut().unwrap().id = decoded.record.id.clone();
                    }
                    let other = journal_path.with_file_name(format!("{}.json", decoded.record.id));
                    let mut bytes = serde_json::to_vec(&decoded.record).unwrap();
                    if let Some(checkpoint) = decoded.checkpoint {
                        bytes.push(b'\n');
                        bytes.extend(serde_json::to_vec(&checkpoint).unwrap());
                    }
                    assert!(decode(&bytes, &decoded.record.id).is_ok());
                    std::fs::write(&other, bytes).unwrap();
                    std::fs::set_permissions(&other, std::fs::Permissions::from_mode(0o600))
                        .unwrap();
                }
            }
            let before_journal = std::fs::read(&journal_path).unwrap();
            let before_pending = std::fs::read(&pending_path).ok();
            let before_owner = std::fs::read(&owner).unwrap();
            let before_creation = std::fs::read(&candidate).ok();
            let before_target = std::fs::read(&document.path).ok();
            let before_staging = candidate_inputs
                .iter()
                .chain(&restore_inputs)
                .map(|input| (input.path.clone(), std::fs::read(&input.path).ok()))
                .collect::<Vec<_>>();
            let eligible = inspect_all(&fixture.active.state_dir, &CancellationToken::new())
                .unwrap()
                .into_iter()
                .find(|inspection| inspection.id == id)
                .unwrap()
                .can_discard_unpublished;
            assert_eq!(eligible, accepted);
            let result =
                discard_unpublished(&fixture.active.state_dir, &id, &CancellationToken::new());
            if accepted {
                assert!(result.unwrap());
                assert!(!journal_path.exists());
                assert!(!pending_path.exists());
                assert!(!candidate.exists());
                assert!(!document.path.exists());
                for input in &creation_inputs {
                    assert!(!input.path.exists());
                    assert!(!input.target.exists());
                }
                assert!(
                    !discard_unpublished(&fixture.active.state_dir, &id, &CancellationToken::new())
                        .unwrap()
                );
            } else {
                assert!(result.is_err());
                assert_eq!(std::fs::read(&journal_path).unwrap(), before_journal);
                assert_eq!(std::fs::read(&pending_path).ok(), before_pending);
                assert_eq!(std::fs::read(&candidate).ok(), before_creation);
                assert_eq!(std::fs::read(&document.path).ok(), before_target);
                for (path, contents) in &before_staging {
                    assert_eq!(&std::fs::read(path).ok(), contents);
                }
            }
            assert_eq!(std::fs::read(&owner).unwrap(), before_owner);
            for input in candidate_inputs.iter().chain(&restore_inputs) {
                if accepted && sealed {
                    assert!(!input.path.exists(), "Recorded staging must be removed");
                } else if !sealed {
                    assert!(input.path.exists(), "Unrecorded staging must be retained");
                }
            }
            return;
        }
        journal
            .checkpoint_copy_files(&"1".repeat(32), &save, &guards, &replacements, &restores)
            .unwrap();
        journal
            .checkpoint_copy_files(&"1".repeat(32), &save, &guards, &replacements, &restores)
            .unwrap();
        let token = journal.begin_file_publication(&"1".repeat(32)).unwrap();
        assert_eq!(
            journal.begin_file_publication(&"1".repeat(32)).unwrap(),
            token
        );
        assert_eq!(held(&fixture), InUse);
        let path = fixture
            .active
            .state_dir
            .join("tailscale/transactions-v1")
            .join(format!("{}.json", journal.id().unwrap()));
        let bytes = std::fs::read(&path).unwrap();
        let mut records =
            serde_json::Deserializer::from_slice(&bytes).into_iter::<serde_json::Value>();
        let header = records.next().unwrap().unwrap();
        assert_eq!(header["version"], 2);
        assert_eq!(records.next().unwrap().unwrap()["phase"], "files_sealed");
        assert_eq!(records.next().unwrap().unwrap()["phase"], "publishing");
        assert!(records.next().is_none());
        assert!(decode(&bytes, header["id"].as_str().unwrap()).is_ok());
        let mut unsupported = bytes.clone();
        unsupported.extend_from_slice(b"\n{}");
        assert!(decode(&unsupported, header["id"].as_str().unwrap()).is_err());
        assert!(header["creations"][0].get("original_mode").is_none());
        assert!(
            !String::from_utf8(bytes.clone())
                .unwrap()
                .contains("interactive-login")
        );
        drop(journal);
        assert_eq!(state(&fixture), OriginalSources);
        assert!(
            !inspect_all(&fixture.active.state_dir, &CancellationToken::new()).unwrap()[0]
                .can_discard_unpublished
        );
        assert!(
            discard_unpublished(
                &fixture.active.state_dir,
                header["id"].as_str().unwrap(),
                &CancellationToken::new()
            )
            .is_err()
        );
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        assert!(candidate.exists());
        let root = save
            .plan()
            .edit
            .documents
            .iter()
            .find(|document| document.original != document.source)
            .unwrap();
        std::fs::write(&root.path, &root.source).unwrap();
        assert_eq!(state(&fixture), SourceChanged);
        std::fs::write(&root.path, &root.original).unwrap();
        assert_eq!(state(&fixture), OriginalSources);
        let root_original = root.path.with_extension("inspection-original");
        std::fs::rename(&root.path, &root_original).unwrap();
        std::fs::rename(&candidate_inputs[0].path, &root.path).unwrap();
        assert_eq!(state(&fixture), MixedSources);
        std::fs::rename(&candidate, &document.path).unwrap();
        assert_eq!(state(&fixture), CandidateSourcesUnconfirmed);
        let owned = document.path.with_extension("owned");
        std::fs::rename(&document.path, &owned).unwrap();
        private(&document.path, &document.source);
        assert_eq!(state(&fixture), SourceChanged);
        std::fs::remove_file(&document.path).unwrap();
        std::fs::rename(&owned, &document.path).unwrap();
        assert_eq!(state(&fixture), CandidateSourcesUnconfirmed);
        std::fs::rename(&root.path, &candidate_inputs[0].path).unwrap();
        std::fs::rename(&root_original, &root.path).unwrap();
        assert_eq!(state(&fixture), MixedSources);
        std::fs::rename(&document.path, &candidate).unwrap();
        assert_eq!(state(&fixture), OriginalSources);
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        assert_eq!(std::fs::read_to_string(&owner).unwrap(), original);
        let held_candidate = candidate.with_extension("held");
        std::fs::rename(&candidate, &held_candidate).unwrap();
        assert_eq!(state(&fixture), SourceChanged);
        std::fs::rename(&held_candidate, &candidate).unwrap();
        assert_eq!(state(&fixture), OriginalSources);
        std::fs::remove_file(path).unwrap();
        let mut registered_journal = PreparedPublication::create_copy(
            &fixture.active.state_dir,
            &staged,
            identity.scope_digest(),
            &"1".repeat(32),
            &save,
            &guards,
        )
        .unwrap();
        registered_journal.populate().unwrap();
        registered_journal
            .checkpoint_copy_files(&"1".repeat(32), &save, &guards, &replacements, &restores)
            .unwrap();
        registered_journal
            .begin_file_publication(&"1".repeat(32))
            .unwrap();
        let held_original = owner.with_extension("held-original");
        std::fs::rename(&owner, &held_original).unwrap();
        std::fs::rename(&candidate_inputs[0].path, &owner).unwrap();
        std::fs::rename(&candidate, &document.path).unwrap();
        let mut registration = super::super::registration::Registration::create(
            &fixture.active.state_dir,
            &hex::encode(identity.scope_digest()),
            registered_journal.id().unwrap(),
        )
        .unwrap();
        registration.populate(&staged).unwrap();
        registered_journal
            .publish_copy_registration(&mut registration, &save, &files, &replacements)
            .unwrap();
        let registered_path = fixture
            .active
            .state_dir
            .join("tailscale/transactions-v1")
            .join(format!("{}.json", registered_journal.id().unwrap()));
        let registered_bytes = std::fs::read(&registered_path).unwrap();
        let registered_records = serde_json::Deserializer::from_slice(&registered_bytes)
            .into_iter::<serde_json::Value>()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(registered_records.len(), 4);
        assert_eq!(registered_records[3]["phase"], "identity_prepared");
        let mut unsupported = registered_bytes.clone();
        unsupported.extend_from_slice(b"\n{}");
        assert!(decode(&unsupported, registered_journal.id().unwrap()).is_err());
        let candidate_digest = hex::encode(Sha256::digest(
            serde_json::to_vec(save.candidate_profile()).unwrap(),
        ));
        std::fs::rename(&document.path, &candidate).unwrap();
        assert!(
            registered_journal
                .prepare_copy_runtime_commit(
                    &registration,
                    &save,
                    &files,
                    &replacements,
                    1,
                    &candidate_digest,
                )
                .is_err()
        );
        assert_eq!(std::fs::read(&registered_path).unwrap(), registered_bytes);
        std::fs::rename(&candidate, &document.path).unwrap();
        let intent = registered_journal
            .prepare_copy_runtime_commit(
                &registration,
                &save,
                &files,
                &replacements,
                1,
                &candidate_digest,
            )
            .unwrap();
        assert_eq!(
            registered_journal
                .prepare_copy_runtime_commit(
                    &registration,
                    &save,
                    &files,
                    &replacements,
                    1,
                    &candidate_digest,
                )
                .unwrap(),
            intent
        );
        assert!(
            registered_journal
                .prepare_copy_runtime_commit(
                    &registration,
                    &save,
                    &files,
                    &replacements,
                    2,
                    &candidate_digest,
                )
                .is_err()
        );
        let committed_bytes = std::fs::read(&registered_path).unwrap();
        let committed_records = serde_json::Deserializer::from_slice(&committed_bytes)
            .into_iter::<serde_json::Value>()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(committed_records.len(), 5);
        assert_eq!(committed_records[4]["phase"], "runtime_commit_prepared");
        assert_eq!(committed_records[4]["intent"], intent);
        let mut unsupported = committed_bytes.clone();
        unsupported.extend_from_slice(b"\n{}");
        assert!(decode(&unsupported, registered_journal.id().unwrap()).is_err());
        let handoff = registration.prepare_previous_runtime_handoff().unwrap();
        let replacement_plan = save.replacement_file_plan();
        let check = || {
            files.published_sources()?;
            replacements.published_sources(&replacement_plan)?;
            restores.verify_staging_only(&replacement_plan)?;
            Ok(())
        };
        std::fs::rename(&document.path, &candidate).unwrap();
        assert!(
            registered_journal
                .exchange_registration_selection(
                    &mut registration,
                    &handoff,
                    &replacement_plan,
                    &replacements,
                    &check,
                )
                .is_err()
        );
        assert_eq!(std::fs::read(&registered_path).unwrap(), committed_bytes);
        std::fs::rename(&candidate, &document.path).unwrap();
        assert_eq!(
            registered_journal
                .exchange_registration_selection(
                    &mut registration,
                    &handoff,
                    &replacement_plan,
                    &replacements,
                    &check,
                )
                .unwrap(),
            intent
        );
        assert_eq!(
            registered_journal
                .exchange_registration_selection(
                    &mut registration,
                    &handoff,
                    &replacement_plan,
                    &replacements,
                    &check,
                )
                .unwrap(),
            intent
        );
        let exchanged_bytes = std::fs::read(&registered_path).unwrap();
        let exchanged_records = serde_json::Deserializer::from_slice(&exchanged_bytes)
            .into_iter::<serde_json::Value>()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(exchanged_records.len(), 6);
        assert_eq!(exchanged_records[5]["phase"], "selection_exchange_prepared");
        let mut unsupported = exchanged_bytes.clone();
        unsupported.extend_from_slice(b"\n{}");
        assert!(decode(&unsupported, registered_journal.id().unwrap()).is_err());
        if matches!(outcome, CopyOutcome::Activate) {
            let config = crate::runtime::outbound::tailscale::config_from_profile(
                save.candidate_profile(),
                &save.plan().edit.name,
            )
            .unwrap();
            assert!(
                config
                    .with_registered_identity(&owner, &fixture.active.state_dir)
                    .is_err()
            );
            std::fs::rename(&document.path, &candidate).unwrap();
            assert!(
                registered_journal
                    .decide_copy_runtime_activation(
                        &mut registration,
                        &handoff,
                        &save,
                        (&files, &replacements),
                        (&owner, 1),
                        &check,
                    )
                    .is_err()
            );
            assert!(!registered_journal.has_save_decision());
            assert_eq!(std::fs::read(&registered_path).unwrap(), exchanged_bytes);
            std::fs::rename(&candidate, &document.path).unwrap();
            assert_eq!(
                registered_journal
                    .decide_copy_runtime_activation(
                        &mut registration,
                        &handoff,
                        &save,
                        (&files, &replacements),
                        (&owner, 1),
                        &check,
                    )
                    .unwrap(),
                intent
            );
            assert_eq!(
                registered_journal
                    .decide_copy_runtime_activation(
                        &mut registration,
                        &handoff,
                        &save,
                        (&files, &replacements),
                        (&owner, 1),
                        &check,
                    )
                    .unwrap(),
                intent
            );
            assert!(registered_journal.has_save_decision());
            assert!(
                config
                    .with_registered_identity(&owner, &fixture.active.state_dir)
                    .is_err()
            );
            registered_journal
                .finalize_copy_runtime_identity(
                    &mut registration,
                    &handoff,
                    &save,
                    (&files, &replacements),
                )
                .unwrap();
            assert!(
                config
                    .with_registered_identity(&owner, &fixture.active.state_dir)
                    .is_ok()
            );
            assert!(registration.rollback().is_err());
            let decided_bytes = std::fs::read(&registered_path).unwrap();
            let records = serde_json::Deserializer::from_slice(&decided_bytes)
                .into_iter::<serde_json::Value>()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            assert_eq!(records.len(), 7);
            assert_eq!(records[6]["phase"], "runtime_activation_decided");
            let decision: super::super::RuntimeActivationDecisionRecord =
                serde_json::from_value(records[6].clone()).unwrap();
            let receipt = super::super::RuntimeActivatedRecord {
                phase: "runtime_activated".into(),
                id: decision.id.clone(),
                preview: decision.preview.clone(),
                intent: decision.intent.clone(),
                decision_sha256: hex::encode(Sha256::digest(
                    serde_json::to_vec(&decision).unwrap(),
                )),
                active_profile: owner.clone(),
                active_revision: decision.target_revision,
                candidate_profile_sha256: decision.candidate_profile_sha256.clone(),
            };
            let mut receipt_bytes = decided_bytes.clone();
            receipt_bytes.push(b'\n');
            receipt_bytes.extend(serde_json::to_vec(&receipt).unwrap());
            let decoded = decode(&receipt_bytes, registered_journal.id().unwrap()).unwrap();
            assert!(decoded.runtime_activated.is_some());
            drop(registered_journal);
            assert_eq!(state(&fixture), RuntimeActivationUnconfirmed);
            assert_eq!(std::fs::read(&registered_path).unwrap(), decided_bytes);
            // Simulated receipt validates restart metadata, not a runtime swap.
            std::fs::write(&registered_path, &receipt_bytes).unwrap();
            assert_eq!(state(&fixture), RuntimeActivatedUnconfirmed);
            assert_eq!(std::fs::read(&registered_path).unwrap(), receipt_bytes);
            std::fs::remove_file(registered_path).unwrap();
            drop(registration);
            drop(handoff);
            staged.discard().unwrap();
            drop(identity);
            storage.cleanup().unwrap();
            return;
        }
        if matches!(outcome, CopyOutcome::Save) {
            let active = fixture.parent.join("Active.conf");
            let active_text = "[Rule]\nFINAL,DIRECT\n";
            std::fs::write(&active, active_text).unwrap();
            let config = crate::runtime::outbound::tailscale::config_from_profile(
                save.candidate_profile(),
                &save.plan().edit.name,
            )
            .unwrap();
            assert!(
                config
                    .with_registered_identity(&owner, &fixture.active.state_dir)
                    .is_err()
            );
            std::fs::rename(&document.path, &candidate).unwrap();
            assert!(
                registered_journal
                    .commit_copy_save_only(
                        &mut registration,
                        &handoff,
                        &save,
                        (&files, &replacements),
                        (&active, 1),
                        &check,
                    )
                    .is_err()
            );
            assert!(!registered_journal.has_save_decision());
            assert_eq!(std::fs::read(&registered_path).unwrap(), exchanged_bytes);
            std::fs::rename(&candidate, &document.path).unwrap();
            assert_eq!(
                registered_journal
                    .commit_copy_save_only(
                        &mut registration,
                        &handoff,
                        &save,
                        (&files, &replacements),
                        (&active, 1),
                        &check,
                    )
                    .unwrap(),
                intent
            );
            assert!(registered_journal.has_save_decision());
            assert!(registration.rollback().is_err());
            let saved_bytes = std::fs::read(&registered_path).unwrap();
            let records = serde_json::Deserializer::from_slice(&saved_bytes)
                .into_iter::<serde_json::Value>()
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            assert_eq!(records.len(), 7);
            assert_eq!(records[6]["phase"], "save_only_committed");
            assert!(
                config
                    .with_registered_identity(&owner, &fixture.active.state_dir)
                    .is_ok()
            );
            assert_eq!(std::fs::read_to_string(&active).unwrap(), active_text);
            drop(registered_journal);
            assert_eq!(state(&fixture), SaveCommitUnconfirmed);
            assert_eq!(std::fs::read(&registered_path).unwrap(), saved_bytes);
            std::fs::remove_file(registered_path).unwrap();
            drop(registration);
            drop(handoff);
            staged.discard().unwrap();
            drop(identity);
            storage.cleanup().unwrap();
            return;
        }
        drop(registered_journal);
        assert_eq!(state(&fixture), SelectionExchangeUnconfirmed);
        assert_eq!(std::fs::read(&registered_path).unwrap(), exchanged_bytes);
        std::fs::rename(&held_original, &owner).unwrap();
        std::fs::rename(&document.path, &candidate).unwrap();
        assert_eq!(state(&fixture), SelectionExchangeUnconfirmed);
        std::fs::remove_file(&candidate).unwrap();
        assert_eq!(state(&fixture), SourceChanged);
        std::fs::remove_file(registered_path).unwrap();
        registration.rollback().unwrap();
        registration.discard().unwrap();
        staged.discard().unwrap();
        drop(identity);
        storage.cleanup().unwrap();
    }

    #[tokio::test]
    async fn restart_inspection_validates_file_checkpoint_schema_without_adopting_files() {
        use EditorTailscaleJournalState::*;
        let fixture = Fixture::new();
        let (mut storage, identity, mut staged, plan, owner, _) = prepared_fixture(&fixture).await;
        let candidates = super::super::files::tests::stage_contents(&plan, false);
        let restores = super::super::files::tests::stage_contents(&plan, true);
        let candidate = super::super::files::SealedFiles::seal(&plan, &candidates).unwrap();
        let restore = super::super::files::SealedFiles::seal_restore(&plan, &restores).unwrap();
        let preview = "1".repeat(32);
        let mut journal = PreparedPublication::create(
            &fixture.active.state_dir,
            &staged,
            identity.scope_digest(),
            &preview,
            &plan,
        )
        .unwrap();
        journal.populate().unwrap();
        let base_length = journal.bytes.len();
        let id = journal.id().unwrap().to_owned();
        journal
            .checkpoint_files(&preview, &plan, &candidate, &restore)
            .unwrap();
        let path = fixture
            .active
            .state_dir
            .join("tailscale/transactions-v1")
            .join(format!("{id}.json"));
        let full = std::fs::read(&path).unwrap();
        let token = journal.begin_file_publication(&preview).unwrap();
        let transitioned = std::fs::read(&path).unwrap();
        drop(journal);
        assert_eq!(state(&fixture), OriginalSources);
        let checkpoint: serde_json::Value = serde_json::from_slice(&full[base_length..]).unwrap();
        for mutation in [
            "phase",
            "id",
            "preview",
            "plan",
            "extra",
            "missing",
            "duplicate",
            "role",
            "path",
            "permissions",
            "alias",
            "original-inode",
            "directory",
            "truncated",
            "trailing",
        ] {
            let mut value = checkpoint.clone();
            match mutation {
                "phase" => value["phase"] = "published".into(),
                "id" => value["id"] = "2".repeat(32).into(),
                "preview" => value["preview"] = "2".repeat(32).into(),
                "plan" => value["plan_sha256"] = "2".repeat(64).into(),
                "extra" => value["extra"] = true.into(),
                "missing" => value["restores"] = serde_json::json!([]),
                "duplicate" => {
                    let item = value["candidates"][0].clone();
                    value["candidates"].as_array_mut().unwrap().push(item);
                }
                "role" => value["restores"][0]["sha256"] = value["candidates"][0]["sha256"].clone(),
                "path" => value["candidates"][0]["path"] = "relative.conf".into(),
                "permissions" => value["restores"][0]["mode"] = (libc::S_IFREG | 0o644).into(),
                "alias" => value["restores"][0]["path"] = value["candidates"][0]["path"].clone(),
                "original-inode" => {
                    let record: PreparedRecord =
                        serde_json::from_slice(&full[..base_length]).unwrap();
                    value["restores"][0]["inode"] =
                        serde_json::to_value(record.sources[0].original_identity).unwrap();
                }
                "directory" => value["restores"][0]["directory_inode"] = serde_json::json!([0, 0]),
                "truncated" | "trailing" => {}
                _ => unreachable!(),
            }
            let mut bytes = full[..base_length].to_vec();
            bytes.push(b'\n');
            bytes.extend(serde_json::to_vec(&value).unwrap());
            if mutation == "truncated" {
                bytes.pop();
            }
            if mutation == "trailing" {
                bytes.extend(b"\n{}");
            }
            std::fs::write(&path, &bytes).unwrap();
            assert_eq!(state(&fixture), InvalidJournal, "accepted {mutation}");
            assert_eq!(std::fs::read(&path).unwrap(), bytes);
        }
        std::fs::write(&path, &full).unwrap();
        let transition: serde_json::Value =
            serde_json::from_slice(&transitioned[full.len()..]).unwrap();
        assert_eq!(transition["token"].as_str(), Some(token.as_str()));
        for mutation in [
            "phase",
            "id",
            "preview",
            "plan",
            "token",
            "extra",
            "truncated",
            "trailing",
        ] {
            let mut value = transition.clone();
            match mutation {
                "phase" => value["phase"] = "committed".into(),
                "id" => value["id"] = "2".repeat(32).into(),
                "preview" => value["preview"] = "2".repeat(32).into(),
                "plan" => value["plan_sha256"] = "2".repeat(64).into(),
                "token" => value["token"] = "not-a-token".into(),
                "extra" => value["extra"] = true.into(),
                "truncated" | "trailing" => {}
                _ => unreachable!(),
            }
            let mut bytes = full.clone();
            bytes.push(b'\n');
            bytes.extend(serde_json::to_vec(&value).unwrap());
            if mutation == "truncated" {
                bytes.pop();
            }
            if mutation == "trailing" {
                bytes.extend(b"\n{}");
            }
            std::fs::write(&path, &bytes).unwrap();
            assert_eq!(
                state(&fixture),
                InvalidJournal,
                "accepted publication {mutation}"
            );
            assert_eq!(std::fs::read(&path).unwrap(), bytes);
        }
        std::fs::write(&path, &transitioned).unwrap();
        assert_eq!(state(&fixture), OriginalSources);
        std::fs::write(&owner, &plan.documents[0].source).unwrap();
        assert_eq!(state(&fixture), SourceChanged);
        // Persisted metadata is not a retained descriptor or publication permission.
        assert!(
            candidates
                .iter()
                .chain(&restores)
                .all(|file| file.path.exists())
        );
        std::fs::rename(&candidates[0].path, &owner).unwrap();
        assert_eq!(state(&fixture), CandidateSourcesUnconfirmed);
        let held_candidate = owner.with_extension("held-candidate");
        std::fs::rename(&owner, &held_candidate).unwrap();
        std::fs::write(&owner, &plan.documents[0].source).unwrap();
        assert_eq!(state(&fixture), SourceChanged);
        std::fs::rename(&held_candidate, &owner).unwrap();
        assert_eq!(state(&fixture), CandidateSourcesUnconfirmed);
        std::fs::rename(&restores[0].path, &owner).unwrap();
        assert_eq!(state(&fixture), OriginalSources);
        let observed_journal = std::fs::read(&path).unwrap();
        let restored_bytes = std::fs::read(&owner).unwrap();
        assert_eq!(restored_bytes, plan.documents[0].original.as_bytes());
        assert_eq!(observed_journal, transitioned);
        // Equal original bytes from an unrecorded file remain an external change.
        let foreign = owner.with_extension("foreign");
        std::fs::write(&foreign, &restored_bytes).unwrap();
        std::fs::rename(&foreign, &owner).unwrap();
        assert_eq!(state(&fixture), SourceChanged);
        assert_eq!(std::fs::read(&path).unwrap(), observed_journal);
        staged.discard().unwrap();
        drop(identity);
        storage.cleanup().unwrap();
    }

    fn state(fixture: &Fixture) -> EditorTailscaleJournalState {
        let inspections = released(fixture);
        assert_eq!(inspections.len(), 1);
        inspections[0].state
    }

    fn held(fixture: &Fixture) -> EditorTailscaleJournalState {
        let inspections =
            inspect_all(&fixture.active.state_dir, &CancellationToken::new()).unwrap();
        assert_eq!(inspections.len(), 1);
        inspections[0].state
    }

    #[tokio::test]
    async fn abrupt_exit_at_any_point_of_a_save_leaves_a_recoverable_journal() {
        use EditorTailscaleJournalState::{InUse, InvalidJournal};
        let reference = Fixture::new();
        let original = prepared_fixture(&reference).await.5;
        let run = |delay: Option<std::time::Duration>| {
            let fixture = Fixture::new();
            let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "runtime::outbound::tailscale::publication::recovery::tests::restart_inspection_after_process_exit_preserves_unconfirmed_publication",
                    "--exact",
                ])
                .env("SPIKE_PUBLICATION_EXIT_TEST_ROOT", &fixture.parent)
                .env("SPIKE_PUBLICATION_EXIT_TEST_PHASE", "sweep")
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap();
            let ready = fixture.parent.join("sweep-ready");
            while !ready.exists() {
                assert!(child.try_wait().unwrap().is_none());
                std::thread::sleep(std::time::Duration::from_micros(200));
            }
            let started = std::time::Instant::now();
            if let Some(delay) = delay {
                std::thread::sleep(delay);
                unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGKILL) };
            }
            let status = child.wait().unwrap();
            (fixture, status, started.elapsed())
        };
        let (_, status, span) = run(None);
        assert_eq!(status.code(), Some(73));
        let points = 24;
        let mut states = std::collections::BTreeSet::new();
        for point in 0..=points {
            let delay = span * point / points;
            let (fixture, _, _) = run(Some(delay));
            let inspections = released(&fixture);
            assert!(inspections.len() <= 1, "{delay:?}");
            let Some(inspection) = inspections.into_iter().next() else {
                states.insert("none".to_owned());
                continue;
            };
            assert!(
                !matches!(inspection.state, InUse | InvalidJournal),
                "{delay:?}"
            );
            assert_eq!(state(&fixture), inspection.state, "{delay:?}");
            let journal = fixture
                .active
                .state_dir
                .join("tailscale/transactions-v1")
                .join(format!("{}.json", inspection.id));
            if std::fs::metadata(journal).unwrap().len() == 0 {
                // Exit between creating and populating the journal.
                assert!(inspection.can_discard_unpublished, "{delay:?}");
                states.insert("empty".to_owned());
            } else {
                states.insert(format!("{:?}", inspection.state));
            }
            if inspection.can_discard_unpublished {
                assert!(
                    discard_unpublished(
                        &fixture.active.state_dir,
                        &inspection.id,
                        &CancellationToken::new()
                    )
                    .unwrap(),
                    "{delay:?}"
                );
                assert_eq!(
                    std::fs::read_to_string(fixture.parent.join("Owner.conf")).unwrap(),
                    original,
                    "{delay:?}"
                );
            }
        }
        // The sweep must reach beyond the first durable step.
        assert!(states.len() > 1, "{states:?}");
    }

    #[tokio::test]
    async fn restart_inspection_after_process_exit_preserves_unconfirmed_publication() {
        const CHILD_ROOT: &str = "SPIKE_PUBLICATION_EXIT_TEST_ROOT";
        const CHILD_PHASE: &str = "SPIKE_PUBLICATION_EXIT_TEST_PHASE";
        if let Some(root) = std::env::var_os(CHILD_ROOT) {
            let parent = std::path::PathBuf::from(root);
            let fixture = std::mem::ManuallyDrop::new(Fixture {
                active: crate::runtime::directories::RuntimeDirectories {
                    cache_dir: parent.join("active-cache"),
                    state_dir: parent.join("active-state"),
                    runtime_dir: parent.join("active-runtime"),
                },
                parent,
            });
            let (_storage, identity, staged, plan, owner, original) =
                prepared_fixture(&fixture).await;
            let phase = std::env::var(CHILD_PHASE).unwrap();
            if phase == "sweep" {
                std::fs::write(fixture.parent.join("sweep-ready"), b"").unwrap();
            }
            let mut journal = PreparedPublication::create(
                &fixture.active.state_dir,
                &staged,
                identity.scope_digest(),
                &"1".repeat(32),
                &plan,
            )
            .unwrap();
            journal.populate().unwrap();
            match phase.as_str() {
                "candidate" => std::fs::write(&owner, &plan.documents[0].source).unwrap(),
                "saved" | "sweep" => {
                    use super::super::{
                        files::SealedFiles, registration::Registration, tests::stage_contents,
                    };
                    let candidates = stage_contents(&plan, false);
                    let restores = stage_contents(&plan, true);
                    let files = SealedFiles::seal(&plan, &candidates).unwrap();
                    let restore_files = SealedFiles::seal_restore(&plan, &restores).unwrap();
                    journal
                        .checkpoint_files(&"1".repeat(32), &plan, &files, &restore_files)
                        .unwrap();
                    journal.begin_file_publication(&"1".repeat(32)).unwrap();
                    std::fs::rename(&owner, fixture.parent.join("held-original.conf")).unwrap();
                    for file in &candidates {
                        std::fs::rename(&file.path, &file.target).unwrap();
                    }
                    let mut registration = Registration::create(
                        &fixture.active.state_dir,
                        &hex::encode(identity.scope_digest()),
                        journal.id().unwrap(),
                    )
                    .unwrap();
                    registration.populate(&staged).unwrap();
                    journal
                        .publish_registration(&mut registration, &plan, &files)
                        .unwrap();
                    journal
                        .prepare_runtime_commit(
                            &registration,
                            &plan,
                            &files,
                            7,
                            &hex::encode(Sha256::digest(b"mock-profile")),
                        )
                        .unwrap();
                    let config = crate::runtime::outbound::tailscale::config_from_profile(
                        &crate::profile::parse_str(
                            &original,
                            &crate::profile::ParseOptions::default(),
                        )
                        .unwrap(),
                        "mock-tailnet",
                    )
                    .unwrap();
                    let prepared = registration
                        .prepare_runtime_binding(&owner, &config, &fixture.active.state_dir)
                        .unwrap();
                    let candidate = prepared
                        .bind(&owner, &config, &fixture.active.state_dir)
                        .unwrap();
                    let handoff = registration.prepare_previous_runtime_handoff().unwrap();
                    journal
                        .exchange_registration_selection(
                            &mut registration,
                            &handoff,
                            &plan,
                            &files,
                            &|| Ok(()),
                        )
                        .unwrap();
                    let active = fixture.parent.join("Active.conf");
                    std::fs::write(&active, b"[Rule]\nFINAL,DIRECT\n").unwrap();
                    journal
                        .commit_save_only(
                            &mut registration,
                            &handoff,
                            &plan,
                            &files,
                            (&active, 7),
                            &|| Ok(()),
                        )
                        .unwrap();
                    assert!(registration.rollback().is_err());
                    assert!(registration.discard().is_err());
                    candidate.state_directory(&fixture.active).unwrap();
                    assert_eq!(held(&fixture), EditorTailscaleJournalState::InUse);
                    // Keep the committed registration and its leases alive at abrupt exit.
                    unsafe { libc::_exit(73) }
                }
                "prepared" => {}
                phase => panic!("Unexpected publication exit phase: {phase}"),
            }
            assert_eq!(held(&fixture), EditorTailscaleJournalState::InUse);
            // Leave the real journal and staged identity behind without running Drop.
            unsafe { libc::_exit(73) }
        }

        for (phase, expected) in [
            ("prepared", EditorTailscaleJournalState::OriginalSources),
            (
                "candidate",
                EditorTailscaleJournalState::CandidateSourcesUnconfirmed,
            ),
            ("saved", EditorTailscaleJournalState::SaveCommitUnconfirmed),
        ] {
            let fixture = Fixture::new();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "runtime::outbound::tailscale::publication::recovery::tests::restart_inspection_after_process_exit_preserves_unconfirmed_publication",
                    "--exact",
                ])
                .env(CHILD_ROOT, &fixture.parent)
                .env(CHILD_PHASE, phase)
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(73), "{phase}: {output:?}");
            let transactions = fixture.active.state_dir.join("tailscale/transactions-v1");
            let pending = fixture.active.state_dir.join("tailscale/pending-v1");
            let mut paths = vec![fixture.parent.join("Owner.conf")];
            for directory in [&transactions, &pending] {
                let entries = std::fs::read_dir(directory)
                    .unwrap()
                    .map(|entry| entry.unwrap().path())
                    .collect::<Vec<_>>();
                assert_eq!(entries.len(), 1);
                paths.extend(entries);
            }
            let registry = fixture.active.state_dir.join("tailscale/registry-v1");
            if phase == "saved" {
                fn collect_files(directory: &Path, paths: &mut Vec<std::path::PathBuf>) {
                    for entry in std::fs::read_dir(directory).unwrap() {
                        let entry = entry.unwrap();
                        if entry.file_type().unwrap().is_dir() {
                            collect_files(&entry.path(), paths);
                        } else {
                            paths.push(entry.path());
                        }
                    }
                }
                collect_files(&fixture.active.state_dir.join("tailscale"), &mut paths);
                paths.sort();
                paths.dedup();
                assert!(paths.len() > 3);
            }
            let snapshot = || {
                paths
                    .iter()
                    .map(|path| {
                        let metadata = std::fs::symlink_metadata(path).unwrap();
                        (metadata.dev(), metadata.ino(), std::fs::read(path).unwrap())
                    })
                    .collect::<Vec<_>>()
            };
            let before = snapshot();
            assert_eq!(state(&fixture), expected);
            assert_eq!(state(&fixture), expected);
            assert_eq!(snapshot(), before);
            assert_eq!(registry.exists(), phase == "saved");
            let inspection = inspect_all(&fixture.active.state_dir, &CancellationToken::new())
                .unwrap()
                .remove(0);
            assert_eq!(inspection.can_discard_unpublished, phase == "prepared");
            assert_eq!(snapshot(), before);
            let id = inspection.id;
            if phase == "prepared" {
                assert!(
                    discard_unpublished(&fixture.active.state_dir, &id, &CancellationToken::new())
                        .unwrap()
                );
                assert!(
                    !discard_unpublished(&fixture.active.state_dir, &id, &CancellationToken::new())
                        .unwrap()
                );
                assert_eq!(std::fs::read(&paths[0]).unwrap(), before[0].2);
                assert_eq!(std::fs::read_dir(&transactions).unwrap().count(), 0);
                assert_eq!(std::fs::read_dir(&pending).unwrap().count(), 0);
            } else {
                assert!(
                    discard_unpublished(&fixture.active.state_dir, &id, &CancellationToken::new())
                        .is_err()
                );
                assert_eq!(snapshot(), before);
            }
        }
    }

    #[tokio::test]
    async fn unpublished_discard_resumes_a_durable_decision_before_or_after_identity_removal() {
        for removed in [false, true] {
            let fixture = Fixture::new();
            let (mut storage, identity, staged, plan, owner, original) =
                prepared_fixture(&fixture).await;
            let mut journal = PreparedPublication::create(
                &fixture.active.state_dir,
                &staged,
                identity.scope_digest(),
                &"1".repeat(32),
                &plan,
            )
            .unwrap();
            journal.populate().unwrap();
            let id = journal.id().unwrap().to_owned();
            let path = fixture
                .active
                .state_dir
                .join("tailscale/transactions-v1")
                .join(format!("{id}.json"));
            let record = decode(&journal.bytes, &id).unwrap().record;
            let decision = DiscardUnpublishedRecord {
                phase: "discard_unpublished".into(),
                id: id.clone(),
                prepared_sha256: hex::encode(Sha256::digest(serde_json::to_vec(&record).unwrap())),
                checkpoint_sha256: None,
            };
            let mut bytes = journal.bytes.clone();
            bytes.push(b'\n');
            bytes.extend(serde_json::to_vec(&decision).unwrap());
            drop(journal);
            std::fs::write(&path, &bytes).unwrap();
            if removed {
                std::fs::remove_file(
                    fixture
                        .active
                        .state_dir
                        .join("tailscale/pending-v1")
                        .join(format!("{}.state", staged.id().unwrap())),
                )
                .unwrap();
            }
            assert_eq!(
                state(&fixture),
                EditorTailscaleJournalState::OriginalSources
            );
            assert!(
                inspect_all(&fixture.active.state_dir, &CancellationToken::new()).unwrap()[0]
                    .can_discard_unpublished
            );
            assert_eq!(std::fs::read(&path).unwrap(), bytes);
            assert!(
                discard_unpublished(&fixture.active.state_dir, &id, &CancellationToken::new())
                    .unwrap()
            );
            assert!(!path.exists());
            assert_eq!(std::fs::read_to_string(owner).unwrap(), original);
            drop(staged);
            drop(identity);
            storage.cleanup().unwrap();
        }
    }

    #[tokio::test]
    async fn unpublished_sealed_node_cleanup_removes_candidate_and_restore_files() {
        let fixture = Fixture::new();
        let (mut storage, identity, staged, plan, owner, original) =
            prepared_fixture(&fixture).await;
        let candidates = super::super::tests::stage_contents(&plan, false);
        let restores = super::super::tests::stage_contents(&plan, true);
        let files = super::super::files::SealedFiles::seal(&plan, &candidates).unwrap();
        let restore_files =
            super::super::files::SealedFiles::seal_restore(&plan, &restores).unwrap();
        let mut journal = PreparedPublication::create(
            &fixture.active.state_dir,
            &staged,
            identity.scope_digest(),
            &"1".repeat(32),
            &plan,
        )
        .unwrap();
        journal.populate().unwrap();
        journal
            .checkpoint_files(&"1".repeat(32), &plan, &files, &restore_files)
            .unwrap();
        let id = journal.id().unwrap().to_owned();
        drop(journal);
        assert!(released(&fixture)[0].can_discard_unpublished);
        assert!(
            discard_unpublished(&fixture.active.state_dir, &id, &CancellationToken::new()).unwrap()
        );
        for input in candidates.iter().chain(&restores) {
            assert!(!input.path.exists());
        }
        assert!(
            inspect_all(&fixture.active.state_dir, &CancellationToken::new())
                .unwrap()
                .is_empty()
        );
        assert_eq!(std::fs::read_to_string(owner).unwrap(), original);
        drop(staged);
        drop(identity);
        storage.cleanup().unwrap();
    }

    #[tokio::test]
    async fn abandoned_empty_journal_is_discardable_and_references_nothing() {
        use EditorTailscaleJournalState::{InUse, OriginalSources};
        let fixture = Fixture::new();
        let (mut storage, identity, staged, plan, owner, original) =
            prepared_fixture(&fixture).await;
        let mut journal = PreparedPublication::create(
            &fixture.active.state_dir,
            &staged,
            identity.scope_digest(),
            &"1".repeat(32),
            &plan,
        )
        .unwrap();
        journal.populate().unwrap();
        let id = journal.id().unwrap().to_owned();
        drop(journal);
        let empty = "0".repeat(32);
        let path = fixture
            .active
            .state_dir
            .join("tailscale/transactions-v1")
            .join(format!("{empty}.json"));
        std::fs::write(&path, b"").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let inspections = released(&fixture);
        assert_eq!(inspections.len(), 2);
        for inspection in &inspections {
            assert_eq!(inspection.state, OriginalSources, "{}", inspection.id);
            assert!(inspection.can_discard_unpublished, "{}", inspection.id);
        }
        let held = std::fs::File::open(&path).unwrap();
        assert_eq!(
            unsafe { libc::flock(held.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        let inspections =
            inspect_all(&fixture.active.state_dir, &CancellationToken::new()).unwrap();
        assert!(
            inspections
                .iter()
                .any(|inspection| inspection.id == empty && inspection.state == InUse)
        );
        drop(held);
        for id in [&empty, &id] {
            assert!(
                discard_unpublished(&fixture.active.state_dir, id, &CancellationToken::new())
                    .unwrap()
            );
        }
        assert!(released(&fixture).is_empty());
        assert_eq!(std::fs::read_to_string(owner).unwrap(), original);
        drop(staged);
        drop(identity);
        storage.cleanup().unwrap();
    }

    #[tokio::test]
    async fn unpublished_discard_preserves_live_shared_changed_and_publishing_materials() {
        let fixture = Fixture::new();
        let (mut storage, identity, staged, plan, owner, original) =
            prepared_fixture(&fixture).await;
        let mut journal = PreparedPublication::create(
            &fixture.active.state_dir,
            &staged,
            identity.scope_digest(),
            &"1".repeat(32),
            &plan,
        )
        .unwrap();
        journal.populate().unwrap();
        let id = journal.id().unwrap().to_owned();
        assert!(
            !inspect_all(&fixture.active.state_dir, &CancellationToken::new()).unwrap()[0]
                .can_discard_unpublished
        );
        assert!(
            discard_unpublished(&fixture.active.state_dir, &id, &CancellationToken::new()).is_err()
        );
        let candidates = super::super::tests::stage_contents(&plan, false);
        let restores = super::super::tests::stage_contents(&plan, true);
        let files = super::super::files::SealedFiles::seal(&plan, &candidates).unwrap();
        let restore_files =
            super::super::files::SealedFiles::seal_restore(&plan, &restores).unwrap();
        journal
            .checkpoint_files(&"1".repeat(32), &plan, &files, &restore_files)
            .unwrap();
        journal.begin_file_publication(&"1".repeat(32)).unwrap();
        let path = fixture
            .active
            .state_dir
            .join("tailscale/transactions-v1")
            .join(format!("{id}.json"));
        let checkpointed = std::fs::read(&path).unwrap();
        drop(journal);
        let inspection = released(&fixture).remove(0);
        assert_eq!(
            inspection.state,
            EditorTailscaleJournalState::OriginalSources
        );
        assert!(!inspection.can_discard_unpublished);
        assert!(
            discard_unpublished(&fixture.active.state_dir, &id, &CancellationToken::new()).is_err()
        );
        assert_eq!(std::fs::read(&path).unwrap(), checkpointed);
        std::fs::remove_file(&path).unwrap();
        let mut journal = PreparedPublication::create(
            &fixture.active.state_dir,
            &staged,
            identity.scope_digest(),
            &"1".repeat(32),
            &plan,
        )
        .unwrap();
        journal.populate().unwrap();
        let id = journal.id().unwrap().to_owned();
        let path = fixture
            .active
            .state_dir
            .join("tailscale/transactions-v1")
            .join(format!("{id}.json"));
        let bytes = journal.bytes.clone();
        drop(journal);
        let mut other = PreparedPublication::create(
            &fixture.active.state_dir,
            &staged,
            identity.scope_digest(),
            &"2".repeat(32),
            &plan,
        )
        .unwrap();
        other.populate().unwrap();
        assert!(
            inspect_all(&fixture.active.state_dir, &CancellationToken::new())
                .unwrap()
                .iter()
                .all(|inspection| !inspection.can_discard_unpublished)
        );
        assert!(
            discard_unpublished(&fixture.active.state_dir, &id, &CancellationToken::new()).is_err()
        );
        other.discard().unwrap();
        assert!(
            inspect_all(&fixture.active.state_dir, &CancellationToken::new()).unwrap()[0]
                .can_discard_unpublished
        );
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        assert!(discard_unpublished(&fixture.active.state_dir, &id, &cancelled).is_err());
        std::fs::write(&owner, "# mock-external\n").unwrap();
        assert!(
            !inspect_all(&fixture.active.state_dir, &CancellationToken::new()).unwrap()[0]
                .can_discard_unpublished
        );
        assert!(
            discard_unpublished(&fixture.active.state_dir, &id, &CancellationToken::new()).is_err()
        );
        std::fs::write(&owner, &original).unwrap();
        let pending = fixture
            .active
            .state_dir
            .join("tailscale/pending-v1")
            .join(format!("{}.state", staged.id().unwrap()));
        std::fs::write(&pending, b"mock-changed-state").unwrap();
        assert!(
            !inspect_all(&fixture.active.state_dir, &CancellationToken::new()).unwrap()[0]
                .can_discard_unpublished
        );
        assert!(
            discard_unpublished(&fixture.active.state_dir, &id, &CancellationToken::new()).is_err()
        );
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        assert_eq!(std::fs::read(&pending).unwrap(), b"mock-changed-state");
        drop(staged);
        drop(identity);
        storage.cleanup().unwrap();
    }

    #[tokio::test]
    async fn restart_inspection_distinguishes_live_original_candidate_mixed_and_external_sources() {
        use EditorTailscaleJournalState::*;
        let fixture = Fixture::new();
        let (mut storage, identity, mut staged, mut plan, owner, original) =
            prepared_fixture(&fixture).await;
        let dependency = fixture.parent.join("Dependency.conf");
        std::fs::write(&dependency, "# mock-original\n").unwrap();
        plan.documents.push(crate::profile::PolicyFileEdit {
            path: dependency.clone(),
            original: "# mock-original\n".into(),
            source: "# mock-candidate\n".into(),
        });
        plan.fingerprints
            .push(crate::runtime::profile_file_management::fingerprint(&dependency, None).unwrap());
        plan.source_targets
            .push(crate::runtime::profile_source_edit::ProfileSourceTarget {
                path: dependency.clone(),
                target: dependency.clone(),
            });
        let alias = fixture.parent.join("Alias.conf");
        symlink(&owner, &alias).unwrap();
        plan.fingerprints
            .push(crate::runtime::profile_file_management::fingerprint(&alias, None).unwrap());
        plan.source_targets
            .push(crate::runtime::profile_source_edit::ProfileSourceTarget {
                path: alias,
                target: owner.clone(),
            });
        let mut journal = PreparedPublication::create(
            &fixture.active.state_dir,
            &staged,
            identity.scope_digest(),
            &"1".repeat(32),
            &plan,
        )
        .unwrap();
        journal.populate().unwrap();
        assert_eq!(held(&fixture), InUse);
        let id = journal.id().unwrap().to_owned();
        drop(journal);
        assert_eq!(state(&fixture), OriginalSources);
        std::fs::write(&owner, &plan.documents[0].source).unwrap();
        assert_eq!(state(&fixture), MixedSources);
        std::fs::write(&dependency, "# mock-candidate\n").unwrap();
        assert_eq!(state(&fixture), CandidateSourcesUnconfirmed);
        std::fs::write(&dependency, "# mock-foreign\n").unwrap();
        assert_eq!(state(&fixture), SourceChanged);
        std::fs::write(&owner, &original).unwrap();
        std::fs::write(&dependency, "# mock-original\n").unwrap();
        assert_eq!(state(&fixture), OriginalSources);
        let replacement = fixture.parent.join("Replacement.conf");
        std::fs::write(&replacement, &original).unwrap();
        std::fs::rename(replacement, &owner).unwrap();
        assert_eq!(state(&fixture), SourceChanged);
        let inspections =
            inspect_all(&fixture.active.state_dir, &CancellationToken::new()).unwrap();
        let summary = serde_json::to_string(&inspections).unwrap();
        for private in [
            "mock-private-state",
            "mock-tailnet",
            "Owner.conf",
            "control.example.test",
        ] {
            assert!(!summary.contains(private));
        }
        assert_eq!(inspections[0].id, id);
        assert!(
            !fixture
                .active
                .state_dir
                .join("tailscale/registry-v1")
                .exists()
        );
        staged.discard().unwrap();
        drop(identity);
        storage.cleanup().unwrap();
    }

    #[tokio::test]
    async fn restart_inspection_rejects_invalid_schema_and_preserves_all_journals() {
        use EditorTailscaleJournalState::*;
        let fixture = Fixture::new();
        let (mut storage, identity, mut staged, plan, _, _) = prepared_fixture(&fixture).await;
        let mut journal = PreparedPublication::create(
            &fixture.active.state_dir,
            &staged,
            identity.scope_digest(),
            &"1".repeat(32),
            &plan,
        )
        .unwrap();
        journal.populate().unwrap();
        let path = fixture
            .active
            .state_dir
            .join("tailscale/transactions-v1")
            .join(format!("{}.json", journal.id().unwrap()));
        let original = std::fs::read(&path).unwrap();
        drop(journal);
        let base: serde_json::Value = serde_json::from_slice(&original).unwrap();
        for mutation in [
            "version",
            "phase",
            "id",
            "extra",
            "stage-id",
            "alias",
            "alias-conflict",
            "root",
        ] {
            let mut record = base.clone();
            match mutation {
                "version" => record["version"] = 2.into(),
                "phase" => record["phase"] = "published".into(),
                "id" => record["id"] = "2".repeat(32).into(),
                "extra" => record["extra"] = true.into(),
                "stage-id" => record["staged"]["id"] = "../mock".into(),
                "alias" => {
                    let duplicate = record["sources"][0].clone();
                    record["sources"].as_array_mut().unwrap().push(duplicate);
                }
                "root" => record["profile_path"] = "relative.conf".into(),
                "alias-conflict" => {
                    let mut alias = record["sources"][0].clone();
                    alias["path"] = fixture
                        .parent
                        .join("Alias.conf")
                        .to_string_lossy()
                        .to_string()
                        .into();
                    alias["candidate_sha256"] = "0".repeat(64).into();
                    record["sources"].as_array_mut().unwrap().push(alias);
                }
                _ => unreachable!(),
            }
            let bytes = serde_json::to_vec(&record).unwrap();
            std::fs::write(&path, &bytes).unwrap();
            assert_eq!(state(&fixture), InvalidJournal, "accepted {mutation}");
            assert_eq!(std::fs::read(&path).unwrap(), bytes);
            staged.id().unwrap();
        }
        std::fs::write(&path, b"{mock-truncated").unwrap();
        assert_eq!(state(&fixture), InvalidJournal);
        std::fs::write(&path, &original).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(state(&fixture), InvalidJournal);
        staged.discard().unwrap();
        drop(identity);
        storage.cleanup().unwrap();
    }

    #[tokio::test]
    async fn restart_inspection_rejects_identity_changes_and_unsafe_storage_without_mutation() {
        use EditorTailscaleJournalState::*;
        let fixture = Fixture::new();
        let (mut storage, identity, mut staged, plan, _, _) = prepared_fixture(&fixture).await;
        let mut journal = PreparedPublication::create(
            &fixture.active.state_dir,
            &staged,
            identity.scope_digest(),
            &"1".repeat(32),
            &plan,
        )
        .unwrap();
        journal.populate().unwrap();
        let stage_path = fixture
            .active
            .state_dir
            .join("tailscale/pending-v1")
            .join(format!("{}.state", staged.id().unwrap()));
        drop(journal);
        std::fs::write(&stage_path, b"mock-foreign-state").unwrap();
        assert_eq!(state(&fixture), IdentityChanged);
        assert_eq!(std::fs::read(&stage_path).unwrap(), b"mock-foreign-state");
        std::fs::write(&stage_path, b"mock-private-state").unwrap();
        assert_eq!(state(&fixture), OriginalSources);
        let directory = fixture.active.state_dir.join("tailscale/transactions-v1");
        let held = fixture.parent.join("held-journals");
        std::fs::rename(&directory, &held).unwrap();
        symlink(&held, &directory).unwrap();
        assert!(inspect_all(&fixture.active.state_dir, &CancellationToken::new()).is_err());
        assert!(
            std::fs::symlink_metadata(&directory)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        assert!(inspect_all(&fixture.parent.join("missing"), &cancelled).is_err());
        staged.discard().unwrap();
        drop(identity);
        storage.cleanup().unwrap();
    }

    #[test]
    fn restart_inspection_rejects_excess_or_unexpected_journal_entries() {
        let fixture = Fixture::new();
        let directory = fixture.active.state_dir.join("tailscale/transactions-v1");
        crate::runtime::directories::ensure_private_directory(&directory).unwrap();
        let unexpected = directory.join("mock-unexpected-entry");
        std::fs::write(&unexpected, b"mock").unwrap();
        assert!(inspect_all(&fixture.active.state_dir, &CancellationToken::new()).is_err());
        assert!(unexpected.exists());
        std::fs::remove_file(unexpected).unwrap();
        for id in 0..33u128 {
            std::fs::write(directory.join(format!("{id:032x}.json")), b"mock").unwrap();
        }
        assert!(inspect_all(&fixture.active.state_dir, &CancellationToken::new()).is_err());
        assert_eq!(std::fs::read_dir(directory).unwrap().count(), 33);
    }

    #[tokio::test]
    async fn restart_inspection_keeps_new_and_failed_writes_in_use_until_owner_release() {
        let fixture = Fixture::new();
        let (mut storage, identity, mut staged, plan, _, _) = prepared_fixture(&fixture).await;
        let mut journal = PreparedPublication::create(
            &fixture.active.state_dir,
            &staged,
            identity.scope_digest(),
            &"1".repeat(32),
            &plan,
        )
        .unwrap();
        assert_eq!(held(&fixture), EditorTailscaleJournalState::InUse);
        assert_eq!(journal.file.metadata().unwrap().len(), 0);
        assert!(journal.id().is_err());
        journal.file = journal
            .anchors
            .last()
            .unwrap()
            .dir
            .open(&journal.name)
            .unwrap();
        released(&fixture);
        assert!(journal.populate().is_err());
        assert_eq!(held(&fixture), EditorTailscaleJournalState::InUse);
        drop(journal);
        // Released before its first write, the journal recorded nothing.
        assert_eq!(
            state(&fixture),
            EditorTailscaleJournalState::OriginalSources
        );
        assert!(released(&fixture)[0].can_discard_unpublished);
        staged.discard().unwrap();
        drop(identity);
        storage.cleanup().unwrap();
    }

    #[test]
    fn restart_inspection_budget_exhaustion_is_explicit() {
        let cancel = CancellationToken::new();
        let mut budget = Budget {
            remaining: 1,
            cancel: &cancel,
        };
        assert!(budget.consume(2).is_err());
        assert_eq!(budget.remaining, 0);
    }
}
