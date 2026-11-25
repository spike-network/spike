//! Restart inspection and explicit unpublished cleanup. Content matches never grant publication authority.

use super::{
    FileCheckpoint, MAX_JOURNAL_BYTES, PreparedRecord, PublishingRecord, RegistrationCheckpoint,
    RuntimeActivatedRecord, RuntimeActivationDecisionRecord, RuntimeCommitRecord, SaveOnlyRecord,
    SelectionExchangeRecord,
};
use crate::runtime::outbound::tailscale::publication::verify_journal_snapshot;
use crate::runtime::outbound::tailscale::registry::Anchor;
use anyhow::{Result, anyhow, ensure};
use sha2::{Digest, Sha256};
use spike_fs::private::{self as private_fs, Inspect as _, InspectAt as _, PrivateOpen as _, Stat};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Seek};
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

#[cfg(all(test, unix))]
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
    let before = file.stat()?;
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
    let after = file.stat()?;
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
    options.read(true).no_follow();
    let file = anchor.open_with(name, &options)?;
    let metadata = file.stat()?;
    ensure!(
        metadata.is_file()
            && metadata.uid() == private_fs::current_owner()
            && metadata.mode() & 0o077 == 0
            && metadata.nlink() == 1
            && metadata.len() <= limit,
        "Publication artifact is unsafe"
    );
    let named = anchor.stat_at(name)?;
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
    let root = anchors[0].stat()?;
    ensure!(
        [root.dev(), root.ino()] == guard.storage_inode,
        "Registration storage changed"
    );
    let registry = anchors[1]
        .child("registry-v1")?
        .ok_or_else(|| anyhow!("Registration registry missing"))?;
    // The journal lock is held, so an unfinished exchange belongs to a
    // transaction that is gone.
    #[cfg(windows)]
    if !crate::runtime::outbound::tailscale::registry::exchange_settled(&registry, &guard.scope) {
        let _writer = crate::runtime::outbound::tailscale::registry::lock_writer(&registry)?;
        crate::runtime::outbound::tailscale::registry::settle_exchange(&registry, &guard.scope)?;
    }
    let identities = anchors[1]
        .child("registered-v1")?
        .ok_or_else(|| anyhow!("Registered identities missing"))?;
    let identity = identities
        .child(&guard.identity)?
        .ok_or_else(|| anyhow!("Registered identity missing"))?;
    let verify_directory = || -> Result<()> {
        let metadata = identity.stat()?;
        ensure!(
            [metadata.dev(), metadata.ino()] == guard.directory_inode
                && metadata.mode() == guard.directory_mode,
            "Registered identity directory changed"
        );
        let mut count = 0;
        for entry in identity.entries()? {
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
    let mut verify_file =
        |anchor: &Anchor,
         name: &str,
         expected: &crate::runtime::outbound::tailscale::publication::registration::FileGuard,
         limit: u64|
         -> Result<()> {
            let mut file = private_file(anchor, name, limit)?;
            ensure!(
                file.stat()?.len() == expected.length,
                "Registration artifact length changed"
            );
            let (observed, _) = read(&mut file, limit, budget, false)?;
            let held = file.stat()?;
            let named = anchor.stat_at(name)?;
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
    let admitted = allow_saved && identity.is_entry_missing("spike-pending-publication");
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
            .stat_at(&public)
            .is_ok_and(|metadata| [metadata.dev(), metadata.ino()] == guard.candidate.inode);
    ensure!(!allow_saved || exchanged, "Saved public selection changed");
    // Version-1 journals also exist from the earlier public-record preparation.
    // Recognize that layout only through exact sealed artifact fingerprints.
    let private = match registry.stat_at(&pending) {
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
            registry.is_entry_missing(&public),
            "Public registration appeared"
        );
    } else if exchanged {
        ensure!(
            registry.is_entry_missing(&pending),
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
                .no_follow()
                .open(&source.target)?;
            let mut file = cap_std::fs::File::from_std(file);
            let (observed, _) = read(&mut file, 64 * 1024 * 1024, budget, false)?;
            let named = private_fs::stat_path(&source.target)?;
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
            private_fs::stat_path(path)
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
        .directory()
        .open(parent)?;
    let directory = cap_std::fs::Dir::from_std_file(directory);
    let verify_directory = || -> Result<()> {
        let observed = directory.stat()?;
        let reopened = std::fs::OpenOptions::new()
            .read(true)
            .directory()
            .open(parent)?;
        let reopened = cap_std::fs::Dir::from_std_file(reopened).stat()?;
        ensure!(
            [observed.dev(), observed.ino()] == guard.directory_inode
                && [reopened.dev(), reopened.ino()] == guard.directory_inode
                && observed.mode() == guard.directory_mode
                && reopened.mode() == guard.directory_mode
                && observed.uid() == private_fs::current_owner()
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
        && match directory.stat_at(target) {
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
    options.read(true).no_follow();
    let mut file = match directory.open_with(name, &options) {
        Ok(file) => file,
        Err(error) if discarding && !published && error.kind() == std::io::ErrorKind::NotFound => {
            if !staging_only {
                ensure!(
                    directory
                        .stat_at(target)
                        .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound),
                    "Creation target appeared during inspection"
                );
            }
            verify_directory()?;
            if remove {
                private_fs::sync_directory(&directory)?;
            }
            return Ok(None);
        }
        Err(error) => return Err(error.into()),
    };
    let verify_file = |metadata: Stat| -> Result<()> {
        ensure!(
            metadata.is_file()
                && [metadata.dev(), metadata.ino()] == guard.inode
                && metadata.mode() == guard.mode
                && metadata.uid() == private_fs::current_owner()
                && metadata.nlink() == 1
                && metadata.len() == guard.length
                && metadata.modified()? == guard.modified,
            "Creation candidate changed"
        );
        Ok(())
    };
    verify_file(file.stat()?)?;
    let observed = read(&mut file, 64 * 1024 * 1024, budget, false)?.0;
    ensure!(
        observed.inode == guard.inode && observed.sha256 == guard.sha256,
        "Creation contents changed"
    );
    verify_file(file.stat()?)?;
    verify_file(directory.stat_at(name)?)?;
    if !published && !staging_only {
        ensure!(
            directory
                .stat_at(target)
                .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound),
            "Creation target appeared during inspection"
        );
    }
    verify_directory()?;
    if remove {
        budget.consume(0)?;
        directory.remove_file(name)?;
        private_fs::sync_directory(&directory)?;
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

/// Classifies a journal and whether its preparation can be discarded under
/// one lock. A child spawned in between would share a reopened descriptor
/// until it execs and make a discardable preparation look otherwise.
fn inspect(
    anchors: &[Anchor],
    id: &str,
    budget: &mut Budget<'_>,
) -> Result<(EditorTailscaleJournalState, bool)> {
    use EditorTailscaleJournalState::*;
    let journal = &anchors[2];
    let name = format!("{id}.json");
    let Ok(mut file) = private_file(journal, &name, MAX_JOURNAL_BYTES as u64) else {
        return Ok((InvalidJournal, false));
    };
    if !private_fs::try_lock(&file) {
        let error = std::io::Error::last_os_error();
        return Ok((
            if error.kind() == std::io::ErrorKind::WouldBlock {
                InUse
            } else {
                InvalidJournal
            },
            false,
        ));
    }
    let state = classify(anchors, id, &mut file, budget)?;
    if state != OriginalSources {
        return Ok((state, false));
    }
    file.rewind()?;
    match discard_unpublished_in(anchors, id, budget, false, Some(file)) {
        Ok(value) => Ok((state, value)),
        Err(error) if budget.cancel.is_cancelled() || budget.remaining == 0 => Err(error),
        Err(_) => Ok((state, false)),
    }
}

fn classify(
    anchors: &[Anchor],
    id: &str,
    file: &mut cap_std::fs::File,
    budget: &mut Budget<'_>,
) -> Result<EditorTailscaleJournalState> {
    use EditorTailscaleJournalState::*;
    let journal = &anchors[2];
    let name = format!("{id}.json");
    // The creator populates its journal under this lock, so an empty one it no
    // longer holds was abandoned before recording any preparation.
    if file.stat().is_ok_and(|metadata| metadata.len() == 0) {
        return Ok(OriginalSources);
    }
    let (fingerprint, bytes) = match read(file, MAX_JOURNAL_BYTES as u64, budget, true) {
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
        if discarding && pending.is_entry_missing(format!("{}.state", record.staged.id)) {
            pending.verify()?;
            return Ok(());
        }
        let mut state = private_file(
            &pending,
            &format!("{}.state", record.staged.id),
            16 * 1024 * 1024,
        )?;
        ensure!(
            state.stat()?.len() == record.staged.length,
            "Pending identity changed"
        );
        let (observed, _) = read(&mut state, 16 * 1024 * 1024, budget, false)?;
        ensure!(
            observed.inode == record.staged.inode && observed.sha256 == record.staged.sha256,
            "Pending identity changed"
        );
        let named = pending.stat_at(format!("{}.state", record.staged.id))?;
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
        .directory()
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
    discard_unpublished_in(&anchors, id, &mut budget, true, None)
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
    locked: Option<cap_std::fs::File>,
) -> Result<bool> {
    let journal = &anchors[2];
    let name = format!("{id}.json");
    if journal.is_entry_missing(&name) {
        return Ok(false);
    }
    let mut file = match locked {
        Some(file) => file,
        None => {
            let file = private_file(journal, &name, MAX_JOURNAL_BYTES as u64)?;
            ensure!(private_fs::try_lock(&file), "Publication journal is in use");
            file
        }
    };
    let (observed, mut bytes) = read(&mut file, MAX_JOURNAL_BYTES as u64, budget, true)?;
    if bytes.is_empty() {
        // Abandoned before population: no source, staging file or identity
        // was ever bound to it.
        verify_journal_snapshot(
            anchors,
            &name,
            (observed.inode[0], observed.inode[1]),
            &bytes,
            0,
        )?;
        if execute {
            journal.remove_file(&name)?;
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
    for (index, entry) in journal.entries()?.enumerate() {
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
        if allow_absent && pending.is_entry_missing(&state_name) {
            pending.verify()?;
            return Ok(false);
        }
        let mut state = private_file(&pending, &state_name, 16 * 1024 * 1024)?;
        ensure!(
            state.stat()?.len() == record.staged.length,
            "Pending identity changed"
        );
        let (observed, _) = read(&mut state, 16 * 1024 * 1024, budget, false)?;
        ensure!(
            observed.inode == record.staged.inode && observed.sha256 == record.staged.sha256,
            "Pending identity changed"
        );
        let named = pending.stat_at(&state_name)?;
        ensure!(
            named.is_file() && [named.dev(), named.ino()] == observed.inode,
            "Pending identity name changed"
        );
        pending.verify()?;
        Ok(true)
    };
    verify_pending(budget, decoded.discarding)?;
    verify_journal_snapshot(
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
        options.append(true).no_follow();
        let mut writer = journal.open_with(&name, &options)?;
        let metadata = writer.stat()?;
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
    verify_journal_snapshot(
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
        pending.remove_file(&state_name)?;
    }
    // Complete directory durability even when a prior attempt already removed the state.
    pending.sync()?;
    verify_journal_snapshot(
        anchors,
        &name,
        (observed.inode[0], observed.inode[1]),
        &bytes,
        bytes.len(),
    )?;
    journal.remove_file(&name)?;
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
    for entry in journal.entries()? {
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
            let (state, can_discard_unpublished) = inspect(&anchors, &id, &mut budget)?;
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

#[cfg(all(test, unix))]
mod tests;
