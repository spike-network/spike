//! Pin native-publisher candidate and restore inodes before source changes.
//! Receipts validate files only; they do not authorize identity publication.

use crate::profile_source_edit::{
    ProfileSourceEditPhase, PublishedProfileSource, verify_profile_source_edit,
};
use crate::section::preview::EditorProxyKeystoreEditPlan;
use anyhow::{Result, anyhow, ensure};
use cap_std::fs::Dir;
use sha2::{Digest, Sha256};
use spike_fs::private::{self as private_fs, Inspect as _, InspectAt as _, PrivateOpen as _, Stat};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

pub(crate) trait FilePlan: serde::Serialize {
    fn documents(&self) -> &[crate::profile::PolicyFileEdit];
    fn fingerprints(&self) -> &[crate::file::management::ProfileFileFingerprint];
    fn source_targets(&self) -> &[crate::profile_source_edit::ProfileSourceTarget];
}

impl FilePlan for EditorProxyKeystoreEditPlan {
    fn documents(&self) -> &[crate::profile::PolicyFileEdit] {
        &self.documents
    }

    fn fingerprints(&self) -> &[crate::file::management::ProfileFileFingerprint] {
        &self.fingerprints
    }

    fn source_targets(&self) -> &[crate::profile_source_edit::ProfileSourceTarget] {
        &self.source_targets
    }
}

impl FilePlan for crate::unlink::transaction::CopyReplacementFilePlan<'_> {
    fn documents(&self) -> &[crate::profile::PolicyFileEdit] {
        self.documents()
    }

    fn fingerprints(&self) -> &[crate::file::management::ProfileFileFingerprint] {
        self.fingerprints()
    }

    fn source_targets(&self) -> &[crate::profile_source_edit::ProfileSourceTarget] {
        self.source_targets()
    }
}

#[doc(hidden)]
#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EditorTailscaleCandidateFile {
    pub target: PathBuf,
    pub path: PathBuf,
}

struct Directory {
    path: PathBuf,
    dir: Dir,
    inode: [u64; 2],
    mode: u32,
}

impl Directory {
    fn open(path: &Path) -> Result<Self> {
        ensure!(
            path.is_absolute() && path.canonicalize()? == path,
            "Candidate directory is not physical"
        );
        let file = std::fs::OpenOptions::new()
            .read(true)
            .directory()
            .open(path)?;
        let dir = Dir::from_std_file(file);
        let metadata = dir.stat()?;
        ensure!(
            metadata.is_dir()
                && metadata.uid() == private_fs::current_owner()
                && metadata.mode() & 0o022 == 0,
            "Candidate directory is not safely owned"
        );
        Ok(Self {
            path: path.to_owned(),
            dir,
            inode: [metadata.dev(), metadata.ino()],
            mode: metadata.mode(),
        })
    }

    fn verify(&self) -> Result<()> {
        let observed = Self::open(&self.path)?;
        ensure!(
            self.inode == observed.inode && self.mode == observed.mode,
            "Candidate directory changed"
        );
        Ok(())
    }
}

pub(super) struct Candidate {
    target: PathBuf,
    name: OsString,
    directory: Directory,
    file: cap_std::fs::File,
    inode: [u64; 2],
    length: u64,
    modified: SystemTime,
    mode: u32,
    digest: [u8; 32],
    original_mode: u32,
}

fn file_options() -> cap_std::fs::OpenOptions {
    let mut options = cap_std::fs::OpenOptions::new();
    options.read(true).no_follow();
    options
}

impl Candidate {
    pub(super) fn sync(&self) -> Result<()> {
        self.file
            .sync_all()
            .map_err(|_| anyhow!("Sync sealed file failed"))?;
        self.directory.verify()?;
        private_fs::sync_directory(&self.directory.dir)
            .map_err(|_| anyhow!("Sync candidate directory failed"))?;
        self.directory.verify()
    }

    pub(super) fn creation_checkpoint(&self) -> Result<super::SealedCreationGuard> {
        self.verify_creation_staged()?;
        self.sync()?;
        self.verify_creation_staged()?;
        Ok(self.creation_guard())
    }

    fn creation_guard(&self) -> super::SealedCreationGuard {
        super::SealedCreationGuard {
            target: self.target.clone(),
            path: self.directory.path.join(&self.name),
            directory_inode: self.directory.inode,
            directory_mode: self.directory.mode,
            inode: self.inode,
            length: self.length,
            modified: self.modified,
            mode: self.mode,
            sha256: hex::encode(self.digest),
        }
    }

    pub(super) fn verify_creation_checkpoint(
        &self,
        expected: &super::SealedCreationGuard,
    ) -> Result<()> {
        self.verify_creation_staged()?;
        ensure!(
            self.creation_guard() == *expected,
            "Creation checkpoint changed"
        );
        Ok(())
    }

    pub(super) fn seal_creation(target: &Path, path: &Path, source: &str) -> Result<Self> {
        ensure!(
            path.is_absolute() && path.parent() == target.parent() && path != target,
            "Creation candidate must be separate in the target directory"
        );
        let directory = Directory::open(
            target
                .parent()
                .ok_or_else(|| anyhow!("Creation target is invalid"))?,
        )?;
        let name = path
            .file_name()
            .ok_or_else(|| anyhow!("Creation candidate name is invalid"))?
            .to_owned();
        let file = directory.dir.open_with(&name, &file_options())?;
        let metadata = file.stat()?;
        let candidate = Self {
            target: target.into(),
            name,
            directory,
            file,
            inode: [metadata.dev(), metadata.ino()],
            length: source.len() as u64,
            modified: metadata.modified()?,
            mode: metadata.mode(),
            digest: Sha256::digest(source.as_bytes()).into(),
            original_mode: metadata.mode(),
        };
        candidate.verify_creation_absent()?;
        candidate.verify_at(&candidate.name, false)?;
        Ok(candidate)
    }

    pub(super) fn inode(&self) -> [u64; 2] {
        self.inode
    }

    pub(super) fn verify_creation_absent(&self) -> Result<()> {
        self.directory.verify()?;
        ensure!(
            self.directory
                .dir
                .stat_at(self.target.file_name().expect("physical target"))
                .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound),
            "Creation target exists or is unavailable"
        );
        Ok(())
    }

    pub(super) fn verify_creation_staged(&self) -> Result<()> {
        self.verify_creation_absent()?;
        self.verify_at(&self.name, false)?;
        self.verify_creation_absent()
    }

    pub(super) fn verify_creation_published(&self) -> Result<PublishedProfileSource> {
        self.verify_at(self.target.file_name().expect("physical target"), false)?;
        Ok(PublishedProfileSource {
            path: self.target.clone(),
            identity: self.inode,
        })
    }

    pub(super) fn creation_is_published(&self) -> Result<bool> {
        self.directory.verify()?;
        let name = self.target.file_name().expect("physical target");
        match self.directory.dir.stat_at(name) {
            Ok(metadata) => {
                ensure!(
                    self.safe(&metadata, false),
                    "Creation target has an unowned identity"
                );
                Ok(true)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                ensure!(
                    self.safe(&self.file.stat()?, false)
                        && self.safe(&self.directory.dir.stat_at(&self.name)?, false),
                    "Creation staging identity changed"
                );
                Ok(false)
            }
            Err(error) => Err(error.into()),
        }
    }

    fn safe(&self, metadata: &Stat, published: bool) -> bool {
        metadata.is_file()
            && [metadata.dev(), metadata.ino()] == self.inode
            && metadata.uid() == private_fs::current_owner()
            && metadata.nlink() == 1
            && (metadata.mode() == self.mode || published && metadata.mode() == self.original_mode)
            && (published || metadata.mode() & 0o077 == 0)
            && metadata.len() == self.length
            && metadata.modified().ok() == Some(self.modified)
    }

    fn verify_original_mode(&self) -> Result<()> {
        self.directory.verify()?;
        let name = self
            .target
            .file_name()
            .ok_or_else(|| anyhow!("Candidate target is invalid"))?;
        ensure!(
            self.directory.dir.stat_at(name)?.mode() == self.original_mode,
            "Original source permissions changed"
        );
        Ok(())
    }

    fn verify_at(&self, name: &std::ffi::OsStr, published: bool) -> Result<()> {
        self.directory.verify()?;
        ensure!(
            self.safe(&self.file.stat()?, published),
            "Candidate handle changed"
        );
        let mut observed = self.directory.dir.open_with(name, &file_options())?;
        ensure!(
            self.safe(&observed.stat()?, published),
            "Candidate file identity changed"
        );
        let mut digest = Sha256::new();
        let mut remaining = self.length;
        let mut buffer = [0u8; 8192];
        loop {
            let count = observed.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            remaining = remaining
                .checked_sub(count as u64)
                .ok_or_else(|| anyhow!("Candidate file grew during verification"))?;
            digest.update(&buffer[..count]);
        }
        ensure!(
            remaining == 0
                && <[u8; 32]>::from(digest.finalize()) == self.digest
                && self.safe(&observed.stat()?, published)
                && self.safe(&self.file.stat()?, published)
                && self.safe(&self.directory.dir.stat_at(name)?, published),
            "Candidate file contents or ownership changed"
        );
        self.directory.verify()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Contents {
    Candidate,
    Original,
}

/// Retained descriptors prevent inode reuse from impersonating this receipt.
/// No file is created, moved, removed or automatically adopted by this owner.
pub(crate) struct SealedFiles {
    files: Vec<Candidate>,
    inputs: BTreeMap<PathBuf, PathBuf>,
    plan_digest: [u8; 32],
    contents: Contents,
}

impl SealedFiles {
    pub(crate) fn verify_staging_only(&self, plan: &impl FilePlan) -> Result<()> {
        ensure!(
            Self::digest(plan)? == self.plan_digest,
            "Sealed save plan changed"
        );
        for file in &self.files {
            file.verify_at(&file.name, false)?;
        }
        Ok(())
    }

    /// Observe an entire batch containing only original sources or pinned
    /// candidates. Incomplete batches are not valid activation candidates.
    pub(crate) fn verify_progress(&self, plan: &impl FilePlan) -> Result<bool> {
        for _ in 0..=self.files.len() {
            let before = self.progress_count(plan)?;
            match self.verify_progress_snapshot(plan) {
                Ok(complete) => return Ok(complete),
                Err(error) => {
                    if self.progress_count(plan)? <= before {
                        return Err(error);
                    }
                }
            }
        }
        Err(anyhow!("File publication did not settle"))
    }

    /// Detect only forward moves among already-owned inodes. This does not
    /// verify bodies and cannot by itself authorize publication or activation.
    pub(crate) fn progress_count(&self, plan: &impl FilePlan) -> Result<usize> {
        ensure!(
            self.contents == Contents::Candidate,
            "Invalid publication role"
        );
        let mut count = 0;
        for file in &self.files {
            file.directory.verify()?;
            let metadata = file
                .directory
                .dir
                .stat_at(file.target.file_name().expect("physical target"))?;
            let inode = [metadata.dev(), metadata.ino()];
            if inode == file.inode {
                ensure!(file.safe(&metadata, true), "Published metadata changed");
                count += 1;
            } else {
                ensure!(
                    metadata.is_file()
                        && metadata.mode() == file.original_mode
                        && plan
                            .fingerprints()
                            .iter()
                            .find(|source| source.path == file.target)
                            .and_then(|source| source.identity)
                            == Some(inode),
                    "Publication target has an unowned identity"
                );
            }
        }
        Ok(count)
    }

    fn verify_progress_snapshot(&self, plan: &impl FilePlan) -> Result<bool> {
        ensure!(
            self.contents == Contents::Candidate && Self::digest(plan)? == self.plan_digest,
            "Publication progress plan changed"
        );
        let mut documents = plan.documents().to_vec();
        let mut published = Vec::new();
        for file in &self.files {
            let name = file
                .target
                .file_name()
                .ok_or_else(|| anyhow!("Publication target is invalid"))?;
            let observed = file.directory.dir.stat_at(name)?;
            if [observed.dev(), observed.ino()] == file.inode {
                file.verify_at(name, true)?;
                published.push(PublishedProfileSource {
                    path: file.target.clone(),
                    identity: file.inode,
                });
            } else {
                file.verify_original_mode()?;
                file.verify_at(&file.name, false)?;
                let document = documents
                    .iter_mut()
                    .find(|doc| doc.path == file.target)
                    .ok_or_else(|| anyhow!("Publication document is unavailable"))?;
                document.source = document.original.clone();
            }
        }
        verify_profile_source_edit(
            &documents,
            plan.fingerprints(),
            plan.source_targets(),
            ProfileSourceEditPhase::Published(&published),
        )?;
        for file in &self.files {
            if published.iter().any(|source| source.path == file.target) {
                file.verify_at(file.target.file_name().expect("physical target"), true)?;
            } else {
                file.verify_original_mode()?;
                file.verify_at(&file.name, false)?;
            }
        }
        verify_profile_source_edit(
            &documents,
            plan.fingerprints(),
            plan.source_targets(),
            ProfileSourceEditPhase::Published(&published),
        )?;
        Ok(published.len() == self.files.len())
    }

    pub(super) fn checkpoint_guards(
        &self,
        plan: &impl FilePlan,
        restore: bool,
    ) -> Result<Vec<super::SealedFileGuard>> {
        ensure!(
            self.contents
                == if restore {
                    Contents::Original
                } else {
                    Contents::Candidate
                },
            "File checkpoint role changed"
        );
        self.verify_staged(plan)?;
        self.sync_files()?;
        self.verify_staged(plan)?;
        Ok(self
            .files
            .iter()
            .map(|file| super::SealedFileGuard {
                target: file.target.clone(),
                path: file.directory.path.join(&file.name),
                directory_inode: file.directory.inode,
                directory_mode: file.directory.mode,
                inode: file.inode,
                length: file.length,
                modified: file.modified,
                mode: file.mode,
                original_mode: file.original_mode,
                sha256: hex::encode(file.digest),
            })
            .collect())
    }

    fn sync_files(&self) -> Result<()> {
        for file in &self.files {
            file.sync()?;
        }
        Ok(())
    }

    pub(super) fn sync_published_sources(&self, plan: &impl FilePlan) -> Result<()> {
        self.published_sources(plan)?;
        self.sync_files()?;
        self.published_sources(plan)?;
        Ok(())
    }

    pub(crate) fn seal(
        plan: &impl FilePlan,
        inputs: &[EditorTailscaleCandidateFile],
    ) -> Result<Self> {
        Self::seal_with(plan, inputs, Contents::Candidate)
    }

    pub(crate) fn seal_restore(
        plan: &impl FilePlan,
        inputs: &[EditorTailscaleCandidateFile],
    ) -> Result<Self> {
        Self::seal_with(plan, inputs, Contents::Original)
    }

    fn seal_with(
        plan: &impl FilePlan,
        inputs: &[EditorTailscaleCandidateFile],
        contents: Contents,
    ) -> Result<Self> {
        ensure!(
            inputs.len() <= 256,
            "Candidate file count exceeds the limit"
        );
        verify_profile_source_edit(
            plan.documents(),
            plan.fingerprints(),
            plan.source_targets(),
            ProfileSourceEditPhase::Original,
        )?;
        let changed: BTreeMap<_, _> = plan
            .documents()
            .iter()
            .filter(|document| document.original != document.source)
            .map(|document| (document.path.clone(), document))
            .collect();
        let mapping: BTreeMap<_, _> = inputs
            .iter()
            .map(|input| (input.target.clone(), input.path.clone()))
            .collect();
        ensure!(
            mapping.len() == inputs.len() && mapping.keys().eq(changed.keys()),
            "Candidate files do not match the changed documents"
        );
        let mut paths = BTreeSet::new();
        let original_inodes: BTreeSet<_> = plan
            .fingerprints()
            .iter()
            .filter_map(|file| file.identity)
            .collect();
        let original_paths: BTreeSet<_> = plan
            .source_targets()
            .iter()
            .flat_map(|source| [&source.path, &source.target])
            .collect();
        let mut inodes = BTreeSet::new();
        let mut files = Vec::new();
        for (target, path) in &mapping {
            ensure!(
                path.is_absolute()
                    && path.parent() == target.parent()
                    && path != target
                    && !original_paths.contains(path)
                    && paths.insert(path),
                "Candidate file must be separate from sources in the target directory"
            );
            let directory = Directory::open(
                target
                    .parent()
                    .ok_or_else(|| anyhow!("Candidate target is invalid"))?,
            )?;
            let name = path
                .file_name()
                .ok_or_else(|| anyhow!("Candidate file name is invalid"))?
                .to_owned();
            let file = directory.dir.open_with(&name, &file_options())?;
            let metadata = file.stat()?;
            let inode = [metadata.dev(), metadata.ino()];
            ensure!(
                !original_inodes.contains(&inode) && inodes.insert(inode),
                "Candidate file aliases an original or another candidate"
            );
            let document = changed[target];
            let original = directory.dir.stat_at(
                target
                    .file_name()
                    .ok_or_else(|| anyhow!("Candidate target is invalid"))?,
            )?;
            ensure!(
                original.is_file()
                    && plan
                        .fingerprints()
                        .iter()
                        .find(|file| file.path == *target)
                        .and_then(|file| file.identity)
                        == Some([original.dev(), original.ino()]),
                "Original source identity changed"
            );
            let candidate = Candidate {
                target: target.clone(),
                name,
                directory,
                file,
                inode,
                length: match contents {
                    Contents::Candidate => document.source.len(),
                    Contents::Original => document.original.len(),
                } as u64,
                modified: metadata.modified()?,
                mode: metadata.mode(),
                digest: Sha256::digest(match contents {
                    Contents::Candidate => document.source.as_bytes(),
                    Contents::Original => document.original.as_bytes(),
                })
                .into(),
                original_mode: original.mode(),
            };
            candidate.verify_at(&candidate.name, false)?;
            files.push(candidate);
        }
        let result = Self {
            files,
            inputs: mapping,
            plan_digest: Self::digest(plan)?,
            contents,
        };
        result.verify_staged(plan)?;
        Ok(result)
    }

    fn digest(plan: &impl FilePlan) -> Result<[u8; 32]> {
        Ok(Sha256::digest(serde_json::to_vec(plan)?).into())
    }

    pub(crate) fn matches_inputs(&self, inputs: &[EditorTailscaleCandidateFile]) -> bool {
        inputs.len() == self.inputs.len()
            && inputs
                .iter()
                .all(|input| self.inputs.get(&input.target) == Some(&input.path))
            && inputs
                .iter()
                .map(|input| &input.target)
                .collect::<BTreeSet<_>>()
                .len()
                == inputs.len()
    }

    pub(crate) fn verify_staged(&self, plan: &impl FilePlan) -> Result<()> {
        ensure!(
            Self::digest(plan)? == self.plan_digest,
            "Candidate save plan changed"
        );
        verify_profile_source_edit(
            plan.documents(),
            plan.fingerprints(),
            plan.source_targets(),
            ProfileSourceEditPhase::Original,
        )?;
        for file in &self.files {
            file.verify_original_mode()?;
            file.verify_at(&file.name, false)?;
        }
        verify_profile_source_edit(
            plan.documents(),
            plan.fingerprints(),
            plan.source_targets(),
            ProfileSourceEditPhase::Original,
        )?;
        for file in &self.files {
            file.verify_original_mode()?;
        }
        Ok(())
    }

    pub(crate) fn published_sources(
        &self,
        plan: &impl FilePlan,
    ) -> Result<Vec<PublishedProfileSource>> {
        ensure!(
            self.contents == Contents::Candidate,
            "Restore files are not candidate publication proof"
        );
        self.written_sources(plan)
    }

    pub(crate) fn restored_sources(
        &self,
        plan: &impl FilePlan,
    ) -> Result<Vec<PublishedProfileSource>> {
        ensure!(
            self.contents == Contents::Original,
            "Candidate files are not restoration proof"
        );
        self.written_sources(plan)
    }

    fn written_sources(&self, plan: &impl FilePlan) -> Result<Vec<PublishedProfileSource>> {
        ensure!(
            Self::digest(plan)? == self.plan_digest,
            "Candidate save plan changed"
        );
        let identities: Vec<_> = self
            .files
            .iter()
            .map(|file| PublishedProfileSource {
                path: file.target.clone(),
                identity: file.inode,
            })
            .collect();
        let verify = || -> Result<()> {
            for file in &self.files {
                file.verify_at(
                    file.target
                        .file_name()
                        .ok_or_else(|| anyhow!("Candidate target is invalid"))?,
                    true,
                )?;
            }
            verify_profile_source_edit(
                plan.documents(),
                plan.fingerprints(),
                plan.source_targets(),
                match self.contents {
                    Contents::Candidate => ProfileSourceEditPhase::Published(&identities),
                    Contents::Original => ProfileSourceEditPhase::Restored(&identities),
                },
            )
        };
        verify()?;
        verify()?;
        Ok(identities)
    }
}

#[cfg(all(test, unix))]
pub(super) mod tests {
    use super::*;
    use crate::file::management::fingerprint;
    use crate::profile_source_edit::ProfileSourceTarget;
    use crate::runtime::editor_storage::fixtures::Fixture;
    use crate::tailscale::publication::tests::prepared_fixture;
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt, symlink};

    async fn plan(fixture: &Fixture) -> EditorProxyKeystoreEditPlan {
        let (mut storage, identity, mut staged, plan, _, _) = prepared_fixture(fixture).await;
        staged.discard().unwrap();
        drop(staged);
        drop(identity);
        storage.cleanup().unwrap();
        plan
    }

    fn stage(plan: &EditorProxyKeystoreEditPlan) -> Vec<EditorTailscaleCandidateFile> {
        stage_contents(plan, false)
    }

    pub(crate) fn stage_contents(
        plan: &EditorProxyKeystoreEditPlan,
        restore: bool,
    ) -> Vec<EditorTailscaleCandidateFile> {
        plan.documents
            .iter()
            .filter(|document| document.original != document.source)
            .map(|document| {
                let path = document
                    .path
                    .with_file_name(format!(".mock-candidate-{:032x}", rand::random::<u128>()));
                let mut file = std::fs::OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .mode(0o600)
                    .open(&path)
                    .unwrap();
                file.write_all(if restore {
                    document.original.as_bytes()
                } else {
                    document.source.as_bytes()
                })
                .unwrap();
                file.sync_all().unwrap();
                EditorTailscaleCandidateFile {
                    target: document.path.clone(),
                    path,
                }
            })
            .collect()
    }

    #[tokio::test]
    async fn restore_file_receipt_requires_presealed_original_inodes_and_role() {
        let fixture = Fixture::new();
        let plan = plan(&fixture).await;
        let candidates = stage(&plan);
        let backups = stage_contents(&plan, true);
        let candidate = SealedFiles::seal(&plan, &candidates).unwrap();
        let restore = SealedFiles::seal_restore(&plan, &backups).unwrap();
        restore.verify_staged(&plan).unwrap();
        assert!(candidate.restored_sources(&plan).is_err());
        assert!(restore.published_sources(&plan).is_err());
        assert!(SealedFiles::seal_restore(&plan, &candidates).is_err());
        assert!(SealedFiles::seal(&plan, &backups).is_err());
        std::fs::rename(&candidates[0].path, &candidates[0].target).unwrap();
        candidate.published_sources(&plan).unwrap();
        assert!(restore.restored_sources(&plan).is_err());
        assert!(SealedFiles::seal_restore(&plan, &backups).is_err());
        let foreign = backups[0].path.with_extension("foreign");
        std::fs::write(&foreign, &plan.documents[0].original).unwrap();
        std::fs::set_permissions(&foreign, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::rename(&foreign, &backups[0].target).unwrap();
        assert!(restore.restored_sources(&plan).is_err());
        std::fs::rename(&backups[0].path, &backups[0].target).unwrap();
        let identities = restore.restored_sources(&plan).unwrap();
        assert_eq!(identities.len(), 1);
        assert!(restore.verify_staged(&plan).is_err());
        assert_eq!(
            std::fs::read_to_string(&backups[0].target).unwrap(),
            plan.documents[0].original
        );
    }

    #[tokio::test]
    async fn restore_file_receipt_requires_the_whole_batch_and_unchanged_dependencies() {
        let fixture = Fixture::new();
        let mut plan = plan(&fixture).await;
        let extra = fixture.parent.join("Extra.conf");
        let dependency = fixture.parent.join("Dependency.conf");
        std::fs::write(&extra, "# mock before\n").unwrap();
        std::fs::write(&dependency, "# mock dependency\n").unwrap();
        plan.documents.push(crate::profile::PolicyFileEdit {
            path: extra.clone(),
            original: "# mock before\n".into(),
            source: "# mock after\n".into(),
        });
        for path in [&extra, &dependency] {
            plan.fingerprints.push(fingerprint(path, None).unwrap());
            plan.source_targets.push(ProfileSourceTarget {
                path: path.clone(),
                target: path.clone(),
            });
        }
        let inputs = stage_contents(&plan, true);
        let restore = SealedFiles::seal_restore(&plan, &inputs).unwrap();
        for doc in &plan.documents {
            std::fs::write(&doc.path, &doc.source).unwrap();
        }
        std::fs::rename(&inputs[0].path, &inputs[0].target).unwrap();
        assert!(restore.restored_sources(&plan).is_err());
        std::fs::rename(&inputs[1].path, &inputs[1].target).unwrap();
        restore.restored_sources(&plan).unwrap();
        std::fs::write(&dependency, "# mock changed\n").unwrap();
        assert!(restore.restored_sources(&plan).is_err());
        std::fs::write(&dependency, "# mock dependency\n").unwrap();
        restore.restored_sources(&plan).unwrap();
        std::fs::set_permissions(&inputs[0].target, std::fs::Permissions::from_mode(0o666))
            .unwrap();
        assert!(restore.restored_sources(&plan).is_err());
    }

    #[tokio::test]
    async fn candidate_file_receipt_requires_the_pinned_inode_not_candidate_bytes() {
        let fixture = Fixture::new();
        let plan = plan(&fixture).await;
        let input = stage(&plan);
        let receipt = SealedFiles::seal(&plan, &input).unwrap();
        assert!(receipt.matches_inputs(&input));
        receipt.verify_staged(&plan).unwrap();
        assert!(receipt.published_sources(&plan).is_err());
        // In-place writes keep the old source inode, not the sealed candidate.
        std::fs::write(&input[0].target, &plan.documents[0].source).unwrap();
        assert!(receipt.published_sources(&plan).is_err());
        assert!(receipt.verify_progress(&plan).is_err());
        std::fs::rename(&input[0].path, &input[0].target).unwrap();
        assert!(receipt.verify_staged(&plan).is_err());
        let sources = receipt.published_sources(&plan).unwrap();
        assert_eq!(sources.len(), 1);
        assert_eq!(
            sources[0].identity,
            fingerprint(&input[0].target, None)
                .unwrap()
                .identity
                .unwrap()
        );
        let foreign = input[0].path.with_extension("foreign");
        std::fs::write(&foreign, &plan.documents[0].source).unwrap();
        std::fs::set_permissions(&foreign, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::rename(&foreign, &input[0].target).unwrap();
        assert!(receipt.published_sources(&plan).is_err());
        assert!(receipt.verify_progress(&plan).is_err());
        assert_eq!(
            std::fs::read_to_string(&input[0].target).unwrap(),
            plan.documents[0].source
        );
    }

    #[tokio::test]
    async fn candidate_file_receipt_rejects_mapping_and_original_source_changes() {
        let fixture = Fixture::new();
        let mut plan = plan(&fixture).await;
        let input = stage(&plan);
        let original = std::fs::read(&input[0].target).unwrap();
        for invalid in [
            vec![],
            vec![input[0].clone(), input[0].clone()],
            vec![EditorTailscaleCandidateFile {
                target: input[0].target.with_extension("unknown"),
                path: input[0].path.clone(),
            }],
            vec![EditorTailscaleCandidateFile {
                target: input[0].target.clone(),
                path: input[0].target.clone(),
            }],
            vec![EditorTailscaleCandidateFile {
                target: input[0].target.clone(),
                path: fixture.active.cache_dir.join("not-a-sibling"),
            }],
        ] {
            assert!(SealedFiles::seal(&plan, &invalid).is_err());
            assert_eq!(std::fs::read(&input[0].target).unwrap(), original);
            assert!(input[0].path.exists());
        }
        let receipt = SealedFiles::seal(&plan, &input).unwrap();
        plan.acknowledge_shared_references = !plan.acknowledge_shared_references;
        assert!(receipt.verify_staged(&plan).is_err());
        assert!(receipt.published_sources(&plan).is_err());
        plan.acknowledge_shared_references = !plan.acknowledge_shared_references;
        std::fs::write(&input[0].target, b"# mock external source\n").unwrap();
        assert!(SealedFiles::seal(&plan, &input).is_err());
        assert!(receipt.verify_staged(&plan).is_err());
        assert_eq!(
            std::fs::read(&input[0].target).unwrap(),
            b"# mock external source\n"
        );
    }

    #[tokio::test]
    async fn candidate_file_receipt_rejects_unsafe_or_replaced_staged_files_without_mutation() {
        for alteration in [
            "symlink",
            "hardlink",
            "permissions",
            "content",
            "replacement",
            "original-alias",
        ] {
            let fixture = Fixture::new();
            let plan = plan(&fixture).await;
            let input = stage(&plan);
            let receipt = SealedFiles::seal(&plan, &input).unwrap();
            let path = &input[0].path;
            match alteration {
                "symlink" => {
                    std::fs::remove_file(path).unwrap();
                    symlink(&input[0].target, path).unwrap();
                }
                "hardlink" => {
                    std::fs::hard_link(path, path.with_extension("alias")).unwrap();
                }
                "permissions" => {
                    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
                }
                "content" => {
                    std::fs::write(path, b"mock external candidate").unwrap();
                }
                "replacement" => {
                    let replacement = path.with_extension("replacement");
                    std::fs::write(&replacement, &plan.documents[0].source).unwrap();
                    std::fs::set_permissions(&replacement, std::fs::Permissions::from_mode(0o600))
                        .unwrap();
                    std::fs::rename(replacement, path).unwrap();
                }
                "original-alias" => {
                    std::fs::remove_file(path).unwrap();
                    std::fs::hard_link(&input[0].target, path).unwrap();
                }
                _ => unreachable!(),
            }
            let metadata = std::fs::symlink_metadata(path).unwrap();
            assert!(receipt.verify_staged(&plan).is_err());
            if alteration != "replacement" {
                assert!(SealedFiles::seal(&plan, &input).is_err());
            }
            let after = std::fs::symlink_metadata(path).unwrap();
            use std::os::unix::fs::MetadataExt as _;
            assert_eq!(
                (metadata.dev(), metadata.ino(), metadata.mode()),
                (after.dev(), after.ino(), after.mode())
            );
            assert_eq!(
                std::fs::read_to_string(&input[0].target).unwrap(),
                plan.documents[0].original
            );
        }
    }

    #[tokio::test]
    async fn candidate_file_receipt_verifies_the_whole_batch_and_logical_aliases() {
        let fixture = Fixture::new();
        let mut plan = plan(&fixture).await;
        let extra = fixture.parent.join("Extra.conf");
        let dependency = fixture.parent.join("Dependency.conf");
        std::fs::write(&extra, "# mock before\n").unwrap();
        std::fs::write(&dependency, "# mock dependency\n").unwrap();
        plan.documents.push(crate::profile::PolicyFileEdit {
            path: extra.clone(),
            original: "# mock before\n".into(),
            source: "# mock after\n".into(),
        });
        for path in [&extra, &dependency] {
            plan.fingerprints.push(fingerprint(path, None).unwrap());
            plan.source_targets.push(ProfileSourceTarget {
                path: path.clone(),
                target: path.clone(),
            });
        }
        let alias = fixture.parent.join("Alias.conf");
        symlink(&plan.documents[0].path, &alias).unwrap();
        plan.fingerprints.push(fingerprint(&alias, None).unwrap());
        plan.source_targets.push(ProfileSourceTarget {
            path: alias.clone(),
            target: plan.documents[0].path.clone(),
        });
        let mut input = stage(&plan);
        input.reverse();
        let receipt = SealedFiles::seal(&plan, &input).unwrap();
        receipt.verify_staged(&plan).unwrap();
        assert!(!receipt.verify_progress(&plan).unwrap());
        std::fs::rename(&input[0].path, &input[0].target).unwrap();
        assert!(receipt.published_sources(&plan).is_err());
        assert!(!receipt.verify_progress(&plan).unwrap());
        std::fs::rename(&input[1].path, &input[1].target).unwrap();
        assert_eq!(receipt.published_sources(&plan).unwrap().len(), 2);
        assert!(receipt.verify_progress(&plan).unwrap());
        std::fs::write(&dependency, "# mock external dependency\n").unwrap();
        assert!(receipt.published_sources(&plan).is_err());
        assert!(receipt.verify_progress(&plan).is_err());
        std::fs::write(&dependency, "# mock dependency\n").unwrap();
        receipt.published_sources(&plan).unwrap();
        std::fs::remove_file(&alias).unwrap();
        symlink(&extra, &alias).unwrap();
        assert!(receipt.published_sources(&plan).is_err());
    }

    #[tokio::test]
    async fn candidate_file_receipt_pins_directory_entries_not_only_file_inodes() {
        let fixture = Fixture::new();
        let plan = plan(&fixture).await;
        let input = stage(&plan);
        let receipt = SealedFiles::seal(&plan, &input).unwrap();
        std::fs::set_permissions(&fixture.parent, std::fs::Permissions::from_mode(0o770)).unwrap();
        assert!(receipt.verify_staged(&plan).is_err());
        assert!(SealedFiles::seal(&plan, &input).is_err());
        std::fs::set_permissions(&fixture.parent, std::fs::Permissions::from_mode(0o700)).unwrap();
        for replacement in ["directory", "symlink"] {
            let held = fixture.parent.with_extension("held");
            let foreign = fixture.parent.with_extension("foreign");
            std::fs::rename(&fixture.parent, &held).unwrap();
            let actual = if replacement == "symlink" {
                std::fs::create_dir(&foreign).unwrap();
                symlink(&foreign, &fixture.parent).unwrap();
                &foreign
            } else {
                std::fs::create_dir(&fixture.parent).unwrap();
                &fixture.parent
            };
            std::fs::set_permissions(actual, std::fs::Permissions::from_mode(0o700)).unwrap();
            // Preserve both file inodes while replacing their containing directory.
            for path in [&input[0].path, &input[0].target] {
                let name = path.file_name().unwrap();
                std::fs::rename(held.join(name), actual.join(name)).unwrap();
            }
            assert!(receipt.verify_staged(&plan).is_err());
            assert!(receipt.files[0].directory.verify().is_err());
            let sentinel = actual.join("mock-foreign-marker");
            std::fs::write(&sentinel, b"mock-preserve").unwrap();
            assert!(receipt.published_sources(&plan).is_err());
            assert_eq!(std::fs::read(&sentinel).unwrap(), b"mock-preserve");
            for path in [&input[0].path, &input[0].target] {
                let name = path.file_name().unwrap();
                std::fs::rename(actual.join(name), held.join(name)).unwrap();
            }
            std::fs::remove_file(sentinel).unwrap();
            if replacement == "symlink" {
                std::fs::remove_file(&fixture.parent).unwrap();
                std::fs::remove_dir(&foreign).unwrap();
            } else {
                std::fs::remove_dir(&fixture.parent).unwrap();
            }
            std::fs::rename(&held, &fixture.parent).unwrap();
            receipt.verify_staged(&plan).unwrap();
        }
    }

    #[tokio::test]
    async fn candidate_file_receipt_allows_only_recorded_permission_restoration_after_publication()
    {
        let fixture = Fixture::new();
        let plan = plan(&fixture).await;
        let target = &plan.documents[0].path;
        std::fs::set_permissions(target, std::fs::Permissions::from_mode(0o640)).unwrap();
        let input = stage(&plan);
        let receipt = SealedFiles::seal(&plan, &input).unwrap();
        std::fs::set_permissions(target, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(receipt.verify_staged(&plan).is_err());
        std::fs::set_permissions(target, std::fs::Permissions::from_mode(0o640)).unwrap();
        receipt.verify_staged(&plan).unwrap();
        std::fs::rename(&input[0].path, target).unwrap();
        receipt.published_sources(&plan).unwrap();
        std::fs::set_permissions(target, std::fs::Permissions::from_mode(0o640)).unwrap();
        receipt.published_sources(&plan).unwrap();
        std::fs::set_permissions(target, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(receipt.published_sources(&plan).is_err());
        assert_eq!(
            std::fs::read_to_string(target).unwrap(),
            plan.documents[0].source
        );
    }
}
