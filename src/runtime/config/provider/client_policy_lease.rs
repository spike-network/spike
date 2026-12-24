//! Reader side of the opt-in, versioned client-policy module store protocol.
//!
//! A publisher must install the directory and its stable `readers.lock` before
//! publishing any main profile referring to it, and must never replace either.
//! Reclamation requires an exclusive lock; publication alone does not. Legacy
//! stores have no such contract and must not be reclaimed using this lease.

use anyhow::{Context, Result, bail};
use std::fs::{self, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::file_lease::FileLease;
use spike_fs::identity::{file_identity, path_identity};

const STORE: &str = ".spike-client-policies-v1";
const LOCK: &str = "readers.lock";
const LOCK_TIMEOUT: Duration = Duration::from_secs(2);

pub(super) struct ClientPolicyRead {
    directory: PathBuf,
    lock: Option<FileLease>,
}

impl ClientPolicyRead {
    pub(super) async fn open(base: &Path) -> Result<Self> {
        Self::open_with_timeout(base, LOCK_TIMEOUT).await
    }

    async fn open_with_timeout(base: &Path, timeout: Duration) -> Result<Self> {
        let directory = base.join(STORE);
        match fs::symlink_metadata(&directory) {
            Ok(metadata) if metadata.is_dir() => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self {
                    directory,
                    lock: None,
                });
            }
            Ok(_) => bail!("client-policy lease store is not a directory"),
            Err(error) => return Err(error).context("inspect client-policy lease store"),
        }
        let path = directory.join(LOCK);
        if !fs::symlink_metadata(&path)
            .context("inspect client-policy read lease")?
            .is_file()
        {
            bail!("client-policy read lease is not a regular file");
        }
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let file = options
            .open(&path)
            .context("open client-policy read lease")?;
        if !file.metadata()?.is_file() {
            bail!("client-policy read lease is not a regular file");
        }
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            match file.try_lock_shared() {
                Ok(()) => break,
                Err(TryLockError::WouldBlock) if tokio::time::Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Err(TryLockError::WouldBlock) => {
                    bail!("client-policy reclamation busy; retry loading the profile");
                }
                Err(TryLockError::Error(error)) => {
                    return Err(error).context("lock client-policy read lease");
                }
            }
        }
        let lease = Self {
            directory,
            lock: Some(FileLease::acquired(file)),
        };
        lease.validate()?;
        Ok(lease)
    }

    // The loader reads the main file again after remote I/O. In particular, a
    // first-time store publication during that await requires a fresh load, not
    // expansion of a newly observed dependency without its read lease.
    pub(super) fn validate(&self) -> Result<()> {
        let Some(lock) = &self.lock else {
            return match fs::symlink_metadata(&self.directory) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(error) => Err(error).context("inspect client-policy lease store"),
                Ok(_) => bail!("client-policy lease store appeared; retry loading the profile"),
            };
        };
        if !fs::symlink_metadata(&self.directory)?.is_dir() {
            bail!("client-policy lease store changed while loading the profile");
        }
        let path = self.directory.join(LOCK);
        if !fs::symlink_metadata(&path)?.is_file() {
            bail!("client-policy read lease changed while loading the profile");
        }
        if path_identity(&path)? != file_identity(lock.file())? {
            bail!("client-policy read lease was replaced while loading the profile");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!(
                "spike-client-policy-lease-{:032x}",
                rand::random::<u128>()
            ));
            fs::create_dir(&root).unwrap();
            Self(root)
        }

        fn initialize(&self) -> File {
            fs::create_dir(self.0.join(STORE)).unwrap();
            File::create(self.0.join(STORE).join(LOCK)).unwrap()
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn absent_store_is_read_only_and_late_initialization_requires_retry() {
        let fixture = Fixture::new();
        let lease = ClientPolicyRead::open(&fixture.0).await.unwrap();
        lease.validate().unwrap();
        assert_eq!(fs::read_dir(&fixture.0).unwrap().count(), 0);
        let _writer = fixture.initialize();
        assert!(
            lease
                .validate()
                .unwrap_err()
                .to_string()
                .contains("appeared")
        );
    }

    #[tokio::test]
    async fn legacy_store_does_not_opt_into_reclamation() {
        let fixture = Fixture::new();
        let legacy = fixture.0.join(".spike-client-policies");
        fs::create_dir(&legacy).unwrap();
        fs::write(legacy.join("old.sgmodule"), "[Rule]\nFINAL,DIRECT\n").unwrap();
        let lease = ClientPolicyRead::open(&fixture.0).await.unwrap();
        assert!(lease.lock.is_none());
        lease.validate().unwrap();
        assert!(!fixture.0.join(STORE).exists());
    }

    #[tokio::test]
    async fn reclamation_waits_for_all_readers() {
        let fixture = Fixture::new();
        let writer = fixture.initialize();
        let first = ClientPolicyRead::open(&fixture.0).await.unwrap();
        let second = ClientPolicyRead::open(&fixture.0).await.unwrap();
        assert!(matches!(writer.try_lock(), Err(TryLockError::WouldBlock)));
        drop(first);
        assert!(matches!(writer.try_lock(), Err(TryLockError::WouldBlock)));
        drop(second);
        writer.try_lock().unwrap();
    }

    #[tokio::test]
    async fn busy_reclamation_has_a_bounded_wait() {
        let fixture = Fixture::new();
        let writer = fixture.initialize();
        writer.try_lock().unwrap();
        let result = tokio::time::timeout(
            Duration::from_secs(1),
            ClientPolicyRead::open_with_timeout(&fixture.0, Duration::from_millis(20)),
        )
        .await
        .unwrap();
        assert!(result.err().unwrap().to_string().contains("busy"));
        drop(writer);
        ClientPolicyRead::open(&fixture.0).await.unwrap();
    }

    #[tokio::test]
    async fn incomplete_store_fails_visibly() {
        let fixture = Fixture::new();
        fs::create_dir(fixture.0.join(STORE)).unwrap();
        assert!(ClientPolicyRead::open(&fixture.0).await.is_err());
        fs::create_dir(fixture.0.join(STORE).join(LOCK)).unwrap();
        assert!(ClientPolicyRead::open(&fixture.0).await.is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn symlink_and_replaced_lock_are_rejected() {
        use std::os::unix::fs::symlink;
        let fixture = Fixture::new();
        let writer = fixture.initialize();
        let lease = ClientPolicyRead::open(&fixture.0).await.unwrap();
        let path = fixture.0.join(STORE).join(LOCK);
        fs::rename(&path, fixture.0.join("old.lock")).unwrap();
        let replacement = File::create(&path).unwrap();
        assert!(lease.validate().is_err());
        drop(replacement);
        fs::remove_file(&path).unwrap();
        symlink(fixture.0.join("old.lock"), &path).unwrap();
        assert!(ClientPolicyRead::open(&fixture.0).await.is_err());
        fs::remove_file(path).unwrap();
        fs::remove_dir(fixture.0.join(STORE)).unwrap();
        symlink(&fixture.0, fixture.0.join(STORE)).unwrap();
        assert!(ClientPolicyRead::open(&fixture.0).await.is_err());
        drop(writer);
    }

    #[cfg(unix)]
    const READER_READY: &str = "client-policy-reader-ready";

    #[cfg(unix)]
    #[tokio::test]
    async fn reader_process_fixture() {
        let Some(root) = std::env::var_os("SPIKE_TEST_CLIENT_POLICY_LEASE_ROOT") else {
            return;
        };
        let root = PathBuf::from(root);
        let _lease = ClientPolicyRead::open(&root).await.unwrap();
        println!("{READER_READY}");
        std::future::pending::<()>().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn killed_reader_process_releases_its_lease() {
        struct Child(std::process::Child);
        impl Drop for Child {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let fixture = Fixture::new();
        let collector = fixture.initialize();
        let mut child = Child(
            std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "runtime::provider::client_policy_lease::tests::reader_process_fixture",
                    "--nocapture",
                ])
                .env("SPIKE_TEST_CLIENT_POLICY_LEASE_ROOT", &fixture.0)
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap(),
        );
        // The reader reports its lease on stdout; end of output means it
        // exited first. Killing the child on failure unblocks the read.
        let stdout = child.0.stdout.take().unwrap();
        let ready = tokio::task::spawn_blocking(move || {
            use std::io::BufRead;
            std::io::BufReader::new(stdout)
                .lines()
                .map_while(Result::ok)
                .any(|line| line.contains(READER_READY))
        });
        let ready = tokio::time::timeout(Duration::from_secs(3), ready)
            .await
            .expect("reader did not acquire its lease")
            .unwrap();
        assert!(ready, "reader exited early");
        assert!(matches!(
            collector.try_lock(),
            Err(TryLockError::WouldBlock)
        ));
        child.0.kill().unwrap();
        let status = child.0.wait().unwrap();
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(status.signal(), Some(libc::SIGKILL));
        collector.try_lock().unwrap();
    }
}
