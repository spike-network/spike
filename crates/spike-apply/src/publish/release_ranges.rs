//! A single slow connection can use up the whole archive deadline. Keep the
//! verified source and the downloaded prefix, and split only the missing tail.
use std::io::{self, Seek, SeekFrom};
use std::ops::Range;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use super::{Transfer, curl_request, resumable};

impl Transfer {
    pub(super) fn resume_ranges(
        &self,
        url: &str,
        path: &Path,
        tail: Range<u64>,
        deadline: Instant,
    ) -> io::Result<()> {
        let cancelled = AtomicBool::new(false);
        let chunk = (tail.end - tail.start).div_ceil(4);
        std::thread::scope(|scope| {
            for start in (tail.start..tail.end).step_by(chunk as usize) {
                let range = start..(start + chunk).min(tail.end);
                let cancelled = &cancelled;
                std::thread::Builder::new()
                    .spawn_scoped(scope, move || {
                        let result = self.fetch_range(url, path, range, deadline, cancelled);
                        if result.is_err() {
                            cancelled.store(true, Ordering::Relaxed);
                        }
                    })
                    .inspect_err(|_| cancelled.store(true, Ordering::Relaxed))?;
            }
            Ok::<_, io::Error>(())
        })?;
        if cancelled.into_inner() {
            return Err(io::Error::other("incomplete release range"));
        }
        Ok(())
    }

    fn fetch_range(
        &self,
        url: &str,
        path: &Path,
        mut range: Range<u64>,
        deadline: Instant,
        cancelled: &AtomicBool,
    ) -> io::Result<()> {
        // Independent file offsets allow out-of-order completion. No bytes are
        // unpacked until all ranges complete and the whole digest is verified.
        let mut archive = std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        archive.seek(SeekFrom::Start(range.start))?;
        let dir = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
        for _ in 0..4 {
            let seconds = deadline.saturating_duration_since(Instant::now()).as_secs();
            if seconds == 0 || cancelled.load(Ordering::Relaxed) || crate::signal::interrupted() {
                break;
            }
            let length = range.end - range.start;
            let mut part = tempfile::NamedTempFile::new_in(dir)?;
            let mut curl = curl_request(length, seconds, "application/octet-stream");
            curl.args([
                "--range",
                &format!("{}-{}", range.start, range.end - 1),
                "--speed-time",
                "30",
                "--speed-limit",
                &length.div_ceil(seconds).max(8192).to_string(),
                "--write-out",
                "%{response_code}",
                "--output",
            ])
            .arg(part.path())
            .arg(url);
            let output = self.run_curl(curl, None, Some(cancelled))?;
            let received = part.as_file().metadata()?.len();
            let valid_length = if output.status.success() {
                received == length
            } else {
                resumable(output.status) && (1..length).contains(&received)
            };
            if output.stdout != b"206" || !valid_length {
                break;
            }
            if io::copy(&mut part, &mut archive)? != received {
                break;
            }
            range.start += received;
            if range.is_empty() {
                return Ok(());
            }
        }
        Err(io::Error::other("incomplete release range"))
    }
}
