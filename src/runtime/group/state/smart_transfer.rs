//! Smart group transfer-time feedback.
//!
//! A TCP stream times how long each downstream burst takes to deliver its first
//! MiB. Per destination, the first such time becomes the baseline, a time no
//! slower replaces it, and a baseline not replaced for a day expires. A member that keeps needing at least four times the baseline (and at least
//! two seconds) is demoted for new connections to that destination; when a
//! second member is just as slow there, the destination itself is taken to be
//! slow and the baseline is reset instead.

use super::*;

/// Downstream bytes a burst must deliver before its time is reported.
pub(super) const SMART_TRANSFER_SAMPLE_BYTES: u64 = 1024 * 1024;
/// A read that waited longer than this for its data starts a new burst.
const SMART_TRANSFER_IDLE_GAP_MS: u128 = 499;
/// The first data on a stream starts a burst when its read waited longer than this.
const SMART_TRANSFER_FIRST_DATA_GAP_MS: u128 = 19;
/// Data that arrives this soon after a burst starts was already queued, so the
/// burst restarts from it.
const SMART_TRANSFER_QUEUED_GAP_MS: u128 = 1;

/// How long the fastest burst time of a destination stays its baseline.
pub(super) const SMART_TRANSFER_BASELINE_TTL: Duration = Duration::from_secs(24 * 60 * 60);
/// A slow burst takes at least this long ...
const SMART_TRANSFER_SLOW_MIN_MS: u64 = 2_000;
/// ... and at least this many times the baseline.
const SMART_TRANSFER_SLOW_FACTOR: u64 = 4;
/// Slow bursts through one member before it is demoted for the destination.
const SMART_TRANSFER_SLOW_STREAK: u8 = 3;
/// Slow bursts further apart than this do not extend a streak.
const SMART_TRANSFER_SLOW_WINDOW: Duration = Duration::from_secs(10 * 60);
/// A second member demoted within this window marks the destination as slow.
const SMART_TRANSFER_SITE_SLOW_WINDOW: Duration = Duration::from_secs(30 * 60);
/// Defensive ceiling for destinations with transfer state.
pub(super) const MAX_SMART_TRANSFER_SITES: usize = 10_000;

/// Times downstream bursts on one Smart TCP stream.
#[derive(Debug, Default)]
pub(super) struct SmartTransferMeter {
    /// When the reader began waiting for the data of the current read.
    read_requested_at: Option<Instant>,
    burst_started_at: Option<Instant>,
    burst_bytes: u64,
    /// Set until the first data that did not arrive immediately after the
    /// burst started.
    burst_fresh: bool,
    received: bool,
}

impl SmartTransferMeter {
    /// Records when the reader started waiting; later polls of the same read
    /// keep the first time.
    pub(super) fn read_requested(&mut self, now: impl FnOnce() -> Instant) {
        if self.read_requested_at.is_none() {
            self.read_requested_at = Some(now());
        }
    }

    /// Accounts for `len` bytes delivered at `now`. Returns the burst's time
    /// once it has delivered [`SMART_TRANSFER_SAMPLE_BYTES`]; each burst is
    /// reported at most once.
    pub(super) fn data_received(&mut self, len: usize, now: Instant) -> Option<Duration> {
        let first_data = !std::mem::replace(&mut self.received, true);
        // Only time spent waiting for the remote starts a burst: a reader that
        // stopped reading because its own consumer was slow has no pending
        // request. Once a burst has started, all time until its MiB counts.
        let waited_ms = self
            .read_requested_at
            .take()
            .map_or(0, |at| now.saturating_duration_since(at).as_millis());
        if waited_ms > SMART_TRANSFER_IDLE_GAP_MS
            || (first_data && waited_ms > SMART_TRANSFER_FIRST_DATA_GAP_MS)
        {
            self.burst_started_at = Some(now);
            self.burst_bytes = 0;
            self.burst_fresh = true;
            return None;
        }
        let started_at = self.burst_started_at?;
        if self.burst_fresh {
            if waited_ms <= SMART_TRANSFER_QUEUED_GAP_MS {
                self.burst_started_at = Some(now);
                return None;
            }
            self.burst_fresh = false;
        }
        self.burst_bytes = self.burst_bytes.saturating_add(len as u64);
        if self.burst_bytes < SMART_TRANSFER_SAMPLE_BYTES {
            return None;
        }
        self.burst_started_at = None;
        Some(now.saturating_duration_since(started_at))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum SmartTransferVerdict {
    /// Not slow; a new fastest time becomes the baseline.
    Normal = 0,
    /// Slow, but the member's streak is still short.
    Slow = 1,
    /// The member keeps being slow and is demoted for the destination.
    MemberSlow = 2,
    /// Another member was demoted recently too; the destination is slow.
    SiteSlow = 3,
}

#[derive(Debug, Clone)]
pub(super) struct SmartTransferSite {
    baseline_ms: u64,
    baseline_at: Instant,
    /// The member whose slow streak is being counted.
    slow_member: Option<String>,
    slow_count: u8,
    slow_at: Instant,
    /// The member last demoted for being slow.
    demoted_member: Option<String>,
    demoted_at: Instant,
    updated_at: Instant,
}

impl SmartTransferSite {
    fn new(now: Instant) -> Self {
        Self {
            baseline_ms: 0,
            baseline_at: now,
            slow_member: None,
            slow_count: 0,
            slow_at: now,
            demoted_member: None,
            demoted_at: now,
            updated_at: now,
        }
    }
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub(super) struct SmartTransferJudgement {
    pub(super) verdict: SmartTransferVerdict,
    /// The unexpired baseline the sample was compared with.
    pub(super) baseline_ms: Option<u64>,
    /// Whether destination records changed.
    pub(super) records_changed: bool,
}

impl GroupRuntimeState {
    /// Judges one burst time of `member` for `site_key` and applies the
    /// resulting demotion or recovery to the destination records.
    pub(super) fn judge_smart_transfer(
        &mut self,
        site_key: &str,
        member: &str,
        elapsed: Duration,
        now: Instant,
    ) -> SmartTransferJudgement {
        let elapsed_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
        let sample_ms = elapsed_ms.max(1);
        if !self.smart_transfers.contains_key(site_key) {
            self.reserve_smart_transfer_site(now);
        }
        let site = self
            .smart_transfers
            .entry(site_key.to_string())
            .or_insert_with(|| SmartTransferSite::new(now));
        site.updated_at = now;
        let baseline_ms = (site.baseline_ms > 0
            && now.saturating_duration_since(site.baseline_at) < SMART_TRANSFER_BASELINE_TTL)
            .then_some(site.baseline_ms);
        let slow = baseline_ms.is_some_and(|baseline| {
            elapsed_ms >= SMART_TRANSFER_SLOW_MIN_MS
                && sample_ms > baseline
                && sample_ms >= baseline.saturating_mul(SMART_TRANSFER_SLOW_FACTOR)
        });

        // The member whose failed destination record is withdrawn, and
        // whether this member gets one.
        let mut recovered = None;
        let mut demote = false;
        let verdict = if !slow {
            if baseline_ms.is_none_or(|baseline| sample_ms <= baseline) {
                site.baseline_ms = sample_ms;
                site.baseline_at = now;
            }
            site.slow_count = 0;
            if site.demoted_member.as_deref() == Some(member) {
                // A lapsed demotion no longer owns the member's failed record.
                let demoted = site.demoted_member.take();
                if now.saturating_duration_since(site.demoted_at) < SMART_SITE_TTL {
                    recovered = demoted;
                }
            }
            SmartTransferVerdict::Normal
        } else {
            let continues_streak = site.slow_member.as_deref() == Some(member)
                && now.saturating_duration_since(site.slow_at) < SMART_TRANSFER_SLOW_WINDOW;
            if continues_streak {
                site.slow_count = site.slow_count.saturating_add(1);
            } else {
                site.slow_member = Some(member.to_string());
                site.slow_count = 1;
            }
            site.slow_at = now;
            if site.slow_count < SMART_TRANSFER_SLOW_STREAK {
                SmartTransferVerdict::Slow
            } else {
                site.slow_count = 0;
                let other_demoted_recently = site.demoted_member.as_deref().is_some_and(|other| {
                    other != member
                        && now.saturating_duration_since(site.demoted_at)
                            < SMART_TRANSFER_SITE_SLOW_WINDOW
                });
                if other_demoted_recently {
                    site.baseline_ms = sample_ms;
                    site.baseline_at = now;
                    recovered = site.demoted_member.take();
                    SmartTransferVerdict::SiteSlow
                } else {
                    site.demoted_member = Some(member.to_string());
                    site.demoted_at = now;
                    demote = true;
                    SmartTransferVerdict::MemberSlow
                }
            }
        };

        let mut records_changed = false;
        if let Some(recovered) = recovered {
            records_changed |= self.remove_failed_smart_site(site_key, &recovered);
        }
        if demote {
            self.insert_smart_site(
                site_key.to_string(),
                SmartSiteRecord {
                    member: member.to_string(),
                    success: false,
                    delay_ms: None,
                    recorded_at: now,
                },
            );
            records_changed = true;
        }
        SmartTransferJudgement {
            verdict,
            baseline_ms,
            records_changed,
        }
    }

    /// Whether `member`'s failed record for `site_key` is a current slow-transfer
    /// demotion. A connection's first data says nothing about transfer speed,
    /// so it does not replace that record.
    pub(super) fn smart_transfer_demoted(
        &self,
        site_key: &str,
        member: &str,
        now: Instant,
    ) -> bool {
        self.smart_transfers.get(site_key).is_some_and(|site| {
            site.demoted_member.as_deref() == Some(member)
                && now.saturating_duration_since(site.demoted_at) < SMART_SITE_TTL
        })
    }

    /// Makes room for one more destination, dropping idle ones first. A full
    /// table drops its least recently updated tenth at once, so a stream of new
    /// destinations does not scan it for each one.
    fn reserve_smart_transfer_site(&mut self, now: Instant) {
        if self.smart_transfers.len() < MAX_SMART_TRANSFER_SITES {
            return;
        }
        self.prune_smart_transfers(now);
        if self.smart_transfers.len() < MAX_SMART_TRANSFER_SITES {
            return;
        }
        let mut ages: Vec<_> = self
            .smart_transfers
            .iter()
            .map(|(key, site)| (site.updated_at, key))
            .collect();
        let evict = (ages.len() + 1 - MAX_SMART_TRANSFER_SITES)
            .max(MAX_SMART_TRANSFER_SITES / 10)
            .min(ages.len());
        ages.select_nth_unstable(evict - 1);
        let stale: Vec<String> = ages[..evict]
            .iter()
            .map(|(_, key)| (*key).clone())
            .collect();
        for key in stale {
            self.smart_transfers.remove(&key);
        }
    }

    /// Drops destinations without a sample for longer than a baseline lives;
    /// their streaks and demotions have lapsed as well.
    pub(super) fn prune_smart_transfers(&mut self, now: Instant) {
        self.smart_transfers.retain(|_, site| {
            now.saturating_duration_since(site.updated_at) < SMART_TRANSFER_BASELINE_TTL
        });
    }
}
