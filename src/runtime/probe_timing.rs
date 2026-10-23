//! Opt-in INFO diagnostics for URL probes, isolated from connection span fields.

use anyhow::Result;
use sha2::{Digest, Sha256};
use spike_transport::AnyStream;
use std::{
    future::Future,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};
use tokio::io::AsyncWriteExt;
use tracing::{Instrument, Span};

pub(crate) const TARGET: &str = "spike_probe_timing";

pub(crate) fn current() -> Option<Span> {
    let span = Span::current();
    (span.metadata()?.target() == TARGET).then_some(span)
}

pub(crate) async fn run(
    policy: &str,
    https: bool,
    probe: impl Future<Output = Result<u64>>,
) -> Result<u64> {
    if !tracing::enabled!(target: TARGET, tracing::Level::INFO) {
        return probe.await;
    }
    static NEXT_ID: AtomicU64 = AtomicU64::new(1);
    let tag = hex::encode(Sha256::digest(policy.as_bytes()));
    let span = tracing::info_span!(target: TARGET, parent: None, "url_probe",
        probe_id = NEXT_ID.fetch_add(1, Ordering::Relaxed), policy_tag = &tag[..16], https);
    let completion = Completion {
        span: span.clone(),
        started: Instant::now(),
        finished: false,
    };
    async move {
        let mut completion = completion;
        tracing::info!(target: TARGET, parent: &completion.span, "probe started");
        let result = probe.await;
        completion.finished = true;
        tracing::info!(target: TARGET, parent: &completion.span,
            elapsed_ms = millis(completion.started.elapsed()), ok = result.is_ok(), "probe completed");
        result
    }.instrument(span).await
}

struct Completion {
    span: Span,
    started: Instant,
    finished: bool,
}
impl Drop for Completion {
    fn drop(&mut self) {
        if !self.finished {
            tracing::info!(target: TARGET, parent: &self.span,
                elapsed_ms = millis(self.started.elapsed()), "probe interrupted or timed out");
        }
    }
}

pub(crate) fn millis(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1000.0
}

pub(crate) fn stage(stage: &'static str, duration: Duration, ok: bool) {
    if let Some(span) = current() {
        tracing::info!(target: TARGET, parent: &span, stage, elapsed_ms = millis(duration), ok, "probe stage");
    }
}

pub(crate) fn score(round: u8, score_ms: u64, reason: &'static str) {
    if let Some(span) = current() {
        tracing::info!(target: TARGET, parent: &span,
            scored_round = round, score_ms, selection_reason = reason, "probe score selected");
    }
}

/// Capture durations before emitting the event so logging is outside the score.
pub(crate) async fn head(
    stream: &mut AnyStream,
    request: &str,
    round: u8,
) -> Result<(u64, String)> {
    let started = Instant::now();
    let mut phase = "write";
    let mut write_ms = 0.0;
    let mut flush_ms = 0.0;
    let mut headers_ms = 0.0;
    let mut flush_ok = false;
    let result = async {
        let write = Instant::now();
        let result = stream.write_all(request.as_bytes()).await;
        write_ms = millis(write.elapsed());
        result?;
        phase = "flush";
        let flush = Instant::now();
        // Preserve the existing probe's treatment of flush errors.
        flush_ok = stream.flush().await.is_ok();
        flush_ms = millis(flush.elapsed());
        phase = "headers";
        let headers = Instant::now();
        let result = crate::runtime::group::read_http_response_headers(stream).await;
        headers_ms = millis(headers.elapsed());
        result
    }
    .await;
    let elapsed = started.elapsed();
    if let Some(span) = current() {
        let status = result
            .as_ref()
            .ok()
            .and_then(|headers| headers.split_whitespace().nth(1)?.parse::<u16>().ok())
            .unwrap_or(0);
        tracing::info!(target: TARGET, parent: &span, round, phase,
            elapsed_ms = millis(elapsed), write_ms, flush_ms, headers_ms, flush_ok,
            ok = result.is_ok(), status_code = status, "probe HEAD round");
    }
    result.map(|headers| ((elapsed.as_millis() as u64).max(1), headers))
}

#[cfg(test)]
mod tests;
