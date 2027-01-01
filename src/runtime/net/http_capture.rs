use crate::runtime::observability::refresh::ChangeNotifier;
use crate::runtime::{
    CONTROL_HTTP_CAPTURE_SCHEMA_VERSION, ControlClientMetadata, ControlHttpCaptureChanges,
    ControlHttpCaptureEdit, ControlHttpCaptureFilter, ControlHttpCaptureFilterMode,
    ControlHttpCaptureHeader, ControlHttpCaptureRecord, ControlHttpCaptureRecords,
    ControlHttpCaptureSettings, ControlHttpCaptureStatus, ControlHttpCaptureSummary,
    ControlProcessMetadata,
};
use anyhow::{Result, bail};
use base64::Engine as _;
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::AsyncWriteExt;
use tokio::sync::RwLock;

const MIN_TIME_LIMIT_SECONDS: u64 = 1;
const MAX_TIME_LIMIT_SECONDS: u64 = 24 * 60 * 60;
const MIN_SIZE_LIMIT_BYTES: u64 = 1024 * 1024;
const MAX_SIZE_LIMIT_BYTES: u64 = 4 * 1024 * 1024 * 1024;
const MIN_REQUEST_LIMIT: usize = 1;
const MAX_REQUEST_LIMIT: usize = 10_000;
const MIN_MEMORY_SUMMARY_LIMIT: usize = 1;
const MAX_MEMORY_SUMMARY_LIMIT: usize = 1_000;
/// Removals from the summary list kept for change cursors; a cursor older
/// than the oldest dropped removal gets a full list instead.
const MAX_SUMMARY_REMOVALS: usize = 2 * MAX_MEMORY_SUMMARY_LIMIT;

#[derive(Debug, Default)]
struct HttpCaptureState {
    settings: ControlHttpCaptureSettings,
    started_unix_ms: Option<u64>,
    stopped_unix_ms: Option<u64>,
    stop_reason: Option<String>,
    captured_bytes: u64,
    sequence: u64,
    /// In ascending id order: ids are allocated under the write lock.
    records: VecDeque<CapturedRecord>,
    /// Bumped by every change to `records` and to the summary window.
    revision: u64,
    /// Change cursors older than this cannot be answered incrementally.
    changes_floor: u64,
    /// `(revision, id)` for records that left the summary window, oldest
    /// first, bounded by `MAX_SUMMARY_REMOVALS`.
    summary_removals: VecDeque<(u64, u64)>,
    /// Tells event subscribers that records changed.
    notifier: Option<Arc<ChangeNotifier>>,
}

#[derive(Debug)]
struct CapturedRecord {
    /// Revision of the last change to `record`.
    revision: u64,
    record: ControlHttpCaptureRecord,
}

impl HttpCaptureState {
    fn bump_revision(&mut self) -> u64 {
        self.revision = self.revision.saturating_add(1);
        if let Some(notifier) = &self.notifier {
            notifier.note(self.revision);
        }
        self.revision
    }

    /// Makes every older change cursor fall back to a full list.
    fn reset_changes(&mut self) {
        self.changes_floor = self.bump_revision();
        self.summary_removals.clear();
    }

    fn record(&self, id: u64) -> Option<&ControlHttpCaptureRecord> {
        let index = self.record_index(id)?;
        Some(&self.records[index].record)
    }

    fn record_index(&self, id: u64) -> Option<usize> {
        let index = self.records.partition_point(|entry| entry.record.id < id);
        (self.records.get(index)?.record.id == id).then_some(index)
    }

    /// Mutable access to a record that marks it changed.
    fn update(&mut self, id: u64) -> Option<&mut ControlHttpCaptureRecord> {
        let index = self.record_index(id)?;
        let revision = self.bump_revision();
        let entry = &mut self.records[index];
        entry.revision = revision;
        Some(&mut entry.record)
    }

    fn push(&mut self, record: ControlHttpCaptureRecord) {
        let revision = self.bump_revision();
        self.records.push_back(CapturedRecord { revision, record });
        let limit = self.settings.memory_summary_limit;
        if let Some(index) = self.records.len().checked_sub(limit.saturating_add(1)) {
            let id = self.records[index].record.id;
            if self.summary_removals.len() >= MAX_SUMMARY_REMOVALS
                && let Some((dropped, _)) = self.summary_removals.pop_front()
            {
                self.changes_floor = self.changes_floor.max(dropped);
            }
            self.summary_removals.push_back((revision, id));
        }
    }

    /// The newest `memory_summary_limit` records, in ascending id order.
    fn summary_window(&self) -> impl Iterator<Item = &CapturedRecord> {
        let skip = self
            .records
            .len()
            .saturating_sub(self.settings.memory_summary_limit);
        self.records.iter().skip(skip)
    }
}

#[derive(Debug)]
pub struct HttpCaptureStore {
    next_id: AtomicU64,
    /// Distinguishes change cursors of this store from those of a store a
    /// restarted runtime created.
    epoch: u64,
    storage_path: PathBuf,
    state: RwLock<HttpCaptureState>,
}

#[derive(Debug, Clone)]
pub(crate) struct HttpCaptureBegin {
    pub capture_session: Option<String>,
    pub connection_id: Option<u64>,
    pub method: String,
    pub url: String,
    pub request_headers: Vec<ControlHttpCaptureHeader>,
    pub policy: Option<String>,
    pub process: Option<ControlProcessMetadata>,
    pub client: Option<ControlClientMetadata>,
    /// A rewrite, mock or map-local rule, or script changed the request.
    pub modified: bool,
}

pub(crate) struct HttpCaptureBodyWriter {
    store: Arc<HttpCaptureStore>,
    id: u64,
    request: bool,
    file: Option<tokio::fs::File>,
    temporary: PathBuf,
    destination: PathBuf,
    total: u64,
    stored: u64,
    truncated: bool,
}

impl HttpCaptureBodyWriter {
    pub(crate) async fn observe(&mut self, bytes: &[u8]) {
        self.total = self.total.saturating_add(bytes.len() as u64);
        let Some(file) = self.file.as_mut() else {
            self.truncated |= !bytes.is_empty();
            return;
        };
        let allowed = self.store.reserve_body_bytes(self.id, bytes.len()).await;
        if allowed == 0 {
            self.truncated |= !bytes.is_empty();
            self.file = None;
            return;
        }
        if let Err(error) = file.write_all(&bytes[..allowed]).await {
            self.store.release_body_bytes(allowed as u64).await;
            self.truncated = true;
            self.file = None;
            tracing::warn!(
                capture_id = self.id,
                path = %self.temporary.display(),
                %error,
                "stream HTTP capture body failed"
            );
            return;
        }
        self.stored = self.stored.saturating_add(allowed as u64);
        self.truncated |= allowed < bytes.len();
        if allowed < bytes.len() {
            self.file = None;
        }
    }

    pub(crate) async fn finish_incomplete(mut self) {
        self.truncated = true;
        self.finish().await;
    }

    pub(crate) async fn finish(mut self) {
        if let Some(mut file) = self.file.take()
            && let Err(error) = file.flush().await
        {
            tracing::warn!(
                capture_id = self.id,
                path = %self.temporary.display(),
                %error,
                "flush HTTP capture body failed"
            );
            self.truncated = true;
        }
        if self.stored == 0 {
            let _ = tokio::fs::remove_file(&self.temporary).await;
        } else if let Err(error) = self.commit_file().await {
            tracing::warn!(
                capture_id = self.id,
                path = %self.destination.display(),
                %error,
                "commit HTTP capture body failed"
            );
            self.truncated = true;
        }
        self.store
            .finish_streamed_body(
                self.id,
                self.request,
                self.total,
                self.stored,
                self.truncated,
            )
            .await;
    }

    async fn commit_file(&self) -> Result<()> {
        set_private_file_permissions(&self.temporary).await?;
        tokio::fs::rename(&self.temporary, &self.destination).await?;
        Ok(())
    }
}

impl HttpCaptureStore {
    pub fn new(storage_path: PathBuf) -> Self {
        Self::with_notifier(storage_path, None)
    }

    pub(crate) fn with_notifier(
        storage_path: PathBuf,
        notifier: Option<Arc<ChangeNotifier>>,
    ) -> Self {
        if let Err(error) = std::fs::remove_dir_all(&storage_path)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(
                path = %storage_path.display(),
                %error,
                "remove stale HTTP capture directory failed"
            );
        }
        static NEXT_EPOCH: AtomicU64 = AtomicU64::new(0);
        Self {
            next_id: AtomicU64::new(1),
            epoch: unix_time_millis().wrapping_add(NEXT_EPOCH.fetch_add(1, Ordering::Relaxed)),
            storage_path,
            state: RwLock::new(HttpCaptureState {
                notifier,
                ..Default::default()
            }),
        }
    }

    pub async fn configure(
        &self,
        settings: ControlHttpCaptureSettings,
    ) -> Result<ControlHttpCaptureStatus> {
        validate_settings(&settings)?;
        if settings.enabled {
            crate::runtime::directories::ensure_private_directory(&self.storage_path)?;
        }
        let now = unix_time_millis();
        let mut state = self.state.write().await;
        let was_enabled = state.settings.enabled;
        let summary_limit_changed =
            state.settings.memory_summary_limit != settings.memory_summary_limit;
        state.settings = settings;
        if summary_limit_changed {
            state.reset_changes();
        }
        if state.settings.enabled && !was_enabled {
            state.started_unix_ms = Some(now);
            state.stopped_unix_ms = None;
            state.stop_reason = None;
        } else if !state.settings.enabled && was_enabled {
            stop(&mut state, now, "user");
        }
        expire(&mut state, now);
        Ok(status(&state, &self.storage_path))
    }

    pub(crate) async fn edit(
        &self,
        edit: ControlHttpCaptureEdit,
    ) -> Result<ControlHttpCaptureStatus> {
        let mut state = self.state.write().await;
        let mut settings = state.settings.clone();
        match edit {
            ControlHttpCaptureEdit::MemoryFilter { filter } => settings.memory_filter = filter,
            ControlHttpCaptureEdit::CaptureFilter { filter } => settings.capture_filter = filter,
            ControlHttpCaptureEdit::AutoMitmHostnames { hostnames } => {
                settings.auto_mitm_hostnames = hostnames
            }
        }
        validate_settings(&settings)?;
        state.settings = settings;
        expire(&mut state, unix_time_millis());
        Ok(status(&state, &self.storage_path))
    }

    pub(crate) async fn status(&self) -> ControlHttpCaptureStatus {
        let now = unix_time_millis();
        let mut state = self.state.write().await;
        expire(&mut state, now);
        status(&state, &self.storage_path)
    }

    pub(crate) async fn clear(&self) -> ControlHttpCaptureStatus {
        let mut state = self.state.write().await;
        state.records.clear();
        state.captured_bytes = 0;
        state.sequence = state.sequence.saturating_add(1);
        state.reset_changes();
        let status = status(&state, &self.storage_path);
        drop(state);
        match tokio::fs::remove_dir_all(&self.storage_path).await {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => tracing::warn!(
                path = %self.storage_path.display(),
                %error,
                "remove HTTP capture directory failed"
            ),
        }
        status
    }

    pub async fn records(&self) -> ControlHttpCaptureRecords {
        let now = unix_time_millis();
        let mut state = self.state.write().await;
        expire(&mut state, now);
        ControlHttpCaptureRecords {
            schema_version: CONTROL_HTTP_CAPTURE_SCHEMA_VERSION,
            ok: true,
            sequence: state.sequence,
            records: state
                .summary_window()
                .map(|entry| entry.record.clone())
                .collect(),
        }
    }

    /// Changes to the `records` summary list after `since`, a cursor from an
    /// earlier response; without a usable cursor, the full list with `reset`.
    pub async fn changes(&self, since: Option<&str>) -> ControlHttpCaptureChanges {
        let now = unix_time_millis();
        let mut state = self.state.write().await;
        expire(&mut state, now);
        let since = since
            .and_then(|cursor| self.parse_cursor(cursor))
            .filter(|revision| (state.changes_floor..=state.revision).contains(revision));
        let (records, removed_ids) = match since {
            Some(since) => (
                state
                    .summary_window()
                    .filter(|entry| entry.revision > since)
                    .map(|entry| entry.record.clone())
                    .collect(),
                state
                    .summary_removals
                    .iter()
                    .filter(|(revision, _)| *revision > since)
                    .map(|(_, id)| *id)
                    .collect(),
            ),
            None => (
                state
                    .summary_window()
                    .map(|entry| entry.record.clone())
                    .collect(),
                Vec::new(),
            ),
        };
        ControlHttpCaptureChanges {
            schema_version: CONTROL_HTTP_CAPTURE_SCHEMA_VERSION,
            ok: true,
            cursor: format!("{:x}-{}", self.epoch, state.revision),
            revision: state.revision,
            reset: since.is_none(),
            records,
            removed_ids,
        }
    }

    /// Revision, cursor and counters without any records.
    pub async fn summary(&self) -> ControlHttpCaptureSummary {
        let now = unix_time_millis();
        let mut state = self.state.write().await;
        expire(&mut state, now);
        ControlHttpCaptureSummary {
            enabled: state.settings.enabled,
            revision: state.revision,
            cursor: format!("{:x}-{}", self.epoch, state.revision),
            captured_requests: state.records.len(),
            captured_bytes: state.captured_bytes,
        }
    }

    fn parse_cursor(&self, cursor: &str) -> Option<u64> {
        let (epoch, revision) = cursor.split_once('-')?;
        if u64::from_str_radix(epoch, 16).ok()? != self.epoch {
            return None;
        }
        revision.parse().ok()
    }

    pub(crate) async fn records_after(
        &self,
        after: u64,
        limit: usize,
    ) -> ControlHttpCaptureRecords {
        let state = self.state.read().await;
        ControlHttpCaptureRecords {
            schema_version: CONTROL_HTTP_CAPTURE_SCHEMA_VERSION,
            ok: true,
            sequence: state.sequence,
            records: state
                .records
                .iter()
                .map(|entry| &entry.record)
                .filter(|record| record.id > after)
                .take(limit.clamp(1, 500))
                .cloned()
                .collect(),
        }
    }

    pub async fn record(&self, id: u64) -> Option<ControlHttpCaptureRecord> {
        let mut record = {
            let state = self.state.read().await;
            state.record(id).cloned()
        }
        .or_else(|| self.read_record(id).ok().flatten())?;
        record.request_body_base64 = self.read_body(id, true).await;
        record.response_body_base64 = self.read_body(id, false).await;
        Some(record)
    }

    pub(crate) async fn begin(&self, begin: HttpCaptureBegin) -> Option<u64> {
        let now = unix_time_millis();
        let mut state = self.state.write().await;
        expire(&mut state, now);
        let forced = begin.capture_session.is_some();
        if !state.settings.enabled && !forced {
            return None;
        }
        if !forced
            && !capture_filter_allows(&state.settings.capture_filter, &begin.url, false, true)
        {
            return None;
        }
        if state.records.len() >= state.settings.request_limit {
            stop(&mut state, now, "request_limit");
            return None;
        }
        let bytes = capture_begin_size(&begin);
        if state.captured_bytes.saturating_add(bytes) > state.settings.size_limit_bytes {
            stop(&mut state, now, "size_limit");
            return None;
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        state.captured_bytes = state.captured_bytes.saturating_add(bytes);
        let record = ControlHttpCaptureRecord {
            id,
            capture_session: begin.capture_session,
            connection_id: begin.connection_id,
            started_unix_ms: now,
            completed_unix_ms: None,
            method: begin.method,
            url: begin.url,
            status_code: None,
            error: None,
            error_code: None,
            request_headers: begin.request_headers,
            response_headers: Vec::new(),
            response_trailers: Vec::new(),
            request_body_bytes: 0,
            response_body_bytes: 0,
            request_body_base64: None,
            response_body_base64: None,
            request_body_truncated: false,
            response_body_truncated: false,
            modified: begin.modified,
            policy: begin.policy,
            process: begin.process,
            client: begin.client,
        };
        state.push(record.clone());
        state.sequence = state.sequence.saturating_add(1);
        if state.records.len() >= state.settings.request_limit {
            stop(&mut state, now, "request_limit");
        }
        drop(state);
        self.persist_record(&record).await;
        Some(id)
    }

    /// Records the response head. `modified` reports a change made to the
    /// exchange since `begin`; it never clears an earlier one.
    pub(crate) async fn complete(
        &self,
        id: u64,
        status_code: u16,
        response_headers: Vec<ControlHttpCaptureHeader>,
        modified: bool,
    ) {
        let now = unix_time_millis();
        let mut state = self.state.write().await;
        let bytes = response_headers
            .iter()
            .map(|header| header.name.len().saturating_add(header.value.len()) as u64)
            .sum::<u64>();
        let Some(record) = state.update(id) else {
            return;
        };
        record.completed_unix_ms = Some(now);
        record.status_code = Some(status_code);
        record.response_headers = response_headers;
        record.modified |= modified;
        let record = record.clone();
        state.captured_bytes = state.captured_bytes.saturating_add(bytes);
        state.sequence = state.sequence.saturating_add(1);
        if state.captured_bytes >= state.settings.size_limit_bytes {
            stop(&mut state, now, "size_limit");
        }
        drop(state);
        self.persist_record(&record).await;
    }

    pub(crate) async fn record_response_trailers(
        &self,
        id: u64,
        trailers: Vec<ControlHttpCaptureHeader>,
    ) {
        if trailers.is_empty() {
            return;
        }
        let now = unix_time_millis();
        let mut state = self.state.write().await;
        let bytes = trailers
            .iter()
            .map(|header| header.name.len().saturating_add(header.value.len()) as u64)
            .sum::<u64>();
        let Some(record) = state.update(id) else {
            return;
        };
        record.response_trailers = trailers;
        let record = record.clone();
        state.captured_bytes = state.captured_bytes.saturating_add(bytes);
        state.sequence = state.sequence.saturating_add(1);
        if state.captured_bytes >= state.settings.size_limit_bytes {
            stop(&mut state, now, "size_limit");
        }
        drop(state);
        self.persist_record(&record).await;
    }

    pub(crate) async fn fail(&self, id: u64, error: impl Into<String>) {
        self.fail_inner(id, error.into(), false).await;
    }

    pub(crate) async fn fail_response(&self, id: u64, error: impl Into<String>) {
        self.fail_inner(id, error.into(), true).await;
    }

    async fn fail_inner(&self, id: u64, error: String, incomplete_response: bool) {
        let now = unix_time_millis();
        let mut state = self.state.write().await;
        let Some(record) = state.update(id) else {
            return;
        };
        record.completed_unix_ms = Some(now);
        record.error_code = crate::runtime::user_error::status_message_code(&error);
        record.error = Some(error);
        record.response_body_truncated |= incomplete_response;
        let record = record.clone();
        state.sequence = state.sequence.saturating_add(1);
        drop(state);
        self.persist_record(&record).await;
    }

    pub(crate) async fn body_budget(&self) -> usize {
        let now = unix_time_millis();
        let mut state = self.state.write().await;
        expire(&mut state, now);
        if !state.settings.capture_bodies {
            return 0;
        }
        usize::try_from(
            state
                .settings
                .size_limit_bytes
                .saturating_sub(state.captured_bytes),
        )
        .unwrap_or(usize::MAX)
    }

    pub(crate) async fn body_writer(
        self: &Arc<Self>,
        id: u64,
        request: bool,
    ) -> Option<HttpCaptureBodyWriter> {
        {
            let state = self.state.read().await;
            if !state.settings.capture_bodies || state.record(id).is_none() {
                return None;
            }
        }
        if let Err(error) =
            crate::runtime::directories::ensure_private_directory(&self.storage_path)
        {
            tracing::warn!(
                capture_id = id,
                path = %self.storage_path.display(),
                %error,
                "prepare HTTP capture body directory failed"
            );
            return None;
        }
        let destination = self.body_path(id, request);
        let temporary = destination.with_extension("stream.tmp");
        let file = match tokio::fs::File::create(&temporary).await {
            Ok(file) => file,
            Err(error) => {
                tracing::warn!(
                    capture_id = id,
                    path = %temporary.display(),
                    %error,
                    "create HTTP capture body file failed"
                );
                return None;
            }
        };
        Some(HttpCaptureBodyWriter {
            store: Arc::clone(self),
            id,
            request,
            file: Some(file),
            temporary,
            destination,
            total: 0,
            stored: 0,
            truncated: false,
        })
    }

    pub(crate) async fn auto_mitm_enabled_for(&self, host: &str) -> bool {
        let now = unix_time_millis();
        let mut state = self.state.write().await;
        expire(&mut state, now);
        state.settings.enabled
            && state.settings.auto_mitm
            && ordered_host_patterns_allow(&state.settings.auto_mitm_hostnames, host)
    }

    pub(crate) async fn memory_filter(&self) -> ControlHttpCaptureFilter {
        self.state.read().await.settings.memory_filter.clone()
    }

    pub(crate) async fn record_request_body(
        &self,
        id: u64,
        body: &[u8],
        total_bytes: u64,
        truncated: bool,
    ) {
        self.record_body(id, true, body, total_bytes, truncated)
            .await;
    }

    pub(crate) async fn record_response_body(
        &self,
        id: u64,
        body: &[u8],
        total_bytes: u64,
        truncated: bool,
    ) {
        self.record_body(id, false, body, total_bytes, truncated)
            .await;
    }

    async fn record_body(
        &self,
        id: u64,
        request: bool,
        body: &[u8],
        total_bytes: u64,
        truncated: bool,
    ) {
        let now = unix_time_millis();
        let mut state = self.state.write().await;
        if !state.settings.capture_bodies {
            return;
        }
        let remaining = usize::try_from(
            state
                .settings
                .size_limit_bytes
                .saturating_sub(state.captured_bytes),
        )
        .unwrap_or(usize::MAX);
        let stored = body.len().min(remaining);
        let Some(record) = state.update(id) else {
            return;
        };
        if request {
            record.request_body_bytes = total_bytes;
            record.request_body_truncated = truncated || stored < body.len();
        } else {
            record.response_body_bytes = total_bytes;
            record.response_body_truncated = truncated || stored < body.len();
        }
        let record = record.clone();
        state.captured_bytes = state.captured_bytes.saturating_add(stored as u64);
        state.sequence = state.sequence.saturating_add(1);
        if state.captured_bytes >= state.settings.size_limit_bytes {
            stop(&mut state, now, "size_limit");
        }
        drop(state);
        self.persist_body(id, request, &body[..stored]).await;
        self.persist_record(&record).await;
    }

    async fn reserve_body_bytes(&self, id: u64, requested: usize) -> usize {
        let now = unix_time_millis();
        let mut state = self.state.write().await;
        if !state.settings.capture_bodies || state.record(id).is_none() {
            return 0;
        }
        let remaining = state
            .settings
            .size_limit_bytes
            .saturating_sub(state.captured_bytes);
        let allowed = requested.min(usize::try_from(remaining).unwrap_or(usize::MAX));
        state.captured_bytes = state.captured_bytes.saturating_add(allowed as u64);
        if allowed < requested || state.captured_bytes >= state.settings.size_limit_bytes {
            stop(&mut state, now, "size_limit");
        }
        allowed
    }

    async fn release_body_bytes(&self, bytes: u64) {
        let mut state = self.state.write().await;
        state.captured_bytes = state.captured_bytes.saturating_sub(bytes);
    }

    async fn finish_streamed_body(
        &self,
        id: u64,
        request: bool,
        total: u64,
        stored: u64,
        truncated: bool,
    ) {
        let mut state = self.state.write().await;
        let Some(record) = state.update(id) else {
            return;
        };
        if request {
            record.request_body_bytes = total;
            record.request_body_truncated = truncated || stored < total;
        } else {
            record.response_body_bytes = total;
            record.response_body_truncated = truncated || stored < total;
        }
        let record = record.clone();
        state.sequence = state.sequence.saturating_add(1);
        drop(state);
        self.persist_record(&record).await;
    }

    async fn persist_body(&self, id: u64, request: bool, body: &[u8]) {
        if body.is_empty() {
            return;
        }
        if let Err(error) = self.persist_body_inner(id, request, body).await {
            tracing::warn!(
                capture_id = id,
                path = %self.storage_path.display(),
                %error,
                "persist HTTP capture body failed"
            );
        }
    }

    async fn persist_body_inner(&self, id: u64, request: bool, body: &[u8]) -> Result<()> {
        crate::runtime::directories::ensure_private_directory(&self.storage_path)?;
        let destination = self.body_path(id, request);
        let temporary = destination.with_extension("tmp");
        tokio::fs::write(&temporary, body).await?;
        set_private_file_permissions(&temporary).await?;
        tokio::fs::rename(&temporary, &destination).await?;
        Ok(())
    }

    async fn persist_record(&self, record: &ControlHttpCaptureRecord) {
        if let Err(error) = self.persist_record_inner(record).await {
            tracing::warn!(
                capture_id = record.id,
                path = %self.storage_path.display(),
                %error,
                "persist HTTP capture record failed"
            );
        }
    }

    async fn persist_record_inner(&self, record: &ControlHttpCaptureRecord) -> Result<()> {
        crate::runtime::directories::ensure_private_directory(&self.storage_path)?;
        let destination = self.storage_path.join(format!("{:020}.json", record.id));
        let temporary = self.storage_path.join(format!(".{:020}.tmp", record.id));
        let bytes = serde_json::to_vec(record)?;
        tokio::fs::write(&temporary, bytes).await?;
        set_private_file_permissions(&temporary).await?;
        tokio::fs::rename(&temporary, &destination).await?;
        Ok(())
    }

    fn read_record(&self, id: u64) -> Result<Option<ControlHttpCaptureRecord>> {
        let path = self.storage_path.join(format!("{id:020}.json"));
        let bytes = match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        Ok(Some(serde_json::from_slice(&bytes)?))
    }

    async fn read_body(&self, id: u64, request: bool) -> Option<String> {
        match tokio::fs::read(self.body_path(id, request)).await {
            Ok(body) => Some(base64::engine::general_purpose::STANDARD.encode(body)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => {
                tracing::warn!(capture_id = id, %error, "read HTTP capture body failed");
                None
            }
        }
    }

    fn body_path(&self, id: u64, request: bool) -> PathBuf {
        let suffix = if request {
            "request-body"
        } else {
            "response-body"
        };
        self.storage_path.join(format!("{id:020}.{suffix}"))
    }
}

async fn set_private_file_permissions(path: &std::path::Path) -> Result<()> {
    #[cfg(not(unix))]
    let _ = path;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).await?;
    }
    Ok(())
}

fn validate_settings(settings: &ControlHttpCaptureSettings) -> Result<()> {
    if !(MIN_TIME_LIMIT_SECONDS..=MAX_TIME_LIMIT_SECONDS).contains(&settings.time_limit_seconds) {
        bail!("time_limit_seconds must be between 1 second and 24 hours");
    }
    if !(MIN_SIZE_LIMIT_BYTES..=MAX_SIZE_LIMIT_BYTES).contains(&settings.size_limit_bytes) {
        bail!("size_limit_bytes must be between 1 MiB and 4 GiB");
    }
    if !(MIN_REQUEST_LIMIT..=MAX_REQUEST_LIMIT).contains(&settings.request_limit) {
        bail!("request_limit must be between 1 and 10000");
    }
    if !(MIN_MEMORY_SUMMARY_LIMIT..=MAX_MEMORY_SUMMARY_LIMIT)
        .contains(&settings.memory_summary_limit)
    {
        bail!("memory_summary_limit must be between 1 and 1000");
    }
    if settings.auto_mitm_hostnames.len() > 1_000 {
        bail!("auto_mitm_hostnames cannot contain more than 1000 entries");
    }
    if settings.memory_filter.keywords.len() > 1_000
        || settings.capture_filter.keywords.len() > 1_000
    {
        bail!("capture filters cannot contain more than 1000 keywords");
    }
    Ok(())
}

/// Only completed connections are immutable. Keep one filter's visibility
/// flags and IDs per log, never a second copy of the records or their URLs.
#[derive(Debug, Default)]
pub(crate) struct RecentFilterCache(arc_swap::ArcSwapOption<RecentVisibility>);

#[derive(Debug)]
pub(crate) struct RecentVisibility {
    filter: ControlHttpCaptureFilter,
    pub finished: u64,
    pub visible: Box<[bool]>,
    pub ids: Box<[u64]>,
}

impl RecentFilterCache {
    pub(crate) fn cached(
        &self,
        filter: &ControlHttpCaptureFilter,
    ) -> Option<Arc<RecentVisibility>> {
        self.0
            .load_full()
            .filter(|entry| entry.finished != u64::MAX && entry.filter == *filter)
    }

    pub(crate) fn evaluate(
        &self,
        filter: &ControlHttpCaptureFilter,
        finished: u64,
        recent: &[Arc<crate::runtime::ControlConnection>],
    ) -> Arc<RecentVisibility> {
        let previous = self.cached(filter);
        if let Some(entry) = &previous
            && entry.finished == finished
        {
            return Arc::clone(entry);
        }
        // Finishes push to the front, capacity evicts only from the back.
        let retained = previous
            .as_ref()
            .and_then(|entry| {
                let added = usize::try_from(finished.checked_sub(entry.finished)?).ok()?;
                entry.visible.get(..recent.len().checked_sub(added)?)
            })
            .unwrap_or_default();
        let added = recent.len() - retained.len();
        let mut visible = Vec::with_capacity(recent.len());
        visible.extend(
            recent[..added]
                .iter()
                .map(|row| connection_filter_allows(filter, row)),
        );
        visible.extend_from_slice(retained);
        let ids = recent
            .iter()
            .zip(&visible)
            .filter_map(|(row, &show)| show.then_some(row.id))
            .collect();
        let next = Arc::new(RecentVisibility {
            filter: filter.clone(),
            finished,
            visible: visible.into_boxed_slice(),
            ids,
        });
        // Readers may finish out of order. A newer entry cannot answer an
        // older snapshot, and publishing an older one only costs extra work.
        self.0.store(Some(Arc::clone(&next)));
        next
    }
}

pub(crate) fn connection_filter_allows(
    filter: &ControlHttpCaptureFilter,
    connection: &crate::runtime::ControlConnection,
) -> bool {
    let is_udp = connection.kind.eq_ignore_ascii_case("udp");
    let is_http = connection.http.is_some();
    let target = connection
        .http
        .as_ref()
        .map(|http| http.url.as_str())
        .filter(|url| !url.is_empty())
        .unwrap_or(&connection.host);
    capture_filter_allows(filter, target, is_udp, is_http)
}

fn capture_filter_allows(
    filter: &ControlHttpCaptureFilter,
    target: &str,
    is_udp: bool,
    is_http: bool,
) -> bool {
    if filter.hide_udp && is_udp || filter.only_http && !is_http {
        return false;
    }
    if !filter.hide_apple
        && !filter.hide_crash_reporters
        && filter.mode == ControlHttpCaptureFilterMode::None
    {
        return true;
    }
    let host = capture_target_host(target);
    if filter.hide_apple
        && (domain_has_suffix(host, "apple.com") || domain_has_suffix(host, "icloud.com"))
    {
        return false;
    }
    if filter.hide_crash_reporters && is_crash_reporter_host(host) {
        return false;
    }
    match filter.mode {
        ControlHttpCaptureFilterMode::None => true,
        ControlHttpCaptureFilterMode::Include | ControlHttpCaptureFilterMode::Exclude => {
            let target_lower = target.to_ascii_lowercase();
            let found = filter
                .keywords
                .iter()
                .map(|keyword| keyword.trim())
                .filter(|keyword| !keyword.is_empty())
                .any(|keyword| target_lower.contains(&keyword.to_ascii_lowercase()));
            found == (filter.mode == ControlHttpCaptureFilterMode::Include)
        }
        ControlHttpCaptureFilterMode::Wildcard => {
            ordered_url_patterns_allow(&filter.keywords, target, host)
        }
    }
}

fn capture_target_host(target: &str) -> &str {
    let without_scheme = target
        .split_once("://")
        .map(|(_, value)| value)
        .unwrap_or(target);
    let authority = without_scheme.split('/').next().unwrap_or(without_scheme);
    let authority = authority
        .rsplit_once('@')
        .map(|(_, value)| value)
        .unwrap_or(authority);
    if let Some(bracketed) = authority.strip_prefix('[')
        && let Some(end) = bracketed.find(']')
    {
        return &bracketed[..end];
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if port.parse::<u16>().is_ok() => host,
        _ => authority,
    }
}

fn domain_has_suffix(host: &str, suffix: &str) -> bool {
    let Some(start) = host.len().checked_sub(suffix.len()) else {
        return false;
    };
    (start == 0 || host.as_bytes()[start - 1] == b'.')
        && host.as_bytes()[start..].eq_ignore_ascii_case(suffix.as_bytes())
}

fn is_crash_reporter_host(host: &str) -> bool {
    [
        "bugsnag.com",
        "crashlytics.com",
        "firebaseio.com",
        "sentry.io",
        "crashlyticsreports-pa.googleapis.com",
    ]
    .iter()
    .any(|suffix| domain_has_suffix(host, suffix))
}

fn ordered_url_patterns_allow(patterns: &[String], target: &str, host: &str) -> bool {
    for raw in patterns {
        let raw = raw.trim();
        let (excluded, pattern) = raw
            .strip_prefix('-')
            .map_or((false, raw), |value| (true, value));
        if pattern.is_empty() {
            continue;
        }
        let candidate = if excluded { host } else { target };
        if wildcard_matches(pattern, candidate)
            || (!excluded && target != host && wildcard_matches(pattern, host))
        {
            return !excluded;
        }
    }
    false
}

fn ordered_host_patterns_allow(patterns: &[String], host: &str) -> bool {
    for raw in patterns {
        let raw = raw.trim();
        let (excluded, pattern) = raw
            .strip_prefix('-')
            .map_or((false, raw), |value| (true, value));
        if pattern.eq_ignore_ascii_case("<ip-address>") {
            if host.parse::<std::net::IpAddr>().is_ok() {
                return !excluded;
            }
            continue;
        }
        if !pattern.is_empty() && wildcard_matches(pattern, host) {
            return !excluded;
        }
    }
    false
}

fn wildcard_matches(pattern: &str, value: &str) -> bool {
    // Capture filters count '?' in bytes and fold only ASCII. Splitting on
    // '*' lets us anchor both ends, then take the earliest possible match
    // for each interior part, leaving maximum room for the rest.
    fn matches_part(pattern: &[u8], value: &[u8]) -> bool {
        pattern.len() == value.len()
            && pattern
                .iter()
                .zip(value)
                .all(|(p, v)| *p == b'?' || p.eq_ignore_ascii_case(v))
    }

    let value = value.as_bytes();
    let Some((prefix, rest)) = pattern.split_once('*') else {
        return matches_part(pattern.as_bytes(), value);
    };
    let Some((start, rest_value)) = value.split_at_checked(prefix.len()) else {
        return false;
    };
    if !matches_part(prefix.as_bytes(), start) {
        return false;
    }
    let mut parts = rest.split('*');
    let suffix = parts.next_back().unwrap();
    let Some(end) = rest_value.len().checked_sub(suffix.len()) else {
        return false;
    };
    if !matches_part(suffix.as_bytes(), &rest_value[end..]) {
        return false;
    }
    let mut remaining = &rest_value[..end];
    for part in parts.filter(|part| !part.is_empty()) {
        let Some(offset) = remaining
            .windows(part.len())
            .position(|window| matches_part(part.as_bytes(), window))
        else {
            return false;
        };
        remaining = &remaining[offset + part.len()..];
    }
    true
}

fn capture_begin_size(begin: &HttpCaptureBegin) -> u64 {
    let headers = begin
        .request_headers
        .iter()
        .map(|header| header.name.len().saturating_add(header.value.len()) as u64)
        .sum::<u64>();
    headers
        .saturating_add(begin.method.len() as u64)
        .saturating_add(begin.url.len() as u64)
}

fn expire(state: &mut HttpCaptureState, now: u64) {
    let Some(started) = state.started_unix_ms else {
        return;
    };
    if state.settings.enabled
        && now.saturating_sub(started) >= state.settings.time_limit_seconds.saturating_mul(1_000)
    {
        stop(state, now, "time_limit");
    }
}

fn stop(state: &mut HttpCaptureState, now: u64, reason: &str) {
    state.settings.enabled = false;
    state.stopped_unix_ms = Some(now);
    state.stop_reason = Some(reason.to_string());
    state.sequence = state.sequence.saturating_add(1);
}

fn status(state: &HttpCaptureState, storage_path: &std::path::Path) -> ControlHttpCaptureStatus {
    ControlHttpCaptureStatus {
        schema_version: CONTROL_HTTP_CAPTURE_SCHEMA_VERSION,
        ok: true,
        settings: state.settings.clone(),
        started_unix_ms: state.started_unix_ms,
        stopped_unix_ms: state.stopped_unix_ms,
        stop_reason: state.stop_reason.clone(),
        captured_requests: state.records.len(),
        captured_bytes: state.captured_bytes,
        storage_path: storage_path
            .is_dir()
            .then(|| storage_path.display().to_string()),
    }
}

fn unix_time_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| u64::try_from(duration.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store(name: &str) -> HttpCaptureStore {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let unique = NEXT.fetch_add(1, Ordering::Relaxed);
        HttpCaptureStore::new(std::env::temp_dir().join(format!(
            "spike-http-capture-{name}-{}-{unique}",
            std::process::id()
        )))
    }

    fn begin(url: &str) -> HttpCaptureBegin {
        HttpCaptureBegin {
            capture_session: None,
            connection_id: Some(7),
            method: "GET".into(),
            url: url.into(),
            request_headers: vec![ControlHttpCaptureHeader {
                name: "Accept".into(),
                value: "application/json".into(),
            }],
            policy: Some("DIRECT".into()),
            process: None,
            client: None,
            modified: false,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn record_changes_are_announced_once_per_window() {
        use crate::runtime::observability::refresh::{RefreshChannel, RefreshList};
        let channel = RefreshChannel::new();
        let mut receiver = channel.subscribe();
        let store = HttpCaptureStore::with_notifier(
            std::env::temp_dir().join(format!("spike-http-capture-notify-{}", std::process::id())),
            Some(channel.notifier(RefreshList::HttpCapture)),
        );
        store
            .configure(ControlHttpCaptureSettings {
                enabled: true,
                request_limit: 10,
                time_limit_seconds: 3600,
                ..Default::default()
            })
            .await
            .unwrap();
        for index in 0..3 {
            store
                .begin(begin(&format!("http://example.test/{index}")))
                .await
                .unwrap();
        }
        assert!(!receiver.has_changed().unwrap());
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        assert!(receiver.has_changed().unwrap());
        let announced = receiver.borrow_and_update().http_capture;
        assert_eq!(announced, store.summary().await.revision);
    }

    #[tokio::test]
    async fn edits_preserve_stopped_session_and_unrelated_settings() {
        let store = store("edit-stopped");
        store
            .configure(ControlHttpCaptureSettings {
                enabled: true,
                request_limit: 1,
                time_limit_seconds: 3600,
                merge_system_processes: false,
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(
            store
                .begin(begin("http://example.test/first"))
                .await
                .is_some()
        );
        assert!(
            store
                .begin(begin("http://example.test/second"))
                .await
                .is_none()
        );
        let stopped = store.status().await;
        assert_eq!(stopped.stop_reason.as_deref(), Some("request_limit"));
        let filter = ControlHttpCaptureFilter {
            keywords: vec!["example.test".into()],
            ..Default::default()
        };
        let mut expected = stopped.settings.clone();
        for edit in [
            ControlHttpCaptureEdit::MemoryFilter {
                filter: filter.clone(),
            },
            ControlHttpCaptureEdit::CaptureFilter {
                filter: filter.clone(),
            },
            ControlHttpCaptureEdit::AutoMitmHostnames {
                hostnames: vec!["*.example.test".into()],
            },
        ] {
            match &edit {
                ControlHttpCaptureEdit::MemoryFilter { filter } => {
                    expected.memory_filter = filter.clone()
                }
                ControlHttpCaptureEdit::CaptureFilter { filter } => {
                    expected.capture_filter = filter.clone()
                }
                ControlHttpCaptureEdit::AutoMitmHostnames { hostnames } => {
                    expected.auto_mitm_hostnames = hostnames.clone()
                }
            }
            let edited = store.edit(edit).await.unwrap();
            assert_eq!(edited.settings, expected);
            assert_eq!(edited.stop_reason, stopped.stop_reason);
            assert_eq!(edited.started_unix_ms, stopped.started_unix_ms);
            assert_eq!(edited.stopped_unix_ms, stopped.stopped_unix_ms);
            assert_eq!(edited.captured_requests, stopped.captured_requests);
            assert_eq!(edited.captured_bytes, stopped.captured_bytes);
        }
        std::fs::remove_dir_all(&store.storage_path).unwrap();
    }

    #[tokio::test]
    async fn invalid_edits_leave_capture_settings_unchanged() {
        let store = store("invalid-edit");
        let before = store.status().await;
        for edit in [
            ControlHttpCaptureEdit::MemoryFilter {
                filter: ControlHttpCaptureFilter {
                    keywords: vec!["example.test".into(); 1001],
                    ..Default::default()
                },
            },
            ControlHttpCaptureEdit::CaptureFilter {
                filter: ControlHttpCaptureFilter {
                    keywords: vec!["example.test".into(); 1001],
                    ..Default::default()
                },
            },
            ControlHttpCaptureEdit::AutoMitmHostnames {
                hostnames: vec!["example.test".into(); 1001],
            },
        ] {
            assert!(store.edit(edit).await.is_err());
            assert_eq!(store.status().await.settings, before.settings);
        }
        assert!(!store.storage_path.exists());
    }

    #[tokio::test]
    async fn paged_records_include_items_outside_memory_summary_limit() {
        let store = store("pages");
        store
            .configure(ControlHttpCaptureSettings {
                enabled: true,
                memory_summary_limit: 2,
                ..Default::default()
            })
            .await
            .unwrap();
        for index in 0..5 {
            store
                .begin(begin(&format!("http://example.test/{index}")))
                .await
                .unwrap();
        }
        assert_eq!(store.records().await.records.len(), 2);
        let first = store.records_after(0, 3).await;
        assert_eq!(
            first
                .records
                .iter()
                .map(|record| record.id)
                .collect::<Vec<_>>(),
            vec![1, 2, 3]
        );
        let second = store.records_after(3, 3).await;
        assert_eq!(
            second
                .records
                .iter()
                .map(|record| record.id)
                .collect::<Vec<_>>(),
            vec![4, 5]
        );
    }

    /// Client-side list kept in sync through `changes`.
    #[derive(Default)]
    struct Mirror {
        cursor: Option<String>,
        records: std::collections::BTreeMap<u64, ControlHttpCaptureRecord>,
    }

    impl Mirror {
        async fn sync(&mut self, store: &HttpCaptureStore) -> ControlHttpCaptureChanges {
            let changes = store.changes(self.cursor.as_deref()).await;
            if changes.reset {
                assert!(changes.removed_ids.is_empty());
                self.records.clear();
            }
            for id in &changes.removed_ids {
                self.records.remove(id);
            }
            for record in &changes.records {
                self.records.insert(record.id, record.clone());
            }
            assert!(
                changes
                    .records
                    .windows(2)
                    .all(|pair| pair[0].id < pair[1].id),
                "changed records are in ascending id order"
            );
            self.cursor = Some(changes.cursor.clone());
            assert_eq!(
                self.records.values().cloned().collect::<Vec<_>>(),
                store.records().await.records,
                "the mirror matches the summary snapshot"
            );
            changes
        }

        fn ids(changes: &ControlHttpCaptureChanges) -> Vec<u64> {
            changes.records.iter().map(|record| record.id).collect()
        }
    }

    async fn enabled_store(name: &str, memory_summary_limit: usize) -> HttpCaptureStore {
        let store = store(name);
        store
            .configure(ControlHttpCaptureSettings {
                enabled: true,
                memory_summary_limit,
                ..Default::default()
            })
            .await
            .unwrap();
        store
    }

    #[tokio::test]
    async fn changes_without_a_cursor_return_the_full_summary_list() {
        let store = enabled_store("changes-full", 2).await;
        let empty = store.changes(None).await;
        assert!(empty.reset);
        assert!(empty.records.is_empty() && empty.removed_ids.is_empty());
        for index in 0..3 {
            store
                .begin(begin(&format!("http://example.test/{index}")))
                .await
                .unwrap();
        }
        let full = store.changes(None).await;
        assert!(full.reset);
        assert_eq!(full.records, store.records().await.records);
        assert_eq!(Mirror::ids(&full), vec![2, 3]);
        assert!(full.revision > empty.revision);
        assert!(full.cursor.ends_with(&format!("-{}", full.revision)));
    }

    #[tokio::test]
    async fn changes_report_new_and_updated_records_once() {
        let store = enabled_store("changes-updates", 10).await;
        let mut mirror = Mirror::default();
        let first = store.begin(begin("http://example.test/one")).await.unwrap();
        assert!(mirror.sync(&store).await.reset);

        let second = store.begin(begin("http://example.test/two")).await.unwrap();
        let added = mirror.sync(&store).await;
        assert!(!added.reset);
        assert_eq!(Mirror::ids(&added), vec![second]);
        assert!(added.removed_ids.is_empty());

        let unchanged = mirror.sync(&store).await;
        assert!(!unchanged.reset);
        assert!(unchanged.records.is_empty() && unchanged.removed_ids.is_empty());
        assert_eq!(unchanged.revision, added.revision);
        assert_eq!(unchanged.cursor, added.cursor);

        store.complete(first, 200, Vec::new(), false).await;
        let completed = mirror.sync(&store).await;
        assert_eq!(Mirror::ids(&completed), vec![first]);
        assert_eq!(completed.records[0].status_code, Some(200));

        store
            .record_response_trailers(
                second,
                vec![ControlHttpCaptureHeader {
                    name: "Grpc-Status".into(),
                    value: "0".into(),
                }],
            )
            .await;
        store.fail_response(first, "origin reset").await;
        let both = mirror.sync(&store).await;
        assert_eq!(Mirror::ids(&both), vec![first, second]);
        assert_eq!(both.records[0].error.as_deref(), Some("origin reset"));
        assert_eq!(both.records[1].response_trailers.len(), 1);

        store.record_request_body(second, b"body", 4, false).await;
        let body = mirror.sync(&store).await;
        assert_eq!(Mirror::ids(&body), vec![second]);
        assert_eq!(body.records[0].request_body_bytes, 4);
        assert!(body.records[0].request_body_base64.is_none());

        assert!(!body.records[0].modified);
        store.complete(second, 200, Vec::new(), true).await;
        let modified = mirror.sync(&store).await;
        assert_eq!(Mirror::ids(&modified), vec![second]);
        assert!(modified.records[0].modified);
        store.complete(second, 200, Vec::new(), false).await;
        assert!(store.record(second).await.unwrap().modified);
    }

    #[tokio::test]
    async fn changes_report_streamed_body_completion() {
        let store = Arc::new(enabled_store("changes-stream", 10).await);
        let id = store
            .begin(begin("http://example.test/stream"))
            .await
            .unwrap();
        let mut mirror = Mirror::default();
        mirror.sync(&store).await;
        let mut writer = store.body_writer(id, false).await.unwrap();
        writer.observe(b"chunk").await;
        writer.finish().await;
        let finished = mirror.sync(&store).await;
        assert_eq!(Mirror::ids(&finished), vec![id]);
        assert_eq!(finished.records[0].response_body_bytes, 5);
    }

    #[tokio::test]
    async fn changes_report_records_leaving_the_summary_window() {
        let store = enabled_store("changes-window", 2).await;
        let mut mirror = Mirror::default();
        let one = store.begin(begin("http://example.test/1")).await.unwrap();
        let two = store.begin(begin("http://example.test/2")).await.unwrap();
        mirror.sync(&store).await;

        let three = store.begin(begin("http://example.test/3")).await.unwrap();
        let evicted = mirror.sync(&store).await;
        assert_eq!(Mirror::ids(&evicted), vec![three]);
        assert_eq!(evicted.removed_ids, vec![one]);

        // A record that was added and pushed out between two reads is
        // reported only as removed; changes outside the window are hidden.
        store.complete(one, 204, Vec::new(), false).await;
        let four = store.begin(begin("http://example.test/4")).await.unwrap();
        let five = store.begin(begin("http://example.test/5")).await.unwrap();
        let six = store.begin(begin("http://example.test/6")).await.unwrap();
        let batch = mirror.sync(&store).await;
        assert_eq!(Mirror::ids(&batch), vec![five, six]);
        assert_eq!(batch.removed_ids, vec![two, three, four]);
    }

    #[tokio::test]
    async fn clear_and_summary_limit_changes_require_a_full_list() {
        let store = enabled_store("changes-clear", 3).await;
        let mut mirror = Mirror::default();
        store.begin(begin("http://example.test/1")).await.unwrap();
        mirror.sync(&store).await;
        let before_clear = mirror.cursor.clone();

        store.clear().await;
        let cleared = mirror.sync(&store).await;
        assert!(cleared.reset);
        assert!(cleared.records.is_empty());
        // An unchanged reader after the reset stays incremental.
        assert!(!mirror.sync(&store).await.reset);
        assert!(store.changes(before_clear.as_deref()).await.reset);

        let next = store.begin(begin("http://example.test/2")).await.unwrap();
        let added = mirror.sync(&store).await;
        assert!(!added.reset);
        assert_eq!(Mirror::ids(&added), vec![next]);

        let mut settings = store.status().await.settings;
        settings.memory_summary_limit = 1;
        store.configure(settings.clone()).await.unwrap();
        assert!(mirror.sync(&store).await.reset);
        // Reapplying the same limit keeps cursors valid.
        store.configure(settings).await.unwrap();
        assert!(!mirror.sync(&store).await.reset);
    }

    #[tokio::test]
    async fn unusable_cursors_return_the_full_list() {
        let store = enabled_store("changes-cursor", 5).await;
        store.begin(begin("http://example.test/1")).await.unwrap();
        let current = store.changes(None).await;
        let other = enabled_store("changes-cursor-other", 5).await;
        let foreign = other.changes(None).await.cursor;
        assert_ne!(foreign, current.cursor);
        let (epoch, _) = current.cursor.split_once('-').unwrap();
        for cursor in [
            foreign,
            "garbage".to_string(),
            format!("{epoch}-x"),
            format!("{epoch}-{}", current.revision + 1),
            format!("zz-{}", current.revision),
        ] {
            let changes = store.changes(Some(cursor.as_str())).await;
            assert!(changes.reset, "{cursor} forces a full list");
            assert_eq!(changes.records, current.records);
            assert!(changes.removed_ids.is_empty());
        }
        assert!(!store.changes(Some(&current.cursor)).await.reset);
    }

    #[tokio::test]
    async fn cursors_older_than_retained_removals_return_the_full_list() {
        let store = store("changes-stale");
        store
            .configure(ControlHttpCaptureSettings {
                enabled: true,
                memory_summary_limit: 1,
                request_limit: MAX_REQUEST_LIMIT,
                ..Default::default()
            })
            .await
            .unwrap();
        store.begin(begin("http://example.test/0")).await.unwrap();
        let stale = store.changes(None).await.cursor;
        for index in 0..MAX_SUMMARY_REMOVALS {
            store
                .begin(begin(&format!("http://example.test/{index}")))
                .await
                .unwrap();
        }
        // Exactly the retained removals: the old cursor still works.
        let retained = store.changes(Some(&stale)).await;
        assert!(!retained.reset);
        assert_eq!(retained.removed_ids.len(), MAX_SUMMARY_REMOVALS);
        let mut mirror = Mirror::default();
        mirror.sync(&store).await;

        store
            .begin(begin("http://example.test/last"))
            .await
            .unwrap();
        assert!(store.changes(Some(&stale)).await.reset);
        // A reader that kept up is unaffected by the dropped history.
        let recent = mirror.sync(&store).await;
        assert!(!recent.reset);
        assert_eq!(recent.removed_ids.len(), 1);
    }

    #[tokio::test]
    async fn changes_track_the_snapshot_through_mixed_operations() {
        let store = Arc::new(enabled_store("changes-mixed", 4).await);
        let mut mirror = Mirror::default();
        let mut ids = Vec::new();
        for step in 0u64..60 {
            match step % 7 {
                0 | 3 | 5 => ids.push(
                    store
                        .begin(begin(&format!("http://example.test/{step}")))
                        .await
                        .unwrap(),
                ),
                1 => {
                    if let Some(id) = ids.iter().rev().nth(2) {
                        store.complete(*id, 200, Vec::new(), false).await;
                    }
                }
                2 => {
                    if let Some(id) = ids.first() {
                        store.fail(*id, "mock failure").await;
                    }
                }
                4 if step % 3 == 0 => {
                    store.clear().await;
                    ids.clear();
                }
                _ => {
                    if let Some(id) = ids.last() {
                        store.record_request_body(*id, b"mock", 4, false).await;
                    }
                }
            }
            if step % 2 == 0 {
                mirror.sync(&store).await;
            }
        }
        mirror.sync(&store).await;
    }

    #[tokio::test]
    async fn capture_is_opt_in_and_records_headers() {
        let store = store("headers");
        assert!(store.begin(begin("http://example.test/")).await.is_none());
        assert!(store.status().await.storage_path.is_none());
        let settings = ControlHttpCaptureSettings {
            enabled: true,
            ..Default::default()
        };
        store.configure(settings).await.unwrap();
        assert!(store.status().await.storage_path.is_some());
        let id = store.begin(begin("http://example.test/")).await.unwrap();
        store
            .complete(
                id,
                204,
                vec![ControlHttpCaptureHeader {
                    name: "Content-Length".into(),
                    value: "0".into(),
                }],
                false,
            )
            .await;
        let records = store.records().await;
        assert_eq!(records.records.len(), 1);
        assert_eq!(records.records[0].status_code, Some(204));
        assert_eq!(records.records[0].request_headers[0].name, "Accept");
    }

    #[tokio::test]
    async fn named_rule_session_forces_capture_while_global_capture_is_disabled() {
        let store = store("always-capture");
        store
            .configure(ControlHttpCaptureSettings {
                capture_filter: ControlHttpCaptureFilter {
                    mode: ControlHttpCaptureFilterMode::Exclude,
                    keywords: vec!["example.test".into()],
                    ..Default::default()
                },
                ..Default::default()
            })
            .await
            .unwrap();
        let mut request = begin("http://example.test/forced");
        request.capture_session = Some("debug-session".into());
        let id = store.begin(request).await.unwrap();

        let records = store.records().await;
        assert_eq!(records.records.len(), 1);
        assert_eq!(records.records[0].id, id);
        assert_eq!(
            records.records[0].capture_session.as_deref(),
            Some("debug-session")
        );
        assert!(!store.status().await.settings.enabled);
    }

    #[tokio::test]
    async fn failed_capture_is_terminal_and_exposes_the_error() {
        let store = store("failed");
        store
            .configure(ControlHttpCaptureSettings {
                enabled: true,
                ..Default::default()
            })
            .await
            .unwrap();
        let id = store
            .begin(begin("http://example.test/fail"))
            .await
            .unwrap();
        store.fail(id, "origin reset").await;

        let record = store.record(id).await.unwrap();
        assert!(record.completed_unix_ms.is_some());
        assert_eq!(record.error.as_deref(), Some("origin reset"));
        assert_eq!(record.status_code, None);
    }

    #[tokio::test]
    async fn request_limit_stops_the_session() {
        let store = store("request-limit");
        store
            .configure(ControlHttpCaptureSettings {
                enabled: true,
                request_limit: 1,
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(
            store
                .begin(begin("http://example.test/one"))
                .await
                .is_some()
        );
        assert!(
            store
                .begin(begin("http://example.test/two"))
                .await
                .is_none()
        );
        let status = store.status().await;
        assert!(!status.settings.enabled);
        assert_eq!(status.stop_reason.as_deref(), Some("request_limit"));
    }

    #[tokio::test]
    async fn summaries_are_bounded_and_bodies_load_on_demand() {
        let store = store("summary-detail");
        store
            .configure(ControlHttpCaptureSettings {
                enabled: true,
                memory_summary_limit: 1,
                ..Default::default()
            })
            .await
            .unwrap();
        let first = store.begin(begin("http://example.test/one")).await.unwrap();
        store.record_request_body(first, b"request", 7, false).await;
        store
            .record_response_body(first, b"response", 8, false)
            .await;
        let second = store.begin(begin("http://example.test/two")).await.unwrap();

        let summaries = store.records().await;
        assert_eq!(summaries.records.len(), 1);
        assert_eq!(summaries.records[0].id, second);
        assert!(summaries.records[0].request_body_base64.is_none());

        let detail = store.record(first).await.unwrap();
        assert_eq!(
            detail.request_body_base64.as_deref(),
            Some(
                base64::engine::general_purpose::STANDARD
                    .encode(b"request")
                    .as_str()
            )
        );
        assert_eq!(
            detail.response_body_base64.as_deref(),
            Some(
                base64::engine::general_purpose::STANDARD
                    .encode(b"response")
                    .as_str()
            )
        );
    }

    #[tokio::test]
    async fn streamed_bodies_are_written_incrementally_and_respect_the_global_limit() {
        let store = Arc::new(store("streamed-body"));
        store
            .configure(ControlHttpCaptureSettings {
                enabled: true,
                size_limit_bytes: 1024 * 1024,
                ..Default::default()
            })
            .await
            .unwrap();
        let id = store
            .begin(begin("http://example.test/large"))
            .await
            .unwrap();
        let mut writer = store.body_writer(id, true).await.unwrap();
        let first = vec![b'a'; 64 * 1024];
        writer.observe(&first).await;
        writer.file.as_mut().unwrap().flush().await.unwrap();

        let temporary = store.body_path(id, true).with_extension("stream.tmp");
        assert_eq!(
            tokio::fs::metadata(&temporary).await.unwrap().len(),
            64 * 1024
        );

        let second = vec![b'b'; 1024 * 1024];
        writer.observe(&second).await;
        writer.finish().await;

        let status = store.status().await;
        assert!(!status.settings.enabled);
        assert_eq!(status.stop_reason.as_deref(), Some("size_limit"));
        assert_eq!(status.captured_bytes, 1024 * 1024);
        let detail = store.record(id).await.unwrap();
        assert_eq!(
            detail.request_body_bytes,
            (first.len() + second.len()) as u64
        );
        assert!(detail.request_body_truncated);
        let body = base64::engine::general_purpose::STANDARD
            .decode(detail.request_body_base64.unwrap())
            .unwrap();
        assert!(body.starts_with(&first));
        assert!(body.len() < first.len() + second.len());
    }

    #[test]
    fn capture_globs_agree_with_the_byte_matcher() {
        // Original dynamic program, including literal '*' bytes in the URL.
        fn reference(pattern: &str, value: &str) -> bool {
            let pattern = pattern.to_ascii_lowercase().into_bytes();
            let value = value.to_ascii_lowercase().into_bytes();
            let mut previous = vec![false; value.len() + 1];
            previous[0] = true;
            for token in pattern {
                let mut current = vec![false; value.len() + 1];
                if token == b'*' {
                    current[0] = previous[0];
                }
                for index in 1..=value.len() {
                    current[index] = match token {
                        b'*' => previous[index] || current[index - 1],
                        b'?' => previous[index - 1],
                        byte => previous[index - 1] && byte == value[index - 1],
                    };
                }
                previous = current;
            }
            previous[value.len()]
        }

        let mut words = vec![String::new()];
        let mut start = 0;
        for _ in 0..3 {
            let end = words.len();
            for index in start..end {
                for token in ["a", "A", "*", "?", "é", "/"] {
                    words.push(format!("{}{token}", words[index]));
                }
            }
            start = end;
        }
        for pattern in &words {
            for value in &words {
                assert_eq!(
                    wildcard_matches(pattern, value),
                    reference(pattern, value),
                    "{pattern:?} {value:?}"
                );
            }
        }
        for (pattern, value) in [
            ("a*ab*ab*a", "aabababababa"),
            ("a*a*a", "aa"),
            ("*ab**?c*ab", "ababcab"),
            ("*ab**?c*ab", "ababcac"),
            ("[ab]*", "abc"),
            ("[ab]*", "[AB]c"),
            ("*???/a", "例/A"),
        ] {
            assert_eq!(wildcard_matches(pattern, value), reference(pattern, value));
        }
    }

    #[test]
    fn capture_filters_keep_host_boundaries_and_first_match_precedence() {
        assert!(domain_has_suffix("子.EXAMPLE.Test", "example.test"));
        assert!(!domain_has_suffix("子example.test", "example.test"));
        assert!(!domain_has_suffix("例", "aa"));
        let url = "https://MOCK.example.test:443/private";
        let host = capture_target_host(url);
        let mut patterns = vec!["-*private*".into(), "*.example.test".into(), "-*".into()];
        assert!(ordered_url_patterns_allow(&patterns, url, host));
        patterns.swap(1, 2);
        assert!(!ordered_url_patterns_allow(&patterns, url, host));

        let mut filter = ControlHttpCaptureFilter {
            hide_crash_reporters: false,
            only_http: true,
            hide_udp: true,
            ..Default::default()
        };
        assert!(!capture_filter_allows(&filter, url, false, false));
        assert!(!capture_filter_allows(&filter, url, true, true));
        assert!(capture_filter_allows(&filter, url, false, true));
        filter.mode = ControlHttpCaptureFilterMode::Exclude;
        filter.keywords = vec![" ".into(), " PRIVATE  ".into()];
        assert!(!capture_filter_allows(&filter, url, false, true));
        assert!(capture_filter_allows(&filter, "example.test", false, true));
    }

    #[test]
    fn surge_style_filters_match_keywords_and_ordered_wildcards() {
        let mut filter = ControlHttpCaptureFilter {
            mode: ControlHttpCaptureFilterMode::Include,
            keywords: vec!["/api/".into()],
            ..Default::default()
        };
        assert!(capture_filter_allows(
            &filter,
            "https://example.test/api/users",
            false,
            true
        ));
        assert!(!capture_filter_allows(
            &filter,
            "https://example.test/assets/app.js",
            false,
            true
        ));

        filter.mode = ControlHttpCaptureFilterMode::Wildcard;
        filter.keywords = vec!["-*private*".into(), "https://*.test/*".into()];
        assert!(!capture_filter_allows(
            &filter,
            "https://private.test/api",
            false,
            true
        ));
        assert!(capture_filter_allows(
            &filter,
            "https://public.test/api",
            false,
            true
        ));
    }

    #[test]
    fn default_mitm_overrides_exclude_sensitive_hosts_and_ip_addresses() {
        let patterns = ControlHttpCaptureSettings::default().auto_mitm_hostnames;
        assert!(!ordered_host_patterns_allow(&patterns, "api.icloud.com"));
        assert!(!ordered_host_patterns_allow(&patterns, "17.0.0.1"));
        assert!(ordered_host_patterns_allow(&patterns, "example.test"));
    }
}
