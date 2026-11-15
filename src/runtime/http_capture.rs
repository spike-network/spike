use crate::runtime::{
    CONTROL_HTTP_CAPTURE_SCHEMA_VERSION, ControlClientMetadata, ControlHttpCaptureEdit,
    ControlHttpCaptureFilter, ControlHttpCaptureFilterMode, ControlHttpCaptureHeader,
    ControlHttpCaptureRecord, ControlHttpCaptureRecords, ControlHttpCaptureSettings,
    ControlHttpCaptureStatus, ControlProcessMetadata,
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

#[derive(Debug, Default)]
struct HttpCaptureState {
    settings: ControlHttpCaptureSettings,
    started_unix_ms: Option<u64>,
    stopped_unix_ms: Option<u64>,
    stop_reason: Option<String>,
    captured_bytes: u64,
    sequence: u64,
    records: VecDeque<ControlHttpCaptureRecord>,
}

#[derive(Debug)]
pub(crate) struct HttpCaptureStore {
    next_id: AtomicU64,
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
    pub(crate) fn new(storage_path: PathBuf) -> Self {
        if let Err(error) = std::fs::remove_dir_all(&storage_path)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(
                path = %storage_path.display(),
                %error,
                "remove stale HTTP capture directory failed"
            );
        }
        Self {
            next_id: AtomicU64::new(1),
            storage_path,
            state: RwLock::new(HttpCaptureState::default()),
        }
    }

    pub(crate) async fn configure(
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
        state.settings = settings;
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

    pub(crate) async fn records(&self) -> ControlHttpCaptureRecords {
        let now = unix_time_millis();
        let mut state = self.state.write().await;
        expire(&mut state, now);
        ControlHttpCaptureRecords {
            schema_version: CONTROL_HTTP_CAPTURE_SCHEMA_VERSION,
            ok: true,
            sequence: state.sequence,
            records: state
                .records
                .iter()
                .rev()
                .take(state.settings.memory_summary_limit)
                .cloned()
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect(),
        }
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
                .filter(|record| record.id > after)
                .take(limit.clamp(1, 500))
                .cloned()
                .collect(),
        }
    }

    pub(crate) async fn record(&self, id: u64) -> Option<ControlHttpCaptureRecord> {
        let mut record = {
            let state = self.state.read().await;
            state.records.iter().find(|record| record.id == id).cloned()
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
            request_headers: begin.request_headers,
            response_headers: Vec::new(),
            response_trailers: Vec::new(),
            request_body_bytes: 0,
            response_body_bytes: 0,
            request_body_base64: None,
            response_body_base64: None,
            request_body_truncated: false,
            response_body_truncated: false,
            policy: begin.policy,
            process: begin.process,
            client: begin.client,
        };
        state.records.push_back(record.clone());
        state.sequence = state.sequence.saturating_add(1);
        if state.records.len() >= state.settings.request_limit {
            stop(&mut state, now, "request_limit");
        }
        drop(state);
        self.persist_record(&record).await;
        Some(id)
    }

    pub(crate) async fn complete(
        &self,
        id: u64,
        status_code: u16,
        response_headers: Vec<ControlHttpCaptureHeader>,
    ) {
        let now = unix_time_millis();
        let mut state = self.state.write().await;
        let bytes = response_headers
            .iter()
            .map(|header| header.name.len().saturating_add(header.value.len()) as u64)
            .sum::<u64>();
        let Some(record) = state.records.iter_mut().find(|record| record.id == id) else {
            return;
        };
        record.completed_unix_ms = Some(now);
        record.status_code = Some(status_code);
        record.response_headers = response_headers;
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
        let Some(record) = state.records.iter_mut().find(|record| record.id == id) else {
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
        let Some(record) = state.records.iter_mut().find(|record| record.id == id) else {
            return;
        };
        record.completed_unix_ms = Some(now);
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
            if !state.settings.capture_bodies || !state.records.iter().any(|record| record.id == id)
            {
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
        let Some(record) = state.records.iter_mut().find(|record| record.id == id) else {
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
        if !state.settings.capture_bodies || !state.records.iter().any(|record| record.id == id) {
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
        let Some(record) = state.records.iter_mut().find(|record| record.id == id) else {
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
    let host = capture_target_host(target);
    if filter.hide_apple
        && (domain_has_suffix(host, "apple.com") || domain_has_suffix(host, "icloud.com"))
    {
        return false;
    }
    if filter.hide_crash_reporters && is_crash_reporter_host(host) {
        return false;
    }
    let target_lower = target.to_ascii_lowercase();
    match filter.mode {
        ControlHttpCaptureFilterMode::None => true,
        ControlHttpCaptureFilterMode::Include => filter
            .keywords
            .iter()
            .map(|keyword| keyword.trim().to_ascii_lowercase())
            .filter(|keyword| !keyword.is_empty())
            .any(|keyword| target_lower.contains(&keyword)),
        ControlHttpCaptureFilterMode::Exclude => !filter
            .keywords
            .iter()
            .map(|keyword| keyword.trim().to_ascii_lowercase())
            .filter(|keyword| !keyword.is_empty())
            .any(|keyword| target_lower.contains(&keyword)),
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
    let host = host.to_ascii_lowercase();
    let suffix = suffix.to_ascii_lowercase();
    host == suffix
        || host
            .strip_suffix(&suffix)
            .is_some_and(|prefix| prefix.ends_with('.'))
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
        if wildcard_matches(pattern, candidate) || (!excluded && wildcard_matches(pattern, host)) {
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
        }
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
