//! Bounded runtime event journal and tracing capture for the control API.

use crate::runtime::{
    CONTROL_EVENT_SCHEMA_VERSION, CONTROL_LOG_SCHEMA_VERSION, ControlConnection, ControlEvent,
    ControlEventAction, ControlEvents, ControlLogEntry, ControlLogs,
};
use arc_swap::ArcSwapOption;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::borrow::Cow;
use std::collections::{BTreeMap, VecDeque};
use std::fmt::Debug;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::broadcast;
use tracing::field::{Field, Visit};
use tracing::{Event, Id, Subscriber};
use tracing_subscriber::Layer;
use tracing_subscriber::layer::Context;
use tracing_subscriber::registry::LookupSpan;

const MAX_LOG_FIELDS: usize = 64;
const MAX_LOG_VALUE_BYTES: usize = 2048;
const MAX_LOG_MESSAGE_BYTES: usize = 4096;

#[derive(Default)]
pub(crate) struct EventFilter<'a> {
    pub kind: Option<&'a str>,
    pub category: Option<&'a str>,
    pub severity: Option<&'a str>,
    pub exclude_logs: bool,
}

/// A journal entry. A finished connection keeps its shared record, whose JSON
/// is built only for readers, because most entries are evicted unread.
#[derive(Debug)]
pub struct RuntimeEvent {
    /// `data` stays null while `connection` holds the payload.
    event: ControlEvent,
    connection: Option<Arc<ControlConnection>>,
}

impl RuntimeEvent {
    pub fn sequence(&self) -> u64 {
        self.event.sequence
    }

    pub fn kind(&self) -> &str {
        &self.event.kind
    }

    /// The event as the control API reports it.
    pub fn control(&self) -> Cow<'_, ControlEvent> {
        match &self.connection {
            None => Cow::Borrowed(&self.event),
            Some(connection) => Cow::Owned(ControlEvent {
                data: event_data(connection.as_ref()),
                ..self.event.clone()
            }),
        }
    }
}

/// Published events are immutable: the journal, broadcast subscribers, and the
/// publisher share one allocation instead of each holding a deep copy.
#[derive(Debug)]
struct EventState {
    sequence: u64,
    recent_events: VecDeque<Arc<RuntimeEvent>>,
    recent_logs: VecDeque<Arc<RuntimeEvent>>,
    evicted_events_through: u64,
    evicted_logs_through: u64,
}

#[derive(Debug)]
pub struct RuntimeEventLog {
    namespace: String,
    state: Mutex<EventState>,
    sender: broadcast::Sender<Arc<RuntimeEvent>>,
    max_recent: usize,
}

impl RuntimeEventLog {
    pub fn new(max_recent: usize) -> Arc<Self> {
        let max_recent = max_recent.max(64);
        let (sender, _) = broadcast::channel(max_recent.min(4096));
        Arc::new(Self {
            namespace: format!("{:032x}", rand::random::<u128>()),
            state: Mutex::new(EventState {
                sequence: 0,
                recent_events: VecDeque::with_capacity(max_recent.min(4096)),
                recent_logs: VecDeque::with_capacity(max_recent.min(4096)),
                evicted_events_through: 0,
                evicted_logs_through: 0,
            }),
            sender,
            max_recent,
        })
    }

    pub(crate) fn publish<T>(&self, kind: impl Into<String>, data: T) -> Arc<RuntimeEvent>
    where
        T: Serialize,
    {
        self.publish_value(kind, event_data(data))
    }

    /// Publishes a payload already built by [`event_data`], so callers can
    /// serialize borrowed fields before moving them elsewhere.
    pub(crate) fn publish_value(&self, kind: impl Into<String>, data: Value) -> Arc<RuntimeEvent> {
        self.publish_event(kind.into(), data, None)
    }

    /// Publishes a connection record without serializing it.
    pub(crate) fn publish_connection(
        &self,
        kind: impl Into<String>,
        connection: Arc<ControlConnection>,
    ) -> Arc<RuntimeEvent> {
        self.publish_event(kind.into(), Value::Null, Some(connection))
    }

    fn publish_event(
        &self,
        kind: String,
        data: Value,
        connection: Option<Arc<ControlConnection>>,
    ) -> Arc<RuntimeEvent> {
        let metadata = classify_event(&kind, &data);
        let mut event = ControlEvent {
            event_namespace: self.namespace.clone(),
            sequence: 0,
            occurred_at_unix_ms: 0,
            kind,
            category: metadata.category.into(),
            severity: metadata.severity.into(),
            summary: metadata.summary.into(),
            action: metadata.action.map(|(target, label)| ControlEventAction {
                target: target.into(),
                label: label.into(),
            }),
            data,
        };
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        state.sequence = state.sequence.saturating_add(1);
        event.sequence = state.sequence;
        event.occurred_at_unix_ms = unix_time_ms();
        let event = Arc::new(RuntimeEvent { event, connection });
        if event.kind() == "log" {
            state.recent_logs.push_back(Arc::clone(&event));
            while state.recent_logs.len() > self.max_recent {
                if let Some(evicted) = state.recent_logs.pop_front() {
                    state.evicted_logs_through = evicted.sequence();
                }
            }
        } else {
            state.recent_events.push_back(Arc::clone(&event));
            while state.recent_events.len() > self.max_recent {
                if let Some(evicted) = state.recent_events.pop_front() {
                    state.evicted_events_through = evicted.sequence();
                }
            }
        }
        // Publish in sequence order: concurrent producers must not let a
        // newer broadcast overtake an older event after releasing the lock.
        let _ = self.sender.send(Arc::clone(&event));
        event
    }

    pub(crate) fn publish_log(
        &self,
        level: String,
        target: String,
        message: String,
        fields: BTreeMap<String, Value>,
    ) {
        self.publish(
            "log",
            LogPayload {
                level,
                target,
                message,
                fields,
            },
        );
    }

    pub fn snapshot(&self, after: u64, limit: usize, kind: Option<&str>) -> ControlEvents {
        self.snapshot_filtered(
            after,
            limit,
            EventFilter {
                kind,
                ..Default::default()
            },
        )
    }

    pub(crate) fn script_records(
        &self,
        script: Option<&str>,
        limit: usize,
        logbook_only: bool,
    ) -> ControlEvents {
        let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let mut events = state
            .recent_events
            .iter()
            .rev()
            .filter(|event| {
                (event.kind() == "script.logbook"
                    || (!logbook_only && event.kind() == "script.log"))
                    && script.is_none_or(|name| {
                        event
                            .event
                            .data
                            .get("script")
                            .and_then(Value::as_str)
                            .is_some_and(|value| value.eq_ignore_ascii_case(name))
                    })
            })
            .take(limit.clamp(1, 1_000))
            .map(|event| event.control().into_owned())
            .collect::<Vec<_>>();
        events.reverse();
        ControlEvents {
            event_namespace: self.namespace.clone(),
            schema_version: CONTROL_EVENT_SCHEMA_VERSION,
            ok: true,
            sequence: state.sequence,
            oldest_sequence: state
                .recent_events
                .front()
                .map_or(state.sequence, |event| event.sequence()),
            next_sequence: state.sequence,
            truncated: false,
            events,
        }
    }

    pub(crate) fn namespace(&self) -> &str {
        &self.namespace
    }

    pub(crate) fn resolve_cursor(&self, after: u64, namespace: Option<&str>) -> (u64, bool) {
        let reset = namespace.is_some_and(|namespace| namespace != self.namespace)
            || after > self.metrics().0;
        (if reset { 0 } else { after }, reset)
    }

    pub(crate) fn stream_snapshot(
        &self,
        after: u64,
        initial_limit: usize,
        kind: Option<&str>,
    ) -> ControlEvents {
        // A resume must drain all retained entries through the captured high
        // water mark. Both journals are bounded; one locked read avoids races
        // with eviction between pages. Initial connections retain tail semantics.
        let limit = if after == 0 {
            initial_limit
        } else {
            self.max_recent.saturating_mul(2)
        };
        self.snapshot(after, limit, kind)
    }

    pub(crate) fn snapshot_filtered(
        &self,
        after: u64,
        limit: usize,
        filter: EventFilter<'_>,
    ) -> ControlEvents {
        let EventFilter {
            kind,
            category,
            severity,
            exclude_logs,
        } = filter;
        let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let include_logs = !exclude_logs
            && kind.is_none_or(|kind| kind == "log")
            && category.is_none_or(|category| category == "log");
        let include_events = kind.is_none_or(|kind| kind != "log")
            && category.is_none_or(|category| category != "log");
        let oldest_sequence = [
            include_events
                .then(|| state.recent_events.front().map(|event| event.sequence()))
                .flatten(),
            include_logs
                .then(|| state.recent_logs.front().map(|event| event.sequence()))
                .flatten(),
        ]
        .into_iter()
        .flatten()
        .min()
        .unwrap_or(state.sequence);
        let truncated = after > 0
            && ((include_events && after < state.evicted_events_through)
                || (include_logs && after < state.evicted_logs_through));
        let event_start = if include_events {
            state
                .recent_events
                .partition_point(|event| event.sequence() <= after)
        } else {
            state.recent_events.len()
        };
        let log_start = if include_logs {
            state
                .recent_logs
                .partition_point(|event| event.sequence() <= after)
        } else {
            state.recent_logs.len()
        };
        let matches = |event: &&Arc<RuntimeEvent>| {
            kind.is_none_or(|kind| event.kind() == kind)
                && category.is_none_or(|category| event.event.category == category)
                && severity.is_none_or(|severity| event.event.severity == severity)
        };
        let events = state.recent_events.range(event_start..).filter(matches);
        let logs = state.recent_logs.range(log_start..).filter(matches);
        // Initial reads select the latest page backwards; cursor reads select
        // the first page forwards. Neither path sorts or allocates all matches.
        let (mut events, has_more) = if after == 0 {
            merge_event_page(events.rev(), logs.rev(), limit, true)
        } else {
            merge_event_page(events, logs, limit, false)
        };
        if after == 0 {
            events.reverse();
        }
        let sequence = state.sequence;
        drop(state);
        let next_sequence = if after > 0 && has_more {
            events.last().map_or(after, |event| event.sequence())
        } else {
            sequence
        };
        ControlEvents {
            event_namespace: self.namespace.clone(),
            schema_version: CONTROL_EVENT_SCHEMA_VERSION,
            ok: true,
            sequence,
            oldest_sequence,
            next_sequence,
            truncated,
            // Building the payloads must not hold up publishers.
            events: events
                .iter()
                .map(|event| event.control().into_owned())
                .collect(),
        }
    }

    // Kept only for differential tests and same-binary performance comparisons.
    #[cfg(any(test, feature = "bench-internals"))]
    fn snapshot_filtered_reference(
        &self,
        after: u64,
        limit: usize,
        kind: Option<&str>,
        category: Option<&str>,
        severity: Option<&str>,
    ) -> ControlEvents {
        let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let include_logs = kind.is_none_or(|kind| kind == "log")
            && category.is_none_or(|category| category == "log");
        let include_events = kind.is_none_or(|kind| kind != "log")
            && category.is_none_or(|category| category != "log");
        let oldest_sequence = [
            include_events
                .then(|| state.recent_events.front().map(|event| event.sequence()))
                .flatten(),
            include_logs
                .then(|| state.recent_logs.front().map(|event| event.sequence()))
                .flatten(),
        ]
        .into_iter()
        .flatten()
        .min()
        .unwrap_or(state.sequence);
        let truncated = after > 0
            && ((include_events && after < state.evicted_events_through)
                || (include_logs && after < state.evicted_logs_through));
        let mut matching = state
            .recent_events
            .iter()
            .filter(|_| include_events)
            .chain(state.recent_logs.iter().filter(|_| include_logs))
            .filter(|event| {
                event.sequence() > after
                    && kind.is_none_or(|kind| event.kind() == kind)
                    && category.is_none_or(|category| event.event.category == category)
                    && severity.is_none_or(|severity| event.event.severity == severity)
            })
            .collect::<Vec<_>>();
        matching.sort_unstable_by_key(|event| event.sequence());
        let start = if after == 0 {
            matching.len().saturating_sub(limit)
        } else {
            0
        };
        let has_more = after > 0 && matching.len().saturating_sub(start) > limit;
        let events = matching
            .into_iter()
            .skip(start)
            .take(limit)
            .map(|event| event.control().into_owned())
            .collect::<Vec<_>>();
        let next_sequence = if has_more {
            events.last().map_or(after, |event| event.sequence)
        } else {
            state.sequence
        };
        ControlEvents {
            event_namespace: self.namespace.clone(),
            schema_version: CONTROL_EVENT_SCHEMA_VERSION,
            ok: true,
            sequence: state.sequence,
            oldest_sequence,
            next_sequence,
            truncated,
            events,
        }
    }

    pub(crate) fn logs(&self, after: u64, limit: usize) -> ControlLogs {
        let events = self.snapshot(after, limit, Some("log"));
        let entries = events
            .events
            .iter()
            .filter_map(control_log_entry_from_event)
            .collect();
        ControlLogs {
            event_namespace: self.namespace.clone(),
            schema_version: CONTROL_LOG_SCHEMA_VERSION,
            ok: true,
            sequence: events.sequence,
            oldest_sequence: events.oldest_sequence,
            next_sequence: events.next_sequence,
            truncated: events.truncated,
            entries,
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Arc<RuntimeEvent>> {
        self.sender.subscribe()
    }

    /// The next event about task `id` whose kind is one of `kinds`.
    #[cfg(test)]
    pub(crate) async fn next_task_event(
        events: &mut broadcast::Receiver<Arc<RuntimeEvent>>,
        id: u64,
        kinds: &[&str],
    ) -> Arc<RuntimeEvent> {
        loop {
            let event = events.recv().await.expect("task events were lost");
            if kinds.contains(&event.kind()) && event.control().data["id"] == id {
                return event;
            }
        }
    }

    pub(crate) fn metrics(&self) -> (u64, usize) {
        let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        (
            state.sequence,
            state.recent_events.len() + state.recent_logs.len(),
        )
    }
}

fn merge_event_page<'a>(
    left: impl Iterator<Item = &'a Arc<RuntimeEvent>>,
    right: impl Iterator<Item = &'a Arc<RuntimeEvent>>,
    limit: usize,
    descending: bool,
) -> (Vec<Arc<RuntimeEvent>>, bool) {
    let mut left = left.peekable();
    let mut right = right.peekable();
    let mut page = Vec::new();
    while page.len() < limit {
        let take_left = match (left.peek(), right.peek()) {
            (Some(left), Some(right)) if descending => left.sequence() > right.sequence(),
            (Some(left), Some(right)) => left.sequence() <= right.sequence(),
            (Some(_), None) => true,
            (None, Some(_)) => false,
            (None, None) => break,
        };
        if let Some(event) = if take_left { left.next() } else { right.next() } {
            page.push(Arc::clone(event));
        }
    }
    let has_more = !descending && (left.peek().is_some() || right.peek().is_some());
    (page, has_more)
}

#[cfg(feature = "bench-internals")]
#[doc(hidden)]
pub mod bench {
    use super::*;

    pub struct EventLogFixture {
        log: Arc<RuntimeEventLog>,
        after: u64,
    }

    impl EventLogFixture {
        pub fn new(entries: usize) -> Self {
            let log = RuntimeEventLog::new(entries);
            for index in 0..entries {
                log.publish_log(
                    "info".into(),
                    "spike".into(),
                    format!("sample-{index} {}", "x".repeat(256)),
                    BTreeMap::new(),
                );
                log.publish("provider.refresh-succeeded", index);
            }
            Self {
                log,
                after: (entries as u64 * 2).saturating_sub(32),
            }
        }

        pub fn snapshot_checksum(&self, legacy: bool, incremental: bool, mixed: bool) -> u64 {
            let after = if incremental { self.after } else { 0 };
            let kind = if mixed { None } else { Some("log") };
            let snapshot = if legacy {
                self.log
                    .snapshot_filtered_reference(after, 16, kind, None, None)
            } else {
                self.log.snapshot(after, 16, kind)
            };
            snapshot
                .next_sequence
                .saturating_add(snapshot.events.len() as u64)
        }
    }
}

struct EventMetadata {
    category: &'static str,
    severity: &'static str,
    summary: &'static str,
    action: Option<(&'static str, &'static str)>,
}

fn classify_event(kind: &str, data: &Value) -> EventMetadata {
    if kind == "log" {
        let level = data.get("level").and_then(Value::as_str).unwrap_or("info");
        return EventMetadata {
            category: "log",
            severity: match level {
                "error" => "error",
                "warn" => "warning",
                "trace" | "debug" => "debug",
                _ => "info",
            },
            summary: "Runtime log entry",
            action: Some(("logs", "Open logs")),
        };
    }
    let category = match kind.split(['.', '-']).next().unwrap_or("runtime") {
        "provider" => "provider",
        "group" => "group",
        "dns" => "dns",
        "network" => "network",
        "outbound" | "tailscale" => "outbound",
        "device" => "device",
        "capture" => "capture",
        "script" => "script",
        "rule" => "rule",
        _ => "runtime",
    };
    let severity = if kind.contains("failed")
        || kind.contains("error")
        || kind == "capture.tun-stopped"
        || kind == crate::runtime::panic_guard::PANIC_EVENT_KIND
    {
        "error"
    } else if kind.contains("fallback") || kind.contains("cancel") || kind.contains("warning") {
        "warning"
    } else {
        "info"
    };
    let (summary, action) = match kind {
        crate::runtime::panic_guard::PANIC_EVENT_KIND => (
            "The core hit an internal error and stopped",
            Some(("diagnostics", "Open diagnostics")),
        ),
        "runtime.reloaded" => (
            "Runtime configuration reloaded",
            Some(("config", "Open config")),
        ),
        "runtime.reload-failed" => (
            "Runtime configuration reload failed",
            Some(("diagnostics", "Open diagnostics")),
        ),
        "provider.refresh-requested" => (
            "Provider refresh started",
            Some(("providers", "Open providers")),
        ),
        "provider.refresh-succeeded" => (
            "Provider refresh completed",
            Some(("providers", "Open providers")),
        ),
        "provider.refresh-failed" => (
            "Provider refresh failed",
            Some(("providers", "Open providers")),
        ),
        "group.selected" => (
            "Policy group selection changed",
            Some(("groups", "Open groups")),
        ),
        "group.selection_cleared" => (
            "Policy group resumed automatic selection",
            Some(("groups", "Open groups")),
        ),
        "group.test-completed" => (
            "Policy group test completed",
            Some(("groups", "Open groups")),
        ),
        "dns.flushed" => (
            "DNS cache flushed",
            Some(("diagnostics", "Open diagnostics")),
        ),
        "network.changed" => (
            "Network environment changed",
            Some(("overview", "Open overview")),
        ),
        "outbound.changed" => ("Outbound mode changed", Some(("overview", "Open overview"))),
        "outbound.fallback" => (
            "Outbound mode fell back to rule routing",
            Some(("overview", "Open overview")),
        ),
        "tailscale.auth-warning" => (
            "Tailscale auth key needs attention",
            Some(("config", "Open config")),
        ),
        "tailscale.authorized" => (
            "Tailscale node authorized",
            Some(("overview", "Open overview")),
        ),
        "device.override-changed" => (
            "LAN device override changed",
            Some(("connections", "Open connections")),
        ),
        "feature.changed" => (
            "Runtime feature changed",
            Some(("overview", "Open overview")),
        ),
        "capture.tun-stopped" => (
            "Virtual network interface stopped accepting packets",
            Some(("overview", "Open overview")),
        ),
        "script.log" | "script.logbook" => ("Script log entry", Some(("logs", "Open logs"))),
        "script.notification" => ("Script notification", None),
        "rule.notification" => ("Rule matched", Some(("config", "Open config"))),
        _ => ("Runtime event", None),
    };
    EventMetadata {
        category,
        severity,
        summary,
        action,
    }
}

#[cfg(test)]
mod metadata_tests {
    use super::*;

    #[test]
    fn classifies_operational_and_log_events() {
        let provider = classify_event("provider.refresh-failed", &Value::Null);
        assert_eq!(provider.category, "provider");
        assert_eq!(provider.severity, "error");
        assert_eq!(provider.action, Some(("providers", "Open providers")));

        let log = classify_event("log", &serde_json::json!({ "level": "warn" }));
        assert_eq!(log.category, "log");
        assert_eq!(log.severity, "warning");

        let auth = classify_event("tailscale.auth-warning", &Value::Null);
        assert_eq!(auth.category, "outbound");
        assert_eq!(auth.severity, "warning");
        assert_eq!(auth.summary, "Tailscale auth key needs attention");
        let authorized = classify_event("tailscale.authorized", &Value::Null);
        assert_eq!(authorized.severity, "info");

        let stopped = classify_event("capture.tun-stopped", &Value::Null);
        assert_eq!(stopped.category, "capture");
        assert_eq!(stopped.severity, "error");
        assert_eq!(
            stopped.summary,
            "Virtual network interface stopped accepting packets"
        );
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct LogPayload {
    level: String,
    target: String,
    message: String,
    fields: BTreeMap<String, Value>,
}

/// Event payload JSON; data that cannot be represented publishes `null`.
pub(crate) fn event_data(data: impl Serialize) -> Value {
    serde_json::to_value(data).unwrap_or(Value::Null)
}

pub(crate) fn control_log_entry_from_event(event: &ControlEvent) -> Option<ControlLogEntry> {
    if event.kind != "log" {
        return None;
    }
    let payload = LogPayload::deserialize(&event.data).ok()?;
    Some(ControlLogEntry {
        event_namespace: event.event_namespace.clone(),
        sequence: event.sequence,
        occurred_at_unix_ms: event.occurred_at_unix_ms,
        level: payload.level,
        target: payload.target,
        message: payload.message,
        fields: payload.fields,
    })
}

fn unix_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| u64::try_from(duration.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

#[derive(Clone)]
pub(crate) struct RuntimeEventLayer {
    events: Arc<ArcSwapOption<RuntimeEventLog>>,
    files: Arc<crate::runtime::log_file::RuntimeLogFiles>,
}

impl RuntimeEventLayer {
    #[cfg(test)]
    pub(crate) fn new(events: Arc<RuntimeEventLog>) -> Self {
        Self {
            events: Arc::new(ArcSwapOption::from(Some(events))),
            files: Arc::default(),
        }
    }

    #[cfg(test)]
    pub(crate) fn from_slot(events: Arc<ArcSwapOption<RuntimeEventLog>>) -> Self {
        Self {
            events,
            files: Arc::default(),
        }
    }

    pub(crate) fn with_files(
        events: Arc<ArcSwapOption<RuntimeEventLog>>,
        files: Arc<crate::runtime::log_file::RuntimeLogFiles>,
    ) -> Self {
        Self { events, files }
    }
}

impl<S> Layer<S> for RuntimeEventLayer
where
    S: Subscriber + for<'lookup> LookupSpan<'lookup>,
{
    fn on_new_span(
        &self,
        attributes: &tracing::span::Attributes<'_>,
        id: &Id,
        context: Context<'_, S>,
    ) {
        let Some(span) = context.span(id) else {
            return;
        };
        let mut fields = RecordedFields::default();
        attributes.record(&mut fields);
        span.extensions_mut().insert(fields);
    }

    fn on_record(&self, id: &Id, values: &tracing::span::Record<'_>, context: Context<'_, S>) {
        let Some(span) = context.span(id) else {
            return;
        };
        let mut extensions = span.extensions_mut();
        let fields = extensions.get_mut::<RecordedFields>();
        if let Some(fields) = fields {
            values.record(fields);
        } else {
            let mut fields = RecordedFields::default();
            values.record(&mut fields);
            extensions.insert(fields);
        }
    }

    fn on_event(&self, event: &Event<'_>, context: Context<'_, S>) {
        let mut fields = BTreeMap::new();
        if let Some(scope) = context.event_scope(event) {
            for span in scope.from_root() {
                if let Some(recorded) = span.extensions().get::<RecordedFields>() {
                    fields.extend(recorded.0.clone());
                }
            }
        }
        let mut event_fields = RecordedFields::default();
        event.record(&mut event_fields);
        fields.extend(event_fields.0);
        let message = fields.remove("message").map(value_text).unwrap_or_default();
        let message = truncate(message, MAX_LOG_MESSAGE_BYTES);
        let level = event.metadata().level().as_str().to_ascii_lowercase();
        let target = event.metadata().target().to_string();
        self.files.write(&level, &target, &message, &fields);
        if let Some(events) = self.events.load_full() {
            events.publish_log(level, target, message, fields);
        }
    }
}

#[derive(Clone, Default)]
struct RecordedFields(BTreeMap<String, Value>);

impl RecordedFields {
    fn insert(&mut self, field: &Field, mut value: Value) {
        if sensitive_field(field.name()) {
            value = Value::String("<redacted>".into());
        }
        if self.0.len() < MAX_LOG_FIELDS || self.0.contains_key(field.name()) {
            self.0.insert(field.name().to_string(), value);
        }
    }
}

impl Visit for RecordedFields {
    fn record_f64(&mut self, field: &Field, value: f64) {
        self.insert(
            field,
            serde_json::Number::from_f64(value).map_or(Value::Null, Value::Number),
        );
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.insert(field, Value::from(value));
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.insert(field, Value::from(value));
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.insert(field, Value::from(value));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.insert(
            field,
            Value::from(truncate(value.to_string(), MAX_LOG_VALUE_BYTES)),
        );
    }

    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        self.insert(
            field,
            Value::from(truncate(format!("{value:?}"), MAX_LOG_VALUE_BYTES)),
        );
    }
}

fn value_text(value: Value) -> String {
    match value {
        Value::String(value) => value,
        value => value.to_string(),
    }
}

fn sensitive_field(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    ["password", "token", "secret", "authorization", "credential"]
        .iter()
        .any(|needle| name.contains(needle))
}

fn truncate(mut value: String, max_bytes: usize) -> String {
    if value.len() <= max_bytes {
        return value;
    }
    let mut end = max_bytes;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value.truncate(end);
    value.push('…');
    value
}

#[cfg(test)]
mod tests {
    #[test]
    fn excluding_logs_keeps_operational_events_and_their_cursor_during_log_bursts() {
        let journal = super::RuntimeEventLog::new(64);
        let first = journal.publish("mock-start", serde_json::json!({}));
        let second = journal.publish("mock-update", serde_json::json!({}));
        for _ in 0..130 {
            journal.publish_log(
                "info".into(),
                "mock".into(),
                "mock-line".into(),
                Default::default(),
            );
        }
        assert_eq!(journal.snapshot(0, 1, None).events[0].kind, "log");
        for cursor in [0, first.sequence()] {
            let page = journal.snapshot_filtered(
                cursor,
                1,
                super::EventFilter {
                    exclude_logs: true,
                    ..Default::default()
                },
            );
            assert!(!page.truncated);
            assert_eq!(page.oldest_sequence, first.sequence());
            assert_eq!(page.events.len(), 1);
            assert_eq!(page.events[0].sequence, second.sequence());
            assert_eq!(page.next_sequence, page.sequence);
        }
    }

    #[test]
    fn journal_identity_is_stable_but_not_reused_by_another_runtime() {
        let old = super::RuntimeEventLog::new(64);
        let new = super::RuntimeEventLog::new(64);
        assert_ne!(old.namespace(), new.namespace());
        let event = new.publish("fixture", serde_json::json!({}));
        assert_eq!(event.control().event_namespace, new.namespace());
        assert_eq!(new.snapshot(0, 1, None).event_namespace, new.namespace());
        assert_eq!(new.logs(0, 1).event_namespace, new.namespace());
        assert_eq!(new.resolve_cursor(100000, None), (0, true));
        assert_eq!(new.resolve_cursor(1, Some(old.namespace())), (0, true));
        assert_eq!(new.resolve_cursor(1, Some(new.namespace())), (1, false));
    }

    #[test]
    fn concurrent_publishers_broadcast_in_journal_order() {
        let journal = super::RuntimeEventLog::new(4096);
        let mut receiver = journal.subscribe();
        std::thread::scope(|scope| {
            for _ in 0..4 {
                let journal = &journal;
                scope.spawn(move || {
                    for _ in 0..500 {
                        journal.publish("fixture", serde_json::json!({}));
                    }
                });
            }
        });
        for sequence in 1..=2000 {
            assert_eq!(receiver.try_recv().unwrap().sequence(), sequence);
        }
    }

    #[test]
    fn journal_and_subscribers_share_events_until_eviction() {
        let journal = super::RuntimeEventLog::new(64);
        let mut receiver = journal.subscribe();
        let event = journal.publish("fixture", serde_json::json!({ "value": 1 }));
        let received = receiver.try_recv().unwrap();
        assert!(Arc::ptr_eq(&event, &received));
        assert!(Arc::ptr_eq(
            &event,
            journal.state.lock().unwrap().recent_events.back().unwrap()
        ));
        drop(received);
        for _ in 0..64 {
            journal.publish("fixture", serde_json::json!({}));
        }
        assert_eq!(Arc::strong_count(&event), 1);
    }

    use super::*;
    use tracing_subscriber::layer::SubscriberExt;

    #[test]
    fn connection_records_are_shared_until_a_reader_needs_their_json() {
        let journal = RuntimeEventLog::new(64);
        let mut receiver = journal.subscribe();
        let expected = serde_json::json!({
            "id": 7,
            "peer": "127.0.0.1:10000",
            "host": "example.test",
            "port": 443,
            "policy": "DIRECT",
            "kind": "connect",
            "ok": true,
            "started_unix_ms": 1,
            "duration_ms": 2,
            "upload_bytes": 3,
            "download_bytes": 4,
        });
        let record: Arc<ControlConnection> =
            Arc::new(serde_json::from_value(expected.clone()).unwrap());
        let event = journal.publish_connection("connection.finished", Arc::clone(&record));
        assert!(event.event.data.is_null());
        assert!(Arc::ptr_eq(event.connection.as_ref().unwrap(), &record));

        let received = receiver.try_recv().unwrap();
        assert!(Arc::ptr_eq(&event, &received));
        assert_eq!(received.control().data, expected);
        for page in [
            journal.snapshot(0, 1, None),
            journal.snapshot(0, 1, Some("connection.finished")),
        ] {
            assert_eq!(page.events, [received.control().into_owned()]);
        }
    }

    #[test]
    fn snapshots_are_bounded_ordered_and_filterable() {
        let log = RuntimeEventLog::new(64);
        for value in 0..70 {
            log.publish("test", serde_json::json!({ "value": value }));
        }
        log.publish_log(
            "info".into(),
            "spike".into(),
            "ready".into(),
            BTreeMap::new(),
        );

        let latest = log.snapshot(0, 3, None);
        assert_eq!(latest.sequence, 71);
        assert_eq!(latest.oldest_sequence, 7);
        assert_eq!(latest.next_sequence, 71);
        assert!(!latest.truncated);
        assert_eq!(
            latest
                .events
                .iter()
                .map(|event| event.sequence)
                .collect::<Vec<_>>(),
            vec![69, 70, 71]
        );
        let after = log.snapshot(68, 10, Some("test"));
        assert!(!after.truncated);
        assert_eq!(
            after
                .events
                .iter()
                .map(|event| event.sequence)
                .collect::<Vec<_>>(),
            vec![69, 70]
        );
        assert_eq!(log.logs(0, 10).entries[0].message, "ready");

        let truncated = log.snapshot(1, 2, None);
        assert!(truncated.truncated);
        assert_eq!(truncated.oldest_sequence, 7);
        assert_eq!(truncated.next_sequence, 8);
        assert_eq!(
            truncated
                .events
                .iter()
                .map(|event| event.sequence)
                .collect::<Vec<_>>(),
            vec![7, 8]
        );
    }

    #[test]
    fn ordered_pages_match_reference_for_filters_cursors_and_wrapped_rings() {
        let log = RuntimeEventLog::new(64);
        for after in [0, 1, u64::MAX] {
            assert_eq!(
                serde_json::to_value(log.snapshot(after, 1, None)).unwrap(),
                serde_json::to_value(log.snapshot_filtered_reference(after, 1, None, None, None))
                    .unwrap()
            );
        }
        for index in 0..240 {
            if index % 3 == 0 {
                let kind = if index % 2 == 0 {
                    "provider.refresh-failed"
                } else {
                    "runtime.reloaded"
                };
                log.publish(kind, index);
            } else {
                log.publish_log(
                    if index % 2 == 0 { "warn" } else { "info" }.into(),
                    "spike".into(),
                    format!("message-{index}"),
                    BTreeMap::new(),
                );
            }
        }
        for after in [0, 1, 80, 200, 239, 240, 241, u64::MAX] {
            for limit in [0, 1, 7, 64, usize::MAX] {
                for kind in [
                    None,
                    Some("log"),
                    Some("provider.refresh-failed"),
                    Some("missing"),
                ] {
                    for category in [None, Some("log"), Some("provider"), Some("runtime")] {
                        for severity in [None, Some("info"), Some("error"), Some("warning")] {
                            let actual = log.snapshot_filtered(
                                after,
                                limit,
                                super::EventFilter {
                                    kind,
                                    category,
                                    severity,
                                    ..Default::default()
                                },
                            );
                            let expected = log.snapshot_filtered_reference(
                                after, limit, kind, category, severity,
                            );
                            assert_eq!(
                                serde_json::to_value(actual).unwrap(),
                                serde_json::to_value(expected).unwrap(),
                                "after={after}, limit={limit}, kind={kind:?}, category={category:?}, severity={severity:?}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn log_and_operational_retention_are_independent() {
        let log = RuntimeEventLog::new(64);
        let operation = log.publish("runtime.reloaded", Value::Null);
        for value in 0..70 {
            log.publish_log(
                "debug".into(),
                "spike".into(),
                format!("log-{value}"),
                BTreeMap::new(),
            );
        }
        let retained_operation = log.snapshot(0, 10, Some("runtime.reloaded"));
        assert_eq!(
            retained_operation.events,
            vec![operation.control().into_owned()]
        );
        assert!(!retained_operation.truncated);

        for value in 0..70 {
            log.publish("provider.refresh-succeeded", value);
        }
        let retained_logs = log.logs(0, 64);
        assert_eq!(retained_logs.entries.len(), 64);
        assert_eq!(retained_logs.entries[0].message, "log-6");
        assert_eq!(retained_logs.entries[63].message, "log-69");
    }

    #[test]
    fn script_records_filter_before_applying_limit() {
        let log = RuntimeEventLog::new(64);
        log.publish(
            "script.logbook",
            serde_json::json!({ "script": "Daily", "content": "first" }),
        );
        log.publish(
            "script.log",
            serde_json::json!({ "script": "Other", "content": "noise" }),
        );
        log.publish(
            "script.logbook",
            serde_json::json!({ "script": "Daily", "content": "second" }),
        );
        for value in 0..20 {
            log.publish("provider.refresh-succeeded", value);
        }

        let records = log.script_records(Some("daily"), 1, false);
        assert_eq!(records.events.len(), 1);
        assert_eq!(records.events[0].data["content"], "second");

        let logbook = log.script_records(None, 2, true);
        assert_eq!(logbook.events.len(), 2);
        assert_eq!(logbook.events[0].data["content"], "first");
        assert_eq!(logbook.events[1].data["content"], "second");
    }

    #[test]
    fn truncation_keeps_utf8_valid() {
        let value = truncate("界".repeat(10), 8);
        assert!(value.ends_with('…'));
        assert!(value.is_char_boundary(value.len()));
    }

    #[test]
    fn tracing_layer_captures_message_and_span_fields() {
        let events = RuntimeEventLog::new(64);
        let subscriber =
            tracing_subscriber::registry().with(RuntimeEventLayer::new(Arc::clone(&events)));
        tracing::subscriber::with_default(subscriber, || {
            let span = tracing::info_span!("request", connection = 42_u64, policy = "DIRECT");
            let _guard = span.enter();
            tracing::info!(
                latency_ms = 7_u64,
                api_token = "do-not-expose",
                "probe ready"
            );
        });

        let logs = events.logs(0, 10);
        assert_eq!(logs.entries.len(), 1);
        let entry = &logs.entries[0];
        assert_eq!(entry.level, "info");
        assert!(entry.message.contains("probe ready"));
        assert_eq!(entry.fields["connection"], 42);
        assert_eq!(entry.fields["policy"], "DIRECT");
        assert_eq!(entry.fields["latency_ms"], 7);
        assert_eq!(entry.fields["api_token"], "<redacted>");
    }

    #[test]
    fn tracing_layer_can_switch_runtime_journals() {
        let first = RuntimeEventLog::new(64);
        let second = RuntimeEventLog::new(64);
        let slot = Arc::new(ArcSwapOption::from(Some(Arc::clone(&first))));
        let subscriber =
            tracing_subscriber::registry().with(RuntimeEventLayer::from_slot(Arc::clone(&slot)));
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!("first runtime");
            slot.store(Some(Arc::clone(&second)));
            tracing::info!("second runtime");
        });

        assert_eq!(first.logs(0, 10).entries.len(), 1);
        let logs = second.logs(0, 10);
        assert_eq!(logs.entries.len(), 1);
        assert!(logs.entries[0].message.contains("second runtime"));
    }
}
