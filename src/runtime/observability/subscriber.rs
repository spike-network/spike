//! Process-wide tracing subscriber shared by every runtime in the process.
//!
//! The engine installs it at startup; the control plane toggles verbose log
//! files through it.

use super::events::{RuntimeEventLayer, RuntimeEventLog};
use crate::runtime::log_file::RuntimeLogFiles;
use arc_swap::ArcSwapOption;
use std::sync::{Arc, OnceLock};
use tracing::info;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum LogFormat {
    #[default]
    Text,
    Json,
}

struct RuntimeTracing {
    events: Arc<ArcSwapOption<RuntimeEventLog>>,
    files: Arc<RuntimeLogFiles>,
    log_filter: tracing_subscriber::reload::Handle<
        tracing_subscriber::EnvFilter,
        tracing_subscriber::Registry,
    >,
}

static RUNTIME_TRACING: OnceLock<RuntimeTracing> = OnceLock::new();

/// The process-wide subscriber must not keep a stopped runtime's sender alive.
pub(crate) struct RuntimeTracingEvents {
    slot: Option<Arc<ArcSwapOption<RuntimeEventLog>>>,
    events: Arc<RuntimeEventLog>,
}

impl RuntimeTracingEvents {
    /// Detach `events` from the process subscriber when the binding drops.
    pub(crate) fn bind(events: Arc<RuntimeEventLog>) -> Self {
        Self {
            slot: RUNTIME_TRACING
                .get()
                .map(|runtime| Arc::clone(&runtime.events)),
            events,
        }
    }
}

impl Drop for RuntimeTracingEvents {
    fn drop(&mut self) {
        if let Some(slot) = &self.slot {
            // A newer runtime may already have installed its journal. Only
            // detach this runtime, including on startup errors or cancellation.
            slot.compare_and_swap(&Some(Arc::clone(&self.events)), None);
        }
    }
}

pub(crate) fn configure_runtime_tracing(
    filter: tracing_subscriber::EnvFilter,
    events: Arc<RuntimeEventLog>,
    format: LogFormat,
    log_directory: Option<&std::path::Path>,
) -> tracing_subscriber::reload::Handle<tracing_subscriber::EnvFilter, tracing_subscriber::Registry>
{
    let verbose = filter
        .max_level_hint()
        .is_some_and(|level| level >= tracing::level_filters::LevelFilter::DEBUG);
    if let Some(runtime) = RUNTIME_TRACING.get() {
        runtime.events.store(Some(events));
        if runtime.log_filter.reload(filter).is_ok() {
            let deleted = runtime.files.install(log_directory, verbose);
            for file in deleted {
                info!("Auto delete log: {file}");
            }
        }
        return runtime.log_filter.clone();
    }

    let event_slot = Arc::new(ArcSwapOption::from(Some(events)));
    let files = Arc::new(RuntimeLogFiles::default());
    let deleted = files.install(log_directory, verbose);
    let (filter, log_filter) = tracing_subscriber::reload::Layer::new(filter);
    let installed = match format {
        LogFormat::Text => tracing_subscriber::registry()
            .with(filter)
            .with(RuntimeEventLayer::with_files(
                Arc::clone(&event_slot),
                Arc::clone(&files),
            ))
            .with(
                tracing_subscriber::fmt::layer()
                    .with_ansi(false)
                    .with_target(false),
            )
            .try_init()
            .is_ok(),
        LogFormat::Json => tracing_subscriber::registry()
            .with(filter)
            .with(RuntimeEventLayer::with_files(
                Arc::clone(&event_slot),
                Arc::clone(&files),
            ))
            .with(
                tracing_subscriber::fmt::layer()
                    .json()
                    .flatten_event(true)
                    .with_current_span(true)
                    .with_span_list(false)
                    .with_target(false),
            )
            .try_init()
            .is_ok(),
    };
    if installed {
        let _ = RUNTIME_TRACING.set(RuntimeTracing {
            events: event_slot,
            files,
            log_filter: log_filter.clone(),
        });
        for file in deleted {
            info!("Auto delete log: {file}");
        }
    }
    log_filter
}

pub(crate) fn set_runtime_log_verbose(verbose: bool) {
    if let Some(runtime) = RUNTIME_TRACING.get() {
        runtime.files.set_verbose(verbose);
    }
}

/// Apply `[General] log-file-size-limit` (MB) to the runtime log file.
pub(crate) fn set_runtime_log_size_limit(megabytes: Option<u64>) {
    if let Some(runtime) = RUNTIME_TRACING.get() {
        runtime.files.set_size_limit(megabytes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracing_binding_releases_sender_after_buffered_events_drain() {
        use tracing_subscriber::layer::SubscriberExt;

        let events = RuntimeEventLog::new(64);
        let weak = Arc::downgrade(&events);
        let mut receiver = events.subscribe();
        let slot = Arc::new(ArcSwapOption::from(Some(Arc::clone(&events))));
        let binding = RuntimeTracingEvents {
            slot: Some(Arc::clone(&slot)),
            events,
        };
        let subscriber =
            tracing_subscriber::registry().with(RuntimeEventLayer::from_slot(Arc::clone(&slot)));
        let dispatch = tracing::Dispatch::new(subscriber);
        tracing::dispatcher::with_default(&dispatch, || tracing::info!("mock runtime stopped"));
        drop(binding);

        assert!(slot.load_full().is_none());
        assert!(weak.upgrade().is_none());
        assert_eq!(receiver.try_recv().unwrap().kind, "log");
        assert!(matches!(
            receiver.try_recv(),
            Err(tokio::sync::broadcast::error::TryRecvError::Closed)
        ));
        // The process subscriber stays installed, but cannot reopen the stream.
        tracing::dispatcher::with_default(&dispatch, || tracing::info!("mock host idle"));
        assert!(matches!(
            receiver.try_recv(),
            Err(tokio::sync::broadcast::error::TryRecvError::Closed)
        ));
    }

    #[test]
    fn old_tracing_binding_does_not_detach_a_replacement_runtime() {
        let first = RuntimeEventLog::new(64);
        let second = RuntimeEventLog::new(64);
        let mut old_receiver = first.subscribe();
        let mut new_receiver = second.subscribe();
        let slot = Arc::new(ArcSwapOption::from(Some(Arc::clone(&first))));
        let old_binding = RuntimeTracingEvents {
            slot: Some(Arc::clone(&slot)),
            events: first,
        };
        slot.store(Some(Arc::clone(&second)));
        let new_binding = RuntimeTracingEvents {
            slot: Some(Arc::clone(&slot)),
            events: Arc::clone(&second),
        };
        drop(old_binding);

        assert!(Arc::ptr_eq(&slot.load_full().unwrap(), &second));
        assert!(matches!(
            old_receiver.try_recv(),
            Err(tokio::sync::broadcast::error::TryRecvError::Closed)
        ));
        second.publish("mock-ready", serde_json::Value::Null);
        assert_eq!(new_receiver.try_recv().unwrap().kind, "mock-ready");
        drop(second);
        drop(new_binding);
        assert!(matches!(
            new_receiver.try_recv(),
            Err(tokio::sync::broadcast::error::TryRecvError::Closed)
        ));
    }
}
