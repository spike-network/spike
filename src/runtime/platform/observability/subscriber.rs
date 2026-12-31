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
        LogFormat::Text => install(
            tracing_subscriber::registry()
                .with(filter)
                .with(RuntimeEventLayer::with_files(
                    Arc::clone(&event_slot),
                    Arc::clone(&files),
                ))
                .with(
                    tracing_subscriber::fmt::layer()
                        .with_ansi(false)
                        .with_target(false),
                ),
        ),
        LogFormat::Json => install(
            tracing_subscriber::registry()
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
                ),
        ),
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

/// Makes `subscriber` the process default. A host that installed its own
/// `log` logger first, as an app's platform layer does, keeps that logger;
/// the subscriber is installed all the same, which `try_init` reports as a
/// failure: every later runtime would then lose its journal and reloads.
fn install(subscriber: impl tracing::Subscriber + Send + Sync + 'static) -> bool {
    if tracing::subscriber::set_global_default(subscriber).is_err() {
        return false;
    }
    // After the subscriber, so that the bridge takes its level hint.
    let _ = tracing_log::LogTracer::builder()
        .with_max_level(tracing_log::AsLog::as_log(
            &tracing::level_filters::LevelFilter::current(),
        ))
        .init();
    true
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
        assert_eq!(receiver.try_recv().unwrap().kind(), "log");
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

    const HOST_LOGGER_FIXTURE: &str = "SPIKE_TEST_HOST_LOGGER";

    /// Run alone, by the test below: the process subscriber is global.
    #[test]
    fn host_logger_process_fixture() {
        use tracing_log::log;

        struct Host;
        impl log::Log for Host {
            fn enabled(&self, _: &log::Metadata<'_>) -> bool {
                true
            }
            fn log(&self, _: &log::Record<'_>) {}
            fn flush(&self) {}
        }
        static HOST: Host = Host;

        if std::env::var_os(HOST_LOGGER_FIXTURE).is_none() {
            return;
        }
        // The host's platform layer takes `log` before any runtime starts.
        log::set_logger(&HOST).unwrap();
        let filter = || tracing_subscriber::EnvFilter::new("info");
        let messages = |events: &RuntimeEventLog| {
            events
                .logs(0, 16)
                .entries
                .into_iter()
                .map(|entry| entry.message)
                .collect::<Vec<_>>()
        };
        let first = RuntimeEventLog::new(64);
        configure_runtime_tracing(filter(), Arc::clone(&first), LogFormat::Text, None);
        let binding = RuntimeTracingEvents::bind(Arc::clone(&first));
        info!("mock first runtime");
        drop(binding);

        let second = RuntimeEventLog::new(64);
        let log_filter =
            configure_runtime_tracing(filter(), Arc::clone(&second), LogFormat::Text, None);
        let _binding = RuntimeTracingEvents::bind(Arc::clone(&second));
        info!("mock second runtime");
        assert!(log_filter.reload(filter()).is_ok());
        assert_eq!(messages(&first), ["mock first runtime"]);
        assert_eq!(messages(&second), ["mock second runtime"]);
    }

    #[test]
    fn a_host_log_logger_keeps_every_runtime_journal() {
        let module = module_path!().split_once("::").unwrap().1;
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                &format!("{module}::host_logger_process_fixture"),
                "--nocapture",
                "--test-threads=1",
            ])
            .env(HOST_LOGGER_FIXTURE, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "{stdout}{}",
            String::from_utf8_lossy(&output.stderr)
        );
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
        assert_eq!(new_receiver.try_recv().unwrap().kind(), "mock-ready");
        drop(second);
        drop(new_binding);
        assert!(matches!(
            new_receiver.try_recv(),
            Err(tokio::sync::broadcast::error::TryRecvError::Closed)
        ));
    }
}
