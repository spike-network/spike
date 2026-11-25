use super::*;
use crate::runtime::observability::events::{RuntimeEventLayer, RuntimeEventLog};
use std::{
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};
use tracing_subscriber::prelude::*;

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "mock-runtime-logs-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
    fn text(&self) -> String {
        let path = fs::read_dir(&self.0)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        fs::read_to_string(path).unwrap()
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
fn now() -> ZonedDateTime {
    "2026-01-15T12:34:56.123456Z"
        .parse::<jiff::Timestamp>()
        .unwrap()
        .to_zoned_datetime(jiff::tz::TimeZone::system())
}

#[test]
fn retention_removes_only_old_direct_log_files() {
    let root = Temp::new();
    for name in [
        "old.log",
        "fresh.log",
        "boundary.log",
        "future.log",
        "old.txt",
    ] {
        fs::write(root.0.join(name), "mock").unwrap();
    }
    fs::create_dir(root.0.join("nested.log")).unwrap();
    fs::write(root.0.join("nested.log/old.log"), "mock").unwrap();
    let now = SystemTime::try_from(now()).unwrap();
    let removed = remove_old_logs(
        &root.0,
        now,
        |path, _| {
            Ok(match path.file_name().unwrap().to_str().unwrap() {
                "old.log" | "old.txt" => now - RETENTION - Duration::from_secs(1),
                "boundary.log" => now - RETENTION,
                "future.log" => now + RETENTION,
                _ => now,
            })
        },
        |path| fs::remove_file(path),
    );
    assert_eq!(removed, ["old.log"]);
    assert_eq!(fs::read_dir(&root.0).unwrap().count(), 5);
    assert!(root.0.join("nested.log/old.log").exists());
}

#[test]
fn retention_skips_failed_timestamps_and_removals_and_keeps_logging() {
    let root = Temp::new();
    for name in ["locked.log", "no-date.log", "old.log", "other-old.log"] {
        fs::write(root.0.join(name), "mock").unwrap();
    }
    let clock = now();
    let system_clock = SystemTime::try_from(clock.timestamp()).unwrap();
    let (sink, mut removed) = RuntimeLogFile::open_with_retention(
        &root.0,
        clock.clone(),
        Caps::default(),
        |path, _| {
            if path.ends_with("no-date.log") {
                Err(io::ErrorKind::PermissionDenied.into())
            } else {
                Ok(system_clock - RETENTION - Duration::from_secs(1))
            }
        },
        |path| {
            if path.ends_with("locked.log") {
                Err(io::ErrorKind::PermissionDenied.into())
            } else {
                fs::remove_file(path)
            }
        },
    )
    .unwrap();
    removed.sort();
    assert_eq!(removed, ["old.log", "other-old.log"]);
    assert!(root.0.join("locked.log").exists());
    assert!(root.0.join("no-date.log").exists());

    sink.write_at(
        clock.clone(),
        "info",
        "mock",
        "still writing",
        &BTreeMap::new(),
        0,
        false,
    );
    let new_log = root
        .0
        .join(format!("Spike-{}.log", clock.strftime("%Y-%m-%d-%H%M%S")));
    assert!(
        fs::read_to_string(new_log)
            .unwrap()
            .contains("still writing")
    );
    assert!(sink.state.lock().unwrap().is_some());
}

#[test]
fn retention_skips_an_unreadable_directory() {
    let root = Temp::new();
    let not_directory = root.0.join("mock-file");
    fs::write(&not_directory, "mock").unwrap();
    assert!(
        remove_old_logs(
            &not_directory,
            SystemTime::try_from(now()).unwrap(),
            |_, metadata| metadata.modified(),
            |path| fs::remove_file(path),
        )
        .is_empty()
    );
}

#[test]
fn filename_and_lines_use_local_time_microseconds_and_published_values() {
    let root = Temp::new();
    let (sink, _) = RuntimeLogFile::open(&root.0, now(), Caps::default()).unwrap();
    let fields = BTreeMap::from([
        ("host".into(), Value::String("example.test".into())),
        ("port".into(), Value::from(443)),
    ]);
    sink.write_at(
        now(),
        "info",
        "mock-target",
        "mock message",
        &fields,
        0,
        false,
    );
    let path = root
        .0
        .join(format!("Spike-{}.log", now().strftime("%Y-%m-%d-%H%M%S")));
    assert_eq!(
        fs::read_to_string(path).unwrap(),
        format!(
            "{} info [mock-target] mock message host=example.test port=443\n",
            now().strftime("%Y-%m-%d %H:%M:%S%.6f")
        )
    );
}

#[test]
fn cap_tracks_verbose_and_marker_is_written_once_then_permanently_stops() {
    let root = Temp::new();
    let (sink, _) = RuntimeLogFile::open(
        &root.0,
        now(),
        Caps {
            normal: 1,
            verbose: 1000,
        },
    )
    .unwrap();
    sink.write_at(now(), "debug", "mock", "kept", &BTreeMap::new(), 0, true);
    sink.write_at(now(), "info", "mock", "exceeds", &BTreeMap::new(), 0, false);
    sink.write_at(
        now(),
        "debug",
        "mock",
        "never written",
        &BTreeMap::new(),
        0,
        true,
    );
    let text = root.text();
    assert!(text.contains("kept"));
    assert!(!text.contains("exceeds") && !text.contains("never written"));
    assert!(text.ends_with(LIMIT_MARKER));
    assert_eq!(text.matches(LIMIT_MARKER).count(), 1);
}

#[test]
fn profile_size_limit_overrides_both_caps_and_survives_install() {
    let root = Temp::new();
    let files = RuntimeLogFiles::default();
    files.set_size_limit(Some(1));
    files.install_at(Some(&root.0), true, now(), Caps::default());
    let half = "x".repeat(600 * 1024);
    files.write("debug", "mock", &format!("kept {half}"), &BTreeMap::new());
    files.write(
        "debug",
        "mock",
        &format!("exceeds {half}"),
        &BTreeMap::new(),
    );
    let text = root.text();
    assert!(text.contains("kept") && !text.contains("exceeds"));
    assert!(text.ends_with(LIMIT_MARKER));

    let restored = Temp::new();
    let files = RuntimeLogFiles::default();
    files.install_at(Some(&restored.0), false, now(), Caps::default());
    files.set_size_limit(Some(1));
    files.set_size_limit(None);
    files.write("info", "mock", &format!("one {half}"), &BTreeMap::new());
    files.write("info", "mock", &format!("two {half}"), &BTreeMap::new());
    let text = restored.text();
    assert!(text.contains("one") && text.contains("two"));
    assert!(!text.contains(LIMIT_MARKER));
}

#[test]
fn runtime_replacement_reuses_first_file_and_matches_filtered_redacted_events() {
    let root = Temp::new();
    let other = root.0.join("other");
    let files = Arc::new(RuntimeLogFiles::default());
    files.install_at(Some(&root.0), false, now(), Caps::default());
    let first = RuntimeEventLog::new(10);
    let slot = Arc::new(ArcSwapOption::from(Some(first.clone())));
    let subscriber = tracing_subscriber::registry()
        .with(tracing_subscriber::EnvFilter::new("info"))
        .with(RuntimeEventLayer::with_files(slot.clone(), files.clone()));
    tracing::subscriber::with_default(subscriber, || {
        tracing::debug!("filtered out");
        tracing::info!(target: "mock", password = "mock-secret", host = "example.test", "first runtime");
        files.install_at(
            Some(&other),
            false,
            now() + jiff::SignedDuration::from_secs(30),
            Caps::default(),
        );
        slot.store(Some(RuntimeEventLog::new(10)));
        tracing::info!(target: "mock", "second runtime");
    });
    assert!(!other.exists());
    assert_eq!(fs::read_dir(&root.0).unwrap().count(), 1);
    let text = root.text();
    assert!(!text.contains("filtered out") && !text.contains("mock-secret"));
    let entry = &first.logs(0, 10).entries[0];
    assert!(text.contains(&format!(
        "{} [{}] {} host=example.test password=<redacted>",
        entry.level, entry.target, entry.message
    )));
    assert!(text.contains("second runtime"));
}

#[test]
fn failed_initial_open_silently_disables_sink_for_the_process_lifetime() {
    let root = Temp::new();
    let blocked = root.0.join("blocked");
    fs::write(&blocked, "mock").unwrap();
    let files = RuntimeLogFiles::default();
    files.install_at(Some(&blocked), false, now(), Caps::default());
    files.install_at(Some(&root.0.join("later")), false, now(), Caps::default());
    files.write("info", "mock", "not written", &BTreeMap::new());
    assert_eq!(fs::read_dir(&root.0).unwrap().count(), 1);
}

#[test]
fn write_error_closes_the_sink_without_logging_or_retrying() {
    let root = Temp::new();
    let path = root.0.join("mock.log");
    fs::write(&path, "mock").unwrap();
    let mut sink = RuntimeLogFile::disabled(Caps::default());
    sink.state = Mutex::new(Some((File::open(&path).unwrap(), 4)));
    sink.write_at(
        now(),
        "info",
        "mock",
        "cannot write",
        &BTreeMap::new(),
        0,
        false,
    );
    assert!(sink.state.lock().unwrap().is_none());
    sink.write_at(
        now(),
        "info",
        "mock",
        "still disabled",
        &BTreeMap::new(),
        0,
        false,
    );
    assert_eq!(fs::read_to_string(path).unwrap(), "mock");
}
