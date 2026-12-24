//! A core panic must surface as an error state, not take the host process
//! down. The hook and the poisoned flag are process-wide and sticky, so each
//! scenario runs in a child process of its own.
#![cfg(all(feature = "panic-test-hook", unix))]

use serde_json::{Value, json};
use spike_core::runtime::panic_guard;
use spike_ffi::*;
use std::ffi::{CStr, CString, c_char};
use std::net::{Ipv4Addr, TcpListener};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

const MODE_VARIABLE: &str = "SPIKE_CORE_PANIC_MODE";

fn port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn take(value: *mut c_char) -> Value {
    assert!(!value.is_null());
    let text = unsafe { CStr::from_ptr(value) }
        .to_str()
        .unwrap()
        .to_owned();
    unsafe { spike_string_free(value) };
    serde_json::from_str(&text).unwrap()
}

fn request(runtime: *mut SpikeRuntime, body: Value) -> Value {
    let body = CString::new(body.to_string()).unwrap();
    take(unsafe { spike_runtime_request(runtime, body.as_ptr()) })
}

fn config(root: &Path) -> CString {
    let profile = root.join("profile.conf");
    std::fs::write(
        &profile,
        "[General]\nloglevel = error\n[Proxy]\nmock-proxy = http, 192.0.2.1, 443\n\
         [Proxy Group]\nmock-group = select, mock-proxy\n[Rule]\nFINAL,DIRECT\n",
    )
    .unwrap();
    CString::new(
        json!({
            "profile_path": profile,
            "mixed_port": port(),
            "cache_dir": root.join("cache"),
            "state_dir": root.join("state"),
            "runtime_dir": root.join("runtime"),
        })
        .to_string(),
    )
    .unwrap()
}

fn create(config: &CString) -> *mut SpikeRuntime {
    let mut error: *mut c_char = std::ptr::null_mut();
    let runtime = unsafe { spike_runtime_create_ex(config.as_ptr(), &mut error) };
    assert!(
        !runtime.is_null(),
        "{:?}",
        (!error.is_null()).then(|| take(error))
    );
    runtime
}

/// Yields until `done` holds. Progress never waits on the clock; the
/// watchdog only turns a condition that never holds into a failure.
fn settle(what: &str, mut done: impl FnMut() -> bool) {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::RecvTimeoutError;
    let expired = AtomicBool::new(false);
    let (settled, watched) = std::sync::mpsc::channel::<()>();
    std::thread::scope(|scope| {
        let expired = &expired;
        scope.spawn(move || {
            if let Err(RecvTimeoutError::Timeout) = watched.recv_timeout(Duration::from_secs(5)) {
                expired.store(true, Ordering::Relaxed);
            }
        });
        while !done() {
            assert!(!expired.load(Ordering::Relaxed), "{what} did not settle");
            std::thread::yield_now();
        }
        drop(settled);
    });
}

fn mode_bits(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn assert_report(root: &Path, message: &str) -> PathBuf {
    let directory = root.join("state").join("crash-reports");
    let files: Vec<_> = std::fs::read_dir(&directory)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(files.len(), 1, "{files:?}");
    let path = files.into_iter().next().unwrap();
    let report: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(mode_bits(&path), 0o600);
    assert_eq!(mode_bits(&directory), 0o700);
    assert_eq!(report["schema_version"], 1);
    assert_eq!(report["core_version"], env!("CARGO_PKG_VERSION"));
    assert!(
        report["message"].as_str().unwrap().contains(message),
        "{report}"
    );
    assert!(
        report["location"].as_str().unwrap().contains("request.rs"),
        "{report}"
    );
    assert!(!report["thread"].as_str().unwrap().is_empty());
    assert!(!report["backtrace"].as_str().unwrap().is_empty());
    assert_eq!(report["process_id"], std::process::id());
    assert!(report["occurred_at_unix_ms"].as_u64().unwrap() > 0);
    path
}

fn scenario(mode: &str) {
    let root = std::env::temp_dir().join(format!("spike-core-panic-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    let config = config(&root);
    let runtime = create(&config);
    assert_eq!(
        take(unsafe { spike_runtime_wait_ready_timeout(runtime, 20_000) })["ok"],
        true
    );
    assert!(!panic_guard::is_poisoned());
    assert_eq!(request(runtime, json!({"command": "status"}))["ok"], true);

    let probe = request(runtime, json!({"command": "panic_probe", "mode": mode}));
    // The request that was running when the core failed reports it. A
    // detached panic may land after the request already finished.
    if mode == "request" || probe["ok"] == false {
        assert_eq!(probe["ok"], false, "{probe}");
        assert_eq!(probe["code"], "core.panicked");
        assert_eq!(probe["args"]["restart"], "process");
    }
    // The poisoned flag is set before the report is written; the first panic
    // is published only once the report is on disk.
    settle("first panic report", || {
        panic_guard::first_panic().is_some()
    });
    assert!(panic_guard::is_poisoned());
    let report = assert_report(&root, "panic probe");

    // Every later call is refused with the stable code and the report path.
    let refused = request(runtime, json!({"command": "status"}));
    assert_eq!(refused["ok"], false);
    assert_eq!(refused["code"], "core.poisoned");
    assert_eq!(refused["args"]["restart"], "process");
    assert_eq!(refused["args"]["report_path"], report.to_str().unwrap());
    assert!(
        refused["args"]["location"]
            .as_str()
            .unwrap()
            .contains("request.rs")
    );
    let editor = CString::new(r#"{"command":"anything"}"#).unwrap();
    assert_eq!(
        take(unsafe { spike_profile_editor_request(editor.as_ptr()) })["code"],
        "core.poisoned"
    );
    let mut error: *mut c_char = std::ptr::null_mut();
    assert!(unsafe { spike_runtime_create_ex(config.as_ptr(), &mut error) }.is_null());
    let startup = take(error);
    assert_eq!(startup["code"], "core.poisoned");
    assert_eq!(startup["args"]["restart"], "process");

    // The event stream carries core.panicked before it closes.
    let mut event = None;
    for _ in 0..50 {
        let next = take(unsafe { spike_runtime_next_event(runtime, 200) });
        if next["ok"] == false {
            break;
        }
        if next["result"]["kind"] == "core.panicked" {
            event = Some(next["result"].clone());
            break;
        }
    }
    let event = event.expect("core.panicked event");
    assert_eq!(event["severity"], "error");
    assert_eq!(event["data"]["code"], "core.panicked");
    assert_eq!(event["data"]["restart"], "process");
    assert_eq!(event["data"]["report_path"], report.to_str().unwrap());
    assert!(event["data"].get("message").is_none());

    // The failed instance shuts itself down and can still be destroyed.
    unsafe { spike_runtime_destroy(runtime) };
    let _ = std::fs::remove_dir_all(&root);
}

/// Runs `scenario(mode)` in a fresh process and requires a clean exit, which
/// also proves the panic did not abort it.
fn in_child(mode: &str) {
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "child", "--nocapture", "--test-threads=1"])
        .env(MODE_VARIABLE, mode)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{mode}: {:?}\n{}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn child() {
    if let Ok(mode) = std::env::var(MODE_VARIABLE) {
        scenario(&mode);
    }
}

#[test]
fn request_panic_returns_core_panicked_and_poisons() {
    in_child("request");
}

#[test]
fn detached_task_panic_poisons_and_fails_the_runtime() {
    in_child("detached_task");
}

#[test]
fn blocking_thread_panic_poisons_and_fails_the_runtime() {
    in_child("blocking_thread");
}
