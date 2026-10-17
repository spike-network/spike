//! Service diagnostics in the Application event log, under the service
//! name, mirrored to stderr for `spike-service debug`.
//!
//! The source borrows the .NET Framework's message file, whose every
//! message is the bare insertion string, so Event Viewer shows the text
//! as written without a message DLL of our own.

use super::wide;
use crate::protocol::SERVICE_NAME;
use std::fmt::Display;
use std::sync::OnceLock;
use windows_sys::Win32::System::EventLog::{
    EVENTLOG_ERROR_TYPE, EVENTLOG_INFORMATION_TYPE, EVENTLOG_WARNING_TYPE, REPORT_EVENT_TYPE,
    RegisterEventSourceW, ReportEventW,
};

/// Present on every supported Windows, which ships .NET Framework 4.8.
pub(super) const MESSAGE_FILE: &str =
    r"%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\EventLogMessages.dll";

/// The event source handle, or 0 when the event log is unavailable.
static SOURCE: OnceLock<usize> = OnceLock::new();

pub(crate) fn info(message: impl Display) {
    write(EVENTLOG_INFORMATION_TYPE, &message.to_string());
}

pub(crate) fn warning(message: impl Display) {
    write(EVENTLOG_WARNING_TYPE, &message.to_string());
}

pub(crate) fn error(message: impl Display) {
    write(EVENTLOG_ERROR_TYPE, &message.to_string());
}

fn write(kind: REPORT_EVENT_TYPE, message: &str) {
    eprintln!("spike-service: {message}");
    let source = *SOURCE.get_or_init(|| {
        let name = wide(SERVICE_NAME);
        // SAFETY: `name` is terminated; the handle lives for the process.
        unsafe { RegisterEventSourceW(std::ptr::null(), name.as_ptr()) as usize }
    });
    if source == 0 {
        return;
    }
    let text = wide(message);
    let strings = [text.as_ptr()];
    // SAFETY: the source is open and `strings` holds one terminated string
    // that outlives the call.
    unsafe {
        ReportEventW(
            source as _,
            kind,
            0,
            0,
            std::ptr::null_mut(),
            1,
            0,
            strings.as_ptr(),
            std::ptr::null(),
        )
    };
}
