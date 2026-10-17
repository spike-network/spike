//! The Windows service: SCM integration, the control pipe, and the
//! privileged adapter, route and name resolution effects behind
//! [`crate::session::Platform`].

mod bridge;
pub mod client;
pub mod layout;
mod log;
mod net;
mod registry;
mod server;
mod service;
mod wintun;

use anyhow::{Result, anyhow, bail};
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::process::ExitCode;
use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows_sys::Win32::System::Threading::CreateEventW;

const USAGE: &str = "usage: spike-service [install | stop | uninstall | debug]";

pub fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args.as_slice() {
        [] => service::dispatch(),
        ["install"] => service::install(),
        ["stop"] => service::stop(),
        ["uninstall"] => service::uninstall(),
        ["debug"] => server::run_until_enter(),
        ["-h" | "--help" | "help"] => {
            println!("{USAGE}");
            Ok(())
        }
        _ => Err(anyhow!("{USAGE}")),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // Interactive commands report to their console only.
            eprintln!("spike-service: {error:#}");
            ExitCode::FAILURE
        }
    }
}

/// A terminated UTF-16 copy of `value`.
pub(crate) fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(Some(0)).collect()
}

pub(crate) fn last_error(what: &str) -> anyhow::Error {
    anyhow!("{what}: {}", std::io::Error::last_os_error())
}

/// Takes ownership of a handle a Win32 call just returned.
pub(crate) fn owned(handle: HANDLE, what: &str) -> Result<OwnedHandle> {
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(last_error(what));
    }
    // SAFETY: the handle is valid and nothing else owns it.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

/// A manual-reset event.
pub(crate) fn event() -> Result<OwnedHandle> {
    // SAFETY: no name or attributes; the result is checked by `owned`.
    owned(
        unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) },
        "create event",
    )
}

/// A security descriptor parsed from SDDL, released on drop.
pub(crate) struct Security(PSECURITY_DESCRIPTOR);

impl Security {
    pub(crate) fn new(sddl: &str) -> Result<Self> {
        let sddl = wide(sddl);
        let mut descriptor = std::ptr::null_mut();
        // SAFETY: `sddl` is terminated; the descriptor is freed on drop.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            bail!(last_error("parse security descriptor"));
        }
        Ok(Self(descriptor))
    }

    /// Attributes borrowing this descriptor; valid while `self` lives.
    pub(crate) fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0,
            bInheritHandle: 0,
        }
    }
}

impl Drop for Security {
    fn drop(&mut self) {
        // SAFETY: the descriptor was allocated by the SDDL conversion.
        unsafe { LocalFree(self.0) };
    }
}
