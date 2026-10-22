//! The application's side of the control pipe.
//!
//! A connection is the session's lifetime: keep the [`Client`] for as long
//! as Enhanced Mode is on, and drop it, or let the process exit, to restore
//! the network.

use super::{last_error, owned, service, wide};
use crate::plan::TunPlan;
use crate::protocol::{
    DnsMode, ErrorKind, PIPE_NAME, Request, Response, ServiceError, read_message, write_message,
};
use anyhow::{Result, bail};
use std::fs::File;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    ERROR_PIPE_BUSY, GENERIC_READ, GENERIC_WRITE, GetLastError, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, OPEN_EXISTING, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
};
use windows_sys::Win32::System::Pipes::{GetNamedPipeServerProcessId, WaitNamedPipeW};
use windows_sys::Win32::System::Services::SERVICE_RUNNING;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceState {
    NotInstalled,
    /// Installed but stopped, starting or stopping.
    NotRunning,
    Running,
}

pub fn service_state() -> Result<ServiceState> {
    Ok(match service::query()? {
        None => ServiceState::NotInstalled,
        Some((state, _)) if state == SERVICE_RUNNING => ServiceState::Running,
        Some(_) => ServiceState::NotRunning,
    })
}

pub struct Client {
    pipe: File,
}

impl Client {
    /// Connects and confirms the pipe is served by the installed service,
    /// so a process that took the pipe name never receives a request.
    pub fn connect() -> Result<Self> {
        let pid = match service::query()? {
            Some((state, pid)) if state == SERVICE_RUNNING => pid,
            Some(_) => bail!("the Spike service is not running"),
            None => bail!("the Spike service is not installed"),
        };
        let name = wide(PIPE_NAME);
        let deadline = Instant::now() + CONNECT_TIMEOUT;
        let pipe = loop {
            // SAFETY: the name is terminated; identification-level impersonation
            // only, so the server cannot act as the caller.
            let handle = unsafe {
                CreateFileW(
                    name.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                    std::ptr::null_mut(),
                )
            };
            if handle != INVALID_HANDLE_VALUE {
                break owned(handle, "connect to the Spike service")?;
            }
            // SAFETY: read right after the failed call.
            if unsafe { GetLastError() } != ERROR_PIPE_BUSY || Instant::now() >= deadline {
                bail!(last_error("connect to the Spike service"));
            }
            // SAFETY: the name is terminated.
            unsafe { WaitNamedPipeW(name.as_ptr(), 500) };
        };
        let mut server = 0;
        // SAFETY: `pipe` is a connected client end.
        if unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut server) } == 0 {
            bail!(last_error("identify the Spike service"));
        }
        if server != pid {
            bail!("the control pipe is not served by the Spike service");
        }
        Ok(Self {
            pipe: File::from(pipe),
        })
    }

    fn request(&mut self, request: &Request) -> Result<Response> {
        write_message(&mut self.pipe, request)?;
        match read_message(&mut self.pipe)? {
            Some(Response::Error { kind, message }) => Err(ServiceError::new(kind, message).into()),
            Some(response) => Ok(response),
            None => bail!("the Spike service closed the connection"),
        }
    }

    /// The service's version and control protocol.
    pub fn version(&mut self) -> Result<(String, u32)> {
        match self.request(&Request::Version)? {
            Response::Version { version, protocol } => Ok((version, protocol)),
            other => Err(unexpected(other)),
        }
    }

    /// Creates the adapter and returns its interface name and the packet
    /// pipe for the Core's packet pipe attachment.
    pub fn prepare(&mut self, plan: TunPlan) -> Result<(String, OwnedHandle)> {
        let request = Request::Prepare {
            plan: Box::new(plan),
        };
        match self.request(&request)? {
            Response::Prepared { interface, pipe } => {
                // SAFETY: the service duplicated this handle into this
                // process for the caller to own.
                let pipe = unsafe { OwnedHandle::from_raw_handle(pipe as usize as _) };
                Ok((interface, pipe))
            }
            other => Err(unexpected(other)),
        }
    }

    /// Installs routes and the resolver policy once the Core has attached.
    pub fn activate(&mut self) -> Result<DnsMode> {
        match self.request(&Request::Activate)? {
            Response::Activated { dns } => Ok(dns),
            other => Err(unexpected(other)),
        }
    }

    /// Fails with [`ErrorKind::NetworkChanged`] or
    /// [`ErrorKind::OwnershipChanged`] when Enhanced Mode must restart.
    pub fn validate(&mut self) -> Result<()> {
        match self.request(&Request::Validate)? {
            Response::Valid => Ok(()),
            other => Err(unexpected(other)),
        }
    }

    pub fn set_gateway(&mut self, enabled: bool) -> Result<()> {
        // Negotiate first: a v1 service closes its session on an unknown command.
        let (_, protocol) = self.version()?;
        crate::protocol::require_gateway_protocol(protocol)?;
        match self.request(&Request::SetGateway { enabled })? {
            Response::Gateway { enabled: actual } if actual == enabled => Ok(()),
            other => Err(unexpected(other)),
        }
    }

    pub fn stop(&mut self) -> Result<()> {
        match self.request(&Request::Stop)? {
            Response::Stopped => Ok(()),
            other => Err(unexpected(other)),
        }
    }
}

fn unexpected(response: Response) -> anyhow::Error {
    ServiceError::new(
        ErrorKind::Failed,
        format!("unexpected service response: {response:?}"),
    )
    .into()
}
