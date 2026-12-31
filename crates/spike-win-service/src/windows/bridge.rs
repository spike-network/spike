//! Moves packets between the Wintun ring and the application's Core over a
//! private overlapped pipe, framed the way the Core's packet pipe expects:
//! a big-endian `u16` length before each packet, zero never valid.
//!
//! Only SYSTEM may open the pipe; the service opens both ends itself and
//! hands the application its end by duplicating the handle into the
//! authorized caller, so no other process can reach the packet stream.

use super::wintun::{Adapter, Session};
use super::{Security, event, last_error, owned, wide};
use anyhow::{Result, bail};
use std::hash::{BuildHasher, RandomState};
use std::os::windows::io::{AsRawHandle, IntoRawHandle, OwnedHandle};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use windows_sys::Win32::Foundation::{
    DUPLICATE_CLOSE_SOURCE, DUPLICATE_SAME_ACCESS, DuplicateHandle, ERROR_BUFFER_OVERFLOW,
    ERROR_IO_PENDING, ERROR_NO_MORE_ITEMS, GENERIC_READ, GENERIC_WRITE, GetLastError, HANDLE,
    WAIT_OBJECT_0,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, OPEN_EXISTING,
    PIPE_ACCESS_DUPLEX, ReadFile, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT, WriteFile,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Pipes::{
    CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, INFINITE, SetEvent, WaitForMultipleObjects,
};

const PIPE_BUFFER: u32 = 1024 * 1024;
/// Upward writes coalesce packets up to this many bytes.
const BATCH: usize = 256 * 1024;
const READ_CHUNK: usize = 64 * 1024;

type Direction = fn(&Session, &OwnedHandle, &OwnedHandle) -> Result<()>;

pub(super) struct BridgedAdapter {
    // Fields drop in declaration order. Join the packet threads and end their
    // Wintun session before the adapter handle closes.
    bridge: Option<Bridge>,
    adapter: Adapter,
}

impl BridgedAdapter {
    pub(super) fn create() -> Result<Self> {
        Ok(Self {
            bridge: None,
            adapter: Adapter::create()?,
        })
    }

    pub(super) fn luid(&self) -> u64 {
        self.adapter.luid()
    }

    pub(super) fn connect(&mut self, process: HANDLE) -> Result<u64> {
        let (bridge, pipe) = Bridge::start(&self.adapter, process)?;
        self.bridge = Some(bridge);
        Ok(pipe)
    }

    pub(super) fn alive(&self) -> bool {
        self.bridge.as_ref().is_some_and(Bridge::alive)
    }
}

struct Bridge {
    quit: Arc<OwnedHandle>,
    alive: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

impl Bridge {
    /// Starts the bridge and returns the application's pipe end, already a
    /// handle in `process`.
    fn start(adapter: &Adapter, process: HANDLE) -> Result<(Self, u64)> {
        let name = format!(
            r"\\.\pipe\spike-tun-packets-{}-{:016x}",
            std::process::id(),
            RandomState::new().hash_one(adapter.luid())
        );
        let name = wide(&name);
        let security = Security::new("D:P(A;;GA;;;SY)")?;
        let attributes = security.attributes();
        // SAFETY: the name is terminated and the attributes borrow
        // `security`, which outlives the calls.
        let server = owned(
            unsafe {
                CreateNamedPipeW(
                    name.as_ptr(),
                    PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    1,
                    PIPE_BUFFER,
                    PIPE_BUFFER,
                    0,
                    &attributes,
                )
            },
            "create the packet pipe",
        )?;
        // The only instance is connected as soon as this end opens.
        let client = owned(
            // SAFETY: the name is terminated; no attributes or template.
            unsafe {
                CreateFileW(
                    name.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                    std::ptr::null_mut(),
                )
            },
            "open the packet pipe",
        )?;
        let session = Arc::new(adapter.start_session()?);
        let pipe = Arc::new(server);
        let mut bridge = Self {
            quit: Arc::new(event()?),
            alive: Arc::new(AtomicBool::new(true)),
            threads: Vec::with_capacity(2),
        };
        let directions: [(&str, Direction); 2] = [("tun-up", up), ("tun-down", down)];
        for (name, run) in directions {
            let (session, pipe) = (session.clone(), pipe.clone());
            let guard = Guard {
                quit: bridge.quit.clone(),
                alive: bridge.alive.clone(),
            };
            // A failed spawn drops `bridge`, which stops a started thread.
            bridge
                .threads
                .push(
                    std::thread::Builder::new()
                        .name(name.into())
                        .spawn(move || {
                            let _ = run(&session, &pipe, &guard.quit);
                            drop(guard);
                        })?,
                );
        }
        // Last, so the application never holds a pipe end of a bridge that
        // failed to start.
        let mut target = std::ptr::null_mut();
        // SAFETY: the source handle is closed by the call in every case;
        // `process` was opened with duplicate access by the caller.
        let ok = unsafe {
            DuplicateHandle(
                GetCurrentProcess(),
                client.into_raw_handle(),
                process,
                &mut target,
                0,
                0,
                DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE,
            )
        };
        if ok == 0 {
            bail!(last_error("hand the packet pipe to the application"));
        }
        Ok((bridge, target as usize as u64))
    }

    fn alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }
}

impl Drop for Bridge {
    fn drop(&mut self) {
        // SAFETY: `quit` is a live event.
        unsafe { SetEvent(self.quit.as_raw_handle()) };
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

/// Ends the whole bridge when either direction stops.
struct Guard {
    quit: Arc<OwnedHandle>,
    alive: Arc<AtomicBool>,
}

impl Drop for Guard {
    fn drop(&mut self) {
        self.alive.store(false, Ordering::Release);
        // SAFETY: `quit` is a live event.
        unsafe { SetEvent(self.quit.as_raw_handle()) };
    }
}

/// Waits for `event` or `quit`; `false` means quit.
fn wait(event: HANDLE, quit: &OwnedHandle) -> bool {
    let handles = [event, quit.as_raw_handle()];
    // SAFETY: both handles are live events.
    unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) == WAIT_OBJECT_0 }
}

/// One overlapped operation that completes, or is cancelled and drained,
/// before it returns, so the buffer it borrows is never used afterwards.
fn overlapped(
    pipe: &OwnedHandle,
    quit: &OwnedHandle,
    start: impl FnOnce(*mut OVERLAPPED) -> i32,
) -> Result<Option<u32>> {
    let done = event()?;
    // SAFETY: an all-zero OVERLAPPED with an event is the documented input;
    // it stays in place until the operation is finished below.
    let mut operation: OVERLAPPED = unsafe { std::mem::zeroed() };
    operation.hEvent = done.as_raw_handle();
    let handle = pipe.as_raw_handle();
    // SAFETY: as above; GetLastError is read right after the failed call.
    unsafe {
        if start(&mut operation) == 0 && GetLastError() != ERROR_IO_PENDING {
            bail!(last_error("packet pipe I/O"));
        }
        let mut transferred = 0;
        if !wait(done.as_raw_handle(), quit) {
            CancelIoEx(handle, &operation);
            GetOverlappedResult(handle, &operation, &mut transferred, 1);
            return Ok(None);
        }
        if GetOverlappedResult(handle, &operation, &mut transferred, 0) == 0 {
            bail!(last_error("packet pipe I/O"));
        }
        Ok(Some(transferred))
    }
}

/// Adapter → application. Packets ready together leave in one write.
fn up(session: &Session, pipe: &OwnedHandle, quit: &OwnedHandle) -> Result<()> {
    let mut batch = Vec::with_capacity(BATCH + 2 + usize::from(u16::MAX));
    loop {
        while batch.len() < BATCH {
            let mut size = 0;
            // SAFETY: the session is live; a returned packet is valid for
            // `size` bytes until it is released.
            unsafe {
                let packet = (session.api.ReceivePacket)(session.handle, &mut size);
                if packet.is_null() {
                    if GetLastError() == ERROR_NO_MORE_ITEMS {
                        break;
                    }
                    bail!(last_error("receive from the adapter"));
                }
                if let Ok(length @ 1..) = u16::try_from(size) {
                    batch.extend_from_slice(&length.to_be_bytes());
                    batch.extend_from_slice(std::slice::from_raw_parts(packet, size as usize));
                }
                (session.api.ReleaseReceivePacket)(session.handle, packet);
            }
        }
        if batch.is_empty() {
            if !wait(session.read_event, quit) {
                return Ok(());
            }
            continue;
        }
        let mut written = 0;
        while written < batch.len() {
            let rest = &batch[written..];
            // SAFETY: `rest` outlives the operation, which `overlapped`
            // finishes before returning.
            let Some(count) = overlapped(pipe, quit, |operation| unsafe {
                WriteFile(
                    pipe.as_raw_handle(),
                    rest.as_ptr(),
                    rest.len() as u32,
                    std::ptr::null_mut(),
                    operation,
                )
            })?
            else {
                return Ok(());
            };
            written += count as usize;
        }
        batch.clear();
    }
}

/// Application → adapter. A full send ring drops the packet, as a NIC
/// would; a malformed frame ends the bridge.
fn down(session: &Session, pipe: &OwnedHandle, quit: &OwnedHandle) -> Result<()> {
    let mut chunk = vec![0; READ_CHUNK];
    let mut pending = Vec::with_capacity(READ_CHUNK + 2 + usize::from(u16::MAX));
    loop {
        // SAFETY: `chunk` outlives the operation, which `overlapped`
        // finishes before returning.
        let Some(count) = overlapped(pipe, quit, |operation| unsafe {
            ReadFile(
                pipe.as_raw_handle(),
                chunk.as_mut_ptr(),
                chunk.len() as u32,
                std::ptr::null_mut(),
                operation,
            )
        })?
        else {
            return Ok(());
        };
        if count == 0 {
            bail!("the application closed the packet pipe");
        }
        pending.extend_from_slice(&chunk[..count as usize]);
        let mut start = 0;
        while let Some(header) = pending.get(start..start + 2) {
            let length = usize::from(u16::from_be_bytes([header[0], header[1]]));
            if length == 0 {
                bail!("the application sent an empty packet frame");
            }
            let Some(packet) = pending.get(start + 2..start + 2 + length) else {
                break;
            };
            // SAFETY: the session is live; an allocated packet has room for
            // `length` bytes and is sent exactly once.
            unsafe {
                let out = (session.api.AllocateSendPacket)(session.handle, length as u32);
                if out.is_null() {
                    if GetLastError() != ERROR_BUFFER_OVERFLOW {
                        bail!(last_error("send to the adapter"));
                    }
                } else {
                    std::ptr::copy_nonoverlapping(packet.as_ptr(), out, length);
                    (session.api.SendPacket)(session.handle, out);
                }
            }
            start += 2 + length;
        }
        pending.drain(..start);
    }
}
