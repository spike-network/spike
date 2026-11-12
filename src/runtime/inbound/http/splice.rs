//! Linux socket -> pipe -> socket relay. Pipes are empty before each socket read,
//! and drained before another read, so only socket readiness needs registration.
mod raw;
mod socket;
#[cfg(test)]
mod tests;
use super::{FirstChunk, RelayObservers};
use raw::{Endpoint, Prefix, RawIo};
use socket::SocketIo;
use std::{
    any::Any,
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    sync::Arc,
};
use tokio::io::{AsyncWriteExt, Interest};

const CHUNK: usize = 64 * 1024;
struct Pipe {
    read: OwnedFd,
    write: OwnedFd,
}
impl Pipe {
    fn new() -> io::Result<Self> {
        let mut fds = [-1; 2];
        // SAFETY: pipe2 initializes both descriptors on success; OwnedFd closes them on every exit.
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: each freshly created descriptor is uniquely owned here.
        Ok(unsafe {
            Self {
                read: OwnedFd::from_raw_fd(fds[0]),
                write: OwnedFd::from_raw_fd(fds[1]),
            }
        })
    }
}
pub(super) struct Pipes {
    upload: Pipe,
    download: Pipe,
}
pub(super) fn prepare<A: Any, B: Any>(a: &A, b: &B) -> Option<Pipes> {
    prepare_with(a, b, Pipe::new)
}
fn prepare_with<A: Any, B: Any>(
    a: &A,
    b: &B,
    mut make: impl FnMut() -> io::Result<Pipe>,
) -> Option<Pipes> {
    if !raw::supported(a) || !raw::supported(b) {
        return None;
    }
    // Pipe allocation/capability failure must not reject an otherwise usable flow.
    Some(Pipes {
        upload: make().ok()?,
        download: make().ok()?,
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    Read,
    Write,
}
trait Calls: Clone + Send + Sync + 'static {
    fn splice(&self, step: Step, from: RawFd, to: RawFd, bytes: usize) -> io::Result<usize>;
}
#[derive(Clone, Copy)]
struct Kernel;
impl Calls for Kernel {
    fn splice(&self, _: Step, from: RawFd, to: RawFd, bytes: usize) -> io::Result<usize> {
        // SAFETY: all live, nonblocking descriptors belong to this task's pipe or endpoints;
        // socket/pipe offsets are null and no pointer to user data crosses the call.
        let count = unsafe {
            libc::splice(
                from,
                std::ptr::null_mut(),
                to,
                std::ptr::null_mut(),
                bytes,
                libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK,
            )
        };
        if count >= 0 {
            Ok(count as usize)
        } else {
            Err(io::Error::last_os_error())
        }
    }
}

pub(super) fn tasks<A: Any + Send, B: Any + Send>(
    a: A,
    b: B,
    pipes: Pipes,
    observers: RelayObservers,
) -> super::RelayTasks {
    tasks_with(a, b, pipes, Kernel, observers)
}
fn tasks_with<A: Any + Send, B: Any + Send, C: Calls>(
    a: A,
    b: B,
    pipes: Pipes,
    calls: C,
    observers: RelayObservers,
) -> super::RelayTasks {
    let a = Endpoint::new(a);
    let b = Endpoint::new(b);
    let upload = direction(
        a.io.clone(),
        b.io.clone(),
        a.prefix,
        pipes.upload,
        calls.clone(),
        observers.upload,
    );
    let download = direction(
        b.io,
        a.io,
        b.prefix,
        pipes.download,
        calls,
        observers.download,
    );
    super::RelayTasks {
        client_to_remote: tokio::spawn(upload),
        remote_to_client: tokio::spawn(download),
    }
}

fn unsupported(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EINVAL | libc::ENOSYS | libc::EOPNOTSUPP | libc::EPERM | libc::EACCES)
    )
}

async fn direction<C: Calls>(
    source: Arc<dyn RawIo>,
    target: Arc<dyn RawIo>,
    prefixes: Vec<Prefix>,
    pipe: Pipe,
    calls: C,
    mut first_chunk: Option<FirstChunk>,
) -> io::Result<()> {
    let mut read = SocketIo(source.clone());
    let mut write = SocketIo(target.clone());
    // Previously consumed bytes precede kernel data. Only observers outside the
    // prefix layer see replayed reads; physical meters must not count them twice.
    for prefix in prefixes {
        if let Some(observe) = first_chunk.take_if(|_| !prefix.bytes.is_empty()) {
            observe(&prefix.bytes);
        }
        for chunk in prefix.bytes.chunks(super::INITIAL_RELAY_BUFFER_SIZE) {
            source.replayed(prefix.depth, chunk.len());
            write
                .write_all(chunk)
                .await
                .map_err(|e| super::relay_io_error("write", e))?;
        }
    }
    if let Some(observe) = first_chunk {
        // The splice loop waits for readability anyway; a non-consuming peek
        // once data is there leaves the zero-copy path and its timing intact.
        let mut head = [0_u8; super::FIRST_CHUNK_PEEK];
        if let Ok(count @ 1..) = source.socket().peek(&mut head).await {
            observe(&head[..count]);
        }
    }
    loop {
        let filled = source
            .socket()
            .async_io(Interest::READABLE, || {
                calls.splice(
                    Step::Read,
                    source.socket().as_raw_fd(),
                    pipe.write.as_raw_fd(),
                    CHUNK,
                )
            })
            .await;
        let count = match filled {
            Ok(0) => {
                return write
                    .shutdown()
                    .await
                    .map_err(|e| super::relay_io_error("shutdown", e));
            }
            Ok(count) => count,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if unsupported(&e) => {
                drop(pipe);
                return super::copy_then_shutdown(&mut read, &mut write).await;
            }
            Err(e) => return Err(super::relay_io_error("read", e)),
        };
        source.received(count);
        let mut pending = count;
        while pending > 0 {
            let drained = target
                .socket()
                .async_io(Interest::WRITABLE, || {
                    calls.splice(
                        Step::Write,
                        pipe.read.as_raw_fd(),
                        target.socket().as_raw_fd(),
                        pending,
                    )
                })
                .await;
            match drained {
                Ok(0) => {
                    return Err(super::relay_io_error(
                        "write",
                        io::ErrorKind::WriteZero.into(),
                    ));
                }
                Ok(count) => {
                    target.sent(count);
                    pending -= count;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if unsupported(&e) => {
                    drain(&pipe, pending, &mut write).await?;
                    drop(pipe);
                    return super::copy_then_shutdown(&mut read, &mut write).await;
                }
                Err(e) => return Err(super::relay_io_error("write", e)),
            }
        }
        tokio::task::consume_budget().await;
    }
}

async fn drain(pipe: &Pipe, mut pending: usize, write: &mut SocketIo) -> io::Result<()> {
    let mut buffer = vec![0_u8; super::INITIAL_RELAY_BUFFER_SIZE];
    while pending > 0 {
        // Only this task owns the pipe, with exactly `pending` bytes already in it.
        // SAFETY: the live descriptor and initialized output buffer are valid.
        let count = unsafe {
            libc::read(
                pipe.read.as_raw_fd(),
                buffer.as_mut_ptr().cast(),
                pending.min(buffer.len()),
            )
        };
        if count < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(super::relay_io_error("read", error));
        }
        if count == 0 {
            return Err(super::relay_io_error(
                "read",
                io::ErrorKind::UnexpectedEof.into(),
            ));
        }
        write
            .write_all(&buffer[..count as usize])
            .await
            .map_err(|e| super::relay_io_error("write", e))?;
        pending -= count as usize;
    }
    Ok(())
}
