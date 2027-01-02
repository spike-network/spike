//! Linux socket -> pipe -> socket relay. Pipes are empty before each socket read,
//! and drained before another read, so only socket readiness needs registration.
#[cfg(any(target_os = "linux", test))]
mod pool;
#[cfg(target_os = "linux")]
mod raw;
#[cfg(target_os = "linux")]
mod socket;
#[cfg(all(test, target_os = "linux"))]
mod tests;

#[cfg(target_os = "linux")]
use super::{FirstChunk, RelayObservers};
#[cfg(target_os = "linux")]
use pool::{PipeFds, PooledPair, PooledPipe, SplicePipePool};
#[cfg(target_os = "linux")]
use raw::{Endpoint, Prefix, RawIo};
#[cfg(target_os = "linux")]
use socket::SocketIo;
#[cfg(target_os = "linux")]
use std::{
    any::Any,
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    sync::{Arc, OnceLock},
};
#[cfg(target_os = "linux")]
use tokio::io::{AsyncWriteExt, Interest};

#[cfg(target_os = "linux")]
const CHUNK: usize = 64 * 1024;

#[cfg(target_os = "linux")]
struct Pipe {
    read: OwnedFd,
    write: OwnedFd,
}

#[cfg(target_os = "linux")]
impl Pipe {
    fn new() -> io::Result<Self> {
        let mut fds = [-1; 2];
        // SAFETY: pipe2 initializes both descriptors on success; OwnedFd closes them on every exit.
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: each freshly created descriptor is uniquely owned here.
        let pipe = unsafe {
            Self {
                read: OwnedFd::from_raw_fd(fds[0]),
                write: OwnedFd::from_raw_fd(fds[1]),
            }
        };
        // Best-effort 64 KiB sizing once on fresh creation; pooled pipes skip both syscalls.
        // Ignore errors such as EPERM under restricted pipe-max-size so the pipe stays usable.
        // SAFETY: pipe.write is a live pipe descriptor uniquely owned by `pipe`.
        let _ = unsafe {
            libc::fcntl(
                pipe.write.as_raw_fd(),
                libc::F_SETPIPE_SZ,
                CHUNK as libc::c_int,
            )
        };
        Ok(pipe)
    }
}

#[cfg(target_os = "linux")]
impl PipeFds for Pipe {
    #[inline]
    fn read_fd(&self) -> RawFd {
        self.read.as_raw_fd()
    }

    #[inline]
    fn write_fd(&self) -> RawFd {
        self.write.as_raw_fd()
    }
}

#[cfg(target_os = "linux")]
fn global_pool() -> &'static Arc<SplicePipePool<Pipe>> {
    static POOL: OnceLock<Arc<SplicePipePool<Pipe>>> = OnceLock::new();
    POOL.get_or_init(SplicePipePool::with_defaults)
}

#[cfg(target_os = "linux")]
pub(super) struct Pipes {
    pair: PooledPair<Pipe>,
}

#[cfg(target_os = "linux")]
pub(super) fn prepare<A: Any, B: Any>(a: &A, b: &B) -> Option<Pipes> {
    prepare_with_pool(a, b, global_pool(), Pipe::new)
}

#[cfg(target_os = "linux")]
fn prepare_with_pool<A: Any, B: Any>(
    a: &A,
    b: &B,
    pool: &Arc<SplicePipePool<Pipe>>,
    make: impl FnMut() -> io::Result<Pipe>,
) -> Option<Pipes> {
    if !raw::supported(a) || !raw::supported(b) {
        return None;
    }
    // Pipe allocation/capability failure or an exhausted splice budget must not reject
    // an otherwise usable flow; returning None falls back cleanly to buffered relay_copy.
    pool.try_checkout_pair(make).map(|pair| Pipes { pair })
}

#[cfg(all(test, target_os = "linux"))]
fn prepare_with<A: Any, B: Any>(
    a: &A,
    b: &B,
    make: impl FnMut() -> io::Result<Pipe>,
) -> Option<Pipes> {
    let pool = SplicePipePool::with_defaults();
    prepare_with_pool(a, b, &pool, make)
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    Read,
    Write,
}

#[cfg(target_os = "linux")]
trait Calls: Clone + Send + Sync + 'static {
    fn splice(&self, step: Step, from: RawFd, to: RawFd, bytes: usize) -> io::Result<usize>;
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy)]
struct Kernel;

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
pub(super) fn tasks<A: Any + Send, B: Any + Send>(
    a: A,
    b: B,
    pipes: Pipes,
    observers: RelayObservers,
) -> super::RelayTasks {
    tasks_with(a, b, pipes, Kernel, observers)
}

#[cfg(target_os = "linux")]
fn tasks_with<A: Any + Send, B: Any + Send, C: Calls>(
    a: A,
    b: B,
    pipes: Pipes,
    calls: C,
    observers: RelayObservers,
) -> super::RelayTasks {
    let a = Endpoint::new(a);
    let b = Endpoint::new(b);
    let (upload_pipe, download_pipe) = pipes.pair.into_parts();
    let upload = direction(
        a.io.clone(),
        b.io.clone(),
        a.prefix,
        upload_pipe,
        calls.clone(),
        observers.upload,
    );
    let download = direction(
        b.io,
        a.io,
        b.prefix,
        download_pipe,
        calls,
        observers.download,
    );
    super::RelayTasks {
        client_to_remote: tokio::spawn(upload),
        remote_to_client: tokio::spawn(download),
    }
}

#[cfg(target_os = "linux")]
fn unsupported(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EINVAL | libc::ENOSYS | libc::EOPNOTSUPP | libc::EPERM | libc::EACCES)
    )
}

#[cfg(target_os = "linux")]
async fn async_io_raw(
    io: &dyn RawIo,
    interest: Interest,
    mut f: impl FnMut() -> io::Result<usize>,
) -> io::Result<usize> {
    loop {
        std::future::poll_fn(|cx| match interest {
            Interest::READABLE => io.poll_read_ready(cx),
            Interest::WRITABLE => io.poll_write_ready(cx),
            _ => unreachable!("splice only waits on READABLE or WRITABLE"),
        })
        .await?;
        match io.try_io(interest, &mut f) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            result => return result,
        }
    }
}

#[cfg(target_os = "linux")]
async fn peek_raw(io: &dyn RawIo, buf: &mut [u8]) -> io::Result<usize> {
    let fd = io.raw_fd();
    async_io_raw(io, Interest::READABLE, || {
        loop {
            // SAFETY: `fd` belongs to the live `io` socket and `buf` is valid for writes.
            let count = unsafe {
                libc::recv(
                    fd,
                    buf.as_mut_ptr().cast(),
                    buf.len(),
                    libc::MSG_PEEK | libc::MSG_DONTWAIT,
                )
            };
            if count >= 0 {
                return Ok(count as usize);
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    })
    .await
}

#[cfg(target_os = "linux")]
async fn flush_ktls_tx_control(io: &dyn RawIo) -> io::Result<()> {
    while io.has_ktls_pending_tx_control() {
        async_io_raw(io, Interest::WRITABLE, || {
            io.try_flush_ktls_tx_control()?;
            Ok(1)
        })
        .await?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
async fn direction<C: Calls>(
    source: Arc<dyn RawIo>,
    target: Arc<dyn RawIo>,
    prefixes: Vec<Prefix>,
    mut pipe: PooledPipe<Pipe>,
    calls: C,
    mut first_chunk: Option<FirstChunk>,
) -> io::Result<()> {
    let mut read = SocketIo::new(source.clone());
    let mut write = SocketIo::new(target.clone());
    let source_fd = source.raw_fd();
    let target_fd = target.raw_fd();
    let pipe_read_fd = pipe.read_fd();
    let pipe_write_fd = pipe.write_fd();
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
        let mut ktls_pending = Vec::new();
        loop {
            match peek_raw(&*source, &mut head).await {
                Ok(count @ 1..) => {
                    observe(&head[..count]);
                    break;
                }
                Err(e) if source.is_ktls() && e.raw_os_error() == Some(libc::EIO) => {
                    ktls_pending.clear();
                    match source.handle_ktls_rx_control(&mut ktls_pending) {
                        Ok(true) => {
                            if source.has_ktls_pending_tx_control() {
                                flush_ktls_tx_control(&*source)
                                    .await
                                    .map_err(|err| super::relay_io_error("write", err))?;
                            }
                            if !ktls_pending.is_empty() {
                                source.received(ktls_pending.len());
                                observe(
                                    &ktls_pending
                                        [..ktls_pending.len().min(super::FIRST_CHUNK_PEEK)],
                                );
                                write
                                    .write_all(&ktls_pending)
                                    .await
                                    .map_err(|err| super::relay_io_error("write", err))?;
                                break;
                            }
                        }
                        Ok(false) => {
                            drop(pipe);
                            return write
                                .shutdown()
                                .await
                                .map_err(|err| super::relay_io_error("shutdown", err));
                        }
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
                        Err(err) => {
                            pipe.mark_io_error();
                            return Err(super::relay_io_error("read", err));
                        }
                    }
                }
                _ => break,
            }
        }
    }
    let mut ktls_pending = Vec::new();
    let source_is_ktls = source.is_ktls();
    let target_is_ktls = target.is_ktls();
    loop {
        debug_assert_eq!(pipe.buffered_bytes(), 0);
        let filled = async_io_raw(&*source, Interest::READABLE, || {
            let result = calls.splice(Step::Read, source_fd, pipe_write_fd, CHUNK);
            match &result {
                Ok(count) => pipe.record_buffered(*count),
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(e)
                    if source_is_ktls
                        && matches!(e.raw_os_error(), Some(libc::EIO | libc::EINVAL)) => {}
                Err(_) => pipe.mark_io_error(),
            }
            result
        })
        .await;
        let count = match filled {
            Ok(0) => {
                if source_is_ktls && !source.ktls_rx_eof() {
                    pipe.mark_io_error();
                    return Err(super::relay_io_error(
                        "read",
                        io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "peer closed TLS connection without close_notify",
                        ),
                    ));
                }
                // Pipe is clean (0 buffered bytes, no error): return it before shutdown.
                drop(pipe);
                return write
                    .shutdown()
                    .await
                    .map_err(|e| super::relay_io_error("shutdown", e));
            }
            Ok(count) => count,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if source_is_ktls && matches!(e.raw_os_error(), Some(libc::EIO | libc::EINVAL)) =>
            {
                ktls_pending.clear();
                match source.handle_ktls_rx_control(&mut ktls_pending) {
                    Ok(true) => {
                        if source.has_ktls_pending_tx_control() {
                            flush_ktls_tx_control(&*source)
                                .await
                                .map_err(|err| super::relay_io_error("write", err))?;
                        }
                        if !ktls_pending.is_empty() {
                            source.received(ktls_pending.len());
                            write
                                .write_all(&ktls_pending)
                                .await
                                .map_err(|err| super::relay_io_error("write", err))?;
                        }
                        continue;
                    }
                    Ok(false) => {
                        drop(pipe);
                        return write
                            .shutdown()
                            .await
                            .map_err(|err| super::relay_io_error("shutdown", err));
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(_) if unsupported(&e) => {
                        pipe.mark_io_error();
                        drop(pipe);
                        return super::copy_then_shutdown(&mut read, &mut write).await;
                    }
                    Err(err) => {
                        pipe.mark_io_error();
                        return Err(super::relay_io_error("read", err));
                    }
                }
            }
            Err(e) if unsupported(&e) => {
                pipe.mark_io_error();
                drop(pipe);
                return super::copy_then_shutdown(&mut read, &mut write).await;
            }
            Err(e) => {
                pipe.mark_io_error();
                return Err(super::relay_io_error("read", e));
            }
        };
        source.received(count);
        while pipe.buffered_bytes() > 0 {
            if target_is_ktls && target.has_ktls_pending_tx_control() {
                flush_ktls_tx_control(&*target)
                    .await
                    .map_err(|e| super::relay_io_error("write", e))?;
            }
            let drained = async_io_raw(&*target, Interest::WRITABLE, || {
                let result =
                    calls.splice(Step::Write, pipe_read_fd, target_fd, pipe.buffered_bytes());
                match &result {
                    Ok(0) => pipe.mark_io_error(),
                    Ok(written) => pipe.record_drained(*written),
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                        ) => {}
                    Err(_) => pipe.mark_io_error(),
                }
                result
            })
            .await;
            match drained {
                Ok(0) => {
                    pipe.mark_io_error();
                    return Err(super::relay_io_error(
                        "write",
                        io::ErrorKind::WriteZero.into(),
                    ));
                }
                Ok(count) => {
                    target.sent(count);
                    if pipe.has_io_error() {
                        return Err(super::relay_io_error(
                            "write",
                            io::ErrorKind::InvalidData.into(),
                        ));
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if unsupported(&e) => {
                    pipe.mark_io_error();
                    drain(&mut pipe, &mut write).await?;
                    drop(pipe);
                    return super::copy_then_shutdown(&mut read, &mut write).await;
                }
                Err(e) => {
                    pipe.mark_io_error();
                    return Err(super::relay_io_error("write", e));
                }
            }
        }
        tokio::task::consume_budget().await;
    }
}

#[cfg(target_os = "linux")]
async fn drain(pipe: &mut PooledPipe<Pipe>, write: &mut SocketIo) -> io::Result<()> {
    let mut buffer = vec![0_u8; super::INITIAL_RELAY_BUFFER_SIZE];
    while pipe.buffered_bytes() > 0 {
        let to_read = pipe.buffered_bytes().min(buffer.len());
        // Only this task owns the pipe, with exactly `buffered_bytes` already in it.
        // SAFETY: the live descriptor and initialized output buffer are valid.
        let count = unsafe { libc::read(pipe.read_fd(), buffer.as_mut_ptr().cast(), to_read) };
        if count < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            pipe.mark_io_error();
            return Err(super::relay_io_error("read", error));
        }
        if count == 0 {
            pipe.mark_io_error();
            return Err(super::relay_io_error(
                "read",
                io::ErrorKind::UnexpectedEof.into(),
            ));
        }
        let count = count as usize;
        pipe.record_drained(count);
        write
            .write_all(&buffer[..count])
            .await
            .map_err(|e| super::relay_io_error("write", e))?;
    }
    Ok(())
}
