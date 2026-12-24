//! Loopback fixtures that block on accepts, counters and gates instead of
//! sleeping between polls.

#![allow(dead_code)]

use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, mpsc};
use std::thread::JoinHandle;
use std::time::Duration;

/// A loopback TCP server whose accept loop blocks until the server is
/// dropped.
///
/// Dropping it raises a stop flag and connects once, which wakes the accept
/// loop. A test that fails before its peer connects therefore never hangs
/// on the join.
pub struct LoopbackServer {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl LoopbackServer {
    /// Binds an ephemeral loopback port and hands each accepted connection,
    /// in arrival order, to `handle` on the accept thread.
    pub fn serve(handle: impl FnMut(TcpStream) + Send + 'static) -> Self {
        Self::serve_on(TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap(), handle)
    }

    /// Serves an already bound listener; see [`LoopbackServer::serve`].
    pub fn serve_on(
        listener: TcpListener,
        mut handle: impl FnMut(TcpStream) + Send + 'static,
    ) -> Self {
        listener.set_nonblocking(false).unwrap();
        let address = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = Arc::clone(&stop);
        let thread = std::thread::spawn(move || {
            for stream in listener.incoming() {
                if stopping.load(Ordering::Acquire) {
                    return;
                }
                match stream {
                    Ok(stream) => handle(stream),
                    // The peer gave up between its connect and our accept.
                    Err(error) if error.kind() == ErrorKind::ConnectionAborted => {}
                    Err(error) => panic!("loopback accept on {address} failed: {error}"),
                }
            }
        });
        Self {
            address,
            stop,
            thread: Some(thread),
        }
    }

    /// Like [`LoopbackServer::serve`], but runs `handle` on a thread per
    /// connection. Stopping joins every handler thread.
    pub fn serve_concurrently(handle: impl Fn(TcpStream) + Send + Sync + 'static) -> Self {
        let handle = Arc::new(handle);
        let mut handlers = Handlers::default();
        Self::serve(move |stream| {
            handlers.reap();
            let handle = Arc::clone(&handle);
            handlers
                .running
                .push(std::thread::spawn(move || handle(stream)));
        })
    }

    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// Stops accepting and re-raises any panic from the connection handler.
    pub fn stop(mut self) {
        self.shutdown(true);
    }

    fn shutdown(&mut self, propagate: bool) {
        let Some(thread) = self.thread.take() else {
            return;
        };
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.address);
        if let Err(panic) = thread.join()
            && propagate
        {
            std::panic::resume_unwind(panic);
        }
    }
}

impl Drop for LoopbackServer {
    fn drop(&mut self) {
        self.shutdown(!std::thread::panicking());
    }
}

/// Accepts one connection on `listener`, panicking if none arrives within
/// `limit`. The listener is left in blocking mode.
pub fn accept_within(listener: &TcpListener, limit: Duration, what: &str) -> TcpStream {
    let (sender, accepted) = mpsc::channel();
    let server = LoopbackServer::serve_on(listener.try_clone().unwrap(), move |stream| {
        let _ = sender.send(stream);
    });
    let stream = accepted.recv_timeout(limit);
    server.stop();
    stream.unwrap_or_else(|_| panic!("{what} received no connection within {limit:?}"))
}

/// Connection threads of a concurrent server; a handler panic resurfaces on
/// the accept thread.
#[derive(Default)]
struct Handlers {
    running: Vec<JoinHandle<()>>,
}

impl Handlers {
    fn reap(&mut self) {
        let (finished, running) = std::mem::take(&mut self.running)
            .into_iter()
            .partition::<Vec<_>, _>(JoinHandle::is_finished);
        self.running = running;
        for handler in finished {
            if let Err(panic) = handler.join() {
                std::panic::resume_unwind(panic);
            }
        }
    }
}

impl Drop for Handlers {
    fn drop(&mut self) {
        for handler in self.running.drain(..) {
            if let Err(panic) = handler.join()
                && !std::thread::panicking()
            {
                std::panic::resume_unwind(panic);
            }
        }
    }
}

/// A counter that wakes its waiters on every change.
#[derive(Default)]
pub struct Tally {
    count: Mutex<u64>,
    changed: Condvar,
}

impl Tally {
    /// Increments the count and returns the new value.
    pub fn add(&self) -> u64 {
        let mut count = self.lock();
        *count += 1;
        self.changed.notify_all();
        *count
    }

    pub fn get(&self) -> u64 {
        *self.lock()
    }

    pub fn reset(&self) {
        *self.lock() = 0;
        self.changed.notify_all();
    }

    /// Blocks until the count reaches `target`, panicking with `what` after
    /// `limit`.
    pub fn wait_for(&self, target: u64, limit: Duration, what: &str) -> u64 {
        let (count, wait) = self
            .changed
            .wait_timeout_while(self.lock(), limit, |count| *count < target)
            .unwrap_or_else(PoisonError::into_inner);
        assert!(
            !wait.timed_out(),
            "timed out waiting for {what}: count stayed at {}",
            *count
        );
        *count
    }

    fn lock(&self) -> MutexGuard<'_, u64> {
        self.count.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A barrier that holds connection handlers until the test opens it.
#[derive(Default)]
pub struct Gate {
    closed: Mutex<bool>,
    changed: Condvar,
}

impl Gate {
    pub fn close(&self) {
        *self.lock() = true;
    }

    pub fn open(&self) {
        *self.lock() = false;
        self.changed.notify_all();
    }

    pub fn set_closed(&self, closed: bool) {
        if closed { self.close() } else { self.open() }
    }

    /// Returns once the gate is open.
    pub fn pass(&self) {
        let _open = self
            .changed
            .wait_while(self.lock(), |closed| *closed)
            .unwrap_or_else(PoisonError::into_inner);
    }

    fn lock(&self) -> MutexGuard<'_, bool> {
        self.closed.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
