//! Optional worker ownership supplied by the runtime that uses a transport.

use anyhow::Result;
use std::cell::RefCell;
use std::future::Future;
use std::marker::PhantomData;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::task::{AbortHandle, JoinHandle, JoinSet};

/// A receipt is released only after task captures have been destroyed.
pub trait WorkerReceipt: Send + Sync {
    fn attach(&self, handle: AbortHandle);
}

/// Restores a runtime's context at the end of a poll or blocking invocation.
/// Guards are intentionally not required to be Send.
pub trait ScopeGuard {}
impl<T> ScopeGuard for T {}

/// The owning runtime defines admission, retirement and contextual behavior.
pub trait WorkerScope: Send + Sync {
    fn reserve(self: Arc<Self>) -> Result<Arc<dyn WorkerReceipt>>;
    fn enter(self: Arc<Self>) -> Box<dyn ScopeGuard>;
}

thread_local! {
    static CURRENT: RefCell<Option<Arc<dyn WorkerScope>>> = const { RefCell::new(None) };
}

struct Restore {
    previous: Option<Arc<dyn WorkerScope>>,
    _thread: PhantomData<Rc<()>>,
}

impl Drop for Restore {
    fn drop(&mut self) {
        CURRENT.with(|slot| *slot.borrow_mut() = self.previous.take());
    }
}

struct Entered {
    _worker: Option<(Box<dyn ScopeGuard>, Restore)>,
    _traffic: crate::traffic::TcpTrafficGuard,
    _udp_traffic: crate::udp_traffic::UdpTrafficGuard,
}

/// A captured context can be used by library executors after the parent exits.
#[derive(Clone, Default)]
pub struct WorkerContext {
    scope: Option<Arc<dyn WorkerScope>>,
    tcp_traffic: crate::TcpTrafficContext,
    udp_traffic: crate::UdpTrafficContext,
}

impl WorkerContext {
    pub fn capture() -> Self {
        Self {
            scope: CURRENT.with(|slot| slot.borrow().clone()),
            tcp_traffic: crate::TcpTrafficContext::capture(),
            udp_traffic: crate::UdpTrafficContext::capture(),
        }
    }

    pub fn new(scope: Arc<dyn WorkerScope>) -> Self {
        Self {
            scope: Some(scope),
            tcp_traffic: crate::TcpTrafficContext::default(),
            udp_traffic: crate::UdpTrafficContext::default(),
        }
    }

    pub fn is_scoped(&self) -> bool {
        self.scope.is_some()
    }

    /// Independent telemetry also needs inheritance without worker admission.
    pub fn has_context(&self) -> bool {
        self.is_scoped() || self.tcp_traffic.is_scoped() || self.udp_traffic.is_scoped()
    }

    pub fn with_tcp_traffic(mut self, traffic: crate::TcpTrafficContext) -> Self {
        self.tcp_traffic = traffic;
        self
    }

    pub fn with_udp_traffic(mut self, traffic: crate::UdpTrafficContext) -> Self {
        self.udp_traffic = traffic;
        self
    }

    fn clear(&mut self) {
        self.scope.take();
        self.tcp_traffic = crate::TcpTrafficContext::default();
        self.udp_traffic = crate::UdpTrafficContext::default();
    }

    fn enter(&self) -> Entered {
        let traffic = self.tcp_traffic.enter();
        let udp_traffic = self.udp_traffic.enter();
        let worker = self.scope.as_ref().map(|scope| {
            let previous = CURRENT.with(|slot| slot.replace(Some(Arc::clone(scope))));
            let restore = Restore {
                previous,
                _thread: PhantomData,
            };
            let hook = Arc::clone(scope).enter();
            (hook, restore)
        });
        Entered {
            _worker: worker,
            _traffic: traffic,
            _udp_traffic: udp_traffic,
        }
    }

    /// Enter a context without reserving a new worker (for an owned operation).
    pub async fn scope<F: Future>(&self, future: F) -> F::Output {
        OwnedFuture {
            future: Some(Box::pin(future)),
            context: self.clone(),
            receipt: None,
            admitted: true,
        }
        .await
    }

    pub fn scope_blocking<T>(&self, action: impl FnOnce() -> T) -> T {
        let _entered = self.enter();
        action()
    }

    fn prepare<F: Future>(&self, future: F) -> (OwnedFuture<F>, Option<Arc<dyn WorkerReceipt>>) {
        let reservation = self
            .scope
            .as_ref()
            .map(|scope| Arc::clone(scope).reserve())
            .transpose();
        let admitted = reservation.is_ok();
        let receipt = reservation.ok().flatten();
        let future = if admitted {
            Some(Box::pin(future))
        } else {
            // Do not put rejected captures in a synthetic cancelled Tokio task.
            let _entered = self.enter();
            drop(future);
            None
        };
        (
            OwnedFuture {
                future,
                context: if admitted {
                    self.clone()
                } else {
                    Self::default()
                },
                receipt: receipt.clone(),
                admitted,
            },
            receipt,
        )
    }

    pub fn spawn<F>(&self, future: F) -> JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        if !self.has_context() {
            return tokio::spawn(future);
        }
        let (future, receipt) = self.prepare(future);
        let admitted = future.admitted;
        let handle = tokio::spawn(future);
        finish_spawn(handle.abort_handle(), receipt, admitted);
        handle
    }

    pub fn spawn_in<F>(&self, set: &mut JoinSet<F::Output>, future: F) -> AbortHandle
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        if !self.has_context() {
            return set.spawn(future);
        }
        let (future, receipt) = self.prepare(future);
        let admitted = future.admitted;
        let handle = set.spawn(future);
        finish_spawn(handle.clone(), receipt, admitted);
        handle
    }

    pub fn spawn_blocking<T, F>(&self, action: F) -> Result<JoinHandle<T>>
    where
        T: Send + 'static,
        F: FnOnce() -> T + Send + 'static,
    {
        if !self.has_context() {
            return Ok(tokio::task::spawn_blocking(action));
        }
        let reservation = self
            .scope
            .as_ref()
            .map(|scope| Arc::clone(scope).reserve())
            .transpose();
        let receipt = match reservation {
            Ok(receipt) => receipt,
            Err(error) => {
                let _entered = self.enter();
                drop(action);
                return Err(error);
            }
        };
        let registration = receipt.clone();
        let mut work = BlockingWork {
            action: Some(action),
            context: self.clone(),
            receipt,
        };
        let handle = tokio::task::spawn_blocking(move || {
            let action = work.action.take().expect("owned transport blocking work");
            let output = work.context.scope_blocking(action);
            drop(work);
            output
        });
        finish_spawn(handle.abort_handle(), registration, true);
        Ok(handle)
    }
}

// Capture destruction and restoration must precede receipt release, including
// cancellation before the first poll and destructor-triggered nested work.
struct OwnedFuture<F> {
    future: Option<Pin<Box<F>>>,
    context: WorkerContext,
    receipt: Option<Arc<dyn WorkerReceipt>>,
    admitted: bool,
}

impl<F: Future> Future for OwnedFuture<F> {
    type Output = F::Output;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if !this.admitted {
            return Poll::Pending;
        }
        let result = {
            let _entered = this.context.enter();
            let result = this
                .future
                .as_mut()
                .expect("owned transport future")
                .as_mut()
                .poll(cx);
            if result.is_ready() {
                this.future.take();
            }
            result
        };
        if result.is_ready() {
            this.context.clear();
            this.receipt.take();
        }
        result
    }
}

impl<F> Drop for OwnedFuture<F> {
    fn drop(&mut self) {
        {
            let _entered = self.context.enter();
            self.future.take();
        }
        self.context.clear();
        self.receipt.take();
    }
}

struct BlockingWork<F> {
    action: Option<F>,
    context: WorkerContext,
    receipt: Option<Arc<dyn WorkerReceipt>>,
}

impl<F> Drop for BlockingWork<F> {
    fn drop(&mut self) {
        {
            let _entered = self.context.enter();
            self.action.take();
        }
        self.context.clear();
        self.receipt.take();
    }
}

fn finish_spawn(handle: AbortHandle, receipt: Option<Arc<dyn WorkerReceipt>>, admitted: bool) {
    if !admitted {
        handle.abort();
    } else if let Some(receipt) = receipt {
        receipt.attach(handle);
    }
}

pub fn spawn<F>(future: F) -> JoinHandle<F::Output>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    WorkerContext::capture().spawn(future)
}

pub fn spawn_in<F>(set: &mut JoinSet<F::Output>, future: F) -> AbortHandle
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    WorkerContext::capture().spawn_in(set, future)
}

pub fn spawn_blocking<T, F>(action: F) -> Result<JoinHandle<T>>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    WorkerContext::capture().spawn_blocking(action)
}

/// Running a future under a traffic context keeps the current worker scope.
impl crate::TcpTrafficContext {
    pub async fn scope<F: Future>(&self, future: F) -> F::Output {
        if !self.is_scoped() && !Self::capture().is_scoped() {
            return future.await;
        }
        WorkerContext::capture()
            .with_tcp_traffic(self.clone())
            .scope(future)
            .await
    }
}

impl crate::UdpTrafficContext {
    pub async fn scope<F: Future>(&self, future: F) -> F::Output {
        if !self.is_scoped() && !Self::capture().is_scoped() {
            return future.await;
        }
        WorkerContext::capture()
            .with_udp_traffic(self.clone())
            .scope(future)
            .await
    }
}
