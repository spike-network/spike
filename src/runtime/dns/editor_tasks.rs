//! Ownership receipts for work spawned by an editor connector context.

use super::ConnectorDnsContext;
use anyhow::{Result, ensure};
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::sync::Notify;
use tokio::task::{AbortHandle, JoinHandle, JoinSet};

const MAX_EDITOR_TASKS: usize = 1024;
type Registration = Option<(Arc<EditorTasks>, u64)>;

#[derive(Default)]
struct State {
    closed: bool,
    failed: bool,
    next: u64,
    active: HashMap<u64, Option<AbortHandle>>,
}

#[derive(Default)]
pub(super) struct EditorTasks {
    state: Mutex<State>,
    changed: Notify,
}

impl EditorTasks {
    fn reserve(self: &Arc<Self>) -> Result<Receipt> {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        ensure!(!state.closed, "Editor task scope is closed");
        if state.active.len() >= MAX_EDITOR_TASKS || state.next == u64::MAX {
            state.failed = true;
            anyhow::bail!("Editor task scope capacity exceeded");
        }
        let id = state.next;
        state.next += 1;
        state.active.insert(id, None);
        Ok(Receipt {
            owner: Arc::clone(self),
            id,
        })
    }

    fn attach(&self, id: u64, handle: AbortHandle) {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if state.closed {
            drop(state);
            handle.abort();
        } else if let Some(slot) = state.active.get_mut(&id) {
            *slot = Some(handle);
        }
    }

    pub(super) async fn close_and_wait(&self, timeout: Duration) -> Result<()> {
        ensure!(
            !timeout.is_zero() && timeout <= Duration::from_secs(30),
            "Editor task retirement timeout must be in (0, 30s]"
        );
        let handles = {
            let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
            state.closed = true;
            state.active.values().flatten().cloned().collect::<Vec<_>>()
        };
        for handle in handles {
            handle.abort();
        }
        tokio::time::timeout(timeout, async {
            loop {
                let changed = self.changed.notified();
                tokio::pin!(changed);
                changed.as_mut().enable();
                {
                    let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
                    if state.active.is_empty() {
                        ensure!(!state.failed, "Editor task retirement was not acknowledged");
                        return Ok(());
                    }
                }
                changed.await;
            }
        })
        .await
        .map_err(|_| anyhow::anyhow!("Editor tasks did not retire before the deadline"))?
    }
}

struct Receipt {
    owner: Arc<EditorTasks>,
    id: u64,
}

impl Drop for Receipt {
    fn drop(&mut self) {
        self.owner
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .active
            .remove(&self.id);
        self.owner.changed.notify_waiters();
    }
}

// Destroy task captures before publishing the receipt, including when Tokio
// cancels an unpolled future. Field declaration order is not the contract.
struct OwnedFuture<F> {
    future: Option<Pin<Box<F>>>,
    receipt: Option<Receipt>,
    admitted: bool,
}

impl<F: Future> Future for OwnedFuture<F> {
    type Output = F::Output;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if !this.admitted {
            return Poll::Pending;
        }
        match this
            .future
            .as_mut()
            .expect("owned editor future")
            .as_mut()
            .poll(cx)
        {
            Poll::Ready(output) => {
                this.future.take();
                this.receipt.take();
                Poll::Ready(output)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<F> Drop for OwnedFuture<F> {
    fn drop(&mut self) {
        self.future.take();
        self.receipt.take();
    }
}

fn prepare<F: Future>(
    future: F,
    context: Option<Arc<ConnectorDnsContext>>,
) -> (
    OwnedFuture<impl Future<Output = F::Output>>,
    Registration,
    bool,
) {
    let reservation = context
        .as_ref()
        .map(|context| context.tasks.reserve())
        .transpose();
    let admitted = reservation.is_ok();
    let receipt = reservation.ok().flatten();
    let registration = receipt
        .as_ref()
        .map(|receipt| (Arc::clone(&receipt.owner), receipt.id));
    let scoped = async move {
        match context {
            Some(context) => context.scope(future).await,
            None => future.await,
        }
    };
    let future = if admitted {
        Some(Box::pin(scoped))
    } else {
        drop(scoped);
        None
    };
    (
        OwnedFuture {
            future,
            receipt,
            admitted,
        },
        registration,
        admitted,
    )
}

pub(crate) fn spawn<F>(future: F) -> JoinHandle<F::Output>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    if ConnectorDnsContext::current().is_none() {
        return tokio::spawn(future);
    }
    let (future, registration, admitted) = prepare(future, ConnectorDnsContext::current());
    let task = tokio::spawn(future);
    finish_spawn(task.abort_handle(), registration, admitted);
    task
}

pub(crate) fn spawn_in<F>(set: &mut JoinSet<F::Output>, future: F) -> AbortHandle
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    if ConnectorDnsContext::current().is_none() {
        return set.spawn(future);
    }
    let (future, registration, admitted) = prepare(future, ConnectorDnsContext::current());
    let handle = set.spawn(future);
    finish_spawn(handle.clone(), registration, admitted);
    handle
}

fn finish_spawn(handle: AbortHandle, registration: Registration, admitted: bool) {
    if !admitted {
        handle.abort();
    } else if let Some((owner, id)) = registration {
        owner.attach(id, handle);
    }
}

#[derive(Clone)]
pub(crate) struct ConnectorExecutor(Option<Arc<ConnectorDnsContext>>);

impl ConnectorExecutor {
    pub(crate) fn new() -> Self {
        Self(ConnectorDnsContext::current())
    }
}

impl<F> hyper::rt::Executor<F> for ConnectorExecutor
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    fn execute(&self, future: F) {
        let Some(context) = &self.0 else {
            drop(tokio::spawn(future));
            return;
        };
        let (future, registration, admitted) = prepare(future, Some(Arc::clone(context)));
        let task = tokio::spawn(future);
        finish_spawn(task.abort_handle(), registration, admitted);
    }
}

#[cfg(any(feature = "scripting", test))]
pub(crate) fn spawn_blocking<T, F>(task: F) -> Result<JoinHandle<T>>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    struct Work<F> {
        task: Option<F>,
        context: Option<Arc<ConnectorDnsContext>>,
        receipt: Option<Receipt>,
    }
    impl<F> Drop for Work<F> {
        fn drop(&mut self) {
            self.task.take();
            self.context.take();
            self.receipt.take();
        }
    }
    let context = ConnectorDnsContext::current();
    let receipt = context
        .as_ref()
        .map(|context| context.tasks.reserve())
        .transpose()?;
    let registration = receipt
        .as_ref()
        .map(|receipt| (Arc::clone(&receipt.owner), receipt.id));
    let mut work = Work {
        task: Some(task),
        context,
        receipt,
    };
    let handle = tokio::task::spawn_blocking(move || {
        let task = work.task.take().expect("owned editor blocking work");
        let output = match work.context.take() {
            Some(context) => context.scope_blocking(task),
            None => task(),
        };
        drop(work);
        output
    });
    finish_spawn(handle.abort_handle(), registration, true);
    Ok(handle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct Capture(Arc<AtomicBool>);
    impl Drop for Capture {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn retirement_cancels_workers_and_drops_captures_before_acknowledgement() {
        let context = ConnectorDnsContext::new(None);
        let dropped = Arc::new(AtomicBool::new(false));
        let capture = Capture(Arc::clone(&dropped));
        let mut task = None;
        context
            .scope(async {
                task = Some(spawn(async move {
                    let _capture = capture;
                    std::future::pending::<()>().await;
                }));
            })
            .await;
        context
            .tasks
            .close_and_wait(Duration::from_secs(1))
            .await
            .unwrap();
        assert!(dropped.load(Ordering::SeqCst));
        assert!(task.unwrap().await.unwrap_err().is_cancelled());
    }

    #[tokio::test]
    async fn join_set_retirement_does_not_cancel_other_scopes() {
        let first = ConnectorDnsContext::new(None);
        let second = ConnectorDnsContext::new(None);
        let mut set = JoinSet::new();
        first
            .scope(async {
                spawn_in(&mut set, std::future::pending::<()>());
            })
            .await;
        let (release, wait) = tokio::sync::oneshot::channel();
        let mut worker = None;
        second
            .scope(async {
                worker = Some(spawn(async move {
                    wait.await.unwrap();
                    42
                }));
            })
            .await;
        let worker = worker.unwrap();
        first
            .tasks
            .close_and_wait(Duration::from_secs(1))
            .await
            .unwrap();
        assert!(set.join_next().await.unwrap().unwrap_err().is_cancelled());
        assert!(!worker.is_finished());
        release.send(()).unwrap();
        assert_eq!(worker.await.unwrap(), 42);
        second
            .tasks
            .close_and_wait(Duration::from_secs(1))
            .await
            .unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn running_blocking_work_survives_wait_timeout_until_actual_exit() {
        let context = ConnectorDnsContext::new(None);
        let dropped = Arc::new(AtomicBool::new(false));
        let capture = Capture(Arc::clone(&dropped));
        let (started, ready) = tokio::sync::oneshot::channel();
        let (release, wait) = std::sync::mpsc::channel();
        let mut worker = None;
        context
            .scope(async {
                worker = Some(
                    spawn_blocking(move || {
                        let _capture = capture;
                        started.send(()).unwrap();
                        wait.recv().unwrap();
                        37
                    })
                    .unwrap(),
                );
            })
            .await;
        let worker = worker.unwrap();
        ready.await.unwrap();
        assert!(
            context
                .tasks
                .close_and_wait(Duration::from_millis(10))
                .await
                .is_err()
        );
        assert!(!dropped.load(Ordering::SeqCst));
        assert!(!worker.is_finished());
        release.send(()).unwrap();
        context
            .tasks
            .close_and_wait(Duration::from_secs(1))
            .await
            .unwrap();
        assert!(dropped.load(Ordering::SeqCst));
        assert_eq!(worker.await.unwrap(), 37);
    }

    #[tokio::test]
    async fn closed_scope_rejects_async_and_blocking_work_without_execution() {
        let context = ConnectorDnsContext::new(None);
        context
            .tasks
            .close_and_wait(Duration::from_secs(1))
            .await
            .unwrap();
        let ran = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&ran);
        let dropped = Arc::new(AtomicBool::new(false));
        let capture = Capture(Arc::clone(&dropped));
        context
            .scope(async {
                let task = spawn(async move {
                    let _capture = capture;
                    flag.store(true, Ordering::SeqCst);
                });
                assert!(dropped.load(Ordering::SeqCst));
                assert!(task.await.unwrap_err().is_cancelled());
                let flag = Arc::clone(&ran);
                assert!(
                    spawn_blocking(move || {
                        flag.store(true, Ordering::SeqCst);
                    })
                    .is_err()
                );
                let mut set = JoinSet::new();
                let flag = Arc::clone(&ran);
                spawn_in(&mut set, async move {
                    flag.store(true, Ordering::SeqCst);
                });
                assert!(set.join_next().await.unwrap().unwrap_err().is_cancelled());
            })
            .await;
        assert!(!ran.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn closure_between_reservation_and_handle_attachment_is_acknowledged() {
        let context = ConnectorDnsContext::new(None);
        let (future, registration, admitted) = context
            .scope(async { prepare(std::future::pending::<()>(), ConnectorDnsContext::current()) })
            .await;
        assert!(
            context
                .tasks
                .close_and_wait(Duration::from_millis(10))
                .await
                .is_err()
        );
        let task = tokio::spawn(future);
        finish_spawn(task.abort_handle(), registration, admitted);
        context
            .tasks
            .close_and_wait(Duration::from_secs(1))
            .await
            .unwrap();
        assert!(task.await.unwrap_err().is_cancelled());
    }

    #[tokio::test]
    async fn bounded_admission_failure_is_not_a_successful_retirement() {
        let context = ConnectorDnsContext::new(None);
        let receipts = (0..MAX_EDITOR_TASKS)
            .map(|_| context.tasks.reserve().unwrap())
            .collect::<Vec<_>>();
        assert!(context.tasks.reserve().is_err());
        drop(receipts);
        assert!(
            context
                .tasks
                .close_and_wait(Duration::from_secs(1))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn invalid_deadline_does_not_close_admission() {
        let context = ConnectorDnsContext::new(None);
        for timeout in [Duration::ZERO, Duration::from_secs(31)] {
            assert!(context.tasks.close_and_wait(timeout).await.is_err());
            drop(context.tasks.reserve().unwrap());
        }
        context
            .tasks
            .close_and_wait(Duration::from_secs(1))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn doh_driver_retirement_releases_io_even_with_a_retained_sender() {
        use tokio::io::AsyncReadExt;
        let context = ConnectorDnsContext::new(None);
        let (client, mut peer) = tokio::io::duplex(4096);
        let url = reqwest::Url::parse("http://dns.example.test/dns-query").unwrap();
        let (sender, _) = context
            .scope(async {
                crate::runtime::dns::doh_handshake_over_stream(
                    crate::runtime::stream::AnyStream::new(client),
                    &url,
                    false,
                )
                .await
                .unwrap()
            })
            .await;
        context
            .tasks
            .close_and_wait(Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), peer.read(&mut [0]))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        drop(sender);
    }

    #[tokio::test]
    async fn hyper_executor_captures_scope_before_execution_and_rejects_late_jobs() {
        use hyper::rt::Executor;
        let context = ConnectorDnsContext::new(None);
        let executor = context.scope(async { ConnectorExecutor::new() }).await;
        let dropped = Arc::new(AtomicBool::new(false));
        let capture = Capture(Arc::clone(&dropped));
        executor.execute(async move {
            let _capture = capture;
            std::future::pending::<()>().await;
        });
        context
            .tasks
            .close_and_wait(Duration::from_secs(1))
            .await
            .unwrap();
        assert!(dropped.load(Ordering::SeqCst));
        let ran = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&ran);
        let dropped = Arc::new(AtomicBool::new(false));
        let capture = Capture(Arc::clone(&dropped));
        executor.execute(async move {
            let _capture = capture;
            flag.store(true, Ordering::SeqCst);
        });
        tokio::time::timeout(Duration::from_secs(1), async {
            while !dropped.load(Ordering::SeqCst) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(!ran.load(Ordering::SeqCst));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn ordinary_tasks_preserve_outputs_and_panics_release_receipts() {
        assert_eq!(spawn(async { 23 }).await.unwrap(), 23);
        assert_eq!(spawn_blocking(|| 42).unwrap().await.unwrap(), 42);
        let context = ConnectorDnsContext::new(None);
        context
            .scope(async {
                assert!(
                    spawn(async { panic!("mock async panic") })
                        .await
                        .unwrap_err()
                        .is_panic()
                );
                assert!(
                    spawn_blocking(|| panic!("mock blocking panic"))
                        .unwrap()
                        .await
                        .unwrap_err()
                        .is_panic()
                );
            })
            .await;
        context
            .tasks
            .close_and_wait(Duration::from_secs(1))
            .await
            .unwrap();
    }

    #[test]
    fn queued_blocking_cancellation_waits_for_capture_destruction() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let (started, ready) = tokio::sync::oneshot::channel();
            let (release, wait) = std::sync::mpsc::channel();
            let blocker = tokio::task::spawn_blocking(move || {
                started.send(()).unwrap();
                wait.recv().unwrap();
            });
            ready.await.unwrap();
            let context = ConnectorDnsContext::new(None);
            let dropped = Arc::new(AtomicBool::new(false));
            let capture = Capture(Arc::clone(&dropped));
            let ran = Arc::new(AtomicBool::new(false));
            let flag = Arc::clone(&ran);
            let mut queued = None;
            context
                .scope(async {
                    queued = Some(
                        spawn_blocking(move || {
                            let _capture = capture;
                            flag.store(true, Ordering::SeqCst);
                        })
                        .unwrap(),
                    );
                })
                .await;
            let queued = queued.unwrap();
            assert!(
                context
                    .tasks
                    .close_and_wait(Duration::from_millis(10))
                    .await
                    .is_err()
            );
            assert!(!dropped.load(Ordering::SeqCst));
            release.send(()).unwrap();
            blocker.await.unwrap();
            context
                .tasks
                .close_and_wait(Duration::from_secs(1))
                .await
                .unwrap();
            assert!(dropped.load(Ordering::SeqCst));
            assert!(!ran.load(Ordering::SeqCst));
            assert!(queued.await.unwrap_err().is_cancelled());
        });
    }
}
