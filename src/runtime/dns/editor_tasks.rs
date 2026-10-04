//! Ownership receipts for work spawned by an editor connector context.

#[cfg(test)]
use super::ConnectorDnsContext;
use anyhow::{Result, ensure};
use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Notify;
use tokio::task::{AbortHandle, JoinHandle, JoinSet};

const MAX_EDITOR_TASKS: usize = 1024;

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
    #[cfg(unix)]
    storage: Option<crate::runtime::ProxyEditorStorageLease>,
}

impl EditorTasks {
    #[cfg(unix)]
    pub(super) fn with_storage(storage: Option<crate::runtime::ProxyEditorStorageLease>) -> Self {
        Self {
            storage,
            ..Self::default()
        }
    }

    pub(super) fn reserve(self: &Arc<Self>) -> Result<Receipt> {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        ensure!(!state.closed, "Editor task scope is closed");
        if state.active.len() >= MAX_EDITOR_TASKS || state.next == u64::MAX {
            state.failed = true;
            #[cfg(unix)]
            if let Some(storage) = &self.storage {
                storage.mark_failed();
            }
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

    pub(super) fn ensure_open(&self) -> Result<()> {
        let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        ensure!(!state.closed, "Editor task scope is closed");
        ensure!(!state.failed, "Editor task retirement was not acknowledged");
        Ok(())
    }

    pub(super) fn close(&self) {
        let handles = {
            let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
            state.closed = true;
            state.active.values().flatten().cloned().collect::<Vec<_>>()
        };
        for handle in handles {
            handle.abort();
        }
    }

    pub(super) async fn close_and_wait(&self, timeout: Duration) -> Result<()> {
        ensure!(
            !timeout.is_zero() && timeout <= Duration::from_secs(30),
            "Editor task retirement timeout must be in (0, 30s]"
        );
        self.close();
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

pub(super) struct Receipt {
    owner: Arc<EditorTasks>,
    id: u64,
}

impl spike_transport::tasks::WorkerReceipt for Receipt {
    fn attach(&self, handle: AbortHandle) {
        self.owner.attach(self.id, handle);
    }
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

pub(crate) fn spawn<F>(future: F) -> JoinHandle<F::Output>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    spike_transport::tasks::spawn(future)
}

pub(crate) fn spawn_in<F>(set: &mut JoinSet<F::Output>, future: F) -> AbortHandle
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    spike_transport::tasks::spawn_in(set, future)
}

#[derive(Clone)]
pub(crate) struct ConnectorExecutor(spike_transport::tasks::WorkerContext);

impl ConnectorExecutor {
    pub(crate) fn new() -> Self {
        Self(spike_transport::tasks::WorkerContext::capture())
    }
}

impl<F> hyper::rt::Executor<F> for ConnectorExecutor
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    fn execute(&self, future: F) {
        drop(self.0.spawn(future));
    }
}

#[cfg(any(feature = "scripting", test))]
pub(crate) fn spawn_blocking<T, F>(task: F) -> Result<JoinHandle<T>>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    spike_transport::tasks::spawn_blocking(task)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[cfg(unix)]
    #[test]
    fn editor_storage_task_admission_failure_survives_tracker_destruction() {
        use crate::runtime::ProxyEditorStorage;
        use crate::runtime::editor_storage::tests::Fixture;
        let fixture = Fixture::new();
        let mut owner = ProxyEditorStorage::create(&fixture.parent, &fixture.active).unwrap();
        let tracker = Arc::new(EditorTasks::with_storage(Some(owner.lease().unwrap())));
        let receipts = (0..MAX_EDITOR_TASKS)
            .map(|_| tracker.reserve().unwrap())
            .collect::<Vec<_>>();
        assert!(tracker.reserve().is_err());
        drop(receipts);
        drop(tracker);
        assert!(owner.cleanup().is_err());
        assert!(owner.lease().is_err());
    }

    #[tokio::test]
    async fn cross_crate_anytls_workers_retire_with_session_and_stream_retained() {
        let context = ConnectorDnsContext::new(None);
        let (client, peer) = tokio::io::duplex(4096);
        let server = tokio::spawn(spike_anytls::test_support::run_fake_anytls_server(peer));
        let (session, stream) = context
            .scope(async {
                let session = spike_anytls::Session::from_raw(
                    crate::runtime::stream::AnyStream::new(client),
                    "mock-password",
                )
                .await
                .unwrap();
                let reservation = session.try_reserve_stream().unwrap();
                let stream = session
                    .open_stream(
                        "node.example.test",
                        443,
                        Duration::from_secs(1),
                        reservation,
                    )
                    .await
                    .unwrap();
                (session, stream)
            })
            .await;
        context.retire_tasks(Duration::from_secs(1)).await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), server)
            .await
            .unwrap()
            .unwrap();
        drop(stream);
        drop(session);
    }

    #[tokio::test]
    async fn cross_crate_policy_udp_retirement_closes_driver_with_socket_retained() {
        use quinn::AsyncUdpSocket;
        let context = ConnectorDnsContext::new(None);
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = peer.local_addr().unwrap();
        let socket = context
            .scope(async {
                let datagram = spike_transport::PolicyDatagram::loopback_for_test()
                    .await
                    .unwrap();
                spike_quic::quinn_datagram::PolicyUdpSocket::new(
                    datagram,
                    "udp.example.test".into(),
                    address,
                )
            })
            .await;
        let transmit = quinn::udp::Transmit {
            destination: address,
            contents: b"mock",
            ecn: None,
            segment_size: None,
            src_ip: None,
        };
        socket.try_send(&transmit).unwrap();
        let mut payload = [0_u8; 8];
        let (length, _) =
            tokio::time::timeout(Duration::from_secs(1), peer.recv_from(&mut payload))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(&payload[..length], b"mock");
        context.retire_tasks(Duration::from_secs(1)).await.unwrap();
        assert_eq!(
            socket.try_send(&transmit).unwrap_err().kind(),
            std::io::ErrorKind::ConnectionAborted
        );
    }

    #[tokio::test]
    async fn scoped_quinn_endpoint_and_captured_runtime_retire_their_internal_workers() {
        let context = ConnectorDnsContext::new(None);
        let (endpoint, socket, runtime) = context
            .scope(async {
                let runtime = spike_quic::runtime::default_runtime().unwrap();
                let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
                socket.set_nonblocking(true).unwrap();
                let socket = runtime.wrap_udp_socket(socket).unwrap();
                let weak = Arc::downgrade(&socket);
                let endpoint = quinn::Endpoint::new_with_abstract_socket(
                    quinn::EndpointConfig::default(),
                    None,
                    socket,
                    Arc::clone(&runtime),
                )
                .unwrap();
                (endpoint, weak, runtime)
            })
            .await;
        let dropped = Arc::new(AtomicBool::new(false));
        let capture = Capture(Arc::clone(&dropped));
        runtime.spawn(Box::pin(async move {
            let _capture = capture;
            std::future::pending::<()>().await;
        }));
        drop(endpoint);
        context.retire_tasks(Duration::from_secs(1)).await.unwrap();
        assert!(socket.upgrade().is_none());
        assert!(dropped.load(Ordering::SeqCst));
        let ran = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&ran);
        let dropped = Arc::new(AtomicBool::new(false));
        let capture = Capture(Arc::clone(&dropped));
        runtime.spawn(Box::pin(async move {
            let _capture = capture;
            flag.store(true, Ordering::SeqCst);
        }));
        assert!(dropped.load(Ordering::SeqCst));
        assert!(!ran.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn destructor_spawn_inherits_closed_scope_and_releases_nested_captures() {
        struct SpawnOnDrop {
            ran: Arc<AtomicBool>,
            dropped: Arc<AtomicBool>,
        }
        impl Drop for SpawnOnDrop {
            fn drop(&mut self) {
                assert!(ConnectorDnsContext::current().is_some());
                let ran = Arc::clone(&self.ran);
                let capture = Capture(Arc::clone(&self.dropped));
                drop(spike_transport::tasks::spawn(async move {
                    let _capture = capture;
                    ran.store(true, Ordering::SeqCst);
                }));
            }
        }
        let context = ConnectorDnsContext::new(None);
        let ran = Arc::new(AtomicBool::new(false));
        let dropped = Arc::new(AtomicBool::new(false));
        let capture = SpawnOnDrop {
            ran: Arc::clone(&ran),
            dropped: Arc::clone(&dropped),
        };
        let mut task = None;
        context
            .scope(async {
                task = Some(spike_transport::tasks::spawn(async move {
                    let _capture = capture;
                    std::future::pending::<()>().await;
                }));
            })
            .await;
        context.retire_tasks(Duration::from_secs(1)).await.unwrap();
        assert!(dropped.load(Ordering::SeqCst));
        assert!(!ran.load(Ordering::SeqCst));
        assert!(task.unwrap().await.unwrap_err().is_cancelled());
        dropped.store(false, Ordering::SeqCst);
        let capture = SpawnOnDrop {
            ran: Arc::clone(&ran),
            dropped: Arc::clone(&dropped),
        };
        let captured = spike_transport::tasks::WorkerContext::new(Arc::clone(&context) as Arc<_>);
        assert!(captured.spawn_blocking(move || drop(capture)).is_err());
        assert!(dropped.load(Ordering::SeqCst));
        assert!(!ran.load(Ordering::SeqCst));
    }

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
        let receipt = context.tasks.reserve().unwrap();
        let id = receipt.id;
        assert!(
            context
                .tasks
                .close_and_wait(Duration::from_millis(10))
                .await
                .is_err()
        );
        let task = tokio::spawn(async move {
            let _receipt = receipt;
            std::future::pending::<()>().await;
        });
        context.tasks.attach(id, task.abort_handle());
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
