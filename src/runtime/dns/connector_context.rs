//! DNS state carried by an editor operation and its transport workers.

use super::capture::CaptureDnsContext;
use super::endpoint_cache::EndpointCache;
use std::cell::RefCell;
use std::future::Future;
use std::marker::PhantomData;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

pub(crate) struct ConnectorDnsContext {
    pub(super) capture: Option<Arc<CaptureDnsContext>>,
    pub(super) interfaces: EndpointCache,
    pub(crate) children: Arc<crate::runtime::outbound::child_lifecycle::ChildExitTracker>,
    pub(super) tasks: Arc<super::editor_tasks::EditorTasks>,
    #[cfg(unix)]
    storage: Option<crate::runtime::ProxyEditorStorageLease>,
}

tokio::task_local! {
    static ACTIVE: Arc<ConnectorDnsContext>;
}

thread_local! {
    static BLOCKING: RefCell<Option<Arc<ConnectorDnsContext>>> = const { RefCell::new(None) };
}

struct Restore {
    previous: Option<Arc<ConnectorDnsContext>>,
    _thread: PhantomData<Rc<()>>,
}

impl Drop for Restore {
    fn drop(&mut self) {
        BLOCKING.with(|slot| *slot.borrow_mut() = self.previous.take());
    }
}

impl spike_transport::tasks::WorkerScope for ConnectorDnsContext {
    fn reserve(self: Arc<Self>) -> anyhow::Result<Arc<dyn spike_transport::tasks::WorkerReceipt>> {
        #[cfg(unix)]
        if let Some(storage) = &self.storage {
            storage.verify()?;
        }
        Ok(Arc::new(self.tasks.reserve()?))
    }

    fn enter(self: Arc<Self>) -> Box<dyn spike_transport::tasks::ScopeGuard> {
        Box::new(self.enter_blocking())
    }
}

impl ConnectorDnsContext {
    pub(crate) fn new(capture: Option<Arc<CaptureDnsContext>>) -> Arc<Self> {
        #[cfg(unix)]
        {
            Self::new_with_storage(capture, None)
        }
        #[cfg(not(unix))]
        {
            Arc::new(Self {
                capture,
                interfaces: EndpointCache::default(),
                children: Arc::default(),
                tasks: Arc::default(),
            })
        }
    }

    #[cfg(unix)]
    pub(crate) fn new_with_storage(
        capture: Option<Arc<CaptureDnsContext>>,
        storage: Option<crate::runtime::ProxyEditorStorageLease>,
    ) -> Arc<Self> {
        Arc::new(Self {
            capture,
            interfaces: EndpointCache::default(),
            children: Arc::new(
                crate::runtime::outbound::child_lifecycle::ChildExitTracker::with_storage(
                    storage.clone(),
                ),
            ),
            tasks: Arc::new(super::editor_tasks::EditorTasks::with_storage(
                storage.clone(),
            )),
            storage,
        })
    }

    pub(crate) fn current() -> Option<Arc<Self>> {
        ACTIVE
            .try_with(Arc::clone)
            .ok()
            .or_else(|| BLOCKING.with(|slot| slot.borrow().clone()))
    }

    pub(crate) async fn retire_tasks(&self, timeout: Duration) -> anyhow::Result<()> {
        self.tasks.close_and_wait(timeout).await
    }

    pub(crate) async fn scope<F: Future>(self: &Arc<Self>, future: F) -> F::Output {
        let context = spike_transport::tasks::WorkerContext::new(Arc::clone(self) as Arc<_>);
        ACTIVE.scope(Arc::clone(self), context.scope(future)).await
    }

    fn enter_blocking(self: &Arc<Self>) -> Restore {
        let previous = BLOCKING.with(|slot| slot.replace(Some(Arc::clone(self))));
        Restore {
            previous,
            _thread: PhantomData,
        }
    }

    #[cfg(test)]
    pub(crate) fn scope_blocking<T>(self: &Arc<Self>, action: impl FnOnce() -> T) -> T {
        spike_transport::tasks::WorkerContext::new(Arc::clone(self) as Arc<_>)
            .scope_blocking(action)
    }

    pub(super) fn clear_endpoints(&self) {
        self.interfaces.clear();
        if let Some(capture) = &self.capture {
            capture.clear_endpoints();
        }
    }
}

/// Capture while still in the parent task, before passing the future to spawn.
pub(crate) fn inherit<F: Future>(future: F) -> impl Future<Output = F::Output> {
    let context = ConnectorDnsContext::current();
    async move {
        match context {
            Some(context) => context.scope(future).await,
            None => future.await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_current(expected: &Arc<ConnectorDnsContext>) {
        assert!(Arc::ptr_eq(
            &ConnectorDnsContext::current().unwrap(),
            expected
        ));
    }

    #[tokio::test]
    async fn nested_and_concurrent_scopes_restore_their_parent() {
        let first = ConnectorDnsContext::new(None);
        let second = ConnectorDnsContext::new(None);
        first
            .scope(async {
                assert_current(&first);
                second.scope(async { assert_current(&second) }).await;
                assert_current(&first);
                let run = |context: Arc<ConnectorDnsContext>| async move {
                    context
                        .scope(async {
                            tokio::task::yield_now().await;
                            assert_current(&context);
                        })
                        .await;
                };
                tokio::join!(run(Arc::clone(&first)), run(Arc::clone(&second)));
                assert_current(&first);
            })
            .await;
        assert!(ConnectorDnsContext::current().is_none());
    }

    #[tokio::test]
    async fn inherited_worker_keeps_context_after_parent_exits() {
        let context = ConnectorDnsContext::new(None);
        let expected = Arc::clone(&context);
        let (release, wait) = tokio::sync::oneshot::channel();
        let mut worker = None;
        context
            .scope(async {
                worker = Some(tokio::spawn(inherit(async move {
                    wait.await.unwrap();
                    assert_current(&expected);
                })));
            })
            .await;
        assert!(ConnectorDnsContext::current().is_none());
        release.send(()).unwrap();
        worker.unwrap().await.unwrap();
    }

    #[test]
    fn blocking_scope_restores_on_panic() {
        let outer = ConnectorDnsContext::new(None);
        let inner = ConnectorDnsContext::new(None);
        outer.scope_blocking(|| {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                inner.scope_blocking(|| {
                    assert_current(&inner);
                    panic!("mock worker failure");
                });
            }));
            assert!(result.is_err());
            assert_current(&outer);
        });
        assert!(ConnectorDnsContext::current().is_none());
    }
}
