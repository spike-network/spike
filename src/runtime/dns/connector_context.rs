//! DNS state carried by an editor operation and its transport workers.

use super::capture::CaptureDnsContext;
use super::endpoint_cache::EndpointCache;
use std::cell::RefCell;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

pub(crate) struct ConnectorDnsContext {
    pub(super) capture: Option<Arc<CaptureDnsContext>>,
    pub(super) interfaces: EndpointCache,
    pub(crate) children: Arc<crate::runtime::outbound::child_lifecycle::ChildExitTracker>,
    pub(super) tasks: Arc<super::editor_tasks::EditorTasks>,
}

tokio::task_local! {
    static ACTIVE: Arc<ConnectorDnsContext>;
}

thread_local! {
    static BLOCKING: RefCell<Option<Arc<ConnectorDnsContext>>> = const { RefCell::new(None) };
}

impl ConnectorDnsContext {
    pub(crate) fn new(capture: Option<Arc<CaptureDnsContext>>) -> Arc<Self> {
        Arc::new(Self {
            capture,
            interfaces: EndpointCache::default(),
            children: Arc::default(),
            tasks: Arc::default(),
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
        ACTIVE.scope(Arc::clone(self), future).await
    }

    #[cfg(any(feature = "scripting", test))]
    pub(crate) fn scope_blocking<T>(self: &Arc<Self>, action: impl FnOnce() -> T) -> T {
        struct Restore(Option<Arc<ConnectorDnsContext>>);
        impl Drop for Restore {
            fn drop(&mut self) {
                BLOCKING.with(|slot| *slot.borrow_mut() = self.0.take());
            }
        }
        let previous = BLOCKING.with(|slot| slot.replace(Some(Arc::clone(self))));
        let _restore = Restore(previous);
        action()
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
