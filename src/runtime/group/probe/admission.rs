use std::cell::RefCell;
use std::future::Future;
use std::sync::{Arc, Mutex};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};

tokio::task_local! {
    static ACTIVE: Context;
}

struct Context {
    admission: Arc<Admission>,
    activity: RefCell<Option<Activity>>,
}

#[derive(Default)]
struct State {
    active: usize,
    permit: Option<OwnedSemaphorePermit>,
}

/// TCP and UDP of one target share a slot. The slot is released only when
/// neither branch is doing work, including while both await nested evaluation.
pub(in crate::runtime::group) struct Admission {
    pool: Arc<Semaphore>,
    state: Mutex<State>,
    changed: Notify,
}

struct Activity(Arc<Admission>);

impl Drop for Activity {
    fn drop(&mut self) {
        let mut state = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
        state.active -= 1;
        if state.active == 0 {
            state.permit.take();
        }
        drop(state);
        self.0.changed.notify_waiters();
    }
}

impl Admission {
    pub(in crate::runtime::group) fn new(pool: &Arc<Semaphore>) -> Arc<Self> {
        Arc::new(Self {
            pool: Arc::clone(pool),
            state: Mutex::new(State::default()),
            changed: Notify::new(),
        })
    }

    async fn enter(self: &Arc<Self>) -> Activity {
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            {
                let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
                if state.active != 0 {
                    state.active += 1;
                    return Activity(Arc::clone(self));
                }
            }
            tokio::select! {
                permit = Arc::clone(&self.pool).acquire_owned() => {
                    let permit = permit.expect("group probe semaphore closed");
                    let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    if state.active == 0 {
                        state.permit = Some(permit);
                    }
                    state.active += 1;
                    drop(state);
                    self.changed.notify_waiters();
                    return Activity(Arc::clone(self));
                }
                _ = changed => {}
            }
        }
    }

    pub(in crate::runtime::group) async fn run<F: Future>(
        self: &Arc<Self>,
        future: F,
    ) -> F::Output {
        ACTIVE
            .scope(
                Context {
                    admission: Arc::clone(self),
                    activity: RefCell::new(Some(self.enter().await)),
                },
                future,
            )
            .await
    }

    /// Capture before spawning; Tokio task locals are not inherited by tasks.
    pub(in crate::runtime::group) fn inherit<F: Future>(
        future: F,
    ) -> impl Future<Output = F::Output> {
        let admission = ACTIVE
            .try_with(|context| Arc::clone(&context.admission))
            .ok();
        crate::runtime::dns::inherit_connector_dns(async move {
            match admission {
                Some(admission) => admission.run(future).await,
                None => future.await,
            }
        })
    }
}

/// A caught cancellation can drop waiting() before it reacquires its activity.
/// Every new probe transport must pass this checkpoint before doing I/O.
pub(in crate::runtime::group) async fn resume() {
    let admission = ACTIVE
        .try_with(|context| {
            context
                .activity
                .borrow()
                .is_none()
                .then(|| Arc::clone(&context.admission))
        })
        .ok()
        .flatten();
    if let Some(admission) = admission {
        let activity = admission.enter().await;
        ACTIVE.with(|context| *context.activity.borrow_mut() = Some(activity));
    }
}

pub(in crate::runtime::group) async fn waiting<F: Future>(future: F) -> F::Output {
    let _ = ACTIVE.try_with(|context| context.activity.borrow_mut().take());
    let result = future.await;
    resume().await;
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn nested_wait_releases_and_restores_one_shared_slot() {
        let pool = Arc::new(Semaphore::new(1));
        let outer = Admission::new(&pool);
        let inner = Admission::new(&pool);
        let rendezvous = tokio::sync::Barrier::new(2);
        tokio::time::timeout(Duration::from_secs(1), async {
            tokio::join!(
                outer.run(async {
                    rendezvous.wait().await;
                    waiting(inner.run(async {
                        assert_eq!(pool.available_permits(), 0);
                    }))
                    .await;
                    assert_eq!(pool.available_permits(), 0);
                }),
                outer.run(async {
                    rendezvous.wait().await;
                    assert_eq!(pool.available_permits(), 0);
                }),
            );
        })
        .await
        .unwrap();
        assert_eq!(pool.available_permits(), 1);
    }

    #[tokio::test]
    async fn waiting_after_caught_cancellation_restores_the_existing_context() {
        let pool = Arc::new(Semaphore::new(1));
        let admission = Admission::new(&pool);
        admission
            .run(async {
                {
                    let mut wait = Box::pin(waiting(std::future::pending::<()>()));
                    assert!(futures_util::poll!(wait.as_mut()).is_pending());
                }
                assert_eq!(pool.available_permits(), 1);
                waiting(async {}).await;
                assert_eq!(pool.available_permits(), 0);
            })
            .await;
        assert_eq!(pool.available_permits(), 1);
    }

    #[tokio::test]
    async fn cancellation_returns_active_and_suspended_slots() {
        let pool = Arc::new(Semaphore::new(1));
        for suspended in [false, true] {
            let admission = Admission::new(&pool);
            let task = tokio::spawn(async move {
                admission
                    .run(async {
                        if suspended {
                            waiting(std::future::pending::<()>()).await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    })
                    .await;
            });
            tokio::task::yield_now().await;
            assert_eq!(pool.available_permits(), usize::from(suspended));
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
            assert_eq!(pool.available_permits(), 1);
        }
    }
}
