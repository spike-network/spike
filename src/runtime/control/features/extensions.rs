//! Typed extension slots owned by the control plane.
//!
//! Layers built on top of the control plane keep their long-lived task
//! registries here instead of as fields, and take part in shutdown through
//! [`ControlExtension`].

use anyhow::{Result, ensure};
use std::any::{Any, TypeId};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub type ShutdownFuture<'a> = Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>>;

/// State that must stop accepting work and drain when the plane shuts down.
pub trait ControlExtension: Any + Send + Sync {
    /// Reject new work and cancel running work. Must be idempotent.
    fn close(&self);
    /// Close, then wait for owned workers and release owned storage.
    fn shutdown(&self, timeout: Duration) -> ShutdownFuture<'_>;
    /// Extensions with a lower rank shut down first; equal ranks keep
    /// creation order.
    fn shutdown_rank(&self) -> u8 {
        0
    }
}

struct Entry {
    id: TypeId,
    any: Arc<dyn Any + Send + Sync>,
    extension: Arc<dyn ControlExtension>,
}

#[derive(Default)]
struct State {
    closed: bool,
    entries: Vec<Entry>,
}

#[derive(Default)]
pub struct ControlExtensions {
    state: Mutex<State>,
}

impl ControlExtensions {
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|error| error.into_inner())
    }

    fn insert<T: ControlExtension>(state: &mut State, value: Arc<T>) {
        if state.closed {
            value.close();
        }
        state.entries.push(Entry {
            id: TypeId::of::<T>(),
            any: value.clone(),
            extension: value,
        });
    }

    /// Return the extension of type `T`, creating it on first use. A value
    /// created after `close_all` is closed before it is returned.
    pub fn get_or_init<T: ControlExtension + Default>(&self) -> Arc<T> {
        let mut state = self.lock();
        if let Some(entry) = state
            .entries
            .iter()
            .find(|entry| entry.id == TypeId::of::<T>())
        {
            return Arc::clone(&entry.any)
                .downcast::<T>()
                .expect("extension type matches its id");
        }
        let value = Arc::new(T::default());
        Self::insert(&mut state, Arc::clone(&value));
        value
    }

    /// Install a preconfigured extension. It must run before first use.
    pub fn install<T: ControlExtension>(&self, value: Arc<T>) -> Result<()> {
        let mut state = self.lock();
        ensure!(
            state
                .entries
                .iter()
                .all(|entry| entry.id != TypeId::of::<T>()),
            "Control extension is already present"
        );
        Self::insert(&mut state, value);
        Ok(())
    }

    fn close_state(&self) -> Vec<Arc<dyn ControlExtension>> {
        let mut state = self.lock();
        state.closed = true;
        state
            .entries
            .iter()
            .map(|entry| Arc::clone(&entry.extension))
            .collect()
    }

    pub fn close_all(&self) {
        for extension in self.close_state() {
            extension.close();
        }
    }

    /// Close every extension, then shut each down in shutdown rank (then creation order)
    /// within one shared deadline. The first failure is returned.
    pub async fn shutdown_all(&self, timeout: Duration) -> Result<()> {
        let deadline = tokio::time::Instant::now() + timeout;
        let extensions = self.close_state();
        for extension in &extensions {
            extension.close();
        }
        let mut extensions = extensions;
        extensions.sort_by_key(|extension| extension.shutdown_rank());
        for extension in extensions {
            extension
                .shutdown(deadline.saturating_duration_since(tokio::time::Instant::now()))
                .await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Default)]
    struct Probe {
        closes: AtomicUsize,
        shutdowns: AtomicUsize,
    }

    impl ControlExtension for Probe {
        fn close(&self) {
            self.closes.fetch_add(1, Ordering::SeqCst);
        }

        fn shutdown(&self, _timeout: Duration) -> ShutdownFuture<'_> {
            Box::pin(async move {
                self.shutdowns.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
        }
    }

    #[test]
    fn get_or_init_returns_one_shared_value() {
        let extensions = ControlExtensions::default();
        let first = extensions.get_or_init::<Probe>();
        assert!(Arc::ptr_eq(&first, &extensions.get_or_init::<Probe>()));
        assert_eq!(first.closes.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn extension_created_after_close_is_closed_before_it_is_returned() {
        let extensions = ControlExtensions::default();
        extensions.close_all();
        let late = extensions.get_or_init::<Probe>();
        assert_eq!(late.closes.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn install_rejects_a_second_value_and_late_installs_are_closed() {
        let extensions = ControlExtensions::default();
        extensions.install(Arc::new(Probe::default())).unwrap();
        assert!(extensions.install(Arc::new(Probe::default())).is_err());
        let closed = ControlExtensions::default();
        closed.close_all();
        let probe = Arc::new(Probe::default());
        closed.install(Arc::clone(&probe)).unwrap();
        assert_eq!(probe.closes.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn shutdown_all_closes_then_shuts_down_each_extension() {
        let extensions = ControlExtensions::default();
        let probe = extensions.get_or_init::<Probe>();
        extensions
            .shutdown_all(Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(probe.closes.load(Ordering::SeqCst), 1);
        assert_eq!(probe.shutdowns.load(Ordering::SeqCst), 1);
    }

    struct Ranked {
        name: &'static str,
        rank: u8,
        log: Arc<Mutex<Vec<&'static str>>>,
    }

    impl ControlExtension for Ranked {
        fn close(&self) {}

        fn shutdown(&self, _timeout: Duration) -> ShutdownFuture<'_> {
            Box::pin(async move {
                self.log.lock().unwrap().push(self.name);
                Ok(())
            })
        }

        fn shutdown_rank(&self) -> u8 {
            self.rank
        }
    }

    struct Late(Ranked);
    struct Early(Ranked);

    macro_rules! delegate {
        ($t:ty) => {
            impl ControlExtension for $t {
                fn close(&self) {
                    self.0.close()
                }

                fn shutdown(&self, timeout: Duration) -> ShutdownFuture<'_> {
                    self.0.shutdown(timeout)
                }

                fn shutdown_rank(&self) -> u8 {
                    self.0.shutdown_rank()
                }
            }
        };
    }
    delegate!(Late);
    delegate!(Early);

    #[tokio::test]
    async fn shutdown_order_follows_rank_not_creation_order() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let extensions = ControlExtensions::default();
        extensions
            .install(Arc::new(Late(Ranked {
                name: "late",
                rank: 1,
                log: Arc::clone(&log),
            })))
            .unwrap();
        extensions
            .install(Arc::new(Early(Ranked {
                name: "early",
                rank: 0,
                log: Arc::clone(&log),
            })))
            .unwrap();
        extensions
            .shutdown_all(Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(*log.lock().unwrap(), ["early", "late"]);
    }
}
