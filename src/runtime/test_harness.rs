//! Shared `#[cfg(test)]` snapshot and `InboundCtx` fixture for runtime unit
//! tests.

use crate::runtime::RuntimeDirectories;
use crate::runtime::http_capture::HttpCaptureStore;
use crate::runtime::inbound::{ConnectionActivity, InboundCtx};
use crate::runtime::listen::ListenerSecurityConfig;
use crate::runtime::snapshot::{
    RuntimeSnapshot, RuntimeStores, StartupSnapshotOptions, load_snapshot,
};
use crate::runtime::stats::RuntimeMetrics;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// Size of the future a call returns, without making the call.
pub(crate) fn future_size<F: Future>(_: impl FnOnce() -> F) -> usize {
    size_of::<F>()
}

/// Stands in for an argument of a call that is only measured.
pub(crate) fn unused<T>() -> T {
    unreachable!("measured calls never run")
}

pub(crate) struct TestSnapshotHarness {
    pub(crate) root: PathBuf,
    pub(crate) stores: RuntimeStores,
    pub(crate) snapshot: Arc<RuntimeSnapshot>,
}

impl TestSnapshotHarness {
    /// Creates an isolated temp workspace, writes `profile_text` to
    /// `Profile.conf`, opens `RuntimeStores`, and loads a `RuntimeSnapshot`.
    pub(crate) async fn load(prefix: &str, profile_text: &str) -> Self {
        Self::load_with_setup(prefix, |_| profile_text.to_string()).await
    }

    /// Creates an isolated temp workspace, invokes `setup(root)` so the caller
    /// can stage auxiliary test files (e.g., scripts or map-local payloads) and
    /// return the profile source, then opens `RuntimeStores` and loads a
    /// `RuntimeSnapshot`.
    pub(crate) async fn load_with_setup<F>(prefix: &str, setup: F) -> Self
    where
        F: FnOnce(&Path) -> String,
    {
        let root = std::env::temp_dir().join(format!("{prefix}-{:032x}", rand::random::<u128>()));
        let directories = RuntimeDirectories {
            cache_dir: root.join("cache"),
            state_dir: root.join("state"),
            runtime_dir: root.join("run"),
        };
        directories.prepare().unwrap();
        let profile_text = setup(&root);
        let profile = root.join("Profile.conf");
        std::fs::write(&profile, profile_text).unwrap();
        let stores = RuntimeStores::open(&profile, &directories.state_dir).await;
        let snapshot = load_snapshot(
            &profile,
            Vec::new(),
            &stores,
            &directories,
            StartupSnapshotOptions::new(
                &Default::default(),
                &ListenerSecurityConfig::new(Default::default(), false),
                &RuntimeMetrics::new(),
            ),
        )
        .await
        .unwrap();
        Self {
            root,
            stores,
            snapshot,
        }
    }

    pub(crate) fn inbound_ctx(
        &self,
        http_capture: Arc<HttpCaptureStore>,
        udp_session_idle_timeout: Duration,
    ) -> InboundCtx {
        InboundCtx {
            router: Arc::clone(&self.snapshot.router),
            general: Arc::clone(&self.snapshot.general),
            dns: Arc::clone(&self.snapshot.dns),
            geoip: Arc::clone(&self.snapshot.geoip),
            proxy_auth: None,
            in_port: 0,
            activity: ConnectionActivity::channel().0,
            udp_session_idle_timeout,
            http_inspect: Arc::clone(&self.snapshot.http_inspect),
            http_capture,
            process: Default::default(),
        }
    }

    pub(crate) fn http_inbound_ctx(&self) -> InboundCtx {
        self.inbound_ctx(
            Arc::new(HttpCaptureStore::new(self.root.join("capture"))),
            Duration::from_secs(60),
        )
    }

    pub(crate) async fn http_inbound_ctx_with_capture(
        &self,
        capture_bodies: bool,
    ) -> (InboundCtx, Arc<HttpCaptureStore>) {
        let capture = Arc::new(HttpCaptureStore::new(self.root.join("capture")));
        capture
            .configure(crate::runtime::ControlHttpCaptureSettings {
                enabled: true,
                capture_bodies,
                ..Default::default()
            })
            .await
            .unwrap();
        let ctx = self.inbound_ctx(Arc::clone(&capture), Duration::from_secs(60));
        (ctx, capture)
    }

    pub(crate) async fn finish(self) {
        self.stores.fake_ip.prepare_retirement().await.commit();
    }
}

impl Drop for TestSnapshotHarness {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}
