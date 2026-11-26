//! DNS state carried by an editor operation and its transport workers.

pub(crate) mod child_lifecycle;

use super::AddressAnswer;
use super::answer::{query_udp_on_interface, race_first_nonempty, system_dns_servers};
use super::capture::{CaptureDnsContext, registered_capture_dns};
use super::endpoint_cache::EndpointCache;
use anyhow::{Context, Result};
use std::cell::RefCell;
use std::future::Future;
use std::marker::PhantomData;
use std::net::IpAddr;
use std::pin::Pin;
use std::rc::Rc;
#[cfg(not(test))]
use std::sync::LazyLock;
use std::sync::{Arc, Weak};
use std::time::Duration;

pub trait DeferredHostResolver: Send + Sync {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
    ) -> Pin<Box<dyn Future<Output = Vec<IpAddr>> + Send + 'a>>;
    fn resolve_system_bound<'a>(
        &'a self,
        host: &'a str,
        ipv6: bool,
        binding: spike_transport::InterfaceBinding,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>>> + Send + 'a>>;
    fn resolve_proxy_endpoint<'a>(
        &'a self,
        host: &'a str,
        ipv6: bool,
        binding: Option<spike_transport::InterfaceBinding>,
        tfo_override: Option<bool>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>>> + Send + 'a>>;
}

#[derive(Clone)]
pub(crate) struct ConnectorDnsContext {
    pub(super) capture: Option<Arc<CaptureDnsContext>>,
    pub(super) interfaces: Arc<EndpointCache>,
    pub(crate) proxy_resolver: Option<Weak<dyn DeferredHostResolver>>,
    pub(crate) children: Arc<child_lifecycle::ChildExitTracker>,
    pub(super) tasks: Arc<super::editor_tasks::EditorTasks>,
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
    #[cfg(test)]
    pub(crate) fn new(capture: Option<Arc<CaptureDnsContext>>) -> Arc<Self> {
        Self::new_with_storage(capture, None)
    }

    pub(crate) fn new_with_storage(
        capture: Option<Arc<CaptureDnsContext>>,
        storage: Option<crate::runtime::ProxyEditorStorageLease>,
    ) -> Arc<Self> {
        Arc::new(Self {
            capture,
            interfaces: Arc::default(),
            proxy_resolver: None,
            children: Arc::new(child_lifecycle::ChildExitTracker::with_storage(
                storage.clone(),
            )),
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

    pub(super) async fn scope_proxy_resolver<F: Future>(
        resolver: Option<Weak<dyn DeferredHostResolver>>,
        future: F,
    ) -> F::Output {
        let current = Self::current();
        if current.is_none() && resolver.is_none() {
            return future.await;
        }
        let base =
            current.unwrap_or_else(|| Self::new_with_storage(registered_capture_dns(), None));
        let mut context = (*base).clone();
        context.proxy_resolver = resolver;
        Arc::new(context).scope(future).await
    }

    pub(crate) async fn retire_tasks(&self, timeout: Duration) -> anyhow::Result<()> {
        self.tasks.close_and_wait(timeout).await
    }

    pub(crate) fn close_admission(&self) {
        self.children.close();
        self.tasks.close();
    }

    pub(crate) async fn retire_children(&self, timeout: Duration) -> anyhow::Result<()> {
        self.children.close_and_wait(timeout).await
    }

    pub(crate) fn ensure_tasks_open(&self) -> anyhow::Result<()> {
        self.tasks.ensure_open()
    }

    fn register_child(&self) -> anyhow::Result<child_lifecycle::ChildLease> {
        self.children.register()
    }

    fn mark_child_cleanup_failed(&self) {
        self.children.mark_failed();
    }

    fn verify_child_storage(&self) -> std::io::Result<()> {
        self.children.verify_storage()
    }

    pub(super) fn proxy_resolver(&self) -> Option<Result<Arc<dyn DeferredHostResolver>>> {
        let weak = self.proxy_resolver.as_ref()?;
        Some(
            weak.upgrade()
                .context("proxy DNS snapshot is no longer available"),
        )
    }

    pub(super) async fn resolve_interface_endpoint<F>(
        &self,
        binding: spike_transport::InterfaceBinding,
        name: &str,
        want_v6: bool,
        query: F,
    ) -> Result<Vec<IpAddr>>
    where
        F: Future<Output = Result<AddressAnswer>>,
    {
        self.interfaces
            .resolve(Some(binding), name, want_v6, query)
            .await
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

pub(crate) fn active_capture_dns() -> Option<Arc<CaptureDnsContext>> {
    if let Some(context) = ConnectorDnsContext::current() {
        return context.capture.clone();
    }
    registered_capture_dns()
}

/// Resolve one policy endpoint using the configured system DNS servers while
/// binding every query socket to the policy's selected interface.
///
/// This intentionally bypasses the shared resolver cache: answers obtained on
/// one interface must not be reused by a policy bound to another interface.
pub(crate) async fn resolve_system_on_interface(
    name: &str,
    want_v6: bool,
    binding: spike_transport::InterfaceBinding,
    tfo_override: Option<bool>,
) -> Result<Vec<IpAddr>> {
    if let Some(context) = active_capture_dns() {
        return context
            .with_tfo_override(tfo_override)
            .system_addresses_on_interface(name, want_v6, binding)
            .await;
    }
    query_system_servers_on_interface(name, want_v6, binding, tfo_override)
        .await
        .map(|answer| answer.ips)
}

/// Interface-bound proxy endpoint answers, keyed by the interface.
#[cfg(not(test))]
static INTERFACE_ENDPOINTS: LazyLock<EndpointCache> = LazyLock::new(EndpointCache::default);

#[cfg(not(test))]
fn interface_endpoints() -> &'static EndpointCache {
    &INTERFACE_ENDPOINTS
}

// Unit tests run on separate threads and several of them flush resolvers,
// which clears this cache; a per-thread instance keeps tests from clearing
// or observing each other's answers.
#[cfg(test)]
fn interface_endpoints() -> &'static EndpointCache {
    thread_local! {
        static CACHE: &'static EndpointCache = Box::leak(Box::default());
    }
    CACHE.with(|cache| *cache)
}

/// Like [`resolve_system_on_interface`] for a connector dial: an answer is
/// reused by later dials on the same interface until its TTL expires.
pub(crate) async fn endpoint_addresses_on_interface(
    name: &str,
    want_v6: bool,
    binding: spike_transport::InterfaceBinding,
    tfo_override: Option<bool>,
) -> Result<Vec<IpAddr>> {
    if let Some(context) = active_capture_dns() {
        return context
            .with_tfo_override(tfo_override)
            .endpoint_addresses(name, want_v6, Some(binding))
            .await;
    }
    let query = query_system_servers_on_interface(name, want_v6, binding, tfo_override);
    if let Some(context) = ConnectorDnsContext::current() {
        return context
            .resolve_interface_endpoint(binding, name, want_v6, query)
            .await;
    }
    interface_endpoints()
        .resolve(Some(binding), name, want_v6, query)
        .await
}

pub(super) fn clear_interface_endpoints() {
    interface_endpoints().clear();
}

async fn query_system_servers_on_interface(
    name: &str,
    want_v6: bool,
    binding: spike_transport::InterfaceBinding,
    tfo_override: Option<bool>,
) -> Result<AddressAnswer> {
    let servers = system_dns_servers()?;
    let outcome = race_first_nonempty(
        servers
            .into_iter()
            .map(|server| query_udp_on_interface(server, name, want_v6, binding, tfo_override)),
    )
    .await;
    outcome.answer.with_context(|| {
        format!(
            "DNS lookup for {name} on interface `{}` failed",
            binding.name()
        )
    })
}

/// Capture while still in the parent task, before passing the future to spawn.
pub(crate) fn inherit<F: Future>(future: F) -> impl Future<Output = F::Output> {
    let context = ConnectorDnsContext::current().map(|dns| {
        let worker = spike_transport::tasks::WorkerContext::new(Arc::clone(&dns) as Arc<_>)
            .with_tcp_traffic(spike_transport::TcpTrafficContext::capture())
            .with_udp_traffic(spike_transport::UdpTrafficContext::capture());
        (dns, worker)
    });
    async move {
        match context {
            Some((dns, worker)) => ACTIVE.scope(dns, worker.scope(future)).await,
            None => future.await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::dns::spawn_connector_task;
    use spike_transport::{
        PhysicalTrafficCounters, PhysicalTrafficSnapshot, StreamTrafficObserver, TcpTrafficContext,
        UdpTrafficContext, UdpTrafficObserver, tasks::WorkerContext,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream, UdpSocket};

    #[derive(Default)]
    struct Traffic {
        tcp: PhysicalTrafficCounters,
        udp: PhysicalTrafficCounters,
    }

    impl StreamTrafficObserver<TcpStream> for Traffic {
        fn received(&self, _: &TcpStream, bytes: usize) {
            self.tcp.received(bytes);
        }

        fn sent(&self, _: &TcpStream, bytes: usize) {
            self.tcp.sent(bytes);
        }
    }

    impl UdpTrafficObserver for Traffic {
        fn received(&self, _: Option<&str>, bytes: usize) {
            self.udp.received(bytes);
        }

        fn sent(&self, _: &UdpSocket, _: Option<std::net::SocketAddr>, bytes: usize) {
            self.udp.sent(bytes);
        }

        fn sent_on(&self, _: Option<&str>, bytes: usize) {
            self.udp.sent(bytes);
        }
    }

    fn with_traffic(traffic: &Arc<Traffic>) -> WorkerContext {
        WorkerContext::capture()
            .with_tcp_traffic(TcpTrafficContext::new(traffic.clone()))
            .with_udp_traffic(UdpTrafficContext::new(traffic.clone()))
    }

    async fn exchange() {
        tokio::time::timeout(Duration::from_secs(3), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let client = TcpStream::connect(listener.local_addr().unwrap());
            let (client, peer) = tokio::join!(client, listener.accept());
            let mut client = TcpTrafficContext::capture().meter(client.unwrap());
            let (mut peer, _) = peer.unwrap();
            client.write_all(b"tx").await.unwrap();
            let mut request = [0; 2];
            peer.read_exact(&mut request).await.unwrap();
            assert_eq!(&request, b"tx");
            peer.write_all(b"tcp").await.unwrap();
            let mut response = [0; 3];
            client.read_exact(&mut response).await.unwrap();
            assert_eq!(&response, b"tcp");

            let local = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let traffic = UdpTrafficContext::capture();
            let socket = traffic.meter(&local);
            socket
                .send_to(b"send", &peer.local_addr().unwrap())
                .await
                .unwrap();
            let mut buffer = [0; 8];
            let (count, source) = peer.recv_from(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..count], b"send");
            peer.send_to(b"reply", source).await.unwrap();
            let (count, _) = socket.recv_from(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..count], b"reply");
        })
        .await
        .unwrap();
    }

    fn assert_traffic(traffic: &Traffic, exchanges: u64) {
        assert_eq!(
            traffic.tcp.snapshot(),
            PhysicalTrafficSnapshot {
                received_bytes: 3 * exchanges,
                sent_bytes: 2 * exchanges,
            }
        );
        assert_eq!(
            traffic.udp.snapshot(),
            PhysicalTrafficSnapshot {
                received_bytes: 5 * exchanges,
                sent_bytes: 4 * exchanges,
            }
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn connector_worker_without_dns_context_keeps_its_traffic_owner() {
        assert!(ConnectorDnsContext::current().is_none());
        let first = Arc::new(Traffic::default());
        let second = Arc::new(Traffic::default());
        let (release, wait) = tokio::sync::oneshot::channel();
        let mut worker = None;
        with_traffic(&first)
            .scope(async {
                worker = Some(spawn_connector_task(inherit(async move {
                    wait.await.unwrap();
                    assert!(ConnectorDnsContext::current().is_none());
                    exchange().await;
                })));
            })
            .await;
        assert!(!TcpTrafficContext::capture().is_scoped());
        assert!(!UdpTrafficContext::capture().is_scoped());
        with_traffic(&second)
            .scope(async {
                release.send(()).unwrap();
                worker.unwrap().await.unwrap();
                assert!(ConnectorDnsContext::current().is_none());
                exchange().await;
            })
            .await;
        assert_traffic(&first, 1);
        assert_traffic(&second, 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn inherited_worker_keeps_traffic_after_parent_exits() {
        let context = ConnectorDnsContext::new(None);
        let traffic = Arc::new(Traffic::default());
        let (release, wait) = tokio::sync::oneshot::channel();
        let mut worker = None;
        context
            .scope(async {
                with_traffic(&traffic)
                    .scope(async {
                        let expected = Arc::clone(&context);
                        worker = Some(spawn_connector_task(inherit(async move {
                            wait.await.unwrap();
                            assert_current(&expected);
                            exchange().await;
                        })));
                    })
                    .await;
            })
            .await;
        assert!(ConnectorDnsContext::current().is_none());
        assert!(!TcpTrafficContext::capture().is_scoped());
        assert!(!UdpTrafficContext::capture().is_scoped());
        release.send(()).unwrap();
        worker.unwrap().await.unwrap();
        context.retire_tasks(Duration::from_secs(3)).await.unwrap();
        assert_traffic(&traffic, 1);
    }

    #[tokio::test]
    async fn inherited_traffic_restores_other_owners_and_private_isolation() {
        let first = ConnectorDnsContext::new(None);
        let second = ConnectorDnsContext::new(None);
        let private = ConnectorDnsContext::new(None);
        let first_traffic = Arc::new(Traffic::default());
        let second_traffic = Arc::new(Traffic::default());
        let mut inherited = None;
        first
            .scope(async {
                with_traffic(&first_traffic)
                    .scope(async { inherited = Some(inherit(exchange())) })
                    .await
            })
            .await;
        second
            .scope(async {
                with_traffic(&second_traffic)
                    .scope(async {
                        inherited.take().unwrap().await;
                        assert_current(&second);
                        private
                            .scope(async {
                                assert_current(&private);
                                assert!(!TcpTrafficContext::capture().is_scoped());
                                assert!(!UdpTrafficContext::capture().is_scoped());
                                inherit(exchange()).await;
                            })
                            .await;
                        assert_current(&second);
                        exchange().await;
                    })
                    .await;
            })
            .await;
        assert!(ConnectorDnsContext::current().is_none());
        assert_traffic(&first_traffic, 1);
        assert_traffic(&second_traffic, 1);
    }

    #[tokio::test]
    async fn inherited_blocking_context_keeps_traffic() {
        let context = ConnectorDnsContext::new(None);
        let traffic = Arc::new(Traffic::default());
        let inherited = context
            .scope_blocking(|| with_traffic(&traffic).scope_blocking(|| inherit(exchange())));
        assert!(ConnectorDnsContext::current().is_none());
        tokio::spawn(inherited).await.unwrap();
        assert_traffic(&traffic, 1);
    }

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

#[cfg(test)]
mod editor_endpoint_tests {
    use super::*;
    use crate::runtime::dns::{DnsConfig, DnsResolver};

    #[tokio::test]
    async fn editor_flush_drops_private_interface_answers_without_clearing_live_cache() {
        let answer = || async {
            Ok(AddressAnswer {
                ips: vec![IpAddr::from([192, 0, 2, 10])],
                ttl: Some(Duration::from_secs(300)),
                server: None,
                nxdomain: false,
            })
        };
        let name = "editor-cache.example.test";
        interface_endpoints()
            .resolve(None, name, false, answer())
            .await
            .unwrap();
        let context = ConnectorDnsContext::new(None);
        context
            .interfaces
            .resolve(None, name, false, answer())
            .await
            .unwrap();
        let resolver = DnsResolver::new(DnsConfig::default());
        assert!(
            resolver
                .retire_proxy_editor_tasks(Duration::from_secs(1))
                .await
                .is_err()
        );
        assert!(
            resolver
                .retire_proxy_editor_children(Duration::from_secs(1))
                .await
                .is_err()
        );
        assert!(
            resolver
                .scope_proxy_editor_connectors(async {})
                .await
                .is_err()
        );
        assert!(
            resolver
                .editor_connector_dns
                .set(Arc::clone(&context))
                .is_ok()
        );
        resolver.clear_endpoint_answers();
        let missing = || async { Err(anyhow::anyhow!("mock cache miss")) };
        assert!(
            context
                .interfaces
                .resolve(None, name, false, missing())
                .await
                .is_err()
        );
        assert!(
            interface_endpoints()
                .resolve(None, name, false, missing())
                .await
                .is_ok()
        );
        resolver
            .retire_proxy_editor_tasks(Duration::from_secs(1))
            .await
            .unwrap();
        resolver
            .retire_proxy_editor_children(Duration::from_secs(1))
            .await
            .unwrap();
        interface_endpoints().clear();
    }
}
