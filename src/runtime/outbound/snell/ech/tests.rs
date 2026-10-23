use super::*;
use crate::runtime::control::events::{RuntimeEventLayer, RuntimeEventLog};
use tracing_subscriber::prelude::*;

#[tokio::test]
async fn probe_diagnostics_report_missing_write_shutdown_without_private_fields() {
    let events = RuntimeEventLog::new(32);
    let subscriber =
        tracing_subscriber::registry().with(RuntimeEventLayer::new(Arc::clone(&events)));
    async {
        probe_timing::run("mock-secret-policy", false, async {
            let config = config();
            let node = node(options("mock-ech-diagnostics", &config).key(), &config)?;
            drop(stream(idle(1).await, node, true, probe_timing::current()));
            tokio::task::yield_now().await;
            Ok(1)
        })
        .await
        .unwrap();
    }
    .with_subscriber(subscriber)
    .await;
    let entries = events.logs(0, 32).entries;
    let returned = entries
        .iter()
        .find(|entry| entry.message == "ECH probe pool return")
        .unwrap();
    assert_eq!(returned.fields["stored"], false);
    assert_eq!(returned.fields["write_shutdown"], false);
    assert_eq!(returned.fields["reason"], "write_shutdown_missing");
    assert!(returned.fields["probe_id"].is_number());
    let json = serde_json::to_string(&entries).unwrap();
    assert!(!json.contains("mock-secret"));
    assert!(!json.contains("example.test"));
    clear_scope("mock-ech-diagnostics");
}

fn config() -> Config {
    Config {
        encoded: include_str!("../../../../../testdata/mock-snell-ech-config.txt")
            .trim()
            .into(),
        skip_verify: false,
        fingerprint: None,
    }
}
fn options<'a>(scope: &'a str, config: &'a Config) -> Options<'a> {
    Options {
        scope,
        server: "example.test",
        port: 443,
        psk: "mock-secret",
        sni: "front.example.test",
        config,
        reuse: true,
        physical: crate::runtime::outbound::DialOptions::default().physical_identity(),
        timeout: Duration::from_secs(2),
    }
}

struct Memory;
impl AsyncRead for Memory {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}
impl AsyncWrite for Memory {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(bytes.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
async fn idle(uses: usize) -> Idle {
    Idle {
        conn: EchConn::connect(
            AnyStream::new(Memory),
            b"mock-secret",
            &[0; 32],
            "example.test",
            443,
            true,
        )
        .await
        .unwrap(),
        uses,
        since: Instant::now(),
        route: vec![],
    }
}

#[test]
fn pool_identity_covers_transport_verification_and_route_configuration() {
    let config = config();
    let baseline = options("mock-ech-identity", &config);
    for changed in [
        Options {
            scope: "other-scope",
            ..baseline.clone()
        },
        Options {
            sni: "other.example.test",
            ..baseline.clone()
        },
        Options {
            psk: "mock-other-secret",
            ..baseline.clone()
        },
        Options {
            port: 444,
            ..baseline.clone()
        },
        Options {
            reuse: false,
            ..baseline.clone()
        },
    ] {
        assert!(changed.key() != baseline.key());
    }
    let mut verifier = config.clone();
    verifier.skip_verify = true;
    assert!(options("mock-ech-identity", &verifier).key() != baseline.key());
    verifier.skip_verify = false;
    verifier.fingerprint = Some([0; 32]);
    assert!(options("mock-ech-identity", &verifier).key() != baseline.key());
}

#[tokio::test]
async fn idle_capacity_use_limit_and_retirement_are_enforced() {
    let config = config();
    let opts = options("mock-ech-capacity", &config);
    let node = node(opts.key(), &config).unwrap();
    node.store(idle(MAX_USES).await);
    assert!(node.take().is_none());
    for _ in 0..20 {
        node.store(idle(1).await);
    }
    assert_eq!(node.idle.lock().unwrap().len(), MAX_IDLE);
    node.retire();
    assert!(node.take().is_none());
    node.store(idle(1).await);
    assert!(node.take().is_none());
    clear_scope("mock-ech-capacity");
}

#[tokio::test(start_paused = true)]
async fn idle_expiry_and_scope_clear_never_reactivate_old_nodes() {
    let config = config();
    let opts = options("mock-ech-expiry:node", &config);
    let old = node(opts.key(), &config).unwrap();
    old.store(idle(1).await);
    tokio::time::advance(Duration::from_secs(91)).await;
    assert!(old.take().is_none());
    let sibling = node(options("mock-ech-unrelated", &config).key(), &config).unwrap();
    clear_scope("mock-ech-expiry:");
    assert!(old.retired.load(Ordering::Acquire));
    assert!(!sibling.retired.load(Ordering::Acquire));
    let fresh = node(opts.key(), &config).unwrap();
    assert!(!Arc::ptr_eq(&fresh, &old));
    old.store(idle(1).await);
    assert!(old.take().is_none());
    fresh.store(idle(1).await);
    assert!(fresh.take().is_some());
    clear_scope("mock-ech-expiry:");
    clear_scope("mock-ech-unrelated");
}
