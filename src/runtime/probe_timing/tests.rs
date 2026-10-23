use super::*;
use crate::runtime::control::events::{RuntimeEventLayer, RuntimeEventLog};
use std::sync::Arc;
use tracing::instrument::WithSubscriber;
use tracing_subscriber::prelude::*;

#[tokio::test]
async fn cancelled_probe_records_completion_without_inheriting_private_span_fields() {
    let events = RuntimeEventLog::new(32);
    let subscriber =
        tracing_subscriber::registry().with(RuntimeEventLayer::new(Arc::clone(&events)));
    async {
        let outer = tracing::info_span!(
            "private_connection",
            host = "private.example.test",
            password = "mock-secret-password"
        );
        async {
            assert!(
                tokio::time::timeout(
                    Duration::from_millis(10),
                    run("mock-secret-policy", false, std::future::pending())
                )
                .await
                .is_err()
            );
        }
        .instrument(outer)
        .await;
    }
    .with_subscriber(subscriber)
    .await;
    let logs = events.logs(0, 32);
    assert_eq!(logs.entries.len(), 2);
    assert_eq!(logs.entries[1].message, "probe interrupted or timed out");
    for entry in &logs.entries {
        assert_eq!(entry.target, TARGET);
        assert_eq!(entry.fields["probe_id"], logs.entries[0].fields["probe_id"]);
        assert_eq!(entry.fields["policy_tag"].as_str().unwrap().len(), 16);
    }
    let json = serde_json::to_string(&logs).unwrap();
    for private in ["private.example.test", "mock-secret", "password"] {
        assert!(!json.contains(private));
    }
}

#[tokio::test]
async fn failures_are_logged_without_their_raw_error_or_policy_name() {
    let events = RuntimeEventLog::new(32);
    let subscriber =
        tracing_subscriber::registry().with(RuntimeEventLayer::new(Arc::clone(&events)));
    async {
        assert!(
            run("mock-secret-policy", true, async {
                Err(anyhow::anyhow!(
                    "https://mock-user:mock-secret@example.test/private"
                ))
            })
            .await
            .is_err()
        );
    }
    .with_subscriber(subscriber)
    .await;
    let logs = events.logs(0, 32);
    assert_eq!(logs.entries[1].message, "probe completed");
    assert_eq!(logs.entries[1].fields["ok"], false);
    assert!(
        !serde_json::to_string(&logs)
            .unwrap()
            .contains("mock-secret")
    );
}
