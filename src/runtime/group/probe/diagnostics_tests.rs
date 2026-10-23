use super::*;
use crate::runtime::control::events::{RuntimeEventLayer, RuntimeEventLog};
use tracing::instrument::WithSubscriber;
use tracing_subscriber::prelude::*;

#[tokio::test]
async fn timings_cover_scored_round_and_every_fallback_without_request_or_response_content() {
    const REQUEST: &str =
        "HEAD /private?token=mock-query-secret HTTP/1.1\r\nHost: private.example.test\r\n\r\n";
    for reason in [
        "second_head",
        "no_keep_alive",
        "second_head_error",
        "second_head_timeout",
    ] {
        let events = RuntimeEventLog::new(64);
        let subscriber = tracing_subscriber::registry()
            .with(tracing_subscriber::EnvFilter::new(
                "warn,spike_probe_timing=info",
            ))
            .with(RuntimeEventLayer::new(Arc::clone(&events)));
        let score = async {
            let (client, mut server) = tokio::io::duplex(4096);
            let server = tokio::spawn(async move {
                let mut request = vec![0; REQUEST.len()];
                server.read_exact(&mut request).await.unwrap();
                assert_eq!(request, REQUEST.as_bytes());
                tokio::time::sleep(Duration::from_millis(15)).await;
                server.write_all(if reason == "no_keep_alive" {
                    b"HTTP/1.1 204 No Content\r\nSet-Cookie: mock-cookie-secret\r\nConnection: close\r\n\r\n"
                } else {
                    b"HTTP/1.1 204 No Content\r\nSet-Cookie: mock-cookie-secret\r\n\r\n"
                }).await.unwrap();
                if reason == "no_keep_alive" { return; }
                server.read_exact(&mut request).await.unwrap();
                if reason == "second_head_timeout" {
                    std::future::pending::<()>().await;
                } else if reason == "second_head_error" {
                    server.write_all(b"mock-private-error\r\n\r\n").await.unwrap();
                } else {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    server.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").await.unwrap();
                }
            });
            let result = probe_timing::run("mock-secret-policy", false,
                measure_probe_rounds(std::future::ready(Ok(AnyStream::new(client))), REQUEST, "mock-policy")
            ).await.unwrap();
            server.abort();
            let _ = server.await;
            result
        }.with_subscriber(subscriber).await;
        let entries = events.logs(0, 64).entries;
        let selected = entries
            .iter()
            .find(|entry| entry.message == "probe score selected")
            .unwrap();
        assert_eq!(selected.fields["selection_reason"], reason);
        assert_eq!(
            selected.fields["scored_round"],
            if reason == "second_head" { 2 } else { 1 }
        );
        assert_eq!(selected.fields["score_ms"], score);
        let rounds: Vec<_> = entries
            .iter()
            .filter(|entry| entry.message == "probe HEAD round")
            .collect();
        assert_eq!(rounds[0].fields["status_code"], 204);
        assert_eq!(rounds[0].fields["flush_ok"], true);
        assert_eq!(
            rounds.len(),
            if matches!(reason, "second_head" | "second_head_error") {
                2
            } else {
                1
            }
        );
        assert!(
            entries
                .iter()
                .all(|entry| entry.fields["probe_id"] == selected.fields["probe_id"])
        );
        let json = serde_json::to_string(&entries).unwrap();
        for private in [
            "private.example.test",
            "mock-query-secret",
            "mock-cookie-secret",
            "mock-private-error",
            "mock-secret-policy",
        ] {
            assert!(!json.contains(private), "diagnostic leaked {private}");
        }
    }
}
