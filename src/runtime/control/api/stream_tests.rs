use super::*;

struct TestServer(tokio::task::JoinHandle<()>);

impl Drop for TestServer {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn read_through(response: &mut reqwest::Response, last: u64) -> Vec<String> {
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut pending = String::new();
        let mut frames = Vec::new();
        loop {
            let chunk = response.chunk().await.unwrap().expect("SSE closed early");
            pending.push_str(std::str::from_utf8(&chunk).unwrap());
            while let Some(end) = pending.find("\n\n") {
                let frame = pending[..end].to_owned();
                pending.drain(..end + 2);
                let done = frame.lines().any(|line| line == format!("id: {last}"));
                frames.push(frame);
                if done {
                    return frames;
                }
            }
        }
    })
    .await
    .expect("SSE omitted retained or live events")
}

async fn replay_case(count: u64, capacity: usize, filter: Option<&str>, logs: bool) {
    crate::runtime::ensure_rustls_provider();
    let journal = RuntimeEventLog::new(capacity);
    let publish = move |journal: &RuntimeEventLog, index: u64| {
        journal.publish(
            if logs { "log" } else if index.is_multiple_of(2) { "selected" } else { "other" },
            serde_json::json!({ "index": index, "level": "info", "target": "fixture", "message": "event", "fields": {} }),
        )
    };
    for index in 1..=count {
        publish(&journal, index);
    }
    let source = Arc::clone(&journal);
    let kind = filter.map(str::to_owned);
    let mode = if logs {
        ControlStreamMode::Logs
    } else {
        ControlStreamMode::Events
    };
    // Race publication with subscribe/snapshot to exercise either side of the
    // high-water boundary without requiring a particular scheduler interleaving.
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let handler_barrier = Arc::clone(&barrier);
    let app = AxumRouter::new().route(
        "/stream",
        get(move || {
            let source = Arc::clone(&source);
            let kind = kind.clone();
            let barrier = Arc::clone(&handler_barrier);
            async move {
                barrier.wait();
                control_stream(source, 1, None, kind, mode)
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let _server = TestServer(tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap()
    }));
    let writer_journal = Arc::clone(&journal);
    let writer = std::thread::spawn(move || {
        barrier.wait();
        for index in count + 1..=count + 20 {
            publish(&writer_journal, index);
        }
    });
    let mut response = reqwest::Client::builder()
        .no_proxy()
        .build()
        .unwrap()
        .get(format!("http://{address}/stream"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    writer.join().unwrap();
    // Final marker is published after HTTP headers guarantee stream creation.
    let marker = journal.publish(if logs { "log" } else { "selected" },
        serde_json::json!({ "level": "info", "target": "fixture", "message": "marker", "fields": {} }));
    let frames = read_through(&mut response, marker.sequence()).await;
    let ids: Vec<u64> = frames
        .iter()
        .flat_map(|frame| frame.lines())
        .filter_map(|line| line.strip_prefix("id: ").map(|id| id.parse().unwrap()))
        .collect();
    assert!(
        ids.windows(2).all(|pair| pair[0] < pair[1]),
        "duplicate or out-of-order events"
    );
    if capacity >= count as usize + 20 {
        let expected: Vec<_> = (2..=marker.sequence())
            .filter(|id| {
                filter.is_none_or(|kind| kind == "log" || id.is_multiple_of(2))
                    || *id == marker.sequence()
            })
            .collect();
        assert_eq!(ids, expected, "retained backlog must be complete");
        assert!(!frames.iter().any(|frame| frame.contains("event: gap")));
    } else {
        assert!(frames[1].contains("event: gap"));
        assert!(frames[1].contains("history_evicted"));
        assert_eq!(*ids.last().unwrap(), marker.sequence());
        assert!(ids.windows(2).all(|pair| pair[0] + 1 == pair[1]));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_sse_drains_multi_page_backlog_and_hands_off_without_gaps() {
    for count in [1002, 2001] {
        replay_case(count, 4096, None, false).await;
    }
    replay_case(3001, 4096, Some("selected"), false).await;
    replay_case(2001, 4096, Some("log"), true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_sse_reports_eviction_before_retained_backlog() {
    replay_case(200, 64, None, false).await;
}
