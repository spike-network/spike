//! Runtime control events read from `/spike/events/stream`, so tests wait on
//! what the runtime announces instead of polling its state on a timer.

#![allow(dead_code)]

use serde_json::Value;
use std::io::{BufRead, BufReader};
use std::time::Duration;

/// One server-sent event frame.
pub struct SseFrame {
    pub kind: String,
    pub id: Option<u64>,
    pub data: String,
}

/// Folds server-sent event lines into frames.
#[derive(Default)]
struct FrameDecoder {
    kind: String,
    id: Option<u64>,
    data: String,
}

impl FrameDecoder {
    /// Takes one line without its terminator and returns the frame it ends.
    fn line(&mut self, line: &str) -> Option<SseFrame> {
        if line.is_empty() {
            if self.kind.is_empty() && self.data.is_empty() {
                // A keep-alive comment, or a stray separator.
                self.id = None;
                return None;
            }
            return Some(SseFrame {
                kind: std::mem::take(&mut self.kind),
                id: self.id.take(),
                data: std::mem::take(&mut self.data),
            });
        }
        if let Some(kind) = line.strip_prefix("event:") {
            self.kind = kind.trim_start().to_owned();
        } else if let Some(id) = line.strip_prefix("id:") {
            self.id = id.trim().parse().ok();
        } else if let Some(data) = line.strip_prefix("data:") {
            self.data.push_str(data.strip_prefix(' ').unwrap_or(data));
        }
        None
    }
}

/// The journal sequence a subscription starts after, from its greeting.
fn greeting_sequence(greeting: Option<SseFrame>) -> u64 {
    let greeting = greeting.expect("event stream closed before its greeting");
    assert_eq!(greeting.kind, "stream", "{}", greeting.data);
    let greeting: Value = serde_json::from_str(&greeting.data).unwrap();
    greeting["sequence"].as_u64().unwrap()
}

/// The event a frame carries, unless the subscription has already seen it.
fn journal_event(frame: SseFrame, after: &mut u64) -> Option<Value> {
    let id = frame.id.filter(|id| *id > *after)?;
    *after = id;
    Some(serde_json::from_str(&frame.data).unwrap())
}

fn matching_data(event: &Value, kind: &str, matches: &mut impl FnMut(&Value) -> bool) -> bool {
    event["kind"] == kind && matches(&event["data"])
}

/// A live subscription to the runtime's control event journal.
///
/// `open` returns once the runtime has registered the subscription and sent
/// its greeting, so no event caused by a later action can be missed. Retained
/// history from before the subscription is skipped.
pub struct EventStream {
    reader: BufReader<reqwest::blocking::Response>,
    decoder: FrameDecoder,
    after: u64,
    limit: Duration,
}

impl EventStream {
    /// Subscribes to every event kind. Reads fail after `limit`, counted from
    /// the subscription, so the stream doubles as the test's watchdog.
    pub fn open(base_url: &str, bearer: Option<&str>, limit: Duration) -> Self {
        spike_core::runtime::ensure_rustls_provider();
        let client = reqwest::blocking::Client::builder()
            .no_proxy()
            .timeout(limit)
            .build()
            .unwrap();
        let mut request = client.get(format!("{base_url}/spike/events/stream"));
        if let Some(token) = bearer {
            request = request.bearer_auth(token);
        }
        let response = request.send().unwrap().error_for_status().unwrap();
        let mut stream = Self {
            reader: BufReader::new(response),
            decoder: FrameDecoder::default(),
            after: 0,
            limit,
        };
        stream.after = greeting_sequence(stream.read_frame());
        stream
    }

    /// Returns the next event published after the subscription.
    pub fn next_event(&mut self) -> Value {
        loop {
            let frame = self
                .read_frame()
                .unwrap_or_else(|| panic!("event stream closed while waiting for an event"));
            if let Some(event) = journal_event(frame, &mut self.after) {
                return event;
            }
        }
    }

    /// Returns the `data` of the next `kind` event that satisfies `matches`.
    pub fn next_of(&mut self, kind: &str, mut matches: impl FnMut(&Value) -> bool) -> Value {
        loop {
            let event = self.next_event();
            if matching_data(&event, kind, &mut matches) {
                return event["data"].clone();
            }
        }
    }

    /// Re-evaluates `probe` after every event until it yields a value.
    ///
    /// The first evaluation happens before any event, which covers a state
    /// reached between the subscription and the call.
    pub fn until<T>(&mut self, what: &str, probe: impl FnMut() -> Option<T>) -> T {
        self.try_until(probe)
            .unwrap_or_else(|reason| panic!("{reason} while waiting for {what}"))
    }

    /// Like [`Self::until`], but hands a closed or silent stream back to the
    /// caller so it can attach its own diagnostics.
    pub fn try_until<T>(&mut self, mut probe: impl FnMut() -> Option<T>) -> Result<T, String> {
        loop {
            if let Some(value) = probe() {
                return Ok(value);
            }
            let frame = self
                .try_read_frame()?
                .ok_or_else(|| "the event stream closed".to_owned())?;
            journal_event(frame, &mut self.after);
        }
    }

    fn read_frame(&mut self) -> Option<SseFrame> {
        self.try_read_frame()
            .unwrap_or_else(|reason| panic!("{reason}"))
    }

    fn try_read_frame(&mut self) -> Result<Option<SseFrame>, String> {
        let mut line = String::new();
        loop {
            line.clear();
            match self.reader.read_line(&mut line) {
                Ok(0) => return Ok(None),
                Ok(_) => {}
                Err(error) => {
                    return Err(format!(
                        "no runtime event arrived within {:?}: {error}",
                        self.limit
                    ));
                }
            }
            if let Some(frame) = self.decoder.line(line.trim_end_matches(['\r', '\n'])) {
                return Ok(Some(frame));
            }
        }
    }
}

/// A server-sent event stream read from an async test.
pub struct AsyncSse {
    response: reqwest::Response,
    buffer: Vec<u8>,
    decoder: FrameDecoder,
    limit: Duration,
}

impl AsyncSse {
    /// Opens `url`. Reads fail after `limit`, counted from the request, so the
    /// stream doubles as the test's watchdog.
    pub async fn open(url: &str, bearer: Option<&str>, limit: Duration) -> Self {
        spike_core::runtime::ensure_rustls_provider();
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(limit)
            .build()
            .unwrap();
        let mut request = client.get(url);
        if let Some(token) = bearer {
            request = request.bearer_auth(token);
        }
        let response = request.send().await.unwrap().error_for_status().unwrap();
        Self {
            response,
            buffer: Vec::new(),
            decoder: FrameDecoder::default(),
            limit,
        }
    }

    /// The next frame, or `None` once the server closes the stream.
    pub async fn next_frame(&mut self) -> Option<SseFrame> {
        loop {
            while let Some(end) = self.buffer.iter().position(|byte| *byte == b'\n') {
                let line: Vec<u8> = self.buffer.drain(..=end).collect();
                let line = String::from_utf8(line).unwrap();
                if let Some(frame) = self.decoder.line(line.trim_end_matches(['\r', '\n'])) {
                    return Some(frame);
                }
            }
            match self.response.chunk().await {
                Ok(Some(chunk)) => self.buffer.extend_from_slice(&chunk),
                Ok(None) => return None,
                Err(error) => panic!("no server event arrived within {:?}: {error}", self.limit),
            }
        }
    }

    /// The data of the next `kind` frame.
    pub async fn next_data(&mut self, kind: &str) -> Value {
        loop {
            let frame = self
                .next_frame()
                .await
                .unwrap_or_else(|| panic!("stream closed while waiting for {kind}"));
            if frame.kind == kind {
                return serde_json::from_str(&frame.data).unwrap();
            }
        }
    }
}

/// [`EventStream`] for async tests.
pub struct AsyncEventStream {
    sse: AsyncSse,
    after: u64,
}

impl AsyncEventStream {
    /// See [`EventStream::open`].
    pub async fn open(base_url: &str, bearer: Option<&str>, limit: Duration) -> Self {
        let url = format!("{base_url}/spike/events/stream");
        let mut sse = AsyncSse::open(&url, bearer, limit).await;
        let after = greeting_sequence(sse.next_frame().await);
        Self { sse, after }
    }

    /// See [`EventStream::next_event`].
    pub async fn next_event(&mut self) -> Value {
        loop {
            let frame = self
                .sse
                .next_frame()
                .await
                .unwrap_or_else(|| panic!("event stream closed while waiting for an event"));
            if let Some(event) = journal_event(frame, &mut self.after) {
                return event;
            }
        }
    }

    /// See [`EventStream::next_of`].
    pub async fn next_of(&mut self, kind: &str, mut matches: impl FnMut(&Value) -> bool) -> Value {
        loop {
            let event = self.next_event().await;
            if matching_data(&event, kind, &mut matches) {
                return event["data"].clone();
            }
        }
    }
}
