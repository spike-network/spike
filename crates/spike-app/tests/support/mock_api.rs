#![allow(dead_code)]

// Every test crate that includes this module also includes the runtime
// support module, which owns the loopback fixtures.
use super::runtime::loopback::LoopbackServer;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;

pub type DynamicResponse = Box<dyn Fn(&str) -> String + Send>;
pub type DynamicHttpResponse = Box<dyn Fn(&str) -> MockResponse + Send>;

pub struct MockResponse {
    pub status: String,
    pub body: String,
    /// Withholds the reply until the client hangs up, so the client's own
    /// timeout decides when the exchange ends.
    pub withheld: bool,
}

impl MockResponse {
    pub fn ok(body: impl Into<String>) -> Self {
        Self::status("200 OK", body)
    }

    pub fn status(status: impl Into<String>, body: impl Into<String>) -> Self {
        Self {
            status: status.into(),
            body: body.into(),
            withheld: false,
        }
    }

    pub fn withheld() -> Self {
        Self {
            withheld: true,
            ..Self::status("", "")
        }
    }
}

pub struct MockApi {
    pub url: String,
    requests: Receiver<String>,
    server: Option<LoopbackServer>,
    count: usize,
}

impl MockApi {
    pub fn start(responses: Vec<String>) -> Self {
        Self::start_dynamic(
            responses
                .into_iter()
                .map(|response| Box::new(move |_: &str| response.clone()) as DynamicResponse)
                .collect(),
        )
    }

    pub fn start_dynamic(responses: Vec<DynamicResponse>) -> Self {
        Self::start_http(
            responses
                .into_iter()
                .map(|handler| {
                    Box::new(move |request: &str| MockResponse::ok(handler(request)))
                        as DynamicHttpResponse
                })
                .collect(),
        )
    }

    pub fn start_single(status: &str, body: &str) -> Self {
        let status = status.to_string();
        let body = body.to_string();
        Self::start_http(vec![Box::new(move |_: &str| {
            MockResponse::status(status.clone(), body.clone())
        })])
    }

    /// Accepts one request and never answers it.
    pub fn start_unanswered() -> Self {
        Self::start_http(vec![Box::new(|_: &str| MockResponse::withheld())])
    }

    pub fn start_http(responses: Vec<DynamicHttpResponse>) -> Self {
        let count = responses.len();
        let (sender, requests) = mpsc::channel();
        let mut responses = responses.into_iter();
        let server = LoopbackServer::serve(move |mut stream| {
            // Connections beyond the scripted replies are closed unanswered.
            let Some(response_for_request) = responses.next() else {
                return;
            };
            stream
                .set_read_timeout(Some(Duration::from_secs(15)))
                .unwrap();
            let request = read_request(&mut stream);
            let reply = response_for_request(&request);
            let _ = sender.send(request);
            if reply.withheld {
                wait_for_hangup(&mut stream);
                return;
            }
            let response = format!(
                "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                reply.status,
                reply.body.len(),
                reply.body
            );
            let _ = stream.write_all(response.as_bytes());
        });
        Self {
            url: format!("http://{}", server.address()),
            requests,
            server: Some(server),
            count,
        }
    }

    pub fn finish(mut self) -> Vec<String> {
        let requests = (0..self.count)
            .map(|_| self.requests.recv_timeout(Duration::from_secs(15)))
            .collect::<Result<Vec<_>, _>>();
        // Stopping first re-raises a handler panic, which explains a missing
        // request better than the timeout does.
        if let Some(server) = self.server.take() {
            server.stop();
        }
        requests.expect("CLI did not make every expected request")
    }

    pub fn finish_one(self) -> String {
        self.finish().remove(0)
    }
}

fn read_request(stream: &mut TcpStream) -> String {
    let mut bytes = Vec::new();
    let mut header_end = None;
    loop {
        let mut chunk = [0u8; 2048];
        let size = stream.read(&mut chunk).unwrap();
        assert!(size > 0, "client closed before sending the request");
        bytes.extend_from_slice(&chunk[..size]);
        if header_end.is_none() {
            header_end = bytes
                .windows(4)
                .position(|part| part == b"\r\n\r\n")
                .map(|index| index + 4);
        }
        if let Some(end) = header_end {
            let headers = String::from_utf8_lossy(&bytes[..end]);
            let length = headers
                .lines()
                .find_map(|line| {
                    line.to_ascii_lowercase()
                        .strip_prefix("content-length:")
                        .and_then(|value| value.trim().parse::<usize>().ok())
                })
                .unwrap_or(0);
            if bytes.len() >= end + length {
                return String::from_utf8(bytes).unwrap();
            }
        }
    }
}

/// Returns once the client closes its end or the read timeout expires.
fn wait_for_hangup(stream: &mut TcpStream) {
    let mut chunk = [0u8; 256];
    while matches!(stream.read(&mut chunk), Ok(read) if read > 0) {}
}
