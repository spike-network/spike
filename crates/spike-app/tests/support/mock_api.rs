#![allow(dead_code)]

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::sync::mpsc::{self, Receiver};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub type DynamicResponse = Box<dyn Fn(&str) -> String + Send>;
pub type DynamicHttpResponse = Box<dyn Fn(&str) -> MockResponse + Send>;

pub struct MockResponse {
    pub status: String,
    pub body: String,
    pub delay: Duration,
}

impl MockResponse {
    pub fn ok(body: impl Into<String>) -> Self {
        Self::status("200 OK", body)
    }

    pub fn status(status: impl Into<String>, body: impl Into<String>) -> Self {
        Self {
            status: status.into(),
            body: body.into(),
            delay: Duration::ZERO,
        }
    }

    pub fn delayed(status: impl Into<String>, body: impl Into<String>, delay: Duration) -> Self {
        Self {
            status: status.into(),
            body: body.into(),
            delay,
        }
    }
}

pub struct MockApi {
    pub url: String,
    requests: Receiver<String>,
    worker: Option<JoinHandle<()>>,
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
        Self::start_single_delayed(status, body, Duration::ZERO)
    }

    pub fn start_single_delayed(status: &str, body: &str, delay: Duration) -> Self {
        let status = status.to_string();
        let body = body.to_string();
        Self::start_http(vec![Box::new(move |_: &str| {
            MockResponse::delayed(status.clone(), body.clone(), delay)
        })])
    }

    pub fn start_http(responses: Vec<DynamicHttpResponse>) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let count = responses.len();
        let (sender, requests) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            for response_for_request in responses {
                let deadline = Instant::now() + Duration::from_secs(15);
                let mut stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            assert!(Instant::now() < deadline, "CLI did not make a request");
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(error) => panic!("accept failed: {error}"),
                    }
                };
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(15)))
                    .unwrap();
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
                            break;
                        }
                    }
                }
                let request = String::from_utf8(bytes).unwrap();
                let reply = response_for_request(&request);
                sender.send(request).unwrap();
                if !reply.delay.is_zero() {
                    std::thread::sleep(reply.delay);
                }
                let response = format!(
                    "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    reply.status,
                    reply.body.len(),
                    reply.body
                );
                let _ = stream.write_all(response.as_bytes());
            }
        });
        Self {
            url,
            requests,
            worker: Some(worker),
            count,
        }
    }

    pub fn finish(mut self) -> Vec<String> {
        let requests = (0..self.count)
            .map(|_| self.requests.recv_timeout(Duration::from_secs(15)).unwrap())
            .collect();
        if let Some(worker) = self.worker.take() {
            worker.join().unwrap();
        }
        requests
    }

    pub fn finish_one(self) -> String {
        self.finish().remove(0)
    }
}

impl Drop for MockApi {
    fn drop(&mut self) {
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}
