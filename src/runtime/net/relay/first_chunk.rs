//! Passive look at the first bytes each side sends through an established relay.

use crate::runtime::http_inspect::{client_application, prefix_protocol, server_application};
use crate::runtime::stats::ConnectionLog;
use std::sync::Arc;

/// Called once with the first non-empty chunk in one direction. It runs on the
/// relay task, so it must not block; the chunk is forwarded unchanged.
pub(crate) type FirstChunk = Box<dyn FnOnce(&[u8]) + Send>;

/// Observers for the first chunk in each direction of a relay.
#[derive(Default)]
pub(crate) struct RelayObservers {
    pub(crate) upload: Option<FirstChunk>,
    pub(crate) download: Option<FirstChunk>,
}

impl RelayObservers {
    /// Records the application either side reveals and, for proxy tunnels whose
    /// protocol is still unknown, the `HTTPS`, `HTTP` or `TCP` client protocol.
    pub(crate) fn record(conn_log: &Arc<ConnectionLog>, id: u64, protocol: bool) -> Self {
        let upload_log = Arc::clone(conn_log);
        let download_log = Arc::clone(conn_log);
        Self {
            upload: Some(Box::new(move |chunk| {
                let protocol = protocol.then(|| prefix_protocol(chunk));
                let application = client_application(chunk);
                if protocol.is_some() || application.is_some() {
                    tokio::spawn(async move {
                        upload_log
                            .record_first_bytes(id, protocol, application)
                            .await;
                    });
                }
            })),
            download: Some(Box::new(move |chunk| {
                if let Some(application) = server_application(chunk) {
                    tokio::spawn(async move {
                        download_log
                            .record_first_bytes(id, None, Some(application))
                            .await;
                    });
                }
            })),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_bytes_classify_like_the_transparent_sniff() {
        assert_eq!(prefix_protocol(b"\x16\x03\x01\x02\x00\x01"), "HTTPS");
        assert_eq!(prefix_protocol(b"GET / HTTP/1.1\r\n"), "HTTP");
        assert_eq!(prefix_protocol(b"SSH-2.0-mock\r\n"), "TCP");
    }

    #[test]
    fn upload_observer_skips_spawn_when_neither_protocol_nor_application_matches() {
        // Running synchronously outside any Tokio runtime guarantees this test
        // would panic if `tokio::spawn` were called for an unclassified chunk.
        let conn_log = ConnectionLog::new(4);
        let observers = RelayObservers::record(&conn_log, 1, false);
        let upload = observers.upload.expect("upload observer present");
        upload(b"\x01\x02\x03\x04plain-unclassified");
    }
}
