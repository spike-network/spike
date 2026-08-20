use spike_core::runtime::{ControlApiClient, ControlClientError};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::Duration;

#[test]
fn requested_active_retest_requires_server_confirmation() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = Vec::new();
        let mut buffer = [0_u8; 4096];
        loop {
            let read = stream.read(&mut buffer).unwrap();
            assert_ne!(read, 0, "client closed before sending a complete request");
            request.extend_from_slice(&buffer[..read]);
            let Some(header_end) = request.windows(4).position(|part| part == b"\r\n\r\n") else {
                continue;
            };
            let header_end = header_end + 4;
            let headers = String::from_utf8_lossy(&request[..header_end]);
            let content_length = headers
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().unwrap())
                })
                .unwrap_or(0);
            if request.len() >= header_end + content_length {
                break;
            }
        }
        let request = String::from_utf8_lossy(&request);
        assert!(request.starts_with("POST /spike/select HTTP/1.1\r\n"));
        assert!(request.contains(r#""retest_active":true"#));

        let body = r#"{"schema_version":1,"ok":true,"revision":1,"group":"G","member":"DIRECT","override_active":false}"#;
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        )
        .unwrap();
    });

    let client =
        ControlApiClient::new(&format!("http://{address}"), None, Duration::from_secs(2)).unwrap();
    let error = client
        .select_group_with_options("G", "DIRECT", true)
        .unwrap_err();
    assert!(matches!(error, ControlClientError::InvalidGroup(_)));
    assert!(
        error
            .to_string()
            .contains("did not confirm the requested active-route retest")
    );
    server.join().unwrap();
}
