//! Exact first-chunk signatures for display-only application labels.
//!
//! Each check needs a fixed marker that unrelated traffic does not start with,
//! so an unrecognized flow stays unlabeled instead of guessed.

/// What the client's first chunk reveals.
pub(crate) fn client_application(chunk: &[u8]) -> Option<&'static str> {
    if chunk.starts_with(b"SSH-") {
        return Some("SSH");
    }
    if chunk.starts_with(b"PRI * HTTP/2.0\r\n") {
        return Some("HTTP/2");
    }
    if chunk.starts_with(b"\x13BitTorrent protocol") {
        return Some("BitTorrent");
    }
    if chunk.starts_with(b"<stream:stream")
        || chunk.starts_with(b"<?xml") && contains(chunk, b"<stream:stream")
    {
        return Some("XMPP");
    }
    if is_postgres(chunk) {
        return Some("PostgreSQL");
    }
    if is_rdp(chunk) {
        return Some("RDP");
    }
    if is_mqtt(chunk) {
        return Some("MQTT");
    }
    if is_resp_command(chunk) {
        return Some("Redis");
    }
    None
}

/// What the server's first chunk reveals, for protocols where it speaks first.
pub(crate) fn server_application(chunk: &[u8]) -> Option<&'static str> {
    if chunk.starts_with(b"SSH-") {
        return Some("SSH");
    }
    if chunk.starts_with(b"RFB ") {
        return Some("VNC");
    }
    if chunk.starts_with(b"* OK") {
        return Some("IMAP");
    }
    if chunk.starts_with(b"+OK") {
        return Some("POP3");
    }
    if chunk.starts_with(b"220 ") || chunk.starts_with(b"220-") {
        // Both greet with 220; only the banner text tells them apart.
        let line = &chunk[..chunk
            .iter()
            .position(|byte| *byte == b'\n')
            .unwrap_or(chunk.len())];
        if contains_ignore_case(line, b"SMTP") {
            return Some("SMTP");
        }
        if contains_ignore_case(line, b"FTP") {
            return Some("FTP");
        }
        return None;
    }
    if is_mysql_greeting(chunk) {
        return Some("MySQL");
    }
    None
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

fn contains_ignore_case(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle))
}

fn be32(chunk: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(chunk.get(at..at + 4)?.try_into().ok()?))
}

/// Startup message (protocol 3.0) or an SSL/GSS encryption request.
fn is_postgres(chunk: &[u8]) -> bool {
    let (Some(length), Some(code)) = (be32(chunk, 0), be32(chunk, 4)) else {
        return false;
    };
    match code {
        80_877_103 | 80_877_104 => length == 8,
        196_608 => (9..=10_000).contains(&length),
        _ => false,
    }
}

/// TPKT header followed by an X.224 connection request.
fn is_rdp(chunk: &[u8]) -> bool {
    let [3, 0, high, low, indicator, code, ..] = *chunk else {
        return false;
    };
    let length = usize::from(u16::from_be_bytes([high, low]));
    length >= 11 && usize::from(indicator) + 5 == length && code & 0xF0 == 0xE0
}

/// CONNECT packet carrying the `MQTT` (3.1.1, 5) or `MQIsdp` (3.1) name.
fn is_mqtt(chunk: &[u8]) -> bool {
    if chunk.first() != Some(&0x10) {
        return false;
    }
    // Remaining length is a 1-4 byte varint.
    let Some(end) = chunk
        .iter()
        .skip(1)
        .take(4)
        .position(|byte| byte & 0x80 == 0)
    else {
        return false;
    };
    let Some(name) = chunk.get(end + 2..) else {
        return false;
    };
    name.starts_with(b"\x00\x04MQTT") || name.starts_with(b"\x00\x06MQIsdp")
}

/// A RESP array of bulk strings, e.g. `*1\r\n$4\r\nPING\r\n`.
fn is_resp_command(chunk: &[u8]) -> bool {
    let Some(rest) = chunk.strip_prefix(b"*") else {
        return false;
    };
    let digits = rest.iter().take_while(|byte| byte.is_ascii_digit()).count();
    (1..=4).contains(&digits) && rest[digits..].starts_with(b"\r\n$")
}

/// Handshake v10: 3-byte length, sequence 0, protocol 10, version digits.
fn is_mysql_greeting(chunk: &[u8]) -> bool {
    let [low, mid, high, 0, 10, version, ..] = *chunk else {
        return false;
    };
    let length = u32::from_le_bytes([low, mid, high, 0]);
    (32..=1024).contains(&length) && version.is_ascii_digit()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_signatures_name_their_application() {
        let mut postgres = 40_u32.to_be_bytes().to_vec();
        postgres.extend(196_608_u32.to_be_bytes());
        postgres.extend(b"user\0mock-user\0");
        let mut ssl_request = 8_u32.to_be_bytes().to_vec();
        ssl_request.extend(80_877_103_u32.to_be_bytes());
        let cases: [(&[u8], &str); 11] = [
            (b"SSH-2.0-mock\r\n", "SSH"),
            (b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", "HTTP/2"),
            (b"\x13BitTorrent protocol\0\0\0\0", "BitTorrent"),
            (
                b"<?xml version='1.0'?><stream:stream to='example.test'>",
                "XMPP",
            ),
            (b"<stream:stream to='example.test'>", "XMPP"),
            (&postgres, "PostgreSQL"),
            (&ssl_request, "PostgreSQL"),
            (
                b"\x03\x00\x00\x13\x0e\xe0\x00\x00\x00\x00\x00\x01\x00\x08\x00\x03\x00\x00\x00",
                "RDP",
            ),
            (b"\x10\x16\x00\x04MQTT\x04\x02\x00\x3c", "MQTT"),
            (b"\x10\x18\x00\x06MQIsdp\x03\x02\x00\x3c", "MQTT"),
            (b"*1\r\n$4\r\nPING\r\n", "Redis"),
        ];
        for (chunk, expected) in cases {
            assert_eq!(client_application(chunk), Some(expected), "{chunk:?}");
        }
    }

    #[test]
    fn server_signatures_name_their_application() {
        let mut mysql = vec![74, 0, 0, 0, 10];
        mysql.extend(b"8.0.36\0");
        let cases: [(&[u8], &str); 8] = [
            (b"SSH-2.0-mock\r\n", "SSH"),
            (b"RFB 003.008\n", "VNC"),
            (b"* OK [CAPABILITY IMAP4rev1] ready\r\n", "IMAP"),
            (b"+OK POP3 ready\r\n", "POP3"),
            (b"220 mail.example.test ESMTP ready\r\n", "SMTP"),
            (b"220-mail.example.test Mock SMTP\r\n220 ready\r\n", "SMTP"),
            (b"220 (mock FTP server)\r\n", "FTP"),
            (&mysql, "MySQL"),
        ];
        for (chunk, expected) in cases {
            assert_eq!(server_application(chunk), Some(expected), "{chunk:?}");
        }
    }

    #[test]
    fn ordinary_and_ambiguous_traffic_stays_unlabeled() {
        for chunk in [
            &b""[..],
            b"\x16\x03\x01\x02\x00\x01",
            b"GET / HTTP/1.1\r\n",
            b"\x03\x00",
            b"*",
            b"*12345\r\n$",
            b"\x10\x80",
            b"\x00\x00\x00\x08\x00\x00\x00\x00",
        ] {
            assert_eq!(client_application(chunk), None, "{chunk:?}");
        }
        for chunk in [
            &b""[..],
            b"HTTP/1.1 200 OK\r\n",
            b"220 ready\r\n",
            b"\x16\x03\x03\x00\x7a\x02",
            b"\x05\x00\x00\x00\x0a8",
        ] {
            assert_eq!(server_application(chunk), None, "{chunk:?}");
        }
    }
}
