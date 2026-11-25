//! Ordered WebSocket handshake headers, without runtime template expansion.

pub fn parse_websocket_headers(raw: &str) -> Result<Vec<[String; 2]>, String> {
    if raw.contains(['\r', '\n', '\0']) {
        return Err("Invalid WebSocket header value".into());
    }
    raw.split('|')
        .filter(|row| !row.trim().is_empty())
        .map(|row| {
            let (name, value) = row
                .split_once(':')
                .ok_or("WebSocket header must use `Name: value` syntax")?;
            let name = name.trim_matches([' ', '\t']);
            let value = value.trim_matches([' ', '\t']);
            validate_header(name, value)?;
            Ok([name.to_owned(), value.to_owned()])
        })
        .collect()
}

pub fn serialize_websocket_headers(headers: &[[String; 2]]) -> Result<String, String> {
    headers
        .iter()
        .map(|[name, value]| {
            let name = name.trim_matches([' ', '\t']);
            validate_header(name, value)?;
            if name.contains('|') || value.contains('|') {
                return Err("WebSocket header cannot contain the header separator".into());
            }
            Ok(format!("{name}: {}", value.trim_matches([' ', '\t'])))
        })
        .collect::<Result<Vec<_>, _>>()
        .map(|rows| rows.join("|"))
}

fn validate_header(name: &str, value: &str) -> Result<(), String> {
    http::HeaderName::from_bytes(name.as_bytes()).map_err(|_| "Invalid WebSocket header field")?;
    http::HeaderValue::from_str(value).map_err(|_| "Invalid WebSocket header value")?;
    if [
        "upgrade",
        "connection",
        "sec-websocket-key",
        "sec-websocket-version",
        "sec-websocket-extensions",
        "sec-websocket-protocol",
    ]
    .iter()
    .any(|field| name.eq_ignore_ascii_case(field))
    {
        return Err("WebSocket handshake control headers cannot be overridden".into());
    }
    if name.eq_ignore_ascii_case("host") && value.trim().is_empty() {
        return Err("WebSocket Host header cannot be empty".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordered_headers_preserve_duplicates_colons_semicolons_and_literals() {
        let source = "Host:cover.example.test|X-Test:mock:first|x-test:mock:second|Cookie:a=1;b=2|X-Empty:|X-Literal:<random-string(4-8)>";
        let rows = parse_websocket_headers(source).unwrap();
        assert_eq!(rows.len(), 6);
        assert_eq!(rows[3], ["Cookie", "a=1;b=2"]);
        assert_eq!(rows[4], ["X-Empty", ""]);
        assert_eq!(rows[5][1], "<random-string(4-8)>");
        assert_eq!(
            parse_websocket_headers(&serialize_websocket_headers(&rows).unwrap()).unwrap(),
            rows
        );
        assert_eq!(
            parse_websocket_headers("Cookie:a=1;Label: two").unwrap(),
            [["Cookie", "a=1;Label: two"]]
        );
        assert!(parse_websocket_headers("").unwrap().is_empty());
    }

    #[test]
    fn malformed_fields_and_injection_fail_without_echoing_values() {
        for raw in [
            "malformed",
            ": value",
            "Bad Field: mock-secret",
            "X-Test:mock-secret\r\nInjected: bad",
            "X-Test:mock-secret\0",
            "Connection: close",
            "Sec-WebSocket-Key:mock-secret",
            "Host:",
        ] {
            let error = parse_websocket_headers(raw).unwrap_err();
            assert!(!error.contains("mock-secret"));
        }
        assert!(serialize_websocket_headers(&[["X-Test".into(), "a|b".into()]]).is_err());
        assert!(serialize_websocket_headers(&[["X|Test".into(), "value".into()]]).is_err());
    }
}
