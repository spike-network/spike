use super::*;

#[derive(Debug, Clone)]
pub(super) struct HeaderField {
    pub(super) name: String,
    pub(super) value: String,
}

pub(super) fn capture_headers(
    fields: &[HeaderField],
) -> Vec<crate::runtime::ControlHttpCaptureHeader> {
    fields
        .iter()
        .map(|field| crate::runtime::ControlHttpCaptureHeader {
            name: field.name.clone(),
            value: field.value.clone(),
        })
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RequestBodyKind {
    None,
    ContentLength(u64),
    Chunked,
}

impl RequestBodyKind {
    pub(super) fn has_body(self) -> bool {
        !matches!(self, Self::None | Self::ContentLength(0))
    }
}

#[derive(Debug, Clone)]
pub(super) struct ParsedRequestHeaders {
    pub(super) fields: Vec<HeaderField>,
    pub(super) body: RequestBodyKind,
    pub(super) expect_continue: bool,
    pub(super) upgrade_requested: bool,
    pub(super) upgrade_protocols: Vec<String>,
    pub(super) connection_tokens: HashSet<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ResponseBodyKind {
    None,
    ContentLength(u64),
    Chunked,
    UntilEof,
}

#[derive(Debug, Clone)]
pub(super) struct ParsedResponseHead {
    pub(super) status_line: String,
    pub(super) status: u16,
    pub(super) fields: Vec<HeaderField>,
    pub(super) body: ResponseBodyKind,
    pub(super) upgrade_protocols: Vec<String>,
    pub(super) connection_tokens: HashSet<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HttpResponseOutcome {
    Complete {
        downstream_keep_alive: bool,
        origin_keep_alive: bool,
    },
    Upgrade,
}

#[derive(Clone, Default)]
pub(super) struct ForwardResponseOptions<'a> {
    pub(super) request_url: Option<&'a str>,
    pub(super) ctx: Option<&'a InboundCtx>,
    pub(super) preserve_origin: bool,
    pub(super) capture: Option<(Arc<crate::runtime::http_capture::HttpCaptureStore>, u64)>,
}

impl ParsedRequestHeaders {
    pub(super) fn first_value(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|field| field.name.eq_ignore_ascii_case(name))
            .map(|field| field.value.as_str())
    }

    pub(super) fn pairs(&self) -> Vec<(String, String)> {
        self.fields
            .iter()
            .map(|field| (field.name.clone(), field.value.clone()))
            .collect()
    }

    pub(super) fn set_pairs(&mut self, pairs: Vec<(String, String)>) {
        self.fields = pairs
            .into_iter()
            .map(|(name, value)| HeaderField { name, value })
            .collect();
    }

    pub(super) fn set_content_length(&mut self, length: u64) {
        self.body = RequestBodyKind::ContentLength(length);
        self.fields.retain(|field| {
            !field.name.eq_ignore_ascii_case("content-length")
                && !field.name.eq_ignore_ascii_case("transfer-encoding")
        });
        self.fields.push(HeaderField {
            name: "Content-Length".into(),
            value: length.to_string(),
        });
    }

    pub(super) fn set_or_replace_host(&mut self, host: &str, port: u16, implicit_port: u16) {
        let value = if port == implicit_port {
            host.to_string()
        } else if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        if let Some(field) = self
            .fields
            .iter_mut()
            .find(|field| field.name.eq_ignore_ascii_case("host"))
        {
            field.value = value;
        } else {
            self.fields.push(HeaderField {
                name: "Host".into(),
                value,
            });
        }
    }
}

pub(super) fn request_allows_persistence(version: &str, headers: &ParsedRequestHeaders) -> bool {
    if headers.connection_tokens.contains("close") {
        return false;
    }
    version == "HTTP/1.1" || headers.connection_tokens.contains("keep-alive")
}

pub(super) fn response_allows_persistence(response: &ParsedResponseHead) -> bool {
    if response.connection_tokens.contains("close") {
        return false;
    }
    response.status_line.starts_with("HTTP/1.1 ")
        || response.connection_tokens.contains("keep-alive")
}

pub(super) fn parse_response_head(
    bytes: &[u8],
    request_method: &str,
) -> Result<ParsedResponseHead> {
    let text = std::str::from_utf8(bytes).context("HTTP response headers not utf-8")?;
    let mut lines = text.split("\r\n");
    let status_line = lines.next().context("missing HTTP response status line")?;
    let mut status_parts = status_line.splitn(3, ' ');
    let version = status_parts.next().unwrap_or("");
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
        bail!("unsupported HTTP response version `{version}`");
    }
    let status_text = status_parts
        .next()
        .context("missing HTTP response status")?;
    if status_text.len() != 3 || !status_text.bytes().all(|byte| byte.is_ascii_digit()) {
        bail!("invalid HTTP response status");
    }
    let status = status_text
        .parse::<u16>()
        .context("invalid HTTP response status")?;
    if !(100..=999).contains(&status) {
        bail!("invalid HTTP response status");
    }

    let header_lines: Vec<&str> = lines.collect();
    if header_lines.len() > 256 {
        bail!("too many HTTP response headers");
    }
    let fields = parse_header_fields(&header_lines)?;

    let content_lengths: Vec<&str> = fields
        .iter()
        .filter(|field| field.name.eq_ignore_ascii_case("content-length"))
        .map(|field| field.value.as_str())
        .collect();
    if content_lengths.len() > 1 {
        bail!("multiple response Content-Length headers are not accepted");
    }
    let content_length = content_lengths
        .first()
        .map(|raw| {
            if raw.is_empty() || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
                bail!("invalid response Content-Length");
            }
            raw.parse::<u64>()
                .context("response Content-Length out of range")
        })
        .transpose()?;
    let transfer_encodings: Vec<&str> = fields
        .iter()
        .filter(|field| field.name.eq_ignore_ascii_case("transfer-encoding"))
        .map(|field| field.value.as_str())
        .collect();
    if transfer_encodings.len() > 1 {
        bail!("multiple response Transfer-Encoding headers are not accepted");
    }
    let chunked = match transfer_encodings.first() {
        Some(value) if value.eq_ignore_ascii_case("chunked") => true,
        Some(_) => bail!("unsupported response Transfer-Encoding"),
        None => false,
    };
    if content_length.is_some() && chunked {
        bail!("response Content-Length and Transfer-Encoding cannot be combined");
    }

    let mut connection_tokens = HashSet::new();
    for field in fields.iter().filter(|field| {
        field.name.eq_ignore_ascii_case("connection")
            || field.name.eq_ignore_ascii_case("proxy-connection")
    }) {
        for token in field.value.split(',') {
            let token = token.trim();
            if !is_http_token(token) {
                bail!("invalid response Connection header token");
            }
            connection_tokens.insert(token.to_ascii_lowercase());
        }
    }

    let body = if response_has_no_body(request_method, status) {
        ResponseBodyKind::None
    } else if chunked {
        ResponseBodyKind::Chunked
    } else if let Some(length) = content_length {
        ResponseBodyKind::ContentLength(length)
    } else {
        ResponseBodyKind::UntilEof
    };
    let upgrade_protocols = if status == 101 {
        parse_upgrade_protocols(&fields)?
    } else {
        Vec::new()
    };
    Ok(ParsedResponseHead {
        status_line: status_line.to_string(),
        status,
        fields,
        body,
        upgrade_protocols,
        connection_tokens,
    })
}

pub(super) fn parse_upgrade_protocols(fields: &[HeaderField]) -> Result<Vec<String>> {
    let mut protocols = Vec::new();
    for field in fields
        .iter()
        .filter(|field| field.name.eq_ignore_ascii_case("upgrade"))
    {
        for value in field.value.split(',') {
            let value = value.trim();
            let valid = value.split_once('/').map_or_else(
                || is_http_token(value),
                |(name, version)| {
                    is_http_token(name) && is_http_token(version) && !version.contains('/')
                },
            );
            if !valid {
                bail!("invalid Upgrade protocol");
            }
            protocols.push(value.to_string());
        }
    }
    Ok(protocols)
}

pub(super) fn validate_upgrade_response(
    response: &ParsedResponseHead,
    request: &ParsedRequestHeaders,
) -> Result<()> {
    if !request.upgrade_requested {
        bail!("unexpected HTTP 101 response");
    }
    if !response.connection_tokens.contains("upgrade") {
        bail!("HTTP 101 response is missing `Connection: Upgrade`");
    }
    let [selected] = response.upgrade_protocols.as_slice() else {
        bail!("HTTP 101 response must select exactly one Upgrade protocol");
    };
    if !request
        .upgrade_protocols
        .iter()
        .any(|offered| offered.eq_ignore_ascii_case(selected))
    {
        bail!("HTTP 101 response selected an unoffered Upgrade protocol");
    }
    Ok(())
}

pub(super) fn build_downstream_response_head(
    response: &ParsedResponseHead,
    keep_alive: Option<bool>,
) -> String {
    let mut head = format!("{}\r\n", response.status_line);
    for field in &response.fields {
        let name = field.name.to_ascii_lowercase();
        if matches!(
            name.as_str(),
            "connection" | "proxy-connection" | "keep-alive" | "upgrade"
        ) || response.connection_tokens.contains(&name)
        {
            continue;
        }
        head.push_str(&field.name);
        head.push_str(": ");
        head.push_str(&field.value);
        head.push_str("\r\n");
    }
    match keep_alive {
        Some(true) => head.push_str("Connection: keep-alive\r\n"),
        Some(false) => head.push_str("Connection: close\r\n"),
        None => {}
    }
    head.push_str("\r\n");
    head
}

pub(super) fn build_downstream_upgrade_head(response: &ParsedResponseHead) -> String {
    let mut head = format!("{}\r\n", response.status_line);
    for field in &response.fields {
        let name = field.name.to_ascii_lowercase();
        if name == "upgrade" {
            head.push_str(&field.name);
            head.push_str(": ");
            head.push_str(&field.value);
            head.push_str("\r\n");
            continue;
        }
        if matches!(
            name.as_str(),
            "connection"
                | "proxy-connection"
                | "keep-alive"
                | "content-length"
                | "transfer-encoding"
        ) || response.connection_tokens.contains(&name)
        {
            continue;
        }
        head.push_str(&field.name);
        head.push_str(": ");
        head.push_str(&field.value);
        head.push_str("\r\n");
    }
    head.push_str("Connection: Upgrade\r\n\r\n");
    head
}

pub(super) fn response_has_no_body(method: &str, status: u16) -> bool {
    method.eq_ignore_ascii_case("HEAD")
        || (100..200).contains(&status)
        || matches!(status, 204 | 304)
}

/// Whether the HTTP engine can serve a sniffed transparent request: the
/// prefix holds a complete request head that parses and is not a tunnel.
pub(crate) fn accepts_request_head(prefix: &[u8]) -> bool {
    let Some(end) = crate::runtime::http_inspect::peek::find_header_end(prefix) else {
        return false;
    };
    let Ok(head) = std::str::from_utf8(&prefix[..end]) else {
        return false;
    };
    let mut lines = head.split("\r\n");
    parse_request_line(lines.next().unwrap_or("")).is_ok_and(|(method, _, _)| {
        !method.eq_ignore_ascii_case("CONNECT")
            && parse_request_headers(&lines.collect::<Vec<_>>()).is_ok()
    })
}

pub(super) fn parse_request_line(line: &str) -> Result<(String, String, String)> {
    let mut parts = line.split(' ');
    let method = parts
        .next()
        .filter(|part| !part.is_empty())
        .context("missing HTTP method")?;
    let target = parts
        .next()
        .filter(|part| !part.is_empty())
        .context("missing HTTP request target")?;
    let version = parts
        .next()
        .filter(|part| !part.is_empty())
        .context("missing HTTP version")?;
    if parts.next().is_some() {
        bail!("too many fields in HTTP request line");
    }
    if !is_http_token(method) {
        bail!("invalid HTTP method");
    }
    if target.bytes().any(|byte| byte <= b' ' || byte == 0x7f)
        || target.chars().any(char::is_whitespace)
    {
        bail!("invalid HTTP request target");
    }
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
        bail!("unsupported HTTP version `{version}`");
    }
    Ok((method.to_string(), target.to_string(), version.to_string()))
}

pub(super) fn parse_request_headers(lines: &[&str]) -> Result<ParsedRequestHeaders> {
    if lines.len() > 256 {
        bail!("too many HTTP headers");
    }
    let fields = parse_header_fields(lines)?;

    let content_lengths: Vec<&str> = fields
        .iter()
        .filter(|field| field.name.eq_ignore_ascii_case("content-length"))
        .map(|field| field.value.as_str())
        .collect();
    if content_lengths.len() > 1 {
        bail!("multiple Content-Length headers are not accepted");
    }
    let content_length = content_lengths
        .first()
        .map(|raw| {
            if raw.is_empty() || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
                bail!("invalid Content-Length");
            }
            raw.parse::<u64>().context("Content-Length out of range")
        })
        .transpose()?;

    let transfer_encodings: Vec<&str> = fields
        .iter()
        .filter(|field| field.name.eq_ignore_ascii_case("transfer-encoding"))
        .map(|field| field.value.as_str())
        .collect();
    if transfer_encodings.len() > 1 {
        bail!("multiple Transfer-Encoding headers are not accepted");
    }
    let chunked = match transfer_encodings.first() {
        Some(value) if value.eq_ignore_ascii_case("chunked") => true,
        Some(_) => bail!("unsupported Transfer-Encoding"),
        None => false,
    };
    if content_length.is_some() && chunked {
        bail!("Content-Length and Transfer-Encoding cannot be combined");
    }
    let body = if chunked {
        RequestBodyKind::Chunked
    } else if let Some(length) = content_length {
        RequestBodyKind::ContentLength(length)
    } else {
        RequestBodyKind::None
    };

    if body != RequestBodyKind::Chunked
        && fields
            .iter()
            .any(|field| field.name.eq_ignore_ascii_case("trailer"))
    {
        bail!("Trailer requires chunked Transfer-Encoding");
    }

    let mut connection_tokens = HashSet::new();
    for field in fields.iter().filter(|field| {
        field.name.eq_ignore_ascii_case("connection")
            || field.name.eq_ignore_ascii_case("proxy-connection")
    }) {
        for token in field.value.split(',') {
            let token = token.trim();
            if !is_http_token(token) {
                bail!("invalid Connection header token");
            }
            connection_tokens.insert(token.to_ascii_lowercase());
        }
    }

    let expect_values: Vec<&str> = fields
        .iter()
        .filter(|field| field.name.eq_ignore_ascii_case("expect"))
        .map(|field| field.value.as_str())
        .collect();
    if expect_values
        .iter()
        .any(|value| !value.eq_ignore_ascii_case("100-continue"))
    {
        bail!("unsupported Expect header");
    }
    let expect_continue = !expect_values.is_empty();
    let mut upgrade_protocols = parse_upgrade_protocols(&fields)?;
    // Upgrade only applies to the immediate connection, so a request missing
    // either half is an ordinary request; forwarding drops both hop headers.
    let upgrade_requested = connection_tokens.contains("upgrade") && !upgrade_protocols.is_empty();
    if !upgrade_requested {
        upgrade_protocols.clear();
    }

    Ok(ParsedRequestHeaders {
        fields,
        body,
        expect_continue,
        upgrade_requested,
        upgrade_protocols,
        connection_tokens,
    })
}

/// Parses a header block, joining obsolete folded continuation lines onto the
/// previous field with a single space. Heads are always re-serialized from
/// the parsed fields, so the fold never reaches the other side.
pub(super) fn parse_header_fields(lines: &[&str]) -> Result<Vec<HeaderField>> {
    let mut fields: Vec<HeaderField> = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if line.starts_with([' ', '\t']) {
            let field = fields
                .last_mut()
                .context("folded HTTP header continuation without a field")?;
            let continuation = line.trim_matches([' ', '\t']);
            check_header_value(continuation)?;
            if !continuation.is_empty() {
                if !field.value.is_empty() {
                    field.value.push(' ');
                }
                field.value.push_str(continuation);
            }
            continue;
        }
        fields.push(parse_header_field(line)?);
    }
    Ok(fields)
}

pub(super) fn check_header_value(value: &str) -> Result<()> {
    if value
        .bytes()
        .any(|byte| (byte < b' ' && byte != b'\t') || byte == 0x7f)
    {
        bail!("invalid control byte in HTTP header value");
    }
    Ok(())
}

pub(super) fn parse_header_field(line: &str) -> Result<HeaderField> {
    if line.starts_with([' ', '\t']) {
        bail!("obsolete folded HTTP header");
    }
    let (name, raw_value) = line.split_once(':').context("malformed HTTP header")?;
    if !is_http_token(name) {
        bail!("invalid HTTP header name");
    }
    let value = raw_value.trim().to_string();
    check_header_value(&value)?;
    Ok(HeaderField {
        name: name.to_string(),
        value,
    })
}

pub(super) fn is_http_token(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

pub(super) fn build_origin_request_head(
    method: &str,
    path: &str,
    version: &str,
    host: &str,
    port: u16,
    headers: &ParsedRequestHeaders,
    preserve_origin: bool,
) -> String {
    let mut out = format!("{method} {path} {version}\r\n");
    for field in &headers.fields {
        let name = field.name.to_ascii_lowercase();
        if matches!(
            name.as_str(),
            "host"
                | "content-length"
                | "transfer-encoding"
                | "proxy-connection"
                | "proxy-authorization"
                | "connection"
                | "keep-alive"
                | "te"
                | "upgrade"
                | "expect"
        ) || headers.connection_tokens.contains(&name)
        {
            continue;
        }
        out.push_str(&field.name);
        out.push_str(": ");
        out.push_str(&field.value);
        out.push_str("\r\n");
    }
    out.push_str("Host: ");
    out.push_str(&host_header_value(host, port));
    out.push_str("\r\n");
    match headers.body {
        RequestBodyKind::None => {}
        RequestBodyKind::ContentLength(length) => {
            out.push_str(&format!("Content-Length: {length}\r\n"));
        }
        RequestBodyKind::Chunked => out.push_str("Transfer-Encoding: chunked\r\n"),
    }
    if headers.upgrade_requested {
        append_upgrade_request_headers(&mut out, headers);
    } else if preserve_origin {
        if version == "HTTP/1.0" {
            out.push_str("Connection: keep-alive\r\n");
        }
    } else {
        out.push_str("Connection: close\r\n");
    }
    out.push_str("\r\n");
    out
}

pub(super) fn append_upgrade_request_headers(out: &mut String, headers: &ParsedRequestHeaders) {
    for field in headers
        .fields
        .iter()
        .filter(|field| field.name.eq_ignore_ascii_case("upgrade"))
    {
        out.push_str(&field.name);
        out.push_str(": ");
        out.push_str(&field.value);
        out.push_str("\r\n");
    }
    out.push_str("Connection: Upgrade\r\n");
}

pub(super) fn build_proxy_request_head(
    method: &str,
    absolute_target: &str,
    version: &str,
    host: &str,
    port: u16,
    headers: &ParsedRequestHeaders,
    forward: &HttpForwardMetadata,
) -> String {
    let replacements: HashSet<String> = forward
        .headers
        .iter()
        .map(|header| header.name.to_ascii_lowercase())
        .collect();
    let mut out = format!("{method} {absolute_target} {version}\r\n");
    for field in &headers.fields {
        let name = field.name.to_ascii_lowercase();
        if matches!(
            name.as_str(),
            "host"
                | "content-length"
                | "transfer-encoding"
                | "proxy-connection"
                | "proxy-authorization"
                | "connection"
                | "keep-alive"
                | "te"
                | "upgrade"
                | "expect"
        ) || headers.connection_tokens.contains(&name)
            || replacements.contains(&name)
        {
            continue;
        }
        out.push_str(&field.name);
        out.push_str(": ");
        out.push_str(&field.value);
        out.push_str("\r\n");
    }
    if !replacements.contains("host") {
        out.push_str("Host: ");
        out.push_str(&host_header_value(host, port));
        out.push_str("\r\n");
    }
    if !replacements.contains("content-length") && !replacements.contains("transfer-encoding") {
        match headers.body {
            RequestBodyKind::None => {}
            RequestBodyKind::ContentLength(length) => {
                out.push_str(&format!("Content-Length: {length}\r\n"));
            }
            RequestBodyKind::Chunked => out.push_str("Transfer-Encoding: chunked\r\n"),
        }
    }
    if !replacements.contains("proxy-authorization")
        && let (Some(username), Some(password)) =
            (forward.username.as_deref(), forward.password.as_deref())
    {
        let token =
            crate::runtime::outbound::base64_encode_basic(&format!("{username}:{password}"));
        out.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
    }
    for header in &forward.headers {
        if headers.upgrade_requested
            && matches!(
                header.name.to_ascii_lowercase().as_str(),
                "connection" | "proxy-connection" | "keep-alive" | "te" | "upgrade"
            )
        {
            continue;
        }
        out.push_str(&header.name);
        out.push_str(": ");
        out.push_str(&header.value);
        out.push_str("\r\n");
    }
    if headers.upgrade_requested {
        append_upgrade_request_headers(&mut out, headers);
    } else if !replacements.contains("connection") {
        out.push_str("Connection: close\r\n");
    }
    out.push_str("\r\n");
    out
}

pub(super) fn absolute_target_with_host(
    target: &str,
    proxy_target: &crate::runtime::dns::LocalProxyTarget,
) -> Result<String> {
    let mut url = reqwest::Url::parse(target).context("invalid absolute HTTP target")?;
    match proxy_target {
        crate::runtime::dns::LocalProxyTarget::Address(address) => url.set_ip_host(*address),
        crate::runtime::dns::LocalProxyTarget::Hostname(host) => {
            url.set_host(Some(host)).map_err(|_| ())
        }
    }
    .map_err(|_| anyhow::anyhow!("cannot replace absolute HTTP target host"))?;
    Ok(url.to_string())
}

pub(super) fn host_header_value(host: &str, port: u16) -> String {
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    if port == 80 {
        host
    } else {
        format!("{host}:{port}")
    }
}

pub(super) async fn forward_content_length<R, W>(
    client: &mut R,
    remote: &mut W,
    length: u64,
) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let copied = tokio::io::copy(&mut (&mut *client).take(length), remote).await?;
    if copied != length {
        bail!("client closed before Content-Length body completed");
    }
    Ok(())
}

pub(super) async fn forward_content_length_captured<R, W>(
    client: &mut R,
    remote: &mut W,
    length: u64,
    capture: &mut crate::runtime::http_capture::HttpCaptureBodyWriter,
) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut remaining = length;
    let mut buffer = [0_u8; 16 * 1024];
    while remaining > 0 {
        let wanted = usize::try_from(remaining.min(buffer.len() as u64)).unwrap_or(buffer.len());
        let read = client.read(&mut buffer[..wanted]).await?;
        if read == 0 {
            bail!("client closed before Content-Length body completed");
        }
        remote.write_all(&buffer[..read]).await?;
        capture.observe(&buffer[..read]).await;
        remaining = remaining.saturating_sub(read as u64);
    }
    Ok(())
}

pub(super) async fn forward_until_eof_captured<R, W>(
    source: &mut R,
    destination: &mut W,
    capture: &mut crate::runtime::http_capture::HttpCaptureBodyWriter,
) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buffer = [0_u8; 16 * 1024];
    loop {
        let read = source.read(&mut buffer).await?;
        if read == 0 {
            return Ok(());
        }
        destination.write_all(&buffer[..read]).await?;
        capture.observe(&buffer[..read]).await;
    }
}

const CHUNK_HEADER_MAX_LEN: usize = 20;
const CHUNK_READ_CAP: usize = 16 * 1024;
const SMALL_CHUNK_COALESCE_LIMIT: usize = 4 * 1024;
const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// Formats an HTTP/1.1 lowercase hexadecimal chunk-size line (`<hex>\r\n`) into
/// a stack buffer without heap allocation.
pub(super) fn format_chunk_header(len: usize, buf: &mut [u8; CHUNK_HEADER_MAX_LEN]) -> &[u8] {
    format_chunk_header_u64(len as u64, buf)
}

fn format_chunk_header_u64(mut len: u64, buf: &mut [u8; CHUNK_HEADER_MAX_LEN]) -> &[u8] {
    buf[CHUNK_HEADER_MAX_LEN - 2] = b'\r';
    buf[CHUNK_HEADER_MAX_LEN - 1] = b'\n';
    let mut pos = CHUNK_HEADER_MAX_LEN - 2;
    loop {
        pos -= 1;
        buf[pos] = HEX_DIGITS[(len & 0xf) as usize];
        len >>= 4;
        if len == 0 {
            break;
        }
    }
    &buf[pos..CHUNK_HEADER_MAX_LEN]
}

async fn write_all_vectored_slices<W: AsyncWrite + Unpin>(
    writer: &mut W,
    slices: &[&[u8]],
) -> io::Result<()> {
    let (mut slice_idx, mut byte_offset) = (0, 0);
    while slice_idx < slices.len() {
        while slice_idx < slices.len() && byte_offset >= slices[slice_idx].len() {
            slice_idx += 1;
            byte_offset = 0;
        }
        let mut io_slices = [io::IoSlice::new(&[]); 4];
        let mut count = 0;
        for (rel_idx, slice) in slices[slice_idx..].iter().enumerate() {
            let part = if rel_idx == 0 {
                &slice[byte_offset..]
            } else {
                *slice
            };
            if !part.is_empty() {
                io_slices[count] = io::IoSlice::new(part);
                count += 1;
                if count == io_slices.len() {
                    break;
                }
            }
        }
        if count == 0 {
            break;
        }
        let written = match std::future::poll_fn(|cx| {
            std::pin::Pin::new(&mut *writer).poll_write_vectored(cx, &io_slices[..count])
        })
        .await
        {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write whole vectored buffer",
                ));
            }
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        };
        let mut advance = written;
        while advance > 0 && slice_idx < slices.len() {
            let avail = slices[slice_idx].len() - byte_offset;
            if advance < avail {
                byte_offset += advance;
                advance = 0;
            } else {
                advance -= avail;
                slice_idx += 1;
                byte_offset = 0;
            }
        }
    }
    Ok(())
}

async fn write_coalesced_slices<W: AsyncWrite + Unpin>(
    writer: &mut W,
    slices: &[&[u8]],
) -> io::Result<()> {
    let mut non_empty = slices.iter().copied().filter(|s| !s.is_empty());
    match (non_empty.next(), non_empty.next()) {
        (None, _) => return Ok(()),
        (Some(only), None) => return writer.write_all(only).await,
        _ if writer.is_write_vectored() => return write_all_vectored_slices(writer, slices).await,
        _ => {}
    }
    const STACK_CAP: usize = SMALL_CHUNK_COALESCE_LIMIT + CHUNK_HEADER_MAX_LEN + 2;
    let mut buf = [0_u8; STACK_CAP];
    let mut buffered = 0usize;
    for &slice in slices.iter().filter(|s| !s.is_empty()) {
        if slice.len() > STACK_CAP - buffered && buffered > 0 {
            writer.write_all(&buf[..buffered]).await?;
            buffered = 0;
        }
        if slice.len() >= STACK_CAP {
            writer.write_all(slice).await?;
            continue;
        }
        buf[buffered..buffered + slice.len()].copy_from_slice(slice);
        buffered += slice.len();
    }
    if buffered > 0 {
        writer.write_all(&buf[..buffered]).await?;
    }
    Ok(())
}

async fn write_chunk_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
) -> io::Result<()> {
    let mut header_buf = [0_u8; CHUNK_HEADER_MAX_LEN];
    let header = format_chunk_header(payload.len(), &mut header_buf);
    write_coalesced_slices(writer, &[header, payload, b"\r\n"]).await
}

async fn write_framed_segment<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &mut [u8; CHUNK_HEADER_MAX_LEN + CHUNK_READ_CAP + 2],
    payload_len: usize,
    header: Option<&[u8]>,
    include_crlf: bool,
) -> io::Result<()> {
    let payload_end = CHUNK_HEADER_MAX_LEN + payload_len;
    if writer.is_write_vectored() && (header.is_some() || include_crlf) {
        let payload = &frame[CHUNK_HEADER_MAX_LEN..payload_end];
        return match (header, include_crlf) {
            (Some(hdr), true) => write_all_vectored_slices(writer, &[hdr, payload, b"\r\n"]).await,
            (Some(hdr), false) => write_all_vectored_slices(writer, &[hdr, payload]).await,
            (None, true) => write_all_vectored_slices(writer, &[payload, b"\r\n"]).await,
            (None, false) => unreachable!(),
        };
    }
    let start = header.map_or(CHUNK_HEADER_MAX_LEN, |hdr| {
        let start = CHUNK_HEADER_MAX_LEN - hdr.len();
        frame[start..CHUNK_HEADER_MAX_LEN].copy_from_slice(hdr);
        start
    });
    let end = if include_crlf {
        frame[payload_end..payload_end + 2].copy_from_slice(b"\r\n");
        payload_end + 2
    } else {
        payload_end
    };
    writer.write_all(&frame[start..end]).await
}

pub(super) async fn forward_chunked_body<S: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    client: &mut BufferedStream<S>,
    remote: &mut W,
) -> Result<()> {
    forward_chunked_body_captured(client, remote, None)
        .await
        .map(drop)
}

/// Forwards a chunked body and returns the trailer fields that ended it.
pub(super) async fn forward_chunked_body_captured<S: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    client: &mut BufferedStream<S>,
    remote: &mut W,
    capture: Option<&mut crate::runtime::http_capture::HttpCaptureBodyWriter>,
) -> Result<Vec<HeaderField>> {
    let mut frame = [0_u8; CHUNK_HEADER_MAX_LEN + CHUNK_READ_CAP + 2];
    forward_chunked_body_captured_with_frame(client, remote, capture, &mut frame).await
}

async fn forward_chunked_body_captured_with_frame<S: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    client: &mut BufferedStream<S>,
    remote: &mut W,
    mut capture: Option<&mut crate::runtime::http_capture::HttpCaptureBodyWriter>,
    frame: &mut [u8; CHUNK_HEADER_MAX_LEN + CHUNK_READ_CAP + 2],
) -> Result<Vec<HeaderField>> {
    loop {
        let size = read_chunk_size(client).await?;
        if size == 0 {
            return finish_chunked_body_trailers(client, remote).await;
        }
        forward_single_chunk(client, remote, size, capture.as_deref_mut(), frame).await?;
        if !client.has_buffered() {
            remote.flush().await?;
        }
    }
}

async fn finish_chunked_body_trailers<S: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    client: &mut BufferedStream<S>,
    remote: &mut W,
) -> Result<Vec<HeaderField>> {
    let trailers = read_chunk_trailers(client).await?;
    if trailers.is_empty() {
        remote.write_all(b"0\r\n\r\n").await?;
    } else {
        let mut block = String::from("0\r\n");
        append_trailers(&mut block, &trailers);
        remote.write_all(block.as_bytes()).await?;
    }
    remote.flush().await?;
    Ok(trailers)
}

pub(super) const MAX_CHUNK_LINE: usize = 8 * 1024;

pub(super) async fn read_chunk_size<S>(client: &mut BufferedStream<S>) -> Result<u64>
where
    S: AsyncRead + Unpin,
{
    let line = client.read_crlf_line(MAX_CHUNK_LINE).await?;
    let line_text = std::str::from_utf8(&line).context("chunk line is not UTF-8")?;
    let size_text = line_text
        .split_once(';')
        .map_or(line_text, |(size, _)| size);
    let size_text = size_text.trim();
    if size_text.is_empty() || !size_text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("invalid chunk size");
    }
    u64::from_str_radix(size_text, 16).context("chunk size out of range")
}

fn append_trailers(text: &mut String, trailers: &[HeaderField]) {
    for field in trailers {
        text.push_str(&field.name);
        text.push_str(": ");
        text.push_str(&field.value);
        text.push_str("\r\n");
    }
    text.push_str("\r\n");
}

/// The trailer section after the last-chunk line, including the final CRLF.
pub(super) fn serialize_trailers(trailers: &[HeaderField]) -> String {
    let mut text = String::new();
    append_trailers(&mut text, trailers);
    text
}

/// Checks a trailer field from the origin or a script: a valid field that does
/// not carry framing or routing information.
pub(super) fn validated_trailer(name: String, value: String) -> Result<HeaderField> {
    if !is_http_token(&name) {
        bail!("invalid HTTP trailer name");
    }
    if matches!(
        name.to_ascii_lowercase().as_str(),
        "content-length" | "transfer-encoding" | "host" | "connection" | "proxy-connection"
    ) {
        bail!("prohibited chunk trailer `{name}`");
    }
    check_header_value(&value)?;
    Ok(HeaderField { name, value })
}

pub(super) fn field_pairs(fields: &[HeaderField]) -> Vec<(String, String)> {
    fields
        .iter()
        .map(|field| (field.name.clone(), field.value.clone()))
        .collect()
}

/// Reads and validates the trailer fields after the last chunk.
pub(super) async fn read_chunk_trailers<S>(
    client: &mut BufferedStream<S>,
) -> Result<Vec<HeaderField>>
where
    S: AsyncRead + Unpin,
{
    const MAX_TRAILER_BYTES: usize = 64 * 1024;
    const MAX_TRAILER_FIELDS: usize = 256;

    let mut trailers = Vec::new();
    let mut trailer_bytes = 0usize;
    loop {
        let trailer = client.read_crlf_line(MAX_CHUNK_LINE).await?;
        trailer_bytes = trailer_bytes.saturating_add(trailer.len() + 2);
        if trailer_bytes > MAX_TRAILER_BYTES {
            bail!("HTTP chunk trailers too large");
        }
        if trailer.is_empty() {
            return Ok(trailers);
        }
        if trailers.len() >= MAX_TRAILER_FIELDS {
            bail!("too many HTTP chunk trailers");
        }
        let trailer_text = std::str::from_utf8(&trailer).context("chunk trailer is not UTF-8")?;
        let field = parse_header_field(trailer_text)?;
        trailers.push(validated_trailer(field.name, field.value)?);
    }
}

/// Forwards one non-zero chunk (`header + payload + "\r\n"`), consuming its
/// upstream CRLF terminator and emitting chunks up to `CHUNK_READ_CAP` in a
/// single write or vectored-write call.
async fn forward_single_chunk<S: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    client: &mut BufferedStream<S>,
    remote: &mut W,
    size: u64,
    mut capture: Option<&mut crate::runtime::http_capture::HttpCaptureBodyWriter>,
    frame: &mut [u8; CHUNK_HEADER_MAX_LEN + CHUNK_READ_CAP + 2],
) -> Result<()> {
    let mut header_buf = [0_u8; CHUNK_HEADER_MAX_LEN];
    let header = format_chunk_header_u64(size, &mut header_buf);

    if size <= CHUNK_READ_CAP as u64 {
        let chunk_len = size as usize;
        let end = CHUNK_HEADER_MAX_LEN + chunk_len;
        let mut filled = 0;
        while filled < chunk_len {
            let read = client
                .read(&mut frame[CHUNK_HEADER_MAX_LEN + filled..end])
                .await?;
            if read == 0 {
                bail!("client closed before chunk completed");
            }
            filled += read;
        }
        read_chunk_terminator(client).await?;
        write_framed_segment(remote, frame, chunk_len, Some(header), true).await?;
        if let Some(capture) = capture.as_deref_mut() {
            capture.observe(&frame[CHUNK_HEADER_MAX_LEN..end]).await;
        }
        return Ok(());
    }

    let (mut remaining, mut header_sent) = (size, false);
    while remaining > 0 {
        let wanted =
            usize::try_from(remaining.min(CHUNK_READ_CAP as u64)).unwrap_or(CHUNK_READ_CAP);
        let read = client
            .read(&mut frame[CHUNK_HEADER_MAX_LEN..CHUNK_HEADER_MAX_LEN + wanted])
            .await?;
        if read == 0 {
            bail!("client closed before chunk completed");
        }
        remaining = remaining.saturating_sub(read as u64);
        let is_last = remaining == 0;
        if is_last {
            read_chunk_terminator(client).await?;
        }
        write_framed_segment(
            remote,
            frame,
            read,
            (!header_sent).then_some(header),
            is_last,
        )
        .await?;
        header_sent = true;
        if let Some(capture) = capture.as_deref_mut() {
            capture
                .observe(&frame[CHUNK_HEADER_MAX_LEN..CHUNK_HEADER_MAX_LEN + read])
                .await;
        }
    }
    Ok(())
}

pub(super) async fn read_chunk_terminator<S: AsyncRead + Unpin>(
    client: &mut BufferedStream<S>,
) -> Result<()> {
    let mut terminator = [0u8; 2];
    client.read_exact(&mut terminator).await?;
    if terminator != *b"\r\n" {
        bail!("invalid chunk terminator");
    }
    Ok(())
}

pub(super) enum ChunkedBody {
    /// The body and its trailer fields.
    Complete(Vec<u8>, Vec<HeaderField>),
    /// The data read so far, and the size of the next chunk whose data is still unread.
    Overflow { prefix: Vec<u8>, next_chunk: u64 },
}

/// Reads a chunked body and its trailers into memory, unless it exceeds `limit`.
pub(super) async fn read_chunked_body_limited<S: AsyncRead + Unpin>(
    client: &mut BufferedStream<S>,
    limit: usize,
) -> Result<ChunkedBody> {
    let mut body = Vec::new();
    loop {
        let size = read_chunk_size(client).await?;
        if size == 0 {
            let trailers = read_chunk_trailers(client).await?;
            return Ok(ChunkedBody::Complete(body, trailers));
        }
        if (body.len() as u64).saturating_add(size) > limit as u64 {
            return Ok(ChunkedBody::Overflow {
                prefix: body,
                next_chunk: size,
            });
        }
        let start = body.len();
        body.resize(start + size as usize, 0);
        client.read_exact(&mut body[start..]).await?;
        read_chunk_terminator(client).await?;
    }
}

/// Forwards a chunked body whose first `prefix` bytes were already buffered.
pub(super) async fn resume_chunked_body_captured<S: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    client: &mut BufferedStream<S>,
    remote: &mut W,
    prefix: &[u8],
    next_chunk: u64,
    mut capture: Option<&mut crate::runtime::http_capture::HttpCaptureBodyWriter>,
) -> Result<Vec<HeaderField>> {
    if !prefix.is_empty() {
        write_chunk_frame(remote, prefix).await?;
        if let Some(capture) = capture.as_deref_mut() {
            capture.observe(prefix).await;
        }
    }
    if next_chunk == 0 {
        return finish_chunked_body_trailers(client, remote).await;
    }
    let mut frame = [0_u8; CHUNK_HEADER_MAX_LEN + CHUNK_READ_CAP + 2];
    forward_single_chunk(
        client,
        remote,
        next_chunk,
        capture.as_deref_mut(),
        &mut frame,
    )
    .await?;
    if !client.has_buffered() {
        remote.flush().await?;
    }
    forward_chunked_body_captured_with_frame(client, remote, capture, &mut frame).await
}

pub(super) async fn write_empty_response<S>(client: &mut S, status: u16, reason: &str) -> Result<()>
where
    S: AsyncWrite + Unpin,
{
    let response =
        format!("HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    client.write_all(response.as_bytes()).await?;
    client.flush().await?;
    Ok(())
}

pub(super) async fn finish_connect_reject<S>(
    client: &mut S,
    ctx: &InboundCtx,
    host: &str,
    policy: RejectPolicy,
) where
    S: AsyncWrite + Unpin,
{
    match ctx.general.reject_tracker.decide(policy, host) {
        RejectDecision::Drop => crate::runtime::reject::hold_drop().await,
        RejectDecision::Respond(_) => {
            // REJECT-TINYGIF applies only to ordinary HTTP traffic. A CONNECT
            // tunnel is rejected at the HTTP proxy protocol layer.
            if client
                .write_all(
                    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await
                .is_ok()
            {
                let _ = client.flush().await;
            }
        }
    }
}

pub(super) async fn finish_http_reject<S>(
    client: &mut S,
    ctx: &InboundCtx,
    host: &str,
    policy_name: &str,
    policy: RejectPolicy,
) -> Result<Option<GeneratedHttpResponse>>
where
    S: AsyncWrite + Unpin,
{
    match ctx.general.reject_tracker.decide(policy, host) {
        RejectDecision::Drop => {
            crate::runtime::reject::hold_drop().await;
            Ok(None)
        }
        RejectDecision::Respond(RejectPolicy::TinyGif | RejectPolicy::Image) => {
            write_content_response(client, "image/gif", TINY_TRANSPARENT_GIF)
                .await
                .map(Some)
        }
        RejectDecision::Respond(RejectPolicy::Dictionary) => {
            write_content_response(client, "application/json", b"{}")
                .await
                .map(Some)
        }
        RejectDecision::Respond(RejectPolicy::Array) => {
            write_content_response(client, "application/json", b"[]")
                .await
                .map(Some)
        }
        RejectDecision::Respond(RejectPolicy::Video | RejectPolicy::NoVideo) => {
            write_content_response(client, "video/mp4", &[])
                .await
                .map(Some)
        }
        RejectDecision::Respond(RejectPolicy::Reject | RejectPolicy::NoDrop) => {
            write_error_response(
                client,
                403,
                "Forbidden",
                ctx.general.show_error_page_for_reject,
                host,
                policy_name,
                "rejected by policy",
            )
            .await
            .map(Some)
        }
        RejectDecision::Respond(RejectPolicy::Drop) => unreachable!("DROP never responds"),
    }
}

pub(super) const TINY_TRANSPARENT_GIF: &[u8] = b"GIF89a\x01\0\x01\0\x80\0\0\0\0\0\xff\xff\xff!\xf9\x04\x01\0\0\0\0,\0\0\0\0\x01\0\x01\0\0\x02\x02D\x01\0;";

pub(super) struct GeneratedHttpResponse {
    pub(super) status: u16,
    pub(super) headers: Vec<crate::runtime::ControlHttpCaptureHeader>,
    pub(super) body: Vec<u8>,
}

pub(super) async fn write_content_response<S>(
    client: &mut S,
    content_type: &str,
    body: &[u8],
) -> Result<GeneratedHttpResponse>
where
    S: AsyncWrite + Unpin,
{
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    write_coalesced_slices(client, &[head.as_bytes(), body]).await?;
    client.flush().await?;
    Ok(GeneratedHttpResponse {
        status: 200,
        headers: vec![
            crate::runtime::ControlHttpCaptureHeader {
                name: "Content-Type".into(),
                value: content_type.into(),
            },
            crate::runtime::ControlHttpCaptureHeader {
                name: "Content-Length".into(),
                value: body.len().to_string(),
            },
        ],
        body: body.to_vec(),
    })
}

pub(super) fn proxy_basic_ok(headers: &[HeaderField], auth: &ProxyAuth) -> bool {
    let mut fields = headers
        .iter()
        .filter(|field| field.name.eq_ignore_ascii_case("proxy-authorization"));
    let Some(field) = fields.next() else {
        return false;
    };
    if fields.next().is_some() {
        return false;
    }
    let Some((scheme, token)) = field.value.split_once(' ') else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("basic") {
        return false;
    }
    let Some(decoded) = crate::runtime::auth::decode_basic_credentials(token.trim()) else {
        return false;
    };
    auth.verify_http(&decoded)
}

pub(super) async fn write_error_response<S>(
    client: &mut S,
    status: u16,
    reason: &str,
    show_page: bool,
    host: &str,
    policy: &str,
    detail: &str,
) -> Result<GeneratedHttpResponse>
where
    S: AsyncWrite + Unpin,
{
    let (content_type, body) = if show_page {
        let title = if status == 403 {
            "Request rejected"
        } else {
            "Proxy error"
        };
        let host = escape_html(host);
        let policy = escape_html(policy);
        let detail = escape_html(detail);
        let body = format!(
            "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>{title}</title></head>\
<body style=\"font-family:system-ui;padding:2rem\">\
<h1>{title}</h1>\
<p>Host <code>{host}</code> · policy <code>{policy}</code></p>\
<p style=\"color:#666\"><code>{detail}</code></p>\
<p style=\"color:#999\">spike</p></body></html>"
        );
        let resp = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        client.write_all(resp.as_bytes()).await?;
        (Some("text/html; charset=utf-8"), body.into_bytes())
    } else {
        let resp =
            format!("HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        client.write_all(resp.as_bytes()).await?;
        (None, Vec::new())
    };
    client.flush().await?;
    let mut headers = vec![crate::runtime::ControlHttpCaptureHeader {
        name: "Content-Length".into(),
        value: body.len().to_string(),
    }];
    if let Some(content_type) = content_type {
        headers.insert(
            0,
            crate::runtime::ControlHttpCaptureHeader {
                name: "Content-Type".into(),
                value: content_type.into(),
            },
        );
    }
    Ok(GeneratedHttpResponse {
        status,
        headers,
        body,
    })
}

pub(super) async fn complete_generated_capture(
    id: Option<u64>,
    store: &Arc<crate::runtime::http_capture::HttpCaptureStore>,
    response: &GeneratedHttpResponse,
) {
    let Some(id) = id else { return };
    store
        .complete(
            id,
            response.status,
            response.headers.clone(),
            exchange_modified(),
        )
        .await;
    if !response.body.is_empty() {
        let budget = store.body_budget().await;
        let stored = response.body.len().min(budget);
        store
            .record_response_body(
                id,
                &response.body[..stored],
                response.body.len() as u64,
                stored < response.body.len(),
            )
            .await;
    }
}

pub(super) fn escape_html(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            _ => escaped.push(character),
        }
    }
    escaped
}

pub(super) fn find_header_end(buf: &[u8]) -> Option<usize> {
    crate::runtime::http_inspect::peek::find_header_end(buf).map(|i| i + 4)
}

pub(super) fn first_invalid_authority_character(target: &str) -> Option<(usize, char)> {
    target.char_indices().find(|&(_, character)| {
        !(character.is_ascii_alphanumeric()
            || matches!(
                character,
                '-' | '.'
                    | '_'
                    | '~'
                    | '!'
                    | '$'
                    | '&'
                    | '\''
                    | '('
                    | ')'
                    | '*'
                    | '+'
                    | ','
                    | ';'
                    | '='
                    | ':'
                    | '['
                    | ']'
                    | '%'
                    | '@'
            ))
    })
}

pub(super) fn escaped_authority_for_log(target: &str) -> String {
    const MAX_LOGGED_CHARACTERS: usize = 256;

    let mut escaped = String::new();
    for (index, character) in target.chars().enumerate() {
        if index == MAX_LOGGED_CHARACTERS {
            escaped.push_str("...");
            break;
        }
        escaped.extend(character.escape_default());
    }
    escaped
}

pub(super) fn split_host_port(target: &str, default_port: u16) -> Result<(String, u16)> {
    if target.contains('@') {
        bail!("userinfo is not allowed in an HTTP authority");
    }
    let authority: http::uri::Authority = target.parse().map_err(|error| {
        if let Some((offset, character)) = first_invalid_authority_character(target) {
            let escaped = character.escape_default().collect::<String>();
            let authority = escaped_authority_for_log(target);
            anyhow::anyhow!(
                "invalid HTTP authority `{authority}`: invalid character `{escaped}` (U+{:04X}) at byte {offset}: {error}",
                u32::from(character)
            )
        } else {
            anyhow::Error::new(error).context("invalid HTTP authority")
        }
    })?;
    let explicit_port = if let Some(bracketed) = target.strip_prefix('[') {
        let end = bracketed.find(']').context("unterminated IPv6 authority")?;
        let suffix = &bracketed[end + 1..];
        if suffix.is_empty() {
            None
        } else {
            Some(
                suffix
                    .strip_prefix(':')
                    .context("invalid IPv6 authority suffix")?,
            )
        }
    } else {
        if target.bytes().filter(|byte| *byte == b':').count() > 1 {
            bail!("IPv6 authorities must use brackets");
        }
        target.rsplit_once(':').map(|(_, port)| port)
    };
    let port = match explicit_port {
        Some(raw) if !raw.is_empty() && raw.bytes().all(|byte| byte.is_ascii_digit()) => raw
            .parse::<u16>()
            .context("HTTP authority port is out of range")?,
        Some(_) => bail!("invalid HTTP authority port"),
        None => default_port,
    };
    let host = unbracket_uri_host(authority.host());
    if host.is_empty() {
        bail!("HTTP authority host is empty");
    }
    Ok((host.to_string(), port))
}

#[cfg(test)]
#[test]
pub(super) fn invalid_http_authority_reports_the_safely_escaped_value() {
    const TARGET: &str = "private.example.test/path:443";
    let error = split_host_port(TARGET, 443).unwrap_err().to_string();

    assert!(
        error.contains("invalid HTTP authority `private.example.test/path:443`"),
        "{error}"
    );
    assert!(error.contains("`/` (U+002F) at byte 20"), "{error}");

    let control_error = split_host_port("example.test:\r443", 443)
        .unwrap_err()
        .to_string();
    assert!(
        control_error.contains("invalid HTTP authority `example.test:\\r443`"),
        "{control_error}"
    );
    assert!(
        control_error.contains("`\\r` (U+000D) at byte 13"),
        "{control_error}"
    );
    assert!(!control_error.contains('\r'), "{control_error:?}");
}

pub(super) fn parse_absolute_url(
    url: &str,
    allow_websocket: bool,
) -> Result<(String, u16, String)> {
    let parsed = reqwest::Url::parse(url.trim()).context("invalid absolute HTTP URL")?;
    if parsed.scheme() != "http"
        && parsed.scheme() != "https"
        && !(allow_websocket && parsed.scheme() == "ws")
    {
        bail!("non-CONNECT proxy requests only support `http`, `https`, or `ws` with Upgrade");
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        bail!("userinfo is not allowed in an HTTP request target");
    }
    if parsed.fragment().is_some() {
        bail!("fragments are not allowed in an HTTP request target");
    }
    let host = unbracket_uri_host(parsed.host_str().context("HTTP URL has no host")?).to_string();
    let port = parsed
        .port()
        .unwrap_or(if parsed.scheme() == "https" { 443 } else { 80 });
    let mut path = parsed.path().to_string();
    if path.is_empty() {
        path.push('/');
    }
    if let Some(query) = parsed.query() {
        path.push('?');
        path.push_str(query);
    }
    Ok((host, port, path))
}

impl ParsedResponseHead {
    pub(super) fn set_chunked(&mut self) {
        self.body = ResponseBodyKind::Chunked;
        self.fields.retain(|field| {
            !field.name.eq_ignore_ascii_case("content-length")
                && !field.name.eq_ignore_ascii_case("transfer-encoding")
        });
        self.fields.push(HeaderField {
            name: "Transfer-Encoding".into(),
            value: "chunked".into(),
        });
    }

    pub(super) fn pairs(&self) -> Vec<(String, String)> {
        self.fields
            .iter()
            .map(|field| (field.name.clone(), field.value.clone()))
            .collect()
    }

    pub(super) fn set_content_length(&mut self, length: u64) {
        self.body = ResponseBodyKind::ContentLength(length);
        self.fields.retain(|field| {
            !field.name.eq_ignore_ascii_case("content-length")
                && !field.name.eq_ignore_ascii_case("transfer-encoding")
        });
        self.fields.push(HeaderField {
            name: "Content-Length".into(),
            value: length.to_string(),
        });
    }
}

pub(super) fn unbracket_uri_host(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host)
}

#[cfg(test)]
mod chunked_wire_tests {
    use super::*;
    use std::pin::Pin;
    use std::sync::Mutex;
    use std::task::{Context, Poll};
    use std::time::Duration;

    #[derive(Default)]
    struct SinkState {
        staged: Vec<u8>,
        delivered: Vec<u8>,
        write_sizes: Vec<usize>,
        vectored_write_calls: usize,
        flush_calls: usize,
    }

    struct CountingChunkSink {
        vectored: bool,
        max_bytes: Option<usize>,
        state: Arc<Mutex<SinkState>>,
    }

    fn new_sink(
        vectored: bool,
        max_bytes: Option<usize>,
    ) -> (CountingChunkSink, Arc<Mutex<SinkState>>) {
        let state = Arc::new(Mutex::new(SinkState::default()));
        let sink = CountingChunkSink {
            vectored,
            max_bytes,
            state: Arc::clone(&state),
        };
        (sink, state)
    }

    impl AsyncWrite for CountingChunkSink {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let mut s = self.state.lock().unwrap();
            let n = self.max_bytes.unwrap_or(buf.len()).min(buf.len());
            s.write_sizes.push(n);
            s.staged.extend_from_slice(&buf[..n]);
            Poll::Ready(Ok(n))
        }

        fn poll_write_vectored(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bufs: &[io::IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            let mut s = self.state.lock().unwrap();
            s.vectored_write_calls += 1;
            let (mut rem, mut written) = (self.max_bytes.unwrap_or(usize::MAX), 0);
            for slice in bufs {
                let take = slice.len().min(rem);
                s.staged.extend_from_slice(&slice[..take]);
                written += take;
                rem -= take;
                if rem == 0 {
                    break;
                }
            }
            Poll::Ready(Ok(written))
        }

        fn is_write_vectored(&self) -> bool {
            self.vectored
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            let mut s = self.state.lock().unwrap();
            s.flush_calls += 1;
            let staged = std::mem::take(&mut s.staged);
            s.delivered.extend_from_slice(&staged);
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.poll_flush(cx)
        }
    }

    struct SplitChunkReader {
        data: Vec<u8>,
        offset: usize,
        step: usize,
    }

    impl AsyncRead for SplitChunkReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let end = (self.offset + self.step)
                .min(self.data.len())
                .min(self.offset + buf.remaining());
            buf.put_slice(&self.data[self.offset..end]);
            self.offset = end;
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn format_chunk_header_matches_exact_hex_wire_format() {
        let mut buf = [0_u8; CHUNK_HEADER_MAX_LEN];
        for (value, expected) in [
            (0usize, b"0\r\n".as_slice()),
            (1, b"1\r\n"),
            (15, b"f\r\n"),
            (16, b"10\r\n"),
            (255, b"ff\r\n"),
            (4096, b"1000\r\n"),
            (65536, b"10000\r\n"),
        ] {
            assert_eq!(format_chunk_header(value, &mut buf), expected);
        }
        assert_eq!(
            format_chunk_header(usize::MAX, &mut buf),
            format!("{:x}\r\n", usize::MAX).as_bytes()
        );
    }

    #[tokio::test]
    async fn forward_chunked_body_writes_each_chunk_in_single_call() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (chunk_b, chunk_c) = (vec![b'B'; 4096], vec![b'C'; 8192]);
            let mut wire = Vec::new();
            for part in [b"hello".as_slice(), &chunk_b, &chunk_c] {
                wire.extend_from_slice(format!("{:x}\r\n", part.len()).as_bytes());
                wire.extend_from_slice(part);
                wire.extend_from_slice(b"\r\n");
            }
            wire.extend_from_slice(b"0\r\nX-Digest: ok\r\n\r\n");

            for vectored in [true, false] {
                let src = SplitChunkReader {
                    data: wire.clone(),
                    offset: 0,
                    step: 3,
                };
                let mut reader = BufferedStream::new(src, &[]);
                let (mut sink, state) = new_sink(vectored, None);
                let trailers = forward_chunked_body_captured(&mut reader, &mut sink, None)
                    .await
                    .unwrap();
                assert_eq!(
                    (
                        trailers.len(),
                        trailers[0].name.as_str(),
                        trailers[0].value.as_str()
                    ),
                    (1, "X-Digest", "ok")
                );
                let s = state.lock().unwrap();
                assert!(s.staged.is_empty() && s.flush_calls >= 1);
                assert_eq!(s.delivered, wire);
                assert_eq!(
                    (s.vectored_write_calls, s.write_sizes.len()),
                    if vectored { (3, 1) } else { (0, 4) }
                );
            }
        })
        .await
        .expect("single-write chunked forwarding test timed out");
    }

    #[tokio::test]
    async fn resume_chunked_body_coalesces_prefix_and_streams_large_chunks() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (prefix_small, prefix_large, next_chunk) =
                (vec![b'P'; 512], vec![b'L'; 5000], vec![b'N'; 20 * 1024]);
            for prefix in [&prefix_small, &prefix_large] {
                for vectored in [true, false] {
                    let mut tail = next_chunk.clone();
                    tail.extend_from_slice(b"\r\n5\r\ntrail\r\n0\r\n\r\n");
                    let mut expected = format!("{:x}\r\n", prefix.len()).into_bytes();
                    let hdr_len = expected.len();
                    expected.extend_from_slice(prefix);
                    expected
                        .extend_from_slice(format!("\r\n{:x}\r\n", next_chunk.len()).as_bytes());
                    expected.extend_from_slice(&tail);

                    let mut reader = BufferedStream::new(Cursor::new(tail), &[]);
                    let (mut sink, state) = new_sink(vectored, None);
                    let trailers = resume_chunked_body_captured(
                        &mut reader,
                        &mut sink,
                        prefix,
                        next_chunk.len() as u64,
                        None,
                    )
                    .await
                    .unwrap();
                    assert!(trailers.is_empty());
                    let s = state.lock().unwrap();
                    assert!(s.staged.is_empty() && s.flush_calls >= 1);
                    assert_eq!(s.delivered, expected);
                    if vectored {
                        assert_eq!((s.vectored_write_calls, s.write_sizes.len()), (4, 1));
                    } else {
                        assert_eq!(s.vectored_write_calls, 0);
                        let sizes: &[usize] = if prefix.len() <= SMALL_CHUNK_COALESCE_LIMIT {
                            &[hdr_len + prefix.len() + 2, 16390, 4098, 10, 5]
                        } else {
                            &[hdr_len, prefix.len(), 2, 16390, 4098, 10, 5]
                        };
                        assert_eq!(s.write_sizes, sizes);
                    }
                }
            }
            let (mut sink, state) = new_sink(false, None);
            let slices = [b"ab".as_slice(), b"cd", &prefix_large, b"ef", b"gh"];
            write_coalesced_slices(&mut sink, &slices).await.unwrap();
            let s = state.lock().unwrap();
            assert_eq!(s.write_sizes, [4, prefix_large.len(), 4]);
            assert_eq!(s.staged, slices.concat());
        })
        .await
        .expect("resume chunked body test timed out");
    }

    #[tokio::test]
    async fn vectored_partial_writes_and_streaming_flushes_stay_exact() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let partial_wire = b"5\r\nhello\r\n10\r\n0123456789abcdef\r\n0\r\n\r\n".to_vec();
            let mut reader = BufferedStream::new(Cursor::new(partial_wire.clone()), &[]);
            let (mut sink, state) = new_sink(true, Some(3));
            forward_chunked_body_captured(&mut reader, &mut sink, None)
                .await
                .unwrap();
            {
                let s = state.lock().unwrap();
                assert!(s.staged.is_empty() && s.vectored_write_calls > 2);
                assert_eq!(s.delivered, partial_wire);
            }

            let (mut producer, consumer) = tokio::io::duplex(4096);
            let (mut sink, state) = new_sink(false, None);
            let mut reader = BufferedStream::new(consumer, &[]);
            let forward = tokio::spawn(async move {
                forward_chunked_body_captured(&mut reader, &mut sink, None).await
            });
            producer.write_all(b"5\r\nhello\r\n").await.unwrap();
            loop {
                {
                    let s = state.lock().unwrap();
                    if s.delivered == b"5\r\nhello\r\n" {
                        assert_eq!((s.write_sizes.len(), s.flush_calls), (1, 1));
                        break;
                    }
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            producer
                .write_all(b"6\r\nworld!\r\n0\r\n\r\n")
                .await
                .unwrap();
            forward.await.unwrap().unwrap();
            let s = state.lock().unwrap();
            assert!(s.staged.is_empty() && s.flush_calls >= 2);
            assert_eq!(s.delivered, b"5\r\nhello\r\n6\r\nworld!\r\n0\r\n\r\n");
            assert_eq!(s.write_sizes.len(), 3);
        })
        .await
        .expect("partial write and streaming flush test timed out");
    }

    #[test]
    fn find_header_end_and_accepts_request_head_edge_cases() {
        assert_eq!(find_header_end(b""), None);
        assert_eq!(find_header_end(b"\r\n\r"), None);
        assert_eq!(find_header_end(b"\r\n\r\n"), Some(4));
        assert_eq!(find_header_end(b"a\r\n\r\nb\r\n\r\n"), Some(5));
        assert_eq!(find_header_end(b"GET / HTTP/1.1\r\nHost: a\r\n\r"), None);

        assert!(!accepts_request_head(b""));
        assert!(!accepts_request_head(b"\r\n\r"));
        assert!(!accepts_request_head(b"\r\n\r\n"));
        assert!(!accepts_request_head(
            b"GET / HTTP/1.1\r\nHost: example.test\r\n\r"
        ));
        assert!(accepts_request_head(
            b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\nextra\r\n\r\n"
        ));
        assert!(!accepts_request_head(
            b"CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n\r\n"
        ));
    }
}
