//! Validated, opt-in AnyTLS CDN carrier parameters.

/// The outer WebSocket carrier; ordinary AnyTLS has no carrier value.
#[derive(Clone, PartialEq, Eq, Hash, serde::Serialize)]
pub struct AnyTlsCdn {
    pub host: String,
    pub path: String,
}

impl std::fmt::Debug for AnyTlsCdn {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AnyTlsCdn")
            .field("host", &self.host)
            .field("path", &"[redacted]")
            .finish()
    }
}

impl AnyTlsCdn {
    /// Validate the complete extension without including configured values in errors.
    pub fn parse(
        mode: Option<&str>,
        host: Option<&str>,
        path: Option<&str>,
    ) -> Result<Option<Self>, &'static str> {
        let Some(mode) = mode else {
            return if host.is_some() || path.is_some() {
                Err("AnyTLS obfs-host and obfs-uri require obfs=wss-tls")
            } else {
                Ok(None)
            };
        };
        if !mode.eq_ignore_ascii_case("wss-tls") {
            return Err("AnyTLS only supports obfs=wss-tls");
        }
        let host = host
            .filter(|host| !host.is_empty())
            .ok_or("AnyTLS wss-tls requires obfs-host")?;
        if host.len() > 253
            || host
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
            || url::Host::parse(host).is_err()
            || host.parse::<http::uri::Authority>().is_err()
            || host.contains(['/', '@', '?', '#', '%'])
            || host
                .parse::<http::uri::Authority>()
                .is_ok_and(|value| value.port().is_some())
        {
            return Err("AnyTLS obfs-host must be a TLS hostname without a port");
        }
        let path = path
            .filter(|path| !path.is_empty())
            .ok_or("AnyTLS wss-tls requires obfs-uri")?;
        if !path.starts_with('/')
            || path.contains('#')
            || path
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
            || path.parse::<http::uri::PathAndQuery>().is_err()
        {
            return Err("AnyTLS obfs-uri must be an absolute HTTP path and query");
        }
        Ok(Some(Self {
            host: host.into(),
            path: path.into(),
        }))
    }
}
