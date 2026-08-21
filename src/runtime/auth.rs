//! Shared explicit-proxy credentials with redacted diagnostics.

use std::fmt;
use std::str::FromStr;

#[derive(Clone, PartialEq, Eq)]
pub struct ProxyAuth {
    username: String,
    password: String,
}

impl ProxyAuth {
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            password: password.into(),
        }
    }

    pub(crate) fn verify(&self, username: &str, password: &str) -> bool {
        self.verify_bytes(username.as_bytes(), password.as_bytes())
    }

    pub(crate) fn verify_bytes(&self, username: &[u8], password: &[u8]) -> bool {
        constant_time_eq(self.username.as_bytes(), username)
            & constant_time_eq(self.password.as_bytes(), password)
    }
}

impl fmt::Debug for ProxyAuth {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ProxyAuth")
            .field("username", &"<redacted>")
            .field("password", &"<redacted>")
            .finish()
    }
}

impl FromStr for ProxyAuth {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (username, password) = value
            .split_once(':')
            .ok_or_else(|| "expected USERNAME:PASSWORD".to_string())?;
        if username.is_empty() || password.is_empty() {
            return Err("username and password must both be non-empty".into());
        }
        if username.len() > u8::MAX as usize || password.len() > u8::MAX as usize {
            return Err("username and password must each be at most 255 bytes".into());
        }
        Ok(Self::new(username, password))
    }
}

pub(crate) fn constant_time_eq(expected: &[u8], actual: &[u8]) -> bool {
    let mut difference = expected.len() ^ actual.len();
    for index in 0..expected.len().max(actual.len()) {
        difference |= usize::from(
            expected.get(index).copied().unwrap_or_default()
                ^ actual.get(index).copied().unwrap_or_default(),
        );
    }
    difference == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_verifies_credentials() {
        let auth: ProxyAuth = "alice:secret:with-colon".parse().unwrap();
        assert!(auth.verify("alice", "secret:with-colon"));
        assert!(!auth.verify("alice", "wrong"));
        assert!(!auth.verify("other", "secret:with-colon"));
        assert!(!auth.verify("alice-longer", "secret:with-colon"));
        assert!(!auth.verify("a", "secret:with-colon"));
    }

    #[test]
    fn rejects_credentials_socks_cannot_encode() {
        assert!("alice".parse::<ProxyAuth>().is_err());
        assert!(":secret".parse::<ProxyAuth>().is_err());
        assert!("alice:".parse::<ProxyAuth>().is_err());
        assert!(
            format!("alice:{}", "x".repeat(256))
                .parse::<ProxyAuth>()
                .is_err()
        );
    }

    #[test]
    fn debug_output_is_redacted() {
        let auth = ProxyAuth::new("alice", "secret");
        let debug = format!("{auth:?}");
        assert!(!debug.contains("alice"));
        assert!(!debug.contains("secret"));
        assert_eq!(
            debug,
            "ProxyAuth { username: \"<redacted>\", password: \"<redacted>\" }"
        );
    }
}
