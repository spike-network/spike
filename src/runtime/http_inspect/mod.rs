//! Bounded HTTP inspection: MITM, URL Rewrite, and Header Rewrite.

pub(crate) mod mitm;
pub(crate) mod peek;
pub(crate) mod rewrite;

use crate::profile::Profile;
use crate::runtime::general::GeneralSettings;
use anyhow::Result;
use std::net::IpAddr;
use std::sync::Arc;

pub(crate) use mitm::MitmRuntime;
pub(crate) use peek::{InspectHint, PrefixedStream, peek_inspect_hint};
pub(crate) use rewrite::{RewriteRules, UrlRewriteOutcome};

#[derive(Clone, Default)]
pub(crate) struct HttpInspectConfig {
    pub rewrite: RewriteRules,
    pub mitm: Option<Arc<MitmRuntime>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum InspectAction {
    None,
    MitmTls { host: String },
    InspectHttp { host: String },
}

impl HttpInspectConfig {
    pub(crate) fn from_profile(profile: &Profile) -> Result<Arc<Self>> {
        Ok(Arc::new(Self {
            rewrite: RewriteRules::from_profile(profile)?,
            mitm: MitmRuntime::from_profile(profile)?,
        }))
    }

    pub(crate) fn enabled(&self) -> bool {
        !self.rewrite.url.is_empty() || !self.rewrite.headers.is_empty() || self.mitm.is_some()
    }

    pub(crate) fn named_action(
        &self,
        general: &GeneralSettings,
        client: IpAddr,
        host: &str,
        port: u16,
    ) -> InspectAction {
        if general.is_always_raw_tcp(host, port) {
            return InspectAction::None;
        }
        let Some(mitm) = &self.mitm else {
            return InspectAction::None;
        };
        if !mitm.should_intercept(client, host, port) {
            return InspectAction::None;
        }
        if port == 80 {
            InspectAction::InspectHttp {
                host: host.to_string(),
            }
        } else {
            InspectAction::MitmTls {
                host: host.to_string(),
            }
        }
    }

    pub(crate) fn sniffed_tls_action(
        &self,
        general: &GeneralSettings,
        client: IpAddr,
        sni: &str,
        dest_port: u16,
    ) -> InspectAction {
        if general.is_always_raw_tcp(sni, dest_port) {
            return InspectAction::None;
        }
        let Some(mitm) = &self.mitm else {
            return InspectAction::None;
        };
        if mitm.should_intercept_sni(client, sni, dest_port) {
            InspectAction::MitmTls {
                host: sni.to_string(),
            }
        } else {
            InspectAction::None
        }
    }

    pub(crate) fn may_need_peek(&self, general: &GeneralSettings, host: &str, port: u16) -> bool {
        self.mitm.is_some()
            && host.parse::<IpAddr>().is_ok()
            && !general.is_always_raw_tcp(host, port)
    }

    pub(crate) fn peeked_action(
        &self,
        general: &GeneralSettings,
        client: IpAddr,
        dest_host: &str,
        dest_port: u16,
        hint: &InspectHint,
    ) -> InspectAction {
        match hint {
            InspectHint::Tls { sni, .. } => {
                if let Some(sni) = sni.as_deref()
                    && let action @ InspectAction::MitmTls { .. } =
                        self.sniffed_tls_action(general, client, sni, dest_port)
                {
                    return action;
                }
                self.named_action(general, client, dest_host, dest_port)
            }
            InspectHint::Http { host, .. } => {
                if let Some(host) = host
                    && let action @ (InspectAction::MitmTls { .. }
                    | InspectAction::InspectHttp { .. }) =
                        self.named_action(general, client, host, dest_port)
                {
                    return match action {
                        InspectAction::MitmTls { host } => InspectAction::InspectHttp { host },
                        other => other,
                    };
                }
                match self.named_action(general, client, dest_host, dest_port) {
                    InspectAction::MitmTls { host } | InspectAction::InspectHttp { host } => {
                        InspectAction::InspectHttp { host }
                    }
                    InspectAction::None => InspectAction::None,
                }
            }
            InspectHint::Unknown { .. } => InspectAction::None,
        }
    }

    pub(crate) fn should_block_quic(&self, client: IpAddr, host: &str, port: u16) -> bool {
        self.mitm
            .as_ref()
            .is_some_and(|mitm| mitm.should_block_quic(client, host, port))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::http_inspect::peek::InspectHint;

    #[test]
    fn peeked_http_forces_plaintext_inspect() {
        let hint = InspectHint::Http {
            host: Some("app.example.test".into()),
            prefix: Vec::new(),
        };
        let config = HttpInspectConfig::default();
        assert_eq!(
            config.peeked_action(
                &crate::runtime::general::GeneralSettings::default(),
                "127.0.0.1".parse().unwrap(),
                "203.0.113.10",
                443,
                &hint
            ),
            InspectAction::None
        );
    }
}
