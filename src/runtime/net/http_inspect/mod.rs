//! Bounded HTTP inspection: MITM, URL Rewrite, and Header Rewrite.

pub(crate) mod application;
pub(crate) mod body;
pub(crate) mod content_coding;
pub(crate) mod editor;
pub(crate) mod editor_form;
pub(crate) mod map_local;
pub(crate) mod mitm;
pub(crate) mod peek;
pub(crate) mod quic_sni;
pub(crate) mod rewrite;

use crate::profile::Profile;
use crate::runtime::general::GeneralSettings;
use anyhow::Result;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

pub(crate) use application::{client_application, server_application};
pub use body::{BodyDirection, BodyRewriteRules};
pub(crate) use map_local::MapLocalRules;
pub use map_local::read_editor_map_local_binding;
pub(crate) use mitm::MitmRuntime;
#[cfg(test)]
pub(crate) use mitm::tests::sample_runtime as sample_mitm_runtime;
pub(crate) use peek::{
    InspectHint, PrefixedStream, http_request_url, peek_inspect_hint, prefix_protocol,
};
#[cfg(test)]
pub(crate) use quic_sni::test_packets as quic_test_packets;
pub(crate) use quic_sni::{QuicHello, QuicHelloAssembler};
pub use rewrite::{RewriteRules, UrlRewriteOutcome};

#[derive(Clone, Default)]
pub struct HttpInspectConfig {
    pub rewrite: RewriteRules,
    pub body: BodyRewriteRules,
    map_local: MapLocalRules,
    pub mitm: Option<Arc<MitmRuntime>>,
    mitm_enabled: Arc<AtomicBool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InspectAction {
    None,
    MitmTls { host: String },
    InspectHttp { host: String },
}

impl HttpInspectConfig {
    pub(crate) async fn from_profile(
        profile: &Profile,
        base_dir: &Path,
        cache_opts: &crate::runtime::provider::remote_cache::RemoteCacheOptions,
        fetch_policy: &crate::runtime::provider::remote_cache::RemoteFetchPolicy,
    ) -> Result<Arc<Self>> {
        Self::load(profile, base_dir, cache_opts, fetch_policy, false).await
    }

    pub(crate) async fn from_profile_for_editor(
        profile: &Profile,
        base_dir: &Path,
        cache_opts: &crate::runtime::provider::remote_cache::RemoteCacheOptions,
        fetch_policy: &crate::runtime::provider::remote_cache::RemoteFetchPolicy,
    ) -> Result<Arc<Self>> {
        Self::load(profile, base_dir, cache_opts, fetch_policy, true).await
    }

    async fn load(
        profile: &Profile,
        base_dir: &Path,
        cache_opts: &crate::runtime::provider::remote_cache::RemoteCacheOptions,
        fetch_policy: &crate::runtime::provider::remote_cache::RemoteFetchPolicy,
        editor: bool,
    ) -> Result<Arc<Self>> {
        let rewrite_enabled = GeneralSettings::from_profile(profile).http_rewrite_enabled;
        let mut config = Self {
            rewrite: if rewrite_enabled {
                RewriteRules::from_profile(profile)?
            } else {
                RewriteRules::default()
            },
            body: if rewrite_enabled {
                BodyRewriteRules::from_profile(profile)?
            } else {
                BodyRewriteRules::default()
            },
            map_local: if editor {
                MapLocalRules::load_for_editor(profile, base_dir, cache_opts, fetch_policy).await?
            } else if rewrite_enabled {
                MapLocalRules::from_profile(profile, base_dir)?
            } else {
                MapLocalRules::default()
            },
            mitm: MitmRuntime::from_profile(profile)?,
            mitm_enabled: Arc::new(AtomicBool::new(true)),
        };
        if !editor {
            config
                .map_local
                .fetch_remote_files(cache_opts, fetch_policy)
                .await?;
        }
        Ok(Arc::new(config))
    }

    pub fn has_map_local(&self) -> bool {
        !self.map_local.is_empty()
    }

    /// The local response mapped to `url`, if a `[Map Local]` rule matches it.
    pub async fn resolve_map_local(&self, url: &str) -> Result<Option<map_local::MappedResponse>> {
        self.map_local.resolve(url).await
    }

    pub(crate) fn map_local_resources(
        &self,
    ) -> Vec<crate::runtime::provider::refresh::MapLocalResource> {
        self.map_local.remote_resources()
    }

    pub fn map_local_content_binding(&self) -> Result<blake3::Hash> {
        self.map_local.editor_content_binding()
    }

    #[cfg(test)]
    pub(crate) fn set_map_local(&mut self, rules: MapLocalRules) {
        self.map_local = rules;
    }

    pub(crate) fn mitm_available(&self) -> bool {
        self.mitm.is_some()
    }

    pub(crate) fn mitm_enabled(&self) -> bool {
        self.mitm_enabled.load(Ordering::Relaxed) && self.mitm.is_some()
    }

    pub(crate) fn should_mitm_intercept(&self, client: IpAddr, host: &str, port: u16) -> bool {
        self.mitm
            .as_ref()
            .is_some_and(|mitm| mitm.should_intercept(client, host, port))
    }

    pub(crate) fn set_mitm_enabled(&self, enabled: bool) -> bool {
        if self.mitm.is_none() {
            return false;
        }
        self.mitm_enabled.store(enabled, Ordering::Relaxed);
        true
    }

    pub(crate) fn enabled(&self) -> bool {
        !self.rewrite.url.is_empty()
            || !self.rewrite.headers.is_empty()
            || !self.body.is_empty()
            || !self.map_local.is_empty()
            || self.mitm.is_some()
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
        if self.mitm_enabled()
            && let Some(mitm) = &self.mitm
            && mitm.should_intercept(client, host, port)
        {
            return if port == 80 {
                InspectAction::InspectHttp {
                    host: host.to_string(),
                }
            } else {
                InspectAction::MitmTls {
                    host: host.to_string(),
                }
            };
        }
        if general.is_force_http_engine(host, port) {
            InspectAction::InspectHttp {
                host: host.to_string(),
            }
        } else {
            InspectAction::None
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
        if !self.mitm_enabled() {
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
        host.parse::<IpAddr>().is_ok()
            && !general.is_always_raw_tcp(host, port)
            && (self.mitm_enabled() || !general.force_http_engine_hosts.is_empty())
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

    pub(crate) fn automatic_capture_action(
        &self,
        dest_host: &str,
        dest_port: u16,
        hint: Option<&InspectHint>,
    ) -> InspectAction {
        if self.mitm.is_none() {
            return InspectAction::None;
        }
        let (host, tls) = match hint {
            Some(InspectHint::Tls { sni: Some(sni), .. }) => (sni.clone(), true),
            Some(InspectHint::Http {
                host: Some(host), ..
            }) => (host.clone(), false),
            Some(InspectHint::Unknown { .. })
            | Some(InspectHint::Tls { sni: None, .. })
            | Some(InspectHint::Http { host: None, .. }) => return InspectAction::None,
            None if dest_host.parse::<IpAddr>().is_ok() => return InspectAction::None,
            None => (dest_host.to_string(), dest_port != 80),
        };
        if tls {
            InspectAction::MitmTls { host }
        } else {
            InspectAction::InspectHttp { host }
        }
    }

    /// Whether QUIC to `host` is dropped, given the SNI of its ClientHello.
    pub(crate) fn should_drop_quic(
        &self,
        client: IpAddr,
        host: &str,
        port: u16,
        sni: Option<&str>,
    ) -> bool {
        if self.should_block_quic(client, host, port) {
            return true;
        }
        let Some(mitm) = &self.mitm else {
            return false;
        };
        sni.is_some_and(|sni| mitm.should_block_quic_sni(client, sni, port))
    }

    /// Whether any QUIC flow can be dropped for MITM.
    pub(crate) fn blocks_quic(&self) -> bool {
        self.mitm
            .as_ref()
            .is_some_and(|mitm| mitm.auto_quic_block_enabled())
    }

    #[cfg(test)]
    pub(crate) fn with_mitm(mitm: Arc<MitmRuntime>) -> Self {
        Self {
            mitm: Some(mitm),
            mitm_enabled: Arc::new(AtomicBool::new(true)),
            ..Self::default()
        }
    }
}

#[cfg(feature = "bench-internals")]
#[doc(hidden)]
pub mod bench {
    pub use super::mitm::hostname_matcher;

    pub fn decode_content_coding(coding: &str, body: &[u8], limit: usize) -> usize {
        super::content_coding::decode(coding, body, limit)
            .expect("valid compressed benchmark payload")
            .len()
    }

    pub fn find_header_end(buf: &[u8]) -> Option<usize> {
        super::peek::find_header_end(buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::http_inspect::peek::InspectHint;

    #[test]
    fn force_http_engine_inspects_cleartext_without_mitm() {
        let profile = crate::profile::parse_str(
            "[General]\nforce-http-engine-hosts = app.example.test:0\nalways-raw-tcp-hosts = skip.example.test:0\n[Rule]\nFINAL,DIRECT\n",
            &crate::profile::ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let general = crate::runtime::general::GeneralSettings::from_profile(&profile);
        let config = HttpInspectConfig::default();
        let client = "127.0.0.1".parse().unwrap();
        assert_eq!(
            config.named_action(&general, client, "app.example.test", 8080),
            InspectAction::InspectHttp {
                host: "app.example.test".into(),
            }
        );
        assert_eq!(
            config.named_action(&general, client, "skip.example.test", 8080),
            InspectAction::None
        );
        assert!(config.may_need_peek(&general, "203.0.113.10", 8080));
    }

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

    #[tokio::test]
    async fn global_rewrite_switch_disables_rewrites_without_affecting_mitm_control() {
        let profile = crate::profile::parse_str(
            "[General]\nhttp-rewrite-enabled = false\n\
             [URL Rewrite]\n^http://a.example/ http://b.example/ 302\n\
             [Header Rewrite]\n^http://a.example/ header-add X-Spike enabled\n\
             [Body Rewrite]\nhttp-response ^http://a.example/ before after\n\
             [Map Local]\n^http://a.example/ data-type=text data=mocked\n\
             [MITM]\nenabled = false\n\
             [Rule]\nFINAL,DIRECT\n",
            &crate::profile::ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let config = HttpInspectConfig::from_profile(
            &profile,
            Path::new("."),
            &crate::runtime::provider::remote_cache::RemoteCacheOptions::default(),
            &crate::runtime::provider::remote_cache::RemoteFetchPolicy::default(),
        )
        .await
        .unwrap();

        assert!(config.rewrite.url.is_empty());
        assert!(config.rewrite.headers.is_empty());
        assert!(config.body.is_empty());
        assert!(config.map_local.is_empty());
        assert!(config.mitm.is_none());
    }
}
