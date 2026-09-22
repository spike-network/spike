//! MITM hostname matching and leaf-certificate minting.

use crate::profile::{Entry, Profile, parse_proxy_body};
use crate::runtime::domain_pattern::DomainWildcardPattern;
use crate::runtime::general::HostListEntry;
use anyhow::{Context, Result, bail, ensure};
use base64::Engine as _;
use p12_keystore::{KeyStore, KeyStoreEntry, Pkcs12ImportPolicy};
use rcgen::{CertificateParams, DistinguishedName, DnType, Issuer, KeyPair, SanType};
use rustls::ServerConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

const MAX_LEAF_CERTS: usize = 256;

#[derive(Debug, Clone)]
struct MitmHostEntry {
    exclude: bool,
    port: Option<u16>,
    matcher: MitmHostMatcher,
}

#[derive(Debug, Clone)]
enum MitmHostMatcher {
    Any,
    IpAddress,
    Ipv4Address,
    Ipv6Address,
    SimpleHostname,
    Cidr { addr: IpAddr, prefix: u8 },
    Ip(IpAddr),
    Wildcard(DomainWildcardPattern),
}

#[derive(Debug, Clone, Default)]
struct MitmHostList {
    entries: Vec<MitmHostEntry>,
}

#[derive(Debug, Clone, Default)]
struct ClientSourceList {
    entries: Vec<ClientSourceEntry>,
}

#[derive(Debug, Clone)]
struct ClientSourceEntry {
    exclude: bool,
    matcher: ClientSourceMatcher,
}

#[derive(Debug, Clone)]
enum ClientSourceMatcher {
    Any,
    Ip(IpAddr),
    Cidr { addr: IpAddr, prefix: u8 },
}

pub(crate) struct MitmRuntime {
    hostname: MitmHostList,
    hostname_disabled: MitmHostList,
    client_source: ClientSourceList,
    pub skip_server_cert_verify: bool,
    h2: bool,
    auto_quic_block: bool,
    issuer: Issuer<'static, KeyPair>,
    ca_certificate: CertificateDer<'static>,
    leaves: Mutex<HashMap<String, Arc<ServerConfig>>>,
}

impl MitmHostList {
    fn parse(raw: &str) -> Self {
        let entries = raw
            .split(',')
            .filter_map(|token| {
                let parsed = HostListEntry::parse(token)?;
                Some(MitmHostEntry {
                    exclude: parsed.exclude,
                    port: parsed.port,
                    matcher: MitmHostMatcher::from_host_list(&parsed),
                })
            })
            .collect();
        Self { entries }
    }

    fn matches(&self, host: &str, port: u16) -> bool {
        self.matches_inner(host, port, false)
    }

    fn matches_sni(&self, host: &str, dest_port: u16) -> bool {
        self.matches_inner(host, dest_port, true)
    }

    fn matches_inner(&self, host: &str, port: u16, sniffed_sni: bool) -> bool {
        let mut included = false;
        for entry in &self.entries {
            if !entry.matches(host, port, sniffed_sni) {
                continue;
            }
            if entry.exclude {
                return false;
            }
            included = true;
        }
        included
    }

    fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl MitmHostEntry {
    fn matches(&self, host: &str, port: u16, sniffed_sni: bool) -> bool {
        let expected = match (&self.matcher, self.port) {
            (MitmHostMatcher::Any, None | Some(0)) => 0,
            // A sniffed SNI identifies the host independently of the wire port.
            // Bare hostname entries therefore match any dest port; an explicit
            // `:port` or `:0` still uses that port constraint.
            (_, None) if sniffed_sni => 0,
            (_, None) => 443,
            (_, Some(value)) => value,
        };
        if expected != 0 && expected != port {
            return false;
        }
        self.matcher.matches(host)
    }
}

impl MitmHostMatcher {
    fn from_host_list(entry: &HostListEntry) -> Self {
        use crate::runtime::general::SkipPattern;
        match &entry.pattern {
            SkipPattern::Exact(value) if value == "*" => Self::Any,
            SkipPattern::Exact(value) if value == "<ip-address>" => Self::IpAddress,
            SkipPattern::Exact(value) if value == "<ipv4-address>" => Self::Ipv4Address,
            SkipPattern::Exact(value) if value == "<ipv6-address>" => Self::Ipv6Address,
            SkipPattern::Exact(value) if value == "<simple-hostname>" => Self::SimpleHostname,
            SkipPattern::Exact(value) => {
                if let Ok(ip) = value.parse::<IpAddr>() {
                    Self::Ip(ip)
                } else {
                    Self::Wildcard(DomainWildcardPattern::new(value))
                }
            }
            SkipPattern::DomainSuffix(suffix) => {
                Self::Wildcard(DomainWildcardPattern::new(&format!("*.{suffix}")))
            }
            SkipPattern::Ip(ip) => Self::Ip(*ip),
            SkipPattern::Cidr { addr, prefix } => Self::Cidr {
                addr: *addr,
                prefix: *prefix,
            },
        }
    }

    fn matches(&self, host: &str) -> bool {
        let host = host.trim().trim_end_matches('.');
        match self {
            Self::Any => true,
            Self::IpAddress => {
                crate::runtime::general::special_host_token_matches("<ip-address>", host)
            }
            Self::Ipv4Address => {
                crate::runtime::general::special_host_token_matches("<ipv4-address>", host)
            }
            Self::Ipv6Address => {
                crate::runtime::general::special_host_token_matches("<ipv6-address>", host)
            }
            Self::SimpleHostname => {
                crate::runtime::general::special_host_token_matches("<simple-hostname>", host)
            }
            Self::Ip(ip) => host.parse::<IpAddr>().is_ok_and(|parsed| parsed == *ip),
            Self::Cidr { addr, prefix } => host
                .parse::<IpAddr>()
                .is_ok_and(|parsed| cidr_contains(parsed, *addr, *prefix)),
            Self::Wildcard(pattern) => pattern.is_match(host),
        }
    }
}

impl ClientSourceList {
    fn parse(raw: &str) -> Result<Self> {
        let mut entries = Vec::new();
        for raw_token in raw.split(',') {
            let mut token = raw_token.trim();
            ensure!(
                !token.is_empty(),
                "[MITM] client-source-address contains an empty entry"
            );
            let exclude = token.starts_with('-');
            if exclude {
                token = token[1..].trim();
                ensure!(
                    !token.is_empty(),
                    "[MITM] client-source-address contains an empty exclusion"
                );
            }
            let matcher = if token == "0.0.0.0/0" || token == "::/0" || token == "*" {
                ClientSourceMatcher::Any
            } else if let Some((ip, prefix)) = token.split_once('/') {
                let addr = ip.trim().parse::<IpAddr>().with_context(|| {
                    format!("[MITM] invalid client-source-address CIDR `{token}`")
                })?;
                let prefix = prefix.trim().parse::<u8>().with_context(|| {
                    format!("[MITM] invalid client-source-address CIDR `{token}`")
                })?;
                let max_prefix = if addr.is_ipv4() { 32 } else { 128 };
                ensure!(
                    prefix <= max_prefix,
                    "[MITM] invalid client-source-address CIDR `{token}`"
                );
                ClientSourceMatcher::Cidr { addr, prefix }
            } else {
                ClientSourceMatcher::Ip(token.parse().with_context(|| {
                    format!("[MITM] invalid client-source-address IP `{token}`")
                })?)
            };
            entries.push(ClientSourceEntry { exclude, matcher });
        }
        Ok(Self { entries })
    }

    fn allows(&self, client: IpAddr) -> bool {
        if self.entries.is_empty() {
            return true;
        }
        let mut included = false;
        for entry in &self.entries {
            if !entry.matcher.matches(client) {
                continue;
            }
            if entry.exclude {
                return false;
            }
            included = true;
        }
        included
    }
}

impl ClientSourceMatcher {
    fn matches(&self, client: IpAddr) -> bool {
        match self {
            Self::Any => true,
            Self::Ip(ip) => client == *ip,
            Self::Cidr { addr, prefix } => cidr_contains(client, *addr, *prefix),
        }
    }
}

fn cidr_contains(host: IpAddr, network: IpAddr, prefix: u8) -> bool {
    match (host, network) {
        (IpAddr::V4(host), IpAddr::V4(network)) => {
            let host = u32::from(host);
            let network = u32::from(network);
            if prefix == 0 {
                return true;
            }
            let mask = u32::MAX << (32 - prefix.min(32));
            (host & mask) == (network & mask)
        }
        (IpAddr::V6(host), IpAddr::V6(network)) => {
            let host = u128::from(host);
            let network = u128::from(network);
            if prefix == 0 {
                return true;
            }
            let shift = 128 - u32::from(prefix.min(128));
            let mask = if shift == 128 { 0 } else { u128::MAX << shift };
            (host & mask) == (network & mask)
        }
        _ => false,
    }
}

pub(crate) struct MitmCaMaterial {
    pub encoded: String,
    pub password: String,
}

impl MitmRuntime {
    pub(crate) fn from_profile(profile: &Profile) -> Result<Option<Arc<Self>>> {
        let Some(section) = profile.first_section("MITM") else {
            return Ok(None);
        };
        let mut hostname = None;
        let mut hostname_disabled = None;
        let mut client_source = None;
        let mut enabled = true;
        let mut skip_server_cert_verify = false;
        let mut h2 = false;
        let mut auto_quic_block = true;
        for entry in &section.entries {
            let Entry::KeyValue { key, value, .. } = entry else {
                continue;
            };
            match key.to_ascii_lowercase().as_str() {
                "enabled" => enabled = parse_bool(value).unwrap_or(true),
                "hostname" => hostname = Some(MitmHostList::parse(value)),
                "hostname-disabled" => hostname_disabled = Some(MitmHostList::parse(value)),
                "client-source-address" => client_source = Some(ClientSourceList::parse(value)?),
                "skip-server-cert-verify" => {
                    skip_server_cert_verify = parse_bool(value).unwrap_or(false);
                }
                "h2" => h2 = parse_bool(value).unwrap_or(false),
                "auto-quic-block" => auto_quic_block = parse_bool(value).unwrap_or(true),
                _ => {}
            }
        }
        if !enabled {
            return Ok(None);
        }
        let hostname = hostname.unwrap_or_default();
        if hostname.is_empty() {
            return Ok(None);
        }
        let material = load_mitm_ca_material(profile)
            .context("[MITM] hostname is set but no usable CA certificate is configured")?;
        let (issuer, ca_certificate) = issuer_from_material(&material)?;
        Ok(Some(Arc::new(Self {
            hostname,
            hostname_disabled: hostname_disabled.unwrap_or_default(),
            client_source: client_source.unwrap_or_default(),
            skip_server_cert_verify,
            h2,
            auto_quic_block,
            issuer,
            ca_certificate,
            leaves: Mutex::new(HashMap::new()),
        })))
    }

    pub(crate) fn should_intercept(&self, client: IpAddr, host: &str, port: u16) -> bool {
        self.should_intercept_inner(client, host, port, false)
    }

    pub(crate) fn should_intercept_sni(&self, client: IpAddr, host: &str, dest_port: u16) -> bool {
        self.should_intercept_inner(client, host, dest_port, true)
    }

    fn should_intercept_inner(
        &self,
        client: IpAddr,
        host: &str,
        port: u16,
        sniffed_sni: bool,
    ) -> bool {
        if !self.client_source.allows(client) {
            return false;
        }
        if self
            .hostname_disabled
            .matches_inner(host, port, sniffed_sni)
        {
            return false;
        }
        if sniffed_sni {
            self.hostname.matches_sni(host, port)
        } else {
            self.hostname.matches(host, port)
        }
    }

    pub(crate) fn http2_enabled(&self) -> bool {
        self.h2
    }

    pub(crate) fn should_block_quic(&self, client: IpAddr, host: &str, port: u16) -> bool {
        self.auto_quic_block && self.should_intercept(client, host, port)
    }

    pub(crate) fn should_block_quic_sni(&self, client: IpAddr, host: &str, dest_port: u16) -> bool {
        self.auto_quic_block && self.should_intercept_sni(client, host, dest_port)
    }

    pub(crate) fn server_config(&self, host: &str) -> Result<Arc<ServerConfig>> {
        let key = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if let Some(existing) = self
            .leaves
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&key)
        {
            return Ok(Arc::clone(existing));
        }
        let minted = Arc::new(self.mint_server_config(&key)?);
        let mut leaves = self
            .leaves
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if leaves.len() >= MAX_LEAF_CERTS {
            leaves.clear();
        }
        leaves.insert(key, Arc::clone(&minted));
        Ok(minted)
    }

    fn mint_server_config(&self, host: &str) -> Result<ServerConfig> {
        let mut params = CertificateParams::new(vec![host.to_string()])?;
        params.distinguished_name = DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, host);
        if let Ok(ip) = host.parse::<IpAddr>() {
            params.subject_alt_names.push(SanType::IpAddress(ip));
        } else {
            params
                .subject_alt_names
                .push(SanType::DnsName(host.try_into()?));
        }
        let key = KeyPair::generate()?;
        let certificate = params.signed_by(&key, &self.issuer)?;
        let chain = vec![
            CertificateDer::from(certificate.der().to_vec()),
            self.ca_certificate.clone(),
        ];
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let mut config =
            ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?
                .with_no_client_auth()
                .with_single_cert(chain, private_key)?;
        config.alpn_protocols = if self.h2 {
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        } else {
            vec![b"http/1.1".to_vec()]
        };
        Ok(config)
    }
}

pub(crate) fn load_mitm_ca_material(profile: &Profile) -> Result<MitmCaMaterial> {
    let mitm = profile
        .first_section("MITM")
        .context("a [MITM] section is required")?;
    let mut inline = None;
    let mut passphrase = None;
    let mut keystore_name = None;
    for entry in &mitm.entries {
        let Entry::KeyValue { key, value, .. } = entry else {
            continue;
        };
        match key.to_ascii_lowercase().as_str() {
            "ca-p12" => inline = Some(value.clone()),
            "ca-passphrase" => passphrase = Some(value.clone()),
            "ca-keystore-name" => keystore_name = Some(value.clone()),
            _ => {}
        }
    }
    if let Some(name) = keystore_name {
        return keystore_source(profile, name.trim());
    }
    let encoded = inline
        .filter(|value| !value.trim().is_empty())
        .context("[MITM] requires ca-p12 or ca-keystore-name")?;
    let password = passphrase
        .filter(|value| !value.is_empty())
        .context("[MITM] ca-passphrase must not be empty")?;
    Ok(MitmCaMaterial { encoded, password })
}

fn keystore_source(profile: &Profile, name: &str) -> Result<MitmCaMaterial> {
    ensure!(
        !name.is_empty(),
        "[MITM] ca-keystore-name must not be empty"
    );
    for section in profile.sections_named("Keystore") {
        for entry in &section.entries {
            let Entry::Named {
                name: item_name,
                body,
                ..
            } = entry
            else {
                continue;
            };
            if !item_name.eq_ignore_ascii_case(name) {
                continue;
            }
            let parsed = parse_proxy_body(&format!("direct,{body}"))
                .map_err(anyhow::Error::msg)
                .with_context(|| format!("keystore item `{item_name}`"))?;
            let kind = parsed
                .params
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case("type"))
                .map(|(_, value)| value.as_str());
            if kind.is_some_and(|kind| !kind.eq_ignore_ascii_case("p12")) {
                bail!("[MITM] ca-keystore-name `{item_name}` must reference a p12 item");
            }
            let value = |wanted: &str| {
                parsed
                    .params
                    .iter()
                    .find(|(key, _)| key.eq_ignore_ascii_case(wanted))
                    .map(|(_, value)| value.clone())
            };
            return Ok(MitmCaMaterial {
                encoded: value("base64")
                    .filter(|value| !value.trim().is_empty())
                    .context("CA keystore item is missing base64")?,
                password: value("password")
                    .filter(|value| !value.is_empty())
                    .context("CA keystore item is missing password")?,
            });
        }
    }
    bail!("[MITM] ca-keystore-name references unknown item `{name}`")
}

fn issuer_from_material(
    material: &MitmCaMaterial,
) -> Result<(Issuer<'static, KeyPair>, CertificateDer<'static>)> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(material.encoded.trim())
        .context("[MITM] CA base64 data is invalid")?;
    let keystore = KeyStore::from_pkcs12(&bytes, &material.password, Pkcs12ImportPolicy::Strict)
        .context("[MITM] CA PKCS#12 data or passphrase is invalid")?;
    let mut chains = keystore.entries().filter_map(|(_, entry)| match entry {
        KeyStoreEntry::PrivateKeyChain(chain) => Some(chain),
        _ => None,
    });
    let chain = chains
        .next()
        .context("[MITM] CA PKCS#12 contains no private key")?;
    ensure!(
        chains.next().is_none(),
        "[MITM] CA PKCS#12 contains multiple private keys"
    );
    let ca_certificate = chain
        .certs()
        .first()
        .context("[MITM] CA PKCS#12 contains no certificate")?;
    let ca_der = CertificateDer::from(ca_certificate.as_der().to_vec());
    let ca_key = KeyPair::try_from(chain.key().as_der().to_vec())
        .context("[MITM] CA private key is unsupported")?;
    let issuer =
        Issuer::from_ca_cert_der(&ca_der, ca_key).context("[MITM] CA certificate is invalid")?;
    Ok((issuer, ca_der))
}

fn parse_bool(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "on" | "yes" => Some(true),
        "false" | "0" | "off" | "no" => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostname_list_supports_exclusions_and_wildcards() {
        let list = MitmHostList::parse("-*.apple.com, -*.icloud.com, *");
        assert!(list.matches("example.com", 443));
        assert!(!list.matches("store.icloud.com", 443));
        assert!(!list.matches("store.apple.com", 443));
        assert!(list.matches("icloud.com", 443));
        assert!(list.matches("example.com", 8443));
    }

    #[test]
    fn hostname_port_defaults_to_443_when_listed_bare() {
        let list = MitmHostList::parse("example.com");
        assert!(list.matches("example.com", 443));
        assert!(!list.matches("example.com", 8443));
        let any_port = MitmHostList::parse("example.com:0");
        assert!(any_port.matches("example.com", 8443));
    }

    #[test]
    fn sniffed_sni_matches_bare_hostname_on_any_dest_port() {
        let list = MitmHostList::parse("example.com");
        assert!(list.matches_sni("example.com", 443));
        assert!(list.matches_sni("example.com", 8443));
        assert!(!list.matches_sni("other.example.com", 8443));
        let explicit = MitmHostList::parse("example.com:8443");
        assert!(explicit.matches_sni("example.com", 8443));
        assert!(!explicit.matches_sni("example.com", 443));
    }

    #[test]
    fn client_source_restrictions_reject_invalid_entries() {
        for raw in [
            "",
            "203.0.113.1,invalid",
            "203.0.113.0/33",
            "2001:db8::/129",
            "-",
            "203.0.113.1,",
        ] {
            assert!(ClientSourceList::parse(raw).is_err(), "accepted `{raw}`");
        }
    }

    #[test]
    fn client_source_restrictions_keep_valid_include_and_exclude_rules() {
        let list = ClientSourceList::parse("203.0.113.0/24,-203.0.113.7").unwrap();
        assert!(list.allows("203.0.113.8".parse().unwrap()));
        assert!(!list.allows("203.0.113.7".parse().unwrap()));
        assert!(!list.allows("198.51.100.1".parse().unwrap()));
    }

    #[test]
    fn hostname_list_supports_address_and_simple_host_tokens() {
        let list = MitmHostList::parse("<ipv4-address>, <simple-hostname>:0");
        assert!(list.matches("203.0.113.10", 443));
        assert!(!list.matches("203.0.113.10", 80));
        assert!(list.matches("intranet", 8080));
        assert!(!list.matches("app.example.test", 443));
        assert!(!list.matches("2001:db8::1", 443));
    }

    fn test_p12() -> String {
        let mut params = CertificateParams::new(vec!["Spike Inspect CA".into()]).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::DigitalSignature,
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        let key = KeyPair::generate().unwrap();
        let ca = rcgen::CertifiedIssuer::self_signed(params, key).unwrap();
        let chain = p12_keystore::PrivateKeyChain::new(
            "inspect-ca",
            p12_keystore::PrivateKey::from_der(&ca.key().serialize_der()).unwrap(),
            [p12_keystore::Certificate::from_der(ca.der()).unwrap()],
        );
        let mut store = KeyStore::new();
        store.add_entry("inspect-ca", KeyStoreEntry::PrivateKeyChain(chain));
        base64::engine::general_purpose::STANDARD
            .encode(store.writer("mock-secret").write().unwrap())
    }

    fn sample_runtime(hostname: &str, auto_quic_block: bool) -> Arc<MitmRuntime> {
        let encoded = test_p12();
        let toggle = if auto_quic_block { "true" } else { "false" };
        let profile = crate::profile::parse_str(
            &format!(
                "[MITM]\nhostname = {hostname}\nauto-quic-block = {toggle}\nca-p12 = {encoded}\nca-passphrase = mock-secret\n"
            ),
            &crate::profile::ParseOptions::default(),
        )
        .unwrap();
        MitmRuntime::from_profile(&profile).unwrap().unwrap()
    }

    #[test]
    fn auto_quic_block_follows_hostname_and_toggle() {
        let loopback = "127.0.0.1".parse().unwrap();
        let enabled = sample_runtime("blocked.example.test", true);
        assert!(enabled.should_block_quic(loopback, "blocked.example.test", 443));
        assert!(!enabled.should_block_quic(loopback, "other.example.test", 443));
        assert!(!enabled.should_block_quic(loopback, "blocked.example.test", 8443));
        let disabled = sample_runtime("blocked.example.test", false);
        assert!(!disabled.should_block_quic(loopback, "blocked.example.test", 443));
    }

    #[test]
    fn disabled_section_preserves_configuration_without_loading_the_ca() {
        let profile = crate::profile::parse_str(
            "[MITM]\nenabled = false\nhostname = *.example.test\nca-p12 = invalid-but-preserved\nca-passphrase = secret\n",
            &crate::profile::ParseOptions::default(),
        )
        .unwrap();

        assert!(MitmRuntime::from_profile(&profile).unwrap().is_none());
    }
}
