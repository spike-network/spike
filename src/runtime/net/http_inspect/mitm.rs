//! MITM hostname matching and leaf-certificate minting.

use crate::profile::{Entry, MitmProfileSettings, Profile};
use crate::runtime::domain_pattern::{DomainIndex, DomainWildcardPattern};
use crate::runtime::general::HostListEntry;
use anyhow::{Context, Result, ensure};
use base64::Engine as _;
use p12_keystore::{KeyStore, KeyStoreEntry, Pkcs12ImportPolicy};
use rcgen::{CertificateParams, DistinguishedName, DnType, Issuer, KeyPair};
use rustls::ServerConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::Digest as _;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use tokio::sync::OnceCell;

const MAX_LEAF_CERTS: usize = 2048;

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
    // A bare name, :0 and a specific port have distinct SNI semantics.
    by_port: HashMap<Option<u16>, DomainIndex>,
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

pub struct MitmRuntime {
    hostname: MitmHostList,
    hostname_disabled: MitmHostList,
    client_source: ClientSourceList,
    pub skip_server_cert_verify: bool,
    h2: bool,
    auto_quic_block: bool,
    issuer: Issuer<'static, KeyPair>,
    ca_certificate: CertificateDer<'static>,
    leaf_key: KeyPair,
    leaf_key_der: Vec<u8>,
    server_certificates: Vec<MitmServerCertificate>,
    leaves: Mutex<LeafCache>,
}

/// A user-supplied certificate served instead of a minted leaf.
struct MitmServerCertificate {
    hostname: DomainWildcardPattern,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
}

/// One host's leaf. Connections that race to a new host share the mint.
type LeafSlot = Arc<OnceCell<Arc<ServerConfig>>>;

/// Minted leaves by host. A full cache evicts its least recently used entry,
/// so busy hosts keep their certificates.
#[derive(Default)]
struct LeafCache {
    entries: HashMap<String, (LeafSlot, u64)>,
    clock: u64,
}

impl LeafCache {
    fn slot(&mut self, host: &str) -> LeafSlot {
        self.clock += 1;
        let clock = self.clock;
        if let Some((slot, used)) = self.entries.get_mut(host) {
            *used = clock;
            return Arc::clone(slot);
        }
        let slot = LeafSlot::default();
        self.insert(host.to_string(), Arc::clone(&slot));
        slot
    }

    fn insert(&mut self, host: String, slot: LeafSlot) {
        if !self.entries.contains_key(&host)
            && self.entries.len() >= MAX_LEAF_CERTS
            && let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, (_, used))| *used)
                .map(|(host, _)| host.clone())
        {
            self.entries.remove(&oldest);
        }
        self.clock += 1;
        self.entries.insert(host, (slot, self.clock));
    }
}

#[cfg(feature = "bench-internals")]
pub fn hostname_matcher(raw: &str) -> impl Fn(&str, u16, bool) -> bool {
    let list = MitmHostList::parse(raw);
    move |host, port, sniffed| list.matches_inner(host, port, sniffed)
}

impl MitmHostList {
    fn parse(raw: &str) -> Self {
        let mut entries = raw
            .split(',')
            .filter_map(|token| {
                let parsed = HostListEntry::parse(token)?;
                Some(MitmHostEntry {
                    exclude: parsed.exclude,
                    port: parsed.port,
                    matcher: MitmHostMatcher::from_host_list(&parsed),
                })
            })
            .collect::<Vec<_>>();
        let mut by_port = HashMap::<Option<u16>, DomainIndex>::new();
        if entries.len() >= 32 {
            entries.retain(|entry| {
                let MitmHostMatcher::Wildcard(pattern) = &entry.matcher else {
                    return true;
                };
                let Some(key) = pattern.key() else {
                    return true;
                };
                // DomainIndex returns the lowest rank. An exclusion (0)
                // always beats an inclusion (1), regardless of list order.
                by_port
                    .entry(entry.port)
                    .or_default()
                    .insert(key, usize::from(!entry.exclude));
                false
            });
            for index in by_port.values_mut() {
                index.shrink_to_fit();
            }
            entries.shrink_to_fit();
        }
        Self { by_port, entries }
    }

    fn matches(&self, host: &str, port: u16) -> bool {
        self.matches_inner(host, port, false)
    }

    fn matches_sni(&self, host: &str, dest_port: u16) -> bool {
        self.matches_inner(host, dest_port, true)
    }

    fn matches_inner(&self, host: &str, port: u16, sniffed_sni: bool) -> bool {
        let mut included = false;
        if !self.by_port.is_empty() {
            let trimmed = host.trim().trim_end_matches('.');
            let lowercase = trimmed
                .bytes()
                .any(|b| b.is_ascii_uppercase())
                .then(|| trimmed.to_ascii_lowercase());
            let normalized = lowercase.as_deref().unwrap_or(trimmed);
            for scope in [None, Some(0), Some(port)] {
                if scope.is_none() && !sniffed_sni && port != 443 {
                    continue;
                }
                if let Some(rank) = self
                    .by_port
                    .get(&scope)
                    .and_then(|index| index.first_match(normalized))
                {
                    if rank == 0 {
                        return false;
                    }
                    included = true;
                }
            }
        }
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
        self.entries.is_empty() && self.by_port.is_empty()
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

#[derive(serde::Serialize, serde::Deserialize)]
pub struct MitmCaMaterial {
    pub encoded: String,
    pub password: String,
}

impl std::fmt::Debug for MitmCaMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MitmCaMaterial").finish_non_exhaustive()
    }
}

impl MitmRuntime {
    pub(crate) fn public_ca_certificate(&self) -> &[u8] {
        self.ca_certificate.as_ref()
    }

    pub(crate) fn from_profile(profile: &Profile) -> Result<Option<Arc<Self>>> {
        let Some(settings) = MitmProfileSettings::from_profile(profile) else {
            return Ok(None);
        };
        // Preserve validation of every client filter, including declarations
        // superseded by a later one and filters in a disabled section.
        let mut client_source = None;
        for entry in profile
            .first_section("MITM")
            .into_iter()
            .flat_map(|section| &section.entries)
        {
            if let Entry::KeyValue { key, value, .. } = entry
                && key.eq_ignore_ascii_case("client-source-address")
            {
                client_source = Some(ClientSourceList::parse(value)?);
            }
        }
        if !settings.enabled {
            return Ok(None);
        }
        let hostname = settings
            .hostname
            .as_deref()
            .map(MitmHostList::parse)
            .unwrap_or_default();
        if hostname.is_empty() {
            return Ok(None);
        }
        let material = load_mitm_ca_material(profile)
            .context("[MITM] hostname is set but no usable CA certificate is configured")?;
        let (issuer, ca_certificate) = issuer_from_material(&material)?;
        let leaf_key = KeyPair::generate().context("generate shared MITM leaf keypair")?;
        let leaf_key_der = leaf_key.serialize_der();
        let server_certificates = load_server_certificates(profile, &settings)?;
        Ok(Some(Arc::new(Self {
            hostname,
            hostname_disabled: settings
                .hostname_disabled
                .as_deref()
                .map(MitmHostList::parse)
                .unwrap_or_default(),
            client_source: client_source.unwrap_or_default(),
            skip_server_cert_verify: settings.skip_server_cert_verify,
            h2: settings.h2,
            auto_quic_block: settings.auto_quic_block,
            issuer,
            ca_certificate,
            leaf_key,
            leaf_key_der,
            server_certificates,
            leaves: Mutex::new(LeafCache::default()),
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

    pub(crate) fn auto_quic_block_enabled(&self) -> bool {
        self.auto_quic_block
    }

    pub(crate) fn should_block_quic(&self, client: IpAddr, host: &str, port: u16) -> bool {
        self.auto_quic_block && self.should_intercept(client, host, port)
    }

    pub(crate) fn should_block_quic_sni(&self, client: IpAddr, host: &str, dest_port: u16) -> bool {
        self.auto_quic_block && self.should_intercept_sni(client, host, dest_port)
    }

    /// Key generation and signing run on the blocking pool. A failed mint
    /// leaves the slot empty, so the next connection tries again.
    pub(crate) async fn server_config(self: &Arc<Self>, host: &str) -> Result<Arc<ServerConfig>> {
        let key = host.trim().trim_end_matches('.').to_ascii_lowercase();
        let slot = self
            .leaves
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .slot(&key);
        let config = slot
            .get_or_try_init(|| {
                let runtime = Arc::clone(self);
                async move {
                    tokio::task::spawn_blocking(move || {
                        runtime.mint_server_config(&key).map(Arc::new)
                    })
                    .await
                    .context("MITM leaf certificate task")?
                }
            })
            .await?;
        Ok(Arc::clone(config))
    }

    /// A configured `server-certificates` identity for the host, or a leaf
    /// minted by the MITM CA.
    fn server_identity(
        &self,
        host: &str,
    ) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
        match self
            .server_certificates
            .iter()
            .find(|certificate| certificate.hostname.is_match(host))
        {
            Some(certificate) => Ok((certificate.chain.clone(), certificate.key.clone_key())),
            None => self.mint_leaf(host),
        }
    }

    fn mint_server_config(&self, host: &str) -> Result<ServerConfig> {
        let (chain, private_key) = self.server_identity(host)?;
        let mut config =
            ServerConfig::builder_with_provider(spike_transport::stream_tls_provider())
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

    /// `CertificateParams::new` already turns the host into one DNS or IP SAN.
    fn mint_leaf(
        &self,
        host: &str,
    ) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
        let mut params = CertificateParams::new(vec![host.to_string()])?;
        // Each leaf signed by the same CA under the shared leaf key MUST have
        // its own unique positive RFC 5280 serial number (otherwise NSS/Firefox
        // rejects subsequent hosts with SEC_ERROR_REUSED_ISSUER_AND_SERIAL).
        let mut serial = [0_u8; 20];
        rand::fill(&mut serial);
        serial[0] &= 0x7f;
        if serial.iter().all(|&byte| byte == 0) {
            serial[19] = 1;
        }
        params.serial_number = Some(rcgen::SerialNumber::from_slice(&serial));
        params.distinguished_name = DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, host);
        let certificate = params.signed_by(&self.leaf_key, &self.issuer)?;
        let chain = vec![
            CertificateDer::from(certificate.der().to_vec()),
            self.ca_certificate.clone(),
        ];
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.leaf_key_der.clone()));
        Ok((chain, private_key))
    }
}

/// Resolve private CA material using the same precedence as the data plane.
/// The result must never be logged or exposed through public control responses.
pub fn load_mitm_ca_material(profile: &Profile) -> Result<MitmCaMaterial> {
    let settings =
        MitmProfileSettings::from_profile(profile).context("a [MITM] section is required")?;
    if let Some(name) = settings.ca_keystore_name {
        return keystore_source(profile, name.trim());
    }
    let encoded = settings
        .ca_p12
        .filter(|value| !value.trim().is_empty())
        .context("[MITM] requires ca-p12 or ca-keystore-name")?;
    let password = settings
        .ca_passphrase
        .filter(|value| !value.is_empty())
        .context("[MITM] ca-passphrase must not be empty")?;
    Ok(MitmCaMaterial { encoded, password })
}

/// Lifetime of a generated CA; leaves are minted per connection, so only the
/// root needs to last.
const GENERATED_CA_DAYS: i64 = 3650;

/// Generated CAs use RSA-2048, the key type clients most widely accept for an
/// installed root. Leaves minted per connection keep the default key type.
const GENERATED_CA_RSA_BITS: usize = 2048;

fn generated_ca_key() -> Result<KeyPair> {
    use rsa::pkcs8::EncodePrivateKey as _;
    let key = rsa::PrivateKey::new(&mut rand::rng(), GENERATED_CA_RSA_BITS)
        .context("generate the CA key")?;
    let der = key.to_pkcs8_der().context("encode the CA key")?;
    KeyPair::from_pkcs8_der_and_sign_algo(
        &PrivatePkcs8KeyDer::from(der.as_bytes()),
        &rcgen::PKCS_RSA_SHA256,
    )
    .context("load the generated CA key")
}

/// A new self-signed CA in the `ca-p12` / `ca-passphrase` form, for hosts
/// without a system tool to create one.
pub fn generate_mitm_ca() -> Result<MitmCaMaterial> {
    let name = format!("Spike Generated CA {:08X}", rand::random::<u32>());
    let mut params = CertificateParams::new(Vec::new())?;
    params.distinguished_name = DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, name.as_str());
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::DigitalSignature,
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    // Start a day early so a client with a slow clock accepts it at once.
    let today = jiff::Timestamp::now()
        .to_zoned_datetime(jiff::tz::TimeZone::UTC)
        .date();
    let date = |days| -> Result<_> {
        let day = today.checked_add(jiff::Span::new().days(days))?;
        Ok(rcgen::date_time_ymd(
            i32::from(day.year()),
            day.month() as u8,
            day.day() as u8,
        ))
    };
    params.not_before = date(-1)?;
    params.not_after = date(GENERATED_CA_DAYS)?;
    let key = generated_ca_key()?;
    let certificate = params.self_signed(&key)?;
    let chain = p12_keystore::PrivateKeyChain::new(
        name.as_str(),
        p12_keystore::PrivateKey::from_der(&key.serialize_der())
            .context("encode the generated CA key")?,
        [p12_keystore::Certificate::from_der(certificate.der())
            .context("encode the generated CA certificate")?],
    );
    let mut store = KeyStore::new();
    store.add_entry(&name, KeyStoreEntry::PrivateKeyChain(chain));
    let password = hex::encode(rand::random::<[u8; 16]>());
    let archive = store
        .writer(&password)
        .write()
        .context("encode the generated CA PKCS#12")?;
    Ok(MitmCaMaterial {
        encoded: base64::engine::general_purpose::STANDARD.encode(archive),
        password,
    })
}

/// The public half of a CA, as a host needs it to install or look up trust.
#[derive(Debug, serde::Serialize)]
pub struct MitmCaCertificate {
    pub common_name: String,
    /// DER, base64.
    pub certificate: String,
    /// Uppercase hex SHA-1, the thumbprint Windows certificate stores use.
    pub sha1: String,
    pub sha256: String,
    /// Unix seconds.
    pub not_before: i64,
    pub not_after: i64,
}

/// Validates CA material exactly as the data plane loads it and describes
/// its certificate.
pub fn inspect_mitm_ca(material: &MitmCaMaterial) -> Result<MitmCaCertificate> {
    let (_, der) = issuer_from_material(material)?;
    let (_, certificate) = x509_parser::parse_x509_certificate(der.as_ref())
        .map_err(|error| anyhow::anyhow!("[MITM] CA certificate is invalid: {error}"))?;
    let common_name = certificate
        .subject()
        .iter_common_name()
        .next()
        .and_then(|name| name.as_str().ok())
        .unwrap_or_default()
        .to_owned();
    let validity = certificate.validity();
    Ok(MitmCaCertificate {
        common_name,
        certificate: base64::engine::general_purpose::STANDARD.encode(der.as_ref()),
        sha1: hex::encode_upper(sha1::Sha1::digest(der.as_ref())),
        sha256: hex::encode_upper(sha2::Sha256::digest(der.as_ref())),
        not_before: validity.not_before.timestamp(),
        not_after: validity.not_after.timestamp(),
    })
}

/// Loads every `server-certificates` entry up front so a missing item or an
/// unusable archive fails the profile instead of a later handshake.
fn load_server_certificates(
    profile: &Profile,
    settings: &MitmProfileSettings,
) -> Result<Vec<MitmServerCertificate>> {
    let Some(value) = settings.server_certificates.as_deref() else {
        return Ok(Vec::new());
    };
    crate::profile::parse_mitm_server_certificates(value)
        .map_err(anyhow::Error::msg)?
        .into_iter()
        .map(|entry| {
            let context = || {
                format!(
                    "[MITM] server-certificates for `{}` needs a usable PKCS#12 Keystore item",
                    entry.hostname
                )
            };
            let (encoded, password) =
                crate::profile::resolve_mitm_keystore_material(profile, &entry.item)
                    .map_err(anyhow::Error::msg)
                    .with_context(context)?;
            let (chain, key) = server_identity_from_material(&MitmCaMaterial { encoded, password })
                .with_context(context)?;
            // Reject a key that does not belong to the leaf now, not per handshake.
            ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?
                .with_no_client_auth()
                .with_single_cert(chain.clone(), key.clone_key())
                .with_context(context)?;
            Ok(MitmServerCertificate {
                hostname: DomainWildcardPattern::new(&entry.hostname),
                chain,
                key,
            })
        })
        .collect()
}

fn server_identity_from_material(
    material: &MitmCaMaterial,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(material.encoded.trim())
        .context("base64 data is invalid")?;
    let keystore = KeyStore::from_pkcs12(&bytes, &material.password, Pkcs12ImportPolicy::Strict)
        .context("PKCS#12 data or passphrase is invalid")?;
    let mut chains = keystore.entries().filter_map(|(_, entry)| match entry {
        KeyStoreEntry::PrivateKeyChain(chain) => Some(chain),
        _ => None,
    });
    let chain = chains.next().context("PKCS#12 contains no private key")?;
    ensure!(
        chains.next().is_none(),
        "PKCS#12 contains multiple private keys"
    );
    ensure!(!chain.certs().is_empty(), "PKCS#12 contains no certificate");
    let certificates = chain
        .certs()
        .iter()
        .map(|certificate| CertificateDer::from(certificate.as_der().to_vec()))
        .collect();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(chain.key().as_der().to_vec()));
    Ok((certificates, key))
}

fn keystore_source(profile: &Profile, name: &str) -> Result<MitmCaMaterial> {
    let (encoded, password) = crate::profile::resolve_mitm_keystore_material(profile, name)
        .map_err(anyhow::Error::msg)?;
    Ok(MitmCaMaterial { encoded, password })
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

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn generated_ca_loads_like_profile_material_and_signs_leaves() {
        let material = generate_mitm_ca().unwrap();
        let certificate = inspect_mitm_ca(&material).unwrap();
        assert!(certificate.common_name.starts_with("Spike Generated CA "));
        assert_eq!(certificate.sha1.len(), 40);
        assert_eq!(certificate.sha256.len(), 64);
        let lifetime = certificate.not_after - certificate.not_before;
        assert!(
            (GENERATED_CA_DAYS * 86_400..=(GENERATED_CA_DAYS + 2) * 86_400).contains(&lifetime)
        );
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(&material.encoded)
            .unwrap();
        let keystore =
            KeyStore::from_pkcs12(&bytes, &material.password, Pkcs12ImportPolicy::Strict).unwrap();
        let key = keystore
            .entries()
            .find_map(|(_, entry)| match entry {
                KeyStoreEntry::PrivateKeyChain(chain) => Some(chain.key().as_der().to_vec()),
                _ => None,
            })
            .unwrap();
        use rsa::pkcs8::DecodePrivateKey as _;
        use rsa::traits::PublicKeyParts as _;
        let key = rsa::PrivateKey::from_pkcs8_der(&key).expect("an RSA CA key");
        assert_eq!(key.size() * 8, GENERATED_CA_RSA_BITS);

        let (issuer, _) = issuer_from_material(&material).unwrap();
        let mut leaf = CertificateParams::new(vec!["example.test".into()]).unwrap();
        leaf.distinguished_name = DistinguishedName::new();
        leaf.signed_by(&KeyPair::generate().unwrap(), &issuer)
            .unwrap();

        let wrong = MitmCaMaterial {
            encoded: material.encoded.clone(),
            password: "mock-pass".into(),
        };
        assert!(inspect_mitm_ca(&wrong).is_err());
        assert_ne!(generate_mitm_ca().unwrap().password, material.password);
    }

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
    fn indexed_hostnames_match_linear_decisions_for_ports_exclusions_and_special_entries() {
        let filler = (0..64)
            .map(|id| format!("mock-{id}.example.test"))
            .collect::<Vec<_>>()
            .join(",");
        let names = MitmHostList::parse(&filler);
        assert!(names.entries.is_empty());
        assert!(!names.is_empty());
        assert!(names.matches(" MOCK-1.EXAMPLE.TEST. ", 443));
        assert!(!names.matches("mock-1.example.test", 80));
        assert!(names.matches_sni("mock-1.example.test", 80));
        assert!(MitmHostList::parse("").is_empty());

        for raw in [
            "*.example.test, -deny.example.test, -api.example.test:8443",
            "-*.example.test, api.example.test:0, example.test:80",
            "api.example.test:443, -api.example.test:443, *.example.test:0",
            "-api.example.test:0, api.example.test, *.example.test:8443",
            "*, -deny.example.test, -blocked.*:443, -<ipv6-address>",
            "a?i.example.test:0, -*.sub.example.test, <simple-hostname>",
            "*.example.test:8443, -[ad]*.example.test:0, 192.0.2.0/24",
            "*.例.example.test, [2001:db8::1]:443, <ipv4-address>:0",
        ] {
            let linear = MitmHostList::parse(raw);
            let indexed = MitmHostList::parse(&format!("{raw},{filler}"));
            assert!(linear.by_port.is_empty() && !indexed.by_port.is_empty());
            for host in [
                "example.test",
                "api.example.test",
                " API.Example.Test.. ",
                "deny.example.test",
                "blocked.example.test",
                "api.sub.example.test",
                "api.例.example.test",
                "mock-host",
                "192.0.2.1",
                "2001:db8::1",
            ] {
                for port in [0, 80, 443, 8443] {
                    for sniffed in [false, true] {
                        assert_eq!(
                            indexed.matches_inner(host, port, sniffed),
                            linear.matches_inner(host, port, sniffed),
                            "{raw} {host} {port} {sniffed}",
                        );
                    }
                }
            }
        }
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

    pub(crate) fn sample_runtime(hostname: &str, auto_quic_block: bool) -> Arc<MitmRuntime> {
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

    fn leaf_p12(host: &str) -> (String, Vec<u8>) {
        let key = KeyPair::generate().unwrap();
        let certificate = CertificateParams::new(vec![host.to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let chain = p12_keystore::PrivateKeyChain::new(
            "leaf",
            p12_keystore::PrivateKey::from_der(&key.serialize_der()).unwrap(),
            [p12_keystore::Certificate::from_der(certificate.der()).unwrap()],
        );
        let mut store = KeyStore::new();
        store.add_entry("leaf", KeyStoreEntry::PrivateKeyChain(chain));
        (
            base64::engine::general_purpose::STANDARD
                .encode(store.writer("mock-pass").write().unwrap()),
            certificate.der().to_vec(),
        )
    }

    #[tokio::test]
    async fn server_certificates_replace_minted_leaves_for_listed_hosts() {
        let ca = test_p12();
        let (leaf, leaf_der) = leaf_p12("pinned.example.test");
        let profile = |server_certificates: &str| {
            crate::profile::parse_str(
                &format!(
                    "[MITM]\nhostname = *.example.test\nca-p12 = {ca}\nca-passphrase = mock-secret\n\
                     server-certificates = {server_certificates}\n\
                     [Keystore]\nPinned Leaf = type=p12, base64={leaf}, password=mock-pass\n"
                ),
                &crate::profile::ParseOptions::default(),
            )
            .unwrap()
        };
        let runtime = MitmRuntime::from_profile(&profile("PINNED.example.test:pinned leaf"))
            .unwrap()
            .unwrap();
        let (chain, _) = runtime.server_identity("pinned.example.test").unwrap();
        assert_eq!(chain, vec![CertificateDer::from(leaf_der.clone())]);
        let (minted, _) = runtime.server_identity("other.example.test").unwrap();
        assert_eq!(minted.len(), 2);
        assert_eq!(minted[1], runtime.ca_certificate);
        runtime.server_config("pinned.example.test").await.unwrap();

        let wildcard = MitmRuntime::from_profile(&profile("*.example.test:Pinned Leaf"))
            .unwrap()
            .unwrap();
        assert_eq!(
            wildcard.server_identity("any.example.test").unwrap().0[0].as_ref(),
            leaf_der.as_slice()
        );
        for invalid in ["pinned.example.test:Missing", "pinned.example.test"] {
            assert!(
                MitmRuntime::from_profile(&profile(invalid)).is_err(),
                "{invalid}"
            );
        }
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
    fn minted_leaf_carries_exactly_one_subject_alt_name() {
        // A SAN GeneralName is a context tag, 0x82 for DNS or 0x87 for IP,
        // followed by its length and raw bytes; the CN uses another tag.
        fn occurrences(der: &[u8], tag: u8, value: &[u8]) -> usize {
            let mut needle = vec![tag, u8::try_from(value.len()).unwrap()];
            needle.extend_from_slice(value);
            der.windows(needle.len())
                .filter(|window| *window == needle)
                .count()
        }
        let runtime = sample_runtime("*", false);
        let v4: IpAddr = "192.0.2.10".parse().unwrap();
        let v6: IpAddr = "2001:db8::10".parse().unwrap();
        let ip_bytes = |ip: IpAddr| match ip {
            IpAddr::V4(ip) => ip.octets().to_vec(),
            IpAddr::V6(ip) => ip.octets().to_vec(),
        };
        for (host, tag, value) in [
            ("app.example.test", 0x82, b"app.example.test".to_vec()),
            ("192.0.2.10", 0x87, ip_bytes(v4)),
            ("2001:db8::10", 0x87, ip_bytes(v6)),
        ] {
            let (chain, _) = runtime.mint_leaf(host).unwrap();
            assert_eq!(occurrences(&chain[0], tag, &value), 1, "{host}");
        }
    }

    #[test]
    fn full_leaf_cache_evicts_only_the_least_recently_used_host() {
        let mut cache = LeafCache::default();
        let slots: Vec<_> = (0..MAX_LEAF_CERTS)
            .map(|index| cache.slot(&format!("host-{index}.example.test")))
            .collect();
        assert!(Arc::ptr_eq(&cache.slot("host-0.example.test"), &slots[0]));
        cache.slot("new.example.test");
        assert_eq!(cache.entries.len(), MAX_LEAF_CERTS);
        assert!(cache.entries.contains_key("host-0.example.test"));
        assert!(!cache.entries.contains_key("host-1.example.test"));
        assert!(cache.entries.contains_key("new.example.test"));
    }

    #[tokio::test]
    async fn concurrent_connections_to_a_new_host_share_one_leaf() {
        let runtime = sample_runtime("*", false);
        let configs = futures_util::future::try_join_all(
            ["App.example.test", "app.example.test.", "app.example.test"]
                .map(|host| runtime.server_config(host)),
        )
        .await
        .unwrap();
        assert!(
            configs
                .iter()
                .all(|config| Arc::ptr_eq(config, &configs[0]))
        );
        let other = runtime.server_config("other.example.test").await.unwrap();
        assert!(!Arc::ptr_eq(&other, &configs[0]));
    }

    #[test]
    fn superseded_client_filter_errors_still_reject_disabled_sections() {
        let profile = crate::profile::parse_str(
            "[MITM]\nenabled = false\nclient-source-address = invalid\nclient-source-address = 192.0.2.1\n",
            &crate::profile::ParseOptions::default(),
        ).unwrap();
        assert!(MitmRuntime::from_profile(&profile).is_err());
    }

    #[test]
    fn minted_leaves_for_distinct_hosts_have_unique_serial_numbers() {
        let runtime = sample_runtime("*", false);
        let (certs_a, _) = runtime.mint_leaf("alpha.example.test").unwrap();
        let (certs_b, _) = runtime.mint_leaf("beta.example.test").unwrap();
        let (_, cert_a) = x509_parser::parse_x509_certificate(certs_a[0].as_ref()).unwrap();
        let (_, cert_b) = x509_parser::parse_x509_certificate(certs_b[0].as_ref()).unwrap();
        assert_ne!(
            cert_a.raw_serial(),
            cert_b.raw_serial(),
            "minted leaves sharing a key pair under the same CA must have unique RFC 5280 serials"
        );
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
