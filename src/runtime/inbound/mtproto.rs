//! Surge `[MTProto]` inbound: Telegram MTProxy server.
//!
//! Behaviour is aligned with the official Surge manual:
//! <https://manual.nssurge.com/others/mtproto.html>
//!
//! Wire format follows Telegram MTProxy transport obfuscation
//! (AES-256-CTR + 64-byte init). See also:
//! - <https://core.telegram.org/mtproto/mtproto-transports>
//! - Open references: alexbers/mtprotoproxy, telemt/telemt

use crate::profile::{Entry, Profile};
use crate::runtime::general::GeneralSettings;
use crate::runtime::geoip::GeoDb;
use crate::runtime::group::PolicyEngine;
use crate::runtime::inbound::{self, ConnectionActivity};
use crate::runtime::outbound::ResolvedAddresses;
use crate::runtime::router::{RequestMeta, Router};
use crate::runtime::stats::{ConnectionLog, format_error_chain};
use aes::Aes256;
use anyhow::{Context, Result, bail};
use bytes::Bytes;
use cipher::{KeyIvInit, StreamCipher};
use ctr::Ctr128BE;
use http_body_util::{BodyExt, Full};
use hyper::Request;
use hyper_util::rt::TokioIo;
use rand::Rng;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tracing::{debug, info, warn};

const HANDSHAKE_LEN: usize = 64;
const SKIP_LEN: usize = 8;
const PREKEY_LEN: usize = 32;
const IV_LEN: usize = 16;
const PROTO_TAG_POS: usize = 56;
const DC_IDX_POS: usize = 60;

const PROTO_ABRIDGED: [u8; 4] = [0xef, 0xef, 0xef, 0xef];
const PROTO_INTERMEDIATE: [u8; 4] = [0xee, 0xee, 0xee, 0xee];
const PROTO_SECURE: [u8; 4] = [0xdd, 0xdd, 0xdd, 0xdd];

/// Telegram `dcOption` flags (Surge §7).
const FLAG_IPV6: u32 = 1;
const FLAG_MEDIA_ONLY: u32 = 2;
const FLAG_TCPO_ONLY: u32 = 4;
// FLAG_CDN = 8 — not filtered by Surge doc for raw relay
const FLAG_STATIC: u32 = 16;
// FLAG_THIS_PORT_ONLY = 32
const FLAG_SECRET: u32 = 1024;

const DEFAULT_DC_CONFIG_URL: &str = "https://raw.githubusercontent.com/surge-networks/MTProtoDCConfigGenerator/refs/heads/main/mtproto-dc-config.json";

/// Surge refreshes the persistent mapping when older than 30 days.
const DC_CACHE_MAX_AGE: Duration = Duration::from_secs(30 * 24 * 60 * 60);
const DC_CONFIG_MAX_BYTES: usize = 256 * 1024;

// ---------------------------------------------------------------------------
// Config (Surge §3)
// ---------------------------------------------------------------------------

/// Parsed `[MTProto]` section — only one listener per profile (Surge).
#[derive(Debug, Clone)]
pub struct MtprotoConfig {
    pub interface: String,
    pub port: u16,
    /// 16-byte shared secret (`dd`/`ee` prefix stripped for crypto).
    pub secret: [u8; 16],
    /// Original secret string (Telegram clients need the exact form, including `dd`).
    pub secret_hex: String,
    /// When true, **only** IPv6 DC endpoints are selected (Surge §3.4).
    pub ipv6: bool,
    pub dc_config_url: String,
}

impl MtprotoConfig {
    pub fn from_profile_with_port(
        profile: &Profile,
        port_override: Option<u16>,
    ) -> Result<Option<Self>> {
        // Like the Wi-Fi port overrides, the startup port applies only to
        // profiles that configure the listener.
        let Some(section) = profile.first_section("MTProto") else {
            return Ok(None);
        };
        let mut interface = None;
        let mut port = None;
        let mut secret_raw = None;
        let mut ipv6 = false;
        let mut dc_config_url = DEFAULT_DC_CONFIG_URL.to_string();

        for entry in &section.entries {
            let Entry::KeyValue { key, value, .. } = entry else {
                continue;
            };
            let v = value.trim();
            match key.to_ascii_lowercase().as_str() {
                "interface" => interface = Some(v.to_string()),
                "port" => port = Some(v.to_string()),
                "secret" => secret_raw = Some(v.to_string()),
                "ipv6" => {
                    ipv6 = matches!(v.to_ascii_lowercase().as_str(), "true" | "1" | "yes" | "on");
                }
                "dc-config-url" if !v.is_empty() => dc_config_url = v.to_string(),
                _ => {}
            }
        }

        let interface = interface.context("[MTProto] missing interface")?;
        let port = match port_override {
            Some(port) => port,
            None => {
                let value = port.context("[MTProto] missing port")?;
                value
                    .parse::<u16>()
                    .with_context(|| format!("MTProto port `{value}`"))?
            }
        };
        if port == 0 {
            bail!("[MTProto] port must be 1–65535");
        }
        let secret_hex = secret_raw.context("[MTProto] missing secret")?;
        let secret = parse_secret(&secret_hex)?;

        Ok(Some(Self {
            interface,
            port,
            secret,
            secret_hex,
            ipv6,
            dc_config_url,
        }))
    }

    pub fn listen_addr(&self) -> Result<SocketAddr> {
        // Surge iOS rewrites 0.0.0.0 → 127.0.0.1; on Linux headless we accept 0.0.0.0.
        if self.interface == "*" || self.interface.eq_ignore_ascii_case("any") {
            return Ok(SocketAddr::from(([0, 0, 0, 0], self.port)));
        }
        format!("{}:{}", self.interface, self.port)
            .parse()
            .with_context(|| {
                format!(
                    "invalid MTProto listen address {}:{}",
                    self.interface, self.port
                )
            })
    }
}

/// Parse Surge/Telegram secret forms (Surge §3.3):
/// - 32 hex chars → 16 bytes
/// - `dd` + 32 hex (padded intermediate) → last 16 bytes for crypto; keep prefix in Telegram
/// - `ee…` Fake-TLS → **not supported**
pub fn parse_secret(raw: &str) -> Result<[u8; 16]> {
    let s = raw.trim().to_ascii_lowercase();
    if s.starts_with("ee") {
        bail!("MTProto Fake-TLS secrets (ee…) are not supported (matches Surge)");
    }
    let hex = if let Some(rest) = s.strip_prefix("dd") {
        if rest.len() != 32 {
            bail!("MTProto dd-secret needs 32 hex chars after dd");
        }
        rest
    } else if s.len() == 32 {
        s.as_str()
    } else {
        bail!(
            "MTProto secret must be 32 hex chars (or dd + 32 hex); got len {}",
            s.len()
        );
    };
    let bytes = hex::decode(hex).context("MTProto secret is not valid hex")?;
    if bytes.len() != 16 {
        bail!("MTProto secret must decode to 16 bytes");
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(&bytes);
    Ok(out)
}

// ---------------------------------------------------------------------------
// DC map (Surge §5–§7)
// ---------------------------------------------------------------------------

/// One DC endpoint option from Surge-style JSON.
#[derive(Debug, Clone)]
pub struct DcEndpoint {
    pub id: i16,
    pub ip: IpAddr,
    pub port: u16,
    pub flags: u32,
    /// Base64 per-endpoint secret; endpoints with this are not selected for raw relay.
    pub has_secret: bool,
}

impl DcEndpoint {
    fn addr(&self) -> SocketAddr {
        SocketAddr::new(self.ip, self.port)
    }

    fn is_ipv6(&self) -> bool {
        self.ip.is_ipv6() || self.flags & FLAG_IPV6 != 0
    }

    fn is_media_only(&self) -> bool {
        self.flags & FLAG_MEDIA_ONLY != 0
    }

    fn is_static(&self) -> bool {
        self.flags & FLAG_STATIC != 0
    }

    /// Surge §5 step 1: exclude unsupported transports.
    fn is_raw_relay_candidate(&self) -> bool {
        if self.flags & FLAG_TCPO_ONLY != 0 {
            return false;
        }
        if self.flags & FLAG_SECRET != 0 || self.has_secret {
            return false;
        }
        true
    }
}

/// Selected endpoint plus display metadata (Surge §8 request records).
#[derive(Debug, Clone)]
pub struct SelectedEndpoint {
    pub addr: SocketAddr,
    /// Absolute production DC id (1–5…).
    pub dc_id: i16,
    pub media: bool,
    pub ipv6: bool,
    pub is_static: bool,
}

impl SelectedEndpoint {
    /// e.g. `149.154.167.41:443 (Telegram DC 2 Static)`
    pub fn display_target(&self) -> String {
        let mut parts = Vec::new();
        if self.media {
            parts.push("Media");
        }
        if self.ipv6 {
            parts.push("IPv6");
        }
        if self.is_static {
            parts.push("Static");
        }
        if parts.is_empty() {
            format!("{} (Telegram DC {})", self.addr, self.dc_id)
        } else {
            format!(
                "{} (Telegram DC {} {})",
                self.addr,
                self.dc_id,
                parts.join(" ")
            )
        }
    }

    pub fn connection_note(&self, signed_dc: i16) -> String {
        let kind = if signed_dc < 0 { "media" } else { "general" };
        format!(
            "Incoming proxy protocol: MTProto, DC ID: {} ({}), mapped address: {}",
            signed_dc.unsigned_abs(),
            kind,
            self.addr
        )
    }
}

/// DC map: client signed DC id → ordered production endpoints.
#[derive(Debug, Clone)]
pub struct DcMap {
    pub endpoints: Vec<DcEndpoint>,
}

impl Default for DcMap {
    fn default() -> Self {
        Self {
            endpoints: builtin_dc_endpoints(),
        }
    }
}

impl DcMap {
    pub fn from_json(text: &str) -> Result<Self> {
        if text.len() > DC_CONFIG_MAX_BYTES {
            bail!("DC config larger than 256 KiB");
        }
        let v: serde_json::Value = serde_json::from_str(text).context("parse DC config JSON")?;
        // Surge §7: version must be 1
        let version = v.get("version").and_then(|x| x.as_u64()).unwrap_or(0);
        if version != 1 {
            bail!("DC config version must be 1 (got {version})");
        }
        let options = v
            .get("options")
            .and_then(|o| o.as_array())
            .context("DC config missing options[]")?;
        let mut endpoints = Vec::new();
        for opt in options {
            let id = opt.get("id").and_then(|x| x.as_i64()).unwrap_or(0) as i16;
            if id <= 0 {
                continue;
            }
            let port = match opt.get("port").and_then(|x| x.as_u64()) {
                Some(p) if (1..=65535).contains(&p) => p as u16,
                _ => continue,
            };
            let flags = opt.get("flags").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
            let Some(ip_s) = opt.get("ip").and_then(|x| x.as_str()) else {
                continue;
            };
            let Ok(ip) = ip_s.parse::<IpAddr>() else {
                continue;
            };
            let has_secret = opt
                .get("secret")
                .and_then(|x| x.as_str())
                .is_some_and(|s| !s.is_empty());
            endpoints.push(DcEndpoint {
                id,
                ip,
                port,
                flags,
                has_secret,
            });
        }
        if endpoints.is_empty() {
            bail!("DC config has no usable endpoints");
        }
        Ok(Self { endpoints })
    }

    /// Build ordered candidate list for a signed DC id (Surge §5 steps 1–6).
    /// Does **not** apply failure marks (caller filters).
    pub fn candidates(&self, signed_dc: i16, prefer_ipv6: bool) -> Vec<SelectedEndpoint> {
        let media_request = signed_dc < 0;
        let mut dc_id = signed_dc.unsigned_abs() as i16;
        // Test servers: id + 10000 in the wire encoding
        if dc_id >= 10000 {
            dc_id -= 10000;
        }
        if dc_id == 0 {
            return Vec::new();
        }

        // Preserve config order while filtering.
        let raw: Vec<&DcEndpoint> = self
            .endpoints
            .iter()
            .filter(|e| e.id == dc_id && e.is_raw_relay_candidate())
            .collect();
        if raw.is_empty() {
            return Vec::new();
        }

        // §5.2–3: general excludes media-only; media prefers media-only when available.
        let after_media: Vec<&DcEndpoint> = if media_request {
            let media_only: Vec<_> = raw.iter().copied().filter(|e| e.is_media_only()).collect();
            if media_only.is_empty() {
                raw
            } else {
                media_only
            }
        } else {
            raw.into_iter().filter(|e| !e.is_media_only()).collect()
        };

        // §5.5: only IPv4 by default, or only IPv6 when ipv6=true — no cross-family fallback.
        let after_family: Vec<&DcEndpoint> = after_media
            .into_iter()
            .filter(|e| e.is_ipv6() == prefer_ipv6)
            .collect();
        if after_family.is_empty() {
            return Vec::new();
        }

        // §5.4 + §5.6: prefer static, then remaining, keep relative order.
        let mut statics: Vec<&DcEndpoint> = after_family
            .iter()
            .copied()
            .filter(|e| e.is_static())
            .collect();
        let mut rest: Vec<&DcEndpoint> = after_family
            .iter()
            .copied()
            .filter(|e| !e.is_static())
            .collect();
        statics.append(&mut rest);

        statics
            .into_iter()
            .map(|e| SelectedEndpoint {
                addr: e.addr(),
                dc_id,
                media: media_request,
                ipv6: e.is_ipv6(),
                is_static: e.is_static(),
            })
            .collect()
    }
}

fn builtin_dc_endpoints() -> Vec<DcEndpoint> {
    // Bundled production-ish snapshot (Surge ships a help.getConfig snapshot).
    // flags: 1=ipv6, 2=media-only, 16=static.
    vec![
        ep(1, "149.154.175.50", 443, 16),
        ep(1, "149.154.175.54", 443, 0),
        ep(1, "2001:b28:f23d:f001::a", 443, 1 | 16),
        ep(2, "149.154.167.51", 443, 16),
        ep(2, "149.154.167.41", 443, 16),
        ep(2, "149.154.167.41", 443, 0),
        ep(2, "2001:67c:4e8:f002::a", 443, 1 | 16),
        ep(2, "149.154.167.222", 443, 2),
        ep(2, "2001:67c:4e8:f002::b", 443, 1 | 2),
        ep(3, "149.154.175.100", 443, 16),
        ep(3, "2001:b28:f23d:f003::a", 443, 1 | 16),
        ep(4, "149.154.167.91", 443, 16),
        ep(4, "149.154.167.92", 443, 0),
        ep(4, "2001:67c:4e8:f004::a", 443, 1 | 16),
        ep(4, "149.154.165.111", 443, 2),
        ep(4, "2001:67c:4e8:f004::b", 443, 1 | 2),
        ep(5, "91.108.56.112", 443, 16),
        ep(5, "91.108.56.191", 443, 0),
        ep(5, "2001:b28:f23f:f005::a", 443, 1 | 16),
    ]
}

fn ep(id: i16, ip: &str, port: u16, flags: u32) -> DcEndpoint {
    DcEndpoint {
        id,
        ip: ip.parse().expect("builtin DC IP"),
        port,
        flags,
        has_secret: false,
    }
}

// ---------------------------------------------------------------------------
// Runtime: cache, failure marks, refresh (Surge §5.7–§6)
// ---------------------------------------------------------------------------

struct FailureMarks {
    /// Per signed DC id → failed SocketAddrs.
    by_dc: HashMap<i16, HashSet<SocketAddr>>,
}

impl FailureMarks {
    fn new() -> Self {
        Self {
            by_dc: HashMap::new(),
        }
    }

    fn mark(&mut self, signed_dc: i16, addr: SocketAddr) {
        self.by_dc.entry(signed_dc).or_default().insert(addr);
    }

    fn clear_dc(&mut self, signed_dc: i16) {
        self.by_dc.remove(&signed_dc);
    }

    fn is_failed(&self, signed_dc: i16, addr: SocketAddr) -> bool {
        self.by_dc
            .get(&signed_dc)
            .is_some_and(|s| s.contains(&addr))
    }
}

/// Routing context so DC updates follow profile rules (Surge `SGHTTPClient` + policy).
#[derive(Clone)]
struct PolicyRouting {
    router: Arc<Router>,
    engine: Arc<PolicyEngine>,
    geoip: Arc<GeoDb>,
}

/// Shared MTProto listener runtime (config + live DC map + failover state).
pub struct MtprotoRuntime {
    pub config: MtprotoConfig,
    dc_map: Mutex<DcMap>,
    failures: Mutex<FailureMarks>,
    cache_path: PathBuf,
    /// The earliest runtime-clock time of the next refresh check; none
    /// until the first check.
    next_cache_refresh_check: Mutex<Option<tokio::time::Instant>>,
    /// Guards against parallel background updates (Surge §6).
    refresh_in_flight: AtomicBool,
    /// Present once the data-plane snapshot is live (required for policy-aware fetch).
    policy: Mutex<Option<PolicyRouting>>,
}

impl MtprotoRuntime {
    /// Load map: persistent cache if present, else bundled snapshot.
    /// Network refresh is kicked only when `policy` is provided and the cache is stale.
    pub async fn load(
        config: MtprotoConfig,
        cache_dir: &Path,
        policy: Option<(Arc<Router>, Arc<PolicyEngine>, Arc<GeoDb>)>,
    ) -> Arc<Self> {
        let cache_path = cache_dir.join("mtproto").join("dc-config.json");
        let map = load_initial_map(&config.dc_config_url, &cache_path).await;
        let policy = policy.map(|(router, engine, geoip)| PolicyRouting {
            router,
            engine,
            geoip,
        });
        let runtime = Arc::new(Self {
            config,
            dc_map: Mutex::new(map),
            failures: Mutex::new(FailureMarks::new()),
            cache_path,
            next_cache_refresh_check: Mutex::new(None),
            refresh_in_flight: AtomicBool::new(false),
            policy: Mutex::new(policy),
        });
        if runtime
            .policy
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_some()
        {
            runtime.maybe_start_refresh();
        }
        runtime
    }

    pub fn listen_addr(&self) -> Result<SocketAddr> {
        self.config.listen_addr()
    }

    fn accept_handshake(&self, buf: &[u8; HANDSHAKE_LEN]) -> Option<ClientHandshake> {
        accept_client_handshake(buf, &self.config.secret)
    }

    /// Pick first eligible endpoint after failure marks (Surge §5.6–§5.8).
    pub fn select_endpoint(&self, signed_dc: i16) -> Option<SelectedEndpoint> {
        let map = self.dc_map.lock().unwrap_or_else(|p| p.into_inner());
        let all = map.candidates(signed_dc, self.config.ipv6);
        drop(map);
        if all.is_empty() {
            return None;
        }

        let mut failures = self.failures.lock().unwrap_or_else(|p| p.into_inner());
        let live: Vec<_> = all
            .iter()
            .filter(|e| !failures.is_failed(signed_dc, e.addr))
            .cloned()
            .collect();
        if live.is_empty() {
            // §5.8: clear marks and start again from the first endpoint.
            failures.clear_dc(signed_dc);
            return all.into_iter().next();
        }
        live.into_iter().next()
    }

    /// Bind the activated snapshot before allowing policy-aware background refresh.
    pub(crate) fn activate_policy(
        self: &Arc<Self>,
        router: Arc<Router>,
        engine: Arc<PolicyEngine>,
        geoip: Arc<GeoDb>,
    ) {
        *self.policy.lock().unwrap_or_else(|p| p.into_inner()) = Some(PolicyRouting {
            router,
            engine,
            geoip,
        });
        self.maybe_start_refresh();
    }

    /// Kick non-blocking DC map refresh if the cache is missing/stale/URL-changed.
    pub fn kick_refresh_if_needed(self: &Arc<Self>) {
        self.maybe_start_refresh();
    }

    pub fn mark_endpoint_failed(&self, signed_dc: i16, addr: SocketAddr) {
        let mut failures = self.failures.lock().unwrap_or_else(|p| p.into_inner());
        failures.mark(signed_dc, addr);
        debug!(dc = signed_dc, %addr, "MTProto endpoint marked failed");
    }

    fn maybe_start_refresh(self: &Arc<Self>) {
        if self
            .policy
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_none()
        {
            return;
        }
        if !claim_cache_refresh_check(&self.next_cache_refresh_check) {
            return;
        }
        if self
            .refresh_in_flight
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }
        let this = Arc::clone(self);
        tokio::spawn(async move {
            if cache_needs_refresh(&this.cache_path, &this.config.dc_config_url).await
                && let Err(e) = this.refresh_once().await
            {
                warn!(error = %e, "MTProto DC config update failed; keeping current configuration");
            }
            this.refresh_in_flight.store(false, Ordering::SeqCst);
        });
    }

    async fn refresh_once(&self) -> Result<()> {
        let url = self.config.dc_config_url.clone();
        let policy = self
            .policy
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
            .context("MTProto DC update requires policy routing context")?;
        let text = fetch_dc_config_via_policy(&url, &policy)
            .await
            .with_context(|| format!("download MTProto DC configuration from {url}"))?;
        let new_map = DcMap::from_json(&text)?;
        // Persist with source marker (Surge uses `_surge_source_url`).
        if let Some(parent) = self.cache_path.parent() {
            let _ = tokio::fs::create_dir_all(parent).await;
        }
        let mut store = serde_json::from_str::<serde_json::Value>(&text)
            .unwrap_or_else(|_| serde_json::json!({}));
        if let Some(obj) = store.as_object_mut() {
            obj.insert(
                "spike_source_url".into(),
                serde_json::Value::String(url.clone()),
            );
            // Accept Surge cache files if copied; write both markers for clarity.
            obj.insert(
                "_surge_source_url".into(),
                serde_json::Value::String(url.clone()),
            );
        }
        let body = serde_json::to_vec_pretty(&store).unwrap_or_else(|_| text.into_bytes());
        tokio::fs::write(&self.cache_path, body)
            .await
            .with_context(|| format!("write {}", self.cache_path.display()))?;
        let count = new_map.endpoints.len();
        *self.dc_map.lock().unwrap_or_else(|p| p.into_inner()) = new_map;
        info!(
            endpoints = count,
            %url,
            "MTProto DC config updated (via profile policy)"
        );
        Ok(())
    }
}

const CACHE_REFRESH_CHECK_INTERVAL: Duration = Duration::from_secs(60);

fn claim_cache_refresh_check(next_check: &Mutex<Option<tokio::time::Instant>>) -> bool {
    let now = tokio::time::Instant::now();
    let mut next_check = next_check
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if next_check.is_some_and(|next| now < next) {
        return false;
    }
    *next_check = Some(now + CACHE_REFRESH_CHECK_INTERVAL);
    true
}

#[cfg(test)]
mod cache_refresh_check_tests {
    use super::{CACHE_REFRESH_CHECK_INTERVAL, claim_cache_refresh_check};
    use std::sync::Mutex;
    use std::time::Duration;

    #[tokio::test(start_paused = true)]
    async fn cache_refresh_check_is_claimed_once_per_interval() {
        let next_check = Mutex::new(None);

        assert!(claim_cache_refresh_check(&next_check));
        tokio::time::advance(Duration::from_millis(1)).await;
        assert!(!claim_cache_refresh_check(&next_check));
        tokio::time::advance(CACHE_REFRESH_CHECK_INTERVAL - Duration::from_millis(1)).await;
        assert!(claim_cache_refresh_check(&next_check));
    }
}

async fn load_initial_map(_url: &str, cache_path: &Path) -> DcMap {
    // 1. Persistent file if valid.
    if let Ok(text) = tokio::fs::read_to_string(cache_path).await
        && let Ok(map) = DcMap::from_json(&text)
    {
        // If URL changed, still load for immediate use; refresh will replace.
        info!(
            endpoints = map.endpoints.len(),
            path = %cache_path.display(),
            "MTProto DC config loaded from cache"
        );
        return map;
    }
    // 2. Bundled snapshot
    info!("MTProto DC config using bundled snapshot");
    DcMap::default()
}

async fn cache_needs_refresh(cache_path: &Path, expected_url: &str) -> bool {
    let Ok(meta) = tokio::fs::metadata(cache_path).await else {
        return true; // no file → update
    };
    // URL change invalidates timestamp (Surge §3.5).
    if let Ok(text) = tokio::fs::read_to_string(cache_path).await
        && let Ok(v) = serde_json::from_str::<serde_json::Value>(&text)
    {
        let src = v
            .get("spike_source_url")
            .or_else(|| v.get("_surge_source_url"))
            .and_then(|x| x.as_str());
        if let Some(src) = src
            && src != expected_url
        {
            return true;
        }
    }
    let Ok(modified) = meta.modified() else {
        return true;
    };
    SystemTime::now()
        .duration_since(modified)
        .map(|age| age > DC_CACHE_MAX_AGE)
        .unwrap_or(true)
}

/// Fetch DC JSON through the profile rule/policy path (Surge §6).
///
/// Mirrors Surge's `SGHTTPClient` + `PolicyName`/`PolicyDescriptor`: match rules
/// for the URL host, dial via `PolicyEngine`, then run HTTP(S) on that stream.
async fn fetch_dc_config_via_policy(url: &str, policy: &PolicyRouting) -> Result<String> {
    let parsed = reqwest::Url::parse(url).context("parse dc-config-url")?;
    let scheme = parsed.scheme();
    if !matches!(scheme, "http" | "https") {
        bail!("dc-config-url scheme must be http or https (got `{scheme}`)");
    }
    if scheme == "http" {
        warn!(
            %url,
            "The MTProto dc-config-url uses plain HTTP. The DC list can be tampered with in transit; use an HTTPS URL instead."
        );
    }
    let host = parsed
        .host_str()
        .context("dc-config-url has no host")?
        .to_string();
    let port = parsed
        .port_or_known_default()
        .context("dc-config-url has no port")?;
    let protocol = if scheme == "https" { "HTTPS" } else { "HTTP" };

    // Bootstrap IP via system DNS only — do not recurse into encrypted DNS /
    // fake-IP (same isolation idea as DoH endpoint bootstrap).
    let resolved_ip = bootstrap_host_ip(&host).await;
    let meta = RequestMeta {
        host: host.clone(),
        port,
        ip: resolved_ip,
        protocol: Some(protocol.into()),
        url: Some(url.to_string()),
        dns_failed: resolved_ip.is_none() && host.parse::<IpAddr>().is_err(),
        ..Default::default()
    };
    let route = policy
        .router
        .match_meta_without_resolve(&meta, Some(&policy.geoip));
    info!(
        host = %host,
        port,
        protocol,
        policy = %route.policy,
        rule = %route.rule_type,
        "Surge internal request to host (MTProto DC config)"
    );
    if GeneralSettings::is_reject_policy(&route.policy) {
        bail!(
            "MTProto DC config blocked by policy `{}` (rule {})",
            route.policy,
            route.rule_type
        );
    }

    let stream = policy
        .engine
        .dial_with_ip(&route.policy, &host, port, resolved_ip)
        .await
        .with_context(|| {
            format!(
                "dial MTProto DC config host {host}:{port} via policy `{}`",
                route.policy
            )
        })?;

    let stream = if scheme == "https" {
        crate::runtime::transport::tls::wrap_tls_stream_proxy_configured(
            stream,
            &host,
            None,
            false,
            None,
            &[],
            None,
        )
        .await
        .context("TLS for MTProto DC config HTTPS")?
    } else {
        stream
    };

    let path_and_query = match parsed.query() {
        Some(q) => format!("{}?{q}", parsed.path()),
        None => {
            if parsed.path().is_empty() {
                "/".into()
            } else {
                parsed.path().to_string()
            }
        }
    };
    let host_header = if (scheme == "https" && port == 443) || (scheme == "http" && port == 80) {
        host.clone()
    } else {
        format!("{host}:{port}")
    };

    let request = Request::get(&path_and_query)
        .header(hyper::header::HOST, &host_header)
        .header(hyper::header::USER_AGENT, "spike-mtproto-dc/1")
        .header(hyper::header::ACCEPT, "application/json, */*")
        .body(Full::new(Bytes::new()))
        .context("build MTProto DC config request")?;

    let exchange = async {
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .context("MTProto DC config HTTP handshake")?;
        tokio::spawn(async move {
            if let Err(error) = connection.await {
                debug!(%error, "MTProto DC config HTTP connection ended");
            }
        });
        let response = sender
            .send_request(request)
            .await
            .context("send MTProto DC config request")?;
        let status = response.status();
        if !status.is_success() {
            bail!("MTProto DC configuration server returned HTTP {status}");
        }
        let mut body = response.into_body();
        let mut bytes = Vec::new();
        while let Some(frame) = body.frame().await {
            let frame = frame.context("read MTProto DC config body")?;
            if let Some(data) = frame.data_ref() {
                if bytes.len().saturating_add(data.len()) > DC_CONFIG_MAX_BYTES {
                    bail!("DC config larger than 256 KiB");
                }
                bytes.extend_from_slice(data);
            }
        }
        String::from_utf8(bytes).context("MTProto DC config is not UTF-8")
    };

    tokio::time::timeout(Duration::from_secs(20), exchange)
        .await
        .context("MTProto DC config download timed out")?
}

/// Prefer IPv4 for bootstrap; if none, take first address (system DNS only).
async fn bootstrap_host_ip(host: &str) -> Option<IpAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(ip);
    }
    let Ok(iter) = tokio::net::lookup_host((host, 0)).await else {
        return None;
    };
    let mut v6 = None;
    for sa in iter {
        let ip = sa.ip();
        if ip.is_ipv4() {
            return Some(ip);
        }
        if v6.is_none() {
            v6 = Some(ip);
        }
    }
    v6
}

// ---------------------------------------------------------------------------
// AES-256-CTR
// ---------------------------------------------------------------------------

type Aes256Ctr = Ctr128BE<Aes256>;

struct AesCtr {
    cipher: Aes256Ctr,
}

impl AesCtr {
    fn new(key: &[u8; 32], iv: &[u8; 16]) -> Self {
        Self {
            cipher: Aes256Ctr::new(key.into(), iv.into()),
        }
    }

    fn apply_inplace(&mut self, data: &mut [u8]) {
        self.cipher.apply_keystream(data);
    }

    fn apply_copy(&mut self, data: &[u8]) -> Vec<u8> {
        let mut out = data.to_vec();
        self.apply_inplace(&mut out);
        out
    }
}

fn sha256_key(prekey: &[u8], secret: &[u8; 16]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(prekey);
    h.update(secret);
    h.finalize().into()
}

// ---------------------------------------------------------------------------
// Client handshake
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtoTag {
    Abridged,
    Intermediate,
    Secure,
}

impl ProtoTag {
    fn from_bytes(b: [u8; 4]) -> Option<Self> {
        if b == PROTO_ABRIDGED {
            Some(Self::Abridged)
        } else if b == PROTO_INTERMEDIATE {
            Some(Self::Intermediate)
        } else if b == PROTO_SECURE {
            Some(Self::Secure)
        } else {
            None
        }
    }

    fn bytes(self) -> [u8; 4] {
        match self {
            Self::Abridged => PROTO_ABRIDGED,
            Self::Intermediate => PROTO_INTERMEDIATE,
            Self::Secure => PROTO_SECURE,
        }
    }
}

pub struct ClientHandshake {
    pub proto: ProtoTag,
    pub dc_idx: i16,
    decrypt: AesCtr,
    encrypt: AesCtr,
}

/// Authenticate a 64-byte client init payload with the shared secret.
pub fn accept_client_handshake(
    handshake: &[u8; HANDSHAKE_LEN],
    secret: &[u8; 16],
) -> Option<ClientHandshake> {
    let dec_prekey = &handshake[SKIP_LEN..SKIP_LEN + PREKEY_LEN];
    let dec_iv: [u8; 16] = handshake[SKIP_LEN + PREKEY_LEN..SKIP_LEN + PREKEY_LEN + IV_LEN]
        .try_into()
        .ok()?;

    let mut rev = handshake[SKIP_LEN..SKIP_LEN + PREKEY_LEN + IV_LEN].to_vec();
    rev.reverse();
    let enc_prekey = &rev[..PREKEY_LEN];
    let enc_iv: [u8; 16] = rev[PREKEY_LEN..].try_into().ok()?;

    let dec_key = sha256_key(dec_prekey, secret);
    let enc_key = sha256_key(enc_prekey, secret);

    let mut decrypt = AesCtr::new(&dec_key, &dec_iv);
    let encrypt = AesCtr::new(&enc_key, &enc_iv);

    let decrypted = decrypt.apply_copy(handshake);
    let tag: [u8; 4] = decrypted[PROTO_TAG_POS..PROTO_TAG_POS + 4]
        .try_into()
        .ok()?;
    let proto = ProtoTag::from_bytes(tag)?;
    let dc_idx = i16::from_le_bytes(decrypted[DC_IDX_POS..DC_IDX_POS + 2].try_into().ok()?);

    Some(ClientHandshake {
        proto,
        dc_idx,
        decrypt,
        encrypt,
    })
}

fn is_valid_nonce(nonce: &[u8; HANDSHAKE_LEN]) -> bool {
    if nonce[0] == 0xef {
        return false;
    }
    let first4 = &nonce[0..4];
    if first4 == b"HEAD"
        || first4 == b"POST"
        || first4 == b"GET "
        || first4 == PROTO_INTERMEDIATE
        || first4 == PROTO_SECURE
        || first4 == [0x16, 0x03, 0x01, 0x02]
    {
        return false;
    }
    if nonce[4..8] == [0, 0, 0, 0] {
        return false;
    }
    true
}

/// Obfuscated init for a direct Telegram DC connection (no proxy secret).
fn build_tg_handshake(proto: ProtoTag) -> (Vec<u8>, AesCtr, AesCtr) {
    let mut nonce = [0u8; HANDSHAKE_LEN];
    loop {
        rand::rng().fill_bytes(&mut nonce);
        if is_valid_nonce(&nonce) {
            break;
        }
    }
    build_tg_handshake_from_nonce(proto, nonce)
}

fn build_tg_handshake_from_nonce(
    proto: ProtoTag,
    mut nonce: [u8; HANDSHAKE_LEN],
) -> (Vec<u8>, AesCtr, AesCtr) {
    debug_assert!(is_valid_nonce(&nonce));
    nonce[PROTO_TAG_POS..PROTO_TAG_POS + 4].copy_from_slice(&proto.bytes());

    // The signed DC selector belongs only to the client-to-proxy handshake.
    // A direct DC handshake carries the transport tag and keeps its tail random.

    let enc_key: [u8; 32] = nonce[SKIP_LEN..SKIP_LEN + PREKEY_LEN].try_into().unwrap();
    let enc_iv: [u8; 16] = nonce[SKIP_LEN + PREKEY_LEN..SKIP_LEN + PREKEY_LEN + IV_LEN]
        .try_into()
        .unwrap();
    let mut rev = nonce[SKIP_LEN..SKIP_LEN + PREKEY_LEN + IV_LEN].to_vec();
    rev.reverse();
    let dec_key: [u8; 32] = rev[..PREKEY_LEN].try_into().unwrap();
    let dec_iv: [u8; 16] = rev[PREKEY_LEN..].try_into().unwrap();

    let mut encrypt = AesCtr::new(&enc_key, &enc_iv);
    let decrypt = AesCtr::new(&dec_key, &dec_iv);

    let encrypted_full = encrypt.apply_copy(&nonce);
    let mut wire = nonce[..PROTO_TAG_POS].to_vec();
    wire.extend_from_slice(&encrypted_full[PROTO_TAG_POS..]);
    (wire, decrypt, encrypt)
}

// ---------------------------------------------------------------------------
// Obfuscated stream
// ---------------------------------------------------------------------------

struct ObfuscatedStream<S> {
    inner: S,
    decrypt: AesCtr,
    encrypt: AesCtr,
    pending: Vec<u8>,
    pending_off: usize,
}

#[derive(Default)]
struct RemoteEndpointHealth {
    received_data: AtomicBool,
    wrote_payload: AtomicBool,
    client_shutdown: AtomicBool,
    failed_before_data: AtomicBool,
}

impl RemoteEndpointHealth {
    fn observe_data(&self) {
        self.received_data.store(true, Ordering::Release);
    }

    fn observe_client_write(&self) {
        self.wrote_payload.store(true, Ordering::Release);
    }

    fn observe_client_shutdown(&self) {
        self.client_shutdown.store(true, Ordering::Release);
    }

    fn observe_failure(&self) {
        if !self.received_data.load(Ordering::Acquire)
            && !(self.client_shutdown.load(Ordering::Acquire)
                && !self.wrote_payload.load(Ordering::Acquire))
        {
            self.failed_before_data.store(true, Ordering::Release);
        }
    }

    fn failed_before_data(&self) -> bool {
        self.failed_before_data.load(Ordering::Acquire)
            && !self.received_data.load(Ordering::Acquire)
            && (self.wrote_payload.load(Ordering::Acquire)
                || !self.client_shutdown.load(Ordering::Acquire))
    }
}

struct RemoteEndpointStream<S> {
    inner: S,
    health: Arc<RemoteEndpointHealth>,
}

impl<S> RemoteEndpointStream<S> {
    fn new(inner: S, health: Arc<RemoteEndpointHealth>) -> Self {
        Self { inner, health }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for RemoteEndpointStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let had_capacity = buf.remaining() > 0;
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                if buf.filled().len() > before {
                    self.health.observe_data();
                } else if had_capacity {
                    self.health.observe_failure();
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => {
                self.health.observe_failure();
                Poll::Ready(Err(error))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for RemoteEndpointStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if !buf.is_empty() {
            self.health.observe_client_write();
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.health.observe_client_shutdown();
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl<S> ObfuscatedStream<S> {
    fn new(inner: S, decrypt: AesCtr, encrypt: AesCtr) -> Self {
        Self {
            inner,
            decrypt,
            encrypt,
            pending: Vec::new(),
            pending_off: 0,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ObfuscatedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let filled = buf.filled_mut();
                if filled.len() > before {
                    self.decrypt.apply_inplace(&mut filled[before..]);
                }
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl<S: AsyncWrite + Unpin> ObfuscatedStream<S> {
    fn poll_drain_pending(
        &mut self,
        cx: &mut TaskContext<'_>,
        zero_msg: &'static str,
    ) -> Poll<io::Result<()>> {
        while self.pending_off < self.pending.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.pending[self.pending_off..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::WriteZero, zero_msg)));
                }
                Poll::Ready(Ok(n)) => {
                    self.pending_off = self.pending_off.saturating_add(n).min(self.pending.len());
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if !self.pending.is_empty() {
            self.pending.clear();
            self.pending_off = 0;
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ObfuscatedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match this.poll_drain_pending(cx, "obfuscated write zero") {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        this.pending.clear();
        this.pending.extend_from_slice(buf);
        this.encrypt.apply_inplace(&mut this.pending);
        this.pending_off = 0;
        match Pin::new(&mut this.inner).poll_write(cx, &this.pending) {
            Poll::Ready(Ok(0)) => {
                this.pending.clear();
                this.pending_off = 0;
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "obfuscated write zero",
                )))
            }
            Poll::Ready(Ok(n)) if n < this.pending.len() => {
                this.pending_off = n;
                Poll::Ready(Ok(buf.len()))
            }
            Poll::Ready(Ok(_)) => {
                this.pending.clear();
                this.pending_off = 0;
                Poll::Ready(Ok(buf.len()))
            }
            Poll::Ready(Err(e)) => {
                this.pending.clear();
                this.pending_off = 0;
                Poll::Ready(Err(e))
            }
            Poll::Pending => Poll::Ready(Ok(buf.len())),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_drain_pending(cx, "obfuscated flush zero") {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

// ---------------------------------------------------------------------------
// Connection handler (Surge §4 / §11)
// ---------------------------------------------------------------------------

/// Handle one accepted MTProto client TCP connection.
pub async fn handle_connection(
    client: TcpStream,
    peer: SocketAddr,
    runtime: Arc<MtprotoRuntime>,
    snap: &impl super::InboundSnapshot,
    conn_log: Arc<ConnectionLog>,
    tcp_idle_timeout: Duration,
    process: crate::runtime::process::ProcessMetadata,
) -> Result<()> {
    let router = Arc::clone(snap.router());
    let engine = Arc::clone(snap.engine());
    let general = Arc::clone(snap.general());
    let dns = Arc::clone(snap.dns());
    let geoip = Arc::clone(snap.geoip());
    let _ = client.set_nodelay(true);
    let mut client = conn_log
        .runtime_metrics()
        .tcp_traffic_context()
        .meter(client);

    let mut hs_buf = [0u8; HANDSHAKE_LEN];
    tokio::time::timeout(Duration::from_secs(15), client.read_exact(&mut hs_buf))
        .await
        .context("MTProto handshake timeout")?
        .context("MTProto handshake read")?;

    let hs = runtime
        .accept_handshake(&hs_buf)
        .context("MTProto secret/auth failed")?;
    let signed_dc = hs.dc_idx;
    let proto = hs.proto;

    // Surge §6: resolve from current map; refresh is non-blocking.
    runtime.kick_refresh_if_needed();

    let selected = runtime
        .select_endpoint(signed_dc)
        .with_context(|| format!("MTProto no eligible endpoint for DC {signed_dc}"))?;
    let target = selected.addr;
    let host = target.ip().to_string();
    let port = target.port();
    let target_label = selected.display_target();
    let note = selected.connection_note(signed_dc);

    // Surge §4: standard TCP request to mapped IP; PROTOCOL,MTProto for rules.
    let mut meta = RequestMeta {
        host: host.clone(),
        port,
        ip: Some(target.ip()),
        src_ip: Some(peer.ip()),
        src_port: Some(peer.port()),
        protocol: Some("MTPROTO".into()),
        ..Default::default()
    };
    process.apply_to_request(&mut meta);
    let route = inbound::resolve_policy_meta_with_metadata(
        &general,
        &router,
        &dns,
        &geoip,
        meta,
        process.recorded(),
        None,
    )
    .await;
    let policy_name = route.policy.clone();

    let (activity, activity_receiver) = ConnectionActivity::channel();
    let mut connection = conn_log
        .start(
            peer.to_string(),
            target_label.clone(),
            port,
            policy_name.clone(),
            "mtproto",
        )
        .await;
    let cid = connection.id();
    conn_log
        .set_process_metadata(cid, route.process.clone())
        .await;
    process.backfill(&conn_log, cid, &route.process);
    activity.bind(cid, connection.activity_marker());
    // The display `host` carries an annotated label (`… (Telegram DC n …)`);
    // retests must re-resolve with the bare dial host instead.
    conn_log.set_dial_host(cid, host.clone()).await;
    inbound::record_data_plane_request(&engine, &conn_log, cid, &route, &target_label).await;

    if let Some(policy) = crate::runtime::reject::RejectPolicy::from_name(&policy_name) {
        inbound::record_data_plane_fallback_chain(&policy_name);
        info!(
            %peer,
            target = %target_label,
            %note,
            dc = signed_dc,
            ?proto,
            id = cid,
            "MTProto client"
        );
        conn_log
            .finish(cid, false, Some(format!("rejected by {policy}")))
            .await;
        if general.reject_tracker.decide(policy, &host)
            == crate::runtime::reject::RejectDecision::Drop
        {
            crate::runtime::reject::hold_drop().await;
        }
        return Ok(());
    }

    let ClientHandshake {
        proto,
        decrypt: client_decrypt,
        encrypt: client_encrypt,
        ..
    } = hs;

    let remote_health = Arc::new(RemoteEndpointHealth::default());
    let result = connection
        .run(async {
            // One incoming TCP → one outgoing DC TCP (Surge §11); no pooling.
            let remote = match engine
                .dial_with_resolution(
                    &policy_name,
                    &host,
                    port,
                    ResolvedAddresses::selected_endpoint(target.ip()),
                    Some(Arc::clone(&dns)),
                    None,
                )
                .await
            {
                Ok(s) => s,
                Err(e) => {
                    if let Some(policy) = crate::runtime::reject::policy_from_error(&e) {
                        inbound::record_data_plane_fallback_chain(&policy_name);
                        if general.reject_tracker.decide(policy, &host)
                            == crate::runtime::reject::RejectDecision::Drop
                        {
                            crate::runtime::reject::hold_drop().await;
                        }
                        return Err(e);
                    }
                    // §5.7: mark failed so the next connection rotates.
                    runtime.mark_endpoint_failed(signed_dc, target);
                    inbound::record_data_plane_fallback_chain(&policy_name);
                    return Err(e).context(format!(
                        "MTProto dial {} via {policy_name}",
                        selected.display_target()
                    ));
                }
            };
            let resolved = inbound::outbound_route_snapshot(&remote);
            inbound::log_outbound_connected(&engine, &conn_log, cid, resolved).await;
            info!(
                %peer,
                target = %target_label,
                %note,
                dc = signed_dc,
                ?proto,
                id = cid,
                "MTProto client"
            );

            let (tg_init, tg_decrypt, tg_encrypt) = build_tg_handshake(proto);
            let mut remote = remote;
            if let Err(e) = remote.write_all(&tg_init).await {
                runtime.mark_endpoint_failed(signed_dc, target);
                return Err(e).context("MTProto TG handshake write");
            }
            let _ = remote.flush().await;

            let client_side = ObfuscatedStream::new(client, client_decrypt, client_encrypt);
            let remote_side = ObfuscatedStream::new(
                RemoteEndpointStream::new(remote, Arc::clone(&remote_health)),
                tg_decrypt,
                tg_encrypt,
            );

            let client_side = inbound::ActivityStream::new(client_side, activity.clone());
            let remote_side = inbound::ActivityStream::remote(remote_side, activity);

            inbound::enforce_idle_timeout(
                crate::runtime::relay::relay(client_side, remote_side),
                activity_receiver,
                tcp_idle_timeout,
            )
            .await
        })
        .await;

    let killed = connection.kill_requested();
    if let Err(error) = &result
        && let Some(timeout) = inbound::idle_timeout_duration(error)
    {
        conn_log.finish_idle_timeout(cid).await;
        debug!(%peer, timeout_ms = timeout.as_millis(), "MTProto idle timeout");
        return Ok(());
    }

    let rejected = result
        .as_ref()
        .err()
        .and_then(crate::runtime::reject::policy_from_error)
        .is_some();
    // A DC that closes or fails before returning its first byte is unhealthy,
    // unless the client disconnected cleanly before sending any payload.
    // Client-side resets, cancellation, and errors after useful data do not
    // identify an endpoint failure and must not perturb the next selection.
    if remote_health.failed_before_data() && !rejected && !killed {
        runtime.mark_endpoint_failed(signed_dc, target);
    }

    conn_log
        .finish(
            cid,
            result.is_ok(),
            result.as_ref().err().map(format_error_chain),
        )
        .await;
    if rejected {
        return Ok(());
    }
    if !killed {
        result?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_plain_and_dd_secret() {
        let plain = parse_secret("0123456789abcdef0123456789abcdef").unwrap();
        assert_eq!(plain[0], 0x01);
        assert_eq!(plain[15], 0xef);
        let dd = parse_secret("dd0123456789abcdef0123456789abcdef").unwrap();
        assert_eq!(dd, plain);
    }

    #[test]
    fn reject_dd_secret_with_trailing_data() {
        let err = parse_secret("dd0123456789abcdef0123456789abcdef00").unwrap_err();
        assert!(err.to_string().contains("needs 32 hex chars"));
    }

    #[test]
    fn reject_fake_tls_secret() {
        let err = parse_secret("ee0123456789abcdef0123456789abcdef").unwrap_err();
        assert!(err.to_string().contains("Fake-TLS"));
    }

    #[test]
    fn client_handshake_roundtrip() {
        let secret = parse_secret("0123456789abcdef0123456789abcdef").unwrap();
        let (wire, _, _) = craft_client_init(&secret, ProtoTag::Secure, 2);
        let hs = accept_client_handshake(&wire, &secret).expect("auth");
        assert_eq!(hs.proto, ProtoTag::Secure);
        assert_eq!(hs.dc_idx, 2);
    }

    #[tokio::test]
    async fn remote_endpoint_eof_before_data_is_unhealthy() {
        let (stream, peer) = tokio::io::duplex(64);
        drop(peer);
        let health = Arc::new(RemoteEndpointHealth::default());
        let mut observed = RemoteEndpointStream::new(stream, Arc::clone(&health));
        let mut byte = [0_u8; 1];

        assert_eq!(observed.read(&mut byte).await.unwrap(), 0);
        assert!(health.failed_before_data());
    }

    #[tokio::test]
    async fn remote_endpoint_error_after_data_stays_healthy() {
        let (stream, mut peer) = tokio::io::duplex(64);
        let health = Arc::new(RemoteEndpointHealth::default());
        let mut observed = RemoteEndpointStream::new(stream, Arc::clone(&health));
        peer.write_all(b"response").await.unwrap();
        peer.shutdown().await.unwrap();

        let mut response = [0_u8; 8];
        observed.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"response");
        let mut byte = [0_u8; 1];
        assert_eq!(observed.read(&mut byte).await.unwrap(), 0);
        assert!(!health.failed_before_data());
    }

    #[tokio::test]
    async fn clean_client_shutdown_before_payload_keeps_remote_endpoint_healthy() {
        let (stream, peer) = tokio::io::duplex(64);
        let health = Arc::new(RemoteEndpointHealth::default());
        let mut observed = RemoteEndpointStream::new(stream, Arc::clone(&health));

        tokio::time::timeout(Duration::from_secs(2), async {
            observed.shutdown().await.unwrap();
            drop(peer);
            let mut byte = [0_u8; 1];
            assert_eq!(observed.read(&mut byte).await.unwrap(), 0);
        })
        .await
        .unwrap();
        assert!(!health.failed_before_data());
    }

    #[tokio::test]
    async fn remote_eof_after_client_payload_and_shutdown_is_unhealthy() {
        let (stream, mut peer) = tokio::io::duplex(64);
        let health = Arc::new(RemoteEndpointHealth::default());
        let mut observed = RemoteEndpointStream::new(stream, Arc::clone(&health));

        tokio::time::timeout(Duration::from_secs(2), async {
            observed.write_all(b"mock-mtproto-request").await.unwrap();
            observed.shutdown().await.unwrap();
            let mut received = Vec::new();
            peer.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, b"mock-mtproto-request");
            drop(peer);
            let mut byte = [0_u8; 1];
            assert_eq!(observed.read(&mut byte).await.unwrap(), 0);
        })
        .await
        .unwrap();
        assert!(health.failed_before_data());
    }

    #[test]
    fn wrong_secret_rejected() {
        let secret = parse_secret("0123456789abcdef0123456789abcdef").unwrap();
        let other = parse_secret("ffffffffffffffffffffffffffffffff").unwrap();
        let (wire, _, _) = craft_client_init(&secret, ProtoTag::Secure, -4);
        assert!(accept_client_handshake(&wire, &other).is_none());
    }

    #[test]
    fn direct_dc_handshake_preserves_random_tail() {
        let mut nonce = [0x42; HANDSHAKE_LEN];
        nonce[DC_IDX_POS..HANDSHAKE_LEN].copy_from_slice(&[0x12, 0x34, 0x56, 0x78]);

        let mut expected = nonce;
        expected[PROTO_TAG_POS..PROTO_TAG_POS + 4].copy_from_slice(&ProtoTag::Secure.bytes());
        let enc_key: [u8; 32] = expected[SKIP_LEN..SKIP_LEN + PREKEY_LEN]
            .try_into()
            .unwrap();
        let enc_iv: [u8; 16] = expected[SKIP_LEN + PREKEY_LEN..SKIP_LEN + PREKEY_LEN + IV_LEN]
            .try_into()
            .unwrap();
        let encrypted = AesCtr::new(&enc_key, &enc_iv).apply_copy(&expected);

        let (wire, _, _) = build_tg_handshake_from_nonce(ProtoTag::Secure, nonce);
        assert_eq!(&wire[..PROTO_TAG_POS], &expected[..PROTO_TAG_POS]);
        assert_eq!(&wire[PROTO_TAG_POS..], &encrypted[PROTO_TAG_POS..]);
    }

    #[test]
    fn dc_selection_strict_family_and_static() {
        let map = DcMap {
            endpoints: vec![
                ep(2, "10.0.0.2", 443, 0),
                ep(2, "10.0.0.1", 443, FLAG_STATIC),
                ep(2, "2001:db8::2", 443, FLAG_IPV6),
                ep(2, "2001:db8::1", 443, FLAG_IPV6 | FLAG_STATIC),
                ep(2, "10.0.0.9", 443, FLAG_MEDIA_ONLY),
                ep(2, "10.0.0.8", 443, FLAG_TCPO_ONLY | FLAG_STATIC),
                ep(2, "10.0.0.7", 443, FLAG_SECRET | FLAG_STATIC),
            ],
        };
        // general + IPv4: static first, exclude media/tcpo/secret
        let v4 = map.candidates(2, false);
        assert_eq!(v4[0].addr.ip().to_string(), "10.0.0.1");
        assert!(v4.iter().all(|e| e.addr.ip().is_ipv4()));
        assert!(v4.iter().all(|e| e.addr.ip().to_string() != "10.0.0.9"));

        // general + IPv6 only — no IPv4 fallback
        let v6 = map.candidates(2, true);
        assert!(v6.iter().all(|e| e.addr.ip().is_ipv6()));
        assert_eq!(v6[0].addr.ip().to_string(), "2001:db8::1");

        // media prefers media-only
        let media = map.candidates(-2, false);
        assert_eq!(media.len(), 1);
        assert_eq!(media[0].addr.ip().to_string(), "10.0.0.9");
        assert!(media[0].media);
    }

    #[test]
    fn dc_json_requires_version_1() {
        let bad = r#"{"version":2,"options":[{"id":1,"ip":"1.1.1.1","port":443}]}"#;
        assert!(DcMap::from_json(bad).is_err());
        let good = r#"{"version":1,"options":[{"id":1,"ip":"1.1.1.1","port":443,"flags":16}]}"#;
        let map = DcMap::from_json(good).unwrap();
        assert_eq!(map.endpoints.len(), 1);
    }

    #[test]
    fn failure_marks_rotate_and_reset() {
        let rt = test_runtime(vec![
            ep(2, "10.0.0.1", 443, FLAG_STATIC),
            ep(2, "10.0.0.2", 443, 0),
        ]);
        let a = rt.select_endpoint(2).unwrap();
        assert_eq!(a.addr.ip().to_string(), "10.0.0.1");
        rt.mark_endpoint_failed(2, a.addr);
        let b = rt.select_endpoint(2).unwrap();
        assert_eq!(b.addr.ip().to_string(), "10.0.0.2");
        rt.mark_endpoint_failed(2, b.addr);
        // all failed → clear and restart
        let c = rt.select_endpoint(2).unwrap();
        assert_eq!(c.addr.ip().to_string(), "10.0.0.1");
    }

    #[test]
    fn display_target_suffixes() {
        let e = SelectedEndpoint {
            addr: "149.154.167.41:443".parse().unwrap(),
            dc_id: 2,
            media: true,
            ipv6: false,
            is_static: true,
        };
        assert_eq!(
            e.display_target(),
            "149.154.167.41:443 (Telegram DC 2 Media Static)"
        );
        assert!(e.connection_note(-2).contains("media"));
    }

    #[test]
    fn config_from_profile() {
        let p = crate::profile::parse_str(
            "[MTProto]\ninterface = 127.0.0.1\nport = 5753\nsecret = 0123456789abcdef0123456789abcdef\nipv6 = true\n",
            &crate::profile::ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        let cfg = MtprotoConfig::from_profile_with_port(&p, None)
            .unwrap()
            .unwrap();
        assert_eq!(cfg.port, 5753);
        assert!(cfg.ipv6);
        assert_eq!(cfg.listen_addr().unwrap().port(), 5753);

        let overridden = MtprotoConfig::from_profile_with_port(&p, Some(6753))
            .unwrap()
            .unwrap();
        assert_eq!(overridden.port, 6753);
        assert_eq!(overridden.listen_addr().unwrap().port(), 6753);

        let invalid_profile_port = crate::profile::parse_str(
            "[MTProto]\ninterface = 127.0.0.1\nport = invalid\nsecret = 0123456789abcdef0123456789abcdef\n",
            &crate::profile::ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            MtprotoConfig::from_profile_with_port(&invalid_profile_port, Some(6753))
                .unwrap()
                .unwrap()
                .port,
            6753
        );
    }

    #[test]
    fn port_override_is_unused_without_mtproto_section() {
        let profile = crate::profile::parse_str(
            "[Rule]\nFINAL,DIRECT\n",
            &crate::profile::ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(
            MtprotoConfig::from_profile_with_port(&profile, Some(6753))
                .unwrap()
                .is_none()
        );
    }

    fn test_runtime(endpoints: Vec<DcEndpoint>) -> Arc<MtprotoRuntime> {
        Arc::new(MtprotoRuntime {
            config: MtprotoConfig {
                interface: "127.0.0.1".into(),
                port: 5753,
                secret: [0; 16],
                secret_hex: "00".repeat(16),
                ipv6: false,
                dc_config_url: DEFAULT_DC_CONFIG_URL.into(),
            },
            dc_map: Mutex::new(DcMap { endpoints }),
            failures: Mutex::new(FailureMarks::new()),
            cache_path: PathBuf::from("/tmp/spike-mtproto-test-cache.json"),
            next_cache_refresh_check: Mutex::new(None),
            // Prevent background refresh during unit tests.
            refresh_in_flight: AtomicBool::new(true),
            policy: Mutex::new(None),
        })
    }

    #[tokio::test]
    async fn cache_url_marker_accepts_surge_key() {
        let dir = tempfile_path("mtproto-cache-url");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("dc-config.json");
        std::fs::write(
            &path,
            r#"{"version":1,"options":[{"id":1,"ip":"1.1.1.1","port":443}],"_surge_source_url":"https://example.com/a.json"}"#,
        )
        .unwrap();
        assert!(!cache_needs_refresh(&path, "https://example.com/a.json").await);
        assert!(cache_needs_refresh(&path, "https://example.com/b.json").await);
    }

    fn tempfile_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("spike-test-{name}-{}", std::process::id()))
    }

    fn craft_client_init(
        secret: &[u8; 16],
        proto: ProtoTag,
        dc_idx: i16,
    ) -> ([u8; HANDSHAKE_LEN], AesCtr, AesCtr) {
        let mut init = [0u8; HANDSHAKE_LEN];
        loop {
            rand::rng().fill_bytes(&mut init);
            if is_valid_nonce(&init) {
                break;
            }
        }
        init[PROTO_TAG_POS..PROTO_TAG_POS + 4].copy_from_slice(&proto.bytes());
        init[DC_IDX_POS..DC_IDX_POS + 2].copy_from_slice(&dc_idx.to_le_bytes());

        let enc_prekey = &init[SKIP_LEN..SKIP_LEN + PREKEY_LEN];
        let enc_iv: [u8; 16] = init[SKIP_LEN + PREKEY_LEN..SKIP_LEN + PREKEY_LEN + IV_LEN]
            .try_into()
            .unwrap();
        let mut rev = init[SKIP_LEN..SKIP_LEN + PREKEY_LEN + IV_LEN].to_vec();
        rev.reverse();
        let dec_prekey = &rev[..PREKEY_LEN];
        let dec_iv: [u8; 16] = rev[PREKEY_LEN..].try_into().unwrap();

        let enc_key = sha256_key(enc_prekey, secret);
        let dec_key = sha256_key(dec_prekey, secret);
        let mut encrypt = AesCtr::new(&enc_key, &enc_iv);
        let decrypt = AesCtr::new(&dec_key, &dec_iv);

        let encrypted = encrypt.apply_copy(&init);
        let mut wire = init;
        wire[PROTO_TAG_POS..].copy_from_slice(&encrypted[PROTO_TAG_POS..]);
        (wire, encrypt, decrypt)
    }

    struct FragmentedPendingWriter {
        written: Vec<u8>,
        steps: std::collections::VecDeque<Poll<io::Result<usize>>>,
    }

    impl AsyncWrite for FragmentedPendingWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            match self.steps.pop_front() {
                Some(Poll::Pending) => {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
                Some(Poll::Ready(Ok(limit))) => {
                    let n = limit.min(buf.len());
                    self.written.extend_from_slice(&buf[..n]);
                    Poll::Ready(Ok(n))
                }
                Some(Poll::Ready(Err(err))) => Poll::Ready(Err(err)),
                None => {
                    self.written.extend_from_slice(buf);
                    Poll::Ready(Ok(buf.len()))
                }
            }
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn obfuscated_stream_reuses_pending_buffer_and_preserves_encryption_state() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (key, iv) = ([0x5a_u8; 32], [0xa5_u8; 16]);
            let writer = FragmentedPendingWriter {
                written: Vec::new(),
                steps: std::collections::VecDeque::from([
                    Poll::Ready(Ok(64)),
                    Poll::Ready(Ok(64)),
                    Poll::Ready(Ok(11)),
                    Poll::Pending,
                    Poll::Ready(Ok(17)),
                    Poll::Ready(Ok(36)),
                    Poll::Pending,
                    Poll::Ready(Ok(9)),
                    Poll::Ready(Ok(23)),
                ]),
            };
            let mut stream =
                ObfuscatedStream::new(writer, AesCtr::new(&key, &iv), AesCtr::new(&key, &iv));
            let (c1, c2) = ([0x11_u8; 64], [0x22_u8; 64]);
            let (c3, c4): (Vec<u8>, Vec<u8>) = ((0_u8..64).collect(), (100_u8..132).collect());

            stream.write_all(&c1).await.unwrap();
            let (ptr, cap) = (stream.pending.as_ptr(), stream.pending.capacity());
            assert!(stream.pending.is_empty() && stream.pending_off == 0 && cap >= 64);

            for (chunk, expected_state) in [
                (c2.as_slice(), (0, 0)),
                (c3.as_slice(), (64, 11)),
                (c4.as_slice(), (32, 0)),
            ] {
                stream.write_all(chunk).await.unwrap();
                assert_eq!((stream.pending.len(), stream.pending_off), expected_state);
                assert_eq!(
                    (stream.pending.as_ptr(), stream.pending.capacity()),
                    (ptr, cap)
                );
            }
            stream.flush().await.unwrap();
            assert_eq!((stream.pending.len(), stream.pending_off), (0, 0));
            assert_eq!(
                (stream.pending.as_ptr(), stream.pending.capacity()),
                (ptr, cap)
            );

            let expected = [&c1[..], &c2[..], &c3[..], &c4[..]].concat();
            assert_eq!(
                AesCtr::new(&key, &iv).apply_copy(&stream.inner.written),
                expected
            );
        })
        .await
        .expect("obfuscated stream reuse test should finish within timeout");
    }
}

#[cfg(feature = "bench-internals")]
#[doc(hidden)]
pub mod bench {
    use super::AesCtr;

    pub fn aes256_ctr_apply(data: &mut [u8]) -> u8 {
        let mut cipher = AesCtr::new(&[0x42; 32], &[0x24; 16]);
        cipher.apply_inplace(data);
        data.first().copied().unwrap_or(0)
    }
}
