//! Bounded layer-2 metadata lookup for transparent gateway clients.

use crate::runtime::ControlClientMetadata;
use crate::runtime::network::{GatewayClientScope, RequestMeta};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

const LOOKUP_TIMEOUT: Duration = Duration::from_millis(100);
const POSITIVE_CACHE_TTL: Duration = Duration::from_secs(30);
const NEGATIVE_CACHE_TTL: Duration = Duration::from_secs(2);
const MAX_CACHE_ENTRIES: usize = 4096;
const MAX_CONCURRENT_LOOKUPS: usize = 4;

#[cfg(any(target_os = "macos", windows))]
mod platform;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ClientMetadata {
    pub(crate) mac_address: Option<String>,
    pub(crate) device_name: Option<String>,
    pub(crate) lookup: String,
}

impl ClientMetadata {
    fn unknown(lookup: impl Into<String>) -> Self {
        Self {
            mac_address: None,
            device_name: None,
            lookup: lookup.into(),
        }
    }

    pub(crate) fn apply_to_request(&self, request: &mut RequestMeta) {
        request.source_mac = self.mac_address.clone();
        request.source_device = self.device_name.clone();
    }

    pub(crate) fn control(&self) -> ControlClientMetadata {
        ControlClientMetadata {
            mac_address: self.mac_address.clone(),
            device_name: self.device_name.clone(),
            lookup: self.lookup.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    source: IpAddr,
    interfaces: Vec<String>,
}

#[derive(Debug, Clone)]
struct CacheEntry {
    value: ClientMetadata,
    expires_at: Instant,
    inserted_at: Instant,
}

#[derive(Debug)]
pub(crate) struct ClientMetadataResolver {
    cache: Mutex<HashMap<CacheKey, CacheEntry>>,
    lookups: Arc<Semaphore>,
}

impl Default for ClientMetadataResolver {
    fn default() -> Self {
        Self {
            cache: Mutex::new(HashMap::new()),
            lookups: Arc::new(Semaphore::new(MAX_CONCURRENT_LOOKUPS)),
        }
    }
}

impl ClientMetadataResolver {
    pub(crate) async fn resolve(
        &self,
        source: IpAddr,
        scope: GatewayClientScope,
        interfaces: &[String],
    ) -> ClientMetadata {
        if scope == GatewayClientScope::Local {
            return ClientMetadata::unknown("local");
        }
        if interfaces.is_empty() {
            return ClientMetadata::unknown("no_interface");
        }

        let mut selected_interfaces = interfaces.to_vec();
        selected_interfaces.sort();
        selected_interfaces.dedup();
        let key = CacheKey {
            source,
            interfaces: selected_interfaces.clone(),
        };
        if let Some(cached) = self.cached(&key) {
            return cached;
        }

        let value = {
            let semaphore = Arc::clone(&self.lookups);
            match tokio::time::timeout(LOOKUP_TIMEOUT, async move {
                let permit = semaphore
                    .acquire_owned()
                    .await
                    .map_err(|_| "lookup_unavailable")?;
                tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    lookup_neighbor(source, &selected_interfaces)
                })
                .await
                .map_err(|_| "lookup_task_failed")?
                .map_err(|_| "lookup_failed")
            })
            .await
            {
                Ok(Ok(Some(mac_address))) => ClientMetadata {
                    mac_address: Some(mac_address),
                    device_name: None,
                    lookup: "matched".into(),
                },
                Ok(Ok(None)) => ClientMetadata::unknown("not_found"),
                Ok(Err(reason)) => ClientMetadata::unknown(reason),
                Err(_) => ClientMetadata::unknown("timeout"),
            }
        };

        self.insert(key, value.clone());
        value
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn invalidate(&self) {
        self.cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
    }

    fn cached(&self, key: &CacheKey) -> Option<ClientMetadata> {
        let now = Instant::now();
        let mut cache = self
            .cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        cache.retain(|_, entry| entry.expires_at > now);
        cache.get(key).map(|entry| entry.value.clone())
    }

    fn insert(&self, key: CacheKey, value: ClientMetadata) {
        let now = Instant::now();
        let ttl = if value.mac_address.is_some() {
            POSITIVE_CACHE_TTL
        } else {
            NEGATIVE_CACHE_TTL
        };
        let mut cache = self
            .cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if cache.len() >= MAX_CACHE_ENTRIES
            && !cache.contains_key(&key)
            && let Some(oldest) = cache
                .iter()
                .min_by_key(|(_, entry)| entry.inserted_at)
                .map(|(key, _)| key.clone())
        {
            cache.remove(&oldest);
        }
        cache.insert(
            key,
            CacheEntry {
                value,
                expires_at: now + ttl,
                inserted_at: now,
            },
        );
    }
}

#[cfg_attr(target_os = "android", allow(dead_code))]
fn format_mac_address(bytes: [u8; 6]) -> String {
    format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    )
}

fn lookup_neighbor(source: IpAddr, interfaces: &[String]) -> anyhow::Result<Option<String>> {
    #[cfg(target_os = "linux")]
    {
        linux::lookup_neighbor(source, interfaces)
    }
    #[cfg(any(target_os = "macos", windows))]
    {
        platform::lookup_neighbor(source, interfaces)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = (source, interfaces);
        Ok(None)
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::format_mac_address;
    use anyhow::{Context, Result, bail};
    use std::collections::{BTreeSet, HashSet};
    use std::ffi::CString;
    use std::io;
    use std::mem::size_of;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    const NLMSG_HEADER_LEN: usize = 16;
    const NDMSG_LEN: usize = 12;
    const RTATTR_HEADER_LEN: usize = 4;
    const NLMSG_ERROR: u16 = 2;
    const NLMSG_DONE: u16 = 3;
    const RTM_NEWNEIGH: u16 = 28;
    const RTM_GETNEIGH: u16 = 30;
    const NLM_F_REQUEST: u16 = 0x01;
    const NLM_F_DUMP: u16 = 0x300;
    const NDA_DST: u16 = 1;
    const NDA_LLADDR: u16 = 2;
    const NUD_REACHABLE: u16 = 0x02;
    const NUD_STALE: u16 = 0x04;
    const NUD_DELAY: u16 = 0x08;
    const NUD_PROBE: u16 = 0x10;
    const NUD_PERMANENT: u16 = 0x80;

    pub(super) fn lookup_neighbor(source: IpAddr, interfaces: &[String]) -> Result<Option<String>> {
        let interface_indexes = interfaces
            .iter()
            .map(|interface| {
                let interface = CString::new(interface.as_str())
                    .with_context(|| format!("invalid interface name `{interface}`"))?;
                let index = unsafe { libc::if_nametoindex(interface.as_ptr()) };
                if index == 0 {
                    return Err(io::Error::last_os_error()).context("resolve interface index");
                }
                Ok(index as i32)
            })
            .collect::<Result<HashSet<_>>>()?;

        let raw = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error()).context("open route netlink socket");
        }
        let socket = unsafe { OwnedFd::from_raw_fd(raw) };
        let mut address = unsafe { std::mem::zeroed::<libc::sockaddr_nl>() };
        address.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        let bound = unsafe {
            libc::bind(
                socket.as_raw_fd(),
                (&raw const address).cast::<libc::sockaddr>(),
                size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if bound < 0 {
            return Err(io::Error::last_os_error()).context("bind route netlink socket");
        }
        let receive_timeout = libc::timeval {
            tv_sec: 0,
            tv_usec: 80_000,
        };
        let timeout_set = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&raw const receive_timeout).cast(),
                size_of::<libc::timeval>() as libc::socklen_t,
            )
        };
        if timeout_set < 0 {
            return Err(io::Error::last_os_error()).context("bound neighbor receive timeout");
        }

        let mut request = [0_u8; NLMSG_HEADER_LEN + NDMSG_LEN];
        let request_length = request.len() as u32;
        request[0..4].copy_from_slice(&request_length.to_ne_bytes());
        request[4..6].copy_from_slice(&RTM_GETNEIGH.to_ne_bytes());
        request[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
        request[8..12].copy_from_slice(&1_u32.to_ne_bytes());
        request[NLMSG_HEADER_LEN] = libc::AF_UNSPEC as u8;
        let mut kernel = unsafe { std::mem::zeroed::<libc::sockaddr_nl>() };
        kernel.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        let sent = unsafe {
            libc::sendto(
                socket.as_raw_fd(),
                request.as_ptr().cast(),
                request.len(),
                0,
                (&raw const kernel).cast::<libc::sockaddr>(),
                size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if sent < 0 {
            return Err(io::Error::last_os_error()).context("request neighbor dump");
        }

        let mut matches = BTreeSet::new();
        let mut buffer = [0_u8; 32 * 1024];
        loop {
            let received = unsafe {
                libc::recv(
                    socket.as_raw_fd(),
                    buffer.as_mut_ptr().cast(),
                    buffer.len(),
                    0,
                )
            };
            if received < 0 {
                return Err(io::Error::last_os_error()).context("read neighbor dump");
            }
            if received == 0 {
                bail!("neighbor dump ended before NLMSG_DONE");
            }
            if parse_messages(
                &buffer[..received as usize],
                source,
                &interface_indexes,
                &mut matches,
            )? {
                break;
            }
        }
        match matches.len() {
            0 => Ok(None),
            1 => Ok(matches.into_iter().next()),
            _ => bail!("multiple neighbor entries matched the source address"),
        }
    }

    fn parse_messages(
        buffer: &[u8],
        source: IpAddr,
        interface_indexes: &HashSet<i32>,
        matches: &mut BTreeSet<String>,
    ) -> Result<bool> {
        let mut offset = 0;
        while offset + NLMSG_HEADER_LEN <= buffer.len() {
            let length = read_u32(&buffer[offset..offset + 4]) as usize;
            if length < NLMSG_HEADER_LEN || offset + length > buffer.len() {
                bail!("malformed netlink message length");
            }
            let kind = read_u16(&buffer[offset + 4..offset + 6]);
            if kind == NLMSG_DONE {
                return Ok(true);
            }
            if kind == NLMSG_ERROR {
                bail!("kernel rejected neighbor dump");
            }
            if kind == RTM_NEWNEIGH {
                parse_neighbor(
                    &buffer[offset + NLMSG_HEADER_LEN..offset + length],
                    source,
                    interface_indexes,
                    matches,
                )?;
            }
            offset += align4(length);
        }
        Ok(false)
    }

    fn parse_neighbor(
        payload: &[u8],
        source: IpAddr,
        interface_indexes: &HashSet<i32>,
        matches: &mut BTreeSet<String>,
    ) -> Result<()> {
        if payload.len() < NDMSG_LEN {
            bail!("short neighbor message");
        }
        let family = payload[0] as i32;
        let interface = read_i32(&payload[4..8]);
        let state = read_u16(&payload[8..10]);
        if !interface_indexes.contains(&interface)
            || state & (NUD_REACHABLE | NUD_STALE | NUD_DELAY | NUD_PROBE | NUD_PERMANENT) == 0
        {
            return Ok(());
        }

        let mut destination = None;
        let mut link_address = None;
        let mut offset = align4(NDMSG_LEN);
        while offset + RTATTR_HEADER_LEN <= payload.len() {
            let length = read_u16(&payload[offset..offset + 2]) as usize;
            let kind = read_u16(&payload[offset + 2..offset + 4]);
            if length < RTATTR_HEADER_LEN || offset + length > payload.len() {
                bail!("malformed neighbor attribute");
            }
            let value = &payload[offset + RTATTR_HEADER_LEN..offset + length];
            match kind {
                NDA_DST => destination = parse_address(family, value),
                NDA_LLADDR if value.len() == 6 => {
                    let mut bytes = [0_u8; 6];
                    bytes.copy_from_slice(value);
                    if bytes != [0; 6] {
                        link_address = Some(format_mac_address(bytes));
                    }
                }
                _ => {}
            }
            offset += align4(length);
        }
        if destination == Some(source)
            && let Some(link_address) = link_address
        {
            matches.insert(link_address);
        }
        Ok(())
    }

    fn parse_address(family: i32, value: &[u8]) -> Option<IpAddr> {
        match (family, value.len()) {
            (libc::AF_INET, 4) => Some(IpAddr::V4(Ipv4Addr::new(
                value[0], value[1], value[2], value[3],
            ))),
            (libc::AF_INET6, 16) => {
                let mut bytes = [0_u8; 16];
                bytes.copy_from_slice(value);
                Some(IpAddr::V6(Ipv6Addr::from(bytes)))
            }
            _ => None,
        }
    }

    fn align4(value: usize) -> usize {
        (value + 3) & !3
    }

    fn read_u16(bytes: &[u8]) -> u16 {
        u16::from_ne_bytes([bytes[0], bytes[1]])
    }

    fn read_u32(bytes: &[u8]) -> u32 {
        u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
    }

    fn read_i32(bytes: &[u8]) -> i32 {
        i32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn parses_reachable_ipv4_neighbor_on_selected_interface() {
            let mut payload = vec![0_u8; NDMSG_LEN];
            payload[0] = libc::AF_INET as u8;
            payload[4..8].copy_from_slice(&7_i32.to_ne_bytes());
            payload[8..10].copy_from_slice(&NUD_REACHABLE.to_ne_bytes());
            append_attribute(&mut payload, NDA_DST, &[192, 0, 2, 10]);
            append_attribute(
                &mut payload,
                NDA_LLADDR,
                &[0x02, 0x00, 0x00, 0x00, 0x00, 0x10],
            );

            let mut matches = BTreeSet::new();
            parse_neighbor(
                &payload,
                "192.0.2.10".parse().unwrap(),
                &HashSet::from([7]),
                &mut matches,
            )
            .unwrap();
            assert_eq!(matches, BTreeSet::from(["02:00:00:00:00:10".into()]));
        }

        #[test]
        fn ignores_incomplete_neighbor_entries() {
            let mut payload = vec![0_u8; NDMSG_LEN];
            payload[0] = libc::AF_INET as u8;
            payload[4..8].copy_from_slice(&7_i32.to_ne_bytes());
            payload[8..10].copy_from_slice(&1_u16.to_ne_bytes());
            append_attribute(&mut payload, NDA_DST, &[192, 0, 2, 10]);
            append_attribute(
                &mut payload,
                NDA_LLADDR,
                &[0x02, 0x00, 0x00, 0x00, 0x00, 0x10],
            );

            let mut matches = BTreeSet::new();
            parse_neighbor(
                &payload,
                "192.0.2.10".parse().unwrap(),
                &HashSet::from([7]),
                &mut matches,
            )
            .unwrap();
            assert!(matches.is_empty());
        }

        fn append_attribute(payload: &mut Vec<u8>, kind: u16, value: &[u8]) {
            let length = RTATTR_HEADER_LEN + value.len();
            payload.extend_from_slice(&(length as u16).to_ne_bytes());
            payload.extend_from_slice(&kind.to_ne_bytes());
            payload.extend_from_slice(value);
            payload.resize(align4(payload.len()), 0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_mac_addresses() {
        assert_eq!(
            crate::profile::normalize_mac_address("02:00:00:00:00:10").as_deref(),
            Some("02:00:00:00:00:10")
        );
        assert!(crate::profile::normalize_mac_address("02:00:00:00:00").is_none());
        assert!(crate::profile::normalize_mac_address("02:00:00:00:00:GG").is_none());
        assert!(crate::profile::normalize_mac_address("02-00-00-00-00-10").is_none());
    }

    #[tokio::test]
    async fn local_clients_never_receive_gateway_mac_metadata() {
        let resolver = ClientMetadataResolver::default();
        let result = resolver
            .resolve(
                "127.0.0.1".parse().unwrap(),
                GatewayClientScope::Local,
                &["eth0".into()],
            )
            .await;
        assert_eq!(result, ClientMetadata::unknown("local"));
    }
}
