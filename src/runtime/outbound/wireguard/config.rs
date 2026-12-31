use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct AllowedIp {
    network: IpAddr,
    prefix: u8,
}

impl AllowedIp {
    pub(super) fn parse(value: &str) -> Result<Self> {
        let (address, prefix) = value
            .trim()
            .split_once('/')
            .with_context(|| format!("WireGuard allowed-ips `{value}` is not a CIDR"))?;
        let address = address
            .parse::<IpAddr>()
            .with_context(|| format!("invalid WireGuard allowed-ips address `{address}`"))?;
        let prefix = prefix
            .parse::<u8>()
            .with_context(|| format!("invalid WireGuard allowed-ips prefix `{prefix}`"))?;
        let max = if address.is_ipv4() { 32 } else { 128 };
        if prefix > max {
            bail!("WireGuard allowed-ips prefix {prefix} exceeds {max}");
        }
        Ok(Self {
            network: mask_ip(address, prefix),
            prefix,
        })
    }

    pub(super) fn contains(self, address: IpAddr) -> bool {
        address.is_ipv4() == self.network.is_ipv4() && mask_ip(address, self.prefix) == self.network
    }
}

/// Whether the session netstack may use `port` for its own sockets.
pub(super) fn is_ephemeral_port(port: u16) -> bool {
    port >= EPHEMERAL_PORT_START
}

pub(super) fn mask_ip(address: IpAddr, prefix: u8) -> IpAddr {
    match address {
        IpAddr::V4(address) => {
            let bits = u32::from(address);
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            IpAddr::V4(Ipv4Addr::from(bits & mask))
        }
        IpAddr::V6(address) => {
            let bits = u128::from(address);
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            IpAddr::V6(Ipv6Addr::from(bits & mask))
        }
    }
}

#[derive(Clone)]
pub(crate) struct WireGuardPeerConfig {
    pub(super) public_key: [u8; 32],
    pub(super) preshared_key: Option<[u8; 32]>,
    pub(super) allowed_ips: Vec<AllowedIp>,
    pub(super) endpoint_host: String,
    pub(super) endpoint_port: u16,
    pub(super) keepalive: Option<u16>,
    pub(super) client_id: Option<[u8; 3]>,
}

impl fmt::Debug for WireGuardPeerConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WireGuardPeerConfig")
            .field("public_key", &"<redacted>")
            .field(
                "preshared_key",
                &self.preshared_key.as_ref().map(|_| "<redacted>"),
            )
            .field("allowed_ips", &self.allowed_ips)
            .field("endpoint_host", &self.endpoint_host)
            .field("endpoint_port", &self.endpoint_port)
            .field("keepalive", &self.keepalive)
            .field("client_id", &self.client_id)
            .finish()
    }
}

impl WireGuardPeerConfig {
    pub(crate) fn endpoint_host(&self) -> &str {
        &self.endpoint_host
    }

    pub(crate) fn endpoint_port(&self) -> u16 {
        self.endpoint_port
    }

    /// Peers of a listening section may omit the endpoint and are reached
    /// at the address they last connected from.
    pub(super) fn has_endpoint(&self) -> bool {
        !self.endpoint_host.is_empty()
    }

    pub(super) fn allows(&self, address: IpAddr) -> bool {
        self.allowed_ips
            .iter()
            .any(|allowed| allowed.contains(address))
    }
}

#[derive(Clone)]
pub struct WireGuardConfig {
    pub(super) private_key: [u8; 32],
    pub(super) self_ipv4: Option<Ipv4Addr>,
    pub(super) self_ipv6: Option<Ipv6Addr>,
    pub(super) dns_servers: Vec<SocketAddr>,
    pub(super) prefer_ipv6: bool,
    pub(super) mtu: usize,
    pub(super) allow_peer_access: bool,
    pub(super) listen_port: Option<u16>,
    /// None keeps the default Screen Sharing ports.
    pub(super) passthrough_ports: Option<super::PassthroughPorts>,
    pub(super) peers: Vec<WireGuardPeerConfig>,
    pub(super) identity_digest: [u8; 32],
    pub(super) ignored_underlying_reported: Arc<AtomicBool>,
}

impl fmt::Debug for WireGuardConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WireGuardConfig")
            .field("private_key", &"<redacted>")
            .field("self_ipv4", &self.self_ipv4)
            .field("self_ipv6", &self.self_ipv6)
            .field("dns_servers", &self.dns_servers)
            .field("prefer_ipv6", &self.prefer_ipv6)
            .field("mtu", &self.mtu)
            .field("allow_peer_access", &self.allow_peer_access)
            .field("listen_port", &self.listen_port)
            .field("passthrough_ports", &self.passthrough_ports)
            .field("peers", &self.peers)
            .finish()
    }
}

impl WireGuardConfig {
    pub(in crate::runtime::outbound) fn history_fingerprint(&self) -> [u8; 32] {
        let Self {
            private_key,
            self_ipv4,
            self_ipv6,
            dns_servers,
            prefer_ipv6,
            mtu,
            allow_peer_access,
            listen_port,
            passthrough_ports,
            peers,
            identity_digest: _,
            ignored_underlying_reported: _,
        } = self;
        let dns = dns_servers
            .iter()
            .map(|address| serde_json::json!(["address", address]))
            .collect::<Vec<_>>();
        let peers = peers
            .iter()
            .map(|peer| {
                let WireGuardPeerConfig {
                    public_key,
                    preshared_key,
                    allowed_ips,
                    endpoint_host,
                    endpoint_port,
                    keepalive,
                    client_id,
                } = peer;
                let allowed = allowed_ips
                    .iter()
                    .map(|AllowedIp { network, prefix }| serde_json::json!([network, prefix]))
                    .collect::<Vec<_>>();
                serde_json::json!([
                    public_key,
                    preshared_key,
                    allowed,
                    endpoint_host,
                    endpoint_port,
                    keepalive,
                    client_id
                ])
            })
            .collect::<Vec<_>>();
        let mut fields = serde_json::json!([
            private_key,
            self_ipv4,
            self_ipv6,
            dns,
            prefer_ipv6,
            mtu,
            peers
        ]);
        // Appended only when set so existing policies keep their history.
        if let Some(fields) = fields.as_array_mut() {
            if *allow_peer_access {
                fields.push(serde_json::json!(["allow-peer-access"]));
            }
            if let Some(port) = listen_port {
                fields.push(serde_json::json!(["listen-port", port]));
            }
            if let Some(ports) = passthrough_ports {
                fields.push(serde_json::json!([
                    "peer-passthrough-ports",
                    ports.to_string()
                ]));
            }
        }
        super::super::history_digest(fields)
    }

    pub(crate) fn peers(&self) -> &[WireGuardPeerConfig] {
        &self.peers
    }

    /// Whether peers may open connections through this node, which also
    /// keeps the session running from profile load.
    pub(crate) fn peer_access(&self) -> bool {
        self.allow_peer_access
    }

    /// The ports whose peer traffic reaches the host's own network stack.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub(crate) fn passthrough_ports(&self) -> super::PassthroughPorts {
        self.passthrough_ports.clone().unwrap_or_default()
    }

    /// The policy that carries peer datagrams. A section with a listen-port
    /// always uses its own socket, so its underlying-proxy is ignored.
    pub(crate) fn transport_underlying<'a>(&self, underlying: Option<&'a str>) -> Option<&'a str> {
        let underlying = underlying.filter(|policy| *policy != "DIRECT");
        if self.listen_port.is_some() && underlying.is_some() {
            if !self
                .ignored_underlying_reported
                .swap(true, Ordering::Relaxed)
            {
                tracing::warn!("WireGuard listen-port ignores underlying-proxy");
            }
            return None;
        }
        underlying
    }

    pub(crate) fn uses_native_probe(&self) -> bool {
        self.dns_servers.is_empty()
    }

    /// Whether a peer routes `address` through a non-default `allowed-ips`
    /// entry, so the address belongs to the tunnel's private network.
    pub(crate) fn routes_private_address(&self, address: IpAddr) -> bool {
        self.peers.iter().any(|peer| {
            peer.allowed_ips
                .iter()
                .any(|allowed| allowed.prefix > 0 && allowed.contains(address))
        })
    }

    /// Whether `address` is this node's own tunnel address (`self-ip` or
    /// `self-ip-v6`).
    pub(crate) fn is_self_address(&self, address: IpAddr) -> bool {
        self.local_ip_for(address) == Some(address)
    }

    pub(super) fn local_ip_for(&self, remote: IpAddr) -> Option<IpAddr> {
        match remote {
            IpAddr::V4(_) => self.self_ipv4.map(IpAddr::V4),
            IpAddr::V6(_) => self.self_ipv6.map(IpAddr::V6),
        }
    }

    pub(super) fn peer_for(&self, address: IpAddr) -> Option<usize> {
        self.peers
            .iter()
            .enumerate()
            .flat_map(|(peer, config)| {
                config
                    .allowed_ips
                    .iter()
                    .filter(move |allowed| allowed.contains(address))
                    .map(move |allowed| (peer, allowed.prefix))
            })
            .max_by_key(|(_, prefix)| *prefix)
            .map(|(peer, _)| peer)
    }
}

/// Compile one Surge `[WireGuard name]` section into a runtime configuration,
/// resolving `private-key-keystore-name` from the same profile's [Keystore].
#[cfg(test)]
pub(crate) fn config_from_profile(
    profile: &Profile,
    section_name: &str,
) -> Result<Arc<WireGuardConfig>> {
    config_with_keystore(profile, section_name, |name| {
        crate::profile::resolve_wireguard_keystore_private_key(profile, name)
            .map_err(anyhow::Error::msg)
    })
}

/// Compile a section, resolving `private-key-keystore-name` with `keystore`.
pub(crate) fn config_with_keystore(
    profile: &Profile,
    section_name: &str,
    keystore: impl FnOnce(&str) -> Result<[u8; 32]>,
) -> Result<Arc<WireGuardConfig>> {
    let section = profile
        .sections_named("WireGuard")
        .find(|section| section.arg.as_deref() == Some(section_name))
        .with_context(|| format!("missing [WireGuard {section_name}]"))?;

    let mut private_key = None;
    let mut private_key_keystore_name = None;
    let mut self_ipv4 = None;
    let mut self_ipv6 = None;
    let mut dns_servers = Vec::new();
    let mut prefer_ipv6 = false;
    let mut mtu = DEFAULT_MTU;
    let mut allow_peer_access = None;
    let mut listen_port = None;
    let mut passthrough_ports = None;
    let mut peers = Vec::new();

    for entry in &section.entries {
        let Entry::KeyValue { key, value, .. } = entry else {
            continue;
        };
        match key.to_ascii_lowercase().as_str() {
            "private-key" => {
                set_once(
                    &mut private_key,
                    parse_key(value, "WireGuard private-key")?,
                    "private-key",
                )?;
            }
            "private-key-keystore-name" => set_once(
                &mut private_key_keystore_name,
                value.trim().to_owned(),
                "private-key-keystore-name",
            )?,
            "self-ip" => {
                let address = value
                    .trim()
                    .parse::<Ipv4Addr>()
                    .with_context(|| format!("invalid WireGuard self-ip `{value}`"))?;
                set_once(&mut self_ipv4, address, "self-ip")?;
            }
            "self-ip-v6" => {
                let address = value
                    .trim()
                    .parse::<Ipv6Addr>()
                    .with_context(|| format!("invalid WireGuard self-ip-v6 `{value}`"))?;
                set_once(&mut self_ipv6, address, "self-ip-v6")?;
            }
            "dns-server" => {
                for value in split_quoted_csv(value)? {
                    // The device's resolvers are rarely reachable through the
                    // tunnel, so `system` is not a tunnel DNS server. Profiles
                    // that list it still load.
                    if is_system_dns_server(&value) {
                        tracing::warn!(
                            "WireGuard dns-server ignores `system`; list DNS servers reachable through the tunnel"
                        );
                        continue;
                    }
                    dns_servers.push(parse_dns_server(&value)?);
                }
            }
            "prefer-ipv6" => prefer_ipv6 = parse_bool(value, "prefer-ipv6")?,
            "mtu" => {
                mtu = value
                    .trim()
                    .parse::<usize>()
                    .with_context(|| format!("invalid WireGuard mtu `{value}`"))?;
                if !(MIN_MTU..=MAX_MTU).contains(&mtu) {
                    bail!("WireGuard mtu must be between {MIN_MTU} and {MAX_MTU}, got {mtu}");
                }
            }
            "allow-peer-access" | "accept-incoming" => set_once(
                &mut allow_peer_access,
                parse_bool(value, "allow-peer-access")?,
                "allow-peer-access",
            )?,
            "listen-port" => set_once(&mut listen_port, parse_listen_port(value)?, "listen-port")?,
            "peer-passthrough-ports" => set_once(
                &mut passthrough_ports,
                super::PassthroughPorts::parse(value)?,
                "peer-passthrough-ports",
            )?,
            "peer" => {
                for peer in split_peer_groups(value)? {
                    peers.push(parse_peer(&peer)?);
                }
            }
            other => bail!("unsupported [WireGuard {section_name}] key `{other}`"),
        }
    }

    let private_key = match (private_key, private_key_keystore_name) {
        (Some(_), Some(_)) => {
            bail!("WireGuard private-key and private-key-keystore-name can't be used together")
        }
        (Some(key), None) => key,
        (None, Some(name)) => keystore(&name)?,
        (None, None) => bail!("WireGuard section is missing private-key"),
    };
    if private_key == [0; 32] {
        bail!("WireGuard private-key must not be all zeroes");
    }
    if self_ipv4.is_none() && self_ipv6.is_none() {
        bail!("WireGuard section requires self-ip or self-ip-v6");
    }
    if peers.is_empty() {
        bail!("WireGuard section requires at least one peer");
    }
    if listen_port.is_some() {
        let mut keys = std::collections::HashSet::new();
        if !peers.iter().all(|peer| keys.insert(peer.public_key)) {
            bail!("WireGuard peers sharing a listen-port must have distinct public keys.");
        }
    } else if peers.iter().any(|peer| !peer.has_endpoint()) {
        bail!("A WireGuard peer without endpoint requires listen-port.");
    }
    // Listening for peers implies accepting their connections.
    let allow_peer_access = allow_peer_access.unwrap_or(false) || listen_port.is_some();
    for peer in &mut peers {
        peer.keepalive = match peer.keepalive {
            Some(0) => None,
            None if allow_peer_access => Some(PEER_ACCESS_KEEPALIVE),
            keepalive => keepalive,
        };
    }
    for server in &dns_servers {
        if match server.ip() {
            IpAddr::V4(_) => self_ipv4.is_none(),
            IpAddr::V6(_) => self_ipv6.is_none(),
        } {
            bail!(
                "WireGuard dns-server {} has no matching local tunnel address",
                server.ip()
            );
        }
        if !peers.iter().any(|peer| peer.allows(server.ip())) {
            bail!(
                "WireGuard dns-server {} is not covered by any peer allowed-ips route",
                server.ip()
            );
        }
    }

    let mut config = WireGuardConfig {
        private_key,
        self_ipv4,
        self_ipv6,
        dns_servers,
        prefer_ipv6,
        mtu,
        allow_peer_access,
        listen_port,
        passthrough_ports: passthrough_ports.flatten(),
        peers,
        identity_digest: [0; 32],
        ignored_underlying_reported: Arc::default(),
    };
    config.identity_digest = config_digest(&config);
    Ok(Arc::new(config))
}

pub(super) fn set_once<T>(slot: &mut Option<T>, value: T, name: &str) -> Result<()> {
    if slot.replace(value).is_some() {
        bail!("duplicate WireGuard {name}");
    }
    Ok(())
}

pub(super) fn parse_listen_port(value: &str) -> Result<u16> {
    value
        .trim()
        .parse::<u16>()
        .ok()
        .context("listen-port must be between 0 and 65535.")
}

pub(super) fn parse_bool(value: &str, name: &str) -> Result<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "true" | "yes" | "on" | "1" => Ok(true),
        "false" | "no" | "off" | "0" => Ok(false),
        _ => bail!("WireGuard {name} expects a Boolean, got `{value}`"),
    }
}

pub(super) fn parse_key(value: &str, label: &str) -> Result<[u8; 32]> {
    crate::profile::decode_wireguard_key(value)
        .with_context(|| format!("{label} must be 32 bytes of Base64 or hexadecimal"))
}

fn is_system_dns_server(value: &str) -> bool {
    value
        .trim()
        .trim_matches('"')
        .eq_ignore_ascii_case("system")
}

pub(super) fn parse_dns_server(value: &str) -> Result<SocketAddr> {
    let value = value.trim().trim_matches('"');
    if is_system_dns_server(value) {
        bail!(
            "WireGuard dns-server does not accept `system`; list DNS servers reachable through the tunnel"
        );
    }
    let address = if let Ok(address) = value.parse::<SocketAddr>() {
        address
    } else {
        SocketAddr::new(
            value
                .parse::<IpAddr>()
                .with_context(|| format!("invalid WireGuard dns-server `{value}`"))?,
            53,
        )
    };
    if address.port() == 0 || address.ip().is_unspecified() || address.ip().is_multicast() {
        bail!("WireGuard dns-server `{value}` must be a unicast address with a nonzero port");
    }
    Ok(address)
}

pub(super) fn split_quoted_csv(value: &str) -> Result<Vec<String>> {
    let mut values = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    let mut escaped = false;
    for character in value.chars() {
        if escaped {
            current.push(character);
            escaped = false;
            continue;
        }
        match character {
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            ',' if !quoted => {
                if !current.trim().is_empty() {
                    values.push(current.trim().to_string());
                }
                current.clear();
            }
            _ => current.push(character),
        }
    }
    if quoted {
        bail!("unterminated quoted WireGuard value");
    }
    if !current.trim().is_empty() {
        values.push(current.trim().to_string());
    }
    Ok(values)
}

pub(super) fn split_peer_groups(value: &str) -> Result<Vec<String>> {
    let mut groups = Vec::new();
    let mut start = None;
    let mut depth = 0u32;
    let mut quoted = false;
    let mut escaped = false;
    for (index, character) in value.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match character {
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            '(' if !quoted => {
                if depth == 0 {
                    start = Some(index + 1);
                }
                depth += 1;
            }
            ')' if !quoted => {
                if depth == 0 {
                    bail!("WireGuard peer has an unmatched closing parenthesis");
                }
                depth -= 1;
                if depth == 0 {
                    let start = start.take().expect("peer group start");
                    groups.push(value[start..index].trim().to_string());
                }
            }
            _ => {}
        }
    }
    if quoted || depth != 0 {
        bail!("WireGuard peer definition is unterminated");
    }
    if groups.is_empty() || value.replace(',', "").trim().is_empty() {
        bail!("WireGuard peer definition must be parenthesized");
    }
    let mut outside = String::new();
    let mut depth = 0u32;
    let mut quoted = false;
    for character in value.chars() {
        match character {
            '"' => quoted = !quoted,
            '(' if !quoted => depth += 1,
            ')' if !quoted => depth = depth.saturating_sub(1),
            ',' if depth == 0 && !quoted => {}
            character if depth == 0 && !character.is_whitespace() => outside.push(character),
            _ => {}
        }
    }
    if !outside.is_empty() {
        bail!("unexpected text outside WireGuard peer parentheses: `{outside}`");
    }
    Ok(groups)
}

pub(super) fn parse_peer(value: &str) -> Result<WireGuardPeerConfig> {
    let synthetic = format!("wireguard,{value}");
    let parsed = crate::profile::parse_proxy_body(&synthetic).map_err(anyhow::Error::msg)?;
    if !parsed.positional.is_empty() {
        bail!("WireGuard peer contains an unkeyed value; quote comma-separated allowed-ips");
    }
    for key in parsed.params.keys() {
        if ![
            "public-key",
            "preshared-key",
            "allowed-ips",
            "endpoint",
            "keepalive",
            "client-id",
        ]
        .iter()
        .any(|allowed| key.eq_ignore_ascii_case(allowed))
        {
            bail!("unsupported WireGuard peer field `{key}`");
        }
    }
    let param = |name: &str| {
        parsed
            .params
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    };
    let public_key = parse_key(
        param("public-key").context("WireGuard peer is missing public-key")?,
        "WireGuard peer public-key",
    )?;
    if public_key == [0; 32] {
        bail!("WireGuard peer public-key must not be all zeroes");
    }
    let preshared_key = param("preshared-key")
        .map(|value| parse_key(value, "WireGuard peer preshared-key"))
        .transpose()?;
    let allowed_ips =
        split_quoted_csv(param("allowed-ips").context("WireGuard peer is missing allowed-ips")?)?
            .into_iter()
            .map(|value| AllowedIp::parse(&value))
            .collect::<Result<Vec<_>>>()?;
    if allowed_ips.is_empty() {
        bail!("WireGuard peer allowed-ips must not be empty");
    }
    // Whether a peer may omit it depends on the section's listen-port.
    let (endpoint_host, endpoint_port) = param("endpoint")
        .map(parse_endpoint)
        .transpose()?
        .unwrap_or_default();
    let keepalive = param("keepalive")
        .map(|value| {
            value
                .trim()
                .parse::<u16>()
                .with_context(|| format!("invalid WireGuard peer keepalive `{value}`"))
        })
        .transpose()?;
    let client_id = param("client-id").map(parse_client_id).transpose()?;
    Ok(WireGuardPeerConfig {
        public_key,
        preshared_key,
        allowed_ips,
        endpoint_host,
        endpoint_port,
        keepalive,
        client_id,
    })
}

pub(super) fn parse_endpoint(value: &str) -> Result<(String, u16)> {
    let value = value.trim().trim_matches('"');
    if let Ok(address) = value.parse::<SocketAddr>() {
        if address.port() == 0 {
            bail!("WireGuard peer endpoint port must not be zero");
        }
        return Ok((address.ip().to_string(), address.port()));
    }
    let (host, port) = value
        .rsplit_once(':')
        .with_context(|| format!("WireGuard peer endpoint `{value}` must include a port"))?;
    let host = host.trim().trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() || host.contains(':') {
        bail!("invalid WireGuard peer endpoint host `{host}`");
    }
    let port = port
        .trim()
        .parse::<u16>()
        .with_context(|| format!("invalid WireGuard peer endpoint port `{port}`"))?;
    if port == 0 {
        bail!("WireGuard peer endpoint port must not be zero");
    }
    Ok((host.to_string(), port))
}

pub(super) fn parse_client_id(value: &str) -> Result<[u8; 3]> {
    let value = value.trim().trim_matches('"');
    if value.contains('/') {
        let values = value
            .split('/')
            .map(|part| {
                part.parse::<u8>()
                    .with_context(|| format!("invalid WireGuard peer client-id `{value}`"))
            })
            .collect::<Result<Vec<_>>>()?;
        return values
            .try_into()
            .map_err(|_| anyhow::anyhow!("WireGuard peer client-id requires three decimal bytes"));
    }
    let hex = value.strip_prefix("0x").unwrap_or(value);
    if hex.len() == 6 && hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        let mut output = [0; 3];
        for (index, pair) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
            output[index] =
                u8::from_str_radix(std::str::from_utf8(pair).expect("ASCII client-id hex"), 16)?;
        }
        return Ok(output);
    }
    base64::engine::general_purpose::STANDARD
        .decode(value)
        .with_context(|| format!("invalid WireGuard peer client-id `{value}`"))?
        .try_into()
        .map_err(|_| anyhow::anyhow!("WireGuard peer client-id Base64 must decode to three bytes"))
}

/// Digest of the parsed section settings that identify a session.
pub(super) fn config_digest(config: &WireGuardConfig) -> [u8; 32] {
    let WireGuardConfig {
        private_key,
        self_ipv4,
        self_ipv6,
        dns_servers,
        prefer_ipv6,
        mtu,
        allow_peer_access,
        listen_port,
        passthrough_ports,
        peers,
        ..
    } = config;
    let (prefer_ipv6, allow_peer_access) = (*prefer_ipv6, *allow_peer_access);
    let mut digest = blake3::Hasher::new();
    digest.update(private_key);
    digest.update(self_ipv4.map_or([0; 4], |ip| ip.octets()).as_slice());
    digest.update(self_ipv6.map_or([0; 16], |ip| ip.octets()).as_slice());
    digest.update(&[u8::from(prefer_ipv6)]);
    digest.update(&mtu.to_le_bytes());
    if allow_peer_access {
        digest.update(b"allow-peer-access\0");
    }
    if let Some(port) = listen_port {
        digest.update(b"listen-port\0");
        digest.update(&port.to_le_bytes());
    }
    if let Some(ports) = passthrough_ports {
        digest.update(format!("peer-passthrough-ports\0{ports}\0").as_bytes());
    }
    for server in dns_servers {
        digest.update(format!("{server}\0").as_bytes());
    }
    for peer in peers {
        digest.update(&peer.public_key);
        digest.update(peer.preshared_key.as_ref().map_or(&[0; 32], |key| key));
        digest.update(peer.endpoint_host.as_bytes());
        digest.update(&peer.endpoint_port.to_le_bytes());
        digest.update(&peer.keepalive.unwrap_or(0).to_le_bytes());
        digest.update(&peer.client_id.unwrap_or([0; 3]));
        for allowed in &peer.allowed_ips {
            digest.update(format!("{allowed:?}\0").as_bytes());
        }
    }
    *digest.finalize().as_bytes()
}
