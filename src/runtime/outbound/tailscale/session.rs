use super::*;
use base64::Engine as _;
use tokio::io::{AsyncRead, AsyncWrite};

const POLICY_PROXY_AUTH_REQUIRED: &[u8] = b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"spike\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

pub(super) struct PolicyHttpProxy {
    pub(super) address: SocketAddr,
    token: String,
    dials: Arc<RwLock<ProxyDials>>,
    /// Whether DERP and control connections use policy dials rather than
    /// the direct dial.
    routed: (bool, bool),
    pub(super) task: JoinHandle<()>,
}

fn encode_policy_proxy_basic_auth(token: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(format!("spike:{token}"))
}

struct ProxyDials {
    derp: UnderlyingDial,
    control: UnderlyingDial,
}

pub(super) fn direct_transport_dial(dial_options: super::super::DialOptions) -> UnderlyingDial {
    Arc::new(move |host: String, port: u16| {
        Box::pin(async move {
            Ok(AnyStream::new(
                super::super::tcp_connect(&host, port, dial_options)
                    .await
                    .with_context(|| format!("direct Tailscale transport to {host}:{port}"))?,
            ))
        })
    })
}

impl PolicyHttpProxy {
    /// Start a proxy when either connection kind routes through a policy, or
    /// when `bound` direct connections must leave through the policy's
    /// interface, which the daemon's own sockets cannot do.
    pub(super) async fn for_transport(
        transport: PolicyTransportDials,
        direct_dial: UnderlyingDial,
        control_host: String,
        bound: bool,
    ) -> Result<Option<Self>> {
        let routed = (transport.derp.is_some(), transport.control.is_some());
        if routed == (false, false) && !bound {
            return Ok(None);
        }
        let mut proxy = Self::start(
            transport.derp.unwrap_or_else(|| Arc::clone(&direct_dial)),
            transport.control.unwrap_or(direct_dial),
            control_host,
        )
        .await?;
        proxy.routed = routed;
        Ok(Some(proxy))
    }

    pub(super) async fn start(
        derp_dial: UnderlyingDial,
        control_dial: UnderlyingDial,
        control_host: String,
    ) -> Result<Self> {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .context("bind Tailscale policy HTTP proxy")?;
        let address = listener
            .local_addr()
            .context("read Tailscale policy proxy address")?;
        let secret: [u8; 16] = rand::random();
        let token = hex::encode(secret);
        let expected_auth = Arc::<str>::from(encode_policy_proxy_basic_auth(&token));
        let dials = Arc::new(RwLock::new(ProxyDials {
            derp: derp_dial,
            control: control_dial,
        }));
        let permits = Arc::new(tokio::sync::Semaphore::new(POLICY_PROXY_MAX_CONNECTIONS));
        let accept_dials = Arc::clone(&dials);
        let task = crate::runtime::dns::spawn_connector_task(async move {
            loop {
                let Ok(permit) = Arc::clone(&permits).acquire_owned().await else {
                    return;
                };
                let (stream, peer) = match listener.accept().await {
                    Ok(accepted) => accepted,
                    Err(error) => {
                        debug!(%error, "Tailscale policy proxy accept stopped");
                        return;
                    }
                };
                let (derp_dial, control_dial) = {
                    let dials = accept_dials
                        .read()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    (Arc::clone(&dials.derp), Arc::clone(&dials.control))
                };
                let control_host = control_host.clone();
                let expected_auth = Arc::clone(&expected_auth);
                crate::runtime::dns::spawn_connector_task(async move {
                    let _permit = permit;
                    if let Err(error) = serve_policy_proxy_connection(
                        stream,
                        derp_dial,
                        control_dial,
                        &control_host,
                        &expected_auth,
                    )
                    .await
                    {
                        debug!(%peer, %error, "Tailscale policy proxy connection failed");
                    }
                });
            }
        });
        Ok(Self {
            address,
            token,
            dials,
            routed: (true, true),
            task,
        })
    }

    pub(super) fn proxy_url(&self) -> String {
        format!("http://spike:{}@{}", self.token, self.address)
    }

    #[cfg(test)]
    pub(super) fn proxy_authorization_header(&self) -> String {
        format!(
            "Proxy-Authorization: Basic {}\r\n",
            encode_policy_proxy_basic_auth(&self.token)
        )
    }

    /// Whether `transport` routes the same connection kinds as this proxy.
    pub(super) fn accepts(&self, transport: &PolicyTransportDials) -> bool {
        self.routed == (transport.derp.is_some(), transport.control.is_some())
    }

    /// Route later connections through `transport`; established ones stay.
    pub(super) fn rebind(&self, transport: PolicyTransportDials) {
        let mut dials = self
            .dials
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(derp) = transport.derp {
            dials.derp = derp;
        }
        if let Some(control) = transport.control {
            dials.control = control;
        }
    }
}

impl Drop for PolicyHttpProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn has_valid_proxy_auth(headers: &[u8], expected_basic_token: &[u8]) -> bool {
    let Ok(headers_str) = std::str::from_utf8(headers) else {
        return false;
    };
    let mut found = None;
    for line in headers_str.split("\r\n") {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.trim().eq_ignore_ascii_case("proxy-authorization") {
            if found.is_some() {
                return false;
            }
            found = Some(value.trim());
        }
    }
    let Some(value) = found else {
        return false;
    };
    let Some((scheme, token)) = value.split_once(|character: char| character.is_ascii_whitespace())
    else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("basic") {
        return false;
    }
    crate::runtime::auth::constant_time_eq(expected_basic_token, token.trim().as_bytes())
}

pub(super) async fn serve_policy_proxy_connection(
    client: TcpStream,
    derp_dial: UnderlyingDial,
    control_dial: UnderlyingDial,
    control_host: &str,
    expected_basic_token: &str,
) -> Result<()> {
    let mut client = spike_transport::TcpTrafficContext::capture().meter(client);
    let mut request = Vec::with_capacity(1024);
    let header_end = tokio::time::timeout(POLICY_PROXY_HEADER_TIMEOUT, async {
        loop {
            if let Some(position) = find_bytes(&request, b"\r\n\r\n") {
                return Ok::<_, anyhow::Error>(position + 4);
            }
            ensure!(
                request.len() < POLICY_PROXY_HEADER_LIMIT,
                "Tailscale policy proxy request headers exceed {POLICY_PROXY_HEADER_LIMIT} bytes"
            );
            let mut chunk = [0_u8; 2048];
            let read = client
                .read(&mut chunk)
                .await
                .context("read Tailscale policy proxy request")?;
            ensure!(
                read != 0,
                "Tailscale policy proxy request closed before headers"
            );
            request.extend_from_slice(&chunk[..read]);
        }
    })
    .await
    .context("Tailscale policy proxy request headers timed out")??;
    let first_line_end = find_bytes(&request[..header_end], b"\r\n")
        .context("Tailscale policy proxy request has no request line")?;
    let first_line = std::str::from_utf8(&request[..first_line_end])
        .context("Tailscale policy proxy request line is not UTF-8")?;
    let mut fields = first_line.split_whitespace();
    let method = fields.next().context("missing proxy request method")?;
    let target = fields.next().context("missing proxy request target")?;
    let version = fields.next().context("missing proxy HTTP version")?;
    ensure!(fields.next().is_none(), "malformed proxy request line");

    let header_block_start = (first_line_end + 2).min(header_end - 4);
    let headers = &request[header_block_start..header_end - 4];
    if !has_valid_proxy_auth(headers, expected_basic_token.as_bytes()) {
        let _ = client.write_all(POLICY_PROXY_AUTH_REQUIRED).await;
        bail!("Tailscale policy proxy authentication required");
    }

    let connect = method.eq_ignore_ascii_case("CONNECT");
    let (host, port, origin_target) = if connect {
        let authority = target
            .parse::<http::uri::Authority>()
            .context("invalid Tailscale CONNECT authority")?;
        (
            authority.host().to_string(),
            authority.port_u16().unwrap_or(443),
            None,
        )
    } else {
        let uri = target
            .parse::<http::Uri>()
            .context("invalid Tailscale absolute proxy URI")?;
        let authority = uri
            .authority()
            .context("absolute proxy URI has no authority")?;
        let port = authority.port_u16().unwrap_or_else(|| {
            if uri.scheme_str() == Some("https") {
                443
            } else {
                80
            }
        });
        let origin = uri.path_and_query().map_or("/", |value| value.as_str());
        (authority.host().to_string(), port, Some(origin.to_string()))
    };

    let mut remote = if host
        .trim_end_matches('.')
        .eq_ignore_ascii_case(control_host)
    {
        control_dial(host.clone(), port)
            .await
            .with_context(|| format!("route Tailscale control connection to {host}:{port}"))?
    } else {
        derp_dial(host.clone(), port)
            .await
            .with_context(|| format!("Tailscale DERP via underlying policy to {host}:{port}"))?
    };

    if connect {
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .context("write Tailscale policy proxy CONNECT response")?;
        if request.len() > header_end {
            remote
                .write_all(&request[header_end..])
                .await
                .context("forward early CONNECT payload")?;
        }
    } else {
        let origin_target = origin_target.context("missing origin-form request target")?;
        let headers_str = std::str::from_utf8(headers)
            .context("Tailscale policy proxy request headers are not UTF-8")?;
        let has_upgrade = headers_str.split("\r\n").any(|line| {
            line.split_once(':')
                .is_some_and(|(name, _)| name.trim().eq_ignore_ascii_case("upgrade"))
        });
        let mut rewritten = Vec::with_capacity(request.len() + 24);
        rewritten.extend_from_slice(method.as_bytes());
        rewritten.push(b' ');
        rewritten.extend_from_slice(origin_target.as_bytes());
        rewritten.push(b' ');
        rewritten.extend_from_slice(version.as_bytes());
        rewritten.extend_from_slice(b"\r\n");
        for line in headers_str.split("\r\n") {
            if line.is_empty() {
                continue;
            }
            if let Some((name, _)) = line.split_once(':') {
                let name = name.trim();
                if name.eq_ignore_ascii_case("proxy-authorization")
                    || name.eq_ignore_ascii_case("proxy-connection")
                    || (!has_upgrade && name.eq_ignore_ascii_case("connection"))
                {
                    continue;
                }
            }
            rewritten.extend_from_slice(line.as_bytes());
            rewritten.extend_from_slice(b"\r\n");
        }
        if !has_upgrade {
            rewritten.extend_from_slice(b"Connection: close\r\n");
        }
        rewritten.extend_from_slice(b"\r\n");
        rewritten.extend_from_slice(&request[header_end..]);
        remote
            .write_all(&rewritten)
            .await
            .context("forward Tailscale policy HTTP request")?;
    }
    let _ = tokio::io::copy_bidirectional_with_sizes(
        &mut client,
        &mut remote,
        POLICY_PROXY_COPY_BUFFER,
        POLICY_PROXY_COPY_BUFFER,
    )
    .await;
    Ok(())
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

pub(super) fn parse_socks_listener(line: &str) -> Option<SocketAddr> {
    let marker = "SOCKS5 listening on ";
    let address = line.split_once(marker)?.1.split_whitespace().next()?;
    address.parse().ok()
}

pub(super) fn ensure_daemon_alive(child: &mut Child) -> Result<()> {
    match child.try_wait().context("inspect Tailscale daemon")? {
        None => Ok(()),
        Some(status) => bail!("Tailscale daemon exited during startup with {status}"),
    }
}

pub(super) async fn configure_daemon(
    binaries: &Binaries,
    config: &TailscaleConfig,
    socket_path: &Path,
    state_directory: &Path,
    timeout: Duration,
    observe: impl FnMut(registration::Progress) -> Result<()>,
) -> Result<()> {
    register_daemon(
        binaries,
        config,
        socket_path,
        state_directory,
        timeout,
        RegistrationPurpose::Runtime,
        observe,
    )
    .await?;
    status::wait_for_running(binaries, socket_path, timeout).await?;
    if config.exit_node == ExitNodeSelector::Auto {
        configure_automatic_exit_node(binaries, socket_path, timeout + INITIALIZATION_ALLOWANCE)
            .await?;
    }
    Ok(())
}

// Registration is shared with draft authorization; exit-node discovery belongs
// to runtime configuration and is not proof of a completed login.
pub(super) enum RegistrationPurpose {
    Runtime,
    Authorization,
}

/// Peers reach this node only when the runtime configuration allows it;
/// draft authorization never accepts incoming connections.
pub(super) fn peer_access_args(
    config: &TailscaleConfig,
    purpose: &RegistrationPurpose,
) -> [String; 3] {
    let runtime = matches!(purpose, RegistrationPurpose::Runtime);
    [
        format!("--shields-up={}", !(runtime && config.peer_access())),
        format!(
            "--advertise-exit-node={}",
            runtime && config.advertise_exit_node
        ),
        format!(
            "--advertise-routes={}",
            if runtime {
                config.advertise_routes.join(",")
            } else {
                String::new()
            }
        ),
    ]
}

pub(super) async fn register_daemon(
    binaries: &Binaries,
    config: &TailscaleConfig,
    socket_path: &Path,
    state_directory: &Path,
    timeout: Duration,
    purpose: RegistrationPurpose,
    observe: impl FnMut(registration::Progress) -> Result<()>,
) -> Result<()> {
    let auth_file = match config.auth_key.as_deref() {
        Some(auth_key) => Some(AuthKeyFile::create(state_directory, auth_key)?),
        None => None,
    };
    let command_timeout = timeout + INITIALIZATION_ALLOWANCE;
    let mut command = Command::new(&binaries.tailscale);
    command
        .arg(format!("--socket={}", socket_path.display()))
        .arg("up")
        .arg("--reset")
        .arg("--json")
        .arg(format!("--timeout={}ms", command_timeout.as_millis()))
        .arg(match purpose {
            RegistrationPurpose::Runtime => "--accept-dns=true",
            RegistrationPurpose::Authorization => "--accept-dns=false",
        })
        .arg(match purpose {
            RegistrationPurpose::Runtime => "--accept-routes=true",
            RegistrationPurpose::Authorization => "--accept-routes=false",
        })
        .args(peer_access_args(config, &purpose))
        .arg("--report-posture=false")
        .arg(format!("--login-server={}", config.control_url))
        .arg(format!(
            "--exit-node={}",
            match (&purpose, &config.exit_node) {
                (RegistrationPurpose::Runtime, ExitNodeSelector::Explicit(selector)) =>
                    selector.as_str(),
                _ => "",
            }
        ))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(target_os = "linux")]
    command.arg("--netfilter-mode=off");
    if let Some(hostname) = config.hostname.as_deref() {
        command.arg(format!("--hostname={hostname}"));
    }
    if let Some(auth_file) = auth_file.as_ref() {
        command.arg(format!("--auth-key=file:{}", auth_file.path.display()));
    }
    let cleanups = auth_file
        .map(AuthKeyFile::defer_cleanup)
        .into_iter()
        .collect();
    let (status, auth_key_problem) = tokio::time::timeout(
        command_timeout + Duration::from_secs(1),
        registration::run(&mut command, cleanups, observe),
    )
    .await
    .context("Tailscale registration command timed out")?
    .with_context(|| {
        format!(
            "run official Tailscale CLI `{}`; install tailscale or set SPIKE_TAILSCALE",
            Path::new(&binaries.tailscale).display()
        )
    })?;
    if !status.success() {
        if config.interactive_login {
            bail!(
                "Tailscale interactive-login state is not authorized; complete login with the same state directory or use auth-key"
            );
        }
        if let Some(problem) = auth_key_problem.filter(|_| config.auth_key.is_some()) {
            return Err(anyhow::Error::new(problem)
                .context(format!("Tailscale registration failed with {status}")));
        }
        bail!("Tailscale registration failed with {status}");
    }
    Ok(())
}

async fn configure_automatic_exit_node(
    binaries: &Binaries,
    socket_path: &Path,
    timeout: Duration,
) -> Result<()> {
    let deadline = tokio::time::Instant::now() + timeout;
    let selected = loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        ensure!(
            !remaining.is_zero(),
            "Tailscale exit-node=auto did not discover exactly one online exit node before timeout"
        );
        let value = query_daemon_status(binaries, socket_path, remaining, "exit-node=auto").await?;
        match automatic_exit_node(&value) {
            Ok(selected) => break selected,
            Err(_) => tokio::time::sleep(EXIT_NODE_POLL_INTERVAL.min(remaining)).await,
        }
    };
    let output = tokio::time::timeout(
        timeout,
        Command::new(&binaries.tailscale)
            .arg(format!("--socket={}", socket_path.display()))
            .arg("set")
            .arg(format!("--exit-node={selected}"))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .managed_output(),
    )
    .await
    .context("Tailscale exit-node=auto selection timed out")?
    .context("select automatic Tailscale exit node")?;
    ensure!(
        output.status.success(),
        "Tailscale failed to select automatic exit node with {}",
        output.status
    );
    Ok(())
}

pub(super) async fn socks5_udp_associate<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
) -> Result<SocketAddr> {
    stream
        .write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;
    let mut header = [0_u8; 4];
    stream.read_exact(&mut header[..2]).await?;
    ensure!(
        header[0] == 0x05,
        "invalid Tailscale SOCKS5 UDP response version"
    );
    if header[1] != 0x00 {
        return Err(
            anyhow::Error::new(super::super::Socks5Rejected { code: header[1] })
                .context("Tailscale SOCKS5 UDP associate failed"),
        );
    }
    stream.read_exact(&mut header[2..]).await?;
    match header[3] {
        0x01 => {
            let mut address = [0_u8; 6];
            stream.read_exact(&mut address).await?;
            Ok(SocketAddr::new(
                IpAddr::V4(std::net::Ipv4Addr::new(
                    address[0], address[1], address[2], address[3],
                )),
                u16::from_be_bytes([address[4], address[5]]),
            ))
        }
        0x04 => {
            let mut address = [0_u8; 18];
            stream.read_exact(&mut address).await?;
            let ip: [u8; 16] = address[..16].try_into().expect("fixed IPv6 length");
            Ok(SocketAddr::new(
                IpAddr::V6(std::net::Ipv6Addr::from(ip)),
                u16::from_be_bytes([address[16], address[17]]),
            ))
        }
        0x03 => bail!("Tailscale SOCKS5 UDP relay returned a domain address"),
        atyp => bail!("Tailscale SOCKS5 UDP relay returned unknown address type {atyp}"),
    }
}

pub(super) fn encode_socks5_udp(destination: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut packet = vec![0, 0, 0];
    match destination.ip() {
        IpAddr::V4(address) => {
            packet.push(0x01);
            packet.extend_from_slice(&address.octets());
        }
        IpAddr::V6(address) => {
            packet.push(0x04);
            packet.extend_from_slice(&address.octets());
        }
    }
    packet.extend_from_slice(&destination.port().to_be_bytes());
    packet.extend_from_slice(payload);
    packet
}

pub(super) fn parse_socks5_udp(packet: &[u8]) -> Result<(SocketAddr, &[u8])> {
    ensure!(
        packet.len() >= 4 && packet[0..3] == [0, 0, 0],
        "invalid Tailscale SOCKS5 UDP packet"
    );
    match packet[3] {
        0x01 => {
            ensure!(packet.len() >= 10, "short Tailscale SOCKS5 IPv4 UDP packet");
            Ok((
                SocketAddr::new(
                    IpAddr::V4(std::net::Ipv4Addr::new(
                        packet[4], packet[5], packet[6], packet[7],
                    )),
                    u16::from_be_bytes([packet[8], packet[9]]),
                ),
                &packet[10..],
            ))
        }
        0x04 => {
            ensure!(packet.len() >= 22, "short Tailscale SOCKS5 IPv6 UDP packet");
            let address: [u8; 16] = packet[4..20].try_into().expect("checked IPv6 length");
            Ok((
                SocketAddr::new(
                    IpAddr::V6(std::net::Ipv6Addr::from(address)),
                    u16::from_be_bytes([packet[20], packet[21]]),
                ),
                &packet[22..],
            ))
        }
        atyp => bail!("unsupported Tailscale SOCKS5 UDP address type {atyp}"),
    }
}

pub(super) fn build_dns_query(id: u16, host: &str, query_type: u16) -> Result<Vec<u8>> {
    let mut query = Vec::with_capacity(host.len() + 32);
    query.extend_from_slice(&id.to_be_bytes());
    query.extend_from_slice(&0x0100u16.to_be_bytes());
    query.extend_from_slice(&1u16.to_be_bytes());
    query.extend_from_slice(&[0; 6]);
    let mut encoded = 1usize;
    for label in host.split('.') {
        ensure!(
            !label.is_empty() && label.len() <= 63,
            "invalid Tailscale DNS label in `{host}`"
        );
        encoded += label.len() + 1;
        ensure!(encoded <= 255, "Tailscale DNS name `{host}` is too long");
        query.push(u8::try_from(label.len()).expect("DNS label length checked"));
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0);
    query.extend_from_slice(&query_type.to_be_bytes());
    query.extend_from_slice(&1u16.to_be_bytes());
    Ok(query)
}

pub(super) struct ParsedDnsResponse {
    pub(super) addresses: Vec<IpAddr>,
    pub(super) ttl: Option<Duration>,
    pub(super) truncated: bool,
}

pub(super) fn parse_dns_response(
    message: &[u8],
    id: u16,
    query_type: u16,
) -> Result<ParsedDnsResponse> {
    ensure!(message.len() >= 12, "short Tailscale DNS response");
    ensure!(
        u16::from_be_bytes([message[0], message[1]]) == id,
        "Tailscale DNS response ID mismatch"
    );
    let flags = u16::from_be_bytes([message[2], message[3]]);
    ensure!(
        flags & 0x8000 != 0,
        "Tailscale DNS packet is not a response"
    );
    ensure!(
        flags & 0x000f == 0,
        "Tailscale DNS response returned rcode {}",
        flags & 0x000f
    );
    let questions = usize::from(u16::from_be_bytes([message[4], message[5]]));
    let answers = usize::from(u16::from_be_bytes([message[6], message[7]]));
    let mut offset = 12;
    for _ in 0..questions {
        offset = skip_dns_name(message, offset)?;
        ensure!(
            offset + 4 <= message.len(),
            "truncated Tailscale DNS question"
        );
        offset += 4;
    }
    let mut addresses = Vec::new();
    let mut min_ttl: Option<u32> = None;
    for _ in 0..answers {
        offset = skip_dns_name(message, offset)?;
        ensure!(
            offset + 10 <= message.len(),
            "truncated Tailscale DNS answer header"
        );
        let record_type = u16::from_be_bytes([message[offset], message[offset + 1]]);
        let class = u16::from_be_bytes([message[offset + 2], message[offset + 3]]);
        let record_ttl = u32::from_be_bytes([
            message[offset + 4],
            message[offset + 5],
            message[offset + 6],
            message[offset + 7],
        ]);
        let length = usize::from(u16::from_be_bytes([
            message[offset + 8],
            message[offset + 9],
        ]));
        offset += 10;
        let end = offset
            .checked_add(length)
            .context("Tailscale DNS answer length overflow")?;
        ensure!(end <= message.len(), "truncated Tailscale DNS answer data");
        match (class, record_type, length) {
            (1, 1, 4) if query_type == 1 => {
                min_ttl = Some(min_ttl.map_or(record_ttl, |current| current.min(record_ttl)));
                addresses.push(IpAddr::V4(std::net::Ipv4Addr::new(
                    message[offset],
                    message[offset + 1],
                    message[offset + 2],
                    message[offset + 3],
                )));
            }
            (1, 28, 16) if query_type == 28 => {
                min_ttl = Some(min_ttl.map_or(record_ttl, |current| current.min(record_ttl)));
                let address: [u8; 16] = message[offset..end]
                    .try_into()
                    .expect("AAAA length checked");
                addresses.push(IpAddr::V6(std::net::Ipv6Addr::from(address)));
            }
            (1, 5, _) => {
                min_ttl = Some(min_ttl.map_or(record_ttl, |current| current.min(record_ttl)));
            }
            _ => {}
        }
        offset = end;
    }
    Ok(ParsedDnsResponse {
        ttl: (!addresses.is_empty())
            .then_some(min_ttl)
            .flatten()
            .map(|seconds| Duration::from_secs(u64::from(seconds))),
        addresses,
        truncated: flags & 0x0200 != 0,
    })
}

fn skip_dns_name(message: &[u8], mut offset: usize) -> Result<usize> {
    loop {
        let length = *message
            .get(offset)
            .context("truncated Tailscale DNS name")?;
        if length & 0xc0 == 0xc0 {
            ensure!(
                offset + 2 <= message.len(),
                "truncated Tailscale DNS name pointer"
            );
            return Ok(offset + 2);
        }
        ensure!(length & 0xc0 == 0, "invalid Tailscale DNS name label");
        offset += 1;
        if length == 0 {
            return Ok(offset);
        }
        offset = offset
            .checked_add(usize::from(length))
            .context("Tailscale DNS name overflow")?;
        ensure!(
            offset <= message.len(),
            "truncated Tailscale DNS name label"
        );
    }
}

pub(super) fn automatic_exit_node(value: &serde_json::Value) -> Result<String> {
    let mut candidates = Vec::new();
    if let Some(peers) = value.get("Peer").and_then(serde_json::Value::as_object) {
        for peer in peers.values() {
            if !peer
                .get("ExitNodeOption")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false)
                || !peer
                    .get("Online")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false)
            {
                continue;
            }
            let Some(address) = peer
                .get("TailscaleIPs")
                .and_then(serde_json::Value::as_array)
                .and_then(|addresses| addresses.first())
                .and_then(serde_json::Value::as_str)
            else {
                continue;
            };
            candidates.push(address.to_string());
        }
    }
    ensure!(
        candidates.len() == 1,
        "Tailscale exit-node=auto requires exactly one online exit node, found {}",
        candidates.len()
    );
    Ok(candidates.remove(0))
}

/// What a daemon status refresh updates for one session.
pub(super) struct StatusTargets<'a> {
    pub(super) sink: Option<&'a DynamicRouteSink>,
    pub(super) magic_dns: &'a RwLock<MagicDnsRecords>,
    pub(super) split_dns: &'a RwLock<Vec<SplitDnsRoute>>,
    pub(super) dns_reachability: &'a dns_reachability::DnsReachability,
    /// Bare node names join the MagicDNS records and the routes.
    pub(super) short_names: bool,
}

pub(super) async fn refresh_dynamic_routes(
    binaries: &Binaries,
    socket_path: &Path,
    targets: StatusTargets<'_>,
    timeout: Duration,
) -> Result<()> {
    let StatusTargets {
        sink,
        magic_dns,
        split_dns,
        dns_reachability,
        short_names,
    } = targets;
    let value = query_daemon_status(binaries, socket_path, timeout, "dynamic routes").await?;
    *magic_dns
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) =
        magic_dns_from_status(&value, short_names);
    // DNS routes come from a separate daemon query; a daemon that cannot
    // report them keeps the previous routes instead of failing the session.
    match tokio::time::timeout(timeout, status::query_dns(binaries, socket_path)).await {
        Ok(Ok(dns)) => {
            *split_dns
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) =
                split_dns_routes_from_status(&dns);
        }
        Ok(Err(error)) => debug!(
            error = %format!("{error:#}"),
            "Tailscale DNS status is unavailable; retaining split DNS routes"
        ),
        Err(_) => debug!("Tailscale DNS status query timed out; retaining split DNS routes"),
    }
    dns_reachability.update(
        &value,
        &split_dns
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner()),
    );
    if let Some(sink) = sink {
        let routes = dynamic_routes_from_status(&value, short_names);
        let route_count = routes.addresses.len();
        let suffix_count = routes.domain_suffixes.len();
        ensure!(sink.replace(routes), "Tailscale route consumer stopped");
        debug!(
            policy = %sink.policy,
            route_count,
            suffix_count,
            "refreshed Tailscale dynamic policy routes"
        );
    }
    Ok(())
}

/// The tailnet's MagicDNS suffix, lowercased and without its trailing dot.
fn status_magic_dns_suffix(value: &serde_json::Value) -> Option<String> {
    value
        .get("CurrentTailnet")
        .and_then(|tailnet| tailnet.get("MagicDNSSuffix"))
        .and_then(serde_json::Value::as_str)
        .map(|suffix| suffix.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|suffix| !suffix.is_empty())
}

/// A node's MagicDNS name, lowercased and without its trailing dot.
fn status_dns_name(node: &serde_json::Value) -> Option<String> {
    node.get("DNSName")
        .and_then(serde_json::Value::as_str)
        .map(|name| name.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|name| !name.is_empty())
}

/// The bare node name of a MagicDNS name in the tailnet: `nas` for
/// `nas.<suffix>`. Names outside the suffix have none.
fn magic_dns_short_name<'a>(name: &'a str, suffix: &str) -> Option<&'a str> {
    let short = name.strip_suffix(suffix)?.strip_suffix('.')?;
    (!short.is_empty() && !short.contains('.')).then_some(short)
}

/// This node and its peers, in status order.
fn status_nodes(value: &serde_json::Value) -> impl Iterator<Item = &serde_json::Value> {
    value.get("Self").into_iter().chain(
        value
            .get("Peer")
            .and_then(serde_json::Value::as_object)
            .into_iter()
            .flat_map(|peers| peers.values()),
    )
}

/// The MagicDNS name and tailnet addresses of each node that has both, in
/// status order. Records and routes take their names from the same nodes.
fn status_named_nodes(
    value: &serde_json::Value,
) -> impl Iterator<Item = (String, Vec<IpAddr>)> + '_ {
    status_nodes(value).filter_map(|node| {
        let name = status_dns_name(node)?;
        let addresses = node
            .get("TailscaleIPs")
            .and_then(serde_json::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(serde_json::Value::as_str)
            .filter_map(|address| address.parse::<IpAddr>().ok())
            .collect::<Vec<_>>();
        (!addresses.is_empty()).then_some((name, addresses))
    })
}

/// Routes for the tailnet: its MagicDNS suffix, peer addresses and, with
/// `short_names`, the bare names of its nodes.
pub(super) fn dynamic_routes_from_status(
    value: &serde_json::Value,
    short_names: bool,
) -> crate::runtime::network::DynamicPolicyRoutes {
    let mut routes = crate::runtime::network::DynamicPolicyRoutes::default();
    if let Some(suffix) = status_magic_dns_suffix(value) {
        if short_names {
            routes.domains.extend(
                status_named_nodes(value).filter_map(|(name, _)| {
                    magic_dns_short_name(&name, &suffix).map(str::to_string)
                }),
            );
        }
        routes.domain_suffixes.push(suffix);
    }
    if let Some(peers) = value.get("Peer").and_then(serde_json::Value::as_object) {
        routes.addresses.extend(peers.values().flat_map(|peer| {
            peer.get("TailscaleIPs")
                .and_then(serde_json::Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(serde_json::Value::as_str)
                .filter_map(|address| address.parse::<IpAddr>().ok())
        }));
    }
    routes
}

/// Split DNS routes from `tailscale dns status --json`. Routes without a
/// resolver only suppress forwarding in the daemon and are not listed.
pub(super) fn split_dns_routes_from_status(value: &serde_json::Value) -> Vec<SplitDnsRoute> {
    let mut routes = value
        .get("SplitDNSRoutes")
        .and_then(serde_json::Value::as_object)
        .into_iter()
        .flatten()
        .filter_map(|(domain, resolvers)| {
            let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
            if domain.is_empty() {
                return None;
            }
            let mut addresses = resolvers
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|resolver| status_string(resolver.get("Addr")))
                .collect::<Vec<_>>();
            addresses.dedup();
            addresses.truncate(MAX_SPLIT_DNS_RESOLVERS);
            (!addresses.is_empty()).then(|| SplitDnsRoute {
                domain: bounded_status_text(&domain),
                resolvers: addresses,
            })
        })
        .collect::<Vec<_>>();
    routes.sort_by(|left, right| left.domain.cmp(&right.domain));
    routes.dedup_by(|left, right| left.domain == right.domain);
    routes.truncate(MAX_SPLIT_DNS_ROUTES);
    routes
}

/// MagicDNS records of this node and its peers. With `short_names`, the
/// bare name of each node in the tailnet resolves too, unless a full name
/// is the same.
pub(super) fn magic_dns_from_status(
    value: &serde_json::Value,
    short_names: bool,
) -> MagicDnsRecords {
    let mut records = MagicDnsRecords::default();
    let suffix = short_names
        .then(|| status_magic_dns_suffix(value))
        .flatten();
    let mut short_hosts = Vec::new();
    for (name, addresses) in status_named_nodes(value) {
        if let Some(short) = suffix
            .as_deref()
            .and_then(|suffix| magic_dns_short_name(&name, suffix))
        {
            short_hosts.push((short.to_string(), addresses.clone()));
        }
        records.hosts.insert(name, addresses);
    }
    for (short, addresses) in short_hosts {
        records.hosts.entry(short).or_insert(addresses);
    }
    let mut self_addresses = status_strings(value.get("TailscaleIPs"));
    if self_addresses.is_empty() {
        self_addresses =
            status_strings(value.get("Self").and_then(|node| node.get("TailscaleIPs")));
    }
    records.self_addresses = self_addresses
        .iter()
        .filter_map(|address| address.parse::<IpAddr>().ok())
        .collect();
    records
}

/// Address records of every live session, so data-plane paths can recognise
/// this node's own tailnet addresses. Dead sessions are pruned on register.
static SESSION_RECORDS: OnceLock<Mutex<Vec<Weak<RwLock<MagicDnsRecords>>>>> = OnceLock::new();

pub(super) fn register_session_records(records: &Arc<RwLock<MagicDnsRecords>>) {
    let mut sessions = SESSION_RECORDS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    sessions.retain(|session| session.strong_count() > 0);
    sessions.push(Arc::downgrade(records));
}

/// Whether `address` is a tailnet address of a running Tailscale session in
/// this process.
pub(crate) fn is_session_self_address(address: IpAddr) -> bool {
    if !TailscaleConfig::routes_private_address(address) {
        return false;
    }
    let Some(sessions) = SESSION_RECORDS.get() else {
        return false;
    };
    sessions
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .iter()
        .filter_map(Weak::upgrade)
        .any(|records| {
            records
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .self_addresses
                .contains(&address)
        })
}

pub(super) struct AuthKeyFile {
    pub(super) path: PathBuf,
    cleanup: Option<ChildExitCleanup>,
}

impl AuthKeyFile {
    pub(super) fn create(directory: &Path, auth_key: &str) -> Result<Self> {
        let path = directory.join(format!(".auth-{:016x}", rand::random::<u64>()));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        use std::io::Write;
        let mut file = options.open(&path).with_context(|| {
            format!(
                "create private Tailscale auth-key file in {}",
                directory.display()
            )
        })?;
        let cleanup_path = path.clone();
        let guard = Self {
            path,
            cleanup: Some(ChildExitCleanup::new(move || {
                remove_file_if_exists(&cleanup_path)
            })),
        };
        file.write_all(auth_key.as_bytes())
            .context("write private Tailscale auth-key file")?;
        file.sync_all()
            .context("sync private Tailscale auth-key file")?;
        Ok(guard)
    }

    pub(super) fn defer_cleanup(mut self) -> ChildExitCleanup {
        self.cleanup.take().expect("owned auth-key cleanup")
    }
}

pub(super) struct RuntimeSocket {
    pub(super) path: PathBuf,
    #[cfg(test)]
    pub(super) fallback_directory: Option<PathBuf>,
    cleanup: Option<ChildExitCleanup>,
}

impl RuntimeSocket {
    pub(super) fn new(path: PathBuf, fallback_directory: Option<PathBuf>) -> Self {
        let cleanup_path = path.clone();
        let cleanup_directory = fallback_directory.clone();
        Self {
            path,
            #[cfg(test)]
            fallback_directory,
            cleanup: Some(ChildExitCleanup::new(move || {
                remove_runtime_socket(&cleanup_path)?;
                if let Some(directory) = cleanup_directory {
                    match std::fs::remove_dir(directory) {
                        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                        result => result?,
                    }
                }
                Ok(())
            })),
        }
    }

    pub(super) fn defer_cleanup(&mut self) -> ChildExitCleanup {
        self.cleanup.take().expect("owned runtime socket cleanup")
    }
}

fn remove_file_if_exists(path: &Path) -> io::Result<()> {
    match std::fs::remove_file(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

#[cfg(unix)]
pub(super) fn allocate_socket_path(
    runtime_directory: &Path,
    socket_id: &str,
) -> Result<RuntimeSocket> {
    let filename = format!("ts-{socket_id}-{:08x}.sock", rand::random::<u32>());
    let preferred = runtime_directory.join(&filename);
    if validate_socket_path(&preferred).is_ok() {
        return Ok(RuntimeSocket::new(preferred, None));
    }

    let fallback_directory = std::env::temp_dir().join(format!(
        "spike-ts-{}-{:016x}",
        std::process::id(),
        rand::random::<u64>()
    ));
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&fallback_directory)
        .with_context(|| {
            format!(
                "create short Tailscale socket directory {}",
                fallback_directory.display()
            )
        })?;
    let fallback = fallback_directory.join("daemon.sock");
    if let Err(error) = validate_socket_path(&fallback) {
        let _ = std::fs::remove_dir(&fallback_directory);
        return Err(error);
    }
    Ok(RuntimeSocket::new(fallback, Some(fallback_directory)))
}

/// The daemon's local API on Windows is a named pipe. Its random name is only
/// a rendezvous: the daemon creates the pipe as its first instance and sets
/// the access itself.
#[cfg(not(unix))]
pub(super) fn allocate_socket_path(
    _runtime_directory: &Path,
    socket_id: &str,
) -> Result<RuntimeSocket> {
    Ok(RuntimeSocket::new(
        PathBuf::from(format!(
            r"\\.\pipe\spike-ts-{}-{socket_id}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        )),
        None,
    ))
}

#[cfg(unix)]
fn validate_socket_path(path: &Path) -> Result<()> {
    use std::os::unix::ffi::OsStrExt;
    ensure!(
        path.as_os_str().as_bytes().len() < 104,
        "Tailscale runtime socket path is too long: {}",
        path.display()
    );
    Ok(())
}

#[cfg(unix)]
fn remove_runtime_socket(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::FileTypeExt;
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_socket() => remove_file_if_exists(path),
        Ok(_) => Err(io::Error::other(
            "Refusing to remove non-socket Tailscale runtime path",
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// A named pipe disappears with its last server handle.
#[cfg(not(unix))]
fn remove_runtime_socket(_path: &Path) -> io::Result<()> {
    Ok(())
}

static SESSION_POOL: OnceLock<Mutex<HashMap<PoolKey, Arc<TailscaleSession>>>> = OnceLock::new();
static SESSION_CONNECT_LOCKS: OnceLock<Mutex<HashMap<PoolKey, Weak<tokio::sync::Mutex<()>>>>> =
    OnceLock::new();
static RUNTIME_STATUS_CACHE: OnceLock<Mutex<RuntimeStatusCache>> = OnceLock::new();
static RUNTIME_STATUS_QUERY_LOCKS: OnceLock<
    Mutex<HashMap<RuntimeStatusCacheKey, Weak<tokio::sync::Mutex<()>>>>,
> = OnceLock::new();

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
#[cfg_attr(test, allow(dead_code))]
pub(super) struct RuntimeStatusCacheKey {
    pub(super) session: usize,
    pub(super) scope: String,
    pub(super) config_digest: [u8; 32],
}

#[derive(Clone)]
pub(super) struct CachedRuntimeStatus {
    status: TailscaleRuntimeStatus,
    recorded_at: Instant,
}

#[derive(Default)]
pub(super) struct RuntimeStatusCache {
    pub(super) entries: HashMap<RuntimeStatusCacheKey, CachedRuntimeStatus>,
}

impl RuntimeStatusCache {
    pub(super) fn get(
        &mut self,
        key: &RuntimeStatusCacheKey,
        now: Instant,
    ) -> Option<TailscaleRuntimeStatus> {
        self.entries
            .retain(|_, cached| now.duration_since(cached.recorded_at) < RUNTIME_STATUS_CACHE_TTL);
        self.entries.get(key).map(|cached| cached.status.clone())
    }

    pub(super) fn insert(
        &mut self,
        key: RuntimeStatusCacheKey,
        status: TailscaleRuntimeStatus,
        now: Instant,
    ) {
        self.entries
            .retain(|_, cached| now.duration_since(cached.recorded_at) < RUNTIME_STATUS_CACHE_TTL);
        if self.entries.len() >= MAX_RUNTIME_STATUS_CACHE_ENTRIES
            && !self.entries.contains_key(&key)
            && let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, cached)| cached.recorded_at)
                .map(|(key, _)| key.clone())
        {
            self.entries.remove(&oldest);
        }
        self.entries.insert(
            key,
            CachedRuntimeStatus {
                status,
                recorded_at: now,
            },
        );
    }
}

fn session_pool() -> &'static Mutex<HashMap<PoolKey, Arc<TailscaleSession>>> {
    SESSION_POOL.get_or_init(|| Mutex::new(HashMap::new()))
}

fn runtime_status_query_lock(key: &RuntimeStatusCacheKey) -> Arc<tokio::sync::Mutex<()>> {
    let mut locks = RUNTIME_STATUS_QUERY_LOCKS
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    locks.retain(|_, lock| lock.strong_count() > 0);
    if let Some(lock) = locks.get(key).and_then(Weak::upgrade) {
        return lock;
    }
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    locks.insert(key.clone(), Arc::downgrade(&lock));
    lock
}

fn cached_runtime_status(
    key: &RuntimeStatusCacheKey,
    active_connections: usize,
) -> Option<TailscaleRuntimeStatus> {
    let mut status = RUNTIME_STATUS_CACHE
        .get_or_init(|| Mutex::new(RuntimeStatusCache::default()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(key, Instant::now())?;
    status.active_connections = active_connections;
    Some(status)
}

fn cache_runtime_status(key: RuntimeStatusCacheKey, status: &TailscaleRuntimeStatus) {
    RUNTIME_STATUS_CACHE
        .get_or_init(|| Mutex::new(RuntimeStatusCache::default()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(key, status.clone(), Instant::now());
}

fn session_connect_lock(key: &PoolKey) -> Arc<tokio::sync::Mutex<()>> {
    let mut locks = SESSION_CONNECT_LOCKS
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    locks.retain(|_, lock| lock.strong_count() > 0);
    if let Some(lock) = locks.get(key).and_then(Weak::upgrade) {
        return lock;
    }
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    locks.insert(key.clone(), Arc::downgrade(&lock));
    lock
}

fn cached_session(key: &PoolKey) -> Option<Arc<TailscaleSession>> {
    let mut pool = session_pool()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if pool
        .get(key)
        .is_some_and(|session| !session.touch_if_alive())
    {
        pool.remove(key);
        super::super::pool_metrics::telemetry("tailscale").record_rebuild();
    }
    let session = pool.get(key).cloned();
    sync_pool_metrics(&pool);
    if session.is_some() {
        super::super::pool_metrics::telemetry("tailscale").record_reuse();
    }
    session
}

fn sync_pool_metrics(pool: &HashMap<PoolKey, Arc<TailscaleSession>>) {
    super::super::pool_metrics::telemetry("tailscale").sync_from_pool_iter(
        pool.values().map(|_| 1),
        pool.values()
            .map(|session| usize::from(session.has_active_leases())),
    );
}

fn invalidate_session(key: &PoolKey, session: &Arc<TailscaleSession>) {
    let mut pool = session_pool()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if pool
        .get(key)
        .is_some_and(|current| Arc::ptr_eq(current, session))
    {
        pool.remove(key);
        super::super::pool_metrics::telemetry("tailscale").record_rebuild();
        sync_pool_metrics(&pool);
    }
}

pub(super) fn configured_runtime_status(
    config: &TailscaleConfig,
    chained_transport: bool,
) -> TailscaleRuntimeStatus {
    let control_host = config
        .control_url
        .parse::<http::Uri>()
        .ok()
        .and_then(|uri| {
            uri.authority()
                .map(|authority| authority.host().to_string())
        })
        .unwrap_or_else(|| "invalid".into());
    let exit_node_selector = match &config.exit_node {
        ExitNodeSelector::None => "none".into(),
        ExitNodeSelector::Auto => "auto".into(),
        ExitNodeSelector::Explicit(selector) => selector.clone(),
    };
    TailscaleRuntimeStatus {
        state: "idle".into(),
        backend_state: None,
        control_host,
        configured_hostname: config.hostname.clone(),
        hostname: None,
        dns_name: None,
        addresses: Vec::new(),
        active_connections: 0,
        transport: if config.derp_only || config.bound_interface || chained_transport {
            "derp_only".into()
        } else {
            "direct_or_relay".into()
        },
        exit_node_selector,
        selected_exit_node: None,
        home_derp: None,
        magic_dns_suffix: None,
        dns_servers: config.dns_servers.iter().map(ToString::to_string).collect(),
        split_dns_routes: Vec::new(),
        unreachable_dns_servers: Vec::new(),
        health_issues: 0,
        peers: Vec::new(),
        error: None,
        auth_warning: None,
    }
}

pub(crate) async fn runtime_status(
    scope: &str,
    config: &TailscaleConfig,
    directories: &RuntimeDirectories,
    chained_transport: bool,
    timeout: Duration,
) -> TailscaleRuntimeStatus {
    let mut report =
        session_runtime_status(scope, config, directories, chained_transport, timeout).await;
    report.auth_warning =
        auth_warning::current(directories, config).map(|problem| problem.as_str().to_string());
    report
}

async fn session_runtime_status(
    scope: &str,
    config: &TailscaleConfig,
    directories: &RuntimeDirectories,
    chained_transport: bool,
    timeout: Duration,
) -> TailscaleRuntimeStatus {
    let mut report = configured_runtime_status(config, chained_transport);
    let session = session_pool()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .iter()
        .find(|(key, _)| {
            key.scope == scope
                && key.config_digest == config.config_digest
                && key.state_dir == directories.state_dir
                && key.runtime_dir == directories.runtime_dir
        })
        .map(|(_, session)| Arc::clone(session));
    let Some(session) = session else {
        return report;
    };
    session
        .populate_runtime_status_report(&mut report, scope, config.config_digest, timeout)
        .await;
    report
}

impl TailscaleSession {
    async fn populate_runtime_status_report(
        self: &Arc<Self>,
        report: &mut TailscaleRuntimeStatus,
        scope: &str,
        config_digest: [u8; 32],
        timeout: Duration,
    ) {
        report.active_connections = self.activity.active.load(Ordering::Acquire);
        report.split_dns_routes = self
            .split_dns
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        report.unreachable_dns_servers = self
            .dns_reachability
            .unreachable()
            .iter()
            .map(ToString::to_string)
            .collect();
        match self.process_state() {
            TailscaleProcessState::Idle => return,
            TailscaleProcessState::Failed(error) => {
                report.state = "failed".into();
                report.error = Some(bounded_status_text(&error));
                return;
            }
            TailscaleProcessState::Running => report.state = "starting".into(),
        }

        let cache_key = RuntimeStatusCacheKey {
            session: Arc::as_ptr(self) as usize,
            scope: scope.to_string(),
            config_digest,
        };
        if let Some(status) = cached_runtime_status(&cache_key, report.active_connections) {
            *report = status;
            return;
        }
        let query_lock = runtime_status_query_lock(&cache_key);
        let _query_guard = query_lock.lock().await;
        report.active_connections = self.activity.active.load(Ordering::Acquire);
        if let Some(status) = cached_runtime_status(&cache_key, report.active_connections) {
            *report = status;
            return;
        }

        match query_daemon_status(
            &self.binaries,
            &self.runtime_socket.path,
            timeout,
            "runtime status",
        )
        .await
        {
            Ok(status) => populate_runtime_status(report, &status),
            Err(error) => {
                report.state = "failed".into();
                report.error = Some(bounded_status_text(&format!("{error:#}")));
            }
        }
        cache_runtime_status(cache_key, report);
    }
}

pub(super) fn populate_runtime_status(
    report: &mut TailscaleRuntimeStatus,
    value: &serde_json::Value,
) {
    report.backend_state = value
        .get("BackendState")
        .and_then(serde_json::Value::as_str)
        .map(str::to_string);
    report.state = match report.backend_state.as_deref() {
        Some("Running") => "ready",
        Some("Starting") | None => "starting",
        Some("NeedsLogin") | Some("Stopped") | Some("NoState") => "failed",
        Some(_) => "starting",
    }
    .into();
    report.addresses = status_strings(value.get("TailscaleIPs"));
    let local = value.get("Self").unwrap_or(&serde_json::Value::Null);
    report.hostname = status_string(local.get("HostName"));
    report.dns_name = status_string(local.get("DNSName"));
    if report.addresses.is_empty() {
        report.addresses = status_strings(local.get("TailscaleIPs"));
    }
    report.home_derp = status_string(local.get("Relay"));
    report.magic_dns_suffix = value
        .get("CurrentTailnet")
        .and_then(|tailnet| status_string(tailnet.get("MagicDNSSuffix")));
    report.health_issues = value
        .get("Health")
        .and_then(serde_json::Value::as_array)
        .map_or(0, Vec::len);
    report.selected_exit_node = value.get("ExitNodeStatus").and_then(|status| {
        status_string(status.get("DNSName"))
            .or_else(|| status_string(status.get("HostName")))
            .or_else(|| {
                status_strings(status.get("TailscaleIPs"))
                    .into_iter()
                    .next()
            })
    });
    let mut peers = value
        .get("Peer")
        .and_then(serde_json::Value::as_object)
        .into_iter()
        .flat_map(|peers| peers.values())
        .map(|peer| {
            let endpoint = status_string(peer.get("CurAddr"));
            let relay = status_string(peer.get("Relay"));
            let online = peer
                .get("Online")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            let path = if endpoint.is_some() {
                "direct"
            } else if relay.is_some() {
                "relay"
            } else if online {
                "unknown"
            } else {
                "offline"
            };
            TailscalePeerStatus {
                name: status_string(peer.get("DNSName"))
                    .or_else(|| status_string(peer.get("HostName")))
                    .unwrap_or_else(|| "unnamed".into()),
                addresses: status_strings(peer.get("TailscaleIPs")),
                online,
                active: peer
                    .get("Active")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false),
                path: path.into(),
                endpoint,
                relay,
                last_handshake: status_string(peer.get("LastHandshake"))
                    .filter(|value| !value.starts_with("0001-")),
                exit_node_candidate: peer
                    .get("ExitNodeOption")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false),
            }
        })
        .collect::<Vec<_>>();
    peers.sort_by(|left, right| left.name.cmp(&right.name));
    peers.truncate(MAX_STATUS_PEERS);
    report.peers = peers;
}

pub(crate) async fn session_reused(
    request: SessionRequest,
    directories: &RuntimeDirectories,
) -> Result<Arc<TailscaleSession>> {
    let SessionRequest {
        scope,
        config,
        dial_options,
        transport,
        dynamic_route_sink,
        host_resolver,
    } = request;
    let bind_host_resolver = |session: &Arc<TailscaleSession>| {
        if let Some(resolver) = host_resolver.clone() {
            session.bind_host_resolver(resolver);
        }
    };
    let binaries = Binaries::resolve()?;
    let key = PoolKey {
        scope,
        config_digest: config.config_digest,
        state_dir: directories.state_dir.clone(),
        runtime_dir: directories.runtime_dir.clone(),
        tailscaled: binaries.tailscaled.clone(),
        tailscale: binaries.tailscale.clone(),
        ecn: dial_options.ecn,
        physical_dial: dial_options.physical_identity(),
    };
    if let Some(session) = cached_session(&key) {
        bind_host_resolver(&session);
        return Ok(session);
    }
    let connect_lock = session_connect_lock(&key);
    let _guard = connect_lock.lock().await;
    if let Some(session) = cached_session(&key) {
        bind_host_resolver(&session);
        return Ok(session);
    }
    let telemetry = super::super::pool_metrics::telemetry("tailscale");
    telemetry.record_miss();
    let session = TailscaleSession::start(
        &key,
        &config,
        &binaries,
        directories,
        dial_options,
        transport,
        dynamic_route_sink,
    )
    .await
    .inspect_err(|_| telemetry.record_failure(super::super::pool_metrics::PoolFailure::Connect))?;
    bind_host_resolver(&session);
    let mut pool = session_pool()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    pool.retain(|_, candidate| !candidate.is_closed());
    if pool.len() >= MAX_POOLED_SESSIONS
        && let Some(candidate) = pool
            .iter()
            .max_by_key(|(_, session)| session.eviction_key())
            .map(|(candidate, _)| candidate.clone())
    {
        pool.remove(&candidate);
        telemetry.record_eviction();
    }
    pool.insert(key, Arc::clone(&session));
    sync_pool_metrics(&pool);
    telemetry.record_created();
    Ok(session)
}

pub(crate) async fn native_probe_reused(
    request: SessionRequest,
    directories: &RuntimeDirectories,
    probe_timeout: Duration,
) -> Result<u64> {
    let budget = probe_timeout.saturating_add(INITIALIZATION_ALLOWANCE);
    tokio::time::timeout(budget, async {
        let session = session_reused(request, directories).await?;
        session.native_probe(probe_timeout).await
    })
    .await
    .context("Tailscale native probe exceeded initialization and probe budget")?
}

pub(crate) async fn dial_reused(
    request: SessionRequest,
    directories: &RuntimeDirectories,
    target_host: &str,
    target_port: u16,
) -> Result<AnyStream> {
    let binaries = Binaries::resolve()?;
    let dial_options = request.dial_options;
    let key = PoolKey {
        scope: request.scope.clone(),
        config_digest: request.config.config_digest,
        state_dir: directories.state_dir.clone(),
        runtime_dir: directories.runtime_dir.clone(),
        tailscaled: binaries.tailscaled,
        tailscale: binaries.tailscale,
        ecn: dial_options.ecn,
        physical_dial: dial_options.physical_identity(),
    };
    let session = session_reused(request.clone(), directories).await?;
    match session
        .connect(target_host, target_port, dial_options.timeout)
        .await
    {
        Ok(stream) => Ok(stream),
        Err(first_error) if session.is_closed() => {
            warn!(
                error = %format!("{first_error:#}"),
                target_host,
                target_port,
                "Tailscale daemon exited during SOCKS5 dial; rebuilding session"
            );
            invalidate_session(&key, &session);
            super::super::pool_metrics::telemetry("tailscale")
                .record_failure(super::super::pool_metrics::PoolFailure::Stale);
            let retry = session_reused(request, directories).await?;
            retry
                .connect(target_host, target_port, dial_options.timeout)
                .await
                .with_context(|| format!("Tailscale retry after: {first_error:#}"))
        }
        Err(error) => Err(error),
    }
}

pub(crate) fn clear_session_scopes(prefix: &str) {
    let mut pool = session_pool()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    pool.retain(|key, _| !key.scope.starts_with(prefix));
    sync_pool_metrics(&pool);
}

/// A session shared with a replacement engine, waiting to be bound to it.
pub(crate) struct SessionRebinding {
    session: Arc<TailscaleSession>,
    key: PoolKey,
    transport: PolicyTransportDials,
    router: Option<Weak<dyn crate::runtime::network::DynamicRouteTarget>>,
}

impl TailscaleSession {
    fn bind_host_resolver(&self, resolver: Arc<crate::runtime::dns::DnsResolver>) {
        self.host_resolver.store(Some(resolver));
    }

    fn eviction_key(&self) -> (bool, Duration) {
        (
            self.activity.active.load(Ordering::Acquire) == 0,
            self.activity.idle_for(),
        )
    }

    fn accepts_rebind(&self, transport: &PolicyTransportDials, has_router: bool) -> bool {
        let transport_matches = self._policy_proxy.as_ref().map_or(
            transport.derp.is_none() && transport.control.is_none(),
            |proxy| proxy.accepts(transport),
        );
        transport_matches && self._dynamic_route_sink.is_some() == has_router
    }

    fn rebind(
        &self,
        transport: PolicyTransportDials,
        router: Option<Weak<dyn crate::runtime::network::DynamicRouteTarget>>,
    ) {
        if let Some(proxy) = self._policy_proxy.as_ref() {
            proxy.rebind(transport);
        }
        if let (Some(sink), Some(router)) = (self._dynamic_route_sink.as_ref(), router) {
            sink.retarget(router);
        }
    }
}

impl SessionRebinding {
    /// Pool the session under `scope` too, unless a live session holds it.
    pub(crate) fn alias(&self, scope: String) {
        let key = PoolKey {
            scope,
            ..self.key.clone()
        };
        let mut pool = session_pool()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if pool.get(&key).is_some_and(|current| !current.is_closed()) {
            return;
        }
        pool.insert(key, Arc::clone(&self.session));
        sync_pool_metrics(&pool);
    }

    /// Apply the replacement snapshot's `[Host]` section to the session's lookups.
    pub(crate) fn bind_host_resolver(&self, resolver: Arc<crate::runtime::dns::DnsResolver>) {
        self.session.bind_host_resolver(resolver);
    }

    /// Route the session's control and DERP connections, and its MagicDNS
    /// routes, through the replacement engine.
    pub(crate) fn apply(self) {
        self.session.rebind(self.transport, self.router);
    }
}

/// Share the running session pooled under `previous_scope` under `scope`
/// as well, when its section, directories, binaries and physical dial are
/// unchanged and the new transport routes the same connection kinds.
pub(crate) fn adopt_session(
    previous_scope: String,
    scope: String,
    config: &TailscaleConfig,
    directories: &RuntimeDirectories,
    dial_options: super::super::DialOptions,
    transport: PolicyTransportDials,
    router: Option<Weak<dyn crate::runtime::network::DynamicRouteTarget>>,
) -> Option<SessionRebinding> {
    let binaries = Binaries::resolve().ok()?;
    let key = |scope| PoolKey {
        scope,
        config_digest: config.config_digest,
        state_dir: directories.state_dir.clone(),
        runtime_dir: directories.runtime_dir.clone(),
        tailscaled: binaries.tailscaled.clone(),
        tailscale: binaries.tailscale.clone(),
        ecn: dial_options.ecn,
        physical_dial: dial_options.physical_identity(),
    };
    let mut pool = session_pool()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let session = pool
        .get(&key(previous_scope))
        .filter(|session| !session.is_closed())
        .cloned()?;
    if !session.accepts_rebind(&transport, router.is_some()) {
        return None;
    }
    let scope = key(scope);
    if pool.get(&scope).is_some_and(|current| !current.is_closed()) {
        return None;
    }
    pool.insert(scope.clone(), Arc::clone(&session));
    sync_pool_metrics(&pool);
    Some(SessionRebinding {
        session,
        key: scope,
        transport,
        router,
    })
}

pub(crate) fn shutdown_sessions() {
    session_pool()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clear();
}
