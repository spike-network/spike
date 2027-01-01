//! Address extraction shared by resolver transports and tunneled DNS clients.

use super::*;

pub(crate) fn parse_address_response(
    query: &[u8],
    response: &[u8],
    allow_truncated: bool,
) -> Result<Option<AddressAnswer>> {
    if validate_dns_response_message(query, response, allow_truncated)? {
        return Ok(None);
    }
    let question = parse_dns_question(query)?;
    parse_addresses(response, question.qtype).map(Some)
}

pub(super) fn parse_addresses(message: &[u8], want_type: u16) -> Result<AddressAnswer> {
    if message.len() < 12 || u16::from_be_bytes([message[4], message[5]]) != 1 {
        bail!("DNS address response must contain one question");
    }
    let question = parse_dns_question(message)?;
    if question.qclass != 1 || question.qtype != want_type || !matches!(want_type, 1 | 28) {
        bail!("DNS address response question must match the requested IN A/AAAA type");
    }
    let rcode = dns_response_extended_rcode(message);
    if rcode == 3 {
        return Ok(AddressAnswer {
            ips: Vec::new(),
            ttl: None,
            server: None,
            nxdomain: true,
        });
    }
    let (mut owner, _) = parse_dns_labels(message, 12)?;
    let answers = usize::from(u16::from_be_bytes([message[6], message[7]]));
    let mut offset = question.end;
    // Label vectors preserve wire identity: one label containing a dot is not
    // interchangeable with two separate labels, even if their display matches.
    let mut aliases: HashMap<Vec<String>, (Vec<String>, u32)> = HashMap::new();
    let mut addresses = Vec::new();
    for _ in 0..answers {
        let (record_owner, end) = parse_dns_labels(message, offset)?;
        offset = end;
        if offset + 10 > message.len() {
            bail!("truncated DNS answer header");
        }
        let kind = u16::from_be_bytes([message[offset], message[offset + 1]]);
        let class = u16::from_be_bytes([message[offset + 2], message[offset + 3]]);
        let ttl = u32::from_be_bytes(message[offset + 4..offset + 8].try_into().unwrap());
        let len = usize::from(u16::from_be_bytes([
            message[offset + 8],
            message[offset + 9],
        ]));
        offset += 10;
        let end = offset
            .checked_add(len)
            .context("DNS answer length overflow")?;
        if end > message.len() {
            bail!("truncated DNS answer data");
        }
        if class == 1 && kind == 5 {
            let (target, name_end) = parse_dns_labels(message, offset)?;
            if name_end != end {
                bail!("DNS CNAME data length does not match its name");
            }
            if let Some((previous, previous_ttl)) = aliases.get_mut(&record_owner) {
                if *previous != target {
                    bail!("DNS answer contains conflicting CNAME targets");
                }
                *previous_ttl = (*previous_ttl).min(ttl);
            } else {
                aliases.insert(record_owner, (target, ttl));
            }
        } else if class == 1 && kind == want_type {
            let address = match (kind, len) {
                (1, 4) => IpAddr::V4(Ipv4Addr::from(
                    <[u8; 4]>::try_from(&message[offset..end]).unwrap(),
                )),
                (28, 16) => IpAddr::V6(Ipv6Addr::from(
                    <[u8; 16]>::try_from(&message[offset..end]).unwrap(),
                )),
                _ => bail!("invalid DNS address record length"),
            };
            addresses.push((record_owner, address, ttl));
        }
        offset = end;
    }

    let mut visited = std::collections::HashSet::new();
    let mut ttl: Option<u32> = None;
    while let Some((target, alias_ttl)) = aliases.get(&owner) {
        if visited.len() >= 64 || !visited.insert(owner.clone()) {
            bail!("cyclic or excessively deep DNS CNAME chain");
        }
        if addresses
            .iter()
            .any(|(record_owner, _, _)| *record_owner == owner)
        {
            bail!("DNS owner has both CNAME and address records");
        }
        ttl = Some(ttl.map_or(*alias_ttl, |ttl| ttl.min(*alias_ttl)));
        owner = target.clone();
    }
    let mut ips = Vec::new();
    for (record_owner, address, address_ttl) in addresses {
        if record_owner == owner {
            ips.push(address);
            ttl = Some(ttl.map_or(address_ttl, |ttl| ttl.min(address_ttl)));
        }
    }
    Ok(AddressAnswer {
        ttl: (!ips.is_empty())
            .then_some(ttl)
            .flatten()
            .map(|ttl| Duration::from_secs(u64::from(ttl))),
        ips,
        server: None,
        nxdomain: false,
    })
}

/// Exact host, then parent suffixes (`a.b.corp` → `b.corp` → `corp`).
pub(crate) fn domain_servers_for<'a>(
    map: &'a HashMap<String, Vec<SocketAddr>>,
    host: &str,
) -> Option<&'a Vec<SocketAddr>> {
    longest_domain_suffix(map, host)
}

pub(super) fn longest_domain_suffix<'a, T>(
    map: &'a HashMap<String, T>,
    host: &str,
) -> Option<&'a T> {
    if let Some(s) = map.get(host) {
        return Some(s);
    }
    let mut rest = host;
    while let Some((_, suffix)) = rest.split_once('.') {
        if let Some(s) = map.get(suffix) {
            return Some(s);
        }
        rest = suffix;
    }
    None
}

pub(crate) fn skip_dns_record(message: &[u8], offset: usize) -> Result<(usize, u16, u16)> {
    let header = skip_name(message, offset)?;
    if header + 10 > message.len() {
        bail!("truncated DNS resource record");
    }
    let record_type = u16::from_be_bytes([message[header], message[header + 1]]);
    let class = u16::from_be_bytes([message[header + 2], message[header + 3]]);
    let data_length = usize::from(u16::from_be_bytes([
        message[header + 8],
        message[header + 9],
    ]));
    let next = header
        .checked_add(10)
        .and_then(|offset| offset.checked_add(data_length))
        .context("DNS resource record length overflow")?;
    if next > message.len() {
        bail!("truncated DNS resource record data");
    }
    Ok((next, record_type, class))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DnsQuestion {
    pub(crate) name: String,
    pub(crate) qtype: u16,
    pub(crate) qclass: u16,
    pub(crate) end: usize,
}

pub(crate) fn parse_dns_question(msg: &[u8]) -> Result<DnsQuestion> {
    if msg.len() < 12 {
        bail!("DNS message is too short");
    }
    let (name, end_of_name) = parse_dns_name(msg, 12)?;
    if end_of_name + 4 > msg.len() {
        bail!("DNS question is truncated");
    }
    Ok(DnsQuestion {
        name,
        qtype: u16::from_be_bytes([msg[end_of_name], msg[end_of_name + 1]]),
        qclass: u16::from_be_bytes([msg[end_of_name + 2], msg[end_of_name + 3]]),
        end: end_of_name + 4,
    })
}

pub(crate) fn parse_dns_name(msg: &[u8], start: usize) -> Result<(String, usize)> {
    let (labels, end) = parse_dns_labels(msg, start)?;
    Ok((labels.join("."), end))
}

pub(crate) fn parse_dns_labels(msg: &[u8], start: usize) -> Result<(Vec<String>, usize)> {
    let mut offset = start;
    let mut next = None;
    let mut labels = Vec::new();
    let mut jumps = 0usize;
    let mut expanded_len = 0usize;
    let mut visited = std::collections::HashSet::new();

    loop {
        if offset >= msg.len() {
            bail!("DNS name exceeds message");
        }
        let length = msg[offset];
        if length == 0 {
            let end = next.unwrap_or(offset + 1);
            return Ok((labels, end));
        }
        if length & 0xc0 == 0xc0 {
            if offset + 1 >= msg.len() {
                bail!("truncated DNS name pointer");
            }
            let pointer = (((length & 0x3f) as usize) << 8) | msg[offset + 1] as usize;
            if !visited.insert(pointer) {
                bail!("cyclic DNS name pointer");
            }
            next.get_or_insert(offset + 2);
            offset = pointer;
            jumps += 1;
            if jumps > 64 {
                bail!("too many DNS name pointers");
            }
            continue;
        }
        if length & 0xc0 != 0 {
            bail!("reserved DNS label encoding");
        }
        let length = length as usize;
        offset += 1;
        if offset + length > msg.len() {
            bail!("DNS label exceeds message");
        }
        expanded_len = expanded_len.saturating_add(length + 1);
        if expanded_len > 255 {
            bail!("DNS name is too long");
        }
        let label =
            std::str::from_utf8(&msg[offset..offset + length]).context("DNS label is not UTF-8")?;
        labels.push(label.to_ascii_lowercase());
        offset += length;
    }
}

// --- shared wire helpers ---

pub(crate) fn normalize_name(host: &str) -> String {
    host.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

pub(crate) fn is_absolute_simple_name(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    let normalized = normalize_name(trimmed);
    trimmed.ends_with('.')
        && !normalized.is_empty()
        && !normalized.contains('.')
        && normalized.parse::<IpAddr>().is_err()
}

pub(crate) fn uses_system_hostname_resolver(host: &str) -> bool {
    let normalized = normalize_name(host);
    if normalized.is_empty() || normalized.parse::<IpAddr>().is_ok() {
        return false;
    }
    normalized.ends_with(".local") || (!normalized.contains('.') && !is_absolute_simple_name(host))
}

pub(crate) fn unix_time_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs()
}

pub(crate) fn validate_query_name(name: &str) -> Result<String> {
    let name = normalize_name(name);
    if name.is_empty() {
        bail!("DNS query name must not be empty");
    }
    if name.parse::<IpAddr>().is_ok() {
        return Ok(name);
    }
    if name.len() > 253 {
        bail!("DNS query name is too long");
    }
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            bail!("DNS query name contains an invalid label length");
        }
        if label.starts_with('-') || label.ends_with('-') {
            bail!("DNS query name contains an invalid label");
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            bail!("DNS query name contains unsupported characters");
        }
    }
    Ok(name)
}

pub(crate) fn record_dns_step(
    steps: &mut Vec<ControlDnsStep>,
    enabled: bool,
    stage: &str,
    status: &str,
    started: Instant,
) {
    if !enabled {
        return;
    }
    steps.push(ControlDnsStep {
        stage: stage.into(),
        status: status.into(),
        latency_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
    });
}

pub(crate) async fn lookup_etc_hosts(host: &str) -> Vec<IpAddr> {
    crate::runtime::etc_hosts::lookup(host).await
}

pub(crate) async fn query_udp(
    server: SocketAddr,
    name: &str,
    want_v6: bool,
    tfo_override: Option<bool>,
) -> Result<AddressAnswer> {
    let q = build_query(name, 1)?;
    if !want_v6 {
        return udp_exchange(server, &q, 1, tfo_override).await;
    }
    let q6 = build_query(name, 28)?;
    // Two serial RTTs per lookup add up; query both families concurrently.
    query_address_families(
        udp_exchange(server, &q, 1, tfo_override),
        udp_exchange(server, &q6, 28, tfo_override),
    )
    .await
}

pub(crate) async fn query_udp_on_interface(
    server: SocketAddr,
    name: &str,
    want_v6: bool,
    binding: spike_transport::InterfaceBinding,
    tfo_override: Option<bool>,
) -> Result<AddressAnswer> {
    let query_v4 = build_query(name, 1)?;
    if !want_v6 {
        return udp_exchange_on_interface(server, &query_v4, 1, binding, tfo_override).await;
    }
    let query_v6 = build_query(name, 28)?;
    query_address_families(
        udp_exchange_on_interface(server, &query_v4, 1, binding, tfo_override),
        udp_exchange_on_interface(server, &query_v6, 28, binding, tfo_override),
    )
    .await
}

pub(crate) async fn udp_exchange_on_interface(
    server: SocketAddr,
    query: &[u8],
    qtype: u16,
    binding: spike_transport::InterfaceBinding,
    tfo_override: Option<bool>,
) -> Result<AddressAnswer> {
    tokio::time::timeout(QUERY_TIMEOUT, async {
        let options = DialOptions::default()
            .with_interface(Some(binding))
            .with_tfo_override(tfo_override);
        let edns_query = append_edns0_opt(query);
        let outcome = {
            let socket = crate::runtime::transport::socket::bind_udp_socket(
                server.is_ipv6(),
                options.for_peer(server.ip()),
            )?;
            socket.connect(server).await?;
            let traffic = spike_transport::UdpTrafficContext::capture();
            let socket = traffic.meter(&socket);
            udp_address_exchange_on_socket(&socket, server, query, edns_query.as_deref(), qtype)
                .await?
        };
        match outcome {
            UdpAddressOutcome::Answered(answer) => Ok(answer),
            UdpAddressOutcome::Truncated { use_edns0 } => {
                let tcp_query = if use_edns0 {
                    edns_query.as_deref().unwrap_or(query)
                } else {
                    query
                };
                let stream = spike_transport::connect_candidates(
                    &server.ip().to_string(),
                    server.port(),
                    vec![server],
                    options,
                )
                .await?;
                let mut stream =
                    spike_transport::TcpTrafficContext::capture().meter_connection(stream);
                let response = dns_tcp_exchange(&mut stream, tcp_query).await?;
                validate_dns_response(tcp_query, &response)?;
                parse_answers(&response, qtype)
            }
        }
    })
    .await
    .with_context(|| {
        format!(
            "DNS query to {server} on interface `{}` timed out",
            binding.name()
        )
    })?
}

pub(crate) async fn query_system_addresses(name: &str, want_v6: bool) -> Result<AddressAnswer> {
    let addresses = tokio::time::timeout(QUERY_TIMEOUT, tokio::net::lookup_host((name, 0)))
        .await
        .with_context(|| format!("system DNS lookup for {name} timed out"))?
        .with_context(|| format!("system DNS lookup for {name}"))?;
    let mut ips = Vec::new();
    for address in addresses {
        let ip = address.ip();
        if (want_v6 || ip.is_ipv4()) && !ips.contains(&ip) {
            ips.push(ip);
        }
    }
    Ok(AddressAnswer {
        ips,
        ttl: None,
        server: None,
        nxdomain: false,
    })
}

pub(crate) fn udp_bind_address(server: SocketAddr) -> SocketAddr {
    if server.is_ipv4() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    }
}

#[cfg(test)]
mod udp_bind_address_tests {
    use super::udp_bind_address;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    #[test]
    fn selects_unspecified_address_for_server_family() {
        assert_eq!(
            udp_bind_address(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53)),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        );
        assert_eq!(
            udp_bind_address(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 53)),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        );
    }
}

/// Offsets from the first send at which an unanswered UDP query goes out
/// again. The caller's `QUERY_TIMEOUT` ends the exchange one second after the
/// last resend.
const UDP_RESEND_AT: [Duration; 3] = [
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
];

/// Send `query` and wait for one datagram, repeating the send on the
/// [`UDP_RESEND_AT`] schedule while nothing has arrived. Every copy carries
/// the same ID, so whichever answer comes first is accepted.
pub(crate) async fn udp_send_awaiting_reply(
    socket: &spike_transport::MeteredUdpSocket<'_>,
    query: &[u8],
    response: &mut [u8],
) -> std::io::Result<usize> {
    socket.send(query).await?;
    let started = tokio::time::Instant::now();
    for offset in UDP_RESEND_AT {
        match tokio::time::timeout_at(started + offset, socket.recv(response)).await {
            Ok(received) => return received,
            Err(_) => {
                socket.send(query).await?;
            }
        }
    }
    socket.recv(response).await
}

/// EDNS0 requestor UDP payload size per DNS Flag Day 2020 (RFC 6891).
pub(in crate::runtime::dns) const EDNS0_UDP_PAYLOAD_SIZE: u16 = 1232;
const DNS_RECORD_TYPE_OPT: u16 = 41;
const DNS_TCP_FRAME_STACK_LEN: usize = 514;

/// Appends an RFC 6891 EDNS0 OPT pseudo-RR (NAME=0x00, TYPE=41, CLASS=1232,
/// TTL=0, RDLEN=0) and increments ARCOUNT when `query` does not already carry
/// an OPT record. Returns `None` if `query` already has an OPT record or is
/// malformed / cannot grow by 11 bytes.
pub(crate) fn append_edns0_opt(query: &[u8]) -> Option<Vec<u8>> {
    if query.len() < 12 || query.len() + 11 > MAX_DNS_MESSAGE_SIZE {
        return None;
    }
    let question_count = usize::from(u16::from_be_bytes([query[4], query[5]]));
    let answer_count = usize::from(u16::from_be_bytes([query[6], query[7]]));
    let authority_count = usize::from(u16::from_be_bytes([query[8], query[9]]));
    let additional_count = u16::from_be_bytes([query[10], query[11]]);
    let next_additional = additional_count.checked_add(1)?;
    let mut offset = 12;
    for _ in 0..question_count {
        offset = skip_name(query, offset).ok()?;
        if offset + 4 > query.len() {
            return None;
        }
        offset += 4;
    }
    for _ in 0..answer_count.checked_add(authority_count)? {
        offset = skip_dns_record(query, offset).ok()?.0;
    }
    for _ in 0..usize::from(additional_count) {
        let (next, record_type, _) = skip_dns_record(query, offset).ok()?;
        if record_type == DNS_RECORD_TYPE_OPT {
            return None;
        }
        offset = next;
    }
    if offset != query.len() {
        return None;
    }
    let mut out = Vec::with_capacity(query.len() + 11);
    out.extend_from_slice(query);
    out[10..12].copy_from_slice(&next_additional.to_be_bytes());
    out.push(0);
    out.extend_from_slice(&DNS_RECORD_TYPE_OPT.to_be_bytes());
    out.extend_from_slice(&EDNS0_UDP_PAYLOAD_SIZE.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    Some(out)
}

/// Returns the EDNS0 requestor UDP payload size (OPT RR CLASS field) when
/// `message` carries a well-formed OPT (TYPE=41) record in its Additional
/// section.
pub(in crate::runtime::dns) fn edns0_udp_payload_size(message: &[u8]) -> Option<u16> {
    if message.len() < 12 {
        return None;
    }
    let additional_count = usize::from(u16::from_be_bytes([message[10], message[11]]));
    if additional_count == 0 {
        return None;
    }
    let question_count = usize::from(u16::from_be_bytes([message[4], message[5]]));
    let answer_count = usize::from(u16::from_be_bytes([message[6], message[7]]));
    let authority_count = usize::from(u16::from_be_bytes([message[8], message[9]]));
    let mut offset = 12;
    for _ in 0..question_count {
        offset = skip_name(message, offset).ok()?;
        if offset + 4 > message.len() {
            return None;
        }
        offset += 4;
    }
    for _ in 0..answer_count.checked_add(authority_count)? {
        offset = skip_dns_record(message, offset).ok()?.0;
    }
    for _ in 0..additional_count {
        let (next, record_type, class) = skip_dns_record(message, offset).ok()?;
        if record_type == DNS_RECORD_TYPE_OPT {
            return Some(class);
        }
        offset = next;
    }
    None
}

/// Computes the 12-bit extended RCODE per RFC 6891 §6.1.3 by combining the
/// header's lower 4 bits with the upper 8 bits from any OPT record's TTL.
pub(crate) fn dns_response_extended_rcode(message: &[u8]) -> u16 {
    if message.len() < 12 {
        return 0;
    }
    let base_rcode = u16::from_be_bytes([message[2], message[3]]) & 0x000f;
    let additional_count = usize::from(u16::from_be_bytes([message[10], message[11]]));
    if additional_count == 0 {
        return base_rcode;
    }
    let question_count = usize::from(u16::from_be_bytes([message[4], message[5]]));
    let answer_count = usize::from(u16::from_be_bytes([message[6], message[7]]));
    let authority_count = usize::from(u16::from_be_bytes([message[8], message[9]]));
    let mut offset = 12;
    for _ in 0..question_count {
        let Ok(next) = skip_name(message, offset) else {
            return base_rcode;
        };
        if next + 4 > message.len() {
            return base_rcode;
        }
        offset = next + 4;
    }
    for _ in 0..answer_count.saturating_add(authority_count) {
        let Ok((next, _, _)) = skip_dns_record(message, offset) else {
            return base_rcode;
        };
        offset = next;
    }
    for _ in 0..additional_count {
        let Ok(header) = skip_name(message, offset) else {
            return base_rcode;
        };
        if header + 10 > message.len() {
            return base_rcode;
        }
        let record_type = u16::from_be_bytes([message[header], message[header + 1]]);
        let data_length = usize::from(u16::from_be_bytes([
            message[header + 8],
            message[header + 9],
        ]));
        let Some(next) = header
            .checked_add(10)
            .and_then(|o| o.checked_add(data_length))
        else {
            return base_rcode;
        };
        if next > message.len() {
            return base_rcode;
        }
        if record_type == DNS_RECORD_TYPE_OPT {
            let extended_upper = u16::from(message[header + 4]);
            return (extended_upper << 4) | base_rcode;
        }
        offset = next;
    }
    base_rcode
}

pub(crate) fn is_edns0_fallback_error(query: &[u8], response: &[u8]) -> bool {
    if query.len() < 12 || response.len() < 12 || query[0..2] != response[0..2] {
        return false;
    }
    let query_flags = u16::from_be_bytes([query[2], query[3]]);
    let response_flags = u16::from_be_bytes([response[2], response[3]]);
    if response_flags & 0x8000 == 0 || (query_flags & 0x7800) != (response_flags & 0x7800) {
        return false;
    }
    matches!(dns_response_extended_rcode(response), 1 | 16)
}

pub(in crate::runtime::dns) enum UdpAddressOutcome {
    Answered(AddressAnswer),
    Truncated { use_edns0: bool },
}

pub(in crate::runtime::dns) async fn udp_address_exchange_on_socket(
    socket: &spike_transport::MeteredUdpSocket<'_>,
    server: SocketAddr,
    query: &[u8],
    edns_query: Option<&[u8]>,
    qtype: u16,
) -> Result<UdpAddressOutcome> {
    let mut buf = [0_u8; MAX_UDP_DNS_PAYLOAD];
    let initial_query = edns_query.unwrap_or(query);
    let mut length = udp_send_awaiting_reply(socket, initial_query, &mut buf).await?;
    let mut active_query = initial_query;
    let mut used_edns0 = edns_query.is_some();
    if used_edns0 && is_edns0_fallback_error(active_query, &buf[..length]) {
        debug!(
            %server,
            rcode = dns_response_extended_rcode(&buf[..length]),
            "UDP DNS server rejected EDNS0; retrying without OPT"
        );
        active_query = query;
        used_edns0 = false;
        length = udp_send_awaiting_reply(socket, active_query, &mut buf).await?;
    }
    let response = &buf[..length];
    if validate_dns_response_message(active_query, response, true)? {
        return Ok(UdpAddressOutcome::Truncated {
            use_edns0: used_edns0,
        });
    }
    Ok(UdpAddressOutcome::Answered(parse_answers(response, qtype)?))
}

async fn udp_exchange(
    server: SocketAddr,
    query: &[u8],
    qtype: u16,
    tfo_override: Option<bool>,
) -> Result<AddressAnswer> {
    tokio::time::timeout(QUERY_TIMEOUT, async {
        let edns_query = append_edns0_opt(query);
        let outcome = {
            let sock = UdpSocket::bind(udp_bind_address(server)).await?;
            sock.connect(server).await?;
            let traffic = spike_transport::UdpTrafficContext::capture();
            let sock = traffic.meter(&sock);
            udp_address_exchange_on_socket(&sock, server, query, edns_query.as_deref(), qtype)
                .await?
        };
        match outcome {
            UdpAddressOutcome::Answered(answer) => Ok(answer),
            UdpAddressOutcome::Truncated { use_edns0 } => {
                let tcp_query = if use_edns0 {
                    edns_query.as_deref().unwrap_or(query)
                } else {
                    query
                };
                tcp_exchange_address(server, tcp_query, qtype, tfo_override).await
            }
        }
    })
    .await
    .context("dns query timeout")?
}

fn is_udp_recv_truncated_error(error: &std::io::Error) -> bool {
    // WSAEMSGSIZE on Windows when a UDP datagram exceeds the receive buffer.
    cfg!(windows) && error.raw_os_error() == Some(10040)
}

fn is_likely_truncated_relay_reply(query: &[u8], response: &[u8], buf_len: usize) -> bool {
    response.len() == buf_len
        && query.len() >= 12
        && response.len() >= 12
        && response[0..2] == query[0..2]
        && (response[2] & 0x80) != 0
}

pub(crate) async fn udp_exchange_message(
    server: SocketAddr,
    query: &[u8],
    tfo_override: Option<bool>,
) -> Result<Vec<u8>> {
    tokio::time::timeout(QUERY_TIMEOUT, async {
        let maybe_response = {
            let socket = UdpSocket::bind(udp_bind_address(server)).await?;
            socket.connect(server).await?;
            let traffic = spike_transport::UdpTrafficContext::capture();
            let socket = traffic.meter(&socket);
            if edns0_udp_payload_size(query)
                .is_some_and(|size| usize::from(size) > MAX_UDP_DNS_PAYLOAD)
            {
                let mut response = vec![0_u8; MAX_DNS_MESSAGE_SIZE];
                let length = udp_send_awaiting_reply(&socket, query, &mut response).await?;
                response.truncate(length);
                if validate_dns_response_for_relay(query, &response, true)? {
                    None
                } else {
                    Some(response)
                }
            } else {
                let mut buf = [0_u8; MAX_UDP_DNS_PAYLOAD];
                match udp_send_awaiting_reply(&socket, query, &mut buf).await {
                    Ok(length) => {
                        let response = &buf[..length];
                        match validate_dns_response_for_relay(query, response, true) {
                            Ok(true) => None,
                            Ok(false) => Some(response.to_vec()),
                            Err(error)
                                if is_likely_truncated_relay_reply(query, response, buf.len()) =>
                            {
                                debug!(
                                    %server,
                                    %error,
                                    bytes = length,
                                    "UDP DNS relay reply filled receive buffer and failed validation; retrying over TCP"
                                );
                                None
                            }
                            Err(error) => return Err(error),
                        }
                    }
                    Err(error) if is_udp_recv_truncated_error(&error) => {
                        debug!(
                            %server,
                            %error,
                            "UDP DNS relay reply exceeded receive buffer; retrying over TCP"
                        );
                        None
                    }
                    Err(error) => return Err(error.into()),
                }
            }
        };
        match maybe_response {
            Some(response) => Ok(response),
            None => tcp_exchange_message(server, query, tfo_override).await,
        }
    })
    .await
    .with_context(|| format!("DNS query to {server} timed out"))?
}

pub(crate) fn append_dns_response_chunk(body: &mut Vec<u8>, chunk: &[u8]) -> Result<()> {
    let next_len = body
        .len()
        .checked_add(chunk.len())
        .context("dns-over-https response length overflow")?;
    if next_len > MAX_DNS_MESSAGE_SIZE {
        bail!("dns-over-https response exceeds wire message limit");
    }
    body.extend_from_slice(chunk);
    Ok(())
}

#[cfg(test)]
mod doh_body_limit_tests {
    use super::{MAX_DNS_MESSAGE_SIZE, append_dns_response_chunk};

    #[test]
    fn accepts_wire_limit_and_rejects_oversized_chunked_body() {
        let mut body = vec![0_u8; MAX_DNS_MESSAGE_SIZE - 1];
        append_dns_response_chunk(&mut body, &[1]).expect("wire-size response must be accepted");
        assert_eq!(body.len(), MAX_DNS_MESSAGE_SIZE);

        let error = append_dns_response_chunk(&mut body, &[2])
            .expect_err("oversized response must be rejected");
        assert!(error.to_string().contains("exceeds wire message limit"));
        assert_eq!(body.len(), MAX_DNS_MESSAGE_SIZE);
    }
}

async fn tcp_exchange_address(
    server: SocketAddr,
    query: &[u8],
    qtype: u16,
    tfo_override: Option<bool>,
) -> Result<AddressAnswer> {
    if query.len() > MAX_DNS_MESSAGE_SIZE {
        bail!("DNS query exceeds the TCP framing limit");
    }
    let socket = spike_transport::connect_candidates(
        &server.ip().to_string(),
        server.port(),
        vec![server],
        DialOptions::default().with_tfo_override(tfo_override),
    )
    .await
    .with_context(|| format!("connect DNS TCP upstream {server}"))?;
    let mut stream = spike_transport::TcpTrafficContext::capture().meter_connection(socket);
    let response = dns_tcp_exchange(&mut stream, query).await?;
    validate_dns_response(query, &response)?;
    parse_answers(&response, qtype)
}

pub(crate) async fn tcp_exchange_message(
    server: SocketAddr,
    query: &[u8],
    tfo_override: Option<bool>,
) -> Result<Vec<u8>> {
    let socket = spike_transport::connect_candidates(
        &server.ip().to_string(),
        server.port(),
        vec![server],
        DialOptions::default().with_tfo_override(tfo_override),
    )
    .await
    .with_context(|| format!("connect DNS TCP upstream {server}"))?;
    let mut stream = spike_transport::TcpTrafficContext::capture().meter_connection(socket);
    let response = dns_tcp_exchange(&mut stream, query).await?;
    validate_dns_response_for_relay(query, &response, false)?;
    Ok(response)
}

pub(in crate::runtime::dns) struct RaceAddressOutcome {
    pub(in crate::runtime::dns) answer: Option<AddressAnswer>,
    pub(in crate::runtime::dns) responded: bool,
    pub(in crate::runtime::dns) nxdomain: bool,
    pub(in crate::runtime::dns) failed: bool,
}

/// Races futures and returns the first non-empty success, dropping the rest.
/// When no candidate yields addresses, reports whether any candidate answered
/// validly (distinguishing authoritative NXDOMAIN from NODATA) or every
/// candidate failed.
pub(in crate::runtime::dns) async fn race_first_nonempty<F>(
    futures: impl IntoIterator<Item = F>,
) -> RaceAddressOutcome
where
    F: std::future::Future<Output = Result<AddressAnswer>>,
{
    use futures_util::StreamExt;
    let mut running: futures_util::stream::FuturesUnordered<F> = futures.into_iter().collect();
    let mut failed = false;
    let mut responded = false;
    let mut saw_nodata = false;
    let mut saw_nxdomain = false;
    while let Some(result) = running.next().await {
        match result {
            Ok(found) if !found.ips.is_empty() => {
                return RaceAddressOutcome {
                    answer: Some(found),
                    responded: true,
                    nxdomain: false,
                    failed,
                };
            }
            Ok(empty) => {
                responded = true;
                if empty.nxdomain {
                    saw_nxdomain = true;
                } else {
                    saw_nodata = true;
                }
            }
            Err(_) => failed = true,
        }
    }
    RaceAddressOutcome {
        answer: None,
        responded,
        nxdomain: saw_nxdomain && !saw_nodata,
        failed: failed && !responded,
    }
}

/// Returns the first structurally valid wire response. An upstream rcode is a
/// result, not a transport failure, so NXDOMAIN/SERVFAIL stop the race just as
/// NOERROR does.
pub(crate) async fn race_first_response<F>(futures: impl IntoIterator<Item = F>) -> Result<Vec<u8>>
where
    F: std::future::Future<Output = Result<Vec<u8>>>,
{
    use futures_util::StreamExt;
    let mut running: futures_util::stream::FuturesUnordered<F> = futures.into_iter().collect();
    let mut last_error = None;
    while let Some(result) = running.next().await {
        match result {
            Ok(response) => return Ok(response),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| anyhow::anyhow!("DNS upstream list is empty")))
}

/// The servers the system resolver uses, for plain queries to them: on
/// Android the ones the app reports, refused while Private DNS is on.
#[cfg(target_os = "android")]
pub(crate) fn system_dns_servers() -> Result<Vec<SocketAddr>> {
    super::android_wire::plain_servers()
}

#[cfg(not(target_os = "android"))]
pub(crate) fn system_dns_servers() -> Result<Vec<SocketAddr>> {
    let contents = std::fs::read_to_string("/etc/resolv.conf")
        .context("read /etc/resolv.conf for raw DNS relay")?;
    let mut servers = Vec::new();
    for line in contents.lines() {
        let line = line.split(['#', ';']).next().unwrap_or_default().trim();
        let mut fields = line.split_whitespace();
        if !fields
            .next()
            .is_some_and(|field| field.eq_ignore_ascii_case("nameserver"))
        {
            continue;
        }
        let Some(raw_address) = fields.next() else {
            continue;
        };
        let address = raw_address
            .trim_start_matches('[')
            .trim_end_matches(']')
            .split('%')
            .next()
            .unwrap_or(raw_address);
        let Ok(address) = address.parse::<IpAddr>() else {
            continue;
        };
        let server = SocketAddr::new(address, 53);
        if !servers.contains(&server) {
            servers.push(server);
        }
    }
    if servers.is_empty() {
        bail!("/etc/resolv.conf contains no usable nameserver");
    }
    Ok(servers)
}

pub(crate) fn build_probe_query(name: &str) -> Result<Vec<u8>> {
    build_query(name, 1)
}

pub(crate) fn validate_probe_response(query: &[u8], response: &[u8]) -> Result<()> {
    validate_dns_response(query, response)
}

pub(crate) fn build_query(name: &str, qtype: u16) -> Result<Vec<u8>> {
    let id = rand::random::<u16>();
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    for label in name.split('.') {
        if label.is_empty() {
            continue;
        }
        if label.len() > 63 {
            bail!("dns label too long");
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    Ok(out)
}

pub(crate) fn validate_dns_response(query: &[u8], response: &[u8]) -> Result<()> {
    validate_dns_response_message(query, response, false).map(|_| ())
}

pub(crate) fn validate_dns_response_for_relay(
    query: &[u8],
    response: &[u8],
    allow_truncated: bool,
) -> Result<bool> {
    let truncated = validate_dns_response_envelope(query, response, allow_truncated)?;
    if !truncated {
        validate_dns_message_structure(response)?;
    }
    Ok(truncated)
}

/// Validates the response identity and returns whether the TC bit is set.
/// Callers may allow TC only when they immediately retry the same query over
/// a reliable transport.
pub(crate) fn validate_dns_response_message(
    query: &[u8],
    response: &[u8],
    allow_truncated: bool,
) -> Result<bool> {
    let truncated = validate_dns_response_envelope(query, response, allow_truncated)?;
    let rcode = dns_response_extended_rcode(response);
    if !matches!(rcode, 0 | 3) {
        bail!("DNS response error code {rcode}");
    }
    if !truncated {
        validate_dns_message_structure(response)?;
    }
    Ok(truncated)
}

/// Validates that a TCP/DoT DNS reply carries a full header and matches the
/// query's 2-byte transaction ID before returning the stream to a pool.
pub(in crate::runtime::dns) fn validate_dns_tcp_response_envelope(
    query: &[u8],
    response: &[u8],
) -> Result<()> {
    if query.len() < 12 || response.len() < 12 {
        bail!("DNS TCP response is too short");
    }
    if query[0..2] != response[0..2] {
        bail!("DNS TCP response transaction ID mismatch");
    }
    Ok(())
}

pub(crate) fn validate_dns_response_envelope(
    query: &[u8],
    response: &[u8],
    allow_truncated: bool,
) -> Result<bool> {
    if query.len() < 12 || response.len() < 12 {
        bail!("DNS query or response is too short");
    }
    if query[0..2] != response[0..2] {
        bail!("DNS response transaction ID mismatch");
    }

    let query_flags = u16::from_be_bytes([query[2], query[3]]);
    let response_flags = u16::from_be_bytes([response[2], response[3]]);
    if query_flags & 0x8000 != 0 {
        bail!("DNS query has the response bit set");
    }
    if response_flags & 0x8000 == 0 {
        bail!("DNS response is missing the response bit");
    }
    if query_flags & 0x7800 != response_flags & 0x7800 {
        bail!("DNS response opcode mismatch");
    }
    let truncated = response_flags & 0x0200 != 0;
    if truncated && !allow_truncated {
        bail!("truncated DNS response is not supported");
    }

    let query_questions = u16::from_be_bytes([query[4], query[5]]);
    let response_questions = u16::from_be_bytes([response[4], response[5]]);
    if query_questions != 1 || response_questions != 1 {
        bail!("DNS message must contain exactly one question");
    }
    let query_question = parse_dns_question(query)?;
    let response_question = parse_dns_question(response)?;
    if parse_dns_labels(query, 12)?.0 != parse_dns_labels(response, 12)?.0
        || query_question.qtype != response_question.qtype
        || query_question.qclass != response_question.qclass
    {
        bail!("DNS response question mismatch");
    }
    Ok(truncated)
}

pub(crate) fn validate_dns_message_structure(message: &[u8]) -> Result<()> {
    if message.len() < 12 {
        bail!("DNS message is too short");
    }
    let question_count = usize::from(u16::from_be_bytes([message[4], message[5]]));
    let answer_count = usize::from(u16::from_be_bytes([message[6], message[7]]));
    let authority_count = usize::from(u16::from_be_bytes([message[8], message[9]]));
    let additional_count = usize::from(u16::from_be_bytes([message[10], message[11]]));
    let mut offset = 12;
    for _ in 0..question_count {
        offset = skip_name(message, offset)?;
        if offset + 4 > message.len() {
            bail!("truncated DNS question");
        }
        offset += 4;
    }
    let record_count = answer_count
        .checked_add(authority_count)
        .and_then(|count| count.checked_add(additional_count))
        .context("DNS resource record count overflow")?;
    for _ in 0..record_count {
        offset = skip_dns_record(message, offset)?.0;
    }
    if offset != message.len() {
        bail!("DNS message contains trailing bytes");
    }
    Ok(())
}

pub(crate) fn parse_answers(msg: &[u8], want_type: u16) -> Result<AddressAnswer> {
    parse_addresses(msg, want_type)
}

pub(crate) async fn query_address_families<V4, V6>(v4: V4, v6: V6) -> Result<AddressAnswer>
where
    V4: std::future::Future<Output = Result<AddressAnswer>>,
    V6: std::future::Future<Output = Result<AddressAnswer>>,
{
    tokio::pin!(v4);
    tokio::pin!(v6);
    tokio::select! {
        v4_result = &mut v4 => {
            if v4_result.as_ref().is_ok_and(|answer| !answer.ips.is_empty()) {
                return match tokio::time::timeout(DNS_FAMILY_RESPONSE_GRACE, &mut v6).await {
                    Ok(v6_result) => merge_address_results(v4_result, v6_result),
                    Err(_) => {
                        debug!(family = "AAAA", "DNS family response grace elapsed; returning partial answer");
                        v4_result
                    }
                };
            }
            merge_address_results(v4_result, v6.await)
        }
        v6_result = &mut v6 => {
            if v6_result.as_ref().is_ok_and(|answer| !answer.ips.is_empty()) {
                return match tokio::time::timeout(DNS_FAMILY_RESPONSE_GRACE, &mut v4).await {
                    Ok(v4_result) => merge_address_results(v4_result, v6_result),
                    Err(_) => {
                        debug!(family = "A", "DNS family response grace elapsed; returning partial answer");
                        v6_result
                    }
                };
            }
            merge_address_results(v4.await, v6_result)
        }
    }
}

pub(crate) fn merge_address_results(
    v4: Result<AddressAnswer>,
    v6: Result<AddressAnswer>,
) -> Result<AddressAnswer> {
    match (v4, v6) {
        (Ok(v4), Ok(v6)) => Ok(merge_address_answers(v4, v6)),
        (Ok(v4), Err(_)) if !v4.ips.is_empty() || v4.nxdomain => Ok(v4),
        (Err(_), Ok(v6)) if !v6.ips.is_empty() || v6.nxdomain => Ok(v6),
        (Ok(_), Err(error)) | (Err(error), Ok(_)) => Err(error),
        (Err(v4_error), Err(v6_error)) => {
            Err(v6_error.context(format!("A query also failed: {v4_error:#}")))
        }
    }
}

pub(crate) fn merge_address_answers(
    mut first: AddressAnswer,
    second: AddressAnswer,
) -> AddressAnswer {
    first.ips.extend(second.ips);
    first.ttl = match (first.ttl, second.ttl) {
        (Some(first), Some(second)) => Some(first.min(second)),
        (Some(ttl), None) | (None, Some(ttl)) => Some(ttl),
        (None, None) => None,
    };
    first.nxdomain = first.ips.is_empty() && first.nxdomain && second.nxdomain;
    first
}

pub(crate) fn skip_name(msg: &[u8], mut off: usize) -> Result<usize> {
    loop {
        if off >= msg.len() {
            bail!("dns name overflow");
        }
        let len = msg[off];
        if len == 0 {
            return Ok(off + 1);
        }
        if len & 0xc0 == 0xc0 {
            if off + 1 >= msg.len() {
                bail!("truncated DNS name pointer");
            }
            let pointer = (((len & 0x3f) as usize) << 8) | usize::from(msg[off + 1]);
            if pointer >= msg.len() {
                bail!("DNS name pointer exceeds message");
            }
            return Ok(off + 2);
        }
        if len & 0xc0 != 0 {
            bail!("reserved DNS label encoding");
        }
        let next = off + 1 + len as usize;
        if next > msg.len() {
            bail!("DNS name exceeds message");
        }
        off = next;
    }
}

/// Coalesces `[len_be, query]` into one contiguous buffer (RFC 7766 §8) so
/// TCP, DoT, and DoQ write both length prefix and body in a single call.
#[allow(clippy::large_enum_variant)]
pub(in crate::runtime::dns) enum DnsFramedQuery {
    Stack {
        buf: [u8; DNS_TCP_FRAME_STACK_LEN],
        len: usize,
    },
    Heap(Vec<u8>),
}

impl DnsFramedQuery {
    pub(in crate::runtime::dns) fn new(query: &[u8], zero_txid: bool) -> Result<Self> {
        let len = u16::try_from(query.len()).context("DNS TCP query exceeds 65535 bytes")?;
        let total = query.len() + 2;
        if total <= DNS_TCP_FRAME_STACK_LEN {
            let mut buf = [0_u8; DNS_TCP_FRAME_STACK_LEN];
            buf[..2].copy_from_slice(&len.to_be_bytes());
            buf[2..total].copy_from_slice(query);
            if zero_txid && total >= 4 {
                buf[2..4].fill(0);
            }
            Ok(Self::Stack { buf, len: total })
        } else {
            let mut buf = Vec::with_capacity(total);
            buf.extend_from_slice(&len.to_be_bytes());
            buf.extend_from_slice(query);
            if zero_txid && total >= 4 {
                buf[2..4].fill(0);
            }
            Ok(Self::Heap(buf))
        }
    }

    pub(in crate::runtime::dns) fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Stack { buf, len } => &buf[..*len],
            Self::Heap(buf) => buf.as_slice(),
        }
    }
}

pub(in crate::runtime::dns) async fn write_dns_tcp_frame<W>(
    stream: &mut W,
    query: &[u8],
) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    let frame = DnsFramedQuery::new(query, false)?;
    stream.write_all(frame.as_bytes()).await?;
    Ok(())
}

pub(crate) async fn dns_tcp_exchange<S>(stream: &mut S, query: &[u8]) -> Result<Vec<u8>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    write_dns_tcp_frame(stream, query).await?;
    stream.flush().await?;

    let mut len_buf = [0u8; 2];
    stream.read_exact(&mut len_buf).await?;
    let rlen = u16::from_be_bytes(len_buf) as usize;
    let mut resp = vec![0u8; rlen];
    stream.read_exact(&mut resp).await?;
    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(value: &str) -> Vec<u8> {
        let mut result = Vec::new();
        for label in value.split('.') {
            result.push(label.len() as u8);
            result.extend_from_slice(label.as_bytes());
        }
        result.push(0);
        result
    }

    fn record(message: &mut Vec<u8>, owner: &str, kind: u16, class: u16, ttl: u32, data: &[u8]) {
        message.extend(name(owner));
        message.extend(kind.to_be_bytes());
        message.extend(class.to_be_bytes());
        message.extend(ttl.to_be_bytes());
        message.extend((data.len() as u16).to_be_bytes());
        message.extend(data);
        let count = u16::from_be_bytes([message[6], message[7]]) + 1;
        message[6..8].copy_from_slice(&count.to_be_bytes());
    }

    fn response(query: &[u8]) -> Vec<u8> {
        let mut result = query.to_vec();
        result[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        result
    }

    #[test]
    fn ignores_unrelated_owners_and_classes_and_follows_unordered_aliases() {
        let query = build_query("origin.example.test", 1).unwrap();
        let mut reply = response(&query);
        record(
            &mut reply,
            "elsewhere.example.test",
            1,
            1,
            0,
            &[203, 0, 113, 99],
        );
        record(
            &mut reply,
            "target.example.test",
            1,
            3,
            0,
            &[203, 0, 113, 98],
        );
        record(
            &mut reply,
            "target.example.test",
            1,
            1,
            120,
            &[203, 0, 113, 1],
        );
        record(
            &mut reply,
            "origin.example.test",
            5,
            1,
            5,
            &name("target.example.test"),
        );
        let answer = parse_address_response(&query, &reply, false)
            .unwrap()
            .unwrap();
        assert_eq!(answer.ips, vec![IpAddr::from([203, 0, 113, 1])]);
        assert_eq!(answer.ttl, Some(Duration::from_secs(5)));
    }

    #[test]
    fn validates_question_before_accepting_a_truncated_packet() {
        let query = build_query("origin.example.test", 1).unwrap();
        let mut reply = response(&query);
        reply[2] |= 2;
        // A partial answer is legal only as a signal to retry over TCP.
        reply[6..8].copy_from_slice(&1u16.to_be_bytes());
        reply.push(0xc0);
        assert!(
            parse_address_response(&query, &reply, true)
                .unwrap()
                .is_none()
        );
        assert!(parse_address_response(&query, &reply, false).is_err());
        reply[13] ^= 1;
        assert!(parse_address_response(&query, &reply, true).is_err());
    }

    #[test]
    fn rejects_cname_cycles_and_preserves_zero_ttl() {
        let query = build_query("origin.example.test", 1).unwrap();
        let mut reply = response(&query);
        record(
            &mut reply,
            "origin.example.test",
            5,
            1,
            10,
            &name("alias.example.test"),
        );
        record(
            &mut reply,
            "alias.example.test",
            5,
            1,
            10,
            &name("origin.example.test"),
        );
        assert!(parse_address_response(&query, &reply, false).is_err());
        let mut reply = response(&query);
        record(
            &mut reply,
            "origin.example.test",
            1,
            1,
            0,
            &[203, 0, 113, 1],
        );
        assert_eq!(
            parse_address_response(&query, &reply, false)
                .unwrap()
                .unwrap()
                .ttl,
            Some(Duration::ZERO)
        );
    }

    #[test]
    fn question_identity_preserves_label_boundaries() {
        let query = build_query("one.two.example.test", 1).unwrap();
        let mut reply = response(&query);
        reply.splice(12..20, [7, b'o', b'n', b'e', b'.', b't', b'w', b'o']);
        assert!(parse_address_response(&query, &reply, false).is_err());
    }

    #[test]
    fn likely_truncated_relay_reply_requires_full_buffer_matching_txid_and_qr() {
        let query = build_query("origin.example.test", 1).unwrap();
        let mut reply = response(&query);
        reply.resize(MAX_UDP_DNS_PAYLOAD, 0);
        assert!(is_likely_truncated_relay_reply(
            &query,
            &reply,
            MAX_UDP_DNS_PAYLOAD
        ));
        assert!(!is_likely_truncated_relay_reply(
            &query,
            &reply[..MAX_UDP_DNS_PAYLOAD - 1],
            MAX_UDP_DNS_PAYLOAD
        ));
        assert!(!is_likely_truncated_relay_reply(
            &query[..11],
            &reply,
            MAX_UDP_DNS_PAYLOAD
        ));
        assert!(!is_likely_truncated_relay_reply(&query, &reply[..11], 11));

        let mut wrong_txid = reply.clone();
        wrong_txid[0] ^= 0xff;
        assert!(!is_likely_truncated_relay_reply(
            &query,
            &wrong_txid,
            MAX_UDP_DNS_PAYLOAD
        ));

        let mut qr_zero = reply;
        qr_zero[2] &= !0x80;
        assert!(!is_likely_truncated_relay_reply(
            &query,
            &qr_zero,
            MAX_UDP_DNS_PAYLOAD
        ));
    }
}
