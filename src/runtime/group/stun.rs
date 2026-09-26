use super::*;

const MAGIC_COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];
const STUN_RESPONSE: u16 = 0x0101;
const XOR_MAPPED_ADDRESS: u16 = 0x0020;
const MAPPED_ADDRESS: u16 = 0x0001;
const OTHER_ADDRESS: u16 = 0x802c;
const RESPONSE_ORIGIN: u16 = 0x802b;
const CHANGE_REQUEST: u16 = 0x0003;

#[derive(Debug)]
pub(crate) struct StunProbeResult {
    pub(crate) mapped_address: Option<SocketAddr>,
    pub(crate) mapping_behavior: Option<&'static str>,
    pub(crate) filtering_behavior: Option<&'static str>,
    pub(crate) rfc5780_supported: bool,
    pub(crate) latency_ms: Option<u64>,
    pub(crate) error: Option<String>,
}

#[derive(Debug)]
struct StunResponse {
    mapped: SocketAddr,
    other: Option<SocketAddr>,
    origin: Option<SocketAddr>,
}

pub(super) async fn probe_nat_behavior(
    mut datagram: crate::runtime::udp_relay::PolicyDatagram,
    host: &str,
    port: u16,
    deadline: Duration,
) -> StunProbeResult {
    let started = Instant::now();
    let mut result = StunProbeResult {
        mapped_address: None,
        mapping_behavior: None,
        filtering_behavior: None,
        rfc5780_supported: false,
        latency_ms: None,
        error: None,
    };
    let first = match binding_request(&mut datagram, host, port, 0, deadline).await {
        Ok(Some(response)) => response,
        Ok(None) => {
            result.error = Some("STUN binding request timed out".into());
            return result;
        }
        Err(error) => {
            result.error = Some(probe_error_detail(&error));
            return result;
        }
    };
    result.latency_ms = Some((started.elapsed().as_millis() as u64).max(1));
    result.mapped_address = Some(first.mapped);
    let (Some(origin), Some(other)) = (first.origin, first.other) else {
        return result;
    };
    result.rfc5780_supported = true;

    let step = deadline.min(Duration::from_secs(2));
    // Filtering tests must run before traffic to the alternate endpoint changes NAT state.
    if let Ok(Some(response)) = binding_request(&mut datagram, host, port, 0x06, step).await
        && response.origin == Some(other)
    {
        result.filtering_behavior = Some("endpoint-independent");
    }
    if result.filtering_behavior.is_none() {
        match binding_request(&mut datagram, host, port, 0x02, step).await {
            Ok(Some(response))
                if response.origin == Some(SocketAddr::new(origin.ip(), other.port())) =>
            {
                result.filtering_behavior = Some("address-dependent");
            }
            Ok(None) => result.filtering_behavior = Some("address-and-port-dependent"),
            _ => {}
        }
    }

    let second = binding_request(
        &mut datagram,
        &other.ip().to_string(),
        origin.port(),
        0,
        step,
    )
    .await;
    if let Ok(Some(second)) = second {
        if second.mapped == first.mapped {
            result.mapping_behavior = Some("endpoint-independent");
        } else if let Ok(Some(third)) = binding_request(
            &mut datagram,
            &other.ip().to_string(),
            other.port(),
            0,
            step,
        )
        .await
        {
            result.mapping_behavior = Some(if third.mapped == second.mapped {
                "address-dependent"
            } else {
                "address-and-port-dependent"
            });
        }
    }

    result
}

async fn binding_request(
    datagram: &mut crate::runtime::udp_relay::PolicyDatagram,
    host: &str,
    port: u16,
    change: u32,
    deadline: Duration,
) -> Result<Option<StunResponse>> {
    let transaction: [u8; 12] = rand::random();
    let mut request = Vec::with_capacity(if change == 0 { 20 } else { 28 });
    request.extend_from_slice(&1u16.to_be_bytes());
    request.extend_from_slice(&(if change == 0 { 0u16 } else { 8u16 }).to_be_bytes());
    request.extend_from_slice(&MAGIC_COOKIE);
    request.extend_from_slice(&transaction);
    if change != 0 {
        request.extend_from_slice(&CHANGE_REQUEST.to_be_bytes());
        request.extend_from_slice(&4u16.to_be_bytes());
        request.extend_from_slice(&change.to_be_bytes());
    }
    for _ in 0..2 {
        datagram
            .send(host.to_string(), port, request.clone())
            .await?;
        match timeout(deadline / 2, async {
            loop {
                let (_, _, packet) = datagram.recv().await?;
                if packet.get(8..20) != Some(transaction.as_slice()) {
                    continue;
                }
                return parse_response(&packet, &transaction).map(Some);
            }
        })
        .await
        {
            Ok(result) => return result,
            Err(_) => continue,
        }
    }
    Ok(None)
}

fn parse_response(packet: &[u8], transaction: &[u8; 12]) -> Result<StunResponse> {
    ensure!(packet.len() >= 20, "short STUN response");
    ensure!(
        u16::from_be_bytes([packet[0], packet[1]]) == STUN_RESPONSE,
        "invalid STUN response type"
    );
    ensure!(packet[4..8] == MAGIC_COOKIE, "invalid STUN magic cookie");
    ensure!(packet[8..20] == *transaction, "STUN transaction mismatch");
    let length = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    ensure!(
        length.is_multiple_of(4) && packet.len() >= 20 + length,
        "invalid STUN response length"
    );
    let mut offset = 20;
    let end = 20 + length;
    let mut mapped = None;
    let mut other = None;
    let mut origin = None;
    while offset + 4 <= end {
        let kind = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let size = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]) as usize;
        offset += 4;
        ensure!(offset + size <= end, "truncated STUN attribute");
        let value = &packet[offset..offset + size];
        match kind {
            XOR_MAPPED_ADDRESS => mapped = Some(parse_address(value, true, transaction)?),
            MAPPED_ADDRESS if mapped.is_none() => {
                mapped = Some(parse_address(value, false, transaction)?)
            }
            OTHER_ADDRESS => other = Some(parse_address(value, false, transaction)?),
            RESPONSE_ORIGIN => origin = Some(parse_address(value, false, transaction)?),
            _ => {}
        }
        offset += (size + 3) & !3;
    }
    ensure!(offset == end, "invalid STUN attribute padding");
    Ok(StunResponse {
        mapped: mapped.context("STUN response has no mapped address")?,
        other,
        origin,
    })
}

fn parse_address(value: &[u8], xor: bool, transaction: &[u8; 12]) -> Result<SocketAddr> {
    ensure!(value.len() >= 8 && value[0] == 0, "invalid STUN address");
    let mut port = u16::from_be_bytes([value[2], value[3]]);
    if xor {
        port ^= u16::from_be_bytes([MAGIC_COOKIE[0], MAGIC_COOKIE[1]]);
    }
    let ip = match value[1] {
        1 => {
            ensure!(value.len() == 8, "invalid STUN IPv4 address");
            let mut bytes: [u8; 4] = value[4..8].try_into()?;
            if xor {
                for (byte, key) in bytes.iter_mut().zip(MAGIC_COOKIE) {
                    *byte ^= key;
                }
            }
            IpAddr::V4(bytes.into())
        }
        2 => {
            ensure!(value.len() == 20, "invalid STUN IPv6 address");
            let mut bytes: [u8; 16] = value[4..20].try_into()?;
            if xor {
                for (byte, key) in bytes
                    .iter_mut()
                    .zip(MAGIC_COOKIE.into_iter().chain(*transaction))
                {
                    *byte ^= key;
                }
            }
            IpAddr::V6(bytes.into())
        }
        _ => bail!("unknown STUN address family"),
    };
    Ok(SocketAddr::new(ip, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(transaction: &[u8; 12], attributes: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut packet = Vec::from(STUN_RESPONSE.to_be_bytes());
        packet.extend_from_slice(&[0, 0]);
        packet.extend_from_slice(&MAGIC_COOKIE);
        packet.extend_from_slice(transaction);
        for (kind, value) in attributes {
            packet.extend_from_slice(&kind.to_be_bytes());
            packet.extend_from_slice(&(value.len() as u16).to_be_bytes());
            packet.extend_from_slice(value);
            packet.resize((packet.len() + 3) & !3, 0);
        }
        let length = (packet.len() - 20) as u16;
        packet[2..4].copy_from_slice(&length.to_be_bytes());
        packet
    }

    #[test]
    fn parses_xor_mapped_ipv4_and_behavior_addresses() {
        let transaction = [0x5a; 12];
        let mapped = [0, 1, 0x91, 0x26, 0xe8, 0xb6, 0xb8, 0x51];
        let origin = [0, 1, 0x0d, 0x96, 192, 0, 2, 1];
        let other = [0, 1, 0x0d, 0x97, 192, 0, 2, 2];
        let packet = response(
            &transaction,
            &[
                (XOR_MAPPED_ADDRESS, mapped.to_vec()),
                (RESPONSE_ORIGIN, origin.to_vec()),
                (OTHER_ADDRESS, other.to_vec()),
            ],
        );
        let parsed = parse_response(&packet, &transaction).unwrap();
        assert_eq!(parsed.mapped, "201.164.28.19:45108".parse().unwrap());
        assert_eq!(parsed.origin, Some("192.0.2.1:3478".parse().unwrap()));
        assert_eq!(parsed.other, Some("192.0.2.2:3479".parse().unwrap()));
    }

    #[test]
    fn rejects_wrong_transaction_and_truncated_attributes() {
        let transaction = [7; 12];
        let mapped = [0, 1, 0x0d, 0x96, 203, 0, 113, 4];
        let mut packet = response(&transaction, &[(MAPPED_ADDRESS, mapped.to_vec())]);
        assert!(parse_response(&packet, &[8; 12]).is_err());
        packet[22..24].copy_from_slice(&32u16.to_be_bytes());
        assert!(parse_response(&packet, &transaction).is_err());
    }

    #[test]
    fn parses_xor_mapped_ipv6() {
        let transaction = [0x33; 12];
        let address: std::net::Ipv6Addr = "2001:db8::42".parse().unwrap();
        let mut value = vec![0, 2];
        value.extend_from_slice(&(443u16 ^ 0x2112).to_be_bytes());
        for (byte, key) in address
            .octets()
            .into_iter()
            .zip(MAGIC_COOKIE.into_iter().chain(transaction))
        {
            value.push(byte ^ key);
        }
        let packet = response(&transaction, &[(XOR_MAPPED_ADDRESS, value)]);
        assert_eq!(
            parse_response(&packet, &transaction).unwrap().mapped,
            SocketAddr::new(address.into(), 443)
        );
    }
}
