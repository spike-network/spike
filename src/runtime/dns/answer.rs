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
    })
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
}
