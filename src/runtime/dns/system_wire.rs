//! Wire responses from the Windows system resolver.
//!
//! Windows returns the resolver's answers (DNS client cache, hosts file,
//! LLMNR, mDNS and policy table rules) as parsed records rather than a raw
//! message, so they are encoded again for the relay path. Like `res_query`
//! on Unix, any failure, including a name that does not exist, is an error
//! rather than a negative response.

use super::MAX_DNS_MESSAGE_SIZE;
use super::answer::parse_dns_question;
use anyhow::{Result, ensure};
use std::net::{Ipv4Addr, Ipv6Addr};

const TYPE_A: u16 = 1;
const TYPE_NS: u16 = 2;
const TYPE_CNAME: u16 = 5;
const TYPE_PTR: u16 = 12;
const TYPE_MX: u16 = 15;
const TYPE_TXT: u16 = 16;
const TYPE_AAAA: u16 = 28;
const TYPE_SRV: u16 = 33;
const CLASS_IN: u16 = 1;

/// Query types whose records can be encoded again.
const SUPPORTED_TYPES: [u16; 8] = [
    TYPE_A, TYPE_NS, TYPE_CNAME, TYPE_PTR, TYPE_MX, TYPE_TXT, TYPE_AAAA, TYPE_SRV,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Section {
    Answer,
    Authority,
    Additional,
}

#[derive(Debug, PartialEq, Eq)]
enum RecordData {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    /// NS, CNAME and PTR targets.
    Name(String),
    Mx {
        preference: u16,
        exchange: String,
    },
    Txt(Vec<Vec<u8>>),
    Srv {
        priority: u16,
        weight: u16,
        port: u16,
        target: String,
    },
}

#[derive(Debug)]
struct Record {
    section: Section,
    name: String,
    record_type: u16,
    ttl: u32,
    data: RecordData,
}

fn ensure_supported(qtype: u16, qclass: u16) -> Result<()> {
    ensure!(
        qclass == CLASS_IN,
        "system resolver supports only IN class queries"
    );
    ensure!(
        SUPPORTED_TYPES.contains(&qtype),
        "system resolver on Windows does not support record type {qtype}"
    );
    Ok(())
}

/// Encode a NOERROR response to `query` that carries `records`.
fn encode_response(query: &[u8], records: &[Record]) -> Result<Vec<u8>> {
    let question = parse_dns_question(query)?;
    let mut message = Vec::with_capacity(512);
    message.extend_from_slice(&query[0..2]);
    // QR with the query's opcode and RD, then RA with NOERROR.
    message.push(0x80 | (query[2] & 0x79));
    message.push(0x80);
    message.extend_from_slice(&1_u16.to_be_bytes());
    for section in [Section::Answer, Section::Authority, Section::Additional] {
        let count = records
            .iter()
            .filter(|record| record.section == section)
            .count();
        let count = u16::try_from(count).map_err(|_| anyhow::anyhow!("too many DNS records"))?;
        message.extend_from_slice(&count.to_be_bytes());
    }
    message.extend_from_slice(&query[12..question.end]);
    for section in [Section::Answer, Section::Authority, Section::Additional] {
        for record in records.iter().filter(|record| record.section == section) {
            encode_record(&mut message, record)?;
        }
    }
    ensure!(
        message.len() <= MAX_DNS_MESSAGE_SIZE,
        "system DNS response is too large"
    );
    Ok(message)
}

fn encode_record(message: &mut Vec<u8>, record: &Record) -> Result<()> {
    encode_name(message, &record.name)?;
    message.extend_from_slice(&record.record_type.to_be_bytes());
    message.extend_from_slice(&CLASS_IN.to_be_bytes());
    message.extend_from_slice(&record.ttl.to_be_bytes());
    let length_at = message.len();
    message.extend_from_slice(&[0, 0]);
    match &record.data {
        RecordData::A(address) => message.extend_from_slice(&address.octets()),
        RecordData::Aaaa(address) => message.extend_from_slice(&address.octets()),
        RecordData::Name(name) => encode_name(message, name)?,
        RecordData::Mx {
            preference,
            exchange,
        } => {
            message.extend_from_slice(&preference.to_be_bytes());
            encode_name(message, exchange)?;
        }
        RecordData::Txt(strings) => {
            for string in strings {
                for chunk in string.chunks(255) {
                    message.push(u8::try_from(chunk.len()).expect("chunk fits a byte"));
                    message.extend_from_slice(chunk);
                }
            }
        }
        RecordData::Srv {
            priority,
            weight,
            port,
            target,
        } => {
            message.extend_from_slice(&priority.to_be_bytes());
            message.extend_from_slice(&weight.to_be_bytes());
            message.extend_from_slice(&port.to_be_bytes());
            encode_name(message, target)?;
        }
    }
    let length = u16::try_from(message.len() - length_at - 2)
        .map_err(|_| anyhow::anyhow!("DNS record data is too large"))?;
    message[length_at..length_at + 2].copy_from_slice(&length.to_be_bytes());
    Ok(())
}

fn encode_name(message: &mut Vec<u8>, name: &str) -> Result<()> {
    let name = name.strip_suffix('.').unwrap_or(name);
    let mut length = 1;
    if !name.is_empty() {
        for label in name.split('.') {
            ensure!(
                (1..=63).contains(&label.len()),
                "DNS label length is invalid"
            );
            length += label.len() + 1;
            message.push(u8::try_from(label.len()).expect("label fits a byte"));
            message.extend_from_slice(label.as_bytes());
        }
    }
    ensure!(length <= 255, "DNS name is too long");
    message.push(0);
    Ok(())
}

/// Resolve `query` with `DnsQuery_W` and return a wire response.
#[cfg(windows)]
pub(crate) fn query(query: &[u8]) -> Result<Vec<u8>> {
    use anyhow::Context as _;
    use windows_sys::Win32::NetworkManagement::Dns::{
        DNS_QUERY_STANDARD, DNS_RECORDA, DNS_RECORDW, DnsFree, DnsFreeRecordList, DnsQuery_W,
    };

    /// Frees the record list `DnsQuery_W` allocated.
    struct RecordList(*mut DNS_RECORDW);
    impl Drop for RecordList {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: the list came from `DnsQuery_W` and is freed once.
                unsafe { DnsFree(self.0.cast(), DnsFreeRecordList) };
            }
        }
    }

    let question = parse_dns_question(query)?;
    ensure_supported(question.qtype, question.qclass)?;
    let mut name: Vec<u16> = question.name.encode_utf16().collect();
    ensure!(!name.contains(&0), "DNS name contains a NUL character");
    name.push(0);
    let mut head: *mut DNS_RECORDA = std::ptr::null_mut();
    // SAFETY: `name` is NUL-terminated and outlives the call; the wide entry
    // point fills `head` with a `DNS_RECORDW` list owned by `list` below.
    let status = unsafe {
        DnsQuery_W(
            name.as_ptr(),
            question.qtype,
            DNS_QUERY_STANDARD,
            std::ptr::null_mut(),
            &mut head,
            std::ptr::null_mut(),
        )
    };
    let list = RecordList(head.cast());
    if status != 0 {
        anyhow::bail!("system resolver query failed with status {status}");
    }
    let mut records = Vec::new();
    let mut current = list.0;
    while !current.is_null() {
        // SAFETY: each node belongs to the live list, and the union member
        // read matches the node's record type.
        let record = unsafe { &*current };
        if let Some(record) = unsafe { convert(record) }.context("read system DNS record")? {
            records.push(record);
        }
        current = record.pNext;
    }
    drop(list);
    encode_response(query, &records)
}

/// Convert one record; unsupported types and question entries are skipped.
///
/// # Safety
/// `record` must come from a live `DnsQuery_W` result list.
#[cfg(windows)]
unsafe fn convert(
    record: &windows_sys::Win32::NetworkManagement::Dns::DNS_RECORDW,
) -> Result<Option<Record>> {
    // SAFETY: the flags union is a plain bit field.
    let section = match unsafe { record.Flags.DW } & 0x3 {
        1 => Section::Answer,
        2 => Section::Authority,
        3 => Section::Additional,
        _ => return Ok(None),
    };
    // SAFETY (all union reads): the member matches `wType`, and every name
    // pointer is a NUL-terminated string inside the same list.
    let data = unsafe {
        match record.wType {
            TYPE_A => RecordData::A(Ipv4Addr::from(record.Data.A.IpAddress.to_ne_bytes())),
            TYPE_AAAA => RecordData::Aaaa(Ipv6Addr::from(record.Data.AAAA.Ip6Address.IP6Byte)),
            TYPE_NS | TYPE_CNAME | TYPE_PTR => RecordData::Name(wide(record.Data.PTR.pNameHost)?),
            TYPE_MX => RecordData::Mx {
                preference: record.Data.MX.wPreference,
                exchange: wide(record.Data.MX.pNameExchange)?,
            },
            TYPE_TXT => {
                let txt = &record.Data.TXT;
                let strings = std::ptr::addr_of!(txt.pStringArray).cast::<*mut u16>();
                let mut values = Vec::new();
                for index in 0..txt.dwStringCount as usize {
                    values.push(wide(*strings.add(index))?.into_bytes());
                }
                RecordData::Txt(values)
            }
            TYPE_SRV => RecordData::Srv {
                priority: record.Data.SRV.wPriority,
                weight: record.Data.SRV.wWeight,
                port: record.Data.SRV.wPort,
                target: wide(record.Data.SRV.pNameTarget)?,
            },
            _ => return Ok(None),
        }
    };
    Ok(Some(Record {
        section,
        // SAFETY: as above.
        name: unsafe { wide(record.pName) }?,
        record_type: record.wType,
        ttl: record.dwTtl,
        data,
    }))
}

/// # Safety
/// `value` must be null or point to a NUL-terminated UTF-16 string.
#[cfg(windows)]
unsafe fn wide(value: *const u16) -> Result<String> {
    ensure!(!value.is_null(), "system DNS record has no string");
    let mut length = 0;
    // SAFETY: the caller guarantees termination; the bound stops at the
    // largest value a DNS message can carry.
    while unsafe { *value.add(length) } != 0 {
        length += 1;
        ensure!(
            length <= MAX_DNS_MESSAGE_SIZE,
            "system DNS string is too long"
        );
    }
    // SAFETY: `length` units were just read.
    let units = unsafe { std::slice::from_raw_parts(value, length) };
    String::from_utf16(units).map_err(|_| anyhow::anyhow!("system DNS string is not UTF-16"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::dns::answer::{
        build_query, parse_answers, validate_dns_response_for_relay,
    };

    fn record(section: Section, name: &str, record_type: u16, data: RecordData) -> Record {
        Record {
            section,
            name: name.to_owned(),
            record_type,
            ttl: 60,
            data,
        }
    }

    #[test]
    fn encodes_answers_that_pass_relay_validation() {
        let query = build_query("host.example.test", TYPE_A).unwrap();
        let records = [
            record(
                Section::Answer,
                "host.example.test",
                TYPE_CNAME,
                RecordData::Name("edge.example.test.".into()),
            ),
            record(
                Section::Answer,
                "edge.example.test",
                TYPE_A,
                RecordData::A(Ipv4Addr::new(192, 0, 2, 10)),
            ),
            record(
                Section::Additional,
                "edge.example.test",
                TYPE_AAAA,
                RecordData::Aaaa("2001:db8::10".parse().unwrap()),
            ),
        ];
        let response = encode_response(&query, &records).unwrap();
        validate_dns_response_for_relay(&query, &response, false).unwrap();
        assert_eq!(response[0..2], query[0..2]);
        assert_eq!(response[2] & 0x81, 0x80 | (query[2] & 0x01));
        assert_eq!(response[3], 0x80);
        assert_eq!(response[4..12], [0, 1, 0, 2, 0, 0, 0, 1]);
        let answer = parse_answers(&response, TYPE_A).unwrap();
        assert_eq!(answer.ips, [std::net::IpAddr::from([192, 0, 2, 10])]);
    }

    #[test]
    fn encodes_service_mail_and_text_data() {
        let query = build_query("_svc._tcp.example.test", TYPE_SRV).unwrap();
        let records = [
            record(
                Section::Answer,
                "_svc._tcp.example.test",
                TYPE_SRV,
                RecordData::Srv {
                    priority: 1,
                    weight: 2,
                    port: 8443,
                    target: "node.example.test".into(),
                },
            ),
            record(
                Section::Answer,
                "example.test",
                TYPE_MX,
                RecordData::Mx {
                    preference: 10,
                    exchange: "mail.example.test".into(),
                },
            ),
            record(
                Section::Answer,
                "example.test",
                TYPE_TXT,
                RecordData::Txt(vec![b"v=mock".to_vec(), vec![b'x'; 300]]),
            ),
        ];
        let response = encode_response(&query, &records).unwrap();
        validate_dns_response_for_relay(&query, &response, false).unwrap();
        let srv = [0, 1, 0, 2, 0x20, 0xfb, 4];
        assert!(response.windows(srv.len()).any(|window| window == srv));
        // A 300-byte string becomes two character strings.
        let txt = [6, b'v', b'=', b'm', b'o', b'c', b'k', 255];
        assert!(response.windows(txt.len()).any(|window| window == txt));
    }

    #[test]
    fn rejects_unsupported_queries_and_invalid_names() {
        assert!(ensure_supported(TYPE_A, CLASS_IN).is_ok());
        assert!(ensure_supported(65, CLASS_IN).is_err());
        assert!(ensure_supported(TYPE_A, 3).is_err());
        let query = build_query("host.example.test", TYPE_PTR).unwrap();
        let long = record(
            Section::Answer,
            "host.example.test",
            TYPE_PTR,
            RecordData::Name(format!("{}.example.test", "a".repeat(64))),
        );
        assert!(encode_response(&query, &[long]).is_err());
        let empty = record(
            Section::Answer,
            "host.example.test",
            TYPE_PTR,
            RecordData::Name("bad..example.test".into()),
        );
        assert!(encode_response(&query, &[empty]).is_err());
    }
}
