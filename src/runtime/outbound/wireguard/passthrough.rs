//! Ports whose peer traffic reaches the host's own network stack unchanged.

use anyhow::{Context, Result, ensure};
use std::fmt;
use std::sync::Arc;

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
const TCP: u8 = 6;
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
const UDP: u8 = 17;

/// The ports of `peer-passthrough-ports`. Without the option, the Apple
/// Screen Sharing ports pass through: TCP 5900 and UDP 5900-5909. A listed
/// set replaces them and applies to TCP and UDP alike.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) enum PassthroughPorts {
    #[default]
    ScreenSharing,
    /// Sorted, merged, inclusive ranges.
    Listed(Arc<[(u16, u16)]>),
}

impl PassthroughPorts {
    /// Parses a comma-separated list of ports and `first-last` ranges. An
    /// empty value leaves the default ports in place.
    pub(crate) fn parse(value: &str) -> Result<Option<Self>> {
        if value.trim().is_empty() {
            return Ok(None);
        }
        let mut ranges = Vec::new();
        for item in value.split(',').map(str::trim) {
            ensure!(
                !item.is_empty(),
                "peer-passthrough-ports has an empty item in `{value}`"
            );
            let (first, last) = match item.split_once('-') {
                Some((first, last)) => (parse_port(first, item)?, parse_port(last, item)?),
                None => {
                    let port = parse_port(item, item)?;
                    (port, port)
                }
            };
            ensure!(
                first <= last,
                "peer-passthrough-ports range `{item}` must start at its lower port"
            );
            ranges.push((first, last));
        }
        ranges.sort_unstable();
        let mut merged: Vec<(u16, u16)> = Vec::with_capacity(ranges.len());
        for (first, last) in ranges {
            match merged.last_mut() {
                Some(previous) if u32::from(first) <= u32::from(previous.1) + 1 => {
                    previous.1 = previous.1.max(last);
                }
                _ => merged.push((first, last)),
            }
        }
        Ok(Some(Self::Listed(merged.into())))
    }

    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub(crate) fn contains(&self, protocol: u8, port: u16) -> bool {
        match self {
            Self::ScreenSharing => match protocol {
                TCP => port == 5900,
                UDP => (5900..=5909).contains(&port),
                _ => false,
            },
            Self::Listed(ranges) => {
                matches!(protocol, TCP | UDP)
                    && ranges
                        .binary_search_by(|&(first, last)| {
                            if last < port {
                                std::cmp::Ordering::Less
                            } else if first > port {
                                std::cmp::Ordering::Greater
                            } else {
                                std::cmp::Ordering::Equal
                            }
                        })
                        .is_ok()
            }
        }
    }
}

/// The canonical list, as identities and diagnostics show it.
impl fmt::Display for PassthroughPorts {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self::Listed(ranges) = self else {
            return formatter.write_str("screen-sharing");
        };
        for (index, (first, last)) in ranges.iter().enumerate() {
            if index > 0 {
                formatter.write_str(",")?;
            }
            if first == last {
                write!(formatter, "{first}")?;
            } else {
                write!(formatter, "{first}-{last}")?;
            }
        }
        Ok(())
    }
}

fn parse_port(value: &str, item: &str) -> Result<u16> {
    value
        .trim()
        .parse::<u16>()
        .ok()
        .filter(|port| *port != 0)
        .with_context(|| {
            format!("peer-passthrough-ports `{item}` must use ports between 1 and 65535")
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_ports_are_screen_sharing_by_protocol() {
        let ports = PassthroughPorts::default();
        for (protocol, port, expected) in [
            (TCP, 5900, true),
            (TCP, 5901, false),
            (UDP, 5900, true),
            (UDP, 5909, true),
            (UDP, 5910, false),
            (1, 5900, false),
        ] {
            assert_eq!(
                ports.contains(protocol, port),
                expected,
                "{protocol} {port}"
            );
        }
    }

    #[test]
    fn listed_ports_replace_the_defaults_for_tcp_and_udp() {
        let ports = PassthroughPorts::parse(" 22, 8000-8002 ,8001, 8003,443 ")
            .unwrap()
            .unwrap();
        assert_eq!(ports.to_string(), "22,443,8000-8003");
        for protocol in [TCP, UDP] {
            for port in [22, 443, 8000, 8003] {
                assert!(ports.contains(protocol, port));
            }
            for port in [21, 23, 5900, 7999, 8004, 65535] {
                assert!(!ports.contains(protocol, port));
            }
        }
        assert!(!ports.contains(1, 22));
        let edges = PassthroughPorts::parse("1,65535").unwrap().unwrap();
        assert!(edges.contains(TCP, 1) && edges.contains(UDP, 65535));
        assert_eq!(PassthroughPorts::parse("  ").unwrap(), None);
    }

    #[test]
    fn invalid_lists_are_rejected() {
        for value in [
            "0",
            "65536",
            "5900-",
            "-5900",
            "5909-5900",
            "5900,,5901",
            "mock",
            "1-2-3",
        ] {
            assert!(PassthroughPorts::parse(value).is_err(), "{value}");
        }
    }
}
