//! Platform TUN device creation and process-bound lifecycle management.

use crate::profile::Profile;
use crate::runtime::capture::{CaptureIpv6Mode, CapturePlanReport};
#[cfg(any(target_os = "linux", target_os = "macos", windows, all(test, unix)))]
use anyhow::Context;
use anyhow::Result;
#[cfg(any(target_os = "linux", target_os = "macos", all(test, unix)))]
use anyhow::ensure;
#[cfg(test)]
use std::borrow::Cow;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

#[cfg(any(windows, test))]
pub(crate) mod packet_pipe;

pub const DEFAULT_TUN_NAME: &str = "spike0";
pub const DEFAULT_TUN_MTU: u32 = 1500;
pub const DEFAULT_TUN_ADDRESS: &str = "198.18.0.1/15";
pub const DEFAULT_TUN_IPV6_ADDRESS: &str = "fd00:6152::1/64";
const MIN_TUN_MTU: u32 = 576;
const MIN_IPV6_TUN_MTU: u32 = 1280;
const MAX_TUN_MTU: u32 = 65_535;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunDeviceConfig {
    pub name: String,
    pub mtu: u32,
    pub ipv4_address: TunIpv4Address,
    pub ipv6_address: Option<TunIpv6Address>,
}

#[cfg(all(test, unix))]
mod packet_framing_tests {
    use super::*;

    #[test]
    fn utun_framing_round_trips_ipv4_and_ipv6_packets() {
        for packet in [vec![0x45, 0, 0, 20], vec![0x60, 0, 0, 0]] {
            let frame = TunPacketFraming::Utun.encode(&packet).unwrap();
            assert_eq!(TunPacketFraming::Utun.decode(&frame).unwrap(), packet);
        }
    }

    #[test]
    fn utun_framing_rejects_truncated_and_mismatched_frames() {
        let error = TunPacketFraming::Utun.decode(&[0, 0, 0]).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);

        let mut frame = (libc::AF_INET as u32).to_be_bytes().to_vec();
        frame.extend_from_slice(&[0x60, 0, 0, 0]);
        let error = TunPacketFraming::Utun.decode(&frame).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    }
}

#[cfg(all(test, target_os = "macos"))]
mod packet_tunnel_socket_tests {
    use super::*;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    #[test]
    fn packet_tunnel_socket_preserves_ip_packet_boundaries() {
        let (queue, client) = std::os::unix::net::UnixDatagram::pair().unwrap();
        let device =
            TunDevice::adopt_packet_socket(TunDeviceConfig::default(), queue.into()).unwrap();
        let incoming = [0x45, 0, 0, 20];
        assert_eq!(
            unsafe { libc::write(client.as_raw_fd(), incoming.as_ptr().cast(), incoming.len()) },
            incoming.len() as isize
        );
        let mut buffer = [0_u8; 64];
        let read = device.read_frame(&mut buffer).unwrap();
        assert_eq!(&buffer[..read], incoming);
        let outgoing = [0x60, 0, 0, 0];
        device
            .write_packet(device.packet_framing(), &outgoing)
            .unwrap();
        let read =
            unsafe { libc::read(client.as_raw_fd(), buffer.as_mut_ptr().cast(), buffer.len()) };
        assert_eq!(&buffer[..read as usize], outgoing);
    }

    #[test]
    fn utun_packet_write_prepends_the_address_family_in_one_frame() {
        let mut sockets = [0; 2];
        assert_eq!(
            unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, sockets.as_mut_ptr()) },
            0
        );
        let peer = unsafe { OwnedFd::from_raw_fd(sockets[1]) };
        let device = TunDevice {
            config: TunDeviceConfig::default(),
            file: unsafe { std::fs::File::from_raw_fd(sockets[0]) },
            created: false,
            framing: TunPacketFraming::Utun,
            platform: "test",
        };
        let packet = [0x60, 0, 0, 0];
        device
            .write_packet(TunPacketFraming::Utun, &packet)
            .unwrap();
        let mut buffer = [0_u8; 64];
        let read =
            unsafe { libc::read(peer.as_raw_fd(), buffer.as_mut_ptr().cast(), buffer.len()) };
        assert_eq!(read, 8);
        assert_eq!(TunPacketFraming::Utun.decode(&buffer[..8]).unwrap(), packet);
    }

    #[test]
    fn packet_socket_handles_a_burst_and_detects_peer_loss() {
        let (queue, peer) = std::os::unix::net::UnixDatagram::pair().unwrap();
        let device =
            TunDevice::adopt_packet_socket(TunDeviceConfig::default(), queue.into()).unwrap();
        let peer = TunDevice::adopt_packet_socket(TunDeviceConfig::default(), peer.into()).unwrap();
        // Exercise the supported 1 MiB fallback, rather than assuming 4 MiB.
        let bytes: libc::c_int = 1 << 20;
        assert_eq!(
            unsafe {
                libc::setsockopt(
                    peer.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_RCVBUF,
                    std::ptr::from_ref(&bytes).cast(),
                    std::mem::size_of_val(&bytes) as libc::socklen_t,
                )
            },
            0
        );
        let mut capacity: libc::c_int = 0;
        let mut capacity_len = std::mem::size_of_val(&capacity) as libc::socklen_t;
        assert_eq!(
            unsafe {
                libc::getsockopt(
                    peer.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_RCVBUF,
                    std::ptr::from_mut(&mut capacity).cast(),
                    &mut capacity_len,
                )
            },
            0
        );
        assert!(capacity >= bytes);
        let mut packet = vec![0_u8; 1500];
        packet[0] = 0x45;
        let mut sent = 0;
        let mut saturated = false;
        for sequence in 0..2000_u16 {
            packet[2..4].copy_from_slice(&sequence.to_be_bytes());
            match device.write_packet(TunPacketFraming::RawIp, &packet) {
                Ok(()) => sent += 1,
                Err(error) if error.raw_os_error() == Some(libc::ENOBUFS) => {
                    saturated = true;
                    break;
                }
                Err(error) => panic!("unexpected bridge write failure: {error}"),
            }
        }
        assert!(
            saturated,
            "the finite receive queue must apply backpressure"
        );
        // Allow space for kernel datagram metadata while requiring a substantial
        // burst relative to the actual buffer, rather than just two packets.
        assert!(sent * packet.len() >= usize::try_from(capacity).unwrap() / 4);
        let mut buffer = vec![0_u8; 1500];
        for sequence in 0..sent {
            assert_eq!(peer.read_frame(&mut buffer).unwrap(), 1500);
            packet[2..4].copy_from_slice(&u16::try_from(sequence).unwrap().to_be_bytes());
            assert_eq!(buffer, packet);
        }
        assert_eq!(
            peer.read_frame(&mut buffer).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        device
            .write_packet(TunPacketFraming::RawIp, &packet)
            .unwrap();
        assert_eq!(peer.read_frame(&mut buffer).unwrap(), packet.len());
        assert_eq!(buffer, packet);
        peer.write_packet(TunPacketFraming::RawIp, &packet).unwrap();
        assert_eq!(device.read_frame(&mut buffer).unwrap(), packet.len());
        assert_eq!(buffer, packet);
        drop(peer);
        assert_eq!(
            device.read_frame(&mut buffer).unwrap_err().raw_os_error(),
            Some(libc::ECONNRESET)
        );
        assert!(
            device
                .write_packet(TunPacketFraming::RawIp, &packet)
                .is_err()
        );
    }
}

impl Default for TunDeviceConfig {
    fn default() -> Self {
        Self {
            name: DEFAULT_TUN_NAME.into(),
            mtu: DEFAULT_TUN_MTU,
            ipv4_address: DEFAULT_TUN_ADDRESS
                .parse()
                .expect("built-in TUN address must be valid"),
            ipv6_address: None,
        }
    }
}

impl TunDeviceConfig {
    pub fn validate(&self) -> std::result::Result<(), String> {
        validate_interface_name(&self.name)?;
        let min_mtu = if self.ipv6_address.is_some() {
            MIN_IPV6_TUN_MTU
        } else {
            MIN_TUN_MTU
        };
        if !(min_mtu..=MAX_TUN_MTU).contains(&self.mtu) {
            return Err(format!(
                "TUN MTU must be between {min_mtu} and {MAX_TUN_MTU}"
            ));
        }
        Ok(())
    }

    pub(crate) fn resolve_profile_ipv6(mut self, profile: &Profile) -> Result<Self> {
        if self.ipv6_address.is_some() {
            return Ok(self);
        }
        let report = CapturePlanReport::compile(profile);
        let plan = report.plan.ok_or_else(|| {
            anyhow::anyhow!(
                "cannot resolve TUN IPv6 mode from invalid capture plan: {}",
                report
                    .issues
                    .iter()
                    .map(|issue| format!("{} line {}: {}", issue.key, issue.line, issue.message))
                    .collect::<Vec<_>>()
                    .join("; ")
            )
        })?;
        let host_has_usable_ipv6 = host_has_usable_ipv6(&self.name);
        self.resolve_ipv6_mode(plan.ipv6.mode, host_has_usable_ipv6);
        Ok(self)
    }

    fn resolve_ipv6_mode(&mut self, mode: CaptureIpv6Mode, host_has_usable_ipv6: bool) {
        if mode == CaptureIpv6Mode::Auto && self.mtu < MIN_IPV6_TUN_MTU {
            tracing::warn!(
                interface = %self.name,
                mtu = self.mtu,
                min_ipv6_mtu = MIN_IPV6_TUN_MTU,
                "ipv6-vif=auto left TUN IPv6 disabled because TUN MTU is below the IPv6 minimum"
            );
            return;
        }
        let enabled = match mode {
            CaptureIpv6Mode::Off => false,
            CaptureIpv6Mode::Always => true,
            CaptureIpv6Mode::Auto => host_has_usable_ipv6,
        };
        if enabled {
            self.ipv6_address = Some(
                DEFAULT_TUN_IPV6_ADDRESS
                    .parse()
                    .expect("built-in TUN IPv6 address must be valid"),
            );
        } else if mode == CaptureIpv6Mode::Auto {
            tracing::info!(
                interface = %self.name,
                "ipv6-vif=auto left TUN IPv6 disabled because the namespace has no usable IPv6 default route"
            );
        }
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn host_has_usable_ipv6(tun_name: &str) -> bool {
    let has_address = std::fs::read_to_string("/proc/net/if_inet6")
        .ok()
        .is_some_and(|contents| {
            contents.lines().any(|line| {
                let fields = line.split_ascii_whitespace().collect::<Vec<_>>();
                fields.len() >= 6 && fields[3] == "00" && fields[5] != "lo" && fields[5] != tun_name
            })
        });
    has_address
        && std::fs::read_to_string("/proc/net/ipv6_route")
            .ok()
            .is_some_and(|contents| {
                contents.lines().any(|line| {
                    let fields = line.split_ascii_whitespace().collect::<Vec<_>>();
                    fields.len() >= 10
                        && fields[0].bytes().all(|byte| byte == b'0')
                        && fields[1] == "00"
                        && fields[9] != "lo"
                        && fields[9] != tun_name
                })
            })
}

#[cfg(target_os = "macos")]
pub(crate) fn host_has_usable_ipv6(tun_name: &str) -> bool {
    let Ok(output) = std::process::Command::new("/sbin/route")
        .env("LC_ALL", "C")
        .args(["-n", "get", "-inet6", "default"])
        .output()
    else {
        return false;
    };
    output.status.success()
        && String::from_utf8_lossy(&output.stdout).lines().any(|line| {
            line.trim()
                .strip_prefix("interface:")
                .is_some_and(|name| name.trim() != tun_name)
        })
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) fn host_has_usable_ipv6(_tun_name: &str) -> bool {
    false
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct TunIpv4Address {
    address: Ipv4Addr,
    prefix: u8,
}

impl TunIpv4Address {
    pub fn new(address: Ipv4Addr, prefix: u8) -> std::result::Result<Self, String> {
        if !(1..=32).contains(&prefix) {
            return Err("TUN IPv4 prefix must be between 1 and 32".into());
        }
        if address.is_unspecified() || address.is_multicast() || address == Ipv4Addr::BROADCAST {
            return Err("TUN IPv4 address must be a unicast host address".into());
        }
        if prefix <= 30 {
            let address_bits = u32::from(address);
            let mask = prefix_mask(prefix);
            let network = address_bits & mask;
            let broadcast = network | !mask;
            if address_bits == network || address_bits == broadcast {
                return Err(
                    "TUN IPv4 address cannot be the subnet network or broadcast address".into(),
                );
            }
        }
        Ok(Self { address, prefix })
    }

    pub fn address(self) -> Ipv4Addr {
        self.address
    }

    pub fn prefix(self) -> u8 {
        self.prefix
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn netmask(self) -> Ipv4Addr {
        Ipv4Addr::from(prefix_mask(self.prefix))
    }
}

impl FromStr for TunIpv4Address {
    type Err = String;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        let (address, prefix) = value.trim().split_once('/').ok_or_else(|| {
            "TUN address must use IPv4 CIDR notation, for example 198.18.0.1/15".to_string()
        })?;
        let address = address
            .trim()
            .parse::<Ipv4Addr>()
            .map_err(|_| "TUN address is not a valid IPv4 address".to_string())?;
        let prefix = prefix
            .trim()
            .parse::<u8>()
            .map_err(|_| "TUN prefix is not an unsigned integer".to_string())?;
        Self::new(address, prefix)
    }
}

impl fmt::Display for TunIpv4Address {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}/{}", self.address, self.prefix)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct TunIpv6Address {
    address: Ipv6Addr,
    prefix: u8,
}

impl TunIpv6Address {
    pub fn new(address: Ipv6Addr, prefix: u8) -> std::result::Result<Self, String> {
        if !(1..=128).contains(&prefix) {
            return Err("TUN IPv6 prefix must be between 1 and 128".into());
        }
        if address.is_unspecified() || address.is_multicast() {
            return Err("TUN IPv6 address must be a unicast host address".into());
        }
        Ok(Self { address, prefix })
    }

    pub fn address(self) -> Ipv6Addr {
        self.address
    }

    pub fn prefix(self) -> u8 {
        self.prefix
    }
}

impl FromStr for TunIpv6Address {
    type Err = String;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        let (address, prefix) = value.trim().split_once('/').ok_or_else(|| {
            "TUN IPv6 address must use CIDR notation, for example fd00:6152::1/64".to_string()
        })?;
        let address = address
            .trim()
            .parse::<Ipv6Addr>()
            .map_err(|_| "TUN IPv6 address is not valid".to_string())?;
        let prefix = prefix
            .trim()
            .parse::<u8>()
            .map_err(|_| "TUN IPv6 prefix is not an unsigned integer".to_string())?;
        Self::new(address, prefix)
    }
}

impl fmt::Display for TunIpv6Address {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}/{}", self.address, self.prefix)
    }
}

/// Platform framing used around the IP packets exchanged with a TUN queue.
///
/// Linux exposes bare IPv4/IPv6 packets. Other platforms may add a link header;
/// keeping that translation here lets the userspace TCP/UDP driver remain
/// platform independent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg(any(target_os = "linux", target_os = "macos", windows, all(test, unix)))]
pub(crate) enum TunPacketFraming {
    RawIp,
    #[cfg(any(target_os = "macos", all(test, unix)))]
    Utun,
}

#[cfg(any(target_os = "linux", target_os = "macos", windows, all(test, unix)))]
impl TunPacketFraming {
    pub(crate) fn read_buffer_len(self, mtu: usize) -> usize {
        match self {
            Self::RawIp => mtu.saturating_add(64),
            #[cfg(any(target_os = "macos", all(test, unix)))]
            Self::Utun => mtu.saturating_add(68),
        }
    }

    pub(crate) fn decode(self, frame: &[u8]) -> std::io::Result<&[u8]> {
        match self {
            Self::RawIp => Ok(frame),
            #[cfg(any(target_os = "macos", all(test, unix)))]
            Self::Utun => {
                let family = frame.get(..4).ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "utun frame is shorter than its address-family header",
                    )
                })?;
                let family = u32::from_be_bytes(family.try_into().expect("four-byte slice"));
                let packet = &frame[4..];
                let expected = packet_family(packet)?;
                if family != expected {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!(
                            "utun address family {family} does not match packet family {expected}"
                        ),
                    ));
                }
                Ok(packet)
            }
        }
    }

    /// The link header the queue expects in front of `packet`, as a buffer
    /// and the number of its leading bytes in use.
    pub(crate) fn header(
        self,
        #[cfg_attr(
            not(any(target_os = "macos", all(test, unix))),
            expect(unused_variables)
        )]
        packet: &[u8],
    ) -> std::io::Result<([u8; 4], usize)> {
        match self {
            Self::RawIp => Ok(([0; 4], 0)),
            #[cfg(any(target_os = "macos", all(test, unix)))]
            Self::Utun => Ok((packet_family(packet)?.to_be_bytes(), 4)),
        }
    }

    #[cfg(test)]
    pub(crate) fn encode(self, packet: &[u8]) -> std::io::Result<Cow<'_, [u8]>> {
        let (header, header_len) = self.header(packet)?;
        if header_len == 0 {
            return Ok(Cow::Borrowed(packet));
        }
        let mut frame = Vec::with_capacity(packet.len().saturating_add(header_len));
        frame.extend_from_slice(&header[..header_len]);
        frame.extend_from_slice(packet);
        Ok(Cow::Owned(frame))
    }
}

#[cfg(any(target_os = "macos", all(test, unix)))]
fn packet_family(packet: &[u8]) -> std::io::Result<u32> {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) => Ok(libc::AF_INET as u32),
        Some(6) => Ok(libc::AF_INET6 as u32),
        Some(version) => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("unsupported IP version {version} in TUN packet"),
        )),
        None => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "empty TUN packet",
        )),
    }
}

/// An attached TUN queue. A newly created interface is non-persistent and the
/// kernel removes it, together with its implicit address routes, when this
/// value (or the process) releases the file descriptor.
#[derive(Debug)]
pub struct TunDevice {
    config: TunDeviceConfig,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    file: std::fs::File,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    created: bool,
    #[cfg(windows)]
    pipe: packet_pipe::PacketPipe,
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    framing: TunPacketFraming,
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    platform: &'static str,
}

impl TunDevice {
    pub fn open(config: TunDeviceConfig) -> Result<Self> {
        config.validate().map_err(anyhow::Error::msg)?;
        #[cfg(target_os = "linux")]
        {
            let (file, created) = linux::open_named_tun(&config.name)?;
            let link = linux::LinuxLinkOps;
            prepare_link(&link, &config, created).with_context(|| {
                if created {
                    format!("configure newly created TUN interface {}", config.name)
                } else {
                    format!("validate reusable TUN interface {}", config.name)
                }
            })?;
            tracing::info!(
                interface = %config.name,
                mtu = config.mtu,
                ipv4_address = %config.ipv4_address,
                ipv6_address = config.ipv6_address.map(|address| address.to_string()),
                created,
                "Linux TUN device ready"
            );
            Ok(Self {
                config,
                file,
                created,
                framing: TunPacketFraming::RawIp,
                platform: "Linux",
            })
        }
        #[cfg(target_os = "macos")]
        {
            let mut config = config;
            let (file, actual_name) = macos::open_utun(&config.name)?;
            config.name = actual_name;
            let link = macos::MacosLinkOps;
            prepare_link(&link, &config, true).with_context(|| {
                format!("configure newly created TUN interface {}", config.name)
            })?;
            tracing::info!(
                interface = %config.name,
                mtu = config.mtu,
                ipv4_address = %config.ipv4_address,
                ipv6_address = config.ipv6_address.map(|address| address.to_string()),
                created = true,
                "macOS TUN device ready"
            );
            Ok(Self {
                config,
                file,
                created: true,
                framing: TunPacketFraming::Utun,
                platform: "macOS",
            })
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = config;
            Err(anyhow::anyhow!(
                "TUN device lifecycle is supported only on Linux and macOS"
            ))
        }
    }

    #[cfg(target_os = "macos")]
    pub fn adopt_utun(
        mut config: TunDeviceConfig,
        descriptor: std::os::fd::OwnedFd,
    ) -> Result<Self> {
        config.validate().map_err(anyhow::Error::msg)?;
        let file = std::fs::File::from(descriptor);
        use std::os::fd::AsRawFd;
        let actual_name = macos::interface_name(file.as_raw_fd())?;
        config.name = actual_name;
        prepare_link(&macos::MacosLinkOps, &config, false)
            .context("validate helper-managed utun settings")?;
        tracing::info!(interface = %config.name, mtu = config.mtu, "adopted helper-managed utun device");
        Ok(Self {
            config,
            file,
            created: false,
            framing: TunPacketFraming::Utun,
            platform: "macOS",
        })
    }

    #[cfg(target_os = "macos")]
    pub fn adopt_packet_socket(
        mut config: TunDeviceConfig,
        descriptor: std::os::fd::OwnedFd,
    ) -> Result<Self> {
        config.validate().map_err(anyhow::Error::msg)?;
        use std::os::fd::AsRawFd;
        let socket = std::os::unix::net::UnixDatagram::from(descriptor);
        let mut socket_type: libc::c_int = 0;
        let mut length = std::mem::size_of_val(&socket_type) as libc::socklen_t;
        ensure!(
            unsafe {
                libc::getsockopt(
                    socket.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_TYPE,
                    std::ptr::from_mut(&mut socket_type).cast(),
                    &mut length,
                )
            } == 0
                && socket_type == libc::SOCK_DGRAM,
            "packet bridge must use SOCK_DGRAM"
        );
        socket
            .peer_addr()
            .context("packet bridge must be a connected Unix datagram socket")?;
        for option in [libc::SO_SNDBUF, libc::SO_RCVBUF] {
            let bytes: libc::c_int = 4 << 20;
            let result = unsafe {
                libc::setsockopt(
                    socket.as_raw_fd(),
                    libc::SOL_SOCKET,
                    option,
                    std::ptr::from_ref(&bytes).cast(),
                    std::mem::size_of_val(&bytes) as libc::socklen_t,
                )
            };
            if result != 0 {
                let bytes: libc::c_int = 1 << 20;
                ensure!(
                    unsafe {
                        libc::setsockopt(
                            socket.as_raw_fd(),
                            libc::SOL_SOCKET,
                            option,
                            std::ptr::from_ref(&bytes).cast(),
                            std::mem::size_of_val(&bytes) as libc::socklen_t,
                        )
                    } == 0,
                    "configure packet bridge buffer: {}",
                    std::io::Error::last_os_error()
                );
                tracing::warn!("packet bridge buffer reduced to 1 MiB");
            }
        }
        socket
            .set_nonblocking(true)
            .context("set packet bridge nonblocking")?;
        config.name = "packet-tunnel".into();
        Ok(Self {
            config,
            file: std::fs::File::from(std::os::fd::OwnedFd::from(socket)),
            created: false,
            framing: TunPacketFraming::RawIp,
            platform: "Network Extension",
        })
    }

    /// Adopts the application end of a privileged adapter owner's packet
    /// pipe. The owner created the adapter, its addresses and routes; this
    /// queue only exchanges raw IP packets.
    #[cfg(windows)]
    pub fn adopt_packet_pipe(
        mut config: TunDeviceConfig,
        handle: std::os::windows::io::OwnedHandle,
    ) -> Result<Self> {
        config.validate().map_err(anyhow::Error::msg)?;
        let pipe = packet_pipe::PacketPipe::adopt(handle).context("adopt Windows packet pipe")?;
        config.name = "packet-pipe".into();
        Ok(Self {
            config,
            pipe,
            framing: TunPacketFraming::RawIp,
            platform: "Windows",
        })
    }

    pub fn open_packet_tunnel(_config: TunDeviceConfig, _path: &std::path::Path) -> Result<Self> {
        anyhow::bail!(
            "path-based packet tunnel sockets have been removed; attach a connected packet socket descriptor"
        )
    }

    /// Backs a raw IP packet queue with one end of a datagram socket pair and
    /// returns the other end, so the packet driver can run without creating
    /// an interface.
    #[cfg(all(
        any(test, feature = "bench-internals"),
        any(target_os = "linux", target_os = "macos")
    ))]
    pub(crate) fn datagram_pair(
        config: TunDeviceConfig,
    ) -> Result<(Self, std::os::unix::net::UnixDatagram)> {
        use std::os::fd::AsRawFd;

        const BUFFER_BYTES: libc::c_int = 4 << 20;
        let (queue, peer) =
            std::os::unix::net::UnixDatagram::pair().context("create a datagram socket pair")?;
        for socket in [&queue, &peer] {
            for option in [libc::SO_SNDBUF, libc::SO_RCVBUF] {
                // Best effort, as the system may cap it: macOS defaults to a
                // few KiB, which fails bursts long before the driver is busy.
                // SAFETY: the option value is a live c_int of the stated size.
                unsafe {
                    libc::setsockopt(
                        socket.as_raw_fd(),
                        libc::SOL_SOCKET,
                        option,
                        std::ptr::from_ref(&BUFFER_BYTES).cast(),
                        std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                    );
                }
            }
        }
        let device = Self {
            config,
            file: std::fs::File::from(std::os::fd::OwnedFd::from(queue)),
            created: false,
            framing: TunPacketFraming::RawIp,
            platform: "socket pair",
        };
        Ok((device, peer))
    }

    pub fn config(&self) -> &TunDeviceConfig {
        &self.config
    }

    pub fn name(&self) -> &str {
        &self.config.name
    }

    pub fn created(&self) -> bool {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            self.created
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            false
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    pub(crate) fn packet_framing(&self) -> TunPacketFraming {
        self.framing
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    pub(crate) fn platform_name(&self) -> &'static str {
        self.platform
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) fn enable_nonblocking_io(&self) -> std::io::Result<()> {
        use std::os::fd::AsRawFd;

        let fd = self.as_raw_fd();
        // SAFETY: `fd` is owned by `self.file` and remains valid for this call.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `fd` is still valid and F_SETFL only updates its status flags.
        if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) fn read_frame(&self, buffer: &mut [u8]) -> std::io::Result<usize> {
        use std::os::fd::AsRawFd;

        // SAFETY: the mutable slice is valid for `buffer.len()` bytes, and the
        // descriptor remains owned by `self` for the duration of the call.
        let read =
            unsafe { libc::read(self.as_raw_fd(), buffer.as_mut_ptr().cast(), buffer.len()) };
        if read < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(read as usize)
        }
    }

    /// Writes `packet` as one frame, sending the framing header from a
    /// separate buffer so the packet is not copied.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) fn write_packet(
        &self,
        framing: TunPacketFraming,
        packet: &[u8],
    ) -> std::io::Result<()> {
        use std::os::fd::AsRawFd;

        let (header, header_len) = framing.header(packet)?;
        let buffers = [
            libc::iovec {
                iov_base: header.as_ptr().cast_mut().cast(),
                iov_len: header_len,
            },
            libc::iovec {
                iov_base: packet.as_ptr().cast_mut().cast(),
                iov_len: packet.len(),
            },
        ];
        let buffers = &buffers[usize::from(header_len == 0)..];
        // SAFETY: both iovecs point into live slices of the stated lengths,
        // and the kernel only reads them. The descriptor remains owned by
        // `self` for the duration of the call.
        let written = unsafe {
            libc::writev(
                self.as_raw_fd(),
                buffers.as_ptr(),
                buffers.len() as libc::c_int,
            )
        };
        if written < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let expected = header_len + packet.len();
        if written as usize != expected {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                format!("short TUN frame write: wrote {written} of {expected} bytes"),
            ));
        }
        Ok(())
    }

    #[cfg(windows)]
    pub(crate) fn packet_pipe(&self) -> &packet_pipe::PacketPipe {
        &self.pipe
    }

    #[cfg(windows)]
    pub(crate) fn read_frame(&self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.pipe.read_frame(buffer)
    }

    #[cfg(windows)]
    pub(crate) fn write_packet(
        &self,
        framing: TunPacketFraming,
        packet: &[u8],
    ) -> std::io::Result<()> {
        let TunPacketFraming::RawIp = framing;
        self.pipe.write_packet(packet)
    }
}

impl Drop for TunDevice {
    fn drop(&mut self) {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        tracing::info!(
            interface = %self.config.name,
            created = self.created,
            platform = self.platform_name(),
            "releasing TUN device"
        );
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl std::os::fd::AsRawFd for TunDevice {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        std::os::fd::AsRawFd::as_raw_fd(&self.file)
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", all(test, unix)))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct LinkSnapshot {
    mtu: u32,
    up: bool,
    ipv4_addresses: Vec<TunIpv4Address>,
    ipv6_addresses: Vec<TunIpv6Address>,
}

#[cfg(any(target_os = "linux", target_os = "macos", all(test, unix)))]
trait LinkOps {
    fn snapshot(&self, name: &str) -> Result<LinkSnapshot>;
    fn set_mtu(&self, name: &str, mtu: u32) -> Result<()>;
    fn set_ipv4_address(&self, name: &str, address: TunIpv4Address) -> Result<()>;
    fn set_ipv6_address(&self, name: &str, address: TunIpv6Address) -> Result<()>;
    fn set_up(&self, name: &str) -> Result<()>;
}

#[cfg(any(target_os = "linux", target_os = "macos", all(test, unix)))]
fn prepare_link(ops: &impl LinkOps, config: &TunDeviceConfig, created: bool) -> Result<()> {
    if created {
        ops.set_mtu(&config.name, config.mtu)
            .context("set TUN MTU")?;
        ops.set_ipv4_address(&config.name, config.ipv4_address)
            .context("set TUN IPv4 address")?;
        if let Some(address) = config.ipv6_address {
            ops.set_ipv6_address(&config.name, address)
                .context("set TUN IPv6 address")?;
        }
        ops.set_up(&config.name).context("bring TUN link up")?;
    }

    let snapshot = ops.snapshot(&config.name)?;
    ensure!(
        snapshot.mtu == config.mtu,
        "existing TUN MTU is {}; expected {} (Spike does not mutate reused interfaces)",
        snapshot.mtu,
        config.mtu
    );
    ensure!(
        snapshot.up,
        "existing TUN interface is down (Spike does not mutate reused interfaces)"
    );
    ensure!(
        snapshot.ipv4_addresses.contains(&config.ipv4_address),
        "existing TUN interface lacks address {} (Spike does not mutate reused interfaces)",
        config.ipv4_address
    );
    if let Some(address) = config.ipv6_address {
        ensure!(
            snapshot.ipv6_addresses.contains(&address),
            "existing TUN interface lacks address {} (Spike does not mutate reused interfaces)",
            address
        );
    }
    Ok(())
}

fn validate_interface_name(name: &str) -> std::result::Result<(), String> {
    if name.is_empty() || name.len() >= 16 {
        return Err("TUN interface name must contain 1 to 15 ASCII characters".into());
    }
    if matches!(name, "." | "..")
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
    {
        return Err(
            "TUN interface name may contain only ASCII letters, digits, underscore, dash, and dot"
                .into(),
        );
    }
    Ok(())
}

fn prefix_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use super::*;
    use std::ffi::CStr;
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::process::Command;

    const UTUN_CONTROL_NAME: &str = "com.apple.net.utun_control";
    const MAX_KCTL_NAME: usize = 96;

    #[repr(C)]
    struct CtlInfo {
        ctl_id: u32,
        ctl_name: [libc::c_char; MAX_KCTL_NAME],
    }

    pub(super) struct MacosLinkOps;

    impl LinkOps for MacosLinkOps {
        fn snapshot(&self, name: &str) -> Result<LinkSnapshot> {
            let socket = control_socket()?;
            let mut request = named_ifreq(name);
            ioctl_ifreq(
                socket.as_raw_fd(),
                libc::SIOCGIFMTU as libc::c_ulong,
                &mut request,
            )
            .with_context(|| format!("SIOCGIFMTU {name}"))?;
            let mtu = unsafe { request.ifr_ifru.ifru_mtu } as u32;
            ioctl_ifreq(
                socket.as_raw_fd(),
                libc::SIOCGIFFLAGS as libc::c_ulong,
                &mut request,
            )
            .with_context(|| format!("SIOCGIFFLAGS {name}"))?;
            let flags = unsafe { request.ifr_ifru.ifru_flags };
            let (mut ipv4_addresses, mut ipv6_addresses) = interface_addresses(name)?;
            ipv4_addresses.sort_unstable();
            ipv4_addresses.dedup();
            ipv6_addresses.sort_unstable();
            ipv6_addresses.dedup();
            Ok(LinkSnapshot {
                mtu,
                up: flags & libc::IFF_UP as libc::c_short != 0,
                ipv4_addresses,
                ipv6_addresses,
            })
        }

        fn set_mtu(&self, name: &str, mtu: u32) -> Result<()> {
            let socket = control_socket()?;
            let mut request = named_ifreq(name);
            request.ifr_ifru.ifru_mtu = mtu as libc::c_int;
            ioctl_ifreq(
                socket.as_raw_fd(),
                libc::SIOCSIFMTU as libc::c_ulong,
                &mut request,
            )
            .with_context(|| format!("SIOCSIFMTU {name} {mtu}"))
        }

        fn set_ipv4_address(&self, name: &str, address: TunIpv4Address) -> Result<()> {
            let address_text = address.address().to_string();
            let mask = address.netmask();
            let destination =
                Ipv4Addr::from((u32::from(address.address()) & u32::from(mask)) | !u32::from(mask))
                    .to_string();
            let mask = mask.to_string();
            let output = Command::new("/sbin/ifconfig")
                .env("LC_ALL", "C")
                .args([name, "inet", &address_text, &destination, "netmask", &mask])
                .output()
                .with_context(|| format!("run ifconfig for IPv4 address on {name}"))?;
            ensure_command_success(
                output,
                &format!("configure IPv4 address {address} on {name}"),
            )
        }

        fn set_ipv6_address(&self, name: &str, address: TunIpv6Address) -> Result<()> {
            let address_text = address.address().to_string();
            let prefix = address.prefix().to_string();
            let output = Command::new("/sbin/ifconfig")
                .env("LC_ALL", "C")
                .args([name, "inet6", &address_text, "prefixlen", &prefix])
                .output()
                .with_context(|| format!("run ifconfig for IPv6 address on {name}"))?;
            ensure_command_success(
                output,
                &format!("configure IPv6 address {address} on {name}"),
            )
        }

        fn set_up(&self, name: &str) -> Result<()> {
            let socket = control_socket()?;
            let mut request = named_ifreq(name);
            ioctl_ifreq(
                socket.as_raw_fd(),
                libc::SIOCGIFFLAGS as libc::c_ulong,
                &mut request,
            )
            .with_context(|| format!("SIOCGIFFLAGS {name}"))?;
            let flags = unsafe { request.ifr_ifru.ifru_flags };
            request.ifr_ifru.ifru_flags = flags | libc::IFF_UP as libc::c_short;
            ioctl_ifreq(
                socket.as_raw_fd(),
                libc::SIOCSIFFLAGS as libc::c_ulong,
                &mut request,
            )
            .with_context(|| format!("SIOCSIFFLAGS {name} UP"))
        }
    }

    pub(super) fn open_utun(requested_name: &str) -> Result<(std::fs::File, String)> {
        let unit = requested_unit(requested_name)?;
        let descriptor =
            unsafe { libc::socket(libc::PF_SYSTEM, libc::SOCK_DGRAM, libc::SYSPROTO_CONTROL) };
        if descriptor < 0 {
            return Err(io::Error::last_os_error()).context("open utun control socket");
        }
        let descriptor = unsafe { OwnedFd::from_raw_fd(descriptor) };
        if unsafe { libc::fcntl(descriptor.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error()).context("mark utun descriptor close-on-exec");
        }

        let mut info = CtlInfo {
            ctl_id: 0,
            ctl_name: [0; MAX_KCTL_NAME],
        };
        for (target, source) in info.ctl_name.iter_mut().zip(UTUN_CONTROL_NAME.bytes()) {
            *target = source as libc::c_char;
        }
        if unsafe { libc::ioctl(descriptor.as_raw_fd(), libc::CTLIOCGINFO, &mut info) } < 0 {
            return Err(io::Error::last_os_error()).context("resolve utun kernel control");
        }

        let address = libc::sockaddr_ctl {
            sc_len: std::mem::size_of::<libc::sockaddr_ctl>() as libc::c_uchar,
            sc_family: libc::AF_SYSTEM as libc::c_uchar,
            ss_sysaddr: libc::AF_SYS_CONTROL as u16,
            sc_id: info.ctl_id,
            sc_unit: unit,
            sc_reserved: [0; 5],
        };
        if unsafe {
            libc::connect(
                descriptor.as_raw_fd(),
                (&raw const address).cast(),
                std::mem::size_of_val(&address) as libc::socklen_t,
            )
        } < 0
        {
            return Err(io::Error::last_os_error()).with_context(|| {
                if unit == 0 {
                    "connect an automatically allocated utun interface".to_string()
                } else {
                    format!("connect requested utun unit {unit}")
                }
            });
        }

        let actual_name = interface_name(descriptor.as_raw_fd())?;
        Ok((std::fs::File::from(descriptor), actual_name))
    }

    pub(super) fn interface_name(descriptor: libc::c_int) -> Result<String> {
        let mut actual_name = [0 as libc::c_char; libc::IFNAMSIZ];
        let mut name_length = actual_name.len() as libc::socklen_t;
        if unsafe {
            libc::getsockopt(
                descriptor,
                libc::SYSPROTO_CONTROL,
                libc::UTUN_OPT_IFNAME,
                actual_name.as_mut_ptr().cast(),
                &mut name_length,
            )
        } < 0
        {
            return Err(io::Error::last_os_error()).context("read allocated utun interface name");
        }
        let actual_name = unsafe { CStr::from_ptr(actual_name.as_ptr()) }
            .to_str()
            .context("kernel returned non-UTF-8 utun interface name")?
            .to_string();
        ensure!(
            actual_name.starts_with("utun"),
            "kernel returned unexpected TUN interface name {actual_name}"
        );
        Ok(actual_name)
    }

    fn requested_unit(name: &str) -> Result<u32> {
        if name == DEFAULT_TUN_NAME {
            return Ok(0);
        }
        let suffix = name.strip_prefix("utun").ok_or_else(|| {
            anyhow::anyhow!(
                "macOS TUN name must be {DEFAULT_TUN_NAME} for automatic allocation or utunN"
            )
        })?;
        ensure!(
            !suffix.is_empty(),
            "macOS TUN name must end in a unit number"
        );
        suffix
            .parse::<u32>()
            .context("parse requested macOS utun unit")?
            .checked_add(1)
            .context("requested macOS utun unit is too large")
    }

    fn control_socket() -> Result<OwnedFd> {
        let descriptor = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
        if descriptor < 0 {
            return Err(io::Error::last_os_error()).context("open network control socket");
        }
        let descriptor = unsafe { OwnedFd::from_raw_fd(descriptor) };
        if unsafe { libc::fcntl(descriptor.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error())
                .context("mark network control socket close-on-exec");
        }
        Ok(descriptor)
    }

    fn named_ifreq(name: &str) -> libc::ifreq {
        let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
        for (target, source) in request.ifr_name.iter_mut().zip(name.bytes()) {
            *target = source as libc::c_char;
        }
        request
    }

    fn ioctl_ifreq(
        descriptor: libc::c_int,
        operation: libc::c_ulong,
        request: &mut libc::ifreq,
    ) -> io::Result<()> {
        if unsafe { libc::ioctl(descriptor, operation, request) } < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn interface_addresses(name: &str) -> Result<(Vec<TunIpv4Address>, Vec<TunIpv6Address>)> {
        let mut head = std::ptr::null_mut();
        if unsafe { libc::getifaddrs(&mut head) } != 0 {
            return Err(io::Error::last_os_error()).context("getifaddrs");
        }
        let addresses = IfAddrs(head);
        let mut ipv4 = Vec::new();
        let mut ipv6 = Vec::new();
        let mut current = addresses.0;
        while !current.is_null() {
            let entry = unsafe { &*current };
            let matches_name = !entry.ifa_name.is_null()
                && unsafe { CStr::from_ptr(entry.ifa_name) }.to_bytes() == name.as_bytes();
            if matches_name && !entry.ifa_addr.is_null() && !entry.ifa_netmask.is_null() {
                match unsafe { (*entry.ifa_addr).sa_family as libc::c_int } {
                    libc::AF_INET => {
                        let address = unsafe { &*(entry.ifa_addr.cast::<libc::sockaddr_in>()) };
                        let netmask = unsafe { &*(entry.ifa_netmask.cast::<libc::sockaddr_in>()) };
                        let address = Ipv4Addr::from(address.sin_addr.s_addr.to_ne_bytes());
                        let mask = u32::from(Ipv4Addr::from(netmask.sin_addr.s_addr.to_ne_bytes()));
                        let prefix = contiguous_prefix(mask)
                            .with_context(|| format!("non-contiguous netmask on {name}"))?;
                        ipv4.push(
                            TunIpv4Address::new(address, prefix)
                                .map_err(anyhow::Error::msg)
                                .with_context(|| {
                                    format!("invalid IPv4 address reported for {name}")
                                })?,
                        );
                    }
                    libc::AF_INET6 => {
                        let address = unsafe { &*(entry.ifa_addr.cast::<libc::sockaddr_in6>()) };
                        let netmask = unsafe { &*(entry.ifa_netmask.cast::<libc::sockaddr_in6>()) };
                        let address = Ipv6Addr::from(address.sin6_addr.s6_addr);
                        let mask = u128::from_be_bytes(netmask.sin6_addr.s6_addr);
                        let prefix = contiguous_ipv6_prefix(mask)
                            .with_context(|| format!("non-contiguous IPv6 netmask on {name}"))?;
                        ipv6.push(
                            TunIpv6Address::new(address, prefix)
                                .map_err(anyhow::Error::msg)
                                .with_context(|| {
                                    format!("invalid IPv6 address reported for {name}")
                                })?,
                        );
                    }
                    _ => {}
                }
            }
            current = entry.ifa_next;
        }
        Ok((ipv4, ipv6))
    }

    struct IfAddrs(*mut libc::ifaddrs);

    impl Drop for IfAddrs {
        fn drop(&mut self) {
            unsafe { libc::freeifaddrs(self.0) };
        }
    }

    fn contiguous_prefix(mask: u32) -> Result<u8> {
        let prefix = mask.leading_ones() as u8;
        ensure!(mask == prefix_mask(prefix), "netmask is not contiguous");
        Ok(prefix)
    }

    fn contiguous_ipv6_prefix(mask: u128) -> Result<u8> {
        let prefix = mask.leading_ones() as u8;
        let expected = if prefix == 0 {
            0
        } else {
            u128::MAX << (128 - prefix)
        };
        ensure!(mask == expected, "IPv6 netmask is not contiguous");
        Ok(prefix)
    }

    fn ensure_command_success(output: std::process::Output, context: &str) -> Result<()> {
        ensure!(
            output.status.success(),
            "{context} failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr[..output.stderr.len().min(4096)]).trim()
        );
        Ok(())
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::ffi::CStr;
    use std::fs::OpenOptions;
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::PathBuf;
    use std::process::Command;

    pub(super) struct LinuxLinkOps;

    impl LinkOps for LinuxLinkOps {
        fn snapshot(&self, name: &str) -> Result<LinkSnapshot> {
            let root = PathBuf::from("/sys/class/net").join(name);
            let mtu = std::fs::read_to_string(root.join("mtu"))
                .with_context(|| format!("read MTU for {name}"))?
                .trim()
                .parse::<u32>()
                .with_context(|| format!("parse MTU for {name}"))?;
            let flags = std::fs::read_to_string(root.join("flags"))
                .with_context(|| format!("read flags for {name}"))?;
            let flags = flags.trim().trim_start_matches("0x");
            let flags = u32::from_str_radix(flags, 16)
                .with_context(|| format!("parse link flags for {name}"))?;
            let mut ipv4_addresses = ipv4_addresses(name)?;
            ipv4_addresses.sort_unstable();
            ipv4_addresses.dedup();
            let mut ipv6_addresses = ipv6_addresses(name)?;
            ipv6_addresses.sort_unstable();
            ipv6_addresses.dedup();
            Ok(LinkSnapshot {
                mtu,
                up: flags & libc::IFF_UP as u32 != 0,
                ipv4_addresses,
                ipv6_addresses,
            })
        }

        fn set_mtu(&self, name: &str, mtu: u32) -> Result<()> {
            let socket = control_socket()?;
            let mut request = named_ifreq(name);
            request.ifr_ifru.ifru_mtu = mtu as libc::c_int;
            ioctl_ifreq(
                socket.as_raw_fd(),
                libc::SIOCSIFMTU as libc::c_ulong,
                &mut request,
            )
            .with_context(|| format!("SIOCSIFMTU {name} {mtu}"))
        }

        fn set_ipv4_address(&self, name: &str, address: TunIpv4Address) -> Result<()> {
            let socket = control_socket()?;
            set_sockaddr(
                socket.as_raw_fd(),
                name,
                libc::SIOCSIFADDR as libc::c_ulong,
                address.address(),
            )
            .with_context(|| format!("SIOCSIFADDR {name} {address}"))?;
            set_sockaddr(
                socket.as_raw_fd(),
                name,
                libc::SIOCSIFNETMASK as libc::c_ulong,
                address.netmask(),
            )
            .with_context(|| format!("SIOCSIFNETMASK {name} {address}"))
        }

        fn set_ipv6_address(&self, name: &str, address: TunIpv6Address) -> Result<()> {
            let output = Command::new("ip")
                .env("LC_ALL", "C")
                .args(["-6", "address", "add", &address.to_string(), "dev", name])
                .output()
                .with_context(|| {
                    format!("run ip -6 address add {address} dev {name} (install iproute2)")
                })?;
            ensure!(
                output.status.success(),
                "ip -6 address add {address} dev {name} failed ({}): {}",
                output.status,
                String::from_utf8_lossy(&output.stderr[..output.stderr.len().min(4096)]).trim()
            );
            Ok(())
        }

        fn set_up(&self, name: &str) -> Result<()> {
            let socket = control_socket()?;
            let mut request = named_ifreq(name);
            ioctl_ifreq(
                socket.as_raw_fd(),
                libc::SIOCGIFFLAGS as libc::c_ulong,
                &mut request,
            )
            .with_context(|| format!("SIOCGIFFLAGS {name}"))?;
            let flags = unsafe { request.ifr_ifru.ifru_flags };
            request.ifr_ifru.ifru_flags = flags | libc::IFF_UP as libc::c_short;
            ioctl_ifreq(
                socket.as_raw_fd(),
                libc::SIOCSIFFLAGS as libc::c_ulong,
                &mut request,
            )
            .with_context(|| format!("SIOCSIFFLAGS {name} UP"))
        }
    }

    pub(super) fn open_named_tun(name: &str) -> Result<(std::fs::File, bool)> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open("/dev/net/tun")
            .context(
                "open /dev/net/tun (expose the device and grant the process read/write access)",
            )?;
        let create_flags = libc::IFF_TUN | libc::IFF_NO_PI | libc::IFF_TUN_EXCL;
        match set_tun_interface(&file, name, create_flags) {
            Ok(actual_name) => {
                ensure!(actual_name == name, "kernel created unexpected TUN {actual_name}");
                Ok((file, true))
            }
            Err(error)
                if matches!(
                    error.raw_os_error(),
                    Some(libc::EBUSY) | Some(libc::EEXIST)
                ) =>
            {
                let actual_name = set_tun_interface(&file, name, libc::IFF_TUN | libc::IFF_NO_PI)
                    .with_context(|| {
                        format!(
                            "attach existing TUN {name} (it must be persistent, unattached, and accessible to this process)"
                        )
                    })?;
                ensure!(actual_name == name, "kernel attached unexpected TUN {actual_name}");
                Ok((file, false))
            }
            Err(error) => Err(error).with_context(|| {
                format!(
                    "create TUN {name} with TUNSETIFF (CAP_NET_ADMIN is required in this network namespace)"
                )
            }),
        }
    }

    fn set_tun_interface(
        file: &std::fs::File,
        name: &str,
        flags: libc::c_int,
    ) -> io::Result<String> {
        let mut request = named_ifreq(name);
        request.ifr_ifru.ifru_flags = flags as libc::c_short;
        let result = unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF, &mut request) };
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        let actual = unsafe { CStr::from_ptr(request.ifr_name.as_ptr()) };
        actual.to_str().map(str::to_string).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "kernel returned non-UTF-8 TUN name",
            )
        })
    }

    fn control_socket() -> Result<OwnedFd> {
        let descriptor =
            unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        if descriptor < 0 {
            return Err(io::Error::last_os_error()).context("open network control socket");
        }
        Ok(unsafe { OwnedFd::from_raw_fd(descriptor) })
    }

    fn named_ifreq(name: &str) -> libc::ifreq {
        let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
        for (target, source) in request.ifr_name.iter_mut().zip(name.bytes()) {
            *target = source as libc::c_char;
        }
        request
    }

    fn ioctl_ifreq(
        descriptor: libc::c_int,
        operation: libc::c_ulong,
        request: &mut libc::ifreq,
    ) -> io::Result<()> {
        #[cfg(target_env = "musl")]
        let operation = libc::c_int::try_from(operation).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "network interface ioctl request exceeds musl c_int",
            )
        })?;
        let result = unsafe { libc::ioctl(descriptor, operation, request) };
        if result < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn set_sockaddr(
        descriptor: libc::c_int,
        name: &str,
        operation: libc::c_ulong,
        address: Ipv4Addr,
    ) -> io::Result<()> {
        let mut request = named_ifreq(name);
        let mut socket_address: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        socket_address.sin_family = libc::AF_INET as libc::sa_family_t;
        socket_address.sin_addr = libc::in_addr {
            s_addr: u32::from_ne_bytes(address.octets()),
        };
        let socket_address =
            unsafe { std::mem::transmute::<libc::sockaddr_in, libc::sockaddr>(socket_address) };
        request.ifr_ifru.ifru_addr = socket_address;
        ioctl_ifreq(descriptor, operation, &mut request)
    }

    fn ipv4_addresses(name: &str) -> Result<Vec<TunIpv4Address>> {
        let mut head = std::ptr::null_mut();
        if unsafe { libc::getifaddrs(&mut head) } != 0 {
            return Err(io::Error::last_os_error()).context("getifaddrs");
        }
        let addresses = IfAddrs(head);
        let mut output = Vec::new();
        let mut current = addresses.0;
        while !current.is_null() {
            let entry = unsafe { &*current };
            let matches_name = !entry.ifa_name.is_null()
                && unsafe { CStr::from_ptr(entry.ifa_name) }.to_bytes() == name.as_bytes();
            if matches_name
                && !entry.ifa_addr.is_null()
                && unsafe { (*entry.ifa_addr).sa_family as libc::c_int } == libc::AF_INET
                && !entry.ifa_netmask.is_null()
            {
                let address = unsafe { &*(entry.ifa_addr.cast::<libc::sockaddr_in>()) };
                let netmask = unsafe { &*(entry.ifa_netmask.cast::<libc::sockaddr_in>()) };
                let address = Ipv4Addr::from(address.sin_addr.s_addr.to_ne_bytes());
                let mask = u32::from(Ipv4Addr::from(netmask.sin_addr.s_addr.to_ne_bytes()));
                let prefix = contiguous_prefix(mask)
                    .with_context(|| format!("non-contiguous netmask on {name}"))?;
                output.push(
                    TunIpv4Address::new(address, prefix)
                        .map_err(anyhow::Error::msg)
                        .with_context(|| format!("invalid IPv4 address reported for {name}"))?,
                );
            }
            current = entry.ifa_next;
        }
        Ok(output)
    }

    fn ipv6_addresses(name: &str) -> Result<Vec<TunIpv6Address>> {
        let mut head = std::ptr::null_mut();
        if unsafe { libc::getifaddrs(&mut head) } != 0 {
            return Err(io::Error::last_os_error()).context("getifaddrs");
        }
        let addresses = IfAddrs(head);
        let mut output = Vec::new();
        let mut current = addresses.0;
        while !current.is_null() {
            let entry = unsafe { &*current };
            let matches_name = !entry.ifa_name.is_null()
                && unsafe { CStr::from_ptr(entry.ifa_name) }.to_bytes() == name.as_bytes();
            if matches_name
                && !entry.ifa_addr.is_null()
                && unsafe { (*entry.ifa_addr).sa_family as libc::c_int } == libc::AF_INET6
                && !entry.ifa_netmask.is_null()
            {
                let address = unsafe { &*(entry.ifa_addr.cast::<libc::sockaddr_in6>()) };
                let netmask = unsafe { &*(entry.ifa_netmask.cast::<libc::sockaddr_in6>()) };
                let address = Ipv6Addr::from(address.sin6_addr.s6_addr);
                let mask = u128::from_be_bytes(netmask.sin6_addr.s6_addr);
                let prefix = contiguous_ipv6_prefix(mask)
                    .with_context(|| format!("non-contiguous IPv6 netmask on {name}"))?;
                output.push(
                    TunIpv6Address::new(address, prefix)
                        .map_err(anyhow::Error::msg)
                        .with_context(|| format!("invalid IPv6 address reported for {name}"))?,
                );
            }
            current = entry.ifa_next;
        }
        Ok(output)
    }

    struct IfAddrs(*mut libc::ifaddrs);

    impl Drop for IfAddrs {
        fn drop(&mut self) {
            unsafe { libc::freeifaddrs(self.0) };
        }
    }

    fn contiguous_prefix(mask: u32) -> Result<u8> {
        let prefix = mask.leading_ones() as u8;
        ensure!(mask == prefix_mask(prefix), "netmask is not contiguous");
        Ok(prefix)
    }

    fn contiguous_ipv6_prefix(mask: u128) -> Result<u8> {
        let prefix = mask.leading_ones() as u8;
        let expected = if prefix == 0 {
            0
        } else {
            u128::MAX << (128 - prefix)
        };
        ensure!(mask == expected, "IPv6 netmask is not contiguous");
        Ok(prefix)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::profile::{ParseOptions, parse_str};
    use std::cell::RefCell;

    #[derive(Debug)]
    struct FakeLinkOps {
        snapshot: RefCell<LinkSnapshot>,
        actions: RefCell<Vec<String>>,
        fail_on: Option<&'static str>,
    }

    impl FakeLinkOps {
        fn new(snapshot: LinkSnapshot) -> Self {
            Self {
                snapshot: RefCell::new(snapshot),
                actions: RefCell::new(Vec::new()),
                fail_on: None,
            }
        }

        fn failing(mut self, operation: &'static str) -> Self {
            self.fail_on = Some(operation);
            self
        }

        fn record(&self, operation: &str) -> Result<()> {
            self.actions.borrow_mut().push(operation.into());
            if self.fail_on == Some(operation) {
                anyhow::bail!("injected {operation} failure");
            }
            Ok(())
        }
    }

    impl LinkOps for FakeLinkOps {
        fn snapshot(&self, _name: &str) -> Result<LinkSnapshot> {
            self.record("snapshot")?;
            Ok(self.snapshot.borrow().clone())
        }

        fn set_mtu(&self, _name: &str, mtu: u32) -> Result<()> {
            self.record("mtu")?;
            self.snapshot.borrow_mut().mtu = mtu;
            Ok(())
        }

        fn set_ipv4_address(&self, _name: &str, address: TunIpv4Address) -> Result<()> {
            self.record("address")?;
            self.snapshot.borrow_mut().ipv4_addresses.push(address);
            Ok(())
        }

        fn set_ipv6_address(&self, _name: &str, address: TunIpv6Address) -> Result<()> {
            self.record("ipv6-address")?;
            self.snapshot.borrow_mut().ipv6_addresses.push(address);
            Ok(())
        }

        fn set_up(&self, _name: &str) -> Result<()> {
            self.record("up")?;
            self.snapshot.borrow_mut().up = true;
            Ok(())
        }
    }

    fn empty_snapshot() -> LinkSnapshot {
        LinkSnapshot {
            mtu: 0,
            up: false,
            ipv4_addresses: Vec::new(),
            ipv6_addresses: Vec::new(),
        }
    }

    fn profile(general: &str) -> Profile {
        parse_str(
            &format!("[General]\n{general}\n[Rule]\nFINAL,DIRECT\n"),
            &ParseOptions::default(),
        )
        .unwrap()
    }

    #[test]
    fn validates_interface_name_mtu_and_host_address() {
        let mut config = TunDeviceConfig::default();
        assert!(config.validate().is_ok());
        config.name = "name-that-is-far-too-long".into();
        assert!(config.validate().unwrap_err().contains("1 to 15"));

        config = TunDeviceConfig::default();
        config.mtu = 575;
        assert!(config.validate().unwrap_err().contains("MTU"));
        config.mtu = 576;
        assert!(config.validate().is_ok());
        config.ipv6_address = Some(DEFAULT_TUN_IPV6_ADDRESS.parse().unwrap());
        config.mtu = 1279;
        assert!(config.validate().unwrap_err().contains("1280"));
        config.mtu = 1280;
        assert!(config.validate().is_ok());
        assert!("198.18.0.0/15".parse::<TunIpv4Address>().is_err());
        assert!("198.18.0.1".parse::<TunIpv4Address>().is_err());
        assert!("::/64".parse::<TunIpv6Address>().is_err());
        assert!("ff02::1/64".parse::<TunIpv6Address>().is_err());
        assert_eq!(
            "fd00:6152::1/64".parse::<TunIpv6Address>().unwrap(),
            DEFAULT_TUN_IPV6_ADDRESS.parse().unwrap()
        );
        assert_eq!(
            "198.18.0.1/15".parse::<TunIpv4Address>().unwrap(),
            TunDeviceConfig::default().ipv4_address
        );
    }

    #[test]
    fn raw_ip_framing_preserves_packets_without_copying() {
        let framing = TunPacketFraming::RawIp;
        let packet = [0x45, 0, 0, 20];

        assert_eq!(framing.read_buffer_len(1500), 1564);
        assert_eq!(framing.decode(&packet).unwrap(), packet);
        assert!(matches!(framing.encode(&packet).unwrap(), Cow::Borrowed(_)));
    }

    #[test]
    fn newly_created_link_is_configured_then_verified() {
        let ops = FakeLinkOps::new(empty_snapshot());
        let config = TunDeviceConfig::default();

        prepare_link(&ops, &config, true).unwrap();

        assert_eq!(
            ops.actions.into_inner(),
            ["mtu", "address", "up", "snapshot"]
        );
    }

    #[test]
    fn newly_created_dual_stack_link_is_configured_then_verified() {
        let ops = FakeLinkOps::new(empty_snapshot());
        let config = TunDeviceConfig {
            ipv6_address: Some(DEFAULT_TUN_IPV6_ADDRESS.parse().unwrap()),
            ..TunDeviceConfig::default()
        };

        prepare_link(&ops, &config, true).unwrap();

        assert_eq!(
            ops.actions.into_inner(),
            ["mtu", "address", "ipv6-address", "up", "snapshot"]
        );
    }

    #[test]
    fn resolves_profile_ipv6_modes_without_overriding_explicit_address() {
        let expected: TunIpv6Address = DEFAULT_TUN_IPV6_ADDRESS.parse().unwrap();

        let mut disabled = TunDeviceConfig::default();
        disabled.resolve_ipv6_mode(CaptureIpv6Mode::Off, true);
        assert_eq!(disabled.ipv6_address, None);

        let mut unavailable_auto = TunDeviceConfig::default();
        unavailable_auto.resolve_ipv6_mode(CaptureIpv6Mode::Auto, false);
        assert_eq!(unavailable_auto.ipv6_address, None);

        let mut available_auto = TunDeviceConfig::default();
        available_auto.resolve_ipv6_mode(CaptureIpv6Mode::Auto, true);
        assert_eq!(available_auto.ipv6_address, Some(expected));

        let mut always = TunDeviceConfig::default();
        always.resolve_ipv6_mode(CaptureIpv6Mode::Always, false);
        assert_eq!(always.ipv6_address, Some(expected));

        let explicit: TunIpv6Address = "fd00:6152:ffff::1/64".parse().unwrap();
        let config = TunDeviceConfig {
            ipv6_address: Some(explicit),
            ..TunDeviceConfig::default()
        };
        assert_eq!(
            config
                .resolve_profile_ipv6(&profile("ipv6-vif=off"))
                .unwrap()
                .ipv6_address,
            Some(explicit)
        );
    }

    #[test]
    fn auto_ipv6_disables_itself_when_mtu_is_below_ipv6_minimum() {
        let mut auto_low_mtu = TunDeviceConfig {
            mtu: MIN_IPV6_TUN_MTU - 1,
            ..TunDeviceConfig::default()
        };
        auto_low_mtu.resolve_ipv6_mode(CaptureIpv6Mode::Auto, true);
        assert_eq!(auto_low_mtu.ipv6_address, None);
        assert!(auto_low_mtu.validate().is_ok());

        let mut auto_min_mtu = TunDeviceConfig {
            mtu: MIN_IPV6_TUN_MTU,
            ..TunDeviceConfig::default()
        };
        auto_min_mtu.resolve_ipv6_mode(CaptureIpv6Mode::Auto, true);
        assert_eq!(
            auto_min_mtu.ipv6_address,
            Some(DEFAULT_TUN_IPV6_ADDRESS.parse().unwrap())
        );
        assert!(auto_min_mtu.validate().is_ok());

        let mut always_low_mtu = TunDeviceConfig {
            mtu: MIN_IPV6_TUN_MTU - 1,
            ..TunDeviceConfig::default()
        };
        always_low_mtu.resolve_ipv6_mode(CaptureIpv6Mode::Always, true);
        assert!(always_low_mtu.ipv6_address.is_some());
        assert!(always_low_mtu.validate().unwrap_err().contains("1280"));

        let explicit_low_mtu = TunDeviceConfig {
            mtu: MIN_IPV6_TUN_MTU - 1,
            ipv6_address: Some(DEFAULT_TUN_IPV6_ADDRESS.parse().unwrap()),
            ..TunDeviceConfig::default()
        }
        .resolve_profile_ipv6(&profile("ipv6-vif=auto"))
        .unwrap();
        assert!(explicit_low_mtu.ipv6_address.is_some());
        assert!(explicit_low_mtu.validate().unwrap_err().contains("1280"));
    }

    #[test]
    fn configuration_failure_stops_without_route_operations() {
        let ops = FakeLinkOps::new(empty_snapshot()).failing("address");
        let error = prepare_link(&ops, &TunDeviceConfig::default(), true).unwrap_err();

        assert!(format!("{error:#}").contains("injected address failure"));
        assert_eq!(ops.actions.into_inner(), ["mtu", "address"]);
    }

    #[test]
    fn matching_persistent_link_is_reused_without_mutation() {
        let config = TunDeviceConfig::default();
        let ops = FakeLinkOps::new(LinkSnapshot {
            mtu: config.mtu,
            up: true,
            ipv4_addresses: vec![config.ipv4_address],
            ipv6_addresses: Vec::new(),
        });

        prepare_link(&ops, &config, false).unwrap();

        assert_eq!(ops.actions.into_inner(), ["snapshot"]);
    }

    #[test]
    fn mismatched_persistent_link_fails_without_mutation() {
        let config = TunDeviceConfig::default();
        let ops = FakeLinkOps::new(LinkSnapshot {
            mtu: 1400,
            up: true,
            ipv4_addresses: vec![config.ipv4_address],
            ipv6_addresses: Vec::new(),
        });

        let error = prepare_link(&ops, &config, false).unwrap_err();

        assert!(error.to_string().contains("does not mutate reused"));
        assert_eq!(ops.actions.into_inner(), ["snapshot"]);
    }
}
