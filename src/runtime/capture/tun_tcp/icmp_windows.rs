//! TUN echo forwarding through the Windows ICMP helper API.
//!
//! Windows has no unprivileged ping socket, so each echo request is sent by
//! `IcmpSendEcho2Ex` / `Icmp6SendEcho2` on a blocking thread. The request
//! leaves from the physical outlet's own address: Windows sends with the
//! strong host model, so a source address pins the request to that
//! adapter's routes and it never re-enters the tunnel.

use super::{TunIcmpPacket, send_icmp_echo_reply};
use crate::runtime::capture::CaptureSnapshot;
use crate::runtime::outbound::InterfaceBinding;
use anyhow::{Context, Result, bail};
use arc_swap::ArcSwap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinSet;
use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceAliasToLuid, FreeMibTable, GetUnicastIpAddressTable, ICMP_ECHO_REPLY,
    ICMPV6_ECHO_REPLY_LH, IP_SUCCESS, Icmp6CreateFile, Icmp6ParseReplies, Icmp6SendEcho2,
    IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho2Ex, MIB_UNICASTIPADDRESS_TABLE,
};
use windows_sys::Win32::Networking::WinSock::{
    ADDRESS_FAMILY, AF_INET, AF_INET6, IpDadStatePreferred, SOCKADDR_IN6,
};

/// Clients give up on an echo after a few seconds; a later reply is useless.
const ECHO_TIMEOUT_MS: u32 = 4_000;
/// Each echo in flight holds a blocking thread until it is answered or
/// times out.
const MAX_ECHOES_IN_FLIGHT: usize = 64;

pub(super) async fn run<S: CaptureSnapshot>(
    mut incoming: mpsc::Receiver<TunIcmpPacket>,
    outbound: mpsc::Sender<Vec<u8>>,
    state: Arc<ArcSwap<S>>,
    mtu: usize,
    ipv6_enabled: bool,
) -> Result<()> {
    let permits = Arc::new(Semaphore::new(MAX_ECHOES_IN_FLIGHT));
    let mut echoes = JoinSet::new();
    tracing::info!(
        families = if ipv6_enabled { "IPv4+IPv6" } else { "IPv4" },
        "TUN ICMP forwarding started"
    );
    loop {
        tokio::select! {
            packet = incoming.recv() => {
                let Some(packet) = packet else { break };
                let snapshot = state.load();
                if !snapshot.general().icmp_forwarding {
                    tracing::debug!(source = %packet.source(), destination = %packet.destination(), "dropping TUN ICMP packet because forwarding is disabled");
                    continue;
                }
                let supported = (matches!(packet, TunIcmpPacket::Ipv4 { .. })
                    && packet.message_type() == 8
                    && packet.message_code() == 0)
                    || (ipv6_enabled
                        && matches!(packet, TunIcmpPacket::Ipv6 { .. })
                        && packet.message_type() == 128
                        && packet.message_code() == 0);
                if !supported {
                    tracing::debug!(source = %packet.source(), destination = %packet.destination(), "dropping unsupported TUN ICMP message");
                    continue;
                }
                let Some(gateway) = snapshot.gateway() else {
                    tracing::error!(
                        source = %packet.source(),
                        destination = %packet.destination(),
                        "TUN ICMP packet has no gateway policy"
                    );
                    continue;
                };
                if gateway
                    .authorize(
                        SocketAddr::new(packet.source(), 0),
                        SocketAddr::new(packet.destination(), 0),
                        "TUN",
                    )
                    .is_err()
                {
                    continue;
                }
                // Without an outlet the request would follow the default
                // route back into the tunnel.
                let Some(interface) = snapshot.engine().dial_options().interface else {
                    tracing::debug!(destination = %packet.destination(), "dropping TUN ICMP echo request without a physical outlet");
                    continue;
                };
                let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                    tracing::debug!(destination = %packet.destination(), "dropping TUN ICMP echo request because too many are in flight");
                    continue;
                };
                let (client, destination, request) = packet.into_parts();
                tracing::debug!(source = %client, %destination, "forwarding TUN ICMP echo request");
                echoes.spawn_blocking(move || {
                    let _permit = permit;
                    let answered = echo(interface, destination, &request);
                    (client, destination, request, answered)
                });
            }
            Some(finished) = echoes.join_next(), if !echoes.is_empty() => {
                let (client, destination, mut request, answered) = finished.context("join TUN ICMP echo request")?;
                match answered {
                    Ok(true) => {
                        tracing::debug!(%destination, %client, "returning TUN ICMP echo reply");
                        // An echo reply repeats the request's identifier,
                        // sequence and data.
                        request[0] = if destination.is_ipv4() { 0 } else { 129 };
                        if let Err(error) =
                            send_icmp_echo_reply(destination, client, request, &outbound, mtu).await
                        {
                            tracing::debug!(
                                %destination,
                                %client,
                                error = %error,
                                "dropping TUN ICMP echo reply"
                            );
                        }
                    }
                    Ok(false) => {
                        tracing::debug!(%destination, "TUN ICMP echo request was not answered");
                    }
                    Err(error) => {
                        tracing::debug!(%destination, error = %error, "failed to forward TUN ICMP echo request");
                    }
                }
            }
        }
    }
    // Requests still in flight end within `ECHO_TIMEOUT_MS`; their replies
    // have nowhere to go.
    echoes.detach_all();
    tracing::info!("TUN ICMP forwarding stopped");
    Ok(())
}

/// Sends one echo from the outlet and reports whether the destination
/// answered. `request` is the client's whole ICMP message; the helper
/// supplies its own identifier and sequence, so only the data is sent.
fn echo(interface: InterfaceBinding, destination: IpAddr, request: &[u8]) -> Result<bool> {
    let data = &request[8..];
    let size = u16::try_from(data.len()).context("ICMP echo data is too large")?;
    let source = outlet_address(interface, destination.is_ipv6())?;
    match (source, destination) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => echo_v4(source, destination, data, size),
        (IpAddr::V6(source), IpAddr::V6(destination)) => echo_v6(source, destination, data, size),
        _ => bail!("ICMP echo source and destination families differ"),
    }
}

fn echo_v4(source: Ipv4Addr, destination: Ipv4Addr, data: &[u8], size: u16) -> Result<bool> {
    let handle = IcmpHandle::open(false)?;
    // Reply header, echoed data, room for an ICMP error and the
    // `IO_STATUS_BLOCK` the helper may append, 8-byte aligned.
    let reply_size = size_of::<ICMP_ECHO_REPLY>() + data.len() + 8 + 16;
    let mut reply = vec![0u64; reply_size.div_ceil(8)];
    // SAFETY: the handle is open, the request data and the aligned reply
    // buffer outlive this synchronous call (no event or APC is passed).
    let replies = unsafe {
        IcmpSendEcho2Ex(
            handle.0,
            std::ptr::null_mut(),
            None,
            std::ptr::null(),
            u32::from_ne_bytes(source.octets()),
            u32::from_ne_bytes(destination.octets()),
            data.as_ptr().cast(),
            size,
            std::ptr::null(),
            reply.as_mut_ptr().cast(),
            (reply.len() * 8) as u32,
            ECHO_TIMEOUT_MS,
        )
    };
    if replies == 0 {
        return Ok(false);
    }
    // SAFETY: a non-zero count means the buffer starts with a reply.
    let reply = unsafe { &*reply.as_ptr().cast::<ICMP_ECHO_REPLY>() };
    Ok(reply.Status == IP_SUCCESS && reply.Address == u32::from_ne_bytes(destination.octets()))
}

fn echo_v6(source: Ipv6Addr, destination: Ipv6Addr, data: &[u8], size: u16) -> Result<bool> {
    let handle = IcmpHandle::open(true)?;
    let reply_size = size_of::<ICMPV6_ECHO_REPLY_LH>() + data.len() + 8 + 16;
    let mut reply = vec![0u64; reply_size.div_ceil(8)];
    let source = sockaddr_in6(source);
    let destination_address = sockaddr_in6(destination);
    // SAFETY: as for IPv4; both socket addresses are live locals.
    let replies = unsafe {
        Icmp6SendEcho2(
            handle.0,
            std::ptr::null_mut(),
            None,
            std::ptr::null(),
            &source,
            &destination_address,
            data.as_ptr().cast(),
            size,
            std::ptr::null(),
            reply.as_mut_ptr().cast(),
            (reply.len() * 8) as u32,
            ECHO_TIMEOUT_MS,
        )
    };
    // SAFETY: the buffer is the one the send just filled.
    if replies == 0
        || unsafe { Icmp6ParseReplies(reply.as_mut_ptr().cast(), (reply.len() * 8) as u32) } == 0
    {
        return Ok(false);
    }
    // SAFETY: a parsed reply starts the buffer; the packed address is copied
    // out rather than referenced.
    let reply = unsafe {
        reply
            .as_ptr()
            .cast::<ICMPV6_ECHO_REPLY_LH>()
            .read_unaligned()
    };
    let words = reply.Address.sin6_addr;
    let address = Ipv6Addr::from(words.map(u16::from_be));
    Ok(reply.Status == IP_SUCCESS && address == destination)
}

fn sockaddr_in6(address: Ipv6Addr) -> SOCKADDR_IN6 {
    let mut socket = SOCKADDR_IN6 {
        sin6_family: AF_INET6,
        ..Default::default()
    };
    socket.sin6_addr.u.Byte = address.octets();
    socket
}

/// A usable unicast address of the outlet in the requested family.
fn outlet_address(interface: InterfaceBinding, ipv6: bool) -> Result<IpAddr> {
    let alias = interface
        .name()
        .encode_utf16()
        .chain(Some(0))
        .collect::<Vec<_>>();
    let family: ADDRESS_FAMILY = if ipv6 { AF_INET6 } else { AF_INET };
    // SAFETY: `alias` is terminated; the table is freed before returning and
    // every row read lies within its `NumEntries`.
    unsafe {
        let mut luid = std::mem::zeroed();
        let status = ConvertInterfaceAliasToLuid(alias.as_ptr(), &mut luid);
        if status != NO_ERROR {
            bail!(
                "ICMP outlet `{}` does not exist: {}",
                interface.name(),
                std::io::Error::from_raw_os_error(status as i32)
            );
        }
        let mut table: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
        let status = GetUnicastIpAddressTable(family, &mut table);
        if status != NO_ERROR {
            bail!(
                "read unicast addresses: {}",
                std::io::Error::from_raw_os_error(status as i32)
            );
        }
        let rows =
            std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        let found = rows
            .iter()
            .filter(|row| {
                row.InterfaceLuid.Value == luid.Value
                    && row.DadState == IpDadStatePreferred
                    && !row.SkipAsSource
            })
            .find_map(|row| match row.Address.si_family {
                AF_INET if !ipv6 => Some(IpAddr::V4(Ipv4Addr::from(
                    row.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes(),
                ))),
                // A link-local source cannot reach the routed destinations a
                // tunnel captures.
                AF_INET6 if ipv6 => Some(IpAddr::V6(Ipv6Addr::from(
                    row.Address.Ipv6.sin6_addr.u.Byte,
                )))
                .filter(|address| !matches!(address, IpAddr::V6(v6) if v6.is_unicast_link_local())),
                _ => None,
            });
        FreeMibTable(table.cast());
        found.with_context(|| {
            format!(
                "ICMP outlet `{}` has no usable {} address",
                interface.name(),
                if ipv6 { "IPv6" } else { "IPv4" }
            )
        })
    }
}

struct IcmpHandle(HANDLE);

impl IcmpHandle {
    fn open(ipv6: bool) -> Result<Self> {
        // SAFETY: plain constructors; the result is checked below.
        let handle = unsafe {
            if ipv6 {
                Icmp6CreateFile()
            } else {
                IcmpCreateFile()
            }
        };
        if handle == INVALID_HANDLE_VALUE {
            bail!("open ICMP handle: {}", std::io::Error::last_os_error());
        }
        Ok(Self(handle))
    }
}

impl Drop for IcmpHandle {
    fn drop(&mut self) {
        // SAFETY: the handle came from `IcmpCreateFile`/`Icmp6CreateFile`
        // and is closed once.
        unsafe { IcmpCloseHandle(self.0) };
    }
}
