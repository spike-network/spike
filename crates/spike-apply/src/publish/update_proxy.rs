//! Read the active procd listener, including first boot before any UCI snapshot.
use std::fs;
use std::io::{self, BufRead};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;

use super::{Host, process_bytes};
use crate::lease::read_regular;

fn disconnected() -> io::Error {
    io::ErrorKind::NotConnected.into()
}

impl Host<'_> {
    pub(crate) fn update_proxy(&self) -> io::Result<(SocketAddr, String)> {
        let owner = self.listener_owner().ok_or_else(disconnected)?;
        let process = self.paths.proc.join(&owner.0);
        let command = process_bytes(&process.join("cmdline"))?;
        let args: Vec<_> = command.split(|b| *b == 0).collect();
        let option = |key: &[u8]| {
            args.windows(2)
                .find(|pair| pair[0] == key)
                .and_then(|pair| std::str::from_utf8(pair[1]).ok())
        };
        let port = option(b"--mixed-port")
            .and_then(|s| s.parse::<u16>().ok())
            .filter(|p| *p != 0)
            .ok_or_else(disconnected)?;
        let listen = option(b"--listen")
            .unwrap_or("127.0.0.1")
            .parse::<IpAddr>()
            .map_err(|_| disconnected())?;
        let destination = match listen {
            IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
            addr if addr.is_loopback() => addr,
            _ => return Err(disconnected()),
        };
        check_socket(&process, listen, port)?;
        let environment = process_bytes(&process.join("environ"))?;
        let auth = environment
            .split(|b| *b == 0)
            .find_map(|s| s.strip_prefix(b"SPIKE_PROXY_AUTH="))
            .unwrap_or_default();
        let auth = std::str::from_utf8(auth).map_err(|_| disconnected())?;
        if self.listener_owner().as_ref() != Some(&owner) || auth.chars().any(char::is_control) {
            return Err(disconnected());
        }
        Ok((SocketAddr::new(destination, port), auth.to_owned()))
    }
}

// procfs encodes the address in native-endian words, including IPv6. A port
// alone does not establish ownership: require the listening inode in this pid.
fn check_socket(process: &Path, listen: IpAddr, port: u16) -> io::Result<()> {
    let (table, address) = match listen {
        IpAddr::V4(ip) => ("tcp", format!("{:08X}", u32::from_ne_bytes(ip.octets()))),
        IpAddr::V6(ip) => {
            let mut addr = String::new();
            for word in ip.octets().as_chunks::<4>().0 {
                use std::fmt::Write;
                let _ = write!(addr, "{:08X}", u32::from_ne_bytes(*word));
            }
            ("tcp6", addr)
        }
    };
    let expected = format!("{address}:{port:04X}");
    let sockets = read_regular(&process.join("net").join(table))?;
    for line in io::BufReader::new(sockets).lines().skip(1) {
        let line = line?;
        let mut fields = line.split_ascii_whitespace();
        if fields.nth(1) != Some(expected.as_str()) || fields.nth(1) != Some("0A") {
            continue;
        }
        let inode = fields.nth(5).ok_or_else(disconnected)?;
        let link = format!("socket:[{inode}]");
        return fs::read_dir(process.join("fd"))?
            .flatten()
            .any(|fd| fs::read_link(fd.path()).is_ok_and(|p| p == Path::new(&link)))
            .then_some(())
            .ok_or_else(disconnected);
    }
    Err(disconnected())
}
