//! Read-only route confirmation; no host routes or forwarding settings change.

use std::net::IpAddr;
use std::time::Duration;
use tokio::io::AsyncWriteExt;

fn interface(output: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(output).ok()?;
    let flags = text
        .lines()
        .find_map(|line| line.trim().strip_prefix("flags:"))?;
    let flags = flags
        .trim()
        .trim_matches(['<', '>'])
        .split(',')
        .map(str::trim)
        .collect::<Vec<_>>();
    if !flags.contains(&"UP")
        || flags
            .iter()
            .any(|flag| matches!(*flag, "REJECT" | "BLACKHOLE" | "LOCAL"))
    {
        return None;
    }
    text.lines().find_map(|line| {
        line.trim()
            .strip_prefix("interface:")
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(str::to_owned)
    })
}

pub(super) async fn host_address(peer: IpAddr, tun_interface: &str) -> Option<IpAddr> {
    let mut command = tokio::process::Command::new("/sbin/route");
    command
        .env("LC_ALL", "C")
        .kill_on_drop(true)
        .args(["-n", "get", if peer.is_ipv4() { "-inet" } else { "-inet6" }])
        .arg(peer.to_string());
    let output = tokio::time::timeout(Duration::from_millis(250), command.output())
        .await
        .ok()?
        .ok()?;
    if !output.status.success() || interface(&output.stdout).as_deref() != Some(tun_interface) {
        return None;
    }
    // Read SystemConfiguration's primary interface, rather than mistaking the
    // capture route for the physical default. Both subprocesses are bounded.
    let physical = tokio::time::timeout(Duration::from_millis(250), async {
        let mut child = tokio::process::Command::new("/usr/sbin/scutil")
            .env("LC_ALL", "C")
            .kill_on_drop(true)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .ok()?;
        let family = if peer.is_ipv4() { "IPv4" } else { "IPv6" };
        child
            .stdin
            .take()?
            .write_all(format!("show State:/Network/Global/{family}\nquit\n").as_bytes())
            .await
            .ok()?;
        let output = child.wait_with_output().await.ok()?;
        output
            .status
            .success()
            .then(|| primary_interface(&output.stdout))
            .flatten()
    })
    .await
    .ok()??;
    if_addrs::get_if_addrs()
        .ok()?
        .into_iter()
        .filter(|address| address.name == physical)
        .map(|address| address.ip())
        .find(|ip| {
            ip.is_ipv4() == peer.is_ipv4()
                && !ip.is_loopback()
                && !ip.is_unspecified()
                && !ip.is_multicast()
                && match ip {
                    IpAddr::V4(ip) => !ip.is_link_local(),
                    IpAddr::V6(ip) => !ip.is_unicast_link_local(),
                }
        })
}

fn primary_interface(output: &[u8]) -> Option<String> {
    std::str::from_utf8(output).ok()?.lines().find_map(|line| {
        let (key, value) = line.trim().split_once(':')?;
        let value = value.trim();
        (key.trim() == "PrimaryInterface"
            && !value.is_empty()
            && value != "lo0"
            && !value.starts_with("utun")
            && !value.starts_with("ipsec")
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte)))
        .then(|| value.to_owned())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn route_interface_requires_an_explicit_field() {
        assert_eq!(
            interface(b"route to: 192.0.2.2\n flags: <UP,STATIC>\n interface: mock-tun\n"),
            Some("mock-tun".into())
        );
        assert_eq!(interface(b"route to: 192.0.2.2\n"), None);
        assert_eq!(
            interface(b"flags: <UP,BLACKHOLE>\ninterface: mock-tun\n"),
            None
        );
        assert_eq!(
            primary_interface(b"<dictionary> {\n PrimaryInterface : mock-en\n}"),
            Some("mock-en".into())
        );
        assert_eq!(primary_interface(b"PrimaryInterface : utun1\n"), None);
    }
}
