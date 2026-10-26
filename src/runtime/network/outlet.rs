#[cfg(any(target_os = "macos", windows, test))]
use anyhow::{Context, Result};

/// No usable physical outlet is present. This does not classify command,
/// parsing, configuration or conflicting-route failures as offline conditions.
#[derive(Debug, Clone, Copy)]
pub struct NetworkUnavailable;

impl NetworkUnavailable {
    pub const CODE: &str = "network_unavailable";
}

impl std::fmt::Display for NetworkUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("No usable physical network is available")
    }
}

impl std::error::Error for NetworkUnavailable {}

#[cfg(any(target_os = "macos", test))]
pub(super) fn macos_physical_outlet(
    mut route: impl FnMut(&str, Option<&str>) -> Result<Option<String>>,
    reachable: impl FnOnce() -> Result<Vec<String>>,
) -> Result<String> {
    let physical =
        |name: &str| !name.starts_with("utun") && !name.starts_with("ipsec") && name != "lo0";
    let ipv4 = route("-inet", None)?;
    let ipv6 = route("-inet6", None)?;
    let direct: std::collections::BTreeSet<_> = [ipv4, ipv6]
        .into_iter()
        .flatten()
        .filter(|name| physical(name))
        .collect();
    anyhow::ensure!(
        direct.len() <= 1,
        "macOS IPv4 and IPv6 default routes use different physical interfaces ({})",
        direct.iter().cloned().collect::<Vec<_>>().join(" and ")
    );
    if let Some(interface) = direct.into_iter().next() {
        return Ok(interface);
    }
    let reachable = reachable()?;
    for family in ["-inet", "-inet6"] {
        for interface in reachable.iter().filter(|name| physical(name)) {
            if let Some(found) = route(family, Some(interface))? {
                anyhow::ensure!(
                    found == *interface,
                    "macOS scoped default route returned an unexpected interface"
                );
                return Ok(interface.clone());
            }
        }
    }
    Err(NetworkUnavailable).context("macOS has no reachable physical default-route interface")
}

#[cfg(any(windows, test))]
pub(super) fn windows_physical_outlet(
    routes: Result<Vec<(u32, String, std::net::IpAddr)>>,
    adapter: &str,
    is_tunnel: impl Fn(&str) -> bool,
) -> Result<String> {
    let mut routes = routes?;
    routes.retain(|(_, alias, _)| !alias.eq_ignore_ascii_case(adapter) && !is_tunnel(alias));
    routes.sort_by_key(|(metric, alias, gateway)| (gateway.is_ipv6(), *metric, alias.clone()));
    routes
        .into_iter()
        .next()
        .map(|(_, alias, _)| alias)
        .ok_or(NetworkUnavailable)
        .context("Windows has no physical default-route interface")
}

#[cfg(any(target_os = "macos", test))]
pub(super) fn reachable_interfaces(output: &str) -> Result<Vec<String>> {
    let mut interfaces = Vec::new();
    for line in output.lines() {
        let Some((name, detail)) = line.trim().split_once(':') else {
            continue;
        };
        let name = name.trim();
        if detail.trim_start().starts_with("flags") && name != "REACH" {
            anyhow::ensure!(
                !name.is_empty()
                    && name
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric()
                            || matches!(byte, b'_' | b'-' | b'.')),
                "invalid macOS reachability interface"
            );
            if !interfaces.iter().any(|existing| existing == name) {
                interfaces.push(name.to_owned());
            }
        }
    }
    anyhow::ensure!(
        !interfaces.is_empty()
            || output.contains("No network information")
            || output.contains("No network interfaces")
            || (output.contains("No IPv4 states found") && output.contains("No IPv6 states found")),
        "unrecognized macOS reachability output"
    );
    Ok(interfaces)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_reachability_and_missing_scoped_routes_are_typed_offline() {
        for reachable in [vec![], vec!["mock-physical".to_owned()]] {
            let error = macos_physical_outlet(|_, _| Ok(None), || Ok(reachable))
                .context("resolve physical outlet before preparing TUN")
                .unwrap_err();
            assert!(error.is::<NetworkUnavailable>());
        }
        assert!(
            reachable_interfaces("No network information\n")
                .unwrap()
                .is_empty()
        );
        assert!(
            reachable_interfaces("No IPv4 states found\nNo IPv6 states found")
                .unwrap()
                .is_empty()
        );
        assert!(reachable_interfaces("mock malformed response").is_err());
    }

    #[test]
    fn reachable_scoped_outlet_is_used_but_tunnels_are_not() {
        let interface = macos_physical_outlet(
            |_, scope| Ok(Some(scope.unwrap_or("utun0").to_owned())),
            || Ok(vec!["mock-physical".into()]),
        )
        .unwrap();
        assert_eq!(interface, "mock-physical");
    }

    #[test]
    fn conflicts_command_and_parse_errors_are_not_offline() {
        let error = macos_physical_outlet(
            |family, _| {
                Ok(Some(if family == "-inet" {
                    "mock-one".into()
                } else {
                    "mock-two".into()
                }))
            },
            || panic!("direct routes suffice"),
        )
        .unwrap_err();
        assert!(!error.is::<NetworkUnavailable>());
        assert!(error.to_string().contains("different physical interfaces"));
        let error = macos_physical_outlet(
            |_, _| anyhow::bail!("mock route command failed"),
            || Ok(vec![]),
        )
        .unwrap_err();
        assert!(!error.is::<NetworkUnavailable>());
        let error = macos_physical_outlet(
            |_, _| Ok(None),
            || reachable_interfaces("mock invalid output"),
        )
        .unwrap_err();
        assert!(!error.is::<NetworkUnavailable>());
    }

    #[test]
    fn windows_empty_outlet_is_typed_but_table_failure_is_not() {
        let error = windows_physical_outlet(Ok(vec![]), "mock-tun", |_| false).unwrap_err();
        assert!(error.is::<NetworkUnavailable>());
        let error =
            windows_physical_outlet(Err(anyhow::anyhow!("mock table error")), "mock-tun", |_| {
                false
            })
            .unwrap_err();
        assert!(!error.is::<NetworkUnavailable>());
        let routes = vec![
            (0, "mock-tun".into(), "192.0.2.1".parse().unwrap()),
            (10, "mock-physical".into(), "192.0.2.1".parse().unwrap()),
        ];
        assert_eq!(
            windows_physical_outlet(Ok(routes), "mock-tun", |_| false).unwrap(),
            "mock-physical"
        );
    }
}
