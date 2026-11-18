//! Which policy tests apply to a policy.
//!
//! Tailscale without an exit node and WireGuard without `dns-server` only
//! reach their private networks. Internet-facing tests (external IP, NAT type,
//! bandwidth) cannot succeed through them, so they fail immediately with an
//! explicit error instead of waiting for a timeout. The UDP relay test still
//! applies when its target is a private tunnel address.

use super::PolicyEngine;
use crate::runtime::ControlPolicyTestCapabilities;
use crate::runtime::outbound::Outbound;
use crate::runtime::outbound::tailscale::TailscaleConfig;
use crate::runtime::policy::LeafPolicy;
use crate::runtime::user_error::{ErrorCode, codes};
use std::fmt;
use std::net::IpAddr;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PolicyTestKind {
    ExternalIp,
    NatType,
    Throughput,
    UdpRelay,
}

impl PolicyTestKind {
    fn label(self) -> &'static str {
        match self {
            Self::ExternalIp => "external IP",
            Self::NatType => "NAT type",
            Self::Throughput => "bandwidth",
            Self::UdpRelay => "UDP relay",
        }
    }
}

/// A policy test that does not apply to the selected policy. Test APIs report
/// it with `supported: false`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UnsupportedPolicyTest {
    message: String,
    reason: &'static ErrorCode,
}

impl UnsupportedPolicyTest {
    /// The catalog entry naming why the test does not apply.
    pub(crate) fn reason(&self) -> &'static ErrorCode {
        self.reason
    }
}

impl fmt::Display for UnsupportedPolicyTest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for UnsupportedPolicyTest {}

/// Whether `error` reports a test that does not apply to its policy.
pub(crate) fn is_unsupported_policy_test(error: &anyhow::Error) -> bool {
    error.downcast_ref::<UnsupportedPolicyTest>().is_some()
}

/// Why an outbound only reaches a private network, if it does. The entry's
/// template is the English reason.
pub(crate) fn private_network_reason(outbound: &Outbound) -> Option<&'static ErrorCode> {
    match outbound {
        Outbound::Tailscale(config) if config.uses_native_probe() => {
            Some(&codes::POLICY_TAILSCALE_PRIVATE_ONLY)
        }
        Outbound::WireGuard(config) if config.uses_native_probe() => {
            Some(&codes::POLICY_WIREGUARD_PRIVATE_ONLY)
        }
        _ => None,
    }
}

fn routes_private_address(outbound: &Outbound, address: IpAddr) -> bool {
    match outbound {
        Outbound::Tailscale(_) => TailscaleConfig::routes_private_address(address),
        Outbound::WireGuard(config) => config.routes_private_address(address),
        _ => false,
    }
}

/// The error for running `kind` through `leaf`, when the test does not apply.
/// `udp_target` is the UDP relay test target.
pub(crate) fn unsupported_policy_test(
    leaf_name: &str,
    leaf: &LeafPolicy,
    kind: PolicyTestKind,
    udp_target: Option<IpAddr>,
) -> Option<UnsupportedPolicyTest> {
    let reason = private_network_reason(&leaf.outbound)?;
    if kind == PolicyTestKind::UdpRelay
        && udp_target.is_some_and(|target| routes_private_address(&leaf.outbound, target))
    {
        return None;
    }
    let target = match (kind, udp_target) {
        (PolicyTestKind::UdpRelay, Some(target)) => format!(" (target {target})"),
        _ => String::new(),
    };
    Some(UnsupportedPolicyTest {
        message: format!(
            "{} test is unavailable for `{leaf_name}`{target}: {}",
            kind.label(),
            reason.template
        ),
        reason,
    })
}

/// Which tests a client may offer for `leaf`.
pub(crate) fn policy_test_capabilities(
    leaf: &LeafPolicy,
    udp_target: Option<IpAddr>,
) -> ControlPolicyTestCapabilities {
    let udp = leaf.outbound.udp_capable();
    let Some(reason) = private_network_reason(&leaf.outbound) else {
        return ControlPolicyTestCapabilities {
            udp_relay: udp,
            ..ControlPolicyTestCapabilities::default()
        };
    };
    ControlPolicyTestCapabilities {
        external_ip: false,
        nat_type: false,
        throughput: false,
        udp_relay: udp
            && udp_target.is_some_and(|target| routes_private_address(&leaf.outbound, target)),
        unsupported_reason: Some(reason.template.into()),
        unsupported_code: Some(reason.code.into()),
    }
}

impl PolicyEngine {
    /// The UDP relay test target for `leaf`: its `test-udp`, else the global
    /// `proxy-test-udp`.
    pub(crate) fn udp_test_target(&self, leaf: &LeafPolicy) -> Option<IpAddr> {
        leaf.test_udp
            .as_ref()
            .or(self.table.proxy_test_udp.as_ref())
            .map(|target| IpAddr::V4(target.server))
    }

    /// Fails with [`UnsupportedPolicyTest`] when `policy`, or the leaf a group
    /// currently selects, cannot run `kind`. A group without a current
    /// selection is checked when the test resolves its leaf.
    pub(crate) async fn ensure_policy_test_supported(
        &self,
        policy: &str,
        kind: PolicyTestKind,
    ) -> anyhow::Result<()> {
        let leaf_name = match self.table.find_group(policy) {
            Some(group) => self
                .current_selection_path(group)
                .await
                .pop()
                .unwrap_or_else(|| policy.to_string()),
            None => policy.to_string(),
        };
        self.ensure_leaf_test_supported(&leaf_name, kind)
    }

    /// Synchronous form of [`Self::ensure_policy_test_supported`] that only
    /// checks a policy which is itself a leaf.
    pub(crate) fn ensure_leaf_test_supported(
        &self,
        leaf_name: &str,
        kind: PolicyTestKind,
    ) -> anyhow::Result<()> {
        let Some(leaf) = self.table.find_leaf(leaf_name) else {
            return Ok(());
        };
        match unsupported_policy_test(leaf_name, leaf, kind, self.udp_test_target(leaf)) {
            Some(error) => Err(error.into()),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{ParseOptions, parse_str};
    use crate::runtime::dns::{DnsConfig, DnsResolver};
    use crate::runtime::policy::PolicyTable;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    fn engine() -> Arc<PolicyEngine> {
        let encode = |bytes: &[u8]| {
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, bytes)
        };
        let private = encode(&[1; 32]);
        let peer = encode(
            boringtun::x25519::PublicKey::from(&boringtun::x25519::StaticSecret::from([2; 32]))
                .as_bytes(),
        );
        let source = format!(
            "[General]\nproxy-test-udp=probe.example.test@198.51.100.53\ntest-timeout=30\n\
             [Proxy]\n\
             Tailnet = tailscale, section-name=mock-tailnet\n\
             Exit = tailscale, section-name=mock-exit\n\
             WgPrivate = wireguard, section-name=Private\n\
             WgPublic = wireguard, section-name=Public\n\
             [Proxy Group]\nG = select, Tailnet, DIRECT\n\
             [Tailscale mock-tailnet]\nauth-key = mock-secret\n\
             [Tailscale mock-exit]\nauth-key = mock-secret\nexit-node = auto\n\
             [WireGuard Private]\nprivate-key = {private}\nself-ip = 192.0.2.2\n\
             peer = (public-key = {peer}, allowed-ips = 192.0.2.0/24, endpoint = 127.0.0.1:19001)\n\
             [WireGuard Public]\nprivate-key = {private}\nself-ip = 192.0.2.2\ndns-server = 192.0.2.53\n\
             peer = (public-key = {peer}, allowed-ips = 0.0.0.0/0, endpoint = 127.0.0.1:19001)\n"
        );
        let profile = parse_str(
            &source,
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        PolicyEngine::new(PolicyTable::from_profile(&profile).unwrap())
    }

    fn capabilities(engine: &PolicyEngine, name: &str) -> ControlPolicyTestCapabilities {
        let leaf = engine.table().find_leaf(name).unwrap();
        policy_test_capabilities(leaf, engine.udp_test_target(leaf))
    }

    #[test]
    fn private_network_policies_only_offer_tests_that_can_succeed() {
        let engine = engine();
        for name in ["Tailnet", "WgPrivate"] {
            let capabilities = capabilities(&engine, name);
            assert!(!capabilities.external_ip, "{name}");
            assert!(!capabilities.nat_type, "{name}");
            assert!(!capabilities.throughput, "{name}");
            // The configured UDP target is a public address.
            assert!(!capabilities.udp_relay, "{name}");
            assert!(capabilities.unsupported_reason.is_some(), "{name}");
        }
        assert_eq!(
            capabilities(&engine, "Tailnet").unsupported_code.as_deref(),
            Some("policy.tailscale_private_only")
        );
        assert_eq!(
            capabilities(&engine, "WgPrivate")
                .unsupported_code
                .as_deref(),
            Some("policy.wireguard_private_only")
        );
        for name in ["Exit", "WgPublic", "DIRECT"] {
            assert_eq!(
                capabilities(&engine, name),
                ControlPolicyTestCapabilities::default(),
                "{name}"
            );
        }

        let tailnet = engine.table().find_leaf("Tailnet").unwrap();
        let wireguard = engine.table().find_leaf("WgPrivate").unwrap();
        let tailnet_target = Some("100.64.0.53".parse().unwrap());
        let tunnel_target = Some("192.0.2.53".parse().unwrap());
        assert!(policy_test_capabilities(tailnet, tailnet_target).udp_relay);
        assert!(!policy_test_capabilities(tailnet, tunnel_target).udp_relay);
        assert!(policy_test_capabilities(wireguard, tunnel_target).udp_relay);
        assert!(!policy_test_capabilities(wireguard, tailnet_target).udp_relay);
        assert!(
            unsupported_policy_test("Tailnet", tailnet, PolicyTestKind::UdpRelay, tailnet_target)
                .is_none()
        );
        assert!(
            unsupported_policy_test("Tailnet", tailnet, PolicyTestKind::NatType, tailnet_target)
                .is_some()
        );
    }

    #[tokio::test]
    async fn private_network_tests_fail_immediately_with_an_explicit_error() {
        let engine = engine();
        let started = Instant::now();

        let error = engine
            .test_policy_nat_type("G", "198.51.100.1", 19002, None)
            .await
            .unwrap_err();
        assert!(is_unsupported_policy_test(&error), "{error:#}");
        assert_eq!(
            format!("{error:#}"),
            "NAT type test is unavailable for `Tailnet`: Tailscale without an exit node only reaches tailnet peers"
        );

        let error = engine
            .test_policy_udp_at_port("Tailnet", None, 19003)
            .await
            .unwrap_err();
        assert!(is_unsupported_policy_test(&error), "{error:#}");
        assert!(
            format!("{error:#}")
                .starts_with("UDP relay test is unavailable for `Tailnet` (target 198.51.100.53)"),
            "{error:#}"
        );

        let error = engine
            .test_policy_udp_at_port("WgPrivate", None, 19003)
            .await
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("WireGuard without dns-server"),
            "{error:#}"
        );

        let resolver = DnsResolver::new(DnsConfig::default());
        let error = engine
            .test_policy_external_ip("G", "http://origin.example.test/ip", resolver)
            .await
            .err()
            .expect("external IP test must be rejected");
        assert!(is_unsupported_policy_test(&error), "{error:#}");
        assert!(format!("{error:#}").starts_with("external IP test is unavailable for `Tailnet`"));

        let error = engine
            .ensure_leaf_test_supported("WgPrivate", PolicyTestKind::Throughput)
            .unwrap_err();
        assert!(format!("{error:#}").starts_with("bandwidth test is unavailable for `WgPrivate`"));
        engine
            .ensure_policy_test_supported("G", PolicyTestKind::Throughput)
            .await
            .unwrap_err();
        for name in ["Exit", "WgPublic", "DIRECT"] {
            engine
                .ensure_policy_test_supported(name, PolicyTestKind::Throughput)
                .await
                .unwrap();
        }
        // Nothing waited for a probe timeout (test-timeout is 30 s).
        assert!(started.elapsed() < Duration::from_secs(5));
    }
}
