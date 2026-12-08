//! Stable error codes for failed requests.
//!
//! Requests fail with English `anyhow` chains for logs. Clients translate from
//! [`error_detail`] instead: the code and arguments of the innermost coded
//! error in the chain, so outer context layers never hide it.
//!
//! Status records (group tests, connections, tasks) keep their free-text
//! `error` and add an `error_code` category from [`status_error_code`] or,
//! where only text survives, [`status_message_code`].

use spike_control_types::error::chain_element;
pub use spike_control_types::error::{
    AnyhowSource, ControlErrorDetail, ErrorCode, UserError, UserErrorContext, codes,
};

/// The innermost coded error of `error`'s chain, if any.
pub fn error_detail(error: &anyhow::Error) -> Option<ControlErrorDetail> {
    error
        .chain()
        .map(chain_element)
        .filter_map(chain_detail)
        .last()
}

/// The innermost [`UserError`] of `error`'s chain, including profile parse
/// failures, without the legacy typed codes.
pub fn user_error(error: &anyhow::Error) -> Option<&UserError> {
    error
        .chain()
        .map(chain_element)
        .filter_map(|error| {
            error.downcast_ref::<UserError>().or_else(|| {
                error
                    .downcast_ref::<crate::profile::ParseError>()
                    .and_then(crate::profile::ParseError::user_error)
            })
        })
        .last()
}

#[derive(Debug, thiserror::Error)]
pub enum ProviderRefreshRequestError {
    #[error("no remote policy or ruleset providers are configured")]
    Disabled,
    #[error("provider not found")]
    NotFound,
    #[error(transparent)]
    Failed(anyhow::Error),
}

impl ProviderRefreshRequestError {
    /// Stable control/embedded error codes; display text is for people only.
    pub fn code(&self) -> Option<&'static str> {
        match self {
            Self::Disabled => Some("provider_refresh_disabled"),
            Self::NotFound => Some("provider_refresh_not_found"),
            Self::Failed(_) => None,
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("unknown external resource refresh task {id}")]
pub struct ProviderRefreshTaskNotFound {
    pub id: u64,
}

impl ProviderRefreshTaskNotFound {
    pub const CODE: &str = "provider_refresh_task_not_found";
}

/// A policy test that does not apply to the selected policy. Test APIs report
/// it with `supported: false`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UnsupportedPolicyTest {
    message: String,
    reason: &'static ErrorCode,
}

impl UnsupportedPolicyTest {
    pub(crate) fn new(message: String, reason: &'static ErrorCode) -> Self {
        Self { message, reason }
    }

    /// The catalog entry naming why the test does not apply.
    pub(crate) fn reason(&self) -> &'static ErrorCode {
        self.reason
    }
}

impl std::fmt::Display for UnsupportedPolicyTest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for UnsupportedPolicyTest {}

fn chain_detail(error: &(dyn std::error::Error + 'static)) -> Option<ControlErrorDetail> {
    if let Some(user) = error.downcast_ref::<UserError>() {
        return Some(user.detail());
    }
    if let Some(user) = error
        .downcast_ref::<crate::profile::ParseError>()
        .and_then(crate::profile::ParseError::user_error)
    {
        return Some(user.detail());
    }
    let legacy = |code: &str| ControlErrorDetail {
        code: code.to_owned(),
        args: Default::default(),
    };
    if let Some(code) = error
        .downcast_ref::<ProviderRefreshRequestError>()
        .and_then(ProviderRefreshRequestError::code)
    {
        return Some(legacy(code));
    }
    if let Some(missing) = error.downcast_ref::<ProviderRefreshTaskNotFound>() {
        let mut detail = legacy(ProviderRefreshTaskNotFound::CODE);
        detail.args.insert("id".into(), missing.id.to_string());
        return Some(detail);
    }
    if let Some(unsupported) = error.downcast_ref::<UnsupportedPolicyTest>() {
        return Some(legacy(unsupported.reason().code));
    }
    error
        .is::<crate::runtime::NetworkUnavailable>()
        .then(|| legacy(crate::runtime::NetworkUnavailable::CODE))
}

/// The status category of a failure: the innermost catalog code, else a
/// category from typed I/O and timeout errors, else one recognised from the
/// English text. `None` when the failure has no known category.
pub fn status_error_code(error: &anyhow::Error) -> Option<String> {
    if let Some(detail) = error_detail(error) {
        return Some(detail.code);
    }
    let typed = error.chain().map(chain_element).find_map(|cause| {
        if cause.is::<tokio::time::error::Elapsed>() {
            return Some(&codes::NET_TIMEOUT);
        }
        let io = cause.downcast_ref::<std::io::Error>()?;
        match io.kind() {
            std::io::ErrorKind::TimedOut => Some(&codes::NET_TIMEOUT),
            std::io::ErrorKind::ConnectionRefused => Some(&codes::NET_CONNECTION_REFUSED),
            std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted => {
                Some(&codes::NET_CONNECTION_RESET)
            }
            std::io::ErrorKind::NetworkUnreachable | std::io::ErrorKind::NetworkDown => {
                Some(&codes::NETWORK_UNAVAILABLE)
            }
            _ => None,
        }
    });
    match typed {
        Some(code) => Some(code.code.to_owned()),
        None => status_message_code(&format!("{error:#}")),
    }
}

/// The status category recognised from a failure's English text, for records
/// that only keep the text.
pub fn status_message_code(message: &str) -> Option<String> {
    let text = message.to_ascii_lowercase();
    let has = |needles: &[&str]| needles.iter().any(|needle| text.contains(needle));
    // `dns` and `tls` as whole words. A hyphen joins a word, so option names
    // such as `dns-server` and protocol names such as `anytls` do not count.
    let has_word = |word: &str| {
        text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
            .any(|token| token == word)
    };
    // Most specific first: UDP and auth messages often also mention a
    // resolved policy or a status line.
    let code = if has(&[
        "does not support udp",
        "udp relay not implemented",
        "not support udp-relay",
    ]) {
        &codes::NET_UDP_UNSUPPORTED
    } else if has(&[
        "no usable physical network",
        "network is unreachable",
        "network is down",
    ]) {
        &codes::NETWORK_UNAVAILABLE
    } else if has(&[
        "authentication failed",
        "authentication rejected",
        "auth failed",
        "unauthorized",
        "invalid credentials",
        "status 407",
        "http 407",
        "proxy authentication",
    ]) {
        &codes::NET_AUTH_FAILED
    } else if has(&["timed out", "timeout", "deadline has elapsed"]) {
        &codes::NET_TIMEOUT
    } else if has(&["connection refused"]) {
        &codes::NET_CONNECTION_REFUSED
    } else if has(&["connection reset", "connection aborted", "broken pipe"]) {
        &codes::NET_CONNECTION_RESET
    } else if has(&[
        "tls handshake",
        "tls error",
        "rustls",
        "certificate",
        "handshake failure",
    ]) || has_word("tls")
    {
        &codes::NET_TLS_FAILED
    } else if has(&[
        "dns lookup",
        "dns resolution",
        "dns query",
        "dns failed",
        "failed to lookup",
        "failed to resolve",
        "no such host",
        "nodename nor servname",
        "name or service not known",
        "no addresses",
    ]) || has_word("dns")
    {
        &codes::NET_DNS_FAILED
    } else {
        return None;
    };
    Some(code.code.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn innermost_code_survives_context_layers() {
        let error = anyhow::Error::new(
            UserError::new(&codes::PROFILE_GROUP_MEMBER_UNAVAILABLE)
                .arg("group", "Group-A")
                .arg("member", "Missing-B"),
        )
        .context("validate group policy references")
        .context("load snapshot");
        let detail = error_detail(&error).unwrap();
        assert_eq!(detail.code, "profile.group_member_unavailable");
        assert_eq!(detail.args["group"], "Group-A");
        assert_eq!(detail.args["member"], "Missing-B");
        assert_eq!(
            format!("{error:#}"),
            "load snapshot: validate group policy references: \
             Policy group Group-A references an unavailable policy"
        );
    }

    #[test]
    fn coded_wrapper_keeps_inner_detail_text_and_inner_code() {
        let inner: anyhow::Error = anyhow::Error::new(crate::runtime::NetworkUnavailable);
        let error = anyhow::Error::new(
            UserError::new(&codes::PROFILE_PROXY_INVALID)
                .arg("proxy", "Node-A")
                .with_source(AnyhowSource(inner)),
        )
        .context("outer");
        assert_eq!(
            format!("{error:#}"),
            "outer: Proxy Node-A is invalid: No usable physical network is available"
        );
        assert_eq!(error_detail(&error).unwrap().code, "network_unavailable");
        assert_eq!(user_error(&error).unwrap().code(), "profile.proxy_invalid");
    }

    #[test]
    fn legacy_codes_are_unchanged() {
        let cases: [(anyhow::Error, &str); 4] = [
            (
                anyhow::Error::new(crate::runtime::NetworkUnavailable).context("prepare"),
                "network_unavailable",
            ),
            (
                crate::runtime::ProviderRefreshRequestError::Disabled.into(),
                "provider_refresh_disabled",
            ),
            (
                crate::runtime::ProviderRefreshRequestError::NotFound.into(),
                "provider_refresh_not_found",
            ),
            (
                crate::runtime::ProviderRefreshTaskNotFound { id: 7 }.into(),
                "provider_refresh_task_not_found",
            ),
        ];
        for (error, code) in cases {
            assert_eq!(error_detail(&error).unwrap().code, code);
            assert!(codes::find(code).is_some(), "{code} is not in the catalog");
        }
        let missing: anyhow::Error = crate::runtime::ProviderRefreshTaskNotFound { id: 7 }.into();
        assert_eq!(error_detail(&missing).unwrap().args["id"], "7");
        assert!(error_detail(&anyhow::anyhow!("plain")).is_none());
        assert!(
            error_detail(
                &crate::runtime::ProviderRefreshRequestError::Failed(anyhow::anyhow!("x")).into()
            )
            .is_none()
        );
    }

    #[test]
    fn status_codes_come_from_codes_typed_errors_and_text() {
        let typed = |kind| anyhow::Error::new(std::io::Error::from(kind)).context("connect");
        assert_eq!(
            status_error_code(&typed(std::io::ErrorKind::TimedOut)).as_deref(),
            Some("net.timeout")
        );
        assert_eq!(
            status_error_code(&typed(std::io::ErrorKind::ConnectionRefused)).as_deref(),
            Some("net.connection_refused")
        );
        assert_eq!(
            status_error_code(
                &crate::runtime::outbound::target_connection_refused("tunnel").context("connect")
            )
            .as_deref(),
            Some("net.connection_refused")
        );
        assert_eq!(
            status_error_code(&anyhow::Error::new(crate::runtime::NetworkUnavailable)).as_deref(),
            Some("network_unavailable")
        );
        assert_eq!(
            status_error_code(&anyhow::anyhow!("plain failure")),
            None,
            "an unknown failure has no category"
        );
        let cases = [
            ("probe timeout after 5s", "net.timeout"),
            (
                "connect example.test:443: Connection refused (os error 61)",
                "net.connection_refused",
            ),
            ("read: Connection reset by peer", "net.connection_reset"),
            (
                "failed to lookup address information: nodename nor servname provided",
                "net.dns_failed",
            ),
            (
                "tls handshake: invalid peer certificate: UnknownIssuer",
                "net.tls_failed",
            ),
            (
                "HTTP proxy CONNECT failed: 407 Proxy Authentication Required",
                "net.auth_failed",
            ),
            (
                "policy `Node-A` does not support UDP relay",
                "net.udp_unsupported",
            ),
            (
                "No usable physical network is available",
                "network_unavailable",
            ),
        ];
        for (message, code) in cases {
            assert_eq!(
                status_message_code(message).as_deref(),
                Some(code),
                "{message}"
            );
            assert!(codes::find(code).is_some(), "{code} is not in the catalog");
        }
    }

    #[test]
    fn parse_errors_carry_code_and_line() {
        let error = crate::profile::parse_str("FINAL,DIRECT\n", &Default::default()).unwrap_err();
        let error = anyhow::Error::new(error).context("load profile");
        let detail = error_detail(&error).unwrap();
        assert_eq!(detail.code, "profile.content_outside_section");
        assert_eq!(detail.args["line"], "1");
        assert_eq!(
            format!("{error:#}"),
            "load profile: <string>:1: Content is outside of any section"
        );
    }

    fn policy_error(profile: &str) -> anyhow::Error {
        let profile = crate::profile::parse_str(
            profile,
            &crate::profile::ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        match crate::runtime::policy::PolicyTable::from_profile(&profile) {
            Ok(table) => table
                .validate_group_policy_references()
                .expect_err(&format!("{profile:?} compiled")),
            Err(error) => error,
        }
    }

    /// Profile text, expected code, expected args.
    type CodedCase = (
        &'static str,
        &'static str,
        &'static [(&'static str, &'static str)],
    );

    #[test]
    fn policy_compilation_errors_carry_codes_and_args() {
        let cases: [CodedCase; 7] = [
            (
                "[Proxy]\nNode-A = http\n",
                "profile.proxy_invalid",
                &[("proxy", "Node-A")],
            ),
            (
                "[Proxy Group]\nGroup-A = select, DIRECT, =1\n",
                "profile.group_invalid",
                &[("group", "Group-A")],
            ),
            (
                "[Proxy Group]\nGroup-A = select, DIRECT, Missing-B\n",
                "profile.group_member_unavailable",
                &[("group", "Group-A"), ("member", "Missing-B")],
            ),
            (
                "[Proxy]\nNode-A = direct\n[Proxy Group]\nSmart-A = smart, Node-A\nAuto-B = url-test, Smart-A\n",
                "profile.smart_group_in_auto_group",
                &[("group", "Auto-B"), ("member", "Smart-A")],
            ),
            (
                "[Proxy Group]\nGroup-A = select, include-other-group=Missing-B\n",
                "profile.include_other_group_unknown",
                &[("group", "Missing-B")],
            ),
            (
                "[Proxy Group]\nGroup-A = select, include-other-group=Group-B\nGroup-B = select, include-other-group=Group-A\n",
                "profile.include_other_group_cycle",
                &[],
            ),
            (
                "[Proxy]\nNode-A = http, 192.0.2.1, 8080, underlying-proxy=Node-B\nNode-B = http, 192.0.2.2, 8080, underlying-proxy=Node-A\n",
                "profile.underlying_proxy_cycle",
                &[],
            ),
        ];
        for (profile, code, args) in cases {
            let error = policy_error(profile);
            let detail = user_error(&error)
                .unwrap_or_else(|| panic!("{code}: uncoded {error:#}"))
                .detail();
            assert_eq!(detail.code, code, "{error:#}");
            for (name, value) in args {
                assert_eq!(detail.args[*name], *value, "{code} {name}");
            }
            assert!(codes::find(code).is_some());
        }
        let cycle = user_error(&policy_error(
            "[Proxy Group]\nGroup-A = select, include-other-group=Group-B\nGroup-B = select, include-other-group=Group-A\n",
        ))
        .unwrap()
        .detail();
        assert!(cycle.args["cycle"].contains("Group-A"), "{cycle:?}");
    }

    #[test]
    fn rule_errors_name_the_profile_line_and_policy() {
        let profile = crate::profile::parse_str(
            "[Proxy]\nNode-A = direct\n[Rule]\nDOMAIN,a.example.test,Node-A\nDOMAIN,b.example.test,Missing-B\nFINAL,DIRECT\n",
            &Default::default(),
        )
        .unwrap();
        let table = crate::runtime::policy::PolicyTable::from_profile(&profile).unwrap();
        let router =
            crate::runtime::router::Router::from_profile(&profile, std::path::PathBuf::from("."));
        let error = router.validate_policy_references(&table).unwrap_err();
        let detail = error_detail(&error).unwrap();
        assert_eq!(detail.code, "profile.rule_policy_unavailable");
        assert_eq!(detail.args["line"], "5");
        assert_eq!(detail.args["index"], "2");
        assert_eq!(detail.args["policy"], "Missing-B");
        assert_eq!(
            error.to_string(),
            "Rule on line 5 references an unavailable policy"
        );
    }

    #[test]
    fn dns_and_tls_count_as_whole_words_only() {
        for (message, code) in [
            (
                "domain DNS servers failed: no answer",
                Some("net.dns_failed"),
            ),
            (
                "tunneled DNS exchange with 192.0.2.53:53: unexpected eof",
                Some("net.dns_failed"),
            ),
            (
                "previous DNS tier failed: bad response",
                Some("net.dns_failed"),
            ),
            (
                "TLS to https proxy 192.0.2.1:443: unexpected eof",
                Some("net.tls_failed"),
            ),
            ("anytls session closed", None),
            (
                "WireGuard without dns-server only reaches its private network",
                None,
            ),
        ] {
            assert_eq!(status_message_code(message).as_deref(), code, "{message}");
        }
    }

    #[test]
    fn private_only_policy_tests_keep_policy_codes_instead_of_dns_misclassification() {
        let profile = crate::profile::parse_str(
            "\
[Proxy]
WG = wireguard, section-name=wg-private
TS = tailscale, section-name=ts-private
[WireGuard wg-private]
private-key = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=
self-ip = 192.0.2.2
peer = (public-key = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=, allowed-ips = 192.0.2.0/24, endpoint = 203.0.113.2:51820)
[Tailscale ts-private]
auth-key = mock-secret
",
            &Default::default(),
        )
        .unwrap();
        let engine = crate::runtime::group::PolicyEngine::new(
            crate::runtime::policy::PolicyTable::from_profile(&profile).unwrap(),
        );
        let wg_err = engine
            .ensure_leaf_test_supported("WG", crate::runtime::group::PolicyTestKind::Throughput)
            .unwrap_err();
        assert_eq!(
            status_error_code(&wg_err).as_deref(),
            Some("policy.wireguard_private_only")
        );
        assert_eq!(status_message_code(&format!("{wg_err:#}")), None);

        let ts_err = engine
            .ensure_leaf_test_supported("TS", crate::runtime::group::PolicyTestKind::Throughput)
            .unwrap_err();
        assert_eq!(
            status_error_code(&ts_err).as_deref(),
            Some("policy.tailscale_private_only")
        );
        assert_eq!(status_message_code(&format!("{ts_err:#}")), None);
    }
}
