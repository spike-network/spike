//! Stable error codes for failed requests.
//!
//! Requests fail with English `anyhow` chains for logs. Clients translate from
//! [`error_detail`] instead: the code and arguments of the innermost coded
//! error in the chain, so outer context layers never hide it.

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
        .downcast_ref::<crate::runtime::ProviderRefreshRequestError>()
        .and_then(crate::runtime::ProviderRefreshRequestError::code)
    {
        return Some(legacy(code));
    }
    if let Some(missing) = error.downcast_ref::<crate::runtime::ProviderRefreshTaskNotFound>() {
        let mut detail = legacy(crate::runtime::ProviderRefreshTaskNotFound::CODE);
        detail.args.insert("id".into(), missing.id.to_string());
        return Some(detail);
    }
    error
        .is::<crate::runtime::NetworkUnavailable>()
        .then(|| legacy(crate::runtime::NetworkUnavailable::CODE))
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
}
