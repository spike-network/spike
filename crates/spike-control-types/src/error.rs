//! Stable, translatable user-facing error codes.
//!
//! A [`UserError`] pairs a catalog code with named arguments. Its `Display`
//! renders the English template, so it can sit anywhere in an error chain and
//! the chain text stays readable in logs. Clients translate from the code and
//! arguments instead of the English text; `docs/reference/error-codes.md`
//! documents every entry of [`codes::ALL`].

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

/// One catalog entry: a stable dotted snake_case code and its English
/// template. `{name}` placeholders name the arguments.
#[derive(Debug, PartialEq, Eq)]
pub struct ErrorCode {
    pub code: &'static str,
    pub template: &'static str,
}

impl ErrorCode {
    pub const fn new(code: &'static str, template: &'static str) -> Self {
        Self { code, template }
    }

    /// Renders the template, leaving unknown placeholders in place.
    pub fn render<'a>(&self, args: impl Fn(&str) -> Option<&'a str>) -> String {
        render_template(self.template, args)
    }
}

/// Machine-readable error detail carried next to the English message.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ControlErrorDetail {
    pub code: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub args: BTreeMap<String, String>,
}

type Source = Box<dyn std::error::Error + Send + Sync + 'static>;

/// A user-caused failure with a catalog code and named arguments.
///
/// Arguments carry names, line numbers and limits only, never secret-bearing
/// values: reload previews return them without the surrounding chain. An
/// optional source keeps the English detail below it, exactly like an
/// `anyhow` context layer.
pub struct UserError {
    code: &'static ErrorCode,
    args: BTreeMap<&'static str, String>,
    source: Option<Source>,
}

impl UserError {
    pub fn new(code: &'static ErrorCode) -> Self {
        Self {
            code,
            args: BTreeMap::new(),
            source: None,
        }
    }

    pub fn arg(mut self, name: &'static str, value: impl fmt::Display) -> Self {
        self.args.insert(name, value.to_string());
        self
    }

    /// Adds an argument when the value is known.
    pub fn arg_opt(self, name: &'static str, value: Option<impl fmt::Display>) -> Self {
        match value {
            Some(value) => self.arg(name, value),
            None => self,
        }
    }

    /// Keeps `source` below this error in the chain.
    pub fn with_source(mut self, source: impl Into<Source>) -> Self {
        self.source = Some(source.into());
        self
    }

    pub fn code(&self) -> &'static str {
        self.code.code
    }

    pub fn entry(&self) -> &'static ErrorCode {
        self.code
    }

    pub fn args(&self) -> &BTreeMap<&'static str, String> {
        &self.args
    }

    pub fn detail(&self) -> ControlErrorDetail {
        ControlErrorDetail {
            code: self.code.code.to_owned(),
            args: self
                .args
                .iter()
                .map(|(name, value)| ((*name).to_owned(), value.clone()))
                .collect(),
        }
    }

    /// The rendered English message, without any source detail.
    pub fn message(&self) -> String {
        self.code
            .render(|name| self.args.get(name).map(String::as_str))
    }

    /// The innermost user error of a source chain starting at `error`.
    pub fn find_innermost<'a>(
        error: &'a (dyn std::error::Error + 'static),
    ) -> Option<&'a UserError> {
        let mut found = None;
        let mut current = Some(error);
        while let Some(error) = current {
            if let Some(user) = chain_element(error).downcast_ref::<UserError>() {
                found = Some(user);
            }
            current = error.source();
        }
        found
    }
}

/// The object to downcast for one element of an error chain. A source added
/// from an `anyhow` error stands for that error's outermost layer, so its
/// typed cause stays findable.
pub fn chain_element<'a>(
    error: &'a (dyn std::error::Error + 'static),
) -> &'a (dyn std::error::Error + 'static) {
    #[cfg(feature = "anyhow")]
    if let Some(source) = error.downcast_ref::<AnyhowSource>() {
        return &*source.0;
    }
    error
}

/// An `anyhow` error kept as a [`UserError`] source. It displays and chains
/// exactly like the wrapped error's outermost layer; [`chain_element`]
/// unwraps it for downcasting.
#[cfg(feature = "anyhow")]
pub struct AnyhowSource(pub anyhow::Error);

#[cfg(feature = "anyhow")]
impl fmt::Debug for AnyhowSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, f)
    }
}

#[cfg(feature = "anyhow")]
impl fmt::Display for AnyhowSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&*self.0, f)
    }
}

#[cfg(feature = "anyhow")]
impl std::error::Error for AnyhowSource {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        (*self.0).source()
    }
}

impl fmt::Debug for UserError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserError")
            .field("code", &self.code.code)
            .field("args", &self.args)
            .field("source", &self.source)
            .finish()
    }
}

impl fmt::Display for UserError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message())
    }
}

impl std::error::Error for UserError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_deref()
            .map(|source| source as &(dyn std::error::Error + 'static))
    }
}

/// Attach a [`UserError`] as the next layer of a failed `anyhow` result.
/// Other errors use [`UserError::with_source`].
#[cfg(feature = "anyhow")]
pub trait UserErrorContext<T> {
    fn user_context(self, error: impl FnOnce() -> UserError) -> Result<T, UserError>;
}

#[cfg(feature = "anyhow")]
impl<T> UserErrorContext<T> for Result<T, anyhow::Error> {
    fn user_context(self, error: impl FnOnce() -> UserError) -> Result<T, UserError> {
        self.map_err(|source| error().with_source(AnyhowSource(source)))
    }
}

fn render_template<'a>(template: &str, args: impl Fn(&str) -> Option<&'a str>) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(start) = rest.find('{') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        match after.find('}') {
            Some(end) if is_placeholder(&after[..end]) => {
                let name = &after[..end];
                match args(name) {
                    Some(value) => out.push_str(value),
                    None => {
                        out.push('{');
                        out.push_str(name);
                        out.push('}');
                    }
                }
                rest = &after[end + 1..];
            }
            _ => {
                out.push('{');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

fn is_placeholder(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

/// Placeholder names used by a template, in order of first appearance.
pub fn template_placeholders(template: &str) -> Vec<&str> {
    let mut names = Vec::new();
    let mut rest = template;
    while let Some(start) = rest.find('{') {
        let after = &rest[start + 1..];
        match after.find('}') {
            Some(end) if is_placeholder(&after[..end]) => {
                if !names.contains(&&after[..end]) {
                    names.push(&after[..end]);
                }
                rest = &after[end + 1..];
            }
            _ => rest = after,
        }
    }
    names
}

/// The error-code catalog. Codes are stable; templates are English only.
pub mod codes {
    use super::ErrorCode;

    macro_rules! catalog {
        ($($(#[$meta:meta])* $name:ident = ($code:literal, $template:literal);)*) => {
            $($(#[$meta])* pub const $name: ErrorCode = ErrorCode::new($code, $template);)*
            /// Every catalog entry, in documentation order.
            pub const ALL: &[&ErrorCode] = &[$(&$name),*];
        };
    }

    catalog! {
        // Envelope codes that predate the catalog.
        NETWORK_UNAVAILABLE = ("network_unavailable", "No usable physical network is available");
        PROVIDER_REFRESH_DISABLED = (
            "provider_refresh_disabled",
            "no remote policy or ruleset providers are configured"
        );
        PROVIDER_REFRESH_NOT_FOUND = ("provider_refresh_not_found", "provider not found");
        PROVIDER_REFRESH_TASK_NOT_FOUND = (
            "provider_refresh_task_not_found",
            "unknown external resource refresh task {id}"
        );

        PROVIDER_REFRESH_INCOMPLETE = (
            "provider_refresh.incomplete",
            "{count} external resource(s) did not update"
        );

        // Profile documents and includes. Parser errors also carry `line`.
        PROFILE_DOCUMENT_TOO_LARGE = (
            "profile.document_too_large",
            "The profile exceeds {limit} bytes"
        );
        PROFILE_CONTENT_OUTSIDE_SECTION = (
            "profile.content_outside_section",
            "Content is outside of any section"
        );
        PROFILE_INCLUDE_OUTSIDE_SECTION = (
            "profile.include_outside_section",
            "#!include is outside of any section"
        );
        PROFILE_INCLUDE_NOT_FOUND = (
            "profile.include_not_found",
            "The included file was not found"
        );
        PROFILE_INCLUDE_CYCLE = ("profile.include_cycle", "The include creates a cycle");
        PROFILE_INCLUDE_ESCAPES_BASE = (
            "profile.include_escapes_base",
            "The included file is outside the profile directory"
        );
        PROFILE_INCLUDE_DEPTH_EXCEEDED = (
            "profile.include_depth_exceeded",
            "Includes are nested more than {max} levels deep"
        );
        PROFILE_REMOTE_INCLUDE_UNAVAILABLE = (
            "profile.remote_include_unavailable",
            "The remote include has not been downloaded"
        );

        // Section lines.
        PROFILE_SECTION_LINE_INVALID = (
            "profile.section_line_invalid",
            "Line {line} in [{section}] has an invalid format"
        );
        PROFILE_SECTION_KEY_UNKNOWN = (
            "profile.section_key_unknown",
            "Unknown key {key} in [{section}] on line {line}"
        );
        PROFILE_SECTION_KEY_DUPLICATE = (
            "profile.section_key_duplicate",
            "Key {key} in [{section}] on line {line} is already set"
        );
        PROFILE_SECTION_VALUE_INVALID = (
            "profile.section_value_invalid",
            "Invalid value for {key} in [{section}] on line {line}"
        );
        PROFILE_DEVICE_DUPLICATE = (
            "profile.device_duplicate",
            "Device {device} on line {line} is already defined"
        );
        PROFILE_DEVICE_MAC_INVALID = (
            "profile.device_mac_invalid",
            "Line {line} in [Device] has an invalid MAC address"
        );

        // Policies and groups.
        PROFILE_PROXY_INVALID = ("profile.proxy_invalid", "Proxy {proxy} is invalid");
        PROFILE_GROUP_INVALID = ("profile.group_invalid", "Policy group {group} is invalid");
        // The English text of the next three omits the unavailable name, so
        // logs never record node names; `member`, `policy` and `script` carry
        // it for client messages.
        PROFILE_GROUP_MEMBER_UNAVAILABLE = (
            "profile.group_member_unavailable",
            "Policy group {group} references an unavailable policy"
        );
        PROFILE_SMART_GROUP_MEMBER_UNKNOWN = (
            "profile.smart_group_member_unknown",
            "Smart group {group} references unknown proxy {member}"
        );
        PROFILE_SMART_GROUP_IN_AUTO_GROUP = (
            "profile.smart_group_in_auto_group",
            "Smart group {member} cannot be a member of automatic testing group {group}"
        );
        PROFILE_INCLUDE_OTHER_GROUP_UNKNOWN = (
            "profile.include_other_group_unknown",
            "include-other-group references undefined policy group {group}"
        );
        PROFILE_INCLUDE_OTHER_GROUP_CYCLE = (
            "profile.include_other_group_cycle",
            "include-other-group cycle: {cycle}"
        );
        PROFILE_UNDERLYING_PROXY_CYCLE = (
            "profile.underlying_proxy_cycle",
            "underlying-proxy cycle: {cycle}"
        );
        PROFILE_POLICY_PATH_FAILED = (
            "profile.policy_path_failed",
            "{count} policy-path resource(s) could not be loaded"
        );

        // Rules and rule sets.
        PROFILE_RULE_POLICY_UNAVAILABLE = (
            "profile.rule_policy_unavailable",
            "Rule on line {line} references an unavailable policy"
        );
        PROFILE_RULE_SCRIPT_UNAVAILABLE = (
            "profile.rule_script_unavailable",
            "Rule on line {line} references an unavailable rule script"
        );
        PROFILE_RULESET_LOAD_FAILED = (
            "profile.ruleset_load_failed",
            "{count} remote rule set(s) could not be loaded"
        );
        PROFILE_RULESET_UNFETCHED = (
            "profile.ruleset_unfetched",
            "{count} remote rule set(s) have not been downloaded"
        );
        PROFILE_RULESET_INVALID = (
            "profile.ruleset_invalid",
            "Rule set expansion failed with {count} error(s)"
        );

        // Offline editor validation.
        EDITOR_DOCUMENT_INVALID = (
            "editor.document_invalid",
            "The configuration contains {count} invalid declaration(s) or reference(s)"
        );

        // Internal failures of the embedded core.
        CORE_PANICKED = ("core.panicked", "The core hit an internal error and has stopped");
        CORE_POISONED = (
            "core.poisoned",
            "The core stopped after an internal error and the app must be restarted"
        );

        // Status error categories (`error_code` fields).
        NET_TIMEOUT = ("net.timeout", "The operation timed out");
        NET_CONNECTION_REFUSED = ("net.connection_refused", "The connection was refused");
        NET_CONNECTION_RESET = ("net.connection_reset", "The connection was reset");
        NET_DNS_FAILED = ("net.dns_failed", "The domain name could not be resolved");
        NET_TLS_FAILED = ("net.tls_failed", "The TLS handshake failed");
        NET_AUTH_FAILED = ("net.auth_failed", "Authentication failed");
        NET_UDP_UNSUPPORTED = ("net.udp_unsupported", "The policy does not support UDP");
        POLICY_TAILSCALE_PRIVATE_ONLY = (
            "policy.tailscale_private_only",
            "Tailscale without an exit node only reaches tailnet peers"
        );
        POLICY_WIREGUARD_PRIVATE_ONLY = (
            "policy.wireguard_private_only",
            "WireGuard without dns-server only reaches its private network"
        );
    }

    /// Looks up a catalog entry by code.
    pub fn find(code: &str) -> Option<&'static ErrorCode> {
        ALL.iter().copied().find(|entry| entry.code == code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn is_code(code: &str) -> bool {
        let segment = |segment: &str| {
            !segment.is_empty()
                && segment.as_bytes()[0].is_ascii_lowercase()
                && segment
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
        };
        code.split('.').all(segment) && code.split('.').count() <= 2
    }

    #[test]
    fn catalog_codes_are_unique_stable_snake_case() {
        let mut seen = std::collections::BTreeSet::new();
        for entry in codes::ALL {
            assert!(is_code(entry.code), "{}", entry.code);
            assert!(seen.insert(entry.code), "duplicate {}", entry.code);
            assert!(!entry.template.is_empty());
            assert_eq!(codes::find(entry.code), Some(*entry));
        }
    }

    #[test]
    fn every_catalog_entry_is_documented_with_its_template() {
        let doc = include_str!("../../../docs/reference/error-codes.md");
        for entry in codes::ALL {
            let row = doc
                .lines()
                .find(|line| line.starts_with(&format!("| `{}` |", entry.code)))
                .unwrap_or_else(|| panic!("{} is not documented", entry.code));
            assert!(
                row.contains(&format!("`{}`", entry.template)),
                "{} documents a different template",
                entry.code
            );
            for name in template_placeholders(entry.template) {
                assert!(
                    row.contains(&format!("`{name}`")),
                    "{} does not document argument {name}",
                    entry.code
                );
            }
        }
    }

    #[test]
    fn display_renders_template_and_keeps_source_below() {
        let error = UserError::new(&codes::PROFILE_GROUP_MEMBER_UNAVAILABLE)
            .arg("group", "Group-A")
            .arg("member", "Missing-B")
            .with_source("detail");
        assert_eq!(
            error.to_string(),
            "Policy group Group-A references an unavailable policy"
        );
        assert_eq!(
            std::error::Error::source(&error).unwrap().to_string(),
            "detail"
        );
        assert_eq!(
            serde_json::to_value(error.detail()).unwrap(),
            serde_json::json!({
                "code": "profile.group_member_unavailable",
                "args": {"group": "Group-A", "member": "Missing-B"},
            })
        );
    }

    #[test]
    fn missing_arguments_and_literal_braces_are_preserved() {
        let entry = ErrorCode::new("test.entry", "a {x} {Not} {y");
        assert_eq!(entry.render(|_| None), "a {x} {Not} {y");
        assert_eq!(entry.render(|_| Some("v")), "a v {Not} {y");
        assert_eq!(template_placeholders("{a} {b} {a}"), vec!["a", "b"]);
    }

    #[test]
    fn innermost_user_error_wins() {
        let inner = UserError::new(&codes::NET_TIMEOUT);
        let outer = UserError::new(&codes::PROFILE_PROXY_INVALID)
            .arg("proxy", "Node-A")
            .with_source(inner);
        let found = UserError::find_innermost(&outer).unwrap();
        assert_eq!(found.code(), "net.timeout");
        let detail = ControlErrorDetail::default();
        let decoded: ControlErrorDetail =
            serde_json::from_value(serde_json::json!({"code": ""})).unwrap();
        assert_eq!(decoded, detail);
    }
}
