//! Blocking HTTP and Unix-socket client for the Control API.

use reqwest::blocking::{Client, RequestBuilder, Response};
use reqwest::header::HeaderValue;
use reqwest::{Method, StatusCode, Url};
use serde::Serialize;
use serde::de::DeserializeOwned;
use spike_control_types::*;
use std::fmt;
use std::io::Read;
use std::marker::PhantomData;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

const MAX_CONTROL_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

/// Authentication attached to every control API request.
#[derive(Clone, PartialEq, Eq)]
pub enum ControlAuth {
    Bearer(String),
    Basic { username: String, password: String },
}

impl ControlAuth {
    pub fn bearer(token: impl Into<String>) -> Self {
        Self::Bearer(token.into())
    }

    pub fn basic(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self::Basic {
            username: username.into(),
            password: password.into(),
        }
    }

    fn validate(&self) -> Result<(), ControlClientError> {
        match self {
            Self::Bearer(token) => {
                if token.is_empty() || token.chars().any(char::is_whitespace) {
                    return Err(ControlClientError::Configuration(
                        "Bearer token must be non-empty and contain no whitespace".into(),
                    ));
                }
                if HeaderValue::from_str(token).is_err() {
                    return Err(ControlClientError::Configuration(
                        "Bearer token contains invalid HTTP header bytes".into(),
                    ));
                }
            }
            Self::Basic { username, password } => {
                if username.is_empty() {
                    return Err(ControlClientError::Configuration(
                        "Basic username must be non-empty".into(),
                    ));
                }
                if username.contains(':') {
                    return Err(ControlClientError::Configuration(
                        "Basic username must not contain `:`".into(),
                    ));
                }
                if password.is_empty() {
                    return Err(ControlClientError::Configuration(
                        "Basic password must be non-empty".into(),
                    ));
                }
            }
        }
        Ok(())
    }
}

impl fmt::Debug for ControlAuth {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bearer(_) => formatter
                .debug_tuple("Bearer")
                .field(&"<redacted>")
                .finish(),
            Self::Basic { .. } => formatter
                .debug_struct("Basic")
                .field("username", &"<redacted>")
                .field("password", &"<redacted>")
                .finish(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlFailureKind {
    Unavailable,
    Authentication,
    Error,
}

#[derive(Debug, thiserror::Error)]
pub enum ControlClientError {
    #[error("invalid control API configuration: {0}")]
    Configuration(String),
    #[error("control API unavailable at {endpoint}: {detail}")]
    Unavailable { endpoint: String, detail: String },
    #[error("control API authentication failed at {endpoint}")]
    Authentication { endpoint: String },
    #[error("control API request to {endpoint} failed with HTTP {status}: {detail}")]
    Api {
        endpoint: String,
        status: u16,
        detail: String,
    },
    #[error("control API returned more than {limit} bytes from {endpoint}")]
    ResponseTooLarge { endpoint: String, limit: usize },
    #[error("control API returned invalid JSON from {endpoint}: {detail}")]
    InvalidJson { endpoint: String, detail: String },
    #[error("control API returned an incompatible status payload: {0}")]
    InvalidStatus(String),
    #[error("control API returned an incompatible reload payload: {0}")]
    InvalidReload(String),
    #[error("control API returned an incompatible group payload: {0}")]
    InvalidGroup(String),
    #[error("control API returned an incompatible connection payload: {0}")]
    InvalidConnection(String),
    #[error("control API returned an incompatible device payload: {0}")]
    InvalidDevice(String),
    #[error("control API returned an incompatible DNS payload: {0}")]
    InvalidDns(String),
    #[error("control API returned an incompatible GeoIP payload: {0}")]
    InvalidGeoIp(String),
    #[error("control API returned an incompatible HTTP probe payload: {0}")]
    InvalidHttpProbe(String),
    #[error("control API returned an incompatible rule usage payload: {0}")]
    InvalidRuleUsage(String),
    #[error("control API returned an incompatible virtual IP payload: {0}")]
    InvalidVirtualIp(String),
    #[error("control API returned an incompatible route explanation: {0}")]
    InvalidRoute(String),
    #[error("control API returned an incompatible throughput test payload: {0}")]
    InvalidThroughput(String),
}

impl ControlClientError {
    pub fn kind(&self) -> ControlFailureKind {
        match self {
            Self::Unavailable { .. } => ControlFailureKind::Unavailable,
            Self::Authentication { .. } => ControlFailureKind::Authentication,
            Self::Configuration(_)
            | Self::Api { .. }
            | Self::ResponseTooLarge { .. }
            | Self::InvalidJson { .. }
            | Self::InvalidStatus(_)
            | Self::InvalidReload(_)
            | Self::InvalidGroup(_)
            | Self::InvalidConnection(_)
            | Self::InvalidDevice(_)
            | Self::InvalidDns(_)
            | Self::InvalidGeoIp(_)
            | Self::InvalidHttpProbe(_)
            | Self::InvalidRuleUsage(_)
            | Self::InvalidVirtualIp(_)
            | Self::InvalidRoute(_)
            | Self::InvalidThroughput(_) => ControlFailureKind::Error,
        }
    }
}

/// Shared client implementation with a selectable status gateway payload.
///
/// Most callers use [`ControlApiClient`]. The runtime compatibility alias uses
/// its existing gateway type without changing request or decoding behavior.
pub struct ControlApiClientImpl<G> {
    base_url: Url,
    auth: Option<ControlAuth>,
    client: Client,
    unix_socket: Option<PathBuf>,
    runtime_namespace: Option<String>,
    _gateway: PhantomData<fn() -> G>,
}

impl<G> ControlApiClientImpl<G> {
    pub fn new(
        base_url: &str,
        auth: Option<ControlAuth>,
        timeout: Duration,
    ) -> Result<Self, ControlClientError> {
        Self::build(base_url, auth, timeout, None)
    }

    #[cfg(unix)]
    pub fn new_unix_socket(
        path: &Path,
        auth: Option<ControlAuth>,
        timeout: Duration,
    ) -> Result<Self, ControlClientError> {
        if !path.is_absolute() {
            return Err(ControlClientError::Configuration(format!(
                "control API socket path must be absolute: {}",
                path.display()
            )));
        }
        Self::build("http://localhost", auth, timeout, Some(path.to_path_buf()))
    }

    #[cfg(unix)]
    pub fn from_local_config(
        path: &Path,
        generation: Option<&str>,
        timeout: Duration,
    ) -> Result<Self, ControlClientError> {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let invalid = || {
            ControlClientError::Configuration("invalid private control client configuration".into())
        };
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(|_| invalid())?;
        let metadata = file.metadata().map_err(|_| invalid())?;
        let uid = unsafe { libc::geteuid() };
        if !metadata.is_file()
            || metadata.mode() & 0o777 != 0o600
            || metadata.nlink() != 1
            || (uid != 0 && metadata.uid() != uid)
        {
            return Err(invalid());
        }
        let mut bytes = Vec::new();
        file.take(65537)
            .read_to_end(&mut bytes)
            .map_err(|_| invalid())?;
        if bytes.len() > 65536 {
            return Err(invalid());
        }
        let config: ControlLocalClientConfig =
            serde_json::from_slice(&bytes).map_err(|_| invalid())?;
        if config.format != CONTROL_LOCAL_CLIENT_FORMAT
            || config.schema_version != 1
            || config.event_namespace.is_empty()
            || config.event_namespace.len() > 128
            || !config
                .event_namespace
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
            || config.process_id == 0
        {
            return Err(invalid());
        }
        if generation.is_some_and(|expected| expected != config.startup_generation) {
            return Err(ControlClientError::Configuration(
                "control client startup generation has changed".into(),
            ));
        }
        let mut client = Self::new_unix_socket(
            &config.socket,
            config.bearer.map(ControlAuth::bearer),
            timeout,
        )
        .map_err(|_| invalid())?;
        client.runtime_namespace = Some(config.event_namespace);
        Ok(client)
    }

    #[cfg(target_os = "macos")]
    pub fn from_mac_app_connection(
        path: &Path,
        timeout: Duration,
    ) -> Result<Self, ControlClientError> {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

        #[derive(serde::Deserialize)]
        struct Connection {
            port: u16,
            token: String,
        }

        let invalid =
            || ControlClientError::Configuration("invalid private Mac app connection file".into());
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(|_| invalid())?;
        let metadata = file.metadata().map_err(|_| invalid())?;
        let uid = unsafe { libc::geteuid() };
        if !metadata.is_file()
            || metadata.mode() & 0o777 != 0o600
            || metadata.nlink() != 1
            || metadata.uid() != uid
        {
            return Err(invalid());
        }
        let mut bytes = Vec::new();
        file.take(4097)
            .read_to_end(&mut bytes)
            .map_err(|_| invalid())?;
        if bytes.len() > 4096 {
            return Err(invalid());
        }
        let connection: Connection = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
        if connection.port == 0
            || connection.token.len() != 64
            || !connection
                .token
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(invalid());
        }
        Self::new(
            &format!("http://127.0.0.1:{}", connection.port),
            Some(ControlAuth::bearer(connection.token)),
            timeout,
        )
        .map_err(|_| invalid())
    }

    fn build(
        base_url: &str,
        auth: Option<ControlAuth>,
        timeout: Duration,
        unix_socket: Option<PathBuf>,
    ) -> Result<Self, ControlClientError> {
        if timeout.is_zero() {
            return Err(ControlClientError::Configuration(
                "timeout must be at least one millisecond".into(),
            ));
        }
        if let Some(auth) = &auth {
            auth.validate()?;
        }

        let mut base_url = Url::parse(base_url).map_err(|error| {
            ControlClientError::Configuration(format!("invalid base URL: {error}"))
        })?;
        if !matches!(base_url.scheme(), "http" | "https") || base_url.host_str().is_none() {
            return Err(ControlClientError::Configuration(
                "base URL must be an absolute HTTP(S) URL".into(),
            ));
        }
        if !base_url.username().is_empty() || base_url.password().is_some() {
            return Err(ControlClientError::Configuration(
                "base URL must not contain credentials; use an auth option".into(),
            ));
        }
        if base_url.query().is_some() || base_url.fragment().is_some() {
            return Err(ControlClientError::Configuration(
                "base URL must not contain a query or fragment".into(),
            ));
        }
        if !base_url.path().ends_with('/') {
            let path = format!("{}/", base_url.path());
            base_url.set_path(&path);
        }

        ensure_rustls_provider();
        let mut builder = Client::builder()
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .user_agent(concat!("spike/", env!("CARGO_PKG_VERSION")));
        // Preconfigure rustls with bundled webpki roots: reqwest's default
        // rustls path loads the system CA store and fails where it does not
        // exist (slim container images).
        if let Ok(tls) = cached_tls_config() {
            builder = builder.use_preconfigured_tls((*tls).clone());
        }
        #[cfg(unix)]
        let builder = match unix_socket.as_ref() {
            Some(path) => builder.unix_socket(path.as_path()),
            None => builder,
        };
        let client = builder
            .build()
            .map_err(|error| ControlClientError::Configuration(error.to_string()))?;
        Ok(Self {
            base_url,
            auth,
            client,
            unix_socket,
            runtime_namespace: None,
            _gateway: PhantomData,
        })
    }

    pub fn base_url(&self) -> &Url {
        &self.base_url
    }

    pub fn unix_socket(&self) -> Option<&Path> {
        self.unix_socket.as_deref()
    }

    pub fn status(&self) -> Result<ControlStatusPayload<G>, ControlClientError>
    where
        G: DeserializeOwned,
    {
        let status: ControlStatusPayload<G> = self.get_json("status")?;
        if status.schema_version != CONTROL_STATUS_SCHEMA_VERSION {
            return Err(ControlClientError::InvalidStatus(format!(
                "schema version {} is not supported (expected {CONTROL_STATUS_SCHEMA_VERSION})",
                status.schema_version
            )));
        }
        if !status.ok {
            return Err(ControlClientError::InvalidStatus(
                "server reported ok=false".into(),
            ));
        }
        Ok(status)
    }

    pub fn outbound(&self) -> Result<ControlOutbound, ControlClientError> {
        let outbound: ControlOutbound = self.get_json("outbound")?;
        validate_control_outbound(outbound)
    }

    pub fn policies(&self) -> Result<ControlPolicies, ControlClientError> {
        let policies: ControlPolicies = self.get_json("policies")?;
        if policies.schema_version != CONTROL_POLICIES_SCHEMA_VERSION || !policies.ok {
            return Err(ControlClientError::InvalidStatus(
                "policy inventory response invariants are invalid".into(),
            ));
        }
        Ok(policies)
    }

    pub fn set_outbound(
        &self,
        request: &ControlOutboundRequest,
    ) -> Result<ControlOutbound, ControlClientError> {
        let outbound: ControlOutbound = self.put_json_body("outbound", request)?;
        validate_control_outbound(outbound)
    }

    pub fn set_global_policy(&self, policy: &str) -> Result<ControlOutbound, ControlClientError> {
        let outbound: ControlOutbound =
            self.put_json_body("outbound/global", &serde_json::json!({ "policy": policy }))?;
        validate_control_outbound(outbound)
    }

    pub fn metrics(&self) -> Result<ControlMetrics, ControlClientError> {
        let metrics: ControlMetrics = self.get_json("metrics.json")?;
        let connections = &metrics.connections;
        let live = u64::try_from(connections.live).unwrap_or(u64::MAX);
        if metrics.schema_version != CONTROL_METRICS_SCHEMA_VERSION
            || !metrics.ok
            || connections.finished_total
                != connections
                    .succeeded_total
                    .saturating_add(connections.failed_total)
            || connections.started_total != connections.finished_total.saturating_add(live)
            || connections.idle_timeouts_total > connections.succeeded_total
            || connections.kill_requests_total > connections.started_total
            || u64::try_from(metrics.events.retained).unwrap_or(u64::MAX) > metrics.events.sequence
            || metrics
                .provider_refresh
                .successes_total
                .saturating_add(metrics.provider_refresh.failures_total)
                > metrics.provider_refresh.attempts_total
            || metrics.session_pools.iter().any(|pool| {
                pool.max_keys == 0
                    || pool.max_sessions_per_key == 0
                    || pool.keys > pool.max_keys
                    || pool.sessions > pool.max_keys.saturating_mul(pool.max_sessions_per_key)
            })
        {
            return Err(ControlClientError::InvalidStatus(
                "runtime metrics invariants are invalid".into(),
            ));
        }
        Ok(metrics)
    }

    pub fn performance(&self) -> Result<ControlPerformance, ControlClientError> {
        let performance: ControlPerformance = self.get_json("performance")?;
        if performance.schema_version != CONTROL_PERFORMANCE_SCHEMA_VERSION || !performance.ok {
            return Err(ControlClientError::InvalidStatus(
                "performance response schema/ok is invalid".into(),
            ));
        }
        Ok(performance)
    }

    pub fn traffic_overview(&self) -> Result<ControlTrafficOverview, ControlClientError> {
        let overview: ControlTrafficOverview = self.get_json("traffic-overview")?;
        if overview.schema_version != CONTROL_TRAFFIC_OVERVIEW_SCHEMA_VERSION || !overview.ok {
            return Err(ControlClientError::InvalidStatus(
                "traffic overview response invariants are invalid".into(),
            ));
        }
        Ok(overview)
    }

    pub fn traffic_stat_records(
        &self,
        period: ControlTrafficStatPeriod,
    ) -> Result<ControlTrafficStatRecords, ControlClientError> {
        let records: ControlTrafficStatRecords =
            self.get_json(&format!("traffic-stat-records/{}", period.as_str()))?;
        if records.schema_version != CONTROL_TRAFFIC_STAT_RECORDS_SCHEMA_VERSION
            || !records.ok
            || records.period != period
        {
            return Err(ControlClientError::InvalidStatus(
                "traffic stat records response invariants are invalid".into(),
            ));
        }
        Ok(records)
    }

    pub fn reload(&self) -> Result<ControlReload, ControlClientError> {
        let reload: ControlReload = self.post_json("reload")?;
        validate_reload(&reload)?;
        Ok(reload)
    }

    pub fn update_geodata(
        &self,
        database: ControlGeodataDatabase,
    ) -> Result<ControlReload, ControlClientError> {
        let reload =
            self.post_json_body("geoip/update", &ControlGeodataUpdateRequest { database })?;
        validate_reload(&reload)?;
        Ok(reload)
    }

    pub fn preview_reload(&self) -> Result<ControlReloadPreview, ControlClientError> {
        let preview: ControlReloadPreview = self.post_json("reload/preview")?;
        if preview.schema_version != CONTROL_RELOAD_PREVIEW_SCHEMA_VERSION {
            return Err(ControlClientError::InvalidReload(format!(
                "reload preview schema version {} is not supported (expected {CONTROL_RELOAD_PREVIEW_SCHEMA_VERSION})",
                preview.schema_version
            )));
        }
        let valid_shape = match preview.classification {
            ControlReloadClassification::Invalid => {
                !preview.ok
                    && preview.candidate_revision.is_none()
                    && preview.hot_applied.is_empty()
                    && preview.restart_required.is_empty()
                    && !preview.errors.is_empty()
            }
            _ => {
                preview.ok
                    && preview.candidate_revision.is_some()
                    && preview.errors.is_empty()
                    && classification_for_changes(&preview.hot_applied, &preview.restart_required)
                        == preview.classification
            }
        };
        if !valid_shape {
            return Err(ControlClientError::InvalidReload(
                "reload preview invariants are invalid".into(),
            ));
        }
        Ok(preview)
    }

    pub fn explain_route(
        &self,
        request: &ControlRouteExplainRequest,
    ) -> Result<ControlRouteExplanation, ControlClientError> {
        let explanation: ControlRouteExplanation = self.post_json_body("rules/explain", request)?;
        if explanation.schema_version != CONTROL_ROUTE_EXPLAIN_SCHEMA_VERSION {
            return Err(ControlClientError::InvalidRoute(format!(
                "schema version {} is not supported (expected {CONTROL_ROUTE_EXPLAIN_SCHEMA_VERSION})",
                explanation.schema_version
            )));
        }
        if explanation.context.host.is_empty()
            || explanation.context.port == 0
            || explanation.context.protocol.is_empty()
            || explanation.matched_rule.id.is_empty()
            || explanation.matched_rule.kind.is_empty()
            || explanation.rule_policy.is_empty()
            || explanation.ok != explanation.resolution.error.is_none()
            || (explanation.ok
                && explanation.resolution.final_node.is_none()
                && explanation.resolution.builtin_action.is_none())
        {
            return Err(ControlClientError::InvalidRoute(
                "route explanation invariants are invalid".into(),
            ));
        }
        Ok(explanation)
    }

    pub fn providers(&self) -> Result<ControlProviders, ControlClientError> {
        let providers: ControlProviders = self.get_json("providers")?;
        if providers.schema_version != CONTROL_PROVIDERS_SCHEMA_VERSION || !providers.ok {
            return Err(ControlClientError::InvalidReload(
                "provider list response invariants are invalid".into(),
            ));
        }
        Ok(providers)
    }

    pub fn refresh_providers(&self) -> Result<ControlProviderRefreshResult, ControlClientError> {
        self.refresh_providers_request(&ControlProviderRefreshRequest::default())
    }

    pub fn refresh_provider(
        &self,
        id: &str,
    ) -> Result<ControlProviderRefreshResult, ControlClientError> {
        self.refresh_providers_request(&ControlProviderRefreshRequest {
            id: Some(id.to_string()),
            ids: None,
        })
    }

    pub fn refresh_providers_request(
        &self,
        request: &ControlProviderRefreshRequest,
    ) -> Result<ControlProviderRefreshResult, ControlClientError> {
        let refreshed: ControlProviderRefreshResult =
            if request.id.is_some() || request.ids.is_some() {
                self.post_json_body("providers/refresh", request)?
            } else {
                self.post_json("providers/refresh")?
            };
        if refreshed.schema_version != CONTROL_PROVIDER_REFRESH_SCHEMA_VERSION
            || !refreshed.ok
            || !refreshed.reload.ok
            || refreshed.reload.schema_version != CONTROL_RELOAD_SCHEMA_VERSION
            || refreshed.reload.revision == 0
        {
            return Err(ControlClientError::InvalidReload(
                "provider refresh response invariants are invalid".into(),
            ));
        }
        // providers inventory is optional for older cores; accept empty.
        Ok(refreshed)
    }

    pub fn start_provider_refresh_task(
        &self,
        request: &ControlProviderRefreshRequest,
    ) -> Result<ControlProviderRefreshTask, ControlClientError> {
        let task: ControlProviderRefreshTask = if request.id.is_some() || request.ids.is_some() {
            self.post_json_body("provider-refreshes", request)?
        } else {
            self.post_json("provider-refreshes")?
        };
        validate_provider_refresh_task(&task)?;
        Ok(task)
    }

    pub fn provider_refresh_task(
        &self,
        id: u64,
    ) -> Result<ControlProviderRefreshTask, ControlClientError> {
        let task: ControlProviderRefreshTask =
            self.get_json(&format!("provider-refreshes/{id}"))?;
        validate_provider_refresh_task(&task)?;
        Ok(task)
    }

    pub fn groups(&self) -> Result<ControlGroups, ControlClientError> {
        let groups: ControlGroups = self.get_json("groups")?;
        validate_group_payload(groups.schema_version, groups.ok, "group list")?;
        Ok(groups)
    }

    pub fn avoided_policies(&self) -> Result<ControlPolicyAvoidance, ControlClientError> {
        let avoidance: ControlPolicyAvoidance = self.get_json("policies/avoided")?;
        validate_group_payload(avoidance.schema_version, avoidance.ok, "policy avoidance")?;
        Ok(avoidance)
    }

    pub fn update_policy_avoidance(
        &self,
        request: &ControlPolicyAvoidanceRequest,
    ) -> Result<ControlPolicyAvoidance, ControlClientError> {
        let avoidance: ControlPolicyAvoidance = self.post_json_body("policies/avoided", request)?;
        validate_group_payload(avoidance.schema_version, avoidance.ok, "policy avoidance")?;
        Ok(avoidance)
    }

    pub fn select_group(
        &self,
        group: &str,
        member: &str,
    ) -> Result<ControlGroupSelection, ControlClientError> {
        self.select_group_with_options(group, member, true)
    }

    pub fn select_group_with_options(
        &self,
        group: &str,
        member: &str,
        retest_active: bool,
    ) -> Result<ControlGroupSelection, ControlClientError> {
        let body = if retest_active {
            serde_json::json!({ "group": group, "member": member })
        } else {
            serde_json::json!({
                "group": group,
                "member": member,
                "retest_active": false,
            })
        };
        let selection: ControlGroupSelection = self.post_json_body("select", &body)?;
        validate_group_payload(selection.schema_version, selection.ok, "group selection")?;
        if retest_active && selection.active_retest.is_none() {
            return Err(ControlClientError::InvalidGroup(
                "server did not confirm the requested active-route retest".into(),
            ));
        }
        Ok(selection)
    }

    pub fn clear_group_selection(
        &self,
        group: &str,
    ) -> Result<ControlGroupSelection, ControlClientError> {
        self.clear_group_selection_with_options(group, true)
    }

    pub fn clear_group_selection_with_options(
        &self,
        group: &str,
        retest_active: bool,
    ) -> Result<ControlGroupSelection, ControlClientError> {
        let body = if retest_active {
            serde_json::json!({ "group": group })
        } else {
            serde_json::json!({ "group": group, "retest_active": false })
        };
        let selection: ControlGroupSelection = self.delete_json_body("select", &body)?;
        validate_group_payload(
            selection.schema_version,
            selection.ok,
            "group selection clear",
        )?;
        if selection.override_active {
            return Err(ControlClientError::InvalidGroup(
                "cleared group selection still reports an active override".into(),
            ));
        }
        if retest_active && selection.active_retest.is_none() {
            return Err(ControlClientError::InvalidGroup(
                "server did not confirm the requested active-route retest".into(),
            ));
        }
        Ok(selection)
    }

    pub fn test_group(
        &self,
        group: &str,
        member: Option<&str>,
    ) -> Result<ControlGroupTest, ControlClientError> {
        let test: ControlGroupTest = self.post_json_body(
            "groups/test",
            &serde_json::json!({ "group": group, "member": member }),
        )?;
        if test.schema_version != CONTROL_GROUP_SCHEMA_VERSION {
            return Err(ControlClientError::InvalidGroup(format!(
                "group test schema version {} is not supported (expected {CONTROL_GROUP_SCHEMA_VERSION})",
                test.schema_version
            )));
        }
        if test.results.is_empty()
            || test.ok != test.results.iter().all(|result| result.ok)
            || test.results.iter().any(group_test_result_is_invalid)
        {
            return Err(ControlClientError::InvalidGroup(
                "group test result invariants are invalid".into(),
            ));
        }
        Ok(test)
    }

    pub fn start_group_test_task(
        &self,
        group: &str,
        member: Option<&str>,
    ) -> Result<ControlGroupTestTask, ControlClientError> {
        let task: ControlGroupTestTask = self.post_json_body(
            "group-tests",
            &serde_json::json!({ "group": group, "member": member }),
        )?;
        validate_group_test_task(&task)?;
        Ok(task)
    }

    pub fn group_test_tasks(
        &self,
        limit: usize,
    ) -> Result<ControlGroupTestTasks, ControlClientError> {
        let tasks: ControlGroupTestTasks = self.get_json(&format!("group-tests?limit={limit}"))?;
        if tasks.schema_version != CONTROL_GROUP_TEST_TASK_SCHEMA_VERSION || !tasks.ok {
            return Err(ControlClientError::InvalidGroup(format!(
                "group test task list schema/ok is invalid (schema_version={}, ok={})",
                tasks.schema_version, tasks.ok
            )));
        }
        for task in &tasks.tasks {
            validate_group_test_task(task)?;
        }
        for task in &tasks.active_tasks {
            validate_group_test_task(task)?;
            if matches!(
                task.status,
                ControlGroupTestTaskStatus::Completed
                    | ControlGroupTestTaskStatus::Cancelled
                    | ControlGroupTestTaskStatus::Failed
            ) {
                return Err(ControlClientError::InvalidGroup(
                    "group test active task list contains a terminal task".into(),
                ));
            }
        }
        Ok(tasks)
    }

    pub fn group_test_task(&self, id: u64) -> Result<ControlGroupTestTask, ControlClientError> {
        let task: ControlGroupTestTask = self.get_json(&format!("group-tests/{id}"))?;
        validate_requested_group_test_task(&task, id)?;
        Ok(task)
    }

    pub fn cancel_group_test_task(
        &self,
        id: u64,
    ) -> Result<ControlGroupTestTask, ControlClientError> {
        let task: ControlGroupTestTask = self.delete_json(&format!("group-tests/{id}"))?;
        validate_requested_group_test_task(&task, id)?;
        Ok(task)
    }

    pub fn start_throughput_test(
        &self,
        request: &ControlThroughputTestRequest,
    ) -> Result<ControlThroughputTestTask, ControlClientError> {
        let task: ControlThroughputTestTask = self.post_json_body("throughput-tests", request)?;
        validate_throughput_test_task(&task)?;
        Ok(task)
    }

    pub fn throughput_tests(
        &self,
        limit: usize,
    ) -> Result<ControlThroughputTestTasks, ControlClientError> {
        let tasks: ControlThroughputTestTasks =
            self.get_json(&format!("throughput-tests?limit={limit}"))?;
        if tasks.schema_version != CONTROL_THROUGHPUT_TEST_SCHEMA_VERSION || !tasks.ok {
            return Err(ControlClientError::InvalidThroughput(format!(
                "throughput task list schema/ok is invalid (schema_version={}, ok={})",
                tasks.schema_version, tasks.ok
            )));
        }
        for task in &tasks.tasks {
            validate_throughput_test_task(task)?;
        }
        Ok(tasks)
    }

    pub fn throughput_test(
        &self,
        id: u64,
    ) -> Result<ControlThroughputTestTask, ControlClientError> {
        let task: ControlThroughputTestTask = self.get_json(&format!("throughput-tests/{id}"))?;
        validate_requested_throughput_test_task(&task, id)?;
        Ok(task)
    }

    pub fn cancel_throughput_test(
        &self,
        id: u64,
    ) -> Result<ControlThroughputTestTask, ControlClientError> {
        let task: ControlThroughputTestTask =
            self.delete_json(&format!("throughput-tests/{id}"))?;
        validate_requested_throughput_test_task(&task, id)?;
        Ok(task)
    }

    pub fn connections(&self) -> Result<ControlConnections, ControlClientError> {
        let connections: ControlConnections = self.get_json("connections")?;
        if connections.schema_version != CONTROL_CONNECTION_SCHEMA_VERSION || !connections.ok {
            return Err(ControlClientError::InvalidConnection(format!(
                "connection list schema/ok is invalid (schema_version={}, ok={})",
                connections.schema_version, connections.ok
            )));
        }
        Ok(connections)
    }

    pub fn http_capture_status(&self) -> Result<ControlHttpCaptureStatus, ControlClientError> {
        validate_http_capture_status(self.get_json("http-capture")?)
    }

    pub fn configure_http_capture(
        &self,
        settings: &ControlHttpCaptureSettings,
    ) -> Result<ControlHttpCaptureStatus, ControlClientError> {
        validate_http_capture_status(self.put_json_body("http-capture", settings)?)
    }

    pub fn edit_http_capture(
        &self,
        edit: &ControlHttpCaptureEdit,
    ) -> Result<ControlHttpCaptureStatus, ControlClientError> {
        validate_http_capture_status(self.post_json_body("http-capture/edit", edit)?)
    }

    pub fn clear_http_capture(&self) -> Result<ControlHttpCaptureStatus, ControlClientError> {
        validate_http_capture_status(self.delete_json("http-capture")?)
    }

    /// Recent summaries, or a forward page when `after` is given.
    pub fn http_capture_records(
        &self,
        after: Option<u64>,
        limit: usize,
    ) -> Result<ControlHttpCaptureRecords, ControlClientError> {
        let path = match after {
            Some(after) => format!("http-capture/records?after={after}&limit={limit}"),
            None => "http-capture/records".into(),
        };
        let records: ControlHttpCaptureRecords = self.get_json(&path)?;
        if records.schema_version != CONTROL_HTTP_CAPTURE_SCHEMA_VERSION || !records.ok {
            return Err(ControlClientError::InvalidConnection(
                "HTTP capture records response is incompatible".into(),
            ));
        }
        Ok(records)
    }

    pub fn devices(&self) -> Result<ControlDevices, ControlClientError> {
        let devices: ControlDevices = self.get_json("devices")?;
        validate_devices(&devices)?;
        Ok(devices)
    }

    pub fn set_device(
        &self,
        mac_address: &str,
        name: &str,
    ) -> Result<ControlDevices, ControlClientError> {
        let mac_address = normalize_mac_address(mac_address).ok_or_else(|| {
            ControlClientError::Configuration("device MAC address is invalid".into())
        })?;
        validate_device_name(name)
            .map_err(|error| ControlClientError::Configuration(error.to_string()))?;
        let devices: ControlDevices = self.put_json_body(
            &format!("devices/{mac_address}"),
            &serde_json::json!({ "name": name }),
        )?;
        validate_devices(&devices)?;
        Ok(devices)
    }

    pub fn clear_device(&self, mac_address: &str) -> Result<ControlDevices, ControlClientError> {
        let mac_address = normalize_mac_address(mac_address).ok_or_else(|| {
            ControlClientError::Configuration("device MAC address is invalid".into())
        })?;
        let devices: ControlDevices = self.delete_json(&format!("devices/{mac_address}"))?;
        validate_devices(&devices)?;
        Ok(devices)
    }

    pub fn kill_connection(&self, id: u64) -> Result<ControlConnectionKill, ControlClientError> {
        let killed: ControlConnectionKill = self.delete_json(&format!("connections/{id}"))?;
        if killed.schema_version != CONTROL_CONNECTION_SCHEMA_VERSION
            || !killed.ok
            || killed.id != id
        {
            return Err(ControlClientError::InvalidConnection(
                "connection kill response does not match the request".into(),
            ));
        }
        Ok(killed)
    }

    pub fn query_dns(
        &self,
        name: &str,
        qtype: &str,
        client_mode: bool,
        interface: Option<&str>,
    ) -> Result<ControlDnsQuery, ControlClientError> {
        let qtype = if qtype.eq_ignore_ascii_case("A") {
            "A"
        } else if qtype.eq_ignore_ascii_case("AAAA") {
            "AAAA"
        } else if qtype.eq_ignore_ascii_case("ALL") {
            "ALL"
        } else {
            return Err(ControlClientError::Configuration(
                "DNS query type must be A, AAAA, or ALL".into(),
            ));
        };
        let expected_name = name
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let mut request = serde_json::json!({
            "name": name,
            "qtype": qtype,
            "client": client_mode,
        });
        if let Some(interface) = interface {
            request["interface"] = serde_json::json!(interface);
        }
        let query: ControlDnsQuery = self.post_json_body("dns/query", &request)?;
        if query.schema_version != CONTROL_DNS_SCHEMA_VERSION
            || query.name != expected_name
            || !query.qtype.eq_ignore_ascii_case(qtype)
            || query.mode != if client_mode { "client" } else { "real" }
            || query.interface.as_deref() != interface
            || query.source.is_empty()
            || query.ok != !query.addresses.is_empty()
            || query.steps.is_empty()
            || query.steps.iter().any(|step| {
                step.stage.is_empty()
                    || step.status.is_empty()
                    || step.stage.chars().any(char::is_control)
                    || step.status.chars().any(char::is_control)
            })
            || query.addresses.iter().any(|address| {
                address.parse::<IpAddr>().map_or(true, |address| {
                    (qtype == "A" && !address.is_ipv4()) || (qtype == "AAAA" && !address.is_ipv6())
                })
            })
        {
            return Err(ControlClientError::InvalidDns(
                "DNS query response does not match the request".into(),
            ));
        }
        Ok(query)
    }

    pub fn flush_dns(&self) -> Result<ControlDnsFlush, ControlClientError> {
        let flushed: ControlDnsFlush = self.post_json("dns/flush")?;
        if flushed.schema_version != CONTROL_DNS_SCHEMA_VERSION || !flushed.ok {
            return Err(ControlClientError::InvalidDns(
                "DNS flush response schema/ok is invalid".into(),
            ));
        }
        Ok(flushed)
    }

    pub fn geoip_lookup(&self, ip: IpAddr) -> Result<ControlGeoIpLookup, ControlClientError> {
        let lookup: ControlGeoIpLookup =
            self.post_json_body("geoip/lookup", &ControlGeoIpLookupRequest { ip })?;
        if lookup.schema_version != CONTROL_GEOIP_SCHEMA_VERSION || !lookup.ok || lookup.ip != ip {
            return Err(ControlClientError::InvalidGeoIp(
                "GeoIP lookup response invariants are invalid".into(),
            ));
        }
        Ok(lookup)
    }

    pub fn virtual_ip_lookup(
        &self,
        query: &str,
    ) -> Result<ControlVirtualIpLookup, ControlClientError> {
        let lookup: ControlVirtualIpLookup = self.post_json_body(
            "dns/virtual-ip/lookup",
            &ControlVirtualIpLookupRequest {
                query: query.to_string(),
            },
        )?;
        if lookup.schema_version != CONTROL_VIRTUAL_IP_SCHEMA_VERSION || !lookup.ok {
            return Err(ControlClientError::InvalidVirtualIp(
                "virtual IP response schema/ok is invalid".into(),
            ));
        }
        Ok(lookup)
    }

    pub fn http_probe(
        &self,
        request: &ControlHttpProbeRequest,
    ) -> Result<ControlHttpProbe, ControlClientError> {
        let probe: ControlHttpProbe = self.post_json_body("http/probe", request)?;
        if probe.schema_version != CONTROL_HTTP_PROBE_SCHEMA_VERSION || probe.url != request.url {
            return Err(ControlClientError::InvalidHttpProbe(
                "HTTP probe response schema/URL is invalid".into(),
            ));
        }
        Ok(probe)
    }

    pub fn rule_usage(&self) -> Result<ControlRuleUsage, ControlClientError> {
        const PAGE_SIZE: usize = 256;
        const MAX_RULES: usize = 1_000_000;
        let invalid = |message: &str| ControlClientError::InvalidRuleUsage(message.into());
        let mut result: Option<ControlRuleUsage> = None;
        let mut offset = 0;
        loop {
            let page: ControlRuleUsage =
                self.get_json(&format!("rules/usage?offset={offset}&limit={PAGE_SIZE}"))?;
            if page.schema_version != CONTROL_RULE_USAGE_SCHEMA_VERSION
                || !page.ok
                || page.offset != offset
                || page.total > MAX_RULES
                || page.rules.len() > PAGE_SIZE
                || offset.saturating_add(page.rules.len()) > page.total
            {
                return Err(invalid("rule usage page invariants are invalid"));
            }
            if page.rules.is_empty() && offset < page.total {
                return Err(invalid("rule usage page made no progress"));
            }
            if let Some(result) = &mut result {
                if result.revision != page.revision
                    || result.temporary_generation != page.temporary_generation
                    || result.total != page.total
                {
                    return Err(invalid("rule usage changed while reading pages"));
                }
                result.rules.extend(page.rules);
            } else {
                result = Some(page);
            }
            let usage = result.as_ref().expect("first rule usage page");
            offset = usage.rules.len();
            if offset == usage.total {
                return Ok(result.expect("complete rule usage"));
            }
        }
    }

    pub fn get_json<T: DeserializeOwned>(&self, path: &str) -> Result<T, ControlClientError> {
        self.request_json(Method::GET, path)
    }

    pub fn post_json<T: DeserializeOwned>(&self, path: &str) -> Result<T, ControlClientError> {
        self.request_json(Method::POST, path)
    }

    pub fn delete_json<T: DeserializeOwned>(&self, path: &str) -> Result<T, ControlClientError> {
        self.request_json(Method::DELETE, path)
    }

    pub fn post_json_body<T: DeserializeOwned, B: Serialize + ?Sized>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T, ControlClientError> {
        let endpoint = self.endpoint(path)?;
        let body = serde_json::to_vec(body).map_err(|error| {
            ControlClientError::Configuration(format!("cannot encode request JSON: {error}"))
        })?;
        let request = self
            .client
            .post(endpoint.clone())
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body);
        self.execute_json(endpoint, request)
    }

    pub fn put_json_body<T: DeserializeOwned, B: Serialize + ?Sized>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T, ControlClientError> {
        let endpoint = self.endpoint(path)?;
        let body = serde_json::to_vec(body).map_err(|error| {
            ControlClientError::Configuration(format!("cannot encode request JSON: {error}"))
        })?;
        let request = self
            .client
            .put(endpoint.clone())
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body);
        self.execute_json(endpoint, request)
    }

    pub fn delete_json_body<T: DeserializeOwned, B: Serialize + ?Sized>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T, ControlClientError> {
        let endpoint = self.endpoint(path)?;
        let body = serde_json::to_vec(body).map_err(|error| {
            ControlClientError::Configuration(format!("cannot encode request JSON: {error}"))
        })?;
        let request = self
            .client
            .delete(endpoint.clone())
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body);
        self.execute_json(endpoint, request)
    }

    fn request_json<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
    ) -> Result<T, ControlClientError> {
        let endpoint = self.endpoint(path)?;
        let request = self.client.request(method, endpoint.clone());
        self.execute_json(endpoint, request)
    }

    fn execute_json<T: DeserializeOwned>(
        &self,
        endpoint: Url,
        request: RequestBuilder,
    ) -> Result<T, ControlClientError> {
        let endpoint_label = self.endpoint_label(&endpoint);
        let response =
            self.authorize(request)
                .send()
                .map_err(|error| ControlClientError::Unavailable {
                    endpoint: endpoint_label.clone(),
                    detail: transport_error_detail(&error),
                })?;
        decode_json_response(response, &endpoint_label)
    }

    fn endpoint(&self, path: &str) -> Result<Url, ControlClientError> {
        let path = path.trim_start_matches('/');
        if path.is_empty() {
            return Err(ControlClientError::Configuration(
                "control API path must not be empty".into(),
            ));
        }
        let native_path = path
            .strip_prefix("spike/")
            .map(|_| path.to_string())
            .unwrap_or_else(|| format!("spike/{path}"));
        self.base_url.join(&native_path).map_err(|error| {
            ControlClientError::Configuration(format!("invalid control API path: {error}"))
        })
    }

    fn authorize(&self, request: RequestBuilder) -> RequestBuilder {
        let request = request.header(CONTROL_API_VERSION_HEADER, CONTROL_API_VERSION);
        let request = match self.runtime_namespace.as_deref() {
            Some(namespace) => request.header(CONTROL_API_RUNTIME_HEADER, namespace),
            None => request,
        };
        match &self.auth {
            Some(ControlAuth::Bearer(token)) => request.bearer_auth(token),
            Some(ControlAuth::Basic { username, password }) => {
                request.basic_auth(username, Some(password))
            }
            None => request,
        }
    }

    fn endpoint_label(&self, endpoint: &Url) -> String {
        match self.unix_socket.as_ref() {
            Some(path) => format!(
                "unix://{}/{}",
                path.display(),
                endpoint.path().trim_start_matches('/')
            ),
            None => endpoint.to_string(),
        }
    }
}

fn validate_provider_refresh_task(
    task: &ControlProviderRefreshTask,
) -> Result<(), ControlClientError> {
    let valid_provider_results = task.provider_results.iter().all(|result| {
        !result.provider_id.is_empty()
            && match result.status {
                ControlProviderRefreshItemStatus::Pending
                | ControlProviderRefreshItemStatus::Running => {
                    task.status == ControlProviderRefreshTaskStatus::Running
                        && result.error.is_none()
                }
                ControlProviderRefreshItemStatus::Succeeded
                | ControlProviderRefreshItemStatus::Skipped => result.error.is_none(),
                ControlProviderRefreshItemStatus::Failed => {
                    result.error.as_ref().is_some_and(|error| !error.is_empty())
                }
            }
    });
    let valid_status = match task.status {
        ControlProviderRefreshTaskStatus::Running => {
            task.completed_at_unix_ms.is_none() && task.revision.is_none() && task.error.is_none()
        }
        ControlProviderRefreshTaskStatus::Succeeded => {
            task.completed_at_unix_ms.is_some() && task.revision.is_some() && task.error.is_none()
        }
        ControlProviderRefreshTaskStatus::Failed => {
            task.completed_at_unix_ms.is_some()
                && task.error.as_ref().is_some_and(|error| !error.is_empty())
        }
    };
    if task.schema_version != CONTROL_PROVIDER_REFRESH_TASK_SCHEMA_VERSION
        || task.id == 0
        || task.task_namespace.is_empty()
        || task.started_at_unix_ms == 0
        || !valid_provider_results
        || !valid_status
    {
        return Err(ControlClientError::InvalidReload(
            "provider refresh task response invariants are invalid".into(),
        ));
    }
    Ok(())
}

fn validate_reload(reload: &ControlReload) -> Result<(), ControlClientError> {
    if reload.schema_version != CONTROL_RELOAD_SCHEMA_VERSION {
        return Err(ControlClientError::InvalidReload(format!(
            "reload schema version {} is not supported (expected {CONTROL_RELOAD_SCHEMA_VERSION})",
            reload.schema_version
        )));
    }
    if !reload.ok {
        return Err(ControlClientError::InvalidReload(
            "server reported reload ok=false".into(),
        ));
    }
    if reload.classification
        != classification_for_changes(&reload.hot_applied, &reload.restart_required)
        || reload.classification == ControlReloadClassification::Invalid
    {
        return Err(ControlClientError::InvalidReload(
            "reload change classification is invalid".into(),
        ));
    }
    Ok(())
}

fn validate_http_capture_status(
    status: ControlHttpCaptureStatus,
) -> Result<ControlHttpCaptureStatus, ControlClientError> {
    if status.schema_version != CONTROL_HTTP_CAPTURE_SCHEMA_VERSION || !status.ok {
        return Err(ControlClientError::InvalidConnection(
            "HTTP capture status response is incompatible".into(),
        ));
    }
    Ok(status)
}

fn validate_devices(devices: &ControlDevices) -> Result<(), ControlClientError> {
    let mut addresses = std::collections::BTreeSet::new();
    let mut names = std::collections::BTreeSet::new();
    let valid = devices.schema_version == CONTROL_DEVICE_SCHEMA_VERSION
        && devices.ok
        && devices.devices.iter().all(|device| {
            normalize_mac_address(&device.mac_address).as_deref()
                == Some(device.mac_address.as_str())
                && validate_device_name(&device.name).is_ok()
                && matches!(device.source.as_str(), "profile" | "override")
                && addresses.insert(device.mac_address.clone())
                && names.insert(device.name.clone())
        });
    if !valid {
        return Err(ControlClientError::InvalidDevice(
            "device inventory response invariants are invalid".into(),
        ));
    }
    Ok(())
}

fn classification_for_changes(
    hot_applied: &[ControlReloadChange],
    restart_required: &[ControlReloadChange],
) -> ControlReloadClassification {
    match (hot_applied.is_empty(), restart_required.is_empty()) {
        (true, true) => ControlReloadClassification::NoChange,
        (false, true) => ControlReloadClassification::HotApply,
        (true, false) => ControlReloadClassification::RestartRequired,
        (false, false) => ControlReloadClassification::Mixed,
    }
}

fn validate_control_outbound(
    outbound: ControlOutbound,
) -> Result<ControlOutbound, ControlClientError> {
    let valid_policy = match outbound.mode {
        OutboundMode::Global => outbound.global_policy.is_some(),
        OutboundMode::Direct | OutboundMode::Rule => true,
    };
    if outbound.schema_version != CONTROL_OUTBOUND_SCHEMA_VERSION || !outbound.ok || !valid_policy {
        return Err(ControlClientError::InvalidStatus(
            "outbound mode response invariants are invalid".into(),
        ));
    }
    Ok(outbound)
}

fn validate_group_payload(
    schema_version: u32,
    ok: bool,
    operation: &str,
) -> Result<(), ControlClientError> {
    if schema_version != CONTROL_GROUP_SCHEMA_VERSION {
        return Err(ControlClientError::InvalidGroup(format!(
            "{operation} schema version {schema_version} is not supported (expected {CONTROL_GROUP_SCHEMA_VERSION})"
        )));
    }
    if !ok {
        return Err(ControlClientError::InvalidGroup(format!(
            "server reported {operation} ok=false"
        )));
    }
    Ok(())
}

fn validate_requested_group_test_task(
    task: &ControlGroupTestTask,
    expected_id: u64,
) -> Result<(), ControlClientError> {
    validate_group_test_task(task)?;
    if task.id != expected_id {
        return Err(ControlClientError::InvalidGroup(
            "group test task response does not match the request".into(),
        ));
    }
    Ok(())
}

fn validate_group_test_task(task: &ControlGroupTestTask) -> Result<(), ControlClientError> {
    let terminal = matches!(
        task.status,
        ControlGroupTestTaskStatus::Completed
            | ControlGroupTestTaskStatus::Cancelled
            | ControlGroupTestTaskStatus::Failed
    );
    let valid_status = match task.status {
        ControlGroupTestTaskStatus::Queued => {
            task.started_at_unix_ms.is_none()
                && task.completed_at_unix_ms.is_none()
                && task.completed == 0
                && task.results.is_empty()
                && task.result_ok.is_none()
                && task.error.is_none()
        }
        ControlGroupTestTaskStatus::Running => {
            task.started_at_unix_ms.is_some()
                && task.completed_at_unix_ms.is_none()
                && task.result_ok.is_none()
                && task.error.is_none()
        }
        ControlGroupTestTaskStatus::Completed => {
            task.started_at_unix_ms.is_some()
                && task.completed_at_unix_ms.is_some()
                && task.completed == task.total
                && task.result_ok == Some(task.results.iter().all(|result| result.ok))
                && task.error.is_none()
        }
        ControlGroupTestTaskStatus::Cancelled => {
            task.cancel_requested
                && task.completed_at_unix_ms.is_some()
                && task.result_ok.is_none()
                && task.error.is_none()
        }
        ControlGroupTestTaskStatus::Failed => {
            task.completed_at_unix_ms.is_some()
                && task.result_ok.is_none()
                && task.error.as_ref().is_some_and(|error| !error.is_empty())
        }
    };
    if task.schema_version != CONTROL_GROUP_TEST_TASK_SCHEMA_VERSION
        || task.id == 0
        || task.group.is_empty()
        || task.total == 0
        || task.completed > task.total
        || task.results.len() != task.completed
        || task.results.iter().any(group_test_result_is_invalid)
        || terminal != task.completed_at_unix_ms.is_some()
        || !valid_status
    {
        return Err(ControlClientError::InvalidGroup(
            "group test task invariants are invalid".into(),
        ));
    }
    Ok(())
}

fn validate_requested_throughput_test_task(
    task: &ControlThroughputTestTask,
    expected_id: u64,
) -> Result<(), ControlClientError> {
    validate_throughput_test_task(task)?;
    if task.id != expected_id {
        return Err(ControlClientError::InvalidThroughput(
            "throughput test response does not match the request".into(),
        ));
    }
    Ok(())
}

fn validate_throughput_test_task(
    task: &ControlThroughputTestTask,
) -> Result<(), ControlClientError> {
    let terminal = task.status.is_terminal();
    let valid_status = match task.status {
        ControlThroughputTestStatus::Queued => {
            task.started_at_unix_ms.is_none()
                && task.completed_at_unix_ms.is_none()
                && task.bytes == 0
                && task.bytes_per_second == 0
                && task.error.is_none()
        }
        ControlThroughputTestStatus::Running => {
            task.started_at_unix_ms.is_some()
                && task.completed_at_unix_ms.is_none()
                && task.error.is_none()
        }
        ControlThroughputTestStatus::Completed => {
            task.started_at_unix_ms.is_some()
                && task.completed_at_unix_ms.is_some()
                && task.error.is_none()
        }
        ControlThroughputTestStatus::Cancelled => {
            task.cancel_requested && task.completed_at_unix_ms.is_some() && task.error.is_none()
        }
        ControlThroughputTestStatus::Failed => {
            task.completed_at_unix_ms.is_some()
                && task.error.as_ref().is_some_and(|error| !error.is_empty())
        }
    };
    if task.schema_version != CONTROL_THROUGHPUT_TEST_SCHEMA_VERSION
        || task.id == 0
        || task.policy.is_empty()
        || task.url.is_empty()
        || task.concurrency == 0
        || task.duration_ms == 0
        || task.byte_limit == 0
        || task.bytes > task.byte_limit
        || terminal != task.completed_at_unix_ms.is_some()
        || !valid_status
    {
        return Err(ControlClientError::InvalidThroughput(
            "throughput task invariants are invalid".into(),
        ));
    }
    Ok(())
}

fn group_test_result_is_invalid(result: &ControlGroupTestResult) -> bool {
    let invalid_path = result.paths.iter().any(|path| {
        path.len() < 2 || path.last() != Some(&result.member) || path.iter().any(String::is_empty)
    }) || result.underlying.as_ref().is_some_and(String::is_empty);
    let invalid_tcp = result.member.is_empty()
        || result.latency_ms.is_none()
        || (result.ok && result.error.is_some())
        || (!result.ok && result.error.is_none());
    let invalid_udp = match result.udp_ok {
        None => result.udp_latency_ms.is_some() || result.udp_error.is_some(),
        Some(true) => result.udp_latency_ms.is_none() || result.udp_error.is_some(),
        Some(false) => result.udp_error.is_none(),
    };
    invalid_tcp || invalid_udp || invalid_path
}

fn decode_json_response<T: DeserializeOwned>(
    response: Response,
    endpoint: &str,
) -> Result<T, ControlClientError> {
    let status = response.status();
    if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
        return Err(ControlClientError::Authentication {
            endpoint: endpoint.into(),
        });
    }
    if matches!(
        status,
        StatusCode::BAD_GATEWAY | StatusCode::SERVICE_UNAVAILABLE | StatusCode::GATEWAY_TIMEOUT
    ) {
        return Err(ControlClientError::Unavailable {
            endpoint: endpoint.into(),
            detail: format!("HTTP {status}"),
        });
    }
    let body = read_response_body(response, endpoint)?;
    if !status.is_success() {
        return Err(ControlClientError::Api {
            endpoint: endpoint.into(),
            status: status.as_u16(),
            detail: response_error_detail(&body),
        });
    }
    serde_json::from_slice(&body).map_err(|error| ControlClientError::InvalidJson {
        endpoint: endpoint.into(),
        detail: error.to_string(),
    })
}

fn read_response_body(response: Response, endpoint: &str) -> Result<Vec<u8>, ControlClientError> {
    if response
        .content_length()
        .is_some_and(|length| length > MAX_CONTROL_RESPONSE_BYTES as u64)
    {
        return Err(ControlClientError::ResponseTooLarge {
            endpoint: endpoint.into(),
            limit: MAX_CONTROL_RESPONSE_BYTES,
        });
    }
    let mut body = Vec::new();
    response
        .take((MAX_CONTROL_RESPONSE_BYTES + 1) as u64)
        .read_to_end(&mut body)
        .map_err(|error| ControlClientError::Unavailable {
            endpoint: endpoint.into(),
            detail: format!("response read failed: {error}"),
        })?;
    if body.len() > MAX_CONTROL_RESPONSE_BYTES {
        return Err(ControlClientError::ResponseTooLarge {
            endpoint: endpoint.into(),
            limit: MAX_CONTROL_RESPONSE_BYTES,
        });
    }
    Ok(body)
}

fn transport_error_detail(error: &reqwest::Error) -> String {
    if error.is_timeout() {
        "request timed out".into()
    } else if error.is_connect() {
        "connection failed".into()
    } else {
        "request failed".into()
    }
}

fn response_error_detail(body: &[u8]) -> String {
    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(body)
        && let Some(error) = value.get("error").and_then(|value| value.as_str())
    {
        return truncate_error(error);
    }
    let text = String::from_utf8_lossy(body);
    if text.trim().is_empty() {
        "empty response".into()
    } else {
        truncate_error(text.trim())
    }
}

fn truncate_error(value: &str) -> String {
    let mut output: String = value
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .take(512)
        .collect();
    if value.chars().count() > 512 {
        output.push('…');
    }
    output
}

fn ensure_rustls_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

fn cached_tls_config() -> Result<Arc<rustls::ClientConfig>, ControlClientError> {
    static CONFIG: OnceLock<Result<Arc<rustls::ClientConfig>, String>> = OnceLock::new();
    let result = CONFIG.get_or_init(|| {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let mut config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|error| error.to_string())?
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Ok(Arc::new(config))
    });
    result.clone().map_err(ControlClientError::Configuration)
}

// Keep device input rules aligned with profile validation without importing
// the profile parser into this standalone client.
fn validate_device_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("device name must not be empty".into());
    }
    if name.len() > 128 {
        return Err("device name exceeds 128 bytes".into());
    }
    if name.chars().any(char::is_control) {
        return Err("device name must not contain control characters".into());
    }
    Ok(())
}

fn normalize_mac_address(value: &str) -> Option<String> {
    let mut bytes = [0_u8; 6];
    let mut parts = value.split(':');
    for byte in &mut bytes {
        let part = parts.next()?;
        if part.len() != 2 {
            return None;
        }
        *byte = u8::from_str_radix(part, 16).ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    ))
}

/// Concrete client used by callers that consume the shared wire status.
pub type ControlApiClient = ControlApiClientImpl<ControlGatewayPlan>;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::mpsc::{self, Receiver};
    use std::thread::{self, JoinHandle};
    use std::time::Instant;

    fn accept_with_deadline<T>(mut accept: impl FnMut() -> std::io::Result<T>) -> T {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            match accept() {
                Ok(stream) => return stream,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline, "mock accept timed out");
                    thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("mock accept failed: {error}"),
            }
        }
    }

    #[cfg(unix)]
    struct SocketDirectory(PathBuf);

    #[cfg(unix)]
    impl Drop for SocketDirectory {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(self.0.join("api.sock"));
            let _ = std::fs::remove_dir(&self.0);
        }
    }

    fn status_body(schema_version: u32) -> Vec<u8> {
        serde_json::to_vec(&ControlStatusPayload {
            schema_version,
            ok: true,
            revision: Some(7),
            profile: "profile.conf".into(),
            loaded_at_unix: 123,
            uptime_seconds: None,
            core_version: None,
            core_commit: None,
            app_version: None,
            platform_os: None,
            platform_os_version: None,
            platform_arch: None,
            device_model: None,
            groups: 2,
            leaves: 3,
            rules: 4,
            geoip_loaded: false,
            geodata: None,
            dns_servers: vec!["198.51.100.53".into()],
            listeners: Vec::new(),
            gateway: Some(ControlGatewayPlan {
                forwarding_enabled: true,
                interfaces: vec!["eth0".into()],
                restricted_to_lan: true,
                client_restriction: GatewayClientRestriction::Lan,
                client_cidrs: vec!["192.0.2.0/24".into()],
                ipv6_forwarding_enabled: true,
                last_error: None,
            }),
            provider_refresh: None,
            network_change: None,
            network_setting: None,
            capture_restart_required: false,
            metered_mode: None,
            outbound: None,
            features: Vec::new(),
        })
        .unwrap()
    }

    fn serve_response<S>(
        mut stream: S,
        status: u16,
        body: Vec<u8>,
        advertised_length: Option<usize>,
        headers: Vec<(String, String)>,
        requests: &mpsc::Sender<Vec<u8>>,
    ) where
        S: Read + Write,
    {
        let mut request = Vec::new();
        let mut chunk = [0_u8; 1024];
        let deadline = Instant::now() + Duration::from_secs(3);
        while let Ok(read) = stream.read(&mut chunk) {
            if read == 0 {
                break;
            }
            request.extend_from_slice(&chunk[..read]);
            assert!(request.len() <= 16 * 1024 && Instant::now() < deadline);
            if request.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
        }
        let _ = requests.send(request);
        let reason = match status {
            200 => "OK",
            302 => "Found",
            500 => "Internal Server Error",
            _ => "Error",
        };
        let mut response =
            format!("HTTP/1.1 {status} {reason}\r\nConnection: close\r\n").into_bytes();
        if let Some(length) = advertised_length {
            response.extend_from_slice(format!("Content-Length: {length}\r\n").as_bytes());
        }
        for (name, value) in headers {
            response.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
        }
        response.extend_from_slice(b"\r\n");
        response.extend_from_slice(&body);
        let _ = stream.write_all(&response);
    }

    fn spawn_http_server(
        status: u16,
        body: Vec<u8>,
        advertised_length: Option<usize>,
        headers: Vec<(String, String)>,
    ) -> (String, Receiver<Vec<u8>>, JoinHandle<()>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let (sender, requests) = mpsc::channel();
        let handle = thread::spawn(move || {
            let (stream, _) = accept_with_deadline(|| listener.accept());
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            serve_response(stream, status, body, advertised_length, headers, &sender);
        });
        (format!("http://{address}"), requests, handle)
    }

    fn join_request(requests: Receiver<Vec<u8>>, handle: JoinHandle<()>) -> Vec<u8> {
        let request = requests
            .recv_timeout(Duration::from_secs(2))
            .expect("mock server did not receive a request");
        handle.join().unwrap();
        request
    }

    #[test]
    fn dns_query_omits_unset_interface() {
        let body = serde_json::to_vec(&serde_json::json!({
            "schema_version": CONTROL_DNS_SCHEMA_VERSION,
            "ok": true,
            "revision": 1,
            "name": "example.com",
            "qtype": "A",
            "mode": "client",
            "source": "fake-ip",
            "cached": false,
            "addresses": ["198.18.1.1"],
            "steps": [{"stage": "fake-ip", "status": "allocated-deferred", "latency_ms": 0}]
        }))
        .unwrap();
        let (url, requests, handle) =
            spawn_http_server(200, body.clone(), Some(body.len()), Vec::new());
        let client = ControlApiClient::new(&url, None, Duration::from_secs(2)).unwrap();
        client.query_dns("example.com", "A", true, None).unwrap();
        let request = String::from_utf8(join_request(requests, handle)).unwrap();
        let payload: Value =
            serde_json::from_str(request.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(payload["client"], true);
        assert!(payload.get("interface").is_none());
    }

    #[test]
    fn rule_usage_fetches_and_validates_multiple_pages() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let (sender, requests) = mpsc::channel();
        let handle = thread::spawn(move || {
            for offset in 0..2 {
                let (stream, _) = accept_with_deadline(|| listener.accept());
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let page = ControlRuleUsage {
                    schema_version: CONTROL_RULE_USAGE_SCHEMA_VERSION,
                    ok: true,
                    revision: 7,
                    temporary_generation: 3,
                    offset,
                    total: 2,
                    rules: vec![ControlRuleUsageEntry {
                        id: format!("DOMAIN#{offset}"),
                        rule: format!("DOMAIN,host{offset}.test,DIRECT"),
                        hits: offset as u64,
                        origin: None,
                        temporary_rule_id: None,
                    }],
                };
                let body = serde_json::to_vec(&page).unwrap();
                serve_response(stream, 200, body.clone(), Some(body.len()), vec![], &sender);
            }
        });
        let client =
            ControlApiClient::new(&format!("http://{address}"), None, Duration::from_secs(2))
                .unwrap();
        let usage = client.rule_usage().unwrap();
        assert_eq!(usage.total, 2);
        assert_eq!(usage.rules.len(), 2);
        assert_eq!(usage.rules[1].hits, 1);
        let first = requests.recv_timeout(Duration::from_secs(2)).unwrap();
        let second = requests.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(String::from_utf8_lossy(&first).contains("offset=0&limit=256"));
        assert!(String::from_utf8_lossy(&second).contains("offset=1&limit=256"));
        handle.join().unwrap();
    }

    #[test]
    fn normalizes_base_url_and_rejects_embedded_credentials() {
        let client = ControlApiClient::new(
            "http://127.0.0.1:6153/control",
            None,
            Duration::from_secs(1),
        )
        .unwrap();
        assert_eq!(client.base_url().as_str(), "http://127.0.0.1:6153/control/");

        let error =
            ControlApiClient::new("http://secret@127.0.0.1:6153", None, Duration::from_secs(1))
                .err()
                .unwrap();
        assert_eq!(error.kind(), ControlFailureKind::Error);
        assert!(!error.to_string().contains("secret"));
    }

    #[cfg(unix)]
    #[test]
    fn unix_socket_client_uses_spike_native_paths_and_reports_the_socket() {
        let path = PathBuf::from("/run/spike/control.sock");
        let client =
            ControlApiClient::new_unix_socket(&path, None, Duration::from_secs(1)).unwrap();
        assert_eq!(client.unix_socket(), Some(path.as_path()));
        let endpoint = client.endpoint("status").unwrap();
        assert_eq!(endpoint.as_str(), "http://localhost/spike/status");
        assert_eq!(
            client.endpoint_label(&endpoint),
            "unix:///run/spike/control.sock/spike/status"
        );
        assert!(
            ControlApiClient::new_unix_socket(
                Path::new("control.sock"),
                None,
                Duration::from_secs(1)
            )
            .is_err()
        );
    }

    #[test]
    fn authentication_debug_output_is_redacted() {
        for auth in [
            ControlAuth::bearer("bearer-secret"),
            ControlAuth::basic("admin", "basic-secret"),
        ] {
            let debug = format!("{auth:?}");
            assert!(!debug.contains("bearer-secret"));
            assert!(!debug.contains("basic-secret"));
            assert!(!debug.contains("admin"));
            assert!(debug.contains("<redacted>"));
        }
    }

    #[test]
    fn rejects_invalid_authentication_values_as_configuration_errors() {
        for auth in [
            ControlAuth::bearer("invalid\0token"),
            ControlAuth::basic("", "password"),
        ] {
            let error =
                ControlApiClient::new("http://127.0.0.1:6153", Some(auth), Duration::from_secs(1))
                    .err()
                    .unwrap();
            assert_eq!(error.kind(), ControlFailureKind::Error);
        }
    }

    #[test]
    fn error_kinds_are_stable() {
        assert_eq!(
            ControlClientError::Unavailable {
                endpoint: "http://localhost/status".into(),
                detail: "connection failed".into(),
            }
            .kind(),
            ControlFailureKind::Unavailable
        );
        assert_eq!(
            ControlClientError::Authentication {
                endpoint: "http://localhost/status".into(),
            }
            .kind(),
            ControlFailureKind::Authentication
        );
        assert_eq!(
            ControlClientError::InvalidStatus("bad".into()).kind(),
            ControlFailureKind::Error
        );
    }

    #[test]
    fn group_test_result_validates_udp_fields_independently() {
        let valid = ControlGroupTestResult {
            member: "Node".into(),
            paths: Vec::new(),
            underlying: None,
            ok: true,
            latency_ms: Some(20),
            error: None,
            tested_at_unix_ms: Some(1),
            udp_ok: Some(false),
            udp_latency_ms: Some(500),
            udp_error: Some("timeout".into()),
            error_code: None,
            udp_error_code: Some("net.timeout".into()),
        };
        assert!(!group_test_result_is_invalid(&valid));

        let mut invalidated = valid.clone();
        invalidated.udp_latency_ms = None;
        invalidated.udp_error = Some("underlying selection changed during group probe".into());
        assert!(!group_test_result_is_invalid(&invalidated));
        invalidated.udp_ok = Some(true);
        invalidated.udp_error = None;
        assert!(group_test_result_is_invalid(&invalidated));

        let mut routed = valid.clone();
        routed.paths = vec![vec!["Outer".into(), "Inner".into(), "Node".into()]];
        routed.underlying = Some("Relay".into());
        assert!(!group_test_result_is_invalid(&routed));
        let roundtrip: ControlGroupTestResult =
            serde_json::from_value(serde_json::to_value(&routed).unwrap()).unwrap();
        assert_eq!(roundtrip, routed);
        routed.paths[0].pop();
        assert!(group_test_result_is_invalid(&routed));
        let mut legacy = serde_json::to_value(&valid).unwrap();
        legacy.as_object_mut().unwrap().remove("paths");
        legacy.as_object_mut().unwrap().remove("underlying");
        assert_eq!(
            serde_json::from_value::<ControlGroupTestResult>(legacy).unwrap(),
            valid
        );

        let mut invalid = valid.clone();
        invalid.udp_error = None;
        assert!(group_test_result_is_invalid(&invalid));

        let tcp_only = ControlGroupTestResult {
            udp_ok: None,
            udp_latency_ms: None,
            udp_error: None,
            ..valid
        };
        assert!(!group_test_result_is_invalid(&tcp_only));
    }

    #[test]
    fn group_selection_basis_is_additive_for_legacy_responses() {
        let group = ControlGroup {
            name: "Auto".into(),
            kind: "fallback".into(),
            members: vec!["A".into(), "B".into()],
            member_info: Vec::new(),
            hidden: false,
            category: None,
            selected: Some("B".into()),
            selection_basis: Some("first_available_member".into()),
            override_member: None,
            underlying_proxy: None,
            smart: None,
        };
        let mut value = serde_json::to_value(group).unwrap();
        assert_eq!(
            value.get("selection_basis").and_then(Value::as_str),
            Some("first_available_member")
        );

        value.as_object_mut().unwrap().remove("selection_basis");
        let legacy: ControlGroup = serde_json::from_value(value).unwrap();
        assert_eq!(legacy.selection_basis, None);
    }

    #[test]
    fn http_status_preserves_auth_and_shared_gateway_payload() {
        let body = status_body(CONTROL_STATUS_SCHEMA_VERSION);
        let (url, requests, handle) =
            spawn_http_server(200, body.clone(), Some(body.len()), Vec::new());
        let client = ControlApiClient::new(
            &url,
            Some(ControlAuth::bearer("mock-token")),
            Duration::from_secs(2),
        )
        .unwrap();
        let status = client.status().unwrap();
        assert_eq!(status.gateway.unwrap().interfaces, vec!["eth0"]);
        let request = String::from_utf8(join_request(requests, handle)).unwrap();
        assert!(request.contains("GET /spike/status HTTP/1.1"));
        assert!(request.contains("authorization: Bearer mock-token"));
        assert!(request.contains("spike-control-api-version: 1"));
        assert!(request.contains(concat!("user-agent: spike/", env!("CARGO_PKG_VERSION"))));
    }

    #[cfg(unix)]
    #[test]
    fn unix_socket_status_uses_the_same_wire_contract() {
        use std::os::unix::net::UnixListener;

        let directory = std::env::temp_dir().join(format!(
            "ctl-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&directory).unwrap();
        let directory = SocketDirectory(directory);
        let path = directory.0.join("api.sock");
        let listener = UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let (sender, requests) = mpsc::channel();
        let handle = thread::spawn(move || {
            let (stream, _) = accept_with_deadline(|| listener.accept());
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let body = status_body(CONTROL_STATUS_SCHEMA_VERSION);
            let length = body.len();
            serve_response(stream, 200, body, Some(length), Vec::new(), &sender);
        });
        let client =
            ControlApiClient::new_unix_socket(&path, None, Duration::from_secs(2)).unwrap();
        assert_eq!(client.status().unwrap().profile, "profile.conf");
        let request = String::from_utf8(join_request(requests, handle)).unwrap();
        assert!(request.contains("GET /spike/status HTTP/1.1"));
    }

    #[test]
    fn client_does_not_follow_redirects() {
        let (url, requests, handle) = spawn_http_server(
            302,
            Vec::new(),
            Some(0),
            vec![("Location".into(), "/redirect".into())],
        );
        let client = ControlApiClient::new(&url, None, Duration::from_secs(2)).unwrap();
        let error = client.get_json::<Value>("status").unwrap_err();
        assert!(matches!(error, ControlClientError::Api { status: 302, .. }));
        let _ = join_request(requests, handle);
    }

    #[test]
    fn client_rejects_announced_oversized_responses() {
        let (url, requests, handle) = spawn_http_server(
            200,
            Vec::new(),
            Some(MAX_CONTROL_RESPONSE_BYTES + 1),
            Vec::new(),
        );
        let client = ControlApiClient::new(&url, None, Duration::from_secs(2)).unwrap();
        let error = client.get_json::<Value>("status").unwrap_err();
        assert!(matches!(
            error,
            ControlClientError::ResponseTooLarge {
                limit: MAX_CONTROL_RESPONSE_BYTES,
                ..
            }
        ));
        let _ = join_request(requests, handle);
    }

    #[test]
    fn client_reports_malformed_and_incompatible_status_payloads() {
        let (url, requests, handle) =
            spawn_http_server(200, b"not-json".to_vec(), Some(8), Vec::new());
        let client = ControlApiClient::new(&url, None, Duration::from_secs(2)).unwrap();
        assert!(matches!(
            client.get_json::<Value>("status").unwrap_err(),
            ControlClientError::InvalidJson { .. }
        ));
        let _ = join_request(requests, handle);

        let body = status_body(CONTROL_STATUS_SCHEMA_VERSION + 1);
        let (url, requests, handle) =
            spawn_http_server(200, body.clone(), Some(body.len()), Vec::new());
        let client = ControlApiClient::new(&url, None, Duration::from_secs(2)).unwrap();
        let error = client.status().unwrap_err();
        assert!(matches!(error, ControlClientError::InvalidStatus(_)));
        let _ = join_request(requests, handle);
    }

    #[test]
    fn rejects_untrusted_https_certificate_with_ip_san() {
        ensure_rustls_provider();
        let certified = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let rcgen::CertifiedKey { cert, signing_key } = certified;
        let server_config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], signing_key.into())
        .unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (stream, _) = accept_with_deadline(|| listener.accept());
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let connection = rustls::ServerConnection::new(Arc::new(server_config)).unwrap();
            let mut stream = rustls::StreamOwned::new(connection, stream);
            let mut request = [0_u8; 1024];
            let error = stream.read(&mut request).unwrap_err();
            assert!(
                matches!(
                    error
                        .get_ref()
                        .and_then(|error| error.downcast_ref::<rustls::Error>()),
                    Some(rustls::Error::AlertReceived(
                        rustls::AlertDescription::UnknownCA
                    ))
                ),
                "unexpected TLS error: {error}"
            );
        });
        let client =
            ControlApiClient::new(&format!("https://{address}"), None, Duration::from_secs(2))
                .unwrap();
        let error = client.status().unwrap_err();
        assert_eq!(error.kind(), ControlFailureKind::Unavailable);
        handle.join().unwrap();
    }

    #[test]
    fn geodata_updates_share_reload_response_validation() {
        let value = serde_json::json!({
            "schema_version": CONTROL_RELOAD_SCHEMA_VERSION,
            "ok": true, "message": "reloaded", "revision": 8,
            "profile": "Active.conf", "loaded_at_unix": 123,
            "groups": 0, "leaves": 0, "rules": 1, "classification": "no_change"
        });
        let valid: ControlReload = serde_json::from_value(value).unwrap();
        assert!(validate_reload(&valid).is_ok());
        let mut invalid = valid.clone();
        invalid.ok = false;
        assert!(validate_reload(&invalid).is_err());
        invalid = valid.clone();
        invalid.schema_version += 1;
        assert!(validate_reload(&invalid).is_err());
        invalid = valid;
        invalid.classification = ControlReloadClassification::HotApply;
        assert!(validate_reload(&invalid).is_err());
        invalid.classification = ControlReloadClassification::Invalid;
        assert!(validate_reload(&invalid).is_err());
    }

    #[test]
    fn validates_device_name_and_mac_contract_at_the_client_boundary() {
        assert_eq!(
            normalize_mac_address("aa:bb:cc:dd:ee:ff").as_deref(),
            Some("AA:BB:CC:DD:EE:FF")
        );
        for malformed in ["aa:bb:cc:dd:ee", "aa:bb:cc:dd:ee:gg", "aabb.ccdd.eeff"] {
            assert!(normalize_mac_address(malformed).is_none());
        }
        assert!(validate_device_name("").is_err());
        assert!(validate_device_name("contains\nnewline").is_err());
        assert!(validate_device_name(&"a".repeat(128)).is_ok());
        assert!(validate_device_name(&"a".repeat(129)).is_err());
    }

    #[test]
    fn rejects_provider_refresh_task_without_process_identity() {
        let task = ControlProviderRefreshTask {
            schema_version: CONTROL_PROVIDER_REFRESH_TASK_SCHEMA_VERSION,
            id: 1,
            task_namespace: String::new(),
            status: ControlProviderRefreshTaskStatus::Running,
            provider_id: None,
            started_at_unix_ms: 1,
            completed_at_unix_ms: None,
            revision: None,
            error: None,
            error_code: None,
            error_args: Default::default(),
            provider_results: Vec::new(),
        };

        assert!(matches!(
            validate_provider_refresh_task(&task),
            Err(ControlClientError::InvalidReload(_))
        ));
    }

    #[test]
    fn refresh_tasks_accept_running_joined_items_and_partial_activation_revisions() {
        let mut task: ControlProviderRefreshTask = serde_json::from_value(serde_json::json!({
            "schema_version":CONTROL_PROVIDER_REFRESH_TASK_SCHEMA_VERSION,"id":1,"task_namespace":"mock-runtime",
            "status":"running","started_at_unix_ms":1,
            "provider_results":[{"provider_id":"mock-a","status":"running","joined":true}]
        })).unwrap();
        validate_provider_refresh_task(&task).unwrap();
        task.status = ControlProviderRefreshTaskStatus::Failed;
        task.completed_at_unix_ms = Some(2);
        task.revision = Some(3);
        task.error = Some("1 external resource(s) did not update".into());
        task.provider_results[0].status = ControlProviderRefreshItemStatus::Failed;
        task.provider_results[0].error = Some("Mock failure".into());
        validate_provider_refresh_task(&task).unwrap();
    }

    #[test]
    fn client_bounds_bodies_without_content_length() {
        let (url, requests, handle) = spawn_http_server(
            200,
            vec![b' '; MAX_CONTROL_RESPONSE_BYTES + 1],
            None,
            Vec::new(),
        );
        let client = ControlApiClient::new(&url, None, Duration::from_secs(2)).unwrap();
        assert!(matches!(
            client.status().unwrap_err(),
            ControlClientError::ResponseTooLarge { .. }
        ));
        let _ = join_request(requests, handle);
    }
}
