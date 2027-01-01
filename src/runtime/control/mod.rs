//! Runtime coordination and control API (reload, select, rule match).

/// Declares a struct whose fields become hidden `pub` under the
/// `test-support` feature, so the editor crate's unit tests can inspect
/// control-plane internals. Normal builds keep the declared visibility.
macro_rules! test_support_fields {
    (
        $(#[$meta:meta])*
        $vis:vis struct $name:ident {
            $($(#[$field_meta:meta])* $field_vis:vis $field:ident : $ty:ty),* $(,)?
        }
    ) => {
        #[cfg(feature = "test-support")]
        #[allow(private_interfaces)]
        $(#[$meta])*
        $vis struct $name {
            $($(#[$field_meta])* #[doc(hidden)] pub $field: $ty,)*
        }
        #[cfg(not(feature = "test-support"))]
        $(#[$meta])*
        $vis struct $name {
            $($(#[$field_meta])* $field_vis $field: $ty,)*
        }
    };
}

/// Declares a function that becomes hidden `pub` under the `test-support`
/// feature. Normal builds keep the declared visibility.
macro_rules! test_support_fn {
    ($(#[$meta:meta])* $vis:vis async fn $($rest:tt)*) => {
        #[cfg(feature = "test-support")]
        $(#[$meta])*
        #[doc(hidden)]
        pub async fn $($rest)*
        #[cfg(not(feature = "test-support"))]
        $(#[$meta])*
        $vis async fn $($rest)*
    };
    ($(#[$meta:meta])* $vis:vis fn $($rest:tt)*) => {
        #[cfg(feature = "test-support")]
        $(#[$meta])*
        #[doc(hidden)]
        pub fn $($rest)*
        #[cfg(not(feature = "test-support"))]
        $(#[$meta])*
        $vis fn $($rest)*
    };
}

pub(crate) mod api;
#[path = "transport/client.rs"]
pub(crate) mod client;
#[path = "ops/dashboard.rs"]
mod dashboard;
pub(crate) mod doctor;
#[path = "ops/editor_network.rs"]
pub(super) mod editor_network;
#[path = "features/encryption_benchmark.rs"]
mod encryption_benchmark;
#[path = "features/extensions.rs"]
pub mod extensions;
#[path = "features/external_resources.rs"]
mod external_resources;
#[path = "features/module_tasks.rs"]
mod module_tasks;
#[path = "ops/network_change/mod.rs"]
pub(crate) mod network_change;
#[path = "features/performance.rs"]
mod performance;
#[path = "transport/platform.rs"]
mod platform;
#[path = "ops/reload.rs"]
pub(crate) mod reload;
#[path = "ops/scheduler.rs"]
mod scheduler;
#[path = "ops/security_ban.rs"]
mod security_ban;
#[path = "transport/socket/mod.rs"]
pub(crate) mod socket;

use reload::{invalid_reload_preview, reload_changes};
pub(super) const DEFAULT_CONTROL_EVENT_LIMIT: usize = 200;
pub(super) const MAX_CONTROL_EVENT_LIMIT: usize = 1_000;

pub(super) fn reload_activation_failure(
    cause: anyhow::Error,
    rollback: Vec<anyhow::Error>,
) -> anyhow::Error {
    if rollback.is_empty() {
        return cause;
    }
    let rollback = rollback
        .into_iter()
        .map(|error| format!("{error:#}"))
        .collect::<Vec<_>>()
        .join("; ");
    anyhow::anyhow!("{cause:#}; reload activation rollback failed: {rollback}")
}

pub(super) fn surge_unsupported_value(error: impl Into<String>) -> Value {
    serde_json::json!({
        "ok": false,
        "unsupported": true,
        "error": error.into(),
    })
}

pub fn compatible_prometheus_metrics(
    metrics: &crate::runtime::ControlMetrics,
    memory_bytes: Option<u64>,
    active_bans: usize,
    interface_traffic: &crate::runtime::stats::InterfaceTrafficSnapshot,
) -> String {
    use std::fmt::Write as _;
    let mut output = prometheus_metrics(metrics);
    let version = prometheus_label(crate::VERSION);
    let build = prometheus_label(option_env!("SPIKE_CORE_COMMIT").unwrap_or("unknown"));
    let system = platform::details()
        .os_version
        .as_deref()
        .map(|version| format!("{} {version}", std::env::consts::OS))
        .unwrap_or_else(|| std::env::consts::OS.to_owned());
    let system = prometheus_label(&system);
    let _ = writeln!(
        output,
        "# HELP surge_build_info Engine build information.\n\
         # TYPE surge_build_info gauge\n\
         surge_build_info{{version=\"{version}\",build=\"{build}\",system=\"{system}\"}} 1"
    );
    for (name, help, value) in [
        (
            "surge_uptime_seconds",
            "Engine uptime in seconds.",
            Some(metrics.uptime_seconds),
        ),
        (
            "surge_memory_bytes",
            "Physical memory footprint of the engine process (resident bytes on Linux).",
            memory_bytes,
        ),
        (
            "surge_active_requests",
            "Current live data-plane connections.",
            Some(metrics.connections.live as u64),
        ),
        (
            "surge_dns_cache_entries",
            "Current cached DNS results.",
            Some(metrics.dns.cache_entries as u64),
        ),
        (
            "surge_active_bans",
            "Current unauthorized-access bans.",
            Some(active_bans as u64),
        ),
    ] {
        let _ = writeln!(output, "# HELP {name} {help}\n# TYPE {name} gauge");
        if let Some(value) = value {
            let _ = writeln!(output, "{name} {value}");
        }
    }
    output.push_str(
        "# HELP surge_policy_in_bytes_total Bytes sent to clients per entry policy since engine start.\n\
         # TYPE surge_policy_in_bytes_total counter\n\
         # HELP surge_policy_out_bytes_total Bytes received from clients per entry policy since engine start.\n\
         # TYPE surge_policy_out_bytes_total counter\n",
    );
    for policy in &metrics.policy_traffic_totals {
        let label = prometheus_label(&policy.label);
        let _ = writeln!(
            output,
            "surge_policy_in_bytes_total{{policy=\"{label}\"}} {}",
            policy.download_bytes
        );
        let _ = writeln!(
            output,
            "surge_policy_out_bytes_total{{policy=\"{label}\"}} {}",
            policy.upload_bytes
        );
    }
    if cfg!(any(target_os = "macos", target_os = "linux"))
        || !interface_traffic.interfaces.is_empty()
    {
        output.push_str(if cfg!(target_os = "linux") {
            "# HELP surge_interface_in_bytes_total Observed physical TCP/UDP bytes received per interface; UDP from packet metadata, TCP from the kernel route lookup (partial transport coverage).\n\
             # TYPE surge_interface_in_bytes_total counter\n\
             # HELP surge_interface_out_bytes_total Observed physical TCP/UDP bytes sent per kernel route lookup interface (partial transport coverage).\n\
             # TYPE surge_interface_out_bytes_total counter\n"
        } else {
            "# HELP surge_interface_in_bytes_total Observed physical TCP/UDP bytes received per verified interface (partial transport coverage).\n\
             # TYPE surge_interface_in_bytes_total counter\n\
             # HELP surge_interface_out_bytes_total Observed physical TCP/UDP bytes sent per last outbound interface (partial transport coverage).\n\
             # TYPE surge_interface_out_bytes_total counter\n"
        });
        for (interface, traffic) in &interface_traffic.interfaces {
            let label = prometheus_label(interface);
            let _ = writeln!(
                output,
                "surge_interface_in_bytes_total{{interface=\"{label}\"}} {}",
                traffic.received_bytes
            );
            let _ = writeln!(
                output,
                "surge_interface_out_bytes_total{{interface=\"{label}\"}} {}",
                traffic.sent_bytes
            );
        }
        let _ = writeln!(
            output,
            "# HELP spike_tcp_interface_unattributed_in_bytes_total Observed physical TCP receive bytes without a verified interface or admitted label.\n\
             # TYPE spike_tcp_interface_unattributed_in_bytes_total counter\n\
             spike_tcp_interface_unattributed_in_bytes_total {}\n\
             # HELP spike_tcp_interface_unattributed_out_bytes_total Observed physical TCP send bytes without a verified interface or admitted label.\n\
             # TYPE spike_tcp_interface_unattributed_out_bytes_total counter\n\
             spike_tcp_interface_unattributed_out_bytes_total {}",
            interface_traffic.unattributed.received_bytes,
            interface_traffic.unattributed.sent_bytes,
        );
        let _ = writeln!(
            output,
            "# HELP spike_udp_interface_unattributed_in_bytes_total Observed physical UDP receive bytes without a verified interface or admitted label.\n\
             # TYPE spike_udp_interface_unattributed_in_bytes_total counter\n\
             spike_udp_interface_unattributed_in_bytes_total {}\n\
             # HELP spike_udp_interface_unattributed_out_bytes_total Observed physical UDP send bytes without a verified interface or admitted label.\n\
             # TYPE spike_udp_interface_unattributed_out_bytes_total counter\n\
             spike_udp_interface_unattributed_out_bytes_total {}",
            interface_traffic.udp_unattributed.received_bytes,
            interface_traffic.udp_unattributed.sent_bytes,
        );
    }
    output
}

fn prometheus_label(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('\n', "\\n")
        .replace('"', "\\\"")
}

fn prometheus_metrics(metrics: &crate::runtime::ControlMetrics) -> String {
    let mut output = format!(
        concat!(
            "# HELP spike_build_info Spike build information.\n",
            "# TYPE spike_build_info gauge\n",
            "spike_build_info{{version=\"{}\"}} 1\n",
            "# HELP spike_runtime_uptime_seconds Seconds since the runtime control plane started.\n",
            "# TYPE spike_runtime_uptime_seconds gauge\n",
            "spike_runtime_uptime_seconds {}\n",
            "# HELP spike_runtime_started_at_seconds Unix timestamp when the runtime control plane started.\n",
            "# TYPE spike_runtime_started_at_seconds gauge\n",
            "spike_runtime_started_at_seconds {}\n",
            "# HELP spike_runtime_revision Active runtime snapshot revision.\n",
            "# TYPE spike_runtime_revision gauge\n",
            "spike_runtime_revision {}\n",
            "# HELP spike_connections_active Current live data-plane connections.\n",
            "# TYPE spike_connections_active gauge\n",
            "spike_connections_active {}\n",
            "# HELP spike_connections_started_total Data-plane connections started.\n",
            "# TYPE spike_connections_started_total counter\n",
            "spike_connections_started_total {}\n",
            "# HELP spike_connections_finished_total Data-plane connections finished.\n",
            "# TYPE spike_connections_finished_total counter\n",
            "spike_connections_finished_total {}\n",
            "# HELP spike_connections_succeeded_total Successful data-plane connections.\n",
            "# TYPE spike_connections_succeeded_total counter\n",
            "spike_connections_succeeded_total {}\n",
            "# HELP spike_connections_failed_total Failed data-plane connections.\n",
            "# TYPE spike_connections_failed_total counter\n",
            "spike_connections_failed_total {}\n",
            "# HELP spike_connections_idle_timeouts_total Data-plane connections closed after the configured idle timeout.\n",
            "# TYPE spike_connections_idle_timeouts_total counter\n",
            "spike_connections_idle_timeouts_total {}\n",
            "# HELP spike_connection_kill_requests_total Accepted connection cancellation requests.\n",
            "# TYPE spike_connection_kill_requests_total counter\n",
            "spike_connection_kill_requests_total {}\n",
            "# HELP spike_traffic_upload_bytes_total Bytes received from data-plane clients.\n",
            "# TYPE spike_traffic_upload_bytes_total counter\n",
            "spike_traffic_upload_bytes_total {}\n",
            "# HELP spike_traffic_download_bytes_total Bytes sent to data-plane clients.\n",
            "# TYPE spike_traffic_download_bytes_total counter\n",
            "spike_traffic_download_bytes_total {}\n",
            "# HELP spike_connections_active_upload_bytes Bytes received on live data-plane connections.\n",
            "# TYPE spike_connections_active_upload_bytes gauge\n",
            "spike_connections_active_upload_bytes {}\n",
            "# HELP spike_connections_active_download_bytes Bytes sent on live data-plane connections.\n",
            "# TYPE spike_connections_active_download_bytes gauge\n",
            "spike_connections_active_download_bytes {}\n",
            "# HELP spike_traffic_upload_bytes_per_second Process upload rate over the last sampling window.\n",
            "# TYPE spike_traffic_upload_bytes_per_second gauge\n",
            "spike_traffic_upload_bytes_per_second {}\n",
            "# HELP spike_traffic_download_bytes_per_second Process download rate over the last sampling window.\n",
            "# TYPE spike_traffic_download_bytes_per_second gauge\n",
            "spike_traffic_download_bytes_per_second {}\n",
            "# HELP spike_dns_cache_entries Current real-address DNS cache entries.\n",
            "# TYPE spike_dns_cache_entries gauge\n",
            "spike_dns_cache_entries {}\n",
            "# HELP spike_dns_cache_stale_entries Expired real-address DNS cache entries retained for optimistic refresh.\n",
            "# TYPE spike_dns_cache_stale_entries gauge\n",
            "spike_dns_cache_stale_entries {}\n",
            "# HELP spike_dns_refreshing_entries DNS names currently being refreshed.\n",
            "# TYPE spike_dns_refreshing_entries gauge\n",
            "spike_dns_refreshing_entries {}\n",
            "# HELP spike_dns_refresh_successes_total Successful optimistic DNS cache refreshes.\n",
            "# TYPE spike_dns_refresh_successes_total counter\n",
            "spike_dns_refresh_successes_total {}\n",
            "# HELP spike_dns_refresh_failures_total Failed optimistic DNS cache refreshes that retained stale answers.\n",
            "# TYPE spike_dns_refresh_failures_total counter\n",
            "spike_dns_refresh_failures_total {}\n",
            "# HELP spike_dns_fake_ip_entries Current fake-IP mappings.\n",
            "# TYPE spike_dns_fake_ip_entries gauge\n",
            "spike_dns_fake_ip_entries {}\n",
            "# HELP spike_dns_real_ip_mappings Current client-scoped real-IP domain mappings.\n",
            "# TYPE spike_dns_real_ip_mappings gauge\n",
            "spike_dns_real_ip_mappings {}\n",
            "# HELP spike_control_events_sequence Latest runtime event sequence.\n",
            "# TYPE spike_control_events_sequence gauge\n",
            "spike_control_events_sequence {}\n",
            "# HELP spike_control_events_retained Runtime events retained in memory.\n",
            "# TYPE spike_control_events_retained gauge\n",
            "spike_control_events_retained {}\n",
            "# HELP spike_group_test_tasks Group test tasks retained by status.\n",
            "# TYPE spike_group_test_tasks gauge\n",
            "spike_group_test_tasks{{status=\"queued\"}} {}\n",
            "spike_group_test_tasks{{status=\"running\"}} {}\n",
            "spike_group_test_tasks{{status=\"completed\"}} {}\n",
            "spike_group_test_tasks{{status=\"cancelled\"}} {}\n",
            "spike_group_test_tasks{{status=\"failed\"}} {}\n",
            "# HELP spike_provider_refresh_enabled Whether remote provider refresh is configured.\n",
            "# TYPE spike_provider_refresh_enabled gauge\n",
            "spike_provider_refresh_enabled {}\n",
            "# HELP spike_provider_refreshing Whether a provider refresh is running.\n",
            "# TYPE spike_provider_refreshing gauge\n",
            "spike_provider_refreshing {}\n",
            "# HELP spike_provider_sources Configured remote provider sources.\n",
            "# TYPE spike_provider_sources gauge\n",
            "spike_provider_sources{{kind=\"policy\"}} {}\n",
            "spike_provider_sources{{kind=\"ruleset\"}} {}\n",
            "spike_provider_sources{{kind=\"include\"}} {}\n",
            "spike_provider_sources{{kind=\"script\"}} {}\n",
            "spike_provider_sources{{kind=\"map-local\"}} {}\n",
            "# HELP spike_provider_refresh_attempts_total Provider refresh attempts.\n",
            "# TYPE spike_provider_refresh_attempts_total counter\n",
            "spike_provider_refresh_attempts_total {}\n",
            "# HELP spike_provider_refresh_successes_total Successful provider refresh attempts.\n",
            "# TYPE spike_provider_refresh_successes_total counter\n",
            "spike_provider_refresh_successes_total {}\n",
            "# HELP spike_provider_refresh_failures_total Failed provider refresh attempts.\n",
            "# TYPE spike_provider_refresh_failures_total counter\n",
            "spike_provider_refresh_failures_total {}\n",
            "# HELP spike_provider_refresh_consecutive_failures Current provider refresh failure streak.\n",
            "# TYPE spike_provider_refresh_consecutive_failures gauge\n",
            "spike_provider_refresh_consecutive_failures {}\n",
        ),
        crate::VERSION,
        metrics.uptime_seconds,
        metrics.started_at_unix,
        metrics.revision,
        metrics.connections.live,
        metrics.connections.started_total,
        metrics.connections.finished_total,
        metrics.connections.succeeded_total,
        metrics.connections.failed_total,
        metrics.connections.idle_timeouts_total,
        metrics.connections.kill_requests_total,
        metrics.traffic.upload_bytes_total,
        metrics.traffic.download_bytes_total,
        metrics.traffic.active_upload_bytes,
        metrics.traffic.active_download_bytes,
        metrics.traffic.upload_bytes_per_second,
        metrics.traffic.download_bytes_per_second,
        metrics.dns.cache_entries,
        metrics.dns.stale_cache_entries,
        metrics.dns.refreshing_entries,
        metrics.dns.refresh_successes_total,
        metrics.dns.refresh_failures_total,
        metrics.dns.fake_ip_entries,
        metrics.dns.real_ip_mappings,
        metrics.events.sequence,
        metrics.events.retained,
        metrics.group_tests.queued,
        metrics.group_tests.running,
        metrics.group_tests.completed,
        metrics.group_tests.cancelled,
        metrics.group_tests.failed,
        u8::from(metrics.provider_refresh.enabled),
        u8::from(metrics.provider_refresh.refreshing),
        metrics.provider_refresh.policy_providers,
        metrics.provider_refresh.ruleset_providers,
        metrics.provider_refresh.include_providers,
        metrics.provider_refresh.script_providers,
        metrics.provider_refresh.map_local_providers,
        metrics.provider_refresh.attempts_total,
        metrics.provider_refresh.successes_total,
        metrics.provider_refresh.failures_total,
        metrics.provider_refresh.consecutive_failures,
    );
    use std::fmt::Write as _;
    let retransmissions = &metrics.smart_tcp_retransmissions;
    let _ = writeln!(
        output,
        concat!(
            "# HELP spike_smart_tcp_retransmission_samples_total Native TCP counter samples used by smart scoring.\n",
            "# TYPE spike_smart_tcp_retransmission_samples_total counter\n",
            "spike_smart_tcp_retransmission_samples_total {}\n",
            "# HELP spike_smart_tcp_retransmitted_segments_total Retransmitted TCP segments observed by smart scoring.\n",
            "# TYPE spike_smart_tcp_retransmitted_segments_total counter\n",
            "spike_smart_tcp_retransmitted_segments_total {}\n",
            "# HELP spike_smart_tcp_segments_out_total Outbound TCP segments covered by smart retransmission samples.\n",
            "# TYPE spike_smart_tcp_segments_out_total counter\n",
            "spike_smart_tcp_segments_out_total {}\n",
            "# HELP spike_smart_tcp_retransmission_unavailable_total Smart connections without a native TCP counter sample.\n",
            "# TYPE spike_smart_tcp_retransmission_unavailable_total counter\n",
            "spike_smart_tcp_retransmission_unavailable_total{{reason=\"unsupported_platform\"}} {}\n",
            "spike_smart_tcp_retransmission_unavailable_total{{reason=\"unsupported_transport\"}} {}\n",
            "spike_smart_tcp_retransmission_unavailable_total{{reason=\"sampling_error\"}} {}",
        ),
        retransmissions.samples_total,
        retransmissions.retransmitted_segments_total,
        retransmissions.segments_out_total,
        retransmissions.unsupported_platform_total,
        retransmissions.unsupported_transport_total,
        retransmissions.sampling_errors_total,
    );
    append_prometheus_histogram(
        &mut output,
        "spike_outbound_connect_duration_seconds",
        "Completed top-level outbound dial latency; successes and failures are included.",
        &metrics.latency.outbound_connect,
    );
    append_prometheus_histogram(
        &mut output,
        "spike_first_remote_byte_duration_seconds",
        "Latency from connection tracking start to the first remote payload byte.",
        &metrics.latency.first_remote_byte,
    );
    append_prometheus_histogram(
        &mut output,
        "spike_group_probe_duration_seconds",
        "Completed group probe latency; successes, failures, and timeouts are included.",
        &metrics.latency.group_probe,
    );
    append_session_pool_metrics(&mut output, &metrics.session_pools);
    append_policy_traffic_metrics(&mut output, &metrics.policy_traffic_totals);
    append_ip_rewrite_metrics(&mut output, &metrics.ip_rewrite);
    output
}

fn append_ip_rewrite_metrics(
    output: &mut String,
    metrics: &crate::runtime::ControlIpRewriteMetrics,
) {
    use std::fmt::Write as _;
    output.push_str(
        "# HELP spike_ip_rewrite_packets_total Matched TUN ingress packets since engine start.\n\
         # TYPE spike_ip_rewrite_packets_total counter\n\
         # HELP spike_ip_rewrite_response_drops_total IP rewrite replies dropped because the egress queue is full.\n\
         # TYPE spike_ip_rewrite_response_drops_total counter\n",
    );
    for (action, count) in [
        ("reflect", metrics.reflect_packets_total),
        ("reject", metrics.reject_packets_total),
        ("drop", metrics.drop_packets_total),
    ] {
        let _ = writeln!(
            output,
            "spike_ip_rewrite_packets_total{{action=\"{action}\"}} {count}"
        );
    }
    let _ = writeln!(
        output,
        "spike_ip_rewrite_response_drops_total {}",
        metrics.response_drops_total
    );
}

fn append_policy_traffic_metrics(
    output: &mut String,
    policies: &[crate::runtime::ControlTrafficRank],
) {
    use std::fmt::Write as _;
    output.push_str(
        "# HELP spike_policy_upload_bytes_total Bytes received from clients per entry policy since engine start.\n\
         # TYPE spike_policy_upload_bytes_total counter\n\
         # HELP spike_policy_download_bytes_total Bytes sent to clients per entry policy since engine start.\n\
         # TYPE spike_policy_download_bytes_total counter\n",
    );
    for policy in policies {
        let label = prometheus_label(&policy.label);
        let _ = writeln!(
            output,
            "spike_policy_upload_bytes_total{{policy=\"{label}\"}} {}",
            policy.upload_bytes
        );
        let _ = writeln!(
            output,
            "spike_policy_download_bytes_total{{policy=\"{label}\"}} {}",
            policy.download_bytes
        );
    }
}

fn append_session_pool_metrics(
    output: &mut String,
    pools: &[crate::runtime::ControlSessionPoolMetrics],
) {
    use std::fmt::Write as _;

    output.push_str(
        "# HELP spike_session_pool_keys Current session pool routing keys.\n\
         # TYPE spike_session_pool_keys gauge\n\
         # HELP spike_session_pool_sessions Current physical sessions retained by a pool.\n\
         # TYPE spike_session_pool_sessions gauge\n\
         # HELP spike_session_pool_active Current sessions with active logical work.\n\
         # TYPE spike_session_pool_active gauge\n\
         # HELP spike_session_pool_capacity_keys Maximum routing keys retained by a pool.\n\
         # TYPE spike_session_pool_capacity_keys gauge\n\
         # HELP spike_session_pool_capacity_sessions_per_key Maximum physical sessions retained per key.\n\
         # TYPE spike_session_pool_capacity_sessions_per_key gauge\n\
         # HELP spike_session_pool_events_total Session pool lifecycle events.\n\
         # TYPE spike_session_pool_events_total counter\n",
    );
    for pool in pools {
        let name = &pool.name;
        let _ = writeln!(
            output,
            "spike_session_pool_keys{{pool=\"{name}\"}} {}",
            pool.keys
        );
        let _ = writeln!(
            output,
            "spike_session_pool_sessions{{pool=\"{name}\"}} {}",
            pool.sessions
        );
        if let Some(active) = pool.active {
            let _ = writeln!(
                output,
                "spike_session_pool_active{{pool=\"{name}\"}} {active}"
            );
        }
        let _ = writeln!(
            output,
            "spike_session_pool_capacity_keys{{pool=\"{name}\"}} {}",
            pool.max_keys
        );
        let _ = writeln!(
            output,
            "spike_session_pool_capacity_sessions_per_key{{pool=\"{name}\"}} {}",
            pool.max_sessions_per_key
        );
        for (event, value) in [
            ("reuse", pool.reuses_total),
            ("miss", pool.misses_total),
            ("created", pool.created_total),
            ("rebuild", pool.rebuilds_total),
            ("eviction", pool.evictions_total),
            ("failure", pool.failures_total),
        ] {
            let _ = writeln!(
                output,
                "spike_session_pool_events_total{{pool=\"{name}\",event=\"{event}\"}} {value}"
            );
        }
        if let Some(reason) = &pool.last_failure {
            let _ = writeln!(
                output,
                "spike_session_pool_last_failure{{pool=\"{name}\",reason=\"{reason}\"}} 1"
            );
        }
    }
}

fn append_prometheus_histogram(
    output: &mut String,
    name: &str,
    help: &str,
    histogram: &crate::runtime::ControlLatencyHistogram,
) {
    use std::fmt::Write as _;

    let _ = writeln!(output, "# HELP {name} {help}");
    let _ = writeln!(output, "# TYPE {name} histogram");
    for bucket in &histogram.buckets {
        let seconds = bucket.upper_bound_ms as f64 / 1_000.0;
        let _ = writeln!(output, "{name}_bucket{{le=\"{seconds}\"}} {}", bucket.count);
    }
    let _ = writeln!(output, "{name}_bucket{{le=\"+Inf\"}} {}", histogram.count);
    let _ = writeln!(output, "{name}_count {}", histogram.count);
    let _ = writeln!(
        output,
        "{name}_sum {}",
        histogram.sum_microseconds as f64 / 1_000_000.0
    );
}

#[cfg(test)]
use scheduler::{GROUP_RUNTIME_PERSIST_INTERVAL, group_runtime_persist_due};

use crate::runtime::http_api::{
    MAX_CONTROL_BODY_BYTES, control_error_value, http_api_param, normalize_surge_http_api_route,
    parse_http_api_query, parse_spike_outbound_mode, spike_outbound_mode, split_http_api_path,
};
pub use api::serve_control_api;
#[cfg(unix)]
pub use api::serve_control_api_unix;
pub use dashboard::DashboardAssets;
pub(crate) use scheduler::{
    run_group_runtime_scheduler, run_managed_profile_scheduler, run_provider_refresh_scheduler,
    run_script_scheduler,
};

use crate::profile::ParseOptions;
use crate::runtime::capture::gateway::GatewayRuntimeConfig;
use crate::runtime::capture::linux_tproxy::LinuxTproxyManager;
use crate::runtime::capture::route_manager::TunRouteManager;
use crate::runtime::group_test_tasks::GroupTestTaskManager;
use crate::runtime::listen::{ListenPlan, ListenerOverrides, ListenerSecurityConfig};
use crate::runtime::observability::events::RuntimeEventLog;
use crate::runtime::observability::readiness::{ComponentCounts, RuntimePhase, RuntimeReadiness};
use crate::runtime::provider::managed_profile::{
    ManagedProfileCandidate, managed_rollback_path, remove_stale_managed_candidates,
};
use crate::runtime::provider::refresh::{
    ExternalProvider, ProviderRefreshPlan, ProviderRefreshState, list_external_providers,
};
use crate::runtime::snapshot::{
    RuntimeSnapshot, RuntimeStores, SnapshotLoadOptions, apply_group_selections,
    load_snapshot_at_revision, log_selection_warning_entries,
};
use crate::runtime::stats::ConnectionLog;
use crate::runtime::throughput_tasks::ThroughputTaskManager;
use anyhow::{Context, Result, anyhow, bail, ensure};
use arc_swap::{ArcSwap, ArcSwapOption};
use axum::body::{Body, Bytes};
use axum::extract::{Path as AxumPath, RawQuery, Request, State};
use axum::http::Method;
use axum::http::header::{AUTHORIZATION, CONNECTION, CONTENT_TYPE, WWW_AUTHENTICATE};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router as AxumRouter};
use futures_util::stream::{self, StreamExt};
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::AsyncWriteExt;
use tokio::sync::Semaphore;
use tower::ServiceExt;
use tower_http::cors::{Any, CorsLayer};
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::timeout::RequestBodyTimeoutLayer;
use tracing::{info, warn};

pub const PROVIDER_REFRESH_CONCURRENCY: usize = 10;
const MAX_PROVIDER_REFRESH_TASKS: usize = 32;

fn unix_time_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| u64::try_from(duration.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

test_support_fields! {
    pub struct TransparentControl {
        routes: Option<Arc<StdMutex<TunRouteManager>>>,
        tproxy: Option<Arc<StdMutex<LinuxTproxyManager>>>,
        gateway_config: ArcSwapOption<GatewayRuntimeConfig>,
        gateway_error: StdMutex<Option<String>>,
        capture_ipv6_enabled: Option<bool>,
        reload_config: ReloadRuntimeConfig,
    }
}

async fn run_blocking_manager<T, F>(
    manager: Arc<StdMutex<T>>,
    manager_name: &'static str,
    operation: F,
) -> Result<()>
where
    T: Send + 'static,
    F: FnOnce(&mut T) -> Result<()> + Send + 'static,
{
    tokio::task::spawn_blocking(move || {
        let mut manager = manager
            .lock()
            .map_err(|_| anyhow::anyhow!("{manager_name} lock is poisoned"))?;
        operation(&mut manager)
    })
    .await
    .with_context(|| format!("{manager_name} blocking task failed"))?
}

test_support_fields! {
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct StartupSettings {
        data_listeners: Vec<String>,
        mtproto_listener: Option<String>,
        port_forwarding: Vec<crate::profile::PortForwardingConfig>,
        control_tcp: Option<String>,
        control_auth: Option<blake3::Hash>,
        control_tls: Option<blake3::Hash>,
        control_dashboard: bool,
        wifi_http_auth: Option<blake3::Hash>,
        http_listener_auth: Vec<(std::net::SocketAddr, blake3::Hash)>,
    }
}

impl StartupSettings {
    fn from_profile(
        plan: &ListenPlan,
        profile: &crate::profile::Profile,
        mtproto_port: Option<u16>,
    ) -> Result<Self> {
        let mut data_listeners: Vec<_> = plan
            .data_addrs()
            .into_iter()
            .map(|(address, kind)| format!("{kind}://{address}"))
            .collect();
        data_listeners.sort();
        let mut http_listener_auth: Vec<_> = plan
            .http_credentials()
            .into_iter()
            .map(|(address, credential)| (address, blake3::hash(credential.as_bytes())))
            .collect();
        http_listener_auth.sort_by_key(|(address, _)| *address);
        let control_tcp = if plan.api_enabled() {
            Some(
                plan.api_addr()
                    .context("candidate control API listen address is invalid")?
                    .to_string(),
            )
        } else {
            None
        };
        let mtproto_listener =
            match crate::runtime::inbound::mtproto::MtprotoConfig::from_profile_with_port(
                profile,
                mtproto_port,
            )? {
                Some(config) => Some(config.listen_addr()?.to_string()),
                None => None,
            };
        let port_forwarding = crate::profile::parse_port_forwarding(profile)?;
        let control_tls = plan
            .api_addr()
            .filter(|_| plan.api_tls)
            .map(|address| {
                crate::runtime::snapshot::control_tls::control_tls_fingerprint(profile, address)
            })
            .transpose()?;
        Ok(Self {
            data_listeners,
            http_listener_auth,
            mtproto_listener,
            port_forwarding,
            control_tcp,
            control_auth: plan
                .api_password
                .as_deref()
                .map(|password| blake3::hash(password.as_bytes())),
            control_tls,
            control_dashboard: plan.api_web_dashboard,
            wifi_http_auth: plan.wifi_http_auth.as_ref().map(|(username, password)| {
                let mut hasher = blake3::Hasher::new();
                hasher.update(username.as_bytes());
                hasher.update(&[0]);
                hasher.update(password.as_bytes());
                hasher.finalize()
            }),
        })
    }
}

test_support_fields! {
    pub struct ReloadRuntimeConfig {
        effective: crate::runtime::EffectiveConfigOptions,
        disable_skip_proxy: bool,
        transparent_hijack_port: Option<u16>,
        startup: StdMutex<StartupSettings>,
        candidate_listener_security: ListenerSecurityConfig,
        active_listener_security: ListenerSecurityConfig,
    }
}

impl ReloadRuntimeConfig {
    /// CLI and environment overrides applied to every reload.
    #[doc(hidden)]
    pub fn effective(&self) -> &crate::runtime::EffectiveConfigOptions {
        &self.effective
    }

    #[doc(hidden)]
    pub fn disable_skip_proxy(&self) -> bool {
        self.disable_skip_proxy
    }

    #[doc(hidden)]
    pub fn transparent_hijack_port(&self) -> Option<u16> {
        self.transparent_hijack_port
    }

    /// Listener security used to validate candidate profiles.
    #[doc(hidden)]
    pub fn candidate_listener_security(&self) -> &ListenerSecurityConfig {
        &self.candidate_listener_security
    }

    /// Listener security of the running process.
    #[doc(hidden)]
    pub fn active_listener_security(&self) -> &ListenerSecurityConfig {
        &self.active_listener_security
    }

    test_support_fn! {
        pub(crate) fn new(
            plan: &ListenPlan,
            profile: &crate::profile::Profile,
            effective: crate::runtime::EffectiveConfigOptions,
            disable_skip_proxy: bool,
            transparent_hijack_port: Option<u16>,
        ) -> Result<Self> {
            let candidate_listener_security = ListenerSecurityConfig::new(
                ListenerOverrides {
                    host: effective.listen.clone(),
                    mixed_port: effective.mixed_port,
                    disable_default_mixed_listener: effective.disable_default_mixed_listener,
                    http_port: effective.http_port,
                    socks_port: effective.socks_port,
                    api_port: effective.api_port,
                    api_host: effective.api_listen.clone(),
                    api_token: effective.api_token.clone(),
                    disable_control_listener: effective.disable_control_listener,
                    control_socket: effective.control_socket,
                    disable_control_web_dashboard: effective.disable_control_web_dashboard,
                    disable_control_tls: effective.disable_control_tls,
                    wifi_access: effective.wifi_access,
                    wifi_http_port: effective.wifi_http_port,
                    wifi_socks_port: effective.wifi_socks_port,
                },
                effective.proxy_auth.is_some(),
            );
            let active_listener_security = ListenerSecurityConfig::for_active_plan(
                plan.clone(),
                effective.proxy_auth.is_some(),
            );
            Ok(Self {
                startup: StdMutex::new(StartupSettings::from_profile(
                    plan,
                    profile,
                    effective.mtproto_port,
                )?),
                effective,
                disable_skip_proxy,
                transparent_hijack_port,
                candidate_listener_security,
                active_listener_security,
            })
        }
    }

    fn candidate_startup(&self, profile: &crate::profile::Profile) -> Result<StartupSettings> {
        StartupSettings::from_profile(
            &self.candidate_listener_security.plan(profile),
            profile,
            self.effective.mtproto_port,
        )
    }

    fn apply_hot_listeners(&self, next: &StartupSettings) {
        let mut startup = self
            .startup
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        startup.data_listeners = next.data_listeners.clone();
        startup.mtproto_listener = next.mtproto_listener.clone();
        startup.port_forwarding = next.port_forwarding.clone();
    }
}

impl TransparentControl {
    test_support_fn! {
        pub(crate) fn new(
            routes: Option<Arc<StdMutex<TunRouteManager>>>,
            tproxy: Option<Arc<StdMutex<LinuxTproxyManager>>>,
            gateway_config: Option<GatewayRuntimeConfig>,
            reload_config: ReloadRuntimeConfig,
        ) -> Self {
            Self {
                routes,
                tproxy,
                gateway_config: ArcSwapOption::from(gateway_config.map(Arc::new)),
                gateway_error: StdMutex::new(None),
                capture_ipv6_enabled: None,
                reload_config,
            }
        }
    }

    pub(crate) fn with_capture_ipv6(mut self, enabled: Option<bool>) -> Self {
        self.capture_ipv6_enabled = enabled;
        self
    }

    fn gateway_config(&self) -> Option<Arc<GatewayRuntimeConfig>> {
        self.gateway_config.load_full()
    }
}

test_support_fields! {
    /// Runtime handles a control plane is assembled from.
    pub struct ControlPlaneParts {
        pub(crate) state: Arc<ArcSwap<RuntimeSnapshot>>,
        pub(crate) conn_log: Arc<ConnectionLog>,
        pub(crate) directories: crate::runtime::RuntimeDirectories,
        pub(crate) stores: RuntimeStores,
        pub(crate) events: Arc<RuntimeEventLog>,
        pub(crate) transparent: TransparentControl,
        pub(crate) readiness: Arc<RuntimeReadiness>,
        pub(crate) listeners: crate::runtime::live_listeners::LiveListenerSet,
        pub(crate) log_filter: tracing_subscriber::reload::Handle<
            tracing_subscriber::EnvFilter,
            tracing_subscriber::Registry,
        >,
        pub(crate) profile_log_reload: bool,
        pub(crate) stop_token: tokio_util::sync::CancellationToken,
        pub(crate) embedded_host: bool,
    }
}

test_support_fields! {
    /// Handle shared by accept loops and control API.
    pub struct ControlPlane {
        pub(crate) state: Arc<ArcSwap<RuntimeSnapshot>>,
        pub(crate) conn_log: Arc<ConnectionLog>,
        pub(crate) profile_path: PathBuf,
        active_profile: StdMutex<PathBuf>,
        directories: crate::runtime::RuntimeDirectories,
        bundled_geodata: crate::runtime::BundledGeodata,
        stores: ArcSwap<RuntimeStores>,
        events: Arc<RuntimeEventLog>,
        group_tests: Arc<GroupTestTaskManager>,
        extensions: extensions::ControlExtensions,
        throughput_tests: Arc<ThroughputTaskManager>,
        started_at: Instant,
        started_at_unix: u64,
        provider_refresh_state: ProviderRefreshState,
        provider_items: crate::runtime::provider::refresh::ProviderItemStates,
        provider_refresh_notify: tokio::sync::Notify,
        resource_resume_notify: tokio::sync::Notify,
        provider_refresh_engine: plane::resource_refresh::RefreshEngine,
        provider_refresh_tasks: StdMutex<BTreeMap<u64, crate::runtime::ControlProviderRefreshTask>>,
        provider_refresh_task_ids: AtomicU64,
        module_updates: module_tasks::ModuleUpdates,
        security_bans: StdMutex<security_ban::SecurityBanTracker>,
        reload_lock: tokio::sync::Mutex<()>,
        outbound_lock: tokio::sync::Mutex<()>,
        selection_lock: tokio::sync::Mutex<()>,
        device_lock: tokio::sync::Mutex<()>,
        transparent: TransparentControl,
        readiness: Arc<RuntimeReadiness>,
        pub(crate) listeners: tokio::sync::Mutex<crate::runtime::live_listeners::LiveListenerSet>,
        log_filter: tracing_subscriber::reload::Handle<
            tracing_subscriber::EnvFilter,
            tracing_subscriber::Registry,
        >,
        profile_log_reload: bool,
        network_change_events: AtomicU64,
        host_network_provided: AtomicBool,
        editor_network: editor_network::EditorNetworkTracker,
        last_network_change: StdMutex<Option<(u64, String)>>,
        script_control_plane: StdMutex<Option<Weak<ControlPlane>>>,
        script_event_sender: tokio::sync::mpsc::Sender<crate::runtime::snapshot::ScriptEvent>,
        script_event_receiver:
            StdMutex<Option<tokio::sync::mpsc::Receiver<crate::runtime::snapshot::ScriptEvent>>>,
        managed_notify: tokio::sync::Notify,
        stop_requested: AtomicBool,
        stop_token: tokio_util::sync::CancellationToken,
        embedded_host: bool,
        host_features: StdMutex<Option<HostFeatureStates>>,
        host_feature_requests:
            StdMutex<BTreeMap<u64, tokio::sync::oneshot::Sender<Result<bool, String>>>>,
        host_feature_request_ids: AtomicU64,
        metered: Arc<crate::runtime::metered::MeteredMode>,
    }
}

#[derive(Clone, Copy)]
struct HostFeatureStates {
    system_proxy: bool,
    enhanced_mode: bool,
    helper_ready: bool,
}

struct PendingHostFeatureRequest<'a> {
    id: u64,
    requests: &'a StdMutex<BTreeMap<u64, tokio::sync::oneshot::Sender<Result<bool, String>>>>,
}

impl Drop for PendingHostFeatureRequest<'_> {
    fn drop(&mut self) {
        self.requests
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .remove(&self.id);
    }
}

pub enum TemporaryRuleChange {
    Add(String),
    Replace(u64, String),
    Remove(u64),
    Clear,
}

fn control_latency_histogram(
    snapshot: crate::runtime::stats::LatencyHistogramSnapshot,
) -> crate::runtime::ControlLatencyHistogram {
    crate::runtime::ControlLatencyHistogram {
        buckets: crate::runtime::stats::LATENCY_BUCKETS_MS
            .into_iter()
            .zip(snapshot.buckets)
            .map(
                |(upper_bound_ms, count)| crate::runtime::ControlLatencyBucket {
                    upper_bound_ms,
                    count,
                },
            )
            .collect(),
        count: snapshot.count,
        sum_microseconds: snapshot.sum_microseconds,
    }
}

pub use crate::runtime::user_error::{ProviderRefreshRequestError, ProviderRefreshTaskNotFound};

fn bounded_provider_refresh_error(error: &ProviderRefreshRequestError) -> String {
    let detail = match error {
        ProviderRefreshRequestError::Failed(error) => format!("{error:#}"),
        other => other.to_string(),
    };
    detail.chars().take(512).collect()
}

fn control_provider_from_external(
    provider: ExternalProvider,
    state: crate::runtime::provider::refresh::ProviderItemState,
) -> crate::runtime::ControlProvider {
    let availability = provider.availability();
    let freshness = provider.freshness();
    let refreshing = state.refreshing;
    let status = if refreshing {
        "refreshing".into()
    } else {
        provider.status
    };
    crate::runtime::ControlProvider {
        id: provider.id,
        type_name: provider.type_name,
        source: control_provider_source(provider.source),
        source_kind: provider.source_kind,
        ruleset_types: provider.ruleset_types,
        references: provider.references,
        group: provider.group,
        status,
        availability: Some(availability),
        freshness: Some(freshness),
        refreshing,
        refresh_state: state.refresh_state,
        last_successful_activation_unix_ms: state.last_successful_activation_unix_ms,
        last_updated_unix: provider.last_updated_unix,
        update_interval_seconds: provider.update_interval_seconds,
        content_path: provider
            .content_path
            .map(|path| path.to_string_lossy().into_owned()),
        last_refresh_attempt_unix: state.last_attempt_unix,
        last_refresh_error: state.last_error,
    }
}

fn control_provider_source(source: String) -> String {
    source
}

fn readiness_report(
    revision: u64,
    runtime: crate::runtime::observability::readiness::RuntimeReadinessSnapshot,
    providers: &crate::runtime::ControlProviders,
) -> crate::runtime::ControlReadiness {
    use crate::runtime::ControlReadinessStatus::{Degraded, NotReady, Ready};

    let mut checks = Vec::with_capacity(5);
    let snapshot_ready = revision > 0;
    checks.push(crate::runtime::ControlReadinessCheck {
        name: "snapshot".into(),
        status: if snapshot_ready { Ready } else { NotReady },
        reason: if snapshot_ready {
            "active_snapshot"
        } else {
            "snapshot_unavailable"
        }
        .into(),
        expected: Some(1),
        active: Some(usize::from(snapshot_ready)),
    });

    let (runtime_status, runtime_reason) = match runtime.phase {
        RuntimePhase::Starting => (NotReady, "runtime_starting"),
        RuntimePhase::Serving => (Ready, "runtime_serving"),
        RuntimePhase::ShuttingDown => (NotReady, "runtime_shutting_down"),
    };
    checks.push(crate::runtime::ControlReadinessCheck {
        name: "runtime".into(),
        status: runtime_status,
        reason: runtime_reason.into(),
        expected: None,
        active: None,
    });
    checks.push(component_readiness_check("listeners", runtime.listeners));
    checks.push(component_readiness_check("capture", runtime.capture));

    checks.push(provider_health::check(providers));

    let ok = checks.iter().all(|check| check.status != NotReady);
    let status = if !ok {
        NotReady
    } else if checks.iter().any(|check| check.status == Degraded) {
        Degraded
    } else {
        Ready
    };
    crate::runtime::ControlReadiness {
        schema_version: crate::runtime::CONTROL_READINESS_SCHEMA_VERSION,
        ok,
        status,
        revision: snapshot_ready.then_some(revision),
        checks,
    }
}

fn component_readiness_check(
    name: &'static str,
    counts: ComponentCounts,
) -> crate::runtime::ControlReadinessCheck {
    use crate::runtime::ControlReadinessStatus::{NotReady, Ready};

    let (status, reason) = if counts.expected == 0 {
        (Ready, format!("{name}_not_configured"))
    } else if counts.active == counts.expected {
        (Ready, format!("all_expected_{name}_active"))
    } else {
        (NotReady, format!("expected_{name}_inactive"))
    };
    crate::runtime::ControlReadinessCheck {
        name: name.into(),
        status,
        reason,
        expected: Some(counts.expected),
        active: Some(counts.active),
    }
}

impl ControlPlane {
    /// Explicit update of the active managed profile; returns the new revision.
    pub async fn update_managed_profile_if_profile_matches(
        &self,
        expected: Option<&Path>,
    ) -> Result<u64> {
        ensure!(
            expected.is_none_or(|path| self.active_profile_path() == path),
            "Active configuration changed; retry the operation"
        );
        ensure!(
            self.refresh_managed_profile(true).await?,
            "active profile is not managed"
        );
        Ok(self.current().revision)
    }

    /// Downloads a profile through the active policy without caching it; the
    /// native client installs the returned plan without overwriting files.
    pub async fn plan_profile_url_install(
        &self,
        url: &str,
        directory: &Path,
    ) -> Result<crate::runtime::profile_import::ProfileImportPlan> {
        crate::profile::ManagedConfig::parse(url)
            .context("profile URL must use HTTPS or loopback HTTP")?;
        ensure!(directory.is_dir(), "profile folder is unavailable");
        let snap = self.state.load_full();
        let fetch_policy = crate::runtime::snapshot::active_remote_fetch_policy(
            Arc::clone(&snap.router),
            Arc::clone(&snap.engine),
            Arc::clone(&snap.geoip),
        );
        let (text, _) = crate::runtime::provider::remote_cache::load_text_with_policy(
            url,
            directory,
            "profile-install",
            "profile",
            Duration::ZERO,
            &crate::runtime::provider::remote_cache::RemoteCacheOptions {
                cache_dir: self.directories.cache_dir.clone(),
                cache_writes: false,
                force_refresh: true,
                redact_resource_urls: true,
                ..crate::runtime::provider::remote_cache::RemoteCacheOptions::default()
            },
            &fetch_policy,
        )
        .await?;
        crate::runtime::profile_import::plan_downloaded_profile(url, &text, directory)
    }

    /// Downloads the remote includes of an installed profile through the
    /// active policy and publishes them with the existing cache entries, so an
    /// imported profile can be inspected and edited before it is activated.
    pub async fn prefetch_profile_includes(&self, path: &Path) -> Result<bool> {
        ensure!(
            path.is_absolute()
                && path
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("conf"))
                && path.is_file(),
            "profile is unavailable"
        );
        let options = crate::runtime::profile_import::installed_profile_options();
        if !crate::runtime::provider::remote_include::has_remote_includes(path, &options)
            .map_err(|_| anyhow!("profile is invalid"))?
        {
            return Ok(false);
        }
        let snap = self.state.load_full();
        let generation = Arc::new(
            crate::runtime::provider::cache_generation::CacheGeneration::begin(
                &self.directories.cache_dir,
            )
            .await?,
        );
        let mut policy = crate::runtime::snapshot::active_remote_fetch_policy(
            Arc::clone(&snap.router),
            Arc::clone(&snap.engine),
            Arc::clone(&snap.geoip),
        );
        policy.require_cache_writes = true;
        policy.pinned_cache = true;
        policy.cache_generation = Some(Arc::clone(&generation));
        let installed = self.directories.state_dir.join("modules");
        // Loader errors can contain include URLs, which may carry credentials.
        crate::runtime::provider::remote_include::load_profile_documents(
            path,
            &options,
            crate::runtime::provider::remote_include::RemoteLoadOptions {
                installed_dir: Some(installed.as_path()),
                ..crate::runtime::provider::remote_include::RemoteLoadOptions::new(
                    generation.directory(),
                    &policy,
                )
            },
        )
        .await
        .map_err(|_| {
            anyhow!("Remote includes could not be downloaded; activate the profile to retry")
        })?;
        let prepared = Arc::clone(&generation);
        tokio::task::spawn_blocking(move || {
            prepared.verify_source()?;
            prepared.prepare_commit()
        })
        .await??;
        generation.commit()?;
        Ok(true)
    }

    test_support_fn! {
        pub(crate) async fn refresh_managed_profile(&self, force: bool) -> Result<bool> {
            let snap = self.state.load_full();
            let Some(managed) = crate::profile::ManagedConfig::from_profile(&snap.profile)? else {
                return Ok(false);
            };
            let source_revision = snap.revision;
            let dest = snap.profile_path.clone();
            let base_dir = dest
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .to_path_buf();
            let fetch_policy = crate::runtime::snapshot::active_remote_fetch_policy(
                Arc::clone(&snap.router),
                Arc::clone(&snap.engine),
                Arc::clone(&snap.geoip),
            );
            let (text, _) = crate::runtime::provider::remote_cache::load_text_with_policy(
                &managed.url,
                &base_dir,
                "managed-profile",
                "managed-profile",
                managed.interval,
                &crate::runtime::provider::remote_cache::RemoteCacheOptions {
                    cache_dir: self.directories.cache_dir.clone(),
                    cache_writes: false,
                    force_refresh: force,
                    allow_stale_on_error: !force && !managed.strict,
                    ..crate::runtime::provider::remote_cache::RemoteCacheOptions::default()
                },
                &fetch_policy,
            )
            .await?;
            if !crate::profile::ManagedConfig::validate_downloaded_text(&text)? {
                ensure!(!force, "managed profile download lost #!MANAGED-CONFIG");
                tracing::warn!("managed profile download lost #!MANAGED-CONFIG; ignoring update");
                return Ok(false);
            }

            let _reload_guard = self.reload_lock.lock().await;
            let current = self.state.load_full();
            ensure!(
                current.revision == source_revision
                    && current.profile_path == dest
                    && self.active_profile_path() == dest,
                "active profile changed while managed refresh was in progress"
            );

            self.apply_managed_profile_download_locked(&dest, &managed.url, &text)
                .await
        }
    }

    test_support_fn! {
        async fn apply_managed_profile_download_locked(
            &self,
            dest: &Path,
            url: &str,
            text: &str,
        ) -> Result<bool> {
            let base_dir = dest.parent().unwrap_or_else(|| Path::new("."));

            remove_stale_managed_candidates(base_dir);
            let staged = ManagedProfileCandidate::new(base_dir);
            let validation = async {
                ensure!(
                    crate::profile::ManagedConfig::apply_downloaded_text(&staged.path, text)?,
                    "managed profile candidate lost #!MANAGED-CONFIG"
                );
                self.validate_profile_candidate_locked(&staged.path, None)
                    .await
            }
            .await;
            drop(staged);
            validation.context("validate managed profile candidate")?;

            let previous = std::fs::read_to_string(dest)
                .with_context(|| format!("read active managed profile {}", dest.display()))?;
            let journal = managed_rollback_path(dest);
            crate::profile::ManagedConfig::replace_profile_text(&journal, &previous)
                .with_context(|| format!("write {}", journal.display()))?;
            let written = crate::profile::ManagedConfig::apply_downloaded_text(dest, text);
            if !matches!(written, Ok(true)) {
                let _ = std::fs::remove_file(&journal);
            }
            ensure!(written?, "managed profile candidate lost #!MANAGED-CONFIG");
            let reload = match self.reload_managed_profile_locked(dest, url, text).await {
                Ok(reload) => {
                    let _ = std::fs::remove_file(&journal);
                    reload
                }
                Err(error) => {
                    let message = format!("{error:#}");
                    // A failed restore keeps the journal for startup recovery.
                    if let Err(rollback) =
                        crate::profile::ManagedConfig::replace_profile_text(dest, &previous)
                    {
                        self.events.publish(
                            "runtime.reload-failed",
                            serde_json::json!({ "error": message }),
                        );
                        bail!(
                            "activate managed profile failed: {message}; restoring {} failed: {rollback:#}",
                            dest.display()
                        );
                    }
                    let _ = std::fs::remove_file(&journal);
                    self.events.publish(
                        "runtime.reload-failed",
                        serde_json::json!({ "error": message }),
                    );
                    return Err(error);
                }
            };
            self.provider_refresh_notify.notify_one();
            self.events.publish("runtime.reloaded", &reload);
            self.managed_notify.notify_one();
            Ok(true)
        }
    }
}

fn bind_script_runtime(
    snap: &RuntimeSnapshot,
    events: &Arc<crate::runtime::observability::events::RuntimeEventLog>,
    control_plane: Option<Weak<dyn crate::runtime::control_hooks::ControlHooks>>,
) {
    snap.router.attach_notification_plane(control_plane.clone());
    snap.scripts.attach(
        Arc::clone(&snap.router),
        Arc::clone(&snap.engine),
        Arc::clone(&snap.dns),
        Arc::clone(&snap.geoip),
        Arc::clone(events),
        control_plane,
    );
}

fn activate_mtproto_runtime(snap: &RuntimeSnapshot) {
    if let Some(mtproto) = &snap.mtproto {
        mtproto.activate_policy(
            Arc::clone(&snap.router),
            Arc::clone(&snap.engine),
            Arc::clone(&snap.geoip),
        );
    }
}

#[cfg(test)]
mod control_provider_source_tests {
    use super::{control_provider_from_external, control_provider_source};
    use crate::runtime::provider::refresh::ExternalProvider;
    use crate::runtime::{ControlProviderAvailability, ControlProviderFreshness};

    #[test]
    fn module_entry_ownership_does_not_change_profile_json() {
        use crate::profile::{Entry, ParseOptions, parse_str};
        let mut profile = parse_str(
            "[General]\nloglevel=info\n[Script]\nExample=generic,script-path=https://scripts.example.test/example.js\n[Rule]\n#!include rules.list\nFINAL,DIRECT\n",
            &ParseOptions { expand_includes: false, ..Default::default() },
        ).unwrap();
        let before = serde_json::to_value(&profile).unwrap();
        for entry in profile
            .sections
            .iter_mut()
            .flat_map(|section| &mut section.entries)
        {
            match entry {
                Entry::KeyValue { module, .. }
                | Entry::Named { module, .. }
                | Entry::List { module, .. }
                | Entry::Include { module, .. } => {
                    *module = Some("ExampleModule".into());
                }
                Entry::Comment { .. } => {}
            }
        }
        assert_eq!(serde_json::to_value(&profile).unwrap(), before);
    }

    #[test]
    fn remote_source_preserves_the_complete_resource_identity() {
        let expected = "https://provider.example.test/private/list?token=resource-identity";
        assert_eq!(control_provider_source(expected.into()), expected);
    }

    #[test]
    fn local_source_remains_actionable() {
        let source = "rules/local.list";
        assert_eq!(control_provider_source(source.into()), source);
    }

    #[test]
    fn refreshing_provider_keeps_availability_and_freshness_dimensions() {
        let provider = control_provider_from_external(
            ExternalProvider {
                id: "ruleset-example".into(),
                type_name: "ruleset".into(),
                source: "https://rules.example.test/list".into(),
                source_kind: "remote".into(),
                ruleset_types: Vec::new(),
                references: Vec::new(),
                group: None,
                status: "ready".into(),
                last_updated_unix: Some(1),
                update_interval_seconds: 1,
                content_path: None,
            },
            crate::runtime::provider::refresh::ProviderItemState {
                refreshing: true,
                last_attempt_unix: Some(2),
                last_error: Some("HTTP 500".into()),
                ..Default::default()
            },
        );

        assert_eq!(provider.status, "refreshing");
        assert_eq!(provider.last_refresh_attempt_unix, Some(2));
        assert_eq!(provider.last_refresh_error.as_deref(), Some("HTTP 500"));
        assert!(provider.refreshing);
        assert_eq!(
            provider.availability,
            Some(ControlProviderAvailability::Available)
        );
        assert_eq!(provider.freshness, Some(ControlProviderFreshness::Stale));
    }
}
#[cfg(test)]
mod listener_default_tests {
    use super::*;
    use crate::profile::{ParseOptions, parse_str};

    #[test]
    fn startup_fingerprint_tracks_credentials_without_retaining_plaintext() {
        let settings = |credential| {
            let profile = parse_str(
                &format!("[General]\nhttp-listen={credential}@127.0.0.1:18080\n"),
                &ParseOptions::default(),
            )
            .unwrap();
            let plan =
                ListenPlan::from_profile_and_overrides(&profile, None, None, None, None, None);
            StartupSettings::from_profile(&plan, &profile, None).unwrap()
        };
        let first = settings("mock-first");
        let second = settings("mock-second");
        assert_eq!(first.data_listeners, second.data_listeners);
        assert_ne!(first.http_listener_auth, second.http_listener_auth);
        assert!(!format!("{first:?}").contains("mock-first"));
    }

    #[test]
    fn reload_keeps_default_mixed_suppression_after_last_listener_is_removed() {
        let initial = parse_str(
            "[General]\nhttp-listen=127.0.0.1:18080\n[Rule]\nFINAL,DIRECT\n",
            &ParseOptions::default(),
        )
        .unwrap();
        let empty = parse_str("[Rule]\nFINAL,DIRECT\n", &ParseOptions::default()).unwrap();
        for disabled in [false, true] {
            let plan = ListenPlan::from_profile_and_startup(
                &initial,
                &ListenerOverrides {
                    disable_default_mixed_listener: disabled,
                    ..Default::default()
                },
            );
            let reload = ReloadRuntimeConfig::new(
                &plan,
                &initial,
                crate::runtime::EffectiveConfigOptions {
                    disable_default_mixed_listener: disabled,
                    ..Default::default()
                },
                false,
                None,
            )
            .unwrap();
            let candidate = reload.candidate_startup(&empty).unwrap();
            assert_eq!(candidate.data_listeners.is_empty(), disabled);
            if !disabled {
                assert_eq!(candidate.data_listeners, ["mixed://127.0.0.1:6152"]);
            }
        }
    }
}

mod plane;
pub use plane::EditorActivationGuard;
#[cfg(feature = "bench-internals")]
pub use plane::bench;
#[path = "features/provider_health.rs"]
mod provider_health;
