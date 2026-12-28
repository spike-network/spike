//! Root items that `spike-editor` builds on.
//!
//! This is an implementation detail shared between workspace crates, not a
//! stable API. Paths mirror the `runtime` module layout so the editor can keep
//! its module-relative names.

#[cfg(any(test, feature = "test-support"))]
pub use crate::runtime::{
    BundledGeodata, CapturePlanReport, ControlGeodataDatabase, ControlHttpCaptureSettings,
    ControlMetrics, ControlProviderRefreshItemStatus, ControlProviderRefreshRequest,
    ControlProviderRefreshState, ControlProviderRefreshTaskStatus, ControlReadinessStatus,
    ControlReloadClassification, ControlTrafficRank, EffectiveConfigOptions, EmbeddedTunPlan,
    OutboundMode, ProviderRefreshRequestError,
};
pub use crate::runtime::{
    ControlPlane, EDITOR_NETWORK_SUPPORTED, EditorNetworkRevision, ProxyEditorStorage,
    ProxyEditorStorageLease, RuntimeDirectories, WireGuardBlockChange, dns_script_names,
    inspect_host_mapping, inspect_script_declaration, update_wireguard_editor_draft,
};
#[cfg(any(test, feature = "test-support"))]
pub mod capture {
    pub mod gateway {
        pub use crate::runtime::capture::gateway::GatewayRuntimeConfig;
    }
}
pub mod control {
    #[cfg(any(test, feature = "test-support"))]
    pub use crate::runtime::control::{
        ControlPlaneParts, PROVIDER_REFRESH_CONCURRENCY, ProviderRefreshRequestError,
        TemporaryRuleChange, TransparentControl,
    };
    pub use crate::runtime::control::{EditorActivationGuard, ReloadRuntimeConfig};
    #[cfg(any(test, feature = "test-support"))]
    pub mod api {
        pub use crate::runtime::control::api::compatible_prometheus_metrics;
    }
    #[cfg(any(test, feature = "test-support"))]
    pub mod editor_network {
        pub use crate::runtime::control::editor_network::EditorNetworkTracker;
    }
    pub mod extensions {
        pub use crate::runtime::control::extensions::{ControlExtension, ShutdownFuture};
    }
    pub mod reload {
        pub use crate::runtime::control::reload::SnapshotActivationPlan;
        #[cfg(any(test, feature = "test-support"))]
        pub use crate::runtime::control::reload::reload_changes;
    }
}
#[cfg(any(test, feature = "test-support"))]
pub mod directories {
    pub use crate::runtime::directories::{RuntimeDirectories, ensure_private_directory};
}
pub mod dns {
    pub use crate::runtime::dns::{EditorPhysicalNetwork, spawn_hijack_servers};
    #[cfg(any(test, feature = "test-support"))]
    pub use crate::runtime::dns::{spawn_connector_blocking, spawn_connector_task_in};
}
#[cfg(any(test, feature = "test-support"))]
pub mod editor_storage {
    pub use crate::runtime::editor_storage::ProxyEditorStorageLease;
    #[cfg(all(unix, any(test, feature = "test-support")))]
    pub use crate::runtime::editor_storage::fixtures;
}
#[cfg(any(test, feature = "test-support"))]
pub mod engine {
    pub use crate::runtime::embedded_tun::TUN_STOPPED_RECOVERY;
}
pub mod geoip {
    pub use crate::runtime::geoip::read_editor_geoip_binding;
    #[cfg(any(test, feature = "test-support"))]
    pub use crate::runtime::geoip::{asn_db_path, db_path};
}
pub mod group {
    pub use crate::runtime::group::{PolicyEngine, http_probe_once};
}
#[cfg(any(test, feature = "test-support"))]
pub mod http_capture {
    pub use crate::runtime::http_capture::HttpCaptureStore;
}
pub mod http_inspect {
    #[cfg(any(test, feature = "test-support"))]
    pub use crate::runtime::http_inspect::InspectAction;
    pub use crate::runtime::http_inspect::read_editor_map_local_binding;
    #[cfg(any(test, feature = "test-support"))]
    pub mod editor {
        pub use crate::runtime::http_inspect::editor::{
            edit_rewrite_editor_entry, rewrite_editor_entries,
        };
    }
    pub mod map_local {
        pub use crate::runtime::http_inspect::map_local::tokenize_map_local;
    }
    pub use crate::runtime::http_inspect::{BodyDirection, UrlRewriteOutcome};
}
pub mod inbound {
    #[cfg(any(test, feature = "test-support"))]
    pub use crate::runtime::inbound::{resolve_policy_meta, run_inspect_session};
    pub mod mtproto {
        pub use crate::runtime::inbound::mtproto::{MtprotoConfig, parse_secret};
    }
    pub use crate::runtime::inbound::{ConnectionActivity, InboundCtx};
}
pub mod listen {
    pub use crate::runtime::listen::{ListenPlan, ListenerOverrides};
    pub use crate::runtime::listen::{ListenerSecurityConfig, UnsafeListenerConfiguration};
}
#[cfg(any(test, feature = "test-support"))]
pub mod live_listeners {
    pub use crate::runtime::live_listeners::LiveListenerSet;
}
pub mod modules {
    pub use crate::runtime::modules::ModuleCatalog;
}
#[cfg(any(test, feature = "test-support"))]
pub mod observability {
    pub mod events {
        pub use crate::runtime::observability::events::RuntimeEventLog;
    }
    pub mod readiness {
        pub use crate::runtime::observability::readiness::RuntimeReadiness;
    }
}
pub mod outbound {
    #[cfg(any(test, feature = "test-support"))]
    pub use crate::runtime::outbound::{InterfaceBinding, Outbound};
    #[cfg(any(test, feature = "test-support"))]
    pub mod snell {
        pub use crate::runtime::outbound::snell::v6;
    }
    pub mod tailscale {
        #[cfg(all(unix, any(test, feature = "test-support")))]
        pub use crate::runtime::outbound::tailscale::registry::fixtures::install_fixture as install_mock_registered_identity;
        pub use crate::runtime::outbound::tailscale::registry::maintenance;
        pub use crate::runtime::outbound::tailscale::{config_from_profile, is_system_dns_server};
        pub mod authorization {
            pub use crate::runtime::outbound::tailscale::authorization::DraftAuthorization;
            pub use crate::runtime::outbound::tailscale::authorization::{
                EditorTailscaleAuthorizationProgress, EditorTailscaleAuthorizationStage,
            };
        }
        pub mod identity {
            pub use crate::runtime::outbound::tailscale::identity::AuthorizedIdentity;
        }
        pub mod publication {
            pub use crate::runtime::outbound::tailscale::publication::verify_journal_snapshot;
            pub mod registration {
                #[cfg(all(unix, any(test, feature = "test-support")))]
                pub use crate::runtime::outbound::tailscale::publication::registration::fixtures;
                pub use crate::runtime::outbound::tailscale::publication::registration::{
                    FileGuard, Registration,
                };
                pub use crate::runtime::outbound::tailscale::publication::registration::{
                    PreparedIdentityBinding, PreviousSelectionHandoff, RegistrationGuard,
                };
            }
            pub use crate::runtime::outbound::tailscale::publication::{
                CommittedIdentityPermit, MAX_JOURNAL_BYTES, SelectionExchangePermit,
            };
        }
        pub mod registry {
            #[cfg(all(unix, any(test, feature = "test-support")))]
            pub use crate::runtime::outbound::tailscale::registry::fixtures;
            #[cfg(windows)]
            pub use crate::runtime::outbound::tailscale::registry::settle_exchange;
            pub use crate::runtime::outbound::tailscale::registry::{
                Anchor, exchange_settled, lock_writer,
            };
        }
        pub mod staging {
            #[cfg(all(unix, any(test, feature = "test-support")))]
            pub use crate::runtime::outbound::tailscale::staging::fixtures;
            pub use crate::runtime::outbound::tailscale::staging::{
                StagedIdentity, StagedIdentityGuard, inspect_pending_count,
            };
        }
        pub use crate::runtime::outbound::tailscale::hex_prefix;
    }
    pub mod wireguard {
        pub mod editor {
            pub use crate::runtime::outbound::wireguard::editor::{
                update_wireguard_editor_module_draft, validate_wireguard_editor_fields,
                validate_wireguard_editor_profile,
            };
        }
    }
}
#[cfg(any(test, feature = "test-support"))]
pub mod panel {
    pub use crate::runtime::panel::PanelTrigger;
}
#[cfg(any(test, feature = "test-support"))]
pub mod policy {
    pub use crate::runtime::policy::PolicyTable;
    pub use crate::runtime::policy::test_client_pkcs12;
}
pub mod provider {
    pub mod cache_generation {
        pub use crate::runtime::provider::cache_generation::{CacheGeneration, CacheRead};
    }
    pub mod policy_path {
        pub use crate::runtime::policy::read_editor_policy_path_binding;
    }
    #[cfg(any(test, feature = "test-support"))]
    pub mod refresh {
        pub use crate::runtime::provider::refresh::ProviderLoadOutcome;
        pub use crate::runtime::provider::refresh::{provider_id, scheduled_delay_after_success};
    }
    pub mod remote_cache {
        pub use crate::runtime::provider::remote_cache::looks_like_url;
        pub use crate::runtime::provider::remote_cache::{
            RemoteCacheOptions, RemoteFetchPolicy, cache_file, display_remote_resource,
            load_text_with_policy, read_bounded_bytes, redact_remote_url, write_cache_atomic,
        };
    }
    pub mod remote_include {
        pub use crate::runtime::provider::remote_include::{
            ProfileWithDocuments, RemoteProfileDocuments, apply_loaded_modules,
        };
        pub use crate::runtime::provider::remote_include::{
            RemoteLoadOptions, apply_planned_modules, load_profile_documents,
        };
    }
}
pub mod router {
    pub use crate::runtime::router::read_editor_ruleset_binding;
    #[cfg(any(test, feature = "test-support"))]
    pub use crate::runtime::router::{OutboundMode, RequestMeta, TemporaryRuleEntry};
}
pub mod script {
    pub use crate::runtime::script::read_editor_script_binding;
}
pub mod snapshot {
    pub use crate::runtime::snapshot::load_editor_snapshot_with_draft;
    pub use crate::runtime::snapshot::load_snapshot_at_revision;
    pub use crate::runtime::snapshot::{
        EditorPreview, RuntimeSnapshot, RuntimeStores, SnapshotLoadOptions,
        load_editor_publication_snapshot, load_publication_runtime_snapshot,
    };
}
pub mod state {
    #[cfg(any(test, feature = "test-support"))]
    pub use crate::runtime::state::PersistedGroupRuntimeState;
    pub use crate::runtime::state::{GroupRuntimeStore, SelectionStore};
}
pub mod stats {
    #[cfg(any(test, feature = "test-support"))]
    pub use crate::runtime::stats::ConnectionLog;
    pub use crate::runtime::stats::RuntimeMetrics;
}
#[cfg(any(test, feature = "test-support"))]
pub mod stream {
    pub use spike_transport::AnyStream;
}
pub mod general {
    pub use crate::runtime::general::{ControllerAccess, GeneralSettings, parse_bool};
}
