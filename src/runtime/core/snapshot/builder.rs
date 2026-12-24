//! Snapshot construction shared by startup, reload, and preview.

use super::{RuntimeSnapshot, RuntimeStores, SelectionWarning};
use crate::profile::ParseOptions;
use crate::runtime::capture::gateway::{GatewayRuntimeConfig, GatewayRuntimePolicy};
use crate::runtime::dns::{DnsConfig, HijackServers};
use crate::runtime::general::GeneralSettings;
use crate::runtime::geoip::{self, GeoDb};
use crate::runtime::group::PolicyEngine;
use crate::runtime::listen::ListenerSecurityConfig;
use crate::runtime::policy::{PolicyPathReport, PolicyTable};
use crate::runtime::provider::cache_generation::{CacheGeneration, CacheRead};
use crate::runtime::provider::refresh::{
    ProviderRefreshPlan, ProviderRefreshProgress, RULESET_REFRESH_INTERVAL,
};
use crate::runtime::router::Router;
use crate::runtime::state::{DeviceStore, GroupRuntimeStore, SelectionStore};
use anyhow::{Context, Result};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use tracing::{error, info, warn};

/// Engine startup inputs that come from its listeners and command line.
#[derive(Clone, Copy)]
pub(crate) struct StartupSnapshotOptions<'a> {
    pub bundled_geodata: &'a geoip::BundledGeodata,
    pub gateway_config: Option<&'a GatewayRuntimeConfig>,
    pub listener_security: &'a ListenerSecurityConfig,
    pub mtproto_port: Option<u16>,
    pub disable_skip_proxy: bool,
    pub transparent_hijack_port: Option<u16>,
    pub runtime_metrics: &'a Arc<crate::runtime::stats::RuntimeMetrics>,
    pub retain_profile_documents: bool,
}

impl<'a> StartupSnapshotOptions<'a> {
    /// No gateway, MTProto listener or transparent hijack, and documents are
    /// not retained.
    #[cfg(any(test, feature = "bench-internals"))]
    pub(crate) fn new(
        bundled_geodata: &'a geoip::BundledGeodata,
        listener_security: &'a ListenerSecurityConfig,
        runtime_metrics: &'a Arc<crate::runtime::stats::RuntimeMetrics>,
    ) -> Self {
        Self {
            bundled_geodata,
            gateway_config: None,
            listener_security,
            mtproto_port: None,
            disable_skip_proxy: false,
            transparent_hijack_port: None,
            runtime_metrics,
            retain_profile_documents: false,
        }
    }
}

pub(crate) async fn load_snapshot(
    profile_path: &Path,
    selects: Vec<(String, String)>,
    stores: &RuntimeStores,
    directories: &crate::runtime::RuntimeDirectories,
    startup: StartupSnapshotOptions<'_>,
) -> Result<Arc<RuntimeSnapshot>> {
    let StartupSnapshotOptions {
        bundled_geodata,
        gateway_config,
        listener_security,
        mtproto_port,
        disable_skip_proxy,
        transparent_hijack_port,
        runtime_metrics,
        retain_profile_documents,
    } = startup;
    if let Err(error) =
        crate::runtime::provider::managed_profile::recover_interrupted_managed_update(
            profile_path,
            &directories.cache_dir,
        )
        .await
    {
        warn!(error = %error, "managed profile recovery failed");
    }
    let snapshot = load_snapshot_at_revision(
        profile_path,
        selects,
        1,
        stores,
        directories,
        SnapshotLoadOptions {
            gateway_config,
            listener_security: Some(listener_security),
            candidate_listener_security: None,
            mtproto_port,
            disable_skip_proxy,
            transparent_hijack_port,
            allow_stale_on_error: true,
            force_provider_refresh: false,
            policy_path_cache_only: true,
            remote_cache_only: false,
            remote_cache_writes: true,
            editor_source_directories: None,
            retain_profile_documents,
            refresh_geoip: false,
            cache_generation: None,
            provider_refresh_progress: None,
            require_complete_policy_paths: false,
            activate_runtime_state: true,
            activate_selection_state: true,
            remote_policy: None,
            reuse_geoip: None,
            reuse_script_store: None,
            bundled_geodata: Some(bundled_geodata),
            installed_modules_dir: None,
            module_source_overrides: None,
            network: None,
            runtime_metrics,
        },
    )
    .await?;
    snapshot.prepare_remote_cache().await?;
    snapshot.commit_remote_cache()?;
    Ok(snapshot)
}

#[derive(Clone, Copy)]
pub struct SnapshotLoadOptions<'a> {
    pub gateway_config: Option<&'a GatewayRuntimeConfig>,
    pub listener_security: Option<&'a ListenerSecurityConfig>,
    pub candidate_listener_security: Option<&'a ListenerSecurityConfig>,
    pub mtproto_port: Option<u16>,
    pub disable_skip_proxy: bool,
    pub transparent_hijack_port: Option<u16>,
    pub allow_stale_on_error: bool,
    pub force_provider_refresh: bool,
    pub policy_path_cache_only: bool,
    pub remote_cache_only: bool,
    pub remote_cache_writes: bool,
    /// Editor construction reads dependencies here while runtime state remains
    /// in isolated `directories`. Only cache-only, non-activating builds qualify.
    pub editor_source_directories: Option<&'a crate::runtime::RuntimeDirectories>,
    pub retain_profile_documents: bool,
    pub refresh_geoip: bool,
    pub cache_generation: Option<&'a Arc<CacheGeneration>>,
    pub provider_refresh_progress: Option<&'a ProviderRefreshProgress>,
    pub require_complete_policy_paths: bool,
    pub activate_runtime_state: bool,
    pub activate_selection_state: bool,
    pub remote_policy: Option<&'a RuntimeSnapshot>,
    pub reuse_geoip: Option<&'a Arc<GeoDb>>,
    pub reuse_script_store: Option<&'a crate::runtime::script::ScriptRuntime>,
    pub bundled_geodata: Option<&'a geoip::BundledGeodata>,
    pub installed_modules_dir: Option<&'a Path>,
    pub module_source_overrides: Option<&'a crate::profile::ModuleSourceOverrides>,
    pub runtime_metrics: &'a Arc<crate::runtime::stats::RuntimeMetrics>,
    pub network: Option<&'a crate::profile::SubnetNetwork>,
}

impl<'a> SnapshotLoadOptions<'a> {
    pub fn for_editor(
        source: &'a crate::runtime::RuntimeDirectories,
        security: &'a ListenerSecurityConfig,
        metrics: &'a Arc<crate::runtime::stats::RuntimeMetrics>,
    ) -> Self {
        Self {
            gateway_config: None,
            listener_security: Some(security),
            candidate_listener_security: None,
            mtproto_port: None,
            disable_skip_proxy: false,
            transparent_hijack_port: None,
            allow_stale_on_error: false,
            force_provider_refresh: false,
            policy_path_cache_only: true,
            remote_cache_only: true,
            remote_cache_writes: false,
            editor_source_directories: Some(source),
            retain_profile_documents: true,
            refresh_geoip: false,
            cache_generation: None,
            provider_refresh_progress: None,
            require_complete_policy_paths: true,
            activate_runtime_state: false,
            activate_selection_state: false,
            remote_policy: None,
            reuse_geoip: None,
            reuse_script_store: None,
            bundled_geodata: None,
            installed_modules_dir: None,
            module_source_overrides: None,
            network: None,
            runtime_metrics: metrics,
        }
    }
}

pub async fn load_snapshot_at_revision(
    profile_path: &Path,
    selects: Vec<(String, String)>,
    revision: u64,
    stores: &RuntimeStores,
    directories: &crate::runtime::RuntimeDirectories,
    options: SnapshotLoadOptions<'_>,
) -> Result<Arc<RuntimeSnapshot>> {
    let build = SnapshotBuild::default();
    Ok(load_snapshot_inner(
        profile_path,
        selects,
        revision,
        stores,
        directories,
        options,
        build,
    )
    .await?
    .0)
}

/// The isolated inputs an editor preview builds from instead of the live
/// runtime.
#[derive(Clone, Copy)]
pub struct EditorPreview<'a> {
    pub physical: &'a crate::runtime::dns::EditorPhysicalNetwork,
    pub namespace: &'a crate::runtime::provider::remote_include::ProfileWithDocuments,
}

pub async fn load_editor_snapshot_with_draft(
    profile_path: &Path,
    revision: u64,
    stores: &RuntimeStores,
    directories: &crate::runtime::RuntimeDirectories,
    options: SnapshotLoadOptions<'_>,
    definition: &crate::profile::ProxyDefinition,
    preview: EditorPreview<'_>,
) -> Result<(Arc<RuntimeSnapshot>, String)> {
    anyhow::ensure!(
        options.editor_source_directories.is_some(),
        "Editor draft requires private source construction"
    );
    let build = SnapshotBuild {
        draft: Some(definition),
        editor_physical: Some(preview.physical),
        editor_namespace: Some(preview.namespace),
        ..SnapshotBuild::default()
    };
    let (snapshot, target) = load_snapshot_inner(
        profile_path,
        Vec::new(),
        revision,
        stores,
        directories,
        options,
        build,
    )
    .await?;
    Ok((snapshot, target.context("Editor draft target is missing")?))
}

pub async fn load_editor_publication_snapshot(
    profile_path: &Path,
    revision: u64,
    stores: &RuntimeStores,
    directories: &crate::runtime::RuntimeDirectories,
    options: SnapshotLoadOptions<'_>,
    preview: EditorPreview<'_>,
    identity: &crate::runtime::outbound::tailscale::publication::registration::PreparedIdentityBinding,
) -> Result<Arc<RuntimeSnapshot>> {
    anyhow::ensure!(
        options.editor_source_directories.is_some(),
        "Publication preview requires isolated construction"
    );
    let build = SnapshotBuild {
        editor_physical: Some(preview.physical),
        editor_namespace: Some(preview.namespace),
        prepared_identity: Some(identity),
        ..SnapshotBuild::default()
    };
    Ok(load_snapshot_inner(
        profile_path,
        Vec::new(),
        revision,
        stores,
        directories,
        options,
        build,
    )
    .await?
    .0)
}

pub async fn load_publication_runtime_snapshot(
    profile_path: &Path,
    revision: u64,
    stores: &RuntimeStores,
    directories: &crate::runtime::RuntimeDirectories,
    options: SnapshotLoadOptions<'_>,
    namespace: &crate::runtime::provider::remote_include::ProfileWithDocuments,
    identity: &crate::runtime::outbound::tailscale::publication::registration::PreparedIdentityBinding,
) -> Result<Arc<RuntimeSnapshot>> {
    anyhow::ensure!(
        stores.is_profile(profile_path).await,
        "Production candidate stores belong to another profile"
    );
    let build = SnapshotBuild {
        runtime_publication: true,
        editor_namespace: Some(namespace),
        prepared_identity: Some(identity),
        ..SnapshotBuild::default()
    };
    Ok(load_snapshot_inner(
        profile_path,
        Vec::new(),
        revision,
        stores,
        directories,
        options,
        build,
    )
    .await?
    .0)
}

/// Which kind of build `load_snapshot_inner` performs; the default is a
/// live runtime reload.
#[derive(Clone, Copy, Default)]
struct SnapshotBuild<'a> {
    runtime_publication: bool,
    draft: Option<&'a crate::profile::ProxyDefinition>,
    editor_physical: Option<&'a crate::runtime::dns::EditorPhysicalNetwork>,
    editor_namespace: Option<&'a crate::runtime::provider::remote_include::ProfileWithDocuments>,
    prepared_identity: Option<
        &'a crate::runtime::outbound::tailscale::publication::registration::PreparedIdentityBinding,
    >,
}

async fn load_snapshot_inner(
    profile_path: &Path,
    selects: Vec<(String, String)>,
    revision: u64,
    stores: &RuntimeStores,
    directories: &crate::runtime::RuntimeDirectories,
    options: SnapshotLoadOptions<'_>,
    build: SnapshotBuild<'_>,
) -> Result<(Arc<RuntimeSnapshot>, Option<String>)> {
    let SnapshotBuild {
        runtime_publication,
        draft,
        editor_physical,
        editor_namespace,
        prepared_identity,
    } = build;
    let selection_store: &SelectionStore = &stores.selection;
    let group_runtime_store: &GroupRuntimeStore = &stores.group_runtime;
    let fake_ip_store = &stores.fake_ip;
    let device_store: &DeviceStore = &stores.device;
    let publication = prepared_identity.is_some();
    let sealed_sources = options.editor_source_directories.is_some() || runtime_publication;
    anyhow::ensure!(
        !runtime_publication
            || (publication
                && options.editor_source_directories.is_none()
                && draft.is_none()
                && editor_physical.is_none()
                && editor_namespace.is_some()
                && options.remote_cache_only
                && options.policy_path_cache_only
                && options.require_complete_policy_paths
                && !options.remote_cache_writes
                && options.cache_generation.is_none()
                && !options.force_provider_refresh
                && !options.refresh_geoip
                && !options.activate_runtime_state
                && !options.activate_selection_state
                && options.reuse_geoip.is_none()),
        "Runtime publication requires sealed non-activating cache-only construction"
    );
    anyhow::ensure!(
        editor_namespace.is_none() || (sealed_sources && (draft.is_some() || publication)),
        "Pinned editor namespace requires private draft construction"
    );
    anyhow::ensure!(
        editor_physical.is_none() || options.editor_source_directories.is_some(),
        "Editor physical networking requires private source construction"
    );
    if let Some(source) = options.editor_source_directories {
        directories.validate_editor_isolation(source)?;
        anyhow::ensure!(
            options.remote_cache_only
                && options.policy_path_cache_only
                && options.require_complete_policy_paths
                && !options.remote_cache_writes
                && options.cache_generation.is_none()
                && !options.force_provider_refresh
                && !options.refresh_geoip
                && !options.activate_runtime_state
                && !options.activate_selection_state
                && options.gateway_config.is_none()
                && options.remote_policy.is_none()
                && options.reuse_geoip.is_none(),
            "Editor source directories require isolated cache-only construction"
        );
    }
    let source_directories = options.editor_source_directories.unwrap_or(directories);
    if let Some(identity) = prepared_identity {
        anyhow::ensure!(
            sealed_sources && editor_namespace.is_some() && draft.is_none(),
            "Prepared identity requires a complete isolated candidate namespace"
        );
        identity.verify(&source_directories.state_dir)?;
    }
    let cache_generation = if let Some(generation) = options.cache_generation {
        Some(Arc::clone(generation))
    } else if options.remote_cache_writes {
        Some(Arc::new(
            CacheGeneration::begin(&directories.cache_dir).await?,
        ))
    } else {
        None
    };
    let cache_read = if cache_generation.is_none() {
        Some(CacheRead::open(&source_directories.cache_dir).await?)
    } else {
        None
    };
    let cache_root = cache_generation
        .as_ref()
        .map(|generation| generation.directory())
        .or_else(|| cache_read.as_ref().map(|read| read.root.as_path()))
        .context("missing snapshot cache view")?;
    let mut fetch_policy = options.remote_policy.map_or_else(
        || {
            crate::runtime::provider::remote_cache::RemoteFetchPolicy::bootstrap(Arc::clone(
                options.runtime_metrics,
            ))
        },
        |snapshot| {
            super::active_remote_fetch_policy(
                Arc::clone(&snapshot.router),
                Arc::clone(&snapshot.engine),
                Arc::clone(&snapshot.geoip),
            )
        },
    );
    fetch_policy.require_cache_writes = options.remote_cache_writes;
    fetch_policy.pinned_cache = true;
    fetch_policy.cache_generation = cache_generation.clone();
    let installed_dir = options
        .installed_modules_dir
        .map(Path::to_path_buf)
        .unwrap_or_else(|| source_directories.state_dir.join("modules"));
    let loaded = if let Some(namespace) = editor_namespace {
        namespace.clone()
    } else {
        crate::runtime::provider::remote_include::load_profile_documents(
            profile_path,
            &ParseOptions {
                expand_includes: true,
                current_platform_only: true,
                yaml_config: true,
                ..Default::default()
            },
            crate::runtime::provider::remote_include::RemoteLoadOptions {
                cache_only: options.remote_cache_only,
                cache_writes: options.remote_cache_writes,
                installed_dir: Some(installed_dir.as_path()),
                source_overrides: options.module_source_overrides,
                retain_documents: options.retain_profile_documents,
                force_refresh: options.force_provider_refresh,
                allow_stale_on_error: options.allow_stale_on_error,
                ..crate::runtime::provider::remote_include::RemoteLoadOptions::new(
                    cache_root,
                    &fetch_policy,
                )
            },
        )
        .await
        .with_context(|| format!("load {}", profile_path.display()))?
    };
    let mut profile = loaded.profile;
    // Editor candidate namespaces are parsed without platform filtering.
    profile.retain_current_platform();
    log_conversion_notes(&profile.conversion_notes);

    if options.activate_runtime_state
        && let Some(error) = device_store.take_load_warning()
    {
        warn!(%error, "device override state is invalid; using profile mappings only");
    }
    let device_overrides = device_store.snapshot().await;
    let devices = crate::runtime::device::DeviceRegistry::new(
        crate::profile::parse_devices(&profile).context("parse [Device]")?,
        &device_overrides,
    )
    .context("build effective device mappings")?;

    let mut general = GeneralSettings::from_profile(&profile);
    let network_context = options
        .network
        .map(|network| Arc::new(network.clone()))
        .or_else(|| {
            options
                .remote_policy
                .and_then(|previous| previous.network_context.clone())
        })
        .or_else(|| editor_physical.and_then(|physical| physical.network_context()));
    let network_setting = crate::runtime::ssid_setting::ResolvedNetworkSetting::from_profile(
        &profile,
        network_context.as_deref(),
    )?;
    let tfo_override = crate::runtime::ssid_setting::tfo_override(
        network_setting
            .as_ref()
            .and_then(|setting| setting.overrides().tfo_behaviour),
    );
    // Includes were fetched before the network setting was known; resources
    // fetched from here on follow it.
    fetch_policy.bootstrap_tfo_override = tfo_override;
    general.skip_proxy_enabled = !options.disable_skip_proxy;
    // Keep this gate ahead of gateway activation and the DNS hijack spawn below:
    // an unsafe or invalid public listener must leave network/capture state untouched.
    for listener_security in [
        options.listener_security,
        options.candidate_listener_security,
    ]
    .into_iter()
    .flatten()
    {
        listener_security
            .validate(&profile, general.proxy_restricted_to_lan)
            .context("validate listener security")?;
    }
    if let Some(candidate) = options.candidate_listener_security {
        let candidate = candidate.plan(&profile);
        if candidate.api_tls
            && let Some(address) = candidate.api_addr()
        {
            crate::runtime::snapshot::control_tls::control_tls_config(&profile, address)
                .context("validate candidate control API TLS")?;
        }
    }
    let control_tls = match options.remote_policy {
        Some(snapshot) => snapshot.control_tls.clone(),
        None => {
            let plan = options
                .listener_security
                .context("initial snapshot is missing listener security")?
                .plan(&profile);
            match (plan.api_tls, plan.api_addr()) {
                (true, Some(address)) => {
                    crate::runtime::snapshot::control_tls::control_tls_config(&profile, address)
                        .context("configure control API TLS")?
                }
                (true, None) => None,
                (false, _) => None,
            }
        }
    };

    let gateway = options
        .gateway_config
        .map(|config| GatewayRuntimePolicy::activate(&profile, config).map(Arc::new))
        .transpose()
        .context("activate gateway policy")?;
    let base_dir = profile_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();

    let mut table = PolicyTable::from_profile(&profile)?;
    let load_opts = crate::runtime::provider::policy_path::PolicyPathLoadOptions {
        base_dir: base_dir.clone(),
        cache_dir: cache_root.join("policy-path"),
        allow_stale_on_error: options.allow_stale_on_error,
        force_refresh: options.force_provider_refresh,
        cache_only: options.policy_path_cache_only,
        ..Default::default()
    };
    let report = if sealed_sources {
        table
            .load_editor_policy_paths(load_opts, &fetch_policy)
            .await
    } else {
        table
            .load_policy_paths_with_policy(
                &profile,
                load_opts,
                &fetch_policy,
                options.provider_refresh_progress,
            )
            .await
    }
    .context("load policy-path")?;
    for e in &report.errors {
        error!(%e, "policy-path error");
    }
    if let Err(error) = ensure_policy_paths_complete(&table, &report) {
        if options.require_complete_policy_paths {
            return Err(error);
        }
        warn!(
            error = %error,
            "policy-path unavailable; activating snapshot with DIRECT-substituted empty groups"
        );
    }

    table
        .validate_group_policy_references()
        .context("validate group policy references")?;

    if options.editor_source_directories.is_none() || prepared_identity.is_some() {
        let owner = profile_path.to_path_buf();
        let state_root = source_directories.state_dir.clone();
        let identity = prepared_identity.cloned();
        table = tokio::task::spawn_blocking(move || -> Result<_> {
            if let Some(identity) = &identity {
                table.bind_registered_tailscale_identities_for_candidate(
                    &owner,
                    &state_root,
                    Some(identity),
                )?;
            } else {
                table.bind_registered_tailscale_identities(&owner, &state_root)?;
            }
            Ok(table)
        })
        .await??;
    }

    let editor_target = if let Some(definition) = draft {
        let (draft_table, target) = table.with_proxy_editor_draft(definition, &profile)?;
        table = draft_table;
        Some(target)
    } else {
        None
    };
    table.set_subnet_network(network_context.clone());
    let engine = PolicyEngine::with_runtime_context(
        table,
        crate::runtime::outbound::DialOptions {
            ipv6: general.ipv6,
            read_etc_hosts: general.read_etc_hosts,
            tfo_override,
            interface: editor_physical.map_or_else(
                || {
                    options
                        .gateway_config
                        .and_then(GatewayRuntimeConfig::outbound_interface)
                },
                |physical| physical.interface(),
            ),
            ..Default::default()
        },
        Arc::clone(options.runtime_metrics),
        directories.clone(),
    );
    if options.activate_runtime_state || runtime_publication {
        // Prime only this candidate's in-memory choices before interpreting
        // automatic history. Persistence and warnings remain at activation.
        for (group, member) in selection_store
            .snapshot()
            .await
            .iter()
            .chain(selects.iter().map(|(group, member)| (group, member)))
        {
            let _ = engine.select_member(group, member).await;
        }
        if options.activate_runtime_state
            && let Some(error) = group_runtime_store.take_load_warning()
        {
            warn!(%error, "group runtime state ignored; starting with empty automatic history");
        }
        let persisted = group_runtime_store.snapshot().await;
        engine.restore_group_runtime_state(&persisted).await;
    }

    let remote_opts = crate::runtime::provider::remote_cache::RemoteCacheOptions {
        cache_dir: cache_root.to_path_buf(),
        allow_stale_on_error: options.allow_stale_on_error,
        force_refresh: options.force_provider_refresh,
        cache_only: options.remote_cache_only,
        cache_writes: options.remote_cache_writes,
        ..Default::default()
    };
    let ruleset_opts = crate::runtime::provider::remote_cache::RemoteCacheOptions {
        // Normal activation uses an existing ruleset cache immediately. The
        // provider scheduler owns revalidation; cold caches and explicit
        // refreshes still fetch before activation.
        prefer_stale_cache: options.allow_stale_on_error
            && !options.force_provider_refresh
            && !options.remote_cache_only,
        ..remote_opts.clone()
    };
    let (router, ruleset_sources, rulesets_loaded) = if sealed_sources {
        Router::from_profile_async_for_editor(
            &profile,
            base_dir.clone(),
            ruleset_opts,
            RULESET_REFRESH_INTERVAL,
            &fetch_policy,
        )
        .await
    } else {
        Router::from_profile_async_with_resources(
            &profile,
            base_dir.clone(),
            ruleset_opts,
            RULESET_REFRESH_INTERVAL,
            &fetch_policy,
            options.provider_refresh_progress,
        )
        .await
    }
    .context("load rulesets")?;
    engine
        .validate_router_policies(&router)
        .context("validate routing policy references")?;
    let ruleset_content_binding = ruleset_sources.content_binding();
    let local_ruleset_texts = ruleset_sources.local_texts;
    let ruleset_texts = ruleset_sources.texts;
    let ruleset_resources = ruleset_sources.resources;
    let ruleset_source_references = ruleset_sources.source_references;
    let geosite_databases = ruleset_sources.geosite;
    let router = router.into_arc_with_network(network_context.clone());
    info!(rulesets_loaded, "remote ruleset load finished");
    let testing = crate::profile::TestingConfig::from_profile(&profile)
        .context("load [Testing] throughput settings")?;

    let default_bundled = geoip::BundledGeodata::default();
    let bundled = options.bundled_geodata.unwrap_or(&default_bundled);
    let geoip = match options.reuse_geoip {
        Some(geoip) => Arc::clone(geoip),
        None if sealed_sources => {
            geoip::load_editor_geoip(&source_directories.cache_dir, bundled).await?
        }
        None => {
            geoip::load_geoip_with_bundled(
                geoip::GeoipSources::from_general(&general),
                &source_directories.cache_dir,
                options.refresh_geoip,
                options.force_provider_refresh,
                &fetch_policy,
                bundled,
            )
            .await?
        }
    };
    let provider_refresh = ProviderRefreshPlan::from_resources(
        &ruleset_resources,
        &engine.refresh_specs(),
        cache_root,
        &source_directories.cache_dir,
        (general.geoip_maxmind_url.as_deref(), geoip.loaded()),
        (
            general.asn_maxmind_url.as_deref(),
            geoip.asn_database_info().is_some(),
        ),
        !general.disable_geoip_db_auto_update,
    )
    .with_remote_includes(&loaded.remote_resources, cache_root);
    engine.attach_datagram_opener(crate::runtime::udp_relay::datagram_opener());
    engine.attach_runtime_router(super::policy_router(&router, &geoip));

    let dns_cfg = DnsConfig::from_general_with_network(
        &profile,
        &general,
        network_setting
            .as_ref()
            .map(crate::runtime::ssid_setting::ResolvedNetworkSetting::overrides),
    )?;
    let mut dns_cfg = if sealed_sources {
        dns_cfg.with_loaded_host_set_mappings(
            &profile,
            base_dir,
            &ruleset_texts,
            &local_ruleset_texts,
            &geosite_databases,
        )
    } else {
        dns_cfg.with_host_set_mappings(&profile, base_dir, &ruleset_texts, &geosite_databases)
    }
    .context("load [Host] rule-set bindings")?;
    dns_cfg.network_context = network_context.clone();
    if let Some(physical) = editor_physical {
        physical.configure_dns(&mut dns_cfg)?;
    }
    if let Some(config) = options.gateway_config
        && let Some(plan) = config.helper_tun_plan()
    {
        dns_cfg.capture_dns = Some(
            config
                .capture_dns()
                .context("helper TUN startup is missing its pre-capture DNS snapshot")?,
        );
        plan.configure_dns(&mut dns_cfg, &general)?;
    }
    // An Android VPN service points the interface's resolver at the address
    // after the TUN host address; answer it from the userspace responder.
    #[cfg(target_os = "android")]
    if let Some(tun) = options
        .gateway_config
        .and_then(|config| config.vpn_service_tun())
    {
        crate::runtime::capture::gateway::configure_vpn_service_dns(tun, &mut dns_cfg, &general)?;
    }
    let dns = if options.activate_runtime_state || runtime_publication {
        super::new_persistent_dns_with_outbound(
            dns_cfg,
            Arc::clone(&router),
            Arc::clone(&engine),
            Arc::clone(&geoip),
            Arc::clone(fake_ip_store),
            options.remote_policy.map(|previous| previous.dns.as_ref()),
        )
        .await
    } else {
        super::new_dns_with_outbound(
            dns_cfg,
            Arc::clone(&router),
            Arc::clone(&engine),
            Arc::clone(&geoip),
        )
    };
    if options.activate_runtime_state {
        if let Some(previous) = options.remote_policy {
            engine.adopt_tunnel_sessions(&previous.engine, &dns);
        }
        engine.warm_dynamic_policy_routes(Arc::clone(&dns)).await;
    }
    // Apply and persist selections only after every fallible snapshot dependency
    // has loaded, so a failed reload cannot mutate the state used by the next one.
    let selection_warnings = if options.activate_selection_state {
        apply_group_selections(&engine, selection_store, selects).await
    } else {
        Vec::new()
    };

    let mtproto = match crate::runtime::inbound::mtproto::MtprotoConfig::from_profile_with_port(
        &profile,
        options.mtproto_port,
    ) {
        Ok(Some(cfg)) => {
            info!(
                interface = %cfg.interface,
                port = cfg.port,
                ipv6 = cfg.ipv6,
                secret_chars = cfg.secret_hex.len(),
                dc_config_url = %cfg.dc_config_url,
                "[MTProto] configured"
            );
            // Loading may still fail later. Policy-aware refresh starts only
            // after this snapshot becomes the active data plane.
            Some(
                crate::runtime::inbound::mtproto::MtprotoRuntime::load(
                    cfg,
                    &directories.cache_dir,
                    None,
                )
                .await,
            )
        }
        Ok(None) => None,
        Err(error) => {
            return Err(error).context("parse [MTProto]");
        }
    };
    let port_forwarding: Arc<[_]> = crate::profile::parse_port_forwarding(&profile)?.into();
    let http_inspect = if sealed_sources {
        crate::runtime::http_inspect::HttpInspectConfig::from_profile_for_editor(
            &profile,
            profile_path.parent().unwrap_or_else(|| Path::new(".")),
            &remote_opts,
            &fetch_policy,
        )
        .await
    } else {
        crate::runtime::http_inspect::HttpInspectConfig::from_profile(
            &profile,
            profile_path.parent().unwrap_or_else(|| Path::new(".")),
            &remote_opts,
            &fetch_policy,
        )
        .await
    }
    .context("load HTTP inspection")?;
    let script_store = crate::runtime::script::ScriptRuntime::open_or_reuse_store(
        options.reuse_script_store,
        &directories.state_dir,
    )?;
    let scripts = if sealed_sources {
        crate::runtime::script::ScriptRuntime::load_for_editor(
            &profile,
            profile_path.parent().unwrap_or_else(|| Path::new(".")),
            script_store,
            &remote_opts,
            &fetch_policy,
            revision,
        )
        .await
    } else {
        crate::runtime::script::ScriptRuntime::load(
            &profile,
            profile_path.parent().unwrap_or_else(|| Path::new(".")),
            script_store,
            &remote_opts,
            &fetch_policy,
            revision,
        )
        .await
    }
    .context("load [Script]")?;
    router
        .validate_script_references(|name| {
            scripts
                .find(name)
                .is_some_and(|script| script.kind == crate::runtime::script::ScriptKind::Rule)
        })
        .context("validate routing script references")?;
    dns.validate_script_references(|name| {
        scripts
            .find(name)
            .is_some_and(|script| script.kind == crate::runtime::script::ScriptKind::Dns)
    })
    .context("validate DNS script references")?;
    let scripts = if options.editor_source_directories.is_some() {
        scripts.fork_for_editor()
    } else {
        scripts
    };
    let provider_refresh = provider_refresh
        .with_scripts(&scripts.script_resources(), cache_root)
        .with_map_local(&http_inspect.map_local_resources(), cache_root);
    router.attach_scripts(
        Arc::clone(&scripts) as Arc<dyn crate::runtime::router::RuleScriptEvaluator>
    );
    if sealed_sources {
        scripts.attach_for_editor(&router, &engine, &dns, Arc::clone(&geoip));
    } else {
        scripts.attach(
            Arc::clone(&router),
            Arc::clone(&engine),
            Arc::clone(&dns),
            Arc::clone(&geoip),
            crate::runtime::observability::events::RuntimeEventLog::new(256),
            None,
        );
    }
    if runtime_publication {
        scripts.set_feature(crate::runtime::script::ScriptFeature::Execution, false);
    }

    let ip_rewrite = Arc::new(
        crate::profile::IpRewriteRules::from_profile(&profile).map_err(anyhow::Error::msg)?,
    );
    let panels = crate::runtime::panel::Panels::from_profile(
        &profile,
        &scripts,
        options
            .remote_policy
            .filter(|previous| previous.profile_path == profile_path)
            .map(|previous| &previous.panels),
    )?;
    let loaded_at_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    // Bind hijack-dns only after every fallible snapshot dependency has
    // loaded. Reusable sockets let the candidate overlap the active snapshot
    // until the atomic swap aborts the previous listeners.
    let hijack = if options.activate_runtime_state {
        crate::runtime::dns::spawn_hijack_servers(Arc::clone(&dns), options.transparent_hijack_port)
    } else {
        HijackServers::empty()
    };

    let snapshot = Arc::new(RuntimeSnapshot {
        ip_rewrite,
        panels,
        remote_include_resources: loaded.remote_resources,
        cache_generation,
        revision,
        profile: Arc::new(profile),
        ruleset_resources,
        ruleset_source_references,
        ruleset_content_binding,
        remote_profile_documents: loaded.remote_documents,
        remote_rule_documents: retain_remote_rule_documents(ruleset_texts),
        general: Arc::new(general),
        network_setting,
        network_context,
        router,
        engine,
        dns,
        geoip,
        process_metadata: options.remote_policy.map_or_else(
            || Arc::new(crate::runtime::process::ProcessMetadataResolver::default()),
            |snapshot| Arc::clone(&snapshot.process_metadata),
        ),
        client_metadata: options.remote_policy.map_or_else(
            || Arc::new(crate::runtime::client_metadata::ClientMetadataResolver::default()),
            |snapshot| Arc::clone(&snapshot.client_metadata),
        ),
        devices,
        gateway,
        profile_path: profile_path.to_path_buf(),
        loaded_at_unix,
        hijack,
        mtproto,
        port_forwarding,
        control_tls,
        selection_warnings,
        provider_refresh,
        testing,
        http_inspect,
        scripts,
        reload_facts: std::sync::OnceLock::new(),
    });
    if let Some(identity) = prepared_identity {
        identity.verify(&source_directories.state_dir)?;
    }
    Ok((snapshot, editor_target))
}

pub(in crate::runtime) async fn apply_group_selections(
    engine: &Arc<PolicyEngine>,
    selection_store: &SelectionStore,
    startup_selects: Vec<(String, String)>,
) -> Vec<SelectionWarning> {
    let mut warnings = Vec::new();
    if let Some(detail) = selection_store.take_load_warning() {
        warnings.push(SelectionWarning {
            source: "state-file",
            group: None,
            member: None,
            detail,
        });
    }

    let persisted = selection_store.snapshot().await;
    let mut valid = BTreeMap::new();
    for (group, member) in &persisted {
        match engine.select_member(group, member).await {
            Ok((group, member)) => {
                valid.insert(group, member);
            }
            Err(error) => warnings.push(SelectionWarning {
                source: "persisted",
                group: Some(group.clone()),
                member: Some(member.clone()),
                detail: error.to_string(),
            }),
        }
    }

    for (group, member) in startup_selects {
        match engine.select_member(&group, &member).await {
            Ok((group, member)) => {
                valid.insert(group, member);
            }
            Err(error) => warnings.push(SelectionWarning {
                source: "cli",
                group: Some(group),
                member: Some(member),
                detail: error.to_string(),
            }),
        }
    }

    // A reload candidate may have read an earlier selection snapshot while
    // loading dependencies. Absence in the activation snapshot clears it too.
    engine.clear_unpersisted_manual_selections(&valid).await;

    if valid != persisted
        && let Err(error) = selection_store.replace(valid).await
    {
        warnings.push(SelectionWarning {
            source: "state-write",
            group: None,
            member: None,
            detail: error.to_string(),
        });
    }
    warnings
}

/// Notes on a YAML configuration logged one by one; the rest are counted.
const MAX_LOGGED_CONVERSION_NOTES: usize = 16;

/// Logs what loading a YAML configuration left out or changed.
fn log_conversion_notes(notes: &[crate::profile::Diagnostic]) {
    for note in notes.iter().take(MAX_LOGGED_CONVERSION_NOTES) {
        warn!(
            line = note.line.unwrap_or_default(),
            section = note.section.as_deref().unwrap_or(""),
            "YAML configuration: {}",
            note.message
        );
    }
    if let Some(more) = notes.len().checked_sub(MAX_LOGGED_CONVERSION_NOTES)
        && more > 0
    {
        warn!(
            more,
            "YAML configuration: more notes are not logged; check the profile to list them all"
        );
    }
}

pub(crate) fn log_selection_warnings(snapshot: &RuntimeSnapshot) {
    log_selection_warning_entries(&snapshot.selection_warnings);
}

pub(in crate::runtime) fn log_selection_warning_entries(warnings: &[SelectionWarning]) {
    for warning in warnings {
        warn!(
            source = warning.source,
            group = warning.group.as_deref().unwrap_or(""),
            member = warning.member.as_deref().unwrap_or(""),
            error = %warning.detail,
            "group selection state ignored; using profile fallback"
        );
    }
}

fn ensure_policy_paths_complete(_table: &PolicyTable, report: &PolicyPathReport) -> Result<()> {
    if !report.errors.is_empty() {
        return Err(crate::runtime::user_error::UserError::new(
            &crate::runtime::user_error::codes::PROFILE_POLICY_PATH_FAILED,
        )
        .arg("count", report.errors.len())
        .with_source(report.errors.join("; "))
        .into());
    }
    Ok(())
}

fn retain_remote_rule_documents(
    documents: std::collections::HashMap<String, String>,
) -> Option<std::collections::HashMap<String, String>> {
    let total = documents.values().try_fold(0usize, |total, text| {
        if text.len() > crate::profile::DEFAULT_MAX_RULESET_SOURCE_BYTES {
            return None;
        }
        total
            .checked_add(text.len())
            .filter(|total| *total <= crate::profile::DEFAULT_MAX_TOTAL_RULESET_SOURCE_BYTES)
    });
    total.map(|_| documents)
}

#[cfg(test)]
#[path = "builder_tests.rs"]
mod tests;
