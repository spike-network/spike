//! Snapshot construction shared by startup, reload, and preview.

use super::{RuntimeSnapshot, RuntimeStores, SelectionWarning};
use crate::profile::ParseOptions;
use crate::runtime::capture::gateway::{GatewayRuntimeConfig, GatewayRuntimePolicy};
use crate::runtime::dns::{DnsConfig, DnsResolver, HijackServers};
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
    pub reuse_script_store: Option<&'a Arc<crate::runtime::script::ScriptStore>>,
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
            crate::runtime::provider::remote_cache::RemoteFetchPolicy::active(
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
            .and_then(|setting| setting.setting.overrides.tfo_behaviour),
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
    for group in table.groups.values_mut() {
        group.subnet_network = network_context.clone();
    }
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
    router
        .validate_policy_references(engine.table())
        .context("validate routing policy references")?;
    let ruleset_content_binding = ruleset_sources.content_binding();
    let local_ruleset_texts = ruleset_sources.local_texts;
    let ruleset_texts = ruleset_sources.texts;
    let ruleset_resources = ruleset_sources.resources;
    let ruleset_source_references = ruleset_sources.source_references;
    let mut router = router;
    router.bind_network(network_context.clone());
    let router = Arc::new(router);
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
        &engine.table().refresh_specs(),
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
            .map(|setting| &setting.setting.overrides),
    )?;
    let mut dns_cfg = if sealed_sources {
        dns_cfg.with_loaded_host_set_mappings(
            &profile,
            base_dir,
            &ruleset_texts,
            &local_ruleset_texts,
        )
    } else {
        dns_cfg.with_host_set_mappings(&profile, base_dir, &ruleset_texts)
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
    let dns = if options.activate_runtime_state || runtime_publication {
        DnsResolver::new_persistent_with_outbound(
            dns_cfg,
            Arc::clone(&router),
            Arc::clone(&engine),
            Arc::clone(&geoip),
            Arc::clone(fake_ip_store),
            options.remote_policy.map(|previous| previous.dns.as_ref()),
        )
        .await
    } else {
        DnsResolver::new_with_outbound(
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
    let script_store = match options.reuse_script_store {
        Some(store) => Arc::clone(store),
        None => crate::runtime::script::ScriptStore::open(&directories.state_dir)?,
    };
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
    dns.config()
        .validate_script_references(|name| {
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
    let provider_refresh = provider_refresh.with_scripts(&scripts.script_resources(), cache_root);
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
        scripts.set_enabled(false);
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
    for group in engine.table().groups.values() {
        if group.kind.supports_manual_selection() && !valid.contains_key(&group.name) {
            let _ = engine.clear_member_selection(&group.name).await;
        }
    }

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
mod tests {
    use super::*;
    use crate::profile::parse_str;

    #[cfg(unix)]
    fn editor_options<'a>(
        source: &'a crate::runtime::RuntimeDirectories,
        security: &'a ListenerSecurityConfig,
        metrics: &'a Arc<crate::runtime::stats::RuntimeMetrics>,
    ) -> SnapshotLoadOptions<'a> {
        SnapshotLoadOptions::for_editor(source, security, metrics)
    }

    #[cfg(unix)]
    async fn build_editor_fixture(
        path: &Path,
        stores: &RuntimeStores,
        directories: &crate::runtime::RuntimeDirectories,
        options: SnapshotLoadOptions<'_>,
    ) -> Result<Arc<RuntimeSnapshot>> {
        load_snapshot_at_revision(path, Vec::new(), 1, stores, directories, options).await
    }

    #[cfg(unix)]
    struct EditorFixture(std::path::PathBuf);

    #[cfg(unix)]
    impl EditorFixture {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!(
                "spike-editor-snapshot-{:032x}",
                rand::random::<u128>()
            ));
            crate::runtime::directories::ensure_private_directory(&root).unwrap();
            Self(root)
        }

        fn source(&self) -> crate::runtime::RuntimeDirectories {
            let root = self.0.join("source");
            crate::runtime::directories::ensure_private_directory(&root).unwrap();
            let directories = crate::runtime::RuntimeDirectories {
                cache_dir: root.join("cache"),
                state_dir: root.join("state"),
                runtime_dir: root.join("run"),
            };
            directories.prepare().unwrap();
            directories
        }

        fn storage(
            &self,
            source: &crate::runtime::RuntimeDirectories,
        ) -> crate::runtime::ProxyEditorStorage {
            let parent = self.0.join("private");
            crate::runtime::directories::ensure_private_directory(&parent).unwrap();
            crate::runtime::ProxyEditorStorage::create(&parent, source).unwrap()
        }
    }

    #[cfg(unix)]
    impl Drop for EditorFixture {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn cold_snapshot_resources_count_for_its_engine_and_cache_hits_add_nothing() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let fixture = EditorFixture::new();
            let source = fixture.source();
            let path = fixture.0.join("Owner.conf");
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}/hosts", listener.local_addr().unwrap());
            let text = format!(
                "[General]\nread-etc-hosts=false\n[Host]\n#!include {url}\n[Rule]\nFINAL,DIRECT\n"
            );
            std::fs::write(&path, &text).unwrap();
            let peer = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    request.push(socket.read_u8().await.unwrap());
                    assert!(request.len() < 4096);
                }
                let body = "[Host]\nresource.example.test=203.0.113.7\n";
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                socket.write_all(response.as_bytes()).await.unwrap();
                (request.len(), response.len())
            });
            let metrics = crate::runtime::stats::RuntimeMetrics::new();
            let ambient = crate::runtime::stats::RuntimeMetrics::new();
            let stores = RuntimeStores::open_for_editor(&path, &source.state_dir).await;
            let security = ListenerSecurityConfig::new(Default::default(), false);
            let mut options = editor_options(&source, &security, &metrics);
            options.editor_source_directories = None;
            options.remote_cache_only = false;
            options.remote_cache_writes = true;
            let snapshot = ambient
                .outbound_traffic_context()
                .scope(build_editor_fixture(&path, &stores, &source, options))
                .await
                .unwrap();
            let (sent, received) = peer.await.unwrap();
            let actual = metrics.interface_traffic_snapshot();
            assert_eq!(
                actual.interfaces,
                vec![(
                    "lo0".into(),
                    spike_transport::PhysicalTrafficSnapshot {
                        sent_bytes: sent as u64,
                        received_bytes: received as u64,
                    }
                )]
            );
            assert_eq!(actual.unattributed, Default::default());
            assert_eq!(actual.udp_unattributed, Default::default());
            assert_eq!(ambient.interface_traffic_snapshot(), Default::default());
            snapshot.prepare_remote_cache().await.unwrap();
            snapshot.commit_remote_cache().unwrap();
            options.remote_policy = Some(&snapshot);
            let reloaded = build_editor_fixture(&path, &stores, &source, options)
                .await
                .unwrap();
            assert_eq!(metrics.interface_traffic_snapshot(), actual);
            assert!(Arc::ptr_eq(&reloaded.engine.runtime_metrics(), &metrics));
            assert_eq!(std::fs::read_to_string(path).unwrap(), text);
        })
        .await
        .unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn snapshot_network_tfo_preserves_leaf_settings_and_reverts_to_auto() {
        let fixture = EditorFixture::new();
        let source = fixture.source();
        let path = fixture.0.join("Owner.conf");
        let text = "[General]\nread-etc-hosts=false\ndns-server=192.0.2.53\n[Proxy]\nEnabled=direct,tfo=true\nDisabled=direct,tfo=false\n[Proxy Group]\nChoice=select,Enabled,Disabled\n[SSID Setting]\nSSID:Mock-On tfo-behaviour=force-enabled\nSSID:Mock-Off tfo-behaviour=force-disabled\nSSID:Mock-Auto tfo-behaviour=auto\nSSID:Mock-Unset suspend=false\n[Rule]\nFINAL,Choice\n";
        std::fs::write(&path, text).unwrap();
        let security = ListenerSecurityConfig::new(Default::default(), false);
        let metrics = crate::runtime::stats::RuntimeMetrics::new();
        let stores = RuntimeStores::open_for_editor(&path, &source.state_dir).await;
        let mut previous: Option<Arc<RuntimeSnapshot>> = None;
        for (ssid, expected) in [
            ("Mock-On", Some(true)),
            ("Mock-Off", Some(false)),
            ("Mock-Auto", None),
            ("Mock-On", Some(true)),
            ("Mock-Unset", None),
            ("Mock-On", Some(true)),
            ("Unmatched", None),
        ] {
            let network = crate::profile::SubnetNetwork {
                ssid: Some(ssid.into()),
                ..Default::default()
            };
            let mut options = editor_options(&source, &security, &metrics);
            options.editor_source_directories = None;
            options.network = Some(&network);
            let snapshot = build_editor_fixture(&path, &stores, &source, options)
                .await
                .unwrap();
            for candidate in std::iter::once(snapshot).chain(if let Some(previous) = &previous {
                Some(
                    previous
                        .with_network_context(
                            network.clone(),
                            &stores,
                            &source,
                            Arc::clone(&metrics),
                            None,
                        )
                        .await
                        .unwrap(),
                )
            } else {
                None
            }) {
                let base = candidate.engine.dial_options();
                assert_eq!(base.tfo_override, expected);
                assert_eq!(candidate.dns.config().tfo_override, expected);
                for (name, leaf_tfo) in [("Enabled", true), ("Disabled", false)] {
                    let leaf = candidate.engine.table().find_leaf(name).unwrap();
                    assert_eq!(leaf.tfo, leaf_tfo);
                    assert_eq!(
                        leaf.physical_dial_options(base).effective_tfo(),
                        expected.unwrap_or(leaf_tfo)
                    );
                }
                let mut reloaded_options = editor_options(&source, &security, &metrics);
                reloaded_options.editor_source_directories = None;
                reloaded_options.remote_policy = Some(&candidate);
                let reloaded = build_editor_fixture(&path, &stores, &source, reloaded_options)
                    .await
                    .unwrap();
                assert_eq!(reloaded.engine.dial_options().tfo_override, expected);
                assert_eq!(reloaded.dns.config().tfo_override, expected);
                previous = Some(candidate);
            }
        }
        let previous = previous.unwrap();
        let mut options = editor_options(&source, &security, &metrics);
        options.editor_source_directories = None;
        options.remote_policy = Some(&previous);
        let reloaded = build_editor_fixture(&path, &stores, &source, options)
            .await
            .unwrap();
        assert_eq!(reloaded.engine.dial_options().tfo_override, None);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn snapshot_network_input_binds_dns_rules_groups_and_editor_physical_view() {
        let fixture = EditorFixture::new();
        let source = fixture.source();
        let path = fixture.0.join("Owner.conf");
        std::fs::write(&path, "[General]\nread-etc-hosts=false\ndns-server=192.0.2.53\nencrypted-dns-server=off\n[Proxy Group]\nNetwork = subnet,default=REJECT,SSID:Mock-A=DIRECT\n[SSID Setting]\nSSID:Mock-A dns-server=198.51.100.53,encrypted-dns-server=off\nSSID:Mock-B dns-server=203.0.113.53,encrypted-dns-server=off\n[Rule]\nSUBNET,SSID:Mock-A,DIRECT\nFINAL,Network\n").unwrap();
        let security = ListenerSecurityConfig::new(Default::default(), false);
        let metrics = crate::runtime::stats::RuntimeMetrics::new();
        let stores = RuntimeStores::open_for_editor(&path, &source.state_dir).await;
        let first_network = crate::profile::SubnetNetwork {
            ssid: Some("Mock-A".into()),
            ..Default::default()
        };
        let second_network = crate::profile::SubnetNetwork {
            ssid: Some("Mock-B".into()),
            ..Default::default()
        };
        let mut options = editor_options(&source, &security, &metrics);
        options.editor_source_directories = None;
        options.network = Some(&first_network);
        let first = build_editor_fixture(&path, &stores, &source, options)
            .await
            .unwrap();
        options.network = Some(&second_network);
        let second = build_editor_fixture(&path, &stores, &source, options)
            .await
            .unwrap();
        assert_eq!(
            first.dns.config().servers,
            vec!["198.51.100.53:53".parse().unwrap()]
        );
        assert_eq!(
            second.dns.config().servers,
            vec!["203.0.113.53:53".parse().unwrap()]
        );
        assert_eq!(
            first.engine.current_selection("Network").await.as_deref(),
            Some("DIRECT")
        );
        assert_eq!(
            second.engine.current_selection("Network").await.as_deref(),
            Some("REJECT")
        );
        let request = crate::runtime::router::RequestMeta {
            host: "target.example.test".into(),
            ..Default::default()
        };
        assert_eq!(first.router.match_policy(&request), "DIRECT");
        assert_eq!(second.router.match_policy(&request), "Network");
        assert_eq!(
            first.dns.config().network_context.as_deref(),
            Some(&first_network)
        );
        let physical = first
            .dns
            .capture_editor_physical_network(&first.engine)
            .unwrap();
        assert_eq!(physical.network_context().as_deref(), Some(&first_network));
        assert!(physical.verify_source(&second.dns, &second.engine).is_err());
        let mut retained = editor_options(&source, &security, &metrics);
        retained.editor_source_directories = None;
        retained.remote_policy = Some(&first);
        let retained = build_editor_fixture(&path, &stores, &source, retained)
            .await
            .unwrap();
        assert_eq!(retained.network_context.as_deref(), Some(&first_network));
        assert_eq!(
            retained
                .engine
                .current_selection("Network")
                .await
                .as_deref(),
            Some("DIRECT")
        );
        assert_eq!(first.general.dns_server.as_deref(), Some("192.0.2.53"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_snapshot_serves_mitm_http_with_draft_ca_and_preserves_active_trust() {
        use crate::runtime::http_inspect::InspectAction;
        use crate::runtime::inbound::{ConnectionActivity, InboundCtx};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        async fn exchange_h2(snapshot: &RuntimeSnapshot, host: &str, ca: &[u8], body: &[u8]) {
            use base64::Engine as _;

            let capture = Arc::new(crate::runtime::http_capture::HttpCaptureStore::new(
                snapshot
                    .profile_path
                    .parent()
                    .unwrap()
                    .join(format!("capture-h2-{:032x}", rand::random::<u128>())),
            ));
            capture
                .configure(crate::runtime::ControlHttpCaptureSettings {
                    enabled: true,
                    capture_bodies: true,
                    ..Default::default()
                })
                .await
                .unwrap();
            let ctx = InboundCtx {
                router: Arc::clone(&snapshot.router),
                general: Arc::clone(&snapshot.general),
                dns: Arc::clone(&snapshot.dns),
                geoip: Arc::clone(&snapshot.geoip),
                proxy_auth: None,
                in_port: 18080,
                activity: ConnectionActivity::channel().0,
                udp_session_idle_timeout: std::time::Duration::from_secs(60),
                http_inspect: Arc::clone(&snapshot.http_inspect),
                http_capture: Arc::clone(&capture),
                process: Default::default(),
            };
            let mut roots = rustls::RootCertStore::empty();
            roots
                .add(rustls_pki_types::CertificateDer::from(ca.to_vec()))
                .unwrap();
            let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
            config.alpn_protocols = vec![b"h2".to_vec()];
            let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
            let (client, server) = tokio::io::duplex(16 * 1024);
            let (server_finished, server_retired) = tokio::sync::oneshot::channel();
            let client_exchange = async {
                let mut tls = connector
                    .connect(
                        rustls_pki_types::ServerName::try_from(host.to_string()).unwrap(),
                        client,
                    )
                    .await
                    .unwrap();
                assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
                let (mut sender, connection) = h2::client::handshake(&mut tls).await.unwrap();
                let requests = async {
                    for method in ["GET", "HEAD", "POST"] {
                        sender = sender.ready().await.unwrap();
                        let request = http::Request::builder()
                            .method(method)
                            .uri(format!("https://{host}/original"))
                            .header("X-Mock", "original")
                            .body(())
                            .unwrap();
                        let (response, mut send_body) =
                            sender.send_request(request, method != "POST").unwrap();
                        if method == "POST" {
                            send_body
                                .send_data(bytes::Bytes::from_static(b"original"), true)
                                .unwrap();
                        }
                        let response = response.await.unwrap();
                        assert_eq!(response.status(), 201);
                        assert_eq!(response.headers()["content-length"], body.len().to_string());
                        let mut response_body = response.into_body();
                        let mut received = Vec::new();
                        while let Some(chunk) = response_body.data().await {
                            let chunk = chunk.unwrap();
                            received.extend_from_slice(&chunk);
                            response_body
                                .flow_control()
                                .release_capacity(chunk.len())
                                .unwrap();
                        }
                        let expected = if method == "HEAD" { &[][..] } else { body };
                        assert_eq!(received, expected);
                    }
                    drop(sender);
                };
                let (driver_result, ()) = tokio::join!(connection, requests);
                driver_result.unwrap();
                tls.shutdown().await.unwrap();
                server_retired.await.unwrap();
            };
            let (server_result, ()) =
                tokio::time::timeout(std::time::Duration::from_secs(5), async {
                    tokio::join!(
                        async {
                            let result = crate::runtime::inbound::run_inspect_session(
                                &ctx,
                                &snapshot.engine,
                                server,
                                &[],
                                "127.0.0.1:18081".parse().unwrap(),
                                InspectAction::MitmTls { host: host.into() },
                                443,
                            )
                            .await;
                            let _ = server_finished.send(());
                            result
                        },
                        client_exchange,
                    )
                })
                .await
                .expect("HTTP/2 MITM exchange exceeded the test deadline");
            server_result.unwrap();
            let records = capture.records().await;
            assert_eq!(records.records.len(), 3);
            for method in ["GET", "HEAD", "POST"] {
                assert!(records.records.iter().any(|record| record.method == method));
            }
            for record in records.records {
                let record = capture.record(record.id).await.unwrap();
                let expected = if record.method == "HEAD" {
                    &[][..]
                } else {
                    body
                };
                assert!(record.error.is_none());
                assert_eq!(record.status_code, Some(201));
                assert_eq!(record.url, format!("https://{host}/test"));
                assert!(record.request_headers.iter().any(|header| {
                    header.name.eq_ignore_ascii_case("X-Mock") && header.value.as_bytes() == body
                }));
                let request_body = if record.method == "POST" {
                    body
                } else {
                    &[][..]
                };
                assert_eq!(record.request_body_bytes, request_body.len() as u64);
                assert!(!record.request_body_truncated);
                assert_eq!(
                    base64::engine::general_purpose::STANDARD
                        .decode(record.request_body_base64.unwrap_or_default())
                        .unwrap(),
                    request_body
                );
                assert_eq!(record.response_body_bytes, expected.len() as u64);
                assert!(!record.response_body_truncated);
                assert_eq!(
                    base64::engine::general_purpose::STANDARD
                        .decode(record.response_body_base64.unwrap_or_default())
                        .unwrap(),
                    expected
                );
                assert!(record.response_headers.iter().any(|header| {
                    header.name.eq_ignore_ascii_case("content-length")
                        && header.value == body.len().to_string()
                }));
            }
        }

        async fn exchange(
            snapshot: &RuntimeSnapshot,
            host: &str,
            ca: &[u8],
            body: &[u8],
            trusted: bool,
        ) {
            let peer = "127.0.0.1:18080".parse::<std::net::SocketAddr>().unwrap();
            let ctx = InboundCtx {
                router: Arc::clone(&snapshot.router),
                general: Arc::clone(&snapshot.general),
                dns: Arc::clone(&snapshot.dns),
                geoip: Arc::clone(&snapshot.geoip),
                proxy_auth: None,
                in_port: 18080,
                activity: ConnectionActivity::channel().0,
                udp_session_idle_timeout: std::time::Duration::from_secs(60),
                http_inspect: Arc::clone(&snapshot.http_inspect),
                http_capture: Arc::new(crate::runtime::http_capture::HttpCaptureStore::new(
                    snapshot.profile_path.parent().unwrap().join("test-capture"),
                )),
                process: Default::default(),
            };
            let action = ctx
                .http_inspect
                .named_action(&ctx.general, peer.ip(), host, 443);
            assert_eq!(action, InspectAction::MitmTls { host: host.into() });
            let mapped = ctx
                .http_inspect
                .map_local
                .resolve(&format!("https://{host}/test"))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(mapped.body, body);
            let expected = mapped.bytes("GET");
            let mut roots = rustls::RootCertStore::empty();
            roots
                .add(rustls_pki_types::CertificateDer::from(ca.to_vec()))
                .unwrap();
            let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
            config.alpn_protocols = vec![b"http/1.1".to_vec()];
            let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
            let (client, server) = tokio::io::duplex(16 * 1024);
            let client_exchange = async {
                let mut tls = connector
                    .connect(
                        rustls_pki_types::ServerName::try_from(host.to_string()).unwrap(),
                        client,
                    )
                    .await?;
                assert_eq!(
                    tls.get_ref().1.alpn_protocol(),
                    Some(b"http/1.1".as_slice())
                );
                tls.write_all(
                    format!("GET /test HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")
                        .as_bytes(),
                )
                .await?;
                let mut response = vec![0; expected.len()];
                tls.read_exact(&mut response).await?;
                Ok::<_, std::io::Error>(response)
            };
            let (server_result, client_result) =
                tokio::time::timeout(std::time::Duration::from_secs(5), async {
                    tokio::join!(
                        crate::runtime::inbound::run_inspect_session(
                            &ctx,
                            &snapshot.engine,
                            server,
                            &[],
                            peer,
                            action,
                            443,
                        ),
                        client_exchange,
                    )
                })
                .await
                .expect("MITM session exceeded the test deadline");
            if trusted {
                assert_eq!(client_result.unwrap(), expected);
                server_result.unwrap();
            } else {
                let error = client_result.expect_err("a different CA must not be trusted");
                assert!(
                    error
                        .get_ref()
                        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
                        .is_some_and(|error| matches!(
                            error,
                            rustls::Error::InvalidCertificate(
                                rustls::CertificateError::UnknownIssuer
                                    | rustls::CertificateError::BadSignature
                            )
                        )),
                    "different CA must fail certificate verification: {error:?}"
                );
                assert!(format!("{:#}", server_result.unwrap_err()).contains("MITM TLS handshake"));
            }
        }

        let fixture = EditorFixture::new();
        let source = fixture.source();
        let path = fixture.0.join("Owner.conf");
        let (old_p12, old_ca) = crate::runtime::policy::test_ca_pkcs12("mock-secret");
        let (draft_p12, draft_ca) = crate::runtime::policy::test_ca_pkcs12("mock-secret");
        let original = format!(
            "[General]\nread-etc-hosts=false\n[MITM]\nenabled=true\nhostname=old.example.test\nh2=false\nca-p12={old_p12}\nca-passphrase=mock-secret\n[Map Local]\n^https://.*\\.example\\.test/ data-type=text data=old status-code=201\n[Rule]\nFINAL,DIRECT\n"
        );
        std::fs::write(&path, &original).unwrap();
        let security = ListenerSecurityConfig::new(Default::default(), false);
        let metrics = crate::runtime::stats::RuntimeMetrics::new();
        let active_stores = RuntimeStores::open_for_editor(&path, &source.state_dir).await;
        let mut active_options = editor_options(&source, &security, &metrics);
        active_options.editor_source_directories = None;
        let active = build_editor_fixture(&path, &active_stores, &source, active_options)
            .await
            .unwrap();
        let physical = active
            .dns
            .capture_editor_physical_network(&active.engine)
            .unwrap();
        let active_before = tree_bytes(source.cache_dir.parent().unwrap());
        let mut storage = fixture.storage(&source);
        let lease = storage.lease().unwrap();
        let stores = RuntimeStores::open_for_editor(&path, &lease.directories().state_dir).await;
        let draft = original
            .replace(&old_p12, &draft_p12)
            .replace("old.example.test", "draft.example.test")
            .replace("data=old", "data=draft");
        let mut namespace = crate::runtime::provider::remote_include::ProfileWithDocuments {
            profile: crate::profile::parse_file_with_local_sources(
                &path,
                &ParseOptions::default(),
                std::collections::HashMap::from([(path.canonicalize().unwrap(), draft.clone())]),
            )
            .unwrap(),
            remote_documents: Default::default(),
            remote_resources: Vec::new(),
        };
        let definition = crate::profile::parse_proxy_definition("direct").unwrap();
        let (candidate, _) = load_editor_snapshot_with_draft(
            &path,
            2,
            &stores,
            lease.directories(),
            editor_options(&source, &security, &metrics),
            &definition,
            crate::runtime::snapshot::EditorPreview {
                physical: &physical,
                namespace: &namespace,
            },
        )
        .await
        .unwrap();
        let client = "127.0.0.1".parse().unwrap();
        assert_eq!(
            candidate.http_inspect.named_action(
                &candidate.general,
                client,
                "old.example.test",
                443
            ),
            InspectAction::None
        );
        assert_eq!(
            active
                .http_inspect
                .named_action(&active.general, client, "draft.example.test", 443),
            InspectAction::None
        );
        exchange(&active, "old.example.test", &old_ca, b"old", true).await;
        exchange(&candidate, "draft.example.test", &draft_ca, b"draft", true).await;
        exchange(&candidate, "draft.example.test", &old_ca, b"draft", false).await;
        exchange(&active, "old.example.test", &draft_ca, b"old", false).await;
        namespace.profile = crate::profile::parse_file_with_local_sources(
            &path,
            &ParseOptions::default(),
            std::collections::HashMap::from([(
                path.canonicalize().unwrap(),
                draft.replace("ca-passphrase=mock-secret", "ca-passphrase=mock-wrong"),
            )]),
        )
        .unwrap();
        let error = load_editor_snapshot_with_draft(
            &path,
            3,
            &stores,
            lease.directories(),
            editor_options(&source, &security, &metrics),
            &definition,
            crate::runtime::snapshot::EditorPreview {
                physical: &physical,
                namespace: &namespace,
            },
        )
        .await
        .err()
        .expect("incorrect CA passphrase must reject the candidate");
        assert_eq!(error.to_string(), "load HTTP inspection");
        assert!(format!("{error:#}").contains("CA PKCS#12 data or passphrase is invalid"));
        exchange(&active, "old.example.test", &old_ca, b"old", true).await;
        exchange(&candidate, "draft.example.test", &draft_ca, b"draft", true).await;
        namespace.profile = crate::profile::parse_file_with_local_sources(
            &path,
            &ParseOptions::default(),
            std::collections::HashMap::from([(
                path.canonicalize().unwrap(),
                draft.replace("h2=false", "h2=true").replace(
                    "[Map Local]\n^https://.*\\.example\\.test/",
                    "[Header Rewrite]\nhttp-request ^https://draft\\.example\\.test/original$ header-replace X-Mock draft\n[URL Rewrite]\n^https://draft\\.example\\.test/original$ https://draft.example.test/test header\n[Body Rewrite]\nhttp-request ^https://draft\\.example\\.test/test$ original draft\n[Map Local]\n^https://draft\\.example\\.test/test$",
                ),
            )]),
        )
        .unwrap();
        let (h2_candidate, _) = load_editor_snapshot_with_draft(
            &path,
            3,
            &stores,
            lease.directories(),
            editor_options(&source, &security, &metrics),
            &definition,
            crate::runtime::snapshot::EditorPreview {
                physical: &physical,
                namespace: &namespace,
            },
        )
        .await
        .unwrap();
        exchange_h2(&h2_candidate, "draft.example.test", &draft_ca, b"draft").await;
        drop(h2_candidate);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
        assert_eq!(
            tree_bytes(source.cache_dir.parent().unwrap()),
            active_before
        );
        drop(candidate);
        drop(stores);
        drop(lease);
        storage.cleanup().unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_snapshot_applies_http_drafts_without_changing_active_state() {
        use crate::runtime::http_inspect::{BodyDirection, UrlRewriteOutcome};

        let fixture = EditorFixture::new();
        let source = fixture.source();
        let path = fixture.0.join("Owner.conf");
        let original = "[General]\nread-etc-hosts=false\n[URL Rewrite]\n^http://app.example.test/ http://old.example.test/ 302\n[Header Rewrite]\nhttp-request ^http://app.example.test/ header-add X-Editor old\n[Body Rewrite]\nhttp-response ^http://app.example.test/ before old\n[Map Local]\n^http://app.example.test/ data=old.bin status-code=200\n[Rule]\nFINAL,DIRECT\n";
        std::fs::write(&path, original).unwrap();
        std::fs::write(fixture.0.join("old.bin"), b"old\0response").unwrap();
        let mapping = fixture.0.join("draft.bin");
        std::fs::write(&mapping, b"draft\0response").unwrap();
        let security = ListenerSecurityConfig::new(Default::default(), false);
        let metrics = crate::runtime::stats::RuntimeMetrics::new();
        let active_stores = RuntimeStores::open_for_editor(&path, &source.state_dir).await;
        let mut active_options = editor_options(&source, &security, &metrics);
        active_options.editor_source_directories = None;
        let active = build_editor_fixture(&path, &active_stores, &source, active_options)
            .await
            .unwrap();
        let physical = active
            .dns
            .capture_editor_physical_network(&active.engine)
            .unwrap();
        let active_before = tree_bytes(source.cache_dir.parent().unwrap());
        let mut storage = fixture.storage(&source);
        let lease = storage.lease().unwrap();
        let stores = RuntimeStores::open_for_editor(&path, &lease.directories().state_dir).await;
        let draft = original
            .replace("old", "draft")
            .replace("status-code=200", "status-code=201");
        let mut namespace = crate::runtime::provider::remote_include::ProfileWithDocuments {
            profile: crate::profile::parse_file_with_local_sources(
                &path,
                &ParseOptions::default(),
                std::collections::HashMap::from([(path.canonicalize().unwrap(), draft.clone())]),
            )
            .unwrap(),
            remote_documents: Default::default(),
            remote_resources: Vec::new(),
        };
        let definition = crate::profile::parse_proxy_definition("direct").unwrap();
        let (candidate, _) = load_editor_snapshot_with_draft(
            &path,
            2,
            &stores,
            lease.directories(),
            editor_options(&source, &security, &metrics),
            &definition,
            crate::runtime::snapshot::EditorPreview {
                physical: &physical,
                namespace: &namespace,
            },
        )
        .await
        .unwrap();

        async fn assert_http(snapshot: &RuntimeSnapshot, value: &str, status: u16, content: &[u8]) {
            let url = "http://app.example.test/path";
            assert_eq!(
                snapshot
                    .http_inspect
                    .rewrite
                    .apply_url_rewrite(url, None, None),
                UrlRewriteOutcome::Redirect {
                    status: 302,
                    location: format!("http://{value}.example.test/path")
                }
            );
            let mut headers = Vec::new();
            snapshot
                .http_inspect
                .rewrite
                .apply_request_headers(url, &mut headers)
                .unwrap();
            assert_eq!(headers, [("X-Editor".into(), value.into())]);
            let mut body = b"before\n".to_vec();
            assert!(
                snapshot
                    .http_inspect
                    .body
                    .apply(BodyDirection::Response, url, &mut body)
            );
            assert_eq!(body, format!("{value}\n").as_bytes());
            let mapped = snapshot
                .http_inspect
                .map_local
                .resolve(url)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(mapped.status, status);
            assert_eq!(mapped.body, content);
        }
        assert_http(&active, "old", 200, b"old\0response").await;
        assert_http(&candidate, "draft", 201, b"draft\0response").await;
        std::fs::write(&mapping, b"changed after preparation").unwrap();
        // The private candidate freezes mapping bytes, not just its file path.
        assert_http(&candidate, "draft", 201, b"draft\0response").await;
        let invalid = draft.replace("before draft", "[ draft");
        namespace.profile = crate::profile::parse_file_with_local_sources(
            &path,
            &ParseOptions::default(),
            std::collections::HashMap::from([(path.canonicalize().unwrap(), invalid)]),
        )
        .unwrap();
        let error = load_editor_snapshot_with_draft(
            &path,
            3,
            &stores,
            lease.directories(),
            editor_options(&source, &security, &metrics),
            &definition,
            crate::runtime::snapshot::EditorPreview {
                physical: &physical,
                namespace: &namespace,
            },
        )
        .await
        .err()
        .expect("invalid body rewrite must reject the candidate");
        assert_eq!(error.to_string(), "load HTTP inspection");
        assert!(format!("{error:#}").contains("invalid body rewrite regular expression"));
        let disabled_source = draft.replace(
            "read-etc-hosts=false",
            "read-etc-hosts=false\nhttp-rewrite-enabled=false",
        );
        namespace.profile = crate::profile::parse_file_with_local_sources(
            &path,
            &ParseOptions::default(),
            std::collections::HashMap::from([(path.canonicalize().unwrap(), disabled_source)]),
        )
        .unwrap();
        std::fs::remove_file(&mapping).unwrap();
        let (disabled, _) = load_editor_snapshot_with_draft(
            &path,
            4,
            &stores,
            lease.directories(),
            editor_options(&source, &security, &metrics),
            &definition,
            crate::runtime::snapshot::EditorPreview {
                physical: &physical,
                namespace: &namespace,
            },
        )
        .await
        .unwrap();
        assert!(!disabled.general.http_rewrite_enabled);
        assert!(disabled.http_inspect.rewrite.url.is_empty());
        assert!(disabled.http_inspect.rewrite.headers.is_empty());
        assert!(disabled.http_inspect.body.is_empty());
        assert!(disabled.http_inspect.map_local.is_empty());
        drop(disabled);
        assert_http(&active, "old", 200, b"old\0response").await;
        assert_http(&candidate, "draft", 201, b"draft\0response").await;
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
        assert_eq!(
            tree_bytes(source.cache_dir.parent().unwrap()),
            active_before
        );
        let engine = Arc::downgrade(&candidate.engine);
        drop(candidate);
        assert!(engine.upgrade().is_none());
        drop(stores);
        drop(lease);
        storage.cleanup().unwrap();
    }

    #[cfg(all(unix, feature = "scripting"))]
    #[tokio::test]
    async fn editor_snapshot_executes_edited_host_scripts_without_changing_active_state() {
        let fixture = EditorFixture::new();
        let source = fixture.source();
        let path = fixture.0.join("Owner.conf");
        let script = fixture.0.join("dns.js");
        let original = "[General]\nread-etc-hosts = false\n[Script]\nResolver = type=dns,script-path=dns.js\n[Host]\nstatic.example.test = 192.0.2.10\n*.example.test = script:resolver\n[Rule]\nFINAL,DIRECT\n";
        std::fs::write(&path, original).unwrap();
        std::fs::write(&script, "$done({address:'192.0.2.1',ttl:300});").unwrap();
        let security = ListenerSecurityConfig::new(Default::default(), false);
        let metrics = crate::runtime::stats::RuntimeMetrics::new();
        let active_stores = RuntimeStores::open_for_editor(&path, &source.state_dir).await;
        let mut active_options = editor_options(&source, &security, &metrics);
        active_options.editor_source_directories = None;
        let active = build_editor_fixture(&path, &active_stores, &source, active_options)
            .await
            .unwrap();
        assert_eq!(
            active.dns.resolve("active.example.test").await,
            ["192.0.2.1".parse::<std::net::IpAddr>().unwrap()]
        );
        let physical = active
            .dns
            .capture_editor_physical_network(&active.engine)
            .unwrap();
        let active_before = tree_bytes(source.cache_dir.parent().unwrap());
        let mut storage = fixture.storage(&source);
        let lease = storage.lease().unwrap();
        let stores = RuntimeStores::open_for_editor(&path, &lease.directories().state_dir).await;
        std::fs::write(
            &script,
            "$persistentStore.write('draft-only','calls'); $done({address:'192.0.2.2',ttl:300});",
        )
        .unwrap();
        let definition = crate::profile::parse_proxy_definition("direct").unwrap();
        let namespace = crate::runtime::provider::remote_include::ProfileWithDocuments {
            profile: crate::profile::parse_file(&path, &ParseOptions::default()).unwrap(),
            remote_documents: Default::default(),
            remote_resources: Vec::new(),
        };
        let (candidate, _) = load_editor_snapshot_with_draft(
            &path,
            2,
            &stores,
            lease.directories(),
            editor_options(&source, &security, &metrics),
            &definition,
            crate::runtime::snapshot::EditorPreview {
                physical: &physical,
                namespace: &namespace,
            },
        )
        .await
        .unwrap();
        for (host, address) in [
            ("draft.example.test", "192.0.2.2"),
            ("target.example.test", "192.0.2.2"),
            ("static.example.test", "192.0.2.10"),
        ] {
            assert_eq!(
                candidate.dns.resolve(host).await,
                [address.parse::<std::net::IpAddr>().unwrap()]
            );
        }
        assert_eq!(
            tree_bytes(source.cache_dir.parent().unwrap()),
            active_before
        );
        assert_eq!(
            active.dns.resolve("uncached.example.test").await,
            ["192.0.2.1".parse::<std::net::IpAddr>().unwrap()]
        );
        let invalid = original.replace("script:resolver", "script:Missing");
        std::fs::write(&path, &invalid).unwrap();
        let error = build_editor_fixture(
            &path,
            &stores,
            lease.directories(),
            editor_options(&source, &security, &metrics),
        )
        .await
        .err()
        .expect("invalid candidate must be rejected");
        assert!(format!("{error:#}").contains("validate DNS script references"));
        assert_eq!(
            active.dns.resolve("after-failure.example.test").await,
            ["192.0.2.1".parse::<std::net::IpAddr>().unwrap()]
        );
        assert_eq!(
            candidate
                .dns
                .resolve("candidate-after-failure.example.test")
                .await,
            ["192.0.2.2".parse::<std::net::IpAddr>().unwrap()]
        );
        assert_eq!(
            tree_bytes(source.cache_dir.parent().unwrap()),
            active_before
        );
        let engine = Arc::downgrade(&candidate.engine);
        let dns = Arc::downgrade(&candidate.dns);
        drop(candidate);
        assert!(engine.upgrade().is_none());
        assert!(dns.upgrade().is_none());
        drop(stores);
        drop(lease);
        storage.cleanup().unwrap();
    }

    #[cfg(all(unix, feature = "scripting"))]
    #[tokio::test]
    async fn snapshot_validates_expanded_host_script_references() {
        let fixture = EditorFixture::new();
        let source = fixture.source();
        let path = fixture.0.join("Owner.conf");
        std::fs::write(
            fixture.0.join("dns.js"),
            "$done({addresses:['203.0.113.1']});\n",
        )
        .unwrap();
        std::fs::write(
            fixture.0.join("domains.list"),
            "probe.example.test\nother.example.test\n",
        )
        .unwrap();
        std::fs::write(
            fixture.0.join("rules.list"),
            "DOMAIN,probe.example.test\nDOMAIN,other.example.test\n",
        )
        .unwrap();
        let security = ListenerSecurityConfig::new(Default::default(), false);
        let metrics = Arc::new(crate::runtime::stats::RuntimeMetrics::default());
        let stores = RuntimeStores::open_for_editor(&path, &source.state_dir).await;
        let mut options = editor_options(&source, &security, &metrics);
        options.editor_source_directories = None;
        for (host, action, count) in [
            ("probe.example.test", "script:resolver", 1),
            ("*.example.test", "script:resolver", 1),
            ("DOMAIN-SET:domains.list", "server:127.0.0.1", 2),
            ("RULE-SET:rules.list", "203.0.113.1", 2),
        ] {
            assert!(crate::runtime::dns::inspect_host_mapping(host, action).is_ok());
            let text = format!(
                "[Script]\nResolver = type=dns,script-path=dns.js\n[Host]\n{host} = {action}\n[Rule]\nFINAL,DIRECT\n"
            );
            std::fs::write(&path, &text).unwrap();
            let baseline = build_editor_fixture(&path, &stores, &source, options)
                .await
                .unwrap();
            assert_eq!(baseline.dns.config().host_mappings.len(), count);
            if crate::profile::host_set_reference(host).is_some() {
                assert!(
                    crate::runtime::dns::inspect_host_mapping(host, "script:resolver").is_err()
                );
                std::fs::write(&path, text.replace(action, "script:resolver")).unwrap();
                let error = build_editor_fixture(&path, &stores, &source, options)
                    .await
                    .err()
                    .expect("unsupported Host set action must reject the candidate");
                assert!(format!("{error:#}").contains("load [Host] rule-set bindings"));
                for value in ["alias.example.test", "alias.example.test, server:127.0.0.1"] {
                    assert!(crate::runtime::dns::inspect_host_mapping(host, value).is_ok());
                    std::fs::write(&path, text.replace(action, value)).unwrap();
                    let aliased = build_editor_fixture(&path, &stores, &source, options)
                        .await
                        .unwrap();
                    assert_eq!(aliased.dns.config().host_mappings.len(), count);
                }
                continue;
            }
            for invalid in [
                text.replace("script:resolver", "script:Missing"),
                text.replace("type=dns", "type=rule"),
            ] {
                std::fs::write(&path, invalid).unwrap();
                let error = build_editor_fixture(&path, &stores, &source, options)
                    .await
                    .err()
                    .expect("unknown or wrong-type host script must reject the candidate");
                assert!(format!("{error:#}").contains("validate DNS script references"));
                assert!(!format!("{error:#}").contains("Missing"));
                assert!(!format!("{error:#}").contains("Resolver"));
            }
            assert_eq!(baseline.revision, 1);
            assert_eq!(
                baseline.scripts.find("Resolver").unwrap().kind,
                crate::runtime::script::ScriptKind::Dns
            );
        }
    }

    #[cfg(all(unix, feature = "scripting"))]
    #[tokio::test]
    async fn snapshot_validates_expanded_rule_script_references() {
        let fixture = EditorFixture::new();
        let source = fixture.source();
        let path = fixture.0.join("Owner.conf");
        let rules = fixture.0.join("rules.list");
        std::fs::write(
            &path,
            "[Script]\nGate = true\n[Rule]\nRULE-SET,rules.list,REJECT\nFINAL,DIRECT\n",
        )
        .unwrap();
        std::fs::write(&rules, "SCRIPT,gate\n").unwrap();
        let security = ListenerSecurityConfig::new(Default::default(), false);
        let metrics = Arc::new(crate::runtime::stats::RuntimeMetrics::default());
        let stores = RuntimeStores::open_for_editor(&path, &source.state_dir).await;
        let mut options = editor_options(&source, &security, &metrics);
        options.editor_source_directories = None;
        let baseline = build_editor_fixture(&path, &stores, &source, options)
            .await
            .unwrap();
        for rule in [
            "SCRIPT,Missing\n",
            "AND,((DOMAIN,probe.example.test),(SCRIPT,Missing))\n",
            "OR,((DOMAIN,probe.example.test),(SCRIPT,Missing))\n",
            "NOT,((SCRIPT,Missing))\n",
        ] {
            std::fs::write(&rules, rule).unwrap();
            let error = build_editor_fixture(&path, &stores, &source, options)
                .await
                .err()
                .expect("unknown expanded rule script must reject the candidate");
            assert!(format!("{error:#}").contains("validate routing script references"));
            assert!(!format!("{error:#}").contains("Missing"));
        }
        std::fs::write(fixture.0.join("dns.js"), "$done({});\n").unwrap();
        std::fs::write(&path, "[Script]\nGate = type=dns,script-path=dns.js\n[Rule]\nRULE-SET,rules.list,REJECT\nFINAL,DIRECT\n").unwrap();
        std::fs::write(&rules, "SCRIPT,Gate\n").unwrap();
        let error = build_editor_fixture(&path, &stores, &source, options)
            .await
            .err()
            .expect("DNS script cannot satisfy a rule script reference");
        assert!(format!("{error:#}").contains("validate routing script references"));
        assert!(!format!("{error:#}").contains("Gate"));
        assert_eq!(baseline.revision, 1);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn snapshot_validates_group_members_after_loading_policy_resources() {
        let fixture = EditorFixture::new();
        let source = fixture.source();
        let path = fixture.0.join("Owner.conf");
        std::fs::write(fixture.0.join("nodes.list"), "NodeA = direct\n").unwrap();
        let text = "[Proxy Group]\nProvider = select,policy-path=nodes.list\nChoice = select,NodeA,DIRECT\n[Rule]\nFINAL,Choice\n";
        std::fs::write(&path, text).unwrap();
        let security = ListenerSecurityConfig::new(Default::default(), false);
        let metrics = Arc::new(crate::runtime::stats::RuntimeMetrics::default());
        let stores = RuntimeStores::open_for_editor(&path, &source.state_dir).await;
        let mut options = editor_options(&source, &security, &metrics);
        options.editor_source_directories = None;
        let baseline = build_editor_fixture(&path, &stores, &source, options)
            .await
            .unwrap();
        assert!(baseline.engine.table().has_policy("NodeA"));
        std::fs::write(
            &path,
            text.replace("select,NodeA,DIRECT", "select,Missing,DIRECT"),
        )
        .unwrap();
        let error = build_editor_fixture(&path, &stores, &source, options)
            .await
            .err()
            .expect("unknown group member must reject the candidate");
        assert!(format!("{error:#}").contains("validate group policy references"));
        assert!(!format!("{error:#}").contains("Missing"));
        assert_eq!(baseline.revision, 1);
        assert!(baseline.engine.table().has_policy("NodeA"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn snapshot_validates_rule_targets_after_loading_policy_resources() {
        let fixture = EditorFixture::new();
        let source = fixture.source();
        let path = fixture.0.join("Owner.conf");
        let rules = fixture.0.join("Rules.conf");
        std::fs::write(fixture.0.join("nodes.list"), "NodeA = direct\n").unwrap();
        let text = "[Proxy Group]\nProvider = select,policy-path=nodes.list\n[Rule]\n#!include Rules.conf\n";
        std::fs::write(&path, text).unwrap();
        std::fs::write(&rules, "[Rule]\nFINAL,NodeA\n").unwrap();
        let security = ListenerSecurityConfig::new(Default::default(), false);
        let metrics = Arc::new(crate::runtime::stats::RuntimeMetrics::default());
        let stores = RuntimeStores::open_for_editor(&path, &source.state_dir).await;
        let mut options = editor_options(&source, &security, &metrics);
        options.editor_source_directories = None;
        let baseline = build_editor_fixture(&path, &stores, &source, options)
            .await
            .unwrap();
        assert!(baseline.engine.table().has_policy("NodeA"));
        std::fs::write(&rules, "[Rule]\nFINAL,Missing\n").unwrap();
        let error = build_editor_fixture(&path, &stores, &source, options)
            .await
            .err()
            .expect("unknown routing target must reject the candidate");
        assert!(format!("{error:#}").contains("validate routing policy references"));
        assert!(!format!("{error:#}").contains("Missing"));
        assert_eq!(baseline.revision, 1);
        assert!(baseline.engine.table().has_policy("NodeA"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
    }

    #[cfg(unix)]
    fn tree_bytes(root: &Path) -> BTreeMap<std::path::PathBuf, Option<Vec<u8>>> {
        let mut result = BTreeMap::new();
        for entry in std::fs::read_dir(root).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                result.insert(path.clone(), None);
                result.extend(tree_bytes(&path));
            } else {
                result.insert(path.clone(), Some(std::fs::read(path).unwrap()));
            }
        }
        result
    }

    #[cfg(all(unix, feature = "scripting"))]
    #[tokio::test]
    async fn snapshot_binds_registered_identity_by_owner_without_seeding_editor_storage() {
        use crate::runtime::outbound::{Outbound, tailscale};
        let fixture = EditorFixture::new();
        let source = fixture.source();
        let path = fixture.0.join("Owner.conf");
        let text = "[General]\nipv6=false\n[Proxy]\nmock-one=tailscale,section-name=mock-tailnet\nmock-two=tailscale,section-name=mock-tailnet\n[Tailscale mock-tailnet]\ninteractive-login=true\ncontrol-url=https://control.example.test\n[Rule]\nFINAL,DIRECT\n";
        std::fs::write(&path, text).unwrap();
        let profile = parse_str(text, &ParseOptions::default()).unwrap();
        let baseline = tailscale::config_from_profile(&profile, "mock-tailnet").unwrap();
        tailscale::registry::fixtures::install_fixture(
            &path,
            &baseline,
            &source.state_dir,
            "11111111111111111111111111111111",
        );
        let security = ListenerSecurityConfig::new(Default::default(), false);
        let metrics = Arc::new(crate::runtime::stats::RuntimeMetrics::default());
        let stores = RuntimeStores::open_for_editor(&path, &source.state_dir).await;
        let mut runtime_options = editor_options(&source, &security, &metrics);
        runtime_options.editor_source_directories = None;
        let runtime = build_editor_fixture(&path, &stores, &source, runtime_options)
            .await
            .unwrap();
        let table = runtime.engine.table();
        let Outbound::Tailscale(first) = &table.find_leaf("mock-one").unwrap().outbound else {
            panic!("Tailscale leaf expected")
        };
        let Outbound::Tailscale(second) = &table.find_leaf("mock-two").unwrap().outbound else {
            panic!("Tailscale leaf expected")
        };
        assert!(Arc::ptr_eq(first, second));
        assert_ne!(first.history_fingerprint(), baseline.history_fingerprint());
        let before = tree_bytes(&source.state_dir);
        let mut storage = fixture.storage(&source);
        let lease = storage.lease().unwrap();
        let private_stores =
            RuntimeStores::open_for_editor(&path, &lease.directories().state_dir).await;
        let editor = build_editor_fixture(
            &path,
            &private_stores,
            lease.directories(),
            editor_options(&source, &security, &metrics),
        )
        .await
        .unwrap();
        let editor_table = editor.engine.table();
        let Outbound::Tailscale(editor_config) =
            &editor_table.find_leaf("mock-one").unwrap().outbound
        else {
            panic!("Tailscale leaf expected")
        };
        assert_eq!(
            editor_config.history_fingerprint(),
            baseline.history_fingerprint()
        );
        assert_eq!(tree_bytes(&source.state_dir), before);
        assert!(!lease.directories().state_dir.join("tailscale").exists());
        drop(editor);
        drop(private_stores);
        drop(lease);
        storage.cleanup().unwrap();
    }

    #[cfg(all(unix, feature = "scripting"))]
    #[tokio::test]
    async fn editor_snapshot_reads_source_dependencies_with_private_runtime_directories() {
        use crate::runtime::provider::remote_cache::cache_file;
        let fixture = EditorFixture::new();
        let source = fixture.source();
        let mut storage = fixture.storage(&source);
        let lease = storage.lease().unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let include = format!("{base}/profile");
        let rules = format!("{base}/rules");
        let script = format!("{base}/script");
        for (namespace, url, body) in [
            ("include", &include, "[Proxy]\nCached = direct\n"),
            ("ruleset", &rules, "DOMAIN,hit.example.test\n"),
            ("scripts", &script, "$done({});\n"),
        ] {
            std::fs::create_dir_all(source.cache_dir.join(namespace)).unwrap();
            std::fs::write(cache_file(&source.cache_dir, namespace, url), body).unwrap();
        }
        let modules = crate::runtime::modules::ModuleCatalog::at(source.state_dir.join("modules"));
        modules
            .install(
                "Mock",
                "https://modules.example.test/mock",
                b"#!name=Mock\n[General]\nread-etc-hosts = false\n",
            )
            .unwrap();
        let path = source.cache_dir.parent().unwrap().join("Edited.conf");
        std::fs::write(&path, format!("[General]\ndns-server = 192.0.2.53\nipv6 = true\n[Proxy]\n#!include {include}\n[Script]\nCachedScript = type=generic,script-path={script}\n[Rule]\nRULE-SET,{rules},DIRECT\nFINAL,Cached\n")).unwrap();
        let source_before = tree_bytes(source.cache_dir.parent().unwrap());
        let stores = RuntimeStores::open_for_reload(&path, &lease.directories().state_dir).await;
        let security = ListenerSecurityConfig::new(Default::default(), false);
        let metrics = crate::runtime::stats::RuntimeMetrics::new();
        let options = editor_options(&source, &security, &metrics);
        let snapshot = build_editor_fixture(&path, &stores, lease.directories(), options)
            .await
            .unwrap();
        assert!(snapshot.engine.table().has_policy("Cached"));
        let draft = crate::profile::parse_proxy_definition(
            "http, draft.example.test, 8080, underlying-proxy=Cached",
        )
        .unwrap();
        let (draft_table, target) = snapshot
            .engine
            .table()
            .with_proxy_editor_draft(&draft, &snapshot.profile)
            .unwrap();
        assert!(draft_table.has_policy(&target));
        assert!(!snapshot.engine.table().has_policy(&target));
        assert!(!snapshot.general.read_etc_hosts);
        assert!(snapshot.scripts.find("CachedScript").is_some());
        assert!(snapshot.general.ipv6);
        assert_eq!(snapshot.router.rule_count(), 2);
        assert_eq!(
            snapshot.engine.runtime_directories().state_dir,
            lease.directories().state_dir
        );
        assert_eq!(
            snapshot.engine.runtime_directories().cache_dir,
            lease.directories().cache_dir
        );
        assert!(snapshot.cache_generation.is_none());
        assert_eq!(
            tree_bytes(source.cache_dir.parent().unwrap()),
            source_before
        );
        std::fs::remove_file(cache_file(&source.cache_dir, "scripts", &script)).unwrap();
        let missing_before = tree_bytes(source.cache_dir.parent().unwrap());
        assert!(
            build_editor_fixture(&path, &stores, lease.directories(), options)
                .await
                .is_err()
        );
        assert_eq!(
            tree_bytes(source.cache_dir.parent().unwrap()),
            missing_before
        );
        std::fs::write(&path, format!("[Proxy Group]\nExternal = select, policy-path={base}/nodes\n[Rule]\nFINAL,External\n")).unwrap();
        let incomplete_before = tree_bytes(source.cache_dir.parent().unwrap());
        let error = build_editor_fixture(&path, &stores, lease.directories(), options)
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("policy-path"));
        assert_eq!(
            tree_bytes(source.cache_dir.parent().unwrap()),
            incomplete_before
        );
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), listener.accept())
                .await
                .is_err()
        );
        let engine = Arc::downgrade(&snapshot.engine);
        let router = Arc::downgrade(&snapshot.router);
        let dns = Arc::downgrade(&snapshot.dns);
        drop(snapshot);
        assert!(engine.upgrade().is_none());
        assert!(router.upgrade().is_none());
        assert!(dns.upgrade().is_none());
        drop(stores);
        drop(lease);
        storage.cleanup().unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_snapshot_preserves_edited_dns_with_frozen_helper_and_rejects_stub_upstreams() {
        let fixture = EditorFixture::new();
        let source = fixture.source();
        let profile = parse_str("[Rule]\nFINAL,DIRECT\n", &Default::default()).unwrap();
        let helper = Arc::new(crate::runtime::dns::CaptureDnsContext::from_test_snapshot(
            "resolver #1\n nameserver[0] : 192.0.2.53\n",
        ));
        let interface =
            crate::runtime::outbound::InterfaceBinding::new("en0", false, false).unwrap();
        let engine = PolicyEngine::with_runtime_context(
            PolicyTable::from_profile(&profile).unwrap(),
            crate::runtime::outbound::DialOptions {
                interface: Some(interface),
                ..Default::default()
            },
            crate::runtime::stats::RuntimeMetrics::new(),
            source.clone(),
        );
        let active_dns = DnsResolver::new_with_outbound(
            DnsConfig {
                capture_dns: Some(Arc::clone(&helper)),
                ..Default::default()
            },
            Arc::new(Router::from_profile(&profile, fixture.0.clone())),
            Arc::clone(&engine),
            GeoDb::empty(),
        );
        let physical = active_dns.capture_editor_physical_network(&engine).unwrap();
        let mut storage = fixture.storage(&source);
        let lease = storage.lease().unwrap();
        let path = fixture.0.join("Edited.conf");
        let original = "[General]\nipv6 = true\nread-etc-hosts = false\ndns-server = 203.0.113.53\n[Host]\ndraft.example.test = 192.0.2.20\n[Rule]\nFINAL,REJECT\n";
        std::fs::write(&path, original).unwrap();
        let stores = RuntimeStores::open_for_reload(&path, &lease.directories().state_dir).await;
        let security = ListenerSecurityConfig::new(Default::default(), false);
        let metrics = crate::runtime::stats::RuntimeMetrics::new();
        let definition = crate::profile::parse_proxy_definition("direct").unwrap();
        let namespace = crate::runtime::provider::remote_include::ProfileWithDocuments {
            profile: crate::profile::parse_file(&path, &ParseOptions::default()).unwrap(),
            remote_documents: Default::default(),
            remote_resources: Vec::new(),
        };
        // The low-level assembler consumes the pinned namespace. Its caller
        // still rejects changed physical sources before publishing a result.
        let replacement = "[General]\nipv6 = false\n[Host]\ndraft.example.test = 192.0.2.99\n[Rule]\nFINAL,DIRECT\n";
        std::fs::write(&path, replacement).unwrap();
        let (snapshot, _) = load_editor_snapshot_with_draft(
            &path,
            1,
            &stores,
            lease.directories(),
            editor_options(&source, &security, &metrics),
            &definition,
            crate::runtime::snapshot::EditorPreview {
                physical: &physical,
                namespace: &namespace,
            },
        )
        .await
        .unwrap();
        assert_eq!(snapshot.engine.dial_options().interface, Some(interface));
        assert!(snapshot.engine.dial_options().ipv6);
        assert!(!snapshot.engine.dial_options().read_etc_hosts);
        assert_eq!(
            snapshot.dns.config().servers,
            ["203.0.113.53:53".parse::<std::net::SocketAddr>().unwrap()]
        );
        let private = snapshot.dns.config().capture_dns.as_ref().unwrap();
        assert!(!Arc::ptr_eq(private, &helper));
        assert!(private.has_system_upstream());
        assert_eq!(
            snapshot.dns.resolve("draft.example.test").await,
            ["192.0.2.20".parse::<std::net::IpAddr>().unwrap()]
        );
        assert!(active_dns.config().static_hosts.is_empty());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), replacement);
        for invalid in [
            "[General]\ndns-server = 198.18.0.2\n[Rule]\nFINAL,DIRECT\n",
            "[Host]\n*.example.test = server:198.18.0.2\n[Rule]\nFINAL,DIRECT\n",
        ] {
            std::fs::write(&path, invalid).unwrap();
            let namespace = crate::runtime::provider::remote_include::ProfileWithDocuments {
                profile: crate::profile::parse_file(&path, &ParseOptions::default()).unwrap(),
                remote_documents: Default::default(),
                remote_resources: Vec::new(),
            };
            assert!(
                load_editor_snapshot_with_draft(
                    &path,
                    1,
                    &stores,
                    lease.directories(),
                    editor_options(&source, &security, &metrics),
                    &definition,
                    crate::runtime::snapshot::EditorPreview {
                        physical: &physical,
                        namespace: &namespace
                    }
                )
                .await
                .is_err()
            );
            assert_eq!(std::fs::read_to_string(&path).unwrap(), invalid);
        }
        drop(snapshot);
        drop(lease);
        storage.cleanup().unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn editor_snapshot_rejects_writable_or_activating_source_modes() {
        let fixture = EditorFixture::new();
        let source = fixture.source();
        let mut storage = fixture.storage(&source);
        let lease = storage.lease().unwrap();
        let path = fixture.0.join("Missing.conf");
        let stores = RuntimeStores::open_for_reload(&path, &lease.directories().state_dir).await;
        let security = ListenerSecurityConfig::new(Default::default(), false);
        let metrics = crate::runtime::stats::RuntimeMetrics::new();
        let before = tree_bytes(&fixture.0);
        for mode in 0..8 {
            let mut options = editor_options(&source, &security, &metrics);
            match mode {
                0 => options.remote_cache_writes = true,
                1 => options.remote_cache_only = false,
                2 => options.policy_path_cache_only = false,
                3 => options.force_provider_refresh = true,
                4 => options.refresh_geoip = true,
                5 => options.activate_runtime_state = true,
                6 => options.activate_selection_state = true,
                7 => options.require_complete_policy_paths = false,
                _ => unreachable!(),
            }
            let error = build_editor_fixture(&path, &stores, lease.directories(), options)
                .await
                .err()
                .unwrap()
                .to_string();
            assert!(error.contains("isolated cache-only"));
            assert_eq!(tree_bytes(&fixture.0), before);
        }
        assert!(
            build_editor_fixture(
                &path,
                &stores,
                &source,
                editor_options(&source, &security, &metrics)
            )
            .await
            .is_err()
        );
        assert_eq!(tree_bytes(&fixture.0), before);
        drop(stores);
        drop(lease);
        storage.cleanup().unwrap();
    }

    fn table_with_external_group() -> PolicyTable {
        let profile = parse_str(
            "[Proxy Group]\nRemote = select, policy-path=https://example.test/list\n",
            &ParseOptions {
                expand_includes: false,
                ..Default::default()
            },
        )
        .unwrap();
        PolicyTable::from_profile(&profile).unwrap()
    }

    #[test]
    fn incomplete_policy_paths_are_detected_for_strict_provider_refreshes() {
        let table = table_with_external_group();
        let empty_report = PolicyPathReport::default();
        assert!(ensure_policy_paths_complete(&table, &empty_report).is_ok());

        let failed_report = PolicyPathReport {
            errors: vec!["Remote: fetch failed".to_string()],
            ..Default::default()
        };
        let error = ensure_policy_paths_complete(&table, &failed_report).unwrap_err();
        assert_eq!(
            error.to_string(),
            "1 policy-path resource(s) could not be loaded"
        );
        assert!(format!("{error:#}").contains("Remote: fetch failed"));
        assert_eq!(
            crate::runtime::user_error::error_detail(&error)
                .unwrap()
                .code,
            "profile.policy_path_failed"
        );

        let mut complete = table_with_external_group();
        complete
            .groups
            .get_mut("Remote")
            .unwrap()
            .members
            .push("DIRECT".to_string());
        assert!(ensure_policy_paths_complete(&complete, &PolicyPathReport::default()).is_ok());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn runtime_snapshot_skips_lines_marked_for_other_platforms() {
        let fixture = EditorFixture::new();
        let source = fixture.source();
        let path = fixture.0.join("Platform.conf");
        let stores = RuntimeStores::open(&path, &source.state_dir).await;
        let load = |text: &'static str| {
            std::fs::write(&path, text).unwrap();
            let (path, stores, source) = (&path, &stores, &source);
            async move {
                load_snapshot(
                    path,
                    Vec::new(),
                    stores,
                    source,
                    crate::runtime::snapshot::StartupSnapshotOptions::new(
                        &Default::default(),
                        &ListenerSecurityConfig::new(Default::default(), false),
                        &crate::runtime::stats::RuntimeMetrics::new(),
                    ),
                )
                .await
            }
        };

        for text in [
            "#!include Missing.conf\n[Rule]\nFINAL,DIRECT\n",
            "[Rule]\nDOMAIN,ios.example.test,Missing\nFINAL,DIRECT\n",
        ] {
            assert!(load(text).await.is_err(), "{text}");
        }
        load(
            "#!include Missing.conf #!TVOS-ONLY\n[Rule]\n\
             DOMAIN,ios.example.test,Missing #!IOS-ONLY\nFINAL,DIRECT\n",
        )
        .await
        .unwrap();
    }

    #[test]
    fn retained_remote_rule_documents_are_bounded_without_changing_routing() {
        assert!(
            retain_remote_rule_documents(std::collections::HashMap::from([(
                "https://resource.example.test/rules".into(),
                "DOMAIN,example.test\n".into()
            )]))
            .is_some()
        );
        assert!(
            retain_remote_rule_documents(std::collections::HashMap::from([(
                "https://resource.example.test/rules".into(),
                "x".repeat(crate::profile::DEFAULT_MAX_RULESET_SOURCE_BYTES + 1)
            )]))
            .is_none()
        );
    }
}
